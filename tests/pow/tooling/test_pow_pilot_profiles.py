"""F-17: Pilot target profiles (run_pilot.py --profile).

One committed profile in experiments/scripts/pow_pilot/config/: local readiness (the
documented Gate D settings of the local host). run_pilot.py refuses a profile with a
missing, unknown or placeholder field, before any side effect, with exit 3. The
profile carries no GPU field. The local path is exercised end to end with a short
real Pilot through --profile (every output under tmp).
"""

import hashlib
import json
import pathlib
import re
import subprocess
import sys

import pytest

from experiments.scripts.pow_calibration import validate_record
from experiments.scripts.pow_pilot import hashes, run_pilot, validate_run
from tests.pow.tooling.test_pow_calibration_tooling import (  # noqa: F401 (fixture reuse)
    ENV_CLASS, session_once, stage)
from tests.pow.tooling.test_pow_pilot_validators import (  # noqa: F401 (fixture reuse)
    CELLS, PILOT_DIR, PILOT_W, frozen)

REPO = pathlib.Path(__file__).resolve().parents[3]
LOCAL = PILOT_DIR / "profile-local-readiness.json"


def _leaves(node, prefix=""):
    out = {}
    for key, value in node.items():
        path = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(_leaves(value, path + "."))
        else:
            out[path] = value
    return out


def _stat_inventory(path):
    if not path.is_dir():
        return None
    return {p.name: (hashes.sha256_file(p), p.stat().st_mtime_ns, p.stat().st_ctime_ns)
            for p in sorted(path.iterdir()) if p.is_file()}


def _main(argv, capsys):
    rc = run_pilot.main(argv)
    return rc, capsys.readouterr().err


# ------------------------------------------------------------------ committed profiles

def test_local_profile_holds_the_documented_gate_d_settings():
    doc = run_pilot.load_profile(LOCAL)
    args = run_pilot.profile_namespace(["--profile", str(LOCAL), "--run-id", "x"])
    assert (args.w, args.batch_size, args.warmup_count, args.measured_count) == (5000, 512, 5, 30)
    assert (args.seed, args.cooldown, args.vdf_invocation_timeout) == (1, 2.0, 300.0)
    assert (args.vdf_client_impl, args.environment_class) == ("per-invocation", "local-development")
    assert args.run_id == "x"
    assert pathlib.Path(args.cells) == PILOT_DIR / "cells-local-development.json"
    assert pathlib.Path(args.solve_timeout_policy) == PILOT_DIR / "timeout-policy-development.json"
    record = pathlib.Path(args.calibration_record)
    calibration_id = json.loads(record.read_text())["calibration_id"]
    assert validate_record.require_frozen(args.frozen_md, calibration_id, record) is None
    cells = run_pilot.load_cells(args.cells)
    run_pilot.check_profile_topology(args.profile_topology, cells)  # no refusal
    assert args.profile["sha256"] == hashlib.sha256(LOCAL.read_bytes()).hexdigest()
    assert doc["profile_name"] == "local-readiness"


def test_profile_without_run_id_gets_the_documented_run_id_convention():
    args = run_pilot.profile_namespace(["--profile", str(LOCAL)])
    assert re.match(r"^\d{8}T\d{6}Z-local-development-[0-9a-f]{8}$", args.run_id)


def test_committed_profile_has_no_gpu_field():
    keys = set(_leaves(json.loads(LOCAL.read_text())))
    assert not [k for k in keys if re.search(r"gpu|cuda", k, re.I)]


def test_every_run_pilot_setting_has_a_profile_field():
    dests = {a.dest for a in run_pilot.build_parser()._actions} - {"help", "run_id"}
    assert dests == set(run_pilot.PROFILE_ARGS.values())


# ------------------------------------------------------------------ refusals

def _write(tmp_path, doc, name="profile.json"):
    path = tmp_path / name
    path.write_text(json.dumps(doc))
    return path


def _local_doc():
    return json.loads(LOCAL.read_text())


def _drop(doc, *path):
    node = doc
    for key in path[:-1]:
        node = node[key]
    del node[path[-1]]
    return doc


@pytest.mark.parametrize("mutate,code,needle", [
    (lambda d: _drop(d, "samples", "measured_count"), "PROFILE_INCOMPLETE", "samples.measured_count"),
    (lambda d: d["affinity"].update(hashcash_client_cpusets=["1-5", None]), "PROFILE_INCOMPLETE",
     "affinity.hashcash_client_cpusets[1]"),
    (lambda d: d["work"].update(w="<REQUIRED>"), "PROFILE_INCOMPLETE", "work.w"),
    (lambda d: d["run"].update(vdf_client_impl="TBD"), "PROFILE_INCOMPLETE", "run.vdf_client_impl"),
    (lambda d: d.update(gpu_used=True), "PROFILE_INVALID", "gpu_used"),
    (lambda d: d["work"].update(w=0), "PROFILE_INVALID", "work.w"),
    (lambda d: d["affinity"].update(affinity_model="per-worker-pinning"), "PROFILE_INVALID",
     "affinity.affinity_model"),
    (lambda d: d["cores"].update(client_core_count=4), "PROFILE_INVALID", "cores.client_core_count"),
    (lambda d: d["inputs"].update(cells="docs/POW/hashcash/pilot/absent.json"), "PROFILE_INVALID",
     "inputs.cells"),
    (lambda d: d.update(schema_version=2), "PROFILE_INVALID", "schema"),
], ids=["missing", "null-element", "sentinel", "tbd", "unknown-gpu", "non-positive",
        "unimplemented-affinity", "core-count", "absent-input", "schema"])
def test_bad_profiles_are_refused_before_any_side_effect(tmp_path, capsys, mutate, code, needle):
    doc = _local_doc()
    mutate(doc)
    rc, err = _main(["--profile", str(_write(tmp_path, doc)), "--run-id", "p"], capsys)
    assert rc == run_pilot.EXIT_USAGE and code in err and needle in err, err


def test_profile_with_other_settings_is_refused(capsys):
    rc, err = _main(["--profile", str(LOCAL), "--w", "5000"], capsys)
    assert rc == run_pilot.EXIT_USAGE and "PROFILE_CONFLICT" in err and "--w" in err


def test_profile_must_match_its_cells_file(tmp_path, capsys):
    doc = _local_doc()
    doc["workers"]["hashcash_worker_counts"] = [1, 2, 4]  # the cells file also has 8
    doc["output_root"] = str(tmp_path / "out")
    rc, err = _main(["--profile", str(_write(tmp_path, doc)), "--run-id", "p"], capsys)
    assert rc == run_pilot.EXIT_USAGE and "PROFILE_CELLS_MISMATCH" in err, err
    assert not (tmp_path / "out").exists()


def test_legacy_invocation_is_unchanged():
    ns = run_pilot.build_parser().parse_args([
        "--cells", "c", "--calibration-record", "r", "--w", "1", "--batch-size", "1",
        "--warmup-count", "0", "--measured-count", "1", "--solve-timeout-policy", "p",
        "--output-root", "o", "--run-id", "i", "--environment-class", "local-development"])
    assert not hasattr(ns, "profile") and not hasattr(ns, "profile_topology")


# ------------------------------------------------------------------ the local path runs

def test_profile_runs_a_real_pilot_end_to_end(frozen, tmp_path):
    """A complete profile (this session's frozen test record, a two-cell matrix of the
    local layout, short counts) runs through --profile; the run manifest records the
    profile and the run validates."""
    keep = ("hc-persist-w1", "vdf-c1")
    cells = dict(CELLS, cells=[c for c in CELLS["cells"] if c["cell_id"] in keep])
    cells_path = tmp_path / "cells.json"
    cells_path.write_text(json.dumps(cells))
    doc = _local_doc()
    doc["profile_name"] = "local-readiness-test"
    doc["inputs"] = {"cells": str(cells_path), "calibration_record": str(frozen["record"]),
                     "frozen_md": str(frozen["frozen_md"]),
                     "vdf_params_file": str(frozen["params"])}
    doc["work"] = {"w": PILOT_W, "batch_size": 256}
    doc["workers"] = {"hashcash_worker_counts": [1]}
    doc["affinity"]["vdf_control_cpusets"] = ["1"]
    doc["samples"] = {"warmup_count": 2, "measured_count": 3}
    doc["timeouts"]["solve_timeout_policy"] = str(PILOT_DIR / "timeout-policy-development.json")
    doc["run"]["cooldown_s"] = 0.1
    doc["output_root"] = str(tmp_path / "out")
    profile = _write(tmp_path, doc)
    repo_logs_before = _stat_inventory(REPO / "logs")
    r = subprocess.run([sys.executable, str(REPO / "experiments/scripts/pow_pilot/run_pilot.py"),
                        "--profile", str(profile), "--run-id", "p-profile"],
                       capture_output=True, text=True, timeout=600, cwd=str(REPO))
    assert r.returncode == 0, r.stdout + r.stderr
    assert _stat_inventory(REPO / "logs") == repo_logs_before
    run_dir = tmp_path / "out" / "pilot" / ENV_CLASS / "p-profile"
    manifest = json.loads((run_dir / "manifest.json").read_text())
    assert manifest["profile"]["name"] == "local-readiness-test"
    assert manifest["profile"]["sha256"] == hashlib.sha256(profile.read_bytes()).hexdigest()
    assert (manifest["W"], manifest["warmup_count"], manifest["measured_count"]) == (PILOT_W, 2, 3)
    result = validate_run.validate_run(run_dir, frozen_md=frozen["frozen_md"],
                                       vdf_params_sha256=hashes.sha256_file(frozen["params"]),
                                       record=frozen["record"])
    assert result["status"] == "VALID", result
