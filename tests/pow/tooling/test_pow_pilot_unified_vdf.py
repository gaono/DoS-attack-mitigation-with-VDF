"""Pilot VDF control cells through the Hashcash cell launch path (F-04).

With --vdf-client-impl unified a VDF cell runs like a Hashcash cell: the same
server policy flags, one src.split_client.client process for every request and
the cell's solve deadline. The default (per-invocation) path is covered by the
session Pilot fixture in test_pow_pilot_validators.py.
"""

import json
import subprocess
import sys

from experiments.scripts.pow_pilot import analyze, hashes, manifest as manifest_mod, \
    run_pilot, validate_run
from tests.pow.tooling.test_pow_pilot_validators import (  # noqa: F401 (fixture chain)
    ENV_CLASS, PILOT_W, REPO, _pilot_args, frozen, stage)

CELLS = {
    "schema_family": "pow-pilot-cells", "schema_version": 1, "environment_class": ENV_CLASS,
    "cpuset_server": "0", "notes": "unified VDF control test",
    "cells": [
        {"cell_id": "hc-persist-w1", "kind": "hashcash", "lifecycle": "persistent",
         "workers": 1, "cpuset_client": "1-5", "role": "baseline", "group": "persistent",
         "scaling": True},
        {"cell_id": "vdf-c1", "kind": "vdf-control", "cpuset_client": "1", "role": "control"},
    ]}


def test_vdf_server_argv_shares_every_hashcash_server_policy_flag(tmp_path):
    from experiments.scripts.pow_calibration import compat_check
    pow_argv = compat_check.server_argv(record="r.json", w=5000, cell_dir=tmp_path,
                                        master_key=tmp_path / "k", run_id="x",
                                        shutdown_after=10, cpuset="0")
    vdf_argv = run_pilot.vdf_server_argv_from(pow_argv, params_file="p.txt", port=4242)
    assert vdf_argv[:6] == pow_argv[:4] + ["-m", "src.dos.detection_server"]

    def flags(argv):
        rest, out, i = argv[argv.index("-m") + 2:], {}, 0
        while i < len(rest):
            has_value = i + 1 < len(rest) and not rest[i + 1].startswith("--")
            out[rest[i]] = rest[i + 1] if has_value else True
            i += 2 if has_value else 1
        return out
    pw, vd = flags(pow_argv), flags(vdf_argv)
    pow_only = {"--backend", "--calibration-file", "--pow-selector-metrics-path"}
    assert {f: vd.get(f) for f in pw if f not in pow_only | {"--port"}} \
        == {f: v for f, v in pw.items() if f not in pow_only | {"--port"}}
    assert vd["--port"] == "4242" and vd["--sticky-flag"] is True
    assert (vd["--selector-mode"], vd["--protocol-mode"], vd["--params-file"]) \
        == ("stateless", "split", "p.txt")
    assert not pow_only & set(vd)


def test_unified_vdf_cell_runs_validates_and_is_summarised(frozen, tmp_path):
    out_root = tmp_path / "root"
    out_root.mkdir()
    cells_path = out_root / "cells.json"
    cells_path.write_text(json.dumps(CELLS))
    params_sha = hashes.sha256_file(frozen["params"])
    args = _pilot_args(frozen, out_root, "u1", cells_path) + ["--vdf-client-impl", "unified"]
    r = subprocess.run([sys.executable, str(REPO / "experiments/scripts/pow_pilot/run_pilot.py"),
                        *args], capture_output=True, text=True, timeout=900, cwd=str(REPO))
    assert r.returncode == 0, r.stdout + r.stderr
    run_dir = out_root / "pilot" / ENV_CLASS / "u1"
    run_manifest = manifest_mod.load_json(run_dir / "manifest.json")
    assert run_manifest["vdf_client_impl"] == "unified"
    cell_dir = run_dir / "vdf_control" / "vdf-c1"
    cell = manifest_mod.load_json(cell_dir / "manifest.json")
    hc = manifest_mod.load_json(run_dir / "cells" / "hc-persist-w1" / "manifest.json")
    # same server policy and the same deadline as the Hashcash cell
    for key in ("sticky_flag", "window", "max_conn", "growth_model", "randomness",
                "solve_timeout_s", "warmup_count", "measured_count", "W"):
        assert cell[key] == hc[key], key
    assert (cell["backend"], cell["lifecycle"], cell["workers_requested"]) \
        == ("vdf-wesolowski", "persistent", 1)
    assert "src.split_client.client" in cell["launched_commands"]["client"]
    records = validate_run.load_jsonl(cell_dir / "client.stdout.jsonl")
    assert len(records) == 5 and all(r["T"] == PILOT_W for r in records)
    assert not (cell_dir / "invocations.csv").exists()

    result = validate_run.validate_run(run_dir, frozen_md=frozen["frozen_md"],
                                       vdf_params_sha256=params_sha, record=frozen["record"])
    assert result["status"] == "VALID", result
    summary = analyze.analyze(run_dir, record=frozen["record"])
    vdf = summary["scaling_sanity"]["vdf_control"]["vdf-c1"]
    assert vdf["vdf_client_impl"] == "unified" and vdf["n_measured"] == 3
    assert vdf["eval_duration_s"]["median"] > 0
