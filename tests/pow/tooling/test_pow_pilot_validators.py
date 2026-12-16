"""Tests for the Pilot runner and run validator (readiness plan sections 20-25; C5-C6).

One short real Pilot (2 warm-up + 3 measured requests per cell, a lightweight
VDF modulus, every output under tmp) is run once per session; each validator
test then mutates one artifact of a private copy and expects the corresponding
V-check to fail.
"""

import copy
import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

from experiments.scripts.pow_calibration import compat_check, make_record, validate_record
from experiments.scripts.pow_pilot import hashes, manifest, run_pilot, validate_run
from src.pow.backends import HASHCASH_DOCS_ROOT
from tests.pow.tooling import pilot_failure_diag
from tests.pow.tooling.test_pow_calibration_tooling import (  # noqa: F401 (fixture reuse)
    ENV_CLASS, W, _copy_stage, _generate, _validate, _wide_policy, session_once, stage)

REPO = pathlib.Path(__file__).resolve().parents[3]
PILOT_DIR = REPO / "experiments/scripts/pow_pilot/config"  # committed inputs, read only
CAL_ID = "hashcash-localdev-20260101-1"
PILOT_W = 250_000  # with the test record's tiny c_vdf this gives H ~ 1.5e5 (~0.1 s solves), so every worker accrues CPU ticks the sampler can see
CELLS = {
    "schema_family": "pow-pilot-cells", "schema_version": 1, "environment_class": ENV_CLASS,
    "cpuset_server": "0", "notes": "test",
    "cells": [
        {"cell_id": "hc-persist-w1", "kind": "hashcash", "lifecycle": "persistent", "workers": 1,
         "cpuset_client": "1-5", "role": "baseline", "group": "persistent", "scaling": True},
        {"cell_id": "hc-persist-w2", "kind": "hashcash", "lifecycle": "persistent", "workers": 2,
         "cpuset_client": "1-5", "role": "scaling", "group": "persistent", "scaling": True},
        {"cell_id": "hc-perchal-w1", "kind": "hashcash", "lifecycle": "per-challenge",
         "workers": 1, "cpuset_client": "1-5", "role": "diag", "group": "per-challenge",
         "scaling": False},
        {"cell_id": "hc-fail-deadline", "kind": "failure", "mode": "deadline",
         "lifecycle": "persistent", "workers": 1, "cpuset_client": "1-5", "count": 2,
         "solve_timeout_s": 0.0005, "role": "f"},
        {"cell_id": "hc-fail-wrong-nonce", "kind": "failure", "mode": "wrong-nonce",
         "lifecycle": "persistent", "workers": 1, "cpuset_client": "1-5", "count": 2, "role": "f"},
        {"cell_id": "hc-fail-killed-worker", "kind": "failure", "mode": "killed-worker",
         "lifecycle": "persistent", "workers": 2, "cpuset_client": "1-5", "count": 3, "role": "f"},
        {"cell_id": "vdf-c1", "kind": "vdf-control", "cpuset_client": "1", "role": "control"},
        {"cell_id": "vdf-c2", "kind": "vdf-control", "cpuset_client": "1-2", "role": "control"},
    ]}


@pytest.fixture(scope="session")
def frozen(request, stage, tmp_path_factory):
    """A frozen record (C1 + C2 passed) living in a private FROZEN.md."""
    return session_once(request, "frozen", lambda: _build_frozen(stage, tmp_path_factory))


def _build_frozen(stage, tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("frozen")
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "records")
    record = tmp_path / "records" / f"{CAL_ID}.json"
    frozen_md = tmp_path / "FROZEN.md"
    result = _validate(record, st, _wide_policy(), "c1", frozen_md=frozen_md)
    validate_record.append_frozen_line(frozen_md, validate_record.candidate_entry(result, record))
    argv = ["--calibration-record", str(record), "--cpuset-server", "0", "--cpuset-client", "1-5",
            "--mode", "abandon", "--output-root", str(tmp_path / "c2"), "--run-id", "c2",
            "--w", str(W), "--frozen-md", str(frozen_md)]
    assert compat_check.main(argv) == 0
    return {"record": record, "frozen_md": frozen_md, "stage": st, "params": stage["params"],
            "tmp": tmp_path}


def _pilot_args(frozen, out_root, run_id, cells_path, **over):
    args = {"--cells": str(cells_path), "--calibration-record": str(frozen["record"]),
            "--w": str(PILOT_W), "--batch-size": "256", "--warmup-count": "2",
            "--measured-count": "3", "--solve-timeout-policy":
                str(PILOT_DIR / "timeout-policy-development.json"),
            "--output-root": str(out_root), "--run-id": run_id,
            "--environment-class": ENV_CLASS, "--frozen-md": str(frozen["frozen_md"]),
            "--cooldown": "0.1", "--vdf-params-file": str(frozen["params"])}
    args.update(over)
    return [x for pair in args.items() for x in pair]


@pytest.fixture(scope="session")
def pilot(request, frozen, tmp_path_factory):
    return session_once(request, "pilot", lambda: _build_pilot(frozen, tmp_path_factory))


def _build_pilot(frozen, tmp_path_factory):
    out_root = tmp_path_factory.mktemp("pilotroot")
    cells_path = out_root / "cells.json"
    cells_path.write_text(json.dumps(CELLS))
    logs_before = {p.name: hashes.sha256_file(p) for p in (REPO / "logs").glob("*")
                   if p.is_file()} if (REPO / "logs").is_dir() else {}
    params_sha = hashes.sha256_file(frozen["params"])
    r = subprocess.run([sys.executable, str(REPO / "experiments/scripts/pow_pilot/run_pilot.py"),
                        *_pilot_args(frozen, out_root, "p1", cells_path)],
                       capture_output=True, text=True, timeout=900, cwd=str(REPO))
    assert r.returncode == 0, r.stdout + r.stderr
    logs_after = {p.name: hashes.sha256_file(p) for p in (REPO / "logs").glob("*")
                  if p.is_file()} if (REPO / "logs").is_dir() else {}
    assert logs_after == logs_before
    assert hashes.sha256_file(frozen["params"]) == params_sha
    run_dir = out_root / "pilot" / ENV_CLASS / "p1"
    result = validate_run.validate_run(run_dir, frozen_md=frozen["frozen_md"],
                                       vdf_params_sha256=params_sha, record=frozen["record"])
    pilot_failure_diag.preserve_on_mismatch(  # failure-only; never changes the outcome
        run_dir, {c["cell_id"]: "VALID" for c in CELLS["cells"]}, "pilot-session-fixture",
        runner_exit=r.returncode)
    assert result["status"] == "VALID", result
    return {"run_dir": run_dir, "out_root": out_root, "cells_path": cells_path,
            "params_sha": params_sha, "result": result}


# --- cells and timeout policy files -------------------------------------------------

def test_committed_cells_and_policy_files():
    doc = run_pilot.load_cells(PILOT_DIR / "cells-local-development.json")
    ids = [c["cell_id"] for c in doc["cells"]]
    assert ids[:6] == ["hc-persist-w1", "hc-persist-w2", "hc-persist-w4", "hc-perchal-w1",
                       "hc-perchal-w4", "hc-persist-w8-oversub"]
    assert {"hc-fail-deadline", "hc-fail-wrong-nonce", "hc-fail-killed-worker",
            "vdf-c1", "vdf-c2", "vdf-c4"} <= set(ids)
    assert doc["cpuset_server"] == "0"
    assert all(c["cpuset_client"] == "1-5" for c in doc["cells"] if c["kind"] != "vdf-control")
    oversub = next(c for c in doc["cells"] if c["cell_id"] == "hc-persist-w8-oversub")
    assert oversub["scaling"] is False and oversub["group"] is None
    assert {c["cell_id"]: c["cpuset_client"] for c in doc["cells"] if c["kind"] == "vdf-control"} \
        == {"vdf-c1": "1", "vdf-c2": "1-2", "vdf-c4": "1-4"}
    policy = run_pilot.load_timeout_policy(PILOT_DIR / "timeout-policy-development.json")
    assert (policy["timeout_multiplier"], policy["minimum_timeout_s"], policy["cap_s"]) == (20, 10, 600)
    assert compat_check.policy_timeout_s(
        74831, "1560084.76", multiplier=policy["timeout_multiplier"],
        floor_s=policy["minimum_timeout_s"], cap_s=policy["cap_s"]) == 10.0


@pytest.mark.parametrize("mutate,text", [
    (lambda d: d["cells"].append(dict(d["cells"][0])), "duplicate cell_id"),
    (lambda d: d["cells"][0].update(kind="equix"), "unknown kind"),
    (lambda d: d["cells"][0].update(cell_id="persist-w1"), "must start with 'hc-'"),
    (lambda d: d["cells"][0].update(workers=0), "workers must be a positive int"),
    (lambda d: d["cells"][0].update(workers=5, scaling=True), "workers > |allowed set| - 1"),
    (lambda d: d["cells"][0].update(cpuset_client="x"), "cpuset_client"),
    (lambda d: d["cells"][3].update(mode="explode"), "unknown failure mode"),
    (lambda d: d.update(cpuset_server="q"), "cpuset_server"),
    (lambda d: d.update(cells=[]), "no cells"),
    (lambda d: d.pop("notes"), "missing key notes"),
])
def test_cells_schema_rejections(mutate, text):
    doc = copy.deepcopy(CELLS)
    mutate(doc)
    assert any(text in p for p in run_pilot.validate_cells(doc)), run_pilot.validate_cells(doc)


def test_timeout_policy_rejections(tmp_path):
    good = json.loads((PILOT_DIR / "timeout-policy-development.json").read_text())
    for mutate in (lambda d: d.update(cap_s=5), lambda d: d.update(timeout_multiplier=0),
                   lambda d: d.update(same_absolute_timeout_per_group=False),
                   lambda d: d.pop("formula"), lambda d: d.update(extra=1)):
        bad = copy.deepcopy(good)
        mutate(bad)
        path = tmp_path / "p.json"
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            run_pilot.load_timeout_policy(path)


def test_validate_run_reads_the_frozen_md_next_to_the_record(tmp_path, monkeypatch):
    seen = []

    def capture(run_manifest, frozen_md, record=None):
        seen.append(pathlib.Path(frozen_md))
        raise RuntimeError("stop")

    monkeypatch.setattr(validate_run, "frozen_context", capture)
    for record_rel, expected in (
            ("docs/pow-hashcash/calibration/hashcash-localdev-20260918-2.json",
             "docs/POW/hashcash/calibration/FROZEN.md"),          # archived run: archived list
            ("docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261005-1.json",
             "docs/POW/hashcash/calibration-2026-10/FROZEN.md")):  # new run: its own list
        run_dir = tmp_path / str(len(seen))
        run_dir.mkdir()
        (run_dir / "manifest.json").write_text(json.dumps({
            "schema_family": run_pilot.RUN_MANIFEST_SCHEMA_FAMILY,
            "calibration_record_path": record_rel}))
        with pytest.raises(RuntimeError, match="stop"):
            validate_run.validate_run(run_dir)
        assert seen[-1] == REPO / expected


# --- runner guards -----------------------------------------------------------------------

def test_runner_refuses_forbidden_roots_and_unfrozen_records(frozen, tmp_path):
    cells_path = tmp_path / "cells.json"
    cells_path.write_text(json.dumps(CELLS))
    for root in (tmp_path / "calibration", REPO / HASHCASH_DOCS_ROOT / "x",
                 REPO / "docs" / "pow-hashcash" / "x", frozen["record"].parent):
        assert run_pilot.main(_pilot_args(frozen, root, "r", cells_path)) == 3
        assert not (pathlib.Path(root) / "pilot").exists()
    # a record that is only a candidate (no frozen line) is refused
    other_md = tmp_path / "FROZEN.md"
    entry = validate_record.frozen_entry(frozen["frozen_md"], CAL_ID)
    validate_record.append_frozen_line(other_md, {**entry, "status": "candidate"})
    assert run_pilot.main(_pilot_args(frozen, tmp_path / "out", "r", cells_path,
                                      **{"--frozen-md": str(other_md)})) == 3
    assert not (tmp_path / "out").exists()
    # a frozen line whose hash differs from the file is refused
    validate_record.append_frozen_line(other_md, {**entry, "status": "frozen",
                                                  "record_sha256": "0" * 64})
    assert run_pilot.main(_pilot_args(frozen, tmp_path / "out", "r", cells_path,
                                      **{"--frozen-md": str(other_md)})) == 3
    # an environment-class mismatch between the cells file and the run is refused
    bad_cells = tmp_path / "bad.json"
    bad_cells.write_text(json.dumps({**CELLS, "environment_class": "target"}))
    assert run_pilot.main(_pilot_args(frozen, tmp_path / "out", "r", bad_cells)) == 3


def test_runner_refuses_stray_processes(frozen, tmp_path, monkeypatch):
    cells_path = tmp_path / "cells.json"
    cells_path.write_text(json.dumps(CELLS))
    monkeypatch.setattr(run_pilot, "stray_processes", lambda: [4242])
    assert run_pilot.main(_pilot_args(frozen, tmp_path / "out", "r", cells_path)) == 3
    assert not (tmp_path / "out").exists()


def test_runner_never_overwrites_a_run(pilot, frozen):
    assert run_pilot.main(_pilot_args(frozen, pilot["out_root"], "p1", pilot["cells_path"])) == 3


def test_rusage_children_oracle():
    """Section 8.8: the runner's RUSAGE_CHILDREN delta against the child's own accounting."""
    check = run_pilot.rusage_oracle_check(iterations=600_000)
    measured = (f"runner_delta_s={check['runner_delta_s']!r} "
                f"oracle_cpu_s={check['oracle_cpu_s']!r} "
                f"tolerance_s={check['tolerance_s']!r} status={check['status']!r}")
    assert check["oracle_cpu_s"] is not None and check["runner_delta_s"] > 0.05, \
        f"expected oracle_cpu_s not None and runner_delta_s > 0.05; {measured}"
    assert abs(check["runner_delta_s"] - check["oracle_cpu_s"]) <= check["tolerance_s"], \
        f"expected |runner_delta_s - oracle_cpu_s| <= tolerance_s; {measured}"
    assert check["status"] == "proven", f"expected status 'proven'; {measured}"
    with run_pilot.InvocationCpu() as cpu:
        pass  # no child reaped: the delta is exactly zero
    assert cpu.user_s == 0.0 and cpu.sys_s == 0.0, \
        f"expected user_s == 0.0 and sys_s == 0.0; user_s={cpu.user_s!r} sys_s={cpu.sys_s!r}"


# --- the real short Pilot: artifacts and validation -------------------------------------------

def test_pilot_layout_and_reports(pilot):
    run_dir = pilot["run_dir"]
    manifest_doc = json.loads((run_dir / "manifest.json").read_text())
    assert manifest_doc["calibration_tree_sha256_before"] == manifest_doc["calibration_tree_sha256_after"]
    assert manifest_doc["stray_processes_after"] == []
    assert manifest_doc["cpu_accounting"]["invocation_method_status"] in ("proven", "diagnostic")
    assert [c["dir"] for c in manifest_doc["cells"]][:4] == [
        "cells/hc-persist-w1", "cells/hc-persist-w2", "cells/hc-perchal-w1",
        "failure_paths/hc-fail-deadline"]
    for entry in manifest_doc["cells"]:
        cell_dir = run_dir / entry["dir"]
        assert not (cell_dir / "master.key").exists()
        assert (cell_dir / hashes.SUMS_NAME).is_file()
        assert hashes.sha256_file(cell_dir / hashes.SUMS_NAME) == entry["sha256sums_sha256"]
        cell_manifest = json.loads((cell_dir / "manifest.json").read_text())
        assert manifest.validate_manifest(cell_manifest) == []
        assert cell_manifest["affinity_model"] == "process-tree-taskset"
    result = pilot["result"]
    pilot_failure_diag.preserve_on_mismatch(  # failure-only; never changes the outcome
        run_dir, {c["cell_id"]: "VALID" for c in CELLS["cells"]},
        "test_pilot_layout_and_reports")
    assert result["status"] == "VALID"
    assert {c["cell_id"]: c["status"] for c in result["cells"]} == {
        c["cell_id"]: "VALID" for c in CELLS["cells"]}
    w2 = json.loads((run_dir / "cells/hc-persist-w2/validation_report.json").read_text())
    assert [c["id"] for c in w2["checks"]] == [
        "V-01", "V-05", "V-03", "V-04", "V-02", "V-06", "V-07", "V-08", "V-09", "V-10", "V-11",
        "V-12", "V-13", "V-14", "V-15", "V-16", "V-17", "V-18", "V-20", "V-21", "V-22", "V-23",
        "V-24", "V-25", "V-26", "V-28", "V-29", "V-30"]
    records = validate_run.load_jsonl(run_dir / "cells/hc-persist-w2/client.stdout.jsonl")
    assert [r["measurement_phase"] for r in records] == ["warmup"] * 2 + ["measured"] * 3
    assert all(r["workers_effective"] == 2 for r in records)
    killed = json.loads((run_dir / "failure_paths/hc-fail-killed-worker/run_status.json").read_text())
    assert killed["killed_worker_pid"] is not None and killed["worker_pids_alive_after_exit"] == []
    vdf = validate_run.load_csv(run_dir / "vdf_control/vdf-c2/invocations.csv",
                                run_pilot.VDF_INVOCATION_HEADER)
    assert [r["phase"] for r in vdf] == ["startup-control", "warmup", "warmup", "measured",
                                         "measured", "measured"]
    with pytest.raises(FileExistsError):
        validate_run.validate_run(run_dir, frozen_md=None)  # a run is validated once


def _copy_run(pilot, tmp_path):
    dst = tmp_path / "run"
    shutil.copytree(pilot["run_dir"], dst)
    for report in dst.rglob(validate_run.REPORT_NAME):
        report.unlink()
    return dst


def _revalidate(pilot, frozen, run_dir):
    return validate_run.validate_run(run_dir, frozen_md=frozen["frozen_md"],
                                     vdf_params_sha256=pilot["params_sha"],
                                     record=frozen["record"])


def _codes(result, cell_id):
    return set(next(c for c in result["cells"] if c["cell_id"] == cell_id)["reason_codes"])


def _rewrite_jsonl(path, mutate):
    records = validate_run.load_jsonl(path)
    mutate(records)
    path.write_text("".join(json.dumps(r) + "\n" for r in records))


def test_validator_mutations(pilot, frozen, tmp_path):
    cases = {
        "V-01": lambda d: (d / "cells/hc-persist-w2/pow_selector_metrics.json").unlink(),
        "V-06": lambda d: _rewrite_jsonl(d / "cells/hc-persist-w2/client.stdout.jsonl",
                                         lambda rs: rs[0].update(calibration_digest="0" * 32)),
        "V-07": lambda d: _rewrite_jsonl(d / "cells/hc-persist-w2/client.stdout.jsonl",
                                         lambda rs: rs[2].update(workers_effective=1)),
        "V-08": lambda d: _rewrite_jsonl(d / "cells/hc-persist-w2/client.stdout.jsonl",
                                         lambda rs: rs[2].update(attempts_total=rs[2]["attempts_total"] + 1)),
        "V-10": lambda d: _rewrite_jsonl(d / "cells/hc-persist-w2/client.stdout.jsonl",
                                         lambda rs: rs[2]["backend_metrics"].update(intended_expected_hashes=1)),
        "V-11": lambda d: _rewrite_jsonl(d / "cells/hc-persist-w2/client.stdout.jsonl",
                                         lambda rs: rs[2].update(work_param=PILOT_W + 1)),
        "V-12": lambda d: _rewrite_jsonl(d / "cells/hc-persist-w2/phase_b_verdicts.jsonl",
                                         lambda rs: rs.pop()),
        "V-13": lambda d: _rewrite_csv_drop_last(d / "cells/hc-persist-w2/connections_start.csv"),
        "V-15": lambda d: _edit_json(d / "cells/hc-persist-w2/pow_selector_metrics.json",
                                     lambda m: m.update(tokens_issued_total=99)),
        "V-16": lambda d: _edit_json(d / "cells/hc-persist-w2/pow_selector_metrics.json",
                                     lambda m: m.update(backend_verify_exception_total=1)),
        "V-17": lambda d: _edit_json(d / "cells/hc-persist-w2/run_status.json",
                                     lambda s: s.update(worker_pids_alive_after_exit=[1])),
        "V-18": lambda d: _edit_json(d / "cells/hc-persist-w2/run_status.json",
                                     lambda s: s.update(port_closed_after=False)),
        "V-21": lambda d: _edit_json(d / "cells/hc-persist-w2/run_status.json",
                                     lambda s: s.update(client_exit=2)),
        "V-22": lambda d: _edit_json(d / "cells/hc-persist-w2/run_status.json",
                                     lambda s: s.update(secret_scan={"master_key_hits": ["x"]})),
        "V-23": lambda d: _rewrite_jsonl(d / "cells/hc-persist-w2/client.stdout.jsonl",
                                         lambda rs: rs[1].update(measurement_phase="measured")),
        "V-24": lambda d: _rewrite_jsonl(d / "cells/hc-persist-w2/client.stdout.jsonl",
                                         lambda rs: rs[2].update(censored=True)),
        "V-26": lambda d: (d / "cells/hc-persist-w2/affinity_after.txt").write_text(
            "client pid=<client-pid> source=/proc/<pid>/status Cpus_allowed_list=0-5 x\n"
            "server pid=<server-pid> source=/proc/<pid>/status Cpus_allowed_list=0 x\n"),
        "V-28": lambda d: (d / "cells/hc-persist-w2/server.stderr.log").write_text("tampered"),
        "V-29": lambda d: (d / "cells/hc-persist-w2/cpu_samples.csv").write_text(
            ",".join(run_pilot.CPU_SAMPLE_HEADER) + "\n"),
        "V-03": lambda d: (d / "cells/hc-persist-w2/client.stdout.jsonl").write_text('{"a": NaN}\n'),
        "V-04": lambda d: (d / "cells/hc-persist-w2/connections_start.csv").write_text("a,b\n1\n"),
        "V-27": lambda d: _rewrite_csv_set(d / "vdf_control/vdf-c2/invocations.csv", "validity",
                                           "invalid:outcome"),
    }
    for code, mutate in cases.items():
        run_dir = _copy_run(pilot, tmp_path / code.lower())
        mutate(run_dir)
        result = _revalidate(pilot, frozen, run_dir)
        cell = "vdf-c2" if code == "V-27" else "hc-persist-w2"
        assert result["status"] == "INVALID", code
        assert code in _codes(result, cell), (code, _codes(result, cell))


def _edit_json(path, mutate):
    doc = json.loads(path.read_text())
    mutate(doc)
    path.write_text(json.dumps(doc))


def _rewrite_csv_drop_last(path):
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[:-1]) + "\n")


def _rewrite_csv_set(path, column, value):
    import csv
    with open(path, newline="") as fh:
        rows = list(csv.DictReader(fh))
        header = list(rows[0].keys())
    rows[-1][column] = value
    with open(path, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=header, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def test_validator_run_level_checks_and_failure_paths(pilot, frozen, tmp_path):
    run_dir = _copy_run(pilot, tmp_path / "a")
    _edit_json(run_dir / "manifest.json", lambda m: m.update(calibration_tree_sha256_after="0" * 64))
    result = _revalidate(pilot, frozen, run_dir)
    assert result["status"] == "INVALID"
    assert any(c["id"] == "RUN-calibration-untouched" and c["status"] == "INVALID"
               for c in result["run_checks"])
    # a failure-path cell that does not meet its expectation is reported, but never makes
    # the normal cells invalid (section 31: separate table)
    run_dir = _copy_run(pilot, tmp_path / "b")
    _rewrite_jsonl(run_dir / "failure_paths/hc-fail-deadline/client.stdout.jsonl",
                   lambda rs: rs[0].update(outcome="completed_redeemed"))
    result = _revalidate(pilot, frozen, run_dir)
    assert result["failure_path_status"]["hc-fail-deadline"] == "INVALID"
    assert result["status"] == "VALID"
    # group consistency: a differing batch size inside the comparison group
    run_dir = _copy_run(pilot, tmp_path / "c")
    _edit_json(run_dir / "cells/hc-persist-w2/manifest.json", lambda m: m.update(batch_size=512))
    result = _revalidate(pilot, frozen, run_dir)
    assert result["status"] == "INVALID"
    assert "V-05" in _codes(result, "hc-persist-w2")  # configuration_id no longer matches
    # an unfrozen record: every cell fails V-06 and the run check
    run_dir = _copy_run(pilot, tmp_path / "d")
    other_md = tmp_path / "FROZEN.md"
    result = validate_run.validate_run(run_dir, frozen_md=other_md,
                                       vdf_params_sha256=pilot["params_sha"],
                                       record=frozen["record"])
    assert result["status"] == "INVALID" and "V-06" in _codes(result, "hc-persist-w1")


def test_validator_cli(pilot, frozen, tmp_path):
    run_dir = _copy_run(pilot, tmp_path / "cli")
    argv = [str(run_dir), "--frozen-md", str(frozen["frozen_md"]),
            "--calibration-record", str(frozen["record"])]
    # the real data/vdf_params.txt hash differs from the test modulus: V-27 fails through the CLI
    assert validate_run.main(argv) == 1
    assert validate_run.main([str(tmp_path / "nowhere")]) == 3
