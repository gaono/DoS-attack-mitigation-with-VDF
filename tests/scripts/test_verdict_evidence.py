"""F-03: the split runner keeps VDF verdict evidence inside each run, and the validator
rejects missing, malformed, partial or foreign-run verdicts for new runs while old runs
(no run-local verdict declaration) validate exactly as before.

Two short real runs (stateful, stateless; 64-bit modulus; fake container monitor so the
research checks run), then mutations of private copies. The original run directories
are only read by the validator.
"""

import copy
import hashlib
import json
import os
import shutil
import socket
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split.split_experiment_runner import (  # noqa: E402
    VDF_ONLY_SERVER_FLAGS, RunConfig, run_experiment)
from scripts.split.validate_split_run import validate_run  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402
from tests.pow.conftest import make_hashcash_record_dict, write_record  # noqa: E402

VERDICTS = "phase_b_verdicts.jsonl"
FAKE_MONITOR = """#!/usr/bin/env bash
# Synthetic monitor fixture: <target> <csv> <interval>. Not monitoring data.
set -u
echo "sample_index,monotonic_ns,timestamp_utc,cpu_percent,memory_used_bytes" > "$2"
i=0
trap 'exit 0' TERM
while true; do
  i=$((i+1))
  echo "$i,$(date +%s%N),$(date -u +%FT%TZ),0.0,1000" >> "$2"
  sleep "$3"
done
"""
FROZEN_SPLIT_RUNS = [
    "experiments/results/misc/audit-runs/readiness-review-20261004T163908Z/pilot_vdf_20261004T165209Z/"
    "split-accumulation/stateful/pilot_vdf_20261004T165209Z_stateful",
    "experiments/results/misc/audit-runs/readiness-review-20261004T163908Z/pilot_vdf_20261004T165209Z/"
    "split-accumulation/stateless/pilot_vdf_20261004T165209Z_stateless",
    "experiments/results/misc/audit-runs/readiness-review-20261004T163908Z/"
    "pilot_vdf_20261004T165209Z_repeat/split-accumulation/stateful/"
    "pilot_vdf_20261004T165209Z_stateful_repeat",
]


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _overrides(td, params, monitor, mode, run_id, **kw):
    o = {"experiment_type": "accumulation", "selector_mode": mode, "fixed_t": 100,
         "max_pending": 100, "legit_count": 3, "legit_interval": 0, "legit_jitter": 0,
         "attack_count": 2, "attack_interval": 0, "warmup_secs": 0, "grace_secs": 1,
         "server_port": _free_port(), "pending_ttl": 900, "metrics_interval": 1,
         "drain_timeout": 5, "max_conn": 0, "wall_clock_timeout": 120,
         "params_file": str(params), "result_base": str(td), "run_id": run_id,
         "monitor_target": "fake", "monitor_script": str(monitor)}
    o.update(kw)
    return o


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    td = tmp_path_factory.mktemp("f03_runs")
    params = td / "params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    monitor = td / "fake_monitor.sh"
    monitor.write_text(FAKE_MONITOR)
    monitor.chmod(0o755)
    out = {}
    for mode in ("stateful", "stateless"):
        cfg = RunConfig(_overrides(td, params, monitor, mode, f"f03_{mode}"),
                        repo_root=PROJECT_ROOT)
        status = run_experiment(cfg, log_fn=lambda _m: None)
        out[mode] = {"status": status, "cfg": cfg, "dir": cfg.result_dir}
    out["params"], out["monitor"], out["td"] = params, monitor, td
    return out


def _rows(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def _manifest(run_dir):
    with open(os.path.join(run_dir, "manifest.json")) as f:
        return json.load(f)


def _stat(path):
    st = os.stat(path)
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest(), st.st_ino, st.st_mtime_ns, st.st_ctime_ns


def _copy(run_dir, tmp_path, name="copy"):
    dst = tmp_path / name
    shutil.copytree(run_dir, dst)
    return str(dst)


# ------------------------------------------------------------------ launch configuration

def test_vdf_arm_writes_verdicts_into_the_run_and_declares_them(tmp_path):
    params = tmp_path / "params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    cfg = RunConfig(_overrides(tmp_path, params, "x", "stateful", "cfg_only"),
                    repo_root=PROJECT_ROOT)
    argv = cfg.server_argv()
    lp = cfg.lifecycle_paths()
    assert argv[argv.index("--verdicts-jsonl-path") + 1] == lp["verdicts_jsonl"]
    assert argv[argv.index("--verdict-evidence") + 1] == "run-local"
    assert "--verdict-evidence" in VDF_ONLY_SERVER_FLAGS
    decl = cfg.manifest_config()["verdict_evidence"]
    assert decl == {"schema_family": "vdf-verdict", "schema_version": 1, "artifact": VERDICTS}
    assert cfg.validator_expectations()["verdict_evidence"] is True

    cal = write_record(tmp_path, make_hashcash_record_dict())
    pow_cfg = RunConfig(_overrides(tmp_path, params, "x", "stateless", "cfg_pow",
                                   arm="hashcash", pow_calibration_file=cal,
                                   allow_test_calibration=True), repo_root=PROJECT_ROOT)
    pow_argv = pow_cfg.server_argv()
    assert "--verdict-evidence" not in pow_argv
    assert "verdict_evidence" not in pow_cfg.manifest_config()
    assert pow_cfg.validator_expectations()["verdict_evidence"] is False


# ------------------------------------------------------------------ real runs

@pytest.mark.parametrize("mode", ["stateful", "stateless"])
def test_run_keeps_correlated_verdicts_and_validates(runs, mode):
    run = runs[mode]
    assert run["status"]["execution_outcome"] == "EXECUTION_SUCCEEDED", run["status"]
    assert run["status"]["validator_status"] == "RUN_VALID", run["status"]
    rd = run["dir"]
    final = os.path.join(rd, VERDICTS)
    assert os.path.isfile(final) and not os.path.exists(final + ".partial")
    manifest = _manifest(rd)
    rows = _rows(final)
    assert len(rows) == 3  # one Phase B per legit request; the attackers abandon
    for row in rows:
        assert row["run_id"] == manifest["run_id"]
        assert row["selector_mode"] == manifest["selector_mode"] == mode
        assert row["params_sha256"] == manifest["params_sha256"]
        assert row["modulus_bits"] == manifest["params_modulus_bits"]
        assert (row["result"], row["verification"], row["failure_category"]) == (
            "valid", "passed", None)
        assert row["T"] == manifest["base_t"]
    import csv
    with open(os.path.join(rd, "connections_end_sorted.csv"), newline="") as f:
        phase_b_ids = {int(r["connection_id"]) for r in csv.DictReader(f)
                       if r["connection_classification"] == "phase_b"}
    assert {r["connection_id"] for r in rows} == phase_b_ids
    result = validate_run(rd, run["cfg"].validator_expectations())
    assert result["structured_status"] == "RUN_VALID", result
    [check] = [d for d in result["details"]
               if isinstance(d, dict) and d.get("check") == "verdict_evidence"]
    assert check["status"] == "passed" and check["rows"] == 3


def test_second_validation_does_not_overwrite(runs):
    rd = runs["stateful"]["dir"]
    final = os.path.join(rd, VERDICTS)
    before = _stat(final)
    first = validate_run(rd, runs["stateful"]["cfg"].validator_expectations())
    second = validate_run(rd, runs["stateful"]["cfg"].validator_expectations())
    assert first == second
    assert _stat(final) == before


def test_verdicts_from_another_run_are_rejected(runs, tmp_path):
    rd = _copy(runs["stateful"]["dir"], tmp_path)
    exp = runs["stateful"]["cfg"].validator_expectations()
    assert validate_run(rd, exp)["structured_status"] == "RUN_VALID"
    shutil.copyfile(os.path.join(runs["stateless"]["dir"], VERDICTS), os.path.join(rd, VERDICTS))
    result = validate_run(rd, exp)
    assert (result["structured_status"], result["reason_code"]) == (
        "RUN_VOID", "VERDICTS_FOREIGN_RUN"), result


def _mutate_rows(path, fn):
    rows = _rows(path)
    rows = fn(rows)
    with open(path, "w") as f:
        for r in rows:
            f.write((r if isinstance(r, str) else json.dumps(r)) + "\n")


def _set(rows, idx, **kv):
    rows = copy.deepcopy(rows)
    rows[idx].update(kv)
    return rows


MUTATIONS = {
    "missing": (lambda rd: os.remove(os.path.join(rd, VERDICTS)), "VERDICTS_MISSING"),
    "partial_only": (lambda rd: os.rename(os.path.join(rd, VERDICTS),
                                          os.path.join(rd, VERDICTS + ".partial")),
                     "VERDICTS_PARTIAL"),
    "partial_beside_final": (lambda rd: shutil.copyfile(os.path.join(rd, VERDICTS),
                                                        os.path.join(rd, VERDICTS + ".partial")),
                             "VERDICTS_PARTIAL"),
    "truncated_last_line": (lambda rd: _truncate(os.path.join(rd, VERDICTS)), "VERDICTS_PARTIAL"),
    "garbage_line": (lambda rd: _mutate_rows(os.path.join(rd, VERDICTS),
                                             lambda r: r + ["not json"]), "VERDICTS_MALFORMED"),
    "wrong_schema_version": (lambda rd: _mutate_rows(os.path.join(rd, VERDICTS),
                                                     lambda r: _set(r, 0, schema_version=2)),
                             "VERDICTS_MALFORMED"),
    "missing_key": (lambda rd: _mutate_rows(
        os.path.join(rd, VERDICTS),
        lambda r: [{k: v for k, v in r[0].items() if k != "verification"}] + r[1:]),
        "VERDICTS_MALFORMED"),
    "inconsistent_result": (lambda rd: _mutate_rows(os.path.join(rd, VERDICTS),
                                                    lambda r: _set(r, 0, verification="failed")),
                            "VERDICTS_MALFORMED"),
    "duplicate_connection": (lambda rd: _mutate_rows(os.path.join(rd, VERDICTS),
                                                     lambda r: r + [r[0]]), "VERDICTS_MALFORMED"),
    "foreign_run_id": (lambda rd: _mutate_rows(os.path.join(rd, VERDICTS),
                                               lambda r: _set(r, 1, run_id="another-run")),
                       "VERDICTS_FOREIGN_RUN"),
    "foreign_params": (lambda rd: _mutate_rows(os.path.join(rd, VERDICTS),
                                               lambda r: _set(r, 2, params_sha256="0" * 64)),
                       "VERDICTS_FOREIGN_RUN"),
    "declaration_malformed": (lambda rd: _edit_manifest(
        rd, lambda m: m["verdict_evidence"].update(schema_family="other")),
        "VERDICTS_DECLARATION_MALFORMED"),
    "declaration_removed": (lambda rd: _edit_manifest(rd, lambda m: m.pop("verdict_evidence")),
                            "VERDICTS_DECLARATION_MISSING"),
    # one row per Phase B attempt: rows must reconcile with the server's final counters
    "row_dropped": (lambda rd: _mutate_rows(os.path.join(rd, VERDICTS), lambda r: r[:-1]),
                    "VERDICTS_COUNT_MISMATCH"),
    "row_added": (lambda rd: _mutate_rows(
        os.path.join(rd, VERDICTS),
        lambda r: r + [dict(r[0], connection_id=r[0]["connection_id"] + 100000)]),
        "VERDICTS_COUNT_MISMATCH"),
}


def _truncate(path):
    with open(path, "rb") as f:
        data = f.read()
    with open(path, "wb") as f:
        f.write(data[:-7])


def _edit_manifest(rd, fn):
    path = os.path.join(rd, "manifest.json")
    with open(path) as f:
        manifest = json.load(f)
    fn(manifest)
    with open(path, "w") as f:
        json.dump(manifest, f, indent=2)


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_bad_verdict_evidence_is_rejected(runs, tmp_path, name):
    mutate, reason = MUTATIONS[name]
    rd = _copy(runs["stateful"]["dir"], tmp_path)
    mutate(rd)
    result = validate_run(rd, runs["stateful"]["cfg"].validator_expectations())
    assert (result["structured_status"], result["reason_code"]) == ("RUN_VOID", reason), result


# ------------------------------------------------------------------ old runs

def test_old_shape_run_without_declaration_validates_as_before(runs, tmp_path):
    """A run without the run-local declaration (every pre-F-03 run) is validated exactly
    as before: no verdict check, no new detail, same outcome."""
    rd = _copy(runs["stateful"]["dir"], tmp_path)
    _edit_manifest(rd, lambda m: m.pop("verdict_evidence"))
    os.remove(os.path.join(rd, VERDICTS))
    exp = dict(runs["stateful"]["cfg"].validator_expectations())
    exp.pop("verdict_evidence")
    result = validate_run(rd, exp)
    assert result["structured_status"] == "RUN_VALID", result
    assert not [d for d in result["details"]
                if isinstance(d, dict) and d.get("check") == "verdict_evidence"]


@pytest.mark.parametrize("rel", FROZEN_SPLIT_RUNS, ids=["stateful", "stateless", "repeat"])
def test_frozen_readiness_runs_keep_their_recorded_outcomes(rel):
    rd = os.path.join(PROJECT_ROOT, rel)
    if not os.path.isdir(rd):
        pytest.skip("frozen readiness-review run not present on this host")
    with open(os.path.join(rd, "run_status.json")) as f:
        recorded = json.load(f)
    research = validate_run(rd)
    assert (research["structured_status"], research["reason_code"]) == (
        recorded["validator_status"], recorded["validator_reason"])
    manifest = _manifest(rd)
    non_research = validate_run(rd, {
        "research_run": False, "base_t": 5000, "growth_model": "constant",
        "selector_mode": manifest["selector_mode"], "protocol_mode": "split",
        "experiment_type": "accumulation", "record_lists": "off",
        "legit_count": 3, "attack_count": 3})
    assert non_research["structured_status"] == "RUN_VALID", non_research
    recorded_nr = os.path.join(rd, "review_validator_non_research.json")
    if os.path.isfile(recorded_nr):
        with open(recorded_nr) as f:
            assert json.load(f)["details"] == non_research["details"]


# ------------------------------------------------------------------ F-12 reconciliation

def _edit_final_metrics(rd, **delta):
    import csv
    path = os.path.join(rd, "server_metrics.csv")
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        header, rows = reader.fieldnames, list(reader)
    for key, change in delta.items():
        rows[-1][key] = str(int(rows[-1][key]) + change)
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)


@pytest.mark.parametrize("mode", ["stateful", "stateless"])
def test_real_runs_reconcile_client_records_with_server_counters(runs, mode):
    result = validate_run(runs[mode]["dir"], runs[mode]["cfg"].validator_expectations())
    assert result["structured_status"] == "RUN_VALID", result
    recon = result["reconciliation"]
    assert recon["status"] == "passed", recon
    assert {i["identity"]: (i["client_records"], i["server_counter"])
            for i in recon["identities"]} == {
        "phase_b_attempts": (3, 3), "phase_b_successes": (3, 3), "phase_b_failures": (0, 0)}
    assert recon["verdict_digests"] == {"applicable": True, "valid_rows": 3,
                                        "client_redemptions": 3, "equal": True}


def _rebased_copy(run_dir, tmp_path):
    """A private copy whose recorded artifact paths name the copy's own files, so that
    its server_metrics.csv can be edited (13c refuses a recorded path that names a
    different file than the run directory holds)."""
    rd = _copy(run_dir, tmp_path)
    _edit_manifest(rd, lambda m: m["artifact_paths"].update(
        {k: v.replace(run_dir, rd) for k, v in m["artifact_paths"].items()
         if isinstance(v, str)}))
    return rd


def test_a_redemption_the_server_did_not_count_is_void(runs, tmp_path):
    """The server's counters and its verdict rows agree with each other (17c passes) but
    one client redemption has neither a server success nor a valid verdict row."""
    rd = _rebased_copy(runs["stateful"]["dir"], tmp_path)
    assert validate_run(rd, runs["stateful"]["cfg"].validator_expectations())[
        "structured_status"] == "RUN_VALID"
    _edit_final_metrics(rd, phase_b_attempts=-1, phase_b_successes=-1)
    _mutate_rows(os.path.join(rd, VERDICTS), lambda r: r[:-1])
    result = validate_run(rd, runs["stateful"]["cfg"].validator_expectations())
    assert (result["structured_status"], result["reason_code"]) == (
        "RUN_VOID", "CLIENT_SERVER_COUNT_MISMATCH"), result
    assert [r["reason_code"] for r in result["void_reasons"]] == [
        "CLIENT_SERVER_COUNT_MISMATCH", "CLIENT_VERDICT_MISMATCH"]


def test_a_valid_verdict_for_another_request_is_void(runs, tmp_path):
    """17c checks the rows' format, run and parameters, not which request they verify."""
    rd = _copy(runs["stateful"]["dir"], tmp_path)
    _mutate_rows(os.path.join(rd, VERDICTS), lambda r: _set(r, 0, handle_digest="f" * 16))
    result = validate_run(rd, runs["stateful"]["cfg"].validator_expectations())
    assert (result["structured_status"], result["reason_code"]) == (
        "RUN_VOID", "CLIENT_VERDICT_MISMATCH"), result


def test_the_reconciliation_uses_the_rows_17c_validated(runs, tmp_path):
    """17c splits the verdict file at "\\n" only, where a bare "\\r" is JSON whitespace; the
    reconciliation must use those rows, not a second read that splits them differently."""
    rd = _copy(runs["stateful"]["dir"], tmp_path)
    path = os.path.join(rd, VERDICTS)
    with open(path, "rb") as f:
        data = f.read()
    with open(path, "wb") as f:
        f.write(data.replace(b"{", b"{\r", 1))
    result = validate_run(rd, runs["stateful"]["cfg"].validator_expectations())
    assert result["structured_status"] == "RUN_VALID", result
    assert result["reconciliation"]["verdict_digests"] == {
        "applicable": True, "valid_rows": 3, "client_redemptions": 3, "equal": True}
