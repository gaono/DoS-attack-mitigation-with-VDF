"""F-12: the split validator reports every VOID reason, and reconciles the raw client
records with the server's summary counters.

- ``void_reasons`` lists every failed check in check order. Its first entry is the
  top-level result, so the verdict and the primary reason are exactly as before; the
  run is never VALID while any reason is listed.
- A check whose inputs come from a failed check is listed in ``checks_not_run``
  (blocked), and after the first VOID a check that raises is listed as an error,
  instead of crashing the validation or reporting a misleading secondary reason.
- Raw-vs-summary reconciliation (the last check; research and diagnostic runs alike):
  client redemptions == phase_b_successes, client Phase B connections ==
  phase_b_attempts, their difference == phase_b_failures, and, for runs with run-local
  verdict evidence, the redeemed requests are exactly the valid verdict rows. The
  report is in ``reconciliation``; a run whose final metrics carry no Phase B counters
  (synthetic fixtures) gets status not_applicable.

Synthetic run directories in tmp_path, except the runner test (one short real run,
host mode, 64-bit modulus) and the frozen-run test (read-only, skipped when absent).
"""

import contextlib
import csv
import io
import json
import os
import socket
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split import validate_split_run as vsr  # noqa: E402
from scripts.split.split_experiment_runner import RunConfig, run_experiment  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402
from tests.scripts.test_validator import (  # noqa: E402
    GRACEFUL_TERMINATION, _make_manifest, _write_research_run)

FROZEN_SPLIT_RUNS = [
    "experiments/results/misc/audit-runs/readiness-review-20261004T163908Z/pilot_vdf_20261004T165209Z/"
    "split-accumulation/stateful/pilot_vdf_20261004T165209Z_stateful",
    "experiments/results/misc/audit-runs/readiness-review-20261004T163908Z/pilot_vdf_20261004T165209Z/"
    "split-accumulation/stateless/pilot_vdf_20261004T165209Z_stateless",
    "experiments/results/misc/audit-runs/readiness-review-20261004T163908Z/"
    "pilot_vdf_20261004T165209Z_repeat/split-accumulation/stateful/"
    "pilot_vdf_20261004T165209Z_stateful_repeat",
    "experiments/results/misc/audit-runs/p1-remediation-20261004T182619Z/probes/20261004T211552Z-vdf/"
    "split-accumulation/stateful/probe_vdf_20261004T211552Z_stateful",
    "experiments/results/misc/audit-runs/p1-remediation-20261004T182619Z/probes/20261004T211552Z-vdf/"
    "split-accumulation/stateless/probe_vdf_20261004T211552Z_stateless",
]


def _codes(result):
    return [r["reason_code"] for r in result["void_reasons"]]


def _not_run(result):
    return {c["check"]: c["status"] for c in result["checks_not_run"]}


def _assert_primary_is_top_level(result):
    first = result["void_reasons"][0]
    assert (first["reason_code"], first["human_readable"], first["details"]) == (
        result["reason_code"], result["human_readable"], result["details"])


def _redeemed(n, open_ts=1.0):
    return [{"outcome": "completed_redeemed", "issue_ts_wall": float(i),
             "phase_b_open_ts": open_ts + i} for i in range(n)]


def _counters(attempts, successes, failures):
    return [{"phase_b_attempts": str(attempts), "phase_b_successes": str(successes),
             "phase_b_failures": str(failures)}]


# ------------------------------------------------------------------ every VOID reason

def test_every_void_reason_is_reported_in_check_order(tmp_path):
    d = str(tmp_path)
    _write_research_run(d, write_docker=False,
                        termination=dict(GRACEFUL_TERMINATION, graceful=False),
                        metrics_rows=[{"pending_expired": "1"}])
    result = vsr.validate_run(d)
    assert (result["structured_status"], result["reason_code"]) == (
        "RUN_VOID", "DOCKER_STATS_MISSING")
    assert _codes(result) == ["DOCKER_STATS_MISSING", "TERMINATION_NOT_GRACEFUL",
                              "EXPIRY_OBSERVED"]
    _assert_primary_is_top_level(result)


def _tampered_configuration_id(d):
    manifest = _make_manifest()
    manifest["configuration_id"] = "0" * 64
    _write_research_run(d, manifest=manifest)


SINGLE_DEFECTS = {
    "docker_stats_missing": (lambda d: _write_research_run(d, write_docker=False),
                             "DOCKER_STATS_MISSING"),
    "memory_confound": (lambda d: _write_research_run(d, metrics_rows=[{"start_list_len": "1"}]),
                        "CONNECTION_RECORD_MEMORY_CONFOUND"),
    "configuration_id": (_tampered_configuration_id, "CONFIGURATION_ID_MISMATCH"),
    "stream_missing": (lambda d: _write_research_run(d, write_streams=False),
                       "LIFECYCLE_RECORDS_MISSING"),
}


@pytest.mark.parametrize("name", sorted(SINGLE_DEFECTS))
def test_a_single_defect_gives_one_reason_equal_to_the_top_level(tmp_path, name):
    write, code = SINGLE_DEFECTS[name]
    write(str(tmp_path))
    result = vsr.validate_run(str(tmp_path))
    assert (result["structured_status"], result["reason_code"]) == ("RUN_VOID", code)
    assert _codes(result) == [code]
    _assert_primary_is_top_level(result)


def test_a_valid_run_lists_no_reason(tmp_path):
    _write_research_run(str(tmp_path))
    result = vsr.validate_run(str(tmp_path))
    assert result["structured_status"] == "RUN_VALID", result
    assert result["void_reasons"] == [] and result["checks_not_run"] == []
    assert result["reconciliation"]["status"] == "not_applicable"
    assert not [x for x in result["details"]
                if isinstance(x, dict) and x.get("check") == "raw_summary_reconciliation"]


def test_a_missing_input_without_a_void_is_a_validator_bug(tmp_path, monkeypatch):
    """The driver's invariant holds under python -O too (it is not an assert)."""
    _write_research_run(str(tmp_path))
    bogus = ("bogus", lambda run: None, ("no_such_fact",), (), None)
    monkeypatch.setattr(vsr, "_CHECKS", [bogus, *vsr._CHECKS])
    with pytest.raises(RuntimeError, match="validator bug"):
        vsr.validate_run(str(tmp_path))


# ------------------------------------------------------------------ dependent checks

def _garbage_legit(d):
    _write_research_run(d)
    with open(os.path.join(d, "legit_client.jsonl"), "w") as f:
        f.write("not json\n")


def _metrics_removed(d):
    _write_research_run(d)
    os.remove(os.path.join(d, "server_metrics.csv"))


def _foreign_artifact_path(d):
    other = os.path.join(d, "elsewhere")
    os.makedirs(other)
    with open(os.path.join(other, "server_metrics.csv"), "w") as f:
        f.write("different\n")
    manifest = _make_manifest(artifact_paths={
        "server_metrics_csv": os.path.join(other, "server_metrics.csv")})
    _write_research_run(d, manifest=manifest)


def _no_run_status(d):
    _write_research_run(d, write_run_status=False)


def _string_legit_count(d):
    _write_research_run(d, manifest=_make_manifest(legit_count="3"),
                        legit_records=_redeemed(0) + [
                            {"outcome": "completed_granted", "phase_b_open_ts": None}] * 3)


def _string_attacker_processes(d):
    _write_research_run(d, manifest=_make_manifest(
        client_config={"attacker_processes": "2", "attacker_strategy": "abandon"}))


def _int_params_sha(d):
    _write_research_run(d, manifest=_make_manifest(params_sha256=7))


DEPENDENT = {
    # name: (writer, expectations, reason codes, checks that must be listed as not run)
    "legit_garbage": (_garbage_legit, {}, ["MISSING_LEGIT_JSONL"],
                      {"count_reconciliation": "blocked", "handle_digest_correlation": "blocked",
                       "raw_summary_reconciliation": "blocked"}),
    "metrics_missing": (_metrics_removed, {}, ["SERVER_METRICS_MISSING"],
                        {"record_memory_confound": "blocked", "expiry": "blocked",
                         "raw_summary_reconciliation": "blocked"}),
    "artifact_path_mismatch": (_foreign_artifact_path, {}, ["LIFECYCLE_PATH_MISMATCH"],
                               {"server_metrics": "blocked", "legit_records": "blocked",
                                "lifecycle_records": "blocked"}),
    "run_status_missing": (_no_run_status, {}, ["TERMINATION_EVIDENCE_MISSING"],
                           {"termination_outcome": "blocked", "count_reconciliation": "blocked"}),
    "string_legit_count": (_string_legit_count, {"legit_count": 3}, ["LEGIT_COUNT_MISMATCH"],
                           {"legit_records": "error"}),
    "string_attacker_processes": (_string_attacker_processes, {"attacker_processes": 1},
                                  ["ATTACKER_CONFIG_MISMATCH"], {"attacker_records": "error"}),
    "int_params_sha256": (_int_params_sha, {}, ["INVALID_FIELD_FORMAT"], {}),
}


@pytest.mark.parametrize("name", sorted(DEPENDENT))
def test_dependent_checks_are_reported_not_run_instead_of_crashing(tmp_path, name):
    write, expectations, codes, not_run = DEPENDENT[name]
    write(str(tmp_path))
    result = vsr.validate_run(str(tmp_path), expectations)
    assert result["structured_status"] == "RUN_VOID"
    assert _codes(result) == codes, result["void_reasons"]
    _assert_primary_is_top_level(result)
    listed = _not_run(result)
    for check, status in not_run.items():
        assert listed.get(check) == status, (check, result["checks_not_run"])


def test_cli_prints_every_reason_and_keeps_its_exit_code(tmp_path, monkeypatch):
    d = str(tmp_path)
    _write_research_run(d, write_streams=False, write_docker=False, write_run_status=False)
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "argv", ["validate_split_run.py", d])
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
            pytest.raises(SystemExit) as stop:
        vsr.main()
    assert stop.value.code == 1
    result = json.loads(out.getvalue())
    codes = ["LIFECYCLE_RECORDS_MISSING", "DOCKER_STATS_MISSING", "TERMINATION_EVIDENCE_MISSING"]
    assert _codes(result) == codes
    for code in codes:
        assert code in err.getvalue()


# ------------------------------------------------------------------ reconciliation

def test_reconciliation_passes_when_the_records_agree(tmp_path):
    d = str(tmp_path)
    _write_research_run(d, legit_records=_redeemed(3), metrics_rows=_counters(3, 3, 0))
    for expectations in ({}, {"research_run": False}):
        result = vsr.validate_run(d, expectations)
        assert result["structured_status"] == "RUN_VALID", result
        recon = result["reconciliation"]
        assert recon["status"] == "passed"
        assert {i["identity"]: (i["client_records"], i["server_counter"])
                for i in recon["identities"]} == {
            "phase_b_attempts": (3, 3), "phase_b_successes": (3, 3), "phase_b_failures": (0, 0)}


def test_a_client_redemption_without_a_server_success_is_void(tmp_path):
    d = str(tmp_path)
    _write_research_run(d, legit_records=_redeemed(3), metrics_rows=_counters(3, 2, 1))
    result = vsr.validate_run(d)
    assert (result["structured_status"], result["reason_code"]) == (
        "RUN_VOID", "CLIENT_SERVER_COUNT_MISMATCH")
    assert {"identity": "phase_b_successes", "client_records": 3,
            "server_counter": 2} in result["details"]
    assert result["reconciliation"]["status"] == "failed"


def test_a_server_success_the_client_never_saw_is_void(tmp_path):
    d = str(tmp_path)
    legit = _redeemed(2) + [{"outcome": "network_timeout", "issue_ts_wall": 9.0,
                             "phase_b_open_ts": 9.5}]
    _write_research_run(d, legit_records=legit, metrics_rows=_counters(3, 3, 0))
    result = vsr.validate_run(d)
    assert result["reason_code"] == "CLIENT_SERVER_COUNT_MISMATCH"
    assert {"identity": "phase_b_successes", "client_records": 2,
            "server_counter": 3} in result["details"]


def test_a_phase_b_connection_the_server_never_counted_is_void(tmp_path):
    d = str(tmp_path)
    legit = _redeemed(2) + [{"outcome": "network_timeout", "issue_ts_wall": 9.0,
                             "phase_b_open_ts": 9.5}]
    _write_research_run(d, legit_records=legit, metrics_rows=_counters(2, 2, 0))
    result = vsr.validate_run(d)
    assert result["reason_code"] == "CLIENT_SERVER_COUNT_MISMATCH"
    failing = {x["identity"] for x in result["details"]}
    assert failing == {"phase_b_attempts", "phase_b_failures"}


def test_reconciliation_applies_to_diagnostic_runs_too(tmp_path):
    d = str(tmp_path)
    _write_research_run(d, legit_records=_redeemed(3), metrics_rows=_counters(3, 2, 1))
    result = vsr.validate_run(d, {"research_run": False})
    assert (result["structured_status"], result["reason_code"]) == (
        "RUN_VOID", "CLIENT_SERVER_COUNT_MISMATCH")


def test_the_reconciliation_never_displaces_an_earlier_reason(tmp_path):
    d = str(tmp_path)
    _write_research_run(d, write_docker=False, legit_records=_redeemed(3),
                        metrics_rows=_counters(3, 2, 1))
    result = vsr.validate_run(d)
    assert _codes(result) == ["DOCKER_STATS_MISSING", "CLIENT_SERVER_COUNT_MISMATCH"]
    assert result["reason_code"] == "DOCKER_STATS_MISSING"


# ------------------------------------------------------------------ real runs

def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_run_status_lists_every_void_reason(tmp_path):
    """A host-mode run has no container monitor, so it is VOID with DOCKER_STATS_MISSING;
    run_status.json lists the validator's reasons beside the primary one."""
    params = tmp_path / "params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    cfg = RunConfig({"experiment_type": "accumulation", "selector_mode": "stateless",
                     "fixed_t": 100, "max_pending": 100, "legit_count": 2, "legit_interval": 0,
                     "legit_jitter": 0, "attack_count": 1, "attack_interval": 0,
                     "warmup_secs": 0, "grace_secs": 1, "server_port": _free_port(),
                     "pending_ttl": 900, "metrics_interval": 1, "drain_timeout": 5,
                     "max_conn": 0, "wall_clock_timeout": 120, "params_file": str(params),
                     "result_base": str(tmp_path), "run_id": "f12_host"},
                    repo_root=PROJECT_ROOT)
    status = run_experiment(cfg, log_fn=lambda _m: None)
    assert status["execution_outcome"] == "EXECUTION_SUCCEEDED", status
    assert (status["validator_status"], status["validator_reason"]) == (
        "RUN_VOID", "DOCKER_STATS_MISSING")
    assert [r["reason_code"] for r in status["validator_void_reasons"]] == [
        "DOCKER_STATS_MISSING"]
    with open(os.path.join(cfg.result_dir, "run_status.json")) as f:
        assert json.load(f)["validator_void_reasons"] == status["validator_void_reasons"]


@pytest.mark.parametrize("rel", FROZEN_SPLIT_RUNS,
                         ids=["stateful", "stateless", "repeat", "p1_stateful", "p1_stateless"])
def test_frozen_split_runs_keep_their_outcome_and_reconcile(rel):
    rd = os.path.join(PROJECT_ROOT, rel)
    if not os.path.isdir(rd):
        pytest.skip("frozen split run not present on this host")
    with open(os.path.join(rd, "manifest.json")) as f:
        manifest = json.load(f)
    research = vsr.validate_run(rd)
    assert (research["structured_status"], research["reason_code"]) == (
        "RUN_VOID", "DOCKER_STATS_MISSING")
    assert research["details"] == [{"artifact": "docker_stats_csv",
                                    "path": os.path.join(rd, "docker-stats.csv")}]
    assert _codes(research) == ["DOCKER_STATS_MISSING"]
    assert research["reconciliation"]["status"] == "passed"
    expectations = {"research_run": False, "base_t": 5000, "growth_model": "constant",
                    "selector_mode": manifest["selector_mode"], "protocol_mode": "split",
                    "experiment_type": "accumulation", "record_lists": "off",
                    "legit_count": 3, "attack_count": 3}
    if "verdict_evidence" in manifest:
        expectations["verdict_evidence"] = True
    diagnostic = vsr.validate_run(rd, expectations)
    assert diagnostic["structured_status"] == "RUN_VALID", diagnostic
    assert diagnostic["void_reasons"] == [] and diagnostic["checks_not_run"] == []
    recon = diagnostic["reconciliation"]
    assert recon["status"] == "passed"
    assert recon["verdict_digests"]["applicable"] == ("verdict_evidence" in manifest)
