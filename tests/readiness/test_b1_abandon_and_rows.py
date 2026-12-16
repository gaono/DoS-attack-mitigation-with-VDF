"""B1 (batch item W4, D4): --abandon-at-token-expiry in the unified split client, both arms.

With the flag (default off) the solve deadline is min(issue + --solve-timeout, the token's expiry
(ts_bucket + 3) x --token-epoch-s), the wall time at which both servers stop accepting the token.
It is enforced by each arm's existing deadline machinery (the VDF worker process is killed, the PoW
backend stops its workers); the eval and proof code is not touched. Every row gains the additive
fields token_ts_bucket, deadline_kind, token_expiry_ts_wall and abandon_at_token_expiry;
schema_version stays 1, and v10 validation and aggregation are unchanged on rows with and without
them (owner condition 1).

Every client runs as a subprocess against a real server subprocess (tests/pow/conftest.py).
"""
import hashlib
import json
import os
import subprocess
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
EXPERIMENT_TESTS = os.path.join(PROJECT_ROOT, "tests", "experiments")
if EXPERIMENT_TESTS not in sys.path:
    sys.path.insert(0, EXPERIMENT_TESTS)

from src.pow.calibration import canonical_json  # noqa: E402
from tests.pow.conftest import (  # noqa: E402
    launch_pow_server_subprocess,
    launch_vdf_stateless_server,
    make_hashcash_record_dict,
    stop_pow_server_subprocess,
    write_record,
)
import test_seed_validator as tsv  # noqa: E402  (also puts experiments/seed/{lib,validation} on the path)
import aggregate_campaign as agg  # noqa: E402

NEW_FIELDS = ("token_ts_bucket", "deadline_kind", "token_expiry_ts_wall", "abandon_at_token_expiry")
# the VDF solve at 40,000,000 squarings on the helper's 64-bit modulus, and the PoW solve with the
# slow record below, both take far longer than a token's life at epoch 1 s ((2, 3] s)
VDF_SLOW = ["--growth-model", "constant", "--base-t", "40000000"]


@pytest.fixture(autouse=True)
def _restore_validator_paths(monkeypatch):
    """make_run points the validator at a scratch calibration set: restore its defaults."""
    monkeypatch.setattr(tsv.vsr, "CALIBRATION_ROOT", tsv.DEFAULT_CALIBRATION_ROOT)
    monkeypatch.setattr(tsv.vsr, "CAMPAIGN_MANIFEST_PATH", tsv.DEFAULT_CAMPAIGN_MANIFEST_PATH)


def _env():
    env = {k: v for k, v in os.environ.items() if k != "VDF_TRACE_FILE"}
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _client(args, timeout=120):
    proc = subprocess.run([sys.executable, "-m", "src.split_client.client"] + [str(a) for a in args],
                          capture_output=True, text=True, cwd=PROJECT_ROOT, env=_env(),
                          timeout=timeout)
    rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    return proc, rows


def _record(tmp_path, *, c_vdf, r_hash, name):
    rec = make_hashcash_record_dict(calibration_id=f"b1-{name}", r_hash=r_hash, c_vdf=c_vdf)
    without = {k: v for k, v in rec.items() if k != "integrity_sha256"}
    rec["integrity_sha256"] = hashlib.sha256(canonical_json(without)).hexdigest()
    return write_record(tmp_path, rec, name=f"{name}.json")


@pytest.fixture
def server(tmp_path):
    """server(arm, *, epoch, slow) -> the client arguments that reach it."""
    started = []

    def start(arm, *, epoch=None, slow=True):
        extra = ["--epoch-duration", str(epoch)] if epoch is not None else []
        if arm == "vdf":
            port, proc = launch_vdf_stateless_server(tmp_path, extra_args=(VDF_SLOW if slow else []) + extra)
            started.append(("vdf", proc))
            return ["--arm", "vdf", "-t", "127.0.0.1", "-p", port]
        # A Hashcash solve time is about exponential: the slow record's mean (5 x 10^12 expected
        # hashes at W = 5000) makes a solve inside a 3-s token life a ~1e-5 event.
        record = (_record(tmp_path, c_vdf="1", r_hash="1000000000", name="slow") if slow
                  else _record(tmp_path, c_vdf="0.0000000032", r_hash="1000000", name="fast"))
        port, proc = launch_pow_server_subprocess(tmp_path, record, extra_args=extra)
        started.append(("pow", proc))
        return ["--arm", "hashcash", "--calibration-file", record, "--allow-test-calibration",
                "-t", "127.0.0.1", "-p", port]
    yield start
    for kind, proc in started:
        if kind == "pow":
            stop_pow_server_subprocess(proc)
        else:
            proc.terminate()
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()


ARMS = ["vdf", "pow"]


@pytest.mark.parametrize("arm", ARMS)
def test_the_solve_is_abandoned_at_the_tokens_expiry(server, arm):
    target = server(arm, epoch=1)
    proc, rows = _client(target + ["--count", 1, "--solve-timeout", 60,
                                   "--abandon-at-token-expiry", "--token-epoch-s", 1])
    assert proc.returncode == 0, proc.stderr
    (row,) = rows
    assert row["outcome"] == "abandoned_deadline" and row["censoring_class"] == "deadline_censored"
    assert row["deadline_kind"] == "token_expiry" and row["abandon_at_token_expiry"] is True
    assert type(row["token_ts_bucket"]) is int
    assert row["token_expiry_ts_wall"] == (row["token_ts_bucket"] + 3) * 1
    # it gave up at the expiry, not at the 60-s solve timeout
    assert row["token_expiry_ts_wall"] - 0.3 <= row["terminal_ts_wall"] <= row["token_expiry_ts_wall"] + 1.5
    assert row["total_duration_s"] < 5


@pytest.mark.parametrize("arm", ARMS)
def test_by_default_only_the_solve_timeout_ends_a_solve(server, arm):
    target = server(arm, epoch=1)
    proc, rows = _client(target + ["--count", 1, "--solve-timeout", 4.5])
    assert proc.returncode == 0, proc.stderr
    (row,) = rows
    assert row["outcome"] == "abandoned_deadline"
    assert row["deadline_kind"] == "solve_timeout" and row["abandon_at_token_expiry"] is False
    assert row["token_expiry_ts_wall"] is None and type(row["token_ts_bucket"]) is int
    # the token died after at most 3 s; the client kept solving until its 4.5-s timeout
    assert row["total_duration_s"] >= 4.5


@pytest.mark.parametrize("arm", ARMS)
def test_the_deadline_is_the_earlier_of_the_two(server, arm):
    target = server(arm, epoch=600)
    proc, rows = _client(target + ["--count", 1, "--solve-timeout", 0.3,
                                   "--abandon-at-token-expiry", "--token-epoch-s", 600])
    assert proc.returncode == 0, proc.stderr
    (row,) = rows
    assert row["outcome"] == "abandoned_deadline" and row["deadline_kind"] == "solve_timeout"
    assert row["abandon_at_token_expiry"] is True
    assert row["token_expiry_ts_wall"] == (row["token_ts_bucket"] + 3) * 600


@pytest.mark.parametrize("extra,message", [
    (["--abandon-at-token-expiry"], "--abandon-at-token-expiry needs --token-epoch-s"),
    (["--abandon-at-token-expiry", "--token-epoch-s", 5, "--split-abandon"],
     "--abandon-at-token-expiry needs a solving client, not --split-abandon"),
    (["--token-epoch-s", 5], "--token-epoch-s applies to --abandon-at-token-expiry only"),
])
def test_the_flag_needs_the_epoch_and_a_solving_client(extra, message):
    proc, rows = _client(["--arm", "vdf", "-t", "127.0.0.1", "-p", 9, "--count", 1] + extra)
    assert proc.returncode == 2 and rows == []
    assert message in proc.stderr


@pytest.mark.parametrize("arm", ARMS)
def test_every_row_carries_the_new_fields_and_schema_version_stays_one(server, arm):
    target = server(arm, slow=False)
    proc, rows = _client(target + ["--count", 2])
    assert proc.returncode == 0, proc.stderr
    assert [r["outcome"] for r in rows] == ["completed_redeemed"] * 2
    for r in rows:
        assert r["schema_family"] == "split-client" and r["schema_version"] == 1
        assert all(key in r for key in NEW_FIELDS)
        assert type(r["token_ts_bucket"]) is int
        # both servers' default epoch is 1,200 s: the bucket of the issue time (or the one before)
        assert int(r["issue_ts_wall"]) // 1200 - r["token_ts_bucket"] in (0, 1)
        assert (r["deadline_kind"], r["token_expiry_ts_wall"], r["abandon_at_token_expiry"]) == \
            ("solve_timeout", None, False)


# --------------------------------------------------------------------------- owner condition 1: v10

def _validate_and_aggregate(rd, arm):
    out = tsv.vsr.validate(str(rd), "attack")
    m = tsv.vsr.read_manifest(str(rd / "run_manifest.txt"))
    values = agg.run_values(str(rd), m, out, "vdf" if arm == "vdf" else "pow")
    agg.check_pooled(str(rd), out, values)
    return out, values


@pytest.mark.parametrize("arm", ["vdf", "hashcash", "equix"])
def test_v10_validation_and_aggregation_are_unchanged_on_rows_with_the_new_fields(tmp_path, arm):
    rd = tsv.make_run(tmp_path, arm)
    before = _validate_and_aggregate(rd, arm)
    assert before[0]["structured_status"] == "RUN_VALID", before[0]["void_reasons"]
    for path in sorted((rd / "clients").glob("*.jsonl")):
        rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        for r in rows:
            challenged = bool(r.get("handle_digest"))
            r.update(token_ts_bucket=1_491_083 if challenged else None,
                     deadline_kind="solve_timeout" if challenged else None,
                     token_expiry_ts_wall=None, abandon_at_token_expiry=False)
        path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    after = _validate_and_aggregate(rd, arm)
    assert after == before
