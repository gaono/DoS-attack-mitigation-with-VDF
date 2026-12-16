"""OPEN-7b (owner, 2026-11-08): F-03 is kept (a persistent pool returns the first valid solution
at once and drains the other workers in the background), and the attempt count recorded for a
solve covers every worker: each drained worker reports its attempts up to its stop, and
complete_counts (the client calls it after its Phase B) merges them into attempts_total and the
per-worker lists, for both backends. The solve's return, and so the Phase B submission, is not
delayed by it."""

import dataclasses
import inspect
import multiprocessing
import time

import pytest

from src.pow.backends.base import ChallengeContext, SolveResult
from src.pow.backends.hashcash import backend as hc
from src.pow.backends.hashcash.backend import (
    HashcashBackend, HashcashWork, target_from_expected_hashes)
from src.split_client import client as split_client
from src.split_client.solvers import pow_common

CTX = ChallengeContext(handle="A" * 166, challenge_id=b"\x07" * 16, work_param=5000,
                       challenge_payload=b"")
WORK4 = HashcashWork(intended_expected_hashes=4, target=target_from_expected_hashes(4))


class _Zero:
    def digest(self):
        return b"\x00" * 32


class _Never:
    def digest(self):
        return b"\xff" * 32


class _Scripted:
    """hash_fn: nonce 0 wins after ``win_s``; every other hash sleeps ``other_s``, never wins."""

    def __init__(self, win_s, other_s):
        self.win_s, self.other_s = win_s, other_s

    def __call__(self, preimage):
        if len(preimage) != hc.INNER_HASH_PREIMAGE_BYTES:
            return hc.hashlib.sha256(preimage)
        if int.from_bytes(preimage[32:], "big") == 0:
            time.sleep(self.win_s)
            return _Zero()
        time.sleep(self.other_s)
        return _Never()


def scripted_backend(workers, win_s=0.2, other_s=0.05):
    b = HashcashBackend(hash_fn=_Scripted(win_s, other_s), workers=workers, nonce_start=0,
                        batch_size=1, solver_lifecycle="persistent")
    b.start()
    return b


def test_the_first_solution_returns_at_once_and_the_counts_complete_after():
    b = scripted_backend(2, win_s=0.2, other_s=0.05)
    try:
        r = b.solve(CTX, WORK4, workers=2, deadline_monotonic=time.monotonic() + 10)
        m = r.backend_metrics
        assert r.outcome == "solved" and m["winner_worker"] == 0
        assert r.solve_wall_s < 0.5                        # F-03: no wait for worker 1
        assert m["workers_pending_at_return"] == 1 and m["attempts_complete"] is False
        assert m["hashes_attempted_per_worker"][1] == 0     # worker 1 still draining
        full = b.complete_counts(r)
        fm = full.backend_metrics
        assert fm["attempts_complete"] is True
        assert fm["hashes_attempted_per_worker"][0] == m["hashes_attempted_per_worker"][0]
        assert fm["hashes_attempted_per_worker"][1] >= 1    # its hashes up to its stop
        assert full.attempts_total == sum(fm["hashes_attempted_per_worker"])
        assert fm["drained_attempts"] == fm["hashes_attempted_per_worker"][1]
        # nothing but the counts changes; F-03's timings are the return's
        assert (full.solution_payload, full.solve_wall_s, full.outcome) == (
            r.solution_payload, r.solve_wall_s, r.outcome)
        assert fm["time_to_first_solution_s"] == m["time_to_first_solution_s"]
        assert b.complete_counts(full) is full               # idempotent
    finally:
        b.close()
    assert multiprocessing.active_children() == []


def test_a_solve_without_pending_workers_is_already_complete():
    b = scripted_backend(1)
    try:
        r = b.solve(CTX, WORK4, workers=1, deadline_monotonic=time.monotonic() + 10)
        assert r.backend_metrics["attempts_complete"] is True
        assert b.complete_counts(r) is r
    finally:
        b.close()


def test_counts_of_another_job_are_never_merged():
    b = scripted_backend(2)
    try:
        r1 = b.solve(CTX, WORK4, workers=2, deadline_monotonic=time.monotonic() + 10)
        r2 = b.solve(CTX, WORK4, workers=2, deadline_monotonic=time.monotonic() + 10)
        assert b.complete_counts(r1) is r1                 # the last drain is r2's job
        assert b.complete_counts(r2).backend_metrics["attempts_complete"] is True
    finally:
        b.close()


@pytest.mark.parametrize("k", (2, 4))
def test_real_hashing_counts_every_worker(k):
    """Real SHA-256, H = 20,000: the merged count is at least the expected hashes on average
    and every worker hashed (each reported up to its stop)."""
    work = HashcashWork(20_000, target_from_expected_hashes(20_000))
    b = HashcashBackend(workers=k, solver_lifecycle="persistent")
    b.start()
    totals = []
    try:
        for i in range(20):
            ctx = dataclasses.replace(CTX, challenge_id=i.to_bytes(16, "big"))
            r = b.complete_counts(b.solve(ctx, work, workers=k,
                                          deadline_monotonic=time.monotonic() + 30))
            m = r.backend_metrics
            assert r.outcome == "solved" and m["attempts_complete"] is True
            assert r.attempts_total == sum(m["hashes_attempted_per_worker"])
            assert all(n > 0 for n in m["hashes_attempted_per_worker"])
            totals.append(r.attempts_total)
    finally:
        b.close()
    assert sum(totals) / len(totals) > 0.5 * 20_000


def test_the_equix_backend_merges_every_count_list():
    from src.pow.backends.equix import backend as eq
    src = inspect.getsource(eq.EquixBackend.complete_counts)
    assert eq.DRAIN_COUNT_KEYS == ("nonces_tried", "solutions_examined", "native_solves",
                                   "native_zero_returns")
    assert 'attempts_total=merged["solutions_examined"]' in src
    assert "counts_per_worker" in inspect.getsource(eq.EquixBackend._drain_job)


def test_the_pow_arm_and_the_client_complete_the_row_after_phase_b():
    class Backend:
        def complete_counts(self, solve):
            return dataclasses.replace(solve, attempts_total=9)
    arm = pow_common.PowArm.__new__(pow_common.PowArm)
    arm.backend = Backend()
    solve = SolveResult(solution_payload=b"x", outcome="solved", solve_wall_s=0.1,
                        solve_cpu_s=None, workers=2, attempts_total=3,
                        backend_metrics={"attempt_unit": "sha256-hash"})
    assert arm.complete_solve(solve).attempts_total == 9
    arm.backend = object()
    assert arm.complete_solve(solve) is solve
    src = inspect.getsource(split_client.do_one_request)
    # the merge comes after the Phase B and after the row's timestamps (the finally block)
    assert src.index('result["phase_b_close_ts"]') < src.index("_complete_attempts(arm, solved")
    assert src.index('result["total_duration_s"]') < src.index("_complete_attempts(arm, solved")


def test_the_client_row_gets_the_completed_counts():
    row = {"attempts_total": 3, "backend_metrics": {"attempt_unit": "sha256-hash"}}

    class Arm:
        def complete_solve(self, solve):
            return dataclasses.replace(solve, attempts_total=7, backend_metrics={
                "attempt_unit": "sha256-hash", "attempts_complete": True})
    solve = SolveResult(solution_payload=b"x", outcome="solved", solve_wall_s=0.1,
                        solve_cpu_s=None, workers=2, attempts_total=3,
                        backend_metrics={"attempt_unit": "sha256-hash"})
    split_client._complete_attempts(Arm(), solve, row)
    assert row["attempts_total"] == 7 and row["hashes_attempted_total"] == 7
    assert row["backend_metrics"]["attempts_complete"] is True


def test_the_equix_backend_completes_its_counts_at_runtime():
    """Equi-X with the fake native library: worker 0 finds a solution at 0.2 s and is returned at
    once; worker 1 (blocked in a 1-s native call) is drained, and its counts complete the row."""
    from tests.pow.backends import test_pow_equix as tpe
    if not tpe.LINUX:
        pytest.skip("process tests need Linux fork (plan 21.13)")
    b = tpe.started(workers="2", fake_config={"solve_scripts_by_worker": (
        "sleep-then-one:200", "sleep-then-one:1000")})
    try:
        r = b.solve(tpe.CTX, tpe.EquixWork(1, 1), workers=2,
                    deadline_monotonic=time.monotonic() + 10)
        m = r.backend_metrics
        assert r.outcome == "solved" and m["winner_worker"] == 0
        assert r.solve_wall_s < 1.0 and m["workers_pending_at_return"] == 1
        full = b.complete_counts(r)
        fm = full.backend_metrics
        assert fm["attempts_complete"] is True and fm["solutions_examined_per_worker"][1] >= 1
        for key in ("nonces_tried", "solutions_examined", "native_solves"):
            assert fm[key] == sum(fm[f"{key}_per_worker"]), key
        assert full.attempts_total == fm["solutions_examined"] > r.attempts_total
        assert (full.solution_payload, full.solve_wall_s) == (r.solution_payload, r.solve_wall_s)
    finally:
        b.close()


def test_the_split_client_process_records_every_workers_attempts(tmp_path):
    """End to end: the real split client process (``src.split_client.client``, the SEED
    campaign's PoW client, seed_arms.py:331) against a real PoW server process, a persistent pool
    of 4 workers. Every redeemed row whose solve returned with workers still draining carries
    their counts: attempts_complete, the per-worker hashes summing to attempts_total and
    hashes_attempted_total (the validators' N9 / V-08 identity), and the drained hashes."""
    import hashlib
    import json
    import os
    import subprocess
    import sys
    from src.pow.calibration import canonical_json
    from tests.pow.conftest import (
        PROJECT_ROOT, launch_pow_server_subprocess, make_hashcash_record_dict,
        stop_pow_server_subprocess, write_record)
    # c_vdf x r_hash x W (5000) = 2 x 10^5 expected hashes: a solve takes tens of ms at k = 4,
    # so the other workers are mostly still hashing when the first solution returns
    rec = make_hashcash_record_dict(calibration_id="open7b-e2e", r_hash="1000000",
                                    c_vdf="0.00004")
    without = {k: v for k, v in rec.items() if k != "integrity_sha256"}
    rec["integrity_sha256"] = hashlib.sha256(canonical_json(without)).hexdigest()
    record = write_record(tmp_path, rec, name="open7b.json")
    # a constant W = 5000 (the default growth model raises W after every request)
    port, server = launch_pow_server_subprocess(
        tmp_path, record, extra_args=["--growth-model", "constant", "--randomness", "0",
                                      "--base-t", "5000"])
    try:
        env = {k: v for k, v in os.environ.items() if k != "VDF_TRACE_FILE"}
        env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.run(
            [sys.executable, "-m", "src.split_client.client", "--arm", "hashcash",
             "--calibration-file", record, "--allow-test-calibration", "-t", "127.0.0.1",
             "-p", str(port), "--count", "12", "--interval", "0", "--solver-workers", "4",
             "--solver-lifecycle", "persistent", "--solve-timeout", "60"],
            capture_output=True, text=True, cwd=PROJECT_ROOT, env=env, timeout=300)
    finally:
        stop_pow_server_subprocess(server)
    assert proc.returncode == 0, proc.stderr[-3000:]
    rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    redeemed = [r for r in rows if r["outcome"] == "completed_redeemed"]
    assert len(redeemed) == 12, [(r["request_id"], r["outcome"], r["work_param"]) for r in rows
                                 if r["outcome"] != "completed_redeemed"]
    assert {r["work_param"] for r in redeemed} == {5000}
    drained = [r for r in redeemed if r["backend_metrics"]["workers_pending_at_return"]]
    assert drained, "no solve returned with a worker still draining"
    for r in redeemed:
        m = r["backend_metrics"]
        assert m["attempts_complete"] is True, m
        assert "attempts_complete_error" not in r
        assert sum(m["hashes_attempted_per_worker"]) == r["attempts_total"] \
            == r["hashes_attempted_total"]
        # a worker stopped before its first batch legitimately reports 0 hashes
        assert len(m["hashes_attempted_per_worker"]) == 4
    for r in drained:
        assert r["backend_metrics"]["drained_attempts"] >= 0
        # the row's times are the return's (F-03): the submission was not delayed
        assert r["phase_b_open_ts"] >= r["solve_end_ts"]
    # not vacuous: the drained workers' hashes reached the rows
    assert any(r["backend_metrics"]["drained_attempts"] >= 1 for r in drained)
