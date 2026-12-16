"""Campaign fixes, stage 7 (F-03; owner 2026-11-07): a persistent PoW pool returns the first valid
solution at once and drains the other workers of the job in a background thread (both backends);
the smallest-nonce rule (D-M2) is dropped; the next solve, close() and the client (PowArm.settle,
before its end-of-run worker records) join the drain; time to the first solution stays recorded
(backend_metrics.time_to_first_solution_s, the validator's F-04 check)."""

import inspect
import multiprocessing
import pathlib
import sys
import time

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
for _path in (PROJECT_ROOT, PROJECT_ROOT / "experiments" / "seed" / "validation",
              PROJECT_ROOT / "experiments" / "seed" / "lib"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from src.pow.backends.base import ChallengeContext  # noqa: E402
from src.pow.backends.hashcash.backend import (  # noqa: E402
    HashcashBackend, HashcashWork, target_from_expected_hashes)
from src.split_client import client as split_client  # noqa: E402
from src.split_client.solvers import pow_common  # noqa: E402

import validate_seed_run as vsr  # noqa: E402

WORK = HashcashWork(20_000, target_from_expected_hashes(20_000))


def ctx(i):
    return ChallengeContext(handle="A" * 166, challenge_id=i.to_bytes(16, "big"),
                            work_param=5000, challenge_payload=b"")


@pytest.mark.parametrize("k", (1, 4))
def test_repeated_solves_return_the_first_solution_and_keep_the_pool_whole(k):
    b = HashcashBackend(workers=k, solver_lifecycle="persistent")
    b.start()
    rows = []
    try:
        for i in range(25):
            r = b.solve(ctx(i), WORK, workers=k, deadline_monotonic=time.monotonic() + 30)
            assert r.outcome == "solved", r.backend_metrics
            rows.append(r)
        last = b.wait_drained()
        summary = b.lifecycle_summary()
    finally:
        b.close()
    for r in rows:
        m = r.backend_metrics
        assert m["winner_rule"] == "first-arrived" and m["worker_failures"] == 0
        assert 0 <= m["workers_pending_at_return"] <= k - 1
        assert len(m["hashes_attempted_per_worker"]) == k
        assert sum(m["hashes_attempted_per_worker"]) == r.attempts_total
        # F-04 still holds: the first solution's time, within the solve wall
        row = {"solve_wall_s": r.solve_wall_s, "backend_metrics": m}
        assert vsr._ttf_problem(row) is None
    pending = [r for r in rows if r.backend_metrics["workers_pending_at_return"]]
    assert summary["background_drains_total"] == len(pending)
    assert summary["background_drain_missing_total"] == 0 and summary["pool_degraded"] is False
    for prev, nxt in zip(rows, rows[1:]):
        if prev.backend_metrics["workers_pending_at_return"]:
            drain = nxt.backend_metrics["previous_job_drain"]
            assert drain["job_id"] == prev.backend_metrics["job_id"]
            assert drain["workers_missing"] == [] and drain["error"] is None
        else:
            assert nxt.backend_metrics["previous_job_drain"] is None
    if rows[-1].backend_metrics["workers_pending_at_return"]:
        assert last is not None and last["job_id"] == rows[-1].backend_metrics["job_id"]
    assert multiprocessing.active_children() == []


def test_wait_drained_without_a_drain_is_none():
    b = HashcashBackend(workers=2, solver_lifecycle="persistent")
    b.start()
    try:
        assert b.wait_drained() is None
    finally:
        b.close()


def test_the_pow_arm_settles_its_backend():
    class Backend:
        name = "fake"
        calls = 0

        def wait_drained(self):
            Backend.calls += 1
            return {"job_id": 7}

    arm = pow_common.PowArm.__new__(pow_common.PowArm)
    arm.backend = Backend()
    assert arm.settle() == {"job_id": 7} and Backend.calls == 1
    arm.backend = object()                          # a backend without a drain
    assert arm.settle() is None


def test_the_client_settles_before_its_end_records():
    src = inspect.getsource(split_client.main)
    assert src.index("settle()") < src.index('affinity_record(arm, "end")')


def test_the_validator_no_longer_cites_the_smallest_nonce():
    doc = vsr.check_rows.__doc__
    assert "D-M2" not in doc and "first to arrive" in doc
