"""Phase 1: Hashcash primitive, work mapping, worker model and lifecycle."""

import contextlib
import multiprocessing
import os
import signal
import threading
import time

import pytest

from src.pow.backends.base import ChallengeContext, NO_OPTIONS
from src.pow.backends.hashcash import backend as hc
from src.pow.backends.hashcash.backend import (
    HashcashBackend,
    HashcashCalibration,
    HashcashWork,
    NONCE_BYTES,
    NONCE_MAX,
    derive_seed,
    exact_geometric_median,
    expected_hashes_from_work,
    probe_hash_rate,
    target_from_expected_hashes,
    target_to_hex,
)
from src.pow.backends.base import BackendLifecycleError, BackendOptionError, CalibrationError

_HASH_SPACE = 2 ** 256
_CTX = ChallengeContext(handle="A" * 166, challenge_id=b"\x11" * 16,
                        work_param=5000, challenge_payload=b"")


# --- fakes -------------------------------------------------------------------

class _NeverDigest:
    def digest(self):
        return b"\xff" * 32


def _never_hash(_preimage):
    return _NeverDigest()


class _FakeCancel:
    """Plain cancellation object exposing only ``is_set()``.

    ``set_after`` makes it report set once that many monotonic seconds have
    elapsed since construction, so a solve can be cancelled mid-flight without
    starting a timer thread (a per-challenge solve must never fork from a
    multi-threaded test process, plan F-18).
    """

    def __init__(self, flag=False, set_after=None):
        self._flag = flag
        self._set_after = set_after
        self._t0 = time.monotonic()

    def set(self):
        self._flag = True

    def is_set(self):
        if self._set_after is not None and time.monotonic() - self._t0 >= self._set_after:
            self._flag = True
        return self._flag


class _WatchdogExpired(BaseException):
    """Raised by the SIGALRM watchdog; a BaseException so no boundary swallows it."""


@contextlib.contextmanager
def _main_thread_watchdog(seconds):
    """Bound a test body to ``seconds`` without creating a thread.

    Replaces the earlier watchdog *thread* (which made every fork inside the
    body a fork from a multi-threaded process). Runs only on the main thread;
    restores the previous SIGALRM disposition and cancels the timer.
    """
    def _expired(_signum, _frame):
        raise _WatchdogExpired(f"test exceeded its {seconds}s watchdog")

    prev = signal.signal(signal.SIGALRM, _expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, prev)


# --- identity ----------------------------------------------------------------

def test_identity_and_limits():
    b = HashcashBackend()
    assert b.name == "hashcash-sha256"
    assert b.wire_id == 1
    assert b.challenge_payload_max_bytes == 0
    assert b.solution_max_bytes == 8
    assert hc.INNER_HASH_PREIMAGE_BYTES == 40


def test_seed_deterministic_and_domain_separated():
    s1 = derive_seed(hc.hashlib.sha256, "A" * 166, b"\x11" * 16)
    s2 = derive_seed(hc.hashlib.sha256, "A" * 166, b"\x11" * 16)
    assert s1 == s2 and len(s1) == 32
    s3 = derive_seed(hc.hashlib.sha256, "B" * 166, b"\x11" * 16)
    assert s3 != s1
    s4 = derive_seed(hc.hashlib.sha256, "A" * 166, b"\x22" * 16)
    assert s4 != s1


# --- work mapping ------------------------------------------------------------

def test_target_continuous_and_bounds():
    assert target_from_expected_hashes(3) == _HASH_SPACE // 3
    assert target_from_expected_hashes(3) != 2 ** 254  # not a power of two
    assert target_from_expected_hashes(1) == _HASH_SPACE  # sentinel
    with pytest.raises(ValueError):
        target_from_expected_hashes(0)


def test_target_hex_variable_width_roundtrip():
    sentinel = target_to_hex(_HASH_SPACE)
    assert sentinel == "1" + "0" * 64
    assert len(sentinel) == 65
    for h in (2, 3, 1000, 61278):
        t = target_from_expected_hashes(h)
        s = target_to_hex(t)
        assert s == s.lower() and not s.startswith("0x")
        assert int(s, 16) == t
        assert 1 <= len(s) <= 65


def test_work_params_round_half_up_and_floor():
    cal = HashcashCalibration(r_hash_per_s="2", c_vdf_s_per_squaring="0.25",
                              inner_hash_preimage_bytes=40)
    b = HashcashBackend()
    # x = W * 0.25 * 2 = W/2. W=5 -> 2.5 -> round half up -> 3? 2.5 rounds up to 3
    w = b.work_params(5, cal)
    assert w.intended_expected_hashes == 3
    # W=4 -> x=2.0 -> 2
    assert b.work_params(4, cal).intended_expected_hashes == 2
    # tiny rate -> H >= 1
    cal2 = HashcashCalibration(r_hash_per_s="0.0000001", c_vdf_s_per_squaring="0.0000001",
                               inner_hash_preimage_bytes=40)
    assert b.work_params(1, cal2).intended_expected_hashes == 1


def test_intended_vs_effective_expected_hashes():
    b = HashcashBackend()
    cal = HashcashCalibration(r_hash_per_s="1000000", c_vdf_s_per_squaring="0.0000096",
                              inner_hash_preimage_bytes=40)
    w = b.work_params(5000, cal)
    eff = expected_hashes_from_work(w)
    # effective differs slightly from intended due to integer floor
    assert abs(float(eff) - w.intended_expected_hashes) < 1.0


# --- geometric median (calibration helper) -----------------------------------

@pytest.mark.parametrize("h", [1, 2, 3, 4, 5, 7, 10, 16, 64, 100, 1000, 4096])
def test_exact_geometric_median_small_case_oracle(h):
    target = target_from_expected_hashes(h)
    m = exact_geometric_median(target)
    n = _HASH_SPACE
    q = n - target
    # exact integer inequalities: 2*q^m <= n^m and 2*q^(m-1) > n^(m-1)
    assert 2 * pow(q, m) <= pow(n, m)
    assert 2 * pow(q, m - 1) > pow(n, m - 1)


def test_exact_geometric_median_boundaries():
    n = _HASH_SPACE
    assert exact_geometric_median(n) == 1
    assert exact_geometric_median(n // 2) == 1
    assert exact_geometric_median(n // 2 + 1) == 1
    assert exact_geometric_median(n // 2 - 1) == 2


def test_exact_geometric_median_domain_errors():
    with pytest.raises(ValueError):
        exact_geometric_median(0)
    with pytest.raises(ValueError):
        exact_geometric_median(_HASH_SPACE + 1)
    with pytest.raises(ValueError):
        exact_geometric_median(True)


def test_exact_geometric_median_injected_ambiguity():
    from decimal import Decimal
    with pytest.raises(ValueError, match="ambiguous"):
        exact_geometric_median(target_from_expected_hashes(1000),
                               interval_bound=Decimal("0.5"))


def test_geometric_median_not_called_on_request_path(monkeypatch):
    calls = []
    orig = hc.exact_geometric_median
    monkeypatch.setattr(hc, "exact_geometric_median",
                        lambda *a, **k: calls.append(1) or orig(*a, **k))
    b = HashcashBackend()
    cal = HashcashCalibration(r_hash_per_s="1", c_vdf_s_per_squaring="0.001",
                              inner_hash_preimage_bytes=40)
    b.start()
    work = HashcashWork(intended_expected_hashes=4, target=target_from_expected_hashes(4))
    b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 10)
    b.verify(_CTX, work, (0).to_bytes(8, "big"))
    b.work_params(5000, cal)
    b.close()
    assert calls == []


# --- probe -------------------------------------------------------------------

def test_probe_hash_rate_positive():
    rate = probe_hash_rate(hc.hashlib.sha256, b"\x00" * 32, 4096)
    assert rate > 0


def test_probe_runs_the_solver_job_function(monkeypatch):
    """Structural, not timing: the probe must time the solver's own job loop
    (``_run_job``), never a reduced hash loop of its own."""
    calls = []
    real = hc._run_job

    def spy(*args):
        calls.append(args)
        return real(*args)

    monkeypatch.setattr(hc, "_run_job", spy)
    seed = b"\x07" * 32
    assert probe_hash_rate(hc.hashlib.sha256, seed, 1024, batch_size=64) > 0
    assert len(calls) == 1
    (_job_id, worker_index, workers, nonce_start, batch_size, job_seed, target,
     deadline, should_stop, hash_fn) = calls[0]
    assert (worker_index, workers, batch_size, job_seed) == (0, 1, 64, seed)
    assert target == 0                                   # no digest is < 0: never solved
    assert nonce_start == 0                              # a real solve's nonces (A25-38)
    assert deadline is not None and hash_fn is hc.hashlib.sha256
    assert should_stop() is True                         # the counting stop ended the job


def test_probe_fails_without_the_solver_job_function(monkeypatch):
    monkeypatch.setattr(hc, "_run_job", lambda *a: ("result", 1, 0, None, 0, 0.0, False,
                                                    None, None))
    with pytest.raises(RuntimeError, match="exactly 4096 attempts"):
        probe_hash_rate(hc.hashlib.sha256, b"\x00" * 32, 4096)


@pytest.mark.parametrize("attempts,batch_size", [(4096, 4096), (8192, 4096), (1024, 512),
                                                  (1001, 7), (12288, 4096), (2048, 512)])
def test_probe_hashes_exactly_the_requested_attempts(attempts, batch_size):
    seen = []

    def counting(data):
        seen.append(data)
        return hc.hashlib.sha256(data)

    assert probe_hash_rate(counting, b"\x01" * 32, attempts, batch_size=batch_size) > 0
    assert len(seen) == attempts
    assert all(len(d) == 32 + NONCE_BYTES for d in seen)


@pytest.mark.parametrize("kwargs", [{"attempts": 0}, {"attempts": NONCE_MAX + 1},
                                    {"attempts": 10, "batch_size": 0},
                                    {"attempts": 10, "batch_size": True}])
def test_probe_rejects_bad_arguments(kwargs):
    attempts = kwargs.pop("attempts")
    with pytest.raises(ValueError):
        probe_hash_rate(hc.hashlib.sha256, b"\x00" * 32, attempts, **kwargs)


def test_probe_default_batch_size_is_the_backend_default():
    import inspect
    default = inspect.signature(probe_hash_rate).parameters["batch_size"].default
    assert default == hc._DEFAULT_BATCH_SIZE == HashcashBackend()._batch_size


# --- decode_solution ---------------------------------------------------------

def test_decode_solution_length():
    b = HashcashBackend()
    assert b.decode_solution((5).to_bytes(8, "big")) == 5
    for bad in (b"\x00" * 7, b"\x00" * 9, b""):
        with pytest.raises(ValueError):
            b.decode_solution(bad)


# --- solve / verify roundtrip ------------------------------------------------

@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
@pytest.mark.parametrize("workers", [1, 2])
def test_solve_verify_roundtrip(lifecycle, workers):
    b = HashcashBackend(workers=workers, solver_lifecycle=lifecycle)
    b.start()
    work = HashcashWork(intended_expected_hashes=4, target=target_from_expected_hashes(4))
    res = b.solve(_CTX, work, workers=workers, deadline_monotonic=time.monotonic() + 15)
    assert res.outcome == "solved"
    assert res.solution_payload is not None and len(res.solution_payload) == NONCE_BYTES
    assert res.attempts_total == sum(res.backend_metrics["hashes_attempted_per_worker"])
    assert res.backend_metrics["attempt_unit"] == "sha256-hash"
    assert res.backend_metrics["pow_nonce_hex"] == res.solution_payload.hex()
    assert isinstance(res.backend_metrics["effective_expected_hashes"], str)
    assert "spawn_overhead_s" not in res.backend_metrics
    assert "hashes_attempted_total" not in res.backend_metrics
    from src.pow.backends.base import ensure_json_safe
    ensure_json_safe(res.backend_metrics, where="solve")
    vr = b.verify(_CTX, work, res.solution_payload)
    assert vr.valid and vr.reason == "ok"
    b.close()
    assert multiprocessing.active_children() == []


def test_solve_partitions_disjoint_and_winner_identifiable():
    b = HashcashBackend(workers=2, solver_lifecycle="per-challenge")
    b.start()
    work = HashcashWork(intended_expected_hashes=4, target=target_from_expected_hashes(4))
    res = b.solve(_CTX, work, workers=2, deadline_monotonic=time.monotonic() + 15)
    assert res.outcome == "solved"
    winner_nonce = int.from_bytes(res.solution_payload, "big")
    assert res.backend_metrics["winner_worker"] == (winner_nonce - 0) % 2
    b.close()


# --- lifecycle ---------------------------------------------------------------

def test_constructor_retains_nothing():
    b = HashcashBackend(workers="2")
    s = b.lifecycle_summary()
    assert s["state"] == "constructed"
    assert s["resources_owned"] == 0
    assert s["workers"] == 2
    assert s["workers_active"] == 0
    assert multiprocessing.active_children() == []


def test_start_close_order_and_idempotency():
    b = HashcashBackend(workers=1)
    b.start()
    assert b.lifecycle_summary()["state"] == "started"
    b.start()  # no-op
    assert b.lifecycle_summary()["start_count"] == 1
    b.close()
    b.close()  # idempotent
    assert b.lifecycle_summary()["close_count"] == 2
    assert b.lifecycle_summary()["resources_owned"] == 0


def test_close_before_start_safe():
    b = HashcashBackend()
    b.close()
    assert b.lifecycle_summary()["state"] == "closed"


def test_restart_after_close_raises():
    b = HashcashBackend()
    b.start()
    b.close()
    with pytest.raises(BackendLifecycleError):
        b.start()


def test_failed_start_cleanup(monkeypatch):
    b = HashcashBackend(workers=2, solver_lifecycle="persistent")

    def boom():
        raise OSError("cannot get context")

    monkeypatch.setattr(hc.multiprocessing, "get_context", boom)
    with pytest.raises(BackendLifecycleError):
        b.start()
    assert b.lifecycle_summary()["state"] == "closed"
    assert b.lifecycle_summary()["resources_owned"] == 0
    assert multiprocessing.active_children() == []


# --- persistent pool (F-01) ---------------------------------------------------

_WORK4 = HashcashWork(intended_expected_hashes=4, target=target_from_expected_hashes(4))


def _process_start_spy(monkeypatch):
    """Spy on the real process-construction boundary (BaseProcess.start)."""
    import multiprocessing.process as mpp
    starts = []
    orig = mpp.BaseProcess.start

    def spy(self, *a, **k):
        starts.append(self)
        return orig(self, *a, **k)

    monkeypatch.setattr(mpp.BaseProcess, "start", spy)
    return starts


def _live_children_pids():
    return sorted(p.pid for p in multiprocessing.active_children())


def test_persistent_start_creates_exactly_workers_live_processes(monkeypatch):
    starts = _process_start_spy(monkeypatch)
    before = set(_live_children_pids())
    b = HashcashBackend(workers=2, solver_lifecycle="persistent")
    assert starts == []  # constructor spawns nothing (F-A2)
    b.start()
    try:
        assert len(starts) == 2
        s = b.lifecycle_summary()
        pids = s["worker_pids"]
        assert len(pids) == 2 and len(set(pids)) == 2
        live = set(_live_children_pids()) - before
        assert live == set(pids)  # alive immediately after start()
        assert s["workers_active"] == 2
        assert s["resources_owned"] == 2 + 3  # 2 workers + 2 job queues + 1 result queue
        assert isinstance(s["worker_initialization_overhead_s"], float)
        assert s["worker_initialization_overhead_s"] > 0.0
        assert s["pool_degraded"] is False
    finally:
        b.close()
    assert set(_live_children_pids()) & set(pids) == set()
    assert b.lifecycle_summary()["workers_active"] == 0
    assert b.lifecycle_summary()["resources_owned"] == 0


def test_persistent_solve_creates_zero_processes_and_keeps_pids(monkeypatch):
    b = HashcashBackend(workers=2, solver_lifecycle="persistent")
    b.start()
    starts = _process_start_spy(monkeypatch)
    try:
        pids_before = b.lifecycle_summary()["worker_pids"]
        for _ in range(10):
            res = b.solve(_CTX, _WORK4, workers=2, deadline_monotonic=time.monotonic() + 15)
            assert res.outcome == "solved"
            assert res.backend_metrics["solver_lifecycle"] == "persistent"
            assert "worker_initialization_overhead_s" not in res.backend_metrics
        assert starts == []  # zero process creations across ten solves
        assert b.lifecycle_summary()["worker_pids"] == pids_before
        assert set(pids_before) <= set(_live_children_pids())
        assert b.lifecycle_summary()["workers_active"] == 2
    finally:
        b.close()
    assert starts == []


def test_persistent_sequential_jobs_have_unique_ids_and_correlate():
    b = HashcashBackend(workers=2, solver_lifecycle="persistent")
    b.start()
    try:
        ids = []
        for h in (4, 3, 5):
            work = HashcashWork(h, target_from_expected_hashes(h))
            res = b.solve(_CTX, work, workers=2, deadline_monotonic=time.monotonic() + 15)
            assert res.outcome == "solved"
            # the reported solution is valid for THIS job's target
            assert b.verify(_CTX, work, res.solution_payload).valid
            assert res.backend_metrics["target_hex"] == target_to_hex(work.target)
            ids.append(res.backend_metrics["job_id"])
        assert len(set(ids)) == 3
        assert ids == sorted(ids)
    finally:
        b.close()


def test_persistent_stale_queued_result_cannot_satisfy_future_job():
    b = HashcashBackend(hash_fn=_never_hash, workers=1, solver_lifecycle="persistent")
    b.start()
    try:
        # A stale "winner" for a job id that is not the next job is queued directly
        # on the pool's result queue; it must be discarded, never accepted.
        next_job = b.lifecycle_summary()["last_job_id"] + 1
        b._pool.result_queue.put(("result", next_job + 1000, 0, 7, 1, 0.0, False, None, None))
        time.sleep(0.05)
        work = HashcashWork(10 ** 9, target_from_expected_hashes(10 ** 9))
        res = b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 0.4)
        assert res.outcome == "deadline"
        assert res.solution_payload is None
        assert res.backend_metrics["stale_results_discarded"] == 1
        assert b.lifecycle_summary()["pool_degraded"] is False
    finally:
        b.close()
    # the parent's put() above created a queue feeder thread; close() must not
    # leave it alive (a later fork in this process would then be a fork from a
    # multi-threaded process, plan F-18)
    assert [t.name for t in threading.enumerate() if t.name != "MainThread"] == []
    assert b.lifecycle_summary()["close_errors"] == []


def test_persistent_cancellation_does_not_contaminate_next_solve():
    cancel = _FakeCancel()
    b = HashcashBackend(hash_fn=_never_hash, workers=2, solver_lifecycle="persistent")
    b.start()
    try:
        work = HashcashWork(10 ** 9, target_from_expected_hashes(10 ** 9))
        t = threading.Timer(0.3, cancel.set)
        t.start()
        res = b.solve(_CTX, work, workers=2, deadline_monotonic=time.monotonic() + 30, cancel=cancel)
        t.cancel()
        assert res.outcome == "cancelled"
        assert b.lifecycle_summary()["pool_degraded"] is False
        pids = b.lifecycle_summary()["worker_pids"]
        # the next solve runs on the same workers, with a fresh (unset) cancel token
        res2 = b.solve(_CTX, work, workers=2, deadline_monotonic=time.monotonic() + 0.4,
                       cancel=_FakeCancel())
        assert res2.outcome == "deadline"  # not cancelled: no leak of the old stop
        assert res2.attempts_total > 0
        assert b.lifecycle_summary()["worker_pids"] == pids
    finally:
        b.close()


def test_persistent_close_shuts_down_every_worker_and_is_idempotent():
    b = HashcashBackend(workers=3, solver_lifecycle="persistent")
    b.start()
    pids = b.lifecycle_summary()["worker_pids"]
    b.close()
    for pid in pids:
        assert pid not in _live_children_pids()
    s = b.lifecycle_summary()
    assert s["state"] == "closed" and s["workers_active"] == 0 and s["resources_owned"] == 0
    assert s["close_count"] == 1 and s["close_errors"] == []
    b.close()
    assert b.lifecycle_summary()["close_count"] == 2
    assert b.lifecycle_summary()["workers_terminated_at_close"] == 0


def test_persistent_partial_startup_failure_cleans_all_resources(monkeypatch):
    orig = hc._persistent_worker

    def failing_second(worker_index, *args, **kwargs):
        if worker_index == 1:
            raise RuntimeError("injected bootstrap failure")
        return orig(worker_index, *args, **kwargs)

    monkeypatch.setattr(hc, "_persistent_worker", failing_second)
    before = set(_live_children_pids())
    b = HashcashBackend(workers=2, solver_lifecycle="persistent")
    t0 = time.monotonic()
    with pytest.raises(BackendLifecycleError):
        b.start()
    assert time.monotonic() - t0 < 8.0  # fails fast, never waits for the full startup timeout
    s = b.lifecycle_summary()
    assert s["state"] == "closed" and s["resources_owned"] == 0 and s["workers_active"] == 0
    assert s["startup_failures"] == 1
    assert set(_live_children_pids()) - before == set()
    b.close()  # safe after a failed start


def test_persistent_worker_terminated_during_solve_degrades_pool():
    import os as _os
    import signal as _signal
    b = HashcashBackend(hash_fn=_never_hash, workers=2, solver_lifecycle="persistent")
    b.start()
    try:
        pids = b.lifecycle_summary()["worker_pids"]
        work = HashcashWork(10 ** 9, target_from_expected_hashes(10 ** 9))
        threading.Timer(0.2, lambda: _os.kill(pids[1], _signal.SIGKILL)).start()
        res = b.solve(_CTX, work, workers=2, deadline_monotonic=time.monotonic() + 10)
        assert res.outcome == "error"
        assert res.backend_metrics["error_class"] == "worker_failure"
        assert res.backend_metrics["worker_failures"] >= 1
        s = b.lifecycle_summary()
        assert s["pool_degraded"] is True
        assert s["workers_active"] == 1
        assert s["worker_pids"] == pids  # no silent recreation
        # a later solve on the degraded pool returns an error without recreating
        res2 = b.solve(_CTX, _WORK4, workers=2, deadline_monotonic=time.monotonic() + 5)
        assert res2.outcome == "error"
        assert res2.backend_metrics["error_class"] == "workers_mismatch"
        assert res2.backend_metrics["pool_degraded"] is True
        assert b.lifecycle_summary()["worker_pids"] == pids
        assert b.lifecycle_summary()["workers_active"] == 1
    finally:
        b.close()
    assert b.lifecycle_summary()["workers_active"] == 0
    assert b.lifecycle_summary()["resources_owned"] == 0
    for pid in pids:
        assert pid not in _live_children_pids()


def test_persistent_hung_worker_terminated_and_pool_degraded():
    with _main_thread_watchdog(20):
        b = HashcashBackend(hash_fn=_blocking_hash, workers=1, solver_lifecycle="persistent")
        b.start()
        work = HashcashWork(10 ** 6, target_from_expected_hashes(10 ** 6))
        res = b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 0.3)
        summary = b.lifecycle_summary()
        b.close()
        children = multiprocessing.active_children()
    assert res.outcome == "deadline"
    assert res.backend_metrics["workers_terminated"] == 1
    assert summary["pool_degraded"] is True
    assert summary["workers_active"] == 0
    assert children == []


@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_worker_exception_is_worker_failure_not_exhausted(lifecycle):
    def raising(preimage):
        if len(preimage) == hc.INNER_HASH_PREIMAGE_BYTES:
            raise RuntimeError("boom in worker")
        return hc.hashlib.sha256(preimage)

    b = HashcashBackend(hash_fn=raising, workers=1, solver_lifecycle=lifecycle)
    b.start()
    try:
        res = b.solve(_CTX, _WORK4, workers=1, deadline_monotonic=time.monotonic() + 10)
        assert res.outcome == "error"
        assert res.backend_metrics["error_class"] == "worker_failure"
        assert res.backend_metrics["exception"] == "RuntimeError"
        assert res.backend_metrics["worker_failures"] == 1
        assert "Traceback" not in json_dumps(res.backend_metrics)
    finally:
        b.close()
    assert multiprocessing.active_children() == []


def json_dumps(obj):
    import json
    return json.dumps(obj)


@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_worker_exception_after_some_hashes(lifecycle):
    counter = {"n": 0}

    def raising_later(preimage):
        if len(preimage) == hc.INNER_HASH_PREIMAGE_BYTES:
            counter["n"] += 1
            if counter["n"] > 3:
                raise ValueError("late failure")
            return _NeverDigest()
        return hc.hashlib.sha256(preimage)

    b = HashcashBackend(hash_fn=raising_later, workers=1, solver_lifecycle=lifecycle)
    b.start()
    try:
        res = b.solve(_CTX, HashcashWork(10 ** 6, target_from_expected_hashes(10 ** 6)),
                      workers=1, deadline_monotonic=time.monotonic() + 10)
        assert res.outcome == "error"
        assert res.backend_metrics["error_class"] == "worker_failure"
        assert res.backend_metrics["exception"] == "ValueError"
        assert res.attempts_total == 4  # three fine hashes plus the raising attempt
    finally:
        b.close()


@pytest.mark.parametrize("bad_work", [None, object(), HashcashWork(1, "not-an-int")])
def test_solve_never_raises_on_malformed_backend_work(bad_work):
    b = HashcashBackend(workers=1, solver_lifecycle="persistent")
    b.start()
    try:
        res = b.solve(_CTX, bad_work, workers=1, deadline_monotonic=None)
        assert res.outcome == "error"
        assert res.backend_metrics["error_class"] == "internal"
        assert isinstance(res.backend_metrics["exception"], str)
        from src.pow.backends.base import ensure_json_safe
        ensure_json_safe(res.backend_metrics, where="solve")
        # the pool is still usable afterwards
        ok = b.solve(_CTX, _WORK4, workers=1, deadline_monotonic=time.monotonic() + 10)
        assert ok.outcome == "solved"
    finally:
        b.close()


def test_solve_never_raises_on_non_ascii_handle():
    b = HashcashBackend(workers=1, solver_lifecycle="per-challenge")
    b.start()
    try:
        ctx = ChallengeContext(handle="\u00e9" * 166, challenge_id=b"\x11" * 16,
                               work_param=5000, challenge_payload=b"")
        res = b.solve(ctx, _WORK4, workers=1, deadline_monotonic=None)
        assert res.outcome == "error" and res.backend_metrics["error_class"] == "internal"
    finally:
        b.close()


def test_solve_does_not_swallow_keyboard_interrupt(monkeypatch):
    b = HashcashBackend(workers=1, solver_lifecycle="per-challenge")
    b.start()

    def boom(*a, **k):
        raise KeyboardInterrupt()

    monkeypatch.setattr(b, "_run_solve", boom)
    try:
        with pytest.raises(KeyboardInterrupt):
            b.solve(_CTX, _WORK4, workers=1, deadline_monotonic=None)
    finally:
        b.close()


@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_cpu_accounting_label_matches_mechanism(lifecycle):
    b = HashcashBackend(workers=1, solver_lifecycle=lifecycle)
    assert b.lifecycle_summary()["cpu_accounting_method"] == "worker_process_time"
    b.start()
    try:
        res = b.solve(_CTX, _WORK4, workers=1, deadline_monotonic=time.monotonic() + 10)
        assert res.backend_metrics["cpu_accounting_method"] == "worker_process_time"
        assert isinstance(res.solve_cpu_s, float) and res.solve_cpu_s >= 0.0
    finally:
        b.close()


# --- nonce partitioning (F-02) ------------------------------------------------

class _RecordingNever:
    """hash_fn that records every attempted nonce into a shared list and never wins."""

    def __init__(self, sink):
        self.sink = sink

    def __call__(self, preimage):
        if len(preimage) == hc.INNER_HASH_PREIMAGE_BYTES:
            self.sink.append(int.from_bytes(preimage[32:], "big"))
        return _NeverDigest() if len(preimage) == hc.INNER_HASH_PREIMAGE_BYTES \
            else hc.hashlib.sha256(preimage)


@pytest.mark.parametrize("workers", [2, 3])
@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_nonce_partitions_disjoint_contiguous_no_wrap(workers, lifecycle):
    mgr = multiprocessing.Manager()
    sink = mgr.list()
    span = 17
    start = NONCE_MAX - span + 1
    b = HashcashBackend(hash_fn=_RecordingNever(sink), workers=workers, nonce_start=start,
                        solver_lifecycle=lifecycle, batch_size=4)
    b.start()
    try:
        work = HashcashWork(10 ** 6, target_from_expected_hashes(10 ** 6))
        res = b.solve(_CTX, work, workers=workers, deadline_monotonic=None)
        attempted = list(sink)
        assert res.outcome == "exhausted"
        assert res.attempts_total == span
        assert sorted(attempted) == list(range(start, NONCE_MAX + 1))  # no gap, no wrap
        assert len(attempted) == len(set(attempted))  # no nonce tested twice
        assert max(attempted) == NONCE_MAX
        per = res.backend_metrics["hashes_attempted_per_worker"]
        for i in range(workers):
            owned = [n for n in attempted if (n - start) % workers == i]
            assert per[i] == len(owned)
            expected_last = start + i + workers * ((NONCE_MAX - start - i) // workers)
            assert max(owned) == expected_last
        assert res.backend_metrics["stride"] == workers
        assert res.backend_metrics["nonce_start"] == start
    finally:
        b.close()
        mgr.shutdown()


def test_nonce_partition_worker_owning_zero_nonces():
    mgr = multiprocessing.Manager()
    sink = mgr.list()
    b = HashcashBackend(hash_fn=_RecordingNever(sink), workers=2, nonce_start=NONCE_MAX,
                        solver_lifecycle="per-challenge")
    b.start()
    try:
        work = HashcashWork(10 ** 6, target_from_expected_hashes(10 ** 6))
        res = b.solve(_CTX, work, workers=2, deadline_monotonic=None)
        assert res.outcome == "exhausted"
        assert res.attempts_total == 1
        assert list(sink) == [NONCE_MAX]
        assert res.backend_metrics["hashes_attempted_per_worker"] == [1, 0]
    finally:
        b.close()
        mgr.shutdown()


class _WinAll:
    def __call__(self, preimage):
        class _D:
            def digest(self_inner):
                return b"\x00" * 32
        return _D() if len(preimage) == hc.INNER_HASH_PREIMAGE_BYTES else hc.hashlib.sha256(preimage)


@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_deterministic_winner_is_lowest_nonce(lifecycle):
    # Every nonce wins. With one worker the winner must be exactly nonce_start;
    # with several workers the first valid solution to arrive wins (F-03, stage 7:
    # the smallest-nonce rule D-M2 is dropped), so the reported winner must be one
    # of the workers that DID report a winner (every worker that hashed at least
    # once wins on its first nonce), not necessarily the lowest of them.
    b1 = HashcashBackend(hash_fn=_WinAll(), workers=1, nonce_start=10, solver_lifecycle=lifecycle)
    b1.start()
    try:
        for _ in range(3):
            res = b1.solve(_CTX, HashcashWork(2, target_from_expected_hashes(2)), workers=1,
                           deadline_monotonic=time.monotonic() + 10)
            assert res.outcome == "solved"
            assert int.from_bytes(res.solution_payload, "big") == 10
            assert res.backend_metrics["winner_worker"] == 0
    finally:
        b1.close()
    b = HashcashBackend(hash_fn=_WinAll(), workers=3, nonce_start=10, solver_lifecycle=lifecycle)
    b.start()
    try:
        for _ in range(5):
            res = b.solve(_CTX, HashcashWork(2, target_from_expected_hashes(2)), workers=3,
                          deadline_monotonic=time.monotonic() + 10)
            assert res.outcome == "solved"
            nonce = int.from_bytes(res.solution_payload, "big")
            per = res.backend_metrics["hashes_attempted_per_worker"]
            reported_winners = [10 + i for i in range(3) if per[i] >= 1]
            assert reported_winners  # at least the winner hashed once
            assert res.backend_metrics["winner_rule"] == "first-arrived"
            assert nonce in reported_winners
            assert res.backend_metrics["winner_worker"] == (nonce - 10) % 3
    finally:
        b.close()


def test_workers_mismatch_persistent():
    b = HashcashBackend(workers=2, solver_lifecycle="persistent")
    b.start()
    work = HashcashWork(intended_expected_hashes=1, target=target_from_expected_hashes(1))
    for k in (1, 3, 0):
        res = b.solve(_CTX, work, workers=k, deadline_monotonic=None)
        assert res.outcome == "error"
        assert res.backend_metrics["error_class"] == "workers_mismatch"
    assert b.lifecycle_summary()["workers_active"] == 2
    b.close()


def test_per_challenge_uses_k_directly():
    b = HashcashBackend(workers=1, solver_lifecycle="per-challenge")
    b.start()
    work = HashcashWork(intended_expected_hashes=4, target=target_from_expected_hashes(4))
    res = b.solve(_CTX, work, workers=2, deadline_monotonic=time.monotonic() + 15)
    assert res.outcome == "solved"
    assert res.workers == 2
    b.close()


def test_role_server_no_workers_and_solve_mismatch():
    b = HashcashBackend(role="server", workers=2)
    b.start()
    assert b.lifecycle_summary()["workers_active"] == 0
    res = b.solve(_CTX, HashcashWork(1, target_from_expected_hashes(1)), workers=2,
                  deadline_monotonic=None)
    assert res.backend_metrics["error_class"] == "role_mismatch"
    # verify still works in server role
    vr = b.verify(_CTX, HashcashWork(1, target_from_expected_hashes(1)), (0).to_bytes(8, "big"))
    assert vr.valid  # target sentinel accepts every hash
    b.close()


def test_prestart_and_postclose_results():
    b = HashcashBackend()
    work = HashcashWork(4, target_from_expected_hashes(4))
    sv = b.solve(_CTX, work, workers=1, deadline_monotonic=None)
    assert sv.outcome == "error" and sv.backend_metrics["error_class"] == "not_started"
    vv = b.verify(_CTX, work, (0).to_bytes(8, "big"))
    assert vv.valid is False and vv.reason == "not_started"
    assert vv.backend_metrics["error_class"] == "not_started"
    assert "native_failure_class" not in vv.backend_metrics
    b.start()
    b.close()
    sv2 = b.solve(_CTX, work, workers=1, deadline_monotonic=None)
    assert sv2.backend_metrics["error_class"] == "closed"
    vv2 = b.verify(_CTX, work, (0).to_bytes(8, "big"))
    assert vv2.backend_metrics["error_class"] == "closed"


def test_lifecycle_summary_json_safe_every_state():
    from src.pow.backends.base import ensure_json_safe
    b = HashcashBackend(workers=2)
    for _ in range(1):
        ensure_json_safe(b.lifecycle_summary(), where="ls")
        b.start()
        ensure_json_safe(b.lifecycle_summary(), where="ls")
        b.close()
        s = b.lifecycle_summary()
        ensure_json_safe(s, where="ls")
        for key in ("backend", "state", "role", "start_count", "close_count",
                    "backend_start_s", "backend_close_s", "close_errors",
                    "resources_owned", "workers", "workers_active"):
            assert key in s


# --- nonce exhaustion --------------------------------------------------------

def test_nonce_exhaustion_no_wraparound():
    b = HashcashBackend(hash_fn=_never_hash, workers=2, nonce_start=str(NONCE_MAX - 5))
    b.start()
    work = HashcashWork(intended_expected_hashes=10 ** 6,
                        target=target_from_expected_hashes(10 ** 6))
    res = b.solve(_CTX, work, workers=2, deadline_monotonic=None)
    assert res.outcome == "exhausted"
    assert res.attempts_total == 6  # nonces NONCE_MAX-5 .. NONCE_MAX inclusive
    assert res.backend_metrics["nonce_start"] == NONCE_MAX - 5
    b.close()


# --- exception boundary ------------------------------------------------------

def test_verify_non_ascii_handle_is_verify_exception_not_bad_length():
    b = HashcashBackend()
    b.start()
    work = HashcashWork(4, target_from_expected_hashes(4))
    ctx = ChallengeContext(handle="\u00e9" * 166, challenge_id=b"\x11" * 16,
                           work_param=5000, challenge_payload=b"")
    vr = b.verify(ctx, work, (0).to_bytes(8, "big"))
    assert vr.valid is False and vr.reason == "verify_exception"
    assert vr.backend_metrics["exception"] == "UnicodeEncodeError"
    # a genuinely wrong-length solution is still bad_solution_length
    vr2 = b.verify(_CTX, work, b"\x00" * 7)
    assert vr2.reason == "bad_solution_length"
    assert vr2.backend_metrics.get("error_class") is None
    b.close()


def test_verify_never_leaks_exception():
    def raising(_p):
        raise RuntimeError("boom")

    b = HashcashBackend(hash_fn=raising)
    b.start()
    work = HashcashWork(4, target_from_expected_hashes(4))
    vr = b.verify(_CTX, work, (0).to_bytes(8, "big"))
    assert vr.valid is False and vr.reason == "verify_exception"
    b.close()


# --- deadline / cancellation -------------------------------------------------

def test_deadline_expiry():
    b = HashcashBackend(hash_fn=_never_hash, workers=1, solver_lifecycle="per-challenge")
    b.start()
    work = HashcashWork(10 ** 6, target_from_expected_hashes(10 ** 6))
    res = b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 0.3)
    assert res.outcome == "deadline"
    b.close()
    assert multiprocessing.active_children() == []


def test_cancellation():
    # the token reports set 0.3 s after dispatch; no timer thread exists, so the
    # per-challenge fork happens from a single-threaded process
    cancel = _FakeCancel(set_after=0.3)
    b = HashcashBackend(hash_fn=_never_hash, workers=1, solver_lifecycle="per-challenge")
    b.start()
    work = HashcashWork(10 ** 9, target_from_expected_hashes(10 ** 9))
    t0 = time.monotonic()
    res = b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 30, cancel=cancel)
    assert res.outcome == "cancelled"
    assert time.monotonic() - t0 < 10.0
    b.close()
    assert multiprocessing.active_children() == []


# --- hung worker termination -------------------------------------------------

def _blocking_hash(preimage):
    # Block forever ONLY for the 40-byte inner-loop preimage (seed || nonce),
    # so the worker's hashing loop hangs while the parent's seed derivation
    # (a longer preimage) still returns a real digest.
    if len(preimage) == hc.INNER_HASH_PREIMAGE_BYTES:
        threading.Event().wait()
    return hc.hashlib.sha256(preimage)


def test_hung_worker_termination():
    with _main_thread_watchdog(15):
        b = HashcashBackend(hash_fn=_blocking_hash, workers=1,
                            solver_lifecycle="per-challenge")
        b.start()
        work = HashcashWork(10 ** 6, target_from_expected_hashes(10 ** 6))
        res = b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 0.3)
        b.close()
        children = multiprocessing.active_children()
    assert res.outcome == "deadline"
    assert res.backend_metrics["workers_terminated"] >= 1
    assert children == []


def test_hung_worker_terminated_even_with_inherited_sigterm_handler():
    """A client process installs a Python SIGTERM handler before forking (plan
    section 15.7). A hung worker that inherited it must still be terminated:
    workers reset SIGTERM to the default action and the parent falls back to
    kill(). No child may survive, for either lifecycle."""
    import signal as _signal
    prev = _signal.getsignal(_signal.SIGTERM)
    _signal.signal(_signal.SIGTERM, lambda *_a: None)  # like the client's ShutdownFlag handler
    try:
        for lifecycle in ("per-challenge", "persistent"):
            b = HashcashBackend(hash_fn=_blocking_hash, workers=1, solver_lifecycle=lifecycle)
            b.start()
            pids = b.lifecycle_summary()["worker_pids"]
            work = HashcashWork(10 ** 6, target_from_expected_hashes(10 ** 6))

            with _main_thread_watchdog(20):
                res = b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 0.3)
                b.close()
                children = multiprocessing.active_children()
            assert res.outcome == "deadline"
            assert res.backend_metrics["workers_terminated"] == 1
            assert children == []
            for pid in pids:
                assert pid not in _live_children_pids()
    finally:
        _signal.signal(_signal.SIGTERM, prev)


# --- reported-job-exception policy of the persistent pool (P2-3) --------------
#
# A live worker that catches an ordinary job exception reports worker_failure
# and remains alive only provisionally: before the next solve is dispatched the
# backend pings every live worker (bounded) and degrades the pool if any worker
# is dead or silent; a worker is never replaced.

_RAISE_ONCE_STATE = {"raised": False}


def _raise_once_then_real(preimage):
    """Raises on the first inner-loop hash of the calling worker PROCESS, then hashes
    normally. Persistent workers keep the flag across jobs, so the second job of
    the same worker succeeds; every worker of the pool raises exactly once."""
    if len(preimage) == hc.INNER_HASH_PREIMAGE_BYTES and not _RAISE_ONCE_STATE["raised"]:
        _RAISE_ONCE_STATE["raised"] = True
        raise RuntimeError("boom once")
    return hc.hashlib.sha256(preimage)


def _raise_once_per_marker(preimage):
    """Fork-safe variant for the per-challenge lifecycle: raises on the first
    inner-loop hash of whichever worker process first creates the marker file
    named by ``_RAISE_ONCE_STATE["marker"]``; later processes hash normally."""
    if len(preimage) == hc.INNER_HASH_PREIMAGE_BYTES:
        marker = _RAISE_ONCE_STATE["marker"]
        if not os.path.exists(marker):
            with open(marker, "w") as fh:
                fh.write("raised")
            raise RuntimeError("boom once")
    return hc.hashlib.sha256(preimage)


def _wait_not_alive(pid, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pid not in _live_children_pids():
            return True
        time.sleep(0.02)
    return False


def test_persistent_worker_failure_then_health_check_passes(monkeypatch):
    b = HashcashBackend(hash_fn=_raise_once_then_real, workers=2, solver_lifecycle="persistent")
    b.start()
    starts = _process_start_spy(monkeypatch)
    try:
        pids = b.lifecycle_summary()["worker_pids"]
        assert b.lifecycle_summary()["worker_failure_policy"] == "health-check-before-next-solve"
        res1 = b.solve(_CTX, _WORK4, workers=2, deadline_monotonic=time.monotonic() + 10)
        assert res1.outcome == "error"
        assert res1.backend_metrics["error_class"] == "worker_failure"
        assert res1.backend_metrics["exception"] == "RuntimeError"
        assert res1.backend_metrics["worker_failures"] == 2
        # truthful state immediately after the failure: provisional, not degraded
        assert res1.backend_metrics["pool_degraded"] is False
        assert res1.backend_metrics["health_check_pending"] is True
        assert res1.backend_metrics["worker_failure_policy"] == "health-check-before-next-solve"
        s1 = b.lifecycle_summary()
        assert s1["pool_degraded"] is False and s1["health_check_pending"] is True
        assert s1["worker_failures_reported_total"] == 2
        assert s1["health_checks_total"] == 0
        assert s1["worker_pids"] == pids and s1["workers_active"] == 2
        # the next solve is preceded by the explicit health check, which passes
        res2 = b.solve(_CTX, _WORK4, workers=2, deadline_monotonic=time.monotonic() + 10)
        assert res2.outcome == "solved"
        hc_info = res2.backend_metrics["health_check"]
        assert hc_info["performed"] is True and hc_info["passed"] is True
        assert hc_info["workers_checked"] == 2 and hc_info["workers_failed"] == []
        assert sorted(hc_info["workers_responded"]) == [0, 1]
        assert 0.0 <= hc_info["elapsed_s"] < hc_info["timeout_s"]
        s2 = b.lifecycle_summary()
        assert s2["health_checks_total"] == 1 and s2["health_checks_passed"] == 1
        assert s2["health_checks_failed"] == 0 and s2["health_check_pending"] is False
        assert s2["pool_degraded"] is False
        assert s2["worker_pids"] == pids and s2["workers_active"] == 2  # same processes
        assert starts == []  # no process was created or replaced
        # a further solve needs no check (none pending)
        res3 = b.solve(_CTX, _WORK4, workers=2, deadline_monotonic=time.monotonic() + 10)
        assert res3.outcome == "solved" and "health_check" not in res3.backend_metrics
        assert b.lifecycle_summary()["health_checks_total"] == 1
        from src.pow.backends.base import ensure_json_safe
        ensure_json_safe(res1.backend_metrics, where="m1")
        ensure_json_safe(res2.backend_metrics, where="m2")
        ensure_json_safe(b.lifecycle_summary(), where="ls")
    finally:
        t0 = time.monotonic()
        b.close()
        assert time.monotonic() - t0 < 10.0
    assert b.lifecycle_summary()["close_errors"] == []
    for pid in pids:
        assert pid not in _live_children_pids()


def test_persistent_worker_failure_then_dead_worker_fails_health_check(monkeypatch):
    b = HashcashBackend(hash_fn=_raise_once_then_real, workers=2, solver_lifecycle="persistent")
    b.start()
    starts = _process_start_spy(monkeypatch)
    try:
        pids = b.lifecycle_summary()["worker_pids"]
        res1 = b.solve(_CTX, _WORK4, workers=2, deadline_monotonic=time.monotonic() + 10)
        assert res1.backend_metrics["error_class"] == "worker_failure"
        assert b.lifecycle_summary()["health_check_pending"] is True
        os.kill(pids[1], signal.SIGKILL)  # the provisional worker dies before the check
        assert _wait_not_alive(pids[1])
        res2 = b.solve(_CTX, _WORK4, workers=2, deadline_monotonic=time.monotonic() + 10)
        assert res2.outcome == "error"
        assert res2.backend_metrics["error_class"] == "workers_mismatch"
        assert res2.backend_metrics["pool_degraded"] is True
        assert res2.backend_metrics["degraded_reason"].startswith("health check failed")
        assert res2.backend_metrics["health_check"]["passed"] is False
        assert res2.backend_metrics["health_check"]["workers_failed"] == [1]
        assert res2.backend_metrics["health_check"]["workers_responded"] == [0]
        s = b.lifecycle_summary()
        assert s["pool_degraded"] is True and s["health_check_pending"] is False
        assert s["health_checks_total"] == 1 and s["health_checks_failed"] == 1
        assert s["workers_active"] == 1
        assert s["worker_pids"] == pids  # never replaced
        assert starts == []
        # later solves stay degraded without a second check and without recreation
        res3 = b.solve(_CTX, _WORK4, workers=2, deadline_monotonic=time.monotonic() + 5)
        assert res3.backend_metrics["error_class"] == "workers_mismatch"
        assert b.lifecycle_summary()["health_checks_total"] == 1
        assert b.lifecycle_summary()["worker_pids"] == pids
        assert starts == []
    finally:
        t0 = time.monotonic()
        b.close()
        assert time.monotonic() - t0 < 10.0
    assert b.lifecycle_summary()["workers_active"] == 0
    assert b.lifecycle_summary()["resources_owned"] == 0
    for pid in pids:
        assert pid not in _live_children_pids()


def test_persistent_worker_failure_then_unresponsive_worker_fails_health_check(monkeypatch):
    b = HashcashBackend(hash_fn=_raise_once_then_real, workers=2, solver_lifecycle="persistent")
    b.start()
    starts = _process_start_spy(monkeypatch)
    pids = b.lifecycle_summary()["worker_pids"]
    stopped = None
    try:
        res1 = b.solve(_CTX, _WORK4, workers=2, deadline_monotonic=time.monotonic() + 10)
        assert res1.backend_metrics["error_class"] == "worker_failure"
        os.kill(pids[0], signal.SIGSTOP)  # alive but cannot answer the ping
        stopped = pids[0]
        t0 = time.monotonic()
        res2 = b.solve(_CTX, _WORK4, workers=2, deadline_monotonic=time.monotonic() + 10)
        elapsed = time.monotonic() - t0
        assert res2.backend_metrics["error_class"] == "workers_mismatch"
        assert res2.backend_metrics["degraded_reason"].startswith("health check failed")
        assert res2.backend_metrics["health_check"]["workers_failed"] == [0]
        assert res2.backend_metrics["health_check"]["workers_terminated"] == 1
        assert elapsed < hc._HEALTH_CHECK_TIMEOUT_S + 2 * hc._JOIN_TIMEOUT_S + 3.0  # bounded
        s = b.lifecycle_summary()
        assert s["pool_degraded"] is True and s["health_checks_failed"] == 1
        assert s["workers_active"] == 1 and s["worker_pids"] == pids
        assert pids[0] not in _live_children_pids()  # terminated, not replaced
        stopped = None
        assert starts == []
    finally:
        if stopped is not None:
            try:
                os.kill(stopped, signal.SIGCONT)
            except ProcessLookupError:
                pass
        t0 = time.monotonic()
        b.close()
        assert time.monotonic() - t0 < 10.0
    for pid in pids:
        assert pid not in _live_children_pids()


def test_per_challenge_worker_failure_has_no_pool_to_degrade(tmp_path):
    _RAISE_ONCE_STATE["marker"] = str(tmp_path / "raised.marker")
    b = HashcashBackend(hash_fn=_raise_once_per_marker, workers=1, solver_lifecycle="per-challenge")
    b.start()
    try:
        assert b.lifecycle_summary()["worker_failure_policy"] == "per-challenge-no-pool"
        res = b.solve(_CTX, _WORK4, workers=1, deadline_monotonic=time.monotonic() + 10)
        assert res.backend_metrics["error_class"] == "worker_failure"
        assert res.backend_metrics["worker_failure_policy"] == "per-challenge-no-pool"
        assert res.backend_metrics["health_check_pending"] is False
        # a fresh process per call: the next solve succeeds with no health check
        ok = b.solve(_CTX, _WORK4, workers=1, deadline_monotonic=time.monotonic() + 10)
        assert ok.outcome == "solved" and "health_check" not in ok.backend_metrics
        assert b.lifecycle_summary()["health_checks_total"] == 0
    finally:
        b.close()
    assert multiprocessing.active_children() == []


def test_concurrent_solve_returns_busy_without_degrading():
    """error_class="busy": a second solve() on the same backend instance while one is
    in progress (caller misuse; the production client is single-threaded). It is not
    a worker failure: nothing is degraded, terminated or replaced."""
    b = HashcashBackend(hash_fn=_never_hash, workers=1, solver_lifecycle="persistent")
    b.start()
    try:
        pids = b.lifecycle_summary()["worker_pids"]
        work = HashcashWork(10 ** 9, target_from_expected_hashes(10 ** 9))
        box = {}

        def first():  # the persistent pool never forks here: no thread hazard
            box["first"] = b.solve(_CTX, work, workers=1,
                                   deadline_monotonic=time.monotonic() + 1.0)

        t = threading.Thread(target=first)
        t.start()
        time.sleep(0.2)
        second = b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 1.0)
        t.join(timeout=10)
        assert not t.is_alive()
        assert second.outcome == "error"
        assert second.backend_metrics["error_class"] == "busy"
        assert second.backend_metrics["pool_degraded"] is False
        assert second.attempts_total is None and second.solution_payload is None
        assert box["first"].outcome == "deadline"
        s = b.lifecycle_summary()
        assert s["pool_degraded"] is False and s["worker_pids"] == pids
        assert s["workers_active"] == 1
        # the pool is fully usable afterwards (never-solving hash: a clean deadline
        # with hashing attempts, not busy and not degraded)
        again = b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 0.4)
        assert again.outcome == "deadline" and again.attempts_total > 0
        assert b.lifecycle_summary()["pool_degraded"] is False
    finally:
        b.close()


# --- constructor option validation -------------------------------------------

def test_constructor_option_validation():
    HashcashBackend(batch_size="8")
    HashcashBackend(workers="1")
    HashcashBackend(workers="2")
    HashcashBackend(nonce_start="0")
    HashcashBackend(nonce_start=str(NONCE_MAX))
    for kwargs in (
        {"batch_size": "0"}, {"batch_size": "abc"}, {"batch_size": " 8"},
        {"workers": "0"}, {"workers": "abc"}, {"workers": " 2"}, {"workers": "+2"},
        {"nonce_start": "-1"}, {"nonce_start": "abc"}, {"nonce_start": "0x10"},
        {"nonce_start": "1_000"}, {"nonce_start": " 1"},
        {"nonce_start": str(NONCE_MAX + 1)},
        {"role": "admin"}, {"solver_lifecycle": "maybe"},
    ):
        with pytest.raises(BackendOptionError):
            HashcashBackend(**kwargs)


class _SpyMapping(dict):
    """A mapping that records every write attempt (F-A6: never mutated)."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.writes = []

    def __setitem__(self, key, value):
        self.writes.append(("set", key))
        super().__setitem__(key, value)

    def __delitem__(self, key):
        self.writes.append(("del", key))
        super().__delitem__(key)

    def pop(self, *a):
        self.writes.append(("pop", a))
        return super().pop(*a)

    def update(self, *a, **k):
        self.writes.append(("update",))
        return super().update(*a, **k)

    def clear(self):
        self.writes.append(("clear",))
        return super().clear()


def test_solve_options_default_no_mutation():
    b = HashcashBackend(workers=1)
    b.start()
    work = HashcashWork(4, target_from_expected_hashes(4))
    spy = _SpyMapping({"nonce_start": "5", "batch_size": "1"})
    r1 = b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 10)
    r2 = b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 10,
                 options=NO_OPTIONS)
    r3 = b.solve(_CTX, work, workers=1, deadline_monotonic=time.monotonic() + 10,
                 options=spy)
    assert r1.outcome == "solved" and r2.outcome == "solved" and r3.outcome == "solved"
    assert spy.writes == []
    assert dict(spy) == {"nonce_start": "5", "batch_size": "1"}
    # constructor-owned keys are never re-read from the options mapping
    assert r3.backend_metrics["nonce_start"] == 0
    assert r3.backend_metrics["batch_size"] == 4096
    b.close()


# --- calibration payload validation ------------------------------------------

def test_validate_calibration_rules():
    b = HashcashBackend()
    good = {"hash_fn": "sha256", "inner_hash_preimage_bytes": 40,
            "r_hash_per_s": "1000000", "c_vdf_s_per_squaring": "0.0000096"}
    cal = b.validate_calibration(good)
    assert isinstance(cal, HashcashCalibration)
    for mutate in (
        {"hash_fn": "sha1"}, {"inner_hash_preimage_bytes": 32},
        {"r_hash_per_s": "0"}, {"r_hash_per_s": "-1"}, {"r_hash_per_s": "notnum"},
        {"c_vdf_s_per_squaring": "0"}, {"c_vdf_s_per_squaring": "2"},
    ):
        bad = dict(good)
        bad.update(mutate)
        with pytest.raises(CalibrationError):
            b.validate_calibration(bad)


def test_source_text_has_no_forbidden_literals():
    import src.pow.backends.hashcash.backend as mod
    with open(mod.__file__, encoding="utf-8") as fh:
        text = fh.read()
    assert "math.exp" not in text
    assert "math.log" not in text
    assert '"logistic"' not in text.replace("'", '"')


# --- time to the first solution (F-04) ----------------------------------------
#
# backend_metrics["time_to_first_solution_s"] is the time from the solve's start to the
# first solution found by any worker (stamped by the winning worker itself). F-03 (campaign
# fixes stage 7, owner 2026-11-07): the returned solution is the first to arrive (the
# smallest-nonce rule, D-M2, is dropped); a persistent pool returns it at once and drains the
# other workers in the background (wait_drained), so its solve_wall_s holds no drain; a
# per-challenge solve still reaps its workers before returning. Lower bounds come from scripted sleeps;
# comparisons with solve_wall_s are orderings of one monotonic clock; the only upper bounds
# (one worker: solve_wall_s - ttf < 0.25 s) are generous.

_TTF = "time_to_first_solution_s"


class _ZeroDigest:
    def digest(self):
        return b"\x00" * 32


class _ScriptedHash:
    """hash_fn: the inner hash of a nonce in ``win_after`` sleeps that long and wins; any
    other inner hash sleeps ``other_sleep_s`` and never wins."""

    def __init__(self, win_after, other_sleep_s):
        self.win_after = dict(win_after)
        self.other_sleep_s = other_sleep_s

    def __call__(self, preimage):
        if len(preimage) != hc.INNER_HASH_PREIMAGE_BYTES:
            return hc.hashlib.sha256(preimage)
        nonce = int.from_bytes(preimage[32:], "big")
        if nonce in self.win_after:
            time.sleep(self.win_after[nonce])
            return _ZeroDigest()
        time.sleep(self.other_sleep_s)
        return _NeverDigest()


def _scripted_solve(win_after, other_sleep_s, workers, lifecycle="persistent", drain=None):
    # nonces stride across workers (worker i owns nonce_start + i, + workers, ...);
    # batch_size 1 checks the stop flag after every hash. ``drain`` (a list) receives the
    # background drain's record (stage 7), joined before close
    b = HashcashBackend(hash_fn=_ScriptedHash(win_after, other_sleep_s), workers=workers,
                        nonce_start=0, batch_size=1, solver_lifecycle=lifecycle)
    b.start()
    try:
        res = b.solve(_CTX, _WORK4, workers=workers, deadline_monotonic=time.monotonic() + 10)
        if drain is not None:
            drain.append(b.wait_drained())
        return res
    finally:
        b.close()


def test_a_persistent_solve_returns_the_first_solution_and_drains_in_the_background():
    # worker 0 wins after 0.2 s; worker 1 is inside a 1.0 s hash: stage 7 returns at once
    # (no drain in solve_wall_s) and drains worker 1 in the background
    drain = []
    res = _scripted_solve({0: 0.2}, 1.0, 2, "persistent", drain=drain)
    m = res.backend_metrics
    assert res.outcome == "solved" and m["winner_worker"] == 0
    assert int.from_bytes(res.solution_payload, "big") == 0
    ttf = m[_TTF]
    assert type(ttf) is float and 0.2 <= ttf <= res.solve_wall_s
    assert res.solve_wall_s < 1.0 and res.solve_wall_s - ttf < 0.25
    assert m["workers_pending_at_return"] == 1 and m["worker_failures"] == 0
    assert m["winner_rule"] == "first-arrived"
    assert m["hashes_attempted_per_worker"][1] == 0 and res.attempts_total == sum(
        m["hashes_attempted_per_worker"])
    (rec,) = drain
    assert rec["workers_pending"] == 1 and rec["workers_missing"] == [] and rec["error"] is None
    assert rec["drain_s"] > 0.3                     # worker 1 finished its 1.0 s hash
    assert multiprocessing.active_children() == []


def test_a_per_challenge_solve_still_reaps_its_workers_before_returning():
    res = _scripted_solve({0: 0.2}, 1.0, 2, "per-challenge")
    m = res.backend_metrics
    assert res.outcome == "solved" and m["winner_worker"] == 0
    ttf = m[_TTF]
    assert type(ttf) is float and 0.2 <= ttf <= res.solve_wall_s
    assert res.solve_wall_s >= 1.0 and res.solve_wall_s - ttf > 0.3
    assert m["workers_pending_at_return"] == 0
    assert multiprocessing.active_children() == []


@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_the_first_solution_to_arrive_is_returned_not_the_smallest_nonce(lifecycle):
    # worker 1 (nonce 1) wins first, at 0.2 s; worker 0 (nonce 0) would win at 1.0 s. Stage 7
    # (D-M2 dropped): worker 1's solution is returned
    res = _scripted_solve({0: 1.0, 1: 0.2}, 5.0, 2, lifecycle)
    m = res.backend_metrics
    assert res.outcome == "solved" and m["winner_worker"] == 1
    assert int.from_bytes(res.solution_payload, "big") == 1
    ttf = m[_TTF]
    assert 0.2 <= ttf <= res.solve_wall_s


def test_time_to_first_solution_with_one_worker_is_the_solve_wall_less_overhead():
    res = _scripted_solve({0: 0.3}, 1.0, 1)
    ttf = res.backend_metrics[_TTF]
    assert res.outcome == "solved"
    assert 0.3 <= ttf <= res.solve_wall_s and res.solve_wall_s - ttf < 0.25


def test_time_to_first_solution_per_challenge_single_worker_is_always_reported():
    # the winning worker stamps the time itself: a single per-challenge worker that exits
    # before the parent polls still reports it (a solved result never has None)
    b = HashcashBackend(hash_fn=_WinAll(), workers=1, solver_lifecycle="per-challenge")
    b.start()
    try:
        results = [b.solve(_CTX, _WORK4, workers=1, deadline_monotonic=time.monotonic() + 10)
                   for _ in range(5)]
    finally:
        b.close()
    for res in results:
        ttf = res.backend_metrics[_TTF]
        assert res.outcome == "solved"
        assert ttf is not None and 0 < ttf <= res.solve_wall_s


@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_every_solved_result_has_a_time_to_first_solution_within_its_wall(lifecycle):
    b = HashcashBackend(workers=2, solver_lifecycle=lifecycle)
    b.start()
    try:
        work = HashcashWork(2 ** 10, target_from_expected_hashes(2 ** 10))
        results = [b.solve(ChallengeContext(handle="A" * 165 + "BCDEFGH"[i], challenge_id=bytes(
            [i]) * 16, work_param=5000, challenge_payload=b""), work, workers=2,
            deadline_monotonic=time.monotonic() + 30) for i in range(6)]
    finally:
        b.close()
    for res in results:
        assert res.outcome == "solved"
        ttf = res.backend_metrics[_TTF]
        assert type(ttf) is float and 0 < ttf <= res.solve_wall_s


@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_time_to_first_solution_is_none_without_a_solution(lifecycle):
    work = HashcashWork(10 ** 9, target_from_expected_hashes(10 ** 9))
    b = HashcashBackend(hash_fn=_never_hash, workers=2, solver_lifecycle=lifecycle)
    b.start()
    try:
        late = b.solve(_CTX, work, workers=2, deadline_monotonic=time.monotonic() + 0.3)
        stopped = b.solve(_CTX, work, workers=2, deadline_monotonic=time.monotonic() + 30,
                          cancel=_FakeCancel(set_after=0.3))
    finally:
        b.close()
    assert late.outcome == "deadline" and stopped.outcome == "cancelled"
    for res in (late, stopped):
        assert _TTF in res.backend_metrics and res.backend_metrics[_TTF] is None
    b = HashcashBackend(hash_fn=_never_hash, workers=2, nonce_start=str(NONCE_MAX - 5),
                        solver_lifecycle=lifecycle)
    b.start()
    try:
        empty = b.solve(_CTX, work, workers=2, deadline_monotonic=None)
    finally:
        b.close()
    assert empty.outcome == "exhausted"
    assert _TTF in empty.backend_metrics and empty.backend_metrics[_TTF] is None
