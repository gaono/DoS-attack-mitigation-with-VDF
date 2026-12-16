"""Hashcash (SHA-256 threshold) PoW backend.

Everything Hashcash-specific lives here: seed derivation, the W -> target
work mapping, the multiprocessing solver (both lifecycles), verification, the
calibration payload, the geometric-median calibration helper and the
hash-rate probe. No token parsing, no HMAC, no growth, no framing, no JSONL,
and no VDF import. Effort arithmetic uses ``fractions`` and ``decimal`` only;
this module never imports the ``math`` module.
"""

import decimal
import hashlib
import multiprocessing
import queue as _queue
import signal
import threading
import time
import dataclasses
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
from typing import Any, Mapping, Optional

from src.pow.backends.base import (
    BackendLifecycleError,
    BackendOptionError,
    CalibrationError,
    CancellationToken,
    ChallengeContext,
    NO_OPTIONS,
    SolveResult,
    VerifyResult,
)

NAME = "hashcash-sha256"
WIRE_ID = 1
CHALLENGE_PAYLOAD_MAX_BYTES = 0
SOLUTION_MAX_BYTES = 8

HASHCASH_DOMAIN = b"POW-HASHCASH-SHA256/v1"
NONCE_BYTES = 8
NONCE_MAX = 2 ** 64 - 1
INNER_HASH_PREIMAGE_BYTES = 40  # 32-byte seed || 8-byte nonce
_HASH_SPACE = 2 ** 256

_SOLVER_LIFECYCLES = ("persistent", "per-challenge")
_ROLES = ("client", "server")
_JOIN_TIMEOUT_S = 2.0
_STARTUP_TIMEOUT_S = 10.0
_HEALTH_CHECK_TIMEOUT_S = 2.0
# Reported-job-exception policy for the persistent pool (plan section 7.1):
# a worker that catches an ordinary job exception reports ``worker_failure``
# and stays alive only provisionally; before the next solve is dispatched,
# every live worker must answer a bounded health-check ping, otherwise the
# pool is degraded. Death, hang, missing report or a failed check always
# degrades the pool; a worker is never recreated.
WORKER_FAILURE_POLICY_PERSISTENT = "health-check-before-next-solve"
WORKER_FAILURE_POLICY_PER_CHALLENGE = "per-challenge-no-pool"
_RESULT_POLL_S = 0.005
_CPU_ACCOUNTING_METHOD = "worker_process_time"
_DEFAULT_BATCH_SIZE = 4096
_DEFAULT_WORKERS = 1
_EXACT_MEDIAN_MAX_M = 128


# --- calibration object -------------------------------------------------------

@dataclass(frozen=True)
class HashcashCalibration:
    r_hash_per_s: str
    c_vdf_s_per_squaring: str
    inner_hash_preimage_bytes: int


@dataclass(frozen=True)
class HashcashWork:
    intended_expected_hashes: int
    target: int


# --- option parsing helpers ---------------------------------------------------

def _parse_uint_option(value, name, *, max_val):
    """Parse a constructor option that must be an unsigned integer.

    Accepts an ``int`` (direct construction in tests) or its exact decimal
    string (the ``--backend-option`` form): decimal digits only, no sign, no
    whitespace, no underscore, no ``0x``. Anything else is a
    ``BackendOptionError``.
    """
    if isinstance(value, bool):
        raise BackendOptionError(f"{name} must be an unsigned integer, not a bool")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        if not value.isdigit():
            raise BackendOptionError(
                f"{name} must be decimal digits only, got {value!r}"
            )
        parsed = int(value, 10)
    else:
        raise BackendOptionError(
            f"{name} must be an int or decimal string, got {type(value).__name__}"
        )
    if parsed < 0 or parsed > max_val:
        raise BackendOptionError(f"{name} must be in [0, {max_val}], got {parsed}")
    return parsed


def _parse_enum_option(value, name, choices):
    if not isinstance(value, str) or value not in choices:
        raise BackendOptionError(
            f"{name} must be one of {list(choices)}, got {value!r}"
        )
    return value


def target_from_expected_hashes(intended_expected_hashes: int) -> int:
    """``floor(2^256 / H)`` with ``H = 1`` giving the ``2^256`` sentinel."""
    if isinstance(intended_expected_hashes, bool) or not isinstance(intended_expected_hashes, int):
        raise ValueError("intended_expected_hashes must be an int")
    if intended_expected_hashes < 1:
        raise ValueError("intended_expected_hashes must be >= 1")
    return _HASH_SPACE // intended_expected_hashes


def expected_hashes_from_work(work: "HashcashWork"):
    """Effective expected hashes ``2^256 / target`` as an exact ``Fraction``."""
    return Fraction(_HASH_SPACE, work.target)


def target_to_hex(target: int) -> str:
    """Lowercase, variable-width hex with no ``0x`` prefix and no padding."""
    if isinstance(target, bool) or not isinstance(target, int):
        raise ValueError("target must be an int")
    if not (1 <= target <= _HASH_SPACE):
        raise ValueError("target must be in [1, 2**256]")
    return format(target, "x")


def _round_half_up(value: Fraction) -> int:
    """Round a non-negative ``Fraction`` to the nearest int, halves up."""
    floor = value.numerator // value.denominator
    remainder = value - floor
    if remainder > Fraction(1, 2):
        return floor + 1
    if remainder < Fraction(1, 2):
        return floor
    return floor + 1  # exact half rounds up


def derive_seed(hash_fn, handle: str, challenge_id: bytes) -> bytes:
    """seed = H(domain || u16be(len(handle)) || handle || challenge_id)."""
    handle_bytes = handle.encode("ascii")
    preimage = (
        HASHCASH_DOMAIN
        + len(handle_bytes).to_bytes(2, "big")
        + handle_bytes
        + challenge_id
    )
    return hash_fn(preimage).digest()


def exact_geometric_median(target: int, *, interval_bound: Decimal = Decimal("1e-55")) -> int:
    """Smallest ``m >= 1`` with ``1 - (1 - p)^m >= 1/2`` for ``p = target/2^256``.

    CALIBRATION / DIAGNOSTIC HELPER ONLY. Never called by ``work_params``,
    ``solve``, ``verify``, the selector, the server or the client request
    path. Uses ``decimal`` interval arithmetic with a conservative error
    bound and exact integer handling of the boundary cases; it never returns
    a wrong integer and raises ``ValueError`` rather than guessing when the
    interval is ambiguous.

    ``interval_bound`` is an **absolute** half-width on the computed ``x``
    (``x_lo = x - b``, ``x_hi = x + b``). Section 12.3 of the plan writes the
    bracket multiplicatively (``x*(1 +/- b)``); that relative form is stale --
    it cannot satisfy the section-12.3 boundary requirements simultaneously (a
    relative ``b`` at the documented default blows the absolute width up for
    ``target = 1``, whose ``x`` is of order ``2^256``, so the interval would
    never resolve and the required "returns without error" case would raise).
    The absolute half-width satisfies every listed boundary and the
    injected-ambiguity case.
    """
    if isinstance(target, bool) or not isinstance(target, int):
        raise ValueError("target must be an int")
    if not (1 <= target <= _HASH_SPACE):
        raise ValueError("target must be in [1, 2**256]")
    n = _HASH_SPACE
    # Small-m region (includes the p >= 1/2 boundary): resolve exactly with
    # integer arithmetic, where powers are cheap. This covers the sentinel,
    # the p ~ 1/2 boundary cases (whose true m is 1 or 2 but which lie far
    # inside any decimal interval bound), and every tiny-m target, without a
    # decimal near-boundary ambiguity. The condition is the exact median
    # inequality 2*(n - target)^m <= n^m.
    q_int = n - target
    for m in range(1, _EXACT_MEDIAN_MAX_M + 1):
        if 2 * pow(q_int, m) <= pow(n, m):
            return m

    d = len(str(n // target))
    precision = 60 + 2 * d
    for _ in range(2):
        with decimal.localcontext() as ctx:
            ctx.prec = precision
            qd = Decimal(n - target) / Decimal(n)
            neg_log_q = -qd.ln()
            x = Decimal(2).ln() / neg_log_q
            x_lo = x - interval_bound
            x_hi = x + interval_bound
            m_lo = int(x_lo.to_integral_value(rounding=decimal.ROUND_CEILING))
            m_hi = int(x_hi.to_integral_value(rounding=decimal.ROUND_CEILING))
        if m_lo == m_hi:
            return m_lo
        precision *= 2
    raise ValueError(f"geometric median ambiguous at target={target}")


def probe_hash_rate(hash_fn, seed: bytes, attempts: int, *,
                    batch_size: int = _DEFAULT_BATCH_SIZE) -> float:
    """Single-worker solver-loop rate (attempts per second, monotonic clock).

    Runs the solver's own ``_run_job`` over exactly ``attempts`` nonces against
    a target no digest can meet, so every per-attempt and per-batch cost of a
    real solve is timed: the call, the nonce encoding, the target compare, the
    counters, the deadline check and a stop check on a lock-protected shared
    integer (what a persistent worker reads). ``batch_size`` must be the batch
    size of the solver being calibrated, and ``attempts`` a multiple of it.

    The nonces are those of a real solve, 0 upward as worker 0 of 1 (A25-38):
    a probe near 2**64 timed larger ints than any solve reaches. The job ends
    through the stop check, after ``attempts // batch_size`` batches.
    """
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    if attempts > NONCE_MAX:
        raise ValueError(f"attempts must be <= {NONCE_MAX}")
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
        raise ValueError("batch_size must be an int >= 1")
    if attempts % batch_size:
        raise ValueError(f"attempts ({attempts}) must be a multiple of batch_size ({batch_size})")
    batches = attempts // batch_size
    stop_job = multiprocessing.get_context().Value("Q", 0, lock=True)
    job_id = 1  # stop_job stays 0: the shared value is read, as a worker reads it, but never set
    checks = 0

    def _should_stop(_job_id=job_id):
        nonlocal checks
        if stop_job.value == _job_id:
            return True
        checks += 1
        return checks > batches

    start = time.monotonic()
    out = _run_job(job_id, 0, 1, 0, batch_size, seed, 0, float("inf"),
                   _should_stop, hash_fn)
    elapsed = time.monotonic() - start
    if out[3] is not None or out[4] != attempts or out[7] is not None:
        raise RuntimeError(
            f"probe job did not run exactly {attempts} attempts: winner={out[3]} "
            f"attempts={out[4]} error={out[7]}/{out[8]}")
    if elapsed <= 0:
        elapsed = 1e-9
    return attempts / elapsed


def _hash_meets_target(hash_fn, seed: bytes, nonce: int, target: int) -> bool:
    digest = hash_fn(seed + nonce.to_bytes(NONCE_BYTES, "big")).digest()
    return int.from_bytes(digest, "big") < target


# --- worker job runner (module-level so it is picklable under spawn) ---------

def _run_job(job_id, worker_index, workers, nonce_start, batch_size, seed, target,
             deadline_monotonic, should_stop, hash_fn):
    """Run one nonce-striding job and return its result message.

    Result message: ``("result", job_id, worker_index, winner, attempts, cpu_s,
    exhausted, error_class, exception_name, found_at)``; ``found_at`` is the worker's
    ``time.monotonic()`` when its winning hash returned (None without a winner).
    ``should_stop`` is a zero-argument callable checked at every batch boundary.
    Any exception raised by the hash function (or anywhere in the loop) is reported as
    ``error_class = "worker_failure"`` with the exception class name only (no traceback).
    """
    attempts = 0
    winner = None
    found_at = None
    exhausted = False
    error_class = None
    exception_name = None
    cpu_start = time.process_time()
    try:
        nonce = nonce_start + worker_index
        if nonce > NONCE_MAX:
            exhausted = True
        else:
            last_owned = nonce_start + worker_index + workers * (
                (NONCE_MAX - nonce_start - worker_index) // workers
            )
            while True:
                if should_stop():
                    break
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    break
                batch_end = 0
                while batch_end < batch_size:
                    if nonce > last_owned:
                        exhausted = True
                        break
                    attempts += 1
                    if _hash_meets_target(hash_fn, seed, nonce, target):
                        winner = nonce
                        found_at = time.monotonic()  # F-04: stamped by the winner itself
                        break
                    nonce += workers
                    batch_end += 1
                if winner is not None or exhausted:
                    break
    except Exception as exc:  # reported, never re-raised out of the job
        error_class = "worker_failure"
        exception_name = type(exc).__name__
    cpu = time.process_time() - cpu_start
    return ("result", job_id, worker_index, winner, attempts, cpu, exhausted,
            error_class, exception_name, found_at)


def _worker_bootstrap():
    """Per-worker post-fork setup: restore default signal dispositions.

    The client process installs a Python-level SIGTERM handler (its shutdown
    flag) before forking its workers; a forked worker inherits that handler,
    which would turn ``Process.terminate()`` (SIGTERM) into a no-op inside a
    hung worker. Workers therefore reset SIGTERM/SIGINT to the default action
    so that termination by the parent always works.
    """
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, signal.SIG_DFL)
        except (ValueError, OSError):
            pass


def _per_challenge_worker(job_id, worker_index, workers, nonce_start, batch_size, seed,
                          target, deadline_monotonic, stop_event, result_queue, hash_fn):
    """Process-per-challenge worker: one job, one result, exit."""
    _worker_bootstrap()
    msg = _run_job(job_id, worker_index, workers, nonce_start, batch_size, seed, target,
                   deadline_monotonic, stop_event.is_set, hash_fn)
    try:
        result_queue.put(msg)
    finally:
        if msg[3] is not None:
            stop_event.set()


def _persistent_worker(worker_index, job_queue, result_queue, stop_job, hash_fn):
    """Long-lived worker: answers pings, runs jobs by id, exits on shutdown.

    ``stop_job`` is a shared integer; a job stops when ``stop_job.value`` equals
    its own ``job_id`` (a value from an earlier job never matches a later one).
    """
    _worker_bootstrap()
    while True:
        msg = job_queue.get()
        kind = msg[0]
        if kind == "shutdown":
            return
        if kind == "ping":
            result_queue.put(("pong", msg[1], worker_index, multiprocessing.current_process().pid))
            continue
        if kind != "job":
            continue
        (_, job_id, seed, target, nonce_start, workers, batch_size,
         deadline_monotonic) = msg

        def _should_stop(_job_id=job_id):
            return stop_job.value == _job_id

        out = _run_job(job_id, worker_index, workers, nonce_start, batch_size, seed,
                       target, deadline_monotonic, _should_stop, hash_fn)
        if out[3] is not None:
            # first-found-wins: stop the other workers on this job
            stop_job.value = job_id
        result_queue.put(out)


class _PersistentPool:
    """Owned resources of a started persistent client-role backend."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.stop_job = ctx.Value("Q", 0, lock=True)
        self.result_queue = ctx.Queue()
        self.job_queues = []
        self.procs = []
        self.failed = set()  # worker indexes known dead / terminated
        # set after a solve in which a live worker reported worker_failure;
        # cleared by the health check that precedes the next dispatch
        self.health_check_pending = False

    def live_indexes(self):
        return [i for i, p in enumerate(self.procs)
                if i not in self.failed and p.is_alive()]

    def owned_queue_count(self):
        return len(self.job_queues) + 1


class HashcashBackend:
    """SHA-256 threshold PoW backend satisfying ``PoWBackend``."""

    name = NAME
    wire_id = WIRE_ID
    challenge_payload_max_bytes = CHALLENGE_PAYLOAD_MAX_BYTES
    solution_max_bytes = SOLUTION_MAX_BYTES

    def __init__(self, hash_fn=hashlib.sha256, *, solver_lifecycle="persistent",
                 batch_size=_DEFAULT_BATCH_SIZE, workers=_DEFAULT_WORKERS,
                 nonce_start=0, role="client", **unknown):
        if unknown:
            raise BackendOptionError(
                f"unknown backend option '{next(iter(unknown))}'"
            )
        if not callable(hash_fn):
            raise BackendOptionError("hash_fn must be callable")
        self._hash_fn = hash_fn
        self._solver_lifecycle = _parse_enum_option(
            solver_lifecycle, "solver_lifecycle", _SOLVER_LIFECYCLES)
        self._batch_size = _parse_uint_option(batch_size, "batch_size", max_val=NONCE_MAX)
        if self._batch_size < 1:
            raise BackendOptionError("batch_size must be >= 1")
        self._workers = _parse_uint_option(workers, "workers", max_val=NONCE_MAX)
        if self._workers < 1:
            raise BackendOptionError("workers must be >= 1")
        self._nonce_start = _parse_uint_option(nonce_start, "nonce_start", max_val=NONCE_MAX)
        self._role = _parse_enum_option(role, "role", _ROLES)

        # A transient availability probe would go here; SHA-256 is always
        # available. The constructor retains nothing.
        self._state = "constructed"
        self._start_count = 0
        self._close_count = 0
        self._backend_start_s = None
        self._backend_close_s = None
        self._close_errors: list = []
        self._startup_failures = 0
        self._worker_init_overhead_s = None
        self._mp_context = None
        self._start_method = None
        self._pool: Optional[_PersistentPool] = None
        self._pool_degraded = False
        self._degraded_reason = None
        self._workers_terminated_at_close = 0
        self._last_job_id = 0
        self._stale_results_discarded_total = 0
        self._worker_failures_reported_total = 0
        self._health_checks_total = 0
        self._health_checks_passed = 0
        self._health_checks_failed = 0
        self._last_health_check_s = None
        self._solve_lock = threading.Lock()
        # F-03 (campaign fixes, stage 7): the persistent pool returns the first valid solution at
        # once and drains the other workers of that job in a background thread, which the next
        # solve, close() and wait_drained() join first
        self._drain_thread: Optional[threading.Thread] = None
        self._last_drain: Optional[dict] = None
        self._background_drains_total = 0
        self._background_drain_missing_total = 0

    # -- calibration / work --------------------------------------------------

    def validate_calibration(self, payload: Mapping[str, Any]) -> HashcashCalibration:
        if not isinstance(payload, Mapping):
            raise CalibrationError("backend_payload must be a mapping")
        hash_name = payload.get("hash_fn")
        if hash_name != "sha256":
            raise CalibrationError(f"hash_fn must be 'sha256', got {hash_name!r}")
        preimage = payload.get("inner_hash_preimage_bytes")
        if preimage != INNER_HASH_PREIMAGE_BYTES:
            raise CalibrationError(
                f"inner_hash_preimage_bytes must be {INNER_HASH_PREIMAGE_BYTES}, got {preimage!r}"
            )
        r_hash = self._require_decimal(payload, "r_hash_per_s", low=0, high=Fraction(10 ** 12))
        c_vdf = self._require_decimal(payload, "c_vdf_s_per_squaring", low=0, high=Fraction(1))
        return HashcashCalibration(
            r_hash_per_s=str(payload["r_hash_per_s"]),
            c_vdf_s_per_squaring=str(payload["c_vdf_s_per_squaring"]),
            inner_hash_preimage_bytes=INNER_HASH_PREIMAGE_BYTES,
        )

    @staticmethod
    def _require_decimal(payload, key, *, low, high):
        if key not in payload:
            raise CalibrationError(f"backend_payload missing {key}")
        raw = payload[key]
        if not isinstance(raw, str):
            raise CalibrationError(f"{key} must be a decimal string, got {type(raw).__name__}")
        try:
            value = Fraction(raw)
        except (ValueError, ZeroDivisionError) as exc:
            raise CalibrationError(f"{key} is not a parseable decimal: {raw!r}") from exc
        if not (Fraction(low) < value <= high):
            raise CalibrationError(f"{key} must be in (0, {high}], got {raw}")
        return value

    def work_params(self, work_param: int, backend_calibration: Any) -> HashcashWork:
        if isinstance(work_param, bool) or not isinstance(work_param, int):
            raise ValueError("work_param must be an int")
        if work_param < 0:
            raise ValueError("work_param must be >= 0")
        if not isinstance(backend_calibration, HashcashCalibration):
            raise ValueError("backend_calibration must be a HashcashCalibration")
        c_vdf = Fraction(backend_calibration.c_vdf_s_per_squaring)
        r_hash = Fraction(backend_calibration.r_hash_per_s)
        x = work_param * c_vdf * r_hash  # exact expected hashes
        intended = max(1, _round_half_up(x))
        if intended > _HASH_SPACE:
            raise ValueError("intended_expected_hashes exceeds 2**256")
        target = target_from_expected_hashes(intended)
        return HashcashWork(intended_expected_hashes=intended, target=target)

    def build_challenge_payload(self, challenge_id: bytes, backend_work: Any) -> bytes:
        return b""

    def decode_solution(self, solution_payload: bytes) -> int:
        if not isinstance(solution_payload, (bytes, bytearray)):
            raise ValueError("solution must be bytes")
        if len(solution_payload) != NONCE_BYTES:
            raise ValueError(f"solution must be exactly {NONCE_BYTES} bytes")
        return int.from_bytes(bytes(solution_payload), "big")

    # -- verify --------------------------------------------------------------

    def verify(self, ctx: ChallengeContext, backend_work: Any,
               solution_payload: bytes) -> VerifyResult:
        if self._state != "started":
            error_class = "not_started" if self._state == "constructed" else "closed"
            return VerifyResult(
                valid=False, reason=error_class, backend_verify_s=0.0,
                backend_metrics={"error_class": error_class},
            )
        start = time.monotonic()
        try:
            # Only a ValueError raised by decode_solution is an expected
            # malformed-solution rejection; everything else is unexpected.
            try:
                nonce = self.decode_solution(solution_payload)
            except ValueError as exc:
                return VerifyResult(
                    False, "bad_solution_length", time.monotonic() - start,
                    {"exception": type(exc).__name__},
                )
            work = backend_work
            seed = derive_seed(self._hash_fn, ctx.handle, ctx.challenge_id)
            meets = _hash_meets_target(self._hash_fn, seed, nonce, work.target)
            elapsed = time.monotonic() - start
            metrics = {
                "target_hex": target_to_hex(work.target),
                "intended_expected_hashes": work.intended_expected_hashes,
                "effective_expected_hashes": str(expected_hashes_from_work(work)),
            }
            if meets:
                return VerifyResult(True, "ok", elapsed, metrics)
            return VerifyResult(False, "target_not_met", elapsed, metrics)
        except Exception as exc:  # never leak
            elapsed = time.monotonic() - start
            return VerifyResult(
                False, "verify_exception", elapsed,
                {"error_class": "internal", "exception": type(exc).__name__},
            )

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        if self._state == "started":
            return
        if self._state == "closed":
            raise BackendLifecycleError("cannot restart a closed backend")
        t0 = time.monotonic()
        step = "context"
        try:
            self._mp_context = multiprocessing.get_context()
            self._start_method = self._mp_context.get_start_method()
            if self._solver_lifecycle == "persistent" and self._role == "client":
                step = "pool"
                self._start_persistent_pool()
                self._worker_init_overhead_s = time.monotonic() - t0
            else:
                self._worker_init_overhead_s = None
        except Exception as exc:
            self._startup_failures += 1
            self._release_resources()
            self._state = "closed"
            raise BackendLifecycleError(
                f"start failed at step {step!r}: {type(exc).__name__}: {exc}") from exc
        self._backend_start_s = time.monotonic() - t0
        self._start_count += 1
        self._state = "started"

    def _start_persistent_pool(self) -> None:
        ctx = self._mp_context
        pool = _PersistentPool(ctx)
        self._pool = pool  # owned from here on; released on any failure
        for i in range(self._workers):
            jq = ctx.Queue()
            pool.job_queues.append(jq)
            proc = ctx.Process(
                target=_persistent_worker,
                args=(i, jq, pool.result_queue, pool.stop_job, self._hash_fn),
                daemon=True,
            )
            proc.start()
            pool.procs.append(proc)
        # Warm-up: every worker must answer a ping (proves it is running and
        # has finished its bootstrap); the elapsed time is the real one-time
        # worker_initialization_overhead_s.
        token = int(time.monotonic_ns() & 0xFFFFFFFF)
        for jq in pool.job_queues:
            jq.put(("ping", token))
        pending = set(range(self._workers))
        deadline = time.monotonic() + _STARTUP_TIMEOUT_S
        while pending:
            for i in list(pending):
                if not pool.procs[i].is_alive():
                    raise RuntimeError(f"worker {i} exited during startup")
            try:
                msg = pool.result_queue.get(timeout=0.05)
            except _queue.Empty:
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        f"workers {sorted(pending)} did not answer the startup ping "
                        f"within {_STARTUP_TIMEOUT_S}s")
                continue
            if msg[0] == "pong" and msg[1] == token:
                pending.discard(msg[2])

    def _release_resources(self) -> None:
        """Stop every owned worker and close every owned queue. Never raises."""
        pool = self._pool
        if pool is not None:
            live = [i for i, p in enumerate(pool.procs) if p.is_alive()]
            for i in live:
                try:
                    pool.job_queues[i].put(("shutdown",))
                except Exception as exc:
                    self._close_errors.append(f"shutdown-send worker {i}: {type(exc).__name__}: {exc}")
            for i in live:
                try:
                    pool.procs[i].join(timeout=_JOIN_TIMEOUT_S)
                except Exception as exc:
                    self._close_errors.append(f"join worker {i}: {type(exc).__name__}: {exc}")
            for i, proc in enumerate(pool.procs):
                if proc.is_alive():
                    try:
                        proc.terminate()
                        proc.join(timeout=_JOIN_TIMEOUT_S)
                        self._workers_terminated_at_close += 1
                    except Exception as exc:
                        self._close_errors.append(f"terminate worker {i}: {type(exc).__name__}: {exc}")
                    if proc.is_alive():
                        try:
                            proc.kill()
                            proc.join(timeout=_JOIN_TIMEOUT_S)
                        except Exception as exc:
                            self._close_errors.append(f"kill worker {i}: {type(exc).__name__}: {exc}")
                    if proc.is_alive():
                        self._close_errors.append(f"worker {i} (pid {proc.pid}) survived close()")
            # Every queue the parent ever wrote to owns a feeder thread in the
            # parent; each message is tiny (far below the pipe buffer), so
            # joining that thread cannot block, and joining it guarantees that
            # no thread outlives close() (a later fork from this process would
            # otherwise be a fork from a multi-threaded process). The parent
            # never writes to the result queue in production, so its join is
            # a no-op there; a test that injects a message keeps the guarantee.
            for q in list(pool.job_queues) + [pool.result_queue]:
                try:
                    q.close()
                    q.join_thread()
                except Exception as exc:
                    self._close_errors.append(f"queue close: {type(exc).__name__}: {exc}")
            self._pool = None
        self._mp_context = None

    def wait_drained(self) -> Optional[dict]:
        """F-03 (stage 7): join the background drain of the last solve, if any (bounded: the
        drain waits _JOIN_TIMEOUT_S at most, then terminates its stragglers); return the record
        of the drain it joined, None when there was none."""
        thread = self._drain_thread
        if thread is None:
            return None
        thread.join()
        self._drain_thread = None
        return self._last_drain

    def complete_counts(self, result: SolveResult) -> SolveResult:
        """OPEN-7b (owner, 2026-11-08): ``result`` with the hashes of the workers drained after
        it returned (each worker's count up to its stop): the per-worker list and
        ``attempts_total`` cover every worker. Joins the drain first, so a caller calls it after
        its Phase B (it never delays the submission). ``result`` unchanged when it had no
        pending worker or is not the last drained job's."""
        self.wait_drained()
        metrics = result.backend_metrics or {}
        record = self._last_drain
        if not metrics.get("workers_pending_at_return") or metrics.get("attempts_complete") \
                or record is None or record.get("job_id") != metrics.get("job_id"):
            return result
        per = list(metrics["hashes_attempted_per_worker"])
        for index, attempts in record["attempts_per_worker"].items():
            per[int(index)] = attempts
        merged = dict(metrics, hashes_attempted_per_worker=per, attempts_complete=True,
                      drained_attempts=sum(record["attempts_per_worker"].values()))
        return dataclasses.replace(result, attempts_total=sum(per), backend_metrics=merged)

    def close(self) -> None:
        if self._state == "closed":
            self._close_count += 1
            return
        self.wait_drained()
        t0 = time.monotonic()
        try:
            self._release_resources()
        except Exception as exc:  # never raise
            self._close_errors.append(f"{type(exc).__name__}: {exc}")
        self._backend_close_s = time.monotonic() - t0
        self._close_count += 1
        self._state = "closed"

    def _workers_active(self) -> int:
        pool = self._pool
        if pool is None:
            return 0
        return len(pool.live_indexes())

    def _resources_owned(self) -> int:
        pool = self._pool
        if pool is None:
            return 0
        return self._workers_active() + pool.owned_queue_count()

    def lifecycle_summary(self) -> dict:
        pool = self._pool
        return {
            "backend": self.name,
            "state": self._state,
            "role": self._role,
            "start_count": self._start_count,
            "close_count": self._close_count,
            "backend_start_s": self._backend_start_s,
            "backend_close_s": self._backend_close_s,
            "close_errors": list(self._close_errors),
            "resources_owned": self._resources_owned(),
            "workers": self._workers,
            "workers_active": self._workers_active(),
            "worker_pids": [p.pid for p in pool.procs] if pool is not None else [],
            "solver_lifecycle": self._solver_lifecycle,
            "start_method": self._start_method,
            "nonce_start": self._nonce_start,
            "batch_size": self._batch_size,
            "worker_initialization_overhead_s": self._worker_init_overhead_s,
            "cpu_accounting_method": _CPU_ACCOUNTING_METHOD,
            "workers_terminated_at_close": self._workers_terminated_at_close,
            "pool_degraded": self._pool_degraded,
            "degraded_reason": self._degraded_reason,
            "startup_failures": self._startup_failures,
            "last_job_id": self._last_job_id,
            "stale_results_discarded_total": self._stale_results_discarded_total,
            "join_timeout_s": _JOIN_TIMEOUT_S,
            "worker_failure_policy": self._worker_failure_policy(),
            "worker_failures_reported_total": self._worker_failures_reported_total,
            "health_check_pending": bool(pool is not None and pool.health_check_pending),
            "health_check_timeout_s": _HEALTH_CHECK_TIMEOUT_S,
            "health_checks_total": self._health_checks_total,
            "health_checks_passed": self._health_checks_passed,
            "health_checks_failed": self._health_checks_failed,
            "last_health_check_s": self._last_health_check_s,
            "background_drains_total": self._background_drains_total,
            "background_drain_missing_total": self._background_drain_missing_total,
        }

    def _worker_failure_policy(self) -> str:
        if self._solver_lifecycle == "persistent":
            return WORKER_FAILURE_POLICY_PERSISTENT
        return WORKER_FAILURE_POLICY_PER_CHALLENGE

    # -- solve ---------------------------------------------------------------

    def solve(self, ctx: ChallengeContext, backend_work: Any, *,
              workers: int,
              deadline_monotonic: Optional[float],
              cancel: Optional[CancellationToken] = None,
              options: Mapping[str, str] = NO_OPTIONS) -> SolveResult:
        if self._state != "started":
            error_class = "not_started" if self._state == "constructed" else "closed"
            return self._error_result(workers, error_class,
                                      f"backend not started (state={self._state})")
        if self._role != "client":
            return self._error_result(workers, "role_mismatch",
                                      f"solve unavailable in role {self._role}")
        # F-03 (stage 7): the previous solve's background drain settles the pool's state
        # (degradation, pending health check) before this solve reads it
        previous_drain = self.wait_drained()
        if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
            return self._error_result(self._workers, "workers_mismatch",
                                      f"workers must be >= 1, got {workers!r}",
                                      workers_requested=workers)
        if self._solver_lifecycle == "persistent":
            if workers != self._workers:
                return self._error_result(self._workers, "workers_mismatch",
                                          f"persistent pool has {self._workers} workers; "
                                          f"{workers} requested",
                                          workers_requested=workers)
            if self._pool_degraded:
                return self._error_result(
                    self._workers, "workers_mismatch",
                    f"persistent pool degraded: {self._degraded_reason}",
                    workers_requested=workers)
        if not self._solve_lock.acquire(blocking=False):
            return self._error_result(workers, "busy",
                                      "a solve is already in progress on this backend")
        try:
            try:
                health_check = None
                if self._solver_lifecycle == "persistent" and self._pool.health_check_pending:
                    health_check = self._health_check_pool()
                    if not health_check["passed"]:
                        return self._error_result(
                            self._workers, "workers_mismatch",
                            f"persistent pool degraded: {self._degraded_reason}",
                            workers_requested=workers, health_check=health_check)
                return self._run_solve(ctx, backend_work, workers, deadline_monotonic, cancel,
                                       health_check=health_check,
                                       previous_drain=previous_drain)
            except Exception as exc:  # the public boundary never raises
                return self._error_result(
                    workers, "internal",
                    f"unexpected failure inside solve: {type(exc).__name__}",
                    exception=type(exc).__name__)
        finally:
            self._solve_lock.release()

    def _error_result(self, workers, error_class, message, *, workers_requested=None,
                      exception=None, health_check=None):
        metrics = {"error_class": error_class, "error": message,
                   "workers_configured": self._workers,
                   "workers_active": self._workers_active(),
                   "pool_degraded": self._pool_degraded,
                   "solver_lifecycle": self._solver_lifecycle}
        if self._pool_degraded:
            metrics["degraded_reason"] = self._degraded_reason
        if workers_requested is not None:
            metrics["workers_requested"] = workers_requested
        if exception is not None:
            metrics["exception"] = exception
        if health_check is not None:
            metrics["health_check"] = health_check
        return SolveResult(
            solution_payload=None, outcome="error", solve_wall_s=0.0,
            solve_cpu_s=None, workers=workers, attempts_total=None,
            backend_metrics=metrics,
        )

    def _run_solve(self, ctx, work, workers, deadline_monotonic, cancel, *, health_check=None,
                   previous_drain=None):
        # Validate the opaque work object here so that a malformed object is
        # reported (error_class="internal") instead of raising.
        target = work.target
        if isinstance(target, bool) or not isinstance(target, int) or not (1 <= target <= _HASH_SPACE):
            raise ValueError("backend_work.target is not a valid target")
        intended = work.intended_expected_hashes
        seed = derive_seed(self._hash_fn, ctx.handle, ctx.challenge_id)
        self._last_job_id += 1
        job_id = self._last_job_id
        wall_start = time.monotonic()
        pending = []
        if self._solver_lifecycle == "persistent":
            (results, dispatch_overhead, terminated, cancelled, deadline_hit, stale, first_at,
             pending) = self._dispatch_persistent(job_id, seed, target, workers,
                                                  deadline_monotonic, cancel)
        else:
            results, dispatch_overhead, terminated, cancelled, deadline_hit, stale, first_at = \
                self._dispatch_per_challenge(job_id, seed, target, workers, deadline_monotonic, cancel)
        wall = time.monotonic() - wall_start
        # F-04: the time to the first valid solution the parent saw, from the solve's start
        first_s = None if first_at is None else first_at - wall_start
        return self._assemble_result(work, target, intended, job_id, workers, results,
                                     dispatch_overhead, terminated, cancelled, deadline_hit,
                                     stale, wall, health_check=health_check,
                                     time_to_first_solution_s=first_s, pending=pending,
                                     previous_drain=previous_drain)

    # -- persistent pool health check (reported-job-exception policy) ---------

    def _health_check_pool(self) -> dict:
        """Ping every live persistent worker and wait (bounded) for every pong.

        Runs under the solve lock, before the next job is dispatched, when a
        live worker reported ``worker_failure`` in an earlier solve. A worker
        that is dead or does not answer within ``_HEALTH_CHECK_TIMEOUT_S`` is
        terminated (bounded), marked failed, and the pool is degraded; the
        worker is never replaced. Returns a JSON-safe description of the check.
        """
        pool = self._pool
        t0 = time.monotonic()
        self._health_checks_total += 1
        # every worker not already known failed must answer; a worker that has
        # died since the last solve is a failed worker, not an absent one
        expected = [i for i in range(len(pool.procs)) if i not in pool.failed]
        live = [i for i in expected if pool.procs[i].is_alive()]
        token = ("health", self._health_checks_total, int(time.monotonic_ns() & 0xFFFFFFFF))
        for i in live:
            pool.job_queues[i].put(("ping", token))
        pending = set(live)
        responded = []
        stale = 0
        deadline = t0 + _HEALTH_CHECK_TIMEOUT_S
        while pending:
            for i in list(pending):
                if not pool.procs[i].is_alive():
                    pending.discard(i)  # dead: reported below as failed
            if not pending:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                msg = pool.result_queue.get(timeout=min(_RESULT_POLL_S * 10, remaining))
            except _queue.Empty:
                continue
            if msg[0] == "pong" and msg[1] == token and msg[2] in pending:
                pending.discard(msg[2])
                responded.append(msg[2])
            else:
                stale += 1
        failed = sorted(set(expected) - set(responded))
        terminated = 0
        for i in failed:
            proc = pool.procs[i]
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=_JOIN_TIMEOUT_S)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=_JOIN_TIMEOUT_S)
                terminated += 1
            pool.failed.add(i)
        elapsed = time.monotonic() - t0
        self._stale_results_discarded_total += stale
        self._last_health_check_s = elapsed
        pool.health_check_pending = False
        if failed:
            self._health_checks_failed += 1
            self._pool_degraded = True
            self._degraded_reason = (
                f"health check failed: workers {failed} did not answer within "
                f"{_HEALTH_CHECK_TIMEOUT_S}s ({terminated} terminated)")
        else:
            self._health_checks_passed += 1
        return {
            "performed": True,
            "passed": not failed,
            "elapsed_s": elapsed,
            "workers_checked": len(expected),
            "workers_responded": sorted(responded),
            "workers_failed": failed,
            "workers_terminated": terminated,
            "stale_results_discarded": stale,
            "timeout_s": _HEALTH_CHECK_TIMEOUT_S,
        }

    # -- persistent dispatch ---------------------------------------------------

    def _dispatch_persistent(self, job_id, seed, target, workers, deadline_monotonic, cancel):
        pool = self._pool
        dispatch_start = time.monotonic()
        job = ("job", job_id, seed, target, self._nonce_start, workers, self._batch_size,
               deadline_monotonic)
        for jq in pool.job_queues:
            jq.put(job)
        dispatch_overhead = time.monotonic() - dispatch_start

        results = {}
        cancelled = False
        deadline_hit = False
        stale = 0
        stopped = False
        wait_deadline = None  # bounded wait once the job is stopped
        first_solution_at = None  # F-04: the earliest winning worker's own stamp

        def _stop():
            pool.stop_job.value = job_id

        while len(results) < workers:
            if wait_deadline is not None and time.monotonic() >= wait_deadline:
                break
            if not stopped:
                if cancel is not None and cancel.is_set():
                    cancelled = True
                    stopped = True
                    _stop()
                    wait_deadline = time.monotonic() + _JOIN_TIMEOUT_S
                elif deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    deadline_hit = True
                    stopped = True
                    _stop()
                    wait_deadline = time.monotonic() + _JOIN_TIMEOUT_S
            # a worker that died cannot report: stop waiting for it
            missing_dead = [i for i in range(workers)
                            if i not in results and not pool.procs[i].is_alive()]
            if missing_dead and not stopped:
                stopped = True
                _stop()
                wait_deadline = time.monotonic() + _JOIN_TIMEOUT_S
            try:
                msg = pool.result_queue.get(timeout=_RESULT_POLL_S)
            except _queue.Empty:
                continue
            if msg[0] != "result" or msg[1] != job_id:
                stale += 1
                continue
            index = msg[2]
            if index in results or not (0 <= index < workers):
                stale += 1
                continue
            results[index] = msg[3:]
            if msg[3] is not None and (first_solution_at is None or msg[9] < first_solution_at):
                first_solution_at = msg[9]
            if msg[3] is not None and not stopped:
                stopped = True
                _stop()
                # F-03 (campaign fixes, stage 7; owner 2026-11-07): the first valid solution is
                # returned at once; the other workers of this job (told to stop) are drained in
                # the background, under the same bounded wait and the same failure rules
                # a worker already dead cannot report: it is missing in this row, as before
                # (F-13); only live workers are drained
                unreported = [i for i in range(workers) if i not in results]
                dead = [i for i in unreported if not pool.procs[i].is_alive()]
                pending = [i for i in unreported if i not in dead]
                for i in dead:
                    pool.failed.add(i)
                if dead:
                    self._pool_degraded = True
                    self._degraded_reason = (f"workers {dead} did not report for job {job_id}"
                                             f" (0 terminated)")
                reported_failures = sum(1 for r in results.values() if r[4] is not None)
                if reported_failures:
                    self._worker_failures_reported_total += reported_failures
                    pool.health_check_pending = True
                self._stale_results_discarded_total += stale
                if pending:
                    self._drain_thread = threading.Thread(
                        target=self._drain_job, name=f"hashcash-drain-{job_id}", daemon=True,
                        args=(job_id, pending, time.monotonic() + _JOIN_TIMEOUT_S))
                    self._drain_thread.start()
                return (results, dispatch_overhead, 0, False, False, stale, first_solution_at,
                        pending)

        # Workers stop themselves at the deadline; if every worker reported
        # without a winner and the deadline has passed, the outcome is deadline.
        if not cancelled and not deadline_hit:
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                deadline_hit = True
            elif cancel is not None and cancel.is_set():
                cancelled = True

        # Workers that did not report are either dead or unresponsive: terminate
        # them (bounded) and degrade the pool. Never recreate a worker here.
        terminated = 0
        missing = [i for i in range(workers) if i not in results]
        for i in missing:
            proc = pool.procs[i]
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=_JOIN_TIMEOUT_S)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=_JOIN_TIMEOUT_S)
                terminated += 1
            pool.failed.add(i)
        if missing:
            self._pool_degraded = True
            self._degraded_reason = (
                f"workers {missing} did not report for job {job_id}"
                f" ({terminated} terminated)")
        # A live worker that reported a job exception stays only provisionally:
        # the next solve must first pass the bounded health check.
        reported_failures = sum(1 for r in results.values() if r[4] is not None)
        if reported_failures:
            self._worker_failures_reported_total += reported_failures
            pool.health_check_pending = True
        # ensure no stale stop value can match a future job (job ids only grow)
        self._stale_results_discarded_total += stale
        return (results, dispatch_overhead, terminated, cancelled, deadline_hit, stale,
                first_solution_at, [])

    def _drain_job(self, job_id, pending, wait_deadline):
        """F-03 (stage 7): the background drain of a solved job: collect the result of every
        ``pending`` worker (told to stop) until ``wait_deadline``; then, as the in-line
        collection did, terminate the workers that did not report (bounded) and degrade the
        pool, and mark a reported worker failure for the next solve's health check. Records
        the drain in ``_last_drain``. Never raises (a failure is recorded)."""
        pool = self._pool
        t0 = time.monotonic()
        waiting, stale, failures, error = set(pending), 0, 0, None
        # OPEN-7b (owner, 2026-11-08): each drained worker's hashes up to its stop
        counts = {}
        try:
            while waiting and time.monotonic() < wait_deadline:
                try:
                    msg = pool.result_queue.get(
                        timeout=max(0.0, min(_RESULT_POLL_S, wait_deadline - time.monotonic())))
                except _queue.Empty:
                    continue
                if msg[0] != "result" or msg[1] != job_id or msg[2] not in waiting:
                    stale += 1
                    continue
                waiting.discard(msg[2])
                counts[str(msg[2])] = msg[4]
                if msg[7] is not None:
                    failures += 1
            missing = sorted(waiting)
            terminated = 0
            for i in missing:
                proc = pool.procs[i]
                if proc.is_alive():
                    proc.terminate()
                    proc.join(timeout=_JOIN_TIMEOUT_S)
                    if proc.is_alive():
                        proc.kill()
                        proc.join(timeout=_JOIN_TIMEOUT_S)
                    terminated += 1
                pool.failed.add(i)
            if missing:
                self._pool_degraded = True
                self._degraded_reason = (f"workers {missing} did not report for job {job_id}"
                                         f" ({terminated} terminated)")
            if failures:
                self._worker_failures_reported_total += failures
                pool.health_check_pending = True
        except Exception as exc:  # recorded, never raised
            missing, terminated = sorted(waiting), 0
            error = f"{type(exc).__name__}: {exc}"
        self._stale_results_discarded_total += stale
        self._background_drains_total += 1
        self._background_drain_missing_total += len(missing)
        self._last_drain = {"job_id": job_id, "drain_s": time.monotonic() - t0,
                            "workers_pending": len(pending), "workers_missing": missing,
                            "workers_terminated": terminated, "worker_failures": failures,
                            "stale_results_discarded": stale, "error": error,
                            "attempts_per_worker": counts}

    # -- per-challenge dispatch ------------------------------------------------

    def _dispatch_per_challenge(self, job_id, seed, target, workers, deadline_monotonic, cancel):
        ctx_mp = self._mp_context
        stop_event = ctx_mp.Event()
        result_queue = ctx_mp.Queue()
        dispatch_start = time.monotonic()
        procs = []
        for i in range(workers):
            proc = ctx_mp.Process(
                target=_per_challenge_worker,
                args=(job_id, i, workers, self._nonce_start, self._batch_size, seed, target,
                      deadline_monotonic, stop_event, result_queue, self._hash_fn),
                daemon=True,
            )
            proc.start()
            procs.append(proc)
        dispatch_overhead = time.monotonic() - dispatch_start

        cancelled = False
        deadline_hit = False
        while any(p.is_alive() for p in procs):
            if cancel is not None and cancel.is_set():
                cancelled = True
                stop_event.set()
                break
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                deadline_hit = True
                stop_event.set()
                break
            if stop_event.is_set():
                break
            time.sleep(_RESULT_POLL_S)

        if not cancelled and not deadline_hit:
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                deadline_hit = True
            elif cancel is not None and cancel.is_set():
                cancelled = True

        # Reap first (bounded join, then terminate stragglers, then kill as the
        # last resort): result messages are tiny, so a reporting worker never
        # blocks on its put. No child survives this call.
        terminated = 0
        for proc in procs:
            proc.join(timeout=_JOIN_TIMEOUT_S)
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=_JOIN_TIMEOUT_S)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=_JOIN_TIMEOUT_S)
                terminated += 1
        results = {}
        stale = 0
        while True:
            try:
                msg = result_queue.get_nowait()
            except Exception:
                break
            if msg[0] != "result" or msg[1] != job_id or msg[2] in results:
                stale += 1
                continue
            results[msg[2]] = msg[3:]
        # F-04: the earliest winning worker's own stamp (results[i][6] = found_at)
        first_solution_at = min((r[6] for r in results.values() if r[0] is not None),
                                default=None)
        try:
            result_queue.cancel_join_thread()
            result_queue.close()
        except Exception:
            pass
        return (results, dispatch_overhead, terminated, cancelled, deadline_hit, stale,
                first_solution_at)

    # -- result assembly -------------------------------------------------------

    def _assemble_result(self, work, target, intended, job_id, workers, results,
                         dispatch_overhead, terminated, cancelled, deadline_hit, stale, wall,
                         *, health_check=None, time_to_first_solution_s=None, pending=(),
                         previous_drain=None):
        # results[i] = (winner, attempts, cpu, exhausted, error_class, exception_name)
        attempts_total = sum(r[1] for r in results.values())
        per_worker = [results[i][1] if i in results else 0 for i in range(workers)]
        cpu_values = [results[i][2] for i in results if results[i][2] is not None]
        solve_cpu_s = float(sum(cpu_values)) if cpu_values else None
        # F-03 (stage 7; owner 2026-11-07): the winner is the first valid solution to arrive
        # (results keep arrival order); the smallest-nonce rule (D-M2) is dropped
        winners = [(results[i][0], i) for i in results if results[i][0] is not None]
        winner_nonce, winner_index = winners[0] if winners else (None, None)
        failed = {i: results[i][5] for i in results if results[i][4] is not None}
        # workers still being drained in the background (stage 7) did not fail
        missing = [i for i in range(workers) if i not in results and i not in pending]
        all_exhausted = len(results) == workers and all(results[i][3] for i in results)

        metrics = {
            "attempt_unit": "sha256-hash",
            "hashes_attempted_per_worker": per_worker,
            "winner_worker": winner_index,
            "target_hex": target_to_hex(target),
            "intended_expected_hashes": intended,
            "effective_expected_hashes": str(expected_hashes_from_work(work)),
            "nonce_start": self._nonce_start,
            "stride": workers,
            "batch_size": self._batch_size,
            "solver_dispatch_overhead_s": dispatch_overhead,
            "solver_coordination_cpu_s": None,
            "cpu_accounting_method": _CPU_ACCOUNTING_METHOD,
            "workers_terminated": terminated,
            "worker_failures": len(failed) + len(missing),
            "solver_lifecycle": self._solver_lifecycle,
            "job_id": job_id,
            "stale_results_discarded": stale,
            # F-04: the parallel time-to-solution (None when no winner was seen)
            "time_to_first_solution_s": time_to_first_solution_s if winners else None,
            # F-03 (stage 7): the first arrival wins; workers not yet reported at the return
            # are drained in the background (their hashes are not in this row's counts)
            "winner_rule": "first-arrived",
            "workers_pending_at_return": len(pending),
            # OPEN-7b: True when every worker's hashes are in the row (no pending worker, or
            # after complete_counts)
            "attempts_complete": not pending,
            "previous_job_drain": previous_drain,
        }
        if self._solver_lifecycle == "per-challenge":
            metrics["worker_initialization_overhead_s"] = dispatch_overhead
        if health_check is not None:
            metrics["health_check"] = health_check

        if winner_nonce is not None:
            metrics["pow_nonce_hex"] = winner_nonce.to_bytes(NONCE_BYTES, "big").hex()
            return SolveResult(
                solution_payload=winner_nonce.to_bytes(NONCE_BYTES, "big"),
                outcome="solved", solve_wall_s=wall, solve_cpu_s=solve_cpu_s,
                workers=workers, attempts_total=attempts_total, backend_metrics=metrics,
            )
        if failed or (missing and not (cancelled or deadline_hit)):
            outcome = "error"
            metrics["error_class"] = "worker_failure"
            names = sorted({n for n in failed.values() if n})
            metrics["exception"] = names[0] if len(names) == 1 else (names or ["WorkerDied"])[0]
            metrics["error"] = (
                f"{len(failed)} worker(s) raised {names}; {len(missing)} did not report")
            # truthful pool state immediately after the failure (plan section 7.1)
            metrics["worker_failure_policy"] = self._worker_failure_policy()
            metrics["pool_degraded"] = self._pool_degraded
            metrics["health_check_pending"] = bool(
                self._pool is not None and self._pool.health_check_pending)
        elif cancelled:
            outcome = "cancelled"
        elif deadline_hit:
            outcome = "deadline"
        elif all_exhausted:
            outcome = "exhausted"
        else:  # unreachable by construction; fail loudly rather than claim exhaustion
            outcome = "error"
            metrics["error_class"] = "internal"
            metrics["error"] = "inconsistent worker results"
        return SolveResult(
            solution_payload=None, outcome=outcome, solve_wall_s=wall,
            solve_cpu_s=solve_cpu_s, workers=workers, attempts_total=attempts_total,
            backend_metrics=metrics,
        )
