"""Equi-X (Equihash over HashX) PoW backend, construction A (plan sections 7-15).

Everything Equi-X-specific that needs the native boundary lives here: option parsing
and the library path policy, the runtime identity comparison, the native challenge
``C_native``, the 32-byte solution codec with the canonical-order mirror, the
process-based solver (persistent pool or per-challenge), the effort test, the
verify-context pool and the lifecycle and context accounting. The pure arithmetic
and payload validation live in ``mapping.py``; the ``ctypes`` boundary in
``native.py``. No token parsing, HMAC, growth, framing or JSONL.
"""

import hashlib
import multiprocessing
import os
import queue as _queue
import re
import signal
import struct
import threading
import time
import dataclasses
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Mapping, Optional

from src.pow.sched_cpu import current_cpu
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

from . import mapping
from . import native as native_module
from .errors import (
    NativeCallError,
    NativeInitializationError,
    NativeLibraryUnavailableError,
    UnsupportedCpuError,
)
from .mapping import EquixCalibration, EquixWork

NAME = "equix-hashx"  # decision 31.5
WIRE_ID = 2
CHALLENGE_PAYLOAD_MAX_BYTES = 0
SOLUTION_MAX_BYTES = 32
EQUIX_DOMAIN = b"POW-EQUIX-HASHX/v1"
DEFAULT_LIBRARY_PATH = "/opt/equix/lib/libequix.so"  # plan 8.5 / 8.7a: the system default path
LIBRARY_PATH_ENV = "POW_EQUIX_LIBRARY"
# The per-user default is the system default path relocated under ~/.local
# (``~/.local/opt/equix/lib/libequix.so``); it is tried before the system path.
USER_LIBRARY_PREFIX = ".local"
NONCE_MAX = 2 ** 128 - 1
# join_timeout_s: provisional E2 value mirroring Hashcash _JOIN_TIMEOUT_S (R5.1-02); not a
# measured bound and not a wall-clock bound on solve(); the final value is D-C03-1.
JOIN_TIMEOUT_S = 2.0
_STARTUP_TIMEOUT_S = 10.0       # bounded worker readiness wait (mirrors Hashcash)
_HEALTH_CHECK_TIMEOUT_S = 2.0   # bounded health-check wait (mirrors Hashcash)
WORKER_FAILURE_POLICY_PERSISTENT = "health-check-before-next-solve"  # decision 31.30
WORKER_FAILURE_POLICY_PER_CHALLENGE = "per-challenge-no-pool"
RETURN_ORDER_POLICY = "sorted-u16le-x8"  # 14.9 item 3; decision D-M3
_CPU_ACCOUNTING_METHOD = "worker_process_time"
_SOLVER_LIFECYCLES = ("persistent", "per-challenge")
_ROLES = ("client", "server")
_OPTION_KEYS = frozenset({"hashx_mode", "workers", "solver_lifecycle", "role", "library_path",
                          "verify_ctx_pool_size", "verify_ctx_wait_s", "close_borrow_wait_s",
                          "nonce_start", "deadline_poll_s"})
_ADAPTER_METHODS = ("load", "identity", "alloc", "free", "solve", "verify", "counters",
                    "worker_spec")
_DECIMAL_OPTION = re.compile(r"^[0-9]+(\.[0-9]+)?$")
_NONCE_HEX = re.compile(r"^[0-9a-f]{32}$")


# --- option parsing -----------------------------------------------------------

def _parse_uint(value, name, *, low, high) -> int:
    """Integer grammar of plan 8.7 (identical to Hashcash's): digits only, no sign/space."""
    if isinstance(value, bool):
        raise BackendOptionError(f"{name} must be an unsigned integer, not a bool")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        if not value.isdigit():
            raise BackendOptionError(f"{name} must be decimal digits only, got {value!r}")
        parsed = int(value, 10)
    else:
        raise BackendOptionError(f"{name} must be an int or decimal string, got {type(value).__name__}")
    if not (low <= parsed <= high):
        raise BackendOptionError(f"{name} must be in [{low}, {high}], got {parsed}")
    return parsed


def _parse_decimal(value, name, *, high) -> Fraction:
    """Decimal grammar of plan 8.7: ``^[0-9]+(\\.[0-9]+)?$``, in ``(0, high]``."""
    if isinstance(value, bool) or isinstance(value, float):
        raise BackendOptionError(f"{name} must be a decimal string, got {type(value).__name__}")
    if isinstance(value, (int, Fraction)):
        parsed = Fraction(value)
    elif isinstance(value, str) and _DECIMAL_OPTION.match(value):
        parsed = Fraction(value)
    else:
        raise BackendOptionError(f"{name} must match [0-9]+(.[0-9]+)?, got {value!r}")
    if not (0 < parsed <= high):
        raise BackendOptionError(f"{name} must be in (0, {high}], got {value!r}")
    return parsed


def _parse_enum(value, name, choices) -> str:
    if not isinstance(value, str) or value not in choices:
        raise BackendOptionError(f"{name} must be one of {list(choices)}, got {value!r}")
    return value


def _check_path_syntax(value, what) -> str:
    if not isinstance(value, str) or not value or "\0" in value or not os.path.isabs(value):
        raise BackendOptionError(f"{what} must be a non-empty absolute path without NUL bytes")
    return value


# --- codec, native challenge and effort test ------------------------------------

@dataclass(frozen=True)
class EquixSolution:
    nonce: bytes
    indices: tuple
    raw: bytes


def solution_bytes(indices) -> bytes:
    """The 16-byte ``u16le-x8`` wire encoding of eight indices (13.2)."""
    return struct.pack("<8H", *indices)


def _group(indices, start, width) -> int:
    value = 0
    for k in range(width):
        value |= indices[start + k] << (16 * k)  # last index of the group most significant
    return value


def order_ok(indices) -> bool:
    """Python mirror of the native order rule (decision 31.24; E0-6.s): ``<=`` everywhere."""
    return (_group(indices, 0, 4) <= _group(indices, 4, 4)
            and _group(indices, 0, 2) <= _group(indices, 2, 2)
            and _group(indices, 4, 2) <= _group(indices, 6, 2)
            and indices[0] <= indices[1] and indices[2] <= indices[3]
            and indices[4] <= indices[5] and indices[6] <= indices[7])


def nonce_to_bytes(nonce: int) -> bytes:
    return nonce.to_bytes(mapping.NONCE_BYTES, "little")


def encode_solution(nonce: bytes, indices) -> bytes:
    if not isinstance(nonce, bytes) or len(nonce) != mapping.NONCE_BYTES:
        raise ValueError("nonce must be 16 bytes")
    return nonce + solution_bytes(indices)


def decode_solution_bytes(solution_payload) -> EquixSolution:
    if not isinstance(solution_payload, bytes):
        raise ValueError("bad_solution_length")
    if len(solution_payload) != SOLUTION_MAX_BYTES:
        raise ValueError("bad_solution_length")
    indices = struct.unpack("<8H", solution_payload[16:32])
    if not order_ok(indices):
        raise ValueError("order_invalid")
    return EquixSolution(nonce=solution_payload[0:16], indices=indices, raw=solution_payload)


def challenge_prefix(handle: str, challenge_id: bytes, effort: int) -> bytes:
    """``C_native`` without its trailing 16-byte nonce (9.3)."""
    handle_bytes = handle.encode("ascii")
    return (EQUIX_DOMAIN + len(handle_bytes).to_bytes(2, "big") + handle_bytes
            + challenge_id + effort.to_bytes(4, "big"))


def native_challenge(handle: str, challenge_id: bytes, effort: int, nonce: bytes) -> bytes:
    return challenge_prefix(handle, challenge_id, effort) + nonce


def effort_value(c_native: bytes, s_bytes: bytes) -> int:
    """``R = u32be(BLAKE2b-4(C_native || S_bytes))`` (15.2 step 4)."""
    return int.from_bytes(hashlib.blake2b(c_native + s_bytes, digest_size=4).digest(), "big")


# --- worker side ----------------------------------------------------------------

def _worker_bootstrap():
    """Restore default SIGTERM/SIGINT so the parent can always terminate a worker."""
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, signal.SIG_DFL)
        except (ValueError, OSError):
            pass


def _empty_job_result() -> dict:
    return {"winner": None, "nonces_tried": 0, "native_solves": 0, "native_zero_returns": 0,
            "solutions_examined": 0, "exhausted": False, "error_class": None,
            "exception": None, "error": None, "call_ms_max": None, "precheck_max": None,
            "precheck_after_deadline": False, "cpu_s": None, "winner_at": None}


def _run_job(adapter, handle, job, worker_index, should_stop) -> dict:
    """One nonce-striding job of one worker (14.1). Never raises."""
    (_, _job_id, prefix, effort, nonce_start, workers, deadline) = job
    out = _empty_job_result()
    cpu_start = time.process_time()
    try:
        nonce = nonce_start + worker_index
        while True:
            if nonce > NONCE_MAX:
                out["exhausted"] = True  # never wraps (13.2)
                break
            pre = time.monotonic()  # fresh pre-check, adjacent to the native call (14.5)
            if should_stop() or (deadline is not None and pre >= deadline):
                break
            out["nonces_tried"] += 1
            out["precheck_max"] = pre
            if deadline is not None and pre >= deadline:
                out["precheck_after_deadline"] = True
            nonce_bytes = nonce_to_bytes(nonce)
            solutions = adapter.solve(handle, prefix + nonce_bytes)
            call_ms = 1000.0 * (time.monotonic() - pre)
            out["call_ms_max"] = call_ms if out["call_ms_max"] is None else max(out["call_ms_max"], call_ms)
            out["native_solves"] += 1
            if not solutions:
                out["native_zero_returns"] += 1
            c_native = prefix + nonce_bytes
            for indices in sorted((tuple(s) for s in solutions), key=solution_bytes):
                out["solutions_examined"] += 1  # one Bernoulli trial, including the winning one
                if mapping.effort_passes(effort_value(c_native, solution_bytes(indices)), effort):
                    out["winner"] = (nonce, indices)
                    out["winner_at"] = time.monotonic()  # F-04: stamped by the winner itself
                    break
            if out["winner"] is not None:
                break
            nonce += workers
    except Exception as exc:  # reported as a job exception, never re-raised
        out["error_class"] = "worker_failure"
        out["exception"] = type(exc).__name__
        out["error"] = str(exc) if isinstance(exc, NativeCallError) else type(exc).__name__
    out["cpu_s"] = time.process_time() - cpu_start
    return out


def _build_worker_adapter(factory, config, worker_index, flags):
    adapter = factory(config, worker_index)
    status, handle = adapter.alloc(native_module.EQUIX_CTX_SOLVE | flags)
    return adapter, status, handle


def _persistent_worker(index, factory, config, flags, job_queue, result_queue, stop_job):
    _worker_bootstrap()
    pid = os.getpid()
    try:
        adapter, status, handle = _build_worker_adapter(factory, config, index, flags)
    except Exception as exc:
        result_queue.put(("init_failed", index, pid, "exception", type(exc).__name__, {}))
        return
    if status != native_module.ALLOC_OK:
        result_queue.put(("init_failed", index, pid, status, None, adapter.counters()))
        return
    result_queue.put(("ready", index, pid, 1, adapter.counters()))
    while True:
        msg = job_queue.get()
        kind = msg[0]
        if kind == "shutdown":
            cleanup_error = None
            try:
                adapter.free(handle)
            except Exception as exc:
                cleanup_error = f"worker {index} free: {type(exc).__name__}"
            result_queue.put(("bye", index, 0 if cleanup_error else 1, cleanup_error,
                              adapter.counters()))
            return
        if kind == "ping":
            result_queue.put(("pong", msg[1], index, pid))
            continue
        if kind != "job":
            continue
        job_id = msg[1]
        cpu_at_start = current_cpu()  # A44: the CPU this worker's job starts on
        out = _run_job(adapter, handle, msg, index, lambda _j=job_id: stop_job.value == _j)
        out["sched_cpu_start"], out["sched_cpu_end"] = cpu_at_start, current_cpu()
        if out["winner"] is not None:
            stop_job.value = job_id  # first-found-wins stops the other workers on this job
        result_queue.put(("result", job_id, index, out, adapter.counters()))


def _per_challenge_worker(index, factory, config, flags, job, stop_event, result_queue):
    _worker_bootstrap()
    job_id = job[1]
    try:
        adapter, status, handle = _build_worker_adapter(factory, config, index, flags)
    except Exception as exc:
        out = _empty_job_result()
        out.update(error_class="native_unavailable", exception=type(exc).__name__,
                   error=type(exc).__name__)
        result_queue.put(("result", job_id, index, out, {}, 0, 0, None))
        return
    if status != native_module.ALLOC_OK:
        out = _empty_job_result()
        cls = "native_unsupported" if status == native_module.ALLOC_NOTSUPP else "native_alloc"
        out.update(error_class=cls, error=f"equix_alloc returned {status}")
        result_queue.put(("result", job_id, index, out, adapter.counters(), 0, 0, None))
        return
    cpu_at_start = current_cpu()  # A44: the CPU this worker's job starts on
    out = _run_job(adapter, handle, job, index, stop_event.is_set)
    out["sched_cpu_start"], out["sched_cpu_end"] = cpu_at_start, current_cpu()
    cleanup_error = None
    try:
        adapter.free(handle)
    except Exception as exc:
        cleanup_error = f"worker {index} free: {type(exc).__name__}"
    try:
        result_queue.put(("result", job_id, index, out, adapter.counters(), 1,
                          0 if cleanup_error else 1, cleanup_error))
    finally:
        if out["winner"] is not None:
            stop_event.set()


# --- parent-side owned resources --------------------------------------------------

class _PersistentPool:
    def __init__(self, ctx):
        self.ctx = ctx
        self.stop_job = ctx.Value("Q", 0, lock=True)
        self.result_queue = ctx.Queue()
        self.job_queues = []
        self.procs = []
        self.failed = set()       # worker indexes known dead / terminated
        self.ready = set()        # workers that reported an allocated context
        self.said_bye = set()
        self.lost_counted = set()
        self.health_check_pending = False

    def live_indexes(self):
        return [i for i, p in enumerate(self.procs) if i not in self.failed and p.is_alive()]

    def owned_queue_count(self):
        return len(self.job_queues) + 1


class _VerifyPool:
    """Lock-guarded verify contexts; a borrowed context is never freed by ``close()``."""

    def __init__(self):
        self.cond = threading.Condition()
        self.available = []
        self.borrowed = set()
        self.closing = False



def user_default_library_path() -> str:
    """``~/.local`` + DEFAULT_LIBRARY_PATH, resolved against the current home directory."""
    return os.path.join(os.path.expanduser("~"), USER_LIBRARY_PREFIX + DEFAULT_LIBRARY_PATH)


def resolve_library_path(option_path=None, *, path_kind="file"):
    """Library path policy (8.7a, extended): explicit option -> environment ->
    per-user default -> system default.

    Returns ``(path, source, tried)``. An explicit option or environment value is
    returned after a syntax check only (existence is checked by the caller so the
    error names the source). When neither is given and ``path_kind`` is ``"file"``,
    the first existing default is returned; if none exists a
    ``NativeLibraryUnavailableError`` lists every path that was tried. For a
    non-file adapter (tests' virtual adapters) the system default is returned.
    """
    if option_path is not None:
        return _check_path_syntax(option_path, "library_path"), "backend_option", [option_path]
    env_value = os.environ.get(LIBRARY_PATH_ENV)
    if env_value is not None:
        return _check_path_syntax(env_value, LIBRARY_PATH_ENV), "environment", [env_value]
    candidates = ((user_default_library_path(), "user_default"), (DEFAULT_LIBRARY_PATH, "default"))
    tried = [path for path, _ in candidates]
    if path_kind != "file":
        return DEFAULT_LIBRARY_PATH, "default", tried
    for path, source in candidates:
        if os.path.isfile(path):
            return path, source, tried
    raise NativeLibraryUnavailableError(
        "Equi-X library not found; tried (in order): "
        + ", ".join(tried)
        + f". Set {LIBRARY_PATH_ENV} or pass --backend-option library_path=<absolute path>; "
        "no default path exists on this host.")

# OPEN-7b: the per-worker counts a drained worker reports up to its stop, merged by
# EquixBackend.complete_counts (each is also a "<key>_per_worker" list and a total in the metrics)
DRAIN_COUNT_KEYS = ("nonces_tried", "solutions_examined", "native_solves", "native_zero_returns")


class EquixBackend:
    """Equi-X backend satisfying ``PoWBackend`` (canonical name ``equix-hashx``)."""

    name = NAME
    wire_id = WIRE_ID
    challenge_payload_max_bytes = CHALLENGE_PAYLOAD_MAX_BYTES
    solution_max_bytes = SOLUTION_MAX_BYTES

    def __init__(self, *, native=None, **options):
        unknown = sorted(set(options) - _OPTION_KEYS)
        if unknown:
            raise BackendOptionError(f"unknown backend option '{unknown[0]}'")
        if native is not None and (isinstance(native, str)
                                   or not all(callable(getattr(native, m, None))
                                              for m in _ADAPTER_METHODS)):
            raise BackendOptionError("unknown backend option 'native'")
        if "hashx_mode" not in options:
            raise BackendOptionError("hashx_mode is required (interpreted or compiled)")
        self._hashx_mode = _parse_enum(options["hashx_mode"], "hashx_mode", mapping.HASHX_MODES)
        self._workers = _parse_uint(options.get("workers", 1), "workers", low=1, high=2 ** 32)
        self._solver_lifecycle = _parse_enum(options.get("solver_lifecycle", "persistent"),
                                             "solver_lifecycle", _SOLVER_LIFECYCLES)
        self._role = _parse_enum(options.get("role", "client"), "role", _ROLES)
        self._verify_ctx_pool_size = _parse_uint(options.get("verify_ctx_pool_size", 4),
                                                 "verify_ctx_pool_size", low=1, high=64)
        self._verify_ctx_wait_s = float(_parse_decimal(
            options.get("verify_ctx_wait_s", "1.0"), "verify_ctx_wait_s", high=60))
        self._close_borrow_wait_s = float(_parse_decimal(
            options.get("close_borrow_wait_s", "5.0"), "close_borrow_wait_s", high=60))
        self._deadline_poll_s = float(_parse_decimal(
            options.get("deadline_poll_s", "0.05"), "deadline_poll_s", high=10))
        nonce_start = options.get("nonce_start", "00" * mapping.NONCE_BYTES)
        if not isinstance(nonce_start, str) or not _NONCE_HEX.match(nonce_start):
            raise BackendOptionError("nonce_start must be 32 lowercase hex characters")
        self._nonce_start = int.from_bytes(bytes.fromhex(nonce_start), "little")
        self._nonce_start_hex = nonce_start
        # library path policy (8.7a, extended): option -> environment ->
        # per-user default -> system default; syntax first, existence second
        adapter = native if native is not None else _native_adapter()
        path_kind = adapter.path_handling
        path, source, _tried = resolve_library_path(options.get("library_path"), path_kind=path_kind)
        if path_kind == "file" and not os.path.isfile(path):
            raise NativeLibraryUnavailableError(
                f"Equi-X library not found at {path} (source: {source})")
        try:
            adapter.load(path)
        except NativeLibraryUnavailableError:
            raise
        except Exception as exc:
            raise NativeLibraryUnavailableError(
                f"cannot load Equi-X library {path} (source: {source}): "
                f"{type(exc).__name__}") from exc
        self._flags = native_module.mode_flags(self._hashx_mode)
        # transient probe in the requested mode only; the other mode is never tried
        try:
            status, handle = adapter.alloc(native_module.EQUIX_CTX_VERIFY | self._flags)
        except Exception as exc:
            raise NativeLibraryUnavailableError(f"probe allocation failed: {type(exc).__name__}") from exc
        if status == native_module.ALLOC_NOTSUPP:
            raise UnsupportedCpuError(f"HashX mode {self._hashx_mode!r} is not supported")
        if status != native_module.ALLOC_OK:
            raise NativeLibraryUnavailableError("probe allocation returned NULL")
        try:
            adapter.free(handle)
        except Exception as exc:
            raise NativeLibraryUnavailableError(f"probe free failed: {type(exc).__name__}") from exc
        self._adapter = adapter
        ident = adapter.identity()
        self._identity = dict(ident, library_path_source=source)
        self._library_path_kind = ident.get("library_path_kind", path_kind)
        self._probe_allocated = 1
        self._probe_freed = 1
        self._state = "constructed"
        self._start_count = 0
        self._close_count = 0
        self._backend_start_s = None
        self._backend_close_s = None
        self._close_errors: list = []
        self._startup_failures = 0
        self._worker_init_overhead_s = None
        self._context_init_ms = None
        self._mp_context = None
        self._start_method = None
        self._pool: Optional[_PersistentPool] = None
        self._vpool: Optional[_VerifyPool] = None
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
        self._verify_allocated = 0
        self._verify_freed = 0
        self._solver_allocated = 0
        self._solver_freed = 0
        self._peak_borrowed = 0
        self._abandoned = 0
        self._solver_lost = 0
        self._context_cleanup_errors: list = []
        self._worker_adapter_counters: dict = {}
        self._solve_lock = threading.Lock()
        # F-03 (campaign fixes, stage 7): the persistent pool returns the first valid solution at
        # once and drains the other workers of that job in a background thread, which the next
        # solve, close() and wait_drained() join first
        self._drain_thread: Optional[threading.Thread] = None
        self._last_drain: Optional[dict] = None
        self._background_drains_total = 0
        self._background_drain_missing_total = 0

    # -- calibration / work --------------------------------------------------

    def validate_calibration(self, payload: Mapping[str, Any]) -> EquixCalibration:
        try:
            calib = mapping.validate_payload(payload)
        except CalibrationError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise CalibrationError(f"invalid Equi-X backend_payload: {type(exc).__name__}: {exc}") from exc
        ident = self._identity
        mismatches = []
        if calib.library_so_sha256 != ident.get("so_sha256"):
            mismatches.append("library.so_sha256")
        if calib.hashx_mode != self._hashx_mode:
            mismatches.append("runtime.hashx_mode")
        if calib.abi_revision != ident.get("abi_revision"):
            mismatches.append("abi.revision")
        if calib.solution_representation != mapping.SOLUTION_REPRESENTATION:
            mismatches.append("abi.solution_representation")
        if not set(calib.cpu_features) <= set(ident.get("cpu_features") or ()):
            mismatches.append("cpu_features")
        if mismatches:
            raise CalibrationError(f"calibration does not match the runtime identity: {mismatches}")
        return calib

    def work_params(self, work_param: int, backend_calibration: Any) -> EquixWork:
        if not isinstance(backend_calibration, EquixCalibration):
            raise ValueError("backend_calibration must be an EquixCalibration")
        return mapping.effort_for_work(work_param, backend_calibration)

    def build_challenge_payload(self, challenge_id: bytes, backend_work: Any) -> bytes:
        if not isinstance(challenge_id, bytes) or len(challenge_id) != 16:
            raise ValueError("challenge_id must be 16 bytes")
        if not isinstance(backend_work, EquixWork):
            raise ValueError("backend_work must be an EquixWork")
        return b""

    def decode_solution(self, solution_payload: bytes) -> EquixSolution:
        return decode_solution_bytes(solution_payload)

    # -- verify --------------------------------------------------------------

    def _verify_gate(self):
        if self._state == "constructed":
            error_class = "not_started"
        elif self._state == "closed" or (self._vpool is not None and self._vpool.closing):
            error_class = "closed"
        elif self._role != "server":
            error_class = "role_mismatch"
        else:
            return None
        return VerifyResult(False, "native_unavailable", 0.0,
                            {"native_failure_class": "native_unavailable",
                             "error_class": error_class, "hashx_mode": self._hashx_mode})

    def _borrow(self):
        vpool = self._vpool
        deadline = time.monotonic() + self._verify_ctx_wait_s
        with vpool.cond:
            while True:
                if vpool.closing:
                    return None, "closed"
                if vpool.available:
                    handle = vpool.available.pop()
                    vpool.borrowed.add(handle)
                    self._peak_borrowed = max(self._peak_borrowed, len(vpool.borrowed))
                    return handle, "ok"
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None, "verify_ctx_timeout"
                vpool.cond.wait(remaining)

    def _release(self, handle):
        vpool = self._vpool
        with vpool.cond:
            vpool.borrowed.discard(handle)
            if vpool.closing:  # returned after close() began: freed once, never re-pooled
                try:
                    self._adapter.free(handle)
                    self._verify_freed += 1
                except Exception as exc:
                    self._context_cleanup_errors.append(f"late free: {type(exc).__name__}")
            else:
                vpool.available.append(handle)
            vpool.cond.notify_all()

    def verify(self, ctx: ChallengeContext, backend_work: Any,
               solution_payload: bytes) -> VerifyResult:
        gate = self._verify_gate()
        if gate is not None:
            return gate
        start = time.monotonic()
        metrics = {"hashx_mode": self._hashx_mode, "native_failure_class": None,
                   "decode_ok": False,
                   "solution_payload_len": (len(solution_payload)
                                            if isinstance(solution_payload, (bytes, bytearray))
                                            else None)}
        try:
            if not isinstance(solution_payload, bytes) or len(solution_payload) != SOLUTION_MAX_BYTES:
                return VerifyResult(False, "bad_solution_length", time.monotonic() - start, metrics)
            try:
                solution = decode_solution_bytes(solution_payload)
            except ValueError:
                return VerifyResult(False, "order_invalid", time.monotonic() - start, metrics)
            metrics["decode_ok"] = True
            if not isinstance(backend_work, EquixWork):
                raise TypeError("backend_work must be an EquixWork")
            effort = backend_work.effort
            metrics["effort"] = effort
            c_native = native_challenge(ctx.handle, ctx.challenge_id, effort, solution.nonce)
            t0 = time.monotonic()
            passed = mapping.effort_passes(
                effort_value(c_native, solution_bytes(solution.indices)), effort)
            metrics["effort_test_us"] = 1e6 * (time.monotonic() - t0)
            if not passed:
                return VerifyResult(False, "effort_not_met", time.monotonic() - start, metrics)
            t0 = time.monotonic()
            handle, status = self._borrow()
            metrics["verify_ctx_wait_us"] = 1e6 * (time.monotonic() - t0)
            if status != "ok":
                metrics.update(native_failure_class="native_unavailable", error_class=status)
                return VerifyResult(False, "native_unavailable", time.monotonic() - start, metrics)
            try:
                t0 = time.monotonic()
                code = self._adapter.verify(handle, c_native, solution.indices)
                metrics["native_verify_us"] = 1e6 * (time.monotonic() - t0)
            finally:
                self._release(handle)
            metrics["native_result"] = native_module.result_name(code)
            reason = {native_module.EQUIX_OK: "ok",
                      native_module.EQUIX_CHALLENGE: "challenge_invalid",
                      native_module.EQUIX_ORDER: "order_invalid",
                      native_module.EQUIX_PARTIAL_SUM: "partial_sum_invalid",
                      native_module.EQUIX_FINAL_SUM: "final_sum_invalid"}.get(code)
            if reason is None:
                metrics["native_failure_class"] = "native_result_unknown"
                return VerifyResult(False, "native_result_unknown", time.monotonic() - start, metrics)
            return VerifyResult(reason == "ok", reason, time.monotonic() - start, metrics)
        except Exception as exc:  # never leak
            return VerifyResult(False, "verify_exception", time.monotonic() - start,
                                {"exception": type(exc).__name__, "hashx_mode": self._hashx_mode,
                                 "native_failure_class": None})

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        if self._state == "started":
            return
        if self._state == "closed":
            raise BackendLifecycleError("cannot restart a closed backend")
        t0 = time.monotonic()
        self._mp_context = multiprocessing.get_context()
        self._start_method = self._mp_context.get_start_method()
        try:
            if self._role == "server":
                self._start_verify_pool()
                self._context_init_ms = 1000.0 * (time.monotonic() - t0)
            elif self._solver_lifecycle == "persistent":
                self._start_persistent_pool()
                self._worker_init_overhead_s = time.monotonic() - t0
        except NativeInitializationError:
            self._startup_failures += 1
            self._release_resources()
            self._state = "closed"
            raise
        except Exception as exc:
            self._startup_failures += 1
            self._release_resources()
            self._state = "closed"
            raise NativeInitializationError(
                f"start failed: {type(exc).__name__}: {exc}") from exc
        self._backend_start_s = time.monotonic() - t0
        self._start_count += 1
        self._state = "started"

    def _start_verify_pool(self) -> None:
        vpool = _VerifyPool()
        self._vpool = vpool
        for _ in range(self._verify_ctx_pool_size):
            status, handle = self._adapter.alloc(native_module.EQUIX_CTX_VERIFY | self._flags)
            if status != native_module.ALLOC_OK:
                raise NativeInitializationError(f"verify context allocation returned {status}")
            self._verify_allocated += 1
            vpool.available.append(handle)

    def _start_persistent_pool(self) -> None:
        ctx = self._mp_context
        pool = _PersistentPool(ctx)
        self._pool = pool
        factory, config = self._adapter.worker_spec()
        for i in range(self._workers):
            jq = ctx.Queue()
            pool.job_queues.append(jq)
            proc = ctx.Process(target=_persistent_worker,
                               args=(i, factory, config, self._flags, jq, pool.result_queue,
                                     pool.stop_job),
                               daemon=True)
            proc.start()
            pool.procs.append(proc)
        pending = set(range(self._workers))
        deadline = time.monotonic() + _STARTUP_TIMEOUT_S
        while pending:
            try:
                msg = pool.result_queue.get(timeout=self._deadline_poll_s)
            except _queue.Empty:
                dead = [i for i in pending if not pool.procs[i].is_alive()]
                if dead:
                    raise NativeInitializationError(f"workers {sorted(dead)} exited during startup")
                if time.monotonic() >= deadline:
                    raise NativeInitializationError(
                        f"workers {sorted(pending)} not ready within {_STARTUP_TIMEOUT_S}s")
                continue
            if msg[0] == "ready":
                pool.ready.add(msg[1])
                self._solver_allocated += msg[3]
                self._worker_adapter_counters[str(msg[1])] = msg[4]
                pending.discard(msg[1])
            elif msg[0] == "init_failed":
                self._worker_adapter_counters[str(msg[1])] = msg[5]
                raise NativeInitializationError(
                    f"worker {msg[1]} could not allocate its context: {msg[3]}"
                    + (f" ({msg[4]})" if msg[4] else ""))

    def _release_resources(self) -> None:
        """Stop every owned worker / free every returned context. Never raises."""
        pool = self._pool
        if pool is not None:
            live = [i for i, p in enumerate(pool.procs) if i not in pool.failed and p.is_alive()]
            for i in live:
                try:
                    pool.job_queues[i].put(("shutdown",))
                except Exception as exc:
                    self._close_errors.append(f"shutdown-send worker {i}: {type(exc).__name__}")
            waiting = set(live) & pool.ready
            deadline = time.monotonic() + JOIN_TIMEOUT_S
            while waiting and time.monotonic() < deadline:
                try:
                    msg = pool.result_queue.get(timeout=self._deadline_poll_s)
                except _queue.Empty:
                    waiting = {i for i in waiting if pool.procs[i].is_alive()}
                    continue
                if msg[0] == "bye" and msg[1] in waiting:
                    waiting.discard(msg[1])
                    pool.said_bye.add(msg[1])
                    self._solver_freed += msg[2]
                    if msg[3]:
                        self._context_cleanup_errors.append(msg[3])
                    self._worker_adapter_counters[str(msg[1])] = msg[4]
            for i in live:
                try:
                    pool.procs[i].join(timeout=JOIN_TIMEOUT_S)
                except Exception as exc:
                    self._close_errors.append(f"join worker {i}: {type(exc).__name__}")
            for i, proc in enumerate(pool.procs):
                if proc.is_alive():
                    proc.terminate()
                    proc.join(timeout=JOIN_TIMEOUT_S)
                    if proc.is_alive():
                        proc.kill()
                        proc.join(timeout=JOIN_TIMEOUT_S)
                    self._workers_terminated_at_close += 1
                    if proc.is_alive():
                        self._close_errors.append(f"worker {i} (pid {proc.pid}) survived close()")
            for i in sorted(pool.ready - pool.said_bye - pool.lost_counted):
                pool.lost_counted.add(i)
                self._solver_lost += 1
            for q in list(pool.job_queues) + [pool.result_queue]:
                try:
                    q.close()
                    q.join_thread()
                except Exception as exc:
                    self._close_errors.append(f"queue close: {type(exc).__name__}")
            self._pool = None
        vpool = self._vpool
        if vpool is not None:
            with vpool.cond:
                vpool.closing = True
                while vpool.available:
                    handle = vpool.available.pop()
                    try:
                        self._adapter.free(handle)
                        self._verify_freed += 1
                    except Exception as exc:
                        self._context_cleanup_errors.append(f"free: {type(exc).__name__}")
                deadline = time.monotonic() + self._close_borrow_wait_s
                while vpool.borrowed:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    vpool.cond.wait(remaining)
                if vpool.borrowed:
                    n = len(vpool.borrowed)
                    self._abandoned += n
                    self._close_errors.append(
                        f"close: {n} verify context(s) still borrowed after "
                        f"{self._close_borrow_wait_s}s")
        self._mp_context = None

    def wait_drained(self) -> Optional[dict]:
        """F-03 (stage 7): join the background drain of the last solve, if any (bounded: the
        drain waits JOIN_TIMEOUT_S at most, then terminates its stragglers); return the record
        of the drain it joined, None when there was none."""
        thread = self._drain_thread
        if thread is None:
            return None
        thread.join()
        self._drain_thread = None
        return self._last_drain

    def complete_counts(self, result: SolveResult) -> SolveResult:
        """OPEN-7b (owner, 2026-11-08): ``result`` with the counts of the workers drained after
        it returned (each worker's nonces, solutions examined, native solves and zero returns up
        to its stop): the per-worker lists, their totals and ``attempts_total`` (solutions
        examined) cover every worker. Joins the drain first, so a caller calls it after its
        Phase B (it never delays the submission). ``result`` unchanged when it had no pending
        worker or is not the last drained job's."""
        self.wait_drained()
        metrics = result.backend_metrics or {}
        record = self._last_drain
        if not metrics.get("workers_pending_at_return") or metrics.get("attempts_complete") \
                or record is None or record.get("job_id") != metrics.get("job_id"):
            return result
        merged = dict(metrics, attempts_complete=True)
        for key in DRAIN_COUNT_KEYS:
            per = list(metrics[f"{key}_per_worker"])
            for index, counts in record["counts_per_worker"].items():
                per[int(index)] = counts[key]
            merged[f"{key}_per_worker"] = per
            merged[key] = sum(per)
        # A44: the CPU each drained worker started its job on and stopped on
        for key, position in (("sched_cpu_start_per_worker", 0), ("sched_cpu_end_per_worker", 1)):
            per = list(metrics.get(key) or [None] * len(merged["nonces_tried_per_worker"]))
            for index, cpus in (record.get("sched_cpus_per_worker") or {}).items():
                per[int(index)] = cpus[position]
            merged[key] = per
        merged["drained_attempts"] = sum(c["solutions_examined"]
                                         for c in record["counts_per_worker"].values())
        return dataclasses.replace(result, attempts_total=merged["solutions_examined"],
                                   backend_metrics=merged)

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
        return len(self._pool.live_indexes()) if self._pool is not None else 0

    def _resources_owned(self) -> int:
        if self._role == "server":
            return self._verify_allocated - self._verify_freed
        pool = self._pool
        if pool is None:
            return 0
        return self._workers_active() + pool.owned_queue_count()

    def _contexts(self) -> dict:
        allocated = self._probe_allocated + self._verify_allocated + self._solver_allocated
        freed = self._probe_freed + self._verify_freed + self._solver_freed
        vpool = self._vpool
        return {
            "probe_contexts_allocated": self._probe_allocated,
            "probe_contexts_freed": self._probe_freed,
            "verify_contexts_allocated": self._verify_allocated,
            "verify_contexts_freed": self._verify_freed,
            "solver_contexts_allocated": self._solver_allocated,
            "solver_contexts_freed": self._solver_freed,
            "contexts_allocated_total": allocated,
            "contexts_freed_total": freed,
            "contexts_borrowed": len(vpool.borrowed) if vpool is not None else 0,
            "contexts_peak_borrowed": self._peak_borrowed,
            "contexts_abandoned_after_timeout": self._abandoned,
            "solver_contexts_lost_with_worker": self._solver_lost,
            "context_cleanup_errors": list(self._context_cleanup_errors),
        }

    def lifecycle_summary(self) -> dict:
        pool = self._pool
        closing = bool(self._vpool is not None and self._vpool.closing and self._state != "closed")
        summary = {
            "backend": self.name,
            "state": self._state,
            "closing": closing,
            "role": self._role,
            "start_count": self._start_count,
            "close_count": self._close_count,
            "backend_start_s": self._backend_start_s,
            "backend_close_s": self._backend_close_s,
            "close_errors": list(self._close_errors),
            "resources_owned": self._resources_owned(),
            "workers": self._workers,
            "workers_active": self._workers_active(),
            "hashx_mode": self._hashx_mode,
            "contexts": self._contexts(),
            "library_so_sha256": self._identity.get("so_sha256"),
            "library_path": self._identity.get("library_path"),
            "library_path_source": self._identity.get("library_path_source"),
            "library_path_kind": self._library_path_kind,
            "abi_revision": self._identity.get("abi_revision"),
            "join_timeout_s": JOIN_TIMEOUT_S,
            "startup_failures": self._startup_failures,
        }
        if self._role == "server":
            summary.update(verify_ctx_pool_size=self._verify_ctx_pool_size,
                           verify_ctx_wait_s=self._verify_ctx_wait_s,
                           close_borrow_wait_s=self._close_borrow_wait_s,
                           context_init_ms=self._context_init_ms)
        else:
            summary.update(
                solver_lifecycle=self._solver_lifecycle,
                start_method=self._start_method,
                worker_pids=[p.pid for p in pool.procs] if pool is not None else [],
                worker_initialization_overhead_s=self._worker_init_overhead_s,
                worker_failure_policy=self._worker_failure_policy(),
                pool_degraded=self._pool_degraded,
                degraded_reason=self._degraded_reason,
                workers_terminated_at_close=self._workers_terminated_at_close,
                worker_failures_reported_total=self._worker_failures_reported_total,
                health_check_pending=bool(pool is not None and pool.health_check_pending),
                health_check_timeout_s=_HEALTH_CHECK_TIMEOUT_S,
                health_checks_total=self._health_checks_total,
                health_checks_passed=self._health_checks_passed,
                health_checks_failed=self._health_checks_failed,
                last_health_check_s=self._last_health_check_s,
                last_job_id=self._last_job_id,
                stale_results_discarded_total=self._stale_results_discarded_total,
                nonce_start=self._nonce_start_hex,
                return_order_policy=RETURN_ORDER_POLICY,
                cpu_accounting_method=_CPU_ACCOUNTING_METHOD,
                verify_ctx_pool_size=self._verify_ctx_pool_size,
                worker_adapter_counters=dict(self._worker_adapter_counters),
                background_drains_total=self._background_drains_total,
                background_drain_missing_total=self._background_drain_missing_total)
        return summary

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
                                          f"{workers} requested", workers_requested=workers)
            if self._pool_degraded:
                return self._error_result(self._workers, "workers_mismatch",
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
                return self._error_result(workers, "internal",
                                          f"unexpected failure inside solve: {type(exc).__name__}",
                                          exception=type(exc).__name__)
        finally:
            self._solve_lock.release()

    def _error_result(self, workers, error_class, message, *, workers_requested=None,
                      exception=None, health_check=None) -> SolveResult:
        metrics = {"error_class": error_class, "error": message,
                   "workers_configured": self._workers,
                   "workers_active": self._workers_active(),
                   "pool_degraded": self._pool_degraded,
                   "solver_lifecycle": self._solver_lifecycle,
                   "hashx_mode": self._hashx_mode,
                   "worker_exception_classes": []}
        if self._pool_degraded:
            metrics["degraded_reason"] = self._degraded_reason
        if workers_requested is not None:
            metrics["workers_requested"] = workers_requested
        if exception is not None:
            metrics["exception"] = exception
        if health_check is not None:
            metrics["health_check"] = health_check
        return SolveResult(solution_payload=None, outcome="error", solve_wall_s=0.0,
                           solve_cpu_s=None, workers=workers, attempts_total=None,
                           backend_metrics=metrics)

    def _run_solve(self, ctx, work, workers, deadline_monotonic, cancel, *, health_check=None,
                   previous_drain=None):
        if not isinstance(work, EquixWork):
            raise ValueError("backend_work must be an EquixWork")
        effort = work.effort
        if not isinstance(effort, int) or isinstance(effort, bool) or not (1 <= effort <= mapping.U32_MAX):
            raise ValueError("backend_work.effort is not a valid effort")
        prefix = challenge_prefix(ctx.handle, ctx.challenge_id, effort)
        self._last_job_id += 1
        job = ("job", self._last_job_id, prefix, effort, self._nonce_start, workers,
               deadline_monotonic)
        wall_start = time.monotonic()
        if self._solver_lifecycle == "persistent":
            collected = self._dispatch_persistent(job, workers, deadline_monotonic, cancel)
        else:
            collected = self._dispatch_per_challenge(job, workers, deadline_monotonic, cancel)
        t_end = time.monotonic()
        return self._assemble_result(work, job, workers, collected, t_end - wall_start, t_end,
                                     deadline_monotonic, health_check=health_check,
                                     previous_drain=previous_drain)

    def _health_check_pool(self) -> dict:
        pool = self._pool
        t0 = time.monotonic()
        self._health_checks_total += 1
        expected = [i for i in range(len(pool.procs)) if i not in pool.failed]
        live = [i for i in expected if pool.procs[i].is_alive()]
        token = ("health", self._health_checks_total, int(time.monotonic_ns() & 0xFFFFFFFF))
        for i in live:
            pool.job_queues[i].put(("ping", token))
        pending, responded, stale = set(live), [], 0
        deadline = t0 + _HEALTH_CHECK_TIMEOUT_S
        while pending:
            pending = {i for i in pending if pool.procs[i].is_alive()}
            remaining = deadline - time.monotonic()
            if not pending or remaining <= 0:
                break
            try:
                msg = pool.result_queue.get(timeout=min(self._deadline_poll_s, remaining))
            except _queue.Empty:
                continue
            if msg[0] == "pong" and msg[1] == token and msg[2] in pending:
                pending.discard(msg[2])
                responded.append(msg[2])
            else:
                stale += 1
        failed = sorted(set(expected) - set(responded))
        terminated = self._terminate_workers(failed)
        elapsed = time.monotonic() - t0
        self._stale_results_discarded_total += stale
        self._last_health_check_s = elapsed
        pool.health_check_pending = False
        if failed:
            self._health_checks_failed += 1
            self._pool_degraded = True
            self._degraded_reason = (f"health check failed: workers {failed} did not answer "
                                     f"within {_HEALTH_CHECK_TIMEOUT_S}s ({terminated} terminated)")
        else:
            self._health_checks_passed += 1
        return {"performed": True, "passed": not failed, "elapsed_s": elapsed,
                "workers_checked": len(expected), "workers_responded": sorted(responded),
                "workers_failed": failed, "workers_terminated": terminated,
                "stale_results_discarded": stale, "timeout_s": _HEALTH_CHECK_TIMEOUT_S}

    def _terminate_workers(self, indexes) -> int:
        """Bounded terminate/join/kill/join; their contexts count as lost. Never recreates."""
        pool = self._pool
        terminated = 0
        for i in indexes:
            proc = pool.procs[i]
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=JOIN_TIMEOUT_S)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=JOIN_TIMEOUT_S)
                terminated += 1
            pool.failed.add(i)
            if i in pool.ready and i not in pool.lost_counted:
                pool.lost_counted.add(i)
                self._solver_lost += 1
        return terminated

    def _dispatch_persistent(self, job, workers, deadline_monotonic, cancel) -> dict:
        pool = self._pool
        job_id = job[1]
        dispatch_start = time.monotonic()
        for jq in pool.job_queues:
            jq.put(job)
        dispatch_overhead = time.monotonic() - dispatch_start
        results, counters = {}, {}
        cancelled = deadline_hit = False
        stale = 0
        stop_at = None  # the parent's stop decision; collection is bounded from here
        first_solution_at = None  # F-04: the earliest winning worker's own stamp

        def _stop():
            pool.stop_job.value = job_id

        while len(results) < workers:
            now = time.monotonic()
            if stop_at is not None and now >= stop_at + JOIN_TIMEOUT_S:
                break
            if stop_at is None:
                if cancel is not None and cancel.is_set():
                    cancelled, stop_at = True, now
                    _stop()
                elif deadline_monotonic is not None and now >= deadline_monotonic:
                    deadline_hit, stop_at = True, now
                    _stop()
                elif any(i not in results and not pool.procs[i].is_alive() for i in range(workers)):
                    stop_at = now
                    _stop()
            try:
                msg = pool.result_queue.get(timeout=self._deadline_poll_s)
            except _queue.Empty:
                continue
            if msg[0] != "result" or msg[1] != job_id:
                stale += 1
                continue
            index = msg[2]
            if index in results or not (0 <= index < workers):
                stale += 1
                continue
            results[index] = msg[3]
            counters[index] = msg[4]
            if msg[3]["winner"] is not None and (first_solution_at is None or
                                                 msg[3]["winner_at"] < first_solution_at):
                first_solution_at = msg[3]["winner_at"]
            if msg[3]["winner"] is not None and stop_at is None:
                stop_at = time.monotonic()
                _stop()
                # F-03 (campaign fixes, stage 7; owner 2026-11-07): the first valid solution is
                # returned at once; the other workers of this job (told to stop) are drained in
                # the background, under the same bounded wait and the same failure rules
                # a worker already dead cannot report: it is missing in this row, as before
                # (F-13); only live workers are drained
                unreported = [i for i in range(workers) if i not in results]
                dead = [i for i in unreported if not pool.procs[i].is_alive()]
                pending = [i for i in unreported if i not in dead]
                t_term = time.monotonic()
                terminated = self._terminate_workers(dead)
                termination_s = time.monotonic() - t_term if dead else 0.0
                if dead:
                    self._pool_degraded = True
                    self._degraded_reason = (f"workers {dead} did not report for job {job_id} "
                                             f"({terminated} terminated)")
                reported_failures = sum(1 for r in results.values()
                                        if r["error_class"] is not None)
                if reported_failures:
                    self._worker_failures_reported_total += reported_failures
                    pool.health_check_pending = True
                for index, value in counters.items():
                    self._worker_adapter_counters[str(index)] = value
                self._stale_results_discarded_total += stale
                if pending:
                    self._drain_thread = threading.Thread(
                        target=self._drain_job, name=f"equix-drain-{job_id}", daemon=True,
                        args=(job_id, pending, stop_at + JOIN_TIMEOUT_S))
                    self._drain_thread.start()
                return {"results": results, "dispatch_overhead": dispatch_overhead,
                        "terminated": terminated, "cancelled": False, "deadline_hit": False,
                        "stale": stale, "collection_wait": 0.0, "termination_s": termination_s,
                        "context_init_ms": None, "first_solution_at": first_solution_at,
                        "pending": pending}
        collection_wait = 0.0 if stop_at is None else time.monotonic() - stop_at
        if not cancelled and not deadline_hit:
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                deadline_hit = True
            elif cancel is not None and cancel.is_set():
                cancelled = True
        missing = [i for i in range(workers) if i not in results]
        t_term = time.monotonic()
        terminated = self._terminate_workers(missing)
        termination_s = time.monotonic() - t_term if missing else 0.0
        if missing:
            self._pool_degraded = True
            self._degraded_reason = (f"workers {missing} did not report for job {job_id} "
                                     f"({terminated} terminated)")
        reported_failures = sum(1 for r in results.values() if r["error_class"] is not None)
        if reported_failures:
            self._worker_failures_reported_total += reported_failures
            pool.health_check_pending = True
        for index, value in counters.items():
            self._worker_adapter_counters[str(index)] = value
        self._stale_results_discarded_total += stale
        return {"results": results, "dispatch_overhead": dispatch_overhead,
                "terminated": terminated, "cancelled": cancelled, "deadline_hit": deadline_hit,
                "stale": stale, "collection_wait": collection_wait, "termination_s": termination_s,
                "context_init_ms": None, "first_solution_at": first_solution_at, "pending": []}

    def _drain_job(self, job_id, pending, wait_deadline):
        """F-03 (stage 7): the background drain of a solved job: collect the result of every
        ``pending`` worker (told to stop) until ``wait_deadline``; then, as the in-line
        collection did, terminate the workers that did not report (bounded) and degrade the
        pool, mark a reported worker failure for the next solve's health check, and keep the
        workers' adapter counters. Records the drain in ``_last_drain``. Never raises."""
        pool = self._pool
        t0 = time.monotonic()
        waiting, stale, failures, error, terminated = set(pending), 0, 0, None, 0
        # OPEN-7b (owner, 2026-11-08): each drained worker's counts up to its stop
        counts = {}
        cpus = {}  # A44: each drained worker's CPU at its job's start and at its stop
        try:
            while waiting and time.monotonic() < wait_deadline:
                try:
                    msg = pool.result_queue.get(timeout=max(0.0, min(
                        self._deadline_poll_s, wait_deadline - time.monotonic())))
                except _queue.Empty:
                    continue
                if msg[0] != "result" or msg[1] != job_id or msg[2] not in waiting:
                    stale += 1
                    continue
                waiting.discard(msg[2])
                counts[str(msg[2])] = {key: msg[3][key] for key in DRAIN_COUNT_KEYS}
                cpus[str(msg[2])] = [msg[3].get("sched_cpu_start"), msg[3].get("sched_cpu_end")]
                self._worker_adapter_counters[str(msg[2])] = msg[4]
                if msg[3]["error_class"] is not None:
                    failures += 1
            missing = sorted(waiting)
            terminated = self._terminate_workers(missing)
            if missing:
                self._pool_degraded = True
                self._degraded_reason = (f"workers {missing} did not report for job {job_id} "
                                         f"({terminated} terminated)")
            if failures:
                self._worker_failures_reported_total += failures
                pool.health_check_pending = True
        except Exception as exc:  # recorded, never raised
            missing = sorted(waiting)
            error = f"{type(exc).__name__}: {exc}"
        self._stale_results_discarded_total += stale
        self._background_drains_total += 1
        self._background_drain_missing_total += len(missing)
        self._last_drain = {"job_id": job_id, "drain_s": time.monotonic() - t0,
                            "workers_pending": len(pending), "workers_missing": missing,
                            "workers_terminated": terminated, "worker_failures": failures,
                            "stale_results_discarded": stale, "error": error,
                            "counts_per_worker": counts, "sched_cpus_per_worker": cpus}

    def _dispatch_per_challenge(self, job, workers, deadline_monotonic, cancel) -> dict:
        ctx_mp = self._mp_context
        job_id = job[1]
        stop_event = ctx_mp.Event()
        result_queue = ctx_mp.Queue()
        factory, config = self._adapter.worker_spec()
        dispatch_start = time.monotonic()
        procs = []
        for i in range(workers):
            proc = ctx_mp.Process(target=_per_challenge_worker,
                                  args=(i, factory, config, self._flags, job, stop_event,
                                        result_queue),
                                  daemon=True)
            proc.start()
            procs.append(proc)
        dispatch_overhead = time.monotonic() - dispatch_start
        results, stale = {}, 0
        cancelled = deadline_hit = False
        stop_at = None
        first_solution_at = None  # F-04: the earliest winning worker's own stamp
        while len(results) < workers:
            now = time.monotonic()
            if stop_at is not None and now >= stop_at + JOIN_TIMEOUT_S:
                break
            if stop_at is None:
                if cancel is not None and cancel.is_set():
                    cancelled, stop_at = True, now
                    stop_event.set()
                elif deadline_monotonic is not None and now >= deadline_monotonic:
                    deadline_hit, stop_at = True, now
                    stop_event.set()
                elif stop_event.is_set():
                    stop_at = now
                elif any(i not in results and not p.is_alive() and p.exitcode not in (0, None)
                         for i, p in enumerate(procs)):
                    stop_at = now
                    stop_event.set()
            try:
                msg = result_queue.get(timeout=self._deadline_poll_s)
            except _queue.Empty:
                continue
            if msg[0] != "result" or msg[1] != job_id or msg[2] in results:
                stale += 1
                continue
            results[msg[2]] = msg[3]
            if msg[3]["winner"] is not None and (first_solution_at is None or
                                                 msg[3]["winner_at"] < first_solution_at):
                first_solution_at = msg[3]["winner_at"]
            self._worker_adapter_counters[str(msg[2])] = msg[4]
            self._solver_allocated += msg[5]
            self._solver_freed += msg[6]
            if msg[7]:
                self._context_cleanup_errors.append(msg[7])
        collection_wait = 0.0 if stop_at is None else time.monotonic() - stop_at
        if not cancelled and not deadline_hit:
            if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                deadline_hit = True
            elif cancel is not None and cancel.is_set():
                cancelled = True
        terminated = 0
        t_term = time.monotonic()
        for proc in procs:
            proc.join(timeout=JOIN_TIMEOUT_S)
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=JOIN_TIMEOUT_S)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=JOIN_TIMEOUT_S)
                terminated += 1
        termination_s = time.monotonic() - t_term if terminated else 0.0
        try:
            result_queue.close()
            result_queue.join_thread()
        except Exception:
            pass
        return {"results": results, "dispatch_overhead": dispatch_overhead,
                "terminated": terminated, "cancelled": cancelled, "deadline_hit": deadline_hit,
                "stale": stale, "collection_wait": collection_wait, "termination_s": termination_s,
                "context_init_ms": 1000.0 * dispatch_overhead,
                "first_solution_at": first_solution_at}

    def _assemble_result(self, work, job, workers, collected, wall, t_end, deadline_monotonic,
                         *, health_check=None, previous_drain=None) -> SolveResult:
        results = collected["results"]
        effort = work.effort

        def per(key):
            return [results[i][key] if i in results else 0 for i in range(workers)]

        def per_nullable(key):
            return [results[i][key] if i in results else None for i in range(workers)]

        examined = per("solutions_examined")
        cpu_values = [r["cpu_s"] for r in results.values() if r["cpu_s"] is not None]
        # F-03 (stage 7; owner 2026-11-07): the winner is the first valid solution to arrive
        # (results keep arrival order); the smallest-nonce rule (D-M2) is dropped
        winners = [(r["winner"][0], i, r["winner"][1])
                   for i, r in results.items() if r["winner"] is not None]
        failed = {i: r for i, r in results.items() if r["error_class"] is not None}
        # workers still being drained in the background (stage 7) did not fail
        pending = collected.get("pending", [])
        missing = [i for i in range(workers) if i not in results and i not in pending]
        # decision D-M1: one entry per worker exception report, sorted, class names only
        exception_classes = sorted(r["exception"] for r in failed.values() if r["exception"])
        metrics = {
            "construction": mapping.CONSTRUCTION,
            "attempt_unit": mapping.NATIVE_EFFORT_UNIT,
            "effort": effort,
            "intended_expected_solutions": work.intended_expected_solutions,
            "p_effort": str(mapping.p_effort(effort)),
            "nonces_tried": sum(per("nonces_tried")),
            "nonces_tried_per_worker": per("nonces_tried"),
            "solutions_examined": sum(examined),
            "solutions_examined_per_worker": examined,
            "native_solves": sum(per("native_solves")),
            "native_solves_per_worker": per("native_solves"),
            "native_zero_returns": sum(per("native_zero_returns")),
            "native_zero_returns_per_worker": per("native_zero_returns"),
            "winner_worker": None,
            "solution_payload_len": None,
            "hashx_mode": self._hashx_mode,
            "context_init_ms": collected["context_init_ms"],
            "solver_dispatch_overhead_s": collected["dispatch_overhead"],
            "solver_coordination_cpu_s": None,
            "cpu_accounting_method": _CPU_ACCOUNTING_METHOD,
            "workers_terminated": collected["terminated"],
            "worker_failures": len(failed) + len(missing),
            "worker_exception_classes": exception_classes,
            "solver_lifecycle": self._solver_lifecycle,
            "deadline_overshoot_s": (None if deadline_monotonic is None
                                     else max(0.0, t_end - deadline_monotonic)),
            # A44 (owner decision 2 of 2026-11-12): the CPU (libc sched_getcpu) each worker was
            # on when its job started and when it ended, read by the worker around its job;
            # None for a worker that did not report (one still drained: complete_counts)
            "sched_cpu_start_per_worker": [results[i].get("sched_cpu_start") if i in results
                                           else None for i in range(workers)],
            "sched_cpu_end_per_worker": [results[i].get("sched_cpu_end") if i in results
                                         else None for i in range(workers)],
            "native_call_ms_max_per_worker": per_nullable("call_ms_max"),
            "native_call_precheck_monotonic_max_per_worker": per_nullable("precheck_max"),
            "native_call_precheck_after_deadline": any(
                r["precheck_after_deadline"] for r in results.values()),
            "result_collection_wait_s": collected["collection_wait"],
            # F-04: the time from the solve's start to the earliest winner's own stamp,
            # the parallel time-to-solution; None when no solution came
            "time_to_first_solution_s": (None if collected["first_solution_at"] is None
                                         else collected["first_solution_at"] - (t_end - wall)),
            "worker_termination_s": collected["termination_s"],
            "return_order_policy": RETURN_ORDER_POLICY,
            "job_id": job[1],
            "stale_results_discarded": collected["stale"],
            "library_so_sha256": self._identity.get("so_sha256"),
            # F-03 (stage 7): the first arrival wins; workers not yet reported at the return
            # are drained in the background (their counts are not in this row)
            "winner_rule": "first-arrived",
            "workers_pending_at_return": len(pending),
            # OPEN-7b: True when every worker's counts are in the row (no pending worker, or
            # after complete_counts)
            "attempts_complete": not pending,
            "previous_job_drain": previous_drain,
        }
        if health_check is not None:
            metrics["health_check"] = health_check
        solve_cpu_s = float(sum(cpu_values)) if cpu_values else None
        attempts_total = sum(examined)
        if winners:
            # stage 7: the first valid winner to arrive (D-M2's smallest nonce dropped)
            nonce, index, indices = winners[0]
            payload = encode_solution(nonce_to_bytes(nonce), indices)
            metrics.update(winner_worker=index, solution_payload_len=len(payload),
                           nonce_hex=nonce_to_bytes(nonce).hex())
            return SolveResult(solution_payload=payload, outcome="solved", solve_wall_s=wall,
                               solve_cpu_s=solve_cpu_s, workers=workers,
                               attempts_total=attempts_total, backend_metrics=metrics)
        native_classes = sorted({r["error_class"] for r in failed.values()
                                 if r["error_class"] != "worker_failure"})
        if failed or (missing and not (collected["cancelled"] or collected["deadline_hit"])):
            outcome = "error"
            metrics["error_class"] = native_classes[0] if native_classes else "worker_failure"
            names = sorted({r["exception"] for r in failed.values() if r["exception"]})
            metrics["exception"] = names[0] if len(names) == 1 else (names or ["WorkerDied"])[0]
            details = sorted(r["error"] for r in failed.values()
                             if r["exception"] == "NativeCallError" and r["error"])
            metrics["error"] = (f"{len(failed)} worker(s) reported {names}; "
                                f"{len(missing)} did not report"
                                + (f"; {details[0]}" if details else ""))
            metrics["worker_failure_policy"] = self._worker_failure_policy()
            metrics["pool_degraded"] = self._pool_degraded
            metrics["health_check_pending"] = bool(self._pool is not None
                                                   and self._pool.health_check_pending)
        elif collected["cancelled"]:
            outcome = "cancelled"
        elif collected["deadline_hit"]:
            outcome = "deadline"
        elif len(results) == workers and all(r["exhausted"] for r in results.values()):
            outcome = "exhausted"
        else:  # unreachable by construction; fail loudly rather than claim exhaustion
            outcome = "error"
            metrics["error_class"] = "internal"
            metrics["error"] = "inconsistent worker results"
        return SolveResult(solution_payload=None, outcome=outcome, solve_wall_s=wall,
                           solve_cpu_s=solve_cpu_s, workers=workers,
                           attempts_total=attempts_total, backend_metrics=metrics)



def _native_adapter():
    return native_module.NativeAdapter()
