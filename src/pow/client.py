"""Standalone stateless PoW split client, JSONL output, backend dispatch.

Does NOT import ``src.dos.vdf_client`` or ``src.vdf.wesolowski_library``.
Every backend-independent helper is imported from a proven-neutral module or
mirrored locally with provenance. The solve step is ``backend.solve``; the
client treats the solution as opaque bytes and never decodes it.
"""

import argparse
import hashlib
import json
import os
import signal
import socket
import sys
import time
from typing import Optional

from src.dos.split_framing import (
    MAX_LINE,
    SPLIT_READ_TIMEOUT_DEFAULT,
    FramingError,
    read_framed_line,
)
from src.dos.pending_store import compute_handle_digest
from src.vdf_selector.crypto_utils import base64url_decode_nopad, base64url_encode_nopad
from src.pow.backends import get_backend, parse_backend_options
from src.pow.backends.base import (
    BackendLifecycleError,
    BackendOptionError,
    CalibrationError,
    ChallengeContext,
    NO_OPTIONS,
    UnknownBackendError,
    UnsupportedBackendError,
    ensure_json_safe,
)
from src.pow.backends import BACKEND_CLI_NAMES
from src.pow.calibration import calibration_digest, load_calibration
from src.pow.framing import parse_phase_a_body
from src.pow.token import TokenError, parse_unverified

# -- outcome / phase / exit constants (mirrored, extended) --------------------

REASON_COMPLETED_GRANTED = "completed_granted"
REASON_COMPLETED_DENIED = "completed_denied"
REASON_COMPLETED_REDEEMED = "completed_redeemed"
REASON_CAPACITY_REJECTION = "capacity_rejection"
REASON_ABANDONED = "abandoned"
REASON_ABANDONED_DEADLINE = "abandoned_deadline"
REASON_MALFORMED = "malformed"
REASON_EMPTY = "empty"
REASON_NETWORK_TIMEOUT = "network_timeout"
REASON_CONNECTION_REFUSED = "connection_refused"
REASON_ERROR = "error"
REASON_CALIBRATION_MISMATCH = "calibration_mismatch"
REASON_CONFIGURATION_ERROR = "configuration_error"

RECOGNIZED_VERDICT_REASONS = (
    REASON_COMPLETED_GRANTED, REASON_COMPLETED_DENIED, REASON_ABANDONED,
    REASON_COMPLETED_REDEEMED, REASON_CAPACITY_REJECTION,
)

PHASE_CONNECT = "connect"
PHASE_CHALLENGE_RECV = "challenge_recv"
PHASE_POW_SOLVE = "pow_solve"
PHASE_PROOF_SEND = "proof_send"
PHASE_VERDICT_RECV = "verdict_recv"

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_CONFIGURATION_ERROR = 2
EXIT_ABORTED = 130
EXIT_TERMINATED = 143

# censoring classes (section 15.5)
CENSOR_NULL = None
CENSOR_DEADLINE = "deadline_censored"
CENSOR_CANCELLED = "cancelled"
CENSOR_WORKER_ERROR = "worker_error"
CENSOR_RUN_SHUTDOWN = "run_shutdown"
CENSOR_NETWORK_FAILURE = "network_failure"
CENSOR_CONFIGURATION = "configuration_error"

POW_CLIENT_SCHEMA_FAMILY = "pow-client"
POW_CLIENT_SCHEMA_VERSION = 1


class BackendContractError(ValueError):
    """A backend violated the metrics contract (local to the client)."""


class ShutdownFlag:
    """The client's cancellation object (satisfies CancellationToken)."""

    def __init__(self):
        self._flag = False

    def set(self):
        self._flag = True

    def is_set(self):
        return self._flag


# -- mirrored helpers ---------------------------------------------------------

def _effective_seed(seed: int) -> int:
    material = f"{seed}:{socket.gethostname()}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(material).digest(), byteorder="big")


def _classify_split_verdict(text: str) -> str:
    if not text:
        return REASON_EMPTY
    if text.startswith("Welcome!"):
        return REASON_COMPLETED_REDEEMED
    if text.startswith("Error: service temporarily unavailable"):
        return REASON_CAPACITY_REJECTION
    if text.startswith("Error"):
        return REASON_COMPLETED_DENIED
    return REASON_MALFORMED


def _parse_split_challenge(response: str):
    pipe_idx = response.find("|")
    if pipe_idx < 0:
        return None
    handle = response[:pipe_idx]
    body = response[pipe_idx + 1:]
    if not handle or not body:
        return None
    return handle, body


def classify_exception(exc, phase, *, in_phase_b=None):
    """Map an exception to (outcome, censoring_class). See section 15.3a.

    ``in_phase_b`` says whether a challenge had already been received and
    solved (the failure is then on the Phase B network path and carries
    ``censoring_class = network_failure``); it defaults to the phase name for
    callers that do not track it, and must be passed explicitly for the Phase B
    ``connect`` step, whose phase name is the same as Phase A's.
    """
    if in_phase_b is None:
        in_phase_b = phase in (PHASE_PROOF_SEND, PHASE_VERDICT_RECV)
    net = CENSOR_NETWORK_FAILURE if in_phase_b else CENSOR_NULL
    if isinstance(exc, UnicodeDecodeError):
        # a framed line that is not ASCII is an invalid server response
        return REASON_MALFORMED, net
    if isinstance(exc, FramingError):
        msg = str(exc)
        if msg == "read timeout":
            return REASON_NETWORK_TIMEOUT, net
        if msg == "EOF before newline":
            return REASON_EMPTY, net
        if msg.startswith("line exceeds"):
            return REASON_MALFORMED, net
        if msg.startswith("socket error:"):
            return REASON_ERROR, net
        return REASON_ERROR, net
    if isinstance(exc, socket.timeout):
        return REASON_NETWORK_TIMEOUT, net
    if isinstance(exc, ConnectionRefusedError):
        return REASON_CONNECTION_REFUSED, net
    if isinstance(exc, OSError):
        return REASON_ERROR, net
    return REASON_ERROR, net


def derive_compat_fields(result) -> dict:
    """Backend-neutral derivation of the compatibility fields (section 17.1a)."""
    m = result.backend_metrics
    unit = m.get("attempt_unit")
    if result.attempts_total is not None and not isinstance(unit, str):
        raise BackendContractError("attempts_total without attempt_unit")
    nonce_hex = m.get("pow_nonce_hex")
    ieh = m.get("intended_expected_hashes")
    return {
        "attempts_total": result.attempts_total,
        "attempt_unit": unit if result.attempts_total is not None else None,
        "hashes_attempted_total": result.attempts_total if unit == "sha256-hash" else None,
        "pow_nonce": nonce_hex if isinstance(nonce_hex, str) else None,
        "intended_expected_hashes": (
            ieh if (unit == "sha256-hash" and isinstance(ieh, int)
                    and not isinstance(ieh, bool)) else None),
    }


def _base_record():
    return {
        "protocol_mode": "split", "selector_mode": "stateless",
        "phase": PHASE_CONNECT, "outcome": REASON_ERROR, "censoring_class": CENSOR_NULL,
        "handle_digest": None, "T": None, "eval_duration_s": None,
        "proof_duration_s": None, "total_duration_s": None, "work_param": None,
        "calibration_id": None, "calibration_digest": None,
        "solve_wall_s": None, "solve_cpu_s": None,
        "workers_requested": None, "workers_effective": None,
        "pow_solver_workers": None, "solver_lifecycle": None, "solve_timeout_s": None,
        "deadline_monotonic": None, "censored": False, "attempts_total": None,
        "attempt_unit": None, "hashes_attempted_total": None, "pow_nonce": None,
        "intended_expected_hashes": None, "backend_metrics": {},
        "issue_ts": None, "phase_a_close_ts": None, "solve_start_ts": None,
        "solve_end_ts": None, "phase_b_open_ts": None, "phase_b_close_ts": None,
        "gap_a_close_to_b_open": None, "redeemed": False,
    }


def do_one_pow_split_request(target, port, sock_timeout, split_read_timeout, *,
                             backend, calibration, local_calibration_digest,
                             workers, solve_timeout_s, options=NO_OPTIONS,
                             solver_lifecycle=None, phase_b_delay=0.0, cancel=None):
    result = _base_record()
    result["backend"] = backend.name
    result["calibration_id"] = calibration.calibration_id
    result["calibration_digest"] = local_calibration_digest.hex()
    result["solve_timeout_s"] = solve_timeout_s
    result["pow_solver_workers"] = workers
    result["solver_lifecycle"] = solver_lifecycle
    t0 = time.perf_counter()
    result["issue_ts"] = t0
    s = None
    phase = PHASE_CONNECT
    in_phase_b = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(sock_timeout)
        s.connect((target, port))
        s.sendall(b"A\n")
        phase = PHASE_CHALLENGE_RECV
        data = read_framed_line(s, MAX_LINE, split_read_timeout).decode("ascii")
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        s.close()
        s = None
        result["phase_a_close_ts"] = time.perf_counter()

        if not data:
            result["outcome"], result["phase"] = REASON_EMPTY, phase
            return result
        if data.startswith("Welcome!"):
            result["outcome"], result["phase"] = REASON_COMPLETED_GRANTED, phase
            return result
        if data.startswith("Error: service temporarily unavailable"):
            result["outcome"], result["phase"] = REASON_CAPACITY_REJECTION, phase
            return result
        if data.startswith("Error"):
            result["outcome"], result["phase"] = REASON_COMPLETED_DENIED, phase
            return result

        parsed = _parse_split_challenge(data)
        if parsed is None:
            result["outcome"], result["phase"] = REASON_MALFORMED, PHASE_CHALLENGE_RECV
            return result
        handle, body = parsed
        result["handle_digest"] = compute_handle_digest(handle)
        token_b64 = parse_phase_a_body(body)
        if token_b64 is None or token_b64 != handle:
            result["outcome"], result["phase"] = REASON_MALFORMED, PHASE_CHALLENGE_RECV
            return result
        try:
            tok = parse_unverified(base64url_decode_nopad(token_b64))
        except (TokenError, ValueError):
            result["outcome"], result["phase"] = REASON_MALFORMED, PHASE_CHALLENGE_RECV
            return result
        if tok.backend_id != backend.wire_id:
            result["outcome"] = REASON_CONFIGURATION_ERROR
            result["phase"] = PHASE_CHALLENGE_RECV
            result["censoring_class"] = CENSOR_CONFIGURATION
            return result
        if tok.calibration_digest != local_calibration_digest:
            result["outcome"] = REASON_CALIBRATION_MISMATCH
            result["phase"] = PHASE_CHALLENGE_RECV
            result["censoring_class"] = CENSOR_CONFIGURATION
            result["work_param"] = tok.work_param
            return result

        result["work_param"] = tok.work_param
        try:
            backend_work = backend.work_params(tok.work_param, calibration.backend_obj)
        except Exception as exc:
            result["outcome"], result["phase"] = REASON_ERROR, PHASE_POW_SOLVE
            result["censoring_class"] = CENSOR_WORKER_ERROR
            result["backend_metrics"] = {"error_class": "backend_contract",
                                         "exception": type(exc).__name__}
            return result

        phase = PHASE_POW_SOLVE
        result["phase"] = PHASE_POW_SOLVE
        deadline = time.monotonic() + solve_timeout_s
        result["deadline_monotonic"] = deadline
        result["solve_start_ts"] = time.perf_counter()
        ctx = ChallengeContext(handle=token_b64, challenge_id=tok.challenge_id,
                               work_param=tok.work_param,
                               challenge_payload=tok.challenge_payload)
        try:
            solve = backend.solve(ctx, backend_work, workers=workers,
                                  deadline_monotonic=deadline, cancel=cancel,
                                  options=options)
        except Exception as exc:
            result["outcome"] = REASON_ERROR
            result["censoring_class"] = CENSOR_WORKER_ERROR
            result["backend_metrics"] = {"error_class": "backend_contract",
                                         "exception": type(exc).__name__}
            return result
        result["solve_end_ts"] = time.perf_counter()
        # what was asked for versus what actually hashed (null when no solve happened)
        result["workers_requested"] = workers
        result["workers_effective"] = solve.workers
        result["solve_wall_s"] = solve.solve_wall_s
        result["solve_cpu_s"] = solve.solve_cpu_s
        try:
            metrics = dict(solve.backend_metrics)
            ensure_json_safe(metrics, where="solve.backend_metrics")
            compat = derive_compat_fields(solve)
        except (TypeError, BackendContractError) as exc:
            result["outcome"] = REASON_ERROR
            result["censoring_class"] = CENSOR_WORKER_ERROR
            result["backend_metrics"] = {"error_class": "metrics_contract",
                                         "exception": type(exc).__name__}
            return result
        result["backend_metrics"] = metrics
        result.update(compat)

        if solve.solution_payload is None:
            if solve.outcome == "deadline":
                result["outcome"] = REASON_ABANDONED_DEADLINE
                result["censoring_class"] = CENSOR_DEADLINE
                result["censored"] = True
            elif solve.outcome == "cancelled":
                result["outcome"] = REASON_ABANDONED
                result["censoring_class"] = CENSOR_CANCELLED
            else:  # exhausted / error
                result["outcome"] = REASON_ERROR
                result["censoring_class"] = CENSOR_WORKER_ERROR
            return result

        # Phase B
        in_phase_b = True
        if phase_b_delay > 0:
            result["phase_b_delay_s"] = phase_b_delay
            time.sleep(phase_b_delay)
        # The Phase B connection is a connect step of its own: a refusal here
        # is reported as phase="connect" (section 15.3a), not proof_send.
        phase = PHASE_CONNECT
        result["phase"] = PHASE_CONNECT
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(sock_timeout)
        s.connect((target, port))
        phase = PHASE_PROOF_SEND
        result["phase"] = PHASE_PROOF_SEND
        result["phase_b_open_ts"] = time.perf_counter()
        sol_b64 = base64url_encode_nopad(solve.solution_payload)
        s.sendall(f"B{handle}|{token_b64},{sol_b64}\n".encode("ascii"))
        phase = PHASE_VERDICT_RECV
        result["phase"] = PHASE_VERDICT_RECV
        verdict = read_framed_line(s, MAX_LINE, split_read_timeout).decode("ascii")
        result["outcome"] = _classify_split_verdict(verdict)
        result["redeemed"] = (result["outcome"] == REASON_COMPLETED_REDEEMED)
        if result["outcome"] == REASON_MALFORMED:
            # an invalid server response after a completed solve (section 15.3a)
            result["censoring_class"] = CENSOR_NETWORK_FAILURE
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        s.close()
        s = None
        result["phase_b_close_ts"] = time.perf_counter()
    except Exception as exc:
        outcome, censor = classify_exception(exc, phase, in_phase_b=in_phase_b)
        result["outcome"] = outcome
        result["phase"] = phase
        if censor is not None:
            result["censoring_class"] = censor
    finally:
        result["total_duration_s"] = time.perf_counter() - t0
        if result["phase_a_close_ts"] is not None and result["phase_b_open_ts"] is not None:
            result["gap_a_close_to_b_open"] = result["phase_b_open_ts"] - result["phase_a_close_ts"]
        for base in ("issue_ts", "phase_a_close_ts", "solve_start_ts", "solve_end_ts",
                     "phase_b_open_ts", "phase_b_close_ts"):
            result[base + "_monotonic"] = result[base]
        if s is not None:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except Exception:
                pass
    return result


def do_one_pow_split_abandon_request(target, port, sock_timeout, split_read_timeout, *,
                                     backend, calibration, local_calibration_digest,
                                     **_ignored):
    """Phase-A-only attacker: receive a challenge, never solve, disconnect."""
    result = _base_record()
    result["backend"] = backend.name
    result["calibration_id"] = calibration.calibration_id
    result["calibration_digest"] = local_calibration_digest.hex()
    result["challenge_received"] = False
    t0 = time.perf_counter()
    result["issue_ts"] = t0
    s = None
    phase = PHASE_CONNECT
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(sock_timeout)
        s.connect((target, port))
        s.sendall(b"A\n")
        phase = PHASE_CHALLENGE_RECV
        data = read_framed_line(s, MAX_LINE, split_read_timeout).decode("ascii")
        if not data:
            result["outcome"], result["phase"] = REASON_EMPTY, phase
        elif data.startswith("Welcome!"):
            result["outcome"], result["phase"] = REASON_COMPLETED_GRANTED, phase
        elif data.startswith("Error: service temporarily unavailable"):
            result["outcome"], result["phase"] = REASON_CAPACITY_REJECTION, phase
        elif data.startswith("Error"):
            result["outcome"], result["phase"] = REASON_COMPLETED_DENIED, phase
        else:
            result["challenge_received"] = True
            result["outcome"], result["phase"] = REASON_ABANDONED, phase
    except Exception as exc:
        outcome, censor = classify_exception(exc, phase)
        result["outcome"], result["phase"] = outcome, phase
        if censor is not None:
            result["censoring_class"] = censor
    finally:
        result["total_duration_s"] = time.perf_counter() - t0
        if s is not None:
            try:
                s.close()
            except OSError:
                pass
    return result


def run_client_loop(args, *, backend, calibration, cancel, out) -> int:
    local_digest = calibration_digest(calibration)
    request_id = 0
    any_failure = False
    configuration_failed = False
    terminated = False
    options = getattr(args, "_backend_options", NO_OPTIONS)
    # Labelling only: consumers select on measurement_phase, never on row position.
    warmup_count = getattr(args, "warmup_count", 0)
    cell_id = getattr(args, "cell_id", "")
    if args.seed is not None:
        import random
        random.seed(_effective_seed(args.seed))
    if args.initial_delay_max > 0:
        import random
        time.sleep(random.uniform(0, args.initial_delay_max))
    while True:
        request_id += 1
        start_unix = time.time()
        if args.split_abandon:
            result = do_one_pow_split_abandon_request(
                args.target, args.port, args.socket_timeout, args.split_read_timeout,
                backend=backend, calibration=calibration,
                local_calibration_digest=local_digest)
        else:
            result = do_one_pow_split_request(
                args.target, args.port, args.socket_timeout, args.split_read_timeout,
                backend=backend, calibration=calibration,
                local_calibration_digest=local_digest, workers=args.solver_workers,
                solve_timeout_s=args.solve_timeout, options=options,
                solver_lifecycle=args.solver_lifecycle, phase_b_delay=args.phase_b_delay,
                cancel=cancel)
        end_unix = time.time()
        line = {
            "schema_family": POW_CLIENT_SCHEMA_FAMILY,
            "schema_version": POW_CLIENT_SCHEMA_VERSION,
            "run_id": args.run_id, "process_id": os.getpid(), "request_id": request_id,
            "issue_ts_wall": start_unix, "terminal_ts_wall": end_unix,
            "start_unix_s": start_unix, "end_unix_s": end_unix,
            "target": f"{args.target}:{args.port}", "tag": args.tag,
            "cell_id": cell_id,
            "measurement_phase": "warmup" if request_id <= warmup_count else "measured",
            **result,
        }
        out.write(json.dumps(line) + "\n")
        out.flush()

        if result["outcome"] in (REASON_CALIBRATION_MISMATCH, REASON_CONFIGURATION_ERROR):
            configuration_failed = True
        elif result["outcome"] not in RECOGNIZED_VERDICT_REASONS \
                and result["outcome"] != REASON_ABANDONED_DEADLINE:
            any_failure = True

        if cancel.is_set():
            terminated = True
            break
        if args.count and request_id >= args.count:
            break
        if args.interval > 0:
            import random
            wait = args.interval * (1.0 + random.uniform(-args.jitter, args.jitter))
            time.sleep(max(0.0, wait))
        if cancel.is_set():
            terminated = True
            break
    if terminated:
        return EXIT_TERMINATED
    if configuration_failed:
        return EXIT_CONFIGURATION_ERROR
    return EXIT_FAILURE if any_failure else EXIT_OK


# -- CLI ----------------------------------------------------------------------

def _nonneg_int(value):
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}")
    if parsed < 0:
        raise argparse.ArgumentTypeError(f"must be zero or positive, got {parsed}")
    return parsed


def _positive_int(value):
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}")
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"must be a positive integer, got {parsed}")
    return parsed


def _nonneg_float(value):
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected a number, got {value!r}")
    if parsed < 0:
        raise argparse.ArgumentTypeError(f"must be non-negative, got {parsed}")
    return parsed


def _unit_float(value):
    parsed = float(value)
    if not (0 <= parsed <= 1):
        raise argparse.ArgumentTypeError(f"must be between 0 and 1, got {parsed}")
    return parsed


def build_client_arg_parser():
    p = argparse.ArgumentParser(description="Stateless PoW split client.")
    p.add_argument("--backend", choices=BACKEND_CLI_NAMES, required=True)
    p.add_argument("--calibration-file", required=True)
    p.add_argument("--allow-test-calibration", action="store_true", default=False)
    p.add_argument("--backend-option", action="append", default=[], metavar="KEY=VALUE")
    p.add_argument("-t", "--target", required=True)
    p.add_argument("-p", "--port", type=int, default=65432)
    p.add_argument("--count", type=_nonneg_int, default=1)
    p.add_argument("--interval", type=_nonneg_float, default=0.0)
    p.add_argument("--jitter", type=_unit_float, default=0.0)
    p.add_argument("--initial-delay-max", type=_nonneg_float, default=0.0)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--tag", default=None)
    p.add_argument("--socket-timeout", type=_positive_int, default=300)
    p.add_argument("--split-read-timeout", type=_nonneg_float, default=SPLIT_READ_TIMEOUT_DEFAULT)
    p.add_argument("--phase-b-delay", type=_nonneg_float, default=0.0)
    p.add_argument("--run-id", default="")
    p.add_argument("--split-abandon", action="store_true", default=False)
    p.add_argument("--solver-workers", type=_positive_int, default=None)
    p.add_argument("--solver-lifecycle", choices=("persistent", "per-challenge"), default=None)
    p.add_argument("--solve-timeout", type=_nonneg_float, default=180.0)
    p.add_argument("--warmup-count", type=_nonneg_int, default=0)
    p.add_argument("--cell-id", default="")
    return p


def main(argv=None):
    parser = build_client_arg_parser()
    args = parser.parse_args(argv)
    try:
        options = parse_backend_options(args.backend_option)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return EXIT_CONFIGURATION_ERROR
    if args.solver_workers is not None:
        if "workers" in options:
            print("[!] duplicate --backend-option key 'workers'", file=sys.stderr)
            return EXIT_CONFIGURATION_ERROR
        options["workers"] = str(args.solver_workers)
    if args.solver_lifecycle is not None:
        if "solver_lifecycle" in options:
            print("[!] duplicate --backend-option key 'solver_lifecycle'", file=sys.stderr)
            return EXIT_CONFIGURATION_ERROR
        options["solver_lifecycle"] = args.solver_lifecycle
    if "role" in options:
        print("[!] duplicate --backend-option key 'role'", file=sys.stderr)
        return EXIT_CONFIGURATION_ERROR
    options["role"] = "client"

    # resolve effective worker count for solve() calls
    args.solver_workers = args.solver_workers if args.solver_workers is not None else 1
    args._backend_options = options

    shutdown_flag = ShutdownFlag()

    def _sigterm(_signum, _frame):
        shutdown_flag.set()

    try:
        signal.signal(signal.SIGTERM, _sigterm)
    except ValueError:
        pass

    backend = None
    try:
        try:
            backend = get_backend(args.backend, **options)
        except (UnknownBackendError, UnsupportedBackendError, BackendOptionError) as exc:
            print(f"[!] backend error: {exc}", file=sys.stderr)
            return EXIT_CONFIGURATION_ERROR
        try:
            calibration = load_calibration(
                args.calibration_file, backend=backend,
                allow_non_experimental=args.allow_test_calibration)
        except CalibrationError as exc:
            print(f"[!] calibration error: {exc}", file=sys.stderr)
            return EXIT_CONFIGURATION_ERROR
        try:
            backend.start()
        except BackendLifecycleError as exc:
            print(f"[!] backend start failed: {exc}", file=sys.stderr)
            return EXIT_CONFIGURATION_ERROR
        # Start-time snapshot: worker_pids are only visible before close().
        print("LIFECYCLE_START " + json.dumps(backend.lifecycle_summary()),
              file=sys.stderr, flush=True)
        try:
            status = run_client_loop(args, backend=backend, calibration=calibration,
                                     cancel=shutdown_flag, out=sys.stdout)
        except KeyboardInterrupt:
            return EXIT_ABORTED
        return status
    finally:
        if backend is not None:
            try:
                backend.close()
            except Exception:
                pass
            try:
                print("LIFECYCLE " + json.dumps(backend.lifecycle_summary()), file=sys.stderr)
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
