"""Unified split-protocol client: one client for the VDF arm and the PoW arms.

Everything except the puzzle is one code path: Phase A request and parsing of
the ``handle|body`` frame, the solve deadline and SIGTERM cancellation, the
Phase B connection, verdict classification, exception mapping, exit codes and
the JSONL record; the request logic follows ``src.pow.client`` line for line.
The puzzle is one solver, picked by ``--arm`` from ``SOLVERS``: it accepts the
challenge body, solves it, and encodes the Phase B body
(``solvers/base.py`` defines the interface).

``src.dos.vdf_client`` and ``src.pow.client`` are unchanged: they remain the
launchers of the frozen measurements. Records use schema family
``split-client`` v1: the pow-client v1 fields plus ``arm``, with ``phase``
``solve`` for the puzzle step. VDF rows also fill ``T``, ``eval_duration_s``
and ``proof_duration_s``; PoW rows leave them null. ``work_param`` is the
issued difficulty in VDF-squaring units for both arms. Every row also carries,
additively (W4), the token's ``token_ts_bucket``, the ``deadline_kind`` of its
solve, and ``token_expiry_ts_wall`` and ``abandon_at_token_expiry`` for
``--abandon-at-token-expiry`` (D4: a solve is given up when its token dies), and
(W5) the process's ``schedule_end_ts_wall`` for ``--duration``: its first
request's wall time plus the duration, after which it issues nothing.
"""

import argparse
import importlib
import json
import math
import os
import signal
import socket
import sys
import time

from src.dos.pending_store import compute_handle_digest
from src.dos.split_framing import (
    MAX_LINE,
    SPLIT_READ_TIMEOUT_DEFAULT,
    read_framed_line,
)
from src.pow import client as pc
from src.pow.backends.base import BackendLifecycleError, ensure_json_safe
from src.split_client.solvers import solve_cpu
from src.split_client.solvers.base import PHASE_SOLVE, _Rejected
from src.vdf_selector.constants import DEFAULT_ACCEPTED_EPOCH_COUNT

SCHEMA_FAMILY = "split-client"
SCHEMA_VERSION = 1

# D4: both servers accept a token while int(now) // E <= ts_bucket + (A - 1), so it dies at wall
# time (ts_bucket + A) x E (stateless_vdf_selector.py and src/pow/selector.py, A = 3).
TOKEN_ACCEPTED_EPOCHS = DEFAULT_ACCEPTED_EPOCH_COUNT
DEADLINE_SOLVE_TIMEOUT = "solve_timeout"
DEADLINE_TOKEN_EXPIRY = "token_expiry"

# --arm -> solver module, imported only when selected, so the client never
# loads a puzzle it does not run.
SOLVERS = {
    "vdf": "src.split_client.solvers.vdf_solver",
    "hashcash": "src.split_client.solvers.hashcash_solver",
    "equix": "src.split_client.solvers.equix_solver",
}
ARM_NAMES = tuple(SOLVERS)


# -- one request -------------------------------------------------------------------

def _base_record(arm):
    record = pc._base_record()
    record["arm"] = arm.arm
    record["pow_solver_workers"] = arm.workers
    # additive W4 fields (schema_version stays 1): set by accept() and by the solve deadline
    record["token_ts_bucket"] = None
    record["deadline_kind"] = None
    record["token_expiry_ts_wall"] = None
    record["abandon_at_token_expiry"] = False
    # additive A44 fields (schema_version stays 1): each solver worker's CPU at the start and
    # at the end of the solve (solvers/solve_cpu.py); null in a row without a solver report
    record.update(solve_cpu.defaults())
    arm.annotate(record)
    return record


def _phase_a_verdict(data):
    if not data:
        return pc.REASON_EMPTY
    if data.startswith("Welcome!"):
        return pc.REASON_COMPLETED_GRANTED
    if data.startswith("Error: service temporarily unavailable"):
        return pc.REASON_CAPACITY_REJECTION
    if data.startswith("Error"):
        return pc.REASON_COMPLETED_DENIED
    return None


def do_one_request(target, port, sock_timeout, split_read_timeout, *, arm,
                   solve_timeout_s, solver_lifecycle=None, phase_b_delay=0.0, cancel=None,
                   token_epoch_s=None):
    """``token_epoch_s`` (the server's epoch, with --abandon-at-token-expiry; None otherwise)
    caps the solve deadline at the token's expiry."""
    result = _base_record(arm)
    result["solve_timeout_s"] = solve_timeout_s
    result["solver_lifecycle"] = solver_lifecycle
    solved = None    # OPEN-7b: the PoW solve whose drained attempts complete the row
    result["abandon_at_token_expiry"] = token_epoch_s is not None
    t0 = time.perf_counter()
    result["issue_ts"] = t0
    s = None
    phase = pc.PHASE_CONNECT
    in_phase_b = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(sock_timeout)
        s.connect((target, port))
        s.sendall(b"A\n")
        phase = pc.PHASE_CHALLENGE_RECV
        data = read_framed_line(s, MAX_LINE, split_read_timeout).decode("ascii")
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        s.close()
        s = None
        result["phase_a_close_ts"] = time.perf_counter()

        early = _phase_a_verdict(data)
        if early is not None:
            result["outcome"], result["phase"] = early, phase
            return result
        parsed = pc._parse_split_challenge(data)
        if parsed is None:
            result["outcome"], result["phase"] = pc.REASON_MALFORMED, phase
            return result
        handle, body = parsed
        result["handle_digest"] = compute_handle_digest(handle)
        try:
            prepared = arm.accept(handle, body, result)
        except _Rejected:
            return result

        phase = PHASE_SOLVE
        result["phase"] = PHASE_SOLVE
        deadline = time.monotonic() + solve_timeout_s
        result["deadline_kind"] = DEADLINE_SOLVE_TIMEOUT
        if token_epoch_s is not None and result["token_ts_bucket"] is not None:
            # D4: give the challenge up when its token dies. The arm's own deadline machinery
            # enforces it (the VDF worker is killed, the PoW backend stops its workers), so no
            # check runs inside the eval or the proof.
            expiry_wall = (result["token_ts_bucket"] + TOKEN_ACCEPTED_EPOCHS) * token_epoch_s
            result["token_expiry_ts_wall"] = expiry_wall
            expiry = time.monotonic() + (expiry_wall - time.time())
            if expiry < deadline:
                deadline = expiry
                result["deadline_kind"] = DEADLINE_TOKEN_EXPIRY
        result["deadline_monotonic"] = deadline
        result["solve_start_ts"] = time.perf_counter()
        try:
            solve = solved = arm.solve(prepared, deadline, cancel)
        except Exception as exc:
            result["outcome"] = pc.REASON_ERROR
            result["censoring_class"] = pc.CENSOR_WORKER_ERROR
            result["backend_metrics"] = {"error_class": "backend_contract",
                                         "exception": type(exc).__name__}
            return result
        result["solve_end_ts"] = time.perf_counter()
        result["workers_requested"] = arm.workers
        result["workers_effective"] = solve.workers
        result["solve_wall_s"] = solve.solve_wall_s
        result["solve_cpu_s"] = solve.solve_cpu_s
        try:
            metrics = dict(solve.backend_metrics)
            ensure_json_safe(metrics, where="solve.backend_metrics")
            compat = pc.derive_compat_fields(solve)
        except (TypeError, pc.BackendContractError) as exc:
            result["outcome"] = pc.REASON_ERROR
            result["censoring_class"] = pc.CENSOR_WORKER_ERROR
            result["backend_metrics"] = {"error_class": "metrics_contract",
                                         "exception": type(exc).__name__}
            return result
        result["backend_metrics"] = metrics
        result.update(compat)
        arm.annotate_solve(result, metrics)

        if solve.solution_payload is None:
            if solve.outcome == "deadline":
                result["outcome"] = pc.REASON_ABANDONED_DEADLINE
                result["censoring_class"] = pc.CENSOR_DEADLINE
                result["censored"] = True
            elif solve.outcome == "cancelled":
                result["outcome"] = pc.REASON_ABANDONED
                result["censoring_class"] = pc.CENSOR_CANCELLED
            else:
                result["outcome"] = pc.REASON_ERROR
                result["censoring_class"] = pc.CENSOR_WORKER_ERROR
            return result

        in_phase_b = True
        if phase_b_delay > 0:
            result["phase_b_delay_s"] = phase_b_delay
            time.sleep(phase_b_delay)
        phase = pc.PHASE_CONNECT
        result["phase"] = pc.PHASE_CONNECT
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(sock_timeout)
        s.connect((target, port))
        phase = pc.PHASE_PROOF_SEND
        result["phase"] = pc.PHASE_PROOF_SEND
        result["phase_b_open_ts"] = time.perf_counter()
        s.sendall(f"B{handle}|{arm.phase_b_body(prepared, solve.solution_payload)}\n"
                  .encode("ascii"))
        phase = pc.PHASE_VERDICT_RECV
        result["phase"] = pc.PHASE_VERDICT_RECV
        verdict = read_framed_line(s, MAX_LINE, split_read_timeout).decode("ascii")
        result["outcome"] = pc._classify_split_verdict(verdict)
        result["redeemed"] = (result["outcome"] == pc.REASON_COMPLETED_REDEEMED)
        if result["outcome"] == pc.REASON_MALFORMED:
            result["censoring_class"] = pc.CENSOR_NETWORK_FAILURE
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        s.close()
        s = None
        result["phase_b_close_ts"] = time.perf_counter()
    except Exception as exc:
        outcome, censor = pc.classify_exception(exc, phase, in_phase_b=in_phase_b)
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
    if solved is not None:
        _complete_attempts(arm, solved, result)
    return result


def _complete_attempts(arm, solve, result):
    """OPEN-7b (owner, 2026-11-08): after the Phase B (never before the submission) and after the
    row's timestamps, the attempts of the PoW workers drained after the solve returned are added
    to the row: attempts_total and the backend's per-worker lists cover every worker up to its
    stop. A VDF arm (one worker) and a backend without a drain leave the row unchanged."""
    complete = getattr(arm, "complete_solve", None)
    if not callable(complete):
        return
    try:
        full = complete(solve)
        if full is solve:
            return
        metrics = dict(full.backend_metrics)
        ensure_json_safe(metrics, where="solve.backend_metrics")
        compat = pc.derive_compat_fields(full)
    except Exception as exc:  # recorded, never raised: the row keeps the counts at the return
        result["attempts_complete_error"] = f"{type(exc).__name__}: {exc}"
        return
    result["backend_metrics"] = metrics
    result.update(compat)
    # A44: the drained workers' CPUs are in the merged lists; the row's two fields follow them
    try:
        annotate = getattr(arm, "annotate_solve", None)
        if callable(annotate):
            annotate(result, metrics)
    except Exception as exc:  # recorded, never raised: the merged counts stay in the row
        result["solve_sched_cpu_error"] = f"{type(exc).__name__}: {exc}"


def do_one_abandon_request(target, port, sock_timeout, split_read_timeout, *, arm, **_ignored):
    """Phase-A-only attacker: receive a challenge, never solve, disconnect."""
    result = _base_record(arm)
    result["challenge_received"] = False
    t0 = time.perf_counter()
    result["issue_ts"] = t0
    s = None
    phase = pc.PHASE_CONNECT
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(sock_timeout)
        s.connect((target, port))
        s.sendall(b"A\n")
        phase = pc.PHASE_CHALLENGE_RECV
        data = read_framed_line(s, MAX_LINE, split_read_timeout).decode("ascii")
        early = _phase_a_verdict(data)
        if early is not None:
            result["outcome"], result["phase"] = early, phase
        else:
            result["challenge_received"] = True
            result["outcome"], result["phase"] = pc.REASON_ABANDONED, phase
    except Exception as exc:
        outcome, censor = pc.classify_exception(exc, phase)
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


# -- observed CPU affinity (F-18) ------------------------------------------------------

AFFINITY_SCHEMA = "split-client-affinity/1"


def _cpus_of(pid):
    """The CPUs ``pid`` may run on, as the kernel reports them (recorded, never changed)."""
    try:
        return {"pid": pid, "cpus": sorted(os.sched_getaffinity(pid))}
    except ProcessLookupError:
        return {"pid": pid, "cpus": None, "gone": True}    # a replaced worker
    except OSError as exc:
        return {"pid": pid, "cpus": None, "error": f"{type(exc).__name__}: {exc}"}


def affinity_record(arm, point):
    """``AFFINITY_OBSERVED`` payload: this client process and every solver worker pid the
    solver reports (``lifecycle_summary()["worker_pids"]``)."""
    record = {"schema": AFFINITY_SCHEMA, "point": point}
    try:
        pids = list(arm.lifecycle_summary().get("worker_pids") or [])
    except Exception as exc:
        pids, record["error"] = [], f"{type(exc).__name__}: {exc}"
    record["client"] = _cpus_of(os.getpid())
    record["workers"] = [_cpus_of(pid) for pid in pids]
    return record


# -- loop and CLI ---------------------------------------------------------------------

def run_client_loop(args, *, arm, cancel, out) -> int:
    import random
    request_id = 0
    any_failure = False
    configuration_failed = False
    terminated = False
    if args.seed is not None:
        random.seed(pc._effective_seed(args.seed))
    if args.initial_delay_max > 0:
        time.sleep(random.uniform(0, args.initial_delay_max))
    # W5 (--duration): the schedule runs from the first request; its end is kept on the
    # monotonic clock for the stop and in wall time for the rows
    deadline = schedule_end = None
    while True:
        request_id += 1
        start_unix = time.time()
        if args.duration is not None and deadline is None:
            deadline = time.monotonic() + args.duration
            schedule_end = start_unix + args.duration
        if args.split_abandon:
            result = do_one_abandon_request(args.target, args.port, args.socket_timeout,
                                            args.split_read_timeout, arm=arm)
        else:
            result = do_one_request(
                args.target, args.port, args.socket_timeout, args.split_read_timeout,
                arm=arm, solve_timeout_s=args.solve_timeout,
                solver_lifecycle=args.solver_lifecycle, phase_b_delay=args.phase_b_delay,
                cancel=cancel,
                token_epoch_s=args.token_epoch_s if args.abandon_at_token_expiry else None)
        end_unix = time.time()
        line = {
            "schema_family": SCHEMA_FAMILY, "schema_version": SCHEMA_VERSION,
            "run_id": args.run_id, "process_id": os.getpid(), "request_id": request_id,
            "issue_ts_wall": start_unix, "terminal_ts_wall": end_unix,
            "start_unix_s": start_unix, "end_unix_s": end_unix,
            "target": f"{args.target}:{args.port}", "tag": args.tag,
            "cell_id": args.cell_id,
            "measurement_phase": "warmup" if request_id <= args.warmup_count else "measured",
            "schedule_end_ts_wall": schedule_end,
            **result,
        }
        out.write(json.dumps(line) + "\n")
        out.flush()

        if result["outcome"] in (pc.REASON_CALIBRATION_MISMATCH, pc.REASON_CONFIGURATION_ERROR):
            configuration_failed = True
        elif result["outcome"] not in pc.RECOGNIZED_VERDICT_REASONS \
                and result["outcome"] != pc.REASON_ABANDONED_DEADLINE:
            any_failure = True

        if cancel.is_set():
            terminated = True
            break
        if args.count and request_id >= args.count:
            break
        # W5: the duration is over; the request that was in flight has finished
        if deadline is not None and time.monotonic() >= deadline:
            break
        if args.interval > 0:
            wait = args.interval * (1.0 + random.uniform(-args.jitter, args.jitter))
            if deadline is not None:
                wait = min(wait, deadline - time.monotonic())   # no pause past the end
            time.sleep(max(0.0, wait))
        if cancel.is_set():
            terminated = True
            break
        # W5: the duration ended during the pause: no new request
        if deadline is not None and time.monotonic() >= deadline:
            break
    if terminated:
        return pc.EXIT_TERMINATED
    if configuration_failed:
        return pc.EXIT_CONFIGURATION_ERROR
    return pc.EXIT_FAILURE if any_failure else pc.EXIT_OK


def _positive_float(value):
    """A finite number above 0 (W5's --duration); src.pow.client's parsers stay as they are."""
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected a number, got {value!r}")
    if not (math.isfinite(parsed) and parsed > 0):
        raise argparse.ArgumentTypeError(f"must be a finite number above 0, got {value!r}")
    return parsed


def build_arg_parser():
    p = argparse.ArgumentParser(
        description="Unified split client for the VDF and PoW arms (JSONL on stdout).")
    p.add_argument("--arm", choices=ARM_NAMES, required=True)
    p.add_argument("--calibration-file", default=None, help="required for PoW arms")
    p.add_argument("--allow-test-calibration", action="store_true", default=False)
    p.add_argument("--backend-option", action="append", default=[], metavar="KEY=VALUE")
    p.add_argument("-t", "--target", required=True)
    p.add_argument("-p", "--port", type=int, default=65432)
    p.add_argument("--count", type=pc._nonneg_int, default=1)
    p.add_argument("--interval", type=pc._nonneg_float, default=0.0)
    p.add_argument("--jitter", type=pc._unit_float, default=0.0)
    p.add_argument("--initial-delay-max", type=pc._nonneg_float, default=0.0)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--tag", default=None)
    p.add_argument("--socket-timeout", type=pc._positive_int, default=300)
    p.add_argument("--split-read-timeout", type=pc._nonneg_float,
                   default=SPLIT_READ_TIMEOUT_DEFAULT)
    p.add_argument("--phase-b-delay", type=pc._nonneg_float, default=0.0)
    p.add_argument("--run-id", default="")
    p.add_argument("--split-abandon", action="store_true", default=False)
    p.add_argument("--solver-workers", type=pc._positive_int, default=None)
    p.add_argument("--solver-lifecycle", choices=("persistent", "per-challenge"), default=None)
    p.add_argument("--solve-timeout", type=pc._nonneg_float, default=180.0)
    p.add_argument("--abandon-at-token-expiry", action="store_true", default=False,
                   help="D4: give a challenge up when its token dies; the solve deadline is the "
                        "earlier of --solve-timeout and the token's expiry (needs --token-epoch-s)")
    p.add_argument("--token-epoch-s", type=pc._positive_int, default=None,
                   help="the server's --epoch-duration, for --abandon-at-token-expiry")
    p.add_argument("--warmup-count", type=pc._nonneg_int, default=0)
    p.add_argument("--cell-id", default="")
    p.add_argument("--duration", type=_positive_float, default=None,
                   help="W5: issue no request this many seconds after the first one; the "
                        "request in flight then finishes (default: no limit; --count still "
                        "applies)")
    return p


def main(argv=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.abandon_at_token_expiry:
        if args.token_epoch_s is None:
            parser.error("--abandon-at-token-expiry needs --token-epoch-s (the server's "
                         "--epoch-duration)")
        if args.split_abandon:
            parser.error("--abandon-at-token-expiry needs a solving client, not --split-abandon")
    elif args.token_epoch_s is not None:
        parser.error("--token-epoch-s applies to --abandon-at-token-expiry only")
    arm, error = importlib.import_module(SOLVERS[args.arm]).build(args)
    if arm is None:
        print(f"[!] {error}", file=sys.stderr)
        return pc.EXIT_CONFIGURATION_ERROR

    shutdown_flag = pc.ShutdownFlag()
    try:
        signal.signal(signal.SIGTERM, lambda _s, _f: shutdown_flag.set())
    except ValueError:
        pass
    started = False
    try:
        try:
            arm.start()
            started = True
        except BackendLifecycleError as exc:
            print(f"[!] backend start failed: {exc}", file=sys.stderr)
            return pc.EXIT_CONFIGURATION_ERROR
        print("LIFECYCLE_START " + json.dumps(arm.lifecycle_summary()),
              file=sys.stderr, flush=True)
        print("AFFINITY_OBSERVED " + json.dumps(affinity_record(arm, "start")),
              file=sys.stderr, flush=True)
        try:
            return run_client_loop(args, arm=arm, cancel=shutdown_flag, out=sys.stdout)
        except KeyboardInterrupt:
            return pc.EXIT_ABORTED
    finally:
        if started:
            # F-03 (campaign fixes, stage 7): a PoW arm drains its last solve's other workers in
            # the background; the end-of-run worker records follow the settled pool
            settle = getattr(arm, "settle", None)
            if callable(settle):
                try:
                    settle()
                except Exception:
                    pass
            try:
                print("AFFINITY_OBSERVED " + json.dumps(affinity_record(arm, "end")),
                      file=sys.stderr, flush=True)
            except Exception:
                pass
        try:
            arm.close()
        except Exception:
            pass
        if started:
            try:
                print("LIFECYCLE " + json.dumps(arm.lifecycle_summary()), file=sys.stderr)
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
