# src/dos/attack_simulator.py
#
# Timing contract with the detection server (documentation only):
#   - Client completion != server completion. This client returns as soon as
#     'Welcome!' arrives; the server then sleeps its --hold-time and only counts
#     the connection afterwards. With --hold-time 30 this simulator exits ~30s
#     BEFORE the server reaches its --shutdown-after target. Simulator exit is
#     NOT evidence that the server reached its target.
#   - A runner should therefore: run the simulator -> WAIT for the server to
#     self-exit -> collect artifacts. No signal is needed after simulator exit
#     (and on Git Bash for Windows a SIGINT would not arrive anyway).
#   - Do not put a short deadline on that wait; handlers may still be doing
#     legitimate VDF work.
#   - The server's --idle-timeout will NOT fire during that window, because
#     handlers are alive and its zero-live-handler condition blocks it. That is
#     correct behavior, not a hang.
#   - -n and --shutdown-after should be equal. If --shutdown-after > -n the
#     target is never reached and the server runs until --idle-timeout (or
#     forever, if unset). If --shutdown-after < -n the server may stop accepting
#     while workers are still launching or running; handlers already accepted may
#     still complete during the drain, and only those exceeding --drain-timeout
#     are absent from the end CSV. Later workers may then see refusal, connection
#     reset, timeout, or an empty response.
import socket
import threading
import time
import argparse
import os
import sys
from collections import Counter

try:
    from ..vdf import wesolowski_library as vdf_lib
except ImportError:
    PACKAGE_PARENT = '..'
    SCRIPT_DIR = os.path.dirname(os.path.realpath(os.path.join(os.getcwd(), os.path.expanduser(__file__))))
    sys.path.append(os.path.normpath(os.path.join(SCRIPT_DIR, PACKAGE_PARENT)))
    try:
        from vdf import wesolowski_library as vdf_lib
    except ImportError as e:
        print(
            f"FATAL: Could not import wesolowski_library. Ensure structure is correct and PYTHONPATH is set if "
            f"needed. Error: {e}")
        sys.exit(1)

_STATELESS_AVAILABLE = False
try:
    from ..vdf_selector.constants import TOKEN_V1_SIZE, TOKEN_V1_B64URL_LENGTH
    from ..vdf_selector.crypto_utils import base64url_decode_nopad, derive_vdf_input_x
    from ..vdf_selector.stateless_token import TokenParser
    _STATELESS_AVAILABLE = True
except ImportError:
    try:
        from vdf_selector.constants import TOKEN_V1_SIZE, TOKEN_V1_B64URL_LENGTH
        from vdf_selector.crypto_utils import base64url_decode_nopad, derive_vdf_input_x
        from vdf_selector.stateless_token import TokenParser
        _STATELESS_AVAILABLE = True
    except ImportError:
        print("[!] Warning: Stateless VDF modules not available. Only legacy stateful challenges supported.")

# --- Configuration Constants ---
DEFAULT_TARGET_IP = '127.0.0.1'   # Default target IP (server's loopback)
DEFAULT_TARGET_PORT = 65432       # Default target port (must match server)
DEFAULT_NUM_CONNECTIONS = 100     # Default number of concurrent connections
DEFAULT_DELAY_MS = 10             # Default delay (ms) between starting connections
DEFAULT_SOCKET_TIMEOUT = 300      # Per-socket-call deadline (seconds). See attempt_connection.

# --- Terminal outcomes -------------------------------------------------------
# Exactly one of these is recorded per connection that reached a start attempt.
REASON_COMPLETED_GRANTED = "completed_granted"
REASON_COMPLETED_DENIED = "completed_denied"
REASON_MALFORMED = "malformed"
REASON_EMPTY = "empty"
REASON_NETWORK_TIMEOUT = "network_timeout"
REASON_ERROR = "error"

RECOGNIZED_VERDICT_REASONS = (REASON_COMPLETED_GRANTED, REASON_COMPLETED_DENIED)

# Protocol phase a result was reached in. 'cleanup' appears on warning lines
# only and is never stored in a result tuple.
PHASE_STARTUP = "startup"
PHASE_CONNECT = "connect"
PHASE_CHALLENGE_RECV = "challenge_recv"
PHASE_COMPUTE = "compute"
PHASE_PROOF_SEND = "proof_send"
PHASE_VERDICT_RECV = "verdict_recv"
PHASE_CLEANUP = "cleanup"

# --- Exit codes --------------------------------------------------------------
EXIT_OK = 0
EXIT_ACCOUNTING_OR_NO_VERDICTS = 2
EXIT_ABORTED = 130

# --- Result collection -------------------------------------------------------
# Append-only. A tuple is never mutated after it is appended.
results: list[tuple[int, str, str]] = []
results_lock = threading.Lock()


def _positive_int(value: str) -> int:
    """argparse type: accepts integers >= 1."""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}")
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"must be a positive integer, got {parsed}")
    return parsed


def _record_result(connection_id: int, reason: str, phase: str) -> None:
    """
    Records the single terminal outcome for one connection.

    Deliberately contains no duplicate detection: the caller's finally block
    structurally guarantees one append per thread, and the summary's ID
    accounting is the real safety net. The lock is held across the append only --
    never across I/O or formatting.
    """
    with results_lock:
        results.append((connection_id, reason, phase))


def _classify_verdict(text: str) -> str:
    """Maps the server's final response text to a terminal outcome."""
    if not text:
        return REASON_EMPTY
    if text.startswith("Welcome!"):
        return REASON_COMPLETED_GRANTED
    if text.startswith("Error"):
        return REASON_COMPLETED_DENIED
    return REASON_MALFORMED


# --- VDF Parameter Parsing ---
def parse_vdf_params(data_str: str) -> tuple[int, int, int] | None:
    """Parses VDF parameters (N, g, T) from a comma-separated string."""
    try:
        parts = data_str.split(',')
        if len(parts) == 3:
            N, g, T = map(int, parts)
            return N, g, T
        else:
            print(f"[!] Warning: Received unexpected data format: {data_str}")
            return None
    except ValueError:
        print(f"[!] Warning: Could not parse VDF parameters from: {data_str}")
        return None
    except Exception as e:
        print(f"[!] Error parsing VDF parameters: {e}")
        return None


def _detect_challenge_mode(data_str: str) -> str:
    """Classify a server challenge as 'stateless', 'stateful', or 'unknown'."""
    parts = data_str.split(',')

    if len(parts) == 2:
        if not _STATELESS_AVAILABLE:
            return "unknown"
        if len(parts[0]) != TOKEN_V1_B64URL_LENGTH:
            return "unknown"
        try:
            token_bytes = base64url_decode_nopad(parts[0])
        except (ValueError, TypeError):
            return "unknown"
        if len(token_bytes) == TOKEN_V1_SIZE:
            return "stateless"
        return "unknown"
    elif len(parts) == 3:
        return "stateful"
    else:
        return "unknown"


def _handle_stateless_challenge(data_str: str, connection_id: int,
                                failure: dict | None = None) -> str | None:
    """
    Parse a stateless challenge, compute VDF proof, return wire-format response or None.

    The return contract is unchanged (wire string, or None on any failure). When
    a caller passes a `failure` dict, it is populated on failure with 'reason'
    and 'phase' so the caller can distinguish an unparseable challenge
    (malformed, challenge_recv) from a local computation failure on a valid
    challenge (error, compute). Callers that omit it see identical behavior.
    """
    def _fail(reason: str, phase: str) -> None:
        if failure is not None:
            failure["reason"] = reason
            failure["phase"] = phase

    parts = data_str.split(',')
    if len(parts) != 2:
        print(f"[!] Conn {connection_id}: Stateless challenge expected 2 fields, got {len(parts)}.")
        _fail(REASON_MALFORMED, PHASE_CHALLENGE_RECV)
        return None
    token_b64url = parts[0]
    n_str = parts[1]

    try:
        token_bytes = base64url_decode_nopad(token_b64url)
    except (ValueError, TypeError) as e:
        print(f"[!] Conn {connection_id}: Failed to decode stateless token: {e}")
        _fail(REASON_MALFORMED, PHASE_CHALLENGE_RECV)
        return None

    try:
        token = TokenParser.parse_unverified(token_bytes)
    except (ValueError, TypeError) as e:
        print(f"[!] Conn {connection_id}: Failed to parse stateless token: {e}")
        _fail(REASON_MALFORMED, PHASE_CHALLENGE_RECV)
        return None

    try:
        N = int(n_str)
    except (ValueError, TypeError) as e:
        print(f"[!] Conn {connection_id}: Invalid N in stateless challenge: {e}")
        _fail(REASON_MALFORMED, PHASE_CHALLENGE_RECV)
        return None

    try:
        x = derive_vdf_input_x(
            ts_bucket=token.ts_bucket,
            nonce_id=token.nonce_id,
            client_binding=token.client_binding,
            scope_hash=token.scope_hash,
            params_id=token.params_id,
            policy_version=token.policy_version,
            n=N,
        )
    except (ValueError, TypeError) as e:
        print(f"[!] Conn {connection_id}: Failed to derive VDF input x: {e}")
        _fail(REASON_MALFORMED, PHASE_CHALLENGE_RECV)
        return None

    print(f"[*] Conn {connection_id}: Stateless challenge parsed (T={token.difficulty_t}).")

    try:
        print(f"[*] Conn {connection_id}: Starting VDF evaluation (T={token.difficulty_t})...")
        start_eval_time = time.perf_counter()
        y = vdf_lib.evaluate_vdf(N, x, token.difficulty_t)
        end_eval_time = time.perf_counter()
        print(f"[*] Conn {connection_id}: VDF evaluation finished in {end_eval_time - start_eval_time:.3f}s.")

        print(f"[*] Conn {connection_id}: Starting proof generation...")
        start_proof_time = time.perf_counter()
        pi, _l = vdf_lib.generate_wesolowski_proof(N, x, token.difficulty_t, y)
        end_proof_time = time.perf_counter()
        print(f"[*] Conn {connection_id}: Proof generation finished in {end_proof_time - start_proof_time:.3f}s.")
    except Exception as e:
        print(f"[!] Conn {connection_id}: VDF computation failed: {e}")
        # Valid challenge, local failure -> error/compute, not malformed.
        _fail(REASON_ERROR, PHASE_COMPUTE)
        return None

    return f"{token_b64url},{y},{pi}"


# --- Connection Attempt Function (Worker Thread) ---
def attempt_connection(target_ip: str, target_port: int, connection_id: int, delay_ms: int,
                       socket_timeout: float = DEFAULT_SOCKET_TIMEOUT):
    """
    Attempts a single connection, handles potential VDF challenge using library.
    Bounds every socket wait; never bounds VDF computation. Prints VDF computation time.

    Records exactly one terminal outcome for this connection before closing.

    Args:
        target_ip: The IP address of the server.
        target_port: The port number of the server.
        connection_id: A unique identifier for this connection attempt (for logging).
        delay_ms: Delay before initiating the connection.
        socket_timeout: Per-socket-call deadline in seconds.
    """
    s = None  # Initialize socket variable
    # Pessimistic defaults: any path that somehow reaches finally without an
    # explicit assignment still records, and records a failure rather than
    # claiming success.
    termination_reason = REASON_ERROR
    phase = PHASE_CONNECT
    try:
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # settimeout() arms a PER-CALL deadline, not a wall-clock budget across
        # calls, and it governs connect/send/sendall/recv alike. VDF evaluation
        # and proof generation happen strictly between socket calls, with no call
        # in flight, so no amount of computation time can trip this. That is the
        # entire basis for bounding waits here without bounding the measurement.
        s.settimeout(socket_timeout)

        print(f"[*] Conn {connection_id}: Attempting to connect to {target_ip}:{target_port}...")
        s.connect((target_ip, target_port))
        print(f"[*] Conn {connection_id}: Connected.")

        print(f"[*] Conn {connection_id}: Waiting for data from server...")
        # Increased buffer size for potentially larger N, g, T strings.
        # NOTE: one recv() per message, with no length prefix or delimiter -- the
        # server shares this assumption. TCP does not guarantee one recv() equals
        # one message, so a truncated read would surface below as 'malformed',
        # indistinguishable from a genuinely bad message. Pre-existing; fixing it
        # is a wire-format change affecting both sides.
        phase = PHASE_CHALLENGE_RECV
        data_bytes = s.recv(4096)
        data_str = data_bytes.decode('utf-8').strip()
        print(f"[*] Conn {connection_id}: Received data.")

        if not data_str:
            print(f"[!] Conn {connection_id}: Received empty response from server.")
            termination_reason = REASON_EMPTY
            return

        if data_str == "Welcome!" or data_str.startswith("Welcome!"):  # Handle potential newline
            print(f"[*] Conn {connection_id}: Received 'Welcome!'.")
            termination_reason = REASON_COMPLETED_GRANTED
        else:
            print(f"[*] Conn {connection_id}: Received potential VDF challenge: {data_str[:100]}...")
            mode = _detect_challenge_mode(data_str)

            if mode == "stateless":
                # The helper parses and computes; phase/reason for its failures
                # come back through `failure` so an unparseable challenge is not
                # confused with a local computation failure.
                failure: dict = {}
                phase = PHASE_COMPUTE
                proof_string = _handle_stateless_challenge(data_str, connection_id, failure)
                if proof_string is not None:
                    print(f"[*] Conn {connection_id}: Sending stateless proof...")
                    phase = PHASE_PROOF_SEND
                    s.sendall(proof_string.encode('utf-8'))
                    print(f"[*] Conn {connection_id}: Stateless VDF proof sent.")

                    try:
                        phase = PHASE_VERDICT_RECV
                        final_response = s.recv(1024)
                        print(f"[*] Conn {connection_id}: Final server response: {final_response.decode('utf-8').strip()}")
                        termination_reason = _classify_verdict(final_response.decode('utf-8').strip())
                    except socket.error as e:
                        print(f"[!] Conn {connection_id}: Socket error receiving final response: {e}")
                        termination_reason = (REASON_NETWORK_TIMEOUT
                                              if isinstance(e, socket.timeout) else REASON_ERROR)
                else:
                    print(f"[!] Conn {connection_id}: Failed to handle stateless challenge.")
                    termination_reason = failure.get("reason", REASON_ERROR)
                    phase = failure.get("phase", PHASE_COMPUTE)

            elif mode == "stateful":
                params = parse_vdf_params(data_str)
                if params:
                    N, g, T = params
                    print(f"[*] Conn {connection_id}: Parsed VDF params (N={N}, g={g}, T={T}).")

                    # No socket call is in flight for the duration of this block.
                    phase = PHASE_COMPUTE
                    print(f"[*] Conn {connection_id}: Starting VDF evaluation (T={T})...")
                    start_eval_time = time.perf_counter()
                    y = vdf_lib.evaluate_vdf(N, g, T)
                    end_eval_time = time.perf_counter()
                    print(f"[*] Conn {connection_id}: VDF evaluation finished in {end_eval_time - start_eval_time:.3f}s.")

                    print(f"[*] Conn {connection_id}: Starting proof generation...")
                    start_proof_time = time.perf_counter()
                    pi, l = vdf_lib.generate_wesolowski_proof(N, g, T, y)
                    end_proof_time = time.perf_counter()
                    print(
                        f"[*] Conn {connection_id}: Proof generation finished in {end_proof_time - start_proof_time:.3f}s.")

                    print(f"[*] Conn {connection_id}: Sending proof...")
                    vdf_result_string = ",".join(map(str, [N, g, T, y, pi]))
                    phase = PHASE_PROOF_SEND
                    s.sendall(vdf_result_string.encode('utf-8'))
                    print(f"[*] Conn {connection_id}: VDF proof sent.")

                    try:
                        phase = PHASE_VERDICT_RECV
                        final_response = s.recv(1024)
                        print(f"[*] Conn {connection_id}: Final server response: {final_response.decode('utf-8').strip()}")
                        termination_reason = _classify_verdict(final_response.decode('utf-8').strip())
                    except socket.error as e:
                        print(f"[!] Conn {connection_id}: Socket error receiving final response: {e}")
                        termination_reason = (REASON_NETWORK_TIMEOUT
                                              if isinstance(e, socket.timeout) else REASON_ERROR)

                else:
                    print(f"[!] Conn {connection_id}: Failed to parse VDF parameters from server.")
                    termination_reason = REASON_MALFORMED
                    phase = PHASE_CHALLENGE_RECV

            elif mode == "unknown":
                print(f"[!] Conn {connection_id}: Unrecognized challenge format: {data_str[:100]}...")
                termination_reason = REASON_MALFORMED
                phase = PHASE_CHALLENGE_RECV

    except ConnectionRefusedError:
        print(f"[!] Conn {connection_id}: Connection refused by {target_ip}:{target_port}.")
        termination_reason = REASON_ERROR
        phase = PHASE_CONNECT
    except socket.timeout:
        print(f"[!] Conn {connection_id}: Connection timed out to {target_ip}:{target_port}.")
        termination_reason = REASON_NETWORK_TIMEOUT
    except socket.error as e:
        print(f"[!] Conn {connection_id}: Socket error: {e}")
        termination_reason = REASON_ERROR
    except Exception as e:
        print(f"[!] Conn {connection_id}: Unexpected error: {e}")
        termination_reason = REASON_ERROR
    finally:
        # 1. Record FIRST, so no cleanup failure can cost or alter the outcome.
        #    The tuple is never mutated after this point.
        _record_result(connection_id, termination_reason, phase)

        # 2/3. Cleanup is diagnosed but never allowed to change the result.
        if s:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError as e:
                print(f"[!] Conn {connection_id}: Socket shutdown failed "
                      f"({PHASE_CLEANUP}): {type(e).__name__}: {e}")
            try:
                s.close()
            except Exception as e:
                print(f"[!] Conn {connection_id}: Socket close failed "
                      f"({PHASE_CLEANUP}): {type(e).__name__}: {e}")
            print(f"[*] Conn {connection_id}: Socket closed.")


# --- Summary ----------------------------------------------------------------

def _build_summary(snapshot: list[tuple[int, str, str]],
                   configured_ids: set[int],
                   startup_attempted_ids: set[int],
                   successfully_started_ids: set[int],
                   aborted: bool) -> dict:
    """
    Builds the run summary from a results snapshot. Pure: no I/O, no printing,
    and no state beyond its arguments.

    Takes the ID sets themselves rather than counts, because counts cannot say
    WHICH id is missing, duplicated, or out of range.

    Three distinct ID domains:
      configured_ids           -- 1..N
      startup_attempted_ids    -- a thread.start() call was made
      successfully_started_ids -- start() returned normally

    A thread.start() failure is startup_attempted, NOT successfully_started, and
    NOT never_launched; it still contributes exactly one error/startup result.
    """
    id_counts = Counter(entry[0] for entry in snapshot)
    unique_ids = set(id_counts)

    duplicate_ids = sorted(cid for cid, count in id_counts.items() if count > 1)
    out_of_range_ids = sorted(unique_ids - configured_ids)
    missing_ids = sorted(configured_ids - unique_ids)
    never_launched_ids = sorted(configured_ids - startup_attempted_ids)
    started_but_unrecorded_ids = sorted(successfully_started_ids - unique_ids)

    worker_accounting_complete = all(
        id_counts.get(cid, 0) == 1 for cid in successfully_started_ids
    )
    configured_accounting_complete = (
        all(id_counts.get(cid, 0) == 1 for cid in configured_ids)
        and not out_of_range_ids
    )

    protocol_outcomes = dict(Counter(entry[1] for entry in snapshot))
    outcomes_by_phase = {
        f"{reason}/{phase}": count
        for (reason, phase), count in Counter(
            (entry[1], entry[2]) for entry in snapshot
        ).items()
    }
    recognized_verdicts = sum(
        protocol_outcomes.get(reason, 0) for reason in RECOGNIZED_VERDICT_REASONS
    )

    return {
        "configured": len(configured_ids),
        "startup_attempted": len(startup_attempted_ids),
        "successfully_started": len(successfully_started_ids),
        "recorded": len(snapshot),
        "unique_ids": sorted(unique_ids),
        "missing_ids": missing_ids,
        "duplicate_ids": duplicate_ids,
        "out_of_range_ids": out_of_range_ids,
        "never_launched_ids": never_launched_ids,
        "started_but_unrecorded_ids": started_but_unrecorded_ids,
        "worker_accounting_complete": worker_accounting_complete,
        "configured_accounting_complete": configured_accounting_complete,
        "protocol_outcomes": protocol_outcomes,
        "outcomes_by_phase": outcomes_by_phase,
        "recognized_verdicts": recognized_verdicts,
        "aborted": aborted,
    }


def _print_summary(summary: dict) -> None:
    """Prints the summary produced by _build_summary."""
    print("")
    print("--- Run Summary ---")
    if summary["aborted"]:
        print("[!] ABORTED BY USER. The figures below are a point-in-time snapshot,")
        print("[!] not a final accounting: workers still running may record afterwards.")

    print(f"[*] configured={summary['configured']} "
          f"startup_attempted={summary['startup_attempted']} "
          f"successfully_started={summary['successfully_started']} "
          f"recorded={summary['recorded']}")

    print(f"[*] ID accounting: missing={summary['missing_ids']} "
          f"duplicate={summary['duplicate_ids']} "
          f"out_of_range={summary['out_of_range_ids']}")
    print(f"[*] never_launched={summary['never_launched_ids']} "
          f"started_but_unrecorded={summary['started_but_unrecorded_ids']}")

    if summary["aborted"]:
        # Snapshot-dependent on this path: a worker still computing simply has
        # not recorded yet, which is not a defect.
        print(f"[*] worker_accounting_complete={summary['worker_accounting_complete']} "
              f"(not meaningful on an aborted run)")
    else:
        print(f"[*] worker_accounting_complete={summary['worker_accounting_complete']}")
    print(f"[*] configured_accounting_complete={summary['configured_accounting_complete']}")

    print("[*] protocol_outcomes:")
    for reason in sorted(summary["protocol_outcomes"]):
        print(f"      {reason}: {summary['protocol_outcomes'][reason]}")
    print("[*] outcomes by phase:")
    for key in sorted(summary["outcomes_by_phase"]):
        print(f"      {key}: {summary['outcomes_by_phase'][key]}")

    print(f"[*] recognized_verdicts={summary['recognized_verdicts']} "
          f"(granted or denied; a denial is a legitimate outcome)")
    if summary["configured_accounting_complete"] and summary["recognized_verdicts"] == 0:
        print("[!] Accounting is complete but NO connection reached a recognized verdict: "
              "protocol-degraded run.")


# --- Main Simulation Logic ---
def main():
    """Parses arguments, launches connection threads, and waits for completion."""
    parser = argparse.ArgumentParser(description="Simulate client connections (potentially triggering DoS detection).")
    parser.add_argument("-t", "--target", default=DEFAULT_TARGET_IP,
                        help=f"Target server IP address (default: {DEFAULT_TARGET_IP})")
    parser.add_argument("-p", "--port", type=int, default=DEFAULT_TARGET_PORT,
                        help=f"Target server port number (default: {DEFAULT_TARGET_PORT})")
    parser.add_argument("-n", "--num", type=int, default=DEFAULT_NUM_CONNECTIONS,
                        help=f"Number of concurrent connections (default: {DEFAULT_NUM_CONNECTIONS})")
    parser.add_argument("-d", "--delay", type=int, default=DEFAULT_DELAY_MS,
                        help=f"Delay between starting connections in ms (default: {DEFAULT_DELAY_MS})")
    parser.add_argument("--socket-timeout", type=_positive_int, default=DEFAULT_SOCKET_TIMEOUT,
                        help=f"Per-socket-call deadline in seconds (default: {DEFAULT_SOCKET_TIMEOUT}). "
                             f"Bounds network waits only; VDF computation is never bounded.")
    args = parser.parse_args()

    print(f"[*] Starting connection simulation...")
    print(f"    Target Server: {args.target}:{args.port}")
    print(f"    Connections: {args.num}")
    print(f"    Launch Delay: {args.delay} ms")
    print(f"    Socket Timeout: {args.socket_timeout}s (per socket call; VDF computation unbounded)")

    with results_lock:
        results.clear()

    configured_ids = set(range(1, args.num + 1))
    startup_attempted_ids: set[int] = set()
    successfully_started_ids: set[int] = set()
    threads = []
    aborted = False

    start_time = time.perf_counter()
    try:
        for i in range(args.num):
            connection_id = i + 1
            # Pass 0 delay to the thread function itself, handle delay in main loop
            thread = threading.Thread(
                target=attempt_connection,
                args=(args.target, args.port, connection_id, 0, args.socket_timeout),
                daemon=True,
            )
            startup_attempted_ids.add(connection_id)
            try:
                thread.start()
            except Exception as e:
                # The worker never ran, so nothing else will account for this
                # connection. Record it here, and keep the unstarted thread out
                # of the join list. Phase is 'startup': no socket exists yet, so
                # calling it 'connect' would conflate an OS/threading failure
                # with a network failure.
                _record_result(connection_id, REASON_ERROR, PHASE_STARTUP)
                print(f"[!] Conn {connection_id}: Failed to start worker thread: "
                      f"{type(e).__name__}: {e}")
                continue
            successfully_started_ids.add(connection_id)
            threads.append(thread)
            if args.delay > 0:
                time.sleep(args.delay / 1000.0)  # Delay between thread starts

        print(f"[*] Launched {len(threads)} connection threads. Waiting for completion (may block indefinitely)...")
        # No join deadline: every worker provably terminates, because every
        # socket call is bounded and evaluate_vdf is a finite loop. A long wait
        # here IS the VDF measurement and must never be truncated.
        for thread in threads:
            thread.join()
    except KeyboardInterrupt:
        aborted = True
        print("")
        print("[!] Interrupted by user; summarizing records collected so far.")
        # Deliberately NOT joining the remaining workers: a thread computing a
        # VDF cannot be cancelled, so joining would mean waiting out the full
        # computation -- exactly what the abort is meant to escape.

    end_time = time.perf_counter()

    with results_lock:
        snapshot = list(results)
    summary = _build_summary(
        snapshot, configured_ids, startup_attempted_ids, successfully_started_ids, aborted
    )
    _print_summary(summary)

    print(f"[*] Simulation finished in {end_time - start_time:.2f} seconds.")

    if aborted:
        return EXIT_ABORTED
    if not summary["configured_accounting_complete"]:
        return EXIT_ACCOUNTING_OR_NO_VERDICTS
    if summary["recognized_verdicts"] == 0:
        return EXIT_ACCOUNTING_OR_NO_VERDICTS
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
