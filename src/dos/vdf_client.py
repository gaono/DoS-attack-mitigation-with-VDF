# src/dos/vdf_client.py
#
# Single-threaded VDF client for Docker Compose --scale experiments.
# One container = one process = one client. Compose replaces the threading
# orchestration that src/dos/attack_simulator.py performs in-process; the VDF
# protocol logic here is a direct port of that simulator, which remains the
# oracle for validation.
#
# stdout carries ONE JSON object per request and nothing else. All human
# readable diagnostics go to stderr.
#
# Timing contract with the detection server (documentation only):
#   - Client completion != server completion. This client returns as soon as
#     the verdict arrives; the server then sleeps its --hold-time and only
#     counts the connection afterwards. Container exit is NOT evidence that the
#     server reached its target.
import argparse
import hashlib
import json
import os
import random
import signal
import socket
import sys
import time

try:
    from ..vdf import wesolowski_library as vdf_lib
except ImportError:
    # Script mode (`python src/dos/vdf_client.py`) puts src/dos on sys.path, so
    # neither `vdf` nor `src` resolves. Add BOTH src/ (for the sibling-style
    # `vdf` import below) and the repo root (src/vdf_selector uses absolute
    # `src.vdf_selector.*` imports internally, which need the root).
    SCRIPT_DIR = os.path.dirname(os.path.realpath(os.path.join(os.getcwd(), os.path.expanduser(__file__))))
    sys.path.append(os.path.normpath(os.path.join(SCRIPT_DIR, '..')))
    sys.path.append(os.path.normpath(os.path.join(SCRIPT_DIR, '..', '..')))
    try:
        from vdf import wesolowski_library as vdf_lib
    except ImportError as e:
        print(
            f"FATAL: Could not import wesolowski_library. Ensure structure is correct and PYTHONPATH is set if "
            f"needed. Error: {e}", file=sys.stderr)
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
        print("[!] Warning: Stateless VDF modules not available. Only legacy stateful challenges supported.",
              file=sys.stderr)

# --- Configuration Constants ---
DEFAULT_TARGET_PORT = 65432       # Default target port (must match server)
DEFAULT_SOCKET_TIMEOUT = 300      # Per-socket-call deadline (seconds). See do_one_request.

# --- Terminal outcomes -------------------------------------------------------
REASON_COMPLETED_GRANTED = "completed_granted"
REASON_COMPLETED_DENIED = "completed_denied"
REASON_ABANDONED = "abandoned"
REASON_MALFORMED = "malformed"
REASON_EMPTY = "empty"
REASON_NETWORK_TIMEOUT = "network_timeout"
REASON_CONNECTION_REFUSED = "connection_refused"
REASON_ERROR = "error"

REASON_COMPLETED_REDEEMED = "completed_redeemed"
REASON_CAPACITY_REJECTION = "capacity_rejection"

# A denial is a legitimate protocol outcome, not a client failure.
RECOGNIZED_VERDICT_REASONS = (
    REASON_COMPLETED_GRANTED, REASON_COMPLETED_DENIED, REASON_ABANDONED,
    REASON_COMPLETED_REDEEMED, REASON_CAPACITY_REJECTION,
)

# Protocol phase a result was reached in.
PHASE_CONNECT = "connect"
PHASE_CHALLENGE_RECV = "challenge_recv"
PHASE_VDF_EVAL = "vdf_eval"
PHASE_PROOF_SEND = "proof_send"
PHASE_VERDICT_RECV = "verdict_recv"

# --- Exit codes --------------------------------------------------------------
EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_ABORTED = 130
EXIT_TERMINATED = 143

# --- Output format -----------------------------------------------------------
# Bump whenever the shape or meaning of a JSON output field changes, so
# downstream aggregation can tell one run's records from another's.
SCHEMA_VERSION = 1

# Set by the SIGTERM handler. The request loop checks it between requests; the
# request in flight is always allowed to finish, because a VDF computation
# cannot be cancelled and a half-recorded request would corrupt the run.
_shutdown_requested = False


def _handle_sigterm(signum, frame) -> None:
    global _shutdown_requested
    _shutdown_requested = True


def _effective_seed(seed: int) -> int:
    """
    Derives a per-host seed from --seed and the hostname.

    Under `--scale`, every replica receives the same --seed, so seeding directly
    with it makes all replicas draw identical jitter and re-synchronize -- the
    exact thundering herd the jitter exists to break up. SHA-256 over
    (seed, hostname) gives each container a distinct but reproducible stream.
    Python's built-in hash() is unusable here: it is randomized per process
    unless PYTHONHASHSEED is pinned, which would destroy reproducibility.
    """
    material = f"{seed}:{socket.gethostname()}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(material).digest(), byteorder="big")


def _classify_verdict(text: str) -> str:
    """Maps the server's final response text to a terminal outcome."""
    if not text:
        return REASON_EMPTY
    if text.startswith("Welcome!"):
        return REASON_COMPLETED_GRANTED
    if text.startswith("Error"):
        return REASON_COMPLETED_DENIED
    return REASON_MALFORMED


def parse_vdf_params(data_str: str) -> tuple[int, int, int] | None:
    """Parses VDF parameters (N, g, T) from a comma-separated string."""
    try:
        parts = data_str.split(',')
        if len(parts) == 3:
            N, g, T = map(int, parts)
            return N, g, T
        else:
            print(f"[!] Warning: Received unexpected data format: {data_str}", file=sys.stderr)
            return None
    except ValueError:
        print(f"[!] Warning: Could not parse VDF parameters from: {data_str}", file=sys.stderr)
        return None
    except Exception as e:
        print(f"[!] Error parsing VDF parameters: {e}", file=sys.stderr)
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


def _handle_stateless_challenge(data_str: str, result: dict) -> str | None:
    """
    Parse a stateless challenge, compute the VDF proof, return the wire-format
    response or None.

    On success, fills result['T'], result['eval_duration_s'] and
    result['proof_duration_s']. On failure, fills result['outcome'] and
    result['phase'] so the caller can distinguish an unparseable challenge
    (malformed, challenge_recv) from a local computation failure on a valid
    challenge (error, vdf_eval).
    """
    def _fail(reason: str, phase: str) -> None:
        result["outcome"] = reason
        result["phase"] = phase

    parts = data_str.split(',')
    if len(parts) != 2:
        print(f"[!] Stateless challenge expected 2 fields, got {len(parts)}.", file=sys.stderr)
        _fail(REASON_MALFORMED, PHASE_CHALLENGE_RECV)
        return None
    token_b64url = parts[0]
    n_str = parts[1]

    try:
        token_bytes = base64url_decode_nopad(token_b64url)
    except (ValueError, TypeError) as e:
        print(f"[!] Failed to decode stateless token: {e}", file=sys.stderr)
        _fail(REASON_MALFORMED, PHASE_CHALLENGE_RECV)
        return None

    try:
        token = TokenParser.parse_unverified(token_bytes)
    except (ValueError, TypeError) as e:
        print(f"[!] Failed to parse stateless token: {e}", file=sys.stderr)
        _fail(REASON_MALFORMED, PHASE_CHALLENGE_RECV)
        return None

    try:
        N = int(n_str)
    except (ValueError, TypeError) as e:
        print(f"[!] Invalid N in stateless challenge: {e}", file=sys.stderr)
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
        print(f"[!] Failed to derive VDF input x: {e}", file=sys.stderr)
        _fail(REASON_MALFORMED, PHASE_CHALLENGE_RECV)
        return None

    result["T"] = token.difficulty_t
    print(f"[*] Stateless challenge parsed (T={token.difficulty_t}).", file=sys.stderr)

    try:
        start_eval_time = time.perf_counter()
        y = vdf_lib.evaluate_vdf(N, x, token.difficulty_t)
        result["eval_duration_s"] = time.perf_counter() - start_eval_time

        start_proof_time = time.perf_counter()
        pi, _l = vdf_lib.generate_wesolowski_proof(N, x, token.difficulty_t, y)
        result["proof_duration_s"] = time.perf_counter() - start_proof_time
    except Exception as e:
        print(f"[!] VDF computation failed: {e}", file=sys.stderr)
        # Valid challenge, local failure -> error/vdf_eval, not malformed.
        _fail(REASON_ERROR, PHASE_VDF_EVAL)
        return None

    # The token is echoed back verbatim; the server rejects any re-encoding.
    return f"{token_b64url},{y},{pi}"


def _handle_stateful_challenge(data_str: str, result: dict) -> str | None:
    """
    Parse a stateful (N,g,T) challenge, compute the VDF proof, return the
    wire-format response or None. Fills `result` on the same contract as
    _handle_stateless_challenge.
    """
    params = parse_vdf_params(data_str)
    if params is None:
        result["outcome"] = REASON_MALFORMED
        result["phase"] = PHASE_CHALLENGE_RECV
        return None

    N, g, T = params
    result["T"] = T
    print(f"[*] Stateful challenge parsed (T={T}).", file=sys.stderr)

    try:
        start_eval_time = time.perf_counter()
        y = vdf_lib.evaluate_vdf(N, g, T)
        result["eval_duration_s"] = time.perf_counter() - start_eval_time

        start_proof_time = time.perf_counter()
        pi, _l = vdf_lib.generate_wesolowski_proof(N, g, T, y)
        result["proof_duration_s"] = time.perf_counter() - start_proof_time
    except Exception as e:
        print(f"[!] VDF computation failed: {e}", file=sys.stderr)
        result["outcome"] = REASON_ERROR
        result["phase"] = PHASE_VDF_EVAL
        return None

    return ",".join(map(str, [N, g, T, y, pi]))


def do_one_request(target: str, port: int, sock_timeout: float) -> dict:
    """
    Performs one full protocol cycle: connect -> recv challenge -> detect mode
    -> compute VDF -> send proof -> recv verdict -> close.

    Bounds every socket wait; never bounds VDF computation. settimeout() arms a
    PER-CALL deadline, and VDF work happens strictly between socket calls with
    no call in flight, so no amount of computation time can trip it.
    """
    # Pessimistic defaults: any path reaching the return without an explicit
    # assignment reports a failure rather than claiming success.
    result: dict = {
        "phase": PHASE_CONNECT,
        "outcome": REASON_ERROR,
        "challenge_mode": None,
        "T": None,
        "eval_duration_s": None,
        "proof_duration_s": None,
        "total_duration_s": None,
    }
    s = None
    start = time.perf_counter()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(sock_timeout)
        s.connect((target, port))

        # NOTE: one recv() per message, with no length prefix or delimiter --
        # the server shares this assumption. A truncated read would surface as
        # 'malformed'. Pre-existing; fixing it is a wire-format change.
        result["phase"] = PHASE_CHALLENGE_RECV
        data_str = s.recv(4096).decode('utf-8').strip()

        if not data_str:
            print("[!] Received empty response from server.", file=sys.stderr)
            result["outcome"] = REASON_EMPTY
        elif data_str.startswith("Welcome!"):
            # Unchallenged grant: the server never flagged this connection.
            print("[*] Received 'Welcome!' (no challenge issued).", file=sys.stderr)
            result["outcome"] = REASON_COMPLETED_GRANTED
        else:
            mode = _detect_challenge_mode(data_str)
            result["phase"] = PHASE_VDF_EVAL

            if mode == "stateless":
                result["challenge_mode"] = mode
                proof_string = _handle_stateless_challenge(data_str, result)
            elif mode == "stateful":
                result["challenge_mode"] = mode
                proof_string = _handle_stateful_challenge(data_str, result)
            else:
                print(f"[!] Unrecognized challenge format: {data_str[:100]}...", file=sys.stderr)
                result["outcome"] = REASON_MALFORMED
                result["phase"] = PHASE_CHALLENGE_RECV
                proof_string = None

            if proof_string is not None:
                result["phase"] = PHASE_PROOF_SEND
                s.sendall(proof_string.encode('utf-8'))

                result["phase"] = PHASE_VERDICT_RECV
                final_response = s.recv(1024).decode('utf-8').strip()
                print(f"[*] Final server response: {final_response}", file=sys.stderr)
                result["outcome"] = _classify_verdict(final_response)

    except socket.timeout:
        print(f"[!] Timed out talking to {target}:{port}.", file=sys.stderr)
        result["outcome"] = REASON_NETWORK_TIMEOUT
    except ConnectionRefusedError:
        print(f"[!] Connection refused by {target}:{port}.", file=sys.stderr)
        result["outcome"] = REASON_CONNECTION_REFUSED
        result["phase"] = PHASE_CONNECT
    except Exception as e:
        print(f"[!] Unexpected error: {type(e).__name__}: {e}", file=sys.stderr)
        result["outcome"] = REASON_ERROR
    finally:
        result["total_duration_s"] = time.perf_counter() - start
        # Cleanup is diagnosed but never allowed to change the result.
        if s:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except Exception as e:
                print(f"[!] Socket close failed: {type(e).__name__}: {e}", file=sys.stderr)

    return result


def do_one_abandon_request(target: str, port: int, sock_timeout: float) -> dict:
    """
    Performs one abandon cycle: connect -> recv challenge -> close without
    solving. Never invokes VDF evaluation or sends a proof.
    """
    result: dict = {
        "phase": PHASE_CONNECT,
        "outcome": REASON_ERROR,
        "challenge_mode": None,
        "T": None,
        "challenge_received": False,
        "eval_duration_s": None,
        "proof_duration_s": None,
        "total_duration_s": None,
    }
    s = None
    start = time.perf_counter()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(sock_timeout)
        s.connect((target, port))

        result["phase"] = PHASE_CHALLENGE_RECV
        data_str = s.recv(4096).decode('utf-8').strip()

        if not data_str:
            print("[!] Received empty response from server.", file=sys.stderr)
            result["outcome"] = REASON_EMPTY
        elif data_str.startswith("Welcome!"):
            print("[*] Received 'Welcome!' (no challenge issued).", file=sys.stderr)
            result["outcome"] = REASON_COMPLETED_GRANTED
        else:
            mode = _detect_challenge_mode(data_str)
            result["challenge_mode"] = mode

            if mode == "stateful":
                params = parse_vdf_params(data_str)
                if params is not None:
                    _N, _g, T = params
                    result["T"] = T
                    result["challenge_received"] = True
                    result["outcome"] = REASON_ABANDONED
                    print(f"[*] Challenge received (T={T}), abandoning.", file=sys.stderr)
                else:
                    result["outcome"] = REASON_MALFORMED
            elif mode == "stateless":
                if _STATELESS_AVAILABLE:
                    parts = data_str.split(',')
                    if len(parts) == 2:
                        try:
                            token_bytes = base64url_decode_nopad(parts[0])
                            token = TokenParser.parse_unverified(token_bytes)
                            result["T"] = token.difficulty_t
                            result["challenge_received"] = True
                            result["outcome"] = REASON_ABANDONED
                            print(f"[*] Stateless challenge received (T={token.difficulty_t}), abandoning.", file=sys.stderr)
                        except (ValueError, TypeError) as e:
                            print(f"[!] Failed to parse stateless token: {e}", file=sys.stderr)
                            result["outcome"] = REASON_MALFORMED
                    else:
                        result["outcome"] = REASON_MALFORMED
                else:
                    result["challenge_received"] = True
                    result["outcome"] = REASON_ABANDONED
                    print("[*] Challenge received (stateless, no parser), abandoning.", file=sys.stderr)
            else:
                print(f"[!] Unrecognized challenge format: {data_str[:100]}...", file=sys.stderr)
                result["outcome"] = REASON_MALFORMED
                result["phase"] = PHASE_CHALLENGE_RECV

    except socket.timeout:
        print(f"[!] Timed out talking to {target}:{port}.", file=sys.stderr)
        result["outcome"] = REASON_NETWORK_TIMEOUT
    except ConnectionRefusedError:
        print(f"[!] Connection refused by {target}:{port}.", file=sys.stderr)
        result["outcome"] = REASON_CONNECTION_REFUSED
        result["phase"] = PHASE_CONNECT
    except Exception as e:
        print(f"[!] Unexpected error: {type(e).__name__}: {e}", file=sys.stderr)
        result["outcome"] = REASON_ERROR
    finally:
        result["total_duration_s"] = time.perf_counter() - start
        if s:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except Exception as e:
                print(f"[!] Socket close failed: {type(e).__name__}: {e}", file=sys.stderr)

    return result


SPLIT_READ_TIMEOUT_DEFAULT = 5.0

PROTOCOL_MODE_INLINE = "inline"
PROTOCOL_MODE_SPLIT = "split"


def _compute_handle_digest(handle: str) -> str:
    return hashlib.sha256(handle.encode("utf-8")).hexdigest()[:16]


def _read_framed_line(sock: socket.socket, max_bytes: int = 4096,
                      timeout: float | None = None) -> bytes:
    if timeout is not None:
        sock.settimeout(timeout)
    buf = bytearray()
    while True:
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("EOF before newline")
        buf.extend(chunk)
        if buf[-1:] == b"\n":
            return bytes(buf[:-1])
        if len(buf) >= max_bytes:
            raise ConnectionError(f"line exceeds {max_bytes} bytes")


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


def _parse_split_challenge(response: str) -> tuple[str, str] | None:
    pipe_idx = response.find("|")
    if pipe_idx < 0:
        return None
    handle = response[:pipe_idx]
    body = response[pipe_idx + 1:]
    if not handle or not body:
        return None
    return handle, body


def do_one_split_request(target: str, port: int, sock_timeout: float,
                         split_read_timeout: float,
                         phase_b_delay: float = 0.0) -> dict:
    result: dict = {
        "protocol_mode": "split",
        "phase": PHASE_CONNECT,
        "outcome": REASON_ERROR,
        "challenge_mode": None,
        "handle_digest": None,
        "T": None,
        "eval_duration_s": None,
        "proof_duration_s": None,
        "total_duration_s": None,
        "issue_ts": None,
        "issue_ts_monotonic": None,
        "phase_a_close_ts": None,
        "phase_a_close_ts_monotonic": None,
        "vdf_start_ts": None,
        "vdf_start_ts_monotonic": None,
        "vdf_end_ts": None,
        "vdf_end_ts_monotonic": None,
        "phase_b_open_ts": None,
        "phase_b_open_ts_monotonic": None,
        "phase_b_close_ts": None,
        "phase_b_close_ts_monotonic": None,
        "gap_a_close_to_b_open": None,
        "redeemed": False,
    }
    t0 = time.perf_counter()
    result["issue_ts"] = t0
    result["issue_ts_monotonic"] = t0
    s = None
    try:
        # Phase A: issue
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(sock_timeout)
        s.connect((target, port))

        s.sendall(b"A\n")
        result["phase"] = PHASE_CHALLENGE_RECV
        data = _read_framed_line(s, 4096, split_read_timeout).decode("ascii")

        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        s.close()
        s = None
        result["phase_a_close_ts"] = time.perf_counter()

        if not data:
            result["outcome"] = REASON_EMPTY
            return result

        if data.startswith("Welcome!"):
            result["outcome"] = REASON_COMPLETED_GRANTED
            return result

        if data.startswith("Error: service temporarily unavailable"):
            result["outcome"] = REASON_CAPACITY_REJECTION
            return result

        if data.startswith("Error"):
            result["outcome"] = REASON_COMPLETED_DENIED
            return result

        parsed = _parse_split_challenge(data)
        if parsed is None:
            result["outcome"] = REASON_MALFORMED
            result["phase"] = PHASE_CHALLENGE_RECV
            return result

        handle, body = parsed
        result["handle_digest"] = _compute_handle_digest(handle)

        # Detect mode and compute proof
        parts = body.split(",")
        if len(parts) == 3:
            result["challenge_mode"] = "stateful"
            try:
                N, g, T = int(parts[0]), int(parts[1]), int(parts[2])
            except (ValueError, IndexError):
                result["outcome"] = REASON_MALFORMED
                result["phase"] = PHASE_CHALLENGE_RECV
                return result

            result["T"] = T
            result["phase"] = PHASE_VDF_EVAL
            result["vdf_start_ts"] = time.perf_counter()

            y = vdf_lib.evaluate_vdf(N, g, T)
            result["eval_duration_s"] = time.perf_counter() - result["vdf_start_ts"]

            proof_start = time.perf_counter()
            pi, _l = vdf_lib.generate_wesolowski_proof(N, g, T, y)
            result["proof_duration_s"] = time.perf_counter() - proof_start
            result["vdf_end_ts"] = time.perf_counter()

            proof_body = f"{N},{g},{T},{y},{pi}"

        elif len(parts) == 2:
            result["challenge_mode"] = "stateless"
            token_b64 = parts[0]
            n_str = parts[1]
            if not _STATELESS_AVAILABLE:
                result["outcome"] = REASON_ERROR
                result["phase"] = PHASE_VDF_EVAL
                return result
            try:
                token_bytes = base64url_decode_nopad(token_b64)
                token = TokenParser.parse_unverified(token_bytes)
                N = int(n_str)
            except (ValueError, TypeError) as e:
                print(f"[!] Stateless parse error: {e}", file=sys.stderr)
                result["outcome"] = REASON_MALFORMED
                result["phase"] = PHASE_CHALLENGE_RECV
                return result

            x = derive_vdf_input_x(
                ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
                client_binding=token.client_binding,
                scope_hash=token.scope_hash, params_id=token.params_id,
                policy_version=token.policy_version, n=N,
            )
            result["T"] = token.difficulty_t
            result["phase"] = PHASE_VDF_EVAL
            result["vdf_start_ts"] = time.perf_counter()

            y = vdf_lib.evaluate_vdf(N, x, token.difficulty_t)
            result["eval_duration_s"] = time.perf_counter() - result["vdf_start_ts"]

            proof_start = time.perf_counter()
            pi, _l = vdf_lib.generate_wesolowski_proof(N, x, token.difficulty_t, y)
            result["proof_duration_s"] = time.perf_counter() - proof_start
            result["vdf_end_ts"] = time.perf_counter()

            proof_body = f"{token_b64},{y},{pi}"

        else:
            result["outcome"] = REASON_MALFORMED
            result["phase"] = PHASE_CHALLENGE_RECV
            return result

        # Phase B: redeem
        if phase_b_delay > 0:
            result["phase_b_delay_s"] = phase_b_delay
            time.sleep(phase_b_delay)

        result["phase"] = PHASE_PROOF_SEND
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(sock_timeout)
        s.connect((target, port))
        result["phase_b_open_ts"] = time.perf_counter()

        b_msg = f"B{handle}|{proof_body}\n".encode("ascii")
        s.sendall(b_msg)

        result["phase"] = PHASE_VERDICT_RECV
        verdict = _read_framed_line(s, 4096, split_read_timeout).decode("ascii")
        result["outcome"] = _classify_split_verdict(verdict)
        if result["outcome"] == REASON_COMPLETED_REDEEMED:
            result["redeemed"] = True

        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        s.close()
        s = None
        result["phase_b_close_ts"] = time.perf_counter()

    except socket.timeout:
        print(f"[!] Timed out talking to {target}:{port}.", file=sys.stderr)
        result["outcome"] = REASON_NETWORK_TIMEOUT
    except ConnectionRefusedError:
        result["outcome"] = REASON_CONNECTION_REFUSED
        result["phase"] = PHASE_CONNECT
    except Exception as e:
        print(f"[!] Unexpected error: {type(e).__name__}: {e}", file=sys.stderr)
        result["outcome"] = REASON_ERROR
    finally:
        result["total_duration_s"] = time.perf_counter() - t0
        if result["phase_a_close_ts"] is not None and result["phase_b_open_ts"] is not None:
            result["gap_a_close_to_b_open"] = result["phase_b_open_ts"] - result["phase_a_close_ts"]
        for base in ("phase_a_close_ts", "vdf_start_ts", "vdf_end_ts",
                      "phase_b_open_ts", "phase_b_close_ts"):
            result[base + "_monotonic"] = result[base]
        if s:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except Exception:
                pass

    return result


def do_one_split_abandon_request(target: str, port: int, sock_timeout: float,
                                 split_read_timeout: float) -> dict:
    result: dict = {
        "protocol_mode": "split",
        "phase": PHASE_CONNECT,
        "outcome": REASON_ERROR,
        "challenge_mode": None,
        "handle_digest": None,
        "T": None,
        "challenge_received": False,
        "total_duration_s": None,
        "issue_ts": None,
        "issue_ts_monotonic": None,
        "phase_a_close_ts": None,
        "phase_a_close_ts_monotonic": None,
        "redeemed": False,
    }
    t0 = time.perf_counter()
    result["issue_ts"] = t0
    result["issue_ts_monotonic"] = t0
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(sock_timeout)
        s.connect((target, port))

        s.sendall(b"A\n")
        result["phase"] = PHASE_CHALLENGE_RECV
        data = _read_framed_line(s, 4096, split_read_timeout).decode("ascii")

        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        s.close()
        s = None
        result["phase_a_close_ts"] = time.perf_counter()

        if not data:
            result["outcome"] = REASON_EMPTY
        elif data.startswith("Welcome!"):
            result["outcome"] = REASON_COMPLETED_GRANTED
        elif data.startswith("Error: service temporarily unavailable"):
            result["outcome"] = REASON_CAPACITY_REJECTION
        elif data.startswith("Error"):
            result["outcome"] = REASON_COMPLETED_DENIED
        else:
            parsed = _parse_split_challenge(data)
            if parsed is not None:
                handle, body = parsed
                result["handle_digest"] = _compute_handle_digest(handle)
                result["challenge_received"] = True
                result["outcome"] = REASON_ABANDONED

                parts = body.split(",")
                if len(parts) == 3:
                    result["challenge_mode"] = "stateful"
                    try:
                        result["T"] = int(parts[2])
                    except (ValueError, IndexError):
                        pass
                elif len(parts) == 2 and _STATELESS_AVAILABLE:
                    result["challenge_mode"] = "stateless"
                    try:
                        token_bytes = base64url_decode_nopad(parts[0])
                        token = TokenParser.parse_unverified(token_bytes)
                        result["T"] = token.difficulty_t
                    except (ValueError, TypeError):
                        pass

                print(f"[*] Split challenge received (T={result['T']}), abandoning.",
                      file=sys.stderr)
            else:
                result["outcome"] = REASON_MALFORMED

    except socket.timeout:
        result["outcome"] = REASON_NETWORK_TIMEOUT
    except ConnectionRefusedError:
        result["outcome"] = REASON_CONNECTION_REFUSED
        result["phase"] = PHASE_CONNECT
    except Exception as e:
        print(f"[!] Unexpected error: {type(e).__name__}: {e}", file=sys.stderr)
        result["outcome"] = REASON_ERROR
    finally:
        result["total_duration_s"] = time.perf_counter() - t0
        result["phase_a_close_ts_monotonic"] = result["phase_a_close_ts"]
        if s:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except Exception:
                pass

    return result


def _nonneg_int(value: str) -> int:
    """argparse type: accepts integers >= 0."""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}")
    if parsed < 0:
        raise argparse.ArgumentTypeError(f"must be zero or a positive integer, got {parsed}")
    return parsed


def _positive_int(value: str) -> int:
    """argparse type: accepts integers >= 1."""
    parsed = _nonneg_int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"must be a positive integer, got {parsed}")
    return parsed


def _nonneg_float(value: str) -> float:
    """argparse type: accepts floats >= 0."""
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected a number, got {value!r}")
    if parsed < 0:
        raise argparse.ArgumentTypeError(f"must be non-negative, got {parsed}")
    return parsed


def _unit_float(value: str) -> float:
    """argparse type: accepts floats in [0, 1]."""
    parsed = _nonneg_float(value)
    if parsed > 1:
        raise argparse.ArgumentTypeError(f"must be between 0 and 1, got {parsed}")
    return parsed


def _parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Single-threaded VDF client. Emits one JSON line per request to stdout.")
    parser.add_argument("-t", "--target", required=True,
                        help="Target server hostname or IP address (required)")
    parser.add_argument("-p", "--port", type=int, default=DEFAULT_TARGET_PORT,
                        help=f"Target server port number (default: {DEFAULT_TARGET_PORT})")
    parser.add_argument("--socket-timeout", type=_positive_int, default=DEFAULT_SOCKET_TIMEOUT,
                        help=f"Per-socket-call deadline in seconds (default: {DEFAULT_SOCKET_TIMEOUT}). "
                             f"Bounds network waits only; VDF computation is never bounded.")
    parser.add_argument("--count", type=_nonneg_int, default=1,
                        help="Number of requests to perform; 0 means run forever (default: 1)")
    parser.add_argument("--interval", type=_nonneg_float, default=0.0,
                        help="Seconds between requests; 0 means burst back-to-back (default: 0)")
    parser.add_argument("--jitter", type=_unit_float, default=0.0,
                        help="Random +/- fraction of --interval applied to each wait, in [0, 1] "
                             "(default: 0). Inert when --interval is 0.")
    parser.add_argument("--initial-delay-max", type=_nonneg_float, default=0.0,
                        help="Sleep a uniform random time in [0, this] before the FIRST request "
                             "(default: 0). Independent of --interval; use it to de-synchronize "
                             "replicas that start simultaneously.")
    parser.add_argument("--seed", type=int, default=None,
                        help="Random seed, for reproducible jitter (default: unseeded). Combined "
                             "with the hostname, so replicas sharing a seed still differ.")
    parser.add_argument("--tag", default=None,
                        help="Label included in every JSON output line (default: none)")
    parser.add_argument("--abandon", action="store_true", default=False,
                        help="Abandon mode: receive the VDF challenge but disconnect without "
                             "solving or sending a proof (default: false)")
    parser.add_argument("--protocol-mode",
                        choices=[PROTOCOL_MODE_INLINE, PROTOCOL_MODE_SPLIT],
                        default=PROTOCOL_MODE_INLINE,
                        help="Protocol mode: inline (single connection) or split "
                             "(Phase A issue + Phase B redeem). Default: inline.")
    parser.add_argument("--split-abandon", action="store_true", default=False,
                        help="Split abandon mode: issue Phase A but never redeem. "
                             "Requires --protocol-mode split.")
    parser.add_argument("--split-read-timeout", type=_nonneg_float,
                        default=SPLIT_READ_TIMEOUT_DEFAULT,
                        help=f"Read timeout for split protocol connections. "
                             f"Default: {SPLIT_READ_TIMEOUT_DEFAULT}.")
    parser.add_argument("--phase-b-delay", type=_nonneg_float, default=0.0,
                        help="Sleep N seconds between VDF evaluation and Phase B submission. "
                             "Used to test stateless token expiry. Default: 0.")
    parser.add_argument("--run-id", type=str, default="",
                        help="Run identifier included in every JSONL record. Default: empty.")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = _parse_args(argv)

    if args.split_abandon and args.protocol_mode != PROTOCOL_MODE_SPLIT:
        print("[!] --split-abandon requires --protocol-mode split", file=sys.stderr)
        return EXIT_FAILURE

    is_split = args.protocol_mode == PROTOCOL_MODE_SPLIT

    if args.seed is not None:
        random.seed(_effective_seed(args.seed))

    signal.signal(signal.SIGTERM, _handle_sigterm)

    if args.initial_delay_max > 0:
        time.sleep(random.uniform(0, args.initial_delay_max))

    schema_version = SCHEMA_VERSION + (1 if is_split else 0)
    request_id = 0
    any_failure = False
    terminated = False
    try:
        while True:
            request_id += 1
            start_unix_s = time.time()

            if is_split:
                if args.split_abandon:
                    result = do_one_split_abandon_request(
                        args.target, args.port, args.socket_timeout,
                        args.split_read_timeout)
                else:
                    result = do_one_split_request(
                        args.target, args.port, args.socket_timeout,
                        args.split_read_timeout,
                        phase_b_delay=args.phase_b_delay)
            elif args.abandon:
                result = do_one_abandon_request(args.target, args.port, args.socket_timeout)
            else:
                result = do_one_request(args.target, args.port, args.socket_timeout)

            end_unix_s = time.time()

            line = {
                "schema_version": schema_version,
                "run_id": args.run_id,
                "process_id": os.getpid(),
                "request_id": request_id,
                "issue_ts_wall": start_unix_s,
                "terminal_ts_wall": end_unix_s,
                "start_unix_s": start_unix_s,
                "end_unix_s": end_unix_s,
                "target": f"{args.target}:{args.port}",
                "tag": args.tag,
                **result,
            }
            print(json.dumps(line), flush=True)

            if result["outcome"] not in RECOGNIZED_VERDICT_REASONS:
                any_failure = True

            if _shutdown_requested:
                print("[!] SIGTERM received; stopping after the completed request.", file=sys.stderr)
                terminated = True
                break

            if args.count and request_id >= args.count:
                break

            if args.interval > 0:
                wait = args.interval * (1.0 + random.uniform(-args.jitter, args.jitter))
                time.sleep(max(0.0, wait))

            if _shutdown_requested:
                print("[!] SIGTERM received; stopping before the next request.", file=sys.stderr)
                terminated = True
                break
    except KeyboardInterrupt:
        print("", file=sys.stderr)
        print("[!] Interrupted by user.", file=sys.stderr)
        sys.stdout.flush()
        return EXIT_ABORTED

    sys.stdout.flush()
    if terminated:
        return EXIT_TERMINATED
    return EXIT_FAILURE if any_failure else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
