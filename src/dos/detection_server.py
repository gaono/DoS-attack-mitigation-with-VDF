# src/dos/detection_server.py: A thin TCP server that handles connections and rate-limiting,
# offloading all VDF calculations and difficulty management to the StatefulVDFSelector.

import socket
import threading
import time
from collections import defaultdict, deque
import argparse
import datetime
import errno
import hashlib
import secrets
import sys
import logging
import os
import signal
import csv
import json
from typing import Tuple, List, DefaultDict, Deque, Optional, Set, NamedTuple

# --- VDF Selector Import ---
try:
    from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector
    from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector
    # Immutable shared constants from their canonical owner (direct import
    # is sanctioned for constants; canonical callables stay module-object
    # accessed).
    from src.vdf_selector.growth import (
        DEFAULT_GROWTH_MODEL,
        DEFAULT_INITIAL_BASE_T,
        MAX_TIME_PARAMETER,
        SUPPORTED_GROWTH_MODELS,
    )
except ImportError as e:
    print(
        "FATAL: Could not import VDF selector modules. "
        f"Ensure the project root is on PYTHONPATH. Error: {e}"
    )
    sys.exit(1)

from src.vdf.wesolowski_library import VERIFIERS as VDF_VERIFIERS, gmpy2_verifier_versions
from src.dos.constants import (
    SELECTOR_MODE_STATEFUL,
    SELECTOR_MODE_STATELESS,
    DEFAULT_SELECTOR_MODE,
    DEFAULT_SCOPE_ID,
    VDF_MASTER_KEY_ENV_VAR,
    CLIENT_BINDING_STRATEGY_IP_PREFIX,
    CLIENT_BINDING_STRATEGY_FULL_IP,
    CLIENT_BINDING_STRATEGY_NONE,
    DEFAULT_CLIENT_BINDING_STRATEGY,
    DEFAULT_RECV_BUFFER_BYTES,
    DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES,
)
from src.dos.split_framing import (
    FramedReader,
    read_framed_line,
    validate_startup_framing,
    parse_phase_a_request,
    parse_phase_b_stateful,
    parse_phase_b_stateless,
    build_stateful_challenge_response,
    build_stateless_challenge_response,
    FramingError,
    PHASE_B_TAG,
    VERDICT_WELCOME,
    VERDICT_INVALID,
    VERDICT_CAPACITY,
    SPLIT_READ_TIMEOUT_DEFAULT,
    MAX_LINE,
)
from src.dos.pending_store import (
    PendingChallengeStore,
    ReserveResult,
    compute_handle_digest,
    STATEFUL_HANDLE_LENGTH,
)
from src.dos.metrics_sampler import (
    MetricsSampler,
    DEFAULT_METRICS_INTERVAL,
    DEFAULT_METRICS_CSV_FILENAME,
)
from src.vdf_selector.constants import DEFAULT_EPOCH_DURATION_SECONDS, MASTER_KEY_SIZE, NONCE_ID_SIZE

# --- Configuration Constants ---
# Authoritative definitions live in src/dos/constants.py (R15); module-level
# aliases are kept here because tests and callers import/patch them on this
# module.
from src.dos.constants import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    DEFAULT_TIME_WINDOW,
    DEFAULT_MAX_CONN_PER_IP,
    DEFAULT_CLIENT_TIMEOUT,
    DEFAULT_HOLD_TIME,
    LOAD_ADJUST_INTERVAL,
    DEFAULT_DRAIN_TIMEOUT,
    DEFAULT_DECAY_INTERVAL,
    DEFAULT_ESCALATION_TTL,
    DEFAULT_MAX_TRACKED_SOURCES,
    DEFAULT_POLICY_VERSION,
)
from src.vdf_selector.constants import DEFAULT_PARAMETER_VERSION

DEFAULT_TIMEOUT = DEFAULT_CLIENT_TIMEOUT  # historical local name, kept as alias

# --- Protocol Mode Constants ---
PROTOCOL_MODE_INLINE = "inline"
PROTOCOL_MODE_SPLIT = "split"
DEFAULT_PROTOCOL_MODE = PROTOCOL_MODE_INLINE

# --- Record-lists mode ---
RECORD_LISTS_FULL = "full"
RECORD_LISTS_OFF = "off"
DEFAULT_RECORD_LISTS = RECORD_LISTS_OFF

# --- Streamed connection-lifecycle record schema version ---
STREAM_RECORD_SCHEMA_VERSION = 2

# --- Split Protocol Defaults ---
DEFAULT_MAX_PENDING = 100_000
DEFAULT_PENDING_TTL = 900.0
DEFAULT_VERIFY_RESERVATION_TIMEOUT = 30.0

# --- Listening socket ---
# listen() backlog of both servers (the PoW server imports it). It was 5, which a
# connection burst at saturation overflows: the kernel then drops the handshake and the
# client retries only after its SYN timeout (A25-13). Capped by net.core.somaxconn.
LISTEN_BACKLOG = 128

# --- Base T limit (both servers; the PoW server imports these) ---
# The T levels of the campaign run above MAX_TIME_PARAMETER (override 6). MAX_TIME_PARAMETER
# stays the growth models' cap and the stateful selector's limit (growth.py, frozen with the
# measured revision): above it only the stateless selectors run, with the constant model, which
# issues the base T exactly, so their maximum is the base T itself. MAX_BASE_T bounds it.
MAX_BASE_T = 50_000_000


def check_base_t(base_t: int, *, selector_mode: str, growth_model: str) -> None:
    """Refuses (ValueError, never a clamp) a base T the server cannot issue as configured:
    above MAX_BASE_T; above MAX_TIME_PARAMETER with a selector other than the stateless one,
    whose growth cap and split framing stop there, or with a growth model other than constant,
    which MAX_TIME_PARAMETER caps."""
    if base_t > MAX_BASE_T:
        raise ValueError(f"base T {base_t} exceeds MAX_BASE_T ({MAX_BASE_T})")
    if base_t > MAX_TIME_PARAMETER:
        if selector_mode != SELECTOR_MODE_STATELESS:
            raise ValueError(
                f"base T {base_t} exceeds MAX_TIME_PARAMETER ({MAX_TIME_PARAMETER}), the limit of "
                f"the {selector_mode} selector: above it only --selector-mode "
                f"{SELECTOR_MODE_STATELESS} runs")
        if growth_model != "constant":
            raise ValueError(
                f"base T {base_t} exceeds MAX_TIME_PARAMETER ({MAX_TIME_PARAMETER}), the cap of "
                f"the {growth_model} growth model: above it only --growth-model constant runs")


def max_t_for_base(base_t: int) -> int:
    """The largest T a stateless VDF or PoW server issues and accepts: MAX_TIME_PARAMETER, or
    the base T above it (the same function for both arms)."""
    return max(MAX_TIME_PARAMETER, base_t)

# --- Exit Status Codes (only propagated when --strict-exit is given) ---
EXIT_OK = 0
EXIT_SERVER_FAILURE = 1
EXIT_IDLE_SHUTDOWN = 3
EXIT_DRAIN_TIMEOUT = 4

# --- File Path Configuration ---
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
DEFAULT_PARAMS_FILE = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
LOGS_DIR = os.path.join(PROJECT_ROOT, "logs")
ATTACK_LOG_FILENAME = os.path.join(LOGS_DIR, "dos_detection.log")
CONN_START_LOG_FILENAME = os.path.join(LOGS_DIR, "connections_start.log")
CONN_START_CSV_FILENAME = os.path.join(LOGS_DIR, "connections_start.csv")
CONN_START_SORTED_LOG_FILENAME = os.path.join(LOGS_DIR, "connections_start_sorted.log")
CONN_END_SORTED_CSV_FILENAME = os.path.join(LOGS_DIR, "connections_end_sorted.csv")
CONN_END_LOG_FILENAME = os.path.join(LOGS_DIR, "connections_end.log")
CONN_END_SORTED_LOG_FILENAME = os.path.join(LOGS_DIR, "connections_end_sorted.log")
METRICS_CSV_FILENAME = os.path.join(LOGS_DIR, DEFAULT_METRICS_CSV_FILENAME)
DEFAULT_VERDICTS_JSONL_FILENAME = "phase_b_verdicts.jsonl"
VERDICTS_JSONL_FILENAME = os.path.join(LOGS_DIR, DEFAULT_VERDICTS_JSONL_FILENAME)

# --- Phase B pre-verification rejection reasons (verdict row "reason") ---
PHASE_B_REJECT_MALFORMED = "malformed_phase_b"
PHASE_B_REJECT_HANDLE_TOKEN_MISMATCH = "handle_token_mismatch"
# Followed by the pending-store ReserveResult value, e.g. "reservation_expired".
PHASE_B_REJECT_RESERVATION_PREFIX = "reservation_"

# --- Run-local verdict evidence (--verdict-evidence run-local) ---
# Rows stream into <final>.partial and _cleanup publishes them under the final name
# (hard link + unlink: atomic, never overwrites). Each row is schema vdf-verdict v1:
# the legacy fields plus the run id, connection id, verification result, failure
# category, effective parameters and a UTC timestamp. Legacy mode is unchanged.
VERDICT_EVIDENCE_LEGACY = "legacy"
VERDICT_EVIDENCE_RUN_LOCAL = "run-local"
VERDICT_EVIDENCE_MODES = (VERDICT_EVIDENCE_LEGACY, VERDICT_EVIDENCE_RUN_LOCAL)
VDF_VERDICT_SCHEMA_FAMILY = "vdf-verdict"
VDF_VERDICT_SCHEMA_VERSION = 1
VERDICT_PARTIAL_SUFFIX = ".partial"
# Stateless selector reasons for which the proof check ran; every other reason is a
# rejection before it: (verification, failure_category).
_STATELESS_VERIFICATION_OUTCOME = {
    "ok": ("passed", None),
    "invalid_vdf": ("failed", "verification"),
    "mark_consumed_failed": ("passed", "post_verification"),
}


# --- Data Structure for Logging ---
class ConnectionStartLogEntry(NamedTuple):
    """
    A structured, read-only container for connection start data.
    Using NamedTuple makes attribute access (e.g., entry.ip) more readable
    than using tuple indices (e.g., entry[1]).
    """
    timestamp: float
    ip: str
    seq_num: int
    suspicious: bool
    challenge_t: int
    escalation: int = 0


class ConnectionEndLogEntry(NamedTuple):
    """
    A structured, read-only container for connection end data.
    """
    timestamp: float
    ip: str
    seq_num: int
    status: str
    calculation_duration: float
    verification_duration: float
    challenge_t: int
    active_count: int
    suspicious: bool
    escalation: int = 0
    challenge_gen_duration: float = 0


# --- Helper Functions (setup_logging, write_sorted_connection_log) ---

def resolve_log_paths(logs_dir: Optional[str] = None) -> dict:
    """Default log and artifact paths of one server process.

    Without logs_dir these are the module defaults under <repo>/logs, looked up at
    call time (tests patch them). With logs_dir every default lands in that
    directory under the same file name, so a run that passes its own directory
    never touches <repo>/logs. Explicit per-artifact paths are applied by the
    callers and still take precedence."""
    if logs_dir is None:
        return {"logs_dir": LOGS_DIR, "attack_log": ATTACK_LOG_FILENAME,
                "conn_start_log": CONN_START_LOG_FILENAME,
                "conn_start_csv": CONN_START_CSV_FILENAME,
                "conn_end_log": CONN_END_LOG_FILENAME,
                "conn_end_sorted_log": CONN_END_SORTED_LOG_FILENAME,
                "conn_end_sorted_csv": CONN_END_SORTED_CSV_FILENAME,
                "metrics_csv": METRICS_CSV_FILENAME,
                "verdicts_jsonl": VERDICTS_JSONL_FILENAME}
    root = os.path.abspath(logs_dir)
    return {"logs_dir": root,
            "attack_log": os.path.join(root, "dos_detection.log"),
            "conn_start_log": os.path.join(root, "connections_start.log"),
            "conn_start_csv": os.path.join(root, "connections_start.csv"),
            "conn_end_log": os.path.join(root, "connections_end.log"),
            "conn_end_sorted_log": os.path.join(root, "connections_end_sorted.log"),
            "conn_end_sorted_csv": os.path.join(root, "connections_end_sorted.csv"),
            "metrics_csv": os.path.join(root, DEFAULT_METRICS_CSV_FILENAME),
            "verdicts_jsonl": os.path.join(root, DEFAULT_VERDICTS_JSONL_FILENAME)}


def _setup_logger(name: str, filename: str, formatter: logging.Formatter) -> logging.Logger:
    """Helper to create and configure a logger with a file handler."""
    try:
        # mode='w' means the log file is overwritten every time the server starts.
        handler = logging.FileHandler(filename, mode='w')
    except IOError as e:
        print(f"FATAL: Could not open log file {filename} for writing: {e}")
        sys.exit(1)

    handler.setFormatter(formatter)

    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    if logger.hasHandlers():
        logger.handlers.clear()  # Prevent duplicate logging if script is re-run
    logger.addHandler(handler)
    logger.propagate = False  # Don't send logs to the root logger
    return logger


def setup_logging(*, vdf_trace_file: Optional[str] = None,
                  logs_dir: Optional[str] = None) -> Tuple[logging.Logger, logging.Logger, logging.Logger]:
    """Configures logging to three separate files, clearing them on start.

    The files go to logs_dir when given (a run's own directory), else to logs/."""
    paths = resolve_log_paths(logs_dir)
    try:
        os.makedirs(paths["logs_dir"], exist_ok=True)
        print(f"[*] Ensured logs directory exists: {paths['logs_dir']}")
    except OSError as e:
        print(f"FATAL: Could not create logs directory {paths['logs_dir']}: {e}")
        sys.exit(1)

    # -- Formatters --
    attack_formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
    conn_formatter = logging.Formatter('%(asctime)s - %(message)s')  # Simpler format

    # -- Loggers --
    attack_logger = _setup_logger('AttackLogger', paths["attack_log"], attack_formatter)
    conn_start_logger = _setup_logger('ConnectionStartLogger', paths["conn_start_log"], conn_formatter)
    conn_end_logger = _setup_logger('ConnectionEndLogger', paths["conn_end_log"], conn_formatter)

    # --- Console Output ---
    print(f"[*] Logging attack detections to {paths['attack_log']}")
    print(f"[*] Logging connection starts to {paths['conn_start_log']}")
    print(f"[*] Sorted connection start data CSV will be written to {paths['conn_start_csv']} on shutdown.")
    print(f"[*] Logging connection ends chronologically to {paths['conn_end_log']}")
    print(f"[*] Sorted connection end log will be written to {paths['conn_end_sorted_log']} on shutdown.")
    print(f"[*] Sorted connection data CSV will be written to {paths['conn_end_sorted_csv']} on shutdown.")

    attack_logger.info("Attack logging configured.")
    conn_start_logger.info("Connection start logging configured.")
    conn_end_logger.info("Connection end logging configured.")

    resolved_trace = vdf_trace_file or os.environ.get("VDF_TRACE_FILE")
    if resolved_trace:
        from src.vdf._trace_config import configure_vdf_trace
        configure_vdf_trace(trace_path=vdf_trace_file)
        print(f"[*] VDF research trace logging to {resolved_trace}")
        print("[!] WARNING: Research tracing is enabled. "
              "File I/O may affect timing measurements.")

    return attack_logger, conn_start_logger, conn_end_logger


def write_sorted_connection_log(log_data: List[ConnectionEndLogEntry], filename: str):
    """Writes connection end data (assumed to be pre-sorted) to a human-readable text file."""
    print(f"[*] Preparing sorted connection end log: {filename}")
    if not log_data:
        print("[*] No connection end data to write for sorted log.")
        return

    try:
        with open(filename, 'w') as f:
            f.write("--- Sorted Connection Log (by SeqNum) ---\n")
            # Use readable attributes from the ConnectionEndLogEntry NamedTuple
            for entry in log_data:
                log_time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(entry.timestamp))
                log_line = (
                    f"{log_time_str} - Connection End: IP={entry.ip}, "
                    f"SeqNum={entry.seq_num}, "
                    f"Status={entry.status}, "
                    f"Suspicious={entry.suspicious}, "
                    f"Escalation={entry.escalation}, "
                    f"Challenge-T={entry.challenge_t}, "
                    f"ActiveNow={entry.active_count}, "
                    f"CalculationDuration={entry.calculation_duration:.2f}s "
                    f"VerificationDuration={entry.verification_duration:.10f}s "
                    f"ChallengeGenDuration={entry.challenge_gen_duration:.10f}s,\n"
                )
                f.write(log_line)
        print(f"[*] Successfully wrote sorted connection log to {filename}")
    except IOError as e:
        print(f"[!] Error writing sorted connection log to {filename}: {e}")
    except Exception as e:
        print(f"[!] Unexpected error writing sorted connection log: {e}")


def write_connection_start_sorted_csv(log_data: List[ConnectionStartLogEntry], filename: str):
    """Writes the sorted connection start data to a CSV file."""
    print(f"[*] Writing sorted connection start data to CSV: {filename}")
    if not log_data:
        print("[*] No connection start data to write for CSV.")
        return

    header = [
        "Timestamp", "DateTime", "IP", "SeqNum", "Suspicious", "Escalation", "Challenge_T"
    ]

    try:
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(header)

            for entry in log_data:
                log_time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(entry.timestamp))
                row = [
                    entry.timestamp,
                    log_time_str,
                    entry.ip,
                    entry.seq_num,
                    entry.suspicious,
                    entry.escalation,
                    entry.challenge_t
                ]
                writer.writerow(row)
        print(f"[*] Successfully wrote sorted start CSV log to {filename}")
    except (IOError, csv.Error) as e:
        print(f"[!] Error writing sorted start CSV log to {filename}: {e}")


def write_connections_end_sorted_csv(log_data: List[ConnectionEndLogEntry], filename: str):
    """Writes the sorted connection data to a CSV file."""
    print(f"[*] Writing sorted connection data to CSV: {filename}")
    if not log_data:
        print("[*] No connection end data to write for CSV.")
        return

    header = [
        "Timestamp", "DateTime", "IP", "SeqNum", "Status", "Suspicious", "Escalation",
        "CalculationDuration_sec", "VerificationDuration_sec", "Challenge_T", "ActiveNow",
        "ChallengeGenDuration_sec"
    ]

    try:
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(header)

            # Use readable attributes from the ConnectionEndLogEntry NamedTuple
            for entry in log_data:
                log_time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(entry.timestamp))
                row = [
                    entry.timestamp,
                    log_time_str,
                    entry.ip,
                    entry.seq_num,
                    entry.status,
                    entry.suspicious,
                    entry.escalation,
                    entry.calculation_duration,
                    entry.verification_duration,
                    entry.challenge_t,
                    entry.active_count,
                    entry.challenge_gen_duration
                ]
                writer.writerow(row)
        print(f"[*] Successfully wrote sorted CSV log to {filename}")
    except (IOError, csv.Error) as e:
        print(f"[!] Error writing sorted CSV log to {filename}: {e}")
    except Exception as e:
        print(f"[!] Unexpected error writing sorted CSV log: {e}")


# --- Service Classes ---
class ConnectionState:
    """
    Manages connection rate-limiting, IP tracking, and long-term load monitoring.
    This class is thread-safe.
    """

    def __init__(self, time_window: int, max_conn_per_ip: int, vdf_selector,
                 *, selector_mode: str = SELECTOR_MODE_STATEFUL,
                 decay_interval: int = DEFAULT_DECAY_INTERVAL,
                 escalation_ttl: int = DEFAULT_ESCALATION_TTL,
                 max_tracked_sources: int = DEFAULT_MAX_TRACKED_SOURCES,
                 sticky_flag: bool = False):
        self.time_window = time_window
        self.max_conn_per_ip = max_conn_per_ip
        self.vdf_selector = vdf_selector
        self.selector_mode = selector_mode
        self.decay_interval = decay_interval
        self.escalation_ttl = escalation_ttl
        self.max_tracked_sources = max_tracked_sources
        # When True a flagged source keeps receiving challenges (at its decayed
        # difficulty) until the decay thread clears it, rather than being
        # unflagged by the first at-or-below-threshold request. Off by default:
        # it changes when a source *stops* being challenged, which touches the
        # false-positive rate, so it is opt-in and measured separately.
        self.sticky_flag = sticky_flag

        # --- Internal State ---
        # Tracks connection timestamps for each IP: {'ip': deque([timestamp1, timestamp2, ...])},
        # each deque in value order so expired stamps are popped from the left (S1).
        # This drives rate limiting only, and is pruned to `time_window` as before.
        self._connection_tracker: DefaultDict[str, Deque[float]] = defaultdict(deque)
        # A set of all IPs currently required to solve VDF challenges: {'ip1', 'ip2', ...}
        self._flagged_ips: Set[str] = set()
        # A simple sequential counter for connections per IP: {'ip': count}.
        # Kept for log/record identity only; it is no longer reset by the GC and
        # no longer feeds the difficulty growth model.
        self._ip_connection_counter: DefaultDict[str, int] = defaultdict(int)
        # The per-source escalation index that *does* feed the growth model.
        # Float so that halving decay is meaningful.
        self._escalation: DefaultDict[str, float] = defaultdict(float)
        # Wall-clock of the most recent request seen from each source.
        self._last_seen: DefaultDict[str, float] = defaultdict(float)
        # Number of in-flight ClientHandlers per source. A source with a live
        # handler is never decayed and never evicted: it is mid-computation, and
        # its apparent idleness is exactly what the VDF is causing.
        self._live_handlers: DefaultDict[str, int] = defaultdict(int)

        # --- Threading ---
        self._lock = threading.Lock()  # Protects access to all internal state dicts/sets
        self._stop_event = threading.Event()
        # This thread cleans up old, inactive IPs to prevent memory leaks
        self._cleanup_thread = threading.Thread(target=self._clean_old_connections_loop, daemon=True)
        # This thread periodically reports long-term load (flagged IPs) to the StatefulVDFSelector
        self._load_monitor_thread = threading.Thread(target=self._monitor_load_loop, daemon=True)

    def start_background_tasks(self):
        """Starts the periodic cleanup and load monitoring threads."""
        self._cleanup_thread.start()
        self._load_monitor_thread.start()
        print("[*] Connection state background tasks started.")

    def stop_background_tasks(self):
        """Signals all background threads to stop."""
        self._stop_event.set()

    def check_rate(self, ip_address: str) -> Tuple[int, bool, bool, int, int]:
        """
        Checks an IP's connection rate. This is the core rate-limiting logic.
        It is called by ClientHandler on *every* new connection.

        Registers an in-flight handler for this source; the caller MUST pair every
        call with `note_handler_finished(ip)` in a finally block.

        Returns:
            - connection_num: The sequential connection number for this IP.
            - needs_challenge: True if the IP exceeded the rate limit.
            - is_first_offense: True if this is the *first* time this IP was flagged.
            - connection_count: The number of connections from this IP in the window.
            - escalation_index: The decayed per-source escalation index, which is
              what drives the difficulty growth model.
        """
        with self._lock:
            current_time = time.time()

            # 1. Increment sequential counter for this IP
            self._ip_connection_counter[ip_address] += 1
            connection_num = self._ip_connection_counter[ip_address]

            # 1b. Record liveness. Done under the same lock as the counter update
            # so the decay/GC loop can never observe a source as idle between a
            # request arriving and its handler being registered.
            self._last_seen[ip_address] = current_time
            self._live_handlers[ip_address] += 1

            # 2. Add current connection timestamp, keeping the deque in value order: after
            # a wall-clock step backwards the stamp goes before the later ones.
            stamps = self._connection_tracker[ip_address]
            later = []
            while stamps and stamps[-1] > current_time:
                later.append(stamps.pop())
            stamps.append(current_time)
            stamps.extend(reversed(later))

            # 3. Prune old timestamps from this IP's deque. The test is unchanged (a stamp
            # stays iff current_time - ts <= time_window), and the stamps it drops are a prefix
            # of the value order, so popping them from the left costs O(1) amortized where
            # rebuilding the list cost O(stamps in the window) per request, under the lock (S1).
            while stamps and current_time - stamps[0] > self.time_window:
                stamps.popleft()
            connection_count = len(stamps)

            # 4. Make decision: flag, unflag, or do nothing
            is_first_offense = False
            if connection_count > self.max_conn_per_ip:
                # IP is over the limit, it needs a challenge
                needs_challenge = True
                # Escalate. This is the only place the index grows; it decays
                # only in the decay loop, never as a side effect of a single
                # well-behaved request.
                self._escalation[ip_address] += 1.0
                if ip_address not in self._flagged_ips:
                    # This is the first time we've flagged them in this period
                    self._flagged_ips.add(ip_address)
                    is_first_offense = True
            elif self.sticky_flag:
                # Sticky mode: the flag survives an at-or-below-threshold request.
                # A throttled source necessarily drops below the rate limit, so
                # clearing the flag here would stop challenging it precisely
                # because the throttling worked. Unflagging is the decay loop's job.
                needs_challenge = ip_address in self._flagged_ips
            else:
                # IP is within the limit
                needs_challenge = False
                if ip_address in self._flagged_ips:
                    # IP was flagged but is now behaving, so unflag them
                    self._unflag_ip(ip_address, "connection rate normal")

            escalation_index = int(self._escalation[ip_address])

            # Enforce the bounded-state budget on the way out, so an arrival
            # burst from many sources cannot grow the tables without limit.
            # Only once a slack margin is exceeded: eviction sorts the tracked
            # set, so running it on every request at steady-state overflow would
            # put an O(n log n) pass on the hot path. Evicting back to the budget
            # in one go amortises that to once per 10% growth.
            if len(self._last_seen) > self.max_tracked_sources * 1.1:
                self._enforce_source_budget()

            return (connection_num, needs_challenge, is_first_offense,
                    connection_count, escalation_index)

    def note_handler_finished(self, ip_address: str):
        """
        Pairs with `check_rate`: marks one in-flight handler for this source as
        done. Must be called from a finally block, unconditionally. A missed
        decrement would pin the source's state forever (it would be exempt from
        both decay and GC), so this is written to never raise.
        """
        try:
            with self._lock:
                if self._live_handlers.get(ip_address, 0) > 0:
                    self._live_handlers[ip_address] -= 1
                if self._live_handlers.get(ip_address, 0) <= 0:
                    self._live_handlers.pop(ip_address, None)
        except Exception as e:  # pragma: no cover - defensive
            print(f"[!] note_handler_finished failed for {ip_address}: {type(e).__name__}: {e}")

    def get_escalation(self, ip_address: str) -> int:
        """Returns the current (decayed) escalation index for a source."""
        with self._lock:
            return int(self._escalation.get(ip_address, 0.0))

    def _unflag_ip(self, ip_address: str, reason: str):
        """Internal helper to unflag an IP and reset its state."""
        # This function must be called from within a block that holds self._lock
        if ip_address in self._flagged_ips:
            self._flagged_ips.discard(ip_address)
            if self.selector_mode == SELECTOR_MODE_STATEFUL:
                # NOTE: inert with respect to issued difficulty. The stateful
                # selector's per-IP tracker is written but never read when
                # computing T; escalation is owned by this class. Retained for
                # the selector's own bookkeeping/logging only.
                self.vdf_selector.reset_ip_difficulty(ip_address, reason)

    def _clean_old_connections_loop(self):
        """
        Periodically decays per-source escalation and garbage-collects sources
        that have been fully decayed and silent for longer than `escalation_ttl`.

        This runs on its own `decay_interval` cadence rather than on the rate
        window: the rate window says what traffic is normal, which is not the
        same question as how long a source should be remembered. Decay is a
        halving with hysteresis, mirroring the global `adjust_base_difficulty`
        policy already used for base difficulty.
        """
        while not self._stop_event.is_set():
            if self._stop_event.wait(self.decay_interval):
                break  # Stop event was set, exit loop

            self._decay_once()

    def _decay_once(self):
        """One decay + garbage-collection pass. Separated from the loop so it can
        be driven directly by tests without waiting on the interval."""
        current_time = time.time()
        with self._lock:
            # Union of every source we hold any state for.
            tracked = set(self._connection_tracker) | set(self._escalation) | set(self._last_seen)
            for ip in tracked:
                # 1. Prune old timestamps -- rate limiting is unchanged (the same test and
                # the same value-ordered deque as check_rate).
                if ip in self._connection_tracker:
                    stamps = self._connection_tracker[ip]
                    while stamps and current_time - stamps[0] > self.time_window:
                        stamps.popleft()
                    if not stamps:
                        del self._connection_tracker[ip]

                idle_for = current_time - self._last_seen.get(ip, 0.0)
                live = self._live_handlers.get(ip, 0)

                # 2. Decay: halve the escalation index for sources that have
                # been silent for a full interval and have nothing in flight.
                # A source with a live handler is mid-VDF, not idle.
                if live == 0 and idle_for >= self.decay_interval and self._escalation.get(ip, 0.0) > 0.0:
                    self._escalation[ip] /= 2.0

                    # 3. Below 1 the index no longer represents an offence.
                    if self._escalation[ip] < 1.0:
                        self._escalation[ip] = 0.0
                        self._unflag_ip(ip, "escalation decayed")

                # 4. GC only once the source is quiet, fully decayed and past
                # the TTL. The TTL is set well above any plausible single VDF
                # evaluation so that throttling a source can never destroy the
                # state that produced the throttling.
                expired = idle_for > self.escalation_ttl
                # Belt and braces: a leaked live-handler count must not pin a
                # source forever, so a long-silent source is evicted anyway.
                force = idle_for > (10 * self.escalation_ttl)
                if force or (live == 0 and self._escalation.get(ip, 0.0) == 0.0 and expired):
                    self._forget_source(ip)

            self._enforce_source_budget()

    def _forget_source(self, ip: str):
        """Drops all state for one source. Caller must hold self._lock."""
        self._connection_tracker.pop(ip, None)
        self._ip_connection_counter.pop(ip, None)
        self._escalation.pop(ip, None)
        self._last_seen.pop(ip, None)
        self._live_handlers.pop(ip, None)
        self._unflag_ip(ip, "inactivity")

    def _enforce_source_budget(self):
        """
        Keeps the number of tracked sources at or below `max_tracked_sources`.
        Caller must hold self._lock.

        Eviction order: least escalated first, then least recently seen. Sources
        with a live handler are never evicted -- they are mid-computation and
        dropping them would recreate the very reset this class exists to avoid.
        """
        tracked = set(self._connection_tracker) | set(self._escalation) | set(self._last_seen)
        overflow = len(tracked) - self.max_tracked_sources
        if overflow <= 0:
            return

        candidates = [ip for ip in tracked if self._live_handlers.get(ip, 0) == 0]
        candidates.sort(key=lambda ip: (self._escalation.get(ip, 0.0), self._last_seen.get(ip, 0.0)))
        for ip in candidates[:overflow]:
            self._forget_source(ip)
            print(f"[*] Evicted tracked source {ip} (source budget "
                  f"{self.max_tracked_sources} exceeded).")

    def _monitor_load_loop(self):
        """
        Periodically reports the *long-term* server load to the StatefulVDFSelector.
        This allows the StatefulVDFSelector to adjust the *base* difficulty for all users.
        """
        while not self._stop_event.is_set():
            if self._stop_event.wait(LOAD_ADJUST_INTERVAL):
                break  # Stop event was set, exit loop

            with self._lock:
                # The "load" here is defined as the number of currently flagged IPs
                num_flagged = len(self._flagged_ips)

            if self.selector_mode == SELECTOR_MODE_STATEFUL:
                self.vdf_selector.adjust_base_difficulty(num_flagged)


class ClientHandler:
    """
    Handles the logic for a single client connection in its own thread.
    An instance of this class is created for every accepted connection.
    """

    def __init__(self, conn: socket.socket, addr: Tuple[str, int], server: 'Server', hold_time: int,
                 connection_id: int = -1):
        self.conn = conn
        self.reader = FramedReader(conn)    # F-02 (stage 6): the connection's buffered reader
        self.ip_address = addr[0]
        # This 'server' reference is the key to accessing all shared state
        # (locks, counters, config, and other services like StatefulVDFSelector).
        self.server = server
        self.start_time = time.time()
        self.conn.settimeout(DEFAULT_TIMEOUT)  # Timeout for client VDF response
        self.hold_time = hold_time
        self.connection_id = connection_id

    def handle(self):
        """Main logic for handling a single client from connection to disconnection."""
        final_status = "Denied/Disconnected"
        conn_num = 0
        challenge_t = 0
        active_count_at_end = 0
        needs_challenge = False
        escalation = 0
        verification_duration = 0
        active_slot_released = False
        # True once check_rate has registered an in-flight handler for this
        # source; the finally block releases it exactly once.
        handler_registered = False
        # Wall-clock endpoint of protocol processing. Deliberately time.time(),
        # not time.monotonic(), because it is subtracted from self.start_time
        # which is also wall-clock.
        measurement_end_time: Optional[float] = None

        def mark_end():
            # Capture the measurement endpoint exactly once, at the moment the
            # protocol reaches its terminal outcome. Called before any hold
            # sleep so that hold_time never contaminates CalculationDuration.
            nonlocal measurement_end_time
            if measurement_end_time is None:
                measurement_end_time = time.time()

        def release_active_slot():
            # Decrement the active connection count exactly once for this handled
            # connection. Idempotent: safe to call from the grant/deny paths (to
            # preserve the original pre-hold timing) and again from finally (to
            # cover exception paths that would otherwise leak the count upward).
            nonlocal active_slot_released, active_count_at_end
            if active_slot_released:
                return
            with self.server.active_connection_lock:
                active_count_at_end = self.server.active_connection_count
                self.server.active_connection_count -= 1
            active_slot_released = True

        try:
            # 1. Check Rate Limit
            # Access ConnectionState service via the server instance
            (conn_num, needs_challenge, is_first, conn_count,
             escalation) = self.server.connection_state.check_rate(self.ip_address)
            # From here on a live handler is registered for this source; the
            # finally block must release it on every path.
            handler_registered = True
            print(f"[*] Connection {conn_num} from {self.ip_address} - Count in window: {conn_count}")

            start_log_msg = (f"Connection Start: IP={self.ip_address}, SeqNum={conn_num}, "
                             f"Suspicious={needs_challenge}, Escalation={escalation}")
            access_granted = not needs_challenge

            # 2. (Optional) Perform VDF Challenge
            if needs_challenge:
                # --- Escalation-driven difficulty ---
                # Difficulty is driven by this source's own decayed escalation
                # index, not by instantaneous server load. Instantaneous load was
                # deliberately abandoned as the escalation driver: it made a
                # source's difficulty depend on unrelated concurrent traffic, and
                # it collapsed as soon as the VDF succeeded in slowing everyone
                # down. The escalation index is per-source, grows only on flagged
                # requests, and decays on a timer rather than on a single
                # well-behaved request.
                challenge_input = None  # a stateful challenge's own VDF input (A25-01)
                if self.server.selector_mode == SELECTOR_MODE_STATELESS:
                    challenge_t, vdf_challenge_bytes = self.server.vdf_selector.issue_challenge(
                        self.ip_address,
                        escalation
                    )
                elif self.server.selector_mode == SELECTOR_MODE_STATEFUL:
                    challenge_t, vdf_challenge_bytes = self.server.vdf_selector.generate_challenge(
                        self.ip_address,
                        escalation
                    )
                    if vdf_challenge_bytes is not None:
                        # A25-01: this connection's own input, from a fresh nonce, the source
                        # binding and T, sent as N,x,T instead of the fixed g. It stays in this
                        # handler (server-side state) for the verification below.
                        from src.vdf_selector.crypto_utils import compute_client_binding
                        challenge_input = self.server.vdf_selector.inline_challenge_input(
                            secrets.token_bytes(NONCE_ID_SIZE),
                            compute_client_binding(self.ip_address,
                                                   self.server.client_binding_strategy),
                            challenge_t)
                        vdf_challenge_bytes = self.server.vdf_selector.challenge_string(
                            challenge_t, challenge_input)
                else:
                    raise ValueError(f"Unknown selector mode: {self.server.selector_mode}")
                start_log_msg += f", Challenge-T={challenge_t}"

                if is_first:
                    # Log the first time an IP is flagged
                    self.server.attack_logger.info(
                        f"DoS Attack Detected: IP={self.ip_address}, Count={conn_count}, Challenge T={challenge_t}")

                # 3. (Optional) Verify VDF Proof
                access_granted, verification_duration = self._perform_vdf_challenge(
                    challenge_t, vdf_challenge_bytes, challenge_input=challenge_input)
                if access_granted:
                    if self.server.selector_mode == SELECTOR_MODE_STATEFUL:
                        self.server.vdf_selector.update_on_success(self.ip_address)

            # Log the start of the connection (now with potential challenge info)
            self.server.conn_start_logger.info(start_log_msg)

            # Store Data for Sorted START Log/CSV
            start_log_entry = ConnectionStartLogEntry(
                timestamp=self.start_time,
                ip=self.ip_address,
                seq_num=conn_num,
                suspicious=needs_challenge,
                challenge_t=challenge_t,
                escalation=escalation
            )
            if self.server.record_lists == RECORD_LISTS_OFF:
                self.server._stream_start_record(start_log_entry,
                                                 connection_id=self.connection_id,
                                                 connection_classification="phase_a")
            else:
                with self.server.connection_start_data_lock:
                    self.server.connection_start_data_list.append(start_log_entry)

            # 4. Grant or Deny Access
            # The active connection count is released here (before any hold) to
            # preserve the original load-accounting timing; the finally block
            # below guarantees release on exception paths too, exactly once.
            if access_granted:
                final_status = "Access Granted"
                self.conn.sendall(b'Welcome!\n')
                # Protocol processing is over once the verdict has been sent.
                # Everything after this point (the hold) is service simulation,
                # not measured work.
                mark_end()
                # 5. Decrement Active Connection Count (before holding the socket)
                release_active_slot()

                if self.hold_time > 0:
                    # Keep the connection open to simulate a real service
                    print(f"[*] Holding connection for {self.ip_address} for {self.hold_time} seconds...")
                    time.sleep(self.hold_time)
            else:
                # Covers every denial sub-case: rate-limited deny, invalid proof,
                # malformed proof, challenge-generation failure, client
                # disconnect, and socket error -- all of which have already had
                # their response attempted by _perform_vdf_challenge.
                mark_end()
                print(f"[*] Denied access to {self.ip_address}.")
                # 5. Decrement Active Connection Count
                release_active_slot()

        except Exception as e:
            # Log any unexpected errors during handling
            mark_end()
            final_status = "Denied/Error"
            self.server.attack_logger.error(f"Error handling {self.ip_address}: {e}", exc_info=True)

        finally:
            # --- Cleanup and Logging (CRITICAL) ---
            # This block runs whether the connection succeeded, failed, or timed out.

            # 5. Decrement Active Connection Count (safety net). Idempotent, so
            # this only fires when the grant/deny paths did not run (e.g. an
            # exception was raised above), preventing the count from leaking
            # upward while never double-decrementing on normal paths.
            release_active_slot()

            # Release the per-source live-handler registration taken by
            # check_rate. Unconditional and idempotent: a missed decrement would
            # exempt this source from escalation decay and garbage collection
            # forever, which is an unbounded-state vector for anyone able to
            # crash a handler.
            if handler_registered:
                handler_registered = False
                self.server.connection_state.note_handler_finished(self.ip_address)

            # Fallback for any path that reached here without a terminal
            # outcome. A fresh post-hold timestamp is never used when a valid
            # endpoint was already captured.
            mark_end()
            calculation_duration = measurement_end_time - self.start_time

            # 6. Log Connection End (Chronological)
            log_msg = (f"Connection End: IP={self.ip_address}, SeqNum={conn_num}, Status={final_status}, "
                       f"Suspicious={needs_challenge}, Escalation={escalation}, "
                       f"Challenge-T={challenge_t}, ActiveNow={active_count_at_end},"
                       f" CalculationDuration={calculation_duration:.2f}s,"
                       f" VerificationDuration={verification_duration:.10f}s")
            self.server.conn_end_logger.info(log_msg)

            # 7. Store Data for Sorted Log
            # Create the structured log entry
            log_entry = ConnectionEndLogEntry(
                timestamp=time.time(),
                ip=self.ip_address,
                seq_num=conn_num,
                status=final_status,
                calculation_duration=calculation_duration,
                verification_duration=verification_duration,
                challenge_t=challenge_t,
                active_count=active_count_at_end,
                suspicious=needs_challenge,
                escalation=escalation
            )
            if self.server.record_lists == RECORD_LISTS_OFF:
                self.server._stream_end_record(log_entry,
                                               connection_id=self.connection_id,
                                               connection_classification="phase_a")
            else:
                with self.server.connection_end_data_lock:
                    self.server.connection_end_data_list.append(log_entry)

            # 8. Close Connection. A failing close must never propagate out of
            # this finally block: doing so would kill the thread before the
            # completion count is incremented, and a count-driven run would
            # then wait forever for a target it can no longer reach. The
            # already-written end record above is unaffected either way.
            try:
                self.conn.close()
            except Exception as e:
                print(f"[!] Socket close failed for {self.ip_address}: {type(e).__name__}: {e}")

            # 9. Report completion (activity time is updated inside). Guarded so
            # that an accounting failure can never destroy the records written
            # above; the exception type is named so a genuine defect here is
            # distinguishable from a missing attribute on a test double.
            try:
                self.server.note_connection_finished()
            except Exception as e:
                print(f"[!] note_connection_finished failed for {self.ip_address}: "
                      f"{type(e).__name__}: {e}")
                self.server.attack_logger.error(
                    f"note_connection_finished failed for {self.ip_address}: "
                    f"{type(e).__name__}: {e}", exc_info=True)

    def _perform_vdf_challenge(self, challenge_t, vdf_challenge_bytes,
                               challenge_input=None) -> tuple[bool, float]:
        """Handles the send/receive protocol for the VDF challenge.

        challenge_input is a stateful challenge's own VDF input (A25-01); handle() passes
        it. Without it a stateful proof is rejected: verify_proof fails closed."""
        verification_duration = 0

        if vdf_challenge_bytes is None:
            return False, verification_duration  # Challenge generation failed
        try:
            # 1. Send challenge to client
            self.conn.sendall(vdf_challenge_bytes)
            self.server._inc_server_metric("challenges_sent_total")

            # 2. Wait for proof from client
            recv_size = max(8192, DEFAULT_RECV_BUFFER_BYTES, DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES)
            # F-02 (stage 6): through the connection's reader, which hands out any bytes read
            # past an earlier line first (one recv otherwise, as before)
            proof_bytes = self.reader.recv(recv_size)
            if not proof_bytes:
                self.server._inc_server_metric("proof_recv_timeout_total")
                return False, verification_duration  # Client disconnected

            # 3. Verify proof
            if self.server.selector_mode == SELECTOR_MODE_STATELESS:
                accepted, verification_duration = self.server.vdf_selector.verify_challenge(
                    proof_bytes, self.ip_address
                )
                if accepted:
                    return True, verification_duration
                else:
                    self.conn.sendall(b'Error: Invalid VDF proof.\n')
                    return False, verification_duration
            elif self.server.selector_mode == SELECTOR_MODE_STATEFUL:
                proof_params = self.server.vdf_selector.parse_proof(proof_bytes)

                # A malformed proof yields None; deny cleanly without calling
                # verify_proof (which would otherwise fail unpacking None).
                if proof_params is None:
                    self.conn.sendall(b'Error: Invalid VDF proof.\n')
                    return False, verification_duration

                verification_start_time = time.perf_counter()
                is_valid = self.server.vdf_selector.verify_proof(
                    challenge_t, proof_params, challenge_input=challenge_input)
                verification_duration = time.perf_counter() - verification_start_time

                if is_valid:
                    return True, verification_duration  # Success
                else:
                    self.conn.sendall(b'Error: Invalid VDF proof.\n')
                    return False, verification_duration  # Invalid proof
            else:
                raise ValueError(f"Unknown selector mode: {self.server.selector_mode}")

        except socket.error as e:
            self.server._inc_server_metric("socket_errors_total")
            self.server.attack_logger.warning(f"Socket error during VDF challenge with {self.ip_address}: {e}")
            return False, verification_duration


class SplitHandler:
    """Handles split-protocol connections (Phase A issue or Phase B redeem)."""

    def __init__(self, conn: socket.socket, addr: Tuple[str, int],
                 server: 'Server', connection_id: int):
        self.conn = conn
        self.reader = FramedReader(conn)    # F-02 (stage 6): the connection's buffered reader
        self.ip_address = addr[0]
        self.server = server
        self.connection_id = connection_id
        self.start_time = time.time()
        self._verification_duration = 0.0
        self._challenge_gen_duration = 0.0

    def handle(self):
        active_slot_released = False
        # Armed by _handle_phase_a immediately after check_rate registers an
        # in-flight handler for this source; the finally block releases it
        # exactly once, regardless of how Phase A later exits (verdict send
        # failure, challenge send failure, disconnect, or any exception).
        self._handler_registered = False
        final_classification = "unclassified"
        conn_num = 0
        needs_challenge = False
        challenge_t = 0
        escalation = 0
        final_status = "Disconnected"

        def release_active_slot():
            nonlocal active_slot_released
            if active_slot_released:
                return
            with self.server.active_connection_lock:
                self.server.active_connection_count -= 1
            active_slot_released = True

        try:
            self.conn.settimeout(self.server.split_read_timeout)
            data = self.reader.read_line(MAX_LINE, self.server.split_read_timeout)

            if parse_phase_a_request(data):
                final_classification = "phase_a"
                conn_num, needs_challenge, challenge_t, escalation, final_status = \
                    self._handle_phase_a()
            elif data[:1] == PHASE_B_TAG:
                final_classification = "phase_b"
                self._handle_phase_b(data)
                final_status = "Phase-B"
            else:
                final_classification = "framing_error"
                try:
                    self.conn.sendall(VERDICT_INVALID)
                except OSError:
                    pass

        except FramingError as e:
            if final_classification == "unclassified":
                if "EOF" in str(e) or "empty" in str(e).lower() or "no data" in str(e).lower():
                    final_classification = "eof_before_frame"
                else:
                    final_classification = "framing_error"
            self.server.attack_logger.debug(f"Framing error from {self.ip_address}: {e}")
        except Exception as e:
            self.server.attack_logger.error(
                f"Error in split handler for {self.ip_address}: {e}", exc_info=True)
        finally:
            release_active_slot()
            if self._handler_registered:
                self._handler_registered = False
                self.server.connection_state.note_handler_finished(self.ip_address)

            end_time = time.time()
            duration = end_time - self.start_time

            if self.server.record_lists == RECORD_LISTS_OFF:
                is_phase_a = (final_classification == "phase_a")
                end_entry = ConnectionEndLogEntry(
                    timestamp=end_time,
                    ip=self.ip_address,
                    seq_num=conn_num if is_phase_a else 0,
                    status=final_status,
                    calculation_duration=duration,
                    verification_duration=self._verification_duration,
                    challenge_t=challenge_t if is_phase_a else 0,
                    active_count=0,
                    suspicious=needs_challenge if is_phase_a else False,
                    escalation=escalation if is_phase_a else 0,
                    challenge_gen_duration=self._challenge_gen_duration,
                )
                self.server._stream_end_record(
                    end_entry,
                    connection_id=self.connection_id,
                    connection_classification=final_classification)
            else:
                if final_classification == "phase_a":
                    start_entry = ConnectionStartLogEntry(
                        timestamp=self.start_time,
                        ip=self.ip_address,
                        seq_num=conn_num,
                        suspicious=needs_challenge,
                        challenge_t=challenge_t,
                        escalation=escalation,
                    )
                    end_entry = ConnectionEndLogEntry(
                        timestamp=end_time,
                        ip=self.ip_address,
                        seq_num=conn_num,
                        status=final_status,
                        calculation_duration=duration,
                        verification_duration=0,
                        challenge_t=challenge_t,
                        active_count=0,
                        suspicious=needs_challenge,
                        escalation=escalation,
                        challenge_gen_duration=self._challenge_gen_duration,
                    )
                    with self.server.connection_start_data_lock:
                        self.server.connection_start_data_list.append(start_entry)
                    with self.server.connection_end_data_lock:
                        self.server.connection_end_data_list.append(end_entry)

            try:
                self.conn.close()
            except OSError:
                pass
            try:
                self.server.note_connection_finished()
            except Exception as e:
                print(f"[!] note_connection_finished failed for {self.ip_address}: "
                      f"{type(e).__name__}: {e}")

    def _handle_phase_a(self):
        """Returns (conn_num, needs_challenge, challenge_t, escalation, status)."""
        from src.vdf_selector.crypto_utils import compute_client_binding

        self.server._inc_server_metric("phase_a_attempts")

        (conn_num, needs_challenge, is_first, conn_count,
         escalation) = self.server.connection_state.check_rate(self.ip_address)
        # From here on a live handler is registered for this source; handle()'s
        # finally block must release it on every path (see ClientHandler.handle).
        self._handler_registered = True

        if not needs_challenge:
            self.server._inc_server_metric("phase_a_unchallenged_grants")
            self.conn.sendall(VERDICT_WELCOME)
            if self.server.hold_time > 0:
                time.sleep(self.server.hold_time)
            return conn_num, False, 0, escalation, "Access Granted"

        self.server._inc_server_metric("phase_a_challenge_required")

        if is_first:
            self.server.attack_logger.info(
                f"DoS Attack Detected: IP={self.ip_address}, Count={conn_count}")

        if self.server.selector_mode == SELECTOR_MODE_STATEFUL:
            gen_start = time.perf_counter()
            challenge_t, vdf_challenge_bytes = self.server.vdf_selector.generate_challenge(
                self.ip_address, escalation)
            self._challenge_gen_duration = time.perf_counter() - gen_start

            source_key = compute_client_binding(
                self.ip_address, self.server.client_binding_strategy)

            handle = self.server.pending_store.insert(
                challenge_t=challenge_t,
                source_key=source_key,
                escalation_at_issue=escalation,
            )
            if handle is None:
                self.server._inc_server_metric("phase_a_capacity_rejections")
                self.conn.sendall(VERDICT_CAPACITY)
                return conn_num, True, challenge_t, escalation, "Capacity Rejected"

            # N-01: the challenge's own VDF input, derived from its
            # handle (a CSPRNG token) and the source binding, not the fixed g.
            from src.vdf_selector.crypto_utils import base64url_decode_nopad
            input_start = time.perf_counter()
            challenge_input = self.server.vdf_selector.challenge_input(
                base64url_decode_nopad(handle), source_key)
            self._challenge_gen_duration += time.perf_counter() - input_start
            n = self.server.vdf_selector._n
            response = build_stateful_challenge_response(handle, n, challenge_input, challenge_t)
            handle_digest = compute_handle_digest(handle)
            self.server.attack_logger.info(
                f"Phase A issued: handle_digest={handle_digest} T={challenge_t} "
                f"ip={self.ip_address} escalation={escalation}")

            try:
                self.conn.sendall(response)
                self.server._inc_server_metric("challenges_sent_total")
                self.server._inc_server_metric("phase_a_challenge_issued")
            except OSError:
                # §11.2: No portable way to prove zero bytes transmitted after
                # sendall raises OSError, so all post-insertion failures are
                # treated as ambiguous delivery — entry retained until TTL.
                self.server._inc_server_metric("phase_a_issue_send_failures")
                self.server._inc_server_metric("phase_a_issue_ambiguous_delivery")
                return conn_num, True, challenge_t, escalation, "Send Failed"

        elif self.server.selector_mode == SELECTOR_MODE_STATELESS:
            gen_start = time.perf_counter()
            challenge_t, vdf_challenge_bytes = self.server.vdf_selector.issue_challenge(
                self.ip_address, escalation)
            self._challenge_gen_duration = time.perf_counter() - gen_start

            token_b64 = vdf_challenge_bytes.decode("ascii").split(",")[0]
            n = self.server.vdf_selector._n
            response = build_stateless_challenge_response(token_b64, n)
            handle_digest = compute_handle_digest(token_b64)
            self.server.attack_logger.info(
                f"Phase A issued: handle_digest={handle_digest} T={challenge_t} "
                f"ip={self.ip_address} escalation={escalation}")

            try:
                self.conn.sendall(response)
                self.server._inc_server_metric("challenges_sent_total")
                self.server._inc_server_metric("phase_a_challenge_issued")
            except OSError:
                self.server._inc_server_metric("phase_a_issue_send_failures")
                return conn_num, True, challenge_t, escalation, "Send Failed"

        return conn_num, True, challenge_t, escalation, "Challenged"

    def _write_phase_b_rejection(self, reason: str,
                                 handle_digest: Optional[str] = None) -> None:
        """Verdict row for a Phase B attempt rejected before proof verification.

        Nothing was verified or authenticated, so verify_duration_ms, T and
        escalation are null. handle_digest is null unless a well-formed handle
        was presented. Never carries the raw handle or token."""
        self.server._write_verdict_jsonl(self._verdict_row({
            "ts": time.time(),
            "handle_digest": handle_digest,
            "result": "invalid",
            "verify_duration_ms": None,
            "T": None,
            "escalation": None,
            "ip": self.ip_address,
            "selector_mode": self.server.selector_mode,
            "reason": reason,
        }, verification="not_run", failure_category="pre_verification"))

    def _verdict_row(self, row: dict, *, verification: str,
                     failure_category: Optional[str]) -> dict:
        """The verdict row to write: unchanged in legacy mode; in run-local mode the
        vdf-verdict v1 row (run id, connection id, verification result, failure
        category, effective parameters, UTC timestamp added)."""
        server = self.server
        if getattr(server, "verdict_evidence", None) != VERDICT_EVIDENCE_RUN_LOCAL:
            return row
        out = {"schema_family": VDF_VERDICT_SCHEMA_FAMILY,
               "schema_version": VDF_VERDICT_SCHEMA_VERSION,
               "run_id": server.run_id}
        out.update(row)
        if "reason" not in out:  # the stateful verification row has no legacy reason
            out["reason"] = "ok" if row["result"] == "valid" else "verification_failed"
        out["connection_id"] = self.connection_id
        out["verification"] = verification
        out["failure_category"] = failure_category
        out.update(server._verdict_params)
        out["ts_utc"] = datetime.datetime.fromtimestamp(
            row["ts"], datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return out

    def _handle_phase_b(self, data: bytes):
        from src.vdf_selector.crypto_utils import compute_client_binding

        self.server._inc_server_metric("phase_b_attempts")

        self._handle_phase_b_inner(data, compute_client_binding)

    def _handle_phase_b_inner(self, data: bytes, compute_client_binding):
        if self.server.selector_mode == SELECTOR_MODE_STATEFUL:
            sizes = self.server._framing_sizes
            parsed = parse_phase_b_stateful(
                data, sizes["max_group_digits"], sizes["max_t_digits"])
            if parsed is None:
                self._write_phase_b_rejection(PHASE_B_REJECT_MALFORMED)
                try:
                    self.conn.sendall(VERDICT_INVALID)
                except OSError:
                    pass
                self.server._inc_server_metric("phase_b_failures")
                return

            handle = parsed["handle"]
            handle_digest = compute_handle_digest(handle)
            source_key = compute_client_binding(
                self.ip_address, self.server.client_binding_strategy)

            result, entry = self.server.pending_store.reserve_for_verification(
                handle, source_key)

            if result != ReserveResult.OK:
                self.server.attack_logger.info(
                    f"Phase B reject: handle_digest={handle_digest} "
                    f"result={result.value} ip={self.ip_address}")
                self._write_phase_b_rejection(
                    PHASE_B_REJECT_RESERVATION_PREFIX + result.value,
                    handle_digest=handle_digest)
                try:
                    self.conn.sendall(VERDICT_INVALID)
                except OSError:
                    pass
                self.server._inc_server_metric("phase_b_failures")
                return

            proof_params = (parsed["n"], parsed["g"], parsed["t"],
                            parsed["y"], parsed["pi"])
            from src.vdf_selector.crypto_utils import base64url_decode_nopad
            verification_start_time = time.perf_counter()
            # N-01: verify against this challenge's own input. The
            # handle passed the store lookup, so it is a token this server issued.
            challenge_input = self.server.vdf_selector.challenge_input(
                base64url_decode_nopad(handle), entry.source_key)
            is_valid = self.server.vdf_selector.verify_proof(
                entry.challenge_t, proof_params, challenge_input=challenge_input)
            self._verification_duration = time.perf_counter() - verification_start_time

            self.server.pending_store.complete_verification(handle, is_valid)
            self.server.attack_logger.info(
                f"Phase B verdict: handle_digest={handle_digest} "
                f"result={'valid' if is_valid else 'invalid'} "
                f"verify_duration_ms={self._verification_duration*1000:.3f} "
                f"ip={self.ip_address}")
            self.server._write_verdict_jsonl(self._verdict_row({
                "ts": time.time(),
                "handle_digest": handle_digest,
                "result": "valid" if is_valid else "invalid",
                "verify_duration_ms": round(self._verification_duration * 1000, 3),
                "T": entry.challenge_t,
                "escalation": entry.escalation_at_issue,
                "ip": self.ip_address,
                "selector_mode": self.server.selector_mode,
            }, verification="passed" if is_valid else "failed",
                failure_category=None if is_valid else "verification"))

            # Count the classified outcome before delivery: a failed send must
            # not erase an already determined verdict.
            self.server._inc_server_metric(
                "phase_b_successes" if is_valid else "phase_b_failures")
            try:
                self.conn.sendall(VERDICT_WELCOME if is_valid else VERDICT_INVALID)
            except OSError:
                pass

        elif self.server.selector_mode == SELECTOR_MODE_STATELESS:
            sizes = self.server._framing_sizes
            parsed = parse_phase_b_stateless(data, sizes["max_group_digits"])
            if parsed is None:
                self._write_phase_b_rejection(PHASE_B_REJECT_MALFORMED)
                try:
                    self.conn.sendall(VERDICT_INVALID)
                except OSError:
                    pass
                self.server._inc_server_metric("phase_b_failures")
                return

            if parsed.get("token_mismatch"):
                self.server._inc_server_metric("phase_b_handle_token_mismatch")
                self._write_phase_b_rejection(PHASE_B_REJECT_HANDLE_TOKEN_MISMATCH)
                try:
                    self.conn.sendall(VERDICT_INVALID)
                except OSError:
                    pass
                self.server._inc_server_metric("phase_b_failures")
                return

            token = parsed["token"]
            handle_digest = compute_handle_digest(token)
            y = parsed["y"]
            pi = parsed["pi"]
            proof_bytes = f"{token},{y},{pi}".encode("ascii")

            # Verdict evidence comes only from this request's own result;
            # never from selector-wide state shared across handler threads.
            verify_result = self.server.vdf_selector.verify_challenge_result(
                proof_bytes, self.ip_address)
            accepted = verify_result.accepted
            self._verification_duration = verify_result.elapsed_s
            reason = "ok" if accepted else verify_result.reject_reason
            self.server.attack_logger.info(
                f"Phase B verdict: handle_digest={handle_digest} "
                f"result={'valid' if accepted else 'invalid'} reason={reason} "
                f"verify_duration_ms={self._verification_duration*1000:.3f} "
                f"ip={self.ip_address}")
            verification, failure_category = _STATELESS_VERIFICATION_OUTCOME.get(
                reason, ("not_run", "pre_verification"))
            self.server._write_verdict_jsonl(self._verdict_row({
                "ts": time.time(),
                "handle_digest": handle_digest,
                "result": "valid" if accepted else "invalid",
                "verify_duration_ms": round(self._verification_duration * 1000, 3),
                "T": verify_result.authenticated_t,
                "reason": reason,
                "escalation": None,
                "ip": self.ip_address,
                "selector_mode": self.server.selector_mode,
            }, verification=verification, failure_category=failure_category))

            # Count the classified outcome before delivery (see stateful path).
            self.server._inc_server_metric(
                "phase_b_successes" if accepted else "phase_b_failures")
            try:
                self.conn.sendall(VERDICT_WELCOME if accepted else VERDICT_INVALID)
            except OSError:
                pass


def load_master_key(master_key_file: Optional[str], logger) -> bytes:
    if master_key_file is not None:
        try:
            with open(master_key_file, 'rb') as f:
                key_data = f.read()
        except OSError as e:
            logger.error("Failed to read master key file.")
            raise SystemExit(1)
        if len(key_data) != MASTER_KEY_SIZE:
            logger.error("Master key file must contain exactly 32 bytes.")
            raise SystemExit(1)
        return key_data

    env_value = os.environ.get(VDF_MASTER_KEY_ENV_VAR)
    if env_value is not None:
        if len(env_value) != MASTER_KEY_SIZE * 2 or not all(
            c in '0123456789abcdefABCDEF' for c in env_value
        ):
            logger.error("Environment variable must be exactly 64 hex characters.")
            raise SystemExit(1)
        key_data = bytes.fromhex(env_value)
        if len(key_data) != MASTER_KEY_SIZE:
            logger.error("Environment variable must decode to exactly 32 bytes.")
            raise SystemExit(1)
        return key_data

    key_data = secrets.token_bytes(MASTER_KEY_SIZE)
    logger.warning(
        "No VDF master key configured; using ephemeral in-memory key "
        "(development/testing only — do not use in production). "
        "Stateless challenges will not survive server restart."
    )
    return key_data


def read_vdf_params(filename: str) -> Tuple[int, int]:
    with open(filename) as f:
        line1 = f.readline().strip()
        line2 = f.readline().strip()
    if not line1 or not line2:
        raise ValueError(f"VDF params file must contain at least two lines (N and g): {filename}")
    return int(line1), int(line2)


def params_env_conflict(params_file: str, environ=None) -> Optional[str]:
    """VDF_PARAMS_FILE is not a parameter source: no code has ever read it (the SEED
    attack topology sets it to this server's own default file). N and g are read only
    from --params-file. Returns a refusal message when the variable names another file
    than params_file, so that it cannot suggest a parameter set that is not in use;
    None when it is unset, empty or names the same file (F-20)."""
    value = (os.environ if environ is None else environ).get("VDF_PARAMS_FILE")
    if not value or os.path.realpath(value) == os.path.realpath(params_file):
        return None
    return (f"VDF_PARAMS_FILE={value} is not a parameter source and names another file than "
            f"--params-file ({params_file}); N and g are read only from --params-file. "
            f"Unset VDF_PARAMS_FILE or pass that file with --params-file.")


# --- Main Server Class ---
class Server:
    """
    Encapsulates all server logic and shared state.
    This class owns all services (StatefulVDFSelector, ConnectionState) and
    manages the server socket and client handling threads.
    """

    def __init__(self, host: str, port: int, time_window: int, max_conn: int,
                 growth_model: str, randomness_factor: float, hold_time: int, *,
                 selector_mode: str = DEFAULT_SELECTOR_MODE,
                 protocol_mode: str = DEFAULT_PROTOCOL_MODE,
                 master_key_file: Optional[str] = None,
                 epoch_duration: int = DEFAULT_EPOCH_DURATION_SECONDS,
                 scope_id: str = DEFAULT_SCOPE_ID,
                 policy_version: int = DEFAULT_POLICY_VERSION,
                 parameter_version: int = DEFAULT_PARAMETER_VERSION,
                 client_binding_strategy: str = DEFAULT_CLIENT_BINDING_STRATEGY,
                 vdf_trace_file: Optional[str] = None,
                 shutdown_after: Optional[int] = None,
                 idle_timeout: Optional[int] = None,
                 drain_timeout: int = DEFAULT_DRAIN_TIMEOUT,
                 strict_exit: bool = False,
                 decay_interval: int = DEFAULT_DECAY_INTERVAL,
                 escalation_ttl: int = DEFAULT_ESCALATION_TTL,
                 max_tracked_sources: int = DEFAULT_MAX_TRACKED_SOURCES,
                 sticky_flag: bool = False,
                 max_pending: int = DEFAULT_MAX_PENDING,
                 pending_ttl: float = DEFAULT_PENDING_TTL,
                 split_read_timeout: float = SPLIT_READ_TIMEOUT_DEFAULT,
                 verify_reservation_timeout: float = DEFAULT_VERIFY_RESERVATION_TIMEOUT,
                 params_file: str = DEFAULT_PARAMS_FILE,
                 base_t: Optional[int] = None,
                 metrics_interval: float = DEFAULT_METRICS_INTERVAL,
                 record_lists: str = DEFAULT_RECORD_LISTS,
                 metrics_csv_path: Optional[str] = None,
                 stream_start_csv_path: Optional[str] = None,
                 stream_end_csv_path: Optional[str] = None,
                 verdicts_jsonl_path: Optional[str] = None,
                 run_id: str = "",
                 logs_dir: Optional[str] = None,
                 verdict_evidence: str = VERDICT_EVIDENCE_LEGACY,
                 verifier: str = "library"):
        self.host = host
        self.port = port
        self.hold_time = hold_time
        self.selector_mode = selector_mode
        self.protocol_mode = protocol_mode
        self.server_running = True
        self.server_socket: socket.socket = None

        # --- Split protocol configuration ---
        self.split_read_timeout = split_read_timeout
        self.client_binding_strategy = client_binding_strategy
        self.record_lists = record_lists
        self.metrics_interval = metrics_interval
        self.run_id = run_id

        # Every default log/artifact path derives from one directory: the run's
        # own when logs_dir is given, else logs/. Explicit paths still win.
        self._logs_dir = logs_dir
        default_paths = resolve_log_paths(logs_dir)

        self._metrics_csv_path = metrics_csv_path or default_paths["metrics_csv"]
        self._stream_start_csv_path = stream_start_csv_path or default_paths["conn_start_csv"]
        self._stream_end_csv_path = stream_end_csv_path or default_paths["conn_end_sorted_csv"]

        self._verdicts_jsonl_path = verdicts_jsonl_path or default_paths["verdicts_jsonl"]
        self._verdicts_jsonl_lock = threading.Lock()
        # Verdict evidence state, guarded by _verdicts_jsonl_lock. The verdict
        # file is always opened (there is no opt-out), so it is required
        # evidence: an open failure is fatal, and any later loss is recorded
        # here and folded into the exit status by _cleanup.
        self._verdicts_jsonl_closed = False
        self._verdicts_failure_reason: Optional[str] = None
        self._verdicts_lost_records = 0
        if verdict_evidence not in VERDICT_EVIDENCE_MODES:
            raise ValueError(f"verdict_evidence must be one of {VERDICT_EVIDENCE_MODES}")
        if verdict_evidence == VERDICT_EVIDENCE_RUN_LOCAL and not (verdicts_jsonl_path and run_id):
            raise ValueError("run-local verdict evidence needs an explicit "
                             "verdicts_jsonl_path and a non-empty run_id")
        self.verdict_evidence = verdict_evidence
        # Run-local: rows stream into <final>.partial; _cleanup publishes the final name.
        self._verdicts_final_path: Optional[str] = None
        self._verdict_params: dict = {}
        try:
            verdicts_dir = os.path.dirname(self._verdicts_jsonl_path)
            if verdicts_dir:
                os.makedirs(verdicts_dir, exist_ok=True)
            if verdict_evidence == VERDICT_EVIDENCE_RUN_LOCAL:
                final = self._verdicts_jsonl_path
                if os.path.lexists(final):
                    raise FileExistsError(errno.EEXIST, "verdict evidence already exists", final)
                # 'x' also refuses an existing partial file: nothing is ever overwritten
                self._verdicts_jsonl_file = open(final + VERDICT_PARTIAL_SUFFIX, "x")
                self._verdicts_final_path = final
                self._verdicts_jsonl_path = final + VERDICT_PARTIAL_SUFFIX
            else:
                self._verdicts_jsonl_file = open(self._verdicts_jsonl_path, "w")
        except OSError as e:
            print(f"[!] FATAL: Could not open verdict JSONL at "
                  f"{self._verdicts_jsonl_path}: {e}", file=sys.stderr)
            sys.exit(1)

        # --- Termination configuration ---
        self.shutdown_after = shutdown_after
        self.idle_timeout = idle_timeout
        self.drain_timeout = drain_timeout
        self.strict_exit = strict_exit

        # 1. Setup Loggers
        self.attack_logger, self.conn_start_logger, self.conn_end_logger = setup_logging(
            vdf_trace_file=vdf_trace_file, logs_dir=logs_dir
        )

        # Resolve effective base T for both selectors
        effective_base_t = base_t if base_t is not None else DEFAULT_INITIAL_BASE_T

        # 2. Setup Services
        try:
            # A base T the selector cannot issue as configured refuses the start (override 6).
            check_base_t(effective_base_t, selector_mode=selector_mode, growth_model=growth_model)
            # A25-05: an unknown verifier, or a gmpy2 one the selector cannot use or that cannot
            # load, refuses the start here, before any socket exists; it is never ignored.
            if verifier not in VDF_VERIFIERS:
                raise ValueError(f"verifier must be one of {VDF_VERIFIERS}, got {verifier!r}")
            verifier_description = verifier
            if verifier == "gmpy2":
                # Only the stateless selector takes the gmpy2 verifier; the stateful one
                # verifies with the library only.
                if selector_mode != SELECTOR_MODE_STATELESS:
                    raise ValueError(f"--verifier gmpy2 needs --selector-mode {SELECTOR_MODE_STATELESS}: "
                                     f"the {selector_mode} selector verifies with the library only")
                try:
                    verifier_description = f"gmpy2 ({gmpy2_verifier_versions()})"
                except ImportError as e:
                    raise ValueError(f"--verifier gmpy2 needs gmpy2, which cannot be imported: {e}") from e
            if selector_mode == SELECTOR_MODE_STATEFUL:
                self.vdf_selector = StatefulVDFSelector.from_file(
                    filename=params_file,
                    logger=self.attack_logger,
                    growth_model=growth_model,
                    randomness_factor=randomness_factor,
                    base_t=effective_base_t,
                )
            elif selector_mode == SELECTOR_MODE_STATELESS:
                master_key = load_master_key(master_key_file, self.attack_logger)
                n, g = read_vdf_params(params_file)
                self.vdf_selector = StatelessVDFSelector(
                    n=n, g=g, master_key=master_key, logger=self.attack_logger,
                    min_difficulty_t=effective_base_t,
                    max_difficulty_t=max_t_for_base(effective_base_t),
                    scope_id=scope_id,
                    epoch_duration=epoch_duration,
                    policy_version=policy_version,
                    parameter_version=parameter_version,
                    growth_model=growth_model,
                    randomness_factor=randomness_factor,
                    client_binding_strategy=client_binding_strategy,
                    verifier=verifier,
                )
            else:
                raise ValueError(f"Unknown selector mode: {selector_mode}")
            self.connection_state = ConnectionState(
                time_window, max_conn, self.vdf_selector,
                selector_mode=selector_mode,
                decay_interval=decay_interval,
                escalation_ttl=escalation_ttl,
                max_tracked_sources=max_tracked_sources,
                sticky_flag=sticky_flag,
            )
        except (ValueError, FileNotFoundError) as e:
            err_msg = f"FATAL: Could not initialize services: {e}"
            print(f"[!] {err_msg}")
            self.attack_logger.critical(err_msg)
            sys.exit(1)

        # The run's verifier, in the server's own startup record (A25-05)
        self.verifier = verifier
        self.attack_logger.info(f"VDF verifier: {verifier_description}")
        print(f"[*] VDF verifier: {verifier_description}")

        # Effective parameters every run-local verdict row carries; params_sha256 is
        # the same digest as the run manifest's (raw bytes of --params-file).
        if self.verdict_evidence == VERDICT_EVIDENCE_RUN_LOCAL:
            with open(params_file, "rb") as f:
                params_sha256 = hashlib.sha256(f.read()).hexdigest()
            self._verdict_params = {"params_sha256": params_sha256,
                                    "modulus_bits": self.vdf_selector._n.bit_length()}

        # 2b. Split protocol: pending store and framing validation
        self.pending_store: Optional[PendingChallengeStore] = None
        self._framing_sizes: Optional[dict] = None
        if self.protocol_mode == PROTOCOL_MODE_SPLIT:
            loaded_n = (self.vdf_selector._n if selector_mode == SELECTOR_MODE_STATEFUL
                        else self.vdf_selector._n)
            try:
                self._framing_sizes = validate_startup_framing(loaded_n)
            except ValueError as e:
                err_msg = f"FATAL: {e}"
                print(f"[!] {err_msg}")
                self.attack_logger.critical(err_msg)
                sys.exit(1)
            print(f"[*] Startup framing validation passed: max message {self._framing_sizes['max_any']} bytes, "
                  f"MAX_LINE {MAX_LINE}")

            if selector_mode == SELECTOR_MODE_STATEFUL:
                self.pending_store = PendingChallengeStore(
                    max_pending=max_pending,
                    pending_ttl=pending_ttl,
                    verify_reservation_timeout=verify_reservation_timeout,
                )
                print(f"[*] PendingChallengeStore initialized: max_pending={max_pending}, "
                      f"TTL={pending_ttl}s, verify_timeout={verify_reservation_timeout}s")

        # 3. --- Encapsulated Shared State ---
        # All "global" state is now owned by this Server instance.

        # Tracks the number of *currently* active ClientHandler threads
        self.active_connection_count = 0
        self.active_connection_lock = threading.Lock()

        # Monotonic connection ID for lifecycle record pairing (split mode)
        self._next_connection_id = 0
        self._connection_id_lock = threading.Lock()

        # Serializes streamed CSV row writes to prevent interleaving
        self._stream_write_lock = threading.Lock()

        # A list to store all ConnectionStartLogEntry objects for final logging
        self.connection_start_data_list: List[ConnectionStartLogEntry] = []
        self.connection_start_data_lock = threading.Lock()

        # A list to store all ConnectionEndLogEntry objects for final (sorted) logging
        self.connection_end_data_list: List[ConnectionEndLogEntry] = []
        self.connection_end_data_lock = threading.Lock()

        # Server-level metrics.
        # NOTE: "connections_total" counts *accepted sockets*. It may therefore
        # include a socket whose handler thread never started; it is not a
        # completion count and must not be read as one.
        self._server_metrics: dict[str, int] = {
            "connections_total": 0,
            "challenges_sent_total": 0,
            "socket_errors_total": 0,
            "proof_recv_timeout_total": 0,
            "handler_start_failures_total": 0,
            "phase_b_handle_token_mismatch": 0,
            "phase_a_attempts": 0,
            "phase_a_challenge_required": 0,
            "phase_a_challenge_issued": 0,
            "phase_a_unchallenged_grants": 0,
            "phase_a_capacity_rejections": 0,
            "phase_a_issue_send_failures": 0,
            "phase_a_issue_ambiguous_delivery": 0,
            "phase_b_attempts": 0,
            "phase_b_successes": 0,
            "phase_b_failures": 0,
        }
        self._server_metrics_lock = threading.Lock()

        # --- Completion accounting ---
        self.completed_connections = 0
        self.completed_connections_lock = threading.Lock()

        # --- Handler thread registry (drained during cleanup) ---
        self.handler_threads: List[threading.Thread] = []
        self.handler_threads_lock = threading.Lock()

        # --- Idle liveness tracking ---
        # Monotonic. Updated on every accepted connection *and* on every handler
        # completion, so the idle window always starts after work ends.
        self.last_activity_time: Optional[float] = None
        self.activity_lock = threading.Lock()
        self._idle_suppression_logged = False

        # --- Shutdown transition state ---
        # RLock, and only an RLock, because a signal handler runs on the main
        # thread: a SIGINT arriving while that thread is already inside
        # request_shutdown would self-deadlock on a plain Lock. This confers no
        # signal-safety on sockets, logging, or printing -- all of which stay
        # outside the lock.
        self.shutdown_lock = threading.RLock()
        self._shutdown_requested = False
        self._termination_reason = "normal exit"

        # --- Outcome reporting: four independent concepts ---
        self._target_reached = False           # completion target met
        self._output_complete = True           # end records complete for accepted conns
        self._failure_status: Optional[int] = None   # server loop / init failure
        self._failure_reason: Optional[str] = None
        self._drained: Tuple[int, int] = (0, 0)
        self._exit_status = EXIT_OK

        # --- Record-lists streaming (off mode) ---
        self._stream_start_csv: Optional[csv.writer] = None
        self._stream_start_file: Optional[io.TextIOWrapper] = None
        self._stream_end_csv: Optional[csv.writer] = None
        self._stream_end_file: Optional[io.TextIOWrapper] = None
        if self.record_lists == RECORD_LISTS_OFF:
            import io as _io
            start_header = [
                "schema_version", "connection_id", "Timestamp", "DateTime",
                "IP", "SeqNum", "connection_classification", "Suspicious",
                "Escalation", "Challenge_T"
            ]
            end_header = [
                "schema_version", "connection_id", "Timestamp", "DateTime",
                "IP", "SeqNum", "connection_classification", "Status",
                "Suspicious", "Escalation", "CalculationDuration_sec",
                "VerificationDuration_sec", "Challenge_T", "ActiveNow",
                "ChallengeGenDuration_sec"
            ]
            self._stream_start_file = open(self._stream_start_csv_path, "w", newline="")
            self._stream_start_csv = csv.writer(self._stream_start_file)
            self._stream_start_csv.writerow(start_header)
            self._stream_start_file.flush()

            self._stream_end_file = open(self._stream_end_csv_path, "w", newline="")
            self._stream_end_csv = csv.writer(self._stream_end_file)
            self._stream_end_csv.writerow(end_header)
            self._stream_end_file.flush()

        # --- Metrics sampler ---
        self._metrics_sampler: Optional[MetricsSampler] = None
        if self.metrics_interval > 0:
            self._metrics_sampler = MetricsSampler(
                csv_path=self._metrics_csv_path,
                interval=self.metrics_interval,
                snapshot_fn=self._collect_metrics_snapshot,
                run_id=self.run_id,
            )

    def start(self) -> int:
        """
        Starts the server, binds the socket, and enters the main accept loop.

        Returns the resolved exit status. The status is *assigned* by _cleanup()
        and returned after the whole try/except/finally construct -- never from
        inside the finally block, which would silently swallow any exception
        propagating out and make a crash look like a clean run.
        """

        # 1. Register signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self._shutdown_handler)  # Handle Ctrl+C
        signal.signal(signal.SIGTERM, self._shutdown_handler)  # Handle `kill`

        # 2. Start background tasks
        self.connection_state.start_background_tasks()

        # 2b. Start metrics sampler
        if self._metrics_sampler is not None:
            self._metrics_sampler.start()
            print(f"[*] Metrics sampler started (interval={self.metrics_interval}s, "
                  f"file={self._metrics_csv_path})")

        # 2c. Start pending-store cleanup loop if applicable
        if self.pending_store is not None:
            self._pending_cleanup_stop = threading.Event()
            self._pending_cleanup_thread = threading.Thread(
                target=self._pending_cleanup_loop, daemon=True)
            self._pending_cleanup_thread.start()

        # 3. Setup server socket
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(LISTEN_BACKLOG)
            print(f"[*] Server listening on {self.host}:{self.port}")

            # Use a timeout on accept() so the loop can periodically
            # check the self.server_running flag.
            self.server_socket.settimeout(1.0)

            # 4. Main Server Loop
            while self.server_running:
                try:
                    # Wait for a connection
                    client_conn, client_addr = self.server_socket.accept()
                    # Spawn a new thread to handle this client
                    self._handle_client(client_conn, client_addr)

                except socket.timeout:
                    # This is expected. Timeout occurred, loop again to check
                    # self.server_running. It is also the only place the idle
                    # liveness fallback is evaluated.
                    self._check_idle_shutdown()
                    continue
                except OSError:
                    # This exception is expected when self.server_socket.close()
                    # is called by the shutdown handler.
                    if not self.server_running:
                        break  # Graceful shutdown initiated
                    else:
                        raise  # An unexpected socket error occurred

        except Exception as e:
            if self.server_running:  # Don't log if we shut down gracefully
                print(f"[!] An unexpected error occurred during server operation: {e}")
                self.attack_logger.critical(f"Server loop crashed: {e}", exc_info=True)
            # Record the failure regardless. Without this, a genuine crash falls
            # through to cleanup and is reported as a successful run with a
            # silently truncated CSV. Also covers bind()/listen() failures,
            # which raise inside this try but outside the accept loop.
            self._record_failure(EXIT_SERVER_FAILURE, f"server error: {type(e).__name__}: {e}")

        finally:
            # The accept loop may leave by an exception as well as by request_shutdown()
            # (and bind()/listen() may fail): close the listening socket on every path,
            # before the drain, as a normal shutdown already has. A second close is a
            # no-op. Mirrored from PoWServer.start() (f6e0fe9).
            self._close_listening_socket()
            # 5. Cleanup. Assigns self._exit_status; returns nothing.
            self._cleanup()

        return self._exit_status

    def _close_listening_socket(self) -> None:
        """Closes the listening socket; idempotent and silent (mirrored from
        PoWServer._close_listening_socket)."""
        with self.shutdown_lock:
            sock = self.server_socket
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _inc_server_metric(self, key: str) -> None:
        with self._server_metrics_lock:
            self._server_metrics[key] += 1

    def _mark_verdicts_failed_locked(self, reason: str, *, record_lost: bool) -> None:
        """Records verdict evidence loss. Caller holds _verdicts_jsonl_lock.

        The first reason wins and is never overwritten. Only prints -- never
        writes through the verdict writer."""
        if record_lost:
            self._verdicts_lost_records += 1
        if self._verdicts_failure_reason is None:
            self._verdicts_failure_reason = reason
            print(f"[!] verdict JSONL evidence lost: {reason}", file=sys.stderr)

    def _write_verdict_jsonl(self, record: dict) -> None:
        with self._verdicts_jsonl_lock:
            if self._verdicts_jsonl_closed or self._verdicts_jsonl_file is None:
                self._mark_verdicts_failed_locked(
                    "verdict write after writer closed", record_lost=True)
                return
            if self._verdicts_failure_reason is not None:
                # A failed writer may hold a partial line; appending more would
                # corrupt the file further. Count the record as lost instead.
                self._mark_verdicts_failed_locked(
                    self._verdicts_failure_reason, record_lost=True)
                return
            try:
                line = json.dumps(record, separators=(',', ':'))
                self._verdicts_jsonl_file.write(line + '\n')
                self._verdicts_jsonl_file.flush()
            except Exception as exc:
                self._mark_verdicts_failed_locked(
                    f"verdict write failed: {type(exc).__name__}: {exc}",
                    record_lost=True)

    def _close_verdict_writer(self) -> None:
        """Flushes, then closes, the verdict file exactly once. Later writes
        are refused and recorded as lost; a flush/close failure is recorded."""
        with self._verdicts_jsonl_lock:
            if self._verdicts_jsonl_closed:
                return
            self._verdicts_jsonl_closed = True
            f = self._verdicts_jsonl_file
            if f is None:
                return
            try:
                f.flush()
            except Exception as exc:
                self._mark_verdicts_failed_locked(
                    f"verdict flush failed: {type(exc).__name__}: {exc}",
                    record_lost=False)
            try:
                f.close()
            except Exception as exc:
                self._mark_verdicts_failed_locked(
                    f"verdict close failed: {type(exc).__name__}: {exc}",
                    record_lost=False)

    def verdict_evidence_status(self) -> Tuple[Optional[str], int]:
        """Returns (first verdict-loss reason or None, lost record count)."""
        with self._verdicts_jsonl_lock:
            return self._verdicts_failure_reason, self._verdicts_lost_records

    def _publish_run_local_verdicts(self) -> None:
        """Run-local mode: give the closed <final>.partial its final name, atomically
        and without overwriting (hard link, then unlink). When the server failed,
        evidence was lost or the drain did not complete, the partial file stays and
        nothing is published, so a validator sees an incomplete run. A publish failure
        is recorded as a verdict-evidence failure (exit status)."""
        final = getattr(self, "_verdicts_final_path", None)
        if final is None:
            return
        partial = self._verdicts_jsonl_path
        failure, _lost = self.verdict_evidence_status()
        if failure is not None or self._failure_status is not None \
                or not self._output_complete:
            print(f"[!] verdict evidence not published; partial file kept: {partial}")
            return
        try:
            fd = os.open(partial, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.link(partial, final)  # fails with EEXIST instead of overwriting
            except OSError as e:
                if e.errno == errno.EEXIST or os.path.lexists(final):
                    raise
                os.rename(partial, final)  # no hard links here; final checked absent
            else:
                os.unlink(partial)
            print(f"[*] Verdict evidence published: {final}")
        except OSError as e:
            with self._verdicts_jsonl_lock:
                self._mark_verdicts_failed_locked(
                    f"verdict publish failed: {type(e).__name__}: {e}", record_lost=False)

    def get_server_metrics_snapshot(self) -> dict[str, int]:
        with self._server_metrics_lock:
            return dict(self._server_metrics)

    def _collect_metrics_snapshot(self) -> dict:
        row: dict = {}
        # Pending store
        if self.pending_store is not None:
            ps = self.pending_store.get_metrics_snapshot()
            for k, v in ps.items():
                row[k] = v
        else:
            row["pending_current"] = 0
            row["pending_peak"] = 0
            row["pending_currently_verifying"] = 0
            row["pending_expired"] = 0
            row["pending_consumed"] = 0
            row["pending_capacity_rejections"] = 0
            row["pending_invalid_redemptions"] = 0
            row["pending_binding_rejections"] = 0
            row["pending_unknown_handle"] = 0
            row["pending_concurrent_rejections"] = 0
            row["pending_stuck_recoveries"] = 0

        # Stateless replay
        if self.selector_mode == SELECTOR_MODE_STATELESS and hasattr(self.vdf_selector, 'get_metrics_snapshot'):
            sm = self.vdf_selector.get_metrics_snapshot()
            # Keys as actually exposed by StatelessVDFSelector.get_metrics_snapshot.
            row["replay_current"] = sm.get("replay_cache_entries", 0)
            # The stateless selector exposes no peak counter; left as-is.
            row["replay_peak"] = sm.get("replay_peak", 0)
            row["replay_rejections"] = sm.get("reject_replay_total", 0)
            row["invalid_token_auth"] = sm.get("reject_bad_hmac_total", 0)
            row["stale_token"] = sm.get("reject_stale_epoch_total", 0)
            row["future_token"] = sm.get("reject_future_epoch_total", 0)
            row["policy_mismatch"] = sm.get("reject_wrong_policy_total", 0)
            row["binding_mismatch"] = sm.get("reject_wrong_binding_total", 0)
        else:
            for k in ("replay_current", "replay_peak", "replay_rejections",
                       "invalid_token_auth", "stale_token", "future_token",
                       "policy_mismatch", "binding_mismatch"):
                row[k] = 0

        # Handle-token mismatch from server metrics
        sm = self.get_server_metrics_snapshot()
        row["phase_b_handle_token_mismatch"] = sm.get("phase_b_handle_token_mismatch", 0)

        # Protocol accounting
        row["physical_connections"] = sm.get("connections_total", 0)
        row["phase_a_attempts"] = sm.get("phase_a_attempts", 0)
        row["phase_a_challenge_required"] = sm.get("phase_a_challenge_required", 0)
        row["phase_a_challenge_issued"] = sm.get("phase_a_challenge_issued", 0)
        row["phase_a_unchallenged_grants"] = sm.get("phase_a_unchallenged_grants", 0)
        row["phase_a_capacity_rejections"] = sm.get("phase_a_capacity_rejections", 0)
        row["phase_a_issue_send_failures"] = sm.get("phase_a_issue_send_failures", 0)
        row["phase_a_issue_ambiguous_delivery"] = sm.get("phase_a_issue_ambiguous_delivery", 0)
        row["phase_b_attempts"] = sm.get("phase_b_attempts", 0)
        row["phase_b_successes"] = sm.get("phase_b_successes", 0)
        row["phase_b_failures"] = sm.get("phase_b_failures", 0)

        # Completed connections
        with self.completed_connections_lock:
            row["completed_connections"] = self.completed_connections

        # Active handlers
        row["active_handlers"] = self._live_handler_count()

        # Confounder structures
        with self.connection_start_data_lock:
            row["start_list_len"] = len(self.connection_start_data_list)
        with self.connection_end_data_lock:
            row["end_list_len"] = len(self.connection_end_data_list)

        with self.connection_state._lock:
            row["rate_limiter_sources"] = len(self.connection_state._connection_tracker)
            row["escalation_sources"] = len(self.connection_state._escalation)

        return row

    def _allocate_connection_id(self) -> int:
        with self._connection_id_lock:
            cid = self._next_connection_id
            self._next_connection_id += 1
            return cid

    @staticmethod
    def _null_if_not(applicable: bool, value):
        return value if applicable else ""

    def _stream_start_record(self, entry: 'ConnectionStartLogEntry',
                             connection_id: int = -1,
                             connection_classification: str = "pending") -> None:
        if self._stream_start_csv is not None and self._stream_start_file is not None:
            log_time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(entry.timestamp))
            phase_a = (connection_classification == "phase_a")
            n = self._null_if_not
            with self._stream_write_lock:
                self._stream_start_csv.writerow([
                    STREAM_RECORD_SCHEMA_VERSION, connection_id,
                    entry.timestamp, log_time_str, entry.ip,
                    n(phase_a, entry.seq_num),
                    connection_classification,
                    n(phase_a, entry.suspicious),
                    n(phase_a, entry.escalation),
                    n(phase_a, entry.challenge_t),
                ])
                self._stream_start_file.flush()

    def _stream_end_record(self, entry: 'ConnectionEndLogEntry',
                           connection_id: int = -1,
                           connection_classification: str = "unclassified") -> None:
        if self._stream_end_csv is not None and self._stream_end_file is not None:
            log_time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(entry.timestamp))
            phase_a = (connection_classification == "phase_a")
            n = self._null_if_not
            with self._stream_write_lock:
                phase_b = (connection_classification == "phase_b")
                self._stream_end_csv.writerow([
                    STREAM_RECORD_SCHEMA_VERSION, connection_id,
                    entry.timestamp, log_time_str, entry.ip,
                    n(phase_a, entry.seq_num),
                    connection_classification,
                    entry.status,
                    n(phase_a, entry.suspicious),
                    n(phase_a, entry.escalation),
                    entry.calculation_duration,
                    n(phase_a or phase_b, entry.verification_duration),
                    n(phase_a, entry.challenge_t),
                    entry.active_count,
                    n(phase_a, entry.challenge_gen_duration),
                ])
                self._stream_end_file.flush()

    def _record_failure(self, status: int, reason: str) -> None:
        """
        Records a server-loop or initialization failure.

        Write-once: the first recorded failure wins and can never be overwritten,
        because this is the only writer of _failure_status and it is guarded by a
        None check. No other code path touches the field -- normal shutdown writes
        _termination_reason, the drain writes _output_complete, and completion
        writes _target_reached -- so the four outcome concepts cannot collide.

        Deliberately does NOT set _output_complete: a crash does not imply that
        records for already-accepted connections are missing. Only the drain
        timeout can establish that.
        """
        if self._failure_status is None:
            self._failure_status = status
            self._failure_reason = reason

    def request_shutdown(self, reason: str) -> None:
        """
        Single idempotent shutdown transition. Safe to call from any thread, from
        a signal handler, and concurrently -- only the first caller acts.
        """
        with self.shutdown_lock:
            if self._shutdown_requested:
                return
            self._shutdown_requested = True
            self._termination_reason = reason
            # Order is mandatory: closing the listening socket raises OSError in
            # the accept loop, which is treated as graceful *only* when
            # server_running is already False.
            self.server_running = False
            # Captured under the lock; closed outside it.
            sock = self.server_socket

        if sock:
            try:
                sock.close()
            except OSError as e:
                print(f"[!] Error closing server socket during shutdown: {e}")

        print(f"[*] Shutdown requested: {reason}")

    def note_connection_finished(self) -> None:
        """
        Records that one handled connection has finished, and triggers shutdown
        once the configured target is reached.

        The counter is always maintained; only the per-increment message and the
        shutdown request are gated on --shutdown-after. The count includes every
        inbound connection, not just simulator ones, which is why each increment
        is printed when a target is configured.
        """
        with self.activity_lock:
            self.last_activity_time = time.monotonic()

        with self.completed_connections_lock:
            self.completed_connections += 1
            count = self.completed_connections

        if self.shutdown_after is not None:
            print(f"[*] Completed connections: {count}/{self.shutdown_after}")
            if count >= self.shutdown_after:
                self._target_reached = True
                self.request_shutdown("completed connection target reached")

    def _live_handler_count(self) -> int:
        """Prunes finished handler threads and returns the number still alive."""
        with self.handler_threads_lock:
            self.handler_threads = [t for t in self.handler_threads if t.is_alive()]
            return len(self.handler_threads)

    def _pending_cleanup_loop(self) -> None:
        while not self._pending_cleanup_stop.is_set():
            if self._pending_cleanup_stop.wait(30.0):
                break
            if self.pending_store is not None:
                self.pending_store.cleanup()

    def _check_idle_shutdown(self) -> None:
        """
        Liveness fallback for a client that dies before reaching the server,
        which would otherwise leave the completion count below its target
        forever.

        Structurally incapable of interrupting VDF work: it acts only when zero
        handler threads are alive, so a handler that is computing, waiting,
        verifying, holding, recording, or closing always blocks it.
        """
        if self.idle_timeout is None:
            return

        with self.activity_lock:
            last_activity = self.last_activity_time

        if last_activity is None:
            return  # No connection handled yet.

        if time.monotonic() - last_activity < self.idle_timeout:
            self._idle_suppression_logged = False
            return

        live = self._live_handler_count()
        if live > 0:
            if not self._idle_suppression_logged:
                print(f"[*] Idle timeout elapsed but {live} handler(s) still active; "
                      f"shutdown suppressed.")
                self._idle_suppression_logged = True
            return

        self._idle_suppression_logged = False
        if self.server_running:
            self.request_shutdown("idle timeout with no active handlers")

    def _handle_client(self, conn: socket.socket, addr: Tuple[str, int]):
        """Increments active count and starts a new ClientHandler thread."""
        accepted_ts = time.time()
        accepted_ts_mono = time.monotonic()
        self._inc_server_metric("connections_total")
        with self.active_connection_lock:
            self.active_connection_count += 1

        with self.activity_lock:
            self.last_activity_time = accepted_ts_mono

        is_split = self.protocol_mode == PROTOCOL_MODE_SPLIT
        connection_id = self._allocate_connection_id()

        if is_split and self.record_lists == RECORD_LISTS_OFF:
            start_entry = ConnectionStartLogEntry(
                timestamp=accepted_ts,
                ip=addr[0],
                seq_num=0,
                suspicious=False,
                challenge_t=0,
                escalation=0,
            )
            self._stream_start_record(start_entry,
                                      connection_id=connection_id,
                                      connection_classification="pending")

        if is_split:
            handler = SplitHandler(conn, addr, self, connection_id)
        else:
            handler = ClientHandler(conn, addr, self, self.hold_time,
                                    connection_id=connection_id)
        thread = threading.Thread(target=handler.handle, daemon=True)

        # Register *before* start(): a handler that finishes immediately must
        # never be invisible to the drain.
        with self.handler_threads_lock:
            self.handler_threads = [t for t in self.handler_threads if t.is_alive()]
            self.handler_threads.append(thread)

        try:
            thread.start()
        except Exception as e:
            # The handler never ran, so nothing else will unwind this
            # connection: undo the registration and the accounting here.
            with self.handler_threads_lock:
                if thread in self.handler_threads:
                    self.handler_threads.remove(thread)
            try:
                conn.close()
            except OSError:
                pass
            with self.active_connection_lock:
                self.active_connection_count -= 1
            self._inc_server_metric("handler_start_failures_total")
            print(f"[!] Failed to start handler thread for {addr[0]}: {type(e).__name__}: {e}")
            self.attack_logger.error(
                f"Failed to start handler thread for {addr[0]}: {type(e).__name__}: {e}",
                exc_info=True)
            if self.record_lists == RECORD_LISTS_OFF:
                if not is_split:
                    start_entry = ConnectionStartLogEntry(
                        timestamp=accepted_ts,
                        ip=addr[0],
                        seq_num=0,
                        suspicious=False,
                        challenge_t=0,
                        escalation=0,
                    )
                    self._stream_start_record(start_entry,
                                              connection_id=connection_id,
                                              connection_classification="pending")
                end_entry = ConnectionEndLogEntry(
                    timestamp=time.time(),
                    ip=addr[0],
                    seq_num=0,
                    status="handler_start_failure",
                    calculation_duration=0,
                    verification_duration=0,
                    challenge_t=0,
                    active_count=0,
                    suspicious=False,
                    escalation=0,
                )
                self._stream_end_record(end_entry,
                                        connection_id=connection_id,
                                        connection_classification="handler_start_failure")
            self.note_connection_finished()

    def _shutdown_handler(self, signum, frame):
        """Handles SIGINT/SIGTERM for graceful shutdown."""
        print(f"\n[*] Signal {signal.strsignal(signum)} received. Server shutting down...")
        self.request_shutdown(f"signal {signal.strsignal(signum)}")

    def _cleanup(self):
        """Performs final cleanup: stops threads and writes all logs."""
        print("[*] Performing final cleanup...")

        # 0. Stop periodic sampling but DO NOT take final snapshot yet — drain first
        if self._metrics_sampler is not None:
            self._metrics_sampler.stop(final_snapshot=False)

        # 1. Stop background threads in ConnectionState
        self.connection_state.stop_background_tasks()
        if hasattr(self, '_pending_cleanup_stop'):
            self._pending_cleanup_stop.set()

        # 2. Drain live handler threads *before* reading either result list, so
        # that connections still finishing get their records written. One
        # aggregate deadline for all threads, not one per thread.
        with self.handler_threads_lock:
            self.handler_threads = [t for t in self.handler_threads if t.is_alive()]
            snapshot = list(self.handler_threads)

        if snapshot:
            print(f"[*] Draining {len(snapshot)} active handler thread(s) "
                  f"(timeout {self.drain_timeout}s)...")
        deadline = time.monotonic() + self.drain_timeout
        for t in snapshot:
            t.join(max(0.0, deadline - time.monotonic()))

        remaining = [t for t in snapshot if t.is_alive()]
        joined = len(snapshot) - len(remaining)
        self._drained = (joined, len(snapshot))
        print(f"[*] Drained {joined}/{len(snapshot)} handler threads.")
        if remaining:
            self._output_complete = False
            print(f"[!] WARNING: {len(remaining)} handler thread(s) did not finish within "
                  f"{self.drain_timeout}s. Connection end records for those connections are "
                  f"MISSING from the output files. Records already written are preserved; "
                  f"nothing has been reconstructed.")

        # 2b. Take the final metrics snapshot AFTER drain so counters are final
        if self._metrics_sampler is not None:
            self._metrics_sampler._write_one_sample(is_final=True)
            if self._metrics_sampler._file is not None:
                try:
                    self._metrics_sampler._file.flush()
                    self._metrics_sampler._file.close()
                except OSError:
                    pass
                self._metrics_sampler._file = None

        # 3. collected start log data *once*
        with self.connection_start_data_lock:
            start_data_to_file = self.connection_start_data_list

        # 4. Write the START data to its output files
        default_paths = resolve_log_paths(getattr(self, "_logs_dir", None))
        write_connection_start_sorted_csv(start_data_to_file, default_paths["conn_start_csv"])

        # 5. Sort the collected end log data *once*
        with self.connection_end_data_lock:
            # Sort by sequence number (primary) and timestamp (secondary)
            sorted_data = sorted(self.connection_end_data_list, key=lambda x: (x.seq_num, x.timestamp))

        # 6. Write the sorted END data to both output files
        write_sorted_connection_log(sorted_data, default_paths["conn_end_sorted_log"])
        write_connections_end_sorted_csv(sorted_data, default_paths["conn_end_sorted_csv"])

        # 6b. Flush and close the verdict JSONL *before* resolving the exit
        # status, so a loss (write, flush, close, or write-after-close) is
        # reflected in it. Recorded through the write-once _record_failure: an
        # earlier server failure keeps its reason; the loss is still printed.
        self._close_verdict_writer()
        self._publish_run_local_verdicts()
        verdict_failure, verdict_lost = self.verdict_evidence_status()
        if verdict_failure is not None:
            print(f"[!] ERROR: verdict evidence incomplete: {verdict_failure} "
                  f"(lost_records={verdict_lost})")
            self._record_failure(EXIT_SERVER_FAILURE,
                                 f"verdict evidence incomplete: {verdict_failure}")

        # 7. Resolve the exit status. First match wins:
        #      1. server-loop / initialization failure
        #      2. drain timeout with handlers still alive  -> lost records
        #      3. idle shutdown without reaching the target
        #      4. otherwise success
        if self._failure_status is not None:
            self._exit_status = self._failure_status
        elif not self._output_complete:
            self._exit_status = EXIT_DRAIN_TIMEOUT
        elif self._termination_reason == "idle timeout with no active handlers" \
                and not self._target_reached:
            self._exit_status = EXIT_IDLE_SHUTDOWN
        else:
            self._exit_status = EXIT_OK

        # 8. One unambiguous, machine-detectable final line. Reports four
        # independent concepts, so a single exit code never erases the others.
        with self.completed_connections_lock:
            completed = self.completed_connections
        expected = self.shutdown_after if self.shutdown_after is not None else "none"
        reason = self._termination_reason
        if self._failure_reason is not None:
            reason = self._failure_reason
        print(f"[*] TERMINATION reason={reason} "
              f"target_reached={self._target_reached} "
              f"completed={completed} expected={expected} "
              f"drained={self._drained[0]}/{self._drained[1]} "
              f"output={'complete' if self._output_complete else 'incomplete'} "
              f"failure={self._failure_status if self._failure_status is not None else 'none'} "
              f"exit={self._exit_status}")

        # 9. Close streaming CSV files
        for f in (self._stream_start_file, self._stream_end_file):
            if f is not None:
                try:
                    f.flush()
                    f.close()
                except OSError:
                    pass

        # 10. Shut down the logging system
        logging.shutdown()
        print("[*] Server shutdown complete.")


def _positive_int(value: str) -> int:
    """argparse type: accepts integers >= 1."""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}")
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"must be a positive integer, got {parsed}")
    return parsed


def _non_negative_int(value: str) -> int:
    """argparse type: accepts integers >= 0."""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected an integer, got {value!r}")
    if parsed < 0:
        raise argparse.ArgumentTypeError(f"must be zero or a positive integer, got {parsed}")
    return parsed


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="DoS Detection Server with a configurable VDF Logic Selector.")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Host IP to bind to.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Port to listen on.")
    parser.add_argument("--window", type=int, default=DEFAULT_TIME_WINDOW,
                        help="Time window (seconds) for rate limiting.")
    parser.add_argument("--max-conn", type=int, default=DEFAULT_MAX_CONN_PER_IP,
                        help="Max connections per IP in the window.")
    parser.add_argument(
        "--decay-interval", type=_positive_int, default=DEFAULT_DECAY_INTERVAL,
        help="Seconds between per-source escalation halvings. Independent of --window: "
             "the rate window is a policy parameter, this is how long a source is remembered."
    )
    parser.add_argument(
        "--escalation-ttl", type=_positive_int, default=DEFAULT_ESCALATION_TTL,
        help="Seconds a fully-decayed, silent source is kept before its state is "
             "garbage-collected. Must exceed the expected VDF evaluation latency."
    )
    parser.add_argument(
        "--max-tracked-sources", type=_positive_int, default=DEFAULT_MAX_TRACKED_SOURCES,
        help="Hard bound on the number of tracked sources; least-escalated, "
             "least-recently-seen sources are evicted first. Sources with an in-flight "
             "handler are never evicted."
    )
    parser.add_argument(
        "--sticky-flag", action="store_true",
        help="Keep a flagged source challenged until its escalation decays, instead of "
             "unflagging it on the first at-or-below-threshold request. Off by default: "
             "it changes when a source stops being challenged, which affects the false "
             "positive rate."
    )
    parser.add_argument(
        "--growth-model", default=DEFAULT_GROWTH_MODEL,
        choices=sorted(SUPPORTED_GROWTH_MODELS),
        help="The growth model for the VDF time parameter T for repeat offenders."
    )
    parser.add_argument(
        "--randomness",
        type=float,
        default=0.0,
        help="A factor α (0.0 <= α < 1.0) for randomizing T. E.g., 0.2 for ±20%% randomness."
    )
    parser.add_argument(
        "--hold-time",
        type=int,
        default=DEFAULT_HOLD_TIME,
        help="Time in seconds to keep a successful connection open before closing."
    )
    parser.add_argument(
        "--selector-mode",
        choices=[SELECTOR_MODE_STATEFUL, SELECTOR_MODE_STATELESS],
        default=DEFAULT_SELECTOR_MODE,
        help="VDF selector mode: stateful (per-IP tracking) or stateless (token-based)."
    )
    parser.add_argument(
        "--master-key-file",
        default=None,
        help="Path to a raw 32-byte master key file for stateless mode."
    )
    parser.add_argument(
        "--epoch-duration",
        type=int,
        default=DEFAULT_EPOCH_DURATION_SECONDS,
        help="Epoch duration in seconds for stateless token rotation."
    )
    parser.add_argument(
        "--scope-id",
        default=DEFAULT_SCOPE_ID,
        help="Scope identifier for stateless challenge isolation."
    )
    parser.add_argument(
        "--policy-version",
        type=int,
        default=DEFAULT_POLICY_VERSION,
        help="Policy version for stateless challenges."
    )
    parser.add_argument(
        "--parameter-version",
        type=int,
        default=DEFAULT_PARAMETER_VERSION,
        help="Parameter version for stateless challenges."
    )
    parser.add_argument(
        "--client-binding-strategy",
        choices=[
            CLIENT_BINDING_STRATEGY_IP_PREFIX,
            CLIENT_BINDING_STRATEGY_FULL_IP,
            CLIENT_BINDING_STRATEGY_NONE,
        ],
        default=DEFAULT_CLIENT_BINDING_STRATEGY,
        help="Client binding strategy for stateless challenges."
    )
    parser.add_argument(
        "--vdf-trace-file",
        default=None,
        help="Path to a dedicated VDF research trace file (DEBUG level). "
             "Records full intermediate values for thesis analysis. "
             "Falls back to VDF_TRACE_FILE env var if not specified. "
             "WARNING: Enables file I/O on the VDF hot path; "
             "do not use for clean timing benchmarks."
    )
    parser.add_argument(
        "--shutdown-after",
        type=_positive_int,
        default=None,
        help="Shut down automatically after this many connections have completed. "
             "Disabled by default. Counts every inbound connection."
    )
    parser.add_argument(
        "--idle-timeout",
        type=_positive_int,
        default=None,
        help="Liveness fallback: shut down after this many seconds with no new "
             "connections AND no active handlers. Never interrupts a running "
             "handler. Disabled by default. Must exceed the maximum expected "
             "inter-arrival gap; do not derive it from VDF computation time."
    )
    parser.add_argument(
        "--drain-timeout",
        type=_non_negative_int,
        default=DEFAULT_DRAIN_TIMEOUT,
        help=f"Seconds to wait, in aggregate, for active handlers to finish during "
             f"shutdown before writing output files (default: {DEFAULT_DRAIN_TIMEOUT})."
    )
    parser.add_argument(
        "--strict-exit",
        action="store_true",
        help="Propagate a non-zero exit status for idle shutdown (3), drain timeout (4), "
             "or server failure (1). Off by default, which always exits 0."
    )
    parser.add_argument(
        "--protocol-mode",
        choices=[PROTOCOL_MODE_INLINE, PROTOCOL_MODE_SPLIT],
        default=DEFAULT_PROTOCOL_MODE,
        help="Protocol mode: inline (default, single connection) or split "
             "(Phase A issue + Phase B redeem on separate connections)."
    )
    parser.add_argument(
        "--max-pending",
        type=_positive_int,
        default=DEFAULT_MAX_PENDING,
        help=f"Maximum outstanding pending challenges (stateful split mode). "
             f"Default: {DEFAULT_MAX_PENDING}."
    )
    parser.add_argument(
        "--pending-ttl",
        type=float,
        default=DEFAULT_PENDING_TTL,
        help=f"Pending challenge TTL in seconds. Default: {DEFAULT_PENDING_TTL}."
    )
    parser.add_argument(
        "--split-read-timeout",
        type=float,
        default=SPLIT_READ_TIMEOUT_DEFAULT,
        help=f"Read timeout for split protocol connections. Default: {SPLIT_READ_TIMEOUT_DEFAULT}."
    )
    parser.add_argument(
        "--verify-reservation-timeout",
        type=float,
        default=DEFAULT_VERIFY_RESERVATION_TIMEOUT,
        help=f"Timeout for stuck VERIFYING entries. Default: {DEFAULT_VERIFY_RESERVATION_TIMEOUT}."
    )
    parser.add_argument(
        "--base-t",
        type=_positive_int,
        default=None,
        help="Configure the base T for difficulty computation. "
             "With --growth-model constant, this is the exact issued T. "
             "With other models, it sets the initial base difficulty. "
             "Must be in [1, MAX_BASE_T] (50,000,000); above MAX_TIME_PARAMETER (5,000,000) "
             "only with --selector-mode stateless and --growth-model constant. "
             "Default: DEFAULT_INITIAL_BASE_T."
    )
    parser.add_argument(
        "--params-file",
        type=str,
        default=DEFAULT_PARAMS_FILE,
        help=f"Path to VDF parameter file (N, g). Default: {DEFAULT_PARAMS_FILE}. "
             "The VDF_PARAMS_FILE environment variable is not read; a value naming "
             "another file is refused."
    )
    parser.add_argument(
        "--metrics-interval",
        type=float,
        default=DEFAULT_METRICS_INTERVAL,
        help=f"Seconds between server_metrics.csv samples. 0 disables. "
             f"Default: {DEFAULT_METRICS_INTERVAL}."
    )
    parser.add_argument(
        "--record-lists",
        choices=[RECORD_LISTS_FULL, RECORD_LISTS_OFF],
        default=DEFAULT_RECORD_LISTS,
        help=f"Connection record storage: off (stream each record to CSV immediately; the "
             f"default) or full (in-memory lists)."
    )
    parser.add_argument(
        "--metrics-csv-path",
        type=str,
        default=None,
        help="Explicit path for server_metrics.csv. Default: logs/server_metrics.csv."
    )
    parser.add_argument(
        "--stream-start-csv-path",
        type=str,
        default=None,
        help="Explicit path for streamed start records CSV. "
             "Default: logs/connections_start.csv."
    )
    parser.add_argument(
        "--stream-end-csv-path",
        type=str,
        default=None,
        help="Explicit path for streamed end records CSV. "
             "Default: logs/connections_end_sorted.csv."
    )
    parser.add_argument(
        "--verdicts-jsonl-path",
        type=str,
        default=None,
        help="Explicit path for phase_b_verdicts.jsonl. "
             "Default: logs/phase_b_verdicts.jsonl."
    )
    parser.add_argument(
        "--run-id",
        type=str,
        default="",
        help="Run identifier for metrics and artifacts. Default: empty."
    )
    parser.add_argument(
        "--logs-dir",
        type=str,
        default=None,
        help="Directory for the three server logs and every default artifact path "
             "above (a run's own directory). Explicit --*-path flags still win. "
             "Default: logs/ in the repository."
    )
    parser.add_argument(
        "--verdict-evidence",
        choices=list(VERDICT_EVIDENCE_MODES),
        default=VERDICT_EVIDENCE_LEGACY,
        help="legacy (default): verdict rows as before, written to the final path. "
             "run-local: vdf-verdict v1 rows (run id, connection id, verification "
             "result, failure category, effective parameters, UTC time) streamed to "
             "<path>.partial and published under --verdicts-jsonl-path at a clean "
             "shutdown, never overwriting an existing file. Requires "
             "--verdicts-jsonl-path and --run-id."
    )
    parser.add_argument(
        "--verifier",
        choices=list(VDF_VERIFIERS),
        default="library",
        help="Proof verifier of the stateless selector, inline and split: library (default) "
             "or gmpy2 (the same equation, transcript and primality rule in GMP arithmetic; "
             "server only, needs gmpy2==2.2.1). The stateful selector verifies with the "
             "library only. The server refuses to start with gmpy2 under "
             "--selector-mode stateful or when gmpy2 cannot be imported."
    )
    return parser


# --- Main Execution ---
if __name__ == "__main__":
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.base_t is not None:
        try:
            check_base_t(args.base_t, selector_mode=args.selector_mode,
                         growth_model=args.growth_model)
        except ValueError as e:
            parser.error(f"--base-t: {e}")
    if args.logs_dir is not None and not args.logs_dir.strip():
        parser.error("--logs-dir must not be empty")
    if args.verdict_evidence == VERDICT_EVIDENCE_RUN_LOCAL:
        if not args.verdicts_jsonl_path:
            parser.error("--verdict-evidence run-local requires --verdicts-jsonl-path")
        if not args.run_id:
            parser.error("--verdict-evidence run-local requires a non-empty --run-id")
    params_conflict = params_env_conflict(args.params_file)
    if params_conflict is not None:
        parser.error(params_conflict)

    server = Server(args.host, args.port, args.window, args.max_conn,
                    args.growth_model, args.randomness, args.hold_time,
                    selector_mode=args.selector_mode,
                    protocol_mode=args.protocol_mode,
                    master_key_file=args.master_key_file,
                    epoch_duration=args.epoch_duration,
                    scope_id=args.scope_id,
                    policy_version=args.policy_version,
                    parameter_version=args.parameter_version,
                    client_binding_strategy=args.client_binding_strategy,
                    vdf_trace_file=args.vdf_trace_file,
                    shutdown_after=args.shutdown_after,
                    idle_timeout=args.idle_timeout,
                    drain_timeout=args.drain_timeout,
                    strict_exit=args.strict_exit,
                    decay_interval=args.decay_interval,
                    escalation_ttl=args.escalation_ttl,
                    max_tracked_sources=args.max_tracked_sources,
                    sticky_flag=args.sticky_flag,
                    max_pending=args.max_pending,
                    pending_ttl=args.pending_ttl,
                    split_read_timeout=args.split_read_timeout,
                    verify_reservation_timeout=args.verify_reservation_timeout,
                    params_file=args.params_file,
                    base_t=args.base_t,
                    metrics_interval=args.metrics_interval,
                    record_lists=args.record_lists,
                    metrics_csv_path=args.metrics_csv_path,
                    stream_start_csv_path=args.stream_start_csv_path,
                    stream_end_csv_path=args.stream_end_csv_path,
                    verdicts_jsonl_path=args.verdicts_jsonl_path,
                    run_id=args.run_id,
                    logs_dir=args.logs_dir,
                    verdict_evidence=args.verdict_evidence,
                    verifier=args.verifier)

    # --strict-exit governs only statuses resolved inside Server.start().
    # Pre-start failures (argparse errors, import failure, constructor failure,
    # SystemExit from initialization) never reach this line, so the flag cannot
    # mask them. Construction is deliberately not wrapped in a try.
    status = server.start()
    sys.exit(status if args.strict_exit else 0)
