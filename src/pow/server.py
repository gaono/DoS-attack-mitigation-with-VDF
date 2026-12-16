"""Standalone stateless PoW server (PoWServer / PoWSplitHandler) and CLI.

Not a subclass of the VDF ``Server``/``SplitHandler``: ``Server.__init__``
unconditionally builds a VDF selector, so a subclass cannot skip it. This
module mirrors only the neutral stateless-split lifecycle and reuses neutral
components by import. It never evaluates a VDF, never constructs a stateful
selector or pending store, and never solves a puzzle.
"""

import argparse
import csv
import json
import logging
import os
import pathlib
import signal
import socket
import sys
import threading
import time
from typing import List, Optional, Tuple

from src.vdf_selector import growth
from src.vdf_selector.growth import DEFAULT_INITIAL_BASE_T, MAX_TIME_PARAMETER

from src.dos.constants import (
    DEFAULT_CLIENT_BINDING_STRATEGY,
    DEFAULT_DECAY_INTERVAL,
    DEFAULT_DRAIN_TIMEOUT,
    DEFAULT_ESCALATION_TTL,
    DEFAULT_HOST,
    DEFAULT_MAX_CONN_PER_IP,
    DEFAULT_MAX_TRACKED_SOURCES,
    DEFAULT_POLICY_VERSION,
    DEFAULT_PORT,
    DEFAULT_SCOPE_ID,
    DEFAULT_TIME_WINDOW,
    SELECTOR_MODE_STATELESS,
)
from src.vdf_selector.constants import DEFAULT_EPOCH_DURATION_SECONDS
from src.dos.detection_server import (
    CONN_END_SORTED_CSV_FILENAME,
    CONN_START_CSV_FILENAME,
    ConnectionEndLogEntry,
    ConnectionStartLogEntry,
    ConnectionState,
    DEFAULT_RECORD_LISTS,
    EXIT_DRAIN_TIMEOUT,
    EXIT_IDLE_SHUTDOWN,
    EXIT_OK,
    EXIT_SERVER_FAILURE,
    LISTEN_BACKLOG,
    MAX_BASE_T,
    PHASE_B_REJECT_HANDLE_TOKEN_MISMATCH,
    PHASE_B_REJECT_MALFORMED,
    RECORD_LISTS_FULL,
    RECORD_LISTS_OFF,
    STREAM_RECORD_SCHEMA_VERSION,
    Server,
    check_base_t,
    load_master_key,
    max_t_for_base,
    resolve_log_paths,
    setup_logging,
)
from src.dos.metrics_sampler import DEFAULT_METRICS_INTERVAL, MetricsSampler
from src.dos.pending_store import compute_handle_digest
from src.dos.split_framing import (
    MAX_LINE,
    PHASE_B_TAG,
    SPLIT_READ_TIMEOUT_DEFAULT,
    VERDICT_INVALID,
    VERDICT_WELCOME,
    FramedReader,
    FramingError,
    parse_phase_a_request,
    read_framed_line,
)
from src.pow.backends import get_backend, parse_backend_options, record_backend_options
from src.pow.backends.base import (
    BackendLifecycleError,
    BackendOptionError,
    CalibrationError,
    UnknownBackendError,
    UnsupportedBackendError,
    ensure_json_safe,
)
from src.pow.backends import (
    ARCHIVED_ARTIFACT_DIRS,
    BACKEND_CLI_NAMES,
    BACKEND_DOCS_ROOTS,
    BACKEND_OUTPUT_ROOT_SLUGS,
    LEGACY_DOCS_ROOTS,
    POW_DOCS_ROOT,
    POW_RESULTS_ROOT,
)
from src.pow.calibration import load_calibration
from src.pow.framing import (
    build_pow_challenge_response,
    parse_phase_b_pow,
    validate_startup_framing_pow,
)
from src.pow.selector import StatelessPoWSelector

EXIT_CONFIGURATION_ERROR = 2

DEFAULT_POW_SELECTOR_METRICS_FILENAME = "pow_selector_metrics.json"

# Stream lifecycle record schema: the inherited neutral schema of the VDF
# server (detection_server.py, record_lists="off"), field for field. In the
# PoW arm the Challenge_T column carries the canonical work_param W (the same
# VDF-squaring-equivalent policy units, plan section 8).
STREAM_START_HEADER = [
    "schema_version", "connection_id", "Timestamp", "DateTime",
    "IP", "SeqNum", "connection_classification", "Suspicious",
    "Escalation", "Challenge_T",
]
STREAM_END_HEADER = [
    "schema_version", "connection_id", "Timestamp", "DateTime",
    "IP", "SeqNum", "connection_classification", "Status",
    "Suspicious", "Escalation", "CalculationDuration_sec",
    "VerificationDuration_sec", "Challenge_T", "ActiveNow",
    "ChallengeGenDuration_sec",
]


class PoWServerBindError(OSError):
    """The listening socket could not be bound: a pre-run configuration failure."""


# --- output-root guard (section 14.4) ----------------------------------------

FROZEN_OUTPUT_ROOTS = (
    "docs/asr-fpr", "docs/asr-fpr-pilot", "docs/mserver", "docs/calibration",
    "experiments/results/exp1-lclient-calibration-v3",
    "experiments/results/exp2-asr-fpr", "experiments/results/exp2-pilot",
    "experiments/results/exp3-mserver", "experiments/results/exp3-mserver_old",
)

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


class OutputRootRefused(ValueError):
    """A configuration failure: an output path lies under a refused root."""


def _both_forms(path: pathlib.Path):
    forms = set()
    try:
        forms.add(path.absolute())
    except (OSError, RuntimeError, ValueError):
        pass
    try:
        forms.add(path.resolve(strict=False))
    except (OSError, RuntimeError, ValueError):
        pass
    return forms


def _active_roots(active_backend_name, slugs, docs_roots):
    """``(parent, own root or None)`` per confined parent (rule 4), repository-relative."""
    slug = slugs.get(active_backend_name)
    return (("docs", docs_roots.get(active_backend_name)),
            (POW_RESULTS_ROOT, None if slug is None else f"{POW_RESULTS_ROOT}/{slug}"))


def refused_output_roots(active_backend_name: str, *, output_root_slugs=None, docs_roots=None):
    slugs = BACKEND_OUTPUT_ROOT_SLUGS if output_root_slugs is None else output_root_slugs
    docs_roots = BACKEND_DOCS_ROOTS if docs_roots is None else docs_roots
    roots = set()
    for rel in FROZEN_OUTPUT_ROOTS:
        roots.add((_REPO_ROOT / rel))
    # rule 1b: the pre-migration docs roots are refused for every backend
    for rel in LEGACY_DOCS_ROOTS:
        roots.add(_REPO_ROOT / rel)
    # rule 1c: the archived subfolders of every docs root (pre-migration records)
    # are refused for every backend, including the one that owns the root
    for rel in ARCHIVED_ARTIFACT_DIRS:
        roots.add(_REPO_ROOT / rel)
    active_slug = slugs.get(active_backend_name)
    active_docs = docs_roots.get(active_backend_name)
    # rule 2: every other registered backend's roots
    for name, slug in slugs.items():
        if name != active_backend_name:
            roots.add(_REPO_ROOT / POW_RESULTS_ROOT / slug)
    for name, rel in docs_roots.items():
        if name != active_backend_name:
            roots.add(_REPO_ROOT / rel)
    # rule 3: unregistered roots -- pow-* directories under docs/ and the
    # results root, and any directory under docs/POW/ -- other than the active one
    for parent_rel in ("docs", POW_RESULTS_ROOT):
        parent = _REPO_ROOT / parent_rel
        if parent.is_dir():
            for child in parent.iterdir():
                if child.name.startswith("pow-") and child.name != active_slug:
                    roots.add(child)
    pow_docs = _REPO_ROOT / POW_DOCS_ROOT
    if pow_docs.is_dir():
        for child in pow_docs.iterdir():
            if child.is_dir() and child != _REPO_ROOT / str(active_docs):
                roots.add(child)
    resolved = set()
    for r in roots:
        resolved |= _both_forms(r)
    # Deterministic order (F-15): callers iterate this tuple, so the root named
    # in a refusal never depends on set ordering.
    return tuple(sorted(resolved, key=str)), active_slug


def check_output_path(path, active_backend_name: str, *, output_root_slugs=None,
                      docs_roots=None) -> pathlib.Path:
    if path is None:
        raise OutputRootRefused("output path must not be None")
    s = os.fspath(path)
    if s == "" or "\x00" in s:
        raise OutputRootRefused("output path is empty or contains a NUL byte")
    slugs = BACKEND_OUTPUT_ROOT_SLUGS if output_root_slugs is None else output_root_slugs
    docs_roots = BACKEND_DOCS_ROOTS if docs_roots is None else docs_roots
    refused, _active_slug = refused_output_roots(active_backend_name, output_root_slugs=slugs,
                                                 docs_roots=docs_roots)
    try:
        candidate = pathlib.Path(s).expanduser()
    except (RuntimeError, ValueError) as exc:
        raise OutputRootRefused(f"invalid output path: {exc}") from exc
    cand_forms = sorted(_both_forms(candidate), key=str)
    if not cand_forms:
        raise OutputRootRefused("output path could not be resolved")

    def _under(child: pathlib.Path, parent: pathlib.Path) -> bool:
        if child == parent:
            return True
        return parent in child.parents

    for cform in cand_forms:
        for rform in refused:
            if _under(cform, rform):
                raise OutputRootRefused(f"output path {s!r} is under refused root {rform}")

    # rule 4: a path under docs/ is allowed only inside the active backend's
    # docs root, and a path under the results root only inside its results slug.
    for parent_rel, own_rel in _active_roots(active_backend_name, slugs, docs_roots):
        parent_forms = sorted(_both_forms(_REPO_ROOT / parent_rel), key=str)
        for cform in cand_forms:
            for pform in parent_forms:
                if _under(cform, pform) and cform != pform:
                    if own_rel is None:
                        raise OutputRootRefused(
                            f"no output root for backend {active_backend_name!r}")
                    # allowed own root (path-component comparison via _under)
                    allowed = _both_forms(_REPO_ROOT / own_rel)
                    if not any(_under(cform, a) for a in allowed):
                        raise OutputRootRefused(
                            f"output path {s!r} is under {parent_rel} but not the active "
                            f"backend root {own_rel!r}")
    # Deterministic return value: the fully resolved form when available.
    try:
        return candidate.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return cand_forms[0]


# --- server ------------------------------------------------------------------

class PoWServer:

    # Verdict evidence and failure recording are the VDF server's own methods,
    # bound here unchanged so both arms fail closed identically (e2791e4): open
    # failure is fatal; write, flush, close and write-after-close losses are
    # recorded under _verdicts_jsonl_lock and folded into the exit status.
    _mark_verdicts_failed_locked = Server._mark_verdicts_failed_locked
    _write_verdict_jsonl = Server._write_verdict_jsonl
    _close_verdict_writer = Server._close_verdict_writer
    verdict_evidence_status = Server.verdict_evidence_status
    _record_failure = Server._record_failure

    def __init__(self, backend, calibration, master_key, *,
                 host, port, window, max_conn, hold_time, decay_interval,
                 escalation_ttl, max_tracked_sources, sticky_flag,
                 growth_model, randomness_factor, min_work_param, max_work_param,
                 scope_id, epoch_duration, accepted_epoch_count, policy_version,
                 client_binding_strategy, replay_cache=None,
                 verdicts_jsonl_path=None, metrics_csv_path=None,
                 pow_selector_metrics_path=None,
                 record_lists=DEFAULT_RECORD_LISTS,
                 stream_start_csv_path=None, stream_end_csv_path=None,
                 metrics_interval=DEFAULT_METRICS_INTERVAL, run_id="",
                 logger, shutdown_after=None, idle_timeout=None,
                 drain_timeout=DEFAULT_DRAIN_TIMEOUT, strict_exit=False,
                 split_read_timeout=SPLIT_READ_TIMEOUT_DEFAULT,
                 time_fn=time.time, backend_options=None, logs_dir=None):
        self.host = host
        self.port = port
        self.hold_time = hold_time
        self.selector_mode = SELECTOR_MODE_STATELESS
        self.split_read_timeout = split_read_timeout
        self.client_binding_strategy = client_binding_strategy
        self.metrics_interval = metrics_interval
        self.run_id = run_id
        self.shutdown_after = shutdown_after
        self.idle_timeout = idle_timeout
        self.drain_timeout = drain_timeout
        self.strict_exit = strict_exit
        self.server_running = True
        self.server_socket = None
        self._backend = backend
        self._calibration = calibration
        if record_lists not in (RECORD_LISTS_FULL, RECORD_LISTS_OFF):
            raise ValueError(f"record_lists must be {RECORD_LISTS_FULL!r} or {RECORD_LISTS_OFF!r}")
        self.record_lists = record_lists
        # With logs_dir (a run's own directory) every default output lands there;
        # without it the defaults are unchanged. Explicit paths still win.
        self._logs_dir = logs_dir
        run_paths = resolve_log_paths(logs_dir) if logs_dir is not None else None
        self._stream_start_csv_path = stream_start_csv_path or (
            run_paths["conn_start_csv"] if run_paths else CONN_START_CSV_FILENAME)
        self._stream_end_csv_path = stream_end_csv_path or (
            run_paths["conn_end_sorted_csv"] if run_paths else CONN_END_SORTED_CSV_FILENAME)

        # The logger is required (plan section 14.7): the composition root
        # initialises logging exactly once and injects it; the server never
        # calls setup_logging() itself.
        if not isinstance(logger, logging.Logger):
            raise TypeError(f"logger must be logging.Logger, not {type(logger).__name__}")
        self.attack_logger = logger
        # Recorded form of the backend options the composition root used
        # (sorted keys, redacted secrets, no callables; plan section 14.6a).
        self._backend_options_recorded = record_backend_options(backend_options)

        self.selector = StatelessPoWSelector(
            backend, calibration, master_key, logger,
            min_work_param=min_work_param, max_work_param=max_work_param,
            scope_id=scope_id, epoch_duration=epoch_duration,
            accepted_epoch_count=accepted_epoch_count,
            policy_version=policy_version, time_fn=time_fn,
            replay_cache=replay_cache, growth_model=growth_model,
            randomness_factor=randomness_factor,
            client_binding_strategy=client_binding_strategy,
        )
        # No stateful selector, no pending store.
        self.pending_store = None
        self._framing_sizes = validate_startup_framing_pow(backend)

        self.connection_state = ConnectionState(
            window, max_conn, None, selector_mode=SELECTOR_MODE_STATELESS,
            decay_interval=decay_interval, escalation_ttl=escalation_ttl,
            max_tracked_sources=max_tracked_sources, sticky_flag=sticky_flag,
        )

        # cwd-relative logs/ without logs_dir, exactly as before
        self._outputs_dir = run_paths["logs_dir"] if run_paths else "logs"
        self._pow_selector_metrics_path = pow_selector_metrics_path or os.path.join(
            self._outputs_dir, DEFAULT_POW_SELECTOR_METRICS_FILENAME)
        self._verdicts_jsonl_path = verdicts_jsonl_path or os.path.join(
            self._outputs_dir, "phase_b_verdicts.jsonl")
        self._verdicts_jsonl_lock = threading.Lock()
        self._verdicts_jsonl_file = None
        # Verdict evidence state, guarded by _verdicts_jsonl_lock (as in Server).
        self._verdicts_jsonl_closed = False
        self._verdicts_failure_reason = None
        self._verdicts_lost_records = 0
        self._stream_start_file = None
        self._stream_end_file = None
        try:
            self._init_outputs_and_state(metrics_csv_path)
        except BaseException:
            # No file opened by this constructor may outlive a failed construction.
            self._close_output_files()
            raise

    def _init_outputs_and_state(self, metrics_csv_path):
        """Open the output files and build the remaining server state.

        Kept separate from ``__init__`` so that a failure after a file was
        opened closes every opened file before the exception propagates.
        """
        try:
            verdicts_dir = os.path.dirname(self._verdicts_jsonl_path)
            if verdicts_dir:
                os.makedirs(verdicts_dir, exist_ok=True)
            self._verdicts_jsonl_file = open(self._verdicts_jsonl_path, "w")
        except OSError as e:
            print(f"[!] FATAL: Could not open verdict JSONL at "
                  f"{self._verdicts_jsonl_path}: {e}", file=sys.stderr)
            sys.exit(1)

        self._metrics_csv_path = metrics_csv_path or os.path.join(
            self._outputs_dir, "server_metrics.csv")

        # server-handler counters (section 9.1a)
        self._server_metrics = {k: 0 for k in (
            "connections_total", "challenges_sent_total",
            "phase_a_attempts", "phase_a_challenge_required",
            "phase_a_challenge_issued", "phase_a_unchallenged_grants",
            "phase_a_capacity_rejections", "phase_a_issue_send_failures",
            "phase_a_issue_ambiguous_delivery",
            "phase_b_attempts", "phase_b_successes", "phase_b_failures",
            "phase_b_handle_token_mismatch", "phase_b_parse_failures",
            "phase_b_selector_calls", "phase_b_verdict_send_failures",
            "verdict_metrics_serialization_errors_total",
            "stream_record_write_failures", "handler_start_failures_total",
        )}
        self._server_metrics_lock = threading.Lock()

        self.active_connection_count = 0
        self.active_connection_lock = threading.Lock()
        self.completed_connections = 0
        self.completed_connections_lock = threading.Lock()
        self.handler_threads = []
        self.handler_threads_lock = threading.Lock()
        self.last_activity_time = None
        self.activity_lock = threading.Lock()
        self._idle_suppression_logged = False
        self.shutdown_lock = threading.RLock()
        self._shutdown_requested = False
        self._termination_reason = "normal exit"
        self._target_reached = False
        self._output_complete = True
        self._failure_status = None
        self._failure_reason = None
        self._drained = (0, 0)
        self._exit_status = EXIT_OK
        self._next_connection_id = 0
        self._connection_id_lock = threading.Lock()

        # --- connection lifecycle records (mirrors Server: stream in "off"
        # mode, in-memory lists written sorted at cleanup in "full" mode) ---
        self._stream_write_lock = threading.Lock()
        self.connection_start_data_list: List[ConnectionStartLogEntry] = []
        self.connection_start_data_lock = threading.Lock()
        self.connection_end_data_list: List[ConnectionEndLogEntry] = []
        self.connection_end_data_lock = threading.Lock()
        self._start_record_ids: List[int] = []
        self._end_record_meta: List[Tuple[int, str]] = []
        self._stream_start_file = None
        self._stream_start_csv = None
        self._stream_end_file = None
        self._stream_end_csv = None
        if self.record_lists == RECORD_LISTS_OFF:
            try:
                self._stream_start_file = open(self._stream_start_csv_path, "w", newline="")
                self._stream_start_csv = csv.writer(self._stream_start_file)
                self._stream_start_csv.writerow(STREAM_START_HEADER)
                self._stream_start_file.flush()
                self._stream_end_file = open(self._stream_end_csv_path, "w", newline="")
                self._stream_end_csv = csv.writer(self._stream_end_file)
                self._stream_end_csv.writerow(STREAM_END_HEADER)
                self._stream_end_file.flush()
            except OSError:
                self._close_output_files()
                raise

        self._metrics_sampler = None
        if self.metrics_interval > 0:
            self._metrics_sampler = MetricsSampler(
                csv_path=self._metrics_csv_path, interval=self.metrics_interval,
                snapshot_fn=self._collect_metrics_snapshot, run_id=self.run_id)

    # -- connection lifecycle records -------------------------------------------

    def _allocate_connection_id(self) -> int:
        with self._connection_id_lock:
            cid = self._next_connection_id
            self._next_connection_id += 1
            return cid

    @staticmethod
    def _null_if_not(applicable: bool, value):
        return value if applicable else ""

    @staticmethod
    def _start_row(entry, connection_id, connection_classification):
        log_time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(entry.timestamp))
        phase_a = (connection_classification == "phase_a")
        n = PoWServer._null_if_not
        return [
            STREAM_RECORD_SCHEMA_VERSION, connection_id,
            entry.timestamp, log_time_str, entry.ip,
            n(phase_a, entry.seq_num),
            connection_classification,
            n(phase_a, entry.suspicious),
            n(phase_a, entry.escalation),
            n(phase_a, entry.challenge_t),
        ]

    @staticmethod
    def _end_row(entry, connection_id, connection_classification):
        log_time_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(entry.timestamp))
        phase_a = (connection_classification == "phase_a")
        phase_b = (connection_classification == "phase_b")
        n = PoWServer._null_if_not
        return [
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
        ]

    def _record_start(self, entry, connection_id, connection_classification):
        """Stream ("off") or buffer ("full") one connection-start record."""
        if self.record_lists == RECORD_LISTS_OFF:
            if self._stream_start_csv is None:
                return
            row = self._start_row(entry, connection_id, connection_classification)
            try:
                with self._stream_write_lock:
                    self._stream_start_csv.writerow(row)
                    self._stream_start_file.flush()
            except (OSError, ValueError) as exc:
                self._inc_server_metric("stream_record_write_failures")
                self.attack_logger.error(
                    f"stream start record write failed: {type(exc).__name__}: {exc}")
        else:
            with self.connection_start_data_lock:
                self.connection_start_data_list.append(entry)
                self._start_record_ids.append(connection_id)

    def _record_end(self, entry, connection_id, connection_classification):
        """Stream ("off") or buffer ("full") one connection-end record."""
        if self.record_lists == RECORD_LISTS_OFF:
            if self._stream_end_csv is None:
                return
            row = self._end_row(entry, connection_id, connection_classification)
            try:
                with self._stream_write_lock:
                    self._stream_end_csv.writerow(row)
                    self._stream_end_file.flush()
            except (OSError, ValueError) as exc:
                self._inc_server_metric("stream_record_write_failures")
                self.attack_logger.error(
                    f"stream end record write failed: {type(exc).__name__}: {exc}")
        else:
            with self.connection_end_data_lock:
                self.connection_end_data_list.append(entry)
                self._end_record_meta.append((connection_id, connection_classification))

    def _write_full_record_lists(self):
        """"full" mode: write the buffered records, sorted by timestamp, with the
        same schema as the streamed files."""
        with self.connection_start_data_lock:
            starts = list(zip(self.connection_start_data_list, self._start_record_ids))
        with self.connection_end_data_lock:
            ends = list(zip(self.connection_end_data_list, self._end_record_meta))
        starts.sort(key=lambda t: (t[0].timestamp, t[1]))
        ends.sort(key=lambda t: (t[0].timestamp, t[1][0]))
        for path, header, rows in (
            (self._stream_start_csv_path, STREAM_START_HEADER,
             [self._start_row(e, cid, "pending") for e, cid in starts]),
            (self._stream_end_csv_path, STREAM_END_HEADER,
             [self._end_row(e, cid, cls) for e, (cid, cls) in ends]),
        ):
            try:
                with open(path, "w", newline="") as fh:
                    w = csv.writer(fh)
                    w.writerow(header)
                    w.writerows(rows)
            except OSError as exc:
                self._inc_server_metric("stream_record_write_failures")
                print(f"[!] Could not write connection records to {path}: {exc}", file=sys.stderr)

    def _close_output_files(self):
        self._close_verdict_writer()  # idempotent; _cleanup has normally closed it already
        for attr in ("_stream_start_file", "_stream_end_file"):
            f = getattr(self, attr, None)
            if f is not None:
                try:
                    f.flush()
                except (OSError, ValueError):
                    pass
                try:
                    f.close()
                except (OSError, ValueError):
                    pass

    # -- metrics -------------------------------------------------------------

    def _inc_server_metric(self, key):
        with self._server_metrics_lock:
            self._server_metrics[key] += 1

    def get_server_metrics_snapshot(self):
        with self._server_metrics_lock:
            return dict(self._server_metrics)

    def _collect_metrics_snapshot(self):
        row = {}
        for k in ("pending_current", "pending_peak", "pending_currently_verifying",
                  "pending_expired", "pending_consumed", "pending_capacity_rejections",
                  "pending_invalid_redemptions", "pending_binding_rejections",
                  "pending_unknown_handle", "pending_concurrent_rejections",
                  "pending_stuck_recoveries"):
            row[k] = 0
        sm_sel = self.selector.get_metrics_snapshot()
        # clean -> CSV compatibility mapping (section 9.1)
        row["replay_current"] = sm_sel.get("replay_cache_entries", 0)
        row["replay_peak"] = 0
        row["replay_rejections"] = (sm_sel.get("reject_replay_total", 0)
                                    + sm_sel.get("reject_consumed_race_total", 0))
        row["invalid_token_auth"] = sm_sel.get("reject_bad_hmac_total", 0)
        row["stale_token"] = sm_sel.get("reject_stale_epoch_total", 0)
        row["future_token"] = sm_sel.get("reject_future_epoch_total", 0)
        row["policy_mismatch"] = sm_sel.get("reject_wrong_policy_total", 0)
        row["binding_mismatch"] = sm_sel.get("reject_wrong_binding_total", 0)
        sm = self.get_server_metrics_snapshot()
        row["phase_b_handle_token_mismatch"] = sm.get("phase_b_handle_token_mismatch", 0)
        row["physical_connections"] = sm.get("connections_total", 0)
        for k in ("phase_a_attempts", "phase_a_challenge_required",
                  "phase_a_challenge_issued", "phase_a_unchallenged_grants",
                  "phase_a_capacity_rejections", "phase_a_issue_send_failures",
                  "phase_a_issue_ambiguous_delivery", "phase_b_attempts",
                  "phase_b_successes", "phase_b_failures"):
            row[k] = sm.get(k, 0)
        with self.completed_connections_lock:
            row["completed_connections"] = self.completed_connections
        row["active_handlers"] = self._live_handler_count()
        with self.connection_start_data_lock:
            row["start_list_len"] = len(self.connection_start_data_list)
        with self.connection_end_data_lock:
            row["end_list_len"] = len(self.connection_end_data_list)
        with self.connection_state._lock:
            row["rate_limiter_sources"] = len(self.connection_state._connection_tracker)
            row["escalation_sources"] = len(self.connection_state._escalation)
        return row

    def _pow_selector_metrics(self):
        snap = self.selector.get_metrics_snapshot()
        snap.update(self.get_server_metrics_snapshot())
        # lifecycle_summary() must return a JSON-safe dict (plan section 7.1); a
        # violation is an implementation defect: logged at ERROR and replaced by
        # the approved fallback carrying only the exception class name (never
        # the message, which may embed the offending value).
        try:
            summary = self._backend.lifecycle_summary()
            ensure_json_safe(summary, where="lifecycle_summary")
        except Exception as exc:
            self.attack_logger.error(
                "backend lifecycle_summary is not JSON-safe: %s", type(exc).__name__)
            summary = {"error_class": "lifecycle_summary_not_json_safe",
                       "exception": type(exc).__name__}
        snap["backend_lifecycle"] = summary
        snap["backend_options"] = dict(self._backend_options_recorded)
        return snap

    # -- lifecycle -----------------------------------------------------------

    def _live_handler_count(self):
        with self.handler_threads_lock:
            self.handler_threads = [t for t in self.handler_threads if t.is_alive()]
            return len(self.handler_threads)

    def request_shutdown(self, reason):
        with self.shutdown_lock:
            if self._shutdown_requested:
                return
            self._shutdown_requested = True
            self._termination_reason = reason
            self.server_running = False
            sock = self.server_socket
        if sock:
            try:
                sock.close()
            except OSError:
                pass
        print(f"[*] Shutdown requested: {reason}")

    def note_connection_finished(self):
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

    def _check_idle_shutdown(self):
        if self.idle_timeout is None:
            return
        with self.activity_lock:
            last = self.last_activity_time
        if last is None:
            return
        if time.monotonic() - last < self.idle_timeout:
            self._idle_suppression_logged = False
            return
        if self._live_handler_count() > 0:
            return
        if self.server_running:
            self.request_shutdown("idle timeout with no active handlers")

    def _shutdown_handler(self, signum, frame):
        print(f"\n[*] Signal {signal.strsignal(signum)} received. Server shutting down...")
        self.request_shutdown(f"signal {signal.strsignal(signum)}")

    def _handle_client(self, conn, addr):
        accepted_ts = time.time()
        self._inc_server_metric("connections_total")
        with self.active_connection_lock:
            self.active_connection_count += 1
        with self.activity_lock:
            self.last_activity_time = time.monotonic()
        connection_id = self._allocate_connection_id()
        # One "pending" start record per accepted connection (mirrors Server).
        self._record_start(
            ConnectionStartLogEntry(timestamp=accepted_ts, ip=addr[0], seq_num=0,
                                    suspicious=False, challenge_t=0, escalation=0),
            connection_id, "pending")
        handler = PoWSplitHandler(conn, addr, self, connection_id)
        thread = threading.Thread(target=handler.handle, daemon=True)
        with self.handler_threads_lock:
            self.handler_threads = [t for t in self.handler_threads if t.is_alive()]
            self.handler_threads.append(thread)
        try:
            thread.start()
        except Exception as e:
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
            print(f"[!] Failed to start handler for {addr[0]}: {e}")
            self._record_end(
                ConnectionEndLogEntry(timestamp=time.time(), ip=addr[0], seq_num=0,
                                      status="handler_start_failure", calculation_duration=0,
                                      verification_duration=0, challenge_t=0, active_count=0,
                                      suspicious=False, escalation=0),
                connection_id, "handler_start_failure")
            self.note_connection_finished()

    def _bind(self):
        """Bind and listen. A failure here is a pre-run configuration failure
        (PoWServerBindError); every output file is closed and no background
        thread has been started."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.host, self.port))
            sock.listen(LISTEN_BACKLOG)  # the detection server's backlog (A25-13)
        except OSError as exc:
            try:
                sock.close()
            except OSError:
                pass
            self.server_socket = None
            self._close_output_files()
            self.server_running = False
            raise PoWServerBindError(
                f"cannot bind {self.host}:{self.port}: {type(exc).__name__}: {exc}") from exc
        self.server_socket = sock
        self.port = sock.getsockname()[1]

    def start(self):
        try:
            signal.signal(signal.SIGINT, self._shutdown_handler)
            signal.signal(signal.SIGTERM, self._shutdown_handler)
        except ValueError:
            pass  # not on the main thread (in-process tests)
        self._bind()  # raises PoWServerBindError before any background task starts
        self.connection_state.start_background_tasks()
        if self._metrics_sampler is not None:
            self._metrics_sampler.start()
        try:
            print(f"[*] Server listening on {self.host}:{self.port}")
            self.server_socket.settimeout(1.0)
            while self.server_running:
                try:
                    conn, addr = self.server_socket.accept()
                    self._handle_client(conn, addr)
                except socket.timeout:
                    self._check_idle_shutdown()
                    continue
                except OSError:
                    if not self.server_running:
                        break
                    raise
        except Exception as e:
            if self.server_running:
                print(f"[!] Server loop error: {e}")
            self._record_failure(EXIT_SERVER_FAILURE, f"server error: {type(e).__name__}: {e}")
        finally:
            # The accept loop may leave by an exception as well as by request_shutdown();
            # the listening socket is closed on every path (a second close is a no-op).
            self._close_listening_socket()
            self._cleanup()
        return self._exit_status

    def _close_listening_socket(self):
        with self.shutdown_lock:
            sock = self.server_socket
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _cleanup(self):
        print("[*] Performing final cleanup...")
        if self._metrics_sampler is not None:
            self._metrics_sampler.stop(final_snapshot=False)
        self.connection_state.stop_background_tasks()
        with self.handler_threads_lock:
            self.handler_threads = [t for t in self.handler_threads if t.is_alive()]
            snapshot = list(self.handler_threads)
        deadline = time.monotonic() + self.drain_timeout
        for t in snapshot:
            t.join(max(0.0, deadline - time.monotonic()))
        remaining = [t for t in snapshot if t.is_alive()]
        joined = len(snapshot) - len(remaining)
        self._drained = (joined, len(snapshot))
        if remaining:
            self._output_complete = False
        if self._metrics_sampler is not None:
            self._metrics_sampler._write_one_sample(is_final=True)
            self._metrics_sampler.close()
        if self.record_lists == RECORD_LISTS_FULL:
            self._write_full_record_lists()
        # write pow_selector_metrics.json
        try:
            parent = os.path.dirname(self._pow_selector_metrics_path)
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)
            with open(self._pow_selector_metrics_path, "w") as fh:
                json.dump(self._pow_selector_metrics(), fh, separators=(",", ":"))
        except OSError as e:
            print(f"[!] Could not write pow_selector_metrics.json: {e}", file=sys.stderr)

        # Flush and close the verdict JSONL *before* resolving the exit status,
        # so a loss is reflected in it (mirrors Server._cleanup step 6b).
        self._close_verdict_writer()
        verdict_failure, verdict_lost = self.verdict_evidence_status()
        if verdict_failure is not None:
            print(f"[!] ERROR: verdict evidence incomplete: {verdict_failure} "
                  f"(lost_records={verdict_lost})")
            self._record_failure(EXIT_SERVER_FAILURE,
                                 f"verdict evidence incomplete: {verdict_failure}")

        if self._failure_status is not None:
            self._exit_status = self._failure_status
        elif not self._output_complete:
            self._exit_status = EXIT_DRAIN_TIMEOUT
        elif (self._termination_reason == "idle timeout with no active handlers"
              and not self._target_reached):
            self._exit_status = EXIT_IDLE_SHUTDOWN
        else:
            self._exit_status = EXIT_OK

        with self.completed_connections_lock:
            completed = self.completed_connections
        reason = self._failure_reason or self._termination_reason
        print(f"[*] TERMINATION reason={reason} target_reached={self._target_reached} "
              f"completed={completed} drained={self._drained[0]}/{self._drained[1]} "
              f"output={'complete' if self._output_complete else 'incomplete'} "
              f"exit={self._exit_status}")
        self._close_output_files()
        print("[*] Server shutdown complete.")


class PoWSplitHandler:

    def __init__(self, conn, addr, server, connection_id=-1):
        self.conn = conn
        self.reader = FramedReader(conn)    # F-02 (stage 6): the connection's buffered reader
        self.ip_address = addr[0]
        self.server = server
        self.connection_id = connection_id
        self.start_time = time.time()
        self._handler_registered = False
        self._verification_duration = 0.0
        self._challenge_gen_duration = 0.0

    def handle(self):
        active_slot_released = False
        final_classification = "unclassified"
        conn_num = 0
        needs_challenge = False
        work_param = 0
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
                (conn_num, needs_challenge, work_param, escalation,
                 final_status) = self._handle_phase_a()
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
                if "EOF" in str(e):
                    final_classification = "eof_before_frame"
                else:
                    final_classification = "framing_error"
            self.server.attack_logger.debug(f"Framing error from {self.ip_address}: {e}")
        except Exception as e:
            self.server.attack_logger.error(
                f"Error in PoW handler for {self.ip_address}: {e}", exc_info=True)
        finally:
            release_active_slot()
            if self._handler_registered:
                self._handler_registered = False
                self.server.connection_state.note_handler_finished(self.ip_address)
            end_time = time.time()
            is_phase_a = (final_classification == "phase_a")
            self.server._record_end(
                ConnectionEndLogEntry(
                    timestamp=end_time,
                    ip=self.ip_address,
                    seq_num=conn_num if is_phase_a else 0,
                    status=final_status,
                    calculation_duration=end_time - self.start_time,
                    verification_duration=self._verification_duration,
                    challenge_t=work_param if is_phase_a else 0,
                    active_count=0,
                    suspicious=needs_challenge if is_phase_a else False,
                    escalation=escalation if is_phase_a else 0,
                    challenge_gen_duration=self._challenge_gen_duration,
                ),
                self.connection_id, final_classification)
            try:
                self.conn.close()
            except OSError:
                pass
            try:
                self.server.note_connection_finished()
            except Exception as e:
                print(f"[!] note_connection_finished failed: {e}")

    def _handle_phase_a(self):
        """Returns (conn_num, needs_challenge, work_param, escalation, status)."""
        self.server._inc_server_metric("phase_a_attempts")
        (conn_num, needs_challenge, is_first, conn_count,
         escalation) = self.server.connection_state.check_rate(self.ip_address)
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
        gen_start = time.perf_counter()
        try:
            issue = self.server.selector.issue_challenge(self.ip_address, escalation)
        except Exception as e:
            self._challenge_gen_duration = time.perf_counter() - gen_start
            self.server.attack_logger.error(f"issue_challenge failed: {e}")
            try:
                self.conn.sendall(VERDICT_INVALID)
            except OSError:
                pass
            return conn_num, True, 0, escalation, "Issue Failed"
        self._challenge_gen_duration = time.perf_counter() - gen_start
        handle_digest = compute_handle_digest(issue.token_b64)
        self.server.attack_logger.info(
            f"Phase A issued: handle_digest={handle_digest} work_param={issue.work_param} "
            f"backend={issue.backend} calibration={issue.calibration_id} "
            f"ip={self.ip_address} escalation={escalation}")
        try:
            self.conn.sendall(issue.challenge_bytes)
            self.server._inc_server_metric("challenges_sent_total")
            self.server._inc_server_metric("phase_a_challenge_issued")
        except OSError:
            self.server._inc_server_metric("phase_a_issue_send_failures")
            return conn_num, True, issue.work_param, escalation, "Send Failed"
        return conn_num, True, issue.work_param, escalation, "Challenged"

    def _write_phase_b_rejection(self, reason, handle_digest=None):
        """Verdict row for a Phase B attempt rejected before verification.

        The keys and values of SplitHandler._write_phase_b_rejection (6152ecf),
        plus the pow-verdict v1 keys; everything request-derived is null because
        nothing was verified. Never carries the raw handle or token."""
        self.server._write_verdict_jsonl({
            "schema_family": "pow-verdict", "schema_version": 1,
            "ts": time.time(), "handle_digest": handle_digest,
            "result": "invalid", "verify_duration_ms": None,
            "T": None, "escalation": None, "ip": self.ip_address,
            "selector_mode": self.server.selector_mode, "backend": self.server._backend.name,
            "work_param": None, "reason": reason,
            "calibration_id": None, "backend_verify_ms": None, "backend_metrics": {},
        })

    def _handle_phase_b(self, data):
        self.server._inc_server_metric("phase_b_attempts")
        parsed = parse_phase_b_pow(data)
        if parsed is None:
            self.server._inc_server_metric("phase_b_parse_failures")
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
        redemption = (parsed["token"] + "," + parsed["solution_b64"]).encode("ascii")

        self.server._inc_server_metric("phase_b_selector_calls")
        try:
            outcome = self.server.selector.verify_challenge(redemption, self.ip_address)
        except Exception as exc:
            # Last-resort boundary: the selector's own boundary should make this
            # unreachable; a defect here must still end in one verdict and one
            # failure count, with the handler thread alive.
            self.server.attack_logger.error(
                f"verify_challenge raised {type(exc).__name__}: handle_digest={handle_digest}",
                exc_info=True)
            self.server._inc_server_metric("phase_b_failures")
            try:
                self.conn.sendall(VERDICT_INVALID)
            except OSError:
                self.server._inc_server_metric("phase_b_verdict_send_failures")
            return
        self._verification_duration = outcome.elapsed_s

        self.server.attack_logger.info(
            f"Phase B verdict: handle_digest={handle_digest} "
            f"result={'valid' if outcome.accepted else 'invalid'} reason={outcome.reason} "
            f"work_param={outcome.work_param} ip={self.ip_address}")

        metrics = dict(outcome.backend_metrics)
        try:
            ensure_json_safe(metrics, where="verdict.backend_metrics")
        except TypeError as exc:
            self.server._inc_server_metric("verdict_metrics_serialization_errors_total")
            self.server.attack_logger.error(
                f"verdict backend_metrics not JSON-safe: handle_digest={handle_digest} {exc}")
            metrics = {"error_class": "metrics_not_json_safe", "exception": type(exc).__name__}

        self.server._write_verdict_jsonl({
            "schema_family": "pow-verdict", "schema_version": 1,
            "ts": time.time(), "handle_digest": handle_digest,
            "result": "valid" if outcome.accepted else "invalid",
            "verify_duration_ms": round(outcome.elapsed_s * 1000, 3),
            "T": None, "escalation": None, "ip": self.ip_address,
            "selector_mode": "stateless", "backend": outcome.backend,
            "work_param": outcome.work_param, "reason": outcome.reason,
            "calibration_id": outcome.calibration_id,
            "backend_verify_ms": (round(outcome.backend_verify_s * 1000, 3)
                                  if outcome.backend_verify_s is not None else None),
            "backend_metrics": metrics,
        })
        # Same semantics as the VDF server: phase_b_successes / phase_b_failures
        # count the classified outcome before delivery, so a failed send never
        # erases it. The failed send is additionally counted, as a transport
        # event only, in the PoW-only phase_b_verdict_send_failures.
        self.server._inc_server_metric(
            "phase_b_successes" if outcome.accepted else "phase_b_failures")
        try:
            self.conn.sendall(VERDICT_WELCOME if outcome.accepted else VERDICT_INVALID)
        except OSError:
            self.server._inc_server_metric("phase_b_verdict_send_failures")


# --- CLI ---------------------------------------------------------------------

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


def build_pow_arg_parser():
    p = argparse.ArgumentParser(description="Stateless PoW detection server.")
    p.add_argument("--backend", choices=BACKEND_CLI_NAMES, required=True)
    p.add_argument("--calibration-file", required=True)
    p.add_argument("--allow-test-calibration", action="store_true", default=False)
    p.add_argument("--backend-option", action="append", default=[], metavar="KEY=VALUE")
    p.add_argument("--host", default=DEFAULT_HOST)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--window", type=int, default=DEFAULT_TIME_WINDOW)
    p.add_argument("--max-conn", type=int, default=DEFAULT_MAX_CONN_PER_IP)
    p.add_argument("--growth-model", choices=sorted(growth.SUPPORTED_GROWTH_MODELS),
                   default=growth.DEFAULT_GROWTH_MODEL)
    p.add_argument("--randomness", type=float, default=0.0)
    p.add_argument("--hold-time", type=float, default=0.0)
    p.add_argument("--decay-interval", type=int, default=DEFAULT_DECAY_INTERVAL)
    p.add_argument("--escalation-ttl", type=int, default=DEFAULT_ESCALATION_TTL)
    p.add_argument("--max-tracked-sources", type=int, default=DEFAULT_MAX_TRACKED_SOURCES)
    p.add_argument("--sticky-flag", action="store_true", default=False)
    p.add_argument("--epoch-duration", type=int, default=DEFAULT_EPOCH_DURATION_SECONDS)
    p.add_argument("--scope-id", default=DEFAULT_SCOPE_ID)
    p.add_argument("--policy-version", type=int, default=DEFAULT_POLICY_VERSION)
    p.add_argument("--client-binding-strategy", default=DEFAULT_CLIENT_BINDING_STRATEGY)
    p.add_argument("--base-t", type=int, default=None)
    p.add_argument("--master-key-file", default=None)
    p.add_argument("--metrics-interval", type=float, default=DEFAULT_METRICS_INTERVAL)
    p.add_argument("--metrics-csv-path", default=None)
    p.add_argument("--verdicts-jsonl-path", default=None)
    p.add_argument("--pow-selector-metrics-path", default=None)
    p.add_argument("--record-lists", choices=[RECORD_LISTS_FULL, RECORD_LISTS_OFF],
                   default=DEFAULT_RECORD_LISTS,
                   help="Connection record storage: full (in-memory lists, written "
                        "sorted at shutdown) or off (stream each record to CSV "
                        "immediately). Default: off.")
    p.add_argument("--stream-start-csv-path", default=None,
                   help="Explicit path for the connection-start records CSV. "
                        "Default: logs/connections_start.csv.")
    p.add_argument("--stream-end-csv-path", default=None,
                   help="Explicit path for the connection-end records CSV. "
                        "Default: logs/connections_end_sorted.csv.")
    p.add_argument("--shutdown-after", type=_positive_int, default=None)
    p.add_argument("--idle-timeout", type=_nonneg_int, default=None)
    p.add_argument("--drain-timeout", type=int, default=DEFAULT_DRAIN_TIMEOUT)
    p.add_argument("--strict-exit", action="store_true", default=False)
    p.add_argument("--run-id", default="")
    p.add_argument("--logs-dir", default=None,
                   help="Directory for the three server logs and every default output "
                        "path (a run's own directory). Explicit path flags still win. "
                        "Default: logs/ (the logs in the repository, the outputs "
                        "relative to the working directory).")
    # accepted-and-ignored (copied topologies)
    p.add_argument("--params-file", default=None, help=argparse.SUPPRESS)
    p.add_argument("--pending-ttl", default=None, help=argparse.SUPPRESS)
    p.add_argument("--parameter-version", default=None, help=argparse.SUPPRESS)
    return p


def main(argv=None):
    parser = build_pow_arg_parser()
    args = parser.parse_args(argv)
    for ignored in ("params_file", "pending_ttl", "parameter_version"):
        if getattr(args, ignored) is not None:
            print(f"[!] ignoring --{ignored.replace('_', '-')} (not used by the PoW server)",
                  file=sys.stderr)
    try:
        options = parse_backend_options(args.backend_option)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return EXIT_CONFIGURATION_ERROR
    if "role" in options:
        print("[!] duplicate --backend-option key 'role'", file=sys.stderr)
        return EXIT_CONFIGURATION_ERROR
    options["role"] = "server"
    # The detection server's base-T rule (override 6), before anything is loaded or started:
    # the PoW selector is stateless; its maximum follows the base T above MAX_TIME_PARAMETER.
    base_t = args.base_t if args.base_t is not None else DEFAULT_INITIAL_BASE_T
    try:
        check_base_t(base_t, selector_mode=SELECTOR_MODE_STATELESS, growth_model=args.growth_model)
    except ValueError as exc:
        print(f"[!] --base-t: {exc}", file=sys.stderr)
        return EXIT_CONFIGURATION_ERROR

    backend = None
    server = None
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
        for path in (args.metrics_csv_path, args.verdicts_jsonl_path,
                     args.pow_selector_metrics_path, args.stream_start_csv_path,
                     args.stream_end_csv_path, args.logs_dir):
            if path is not None:
                try:
                    check_output_path(path, backend.name)
                except OutputRootRefused as exc:
                    print(f"[!] output root refused: {exc}", file=sys.stderr)
                    return EXIT_CONFIGURATION_ERROR
        # Logging is initialised exactly once per startup (the three *.log files in
        # --logs-dir, else logs/, are opened with mode='w'); the same logger is reused below.
        try:
            attack_logger, _cs, _ce = setup_logging(logs_dir=args.logs_dir)
            master_key = load_master_key(args.master_key_file, attack_logger)
        except SystemExit:
            return EXIT_CONFIGURATION_ERROR
        try:
            backend.start()
        except BackendLifecycleError as exc:
            print(f"[!] backend start failed: {exc}", file=sys.stderr)
            return EXIT_CONFIGURATION_ERROR
        try:
            server = PoWServer(
                backend, calibration, master_key,
                host=args.host, port=args.port, window=args.window,
                max_conn=args.max_conn, hold_time=args.hold_time,
                decay_interval=args.decay_interval, escalation_ttl=args.escalation_ttl,
                max_tracked_sources=args.max_tracked_sources, sticky_flag=args.sticky_flag,
                growth_model=args.growth_model, randomness_factor=args.randomness,
                min_work_param=base_t, max_work_param=max_t_for_base(base_t),
                scope_id=args.scope_id, epoch_duration=args.epoch_duration,
                accepted_epoch_count=3, policy_version=args.policy_version,
                client_binding_strategy=args.client_binding_strategy,
                verdicts_jsonl_path=args.verdicts_jsonl_path,
                metrics_csv_path=args.metrics_csv_path,
                pow_selector_metrics_path=args.pow_selector_metrics_path,
                record_lists=args.record_lists,
                stream_start_csv_path=args.stream_start_csv_path,
                stream_end_csv_path=args.stream_end_csv_path,
                metrics_interval=args.metrics_interval, run_id=args.run_id,
                logger=attack_logger,
                shutdown_after=args.shutdown_after, idle_timeout=args.idle_timeout,
                drain_timeout=args.drain_timeout, strict_exit=args.strict_exit,
                backend_options=options, logs_dir=args.logs_dir)
        except (ValueError, OSError) as exc:
            print(f"[!] server configuration failed: {exc}", file=sys.stderr)
            return EXIT_CONFIGURATION_ERROR
        try:
            status = server.start()
        except PoWServerBindError as exc:
            # pre-run configuration failure: never exit 0, even without --strict-exit
            print(f"[!] server bind failed: {exc}", file=sys.stderr)
            return EXIT_CONFIGURATION_ERROR
        except Exception as exc:
            print(f"[!] server runtime failure: {type(exc).__name__}: {exc}", file=sys.stderr)
            return EXIT_SERVER_FAILURE
        return status if args.strict_exit else EXIT_OK
    finally:
        if backend is not None:
            try:
                backend.close()
            except Exception:
                pass
            # Post-close lifecycle evidence: one stderr line after close() returned, the
            # same final-line format as the client. pow_selector_metrics.json (written by
            # _cleanup before close) is not touched; a summary that is not JSON-safe is
            # replaced by the approved fallback object.
            try:
                summary = backend.lifecycle_summary()
                ensure_json_safe(summary, where="lifecycle_summary")
            except Exception as exc:
                summary = {"error_class": "lifecycle_summary_not_json_safe",
                           "exception": type(exc).__name__}
            print("LIFECYCLE " + json.dumps(summary), file=sys.stderr, flush=True)


if __name__ == "__main__":
    sys.exit(main())
