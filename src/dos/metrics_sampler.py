import csv
import io
import os
import threading
import time
from typing import Optional, Callable

SCHEMA_VERSION = 1

DEFAULT_METRICS_INTERVAL = 5.0
DEFAULT_METRICS_CSV_FILENAME = "server_metrics.csv"

FIELD_NAMES = [
    "schema_version",
    "run_id",
    "ts_monotonic",
    "ts_wall",
    # Pending store (stateful split; zeros when stateless or inline)
    "pending_current",
    "pending_peak",
    "pending_currently_verifying",
    "pending_expired",
    "pending_consumed",
    "pending_capacity_rejections",
    "pending_invalid_redemptions",
    "pending_binding_rejections",
    "pending_unknown_handle",
    "pending_concurrent_rejections",
    "pending_stuck_recoveries",
    # Stateless replay
    "replay_current",
    "replay_peak",
    "replay_rejections",
    "invalid_token_auth",
    "stale_token",
    "future_token",
    "policy_mismatch",
    "binding_mismatch",
    "phase_b_handle_token_mismatch",
    # Protocol and accounting (role-neutral)
    "physical_connections",
    "completed_connections",
    "phase_a_attempts",
    "phase_a_challenge_required",
    "phase_a_challenge_issued",
    "phase_a_unchallenged_grants",
    "phase_a_capacity_rejections",
    "phase_a_issue_send_failures",
    "phase_a_issue_ambiguous_delivery",
    "phase_b_attempts",
    "phase_b_successes",
    "phase_b_failures",
    "active_handlers",
    # Confounder structures
    "start_list_len",
    "end_list_len",
    "rate_limiter_sources",
    "escalation_sources",
]


class MetricsSampler:
    """Periodically samples server metrics and writes them to a CSV file.

    All schema ownership, CSV writes, flush behavior, and error handling
    live here — not in detection_server.py.
    """

    def __init__(
        self,
        csv_path: str,
        interval: float = DEFAULT_METRICS_INTERVAL,
        snapshot_fn: Optional[Callable[[], dict]] = None,
        run_id: str = "",
    ):
        self._csv_path = csv_path
        self._interval = interval
        self._snapshot_fn = snapshot_fn
        self._run_id = run_id
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._file: Optional[io.TextIOWrapper] = None
        self._writer: Optional[csv.DictWriter] = None
        self._rows_written = 0
        self._lock = threading.Lock()
        self._failure_detected = False
        self._failure_count = 0
        self._failure_reason: Optional[str] = None
        self._failure_error_type: Optional[str] = None
        self._failure_ts: Optional[float] = None
        self._final_snapshot_failed = False
        self._shutdown_timed_out = False

    def start(self) -> None:
        parent = os.path.dirname(self._csv_path)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        self._file = open(self._csv_path, "w", newline="")
        self._writer = csv.DictWriter(
            self._file, fieldnames=FIELD_NAMES, extrasaction="ignore")
        self._writer.writeheader()
        self._file.flush()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self, final_snapshot: bool = True) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            if self._thread.is_alive():
                with self._lock:
                    self._shutdown_timed_out = True
                    self._failure_detected = True
                    self._failure_count += 1
                    self._failure_reason = "METRICS_SAMPLER_SHUTDOWN_TIMEOUT"
                    self._failure_error_type = "TimeoutError"
                    self._failure_ts = time.monotonic()
        if final_snapshot and self._snapshot_fn is not None:
            self._write_one_sample(is_final=True)
            self.close()
        # When final_snapshot is False the caller owns the final snapshot
        # (Server._cleanup writes it after draining handlers) and must call
        # close() afterwards; the file stays open so that snapshot lands.

    def close(self) -> None:
        """Flush and close the CSV file. Idempotent."""
        if self._file is not None:
            try:
                self._file.flush()
                self._file.close()
            except OSError:
                pass
            self._file = None

    @property
    def rows_written(self) -> int:
        return self._rows_written

    @property
    def failure_state(self) -> dict:
        with self._lock:
            return {
                "failure_detected": self._failure_detected,
                "failure_count": self._failure_count,
                "failure_reason": self._failure_reason,
                "failure_error_type": self._failure_error_type,
                "failure_ts": self._failure_ts,
                "final_snapshot_failed": self._final_snapshot_failed,
                "shutdown_timed_out": self._shutdown_timed_out,
            }

    def _loop(self) -> None:
        while not self._stop.is_set():
            if self._stop.wait(self._interval):
                break
            self._write_one_sample()

    def _write_one_sample(self, is_final: bool = False) -> None:
        if self._snapshot_fn is None or self._writer is None or self._file is None:
            return
        row = None
        try:
            row = self._snapshot_fn()
        except Exception as exc:
            reason = ("METRICS_FINAL_SNAPSHOT_FAILURE" if is_final
                      else "METRICS_SAMPLER_CALLBACK_FAILURE")
            with self._lock:
                self._failure_detected = True
                self._failure_count += 1
                self._failure_reason = reason
                self._failure_error_type = type(exc).__name__
                self._failure_ts = time.monotonic()
                if is_final:
                    self._final_snapshot_failed = True
            return
        try:
            row["schema_version"] = SCHEMA_VERSION
            row["run_id"] = self._run_id
            row["ts_monotonic"] = time.monotonic()
            row["ts_wall"] = time.time()
            self._writer.writerow(row)
            self._file.flush()
            self._rows_written += 1
        except Exception as exc:
            reason = ("METRICS_FINAL_SNAPSHOT_FAILURE" if is_final
                      else "METRICS_SAMPLER_WRITE_FAILURE")
            with self._lock:
                self._failure_detected = True
                self._failure_count += 1
                self._failure_reason = reason
                self._failure_error_type = type(exc).__name__
                self._failure_ts = time.monotonic()
                if is_final:
                    self._final_snapshot_failed = True
