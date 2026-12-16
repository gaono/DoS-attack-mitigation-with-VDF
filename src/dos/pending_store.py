import enum
import hashlib
import secrets
import threading
import time
from typing import Optional, Tuple


STATEFUL_HANDLE_LENGTH = 22


class PendingState(enum.Enum):
    PENDING = "PENDING"
    VERIFYING = "VERIFYING"


class PendingEntry:
    __slots__ = (
        "challenge_t",
        "created_monotonic",
        "expiry_monotonic",
        "source_key",
        "escalation_at_issue",
        "state",
        "verifying_since_monotonic",
    )

    def __init__(
        self,
        challenge_t: int,
        created_monotonic: float,
        expiry_monotonic: float,
        source_key: bytes,
        escalation_at_issue: int,
    ):
        self.challenge_t = challenge_t
        self.created_monotonic = created_monotonic
        self.expiry_monotonic = expiry_monotonic
        self.source_key = source_key
        self.escalation_at_issue = escalation_at_issue
        self.state = PendingState.PENDING
        self.verifying_since_monotonic: Optional[float] = None


class ReserveResult(enum.Enum):
    OK = "ok"
    UNKNOWN_HANDLE = "unknown_handle"
    EXPIRED = "expired"
    BINDING_MISMATCH = "binding_mismatch"
    ALREADY_VERIFYING = "already_verifying"


def compute_handle_digest(handle: str) -> str:
    return hashlib.sha256(handle.encode("utf-8")).hexdigest()[:16]


class PendingChallengeStore:

    def __init__(
        self,
        max_pending: int = 100_000,
        pending_ttl: float = 900.0,
        verify_reservation_timeout: float = 30.0,
    ):
        self._entries: dict[str, PendingEntry] = {}
        self._lock = threading.Lock()
        self._max_pending = max_pending
        self._pending_ttl = pending_ttl
        self._verify_reservation_timeout = verify_reservation_timeout

        self._metrics = {
            "pending_consumed": 0,
            "pending_expired": 0,
            "pending_capacity_rejections": 0,
            "pending_invalid_redemptions": 0,
            "pending_binding_rejections": 0,
            "pending_unknown_handle": 0,
            "pending_concurrent_rejections": 0,
            "pending_stuck_recoveries": 0,
            "pending_peak": 0,
        }

    @property
    def max_pending(self) -> int:
        return self._max_pending

    def insert(
        self,
        challenge_t: int,
        source_key: bytes,
        escalation_at_issue: int,
    ) -> Optional[str]:
        now = time.monotonic()
        with self._lock:
            if len(self._entries) >= self._max_pending:
                self._metrics["pending_capacity_rejections"] += 1
                return None

            for _ in range(10):
                handle = secrets.token_urlsafe(16)
                assert len(handle) == STATEFUL_HANDLE_LENGTH
                if handle not in self._entries:
                    break
            else:
                return None

            entry = PendingEntry(
                challenge_t=challenge_t,
                created_monotonic=now,
                expiry_monotonic=now + self._pending_ttl,
                source_key=source_key,
                escalation_at_issue=escalation_at_issue,
            )
            self._entries[handle] = entry
            current = len(self._entries)
            if current > self._metrics["pending_peak"]:
                self._metrics["pending_peak"] = current
            return handle

    def reserve_for_verification(
        self,
        handle: str,
        source_key: bytes,
    ) -> Tuple[ReserveResult, Optional[PendingEntry]]:
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(handle)
            if entry is None:
                self._metrics["pending_unknown_handle"] += 1
                return ReserveResult.UNKNOWN_HANDLE, None

            if now >= entry.expiry_monotonic:
                del self._entries[handle]
                self._metrics["pending_expired"] += 1
                return ReserveResult.EXPIRED, None

            if entry.source_key != source_key:
                self._metrics["pending_binding_rejections"] += 1
                return ReserveResult.BINDING_MISMATCH, None

            if entry.state == PendingState.VERIFYING:
                self._metrics["pending_concurrent_rejections"] += 1
                return ReserveResult.ALREADY_VERIFYING, None

            entry.state = PendingState.VERIFYING
            entry.verifying_since_monotonic = now
            return ReserveResult.OK, entry

    def complete_verification(self, handle: str, valid: bool) -> None:
        with self._lock:
            entry = self._entries.get(handle)
            if entry is None:
                return

            if valid:
                del self._entries[handle]
                self._metrics["pending_consumed"] += 1
            else:
                entry.state = PendingState.PENDING
                entry.verifying_since_monotonic = None
                self._metrics["pending_invalid_redemptions"] += 1

    def cleanup(self) -> int:
        now = time.monotonic()
        removed = 0
        with self._lock:
            to_remove = []
            for handle, entry in self._entries.items():
                if entry.state == PendingState.VERIFYING:
                    if (
                        entry.verifying_since_monotonic is not None
                        and now - entry.verifying_since_monotonic
                        > self._verify_reservation_timeout
                    ):
                        if now >= entry.expiry_monotonic:
                            to_remove.append(handle)
                        else:
                            entry.state = PendingState.PENDING
                            entry.verifying_since_monotonic = None
                            self._metrics["pending_stuck_recoveries"] += 1
                elif now >= entry.expiry_monotonic:
                    to_remove.append(handle)

            for handle in to_remove:
                del self._entries[handle]
                self._metrics["pending_expired"] += 1
                removed += 1

        return removed

    def current_count(self) -> int:
        with self._lock:
            return len(self._entries)

    def get_metrics_snapshot(self) -> dict:
        with self._lock:
            m = dict(self._metrics)
            m["pending_current"] = len(self._entries)
            m["pending_currently_verifying"] = sum(
                1
                for e in self._entries.values()
                if e.state == PendingState.VERIFYING
            )
            return m

    # TODO: remove after thesis-measurements-final tag — zero callers since S1 fix
    def remove_on_send_failure(self, handle: str) -> None:
        with self._lock:
            self._entries.pop(handle, None)
