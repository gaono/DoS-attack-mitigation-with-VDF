"""Bounded, epoch-scoped replay cache for stateless VDF verification."""

import threading
import time
from typing import Callable

from src.vdf_selector.constants import (
    DEFAULT_ACCEPTED_EPOCH_COUNT,
    DEFAULT_EPOCH_DURATION_SECONDS,
    NONCE_ID_SIZE,
    PARAMS_ID_SIZE,
    SCOPE_HASH_SIZE,
    UINT32_MAX,
)


def _check_epoch(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be int, got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{name} must be >= 0, got {value}")


def _check_bytes_len(value: bytes, expected_len: int, name: str) -> None:
    if not isinstance(value, bytes):
        raise ValueError(f"{name} must be bytes, got {type(value).__name__}")
    if len(value) != expected_len:
        raise ValueError(
            f"{name} must be {expected_len} bytes, got {len(value)}"
        )


def _check_policy_version(value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"policy_version must be int, got {type(value).__name__}"
        )
    if value < 0 or value > UINT32_MAX:
        raise ValueError(
            f"policy_version must be 0..{UINT32_MAX}, got {value}"
        )


class ReplayCache:
    """Bounded, epoch-scoped cache that prevents token replay."""

    def __init__(
        self,
        max_entries_per_epoch: int,
        accepted_epoch_count: int = DEFAULT_ACCEPTED_EPOCH_COUNT,
        epoch_duration: int = DEFAULT_EPOCH_DURATION_SECONDS,
        time_fn: Callable[[], float] = time.time,
    ) -> None:
        if isinstance(max_entries_per_epoch, bool) or not isinstance(
            max_entries_per_epoch, int
        ):
            raise ValueError(
                "max_entries_per_epoch must be int, "
                f"got {type(max_entries_per_epoch).__name__}"
            )
        if max_entries_per_epoch < 1:
            raise ValueError(
                f"max_entries_per_epoch must be >= 1, got {max_entries_per_epoch}"
            )

        if isinstance(accepted_epoch_count, bool) or not isinstance(
            accepted_epoch_count, int
        ):
            raise ValueError(
                "accepted_epoch_count must be int, "
                f"got {type(accepted_epoch_count).__name__}"
            )
        if accepted_epoch_count < 1:
            raise ValueError(
                f"accepted_epoch_count must be >= 1, got {accepted_epoch_count}"
            )

        if isinstance(epoch_duration, bool) or not isinstance(
            epoch_duration, int
        ):
            raise ValueError(
                f"epoch_duration must be int, got {type(epoch_duration).__name__}"
            )
        if epoch_duration < 1:
            raise ValueError(
                f"epoch_duration must be >= 1, got {epoch_duration}"
            )

        if not callable(time_fn):
            raise ValueError("time_fn must be callable")

        self._max_entries_per_epoch = max_entries_per_epoch
        self._accepted_epoch_count = accepted_epoch_count
        self._epoch_duration = epoch_duration
        self._time_fn = time_fn
        self._entries_by_epoch: dict[
            int, set[tuple[bytes, bytes, bytes, int]]
        ] = {}
        self._lock = threading.Lock()

    @property
    def epoch_duration(self) -> int:
        return self._epoch_duration

    @property
    def accepted_epoch_count(self) -> int:
        return self._accepted_epoch_count

    def _validate_key_fields(
        self,
        ts_bucket: int,
        nonce_id: bytes,
        scope_hash: bytes,
        params_id: bytes,
        policy_version: int,
    ) -> None:
        _check_epoch(ts_bucket, "ts_bucket")
        _check_bytes_len(nonce_id, NONCE_ID_SIZE, "nonce_id")
        _check_bytes_len(scope_hash, SCOPE_HASH_SIZE, "scope_hash")
        _check_bytes_len(params_id, PARAMS_ID_SIZE, "params_id")
        _check_policy_version(policy_version)

    def contains(
        self,
        ts_bucket: int,
        nonce_id: bytes,
        scope_hash: bytes,
        params_id: bytes,
        policy_version: int,
    ) -> bool:
        self._validate_key_fields(
            ts_bucket, nonce_id, scope_hash, params_id, policy_version
        )
        key = (nonce_id, scope_hash, params_id, policy_version)
        with self._lock:
            bucket = self._entries_by_epoch.get(ts_bucket)
            if bucket is None:
                return False
            return key in bucket

    def has_capacity(self, ts_bucket: int) -> bool:
        _check_epoch(ts_bucket, "ts_bucket")
        with self._lock:
            bucket = self._entries_by_epoch.get(ts_bucket)
            if bucket is None:
                return True
            return len(bucket) < self._max_entries_per_epoch

    def mark_consumed(
        self,
        ts_bucket: int,
        nonce_id: bytes,
        scope_hash: bytes,
        params_id: bytes,
        policy_version: int,
    ) -> bool:
        self._validate_key_fields(
            ts_bucket, nonce_id, scope_hash, params_id, policy_version
        )
        key = (nonce_id, scope_hash, params_id, policy_version)
        with self._lock:
            bucket = self._entries_by_epoch.get(ts_bucket)
            if bucket is not None:
                if key in bucket:
                    return False
                if len(bucket) >= self._max_entries_per_epoch:
                    return False
                bucket.add(key)
                return True
            self._entries_by_epoch[ts_bucket] = {key}
            return True

    def evict_old_epochs(self, current_epoch: int) -> None:
        _check_epoch(current_epoch, "current_epoch")
        min_epoch_to_keep = current_epoch - self._accepted_epoch_count + 1
        with self._lock:
            to_remove = [
                e for e in self._entries_by_epoch if e < min_epoch_to_keep
            ]
            for e in to_remove:
                del self._entries_by_epoch[e]

    def entry_count(self) -> int:
        with self._lock:
            return sum(len(b) for b in self._entries_by_epoch.values())

    def epoch_entry_count(self, ts_bucket: int) -> int:
        _check_epoch(ts_bucket, "ts_bucket")
        with self._lock:
            bucket = self._entries_by_epoch.get(ts_bucket)
            if bucket is None:
                return 0
            return len(bucket)

    def epoch_count(self) -> int:
        with self._lock:
            return len(self._entries_by_epoch)
