"""Phase 3 tests: bounded, epoch-scoped ReplayCache."""

import threading

import pytest

from src.vdf_selector.constants import (
    NONCE_ID_SIZE,
    PARAMS_ID_SIZE,
    SCOPE_HASH_SIZE,
    UINT32_MAX,
)
from src.vdf_selector.replay_cache import ReplayCache

_TS_BUCKET = 100
_NONCE_ID = b"\x01" * NONCE_ID_SIZE
_SCOPE_HASH = b"\x02" * SCOPE_HASH_SIZE
_PARAMS_ID = b"\x03" * PARAMS_ID_SIZE
_POLICY_VERSION = 1


def _cache(max_entries_per_epoch=10, accepted_epoch_count=3):
    return ReplayCache(
        max_entries_per_epoch=max_entries_per_epoch,
        accepted_epoch_count=accepted_epoch_count,
        epoch_duration=5,
        time_fn=lambda: 0.0,
    )


# ---------------------------------------------------------------------------
# Basic operations
# ---------------------------------------------------------------------------


class TestReplayBasic:
    def test_fresh_nonce_not_contained(self):
        c = _cache()
        assert c.contains(
            _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, _POLICY_VERSION
        ) is False

    def test_mark_consumed_then_contained(self):
        c = _cache()
        assert (
            c.mark_consumed(
                _TS_BUCKET,
                _NONCE_ID,
                _SCOPE_HASH,
                _PARAMS_ID,
                _POLICY_VERSION,
            )
            is True
        )
        assert (
            c.contains(
                _TS_BUCKET,
                _NONCE_ID,
                _SCOPE_HASH,
                _PARAMS_ID,
                _POLICY_VERSION,
            )
            is True
        )

    def test_duplicate_mark_consumed_returns_false(self):
        c = _cache()
        assert (
            c.mark_consumed(
                _TS_BUCKET,
                _NONCE_ID,
                _SCOPE_HASH,
                _PARAMS_ID,
                _POLICY_VERSION,
            )
            is True
        )
        assert (
            c.mark_consumed(
                _TS_BUCKET,
                _NONCE_ID,
                _SCOPE_HASH,
                _PARAMS_ID,
                _POLICY_VERSION,
            )
            is False
        )
        assert (
            c.contains(
                _TS_BUCKET,
                _NONCE_ID,
                _SCOPE_HASH,
                _PARAMS_ID,
                _POLICY_VERSION,
            )
            is True
        )


# ---------------------------------------------------------------------------
# Composite key independence
# ---------------------------------------------------------------------------


class TestReplayKeyIndependence:
    def test_same_nonce_different_params_id_independent(self):
        c = _cache()
        params_a = b"\x03" * PARAMS_ID_SIZE
        params_b = b"\x04" * PARAMS_ID_SIZE
        assert (
            c.mark_consumed(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, params_a, _POLICY_VERSION
            )
            is True
        )
        assert (
            c.contains(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, params_b, _POLICY_VERSION
            )
            is False
        )
        assert (
            c.mark_consumed(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, params_b, _POLICY_VERSION
            )
            is True
        )
        assert (
            c.contains(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, params_a, _POLICY_VERSION
            )
            is True
        )
        assert (
            c.contains(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, params_b, _POLICY_VERSION
            )
            is True
        )

    def test_same_nonce_different_scope_hash_independent(self):
        c = _cache()
        scope_a = b"\x02" * SCOPE_HASH_SIZE
        scope_b = b"\x05" * SCOPE_HASH_SIZE
        assert (
            c.mark_consumed(
                _TS_BUCKET, _NONCE_ID, scope_a, _PARAMS_ID, _POLICY_VERSION
            )
            is True
        )
        assert (
            c.contains(
                _TS_BUCKET, _NONCE_ID, scope_b, _PARAMS_ID, _POLICY_VERSION
            )
            is False
        )
        assert (
            c.mark_consumed(
                _TS_BUCKET, _NONCE_ID, scope_b, _PARAMS_ID, _POLICY_VERSION
            )
            is True
        )

    def test_same_nonce_different_policy_version_independent(self):
        c = _cache()
        assert (
            c.mark_consumed(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, 1
            )
            is True
        )
        assert (
            c.contains(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, 2
            )
            is False
        )
        assert (
            c.mark_consumed(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, 2
            )
            is True
        )


# ---------------------------------------------------------------------------
# Capacity enforcement
# ---------------------------------------------------------------------------


class TestReplayCapacity:
    def test_capacity_enforced(self):
        c = _cache(max_entries_per_epoch=1)
        nonce_a = b"\x0a" * NONCE_ID_SIZE
        nonce_b = b"\x0b" * NONCE_ID_SIZE
        assert (
            c.mark_consumed(
                _TS_BUCKET, nonce_a, _SCOPE_HASH, _PARAMS_ID, _POLICY_VERSION
            )
            is True
        )
        assert (
            c.mark_consumed(
                _TS_BUCKET, nonce_b, _SCOPE_HASH, _PARAMS_ID, _POLICY_VERSION
            )
            is False
        )
        assert c.has_capacity(_TS_BUCKET) is False

    def test_capacity_is_per_epoch(self):
        c = _cache(max_entries_per_epoch=1)
        nonce_a = b"\x0a" * NONCE_ID_SIZE
        nonce_b = b"\x0b" * NONCE_ID_SIZE
        assert (
            c.mark_consumed(
                100, nonce_a, _SCOPE_HASH, _PARAMS_ID, _POLICY_VERSION
            )
            is True
        )
        assert c.has_capacity(101) is True
        assert (
            c.mark_consumed(
                101, nonce_b, _SCOPE_HASH, _PARAMS_ID, _POLICY_VERSION
            )
            is True
        )

    def test_has_capacity_missing_bucket_true(self):
        c = _cache()
        assert c.has_capacity(_TS_BUCKET) is True


# ---------------------------------------------------------------------------
# Epoch eviction
# ---------------------------------------------------------------------------


class TestReplayEviction:
    def test_epoch_eviction_uses_current_epoch(self):
        c = _cache(accepted_epoch_count=3)
        for epoch in (98, 99, 100):
            nonce = bytes([epoch & 0xFF]) * NONCE_ID_SIZE
            c.mark_consumed(
                epoch, nonce, _SCOPE_HASH, _PARAMS_ID, _POLICY_VERSION
            )

        c.evict_old_epochs(current_epoch=100)
        assert c.epoch_count() == 3
        assert c.entry_count() == 3

        c.evict_old_epochs(current_epoch=101)
        assert c.epoch_count() == 2
        assert c.epoch_entry_count(98) == 0
        assert c.epoch_entry_count(99) == 1
        assert c.epoch_entry_count(100) == 1

    def test_capacity_restored_after_epoch_eviction(self):
        c = _cache(max_entries_per_epoch=1, accepted_epoch_count=1)
        c.mark_consumed(
            100, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, _POLICY_VERSION
        )
        assert c.has_capacity(100) is False

        c.evict_old_epochs(current_epoch=101)
        assert c.epoch_entry_count(100) == 0
        assert c.has_capacity(101) is True

        nonce_new = b"\xaa" * NONCE_ID_SIZE
        assert (
            c.mark_consumed(
                101, nonce_new, _SCOPE_HASH, _PARAMS_ID, _POLICY_VERSION
            )
            is True
        )

    def test_evict_old_epochs_does_not_use_token_epoch_as_authority(self):
        c = _cache(accepted_epoch_count=3)
        nonce_old = b"\x5a" * NONCE_ID_SIZE
        nonce_cur = b"\x5b" * NONCE_ID_SIZE
        c.mark_consumed(
            90, nonce_old, _SCOPE_HASH, _PARAMS_ID, _POLICY_VERSION
        )
        c.mark_consumed(
            100, nonce_cur, _SCOPE_HASH, _PARAMS_ID, _POLICY_VERSION
        )

        c.evict_old_epochs(current_epoch=100)
        assert c.epoch_entry_count(90) == 0
        assert c.epoch_entry_count(100) == 1


# ---------------------------------------------------------------------------
# Concurrency
# ---------------------------------------------------------------------------


class TestReplayConcurrency:
    def test_concurrent_duplicate_mark_consumed_allows_only_one_success(self):
        c = _cache(max_entries_per_epoch=100)
        results = []
        results_lock = threading.Lock()
        barrier = threading.Barrier(20)

        def worker():
            barrier.wait()
            result = c.mark_consumed(
                _TS_BUCKET,
                _NONCE_ID,
                _SCOPE_HASH,
                _PARAMS_ID,
                _POLICY_VERSION,
            )
            with results_lock:
                results.append(result)

        threads = [threading.Thread(target=worker) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert results.count(True) == 1
        assert results.count(False) == 19
        assert (
            c.contains(
                _TS_BUCKET,
                _NONCE_ID,
                _SCOPE_HASH,
                _PARAMS_ID,
                _POLICY_VERSION,
            )
            is True
        )

    def test_concurrent_capacity_limit(self):
        max_cap = 5
        c = _cache(max_entries_per_epoch=max_cap)
        results = []
        results_lock = threading.Lock()
        barrier = threading.Barrier(20)

        def worker(idx):
            nonce = idx.to_bytes(NONCE_ID_SIZE, "big")
            barrier.wait()
            result = c.mark_consumed(
                _TS_BUCKET,
                nonce,
                _SCOPE_HASH,
                _PARAMS_ID,
                _POLICY_VERSION,
            )
            with results_lock:
                results.append(result)

        threads = [
            threading.Thread(target=worker, args=(i,)) for i in range(20)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert results.count(True) == max_cap
        assert results.count(False) == 15
        assert c.epoch_entry_count(_TS_BUCKET) == max_cap


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


class TestReplayValidation:
    def test_invalid_constructor_arguments_rejected(self):
        for kwargs in [
            {"max_entries_per_epoch": 0},
            {"max_entries_per_epoch": -1},
            {"max_entries_per_epoch": True},
            {"max_entries_per_epoch": False},
            {"max_entries_per_epoch": 1.5},
            {"max_entries_per_epoch": "10"},
            {"max_entries_per_epoch": 10, "accepted_epoch_count": 0},
            {"max_entries_per_epoch": 10, "accepted_epoch_count": -1},
            {"max_entries_per_epoch": 10, "accepted_epoch_count": True},
            {"max_entries_per_epoch": 10, "accepted_epoch_count": False},
            {"max_entries_per_epoch": 10, "accepted_epoch_count": 1.5},
            {"max_entries_per_epoch": 10, "accepted_epoch_count": "3"},
            {"max_entries_per_epoch": 10, "epoch_duration": 0},
            {"max_entries_per_epoch": 10, "epoch_duration": -1},
            {"max_entries_per_epoch": 10, "epoch_duration": True},
            {"max_entries_per_epoch": 10, "epoch_duration": False},
            {"max_entries_per_epoch": 10, "epoch_duration": 1.5},
            {"max_entries_per_epoch": 10, "epoch_duration": "5"},
            {"max_entries_per_epoch": 10, "time_fn": None},
        ]:
            with pytest.raises(ValueError):
                ReplayCache(**kwargs)

    def test_invalid_ts_bucket_rejected(self):
        c = _cache()
        for bad in (-1, True, False, 1.5, "100", None):
            with pytest.raises(ValueError):
                c.contains(
                    bad,
                    _NONCE_ID,
                    _SCOPE_HASH,
                    _PARAMS_ID,
                    _POLICY_VERSION,
                )
            with pytest.raises(ValueError):
                c.has_capacity(bad)
            with pytest.raises(ValueError):
                c.mark_consumed(
                    bad,
                    _NONCE_ID,
                    _SCOPE_HASH,
                    _PARAMS_ID,
                    _POLICY_VERSION,
                )
            with pytest.raises(ValueError):
                c.evict_old_epochs(bad)
            with pytest.raises(ValueError):
                c.epoch_entry_count(bad)

    def test_invalid_nonce_id_length_rejected(self):
        c = _cache()
        for bad in (
            b"\x01" * (NONCE_ID_SIZE - 1),
            b"\x01" * (NONCE_ID_SIZE + 1),
            "not-bytes",
            bytearray(NONCE_ID_SIZE),
            None,
        ):
            with pytest.raises(ValueError):
                c.contains(
                    _TS_BUCKET,
                    bad,
                    _SCOPE_HASH,
                    _PARAMS_ID,
                    _POLICY_VERSION,
                )
            with pytest.raises(ValueError):
                c.mark_consumed(
                    _TS_BUCKET,
                    bad,
                    _SCOPE_HASH,
                    _PARAMS_ID,
                    _POLICY_VERSION,
                )

    def test_invalid_scope_hash_length_rejected(self):
        c = _cache()
        for bad in (
            b"\x02" * (SCOPE_HASH_SIZE - 1),
            b"\x02" * (SCOPE_HASH_SIZE + 1),
            "not-bytes",
            bytearray(SCOPE_HASH_SIZE),
            None,
        ):
            with pytest.raises(ValueError):
                c.contains(
                    _TS_BUCKET, _NONCE_ID, bad, _PARAMS_ID, _POLICY_VERSION
                )
            with pytest.raises(ValueError):
                c.mark_consumed(
                    _TS_BUCKET, _NONCE_ID, bad, _PARAMS_ID, _POLICY_VERSION
                )

    def test_invalid_params_id_length_rejected(self):
        c = _cache()
        for bad in (
            b"\x03" * (PARAMS_ID_SIZE - 1),
            b"\x03" * (PARAMS_ID_SIZE + 1),
            "not-bytes",
            bytearray(PARAMS_ID_SIZE),
            None,
        ):
            with pytest.raises(ValueError):
                c.contains(
                    _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, bad, _POLICY_VERSION
                )
            with pytest.raises(ValueError):
                c.mark_consumed(
                    _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, bad, _POLICY_VERSION
                )

    def test_invalid_policy_version_rejected(self):
        c = _cache()
        for bad in (-1, UINT32_MAX + 1, True, False, 1.5, "1", None):
            with pytest.raises(ValueError):
                c.contains(
                    _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, bad
                )
            with pytest.raises(ValueError):
                c.mark_consumed(
                    _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, bad
                )

    def test_policy_version_zero_accepted(self):
        c = _cache()
        assert (
            c.mark_consumed(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, 0
            )
            is True
        )
        assert (
            c.contains(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, 0
            )
            is True
        )

    def test_policy_version_uint32_max_accepted(self):
        c = _cache()
        assert (
            c.mark_consumed(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, UINT32_MAX
            )
            is True
        )
        assert (
            c.contains(
                _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, UINT32_MAX
            )
            is True
        )


# ---------------------------------------------------------------------------
# Introspection helpers
# ---------------------------------------------------------------------------


class TestReplayIntrospection:
    def test_contains_does_not_create_bucket(self):
        c = _cache()
        c.contains(
            _TS_BUCKET, _NONCE_ID, _SCOPE_HASH, _PARAMS_ID, _POLICY_VERSION
        )
        assert c.epoch_count() == 0
        assert c.entry_count() == 0
        assert c.epoch_entry_count(_TS_BUCKET) == 0

    def test_has_capacity_does_not_create_bucket(self):
        c = _cache()
        c.has_capacity(_TS_BUCKET)
        assert c.epoch_count() == 0
        assert c.entry_count() == 0
        assert c.epoch_entry_count(_TS_BUCKET) == 0

    # --- Read-only properties ---

    def test_epoch_duration_property(self):
        c = ReplayCache(
            max_entries_per_epoch=10,
            accepted_epoch_count=3,
            epoch_duration=7,
            time_fn=lambda: 0.0,
        )
        assert c.epoch_duration == 7

    def test_accepted_epoch_count_property(self):
        c = ReplayCache(
            max_entries_per_epoch=10,
            accepted_epoch_count=5,
            epoch_duration=3,
            time_fn=lambda: 0.0,
        )
        assert c.accepted_epoch_count == 5
