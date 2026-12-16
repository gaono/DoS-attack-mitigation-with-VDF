"""Unit tests for PendingChallengeStore (§12, §13, §14, §15)."""

import threading
import time
import unittest

from src.dos.pending_store import (
    PendingChallengeStore,
    PendingEntry,
    PendingState,
    ReserveResult,
    compute_handle_digest,
    STATEFUL_HANDLE_LENGTH,
)


class TestInsertion(unittest.TestCase):

    def test_insert_returns_handle(self):
        store = PendingChallengeStore(max_pending=10)
        handle = store.insert(challenge_t=1000, source_key=b"\x00" * 16, escalation_at_issue=1)
        self.assertIsNotNone(handle)
        self.assertEqual(len(handle), STATEFUL_HANDLE_LENGTH)

    def test_insert_increments_count(self):
        store = PendingChallengeStore(max_pending=10)
        self.assertEqual(store.current_count(), 0)
        store.insert(challenge_t=1000, source_key=b"\x00" * 16, escalation_at_issue=1)
        self.assertEqual(store.current_count(), 1)

    def test_handles_are_unique(self):
        store = PendingChallengeStore(max_pending=100)
        handles = set()
        for _ in range(50):
            h = store.insert(challenge_t=1000, source_key=b"\x00" * 16, escalation_at_issue=1)
            self.assertNotIn(h, handles)
            handles.add(h)


class TestCapacity(unittest.TestCase):

    def test_capacity_rejection(self):
        store = PendingChallengeStore(max_pending=2)
        store.insert(challenge_t=100, source_key=b"\x00" * 16, escalation_at_issue=1)
        store.insert(challenge_t=100, source_key=b"\x00" * 16, escalation_at_issue=1)
        h3 = store.insert(challenge_t=100, source_key=b"\x00" * 16, escalation_at_issue=1)
        self.assertIsNone(h3)
        m = store.get_metrics_snapshot()
        self.assertEqual(m["pending_capacity_rejections"], 1)

    def test_no_eviction_on_capacity(self):
        store = PendingChallengeStore(max_pending=2)
        h1 = store.insert(challenge_t=100, source_key=b"\x00" * 16, escalation_at_issue=1)
        h2 = store.insert(challenge_t=100, source_key=b"\x00" * 16, escalation_at_issue=1)
        store.insert(challenge_t=100, source_key=b"\x00" * 16, escalation_at_issue=1)
        self.assertEqual(store.current_count(), 2)
        result1, _ = store.reserve_for_verification(h1, b"\x00" * 16)
        result2, _ = store.reserve_for_verification(h2, b"\x00" * 16)
        self.assertEqual(result1, ReserveResult.OK)
        self.assertEqual(result2, ReserveResult.OK)


class TestStateMachine(unittest.TestCase):

    def test_pending_to_verifying(self):
        store = PendingChallengeStore(max_pending=10)
        h = store.insert(challenge_t=1000, source_key=b"k" * 16, escalation_at_issue=1)
        result, entry = store.reserve_for_verification(h, b"k" * 16)
        self.assertEqual(result, ReserveResult.OK)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.state, PendingState.VERIFYING)

    def test_valid_proof_removes_entry(self):
        store = PendingChallengeStore(max_pending=10)
        h = store.insert(challenge_t=1000, source_key=b"k" * 16, escalation_at_issue=1)
        store.reserve_for_verification(h, b"k" * 16)
        store.complete_verification(h, valid=True)
        self.assertEqual(store.current_count(), 0)
        m = store.get_metrics_snapshot()
        self.assertEqual(m["pending_consumed"], 1)

    def test_invalid_proof_restores_to_pending(self):
        store = PendingChallengeStore(max_pending=10)
        h = store.insert(challenge_t=1000, source_key=b"k" * 16, escalation_at_issue=1)
        store.reserve_for_verification(h, b"k" * 16)
        store.complete_verification(h, valid=False)
        self.assertEqual(store.current_count(), 1)
        result, entry = store.reserve_for_verification(h, b"k" * 16)
        self.assertEqual(result, ReserveResult.OK)
        self.assertEqual(entry.state, PendingState.VERIFYING)
        m = store.get_metrics_snapshot()
        self.assertEqual(m["pending_invalid_redemptions"], 1)

    def test_repeated_invalid_proofs_do_not_delete(self):
        store = PendingChallengeStore(max_pending=10)
        h = store.insert(challenge_t=1000, source_key=b"k" * 16, escalation_at_issue=1)
        for _ in range(5):
            store.reserve_for_verification(h, b"k" * 16)
            store.complete_verification(h, valid=False)
        self.assertEqual(store.current_count(), 1)
        m = store.get_metrics_snapshot()
        self.assertEqual(m["pending_invalid_redemptions"], 5)


class TestReservationFailures(unittest.TestCase):

    def test_unknown_handle(self):
        store = PendingChallengeStore(max_pending=10)
        result, entry = store.reserve_for_verification("nonexistent_handle___", b"k" * 16)
        self.assertEqual(result, ReserveResult.UNKNOWN_HANDLE)
        self.assertIsNone(entry)

    def test_binding_mismatch(self):
        store = PendingChallengeStore(max_pending=10)
        h = store.insert(challenge_t=1000, source_key=b"a" * 16, escalation_at_issue=1)
        result, entry = store.reserve_for_verification(h, b"b" * 16)
        self.assertEqual(result, ReserveResult.BINDING_MISMATCH)
        self.assertIsNone(entry)
        self.assertEqual(store.current_count(), 1)

    def test_already_verifying(self):
        store = PendingChallengeStore(max_pending=10)
        h = store.insert(challenge_t=1000, source_key=b"k" * 16, escalation_at_issue=1)
        store.reserve_for_verification(h, b"k" * 16)
        result, entry = store.reserve_for_verification(h, b"k" * 16)
        self.assertEqual(result, ReserveResult.ALREADY_VERIFYING)
        self.assertIsNone(entry)

    def test_expired_entry(self):
        store = PendingChallengeStore(max_pending=10, pending_ttl=0.01)
        h = store.insert(challenge_t=1000, source_key=b"k" * 16, escalation_at_issue=1)
        time.sleep(0.05)
        result, entry = store.reserve_for_verification(h, b"k" * 16)
        self.assertEqual(result, ReserveResult.EXPIRED)
        self.assertEqual(store.current_count(), 0)


class TestConcurrentRedemption(unittest.TestCase):

    def test_at_most_one_succeeds(self):
        store = PendingChallengeStore(max_pending=10)
        h = store.insert(challenge_t=1000, source_key=b"k" * 16, escalation_at_issue=1)

        results = []
        barrier = threading.Barrier(2)

        def try_reserve():
            barrier.wait()
            r, _ = store.reserve_for_verification(h, b"k" * 16)
            results.append(r)

        t1 = threading.Thread(target=try_reserve)
        t2 = threading.Thread(target=try_reserve)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        ok_count = results.count(ReserveResult.OK)
        self.assertEqual(ok_count, 1)


class TestCleanup(unittest.TestCase):

    def test_expired_entries_removed(self):
        store = PendingChallengeStore(max_pending=10, pending_ttl=0.01)
        store.insert(challenge_t=100, source_key=b"k" * 16, escalation_at_issue=1)
        store.insert(challenge_t=100, source_key=b"k" * 16, escalation_at_issue=1)
        time.sleep(0.05)
        removed = store.cleanup()
        self.assertEqual(removed, 2)
        self.assertEqual(store.current_count(), 0)

    def test_stuck_verifying_recovery(self):
        store = PendingChallengeStore(
            max_pending=10, pending_ttl=900.0, verify_reservation_timeout=0.01)
        h = store.insert(challenge_t=100, source_key=b"k" * 16, escalation_at_issue=1)
        store.reserve_for_verification(h, b"k" * 16)
        time.sleep(0.05)
        store.cleanup()
        result, entry = store.reserve_for_verification(h, b"k" * 16)
        self.assertEqual(result, ReserveResult.OK)
        m = store.get_metrics_snapshot()
        self.assertEqual(m["pending_stuck_recoveries"], 1)

    def test_stuck_verifying_expired_removed(self):
        store = PendingChallengeStore(
            max_pending=10, pending_ttl=0.01, verify_reservation_timeout=0.01)
        h = store.insert(challenge_t=100, source_key=b"k" * 16, escalation_at_issue=1)
        store.reserve_for_verification(h, b"k" * 16)
        time.sleep(0.05)
        store.cleanup()
        self.assertEqual(store.current_count(), 0)


class TestCleanupRedemptionRace(unittest.TestCase):
    """§42.2.12: cleanup must not destroy an in-flight redemption."""

    def test_cleanup_does_not_delete_entry_reserved_for_verification(self):
        # TTL expires while the redemption is in flight, but the reservation
        # window has not. cleanup() must leave the reserved entry alone so the
        # verification that is already running can still complete.
        store = PendingChallengeStore(
            max_pending=10, pending_ttl=0.05, verify_reservation_timeout=30.0)
        h = store.insert(challenge_t=100, source_key=b"k" * 16,
                         escalation_at_issue=1)

        result, entry = store.reserve_for_verification(h, b"k" * 16)
        self.assertEqual(result, ReserveResult.OK)
        self.assertEqual(entry.state, PendingState.VERIFYING)

        time.sleep(0.1)  # entry.expiry_monotonic is now in the past

        removed = store.cleanup()
        self.assertEqual(removed, 0, "cleanup removed an entry mid-verification")
        self.assertEqual(store.current_count(), 1)
        self.assertEqual(store.get_metrics_snapshot()["pending_expired"], 0)

        # The redemption that was already in flight still lands.
        store.complete_verification(h, True)
        m = store.get_metrics_snapshot()
        self.assertEqual(m["pending_consumed"], 1)
        self.assertEqual(m["pending_expired"], 0)
        self.assertEqual(store.current_count(), 0)


class TestSendFailure(unittest.TestCase):

    def test_remove_on_send_failure(self):
        store = PendingChallengeStore(max_pending=10)
        h = store.insert(challenge_t=1000, source_key=b"k" * 16, escalation_at_issue=1)
        store.remove_on_send_failure(h)
        self.assertEqual(store.current_count(), 0)


class TestMetrics(unittest.TestCase):

    def test_peak_tracking(self):
        store = PendingChallengeStore(max_pending=10)
        store.insert(challenge_t=100, source_key=b"k" * 16, escalation_at_issue=1)
        store.insert(challenge_t=100, source_key=b"k" * 16, escalation_at_issue=1)
        h = store.insert(challenge_t=100, source_key=b"k" * 16, escalation_at_issue=1)
        store.reserve_for_verification(h, b"k" * 16)
        store.complete_verification(h, valid=True)
        m = store.get_metrics_snapshot()
        self.assertEqual(m["pending_peak"], 3)
        self.assertEqual(m["pending_current"], 2)


class TestHandleDigest(unittest.TestCase):

    def test_digest_length(self):
        d = compute_handle_digest("test_handle_1234567")
        self.assertEqual(len(d), 16)
        self.assertTrue(all(c in "0123456789abcdef" for c in d))

    def test_deterministic(self):
        d1 = compute_handle_digest("same_handle_here____")
        d2 = compute_handle_digest("same_handle_here____")
        self.assertEqual(d1, d2)


if __name__ == "__main__":
    unittest.main()
