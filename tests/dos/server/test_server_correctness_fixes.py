"""In-process unit tests for the M1 and M2 server correctness fixes.

M1 - active_connection_count must be decremented exactly once per handled
     connection, on every path (grant, deny, or exception), so it cannot leak
     upward or drift negative.

M2 - The stateful proof path must deny cleanly when parse_proof returns None,
     without calling verify_proof / raising TypeError; verify_proof itself must
     also treat None defensively.

These tests drive ClientHandler / StatefulVDFSelector directly with lightweight fakes so
they run fast and deterministically without spawning a server subprocess.
"""

import os
import sys
import threading
import unittest
from unittest.mock import MagicMock

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dos.detection_server import ClientHandler
from src.dos.constants import SELECTOR_MODE_STATEFUL
from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector


class FakeConn:
    """Minimal stand-in for a client socket."""

    def __init__(self, recv_data: bytes = b""):
        self._recv_data = recv_data
        self.sent = []
        self.closed = False

    def settimeout(self, _timeout):
        pass

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, _bufsize):
        return self._recv_data

    def close(self):
        self.closed = True


class FakeServer:
    """Holds only the attributes ClientHandler touches."""

    def __init__(self, *, check_rate_return=None, check_rate_exc=None,
                 selector_mode=SELECTOR_MODE_STATEFUL, vdf_selector=None,
                 initial_active_count=1):
        self.selector_mode = selector_mode
        self.hold_time = 0

        self.connection_state = MagicMock()
        if check_rate_exc is not None:
            self.connection_state.check_rate.side_effect = check_rate_exc
        else:
            self.connection_state.check_rate.return_value = check_rate_return

        self.vdf_selector = vdf_selector if vdf_selector is not None else MagicMock()

        self.active_connection_count = initial_active_count
        self.active_connection_lock = threading.Lock()

        self.connection_start_data_list = []
        self.connection_start_data_lock = threading.Lock()
        self.connection_end_data_list = []
        self.connection_end_data_lock = threading.Lock()

        self.attack_logger = MagicMock()
        self.conn_start_logger = MagicMock()
        self.conn_end_logger = MagicMock()
        self.record_lists = "full"

    def _inc_server_metric(self, _key):
        pass


# ---------------------------------------------------------------------------
# M1 - active_connection_count balance
# ---------------------------------------------------------------------------

class TestActiveConnectionCountM1(unittest.TestCase):

    def _run_handler(self, server, conn):
        handler = ClientHandler(conn, ("10.0.0.1", 5555), server, server.hold_time)
        handler.handle()
        return handler

    def test_exception_path_decrements_exactly_once(self):
        """An exception during handling must still net exactly one decrement."""
        server = FakeServer(
            check_rate_exc=RuntimeError("boom"),
            initial_active_count=1,
        )
        conn = FakeConn()
        self._run_handler(server, conn)
        # 1 (increment already done by _handle_client) -> 0 after single decrement.
        self.assertEqual(server.active_connection_count, 0)
        self.assertTrue(conn.closed)

    def test_exception_path_does_not_drift_from_higher_baseline(self):
        """Decrement must be exactly one even when other connections are active."""
        server = FakeServer(
            check_rate_exc=RuntimeError("boom"),
            initial_active_count=5,
        )
        self._run_handler(server, FakeConn())
        self.assertEqual(server.active_connection_count, 4)

    def test_normal_grant_path_decrements_once(self):
        """Under-limit connection (granted, no challenge) decrements once."""
        server = FakeServer(
            check_rate_return=(1, False, False, 1, 0),  # needs_challenge=False
            initial_active_count=1,
        )
        conn = FakeConn()
        self._run_handler(server, conn)
        self.assertEqual(server.active_connection_count, 0)
        self.assertIn(b"Welcome!\n", conn.sent)

    def test_normal_deny_path_decrements_once(self):
        """Flagged connection that fails the challenge decrements once."""
        vdf_selector = MagicMock()
        vdf_selector.generate_challenge.return_value = (100000, b"1,2,3")
        server = FakeServer(
            check_rate_return=(4, True, True, 4, 4),  # needs_challenge=True
            vdf_selector=vdf_selector,
            initial_active_count=1,
        )
        conn = FakeConn()
        handler = ClientHandler(conn, ("10.0.0.1", 5555), server, 0)
        # Isolate the count logic from the socket protocol.
        handler._perform_vdf_challenge = lambda *a, **k: (False, 0.0)
        handler.handle()
        self.assertEqual(server.active_connection_count, 0)

    def test_no_double_decrement_on_grant(self):
        """Count must not go negative: baseline 1 -> 0, never -1."""
        server = FakeServer(
            check_rate_return=(1, False, False, 1, 0),
            initial_active_count=1,
        )
        self._run_handler(server, FakeConn())
        self.assertGreaterEqual(server.active_connection_count, 0)
        self.assertEqual(server.active_connection_count, 0)

    def test_challenge_generation_exception_decrements_exactly_once(self):
        """An exception after check_rate (generate_challenge raising) must still
        release the active slot exactly once via the finally safety net."""
        vdf_selector = MagicMock()
        vdf_selector.generate_challenge.side_effect = RuntimeError("challenge boom")
        server = FakeServer(
            check_rate_return=(4, True, True, 4, 4),  # flagged -> challenge path
            selector_mode=SELECTOR_MODE_STATEFUL,
            vdf_selector=vdf_selector,
            initial_active_count=1,
        )
        conn = FakeConn()
        self._run_handler(server, conn)
        # Exactly one decrement: 1 -> 0, never -1.
        self.assertEqual(server.active_connection_count, 0)
        self.assertTrue(conn.closed)
        server.attack_logger.error.assert_called()


# ---------------------------------------------------------------------------
# M2 - malformed stateful proofs must be denied cleanly
# ---------------------------------------------------------------------------

class TestStatefulMalformedProofM2(unittest.TestCase):

    def _make_handler(self, proof_bytes):
        # Small composite modulus; verify_proof never reaches the crypto step
        # for these inputs (None guard or param mismatch short-circuits first).
        selector = StatefulVDFSelector(n=9, g=2, logger=MagicMock())
        server = FakeServer(selector_mode=SELECTOR_MODE_STATEFUL, vdf_selector=selector)
        conn = FakeConn(recv_data=proof_bytes)
        handler = ClientHandler(conn, ("10.0.0.1", 5555), server, 0)
        return handler, conn

    def test_wrong_number_of_fields_denied_cleanly(self):
        handler, conn = self._make_handler(b"1,2,3,4")  # 4 fields, expected 5
        accepted, _dur = handler._perform_vdf_challenge(100000, b"1,2,3")
        self.assertFalse(accepted)
        self.assertIn(b"Error: Invalid VDF proof.\n", conn.sent)

    def test_non_integer_fields_denied_cleanly(self):
        handler, conn = self._make_handler(b"a,b,c,d,e")
        accepted, _dur = handler._perform_vdf_challenge(100000, b"1,2,3")
        self.assertFalse(accepted)
        self.assertIn(b"Error: Invalid VDF proof.\n", conn.sent)

    def test_empty_proof_field_denied_cleanly(self):
        handler, conn = self._make_handler(b",,,,")  # 5 empty fields
        accepted, _dur = handler._perform_vdf_challenge(100000, b"1,2,3")
        self.assertFalse(accepted)
        self.assertIn(b"Error: Invalid VDF proof.\n", conn.sent)

    def test_well_formed_but_wrong_params_denied_without_crash(self):
        # 5 valid ints but (N,g,T) do not match the challenge -> clean reject.
        handler, conn = self._make_handler(b"1,2,3,4,5")
        accepted, _dur = handler._perform_vdf_challenge(100000, b"1,2,3")
        self.assertFalse(accepted)
        self.assertIn(b"Error: Invalid VDF proof.\n", conn.sent)

    def test_malformed_proof_raises_no_exception(self):
        """The whole path must not raise (regression for the TypeError bug)."""
        handler, conn = self._make_handler(b"not,a,valid,proof,at,all,extra")
        try:
            accepted, _dur = handler._perform_vdf_challenge(100000, b"1,2,3")
        except Exception as exc:  # noqa: BLE001 - test asserts no raise
            self.fail(f"Malformed proof unexpectedly raised: {exc!r}")
        self.assertFalse(accepted)
        self.assertIn(b"Error: Invalid VDF proof.\n", conn.sent)

    def test_none_parse_result_never_reaches_verify_proof(self):
        """Protects the caller-side guard in detection_server.py: when
        parse_proof returns None, verify_proof must not be called at all.
        (The defensive None guard inside StatefulVDFSelector.verify_proof would mask
        the removal of the caller-side guard in the other tests.)"""
        selector = MagicMock()
        selector.parse_proof.return_value = None
        selector.verify_proof.side_effect = AssertionError(
            "verify_proof must not be called when parse_proof returns None"
        )
        server = FakeServer(selector_mode=SELECTOR_MODE_STATEFUL, vdf_selector=selector)
        conn = FakeConn(recv_data=b"bad-proof")
        handler = ClientHandler(conn, ("10.0.0.1", 5555), server, 0)

        accepted, _dur = handler._perform_vdf_challenge(100000, b"1,2,3")

        self.assertFalse(accepted)
        self.assertIn(b"Error: Invalid VDF proof.\n", conn.sent)
        selector.verify_proof.assert_not_called()


class TestVerifyProofNoneGuardM2(unittest.TestCase):

    def test_verify_proof_none_returns_false(self):
        selector = StatefulVDFSelector(n=9, g=2, logger=MagicMock())
        self.assertFalse(selector.verify_proof(100000, None))

    def test_parse_proof_malformed_returns_none(self):
        selector = StatefulVDFSelector(n=9, g=2, logger=MagicMock())
        self.assertIsNone(selector.parse_proof(b"1,2,3"))          # too few fields
        self.assertIsNone(selector.parse_proof(b"a,b,c,d,e"))      # non-integer


if __name__ == "__main__":
    unittest.main()
