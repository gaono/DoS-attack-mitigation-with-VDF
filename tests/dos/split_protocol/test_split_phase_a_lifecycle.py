"""G1 regression tests: SplitHandler Phase A lifecycle registration.

Invariant: every successful Phase A ``check_rate`` registration is paired with
exactly one ``note_handler_finished`` call, regardless of how Phase A later
exits (normal verdict, verdict send failure, capacity verdict send failure,
challenge send failure, or an unexpected exception after registration).

These tests drive the real ``SplitHandler.handle`` control flow against an
in-process ``Server`` (no accept loop). A narrow socket double feeds the Phase
A request and injects deterministic ``sendall`` failures.
"""

import contextlib
import io
import logging
import os
import socket
import sys
import unittest
from unittest.mock import patch

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib
from src.dos.split_framing import VERDICT_WELCOME, VERDICT_CAPACITY

TEST_N_BITS = 64
TEST_MAX_CONN = 2
TEST_WINDOW = 60
FIXED_T = 100
CLIENT_IP = "10.9.8.7"
CLIENT_ADDR = (CLIENT_IP, 40000)


class _PhaseASocket:
    """Minimal socket double: serves one framed Phase A request, records sends,
    and raises OSError from sendall when the payload matches ``fail_on``
    (a predicate over the bytes being sent)."""

    def __init__(self, fail_on=None):
        self._buf = bytearray(b"A\n")
        self.sent = []
        self.closed = 0
        self._fail_on = fail_on

    def settimeout(self, _timeout):
        pass

    def recv(self, n):
        if not self._buf:
            return b""
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        return chunk

    def sendall(self, data):
        if self._fail_on is not None and self._fail_on(data):
            raise OSError(104, "Connection reset by peer")
        self.sent.append(bytes(data))

    def close(self):
        self.closed += 1


def _build_server(tmpdir, max_pending=100):
    from src.dos.detection_server import Server
    N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)
    params_file = os.path.join(tmpdir, "params.txt")
    with open(params_file, "w") as f:
        f.write(f"{N}\n2\n")
    return Server(
        host="127.0.0.1", port=0, time_window=TEST_WINDOW,
        max_conn=TEST_MAX_CONN, growth_model="constant",
        randomness_factor=0.0, hold_time=0,
        selector_mode="stateful", protocol_mode="split",
        params_file=params_file, base_t=FIXED_T,
        max_pending=max_pending,
        record_lists="off", metrics_interval=0,
        metrics_csv_path=os.path.join(tmpdir, "metrics.csv"),
        stream_start_csv_path=os.path.join(tmpdir, "start.csv"),
        stream_end_csv_path=os.path.join(tmpdir, "end.csv"),
        run_id="g1-split-phase-a-lifecycle",
        logs_dir=os.path.join(tmpdir, "server_logs"),
    )


def _close_server_loggers():
    """Closes the handlers setup_logging attached to the server's process-global loggers."""
    for name in ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger"):
        lg = logging.getLogger(name)
        for h in list(lg.handlers):
            h.close()
            lg.removeHandler(h)


class TestSplitPhaseALifecycle(unittest.TestCase):

    @pytest.fixture(autouse=True)
    def _tmp(self, tmp_path):
        self._tmp_path = tmp_path  # pytest-managed, set before setUp (F-16)

    def setUp(self):
        self.tmpdir = str(self._tmp_path)
        self.server = _build_server(self.tmpdir)
        self.addCleanup(_close_server_loggers)
        self.addCleanup(self.server._close_verdict_writer)
        self.addCleanup(self.server._stream_start_file.close)
        self.addCleanup(self.server._stream_end_file.close)

    def _run_handler(self, sock):
        """Mirror Server._handle_client: take an active slot, then run the real
        SplitHandler.handle(). Returns (check_rate_calls, finished_calls)."""
        from src.dos.detection_server import SplitHandler
        cs = self.server.connection_state
        with self.server.active_connection_lock:
            self.server.active_connection_count += 1
        handler = SplitHandler(sock, CLIENT_ADDR, self.server, 0)
        with patch.object(cs, "check_rate", wraps=cs.check_rate) as cr, \
                patch.object(cs, "note_handler_finished",
                             wraps=cs.note_handler_finished) as fin, \
                contextlib.redirect_stdout(io.StringIO()):
            handler.handle()
        return cr.call_count, fin.call_count

    def _assert_paired(self, sock, live_before, active_before):
        cs = self.server.connection_state
        cr_calls, fin_calls = self._run_handler(sock)
        self.assertEqual(cr_calls, 1, "check_rate must run exactly once")
        self.assertEqual(fin_calls, 1,
                         "note_handler_finished must be called exactly once "
                         f"(got {fin_calls})")
        # 6. _live_handlers for the source returns to its prior value.
        self.assertEqual(cs._live_handlers.get(CLIENT_IP, 0), live_before,
                         "_live_handlers must return to its prior value")
        # 7. active_connection_count returns to its prior value.
        self.assertEqual(self.server.active_connection_count, active_before)
        self.assertEqual(sock.closed, 1)

    def _escalate(self):
        """Make CLIENT_IP exceed the rate limit so the next request is challenged."""
        cs = self.server.connection_state
        for _ in range(TEST_MAX_CONN):
            cs.check_rate(CLIENT_IP)
            cs.note_handler_finished(CLIENT_IP)
        self.assertEqual(cs._live_handlers.get(CLIENT_IP, 0), 0)

    # 1. Unchallenged Phase A success releases registration exactly once.
    def test_unchallenged_success_releases_once(self):
        sock = _PhaseASocket()
        self._assert_paired(sock, live_before=0, active_before=0)
        self.assertEqual(sock.sent, [VERDICT_WELCOME])

    # 2. Unchallenged verdict send failure releases exactly once.
    def test_unchallenged_verdict_send_failure_releases_once(self):
        sock = _PhaseASocket(fail_on=lambda d: d == VERDICT_WELCOME)
        self._assert_paired(sock, live_before=0, active_before=0)
        self.assertEqual(sock.sent, [])
        self.assertEqual(
            self.server.get_server_metrics_snapshot()["phase_a_unchallenged_grants"], 1)

    # 3. Capacity verdict send failure releases exactly once.
    def test_capacity_verdict_send_failure_releases_once(self):
        self._escalate()
        # Fill the real pending store so insert() returns None.
        ps = self.server.pending_store
        while True:
            h = ps.insert(challenge_t=FIXED_T, source_key=b"\x00" * 32,
                          escalation_at_issue=1)
            if h is None:
                break
        sock = _PhaseASocket(fail_on=lambda d: d == VERDICT_CAPACITY)
        self._assert_paired(sock, live_before=0, active_before=0)
        self.assertEqual(sock.sent, [])
        self.assertEqual(
            self.server.get_server_metrics_snapshot()["phase_a_capacity_rejections"], 1)

    # 4. Challenge send failure releases exactly once.
    def test_challenge_send_failure_releases_once(self):
        self._escalate()
        sock = _PhaseASocket(fail_on=lambda d: d not in (VERDICT_WELCOME, VERDICT_CAPACITY))
        self._assert_paired(sock, live_before=0, active_before=0)
        self.assertEqual(sock.sent, [])
        m = self.server.get_server_metrics_snapshot()
        self.assertEqual(m["phase_a_issue_send_failures"], 1)
        self.assertEqual(m["phase_a_challenge_issued"], 0)

    # 5. An unexpected exception after check_rate releases exactly once.
    def test_unexpected_exception_after_check_rate_releases_once(self):
        self._escalate()
        sock = _PhaseASocket()
        with patch.object(self.server.vdf_selector, "generate_challenge",
                          side_effect=RuntimeError("injected after check_rate")):
            self._assert_paired(sock, live_before=0, active_before=0)
        self.assertEqual(sock.sent, [])

    # 6/7 with a non-zero prior: another in-flight handler for the same source
    # must be left untouched (no double release).
    def test_release_is_exact_with_concurrent_registration(self):
        cs = self.server.connection_state
        cs.check_rate(CLIENT_IP)  # a second, still-running handler for this source
        self.assertEqual(cs._live_handlers[CLIENT_IP], 1)
        with self.server.active_connection_lock:
            self.server.active_connection_count += 1
        sock = _PhaseASocket(fail_on=lambda d: d == VERDICT_WELCOME)
        self._assert_paired(sock, live_before=1, active_before=1)
        cs.note_handler_finished(CLIENT_IP)
        self.assertEqual(cs._live_handlers.get(CLIENT_IP, 0), 0)

    # 8. Normal Phase A behavior is unchanged.
    def test_normal_phase_a_behavior_unchanged(self):
        cs = self.server.connection_state
        # Two unchallenged requests, then a challenged one.
        for i in range(TEST_MAX_CONN):
            sock = _PhaseASocket()
            self._assert_paired(sock, live_before=0, active_before=0)
            self.assertEqual(sock.sent, [VERDICT_WELCOME])
        sock = _PhaseASocket()
        self._assert_paired(sock, live_before=0, active_before=0)
        self.assertEqual(len(sock.sent), 1)
        resp = sock.sent[0]
        self.assertNotIn(resp, (VERDICT_WELCOME, VERDICT_CAPACITY))
        # Wire format: "<handle>|<N>,<x>,<T>\n"; x is the challenge's own VDF
        # input, derived from the handle and the source binding (N-01), not g = 2.
        from src.vdf_selector.crypto_utils import base64url_decode_nopad, compute_client_binding
        handle, params = resp.rstrip(b"\n").split(b"|")
        self.assertTrue(handle)
        n, x, t = params.split(b",")
        expected = self.server.vdf_selector.challenge_input(
            base64url_decode_nopad(handle.decode("ascii")),
            compute_client_binding(CLIENT_IP, self.server.client_binding_strategy))
        self.assertEqual(int(x), expected)
        self.assertNotEqual(int(x), 2)
        self.assertEqual(int(t), FIXED_T)
        self.assertEqual(cs.get_escalation(CLIENT_IP), 1)
        m = self.server.get_server_metrics_snapshot()
        self.assertEqual(m["phase_a_attempts"], TEST_MAX_CONN + 1)
        self.assertEqual(m["phase_a_unchallenged_grants"], TEST_MAX_CONN)
        self.assertEqual(m["phase_a_challenge_required"], 1)
        self.assertEqual(m["phase_a_challenge_issued"], 1)
        self.assertEqual(self.server.pending_store.get_metrics_snapshot()["pending_current"], 1)


    # --- S1 fix: ambiguous send failure must retain pending entry ---

    # T1: Entry survives sendall OSError (§11.2 row 4).
    def test_challenge_send_failure_retains_pending_entry(self):
        self._escalate()
        ps = self.server.pending_store
        self.assertEqual(ps.current_count(), 0)
        sock = _PhaseASocket(fail_on=lambda d: d not in (VERDICT_WELCOME, VERDICT_CAPACITY))
        self._assert_paired(sock, live_before=0, active_before=0)
        self.assertEqual(ps.current_count(), 1)

    # T2: Dead counter is now live.
    def test_challenge_send_failure_increments_ambiguous_delivery(self):
        self._escalate()
        sock = _PhaseASocket(fail_on=lambda d: d not in (VERDICT_WELCOME, VERDICT_CAPACITY))
        self._assert_paired(sock, live_before=0, active_before=0)
        m = self.server.get_server_metrics_snapshot()
        self.assertEqual(m["phase_a_issue_ambiguous_delivery"], 1)

    # T3: Orphaned entry is reaped after TTL.
    def test_orphaned_entry_expires_at_ttl(self):
        self._escalate()
        ps = self.server.pending_store
        sock = _PhaseASocket(fail_on=lambda d: d not in (VERDICT_WELCOME, VERDICT_CAPACITY))
        self._assert_paired(sock, live_before=0, active_before=0)
        self.assertEqual(ps.current_count(), 1)
        with ps._lock:
            for entry in ps._entries.values():
                entry.expiry_monotonic = 0.0
        ps.cleanup()
        self.assertEqual(ps.current_count(), 0)
        self.assertGreaterEqual(
            ps.get_metrics_snapshot()["pending_expired"], 1)


if __name__ == "__main__":
    unittest.main()
