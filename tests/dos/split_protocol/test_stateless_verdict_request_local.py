"""Stateless Phase B verdict evidence is request-local.

Drives the real ``SplitHandler`` stateless Phase B path against a real
``StatelessVDFSelector`` on a stub server whose verdict writer only captures
rows in memory (no files are written). Proves the verdict ``"T"`` is the T
authenticated by that request's own verification (JSON null when the token
was never authenticated) and that interleaved handlers cannot observe each
other's T. Concurrency is coordinated with ``threading.Event`` (no sleeps).
"""

import json
import logging
import os
import sys
import threading
import unittest
from unittest.mock import MagicMock

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, PROJECT_ROOT)

from src.dos.constants import SELECTOR_MODE_STATELESS, CLIENT_BINDING_STRATEGY_FULL_IP
from src.dos.detection_server import SplitHandler, RECORD_LISTS_OFF
from src.dos.split_framing import VERDICT_WELCOME, VERDICT_INVALID, validate_startup_framing
from src.vdf import wesolowski_library as vdf_lib
from src.vdf_selector import stateless_vdf_selector as selector_module
from src.vdf_selector.crypto_utils import (
    base64url_decode_nopad,
    base64url_encode_nopad,
    derive_vdf_input_x,
)
from src.vdf_selector.stateless_token import TokenParser
from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector

TEST_N_BITS = 64
BASE_T = 4
CLIENT_IP = "10.7.7.7"
CLIENT_ADDR = (CLIENT_IP, 41000)
EVENT_TIMEOUT_S = 30.0


class _ReqSocket:
    """Minimal socket double serving one framed request and recording sends."""

    def __init__(self, request: bytes):
        self._buf = bytearray(request)
        self.sent = []

    def settimeout(self, _t):
        pass

    def recv(self, n):
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        return chunk

    def sendall(self, data):
        self.sent.append(bytes(data))

    def close(self):
        pass


def _build_stub_server():
    n = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)
    logger = logging.getLogger("test.stateless_verdict_request_local")
    logger.addHandler(logging.NullHandler())
    selector = StatelessVDFSelector(
        n=n, g=2, master_key=os.urandom(32), logger=logger,
        min_difficulty_t=BASE_T, max_difficulty_t=BASE_T * 1000,
        growth_model="linear", randomness_factor=0.0,
        client_binding_strategy=CLIENT_BINDING_STRATEGY_FULL_IP,
    )
    server = MagicMock()
    server.vdf_selector = selector
    server.selector_mode = SELECTOR_MODE_STATELESS
    server.client_binding_strategy = CLIENT_BINDING_STRATEGY_FULL_IP
    server._framing_sizes = validate_startup_framing(n)
    server.split_read_timeout = 5.0
    server.active_connection_lock = threading.Lock()
    server.active_connection_count = 0
    server.record_lists = RECORD_LISTS_OFF

    rows = []
    rows_lock = threading.Lock()

    def capture(record):
        # Round-trip through JSON exactly as the real writer serialises rows.
        with rows_lock:
            rows.append(json.loads(json.dumps(record)))

    server._write_verdict_jsonl = capture
    server.rows = rows
    return server


def _issue(server, escalation):
    t, challenge = server.vdf_selector.issue_challenge(CLIENT_IP, escalation)
    return t, challenge.decode("ascii").split(",")[0]


def _solve(server, token_b64):
    sel = server.vdf_selector
    token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
    x = derive_vdf_input_x(
        ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
        client_binding=token.client_binding, scope_hash=token.scope_hash,
        params_id=token.params_id, policy_version=token.policy_version,
        n=sel._n)
    y = vdf_lib.evaluate_vdf(sel._n, x, token.difficulty_t)
    pi, _l = vdf_lib.generate_wesolowski_proof(sel._n, x, token.difficulty_t, y)
    return y, pi


def _tamper_tag(token_b64):
    raw = bytearray(base64url_decode_nopad(token_b64))
    raw[-1] ^= 0x01  # last byte is inside the HMAC tag
    return base64url_encode_nopad(bytes(raw))


def _phase_b(server, token_b64, y, pi):
    sock = _ReqSocket(f"B{token_b64}|{token_b64},{y},{pi}\n".encode("ascii"))
    with server.active_connection_lock:
        server.active_connection_count += 1
    SplitHandler(sock, CLIENT_ADDR, server, 0).handle()
    return sock


class TestStatelessVerdictRequestLocal(unittest.TestCase):

    def setUp(self):
        self.server = _build_stub_server()

    def test_success_row_records_own_t(self):
        t, token = _issue(self.server, 3)
        sock = _phase_b(self.server, token, *_solve(self.server, token))
        self.assertEqual(sock.sent, [VERDICT_WELCOME])
        self.assertEqual(len(self.server.rows), 1)
        row = self.server.rows[0]
        self.assertEqual(row["result"], "valid")
        self.assertEqual(row["T"], t)
        self.assertEqual(row["reason"], "ok")

    def test_proof_failure_row_records_authenticated_t(self):
        t, token = _issue(self.server, 2)
        y, pi = _solve(self.server, token)
        sock = _phase_b(self.server, token, (y + 1) % self.server.vdf_selector._n, pi)
        self.assertEqual(sock.sent, [VERDICT_INVALID])
        row = self.server.rows[0]
        self.assertEqual(row["result"], "invalid")
        self.assertEqual(row["T"], t)
        self.assertEqual(row["reason"], "invalid_vdf")

    def test_hmac_failure_row_records_null_t(self):
        _t, token = _issue(self.server, 2)
        y, pi = _solve(self.server, token)
        sock = _phase_b(self.server, _tamper_tag(token), y, pi)
        self.assertEqual(sock.sent, [VERDICT_INVALID])
        row = self.server.rows[0]
        self.assertEqual(row["result"], "invalid")
        self.assertIsNone(row["T"])
        self.assertEqual(row["reason"], "bad_hmac")

    def test_valid_then_early_rejection_does_not_leak_t(self):
        t, token = _issue(self.server, 5)
        y, pi = _solve(self.server, token)
        _phase_b(self.server, token, y, pi)
        _phase_b(self.server, _tamper_tag(token), y, pi)
        first, second = self.server.rows
        self.assertEqual(first["T"], t)
        self.assertEqual(second["result"], "invalid")
        self.assertIsNone(second["T"])

    def test_replay_rejected_with_its_own_t(self):
        t, token = _issue(self.server, 1)
        y, pi = _solve(self.server, token)
        first = _phase_b(self.server, token, y, pi)
        replay = _phase_b(self.server, token, y, pi)
        self.assertEqual(first.sent, [VERDICT_WELCOME])
        self.assertEqual(replay.sent, [VERDICT_INVALID])
        self.assertEqual(self.server.rows[1]["reason"], "replay")
        self.assertEqual(self.server.rows[1]["T"], t)

    def test_interleaved_handlers_do_not_cross_contaminate(self):
        """Handler A is held inside VDF verification while handler B runs to
        completion and writes its verdict; A's row must still carry T_A."""
        t_a, token_a = _issue(self.server, 2)
        t_b, token_b = _issue(self.server, 7)
        self.assertNotEqual(t_a, t_b)
        sol_a = _solve(self.server, token_a)
        sol_b = _solve(self.server, token_b)

        a_in_verify = threading.Event()
        release_a = threading.Event()
        real_verify = selector_module.verify_wesolowski_proof

        def gated_verify(n, x, t, y, pi):
            if t == t_a:
                a_in_verify.set()
                if not release_a.wait(EVENT_TIMEOUT_S):
                    raise AssertionError("release_a never set")
            return real_verify(n, x, t, y, pi)

        orig = selector_module.verify_wesolowski_proof
        selector_module.verify_wesolowski_proof = gated_verify
        self.addCleanup(setattr, selector_module, "verify_wesolowski_proof", orig)

        sock_a = {}
        thread_a = threading.Thread(
            target=lambda: sock_a.setdefault("s", _phase_b(self.server, token_a, *sol_a)))
        thread_a.start()
        try:
            self.assertTrue(a_in_verify.wait(EVENT_TIMEOUT_S))
            sock_b = _phase_b(self.server, token_b, *sol_b)
            # B's verdict is fully written before A is allowed to continue.
            self.assertEqual(len(self.server.rows), 1)
        finally:
            release_a.set()
            thread_a.join(EVENT_TIMEOUT_S)
        self.assertFalse(thread_a.is_alive())

        self.assertEqual(sock_b.sent, [VERDICT_WELCOME])
        self.assertEqual(sock_a["s"].sent, [VERDICT_WELCOME])
        row_b, row_a = self.server.rows
        self.assertEqual(row_b["T"], t_b)
        self.assertEqual(row_a["T"], t_a)


if __name__ == "__main__":
    unittest.main()
