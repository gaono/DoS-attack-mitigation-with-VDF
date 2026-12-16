"""N-01 (decision log): every stateful challenge carries its own VDF input.

At dc37e1e a stateful challenge was the literal `N,g,T` with the parameter file's
fixed g, so y = g^(2^T) mod N was one value per T and one proof redeemed every
challenge with that T. The server now derives each challenge's input from its
handle (a CSPRNG token) and the source binding with the stateless protocol's
hash-to-Z_N* mapping (StatefulVDFSelector.challenge_input) and verifies against it.

In-process real ds.Server (the _TempServerMixin of test_phase_b_rejection_rows):
Phase A runs through SplitHandler.handle() with a socket double, Phase B through
_handle_phase_b. Every path is in a temp dir; nothing is written to <repo>/logs.
"""

import contextlib
import io
import math
import os
import sys
import unittest
from unittest import mock

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib
import src.dos.detection_server as ds
from src.dos.constants import DEFAULT_POLICY_VERSION, DEFAULT_SCOPE_ID
from src.vdf_selector.crypto_utils import (
    base64url_decode_nopad, compute_client_binding, compute_params_id,
    compute_scope_hash, derive_vdf_input_x)
from tests.dos.split_protocol.test_phase_b_rejection_rows import CLIENT, _N, _TempServerMixin


class _Socket:
    """One framed request in, every send recorded (pattern of
    test_split_phase_a_lifecycle._PhaseASocket)."""

    def __init__(self, line: bytes):
        self._buf = bytearray(line)
        self.sent = []

    def settimeout(self, _timeout):
        pass

    def recv(self, n):
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        return chunk

    def sendall(self, data):
        self.sent.append(bytes(data))

    def close(self):
        pass


def _solve(n, x, t):
    y = vdf_lib.evaluate_vdf(n, x, t)
    pi, _l = vdf_lib.generate_wesolowski_proof(n, x, t, y)
    return y, pi


class TestStatefulChallengeInput(_TempServerMixin, unittest.TestCase):

    def setUp(self):
        super().setUp()
        self.server = self.build_server("stateful")
        cs = self.server.connection_state
        for _ in range(3):  # build_server uses max_conn=3: the next request is challenged
            cs.check_rate(CLIENT[0])
            cs.note_handler_finished(CLIENT[0])

    def phase_a(self):
        """One Phase A through SplitHandler.handle(), as Server._handle_client runs it;
        returns (handle, N, input, T) from the challenge."""
        server = self.server
        with server.active_connection_lock:
            server.active_connection_count += 1
        sock = _Socket(b"A\n")
        with contextlib.redirect_stdout(io.StringIO()):
            ds.SplitHandler(sock, CLIENT, server, connection_id=1).handle()
        (resp,) = sock.sent
        handle, body = resp.decode("ascii").rstrip("\n").split("|", 1)
        n, x, t = (int(v) for v in body.split(","))
        return handle, n, x, t

    def redeem(self, handle, n, x, t, y, pi):
        return self.phase_b(self.server, f"B{handle}|{n},{x},{t},{y},{pi}".encode("ascii"))

    def test_a_proof_for_one_challenge_does_not_redeem_another(self):
        """The reproduction: at dc37e1e all three challenges carry g = 2, so the
        first assertion sees Welcome."""
        h1, n, x1, t = self.phase_a()
        h2, _, _x2, _ = self.phase_a()
        h3, _, x3, _ = self.phase_a()
        y1, pi1 = _solve(n, x1, t)
        # Replay challenge 1's whole body on handle 2.
        self.assertEqual(self.redeem(h2, n, x1, t, y1, pi1), ds.VERDICT_INVALID)
        # Echo challenge 3's own fields with challenge 1's proof.
        self.assertEqual(self.redeem(h3, n, x3, t, y1, pi1), ds.VERDICT_INVALID)
        # Control: challenge 1 redeems with its own proof, once.
        self.assertEqual(self.redeem(h1, n, x1, t, y1, pi1), ds.VERDICT_WELCOME)
        self.assertEqual(self.redeem(h1, n, x1, t, y1, pi1), ds.VERDICT_INVALID)

    def test_each_challenge_carries_its_own_input(self):
        issued = [self.phase_a() for _ in range(5)]
        sel = self.server.vdf_selector
        binding = compute_client_binding(CLIENT[0], self.server.client_binding_strategy)
        self.assertEqual(len({x for _h, _n, x, _t in issued}), 5)
        for handle, n, x, _t in issued:
            self.assertNotEqual(x, sel._g)
            self.assertTrue(2 <= x < n)
            self.assertEqual(math.gcd(x, n), 1)
            self.assertEqual(x, sel.challenge_input(base64url_decode_nopad(handle), binding))

    def test_the_fixed_generator_is_refused_as_the_input(self):
        """A client still echoing g (the pre-N-01 contract) is refused even with an
        honest proof for g; the library is never reached."""
        h, n, _x, t = self.phase_a()
        g = self.server.vdf_selector._g
        y, pi = _solve(n, g, t)
        with mock.patch.object(vdf_lib, "verify_wesolowski_proof",
                               wraps=vdf_lib.verify_wesolowski_proof) as lib_v:
            self.assertEqual(self.redeem(h, n, g, t, y, pi), ds.VERDICT_INVALID)
        lib_v.assert_not_called()

    def test_a_proof_for_t_minus_one_or_t_plus_one_is_refused(self):
        """A genuine proof on the challenge's own input, computed for T-1 or T+1, is
        refused whichever T the line echoes: that T fails the (N, input, T) check
        before the library is reached; the issued T fails the library."""
        for delta in (-1, 1):
            h, n, x, t = self.phase_a()
            y, pi = _solve(n, x, t + delta)
            # A genuine proof for T + delta: only the server's own T can refuse it.
            self.assertTrue(vdf_lib.verify_wesolowski_proof(n, x, t + delta, y, pi))
            with mock.patch.object(vdf_lib, "verify_wesolowski_proof",
                                   wraps=vdf_lib.verify_wesolowski_proof) as lib_v:
                self.assertEqual(self.redeem(h, n, x, t + delta, y, pi), ds.VERDICT_INVALID)
            lib_v.assert_not_called()
            h2, _, x2, _ = self.phase_a()
            y2, pi2 = _solve(n, x2, t + delta)
            with mock.patch.object(vdf_lib, "verify_wesolowski_proof",
                                   wraps=vdf_lib.verify_wesolowski_proof) as lib_v:
                self.assertEqual(self.redeem(h2, n, x2, t, y2, pi2), ds.VERDICT_INVALID)
            lib_v.assert_called_once()

    def test_challenge_input_depends_on_nonce_and_binding_only(self):
        sel = self.server.vdf_selector
        a, b = bytes(range(16)), bytes(range(1, 17))
        k1 = compute_client_binding("10.0.0.1", "full-ip")
        k2 = compute_client_binding("10.0.0.2", "full-ip")
        self.assertEqual(sel.challenge_input(a, k1), sel.challenge_input(a, k1))
        self.assertNotEqual(sel.challenge_input(a, k1), sel.challenge_input(b, k1))
        self.assertNotEqual(sel.challenge_input(a, k1), sel.challenge_input(a, k2))
        # Apart from a stateless token's input built on the same nonce bytes.
        stateless_x = derive_vdf_input_x(
            ts_bucket=0, nonce_id=a, client_binding=k1,
            scope_hash=compute_scope_hash(DEFAULT_SCOPE_ID), params_id=compute_params_id(_N),
            policy_version=DEFAULT_POLICY_VERSION, n=_N)
        self.assertNotEqual(sel.challenge_input(a, k1), stateless_x)


if __name__ == "__main__":
    unittest.main()
