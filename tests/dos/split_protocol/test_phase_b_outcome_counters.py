"""Phase B outcome counters count the classified outcome, not verdict delivery.

phase_b_successes / phase_b_failures record the server's terminal
classification of a Phase B request (valid, or invalid/rejected). A failure to
send the verdict to the client is a transport event: it must not erase or alter
an already determined outcome, and the verdict evidence row is still written.
Each terminal classification is counted exactly once, so once every attempt has
settled

    phase_b_attempts == phase_b_successes + phase_b_failures

Verification outcome, verdict-artifact recording, socket delivery and the
server's failure state are asserted separately. Every case drives
SplitHandler._handle_phase_b in-process with a socket double; no networking or
thread scheduling is involved.
"""

import os
import sys
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib
import src.dos.detection_server as ds
from src.vdf_selector.crypto_utils import (
    base64url_decode_nopad, compute_client_binding, derive_vdf_input_x)
from src.vdf_selector.stateless_token import TokenParser
from tests.dos.split_protocol.test_phase_b_rejection_rows import (
    CLIENT, FIXED_T, _N, _TempServerMixin)


class _Conn:
    """Socket double recording every verdict the handler tries to send.

    With fail=True every sendall raises OSError after recording the payload, so
    a test can prove the verdict (hence the classification) was determined
    before delivery failed. on_send, if set, runs before the send outcome, to
    observe server state at the moment of delivery."""

    def __init__(self, fail, on_send=None):
        self.fail = fail
        self.on_send = on_send
        self.sent = []
        self.raised = 0

    def sendall(self, data):
        self.sent.append(bytes(data))
        if self.on_send is not None:
            self.on_send()
        if self.fail:
            self.raised += 1
            raise OSError("simulated verdict send failure")

    def close(self):
        pass


class _BrokenVerdictFile:
    """Verdict destination whose every write fails (artifact loss)."""

    def write(self, _s):
        raise OSError("simulated verdict write failure")

    def flush(self):
        pass

    def close(self):
        pass


class _OutcomeMixin(_TempServerMixin):

    def drive(self, server, line, fail, on_send=None):
        conn = _Conn(fail, on_send)
        ds.SplitHandler(conn, CLIENT, server, connection_id=1)._handle_phase_b(line)
        return conn

    def counters(self, server):
        m = server.get_server_metrics_snapshot()
        return m["phase_b_attempts"], m["phase_b_successes"], m["phase_b_failures"]

    def assert_delivery(self, conn, fail, verdict):
        """Exactly one verdict was attempted; it raised iff fail."""
        self.assertEqual(conn.sent, [verdict])
        self.assertEqual(conn.raised, 1 if fail else 0)

    def assert_no_artifact_failure(self, server):
        self.assertEqual(server.verdict_evidence_status(), (None, 0))
        self.assertIsNone(server._failure_reason)


class TestStatefulVerifiedOutcome(_OutcomeMixin, unittest.TestCase):

    def setUp(self):
        super().setUp()
        self.server = self.build_server("stateful")

    def _insert(self):
        return self.server.pending_store.insert(
            challenge_t=FIXED_T,
            source_key=compute_client_binding(CLIENT[0], self.server.client_binding_strategy),
            escalation_at_issue=2)

    def _line(self, handle, valid):
        handle = self._insert() if handle is None else handle
        # N-01: the handle's own VDF input, not the fixed g.
        x = self.server.vdf_selector.challenge_input(
            base64url_decode_nopad(handle),
            compute_client_binding(CLIENT[0], self.server.client_binding_strategy))
        if valid:
            y = vdf_lib.evaluate_vdf(_N, x, FIXED_T)
            pi, _l = vdf_lib.generate_wesolowski_proof(_N, x, FIXED_T, y)
        else:
            y, pi = 1, 1
        return f"B{handle}|{_N},{x},{FIXED_T},{y},{pi}".encode()

    def _check(self, valid, fail):
        conn = self.drive(self.server, self._line(None, valid), fail)
        self.assert_delivery(conn, fail, ds.VERDICT_WELCOME if valid else ds.VERDICT_INVALID)
        self.assertEqual(self.counters(self.server), (1, 1, 0) if valid else (1, 0, 1))
        (row,) = self.rows()
        self.assertEqual(row["result"], "valid" if valid else "invalid")
        self.assertEqual(row["T"], FIXED_T)
        self.assertEqual(row["escalation"], 2)
        self.assert_no_artifact_failure(self.server)

    def test_valid_send_fails_counts_success(self):
        self._check(valid=True, fail=True)

    def test_invalid_send_fails_counts_failure(self):
        self._check(valid=False, fail=True)

    def test_valid_send_ok_counts_success_once(self):
        self._check(valid=True, fail=False)

    def test_invalid_send_ok_counts_failure_once(self):
        self._check(valid=False, fail=False)


class TestStatelessVerifiedOutcome(_OutcomeMixin, unittest.TestCase):

    def setUp(self):
        super().setUp()
        self.server = self.build_server("stateless")
        self.sel = self.server.vdf_selector

    def _line(self, valid):
        t, challenge = self.sel.issue_challenge(CLIENT[0], 1)
        token_b64 = challenge.decode("ascii").split(",")[0]
        if valid:
            token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
            x = derive_vdf_input_x(
                ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
                client_binding=token.client_binding, scope_hash=token.scope_hash,
                params_id=token.params_id, policy_version=token.policy_version,
                n=self.sel._n)
            y = vdf_lib.evaluate_vdf(self.sel._n, x, token.difficulty_t)
            pi, _l = vdf_lib.generate_wesolowski_proof(self.sel._n, x, token.difficulty_t, y)
        else:
            y, pi = 1, 1
        return t, f"B{token_b64}|{token_b64},{y},{pi}".encode("ascii")

    def _check(self, valid, fail):
        t, line = self._line(valid)
        conn = self.drive(self.server, line, fail)
        self.assert_delivery(conn, fail, ds.VERDICT_WELCOME if valid else ds.VERDICT_INVALID)
        self.assertEqual(self.counters(self.server), (1, 1, 0) if valid else (1, 0, 1))
        # The selector's own classification, independent of delivery.
        sel_m = self.sel.get_metrics_snapshot()
        self.assertEqual(sel_m["proofs_accepted_total"], 1 if valid else 0)
        (row,) = self.rows()
        self.assertEqual(row["result"], "valid" if valid else "invalid")
        self.assertEqual(row["reason"], "ok" if valid else "invalid_vdf")
        self.assertEqual(row["T"], t)  # request-local authenticated T
        self.assert_no_artifact_failure(self.server)

    def test_valid_send_fails_counts_success(self):
        self._check(valid=True, fail=True)

    def test_invalid_send_fails_counts_failure(self):
        self._check(valid=False, fail=True)

    def test_valid_send_ok_counts_success_once(self):
        self._check(valid=True, fail=False)

    def test_invalid_send_ok_counts_failure_once(self):
        self._check(valid=False, fail=False)


class TestEarlyRejectionSendFailure(_OutcomeMixin, unittest.TestCase):
    """Rejections before proof verification already counted independently of
    delivery; this pins that behaviour."""

    def _check(self, mode, line, reason):
        server = self.build_server(mode)
        conn = self.drive(server, line, fail=True)
        self.assert_delivery(conn, True, ds.VERDICT_INVALID)
        self.assertEqual(self.counters(server), (1, 0, 1))
        (row,) = self.rows()
        self.assertEqual(row["reason"], reason)
        self.assert_no_artifact_failure(server)

    def test_stateful_malformed(self):
        self._check("stateful", b"Bnot-a-valid-phase-b", ds.PHASE_B_REJECT_MALFORMED)

    def test_stateful_reservation_rejected(self):
        self._check("stateful", f"B{'x' * 22}|{_N},2,{FIXED_T},1,1".encode(),
                    "reservation_unknown_handle")

    def test_stateless_malformed(self):
        self._check("stateless", b"Bgarbage", ds.PHASE_B_REJECT_MALFORMED)

    def test_stateless_token_mismatch(self):
        server_probe = self.build_server("stateless")
        _t, challenge = server_probe.vdf_selector.issue_challenge(CLIENT[0], 1)
        token = challenge.decode("ascii").split(",")[0]
        other = ("A" if token[0] != "A" else "B") + token[1:]
        # Fresh server so the verdict file holds only this request's row.
        self.verdicts = os.path.join(self.tmp, "v2.jsonl")
        self._check("stateless", f"B{token}|{other},1,1".encode("ascii"),
                    ds.PHASE_B_REJECT_HANDLE_TOKEN_MISMATCH)


class TestOutcomeOrdering(_OutcomeMixin, unittest.TestCase):
    """The outcome is counted after its verdict row is written and before the
    verdict is sent: delivery can neither erase nor precede the count."""

    def _check(self, mode, line_fn, expected):
        server = self.build_server(mode)
        seen = {}

        def at_send():
            seen["counters"] = self.counters(server)
            seen["rows"] = len(self.rows())

        self.drive(server, line_fn(server), fail=True, on_send=at_send)
        self.assertEqual(seen, {"counters": expected, "rows": 1})
        self.assertEqual(self.counters(server), expected)

    def test_stateful_verified_invalid(self):
        def line(server):
            handle = server.pending_store.insert(
                challenge_t=FIXED_T,
                source_key=compute_client_binding(CLIENT[0], server.client_binding_strategy),
                escalation_at_issue=1)
            return f"B{handle}|{_N},2,{FIXED_T},1,1".encode()
        self._check("stateful", line, (1, 0, 1))

    def test_stateless_verified_invalid(self):
        def line(server):
            _t, ch = server.vdf_selector.issue_challenge(CLIENT[0], 1)
            tok = ch.decode("ascii").split(",")[0]
            return f"B{tok}|{tok},1,1".encode("ascii")
        self._check("stateless", line, (1, 0, 1))


class TestArtifactLossIsSeparate(_OutcomeMixin, unittest.TestCase):
    """A verdict-artifact failure stays a separate fail-closed event: the
    classified outcome is still counted, the lost record is accounted, and a
    failed delivery does not change either."""

    def _check(self, mode, line_fn, expected):
        server = self.build_server(mode)
        server._verdicts_jsonl_file.close()
        server._verdicts_jsonl_file = _BrokenVerdictFile()
        conn = self.drive(server, line_fn(server), fail=True)
        self.assertEqual(conn.raised, 1)
        self.assertEqual(self.counters(server), expected)
        reason, lost = server.verdict_evidence_status()
        self.assertIn("verdict write failed", reason)
        self.assertEqual(lost, 1)

    def test_stateful_verified(self):
        def line(server):
            handle = server.pending_store.insert(
                challenge_t=FIXED_T,
                source_key=compute_client_binding(CLIENT[0], server.client_binding_strategy),
                escalation_at_issue=1)
            return f"B{handle}|{_N},2,{FIXED_T},1,1".encode()
        self._check("stateful", line, (1, 0, 1))

    def test_stateless_verified(self):
        def line(server):
            _t, ch = server.vdf_selector.issue_challenge(CLIENT[0], 1)
            tok = ch.decode("ascii").split(",")[0]
            return f"B{tok}|{tok},1,1".encode("ascii")
        self._check("stateless", line, (1, 0, 1))


class TestSettledInvariant(_OutcomeMixin, unittest.TestCase):
    """attempts == successes + failures after every settled attempt, over a
    mixed sequence of outcomes and delivery results in both modes."""

    def test_mixed_sequence(self):
        for mode in ("stateful", "stateless"):
            with self.subTest(mode=mode):
                self.verdicts = os.path.join(self.tmp, f"{mode}.jsonl")
                server = self.build_server(mode)
                lines = [b"Bgarbage"]
                if mode == "stateful":
                    for _ in range(2):
                        h = server.pending_store.insert(
                            challenge_t=FIXED_T,
                            source_key=compute_client_binding(
                                CLIENT[0], server.client_binding_strategy),
                            escalation_at_issue=1)
                        lines.append(f"B{h}|{_N},2,{FIXED_T},1,1".encode())
                else:
                    for _ in range(2):
                        _t, ch = server.vdf_selector.issue_challenge(CLIENT[0], 1)
                        tok = ch.decode("ascii").split(",")[0]
                        lines.append(f"B{tok}|{tok},1,1".encode("ascii"))
                for i, line in enumerate(lines * 2):
                    self.drive(server, line, fail=bool(i % 2))
                    a, s, f = self.counters(server)
                    self.assertEqual(a, i + 1)
                    self.assertEqual(a, s + f)
                self.assertEqual(len(self.rows()), len(lines) * 2)


if __name__ == "__main__":
    unittest.main()
