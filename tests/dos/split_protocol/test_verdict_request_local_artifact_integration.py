"""Request-local stateless verify results through the real verdict writer.

Integration of the two verdict fixes: the stateless Phase B row takes "T" and
"reason" from the request's own StatelessVerifyResult, and it is persisted by
the fail-closed verdict writer. Drives SplitHandler._handle_phase_b on a real
split-mode Server with a real StatelessVDFSelector. Every artifact goes to a
temp dir: the module-level log paths are patched for each test.
"""

import contextlib
import io
import json
import logging
import os
import shutil
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib
import src.dos.detection_server as ds
from src.vdf_selector.crypto_utils import base64url_decode_nopad, derive_vdf_input_x
from src.vdf_selector.stateless_token import TokenParser

TEST_N_PRIME_BITS = 32
FIXED_T = 100
CLIENT = ("127.0.0.1", 50000)
_LOGGER_NAMES = ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger")
_N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_PRIME_BITS)


class _CapturingFailingFile:
    """Keeps every written chunk; every flush fails (output device full)."""

    def __init__(self):
        self.written = []
        self.calls = []

    def write(self, data):
        self.calls.append("write")
        self.written.append(data)
        return len(data)

    def flush(self):
        self.calls.append("flush")
        raise OSError(28, "No space left on device")

    def close(self):
        self.calls.append("close")


class _StatelessServerMixin:

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="verdict_integration_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        logs = os.path.join(self.tmp, "logs")
        for name, base in (("LOGS_DIR", ""),
                           ("ATTACK_LOG_FILENAME", "dos_detection.log"),
                           ("CONN_START_LOG_FILENAME", "connections_start.log"),
                           ("CONN_START_CSV_FILENAME", "connections_start.csv"),
                           ("CONN_START_SORTED_LOG_FILENAME", "connections_start_sorted.log"),
                           ("CONN_END_SORTED_CSV_FILENAME", "connections_end_sorted.csv"),
                           ("CONN_END_LOG_FILENAME", "connections_end.log"),
                           ("CONN_END_SORTED_LOG_FILENAME", "connections_end_sorted.log"),
                           ("METRICS_CSV_FILENAME", "server_metrics.csv"),
                           ("VERDICTS_JSONL_FILENAME", "phase_b_verdicts.jsonl")):
            p = patch.object(ds, name, os.path.join(logs, base) if base else logs)
            p.start()
            self.addCleanup(p.stop)
        env = patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("VDF_TRACE_FILE", None)
        # _cleanup() calls logging.shutdown(); keep it from closing handlers
        # that belong to the test runner.
        p = patch.object(ds.logging, "shutdown")
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(self._close_loggers)
        params_file = os.path.join(self.tmp, "params.txt")
        with open(params_file, "w") as f:
            f.write(f"{_N}\n2\n")
        key_file = os.path.join(self.tmp, "master.key")
        self.master_key = bytes(range(32))
        with open(key_file, "wb") as f:
            f.write(self.master_key)
        self.verdicts = os.path.join(self.tmp, "v.jsonl")
        with contextlib.redirect_stdout(io.StringIO()):
            self.server = ds.Server(
                host="127.0.0.1", port=0, time_window=60, max_conn=3,
                growth_model="constant", randomness_factor=0.0, hold_time=0,
                selector_mode="stateless", protocol_mode="split",
                params_file=params_file, base_t=FIXED_T,
                record_lists="off", metrics_interval=0,
                metrics_csv_path=os.path.join(self.tmp, "metrics.csv"),
                stream_start_csv_path=os.path.join(self.tmp, "start.csv"),
                stream_end_csv_path=os.path.join(self.tmp, "end.csv"),
                verdicts_jsonl_path=self.verdicts, run_id="verdict-integration",
                master_key_file=key_file)
        self.addCleanup(self._close_server_files)
        self.sel = self.server.vdf_selector

    @staticmethod
    def _close_loggers():
        for name in _LOGGER_NAMES:
            lg = logging.getLogger(name)
            for h in list(lg.handlers):
                h.close()
                lg.removeHandler(h)

    def _close_server_files(self):
        for f in (self.server._stream_start_file, self.server._stream_end_file):
            if f is not None and not f.closed:
                f.close()
        self.server._close_verdict_writer()

    def rows(self):
        with open(self.verdicts) as f:
            return [json.loads(l) for l in f if l.strip()]

    def issue(self):
        t, challenge = self.sel.issue_challenge(CLIENT[0], 1)
        return t, challenge.decode("ascii").split(",")[0]

    def solve(self, token_b64):
        token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
        x = derive_vdf_input_x(
            ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
            client_binding=token.client_binding, scope_hash=token.scope_hash,
            params_id=token.params_id, policy_version=token.policy_version,
            n=self.sel._n)
        y = vdf_lib.evaluate_vdf(self.sel._n, x, token.difficulty_t)
        pi, _l = vdf_lib.generate_wesolowski_proof(self.sel._n, x, token.difficulty_t, y)
        return y, pi

    def phase_b(self, line):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        ds.SplitHandler(a, CLIENT, self.server, connection_id=1)._handle_phase_b(line)
        a.shutdown(socket.SHUT_WR)
        return b.recv(4096)

    def run_cleanup(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.server._cleanup()
        return out.getvalue(), err.getvalue()


class TestAuthenticatedRejectionRows(_StatelessServerMixin, unittest.TestCase):
    """Rejections after token HMAC authentication record the request's own
    authenticated T and the verifier's reason code, one row per attempt."""

    def _assert_single_authenticated_row(self, t, reason, token):
        resp = self.phase_b(f"B{token}|{token},1,1".encode("ascii"))
        self.assertEqual(resp, ds.VERDICT_INVALID)
        (row,) = self.rows()
        self.assertEqual(row["result"], "invalid")
        self.assertEqual(row["T"], t)
        self.assertEqual(row["reason"], reason)
        with open(self.verdicts) as f:
            self.assertNotIn(token, f.read())

    def test_wrong_policy_after_hmac(self):
        t, token = self.issue()
        self.sel._policy_version += 1
        self._assert_single_authenticated_row(t, "wrong_policy", token)

    def test_wrong_params_id_after_hmac(self):
        t, token = self.issue()
        self.sel._params_id = bytes(len(self.sel._params_id))
        self._assert_single_authenticated_row(t, "wrong_params_id", token)

    def test_bad_difficulty_after_hmac(self):
        t, token = self.issue()
        self.sel._max_difficulty_t = t - 1
        self._assert_single_authenticated_row(t, "bad_difficulty", token)

    def test_authenticated_then_early_rejections_do_not_leak_t(self):
        t, token = self.issue()
        y, pi = self.solve(token)
        self.phase_b(f"B{token}|{token},{(y + 1) % self.sel._n},{pi}".encode("ascii"))
        other = ("A" if token[0] != "A" else "B") + token[1:]
        self.phase_b(f"B{token}|{other},1,1".encode("ascii"))
        self.phase_b(b"Bgarbage")
        first, mismatch, malformed = self.rows()
        self.assertEqual((first["T"], first["reason"]), (t, "invalid_vdf"))
        self.assertEqual(mismatch["reason"], "handle_token_mismatch")
        self.assertEqual(malformed["reason"], "malformed_phase_b")
        self.assertIsNone(mismatch["T"])
        self.assertIsNone(malformed["T"])


class TestAuthenticatedRejectionThenWriterFailure(_StatelessServerMixin, unittest.TestCase):

    def test_request_local_row_then_output_failure_fails_run_once(self):
        # (a) the token authenticates; (b) the proof is rejected.
        t, token = self.issue()
        y, pi = self.solve(token)
        real = self.server._verdicts_jsonl_file
        self.addCleanup(real.close)
        fake = _CapturingFailingFile()
        self.server._verdicts_jsonl_file = fake

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            resp = self.phase_b(
                f"B{token}|{token},{(y + 1) % self.sel._n},{pi}".encode("ascii"))
            # A later attempt must not be written through the failed writer.
            self.phase_b(b"Bgarbage")
        self.assertEqual(resp, ds.VERDICT_INVALID)

        # (c) the one row written for the request carries its own T and reason.
        self.assertEqual(len(fake.written), 1)
        row = json.loads(fake.written[0])
        self.assertEqual(row["result"], "invalid")
        self.assertEqual(row["T"], t)
        self.assertEqual(row["reason"], "invalid_vdf")
        self.assertNotIn(token, fake.written[0])

        # (d)+(f) the output failure is recorded once, with no retry and no
        # second row for the same request; the later attempt is counted lost.
        self.assertEqual(fake.calls, ["write", "flush"])
        reason, lost = self.server.verdict_evidence_status()
        self.assertIn("verdict write failed: OSError", reason)
        self.assertEqual(lost, 2)
        self.assertEqual(err.getvalue().count("verdict JSONL evidence lost"), 1)

        # (e) the run is marked failed.
        out, cleanup_err = self.run_cleanup()
        self.assertEqual(self.server._exit_status, ds.EXIT_SERVER_FAILURE)
        term = [l for l in out.splitlines() if l.startswith("[*] TERMINATION ")]
        self.assertEqual(len(term), 1, out)
        self.assertIn("reason=verdict evidence incomplete: verdict write failed", term[0])
        self.assertTrue(term[0].endswith(f"exit={ds.EXIT_SERVER_FAILURE}"))
        self.assertIn("lost_records=2", out)
        for text in (out, cleanup_err, err.getvalue()):
            self.assertNotIn(token, text)
            self.assertNotIn(self.master_key.hex(), text)


if __name__ == "__main__":
    unittest.main()
