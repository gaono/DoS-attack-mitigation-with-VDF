"""Application-level Phase B rejections are accounted in the verdict JSONL.

Every Phase B line that reaches the Phase B handler but is rejected before
proof verification (malformed, handle/token mismatch, pending-store
reservation failure) must emit one verdict row with a stable "reason" code
and JSON null for everything that was not authenticated. Transport failures
before a Phase B line is received must not produce a row. The last test runs
the real server process with --strict-exit and a verdict destination that
fails every write, and checks the process exit status.

All artifacts go to temp dirs; the subprocess runs from a temp copy of src/.
"""

import contextlib
import io
import json
import logging
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib
import src.dos.detection_server as ds
from src.dos.pending_store import ReserveResult, compute_handle_digest
from src.vdf_selector.crypto_utils import compute_client_binding

TEST_N_PRIME_BITS = 32
FIXED_T = 100
CLIENT = ("127.0.0.1", 50000)
_LOGGER_NAMES = ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger")
_N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_PRIME_BITS)
_NULL_FIELDS = ("verify_duration_ms", "T", "escalation")
_HISTORICAL_KEYS = {"ts", "handle_digest", "result", "verify_duration_ms", "T",
                    "escalation", "ip", "selector_mode"}


class _TempServerMixin:

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="phase_b_rows_")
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
        self.addCleanup(self._close_loggers)
        self.params_file = os.path.join(self.tmp, "params.txt")
        with open(self.params_file, "w") as f:
            f.write(f"{_N}\n2\n")
        self.key_file = os.path.join(self.tmp, "master.key")
        self.master_key = bytes(range(32))
        with open(self.key_file, "wb") as f:
            f.write(self.master_key)
        self.verdicts = os.path.join(self.tmp, "v.jsonl")

    @staticmethod
    def _close_loggers():
        for name in _LOGGER_NAMES:
            lg = logging.getLogger(name)
            for h in list(lg.handlers):
                h.close()
                lg.removeHandler(h)

    def build_server(self, selector_mode):
        kw = {}
        if selector_mode == "stateless":
            kw["master_key_file"] = self.key_file
        with contextlib.redirect_stdout(io.StringIO()):
            server = ds.Server(
                host="127.0.0.1", port=0, time_window=60, max_conn=3,
                growth_model="constant", randomness_factor=0.0, hold_time=0,
                selector_mode=selector_mode, protocol_mode="split",
                params_file=self.params_file, base_t=FIXED_T,
                record_lists="off", metrics_interval=0,
                metrics_csv_path=os.path.join(self.tmp, "metrics.csv"),
                stream_start_csv_path=os.path.join(self.tmp, "start.csv"),
                stream_end_csv_path=os.path.join(self.tmp, "end.csv"),
                verdicts_jsonl_path=self.verdicts, run_id="phase-b-rows", **kw)

        def close():
            for f in (server._stream_start_file, server._stream_end_file):
                if f is not None and not f.closed:
                    f.close()
            server._close_verdict_writer()
        self.addCleanup(close)
        return server

    def rows(self):
        with open(self.verdicts) as f:
            return [json.loads(l) for l in f if l.strip()]

    def phase_b(self, server, line, addr=CLIENT):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        handler = ds.SplitHandler(a, addr, server, connection_id=1)
        handler._handle_phase_b(line)
        a.shutdown(socket.SHUT_WR)
        return b.recv(4096)

    def assert_rejection_row(self, row, server, reason, handle_digest=None):
        self.assertEqual(set(row), _HISTORICAL_KEYS | {"reason"})
        self.assertEqual(row["reason"], reason)
        self.assertEqual(row["result"], "invalid")
        self.assertEqual(row["handle_digest"], handle_digest)
        for k in _NULL_FIELDS:
            self.assertIsNone(row[k], k)
        self.assertEqual(row["ip"], CLIENT[0])
        self.assertEqual(row["selector_mode"], server.selector_mode)
        self.assertIsInstance(row["ts"], float)


class TestStatefulRejectionRows(_TempServerMixin, unittest.TestCase):

    def setUp(self):
        super().setUp()
        self.server = self.build_server("stateful")

    def _line(self, handle):
        return f"B{handle}|{_N},2,{FIXED_T},1,1".encode("ascii")

    def test_malformed_emits_uncorrelated_row(self):
        resp = self.phase_b(self.server, b"Bnot-a-valid-phase-b")
        self.assertEqual(resp, ds.VERDICT_INVALID)
        (row,) = self.rows()
        self.assert_rejection_row(row, self.server, ds.PHASE_B_REJECT_MALFORMED)

    def test_non_ascii_malformed_emits_row(self):
        self.phase_b(self.server, b"B\xff\xfe|1,2,3,4,5")
        (row,) = self.rows()
        self.assert_rejection_row(row, self.server, "malformed_phase_b")

    def test_unknown_handle_emits_reservation_row(self):
        handle = "x" * 22
        self.phase_b(self.server, self._line(handle))
        (row,) = self.rows()
        self.assert_rejection_row(row, self.server, "reservation_unknown_handle",
                                  handle_digest=compute_handle_digest(handle))

    def test_binding_mismatch_row_has_no_stale_t_and_no_raw_handle(self):
        issued_t = 4242
        handle = self.server.pending_store.insert(
            challenge_t=issued_t,
            source_key=compute_client_binding("10.9.9.9", self.server.client_binding_strategy),
            escalation_at_issue=7)
        self.phase_b(self.server, self._line(handle))
        (row,) = self.rows()
        self.assert_rejection_row(
            row, self.server,
            ds.PHASE_B_REJECT_RESERVATION_PREFIX + ReserveResult.BINDING_MISMATCH.value,
            handle_digest=compute_handle_digest(handle))
        with open(self.verdicts) as f:
            text = f.read()
        self.assertNotIn(handle, text)

    def test_every_reserve_failure_maps_to_stable_code(self):
        for result in ReserveResult:
            if result is ReserveResult.OK:
                continue
            with patch.object(self.server.pending_store, "reserve_for_verification",
                              return_value=(result, None)):
                self.phase_b(self.server, self._line("y" * 22))
        reasons = [r["reason"] for r in self.rows()]
        self.assertEqual(reasons, ["reservation_" + r.value for r in ReserveResult
                                   if r is not ReserveResult.OK])

    def test_verified_row_schema_unchanged(self):
        handle = self.server.pending_store.insert(
            challenge_t=FIXED_T,
            source_key=compute_client_binding(CLIENT[0], self.server.client_binding_strategy),
            escalation_at_issue=2)
        self.phase_b(self.server, self._line(handle))
        (row,) = self.rows()
        self.assertEqual(set(row), _HISTORICAL_KEYS)
        self.assertEqual(row["T"], FIXED_T)
        self.assertEqual(row["escalation"], 2)
        self.assertNotIn("reason", row)


class TestStatelessRejectionRows(_TempServerMixin, unittest.TestCase):

    def setUp(self):
        super().setUp()
        self.server = self.build_server("stateless")
        # A stale selector-wide T must never leak into an early rejection.
        self.server.vdf_selector.last_challenge_t = 987654

    def test_malformed_emits_row_with_null_t(self):
        self.phase_b(self.server, b"Bgarbage")
        (row,) = self.rows()
        self.assert_rejection_row(row, self.server, "malformed_phase_b")

    def test_token_mismatch_emits_row_without_token(self):
        _t, challenge = self.server.vdf_selector.issue_challenge(CLIENT[0], 1)
        token = challenge.decode("ascii").split(",")[0]
        other = ("A" if token[0] != "A" else "B") + token[1:]
        resp = self.phase_b(self.server, f"B{token}|{other},1,1".encode("ascii"))
        self.assertEqual(resp, ds.VERDICT_INVALID)
        (row,) = self.rows()
        self.assert_rejection_row(row, self.server, "handle_token_mismatch")
        with open(self.verdicts) as f:
            text = f.read()
        self.assertNotIn(token, text)
        self.assertNotIn(other, text)
        self.assertNotIn(self.master_key.hex(), text)
        self.assertNotIn("987654", text)
        self.assertEqual(
            self.server.get_server_metrics_snapshot()["phase_b_handle_token_mismatch"], 1)


class TestTransportFailuresEmitNoRow(_TempServerMixin, unittest.TestCase):

    def _drive(self, payload):
        server = self.build_server("stateful")
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        b.sendall(payload)
        b.shutdown(socket.SHUT_WR)
        with contextlib.redirect_stdout(io.StringIO()):
            ds.SplitHandler(a, CLIENT, server, connection_id=1).handle()
        return server

    def test_eof_before_frame(self):
        self._drive(b"")
        self.assertEqual(self.rows(), [])

    def test_eof_mid_phase_b_line(self):
        server = self._drive(b"Bpartial-line-without-newline")
        self.assertEqual(self.rows(), [])
        self.assertEqual(server.get_server_metrics_snapshot()["phase_b_attempts"], 0)

    def test_non_phase_b_framing_error(self):
        self._drive(b"Z\n")
        self.assertEqual(self.rows(), [])

    def test_phase_b_line_through_handle_emits_row(self):
        self._drive(b"Bjunk\n")
        (row,) = self.rows()
        self.assertEqual(row["reason"], "malformed_phase_b")


def _free_port():
    for port in range(43000, 44000):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    pytest.fail("no free port in 43000-43999")


@unittest.skipUnless(os.path.exists("/dev/full"), "needs /dev/full")
class TestProcessExitReflectsVerdictLoss(unittest.TestCase):
    """End to end: the real server process, --strict-exit, and a verdict
    destination whose every flush fails (ENOSPC)."""

    def test_strict_exit_status_is_failure(self):
        tmp = tempfile.mkdtemp(prefix="phase_b_exit_")
        self.addCleanup(shutil.rmtree, tmp, True)
        # Run from a temp copy of src/ so the server's logs/ lands in tmp.
        shutil.copytree(os.path.join(PROJECT_ROOT, "src"), os.path.join(tmp, "src"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        params = os.path.join(tmp, "params.txt")
        with open(params, "w") as f:
            f.write(f"{_N}\n2\n")
        port = _free_port()
        env = {k: v for k, v in os.environ.items() if k != "VDF_TRACE_FILE"}
        env["PYTHONPATH"] = tmp
        proc = subprocess.Popen(
            [sys.executable, "-m", "src.dos.detection_server",
             "--host", "127.0.0.1", "--port", str(port),
             "--selector-mode", "stateful", "--protocol-mode", "split",
             "--growth-model", "constant", "--base-t", str(FIXED_T),
             "--params-file", params, "--metrics-interval", "0",
             "--drain-timeout", "5", "--strict-exit",
             "--metrics-csv-path", os.path.join(tmp, "m.csv"),
             "--stream-start-csv-path", os.path.join(tmp, "s.csv"),
             "--stream-end-csv-path", os.path.join(tmp, "e.csv"),
             "--verdicts-jsonl-path", "/dev/full"],
            cwd=tmp, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        deadline = time.monotonic() + 15
        resp = None
        while time.monotonic() < deadline and resp is None:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                    s.sendall(b"Bjunk\n")
                    resp = s.recv(4096)
            except OSError:
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
        self.assertEqual(resp, ds.VERDICT_INVALID)
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=30)
        self.assertEqual(proc.returncode, ds.EXIT_SERVER_FAILURE, out + err)
        term = [l for l in out.splitlines() if l.startswith("[*] TERMINATION ")]
        self.assertEqual(len(term), 1, out)
        self.assertIn("reason=verdict evidence incomplete: verdict write failed", term[0])
        self.assertIn("verdict JSONL evidence lost", err)


if __name__ == "__main__":
    unittest.main()
