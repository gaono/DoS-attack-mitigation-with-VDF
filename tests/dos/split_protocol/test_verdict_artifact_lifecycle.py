"""Verdict JSONL artifact lifecycle: required evidence fails closed.

In-process tests of Server's verdict writer: parent-directory creation, fatal
open failure, write/flush/close failure accounting, write-after-close refusal,
and the exit status resolved by _cleanup(). Every artifact goes to a temp dir:
the module-level log paths are patched for the duration of each test.
"""

import contextlib
import io
import json
import logging
import os
import signal
import sys
import threading
import unittest
from unittest.mock import patch

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib
import src.dos.detection_server as ds

TEST_N_PRIME_BITS = 32
FIXED_T = 100
_LOGGER_NAMES = ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger")
_N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_PRIME_BITS)


class _FakeFile:
    """Records calls; optionally fails on write/flush/close."""

    def __init__(self, fail_write=False, fail_flush=False, fail_close=False):
        self.calls = []
        self.fail_write = fail_write
        self.fail_flush = fail_flush
        self.fail_close = fail_close

    def write(self, data):
        self.calls.append("write")
        if self.fail_write:
            raise OSError(28, "No space left on device")
        return len(data)

    def flush(self):
        self.calls.append("flush")
        if self.fail_flush:
            raise OSError(5, "Input/output error")

    def close(self):
        self.calls.append("close")
        if self.fail_close:
            raise OSError(5, "Input/output error")


class _TempLogsMixin:
    """Redirects every module-level artifact path into a fresh temp dir."""

    @pytest.fixture(autouse=True)
    def _tmp(self, tmp_path):
        self._tmp_path = tmp_path  # pytest-managed, set before setUp (F-16)

    def setUp(self):
        self.tmp = str(self._tmp_path)
        logs = os.path.join(self.tmp, "logs")
        paths = {
            "LOGS_DIR": logs,
            "ATTACK_LOG_FILENAME": os.path.join(logs, "dos_detection.log"),
            "CONN_START_LOG_FILENAME": os.path.join(logs, "connections_start.log"),
            "CONN_START_CSV_FILENAME": os.path.join(logs, "connections_start.csv"),
            "CONN_START_SORTED_LOG_FILENAME": os.path.join(logs, "connections_start_sorted.log"),
            "CONN_END_SORTED_CSV_FILENAME": os.path.join(logs, "connections_end_sorted.csv"),
            "CONN_END_LOG_FILENAME": os.path.join(logs, "connections_end.log"),
            "CONN_END_SORTED_LOG_FILENAME": os.path.join(logs, "connections_end_sorted.log"),
            "METRICS_CSV_FILENAME": os.path.join(logs, "server_metrics.csv"),
            "VERDICTS_JSONL_FILENAME": os.path.join(logs, "phase_b_verdicts.jsonl"),
        }
        self.default_verdicts = paths["VERDICTS_JSONL_FILENAME"]
        for name, value in paths.items():
            p = patch.object(ds, name, value)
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
        self.params_file = os.path.join(self.tmp, "params.txt")
        with open(self.params_file, "w") as f:
            f.write(f"{_N}\n2\n")

    @staticmethod
    def _close_loggers():
        for name in _LOGGER_NAMES:
            lg = logging.getLogger(name)
            for h in list(lg.handlers):
                h.close()
                lg.removeHandler(h)

    def build_server(self, verdicts_jsonl_path=None, selector_mode="stateful", **kw):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            server = ds.Server(
                host="127.0.0.1", port=0, time_window=60, max_conn=3,
                growth_model="constant", randomness_factor=0.0, hold_time=0,
                selector_mode=selector_mode, protocol_mode="split",
                params_file=self.params_file, base_t=FIXED_T,
                record_lists="off", metrics_interval=0,
                metrics_csv_path=os.path.join(self.tmp, "metrics.csv"),
                stream_start_csv_path=os.path.join(self.tmp, "start.csv"),
                stream_end_csv_path=os.path.join(self.tmp, "end.csv"),
                verdicts_jsonl_path=verdicts_jsonl_path,
                run_id="verdict-lifecycle", **kw)
        self.addCleanup(self._close_server_files, server)
        return server

    @staticmethod
    def _close_server_files(server):
        for f in (server._stream_start_file, server._stream_end_file):
            if f is not None and not f.closed:
                f.close()
        vf = server._verdicts_jsonl_file
        if vf is not None and not isinstance(vf, _FakeFile) and not vf.closed:
            vf.close()

    @staticmethod
    def run_cleanup(server):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            server._cleanup()
        return out.getvalue(), err.getvalue()

    @staticmethod
    def termination_line(stdout):
        lines = [l for l in stdout.splitlines() if l.startswith("[*] TERMINATION ")]
        assert len(lines) == 1, stdout
        return lines[0]


class TestVerdictStartup(_TempLogsMixin, unittest.TestCase):

    def test_missing_explicit_parent_dir_is_created(self):
        path = os.path.join(self.tmp, "a", "b", "phase_b_verdicts.jsonl")
        self.assertFalse(os.path.isdir(os.path.dirname(path)))
        server = self.build_server(verdicts_jsonl_path=path)
        self.assertTrue(os.path.isfile(path))
        self.assertIsNotNone(server._verdicts_jsonl_file)

    def test_missing_default_logs_dir_is_created_before_open(self):
        # The default path lives in LOGS_DIR, which setup_logging() only
        # creates *after* the verdict file used to be opened.
        self.assertFalse(os.path.isdir(os.path.dirname(self.default_verdicts)))
        server = self.build_server()
        self.assertTrue(os.path.isfile(self.default_verdicts))
        self.assertIsNotNone(server._verdicts_jsonl_file)

    def _assert_startup_fails(self, path):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            self.build_server(verdicts_jsonl_path=path)
        self.assertEqual(cm.exception.code, 1)
        self.assertIn("FATAL: Could not open verdict JSONL", err.getvalue())

    def test_destination_is_a_directory_fails_startup(self):
        self._assert_startup_fails(self.tmp)

    def test_parent_is_a_regular_file_fails_startup(self):
        blocker = os.path.join(self.tmp, "blocker")
        with open(blocker, "w") as f:
            f.write("x")
        self._assert_startup_fails(os.path.join(blocker, "v.jsonl"))
        # Only the verdict's own parent is ever created; nothing replaced it.
        self.assertTrue(os.path.isfile(blocker))


class TestVerdictWriteAccounting(_TempLogsMixin, unittest.TestCase):

    def setUp(self):
        super().setUp()
        self.path = os.path.join(self.tmp, "v.jsonl")
        self.server = self.build_server(verdicts_jsonl_path=self.path)

    def _read_rows(self):
        with open(self.path) as f:
            return [json.loads(l) for l in f if l.strip()]

    def test_clean_run_persists_rows_and_exits_ok(self):
        self.server._write_verdict_jsonl({"result": "valid", "T": 100})
        out, _ = self.run_cleanup(self.server)
        self.assertEqual(self.server._exit_status, ds.EXIT_OK)
        self.assertTrue(self.server._verdicts_jsonl_file.closed)
        self.assertEqual(self._read_rows(), [{"result": "valid", "T": 100}])
        line = self.termination_line(out)
        self.assertIn("failure=none", line)
        self.assertTrue(line.endswith("exit=0"))

    def test_write_failure_marks_run_failed(self):
        real = self.server._verdicts_jsonl_file
        self.addCleanup(real.close)
        fake = _FakeFile(fail_write=True)
        self.server._verdicts_jsonl_file = fake
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.server._write_verdict_jsonl({"result": "valid"})
            # A failed writer is not written through again.
            self.server._write_verdict_jsonl({"result": "invalid"})
        self.assertEqual(fake.calls.count("write"), 1)
        reason, lost = self.server.verdict_evidence_status()
        self.assertIn("verdict write failed: OSError", reason)
        self.assertEqual(lost, 2)
        # Warned exactly once, with the original reason.
        self.assertEqual(err.getvalue().count("verdict JSONL evidence lost"), 1)

        out, _ = self.run_cleanup(self.server)
        self.assertEqual(self.server._exit_status, ds.EXIT_SERVER_FAILURE)
        line = self.termination_line(out)
        self.assertIn("reason=verdict evidence incomplete: verdict write failed", line)
        self.assertIn(f"failure={ds.EXIT_SERVER_FAILURE}", line)
        self.assertTrue(line.endswith(f"exit={ds.EXIT_SERVER_FAILURE}"))
        self.assertIn("lost_records=2", out)

    def test_flush_then_close_in_order_exactly_once(self):
        real = self.server._verdicts_jsonl_file
        self.addCleanup(real.close)
        fake = _FakeFile()
        self.server._verdicts_jsonl_file = fake
        self.server._write_verdict_jsonl({"result": "valid"})
        self.server._close_verdict_writer()
        self.server._close_verdict_writer()
        self.assertEqual(fake.calls, ["write", "flush", "flush", "close"])
        self.assertEqual(self.server.verdict_evidence_status(), (None, 0))

    def test_cleanup_closes_verdicts_before_resolving_status(self):
        real = self.server._verdicts_jsonl_file
        self.addCleanup(real.close)
        fake = _FakeFile(fail_flush=True)
        self.server._verdicts_jsonl_file = fake
        out, _ = self.run_cleanup(self.server)
        self.assertEqual(fake.calls, ["flush", "close"])
        self.assertEqual(self.server._exit_status, ds.EXIT_SERVER_FAILURE)
        self.assertIn("verdict flush failed", self.termination_line(out))

    def test_close_failure_is_recorded(self):
        real = self.server._verdicts_jsonl_file
        self.addCleanup(real.close)
        self.server._verdicts_jsonl_file = _FakeFile(fail_close=True)
        self.run_cleanup(self.server)
        self.assertEqual(self.server._exit_status, ds.EXIT_SERVER_FAILURE)
        self.assertIn("verdict close failed", self.server._failure_reason)

    def test_write_after_close_is_refused_and_invalidates_run(self):
        self.server._write_verdict_jsonl({"result": "valid", "n": 1})
        with contextlib.redirect_stderr(io.StringIO()):
            self.server._close_verdict_writer()
            self.server._write_verdict_jsonl({"result": "valid", "n": 2})
        self.assertEqual(self._read_rows(), [{"result": "valid", "n": 1}])
        reason, lost = self.server.verdict_evidence_status()
        self.assertEqual(reason, "verdict write after writer closed")
        self.assertEqual(lost, 1)
        self.run_cleanup(self.server)
        self.assertEqual(self.server._exit_status, ds.EXIT_SERVER_FAILURE)

    def test_earlier_failure_reason_is_preserved(self):
        self.server._record_failure(ds.EXIT_SERVER_FAILURE, "server error: boom")
        real = self.server._verdicts_jsonl_file
        self.addCleanup(real.close)
        self.server._verdicts_jsonl_file = _FakeFile(fail_write=True)
        with contextlib.redirect_stderr(io.StringIO()):
            self.server._write_verdict_jsonl({"result": "valid"})
        out, _ = self.run_cleanup(self.server)
        self.assertEqual(self.server._failure_reason, "server error: boom")
        self.assertIn("reason=server error: boom", self.termination_line(out))
        # The verdict loss is still reported, not erased.
        self.assertIn("verdict evidence incomplete", out)

    def test_drain_timeout_keeps_output_incomplete(self):
        stuck = threading.Event()
        t = threading.Thread(target=stuck.wait, daemon=True)
        t.start()
        self.addCleanup(stuck.set)
        self.server.drain_timeout = 0.05
        with self.server.handler_threads_lock:
            self.server.handler_threads.append(t)
        real = self.server._verdicts_jsonl_file
        self.addCleanup(real.close)
        self.server._verdicts_jsonl_file = _FakeFile(fail_write=True)
        with contextlib.redirect_stderr(io.StringIO()):
            self.server._write_verdict_jsonl({"result": "valid"})
        out, _ = self.run_cleanup(self.server)
        line = self.termination_line(out)
        self.assertIn("output=incomplete", line)
        self.assertNotEqual(self.server._exit_status, ds.EXIT_OK)


class TestStartReturnsVerdictFailure(_TempLogsMixin, unittest.TestCase):
    """start() -- whose return value main() passes to sys.exit under
    --strict-exit -- reports the verdict loss."""

    def test_start_returns_failure_status(self):
        path = os.path.join(self.tmp, "v.jsonl")
        server = self.build_server(verdicts_jsonl_path=path)
        real = server._verdicts_jsonl_file
        self.addCleanup(real.close)
        server._verdicts_jsonl_file = _FakeFile(fail_write=True)

        saved = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))
        self.addCleanup(signal.signal, signal.SIGTERM, saved[1])
        self.addCleanup(signal.signal, signal.SIGINT, saved[0])

        def inject_then_stop():
            server._write_verdict_jsonl({"result": "valid"})
            server.request_shutdown("test shutdown")

        timer = threading.Timer(0.3, inject_then_stop)
        timer.start()
        self.addCleanup(timer.cancel)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            status = server.start()
        timer.join()
        self.assertEqual(status, ds.EXIT_SERVER_FAILURE)
        self.assertTrue(self.termination_line(out.getvalue()).endswith(
            f"exit={ds.EXIT_SERVER_FAILURE}"))


if __name__ == "__main__":
    unittest.main()
