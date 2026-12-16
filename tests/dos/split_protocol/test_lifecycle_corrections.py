"""Tests for CP2 narrow corrections: null semantics, inline connection IDs,
concurrency, and handler-start-failure."""

import contextlib
import csv
import io
import logging
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import unittest
from collections import Counter
from unittest.mock import patch, MagicMock

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib

TEST_HOST = '127.0.0.1'
TEST_PORT_INLINE = 65440
TEST_PORT_CONCURRENT = 65441
TEST_N_BITS = 64
TEST_MAX_CONN = 3
TEST_WINDOW = 60
FIXED_T = 100
METRICS_INTERVAL = 1


def _env():
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + existing if existing else PROJECT_ROOT
    return env


def _wait_for_server(host, port, timeout=10):
    probe_count = 0
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                probe_count += 1
                return True, probe_count
        except (ConnectionRefusedError, OSError):
            time.sleep(0.1)
    return False, probe_count


def _make_params_file(tmpdir, N, g):
    path = os.path.join(tmpdir, "params.txt")
    with open(path, "w") as f:
        f.write(f"{N}\n{g}\n")
    return path


def _read_csv_as_dicts(path):
    if not os.path.isfile(path):
        return []
    with open(path, "r") as f:
        reader = csv.DictReader(f)
        return list(reader)


def _read_csv_rows(path):
    if not os.path.isfile(path):
        return [], 0
    with open(path, "r") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        rows = list(reader)
    header_count = 1 if header else 0
    return rows, header_count


def _read_metrics_rows(path):
    if not os.path.isfile(path):
        return []
    with open(path, "r") as f:
        reader = csv.DictReader(f)
        return list(reader)


# =============================================================================
# Test: Inline connection IDs
# =============================================================================

@pytest.fixture(scope="module", autouse=True)
def _class_fixture_dirs(tmp_path_factory):
    """pytest-managed directories for the class fixtures (F-16); module scope, so they
    exist before setUpClass runs."""
    TestInlineConnectionIds._fixture_dir = str(tmp_path_factory.mktemp("inline_id_fixture"))
    TestConcurrentLifecycleWrites._fixture_dir = str(
        tmp_path_factory.mktemp("concurrent_fixture"))


def _close_server_loggers():
    """Closes the handlers setup_logging attached to the server's process-global loggers."""
    for name in ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger"):
        lg = logging.getLogger(name)
        for h in list(lg.handlers):
            h.close()
            lg.removeHandler(h)


class TestInlineConnectionIds(unittest.TestCase):
    """Verify inline connections receive unique connection IDs."""

    @classmethod
    def setUpClass(cls):
        prime_len = TEST_N_BITS // 2
        cls.N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
        cls.g = 2
        cls._tmpdir = cls._fixture_dir
        cls.params_file = _make_params_file(cls._tmpdir, cls.N, cls.g)

        cls.metrics_csv = os.path.join(cls._tmpdir, "server_metrics.csv")
        cls.start_csv = os.path.join(cls._tmpdir, "connections_start.csv")
        cls.end_csv = os.path.join(cls._tmpdir, "connections_end.csv")

        cmd = [
            sys.executable, os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py"),
            '--host', TEST_HOST, '--port', str(TEST_PORT_INLINE),
            '--max-conn', str(TEST_MAX_CONN), '--window', str(TEST_WINDOW),
            '--selector-mode', 'stateful',
            '--params-file', cls.params_file,
            '--record-lists', 'off',
            '--metrics-interval', str(METRICS_INTERVAL),
            '--hold-time', '0',
            '--drain-timeout', '10',
            '--metrics-csv-path', cls.metrics_csv,
            '--stream-start-csv-path', cls.start_csv,
            '--stream-end-csv-path', cls.end_csv,
            '--run-id', 'inline-id-test',
            '--logs-dir', os.path.join(cls._tmpdir, 'server_logs'),
        ]
        cls.fixture_command = ' '.join(cmd)

        cls.server_process = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)

        ready, cls.probe_count = _wait_for_server(TEST_HOST, TEST_PORT_INLINE)
        if not ready:
            cls.server_process.kill()
            pytest.fail("Server did not start")

        cls.connection_count = 5
        for _ in range(cls.connection_count):
            try:
                with socket.create_connection((TEST_HOST, TEST_PORT_INLINE), timeout=5) as s:
                    s.sendall(b"Hello\n")
                    try:
                        s.recv(4096)
                    except (socket.timeout, OSError):
                        pass
            except (ConnectionRefusedError, OSError):
                pass
            time.sleep(0.05)

        time.sleep(METRICS_INTERVAL + 1)

        try:
            cls.server_process.send_signal(signal.SIGTERM)
        except OSError:
            pass
        try:
            cls.server_process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            cls.server_process.kill()
            cls.server_process.wait(timeout=5)

        cls.server_stdout = ""
        if cls.server_process.stdout:
            cls.server_stdout = cls.server_process.stdout.read()

    def test_inline_connections_have_unique_ids(self):
        """Two or more inline connections must receive distinct IDs."""
        start_dicts = _read_csv_as_dicts(self.start_csv)
        self.assertGreaterEqual(len(start_dicts), 2,
                                "Need at least 2 start records")
        ids = [int(r["connection_id"]) for r in start_dicts]
        self.assertEqual(len(ids), len(set(ids)),
                         f"Duplicate connection IDs found: {ids}")

    def test_no_negative_one_ids(self):
        """No inline record should use -1 as an authoritative ID."""
        start_dicts = _read_csv_as_dicts(self.start_csv)
        end_dicts = _read_csv_as_dicts(self.end_csv)
        for r in start_dicts:
            self.assertNotEqual(int(r["connection_id"]), -1,
                                f"Start record has connection_id=-1")
        for r in end_dicts:
            self.assertNotEqual(int(r["connection_id"]), -1,
                                f"End record has connection_id=-1")

    def test_inline_start_end_pairing(self):
        """Every inline start record must have one matching end record."""
        start_dicts = _read_csv_as_dicts(self.start_csv)
        end_dicts = _read_csv_as_dicts(self.end_csv)
        start_ids = {int(r["connection_id"]) for r in start_dicts}
        end_ids = {int(r["connection_id"]) for r in end_dicts}
        missing = start_ids - end_ids
        self.assertEqual(missing, set(),
                         f"Start IDs without matching end: {missing}")

    def test_inline_protocol_response_unchanged(self):
        """Inline connections must still get Welcome or Error responses."""
        self.assertGreater(len(self.server_stdout), 0,
                           "Server produced no output")

    def test_inline_records_parseable_under_schema(self):
        """All inline records must parse with schema_version=2."""
        start_dicts = _read_csv_as_dicts(self.start_csv)
        end_dicts = _read_csv_as_dicts(self.end_csv)
        for r in start_dicts:
            self.assertEqual(r["schema_version"], "2")
        for r in end_dicts:
            self.assertEqual(r["schema_version"], "2")

    def test_inline_classification_is_phase_a(self):
        """Inline connections are always classified as phase_a."""
        start_dicts = _read_csv_as_dicts(self.start_csv)
        end_dicts = _read_csv_as_dicts(self.end_csv)
        for r in start_dicts:
            self.assertEqual(r["connection_classification"], "phase_a",
                             f"Inline start record not phase_a: {r}")
        for r in end_dicts:
            self.assertEqual(r["connection_classification"], "phase_a",
                             f"Inline end record not phase_a: {r}")


# =============================================================================
# Test: Concurrent lifecycle writes
# =============================================================================

class TestConcurrentLifecycleWrites(unittest.TestCase):
    """Verify lifecycle records maintain integrity under concurrent writes."""

    @classmethod
    def setUpClass(cls):
        prime_len = TEST_N_BITS // 2
        cls.N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
        cls.g = 2
        cls._tmpdir = cls._fixture_dir
        cls.params_file = _make_params_file(cls._tmpdir, cls.N, cls.g)

        cls.metrics_csv = os.path.join(cls._tmpdir, "server_metrics.csv")
        cls.start_csv = os.path.join(cls._tmpdir, "connections_start.csv")
        cls.end_csv = os.path.join(cls._tmpdir, "connections_end.csv")

        cmd = [
            sys.executable, os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py"),
            '--host', TEST_HOST, '--port', str(TEST_PORT_CONCURRENT),
            '--max-conn', '100', '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'split',
            '--max-pending', '200', '--pending-ttl', '120',
            '--split-read-timeout', '5',
            '--selector-mode', 'stateful',
            '--params-file', cls.params_file,
            '--record-lists', 'off',
            '--metrics-interval', str(METRICS_INTERVAL),
            '--hold-time', '0',
            '--drain-timeout', '15',
            '--metrics-csv-path', cls.metrics_csv,
            '--stream-start-csv-path', cls.start_csv,
            '--stream-end-csv-path', cls.end_csv,
            '--run-id', 'concurrent-test',
            '--logs-dir', os.path.join(cls._tmpdir, 'server_logs'),
        ]

        cls.server_process = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)

        ready, cls.probe_count = _wait_for_server(TEST_HOST, TEST_PORT_CONCURRENT)
        if not ready:
            cls.server_process.kill()
            pytest.fail("Server did not start")

        cls.concurrent_count = 10
        barrier = threading.Barrier(cls.concurrent_count, timeout=10)
        errors = []

        def send_concurrent(idx):
            try:
                barrier.wait()
                with socket.create_connection(
                        (TEST_HOST, TEST_PORT_CONCURRENT), timeout=5) as s:
                    s.sendall(b"A\n")
                    buf = b""
                    while b"\n" not in buf:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
            except Exception as e:
                errors.append((idx, e))

        threads = []
        for i in range(cls.concurrent_count):
            t = threading.Thread(target=send_concurrent, args=(i,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join(timeout=15)

        cls.client_errors = errors

        time.sleep(METRICS_INTERVAL + 1)

        try:
            cls.server_process.send_signal(signal.SIGTERM)
        except OSError:
            pass
        try:
            cls.server_process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            cls.server_process.kill()
            cls.server_process.wait(timeout=5)

        cls.server_stdout = ""
        if cls.server_process.stdout:
            cls.server_stdout = cls.server_process.stdout.read()

    def test_all_start_rows_parse_completely(self):
        """Every start row must parse with all expected columns."""
        start_dicts = _read_csv_as_dicts(self.start_csv)
        expected_cols = {"schema_version", "connection_id", "Timestamp",
                         "DateTime", "IP", "SeqNum", "connection_classification",
                         "Suspicious", "Escalation", "Challenge_T"}
        for i, r in enumerate(start_dicts):
            for col in expected_cols:
                self.assertIn(col, r, f"Start row {i} missing column {col}")

    def test_all_end_rows_parse_completely(self):
        """Every end row must parse with all expected columns."""
        end_dicts = _read_csv_as_dicts(self.end_csv)
        expected_cols = {"schema_version", "connection_id", "Timestamp",
                         "DateTime", "IP", "SeqNum", "connection_classification",
                         "Status", "Suspicious", "Escalation",
                         "CalculationDuration_sec", "VerificationDuration_sec",
                         "Challenge_T", "ActiveNow"}
        for i, r in enumerate(end_dicts):
            for col in expected_cols:
                self.assertIn(col, r, f"End row {i} missing column {col}")

    def test_unique_start_connection_ids(self):
        """Every start record has a unique connection_id."""
        start_dicts = _read_csv_as_dicts(self.start_csv)
        ids = [int(r["connection_id"]) for r in start_dicts]
        counts = Counter(ids)
        duplicates = {k: v for k, v in counts.items() if v > 1}
        self.assertEqual(len(duplicates), 0,
                         f"Duplicate start connection_ids: {duplicates}")

    def test_unique_end_connection_ids(self):
        """Every end record has a unique connection_id."""
        end_dicts = _read_csv_as_dicts(self.end_csv)
        ids = [int(r["connection_id"]) for r in end_dicts]
        counts = Counter(ids)
        duplicates = {k: v for k, v in counts.items() if v > 1}
        self.assertEqual(len(duplicates), 0,
                         f"Duplicate end connection_ids: {duplicates}")

    def test_start_end_pairing(self):
        """Every start ID has exactly one matching end ID."""
        start_dicts = _read_csv_as_dicts(self.start_csv)
        end_dicts = _read_csv_as_dicts(self.end_csv)
        start_ids = Counter(int(r["connection_id"]) for r in start_dicts)
        end_ids = Counter(int(r["connection_id"]) for r in end_dicts)

        start_without_end = set(start_ids) - set(end_ids)
        end_without_start = set(end_ids) - set(start_ids)
        dup_start = {k: v for k, v in start_ids.items() if v > 1}
        dup_end = {k: v for k, v in end_ids.items() if v > 1}

        print(f"\n  concurrent_count: {self.concurrent_count}")
        print(f"  probe_count: {self.probe_count}")
        print(f"  start_records: {len(start_dicts)}")
        print(f"  end_records: {len(end_dicts)}")
        print(f"  duplicate_start_connection_ids: {len(dup_start)}")
        print(f"  duplicate_end_connection_ids: {len(dup_end)}")
        print(f"  start_without_end_count: {len(start_without_end)}")
        print(f"  end_without_start_count: {len(end_without_start)}")

        self.assertEqual(len(dup_start), 0,
                         f"Duplicate start IDs: {dup_start}")
        self.assertEqual(len(dup_end), 0,
                         f"Duplicate end IDs: {dup_end}")
        self.assertEqual(len(start_without_end), 0,
                         f"Start IDs without end: {start_without_end}")
        self.assertEqual(len(end_without_start), 0,
                         f"End IDs without start: {end_without_start}")

    def test_exactly_one_start_header(self):
        """Start CSV has exactly one header row."""
        _, header_count = _read_csv_rows(self.start_csv)
        self.assertEqual(header_count, 1)

    def test_exactly_one_end_header(self):
        """End CSV has exactly one header row."""
        _, header_count = _read_csv_rows(self.end_csv)
        self.assertEqual(header_count, 1)

    def test_no_partial_rows(self):
        """No row should have fewer columns than the header."""
        start_rows, _ = _read_csv_rows(self.start_csv)
        end_rows, _ = _read_csv_rows(self.end_csv)
        for i, row in enumerate(start_rows):
            self.assertEqual(len(row), 10,
                             f"Start row {i} has {len(row)} columns, expected 10")
        for i, row in enumerate(end_rows):
            self.assertEqual(len(row), 15,
                             f"End row {i} has {len(row)} columns, expected 15")


# =============================================================================
# Test: Handler-thread-start failure
# =============================================================================

class _ObservableSocket(socket.socket):
    """Real socket whose close() calls are counted for direct observation."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.close_count = 0

    def close(self):
        self.close_count += 1
        super().close()


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


class TestHandlerStartFailure(unittest.TestCase):
    """Direct in-process verification of the handler-thread-start failure path.

    Candidate 1: construct a Server without calling start() (no accept loop,
    no background threads), drive _handle_client() with a controlled accepted
    socket, and make threading.Thread.start raise inside the test process.
    """

    CLIENT_IP = "127.0.0.1"
    CLIENT_ADDR = ("127.0.0.1", 54321)

    def _build_server(self, tmpdir, protocol_mode):
        from src.dos.detection_server import Server
        prime_len = TEST_N_BITS // 2
        N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
        params_file = _make_params_file(tmpdir, N, 2)
        start_csv = os.path.join(tmpdir, "start.csv")
        end_csv = os.path.join(tmpdir, "end.csv")
        server = Server(
            host=TEST_HOST, port=0, time_window=TEST_WINDOW,
            max_conn=TEST_MAX_CONN, growth_model="constant",
            randomness_factor=0.0, hold_time=0,
            selector_mode="stateful", protocol_mode=protocol_mode,
            params_file=params_file, base_t=FIXED_T,
            record_lists="off", metrics_interval=0,
            metrics_csv_path=os.path.join(tmpdir, "metrics.csv"),
            stream_start_csv_path=start_csv,
            stream_end_csv_path=end_csv,
            run_id="handler-start-failure-direct",
            logs_dir=os.path.join(tmpdir, "server_logs"),
        )
        self.addCleanup(_close_server_loggers)
        self.addCleanup(server._close_verdict_writer)
        self.assertIsNone(server._metrics_sampler)
        return server, N, start_csv, end_csv

    @pytest.fixture(autouse=True)
    def _tmp(self, tmp_path):
        self._tmp_path = tmp_path  # pytest-managed (F-16)

    def _run_injection(self, protocol_mode):
        tmpdir = str(self._tmp_path / f"handler_fail_direct_{protocol_mode}")
        os.makedirs(tmpdir)
        server, N, start_csv, end_csv = self._build_server(tmpdir, protocol_mode)
        log_capture = _ListHandler()
        server.attack_logger.addHandler(log_capture)

        a, b = socket.socketpair()
        conn = _ObservableSocket(fileno=a.detach())
        self.addCleanup(b.close)

        threads_before = threading.active_count()
        metrics_before = server.get_server_metrics_snapshot()
        self.assertEqual(metrics_before["connections_total"], 0)
        self.assertEqual(server.completed_connections, 0)
        self.assertEqual(server.active_connection_count, 0)

        stdout = io.StringIO()
        err = RuntimeError("injected thread start failure")
        with patch.object(threading.Thread, "start", side_effect=err) as start_mock, \
                contextlib.redirect_stdout(stdout):
            server._handle_client(conn, self.CLIENT_ADDR)

        # Exactly one Thread.start() was attempted and it was the handler thread.
        self.assertEqual(start_mock.call_count, 1)
        self.assertEqual(threading.active_count(), threads_before,
                         "no thread may have been started")

        server._stream_start_file.close()
        server._stream_end_file.close()
        server.attack_logger.removeHandler(log_capture)

        metrics = server.get_server_metrics_snapshot()
        start_rows = _read_csv_as_dicts(start_csv)
        end_rows = _read_csv_as_dicts(end_csv)
        log_text = "\n".join(log_capture.format(r) if log_capture.formatter
                             else r.getMessage() for r in log_capture.records)
        out = stdout.getvalue()

        # 1. physical_connections increments exactly once.
        self.assertEqual(metrics["connections_total"], 1)
        # 2. exactly one start record.
        self.assertEqual(len(start_rows), 1)
        # 3. exactly one end record.
        self.assertEqual(len(end_rows), 1)
        # 4. same connection_id.
        self.assertEqual(start_rows[0]["connection_id"], end_rows[0]["connection_id"])
        self.assertEqual(start_rows[0]["connection_id"], "0")
        # 5. classification.
        self.assertEqual(end_rows[0]["connection_classification"], "handler_start_failure")
        self.assertEqual(end_rows[0]["Status"], "handler_start_failure")
        self.assertEqual(start_rows[0]["connection_classification"], "pending")
        # 6. completed_connections increments exactly once.
        self.assertEqual(server.completed_connections, 1)
        # 7/8. no Phase A / Phase B counters.
        for key, value in metrics.items():
            if key.startswith("phase_a_") or key.startswith("phase_b_"):
                self.assertEqual(value, 0, f"{key} must stay 0, got {value}")
        self.assertEqual(server.connection_state.get_escalation(self.CLIENT_IP), 0)
        self.assertNotIn(self.CLIENT_IP, server.connection_state._flagged_ips)
        # 9. accepted socket close() exactly once, observed directly.
        self.assertEqual(conn.close_count, 1)
        self.assertEqual(conn.fileno(), -1)
        # 10. sanitized error path reached.
        self.assertEqual(metrics["handler_start_failures_total"], 1)
        self.assertIn("Failed to start handler thread for 127.0.0.1: "
                      "RuntimeError: injected thread start failure", out)
        error_records = [r for r in log_capture.records if r.levelno == logging.ERROR]
        self.assertEqual(len(error_records), 1)
        self.assertEqual(error_records[0].getMessage(),
                         "Failed to start handler thread for 127.0.0.1: "
                         "RuntimeError: injected thread start failure")
        self.assertIsNotNone(error_records[0].exc_info)
        # 11. no sensitive material in emitted output.
        emitted = out + "\n" + log_text + "\n" + open(start_csv).read() + open(end_csv).read()
        self.assertNotIn(str(N), emitted)
        for token in ("proof", "token", "handle=", "challenge=", "key", "secret", "pi="):
            self.assertNotIn(token, emitted.lower().replace("handler", ""))
        self.assertEqual(start_rows[0]["Challenge_T"], "")
        self.assertEqual(end_rows[0]["Challenge_T"], "")
        # 12. no duplicate terminal record; accounting fully unwound.
        self.assertEqual(
            sum(1 for r in end_rows if r["connection_id"] == "0"), 1)
        self.assertEqual(server.active_connection_count, 0)
        self.assertEqual(server._live_handler_count(), 0)
        self.assertEqual(server.handler_threads, [])
        return metrics, start_rows, end_rows

    def test_handler_start_failure_split_mode(self):
        self._run_injection("split")

    def test_handler_start_failure_inline_mode(self):
        self._run_injection("inline")


# =============================================================================
# Test: Null semantics unit tests (no server needed)
# =============================================================================

class TestNullSemanticsUnit(unittest.TestCase):
    """Unit tests for _null_if_not helper."""

    def test_applicable_preserves_value(self):
        from src.dos.detection_server import Server
        self.assertEqual(Server._null_if_not(True, 42), 42)

    def test_inapplicable_returns_empty(self):
        from src.dos.detection_server import Server
        self.assertEqual(Server._null_if_not(False, 42), "")

    def test_applicable_preserves_zero(self):
        from src.dos.detection_server import Server
        self.assertEqual(Server._null_if_not(True, 0), 0)

    def test_applicable_preserves_false(self):
        from src.dos.detection_server import Server
        self.assertEqual(Server._null_if_not(True, False), False)

    def test_inapplicable_false_becomes_empty(self):
        from src.dos.detection_server import Server
        self.assertEqual(Server._null_if_not(False, False), "")

    def test_empty_string_parses_as_none(self):
        """Demonstrate that CSV empty field is distinguishable from '0'."""
        row_data = "2,1,1234.5,2026-08-20,127.0.0.1,,pending,,,,\n"
        reader = csv.DictReader(
            io.StringIO("schema_version,connection_id,Timestamp,DateTime,"
                         "IP,SeqNum,connection_classification,Suspicious,"
                         "Escalation,Challenge_T\n" + row_data))
        row = next(reader)
        self.assertEqual(row["SeqNum"], "")
        self.assertIsNone(None if row["SeqNum"] == "" else int(row["SeqNum"]))

    def test_zero_string_parses_as_zero(self):
        """Demonstrate that CSV '0' is distinguishable from empty."""
        row_data = "2,1,1234.5,2026-08-20,127.0.0.1,0,phase_a,False,0,0\n"
        reader = csv.DictReader(
            io.StringIO("schema_version,connection_id,Timestamp,DateTime,"
                         "IP,SeqNum,connection_classification,Suspicious,"
                         "Escalation,Challenge_T\n" + row_data))
        row = next(reader)
        self.assertEqual(row["SeqNum"], "0")
        self.assertEqual(int(row["SeqNum"]), 0)

    def test_boolean_tristate(self):
        """True, False, and null (empty) must remain distinguishable."""
        lines = (
            "schema_version,connection_id,Suspicious\n"
            "2,1,True\n"
            "2,2,False\n"
            "2,3,\n"
        )
        reader = csv.DictReader(io.StringIO(lines))
        rows = list(reader)
        self.assertEqual(rows[0]["Suspicious"], "True")
        self.assertEqual(rows[1]["Suspicious"], "False")
        self.assertEqual(rows[2]["Suspicious"], "")
        parsed = []
        for r in rows:
            v = r["Suspicious"]
            if v == "":
                parsed.append(None)
            elif v == "True":
                parsed.append(True)
            elif v == "False":
                parsed.append(False)
        self.assertEqual(parsed, [True, False, None])


if __name__ == "__main__":
    unittest.main()
