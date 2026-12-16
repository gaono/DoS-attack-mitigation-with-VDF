"""Decisive connection-lifecycle reconciliation fixture.

Runs a live split-protocol server with record_lists=off, sends connections of
every classification (Phase A, Phase B, EOF-before-frame, framing error), performs
graceful shutdown, and verifies the approved invariant:

    streamed_start_record_count == observed_physical_connections
    streamed_end_record_count   == observed_completed_connections

Every accepted TCP socket must produce exactly one start record and one end record.
"""

import csv
import os
import signal
import socket
import subprocess
import sys
import time
import unittest

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib

TEST_HOST = '127.0.0.1'
TEST_PORT = 65439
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
    """Poll until the server accepts TCP connections. Each probe is a physical connection."""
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


def _send_phase_a(host, port, timeout=5):
    """Send a Phase A request, return the raw response bytes."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(b"A\n")
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf


def _send_eof(host, port, timeout=2):
    """Connect and immediately close — produces eof_before_frame."""
    with socket.create_connection((host, port), timeout=timeout):
        pass


def _send_framing_error(host, port, timeout=2):
    """Send garbage data — produces framing_error."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(b"ZZZZZ_GARBAGE\n")
        try:
            s.recv(4096)
        except (socket.timeout, OSError):
            pass


def _send_phase_b(host, port, handle, n, g, t, y, pi, timeout=5):
    """Send a Phase B redemption request, return the verdict bytes."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        msg = f"B{handle}|{n},{g},{t},{y},{pi}\n".encode("ascii")
        s.sendall(msg)
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf


@pytest.fixture(scope="module", autouse=True)
def _class_fixture_dir(tmp_path_factory):
    """A pytest-managed directory for the class fixture (F-16); module scope, so it
    exists before setUpClass runs."""
    TestPhysicalConnectionLifecycle._fixture_dir = str(
        tmp_path_factory.mktemp("lifecycle_fixture"))


class TestPhysicalConnectionLifecycle(unittest.TestCase):
    """Decisive test: every accepted physical connection gets exactly one
    start record and one end record, regardless of classification."""

    @classmethod
    def setUpClass(cls):
        prime_len = TEST_N_BITS // 2
        cls.N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
        cls.g = 2
        cls._tmpdir = cls._fixture_dir

        cls.params_file = os.path.join(cls._tmpdir, "params.txt")
        with open(cls.params_file, "w") as f:
            f.write(f"{cls.N}\n{cls.g}\n")

        cls.metrics_csv = os.path.join(cls._tmpdir, "server_metrics.csv")
        cls.start_csv = os.path.join(cls._tmpdir, "connections_start.csv")
        cls.end_csv = os.path.join(cls._tmpdir, "connections_end.csv")
        cls.run_id = "lifecycle-fixture-001"

        cmd = [
            sys.executable, os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py"),
            '--host', TEST_HOST, '--port', str(TEST_PORT),
            '--max-conn', str(TEST_MAX_CONN), '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'split',
            '--max-pending', '100', '--pending-ttl', '120',
            '--split-read-timeout', '5',
            '--selector-mode', 'stateful',
            '--params-file', cls.params_file,
            '--record-lists', 'off',
            '--metrics-interval', str(METRICS_INTERVAL),
            '--hold-time', '0',
            '--drain-timeout', '10',
            '--metrics-csv-path', cls.metrics_csv,
            '--stream-start-csv-path', cls.start_csv,
            '--stream-end-csv-path', cls.end_csv,
            '--run-id', cls.run_id,
            '--logs-dir', os.path.join(cls._tmpdir, 'server_logs'),
        ]
        cls.fixture_command = ' '.join(cmd)

        cls.server_process = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)

        ready, cls.readiness_probe_count = _wait_for_server(TEST_HOST, TEST_PORT)
        if not ready:
            cls.server_process.kill()
            pytest.fail("Server did not start")

        # --- Category 1: EOF connections (readiness probes already counted above) ---
        cls.deliberate_eof_count = 2
        for _ in range(cls.deliberate_eof_count):
            _send_eof(TEST_HOST, TEST_PORT)
            time.sleep(0.05)

        # --- Category 2: Framing errors ---
        cls.framing_error_count = 2
        for _ in range(cls.framing_error_count):
            _send_framing_error(TEST_HOST, TEST_PORT)
            time.sleep(0.05)

        # --- Category 3: Phase A connections ---
        cls.known_phase_a_count = 6
        cls.responses = []
        cls.challenge_data = []
        for _ in range(cls.known_phase_a_count):
            resp = _send_phase_a(TEST_HOST, TEST_PORT)
            cls.responses.append(resp)
            time.sleep(0.05)

        # Parse challenged responses to attempt Phase B redemption
        for resp in cls.responses:
            text = resp.decode("ascii", errors="replace").strip()
            if text.startswith("Welcome"):
                continue
            if "|" in text:
                pipe_idx = text.index("|")
                handle = text[:pipe_idx]
                body = text[pipe_idx + 1:]
                parts = body.split(",")
                if len(parts) == 3:
                    cls.challenge_data.append({
                        "handle": handle,
                        "n": int(parts[0]),
                        "g": int(parts[1]),
                        "t": int(parts[2]),
                    })

        # --- Category 4: Phase B connections (valid VDF redemption) ---
        cls.phase_b_count = 0
        if cls.challenge_data:
            ch = cls.challenge_data[0]
            y = vdf_lib.evaluate_vdf(ch["n"], ch["g"], ch["t"])
            _, pi = vdf_lib.generate_wesolowski_proof(ch["n"], ch["g"], ch["t"], y)
            _send_phase_b(
                TEST_HOST, TEST_PORT,
                ch["handle"], ch["n"], ch["g"], ch["t"], y, pi)
            cls.phase_b_count = 1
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

    @classmethod
    def tearDownClass(cls):
        pass

    def _read_csv_rows(self, path):
        if not os.path.isfile(path):
            return [], 0
        with open(path, "r") as f:
            reader = csv.reader(f)
            header = next(reader, None)
            rows = list(reader)
        header_count = 1 if header else 0
        return rows, header_count

    def _read_metrics_rows(self, path):
        if not os.path.isfile(path):
            return []
        with open(path, "r") as f:
            reader = csv.DictReader(f)
            return list(reader)

    def _read_csv_as_dicts(self, path):
        if not os.path.isfile(path):
            return []
        with open(path, "r") as f:
            reader = csv.DictReader(f)
            return list(reader)

    def test_lifecycle_reconciliation(self):
        """The decisive test: streamed records == physical/completed connections."""
        start_rows, start_header_count = self._read_csv_rows(self.start_csv)
        end_rows, end_header_count = self._read_csv_rows(self.end_csv)
        metrics_rows = self._read_metrics_rows(self.metrics_csv)

        self.assertGreater(len(metrics_rows), 0, "No metrics rows found")

        final_row = metrics_rows[-1]
        physical_connections = int(final_row.get("physical_connections", 0))
        completed_connections = int(final_row.get("completed_connections", 0))

        max_start_list_len = max(
            (int(r.get("start_list_len", 0)) for r in metrics_rows), default=0)
        max_end_list_len = max(
            (int(r.get("end_list_len", 0)) for r in metrics_rows), default=0)

        streamed_start_count = len(start_rows)
        streamed_end_count = len(end_rows)

        expected_total = (
            self.readiness_probe_count
            + self.deliberate_eof_count
            + self.framing_error_count
            + self.known_phase_a_count
            + self.phase_b_count
        )

        # ---------- REPORT ----------
        report = {
            "max_start_list_len": max_start_list_len,
            "max_end_list_len": max_end_list_len,
            "streamed_start_record_count": streamed_start_count,
            "streamed_end_record_count": streamed_end_count,
            "observed_physical_connections": physical_connections,
            "observed_completed_connections": completed_connections,
            "readiness_probe_count": self.readiness_probe_count,
            "deliberate_eof_count": self.deliberate_eof_count,
            "framing_error_count": self.framing_error_count,
            "known_phase_a_count": self.known_phase_a_count,
            "phase_b_count": self.phase_b_count,
            "expected_total_physical": expected_total,
            "challenges_parsed": len(self.challenge_data),
            "metrics_row_count": len(metrics_rows),
            "streamed_start_header_count": start_header_count,
            "streamed_end_header_count": end_header_count,
            "fixture_result_directory": self._tmpdir,
        }
        print("\n===== PHYSICAL CONNECTION-LIFECYCLE EVIDENCE =====")
        for k, v in report.items():
            print(f"  {k}: {v}")

        # ---------- ASSERTIONS ----------

        # Record-lists must be off (no in-memory accumulation)
        self.assertEqual(max_start_list_len, 0,
                         f"start_list_len must be 0 in record_lists=off mode, got {max_start_list_len}")
        self.assertEqual(max_end_list_len, 0,
                         f"end_list_len must be 0 in record_lists=off mode, got {max_end_list_len}")

        # Both CSVs must have exactly one header
        self.assertEqual(start_header_count, 1, "Start CSV must have exactly one header")
        self.assertEqual(end_header_count, 1, "End CSV must have exactly one header")

        # Non-empty records
        self.assertGreater(streamed_start_count, 0, "No streamed start records")
        self.assertGreater(streamed_end_count, 0, "No streamed end records")

        # THE APPROVED INVARIANT:
        # streamed_start_record_count == observed_physical_connections
        self.assertEqual(
            streamed_start_count, physical_connections,
            f"START LIFECYCLE VIOLATION: streamed starts ({streamed_start_count}) "
            f"!= physical_connections ({physical_connections})")

        # streamed_end_record_count == observed_completed_connections
        self.assertEqual(
            streamed_end_count, completed_connections,
            f"END LIFECYCLE VIOLATION: streamed ends ({streamed_end_count}) "
            f"!= completed_connections ({completed_connections})")

        # Physical connections == completed connections (all handlers drained)
        self.assertEqual(
            physical_connections, completed_connections,
            f"physical ({physical_connections}) != completed ({completed_connections}): "
            f"handlers did not drain cleanly")

        # Physical connections == expected total
        self.assertEqual(
            physical_connections, expected_total,
            f"physical_connections ({physical_connections}) != expected ({expected_total})")

        # Diversity check: we exercised multiple classification categories
        self.assertGreaterEqual(
            self.readiness_probe_count + self.deliberate_eof_count, 1,
            "Must have at least one EOF connection")
        self.assertGreaterEqual(self.framing_error_count, 1,
                                "Must have at least one framing error connection")
        self.assertGreaterEqual(self.known_phase_a_count, 1,
                                "Must have at least one Phase A connection")

        start_reconciliation = "PASS"
        end_reconciliation = "PASS"
        lifecycle_status = "CLOSED"

        print(f"  start_record_reconciliation: {start_reconciliation}")
        print(f"  end_record_reconciliation: {end_reconciliation}")
        print(f"  lifecycle_status: {lifecycle_status}")
        print("===== END LIFECYCLE EVIDENCE =====")

    def test_all_start_records_have_connection_id(self):
        """Every start record must carry a non-negative connection_id."""
        start_dicts = self._read_csv_as_dicts(self.start_csv)
        self.assertGreater(len(start_dicts), 0)
        for i, row in enumerate(start_dicts):
            cid = int(row["connection_id"])
            self.assertGreaterEqual(cid, 0,
                                    f"Start record {i} has connection_id={cid}")

    def test_all_end_records_have_connection_id(self):
        """Every end record must carry a non-negative connection_id."""
        end_dicts = self._read_csv_as_dicts(self.end_csv)
        self.assertGreater(len(end_dicts), 0)
        for i, row in enumerate(end_dicts):
            cid = int(row["connection_id"])
            self.assertGreaterEqual(cid, 0,
                                    f"End record {i} has connection_id={cid}")

    def test_connection_id_monotonicity(self):
        """Connection IDs in start records must be strictly monotonic."""
        start_dicts = self._read_csv_as_dicts(self.start_csv)
        if len(start_dicts) < 2:
            self.skipTest("Not enough start records to test monotonicity")
        ids = [int(r["connection_id"]) for r in start_dicts]
        for i in range(1, len(ids)):
            self.assertGreater(ids[i], ids[i - 1],
                               f"connection_id not monotonic at index {i}: {ids[i-1]} -> {ids[i]}")

    def test_start_end_connection_id_pairing(self):
        """Every start connection_id must appear in exactly one end record."""
        start_dicts = self._read_csv_as_dicts(self.start_csv)
        end_dicts = self._read_csv_as_dicts(self.end_csv)
        start_ids = {int(r["connection_id"]) for r in start_dicts}
        end_ids = {int(r["connection_id"]) for r in end_dicts}
        missing_end = start_ids - end_ids
        self.assertEqual(missing_end, set(),
                         f"Start records without matching end: {missing_end}")

    def test_classification_diversity(self):
        """End records must include multiple classification categories."""
        end_dicts = self._read_csv_as_dicts(self.end_csv)
        classifications = {r["connection_classification"] for r in end_dicts}
        print(f"\n  Observed classifications: {classifications}")
        self.assertTrue(
            len(classifications) >= 2,
            f"Expected multiple classifications, got {classifications}")

    def test_schema_version_present(self):
        """All records must carry STREAM_RECORD_SCHEMA_VERSION = 2."""
        start_dicts = self._read_csv_as_dicts(self.start_csv)
        end_dicts = self._read_csv_as_dicts(self.end_csv)
        for r in start_dicts:
            self.assertEqual(r["schema_version"], "2",
                             f"Start record schema_version != 2: {r}")
        for r in end_dicts:
            self.assertEqual(r["schema_version"], "2",
                             f"End record schema_version != 2: {r}")

    def test_start_classification_is_pending(self):
        """All start records must have classification 'pending'."""
        start_dicts = self._read_csv_as_dicts(self.start_csv)
        for r in start_dicts:
            self.assertEqual(r["connection_classification"], "pending",
                             f"Start record has non-pending classification: {r}")

    def test_eof_connections_classified(self):
        """EOF connections (readiness probes + deliberate) must be classified as eof_before_frame."""
        end_dicts = self._read_csv_as_dicts(self.end_csv)
        eof_count = sum(1 for r in end_dicts
                        if r["connection_classification"] == "eof_before_frame")
        expected_eof = self.readiness_probe_count + self.deliberate_eof_count
        self.assertEqual(
            eof_count, expected_eof,
            f"eof_before_frame records ({eof_count}) != expected ({expected_eof})")

    def test_phase_a_connections_classified(self):
        """Phase A connections must be classified as phase_a."""
        end_dicts = self._read_csv_as_dicts(self.end_csv)
        phase_a_count = sum(1 for r in end_dicts
                            if r["connection_classification"] == "phase_a")
        self.assertEqual(
            phase_a_count, self.known_phase_a_count,
            f"phase_a records ({phase_a_count}) != expected ({self.known_phase_a_count})")

    def test_phase_b_connections_classified(self):
        """Phase B connections must be classified as phase_b."""
        end_dicts = self._read_csv_as_dicts(self.end_csv)
        phase_b_count = sum(1 for r in end_dicts
                            if r["connection_classification"] == "phase_b")
        self.assertEqual(
            phase_b_count, self.phase_b_count,
            f"phase_b records ({phase_b_count}) != expected ({self.phase_b_count})")

    def test_framing_error_connections_classified(self):
        """Framing error connections must be classified as framing_error."""
        end_dicts = self._read_csv_as_dicts(self.end_csv)
        framing_count = sum(1 for r in end_dicts
                            if r["connection_classification"] == "framing_error")
        self.assertEqual(
            framing_count, self.framing_error_count,
            f"framing_error records ({framing_count}) != expected ({self.framing_error_count})")

    def test_null_handling_for_non_phase_a_end(self):
        """Non-Phase-A end records must have empty Phase-A-only fields."""
        end_dicts = self._read_csv_as_dicts(self.end_csv)
        non_a = [r for r in end_dicts
                 if r["connection_classification"] != "phase_a"]
        self.assertGreater(len(non_a), 0, "No non-Phase-A end records found")
        phase_a_only_fields = ["SeqNum", "Suspicious", "Escalation",
                               "Challenge_T"]
        for r in non_a:
            for field in phase_a_only_fields:
                self.assertEqual(r[field], "",
                                 f"Non-Phase-A record has non-empty {field}: {r}")

    def test_null_handling_for_non_phase_a_start(self):
        """Non-Phase-A (pending) start records must have empty Phase-A-only fields."""
        start_dicts = self._read_csv_as_dicts(self.start_csv)
        non_a = [r for r in start_dicts
                 if r["connection_classification"] != "phase_a"]
        self.assertGreater(len(non_a), 0, "No non-Phase-A start records found")
        phase_a_only_fields = ["SeqNum", "Suspicious", "Escalation", "Challenge_T"]
        for r in non_a:
            for field in phase_a_only_fields:
                self.assertEqual(r[field], "",
                                 f"Non-Phase-A start record has non-empty {field}: {r}")

    def test_phase_a_fields_preserved(self):
        """Phase A end records must have non-empty Phase-A-only fields."""
        end_dicts = self._read_csv_as_dicts(self.end_csv)
        phase_a = [r for r in end_dicts
                   if r["connection_classification"] == "phase_a"]
        self.assertGreater(len(phase_a), 0, "No Phase A end records found")
        for r in phase_a:
            self.assertNotEqual(r["SeqNum"], "",
                                f"Phase A record has empty SeqNum: {r}")
            self.assertIn(r["Suspicious"], ("True", "False"),
                          f"Phase A record Suspicious is not True/False: {r}")

    def test_zero_versus_null_distinguishable(self):
        """Numeric zero must be written as '0', absent as ''."""
        end_dicts = self._read_csv_as_dicts(self.end_csv)
        phase_a = [r for r in end_dicts
                   if r["connection_classification"] == "phase_a"]
        non_a = [r for r in end_dicts
                 if r["connection_classification"] != "phase_a"]
        self.assertGreater(len(phase_a), 0)
        self.assertGreater(len(non_a), 0)
        for r in phase_a:
            self.assertRegex(r["Escalation"], r"^\d+(\.\d+)?$",
                             "Phase A Escalation should be numeric")
        for r in non_a:
            self.assertEqual(r["Escalation"], "",
                             "Non-Phase-A Escalation should be empty")

    def test_completed_connections_in_metrics(self):
        """completed_connections must be present in final metrics row."""
        metrics_rows = self._read_metrics_rows(self.metrics_csv)
        self.assertGreater(len(metrics_rows), 0)
        final = metrics_rows[-1]
        self.assertIn("completed_connections", final,
                       "completed_connections missing from metrics CSV")
        self.assertGreater(int(final["completed_connections"]), 0)


if __name__ == "__main__":
    unittest.main()
