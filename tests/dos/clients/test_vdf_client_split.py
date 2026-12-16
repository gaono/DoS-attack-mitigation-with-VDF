"""Tests for vdf_client split protocol mode (CP2)."""

import json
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
TEST_PORT = 65436
DOS_SERVER_SCRIPT = os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py")

TEST_N_BITS = 64
TEST_BASE_T = 100


def _env():
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + existing if existing else PROJECT_ROOT
    return env


def _wait_for_server(host, port, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return True
        except (ConnectionRefusedError, OSError):
            time.sleep(0.1)
    return False


def _stop_server(proc):
    if proc is None:
        return
    try:
        proc.send_signal(signal.SIGINT)
    except OSError:
        pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


@pytest.fixture(scope="module", autouse=True)
def _module_tmp(tmp_path_factory):
    """A pytest-managed directory for the class fixture's files and the server's logs
    (F-16); module scope, so it exists before setUpClass runs."""
    TestVDFClientSplit._tmp = str(tmp_path_factory.mktemp("vdf_client_split"))


class TestVDFClientSplit(unittest.TestCase):

    server_process = None
    _params_file = None

    @classmethod
    def setUpClass(cls):
        prime_len = TEST_N_BITS // 2
        N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
        g = 2
        path = os.path.join(cls._tmp, "vdf_client_test_params.txt")
        with open(path, "w") as f:
            f.write(f"{N}\n{g}\n")
        cls._params_file = path
        cls._logs_dir = os.path.join(cls._tmp, "server_logs")

        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(TEST_PORT),
            '--max-conn', '2', '--window', '60',
            '--growth-model', 'constant',
            '--base-t', str(TEST_BASE_T),
            '--protocol-mode', 'split',
            '--max-pending', '100',
            '--pending-ttl', '60',
            '--selector-mode', 'stateful',
            '--params-file', path,
            '--hold-time', '0',
            '--metrics-interval', '1',
            '--record-lists', 'off',
            '--logs-dir', cls._logs_dir,
        ]
        cls.server_process = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, TEST_PORT):
            cls.server_process.kill()
            pytest.fail("Server did not start in time")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)
        if cls._params_file:
            try:
                os.unlink(cls._params_file)
            except FileNotFoundError:
                pass

    def test_a_split_client_unchallenged(self):
        """First split request should get a direct grant."""
        result = subprocess.run(
            [sys.executable, '-m', 'src.dos.vdf_client',
             '-t', TEST_HOST, '-p', str(TEST_PORT),
             '--protocol-mode', 'split',
             '--count', '1',
             '--tag', 'test_unchallenged'],
            capture_output=True, text=True, env=_env(), timeout=30)
        self.assertEqual(result.returncode, 0)
        line = json.loads(result.stdout.strip())
        self.assertEqual(line["outcome"], "completed_granted")
        self.assertEqual(line["tag"], "test_unchallenged")
        self.assertIn("protocol_mode", line)
        self.assertEqual(line["protocol_mode"], "split")

    def test_b_split_client_challenged_and_redeemed(self):
        """After exceeding rate limit, client should solve and redeem."""
        result = subprocess.run(
            [sys.executable, '-m', 'src.dos.vdf_client',
             '-t', TEST_HOST, '-p', str(TEST_PORT),
             '--protocol-mode', 'split',
             '--count', '5',
             '--tag', 'test_redeem'],
            capture_output=True, text=True, env=_env(), timeout=120)
        self.assertEqual(result.returncode, 0)
        lines = [json.loads(l) for l in result.stdout.strip().split("\n")]
        self.assertEqual(len(lines), 5)

        redeemed = [l for l in lines if l["outcome"] == "completed_redeemed"]
        self.assertGreater(len(redeemed), 0, "Expected at least one redeemed request")

        for r in redeemed:
            self.assertTrue(r["redeemed"])
            self.assertIsNotNone(r["handle_digest"])
            self.assertEqual(len(r["handle_digest"]), 16)
            self.assertIsNotNone(r["phase_a_close_ts"])
            self.assertIsNotNone(r["vdf_start_ts"])
            self.assertIsNotNone(r["vdf_end_ts"])
            self.assertIsNotNone(r["phase_b_open_ts"])
            self.assertIsNotNone(r["phase_b_close_ts"])
            self.assertLessEqual(r["phase_a_close_ts"], r["vdf_start_ts"])
            self.assertLessEqual(r["vdf_end_ts"], r["phase_b_open_ts"])
            self.assertIsNotNone(r["gap_a_close_to_b_open"])
            self.assertGreater(r["gap_a_close_to_b_open"], 0)

    def test_c_split_abandon_client(self):
        """Split abandon client should issue but not redeem."""
        result = subprocess.run(
            [sys.executable, '-m', 'src.dos.vdf_client',
             '-t', TEST_HOST, '-p', str(TEST_PORT),
             '--protocol-mode', 'split',
             '--split-abandon',
             '--count', '5',
             '--tag', 'test_abandon'],
            capture_output=True, text=True, env=_env(), timeout=30)
        self.assertEqual(result.returncode, 0)
        lines = [json.loads(l) for l in result.stdout.strip().split("\n")]
        self.assertEqual(len(lines), 5)

        abandoned = [l for l in lines if l["outcome"] == "abandoned"]
        for a in abandoned:
            self.assertFalse(a["redeemed"])
            self.assertIsNotNone(a["handle_digest"])
            self.assertIsNotNone(a["phase_a_close_ts"])
            self.assertTrue(a["challenge_received"])

    def test_split_abandon_requires_split_mode(self):
        """--split-abandon without --protocol-mode split should fail."""
        result = subprocess.run(
            [sys.executable, '-m', 'src.dos.vdf_client',
             '-t', TEST_HOST, '-p', str(TEST_PORT),
             '--split-abandon',
             '--count', '1'],
            capture_output=True, text=True, env=_env(), timeout=10)
        self.assertNotEqual(result.returncode, 0)

    def test_handle_digest_format(self):
        """Handle digest should be 16 lowercase hex chars."""
        from src.dos.vdf_client import _compute_handle_digest
        digest = _compute_handle_digest("test_handle_value")
        self.assertEqual(len(digest), 16)
        self.assertTrue(all(c in '0123456789abcdef' for c in digest))

    def test_handle_digest_matches_server(self):
        """Client and server should compute the same handle digest."""
        from src.dos.vdf_client import _compute_handle_digest
        from src.dos.pending_store import compute_handle_digest
        handle = "Abc123_def456-test"
        self.assertEqual(_compute_handle_digest(handle), compute_handle_digest(handle))

    def test_schema_version_bumped_for_split(self):
        """Split mode should bump schema version."""
        result = subprocess.run(
            [sys.executable, '-m', 'src.dos.vdf_client',
             '-t', TEST_HOST, '-p', str(TEST_PORT),
             '--protocol-mode', 'split',
             '--count', '1'],
            capture_output=True, text=True, env=_env(), timeout=30)
        self.assertEqual(result.returncode, 0)
        line = json.loads(result.stdout.strip())
        self.assertEqual(line["schema_version"], 2)

    def test_metrics_csv_created(self):
        """Server should create server_metrics.csv."""
        metrics_path = os.path.join(self._logs_dir, "server_metrics.csv")
        time.sleep(2)
        self.assertTrue(os.path.isfile(metrics_path),
                        "server_metrics.csv should exist")


if __name__ == "__main__":
    unittest.main()
