"""Gate A pass 3: close remaining test gaps (§42.2.14, §42.3.4, §42.4.4)."""

import os
import signal
import socket
import subprocess
import sys
import time
import unittest
from unittest.mock import MagicMock

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib

TEST_HOST = '127.0.0.1'
TEST_N_BITS = 64
TEST_BASE_T = 100
DOS_SERVER_SCRIPT = os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py")


def _env():
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + existing if existing else PROJECT_ROOT
    return env


_TMP = None  # this module's pytest-managed directory (set by _module_tmp)


@pytest.fixture(scope="module", autouse=True)
def _module_tmp(tmp_path_factory):
    """One pytest-managed directory for every file this module writes (F-16): the
    parameter and CSV files and every server's logs. Module scope, so it exists before
    the classes' setUpClass runs."""
    global _TMP
    _TMP = str(tmp_path_factory.mktemp("gate_a_pass3"))


def _server_logs(port):
    """The logs directory of this module's server on ``port`` (never <repo>/logs)."""
    return os.path.join(_TMP, f"server-{port}", "server_logs")


def _popen_server(argv, **kwargs):
    """Starts one of this module's servers with its logs in its own directory."""
    port = argv[argv.index('--port') + 1]
    return subprocess.Popen(list(argv) + ['--logs-dir', _server_logs(port)], **kwargs)


def _generate_params():
    prime_len = TEST_N_BITS // 2
    N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
    g = 2
    path = os.path.join(_TMP, f"vdf_ga3_params_{N:x}.txt")
    with open(path, "w") as f:
        f.write(f"{N}\n{g}\n")
    return N, g, path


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


def _send_recv(host, port, data, timeout=10):
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(data)
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf


def _read_metrics_rows(path):
    import csv
    try:
        with open(path, "r", newline="") as f:
            return list(csv.DictReader(f))
    except (FileNotFoundError, OSError):
        return []


def _wait_for_metrics_rows(path, min_rows, timeout=30):
    deadline = time.monotonic() + timeout
    rows = _read_metrics_rows(path)
    while len(rows) < min_rows and time.monotonic() < deadline:
        time.sleep(0.1)
        rows = _read_metrics_rows(path)
    return rows


def _metric(rows, key):
    if not rows:
        raise AssertionError("no metrics rows written")
    return int(rows[-1][key])


def _sample_after(path, timeout=30):
    baseline = len(_read_metrics_rows(path))
    return _wait_for_metrics_rows(path, baseline + 2, timeout=timeout)


# =========================================================================
# §42.2.14: Ambiguous send failure retains pending entry (in-process)
# =========================================================================

class TestAmbiguousSendRetainsEntry(unittest.TestCase):
    """S1 fix: OSError on sendall after pending insertion must NOT remove
    the entry; it stays until TTL expiry."""

    @classmethod
    def setUpClass(cls):
        cls.N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)
        cls.g = 2

    def _build_stub_server(self):
        import logging
        import threading as _threading
        from src.dos.constants import (
            SELECTOR_MODE_STATEFUL, CLIENT_BINDING_STRATEGY_FULL_IP,
        )
        from src.dos.detection_server import ConnectionState, RECORD_LISTS_OFF
        from src.dos.pending_store import PendingChallengeStore
        from src.dos.split_framing import validate_startup_framing
        from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector

        logger = logging.getLogger("ga3.s1_ambiguous")
        logger.addHandler(logging.NullHandler())

        selector = StatefulVDFSelector(
            n=self.N, g=self.g, logger=logger,
            growth_model="constant", randomness_factor=0.0, base_t=TEST_BASE_T,
        )
        state = ConnectionState(60, 0, selector,
                                selector_mode=SELECTOR_MODE_STATEFUL)

        server = MagicMock()
        server.connection_state = state
        server.vdf_selector = selector
        server.pending_store = PendingChallengeStore(
            max_pending=100, pending_ttl=900.0, verify_reservation_timeout=30.0)
        server.selector_mode = SELECTOR_MODE_STATEFUL
        server.client_binding_strategy = CLIENT_BINDING_STRATEGY_FULL_IP
        server._framing_sizes = validate_startup_framing(self.N)
        server.split_read_timeout = 5.0
        server.active_connection_lock = _threading.Lock()
        server.active_connection_count = 1
        server.record_lists = RECORD_LISTS_OFF
        server.hold_time = 0

        real_metrics = {
            "connections_total": 0,
            "challenges_sent_total": 0,
            "socket_errors_total": 0,
            "proof_recv_timeout_total": 0,
            "handler_start_failures_total": 0,
            "phase_b_handle_token_mismatch": 0,
            "phase_a_attempts": 0,
            "phase_a_challenge_required": 0,
            "phase_a_challenge_issued": 0,
            "phase_a_unchallenged_grants": 0,
            "phase_a_capacity_rejections": 0,
            "phase_a_issue_send_failures": 0,
            "phase_a_issue_ambiguous_delivery": 0,
            "phase_b_attempts": 0,
            "phase_b_successes": 0,
            "phase_b_failures": 0,
        }
        metrics_lock = _threading.Lock()

        def inc_metric(key):
            with metrics_lock:
                real_metrics[key] += 1

        def get_snapshot():
            with metrics_lock:
                return dict(real_metrics)

        server._inc_server_metric = inc_metric
        server.get_server_metrics_snapshot = get_snapshot
        server._real_metrics = real_metrics

        return server

    def test_oserror_after_insertion_retains_pending(self):
        """sendall raises OSError after pending store insertion: entry survives."""
        from src.dos.detection_server import SplitHandler

        server = self._build_stub_server()
        ip = "10.9.8.7"
        addr = (ip, 40000)

        send_count = [0]

        class _FailingSendSocket:
            """Socket double that delivers Phase A request, then fails on send."""
            def __init__(self):
                self._buf = bytearray(b"A\n")
                self.closed = 0

            def settimeout(self, _t):
                pass

            def recv(self, n):
                out = bytes(self._buf[:n])
                del self._buf[:n]
                return out

            def sendall(self, data):
                send_count[0] += 1
                raise OSError("simulated send failure")

            def close(self):
                self.closed += 1

            def getpeername(self):
                return addr

        fake = _FailingSendSocket()

        with server.active_connection_lock:
            server.active_connection_count += 1
        SplitHandler(fake, addr, server, 1).handle()

        self.assertGreater(
            server.pending_store.current_count(), 0,
            "Pending entry must survive an ambiguous send failure")
        self.assertGreater(
            server._real_metrics["phase_a_issue_ambiguous_delivery"], 0,
            "phase_a_issue_ambiguous_delivery counter must be incremented")
        self.assertGreater(send_count[0], 0,
                           "sendall must have been called")


# =========================================================================
# §42.3.4: No replay entry after invalid stateless proof (subprocess)
# =========================================================================

class TestNoReplayOnInvalidStatelessProof(unittest.TestCase):
    """Invalid stateless Phase B must not create a replay cache entry."""

    TEST_PORT = 65440
    TEST_MAX_CONN = 5
    TEST_WINDOW = 60

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g, cls.params_file = _generate_params()

        cls.metrics_path = os.path.join(_TMP, "ga3_stateless_replay.csv")

        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(cls.TEST_PORT),
            '--max-conn', str(cls.TEST_MAX_CONN), '--window', str(cls.TEST_WINDOW),
            '--growth-model', 'constant',
            '--base-t', str(TEST_BASE_T),
            '--protocol-mode', 'split',
            '--split-read-timeout', '5',
            '--selector-mode', 'stateless',
            '--params-file', cls.params_file,
            '--metrics-csv-path', cls.metrics_path,
            '--metrics-interval', '0.5',
        ]
        cls.server_process = _popen_server(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, cls.TEST_PORT):
            cls.server_process.kill()
            pytest.fail("Stateless server did not start in time")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)
        for p in (cls.metrics_path, cls.params_file):
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass

    def test_invalid_proof_no_replay_entry(self):
        port = self.TEST_PORT

        for _ in range(self.TEST_MAX_CONN + 1):
            resp = _send_recv(TEST_HOST, port, b"A\n")

        self.assertNotEqual(resp, b"Welcome!\n")
        self.assertIn(b"|", resp)

        text = resp.decode("ascii").rstrip("\n")
        handle, body = text.split("|", 1)

        proof_msg = f"B{handle}|{handle},1,1\n".encode("ascii")
        verdict = _send_recv(TEST_HOST, port, proof_msg)
        self.assertNotEqual(verdict, b"Welcome!\n")

        rows = _sample_after(self.metrics_path)
        self.assertGreater(len(rows), 0, "Must have metrics rows")

        replay_current = _metric(rows, "replay_current")
        self.assertEqual(replay_current, 0,
                         "Invalid proof must not create a replay cache entry")

        phase_b_failures = _metric(rows, "phase_b_failures")
        self.assertGreater(phase_b_failures, 0,
                           "phase_b_failures must be incremented on invalid proof")


# =========================================================================
# §42.4.4: Physical connection count accuracy (subprocess)
# =========================================================================

class TestPhysicalConnectionCount(unittest.TestCase):
    """Physical connection counter must track every accepted socket."""

    TEST_PORT = 65441
    TEST_MAX_CONN = 5
    TEST_WINDOW = 60

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g, cls.params_file = _generate_params()

        cls.metrics_path = os.path.join(_TMP, "ga3_phys_conn.csv")

        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(cls.TEST_PORT),
            '--max-conn', str(cls.TEST_MAX_CONN), '--window', str(cls.TEST_WINDOW),
            '--growth-model', 'constant',
            '--base-t', str(TEST_BASE_T),
            '--protocol-mode', 'split',
            '--max-pending', '100',
            '--pending-ttl', '60',
            '--split-read-timeout', '5',
            '--selector-mode', 'stateful',
            '--params-file', cls.params_file,
            '--metrics-csv-path', cls.metrics_path,
            '--metrics-interval', '0.5',
        ]
        cls.server_process = _popen_server(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, cls.TEST_PORT):
            cls.server_process.kill()
            pytest.fail("Server did not start in time")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)
        for p in (cls.metrics_path, cls.params_file):
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass

    def test_physical_connection_count_matches(self):
        port = self.TEST_PORT
        n_connections = 7

        rows_before = _sample_after(self.metrics_path)
        baseline = _metric(rows_before, "physical_connections")

        for i in range(n_connections):
            if i < 3:
                _send_recv(TEST_HOST, port, b"A\n")
            elif i < 5:
                with socket.create_connection((TEST_HOST, port), timeout=5) as s:
                    s.close()
            else:
                _send_recv(TEST_HOST, port, b"A\n")

        rows = _sample_after(self.metrics_path)
        total = _metric(rows, "physical_connections")

        observed = total - baseline
        self.assertEqual(observed, n_connections,
                         f"Expected {n_connections} connections after baseline, "
                         f"got {observed} (total={total}, baseline={baseline})")
