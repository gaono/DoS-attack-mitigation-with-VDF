"""Tests for split-mode timing instrumentation (G1).

Verifies that SplitHandler records non-zero verification_duration and
challenge_gen_duration in streamed CSV output for both stateful and
stateless modes.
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
DOS_SERVER_SCRIPT = os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py")
TEST_N_BITS = 64
TEST_MAX_CONN = 2
TEST_WINDOW = 60
FIXED_T = 100

_N = None
_G = None
_PARAMS_FILE = None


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
    _TMP = str(tmp_path_factory.mktemp("split_timing"))


def _server_logs(port):
    """The logs directory of this module's server on ``port`` (never <repo>/logs)."""
    return os.path.join(_TMP, f"server-{port}", "server_logs")


def _popen_server(argv, **kwargs):
    """Starts one of this module's servers with its logs in its own directory."""
    port = argv[argv.index('--port') + 1]
    return subprocess.Popen(list(argv) + ['--logs-dir', _server_logs(port)], **kwargs)


def _generate_params():
    global _N, _G, _PARAMS_FILE
    if _N and _G and _PARAMS_FILE:
        return _N, _G
    prime_len = TEST_N_BITS // 2
    N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
    g = 2
    path = os.path.join(_TMP, "vdf_timing_params.txt")
    with open(path, "w") as f:
        f.write(f"{N}\n{g}\n")
    _PARAMS_FILE = path
    _N, _G = N, g
    return N, g


def _safe_unlink(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _wait_for_server(host, port, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return True
        except (ConnectionRefusedError, OSError):
            time.sleep(0.1)
    return False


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


def _read_end_csv(path):
    try:
        with open(path, "r", newline="") as f:
            return list(csv.DictReader(f))
    except (FileNotFoundError, OSError):
        return []


def _wait_for_end_rows(path, min_rows, timeout=15):
    deadline = time.monotonic() + timeout
    rows = _read_end_csv(path)
    while len(rows) < min_rows and time.monotonic() < deadline:
        time.sleep(0.2)
        rows = _read_end_csv(path)
    return rows


class TestSplitTimingStateful(unittest.TestCase):
    """Stateful split mode: verification_duration and challenge_gen_duration."""

    server_process = None
    port = 65470

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")

        cls.end_csv_path = os.path.join(_TMP, "timing_stateful_end.csv")

        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(cls.port),
            '--max-conn', str(TEST_MAX_CONN), '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'split',
            '--max-pending', '100', '--pending-ttl', '60',
            '--split-read-timeout', '5',
            '--selector-mode', 'stateful',
            '--params-file', _PARAMS_FILE,
            '--record-lists', 'off',
            '--hold-time', '0',
            '--stream-end-csv-path', cls.end_csv_path,
        ]
        cls.server_process = _popen_server(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, cls.port):
            cls.server_process.kill()
            pytest.fail("Server did not start")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)
        _safe_unlink(cls.end_csv_path)

    def _trigger_challenge_and_redeem(self):
        """Exceed rate limit, get challenge, compute proof, redeem."""
        for _ in range(TEST_MAX_CONN + 1):
            resp = _send_recv(TEST_HOST, self.port, b"A\n")

        self.assertIn(b"|", resp)
        text = resp.decode("ascii").rstrip("\n")
        handle, body = text.split("|", 1)
        parts = body.split(",")
        n_val, g_val, t_val = int(parts[0]), int(parts[1]), int(parts[2])

        y = vdf_lib.evaluate_vdf(n_val, g_val, t_val)
        pi, _ = vdf_lib.generate_wesolowski_proof(n_val, g_val, t_val, y)

        proof_msg = f"B{handle}|{n_val},{g_val},{t_val},{y},{pi}\n".encode("ascii")
        verdict = _send_recv(TEST_HOST, self.port, proof_msg)
        self.assertEqual(verdict, b"Welcome!\n")
        return handle, n_val, g_val, t_val

    def test_a_verification_duration_nonzero(self):
        """Phase B verification_duration > 0 after successful proof."""
        self._trigger_challenge_and_redeem()
        time.sleep(1.0)
        rows = _wait_for_end_rows(self.end_csv_path, 1)

        phase_b_rows = [r for r in rows
                        if r.get("connection_classification") == "phase_b"]
        self.assertGreater(len(phase_b_rows), 0,
                           "Expected at least one phase_b record")
        dur = float(phase_b_rows[-1]["VerificationDuration_sec"])
        self.assertGreater(dur, 0, "verification_duration must be > 0 for phase B")

    def test_b_challenge_gen_duration_nonzero(self):
        """Phase A challenge_gen_duration > 0 when challenge is issued."""
        time.sleep(0.5)
        rows = _wait_for_end_rows(self.end_csv_path, 1)

        phase_a_rows = [r for r in rows
                        if r.get("connection_classification") == "phase_a"
                        and r.get("ChallengeGenDuration_sec", "")]
        challenged_rows = [r for r in phase_a_rows
                           if float(r.get("ChallengeGenDuration_sec", "0")) > 0]
        self.assertGreater(len(challenged_rows), 0,
                           "Expected at least one phase_a record with challenge_gen_duration > 0")

    def test_c_failed_verification_still_timed(self):
        """Bad proof: verification_duration > 0 even when proof is invalid."""
        for _ in range(TEST_MAX_CONN + 1):
            resp = _send_recv(TEST_HOST, self.port, b"A\n")

        self.assertIn(b"|", resp)
        text = resp.decode("ascii").rstrip("\n")
        handle, body = text.split("|", 1)
        parts = body.split(",")
        n_val, g_val, t_val = int(parts[0]), int(parts[1]), int(parts[2])

        bad_proof = f"B{handle}|{n_val},{g_val},{t_val},999,999\n".encode("ascii")
        verdict = _send_recv(TEST_HOST, self.port, bad_proof)
        self.assertIn(b"Error", verdict)

        time.sleep(1.0)
        rows = _wait_for_end_rows(self.end_csv_path, 1)
        phase_b_rows = [r for r in rows
                        if r.get("connection_classification") == "phase_b"]
        self.assertGreater(len(phase_b_rows), 0,
                           "Expected phase_b records")
        last_b = phase_b_rows[-1]
        dur = float(last_b["VerificationDuration_sec"])
        self.assertGreater(dur, 0,
                           "verification_duration must be > 0 even for failed proof")


class TestSplitTimingStateless(unittest.TestCase):
    """Stateless split mode: verification_duration captured from verify_challenge()."""

    server_process = None
    port = 65471

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")

        cls.end_csv_path = os.path.join(_TMP, "timing_stateless_end.csv")

        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(cls.port),
            '--max-conn', str(TEST_MAX_CONN), '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'split',
            '--split-read-timeout', '5',
            '--selector-mode', 'stateless',
            '--params-file', _PARAMS_FILE,
            '--record-lists', 'off',
            '--hold-time', '0',
            '--stream-end-csv-path', cls.end_csv_path,
        ]
        cls.server_process = _popen_server(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, cls.port):
            cls.server_process.kill()
            pytest.fail("Server did not start")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)
        _safe_unlink(cls.end_csv_path)

    def test_a_verification_duration_nonzero(self):
        """Stateless Phase B: verification_duration from verify_challenge() > 0."""
        for _ in range(TEST_MAX_CONN + 1):
            resp = _send_recv(TEST_HOST, self.port, b"A\n")

        self.assertNotEqual(resp, b"Welcome!\n")
        self.assertIn(b"|", resp)

        text = resp.decode("ascii").rstrip("\n")
        handle, body = text.split("|", 1)
        parts = body.split(",")
        token_b64 = parts[0]
        n_val = int(parts[1])

        from src.vdf_selector.stateless_token import TokenParser
        from src.vdf_selector.crypto_utils import base64url_decode_nopad, derive_vdf_input_x
        token_bytes = base64url_decode_nopad(token_b64)
        token = TokenParser.parse_unverified(token_bytes)
        t_val = token.difficulty_t

        x = derive_vdf_input_x(
            ts_bucket=token.ts_bucket,
            nonce_id=token.nonce_id,
            client_binding=token.client_binding,
            scope_hash=token.scope_hash,
            params_id=token.params_id,
            policy_version=token.policy_version,
            n=n_val,
        )
        y = vdf_lib.evaluate_vdf(n_val, x, t_val)
        pi, _ = vdf_lib.generate_wesolowski_proof(n_val, x, t_val, y)

        proof_msg = f"B{handle}|{token_b64},{y},{pi}\n".encode("ascii")
        verdict = _send_recv(TEST_HOST, self.port, proof_msg)
        self.assertEqual(verdict, b"Welcome!\n")

        time.sleep(1.0)
        rows = _wait_for_end_rows(self.end_csv_path, 1)
        phase_b_rows = [r for r in rows
                        if r.get("connection_classification") == "phase_b"]
        self.assertGreater(len(phase_b_rows), 0)
        dur = float(phase_b_rows[-1]["VerificationDuration_sec"])
        self.assertGreater(dur, 0,
                           "stateless verification_duration must be > 0")

    def test_b_challenge_gen_duration_nonzero(self):
        """Stateless Phase A: challenge_gen_duration > 0 when challenge issued."""
        time.sleep(0.5)
        rows = _wait_for_end_rows(self.end_csv_path, 1)
        phase_a_rows = [r for r in rows
                        if r.get("connection_classification") == "phase_a"
                        and r.get("ChallengeGenDuration_sec", "")]
        challenged_rows = [r for r in phase_a_rows
                           if float(r.get("ChallengeGenDuration_sec", "0")) > 0]
        self.assertGreater(len(challenged_rows), 0,
                           "Expected at least one phase_a with challenge_gen_duration > 0")


class TestInlineTimingRegression(unittest.TestCase):
    """Inline mode: verification_duration > 0 (regression guard)."""

    server_process = None
    port = 65472

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")

        cls.end_csv_path = os.path.join(_TMP, "timing_inline_end.csv")

        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(cls.port),
            '--max-conn', str(TEST_MAX_CONN), '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'inline',
            '--selector-mode', 'stateful',
            '--params-file', _PARAMS_FILE,
            '--record-lists', 'off',
            '--hold-time', '0',
            '--stream-end-csv-path', cls.end_csv_path,
        ]
        cls.server_process = _popen_server(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, cls.port):
            cls.server_process.kill()
            pytest.fail("Server did not start")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)
        _safe_unlink(cls.end_csv_path)

    def test_verification_duration_nonzero(self):
        """Inline mode challenged exchange produces verification_duration > 0."""
        for _ in range(TEST_MAX_CONN + 1):
            with socket.create_connection((TEST_HOST, self.port), timeout=10) as s:
                data = s.recv(4096)

        with socket.create_connection((TEST_HOST, self.port), timeout=10) as s:
            challenge = s.recv(4096)
            ctext = challenge.decode("ascii").strip()
            cparts = ctext.split(",")
            cn, cg, ct = int(cparts[0]), int(cparts[1]), int(cparts[2])

            y = vdf_lib.evaluate_vdf(cn, cg, ct)
            pi, _ = vdf_lib.generate_wesolowski_proof(cn, cg, ct, y)

            proof = f"{cn},{cg},{ct},{y},{pi}".encode("ascii")
            s.sendall(proof)
            verdict = s.recv(4096)

        self.assertEqual(verdict, b"Welcome!\n")

        time.sleep(1.0)
        rows = _wait_for_end_rows(self.end_csv_path, 1)
        challenged_rows = [r for r in rows
                           if r.get("VerificationDuration_sec")
                           and float(r.get("VerificationDuration_sec", "0")) > 0]
        self.assertGreater(len(challenged_rows), 0,
                           "inline mode must produce verification_duration > 0")


class TestZZZTimingParamsCleanup(unittest.TestCase):
    """Cleanup VDF params temp file after all tests in this module."""

    def test_cleanup(self):
        global _PARAMS_FILE
        if _PARAMS_FILE:
            _safe_unlink(_PARAMS_FILE)
            _PARAMS_FILE = None
