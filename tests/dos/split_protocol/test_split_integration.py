"""Integration tests for split protocol mode (§43, Gate A)."""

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
from src.vdf_selector.growth import MAX_TIME_PARAMETER

TEST_HOST = '127.0.0.1'
TEST_PORT = 65434
DOS_SERVER_SCRIPT = os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py")

TEST_N_BITS = 64
TEST_MAX_CONN = 5
TEST_WINDOW = 60
TEST_N = None
TEST_G = None
TEST_PARAMS_FILE = None

FIXED_T = 100

_TMP = None  # this module's pytest-managed directory (set by _module_tmp)


@pytest.fixture(scope="module", autouse=True)
def _module_tmp(tmp_path_factory):
    """One pytest-managed directory for every file this module writes (F-16): the
    shared params file, the explicit metrics files and every server's logs. Module
    scope, so it exists before the classes' setUpClass runs."""
    global _TMP
    _TMP = str(tmp_path_factory.mktemp("split_integration"))


def _server_logs(port):
    """The logs directory of this module's server on ``port`` (never <repo>/logs)."""
    return os.path.join(_TMP, f"server-{port}", "server_logs")


def _popen_server(argv, **kwargs):
    """Starts one of this module's servers with its logs in its own directory."""
    port = argv[argv.index('--port') + 1]
    return subprocess.Popen(list(argv) + ['--logs-dir', _server_logs(port)], **kwargs)


def _env():
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + existing if existing else PROJECT_ROOT
    return env


def _generate_params():
    global TEST_N, TEST_G, TEST_PARAMS_FILE
    if TEST_N and TEST_G and TEST_PARAMS_FILE:
        return TEST_N, TEST_G
    prime_len = TEST_N_BITS // 2
    N = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
    g = 2
    path = os.path.join(_TMP, "vdf_test_params.txt")
    with open(path, "w") as f:
        f.write(f"{N}\n{g}\n")
    TEST_PARAMS_FILE = path
    TEST_N, TEST_G = N, g
    return N, g


def _cleanup_params():
    global TEST_PARAMS_FILE
    if TEST_PARAMS_FILE:
        _safe_unlink(TEST_PARAMS_FILE)
        TEST_PARAMS_FILE = None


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


def _read_metrics_rows(path):
    """All rows written so far to a server_metrics.csv. Never raises on a
    partially-written file: the sampler flushes per row, but the header may
    not exist yet if the server has only just started."""
    import csv
    try:
        with open(path, "r", newline="") as f:
            return list(csv.DictReader(f))
    except (FileNotFoundError, OSError):
        return []


def _wait_for_metrics_rows(path, min_rows, timeout=30):
    """Block until the sampler has written at least `min_rows` rows.

    Returns the rows. Used to obtain a sample taken strictly after some
    client-visible event has completed: the sampler flushes each row before
    the next interval, so row N+1 reflects state at or after row N's write.
    """
    deadline = time.monotonic() + timeout
    rows = _read_metrics_rows(path)
    while len(rows) < min_rows and time.monotonic() < deadline:
        time.sleep(0.1)
        rows = _read_metrics_rows(path)
    return rows


def _metric(rows, key):
    """Integer value of `key` in the most recent metrics row."""
    if not rows:
        raise AssertionError("no metrics rows written")
    return int(rows[-1][key])


def _sample_after(path, timeout=30):
    """Force a fresh observation: wait for two further sampler rows, so the
    last one was taken entirely after this call began."""
    baseline = len(_read_metrics_rows(path))
    return _wait_for_metrics_rows(path, baseline + 2, timeout=timeout)


class TestSplitStateful(unittest.TestCase):

    server_process = None

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")

        cls.metrics_path = os.path.join(_TMP, "split_stateful_metrics.csv")

        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(TEST_PORT),
            '--max-conn', str(TEST_MAX_CONN), '--window', str(TEST_WINDOW),
            '--growth-model', 'constant',
            '--base-t', str(FIXED_T),
            '--protocol-mode', 'split',
            '--max-pending', '100',
            '--pending-ttl', '60',
            '--split-read-timeout', '5',
            '--selector-mode', 'stateful',
            '--params-file', TEST_PARAMS_FILE,
            '--metrics-csv-path', cls.metrics_path,
            '--metrics-interval', '0.5',
        ]
        cls.server_process = _popen_server(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, TEST_PORT):
            cls.server_process.kill()
            pytest.fail("Server did not start in time")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)
        _safe_unlink(cls.metrics_path)

    def test_a_unchallenged_grant(self):
        """First connection should not be challenged."""
        resp = _send_recv(TEST_HOST, TEST_PORT, b"A\n")
        self.assertEqual(resp, b"Welcome!\n")

    def test_b_challenged_issue_and_redeem(self):
        """After rate limit, should get challenge, then redeem it."""
        for _ in range(TEST_MAX_CONN + 1):
            resp = _send_recv(TEST_HOST, TEST_PORT, b"A\n")

        self.assertNotEqual(resp, b"Welcome!\n")
        self.assertIn(b"|", resp)

        text = resp.decode("ascii").rstrip("\n")
        handle, body = text.split("|", 1)
        self.assertEqual(len(handle), 22)

        parts = body.split(",")
        self.assertEqual(len(parts), 3)
        n_val, g_val, t_val = int(parts[0]), int(parts[1]), int(parts[2])
        self.assertEqual(n_val, self.N)
        # N-01: the challenge's own VDF input, never the parameter file's g.
        self.assertNotEqual(g_val, self.g)
        self.assertTrue(1 < g_val < n_val)
        self.assertEqual(t_val, FIXED_T)

        y = vdf_lib.evaluate_vdf(n_val, g_val, t_val)
        pi, _ = vdf_lib.generate_wesolowski_proof(n_val, g_val, t_val, y)

        proof_msg = f"B{handle}|{n_val},{g_val},{t_val},{y},{pi}\n".encode("ascii")
        verdict = _send_recv(TEST_HOST, TEST_PORT, proof_msg)
        self.assertEqual(verdict, b"Welcome!\n")

    def test_c_invalid_proof_does_not_destroy_entry(self):
        """Invalid proof restores entry to PENDING, allows re-attempt."""
        for _ in range(TEST_MAX_CONN + 1):
            resp = _send_recv(TEST_HOST, TEST_PORT, b"A\n")
        self.assertIn(b"|", resp)

        text = resp.decode("ascii").rstrip("\n")
        handle, body = text.split("|", 1)
        parts = body.split(",")
        n_val, g_val, t_val = int(parts[0]), int(parts[1]), int(parts[2])

        bad_proof = f"B{handle}|{n_val},{g_val},{t_val},999,999\n".encode("ascii")
        verdict = _send_recv(TEST_HOST, TEST_PORT, bad_proof)
        self.assertIn(b"Error", verdict)

        y = vdf_lib.evaluate_vdf(n_val, g_val, t_val)
        pi, _ = vdf_lib.generate_wesolowski_proof(n_val, g_val, t_val, y)
        good_proof = f"B{handle}|{n_val},{g_val},{t_val},{y},{pi}\n".encode("ascii")
        verdict = _send_recv(TEST_HOST, TEST_PORT, good_proof)
        self.assertEqual(verdict, b"Welcome!\n")

    def test_d_abandonment_leaves_pending(self):
        """§43.5 / §43.17. Abandoned stateful Phase A issuances are retained.

        Observed through the server's own metrics sampler (pending_current
        comes straight from PendingChallengeStore.get_metrics_snapshot), so
        the assertion is about real server-side state, not about the client
        having received some bytes.
        """
        n_abandon = 3

        # Warm up past the rate limit so every subsequent Phase A is
        # challenged, then take the baseline sample.
        for _ in range(TEST_MAX_CONN + 1):
            _send_recv(TEST_HOST, TEST_PORT, b"A\n")
        before = _sample_after(self.metrics_path)
        pending_before = _metric(before, "pending_current")
        issued_before = _metric(before, "phase_a_challenge_issued")

        # Abandon: receive the challenge, never open Phase B.
        handles = []
        for _ in range(n_abandon):
            resp = _send_recv(TEST_HOST, TEST_PORT, b"A\n")
            self.assertIn(b"|", resp, f"expected a challenge, got {resp!r}")
            handles.append(resp.decode("ascii").split("|", 1)[0])
        self.assertEqual(len(set(handles)), n_abandon, "handles must be distinct")

        after = _sample_after(self.metrics_path)
        # Anchor: the abandonments really were issued challenges. Without this
        # the retention assertion could be satisfied by nothing happening.
        self.assertEqual(
            _metric(after, "phase_a_challenge_issued") - issued_before, n_abandon,
            "server did not record the expected number of issued challenges")
        # The claim under test: exactly one retained entry per issuance.
        self.assertEqual(
            _metric(after, "pending_current") - pending_before, n_abandon,
            f"expected {n_abandon} retained pending entries after abandonment")

        # Retention is not an artefact of sampling too early: the entries are
        # still there several samples later, with no Phase B ever opened.
        later = _sample_after(self.metrics_path)
        self.assertEqual(
            _metric(later, "pending_current") - pending_before, n_abandon,
            "pending entries disappeared without any Phase B redemption")
        self.assertEqual(_metric(later, "pending_consumed"),
                         _metric(before, "pending_consumed"),
                         "abandonment must not consume a pending entry")
        self.assertEqual(_metric(later, "pending_expired"),
                         _metric(before, "pending_expired"),
                         "abandonment must not expire a pending entry (TTL is 60 s)")

    def test_e_phase_b_unknown_handle(self):
        """Phase B with unknown handle is rejected."""
        fake_handle = "x" * 22
        proof_msg = f"B{fake_handle}|123,456,1000,789,101\n".encode("ascii")
        verdict = _send_recv(TEST_HOST, TEST_PORT, proof_msg)
        self.assertIn(b"Error", verdict)

    def test_f_malformed_phase_b(self):
        """Malformed Phase B is rejected."""
        verdict = _send_recv(TEST_HOST, TEST_PORT, b"Bgarbage\n")
        self.assertIn(b"Error", verdict)


class TestSplitStateless(unittest.TestCase):

    server_process = None

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")

        test_port = TEST_PORT + 1
        cls.port = test_port

        cls.metrics_path = os.path.join(_TMP, "split_stateless_metrics.csv")

        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(test_port),
            '--max-conn', str(TEST_MAX_CONN), '--window', str(TEST_WINDOW),
            '--growth-model', 'constant',
            '--base-t', str(FIXED_T),
            '--protocol-mode', 'split',
            '--split-read-timeout', '5',
            '--selector-mode', 'stateless',
            '--params-file', TEST_PARAMS_FILE,
            '--metrics-csv-path', cls.metrics_path,
            '--metrics-interval', '0.5',
        ]
        cls.server_process = _popen_server(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, test_port):
            cls.server_process.kill()
            pytest.fail("Server did not start in time")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)
        _safe_unlink(cls.metrics_path)

    def test_a_unchallenged_grant(self):
        resp = _send_recv(TEST_HOST, self.port, b"A\n")
        self.assertEqual(resp, b"Welcome!\n")

    def test_b_challenged_issue_and_redeem(self):
        for _ in range(TEST_MAX_CONN + 1):
            resp = _send_recv(TEST_HOST, self.port, b"A\n")

        self.assertNotEqual(resp, b"Welcome!\n")
        self.assertIn(b"|", resp)

        text = resp.decode("ascii").rstrip("\n")
        handle, body = text.split("|", 1)
        self.assertEqual(len(handle), 156)

        parts = body.split(",")
        self.assertEqual(len(parts), 2)
        token_b64 = parts[0]
        self.assertEqual(handle, token_b64)

        n_val = int(parts[1])
        self.assertEqual(n_val, self.N)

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

        # Durable server-side digest correlation (plan §29.3/§29.4, Gate B 6):
        # Phase A issuance and Phase B verdict at INFO, raw token never logged.
        from src.dos.pending_store import compute_handle_digest
        time.sleep(0.5)
        with open(os.path.join(_server_logs(self.port), "dos_detection.log"), "r") as f:
            log = f.read()
        digest = compute_handle_digest(token_b64)
        self.assertRegex(digest, r"^[0-9a-f]{16}$")
        self.assertIn(f" - INFO - Phase A issued: handle_digest={digest} T={t_val} ", log)
        self.assertIn(f" - INFO - Phase B verdict: handle_digest={digest} result=valid ", log)
        self.assertNotIn(token_b64, log, "raw token must never be logged")
        self.assertNotIn(" - DEBUG - ", log)

    def test_c_abandonment_no_pending_state(self):
        """§43.6 / §43.17 / §42.3.2 / §42.3.3. Stateless abandonment leaves
        no per-issued server state: no pending object and no replay entry.

        Observed through the server's own metrics sampler. pending_* comes
        from the pending store when one exists; replay_current is the live
        entry count of the stateless selector's replay cache.
        """
        n_abandon = 3

        for _ in range(TEST_MAX_CONN + 1):
            _send_recv(TEST_HOST, self.port, b"A\n")
        before = _sample_after(self.metrics_path)
        issued_before = _metric(before, "phase_a_challenge_issued")
        replay_before = _metric(before, "replay_current")

        tokens = []
        for _ in range(n_abandon):
            resp = _send_recv(TEST_HOST, self.port, b"A\n")
            self.assertIn(b"|", resp, f"expected a challenge, got {resp!r}")
            tokens.append(resp.decode("ascii").split("|", 1)[0])
        self.assertEqual(len(set(tokens)), n_abandon, "tokens must be distinct")

        after = _sample_after(self.metrics_path)
        # Anchor: the abandonments really were issued challenges.
        self.assertEqual(
            _metric(after, "phase_a_challenge_issued") - issued_before, n_abandon,
            "server did not record the expected number of issued challenges")
        # The claim under test.
        self.assertEqual(_metric(after, "pending_current"), 0,
                         "stateless split must hold no pending object")
        self.assertEqual(_metric(after, "pending_peak"), 0,
                         "stateless split must never have held a pending object")
        self.assertEqual(
            _metric(after, "replay_current") - replay_before, 0,
            "issuance must not create a replay entry; only redemption does")

        # Still zero a few samples later.
        later = _sample_after(self.metrics_path)
        self.assertEqual(_metric(later, "pending_current"), 0)
        self.assertEqual(_metric(later, "pending_peak"), 0)
        self.assertEqual(_metric(later, "replay_current") - replay_before, 0)

    def test_d_token_mismatch_rejected(self):
        """Outer handle != inner token is rejected."""
        for _ in range(TEST_MAX_CONN + 1):
            resp = _send_recv(TEST_HOST, self.port, b"A\n")

        text = resp.decode("ascii").rstrip("\n")
        handle, body = text.split("|", 1)

        wrong_token = "x" * 156
        proof_msg = f"B{handle}|{wrong_token},12345,67890\n".encode("ascii")
        verdict = _send_recv(TEST_HOST, self.port, proof_msg)
        self.assertIn(b"Error", verdict)


class TestSplitStatelessPerSourceIndependence(unittest.TestCase):
    """I4 (docs/plan_multihost.md 14.3): the real stateless split server decides per source
    IP. Phase A requests from 127.0.0.2 (a burst) and 127.0.0.3 (spaced wider than the
    window) interleave; one IP's burst never changes the other's decisions, the stream rows
    and issuance lines carry the right IP, and the validator's offline replay of each IP's
    own arrivals (experiments/seed/validation/validate_seed_run.py replay_rate_limit) equals
    what the server decided."""

    server_process = None
    WINDOW = 2                                  # --window takes whole seconds
    BURST, QUIET = "127.0.0.2", "127.0.0.3"
    # (seconds after the start, source IP): the burst's 2nd and 3rd requests exceed
    # --max-conn 1 within the window; the quiet IP's gap (2.5 s) exceeds the window
    SCHEDULE = [(0.0, BURST), (0.15, QUIET), (0.3, BURST), (0.6, BURST), (2.65, QUIET)]

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")
        cls.port = TEST_PORT + 15
        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(cls.port),
            '--max-conn', '1', '--window', str(cls.WINDOW),
            '--growth-model', 'constant',
            '--base-t', str(FIXED_T),
            '--protocol-mode', 'split',
            '--split-read-timeout', '5',
            '--selector-mode', 'stateless',
            '--params-file', TEST_PARAMS_FILE,
            # as in the campaign: stream every record (schema with connection_id and
            # classification; "full" rewrites both CSVs at shutdown without them) and
            # release a granted connection at once (the default holds it 30 s, so its end
            # row would come after the shutdown)
            '--record-lists', 'off', '--hold-time', '0',
        ]
        cls.server_process = _popen_server(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, cls.port):
            cls.server_process.kill()
            pytest.fail("Server did not start in time")
        cls.replies = []
        try:
            start = time.monotonic()
            for offset, source in cls.SCHEDULE:
                time.sleep(max(0.0, start + offset - time.monotonic()))
                with socket.create_connection((TEST_HOST, cls.port), timeout=10,
                                              source_address=(source, 0)) as s:
                    s.sendall(b"A\n")
                    buf = b""
                    while b"\n" not in buf:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                cls.replies.append((source, buf))
        finally:
            _stop_server(cls.server_process)    # SIGINT: the streams are complete
            cls.server_process = None
        logs = _server_logs(cls.port)
        with open(os.path.join(logs, "connections_start.csv"), newline="") as fh:
            cls.starts = list(csv.DictReader(fh))
        with open(os.path.join(logs, "connections_end_sorted.csv"), newline="") as fh:
            cls.ends = list(csv.DictReader(fh))
        with open(os.path.join(logs, "dos_detection.log")) as fh:
            cls.log = fh.read()

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)

    def _phase_a(self, ip):
        """[(accept time, Suspicious)] of ip's Phase A connections, in accept order."""
        accepted = {r["connection_id"]: float(r["Timestamp"]) for r in self.starts}
        rows = [(accepted[r["connection_id"]], r["Suspicious"] == "True") for r in self.ends
                if r["IP"] == ip and r["connection_classification"] == "phase_a"]
        return sorted(rows)

    def test_a_each_source_is_decided_by_its_own_rate(self):
        challenged = [(source, reply != b"Welcome!\n") for source, reply in self.replies]
        self.assertEqual(challenged, [(self.BURST, False), (self.QUIET, False),
                                      (self.BURST, True), (self.BURST, True),
                                      (self.QUIET, False)])

    def test_b_stream_rows_name_the_source(self):
        self.assertEqual(len(self._phase_a(self.BURST)), 3)
        self.assertEqual(len(self._phase_a(self.QUIET)), 2)
        self.assertEqual({r["IP"] for r in self.ends if r["connection_classification"]
                          == "phase_a"}, {self.BURST, self.QUIET})

    def test_c_issuance_lines_name_only_the_challenged_source(self):
        ips = [line.split(" ip=", 1)[1].split()[0] for line in self.log.splitlines()
               if "Phase A issued:" in line]
        self.assertEqual(ips, [self.BURST, self.BURST])

    def test_d_the_offline_replay_equals_the_servers_decisions(self):
        sys.path.insert(0, os.path.join(PROJECT_ROOT, "experiments", "seed", "validation"))
        import validate_seed_run as vsr
        arrivals = vsr.phase_a_arrivals(self.starts, self.ends)
        self.assertEqual(set(arrivals), {self.BURST, self.QUIET})
        for ip, rows in arrivals.items():
            self.assertEqual([(t, s) for t, s, _cid in rows], self._phase_a(ip))
            predicted = vsr.replay_rate_limit([t for t, _s, _cid in rows], self.WINDOW, 1)
            observed = [suspicious for _t, suspicious, _cid in rows]
            self.assertNotIn(None, predicted, f"{ip}: an indeterminate prediction")
            self.assertEqual(predicted, observed, ip)


class TestInlineRegression(unittest.TestCase):
    """Verify that inline mode is unchanged when split is available."""

    server_process = None

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")

        test_port = TEST_PORT + 2
        cls.port = test_port

        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(test_port),
            '--max-conn', str(TEST_MAX_CONN), '--window', str(TEST_WINDOW),
            '--growth-model', 'linear',
            '--params-file', TEST_PARAMS_FILE,
        ]
        cls.server_process = _popen_server(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, test_port):
            cls.server_process.kill()
            pytest.fail("Server did not start in time")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)

    def test_a_inline_unchallenged(self):
        """Inline mode still works: unchallenged connection gets access."""
        with socket.create_connection((TEST_HOST, self.port), timeout=10) as s:
            buf = b""
            deadline = time.monotonic() + 10
            while b"\n" not in buf and time.monotonic() < deadline:
                s.settimeout(max(0.1, deadline - time.monotonic()))
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
            self.assertEqual(buf, b"Welcome!\n")

    def test_b_inline_challenged(self):
        """Inline mode: challenged connection can solve and get access."""
        for i in range(TEST_MAX_CONN + 1):
            with socket.create_connection((TEST_HOST, self.port), timeout=10) as s:
                buf = b""
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    s.settimeout(max(0.1, deadline - time.monotonic()))
                    try:
                        chunk = s.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    if b"\n" in buf:
                        break

                if buf == b"Welcome!\n":
                    continue

                challenge = buf.decode().strip()
                parts = challenge.split(",")
                if len(parts) == 3:
                    n_val, g_val, t_val = int(parts[0]), int(parts[1]), int(parts[2])
                    y = vdf_lib.evaluate_vdf(n_val, g_val, t_val)
                    pi, _ = vdf_lib.generate_wesolowski_proof(n_val, g_val, t_val, y)
                    proof = f"{n_val},{g_val},{t_val},{y},{pi}"
                    s.sendall(proof.encode())
                    s.settimeout(10)
                    verdict = s.recv(4096)
                    self.assertEqual(verdict, b"Welcome!\n")
                    return

        self.fail("Never got challenged in inline mode")


class TestStartupValidationRefusesConnections(unittest.TestCase):
    """§42.6.3 / §42.6.4: oversized parameters abort startup before bind."""

    port = TEST_PORT + 14

    @classmethod
    def setUpClass(cls):
        # An N far too large for MAX_LINE=4096: every legal Phase B frame would
        # overflow the framing bound, so validate_startup_framing must reject it.
        oversized_n = (1 << 3600) - 1
        cls.params_path = os.path.join(_TMP, "vdf_oversized_params.txt")
        with open(cls.params_path, "w") as f:
            f.write(f"{oversized_n}\n2\n")

    @classmethod
    def tearDownClass(cls):
        _safe_unlink(cls.params_path)

    def test_no_socket_accepted_after_startup_validation_failure(self):
        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(self.port),
            '--max-conn', '0', '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'split', '--selector-mode', 'stateful',
            '--max-pending', '10', '--pending-ttl', '60',
            '--params-file', self.params_path,
        ]
        proc = _popen_server(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, env=_env(), text=True)
        try:
            out, _ = proc.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
            self.fail("server did not exit after startup validation failure; "
                      f"output: {out}")

        self.assertNotEqual(proc.returncode, 0,
                            f"expected non-zero exit; output: {out}")
        self.assertIn("Startup framing validation failed", out)
        self.assertNotIn("Server listening", out)

        # The listening socket is never created: connections are refused for
        # the whole window in which a healthy server would have been up.
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            with self.assertRaises(OSError):
                with socket.create_connection((TEST_HOST, self.port), timeout=1):
                    pass
            time.sleep(0.2)


class TestConstantSelectorEqualityIntegration(unittest.TestCase):
    """Verify Stateful and Stateless issue the same configured constant T."""

    sf_proc = None
    sl_proc = None
    sf_port = TEST_PORT + 3
    sl_port = TEST_PORT + 4

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")

        base = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--max-conn', str(TEST_MAX_CONN), '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'split',
            '--max-pending', '100', '--pending-ttl', '60',
            '--split-read-timeout', '5',
            '--params-file', TEST_PARAMS_FILE,
        ]
        cls.sf_proc = _popen_server(
            base + ['--host', TEST_HOST, '--port', str(cls.sf_port),
                    '--selector-mode', 'stateful'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=_env(), text=True)
        cls.sl_proc = _popen_server(
            base + ['--host', TEST_HOST, '--port', str(cls.sl_port),
                    '--selector-mode', 'stateless'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, cls.sf_port):
            cls.sf_proc.kill()
            pytest.fail("Stateful server did not start")
        if not _wait_for_server(TEST_HOST, cls.sl_port):
            cls.sl_proc.kill()
            pytest.fail("Stateless server did not start")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.sf_proc)
        _stop_server(cls.sl_proc)

    def _get_challenge(self, port):
        for _ in range(TEST_MAX_CONN + 1):
            resp = _send_recv(TEST_HOST, port, b"A\n")
        return resp

    def test_a_stateful_issues_configured_t(self):
        resp = self._get_challenge(self.sf_port)
        self.assertIn(b"|", resp)
        text = resp.decode("ascii").rstrip("\n")
        _, body = text.split("|", 1)
        parts = body.split(",")
        t_val = int(parts[2])
        self.assertEqual(t_val, FIXED_T)

    def test_b_stateless_issues_configured_t(self):
        resp = self._get_challenge(self.sl_port)
        self.assertIn(b"|", resp)
        text = resp.decode("ascii").rstrip("\n")
        handle, body = text.split("|", 1)
        from src.vdf_selector.stateless_token import TokenParser
        from src.vdf_selector.crypto_utils import base64url_decode_nopad
        token_b64 = body.split(",")[0]
        token_bytes = base64url_decode_nopad(token_b64)
        token = TokenParser.parse_unverified(token_bytes)
        self.assertEqual(token.difficulty_t, FIXED_T)

    def test_c_both_equal_and_redeem(self):
        """Both selectors issue FIXED_T and both redemptions succeed."""
        sf_resp = self._get_challenge(self.sf_port)
        self.assertIn(b"|", sf_resp)
        sf_text = sf_resp.decode("ascii").rstrip("\n")
        sf_handle, sf_body = sf_text.split("|", 1)
        sf_parts = sf_body.split(",")
        sf_t = int(sf_parts[2])
        self.assertEqual(sf_t, FIXED_T)

        n_val, g_val = int(sf_parts[0]), int(sf_parts[1])
        y = vdf_lib.evaluate_vdf(n_val, g_val, sf_t)
        pi, _ = vdf_lib.generate_wesolowski_proof(n_val, g_val, sf_t, y)
        proof = f"B{sf_handle}|{n_val},{g_val},{sf_t},{y},{pi}\n".encode()
        verdict = _send_recv(TEST_HOST, self.sf_port, proof)
        self.assertEqual(verdict, b"Welcome!\n")

        sl_resp = self._get_challenge(self.sl_port)
        self.assertIn(b"|", sl_resp)
        sl_text = sl_resp.decode("ascii").rstrip("\n")
        sl_handle, sl_body = sl_text.split("|", 1)
        from src.vdf_selector.stateless_token import TokenParser
        from src.vdf_selector.crypto_utils import base64url_decode_nopad, derive_vdf_input_x
        token_b64 = sl_body.split(",")[0]
        token_bytes = base64url_decode_nopad(token_b64)
        token = TokenParser.parse_unverified(token_bytes)
        sl_t = token.difficulty_t
        self.assertEqual(sl_t, FIXED_T)
        self.assertEqual(sf_t, sl_t)

        sl_n = int(sl_body.split(",")[1])
        x = derive_vdf_input_x(
            ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
            client_binding=token.client_binding, scope_hash=token.scope_hash,
            params_id=token.params_id, policy_version=token.policy_version,
            n=sl_n)
        y2 = vdf_lib.evaluate_vdf(sl_n, x, sl_t)
        pi2, _ = vdf_lib.generate_wesolowski_proof(sl_n, x, sl_t, y2)
        proof2 = f"B{sl_handle}|{token_b64},{y2},{pi2}\n".encode()
        verdict2 = _send_recv(TEST_HOST, self.sl_port, proof2)
        self.assertEqual(verdict2, b"Welcome!\n")


class TestMaxConnZero(unittest.TestCase):
    """--max-conn 0 challenges every connection."""

    server_process = None
    port = TEST_PORT + 5

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")

        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(cls.port),
            '--max-conn', '0', '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'split',
            '--max-pending', '100', '--pending-ttl', '60',
            '--selector-mode', 'stateful',
            '--params-file', TEST_PARAMS_FILE,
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

    def test_first_connection_challenged(self):
        """With --max-conn 0, the very first connection is challenged."""
        resp = _send_recv(TEST_HOST, self.port, b"A\n")
        self.assertNotEqual(resp, b"Welcome!\n")
        self.assertIn(b"|", resp)


class TestRecordListsOff(unittest.TestCase):
    """Verify record_lists=off streams CSVs immediately."""

    server_process = None
    port = TEST_PORT + 6

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")

        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(cls.port),
            '--max-conn', str(TEST_MAX_CONN), '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'split',
            '--max-pending', '100', '--pending-ttl', '60',
            '--selector-mode', 'stateful',
            '--params-file', TEST_PARAMS_FILE,
            '--record-lists', 'off',
            '--metrics-interval', '1',
            '--hold-time', '0',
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

    def test_streamed_csv_has_records(self):
        """After a connection, start CSV should have a streamed record."""
        import csv
        _send_recv(TEST_HOST, self.port, b"A\n")
        time.sleep(1.0)
        start_csv = os.path.join(_server_logs(self.port), "connections_start.csv")
        self.assertTrue(os.path.isfile(start_csv))
        with open(start_csv, "r") as f:
            reader = csv.reader(f)
            header = next(reader)
            rows = list(reader)
        self.assertGreater(len(rows), 0, "Expected at least one streamed start record")

    def test_metrics_csv_exists(self):
        """Metrics CSV should exist with the sampler running."""
        time.sleep(2)
        metrics_csv = os.path.join(_server_logs(self.port), "server_metrics.csv")
        self.assertTrue(os.path.isfile(metrics_csv))
        import csv
        with open(metrics_csv, "r") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        self.assertGreater(len(rows), 0)
        self.assertIn("pending_current", rows[0])
        self.assertIn("phase_a_attempts", rows[0])
        self.assertIn("phase_a_challenge_required", rows[0])


class TestConstantGrowthNonDefaultT(unittest.TestCase):
    """Prove constant growth model issues configured --base-t across escalation."""

    stateful_proc = None
    stateless_proc = None
    port_stateful = TEST_PORT + 7
    port_stateless = TEST_PORT + 8
    configured_t = 200

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")

        base_cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST,
            '--max-conn', '0', '--window', '60',
            '--growth-model', 'constant',
            '--base-t', str(cls.configured_t),
            '--protocol-mode', 'split',
            '--max-pending', '100', '--pending-ttl', '60',
            '--params-file', TEST_PARAMS_FILE,
            '--hold-time', '0',
        ]
        cls.stateful_proc = _popen_server(
            base_cmd + ['--port', str(cls.port_stateful), '--selector-mode', 'stateful'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        cls.stateless_proc = _popen_server(
            base_cmd + ['--port', str(cls.port_stateless), '--selector-mode', 'stateless'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, cls.port_stateful):
            cls.stateful_proc.kill()
            pytest.fail("Stateful server did not start")
        if not _wait_for_server(TEST_HOST, cls.port_stateless):
            cls.stateless_proc.kill()
            pytest.fail("Stateless server did not start")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.stateful_proc)
        _stop_server(cls.stateless_proc)

    def _extract_t_stateful(self, resp):
        text = resp.decode("ascii").rstrip("\n")
        _handle, body = text.split("|", 1)
        parts = body.split(",")
        return int(parts[2])

    def _extract_t_stateless(self, resp):
        import base64
        from src.vdf_selector.stateless_token import TokenParser
        text = resp.decode("ascii").rstrip("\n")
        _handle, body = text.split("|", 1)
        parts = body.split(",")
        token_b64 = parts[0]
        token_bytes = base64.urlsafe_b64decode(token_b64)
        ct = TokenParser.parse_unverified(token_bytes)
        return ct.difficulty_t

    def test_a_stateful_issues_configured_t(self):
        """Stateful challenge T equals configured --base-t across escalation."""
        observed = []
        for _ in range(5):
            resp = _send_recv(TEST_HOST, self.port_stateful, b"A\n")
            self.assertIn(b"|", resp)
            observed.append(self._extract_t_stateful(resp))
        for t in observed:
            self.assertEqual(t, self.configured_t)

    def test_b_stateless_issues_configured_t(self):
        """Stateless token T equals configured --base-t across escalation."""
        observed = []
        for _ in range(5):
            resp = _send_recv(TEST_HOST, self.port_stateless, b"A\n")
            self.assertIn(b"|", resp)
            observed.append(self._extract_t_stateless(resp))
        for t in observed:
            self.assertEqual(t, self.configured_t)

    def test_c_stateful_equals_stateless(self):
        """Stateful T == Stateless T == configured --base-t."""
        resp_sf = _send_recv(TEST_HOST, self.port_stateful, b"A\n")
        resp_sl = _send_recv(TEST_HOST, self.port_stateless, b"A\n")
        t_sf = self._extract_t_stateful(resp_sf)
        t_sl = self._extract_t_stateless(resp_sl)
        self.assertEqual(t_sf, self.configured_t)
        self.assertEqual(t_sl, self.configured_t)
        self.assertEqual(t_sf, t_sl)


class TestHandleDigestServerLog(unittest.TestCase):
    """Server-side handle_digest correlation events are durable at INFO
    (plan §29.3/§29.4, Gate B item 6) without exposing the raw handle."""

    server_process = None
    port = TEST_PORT + 9

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")
        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(cls.port),
            '--max-conn', str(TEST_MAX_CONN), '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'split',
            '--max-pending', '100', '--pending-ttl', '60',
            '--split-read-timeout', '5',
            '--selector-mode', 'stateful',
            '--params-file', TEST_PARAMS_FILE,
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

    @classmethod
    def _read_attack_log(cls):
        with open(os.path.join(_server_logs(cls.port), "dos_detection.log"), "r") as f:
            return f.read()

    def test_digest_events_at_info_without_raw_handle(self):
        import hashlib
        import re
        from src.dos.pending_store import compute_handle_digest
        from src.dos.vdf_client import _compute_handle_digest

        for _ in range(TEST_MAX_CONN + 1):
            resp = _send_recv(TEST_HOST, self.port, b"A\n")
        self.assertIn(b"|", resp)
        handle, body = resp.decode("ascii").rstrip("\n").split("|", 1)
        self.assertEqual(len(handle), 22)
        n_val, g_val, t_val = (int(x) for x in body.split(","))

        # Phase B: one invalid proof (rejected after reserve), one valid.
        bad = f"B{handle}|{n_val},{g_val},{t_val},999,999\n".encode("ascii")
        self.assertIn(b"Error", _send_recv(TEST_HOST, self.port, bad))
        y = vdf_lib.evaluate_vdf(n_val, g_val, t_val)
        pi, _ = vdf_lib.generate_wesolowski_proof(n_val, g_val, t_val, y)
        good = f"B{handle}|{n_val},{g_val},{t_val},{y},{pi}\n".encode("ascii")
        self.assertEqual(_send_recv(TEST_HOST, self.port, good), b"Welcome!\n")
        # Phase B against a consumed handle: rejected before verification.
        self.assertIn(b"Error", _send_recv(TEST_HOST, self.port, good))
        # Unrelated DEBUG-only event: framing error must stay suppressed.
        _send_recv(TEST_HOST, self.port, b"Bgarbage\n")
        time.sleep(0.5)

        digest = compute_handle_digest(handle)
        self.assertEqual(digest, _compute_handle_digest(handle))
        self.assertEqual(digest, hashlib.sha256(handle.encode("utf-8")).hexdigest()[:16])
        self.assertRegex(digest, r"^[0-9a-f]{16}$")

        log = self._read_attack_log()
        self.assertIn(f" - INFO - Phase A issued: handle_digest={digest} T={t_val} ", log)
        self.assertIn(f" - INFO - Phase B verdict: handle_digest={digest} result=invalid ", log)
        self.assertIn(f" - INFO - Phase B verdict: handle_digest={digest} result=valid ", log)
        self.assertRegex(log, rf" - INFO - Phase B reject: handle_digest={digest} result=\w+ ")
        self.assertNotIn(handle, log, "raw handle must never be logged")
        self.assertNotIn(" - DEBUG - ", log)
        self.assertNotIn("Framing error", log)
        # Every digest event is parseable: fixed key=value fields.
        for line in log.splitlines():
            if "handle_digest=" in line:
                m = re.search(r"handle_digest=([0-9a-f]{16})\b", line)
                self.assertIsNotNone(m, line)


class TestConcurrentRedemption(unittest.TestCase):
    """§43.8: two Phase B connections for one handle; at most one is granted."""

    server_process = None
    port = TEST_PORT + 10

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")
        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(cls.port),
            '--max-conn', '0', '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'split', '--selector-mode', 'stateful',
            '--max-pending', '100', '--pending-ttl', '60',
            '--split-read-timeout', '5',
            '--params-file', TEST_PARAMS_FILE,
        ]
        cls.server_process = _popen_server(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, cls.port):
            cls.server_process.kill()
            pytest.fail("Server did not start in time")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)

    def test_two_phase_b_for_one_handle_at_most_one_granted(self):
        import threading

        resp = _send_recv(TEST_HOST, self.port, b"A\n")
        self.assertIn(b"|", resp, "expected a challenge")
        handle, body = resp.decode("ascii").rstrip("\n").split("|", 1)
        n_val, g_val, t_val = (int(p) for p in body.split(","))

        y = vdf_lib.evaluate_vdf(n_val, g_val, t_val)
        pi, _ = vdf_lib.generate_wesolowski_proof(n_val, g_val, t_val, y)
        proof = f"B{handle}|{n_val},{g_val},{t_val},{y},{pi}\n".encode("ascii")

        # Both proofs are individually valid; only the store's PENDING->VERIFYING
        # reservation (and the delete-on-success) can keep the second from being
        # granted too.
        barrier = threading.Barrier(2)
        results = [None, None]

        def redeem(idx):
            barrier.wait()
            try:
                results[idx] = _send_recv(TEST_HOST, self.port, proof)
            except OSError as e:
                results[idx] = f"oserror:{e}".encode("ascii")

        threads = [threading.Thread(target=redeem, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)

        self.assertNotIn(None, results, f"a redemption thread hung: {results}")
        grants = [r for r in results if r == b"Welcome!\n"]
        self.assertLessEqual(len(grants), 1,
                             f"more than one redemption granted: {results}")
        # Non-vacuity: the proof really is redeemable, so exactly one must win.
        self.assertEqual(len(grants), 1,
                         f"expected exactly one grant, got: {results}")


class TestProtocolMismatch(unittest.TestCase):
    """§43.9 / §43.10: cross-protocol clients fail fast, never granted."""

    inline_process = None
    split_process = None
    inline_port = TEST_PORT + 11
    split_port = TEST_PORT + 12
    SPLIT_READ_TIMEOUT = 1.0

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")

        common = [
            sys.executable, DOS_SERVER_SCRIPT, '--host', TEST_HOST,
            '--max-conn', '0', '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--selector-mode', 'stateful', '--params-file', TEST_PARAMS_FILE,
        ]
        cls.inline_process = _popen_server(
            common + ['--port', str(cls.inline_port), '--protocol-mode', 'inline'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=_env(), text=True)
        cls.split_process = _popen_server(
            common + ['--port', str(cls.split_port), '--protocol-mode', 'split',
                      '--max-pending', '100', '--pending-ttl', '60',
                      '--split-read-timeout', str(cls.SPLIT_READ_TIMEOUT)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, cls.inline_port):
            cls.inline_process.kill()
            cls.split_process.kill()
            pytest.fail("Inline server did not start in time")
        if not _wait_for_server(TEST_HOST, cls.split_port):
            cls.inline_process.kill()
            cls.split_process.kill()
            pytest.fail("Split server did not start in time")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.inline_process)
        _stop_server(cls.split_process)

    def test_split_client_against_inline_server_fails_fast(self):
        """§43.9. The inline server pushes a bare `N,g,T` challenge with no
        framing terminator and treats the split client's `A\\n` as a proof, so
        the client resolves to `malformed` -- never a grant, and without
        waiting out any timeout."""
        from src.dos import vdf_client

        start = time.monotonic()
        result = vdf_client.do_one_split_request(
            TEST_HOST, self.inline_port, 10.0, 5.0)
        elapsed = time.monotonic() - start

        self.assertEqual(result["outcome"], vdf_client.REASON_MALFORMED,
                         f"unexpected outcome: {result}")
        self.assertFalse(result["redeemed"])
        self.assertNotEqual(result["outcome"],
                            vdf_client.REASON_COMPLETED_GRANTED)
        self.assertNotEqual(result["outcome"],
                            vdf_client.REASON_COMPLETED_REDEEMED)
        self.assertLess(elapsed, 5.0,
                        f"split client did not fail fast: {elapsed:.3f}s")

    def test_inline_client_against_split_server_fails_fast(self):
        """§43.10. The split server speaks second: it waits for a Phase tag the
        inline client never sends, hits --split-read-timeout, and closes. The
        client resolves to `empty` bounded by that timeout rather than by its
        own (12 h) socket timeout."""
        from src.dos import vdf_client

        start = time.monotonic()
        result = vdf_client.do_one_request(TEST_HOST, self.split_port, 30.0)
        elapsed = time.monotonic() - start

        self.assertEqual(result["outcome"], vdf_client.REASON_EMPTY,
                         f"unexpected outcome: {result}")
        self.assertNotEqual(result["outcome"],
                            vdf_client.REASON_COMPLETED_GRANTED)
        self.assertLess(elapsed, 5 * self.SPLIT_READ_TIMEOUT,
                        f"inline client did not fail fast: {elapsed:.3f}s")


class TestPendingCapacityRejection(unittest.TestCase):
    """§43.11: once max_pending is reached, Phase A is admission-rejected."""

    server_process = None
    port = TEST_PORT + 13
    MAX_PENDING = 2

    @classmethod
    def setUpClass(cls):
        cls.N, cls.g = _generate_params()
        if not cls.N:
            pytest.fail("Failed to generate VDF params")
        cmd = [
            sys.executable, DOS_SERVER_SCRIPT,
            '--host', TEST_HOST, '--port', str(cls.port),
            '--max-conn', '0', '--window', str(TEST_WINDOW),
            '--growth-model', 'constant', '--base-t', str(FIXED_T),
            '--protocol-mode', 'split', '--selector-mode', 'stateful',
            '--max-pending', str(cls.MAX_PENDING), '--pending-ttl', '120',
            '--split-read-timeout', '5',
            '--params-file', TEST_PARAMS_FILE,
        ]
        cls.server_process = _popen_server(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env=_env(), text=True)
        if not _wait_for_server(TEST_HOST, cls.port):
            cls.server_process.kill()
            pytest.fail("Server did not start in time")

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.server_process)

    def test_admission_rejected_once_pending_is_full(self):
        # Abandon every challenge, so each Phase A leaves a PENDING entry.
        handles, inputs = [], []
        for _ in range(self.MAX_PENDING):
            resp = _send_recv(TEST_HOST, self.port, b"A\n")
            self.assertIn(b"|", resp, f"expected a challenge, got {resp!r}")
            handle, body = resp.decode("ascii").rstrip("\n").split("|", 1)
            handles.append(handle)
            inputs.append(int(body.split(",")[1]))  # N-01: each challenge's own input
        self.assertEqual(len(set(handles)), self.MAX_PENDING,
                         "handles must be distinct")

        # The store is now full: the next Phase A must be admission-rejected,
        # with the capacity verdict, not the generic invalid verdict.
        resp = _send_recv(TEST_HOST, self.port, b"A\n")
        self.assertEqual(resp, b"Error: service temporarily unavailable\n",
                         f"expected capacity rejection, got {resp!r}")

        # An invalid proof restores the entry to PENDING, so it does NOT free a
        # slot: the rejection persists.
        bad = f"B{handles[0]}|{self.N},{inputs[0]},{FIXED_T},999,999\n".encode("ascii")
        self.assertIn(b"Error", _send_recv(TEST_HOST, self.port, bad))
        resp = _send_recv(TEST_HOST, self.port, b"A\n")
        self.assertEqual(resp, b"Error: service temporarily unavailable\n",
                         "an invalid redemption must not free a pending slot")

        # A successful redemption does free a slot, and admission resumes --
        # which also proves the rejections above were capacity-driven and not a
        # permanently wedged server.
        y = vdf_lib.evaluate_vdf(self.N, inputs[0], FIXED_T)
        pi, _ = vdf_lib.generate_wesolowski_proof(self.N, inputs[0], FIXED_T, y)
        good = f"B{handles[0]}|{self.N},{inputs[0]},{FIXED_T},{y},{pi}\n".encode("ascii")
        self.assertEqual(_send_recv(TEST_HOST, self.port, good), b"Welcome!\n")
        resp = _send_recv(TEST_HOST, self.port, b"A\n")
        self.assertIn(b"|", resp,
                      f"admission should resume after a slot is freed, got {resp!r}")


class TestZZZParamsCleanup(unittest.TestCase):
    """Cleans up shared temp params file. Named to sort last."""

    @classmethod
    def tearDownClass(cls):
        _cleanup_params()

    def test_noop(self):
        pass


if __name__ == "__main__":
    unittest.main()
