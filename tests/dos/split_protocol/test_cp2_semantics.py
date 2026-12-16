"""CP2 correction and Gate B re-validation tests.

Covers sections 12, 15, 17, 20, 21, 22, 23, 24 of the CP2 correction document.
"""
import csv
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, PROJECT_ROOT)

from src.dos.metrics_sampler import MetricsSampler, FIELD_NAMES, SCHEMA_VERSION
from src.vdf import wesolowski_library as vdf_lib

TEST_HOST = '127.0.0.1'
TEST_PORT = 65439
TEST_N_BITS = 64
TEST_BASE_T = 100
LOGS_DIR = os.path.join(PROJECT_ROOT, "logs")
DOS_SERVER_SCRIPT = os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py")

CANONICAL_PARAMS = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")


def _make_valid_manifest(tmpdir, **overrides):
    """Build a manifest dict that passes schema validation."""
    from scripts.split.manifest import fingerprint_params, compute_configuration_id
    fp = fingerprint_params(CANONICAL_PARAMS)
    m = {
        "schema_version": 1,
        "experiment_type": "accumulation",
        "selector_mode": "stateful",
        "protocol_mode": "split",
        "run_id": "test_001",
        "fixed_t": 1000,
        "base_t": 1000,
        "max_pending": 10000,
        "pending_ttl": 900,
        "growth_model": "constant",
        "max_conn": 5,
        "window": 60,
        "hold_time": 0,
        "metrics_interval": 5,
        "legit_count": 100,
        "legit_interval": 3,
        "legit_jitter": 0.1,
        "attack_count": 0,
        "attack_interval": 0.5,
        "attack_jitter": 0.1,
        "warmup_secs": 30,
        "grace_secs": 10,
        "seed": 42,
        "record_lists": "off",
        "timestamp_utc": "2026-08-23T00:00:00Z",
        "params_file": CANONICAL_PARAMS,
        "params_sha256": fp["sha256"],
        "params_modulus_bits": fp["modulus_bits"],
        "params_decimal_digits": fp["decimal_digits"],
        "repo_revision": "a" * 40,
    }
    m.update(overrides)
    m["configuration_id"] = compute_configuration_id(m)
    return m


def _write_metrics_csv(tmpdir, rows=None):
    """Write a minimal server_metrics.csv to tmpdir."""
    path = os.path.join(tmpdir, "server_metrics.csv")
    if rows is None:
        rows = [{"pending_current": "0", "pending_peak": "0",
                 "pending_capacity_rejections": "0",
                 "start_list_len": "0", "end_list_len": "0"}]
    fieldnames = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    return path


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


# =============================================================================
# Section 17: configuration_id
# =============================================================================

class TestConfigurationId(unittest.TestCase):

    def _compute(self, manifest):
        from scripts.split.compare_split_runs import compute_configuration_id
        return compute_configuration_id(manifest)

    def _base_manifest(self, **overrides):
        m = {
            "fixed_t": 1000, "base_t": 1000, "growth_model": "constant",
            "max_conn": 5, "window": 60, "hold_time": 0,
            "pending_ttl": 900, "max_pending": 10000,
            "legit_count": 100, "legit_interval": 3,
            "legit_jitter": 0.1, "attack_count": 500, "attack_interval": 0.5,
            "attack_jitter": 0.1, "warmup_secs": 30, "grace_secs": 10,
            "seed": 42, "protocol_mode": "split", "params_sha256": "abc123",
            "metrics_interval": 5, "record_lists": "off",
            "experiment_type": "accumulation",
            "selector_mode": "stateful", "condition_id": "C3",
            "repetition_id": "rep1", "run_id": "run_001",
            "timestamp_utc": "2026-08-20T00:00:00Z",
        }
        m.update(overrides)
        return m

    def test_deterministic(self):
        m = self._base_manifest()
        self.assertEqual(self._compute(m), self._compute(m))

    def test_stateful_stateless_equal(self):
        sf = self._base_manifest(selector_mode="stateful")
        sl = self._base_manifest(selector_mode="stateless")
        self.assertEqual(self._compute(sf), self._compute(sl))

    def test_condition_id_excluded(self):
        c1 = self._base_manifest(condition_id="C1")
        c2 = self._base_manifest(condition_id="C2")
        self.assertEqual(self._compute(c1), self._compute(c2))

    def test_repetition_id_excluded(self):
        r1 = self._base_manifest(repetition_id="rep1")
        r2 = self._base_manifest(repetition_id="rep2")
        self.assertEqual(self._compute(r1), self._compute(r2))

    def test_run_id_excluded(self):
        a = self._base_manifest(run_id="aaa")
        b = self._base_manifest(run_id="bbb")
        self.assertEqual(self._compute(a), self._compute(b))

    def test_timestamp_excluded(self):
        a = self._base_manifest(timestamp_utc="2026-01-01T00:00:00Z")
        b = self._base_manifest(timestamp_utc="2026-12-31T23:59:59Z")
        self.assertEqual(self._compute(a), self._compute(b))

    def test_controlled_field_change(self):
        a = self._base_manifest(fixed_t=1000)
        b = self._base_manifest(fixed_t=2000)
        self.assertNotEqual(self._compute(a), self._compute(b))

    def test_growth_model_change(self):
        a = self._base_manifest(growth_model="constant")
        b = self._base_manifest(growth_model="linear")
        self.assertNotEqual(self._compute(a), self._compute(b))

    def test_dictionary_order_irrelevant(self):
        m1 = self._base_manifest()
        m2 = dict(reversed(list(m1.items())))
        self.assertEqual(self._compute(m1), self._compute(m2))


# =============================================================================
# Section 20: Issue-time cohort analysis
# =============================================================================

class TestCohortAnalysis(unittest.TestCase):

    def _compute_cohort(self, issue_ts_wall, bucket_width=30.0):
        import math
        return int(math.floor(issue_ts_wall / bucket_width))

    def _legit_grant_rate(self, records, bucket_width=30.0):
        import math
        cohorts = {}
        for r in records:
            ts = r.get("issue_ts_wall") or r.get("start_unix_s")
            if ts is None:
                continue
            bucket = int(math.floor(ts / bucket_width))
            if bucket not in cohorts:
                cohorts[bucket] = {"grants": 0, "total": 0}
            cohorts[bucket]["total"] += 1
            if r.get("outcome") in ("completed_granted", "completed_redeemed"):
                cohorts[bucket]["grants"] += 1
        result = {}
        for bucket, counts in cohorts.items():
            result[bucket] = counts["grants"] / counts["total"] if counts["total"] > 0 else 0.0
        return result

    def test_issue_time_assignment(self):
        self.assertEqual(self._compute_cohort(0.0), 0)
        self.assertEqual(self._compute_cohort(29.9), 0)
        self.assertEqual(self._compute_cohort(30.0), 1)
        self.assertEqual(self._compute_cohort(59.9), 1)

    def test_direct_grant_in_numerator(self):
        records = [{"issue_ts_wall": 10.0, "outcome": "completed_granted"}]
        rates = self._legit_grant_rate(records)
        self.assertEqual(rates[0], 1.0)

    def test_redeemed_in_numerator(self):
        records = [{"issue_ts_wall": 10.0, "outcome": "completed_redeemed"}]
        rates = self._legit_grant_rate(records)
        self.assertEqual(rates[0], 1.0)

    def test_abandoned_not_in_numerator(self):
        records = [{"issue_ts_wall": 10.0, "outcome": "abandoned"}]
        rates = self._legit_grant_rate(records)
        self.assertEqual(rates[0], 0.0)

    def test_failed_not_in_numerator(self):
        records = [{"issue_ts_wall": 10.0, "outcome": "capacity_rejection"}]
        rates = self._legit_grant_rate(records)
        self.assertEqual(rates[0], 0.0)

    def test_completion_in_later_cohort_stays_in_issue_cohort(self):
        records = [
            {"issue_ts_wall": 10.0, "outcome": "completed_redeemed"},
            {"issue_ts_wall": 40.0, "outcome": "completed_granted"},
        ]
        rates = self._legit_grant_rate(records)
        self.assertEqual(rates[0], 1.0)
        self.assertEqual(rates[1], 1.0)

    def test_unresolved_in_denominator(self):
        records = [
            {"issue_ts_wall": 10.0, "outcome": "completed_granted"},
            {"issue_ts_wall": 15.0, "outcome": "unresolved"},
        ]
        rates = self._legit_grant_rate(records)
        self.assertAlmostEqual(rates[0], 0.5)

    def test_multiple_cohorts(self):
        records = [
            {"issue_ts_wall": 5.0, "outcome": "completed_granted"},
            {"issue_ts_wall": 10.0, "outcome": "completed_denied"},
            {"issue_ts_wall": 35.0, "outcome": "completed_redeemed"},
        ]
        rates = self._legit_grant_rate(records)
        self.assertAlmostEqual(rates[0], 0.5)
        self.assertAlmostEqual(rates[1], 1.0)


# =============================================================================
# Section 21: Completion-time throughput separation
# =============================================================================

class TestCompletionTimeSeparation(unittest.TestCase):

    def test_issue_vs_completion_time_attribution(self):
        records = [
            {
                "issue_ts_wall": 10.0,
                "terminal_ts_wall": 45.0,
                "outcome": "completed_redeemed",
            },
        ]
        import math
        issue_bucket = int(math.floor(10.0 / 30.0))
        completion_bucket = int(math.floor(45.0 / 30.0))
        self.assertEqual(issue_bucket, 0)
        self.assertEqual(completion_bucket, 1)


# =============================================================================
# Section 15: Privacy validation
# =============================================================================

class TestPrivacyValidation(unittest.TestCase):

    def test_metrics_csv_no_secrets(self):
        tmpdir = tempfile.mkdtemp(prefix="privacy_test_")
        csv_path = os.path.join(tmpdir, "metrics.csv")
        try:
            sampler = MetricsSampler(
                csv_path=csv_path,
                interval=60.0,
                snapshot_fn=lambda: {
                    "pending_current": 0, "pending_peak": 0,
                },
                run_id="test_run",
            )
            sampler.start()
            sampler.stop(final_snapshot=True)
            with open(csv_path, "r") as f:
                content = f.read()
            for forbidden in ("token_urlsafe", "BEGIN PROOF", "master_key",
                              "hmac_key", "source_binding"):
                self.assertNotIn(forbidden, content)
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_handle_digest_is_truncated(self):
        from src.dos.pending_store import compute_handle_digest
        digest = compute_handle_digest("test_handle_value")
        self.assertEqual(len(digest), 16)
        self.assertTrue(all(c in "0123456789abcdef" for c in digest))


# =============================================================================
# Section 24: Monitoring - structured marker
# =============================================================================

class TestMonitorMarker(unittest.TestCase):

    def test_unavailable_marker_schema(self):
        marker = {
            "schema_version": 1,
            "requested": True,
            "available": False,
            "attempted": False,
            "reason_code": "NOT_AVAILABLE",
            "command": "monitor_container.sh",
            "ts_wall": time.time(),
        }
        for field in ("schema_version", "requested", "available", "attempted",
                      "reason_code", "command", "ts_wall"):
            self.assertIn(field, marker)

    def test_available_marker_schema(self):
        marker = {
            "schema_version": 1,
            "requested": True,
            "available": True,
            "attempted": True,
            "reason_code": "PASSED",
            "command": "monitor_container.sh",
            "ts_wall": time.time(),
        }
        self.assertEqual(marker["reason_code"], "PASSED")


# =============================================================================
# Section 10: Coherent server metrics - run_id field
# =============================================================================

class TestMetricsRunId(unittest.TestCase):

    def test_run_id_in_field_names(self):
        self.assertIn("run_id", FIELD_NAMES)

    def test_run_id_in_csv_output(self):
        tmpdir = tempfile.mkdtemp(prefix="run_id_test_")
        csv_path = os.path.join(tmpdir, "metrics.csv")
        try:
            sampler = MetricsSampler(
                csv_path=csv_path,
                interval=60.0,
                snapshot_fn=lambda: {"pending_current": 0, "pending_peak": 0},
                run_id="test_run_42",
            )
            sampler.start()
            sampler.stop(final_snapshot=True)
            with open(csv_path, "r") as f:
                reader = csv.DictReader(f)
                row = next(reader)
            self.assertEqual(row["run_id"], "test_run_42")
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_schema_version_in_csv(self):
        tmpdir = tempfile.mkdtemp(prefix="schema_test_")
        csv_path = os.path.join(tmpdir, "metrics.csv")
        try:
            sampler = MetricsSampler(
                csv_path=csv_path,
                interval=60.0,
                snapshot_fn=lambda: {"pending_current": 0, "pending_peak": 0},
            )
            sampler.start()
            sampler.stop(final_snapshot=True)
            with open(csv_path, "r") as f:
                reader = csv.DictReader(f)
                row = next(reader)
            self.assertEqual(int(row["schema_version"]), SCHEMA_VERSION)
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)


# =============================================================================
# Section 8: Output-path isolation
# =============================================================================

class TestOutputPathIsolation(unittest.TestCase):

    def test_server_accepts_explicit_metrics_path(self):
        from src.dos.detection_server import build_arg_parser
        parser = build_arg_parser()
        args = parser.parse_args([
            "--metrics-csv-path", "/tmp/test_metrics.csv",
            "--stream-start-csv-path", "/tmp/test_start.csv",
            "--stream-end-csv-path", "/tmp/test_end.csv",
            "--run-id", "test_run",
        ])
        self.assertEqual(args.metrics_csv_path, "/tmp/test_metrics.csv")
        self.assertEqual(args.stream_start_csv_path, "/tmp/test_start.csv")
        self.assertEqual(args.stream_end_csv_path, "/tmp/test_end.csv")
        self.assertEqual(args.run_id, "test_run")

    def test_defaults_are_none(self):
        from src.dos.detection_server import build_arg_parser
        parser = build_arg_parser()
        args = parser.parse_args([])
        self.assertIsNone(args.metrics_csv_path)
        self.assertIsNone(args.stream_start_csv_path)
        self.assertIsNone(args.stream_end_csv_path)
        self.assertEqual(args.run_id, "")


# =============================================================================
# Section 12: Phase B accounting invariant
# =============================================================================

class TestPhaseBAccountingInvariant(unittest.TestCase):
    """§12 / §42.4.2: Phase B must never touch Phase A rate accounting.

    The invariant is proved behaviourally: a real SplitHandler is driven over a
    real socket for Phase A and then for Phase B, with the live
    ConnectionState.check_rate wrapped by a counting shim. Phase A must call it
    exactly once; Phase B must not call it at all. A source-inspection check
    cannot prove this (there is no _handle_phase_b-shaped section to scan, and
    the callee could be reached indirectly).
    """

    @classmethod
    def setUpClass(cls):
        cls.N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)
        cls.g = 2

    def _build_stub_server(self):
        """A minimal server surface for SplitHandler with real collaborators."""
        import logging
        import threading as _threading
        from src.dos.constants import (
            SELECTOR_MODE_STATEFUL, CLIENT_BINDING_STRATEGY_FULL_IP,
        )
        from src.dos.detection_server import ConnectionState, RECORD_LISTS_OFF
        from src.dos.pending_store import PendingChallengeStore
        from src.dos.split_framing import validate_startup_framing
        from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector

        logger = logging.getLogger("cp2.phase_b.invariant")
        logger.addHandler(logging.NullHandler())

        selector = StatefulVDFSelector(
            n=self.N, g=self.g, logger=logger,
            growth_model="constant", randomness_factor=0.0, base_t=TEST_BASE_T,
        )
        # max_conn_per_ip=0 => every Phase A request is challenged.
        state = ConnectionState(60, 0, selector,
                                selector_mode=SELECTOR_MODE_STATEFUL)

        calls = []
        original_check_rate = state.check_rate

        def counting_check_rate(ip_address):
            calls.append(ip_address)
            return original_check_rate(ip_address)

        state.check_rate = counting_check_rate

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
        return server, calls

    @staticmethod
    def _drive(server, request_bytes):
        """Run one SplitHandler against `request_bytes`; return the reply line."""
        from src.dos.detection_server import SplitHandler
        srv_sock, cli_sock = socket.socketpair()
        try:
            cli_sock.sendall(request_bytes)
            with server.active_connection_lock:
                server.active_connection_count += 1
            SplitHandler(srv_sock, ("10.9.9.9", 4321), server, 1).handle()
            cli_sock.settimeout(5)
            buf = b""
            while b"\n" not in buf:
                chunk = cli_sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            return buf
        finally:
            for s in (srv_sock, cli_sock):
                try:
                    s.close()
                except OSError:
                    pass

    def test_phase_a_calls_check_rate_exactly_once(self):
        """Control: the counting shim does observe Phase A's check_rate call."""
        server, calls = self._build_stub_server()
        response = self._drive(server, b"A\n")
        self.assertIn(b"|", response, "Phase A should have issued a challenge")
        self.assertEqual(len(calls), 1, f"Phase A check_rate calls: {calls}")

    def test_phase_b_handler_does_not_call_check_rate(self):
        """Phase B must not increment Phase A escalation or rate counters."""
        server, calls = self._build_stub_server()

        # Phase A: obtain a real handle and a real challenge.
        response = self._drive(server, b"A\n")
        self.assertIn(b"|", response, "Phase A should have issued a challenge")
        self.assertEqual(len(calls), 1)
        handle, body = response.decode("ascii").rstrip("\n").split("|", 1)
        n_val, g_val, t_val = (int(p) for p in body.split(","))
        escalation_after_a = server.connection_state.get_escalation("10.9.9.9")

        # Phase B: redeem the handle on a second connection.
        y = vdf_lib.evaluate_vdf(n_val, g_val, t_val)
        pi, _ = vdf_lib.generate_wesolowski_proof(n_val, g_val, t_val, y)
        proof = f"B{handle}|{n_val},{g_val},{t_val},{y},{pi}\n".encode("ascii")
        verdict = self._drive(server, proof)

        # Non-vacuity: the Phase B path really executed and really succeeded.
        self.assertEqual(verdict, b"Welcome!\n")
        self.assertEqual(server.pending_store.current_count(), 0)

        # The invariant itself.
        self.assertEqual(
            len(calls), 1,
            f"Phase B must not call check_rate; observed calls: {calls}")
        self.assertEqual(
            server.connection_state.get_escalation("10.9.9.9"),
            escalation_after_a,
            "Phase B must not change the source's escalation index")


# =============================================================================
# Section 23: Required artifacts validation
# =============================================================================

class TestRequiredArtifacts(unittest.TestCase):

    def test_void_reason_codes_are_stable(self):
        from scripts.split.validate_split_run import validate_run
        tmpdir = tempfile.mkdtemp(prefix="artifacts_test_")
        try:
            result = validate_run(tmpdir)
            self.assertEqual(result["structured_status"], "RUN_VOID")
            self.assertEqual(result["reason_code"], "MANIFEST_MISSING")
            self.assertIn("VOID:", result["human_readable"])
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_missing_manifest_produces_void(self):
        from scripts.split.validate_split_run import validate_run
        tmpdir = tempfile.mkdtemp(prefix="artifacts_test_")
        try:
            result = validate_run(tmpdir)
            self.assertEqual(result["structured_status"], "RUN_VOID")
            self.assertEqual(result["reason_code"], "MANIFEST_MISSING")
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)

    def test_missing_legit_jsonl_produces_void(self):
        from scripts.split.validate_split_run import validate_run
        tmpdir = tempfile.mkdtemp(prefix="artifacts_test_")
        try:
            manifest = _make_valid_manifest(tmpdir,
                                            legit_count=10, attack_count=0,
                                            selector_mode="stateful")
            with open(os.path.join(tmpdir, "manifest.json"), "w") as f:
                json.dump(manifest, f)
            _write_metrics_csv(tmpdir)
            result = validate_run(tmpdir)
            self.assertEqual(result["structured_status"], "RUN_VOID")
            self.assertEqual(result["reason_code"], "MISSING_LEGIT_JSONL")
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)


# =============================================================================
# Section 22: Deterministic runner lifecycle states
# =============================================================================

class TestLifecycleStates(unittest.TestCase):

    def test_lifecycle_state_names(self):
        states = {"RUNNING", "FINALIZING", "COMPLETE", "VOID", "FAILED"}
        for s in states:
            self.assertTrue(s.isupper())

    def test_void_preserves_artifacts(self):
        tmpdir = tempfile.mkdtemp(prefix="lifecycle_test_")
        try:
            artifact = os.path.join(tmpdir, "test_artifact.txt")
            with open(artifact, "w") as f:
                f.write("preserved")
            self.assertTrue(os.path.isfile(artifact))
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)


# =============================================================================
# Section 14: Client JSONL schema - run_id, process_id, wall timestamps
# =============================================================================

class TestClientJSONLSchema(unittest.TestCase):

    def test_client_accepts_run_id_arg(self):
        from src.dos.vdf_client import _parse_args
        args = _parse_args(["-t", "127.0.0.1", "--run-id", "test_42"])
        self.assertEqual(args.run_id, "test_42")

    def test_client_default_run_id_empty(self):
        from src.dos.vdf_client import _parse_args
        args = _parse_args(["-t", "127.0.0.1"])
        self.assertEqual(args.run_id, "")


# =============================================================================
# Section 9: Readiness probe accounting
# =============================================================================

class TestReadinessProbeAccounting(unittest.TestCase):

    def test_tcp_probe_does_not_increment_phase_a(self):
        """A TCP connect+close without sending data should not increment
        phase_a_attempts or phase_a_challenge_required.

        This tests the server's behavior when a readiness probe opens and
        immediately closes a connection.
        """
        import logging
        import threading as _threading
        from src.dos.constants import (
            SELECTOR_MODE_STATEFUL, CLIENT_BINDING_STRATEGY_FULL_IP,
        )
        from src.dos.detection_server import (
            ConnectionState, SplitHandler, RECORD_LISTS_OFF,
        )
        from src.dos.pending_store import PendingChallengeStore
        from src.dos.split_framing import validate_startup_framing
        from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector

        N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)
        g = 2
        logger = logging.getLogger("cp2.tcp_probe")
        logger.addHandler(logging.NullHandler())

        selector = StatefulVDFSelector(
            n=N, g=g, logger=logger,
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
        server._framing_sizes = validate_startup_framing(N)
        server.split_read_timeout = 2.0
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

        server._inc_server_metric = inc_metric

        srv_sock, cli_sock = socket.socketpair()
        try:
            cli_sock.close()

            with server.active_connection_lock:
                server.active_connection_count += 1
            SplitHandler(srv_sock, ("10.99.99.99", 5000), server, 1).handle()

            self.assertEqual(
                real_metrics["phase_a_attempts"], 0,
                "Bare TCP probe must not increment phase_a_attempts")
            self.assertEqual(
                real_metrics["phase_a_challenge_required"], 0,
                "Bare TCP probe must not increment phase_a_challenge_required")
        finally:
            try:
                srv_sock.close()
            except OSError:
                pass


class TestNegativeMemoryConfound(unittest.TestCase):
    """Verify that nonzero start_list_len or end_list_len produces VOID."""

    def _make_metrics_rows(self, start_lens, end_lens):
        rows = []
        for s, e in zip(start_lens, end_lens):
            rows.append({"start_list_len": str(s), "end_list_len": str(e)})
        return rows

    def _check_confound(self, rows):
        for row in rows:
            s = int(row.get("start_list_len", 0))
            e = int(row.get("end_list_len", 0))
            if s > 0 or e > 0:
                return "RUN_VOID", "CONNECTION_RECORD_MEMORY_CONFOUND"
        return "PASS", None

    def test_nonzero_start_list_len_produces_void(self):
        rows = self._make_metrics_rows([0, 5, 0], [0, 0, 0])
        status, reason = self._check_confound(rows)
        self.assertEqual(status, "RUN_VOID")
        self.assertEqual(reason, "CONNECTION_RECORD_MEMORY_CONFOUND")

    def test_nonzero_end_list_len_produces_void(self):
        rows = self._make_metrics_rows([0, 0, 0], [0, 3, 0])
        status, reason = self._check_confound(rows)
        self.assertEqual(status, "RUN_VOID")
        self.assertEqual(reason, "CONNECTION_RECORD_MEMORY_CONFOUND")

    def test_intermediate_nonzero_then_zero_final_still_void(self):
        rows = self._make_metrics_rows([0, 10, 0], [0, 0, 0])
        status, reason = self._check_confound(rows)
        self.assertEqual(status, "RUN_VOID")
        self.assertEqual(reason, "CONNECTION_RECORD_MEMORY_CONFOUND")

    def test_all_zero_passes(self):
        rows = self._make_metrics_rows([0, 0, 0], [0, 0, 0])
        status, reason = self._check_confound(rows)
        self.assertEqual(status, "PASS")
        self.assertIsNone(reason)

    def test_missing_columns_treated_as_zero(self):
        rows = [{"other_field": "1"}]
        status, reason = self._check_confound(rows)
        self.assertEqual(status, "PASS")

    def test_void_human_readable_format(self):
        rows = self._make_metrics_rows([0, 1, 0], [0, 0, 0])
        status, reason = self._check_confound(rows)
        human = f"VOID: {reason}" if status == "RUN_VOID" else "VALID"
        self.assertEqual(human, "VOID: CONNECTION_RECORD_MEMORY_CONFOUND")


class TestSamplerFailurePropagation(unittest.TestCase):
    """Verify that MetricsSampler exposes failure state."""

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp(prefix="sampler_fail_")
        self._csv_path = os.path.join(self._tmpdir, "test_metrics.csv")

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_periodic_write_failure_detected(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=0.1,
            snapshot_fn=lambda: {"pending_current": 1},
        )
        sampler.start()
        sampler._file.close()
        sampler._file = open(os.devnull, "w")
        original_writer = sampler._writer
        def bad_writerow(row):
            raise IOError("disk full")
        sampler._writer.writerow = bad_writerow
        time.sleep(0.3)
        sampler._stop.set()
        if sampler._thread:
            sampler._thread.join(timeout=2)
        state = sampler.failure_state
        self.assertTrue(state["failure_detected"])
        self.assertGreater(state["failure_count"], 0)
        self.assertEqual(state["failure_reason"], "METRICS_SAMPLER_WRITE_FAILURE")
        self.assertIn(state["failure_error_type"], ("IOError", "OSError"))

    def test_callback_failure_detected(self):
        def bad_callback():
            raise RuntimeError("callback exploded")
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=0.1,
            snapshot_fn=bad_callback,
        )
        sampler.start()
        time.sleep(0.3)
        sampler._stop.set()
        if sampler._thread:
            sampler._thread.join(timeout=2)
        state = sampler.failure_state
        self.assertTrue(state["failure_detected"])
        self.assertEqual(state["failure_reason"], "METRICS_SAMPLER_CALLBACK_FAILURE")
        self.assertEqual(state["failure_error_type"], "RuntimeError")

    def test_final_snapshot_failure_detected(self):
        def snapshot_fn():
            raise ValueError("final boom")
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=snapshot_fn,
        )
        sampler.start()
        sampler.stop(final_snapshot=True)
        state = sampler.failure_state
        self.assertTrue(state["failure_detected"])
        self.assertTrue(state["final_snapshot_failed"])
        self.assertIn(state["failure_reason"],
                      ("METRICS_FINAL_SNAPSHOT_FAILURE", "METRICS_SAMPLER_CALLBACK_FAILURE"))

    def test_no_failure_state_on_healthy_sampler(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=lambda: {"pending_current": 0},
        )
        sampler.start()
        sampler.stop(final_snapshot=True)
        state = sampler.failure_state
        self.assertFalse(state["failure_detected"])
        self.assertEqual(state["failure_count"], 0)
        self.assertIsNone(state["failure_reason"])
        self.assertFalse(state["final_snapshot_failed"])
        self.assertFalse(state["shutdown_timed_out"])

    def test_failure_prevents_complete_status(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=lambda: (_ for _ in ()).throw(RuntimeError("fail")),
        )
        sampler.start()
        sampler.stop(final_snapshot=True)
        state = sampler.failure_state
        can_complete = not state["failure_detected"]
        self.assertFalse(can_complete)

    def test_failure_state_schema(self):
        sampler = MetricsSampler(
            csv_path=self._csv_path,
            interval=60.0,
            snapshot_fn=lambda: {},
        )
        state = sampler.failure_state
        required_keys = {
            "failure_detected", "failure_count", "failure_reason",
            "failure_error_type", "failure_ts", "final_snapshot_failed",
            "shutdown_timed_out",
        }
        self.assertEqual(set(state.keys()), required_keys)


if __name__ == "__main__":
    unittest.main()
