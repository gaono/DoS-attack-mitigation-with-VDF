"""Synthetic integration tests for the split-protocol experiment runner.

All tests use temporary directories and test parameters. No research
experiments are executed. No output is written to research-result trees.
"""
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

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split.split_experiment_runner import (
    RunConfig,
    _check_port_open,
    _kill_process,
    _make_monitor_marker,
    _make_run_status,
    _wait_ready,
    _wait_ready_accounted,
    derive_termination_evidence,
    parse_termination_line,
    run_experiment,
)
from scripts.split.manifest import fingerprint_params, compute_configuration_id
from scripts.split.validate_split_run import validate_run

CANONICAL_PARAMS = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")

TEST_PORT_BASE = 65470
_port_counter = 0


def _next_port():
    global _port_counter
    _port_counter += 1
    return TEST_PORT_BASE + (_port_counter % 20)


def _make_test_params(tmpdir):
    """Create a small parameter file for synthetic tests."""
    params_path = os.path.join(tmpdir, "test_params.txt")
    from src.vdf import wesolowski_library as vdf_lib
    n = vdf_lib.generate_rsa_modulus_for_setup(32)
    g = 2
    with open(params_path, "w") as f:
        f.write(f"{n}\n{g}\n")
    return params_path


FAKE_MONITOR = """#!/usr/bin/env bash
# Synthetic monitor fixture: <target> <csv> <interval>. Writes a header and
# one row per interval until SIGTERM. Not monitoring data.
set -u
echo "sample_index,monotonic_ns,timestamp_utc,cpu_percent,memory_used_bytes" > "$2"
i=0
trap 'exit 0' TERM
while true; do
  i=$((i+1))
  echo "$i,$(date +%s%N),$(date -u +%FT%TZ),0.0,1000" >> "$2"
  sleep "$3"
done
"""

FAILING_MONITOR = """#!/usr/bin/env bash
echo "monitor failure fixture: $1" >&2
exit 3
"""


def _write_fake_monitor(tmpdir, body=FAKE_MONITOR, name="fake_monitor.sh"):
    path = os.path.join(tmpdir, name)
    with open(path, "w") as f:
        f.write(body)
    os.chmod(path, 0o755)
    return path


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _csv_rows(path):
    import csv
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def _base_overrides(tmpdir, params_path=None, **kwargs):
    port = _next_port()
    overrides = {
        "experiment_type": "accumulation",
        "selector_mode": "stateful",
        "fixed_t": 100,
        "max_pending": 100,
        "legit_count": 2,
        "legit_interval": 0,
        "legit_jitter": 0,
        "attack_count": 0,
        "warmup_secs": 0,
        "grace_secs": 1,
        "server_port": port,
        "pending_ttl": 900,
        "metrics_interval": 1,
        "drain_timeout": 5,
        "wall_clock_timeout": 120,
        "params_file": params_path or CANONICAL_PARAMS,
        "result_base": tmpdir,
        "run_id": f"test_{port}_{os.getpid()}",
    }
    overrides.update(kwargs)
    return overrides


# ============================================================================
# Configuration tests
# ============================================================================

class TestRunConfig(unittest.TestCase):

    def test_server_argv_uses_resolved_params_path(self):
        with tempfile.TemporaryDirectory(prefix="cfg_test_") as td:
            params = _make_test_params(td)
            cfg = RunConfig(_base_overrides(td, params), repo_root=PROJECT_ROOT)
            argv = cfg.server_argv()
            self.assertIn("--params-file", argv)
            idx = argv.index("--params-file") + 1
            self.assertEqual(argv[idx], cfg.resolved_params_path)
            self.assertTrue(os.path.isabs(argv[idx]))

    def test_manifest_config_uses_same_params_path(self):
        with tempfile.TemporaryDirectory(prefix="cfg_test_") as td:
            params = _make_test_params(td)
            cfg = RunConfig(_base_overrides(td, params), repo_root=PROJECT_ROOT)
            mc = cfg.manifest_config()
            self.assertEqual(mc["params_file"], cfg.resolved_params_path)

    def test_validator_expectations_from_config(self):
        with tempfile.TemporaryDirectory(prefix="cfg_test_") as td:
            cfg = RunConfig(_base_overrides(td, growth_model="constant",
                                            fixed_t=100,
                                            selector_mode="stateful"),
                            repo_root=PROJECT_ROOT)
            exp = cfg.validator_expectations()
            self.assertEqual(exp["growth_model"], "constant")
            self.assertEqual(exp["base_t"], 100)
            self.assertEqual(exp["selector_mode"], "stateful")
            self.assertEqual(exp["protocol_mode"], "split")

    def test_server_manifest_validator_consistency(self):
        """Server argv, manifest config, and validator expectations must
        agree on controlled fields."""
        with tempfile.TemporaryDirectory(prefix="cfg_test_") as td:
            params = _make_test_params(td)
            cfg = RunConfig(_base_overrides(td, params, fixed_t=200),
                            repo_root=PROJECT_ROOT)
            argv = cfg.server_argv()
            mc = cfg.manifest_config()
            ve = cfg.validator_expectations()

            idx = argv.index("--base-t") + 1
            self.assertEqual(int(argv[idx]), mc["fixed_t"])
            self.assertEqual(mc["fixed_t"], ve["base_t"])

            idx = argv.index("--selector-mode") + 1
            self.assertEqual(argv[idx], mc["selector_mode"])
            self.assertEqual(mc["selector_mode"], ve["selector_mode"])

            idx = argv.index("--growth-model") + 1
            self.assertEqual(argv[idx], mc["growth_model"])
            self.assertEqual(mc["growth_model"], ve["growth_model"])

            idx = argv.index("--params-file") + 1
            self.assertEqual(argv[idx], mc["params_file"])

    def test_alternate_params_fingerprinted_consistently(self):
        with tempfile.TemporaryDirectory(prefix="cfg_test_") as td:
            params = _make_test_params(td)
            cfg = RunConfig(_base_overrides(td, params), repo_root=PROJECT_ROOT)
            fp = fingerprint_params(cfg.resolved_params_path)
            mc = cfg.manifest_config()
            manifest = __import__("scripts.split.manifest", fromlist=["generate_manifest"]).generate_manifest(
                mc, params_path=cfg.resolved_params_path, include_calibration=False)
            self.assertEqual(manifest["params_sha256"], fp["sha256"])

    def test_explicit_params_path_resolved_from_repo_root(self):
        with tempfile.TemporaryDirectory(prefix="cfg_test_") as td:
            cfg = RunConfig(
                _base_overrides(td, params_file="data/vdf_params.txt"),
                repo_root=PROJECT_ROOT)
            self.assertEqual(cfg.resolved_params_path,
                             os.path.join(PROJECT_ROOT, "data", "vdf_params.txt"))

    def test_absolute_params_path_used_directly(self):
        with tempfile.TemporaryDirectory(prefix="cfg_test_") as td:
            params = _make_test_params(td)
            cfg = RunConfig(_base_overrides(td, params_file=params),
                            repo_root=PROJECT_ROOT)
            self.assertEqual(cfg.resolved_params_path, params)

    def test_unique_result_dirs(self):
        with tempfile.TemporaryDirectory(prefix="cfg_test_") as td:
            cfg_a = RunConfig(_base_overrides(td, run_id="run_A"),
                              repo_root=PROJECT_ROOT)
            cfg_b = RunConfig(_base_overrides(td, run_id="run_B"),
                              repo_root=PROJECT_ROOT)
            self.assertNotEqual(cfg_a.result_dir, cfg_b.result_dir)

    def test_legit_client_count_is_finite(self):
        with tempfile.TemporaryDirectory(prefix="cfg_test_") as td:
            cfg = RunConfig(_base_overrides(td, legit_count=5),
                            repo_root=PROJECT_ROOT)
            argv = cfg.legit_client_argv()
            idx = argv.index("--count") + 1
            count = int(argv[idx])
            self.assertGreater(count, 0)

    def test_attacker_client_count_is_finite(self):
        with tempfile.TemporaryDirectory(prefix="cfg_test_") as td:
            cfg = RunConfig(_base_overrides(td, attack_count=3),
                            repo_root=PROJECT_ROOT)
            argv = cfg.attacker_client_argv()
            idx = argv.index("--count") + 1
            count = int(argv[idx])
            self.assertGreater(count, 0)

    def test_mismatch_detection_by_validator(self):
        """Mutating one layer must produce a validator mismatch."""
        import csv as csv_mod
        with tempfile.TemporaryDirectory(prefix="cfg_test_") as td:
            cfg = RunConfig(_base_overrides(td, fixed_t=100),
                            repo_root=PROJECT_ROOT)
            mc = cfg.manifest_config()
            manifest = __import__("scripts.split.manifest", fromlist=["generate_manifest"]).generate_manifest(
                mc, params_path=cfg.resolved_params_path, include_calibration=False)

            run_dir = os.path.join(td, "mismatch_run")
            os.makedirs(run_dir, exist_ok=True)
            with open(os.path.join(run_dir, "manifest.json"), "w") as f:
                json.dump(manifest, f)

            metrics_path = os.path.join(run_dir, "server_metrics.csv")
            rows = [{"pending_current": "0", "pending_peak": "0",
                     "pending_capacity_rejections": "0",
                     "start_list_len": "0", "end_list_len": "0"}]
            with open(metrics_path, "w", newline="") as f:
                writer = csv_mod.DictWriter(f, fieldnames=list(rows[0].keys()))
                writer.writeheader()
                for row in rows:
                    writer.writerow(row)

            with open(os.path.join(run_dir, "legit_client.jsonl"), "w") as f:
                for i in range(manifest["legit_count"]):
                    f.write(json.dumps({"outcome": "completed_granted"}) + "\n")

            wrong_expectations = {"base_t": 99999}
            result = validate_run(run_dir, expectations=wrong_expectations)
            self.assertEqual(result["structured_status"], "RUN_VOID")
            self.assertEqual(result["reason_code"], "BASE_T_MISMATCH")


# ============================================================================
# Result directory safety tests
# ============================================================================

class TestResultDirectorySafety(unittest.TestCase):

    def test_missing_params_fails_before_launch(self):
        with tempfile.TemporaryDirectory(prefix="rd_test_") as td:
            cfg = RunConfig(
                _base_overrides(td, params_file="/nonexistent/params.txt"),
                repo_root=PROJECT_ROOT)
            status = run_experiment(cfg, log_fn=lambda m: None)
            self.assertEqual(status["execution_outcome"], "EXECUTION_FAILED")
            self.assertIn("parameter file not found", status["details"][0])

    def test_nonempty_result_dir_refused(self):
        with tempfile.TemporaryDirectory(prefix="rd_test_") as td:
            cfg = RunConfig(_base_overrides(td, run_id="collision"),
                            repo_root=PROJECT_ROOT)
            rd = cfg.result_dir
            os.makedirs(rd, exist_ok=True)
            with open(os.path.join(rd, "existing.txt"), "w") as f:
                f.write("existing")
            status = run_experiment(cfg, log_fn=lambda m: None)
            self.assertEqual(status["execution_outcome"], "EXECUTION_FAILED")
            self.assertIn("nonempty", status["details"][0])
            self.assertTrue(os.path.isfile(os.path.join(rd, "existing.txt")))

    def test_two_runs_different_dirs(self):
        with tempfile.TemporaryDirectory(prefix="rd_test_") as td:
            cfg_a = RunConfig(_base_overrides(td, run_id="run_A"),
                              repo_root=PROJECT_ROOT)
            cfg_b = RunConfig(_base_overrides(td, run_id="run_B"),
                              repo_root=PROJECT_ROOT)
            self.assertNotEqual(cfg_a.result_dir, cfg_b.result_dir)


# ============================================================================
# Manifest timing tests
# ============================================================================

class TestManifestTiming(unittest.TestCase):

    def test_manifest_written_before_workload(self):
        """Verify manifest exists even if server never starts."""
        with tempfile.TemporaryDirectory(prefix="mt_test_") as td:
            params = _make_test_params(td)
            cfg = RunConfig(
                _base_overrides(td, params, server_port=1, run_id="manifest_timing"),
                repo_root=PROJECT_ROOT)
            status = run_experiment(cfg, log_fn=lambda m: None)
            manifest_path = os.path.join(cfg.result_dir, "manifest.json")
            self.assertTrue(os.path.isfile(manifest_path))


# ============================================================================
# Monitor integration tests
# ============================================================================

class TestMonitorIntegration(unittest.TestCase):

    def test_no_container_produces_unavailable_marker(self):
        marker = _make_monitor_marker(False, "CONTAINER_ID_MISSING")
        self.assertFalse(marker["available"])
        self.assertEqual(marker["reason_code"], "CONTAINER_ID_MISSING")

    def test_marker_schema(self):
        marker = _make_monitor_marker(True, "LAUNCHED", attempted=True)
        for field in ("schema_version", "requested", "available", "attempted",
                      "reason_code", "command", "ts_wall"):
            self.assertIn(field, marker)


# ============================================================================
# Run status artifact tests
# ============================================================================

class TestRunStatus(unittest.TestCase):

    def test_schema(self):
        status = _make_run_status("test", "EXECUTION_SUCCEEDED",
                                  validator_status="RUN_VALID")
        for field in ("schema_version", "run_id", "execution_outcome",
                      "validator_status", "validator_reason",
                      "server_exit_code", "legit_exit_code",
                      "attacker_exit_code", "monitor_outcome",
                      "artifacts", "details", "ts_utc"):
            self.assertIn(field, status)

    def test_void_preserved_distinctly(self):
        status = _make_run_status("test", "EXECUTION_SUCCEEDED",
                                  validator_status="RUN_VOID",
                                  validator_reason="SATURATION_NOT_REACHED")
        self.assertEqual(status["execution_outcome"], "EXECUTION_SUCCEEDED")
        self.assertEqual(status["validator_status"], "RUN_VOID")
        self.assertEqual(status["validator_reason"], "SATURATION_NOT_REACHED")

    def test_execution_failure_distinct_from_void(self):
        status = _make_run_status("test", "EXECUTION_FAILED",
                                  details=["server crashed"])
        self.assertEqual(status["execution_outcome"], "EXECUTION_FAILED")
        self.assertIsNone(status["validator_status"])


# ============================================================================
# Server argv construction tests
# ============================================================================

class TestServerArgv(unittest.TestCase):

    def test_explicit_output_paths(self):
        with tempfile.TemporaryDirectory(prefix="argv_test_") as td:
            cfg = RunConfig(_base_overrides(td), repo_root=PROJECT_ROOT)
            argv = cfg.server_argv()
            self.assertIn("--metrics-csv-path", argv)
            self.assertIn("--stream-start-csv-path", argv)
            self.assertIn("--stream-end-csv-path", argv)
            idx = argv.index("--metrics-csv-path") + 1
            self.assertTrue(argv[idx].startswith(cfg.result_dir))

    def test_record_lists_off(self):
        with tempfile.TemporaryDirectory(prefix="argv_test_") as td:
            cfg = RunConfig(_base_overrides(td), repo_root=PROJECT_ROOT)
            argv = cfg.server_argv()
            idx = argv.index("--record-lists") + 1
            self.assertEqual(argv[idx], "off")


# ============================================================================
# Readiness tests
# ============================================================================

class TestReadiness(unittest.TestCase):

    def test_check_port_closed(self):
        self.assertFalse(_check_port_open("127.0.0.1", 1, timeout=0.1))

    def test_readiness_timeout_handled(self):
        self.assertFalse(_wait_ready("127.0.0.1", 1, timeout=0.3))


# ============================================================================
# Integration test: synthetic short run
# ============================================================================

class TestSyntheticRun(unittest.TestCase):

    def _run_short(self, tmpdir, **overrides):
        params = _make_test_params(tmpdir)
        cfg = RunConfig(
            _base_overrides(tmpdir, params, **overrides),
            repo_root=PROJECT_ROOT)
        status = run_experiment(cfg, log_fn=lambda m: None)
        return status, cfg

    def test_successful_run_produces_valid(self):
        with tempfile.TemporaryDirectory(prefix="synth_") as td:
            status, cfg = self._run_short(td, legit_count=2, attack_count=0,
                                          warmup_secs=0, grace_secs=1)
            self.assertEqual(status["execution_outcome"], "EXECUTION_SUCCEEDED")
            self.assertIn(status["validator_status"], ("RUN_VALID", "RUN_VOID"))
            self.assertTrue(os.path.isfile(
                os.path.join(cfg.result_dir, "manifest.json")))
            self.assertTrue(os.path.isfile(
                os.path.join(cfg.result_dir, "run_status.json")))
            self.assertTrue(os.path.isfile(
                os.path.join(cfg.result_dir, "launched_commands.json")))

    def test_manifest_before_workload(self):
        with tempfile.TemporaryDirectory(prefix="synth_") as td:
            params = _make_test_params(td)
            cfg = RunConfig(
                _base_overrides(td, params, legit_count=2, attack_count=0,
                                warmup_secs=0, grace_secs=1),
                repo_root=PROJECT_ROOT)
            status = run_experiment(cfg, log_fn=lambda m: None)
            manifest_path = os.path.join(cfg.result_dir, "manifest.json")
            self.assertTrue(os.path.isfile(manifest_path))
            with open(manifest_path) as f:
                manifest = json.load(f)
            self.assertEqual(manifest["params_sha256"],
                             fingerprint_params(cfg.resolved_params_path)["sha256"])

    def test_launched_commands_recorded(self):
        with tempfile.TemporaryDirectory(prefix="synth_") as td:
            status, cfg = self._run_short(td, legit_count=2, attack_count=0,
                                          warmup_secs=0, grace_secs=1)
            cmd_path = os.path.join(cfg.result_dir, "launched_commands.json")
            with open(cmd_path) as f:
                cmds = json.load(f)
            self.assertIn("server", cmds)
            self.assertIn("legit_client", cmds)
            self.assertIn("--params-file", cmds["server"])
            idx = cmds["server"].index("--params-file") + 1
            self.assertEqual(cmds["server"][idx], cfg.resolved_params_path)

    def test_monitor_marker_present(self):
        with tempfile.TemporaryDirectory(prefix="synth_") as td:
            status, cfg = self._run_short(td, legit_count=2, attack_count=0,
                                          warmup_secs=0, grace_secs=1)
            marker_path = os.path.join(cfg.result_dir, "monitor_marker.json")
            self.assertTrue(os.path.isfile(marker_path))
            with open(marker_path) as f:
                marker = json.load(f)
            self.assertFalse(marker["available"])

    def test_validator_receives_independent_expectations(self):
        with tempfile.TemporaryDirectory(prefix="synth_") as td:
            status, cfg = self._run_short(td, legit_count=2, attack_count=0,
                                          warmup_secs=0, grace_secs=1)
            cmds_path = os.path.join(cfg.result_dir, "launched_commands.json")
            self.assertTrue(os.path.isfile(cmds_path))
            exp = cfg.validator_expectations()
            self.assertEqual(exp["growth_model"], "constant")
            self.assertEqual(exp["selector_mode"], cfg["selector_mode"])

    def test_sequential_runs_do_not_overwrite(self):
        with tempfile.TemporaryDirectory(prefix="synth_") as td:
            status_a, cfg_a = self._run_short(td, legit_count=2, attack_count=0,
                                              warmup_secs=0, grace_secs=1,
                                              run_id="seq_A")
            manifest_a = os.path.join(cfg_a.result_dir, "manifest.json")
            with open(manifest_a, "rb") as f:
                hash_a = hashlib.sha256(f.read()).hexdigest()

            status_b, cfg_b = self._run_short(td, legit_count=2, attack_count=0,
                                              warmup_secs=0, grace_secs=1,
                                              run_id="seq_B")

            with open(manifest_a, "rb") as f:
                hash_a_after = hashlib.sha256(f.read()).hexdigest()
            self.assertEqual(hash_a, hash_a_after)
            self.assertNotEqual(cfg_a.result_dir, cfg_b.result_dir)

    def test_failed_run_preserves_artifacts(self):
        with tempfile.TemporaryDirectory(prefix="synth_") as td:
            params = _make_test_params(td)
            cfg = RunConfig(
                _base_overrides(td, params, server_port=1, run_id="fail_run",
                                warmup_secs=0, grace_secs=0),
                repo_root=PROJECT_ROOT)
            status = run_experiment(cfg, log_fn=lambda m: None)
            manifest_path = os.path.join(cfg.result_dir, "manifest.json")
            self.assertTrue(os.path.isfile(manifest_path))

    def test_no_subprocesses_left_running(self):
        with tempfile.TemporaryDirectory(prefix="synth_") as td:
            status, cfg = self._run_short(td, legit_count=1, attack_count=0,
                                          warmup_secs=0, grace_secs=1)
            run_id = cfg["run_id"]
            result = subprocess.run(
                ["pgrep", "-f", run_id],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0,
                                f"Processes still running with run_id {run_id}")


# ============================================================================
# Lifecycle-output isolation (task §6) — config level
# ============================================================================

class TestLifecycleIsolationConfig(unittest.TestCase):

    def _cfg(self, td, **kw):
        return RunConfig(_base_overrides(td, **kw), repo_root=PROJECT_ROOT)

    def _argv_paths(self, cfg):
        argv = cfg.server_argv()
        return {
            "start": argv[argv.index("--stream-start-csv-path") + 1],
            "end": argv[argv.index("--stream-end-csv-path") + 1],
            "metrics": argv[argv.index("--metrics-csv-path") + 1],
        }

    def test_arms_and_types_have_unique_start_and_end_paths(self):
        with tempfile.TemporaryDirectory() as td:
            seen_start, seen_end, seen_dir = set(), set(), set()
            for et in ("accumulation", "saturation"):
                for sm in ("stateful", "stateless"):
                    cfg = self._cfg(td, experiment_type=et, selector_mode=sm,
                                    run_id="same", attack_count=1)
                    p = self._argv_paths(cfg)
                    self.assertNotIn(cfg.result_dir, seen_dir)
                    self.assertNotIn(p["start"], seen_start)
                    self.assertNotIn(p["end"], seen_end)
                    seen_dir.add(cfg.result_dir)
                    seen_start.add(p["start"])
                    seen_end.add(p["end"])
                    self.assertNotEqual(p["start"], p["end"])
                    for v in p.values():
                        self.assertTrue(os.path.isabs(v))
                        self.assertEqual(os.path.dirname(v), cfg.result_dir)

    def test_sequential_and_simultaneous_configs_differ(self):
        with tempfile.TemporaryDirectory() as td:
            a = self._argv_paths(self._cfg(td, run_id="A"))
            b = self._argv_paths(self._cfg(td, run_id="B"))
            self.assertNotEqual(a["start"], b["start"])
            self.assertNotEqual(a["end"], b["end"])
            self.assertNotEqual(a["metrics"], b["metrics"])

    def test_argv_manifest_commands_and_expectations_agree(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = self._cfg(td, run_id="agree")
            p = self._argv_paths(cfg)
            lp = cfg.lifecycle_paths()
            mc = cfg.manifest_config()
            self.assertEqual(lp["stream_start_csv"], p["start"])
            self.assertEqual(lp["stream_end_csv"], p["end"])
            self.assertEqual(lp["server_metrics_csv"], p["metrics"])
            self.assertEqual(mc["artifact_paths"]["stream_start_csv"], p["start"])
            self.assertEqual(mc["artifact_paths"]["stream_end_csv"], p["end"])
            self.assertEqual(mc["result_dir"], cfg.result_dir)

    def test_paths_with_spaces_and_relative_base(self):
        with tempfile.TemporaryDirectory(prefix="space dir ") as td:
            cfg = self._cfg(td, run_id="run id")
            p = self._argv_paths(cfg)
            self.assertEqual(p["start"], os.path.join(td, "split-accumulation",
                                                      "stateful", "run id",
                                                      "connections_start.csv"))
            rel = RunConfig(_base_overrides("rel base", run_id="r"), repo_root=PROJECT_ROOT)
            self.assertEqual(rel.result_dir,
                             os.path.join(os.path.abspath("rel base"),
                                          "split-accumulation", "stateful", "r"))
            absolute = self._cfg("/abs/base", run_id="r")
            self.assertTrue(absolute.result_dir.startswith("/abs/base/"))

    def test_unknown_config_key_rejected(self):
        with self.assertRaises(ValueError):
            RunConfig({"selector_mode": "stateful", "typo_key": 1}, repo_root=PROJECT_ROOT)

    def test_empty_workload_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                self._cfg(td, legit_count=0, attack_count=0)


# ============================================================================
# record_lists policy (task §8)
# ============================================================================

class TestRecordListsPolicy(unittest.TestCase):

    def test_default_is_off_and_research(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = RunConfig(_base_overrides(td), repo_root=PROJECT_ROOT)
            self.assertEqual(cfg["record_lists"], "off")
            self.assertTrue(cfg.is_research_run)
            self.assertEqual(cfg.manifest_config()["record_lists"], "off")
            self.assertTrue(cfg.validator_expectations()["research_run"])
            self.assertEqual(cfg.validator_expectations()["record_lists"], "off")

    def test_full_is_explicit_diagnostic(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = RunConfig(_base_overrides(td, record_lists="full"), repo_root=PROJECT_ROOT)
            self.assertFalse(cfg.is_research_run)
            argv = cfg.server_argv()
            self.assertEqual(argv[argv.index("--record-lists") + 1], "full")
            self.assertFalse(cfg.validator_expectations()["research_run"])

    def test_invalid_mode_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                RunConfig(_base_overrides(td, record_lists="bounded"), repo_root=PROJECT_ROOT)
            with self.assertRaises(ValueError):
                RunConfig(_base_overrides(td, record_lists=None), repo_root=PROJECT_ROOT)


# ============================================================================
# Readiness accounting (task §10)
# ============================================================================

class TestReadinessAccounting(unittest.TestCase):

    def test_first_attempt_success(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        try:
            port = srv.getsockname()[1]
            acc = _wait_ready_accounted("127.0.0.1", port, timeout=5)
            self.assertTrue(acc["readiness_probe_ready"])
            self.assertEqual(acc["readiness_probe_attempts"], 1)
            self.assertEqual(acc["readiness_probe_successes"], 1)
            self.assertEqual(acc["readiness_probe_failures"], 0)
            self.assertIsNone(acc["readiness_probe_accepted_connections"])
            self.assertFalse(acc["readiness_probe_emits_phase_a"])
            self.assertTrue(acc["readiness_probe_emits_lifecycle_records"])
        finally:
            srv.close()

    def test_failures_then_success(self):
        import threading
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        holder = {}

        def _listen_later():
            time.sleep(0.7)
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", port))
            s.listen(5)
            holder["s"] = s

        t = threading.Thread(target=_listen_later)
        t.start()
        try:
            acc = _wait_ready_accounted("127.0.0.1", port, timeout=10, poll_interval=0.1)
            self.assertTrue(acc["readiness_probe_ready"])
            self.assertGreater(acc["readiness_probe_failures"], 0)
            self.assertEqual(acc["readiness_probe_successes"], 1)
            self.assertEqual(acc["readiness_probe_attempts"],
                             acc["readiness_probe_failures"] + 1)
        finally:
            t.join()
            holder["s"].close()

    def test_timeout_records_no_false_success(self):
        acc = _wait_ready_accounted("127.0.0.1", 1, timeout=0.3, poll_interval=0.1)
        self.assertFalse(acc["readiness_probe_ready"])
        self.assertEqual(acc["readiness_probe_successes"], 0)
        self.assertGreater(acc["readiness_probe_attempts"], 0)
        self.assertEqual(acc["readiness_probe_failures"], acc["readiness_probe_attempts"])


# ============================================================================
# Termination / drain / flush evidence (task §11) — pure derivation
# ============================================================================

class TestTerminationEvidence(unittest.TestCase):

    TERM = ("[*] TERMINATION reason=signal Terminated target_reached=False "
            "completed=6 expected=none drained=0/0 output=complete failure=none exit=0\n")

    def _write(self, td, stdout=None, metrics_rows=None):
        so = os.path.join(td, "server.stdout")
        if stdout is not None:
            with open(so, "w") as f:
                f.write(stdout)
        mp = os.path.join(td, "server_metrics.csv")
        if metrics_rows is not None:
            with open(mp, "w") as f:
                f.write("schema_version,ts_monotonic,start_list_len\n")
                for r in metrics_rows:
                    f.write(f"1,{r},0\n")
        st = os.path.join(td, "connections_start.csv")
        en = os.path.join(td, "connections_end_sorted.csv")
        return so, mp, st, en

    def _term(self, **kw):
        base = {"sigterm_sent": True, "sigterm_ts_monotonic": 100.0,
                "sigkill_used": False, "server_exit_code": 0}
        base.update(kw)
        return base

    def test_parse_termination_line(self):
        with tempfile.TemporaryDirectory() as td:
            so, *_ = self._write(td, "[*] x\n" + self.TERM + "[*] done\n")
            tl = parse_termination_line(so)
            self.assertTrue(tl["present"])
            self.assertEqual(tl["reason"], "signal Terminated")
            self.assertEqual((tl["drained_joined"], tl["drained_total"]), (0, 0))
            self.assertTrue(tl["output_complete"])
            self.assertEqual(tl["exit_status"], 0)
            self.assertFalse(parse_termination_line(os.path.join(td, "missing"))["present"])

    def test_graceful_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            so, mp, st, en = self._write(td, self.TERM, [50.0, 101.0])
            open(st, "w").close(); open(en, "w").close()
            ev = derive_termination_evidence(so, mp, st, en, self._term())
            self.assertTrue(ev["graceful"])
            self.assertTrue(ev["final_snapshot_evidence"])
            self.assertIs(ev["drain_complete"], True)
            self.assertIs(ev["output_complete"], True)
            self.assertTrue(ev["stream_files_present"])
            self.assertEqual(ev["metrics_rows_written"], 2)
            self.assertEqual(ev["sampler_failure_observed"], "unknown")
            self.assertEqual(ev["stream_close_observed"], "unknown")

    def test_forced_kill_is_not_graceful(self):
        with tempfile.TemporaryDirectory() as td:
            so, mp, st, en = self._write(td, self.TERM, [50.0, 101.0])
            ev = derive_termination_evidence(
                so, mp, st, en, self._term(sigkill_used=True, server_exit_code=-9))
            self.assertFalse(ev["graceful"])

    def test_nonzero_exit_is_not_graceful(self):
        with tempfile.TemporaryDirectory() as td:
            so, mp, st, en = self._write(
                td, self.TERM.replace("exit=0", "exit=4").replace(
                    "output=complete", "output=incomplete").replace("drained=0/0", "drained=1/2"),
                [50.0, 101.0])
            ev = derive_termination_evidence(so, mp, st, en, self._term(server_exit_code=4))
            self.assertFalse(ev["graceful"])
            self.assertIs(ev["drain_complete"], False)
            self.assertIs(ev["output_complete"], False)

    def test_missing_final_snapshot_detected(self):
        with tempfile.TemporaryDirectory() as td:
            so, mp, st, en = self._write(td, self.TERM, [50.0, 99.0])
            ev = derive_termination_evidence(so, mp, st, en, self._term())
            self.assertIs(ev["metrics_row_after_sigterm"], False)
            self.assertIs(ev["final_snapshot_evidence"], False)

    def test_missing_termination_line_is_not_graceful_and_unknown_drain(self):
        with tempfile.TemporaryDirectory() as td:
            so, mp, st, en = self._write(td, "[*] no termination\n", [50.0, 101.0])
            ev = derive_termination_evidence(so, mp, st, en, self._term())
            self.assertFalse(ev["termination_line_present"])
            self.assertEqual(ev["drain_complete"], "unknown")
            self.assertIs(ev["final_snapshot_evidence"], False)
            self.assertFalse(ev["graceful"])

    def test_missing_metrics_file_reports_sampler_failure_and_missing_streams(self):
        with tempfile.TemporaryDirectory() as td:
            so, mp, st, en = self._write(td, self.TERM, None)
            ev = derive_termination_evidence(so, mp, st, en, self._term())
            self.assertIs(ev["sampler_failure_observed"], True)
            self.assertEqual(ev["metrics_rows_written"], 0)
            self.assertIs(ev["final_snapshot_evidence"], False)
            self.assertFalse(ev["stream_files_present"])

    def test_malformed_metrics_row_is_unknown_not_success(self):
        with tempfile.TemporaryDirectory() as td:
            so, mp, st, en = self._write(td, self.TERM, ["not-a-number"])
            ev = derive_termination_evidence(so, mp, st, en, self._term())
            self.assertEqual(ev["metrics_row_after_sigterm"], "unknown")
            self.assertEqual(ev["final_snapshot_evidence"], "unknown")
            # "unknown" is never promoted: graceful reflects only the
            # observed SIGTERM/exit/drain facts, and the validator treats an
            # unknown final snapshot as missing evidence.
            self.assertNotEqual(ev["final_snapshot_evidence"], True)

    def test_kill_process_reports_forced_kill(self):
        proc = subprocess.Popen([sys.executable, "-c",
                                 "import signal, time; "
                                 "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                                 "time.sleep(30)"])
        time.sleep(0.5)
        try:
            code, forced = _kill_process(proc, signal.SIGTERM, wait_timeout=1)
            self.assertTrue(forced)
            self.assertEqual(code, -9)
        finally:
            if proc.poll() is None:
                proc.kill()
        proc2 = subprocess.Popen(["sleep", "30"])
        code, forced = _kill_process(proc2, signal.SIGTERM, wait_timeout=5)
        self.assertFalse(forced)
        self.assertEqual(code, -15)


# ============================================================================
# Monitor contract (task §12) — marker and argv
# ============================================================================

class TestMonitorContract(unittest.TestCase):

    def test_monitor_argv_uses_run_local_output(self):
        with tempfile.TemporaryDirectory() as td:
            script = _write_fake_monitor(td)
            cfg = RunConfig(_base_overrides(td, monitor_target="ctr",
                                            monitor_script=script, monitor_interval=2),
                            repo_root=PROJECT_ROOT)
            argv = cfg.monitor_argv()
            self.assertEqual(argv, ["bash", script, "ctr",
                                    os.path.join(cfg.result_dir, "docker-stats.csv"), "2"])
            self.assertEqual(cfg.lifecycle_paths()["docker_stats_csv"], argv[3])

    def test_no_target_means_no_monitor(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = RunConfig(_base_overrides(td), repo_root=PROJECT_ROOT)
            self.assertIsNone(cfg.monitor_argv())

    def test_marker_is_never_monitoring_data(self):
        m = _make_monitor_marker(False, "MONITOR_TARGET_MISSING")
        self.assertFalse(m["is_monitoring_data"])
        self.assertFalse(m["available"])
        m2 = _make_monitor_marker(True, "LAUNCHED", attempted=True, target="c", pid=1)
        self.assertFalse(m2["is_monitoring_data"])
        self.assertEqual(m2["target"], "c")

    def test_container_mode_argv_and_default_target(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = RunConfig(_base_overrides(td, server_container_image="img:1",
                                            run_id="r id"), repo_root=PROJECT_ROOT)
            argv = cfg.server_argv()
            self.assertEqual(argv[:3], ["docker", "run", "--rm"])
            self.assertEqual(argv[argv.index("--name") + 1], "vdf-split-r_id")
            self.assertIn("--network", argv)
            self.assertEqual(argv[argv.index("--network") + 1], "host")
            self.assertIn(f"{PROJECT_ROOT}:/app:ro", argv)
            self.assertIn(f"{cfg.result_dir}:{cfg.result_dir}", argv)
            self.assertIn(f"{cfg.resolved_params_path}:{cfg.resolved_params_path}:ro", argv)
            self.assertIn("--record-lists", argv)
            self.assertEqual(argv[argv.index("--stream-start-csv-path") + 1],
                             cfg.lifecycle_paths()["stream_start_csv"])


# ============================================================================
# Synthetic integration: isolation, evidence, monitor, preservation
# ============================================================================

class TestSyntheticEvidence(unittest.TestCase):

    def _run(self, td, **overrides):
        params = _make_test_params(td)
        cfg = RunConfig(_base_overrides(td, params, **overrides), repo_root=PROJECT_ROOT)
        return run_experiment(cfg, log_fn=lambda m: None), cfg

    def test_run_b_does_not_change_run_a_lifecycle_files(self):
        with tempfile.TemporaryDirectory(prefix="iso_") as td:
            st_a, cfg_a = self._run(td, legit_count=2, attack_count=1, warmup_secs=0,
                                    grace_secs=1, run_id="A")
            lp_a = cfg_a.lifecycle_paths()
            self.assertEqual(st_a["execution_outcome"], "EXECUTION_SUCCEEDED")
            hashes = {k: _sha(lp_a[k]) for k in
                      ("stream_start_csv", "stream_end_csv", "server_metrics_csv",
                       "legit_client_jsonl", "attacker_client_jsonl", "manifest")}
            st_b, cfg_b = self._run(td, legit_count=2, attack_count=1, warmup_secs=0,
                                    grace_secs=1, run_id="B")
            self.assertEqual(st_b["execution_outcome"], "EXECUTION_SUCCEEDED")
            for k, h in hashes.items():
                self.assertEqual(_sha(lp_a[k]), h, f"run B changed run A {k}")
            self.assertNotEqual(cfg_a.lifecycle_paths()["stream_start_csv"],
                                cfg_b.lifecycle_paths()["stream_start_csv"])

    def test_server_wrote_exact_argv_paths_and_records_reconcile(self):
        with tempfile.TemporaryDirectory(prefix="iso_") as td:
            st, cfg = self._run(td, legit_count=3, attack_count=2, warmup_secs=0,
                                grace_secs=1, run_id="exact")
            lp = cfg.lifecycle_paths()
            argv = cfg.server_argv()
            with open(lp["launched_commands"]) as f:
                rec = json.load(f)
            self.assertEqual(rec["server"], argv)
            self.assertEqual(rec["lifecycle_paths"]["stream_start_csv"], lp["stream_start_csv"])
            self.assertEqual(rec["record_lists"], "off")
            with open(lp["manifest"]) as f:
                man = json.load(f)
            self.assertEqual(man["artifact_paths"]["stream_end_csv"], lp["stream_end_csv"])
            self.assertEqual(man["record_lists"], "off")
            for k in ("stream_start_csv", "stream_end_csv", "server_metrics_csv",
                      "server_stdout", "server_stderr"):
                self.assertTrue(os.path.isfile(lp[k]), k)
            # readiness accounting reconciles with physical connections
            start_rows = _csv_rows(lp["stream_start_csv"])
            end_rows = _csv_rows(lp["stream_end_csv"])
            metrics = _csv_rows(lp["server_metrics_csv"])
            physical = int(metrics[-1]["physical_connections"])
            self.assertEqual(len(start_rows), physical)
            self.assertEqual(len(end_rows), physical)
            probes = st["readiness"]["readiness_probe_successes"]
            eof = sum(1 for r in end_rows
                      if r["connection_classification"] == "eof_before_frame")
            self.assertEqual(eof, probes)
            legit = [json.loads(l) for l in open(lp["legit_client_jsonl"]) if l.strip()]
            attack = [json.loads(l) for l in open(lp["attacker_client_jsonl"]) if l.strip()]
            expected = probes + sum(1 + (1 if r.get("phase_b_open_ts") else 0)
                                    for r in legit + attack)
            self.assertEqual(physical, expected)
            self.assertEqual(sum(1 for r in attack if r.get("phase_b_open_ts")), 0)
            # run status carries the facts
            with open(lp["run_status"]) as f:
                rs = json.load(f)
            self.assertEqual(rs["readiness"]["readiness_probe_successes"], probes)
            self.assertEqual(rs["lifecycle_paths"]["stream_start_csv"], lp["stream_start_csv"])
            names = {a["name"] for a in rs["artifacts"]}
            self.assertIn("connections_start.csv", names)
            self.assertIn("server.stdout", names)
            self.assertEqual(rs["validator_execution_outcome"], "VALIDATOR_RAN")
            self.assertEqual(rs["record_lists"], "off")

    def test_graceful_termination_evidence_in_run_status(self):
        with tempfile.TemporaryDirectory(prefix="term_") as td:
            st, cfg = self._run(td, legit_count=2, attack_count=0, warmup_secs=0,
                                grace_secs=1, run_id="grace")
            t = st["termination"]
            self.assertTrue(t["sigterm_sent"])
            self.assertFalse(t["sigkill_used"])
            self.assertEqual(t["server_exit_code"], 0)
            self.assertTrue(t["termination_line_present"])
            self.assertIs(t["drain_complete"], True)
            self.assertIs(t["output_complete"], True)
            self.assertIs(t["final_snapshot_evidence"], True)
            self.assertIs(t["metrics_row_after_sigterm"], True)
            self.assertTrue(t["graceful"])
            self.assertTrue(t["stream_files_present"])
            self.assertEqual(t["stream_close_observed"], "unknown")

    def test_fake_monitor_produces_run_local_stats_and_exit_code(self):
        with tempfile.TemporaryDirectory(prefix="mon_") as td:
            script = _write_fake_monitor(td)
            st, cfg = self._run(td, legit_count=2, attack_count=0, warmup_secs=0,
                                grace_secs=1, run_id="mon", monitor_target="fake-target",
                                monitor_script=script)
            lp = cfg.lifecycle_paths()
            m = st["monitor"]
            self.assertTrue(m["launched"])
            self.assertEqual(m["command"], ["bash", script, "fake-target",
                                            lp["docker_stats_csv"], "1"])
            self.assertIsNotNone(m["pid"])
            self.assertEqual(m["exit_code"], 0)
            self.assertFalse(m["target_is_server_container"])
            self.assertTrue(os.path.isfile(lp["docker_stats_csv"]))
            self.assertGreaterEqual(m["docker_stats_rows"], 1)
            self.assertTrue(os.path.isfile(lp["monitor_stderr"]))
            self.assertEqual(st["monitor_outcome"], "STOPPED")
            with open(lp["monitor_marker"]) as f:
                marker = json.load(f)
            self.assertEqual(marker["reason_code"], "LAUNCHED")
            self.assertFalse(marker["is_monitoring_data"])

    def test_failing_monitor_exit_code_preserved(self):
        with tempfile.TemporaryDirectory(prefix="mon_") as td:
            script = _write_fake_monitor(td, FAILING_MONITOR, "failing_monitor.sh")
            st, cfg = self._run(td, legit_count=1, attack_count=0, warmup_secs=0,
                                grace_secs=1, run_id="monfail", monitor_target="x",
                                monitor_script=script)
            self.assertEqual(st["monitor"]["exit_code"], 3)
            self.assertEqual(st["monitor_outcome"], "MONITOR_EXECUTION_FAILED")
            self.assertFalse(st["monitor"]["docker_stats_present"])
            with open(cfg.lifecycle_paths()["monitor_stderr"]) as f:
                self.assertIn("monitor failure fixture", f.read())

    def test_missing_monitor_script_fails_before_launch(self):
        with tempfile.TemporaryDirectory(prefix="mon_") as td:
            st, cfg = self._run(td, legit_count=1, attack_count=0, warmup_secs=0,
                                grace_secs=1, run_id="noscript", monitor_target="x",
                                monitor_script=os.path.join(td, "absent.sh"))
            self.assertEqual(st["execution_outcome"], "EXECUTION_FAILED")
            self.assertIn("monitor script not found", st["details"][0])
            self.assertFalse(os.path.isdir(cfg.result_dir))

    def test_no_monitor_target_writes_truthful_marker(self):
        with tempfile.TemporaryDirectory(prefix="mon_") as td:
            st, cfg = self._run(td, legit_count=1, attack_count=0, warmup_secs=0,
                                grace_secs=1, run_id="nomon")
            lp = cfg.lifecycle_paths()
            with open(lp["monitor_marker"]) as f:
                marker = json.load(f)
            self.assertFalse(marker["available"])
            self.assertEqual(marker["reason_code"], "MONITOR_TARGET_MISSING")
            self.assertFalse(os.path.isfile(lp["docker_stats_csv"]))
            self.assertFalse(st["monitor"]["requested"])

    def test_execution_failure_preserves_artifacts_and_status(self):
        with tempfile.TemporaryDirectory(prefix="fail_") as td:
            st, cfg = self._run(td, server_port=1, run_id="fail", warmup_secs=0,
                                grace_secs=0)
            self.assertEqual(st["execution_outcome"], "EXECUTION_FAILED")
            lp = cfg.lifecycle_paths()
            for k in ("manifest", "launched_commands", "run_status", "server_stderr"):
                self.assertTrue(os.path.isfile(lp[k]), k)
            with open(lp["run_status"]) as f:
                rs = json.load(f)
            self.assertEqual(rs["execution_outcome"], "EXECUTION_FAILED")
            self.assertIsNone(rs["validator_status"])
            self.assertIn("server exited before becoming ready", rs["details"][0])


    def test_complete_synthetic_run_is_run_valid_end_to_end(self):
        """All Gate B artifacts present: fake monitor, stateful attackers that
        are challenged (max_conn=1), legit clients, graceful termination."""
        with tempfile.TemporaryDirectory(prefix="e2e_") as td:
            script = _write_fake_monitor(td)
            st, cfg = self._run(td, legit_count=3, attack_count=3, max_conn=1,
                                warmup_secs=0, grace_secs=1, run_id="e2e_stateful",
                                monitor_target="fake", monitor_script=script)
            self.assertEqual(st["execution_outcome"], "EXECUTION_SUCCEEDED")
            self.assertEqual(st["validator_status"], "RUN_VALID",
                             (st["validator_reason"], st["validator_details"]))
            lp = cfg.lifecycle_paths()
            metrics = _csv_rows(lp["server_metrics_csv"])
            self.assertGreater(int(metrics[-1]["pending_current"]), 0)
            self.assertEqual(max(int(r["start_list_len"]) for r in metrics), 0)
            self.assertEqual(max(int(r["end_list_len"]) for r in metrics), 0)

    def test_complete_synthetic_stateless_run_is_run_valid(self):
        with tempfile.TemporaryDirectory(prefix="e2e_") as td:
            script = _write_fake_monitor(td)
            st, cfg = self._run(td, legit_count=3, attack_count=3, max_conn=1,
                                selector_mode="stateless", warmup_secs=0, grace_secs=1,
                                run_id="e2e_stateless", monitor_target="fake",
                                monitor_script=script)
            self.assertEqual(st["validator_status"], "RUN_VALID",
                             (st["validator_reason"], st["validator_details"]))
            metrics = _csv_rows(cfg.lifecycle_paths()["server_metrics_csv"])
            self.assertEqual(int(metrics[-1]["pending_current"]), 0)

    def test_run_void_preserves_artifacts(self):
        """No monitor target → docker-stats missing → RUN_VOID, not a crash;
        every artifact stays in place and run_status separates outcomes."""
        with tempfile.TemporaryDirectory(prefix="void_") as td:
            st, cfg = self._run(td, legit_count=2, attack_count=0, warmup_secs=0,
                                grace_secs=1, run_id="void")
            self.assertEqual(st["execution_outcome"], "EXECUTION_SUCCEEDED")
            self.assertEqual(st["validator_status"], "RUN_VOID")
            self.assertEqual(st["validator_reason"], "DOCKER_STATS_MISSING")
            lp = cfg.lifecycle_paths()
            for k in ("manifest", "launched_commands", "run_status", "server_stdout",
                      "server_metrics_csv", "stream_start_csv", "stream_end_csv",
                      "legit_client_jsonl", "monitor_marker"):
                self.assertTrue(os.path.isfile(lp[k]), k)
            with open(lp["run_status"]) as f:
                rs = json.load(f)
            self.assertEqual(rs["validator_status"], "RUN_VOID")
            self.assertEqual(rs["execution_outcome"], "EXECUTION_SUCCEEDED")
            self.assertTrue(rs["termination"]["graceful"])

    def test_diagnostic_full_run_is_never_run_valid(self):
        with tempfile.TemporaryDirectory(prefix="full_") as td:
            script = _write_fake_monitor(td)
            st, cfg = self._run(td, legit_count=2, attack_count=0, warmup_secs=0,
                                grace_secs=1, run_id="full", record_lists="full",
                                monitor_target="fake", monitor_script=script)
            self.assertEqual(st["execution_outcome"], "EXECUTION_SUCCEEDED")
            # validator expectations carry research_run=False, so the fixture
            # is validated as a non-research diagnostic; research checks are
            # explicitly marked not applicable and the result is qualified.
            self.assertIn({"check": "research_artifacts", "status": "not_applicable",
                           "research_run": False}, st["validator_details"])
            with open(cfg.lifecycle_paths()["manifest"]) as f:
                self.assertEqual(json.load(f)["record_lists"], "full")
            # The same artifacts validated as a research run are VOID.
            r = validate_run(cfg.result_dir, expectations={"research_run": True})
            self.assertEqual(r["reason_code"], "RECORD_LISTS_MODE_MISMATCH")

    def test_nonempty_result_dir_refused_without_touching_files(self):
        with tempfile.TemporaryDirectory(prefix="ne_") as td:
            cfg = RunConfig(_base_overrides(td, run_id="ne"), repo_root=PROJECT_ROOT)
            lp = cfg.lifecycle_paths()
            os.makedirs(cfg.result_dir)
            with open(lp["stream_start_csv"], "w") as f:
                f.write("prior\n")
            before = _sha(lp["stream_start_csv"])
            st = run_experiment(cfg, log_fn=lambda m: None)
            self.assertEqual(st["execution_outcome"], "EXECUTION_FAILED")
            self.assertEqual(_sha(lp["stream_start_csv"]), before)
            self.assertFalse(os.path.isfile(lp["manifest"]))


# ============================================================================
# Synthetic test isolation verification
# ============================================================================

class TestSyntheticIsolation(unittest.TestCase):

    def test_outputs_under_temp_dir(self):
        with tempfile.TemporaryDirectory(prefix="iso_test_") as td:
            cfg = RunConfig(_base_overrides(td, run_id="iso_check"),
                            repo_root=PROJECT_ROOT)
            self.assertTrue(cfg.result_dir.startswith(td))

    def test_no_research_result_directory(self):
        with tempfile.TemporaryDirectory(prefix="iso_test_") as td:
            cfg = RunConfig(_base_overrides(td, run_id="iso_check"),
                            repo_root=PROJECT_ROOT)
            for forbidden_prefix in ("experiments/results", "results/",
                                     "experiment-results", "logs/",
                                     "docs/", "evidence/"):
                full = os.path.join(PROJECT_ROOT, forbidden_prefix)
                self.assertFalse(cfg.result_dir.startswith(full),
                                 f"result_dir under forbidden: {forbidden_prefix}")


# ============================================================================
# Parameter file preservation
# ============================================================================

class TestParameterPreservation(unittest.TestCase):

    def test_canonical_params_unchanged(self):
        fp = fingerprint_params(CANONICAL_PARAMS)
        self.assertEqual(
            fp["sha256"],
            "96666d5cd0a23e9d5a84d8342c70737d215968680a0d1c0e4c16c2063d3694e7")
        self.assertEqual(fp["modulus_bits"], 2048)
        self.assertEqual(fp["decimal_digits"], 617)


if __name__ == "__main__":
    unittest.main()
