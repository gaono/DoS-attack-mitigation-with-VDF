"""Fail-fast dependency preflight of the split-protocol experiment runner.

Every dependency used here is a temporary file created by the test; no test
relies on calibration or monitor files from the repository or its history.
No experiment is executed: every run is expected to stop in preflight, and
process launch is patched to fail the test if it is reached.
"""
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split import split_experiment_runner as runner  # noqa: E402
from scripts.split.split_experiment_runner import (  # noqa: E402
    DependencyError,
    RunConfig,
    check_dependency_file,
    run_experiment,
)

SCRIPTS = os.path.join(PROJECT_ROOT, "scripts", "split")
RUNNER_PY = os.path.join(SCRIPTS, "split_experiment_runner.py")
WRAPPERS = (
    "run_split_accumulation_stateful.sh",
    "run_split_accumulation_stateless.sh",
    "run_split_saturation_stateful.sh",
    "run_split_saturation_stateless.sh",
)
TEST_PORT = 44517


def _write(path, content=b"x\n", mode=0o644):
    with open(path, "wb") as f:
        f.write(content)
    os.chmod(path, mode)
    return path


def _params(td):
    return _write(os.path.join(td, "params.txt"), b"3233\n2\n")


def _fail_launch(*_a, **_kw):
    raise AssertionError("a process was launched after preflight failure")


class _Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="split_preflight_")
        self.td = self._td.name
        self.addCleanup(self._td.cleanup)

    def config(self, **kw):
        overrides = dict(
            params_file=_params(self.td),
            result_base=os.path.join(self.td, "results"),
            run_id="preflight",
            legit_count=1,
            attack_count=0,
            warmup_secs=0,
            grace_secs=0,
            server_port=TEST_PORT,
        )
        overrides.update(kw)
        return RunConfig(overrides, repo_root=self.td)

    def run_no_launch(self, cfg):
        with mock.patch.object(runner.subprocess, "Popen", side_effect=_fail_launch), \
                mock.patch.object(runner.subprocess, "run", side_effect=_fail_launch):
            st = run_experiment(cfg, log_fn=lambda _m: None)
        self.assertEqual(st["execution_outcome"], "EXECUTION_FAILED")
        self.assertFalse(os.path.exists(cfg.result_dir),
                         "result directory must not be created on preflight failure")
        return st


class TestCheckDependencyFile(_Base):
    def test_missing(self):
        p = os.path.join(self.td, "absent.md")
        self.assertEqual(check_dependency_file(p, "calibration record"),
                         f"calibration record not found: {p}")

    def test_directory_rejected(self):
        self.assertEqual(check_dependency_file(self.td, "calibration record"),
                         f"calibration record is not a regular file: {self.td}")

    def test_broken_symlink_is_missing(self):
        link = os.path.join(self.td, "dangling")
        os.symlink(os.path.join(self.td, "nowhere"), link)
        self.assertIn("not found", check_dependency_file(link, "monitor script"))

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0,
                     "root bypasses permission bits")
    def test_unreadable_rejected(self):
        p = _write(os.path.join(self.td, "locked.csv"), mode=0o000)
        self.assertEqual(check_dependency_file(p, "calibration samples"),
                         f"calibration samples is not readable: {p}")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0,
                     "root bypasses permission bits")
    def test_non_executable_rejected_when_required(self):
        p = _write(os.path.join(self.td, "mon.sh"), b"#!/bin/sh\n", mode=0o644)
        self.assertEqual(check_dependency_file(p, "monitor script",
                                               require_executable=True),
                         f"monitor script is not executable: {p}")

    def test_valid_file_passes(self):
        p = _write(os.path.join(self.td, "ok.sh"), b"#!/bin/sh\n", mode=0o755)
        self.assertIsNone(check_dependency_file(p, "monitor script"))
        self.assertIsNone(check_dependency_file(p, "monitor script",
                                                require_executable=True))


class TestCalibrationPreflight(_Base):
    def test_missing_record_fails_before_launch(self):
        cfg = self.config(calibration_record_path="cal/record.md")
        st = self.run_no_launch(cfg)
        expected = os.path.join(self.td, "cal/record.md")
        self.assertEqual(st["details"], [f"calibration record not found: {expected}"])

    def test_missing_samples_fails_before_launch(self):
        missing = os.path.join(self.td, "samples.csv")
        cfg = self.config(calibration_samples_path=missing)
        st = self.run_no_launch(cfg)
        self.assertEqual(st["details"], [f"calibration samples not found: {missing}"])

    def test_non_regular_record_rejected(self):
        d = os.path.join(self.td, "record_dir")
        os.mkdir(d)
        st = self.run_no_launch(self.config(calibration_record_path=d))
        self.assertEqual(st["details"], [f"calibration record is not a regular file: {d}"])

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0,
                     "root bypasses permission bits")
    def test_unreadable_samples_rejected(self):
        p = _write(os.path.join(self.td, "samples.csv"), mode=0o000)
        st = self.run_no_launch(self.config(calibration_samples_path=p))
        self.assertEqual(st["details"], [f"calibration samples is not readable: {p}"])

    def test_all_errors_reported_together(self):
        cfg = self.config(calibration_record_path="a.md",
                          calibration_samples_path="b.csv",
                          monitor_target="x", monitor_script="mon.sh")
        st = self.run_no_launch(cfg)
        self.assertEqual(len(st["details"]), 3)
        self.assertTrue(st["details"][0].startswith("calibration record not found: "))
        self.assertTrue(st["details"][1].startswith("calibration samples not found: "))
        self.assertTrue(st["details"][2].startswith("monitor script not found: "))

    def test_calibration_config_raises_clear_error(self):
        cfg = self.config(calibration_record_path="gone.md")
        with self.assertRaises(DependencyError) as cm:
            cfg.calibration_config()
        self.assertEqual(str(cm.exception),
                         f"calibration record not found: {os.path.join(self.td, 'gone.md')}")

    def test_valid_calibration_passes_and_hashes_unchanged(self):
        rec = _write(os.path.join(self.td, "rec.md"), b"record\n")
        smp = _write(os.path.join(self.td, "smp.csv"), b"a,b\n1,2\n")
        cfg = self.config(calibration_record_path="rec.md",
                          calibration_samples_path=smp)
        self.assertEqual(cfg.dependency_errors(), [])
        cal = cfg.calibration_config()
        self.assertEqual(cal["calibration_record_path"], "rec.md")
        self.assertEqual(cal["calibration_record_sha256"],
                         hashlib.sha256(b"record\n").hexdigest())
        self.assertEqual(cal["calibration_samples_sha256"],
                         hashlib.sha256(b"a,b\n1,2\n").hexdigest())

    def test_unset_calibration_is_not_checked(self):
        self.assertEqual(self.config().dependency_errors(), [])


class TestMonitorPreflight(_Base):
    def test_missing_monitor_fails_before_launch(self):
        missing = os.path.join(self.td, "monitor.sh")
        st = self.run_no_launch(self.config(monitor_target="c", monitor_script=missing))
        self.assertEqual(st["details"], [f"monitor script not found: {missing}"])

    def test_directory_monitor_rejected(self):
        st = self.run_no_launch(self.config(monitor_target="c", monitor_script=self.td))
        self.assertEqual(st["details"],
                         [f"monitor script is not a regular file: {self.td}"])

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0,
                     "root bypasses permission bits")
    def test_unreadable_monitor_rejected(self):
        p = _write(os.path.join(self.td, "mon.sh"), b"#!/bin/sh\n", mode=0o000)
        st = self.run_no_launch(self.config(monitor_target="c", monitor_script=p))
        self.assertEqual(st["details"], [f"monitor script is not readable: {p}"])

    def test_non_executable_monitor_accepted_because_run_via_bash(self):
        p = _write(os.path.join(self.td, "mon.sh"), b"#!/bin/sh\n", mode=0o644)
        cfg = self.config(monitor_target="c", monitor_script=p)
        self.assertEqual(cfg.monitor_argv()[0], "bash")
        self.assertEqual(cfg.dependency_errors(), [])

    def test_no_monitor_target_skips_monitor_check(self):
        cfg = self.config(monitor_script=os.path.join(self.td, "absent.sh"))
        self.assertIsNone(cfg.monitor_argv())
        self.assertEqual(cfg.dependency_errors(), [])


class TestWrapperAndCli(unittest.TestCase):
    def test_wrapper_syntax(self):
        for name in WRAPPERS + ("split_common_args.sh",):
            r = subprocess.run(["bash", "-n", os.path.join(SCRIPTS, name)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{name}: {r.stderr}")

    def test_runner_help_launches_nothing(self):
        r = subprocess.run([sys.executable, RUNNER_PY, "--help"],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--calibration-record", r.stdout)

    def test_wrapper_fails_fast_on_missing_calibration(self):
        """A wrapper delegates to the Python runner, whose preflight stops the
        run before any result directory or process exists. The override points
        at a temporary path that never exists, so the outcome does not depend
        on which calibration files the repository contains."""
        with tempfile.TemporaryDirectory(prefix="split_preflight_w_") as td:
            missing = os.path.join(td, "missing_record.md")
            base = os.path.join(td, "results")
            for name in WRAPPERS:
                r = subprocess.run(
                    ["bash", os.path.join(SCRIPTS, name),
                     "--calibration-record", missing,
                     "--result-base", base, "--run-id", "preflight",
                     "--port", str(TEST_PORT),
                     "--legit-count", "1", "--attack-count", "0",
                     "--warmup-secs", "0", "--grace-secs", "0",
                     "--wall-clock-timeout", "5"],
                    capture_output=True, text=True, timeout=60, cwd=td)
                self.assertEqual(r.returncode, 1, f"{name}: {r.stderr}")
                self.assertIn(f"calibration record not found: {missing}", r.stdout)
                self.assertNotIn("server started", r.stderr)
                self.assertFalse(os.path.exists(base), name)


if __name__ == "__main__":
    unittest.main()
