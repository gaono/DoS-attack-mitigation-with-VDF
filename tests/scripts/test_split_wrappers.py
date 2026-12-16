"""Entry-point tests for the four split-protocol research wrappers.

Every wrapper must route through the Python runner with explicit, recorded
arguments. These tests only use the runner's --print-config mode: nothing is
launched, no research run is executed, and no research-result directory is
written.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.vdf_selector.growth import DEFAULT_INITIAL_BASE_T as APPROVED_BASE_T  # noqa: E402

SCRIPTS = os.path.join(PROJECT_ROOT, "scripts", "split")
CANONICAL_PARAMS = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
PY_RUNNER = "scripts/split/split_experiment_runner.py"
SH_RUNNER = "split_experiment_runner.sh"  # removed legacy runner; must not reappear

WRAPPERS = {
    "run_split_accumulation_stateful.sh": ("accumulation", "stateful", 10000, 500, 0.5),
    "run_split_accumulation_stateless.sh": ("accumulation", "stateless", 10000, 500, 0.5),
    "run_split_saturation_stateful.sh": ("saturation", "stateful", 2000, 3000, 0.1),
    "run_split_saturation_stateless.sh": ("saturation", "stateless", 2000, 3000, 0.1),
}

# Values cited from docs/calibration/vdf_timing_calibration.md (§12, §14-B)
# as it exists at commit e318b922 (the record was removed from the tree in 9438e64).
# base_t is not among them: the wrappers take the approved value (5000) from
# src/vdf_selector/growth.py through the runner default (F-06).
CALIBRATED = {
    "legit_socket_timeout": 7,
    "grace_secs": 5,
    "pending_ttl": 900,
    "calibration_commit": "e318b9225a4cfc31ecfe4365854e64ec327223b8",
}


def _print_config(wrapper, *extra, cwd=None):
    """Run a wrapper in --print-config mode from an unrelated cwd."""
    cwd = cwd or tempfile.gettempdir()
    r = subprocess.run(
        ["bash", os.path.join(SCRIPTS, wrapper), "--print-config", *extra],
        cwd=cwd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise AssertionError(f"{wrapper} failed: {r.stderr}")
    return json.loads(r.stdout)


def _flag(argv, name):
    return argv[argv.index(name) + 1]


class TestWrapperRouting(unittest.TestCase):

    def test_every_wrapper_invokes_python_runner(self):
        for w in WRAPPERS:
            with open(os.path.join(SCRIPTS, w)) as f:
                text = f.read()
            self.assertIn("split_common_args.sh", text, w)
            self.assertNotIn(SH_RUNNER, text, f"{w} references the removed shell runner")
        with open(os.path.join(SCRIPTS, "split_common_args.sh")) as f:
            common = f.read()
        self.assertIn(PY_RUNNER, common)
        self.assertNotIn(SH_RUNNER, common)

    def test_no_active_wrapper_invokes_legacy_runner(self):
        for w in WRAPPERS:
            cfg = _print_config(w, "--result-base", tempfile.gettempdir())
            self.assertEqual(cfg["server_argv"][1:3], ["-m", "src.dos.detection_server"])


class TestWrapperConditionMapping(unittest.TestCase):

    def test_all_four_condition_mappings(self):
        for w, (etype, sel, max_pending, attack_count, attack_interval) in WRAPPERS.items():
            cfg = _print_config(w, "--result-base", tempfile.gettempdir())
            self.assertEqual(cfg["experiment_type"], etype, w)
            self.assertEqual(cfg["selector_mode"], sel, w)
            self.assertEqual(cfg["max_pending"], max_pending, w)
            self.assertEqual(cfg["attack_count"], attack_count, w)
            self.assertEqual(cfg["attack_interval"], attack_interval, w)
            argv = cfg["server_argv"]
            self.assertEqual(_flag(argv, "--selector-mode"), sel)
            self.assertEqual(_flag(argv, "--max-pending"), str(max_pending))
            self.assertEqual(_flag(cfg["attacker_client_argv"], "--count"), str(attack_count))
            self.assertEqual(cfg["validator_expectations"]["experiment_type"], etype)
            self.assertEqual(cfg["validator_expectations"]["selector_mode"], sel)

    def test_controlled_values_are_explicit_and_calibration_backed(self):
        for w in WRAPPERS:
            cfg = _print_config(w, "--result-base", tempfile.gettempdir())
            for key, value in CALIBRATED.items():
                self.assertEqual(cfg[key], value, f"{w}: {key}")
            self.assertEqual(cfg["fixed_t"], APPROVED_BASE_T, w)
            # The record files are not in the tree (removed in 9438e64), so the
            # wrappers must not configure them: the runner fails fast on a
            # configured-but-missing dependency.
            self.assertIsNone(cfg["calibration_record_path"])
            self.assertIsNone(cfg["calibration_samples_path"])
            self.assertEqual(cfg["calibration_measurement_mode"], "unloaded")
            self.assertEqual(cfg["calibration_concurrency_level"], 1)
            argv = cfg["server_argv"]
            self.assertEqual(_flag(argv, "--base-t"), str(APPROVED_BASE_T))
            self.assertEqual(_flag(argv, "--growth-model"), "constant")
            self.assertEqual(_flag(argv, "--pending-ttl"), "900")
            self.assertEqual(_flag(argv, "--max-conn"), "5")
            self.assertEqual(_flag(argv, "--window"), "60")
            self.assertEqual(float(_flag(argv, "--metrics-interval")), 5.0)
            self.assertEqual(_flag(cfg["legit_client_argv"], "--socket-timeout"), "7")
            self.assertEqual(_flag(cfg["legit_client_argv"], "--count"), "100")
            self.assertEqual(float(_flag(cfg["legit_client_argv"], "--interval")), 3.0)

    def test_parameter_path_is_explicit_and_canonical(self):
        for w in WRAPPERS:
            cfg = _print_config(w, "--result-base", tempfile.gettempdir())
            self.assertEqual(cfg["resolved_params_path"], CANONICAL_PARAMS)
            self.assertEqual(_flag(cfg["server_argv"], "--params-file"), CANONICAL_PARAMS)
            self.assertTrue(os.path.isabs(cfg["resolved_params_path"]))

    def test_repo_revision_resolved_from_repo_root_not_cwd(self):
        head = subprocess.run(["git", "-C", PROJECT_ROOT, "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        with tempfile.TemporaryDirectory() as td:
            r = subprocess.run(
                ["bash", os.path.join(SCRIPTS, "run_split_accumulation_stateful.sh"),
                 "--print-config", "--result-base", td],
                cwd=td, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            cfg = json.loads(r.stdout)
            self.assertEqual(cfg["repo_root"], PROJECT_ROOT)
            import importlib
            sys.path.insert(0, PROJECT_ROOT)
            from scripts.split.split_experiment_runner import RunConfig
            mc = RunConfig({"experiment_type": "accumulation", "selector_mode": "stateful",
                            "params_file": CANONICAL_PARAMS, "result_base": td},
                           repo_root=PROJECT_ROOT).manifest_config()
            self.assertEqual(mc["repo_revision"], head)
            self.assertEqual(len(head), 40)

    def test_cwd_independence(self):
        with tempfile.TemporaryDirectory() as td:
            a = _print_config("run_split_accumulation_stateful.sh",
                              "--result-base", td, "--run-id", "x", cwd=td)
            b = _print_config("run_split_accumulation_stateful.sh",
                              "--result-base", td, "--run-id", "x", cwd=PROJECT_ROOT)
            self.assertEqual(a["server_argv"], b["server_argv"])
            self.assertEqual(a["result_dir"], b["result_dir"])


class TestRecordListsPolicy(unittest.TestCase):

    def test_every_wrapper_defaults_to_off(self):
        for w in WRAPPERS:
            cfg = _print_config(w, "--result-base", tempfile.gettempdir())
            self.assertEqual(cfg["record_lists"], "off", w)
            self.assertTrue(cfg["is_research_run"], w)
            self.assertEqual(_flag(cfg["server_argv"], "--record-lists"), "off", w)
            self.assertEqual(cfg["validator_expectations"]["record_lists"], "off")
            self.assertTrue(cfg["validator_expectations"]["research_run"])

    def test_diagnostic_full_override_is_explicit_and_non_research(self):
        cfg = _print_config("run_split_accumulation_stateful.sh",
                            "--result-base", tempfile.gettempdir(),
                            "--record-lists", "full")
        self.assertEqual(cfg["record_lists"], "full")
        self.assertFalse(cfg["is_research_run"])
        self.assertEqual(_flag(cfg["server_argv"], "--record-lists"), "full")
        self.assertFalse(cfg["validator_expectations"]["research_run"])

    def test_invalid_mode_rejected(self):
        r = subprocess.run(
            ["bash", os.path.join(SCRIPTS, "run_split_accumulation_stateful.sh"),
             "--print-config", "--record-lists", "bounded"],
            cwd=tempfile.gettempdir(), capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)


class TestWrapperQuoting(unittest.TestCase):

    def test_arguments_with_spaces_survive(self):
        with tempfile.TemporaryDirectory(prefix="base dir ") as td:
            cfg = _print_config("run_split_saturation_stateless.sh",
                                "--result-base", td, "--run-id", "run id 1")
            self.assertEqual(cfg["run_id"], "run id 1")
            self.assertEqual(cfg["result_dir"],
                             os.path.join(td, "split-saturation", "stateless", "run id 1"))
            self.assertEqual(_flag(cfg["server_argv"], "--run-id"), "run id 1")
            self.assertEqual(_flag(cfg["server_argv"], "--metrics-csv-path"),
                             os.path.join(cfg["result_dir"], "server_metrics.csv"))

    def test_relative_result_base_uses_cwd_of_invocation(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = _print_config("run_split_accumulation_stateless.sh",
                                "--result-base", "rel", "--run-id", "r", cwd=td)
            self.assertEqual(cfg["result_dir"],
                             os.path.join(os.path.realpath(td) if os.path.realpath(td) == td else td,
                                          "rel", "split-accumulation", "stateless", "r")
                             if False else
                             os.path.join(os.path.abspath(os.path.join(td, "rel")),
                                          "split-accumulation", "stateless", "r"))


class TestWrapperLifecycleIsolation(unittest.TestCase):
    """Plan §39.5/§40.6: each arm and each run has its own lifecycle files."""

    def _paths(self, w, base, run_id):
        cfg = _print_config(w, "--result-base", base, "--run-id", run_id)
        argv = cfg["server_argv"]
        return {
            "dir": cfg["result_dir"],
            "start": _flag(argv, "--stream-start-csv-path"),
            "end": _flag(argv, "--stream-end-csv-path"),
            "metrics": _flag(argv, "--metrics-csv-path"),
            "lp": cfg["lifecycle_paths"],
        }

    def test_arms_and_types_have_distinct_paths(self):
        with tempfile.TemporaryDirectory() as td:
            seen = {}
            for w in WRAPPERS:
                p = self._paths(w, td, "same_run_id")
                for key in ("dir", "start", "end", "metrics"):
                    self.assertNotIn(p[key], seen.values(), f"{w}: {key} collides")
                    seen[f"{w}:{key}"] = p[key]
                self.assertTrue(p["start"].startswith(p["dir"] + os.sep))
                self.assertTrue(p["end"].startswith(p["dir"] + os.sep))
                self.assertTrue(os.path.isabs(p["start"]))
                self.assertEqual(p["lp"]["stream_start_csv"], p["start"])
                self.assertEqual(p["lp"]["stream_end_csv"], p["end"])

    def test_sequential_runs_have_distinct_paths(self):
        with tempfile.TemporaryDirectory() as td:
            a = self._paths("run_split_accumulation_stateful.sh", td, "run_A")
            b = self._paths("run_split_accumulation_stateful.sh", td, "run_B")
            self.assertNotEqual(a["dir"], b["dir"])
            self.assertNotEqual(a["start"], b["start"])
            self.assertNotEqual(a["end"], b["end"])

    def test_no_research_run_is_executed_by_these_tests(self):
        # under any results class (scripts/lib/results_layout.py), and the flat layout before
        for results_class in ("exp-pc", "exp-h100", "misc", ""):
            self.assertFalse(os.path.isdir(
                os.path.join(PROJECT_ROOT, "experiments", "results", results_class,
                             "split-accumulation", "stateful", "same_run_id")))


class TestRenderedArgvAcceptedByProduction(unittest.TestCase):
    """Every server and client argument a wrapper renders must parse with the
    production argument parsers. Parsing only — nothing is launched."""

    def test_server_and_client_argv_parse(self):
        from src.dos import detection_server, vdf_client
        server_parser = detection_server.build_arg_parser()
        for w in WRAPPERS:
            cfg = _print_config(w, "--result-base", tempfile.gettempdir(),
                                "--hold-time", "0", "--legit-interval", "3")
            sargv = cfg["server_argv"]
            self.assertEqual(sargv[1], "-m")
            ns = server_parser.parse_args(sargv[3:])
            self.assertEqual(ns.record_lists, "off")
            self.assertEqual(ns.base_t, APPROVED_BASE_T)
            self.assertEqual(ns.hold_time, 0)
            self.assertEqual(ns.stream_start_csv_path,
                             cfg["lifecycle_paths"]["stream_start_csv"])
            for key in ("legit_client_argv", "attacker_client_argv"):
                cargv = cfg[key]
                cns = vdf_client._parse_args(cargv[3:])
                self.assertEqual(cns.protocol_mode, "split")
                self.assertEqual(cns.run_id, cfg["run_id"])
            self.assertTrue(vdf_client._parse_args(cfg["attacker_client_argv"][3:]).split_abandon)
            self.assertFalse(vdf_client._parse_args(cfg["legit_client_argv"][3:]).split_abandon)

    def test_container_mode_argv_parses(self):
        from src.dos import detection_server
        cfg = _print_config("run_split_accumulation_stateless.sh",
                            "--result-base", tempfile.gettempdir(),
                            "--server-container-image", "img:test")
        sargv = cfg["server_argv"]
        self.assertEqual(sargv[:2], ["docker", "run"])
        idx = sargv.index("-m")
        ns = detection_server.build_arg_parser().parse_args(sargv[idx + 2:])
        self.assertEqual(ns.selector_mode, "stateless")
        self.assertEqual(cfg["monitor_target"], cfg["server_container_name"])
        self.assertEqual(cfg["monitor_argv"][2], cfg["server_container_name"])


if __name__ == "__main__":
    unittest.main()
