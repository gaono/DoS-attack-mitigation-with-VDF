"""Split runner: arm switch, unified client and attacker modes (F-04).

The default configuration (VDF arm, frozen src.dos.vdf_client, one
abandon-only attacker) is covered by test_runner.py and must stay unchanged;
these tests cover the new paths: a PoW arm, the unified client on the VDF arm,
inter-challenge attackers (P processes) and intra-challenge attackers (one
process, W solver workers). The end-to-end runs use temporary directories,
a 64-bit modulus, a synthetic fast Hashcash calibration and a fake monitor.
"""

import hashlib
import json
import os
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split.split_experiment_runner import (  # noqa: E402
    VDF_ONLY_SERVER_FLAGS,
    RunConfig,
    run_experiment,
)
from scripts.split.validate_split_run import load_jsonl  # noqa: E402
from src.pow.calibration import canonical_json  # noqa: E402
from tests.pow.conftest import make_hashcash_record_dict  # noqa: E402
from tests.scripts.test_runner import (  # noqa: E402
    _base_overrides,
    _make_test_params,
    _write_fake_monitor,
)


def _fast_calibration(tmpdir):
    rec = make_hashcash_record_dict(calibration_id="runner-arms", r_hash="1000000",
                                    c_vdf="0.0000000032")
    without = {k: v for k, v in rec.items() if k != "integrity_sha256"}
    rec["integrity_sha256"] = hashlib.sha256(canonical_json(without)).hexdigest()
    path = os.path.join(tmpdir, "hashcash_fast.json")
    with open(path, "w") as f:
        json.dump(rec, f)
    return path


def _flag_values(argv):
    """{flag: value or True} for a python server argv (after the -m module)."""
    out, i = {}, 0
    rest = argv[argv.index("-m") + 2:]
    while i < len(rest):
        if i + 1 < len(rest) and not rest[i + 1].startswith("--"):
            out[rest[i]] = rest[i + 1]
            i += 2
        else:
            out[rest[i]] = True
            i += 1
    return out


class TestArmConfiguration(unittest.TestCase):

    def _cfg(self, td, **kw):
        return RunConfig(_base_overrides(td, **kw), repo_root=PROJECT_ROOT)

    def test_default_is_the_frozen_vdf_path(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = self._cfg(td)
            self.assertEqual((cfg["arm"], cfg["client_impl"]), ("vdf", "vdf_client"))
            self.assertTrue(cfg.is_default_client_path)
            self.assertIn("src.dos.vdf_client", cfg.legit_client_argv())
            self.assertNotIn("client_config", cfg.manifest_config())

    def test_invalid_combinations_are_refused(self):
        with tempfile.TemporaryDirectory() as td:
            cal = _fast_calibration(td)
            bad = [
                dict(arm="hashcash", selector_mode="stateless"),               # no calibration
                dict(arm="hashcash", pow_calibration_file=cal),                # stateful
                dict(arm="hashcash", selector_mode="stateless", pow_calibration_file=cal,
                     client_impl="vdf_client"),
                dict(client_impl="unified"),                                   # stateful
                dict(selector_mode="stateless", attacker_strategy="solve"),    # frozen client
                dict(selector_mode="stateless", client_impl="unified",
                     attacker_strategy="solve", attacker_mode="intra",
                     attacker_solver_workers=2),                               # VDF intra W>1
                dict(selector_mode="stateless", client_impl="unified",
                     attacker_strategy="solve", attacker_solver_workers=2),    # inter W>1
                dict(selector_mode="stateless", client_impl="unified",
                     attacker_mode="intra", attacker_processes=2),             # intra P>1
                dict(selector_mode="stateless", client_impl="unified",
                     attacker_mode="intra", attacker_solver_workers=2),        # abandon W>1
                dict(arm="hashcash", selector_mode="stateless", pow_calibration_file=cal,
                     enable_trace=True),
            ]
            for kw in bad:
                with self.assertRaises(ValueError, msg=kw):
                    self._cfg(td, **kw)

    def test_comparison_mode_resolves_every_arm_to_the_unified_client(self):
        from scripts.split.split_experiment_runner import ARMS
        with tempfile.TemporaryDirectory() as td:
            cal = _fast_calibration(td)
            for arm in ARMS:
                kw = dict(arm=arm, selector_mode="stateless", comparison=True)
                if arm != "vdf":
                    kw.update(pow_calibration_file=cal, allow_test_calibration=True)
                cfg = self._cfg(td, **kw)
                self.assertEqual(cfg["client_impl"], "unified", msg=arm)
                self.assertIn("src.split_client.client", cfg.legit_client_argv(), msg=arm)
                self.assertEqual(cfg.manifest_config()["client_config"]["client_impl"],
                                 "unified", msg=arm)

    def test_comparison_mode_refuses_a_mixed_configuration(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError, "--comparison"):
                self._cfg(td, selector_mode="stateless", comparison=True,
                          client_impl="vdf_client")
            with self.assertRaisesRegex(ValueError, "stateless"):
                self._cfg(td, comparison=True)                       # stateful server
            with self.assertRaises(ValueError):
                self._cfg(td, selector_mode="stateless", comparison="yes")

    def test_comparison_mode_calls_the_preflight(self):
        from unittest import mock
        import scripts.split.split_experiment_runner as runner
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(runner, "check_comparison_set",
                                   side_effect=runner.ComparisonSetError("refused")) as check:
                with self.assertRaisesRegex(ValueError, "refused"):
                    self._cfg(td, selector_mode="stateless", comparison=True)
                check.assert_called_once_with([("--arm vdf", "vdf", "unified")])
                check.reset_mock()
                self._cfg(td, selector_mode="stateless")              # not in comparison mode
                check.assert_not_called()

    def test_comparison_flag_reaches_the_configuration(self):
        import subprocess
        runner = os.path.join(PROJECT_ROOT, "scripts", "split", "split_experiment_runner.py")
        with tempfile.TemporaryDirectory() as td:
            base = [sys.executable, runner, "--experiment-type", "accumulation",
                    "--selector-mode", "stateless", "--result-base", td,
                    "--params-file", os.path.join(PROJECT_ROOT, "data", "vdf_params.txt"),
                    "--print-config"]
            ok = subprocess.run(base + ["--comparison"], capture_output=True, text=True,
                                cwd=PROJECT_ROOT, timeout=60)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            printed = json.loads(ok.stdout)
            self.assertEqual((printed["comparison"], printed["client_impl"]), (True, "unified"))
            bad = subprocess.run(base + ["--comparison", "--client-impl", "vdf_client"],
                                 capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=60)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("--comparison", bad.stderr)

    def test_pow_server_gets_every_shared_policy_flag_with_the_same_value(self):
        with tempfile.TemporaryDirectory() as td:
            cal = _fast_calibration(td)
            common = dict(selector_mode="stateless", run_id="same", max_conn=1,
                          server_port=65491)
            vdf = _flag_values(self._cfg(td, **common).server_argv())
            pow_argv = self._cfg(td, arm="hashcash", pow_calibration_file=cal,
                                 allow_test_calibration=True, **common).server_argv()
            self.assertEqual(pow_argv[1:3], ["-m", "src.pow.server"])
            pw = _flag_values(pow_argv)
            shared = {f: v for f, v in vdf.items() if f not in VDF_ONLY_SERVER_FLAGS}
            self.assertGreater(len(shared), 10)
            self.assertEqual({f: pw.get(f) for f in shared}, shared)
            self.assertFalse(set(VDF_ONLY_SERVER_FLAGS) & set(pw))
            self.assertEqual((pw["--backend"], pw["--calibration-file"]), ("hashcash", cal))

    def test_attacker_argvs_inter_and_intra(self):
        with tempfile.TemporaryDirectory() as td:
            cal = _fast_calibration(td)
            pow_kw = dict(arm="hashcash", selector_mode="stateless", pow_calibration_file=cal,
                          attack_count=3, attacker_strategy="solve")
            inter = self._cfg(td, attacker_processes=3, **pow_kw).attacker_client_argvs()
            self.assertEqual(len(inter), 3)
            seeds = [a[a.index("--seed") + 1] for a in inter]
            self.assertEqual(len(set(seeds)), 3)
            self.assertTrue(all("--solver-workers" not in a and "--split-abandon" not in a
                                for a in inter))
            (intra,) = self._cfg(td, attacker_mode="intra", attacker_solver_workers=4,
                                 **pow_kw).attacker_client_argvs()
            self.assertEqual(intra[intra.index("--solver-workers") + 1], "4")
            (abandon,) = self._cfg(td, selector_mode="stateless",
                                   client_impl="unified", attack_count=2).attacker_client_argvs()
            self.assertIn("--split-abandon", abandon)
            self.assertIn("src.split_client.client", abandon)


class TestArmRunsEndToEnd(unittest.TestCase):
    """Complete synthetic runs; each must be RUN_VALID with the research checks."""

    def _run(self, td, **kw):
        params = _make_test_params(td)
        script = _write_fake_monitor(td)
        overrides = _base_overrides(td, params, selector_mode="stateless", legit_count=2,
                                    attack_count=2, max_conn=1, warmup_secs=0, grace_secs=1,
                                    monitor_target="fake", monitor_script=script, **kw)
        cfg = RunConfig(overrides, repo_root=PROJECT_ROOT)
        st = run_experiment(cfg, log_fn=lambda m: None)
        self.assertEqual(st["execution_outcome"], "EXECUTION_SUCCEEDED", st["details"])
        self.assertEqual(st["validator_status"], "RUN_VALID",
                         (st["validator_reason"], st["validator_details"]))
        return st, cfg

    # All clients share 127.0.0.1 and max_conn=1: whichever request is first is
    # granted without a challenge; every other one must be challenged and redeemed.
    def assert_solved(self, records):
        outcomes = [(r["outcome"], r["phase"], r["censoring_class"]) for r in records]
        self.assertTrue(all(r["outcome"] in ("completed_redeemed", "completed_granted")
                            for r in records), outcomes)
        self.assertLessEqual(sum(r["outcome"] == "completed_granted" for r in records), 1,
                             outcomes)

    def _records(self, cfg):
        legit = load_jsonl(cfg.lifecycle_paths()["legit_client_jsonl"])
        attack = []
        for path, _err in cfg.attacker_output_paths():
            attack += load_jsonl(path)
        return legit, attack

    def test_vdf_arm_with_the_unified_client(self):
        with tempfile.TemporaryDirectory(prefix="arm_vdf_") as td:
            _st, cfg = self._run(td, client_impl="unified", run_id="vdf_unified")
            legit, attack = self._records(cfg)
            self.assertTrue(all(r["schema_family"] == "split-client" and r["arm"] == "vdf"
                                for r in legit + attack))
            outcomes = [r["outcome"] for r in attack]
            self.assertTrue(set(outcomes) <= {"abandoned", "completed_granted"}, outcomes)
            self.assertLessEqual(outcomes.count("completed_granted"), 1, outcomes)
            with open(cfg.lifecycle_paths()["manifest"]) as f:
                manifest = json.load(f)
            self.assertEqual(manifest["arm"], "vdf")
            self.assertEqual(manifest["client_config"]["client_impl"], "unified")

    def test_pow_arm_inter_challenge_solving_attackers(self):
        with tempfile.TemporaryDirectory(prefix="arm_pow_") as td:
            cal = _fast_calibration(td)
            st, cfg = self._run(td, arm="hashcash", pow_calibration_file=cal,
                                allow_test_calibration=True, attacker_strategy="solve",
                                attacker_processes=2, run_id="pow_inter")
            legit, attack = self._records(cfg)
            self.assertEqual(len(attack), 4)
            self.assertTrue(all(r["arm"] == "pow" and r["backend"] == "hashcash-sha256"
                                for r in legit + attack))
            self.assert_solved(attack)
            self.assertEqual(st["attacker_exit_codes"], [0, 0])
            self.assertTrue(os.path.isfile(cfg.lifecycle_paths()["verdicts_jsonl"]))

    def test_pow_arm_intra_challenge_attacker(self):
        with tempfile.TemporaryDirectory(prefix="arm_intra_") as td:
            cal = _fast_calibration(td)
            _st, cfg = self._run(td, arm="hashcash", pow_calibration_file=cal,
                                 allow_test_calibration=True, attacker_strategy="solve",
                                 attacker_mode="intra", attacker_solver_workers=2,
                                 run_id="pow_intra")
            _legit, attack = self._records(cfg)
            self.assert_solved(attack)
            self.assertTrue(all(r["workers_requested"] == 2 for r in attack if r["redeemed"]))
            self.assertTrue(any(r["redeemed"] for r in attack))

    def test_vdf_arm_inter_challenge_solving_attackers(self):
        with tempfile.TemporaryDirectory(prefix="arm_vdf_solve_") as td:
            _st, cfg = self._run(td, client_impl="unified", attacker_strategy="solve",
                                 attacker_processes=2, run_id="vdf_inter")
            _legit, attack = self._records(cfg)
            self.assertEqual(len(attack), 4)
            self.assert_solved(attack)
            self.assertTrue(all(r["eval_duration_s"] > 0 for r in attack if r["redeemed"]))


if __name__ == "__main__":
    unittest.main()
