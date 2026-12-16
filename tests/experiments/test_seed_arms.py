"""SEED topologies: the arm switch (experiments/seed/lib/seed_arms.py, F-04).

Both topologies are rendered with a stub seedemu (seed_render.py): no Docker,
no network, SKIP_TEARDOWN forced, and the project directory rewritten to
tmp_path. seed_default_commands.json holds the commands the topologies rendered
before the switch existed (generated from the pre-change sources); with no
switch set they must still render exactly those.
"""

import json
import os
import pathlib
import shlex
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SEED_DIR / "lib"))

import seed_arms  # noqa: E402
import seed_render  # noqa: E402
from seed_comparison_root import (  # noqa: E402
    EQ_FROZEN, EQ_REL, RUN_NAME, comparison_env, equix_env, make_root,
)

GOLDEN = json.loads((HERE / "seed_default_commands.json").read_text())
CAL_REL = "data/test_hashcash_calibration.json"


def _root(tmp_path):
    root = tmp_path / "root"
    (root / "data").mkdir(parents=True)
    (root / "data" / "vdf_params.txt").write_text(
        (PROJECT_ROOT / "data" / "vdf_params.txt").read_text())
    (root / CAL_REL).write_text('{"synthetic": true}\n')
    return root


def _render(tmp_path, script, env):
    return seed_render.render(SEED_DIR / "topologies" / script, _root(tmp_path), env)


def _flags(command, module):
    """{flag: value or True} after ``-m <module>`` up to the output redirect."""
    words = shlex.split(command.split(f"-m {module} ", 1)[1].split(" >", 1)[0])
    out, i = {}, 0
    while i < len(words):
        if i + 1 < len(words) and not words[i + 1].startswith("--"):
            out[words[i]] = words[i + 1]
            i += 2
        else:
            out[words[i]] = True
            i += 1
    return out


@pytest.mark.parametrize("label", sorted(GOLDEN))
def test_default_render_is_unchanged(tmp_path, label):
    case = GOLDEN[label]
    commands, manifest = _render(tmp_path, case["script"], case["env"])
    assert commands == case["commands"]
    assert "arm=" not in manifest and "client_impl=" not in manifest


def test_pow_arm_derives_every_shared_server_flag_from_the_vdf_command(tmp_path):
    env = {"RUN_STAMP": "X", "SELECTOR_MODE": "stateless", "ATTACKER_ABANDON": "false"}
    vdf, _ = _render(tmp_path / "v", "vdf_seed_attack.py", env)
    pow_, manifest = _render(tmp_path / "p", "vdf_seed_attack.py",
                             dict(env, ARM="hashcash", POW_CALIBRATION_FILE=CAL_REL,
                                  ATTACKER_SOLVER_WORKERS="2"))
    (vdf_server,), (pow_server,) = vdf["vdf-server"], pow_["vdf-server"]
    vf = _flags(vdf_server, "src.dos.detection_server")
    pf = _flags(pow_server, "src.pow.server")
    shared = {f: v for f, v in vf.items() if f not in seed_arms.VDF_ONLY_SERVER_FLAGS}
    assert {f: pf.get(f) for f in shared} == shared and len(shared) > 12
    assert not set(seed_arms.VDF_ONLY_SERVER_FLAGS) & set(pf)
    assert (pf["--backend"], pf["--calibration-file"]) == ("hashcash", f"/vdf/{CAL_REL}")
    assert "VDF_PARAMS_FILE" not in pow_server
    assert pow_server.split(" >", 1)[1] == vdf_server.split(" >", 1)[1]
    for host in ("legit-1", "attacker-1"):
        for v_cmd, p_cmd in zip(vdf[host], pow_[host]):
            pc = _flags(p_cmd, "src.split_client.client")
            vc = _flags(v_cmd, "src.dos.vdf_client")
            assert {f: pc.get(f) for f in vc if f != "--protocol-mode"} \
                == {f: v for f, v in vc.items() if f != "--protocol-mode"}
            assert pc["--arm"] == "hashcash" and pc["--calibration-file"] == f"/vdf/{CAL_REL}"
            assert ("--solver-workers" in pc) == (host == "attacker-1")
    assert "arm=hashcash" in manifest and "pow_calibration_sha256=" in manifest


def test_unified_client_on_the_vdf_arm_keeps_the_frozen_server(tmp_path):
    env = {"RUN_STAMP": "X", "SELECTOR_MODE": "stateless", "CONDITION": "min-challenge"}
    frozen = GOLDEN["baseline-stateless-min-challenge"]["commands"]
    unified, manifest = _render(tmp_path, "vdf_seed_baseline.py",
                                dict(env, CLIENT_IMPL="unified"))
    assert unified["vdf-server"] == frozen["vdf-server"]
    clients = [c for host, cmds in unified.items() if host != "vdf-server" for c in cmds]
    assert clients and all("-m src.split_client.client --arm vdf " in c
                           and "--protocol-mode" not in c for c in clients)
    assert "client_impl=unified" in manifest


@pytest.mark.parametrize("script,env,text", [
    ("vdf_seed_attack.py", {"ARM": "equix", "SELECTOR_MODE": "stateless"}, "libequix"),
    ("vdf_seed_attack.py", {"ARM": "hashcash", "POW_CALIBRATION_FILE": CAL_REL},
     "stateless"),
    ("vdf_seed_attack.py", {"ARM": "hashcash", "SELECTOR_MODE": "stateless"},
     "POW_CALIBRATION_FILE"),
    ("vdf_seed_attack.py", {"SELECTOR_MODE": "stateless", "CLIENT_IMPL": "unified",
                            "ATTACKER_ABANDON": "false", "ATTACKER_SOLVER_WORKERS": "2"},
     "sequential"),
    ("vdf_seed_attack.py", {"ARM": "hashcash", "SELECTOR_MODE": "stateless",
                            "POW_CALIBRATION_FILE": CAL_REL, "ATTACKER_SOLVER_WORKERS": "2"},
     "abandoning"),
    ("vdf_seed_baseline.py", {"CLIENT_IMPL": "unified"}, "stateless"),
])
def test_invalid_switches_stop_the_render(tmp_path, script, env, text):
    with pytest.raises(SystemExit) as info:
        _render(tmp_path, script, dict(env, RUN_STAMP="X"))
    assert text in str(info.value)


# --- comparison mode (audit finding M4) ----------------------------------------------

def test_comparison_mode_runs_the_unified_client_on_every_arm(tmp_path):
    # Comparison mode now carries the run contract of owner decisions D-1..D-11
    # (test_seed_comparison.py): a UTC stamp, ATTACKER_K, solving attackers and the
    # frozen record. Its VDF server is the frozen command plus only the comparison
    # flags, and the D-11 idle timeout.
    renders = {}
    for arm in seed_arms.ARMS:
        root = make_root(tmp_path / arm, extra=(EQ_REL, EQ_FROZEN))
        env = equix_env(tmp_path / arm) if arm == "equix" else comparison_env(arm, "2")
        renders[arm] = seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", root, env)
    assert set(renders) == set(seed_arms.ARMS)
    for arm, (commands, manifest) in renders.items():
        clients = [c for host, cmds in commands.items() if host != "vdf-server" for c in cmds
                   if "-m src." in c]
        assert clients and all(f"-m src.split_client.client --arm {arm} " in c
                               and "src.dos.vdf_client" not in c for c in clients)
        assert "client_impl=unified" in manifest.splitlines()
        assert "comparison=1" in manifest.splitlines()
    plain, _ = _render(tmp_path / "d", "vdf_seed_attack.py",
                       {"RUN_STAMP": "X", "SELECTOR_MODE": "stateless",
                        "ATTACKER_ABANDON": "false"})
    (plain_server,) = plain["vdf-server"]
    (vdf_server,) = [c for c in renders["vdf"][0]["vdf-server"] if "detection_server" in c]
    pf = _flags(plain_server, "src.dos.detection_server")
    cf = _flags(vdf_server, "src.dos.detection_server")
    added = {"--logs-dir", "--run-id", "--verdict-evidence"}
    assert set(cf) - set(pf) == added
    assert {f: v for f, v in cf.items() if f not in added and f != "--idle-timeout"} \
        == {f: v.replace("/X_r1", "/" + RUN_NAME).replace("/seed-attack/", "/seed-comparison/")
            if isinstance(v, str) else v
            for f, v in pf.items() if f != "--idle-timeout"}
    assert cf["--idle-timeout"] == str(seed_arms.COMPARISON_IDLE_TIMEOUT_SEC)


@pytest.mark.parametrize("arm", seed_arms.ARMS)
def test_comparison_mode_resolves_every_arm_to_the_unified_client(tmp_path, arm):
    env = {"COMPARISON": "1", "ARM": arm}
    if arm != seed_arms.ARM_VDF:
        env["POW_CALIBRATION_FILE"] = CAL_REL
    cfg = seed_arms.arm_config_from_env(env, selector_mode="stateless")
    assert (cfg.arm, cfg.client_impl, cfg.comparison) == (arm, "unified", True)
    assert not cfg.is_default


@pytest.mark.parametrize("env,text", [
    ({"SELECTOR_MODE": "stateless", "COMPARISON": "1", "CLIENT_IMPL": "vdf_client"},
     "COMPARISON=1"),
    ({"COMPARISON": "1"}, "stateless"),                       # the unified client is stateless-only
    ({"SELECTOR_MODE": "stateless", "COMPARISON": "yes"}, "COMPARISON must be 0 or 1"),
])
def test_comparison_mode_refuses_a_mixed_or_invalid_configuration(tmp_path, env, text):
    with pytest.raises(SystemExit) as info:
        _render(tmp_path, "vdf_seed_attack.py", dict(env, RUN_STAMP="X"))
    assert text in str(info.value)


def test_comparison_mode_calls_the_preflight(tmp_path, monkeypatch):
    seen = []

    class Checker:
        class ComparisonSetError(ValueError):
            pass

        @staticmethod
        def check_comparison_set(entries):
            seen.append(list(entries))
            raise Checker.ComparisonSetError("refused by the preflight")

    monkeypatch.setattr(seed_arms, "_load_comparison_checker", lambda repo_root: Checker)
    with pytest.raises(seed_arms.ArmConfigError, match="refused by the preflight"):
        seed_arms.arm_config_from_env({"COMPARISON": "1"}, selector_mode="stateless")
    assert seen == [[("ARM=vdf", "vdf", "unified")]]
    seen.clear()
    seed_arms.arm_config_from_env({}, selector_mode="stateless")   # not in comparison mode
    assert seen == []


def test_without_comparison_the_default_client_is_unchanged():
    for value in (None, "", "0"):
        env = {} if value is None else {"COMPARISON": value}
        cfg = seed_arms.arm_config_from_env(env, selector_mode="stateless")
        assert cfg.is_default and cfg.client_impl == "vdf_client"


def test_the_baseline_topology_refuses_the_defense_off_run(tmp_path):
    """D-A3: DEFENSE=off belongs to the attack topology's comparison run only."""
    with pytest.raises(SystemExit) as info:
        _render(tmp_path, "vdf_seed_baseline.py",
                {"RUN_STAMP": "X", "SELECTOR_MODE": "stateless", "COMPARISON": "1",
                 "DEFENSE": "off"})
    assert "baseline topology runs defended only" in str(info.value)


# --- CAL-5 (owner, 2026-10-19): one record of the git state, at the render and after teardown --

GIT = {"head": "a" * 40, "branch": "main", "dirty": False, "status_sha256": "b" * 64,
       "foundation": "c" * 40}


def test_the_git_state_is_head_and_the_porcelain_with_or_without_the_teardown_suffix():
    assert seed_arms.git_state_items(GIT) == [
        ("git_head", "a" * 40), ("git_dirty", False), ("git_status_sha256", "b" * 64)]
    assert seed_arms.git_state_items(GIT, seed_arms.GIT_AFTER_TEARDOWN) == [
        ("git_head_after_teardown", "a" * 40), ("git_dirty_after_teardown", False),
        ("git_status_sha256_after_teardown", "b" * 64)]
    assert seed_arms.GIT_STATE_KEYS == ("git_head", "git_dirty", "git_status_sha256")


def manifest_of(items):
    """run_manifest.txt values as the render writes them (f"{key}={value}")."""
    return {key: f"{value}" for key, value in items}


def test_a_git_state_after_teardown_equal_to_the_renders_has_no_problem():
    m = manifest_of(seed_arms.git_state_items(GIT)
                    + seed_arms.git_state_items(GIT, seed_arms.GIT_AFTER_TEARDOWN))
    assert seed_arms.git_state_problems(m) == []


@pytest.mark.parametrize("field,value", [("head", "d" * 40), ("dirty", True),
                                         ("status_sha256", "0" * 64)])
def test_any_difference_after_teardown_is_a_problem(field, value):
    m = manifest_of(seed_arms.git_state_items(GIT) + seed_arms.git_state_items(
        dict(GIT, **{field: value}), seed_arms.GIT_AFTER_TEARDOWN))
    (problem,) = seed_arms.git_state_problems(m)
    assert problem.startswith(f"git_{field} ") and repr(f"{value}") in problem


def test_a_git_state_not_recorded_after_teardown_is_a_problem():
    m = manifest_of(seed_arms.git_state_items(GIT))
    assert seed_arms.git_state_problems(m) == [
        f"{key}_after_teardown not recorded (the render recorded {m[key]!r})"
        for key in seed_arms.GIT_STATE_KEYS]


def test_the_calibration_fixture_writes_the_keys_the_driver_writes():
    import calibration_fixture
    assert (calibration_fixture.GIT_STATE_KEYS, calibration_fixture.GIT_AFTER_TEARDOWN) == (
        seed_arms.GIT_STATE_KEYS, seed_arms.GIT_AFTER_TEARDOWN)


def test_the_render_records_the_git_state_items():
    """The comparison manifest carries git_state_items of its git provenance, and the branch."""
    import inspect
    source = inspect.getsource(seed_arms.comparison_manifest_items)
    assert "git_state_items(comp.git)" in source and '("git_branch", comp.git["branch"])' in source
