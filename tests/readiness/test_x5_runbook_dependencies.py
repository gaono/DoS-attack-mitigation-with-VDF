"""X5 (the 2026-10-28 pre-server fixes): two runbook dependencies of the laptop rehearsal removed.

* LEGIT_INTERVAL: a time-bounded (schema-7, v11) render takes the default cohort's interval from the
  manifest's pinned legit_interval; an explicit LEGIT_INTERVAL must be that value, and the loader
  requires a schema-7 manifest to pin it. v10 renders are byte-identical to the anchor commit's.
* PYTHON_BIN: the heavy v11 suite (SEED_V11_SCRATCH=full) gives its nested run, a fresh scratch clone
  without .venv, the caller's PYTHON_BIN or this repository's .venv/bin/python, and refuses with a
  clear message when that interpreter is missing.
"""

import json
import pathlib
import shutil
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
for _path in (HERE, PROJECT_ROOT / "tests" / "experiments"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import seed_render  # noqa: E402
import test_c2_v11_tooling as c2  # noqa: E402
import test_seed_campaign_manifest as tcm  # noqa: E402
from seed_comparison_root import CAMPAIGN_REL, comparison_env, make_root  # noqa: E402

ANCHOR = "436e00c5849c3fc076f2b0c8dd9f50f8d77a13bd"     # the anchor before X5
PIN = c2.V11["pinned"]["legit_interval"]["value"]
QUIET = c2.V11["legit_cohorts"]["quiet"]["legit_interval"]
DEFAULT_COHORT = ("legit-1", "legit-2")


# --- LEGIT_INTERVAL ----------------------------------------------------------------------------------

def v11_render(tmp_path, arm="vdf", level="L0", k=2, **env_edit):
    """(commands, run_manifest dict) of a v11 render; ``env_edit`` sets a variable, None unsets it."""
    root = c2.v11_root(tmp_path / "render", equix=arm == "equix")
    env = c2.v11_env(tmp_path, arm, k, level)
    for key, value in env_edit.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    commands, text = seed_render.render(c2.TOPOLOGY, root, env)
    return commands, c2.manifest_dict(text)


def test_the_pin_is_two_seconds_and_the_quiet_cohort_seven():
    assert (PIN, QUIET) == (2.0, 7.0)


@pytest.mark.parametrize("arm,level", [("vdf", "L0"), ("hashcash", "L2"), ("equix", "L1")])
def test_a_v11_render_without_legit_interval_takes_the_pin(tmp_path, arm, level):
    commands, m = v11_render(tmp_path, arm=arm, level=level, LEGIT_INTERVAL=None)
    assert float(m["legit_interval"]) == PIN
    for host in DEFAULT_COHORT:
        (f,) = c2.client_flags(commands, host)
        assert float(f["--interval"]) == PIN, host
    for host in ("legit-3", "legit-4"):
        (f,) = c2.client_flags(commands, host)
        assert float(f["--interval"]) == QUIET, host


@pytest.mark.parametrize("value", ("2", "2.0"))
def test_a_v11_render_with_the_pinned_interval_is_accepted(tmp_path, value):
    _commands, m = v11_render(tmp_path, LEGIT_INTERVAL=value)
    assert float(m["legit_interval"]) == PIN


@pytest.mark.parametrize("value", ("10", "2.5"))
def test_a_v11_render_with_another_legit_interval_is_refused(tmp_path, value):
    with pytest.raises(SystemExit) as info:
        v11_render(tmp_path, LEGIT_INTERVAL=value)
    text = str(info.value.code)
    assert f"LEGIT_INTERVAL={value}" in text and "legit_interval" in text, text


def test_a_schema_7_manifest_must_pin_the_legit_interval(tmp_path):
    def drop(d):
        del d["pinned"]["legit_interval"]
    assert "legit_interval" in c2.refused_doc(tmp_path, drop)


@pytest.mark.parametrize("entry", [
    {"value": 0, "run_manifest_key": "legit_interval", "scope": "run"},
    {"value": "2.0", "run_manifest_key": "legit_interval", "scope": "run"},
    {"value": 2.0, "run_manifest_key": "legit_interval", "scope": "all"},
])
def test_a_schema_7_legit_interval_pin_is_a_positive_run_value(tmp_path, entry):
    def edit(d):
        d["pinned"]["legit_interval"] = entry
    assert "legit_interval" in c2.refused_doc(tmp_path, edit)


def git_show(path, dest):
    blob = subprocess.run(["git", "-C", str(PROJECT_ROOT), "show", f"{ANCHOR}:{path}"],
                          check=True, capture_output=True).stdout
    dest = pathlib.Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(blob)
    return dest


@pytest.mark.parametrize("arm,extra", c2.V10_RENDERS)
def test_a_v10_render_is_byte_identical_to_the_anchors(tmp_path, arm, extra):
    old = tmp_path / "old"
    for rel in ("experiments/seed/topologies/vdf_seed_attack.py",
                "experiments/seed/lib/seed_arms.py", "scripts/split/check_comparison_set.py",
                "scripts/lib/results_layout.py"):
        git_show(rel, old / rel)
    root = make_root(tmp_path)
    env = comparison_env(arm, "2", **extra)
    before = seed_render.render(old / "experiments/seed/topologies/vdf_seed_attack.py", root, env)
    before_build = dict(seed_render.BUILD_COMMANDS)
    now = seed_render.render(c2.TOPOLOGY, root, env)
    # OPEN-5a (owner, 2026-11-08): the render is unchanged; the build commands change by exactly
    # the gmpy2 line on legit-1 and attacker-1 (the shared definition in test_c2_v11_tooling)
    assert now == before
    assert dict(seed_render.BUILD_COMMANDS) == c2.build_after_open5a(before_build)


def test_a_v10_render_without_legit_interval_is_still_refused(tmp_path):
    root = make_root(tmp_path)
    env = comparison_env("vdf", "2")
    env.pop("LEGIT_INTERVAL")
    with pytest.raises(SystemExit) as info:
        seed_render.render(c2.TOPOLOGY, root, env)
    assert "pinned.legit_interval" in str(info.value.code)


# --- PYTHON_BIN ---------------------------------------------------------------------------------------

VENV_PYTHON = PROJECT_ROOT / ".venv" / "bin" / "python"


@pytest.mark.skipif(not VENV_PYTHON.is_file(), reason="this checkout has no .venv")
def test_unset_python_bin_defaults_to_the_repositorys_venv():
    assert tcm.heavy_suite_python_bin({}) == str(VENV_PYTHON)


def test_a_set_python_bin_wins():
    assert tcm.heavy_suite_python_bin({"PYTHON_BIN": sys.executable}) == sys.executable


@pytest.mark.parametrize("env", ({}, {"PYTHON_BIN": "missing"}))
def test_a_missing_interpreter_is_refused_with_a_clear_message(tmp_path, env):
    env = {k: str(tmp_path / v) for k, v in env.items()}
    with pytest.raises(pytest.fail.Exception) as info:
        tcm.heavy_suite_python_bin(env, root=tmp_path)
    text = str(info.value)
    assert "PYTHON_BIN" in text and ".venv" in text and "SEED_V11_SCRATCH=full" in text, text


def fake_checkout(dest):
    """What v11_scratch_run edits of a scratch checkout: the v10 manifest."""
    (dest / CAMPAIGN_REL).parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(tcm.CAMPAIGN_FIXTURE, dest / CAMPAIGN_REL)
    return dest


@pytest.mark.parametrize("python_bin", (None, "/opt/python/bin/python3"))
def test_the_nested_run_gets_the_interpreter(tmp_path, monkeypatch, python_bin):
    calls = []
    monkeypatch.delenv("PYTHON_BIN", raising=False)
    monkeypatch.setattr(tcm, "scratch_checkout", fake_checkout)
    monkeypatch.setattr(tcm, "commit_all", lambda root, message: None)

    def fake_run(argv, **kw):
        calls.append(kw)
        return subprocess.CompletedProcess(argv, 0, "", "")
    monkeypatch.setattr(tcm.subprocess, "run", fake_run)
    kwargs = {} if python_bin is None else {"python_bin": python_bin}
    assert tcm.v11_scratch_run(tmp_path, ("tests",), 10, **kwargs).returncode == 0
    (kw,) = calls
    assert kw["env"]["SEED_V11_SCRATCH"] == "nested"
    assert kw["env"].get("PYTHON_BIN") == python_bin


def test_the_heavy_test_hands_its_nested_run_the_interpreter(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setenv("PYTHON_BIN", sys.executable)
    monkeypatch.setattr(tcm, "v11_scratch_run", lambda *a, **kw: seen.append((a, kw)) or
                        subprocess.CompletedProcess(a, 0, "", ""))
    tcm.test_a_v11_like_manifest_commit_keeps_the_whole_suite_green(tmp_path)
    ((args, kwargs),) = seen
    assert args[1:] == (("tests",), 3600) and kwargs == {"python_bin": sys.executable}
