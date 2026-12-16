"""The results class of a SEED run (scripts/lib/results_layout.py, owner decisions D-4..D-6).

A render resolves the class once, on the host, and places its run under
experiments/results/<class>/...: RESULTS_CLASS when set, else misc for a calibration check
or a smoke-profile comparison run, else the host's class (pinned here with
RESULTS_HOST_CLASS: no test depends on the GPU of the host it runs on). Every new
run_manifest.txt records the class and the host (owner, 2026-10-14). A PoW run stays under
its server's own root and records its class too. run_comparison.sh resolves once and hands
its resolution to the render; the run index, the calibration binding and the validator
refuse a run outside its place.
"""

import json
import os
import pathlib
import platform
import re
import shutil
import socket
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path[:0] = [str(HERE), str(SEED_DIR / "lib"), str(SEED_DIR / "validation"), str(PROJECT_ROOT)]

import calibration_binding as cb  # noqa: E402
import seed_render  # noqa: E402
import test_seed_validator as tsv  # noqa: E402
import validate_seed_run as vsr  # noqa: E402
from scripts.lib import results_layout as rl  # noqa: E402
from seed_comparison_root import (  # noqa: E402
    EQ_FROZEN, EQ_REL, HOST_LIBEQUIX, POW_RUN_DIR_REL, RUN_NAME, comparison_env, make_home,
    make_root,
)
from test_seed_run_comparison import drive, manifest_of, read_index, rig  # noqa: E402,F401

ATTACK, BASELINE = "vdf_seed_attack.py", "vdf_seed_baseline.py"
# the fields the owner asked every new run_manifest.txt for (2026-10-14)
OWNER_FIELDS = ("results_class", "results_host_class", "hostname", "cpu_model", "gpu_model",
                "kernel")


def render(script, root, env):
    return seed_render.render(SEED_DIR / "topologies" / script, root, env)


def manifest_dict(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def params_root(base):
    root = base / "root"
    (root / "data").mkdir(parents=True)
    shutil.copy(PROJECT_ROOT / "data" / "vdf_params.txt", root / "data" / "vdf_params.txt")
    return root


def written_paths(commands):
    """Every /vdf/experiments/results/... path in the start commands of every node."""
    every = " ".join(c for cs in commands.values() for c in cs)
    return re.findall(r"/vdf/experiments/results/\S+", every)


def classes_present(root):
    base = root / "experiments" / "results"
    return sorted(p.name for p in base.iterdir()) if base.is_dir() else []


# --- the default topologies ----------------------------------------------------------------

@pytest.mark.parametrize("script", [ATTACK, BASELINE])
@pytest.mark.parametrize("host", ["exp-pc", "exp-h100"])
def test_a_render_places_its_run_under_the_host_class(tmp_path, script, host):
    root = params_root(tmp_path)
    commands, manifest = render(script, root, {"RUN_STAMP": "X", "RESULTS_HOST_CLASS": host})
    m = manifest_dict(manifest)
    rel = f"experiments/results/{host}/{m['experiment']}/{m['selector_mode']}/X_r1"
    assert m["run_dir"] == rel and (root / rel / "run_manifest.txt").is_file()
    assert (m["results_class"], m["results_class_source"], m["results_class_evidence"]) == (
        host, "env:RESULTS_HOST_CLASS", f"RESULTS_HOST_CLASS={host}")
    paths = written_paths(commands)
    assert paths and all(p.startswith(f"/vdf/{rel}/") for p in paths), paths
    assert classes_present(root) == [host]


@pytest.mark.parametrize("script", [ATTACK, BASELINE])
@pytest.mark.parametrize("cls", ["misc", "exp-pc", "exp-h100"])
def test_results_class_wins_over_the_host(tmp_path, script, cls):
    root = params_root(tmp_path)
    _commands, manifest = render(script, root, {"RUN_STAMP": "X", "RESULTS_CLASS": cls,
                                                "RESULTS_HOST_CLASS": "exp-h100"})
    m = manifest_dict(manifest)
    assert m["run_dir"].startswith(f"experiments/results/{cls}/")
    assert (m["results_class"], m["results_class_source"], m["results_class_evidence"]) == (
        cls, "env:RESULTS_CLASS", "")
    assert m["results_host_class"] == "exp-h100"     # the host is recorded whatever the class


@pytest.mark.parametrize("script", [ATTACK, BASELINE])
@pytest.mark.parametrize("env", [{"RESULTS_CLASS": "bogus"}, {"RESULTS_CLASS": ""},
                                 {"RESULTS_CLASS": "pow-equix"},
                                 {"RESULTS_HOST_CLASS": "misc"}])
def test_a_refused_class_stops_the_render_before_anything_is_written(tmp_path, script, env):
    root = params_root(tmp_path)
    with pytest.raises(SystemExit) as info:
        render(script, root, {"RUN_STAMP": "X", **env})
    assert str(info.value).startswith("FATAL: RESULTS_")
    assert not (root / "experiments").exists()


# --- comparison mode -----------------------------------------------------------------------

def test_a_campaign_comparison_run_takes_the_host_class(tmp_path):
    root = make_root(tmp_path)
    _commands, manifest = render(ATTACK, root, comparison_env("vdf", "1",
                                                              RESULTS_HOST_CLASS="exp-h100"))
    m = manifest_dict(manifest)
    assert m["run_dir"] == f"experiments/results/exp-h100/seed-comparison/stateless/{RUN_NAME}"
    assert (root / "output" / ".scenario").read_text().splitlines()[3] == m["run_dir"]
    assert (m["results_class"], m["results_host_class"]) == ("exp-h100", "exp-h100")


def test_a_defense_off_run_lies_in_its_own_directory_of_the_class(tmp_path):
    root = make_root(tmp_path)
    _commands, manifest = render(ATTACK, root, comparison_env(
        "vdf", "2", DEFENSE="off", RESULTS_HOST_CLASS="exp-h100"))
    assert manifest_dict(manifest)["run_dir"] == (
        f"experiments/results/exp-h100/seed-comparison/stateless-defense-off/{RUN_NAME}")


@pytest.mark.parametrize("host", ["exp-pc", "exp-h100"])
def test_a_smoke_profile_comparison_run_is_misc_on_every_host(tmp_path, host):
    root = make_root(tmp_path)
    _commands, manifest = render(ATTACK, root, comparison_env(
        "vdf", "4", CAMPAIGN_PROFILE="smoke", RESULTS_HOST_CLASS=host))
    m = manifest_dict(manifest)
    assert m["run_dir"] == f"experiments/results/misc/seed-comparison/stateless/{RUN_NAME}"
    assert (m["results_class"], m["results_class_source"], m["results_host_class"]) == (
        "misc", "kind:smoke", host)
    assert classes_present(root) == ["misc"]


def test_results_class_beats_the_smoke_kind(tmp_path):
    root = make_root(tmp_path)
    _commands, manifest = render(ATTACK, root, comparison_env(
        "vdf", "4", CAMPAIGN_PROFILE="smoke", RESULTS_CLASS="exp-pc"))
    m = manifest_dict(manifest)
    assert m["run_dir"] == f"experiments/results/exp-pc/seed-comparison/stateless/{RUN_NAME}"
    assert m["results_class_source"] == "env:RESULTS_CLASS"


@pytest.mark.skipif(not HOST_LIBEQUIX.is_file(), reason="needs the host libequix.so")
def test_a_calibration_check_render_is_misc(tmp_path):
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN))
    _commands, manifest = render(ATTACK, root, comparison_env(
        "vdf", "4", CALCHECK="1", HOME=str(make_home(tmp_path)), RESULTS_HOST_CLASS="exp-h100"))
    m = manifest_dict(manifest)
    assert m["run_dir"] == f"experiments/results/misc/seed-comparison/stateless/{RUN_NAME}"
    assert (m["results_class"], m["results_class_source"]) == ("misc", "kind:calcheck")
    assert m["run_dir"].startswith(cb.calcheck_results_prefix())     # the binding accepts it


@pytest.mark.parametrize("profile,k,cls", [("campaign", "1", "exp-h100"), ("smoke", "4", "misc")])
def test_a_pow_run_stays_under_its_root_and_records_its_class(tmp_path, profile, k, cls):
    root = make_root(tmp_path)
    commands, manifest = render(ATTACK, root, comparison_env(
        "hashcash", k, CAMPAIGN_PROFILE=profile, RESULTS_HOST_CLASS="exp-h100"))
    m = manifest_dict(manifest)
    rel = POW_RUN_DIR_REL["hashcash"]
    assert m["run_dir"] == rel and (root / rel / "run_manifest.txt").is_file()
    assert all(p.startswith(f"/vdf/{rel}/") for p in written_paths(commands))
    assert (m["results_class"], m["results_host_class"]) == (cls, "exp-h100")
    assert classes_present(root) == ["pow-hashcash"]


# --- the host fields (owner, 2026-10-14) ---------------------------------------------------

@pytest.mark.parametrize("script,env", [
    (ATTACK, {"RUN_STAMP": "X"}),
    (BASELINE, {"RUN_STAMP": "X"}),
    (BASELINE, {"RUN_STAMP": "X", "CONDITION": "min-challenge"}),
    (ATTACK, comparison_env("vdf", "1")),
    (ATTACK, comparison_env("vdf", "2", DEFENSE="off")),
    (ATTACK, comparison_env("hashcash", "1")),
    (ATTACK, comparison_env("vdf", "4", CAMPAIGN_PROFILE="smoke")),
])
def test_every_new_manifest_records_the_class_and_the_host(tmp_path, script, env):
    root = make_root(tmp_path)
    _commands, manifest = render(script, root, env)
    keys = [line.split("=", 1)[0] for line in manifest.splitlines() if "=" in line]
    m = manifest_dict(manifest)
    assert set(OWNER_FIELDS) <= set(rl.MANIFEST_KEYS)
    for key in rl.MANIFEST_KEYS:
        assert keys.count(key) == 1, key                       # recorded, and once
    for key in OWNER_FIELDS:
        assert m[key], key
    # the host the render ran on (gpu_model: the models, or none)
    want = dict(rl.host_facts({"RESULTS_HOST_CLASS": "exp-pc"}))
    assert {k: m[k] for k in rl.HOST_FACT_KEYS} == want
    assert m["hostname"] == " ".join(socket.gethostname().split())
    assert m["kernel"] == " ".join(platform.release().split())
    assert m["results_host_class"] == "exp-pc"                  # the harness pin


# --- the driver hands its resolution to the render ----------------------------------------

SPY = """\
#!{python}
import json, os, sys
with open({log!r}, "a") as fh:
    fh.write(json.dumps({{k: v for k, v in os.environ.items() if k.startswith("RESULTS_")}})
             + "\\n")
os.execv({real!r}, [{real!r}, *sys.argv[1:]])
"""


def spy_on_the_render(tmp_path, env):
    """Wrap the rig's fake SEED python: log the RESULTS_* environment the render receives."""
    log = tmp_path / "render-env.log"
    spy = tmp_path / "bin" / "seed-python-spy"
    spy.write_text(SPY.format(python=sys.executable, log=str(log), real=env["SEED_PYTHON"]))
    spy.chmod(0o755)
    env["SEED_PYTHON"] = str(spy)
    return log


@pytest.mark.parametrize("extra,cls,source,evidence", [
    ({}, "exp-pc", "env:RESULTS_HOST_CLASS", "RESULTS_HOST_CLASS=exp-pc"),
    ({"RESULTS_HOST_CLASS": "exp-h100"}, "exp-h100", "env:RESULTS_HOST_CLASS",
     "RESULTS_HOST_CLASS=exp-h100"),
    ({"RESULTS_CLASS": "misc"}, "misc", "env:RESULTS_CLASS", ""),
])
def test_the_driver_resolves_once_and_hands_the_class_to_the_render(rig, extra, cls, source,
                                                                    evidence):
    root, tmp_path, env = rig
    env.update(extra)
    log = spy_on_the_render(tmp_path, env)
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    tail = f"; {evidence}" if evidence else ""
    assert f"[comparison] results class {cls} ({source}{tail})" in r.stdout
    (seen,) = [json.loads(line) for line in log.read_text().splitlines()]
    assert (seen["RESULTS_CLASS"], seen["RESULTS_CLASS_SOURCE"],
            seen["RESULTS_CLASS_EVIDENCE"]) == (cls, source, evidence)
    m = manifest_of(root)
    assert (m["results_class"], m["results_class_source"], m["results_class_evidence"]) == (
        cls, source, evidence)
    assert m["run_dir"].startswith(f"experiments/results/{cls}/seed-comparison/stateless/")
    (entry,) = read_index(root, "seed-comparison", cls)["runs"]
    assert entry["run_dir"] == m["run_dir"]


@pytest.mark.parametrize("extra,text", [
    ({"RESULTS_CLASS": "bogus"}, "RESULTS_CLASS must be one of"),
    ({"RESULTS_HOST_CLASS": "h100"}, "RESULTS_HOST_CLASS must be one of"),
    ({"EXPERIMENT": "pow-hashcash"}, "is not a results directory name"),
])
def test_a_refused_class_or_name_stops_the_driver_before_sudo(rig, extra, text):
    root, tmp_path, env = rig
    env.update(extra)
    r = drive(env)
    assert r.returncode == 1 and text in r.stderr, r.stdout + r.stderr
    assert not (tmp_path / "sudo.log").exists()
    assert not (tmp_path / "render.log").exists()
    assert classes_present(root) == ["misc"]       # only the rig's scratch calibration check


# --- the run index, the calibration binding and the validator ------------------------------

def test_the_run_index_refuses_a_vdf_run_outside_a_class_root(tmp_path):
    flat = "experiments/results/seed-comparison/stateless/20261014T000000Z_r1"
    (tmp_path / flat).mkdir(parents=True)
    r = subprocess.run([sys.executable, str(SEED_DIR / "tools" / "runs_index.py"), "add",
                        "--index", str(tmp_path / "runs.json"), "--repo-root", str(tmp_path),
                        "--experiment", "seed-comparison", "--arm", "vdf", "--k", "1",
                        "--run-idx", "1", "--run-dir", flat],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "experiments/results/<class>/" in r.stderr
    assert not (tmp_path / "runs.json").exists()


@pytest.mark.parametrize("rel,ok", [
    ("experiments/results/misc/seed-calcheck-x/stateless/r1", True),
    ("experiments/results/exp-pc/seed-calcheck-x/stateless/r1", False),
    ("experiments/results/exp-h100/seed-calcheck-x/stateless/r1", False),
    ("experiments/results/seed-calcheck-x/stateless/r1", False),
])
def test_the_calibration_binding_accepts_a_calibration_check_only_under_misc(tmp_path, rel, ok):
    assert cb.calcheck_results_prefix() == rl.class_root(rl.CLASS_MISC) + "/"
    (tmp_path / rel).mkdir(parents=True)
    _path, problems = cb._calcheck_dir(str(tmp_path), rel)
    assert (problems == []) == ok, problems
    if not ok:
        assert [p["code"] for p in problems] == ["CALIBRATION_CALCHECK_PATH"]


@pytest.fixture
def validator_globals(monkeypatch):
    """make_run points the validator at its scratch calibration set: restored afterwards."""
    for name in ("CALIBRATION_ROOT", "CAMPAIGN_MANIFEST_PATH", "RESULTS_CHECKOUT"):
        monkeypatch.setattr(vsr, name, getattr(vsr, name))
    return monkeypatch


def placed_run(tmp_path, monkeypatch, arm, rel, manifest):
    """A consistent run (test_seed_validator.make_run) moved to ``rel`` of a scratch checkout
    whose results tree the validator checks (RESULTS_CHECKOUT)."""
    rd = tsv.make_run(tmp_path / "make", arm, manifest=manifest)
    checkout = tmp_path / "checkout"
    (checkout / rel).parent.mkdir(parents=True)
    shutil.move(str(rd), str(checkout / rel))
    monkeypatch.setattr(vsr, "RESULTS_CHECKOUT", str(checkout))
    return checkout / rel


R = "20261006T170000Z_r1"


@pytest.mark.parametrize("arm,rel,recorded,valid", [
    ("vdf", f"experiments/results/exp-pc/seed-comparison/stateless/{R}", "exp-pc", True),
    ("vdf", f"experiments/results/exp-h100/seed-comparison/stateless/{R}", "exp-h100", True),
    ("vdf", f"experiments/results/misc/seed-comparison/stateless/{R}", "misc", True),
    ("vdf", f"experiments/results/exp-pc/seed-comparison/stateless/{R}", "misc", False),
    ("vdf", f"experiments/results/exp-h100/seed-comparison/stateless/{R}", "exp-pc", False),
    ("vdf", f"experiments/results/seed-comparison/stateless/{R}", "exp-pc", False),
    ("vdf", f"experiments/results/pow-hashcash/seed-comparison/{R}", "exp-pc", False),
    ("vdf", f"experiments/results/exp-pc/seed-comparison/stateless/{R}", "bogus", False),
    ("hashcash", f"experiments/results/pow-hashcash/seed-comparison/{R}", "exp-pc", True),
    ("hashcash", f"experiments/results/pow-hashcash/seed-comparison/{R}", "misc", True),
    ("hashcash", f"experiments/results/pow-equix/seed-comparison/{R}", "exp-pc", False),
    ("hashcash", f"experiments/results/exp-pc/seed-comparison/stateless/{R}", "exp-pc", False),
])
def test_the_validator_checks_where_a_run_lies(tmp_path, validator_globals, arm, rel, recorded,
                                               valid):
    rd = placed_run(tmp_path, validator_globals, arm, rel,
                    {"results_class": recorded, "run_dir": rel})
    out = vsr.validate(str(rd), "attack")
    if valid:
        assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
        assert out["report"]["results_location"] == {"results_class": recorded, "run_dir": rel}
    else:
        assert tsv.codes(out) == {"RESULTS_LOCATION"}, out["void_reasons"]


def test_a_run_dir_that_is_not_the_runs_location_is_void(tmp_path, validator_globals):
    rel = f"experiments/results/exp-pc/seed-comparison/stateless/{R}"
    rd = placed_run(tmp_path, validator_globals, "vdf", rel,
                    {"results_class": "exp-pc", "run_dir": rel.replace("_r1", "_r2")})
    out = vsr.validate(str(rd), "attack")
    assert tsv.codes(out) == {"RESULTS_LOCATION"}
    (void,) = out["void_reasons"]
    assert "is not this run's location" in void["detail"]


def test_a_run_outside_the_checkout_that_records_a_class_is_void(tmp_path, validator_globals):
    rd = tsv.make_run(tmp_path, "vdf", manifest={
        "results_class": "exp-pc", "run_dir": f"experiments/results/exp-pc/x/stateless/{R}"})
    assert tsv.codes(vsr.validate(str(rd), "attack")) == {"RESULTS_LOCATION"}


def test_a_run_that_records_no_class_is_only_reported(tmp_path, validator_globals):
    out = vsr.validate(str(tsv.make_run(tmp_path, "vdf")), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["results_location"] == "not recorded"
