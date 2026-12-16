"""Experiment 1 measures the legitimate client alone (audit finding B3).

ATTACKER_COUNT=0 means "run until the timeout" to the attack topology, so the
driver must also pass ATTACKER_WORKERS=0. The topology is rendered with the stub
seedemu (seed_render.py): no Docker, no network.
"""

import pathlib
import shlex
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
DRIVER_DIR = PROJECT_ROOT / "experiments" / "scripts" / "vdf"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(DRIVER_DIR))

import run_experiment_1_lclient as exp1  # noqa: E402
import seed_render  # noqa: E402


def _root(tmp_path):
    root = tmp_path / "root"
    (root / "data").mkdir(parents=True)
    (root / "data" / "vdf_params.txt").write_text(
        (PROJECT_ROOT / "data" / "vdf_params.txt").read_text())
    return root


def _render(tmp_path, env):
    return seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", _root(tmp_path), env)


def _exp1_env(monkeypatch, selector_mode):
    """The environment Experiment 1 passes to the topology script."""
    commands = []
    monkeypatch.setattr(exp1, "run", lambda cmd, **kwargs: commands.append(cmd))
    # O-13: no default interpreter; the run is recorded, never executed
    monkeypatch.setattr(exp1, "SEED_VENV_PYTHON", "/opt/seed venv/bin/python3")
    exp1.render_topology(selector_mode, 5000, 20, 1, "X")
    (command,) = commands
    words = shlex.split(command)
    env = dict(w.split("=", 1) for w in words[:-2])
    assert words[-2:] == [exp1.SEED_VENV_PYTHON, str(exp1.TOPOLOGY_SCRIPT)]
    return env


@pytest.mark.parametrize("selector_mode", exp1.SELECTOR_MODES)
def test_experiment_1_starts_no_attacker(tmp_path, monkeypatch, selector_mode):
    env = _exp1_env(monkeypatch, selector_mode)
    assert env["ATTACKER_WORKERS"] == "0" and env["ATTACKER_COUNT"] == "0"
    commands, manifest = _render(tmp_path / "exp1", env)
    assert commands["attacker-1"] == []          # the host stays; nothing runs on it
    assert len(commands["vdf-server"]) == 1 and len(commands["legit-1"]) == 1
    everything = " ".join(c for cmds in commands.values() for c in cmds)
    assert "attacker" not in everything          # no attacker process, tag or JSONL path
    assert "--count 20 " in commands["legit-1"][0]
    assert "attacker_workers=0" in manifest.splitlines()
    # the server and the legitimate client are exactly what two attacker workers leave them
    with_attackers, _ = _render(tmp_path / "two", dict(env, ATTACKER_WORKERS="2"))
    assert with_attackers["vdf-server"] == commands["vdf-server"]
    assert with_attackers["legit-1"] == commands["legit-1"]
    assert len(with_attackers["attacker-1"]) == 2


def test_attacker_workers_default_is_two(tmp_path):
    commands, manifest = _render(tmp_path, {"RUN_STAMP": "X", "ATTACKER_COUNT": "3",
                                            "LEGIT_COUNT": "5"})
    assert len(commands["attacker-1"]) == 2
    assert [c.split("--tag ")[1].split()[0] for c in commands["attacker-1"]] == [
        "attacker-w1", "attacker-w2"]
    assert "attacker_workers=2" in manifest.splitlines()
    assert "--shutdown-after 21 " in commands["vdf-server"][0]   # 5 + 3*2 + 10


@pytest.mark.parametrize("value,workers", [("1", 1), ("3", 3)])
def test_attacker_workers_is_configurable(tmp_path, value, workers):
    commands, _ = _render(tmp_path, {"RUN_STAMP": "X", "ATTACKER_WORKERS": value})
    assert len(commands["attacker-1"]) == workers


@pytest.mark.parametrize("value", ["-1", "two"])
def test_invalid_attacker_workers_stops_the_render(tmp_path, value):
    with pytest.raises((SystemExit, ValueError)):
        _render(tmp_path, {"RUN_STAMP": "X", "ATTACKER_WORKERS": value})
