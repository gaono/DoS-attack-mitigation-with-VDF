"""Experiment 1 reads back only the current run's client JSONL.

The driver used to cat experiments/results/<name>/*/*/clients/legit-1.jsonl (today under
experiments/results/<class>/), which also returned every earlier run (the 2026-08 runs and
earlier T values of the same invocation). Docker is replaced by a fake whose ``/vdf`` is a
temporary repository root, so the real ``cat`` commands run against real files. The host
class is pinned to exp-pc (RESULTS_HOST_CLASS), never the test host's GPU.
"""

import json
import pathlib
import shlex
import subprocess
import sys

import pytest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT / "experiments" / "scripts" / "vdf"))

import run_experiment_1_lclient as exp1  # noqa: E402


def _write_jsonl(path, t, n, duration):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        for _ in range(n):
            f.write(json.dumps({"T": t, "outcome": "completed_redeemed",
                                "total_duration_s": duration, "eval_duration_s": duration,
                                "proof_duration_s": 0.001}) + "\n")


@pytest.fixture
def fake_repo(tmp_path, monkeypatch):
    """A repository root standing in for /vdf, with old runs already present."""
    root = tmp_path / "repo"
    # the frozen 2026-08 runs, and an older run under the new name
    _write_jsonl(root / "experiments/results/exp-pc/exp1-lclient-calibration-v3/stateful"
                 / "2026-08-25_163102_r1/clients/legit-1.jsonl", 3000, 20, 9.0)
    _write_jsonl(root / f"experiments/results/exp-pc/{exp1.EXPERIMENT_NAME}/stateless"
                 / "2026-10-01_000000_r1/clients/legit-1.jsonl", 5000, 7, 8.0)
    monkeypatch.setattr(exp1, "PROJECT_DIR", root)
    # the class of every run here: resolved afresh, from the pin
    monkeypatch.delenv("RESULTS_CLASS", raising=False)
    monkeypatch.setenv("RESULTS_HOST_CLASS", "exp-pc")
    monkeypatch.setattr(exp1, "_RESOLUTION", None)
    commands = []

    def fake_exec(container, cmd, capture=True):
        commands.append(cmd)
        local = cmd.replace("/vdf/", f"{root}/")
        return subprocess.run(shlex.split(local), capture_output=True, text=True)

    monkeypatch.setattr(exp1, "docker_exec", fake_exec)
    monkeypatch.setattr(exp1.time, "sleep", lambda s: None)
    return root, commands


def test_readback_command_targets_only_this_runs_file(fake_repo):
    root, commands = fake_repo
    rel = exp1.run_dir_rel("stateful", "2026-10-02_120000", 1, "exp-pc")
    path = f"/vdf/{rel}/clients/legit-1.jsonl"
    _write_jsonl(root / rel / "clients/legit-1.jsonl", 4000, 20, 0.1)

    assert exp1.wait_for_client_completion("legit", path) == 20
    records = exp1.collect_jsonl("legit", path)

    assert len(records) == 20 and {r["total_duration_s"] for r in records} == {0.1}
    assert commands and all(path in c and "*" not in c for c in commands)
    assert rel == (f"experiments/results/exp-pc/exp1-lclient-calibration-2026-10/stateful"
                   f"/2026-10-02_120000_r1")


def test_two_runs_in_one_invocation_read_only_their_own_files(fake_repo, monkeypatch):
    root, commands = fake_repo
    stamps = iter(["2026-10-02_120000", "2026-10-02_120500"])
    monkeypatch.setattr(exp1, "_run_stamp", lambda: next(stamps))
    for name in ("teardown", "regenerate_cpuset_override", "build_and_start"):
        monkeypatch.setattr(exp1, name, lambda: None)
    monkeypatch.setattr(exp1, "find_container", lambda match: f"c-{match}")
    rendered = []

    def fake_run(cmd, cwd=None, check=True, capture=False):
        # the topology script: create the run folder from the env it was given
        env = dict(tok.split("=", 1) for tok in cmd.split() if "=" in tok)
        assert env["EXPERIMENT"] == exp1.EXPERIMENT_NAME
        rel = exp1.run_dir_rel(env["SELECTOR_MODE"], env["RUN_STAMP"], int(env["RUN_IDX"]))
        t = int(env["BASE_T"])
        _write_jsonl(root / rel / "clients/legit-1.jsonl", t, 20, t / 40_000)
        rendered.append(rel)

    monkeypatch.setattr(exp1, "run", fake_run)

    first = exp1.run_single("stateful", 3000, 20, 1)
    second = exp1.run_single("stateful", 4000, 20, 1)

    assert rendered[0] != rendered[1]
    assert [r["total_duration_s"] for r in first["raw_records"]] == [3000 / 40_000] * 20
    assert [r["total_duration_s"] for r in second["raw_records"]] == [4000 / 40_000] * 20
    assert first["stats"]["median"] == pytest.approx(0.075)
    assert second["stats"]["median"] == pytest.approx(0.1)


def test_existing_run_folder_is_refused(fake_repo, monkeypatch):
    monkeypatch.setattr(exp1, "_run_stamp", lambda: "2026-10-01_000000")
    monkeypatch.setattr(exp1, "teardown", lambda: None)
    monkeypatch.setattr(exp1, "COMPOSE_FILE", fake_repo[0] / "absent.yml")
    with pytest.raises(RuntimeError, match="already exists"):
        exp1.run_single("stateless", 5000, 20, 1)


def test_frozen_v3_folder_is_not_the_raw_output():
    assert exp1.EXPERIMENT_NAME == "exp1-lclient-calibration-2026-10"
    assert "exp1-lclient-calibration-v3" not in exp1.run_dir_rel("stateful", "s", 1)
