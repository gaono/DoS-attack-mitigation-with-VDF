"""O-13 (Part B): the Experiments 1-3 launchers name no developer SEED venv.

SEED_VENV_PYTHON (the SEED emulator's python) has no default, like SEED_PYTHON of the
comparison driver: a launcher refuses to start a real run (anything past --dry-run) when it
is unset, empty or not an executable file, before its preflight and before any command
(sudo included). Nothing here runs an experiment: ``main`` is called in-process with the
preflight and the command runner replaced by recorders, so even an unfixed launcher stops
at the first recorder.
"""

import importlib
import os
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
DRIVER_DIR = PROJECT_ROOT / "experiments" / "scripts" / "vdf"
sys.path.insert(0, str(DRIVER_DIR))

LAUNCHERS = ["run_experiment_1_lclient", "run_experiment_2_asr_fpr",
             "run_experiment_3_mserver"]


def untracked_in_docs():
    out = subprocess.run(["git", "-C", str(PROJECT_ROOT), "status", "--porcelain=v1",
                          "--untracked-files=all", "--ignored", "--", "docs"],
                         check=True, capture_output=True, text=True).stdout
    return sorted(out.splitlines())


@pytest.fixture(autouse=True)
def nothing_written_into_docs(monkeypatch):
    """A launcher's main() must write nothing into the checkout here (Experiment 2 opens its
    run log in --output-dir, default docs/asr-fpr, once past its checks, and tees
    sys.stdout/stderr into it): every call passes a temporary --output-dir, and the
    redirection is undone."""
    monkeypatch.setattr(sys, "stdout", sys.stdout)
    monkeypatch.setattr(sys, "stderr", sys.stderr)
    before = untracked_in_docs()
    yield
    assert untracked_in_docs() == before, "a launcher test wrote into docs/"


class Started(Exception):
    """A launcher got past the interpreter check."""


def launcher(name):
    return importlib.import_module(name)


def argv_for(name, tmp_path):
    # Experiments 1 and 2 write under --output-dir (2 once past its checks, OB-5); 3 has none
    extra = [] if name.endswith("mserver") else ["--output-dir", str(tmp_path / "out")]
    return [name, *extra]


def call_main(monkeypatch, tmp_path, name, value):
    mod = launcher(name)
    calls = []
    monkeypatch.setattr(mod, "SEED_VENV_PYTHON", value)
    monkeypatch.setattr(mod, "run", lambda cmd, **kw: calls.append(cmd))

    def started(*a, **k):
        calls.append("preflight")
        raise Started()

    monkeypatch.setattr(mod, "preflight_checks", started)
    monkeypatch.setattr(sys, "argv", argv_for(name, tmp_path))
    with pytest.raises((SystemExit, Started)) as info:
        mod.main()
    return info, calls


@pytest.mark.parametrize("name", LAUNCHERS)
@pytest.mark.parametrize("value", ["", "/nonexistent/seed-python", "relative-python"])
def test_a_launcher_refuses_to_start_without_the_seed_python(monkeypatch, tmp_path, name,
                                                             value):
    info, calls = call_main(monkeypatch, tmp_path, name, value)
    assert info.type is SystemExit, "the launcher started without a usable SEED_VENV_PYTHON"
    assert "SEED_VENV_PYTHON" in str(info.value)
    assert calls == []                                   # no preflight, no command, no sudo


@pytest.mark.parametrize("name", LAUNCHERS)
def test_a_launcher_with_the_seed_python_reaches_its_preflight(monkeypatch, tmp_path, name):
    fake = tmp_path / "seed python dir" / "python3"
    fake.parent.mkdir()
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    info, calls = call_main(monkeypatch, tmp_path, name, str(fake))
    assert info.type is Started and calls == ["preflight"]


@pytest.mark.parametrize("name", LAUNCHERS)
def test_the_launchers_have_no_default_interpreter(name):
    env = {k: v for k, v in os.environ.items() if k != "SEED_VENV_PYTHON"}
    r = subprocess.run([sys.executable, "-c",
                        f"import sys; sys.path.insert(0, {str(DRIVER_DIR)!r}); "
                        f"import {name} as m; print(repr(m.SEED_VENV_PYTHON))"],
                       env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "''"


@pytest.mark.parametrize("name", LAUNCHERS)
def test_a_dry_run_still_needs_no_interpreter(monkeypatch, tmp_path, name):
    mod = launcher(name)
    monkeypatch.setattr(mod, "SEED_VENV_PYTHON", "")
    monkeypatch.setattr(mod, "run", lambda cmd, **kw: pytest.fail(f"ran {cmd!r}"))
    monkeypatch.setattr(mod, "preflight_checks", lambda *a, **k: pytest.fail("preflight"))
    monkeypatch.setattr(sys, "argv", [*argv_for(name, tmp_path), "--dry-run"])
    assert mod.main() is None


# --- OB-5 (owner round 2): Experiment 2 writes nothing before its dry-run exit and its
# interpreter check; its run log is opened only after both -----------------------------

EXP2 = "run_experiment_2_asr_fpr"


def test_an_experiment_2_dry_run_writes_nothing(monkeypatch, tmp_path):
    mod = launcher(EXP2)
    monkeypatch.setattr(mod, "SEED_VENV_PYTHON", "")
    monkeypatch.setattr(mod, "run", lambda cmd, **kw: pytest.fail(f"ran {cmd!r}"))
    monkeypatch.setattr(mod, "preflight_checks", lambda *a, **k: pytest.fail("preflight"))
    monkeypatch.setattr(sys, "argv", [*argv_for(EXP2, tmp_path), "--dry-run"])
    assert mod.main() is None
    assert not (tmp_path / "out").exists()
    assert not isinstance(sys.stdout, mod.TeeWriter) and not isinstance(sys.stderr, mod.TeeWriter)


@pytest.mark.parametrize("value", ["", "/nonexistent/seed-python"])
def test_experiment_2_writes_nothing_before_its_interpreter_check(monkeypatch, tmp_path, value):
    info, calls = call_main(monkeypatch, tmp_path, EXP2, value)
    assert info.type is SystemExit and calls == []
    assert not (tmp_path / "out").exists()
    assert not isinstance(sys.stdout, launcher(EXP2).TeeWriter)


def test_experiment_2_opens_its_run_log_after_both_checks(monkeypatch, tmp_path):
    fake = tmp_path / "seed python dir" / "python3"
    fake.parent.mkdir()
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    info, calls = call_main(monkeypatch, tmp_path, EXP2, str(fake))
    assert info.type is Started and calls == ["preflight"]
    sys.stdout.flush()                                       # the tee writes through on flush
    (log,) = (tmp_path / "out").glob("exp2_run_log_*.txt")
    text = log.read_text()
    assert "Log file:" in text and "Total runs:" in text     # the plan is in the log too
