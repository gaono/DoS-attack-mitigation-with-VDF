"""F-13: the split research wrappers run one documented interpreter, never python3 from PATH.

The four wrappers exec the runner with PYTHON_BIN (default <repo>/.venv/bin/python, the
venv that holds the pinned requirements.txt). A missing or non-executable interpreter,
or a bare command name (which exec would look up on PATH), is refused with exit 127 and
a clear message; there is no fallback to python3 on PATH. The runner passes its own
interpreter (sys.executable) to the server and the clients, and manifest.json records the
interpreter and the pycryptodome version (provenance.python, provenance.dependencies;
F-05).

Most tests run the real wrapper scripts against a fake repository root in tmp_path with
stub interpreters, so nothing is launched. One test runs --print-config through the real
wrapper, and one test makes a short real wrapper run (64-bit modulus, small counts, fake
container monitor, run directory in tmp_path).
"""

import importlib.metadata
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib  # noqa: E402

SCRIPTS = os.path.join(PROJECT_ROOT, "scripts", "split")
WRAPPERS = ("run_split_accumulation_stateful.sh", "run_split_accumulation_stateless.sh",
            "run_split_saturation_stateful.sh", "run_split_saturation_stateless.sh")
SHELL_FILES = WRAPPERS + ("split_common_args.sh",)
LOGGING_STUB = '#!/bin/sh\necho "$0 $*" >> "$STUB_LOG"\n'
FAKE_MONITOR = """#!/usr/bin/env bash
# Synthetic monitor fixture: <target> <csv> <interval>. Not monitoring data.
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


def _stub(path, log):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(LOGGING_STUB.replace("$STUB_LOG", str(log)))
    path.chmod(0o755)
    return path


@pytest.fixture
def fake_repo(tmp_path):
    """The real wrapper scripts in a fake repository root, a logging stub as the default
    venv interpreter, and a decoy python3 first on PATH that must never run."""
    repo = tmp_path / "repo"
    (repo / "scripts" / "split").mkdir(parents=True)
    for name in SHELL_FILES:
        shutil.copy2(os.path.join(SCRIPTS, name), repo / "scripts" / "split" / name)
    venv_python = _stub(repo / ".venv" / "bin" / "python", tmp_path / "venv.log")
    _stub(tmp_path / "decoy" / "python3", tmp_path / "decoy.log")
    _stub(tmp_path / "decoy" / "python", tmp_path / "decoy.log")
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHON_BIN", "SPLIT_LAUNCHER")}
    env["PATH"] = str(tmp_path / "decoy") + os.pathsep + env.get("PATH", "")
    return {"root": tmp_path, "repo": repo, "venv_python": venv_python, "env": env}


def _wrapper(fake, name, **env):
    return subprocess.run(["bash", str(fake["repo"] / "scripts" / "split" / name), "--print-config"],
                          cwd=str(fake["root"]), env=dict(fake["env"], **env),
                          capture_output=True, text=True, timeout=60)


def _log(path):
    return path.read_text().splitlines() if path.exists() else []


def test_no_wrapper_execs_python_from_path():
    for name in SHELL_FILES:
        with open(os.path.join(SCRIPTS, name)) as f:
            active = [line for line in f if not line.lstrip().startswith("#")]
        bare = [line for line in active
                if re.match(r"\s*(exec\s+)?python3?(\s|$)", line)]
        assert bare == [], (name, bare)
    for name in WRAPPERS:
        with open(os.path.join(SCRIPTS, name)) as f:
            assert re.search(r"^split_exec_runner \\$", f.read(), re.M), name


@pytest.mark.parametrize("name", WRAPPERS)
def test_default_interpreter_is_the_repository_venv(fake_repo, name):
    r = _wrapper(fake_repo, name)
    assert r.returncode == 0, r.stderr
    (line,) = _log(fake_repo["root"] / "venv.log")
    runner = fake_repo["repo"] / "scripts" / "split" / "split_experiment_runner.py"
    assert line.startswith(f"{fake_repo['venv_python']} {runner} --experiment-type ")
    assert line.endswith(" --print-config")
    assert _log(fake_repo["root"] / "decoy.log") == []


def test_missing_interpreter_fails_clearly_without_fallback(fake_repo):
    os.remove(fake_repo["venv_python"])
    r = _wrapper(fake_repo, WRAPPERS[0])
    assert r.returncode == 127
    assert str(fake_repo["venv_python"]) in r.stderr and "PYTHON_BIN" in r.stderr
    assert _log(fake_repo["root"] / "decoy.log") == []


def test_python_bin_overrides_the_default(fake_repo):
    other = _stub(fake_repo["root"] / "other" / "python", fake_repo["root"] / "other.log")
    r = _wrapper(fake_repo, WRAPPERS[1], PYTHON_BIN=str(other))
    assert r.returncode == 0, r.stderr
    (line,) = _log(fake_repo["root"] / "other.log")
    assert line.startswith(f"{other} ")
    assert _log(fake_repo["root"] / "venv.log") == []
    assert _log(fake_repo["root"] / "decoy.log") == []


@pytest.mark.parametrize("kind", ["not_executable", "bare_name", "directory"])
def test_python_bin_must_name_an_executable_file(fake_repo, kind):
    if kind == "not_executable":
        value = fake_repo["root"] / "plain" / "python"
        value.parent.mkdir()
        value.write_text(LOGGING_STUB)
        value.chmod(stat.S_IRUSR | stat.S_IWUSR)
    elif kind == "bare_name":
        value = "python3"  # would be resolved on PATH (the decoy)
    else:
        value = fake_repo["root"]
    r = _wrapper(fake_repo, WRAPPERS[2], PYTHON_BIN=str(value))
    assert r.returncode == 127, r.stderr
    assert "PYTHON_BIN" in r.stderr
    assert _log(fake_repo["root"] / "decoy.log") == []
    assert _log(fake_repo["root"] / "venv.log") == []


def test_print_config_launches_everything_with_the_selected_interpreter():
    env = {k: v for k, v in os.environ.items() if k != "SPLIT_LAUNCHER"}
    env["PYTHON_BIN"] = sys.executable
    r = subprocess.run(["bash", os.path.join(SCRIPTS, WRAPPERS[0]), "--print-config"],
                       cwd=tempfile.gettempdir(), env=env, capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 0, r.stderr
    cfg = json.loads(r.stdout)
    assert cfg["server_argv"][0] == sys.executable
    assert cfg["legit_client_argv"][0] == sys.executable
    assert cfg["attacker_client_argv"][0] == sys.executable


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_a_wrapper_run_records_its_interpreter_and_pycryptodome(tmp_path):
    params = tmp_path / "params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    monitor = tmp_path / "fake_monitor.sh"
    monitor.write_text(FAKE_MONITOR)
    monitor.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ("SPLIT_LAUNCHER", "VDF_TRACE_FILE")}
    env["PYTHON_BIN"] = sys.executable
    r = subprocess.run(
        ["bash", os.path.join(SCRIPTS, "run_split_accumulation_stateless.sh"),
         "--result-base", str(tmp_path / "res"), "--run-id", "f13", "--port", str(_free_port()),
         "--params-file", str(params), "--legit-count", "2", "--legit-interval", "0",
         "--attack-count", "1", "--attack-interval", "0", "--warmup-secs", "0",
         "--grace-secs", "1", "--metrics-interval", "1", "--drain-timeout", "5",
         "--wall-clock-timeout", "120", "--max-conn", "0", "--monitor-target", "fake",
         "--monitor-script", str(monitor)],
        cwd=tempfile.gettempdir(), env=env, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    rd = tmp_path / "res" / "split-accumulation" / "stateless" / "f13"
    provenance = json.loads((rd / "manifest.json").read_text())["provenance"]
    assert provenance["python"]["executable"] == sys.executable
    assert provenance["python"]["in_venv"] == (sys.prefix != sys.base_prefix)
    pycryptodome = provenance["dependencies"]["packages"]["pycryptodome"]
    assert pycryptodome["installed"] == importlib.metadata.version("pycryptodome")
    assert pycryptodome["required"] == "==3.22.0"
    assert provenance["invocation"]["launcher"] == "run_split_accumulation_stateless.sh"
    launched = json.loads((rd / "launched_commands.json").read_text())
    assert launched["server"][0] == launched["legit_client"][0] == sys.executable
