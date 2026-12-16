"""F-02: a split-runner run keeps its server logs inside its own run directory.

The runner is pointed at a temp copy of the repository (repo_root), whose logs/
holds pre-existing sentinel files. A run must never read, truncate, back up or
copy those files, and its artifacts must contain no pre-existing log data. Two
consecutive runs must not touch each other's logs. The real <repo>/logs is
checked to be untouched as well.
"""

import hashlib
import json
import os
import shutil
import socket
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split.split_experiment_runner import RunConfig, run_experiment  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402

SENTINEL = b"PRE-EXISTING-LOG-SENTINEL-f02 must never reach a run artifact\n"
LOG_NAMES = ("dos_detection.log", "connections_start.log", "connections_end.log")


def _inventory(path):
    if not os.path.isdir(path):
        return None
    out = {}
    for root, _dirs, files in os.walk(path):
        for name in sorted(files):
            p = os.path.join(root, name)
            st = os.stat(p)
            with open(p, "rb") as f:
                out[os.path.relpath(p, path)] = (hashlib.sha256(f.read()).hexdigest(),
                                                 st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
    return out


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def repo_copy(tmp_path):
    root = tmp_path / "repo"
    shutil.copytree(os.path.join(PROJECT_ROOT, "src"), root / "src",
                    ignore=shutil.ignore_patterns("__pycache__"))
    (root / "logs").mkdir()
    for name in LOG_NAMES + ("phase_b_verdicts.jsonl", "server_metrics.csv"):
        (root / "logs" / name).write_bytes(SENTINEL)
    params = tmp_path / "params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    return root, params


@pytest.fixture()
def real_repo_logs_untouched():
    before = _inventory(os.path.join(PROJECT_ROOT, "logs"))
    yield
    assert _inventory(os.path.join(PROJECT_ROOT, "logs")) == before


def _run(root, params, result_base, run_id, selector_mode="stateful"):
    cfg = RunConfig({
        "experiment_type": "accumulation", "selector_mode": selector_mode, "fixed_t": 100,
        "max_pending": 100, "legit_count": 2, "legit_interval": 0, "legit_jitter": 0,
        "attack_count": 0, "warmup_secs": 0, "grace_secs": 1, "server_port": _free_port(),
        "pending_ttl": 900, "metrics_interval": 1, "drain_timeout": 5, "max_conn": 0,
        "wall_clock_timeout": 120, "params_file": str(params), "result_base": str(result_base),
        "run_id": run_id}, repo_root=str(root))
    status = run_experiment(cfg, log_fn=lambda _m: None)
    return status, cfg


def _no_sentinel_anywhere(run_dir):
    for dirpath, _dirs, files in os.walk(run_dir):
        for name in files:
            with open(os.path.join(dirpath, name), "rb") as f:
                assert SENTINEL.strip() not in f.read(), os.path.join(dirpath, name)


@pytest.mark.parametrize("selector_mode", ["stateful", "stateless"])
def test_run_writes_server_logs_in_its_own_directory_only(repo_copy, tmp_path, selector_mode,
                                                          real_repo_logs_untouched):
    root, params = repo_copy
    repo_logs_before = _inventory(root / "logs")
    status, cfg = _run(root, params, tmp_path / "results", f"f02_{selector_mode}",
                       selector_mode=selector_mode)
    assert status["execution_outcome"] == "EXECUTION_SUCCEEDED", status
    lp = cfg.lifecycle_paths()
    # The repository-level logs/ was neither read into the run nor modified.
    assert _inventory(root / "logs") == repo_logs_before
    _no_sentinel_anywhere(lp["result_dir"])
    # The server wrote its own logs straight into the run directory.
    with open(lp["launched_commands"]) as f:
        server_argv = json.load(f)["server"]
    assert server_argv[server_argv.index("--logs-dir") + 1] == lp["server_logs_dir"]
    for name in LOG_NAMES:
        assert os.path.isfile(os.path.join(lp["server_logs_dir"], name)), name
    with open(os.path.join(lp["server_logs_dir"], "dos_detection.log")) as f:
        assert f.read().count("Phase A issued: handle_digest=") == 2


def test_two_consecutive_runs_do_not_touch_each_other(repo_copy, tmp_path,
                                                      real_repo_logs_untouched):
    root, params = repo_copy
    st_a, cfg_a = _run(root, params, tmp_path / "results", "f02_run_a")
    assert st_a["execution_outcome"] == "EXECUTION_SUCCEEDED", st_a
    run_a_logs = _inventory(cfg_a.lifecycle_paths()["server_logs_dir"])
    assert run_a_logs
    st_b, cfg_b = _run(root, params, tmp_path / "results", "f02_run_b")
    assert st_b["execution_outcome"] == "EXECUTION_SUCCEEDED", st_b
    assert _inventory(cfg_a.lifecycle_paths()["server_logs_dir"]) == run_a_logs
    assert _inventory(cfg_b.lifecycle_paths()["server_logs_dir"]) != run_a_logs


def test_inherited_vdf_trace_file_does_not_leave_the_run(repo_copy, tmp_path, monkeypatch,
                                                          real_repo_logs_untouched):
    """A VDF_TRACE_FILE exported in the caller's environment must not make the run's
    server (or clients) trace into a file outside the run directory; a run-local trace
    is what --enable-trace is for."""
    root, params = repo_copy
    external = tmp_path / "external_trace.log"
    monkeypatch.setenv("VDF_TRACE_FILE", str(external))
    status, cfg = _run(root, params, tmp_path / "results", "f02_trace")
    assert status["execution_outcome"] == "EXECUTION_SUCCEEDED", status
    assert not external.exists()
    with open(cfg.lifecycle_paths()["server_stdout"]) as f:
        assert "VDF research trace logging" not in f.read()
