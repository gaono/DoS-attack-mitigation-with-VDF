"""F-02: --logs-dir keeps a VDF server's logs inside the run's own directory.

Every server here runs from a temp copy of src/ (cwd and PYTHONPATH = the copy),
so the module default LOGS_DIR is <copy>/logs and the real <repo>/logs is never
written. The real <repo>/logs is also checked to be untouched.
"""

import hashlib
import logging
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import src.dos.detection_server as ds  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402

LOG_NAMES = ("dos_detection.log", "connections_start.log", "connections_end.log")
DEFAULT_ARTIFACTS = LOG_NAMES + ("phase_b_verdicts.jsonl", "connections_start.csv",
                                 "connections_end_sorted.csv", "server_metrics.csv")


def _inventory(path):
    """sha256, size, mtime_ns, ctime_ns and inode of every file directly in path."""
    if not os.path.isdir(path):
        return None
    out = {}
    for name in sorted(os.listdir(path)):
        p = os.path.join(path, name)
        if os.path.isfile(p):
            st = os.stat(p)
            with open(p, "rb") as f:
                out[name] = (hashlib.sha256(f.read()).hexdigest(), st.st_size, st.st_mtime_ns,
                             st.st_ctime_ns, st.st_ino)
    return out


@pytest.fixture()
def repo_logs_untouched():
    before = _inventory(os.path.join(PROJECT_ROOT, "logs"))
    yield
    assert _inventory(os.path.join(PROJECT_ROOT, "logs")) == before


@pytest.fixture()
def src_copy(tmp_path):
    copy = tmp_path / "repo"
    shutil.copytree(os.path.join(PROJECT_ROOT, "src"), copy / "src",
                    ignore=shutil.ignore_patterns("__pycache__"))
    params = tmp_path / "vdf_params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    return copy, params


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run_server(copy, params, out_dir, extra):
    """Start the server, send one Phase A request, stop it with SIGTERM."""
    port = _free_port()
    env = {k: v for k, v in os.environ.items() if k != "VDF_TRACE_FILE"}
    env["PYTHONPATH"] = str(copy)
    env["PYTHONUNBUFFERED"] = "1"
    out_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = out_dir / "server.stdout"
    with open(stdout_path, "w") as out:
        proc = subprocess.Popen(
            [sys.executable, "-m", "src.dos.detection_server", "--host", "127.0.0.1",
             "--port", str(port), "--protocol-mode", "split", "--selector-mode", "stateful",
             "--growth-model", "constant", "--base-t", "50", "--max-conn", "0",
             "--metrics-interval", "1", "--drain-timeout", "5", "--strict-exit",
             "--params-file", str(params), "--run-id", "f02-test", *extra],
            cwd=str(copy), env=env, stdout=out, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 20
            while "Server listening on" not in stdout_path.read_text():
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise AssertionError(stdout_path.read_text())
                time.sleep(0.05)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(b"A\n")
                assert s.recv(4096)
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=30)
    return rc, stdout_path.read_text()


def test_cli_accepts_logs_dir_and_defaults_to_none():
    parser = ds.build_arg_parser()
    assert parser.parse_args([]).logs_dir is None
    assert parser.parse_args(["--logs-dir", "/tmp/x"]).logs_dir == "/tmp/x"


def test_two_consecutive_runs_with_different_logs_dirs_are_isolated(
        src_copy, tmp_path, repo_logs_untouched):
    copy, params = src_copy
    run_a, run_b = tmp_path / "run_a", tmp_path / "run_b"
    rc_a, out_a = _run_server(copy, params, run_a, ["--logs-dir", str(run_a / "server_logs")])
    assert rc_a == 0, out_a
    inv_a = _inventory(run_a / "server_logs")
    assert set(DEFAULT_ARTIFACTS) <= set(inv_a), inv_a
    rc_b, out_b = _run_server(copy, params, run_b, ["--logs-dir", str(run_b / "server_logs")])
    assert rc_b == 0, out_b
    assert _inventory(run_a / "server_logs") == inv_a  # run B did not touch run A
    assert set(DEFAULT_ARTIFACTS) <= set(_inventory(run_b / "server_logs"))
    assert not (copy / "logs").exists()  # the default directory was never created
    with open(run_b / "server_logs" / "dos_detection.log") as f:
        assert "Phase A issued" in f.read()


def test_explicit_artifact_paths_take_precedence_over_logs_dir(
        src_copy, tmp_path, repo_logs_untouched):
    copy, params = src_copy
    run = tmp_path / "run"
    verdicts = tmp_path / "elsewhere" / "v.jsonl"
    rc, out = _run_server(copy, params, run, ["--logs-dir", str(run / "server_logs"),
                                               "--verdicts-jsonl-path", str(verdicts)])
    assert rc == 0, out
    assert verdicts.is_file()
    assert not (run / "server_logs" / "phase_b_verdicts.jsonl").exists()
    assert (run / "server_logs" / "dos_detection.log").is_file()


def test_server_without_flag_still_writes_to_its_default_logs_dir(
        src_copy, tmp_path, repo_logs_untouched):
    """Backward compatibility: no new flag -> the default <root>/logs, as today."""
    copy, params = src_copy
    rc, out = _run_server(copy, params, tmp_path / "run", [])
    assert rc == 0, out
    inv = _inventory(copy / "logs")
    assert set(DEFAULT_ARTIFACTS) <= set(inv), inv
    assert f"Logging attack detections to {copy / 'logs' / 'dos_detection.log'}" in out


def test_setup_logging_logs_dir_keyword(tmp_path, monkeypatch, repo_logs_untouched):
    """In-process: setup_logging(logs_dir=D) writes only under D; without it the
    (patchable) module constants are used, as the existing tests rely on."""
    patched = tmp_path / "patched"
    for name, base in (("LOGS_DIR", ""), ("ATTACK_LOG_FILENAME", "dos_detection.log"),
                       ("CONN_START_LOG_FILENAME", "connections_start.log"),
                       ("CONN_END_LOG_FILENAME", "connections_end.log")):
        monkeypatch.setattr(ds, name, str(patched / base) if base else str(patched))
    try:
        ds.setup_logging(logs_dir=str(tmp_path / "chosen"))
        assert sorted(os.listdir(tmp_path / "chosen")) == sorted(LOG_NAMES)
        assert not patched.exists()
        ds.setup_logging()
        assert sorted(os.listdir(patched)) == sorted(LOG_NAMES)
    finally:
        for name in ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger"):
            lg = logging.getLogger(name)
            for h in list(lg.handlers):
                h.close()
                lg.removeHandler(h)
