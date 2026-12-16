"""F-02: --logs-dir keeps the PoW server's logs and default artifacts inside the run's
own directory.

The server runs from a temp copy of src/ (cwd and PYTHONPATH = the copy), so its
default log directory is <copy>/logs and the real <repo>/logs is never written;
the real <repo>/logs is also checked to be untouched.
"""

import hashlib
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

import pytest

from src.pow.server import build_pow_arg_parser
from tests.pow.conftest import PROJECT_ROOT, make_hashcash_record_dict, write_record

LOG_NAMES = ("dos_detection.log", "connections_start.log", "connections_end.log")
POW_DEFAULTS = ("phase_b_verdicts.jsonl", "pow_selector_metrics.json",
                "connections_start.csv", "connections_end_sorted.csv")


def _inventory(path):
    if not os.path.isdir(path):
        return None
    out = {}
    for name in sorted(os.listdir(path)):
        p = os.path.join(path, name)
        if os.path.isfile(p):
            st = os.stat(p)
            with open(p, "rb") as f:
                out[name] = (hashlib.sha256(f.read()).hexdigest(), st.st_mtime_ns,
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
    return copy


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run_pow_server(copy, calibration, out_dir, extra):
    port = _free_port()
    env = {k: v for k, v in os.environ.items() if k != "VDF_TRACE_FILE"}
    env["PYTHONPATH"] = str(copy)
    env["PYTHONUNBUFFERED"] = "1"
    out_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = out_dir / "server.stdout"
    with open(stdout_path, "w") as out:
        proc = subprocess.Popen(
            [sys.executable, "-m", "src.pow.server", "--backend", "hashcash",
             "--calibration-file", calibration, "--allow-test-calibration",
             "--host", "127.0.0.1", "--port", str(port), "--max-conn", "0",
             "--metrics-interval", "1", "--drain-timeout", "5", "--strict-exit",
             "--run-id", "f02-pow-test", *extra],
            cwd=str(copy), env=env, stdout=out, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 30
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


def test_pow_cli_accepts_logs_dir_and_defaults_to_none():
    parser = build_pow_arg_parser()
    base = ["--backend", "hashcash", "--calibration-file", "x.json"]
    assert parser.parse_args(base).logs_dir is None
    assert parser.parse_args(base + ["--logs-dir", "/tmp/x"]).logs_dir == "/tmp/x"


def test_pow_server_logs_dir_holds_every_default_artifact(src_copy, tmp_path,
                                                          repo_logs_untouched):
    calibration = write_record(tmp_path, make_hashcash_record_dict())
    run_a, run_b = tmp_path / "run_a", tmp_path / "run_b"
    rc, out = _run_pow_server(src_copy, calibration, run_a,
                              ["--logs-dir", str(run_a / "server_logs")])
    assert rc == 0, out
    inv_a = _inventory(run_a / "server_logs")
    assert set(LOG_NAMES + POW_DEFAULTS + ("server_metrics.csv",)) <= set(inv_a), inv_a
    rc, out = _run_pow_server(src_copy, calibration, run_b,
                              ["--logs-dir", str(run_b / "server_logs")])
    assert rc == 0, out
    assert _inventory(run_a / "server_logs") == inv_a
    assert not (src_copy / "logs").exists()
    with open(run_b / "server_logs" / "dos_detection.log") as f:
        assert "Phase A issued" in f.read()


def test_pow_server_without_flag_keeps_its_default_locations(src_copy, tmp_path,
                                                             repo_logs_untouched):
    """Backward compatibility: no new flag -> the three logs in <root>/logs and the
    cwd-relative logs/ defaults, as today (cwd = root here)."""
    calibration = write_record(tmp_path, make_hashcash_record_dict())
    rc, out = _run_pow_server(src_copy, calibration, tmp_path / "run", [])
    assert rc == 0, out
    inv = _inventory(src_copy / "logs")
    assert set(LOG_NAMES + POW_DEFAULTS) <= set(inv), inv
