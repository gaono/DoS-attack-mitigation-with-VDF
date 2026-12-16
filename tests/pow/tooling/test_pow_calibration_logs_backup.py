"""F-11: the Gate C2 and c_vdf calibration tools back up <repo>/logs safely.

compat_check.run (Gate C2) and run_vdf_cvdf.run (the c_vdf stage) start their servers
without a run-local logs directory (their only mode), so they back up the three server
logs of <repo>/logs and restore them afterwards. Since F-11:
- the restore first keeps the run's own server logs in <run>/server_logs/;
- SIGTERM unwinds the run (signal handler plus finally), so <repo>/logs is restored and
  the process exits 143; a SIGTERM while the backup is taken or while the run cleans up is
  held until that step ends, and one during the server's readiness wait stops the server;
- SIGKILL cannot be handled: the backup marker it leaves in the logs directory makes the
  next launch refuse (exit 3, before any side effect) instead of silently taking the
  clobbered logs as its baseline.
Pilot runs (run_pilot) never back up <repo>/logs since cc865c1; see
tests/pow/tooling/test_pow_pilot_run_local_logs.py.

Every test redirects the server log constants of src.dos.detection_server to tmp_path.
No server is started (the launchers are replaced), no port is bound, and the real
<repo>/logs is checked to be untouched.
"""

import json
import os
import pathlib
import signal
import subprocess
import sys
import time

import pytest

from experiments.scripts.pow_calibration import compat_check, run_vdf_cvdf, validate_record
from src.dos import detection_server as ds
from src.pow.backends import HASHCASH_FROZEN_MD
from src.vdf import wesolowski_library as vdf_lib

REPO = pathlib.Path(__file__).resolve().parents[3]
RECORD = REPO / "docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261006-1.json"
LOG_ATTRS = {"ATTACK_LOG_FILENAME": "dos_detection.log",
             "CONN_START_LOG_FILENAME": "connections_start.log",
             "CONN_END_LOG_FILENAME": "connections_end.log"}
ORIGINALS = {"dos_detection.log": "pre-existing attack log\n",
             "connections_start.log": "pre-existing start log\n"}  # no connections_end.log
RUN_OWN = {name: f"run-own {name}\n" for name in LOG_ATTRS.values()}
ORIGINAL_MTIME_NS = 1_700_000_000_000_000_000

# Redirects the server log constants, as the fixture does in-process; shared by the children.
_REDIRECT = r"""
import pathlib, sys
repo, tmp = sys.argv[1], pathlib.Path(sys.argv[2])
sys.path.insert(0, repo)
import src.dos.detection_server as ds
logs = tmp / "repo_logs"
ds.LOGS_DIR = str(logs)
for attr, name in {"ATTACK_LOG_FILENAME": "dos_detection.log",
                   "CONN_START_LOG_FILENAME": "connections_start.log",
                   "CONN_END_LOG_FILENAME": "connections_end.log"}.items():
    setattr(ds, attr, str(logs / name))
"""

# A run of either tool whose server launcher writes the run's own logs (as a flag-less
# server does), reports READY and then waits to be terminated.
_RUN_UNTIL_SIGTERM = _REDIRECT + r"""
import json, time
from experiments.scripts.pow_calibration import compat_check, run_vdf_cvdf
tool, argv = sys.argv[3], json.loads(sys.argv[4])

def serve(*_args, **_kwargs):
    for name in ("dos_detection.log", "connections_start.log", "connections_end.log"):
        (logs / name).write_text(f"run-own {name}\n")
    print("READY", flush=True)
    time.sleep(120)
    raise AssertionError("SIGTERM was not delivered")

if tool == "compat_check":
    class FakeServerProcess:
        def __init__(self, argv, cell_dir):
            serve()
    compat_check.ServerProcess = FakeServerProcess
    rc = compat_check.main(argv)
else:
    run_vdf_cvdf.start_vdf_server = serve
    run_vdf_cvdf._free_port = lambda: 1
    rc = run_vdf_cvdf.main(argv)
sys.exit(rc)
"""

# Takes the backup, clobbers the logs as a server would, and waits to be SIGKILLed.
_BACKUP_THEN_WAIT = _REDIRECT + r"""
import time
from experiments.scripts.pow_calibration import run_vdf_cvdf
(tmp / "old").mkdir()
run_vdf_cvdf.backup_repo_logs(tmp / "old" / "logs_backup")
for name in ("dos_detection.log", "connections_start.log", "connections_end.log"):
    (logs / name).write_text("clobbered\n")
print("READY", flush=True)
time.sleep(120)
"""

# A c_vdf run whose flag-less VDF server never listens, so the readiness wait runs until
# its deadline; the stand-in server records its pid (the rest of the argv is ignored).
_READINESS_WAIT = _REDIRECT + r"""
import json
from experiments.scripts.pow_calibration import run_vdf_cvdf
pid_file = tmp / "server.pid"
run_vdf_cvdf._taskset = lambda cpuset: [
    "sh", "-c", f'echo $$ > "{pid_file}.tmp" && mv "{pid_file}.tmp" "{pid_file}" && exec sleep 60',
    "fake-vdf-server"]
sys.exit(run_vdf_cvdf.main(json.loads(sys.argv[3])))
"""

# A run that fails after its server wrote the run's own logs; the cleanup's server stop
# reports READY and takes 2 s, and the SIGTERM arrives during it.
_SIGTERM_DURING_THE_CLEANUP = _REDIRECT + r"""
import json, time
from experiments.scripts.pow_calibration import compat_check, run_vdf_cvdf
tool, argv = sys.argv[3], json.loads(sys.argv[4])

def clobber():
    for name in ("dos_detection.log", "connections_start.log", "connections_end.log"):
        (logs / name).write_text(f"run-own {name}\n")

def slow_stop():
    print("READY", flush=True)
    time.sleep(2)

class FakeProc:
    pid = 0
    returncode = 0
    def poll(self):
        return None
    def kill(self):
        pass
    def wait(self, timeout=None):
        slow_stop()
        return 0

def fail(*_args, **_kwargs):
    raise RuntimeError("the run fails; the cleanup stops the server")

if tool == "compat_check":
    class FakeServerProcess:
        def __init__(self, argv, cell_dir):
            clobber()
            self.proc = FakeProc()
        wait_ready = fail
    compat_check.ServerProcess = FakeServerProcess
    rc = compat_check.main(argv)
else:
    def start(*_args, **_kwargs):
        clobber()
        return FakeProc(), ["fake-vdf-server"], (), 1
    def stop(proc):
        slow_stop()
        return {"exit_code": 0, "killed": False}
    run_vdf_cvdf.start_vdf_server = start
    run_vdf_cvdf.stop_process = stop
    run_vdf_cvdf.run_invocation = fail
    run_vdf_cvdf._free_port = lambda: 1
    rc = run_vdf_cvdf.main(argv)
sys.exit(rc)
"""

# Gate C2 writes its master key, reports READY and takes 2 s; the SIGTERM arrives then.
_SIGTERM_AFTER_THE_KEY = _REDIRECT + r"""
import json, time
from experiments.scripts.pow_calibration import compat_check
real_write = compat_check.write_master_key

def write_then_wait(path):
    real_write(path)
    print("READY", flush=True)
    time.sleep(2)

def launched(*_args, **_kwargs):
    raise AssertionError("SIGTERM was not delivered before the server start")

compat_check.write_master_key = write_then_wait
compat_check.ServerProcess = launched
sys.exit(compat_check.main(json.loads(sys.argv[3])))
"""

# The SIGTERM arrives while the backup marker is being written (READY, then 2 s).
_SIGTERM_DURING_THE_BACKUP = _REDIRECT + r"""
import json, time
from experiments.scripts.pow_calibration import compat_check, run_vdf_cvdf
tool, argv = sys.argv[3], json.loads(sys.argv[4])
real_dump = json.dump

def dump(obj, fh, *args, **kwargs):
    if isinstance(obj, dict) and "backup_dir" in obj:  # the marker of backup_repo_logs
        print("READY", flush=True)
        time.sleep(2)
    return real_dump(obj, fh, *args, **kwargs)

def launched(*_args, **_kwargs):
    raise AssertionError("SIGTERM was not delivered before the server start")

json.dump = dump
compat_check.ServerProcess = launched
run_vdf_cvdf.start_vdf_server = launched
sys.exit((compat_check.main if tool == "compat_check" else run_vdf_cvdf.main)(argv))
"""


def _snap(path):
    """bytes and mtime_ns of every file directly in path (the marker included)."""
    return {p.name: (p.read_bytes(), p.stat().st_mtime_ns)
            for p in sorted(pathlib.Path(path).iterdir()) if p.is_file()}


@pytest.fixture
def repo_logs(tmp_path, monkeypatch):
    real = REPO / "logs"
    real_before = _snap(real) if real.is_dir() else None
    logs = tmp_path / "repo_logs"
    logs.mkdir()
    for name, text in ORIGINALS.items():
        (logs / name).write_text(text)
        os.utime(logs / name, ns=(ORIGINAL_MTIME_NS, ORIGINAL_MTIME_NS))
    monkeypatch.setattr(ds, "LOGS_DIR", str(logs))
    for attr, name in LOG_ATTRS.items():
        monkeypatch.setattr(ds, attr, str(logs / name))
    monkeypatch.delenv("VDF_TRACE_FILE", raising=False)
    yield logs
    assert (_snap(real) if real.is_dir() else None) == real_before


def _write_run_logs(logs):
    """What a flag-less server does to the three files: truncate and write."""
    for name, text in RUN_OWN.items():
        (logs / name).write_text(text)


def _compat_argv(tmp_path):
    frozen_md = tmp_path / "FROZEN.md"
    if not frozen_md.exists():
        (candidate,) = [e for e in validate_record.read_frozen(REPO / HASHCASH_FROZEN_MD)
                        if e["status"] == "candidate"]
        validate_record.append_frozen_line(frozen_md, candidate)
    return ["--calibration-record", str(RECORD), "--cpuset-server", "0", "--cpuset-client", "0",
            "--output-root", str(tmp_path / "out"), "--run-id", "f11",
            "--frozen-md", str(frozen_md)]


def _cvdf_argv(tmp_path):
    params = tmp_path / "params.txt"
    if not params.exists():
        params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    return ["--w", "5000", "--cpuset-server", "0", "--cpuset-client", "0",
            "--warmup-invocations", "0", "--measured-invocations", "1",
            "--output-root", str(tmp_path / "out"), "--run-id", "vdf-f11",
            "--environment-class", "local-development", "--params-file", str(params),
            "--approved-by", "test", "--approved-utc", "2026-10-05T00:00:00Z",
            "--approval-statement", "F-11 test"]


RUN_DIRS = {"compat_check": ("compatibility", "f11"),
            "run_vdf_cvdf": ("calibration", "local-development", "vdf-f11")}


def _start_child(tmp_path, script, *extra, ready_file=None):
    """Starts the child; it is ready once it printed READY (or once ready_file exists)."""
    out = open(tmp_path / "child.out", "w")
    err = open(tmp_path / "child.err", "w")
    env = {k: v for k, v in os.environ.items() if k != "VDF_TRACE_FILE"}
    proc = subprocess.Popen([sys.executable, "-c", script, str(REPO), str(tmp_path), *extra],
                            stdout=out, stderr=err, cwd=str(REPO), env=env)
    out.close()
    err.close()
    deadline = time.monotonic() + 60
    while not (ready_file.exists() if ready_file is not None
               else "READY" in (tmp_path / "child.out").read_text()):
        if proc.poll() is not None or time.monotonic() > deadline:
            proc.kill()
            proc.wait()
            pytest.fail("child never became ready: " + (tmp_path / "child.err").read_text())
        time.sleep(0.05)
    return proc


# ------------------------------------------------------------------ the restore itself

def test_restore_keeps_the_run_logs_and_restores_the_originals(repo_logs, tmp_path):
    before = _snap(repo_logs)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    restore = run_vdf_cvdf.backup_repo_logs(run_dir / "logs_backup",
                                            run_logs_dir=run_dir / "server_logs")
    assert (repo_logs / run_vdf_cvdf.LOGS_BACKUP_MARKER).is_file()
    _write_run_logs(repo_logs)
    restore()
    assert _snap(repo_logs) == before  # bytes and mtimes back; the created file and marker gone
    assert {p.name: p.read_text() for p in (run_dir / "server_logs").iterdir()} == RUN_OWN
    restore()  # idempotent
    assert _snap(repo_logs) == before


def test_an_untouched_original_is_not_kept_as_a_run_log(repo_logs, tmp_path):
    restore = run_vdf_cvdf.backup_repo_logs(tmp_path / "logs_backup",
                                            run_logs_dir=tmp_path / "server_logs")
    (repo_logs / "dos_detection.log").write_text("run-own dos_detection.log\n")
    restore()
    assert sorted(p.name for p in (tmp_path / "server_logs").iterdir()) == ["dos_detection.log"]


def test_restore_resets_the_logs_directory_times(repo_logs, tmp_path):
    # E2E N-09: the marker and the run's files change the directory's mtime; the restore
    # puts the directory's times back as well as the files'
    os.utime(repo_logs, ns=(ORIGINAL_MTIME_NS, ORIGINAL_MTIME_NS))
    restore = run_vdf_cvdf.backup_repo_logs(tmp_path / "logs_backup",
                                            run_logs_dir=tmp_path / "server_logs")
    _write_run_logs(repo_logs)
    assert repo_logs.stat().st_mtime_ns != ORIGINAL_MTIME_NS
    restore()
    assert repo_logs.stat().st_mtime_ns == ORIGINAL_MTIME_NS
    assert repo_logs.stat().st_atime_ns == ORIGINAL_MTIME_NS


def test_restore_removes_a_logs_directory_the_backup_created(tmp_path, monkeypatch):
    # E2E N-09: on a fresh checkout <repo>/logs does not exist; the backup creates it and the
    # restore removes it again, so the suite's F-16 guard sees the tree as it was
    logs = tmp_path / "absent_logs"
    monkeypatch.setattr(ds, "LOGS_DIR", str(logs))
    for attr, name in LOG_ATTRS.items():
        monkeypatch.setattr(ds, attr, str(logs / name))
    restore = run_vdf_cvdf.backup_repo_logs(tmp_path / "logs_backup",
                                            run_logs_dir=tmp_path / "server_logs")
    assert (logs / run_vdf_cvdf.LOGS_BACKUP_MARKER).is_file()
    _write_run_logs(logs)
    restore()
    assert not logs.exists()
    assert {p.name: p.read_text() for p in (tmp_path / "server_logs").iterdir()} == RUN_OWN


def test_a_failed_backup_leaves_no_logs_directory_it_created(tmp_path, monkeypatch):
    logs = tmp_path / "absent_logs"
    monkeypatch.setattr(ds, "LOGS_DIR", str(logs))
    for attr, name in LOG_ATTRS.items():
        monkeypatch.setattr(ds, attr, str(logs / name))
    (tmp_path / "taken").mkdir()  # backup_dir.mkdir(exist_ok=False) fails
    with pytest.raises(FileExistsError):
        run_vdf_cvdf.backup_repo_logs(tmp_path / "taken")
    assert not logs.exists()


def test_a_second_backup_is_refused_while_one_is_outstanding(repo_logs, tmp_path):
    restore = run_vdf_cvdf.backup_repo_logs(tmp_path / "first")
    with pytest.raises(run_vdf_cvdf.UnrestoredLogsBackup):
        run_vdf_cvdf.backup_repo_logs(tmp_path / "second")
    assert not (tmp_path / "second").exists()
    restore()
    assert not (repo_logs / run_vdf_cvdf.LOGS_BACKUP_MARKER).exists()


# ------------------------------------------------------------------ SIGTERM

@pytest.mark.parametrize("tool", ["compat_check", "run_vdf_cvdf"])
def test_sigterm_restores_repo_logs_and_keeps_the_run_logs(tool, repo_logs, tmp_path):
    before = _snap(repo_logs)
    argv = _compat_argv(tmp_path) if tool == "compat_check" else _cvdf_argv(tmp_path)
    proc = _start_child(tmp_path, _RUN_UNTIL_SIGTERM, tool, json.dumps(argv))
    proc.send_signal(signal.SIGTERM)
    rc = proc.wait(timeout=60)
    assert rc == 143, (rc, (tmp_path / "child.err").read_text())
    assert _snap(repo_logs) == before
    run_dir = tmp_path.joinpath("out", *RUN_DIRS[tool])
    assert {p.name: p.read_text() for p in (run_dir / "server_logs").iterdir()} == RUN_OWN
    assert "SIGTERM" in (tmp_path / "child.err").read_text()
    if tool == "compat_check":
        assert not (run_dir / "master.key").exists()


def test_sigterm_during_the_readiness_wait_leaves_no_server(repo_logs, tmp_path):
    before = _snap(repo_logs)
    pid_file = tmp_path / "server.pid"
    proc = _start_child(tmp_path, _READINESS_WAIT, json.dumps(_cvdf_argv(tmp_path)),
                        ready_file=pid_file)
    pid = int(pid_file.read_text())
    try:
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=60)
        assert rc == 143, (rc, (tmp_path / "child.err").read_text())
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)  # the server was stopped (and reaped) before the tool exited
    finally:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    assert _snap(repo_logs) == before
    assert "SIGTERM" in (tmp_path / "child.err").read_text()


@pytest.mark.parametrize("tool", ["compat_check", "run_vdf_cvdf"])
def test_sigterm_during_the_cleanup_still_restores_repo_logs(tool, repo_logs, tmp_path):
    before = _snap(repo_logs)
    argv = _compat_argv(tmp_path) if tool == "compat_check" else _cvdf_argv(tmp_path)
    proc = _start_child(tmp_path, _SIGTERM_DURING_THE_CLEANUP, tool, json.dumps(argv))
    proc.send_signal(signal.SIGTERM)
    rc = proc.wait(timeout=60)
    err = (tmp_path / "child.err").read_text()
    assert rc == 143, (rc, err)
    assert _snap(repo_logs) == before, err  # restored, and the marker removed
    run_dir = tmp_path.joinpath("out", *RUN_DIRS[tool])
    assert {p.name: p.read_text() for p in (run_dir / "server_logs").iterdir()} == RUN_OWN
    assert "cleaned up" in err, err
    if tool == "compat_check":
        assert not (run_dir / "master.key").exists()


def test_sigterm_right_after_the_master_key_still_removes_it(repo_logs, tmp_path):
    before = _snap(repo_logs)
    proc = _start_child(tmp_path, _SIGTERM_AFTER_THE_KEY, json.dumps(_compat_argv(tmp_path)))
    proc.send_signal(signal.SIGTERM)
    rc = proc.wait(timeout=60)
    assert rc == 143, (rc, (tmp_path / "child.err").read_text())
    assert not tmp_path.joinpath("out", *RUN_DIRS["compat_check"], "master.key").exists()
    assert _snap(repo_logs) == before


@pytest.mark.parametrize("tool", ["compat_check", "run_vdf_cvdf"])
def test_sigterm_while_the_backup_is_taken_leaves_no_marker(tool, repo_logs, tmp_path):
    before = _snap(repo_logs)
    argv = _compat_argv(tmp_path) if tool == "compat_check" else _cvdf_argv(tmp_path)
    proc = _start_child(tmp_path, _SIGTERM_DURING_THE_BACKUP, tool, json.dumps(argv))
    proc.send_signal(signal.SIGTERM)
    rc = proc.wait(timeout=60)
    err = (tmp_path / "child.err").read_text()
    assert rc == 143, (rc, err)
    assert _snap(repo_logs) == before, err  # no marker left: the next launch is not refused
    if tool == "compat_check":
        assert not tmp_path.joinpath("out", *RUN_DIRS[tool], "master.key").exists()


@pytest.mark.parametrize("tool", ["compat_check", "run_vdf_cvdf"])
def test_the_sigterm_message_reports_the_state_of_repo_logs(tool, repo_logs, tmp_path,
                                                           monkeypatch, capsys):
    module = compat_check if tool == "compat_check" else run_vdf_cvdf
    argv = _compat_argv(tmp_path) if tool == "compat_check" else _cvdf_argv(tmp_path)
    marker = repo_logs / run_vdf_cvdf.LOGS_BACKUP_MARKER
    leave_marker = []

    def terminated(*_args, **_kwargs):
        if leave_marker:
            marker.write_text("{}")  # the restore did not happen
        raise run_vdf_cvdf.Terminated(signal.SIGTERM)

    monkeypatch.setattr(module, "run", terminated)
    assert module.main(argv) == 143
    err = capsys.readouterr().err
    assert "cleaned up" in err and "NOT restored" not in err, err
    leave_marker.append(True)
    assert module.main(argv) == 143
    err = capsys.readouterr().err
    assert "NOT restored" in err and str(marker) in err and "cleaned up" not in err, err
    marker.unlink()


# ------------------------------------------------------------------ SIGKILL leftovers

def test_leftover_backup_is_reported_on_the_next_launch(repo_logs, tmp_path, monkeypatch,
                                                         capsys):
    proc = _start_child(tmp_path, _BACKUP_THEN_WAIT)
    proc.kill()  # SIGKILL: no handler can run, so the backup is never restored
    proc.wait(timeout=30)
    marker = repo_logs / run_vdf_cvdf.LOGS_BACKUP_MARKER
    assert marker.is_file()
    left = (_snap(repo_logs), _snap(tmp_path / "old" / "logs_backup"))

    def launched(*_args, **_kwargs):
        raise AssertionError("a server was launched despite an unrestored backup")

    monkeypatch.setattr(compat_check, "ServerProcess", launched)
    monkeypatch.setattr(run_vdf_cvdf, "start_vdf_server", launched)
    handler = signal.getsignal(signal.SIGTERM)
    for main, argv in ((compat_check.main, _compat_argv(tmp_path)),
                       (run_vdf_cvdf.main, _cvdf_argv(tmp_path))):
        rc = main(argv)
        err = capsys.readouterr().err
        assert rc == 3, err
        assert "UNRESTORED_LOGS_BACKUP" in err and str(marker) in err, err
        assert str(tmp_path / "old" / "logs_backup") in err, err
        assert not (tmp_path / "out").exists()
        assert (_snap(repo_logs), _snap(tmp_path / "old" / "logs_backup")) == left
        assert signal.getsignal(signal.SIGTERM) == handler
