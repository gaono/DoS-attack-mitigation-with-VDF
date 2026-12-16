"""F-19: Server.start() closes its listening socket on every exit path.

PoWServer has done so since f6e0fe9 (PoWServer._close_listening_socket). Before the
fix, an accept loop that raised (or a bind that failed) left the VDF server's socket
open -- still LISTENING after an accept-loop failure -- until garbage collection, so
an in-process user could not bind the port again. A normal shutdown already closed it
in request_shutdown(); that path, its output and its artifacts are unchanged (the
second close is a no-op).

Servers run in-process on the main thread (start() installs signal handlers, which
only the main thread may do; they are restored afterwards), with logs_dir in
tmp_path (F-02), a temporary params file and no VDF trace, so nothing is written to
the repository; <repo>/logs is checked to be untouched.
"""

import contextlib
import errno
import hashlib
import io
import logging
import os
import signal
import socket
import sys
import threading
import time

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import src.dos.detection_server as ds  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402

N = vdf_lib.generate_rsa_modulus_for_setup(32)
LOGGER_NAMES = ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger")
# Every default artifact of a run with record_lists=off and the metrics sampler on.
DEFAULT_ARTIFACTS = ("dos_detection.log", "connections_start.log", "connections_end.log",
                     "phase_b_verdicts.jsonl", "connections_start.csv",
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
                out[name] = (hashlib.sha256(f.read()).hexdigest(), st.st_size,
                             st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
    return out


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _rebind_error(port):
    """None if a new server socket (SO_REUSEADDR, as start() sets it) can bind and
    listen on 127.0.0.1:port now, else the OSError. A socket still LISTENING on the
    port refuses the bind even with SO_REUSEADDR (socket(7)); the option only
    tolerates the TIME_WAIT of a connection the server closed."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", port))
        probe.listen(1)
        return None
    except OSError as e:
        return e
    finally:
        probe.close()


@pytest.fixture()
def env(tmp_path, monkeypatch):
    repo_logs = os.path.join(PROJECT_ROOT, "logs")
    before = _inventory(repo_logs)
    monkeypatch.delenv("VDF_TRACE_FILE", raising=False)
    # _cleanup() calls logging.shutdown(); keep the test runner's handlers open.
    monkeypatch.setattr(ds.logging, "shutdown", lambda: None)
    saved = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    params = tmp_path / "params.txt"
    params.write_text(f"{N}\n2\n")
    built = []
    yield {"logs": tmp_path / "logs", "params": params, "built": built}
    for s, h in saved.items():
        signal.signal(s, h)
    for server in built:
        if server.server_socket is not None:
            server.server_socket.close()  # left open before the fix; never outlives the test
        for f in (server._stream_start_file, server._stream_end_file):
            if f is not None and not f.closed:
                f.close()
        server._close_verdict_writer()
        if server._metrics_sampler is not None:
            server._metrics_sampler.close()
    for name in LOGGER_NAMES:
        lg = logging.getLogger(name)
        for h in list(lg.handlers):
            h.close()
            lg.removeHandler(h)
    assert _inventory(repo_logs) == before


def _server(env, port, **kw):
    args = dict(host="127.0.0.1", port=port, time_window=60, max_conn=5,
                growth_model="constant", randomness_factor=0.0, hold_time=0,
                params_file=str(env["params"]), base_t=100, drain_timeout=5,
                logs_dir=str(env["logs"]))
    args.update(kw)
    with contextlib.redirect_stdout(io.StringIO()):
        server = ds.Server(**args)
    env["built"].append(server)
    return server


def _start(server, *helpers):
    """Runs start() on the main thread with the helper threads; joins them inside the
    capture so their prints are kept. Returns (exit status, stdout lines)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        for t in helpers:
            t.start()
        status = server.start()
        for t in helpers:
            t.join(timeout=15)
    return status, out.getvalue().splitlines()


def _client(server, port, received):
    """Connects once the server listens and records what it sends; if it never
    accepts, stops the server so that start() cannot block the test."""
    def run():
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=2)
            except OSError:
                time.sleep(0.02)
                continue
            with s:
                try:
                    received.append(s.recv(64))
                except OSError:
                    received.append(None)
            return
        server.request_shutdown("test watchdog: no connection")
    return threading.Thread(target=run, daemon=True)


def _termination(lines):
    (line,) = [l for l in lines if l.startswith("[*] TERMINATION ")]
    return line


# --- the defect: failure paths (fail before the fix) -----------------------------------

def test_accept_loop_exception_closes_the_listening_socket(env):
    """Mirror of the PoW S-7 test (f6e0fe9): the accept loop raises, start() still
    closes the listening socket, before the drain, so the port can be bound again."""
    port = _free_port()
    server = _server(env, port)
    at_cleanup = []
    real_cleanup = server._cleanup

    def boom(conn, addr):
        conn.close()
        raise RuntimeError("injected accept-loop failure")

    def spy_cleanup():
        at_cleanup.append(server.server_socket.fileno())
        real_cleanup()

    server._handle_client = boom
    server._cleanup = spy_cleanup
    status, lines = _start(server, _client(server, port, []))
    assert status == ds.EXIT_SERVER_FAILURE
    assert _termination(lines) == (
        "[*] TERMINATION reason=server error: RuntimeError: injected accept-loop failure "
        "target_reached=False completed=0 expected=none drained=0/0 output=complete "
        "failure=1 exit=1")
    assert sorted(os.listdir(env["logs"])) == sorted(DEFAULT_ARTIFACTS)
    assert _rebind_error(port) is None          # before the fix: EADDRINUSE (still listening)
    assert server.server_socket.fileno() == -1  # closed by start(), not by the test
    assert at_cleanup == [-1]                   # closed before _cleanup() drains, as PoW


def test_accept_oserror_closes_the_listening_socket(env, monkeypatch):
    """accept() itself failing while the server runs (EMFILE) takes the same path."""
    port = _free_port()
    server = _server(env, port)

    class AcceptFails(socket.socket):
        def accept(self):
            raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))

    with monkeypatch.context() as m:
        m.setattr(ds.socket, "socket", AcceptFails)  # only while start() runs
        status, lines = _start(server)
    assert status == ds.EXIT_SERVER_FAILURE
    assert (f"reason=server error: OSError: [Errno {errno.EMFILE}] "
            f"{os.strerror(errno.EMFILE)} ") in _termination(lines)
    assert _rebind_error(port) is None
    assert server.server_socket.fileno() == -1


def test_bind_failure_closes_the_server_socket(env):
    """bind() failing (port taken) leaves start() by the same except/finally; the
    unbound socket's descriptor is released too (before the fix only the descriptor
    leaked: the socket never listened)."""
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        server = _server(env, port)
        status, lines = _start(server)
    assert status == ds.EXIT_SERVER_FAILURE
    assert f"reason=server error: OSError: [Errno {errno.EADDRINUSE}] " in _termination(lines)
    assert server.server_socket.fileno() == -1


# --- backward compatibility: normal shutdowns are unchanged (pass before and after) ----

def test_requested_shutdown_is_unchanged(env):
    """The SIGINT/SIGTERM, --idle-timeout and --shutdown-after path: request_shutdown()
    closes the socket; the extra close in start() is a silent no-op."""
    port = _free_port()
    server = _server(env, port)  # record_lists off and the metrics sampler on, as defaults
    stop = threading.Timer(0.3, server.request_shutdown, args=("test shutdown",))
    status, lines = _start(server, stop)
    assert status == ds.EXIT_OK
    assert [l for l in lines if l.startswith("[!]")] == []
    assert "[*] Shutdown requested: test shutdown" in lines
    assert _termination(lines) == (
        "[*] TERMINATION reason=test shutdown target_reached=False completed=0 "
        "expected=none drained=0/0 output=complete failure=none exit=0")
    assert "[*] Server shutdown complete." in lines
    assert sorted(os.listdir(env["logs"])) == sorted(DEFAULT_ARTIFACTS)
    assert _rebind_error(port) is None
    assert server.server_socket.fileno() == -1


def test_shutdown_after_target_is_unchanged(env):
    """--shutdown-after: a handler thread closes the socket while the main thread is in
    accept(); the granted connection is recorded; exit 0."""
    port = _free_port()
    server = _server(env, port, shutdown_after=1, metrics_interval=0)
    received = []
    status, lines = _start(server, _client(server, port, received))
    assert status == ds.EXIT_OK and received == [b"Welcome!\n"]
    assert [l for l in lines if l.startswith("[!]")] == []
    term = _termination(lines)
    assert term.startswith("[*] TERMINATION reason=completed connection target reached "
                           "target_reached=True completed=1 expected=1 drained=")
    assert term.endswith(" output=complete failure=none exit=0")
    with open(env["logs"] / "connections_end_sorted.csv") as f:
        rows = f.read().splitlines()
    assert len(rows) == 2 and ",Access Granted," in rows[1]
    assert _rebind_error(port) is None
    assert server.server_socket.fileno() == -1
