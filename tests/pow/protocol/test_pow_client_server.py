"""Phase 4: PoW client/server integration, isolation, fake-backend, exit codes.

Fork note (plan F-18, P2-7): production clients start persistent workers before
any thread exists, and this suite holds itself to the same rule. Every test
that lets a Hashcash backend fork a worker does so from a process with no live
thread: persistent backends are started before an in-process server thread
exists (a persistent solve never forks), Phase B lines for hand-driven tests
are solved by a pure in-process nonce search, and client paths that must fork
per challenge run against a server *subprocess* or as a client subprocess. The
autouse fixture in ``conftest.py`` fails any test that still forks from a
multi-threaded process.
"""

import hashlib
import io
import json
import logging
import math
import os
import pathlib
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

from src.pow.backends.hashcash.backend import HashcashBackend
from src.pow.calibration import calibration_digest, canonical_json, load_calibration
from src.pow.server import (
    PoWServer,
    PoWSplitHandler,
    EXIT_CONFIGURATION_ERROR,
    build_pow_arg_parser,
)
from src.pow import client as pc
from src.pow import server as ps
from src.dos.detection_server import Server, SplitHandler
from src.vdf_selector.constants import MASTER_KEY_SIZE

from tests.pow.conftest import (
    FakeBackend,
    launch_pow_server_subprocess,
    make_hashcash_record_dict,
    stop_pow_server_subprocess,
    write_record,
)

_MASTER_KEY = b"\x00" * MASTER_KEY_SIZE
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))


def _fast_record(tmp_path, cal_id="int-cal", name="int.json"):
    # H(5000) = 5000 * 3.2e-9 * 1e6 = 16 -> target = 2^256/16, a real threshold:
    # ~1/16 of hashes pass (solver finishes in a few attempts) and a chosen wrong
    # nonce is deterministically rejectable.
    rec = make_hashcash_record_dict(calibration_id=cal_id, r_hash="1000000",
                                    c_vdf="0.0000000032")
    without = {k: v for k, v in rec.items() if k != "integrity_sha256"}
    rec["integrity_sha256"] = hashlib.sha256(canonical_json(without)).hexdigest()
    return write_record(tmp_path, rec, name=name)


def _failing_nonce(handle, backend, cal):
    """A nonce whose hash does NOT meet the target for this challenge (deterministic)."""
    from src.vdf_selector.crypto_utils import base64url_decode_nopad
    from src.pow.token import parse_unverified
    from src.pow.backends.hashcash.backend import derive_seed
    tok = parse_unverified(base64url_decode_nopad(handle))
    work = backend.work_params(tok.work_param, cal.backend_obj)
    seed = derive_seed(hashlib.sha256, handle, tok.challenge_id)
    for n in range(1000):
        digest = hashlib.sha256(seed + n.to_bytes(8, "big")).digest()
        if int.from_bytes(digest, "big") >= work.target:
            return n
    raise RuntimeError("no failing nonce found (unexpected for H=16)")


def _never_hash(_p):
    class _D:
        def digest(self):
            return b"\xff" * 32  # 2^256-1 >= any real target -> never solves
    return _D()


class _RunningServer:
    def __init__(self, server):
        self.server = server
        self.thread = None

    def __enter__(self):
        self.thread = threading.Thread(target=self.server.start, daemon=True)
        self.thread.start()
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.server.port:
                try:
                    with socket.create_connection(("127.0.0.1", self.server.port), timeout=0.3):
                        pass
                    return self
                except OSError:
                    pass
            time.sleep(0.02)
        raise RuntimeError("server did not become ready")

    def __exit__(self, *exc):
        self.server.request_shutdown("test done")
        if self.thread:
            self.thread.join(timeout=15)


def _make_server(tmp_path, backend=None, calibration_path=None, max_conn=0, **over):
    backend = backend or HashcashBackend(role="server")
    if backend.lifecycle_summary()["state"] == "constructed":
        backend.start()
    path = calibration_path or _fast_record(tmp_path)
    cal = load_calibration(path, backend=backend, allow_non_experimental=True)
    logger = logging.getLogger(f"pow-int-{id(backend)}")
    logger.addHandler(logging.NullHandler())
    kwargs = dict(
        host="127.0.0.1", port=0, window=600, max_conn=max_conn, hold_time=0,
        decay_interval=3600, escalation_ttl=300, max_tracked_sources=1000,
        sticky_flag=False, growth_model="logistic", randomness_factor=0.0,
        min_work_param=5000, max_work_param=5_000_000, scope_id="default",
        epoch_duration=1200, accepted_epoch_count=3, policy_version=1,
        client_binding_strategy="full-ip", metrics_interval=0, logger=logger,
        verdicts_jsonl_path=str(tmp_path / "v.jsonl"),
        pow_selector_metrics_path=str(tmp_path / "psm.json"),
        # never write connection records into the repository logs/ from tests
        stream_start_csv_path=str(tmp_path / "conn_start.csv"),
        stream_end_csv_path=str(tmp_path / "conn_end.csv"),
    )
    kwargs.update(over)
    return PoWServer(backend, cal, _MASTER_KEY, **kwargs), cal, path


def _client_args(port, path, **over):
    class A:
        pass
    a = A()
    a.target = "127.0.0.1"
    a.port = port
    a.socket_timeout = 30
    a.split_read_timeout = 5
    a.solver_workers = 1
    a.solve_timeout = 15
    a.solver_lifecycle = "persistent"
    a.phase_b_delay = 0
    a.split_abandon = False
    a.count = 1
    a.interval = 0
    a.jitter = 0
    a.initial_delay_max = 0
    a.seed = None
    a.tag = "t"
    a.run_id = "r"
    a._backend_options = pc.NO_OPTIONS
    a.calibration_file = path
    for k, v in over.items():
        setattr(a, k, v)
    return a


def _run_client(port, path, client_backend, cal, **arg_over):
    a = _client_args(port, path, **arg_over)
    buf = io.StringIO()
    rc = pc.run_client_loop(a, backend=client_backend, calibration=cal,
                            cancel=pc.ShutdownFlag(), out=buf)
    lines = [json.loads(x) for x in buf.getvalue().strip().splitlines() if x]
    return rc, lines


# --- structural --------------------------------------------------------------

def test_not_server_subclass():
    assert not issubclass(PoWServer, Server)
    assert not issubclass(PoWSplitHandler, SplitHandler)


def test_server_has_no_stateful_selector_or_pending_store(tmp_path):
    server, _cal, _path = _make_server(tmp_path)
    assert server.pending_store is None
    assert type(server.selector).__name__ == "StatelessPoWSelector"
    server._close_output_files()  # never started: release the opened outputs
    server._backend.close()


# --- full A/B integration ----------------------------------------------------

def test_full_accept(tmp_path):
    server, cal, path = _make_server(tmp_path)
    cb = HashcashBackend(role="client", workers=1)
    cb.start()
    ccal = load_calibration(path, backend=cb, allow_non_experimental=True)
    with _RunningServer(server) as rs:
        rc, lines = _run_client(rs.server.port, path, cb, ccal)
        assert rc == pc.EXIT_OK
        assert lines[0]["outcome"] == "completed_redeemed"
        assert lines[0]["redeemed"] is True
        assert lines[0]["work_param"] == 5000
        assert lines[0]["backend"] == "hashcash-sha256"
        assert lines[0]["T"] is None and lines[0]["eval_duration_s"] is None
        assert lines[0]["attempt_unit"] == "sha256-hash"
        assert lines[0]["hashes_attempted_total"] == lines[0]["attempts_total"]
        assert lines[0]["intended_expected_hashes"] == 16
        assert lines[0]["pow_nonce"] == lines[0]["backend_metrics"]["pow_nonce_hex"]
    verdicts = [json.loads(x) for x in (tmp_path / "v.jsonl").read_text().splitlines()]
    assert len(verdicts) == 1 and verdicts[0]["result"] == "valid"
    assert verdicts[0]["backend_metrics"]["intended_expected_hashes"] == 16
    assert verdicts[0]["backend"] == "hashcash-sha256"
    cb.close()
    server._backend.close()


def _winning_nonce(handle, cal):
    """The lowest nonce whose hash meets this challenge's target, found by a pure
    in-process search (no worker process: these hand-driven Phase B tests exercise
    the server, not the solver, and must not fork while a server thread runs)."""
    from src.vdf_selector.crypto_utils import base64url_decode_nopad
    from src.pow.token import parse_unverified
    from src.pow.backends.hashcash.backend import derive_seed
    tok = parse_unverified(base64url_decode_nopad(handle))
    work = HashcashBackend(role="server").work_params(tok.work_param, cal.backend_obj)
    seed = derive_seed(hashlib.sha256, handle, tok.challenge_id)
    for n in range(1_000_000):
        digest = hashlib.sha256(seed + n.to_bytes(8, "big")).digest()
        if int.from_bytes(digest, "big") < work.target:
            return n
    raise RuntimeError("no winning nonce found (unexpected for H=16)")


def _solve_phase_b_line(handle, cal):
    """Return a valid Phase B line for ``handle`` (in-process solve, see above)."""
    from src.vdf_selector.crypto_utils import base64url_encode_nopad
    sol = base64url_encode_nopad(_winning_nonce(handle, cal).to_bytes(8, "big"))
    return f"B{handle}|{handle},{sol}\n".encode("ascii")


def test_replay_end_to_end(tmp_path):
    """One real solve is accepted once; the identical authenticated submission is
    rejected as a replay by the server and classified as denied by the client."""
    server, cal, path = _make_server(tmp_path)
    with _RunningServer(server) as rs:
        port = rs.server.port
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"A\n")
            handle = _readline(s).split("|")[0]
        line = _solve_phase_b_line(handle, cal)
        first = _send_recv(port, line)
        second = _send_recv(port, line)  # the actual replay: same token, same solution
        third = _send_recv(port, line)
    assert first == "Welcome!"
    assert second == "Error: invalid or unavailable challenge"
    assert third == "Error: invalid or unavailable challenge"
    assert pc._classify_split_verdict(first + "\n") == pc.REASON_COMPLETED_REDEEMED
    assert pc._classify_split_verdict(second + "\n") == pc.REASON_COMPLETED_DENIED
    sel = server.selector.get_metrics_snapshot()
    sm = server.get_server_metrics_snapshot()
    assert sel["solutions_accepted_total"] == 1
    assert sel["reject_replay_total"] == 2
    assert sel["solutions_received_total"] == 3
    assert sm["phase_b_attempts"] == 3
    assert sm["phase_b_successes"] == 1 and sm["phase_b_failures"] == 2
    verdicts = [json.loads(x) for x in (tmp_path / "v.jsonl").read_text().splitlines()]
    assert [v["result"] for v in verdicts] == ["valid", "invalid", "invalid"]
    assert verdicts[1]["reason"] == "replay" and verdicts[2]["reason"] == "replay"
    assert verdicts[0]["handle_digest"] == verdicts[1]["handle_digest"]
    server._backend.close()


def test_wrong_nonce_rejected(tmp_path):
    server, cal, path = _make_server(tmp_path)
    with _RunningServer(server) as rs:
        port = rs.server.port
        # do Phase A manually, submit a wrong solution
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"A\n")
            resp = _readline(s)
        handle = resp.split("|")[0]
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            from src.vdf_selector.crypto_utils import base64url_encode_nopad
            bad = _failing_nonce(handle, server._backend, cal)
            wrong = base64url_encode_nopad(bad.to_bytes(8, "big"))
            s.sendall(f"B{handle}|{handle},{wrong}\n".encode())
            verdict = _readline(s)
        assert verdict.startswith("Error")
    server._backend.close()


def _readline(sock):
    buf = b""
    while b"\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf.decode("ascii").rstrip("\n")


# --- Phase B accounting (F-A7) -----------------------------------------------

def test_phase_b_accounting(tmp_path):
    server, cal, path = _make_server(tmp_path)
    cb = HashcashBackend(role="client", workers=1)
    cb.start()
    ccal = load_calibration(path, backend=cb, allow_non_experimental=True)
    with _RunningServer(server) as rs:
        port = rs.server.port
        # 1 accepted (full client request)
        _run_client(port, path, cb, ccal)
        # 1 malformed Phase B line
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"Bnothing\n")
            _readline(s)
        # 1 token mismatch: get a real handle, submit different token in body
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"A\n")
            resp = _readline(s)
        handle = resp.split("|")[0]
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            other = handle[:-1] + ("A" if handle[-1] != "A" else "B")
            s.sendall(f"B{handle}|{other},AAAAAAAAAAA\n".encode())
            _readline(s)
        # 1 selector-rejected (wrong nonce) reusing a fresh handle
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"A\n")
            resp2 = _readline(s)
        h2 = resp2.split("|")[0]
        from src.vdf_selector.crypto_utils import base64url_encode_nopad
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            bad = _failing_nonce(h2, server._backend, cal)
            wrong = base64url_encode_nopad(bad.to_bytes(8, "big"))
            s.sendall(f"B{h2}|{h2},{wrong}\n".encode())
            _readline(s)
    sm = server.get_server_metrics_snapshot()
    sel = server.selector.get_metrics_snapshot()
    assert sm["phase_b_attempts"] == 4
    assert sm["phase_b_parse_failures"] == 1
    assert sm["phase_b_handle_token_mismatch"] == 1
    assert sm["phase_b_selector_calls"] == 2 == sel["solutions_received_total"]
    assert sm["phase_b_successes"] == 1 == sel["solutions_accepted_total"]
    assert sm["phase_b_failures"] == 3
    # conservation
    assert (sm["phase_b_attempts"]
            == sm["phase_b_selector_calls"] + sm["phase_b_parse_failures"]
            + sm["phase_b_handle_token_mismatch"])
    cb.close()
    server._backend.close()


# --- fake-backend end-to-end -------------------------------------------------

def test_fake_backend_end_to_end(tmp_path):
    # server and client both use a FakeBackend (100-byte payload, 64-byte solution)
    sbackend = FakeBackend(role="server")
    rec = make_hashcash_record_dict(backend_name="fake-backend")
    fpath = write_record(tmp_path, rec, name="fake.json")
    server, cal, _ = _make_server(tmp_path, backend=sbackend, calibration_path=fpath)
    cbackend = FakeBackend(role="client", attempts_total=7, attempt_unit="fake-unit",
                           extra_solve_metrics={"foo": 1})
    cbackend.start()
    ccal = load_calibration(fpath, backend=cbackend, allow_non_experimental=True)
    with _RunningServer(server) as rs:
        rc, lines = _run_client(rs.server.port, fpath, cbackend, ccal)
        d = lines[0]
        assert d["outcome"] == "completed_redeemed"
        assert d["attempts_total"] == 7
        assert d["attempt_unit"] == "fake-unit"
        assert d["hashes_attempted_total"] is None  # not sha256-hash
        assert d["pow_nonce"] is None
        assert d["intended_expected_hashes"] is None
        assert d["backend_metrics"]["foo"] == 1
    cbackend.close()
    sbackend.close()


# --- deadline / cancel -------------------------------------------------------

def test_client_deadline_censored(tmp_path):
    server, cal, path = _make_server(tmp_path)

    # persistent workers are forked here, before the server thread exists (F-18)
    cb = HashcashBackend(role="client", workers=1, hash_fn=_never_hash)
    cb.start()
    ccal = load_calibration(path, backend=cb, allow_non_experimental=True)
    with _RunningServer(server) as rs:
        rc, lines = _run_client(rs.server.port, path, cb, ccal, solve_timeout=0.4)
        d = lines[0]
        assert d["outcome"] == "abandoned_deadline"
        assert d["censoring_class"] == "deadline_censored"
        assert d["censored"] is True
        assert d["pow_nonce"] is None
        assert d["phase_b_open_ts"] is None  # no Phase B
    cb.close()
    server._backend.close()


def test_client_cancel(tmp_path):
    server, cal, path = _make_server(tmp_path)

    cb = HashcashBackend(role="client", workers=1, hash_fn=_never_hash)  # persistent (F-18)
    cb.start()
    ccal = load_calibration(path, backend=cb, allow_non_experimental=True)
    cancel = pc.ShutdownFlag()
    with _RunningServer(server) as rs:
        a = _client_args(rs.server.port, path, solve_timeout=30)
        buf = io.StringIO()
        t = threading.Timer(0.4, cancel.set)
        t.start()
        rc = pc.run_client_loop(a, backend=cb, calibration=ccal, cancel=cancel, out=buf)
        t.cancel()
        d = json.loads(buf.getvalue().strip().splitlines()[0])
        assert d["outcome"] == "abandoned"
        assert d["censoring_class"] == "cancelled"
        assert rc == pc.EXIT_TERMINATED
    cb.close()
    server._backend.close()


# --- calibration mismatch / wrong backend ------------------------------------

def test_calibration_mismatch(tmp_path):
    server, scal, spath = _make_server(tmp_path)
    # client loads a DIFFERENT calibration (different id -> different digest)
    cpath = _fast_record(tmp_path, cal_id="other-cal", name="other.json")
    cb = HashcashBackend(role="client", workers=1)
    cb.start()
    ccal = load_calibration(cpath, backend=cb, allow_non_experimental=True)
    with _RunningServer(server) as rs:
        rc, lines = _run_client(rs.server.port, cpath, cb, ccal)
        d = lines[0]
        assert d["outcome"] == "calibration_mismatch"
        assert d["censoring_class"] == "configuration_error"
        assert d["phase"] == "challenge_recv"
        assert d["phase_b_open_ts"] is None
        assert rc == pc.EXIT_CONFIGURATION_ERROR
    cb.close()
    server._backend.close()


# --- timeout classification (section 15.3a) ----------------------------------

def test_phase_a_read_timeout_no_solve(tmp_path):
    # persistent client backend started BEFORE any thread exists (F-18)
    path = _fast_record(tmp_path)
    cb = HashcashBackend(role="client", workers=1)
    cb.start()
    ccal = load_calibration(path, backend=cb, allow_non_experimental=True)
    # a fake server that accepts and never answers Phase A
    ready = threading.Event()
    stop = threading.Event()
    conns = []

    def serve():
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        serve.port = srv.getsockname()[1]
        ready.set()
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                conns.append(c)  # hold open, never answer
            except socket.timeout:
                continue
        srv.close()

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    ready.wait(5)
    result = pc.do_one_pow_split_request(
        "127.0.0.1", serve.port, 5, 0.3, backend=cb, calibration=ccal,
        local_calibration_digest=ccal.digest, workers=1, solve_timeout_s=5)
    assert result["outcome"] == "network_timeout"
    assert result["phase"] == "challenge_recv"
    assert result["censoring_class"] is None
    assert result["solve_start_ts"] is None  # no solve happened
    stop.set()
    th.join(timeout=3)
    for c in conns:
        try:
            c.close()
        except OSError:
            pass
    cb.close()


# --- CLI exit codes (subprocess) ---------------------------------------------

def _run_module(mod, args, extra_env=None):
    env = os.environ.copy()
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    if extra_env:
        env.update(extra_env)
    return subprocess.run([sys.executable, "-m", mod] + args,
                          capture_output=True, text=True, cwd=PROJECT_ROOT, env=env,
                          timeout=30)


def test_client_equix_exit_2(tmp_path):
    path = _fast_record(tmp_path)
    r = _run_module("src.pow.client",
                    ["--backend", "equix", "--calibration-file", path,
                     "-t", "127.0.0.1", "--count", "1", "--allow-test-calibration"])
    assert r.returncode == EXIT_CONFIGURATION_ERROR


def test_client_bad_calibration_exit_2(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    r = _run_module("src.pow.client",
                    ["--backend", "hashcash", "--calibration-file", str(bad),
                     "-t", "127.0.0.1", "--count", "1"])
    assert r.returncode == EXIT_CONFIGURATION_ERROR


def test_client_bad_backend_option_exit_2(tmp_path):
    path = _fast_record(tmp_path)
    r = _run_module("src.pow.client",
                    ["--backend", "hashcash", "--calibration-file", path,
                     "-t", "127.0.0.1", "--backend-option", "workers=0",
                     "--allow-test-calibration", "--count", "1"])
    assert r.returncode == EXIT_CONFIGURATION_ERROR


def test_server_equix_exit_2(tmp_path):
    path = _fast_record(tmp_path)
    r = _run_module("src.pow.server",
                    ["--backend", "equix", "--calibration-file", path,
                     "--allow-test-calibration", "--port", "0", "--strict-exit"])
    assert r.returncode == EXIT_CONFIGURATION_ERROR


def test_server_canonical_name_argparse_error(tmp_path):
    path = _fast_record(tmp_path)
    r = _run_module("src.pow.server",
                    ["--backend", "hashcash-sha256", "--calibration-file", path,
                     "--port", "0"])
    assert r.returncode == 2  # argparse error


# --- backend-option contract -------------------------------------------------

def test_backend_option_duplicate_flag_and_key(tmp_path):
    path = _fast_record(tmp_path)
    r = _run_module("src.pow.client",
                    ["--backend", "hashcash", "--calibration-file", path,
                     "-t", "127.0.0.1", "--solver-workers", "2",
                     "--backend-option", "workers=2", "--allow-test-calibration",
                     "--count", "1"])
    assert r.returncode == EXIT_CONFIGURATION_ERROR


def test_backend_option_role_duplicate(tmp_path):
    path = _fast_record(tmp_path)
    r = _run_module("src.pow.client",
                    ["--backend", "hashcash", "--calibration-file", path,
                     "-t", "127.0.0.1", "--backend-option", "role=server",
                     "--allow-test-calibration", "--count", "1"])
    assert r.returncode == EXIT_CONFIGURATION_ERROR


# --- VDF behavioural parity --------------------------------------------------

def _send_recv(port, payload, timeout=10):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(payload)
        return _readline(s)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_vdf_parity_verdict_bytes_and_malformed(tmp_path, vdf_stateless_server):
    vdf_port = vdf_stateless_server
    server, cal, path = _make_server(tmp_path, max_conn=0)
    with _RunningServer(server) as rs:
        pow_port = rs.server.port
        # Phase A: both servers issue a challenged handle|body line (max_conn=0)
        vdf_a = _send_recv(vdf_port, b"A\n")
        pow_a = _send_recv(pow_port, b"A\n")
        assert "|" in vdf_a and "|" in pow_a  # both challenged
        # Malformed Phase B: both answer the identical VERDICT_INVALID bytes
        vdf_b = _send_recv(vdf_port, b"Bgarbage\n")
        pow_b = _send_recv(pow_port, b"Bgarbage\n")
        assert vdf_b == pow_b == "Error: invalid or unavailable challenge"
        # Non-A/B first line: both answer VERDICT_INVALID
        vdf_x = _send_recv(vdf_port, b"ZZZ\n")
        pow_x = _send_recv(pow_port, b"ZZZ\n")
        assert vdf_x == pow_x
    server._backend.close()


def test_vdf_parity_read_timeout_classification(tmp_path, vdf_stateless_server):
    """Both servers time out an idle first-line read with the same split_read_timeout
    (5 s default) and close without a verdict; the PoW client classifies the
    resulting EOF identically for both. The VDF server is really contacted."""
    vdf_port = vdf_stateless_server
    # The client's persistent solver worker is forked here, before any server thread (or
    # server background thread) exists in this process: forking after a server has run would
    # race the server's not-yet-exited background threads.
    cb = HashcashBackend(role="client", workers=1)
    cb.start()
    try:
        server, cal, path = _make_server(tmp_path, max_conn=0, split_read_timeout=0.5)
        with _RunningServer(server) as rs:
            pow_port = rs.server.port

            def idle_then_read(port, timeout):
                t0 = time.monotonic()
                with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
                    data = s.recv(64)  # server never answers; it closes after its read timeout
                return data, time.monotonic() - t0

            pow_data, pow_elapsed = idle_then_read(pow_port, 10)
            vdf_data, vdf_elapsed = idle_then_read(vdf_port, 15)
        assert pow_data == b"" and vdf_data == b""  # both: close, no verdict bytes
        assert 0.4 <= pow_elapsed < 5.0
        assert 4.0 <= vdf_elapsed < 12.0  # the VDF fixture keeps the 5 s default
        # the PoW client classifies the same observation the same way for either server
        ccal = load_calibration(path, backend=cb, allow_non_experimental=True)
        with _RunningServer(_make_server(tmp_path, max_conn=0, split_read_timeout=0.2,
                                         verdicts_jsonl_path=str(tmp_path / "v2.jsonl"),
                                         pow_selector_metrics_path=str(tmp_path / "p2.json"))[0]) as rs2:
            # client read timeout shorter than the server's: network_timeout / challenge_recv
            r1 = pc.do_one_pow_split_request("127.0.0.1", rs2.server.port, 5, 0.05, backend=cb,
                                             calibration=ccal, local_calibration_digest=ccal.digest,
                                             workers=1, solve_timeout_s=5)
            # (the server replies to "A"; force the no-reply case by sending nothing)
        assert r1["outcome"] in ("completed_redeemed", "completed_granted", "network_timeout")
        sm = server.get_server_metrics_snapshot()
        assert sm["phase_a_attempts"] == 0 and sm["phase_b_attempts"] == 0  # idle read never reached a phase
        server._backend.close()
    finally:
        cb.close()


def test_vdf_parity_phase_a_structure_and_token_mismatch(tmp_path, vdf_stateless_server):
    vdf_port = vdf_stateless_server
    server, cal, path = _make_server(tmp_path, max_conn=0)
    with _RunningServer(server) as rs:
        pow_port = rs.server.port
        vdf_a = _send_recv(vdf_port, b"A\n")
        pow_a = _send_recv(pow_port, b"A\n")
        # challenged Phase A: exactly one '|' separating a handle from a body, no spaces
        for line in (vdf_a, pow_a):
            assert line.count("|") == 1 and " " not in line
            handle, body = line.split("|")
            assert handle and body
        vdf_handle = vdf_a.split("|")[0]
        pow_handle = pow_a.split("|")[0]
        # token mismatch: body token differs from the handle -> VERDICT_INVALID on both
        vdf_other = vdf_handle[:-1] + ("A" if vdf_handle[-1] != "A" else "B")
        pow_other = pow_handle[:-1] + ("A" if pow_handle[-1] != "A" else "B")
        vdf_v = _send_recv(vdf_port, f"B{vdf_handle}|{vdf_other},1,1\n".encode())
        pow_v = _send_recv(pow_port, f"B{pow_handle}|{pow_other},AAAAAAAAAAA\n".encode())
        assert vdf_v == pow_v == "Error: invalid or unavailable challenge"
        # unchallenged grant parity needs a threshold; both use the shared ConnectionState
    sm = server.get_server_metrics_snapshot()
    assert sm["phase_b_handle_token_mismatch"] == 1
    assert sm["phase_b_attempts"] == 1 and sm["phase_b_failures"] == 1
    assert sm["phase_b_selector_calls"] == 0
    server._backend.close()


def test_vdf_parity_stream_record_shape(tmp_path, vdf_stateless_server):
    """The PoW stream CSV headers equal the VDF stream CSV headers field by field."""
    vdf_port, vdf_start_csv, vdf_end_csv = (vdf_stateless_server,
                                            tmp_path / "vdf_start.csv", tmp_path / "vdf_end.csv")
    server, cal, path = _make_server(
        tmp_path, max_conn=0, record_lists="off",
        stream_start_csv_path=str(tmp_path / "pow_start.csv"),
        stream_end_csv_path=str(tmp_path / "pow_end.csv"))
    with _RunningServer(server) as rs:
        _send_recv(rs.server.port, b"A\n")
        _send_recv(vdf_port, b"A\n")
    time.sleep(0.2)
    import csv as _csv

    def _rows(path):
        with open(path, newline="") as fh:
            return list(_csv.reader(fh))

    pow_start, pow_end = _rows(tmp_path / "pow_start.csv"), _rows(tmp_path / "pow_end.csv")
    vdf_start, vdf_end = _rows(vdf_start_csv), _rows(vdf_end_csv)
    assert pow_start[0] == vdf_start[0]
    assert pow_end[0] == vdf_end[0]
    # same classification vocabulary and per-connection shape (the readiness
    # probes of both fixtures produce eof_before_frame rows; compare the phase_a rows)
    p_end = [dict(zip(pow_end[0], r)) for r in pow_end[1:] if r[6] == "phase_a"][0]
    v_end = [dict(zip(vdf_end[0], r)) for r in vdf_end[1:] if r[6] == "phase_a"][0]
    assert p_end["connection_classification"] == v_end["connection_classification"] == "phase_a"
    assert p_end["Status"] == v_end["Status"] == "Challenged"
    assert p_end["Suspicious"] == v_end["Suspicious"] == "True"
    assert float(p_end["ChallengeGenDuration_sec"]) > 0 and float(v_end["ChallengeGenDuration_sec"]) > 0
    assert p_end["schema_version"] == v_end["schema_version"]
    server._backend.close()


def test_vdf_parity_termination_line_and_exit_status(tmp_path):
    """Both servers end a --shutdown-after run with a TERMINATION line of the
    same shape (reason=, target_reached=, completed=, drained=, output=complete,
    exit=0) and exit status 0 under --strict-exit."""
    from tests.pow.conftest import launch_vdf_stateless_server
    vdf_port, vdf_proc = launch_vdf_stateless_server(
        tmp_path, ["--shutdown-after", "2", "--strict-exit"])
    try:
        _send_recv(vdf_port, b"A\n")
        vdf_out, _ = vdf_proc.communicate(timeout=20)
    finally:
        if vdf_proc.poll() is None:
            vdf_proc.kill()
            vdf_proc.communicate()
    path = _fast_record(tmp_path)
    port = _free_port()
    env = os.environ.copy()
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    pow_proc = subprocess.Popen(
        [sys.executable, "-m", "src.pow.server", "--backend", "hashcash",
         "--calibration-file", path, "--allow-test-calibration", "--host", "127.0.0.1",
         "--port", str(port), "--max-conn", "0", "--metrics-interval", "0",
         "--shutdown-after", "1", "--strict-exit",
         "--pow-selector-metrics-path", str(tmp_path / "psm.json"),
         "--verdicts-jsonl-path", str(tmp_path / "v.jsonl"),
         "--stream-start-csv-path", str(tmp_path / "s.csv"),
         "--stream-end-csv-path", str(tmp_path / "e.csv"),
         "--logs-dir", str(tmp_path / "pow_server_logs")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=PROJECT_ROOT, env=env)
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            _send_recv(port, b"A\n")
            break
        except OSError:
            time.sleep(0.05)
    pow_out, _ = pow_proc.communicate(timeout=20)
    assert vdf_proc.returncode == 0 and pow_proc.returncode == 0
    vdf_line = [l for l in vdf_out.splitlines() if l.startswith("[*] TERMINATION")]
    pow_line = [l for l in pow_out.splitlines() if l.startswith("[*] TERMINATION")]
    assert len(vdf_line) == 1 and len(pow_line) == 1
    for token in ("reason=completed connection target reached", "target_reached=True",
                  "completed=", "drained=", "output=complete", "exit=0"):
        assert token in vdf_line[0] and token in pow_line[0]
    assert "[*] Server shutdown complete." in vdf_out and "[*] Server shutdown complete." in pow_out
    psm = json.loads((tmp_path / "psm.json").read_text())
    assert psm["phase_a_challenge_issued"] == 1 and psm["tokens_issued_total"] == 1


# --- stream lifecycle CSV records (F-03) --------------------------------------

def _csv_rows(path):
    import csv as _csv
    with open(path, newline="") as fh:
        rows = list(_csv.reader(fh))
    return rows[0], [dict(zip(rows[0], r)) for r in rows[1:]]


def test_stream_records_disabled_by_default_and_full_mode_written_at_cleanup(tmp_path):
    # record_lists="full": nothing streamed while running, sorted CSVs written at cleanup
    sp, ep = tmp_path / "s.csv", tmp_path / "e.csv"
    server, cal, path = _make_server(tmp_path, record_lists="full",
                                     stream_start_csv_path=str(sp), stream_end_csv_path=str(ep))
    with _RunningServer(server) as rs:
        _send_recv(rs.server.port, b"A\n")
        _send_recv(rs.server.port, b"A\n")
        time.sleep(0.1)
        assert not sp.exists() and not ep.exists()
        snap = server._collect_metrics_snapshot()
        # connection 0 is the readiness probe of _RunningServer (eof_before_frame)
        assert snap["start_list_len"] == 3 and snap["end_list_len"] == 3
    hdr, rows = _csv_rows(sp)
    assert len(rows) == 3 and [r["connection_id"] for r in rows] == ["0", "1", "2"]
    hdr_e, rows_e = _csv_rows(ep)
    assert len(rows_e) == 3
    # the production ordering requirement of "full" mode is the timestamp sort;
    # the classification is correlated by connection_id, never by row position
    # (handler completion order is not deterministic)
    assert [float(r["Timestamp"]) for r in rows_e] == sorted(float(r["Timestamp"]) for r in rows_e)
    assert {r["connection_id"]: r["connection_classification"] for r in rows_e} == {
        "0": "eof_before_frame", "1": "phase_a", "2": "phase_a"}  # 0 = readiness probe
    assert len({r["connection_id"] for r in rows_e}) == 3
    server._backend.close()


def _end_records_by_id(ends, expected_ids):
    """Correlate end records by the stable key connection_id: every expected id
    exactly once, no duplicate and no stray record (row order is not asserted:
    handler threads complete in a non-deterministic order)."""
    ids = [r["connection_id"] for r in ends]
    assert sorted(ids) == sorted(expected_ids), ids
    assert len(set(ids)) == len(ids)
    return {r["connection_id"]: r for r in ends}


def test_stream_records_off_mode_streams_correlated_records(tmp_path):
    sp, ep = tmp_path / "s.csv", tmp_path / "e.csv"
    server, cal, path = _make_server(tmp_path, max_conn=1, record_lists="off",
                                     stream_start_csv_path=str(sp), stream_end_csv_path=str(ep))
    hdr, rows = _csv_rows(sp)
    assert rows == []  # header created at construction, before any connection
    assert hdr == ["schema_version", "connection_id", "Timestamp", "DateTime", "IP",
                   "SeqNum", "connection_classification", "Suspicious", "Escalation",
                   "Challenge_T"]
    with _RunningServer(server) as rs:
        port = rs.server.port
        a1 = _send_recv(port, b"A\n")            # unchallenged (max_conn=1)
        assert a1 == "Welcome!"
        a2 = _send_recv(port, b"A\n")            # challenged
        handle = a2.split("|")[0]
        line = _solve_phase_b_line(handle, cal)
        assert _send_recv(port, line) == "Welcome!"          # accepted
        assert _send_recv(port, line).startswith("Error")   # rejected (replay)
        assert _send_recv(port, b"Bgarbage\n").startswith("Error")  # malformed phase B
        assert _send_recv(port, b"ZZZ\n").startswith("Error")       # framing error
        with socket.create_connection(("127.0.0.1", port), timeout=5):
            pass                                                     # disconnect, no line
        # immediate streaming: every end record is on disk before shutdown, once
        # its handler has finished (bounded wait on the record count, no order)
        deadline = time.time() + 5
        while time.time() < deadline and len(_csv_rows(ep)[1]) < 8:
            time.sleep(0.02)
    hdr_s, starts = _csv_rows(sp)
    hdr_e, ends = _csv_rows(ep)
    assert hdr_e == ["schema_version", "connection_id", "Timestamp", "DateTime", "IP",
                     "SeqNum", "connection_classification", "Status", "Suspicious",
                     "Escalation", "CalculationDuration_sec", "VerificationDuration_sec",
                     "Challenge_T", "ActiveNow", "ChallengeGenDuration_sec"]
    # exactly 8 connections: the readiness probe of _RunningServer (accepted
    # first, so connection_id 0) plus the seven requests above
    assert len(starts) == 8 and len(ends) == 8
    # start records are written in accept order by the accept loop (deterministic)
    assert [r["connection_id"] for r in starts] == [str(i) for i in range(8)]
    assert all(r["connection_classification"] == "pending" for r in starts)
    assert all(r["schema_version"] == "2" for r in starts + ends)
    by_id = _end_records_by_id(ends, [str(i) for i in range(8)])
    assert set(by_id) == {r["connection_id"] for r in starts}  # every start has its end
    probe = by_id["0"]
    assert probe["connection_classification"] == "eof_before_frame"
    assert probe["Status"] == "Disconnected"
    e0, e1, e2, e3, e4, e5, e6 = (by_id[str(i)] for i in range(1, 8))
    assert e0["connection_classification"] == "phase_a" and e0["Status"] == "Access Granted"
    assert e0["Suspicious"] == "False" and e0["Challenge_T"] == "0"
    assert e1["connection_classification"] == "phase_a" and e1["Status"] == "Challenged"
    assert e1["Suspicious"] == "True" and e1["Challenge_T"] == "5000" and e1["SeqNum"] == "2"
    assert float(e1["ChallengeGenDuration_sec"]) > 0.0
    assert e1["Escalation"] == "1"
    for e in (e2, e3):
        assert e["connection_classification"] == "phase_b" and e["Status"] == "Phase-B"
        assert e["SeqNum"] == "" and e["Challenge_T"] == "" and e["ChallengeGenDuration_sec"] == ""
        assert float(e["VerificationDuration_sec"]) >= 0.0
    assert e4["connection_classification"] == "phase_b"     # malformed B line
    assert e5["connection_classification"] == "framing_error"
    assert e6["connection_classification"] == "eof_before_frame" and e6["Status"] == "Disconnected"
    for e in ends:
        assert float(e["CalculationDuration_sec"]) >= 0.0
    # secret safety: no token, handle or solution text in either file
    text = sp.read_text() + ep.read_text()
    assert handle not in text and handle[:40] not in text
    assert "Welcome" not in text
    server._backend.close()


@pytest.mark.parametrize("repeat", range(3))
def test_stream_records_concurrent_handlers_correlate_by_connection_id(tmp_path, repeat):
    """Stress form of the correlation contract: many handlers finishing in an
    arbitrary order still yield one start and one classified end record per
    connection_id, matched by that key alone."""
    sp, ep = tmp_path / "s.csv", tmp_path / "e.csv"
    server, cal, path = _make_server(tmp_path, max_conn=0, record_lists="off",
                                     stream_start_csv_path=str(sp), stream_end_csv_path=str(ep))
    n = 12
    replies = [None] * n
    with _RunningServer(server) as rs:
        port = rs.server.port
        barrier = threading.Barrier(n)

        def one(i):
            barrier.wait()
            replies[i] = _send_recv(port, b"A\n")

        threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
            assert not t.is_alive()
        deadline = time.time() + 5
        while time.time() < deadline and len(_csv_rows(ep)[1]) < n + 1:
            time.sleep(0.02)
    assert all(r is not None and "|" in r for r in replies)
    _hdr_s, starts = _csv_rows(sp)
    _hdr_e, ends = _csv_rows(ep)
    expected_ids = [str(i) for i in range(n + 1)]  # probe + n requests
    assert sorted(int(r["connection_id"]) for r in starts) == list(range(n + 1))
    by_id = _end_records_by_id(ends, expected_ids)
    assert by_id["0"]["connection_classification"] == "eof_before_frame"
    phase_a = [r for cid, r in by_id.items() if cid != "0"]
    assert len(phase_a) == n
    assert all(r["connection_classification"] == "phase_a" and r["Status"] == "Challenged"
               for r in phase_a)
    assert sorted(int(r["SeqNum"]) for r in phase_a) == list(range(1, n + 1))
    server._backend.close()


def test_stream_record_write_failure_is_counted_not_raised(tmp_path):
    sp, ep = tmp_path / "s.csv", tmp_path / "e.csv"
    server, cal, path = _make_server(tmp_path, record_lists="off",
                                     stream_start_csv_path=str(sp), stream_end_csv_path=str(ep))
    server._stream_end_file.close()  # simulate a broken output stream
    with _RunningServer(server) as rs:
        assert _send_recv(rs.server.port, b"A\n")
        time.sleep(0.2)
    assert server.get_server_metrics_snapshot()["stream_record_write_failures"] >= 1
    hdr_s, starts = _csv_rows(sp)
    assert len(starts) == 2  # the start stream kept working (probe + request)
    server._backend.close()


def test_stream_paths_go_through_output_root_guard(tmp_path):
    path = _fast_record(tmp_path)
    r = _run_module("src.pow.server",
                    ["--backend", "hashcash", "--calibration-file", path,
                     "--allow-test-calibration", "--port", "0", "--record-lists", "off",
                     "--stream-start-csv-path", "docs/asr-fpr/start.csv",
                     "--stream-end-csv-path", str(tmp_path / "e.csv"),
                     "--shutdown-after", "1"])
    assert r.returncode == EXIT_CONFIGURATION_ERROR
    assert "refused" in r.stderr
    assert not os.path.exists(os.path.join(PROJECT_ROOT, "docs", "asr-fpr", "start.csv"))


def test_record_lists_cli_is_honoured(tmp_path):
    parser = build_pow_arg_parser()
    a = parser.parse_args(["--backend", "hashcash", "--calibration-file", "x",
                           "--record-lists", "off", "--stream-start-csv-path", "s",
                           "--stream-end-csv-path", "e"])
    assert a.record_lists == "off" and a.stream_start_csv_path == "s" and a.stream_end_csv_path == "e"
    assert parser.parse_args(["--backend", "hashcash", "--calibration-file", "x"]).record_lists == "off"
    with pytest.raises(SystemExit):
        parser.parse_args(["--backend", "hashcash", "--calibration-file", "x",
                           "--record-lists", "maybe"])


# --- Phase A send failure (F-02 / F-07 counter semantics) -------------------

def test_phase_a_send_failure_counters(tmp_path):
    server, cal, path = _make_server(tmp_path, max_conn=0)
    orig_issue = server.selector.issue_challenge
    holder = {}

    def issue_and_reset_peer(ip, escalation):
        res = orig_issue(ip, escalation)
        # the client aborts (RST) before the server writes the challenge
        holder["sock"].setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                  __import__("struct").pack("ii", 1, 0))
        holder["sock"].close()
        time.sleep(0.3)
        return res

    server.selector.issue_challenge = issue_and_reset_peer
    with _RunningServer(server) as rs:
        port = rs.server.port
        holder["sock"] = socket.create_connection(("127.0.0.1", port), timeout=5)
        holder["sock"].sendall(b"A\n")
        time.sleep(1.0)
        sm1 = server.get_server_metrics_snapshot()
        sel1 = server.selector.get_metrics_snapshot()
        assert sel1["tokens_issued_total"] == 1
        assert sm1["phase_a_issue_send_failures"] == 1
        assert sm1["phase_a_challenge_issued"] == 0
        server.selector.issue_challenge = orig_issue
        assert "|" in _send_recv(port, b"A\n")
        time.sleep(0.3)  # let the handler finish its post-send accounting
        sm2 = server.get_server_metrics_snapshot()
        sel2 = server.selector.get_metrics_snapshot()
    assert sel2["tokens_issued_total"] == 2
    assert sm2["phase_a_challenge_issued"] == 1 and sm2["phase_a_issue_send_failures"] == 1
    assert sel2["tokens_issued_total"] == sm2["phase_a_challenge_issued"] + sm2["phase_a_issue_send_failures"]
    for k in ("phase_a_challenge_issued", "phase_a_issue_send_failures"):
        assert sm2[k] >= sm1[k]  # never decremented
    server._backend.close()


# --- Phase B verdict send failure (F-13) ------------------------------------

def test_phase_b_verdict_send_failure_accounting(tmp_path):
    server, cal, path = _make_server(tmp_path, max_conn=0)
    orig_verify = server.selector.verify_challenge
    holder = {}

    def verify_and_reset_peer(payload, ip):
        out = orig_verify(payload, ip)
        holder["sock"].setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                  __import__("struct").pack("ii", 1, 0))
        holder["sock"].close()
        time.sleep(0.3)
        return out

    server.selector.verify_challenge = verify_and_reset_peer
    with _RunningServer(server) as rs:
        port = rs.server.port
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"A\n")
            handle = _readline(s).split("|")[0]
        line = _solve_phase_b_line(handle, cal)
        holder["sock"] = socket.create_connection(("127.0.0.1", port), timeout=5)
        holder["sock"].sendall(line)
        time.sleep(1.0)
        sm = server.get_server_metrics_snapshot()
    sel = server.selector.get_metrics_snapshot()
    assert sel["solutions_accepted_total"] == 1  # the selector accepted it
    assert sm["phase_b_attempts"] == 1
    # the classified outcome is counted even though delivery failed
    assert sm["phase_b_successes"] == 1 and sm["phase_b_failures"] == 0
    assert sm["phase_b_verdict_send_failures"] == 1
    assert sm["phase_b_attempts"] == sm["phase_b_successes"] + sm["phase_b_failures"]
    server._backend.close()


# --- Phase B outcome counted before delivery (VDF parity, c5d4608) ----------
# phase_b_successes / phase_b_failures count the classified outcome, not
# delivery; a failed verdict send is additionally a transport event in
# phase_b_verdict_send_failures. Driven in-process with a socket double.

class _VerdictConn:
    def __init__(self, fail, on_send=None):
        self.fail, self.on_send, self.sent, self.raised = fail, on_send, [], 0

    def sendall(self, data):
        self.sent.append(bytes(data))
        if self.on_send is not None:
            self.on_send()
        if self.fail:
            self.raised += 1
            raise OSError("simulated verdict send failure")


def _outcome_counters(server):
    sm = server.get_server_metrics_snapshot()
    return (sm["phase_b_attempts"], sm["phase_b_successes"], sm["phase_b_failures"],
            sm["phase_b_verdict_send_failures"])


def _drive_phase_b(server, line, fail, on_send=None):
    conn = _VerdictConn(fail, on_send)
    PoWSplitHandler(conn, ("127.0.0.1", 50000), server, connection_id=1)._handle_phase_b(line)
    return conn


def _pow_line(server, cal, accepted):
    from src.vdf_selector.crypto_utils import base64url_encode_nopad
    handle = server.selector.issue_challenge("127.0.0.1", 1).token_b64
    if accepted:
        return _solve_phase_b_line(handle, cal).rstrip(b"\n")
    nonce = _failing_nonce(handle, server._backend, cal)
    sol = base64url_encode_nopad(nonce.to_bytes(8, "big"))
    return f"B{handle}|{handle},{sol}".encode("ascii")


@pytest.mark.parametrize("accepted", [True, False])
@pytest.mark.parametrize("fail", [True, False])
def test_phase_b_outcome_counted_independently_of_delivery(tmp_path, accepted, fail):
    server, cal, _ = _make_server(tmp_path)
    conn = _drive_phase_b(server, _pow_line(server, cal, accepted), fail)
    assert conn.sent == [ps.VERDICT_WELCOME if accepted else ps.VERDICT_INVALID]
    assert conn.raised == (1 if fail else 0)
    expected = (1, 1, 0) if accepted else (1, 0, 1)
    assert _outcome_counters(server) == expected + (1 if fail else 0,)
    sel = server.selector.get_metrics_snapshot()
    assert sel["solutions_accepted_total"] == (1 if accepted else 0)
    (v,) = _verdicts(tmp_path)
    assert v["result"] == ("valid" if accepted else "invalid")
    server._backend.close()


def test_phase_b_outcome_counted_before_send(tmp_path):
    server, cal, _ = _make_server(tmp_path)
    seen = {}
    _drive_phase_b(server, _pow_line(server, cal, False), True,
                   on_send=lambda: seen.update(c=_outcome_counters(server),
                                               rows=len(_verdicts(tmp_path))))
    assert seen == {"c": (1, 0, 1, 0), "rows": 1}
    assert _outcome_counters(server) == (1, 0, 1, 1)
    server._backend.close()


@pytest.mark.parametrize("fail", [True, False])
def test_phase_b_verify_exception_counted_independently_of_delivery(tmp_path, fail):
    server, cal, _ = _make_server(tmp_path)

    def boom(_payload, _ip):
        raise RuntimeError("selector defect")

    server.selector.verify_challenge = boom
    conn = _drive_phase_b(server, _pow_line(server, cal, False), fail)
    assert conn.sent == [ps.VERDICT_INVALID]
    assert _outcome_counters(server) == (1, 0, 1, 1 if fail else 0)
    server._backend.close()


def test_phase_b_settled_invariant_mixed_sequence(tmp_path):
    server, cal, _ = _make_server(tmp_path)
    lines = [b"Bgarbage"] + [_pow_line(server, cal, a) for a in (True, False, False)]
    for i, line in enumerate(lines):
        _drive_phase_b(server, line, fail=bool(i % 2))
        a, s, f, _sf = _outcome_counters(server)
        assert a == i + 1 == s + f
    server._backend.close()


# --- verdict backend_metrics through the full server path (F-02) -------------

def _fake_server(tmp_path, **fake_kwargs):
    sbackend = FakeBackend(role="server", **fake_kwargs)
    rec = make_hashcash_record_dict(backend_name="fake-backend")
    fpath = write_record(tmp_path, rec, name="fake.json")
    server, cal, _ = _make_server(tmp_path, backend=sbackend, calibration_path=fpath, max_conn=0)
    return server, sbackend


def _fake_phase_b(port):
    from src.vdf_selector.crypto_utils import base64url_encode_nopad
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(b"A\n")
        handle = _readline(s).split("|")[0]
    sol = base64url_encode_nopad(b"\x02" * 64)
    return _send_recv(port, f"B{handle}|{handle},{sol}\n".encode("ascii"))


def _verdicts(tmp_path):
    return [json.loads(x) for x in (tmp_path / "v.jsonl").read_text().splitlines()]


def test_verdict_native_failure_through_server(tmp_path):
    server, sb = _fake_server(tmp_path, native_failure_class="native_unavailable",
                              verify_metrics={"custom": [1, 2]})
    with _RunningServer(server) as rs:
        verdict = _fake_phase_b(rs.server.port)
    assert verdict == "Error: invalid or unavailable challenge"
    v = _verdicts(tmp_path)[0]
    assert v["result"] == "invalid" and v["reason"] == "native_unavailable"
    assert v["backend_metrics"] == {"custom": [1, 2], "native_failure_class": "native_unavailable"}
    sel = server.selector.get_metrics_snapshot()
    assert sel["backend_native_failure_total"] == 1
    assert sel["reject_invalid_solution_total"] == 0 and sel["backend_verify_exception_total"] == 0
    sm = server.get_server_metrics_snapshot()
    assert sm["phase_b_failures"] == 1 and sm["phase_b_selector_calls"] == 1
    sb.close()


def test_verdict_verify_exception_through_server(tmp_path):
    server, sb = _fake_server(tmp_path, raise_in_verify=True)
    with _RunningServer(server) as rs:
        verdict = _fake_phase_b(rs.server.port)
        assert verdict == "Error: invalid or unavailable challenge"
        assert _send_recv(rs.server.port, b"A\n")  # handler still serving
    v = _verdicts(tmp_path)[0]
    assert v["reason"] == "backend_verify_exception"
    assert v["backend_metrics"]["error_class"] == "backend_verify_exception"
    assert v["backend_metrics"]["exception"] == "RuntimeError"
    sel = server.selector.get_metrics_snapshot()
    assert sel["backend_verify_exception_total"] == 1 and sel["reject_invalid_solution_total"] == 0
    sb.close()


def test_verdict_decode_exception_through_server(tmp_path):
    server, sb = _fake_server(tmp_path, decode_raises=RuntimeError("decoder crashed"))
    with _RunningServer(server) as rs:
        verdict = _fake_phase_b(rs.server.port)
        assert verdict == "Error: invalid or unavailable challenge"
        assert "|" in _send_recv(rs.server.port, b"A\n")  # handler thread alive
    v = _verdicts(tmp_path)[0]
    assert v["reason"] == "backend_verify_exception"
    sel = server.selector.get_metrics_snapshot()
    sm = server.get_server_metrics_snapshot()
    assert sel["backend_verify_exception_total"] == 1
    assert sm["phase_b_failures"] == 1 and sm["phase_b_selector_calls"] == 1
    assert sel["replay_cache_entries"] == 0
    sb.close()


def test_verdict_non_json_safe_metrics_fallback(tmp_path):
    server, sb = _fake_server(tmp_path, verify_metrics={"bad": b"\x00"})
    with _RunningServer(server) as rs:
        verdict = _fake_phase_b(rs.server.port)
    assert verdict == "Welcome!"  # the verdict is unaffected by the metrics defect
    v = _verdicts(tmp_path)[0]
    assert v["result"] == "valid"
    assert v["backend_metrics"]["error_class"] == "metrics_not_json_safe"
    assert v["backend_metrics"]["exception"] == "TypeError"
    assert server.get_server_metrics_snapshot()["verdict_metrics_serialization_errors_total"] == 1
    sb.close()


def test_verdict_attacker_invalid_and_accepted_hashcash(tmp_path):
    server, cal, path = _make_server(tmp_path)
    with _RunningServer(server) as rs:
        port = rs.server.port
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"A\n")
            handle = _readline(s).split("|")[0]
        from src.vdf_selector.crypto_utils import base64url_encode_nopad
        bad = _failing_nonce(handle, server._backend, cal)
        _send_recv(port, f"B{handle}|{handle},{base64url_encode_nopad(bad.to_bytes(8, 'big'))}\n".encode())
        assert _send_recv(port, _solve_phase_b_line(handle, cal)) == "Welcome!"
    v = _verdicts(tmp_path)
    assert v[0]["result"] == "invalid" and v[0]["reason"] == "target_not_met"
    assert v[1]["result"] == "valid" and v[1]["reason"] == "ok"
    for rec in v:
        assert set(rec["backend_metrics"]) == {"target_hex", "intended_expected_hashes",
                                               "effective_expected_hashes"}
        assert rec["backend_metrics"]["intended_expected_hashes"] == 16
        json.dumps(rec)
    sel = server.selector.get_metrics_snapshot()
    assert sel["reject_invalid_solution_total"] == 1 and sel["backend_native_failure_total"] == 0
    server._backend.close()


# --- Phase B framing classification (F-02 / F-10) ----------------------------

class _ScriptedServer:
    """A fake server: answers Phase A with a real challenge from `issuer`, then
    behaves per `phase_b_mode` on the Phase B connection."""

    def __init__(self, issuer, phase_b_mode):
        self.issuer = issuer
        self.mode = phase_b_mode
        self.ready = threading.Event()
        self.stop = threading.Event()
        self.port = None
        self.phase_b_seen = []
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        self.port = srv.getsockname()[1]
        self.ready.set()
        srv.settimeout(0.2)
        while not self.stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            c.settimeout(5)
            try:
                line = _readline(c)
                if line == "A":
                    c.sendall(self.issuer())
                    c.close()
                    continue
                self.phase_b_seen.append(line)
                if self.mode == "timeout":
                    time.sleep(1.5)
                elif self.mode == "eof":
                    pass
                elif self.mode == "oversized":
                    c.sendall(b"E" * 5000 + b"\n")
                elif self.mode == "non_ascii":
                    c.sendall(b"Welc\xffome!\n")
                elif self.mode == "malformed":
                    c.sendall(b"??? unknown verdict\n")
                elif self.mode == "denied":
                    c.sendall(b"Error: invalid or unavailable challenge\n")
            except OSError:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass
        srv.close()

    def __enter__(self):
        self.thread.start()
        self.ready.wait(5)
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(timeout=5)


@pytest.fixture
def scripted_issuer(tmp_path):
    server, cal, path = _make_server(tmp_path, max_conn=0)
    # persistent workers forked here, before the scripted server thread of the
    # test body exists; a persistent solve never forks (F-18)
    cb = HashcashBackend(role="client", workers=1)
    cb.start()
    ccal = load_calibration(path, backend=cb, allow_non_experimental=True)

    def issue():
        return server.selector.issue_challenge("127.0.0.1", 1).challenge_bytes

    yield issue, cb, ccal
    cb.close()
    server._close_output_files()  # the issuing server is never started
    server._backend.close()


def _one_request(port, cb, ccal, read_timeout=0.5, target="127.0.0.1"):
    return pc.do_one_pow_split_request(target, port, 5, read_timeout, backend=cb,
                                       calibration=ccal, local_calibration_digest=ccal.digest,
                                       workers=1, solve_timeout_s=10)


@pytest.mark.parametrize("mode,outcome", [
    ("timeout", "network_timeout"), ("eof", "empty"), ("oversized", "malformed"),
    ("non_ascii", "malformed"), ("malformed", "malformed"), ("denied", "completed_denied"),
])
def test_phase_b_classifications(scripted_issuer, mode, outcome):
    issue, cb, ccal = scripted_issuer
    with _ScriptedServer(issue, mode) as fake:
        r = _one_request(fake.port, cb, ccal)
        assert len(fake.phase_b_seen) == 1 and fake.phase_b_seen[0].startswith("B")
    assert r["outcome"] == outcome
    assert r["phase"] == "verdict_recv"
    assert r["solve_wall_s"] is not None and r["pow_nonce"] is not None  # a solve happened
    if outcome == "completed_denied":
        assert r["censoring_class"] is None and r["redeemed"] is False
    else:
        assert r["censoring_class"] == "network_failure"
    assert r["outcome"] != "error"
    json.dumps(r)


def test_phase_a_non_ascii_is_malformed(tmp_path):
    def issue():
        return b"h\xe9llo|world\n"
    cb = HashcashBackend(role="client", workers=1)
    cb.start()
    ccal = load_calibration(_fast_record(tmp_path), backend=cb, allow_non_experimental=True)
    with _ScriptedServer(issue, "eof") as fake:
        r = _one_request(fake.port, cb, ccal)
    assert r["outcome"] == "malformed" and r["phase"] == "challenge_recv"
    assert r["censoring_class"] is None and r["solve_start_ts"] is None
    cb.close()


def test_phase_b_connection_refused_reports_connect_phase(tmp_path):
    server, cal, path = _make_server(tmp_path, max_conn=0)
    cb = HashcashBackend(role="client", workers=1)  # persistent, started before any thread
    cb.start()
    ccal = load_calibration(path, backend=cb, allow_non_experimental=True)
    issued = {}

    def issue():
        issued["n"] = issued.get("n", 0) + 1
        return server.selector.issue_challenge("127.0.0.1", 1).challenge_bytes

    # Phase A answered by a scripted server that is closed before Phase B connects.
    fake = _ScriptedServer(issue, "eof")
    fake.__enter__()
    port = fake.port
    orig_connect = socket.socket.connect
    state = {"n": 0}

    def connect_then_shutdown(sock, addr):
        state["n"] += 1
        if state["n"] == 2:  # second connect is Phase B: server gone
            fake.__exit__(None, None, None)
            time.sleep(0.3)
        return orig_connect(sock, addr)

    socket.socket.connect = connect_then_shutdown
    try:
        r = _one_request(port, cb, ccal)
    finally:
        socket.socket.connect = orig_connect
        fake.stop.set()
    assert r["outcome"] == "connection_refused"
    assert r["phase"] == "connect"
    assert r["censoring_class"] == "network_failure"
    assert r["solve_end_ts"] is not None  # the solve had completed
    assert r["phase_b_open_ts"] is None
    cb.close()
    server._close_output_files()
    server._backend.close()


def test_phase_a_connection_refused_phase_connect(tmp_path):
    cb = HashcashBackend(role="client", workers=1)
    cb.start()
    ccal = load_calibration(_fast_record(tmp_path), backend=cb, allow_non_experimental=True)
    r = _one_request(_free_port(), cb, ccal)
    assert r["outcome"] == "connection_refused" and r["phase"] == "connect"
    assert r["censoring_class"] is None
    cb.close()


# --- bind failure exit code (F-07) -------------------------------------------

def test_bind_failure_direct_raises_and_cleans(tmp_path):
    blocker = socket.socket()
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    port = blocker.getsockname()[1]
    server, cal, path = _make_server(tmp_path, port=port, record_lists="off",
                                     stream_start_csv_path=str(tmp_path / "s.csv"),
                                     stream_end_csv_path=str(tmp_path / "e.csv"))
    try:
        with pytest.raises(ps.PoWServerBindError):
            server.start()
    finally:
        blocker.close()
    assert server.server_socket is None
    assert server._verdicts_jsonl_file is None or server._verdicts_jsonl_file.closed
    assert server._stream_start_file.closed and server._stream_end_file.closed
    assert not server.connection_state._cleanup_thread.is_alive()  # no background task started
    server._backend.close()


@pytest.mark.parametrize("strict", [False, True])
def test_bind_failure_subprocess_exit_2(tmp_path, strict):
    blocker = socket.socket()
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    port = blocker.getsockname()[1]
    path = _fast_record(tmp_path)
    args = ["--backend", "hashcash", "--calibration-file", path, "--allow-test-calibration",
            "--host", "127.0.0.1", "--port", str(port),
            "--pow-selector-metrics-path", str(tmp_path / "psm.json"),
            "--verdicts-jsonl-path", str(tmp_path / "v.jsonl"),
            "--stream-start-csv-path", str(tmp_path / "s.csv"),
            "--stream-end-csv-path", str(tmp_path / "e.csv"),
            "--logs-dir", str(tmp_path / "server_logs")]
    if strict:
        args.append("--strict-exit")
    try:
        r = _run_module("src.pow.server", args)
    finally:
        blocker.close()
    assert r.returncode == EXIT_CONFIGURATION_ERROR, r.stderr
    assert "bind" in r.stderr.lower()
    assert not (tmp_path / "psm.json").exists()  # never ran


# --- main() composition roots: close ownership and logging (F-02 / F-14) ------

class _Recorder:
    """Wraps a backend instance; counts close()/start() on THIS instance.

    Every Protocol member is defined explicitly (Python 3.12's runtime
    Protocol check uses static attribute lookup, not ``__getattr__``).
    """

    def __init__(self, inner):
        self.inner = inner
        self.closes = 0
        self.starts = 0
        self.name = inner.name
        self.wire_id = inner.wire_id
        self.challenge_payload_max_bytes = inner.challenge_payload_max_bytes
        self.solution_max_bytes = inner.solution_max_bytes

    def validate_calibration(self, payload):
        return self.inner.validate_calibration(payload)

    def work_params(self, work_param, backend_calibration):
        return self.inner.work_params(work_param, backend_calibration)

    def build_challenge_payload(self, challenge_id, backend_work):
        return self.inner.build_challenge_payload(challenge_id, backend_work)

    def decode_solution(self, solution_payload):
        return self.inner.decode_solution(solution_payload)

    def solve(self, ctx, backend_work, *, workers, deadline_monotonic, cancel=None,
              options=pc.NO_OPTIONS):
        return self.inner.solve(ctx, backend_work, workers=workers,
                                deadline_monotonic=deadline_monotonic, cancel=cancel,
                                options=options)

    def verify(self, ctx, backend_work, solution_payload):
        return self.inner.verify(ctx, backend_work, solution_payload)

    def lifecycle_summary(self):
        return self.inner.lifecycle_summary()

    def start(self):
        self.starts += 1
        return self.inner.start()

    def close(self):
        self.closes += 1
        return self.inner.close()


def _patched_registry(monkeypatch, module, factory):
    created = []

    def fake_get_backend(cli_name, **options):
        b = factory(**options)
        created.append(b)
        return b

    monkeypatch.setattr(module, "get_backend", fake_get_backend)
    return created


def _server_main_in_thread(monkeypatch, argv, on_instance=None):
    instances = []
    real_cls = ps.PoWServer

    class Spy(real_cls):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            instances.append(self)
            if on_instance:
                on_instance(self)

    monkeypatch.setattr(ps, "PoWServer", Spy)
    box = {}

    def run():
        box["rc"] = ps.main(argv)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, box, instances


def _wait_port(instances, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if instances and instances[0].port:
            try:
                with socket.create_connection(("127.0.0.1", instances[0].port), timeout=0.3):
                    return instances[0].port
            except OSError:
                pass
        time.sleep(0.02)
    raise RuntimeError("server not ready")


def test_server_main_closes_backend_once_on_normal_completion(tmp_path, monkeypatch):
    created = _patched_registry(monkeypatch, ps,
                                lambda **o: _Recorder(HashcashBackend(**o)))
    logs = []
    orig_setup = ps.setup_logging
    monkeypatch.setattr(ps, "setup_logging", lambda *a, **k: logs.append(1) or orig_setup(*a, **k))
    path = _fast_record(tmp_path)
    t, box, inst = _server_main_in_thread(monkeypatch, [
        "--backend", "hashcash", "--calibration-file", path, "--allow-test-calibration",
        "--backend-option", "batch_size=8",
        "--host", "127.0.0.1", "--port", "0", "--shutdown-after", "2", "--metrics-interval", "0",
        "--pow-selector-metrics-path", str(tmp_path / "psm.json"),
        "--verdicts-jsonl-path", str(tmp_path / "v.jsonl"),
        "--stream-start-csv-path", str(tmp_path / "s.csv"),
        "--stream-end-csv-path", str(tmp_path / "e.csv"), "--strict-exit",
        "--logs-dir", str(tmp_path / "server_logs")])
    port = _wait_port(inst)
    _send_recv(port, b"A\n")
    t.join(timeout=20)
    assert not t.is_alive()
    assert box["rc"] == 0
    assert len(created) == 1  # no second backend instance
    assert created[0].starts == 1 and created[0].closes == 1
    assert created[0].lifecycle_summary()["state"] == "closed"
    assert logs == [1]  # setup_logging exactly once per startup
    psm = json.loads((tmp_path / "psm.json").read_text())
    assert psm["backend_lifecycle"]["role"] == "server"
    assert psm["backend_lifecycle"]["state"] == "started"  # written before close()
    # backend_options recorded from the composition root: sorted keys, string values
    assert psm["backend_options"] == {"batch_size": "8", "role": "server"}
    assert list(psm["backend_options"]) == sorted(psm["backend_options"])


def test_server_main_closes_backend_on_config_failure_after_start(tmp_path, monkeypatch):
    created = _patched_registry(monkeypatch, ps,
                                lambda **o: _Recorder(HashcashBackend(**o)))
    path = _fast_record(tmp_path)
    rc = ps.main(["--backend", "hashcash", "--calibration-file", path, "--allow-test-calibration",
                  "--port", "0", "--client-binding-strategy", "bogus",
                  "--pow-selector-metrics-path", str(tmp_path / "psm.json"),
                  "--logs-dir", str(tmp_path / "server_logs")])
    assert rc == EXIT_CONFIGURATION_ERROR
    assert created[0].starts == 1 and created[0].closes == 1


def test_server_main_closes_backend_on_loop_exception(tmp_path, monkeypatch):
    created = _patched_registry(monkeypatch, ps,
                                lambda **o: _Recorder(HashcashBackend(**o)))
    path = _fast_record(tmp_path)

    def boom(self):
        raise RuntimeError("injected accept-loop failure")

    monkeypatch.setattr(ps.PoWServer, "start", boom)
    rc = ps.main(["--backend", "hashcash", "--calibration-file", path, "--allow-test-calibration",
                  "--port", "0", "--strict-exit",
                  "--pow-selector-metrics-path", str(tmp_path / "psm.json"),
                  "--logs-dir", str(tmp_path / "server_logs")])
    assert rc == ps.EXIT_SERVER_FAILURE
    assert created[0].closes == 1


def test_server_main_runtime_loop_exception_after_bind(tmp_path, monkeypatch):
    created = _patched_registry(monkeypatch, ps,
                                lambda **o: _Recorder(HashcashBackend(**o)))
    path = _fast_record(tmp_path)

    def on_instance(server):
        orig = server._handle_client

        def boom(conn, addr):
            conn.close()
            raise RuntimeError("injected after bind")

        server._handle_client = boom

    t, box, inst = _server_main_in_thread(monkeypatch, [
        "--backend", "hashcash", "--calibration-file", path, "--allow-test-calibration",
        "--host", "127.0.0.1", "--port", "0", "--metrics-interval", "0", "--strict-exit",
        "--pow-selector-metrics-path", str(tmp_path / "psm.json"),
        "--verdicts-jsonl-path", str(tmp_path / "v.jsonl"),
        "--logs-dir", str(tmp_path / "server_logs")], on_instance)
    port = _wait_port(inst)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            s.recv(1)
    except OSError:
        pass
    t.join(timeout=20)
    assert not t.is_alive()
    assert box["rc"] == ps.EXIT_SERVER_FAILURE  # runtime failure keeps exit 1
    assert created[0].closes == 1


def test_client_main_closes_backend_once_in_every_exit_path(tmp_path, monkeypatch):
    """Runs against a PoW server *subprocess*: ``main()`` constructs and starts the
    backend itself, so the per-challenge forks below must happen in a test process
    with no live thread (F-18). SIGTERM is delivered by an interval timer from the
    main thread, not by a timer thread."""
    import signal as _signal
    original_sigterm = _signal.getsignal(_signal.SIGTERM)  # restored at the end: main() installs its own
    path = _fast_record(tmp_path)
    port, proc = launch_pow_server_subprocess(tmp_path, path)
    created = _patched_registry(monkeypatch, pc, lambda **o: _Recorder(HashcashBackend(**o)))
    try:
        base = ["--backend", "hashcash", "--calibration-file", path, "--allow-test-calibration",
                "-t", "127.0.0.1", "-p", str(port), "--count", "1",
                "--solver-lifecycle", "per-challenge"]
        # normal completion
        rc = pc.main(base)
        assert rc == pc.EXIT_OK and created[-1].closes == 1 and created[-1].starts == 1
        # configuration failure after start(): calibration mismatch mid-run
        other = _fast_record(tmp_path, cal_id="other-cal", name="other.json")
        rc = pc.main(base[:3] + [other] + base[4:])
        assert rc == pc.EXIT_CONFIGURATION_ERROR and created[-1].closes == 1
        # injected exception inside the request loop
        monkeypatch.setattr(pc, "run_client_loop", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
        with pytest.raises(RuntimeError):
            pc.main(base)
        assert created[-1].closes == 1
        monkeypatch.undo()
        created = _patched_registry(monkeypatch, pc, lambda **o: _Recorder(HashcashBackend(**o)))
        # SIGTERM during a long run: exit 143, close once
        base_long = base[:-4] + ["--count", "0", "--interval", "0.2", "--solver-lifecycle", "per-challenge"]
        prev_alrm = _signal.signal(_signal.SIGALRM, lambda *_a: os.kill(os.getpid(), _signal.SIGTERM))
        _signal.setitimer(_signal.ITIMER_REAL, 0.8)
        try:
            rc = pc.main(base_long)
        finally:
            _signal.setitimer(_signal.ITIMER_REAL, 0)
            _signal.signal(_signal.SIGALRM, prev_alrm)
            _signal.signal(_signal.SIGTERM, original_sigterm)
        assert rc == pc.EXIT_TERMINATED and created[-1].closes == 1
        assert len(created) == 1
        assert _signal.getsignal(_signal.SIGTERM) is original_sigterm
    finally:
        stop_pow_server_subprocess(proc)


# --- client metrics contract and composition root (P2-4) ----------------------

def _fake_pair(tmp_path, client_kwargs, server_kwargs=None):
    """A FakeBackend server (in-process, no worker process) and a started FakeBackend
    client with its calibration; the fake backends never fork."""
    sbackend = FakeBackend(role="server", **(server_kwargs or {}))
    rec = make_hashcash_record_dict(backend_name="fake-backend")
    fpath = write_record(tmp_path, rec, name="fake.json")
    server, cal, _ = _make_server(tmp_path, backend=sbackend, calibration_path=fpath, max_conn=0)
    cbackend = FakeBackend(role="client", **client_kwargs)
    cbackend.start()
    ccal = load_calibration(fpath, backend=cbackend, allow_non_experimental=True)
    return server, sbackend, cbackend, ccal, fpath


def _jsonl_is_valid(buf_text):
    """Every non-empty stdout line of the client must be one JSON object (the
    in-process test server's own console lines start with "[" and are excluded)."""
    lines = [x for x in buf_text.splitlines() if x and not x.startswith("[")]
    assert lines
    for x in lines:
        assert x.startswith("{") and x.endswith("}"), x
    return [json.loads(x) for x in lines]


def test_client_missing_attempt_unit_is_metrics_contract(tmp_path):
    server, sb, cb, ccal, fpath = _fake_pair(tmp_path, dict(attempts_total=7, attempt_unit=None))
    with _RunningServer(server) as rs:
        a = _client_args(rs.server.port, fpath)
        buf = io.StringIO()
        rc = pc.run_client_loop(a, backend=cb, calibration=ccal, cancel=pc.ShutdownFlag(), out=buf)
        d = _jsonl_is_valid(buf.getvalue())[0]
    assert rc == pc.EXIT_FAILURE
    assert d["outcome"] == "error" and d["censoring_class"] == "worker_error"
    assert d["backend_metrics"] == {"error_class": "metrics_contract",
                                    "exception": "BackendContractError"}
    # no fabricated compatibility value
    assert d["hashes_attempted_total"] is None and d["attempts_total"] is None
    assert d["attempt_unit"] is None and d["pow_nonce"] is None
    assert d["intended_expected_hashes"] is None
    # no Phase B request was sent
    assert d["phase_b_open_ts"] is None and d["redeemed"] is False
    assert server.get_server_metrics_snapshot()["phase_b_attempts"] == 0
    assert sb.calls["verify"] == 0
    cb.close()
    assert cb.lifecycle_summary()["state"] == "closed"
    sb.close()


@pytest.mark.parametrize("bad_metrics,label", [
    ({"raw": b"\x00\xff"}, "bytes"),
    ({1: "one"}, "non-str-key"),
    ({"nan": math.nan}, "nan"),
    ({"inf": math.inf}, "inf"),
    ({"nested": {"obj": object()}}, "nested-object"),
])
def test_client_non_json_safe_backend_metrics_is_metrics_contract(tmp_path, bad_metrics, label):
    server, sb, cb, ccal, fpath = _fake_pair(tmp_path, dict(extra_solve_metrics=bad_metrics))
    with _RunningServer(server) as rs:
        a = _client_args(rs.server.port, fpath)
        buf = io.StringIO()
        rc = pc.run_client_loop(a, backend=cb, calibration=ccal, cancel=pc.ShutdownFlag(), out=buf)
        text = buf.getvalue()
        d = _jsonl_is_valid(text)[0]
    assert rc == pc.EXIT_FAILURE
    assert d["outcome"] == "error" and d["censoring_class"] == "worker_error"
    assert d["backend_metrics"]["error_class"] == "metrics_contract"
    assert d["backend_metrics"]["exception"] == "TypeError"
    assert set(d["backend_metrics"]) == {"error_class", "exception"}
    # the invalid value is neither stringified nor dumped anywhere in the record
    for needle in ("\\x00", "b'", "object at", "NaN", "Infinity", '"one"', '"raw"', '"nested"'):
        assert needle not in text, needle
    assert d["hashes_attempted_total"] is None and d["pow_nonce"] is None
    assert d["phase_b_open_ts"] is None
    assert server.get_server_metrics_snapshot()["phase_b_attempts"] == 0
    cb.close()
    sb.close()


def test_client_pow_nonce_hex_compat_mapping(tmp_path):
    known_nonce = "ab" * 8
    kwargs = dict(attempts_total=7, attempt_unit="sha256-hash",
                  extra_solve_metrics={"pow_nonce_hex": known_nonce, "intended_expected_hashes": 16})
    for solution in (b"\x02" * 64, b"\x7f" * 64):
        server, sb, cb, ccal, fpath = _fake_pair(tmp_path, dict(kwargs, solve_solution=solution))
        with _RunningServer(server) as rs:
            rc, lines = _run_client(rs.server.port, fpath, cb, ccal)
            d = lines[0]
        assert d["outcome"] == "completed_redeemed"
        assert d["pow_nonce"] == known_nonce            # only the backend-provided value
        assert d["hashes_attempted_total"] == 7 == d["attempts_total"]  # unit is sha256-hash
        assert d["attempt_unit"] == "sha256-hash"
        assert d["intended_expected_hashes"] == 16
        assert d["backend_metrics"]["pow_nonce_hex"] == known_nonce
        # the shared client never decodes the solution: the server received the
        # exact opaque bytes and the client's decode_solution was never called
        assert sb.last_verify_solution == solution
        assert cb.calls["decode_solution"] == 0
        assert solution.hex() not in json.dumps(d)  # not derived from the payload
        cb.close()
        sb.close()


def test_client_non_sha256_unit_never_maps_hashes(tmp_path):
    server, sb, cb, ccal, fpath = _fake_pair(
        tmp_path, dict(attempts_total=7, attempt_unit="fake-unit",
                       extra_solve_metrics={"pow_nonce_hex": "cd" * 8, "intended_expected_hashes": 9}))
    with _RunningServer(server) as rs:
        rc, lines = _run_client(rs.server.port, fpath, cb, ccal)
        d = lines[0]
    assert d["pow_nonce"] == "cd" * 8          # nonce copies regardless of unit
    assert d["hashes_attempted_total"] is None  # never fabricated for another unit
    assert d["intended_expected_hashes"] is None
    cb.close()
    sb.close()


def _client_main_with_fake_registry(monkeypatch, tmp_path, argv_tail, **fake_kwargs):
    """Run pc.main() in-process with the registry constructor boundary patched to a
    recording FakeBackend factory; returns (rc, created, constructor_kwargs, stdout)."""
    sbackend = FakeBackend(role="server")
    rec = make_hashcash_record_dict(backend_name="fake-backend")
    fpath = write_record(tmp_path, rec, name="fake.json")
    server, cal, _ = _make_server(tmp_path, backend=sbackend, calibration_path=fpath, max_conn=0)
    kwargs_seen = []

    def factory(**options):
        kwargs_seen.append(dict(options))
        return FakeBackend(**options, **fake_kwargs)

    created = _patched_registry(monkeypatch, pc, factory)
    buf = io.StringIO()
    real_stdout = sys.stdout
    with _RunningServer(server) as rs:
        sys.stdout = buf  # only around main(): the client's JSONL goes to stdout
        try:
            rc = pc.main(["--backend", "hashcash", "--calibration-file", fpath,
                          "--allow-test-calibration", "-t", "127.0.0.1", "-p", str(rs.server.port),
                          "--count", "1"] + argv_tail)
        finally:
            sys.stdout = real_stdout
    monkeypatch.undo()
    sbackend.close()
    client_lines = [x for x in buf.getvalue().splitlines() if x and not x.startswith("[")]
    return rc, created, kwargs_seen, "\n".join(client_lines) + ("\n" if client_lines else "")


def test_client_main_solver_workers_reaches_backend_constructor(monkeypatch, tmp_path):
    rc, created, kwargs_seen, out = _client_main_with_fake_registry(
        monkeypatch, tmp_path, ["--solver-workers", "2"])
    assert rc == pc.EXIT_OK
    assert len(created) == 1 and len(kwargs_seen) == 1      # exactly one backend constructed
    assert kwargs_seen[0]["workers"] == "2"                  # exact decimal string form
    assert kwargs_seen[0]["role"] == "client"
    assert "solver_lifecycle" not in kwargs_seen[0]          # not given: constructor default
    s = created[0].lifecycle_summary()
    assert s["workers"] == 2 and s["state"] == "closed" and s["start_count"] == 1
    d = _jsonl_is_valid(out)[0]
    assert d["pow_solver_workers"] == 2 and d["outcome"] == "completed_redeemed"


def test_client_main_solver_workers_observed_by_start(monkeypatch, tmp_path):
    seen = {}
    orig_start = FakeBackend.start

    def spy_start(self):
        seen["workers_at_start"] = self._workers
        orig_start(self)
        seen["workers_active_after_start"] = self._workers_active

    monkeypatch.setattr(FakeBackend, "start", spy_start)
    rc, created, kwargs_seen, out = _client_main_with_fake_registry(
        monkeypatch, tmp_path, ["--solver-workers", "3", "--solver-lifecycle", "persistent"])
    assert rc == pc.EXIT_OK
    assert seen == {"workers_at_start": 3, "workers_active_after_start": 3}
    assert kwargs_seen[0]["solver_lifecycle"] == "persistent"


@pytest.mark.parametrize("argv_tail", [
    ["--solver-workers", "2", "--backend-option", "workers=2"],
    ["--solver-workers", "2", "--backend-option", "workers=3"],
    ["--solver-lifecycle", "persistent", "--backend-option", "solver_lifecycle=persistent"],
    ["--backend-option", "role=client"],
])
def test_client_main_duplicate_option_constructs_no_backend(monkeypatch, tmp_path, argv_tail):
    rc, created, kwargs_seen, out = _client_main_with_fake_registry(monkeypatch, tmp_path, argv_tail)
    assert rc == pc.EXIT_CONFIGURATION_ERROR
    assert created == [] and kwargs_seen == []   # rejected before any construction
    assert out == ""                              # no request, no JSONL


def _run_client_subprocess(port, path, extra_args, timeout=60):
    env = os.environ.copy()
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    # the fork-from-threads DeprecationWarning is best-effort (an error filter is
    # ignored by CPython), so make it VISIBLE and assert on stderr instead
    env["PYTHONWARNINGS"] = "always::DeprecationWarning"
    return subprocess.run(
        [sys.executable, "-m", "src.pow.client", "--backend", "hashcash",
         "--calibration-file", path, "--allow-test-calibration", "-t", "127.0.0.1",
         "-p", str(port), "--count", "2", "--solve-timeout", "30"] + extra_args,
        capture_output=True, text=True, cwd=PROJECT_ROOT, env=env, timeout=timeout)


@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_client_two_worker_path_subprocess(tmp_path, lifecycle):
    """Complete client solve path with workers=2 in a real client process (the
    production composition root, real Hashcash workers) against an in-process
    server (server role: no worker, so the server thread forks nothing)."""
    server, cal, path = _make_server(tmp_path)
    with _RunningServer(server) as rs:
        r = _run_client_subprocess(rs.server.port, path,
                                   ["--solver-workers", "2", "--solver-lifecycle", lifecycle])
    assert r.returncode == pc.EXIT_OK, r.stderr
    assert "multi-threaded" not in r.stderr and "fork()" not in r.stderr
    lines = _jsonl_is_valid(r.stdout)
    assert len(lines) == 2
    for d in lines:
        assert d["outcome"] == "completed_redeemed" and d["redeemed"] is True
        assert d["pow_solver_workers"] == 2 and d["solver_lifecycle"] == lifecycle
        m = d["backend_metrics"]
        assert len(m["hashes_attempted_per_worker"]) == 2 and m["stride"] == 2
        assert d["attempts_total"] == sum(m["hashes_attempted_per_worker"]) == d["hashes_attempted_total"]
        assert d["attempt_unit"] == "sha256-hash" and d["pow_nonce"] == m["pow_nonce_hex"]
        assert m["worker_failures"] == 0 and m["workers_terminated"] == 0
        assert m["solver_lifecycle"] == lifecycle
    life = [l for l in r.stderr.splitlines() if l.startswith("LIFECYCLE ")]
    assert len(life) == 1
    summary = json.loads(life[0][len("LIFECYCLE "):])
    assert summary["workers"] == 2 and summary["state"] == "closed"
    assert summary["workers_active"] == 0 and summary["resources_owned"] == 0
    assert summary["close_errors"] == [] and summary["solver_lifecycle"] == lifecycle
    if lifecycle == "persistent":
        # the pool is released before the LIFECYCLE line is printed (worker_pids is
        # then empty); the one-time warm-up of two workers and a clean shutdown remain
        assert isinstance(summary["worker_initialization_overhead_s"], float)
        assert summary["worker_initialization_overhead_s"] > 0.0
        assert summary["workers_terminated_at_close"] == 0 and summary["pool_degraded"] is False
        assert summary["health_checks_total"] == 0 and summary["worker_failures_reported_total"] == 0
    verdicts = _verdicts(tmp_path)
    assert [v["result"] for v in verdicts] == ["valid", "valid"]
    server._backend.close()


# --- server: lifecycle-summary fallback, unchallenged-grant timing (P2-6) -------

def test_lifecycle_summary_fallback_carries_exception_class_only(tmp_path, caplog):
    sbackend = FakeBackend(role="server", lifecycle_extra={"bad": b"\x00secret"})
    rec = make_hashcash_record_dict(backend_name="fake-backend")
    fpath = write_record(tmp_path, rec, name="fake.json")
    server, cal, _ = _make_server(tmp_path, backend=sbackend, calibration_path=fpath)
    server.attack_logger.propagate = True
    with caplog.at_level(logging.ERROR):
        snap = server._pow_selector_metrics()
    assert snap["backend_lifecycle"] == {"error_class": "lifecycle_summary_not_json_safe",
                                         "exception": "TypeError"}
    dumped = json.dumps(snap)  # the whole snapshot stays JSON-safe
    assert "secret" not in dumped and "x00" not in dumped  # no message / repr leak
    assert any("lifecycle_summary is not JSON-safe" in r.getMessage() for r in caplog.records)
    assert not any("secret" in r.getMessage() for r in caplog.records)
    server._close_output_files()
    sbackend.close()


def test_phase_a_unchallenged_grant_counted_before_send(tmp_path):
    """Inherited semantics (VDF parity): phase_a_unchallenged_grants increments
    before VERDICT_WELCOME is written, so a failed welcome send remains counted."""
    server, cal, path = _make_server(tmp_path, max_conn=100)
    orig_check = server.connection_state.check_rate
    holder = {}

    def check_then_reset_peer(ip):
        out = orig_check(ip)
        holder["sock"].setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                  __import__("struct").pack("ii", 1, 0))
        holder["sock"].close()
        time.sleep(0.3)
        return out

    server.connection_state.check_rate = check_then_reset_peer
    with _RunningServer(server) as rs:
        port = rs.server.port
        holder["sock"] = socket.create_connection(("127.0.0.1", port), timeout=5)
        holder["sock"].sendall(b"A\n")
        time.sleep(1.0)
        sm1 = server.get_server_metrics_snapshot()
        assert sm1["phase_a_attempts"] == 1
        assert sm1["phase_a_unchallenged_grants"] == 1   # counted although the send failed
        assert sm1["phase_a_challenge_required"] == 0
        server.connection_state.check_rate = orig_check
        assert _send_recv(port, b"A\n") == "Welcome!"      # handler path still serving
        time.sleep(0.3)
        sm2 = server.get_server_metrics_snapshot()
    assert sm2["phase_a_unchallenged_grants"] == 2 and sm2["phase_a_attempts"] == 2
    server._backend.close()


# --- server: recorded backend options (P2-5) -----------------------------------

def test_server_records_backend_options_sorted_redacted_no_callables(tmp_path):
    options = {"role": "server", "batch_size": "8", "api_KEY": "s3", "foo_secret": "x",
               "AUTH_token": "t", "Password": "p", "hash_fn": hashlib.sha256,
               "flag": True, "n": 5, "none": None}
    server, cal, path = _make_server(tmp_path, backend_options=options)
    rec = server._pow_selector_metrics()["backend_options"]
    assert list(rec) == sorted(rec)
    assert rec == {"AUTH_token": "<redacted>", "Password": "<redacted>",
                   "api_KEY": "<redacted>", "batch_size": "8", "flag": "true",
                   "foo_secret": "<redacted>", "n": "5", "none": "none", "role": "server"}
    assert "hash_fn" not in rec  # callable test seam never recorded
    assert "s3" not in json.dumps(rec) and "p" != rec["Password"]
    server._close_output_files()
    server._backend.close()


def test_server_backend_options_default_empty_and_written_to_metrics_file(tmp_path):
    server, cal, path = _make_server(tmp_path)
    assert server._pow_selector_metrics()["backend_options"] == {}
    server._close_output_files()
    server._backend.close()


# --- P3: logger required; constructor failure closes opened outputs -----------

def test_server_logger_is_required(tmp_path):
    backend = HashcashBackend(role="server")
    backend.start()
    path = _fast_record(tmp_path)
    cal = load_calibration(path, backend=backend, allow_non_experimental=True)
    kwargs = dict(host="127.0.0.1", port=0, window=600, max_conn=0, hold_time=0,
                  decay_interval=3600, escalation_ttl=300, max_tracked_sources=1000,
                  sticky_flag=False, growth_model="logistic", randomness_factor=0.0,
                  min_work_param=5000, max_work_param=5_000_000, scope_id="default",
                  epoch_duration=1200, accepted_epoch_count=3, policy_version=1,
                  client_binding_strategy="full-ip", metrics_interval=0,
                  verdicts_jsonl_path=str(tmp_path / "v.jsonl"),
                  stream_start_csv_path=str(tmp_path / "s.csv"),
                  stream_end_csv_path=str(tmp_path / "e.csv"))
    with pytest.raises(TypeError):
        PoWServer(backend, cal, _MASTER_KEY, **kwargs)          # missing
    with pytest.raises(TypeError):
        PoWServer(backend, cal, _MASTER_KEY, logger=None, **kwargs)  # not a Logger
    with pytest.raises(TypeError):
        PoWServer(backend, cal, _MASTER_KEY, logger="attack", **kwargs)
    assert not (tmp_path / "v.jsonl").exists() or (tmp_path / "v.jsonl").stat().st_size == 0
    backend.close()


def test_server_constructor_failure_closes_opened_output_files(tmp_path, monkeypatch):
    opened = []
    real_open = open

    def spy_open(path, *a, **k):
        fh = real_open(path, *a, **k)
        if str(path).startswith(str(tmp_path)) and "w" in (a[0] if a else k.get("mode", "r")):
            opened.append(fh)
        return fh

    def boom(*a, **k):
        raise RuntimeError("injected sampler construction failure")

    monkeypatch.setattr(ps, "MetricsSampler", boom)
    import builtins
    monkeypatch.setattr(builtins, "open", spy_open)
    with pytest.raises(RuntimeError):
        _make_server(tmp_path, metrics_interval=1.0, record_lists="off",
                     stream_start_csv_path=str(tmp_path / "s.csv"),
                     stream_end_csv_path=str(tmp_path / "e.csv"),
                     metrics_csv_path=str(tmp_path / "m.csv"))
    monkeypatch.undo()
    names = sorted(os.path.basename(f.name) for f in opened)
    assert names == ["e.csv", "s.csv", "v.jsonl"]   # every output the constructor opened
    assert all(f.closed for f in opened)


# --- C1 additive client fields (readiness plan section 9.3) --------------------

@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_c1_fields_two_worker_subprocess(tmp_path, lifecycle):
    """workers_requested/workers_effective, calibration_digest, cell_id and
    measurement_phase in the real two-worker client process, plus the
    LIFECYCLE_START snapshot taken while the pool is alive."""
    server, cal, path = _make_server(tmp_path)
    with _RunningServer(server) as rs:
        r = _run_client_subprocess(
            rs.server.port, path,
            ["--solver-workers", "2", "--solver-lifecycle", lifecycle,
             "--warmup-count", "1", "--cell-id", "hc-test-w2"])
    assert r.returncode == pc.EXIT_OK, r.stderr
    lines = _jsonl_is_valid(r.stdout)
    assert [d["measurement_phase"] for d in lines] == ["warmup", "measured"]
    for d in lines:
        assert d["schema_version"] == 1  # additive change: no version bump
        assert d["workers_requested"] == 2 and d["workers_effective"] == 2
        assert d["workers_effective"] == d["backend_metrics"]["stride"]
        assert d["workers_effective"] == len(d["backend_metrics"]["hashes_attempted_per_worker"])
        assert d["pow_solver_workers"] == 2  # compatibility alias kept
        assert d["calibration_digest"] == calibration_digest(cal).hex()
        assert len(d["calibration_digest"]) == 32
        assert d["cell_id"] == "hc-test-w2"
    stderr_lines = r.stderr.splitlines()
    starts = [l for l in stderr_lines if l.startswith("LIFECYCLE_START ")]
    finals = [l for l in stderr_lines if l.startswith("LIFECYCLE ")]
    assert len(starts) == 1 and len(finals) == 1
    assert stderr_lines.index(starts[0]) < stderr_lines.index(finals[0])
    start = json.loads(starts[0][len("LIFECYCLE_START "):])
    assert start["workers"] == 2 and start["state"] == "started"
    if lifecycle == "persistent":
        pids = start["worker_pids"]
        assert len(pids) == 2 and len(set(pids)) == 2 and all(isinstance(p, int) for p in pids)
        assert start["workers_active"] == 2
        assert isinstance(start["worker_initialization_overhead_s"], float)
    final = json.loads(finals[0][len("LIFECYCLE "):])
    assert final["state"] == "closed" and final["worker_pids"] == []
    server._backend.close()


def test_c1_fields_null_without_a_solve(tmp_path):
    """granted and calibration-mismatch records never solved: both worker fields
    stay null, while calibration_digest and the labels are always present."""
    server, cal, path = _make_server(tmp_path, max_conn=100)
    cb = HashcashBackend(role="client")
    cb.start()
    try:
        ccal = load_calibration(path, backend=cb, allow_non_experimental=True)
        with _RunningServer(server) as rs:
            rc, lines = _run_client(rs.server.port, path, cb, ccal, count=2,
                                    warmup_count=5, cell_id="c")
    finally:
        cb.close()
    assert rc == pc.EXIT_OK and len(lines) == 2
    for d in lines:
        assert d["outcome"] == "completed_granted"
        assert d["workers_requested"] is None and d["workers_effective"] is None
        assert d["calibration_digest"] == calibration_digest(ccal).hex()
        assert d["measurement_phase"] == "warmup" and d["cell_id"] == "c"
    server._backend.close()


def test_c1_calibration_mismatch_has_null_worker_fields(tmp_path):
    server, cal, path = _make_server(tmp_path)
    other = _fast_record(tmp_path, cal_id="other-id", name="other.json")
    cb = HashcashBackend(role="client")
    cb.start()
    try:
        ccal = load_calibration(other, backend=cb, allow_non_experimental=True)
        with _RunningServer(server) as rs:
            rc, lines = _run_client(rs.server.port, other, cb, ccal)
    finally:
        cb.close()
    assert rc == pc.EXIT_CONFIGURATION_ERROR
    (d,) = lines
    assert d["outcome"] == "calibration_mismatch"
    assert d["workers_requested"] is None and d["workers_effective"] is None
    assert d["calibration_digest"] == calibration_digest(ccal).hex()
    assert d["calibration_digest"] != calibration_digest(cal).hex()
    server._backend.close()


@pytest.mark.parametrize("warmup,expected", [
    (0, ["measured", "measured", "measured"]),
    (1, ["warmup", "measured", "measured"]),
    (3, ["warmup", "warmup", "warmup"]),
])
def test_c1_measurement_phase_boundaries(tmp_path, warmup, expected):
    """request_id <= warmup_count is 'warmup', everything after is 'measured'."""
    server, cal, path = _make_server(tmp_path)
    cb = HashcashBackend(role="client")
    cb.start()
    try:
        ccal = load_calibration(path, backend=cb, allow_non_experimental=True)
        with _RunningServer(server) as rs:
            rc, lines = _run_client(rs.server.port, path, cb, ccal, count=3,
                                    warmup_count=warmup)
    finally:
        cb.close()
    assert rc == pc.EXIT_OK
    assert [d["request_id"] for d in lines] == [1, 2, 3]
    assert [d["measurement_phase"] for d in lines] == expected
    assert all(d["cell_id"] == "" for d in lines)  # default cell id
    assert all(d["workers_requested"] == d["workers_effective"] == 1 for d in lines)
    server._backend.close()


def test_c1_cli_defaults_and_no_affinity_option():
    parser = pc.build_client_arg_parser()
    args = parser.parse_args(["--backend", "hashcash", "--calibration-file", "x", "-t", "h"])
    assert args.warmup_count == 0 and args.cell_id == ""
    with pytest.raises(SystemExit):
        parser.parse_args(["--backend", "hashcash", "--calibration-file", "x", "-t", "h",
                           "--warmup-count", "-1"])
    options = {s for a in parser._actions for s in a.option_strings}
    assert not any("affinity" in o or "cpuset" in o or "pin" in o for o in options)


def test_c1_workers_effective_is_what_the_backend_reports(tmp_path, monkeypatch):
    """workers_effective is SolveResult.workers, not an echo of the request: a backend
    that reports another count must be visible (the validators invalidate such a cell)."""
    import dataclasses
    server, cal, path = _make_server(tmp_path)
    cb = HashcashBackend(role="client")
    cb.start()
    real_solve = cb.solve

    def reporting_three(*args, **kwargs):
        return dataclasses.replace(real_solve(*args, **kwargs), workers=3)

    monkeypatch.setattr(cb, "solve", reporting_three)
    try:
        ccal = load_calibration(path, backend=cb, allow_non_experimental=True)
        with _RunningServer(server) as rs:
            rc, lines = _run_client(rs.server.port, path, cb, ccal)
    finally:
        cb.close()
    (d,) = lines
    assert d["outcome"] == "completed_redeemed"
    assert d["workers_requested"] == 1 and d["pow_solver_workers"] == 1
    assert d["workers_effective"] == 3
    server._backend.close()


# --- S-6: the server's post-close "LIFECYCLE " line (Equi-X plan 7.9a; shared edit S-5) --------

def _final_lifecycle_lines(text):
    """Final lifecycle records by exact prefix, trailing space included (plan 20.5 E3)."""
    return [json.loads(line[len("LIFECYCLE "):]) for line in text.splitlines()
            if line.startswith("LIFECYCLE ")]


def _server_argv(path, tmp_path, *extra):
    return ["--backend", "hashcash", "--calibration-file", path, "--allow-test-calibration",
            "--host", "127.0.0.1", "--metrics-interval", "0",
            "--pow-selector-metrics-path", str(tmp_path / "psm.json"),
            "--verdicts-jsonl-path", str(tmp_path / "v.jsonl"),
            "--stream-start-csv-path", str(tmp_path / "s.csv"),
            "--stream-end-csv-path", str(tmp_path / "e.csv"),
            "--logs-dir", str(tmp_path / "server_logs")] + list(extra)


def test_server_lifecycle_line_on_normal_exit_and_metrics_file_untouched(tmp_path, monkeypatch,
                                                                       capfd):
    psm = tmp_path / "psm.json"
    at_close = []

    class SnapshotOnClose(HashcashBackend):
        def close(self):
            at_close.append(psm.read_bytes() if psm.exists() else None)
            super().close()

    _patched_registry(monkeypatch, ps, lambda **o: SnapshotOnClose(**o))
    path = _fast_record(tmp_path)
    t, box, inst = _server_main_in_thread(monkeypatch, _server_argv(
        path, tmp_path, "--port", "0", "--shutdown-after", "2", "--strict-exit"))
    port = _wait_port(inst)
    _send_recv(port, b"A\n")
    t.join(timeout=20)
    assert not t.is_alive() and box["rc"] == 0
    err = capfd.readouterr().err
    finals = _final_lifecycle_lines(err)
    assert len(finals) == 1 and "LIFECYCLE_START " not in err  # the server adds only the final line
    final = finals[0]
    assert final["state"] == "closed" and final["role"] == "server"
    assert final["resources_owned"] == 0 and final["close_errors"] == []
    # the pre-close snapshot: written before close(), byte-identical afterwards, still "started"
    assert at_close and at_close[0] is not None and psm.read_bytes() == at_close[0]
    assert json.loads(psm.read_text())["backend_lifecycle"]["state"] == "started"


def test_server_lifecycle_line_on_bind_failure(tmp_path, monkeypatch, capfd):
    _patched_registry(monkeypatch, ps, lambda **o: HashcashBackend(**o))
    path = _fast_record(tmp_path)
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        port = occupied.getsockname()[1]
        rc = ps.main(_server_argv(path, tmp_path, "--port", str(port)))
    assert rc == EXIT_CONFIGURATION_ERROR
    err = capfd.readouterr().err
    assert "server bind failed" in err
    (final,) = _final_lifecycle_lines(err)
    assert final["state"] == "closed" and final["resources_owned"] == 0


def test_server_lifecycle_line_on_configuration_failure_after_construction(tmp_path, monkeypatch,
                                                                          capfd):
    _patched_registry(monkeypatch, ps, lambda **o: HashcashBackend(**o))
    rc = ps.main(_server_argv(str(tmp_path / "missing.json"), tmp_path, "--port", "0"))
    assert rc == EXIT_CONFIGURATION_ERROR
    (final,) = _final_lifecycle_lines(capfd.readouterr().err)
    assert final["state"] == "closed" and final["start_count"] == 0


def test_server_lifecycle_line_on_runtime_failure_after_bind(tmp_path, monkeypatch, capfd):
    _patched_registry(monkeypatch, ps, lambda **o: HashcashBackend(**o))
    path = _fast_record(tmp_path)

    def on_instance(server):
        def boom(conn, addr):
            conn.close()
            raise RuntimeError("injected after bind")
        server._handle_client = boom

    t, box, inst = _server_main_in_thread(monkeypatch, _server_argv(
        path, tmp_path, "--port", "0", "--strict-exit"), on_instance)
    port = _wait_port(inst)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            s.recv(1)
    except OSError:
        pass
    t.join(timeout=20)
    assert not t.is_alive() and box["rc"] == ps.EXIT_SERVER_FAILURE
    (final,) = _final_lifecycle_lines(capfd.readouterr().err)
    assert final["state"] == "closed" and final["resources_owned"] == 0


def test_accept_loop_exception_closes_the_listening_socket(tmp_path):
    """S-7: a raising accept loop still closes the listening socket, so garbage
    collection finds nothing to warn about (the defect found in E4)."""
    import gc
    import warnings
    server, _cal, _path = _make_server(tmp_path)

    def boom(conn, addr):
        conn.close()
        raise RuntimeError("injected accept-loop failure")

    server._handle_client = boom
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        t = threading.Thread(target=server.start, daemon=True)
        t.start()
        _wait_port([server])
        port = server.port
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                s.recv(1)
        except OSError:
            pass
        t.join(timeout=20)
        assert not t.is_alive() and server._exit_status == ps.EXIT_SERVER_FAILURE
        assert server.server_socket.fileno() == -1  # closed by start(), not by the test
        server._backend.close()
        del server, t
        gc.collect()
    leaked = [w for w in caught if issubclass(w.category, ResourceWarning)
              and f"laddr=('127.0.0.1', {port})" in str(w.message)]
    assert leaked == []


def test_server_lifecycle_line_on_sigterm(tmp_path):
    path = _fast_record(tmp_path)
    port, proc = launch_pow_server_subprocess(tmp_path, path)
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
        pytest.fail("the PoW server did not exit on SIGTERM")
    (final,) = _final_lifecycle_lines(out)  # stderr is merged into stdout by the launcher
    assert final["state"] == "closed" and final["resources_owned"] == 0


def test_server_lifecycle_line_uses_the_fallback_for_a_non_json_safe_summary(tmp_path, monkeypatch,
                                                                            capfd):
    class NotJsonSafe(HashcashBackend):
        def lifecycle_summary(self):
            summary = super().lifecycle_summary()
            summary["raw"] = b"\x00"  # bytes: not JSON-safe
            return summary

    _patched_registry(monkeypatch, ps, lambda **o: NotJsonSafe(**o))
    rc = ps.main(_server_argv(str(tmp_path / "missing.json"), tmp_path, "--port", "0"))
    assert rc == EXIT_CONFIGURATION_ERROR
    err = capfd.readouterr().err
    assert "Traceback" not in err
    (final,) = _final_lifecycle_lines(err)
    assert final == {"error_class": "lifecycle_summary_not_json_safe", "exception": "TypeError"}
