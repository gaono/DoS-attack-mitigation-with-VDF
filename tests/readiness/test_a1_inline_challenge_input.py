"""A1 (batch item W1, finding A25-01): every inline stateful challenge carries its own VDF input.

At 89ac44c the server's default mode (inline protocol, stateful selector) sent the literal
`N,g,T` with the parameter file's fixed g and verified every proof against g, so one proof of
g^(2^T), computed once, redeemed every inline challenge with that T. The fix sends `N,x,T`, where
x comes from a fresh nonce, the source binding and T under a scope of its own (apart from the
split path's), and verification fails closed when the server-side x is missing.

In-process tests drive a real ds.Server through ClientHandler.handle() with a scripted socket
double. The integration tests run the real server as a subprocess, from a temp copy of src/ with a
run-local --logs-dir, on loopback. The independent checks re-implement the x derivation and the
Wesolowski check without importing project code.
"""
import contextlib
import csv
import hashlib
import io
import ipaddress
import json
import logging
import math
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from unittest import mock

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import src.dos.detection_server as ds  # noqa: E402
from src.dos.split_framing import VERDICT_INVALID, VERDICT_WELCOME  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402
from src.vdf_selector.crypto_utils import base64url_decode_nopad, compute_client_binding  # noqa: E402
from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector  # noqa: E402
from src.vdf_selector.stateless_token import TokenParser  # noqa: E402

T_SMALL = 400
G = 2
N_SMALL = vdf_lib.generate_rsa_modulus_for_setup(32)
ERR = b"Error: Invalid VDF proof.\n"
WELCOME = b"Welcome!\n"
HOST = "127.0.0.1"
PARAMS = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
_LOGGER_NAMES = ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger")


def _solve(n, x, t):
    y = vdf_lib.evaluate_vdf(n, x, t)
    pi, _l = vdf_lib.generate_wesolowski_proof(n, x, t, y)
    return y, pi


# One proof of g^(2^T), computed before any challenge exists: the A25-01 exploit's input.
G_PROOF_SMALL = _solve(N_SMALL, G, T_SMALL)


# --------------------------------------------------------------------------- in-process harness

def _close_loggers():
    for name in _LOGGER_NAMES:
        lg = logging.getLogger(name)
        for h in list(lg.handlers):
            h.close()
            lg.removeHandler(h)


@pytest.fixture()
def make_server(tmp_path, monkeypatch):
    """Builds real in-process stateful servers (max_conn 0: every request is challenged)."""
    monkeypatch.delenv("VDF_TRACE_FILE", raising=False)
    params = tmp_path / "params.txt"
    params.write_text(f"{N_SMALL}\n{G}\n")
    built = []

    def build(*, protocol_mode="inline", strategy=ds.DEFAULT_CLIENT_BINDING_STRATEGY, base_t=T_SMALL):
        logs = tmp_path / f"server{len(built)}"
        with contextlib.redirect_stdout(io.StringIO()):
            server = ds.Server(
                host=HOST, port=0, time_window=60, max_conn=0, growth_model="constant",
                randomness_factor=0.0, hold_time=0, selector_mode="stateful",
                protocol_mode=protocol_mode, client_binding_strategy=strategy,
                params_file=str(params), base_t=base_t, record_lists="off",
                metrics_interval=0, logs_dir=str(logs))
        built.append(server)
        return server

    yield build
    for server in built:
        for f in (server._stream_start_file, server._stream_end_file):
            if f is not None and not f.closed:
                f.close()
        server._close_verdict_writer()
    _close_loggers()


class _Conn:
    """Socket double for ClientHandler: records every send and answers the challenge (the last
    thing sent before the first recv) with respond(challenge) -> bytes."""

    def __init__(self, respond):
        self._respond = respond
        self.sent = []

    def settimeout(self, _t):
        pass

    def sendall(self, data):
        self.sent.append(bytes(data))

    def recv(self, _n):
        return self._respond(self.sent[-1])

    def close(self):
        pass


def _inline(server, ip, respond):
    """One inline connection through ClientHandler.handle(), as Server._handle_client runs it."""
    conn = _Conn(respond)
    with server.active_connection_lock:
        server.active_connection_count += 1
    with contextlib.redirect_stdout(io.StringIO()):
        ds.ClientHandler(conn, (ip, 40000), server, hold_time=0).handle()
    return conn.sent


def _fields(challenge: bytes):
    n, x, t = (int(v) for v in challenge.decode("ascii").split(","))
    return n, x, t


def _honest(record=None):
    def respond(challenge):
        n, x, t = _fields(challenge)
        y, pi = _solve(n, x, t)
        if record is not None:
            record.append((n, x, t, y, pi))
        return f"{n},{x},{t},{y},{pi}".encode()
    return respond


def _fixed(payload: bytes):
    return lambda _challenge: payload


class _SplitSocket:
    """One framed request in, every send recorded (pattern of test_n01_stateful_challenge_input)."""

    def __init__(self, line: bytes):
        self._buf = bytearray(line)
        self.sent = []

    def settimeout(self, _t):
        pass

    def recv(self, n):
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        return chunk

    def sendall(self, data):
        self.sent.append(bytes(data))

    def close(self):
        pass


def _phase_a(server, ip):
    with server.active_connection_lock:
        server.active_connection_count += 1
    sock = _SplitSocket(b"A\n")
    with contextlib.redirect_stdout(io.StringIO()):
        ds.SplitHandler(sock, (ip, 40001), server, connection_id=1).handle()
    (resp,) = sock.sent
    handle, body = resp.decode("ascii").rstrip("\n").split("|", 1)
    n, x, t = (int(v) for v in body.split(","))
    return handle, n, x, t


def _phase_b(server, ip, line: str):
    a, b = socket.socketpair()
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            ds.SplitHandler(a, (ip, 40002), server, connection_id=2)._handle_phase_b(line.encode("ascii"))
        a.shutdown(socket.SHUT_WR)
        return b.recv(4096)
    finally:
        a.close()
        b.close()


# --------------------------------------------------------------------------- independent oracles
# Written from the A1 design note and the Wesolowski construction; no project import.

def _ind_binding(ip: str, strategy: str) -> bytes:
    packed = ipaddress.ip_address(ip).packed
    if strategy == "none":
        return b"\x00" * 16
    if strategy == "full-ip":
        return hashlib.sha256(b"full-ip/" + packed).digest()[:16]
    assert strategy == "ip-prefix" and len(packed) == 4
    return hashlib.sha256(b"v4/" + packed[:3] + b"/24").digest()[:16]


def _ind_inline_x(n: int, nonce: bytes, ip: str, strategy: str, t: int) -> int:
    n_bytes = n.to_bytes((n.bit_length() + 7) // 8, "big")
    scope = hashlib.sha256(b"VDF-SCOPE/v1" + b"stateful-inline-challenge/v1").digest()[:16]
    params_id = hashlib.sha256(b"VDF-PARAMS" + n_bytes + b"wesolowski-rsa-v1"
                               + (1).to_bytes(4, "big")).digest()[:16]
    base = (b"VDF-CHALLENGE" + t.to_bytes(8, "big") + nonce + _ind_binding(ip, strategy)
            + scope + params_id + (0).to_bytes(4, "big"))
    counter = 0
    while True:
        data = base if counter == 0 else base + counter.to_bytes(4, "big")
        value = int.from_bytes(hashlib.shake_256(data).digest(len(n_bytes) + 16), "big")
        x = 2 + value % (n - 2)
        if math.gcd(x, n) == 1:
            return x
        counter += 1


def _ind_len_prefixed(v: int) -> bytes:
    b = b"\x00" if v == 0 else v.to_bytes((v.bit_length() + 7) // 8, "big")
    return len(b).to_bytes(4, "big") + b


_IND_PRIMES = [p for p in range(2, 1000) if all(p % q for q in range(2, int(p ** 0.5) + 1))]


def _ind_probable_prime(m: int) -> bool:
    # Trial division, then Miller-Rabin to 40 fixed prime bases: an oracle for hash outputs.
    if m < 2:
        return False
    for p in _IND_PRIMES:
        if m % p == 0:
            return m == p
    d, s = m - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in _IND_PRIMES[:40]:
        z = pow(a, d, m)
        if z in (1, m - 1):
            continue
        for _ in range(s - 1):
            z = z * z % m
            if z == m - 1:
                break
        else:
            return False
    return True


def _ind_hash_prime(x: int, y: int, t: int) -> int:
    prefix = (b"WESOLOWSKI_CHALLENGE_L_V1" + _ind_len_prefixed(x) + _ind_len_prefixed(y)
              + _ind_len_prefixed(t))
    counter = 0
    while True:
        digest = hashlib.sha256(prefix + counter.to_bytes(4, "big")).digest()
        candidate = int.from_bytes(digest, "big") | (1 << 255) | 1
        if _ind_probable_prime(candidate):
            return candidate
        counter += 1


def _ind_verify(n: int, x: int, t: int, y: int, pi: int) -> bool:
    """Wesolowski's check: accept iff pi^l * x^r = y (mod N), with r = 2^T mod l and l the
    hash-to-prime of (x, y, T)."""
    if not (1 <= y < n and 1 <= pi < n):
        return False
    ell = _ind_hash_prime(x, y, t)
    return pow(pi, ell, n) * pow(x, pow(2, t, ell), n) % n == y


# --------------------------------------------------------------------------- in-process tests

def test_precomputed_g_proof_rejected_on_five_fresh_inline_challenges(make_server):
    """The A25-01 exploit in-process: one proof of g^(2^T), computed before any challenge, is sent
    on five fresh inline stateful challenges from five sources. At 89ac44c all five get Welcome."""
    server = make_server()
    y, pi = G_PROOF_SMALL
    payload = f"{N_SMALL},{G},{T_SMALL},{y},{pi}".encode()
    for k in range(2, 7):
        sent = _inline(server, f"10.0.0.{k}", _fixed(payload))
        assert sent[-1] == ERR, (k, sent[-1])
        assert WELCOME not in sent


def test_g_proof_echoing_the_issued_input_is_rejected(make_server):
    """The same proof with the issued input echoed in the base field: it reaches the
    cryptographic check and fails there."""
    server = make_server()
    y, pi = G_PROOF_SMALL

    def respond(challenge):
        n, x, t = _fields(challenge)
        return f"{n},{x},{t},{y},{pi}".encode()

    for k in range(2, 7):
        assert _inline(server, f"10.0.0.{k}", respond)[-1] == ERR, k


def test_each_inline_challenge_carries_its_own_input(make_server):
    server = make_server()
    issued = []
    for _ in range(5):
        sent = _inline(server, "10.0.0.2", _honest())
        assert sent[-1] == WELCOME
        issued.append(_fields(sent[0]))
    assert len({x for _n, x, _t in issued}) == 5
    for n, x, t in issued:
        assert (n, t) == (N_SMALL, T_SMALL)
        assert x != G and 2 <= x < n and math.gcd(x, n) == 1


def test_proof_from_an_earlier_challenge_of_the_same_client_is_rejected(make_server):
    server = make_server()
    first = []
    assert _inline(server, "10.0.0.2", _honest(first))[-1] == WELCOME
    n, x1, t, y1, pi1 = first[0]
    # The first challenge's whole proof line, replayed on a new challenge.
    assert _inline(server, "10.0.0.2", _fixed(f"{n},{x1},{t},{y1},{pi1}".encode()))[-1] == ERR

    # The new challenge's own input echoed, with the old proof.
    def echo_new(challenge):
        _n, x2, _t = _fields(challenge)
        return f"{n},{x2},{t},{y1},{pi1}".encode()

    assert _inline(server, "10.0.0.2", echo_new)[-1] == ERR


@pytest.mark.parametrize("strategy", ["ip-prefix", "full-ip", "none"])
def test_proof_for_another_client_is_rejected(make_server, strategy):
    """With ip-prefix or none the two sources share a binding; the fresh nonce still separates
    their inputs."""
    server = make_server(strategy=strategy)
    a = []
    assert _inline(server, "10.0.0.2", _honest(a))[-1] == WELCOME
    n, xa, t, ya, pia = a[0]
    assert _inline(server, "10.0.0.3", _fixed(f"{n},{xa},{t},{ya},{pia}".encode()))[-1] == ERR


@pytest.mark.parametrize("delta", [-1, 1])
@pytest.mark.parametrize("echo_issued_t", [True, False])
def test_proof_for_a_different_t_is_rejected(make_server, delta, echo_issued_t):
    """Regression guard, passing at 89ac44c too: T is in the (N, input, T) check and in l.
    A1's own T requirement (T among the input's fields) is test_the_inline_input_binds_t."""
    server = make_server()

    def respond(challenge):
        n, x, t = _fields(challenge)
        y, pi = _solve(n, x, t + delta)
        return f"{n},{x},{t if echo_issued_t else t + delta},{y},{pi}".encode()

    assert _inline(server, "10.0.0.2", respond)[-1] == ERR


@pytest.mark.parametrize("delta", [-1, 1])
def test_the_inline_input_binds_t(make_server, delta):
    """The same nonce and source at T and T + delta give different inputs: T is one of the
    derivation's fields, not only a field the verifier compares."""
    nonce = bytes(range(16))
    inputs = {}
    for base_t in (T_SMALL, T_SMALL + delta):
        server = make_server(base_t=base_t)
        with mock.patch.object(ds.secrets, "token_bytes", return_value=nonce):
            sent = _inline(server, "10.0.0.2", _honest())
        assert sent[-1] == WELCOME
        _n, x, t = _fields(sent[0])
        assert t == base_t
        inputs[t] = x
    assert inputs[T_SMALL] != inputs[T_SMALL + delta], inputs


def test_split_and_inline_inputs_are_domain_separated(make_server):
    """split -> inline and inline -> split on one server: neither protocol's proof redeems the
    other's challenge, and the same nonce and binding give different inputs."""
    server = make_server(protocol_mode="split")
    handle, n, xs, t = _phase_a(server, "10.0.0.2")
    ys, pis = _solve(n, xs, t)
    # split -> inline
    assert _inline(server, "10.0.0.2", _fixed(f"{n},{xs},{t},{ys},{pis}".encode()))[-1] == ERR
    # inline -> split
    rec = []
    assert _inline(server, "10.0.0.2", _honest(rec))[-1] == WELCOME
    _n, xi, _t, yi, pii = rec[0]
    assert _phase_b(server, "10.0.0.2", f"B{handle}|{n},{xi},{t},{yi},{pii}") == VERDICT_INVALID
    # Control: the split challenge still redeems with its own proof.
    assert _phase_b(server, "10.0.0.2", f"B{handle}|{n},{xs},{t},{ys},{pis}") == VERDICT_WELCOME
    # The same 16 nonce bytes and binding never give the same input on the two paths.
    sel = server.vdf_selector
    nonce = base64url_decode_nopad(handle)
    binding = compute_client_binding("10.0.0.2", server.client_binding_strategy)
    assert sel.challenge_input(nonce, binding) == xs
    assert sel.inline_challenge_input(nonce, binding, t) != xs


def test_verify_proof_without_a_challenge_input_fails_closed():
    sel = StatefulVDFSelector(N_SMALL, G, logging.getLogger("a1_fail_closed"),
                              growth_model="constant", base_t=T_SMALL)
    y, pi = G_PROOF_SMALL
    with mock.patch.object(vdf_lib, "verify_wesolowski_proof",
                           wraps=vdf_lib.verify_wesolowski_proof) as lib_verify:
        assert sel.verify_proof(T_SMALL, (N_SMALL, G, T_SMALL, y, pi)) is False
    lib_verify.assert_not_called()
    # Control: the same proof verifies once the server-side input is given.
    assert sel.verify_proof(T_SMALL, (N_SMALL, G, T_SMALL, y, pi), challenge_input=G) is True


def _library_verdict(values):
    sel = StatefulVDFSelector(N_SMALL, G, logging.getLogger("a1_library_reached"),
                              growth_model="constant", base_t=T_SMALL)
    with mock.patch.object(vdf_lib, "verify_wesolowski_proof",
                           wraps=vdf_lib.verify_wesolowski_proof) as lib_verify:
        result = sel.verify_proof(T_SMALL, (N_SMALL, G, T_SMALL) + values, challenge_input=G)
    return result, lib_verify.call_count


@pytest.mark.parametrize("which", ["y0_pi0", "y0_piN", "pi_plus_N", "pi_minus_N"])
def test_out_of_range_values_are_rejected_by_the_library_when_the_input_is_given(which):
    """Coverage kept for test_stateful_proof_range.test_verify_proof_rejects_out_of_range_without_parse:
    since A1 that test, without an input, stops at the fail-closed check. With the server-side
    input given, as on the split path, the library's range check refuses the values."""
    y, pi = G_PROOF_SMALL
    values = {"y0_pi0": (0, 0), "y0_piN": (0, N_SMALL), "pi_plus_N": (y, pi + N_SMALL),
              "pi_minus_N": (y, pi - N_SMALL)}[which]
    assert _library_verdict(values) == (False, 1)


def test_an_invalid_proof_is_rejected_by_the_library_when_the_input_is_given():
    """Coverage kept for test_stateful_regression.test_stateful_invalid_proof_rejected, which,
    without an input, now stops at the fail-closed check."""
    assert _library_verdict((42, 99)) == (False, 1)
    assert _library_verdict(G_PROOF_SMALL) == (True, 1)


def test_inline_verification_without_a_challenge_input_rejects(make_server):
    server = make_server()
    y, pi = G_PROOF_SMALL
    conn = _Conn(_fixed(f"{N_SMALL},{G},{T_SMALL},{y},{pi}".encode()))
    handler = ds.ClientHandler(conn, ("10.0.0.2", 40000), server, hold_time=0)
    accepted, _duration = handler._perform_vdf_challenge(T_SMALL, f"{N_SMALL},{G},{T_SMALL}".encode())
    assert accepted is False
    assert conn.sent[-1] == ERR


def test_honest_clients_are_granted_on_their_own_challenges(make_server):
    server = make_server()
    for k in range(2, 7):
        assert _inline(server, f"10.0.0.{k}", _honest())[-1] == WELCOME, k


_X_VECTORS = [
    ("10.0.0.2", "ip-prefix", 400, bytes(range(16))),
    ("10.0.0.2", "full-ip", 400, bytes(range(16, 32))),
    ("192.168.7.9", "none", 400, b"\xff" * 16),
    ("172.16.0.1", "ip-prefix", 1234, bytes(16)),
    ("10.9.8.7", "full-ip", 99, hashlib.sha256(b"a1-vector-5").digest()[:16]),
]


def test_server_input_matches_an_independent_derivation(make_server):
    """Five vectors: the x the server sends equals the derivation written from the design note."""
    for ip, strategy, base_t, nonce in _X_VECTORS:
        server = make_server(strategy=strategy, base_t=base_t)
        with mock.patch.object(ds.secrets, "token_bytes", return_value=nonce) as token_bytes:
            sent = _inline(server, ip, _honest())
        assert sent[-1] == WELCOME
        n, x, t = _fields(sent[0])
        assert t == base_t
        assert x == _ind_inline_x(n, nonce, ip, strategy, t), (ip, strategy, base_t)
        token_bytes.assert_called_once_with(16)


def test_independent_wesolowski_check_verifies_a_small_t_inline_proof(make_server):
    server = make_server()
    rec = []
    assert _inline(server, "10.0.0.2", _honest(rec))[-1] == WELCOME
    n, x, t, y, pi = rec[0]
    assert x != G
    assert _ind_verify(n, x, t, y, pi) is True
    assert _ind_verify(n, x, t, y, pi * 2 % n) is False
    assert _ind_verify(n, G, t, *G_PROOF_SMALL) is True
    assert _ind_verify(n, x, t, *G_PROOF_SMALL) is False


# --------------------------------------------------------------------------- real server

def _read_params():
    with open(PARAMS) as f:
        vals = [line.strip() for line in f if line.strip()]
    return int(vals[0]), int(vals[1])


def _free_port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def src_copy(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("a1_src")
    shutil.copytree(os.path.join(PROJECT_ROOT, "src"), tmp / "src",
                    ignore=shutil.ignore_patterns("__pycache__"))
    return tmp


def _env(src_copy):
    env = {k: v for k, v in os.environ.items() if k not in ("VDF_TRACE_FILE", "VDF_MASTER_KEY")}
    env["PYTHONPATH"] = str(src_copy)
    env["PYTHONUNBUFFERED"] = "1"
    return env


@contextlib.contextmanager
def _real_server(src_copy, tmp_path, extra_args=()):
    """The server with its defaults plus --max-conn 0 --hold-time 0. The parameter file is the
    default one, named explicitly because the server runs from a copy of src/; the port and a
    run-local --logs-dir keep the run off <repo>/logs."""
    port = _free_port()
    logs = tmp_path / "server_logs"
    argv = [sys.executable, "-m", "src.dos.detection_server", "--port", str(port),
            "--max-conn", "0", "--hold-time", "0", "--params-file", PARAMS,
            "--logs-dir", str(logs), *extra_args]
    out_path = tmp_path / "server.out"
    with open(out_path, "w") as out:
        proc = subprocess.Popen(argv, cwd=str(src_copy), env=_env(src_copy), stdout=out,
                                stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 30
            while "Server listening on" not in out_path.read_text():
                if proc.poll() is not None or time.monotonic() > deadline:
                    pytest.fail(f"server did not start: {out_path.read_text()[-2000:]}")
                time.sleep(0.1)
            yield {"port": port, "logs": logs}
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def _source(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(60)
    s.bind((ip, 0))
    return s


def _read_until(s, end: bytes, commas: int) -> bytes:
    """Reads one comma-separated challenge (no terminator on the wire): it is complete once it
    holds all its commas and ends with the known last field."""
    buf = b""
    while not (buf.count(b",") == commas and buf.endswith(end)):
        chunk = s.recv(65536)
        if not chunk:
            raise AssertionError(f"challenge truncated: {buf[:80]!r}")
        buf += chunk
    return buf


def _recv_line(s) -> bytes:
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    return buf


def _first_t_with_defaults(n, g):
    """The T a fresh source's first challenged request gets under the server defaults
    (escalation 1), from the real selector pipeline."""
    sel = StatefulVDFSelector(n, g, logging.getLogger("a1_t_probe"))
    t, _challenge = sel.generate_challenge("t-probe", 1)
    return t


def _end_rows(logs):
    with open(logs / "connections_end_sorted.csv", newline="") as f:
        return list(csv.DictReader(f))


SOURCES = [f"127.0.0.{k}" for k in range(2, 7)]
MISMATCH = "Proof verification failed: Mismatched parameters"


def test_real_server_defaults_deny_a_precomputed_g_proof_from_five_sources(src_copy, tmp_path):
    """The audit's exploit against the real server with its defaults (inline, stateful) plus
    --max-conn 0 --hold-time 0: one proof of g^(2^T), computed before any connection, sent from
    five sources. Each denial is the parameter mismatch (the proof's base is g, the challenge's
    is x): five replies, five mismatch warnings, five denied end rows. At 89ac44c: 5 of 5 Welcome."""
    n, g = _read_params()
    t1 = _first_t_with_defaults(n, g)
    y, pi = _solve(n, g, t1)
    payload = f"{n},{g},{t1},{y},{pi}".encode()
    replies, bases = {}, {}
    with _real_server(src_copy, tmp_path) as srv:
        for ip in SOURCES:
            with _source(ip) as s:
                s.connect((HOST, srv["port"]))
                fields = _read_until(s, f",{t1}".encode(), 2).decode("ascii").split(",")
                assert len(fields) == 3 and int(fields[0]) == n and int(fields[2]) == t1
                bases[ip] = int(fields[1])
                s.sendall(payload)
                replies[ip] = _recv_line(s)
    assert replies == {ip: ERR for ip in SOURCES}, replies
    assert len(set(bases.values())) == 5 and g not in bases.values()
    log = (srv["logs"] / "dos_detection.log").read_text()
    assert log.count(MISMATCH) == 5
    assert "Exception during VDF proof verification" not in log
    rows = _end_rows(srv["logs"])
    assert sorted(r["IP"] for r in rows) == SOURCES
    assert {r["Status"] for r in rows} == {"Denied/Disconnected"}
    assert {r["Suspicious"] for r in rows} == {"True"}
    assert {r["Challenge_T"] for r in rows} == {str(t1)}


def test_real_server_defaults_deny_the_g_proof_with_the_issued_input_echoed(src_copy, tmp_path):
    """The same proof with each challenge's own x echoed in the base field: it passes the
    parameter check and fails the cryptographic one (no mismatch warning)."""
    n, g = _read_params()
    t1 = _first_t_with_defaults(n, g)
    y, pi = _solve(n, g, t1)
    replies = {}
    with _real_server(src_copy, tmp_path) as srv:
        for ip in SOURCES:
            with _source(ip) as s:
                s.connect((HOST, srv["port"]))
                fields = _read_until(s, f",{t1}".encode(), 2).decode("ascii").split(",")
                s.sendall(f"{n},{fields[1]},{t1},{y},{pi}".encode())
                replies[ip] = _recv_line(s)
    assert replies == {ip: ERR for ip in SOURCES}, replies
    assert MISMATCH not in (srv["logs"] / "dos_detection.log").read_text()
    assert {r["Status"] for r in _end_rows(srv["logs"])} == {"Denied/Disconnected"}


def test_probe_inline_stateless_denies_a_precomputed_g_proof(src_copy, tmp_path):
    """Probe of the other inline mode (inline + stateless): the challenge is a token, and a proof
    of g^(2^T) for the token's T, sent with the token, is denied for all five sources."""
    n, g = _read_params()
    proofs = {}
    replies = []
    with _real_server(src_copy, tmp_path, ["--selector-mode", "stateless"]) as srv:
        for ip in SOURCES:
            with _source(ip) as s:
                s.connect((HOST, srv["port"]))
                token_b64, n_str = _read_until(s, str(n).encode(), 1).decode("ascii").split(",")
                assert int(n_str) == n
                t = TokenParser.parse_unverified(base64url_decode_nopad(token_b64)).difficulty_t
                if t not in proofs:
                    proofs[t] = _solve(n, g, t)
                y, pi = proofs[t]
                s.sendall(f"{token_b64},{y},{pi}".encode())
                replies.append(_recv_line(s))
    assert replies == [ERR] * 5, replies


def test_unmodified_legacy_vdf_client_completes_end_to_end(src_copy, tmp_path):
    with _real_server(src_copy, tmp_path) as srv:
        res = subprocess.run(
            [sys.executable, "-m", "src.dos.vdf_client", "-t", HOST, "-p", str(srv["port"]),
             "--count", "3"],
            cwd=str(src_copy), env=_env(src_copy), capture_output=True, text=True, timeout=300)
    assert res.returncode == 0, res.stderr[-2000:]
    rows = [json.loads(line) for line in res.stdout.splitlines() if line.strip()]
    assert len(rows) == 3
    for row in rows:
        assert row["challenge_mode"] == "stateful"
        assert row["outcome"] == "completed_granted", row
    assert {r["Status"] for r in _end_rows(srv["logs"])} == {"Access Granted"}
