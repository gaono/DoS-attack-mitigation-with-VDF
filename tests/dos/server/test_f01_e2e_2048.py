"""F-01 verification (Wave 2): real server processes, the real 2048-bit modulus
(data/vdf_params.txt, read only) and the approved T = 5000, over loopback.

Gap G7: no test ran an honest proof at the approved parameters through the
server. Covers split stateful, split stateless, inline stateful and inline
stateless: forged (0, 0) and (y, pi + N) are rejected, the honest proof is
accepted, and (split) the verdict rows attribute each rejection.

Each server runs from a temp copy of src/ with a run-local --logs-dir, so <repo>/logs is
never written.

From the P1 remediation session's F-01 verification (2026-10-04); added to the suite in
the 2026-10 repository cleanup.
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

import pytest


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.dos.split_framing import VERDICT_INVALID, VERDICT_WELCOME  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402
from src.vdf_selector.crypto_utils import base64url_decode_nopad, derive_vdf_input_x  # noqa: E402
from src.vdf_selector.growth import DEFAULT_INITIAL_BASE_T  # noqa: E402
from src.vdf_selector.stateless_token import TokenParser  # noqa: E402

PARAMS = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
T = DEFAULT_INITIAL_BASE_T
HOST = "127.0.0.1"
WELCOME_SPLIT = VERDICT_WELCOME
INVALID_SPLIT = VERDICT_INVALID
WELCOME_INLINE = b"Welcome!\n"
ERR_INLINE = b"Error: Invalid VDF proof.\n"


def _params():
    with open(PARAMS) as f:
        vals = [l.strip() for l in f if l.strip()]
    return int(vals[0]), int(vals[1])


N, G = _params()


def _free_port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def src_copy(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("f01_e2e_src")
    shutil.copytree(os.path.join(PROJECT_ROOT, "src"), tmp / "src", ignore=shutil.ignore_patterns("__pycache__"))
    return tmp


@pytest.fixture()
def server(src_copy, tmp_path, request):
    mode, protocol = request.param
    port = _free_port()
    argv = [sys.executable, "-m", "src.dos.detection_server", "--host", HOST, "--port", str(port),
            "--selector-mode", mode, "--params-file", PARAMS, "--growth-model", "constant",
            "--base-t", str(T), "--max-conn", "0", "--window", "60", "--hold-time", "0",
            "--metrics-interval", "0", "--record-lists", "off", "--drain-timeout", "5",
            "--logs-dir", str(tmp_path / "server_logs"),
            "--metrics-csv-path", str(tmp_path / "m.csv"),
            "--stream-start-csv-path", str(tmp_path / "s.csv"),
            "--stream-end-csv-path", str(tmp_path / "e.csv"),
            "--verdicts-jsonl-path", str(tmp_path / "v.jsonl")]
    if protocol == "split":
        argv += ["--protocol-mode", "split", "--split-read-timeout", "5"]
    env = {k: v for k, v in os.environ.items() if k not in ("VDF_TRACE_FILE", "VDF_MASTER_KEY")}
    env["PYTHONPATH"] = str(src_copy)
    env["PYTHONUNBUFFERED"] = "1"
    out_path = tmp_path / "server.out"
    out = open(out_path, "w")
    proc = subprocess.Popen(argv, cwd=str(src_copy), env=env, stdout=out, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 30
    while "Server listening on" not in out_path.read_text():
        if proc.poll() is not None or time.monotonic() > deadline:
            proc.kill()
            out.close()
            pytest.fail(f"server did not start: {out_path.read_text()[-2000:]}")
        time.sleep(0.1)
    yield {"mode": mode, "protocol": protocol, "port": port, "verdicts": tmp_path / "v.jsonl",
           "src_copy": src_copy}
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    out.close()


def _solve(mode, fields):
    if mode == "stateful":
        # x is the input the server sent: one per challenge since N-01, not G.
        n, x, t = (int(v) for v in fields)
        assert (n, t) == (N, T)
        y = vdf_lib.evaluate_vdf(n, x, t)
        pi, _ = vdf_lib.generate_wesolowski_proof(n, x, t, y)
        return y, pi
    token_b64, n = fields[0], int(fields[1])
    assert n == N
    token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
    assert token.difficulty_t == T
    x = derive_vdf_input_x(ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
                           client_binding=token.client_binding, scope_hash=token.scope_hash,
                           params_id=token.params_id, policy_version=token.policy_version, n=n)
    y = vdf_lib.evaluate_vdf(n, x, token.difficulty_t)
    pi, _ = vdf_lib.generate_wesolowski_proof(n, x, token.difficulty_t, y)
    return y, pi


def _recv_line(s):
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    return buf


def _split_send(port, line: bytes):
    with socket.create_connection((HOST, port), timeout=30) as s:
        s.sendall(line)
        return _recv_line(s)


def _split_case(srv):
    resp = _split_send(srv["port"], b"A\n").decode("ascii").rstrip("\n")
    handle, body = resp.split("|", 1)
    fields = body.split(",")
    y, pi = _solve(srv["mode"], fields)

    def line(fy, fpi):
        if srv["mode"] == "stateful":
            return f"B{handle}|{N},{fields[1]},{T},{fy},{fpi}\n".encode()
        return f"B{handle}|{handle},{fy},{fpi}\n".encode()
    return line, y, pi


@pytest.mark.parametrize("server", [("stateful", "split"), ("stateless", "split")],
                         indirect=True, ids=["split-stateful", "split-stateless"])
def test_split_forgeries_rejected_honest_accepted_at_2048_t5000(server):
    line, y, pi = _split_case(server)
    assert _split_send(server["port"], line(0, 0)) == INVALID_SPLIT
    assert _split_send(server["port"], line(y, pi + N)) == INVALID_SPLIT
    assert _split_send(server["port"], line(y, pi)) == WELCOME_SPLIT
    assert _split_send(server["port"], line(y, pi)) == INVALID_SPLIT  # consumed / replay
    rows = [json.loads(l) for l in server["verdicts"].read_text().splitlines() if l.strip()]
    assert [r["result"] for r in rows] == ["invalid", "invalid", "valid", "invalid"]
    assert rows[0]["reason"] == "malformed_phase_b"
    if server["mode"] == "stateful":
        assert "reason" not in rows[1] and rows[1]["T"] == T  # library-level rejection
        assert rows[3]["reason"] == "reservation_unknown_handle"
    else:
        assert rows[1]["reason"] == "y_pi_out_of_range"
        assert rows[2]["reason"] == "ok"
        assert rows[3]["reason"] == "replay"
    assert rows[2]["T"] == T


@pytest.mark.parametrize("server", [("stateful", "split")], indirect=True, ids=["split-stateful"])
def test_split_stateful_proof_of_one_challenge_rejected_on_another_at_2048_t5000(server):
    """N-01 at the campaign parameters. At dc37e1e every stateful challenge
    was `N,2,T`, so challenge 1's proof redeemed challenge 2 (decision log N-01)."""
    def issue():
        handle, body = _split_send(server["port"], b"A\n").decode("ascii").rstrip("\n").split("|", 1)
        return handle, body.split(",")

    h1, f1 = issue()
    h2, f2 = issue()
    y1, pi1 = _solve("stateful", f1)
    assert _split_send(server["port"], f"B{h2}|{N},{f1[1]},{T},{y1},{pi1}\n".encode()) == INVALID_SPLIT
    assert _split_send(server["port"], f"B{h1}|{N},{f1[1]},{T},{y1},{pi1}\n".encode()) == WELCOME_SPLIT
    assert f1[1] != f2[1] and int(f1[1]) != G


def _inline_challenge(s, mode):
    buf = b""
    end = f",{T}".encode() if mode == "stateful" else str(N).encode()
    while not buf.endswith(end):
        chunk = s.recv(65536)
        if not chunk:
            raise AssertionError(f"challenge truncated: {buf[:80]!r}")
        buf += chunk
    return buf.decode("ascii").split(",")


def _inline_attempt(port, mode, build):
    with socket.create_connection((HOST, port), timeout=30) as s:
        fields = _inline_challenge(s, mode)
        payload = build(fields)
        s.sendall(payload)
        return _recv_line(s), fields


@pytest.mark.parametrize("server", [("stateful", "inline"), ("stateless", "inline")],
                         indirect=True, ids=["inline-stateful", "inline-stateless"])
def test_inline_forgeries_rejected_honest_accepted_at_2048_t5000(server):
    mode, port = server["mode"], server["port"]
    solved = {}

    def forged_zero(fields):
        y, pi = _solve(mode, fields)
        solved["first"] = (fields, y, pi)
        if mode == "stateful":
            return f"{N},{G},{T},0,0".encode()
        return f"{fields[0]},0,0".encode()

    reply, _ = _inline_attempt(port, mode, forged_zero)
    assert reply == ERR_INLINE

    def forged_congruent(fields):
        y, pi = _solve(mode, fields)
        if mode == "stateful":
            return f"{N},{G},{T},{y},{pi + N}".encode()
        return f"{fields[0]},{y},{pi + N}".encode()

    reply, _ = _inline_attempt(port, mode, forged_congruent)
    assert reply == ERR_INLINE

    # Stateless: not consumed, the honest proof for the FIRST (forged-on) challenge is accepted
    # on a later connection. Stateful: every connection has its own input since A25-01, so the
    # first connection's proof is refused on a later one.
    first_fields, y1, pi1 = solved["first"]

    def honest_first(_fields):
        if mode == "stateful":
            return f"{N},{first_fields[1]},{T},{y1},{pi1}".encode()
        return f"{first_fields[0]},{y1},{pi1}".encode()

    reply, _ = _inline_attempt(port, mode, honest_first)
    assert reply == (ERR_INLINE if mode == "stateful" else WELCOME_INLINE)
