"""F-01 regression: the split server must reject a Phase B proof whose y or pi lies
outside [1, N-1], in both selector modes, without consuming the challenge.

One real server subprocess per selector mode (64-bit modulus, constant T,
--max-conn 0 so that every Phase A is challenged). Each case takes a fresh
challenge, sends the out-of-range proof, expects VERDICT_INVALID, then redeems the
same challenge with the honest proof and expects VERDICT_WELCOME.
"""

import os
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
from src.vdf_selector.stateless_token import TokenParser  # noqa: E402

DOS_SERVER_SCRIPT = os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py")
HOST = "127.0.0.1"
PORTS = {"stateful": 65482, "stateless": 65483}
TEST_N_BITS = 64
FIXED_T = 100


def _modulus():
    # pi + N must fit the server's decimal-digit budget for group elements, so that
    # a non-canonical pi passes framing and reaches the verifier.
    while True:
        n = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)
        if len(str(2 * n)) == len(str(n - 1)):
            return n


def _send_recv(port, data, timeout=10):
    with socket.create_connection((HOST, port), timeout=timeout) as s:
        s.sendall(data)
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf


@pytest.fixture(scope="module", params=["stateful", "stateless"])
def server(request, tmp_path_factory):
    mode = request.param
    work = tmp_path_factory.mktemp(f"split_proof_range_{mode}")
    n = _modulus()
    params = work / "vdf_params.txt"
    params.write_text(f"{n}\n2\n")
    port = PORTS[mode]
    env = dict(os.environ, PYTHONPATH=PROJECT_ROOT)
    out = open(work / "server.out", "w")
    proc = subprocess.Popen(
        [sys.executable, DOS_SERVER_SCRIPT, "--host", HOST, "--port", str(port),
         "--max-conn", "0", "--window", "60", "--growth-model", "constant",
         "--base-t", str(FIXED_T), "--protocol-mode", "split", "--selector-mode", mode,
         "--split-read-timeout", "5", "--params-file", str(params),
         "--metrics-interval", "0",
         "--stream-start-csv-path", str(work / "connections_start.csv"),
         "--stream-end-csv-path", str(work / "connections_end_sorted.csv"),
         "--verdicts-jsonl-path", str(work / "phase_b_verdicts.jsonl"),
         "--logs-dir", str(work / "server_logs")],
        stdout=out, stderr=subprocess.STDOUT, env=env)
    deadline = time.monotonic() + 10
    while True:
        try:
            with socket.create_connection((HOST, port), timeout=1):
                break
        except OSError:
            if proc.poll() is not None or time.monotonic() > deadline:
                proc.kill()
                proc.wait(timeout=5)
                out.close()
                pytest.fail(f"{mode} server did not start; see {work / 'server.out'}")
            time.sleep(0.1)
    yield {"mode": mode, "port": port, "n": n}
    proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    out.close()


def _challenge(server):
    resp = _send_recv(server["port"], b"A\n").decode("ascii").rstrip("\n")
    handle, body = resp.split("|", 1)
    return handle, body.split(",")


def _honest(server, fields):
    if server["mode"] == "stateful":
        n, g, t = (int(v) for v in fields)
        y = vdf_lib.evaluate_vdf(n, g, t)
        pi, _ = vdf_lib.generate_wesolowski_proof(n, g, t, y)
        return y, pi
    token_b64, n = fields[0], int(fields[1])
    token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
    x = derive_vdf_input_x(
        ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
        client_binding=token.client_binding, scope_hash=token.scope_hash,
        params_id=token.params_id, policy_version=token.policy_version, n=n)
    y = vdf_lib.evaluate_vdf(n, x, token.difficulty_t)
    pi, _ = vdf_lib.generate_wesolowski_proof(n, x, token.difficulty_t, y)
    return y, pi


def _phase_b(server, handle, fields, y, pi):
    if server["mode"] == "stateful":
        n, g, t = fields
        msg = f"B{handle}|{n},{g},{t},{y},{pi}\n"
    else:
        msg = f"B{handle}|{handle},{y},{pi}\n"
    return _send_recv(server["port"], msg.encode("ascii"))


CASES = [
    ("y0_pi0_trivial_forgery", lambda n, y, pi: (0, 0)),
    ("y0_piN_forgery", lambda n, y, pi: (0, n)),
    ("y_equals_N", lambda n, y, pi: (n, pi)),
    ("pi_equals_N", lambda n, y, pi: (y, n)),
    ("pi_plus_N_congruent_to_honest", lambda n, y, pi: (y, pi + n)),
    ("negative_pi_congruent_to_honest", lambda n, y, pi: (y, pi - n)),
    ("negative_y", lambda n, y, pi: (-1, pi)),
]


@pytest.mark.parametrize("case_id,build", CASES, ids=[c[0] for c in CASES])
def test_out_of_range_rejected_and_challenge_not_consumed(server, case_id, build):
    handle, fields = _challenge(server)
    y, pi = _honest(server, fields)
    bad_y, bad_pi = build(server["n"], y, pi)
    assert _phase_b(server, handle, fields, bad_y, bad_pi) == VERDICT_INVALID
    assert _phase_b(server, handle, fields, y, pi) == VERDICT_WELCOME


def test_honest_proof_accepted(server):
    handle, fields = _challenge(server)
    y, pi = _honest(server, fields)
    assert _phase_b(server, handle, fields, y, pi) == VERDICT_WELCOME
