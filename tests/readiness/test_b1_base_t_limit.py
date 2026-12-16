"""B1 (batch item W4, override 6, the owner's option 1): the base-T limit of both servers.

MAX_BASE_T = 50,000,000 bounds a server's base T in both arms (one definition, in
src/dos/detection_server.py, which the PoW server imports). MAX_TIME_PARAMETER (5,000,000) stays the
growth models' cap and the stateful selector's limit: above it only the stateless VDF and PoW
selectors run, only with the constant growth model, and their maximum T is the base T itself,
max(MAX_TIME_PARAMETER, base_t). Every other configuration refuses to start with a clear error, and
a base T at or below 5,000,000 behaves exactly as before.
"""
import contextlib
import hashlib
import io
import logging
import os
import socket
import subprocess
import sys
from fractions import Fraction

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import src.dos.detection_server as ds  # noqa: E402
import src.pow.server as pow_server  # noqa: E402
from src.dos import split_framing  # noqa: E402
from src.pow.backends.hashcash.backend import HashcashBackend  # noqa: E402
from src.pow.calibration import canonical_json, load_calibration  # noqa: E402
from src.pow.framing import parse_phase_a_body  # noqa: E402
from src.pow.token import parse_unverified as parse_pow_token  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402
from src.vdf_selector.crypto_utils import base64url_decode_nopad  # noqa: E402
from src.vdf_selector.growth import MAX_TIME_PARAMETER  # noqa: E402
from src.vdf_selector.stateless_token import TokenParser  # noqa: E402
from tests.pow.conftest import (  # noqa: E402
    launch_pow_server_subprocess,
    launch_vdf_stateless_server,
    make_hashcash_record_dict,
    stop_pow_server_subprocess,
    write_record,
)

SIX_MILLION = 6_000_000
_LOGGER_NAMES = ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger")
_C_VDF, _R_HASH = "0.0000000032", "1000000"


def _env():
    env = {k: v for k, v in os.environ.items() if k not in ("VDF_TRACE_FILE", "VDF_MASTER_KEY")}
    env["PYTHONPATH"] = PROJECT_ROOT
    return env


def _pow_record(tmp_path):
    rec = make_hashcash_record_dict(calibration_id="b1-base-t", r_hash=_R_HASH, c_vdf=_C_VDF)
    without = {k: v for k, v in rec.items() if k != "integrity_sha256"}
    rec["integrity_sha256"] = hashlib.sha256(canonical_json(without)).hexdigest()
    return write_record(tmp_path, rec, name="b1_hashcash.json")


class _Socket:
    """Records sends; recv serves ``line`` bytes."""

    def __init__(self, line=b""):
        self._buf = bytearray(line)
        self.sent = []

    def settimeout(self, _t):
        pass

    def sendall(self, data):
        self.sent.append(bytes(data))

    def recv(self, n):
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        return chunk

    def close(self):
        pass


@pytest.fixture()
def vdf_server_factory(tmp_path, monkeypatch):
    """In-process detection servers on a 64-bit modulus (no socket is bound); returns
    (server, logs_dir) or raises SystemExit as Server() does."""
    monkeypatch.delenv("VDF_TRACE_FILE", raising=False)
    monkeypatch.delenv("VDF_MASTER_KEY", raising=False)
    n = vdf_lib.generate_rsa_modulus_for_setup(32)
    params = tmp_path / "params.txt"
    params.write_text(f"{n}\n2\n")
    key = tmp_path / "master.key"
    key.write_bytes(bytes(range(32)))
    built = []
    count = [0]

    def build(selector_mode, growth_model, base_t, protocol_mode="split"):
        logs = tmp_path / f"server{count[0]}"
        count[0] += 1
        kw = {"master_key_file": str(key)} if selector_mode == "stateless" else {}
        with contextlib.redirect_stdout(io.StringIO()):
            server = ds.Server(host="127.0.0.1", port=0, time_window=60, max_conn=0,
                               growth_model=growth_model, randomness_factor=0.0, hold_time=0,
                               selector_mode=selector_mode, protocol_mode=protocol_mode,
                               params_file=str(params), base_t=base_t, record_lists="off",
                               metrics_interval=0, logs_dir=str(logs), **kw)
        built.append(server)
        return server, logs

    yield build
    for server in built:
        for f in (server._stream_start_file, server._stream_end_file):
            if f is not None and not f.closed:
                f.close()
        server._close_verdict_writer()
    for name in _LOGGER_NAMES:
        lg = logging.getLogger(name)
        for h in list(lg.handlers):
            h.close()
            lg.removeHandler(h)


# --------------------------------------------------------------------------- the rule

def test_max_base_t_is_one_limit_for_both_servers():
    assert ds.MAX_BASE_T == 50_000_000
    assert pow_server.MAX_BASE_T is ds.MAX_BASE_T
    assert pow_server.check_base_t is ds.check_base_t
    assert pow_server.max_t_for_base is ds.max_t_for_base
    assert MAX_TIME_PARAMETER == 5_000_000  # growth.py's cap is unchanged


@pytest.mark.parametrize("base_t,mode,model,refusal", [
    (5_000, "stateful", "logistic", None),
    (5_000_000, "stateful", "constant", None),
    (5_000_000, "stateless", "logistic", None),
    (5_000_001, "stateless", "constant", None),
    (50_000_000, "stateless", "constant", None),
    (50_000_001, "stateless", "constant", r"exceeds MAX_BASE_T \(50000000\)"),
    (5_000_001, "stateful", "constant", r"stateful selector"),
    (6_000_000, "stateless", "logistic", r"logistic growth model"),
    (6_000_000, "stateless", "linear", r"linear growth model"),
])
def test_check_base_t(base_t, mode, model, refusal):
    if refusal is None:
        assert ds.check_base_t(base_t, selector_mode=mode, growth_model=model) is None
    else:
        with pytest.raises(ValueError, match=refusal):
            ds.check_base_t(base_t, selector_mode=mode, growth_model=model)


@pytest.mark.parametrize("base_t,expected", [(1, 5_000_000), (5_000, 5_000_000), (5_000_000, 5_000_000),
                                             (6_000_000, 6_000_000), (50_000_000, 50_000_000)])
def test_the_stateless_and_pow_maximum_follows_the_base_only_above_five_million(base_t, expected):
    assert ds.max_t_for_base(base_t) == expected


# --------------------------------------------------------------------------- the VDF server

def test_a_stateless_server_at_six_million_issues_t_six_million_and_framing_accepts_it(vdf_server_factory):
    server, _logs = vdf_server_factory("stateless", "constant", SIX_MILLION)
    assert server.vdf_selector._max_difficulty_t == SIX_MILLION
    sock = _Socket(line=b"A\n")
    with contextlib.redirect_stdout(io.StringIO()):
        ds.SplitHandler(sock, ("10.0.0.7", 40001), server, connection_id=1).handle()
    handle, body = sock.sent[-1].decode("ascii").rstrip("\n").split("|", 1)
    token_b64, n_str = body.split(",")
    token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
    assert token.difficulty_t == SIX_MILLION
    # the server's own Phase B framing accepts the line: T travels inside the token
    sizes = split_framing.validate_startup_framing(int(n_str))
    line = f"B{handle}|{token_b64},2,3".encode("ascii")
    assert split_framing.parse_phase_b_stateless(line, sizes["max_group_digits"]) is not None
    # T = 6,000,000 is inside the server's range: the request reaches the VDF check itself
    result = server.vdf_selector.verify_challenge_result(f"{token_b64},2,3".encode("ascii"), "10.0.0.7")
    assert (result.accepted, result.reject_reason, result.authenticated_t) == \
        (False, "invalid_vdf", SIX_MILLION)


@pytest.mark.parametrize("protocol_mode", ["inline", "split"])
def test_a_stateful_server_above_five_million_refuses_to_start(vdf_server_factory, tmp_path, protocol_mode):
    with pytest.raises(SystemExit) as exc:
        vdf_server_factory("stateful", "constant", 5_000_001, protocol_mode=protocol_mode)
    assert exc.value.code == 1
    log = (tmp_path / "server0" / "dos_detection.log").read_text()
    assert "FATAL: Could not initialize services: base T 5000001 exceeds MAX_TIME_PARAMETER " \
           "(5000000), the limit of the stateful selector" in log


def test_a_non_constant_growth_model_above_five_million_refuses_to_start(vdf_server_factory, tmp_path):
    with pytest.raises(SystemExit) as exc:
        vdf_server_factory("stateless", "logistic", SIX_MILLION)
    assert exc.value.code == 1
    log = (tmp_path / "server0" / "dos_detection.log").read_text()
    assert "FATAL: Could not initialize services: base T 6000000 exceeds MAX_TIME_PARAMETER " \
           "(5000000), the cap of the logistic growth model" in log


@pytest.mark.parametrize("base_t", [5_000, 5_000_000])
def test_at_or_below_five_million_the_stateless_maximum_is_unchanged(vdf_server_factory, base_t):
    server, _logs = vdf_server_factory("stateless", "logistic", base_t)
    assert server.vdf_selector._max_difficulty_t == MAX_TIME_PARAMETER


def _detection_server_cli(tmp_path, *args):
    return subprocess.run([sys.executable, "-m", "src.dos.detection_server", "--host", "127.0.0.1",
                           "--port", "0", "--logs-dir", str(tmp_path / "cli_logs"), *args],
                          cwd=str(tmp_path), env=_env(), capture_output=True, text=True, timeout=60)


def test_the_detection_server_cli_refuses_a_base_t_above_max_base_t(tmp_path):
    proc = _detection_server_cli(tmp_path, "--selector-mode", "stateless", "--growth-model", "constant",
                                 "--base-t", "50000001")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "exceeds MAX_BASE_T (50000000)" in proc.stderr


def test_the_detection_server_cli_refuses_a_stateful_base_t_above_five_million(tmp_path):
    proc = _detection_server_cli(tmp_path, "--selector-mode", "stateful", "--growth-model", "constant",
                                 "--base-t", "5000001")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "the limit of the stateful selector" in proc.stderr


def test_the_detection_server_starts_at_max_base_t(tmp_path):
    _port, proc = launch_vdf_stateless_server(
        tmp_path, extra_args=["--growth-model", "constant", "--base-t", "50000000"])
    proc.terminate()
    proc.communicate(timeout=10)


# --------------------------------------------------------------------------- the PoW server

def _pow_server_cli(tmp_path, record, *args):
    return subprocess.run([sys.executable, "-m", "src.pow.server", "--backend", "hashcash",
                           "--calibration-file", record, "--allow-test-calibration",
                           "--host", "127.0.0.1", "--port", "0",
                           "--logs-dir", str(tmp_path / "pow_cli_logs"), *args],
                          cwd=PROJECT_ROOT, env=_env(), capture_output=True, text=True, timeout=60)


def test_the_pow_server_refuses_a_base_t_above_max_base_t(tmp_path):
    proc = _pow_server_cli(tmp_path, _pow_record(tmp_path), "--growth-model", "constant",
                           "--base-t", "50000001")
    assert proc.returncode == pow_server.EXIT_CONFIGURATION_ERROR, proc.stdout + proc.stderr
    assert "exceeds MAX_BASE_T (50000000)" in proc.stderr


def test_the_pow_server_refuses_a_non_constant_growth_model_above_five_million(tmp_path):
    proc = _pow_server_cli(tmp_path, _pow_record(tmp_path), "--growth-model", "logistic",
                           "--base-t", "6000000")
    assert proc.returncode == pow_server.EXIT_CONFIGURATION_ERROR, proc.stdout + proc.stderr
    assert "the cap of the logistic growth model" in proc.stderr


def test_the_pow_server_at_six_million_issues_and_maps_w_six_million(tmp_path):
    record = _pow_record(tmp_path)
    port, proc = launch_pow_server_subprocess(
        tmp_path, record, extra_args=["--growth-model", "constant", "--base-t", "6000000"])
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
            s.sendall(b"A\n")
            line = split_framing.read_framed_line(s, split_framing.MAX_LINE, 10).decode("ascii")
    finally:
        stop_pow_server_subprocess(proc)
    handle, body = line.split("|", 1)
    token_b64 = parse_phase_a_body(body)
    assert token_b64 == handle
    assert parse_pow_token(base64url_decode_nopad(token_b64)).work_param == SIX_MILLION
    # the client maps the same W with the same record: expected hashes W x c_vdf x r_hash
    backend = HashcashBackend()
    calibration = load_calibration(record, backend=backend, allow_non_experimental=True)
    work = backend.work_params(SIX_MILLION, calibration.backend_obj)
    want = SIX_MILLION * Fraction(_C_VDF) * Fraction(_R_HASH)
    assert work.intended_expected_hashes == int(want) == 19_200


def test_the_pow_server_starts_at_max_base_t(tmp_path):
    _port, proc = launch_pow_server_subprocess(
        tmp_path, _pow_record(tmp_path), extra_args=["--growth-model", "constant", "--base-t", "50000000"])
    stop_pow_server_subprocess(proc)
