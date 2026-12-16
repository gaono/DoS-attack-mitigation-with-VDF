"""F-01 verification (Wave 2): split-protocol Phase B, both selector modes, with
layer attribution, pending-store state and verdict rows.

Gaps G2-G5 of the Wave 1 analysis: no test attributed the rejection to a layer,
checked the pending-store state/counters after a forgery, or asserted that
hash-to-prime is not reached. In-process real ds.Server (pattern of
tests/dos/split_protocol/test_phase_b_rejection_rows.py), every server path
patched into a temp dir: nothing is written to <repo>/logs. T = 400 (nontrivial pi).

From the P1 remediation session's F-01 verification (2026-10-04); added to the suite in
the 2026-10 repository cleanup.
"""
import contextlib
import io
import json
import logging
import os
import socket
import sys
from unittest import mock

import pytest


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

import src.dos.detection_server as ds  # noqa: E402
import src.vdf_selector.stateless_vdf_selector as sl_mod  # noqa: E402
from src.dos.pending_store import PendingState  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402
from src.vdf_selector.crypto_utils import (  # noqa: E402
    base64url_decode_nopad,
    compute_client_binding,
    derive_vdf_input_x,
)
from src.vdf_selector.stateless_token import TokenParser  # noqa: E402

T = 400
CLIENT = ("127.0.0.1", 50000)
_LOGGERS = ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger")


def _modulus():
    while True:
        n = vdf_lib.generate_rsa_modulus_for_setup(32)
        if len(str(2 * n)) == len(str(n - 1)):
            return n


N = _modulus()


@pytest.fixture()
def make_server(tmp_path, monkeypatch):
    logs = tmp_path / "logs"
    for name, base in (("LOGS_DIR", ""), ("ATTACK_LOG_FILENAME", "dos_detection.log"),
                       ("CONN_START_LOG_FILENAME", "connections_start.log"),
                       ("CONN_START_CSV_FILENAME", "connections_start.csv"),
                       ("CONN_START_SORTED_LOG_FILENAME", "connections_start_sorted.log"),
                       ("CONN_END_SORTED_CSV_FILENAME", "connections_end_sorted.csv"),
                       ("CONN_END_LOG_FILENAME", "connections_end.log"),
                       ("CONN_END_SORTED_LOG_FILENAME", "connections_end_sorted.log"),
                       ("METRICS_CSV_FILENAME", "server_metrics.csv"),
                       ("VERDICTS_JSONL_FILENAME", "phase_b_verdicts.jsonl")):
        monkeypatch.setattr(ds, name, str(logs / base) if base else str(logs))
    monkeypatch.delenv("VDF_TRACE_FILE", raising=False)
    params = tmp_path / "params.txt"
    params.write_text(f"{N}\n2\n")
    key = tmp_path / "master.key"
    key.write_bytes(bytes(range(32)))
    servers = []

    def build(mode):
        verdicts = tmp_path / f"verdicts_{mode}.jsonl"
        kw = {"master_key_file": str(key)} if mode == "stateless" else {}
        with contextlib.redirect_stdout(io.StringIO()):
            server = ds.Server(
                host="127.0.0.1", port=0, time_window=60, max_conn=0, growth_model="constant",
                randomness_factor=0.0, hold_time=0, selector_mode=mode, protocol_mode="split",
                params_file=str(params), base_t=T, record_lists="off", metrics_interval=0,
                metrics_csv_path=str(tmp_path / "m.csv"), stream_start_csv_path=str(tmp_path / "s.csv"),
                stream_end_csv_path=str(tmp_path / "e.csv"), verdicts_jsonl_path=str(verdicts),
                run_id="f01-split-layers", **kw)
        server._f01_verdicts = verdicts
        servers.append(server)
        return server

    yield build
    for server in servers:
        for f in (server._stream_start_file, server._stream_end_file):
            if f is not None and not f.closed:
                f.close()
        server._close_verdict_writer()
    for name in _LOGGERS:
        lg = logging.getLogger(name)
        for h in list(lg.handlers):
            h.close()
            lg.removeHandler(h)


def _rows(server):
    with open(server._f01_verdicts) as f:
        return [json.loads(l) for l in f if l.strip()]


def _phase_b(server, line: str):
    a, b = socket.socketpair()
    try:
        ds.SplitHandler(a, CLIENT, server, connection_id=1)._handle_phase_b(line.encode("utf-8"))
        a.shutdown(socket.SHUT_WR)
        return b.recv(4096)
    finally:
        a.close()
        b.close()


def _honest_stateful():
    y = vdf_lib.evaluate_vdf(N, 2, T)
    pi, _ = vdf_lib.generate_wesolowski_proof(N, 2, T, y)
    assert pi not in (0, 1)
    return y, pi


# A proof for the fixed generator g = 2: only plausible numbers for the forgery
# cases below. Since N-01 every handle has its own input, so an honest
# redemption computes that handle's proof (_honest_for).
Y_SF, PI_SF = _honest_stateful()

# Framing-level rejections: never reach the pending store.
SF_FRAMING = [
    ("y0_pi0", 0, 0), ("y0_honest_pi", 0, PI_SF), ("y0_other_pi", 0, 12345), ("honest_y_pi0", Y_SF, 0),
    ("y_negative", -1, PI_SF), ("pi_minus_N_negative", Y_SF, PI_SF - N),
    ("y_plus_sign", f"+{Y_SF}", PI_SF), ("pi_underscore", Y_SF, f"{PI_SF}_0"),
    ("y_fullwidth_zero", "０", PI_SF),
]
# Library-level rejections (documented residual): pass framing, reserve, rejected by
# the library range check before hash-to-prime; the entry returns to PENDING.
SF_LIBRARY = [
    ("y_equals_N", N, PI_SF), ("pi_equals_N", Y_SF, N),
    ("y_plus_N", Y_SF + N, PI_SF), ("pi_plus_N_congruent", Y_SF, PI_SF + N),
]


def _input(server, handle):
    """The VDF input the server sends for this handle (N-01: one per challenge)."""
    return server.vdf_selector.challenge_input(
        base64url_decode_nopad(handle),
        compute_client_binding(CLIENT[0], server.client_binding_strategy))


def _honest_for(server, handle):
    x = _input(server, handle)
    y = vdf_lib.evaluate_vdf(N, x, T)
    pi, _ = vdf_lib.generate_wesolowski_proof(N, x, T, y)
    return x, y, pi


def _sf_line(handle, x, y, pi, t=T):
    return f"B{handle}|{N},{x},{t},{y},{pi}"


@pytest.mark.parametrize("case_id,y,pi", SF_FRAMING, ids=[c[0] for c in SF_FRAMING])
def test_stateful_framing_rejection_does_not_touch_pending(make_server, case_id, y, pi):
    server = make_server("stateful")
    handle = server.pending_store.insert(
        challenge_t=T, source_key=compute_client_binding(CLIENT[0], server.client_binding_strategy),
        escalation_at_issue=1)
    store = server.pending_store
    x, y_ok, pi_ok = _honest_for(server, handle)
    with mock.patch.object(vdf_lib, "hash_for_challenge_l", wraps=vdf_lib.hash_for_challenge_l) as h2p, \
            mock.patch.object(vdf_lib, "verify_wesolowski_proof", wraps=vdf_lib.verify_wesolowski_proof) as lib_v, \
            mock.patch.object(store, "reserve_for_verification", wraps=store.reserve_for_verification) as reserve:
        assert _phase_b(server, _sf_line(handle, x, y, pi)) == ds.VERDICT_INVALID
    reserve.assert_not_called()
    lib_v.assert_not_called()
    h2p.assert_not_called()
    rows = _rows(server)
    assert len(rows) == 1 and rows[0]["reason"] == "malformed_phase_b" and rows[0]["result"] == "invalid"
    assert store._entries[handle].state == PendingState.PENDING
    assert store._metrics["pending_invalid_redemptions"] == 0
    # Not consumed: honest redemption of the same handle succeeds.
    assert _phase_b(server, _sf_line(handle, x, y_ok, pi_ok)) == ds.VERDICT_WELCOME
    assert store._metrics["pending_consumed"] == 1 and handle not in store._entries
    assert _rows(server)[-1]["result"] == "valid" and _rows(server)[-1]["T"] == T


@pytest.mark.parametrize("case_id,y,pi", SF_LIBRARY, ids=[c[0] for c in SF_LIBRARY])
def test_stateful_library_rejection_before_hash_restores_pending(make_server, case_id, y, pi):
    server = make_server("stateful")
    handle = server.pending_store.insert(
        challenge_t=T, source_key=compute_client_binding(CLIENT[0], server.client_binding_strategy),
        escalation_at_issue=1)
    store = server.pending_store
    x, y_ok, pi_ok = _honest_for(server, handle)
    with mock.patch.object(vdf_lib, "hash_for_challenge_l", wraps=vdf_lib.hash_for_challenge_l) as h2p, \
            mock.patch.object(vdf_lib, "verify_wesolowski_proof", wraps=vdf_lib.verify_wesolowski_proof) as lib_v, \
            mock.patch.object(store, "reserve_for_verification", wraps=store.reserve_for_verification) as reserve:
        assert _phase_b(server, _sf_line(handle, x, y, pi)) == ds.VERDICT_INVALID
    assert reserve.call_count == 1
    assert lib_v.call_count == 1
    h2p.assert_not_called()
    row = _rows(server)[0]
    assert row["result"] == "invalid" and row["T"] == T and "reason" not in row
    assert store._entries[handle].state == PendingState.PENDING
    assert store._metrics["pending_invalid_redemptions"] == 1
    assert _phase_b(server, _sf_line(handle, x, y_ok, pi_ok)) == ds.VERDICT_WELCOME
    assert store._metrics["pending_consumed"] == 1


def test_stateful_honest_proof_through_split_handler(make_server):
    server = make_server("stateful")
    handle = server.pending_store.insert(
        challenge_t=T, source_key=compute_client_binding(CLIENT[0], server.client_binding_strategy),
        escalation_at_issue=1)
    x, y, pi = _honest_for(server, handle)
    assert _phase_b(server, _sf_line(handle, x, y, pi)) == ds.VERDICT_WELCOME
    assert _phase_b(server, _sf_line(handle, x, y, pi)) == ds.VERDICT_INVALID  # handle consumed


def _stateless_challenge(server):
    _t, challenge = server.vdf_selector.issue_challenge(CLIENT[0], 1)
    token_b64 = challenge.decode("ascii").split(",")[0]
    token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
    x = derive_vdf_input_x(ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
                           client_binding=token.client_binding, scope_hash=token.scope_hash,
                           params_id=token.params_id, policy_version=token.policy_version, n=N)
    y = vdf_lib.evaluate_vdf(N, x, token.difficulty_t)
    pi, _ = vdf_lib.generate_wesolowski_proof(N, x, token.difficulty_t, y)
    assert token.difficulty_t == T and pi not in (0, 1)
    return token_b64, y, pi


SL_CASES = [  # (case id, builder(y, pi), expected verdict reason)
    ("y0_pi0", lambda y, pi: (0, 0), "malformed_phase_b"),
    ("y0_honest_pi", lambda y, pi: (0, pi), "malformed_phase_b"),
    ("honest_y_pi0", lambda y, pi: (y, 0), "malformed_phase_b"),
    ("y_negative", lambda y, pi: (-1, pi), "malformed_phase_b"),
    ("pi_minus_N_negative", lambda y, pi: (y, pi - N), "malformed_phase_b"),
    ("y_plus_sign", lambda y, pi: (f"+{y}", pi), "malformed_phase_b"),
    ("y_fullwidth_zero", lambda y, pi: ("０", pi), "malformed_phase_b"),
    ("y_equals_N", lambda y, pi: (N, pi), "y_pi_out_of_range"),
    ("pi_equals_N", lambda y, pi: (y, N), "y_pi_out_of_range"),
    ("y_plus_N", lambda y, pi: (y + N, pi), "y_pi_out_of_range"),
    ("pi_plus_N_congruent", lambda y, pi: (y, pi + N), "y_pi_out_of_range"),
]


@pytest.mark.parametrize("case_id,build,reason", SL_CASES, ids=[c[0] for c in SL_CASES])
def test_stateless_rejection_before_verification_and_token_not_consumed(make_server, case_id, build, reason):
    server = make_server("stateless")
    tok, y, pi = _stateless_challenge(server)
    fy, fpi = build(y, pi)
    with mock.patch.object(vdf_lib, "hash_for_challenge_l", wraps=vdf_lib.hash_for_challenge_l) as h2p, \
            mock.patch.object(sl_mod, "verify_wesolowski_proof", wraps=sl_mod.verify_wesolowski_proof) as lib_v, \
            mock.patch.object(sl_mod, "derive_vdf_input_x", wraps=sl_mod.derive_vdf_input_x) as derive:
        assert _phase_b(server, f"B{tok}|{tok},{fy},{fpi}") == ds.VERDICT_INVALID
    h2p.assert_not_called()
    lib_v.assert_not_called()
    derive.assert_not_called()
    row = _rows(server)[0]
    assert row["result"] == "invalid" and row["reason"] == reason
    snap = server.vdf_selector.get_metrics_snapshot()
    assert snap["vdf_verify_count"] == 0 and snap["replay_cache_entries"] == 0
    assert _phase_b(server, f"B{tok}|{tok},{y},{pi}") == ds.VERDICT_WELCOME
    assert _rows(server)[-1]["reason"] == "ok" and _rows(server)[-1]["T"] == T
    assert _phase_b(server, f"B{tok}|{tok},{y},{pi}") == ds.VERDICT_INVALID
    assert _rows(server)[-1]["reason"] == "replay"
