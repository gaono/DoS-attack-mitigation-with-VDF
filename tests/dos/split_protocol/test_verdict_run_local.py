"""F-03: run-local VDF verdict evidence (--verdict-evidence run-local).

Rows stream into <final>.partial and are published under the final name only at a
clean shutdown (hard link + unlink: atomic, never overwrites). Each row carries the
run id, the selector mode, challenge and connection correlation, the Phase B result,
the verification result, a failure category, the effective VDF parameters and a UTC
timestamp. Without the flag (legacy) nothing changes.

In-process servers have every path patched into tmp; subprocess servers run from a
temp copy of src/ with --logs-dir in tmp. <repo>/logs is never written.
"""

import contextlib
import hashlib
import io
import json
import logging
import os
import re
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
from src.vdf_selector.crypto_utils import (  # noqa: E402
    base64url_decode_nopad, compute_client_binding, derive_vdf_input_x)
from src.vdf_selector.stateless_token import TokenParser  # noqa: E402

T = 60
CLIENT = ("127.0.0.1", 50000)
RUN_ID = "f03-run"
ROW_KEYS = {"schema_family", "schema_version", "run_id", "selector_mode", "connection_id",
            "handle_digest", "result", "verification", "failure_category", "reason", "T",
            "params_sha256", "modulus_bits", "ts", "ts_utc", "verify_duration_ms",
            "escalation", "ip"}
TS_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
N = vdf_lib.generate_rsa_modulus_for_setup(32)


@pytest.fixture()
def env(tmp_path, monkeypatch):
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
    built = []
    yield {"tmp": tmp_path, "params": params, "key": key, "built": built}
    for server in built:
        for f in (server._stream_start_file, server._stream_end_file):
            if f is not None and not f.closed:
                f.close()
        server._close_verdict_writer()
    for name in ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger"):
        lg = logging.getLogger(name)
        for h in list(lg.handlers):
            h.close()
            lg.removeHandler(h)


def _server(env, mode, verdicts, **kw):
    extra = {"master_key_file": str(env["key"])} if mode == "stateless" else {}
    extra.update(kw)
    with contextlib.redirect_stdout(io.StringIO()):
        server = ds.Server(
            host="127.0.0.1", port=0, time_window=60, max_conn=0, growth_model="constant",
            randomness_factor=0.0, hold_time=0, selector_mode=mode, protocol_mode="split",
            params_file=str(env["params"]), base_t=T, record_lists="off", metrics_interval=0,
            metrics_csv_path=str(env["tmp"] / "m.csv"),
            stream_start_csv_path=str(env["tmp"] / "s.csv"),
            stream_end_csv_path=str(env["tmp"] / "e.csv"),
            verdicts_jsonl_path=str(verdicts), run_id=RUN_ID, **extra)
    env["built"].append(server)
    return server


def _phase_b(server, line, connection_id):
    a, b = socket.socketpair()
    try:
        ds.SplitHandler(a, CLIENT, server, connection_id=connection_id)._handle_phase_b(
            line.encode("ascii"))
        a.shutdown(socket.SHUT_WR)
        return b.recv(4096)
    finally:
        a.close()
        b.close()


def _rows(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def test_cli_verdict_evidence_flag():
    parser = ds.build_arg_parser()
    assert parser.parse_args([]).verdict_evidence == "legacy"
    assert parser.parse_args(["--verdict-evidence", "run-local"]).verdict_evidence == "run-local"
    with pytest.raises(SystemExit):
        parser.parse_args(["--verdict-evidence", "other"])


def _assert_row(row, env, mode, *, result, verification, category, reason=None):
    assert set(row) == ROW_KEYS, sorted(set(row) ^ ROW_KEYS)
    assert (row["schema_family"], row["schema_version"]) == ("vdf-verdict", 1)
    assert row["run_id"] == RUN_ID and row["selector_mode"] == mode
    assert row["result"] == result and row["verification"] == verification
    assert row["failure_category"] == category
    if reason is not None:
        assert row["reason"] == reason
    assert row["params_sha256"] == _sha(env["params"])
    assert row["modulus_bits"] == N.bit_length()
    assert TS_UTC.match(row["ts_utc"]), row["ts_utc"]
    assert isinstance(row["connection_id"], int)


def test_stateful_run_local_rows(env):
    final = env["tmp"] / "run" / "phase_b_verdicts.jsonl"
    server = _server(env, "stateful", final, verdict_evidence="run-local")
    partial = str(final) + ".partial"
    assert os.path.isfile(partial) and not final.exists()
    handle = server.pending_store.insert(
        challenge_t=T, source_key=compute_client_binding(CLIENT[0], server.client_binding_strategy),
        escalation_at_issue=1)
    # N-01: the handle's own VDF input, not the fixed g.
    x = server.vdf_selector.challenge_input(
        base64url_decode_nopad(handle), compute_client_binding(CLIENT[0], server.client_binding_strategy))
    y = vdf_lib.evaluate_vdf(N, x, T)
    pi, _ = vdf_lib.generate_wesolowski_proof(N, x, T, y)
    assert _phase_b(server, "Bjunk", 7) == ds.VERDICT_INVALID
    assert _phase_b(server, f"B{handle}|{N},{x},{T},{y},{pi + 1}", 8) == ds.VERDICT_INVALID
    assert _phase_b(server, f"B{handle}|{N},{x},{T},{y},{pi}", 9) == ds.VERDICT_WELCOME
    rows = _rows(partial)
    assert [r["connection_id"] for r in rows] == [7, 8, 9]
    _assert_row(rows[0], env, "stateful", result="invalid", verification="not_run",
                category="pre_verification", reason="malformed_phase_b")
    assert rows[0]["handle_digest"] is None and rows[0]["T"] is None
    _assert_row(rows[1], env, "stateful", result="invalid", verification="failed",
                category="verification", reason="verification_failed")
    _assert_row(rows[2], env, "stateful", result="valid", verification="passed",
                category=None, reason="ok")
    assert rows[1]["handle_digest"] == rows[2]["handle_digest"] and rows[2]["T"] == T


def test_stateless_run_local_rows(env):
    final = env["tmp"] / "run" / "phase_b_verdicts.jsonl"
    server = _server(env, "stateless", final, verdict_evidence="run-local")
    partial = str(final) + ".partial"
    _t, challenge = server.vdf_selector.issue_challenge(CLIENT[0], 1)
    tok = challenge.decode("ascii").split(",")[0]
    token = TokenParser.parse_unverified(base64url_decode_nopad(tok))
    x = derive_vdf_input_x(ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
                           client_binding=token.client_binding, scope_hash=token.scope_hash,
                           params_id=token.params_id, policy_version=token.policy_version, n=N)
    y = vdf_lib.evaluate_vdf(N, x, T)
    pi, _ = vdf_lib.generate_wesolowski_proof(N, x, T, y)
    assert _phase_b(server, f"B{tok}|{tok},{y},{N}", 1) == ds.VERDICT_INVALID
    assert _phase_b(server, f"B{tok}|{tok},{y},{pi + 1}", 2) == ds.VERDICT_INVALID
    assert _phase_b(server, f"B{tok}|{tok},{y},{pi}", 3) == ds.VERDICT_WELCOME
    rows = _rows(partial)
    _assert_row(rows[0], env, "stateless", result="invalid", verification="not_run",
                category="pre_verification", reason="y_pi_out_of_range")
    _assert_row(rows[1], env, "stateless", result="invalid", verification="failed",
                category="verification", reason="invalid_vdf")
    _assert_row(rows[2], env, "stateless", result="valid", verification="passed",
                category=None, reason="ok")


def test_legacy_mode_is_unchanged(env):
    """Default (no flag): the file is the final path, opened as before, and rows keep
    exactly the historical keys."""
    final = env["tmp"] / "legacy.jsonl"
    server = _server(env, "stateful", final)
    assert final.is_file() and not os.path.exists(str(final) + ".partial")
    assert _phase_b(server, "Bjunk", 1) == ds.VERDICT_INVALID
    [row] = _rows(final)
    assert set(row) == {"ts", "handle_digest", "result", "verify_duration_ms", "T",
                        "escalation", "ip", "selector_mode", "reason"}


# ------------------------------------------------------------------ subprocess servers

@pytest.fixture()
def src_copy(tmp_path):
    copy = tmp_path / "repo"
    shutil.copytree(os.path.join(PROJECT_ROOT, "src"), copy / "src",
                    ignore=shutil.ignore_patterns("__pycache__"))
    params = tmp_path / "params.txt"
    params.write_text(f"{N}\n2\n")
    return copy, params


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start(src_copy, run_dir, extra, port=None):
    copy, params = src_copy
    port = port or _free_port()
    env = {k: v for k, v in os.environ.items() if k != "VDF_TRACE_FILE"}
    env.update(PYTHONPATH=str(copy), PYTHONUNBUFFERED="1")
    run_dir.mkdir(parents=True, exist_ok=True)
    out = open(run_dir / "server.out", "w")
    proc = subprocess.Popen(
        [sys.executable, "-m", "src.dos.detection_server", "--host", "127.0.0.1",
         "--port", str(port), "--protocol-mode", "split", "--selector-mode", "stateful",
         "--growth-model", "constant", "--base-t", str(T), "--max-conn", "0",
         "--metrics-interval", "0", "--drain-timeout", "5", "--strict-exit",
         "--params-file", str(params), "--logs-dir", str(run_dir / "server_logs"),
         "--metrics-csv-path", str(run_dir / "m.csv"),
         "--stream-start-csv-path", str(run_dir / "s.csv"),
         "--stream-end-csv-path", str(run_dir / "e.csv"), *extra],
        cwd=str(copy), env=env, stdout=out, stderr=subprocess.STDOUT)
    return proc, port, out


def _wait_listening(proc, run_dir, deadline_s=20):
    deadline = time.monotonic() + deadline_s
    while "Server listening on" not in (run_dir / "server.out").read_text():
        if proc.poll() is not None or time.monotonic() > deadline:
            return False
        time.sleep(0.05)
    return True


def _honest_round_trip(port):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(b"A\n")
        resp = s.recv(4096).decode("ascii").strip()
    handle, body = resp.split("|", 1)
    n, g, t = (int(v) for v in body.split(","))
    y = vdf_lib.evaluate_vdf(n, g, t)
    pi, _ = vdf_lib.generate_wesolowski_proof(n, g, t, y)
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(f"B{handle}|{n},{g},{t},{y},{pi}\n".encode())
        return s.recv(4096)


def test_run_local_published_atomically_at_clean_shutdown(src_copy, tmp_path):
    run_dir = tmp_path / "run"
    final = run_dir / "phase_b_verdicts.jsonl"
    proc, port, out = _start(src_copy, run_dir, ["--verdicts-jsonl-path", str(final),
                                                 "--verdict-evidence", "run-local",
                                                 "--run-id", RUN_ID])
    try:
        assert _wait_listening(proc, run_dir), (run_dir / "server.out").read_text()
        assert _honest_round_trip(port) == ds.VERDICT_WELCOME
        assert not final.exists() and os.path.isfile(str(final) + ".partial")
    finally:
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=30)
        out.close()
    assert rc == 0, (run_dir / "server.out").read_text()
    assert final.is_file() and not os.path.exists(str(final) + ".partial")
    [row] = _rows(final)
    assert (row["run_id"], row["result"], row["verification"]) == (RUN_ID, "valid", "passed")


@pytest.mark.parametrize("existing", ["final", "partial"])
def test_run_local_never_overwrites_existing_evidence(src_copy, tmp_path, existing):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    final = run_dir / "phase_b_verdicts.jsonl"
    victim = final if existing == "final" else run_dir / "phase_b_verdicts.jsonl.partial"
    victim.write_text('{"earlier": "evidence"}\n')
    before = (_sha(victim), os.stat(victim).st_mtime_ns)
    proc, _port, out = _start(src_copy, run_dir, ["--verdicts-jsonl-path", str(final),
                                                  "--verdict-evidence", "run-local",
                                                  "--run-id", RUN_ID])
    rc = proc.wait(timeout=30)
    out.close()
    assert rc == 1, (run_dir / "server.out").read_text()
    assert "FATAL" in (run_dir / "server.out").read_text()
    assert (_sha(victim), os.stat(victim).st_mtime_ns) == before


@pytest.mark.parametrize("missing", ["path", "run_id"])
def test_run_local_requires_explicit_path_and_run_id(src_copy, tmp_path, missing):
    run_dir = tmp_path / "run"
    extra = ["--verdict-evidence", "run-local"]
    if missing != "path":
        extra += ["--verdicts-jsonl-path", str(run_dir / "phase_b_verdicts.jsonl")]
    if missing != "run_id":
        extra += ["--run-id", RUN_ID]
    proc, _port, out = _start(src_copy, run_dir, extra)
    rc = proc.wait(timeout=30)
    out.close()
    text = (run_dir / "server.out").read_text()
    assert rc == 2, text
    assert "--verdict-evidence run-local requires" in text, text


def test_killed_server_leaves_only_partial_evidence(src_copy, tmp_path):
    run_dir = tmp_path / "run"
    final = run_dir / "phase_b_verdicts.jsonl"
    proc, port, out = _start(src_copy, run_dir, ["--verdicts-jsonl-path", str(final),
                                                 "--verdict-evidence", "run-local",
                                                 "--run-id", RUN_ID])
    try:
        assert _wait_listening(proc, run_dir), (run_dir / "server.out").read_text()
        assert _honest_round_trip(port) == ds.VERDICT_WELCOME
    finally:
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=30)
        out.close()
    assert not final.exists()
    assert len(_rows(str(final) + ".partial")) == 1


def test_server_failure_leaves_verdict_evidence_unpublished(src_copy, tmp_path):
    """A server that fails (here: its port is taken) never publishes its verdict file:
    only the partial file remains, which a validator reports as incomplete."""
    run_dir = tmp_path / "run"
    final = run_dir / "phase_b_verdicts.jsonl"
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        proc, _port, out = _start(src_copy, run_dir, ["--verdicts-jsonl-path", str(final),
                                                      "--verdict-evidence", "run-local",
                                                      "--run-id", RUN_ID],
                                  port=blocker.getsockname()[1])
        rc = proc.wait(timeout=30)
    out.close()
    assert rc == 1, (run_dir / "server.out").read_text()
    assert not final.exists()
    assert os.path.isfile(str(final) + ".partial")
