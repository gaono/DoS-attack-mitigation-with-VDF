"""Verdict/evidence parity between the VDF server and the PoW server (F-01).

The same fault is injected on each verdict path into a stateless VDF ``Server``
and a ``PoWServer``, and both must behave identically: the same exit status,
the same TERMINATION reason, the same verdict evidence status (reason and lost
record count), the same file calls, the same rows and the same counters.

PoW verdict rows are the VDF rows plus the pow-verdict v1 keys, so row parity
means: every VDF key is present in the PoW row with the same value (``ts``
excepted), and the PoW-only request-derived keys are null.

In-process servers write only under tmp_path (the VDF module-level log paths
are patched). The end-to-end tests run both servers as subprocesses from a
temporary copy of ``src/`` so that neither writes into the repository logs/.
"""

import contextlib
import hashlib
import io
import json
import logging
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

import pytest

import src.dos.detection_server as ds
from src.pow.backends.hashcash.backend import HashcashBackend
from src.pow.calibration import canonical_json, load_calibration
from src.pow.server import PoWServer, PoWSplitHandler
from src.vdf import wesolowski_library as vdf_lib
from src.vdf_selector.constants import MASTER_KEY_SIZE

from tests.pow.conftest import make_hashcash_record_dict, write_record

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
CLIENT = ("127.0.0.1", 50000)
FIXED_T = 100
_MASTER_KEY = bytes(range(MASTER_KEY_SIZE))
_N = vdf_lib.generate_rsa_modulus_for_setup(32)
_VDF_LOGGER_NAMES = ("AttackLogger", "ConnectionStartLogger", "ConnectionEndLogger")
_VDF_REJECTION_KEYS = {"ts", "handle_digest", "result", "verify_duration_ms", "T",
                       "escalation", "ip", "selector_mode", "reason"}
_POW_ONLY_NULL_KEYS = ("work_param", "calibration_id", "backend_verify_ms")
ARMS = ("vdf", "pow")


class _FakeFile:
    """Records calls; optionally fails on write/flush/close."""

    def __init__(self, fail_write=False, fail_flush=False, fail_close=False):
        self.calls = []
        self.fail_write, self.fail_flush, self.fail_close = fail_write, fail_flush, fail_close

    def write(self, data):
        self.calls.append("write")
        if self.fail_write:
            raise OSError(28, "No space left on device")
        return len(data)

    def flush(self):
        self.calls.append("flush")
        if self.fail_flush:
            raise OSError(5, "Input/output error")

    def close(self):
        self.calls.append("close")
        if self.fail_close:
            raise OSError(5, "Input/output error")


class _SendFails:
    """A connection whose every send fails, as a peer reset would."""

    def sendall(self, _data):
        raise OSError(104, "Connection reset by peer")


def _fast_record(tmp_path):
    rec = make_hashcash_record_dict(calibration_id="parity-cal", r_hash="1000000",
                                    c_vdf="0.0000000032")
    without = {k: v for k, v in rec.items() if k != "integrity_sha256"}
    rec["integrity_sha256"] = hashlib.sha256(canonical_json(without)).hexdigest()
    return write_record(tmp_path, rec, name="parity.json")


class _Arms:
    """Builds a VDF or a PoW server whose every artifact lives under ``tmp``."""

    def __init__(self, tmp_path, monkeypatch):
        self.tmp = tmp_path
        logs = tmp_path / "vdf_logs"
        for name, base in (("LOGS_DIR", ""),
                           ("ATTACK_LOG_FILENAME", "dos_detection.log"),
                           ("CONN_START_LOG_FILENAME", "connections_start.log"),
                           ("CONN_START_CSV_FILENAME", "connections_start.csv"),
                           ("CONN_START_SORTED_LOG_FILENAME", "connections_start_sorted.log"),
                           ("CONN_END_SORTED_CSV_FILENAME", "connections_end_sorted.csv"),
                           ("CONN_END_LOG_FILENAME", "connections_end.log"),
                           ("CONN_END_SORTED_LOG_FILENAME", "connections_end_sorted.log"),
                           ("METRICS_CSV_FILENAME", "server_metrics.csv"),
                           ("VERDICTS_JSONL_FILENAME", "phase_b_verdicts.jsonl")):
            monkeypatch.setattr(ds, name, str(logs / base) if base else str(logs))
        # Server._cleanup() calls logging.shutdown(); keep the runner's handlers open.
        monkeypatch.setattr(ds.logging, "shutdown", lambda: None)
        monkeypatch.delenv("VDF_TRACE_FILE", raising=False)
        self.params_file = tmp_path / "params.txt"
        self.params_file.write_text(f"{_N}\n2\n")
        self.key_file = tmp_path / "master.key"
        self.key_file.write_bytes(_MASTER_KEY)
        self.calibration_path = _fast_record(tmp_path)
        self.servers = []

    def build(self, arm, verdicts_path):
        verdicts_path = str(verdicts_path)
        d = self.tmp / arm
        d.mkdir(exist_ok=True)
        with contextlib.redirect_stdout(io.StringIO()):
            if arm == "vdf":
                server = ds.Server(
                    host="127.0.0.1", port=0, time_window=60, max_conn=3,
                    growth_model="constant", randomness_factor=0.0, hold_time=0,
                    selector_mode="stateless", protocol_mode="split",
                    params_file=str(self.params_file), base_t=FIXED_T,
                    master_key_file=str(self.key_file),
                    record_lists="off", metrics_interval=0,
                    metrics_csv_path=str(d / "metrics.csv"),
                    stream_start_csv_path=str(d / "start.csv"),
                    stream_end_csv_path=str(d / "end.csv"),
                    verdicts_jsonl_path=verdicts_path, run_id="verdict-parity")
            else:
                backend = HashcashBackend(role="server")
                backend.start()
                cal = load_calibration(self.calibration_path, backend=backend,
                                       allow_non_experimental=True)
                logger = logging.getLogger(f"pow-parity-{id(backend)}")
                logger.addHandler(logging.NullHandler())
                server = PoWServer(
                    backend, cal, _MASTER_KEY,
                    host="127.0.0.1", port=0, window=60, max_conn=3, hold_time=0,
                    decay_interval=3600, escalation_ttl=300, max_tracked_sources=1000,
                    sticky_flag=False, growth_model="constant", randomness_factor=0.0,
                    min_work_param=FIXED_T, max_work_param=5_000_000, scope_id="default",
                    epoch_duration=1200, accepted_epoch_count=3, policy_version=1,
                    client_binding_strategy="full-ip", metrics_interval=0, logger=logger,
                    record_lists="off",
                    verdicts_jsonl_path=verdicts_path,
                    pow_selector_metrics_path=str(d / "psm.json"),
                    stream_start_csv_path=str(d / "start.csv"),
                    stream_end_csv_path=str(d / "end.csv"))
        self.servers.append(server)
        return server

    def close(self):
        for server in self.servers:
            for f in (server._stream_start_file, server._stream_end_file):
                if f is not None and not f.closed:
                    f.close()
            f = server._verdicts_jsonl_file
            if f is not None and not isinstance(f, _FakeFile) and not f.closed:
                f.close()
            if isinstance(server, PoWServer):
                server._backend.close()
        for name in _VDF_LOGGER_NAMES:
            lg = logging.getLogger(name)
            for h in list(lg.handlers):
                h.close()
                lg.removeHandler(h)


@pytest.fixture
def arms(tmp_path, monkeypatch):
    a = _Arms(tmp_path, monkeypatch)
    try:
        yield a
    finally:
        a.close()


def _cleanup(server):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        server._cleanup()
    return out.getvalue(), err.getvalue()


def _termination_reason(stdout):
    (line,) = [l for l in stdout.splitlines() if l.startswith("[*] TERMINATION ")]
    return line[len("[*] TERMINATION reason="):line.index(" target_reached=")]


def _outcome(server, stdout):
    return {"exit": server._exit_status, "failure_status": server._failure_status,
            "failure_reason": server._failure_reason,
            "termination_reason": _termination_reason(stdout),
            "evidence": server.verdict_evidence_status()}


def _rows(path):
    with open(path) as fh:
        return [json.loads(line) for line in fh if line.strip()]


# --- open ------------------------------------------------------------------------------

def _open_failure(arms, arm, path):
    err = io.StringIO()
    with contextlib.redirect_stderr(err), pytest.raises(SystemExit) as info:
        arms.build(arm, path)
    return info.value.code, "FATAL: Could not open verdict JSONL" in err.getvalue()


def test_open_failure_destination_is_a_directory(arms, tmp_path):
    results = {arm: _open_failure(arms, arm, tmp_path) for arm in ARMS}
    assert results["vdf"] == results["pow"] == (1, True)


def test_open_failure_parent_is_a_regular_file(arms, tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("x")
    results = {arm: _open_failure(arms, arm, blocker / "v.jsonl") for arm in ARMS}
    assert results["vdf"] == results["pow"] == (1, True)
    assert blocker.is_file()


def test_open_creates_missing_parent_directory(arms, tmp_path):
    for arm in ARMS:
        path = tmp_path / f"{arm}-a" / "b" / "v.jsonl"
        server = arms.build(arm, path)
        assert path.is_file() and server._verdicts_jsonl_file is not None


# --- write / flush / close ---------------------------------------------------------------

def _inject(server, fake):
    real = server._verdicts_jsonl_file
    real.close()
    server._verdicts_jsonl_file = fake
    return fake


def _run_fault(arms, tmp_path, arm, fake=None, rows=(), close_first=False, prior_failure=None):
    server = arms.build(arm, tmp_path / f"{arm}.jsonl")
    if prior_failure:
        server._record_failure(ds.EXIT_SERVER_FAILURE, prior_failure)
    if fake is not None:
        _inject(server, fake)
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        if close_first:
            server._write_verdict_jsonl({"result": "valid", "n": 0})
            server._close_verdict_writer()
        for row in rows:
            server._write_verdict_jsonl(row)
    out, _ = _cleanup(server)
    result = _outcome(server, out)
    result["warnings"] = err.getvalue().count("verdict JSONL evidence lost")
    result["lost_line"] = "lost_records=" in out
    if fake is not None:
        result["calls"] = list(fake.calls)
    else:
        result["rows"] = _rows(tmp_path / f"{arm}.jsonl")
    return result


def _both(arms, tmp_path, **kw):
    fake_factory = kw.pop("fake_factory", None)
    results = {}
    for arm in ARMS:
        fake = fake_factory() if fake_factory else None
        results[arm] = _run_fault(arms, tmp_path, arm, fake=fake, **kw)
    assert results["vdf"] == results["pow"]
    return results["vdf"]


def test_clean_run_exits_ok(arms, tmp_path):
    r = _both(arms, tmp_path, rows=[{"result": "valid", "T": 1}])
    assert r["exit"] == ds.EXIT_OK and r["failure_status"] is None
    assert r["evidence"] == (None, 0) and r["rows"] == [{"result": "valid", "T": 1}]


def test_write_failure_fails_closed(arms, tmp_path):
    r = _both(arms, tmp_path, fake_factory=lambda: _FakeFile(fail_write=True),
              rows=[{"result": "valid"}, {"result": "invalid"}])
    assert r["exit"] == ds.EXIT_SERVER_FAILURE
    assert r["evidence"][0].startswith("verdict write failed: OSError") and r["evidence"][1] == 2
    assert r["calls"] == ["write", "flush", "close"]  # a failed writer is never written again
    assert r["warnings"] == 1 and r["lost_line"]
    assert r["termination_reason"].startswith("verdict evidence incomplete: verdict write failed")


def test_flush_failure_at_close_fails_closed(arms, tmp_path):
    r = _both(arms, tmp_path, fake_factory=lambda: _FakeFile(fail_flush=True))
    assert r["exit"] == ds.EXIT_SERVER_FAILURE and r["calls"] == ["flush", "close"]
    assert r["termination_reason"].startswith("verdict evidence incomplete: verdict flush failed")
    assert r["evidence"][1] == 0


def test_close_failure_fails_closed(arms, tmp_path):
    r = _both(arms, tmp_path, fake_factory=lambda: _FakeFile(fail_close=True))
    assert r["exit"] == ds.EXIT_SERVER_FAILURE and r["calls"] == ["flush", "close"]
    assert r["termination_reason"].startswith("verdict evidence incomplete: verdict close failed")


def test_write_after_close_is_refused_and_fails_closed(arms, tmp_path):
    r = _both(arms, tmp_path, close_first=True, rows=[{"result": "valid", "n": 1}])
    assert r["rows"] == [{"result": "valid", "n": 0}]
    assert r["evidence"] == ("verdict write after writer closed", 1)
    assert r["exit"] == ds.EXIT_SERVER_FAILURE


def test_earlier_failure_reason_is_preserved(arms, tmp_path):
    r = _both(arms, tmp_path, fake_factory=lambda: _FakeFile(fail_write=True),
              rows=[{"result": "valid"}], prior_failure="server error: boom")
    assert r["failure_reason"] == r["termination_reason"] == "server error: boom"
    assert r["exit"] == ds.EXIT_SERVER_FAILURE and r["lost_line"]


# --- Phase B pre-verification rejection rows and outcome counts ---------------------------

_COUNTERS = ("phase_b_attempts", "phase_b_successes", "phase_b_failures",
             "phase_b_handle_token_mismatch")


def _mismatch_line(server, arm):
    if arm == "vdf":
        _t, challenge = server.vdf_selector.issue_challenge(CLIENT[0], 1)
        token = challenge.decode("ascii").split(",")[0]
    else:
        token = server.selector.issue_challenge(CLIENT[0], 1).token_b64
    other = ("A" if token[0] != "A" else "B") + token[1:]
    tail = "1,1" if arm == "vdf" else "AAAA"
    return f"B{token}|{other},{tail}".encode("ascii"), (token, other)


def _phase_b(arms, tmp_path, arm, line_for, conn=None):
    path = tmp_path / f"{arm}-rows.jsonl"
    server = arms.build(arm, path)
    line, secrets = line_for(server, arm)
    handler_cls = ds.SplitHandler if arm == "vdf" else PoWSplitHandler
    response = None
    if conn is None:
        a, b = socket.socketpair()
        try:
            handler_cls(a, CLIENT, server, connection_id=1)._handle_phase_b(line)
            a.shutdown(socket.SHUT_WR)
            response = b.recv(4096)
        finally:
            a.close()
            b.close()
    else:
        handler_cls(conn, CLIENT, server, connection_id=1)._handle_phase_b(line)
    server._close_verdict_writer()
    with open(path) as fh:
        text = fh.read()
    for secret in secrets:
        assert secret not in text
    counts = {k: server.get_server_metrics_snapshot()[k] for k in _COUNTERS}
    return server, _rows(path), counts, response


def _assert_row_parity(vdf_rows, pow_rows, reason):
    (vrow,), (prow,) = vdf_rows, pow_rows
    assert set(vrow) == _VDF_REJECTION_KEYS
    assert set(vrow) <= set(prow)
    assert {k: vrow[k] for k in vrow if k != "ts"} == {k: prow[k] for k in vrow if k != "ts"}
    assert vrow["reason"] == reason and vrow["result"] == "invalid"
    assert all(vrow[k] is None for k in ("handle_digest", "verify_duration_ms", "T",
                                         "escalation"))
    assert isinstance(vrow["ts"], float) and isinstance(prow["ts"], float)
    assert prow["schema_family"] == "pow-verdict" and prow["schema_version"] == 1
    assert all(prow[k] is None for k in _POW_ONLY_NULL_KEYS) and prow["backend_metrics"] == {}


@pytest.mark.parametrize("line_for, reason", [
    (lambda server, arm: (b"Bgarbage", ()), ds.PHASE_B_REJECT_MALFORMED),
    (lambda server, arm: (b"B\xff\xfe|1,2", ()), ds.PHASE_B_REJECT_MALFORMED),
    (_mismatch_line, ds.PHASE_B_REJECT_HANDLE_TOKEN_MISMATCH),
], ids=["malformed", "non-ascii", "handle-token-mismatch"])
def test_rejection_rows_and_counts_match(arms, tmp_path, line_for, reason):
    results = {arm: _phase_b(arms, tmp_path, arm, line_for) for arm in ARMS}
    _assert_row_parity(results["vdf"][1], results["pow"][1], reason)
    assert results["vdf"][2] == results["pow"][2]
    assert results["vdf"][2]["phase_b_attempts"] == 1
    assert results["vdf"][2]["phase_b_failures"] == 1
    assert results["vdf"][3] == results["pow"][3] == ds.VERDICT_INVALID


@pytest.mark.parametrize("line_for", [
    lambda server, arm: (b"Bgarbage", ()), _mismatch_line], ids=["malformed", "mismatch"])
def test_rejection_row_and_count_survive_failed_delivery(arms, tmp_path, line_for):
    results = {arm: _phase_b(arms, tmp_path, arm, line_for, conn=_SendFails()) for arm in ARMS}
    assert len(results["vdf"][1]) == len(results["pow"][1]) == 1
    assert results["vdf"][2] == results["pow"][2]
    assert results["vdf"][2]["phase_b_failures"] == 1


def test_rejection_into_a_failed_writer_is_counted_lost(arms, tmp_path):
    evidence = {}
    for arm in ARMS:
        server = arms.build(arm, tmp_path / f"{arm}.jsonl")
        _inject(server, _FakeFile(fail_write=True))
        handler_cls = ds.SplitHandler if arm == "vdf" else PoWSplitHandler
        with contextlib.redirect_stderr(io.StringIO()):
            for _ in range(2):
                handler_cls(_SendFails(), CLIENT, server, connection_id=1)._handle_phase_b(
                    b"Bgarbage")
        out, _ = _cleanup(server)
        evidence[arm] = (server.verdict_evidence_status(), server._exit_status,
                         _termination_reason(out))
    assert evidence["vdf"] == evidence["pow"]
    assert evidence["vdf"][0][1] == 2 and evidence["vdf"][1] == ds.EXIT_SERVER_FAILURE


# --- end to end: the real processes, exit codes ------------------------------------------

def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _launch(arm, root, verdicts, strict):
    port = _free_port()
    common = ["--host", "127.0.0.1", "--port", str(port), "--max-conn", "0",
              "--metrics-interval", "0", "--drain-timeout", "5",
              "--master-key-file", str(root / "master.key"),
              "--metrics-csv-path", str(root / f"{arm}-m.csv"),
              "--stream-start-csv-path", str(root / f"{arm}-s.csv"),
              "--stream-end-csv-path", str(root / f"{arm}-e.csv"),
              "--verdicts-jsonl-path", str(verdicts)]
    if strict:
        common.append("--strict-exit")
    if arm == "vdf":
        argv = ["-m", "src.dos.detection_server", "--selector-mode", "stateless",
                "--protocol-mode", "split", "--growth-model", "constant",
                "--base-t", str(FIXED_T), "--params-file", str(root / "params.txt")]
    else:
        argv = ["-m", "src.pow.server", "--backend", "hashcash",
                "--calibration-file", str(root / "parity.json"), "--allow-test-calibration",
                "--growth-model", "constant", "--base-t", str(FIXED_T),
                "--pow-selector-metrics-path", str(root / "pow-psm.json")]
    env = {k: v for k, v in os.environ.items() if k not in ("VDF_TRACE_FILE", "PYTHONPATH")}
    env["PYTHONPATH"] = str(root)
    proc = subprocess.Popen([sys.executable] + argv + common, cwd=str(root), env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return port, proc


def _drive(arm, root, verdicts, strict):
    port, proc = _launch(arm, root, verdicts, strict)
    try:
        response = None
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and response is None and proc.poll() is None:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                    s.sendall(b"Bjunk\n")
                    response = s.recv(4096)
            except OSError:
                time.sleep(0.1)
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    term = [l for l in out.splitlines() if l.startswith("[*] TERMINATION ")]
    reason = _termination_reason(term[0]) if len(term) == 1 else None
    return {"exit": proc.returncode, "response": response, "termination_reason": reason,
            "fatal_open": "FATAL: Could not open verdict JSONL" in err,
            "lost_warning": "verdict JSONL evidence lost" in err}


@pytest.fixture
def process_root(tmp_path):
    root = tmp_path / "root"
    shutil.copytree(os.path.join(PROJECT_ROOT, "src"), root / "src",
                    ignore=shutil.ignore_patterns("__pycache__"))
    (root / "params.txt").write_text(f"{_N}\n2\n")
    (root / "master.key").write_bytes(_MASTER_KEY)
    shutil.copy(_fast_record(tmp_path), root / "parity.json")
    return root


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full")
@pytest.mark.parametrize("strict", [True, False], ids=["strict-exit", "no-strict-exit"])
def test_process_exit_on_verdict_write_loss(process_root, strict):
    results = {arm: _drive(arm, process_root, "/dev/full", strict) for arm in ARMS}
    assert results["vdf"] == results["pow"]
    r = results["vdf"]
    assert r["response"] == ds.VERDICT_INVALID and r["lost_warning"]
    assert r["termination_reason"].startswith("verdict evidence incomplete: verdict write failed")
    assert r["exit"] == (ds.EXIT_SERVER_FAILURE if strict else ds.EXIT_OK)


@pytest.mark.parametrize("strict", [True, False], ids=["strict-exit", "no-strict-exit"])
def test_process_exit_on_verdict_open_failure(process_root, strict):
    blocked = process_root / "not-a-dir"
    blocked.write_text("x")
    results = {arm: _drive(arm, process_root, blocked / "v.jsonl", strict) for arm in ARMS}
    assert results["vdf"] == results["pow"]
    r = results["vdf"]
    assert r["exit"] == ds.EXIT_SERVER_FAILURE and r["fatal_open"]
    assert r["response"] is None and r["termination_reason"] is None
