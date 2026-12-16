"""VDF ``c_vdf`` calibration stage (plan sections 13.9, 14.1a, 16.2).

Launches the UNCHANGED stateless VDF server and the UNCHANGED VDF client (one
request per client invocation), collects ``eval_duration_s`` from the client
JSONL and derives ``c_vdf = median(eval_duration_s) / W`` over the valid
measured invocations. This is a calibration stage that runs before any record
exists; it is never a Pilot cell. No VDF file is modified: the parameter file
is read-only and its hash is verified before and after the run.

The server runs without a run-local logs directory, so the three server logs of
<repo>/logs are backed up first and restored afterwards; the run's own server logs
are kept in <run>/server_logs/. SIGTERM unwinds the run, so the restore still happens
(exit 143); one that arrives while the backup is taken or during the cleanup is held
until that step ends. SIGKILL cannot be handled: a killed run leaves its backup and the marker
logs/.pow-logs-backup.json, and the next launch refuses (exit 3) until <repo>/logs is
restored from that backup and the marker removed (backup_repo_logs, F-11).
"""

import argparse
import contextlib
import csv
import decimal
import filecmp
import json
import os
import pathlib
import secrets
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import threading
import time

def _find_repo_root(start):
    """Walk up from ``start`` to the directory that holds both ``src/`` and ``.git``."""
    here = pathlib.Path(start).resolve()
    for candidate in (here, *here.parents):
        if (candidate / "src").is_dir() and (candidate / ".git").exists():
            return candidate
    raise RuntimeError(f"repository root (src/ and .git) not found above {start}")


_REPO_ROOT = _find_repo_root(__file__)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from experiments.scripts.pow_calibration import estimate as estimate_mod  # noqa: E402
from experiments.scripts.pow_pilot import environment, hashes, manifest as manifest_mod  # noqa: E402
from src.pow.server import OutputRootRefused, check_output_path  # noqa: E402

RUN_MANIFEST_SCHEMA_FAMILY = "pow-calibration-run"
RUN_MANIFEST_SCHEMA_VERSION = 1
DEFAULT_PARAMS_FILE = "data/vdf_params.txt"
SOURCE_SCHEMA = "vdf-client schema_version 2"
EXTRACTION_METHOD = ("records of vdf_samples.jsonl joined to vdf_invocations.csv by "
                     "invocation_index; filter phase == measured and validity == valid "
                     "(outcome == completed_redeemed, T == W, eval_duration_s > 0); "
                     "estimator median(eval_duration_s) / W")
INVOCATION_HEADER = ("invocation_index", "phase", "exit_code", "start_utc", "end_utc",
                     "wall_s", "outcome", "T", "eval_duration_s", "proof_duration_s",
                     "validity")
PROVENANCE_POLICIES = ("development-external", "local-measured", "target-measured",
                       "reference-hardware", "other-approved",
                       "d1-shared-reference")  # owner decision D1 for Hashcash (d1.py)
PROVENANCE_SOURCE_KINDS = ("calibration-run", "historical-artifact")
PROVENANCE_KEYS = frozenset({
    "policy", "source_kind", "source_run_type", "source_path", "source_sha256",
    "source_run_id", "source_git_commit", "source_schema", "extraction_method",
    "samples_used", "selector_mode", "environment", "recomputed_value",
    "recomputation_command", "approval",
})
APPROVAL_KEYS = frozenset({"approved_by", "approved_utc", "scope", "statement"})
APPROVAL_SCOPES = {"local-development": "development-only", "target": "official"}
MEASURED_POLICY = {"local-development": "local-measured", "target": "target-measured"}
DEVELOPMENT_EXTERNAL_SENTENCE = ("This value is a development-only external input and is "
                                 "not official target calibration.")
SERVER_READY_TIMEOUT_S = 20.0
SERVER_STOP_TIMEOUT_S = 20.0
EXIT_OK, EXIT_FAILED, EXIT_USAGE = 0, 1, 3
EXIT_TERMINATED = 128 + signal.SIGTERM  # 143, the status of a SIGTERM-killed process
# Present in the logs directory from backup until restore; a leftover means a killed run.
LOGS_BACKUP_MARKER = ".pow-logs-backup.json"


def c_vdf_from_median(median_eval_s: float, w: int) -> str:
    """``median / W`` as a decimal string (28 significant digits)."""
    with decimal.localcontext() as ctx:
        ctx.prec = 28
        return format(decimal.Decimal(repr(median_eval_s)) / decimal.Decimal(w), "f")


def validate_provenance(content) -> list:
    """Problems with a ``c_vdf`` provenance object (section 16.2); empty when valid."""
    if not isinstance(content, dict):
        return ["provenance is not an object"]
    keys = set(content)
    allowed = set(PROVENANCE_KEYS)
    if content.get("policy") == "development-external":
        allowed.add("development_external_statement")
    problems = [f"missing key {k}" for k in sorted(PROVENANCE_KEYS - keys)]
    problems += [f"unknown key {k}" for k in sorted(keys - allowed)]
    if problems:
        return problems
    if content["policy"] not in PROVENANCE_POLICIES:
        problems.append(f"unknown policy {content['policy']!r}")
    if content["source_kind"] not in PROVENANCE_SOURCE_KINDS:
        problems.append(f"unknown source_kind {content['source_kind']!r}")
    expected_run_type = ("calibration" if content["source_kind"] == "calibration-run"
                         else "historical")
    if content["source_run_type"] != expected_run_type:
        problems.append(f"source_run_type {content['source_run_type']!r} is not "
                        f"{expected_run_type!r}")
    approval = content["approval"]
    if not isinstance(approval, dict) or set(approval) != APPROVAL_KEYS:
        problems.append("approval block must have exactly approved_by, approved_utc, "
                        "scope, statement")
    elif approval["scope"] not in APPROVAL_SCOPES.values():
        problems.append(f"unknown approval scope {approval['scope']!r}")
    if content["policy"] == "development-external" and (
            content.get("development_external_statement") != DEVELOPMENT_EXTERNAL_SENTENCE):
        problems.append("development-external provenance lacks the mandatory sentence")
    try:
        value = decimal.Decimal(content["recomputed_value"])
        if not (0 < value <= 1):
            problems.append("recomputed_value is outside (0, 1]")
    except (decimal.InvalidOperation, TypeError):
        problems.append("recomputed_value is not a decimal string")
    return problems


def read_invocations(path) -> list:
    with open(path, "r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if tuple(reader.fieldnames or ()) != INVOCATION_HEADER:
            raise ValueError(f"unexpected invocation header {reader.fieldnames}")
        return list(reader)


def recompute(run_dir) -> str:
    """Re-derive ``c_vdf`` from the stored samples of a run (the recomputation command)."""
    if str(run_dir).startswith(manifest_mod.RUN_REF_PREFIX):
        run_id = str(run_dir)[len(manifest_mod.RUN_REF_PREFIX):].strip("/")
        resolved = manifest_mod.resolve_run_dir(run_id)
        if resolved is None:
            raise ValueError(f"run {run_id!r} is not present on this machine")
        run_dir = resolved
    run_dir = pathlib.Path(run_dir)
    run_manifest = manifest_mod.load_json(run_dir / "vdf_run_manifest.json")
    w = run_manifest["W"]
    keep = {int(r["invocation_index"]) for r in read_invocations(run_dir / "vdf_invocations.csv")
            if r["phase"] == "measured" and r["validity"] == "valid"}
    evals = []
    with open(run_dir / "vdf_samples.jsonl", "r", encoding="utf-8") as fh:
        for line in fh:
            wrapped = json.loads(line)
            record = wrapped["record"]
            if (wrapped["invocation_index"] in keep
                    and record["outcome"] == "completed_redeemed" and record["T"] == w):
                evals.append(record["eval_duration_s"])
    if not evals:
        raise ValueError("no valid measured VDF sample")
    return c_vdf_from_median(statistics.median(evals), w)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class UnrestoredLogsBackup(RuntimeError):
    """A run backed up <repo>/logs and never restored it (it was killed, or still runs)."""


class Terminated(BaseException):
    """SIGTERM, raised in the main thread by sigterm_unwinds() so that `finally` runs."""


_SIGTERM = {"defer": 0, "pending": None, "raised": False}


def _on_sigterm(signum, _frame):
    if _SIGTERM["raised"]:
        return  # already unwinding: let the cleanup finish
    if _SIGTERM["defer"]:
        _SIGTERM["pending"] = signum  # delivered once the restore has completed
        return
    _SIGTERM["raised"] = True
    raise Terminated(signum)


@contextlib.contextmanager
def sigterm_unwinds():
    """Within the block, SIGTERM raises Terminated in the main thread, so the run unwinds
    through its `finally` blocks (the <repo>/logs restore). SIGKILL cannot be handled;
    see check_no_unrestored_backup()."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    _SIGTERM.update(defer=0, pending=None, raised=False)
    previous = signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


@contextlib.contextmanager
def sigterm_deferred():
    """A SIGTERM that arrives within the block is delivered (as Terminated) when it ends.
    Used where an interruption would leave state behind: taking the backup up to the
    assignment of its restore callable, and the cleanup that stops the server and restores."""
    _SIGTERM["defer"] += 1
    try:
        yield
    finally:
        _SIGTERM["defer"] -= 1
        if not _SIGTERM["defer"] and _SIGTERM["pending"] is not None and not _SIGTERM["raised"]:
            signum, _SIGTERM["pending"] = _SIGTERM["pending"], None
            _SIGTERM["raised"] = True
            raise Terminated(signum)


def _logs_backup_marker() -> pathlib.Path:
    from src.dos.detection_server import LOGS_DIR
    return pathlib.Path(LOGS_DIR) / LOGS_BACKUP_MARKER


def terminated_message() -> str:
    """The SIGTERM exit message, from the state of <repo>/logs (the marker), not assumed."""
    marker = _logs_backup_marker()
    if os.path.lexists(marker):
        return (f"[!] terminated by SIGTERM; <repo>/logs was NOT restored: {marker} records the "
                "backup, and the next launch refuses until it is restored")
    return ("[!] terminated by SIGTERM; the run was cleaned up (<repo>/logs restored if it had "
            "been backed up)")


def _unrestored(marker) -> UnrestoredLogsBackup:
    try:
        info = json.loads(pathlib.Path(marker).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        info = {}
    return UnrestoredLogsBackup(
        f"UNRESTORED_LOGS_BACKUP: {marker} records a backup of the server logs that was never "
        f"restored (pid {info.get('pid')}, {info.get('utc')}); the originals are in "
        f"{info.get('backup_dir')}. Nothing was started. Copy the backed-up files back into "
        f"{pathlib.Path(marker).parent} (a protected file absent from the backup did not exist "
        "before that run) and then delete the marker.")


def check_no_unrestored_backup() -> None:
    """Refuses (UnrestoredLogsBackup) while a backup of <repo>/logs is outstanding."""
    marker = _logs_backup_marker()
    if os.path.lexists(marker):
        raise _unrestored(marker)


def backup_repo_logs(backup_dir: pathlib.Path, *, run_logs_dir=None):
    """Back up the VDF server's absolute-path log files; returns a restore callable.

    A marker in the logs directory records the backup until the restore completes, so a
    killed run is reported by the next launch instead of being silently overwritten. The
    restore keeps the run's own logs (the files the run wrote) in run_logs_dir when given,
    then puts the originals back and removes the marker. Last it leaves the logs directory
    as found (E2E N-09): its access and modification times are reset, or, when the backup
    created it, it is removed once empty. It is idempotent, and a SIGTERM that arrives
    while it works is delivered after it."""
    from src.dos.detection_server import (
        ATTACK_LOG_FILENAME, CONN_END_LOG_FILENAME, CONN_START_LOG_FILENAME, LOGS_DIR)
    protected = [ATTACK_LOG_FILENAME, CONN_START_LOG_FILENAME, CONN_END_LOG_FILENAME]
    found = os.stat(LOGS_DIR) if os.path.isdir(LOGS_DIR) else None
    os.makedirs(LOGS_DIR, exist_ok=True)

    def leave_logs_dir_as_found():
        if found is not None:
            os.utime(LOGS_DIR, ns=(found.st_atime_ns, found.st_mtime_ns))
        elif os.path.isdir(LOGS_DIR) and not os.listdir(LOGS_DIR):
            os.rmdir(LOGS_DIR)

    marker = _logs_backup_marker()
    try:
        with open(marker, "x", encoding="utf-8") as fh:
            json.dump({"backup_dir": str(pathlib.Path(backup_dir).resolve()), "pid": os.getpid(),
                       "utc": manifest_mod.utc_now(),
                       "protected": [os.path.basename(p) for p in protected]}, fh)
    except FileExistsError:
        raise _unrestored(marker) from None
    saved = {}
    try:
        backup_dir.mkdir(exist_ok=False)
        for path in protected:
            if os.path.exists(path):
                saved[path] = backup_dir / os.path.basename(path)
                shutil.copy2(path, saved[path])
    except BaseException:
        marker.unlink()  # nothing in the logs directory has changed yet
        leave_logs_dir_as_found()
        raise
    done = []

    def restore():
        with sigterm_deferred():
            if done:
                return
            if run_logs_dir is not None:
                kept = pathlib.Path(run_logs_dir)
                for path in protected:
                    written = os.path.exists(path) and (
                        path not in saved or not filecmp.cmp(saved[path], path, shallow=False))
                    if written:
                        kept.mkdir(exist_ok=True)
                        shutil.copy2(path, kept / os.path.basename(path))
            os.makedirs(LOGS_DIR, exist_ok=True)
            for path in protected:
                if path in saved:
                    shutil.copy2(saved[path], path)
                elif os.path.exists(path):
                    os.remove(path)  # the VDF server created it; leave logs/ as found
            marker.unlink()
            leave_logs_dir_as_found()
            done.append(True)

    return restore


def _taskset(cpuset):
    return ["taskset", "-c", cpuset]


def _child_env():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(_REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"
    env.pop("VDF_TRACE_FILE", None)  # a traced run is not a clean timing run
    return env


def start_vdf_server(run_dir, *, w, cpuset_server, params_file, master_key, port, idle_timeout,
                     logs_dir=None):
    """With logs_dir the server writes its logs there (a run's own directory) instead of
    <repo>/logs; without it the argv is unchanged."""
    logs = [] if logs_dir is None else ["--logs-dir", str(logs_dir)]
    argv = _taskset(cpuset_server) + [
        sys.executable, str(_REPO_ROOT / "src" / "dos" / "detection_server.py"),
        "--host", "127.0.0.1", "--port", str(port), "--selector-mode", "stateless",
        "--protocol-mode", "split", "--growth-model", "constant", "--base-t", str(w),
        "--max-conn", "0", "--hold-time", "0", "--window", "3600",
        "--master-key-file", str(master_key), "--params-file", str(params_file),
        "--record-lists", "off", "--metrics-interval", "0",
        "--metrics-csv-path", str(run_dir / "server_metrics.csv"),
        "--stream-start-csv-path", str(run_dir / "connections_start.csv"),
        "--stream-end-csv-path", str(run_dir / "connections_end.csv"),
        "--verdicts-jsonl-path", str(run_dir / "phase_b_verdicts.jsonl"),
        "--idle-timeout", str(idle_timeout), *logs]
    out = open(run_dir / "server.stdout.log", "x", encoding="utf-8")
    err = open(run_dir / "server.stderr.log", "x", encoding="utf-8")
    proc = None
    try:
        with sigterm_deferred():
            proc = subprocess.Popen(argv, stdout=out, stderr=err, cwd=str(_REPO_ROOT),
                                    env=_child_env())
        deadline = time.monotonic() + SERVER_READY_TIMEOUT_S
        probes = 0
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    probes += 1
                    return proc, argv, (out, err), probes
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("the VDF server did not become ready")
    except BaseException:
        # Not ready, SIGTERM (Terminated) or Ctrl-C during the wait: the caller never gets
        # the process, so stop it here. It would otherwise keep running, and without
        # logs_dir keep writing <repo>/logs after the restore.
        with sigterm_deferred():
            if proc is not None:
                stop_process(proc)
            out.close()
            err.close()
        raise


def stop_process(proc) -> dict:
    """SIGTERM, bounded wait, then SIGKILL as a recorded last resort."""
    killed = False
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=SERVER_STOP_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
            killed = True
    return {"exit_code": proc.returncode, "killed": killed}


def port_is_closed(port) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return False
    except OSError:
        return True


def run_invocation(run_dir, index, *, port, cpuset_client, run_id, timeout_s):
    argv = _taskset(cpuset_client) + [
        sys.executable, "-m", "src.dos.vdf_client", "-t", "127.0.0.1", "-p", str(port),
        "--count", "1", "--protocol-mode", "split", "--run-id", run_id,
        "--tag", f"cvdf-{index}"]
    start_utc, t0 = manifest_mod.utc_now(), time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s,
                              cwd=str(_REPO_ROOT), env=_child_env(), check=False)
        stdout, stderr, code = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        code = None
    wall_s = time.monotonic() - t0
    with open(run_dir / "clients" / f"client_{index}.stderr.log", "x", encoding="utf-8") as fh:
        fh.write(stderr)
    return {"argv": argv, "stdout": stdout, "exit_code": code, "timed_out": timed_out,
            "start_utc": start_utc, "end_utc": manifest_mod.utc_now(), "wall_s": wall_s}


def classify_invocation(result, w):
    """Return ``(record_or_None, validity)`` for one client invocation."""
    if result["timed_out"]:
        return None, "invalid:invocation_timeout"
    lines = [ln for ln in result["stdout"].splitlines() if ln.strip()]
    if len(lines) != 1:
        return None, "invalid:record_count"
    try:
        record = json.loads(lines[0])
    except ValueError:
        return None, "invalid:record_unparseable"
    if result["exit_code"] != 0:
        return record, "invalid:client_exit"
    if record.get("outcome") != "completed_redeemed":
        return record, "invalid:outcome"
    if record.get("T") != w:
        return record, "invalid:work_mismatch"
    eval_s = record.get("eval_duration_s")
    if not isinstance(eval_s, (int, float)) or isinstance(eval_s, bool) or not eval_s > 0:
        return record, "invalid:eval_duration"
    return record, "valid"


def run(args, log) -> int:
    for cpuset in (args.cpuset_server, args.cpuset_client):
        manifest_mod.parse_cpuset(cpuset)
    if not args.run_id.startswith("vdf-"):
        raise ValueError("a VDF c_vdf calibration run id must start with 'vdf-'")
    run_dir = (pathlib.Path(args.output_root) / "calibration" / args.environment_class
               / args.run_id)
    check_output_path(str(run_dir), "hashcash-sha256")
    params_file = pathlib.Path(args.params_file)
    if not params_file.is_absolute():
        params_file = _REPO_ROOT / params_file
    params_sha_before = hashes.sha256_file(params_file)
    head = manifest_mod.git_head_full()
    porcelain = manifest_mod.git_status_porcelain()
    check_no_unrestored_backup()
    os.makedirs(run_dir, exist_ok=False)
    (run_dir / "clients").mkdir()
    started = manifest_mod.utc_now()
    env = environment.write_environment(run_dir / "environment.json")
    master_key = run_dir / "master.key"
    with open(master_key, "xb") as fh:
        fh.write(secrets.token_bytes(32))
    os.chmod(master_key, 0o600)
    restore_logs = None
    port = _free_port()
    total = args.warmup_invocations + args.measured_invocations
    idle_timeout = max(120, int(4 * args.invocation_timeout))
    server = None
    server_status = {"exit_code": None, "killed": False}
    rows, launched = [], []
    try:
        with sigterm_deferred():  # held until restore_logs is assigned (no orphan marker)
            restore_logs = backup_repo_logs(run_dir / "logs_backup",
                                            run_logs_dir=run_dir / "server_logs")
        server, server_argv, handles, probes = start_vdf_server(
            run_dir, w=args.w, cpuset_server=args.cpuset_server, params_file=params_file,
            master_key=master_key, port=port, idle_timeout=idle_timeout)
        launched.append(server_argv)
        log(f"server ready port={port} cpuset_server={args.cpuset_server}")
        with open(run_dir / "vdf_samples.jsonl", "x", encoding="utf-8") as samples_fh:
            for index in range(total):
                phase = "warmup" if index < args.warmup_invocations else "measured"
                result = run_invocation(run_dir, index, port=port, run_id=args.run_id,
                                        cpuset_client=args.cpuset_client,
                                        timeout_s=args.invocation_timeout)
                if index == 0:
                    launched.append(result["argv"])
                record, validity = classify_invocation(result, args.w)
                if record is not None:
                    samples_fh.write(json.dumps({"invocation_index": index, "record": record},
                                                sort_keys=True) + "\n")
                    samples_fh.flush()
                rows.append({
                    "invocation_index": index, "phase": phase,
                    "exit_code": result["exit_code"], "start_utc": result["start_utc"],
                    "end_utc": result["end_utc"], "wall_s": repr(result["wall_s"]),
                    "outcome": (record or {}).get("outcome"), "T": (record or {}).get("T"),
                    "eval_duration_s": (record or {}).get("eval_duration_s"),
                    "proof_duration_s": (record or {}).get("proof_duration_s"),
                    "validity": validity})
                log(f"invocation={index} phase={phase} validity={validity} "
                    f"eval_duration_s={(record or {}).get('eval_duration_s')}")
    finally:
        with sigterm_deferred():  # a SIGTERM during the stop is delivered after the restore
            if server is not None:
                server_status = stop_process(server)
                for handle in handles:
                    handle.close()
            if restore_logs is not None:
                restore_logs()

    with open(run_dir / "vdf_invocations.csv", "x", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=INVOCATION_HEADER, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    params_sha_after = hashes.sha256_file(params_file)
    measured = [r for r in rows if r["phase"] == "measured"]
    valid = [r for r in measured if r["validity"] == "valid"]
    reasons = {}
    for row in measured:
        if row["validity"] != "valid":
            reasons[row["validity"]] = reasons.get(row["validity"], 0) + 1
    evals = [float(r["eval_duration_s"]) for r in valid]
    seed = secrets.randbits(64) if args.bootstrap_seed is None else args.bootstrap_seed
    stats = estimate_mod.describe(evals, bootstrap_seed=seed,
                                  order_index=[r["invocation_index"] for r in valid])
    proofs = [float(r["proof_duration_s"]) for r in valid if r["proof_duration_s"] is not None]
    c_vdf = c_vdf_from_median(stats["median"], args.w) if evals else None
    vdf_estimate = {
        "schema_family": "pow-calibration-estimate", "schema_version": 1,
        "tool_version": estimate_mod.TOOL_VERSION, "run_id": args.run_id, "stage": "c_vdf",
        "quantity": "eval_duration_s", "W": args.w, "bootstrap_seed": seed,
        "quantile_method": estimate_mod.QUANTILE_METHOD, **stats,
        "n_total": len(rows), "n_warmup": len(rows) - len(measured),
        "n_measured_attempted": len(measured),
        "invalid_sample_count": len(measured) - len(valid),
        "invalid_sample_reasons": reasons, "censored_count": 0,
        "proof_duration_s_median": statistics.median(proofs) if proofs else None,
        "proof_duration_note": "reported beside eval_duration_s; excluded from c_vdf",
        "c_vdf_estimator": "median(eval_duration_s) / W",
        "c_vdf_s_per_squaring": c_vdf,
    }
    manifest_mod.write_json_exclusive(run_dir / "vdf_estimate.json", vdf_estimate)

    clean = (server_status["exit_code"] == 0 and not server_status["killed"]
             and port_is_closed(port) and params_sha_before == params_sha_after)
    complete = bool(evals) and len(valid) == args.measured_invocations and clean
    status = "complete" if complete else "failed"
    if complete:
        provenance = {
            "policy": MEASURED_POLICY[args.environment_class],
            "source_kind": "calibration-run", "source_run_type": "calibration",
            "source_path": f"run://{args.run_id}/vdf_samples.jsonl",
            "source_sha256": hashes.sha256_file(run_dir / "vdf_samples.jsonl"),
            "source_run_id": args.run_id, "source_git_commit": head,
            "source_schema": SOURCE_SCHEMA, "extraction_method": EXTRACTION_METHOD,
            "samples_used": len(evals), "selector_mode": "stateless", "environment": env,
            "recomputed_value": c_vdf,
            "recomputation_command": ("python3 experiments/scripts/pow_calibration/"
                                      f"run_vdf_cvdf.py --recompute run://{args.run_id}"),
            "approval": {"approved_by": args.approved_by, "approved_utc": args.approved_utc,
                         "scope": APPROVAL_SCOPES[args.environment_class],
                         "statement": args.approval_statement},
        }
        problems = validate_provenance(provenance)
        if problems:
            raise RuntimeError(f"generated provenance is invalid: {problems}")
        manifest_mod.write_json_exclusive(run_dir / "c_vdf_provenance.json", provenance)
    run_manifest = {
        "schema_family": RUN_MANIFEST_SCHEMA_FAMILY,
        "schema_version": RUN_MANIFEST_SCHEMA_VERSION,
        "stage": "c_vdf", "run_type": "calibration", "run_id": args.run_id,
        "environment_class": args.environment_class, "status": status, "W": args.w,
        "cpuset_server": args.cpuset_server, "cpuset_client": args.cpuset_client,
        "warmup_invocations": args.warmup_invocations,
        "measured_invocations": args.measured_invocations,
        "requests_per_invocation": 1, "selector_mode": "stateless", "protocol_mode": "split",
        "growth_model": "constant", "params_file": args.params_file,
        "params_sha256_before": params_sha_before, "params_sha256_after": params_sha_after,
        "server_exit": server_status, "server_port_closed_after": port_is_closed(port),
        "readiness_probe_successes": probes if server is not None else 0,
        "launched_commands": launched,
        "git_head_full": head, "dirty_tree": bool(porcelain.strip()),
        "git_status_porcelain": porcelain if porcelain.strip() else None,
        "started_utc": started, "finished_utc": manifest_mod.utc_now(),
        "environment_sha256": hashes.sha256_file(run_dir / "environment.json"),
        "vdf_samples_sha256": hashes.sha256_file(run_dir / "vdf_samples.jsonl"),
        "vdf_invocations_sha256": hashes.sha256_file(run_dir / "vdf_invocations.csv"),
        "vdf_estimate_sha256": hashes.sha256_file(run_dir / "vdf_estimate.json"),
        "c_vdf_provenance_sha256": (hashes.sha256_file(run_dir / "c_vdf_provenance.json")
                                    if complete else None),
        "hostname_salted_sha256": env["hostname_salted_sha256"],
    }
    manifest_mod.write_json_exclusive(run_dir / "vdf_run_manifest.json", run_manifest)
    os.remove(master_key)  # run-local key: never kept, never hashed, never committed

    log(f"status={status} c_vdf={c_vdf} n_valid={len(valid)} server={server_status}")
    return EXIT_OK if complete else EXIT_FAILED


def build_parser():
    parser = argparse.ArgumentParser(
        description="VDF c_vdf calibration stage.",
        epilog="<repo>/logs is backed up and restored (also on SIGTERM, exit 143). SIGKILL "
               "cannot be handled: the next launch then refuses until the backup is restored.")
    parser.add_argument("--recompute", metavar="RUN_DIR", default=None,
                        help="re-derive c_vdf from a finished run directory and exit")
    parser.add_argument("--w", type=int)
    parser.add_argument("--cpuset-server")
    parser.add_argument("--cpuset-client")
    parser.add_argument("--warmup-invocations", type=int)
    parser.add_argument("--measured-invocations", type=int)
    parser.add_argument("--output-root")
    parser.add_argument("--run-id")
    parser.add_argument("--environment-class", choices=manifest_mod.ENVIRONMENT_CLASSES)
    parser.add_argument("--params-file", default=DEFAULT_PARAMS_FILE)
    parser.add_argument("--invocation-timeout", type=float, default=300.0)
    parser.add_argument("--bootstrap-seed", type=int, default=None)
    parser.add_argument("--approved-by", default=None)
    parser.add_argument("--approved-utc", default=None)
    parser.add_argument("--approval-statement", default=None)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.recompute is not None:
        try:
            print(recompute(args.recompute))
            return EXIT_OK
        except (OSError, ValueError, KeyError) as exc:
            print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
            return EXIT_USAGE
    required = ("w", "cpuset_server", "cpuset_client", "warmup_invocations",
                "measured_invocations", "output_root", "run_id", "environment_class",
                "approved_by", "approved_utc", "approval_statement")
    missing = [name for name in required if getattr(args, name) is None]
    if missing:
        parser.error("missing required options: " + ", ".join(
            "--" + name.replace("_", "-") for name in missing))
    if args.w < 1 or args.warmup_invocations < 0 or args.measured_invocations < 1:
        parser.error("--w and the invocation counts must be positive")
    lines = []

    def log(message):
        lines.append(message)
        print(message, flush=True)

    try:
        with sigterm_unwinds():
            status = run(args, log)
    except UnrestoredLogsBackup as exc:
        print(f"[!] refused: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except Terminated:
        print(terminated_message(), file=sys.stderr)
        return EXIT_TERMINATED
    except OutputRootRefused as exc:
        print(f"[!] output root refused: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except FileExistsError as exc:
        print(f"[!] refusing to overwrite an existing run: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_FAILED
    run_dir = (pathlib.Path(args.output_root) / "calibration" / args.environment_class
               / args.run_id)
    with open(run_dir / "stdout.log", "x", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return status


if __name__ == "__main__":
    sys.exit(main())
