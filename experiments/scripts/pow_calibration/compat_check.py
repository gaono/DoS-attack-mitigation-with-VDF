"""Gate C2: bounded pre-Pilot compatibility check (plan section 19.2).

Starts one PoW server and one PoW client with the SAME candidate record on a
dynamic port and performs exactly one bounded exchange. The exchange is never
a Pilot observation and never a calibration sample: its artifacts live under
``compatibility/<RUN_ID>/`` and the record is only read. On completion the
``frozen`` or ``rejected`` status line is appended to ``FROZEN.md``.

The server runs without a run-local logs directory, so the three server logs of
<repo>/logs are backed up first and restored afterwards; the run's own server logs are
kept in ``compatibility/<RUN_ID>/server_logs/``. SIGTERM unwinds the run, so the restore
still happens (exit 143); one that arrives while the backup is taken or during the cleanup
is held until that step ends. SIGKILL cannot be handled: a killed run leaves its backup and
the marker logs/.pow-logs-backup.json, and the next launch refuses (exit 3) until
<repo>/logs is restored from that backup and the marker removed
(run_vdf_cvdf.backup_repo_logs, F-11).

The process-launch helpers of this module are shared with the Pilot runner.
"""

import argparse
import json
import os
import pathlib
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
from fractions import Fraction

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

from experiments.scripts.pow_calibration import run_vdf_cvdf, validate_record  # noqa: E402
from experiments.scripts.pow_pilot import environment, hashes, manifest as manifest_mod  # noqa: E402
from src.pow.backends.hashcash.backend import HashcashBackend, target_to_hex  # noqa: E402
from src.pow.calibration import CalibrationError, load_calibration  # noqa: E402
from src.pow.backends import HASHCASH_FROZEN_MD  # noqa: E402
from src.pow.server import OutputRootRefused, check_output_path  # noqa: E402

VERDICT_FROZEN = "CALIBRATION RECORD FROZEN FOR PILOT"
VERDICT_REJECTED = "CALIBRATION RECORD REJECTED"
MODES = ("solve-one", "abandon")
DEFAULT_FROZEN_MD = HASHCASH_FROZEN_MD
DEFAULT_W = 5000
# D-4 / D-5 development values (approvals.md Entry 1)
TIMEOUT_MULTIPLIER, TIMEOUT_FLOOR_S, TIMEOUT_CAP_S = 20, 10.0, 600.0
_LISTEN_RE = re.compile(r"^\[\*\] Server listening on (\S+):(\d+)\s*$")
_TERMINATION_RE = re.compile(r"^\[\*\] TERMINATION (.*)$")
SERVER_READY_TIMEOUT_S = 30.0
SERVER_EXIT_GRACE_S = 30.0
EXIT_PASS, EXIT_FAIL, EXIT_USAGE = 0, 1, 3


class TimeoutCapExceeded(ValueError):
    pass


def policy_timeout_s(expected_hashes, r_hash_per_s, *, multiplier=TIMEOUT_MULTIPLIER,
                     floor_s=TIMEOUT_FLOOR_S, cap_s=TIMEOUT_CAP_S) -> float:
    """D-4: ``max(floor, multiplier * H / r_hash)``; above the D-5 cap nothing is run."""
    expected_single_worker_s = Fraction(expected_hashes) / Fraction(r_hash_per_s)
    timeout = max(Fraction(repr(float(floor_s))), multiplier * expected_single_worker_s)
    if timeout > Fraction(repr(float(cap_s))):
        raise TimeoutCapExceeded(
            f"{multiplier} x t* = {float(timeout):.3f} s exceeds the {cap_s} s cap")
    return float(timeout)


def work_for_record(record_path, w):
    """``(calibration, H, target_hex)`` of the record at work parameter ``w``."""
    backend = HashcashBackend(role="server")
    calibration = load_calibration(str(record_path), backend=backend)
    work = backend.work_params(w, calibration.backend_obj)
    return calibration, work.intended_expected_hashes, target_to_hex(work.target)


def child_env() -> dict:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(_REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"
    env.pop("VDF_TRACE_FILE", None)
    return env


def server_argv(*, record, w, cell_dir, master_key, run_id, shutdown_after, cpuset,
                idle_timeout=60, logs_dir=None) -> list:
    """The PoW server argv. With logs_dir the server writes its logs there (a run's own
    directory) instead of <repo>/logs; without it the argv is unchanged."""
    cell_dir = pathlib.Path(cell_dir)
    logs = [] if logs_dir is None else ["--logs-dir", str(logs_dir)]
    return ["taskset", "-c", cpuset, sys.executable, "-m", "src.pow.server",
            "--backend", "hashcash", "--calibration-file", str(record),
            "--host", "127.0.0.1", "--port", "0", "--growth-model", "constant",
            "--base-t", str(w), "--randomness", "0.0", "--max-conn", "0",
            "--window", "3600", "--sticky-flag", "--decay-interval", "3600",
            "--escalation-ttl", "7200", "--hold-time", "0",
            "--master-key-file", str(master_key), "--record-lists", "off",
            "--metrics-interval", "5",
            "--metrics-csv-path", str(cell_dir / "server_metrics.csv"),
            "--verdicts-jsonl-path", str(cell_dir / "phase_b_verdicts.jsonl"),
            "--pow-selector-metrics-path", str(cell_dir / "pow_selector_metrics.json"),
            "--stream-start-csv-path", str(cell_dir / "connections_start.csv"),
            "--stream-end-csv-path", str(cell_dir / "connections_end_sorted.csv"),
            "--shutdown-after", str(shutdown_after), "--idle-timeout", str(idle_timeout),
            "--drain-timeout", "10", "--strict-exit", "--run-id", run_id, *logs]


def client_argv(*, record, port, count, seed, cell_id, run_id, workers, lifecycle,
                solve_timeout_s, warmup_count, batch_size, cpuset, extra=()) -> list:
    return ["taskset", "-c", cpuset, sys.executable, "-m", "src.pow.client",
            "--backend", "hashcash", "--calibration-file", str(record),
            "-t", "127.0.0.1", "-p", str(port), "--count", str(count),
            "--interval", "0", "--jitter", "0", "--seed", str(seed),
            "--tag", cell_id, "--cell-id", cell_id, "--run-id", run_id,
            "--solver-workers", str(workers), "--solver-lifecycle", lifecycle,
            "--solve-timeout", repr(float(solve_timeout_s)),
            "--warmup-count", str(warmup_count),
            "--backend-option", f"batch_size={batch_size}", *extra]


class ServerProcess:
    """A PoW server child whose stdout is teed to a log while the port is discovered."""

    def __init__(self, argv, cell_dir):
        self.argv = argv
        self.port = None
        self.termination = None
        self._ready = threading.Event()
        cell_dir = pathlib.Path(cell_dir)
        self._stderr = open(cell_dir / "server.stderr.log", "x", encoding="utf-8")
        self._stdout_log = open(cell_dir / "server.stdout.log", "x", encoding="utf-8")
        self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=self._stderr,
                                     text=True, cwd=str(_REPO_ROOT), env=child_env())
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()

    def _pump(self):
        for line in self.proc.stdout:
            self._stdout_log.write(line)
            self._stdout_log.flush()
            listen = _LISTEN_RE.match(line.rstrip("\n"))
            if listen:
                self.port = int(listen.group(2))
                self._ready.set()
            term = _TERMINATION_RE.match(line.rstrip("\n"))
            if term:
                self.termination = dict(
                    pair.split("=", 1) for pair in term.group(1).split() if "=" in pair)
        self._ready.set()  # EOF: unblock a waiter even when the server never listened

    def wait_ready(self, timeout=SERVER_READY_TIMEOUT_S) -> int:
        if not self._ready.wait(timeout) or self.port is None:
            raise RuntimeError("the PoW server did not report a listening port")
        return self.port

    def finish(self, grace=SERVER_EXIT_GRACE_S) -> dict:
        """Wait for the self-terminating server; escalate only as a recorded last resort."""
        forced = None
        try:
            self.proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            forced = "SIGTERM"
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                forced = "SIGKILL"
                self.proc.kill()
                self.proc.wait(timeout=10)
        self._reader.join(timeout=10)
        self._close_stdout_pipe()
        self._stdout_log.close()
        self._stderr.close()
        return {"exit_code": self.proc.returncode, "forced": forced,
                "termination": self.termination}

    def _close_stdout_pipe(self) -> None:
        """Release the parent's end of the server stdout pipe once its reader has stopped.

        Only after the reader thread was joined: closing a pipe another thread is still
        reading from could block on the buffer lock, so a reader that outlived its join is
        left alone (the pipe is then released with the object). Safe when there is no
        process, no pipe, or the pipe is already closed; repeated calls do nothing.
        """
        reader = getattr(self, "_reader", None)
        if reader is not None and reader.is_alive():
            return
        pipe = getattr(getattr(self, "proc", None), "stdout", None)
        if pipe is not None and not pipe.closed:
            pipe.close()


def taskset_of(pid) -> str:
    try:
        proc = subprocess.run(["taskset", "-cp", str(pid)], capture_output=True, text=True,
                              timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"unavailable: {type(exc).__name__}"
    return (proc.stdout or proc.stderr).strip()


def port_is_closed(port) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return False
    except OSError:
        return True


def parse_lifecycle(stderr_text) -> dict:
    """``{"start": {...}|None, "final": {...}|None}`` from the client's stderr."""
    found = {"start": None, "final": None}
    for line in stderr_text.splitlines():
        for prefix, key in (("LIFECYCLE_START ", "start"), ("LIFECYCLE ", "final")):
            if line.startswith(prefix):
                found[key] = json.loads(line[len(prefix):])
    return found


def write_master_key(path) -> None:
    with open(path, "xb") as fh:
        fh.write(secrets.token_bytes(32))
    os.chmod(path, 0o600)


def run(args) -> dict:
    record_path = pathlib.Path(args.calibration_record).resolve()
    run_dir = pathlib.Path(args.output_root) / "compatibility" / args.run_id
    if "pilot" in pathlib.Path(os.path.realpath(run_dir)).parts:
        raise ValueError("a compatibility exchange is never written under a pilot/ root")
    check_output_path(str(run_dir), HashcashBackend.name)
    calibration, expected_hashes, target_hex = work_for_record(record_path, args.w)
    candidate = validate_record.frozen_entry(args.frozen_md, calibration.calibration_id)
    if candidate is None or candidate["status"] != "candidate":
        raise ValueError("Gate C1 must record a candidate line in FROZEN.md before Gate C2")
    timeout_s = policy_timeout_s(expected_hashes, calibration.backend_payload["r_hash_per_s"])
    head = manifest_mod.git_head_full()
    porcelain = manifest_mod.git_status_porcelain()
    run_vdf_cvdf.check_no_unrestored_backup()
    os.makedirs(run_dir, exist_ok=False)
    env = environment.write_environment(run_dir / "environment.json")
    master_key = run_dir / "master.key"
    restore_logs = None
    record_sha_server = hashes.sha256_file(record_path)
    solve = args.mode == "solve-one"
    s_argv = server_argv(record=record_path, w=args.w, cell_dir=run_dir, master_key=master_key,
                         run_id=args.run_id, shutdown_after=2 if solve else 1,
                         cpuset=args.cpuset_server)
    server = None
    affinity = {}
    try:
        write_master_key(master_key)  # within the try, so a SIGTERM never leaves the key
        key_bytes = master_key.read_bytes()
        with run_vdf_cvdf.sigterm_deferred():  # held until restore_logs is assigned
            restore_logs = run_vdf_cvdf.backup_repo_logs(run_dir / "logs_backup",
                                                         run_logs_dir=run_dir / "server_logs")
        server = ServerProcess(s_argv, run_dir)
        port = server.wait_ready()
        affinity["server_before"] = taskset_of(server.proc.pid)
        record_sha_client = hashes.sha256_file(record_path)
        c_argv = client_argv(record=record_path, port=port, count=1, seed=1, cell_id="compat",
                             run_id=args.run_id, workers=1, lifecycle="persistent",
                             solve_timeout_s=timeout_s, warmup_count=0, batch_size=args.batch_size,
                             cpuset=args.cpuset_client,
                             extra=() if solve else ("--split-abandon",))
        client = subprocess.run(c_argv, capture_output=True, text=True, cwd=str(_REPO_ROOT),
                                env=child_env(), timeout=timeout_s + 120, check=False)
        affinity["server_after"] = taskset_of(server.proc.pid)
        with open(run_dir / "client.stdout.jsonl", "x", encoding="utf-8") as fh:
            fh.write(client.stdout)
        with open(run_dir / "client.stderr.log", "x", encoding="utf-8") as fh:
            fh.write(client.stderr)
        server_status = server.finish()
    finally:
        # A SIGTERM during the stop, the restore or the key removal is delivered after them.
        with run_vdf_cvdf.sigterm_deferred():
            try:
                if server is not None and server.proc.poll() is None:
                    server.proc.kill()
                    server.proc.wait(timeout=10)
                if restore_logs is not None:
                    restore_logs()
            finally:
                master_key.unlink(missing_ok=True)

    checks = []

    def check(check_id, ok, details):
        checks.append({"id": check_id, "status": "VALID" if ok else "INVALID",
                       "details": details})

    records = [json.loads(line) for line in client.stdout.splitlines() if line.strip()]
    rec = records[0] if len(records) == 1 else {}
    digest_hex = calibration.digest.hex()
    check("C2-3-identical-record", record_sha_server == record_sha_client
          == candidate["record_sha256"] == hashes.sha256_file(record_path),
          f"server={record_sha_server} client={record_sha_client} "
          f"candidate={candidate['record_sha256']}")
    try:
        selector_metrics = manifest_mod.load_json(run_dir / "pow_selector_metrics.json")
    except (OSError, ValueError):
        selector_metrics = {}
    check("C2-4-digest", rec.get("calibration_digest") == digest_hex
          and selector_metrics.get("calibration_id") == calibration.calibration_id
          == rec.get("calibration_id"),
          f"client digest={rec.get('calibration_digest')} loader digest={digest_hex}")
    wanted = "completed_redeemed" if solve else "abandoned"
    check("C2-5-outcome", len(records) == 1 and rec.get("outcome") == wanted
          and (solve or rec.get("challenge_received") is True)
          and (not solve or rec.get("work_param") == args.w),  # abandon records carry no W
          f"records={len(records)} outcome={rec.get('outcome')!r} expected {wanted!r}")
    lifecycle = parse_lifecycle(client.stderr)
    final = lifecycle["final"] or {}
    termination = server_status["termination"] or {}
    check("C2-6-client-cleanup", client.returncode == 0 and final.get("state") == "closed"
          and final.get("workers_active") == 0 and final.get("resources_owned") == 0
          and final.get("close_errors") == [], f"exit={client.returncode} lifecycle={final}")
    check("C2-6-server-cleanup", server_status["exit_code"] == 0
          and server_status["forced"] is None and termination.get("output") == "complete"
          and termination.get("exit") == "0", f"{server_status}")
    closed = port_is_closed(port)
    check("C2-6-port-closed", closed, f"port {port} closed after termination: {closed}")
    try:
        same_affinity = (manifest_mod.parse_taskset_output(affinity["server_before"])
                         == manifest_mod.parse_taskset_output(affinity["server_after"])
                         == manifest_mod.parse_cpuset(args.cpuset_server))
    except (KeyError, ValueError):
        same_affinity = False
    check("C2-1-server-allowed-set", same_affinity, f"{affinity}")

    passed = all(c["status"] == "VALID" for c in checks)
    verdict = VERDICT_FROZEN if passed else VERDICT_REJECTED
    run_manifest = manifest_mod.build_manifest(
        run_type="compatibility", run_id=args.run_id, cell_id="compat",
        environment_class=args.environment_class, git_head_full=head,
        dirty_tree=bool(porcelain.strip()), calibration_id=calibration.calibration_id,
        calibration_digest=digest_hex, calibration_record_sha256=record_sha_server,
        backend=HashcashBackend.name, lifecycle="persistent", workers_requested=1,
        batch_size=args.batch_size, W=args.w, H=expected_hashes, target_hex=target_hex,
        **manifest_mod.overshoot_fields(1, args.batch_size, expected_hashes),
        growth_model="constant", randomness=0.0, window=3600, max_conn=0, sticky_flag=True,
        epoch_duration=1200, warmup_count=0, measured_count=1, solve_timeout_s=timeout_s,
        timeout_policy={"multiplier": TIMEOUT_MULTIPLIER, "floor_s": TIMEOUT_FLOOR_S,
                        "cap_s": TIMEOUT_CAP_S},
        cpuset_server=args.cpuset_server, cpuset_client_tree=args.cpuset_client,
        affinity_model="process-tree-taskset", affinity_verification=affinity,
        cpu_accounting={"solve_cpu_method": "worker_process_time", "invocation_method": None,
                        "invocation_method_status": None, "sampler": None},
        survival_analysis=None, seeds={"client": 1},
        launched_commands={"server": s_argv, "client": c_argv}, environment=env,
        artifact_paths={"mode": args.mode, "note": "not a Pilot observation"})
    manifest_mod.write_manifest(run_dir / "manifest.json", run_manifest, secrets=[key_bytes])
    status = {"schema_family": "pow-compatibility-status", "schema_version": 1,
              "run_id": args.run_id, "mode": args.mode, "verdict": verdict, "checks": checks,
              "server": server_status, "client_exit": client.returncode, "port": port,
              "port_closed_after": closed, "finished_utc": manifest_mod.utc_now(),
              "pilot_observation": False}
    manifest_mod.write_json_exclusive(run_dir / "run_status.json", status)
    sums_sha = hashes.write_sums(run_dir)

    entry = dict(candidate)
    entry.update({"git_head_full": head, "utc": status["finished_utc"],
                  "status": "frozen" if passed else "rejected"})
    validate_record.append_frozen_line(args.frozen_md, entry)
    status["sha256sums_sha256"] = sums_sha
    status["run_dir"] = str(run_dir)
    return status


def build_parser():
    parser = argparse.ArgumentParser(
        description="Gate C2 bounded compatibility exchange.",
        epilog="<repo>/logs is backed up and restored (also on SIGTERM, exit 143). SIGKILL "
               "cannot be handled: the next launch then refuses until the backup is restored.")
    parser.add_argument("--calibration-record", required=True)
    parser.add_argument("--cpuset-server", required=True)
    parser.add_argument("--cpuset-client", required=True)
    parser.add_argument("--mode", choices=MODES, default="solve-one")
    parser.add_argument("--output-root", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--w", type=int, default=DEFAULT_W)
    parser.add_argument("--batch-size", type=int, default=4096)
    parser.add_argument("--environment-class", choices=manifest_mod.ENVIRONMENT_CLASSES,
                        default="local-development")
    parser.add_argument("--frozen-md", default=str(_REPO_ROOT / DEFAULT_FROZEN_MD))
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        for cpuset in (args.cpuset_server, args.cpuset_client):
            manifest_mod.parse_cpuset(cpuset)
        with run_vdf_cvdf.sigterm_unwinds():
            status = run(args)
    except run_vdf_cvdf.UnrestoredLogsBackup as exc:
        print(f"[!] refused: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except run_vdf_cvdf.Terminated:
        print(run_vdf_cvdf.terminated_message(), file=sys.stderr)
        return run_vdf_cvdf.EXIT_TERMINATED
    except OutputRootRefused as exc:
        print(f"[!] output root refused: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except FileExistsError as exc:
        print(f"[!] refusing to overwrite an existing run: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (CalibrationError, OSError, ValueError, RuntimeError,
            subprocess.TimeoutExpired) as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"{status['verdict']} run_id={status['run_id']} "
          f"sha256sums_sha256={status['sha256sums_sha256']}")
    for item in status["checks"]:
        print(f"  {item['status']:8s} {item['id']}: {item['details']}")
    return EXIT_PASS if status["verdict"] == VERDICT_FROZEN else EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
