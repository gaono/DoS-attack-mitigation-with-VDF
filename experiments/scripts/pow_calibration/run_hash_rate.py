"""Hashcash ``r_hash`` calibration stage: single-worker hash-rate runner (plan 13.2, 14.1).

A single-threaded loop of ``warmup_samples`` then ``measured_samples`` samples of
``attempts_per_sample`` hashes, one fresh 32-byte seed per sample. Each sample runs the
backend's own ``probe_hash_rate`` in one forked worker process, as a persistent solver
worker runs its jobs (A25-38): the probe runs the solver's own job loop from nonce 0, so
``--batch-size`` must be the batch size of the solver being calibrated, and the attempts a
multiple of it; the batch size is recorded in the run manifest. The process pins itself to
the requested allowed CPU set (which the worker inherits), verifies it before the first and
after the last sample, and refuses to run (or aborts without a usable run) when the
affinity differs.

Owner Q4 (FIX-LIST W): with SEED_STEADY_WARMUP set (in_node.py sets it), the cpuset is warmed
to a steady frequency (experiments/seed/calibration/steady_warmup.py) before the first sample;
without it, nothing.

No network, no server. The run directory is created with ``exist_ok=False``; nothing is
ever overwritten.
"""

import argparse
import hashlib
import multiprocessing
import os
import pathlib
import secrets
import subprocess
import sys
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

from experiments.scripts.pow_calibration import samples as samples_mod  # noqa: E402
from experiments.scripts.pow_pilot import environment, hashes, manifest as manifest_mod  # noqa: E402
from src.pow.backends.hashcash import backend as hashcash_backend  # noqa: E402
from src.pow.server import OutputRootRefused, check_output_path  # noqa: E402
if str(_REPO_ROOT / "experiments" / "seed" / "calibration") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "experiments" / "seed" / "calibration"))
import steady_warmup  # noqa: E402  (owner Q4: the warm-up before the first timed sample)
import in_node_env  # noqa: E402  (owner decision D: the in-node record path)

RUN_MANIFEST_SCHEMA_FAMILY = "pow-calibration-run"
RUN_MANIFEST_SCHEMA_VERSION = 1
PROBE_FUNCTION = "src.pow.backends.hashcash.backend.probe_hash_rate"
# What the probe times. "solver-job-loop" (2026-10): the solver's _run_job. Manifests
# without this key come from the earlier bare hash loop, which overstated the solver rate.
# "solver-job-loop/v2" (A25-38): from nonce 0 like a real solve, in a forked worker pinned as
# the solver's; v1 timed nonces near 2**64 in the tool's own process.
PROBE_METHOD = "solver-job-loop/v2"
DEFAULT_BATCH_SIZE = hashcash_backend._DEFAULT_BATCH_SIZE
EXIT_OK, EXIT_ABORTED, EXIT_USAGE = 0, 1, 3


class AffinityError(RuntimeError):
    pass


def run_directory(output_root, environment_class, run_id) -> pathlib.Path:
    return pathlib.Path(output_root) / "calibration" / environment_class / run_id


def apply_affinity(cpuset: frozenset) -> None:
    """Pin this process and refuse to continue if the kernel reports another set."""
    try:
        os.sched_setaffinity(0, cpuset)
    except OSError as exc:
        raise AffinityError(f"cannot set the allowed CPU set {sorted(cpuset)}: {exc}")
    actual = frozenset(os.sched_getaffinity(0))
    if actual != cpuset:
        raise AffinityError(f"allowed CPU set is {sorted(actual)}, requested {sorted(cpuset)}")


def taskset_report() -> str:
    """Verbatim ``taskset -cp <pid>`` output, or a stated reason when unavailable."""
    try:
        proc = subprocess.run(["taskset", "-cp", str(os.getpid())], capture_output=True,
                              text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"unavailable: {type(exc).__name__}: {exc}"
    return (proc.stdout or proc.stderr).strip().replace(str(os.getpid()), "<pid>")


def _probe_worker(conn, seed, attempts, batch_size):
    """One probe in its own process, as a persistent solver worker runs a job: forked from the
    pinned tool (so it inherits its allowed CPUs, as a pool worker does) with the worker's
    bootstrap. Sends ("ok", rate, worker CPU seconds, affinity) or ("error", name, message)."""
    hashcash_backend._worker_bootstrap()
    try:
        cpu_before = time.process_time()
        rate = hashcash_backend.probe_hash_rate(hashlib.sha256, seed, attempts,
                                                batch_size=batch_size)
        cpu_s = time.process_time() - cpu_before
        conn.send(("ok", rate, cpu_s, sorted(os.sched_getaffinity(0))))
    except Exception as exc:
        conn.send(("error", type(exc).__name__, str(exc)))
    finally:
        conn.close()


def run_probe_in_worker(seed, attempts, batch_size):
    """(rate, worker CPU seconds, worker affinity) of one probe run in a forked worker."""
    ctx = multiprocessing.get_context("fork")
    receiver, sender = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_probe_worker, args=(sender, seed, attempts, batch_size))
    proc.start()
    sender.close()
    try:
        message = receiver.recv()
    except EOFError:
        message = ("error", "EOFError", f"probe worker exited with code {proc.exitcode}")
    finally:
        proc.join()
        receiver.close()
    if message[0] != "ok":
        error = ValueError if message[1] == "ValueError" else RuntimeError
        raise error(f"probe worker failed: {message[1]}: {message[2]}")
    return message[1], message[2], message[3]


def take_sample(index, phase, attempts, cpuset, *, batch_size=DEFAULT_BATCH_SIZE) -> dict:
    seed = secrets.token_bytes(32)
    ts_monotonic, ts_wall = time.monotonic(), time.time()
    rate, cpu_s, worker_affinity = run_probe_in_worker(seed, attempts, batch_size)
    wall_s = attempts / rate  # the probe's own monotonic window
    row = {"sample_index": index, "phase": phase, "attempts": attempts, "wall_s": wall_s,
           "hashes_per_s": rate, "cpu_s": cpu_s,
           "cpu_wall_ratio": cpu_s / wall_s if wall_s > 0 else None,
           "ts_monotonic": ts_monotonic, "ts_wall": ts_wall}
    affinity_ok = (frozenset(os.sched_getaffinity(0)) == cpuset
                   and frozenset(worker_affinity) == cpuset)
    row["validity"] = samples_mod.classify_validity(
        row, requested_attempts=attempts, affinity_ok=affinity_ok)
    return row


def run(args, log) -> int:
    cpuset = manifest_mod.parse_cpuset(args.cpuset)
    run_dir = run_directory(args.output_root, args.environment_class, args.run_id)
    check_output_path(str(run_dir), hashcash_backend.HashcashBackend.name)
    if args.run_type == "dryrun" and not args.run_id.startswith("dryrun-"):
        raise ValueError("a dry run must use a run id starting with 'dryrun-'")
    if args.run_type == "calibration" and args.run_id.startswith(("dryrun-", "vdf-")):
        raise ValueError("a calibration run id must not start with 'dryrun-' or 'vdf-'")
    head = manifest_mod.git_head_full()
    porcelain = manifest_mod.git_status_porcelain()
    apply_affinity(cpuset)  # refuse before creating anything
    os.makedirs(run_dir, exist_ok=False)
    started = manifest_mod.utc_now()
    env = environment.write_environment(run_dir / "environment.json")
    affinity_before = sorted(os.sched_getaffinity(0))
    taskset_before = taskset_report()
    log(f"run_id={args.run_id} run_type={args.run_type} cpuset={args.cpuset} "
        f"batch_size={args.batch_size} head={head}")
    steady_warmup.maybe_warm_up(f"{args.run_id} run_hash_rate", sorted(cpuset))   # owner Q4

    with samples_mod.SampleWriter(run_dir / "raw_samples.csv") as writer:
        index = 0
        for phase, count in (("warmup", args.warmup_samples), ("measured", args.measured_samples)):
            for _ in range(count):
                steady_warmup.sample_gap()   # stage 8 (F-26): the in-run idle gap, cold regime
                row = take_sample(index, phase, args.attempts_per_sample, cpuset,
                                  batch_size=args.batch_size)
                writer.append(row)
                log(f"sample={index} phase={phase} hashes_per_s={row['hashes_per_s']:.1f} "
                    f"cpu_wall_ratio={row['cpu_wall_ratio']:.4f} validity={row['validity']}")
                index += 1

    affinity_after = sorted(os.sched_getaffinity(0))
    affinity_stable = affinity_after == affinity_before == sorted(cpuset)
    status = "complete" if affinity_stable else "aborted:affinity_mismatch"
    probe_manifest = {
        "schema_family": RUN_MANIFEST_SCHEMA_FAMILY,
        "schema_version": RUN_MANIFEST_SCHEMA_VERSION,
        "stage": "r_hash", "run_type": args.run_type, "run_id": args.run_id,
        "environment_class": args.environment_class, "status": status,
        "warmup_samples": args.warmup_samples, "measured_samples": args.measured_samples,
        "attempts_per_sample": args.attempts_per_sample, "cpuset": args.cpuset,
        "affinity_before": affinity_before, "affinity_after": affinity_after,
        "taskset_before": taskset_before, "taskset_after": taskset_report(),
        "hash_fn": "sha256", "probe_function": PROBE_FUNCTION,
        "probe_method": PROBE_METHOD, "batch_size": args.batch_size,
        "backend_sha256": hashes.sha256_file(hashcash_backend.__file__),
        "git_head_full": head, "dirty_tree": bool(porcelain.strip()),
        "git_status_porcelain": porcelain if porcelain.strip() else None,
        "started_utc": started, "finished_utc": manifest_mod.utc_now(),
        "environment_sha256": hashes.sha256_file(run_dir / "environment.json"),
        "raw_samples_sha256": hashes.sha256_file(run_dir / "raw_samples.csv"),
        "hostname_salted_sha256": env["hostname_salted_sha256"],
        # owner decision D: the in-node record of this measurement (None outside in_node)
        "in_node_record": in_node_env.recorded(),
    }
    manifest_mod.write_json_exclusive(run_dir / "probe_manifest.json", probe_manifest)
    log(f"status={status} run_dir={run_dir}")
    return EXIT_OK if affinity_stable else EXIT_ABORTED


def build_parser():
    parser = argparse.ArgumentParser(description="Single-worker Hashcash hash-rate probe run.")
    parser.add_argument("--cpuset", required=True)
    parser.add_argument("--warmup-samples", type=int, required=True)
    parser.add_argument("--measured-samples", type=int, required=True)
    parser.add_argument("--attempts-per-sample", type=int, required=True)
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE,
                        help="batch size of the solver being calibrated "
                             f"(default: the backend default, {DEFAULT_BATCH_SIZE})")
    parser.add_argument("--output-root", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--environment-class", required=True,
                        choices=manifest_mod.ENVIRONMENT_CLASSES)
    parser.add_argument("--run-type", choices=manifest_mod.CALIBRATION_RUN_TYPES,
                        default="calibration")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if (args.warmup_samples < 0 or args.measured_samples < 1 or args.attempts_per_sample < 1
            or args.batch_size < 1):
        print("[!] sample counts, attempts and batch size must be positive", file=sys.stderr)
        return EXIT_USAGE
    if args.attempts_per_sample % args.batch_size:
        print("[!] --attempts-per-sample must be a multiple of --batch-size: the probe runs "
              "whole solver batches", file=sys.stderr)
        return EXIT_USAGE
    lines = []

    def log(message):
        lines.append(message)
        print(message, flush=True)

    try:
        status = run(args, log)
    except AffinityError as exc:
        print(f"[!] affinity refused: {exc}", file=sys.stderr)
        return EXIT_ABORTED
    except OutputRootRefused as exc:
        print(f"[!] output root refused: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except FileExistsError as exc:
        print(f"[!] refusing to overwrite an existing run: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    run_dir = run_directory(args.output_root, args.environment_class, args.run_id)
    with open(run_dir / "stdout.log", "x", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return status


if __name__ == "__main__":
    sys.exit(main())
