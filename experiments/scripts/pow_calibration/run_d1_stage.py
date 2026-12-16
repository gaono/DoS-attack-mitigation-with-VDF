#!/usr/bin/env python3
"""D1 stage of a Hashcash calibration (owner decision D1; E8 follow-up, item 1, 2026-10-06).

Under D1 this stage replaces the run_vdf_cvdf.py stage. It takes:
- a `run_hash_rate.py` run whose `estimate.json` holds the D1 estimate
  (`estimate.py --estimator attempts-per-mean-wall`);
- the shared host VDF reference (`pow-equix-vdf-reference/1`), committed in the repository.

It writes a run directory `<output-root>/calibration/<environment-class>/<run-id>/`:
- `c_vdf_provenance.json`: the `c_vdf` provenance (policy `d1-shared-reference`). Its value
  is recomputed here from the reference's raw CSV, and the approval comes from the options.
- `d1_validation_solves.csv` and `d1_validation_summary.json`: the mean one-worker client
  solve time at the work the record will map W to.
  - The payload is the D1 r_hash plus the reference's c_vdf; H is the backend's own
    `work_params(W)`.
  - The client is a started client-role `HashcashBackend` with one persistent worker and the
    r_hash run's batch size, pinned to `--cpuset`.
  - Every solve has a fresh challenge id, is timed by the backend's `solve_wall_s`, and is
    checked by a started server-role backend. Warm-up solves are kept and labelled.
- `environment.json` and `d1_run_manifest.json`: the run's identity, its inputs and the
  sha256 of every artifact.

Owner Q4 (FIX-LIST W): with SEED_STEADY_WARMUP set (in_node.py sets it), the cpu is warmed to a
steady frequency (experiments/seed/calibration/steady_warmup.py) before the first solve;
without it, nothing.

Nothing is overwritten (the run directory must not exist). `validate_record.py` judges the
D1 bounds. Exit 0 when the run completed and every solution verified, 1 when a solution
failed verification, 3 when refused.
"""

import argparse
import csv
import os
import pathlib
import secrets
import statistics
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

from experiments.scripts.pow_calibration import d1, run_vdf_cvdf  # noqa: E402
from experiments.scripts.pow_pilot import environment, hashes, manifest as manifest_mod  # noqa: E402
from src.pow.backends.base import ChallengeContext  # noqa: E402
from src.pow.backends.hashcash import backend as hashcash_backend  # noqa: E402
from src.pow.server import OutputRootRefused, check_output_path  # noqa: E402
if str(_REPO_ROOT / "experiments" / "seed" / "calibration") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "experiments" / "seed" / "calibration"))
import steady_warmup  # noqa: E402  (owner Q4: the warm-up before the first timed sample)
import in_node_env  # noqa: E402  (owner decision D: the in-node record path)

TOOL_VERSION = "pow-calibration-d1-stage/1"
RUN_MANIFEST_SCHEMA_FAMILY = "pow-calibration-run-manifest"
CSV_HEADER = ("phase", "solve_index", "challenge_id_hex", "attempts_total", "solve_wall_s",
              "solve_cpu_s", "verified", "verify_reason")
ARTIFACTS = ("c_vdf_provenance.json", "d1_validation_solves.csv",
             "d1_validation_summary.json", "environment.json")
DEADLINE_S = 600.0
EXIT_OK, EXIT_FAILED, EXIT_USAGE = 0, 1, 3


class Refused(RuntimeError):
    pass


def run_directory(output_root, environment_class, run_id):
    return pathlib.Path(output_root) / "calibration" / environment_class / run_id


def payload_for(estimate, reference):
    return {"hash_fn": "sha256", "inner_hash_preimage_bytes": 40,
            "r_hash_per_s": estimate["r_hash_per_s"],
            "c_vdf_s_per_squaring": reference["c_vdf_s_per_squaring"]}


def validation_summary(rows, *, target_s, intended):
    """Statistics of the measured solves (recomputable from the CSV rows alone)."""
    measured = [r for r in rows if r[0] == "measured"]
    walls = [float(r[4]) for r in measured]
    stats = d1.mean_interval(walls)
    low, high = stats["ci95"]
    return {"n_measured": len(measured), "n_warmup": len(rows) - len(measured),
            "solve_wall_s": dict(stats, median=statistics.median(walls)),
            "target_s": target_s, "deviation": stats["mean"] / target_s - 1,
            "deviation_ci95_target_fixed": [low / target_s - 1, high / target_s - 1],
            "ci95_half_width_rel_target": (high - low) / 2 / target_s,
            "mean_attempts_over_H": statistics.fmean(int(r[3]) for r in measured) / intended,
            "verify_failures": sum(r[6] != "true" for r in rows)}


def read_solves(path):
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.reader(fh)
        if tuple(next(reader)) != CSV_HEADER:
            raise ValueError(f"{path}: unexpected header")
        return [row for row in reader]


def run(args, log):
    run_dir = run_directory(args.output_root, args.environment_class, args.run_id)
    check_output_path(str(run_dir), hashcash_backend.HashcashBackend.name)
    r_run = pathlib.Path(args.r_hash_run)
    estimate = manifest_mod.load_json(r_run / "estimate.json")
    probe = manifest_mod.load_json(r_run / "probe_manifest.json")
    if estimate.get("r_hash_estimator") != d1.R_HASH_ESTIMATOR:
        raise Refused(f"{r_run}/estimate.json is not a D1 estimate ({d1.R_HASH_ESTIMATOR})")
    if probe.get("environment_class") != args.environment_class:
        raise Refused("the r_hash run has another environment class")
    reference_path = pathlib.Path(args.vdf_reference)
    reference = d1.load_reference(reference_path)
    reference_ref = d1.repo_relative(reference_path, _REPO_ROOT)
    if reference_ref is None:
        raise Refused(f"{reference_path}: the shared VDF reference must be committed inside the "
                      "repository")
    again = d1.recompute_reference(reference, reference_path)
    if (again["c_vdf_s_per_squaring"] != reference["c_vdf_s_per_squaring"]
            or again["mean"] != reference["target_mean_s"]):
        raise Refused("the reference's c_vdf is not the one its raw CSV gives")
    approval = {"approved_by": args.approved_by, "approved_utc": args.approved_utc,
                "scope": run_vdf_cvdf.APPROVAL_SCOPES[args.environment_class],
                "statement": args.approval_statement}
    provenance = d1.provenance(reference, source_path=reference_ref,
                               source_sha256=hashes.sha256_file(reference_path),
                               approval=approval)
    problems = run_vdf_cvdf.validate_provenance(provenance)
    if problems:
        raise Refused(f"the D1 provenance is invalid: {problems}")
    w = reference["base_t"]
    batch_size = probe["batch_size"]
    payload = payload_for(estimate, reference)

    os.sched_setaffinity(0, {args.cpuset})
    affinity_before = sorted(os.sched_getaffinity(0))
    if affinity_before != [args.cpuset]:
        raise Refused(f"affinity is {affinity_before}, requested [{args.cpuset}]")
    client = hashcash_backend.HashcashBackend(role="client", batch_size=batch_size, workers=1)
    server = hashcash_backend.HashcashBackend(role="server")
    work = client.work_params(w, client.validate_calibration(payload))
    server_work = server.work_params(w, server.validate_calibration(payload))
    head = manifest_mod.git_head_full()
    porcelain = manifest_mod.git_status_porcelain()
    os.makedirs(run_dir, exist_ok=False)
    started = manifest_mod.utc_now()
    env = environment.write_environment(run_dir / "environment.json")
    manifest_mod.write_json_exclusive(run_dir / "c_vdf_provenance.json", provenance)
    log(f"run_id={args.run_id} batch_size={batch_size} H={work.intended_expected_hashes} "
        f"c_vdf={reference['c_vdf_s_per_squaring']} r_hash={estimate['r_hash_per_s']}")
    rows = []
    client.start()
    server.start()
    try:
        steady_warmup.maybe_warm_up(f"{args.run_id} run_d1_stage", [args.cpuset])   # owner Q4
        for index in range(args.warmup + args.solves):
            steady_warmup.sample_gap()   # stage 8 (F-26): the in-run idle gap, cold regime
            challenge_id = secrets.token_bytes(16)
            ctx = ChallengeContext(handle=secrets.token_hex(16), challenge_id=challenge_id,
                                   work_param=w, challenge_payload=client.build_challenge_payload(
                                       challenge_id, work))
            result = client.solve(ctx, work, workers=1,
                                  deadline_monotonic=time.monotonic() + DEADLINE_S)
            if result.solution_payload is None:
                ok, reason = False, f"no solution: {result.outcome}"
            else:
                verdict = server.verify(ctx, server_work, result.solution_payload)
                ok, reason = verdict.valid, verdict.reason
            rows.append(["warmup" if index < args.warmup else "measured", str(index),
                         challenge_id.hex(), str(result.attempts_total),
                         repr(result.solve_wall_s), repr(result.solve_cpu_s),
                         str(ok).lower(), reason])
    finally:
        client.close()
        server.close()
    with open(run_dir / "d1_validation_solves.csv", "x", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(CSV_HEADER)
        writer.writerows(rows)
    affinity_after = sorted(os.sched_getaffinity(0))
    summary = dict(validation_summary(rows, target_s=reference["target_mean_s"],
                                      intended=work.intended_expected_hashes),
                   payload=payload, W=w, intended_expected_hashes=work.intended_expected_hashes,
                   batch_size=batch_size, workers=1, lifecycle="persistent",
                   timing="HashcashBackend.solve_wall_s; verification outside it")
    manifest_mod.write_json_exclusive(run_dir / "d1_validation_summary.json", summary)
    affinity_stable = affinity_after == affinity_before == [args.cpuset]
    status = "complete" if affinity_stable else "aborted:affinity_mismatch"
    run_manifest = {
        "schema_family": RUN_MANIFEST_SCHEMA_FAMILY, "schema_version": 1,
        "tool_version": TOOL_VERSION, "stage": "d1", "run_type": "calibration",
        "run_id": args.run_id, "environment_class": args.environment_class, "status": status,
        "cpuset": str(args.cpuset), "affinity_before": affinity_before,
        "affinity_after": affinity_after, "git_head_full": head,
        "dirty_tree": bool(porcelain.strip()),
        "git_status_porcelain": porcelain if porcelain.strip() else None,
        "started_utc": started, "finished_utc": manifest_mod.utc_now(),
        "inputs": {"r_hash_run_id": probe["run_id"],
                   "estimate_sha256": hashes.sha256_file(r_run / "estimate.json"),
                   "probe_manifest_sha256": hashes.sha256_file(r_run / "probe_manifest.json"),
                   "vdf_reference_path": reference_ref,
                   "vdf_reference_sha256": hashes.sha256_file(reference_path),
                   "vdf_reference_id": reference["reference_id"]},
        "hostname_salted_sha256": env["hostname_salted_sha256"],
        "environment_sha256": hashes.sha256_file(run_dir / "environment.json"),
        "artifacts": {name: hashes.sha256_file(run_dir / name) for name in ARTIFACTS},
        # owner decision D: the in-node record of this measurement (None outside in_node)
        "in_node_record": in_node_env.recorded(),
    }
    manifest_mod.write_json_exclusive(run_dir / "d1_run_manifest.json", run_manifest)
    log(f"status={status} deviation={summary['deviation']:+.4f} "
        f"half_width={summary['ci95_half_width_rel_target']:.4f} "
        f"verify_failures={summary['verify_failures']} run_dir={run_dir}")
    if not affinity_stable:
        return EXIT_FAILED
    return EXIT_OK if summary["verify_failures"] == 0 else EXIT_FAILED


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--r-hash-run", required=True)
    parser.add_argument("--vdf-reference", required=True,
                        help="the shared host D1 reference, committed in the repository")
    parser.add_argument("--approved-by", required=True)
    parser.add_argument("--approved-utc", required=True)
    parser.add_argument("--approval-statement", required=True)
    parser.add_argument("--cpuset", type=int, required=True, help="the one CPU to pin to")
    parser.add_argument("--solves", type=int, required=True)
    parser.add_argument("--warmup", type=int, required=True)
    parser.add_argument("--output-root", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--environment-class", required=True,
                        choices=manifest_mod.ENVIRONMENT_CLASSES)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.solves < 2 or args.warmup < 0:
        print("[!] --solves must be >= 2 and --warmup >= 0", file=sys.stderr)
        return EXIT_USAGE
    lines = []

    def log(message):
        lines.append(message)
        print(message, flush=True)

    try:
        status = run(args, log)
    except (Refused, OutputRootRefused) as exc:
        print(f"[!] refused: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except FileExistsError as exc:
        print(f"[!] refusing to overwrite an existing run: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (OSError, ValueError, KeyError) as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    run_dir = run_directory(args.output_root, args.environment_class, args.run_id)
    with open(run_dir / "stdout.log", "x", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return status


if __name__ == "__main__":
    sys.exit(main())
