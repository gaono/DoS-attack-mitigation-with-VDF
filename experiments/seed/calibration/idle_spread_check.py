#!/usr/bin/env python3
"""Step 6b's equivalent on this host: the idle per-cpu spread and drift check (owner mandate of
2026-10-30, §8 item 10, PROVISIONAL: the notes repository's command is not on this host, so
this follows its description in docs/decisions/decision-log.md, the NOADMIN, CAL-4 and
POLICY-DRIFT rows: VDF, Hashcash and Equi-X speed on every planned legit and attacker cpu, in
two interleaved passes; a drift above 3 % is a STOP, the 3 % never changed).

  idle_spread_check.py run --cpus LIST --out-dir DIR [--passes 2] [--library L]
                           [--images-dir I] [--record-cpus LIST]
  idle_spread_check.py measure --cpu C --pass P --out F --library L     (inside a container)
  idle_spread_check.py analyze --out-dir DIR

measure runs inside the host image (the clients' image), pinned to one cpu by the launch chain,
and measures with the campaign tools' own sampling code:
- VDF: ``calibrate_pow_vs_vdf.vdf_sample`` at T = 5000 with the clients' library evaluator and
  a fresh input per sample (VDF_N samples): squarings per second of the median eval;
- Hashcash: ``run_hash_rate.take_sample`` (the solver worker's probe, HC_ATTEMPTS attempts,
  batch 512; HC_N samples): hashes per second of the median sample;
- Equi-X: ``calibrate_pow_vs_vdf.equix_sample`` at EQX_EFFORT, compiled HashX, a fresh challenge
  per solve (EQX_WARMUP solves first, not counted; then EQX_N solves): nonces examined per
  second over all of them (the backend's attempts_total over the solve walls). A rate per
  attempt, not per solve: the number of nonces a solve needs is random, which made a median
  solve time vary by ±30 % between passes in the functional check.

run measures pass 1 on every cpu in order, then pass 2 on every cpu in the same order, ...: each
(pass, cpu) is one container through in_node.py (host image, that cpu alone, host-side
provenance), so every cpu's two cells are one pass apart and the cpus share the same span.

Before its first timed sample, measure runs the steady-frequency warm-up of its cpu
(steady_warmup.py, owner Q4: in_node.py sets SEED_STEADY_WARMUP; without it, nothing).

analyze: per cpu and quantity the drift speed(last pass) / speed(pass 1) - 1, and per pass and
quantity the spread (max - min) / median over the cpus. Any |drift| above DRIFT_BOUND on any cpu
is a STOP (exit 1; POLICY-DRIFT: the owner decides, the bound is never changed). The spread is
reported beside it; the decision log gates the drift only.
"""

import argparse
import datetime
import json
import os
import random
import statistics
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SEED_LIB = os.path.join(os.path.dirname(HERE), 'lib')
if os.path.isdir(SEED_LIB) and SEED_LIB not in sys.path:
    sys.path.insert(0, SEED_LIB)
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(SEED_LIB)))

SCHEMA = "seed-idle-spread-check/1"
DRIFT_BOUND = 0.03                  # CAL-4's DRIFT_BOUND = EQUAL_TIME_BOUND; POLICY-DRIFT
BASE_T = 5000
VDF_N, HC_N, EQX_N, EQX_WARMUP = 40, 5, 300, 5
HC_ATTEMPTS, HC_BATCH = 1 << 20, 512
EQX_EFFORT, EQX_DEADLINE_S = 16, 120.0
QUANTITIES = ("vdf_squarings_per_s", "hashcash_hashes_per_s", "equix_attempts_per_s")


def measure(cpu, pass_no, out, library):
    """One (pass, cpu) cell, inside the container (its affinity is the one cpu)."""
    if sys.path[0] != REPO_ROOT:
        sys.path.insert(0, REPO_ROOT)
    sys.path.insert(0, os.path.join(REPO_ROOT, "experiments", "scripts", "pow_equix"))
    import calibrate_pow_vs_vdf as cal
    from experiments.scripts.pow_calibration import run_hash_rate
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import steady_warmup
    affinity = sorted(os.sched_getaffinity(0))
    if affinity != [cpu]:
        raise SystemExit(f"measure: the affinity is {affinity}, not [{cpu}]")
    # owner Q4 (FIX-LIST W): the cpu warmed to a steady frequency before the first timed
    # sample; nothing without SEED_STEADY_WARMUP
    steady_warmup.maybe_warm_up(f"idle_spread_check p{pass_no} cpu{cpu}", [cpu])
    started = datetime.datetime.now(datetime.timezone.utc)
    N, g = cal.read_params(os.path.join(REPO_ROOT, "data", "vdf_params.txt"))
    evals = []
    for _ in range(VDF_N):
        x, _id = cal.vdf_input(N, g, True)
        evals.append(cal.vdf_sample(N, x, BASE_T)[0])
    rates = [run_hash_rate.take_sample(i, "measured", HC_ATTEMPTS, frozenset([cpu]),
                                       batch_size=HC_BATCH) for i in range(HC_N)]
    bad = [r for r in rates if r["validity"] != "valid"]
    if bad:
        raise SystemExit(f"measure: Hashcash samples not valid: {bad}")
    library_path, _source, _tried = cal.resolve_library_path(library)
    client = cal.EquixBackend(hashx_mode="compiled", library_path=library_path, workers=1,
                              role="client")
    solves, attempts = [], []
    rng = random.Random()
    try:
        client.start()
        for i in range(EQX_WARMUP + EQX_N):
            wall, result, _ctx, _work = cal.equix_sample(client, EQX_EFFORT, rng, EQX_DEADLINE_S,
                                                         fresh=True)
            if result.solution_payload is None or not result.attempts_total:
                raise SystemExit(f"measure: an Equi-X solve failed: {result.outcome}")
            if i >= EQX_WARMUP:
                solves.append(wall)
                attempts.append(result.attempts_total)
        lib = client.lifecycle_summary()
    finally:
        client.close()
    doc = {"schema": SCHEMA, "cpu": cpu, "pass": pass_no, "affinity": affinity,
           "start_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
           "end_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "vdf": {"base_t": BASE_T, "evaluator": "library", "eval_s": evals,
                   "median_eval_s": statistics.median(evals)},
           "hashcash": {"attempts": HC_ATTEMPTS, "batch_size": HC_BATCH,
                        "hashes_per_s": [r["hashes_per_s"] for r in rates]},
           "equix": {"effort": EQX_EFFORT, "hashx_mode": "compiled", "solve_s": solves,
                     "attempts": attempts, "warmup_solves": EQX_WARMUP,
                     "library_so_sha256": lib.get("library_so_sha256"),
                     "library_path": lib.get("library_path")},
           "speeds": {"vdf_squarings_per_s": BASE_T / statistics.median(evals),
                      "hashcash_hashes_per_s": statistics.median(
                          r["hashes_per_s"] for r in rates),
                      "equix_attempts_per_s": sum(attempts) / sum(solves)}}
    with open(out, "w") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")
    return 0


def analyze(out_dir):
    """The drift and spread report (module docstring); (report, exit status). Every cell's
    in-node record must pass every refusal of in_node (in_node.refusal_problems, R1-8: a git
    change, an isolation problem, a host change, no steady warm-up evidence, an unverified
    image, a nonzero exit) and state the same isolation as every other cell (owner decision B4);
    otherwise the verdict is INVALID. R1R-8: the cells must be exactly plan.json's (every pass
    of every planned cpu, nothing else; else INCOMPLETE), every record must have measured its
    own cell (its cpus and label), and all records one HEAD, one image and one host identity
    (in_node.host_identity; else INVALID)."""
    import in_node
    cells, modes, problems = {}, set(), []
    heads, images, hosts = set(), set(), set()
    try:
        with open(os.path.join(out_dir, "plan.json")) as fh:
            plan = json.load(fh)
        planned = {(p, c) for p in range(1, int(plan["passes"]) + 1) for c in plan["cpus"]}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        plan, planned = None, None
        problems.append(f"no readable plan.json ({type(exc).__name__}: {exc})")
    for name in sorted(os.listdir(out_dir)):
        if name.startswith("cell-p") and name.endswith(".json"):
            with open(os.path.join(out_dir, name)) as fh:
                doc = json.load(fh)
            cells[(doc["pass"], doc["cpu"])] = doc["speeds"]
            prov = os.path.join(out_dir, f"in-node-p{doc['pass']}-cpu{doc['cpu']}.json")
            try:
                with open(prov) as fh:
                    prov_doc = json.load(fh)
            except (OSError, ValueError) as exc:
                problems.append(f"pass {doc['pass']} cpu {doc['cpu']}: no in-node record ({exc})")
                continue
            modes.add(in_node.isolation_of(prov_doc))
            problems += [f"pass {doc['pass']} cpu {doc['cpu']}: {p}"
                         for p in in_node.refusal_problems(prov_doc)]
            if prov_doc.get("cpus") != [doc["cpu"]] \
                    or prov_doc.get("label") != f"p{doc['pass']}-cpu{doc['cpu']}":
                problems.append(f"pass {doc['pass']} cpu {doc['cpu']}: its in-node record "
                                f"measured cpus {prov_doc.get('cpus')!r} as "
                                f"{prov_doc.get('label')!r}, not this cell")
            heads.add((prov_doc.get("git_before") or {}).get("head"))
            image = prov_doc.get("image") if isinstance(prov_doc.get("image"), dict) else {}
            images.add((image.get("software_key"), image.get("sif_sha256"),
                        image.get("tree_sha256")))
            hosts.add(in_node.host_identity(prov_doc))
    passes = sorted({p for p, _c in cells})
    cpus = sorted({c for _p, c in cells})
    missing = [(p, c) for p in passes for c in cpus if (p, c) not in cells]
    extra = []
    if planned is not None:              # R1R-8: exactly the plan's cells
        missing = sorted(set(missing) | (planned - set(cells)))
        extra = sorted(set(cells) - planned)
    if len(modes) > 1:
        problems.append(f"the cells used different isolation mechanisms: {sorted(modes)}")
    for name, seen in (("HEADs", heads), ("images", images), ("host identities", hosts)):
        if len(seen) > 1:
            problems.append(f"the cells were measured at different {name}: "
                            f"{sorted(seen, key=str)}")
    report = {"schema": SCHEMA, "drift_bound": DRIFT_BOUND, "passes": passes, "cpus": cpus,
              "missing": missing, "extra": extra, "drift": {}, "spread": {}, "stops": [],
              "isolation_mode": sorted(modes)[0] if len(modes) == 1 else sorted(modes),
              "problems": problems}
    if len(passes) < 2 or missing or extra or plan is None:
        report["verdict"] = "INCOMPLETE"
        return report, 1
    first, last = passes[0], passes[-1]
    for cpu in cpus:
        report["drift"][str(cpu)] = {}
        for q in QUANTITIES:
            drift = cells[(last, cpu)][q] / cells[(first, cpu)][q] - 1.0
            report["drift"][str(cpu)][q] = drift
            if abs(drift) > DRIFT_BOUND:
                report["stops"].append({"cpu": cpu, "quantity": q, "drift": drift})
    for p in passes:
        report["spread"][str(p)] = {}
        for q in QUANTITIES:
            values = [cells[(p, c)][q] for c in cpus]
            med = statistics.median(values)
            report["spread"][str(p)][q] = {"min": min(values), "max": max(values), "median": med,
                                           "spread": (max(values) - min(values)) / med}
    report["verdict"] = "INVALID" if problems else "STOP" if report["stops"] else "PASS"
    return report, 1 if problems or report["stops"] else 0


def write_report(out_dir, report):
    with open(os.path.join(out_dir, "spread_check.json"), "w") as fh:
        json.dump(report, fh, indent=1, sort_keys=True)
        fh.write("\n")
    lines = [f"# Idle per-cpu spread and drift check: {report['verdict']}", "",
             f"Drift bound ±{DRIFT_BOUND:.0%} (STOP above it on any cpu); spread reported.", "",
             f"Isolation (in_node.py): {report.get('isolation_mode')}", ""]
    lines += [f"- PROBLEM: {p}" for p in report.get("problems") or []]
    if report.get("drift"):
        lines += ["| cpu | " + " | ".join(f"drift {q}" for q in QUANTITIES) + " |",
                  "|---|" + "---|" * len(QUANTITIES)]
        for cpu, row in report["drift"].items():
            lines.append(f"| {cpu} | " + " | ".join(f"{row[q]:+.4f}" for q in QUANTITIES) + " |")
        lines += ["", "| pass | " + " | ".join(f"spread {q}" for q in QUANTITIES) + " |",
                  "|---|" + "---|" * len(QUANTITIES)]
        for p, row in report["spread"].items():
            lines.append(f"| {p} | " + " | ".join(f"{row[q]['spread']:.4f}" for q in QUANTITIES)
                         + " |")
    with open(os.path.join(out_dir, "spread_check.md"), "w") as fh:
        fh.write("\n".join(lines) + "\n")


def isolation_args(args):
    """in_node.py's isolation options (owner decision B4); none for the default."""
    if getattr(args, "isolation", "systemd-scope") == "slurm-step":
        return ["--isolation", "slurm-step", "--fabric-image", args.fabric_image]
    return []


def run(args):
    import apptainer_backend as ab
    cpus = ab.parse_cpu_list(args.cpus)
    # the container writes only inside the checkout (its one writable bind): an ignored
    # results directory, as the C11 commands use
    if not os.path.realpath(args.out_dir).startswith(os.path.realpath(REPO_ROOT) + os.sep):
        print(f"FATAL: --out-dir {args.out_dir} must lie inside the checkout {REPO_ROOT}",
              file=sys.stderr)
        return 2
    if args.isolation == "slurm-step" and not args.fabric_image:
        print("FATAL: --isolation slurm-step needs --fabric-image", file=sys.stderr)
        return 2
    os.makedirs(args.out_dir, exist_ok=False)
    in_node = os.path.join(HERE, "in_node.py")
    lib_dir = os.path.dirname(os.path.realpath(args.library))
    record_cpus = args.record_cpus or args.cpus
    with open(os.path.join(args.out_dir, "plan.json"), "w") as fh:
        json.dump({"schema": SCHEMA, "cpus": cpus, "passes": args.passes, "library": args.library,
                   "vdf_n": VDF_N, "hc_n": HC_N, "eqx_n": EQX_N, "eqx_effort": EQX_EFFORT,
                   "base_t": BASE_T, "record_cpus": record_cpus}, fh, indent=1)
    for p in range(1, args.passes + 1):
        for cpu in cpus:
            out = os.path.join(args.out_dir, f"cell-p{p}-cpu{cpu}.json")
            argv = [sys.executable, in_node, "run", "--image-key", "host", "--cpus", str(cpu),
                    "--record-dir", args.out_dir, "--label", f"p{p}-cpu{cpu}",
                    "--images-dir", args.images_dir, "--bind", lib_dir,
                    *isolation_args(args), "--",
                    "python3", os.path.abspath(__file__), "measure", "--cpu", str(cpu),
                    "--pass", str(p), "--out", out, "--library", args.library]
            code = subprocess.run(argv).returncode
            if code != 0:
                print(f"FATAL: idle_spread_check: pass {p} cpu {cpu} exited {code}",
                      file=sys.stderr)
                return 2
    report, code = analyze(args.out_dir)
    write_report(args.out_dir, report)
    print(f"idle spread check: {report['verdict']} ({args.out_dir}/spread_check.md)")
    return code


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("run")
    s.add_argument("--cpus", required=True)
    s.add_argument("--out-dir", required=True)
    s.add_argument("--passes", type=int, default=2)
    s.add_argument("--library", default=os.path.expanduser("~/.local/opt/equix/lib/libequix.so"))
    s.add_argument("--images-dir", default=os.environ.get("APPTAINER_IMAGES",
                                                          os.path.expanduser("~/apptainer-images")))
    s.add_argument("--record-cpus")
    s.add_argument("--isolation", choices=("systemd-scope", "slurm-step"),
                   default="systemd-scope", help="in_node.py's isolation (owner decision B4)")
    s.add_argument("--fabric-image", help="slurm-step: the fakeroot holder's fabric image")
    s = sub.add_parser("measure")
    s.add_argument("--cpu", type=int, required=True)
    s.add_argument("--pass", dest="pass_no", type=int, required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--library", required=True)
    s = sub.add_parser("analyze")
    s.add_argument("--out-dir", required=True)
    args = p.parse_args(argv)
    if args.command == "run":
        if args.passes < 2:
            p.error("--passes must be at least 2 (the drift compares the first and the last)")
        return run(args)
    if args.command == "measure":
        return measure(args.cpu, args.pass_no, args.out, args.library)
    report, code = analyze(args.out_dir)
    write_report(args.out_dir, report)
    print(f"idle spread check: {report['verdict']}")
    return code


if __name__ == "__main__":
    sys.exit(main())
