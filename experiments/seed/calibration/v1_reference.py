#!/usr/bin/env python3
"""V-1's idle references per measured cpu and T level (owner mandate of 2026-10-30, §9.1, §12;
apptainer plan §10): every measured VDF client cpu's idle eval_duration_s at every T level of
the campaign, measured inside the clients' image (in_node.py), with a linear fit of the idle
eval time against T per cpu.

  v1_reference.py run --cpus LIST --t-levels L0=T0,L1=T1,... --out-dir DIR
                      [--n-l0 20] [--n-high 2] [--seed S] [--images-dir I]
  v1_reference.py collect --out-dir DIR --t-level-record PATH --out RECORD
  v1_reference.py compare --reference RECORD --level L --cpus LIST --eval-s X [X ...]
                          --isolation-mode {systemd-scope,slurm-step} --t T
                          --t-level-record-sha256 S

run: per cpu, two VDF T-series runs of experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py
(the clients' library evaluator, a fresh input per sample, ``--vdf-t-series``), each in its own
container on that cpu alone through in_node.py: L0 with n = N_L0 samples and the levels above
L0 with n = N_HIGH samples each (an L3 sample takes minutes).

collect: the record (SCHEMA): per cpu and level, the samples, their median and mean and the
median's seconds per squaring; per cpu the least-squares fit eval_s = intercept + slope × T over
every sample; the runs' summaries (path, sha256), their git commit and cleanliness, and the
in-node provenance records. Every run's in-node record must pass every refusal of in_node
(in_node.refusal_problems, R1-8), every run must use one image and one host identity
(in_node.host_identity, R1R-8), and the plan's levels must be
the T-level record's (seed_arms.derive_t_levels of seed_arms.read_t_level_record); each
failure is a ``problems`` entry (exit 1).

V-1 (pre-registered at C12): a campaign run's VDF client process is compared with the reference
of its own T level and its own measured cpus: the ratio of the process's median eval_duration_s
to the reference median (for a node on several cpus, the median of its cpus' reference
medians), VOID beyond RATIO_BOUND = 0.05 either way (``compare``). ``compare`` needs the run's
isolation mode, its T and the sha256 of the T-level record it is bound to (R1R-8), and refuses
(VOID) a reference whose ``problems`` list is not empty or whose level is another T or another
T-level record's. The rule
may be applied by the analysis after the campaign; this module is its definition.
"""

import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SEED_LIB = os.path.join(os.path.dirname(HERE), 'lib')
if os.path.isdir(SEED_LIB) and SEED_LIB not in sys.path:
    sys.path.insert(0, SEED_LIB)
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(SEED_LIB)))

SCHEMA = "seed-v1-idle-reference/1"
RATIO_BOUND = 0.05
N_L0, N_HIGH = 20, 2
TOOL = "experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py"


def parse_levels(text):
    """"L0=5000,L1=5218662" -> {"L0": 5000, "L1": 5218662}."""
    levels = {}
    for part in text.split(","):
        name, _, value = part.partition("=")
        if not name or not value.isdigit() or name in levels:
            raise ValueError(f"not a level list: {text!r}")
        levels[name] = int(value)
    if "L0" not in levels:
        raise ValueError("the levels must include L0")
    return levels


def run_ids(cpu):
    return f"v1-cpu{cpu}-l0", f"v1-cpu{cpu}-high"


def isolation_args(args):
    """in_node.py's isolation options (owner decision B4); none for the default."""
    if getattr(args, "isolation", "systemd-scope") == "slurm-step":
        return ["--isolation", "slurm-step", "--fabric-image", args.fabric_image]
    return []


def run(args):
    import apptainer_backend as ab
    if args.isolation == "slurm-step" and not args.fabric_image:
        print("FATAL: --isolation slurm-step needs --fabric-image", file=sys.stderr)
        return 2
    cpus, levels = ab.parse_cpu_list(args.cpus), parse_levels(args.t_levels)
    # the container writes only inside the checkout (its one writable bind): an ignored
    # results directory, as the C11 commands use
    if not os.path.realpath(args.out_dir).startswith(os.path.realpath(REPO_ROOT) + os.sep):
        print(f"FATAL: --out-dir {args.out_dir} must lie inside the checkout {REPO_ROOT}",
              file=sys.stderr)
        return 2
    os.makedirs(args.out_dir, exist_ok=False)
    with open(os.path.join(args.out_dir, "plan.json"), "w") as fh:
        json.dump({"schema": SCHEMA, "cpus": cpus, "t_levels": levels, "n_l0": args.n_l0,
                   "n_high": args.n_high, "seed": args.seed}, fh, indent=1)
    high = ",".join(str(t) for name, t in sorted(levels.items()) if name != "L0")
    for cpu in cpus:
        for run_id, ts, n, warmup in ((run_ids(cpu)[0], str(levels["L0"]), args.n_l0, 2),
                                      (run_ids(cpu)[1], high, args.n_high, 0)):
            if not ts:
                continue
            argv = [sys.executable, os.path.join(HERE, "in_node.py"), "run", "--image-key", "host",
                    "--cpus", str(cpu), "--record-dir", args.out_dir, "--label", run_id,
                    "--images-dir", args.images_dir, *isolation_args(args), "--",
                    "python3", TOOL, "--vdf-t-series", ts, "--core", str(cpu), "--n", str(n),
                    "--warmup", str(warmup), "--vdf-evaluator", "library", "--fresh-inputs",
                    "--seed", str(args.seed), "--run-id", run_id, "--out-dir", args.out_dir]
            code = subprocess.run(argv, cwd=REPO_ROOT).returncode
            if code != 0:
                print(f"FATAL: v1_reference: {run_id} exited {code}", file=sys.stderr)
                return 2
    return 0


def _sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _raw_evals(summary, out_dir):
    """{t: [eval seconds of every verified measured sample]} of a T-series run's raw CSV."""
    import csv
    path = summary["raw_csv"]
    if not os.path.isabs(path):
        path = os.path.join(out_dir, os.path.basename(path))
    out = {}
    with open(path, newline="") as fh:
        for row in csv.DictReader(fh):
            if row.get("phase", "measured") != "measured" or row.get("verified") not in (
                    None, "", "1", "True", "true"):
                continue
            t = int(row.get("t") or row.get("vdf_t") or row.get("work"))
            out.setdefault(t, []).append(float(row["vdf_eval_s"]))
    return out


def fit(points):
    """Least squares eval = intercept + slope × T over [(T, eval)]."""
    n = len(points)
    mt = sum(t for t, _ in points) / n
    me = sum(e for _, e in points) / n
    sxx = sum((t - mt) ** 2 for t, _ in points)
    sxy = sum((t - mt) * (e - me) for t, e in points)
    slope = sxy / sxx
    intercept = me - slope * mt
    ss_res = sum((e - intercept - slope * t) ** 2 for t, e in points)
    ss_tot = sum((e - me) ** 2 for _, e in points)
    return {"n": n, "intercept_s": intercept, "slope_s_per_squaring": slope,
            "r_squared": 1 - ss_res / ss_tot if ss_tot > 0 else None}


def _image_identity(image):
    image = image if isinstance(image, dict) else {}
    return (image.get("software_key"), image.get("sif_sha256"), image.get("tree_sha256"))


def collect(out_dir, t_level_record):
    import in_node
    import seed_arms
    with open(os.path.join(out_dir, "plan.json")) as fh:
        plan = json.load(fh)
    levels, by_t = plan["t_levels"], {t: name for name, t in plan["t_levels"].items()}
    record = {"schema": SCHEMA, "ratio_bound": RATIO_BOUND, "t_levels": levels,
              "t_level_record": {"path": os.path.relpath(t_level_record, REPO_ROOT),
                                 "sha256": _sha256(t_level_record)},
              "evaluator": "library", "image": None, "cpus": {}, "runs": [], "problems": []}
    # MANDATE §9.1: the references are at the campaign's own T levels, the T-level record's
    try:
        derived = seed_arms.derive_t_levels(seed_arms.read_t_level_record(t_level_record))
    except seed_arms.ArmConfigError as exc:
        record["problems"].append(f"the T-level record gives no levels: {exc}")
    else:
        if levels != derived:
            record["problems"].append(f"the plan's levels {levels} are not the T-level "
                                      f"record's {derived}")
    commits, modes, images, hosts = set(), set(), set(), set()
    for cpu in plan["cpus"]:
        samples = {}
        for run_id in run_ids(cpu):
            summary_path = os.path.join(out_dir, f"{run_id}_summary.json")
            prov_path = os.path.join(out_dir, f"in-node-{run_id}.json")
            if not os.path.exists(summary_path):
                if run_id.endswith("-high") and len(levels) == 1:
                    continue
                record["problems"].append(f"cpu {cpu}: {run_id}_summary.json is missing")
                continue
            with open(summary_path) as fh:
                summary = json.load(fh)
            try:
                with open(prov_path) as fh:
                    prov = json.load(fh)
            except (OSError, ValueError) as exc:
                record["problems"].append(f"cpu {cpu}: {run_id}: no in-node record ({exc})")
                continue
            env = summary["environment"]
            commits.add((env["git_commit"], env["git_dirty"]))
            if summary.get("verification_failures"):
                record["problems"].append(f"cpu {cpu}: {run_id} has verification failures")
            if env["affinity_after_pin"] != [cpu] or prov["cpus"] != [cpu] \
                    or prov["exit_code"] != 0 or prov["git_changed"]:
                record["problems"].append(f"cpu {cpu}: {run_id} did not run alone on its cpu "
                                          f"at one clean commit")
            # owner decision B4: the stated isolation, valid with its evidence, one per record;
            # R1-8: every other refusal of in_node too (in_node.refusal_problems)
            modes.add(in_node.isolation_of(prov))
            for problem in in_node.refusal_problems(prov):
                record["problems"].append(f"cpu {cpu}: {run_id}: {problem}")
            images.add(_image_identity(prov.get("image")))
            hosts.add(in_node.host_identity(prov))      # R1R-8: one host state
            record["image"] = record["image"] or prov["image"]
            record["runs"].append({"cpu": cpu, "run_id": run_id,
                                   "summary": os.path.relpath(summary_path, REPO_ROOT),
                                   "summary_sha256": _sha256(summary_path),
                                   "in_node": os.path.relpath(prov_path, REPO_ROOT),
                                   "in_node_sha256": _sha256(prov_path),
                                   "host_freq_khz_start": prov["host_env_start"]["cpu_freq_khz"],
                                   "host_freq_khz_end": prov["host_env_end"]["cpu_freq_khz"]})
            for t, xs in _raw_evals(summary, out_dir).items():
                samples.setdefault(t, []).extend(xs)
        entry = record["cpus"][str(cpu)] = {"levels": {}}
        for t, xs in sorted(samples.items()):
            name = by_t.get(t)
            if name is None:
                record["problems"].append(f"cpu {cpu}: T={t} is not a level")
                continue
            med = statistics.median(xs)
            entry["levels"][name] = {"t": t, "n": len(xs), "eval_s": xs, "median_eval_s": med,
                                     "mean_eval_s": statistics.fmean(xs),
                                     "median_s_per_squaring": med / t}
        missing = sorted(set(levels) - set(entry["levels"]))
        if missing:
            record["problems"].append(f"cpu {cpu}: no samples at {missing}")
        points = [(t, x) for t, xs in samples.items() for x in xs]
        entry["fit"] = fit(points) if len({t for t, _ in points}) >= 2 else None
    if len(modes) > 1:
        record["problems"].append(f"the runs used different isolation mechanisms: {sorted(modes)}")
    if len(images) > 1:
        record["problems"].append(f"the runs used different images: {sorted(images, key=str)}")
    if len(hosts) > 1:
        record["problems"].append(f"the runs were measured at different host identities: "
                                  f"{sorted(hosts, key=str)}")
    if modes == {"slurm-step"}:          # stored as decision 2 stores host_cpufreq: when set
        record["isolation_mode"] = "slurm-step"
    record["git"] = [{"commit": c, "dirty": d} for c, d in sorted(commits)]
    if len(commits) != 1 or any(d for _c, d in commits):
        record["problems"].append(f"the runs were not made at one clean commit: {sorted(commits)}")
    return record


def compare(reference, level, cpus, eval_s, *, isolation_mode, t, t_level_sha256):
    """V-1 for one VDF client process: its median eval against the reference median of its
    level over its cpus (the median of the cpus' medians); VOID beyond RATIO_BOUND. A reference
    with problems (or without its problems list) is refused: VOID (reference_problems). The
    run's ``isolation_mode`` is required (owner decision B4, R1-8): a reference measured under
    another isolation mechanism is VOID (isolation_mismatch); a reference without the key is
    systemd-scope. R1R-8: ``t`` (the run's T) must be the reference's T of ``level`` and
    ``t_level_sha256`` (the T-level record the run is bound to) the reference's, else VOID
    (t_level_mismatch)."""
    problems = reference.get("problems")
    if not isinstance(problems, list) or problems:
        return {"level": level, "cpus": sorted(cpus), "verdict": "VOID",
                "reference_problems": problems if isinstance(problems, list)
                else ["the reference has no problems list (not a collect record)"],
                "bound": RATIO_BOUND}
    if isolation_mode not in ("systemd-scope", "slurm-step"):
        raise ValueError(f"isolation_mode {isolation_mode!r} is not systemd-scope or slurm-step")
    ref_mode = reference.get("isolation_mode", "systemd-scope")
    if isolation_mode != ref_mode:
        return {"level": level, "cpus": sorted(cpus), "verdict": "VOID",
                "isolation_mismatch": {"reference": ref_mode, "run": isolation_mode},
                "bound": RATIO_BOUND}
    want_t = (reference.get("t_levels") or {}).get(level)
    want_sha = (reference.get("t_level_record") or {}).get("sha256")
    if want_t != t or want_sha != t_level_sha256:
        return {"level": level, "cpus": sorted(cpus), "verdict": "VOID",
                "t_level_mismatch": {"reference_t": want_t, "run_t": t,
                                     "reference_t_level_sha256": want_sha,
                                     "run_t_level_sha256": t_level_sha256},
                "bound": RATIO_BOUND}
    refs = [reference["cpus"][str(c)]["levels"][level]["median_eval_s"] for c in cpus]
    ref = statistics.median(refs)
    observed = statistics.median(eval_s)
    ratio = observed / ref
    return {"level": level, "cpus": sorted(cpus), "reference_median_s": ref,
            "observed_median_s": observed, "ratio": ratio, "bound": RATIO_BOUND,
            "verdict": "VOID" if abs(ratio - 1) > RATIO_BOUND else "VALID"}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("run")
    s.add_argument("--cpus", required=True)
    s.add_argument("--t-levels", required=True)
    s.add_argument("--out-dir", required=True)
    s.add_argument("--n-l0", type=int, default=N_L0)
    s.add_argument("--n-high", type=int, default=N_HIGH)
    s.add_argument("--seed", type=int, default=1101)
    s.add_argument("--images-dir", default=os.environ.get("APPTAINER_IMAGES",
                                                          os.path.expanduser("~/apptainer-images")))
    s.add_argument("--isolation", choices=("systemd-scope", "slurm-step"),
                   default="systemd-scope", help="in_node.py's isolation (owner decision B4)")
    s.add_argument("--fabric-image", help="slurm-step: the fakeroot holder's fabric image")
    s = sub.add_parser("collect")
    s.add_argument("--out-dir", required=True)
    s.add_argument("--t-level-record", required=True)
    s.add_argument("--out", required=True)
    s = sub.add_parser("compare")
    s.add_argument("--reference", required=True)
    s.add_argument("--level", required=True)
    s.add_argument("--cpus", required=True)
    s.add_argument("--eval-s", type=float, nargs="+", required=True)
    s.add_argument("--isolation-mode", choices=("systemd-scope", "slurm-step"), required=True,
                   help="the run's isolation_mode: a reference of another one is VOID")
    s.add_argument("--t", type=int, required=True, help="the run's T at --level (R1R-8)")
    s.add_argument("--t-level-record-sha256", required=True,
                   help="the sha256 of the T-level record the run is bound to (R1R-8)")
    args = p.parse_args(argv)
    if args.command == "run":
        return run(args)
    if args.command == "collect":
        record = collect(args.out_dir, args.t_level_record)
        with open(args.out, "x") as fh:
            json.dump(record, fh, indent=1, sort_keys=True)
            fh.write("\n")
        for problem in record["problems"]:
            print(f"PROBLEM: {problem}", file=sys.stderr)
        return 1 if record["problems"] else 0
    import apptainer_backend as ab
    with open(args.reference) as fh:
        reference = json.load(fh)
    result = compare(reference, args.level, ab.parse_cpu_list(args.cpus), args.eval_s,
                     isolation_mode=args.isolation_mode, t=args.t,
                     t_level_sha256=args.t_level_record_sha256)
    print(json.dumps(result, indent=1, sort_keys=True))
    return 0 if result["verdict"] == "VALID" else 1


if __name__ == "__main__":
    sys.exit(main())
