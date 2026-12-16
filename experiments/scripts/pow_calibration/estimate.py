"""Calibration estimator (plan sections 13.3 and 15).

Computes the exact statistics of section 15 over the valid measured rows of a
hash-rate run's ``raw_samples.csv`` and runs the geometric check: in-process,
single-worker solves (no multiprocessing) on a grid of ``H`` whose median
attempt count is compared with ``exact_geometric_median(target)``.

No observation is ever deleted: invalid rows are counted by reason and stay in
the CSV; the statistics are computed over valid measured rows only.
"""

import argparse
import csv
import hashlib
import json
import os
import pathlib
import random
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

from experiments.scripts.pow_calibration import d1, samples as samples_mod  # noqa: E402
from experiments.scripts.pow_pilot import hashes, manifest as manifest_mod  # noqa: E402
from src.pow.backends.hashcash.backend import (  # noqa: E402
    NONCE_BYTES, exact_geometric_median, target_from_expected_hashes, target_to_hex)

TOOL_VERSION = "pow-calibration-estimate/1"
QUANTILE_METHOD = "statistics.quantiles(n=100, method='inclusive') (Hyndman-Fan type 7)"
BOOTSTRAP_RESAMPLES = 10_000
DEFAULT_GRID = (2 ** 14, 2 ** 16, 2 ** 18)
DEFAULT_N_PER_POINT = 30
P95_MIN_N = 40
R_HASH_ESTIMATOR = "median"
ESTIMATOR_RATIONALE = ("robust to a few slow samples caused by host interference; "
                       "the mean and CV are reported beside it")
# owner decision D1 (E8 follow-up, 2026-10-06): attempts / mean wall time, with its interval
R_HASH_ESTIMATORS = (R_HASH_ESTIMATOR, d1.R_HASH_ESTIMATOR)
GEOMETRIC_HEADER = ("expected_hashes", "target_hex", "solve_index", "attempts", "wall_s")


def _average_ranks(values):
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = rank
        i = j + 1
    return ranks


def spearman_rho(xs, ys):
    """Spearman's rank correlation with average ranks for ties; ``None`` if undefined."""
    if len(xs) != len(ys) or len(xs) < 2:
        return None
    rx, ry = _average_ranks(xs), _average_ranks(ys)
    mx, my = statistics.fmean(rx), statistics.fmean(ry)
    sxx = sum((a - mx) ** 2 for a in rx)
    syy = sum((b - my) ** 2 for b in ry)
    if sxx == 0 or syy == 0:
        return None
    return sum((a - mx) * (b - my) for a, b in zip(rx, ry)) / (sxx * syy) ** 0.5


def bootstrap_median_ci(values, *, seed, resamples=BOOTSTRAP_RESAMPLES):
    """Percentile bootstrap of the median over ``values`` (section 15.2)."""
    if not values:
        return None
    rng = random.Random(seed)
    n = len(values)
    medians = sorted(statistics.median(rng.choices(values, k=n)) for _ in range(resamples))
    low = medians[int(0.025 * (resamples - 1))]
    high = medians[int(round(0.975 * (resamples - 1)))]
    return {"low": low, "high": high, "B": resamples, "seed": seed, "method": "percentile"}


def describe(values, *, bootstrap_seed, order_index=None) -> dict:
    """The estimators of section 15.2 over ``values`` (already filtered to valid rows)."""
    n = len(values)
    out = {"n_measured": n, "mean": None, "std": None, "cv": None, "median": None,
           "p50": None, "p10": None, "p90": None,
           "p95": {"value": None, "insufficient_n": n < P95_MIN_N},
           "min": None, "max": None, "ci_median_95": None,
           "sample_order_stability": None}
    if n == 0:
        return out
    out["mean"] = statistics.fmean(values)
    out["median"] = out["p50"] = statistics.median(values)
    out["min"], out["max"] = min(values), max(values)
    if n >= 2:
        out["std"] = statistics.stdev(values)  # n - 1 denominator
        out["cv"] = out["std"] / out["mean"] if out["mean"] != 0 else None
        q = statistics.quantiles(values, n=100, method="inclusive")
        out["p10"], out["p90"] = q[9], q[89]
        out["p95"]["value"] = q[94]
        index = list(range(n)) if order_index is None else list(order_index)
        split = n // 2  # odd n: the middle row belongs to the second half
        first, second = values[:split], values[split:]
        ratio = None
        if first and second and statistics.median(second) != 0:
            ratio = statistics.median(first) / statistics.median(second)
        out["sample_order_stability"] = {"spearman_rho": spearman_rho(index, values),
                                         "half_median_ratio": ratio}
    out["ci_median_95"] = bootstrap_median_ci(values, seed=bootstrap_seed)
    return out


def summarize_samples(rows, *, bootstrap_seed) -> dict:
    """Populations and counts of section 15.1 plus the estimators of 15.2."""
    warmup = [r for r in rows if r["phase"] == "warmup"]
    measured = [r for r in rows if r["phase"] == "measured"]
    valid = [r for r in measured if r["validity"] == samples_mod.VALID]
    reasons = {reason: 0 for reason in samples_mod.INVALID_REASONS}
    for row in measured:
        if row["validity"] != samples_mod.VALID:
            reason = row["validity"].partition(":")[2]
            if reason not in reasons:
                raise ValueError(f"unknown validity label {row['validity']!r}")
            reasons[reason] += 1
    valid.sort(key=lambda r: r["sample_index"])
    rates = [r["hashes_per_s"] for r in valid]
    stats = describe(rates, bootstrap_seed=bootstrap_seed,
                     order_index=[r["sample_index"] for r in valid])
    ratios = [r["cpu_wall_ratio"] for r in valid]
    warm_rates = [r["hashes_per_s"] for r in warmup if r["hashes_per_s"] is not None]
    stats.update({
        "n_total": len(rows),
        "n_warmup": len(warmup),
        "n_measured_attempted": len(measured),
        "invalid_sample_count": len(measured) - len(valid),
        "invalid_sample_reasons": reasons,
        "infrastructure_anomaly_count": (reasons["cpu_wall_ratio_low"]
                                         + reasons["affinity_mismatch"]),
        "censored_count": 0,  # fixed-attempt probe samples cannot be censored
        "cpu_wall_ratio_median": statistics.median(ratios) if ratios else None,
        "warmup_median": statistics.median(warm_rates) if warm_rates else None,
    })
    return stats


def solve_once(expected_hashes: int):
    """One in-process single-worker solve; returns ``(attempts, wall_s)``."""
    target = target_from_expected_hashes(expected_hashes)
    seed = secrets.token_bytes(32)
    sha256 = hashlib.sha256
    start = time.monotonic()
    nonce = 0
    while True:
        digest = sha256(seed + nonce.to_bytes(NONCE_BYTES, "big")).digest()
        if int.from_bytes(digest, "big") < target:
            return nonce + 1, time.monotonic() - start
        nonce += 1


def geometric_check(grid, n_per_point, csv_path) -> dict:
    """Run the grid, write every solve to ``csv_path`` and return per-point results."""
    points = []
    with open(csv_path, "x", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(GEOMETRIC_HEADER)
        for expected in grid:
            target = target_from_expected_hashes(expected)
            m_star = exact_geometric_median(target)
            attempts = []
            for index in range(n_per_point):
                count, wall = solve_once(expected)
                attempts.append(count)
                writer.writerow([expected, target_to_hex(target), index, count, repr(wall)])
                fh.flush()
            median_attempts = statistics.median(attempts)
            points.append({
                "expected_hashes": expected, "target_hex": target_to_hex(target),
                "m_star": m_star, "n": n_per_point, "median_attempts": median_attempts,
                "median_ratio": median_attempts / m_star,
                "mean_attempts": statistics.fmean(attempts),
                "mean_ratio": statistics.fmean(attempts) / expected,
            })
    return {"grid": list(grid), "n_per_point": n_per_point, "points": points}


def estimate_run(run_dir, *, bootstrap_seed=None, grid=DEFAULT_GRID,
                 n_per_point=DEFAULT_N_PER_POINT, estimator=R_HASH_ESTIMATOR) -> dict:
    if estimator not in R_HASH_ESTIMATORS:
        raise ValueError(f"unknown r_hash estimator {estimator!r}")
    run_dir = pathlib.Path(run_dir)
    probe_manifest = manifest_mod.load_json(run_dir / "probe_manifest.json")
    if probe_manifest.get("status") != "complete":
        raise ValueError("the hash-rate run did not complete; no estimate is produced")
    cpuset = manifest_mod.parse_cpuset(probe_manifest["cpuset"])
    os.sched_setaffinity(0, cpuset)
    if frozenset(os.sched_getaffinity(0)) != cpuset:
        raise RuntimeError("could not apply the probe run's allowed CPU set")
    raw_path = run_dir / "raw_samples.csv"
    rows = samples_mod.read_samples(raw_path)
    seed = secrets.randbits(64) if bootstrap_seed is None else bootstrap_seed
    stats = summarize_samples(rows, bootstrap_seed=seed)
    d1_block = None
    if estimator == d1.R_HASH_ESTIMATOR:
        d1_block = d1.r_hash_statistics([r for r in rows if r["phase"] == "measured"
                                         and r["validity"] == samples_mod.VALID])
    check = geometric_check(grid, n_per_point, run_dir / "geometric_check.csv")
    if frozenset(os.sched_getaffinity(0)) != cpuset:
        raise RuntimeError("allowed CPU set changed during the geometric check")
    estimate = {
        "schema_family": "pow-calibration-estimate", "schema_version": 1,
        "tool_version": TOOL_VERSION, "run_id": probe_manifest["run_id"],
        "stage": "r_hash", "quantity": "hashes_per_s",
        "raw_samples_sha256": hashes.sha256_file(raw_path),
        "bootstrap_seed": seed, "quantile_method": QUANTILE_METHOD,
        "r_hash_estimator": estimator,
        "estimator_rationale": (ESTIMATOR_RATIONALE if d1_block is None
                                else d1.R_HASH_RATIONALE),
        "r_hash_per_s": (d1_block["r_hash_per_s"] if d1_block is not None
                         else None if stats["median"] is None else repr(stats["median"])),
        **stats,
        "geometric_check": check,
        "geometric_check_sha256": hashes.sha256_file(run_dir / "geometric_check.csv"),
    }
    if d1_block is not None:
        estimate["d1"] = d1_block
    manifest_mod.write_json_exclusive(run_dir / "estimate.json", estimate)
    return estimate


def _grid(text):
    try:
        grid = tuple(int(part) for part in text.split(","))
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid grid {text!r}")
    if not grid or min(grid) < 1:
        raise argparse.ArgumentTypeError("grid values must be positive integers")
    return grid


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Estimate r_hash from a hash-rate run.")
    parser.add_argument("run_dir")
    parser.add_argument("--bootstrap-seed", type=int, default=None)
    parser.add_argument("--grid", type=_grid, default=DEFAULT_GRID)
    parser.add_argument("--n-per-point", type=int, default=DEFAULT_N_PER_POINT)
    parser.add_argument("--estimator", choices=R_HASH_ESTIMATORS, default=R_HASH_ESTIMATOR,
                        help="r_hash estimator: the plan's median (default) or the D1 "
                             "attempts / mean wall time (owner decision of 2026-10-06)")
    args = parser.parse_args(argv)
    if args.n_per_point < 1:
        parser.error("--n-per-point must be positive")
    try:
        estimate = estimate_run(args.run_dir, bootstrap_seed=args.bootstrap_seed,
                                grid=args.grid, n_per_point=args.n_per_point,
                                estimator=args.estimator)
    except FileExistsError as exc:
        print(f"[!] refusing to overwrite: {exc}", file=sys.stderr)
        return 3
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    print(json.dumps({"r_hash_per_s": estimate["r_hash_per_s"], "cv": estimate["cv"],
                      "n_measured": estimate["n_measured"],
                      "r_hash_estimator": estimate["r_hash_estimator"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
