#!/usr/bin/env python3
"""E8 equal-time Equi-X calibration: the D1 VDF reference and the frozen record (plan E8).

Owner decisions applied (E8):

* D1 (generic OPEN DECISION 25.1): equal time. The target is the MEAN client VDF evaluation
  time at the campaign's base T (seed_arms.T_LEVEL_L0_T: 10,000 since owner decision 1 of
  2026-11-10, 5000 before; the sequential evaluation only: no proof, network or server
  verification), and the Equi-X cost is the MEAN client solve time per challenge with one
  worker (from the challenge to a solution that passes the effort check and
  ``equix_verify``), both on one pinned core of the host. ``calibrate_pow_vs_vdf.py
  --fresh-inputs --warmup K`` measures both.
* D3 (31.8): E is an integer. Until 2026-11-10 the E whose measured mean solve time was
  nearest the target, accepted only when ``|mean_E - target| / target <= 5 %``.
* C6 (owner decisions 3 and 4 and D2, 2026-11-10), what ``promote`` applies now:
  - primary estimator (decision 3): the count-normalized ratio, wall time per attempt times
    the expected attempts, ``(sum t / sum a) / p_E`` over the measured, verified rows of E
    (``equix_attempts``), with its delta-method standard error (residuals ``t - R a``);
  - acceptance (decision 4): the 95 % interval of its deviation from the reference's VDF eval
    mean (delta method, both standard errors) lies entirely inside +-5 %, in the candidates
    and in the validation run, which may be one and the same interleaved run;
  - the time model: ``r_sol_per_s`` from the weighted least-squares fit, and
    ``solve_overhead_s`` set so that the model maps W = base_t to the chosen E exactly
    (``base_t * c_vdf - E / r_sol``); the fit's all-inside-the-95-%-interval test is recorded
    as information, and the model's relative error (predicted / measured mean - 1) at every
    fit point is reported against 5 % (MODEL_ERROR_BOUND).
* L0 (owner decision of 2026-11-10, after job 592): the arms are time-matched at the
  campaign's starting point only (W = base_t, the chosen E); above it the comparison is each
  arm's speedup relative to k = 1, so the model error is reported, never a refusal, and the
  record says that it is time-matched at W = base_t only (``equal_time.time_matched``).

Subcommands, read-only on their inputs and exclusive on their outputs:

``vdf-reference``  The D1 reference from a run's VDF arm: a VDF-only run (``--efforts ""``)
    or, since C5 (owner decision D1 (a), 2026-11-10), the VDF arm of an interleaved run (the
    VDF and Equi-X samples in one shuffled schedule); the target statistics recomputed from
    the run's measured, verified VDF raw rows only, and
    ``c_vdf_s_per_squaring = target / T`` as a decimal string. ``pow_equix_probe.py
    --vdf-reference`` takes c_vdf from it.
``analyze``  Per-effort means, their deviation from the target with 95 % intervals, the E
    nearest the target, and the validation sample size for a requested interval half-width.
    Prints JSON; writes nothing.
``fit``  The time model of owner decision C, ``expected_time(E) = solve_overhead_s +
    E / r_sol_per_s``: a weighted least-squares fit over the mean solve time at every
    effort the runs measured (fresh-challenge runs; pooled per effort), with every residual
    and whether the model lies inside each measured mean's 95 % interval.
``promote``  The frozen experimental record: a new ``calibration_id``, ``experimental``
    true and ``label = "frozen experimental calibration"``. It is built from a
    calibration-grade probe record that used the reference, plus the equal-time runs
    (candidates and validation) and the time-model runs (``--fit-run``); the record's
    ``r_sol_per_s`` and ``solve_overhead_s`` are the fitted ones. Its ``effort_check`` is the
    fresh-challenge test of ``effort_check.py`` (``--effort-check``), or the probe's own when
    that is a fresh-challenge test too (owner decision on 31.35).
    - The probe record is never edited. Every input file is copied next to the record,
      never overwritten, and cited by repository-relative path and sha256.
    - It refuses, before creating anything, any of:
      - a run with a verification failure, an unsolved sample or a dirty tree;
      - runs on different cores or libraries, or on commits whose measuring code differs;
      - a negative anchored overhead, or an anchored model whose relative error at a fit
        point exceeds 5 % (C6);
      - an effort check that replays a fixed stream, misses its budget or fails 23.2's bound;
      - a chosen E whose count-normalized deviation's 95 % interval is not inside +-5 % in
        the candidates or the validation run (C6, owner decisions 3 and 4);
      - a record whose own mapping does not give the chosen E at W = T.

Owner decision D (2026-11-05, IN_NODE_PROVENANCE): the measuring tools store the in-node record
in_node.py exported (SEED_IN_NODE_RECORD). ``vdf-reference`` and ``promote`` check every one
their inputs name (in_node.provenance_problems: every refusal of in_node, and the label,
command and cpus are the run's; effort_check's as an untimed record), copy it beside the output
and pin it (``source.in_node_record``; ``measurement.in_node_records``: the file name, sha256,
source path, tool, run id and cpus). ``promote --host-class target`` refuses an input that names
none; validate_record re-checks the D1 VDF reference's.
"""

import argparse
import csv
import decimal
import hashlib
import json
import math
import os
import pathlib
import shutil
import statistics
import subprocess
import sys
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
_HERE = str(pathlib.Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from calibrate_pow_vs_vdf import describe, t_quantile  # noqa: E402  (sibling tool)
if str(_REPO_ROOT / "experiments" / "seed" / "lib") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "experiments" / "seed" / "lib"))
import cpu_topology  # noqa: E402  (O-11: a record names the topology it was measured on)
import seed_arms  # noqa: E402  (F-02: and the host it was made on)
if str(_REPO_ROOT / "experiments" / "seed" / "calibration") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "experiments" / "seed" / "calibration"))
from src.pow.backends import (  # noqa: E402
    ArchiveWriteRefused, frozen_registry_path, refuse_archive_write)
from src.pow.backends.equix import mapping  # noqa: E402
from src.pow.backends.equix.backend import EquixBackend, NAME as EQUIX_NAME  # noqa: E402
from src.pow.calibration import (  # noqa: E402
    CalibrationError, canonical_json, load_calibration, read_frozen_registry, verify_integrity)

TOOL_VERSION = "pow-equix-e8-record/1"
REFERENCE_SCHEMA = {"schema_family": "pow-equix-vdf-reference", "schema_version": 1}
FROZEN_LABEL = "frozen experimental calibration"
DEVIATION_BOUND = 0.05            # D3 (the raw-mean point bound; information since C6)
ACCEPTANCE_BOUND = 0.05           # C6, owner decision 4: the deviation's 95 % CI inside +-5 %
MODEL_ERROR_BOUND = 0.05          # C6, owner D2: the anchored model's error at every fit point
# C2 (2026-11-10): the campaign's base T (T-level L0, owner decision 1: 10,000), not the
# server's default DEFAULT_INITIAL_BASE_T: every run a reference or record is made from
CAMPAIGN_BASE_T = seed_arms.T_LEVEL_L0_T
Z95 = 1.959963984540054
STATS_TOLERANCE_S = 1e-8          # summaries hold full-precision floats; raw rows 9 decimals
CANONICAL_PARAMS = _REPO_ROOT / "data" / "vdf_params.txt"
# C3 (2026-11-10): the texts name the campaign's base T; they are written into new references
# and records only (nothing compares them), so the old records keep theirs
D1_POLICY = ("owner decision D1 (generic OPEN DECISION 25.1): equal time; the target is the "
             f"MEAN client VDF evaluation time at T = {CAMPAIGN_BASE_T} (the sequential "
             "evaluation only: no proof generation, network or server verification), measured "
             "on one pinned core of this host; c_vdf_s_per_squaring = target / T")
OWNER_DECISIONS = {
    "D1": ("25.1 c_vdf policy: equal time. Target = MEAN client VDF evaluation time at "
           f"T={CAMPAIGN_BASE_T} (sequential evaluation only; not proof generation, network "
           "or server verification), one pinned core. Equi-X side = MEAN client solve time per "
           "challenge, one worker on the same core, from the challenge to a solution "
           "passing equix_verify and the effort check (not network, not server "
           "verification)."),
    "D2": ("31.35 effort-check rule: exactly Tor hspow v1 (Equi-X + Blake2b): R = "
           "ntohl(blake2b_32(challenge || S)), valid iff R * E <= UINT32_MAX (64-bit), "
           "effort test before equix_verify, both must pass."),
    "C6": ("owner decisions 3 and 4 and D2 (2026-11-10): the chosen integer E is accepted "
           "when the 95 % CI of its count-normalized deviation ((sum t / sum attempts) / p_E "
           "against the VDF reference's eval mean, delta method) lies inside +-5 % in the "
           "candidates and the validation run (one interleaved run may be both); the time "
           "model's r_sol is the weighted least-squares fit's and its overhead is set so the "
           "model maps W = base_t to the chosen E; its relative error at every fit point "
           "is reported against 5 % (owner decision L0). D3's nearest raw mean, its point bound and the half-width "
           "rule are information only."),
    "L0": ("owner decision of 2026-11-10 (after job 592): the arms are time-matched at the "
           "campaign's starting point only, W = base_t (T = 10,000) with the chosen E; above "
           "it the comparison metric is each arm's speedup relative to k = 1, so equal times "
           "are not required there. The time model's error at the fit points (and at the "
           "campaign levels) is reported, not a refusal, and does not affect the parallelism "
           "comparison."),
    "D3": ("31.8 granularity: E is an integer; the E whose measured mean is nearest the "
           "target, accepted only if |mean_E - target| / target <= 5 %."),
    "D4": ("frozen records: a FROZEN.md registry by sha256 (docs/POW/equix/calibration-2026-10/FROZEN.md); the "
           "loader refuses unlisted records unless the explicit test flag is given; each "
           "record states its host class."),
}


class Refused(RuntimeError):
    """A refusal: exit 2, nothing written."""


# --- helpers -------------------------------------------------------------------------

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as exc:
        raise Refused(f"{path}: {exc}") from exc


def repo_relative(path):
    """Repository-relative POSIX path inside the checkout, else the absolute path."""
    p = pathlib.Path(os.path.abspath(path))
    try:
        return p.relative_to(_REPO_ROOT).as_posix()
    except ValueError:
        return str(p)


def measured_values(raw_csv, arm, point, column):
    """``column`` of the measured rows of one (arm, point) that passed verification."""
    with open(raw_csv, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    return [float(r[column]) for r in rows
            if r["arm"] == arm and int(r["point"]) == point
            and r.get("phase", "measured") == "measured" and r["verified"] == "true"]


def deviation_block(stats, target):
    """Deviation of a point's mean from the target, with two 95 % intervals: the target taken
    as fixed (Student t on the point's mean) and both means uncertain (delta method)."""
    mean, sem = stats["mean"], stats["sem"]
    dev = (mean - target["mean"]) / target["mean"]
    block = {"deviation": dev, "abs_deviation": abs(dev),
             "within_bound": abs(dev) <= DEVIATION_BOUND, "bound": DEVIATION_BOUND}
    if stats["ci95_mean"] is not None:
        lo, hi = stats["ci95_mean"]
        block["ci95_target_fixed"] = [(lo - target["mean"]) / target["mean"],
                                      (hi - target["mean"]) / target["mean"]]
        block["ci95_half_width_rel_target"] = (hi - lo) / 2 / target["mean"]
        ratio = mean / target["mean"]
        se = ratio * math.sqrt((sem / mean) ** 2 + (target["sem"] / target["mean"]) ** 2)
        block["ci95_delta"] = [ratio - Z95 * se - 1, ratio + Z95 * se - 1]
    return block


def equix_samples(raw_csv, effort):
    """C6: (wall time, attempts) of the measured, verified Equi-X rows of one effort; Refused
    when a row carries no ``equix_attempts``."""
    with open(raw_csv, newline="", encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh)
                if r["arm"] == "equix" and int(r["point"]) == effort
                and r.get("phase", "measured") == "measured" and r["verified"] == "true"]
    try:
        return [float(r["value_s"]) for r in rows], [int(r["equix_attempts"]) for r in rows]
    except (KeyError, TypeError, ValueError) as exc:
        raise Refused(f"{raw_csv}: E={effort} rows without equix_attempts ({exc!r}): the "
                      "count-normalized estimator needs them") from exc


def count_normalized(raw_csv, effort):
    """C6, owner decision 3 (primary estimator): the mean solve time at E as wall time per
    attempt x expected attempts, ``(sum t / sum a) / p_E``, with its delta-method standard
    error from the residuals ``t - R a``."""
    t, a = equix_samples(raw_csv, effort)
    n = len(t)
    if n < 2 or not sum(a):
        raise Refused(f"{raw_csv}: E={effort} has {n} measured rows; the estimator needs two")
    expected = float(1 / mapping.p_effort(effort))
    mt, ma = statistics.fmean(t), statistics.fmean(a)
    per_attempt = mt / ma
    residuals = [ti - per_attempt * ai for ti, ai in zip(t, a)]
    se = math.sqrt(sum(r * r for r in residuals) / (n - 1) / n) / ma
    return {"estimator": "count-normalized ratio: (sum wall / sum attempts) x 1/p_E "
                         "(owner decision 3)",
            "n": n, "mean_attempts": ma, "expected_attempts": expected,
            "per_attempt_s": per_attempt, "mean_s": per_attempt * expected,
            "se_s": se * expected}


def acceptance_block(estimate, target):
    """C6, owner decision 4: the estimate's deviation from the target mean and its 95 %
    interval (delta method with both standard errors); PASS when the interval lies inside
    +-ACCEPTANCE_BOUND, FAIL when it lies outside, else UNCERTAIN."""
    ratio = estimate["mean_s"] / target["mean"]
    rel = math.sqrt((estimate["se_s"] / estimate["mean_s"]) ** 2
                    + (target["sem"] / target["mean"]) ** 2)
    lo, hi = ratio * (1 - Z95 * rel) - 1, ratio * (1 + Z95 * rel) - 1
    if -ACCEPTANCE_BOUND <= lo and hi <= ACCEPTANCE_BOUND:
        verdict = "PASS"
    elif hi < -ACCEPTANCE_BOUND or lo > ACCEPTANCE_BOUND:
        verdict = "FAIL"
    else:
        verdict = "UNCERTAIN"
    return dict(estimate, target_mean_s=target["mean"], target_sem_s=target["sem"],
                deviation=ratio - 1, ci95_deviation=[lo, hi], bound=ACCEPTANCE_BOUND,
                verdict=verdict, accepted=verdict == "PASS",
                rule="95 % CI of the deviation inside +-5 % (owner decision 4)")


def required_n(stats, target, half_width_rel):
    """Samples for a 95 % interval half-width of ``half_width_rel`` x target at the observed
    standard deviation (normal approximation, then checked with the t quantile)."""
    sd = stats["stddev"]
    n = max(2, math.ceil((Z95 * sd / (half_width_rel * target["mean"])) ** 2))
    while t_quantile(0.975, n - 1) * sd / math.sqrt(n) > half_width_rel * target["mean"]:
        n += 1
    return n


def dec(value, places):
    """A decimal string accepted by the ``mapping`` grammar (no sign, no exponent)."""
    text = f"{float(value):.{places}f}".rstrip("0").rstrip(".")
    return text or "0"


# --- the time model (owner decision C) ---------------------------------------------------

def _gammainc_upper_reg(a, x):
    """Regularized upper incomplete gamma Q(a, x): series below a + 1, else a continued fraction."""
    if x <= 0:
        return 1.0
    gln = math.lgamma(a)
    if x < a + 1.0:
        term = total = 1.0 / a
        ap = a
        for _ in range(10000):
            ap += 1.0
            term *= x / ap
            total += term
            if abs(term) < abs(total) * 1e-15:
                break
        return 1.0 - total * math.exp(-x + a * math.log(x) - gln)
    tiny = 1e-300
    b, c = x + 1.0 - a, 1.0 / tiny
    d = 1.0 / b
    h = d
    for i in range(1, 10000):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        d = 1.0 / (d if abs(d) > tiny else tiny)
        c = b + an / c
        c = c if abs(c) > tiny else tiny
        h *= d * c
        if abs(d * c - 1.0) < 1e-15:
            break
    return math.exp(-x + a * math.log(x) - gln) * h


def chi2_sf(x, dof):
    """P(chi-square with ``dof`` degrees of freedom > x)."""
    return _gammainc_upper_reg(dof / 2.0, x / 2.0)


def time_model_points(runs, *, pooled=True):
    """The measured mean solve time per effort: pooled over every run that measured it (the
    measured mean at that effort), or one point per (run, effort)."""
    groups = {}
    for run in runs:
        for effort in run["summary"]["config"]["efforts"]:
            values = measured_values(run["raw"], "equix", effort, "value_s")
            key = effort if pooled else (effort, run["summary"]["run_id"])
            group = groups.setdefault(key, {"effort": effort, "runs": [], "values": []})
            group["runs"].append(run["summary"]["run_id"])
            group["values"] += values
    points = []
    for _, group in sorted(groups.items(), key=lambda kv: (kv[1]["effort"], kv[1]["runs"])):
        stats = describe(group["values"])
        if stats["n"] < 2:
            continue
        points.append({"effort": group["effort"], "runs": group["runs"],
                       "run_id": "+".join(group["runs"]), "n": stats["n"],
                       "mean_s": stats["mean"], "sd_s": stats["stddev"], "sem_s": stats["sem"],
                       "ci95_mean_s": stats["ci95_mean"]})
    return points


def fit_time_model(points):
    """Weighted least squares of ``mean_s = overhead_s + effort / r_sol`` (weights 1/sem^2),
    with the residual of every point and whether the model lies inside its 95 % interval."""
    if len({p["effort"] for p in points}) < 2:
        raise Refused("the time model needs measured means at two or more efforts")
    w = [1.0 / p["sem_s"] ** 2 for p in points]
    sw = sum(w)
    sx = sum(wi * p["effort"] for wi, p in zip(w, points))
    sy = sum(wi * p["mean_s"] for wi, p in zip(w, points))
    sxx = sum(wi * p["effort"] ** 2 for wi, p in zip(w, points))
    sxy = sum(wi * p["effort"] * p["mean_s"] for wi, p in zip(w, points))
    det = sw * sxx - sx * sx
    overhead = (sxx * sy - sx * sxy) / det
    tau = (sw * sxy - sx * sy) / det
    residuals = []
    for p in points:
        predicted = overhead + tau * p["effort"]
        low, high = p["ci95_mean_s"]
        residuals.append(dict(p, predicted_s=predicted, residual_s=p["mean_s"] - predicted,
                              z=(p["mean_s"] - predicted) / p["sem_s"],
                              inside_ci95=low <= predicted <= high))
    chi2 = sum(r["z"] ** 2 for r in residuals)
    dof = len(points) - 2
    return {"model": "expected_time(E) = solve_overhead_s + E / r_sol_per_s",
            "method": "weighted least squares over the measured means, weights 1/sem^2",
            "overhead_s": overhead, "overhead_se_s": math.sqrt(sxx / det),
            "tau_s_per_effort": tau, "tau_se_s_per_effort": math.sqrt(sw / det),
            "cov_overhead_tau": -sx / det, "r_sol_per_s": 1.0 / tau,
            "r_sol_se_per_s": math.sqrt(sw / det) / tau ** 2,
            "chi2": chi2, "dof": dof, "chi2_p": chi2_sf(chi2, dof) if dof > 0 else None,
            "n_points": len(points), "all_inside_ci95": all(r["inside_ci95"] for r in residuals),
            "points": residuals}


def model_efforts(reference, overhead_s, r_sol_per_s, works=None):
    """E(W) of the fitted model with the record's decimal strings (D3 rounding, at least 1),
    at W = base_t x (1, 10, 100, 1000) of the reference (C3; 5000 ... 5,000,000 before)."""
    if works is None:
        works = tuple(reference["base_t"] * m for m in (1, 10, 100, 1000))
    c_vdf, o, r = (Fraction(reference["c_vdf_s_per_squaring"]), Fraction(overhead_s),
                   Fraction(r_sol_per_s))
    return {str(w): max(1, mapping.round_half_up(max((w * c_vdf - o) * r, Fraction(0))))
            for w in works}


def anchored_overhead(base_t, c_vdf, chosen, r_sol_per_s):
    """C6 (owner D2): the overhead that makes the model map W = base_t to ``chosen`` exactly,
    ``base_t * c_vdf - chosen / r_sol`` (exact arithmetic on the record's decimal strings)."""
    return Fraction(base_t) * Fraction(c_vdf) - Fraction(chosen) / Fraction(r_sol_per_s)


def model_errors(points, overhead_s, r_sol_per_s):
    """C6: the model's relative error, predicted / measured mean - 1, at every fit point."""
    o, r = float(Fraction(overhead_s)), float(Fraction(r_sol_per_s))
    rows = []
    for p in points:
        predicted = o + p["effort"] / r
        rows.append({"effort": p["effort"], "n": p["n"], "runs": p["runs"],
                     "measured_mean_s": p["mean_s"], "predicted_s": predicted,
                     "relative_error": predicted / p["mean_s"] - 1,
                     "within_bound": abs(predicted / p["mean_s"] - 1) <= MODEL_ERROR_BOUND})
    return rows


def unique_runs(runs):
    """One entry per run summary (C6: one interleaved run may serve two roles)."""
    seen, out = set(), []
    for run in runs:
        key = pathlib.Path(run["path"]).resolve()
        if key not in seen:
            seen.add(key)
            out.append(run)
    return out


EFFORT_CHECK_SCHEMA = "pow-equix-effort-check/1"
FRESH_STREAM_PREFIX = "fresh challenge id per trial"


def _resolve_recorded(path):
    """A path as the probe records it: repository-relative, ``<HOME>/...`` or absolute."""
    if path.startswith("<HOME>/"):
        return pathlib.Path(os.path.expanduser("~")) / path[len("<HOME>/"):]
    p = pathlib.Path(path)
    return p if p.is_absolute() else _REPO_ROOT / p


def effort_results_problems(results, where):
    """Owner decision on 31.35: every measured grid value is a fresh-challenge test at its full
    plan 23.2 budget and passes the 23.2 bound."""
    measured = {k: v for k, v in results.items() if isinstance(v, dict) and v.get("measured", True)
                and "trials" in v}
    problems = []
    if not measured:
        problems.append(f"{where}: no measured grid value")
    stale = sorted(k for k, v in measured.items()
                   if not str(v.get("stream", "")).startswith(FRESH_STREAM_PREFIX))
    if stale:
        problems.append(f"{where}: {stale} replay a fixed stream (owner decision on 31.35: a "
                        "fresh challenge id per trial)")
    failed = sorted(k for k, v in measured.items() if not (v.get("pass") and v.get("budget_full")))
    if failed:
        problems.append(f"{where}: {failed} fail the 23.2 bound or miss the full budget")
    return problems


def effort_check_problems(doc, library, mode):
    problems = []
    if doc.get("schema") != EFFORT_CHECK_SCHEMA:
        problems.append(f"--effort-check is not a {EFFORT_CHECK_SCHEMA} result")
        return problems
    problems += effort_results_problems(doc.get("results") or {}, "--effort-check")
    if doc.get("dirty_tree") is not False:
        problems.append("--effort-check was measured from a dirty tree")
    if (doc.get("library") or {}).get("so_sha256") != library:
        problems.append("--effort-check used another libequix.so")
    if doc.get("hashx_mode") != mode:
        problems.append("--effort-check used another HashX mode")
    csv_ref = doc.get("csv") or {}
    csv_path = _resolve_recorded(csv_ref.get("path", ""))
    if not csv_path.is_file() or sha256_file(csv_path) != csv_ref.get("sha256"):
        problems.append(f"--effort-check CSV {csv_path} is missing or not the one it cites")
    return problems


# Files whose content decides what a calibrate run or the probe measured: runs from two
# commits are comparable only when none of them differs between the commits.
MEASURING_CODE = ("experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py",
                  "experiments/scripts/pow_equix/pow_equix_probe.py", "src/pow/backends/base.py",
                  "src/pow/backends/equix", "src/vdf/wesolowski_library.py",
                  "src/vdf_selector/crypto_utils.py", "src/vdf_selector/constants.py",
                  "data/vdf_params.txt")


def measuring_code_changes(commit_a, commit_b):
    """The measuring-code paths that differ between two commits (``[]`` when identical)."""
    if commit_a == commit_b:
        return []
    out = subprocess.run(["git", "diff", "--name-only", commit_a, commit_b, "--", *MEASURING_CODE],
                         cwd=_REPO_ROOT, capture_output=True, text=True, check=False)
    if out.returncode != 0:
        return [f"git diff {commit_a} {commit_b} failed: {out.stderr.strip()}"]
    return out.stdout.split()


def fit(args):
    reference = load_reference(args.vdf_reference)
    runs = [load_run(p) for p in args.run]
    problems = [f"{r['summary']['run_id']}: {p}" for r in runs for p in run_problems(r)]
    if problems:
        raise Refused("; ".join(problems))
    model = fit_time_model(time_model_points(runs))
    per_run = fit_time_model(time_model_points(runs, pooled=False))
    strings = {"r_sol_per_s": dec(model["r_sol_per_s"], 6),
               "solve_overhead_s": dec(model["overhead_s"], 9)}
    doc = dict(model, record_strings=strings,
               efforts=model_efforts(reference, strings["solve_overhead_s"], strings["r_sol_per_s"]),
               per_run_view={k: per_run[k] for k in ("chi2", "dof", "chi2_p", "all_inside_ci95",
                                                     "points")},
               target={"mean_s": reference["target_mean_s"], "base_t": reference["base_t"],
                       "c_vdf_s_per_squaring": reference["c_vdf_s_per_squaring"]},
               runs={r["summary"]["run_id"]: {"summary": repo_relative(r["path"]),
                                              "summary_sha256": sha256_file(r["path"]),
                                              "git_commit": r["summary"]["environment"]["git_commit"]}
                     for r in runs})
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if args.out:
        refuse_archive_write(args.out)
        with open(args.out, "x", encoding="utf-8") as fh:
            fh.write(text)
    print(text, end="")
    return 0


# --- the D1 reference ----------------------------------------------------------------

def load_run(summary_path):
    """A calibrate_pow_vs_vdf.py run: its summary, raw CSV and recomputed statistics."""
    summary = load_json(summary_path)
    if summary.get("schema") != "pow-vs-vdf-calibration/v1":
        raise Refused(f"{summary_path}: not a calibrate_pow_vs_vdf.py summary")
    raw = pathlib.Path(summary["raw_csv"])
    if not raw.is_absolute():
        raw = pathlib.Path(summary_path).resolve().parent / raw.name
    if not raw.is_file():
        raise Refused(f"{summary_path}: raw CSV {raw} not found")
    config, base_t = summary["config"], summary["config"]["base_t"]
    stats = {"vdf_eval": describe(measured_values(raw, "vdf", base_t, "vdf_eval_s"))}
    for effort in config["efforts"]:
        stats[effort] = describe(measured_values(raw, "equix", effort, "value_s"))
    for key, recomputed in stats.items():
        reported = (summary["vdf"]["eval"] if key == "vdf_eval" else summary["equix"][str(key)])
        if recomputed["n"] != reported["n"] or (
                recomputed["n"] and abs(recomputed["mean"] - reported["mean"]) > STATS_TOLERANCE_S):
            raise Refused(f"{summary_path}: the summary's {key} statistics are not those of its "
                          f"raw CSV (n {reported['n']} vs {recomputed['n']}, mean "
                          f"{reported['mean']} vs {recomputed['mean']})")
    return {"path": pathlib.Path(summary_path), "summary": summary, "raw": raw, "stats": stats}


def run_problems(run):
    """Why a run cannot serve E8 (empty when it can)."""
    s, problems = run["summary"], []
    if s.get("status") != "complete" or s["verification"]["failed"]:
        problems.append(f"status {s.get('status')}, {s['verification']['failed']} failed verification")
    if s.get("equix_failures"):
        problems.append(f"{len(s['equix_failures'])} Equi-X samples did not solve")
    sampling = s.get("sampling") or {}
    if not sampling.get("fresh_inputs"):
        problems.append("inputs were not fresh (--fresh-inputs)")
    repeated = sorted(k for k, v in (sampling.get("distinct_inputs") or {}).items()
                      if v["distinct"] != v["rows"])
    if repeated:
        problems.append(f"repeated inputs at {repeated}")
    if s["environment"].get("git_dirty") is not False:
        problems.append("measured from a dirty tree")
    if s["environment"].get("vdf_params_sha256") != sha256_file(CANONICAL_PARAMS):
        problems.append("VDF parameters are not the canonical data/vdf_params.txt")
    if s["config"]["base_t"] != CAMPAIGN_BASE_T:
        problems.append(f"base_t {s['config']['base_t']} is not the campaign's base T "
                        f"{CAMPAIGN_BASE_T} (seed_arms.T_LEVEL_L0_T)")
    return problems


def host_topology(root):
    """O-11: the record's measurement.cpu_topology ({schema, sha256, snapshot}); a record
    is never written without it."""
    try:
        return cpu_topology.record_entry(root)
    except cpu_topology.TopologyError as exc:
        raise Refused(f"cannot read the CPU topology under {root}: {exc}") from exc


CAL_TOOL = "experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py"
PROBE_TOOL = "experiments/scripts/pow_equix/pow_equix_probe.py"
EFFORT_TOOL = "experiments/scripts/pow_equix/effort_check.py"


def in_node_input(source, *, tool, run_id, cpus, where, untimed=False,
                  id_flag="--run-id"):
    """Owner decision D: the block of an input's in-node record ``source`` (checked with
    in_node.provenance_problems; Refused on a problem); the file is copied by the caller."""
    import in_node
    problems = in_node.provenance_problems(source, tool=tool, run_id=run_id, cpus=cpus,
                                           untimed=untimed, id_flag=id_flag)
    if problems:
        raise Refused(f"{where}: its in-node record {source}: " + "; ".join(problems))
    block = {"file": pathlib.Path(source).name, "sha256": sha256_file(source),
             "source_path": str(source), "tool": tool, "run_id": run_id, "cpus": list(cpus),
             "untimed": untimed}
    pin = load_json(source).get("gate_evidence")      # OPEN-c: its gate evidence archive
    if isinstance(pin, dict):
        block["gate_evidence"] = dict(pin)
    return block


def gate_archive_of(block):
    """OPEN-c: the gate evidence archive beside an input's in-node record (None when untimed)."""
    pin = block.get("gate_evidence")
    return pathlib.Path(block["source_path"]).parent / pin["file"] if pin else None


def vdf_reference(args):
    run = load_run(args.summary)
    problems = run_problems(run)
    # C5 (owner D1 (a), 2026-11-10): an interleaved run's VDF arm is accepted; the target is
    # recomputed from the VDF rows only (load_run: arm "vdf" at base_t, vdf_eval_s)
    target = run["stats"]["vdf_eval"]
    if target["n"] < 2:
        problems.append("fewer than two measured VDF samples")
    if problems:
        raise Refused(f"{args.summary}: " + "; ".join(problems))
    base_t = run["summary"]["config"]["base_t"]
    c_vdf = format(decimal.Decimal(repr(target["mean"])) / decimal.Decimal(base_t), "f")
    env = run["summary"]["environment"]
    block = None                         # owner decision D
    if env.get("in_node_record"):
        block = in_node_input(env["in_node_record"], tool=CAL_TOOL,
                              run_id=run["summary"]["run_id"], cpus=[env["pinned_core"]],
                              where=str(args.summary))
        block["file"] = f"{pathlib.Path(args.out).stem}_in-node.json"
        copy = pathlib.Path(args.out).parent / block["file"]
        if os.path.lexists(copy):
            raise Refused(f"{copy} exists; records are never overwritten")
    doc = dict(REFERENCE_SCHEMA, reference_id=args.reference_id, policy=D1_POLICY,
               c_vdf_estimator="mean(vdf_eval_s) / T over the measured, verified rows",
               base_t=base_t, target_mean_s=target["mean"], c_vdf_s_per_squaring=c_vdf,
               statistics=target, created_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               source={"run_id": run["summary"]["run_id"],
                       "summary": {"path": repo_relative(run["path"]),
                                   "sha256": sha256_file(run["path"])},
                       "raw_csv": {"path": repo_relative(run["raw"]),
                                   "sha256": sha256_file(run["raw"])},
                       "sampling": run["summary"]["sampling"],
                       "timed_regions": run["summary"]["timed_regions"],
                       "run_efforts": list(run["summary"]["config"]["efforts"]),     # C5
                       "pinned_core": env["pinned_core"], "git_commit": env["git_commit"],
                       "git_dirty": env["git_dirty"], "vdf_params_sha256": env["vdf_params_sha256"],
                       "loadavg": run["summary"]["loadavg"]},
               cpu_topology=host_topology(args.topology_root),
               host_fingerprint=seed_arms.host_fingerprint())      # F-02: the host made it
    if block is not None:
        doc["source"]["in_node_record"] = block
    refuse_archive_write(args.out)
    with open(args.out, "x", encoding="utf-8") as fh:
        fh.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    if block is not None:
        with open(block["source_path"], "rb") as fin, open(copy, "xb") as fout:
            shutil.copyfileobj(fin, fout)
        if sha256_file(copy) != block["sha256"]:
            raise Refused(f"the copy {copy} differs from its in-node record")
        archive = gate_archive_of(block)                 # OPEN-c
        if archive is not None:
            dst = copy.parent / archive.name
            with open(archive, "rb") as fin, open(dst, "xb") as fout:
                shutil.copyfileobj(fin, fout)
            if sha256_file(dst) != block["gate_evidence"]["sha256"]:
                raise Refused(f"the gate archive {archive} is not the pinned one")
    print(json.dumps({"reference": str(args.out), "sha256": sha256_file(args.out),
                      "target_mean_s": target["mean"], "c_vdf_s_per_squaring": c_vdf,
                      "n": target["n"], "ci95_mean": target["ci95_mean"]}, indent=2))
    return 0


def load_reference(path):
    ref = load_json(path)
    if not isinstance(ref, dict) or any(ref.get(k) != v for k, v in REFERENCE_SCHEMA.items()):
        raise Refused(f"{path}: not a pow-equix-vdf-reference/1 document")
    return ref


# --- analysis ------------------------------------------------------------------------

def equal_time_table(reference, runs):
    target = reference["statistics"]
    table = {}
    for run in runs:
        for effort, stats in run["stats"].items():
            if effort == "vdf_eval" or not stats["n"]:
                continue
            try:                                     # C6: the primary estimate
                primary = acceptance_block(count_normalized(run["raw"], effort), target)
            except Refused as exc:
                primary = {"unavailable": str(exc)}
            table.setdefault(effort, []).append(dict(
                stats=stats, run_id=run["summary"]["run_id"], primary=primary,
                **deviation_block(stats, target)))
    return table


def nearest(table):
    """D3: the effort whose mean (largest-n measurement) is nearest the target."""
    best = {e: max(rows, key=lambda r: r["stats"]["n"]) for e, rows in table.items()}
    ranked = sorted(best, key=lambda e: best[e]["abs_deviation"])
    if len(ranked) > 1 and best[ranked[0]]["abs_deviation"] == best[ranked[1]]["abs_deviation"]:
        raise Refused(f"D3 tie between E={ranked[0]} and E={ranked[1]}")
    return ranked[0] if ranked else None


def analyze(args):
    reference = load_reference(args.vdf_reference)
    runs = [load_run(p) for p in args.run]
    table = equal_time_table(reference, runs)
    efforts = {}
    for effort, rows in sorted(table.items()):
        best = max(rows, key=lambda r: r["stats"]["n"])
        efforts[str(effort)] = {"measurements": rows, "validation_n_for_half_width": required_n(
            best["stats"], reference["statistics"], args.half_width_rel)}
    print(json.dumps({"target": reference["statistics"],
                      "c_vdf_s_per_squaring": reference["c_vdf_s_per_squaring"],
                      "half_width_rel": args.half_width_rel, "efforts": efforts,
                      "nearest_effort": nearest(table),
                      "accepted_efforts": sorted(          # C6: decisions 3 and 4
                          e for e, rows in table.items()
                          if max(rows, key=lambda r: r["stats"]["n"])["primary"].get("accepted")),
                      "run_problems": {r["summary"]["run_id"]: run_problems(r) for r in runs}},
                     indent=2, default=str))
    return 0


# --- promotion -----------------------------------------------------------------------

def promote(args):
    reference = load_reference(args.vdf_reference)
    probe = load_json(args.probe_record)
    problems = []
    try:
        verify_integrity(probe)
    except CalibrationError as exc:
        problems.append(f"probe record: {exc}")
    payload, measurement = probe.get("backend_payload", {}), probe.get("measurement", {})
    if probe.get("backend") != EQUIX_NAME:
        problems.append("probe record is not an Equi-X record")
    if measurement.get("calibration_grade") is not True or measurement.get("unmeasured_rates"):
        problems.append("probe record is not calibration-grade (every rate measured)")
    if measurement.get("dirty_tree") is not False:
        problems.append("probe record was measured from a dirty tree")
    vref = payload.get("vdf_reference") or {}
    if vref.get("reference_sha256") != sha256_file(args.vdf_reference):
        problems.append("probe record does not cite this VDF reference (sha256)")
    if payload.get("c_vdf_s_per_squaring") != reference["c_vdf_s_per_squaring"]:
        problems.append("probe record c_vdf differs from the VDF reference")
    try:
        calib = mapping.validate_payload(payload)
    except CalibrationError as exc:
        problems.append(f"probe payload: {exc}")
        calib = None
    runs = {}
    for item in args.run:
        role, _, path = item.partition("=")
        if role not in ("scouting", "candidates", "validation") or not path:
            raise Refused(f"--run {item!r}: expected scouting|candidates|validation=SUMMARY")
        runs[role] = load_run(path)
    for role in ("candidates", "validation"):
        if role not in runs:
            problems.append(f"no {role} run")
    fit_runs = {}
    for path in args.fit_run or []:
        run = load_run(path)
        fit_runs[f"fit:{run['summary']['run_id']}"] = run
    commit = probe.get("git_commit")
    library = payload.get("library", {}).get("so_sha256")
    core = reference["source"]["pinned_core"]
    changed = measuring_code_changes(commit, reference["source"]["git_commit"])
    if changed:
        problems.append(f"the VDF reference run's measuring code differs from the probe's: {changed}")
    for role, run in {**runs, **fit_runs}.items():
        env = run["summary"]["environment"]
        problems += [f"{role} run: {p}" for p in run_problems(run)]
        if run["summary"]["config"]["base_t"] != reference["base_t"]:      # C2
            problems.append(f"{role} run base_t {run['summary']['config']['base_t']} is not "
                            f"the VDF reference's {reference['base_t']}")
        changed = measuring_code_changes(commit, env["git_commit"])
        if changed:
            problems.append(f"{role} run (commit {env['git_commit']}) measured with other code than "
                            f"the probe (commit {commit}): {changed}")
        if env["pinned_core"] != core:
            problems.append(f"{role} run pinned core {env['pinned_core']}, the reference {core}")
        if env["library"]["library_so_sha256"] != library:
            problems.append(f"{role} run used another libequix.so")
        if env["library"]["hashx_mode"] != payload.get("runtime", {}).get("hashx_mode"):
            problems.append(f"{role} run used another HashX mode")
    effort_doc = None
    if args.effort_check:
        effort_doc = load_json(args.effort_check)
        problems += effort_check_problems(effort_doc, library,
                                          payload.get("runtime", {}).get("hashx_mode"))
    else:
        problems += effort_results_problems(payload.get("effort_check") or {},
                                            "the probe record's effort check (pass --effort-check)")
    if problems:
        raise Refused("; ".join(problems))

    target = reference["statistics"]
    chosen = args.chosen_effort
    candidates = equal_time_table(reference, [runs["candidates"]])
    d3_effort = nearest(candidates)                  # information since C6
    validation = equal_time_table(reference, [runs["validation"]]).get(chosen)
    base_t = reference["base_t"]
    # C6 (owner decisions 3 and 4): the count-normalized deviation's 95 % CI inside +-5 % in
    # the candidates and the validation run (they may be one interleaved run)
    acceptance = {}
    for role in ("candidates", "validation"):
        if chosen not in runs[role]["summary"]["config"]["efforts"]:
            problems.append(f"the {role} run did not measure E={chosen}")
            continue
        try:
            block = acceptance_block(count_normalized(runs[role]["raw"], chosen), target)
        except Refused as exc:
            problems.append(f"{role} run: {exc}")
            continue
        acceptance[role] = block
        if not block["accepted"]:
            lo, hi = block["ci95_deviation"]
            problems.append(f"{role} run: E={chosen} count-normalized deviation "
                            f"{block['deviation']:+.4%}, 95 % CI [{lo:+.4%}, {hi:+.4%}], is not "
                            f"inside +-{ACCEPTANCE_BOUND:.0%} ({block['verdict']}; owner "
                            "decisions 3 and 4)")
    model_runs = unique_runs([*runs.values(), *fit_runs.values()])
    model = fit_time_model(time_model_points(model_runs))
    per_run = fit_time_model(time_model_points(model_runs, pooled=False))
    # C6 (owner D2): r_sol from the fit; the overhead maps W = base_t to the chosen E
    r_sol_text = dec(model["r_sol_per_s"], 6)
    overhead = anchored_overhead(base_t, reference["c_vdf_s_per_squaring"], chosen, r_sol_text)
    errors = model_errors(model["points"], overhead if overhead < 0 else dec(overhead, 9),
                          r_sol_text)
    beyond = [e["effort"] for e in errors if not e["within_bound"]]
    if beyond:                          # owner decision L0: reported, not a refusal
        table = ", ".join(f"E={e['effort']} {e['relative_error']:+.2%}" for e in errors)
        print(f"[note] the anchored time model's relative error exceeds "
              f"{MODEL_ERROR_BOUND:.0%} at {beyond} (reported, owner decision L0: the record is "
              f"time-matched at W = {base_t} only; predicted / measured mean - 1 at every fit "
              f"point: {table})", file=sys.stderr)
    if overhead < 0:
        problems.append(f"the anchored overhead {float(overhead)} s is negative "
                        f"(base_t x c_vdf < E / r_sol at E={chosen}, r_sol {r_sol_text})")
        raise Refused("; ".join(problems))
    new_payload = dict(payload, r_sol_per_s=r_sol_text, solve_overhead_s=dec(overhead, 9))
    try:
        calib = mapping.validate_payload(new_payload)
        mapped = mapping.effort_for_work(base_t, calib).effort
    except (CalibrationError, ValueError) as exc:
        raise Refused(f"the fitted payload does not validate: {exc}") from exc
    if not validation:
        problems.append(f"the validation run did not measure E={chosen}")
    if mapped != chosen:
        problems.append(f"decision required: the record's time model gives E({base_t}) = {mapped} "
                        f"(round_half_up(({base_t} * c_vdf - solve_overhead_s) * r_sol)), "
                        f"the chosen E is {chosen}")
    if probe.get("calibration_id") == args.calibration_id:
        problems.append("the frozen record needs a new calibration_id (the probe record's is in use)")
    registry = frozen_registry_path(EQUIX_NAME)
    if any(r["calibration_id"] == args.calibration_id for r in read_frozen_registry(registry)):
        problems.append(f"calibration_id {args.calibration_id} is already in {registry}")
    out = pathlib.Path(args.out_dir)
    if os.path.lexists(out):
        problems.append(f"{out} exists; records are never overwritten")
    try:
        refuse_archive_write(out)
    except ArchiveWriteRefused as exc:
        problems.append(str(exc))
    if problems:
        raise Refused("; ".join(problems))

    # owner decision D: every input's in-node record, checked; required on the target host
    in_node_blocks, required = {}, args.host_class == "target"
    inputs = [(role, run["summary"]["environment"].get("in_node_record"), CAL_TOOL,
               run["summary"]["run_id"], False, "--run-id")
              for role, run in sorted({**runs, **fit_runs}.items())]
    inputs.append(("probe", measurement.get("in_node_record"), PROBE_TOOL,
                   probe.get("calibration_id"), False, "--calibration-id"))
    if effort_doc is not None:
        inputs.append(("effort_check", effort_doc.get("in_node_record"), EFFORT_TOOL,
                       effort_doc.get("run_id"), True, "--run-id"))
    for role, source, tool, run_id, untimed, flag in inputs:
        if not source:
            if required:
                problems.append(f"{role}: names no in-node record (SEED_IN_NODE_RECORD): the "
                                "target record's inputs are measured inside the containers")
            continue
        in_node_blocks[role] = in_node_input(source, tool=tool, run_id=run_id, cpus=[core],
                                             where=role, untimed=untimed, id_flag=flag)
    ref_block = (reference.get("source") or {}).get("in_node_record")
    if required and not ref_block:
        problems.append("the VDF reference names no in-node record (owner decision D)")
    if problems:
        raise Refused("; ".join(problems))

    # every input file, copied next to the record
    probe_dir = pathlib.Path(args.probe_record).resolve().parent
    sources = {"vdf_reference": pathlib.Path(args.vdf_reference),
               "vdf_reference_summary": pathlib.Path(_REPO_ROOT / reference["source"]["summary"]["path"]),
               "vdf_reference_raw_csv": pathlib.Path(_REPO_ROOT / reference["source"]["raw_csv"]["path"]),
               "probe_record": pathlib.Path(args.probe_record),
               "probe_report": probe_dir / f"{probe['calibration_id']}_probe_report.json"}
    for name, item in measurement.get("raw_csv", {}).items():
        sources[f"probe_{name}_csv"] = pathlib.Path(item["path"])
    for role, run in {**runs, **fit_runs}.items():
        sources[f"{role}_summary"], sources[f"{role}_raw_csv"] = run["path"], run["raw"]
    if effort_doc is not None:
        sources["effort_check_result"] = pathlib.Path(args.effort_check)
        sources["effort_check_csv"] = _resolve_recorded(effort_doc["csv"]["path"])
    for role, block in in_node_blocks.items():
        sources[f"{role}_in_node"] = pathlib.Path(block["source_path"])
        if gate_archive_of(block) is not None:           # OPEN-c
            sources[f"{role}_gate_evidence"] = gate_archive_of(block)
    if ref_block:                        # the reference's copy travels with the reference
        beside = pathlib.Path(args.vdf_reference).resolve().parent / ref_block["file"]
        if not beside.is_file() or sha256_file(beside) != ref_block["sha256"]:
            raise Refused(f"the VDF reference's in-node copy {beside} is missing or is not the "
                          "one it pins (sha256)")
        sources["vdf_reference_in_node"] = beside
        if ref_block.get("gate_evidence"):               # OPEN-c: copied beside it
            sources["vdf_reference_gate_evidence"] = beside.parent / \
                ref_block["gate_evidence"]["file"]
    for i, path in enumerate(args.attach or []):
        sources[f"attachment_{i}"] = pathlib.Path(path)
    for path in sources.values():
        if not path.is_file():
            raise Refused(f"input file {path} not found")
    # C6: one file may serve two roles (one interleaved run is the reference's source, the
    # candidates and the validation), and a byte-identical copy may share its name (the
    # reference's copy of that run's gate archive); a name shared by different contents is refused
    by_name = {}
    for path in sources.values():
        first = by_name.setdefault(path.name, path)
        if first.resolve() != path.resolve() and sha256_file(first) != sha256_file(path):
            raise Refused(f"two input files share a file name with different contents: "
                          f"{first} and {path}")
    expected = {"vdf_reference_summary": reference["source"]["summary"]["sha256"],
                "vdf_reference_raw_csv": reference["source"]["raw_csv"]["sha256"]}
    expected.update({f"probe_{n}_csv": i["sha256"] for n, i in measurement.get("raw_csv", {}).items()})
    for name, sha in expected.items():
        if sha256_file(sources[name]) != sha:
            raise Refused(f"{sources[name]} no longer has the sha256 its citation names")

    # O-11: read before anything is written (a refusal leaves nothing behind)
    topology_entry = host_topology(args.topology_root)
    out.mkdir(parents=True)
    raw_files = {}
    for name, src in sources.items():
        dst = out / src.name
        if not os.path.lexists(dst):     # C6: a file serving two roles is copied once
            with open(src, "rb") as fin, open(dst, "xb") as fout:
                shutil.copyfileobj(fin, fout)
        raw_files[name] = {"path": repo_relative(dst), "sha256": sha256_file(dst)}
        if raw_files[name]["sha256"] != sha256_file(src):
            raise Refused(f"copy of {src} differs from its source")

    record = {k: v for k, v in probe.items() if k != "integrity_sha256"}
    record = json.loads(json.dumps(record))  # a deep copy; the probe record is never edited
    record.update(calibration_id=args.calibration_id, experimental=True, label=FROZEN_LABEL,
                  created_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    record["backend_payload"] = json.loads(json.dumps(new_payload))
    record["backend_payload"]["vdf_reference"] = dict(
        vref, reference_path=raw_files["vdf_reference"]["path"])
    if effort_doc is not None:
        record["backend_payload"]["effort_check"] = {
            "source": f"{effort_doc['tool']} run {effort_doc['run_id']} (owner decision on 31.35)",
            "stream": effort_doc["stream"], "rule": effort_doc["rule"],
            "budget_rule": effort_doc["budget_rule"], "acceptance": effort_doc["acceptance"],
            "results": effort_doc["results"], "all_pass": effort_doc["all_pass"],
            "git_commit": effort_doc["git_commit"], "result": raw_files["effort_check_result"],
            "csv": raw_files["effort_check_csv"],
            "replaces": "the probe record's effort check (kept in its own record)"}
    record["backend_payload"]["r_sol_stats"] = {
        "source": "time-model fit (owner decision C), section equal_time.time_model; the "
                  "overhead anchored so the model maps W = base_t to the chosen E (C6)",
        "r_sol_per_s": model["r_sol_per_s"], "r_sol_se_per_s": model["r_sol_se_per_s"],
        "solve_overhead_s": float(overhead), "solve_overhead_rule": "base_t x c_vdf - E / r_sol",
        "wls_overhead_s": model["overhead_s"], "wls_overhead_se_s": model["overhead_se_s"],
        "chi2": model["chi2"], "dof": model["dof"], "chi2_p": model["chi2_p"],
        "n_points": model["n_points"],
        "probe_in_process": payload.get("r_sol_stats"),
        "probe_in_process_r_sol_per_s": payload.get("r_sol_per_s")}
    record["raw_samples_path"] = raw_files["probe_samples_csv"]["path"]
    record["raw_samples_sha256"] = raw_files["probe_samples_csv"]["sha256"]
    v = validation[0]
    record["measurement"].update({
        "host_class": args.host_class,
        "environment_class": "local-development" if args.host_class == "local" else args.host_class,
        "pinned_core": core,
        "owner_decisions": OWNER_DECISIONS,
        "equal_time": {
            "target": dict(target, base_t=base_t, c_vdf_s_per_squaring=reference["c_vdf_s_per_squaring"],
                           reference_id=reference["reference_id"]),
            "chosen_effort": chosen, "mapping_effort_at_base_t": mapped,
            "time_matched": {"works": [base_t], "efforts": [chosen],
                             "rule": "owner decision L0 (2026-11-10): the arms are time-matched "
                                     "at W = base_t only; above it the model error is reported "
                                     "and does not affect the parallelism comparison"},
            "acceptance": {"rule": "owner decisions 3 and 4 (C6): the 95 % CI of the "
                                   "count-normalized deviation inside +-5 %",
                           "bound": ACCEPTANCE_BOUND, "candidates": acceptance["candidates"],
                           "validation": acceptance["validation"],
                           "same_run": pathlib.Path(runs["candidates"]["path"]).resolve()
                           == pathlib.Path(runs["validation"]["path"]).resolve(),
                           "d3_nearest_raw_mean_effort": d3_effort},
            "time_model": dict(model, per_run_view={k: per_run[k] for k in (
                "chi2", "dof", "chi2_p", "all_inside_ci95", "points")},
                all_inside_ci95_role="information (C6)",
                anchored={"rule": "solve_overhead_s = base_t x c_vdf - E / r_sol_per_s (C6, "
                                  "owner D2)", "solve_overhead_s": new_payload["solve_overhead_s"],
                          "r_sol_per_s": r_sol_text, "base_t": base_t, "effort": chosen},
                model_errors=errors, model_error_bound=MODEL_ERROR_BOUND,
                model_error_role="information (owner decision L0)",
                model_errors_beyond_bound=beyond,
                efforts=model_efforts(reference, new_payload["solve_overhead_s"],
                                      new_payload["r_sol_per_s"])),
            "candidates": {str(e): rows[0] for e, rows in sorted(candidates.items())},
            "validation": v, "validation_n": v["stats"]["n"],
            "runs": {role: {"run_id": run["summary"]["run_id"],
                            "summary": raw_files[f"{role}_summary"],
                            "raw_csv": raw_files[f"{role}_raw_csv"],
                            "sampling": run["summary"]["sampling"],
                            "loadavg": run["summary"]["loadavg"],
                            "verification": run["summary"]["verification"],
                            "vdf_control": run["stats"]["vdf_eval"]}
                     for role, run in sorted({**runs, **fit_runs}.items())},
        },
        "promotion": {"tool": TOOL_VERSION, "promoted_utc": record["created_utc"],
                      "source_probe_record": {"calibration_id": probe["calibration_id"],
                                              **raw_files["probe_record"]}},
        "raw_files": raw_files,
        # owner decision D: the inputs' in-node records (copied in raw_files)
        "in_node_records": {role: dict(block, file=pathlib.Path(block["source_path"]).name)
                            for role, block in sorted(in_node_blocks.items())},
        # O-11: the host's CPU topology when the record is made (read before any write); a
        # SEED run binds to this record only on it
        "cpu_topology": topology_entry,
        "host_fingerprint": seed_arms.host_fingerprint(),          # F-02
    })
    record["integrity_sha256"] = hashlib.sha256(canonical_json(record)).hexdigest()
    data = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    final, partial = out / f"{args.calibration_id}.json", out / f"{args.calibration_id}.json.partial"
    with open(partial, "xb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    loaded = load_calibration(str(partial), allow_non_experimental=True, backend=EquixBackend(
        hashx_mode=payload["runtime"]["hashx_mode"], library_path=args.library, role="server"))
    os.link(partial, final)
    os.unlink(partial)
    print(json.dumps({"record": repo_relative(final), "record_sha256": sha256_file(final),
                      "calibration_digest": loaded.digest.hex(), "chosen_effort": chosen,
                      "mapping_effort_at_base_t": mapped, "deviation": v["deviation"],
                      "acceptance": {role: {k: b[k] for k in ("n", "mean_s", "deviation",
                                                              "ci95_deviation", "verdict")}
                                     for role, b in acceptance.items()},
                      "model_errors": [{k: e[k] for k in ("effort", "n", "measured_mean_s",
                                                          "predicted_s", "relative_error")}
                                       for e in errors],
                      "model_errors_beyond_bound": beyond,
                      "time_matched_works": [base_t],
                      "wls_overhead_s": model["overhead_s"],
                      "r_sol_per_s": new_payload["r_sol_per_s"],
                      "solve_overhead_s": new_payload["solve_overhead_s"],
                      "ci95_target_fixed": v.get("ci95_target_fixed"),
                      "ci95_delta": v.get("ci95_delta")}, indent=2))
    return 0


def build_parser():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    ref = sub.add_parser("vdf-reference", help="the D1 VDF reference from a run's VDF arm "
                                               "(VDF-only or interleaved, C5)")
    ref.add_argument("--summary", required=True)
    ref.add_argument("--reference-id", required=True)
    ref.add_argument("--out", required=True)
    ref.add_argument("--topology-root", default="/",
                         help="where the CPU topology is read (O-11; / on a real host)")
    ana = sub.add_parser("analyze", help="equal-time table (prints JSON, writes nothing)")
    ana.add_argument("--vdf-reference", required=True)
    ana.add_argument("--run", action="append", required=True, help="a run summary (repeatable)")
    ana.add_argument("--half-width-rel", type=float, default=0.025)
    fit_p = sub.add_parser("fit", help="the time-model fit (prints JSON; --out writes it)")
    fit_p.add_argument("--vdf-reference", required=True)
    fit_p.add_argument("--run", action="append", required=True, help="a run summary (repeatable)")
    fit_p.add_argument("--out", default=None, help="write the fit JSON here (never overwritten)")
    pro = sub.add_parser("promote", help="write the frozen experimental record")
    pro.add_argument("--probe-record", required=True)
    pro.add_argument("--vdf-reference", required=True)
    pro.add_argument("--run", action="append", required=True,
                     help="ROLE=SUMMARY, ROLE in scouting|candidates|validation (repeatable)")
    pro.add_argument("--chosen-effort", type=int, required=True)
    pro.add_argument("--calibration-id", required=True)
    pro.add_argument("--host-class", required=True)
    pro.add_argument("--out-dir", required=True)
    pro.add_argument("--topology-root", default="/",
                         help="where the CPU topology is read (O-11; / on a real host)")
    pro.add_argument("--effort-check", default=None,
                     help="effort_check.py result JSON: the record's effort_check (31.35)")
    pro.add_argument("--fit-run", action="append",
                     help="a run summary that only feeds the time model (repeatable)")
    pro.add_argument("--attach", action="append", help="an extra evidence file (repeatable)")
    pro.add_argument("--library", default=None, help="libequix.so (default: the src.pow policy)")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return {"vdf-reference": vdf_reference, "analyze": analyze, "fit": fit,
                "promote": promote}[
            args.command](args)
    except (Refused, ArchiveWriteRefused, FileExistsError) as exc:
        print(f"[!] refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
