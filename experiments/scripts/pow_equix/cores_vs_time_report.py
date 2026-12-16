#!/usr/bin/env python3
"""C1 (W6): the report of one cores_vs_time.py run, from its manifest and the tool runs' outputs.

* c per evaluator: each T-series' least-squares slope. c_ref is the fastest c_ref candidate's
  (override 5; the owner's decision of 2026-10-27: one gmpy2.powmod by default), and c_client
  the library's. A faster evaluator outside the candidates is a warning.
* VDF, per evaluator, level and k: the eval, proof and total statistics, and the eval ratio to
  the run's one-core cell (PLAN W6: within +-5 %).
* PoW, per arm, level, W and k:
  - the work rate R = sum of attempts / sum of solve_wall_s, over the measured solves and rate
    windows (hashes for Hashcash; examined solutions for Equi-X). Its interval is the ratio
    estimator's linearized standard error with Student's t;
  - the rate-derived mean time to solution, expected work / R (Hashcash's intended expected
    hashes; Equi-X's effort, its expected examined solutions);
  - on real solves, the direct mean time to first solution with its 95 % t-interval, the
    per-solve overhead (the intercept of solve_wall_s on attempts_total), and the deadline
    outcomes (censoring);
  - the consistency check (C1 contract): the rate-derived value inside the direct mean's 95 %
    interval.
* S(k), the headline: the time-to-solution mean ratio against k = 1, with a delta-method
  interval on the log ratio. The direct means are used where the cells are real solves (L0, and
  L1's validation), the rate-derived means where they are rate windows (L1-L3). There it equals
  the work-rate ratio by construction. The work-rate ratio R(k)/R(1) is secondary, beside it.
* The dispatcher placement of every PoW run (A2 condition 5), the frequency summary, the time
  (projected, elapsed, the cells' estimate), and the owner's notes.
* The T-level record (seed-t-level-record v1, B1's format) with the L2 equal-time point, checked
  with seed_arms.read_t_level_record and equal_time_gate.

Outputs, next to the manifest and never overwritten: <run-id>_report.json,
<run-id>_report.txt, <run-id>_figure.csv (the figure's inputs: one row per series, level, T or
W and k) and <run-id>_t_level_record.json.
"""

import argparse
import csv
import decimal
import hashlib
import json
import math
import pathlib
import statistics
import sys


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

from calibrate_pow_vs_vdf import describe, ols, t_quantile  # noqa: E402  (sibling tool)
if str(_REPO_ROOT / "experiments" / "seed" / "lib") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "experiments" / "seed" / "lib"))
import seed_arms  # noqa: E402

REPORT_SCHEMA, REPORT_SCHEMA_VERSION = "cores-vs-time-report", 1
FIGURE_FIELDS = ("series", "level", "t_or_w", "k", "mean_s", "ci95_low_s", "ci95_high_s",
                 "estimator", "n", "run")      # run: L0 has one one-core cell per cpuset run
Z95 = statistics.NormalDist().inv_cdf(0.975)
RATE_OUTCOMES = ("solved", "deadline")       # a window ends solved or at its deadline
VDF_RATIO_TOLERANCE = 0.05                   # PLAN W6: the k-core cell within +-5 % of one core
P052_NOTE = ("PLAN 3.4's 'gmpy2 4.5 us per squaring' (P-052) timed one gmpy2.powmod(y, 2, N) "
             "call per squaring: a per-call loop, not GMP's squaring rate (the owner, "
             "2026-10-27)")


def decimal_string(value):
    """A float as a plain decimal string (no exponent): its shortest repr, exactly."""
    return format(decimal.Decimal(repr(float(value))), "f")


# --- the estimators ----------------------------------------------------------------------------

def _measured(rows):
    """The rows a statistic may use: no warm-up, and a solve only when it was verified."""
    for row in rows:
        if row.get("phase") != "measured":
            continue
        if row["outcome"] == "solved" and row.get("verified") != "true":
            continue
        yield row


def rate_estimate(rows):
    """The work rate sum(attempts) / sum(solve_wall_s) over the measured solves and windows, with
    the ratio estimator's linearized standard error and 95 % Student-t interval."""
    pairs = [(int(r["attempts_total"]), float(r["solve_wall_s"])) for r in _measured(rows)
             if r["outcome"] in RATE_OUTCOMES]
    n = len(pairs)
    attempts, time_s = sum(a for a, _ in pairs), sum(t for _, t in pairs)
    rate = attempts / time_s if time_s > 0 else None
    se = ci = None
    if rate is not None and n > 1:
        residual = sum((a - rate * t) ** 2 for a, t in pairs) / (n - 1)
        se = math.sqrt(residual) / (math.sqrt(n) * (time_s / n))
        half = t_quantile(0.975, n - 1) * se
        ci = [rate - half, rate + half]
    return {"n": n, "attempts": attempts, "time_s": time_s, "rate_per_s": rate, "se_per_s": se,
            "ci95_per_s": ci}


def rate_derived(expected_work, rate):
    """The rate-derived mean time to solution, expected work / rate, and the rate's interval
    carried over."""
    r, ci = rate["rate_per_s"], rate.get("ci95_per_s")
    return {"mean_s": expected_work / r if r else None,
            "ci95_s": [expected_work / ci[1], expected_work / ci[0]] if ci and ci[0] > 0
            else None}


def consistency(direct, rate_mean):
    """C1 contract: the rate-derived value lies inside the direct mean's 95 % interval."""
    interval, mean = direct.get("ci95_mean"), direct.get("mean")
    passed = None if interval is None or rate_mean is None else \
        interval[0] <= rate_mean <= interval[1]
    return {"passed": passed, "rate_derived_s": rate_mean, "direct_mean_s": mean,
            "direct_ci95_s": interval, "direct_n": direct.get("n"),
            "relative_difference": (rate_mean - mean) / mean if mean and rate_mean else None}


def overhead_fit(rows):
    """The per-solve overhead: the intercept of solve_wall_s = a + attempts_total / rate over the
    real solves (both cover every worker from the dispatch to its stop), with the rate."""
    pairs = [(int(r["attempts_total"]), float(r["solve_wall_s"])) for r in _measured(rows)
             if r["outcome"] == "solved"]
    fit = ols([a for a, _ in pairs], [t for _, t in pairs])
    if fit is None:
        return {"n": len(pairs), "overhead_s": None, "rate_per_s": None, "r_squared": None}
    return {"n": fit["n"], "overhead_s": fit["intercept"],
            "rate_per_s": 1 / fit["slope"] if fit["slope"] > 0 else None,
            "r_squared": fit["r_squared"]}


def ratio_ci(m1, se1, m2, se2):
    """m1 / m2 and its 95 % interval by the delta method on the log ratio (independent cells)."""
    r = m1 / m2
    se_log = math.sqrt((se1 / m1) ** 2 + (se2 / m2) ** 2)
    return r, [r * math.exp(-Z95 * se_log), r * math.exp(Z95 * se_log)]


def pow_cell(rows, expected_work, estimator):
    """One PoW cell (arm, level, W, k). ``estimator`` "direct" (real solves: the direct mean time
    to first solution) or "rate" (rate windows: the rate-derived mean) names the cell's time to
    solution; the work rate and the rate-derived mean are given for both."""
    rate = rate_estimate(rows)
    derived = rate_derived(expected_work, rate)
    cell = {"estimator": estimator, "expected_work": expected_work, "rate": rate,
            "rate_derived": derived, "direct": None, "overhead": None, "consistency": None,
            "deadline_outcomes": sum(1 for r in _measured(rows) if r["outcome"] == "deadline")}
    if estimator == "direct":
        stats = describe([float(r["time_to_first_solution_s"]) for r in _measured(rows)
                          if r["outcome"] == "solved" and r["time_to_first_solution_s"]])
        cell.update(direct=stats, overhead=overhead_fit(rows))
        cell["time_to_solution"] = {"mean_s": stats["mean"], "ci95_s": stats["ci95_mean"],
                                    "sem_s": stats["sem"], "n": stats["n"]}
    else:
        r, se = rate["rate_per_s"], rate["se_per_s"]
        cell["time_to_solution"] = {
            "mean_s": derived["mean_s"], "ci95_s": derived["ci95_s"], "n": rate["n"],
            "sem_s": derived["mean_s"] * se / r if r and se is not None else None}
    return cell


def speedups(cells):
    """{k: S(k)} against k = 1: the headline time-to-solution mean ratio with its interval, E(k)
    = S(k)/k, and the work-rate ratio R(k)/R(1) beside it."""
    base = cells.get(1)
    out = {}
    for k, cell in sorted(cells.items()):
        basis = "direct mean ratio" if cell["estimator"] == "direct" else "rate-derived mean ratio"
        if k == 1:
            out[k] = {"S": 1.0, "ci95": [1.0, 1.0], "E": 1.0, "basis": basis,
                      "work_rate_ratio": {"value": 1.0, "ci95": [1.0, 1.0]}}
            continue
        s = ci = wr = wr_ci = None
        if base is not None:
            t1, tk = base["time_to_solution"], cell["time_to_solution"]
            if t1["mean_s"] and tk["mean_s"]:
                s, ci = ratio_ci(t1["mean_s"], t1["sem_s"] or 0.0, tk["mean_s"], tk["sem_s"] or 0.0)
            r1, rk = base["rate"], cell["rate"]
            if r1["rate_per_s"] and rk["rate_per_s"]:
                wr, wr_ci = ratio_ci(rk["rate_per_s"], rk["se_per_s"] or 0.0, r1["rate_per_s"],
                                     r1["se_per_s"] or 0.0)
        out[k] = {"S": s, "ci95": ci, "E": s / k if s is not None else None, "basis": basis,
                  "work_rate_ratio": {"value": wr, "ci95": wr_ci}}
    return out


def c_values(slopes, candidates, client):
    """c_ref (the fastest candidate's slope), c_client (the clients' evaluator's) and the ratios
    of every pair, with a warning for a faster evaluator outside the candidates."""
    missing = [e for e in [*candidates, client] if e not in slopes]
    if missing:
        raise ValueError(f"no T-series slope for {missing}")
    if any(not slopes[e] > 0 for e in slopes):
        raise ValueError(f"every slope must be positive: {slopes}")
    ref = min(candidates, key=lambda e: slopes[e])
    warnings = [f"{e} ({slopes[e]:.6g} s per squaring) is faster than c_ref's {ref} "
                f"({slopes[ref]:.6g}) but not a c_ref candidate"
                for e in sorted(slopes) if e not in candidates and slopes[e] < slopes[ref]]
    return {"c_ref": {"evaluator": ref, "s_per_squaring": slopes[ref],
                      "decimal": decimal_string(slopes[ref]), "candidates": list(candidates)},
            "c_client": {"evaluator": client, "s_per_squaring": slopes[client],
                         "decimal": decimal_string(slopes[client])},
            "all": dict(slopes),
            "ratios": {f"{a}/{b}": slopes[a] / slopes[b] for a in slopes for b in slopes
                       if a != b and slopes[a] >= slopes[b]},
            "warnings": warnings}


def t_level_record(run, slopes, equal_time):
    """The T-level measurement record (seed-t-level-record v1, B1's format) of a run: c_ref and
    c_client with their evaluators' labels, and the equal-time point."""
    c = c_values(slopes, run["c_ref_candidates"], run["c_client_evaluator"])
    record = {"schema": seed_arms.T_LEVEL_RECORD_SCHEMA,
              "schema_version": seed_arms.T_LEVEL_RECORD_SCHEMA_VERSION,
              "record_id": f"t-level-{run['run_id']}", "host_fingerprint": run["host_fingerprint"],
              "measured_utc": run["measured_utc"],
              "c_ref_s_per_squaring": c["c_ref"]["decimal"],
              "c_ref_evaluator": run["labels"][c["c_ref"]["evaluator"]],
              "c_client_s_per_squaring": c["c_client"]["decimal"],
              "c_client_evaluator": run["labels"][c["c_client"]["evaluator"]],
              "equal_time": {
                  "level": equal_time["level"], "t": int(equal_time["t"]),
                  "vdf_eval_mean_s": decimal_string(equal_time["vdf"]["mean_s"]),
                  "vdf_eval_n": int(equal_time["vdf"]["n"]),
                  "pow": {arm: {"mean_s": decimal_string(p["mean_s"]), "n": int(p["n"])}
                          for arm, p in sorted(equal_time["pow"].items())}}}
    if run.get("host_cpufreq") is not None:         # owner decision 2: a host without cpufreq
        record["host_cpufreq"] = dict(run["host_cpufreq"])
    if run.get("in_node_record") is not None:       # owner decision D: IN_NODE_PROVENANCE
        record["in_node_record"] = dict(run["in_node_record"])
    if run.get("clock_regime") is not None:         # stage 8 (F-26): the measured regime
        record["clock_regime"] = run["clock_regime"]
    return record


CORES_VS_TIME_TOOL = "experiments/scripts/pow_equix/cores_vs_time.py"


def in_node_block(manifest):
    """Owner decision D: the T-level record's pin of the run's in-node record (None when the
    run names none): its file name, sha256 (None when the file is gone: the reader refuses
    it), source path, the tool, the run id and the cpus in_node gave the run (the workers and
    the dispatcher)."""
    source = manifest.get("in_node_record")
    if not source:
        return None
    path = pathlib.Path(source)
    sha = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
    block = {"file": path.name, "sha256": sha, "source_path": str(source),
             "tool": CORES_VS_TIME_TOOL, "run_id": manifest["run_id"],
             "cpus": sorted(set(manifest["cpus"]) | {manifest["dispatcher_cpu"]})}
    if path.is_file():                   # OPEN-c: the gate archive R8 copies beside it
        pin = json.loads(path.read_text()).get("gate_evidence")
        if isinstance(pin, dict):
            block["gate_evidence"] = dict(pin)
    return block


def figure_rows(report):
    """The figure's inputs: one row per VDF and PoW entry of the report."""
    rows = []
    for e in report["vdf"]:
        lo, hi = e["eval"]["ci95_mean"] or (None, None)
        rows.append({"series": f"vdf:{e['evaluator']}", "level": e["level"], "t_or_w": e["t"],
                     "k": e["k"], "mean_s": e["eval"]["mean"], "ci95_low_s": lo,
                     "ci95_high_s": hi, "estimator": "direct", "n": e["eval"]["n"],
                     "run": e.get("run")})
    for p in report["pow"]:
        t = p["time_to_solution"]
        lo, hi = t["ci95_s"] or (None, None)
        rows.append({"series": f"pow:{p['arm']}", "level": p["level"], "t_or_w": p["w"],
                     "k": p["k"], "mean_s": t["mean_s"], "ci95_low_s": lo, "ci95_high_s": hi,
                     "estimator": p["estimator"], "n": t["n"], "run": p.get("run")})
    return rows


# --- the report of a run -----------------------------------------------------------------------

def _stats(d):
    keys = ("n", "mean", "median", "stddev", "sem", "ci95_mean", "min", "max")
    return {key: d.get(key) for key in keys}


def _read_rows(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def _expected_work(row, arm):
    """Hashcash: the intended expected hashes; Equi-X: the effort (its expected examined
    solutions). attempts_total counts the same unit."""
    return int(row["intended_expected_hashes"]) if arm == "hashcash" else int(row["effort"])


def _vdf_entries(run, summary):
    meta = run["meta"]
    core, cpuset = summary["cells"]["core"], summary["cells"]["cpuset"]
    base = {"evaluator": meta["evaluator"], "level": meta["level"], "t": meta["t"],
            "run": run["name"]}
    entries = [dict(base, k=1, cpus=core["cpus"], eval=_stats(core["eval"]),
                    proof=_stats(core["proof"]), total=_stats(core["total"]), ratio_to_k1=None)]
    ce, ke = core["eval"], cpuset["eval"]
    ratio = None
    if ce["mean"] and ke["mean"]:
        value, ci = ratio_ci(ke["mean"], ke["sem"] or 0.0, ce["mean"], ce["sem"] or 0.0)
        ratio = {"value": value, "ci95": ci,
                 "within_tolerance": abs(value - 1) <= VDF_RATIO_TOLERANCE}
    entries.append(dict(base, k=meta["k"], cpus=cpuset["cpus"], eval=_stats(cpuset["eval"]),
                        proof=_stats(cpuset["proof"]), total=_stats(cpuset["total"]),
                        ratio_to_k1=ratio))
    return entries


def placement_check(run, summary, dispatcher):
    """A2 condition 5 for one PoW run: every dispatcher thread on the dispatcher cpu, and every
    worker on its pool's cpus. A persistent pool started once forks no other worker."""
    problems = []
    if summary["config"].get("dispatcher_cpu") != dispatcher:
        problems.append(f"dispatcher_cpu {summary['config'].get('dispatcher_cpu')!r}")
    for k, proc in summary["solver_processes"].items():
        placement, pool = proc.get("placement"), summary["config"]["pool_cpus"][k]
        if not placement:
            problems.append(f"k = {k}: no placement")
            continue
        if not placement["dispatcher_threads"] or any(
                cpus != [dispatcher] for cpus in placement["dispatcher_threads"].values()):
            problems.append(f"k = {k}: dispatcher threads {placement['dispatcher_threads']}")
        if any(cpus != pool for cpus in placement["workers"].values()) \
                or len(placement["workers"]) != int(k):
            problems.append(f"k = {k}: workers {placement['workers']}, pool {pool}")
        lifecycle = proc.get("lifecycle_at_start") or {}
        if lifecycle.get("solver_lifecycle") != "persistent":
            problems.append(f"k = {k}: solver_lifecycle {lifecycle.get('solver_lifecycle')!r}")
        closing = proc.get("lifecycle_at_close") or {}
        if closing and closing.get("start_count") != 1:
            problems.append(f"k = {k}: the pool started {closing.get('start_count')} times")
    return {"run": run["name"], "ok": not problems, "problems": problems}


def _frequency(path):
    """Per cpu, the samples and the range of scaling_cur_freq (kHz) and /proc/cpuinfo MHz."""
    try:
        rows = _read_rows(path)
    except OSError as exc:
        return {"error": str(exc)}
    out = {}
    for row in rows:
        cpu = out.setdefault(row["cpu"], {"samples": 0, "khz": [], "mhz": []})
        cpu["samples"] += 1
        for key, column in (("khz", "scaling_cur_freq_khz"), ("mhz", "cpuinfo_mhz")):
            if row[column]:
                cpu[key].append(float(row[column]))
    return {cpu: {"samples": v["samples"],
                  "scaling_cur_freq_khz": [min(v["khz"]), max(v["khz"])] if v["khz"] else None,
                  "cpuinfo_mhz": [min(v["mhz"]), max(v["mhz"])] if v["mhz"] else None}
            for cpu, v in sorted(out.items(), key=lambda kv: int(kv[0]))}


def build_report(manifest_path):
    """The report of the run whose manifest is at ``manifest_path``."""
    manifest = json.loads(pathlib.Path(manifest_path).read_text())
    cells, levels = manifest["cells"], manifest["levels"]
    report = {"schema": REPORT_SCHEMA, "schema_version": REPORT_SCHEMA_VERSION,
              "run_id": manifest["run_id"], "label": manifest["label"],
              "manifest": str(manifest_path), "host": manifest["host"],
              "measured_utc": manifest["measured_utc"], "levels": levels,
              "levels_overridden": manifest["levels_overridden"], "t_series": {}, "vdf": [],
              "pow": [], "speedups": [], "placement": [], "warnings": []}
    slopes, pow_cells, equal_vdf = {}, {}, None
    for run in manifest["runs"]:
        summary = json.loads(pathlib.Path(run["summary"]).read_text())
        stage, meta = run["stage"], run["meta"]
        if stage == "t-series":
            fit = summary["fit"]["vdf_eval_s"]
            slopes[meta["evaluator"]] = fit["samples"]["slope"]
            report["t_series"][meta["evaluator"]] = {
                "fit_samples": fit["samples"], "fit_point_means": fit["point_means"],
                "cells": {label: _stats(cell["eval"]) for label, cell in summary["cells"].items()},
                "run": run["name"]}
        elif stage in ("vdf-L0", "vdf-high"):
            report["vdf"].extend(_vdf_entries(run, summary))
        elif stage == "equal-time":
            (cell,) = summary["cells"].values()
            equal_vdf = {"evaluator": meta["evaluator"], "t": meta["t"], "run": run["name"],
                         "eval": _stats(cell["eval"])}
        else:
            arm = meta["arm"]
            report["placement"].append(placement_check(run, summary, manifest["dispatcher_cpu"]))
            level_of = dict(zip(meta["work_params"], meta["levels"]))
            estimator = "rate" if stage == "pow-rate" else "direct"
            groups = {}
            for row in _read_rows(run["raw_csv"]):
                groups.setdefault((int(row["work_param"]), int(row["k"])), []).append(row)
            for (w, k), rows in sorted(groups.items()):
                cell = pow_cell(rows, _expected_work(rows[0], arm), estimator)
                cell.update(arm=arm, level=level_of[w], w=w, k=k, run=run["name"])
                pow_cells[(arm, level_of[w], estimator, k)] = cell
    report["c"] = c_values(slopes, cells["c_ref_candidates"], cells["c_client_evaluator"])
    report["warnings"].extend(report["c"]["warnings"])
    rate = cells["pow"]["rate"]
    for (arm, level, estimator, k), cell in sorted(pow_cells.items()):
        if estimator == "direct" and (arm, level, "rate", k) in pow_cells:
            cell["consistency"] = consistency(
                cell["direct"], pow_cells[(arm, level, "rate", k)]["rate_derived"]["mean_s"])
            if cell["consistency"]["passed"] is False:
                report["warnings"].append(f"{arm} {level} k = {k}: the rate-derived mean lies "
                                          "outside the direct mean's 95 % interval")
        if estimator == "direct" and cell["deadline_outcomes"]:
            report["warnings"].append(f"{arm} {level} k = {k}: {cell['deadline_outcomes']} "
                                      "solves hit their deadline (the direct mean is censored)")
        if estimator == "rate" and cell["rate"]["time_s"] < rate["min_total_s"]:
            report["warnings"].append(f"{arm} {level} k = {k}: rate windows total "
                                      f"{cell['rate']['time_s']:.1f} s < {rate['min_total_s']} s")
        report["pow"].append(cell)
    groups = {}
    for (arm, level, estimator, k), cell in pow_cells.items():
        groups.setdefault((arm, level, estimator), {})[k] = cell
    for (arm, level, estimator), by_k in sorted(groups.items()):
        for k, s in speedups(by_k).items():
            report["speedups"].append({"arm": arm, "level": level, "estimator": estimator,
                                       "k": k, **s})
    for e in report["vdf"]:
        if e["ratio_to_k1"] and not e["ratio_to_k1"]["within_tolerance"]:
            report["warnings"].append(f"VDF {e['evaluator']} {e['level']} k = {e['k']}: eval "
                                      f"ratio {e['ratio_to_k1']['value']:.4f} to one core")
    report["warnings"].extend(f"placement {p['run']}: {'; '.join(p['problems'])}"
                              for p in report["placement"] if not p["ok"])
    eq = cells["equal_time"]
    pow_points = {arm: pow_cells[(arm, eq["level"], "rate", eq["pow_k"])]
                  for arm in cells["pow"]["arms"]
                  if (arm, eq["level"], "rate", eq["pow_k"]) in pow_cells}
    report["equal_time"] = None
    report["equal_time_gate"] = None
    report["record"] = None
    if equal_vdf is not None and pow_points:
        report["equal_time"] = {
            "level": eq["level"], "t": equal_vdf["t"],
            "vdf": {"mean_s": equal_vdf["eval"]["mean"], "n": equal_vdf["eval"]["n"],
                    "ci95_s": equal_vdf["eval"]["ci95_mean"], "run": equal_vdf["run"]},
            "pow": {arm: {"mean_s": cell["time_to_solution"]["mean_s"],
                          "n": cell["time_to_solution"]["n"],
                          "ci95_s": cell["time_to_solution"]["ci95_s"], "run": cell["run"]}
                    for arm, cell in pow_points.items()}}
        run = {"run_id": manifest["run_id"],
               "host_fingerprint": manifest["host"]["hostname_fingerprint"],
               "measured_utc": manifest["measured_utc"],
               "c_ref_candidates": cells["c_ref_candidates"],
               "c_client_evaluator": cells["c_client_evaluator"],
               "labels": manifest["evaluator_labels"],
               "host_cpufreq": manifest["host"].get("cpufreq"),
               "in_node_record": in_node_block(manifest),
               "clock_regime": manifest.get("clock_regime")}
        report["record"] = t_level_record(run, slopes, report["equal_time"])
        report["equal_time_gate"] = seed_arms.equal_time_gate(
            report["record"], seed_arms.derive_t_levels(report["record"]))
        if manifest["levels_overridden"]:
            report["warnings"].append(f"levels {manifest['levels_overridden']} are overridden "
                                      "(a smoke): the record fails the gate by construction")
    # the owner's item 5 (2026-10-27), from this run's slopes
    c, ref = report["c"]["all"], report["c"]["c_ref"]
    client = c[cells["c_client_evaluator"]]
    report["notes"] = [f"c_client / c_ref = {client / ref['s_per_squaring']:.2f} (library "
                       f"{client * 1e6:.3f} us, {ref['evaluator']} "
                       f"{ref['s_per_squaring'] * 1e6:.3f} us per squaring)"]
    if "gmpy2-loop" in c:
        report["notes"].append(f"the gmpy2 loop measured {c['gmpy2-loop'] * 1e6:.3f} us per "
                               "squaring")
    report["notes"].append(P052_NOTE)
    report["frequency"] = _frequency(manifest["frequency_csv"])
    report["time"] = {"projected": manifest["projected_s"],
                      "elapsed_s": round(sum(r["elapsed_s"] for r in manifest["runs"]), 1),
                      "cells_estimate": cells.get("time_estimate")}
    return report


def _fmt(x, unit=1.0, digits=4):
    return "n/a" if x is None else f"{x / unit:.{digits}g}"


def _fmt_ci(ci):
    return "[n/a]" if not ci else f"[{_fmt(ci[0])}, {_fmt(ci[1])}]"


def report_text(report):
    """The report as plain text."""
    c = report["c"]
    lines = [f"cores-vs-time report {report['run_id']} ({report['label']})",
             f"host: {report['host']['cpu_model']}; commit {report['host']['git_commit']}",
             "c, seconds per squaring: " + ", ".join(f"{e} {v:.6g}" for e, v in c["all"].items()),
             f"c_ref = {c['c_ref']['evaluator']} {c['c_ref']['decimal']} (candidates "
             f"{c['c_ref']['candidates']}); c_client = {c['c_client']['evaluator']} "
             f"{c['c_client']['decimal']}",
             f"levels: {report['levels']} (overridden: {report['levels_overridden'] or 'none'})",
             "", "VDF: eval mean [95 % CI], s; ratio to the one-core cell"]
    for e in report["vdf"]:
        ratio = e["ratio_to_k1"]
        lines.append(f"  {e['evaluator']:13} {e['level']} T={e['t']:<9} k={e['k']:<3} "
                     f"{_fmt(e['eval']['mean'])} {_fmt_ci(e['eval']['ci95_mean'])} "
                     f"n={e['eval']['n']}"
                     + (f"  ratio {ratio['value']:.4f}" if ratio else ""))
    lines += ["", "PoW: time to solution mean [95 % CI], s (estimator); work rate per s"]
    for p in report["pow"]:
        t = p["time_to_solution"]
        lines.append(f"  {p['arm']:8} {p['level']} W={p['w']:<9} k={p['k']:<3} "
                     f"{_fmt(t['mean_s'])} {_fmt_ci(t['ci95_s'])} n={t['n']} ({p['estimator']}); "
                     f"rate {_fmt(p['rate']['rate_per_s'])}"
                     + (f"; consistency {p['consistency']['passed']}" if p["consistency"] else ""))
    lines += ["", "S(k), the headline mean ratio [95 % CI]; the work-rate ratio beside it"]
    for s in report["speedups"]:
        lines.append(f"  {s['arm']:8} {s['level']} {s['estimator']:6} k={s['k']:<3} "
                     f"S {_fmt(s['S'])} {_fmt_ci(s['ci95'])} ({s['basis']}); work-rate ratio "
                     f"{_fmt(s['work_rate_ratio']['value'])}")
    gate = report["equal_time_gate"]
    lines += ["", f"equal time: {report['equal_time']}",
              f"gate: {'pass' if gate and gate['passed'] else 'fail'} "
              f"{gate['problems'] if gate else 'no equal-time point'}",
              f"placement (A2 condition 5): "
              f"{'all ok' if all(p['ok'] for p in report['placement']) else 'PROBLEMS'}",
              f"time: projected {report['time']['projected']}, elapsed "
              f"{report['time']['elapsed_s']} s", "", "notes:"]
    lines += [f"  {n}" for n in report["notes"]]
    lines += ["", "warnings:"] + [f"  {w}" for w in report["warnings"] or ["none"]]
    return "\n".join(lines) + "\n"


def write_report(manifest_path):
    """Writes the report, its text, the figure inputs and the T-level record next to the
    manifest (exclusively). Returns their paths."""
    manifest_path = pathlib.Path(manifest_path)
    run_id = json.loads(manifest_path.read_text())["run_id"]
    out = manifest_path.parent
    paths = {"report": out / f"{run_id}_report.json", "report_text": out / f"{run_id}_report.txt",
             "figure": out / f"{run_id}_figure.csv"}
    existing = [str(p) for p in [*paths.values(), out / f"{run_id}_t_level_record.json"]
                if p.exists()]
    if existing:
        raise SystemExit(f"output exists and is never overwritten: {', '.join(existing)}")
    report = build_report(manifest_path)
    if report["record"] is not None:
        paths["record"] = out / f"{run_id}_t_level_record.json"
        with open(paths["record"], "x") as fh:
            fh.write(json.dumps(report["record"], indent=1) + "\n")
        seed_arms.read_t_level_record(paths["record"])           # B1's reader accepts it
    with open(paths["report"], "x") as fh:
        fh.write(json.dumps(report, indent=1, default=str) + "\n")
    with open(paths["report_text"], "x") as fh:
        fh.write(report_text(report))
    with open(paths["figure"], "x", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIGURE_FIELDS)
        writer.writeheader()
        writer.writerows(figure_rows(report))
    return {key: str(path) for key, path in paths.items()}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog=__doc__)
    p.add_argument("--manifest", required=True, help="a cores_vs_time.py <run-id>_manifest.json")
    args = p.parse_args(argv)
    for key, path in write_report(args.manifest).items():
        print(f"{key}: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
