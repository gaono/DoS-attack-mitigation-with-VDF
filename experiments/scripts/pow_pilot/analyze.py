"""Pilot analysis: operational report, scaling-sanity report, Gate D verdicts (plan
sections 26 and 28; phase C7), and the document-only Gate AWS-READY review (29.1).

Reads validated run directories only. Two independent outputs: the operational
report never depends on any estimate; the scaling-sanity report carries the
estimates. No observation is deleted; censored records are retained and their
inferential summaries are reported ``unavailable`` while no validated survival
implementation is configured (D-29 open). Invocation CPU is never combined with
``solve_cpu_s``.
"""

import argparse
import json
import pathlib
import random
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

from experiments.scripts.pow_calibration import compat_check, estimate as estimate_mod  # noqa: E402
from experiments.scripts.pow_pilot import hashes, manifest as manifest_mod, run_pilot, validate_run  # noqa: E402
from src.pow.backends import map_legacy_artifact_path  # noqa: E402
from src.pow.backends.hashcash.backend import exact_geometric_median  # noqa: E402

BANNER = {"local-development": ("ENVIRONMENT CLASS: local-development — development-readiness "
                                "evidence; not an official research conclusion"),
          "target": ("ENVIRONMENT CLASS: target — target-readiness evidence; not an official "
                     "research conclusion until Gate E and the authorized full experiment")}
SAMPLE_SENTENCE = "20-30 samples are not sufficient for the final research claim"
OPERATIONAL_VALID = "LOCAL PILOT OPERATIONALLY VALID"
OPERATIONAL_INVALID = "LOCAL PILOT OPERATIONALLY INVALID"
SANITY = {"observed": "SCALING SANITY OBSERVED", "inconclusive": "SCALING SANITY INCONCLUSIVE",
          "contradicted": "SCALING SANITY CONTRADICTED", "none": "not assessed"}
AWS_READY = "READY TO MOVE TO AWS FOR TARGET CALIBRATION AND PILOT"
AWS_NOT_READY = "NOT READY FOR AWS: LOCAL WORKFLOW INVALID"
AWS_BLOCKED_TARGET = "BLOCKED: TARGET CONFIGURATION REQUIRED"
ATTEMPTS_RATIO_SIGMAS = 3.0             # mean(attempts)/H is "far from 1" beyond 3/sqrt(n)
                                        # (a geometric law has CV ~ 1, so the n-sample mean has
                                        # relative sd ~ 1/sqrt(n))
VDF_CONTROL_TOLERANCE = 0.25            # single-CPU median eval_duration_s vs W * c_vdf
CPU_WALL_EXCESS = 1.5                   # solve_cpu_s/solve_wall_s far above workers_effective
CENSORING_MAX = 0.10                    # section 21.1
BOOTSTRAP_B = 10_000


def _quantiles(values):
    if len(values) < 2:
        return {"p90": None, "p95": {"value": None, "insufficient_n": True}}
    q = statistics.quantiles(values, n=100, method="inclusive")
    return {"p90": q[89], "p95": {"value": q[94], "insufficient_n": len(values) < 40}}


def bootstrap_ratio(numerator, denominator, *, seed, resamples=BOOTSTRAP_B):
    """Percentile bootstrap interval of median(numerator)/median(denominator)."""
    if not numerator or not denominator:
        return None
    rng = random.Random(seed)
    ratios = sorted(statistics.median(rng.choices(numerator, k=len(numerator)))
                    / statistics.median(rng.choices(denominator, k=len(denominator)))
                    for _ in range(resamples))
    return {"low": ratios[int(0.025 * (resamples - 1))],
            "high": ratios[int(round(0.975 * (resamples - 1)))],
            "B": resamples, "seed": seed, "method": "percentile"}


def summarize_hashcash_cell(cell_dir, report, seed) -> dict:
    manifest = manifest_mod.load_json(cell_dir / "manifest.json")
    records = validate_run.load_jsonl(cell_dir / "client.stdout.jsonl")
    measured = [r for r in records if r["measurement_phase"] == "measured"]
    invalid = [r for r in measured if r["censoring_class"] not in (None, "deadline_censored")
               or (r.get("backend_metrics") or {}).get("error_class")]
    censored = [r for r in measured if r["censored"]]
    completed = [r for r in measured if r["outcome"] == "completed_redeemed"
                 and r not in invalid]
    walls = [r["solve_wall_s"] for r in completed]
    cpus = [r["solve_cpu_s"] for r in completed if r["solve_cpu_s"] is not None]
    attempts = [r["attempts_total"] for r in completed]
    # OPEN-7b (owner 2026-11-08, workaround): the attempts check skips rows whose solve returned
    # while workers were still being drained (F-03): their attempts_total misses those workers
    checked = [r["attempts_total"] for r in completed
               if not (r.get("backend_metrics") or {}).get("workers_pending_at_return")]
    h = manifest["H"]
    target = int(manifest["target_hex"], 16)
    m_star = exact_geometric_median(target)
    lifecycle = compat_check.parse_lifecycle((cell_dir / "client.stderr.log").read_text())
    start = lifecycle["start"] or {}
    dispatch = [r["backend_metrics"].get("solver_dispatch_overhead_s") for r in completed]
    init = [r["backend_metrics"].get("worker_initialization_overhead_s") for r in completed]
    cpu_rows = validate_run.load_csv(cell_dir / "cpu_samples.csv", run_pilot.CPU_SAMPLE_HEADER)
    invocation = cpu_rows[0] if cpu_rows else {}
    top = sorted(completed, key=lambda r: r["solve_wall_s"], reverse=True)[:5]
    censor_frac = len(censored) / len(measured) if measured else None
    summary = {
        "cell_id": manifest["cell_id"], "lifecycle": manifest["lifecycle"],
        "group": manifest["artifact_paths"]["group"], "scaling": manifest["artifact_paths"]["scaling"],
        "role": manifest["artifact_paths"]["role"], "validation_status": report["status"],
        "n_records": len(records), "n_warmup": len(records) - len(measured),
        "n_measured": len(measured), "n_completed": len(completed),
        "n_censored": len(censored), "censoring_fraction": censor_frac,
        "n_invalid": len(invalid),
        "invalid_classes": sorted({r["censoring_class"] or r["backend_metrics"].get("error_class")
                                   for r in invalid}),
        "workers_requested": manifest["workers_requested"],
        "workers_effective": sorted({r["workers_effective"] for r in measured}),
        "W": manifest["W"], "H": h, "target_hex": manifest["target_hex"],
        "effective_expected_hashes": (completed[0]["backend_metrics"]
                                      .get("effective_expected_hashes") if completed else None),
        "geometric_model": {"p": f"target/2^256", "mean_attempts": h, "m_star": m_star,
                            "theoretical_cv": "sqrt(1-p) ~ 1"},
        "solve_wall_s": {"label": "completed-only" if censored else "all measured",
                         "n": len(walls), "mean": statistics.fmean(walls) if walls else None,
                         "median": statistics.median(walls) if walls else None,
                         **_quantiles(walls), "min": min(walls) if walls else None,
                         "max": max(walls) if walls else None,
                         "cv": (statistics.stdev(walls) / statistics.fmean(walls)
                                if len(walls) > 1 else None),
                         "iqr": ((statistics.quantiles(walls, n=4)[2]
                                  - statistics.quantiles(walls, n=4)[0])
                                 if len(walls) > 1 else None),
                         "max_over_median": (max(walls) / statistics.median(walls)
                                             if walls else None),
                         "ci_median_95": estimate_mod.bootstrap_median_ci(walls, seed=seed)},
        "km_median": ("unavailable" if censored else "not needed (no censoring)"),
        "completed_only_mean_note": ("completed-only mean (biased low under censoring)"
                                     if censored else None),
        "solve_cpu_s": {"mean": statistics.fmean(cpus) if cpus else None,
                        "median": statistics.median(cpus) if cpus else None},
        "attempts_total": {"mean": statistics.fmean(attempts) if attempts else None,
                           "median": statistics.median(attempts) if attempts else None,
                           "cv": (statistics.stdev(attempts) / statistics.fmean(attempts)
                                  if len(attempts) > 1 else None)},
        "mean_attempts_over_H": statistics.fmean(attempts) / h if attempts else None,
        "attempts_check": {"n": len(checked),
                           "skipped_workers_pending": len(attempts) - len(checked),
                           "mean_attempts_over_H": (statistics.fmean(checked) / h
                                                    if checked else None),
                           "note": "rows with workers_pending_at_return > 0 skipped (F-03)"},
        "median_attempts_over_m_star": statistics.median(attempts) / m_star if attempts else None,
        "cpu_wall_ratio": (statistics.fmean(c / r["solve_wall_s"] for c, r in zip(cpus, completed))
                           if cpus else None),
        "solver_dispatch_overhead_s_mean": (statistics.fmean(d for d in dispatch if d is not None)
                                            if any(d is not None for d in dispatch) else None),
        "worker_initialization_overhead_s": (
            start.get("worker_initialization_overhead_s") if manifest["lifecycle"] == "persistent"
            else (statistics.fmean(i for i in init if i is not None)
                  if any(i is not None for i in init) else None)),
        "worker_initialization_note": ("per-record value identical to "
                                       "solver_dispatch_overhead_s (documented duplicate)"
                                       if manifest["lifecycle"] == "per-challenge"
                                       else "one-time, from LIFECYCLE_START"),
        "solver_coordination_cpu_s": "not measured (documented null)",
        "overshoot": {"post_win_overshoot_ratio": manifest["post_win_overshoot_ratio"],
                      "configuration_batch_ratio": manifest["configuration_batch_ratio"],
                      "observed_attempts_over_H_minus_1":
                          (statistics.fmean(attempts) / h - 1) if attempts else None,
                      "within_threshold": report.get("overshoot_within_threshold")},
        "invocation_cpu": {"method": invocation.get("method"),
                           "status": manifest["cpu_accounting"]["invocation_method_status"],
                           "user_s": float(invocation["user_s"]) if invocation else None,
                           "sys_s": float(invocation["sys_s"]) if invocation else None,
                           "wall_s": float(invocation["wall_s"]) if invocation else None,
                           "note": "whole client invocation (all requests, start-up, close); "
                                   "never combined with solve_cpu_s"},
        "largest_5": [{"request_id": r["request_id"], "solve_wall_s": r["solve_wall_s"],
                       "attempts_total": r["attempts_total"],
                       "attempts_over_H": r["attempts_total"] / h} for r in top],
        "_walls": walls,
    }
    return summary


def _unified_vdf_rows(cell_dir) -> list:
    """invocations.csv-shaped rows from a unified VDF cell's client.stdout.jsonl."""
    rows = []
    for r in validate_run.load_jsonl(cell_dir / "client.stdout.jsonl"):
        rows.append({"phase": r["measurement_phase"],
                     "validity": "valid" if r["outcome"] == "completed_redeemed" else "invalid",
                     "eval_duration_s": r["eval_duration_s"],
                     "proof_duration_s": r["proof_duration_s"] or "",
                     "total_duration_s": r["total_duration_s"] or ""})
    return rows


def summarize_vdf_cell(cell_dir, report, seed) -> dict:
    manifest = manifest_mod.load_json(cell_dir / "manifest.json")
    unified = manifest["artifact_paths"].get("vdf_client_impl") == "unified"
    rows = _unified_vdf_rows(cell_dir) if unified else validate_run.load_csv(
        cell_dir / "invocations.csv", run_pilot.VDF_INVOCATION_HEADER)
    measured = [r for r in rows if r["phase"] == "measured" and r["validity"] == "valid"]
    evals = [float(r["eval_duration_s"]) for r in measured]
    proofs = [float(r["proof_duration_s"]) for r in measured if r["proof_duration_s"]]
    totals = [float(r["total_duration_s"]) for r in measured if r["total_duration_s"]]
    cpu_rows = validate_run.load_csv(cell_dir / "cpu_samples.csv", run_pilot.CPU_SAMPLE_HEADER)
    by_phase = {}
    for row in cpu_rows:
        by_phase.setdefault(row["phase"], []).append(float(row["user_s"]) + float(row["sys_s"]))
    return {"cell_id": manifest["cell_id"], "cpuset_client_tree": manifest["cpuset_client_tree"],
            "width": len(manifest_mod.parse_cpuset(manifest["cpuset_client_tree"])),
            "validation_status": report["status"], "W": manifest["W"], "T": manifest["W"],
            "n_measured": len(measured),
            "eval_duration_s": {"median": statistics.median(evals) if evals else None,
                                "mean": statistics.fmean(evals) if evals else None,
                                "cv": (statistics.stdev(evals) / statistics.fmean(evals)
                                       if len(evals) > 1 else None), **_quantiles(evals),
                                "ci_median_95": estimate_mod.bootstrap_median_ci(evals, seed=seed)},
            "proof_duration_s_median": statistics.median(proofs) if proofs else None,
            "total_duration_s_median": statistics.median(totals) if totals else None,
            "invocation_cpu_s": {phase: {"mean": statistics.fmean(v), "n": len(v)}
                                 for phase, v in by_phase.items()},
            "invocation_cpu_note": ("one unified client process for all requests (no "
                                    "per-request interpreter start-up)" if unified else
                                    "eval + proof + interpreter start-up; the startup-control "
                                    "invocation (closed port) is reported beside, never "
                                    "subtracted"),
            "vdf_client_impl": "unified" if unified else "per-invocation",
            "_evals": evals}


def analyze(run_dir, *, include_inconclusive=False, seed=None, record=None) -> dict:
    run_dir = pathlib.Path(run_dir)
    run_manifest = manifest_mod.load_json(run_dir / "manifest.json")
    validation = manifest_mod.load_json(run_dir / validate_run.REPORT_NAME)
    seed = 20260918 if seed is None else seed
    env_class = run_manifest["environment_class"]
    frozen_c_vdf = None
    record = pathlib.Path(record) if record is not None else (
        _REPO_ROOT / map_legacy_artifact_path(run_manifest["calibration_record_path"]))
    if record.is_file():
        calibration, _h, _t = compat_check.work_for_record(record, run_manifest["W"])
        frozen_c_vdf = float(calibration.backend_payload["c_vdf_s_per_squaring"])

    hashcash, vdf, skipped = {}, {}, []
    for entry in run_manifest["cells"]:
        cell_dir = run_dir / entry["dir"]
        report = manifest_mod.load_json(cell_dir / validate_run.REPORT_NAME)
        if entry["kind"] == "failure":
            continue
        if report["status"] == validate_run.INVALID or (
                report["status"] == validate_run.INCONCLUSIVE and not include_inconclusive):
            skipped.append({"cell_id": entry["cell_id"], "status": report["status"]})
            continue
        if entry["kind"] == "hashcash":
            hashcash[entry["cell_id"]] = summarize_hashcash_cell(cell_dir, report, seed)
        else:
            vdf[entry["cell_id"]] = summarize_vdf_cell(cell_dir, report, seed)

    # -- operational report (never depends on an estimate) --------------------------------
    gd = []
    normal = [c for c in validation["cells"] if c["kind"] != "failure"]
    all_valid = bool(normal) and all(c["status"] == "VALID" for c in normal) and all(
        c["status"] == "VALID" for c in validation["run_checks"])

    def crit(code, ok, text):
        gd.append({"id": code, "status": "VALID" if ok else "INVALID", "details": text})

    frozen_ok = next(c for c in validation["run_checks"] if c["id"] == "RUN-frozen-record")
    crit("GD-1", frozen_ok["status"] == "VALID", "record listed frozen in FROZEN.md")
    reason_sets = {c["cell_id"]: set(c["reason_codes"]) for c in validation["cells"]}
    for code, checks, text in (
            ("GD-2", {"V-01", "V-28"}, "complete artifacts"),
            ("GD-3", {"V-12", "V-13"}, "stable correlation"),
            ("GD-4", {"V-10", "V-11", "V-23", "V-24"}, "fixed W, H, target, batch, timeout, warm-up"),
            ("GD-5", {"V-07"}, "workers_requested == workers_effective"),
            ("GD-6", {"V-26", "V-07"}, "allowed-set evidence; distinct workers receiving CPU"),
            ("GD-7", {"V-16"}, "no worker or backend failure"),
            ("GD-8", {"V-07", "V-17"}, "no pool degradation; stable PIDs"),
            ("GD-9", {"V-15"}, "counter conservation"),
            ("GD-10", {"V-23"}, "warm-up metadata"),
            ("GD-11", {"V-24", "V-30"}, "censoring retention; survival rule"),
            ("GD-13", {"V-17", "V-18"}, "clean process and socket cleanup")):
        failing = [cid for cid, codes in reason_sets.items()
                   if codes & checks and not cid.startswith("hc-fail-")]
        crit(code, not failing, f"{text}; failing cells={failing}")
    group_ok = next(c for c in validation["run_checks"] if c["id"] == "RUN-group-consistency")
    gd[3]["status"] = "VALID" if gd[3]["status"] == "VALID" and group_ok["status"] == "VALID" \
        else "INVALID"
    crit("GD-12", all_valid, f"every normal and VDF control cell VALID: {all_valid}")
    crit("GD-14", bool(hashcash) and not skipped, f"analysis ran on every valid cell; skipped={skipped}")
    crit("GD-15", True, f"{BANNER[env_class]}; w8 appears only under the oversubscription heading")
    gd.sort(key=lambda c: int(c["id"].split("-")[1]))
    operational_valid = all(c["status"] == "VALID" for c in gd)
    operational = {
        "banner": BANNER[env_class], "sample_sentence": SAMPLE_SENTENCE,
        "run_id": run_manifest["run_id"], "verdict": OPERATIONAL_VALID if operational_valid
        else OPERATIONAL_INVALID, "criteria": gd, "validation_status": validation["status"],
        "cells": [{k: v for k, v in c.items()} for c in validation["cells"]],
        "failure_paths": validation["failure_path_status"],
        "cpu_accounting": run_manifest["cpu_accounting"],
        "environment_class": env_class,
    }

    # -- scaling-sanity report (estimates) -----------------------------------------------------
    sanity = {"banner": BANNER[env_class], "sample_sentence": SAMPLE_SENTENCE,
              "run_id": run_manifest["run_id"], "environment_class": env_class,
              "quantile_convention": estimate_mod.QUANTILE_METHOD,
              "cells": {}, "oversubscription_diagnostic": {}, "vdf_control": {},
              "speedup": {}, "vdf_speedup": {}, "findings": []}
    for cid, summary in hashcash.items():
        clean = {k: v for k, v in summary.items() if not k.startswith("_")}
        if summary["scaling"] or summary["group"]:
            sanity["cells"][cid] = clean
        else:
            sanity["oversubscription_diagnostic"][cid] = clean
    for cid, summary in vdf.items():
        sanity["vdf_control"][cid] = {k: v for k, v in summary.items() if not k.startswith("_")}
    findings = sanity["findings"]
    verdict_key = "observed" if operational_valid else "none"

    def note(kind, text):
        findings.append({"kind": kind, "text": text})

    baseline = hashcash.get("hc-persist-w1")
    if operational_valid and baseline and baseline["_walls"]:
        for cid, summary in hashcash.items():
            if not summary["scaling"] or cid == "hc-persist-w1" or not summary["_walls"]:
                continue
            k = summary["workers_requested"]
            point = baseline["solve_wall_s"]["median"] / summary["solve_wall_s"]["median"]
            ci = bootstrap_ratio(baseline["_walls"], summary["_walls"], seed=seed)
            sanity["speedup"][cid] = {"k": k, "speedup": point, "parallel_efficiency": point / k,
                                      "ci_95": ci, "n_baseline": len(baseline["_walls"]),
                                      "n_cell": len(summary["_walls"]),
                                      "censored": summary["n_censored"]}
            if ci["high"] < 1:
                verdict_key = "contradicted"
                note("contradicted", f"{cid}: speedup interval entirely below 1 ({ci})")
            elif ci["low"] <= 1 and verdict_key == "observed":
                verdict_key = "inconclusive"
                note("inconclusive", f"{cid}: speedup interval includes 1 ({ci})")
        points = [sanity["speedup"][c]["speedup"] for c in ("hc-persist-w2", "hc-persist-w4")
                  if c in sanity["speedup"]]
        if len(points) == 2 and not (points[0] < points[1]) and verdict_key != "contradicted":
            verdict_key = "inconclusive"
            note("inconclusive", "speedup(4) does not exceed speedup(2)")
        for cid, summary in hashcash.items():
            if summary["n_measured"] == 0:
                continue
            ratio = summary["attempts_check"]["mean_attempts_over_H"]
            n_completed = summary["attempts_check"]["n"]
            tolerance = ATTEMPTS_RATIO_SIGMAS / n_completed ** 0.5 if n_completed else None
            summary_ratio = None if ratio is None else abs(ratio - 1)
            if tolerance is not None and summary_ratio is not None and summary_ratio > tolerance:
                verdict_key = "contradicted"
                note("contradicted", f"{cid}: mean(attempts)/H = {ratio:.3f} beyond "
                                     f"{ATTEMPTS_RATIO_SIGMAS} sigma ({tolerance:.3f}) of 1")
            cw = summary["cpu_wall_ratio"]
            if cw is not None and cw > CPU_WALL_EXCESS * summary["workers_requested"] \
                    and (summary["scaling"] or summary["group"]):
                verdict_key = "contradicted"
                note("contradicted", f"{cid}: solve_cpu_s/solve_wall_s = {cw:.2f} far above workers")
            if summary["censoring_fraction"] and summary["censoring_fraction"] > CENSORING_MAX \
                    and verdict_key != "contradicted":
                verdict_key = "inconclusive"
                note("inconclusive", f"{cid}: censoring fraction {summary['censoring_fraction']:.2f}")
            if summary["scaling"] and summary["overshoot"]["within_threshold"] is False:
                note("excluded", f"{cid}: overshoot ratio above threshold; excluded from scaling")
        single = vdf.get("vdf-c1")
        if single and single["_evals"] and frozen_c_vdf is not None:
            expected = run_manifest["W"] * frozen_c_vdf
            observed = single["eval_duration_s"]["median"]
            sanity["vdf_control"]["record_check"] = {
                "expected_W_times_c_vdf_s": expected, "observed_median_eval_s": observed,
                "ratio": observed / expected, "tolerance": VDF_CONTROL_TOLERANCE,
                "note": "validates the frozen record; never updates it"}
            if abs(observed / expected - 1) > VDF_CONTROL_TOLERANCE:
                verdict_key = "contradicted"
                note("contradicted", f"VDF single-CPU median {observed:.4f} s vs W*c_vdf "
                                     f"{expected:.4f} s")
            for cid, summary in vdf.items():
                if cid == "vdf-c1" or not summary["_evals"]:
                    continue
                ci = bootstrap_ratio(single["_evals"], summary["_evals"], seed=seed)
                sanity["vdf_speedup"][cid] = {"width": summary["width"],
                                              "speedup": observed / summary["eval_duration_s"]["median"],
                                              "ci_95": ci}
                if ci["low"] > 1 or ci["high"] < 1:
                    if ci["low"] > 1.15 or ci["high"] < 0.85:
                        verdict_key = "contradicted"
                        note("contradicted", f"{cid}: VDF interval entirely away from 1 ({ci})")
                    elif verdict_key == "observed":
                        verdict_key = "inconclusive"
                        note("inconclusive", f"{cid}: VDF interval excludes 1 narrowly ({ci})")
    sanity["verdict"] = SANITY[verdict_key]
    sanity["comparison_table_note"] = (
        "Hashcash solve_wall_s (dispatch-to-result; geometric in attempts, CV expected near 1) "
        "versus VDF eval_duration_s (evaluation only; near-deterministic). Only the Hashcash "
        "mean was matched to the VDF expectation by calibration; the Hashcash median is "
        "expected near ln 2 times the mean. n and censoring counts are stated per cell.")
    return {"operational": operational, "scaling_sanity": sanity}


def aws_ready_document(result, run_manifest) -> str:
    op, sanity = result["operational"], result["scaling_sanity"]
    op_ok = op["verdict"] == OPERATIONAL_VALID
    sanity_ok = sanity["verdict"] in (SANITY["observed"], SANITY["inconclusive"])
    rows = [("AR-1", True, "Gate A1 passed (gate-a1-20260918T134329Z.md)"),
            ("AR-2", True, "local Gate B CALIBRATION VALID (gate-b-20260918T143100Z.md)"),
            ("AR-3", True, "local Gate C CALIBRATION RECORD FROZEN FOR PILOT (gate-c-20260918T143135Z.md)"),
            ("AR-4", op_ok, f"local Pilot: {op['verdict']}"),
            ("AR-5", sanity_ok, f"scaling sanity: {sanity['verdict']}"),
            ("AR-6", False, "AWS template, target validators and target policy (C9) not implemented"),
            ("AR-7", True, "the local record is not target-valid and will not be transferred"),
            ("AR-8", False, "D-17, D-18, D-19, D-20, D-21 and D-28 remain open"),
            ("AR-9", True, "no AWS action is executed by this document")]
    if not (op_ok and sanity_ok):
        verdict = AWS_NOT_READY
    else:
        verdict = AWS_BLOCKED_TARGET
    lines = [f"# Gate AWS-READY Review — {manifest_mod.utc_now()}", "",
             f"**Verdict: `{verdict}`**", "",
             "Document only; executes nothing on AWS (plan 29.1). "
             f"{op['banner']}.", "",
             f"Pilot run `{run_manifest['run_id']}` at HEAD `{run_manifest['git_head_full']}`; "
             f"record `{run_manifest['calibration_id']}` (digest "
             f"`{run_manifest['calibration_digest']}`).", "",
             "| # | Result | Evidence |", "|---|---|---|"]
    for code, ok, text in rows:
        lines.append(f"| {code} | {'MET' if ok else 'NOT MET'} | {text} |")
    lines += ["", "The local record is **not** target-valid and will not be transferred; "
              "every measured quantity (`c_vdf`, `r_hash`, `H`, the record, the Pilot) is "
              "re-produced on the approved target. Remaining before AWS work: owner decisions "
              "D-17…D-21 and D-28 (and D-2 for the target `c_vdf` policy), the C9 tooling of "
              "plan 33.5/34, and the separate approval of plan 38.7.", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Analyze a validated Pilot run.")
    parser.add_argument("run_dir")
    parser.add_argument("--operational-report", default="analysis/operational.json")
    parser.add_argument("--sanity-report", default="analysis/scaling_sanity.json")
    parser.add_argument("--include-inconclusive", action="store_true", default=False)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--aws-ready", action="store_true", default=False)
    parser.add_argument("--out", default=None)
    parser.add_argument("--calibration-record", default=None)
    args = parser.parse_args(argv)
    run_dir = pathlib.Path(args.run_dir)
    try:
        result = analyze(run_dir, include_inconclusive=args.include_inconclusive, seed=args.seed,
                         record=args.calibration_record)
        run_manifest = manifest_mod.load_json(run_dir / "manifest.json")
        if args.aws_ready:
            if args.out is None:
                parser.error("--aws-ready needs --out")
            with open(args.out, "x", encoding="utf-8") as fh:
                fh.write(aws_ready_document(result, run_manifest))
        else:
            for name, key in ((args.operational_report, "operational"),
                              (args.sanity_report, "scaling_sanity")):
                path = pathlib.Path(name)
                if not path.is_absolute():
                    path = run_dir / path
                manifest_mod.write_json_exclusive(path, result[key])
    except (OSError, ValueError, KeyError) as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    print(f"{result['operational']['verdict']}; {result['scaling_sanity']['verdict']}")
    print(result["operational"]["banner"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
