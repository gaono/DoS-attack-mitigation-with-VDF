"""Tests for the Pilot analysis and Gate D verdict logic (readiness plan sections 26,
28, 29.1; phase C7). Synthetic cells with known statistics are built from the short
real Pilot of ``test_pow_pilot_validators`` by rewriting client records."""

import json
import shutil
import statistics

import pytest

from experiments.scripts.pow_pilot import analyze, manifest as manifest_mod, run_pilot, validate_run
from tests.pow.tooling import pilot_failure_diag
from tests.pow.tooling.test_pow_pilot_validators import (  # noqa: F401 (fixture chain)
    frozen, pilot, stage)
from tests.pow.tooling.test_pow_pilot_validators import CELLS


def _validated_copy(pilot, frozen, tmp_path, mutate=None):
    run_dir = tmp_path / "run"
    shutil.copytree(pilot["run_dir"], run_dir)
    for report in run_dir.rglob(validate_run.REPORT_NAME):
        report.unlink()
    if mutate is not None:
        mutate(run_dir)
    validate_run.validate_run(run_dir, frozen_md=frozen["frozen_md"],
                              vdf_params_sha256=pilot["params_sha"], record=frozen["record"])
    return run_dir


def _set_walls(run_dir, cell_id, walls, attempts_scale=1.0):  # None keeps the real attempts
    path = run_dir / "cells" / cell_id / "client.stdout.jsonl"
    records = validate_run.load_jsonl(path)
    measured = [r for r in records if r["measurement_phase"] == "measured"]
    assert len(measured) == len(walls)
    for record, wall in zip(measured, walls):
        record["solve_wall_s"] = wall
        record["total_duration_s"] = wall + 0.001
        record["solve_cpu_s"] = wall * record["workers_effective"]
    if attempts_scale is not None:  # pin attempts_total to attempts_scale * H (real solves are
        h = json.loads((run_dir / "cells" / cell_id / "manifest.json").read_text())["H"]  # geometric:
        m = json.loads((run_dir / "cells" / cell_id / "manifest.json").read_text())      # 3 draws vary)
        for record in measured:
            new = int(h * attempts_scale)
            per = record["backend_metrics"]["hashes_attempted_per_worker"]
            record["backend_metrics"]["hashes_attempted_per_worker"] = \
                [new // len(per)] * (len(per) - 1) + [new - (new // len(per)) * (len(per) - 1)]
            record["attempts_total"] = record["hashes_attempted_total"] = new
        assert m["H"] == h
    path.write_text("".join(json.dumps(r) + "\n" for r in records))


def _set_vdf_evals(run_dir, frozen, factor=1.0):
    """Rewrite the VDF control evaluation times to ``factor * W * c_vdf`` (the test record
    was calibrated at a tiny W where fixed overhead dominates, so its c_vdf does not
    extrapolate; the analysis tool is exercised with consistent synthetic values)."""
    import csv
    from experiments.scripts.pow_calibration import compat_check
    manifest = json.loads((run_dir / "manifest.json").read_text())
    cal, _h, _t = compat_check.work_for_record(frozen["record"], manifest["W"])
    expected = manifest["W"] * float(cal.backend_payload["c_vdf_s_per_squaring"])
    for cell in ("vdf-c1", "vdf-c2"):
        path = run_dir / "vdf_control" / cell / "invocations.csv"
        with open(path, newline="") as fh:
            rows = list(csv.DictReader(fh))
        for i, row in enumerate(rows):
            if row["phase"] == "measured":
                row["eval_duration_s"] = repr(expected * factor * (1 + 0.01 * i))
        with open(path, "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)


def test_operational_report_and_verdicts(pilot, frozen, tmp_path):
    run_dir = _validated_copy(pilot, frozen, tmp_path)
    pilot_failure_diag.preserve_on_mismatch(  # failure-only; never changes the outcome
        run_dir, {c["cell_id"]: "VALID" for c in CELLS["cells"]},
        "test_operational_report_and_verdicts")
    result = analyze.analyze(run_dir, record=frozen["record"])
    op = result["operational"]
    assert op["verdict"] == analyze.OPERATIONAL_VALID
    assert sorted(c["id"] for c in op["criteria"]) == sorted(f"GD-{i}" for i in range(1, 16))
    assert all(c["status"] == "VALID" for c in op["criteria"])
    assert op["banner"].startswith("ENVIRONMENT CLASS: local-development")
    assert op["sample_sentence"] == analyze.SAMPLE_SENTENCE
    assert op["failure_paths"] == {"hc-fail-deadline": "VALID", "hc-fail-wrong-nonce": "VALID",
                                   "hc-fail-killed-worker": "VALID"}
    sanity = result["scaling_sanity"]
    assert set(sanity["cells"]) == {"hc-persist-w1", "hc-persist-w2", "hc-perchal-w1"}
    assert sanity["oversubscription_diagnostic"] == {}
    assert "hc-persist-w2" in sanity["speedup"] and "hc-persist-w1" not in sanity["speedup"]
    assert sanity["verdict"] in (analyze.SANITY["observed"], analyze.SANITY["inconclusive"],
                                 analyze.SANITY["contradicted"])
    w1 = sanity["cells"]["hc-persist-w1"]
    assert w1["n_measured"] == 3 and w1["n_censored"] == 0
    assert w1["km_median"] == "not needed (no censoring)"
    assert w1["solver_coordination_cpu_s"] == "not measured (documented null)"
    assert w1["invocation_cpu"]["method"] == "rusage_children_delta"
    assert "never combined" in w1["invocation_cpu"]["note"]
    assert w1["solve_wall_s"]["p95"]["insufficient_n"] is True
    assert sanity["vdf_control"]["record_check"]["note"].startswith("validates the frozen record")
    assert "vdf-c2" in sanity["vdf_speedup"]
    # the two reports are independent files with their own verdicts
    rec = ["--calibration-record", str(frozen["record"])]
    assert analyze.main([str(run_dir), *rec]) == 0
    assert (run_dir / "analysis" / "operational.json").is_file()
    assert (run_dir / "analysis" / "scaling_sanity.json").is_file()
    assert analyze.main([str(run_dir), *rec]) == 3  # never overwritten
    assert analyze.main([str(run_dir), *rec, "--aws-ready", "--out", str(tmp_path / "aws.md")]) == 0
    text = (tmp_path / "aws.md").read_text()
    assert analyze.AWS_BLOCKED_TARGET in text or analyze.AWS_NOT_READY in text
    assert "not target-valid and will not be transferred" in text
    assert analyze.AWS_READY not in text


def test_known_statistics_and_bootstrap_determinism(pilot, frozen, tmp_path):
    run_dir = _validated_copy(pilot, frozen, tmp_path)
    _set_walls(run_dir, "hc-persist-w1", [0.4, 0.5, 0.6])
    _set_walls(run_dir, "hc-persist-w2", [0.2, 0.25, 0.3])
    a = analyze.analyze(run_dir, record=frozen["record"], seed=5)
    b = analyze.analyze(run_dir, record=frozen["record"], seed=5)
    c = analyze.analyze(run_dir, record=frozen["record"], seed=6)
    cell = a["scaling_sanity"]["cells"]["hc-persist-w1"]
    assert cell["solve_wall_s"]["median"] == 0.5 and cell["solve_wall_s"]["mean"] == 0.5
    assert cell["solve_wall_s"]["p90"] == pytest.approx(statistics.quantiles(
        [0.4, 0.5, 0.6], n=100, method="inclusive")[89])
    speed = a["scaling_sanity"]["speedup"]["hc-persist-w2"]
    assert speed["speedup"] == pytest.approx(2.0) and speed["parallel_efficiency"] == pytest.approx(1.0)
    assert speed["ci_95"]["low"] > 1  # the intervals of these fixed samples exclude 1
    assert a["scaling_sanity"]["speedup"] == b["scaling_sanity"]["speedup"]
    assert a["scaling_sanity"]["speedup"]["hc-persist-w2"]["ci_95"] != \
        c["scaling_sanity"]["speedup"]["hc-persist-w2"]["ci_95"]
    assert a["scaling_sanity"]["cells"]["hc-persist-w1"]["largest_5"][0]["solve_wall_s"] == 0.6


def test_scaling_sanity_verdict_boundaries(pilot, frozen, tmp_path):
    # observed: w2 twice as fast, attempts near H, VDF control flat
    run_dir = _validated_copy(pilot, frozen, tmp_path / "obs")
    _set_vdf_evals(run_dir, frozen)
    _set_walls(run_dir, "hc-persist-w1", [0.40, 0.50, 0.60])
    _set_walls(run_dir, "hc-persist-w2", [0.20, 0.25, 0.30])
    _set_walls(run_dir, "hc-perchal-w1", [0.45, 0.55, 0.65])
    sanity = analyze.analyze(run_dir, record=frozen["record"], seed=1)["scaling_sanity"]
    assert sanity["verdict"] == analyze.SANITY["observed"], sanity["findings"]
    # inconclusive: the speedup interval includes 1
    run_dir = _validated_copy(pilot, frozen, tmp_path / "inc")
    _set_vdf_evals(run_dir, frozen)
    _set_walls(run_dir, "hc-persist-w1", [0.4, 0.5, 0.6])
    _set_walls(run_dir, "hc-persist-w2", [0.3, 0.5, 0.7])
    _set_walls(run_dir, "hc-perchal-w1", [0.45, 0.55, 0.65])
    sanity = analyze.analyze(run_dir, record=frozen["record"], seed=1)["scaling_sanity"]
    assert sanity["verdict"] == analyze.SANITY["inconclusive"]
    assert any(f["kind"] == "inconclusive" for f in sanity["findings"])
    # contradicted: the w2 interval lies entirely below 1
    run_dir = _validated_copy(pilot, frozen, tmp_path / "con")
    _set_walls(run_dir, "hc-persist-w1", [0.10, 0.11, 0.12])
    _set_walls(run_dir, "hc-persist-w2", [0.50, 0.55, 0.60])
    sanity = analyze.analyze(run_dir, record=frozen["record"], seed=1)["scaling_sanity"]
    assert sanity["verdict"] == analyze.SANITY["contradicted"]
    # contradicted: mean(attempts)/H far from 1
    run_dir = _validated_copy(pilot, frozen, tmp_path / "att")
    _set_walls(run_dir, "hc-persist-w1", [0.40, 0.50, 0.60], attempts_scale=8.0)
    _set_walls(run_dir, "hc-persist-w2", [0.20, 0.25, 0.30])
    sanity = analyze.analyze(run_dir, record=frozen["record"], seed=1)["scaling_sanity"]
    assert sanity["verdict"] == analyze.SANITY["contradicted"]
    assert any("mean(attempts)/H" in f["text"] for f in sanity["findings"])
    # contradicted: the VDF single-CPU median far from W * c_vdf
    run_dir = _validated_copy(pilot, frozen, tmp_path / "vdf")
    _set_vdf_evals(run_dir, frozen, factor=2.0)
    _set_walls(run_dir, "hc-persist-w1", [0.40, 0.50, 0.60])
    _set_walls(run_dir, "hc-persist-w2", [0.20, 0.25, 0.30])
    sanity = analyze.analyze(run_dir, record=frozen["record"], seed=1)["scaling_sanity"]
    assert sanity["verdict"] == analyze.SANITY["contradicted"]
    assert any("VDF single-CPU median" in f["text"] for f in sanity["findings"])


def _set_pending(run_dir, cell_id, pending):
    path = run_dir / "cells" / cell_id / "client.stdout.jsonl"
    records = validate_run.load_jsonl(path)
    for record in records:
        if record["measurement_phase"] == "measured":
            record["backend_metrics"]["workers_pending_at_return"] = pending
    path.write_text("".join(json.dumps(r) + "\n" for r in records))


def test_the_attempts_check_skips_rows_returned_with_workers_pending(pilot, frozen, tmp_path):
    """OPEN-7b (owner 2026-11-08, workaround): a row whose solve returned while workers were
    still being drained (F-03) misses their attempts, so the attempts check skips it; rows
    without pending workers are still checked."""
    run_dir = _validated_copy(pilot, frozen, tmp_path / "pending")
    _set_vdf_evals(run_dir, frozen)
    _set_walls(run_dir, "hc-persist-w1", [0.40, 0.50, 0.60])
    _set_walls(run_dir, "hc-persist-w2", [0.20, 0.25, 0.30], attempts_scale=8.0)
    _set_walls(run_dir, "hc-perchal-w1", [0.45, 0.55, 0.65])
    _set_pending(run_dir, "hc-persist-w2", 1)
    sanity = analyze.analyze(run_dir, record=frozen["record"], seed=1)["scaling_sanity"]
    w2 = sanity["cells"]["hc-persist-w2"]
    assert w2["mean_attempts_over_H"] == pytest.approx(8.0, rel=1e-6)  # still reported
    assert w2["attempts_check"]["n"] == 0
    assert w2["attempts_check"]["skipped_workers_pending"] == 3
    assert w2["attempts_check"]["mean_attempts_over_H"] is None
    assert not any("mean(attempts)/H" in f["text"] for f in sanity["findings"])
    assert sanity["verdict"] == analyze.SANITY["observed"], sanity["findings"]
    # the same rows without pending workers are checked and contradict
    run_dir = _validated_copy(pilot, frozen, tmp_path / "none")
    _set_vdf_evals(run_dir, frozen)
    _set_walls(run_dir, "hc-persist-w1", [0.40, 0.50, 0.60])
    _set_walls(run_dir, "hc-persist-w2", [0.20, 0.25, 0.30], attempts_scale=8.0)
    _set_walls(run_dir, "hc-perchal-w1", [0.45, 0.55, 0.65])
    _set_pending(run_dir, "hc-persist-w2", 0)
    sanity = analyze.analyze(run_dir, record=frozen["record"], seed=1)["scaling_sanity"]
    assert sanity["cells"]["hc-persist-w2"]["attempts_check"]["n"] == 3
    assert sanity["verdict"] == analyze.SANITY["contradicted"]
    assert any("hc-persist-w2: mean(attempts)/H" in f["text"] for f in sanity["findings"])


def test_censoring_reported_unavailable_never_trimmed(pilot, frozen, tmp_path):
    def censor(run_dir):
        path = run_dir / "cells" / "hc-persist-w2" / "client.stdout.jsonl"
        records = validate_run.load_jsonl(path)
        last = [r for r in records if r["measurement_phase"] == "measured"][-1]
        last.update(outcome="abandoned_deadline", censored=True,
                    censoring_class="deadline_censored", redeemed=False)
        path.write_text("".join(json.dumps(r) + "\n" for r in records))

    run_dir = _validated_copy(pilot, frozen, tmp_path, mutate=censor)
    # the cell is now INVALID for correlation (a verdict without a redeemed record); the
    # analysis refuses it and reports the operational failure
    result = analyze.analyze(run_dir, record=frozen["record"])
    assert result["operational"]["verdict"] == analyze.OPERATIONAL_INVALID
    assert result["scaling_sanity"]["verdict"] == "not assessed"
    assert "hc-persist-w2" not in result["scaling_sanity"]["cells"]
    # a censored record in a VALID cell is retained and summarised as unavailable
    run_dir = _validated_copy(pilot, frozen, tmp_path / "b")
    path = run_dir / "cells" / "hc-persist-w2" / "client.stdout.jsonl"
    records = validate_run.load_jsonl(path)
    measured = [r for r in records if r["measurement_phase"] == "measured"]
    measured[-1].update(censored=True, censoring_class="deadline_censored",
                        outcome="abandoned_deadline")
    verdict_path = run_dir / "cells" / "hc-persist-w2" / "phase_b_verdicts.jsonl"
    verdicts = [v for v in validate_run.load_jsonl(verdict_path)
                if v["handle_digest"] != measured[-1]["handle_digest"]]
    path.write_text("".join(json.dumps(r) + "\n" for r in records))
    verdict_path.write_text("".join(json.dumps(v) + "\n" for v in verdicts))
    for report in run_dir.rglob(validate_run.REPORT_NAME):
        report.unlink()
    status = validate_run.validate_run(run_dir, frozen_md=frozen["frozen_md"],
                                       vdf_params_sha256=pilot["params_sha"],
                                       record=frozen["record"])
    w2 = next(c for c in status["cells"] if c["cell_id"] == "hc-persist-w2")
    assert "V-24" not in w2["reason_codes"]  # censoring flags are consistent
    summary = analyze.analyze(run_dir, include_inconclusive=True, record=frozen["record"])["scaling_sanity"]
    cell = summary["cells"].get("hc-persist-w2") or summary["oversubscription_diagnostic"].get(
        "hc-persist-w2")
    if cell is not None:  # present only when the mutated cell remained analysable
        assert cell["n_censored"] == 1 and cell["km_median"] == "unavailable"
        assert cell["completed_only_mean_note"].startswith("completed-only mean")
        assert cell["n_measured"] == 3  # nothing trimmed


def test_analysis_refuses_invalid_cells(pilot, frozen, tmp_path):
    def break_cell(run_dir):
        (run_dir / "cells" / "hc-persist-w2" / "pow_selector_metrics.json").unlink()

    run_dir = _validated_copy(pilot, frozen, tmp_path, mutate=break_cell)
    result = analyze.analyze(run_dir, record=frozen["record"])
    assert result["operational"]["verdict"] == analyze.OPERATIONAL_INVALID
    assert "hc-persist-w2" not in result["scaling_sanity"]["cells"]
    gd2 = next(c for c in result["operational"]["criteria"] if c["id"] == "GD-2")
    assert gd2["status"] == "INVALID" and "hc-persist-w2" in gd2["details"]
    assert result["scaling_sanity"]["verdict"] == "not assessed"


def test_bootstrap_ratio_and_quantiles():
    ci = analyze.bootstrap_ratio([1.0, 1.1, 0.9], [0.5, 0.55, 0.45], seed=3, resamples=200)
    assert ci["B"] == 200 and ci["low"] <= 2.0 <= ci["high"]
    assert analyze.bootstrap_ratio([], [1.0], seed=3) is None
    assert analyze._quantiles([1.0]) == {"p90": None, "p95": {"value": None, "insufficient_n": True}}
    q = analyze._quantiles([float(i) for i in range(1, 41)])
    assert q["p95"]["insufficient_n"] is False and q["p90"] == pytest.approx(36.1)


# --- V-29: VDF invocation ordering judged on monotonic timing (Phase 0 stabilization) -------

def _vdf_rows(spans_unix, spans_mono):
    """Synthetic ``invocations.csv`` rows and ``invocation_timing.csv`` rows, index -1 first."""
    invocations, timing = [], []
    for k, ((u0, u1), (m0, m1)) in enumerate(zip(spans_unix, spans_mono)):
        index, pid = str(k - 1), str(1000 + k)
        invocations.append({"invocation_index": index, "pid": pid, "start_unix_s": repr(u0),
                            "end_unix_s": repr(u1), "wall_s": repr(m1 - m0)})
        timing.append({"invocation_index": index, "pid": pid, "start_monotonic_s": repr(m0),
                       "end_monotonic_s": repr(m1)})
    return invocations, timing


def _write_timing(cell_dir, rows, header=None):
    import csv
    header = list(header or run_pilot.VDF_TIMING_HEADER)
    with open(cell_dir / run_pilot.VDF_TIMING_NAME, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(header)
        writer.writerows([[row.get(h, "") for h in header] for row in rows])


MONO = {"invocation_timing": run_pilot.VDF_INVOCATION_TIMING}
LEGACY = {}
ORDERED_MONO = [(10.0, 10.2), (10.2, 10.5), (10.5, 10.7), (10.7, 11.0)]
ORDERED_UNIX = [(500.0, 500.2), (500.2, 500.5), (500.5, 500.7), (500.7, 501.0)]
# the observed WSL2 pattern: the wall clock steps back ~0.53 s during invocation 1
STEPPED_UNIX = [(500.0, 500.2), (500.2, 500.5), (500.5, 499.97), (499.97, 500.27)]


def test_v29_normal_ordered_execution(tmp_path):
    inv, timing = _vdf_rows(ORDERED_UNIX, ORDERED_MONO)
    _write_timing(tmp_path, timing)
    ok, detail = validate_run.vdf_invocations_sequential(tmp_path, inv, MONO)
    assert ok and detail == f"timing_source={run_pilot.VDF_INVOCATION_TIMING}; overlapping=False"


def test_v29_backward_wall_clock_step_with_valid_monotonic_intervals(tmp_path):
    inv, timing = _vdf_rows(STEPPED_UNIX, ORDERED_MONO)
    assert float(inv[2]["end_unix_s"]) < float(inv[2]["start_unix_s"])  # the step is present
    _write_timing(tmp_path, timing)
    ok, detail = validate_run.vdf_invocations_sequential(tmp_path, inv, MONO)
    assert ok, detail
    # non-vacuous: the same rows judged on the wall clock alone are not accepted
    ok_legacy, detail_legacy = validate_run.vdf_invocations_sequential(tmp_path, inv, LEGACY)
    assert not ok_legacy and "ordering unverifiable" in detail_legacy


@pytest.mark.parametrize("mono", [
    [(10.0, 10.2), (10.1, 10.5), (10.5, 10.7), (10.7, 11.0)],   # 0 starts before -1 ended
    [(10.0, 10.2), (10.2, 10.5), (10.5, 10.9), (10.7, 11.0)],   # 2 starts before 1 ended
    [(10.0, 10.2), (10.7, 11.0), (10.5, 10.7), (10.2, 10.5)],   # executed out of index order
])
def test_v29_genuine_monotonic_overlap_fails(tmp_path, mono):
    inv, timing = _vdf_rows(ORDERED_UNIX, mono)  # a clean wall clock does not rescue it
    _write_timing(tmp_path, timing)
    ok, detail = validate_run.vdf_invocations_sequential(tmp_path, inv, MONO)
    assert not ok and detail.endswith("overlapping=True")


@pytest.mark.parametrize("damage, expected", [
    ("missing-file", "unreadable"),
    ("bad-header", "unreadable"),
    ("missing-row", "do not match"),
    ("duplicate-row", "do not match"),
    ("empty-value", "malformed"),
    ("nan", "malformed"),
    ("inf", "malformed"),
    ("text", "malformed"),
    ("pid-mismatch", "malformed"),
    ("bad-wall-s", "malformed"),
    ("end-before-start", "inconsistent"),
    ("wall-s-mismatch", "inconsistent"),
])
def test_v29_malformed_or_missing_monotonic_timing_fails(tmp_path, damage, expected):
    inv, timing = _vdf_rows(ORDERED_UNIX, ORDERED_MONO)
    header = None
    if damage == "bad-header":
        header = ("invocation_index", "pid", "start_s", "end_s")
    elif damage == "missing-row":
        timing.pop()
    elif damage == "duplicate-row":
        timing.append(dict(timing[0]))
    elif damage == "empty-value":
        timing[1]["end_monotonic_s"] = ""
    elif damage == "nan":
        timing[1]["start_monotonic_s"] = "nan"
    elif damage == "inf":
        timing[1]["end_monotonic_s"] = "inf"
    elif damage == "text":
        timing[1]["start_monotonic_s"] = "abc"
    elif damage == "pid-mismatch":
        timing[1]["pid"] = "4242"
    elif damage == "bad-wall-s":
        inv[1]["wall_s"] = "nan"
    elif damage == "end-before-start":
        timing[1]["start_monotonic_s"], timing[1]["end_monotonic_s"] = \
            timing[1]["end_monotonic_s"], timing[1]["start_monotonic_s"]
    elif damage == "wall-s-mismatch":
        inv[1]["wall_s"] = repr(float(inv[1]["wall_s"]) + 0.05)
    if damage != "missing-file":
        _write_timing(tmp_path, timing, header)
    ok, detail = validate_run.vdf_invocations_sequential(tmp_path, inv, MONO)
    assert not ok and expected in detail, detail


def test_v29_legacy_artifacts_without_monotonic_timing(tmp_path):
    """Artifacts written before invocation_timing.csv existed carry no declaration; they pass
    only when their wall-clock spans are themselves consistent, and fail otherwise."""
    assert not (tmp_path / run_pilot.VDF_TIMING_NAME).exists()
    inv, _ = _vdf_rows(ORDERED_UNIX, ORDERED_MONO)
    ok, detail = validate_run.vdf_invocations_sequential(tmp_path, inv, LEGACY)
    assert ok and detail == f"timing_source={validate_run.LEGACY_WALL_CLOCK_TIMING}; overlapping=False"
    # a backward step between two invocations: the spans overlap, ordering unverifiable
    between = [(500.0, 500.2), (500.2, 500.5), (499.9, 500.1), (500.1, 500.4)]
    inv, _ = _vdf_rows(between, ORDERED_MONO)
    ok, detail = validate_run.vdf_invocations_sequential(tmp_path, inv, LEGACY)
    assert not ok and detail.endswith("overlapping=True")
    # a genuine overlap and a malformed timestamp both fail
    inv, _ = _vdf_rows([(500.0, 500.3), (500.2, 500.5), (500.5, 500.7), (500.7, 501.0)],
                       ORDERED_MONO)
    assert not validate_run.vdf_invocations_sequential(tmp_path, inv, LEGACY)[0]
    inv, _ = _vdf_rows(ORDERED_UNIX, ORDERED_MONO)
    inv[3]["end_unix_s"] = ""
    ok, detail = validate_run.vdf_invocations_sequential(tmp_path, inv, LEGACY)
    assert not ok and "malformed" in detail
    # an unknown declaration is never treated as legacy
    inv, timing = _vdf_rows(ORDERED_UNIX, ORDERED_MONO)
    _write_timing(tmp_path, timing)
    ok, detail = validate_run.vdf_invocations_sequential(
        tmp_path, inv, {"invocation_timing": "monotonic-interval-v0"})
    assert not ok and "unknown invocation_timing" in detail


def _v29(run_dir, cell_id):
    report = json.loads((run_dir / "vdf_control" / cell_id / validate_run.REPORT_NAME).read_text())
    return next(c for c in report["checks"] if c["id"] == "V-29")


def test_v29_real_pilot_uses_monotonic_timing(pilot, frozen, tmp_path):
    """The real Pilot records monotonic intervals, and V-29 of the real validator ignores
    a rewritten (stepped-back) wall clock but still fails a genuine monotonic overlap."""
    import csv
    for cell in ("vdf-c1", "vdf-c2"):
        cell_dir = pilot["run_dir"] / "vdf_control" / cell
        manifest = json.loads((cell_dir / "manifest.json").read_text())
        assert manifest["cpu_accounting"]["invocation_timing"] == run_pilot.VDF_INVOCATION_TIMING
        timing = validate_run.load_csv(cell_dir / run_pilot.VDF_TIMING_NAME,
                                       run_pilot.VDF_TIMING_HEADER)
        assert [r["invocation_index"] for r in timing] == [str(i) for i in range(-1, 5)]
    assert pilot["result"]["status"] == "VALID"

    def rewrite(path, change):
        with open(path, newline="") as fh:
            rows = list(csv.DictReader(fh))
        change(rows)
        with open(path, "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)

    def step_back(rows):  # the observed pattern: end < start, the next start earlier still
        start = float(rows[3]["start_unix_s"])
        rows[3]["end_unix_s"] = repr(start - 0.27)
        rows[4]["start_unix_s"] = repr(start - 0.269)
        rows[4]["end_unix_s"] = repr(start - 0.05)

    def overlap(rows):  # invocation 2 starts before invocation 1 ended
        rows[3]["start_monotonic_s"] = repr(float(rows[2]["end_monotonic_s"]) - 0.01)
        rows[3]["end_monotonic_s"] = repr(float(rows[3]["start_monotonic_s"])
                                          + float(inv_wall[3]))

    stepped = _validated_copy(pilot, frozen, tmp_path / "stepped", mutate=lambda d: rewrite(
        d / "vdf_control/vdf-c2/invocations.csv", step_back))
    assert _v29(stepped, "vdf-c2")["status"] == "VALID", _v29(stepped, "vdf-c2")
    inv_wall = [r["wall_s"] for r in validate_run.load_csv(
        pilot["run_dir"] / "vdf_control/vdf-c2/invocations.csv", run_pilot.VDF_INVOCATION_HEADER)]
    overlapped = _validated_copy(pilot, frozen, tmp_path / "overlap", mutate=lambda d: rewrite(
        d / "vdf_control/vdf-c2" / run_pilot.VDF_TIMING_NAME, overlap))
    check = _v29(overlapped, "vdf-c2")
    assert check["status"] == "INVALID" and "overlapping=True" in check["details"]
    report = json.loads((overlapped / validate_run.REPORT_NAME).read_text())
    assert report["status"] == "INVALID" and "V-29" in next(
        c for c in report["cells"] if c["cell_id"] == "vdf-c2")["reason_codes"]


# --- compat_check server stdout pipe cleanup (Phase 0 stabilization) ------------------------

def test_server_process_finish_closes_stdout_pipe(tmp_path):
    import gc
    import sys
    import types
    import warnings
    from experiments.scripts.pow_calibration import compat_check
    argv = [sys.executable, "-c",
            "print('[*] Server listening on 127.0.0.1:1', flush=True)"]
    server = compat_check.ServerProcess(argv, tmp_path)
    assert server.wait_ready(timeout=30) == 1
    status = server.finish(grace=30)
    assert status["exit_code"] == 0
    assert not server._reader.is_alive() and server.proc.stdout.closed
    assert server.finish(grace=30)["exit_code"] == 0  # idempotent
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        del server
        gc.collect()
    assert not [w for w in caught if issubclass(w.category, ResourceWarning)]
    # partial state: no process, no pipe, or an already closed pipe
    bare = compat_check.ServerProcess.__new__(compat_check.ServerProcess)
    bare._close_stdout_pipe()
    bare.proc = types.SimpleNamespace(stdout=None)
    bare._close_stdout_pipe()


# --- V-26: client "before" affinity observed only in the exact assigned set (Phase 0) ------

class _ScriptedProc:
    """A ``Popen`` stand-in whose ``poll()`` returns an exit code after ``exit_after`` polls."""

    def __init__(self, pid=4242, exit_after=None, code=0):
        self.pid, self._left, self._code, self.returncode = pid, exit_after, code, None

    def poll(self):
        if self._left is not None:
            if self._left <= 0:
                self.returncode = self._code
                return self.returncode
            self._left -= 1
        return None


def _script(values):
    """A callable returning the scripted values in turn (the last one repeats)."""
    seq, calls = list(values), []

    def fn(pid):
        calls.append(pid)
        return seq[min(len(calls), len(seq)) - 1]
    fn.calls = calls
    return fn


def _line(cpus, pid=4242):
    return f"pid {pid}'s current affinity list: {cpus}"


def test_v26_inherited_affinity_transition_records_assigned_set():
    read = _script([_line("0"), _line("0"), _line("1-2")])
    line = run_pilot.await_assigned_affinity(
        _ScriptedProc(), frozenset({1, 2}), 5, read=read, stage_of=_script(["taskset"]))
    assert line == _line("1-2") and len(read.calls) == 3
    # a pre-exec fork is never read, even when the runner's set equals the assigned one
    def no_read_before_exec(pid, stages=["pre-exec", "pre-exec", "target"], seen=[]):
        seen.append(pid)
        return stages[min(len(seen), 3) - 1]
    read = _script([_line("0")])
    assert run_pilot.await_assigned_affinity(
        _ScriptedProc(), frozenset({0}), 5, read=read, stage_of=no_read_before_exec) == _line("0")
    assert len(read.calls) == 1  # only the post-exec observation was taken


def test_v26_non_vacuity_one_shot_capture_records_inherited_set(tmp_path):
    """The pre-fix capture (one ``taskset -cp`` read right after ``Popen``) records the
    runner's inherited set and V-26 rejects it; the synchronised capture passes V-26."""
    inherited = _script([_line("0"), _line("1-2")])
    one_shot = inherited(4242)  # what the old code stored
    assert one_shot == _line("0")
    assert not _v26_ok(tmp_path / "old", client_before=one_shot.replace("4242", "<client-pid>"))
    synced = run_pilot.await_assigned_affinity(
        _ScriptedProc(), frozenset({1, 2}), 5, read=_script([_line("0"), _line("1-2")]),
        stage_of=_script(["taskset"]))
    assert _v26_ok(tmp_path / "new", client_before=synced.replace("4242", "<client-pid>"))


def test_v26_child_exits_before_transition_fails_fast():
    import time
    t0 = time.monotonic()
    with pytest.raises(run_pilot.ClientAffinityError, match="exited"):
        run_pilot.await_assigned_affinity(
            _ScriptedProc(exit_after=2, code=1), frozenset({1, 2}), 30,
            read=_script([_line("0")]), stage_of=_script(["taskset"]))
    assert time.monotonic() - t0 < 5


def test_v26_real_child_exits_before_transition():
    import subprocess
    import sys
    import time
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    t0 = time.monotonic()
    try:
        with pytest.raises(run_pilot.ClientAffinityError, match="exited"):
            run_pilot.await_assigned_affinity(proc, frozenset({1023}), 30)
    finally:
        proc.wait(timeout=10)
    assert time.monotonic() - t0 < 25


def test_v26_real_taskset_child_observed_in_its_set():
    import os
    import subprocess
    import sys
    cpu = min(os.sched_getaffinity(0))
    proc = subprocess.Popen(["taskset", "-c", str(cpu), sys.executable, "-c",
                             "import time; time.sleep(5)"])
    try:
        line = run_pilot.await_assigned_affinity(proc, frozenset({cpu}), 30)
        assert manifest_mod.parse_taskset_output(line) == frozenset({cpu})
    finally:
        proc.kill()
        proc.wait(timeout=10)


def test_v26_transition_never_occurs_is_bounded():
    import time
    t0 = time.monotonic()
    with pytest.raises(run_pilot.ClientAffinityError, match="within 0.3s"):
        run_pilot.await_assigned_affinity(
            _ScriptedProc(), frozenset({1, 2}), 0.3, read=_script([_line("0")]),
            stage_of=_script(["target"]))
    assert time.monotonic() - t0 < 5


@pytest.mark.parametrize("observed", ["1", "2", "1-3", "0-5", "2-3", "4", "0,2"])
def test_v26_unequal_affinity_never_accepted(observed):
    with pytest.raises(run_pilot.ClientAffinityError, match="not observed"):
        run_pilot.await_assigned_affinity(
            _ScriptedProc(), frozenset({1, 2}), 0.2, read=_script([_line(observed)]),
            stage_of=_script(["target"]))


@pytest.mark.parametrize("output", ["unavailable: TimeoutExpired", "", "garbage",
                                    "pid 4242's current affinity list: x-y",
                                    "taskset: failed to get pid 4242's affinity: No such process"])
def test_v26_malformed_or_failed_inspection_surfaces(output):
    with pytest.raises(run_pilot.ClientAffinityError, match="affinity unavailable"):
        run_pilot.await_assigned_affinity(
            _ScriptedProc(), frozenset({1, 2}), 30, read=_script([output]),
            stage_of=_script(["target"]))


def test_v26_both_launch_paths_use_the_synchronised_capture():
    """Structural: in the Hashcash and the VDF cell runner every ``before`` entry for the
    client comes from ``await_assigned_affinity``; ``taskset_of`` reads only the server."""
    import ast
    import inspect
    import textwrap
    for fn in (run_pilot.run_hashcash_cell, run_pilot.run_vdf_cell):
        tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
        awaited, direct = [], []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "append" \
                    and getattr(node.func.value, "id", None) == "before":
                src = ast.unparse(node.args[0])
                (awaited if "await_assigned_affinity(" in src else direct).append(src)
            if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "taskset_of":
                assert "server" in ast.unparse(node.args[0]), (fn.__name__, ast.unparse(node))
        assert len(awaited) == 1 and not direct, (fn.__name__, awaited, direct)
        assert "cpuset_client" in awaited[0]


def test_v26_real_pilot_before_readings_are_the_assigned_sets(pilot):
    for kind_dir in ("cells", "failure_paths", "vdf_control"):
        for cell_dir in sorted((pilot["run_dir"] / kind_dir).iterdir()):
            wanted = manifest_mod.parse_cpuset(
                json.loads((cell_dir / "manifest.json").read_text())["cpuset_client_tree"])
            lines = (cell_dir / "affinity_before.txt").read_text().splitlines()
            client = [ln for ln in lines if "<client-pid>" in ln]
            if cell_dir.name == "hc-fail-wrong-nonce":  # the runner attacks in-process: no client
                assert client == []
                continue
            assert len(client) == 1 and manifest_mod.parse_taskset_output(client[0]) == wanted


def _v26_ok(cell_dir, *, client_before="pid <client-pid>'s current affinity list: 1-2",
            client_after="1-2", sample_cpus="1-2", sample_processor="1", sample_stage="target"):
    import csv
    cell_dir.mkdir(parents=True)
    (cell_dir / "affinity_before.txt").write_text(
        "pid <server-pid>'s current affinity list: 0\n" + client_before + "\n")
    (cell_dir / "affinity_after.txt").write_text(
        "server pid=<server-pid> source=/proc/<pid>/status Cpus_allowed_list=0 x\n"
        f"client pid=<client-pid> source=/proc/<pid>/status Cpus_allowed_list={client_after} x\n")
    with open(cell_dir / "proc_samples.csv", "w", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(run_pilot.SAMPLE_HEADER)
        writer.writerow(["1.0", "10", "1", "server", "python3", "target", "1", "1", "0", "0"])
        writer.writerow(["1.0", "11", "1", "client", "python3", sample_stage, "1", "1",
                         sample_processor, sample_cpus])
    checks = validate_run.Checks()
    validate_run._affinity_ok(cell_dir, {"cpuset_server": "0", "cpuset_client_tree": "1-2"},
                              checks)
    (item,) = [c for c in checks.items if c["id"] == "V-26"]
    return item["status"] == "VALID"


def test_v26_genuine_violations_still_fail(tmp_path):
    assert _v26_ok(tmp_path / "ok")
    assert not _v26_ok(tmp_path / "sample-cpus", sample_cpus="1-3")
    assert not _v26_ok(tmp_path / "sample-processor", sample_processor="4")
    assert not _v26_ok(tmp_path / "after", client_after="0-5")
    assert not _v26_ok(tmp_path / "before-subset",
                       client_before="pid <client-pid>'s current affinity list: 1")
    assert not _v26_ok(tmp_path / "before-inherited",
                       client_before="pid <client-pid>'s current affinity list: 0")


# --- ProcSampler: a sample that straddles an exec is never labelled "target" ------------------

_INHERITED = {"ppid": 1, "comm": "python3", "utime": 0, "stime": 0, "processor": 0,
              "allowed": "0"}


def _stages(*values):
    seq = list(values)
    calls = []

    def stage_of(pid):
        calls.append(pid)
        return seq[min(len(calls), len(seq)) - 1]
    stage_of.calls = calls
    return stage_of


def test_sampler_straddling_an_exec_keeps_the_earlier_stage():
    """The affinity is read while the child is still the runner's fork (inherited set 0)
    and the command line after it exec'd its target: the row must not claim ``target``."""
    stat, stage = run_pilot.sample_process(4242, read_stat=lambda pid: dict(_INHERITED),
                                           stage_of=_stages("pre-exec", "target"))
    assert stat["allowed"] == "0" and stage == "pre-exec"
    stat, stage = run_pilot.sample_process(4242, read_stat=lambda pid: dict(_INHERITED),
                                           stage_of=_stages("taskset", "target"))
    assert stage == "taskset"


@pytest.mark.parametrize("stage", ["pre-exec", "taskset", "target"])
def test_sampler_agreeing_stages_keep_their_label(stage):
    _, got = run_pilot.sample_process(1, read_stat=lambda pid: dict(_INHERITED),
                                      stage_of=_stages(stage, stage))
    assert got == stage


def test_sampler_vanished_process_yields_no_row():
    stage_of = _stages("target")
    assert run_pilot.sample_process(1, read_stat=lambda pid: None, stage_of=stage_of) == (None, None)
    assert len(stage_of.calls) == 1


def test_sampler_real_taskset_child_is_target_in_its_set():
    import os
    import subprocess
    import sys
    import time
    cpu = min(os.sched_getaffinity(0))
    proc = subprocess.Popen(["taskset", "-c", str(cpu), sys.executable, "-c",
                             "import time; time.sleep(5)"])
    try:
        deadline = time.monotonic() + 10
        while run_pilot._stage_of(proc.pid) != "target" and time.monotonic() < deadline:
            time.sleep(0.01)
        stat, stage = run_pilot.sample_process(proc.pid)
        assert stage == "target" and stat["allowed"] == str(cpu)
    finally:
        proc.kill()
        proc.wait(timeout=10)


def test_sampler_fix_is_not_vacuous_under_v26(tmp_path):
    """The pre-fix ordering (stat, then one stage read) labels the straddling sample
    ``target`` with the inherited set, which V-26 rejects; the fixed labelling does not
    claim ``target`` for it, and V-26 still rejects a genuine out-of-set target sample."""
    straddle = ("pre-exec", "target")  # the stage just before and just after the stat read
    stat = dict(_INHERITED)
    old_stage = straddle[-1]  # the pre-fix code read the stage once, after the stat read
    assert old_stage == "target"
    assert not _v26_ok(tmp_path / "old", sample_cpus=stat["allowed"],
                       sample_processor=str(stat["processor"]), sample_stage=old_stage)
    _, new_stage = run_pilot.sample_process(4242, read_stat=lambda pid: dict(_INHERITED),
                                            stage_of=_stages("pre-exec", "target"))
    assert _v26_ok(tmp_path / "new", sample_cpus=stat["allowed"],
                   sample_processor=str(stat["processor"]), sample_stage=new_stage)
    assert not _v26_ok(tmp_path / "genuine", sample_cpus="0", sample_processor="0",
                       sample_stage="target")


@pytest.mark.parametrize("argv, expected", [
    (None, "pre-exec"), ([], "pre-exec"), ([b""], "pre-exec"), ([b"", b""], "pre-exec"),
    ([b"/usr/bin/python3", b"-m", b"src.dos.vdf_client", b""], "target")])
def test_sampler_empty_cmdline_stage(monkeypatch, argv, expected):
    """Required behavior: a /proc cmdline that is absent or reads empty (as it can mid-exec)
    is no positive evidence of the target, so the real ``_stage_of`` must not label the
    sample ``target``; a non-empty target command line still yields ``target``."""
    runner = [b"/usr/bin/python3", b"run_pilot.py", b""]
    monkeypatch.setattr(run_pilot, "_RUNNER_CMDLINE", runner)
    monkeypatch.setattr(run_pilot, "_cmdline", lambda pid: argv)  # no real /proc read
    stat, observed_stage = run_pilot.sample_process(4242, read_stat=lambda pid: dict(_INHERITED))
    print(f"observed_stage={observed_stage!r}")
    assert stat["allowed"] == "0" and observed_stage == expected
