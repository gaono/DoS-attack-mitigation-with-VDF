"""F-08 / owner decisions D1, D3, D4: the E8 equal-time reference and the frozen-record
promotion (``experiments/scripts/pow_equix/e8_record.py``), and the probe's
``--vdf-reference`` (``pow_equix_probe.py``).

The equal-time runs are synthetic ``calibrate_pow_vs_vdf.py`` outputs (raw CSV and summary
in that tool's format), so every mean, deviation and interval is known exactly. The probe
record comes from a real probe run on the fake native adapter. Every output stays under
``tmp_path``; the real FROZEN.md registry is only read.
"""

import csv
import decimal
import hashlib
import importlib
import json
import pathlib
import os
import signal
import subprocess
import sys
from fractions import Fraction

import pytest

from tests.pow.tooling.fake_topology import CORE_IDS, topology_args

from src.pow.backends.equix import mapping, native
from src.pow.backends.equix.backend import EquixBackend
from src.pow.calibration import CalibrationError, load_calibration
from src.vdf import wesolowski_library as vdf_lib
from tests.pow.backends.equix_fake_native import FakeNativeConfig, build_fake

e8 = importlib.import_module("experiments.scripts.pow_equix.e8_record")
cal = importlib.import_module("experiments.scripts.pow_equix.calibrate_pow_vs_vdf")
probe = importlib.import_module("experiments.scripts.pow_equix.pow_equix_probe")

LINUX = sys.platform.startswith("linux")
pytestmark = pytest.mark.skipif(not LINUX, reason="the probe reads /proc and forks a worker")

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
PINNED_SO_SHA256 = "18623f29f722072501494f2e2515d8b7db5a6c1944f7672bf4f4ef0e009dc2ee"
FAKE_LIBRARY = "/opt/test-only/libequix.so"
BASE_T, TARGET_S, CORE = 300, 0.05, 3
HEAD = subprocess.run(["git", "-C", PROJECT_ROOT, "rev-parse", "HEAD"], capture_output=True,
                      text=True, check=True).stdout.strip()


@pytest.fixture(autouse=True)
def _sigalrm_watchdog():
    def _expire(signum, frame):
        raise TimeoutError("E8 record test exceeded its 60 s watchdog")

    previous = signal.signal(signal.SIGALRM, _expire)
    signal.setitimer(signal.ITIMER_REAL, 60)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Fake native library (bound by the pinned build record), a 64-bit parameter file in
    place of the canonical one, base T = 300 and a clean-tree git provenance."""
    monkeypatch.delenv("POW_EQUIX_LIBRARY", raising=False)
    monkeypatch.setattr(native, "NativeAdapter",
                        lambda: build_fake(FakeNativeConfig(so_sha256=PINNED_SO_SHA256)))
    params = tmp_path / "vdf_params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    monkeypatch.setattr(e8, "CANONICAL_PARAMS", params)
    monkeypatch.setattr(e8, "CAMPAIGN_BASE_T", BASE_T)
    monkeypatch.setattr(probe, "git_provenance", lambda: (HEAD, False))
    return {"params_sha256": hashlib.sha256(params.read_bytes()).hexdigest(), "dir": tmp_path}


def _write_run(env, run_id, *, vdf=(), efforts=None, warmup=1, fresh=True, dirty=False,
               failed=0, core=CORE, commit=None, base_t=BASE_T, attempts=None):
    """A synthetic calibrate_pow_vs_vdf.py run: raw CSV (warm-up rows hold 9.9 s, which must
    never reach a statistic) and the summary the tool writes for it. Every Equi-X row takes E
    attempts (``attempts``: {E: [per-row attempts]} instead; {} writes no attempts at all)."""
    efforts = efforts or {}
    out = env["dir"] / "runs"
    out.mkdir(exist_ok=True)
    raw, rows = out / f"{run_id}_raw.csv", []

    def add(phase, arm, point, sample, value):
        text = f"{value:.9f}"
        count = ""
        if arm == "equix" and attempts != {}:
            count = str(point if attempts is None or point not in attempts
                        else attempts[point][sample])
        rows.append({"order": len(rows), "arm": arm, "point": point, "sample": sample,
                     "value_s": text, "vdf_eval_s": text if arm == "vdf" else "",
                     "verified": "true", "verify_reason": "ok", "phase": phase,
                     "input_id": f"{run_id}-{len(rows)}", "equix_outcome": "solved",
                     "equix_attempts": count})

    for i in range(warmup):
        if vdf:
            add("warmup", "vdf", base_t, i, 9.9)
        for effort in efforts:
            add("warmup", "equix", effort, i, 9.9)
    for i, value in enumerate(vdf):
        add("measured", "vdf", base_t, i, value)
    for effort, values in efforts.items():
        for i, value in enumerate(values):
            add("measured", "equix", effort, i, value)
    with open(raw, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=cal.RAW_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    rounded = {e: [float(f"{v:.9f}") for v in values] for e, values in efforts.items()}
    summary = {
        "schema": "pow-vs-vdf-calibration/v1", "run_id": run_id,
        "config": {"n": max([len(v) for v in efforts.values()] or [0]), "efforts": list(efforts),
                   "base_t": base_t, "seed": 1, "core": core, "mode": "compiled",
                   "solve_deadline_s": 10.0, "interleaved": True},
        "sampling": {"fresh_inputs": fresh, "warmup_per_point": warmup,
                     "distinct_inputs": {"x": {"rows": 1, "distinct": 1}}},
        "timed_regions": cal.TIMED_REGIONS, "loadavg": {"start": [0.0] * 3, "end": [0.0] * 3},
        "environment": {"git_commit": commit or HEAD, "git_dirty": dirty, "pinned_core": core,
                        "vdf_params_sha256": env["params_sha256"],
                        "library": {"library_so_sha256": PINNED_SO_SHA256,
                                    "hashx_mode": "compiled"}},
        "vdf": {"eval": cal.describe([float(f"{v:.9f}") for v in vdf])},
        "equix": {str(e): cal.describe(v) for e, v in rounded.items()},
        "equix_failures": [], "verification": {"failed": failed},
        "status": "verification_failed" if failed else "complete", "raw_csv": str(raw)}
    path = out / f"{run_id}_summary.json"
    path.write_text(json.dumps(summary))
    return path


def _spread(mean, rel, n):
    """``n`` values with mean ``mean`` and relative half-range ``rel``."""
    if n == 1:
        return [mean]
    return [mean * (1 + rel * (2 * i / (n - 1) - 1)) for i in range(n)]


# OB-7: every record-tool call passes the session fake sysfs (tests/pow/tooling/fake_topology.py)
_topology_args = topology_args


def _reference(env, name="reference.json"):
    summary = _write_run(env, "vdf-ref", vdf=_spread(TARGET_S, 0.01, 21))
    out = env["dir"] / name
    assert e8.main(_topology_args(["vdf-reference", "--summary", str(summary), "--reference-id",
                                   "vdf-ref-test", "--out", str(out)])) == 0
    return out


def _probe_record(env, reference, *extra, cid="equix-e8-probe-test"):
    out = env["dir"] / f"probe-{cid}"
    argv = ["--library", FAKE_LIBRARY, "--mode", "compiled", "--calibration-id", cid,
            "--out-dir", str(out), "--vdf-reference", str(reference), "--samples", "2",
            "--solves-per-sample", "10", "--context-init-count", "1", "--verify-samples", "1",
            "--verify-calls", "5", "--effort-grid", "4", "--effort-max-trials", "20",
            "--challenge-invalid-n", "20", "--latency-grid", "1:1", *extra]
    assert probe.main(argv) == 0
    return out / f"{cid}.json"


CENTRE, OVERHEAD_S = 13, 0.004  # the synthetic time model: E(BASE_T) = 13 with a 4 ms overhead


def _line(centre, effort):
    """The synthetic model's mean solve time: OVERHEAD_S + E * tau, with E(BASE_T) = centre."""
    return OVERHEAD_S + effort * (TARGET_S - OVERHEAD_S) / centre


def _equal_time_runs(env, centre, *, validation_dev=0.0, validation_rel=0.005, n=40,
                     failed=0, dirty=False, candidate_rel=0.01, no_attempts=False,
                     candidates_dev=0.0):
    """Candidates around ``centre`` on the synthetic model line and a validation run at
    ``centre`` whose mean deviates from the target by ``validation_dev``."""
    none = {} if no_attempts else None
    candidates = _write_run(env, "cand", efforts={
        e: _spread(_line(centre, e) * (1 + candidates_dev), candidate_rel, 10)
        for e in (centre - 1, centre, centre + 1)}, attempts=none)
    validation = _write_run(env, "valid", efforts={
        centre: _spread(TARGET_S * (1 + validation_dev), validation_rel, n)},
        failed=failed, dirty=dirty, attempts=none)
    return candidates, validation


def _fit_run(env, centre, efforts=(1, 2, 3), *, rel=0.001, n=100, run_id="fit", off=None):
    """A time-model run: tight means on the model line (or ``off`` times it at its last effort)."""
    values = {e: _spread(_line(centre, e), rel, n) for e in efforts}
    if off is not None:
        values[efforts[-1]] = _spread(_line(centre, efforts[-1]) * off, rel, n)
    return _write_run(env, run_id, efforts=values)


def _effort_check(env, *, passing=True, stream=None, name="ec"):
    """A synthetic effort_check.py result (and its CSV) for --effort-check."""
    stream = stream or probe.EFFORT_CHECK_STREAM
    csv_path = env["dir"] / f"{name}_effort_check.csv"
    csv_path.write_text(",".join(probe.EFFORT_CHECK_FIELDS) + "\n")
    result = {"effort": 4, "trials": 1600, "passes": 400, "p_exact": "1/4", "p_exact_float": 0.25,
              "p_hat": 0.25, "wilson95": [0.229, 0.272], "half_width_rel": 0.086, "budget": 1600,
              "budget_full": True, "pass": passing, "zero_solution_challenges": 250,
              "stream": stream}
    doc = {"schema": "pow-equix-effort-check/1", "tool": "pow-equix-effort-check/1",
           "run_id": name, "git_commit": HEAD, "dirty_tree": False,
           "rule": "Tor hspow v1", "budget_rule": "trials = ceil(400 / p_E)",
           "acceptance": "Wilson 95 % and half-width <= 0.15 p_E", "stream": stream,
           "hashx_mode": "compiled", "library": {"so_sha256": PINNED_SO_SHA256},
           "results": {"E4": result}, "all_pass": passing,
           "csv": {"path": str(csv_path), "sha256": _sha(csv_path)}}
    path = env["dir"] / f"{name}_effort_check.json"
    path.write_text(json.dumps(doc))
    return path


def _promote(env, record, reference, candidates, validation, *extra, chosen,
             cid="equix-e8-frozen-test", out=None, effort_check=True):
    out = out or env["dir"] / "frozen" / cid
    ec = ["--effort-check", str(_effort_check(env))] if effort_check is True else (
        ["--effort-check", str(effort_check)] if effort_check else [])
    return e8.main(_topology_args([
        "promote", "--probe-record", str(record), "--vdf-reference", str(reference),
        "--run", f"candidates={candidates}", "--run", f"validation={validation}",
        "--chosen-effort", str(chosen), "--calibration-id", cid, "--host-class",
        "local", "--out-dir", str(out), "--library", FAKE_LIBRARY, *ec, *extra])), out


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --- the D1 reference --------------------------------------------------------------------------

def test_vdf_reference_is_the_mean_evaluation_over_the_measured_rows(env, capsys):
    reference = json.loads(_reference(env).read_text())
    values = [float(f"{v:.9f}") for v in _spread(TARGET_S, 0.01, 21)]
    mean = sum(values) / len(values)
    assert reference["statistics"]["n"] == 21  # the 9.9 s warm-up row is not in it
    assert reference["statistics"]["mean"] == pytest.approx(mean, abs=1e-12)
    assert reference["target_mean_s"] == reference["statistics"]["mean"]
    assert decimal.Decimal(reference["c_vdf_s_per_squaring"]) == (
        decimal.Decimal(repr(reference["target_mean_s"])) / decimal.Decimal(BASE_T))
    assert reference["base_t"] == BASE_T and "MEAN" in reference["policy"]
    source = reference["source"]
    assert source["raw_csv"]["sha256"] == _sha(env["dir"] / "runs" / "vdf-ref_raw.csv")
    assert (source["git_commit"], source["git_dirty"], source["pinned_core"]) == (HEAD, False, CORE)


def test_vdf_reference_target_is_the_mean_not_the_median(env, capsys):
    """D1: a skewed sample (mean > median) gives c_vdf = mean / T."""
    values = [0.050] * 10 + [0.080]
    summary = _write_run(env, "skewed", vdf=values)
    out = env["dir"] / "skewed.json"
    assert e8.main(_topology_args(["vdf-reference", "--summary", str(summary), "--reference-id",
                                   "x", "--out", str(out)])) == 0
    reference = json.loads(out.read_text())
    mean = sum(values) / len(values)
    assert reference["target_mean_s"] == pytest.approx(mean, abs=1e-12)
    assert reference["statistics"]["median"] == 0.050 and mean > 0.0527
    assert decimal.Decimal(reference["c_vdf_s_per_squaring"]) == (
        decimal.Decimal(repr(reference["target_mean_s"])) / decimal.Decimal(BASE_T))


@pytest.mark.parametrize("variant, message", [
    (dict(fresh=False), "fresh"),
    (dict(dirty=True), "dirty"),
])
def test_vdf_reference_refuses_a_run_that_is_not_d1(env, capsys, variant, message):
    summary = _write_run(env, "bad-ref", vdf=_spread(TARGET_S, 0.01, 5), **variant)
    out = env["dir"] / "ref.json"
    assert e8.main(_topology_args(["vdf-reference", "--summary", str(summary), "--reference-id",
                                   "x", "--out", str(out)])) == 2
    assert message in capsys.readouterr().err and not out.exists()


# --- C2 (2026-11-10): runs are judged against the campaign's base T, not the server default ---

def test_the_campaign_base_t_is_the_t_level_l0():
    sys.path.insert(0, str(pathlib.Path(PROJECT_ROOT) / "experiments" / "seed" / "lib"))
    import seed_arms
    assert e8.CAMPAIGN_BASE_T == seed_arms.T_LEVEL_L0_T == 10000
    assert not hasattr(e8, "DEFAULT_INITIAL_BASE_T")


def test_a_run_at_the_campaign_base_t_is_accepted_and_one_at_5000_refused(env, monkeypatch,
                                                                         capsys):
    monkeypatch.setattr(e8, "CAMPAIGN_BASE_T", 10000)
    ok = _write_run(env, "ref-10k", vdf=_spread(TARGET_S, 0.01, 5), base_t=10000)
    out = env["dir"] / "ref-10k.json"
    assert e8.main(_topology_args(["vdf-reference", "--summary", str(ok), "--reference-id",
                                   "r10k", "--out", str(out)])) == 0
    assert json.loads(out.read_text())["base_t"] == 10000
    old = _write_run(env, "ref-5k", vdf=_spread(TARGET_S, 0.01, 5), base_t=5000)
    out5 = env["dir"] / "ref-5k.json"
    capsys.readouterr()
    assert e8.main(_topology_args(["vdf-reference", "--summary", str(old), "--reference-id",
                                   "r5k", "--out", str(out5)])) == 2
    assert "base_t 5000 is not the campaign's base T 10000" in capsys.readouterr().err
    assert not out5.exists()


# --- C3 (2026-11-10): the record texts and the E(W) grid follow the campaign's base T ---

def test_the_record_texts_name_the_campaign_base_t():
    assert f"T = {e8.CAMPAIGN_BASE_T}" in e8.D1_POLICY and "5000" not in e8.D1_POLICY
    assert f"T={e8.CAMPAIGN_BASE_T}" in e8.OWNER_DECISIONS["D1"]
    assert "5000" not in e8.OWNER_DECISIONS["D1"]


def test_the_model_efforts_start_at_the_reference_base_t():
    ref = {"base_t": 10000, "c_vdf_s_per_squaring": "0.0000115"}
    table = e8.model_efforts(ref, "0.05", "188.0")
    assert list(table) == ["10000", "100000", "1000000", "10000000"]
    # E(10000) = round_half_up((10000 x 1.15e-5 - 0.05) x 188) = round_half_up(12.22) = 12
    assert table["10000"] == 12
    assert list(e8.model_efforts(dict(ref, base_t=300), "0", "1")) == [
        "300", "3000", "30000", "300000"]


def test_vdf_reference_takes_the_vdf_arm_of_an_interleaved_run(env, capsys):
    """C5 (owner D1 (a), 2026-11-10): the VDF rows of an interleaved run are the reference;
    the Equi-X rows (far from the target here) never reach its statistics."""
    vdf = _spread(TARGET_S, 0.01, 21)
    summary = _write_run(env, "interleaved", vdf=vdf,
                         efforts={4: _spread(0.5, 0.1, 30), 12: _spread(0.9, 0.1, 30)})
    out = env["dir"] / "interleaved-ref.json"
    assert e8.main(_topology_args(["vdf-reference", "--summary", str(summary), "--reference-id",
                                   "vdf-ref-il", "--out", str(out)])) == 0
    reference = json.loads(out.read_text())
    values = [float(f"{v:.9f}") for v in vdf]
    assert reference["statistics"]["n"] == 21
    assert reference["target_mean_s"] == pytest.approx(sum(values) / len(values), abs=1e-12)
    assert reference["source"]["run_efforts"] == [4, 12]
    assert decimal.Decimal(reference["c_vdf_s_per_squaring"]) == (
        decimal.Decimal(repr(reference["target_mean_s"])) / decimal.Decimal(BASE_T))
    only = json.loads(_reference(env, "vdf-only.json").read_text())
    assert only["source"]["run_efforts"] == []


def test_vdf_reference_never_overwrites(env, capsys):
    out = _reference(env)
    before = _sha(out)
    summary = env["dir"] / "runs" / "vdf-ref_summary.json"
    assert e8.main(_topology_args(["vdf-reference", "--summary", str(summary), "--reference-id",
                                   "x", "--out", str(out)])) == 2
    assert _sha(out) == before


# --- the probe takes c_vdf from the reference -----------------------------------------------

def test_probe_takes_c_vdf_from_the_vdf_reference(env, capsys):
    reference = _reference(env)
    record = json.loads(_probe_record(env, reference).read_text())
    payload, doc = record["backend_payload"], json.loads(reference.read_text())
    assert payload["c_vdf_s_per_squaring"] == doc["c_vdf_s_per_squaring"]
    cited = payload["vdf_reference"]
    assert cited["reference_sha256"] == _sha(reference)
    assert (cited["reference_id"], cited["policy"]) == ("vdf-ref-test", doc["policy"])
    assert cited["target_mean_s"] == doc["target_mean_s"] and cited["base_t"] == BASE_T


def test_the_probe_base_work_is_the_reference_base_t(env, capsys):
    """C4 (2026-11-10): Ebase and the report's E(W) table start at the reference's base_t."""
    from fractions import Fraction
    reference = _reference(env)
    path = _probe_record(env, reference, "--skip", "latency")
    record = json.loads(path.read_text())
    report = json.loads((path.parent / f"{record['calibration_id']}_probe_report.json").read_text())
    assert list(report["E_of_W"]) == [str(BASE_T * m) for m in (1, 10, 100, 1000)]
    payload = record["backend_payload"]
    r_sol = Fraction(repr(float(payload["r_sol_per_s"])))
    want = mapping.round_half_up(BASE_T * Fraction(payload["c_vdf_s_per_squaring"]) * r_sol)
    assert report["effort_check"]["Ebase"]["effort"] == max(1, want)


def test_the_pilot_vdf_record_path_keeps_base_work_5000():
    assert probe.PILOT_BASE_WORK == 5000
    assert probe.base_work({"calibration_id": "x", "record_path": "p"}) == 5000
    assert probe.base_work({"base_t": 10000}) == 10000
    assert probe.base_work({"base_t": True}) == 5000


def test_probe_refuses_a_malformed_vdf_reference_before_writing(env, capsys):
    bad = env["dir"] / "bad-reference.json"
    bad.write_text(json.dumps({"schema_family": "pow-equix-vdf-reference", "schema_version": 1,
                               "c_vdf_s_per_squaring": "1e-5"}))
    out = env["dir"] / "probe-refused"
    with pytest.raises(SystemExit) as exc:
        probe.main(["--library", FAKE_LIBRARY, "--mode", "compiled", "--calibration-id", "x",
                    "--out-dir", str(out), "--vdf-reference", str(bad)])
    assert exc.value.code == 2 and not out.exists()
    assert "VDF reference" in capsys.readouterr().err


# --- analysis and promotion -------------------------------------------------------------------

def test_analyze_names_the_nearest_effort_and_the_validation_size(env, capsys):
    reference = _reference(env)
    candidates, _ = _equal_time_runs(env, 20)
    capsys.readouterr()
    assert e8.main(["analyze", "--vdf-reference", str(reference), "--run", str(candidates)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["nearest_effort"] == 20
    row = report["efforts"]["20"]
    assert abs(row["measurements"][0]["deviation"]) < 1e-6
    assert row["validation_n_for_half_width"] >= 2


def test_promote_writes_a_frozen_record_from_the_evidence(env, capsys):
    reference = _reference(env)
    record = _probe_record(env, reference)
    centre = CENTRE
    candidates, validation = _equal_time_runs(env, centre)
    fit_run = _fit_run(env, centre)
    inputs = {p: _sha(p) for p in (record, reference, candidates, validation, fit_run)}
    rc, out = _promote(env, record, reference, candidates, validation, "--fit-run", str(fit_run),
                       chosen=centre)
    assert rc == 0, capsys.readouterr().err
    assert {p: _sha(p) for p in inputs} == inputs  # inputs are never edited
    frozen_path = out / "equix-e8-frozen-test.json"
    frozen = json.loads(frozen_path.read_text())
    assert (frozen["experimental"], frozen["label"]) == (True, "frozen experimental calibration")
    assert frozen["calibration_id"] == "equix-e8-frozen-test"
    measurement = frozen["measurement"]
    assert (measurement["host_class"], measurement["environment_class"]) == ("local", "local-development")
    assert measurement["equal_time"]["chosen_effort"] == centre
    assert measurement["equal_time"]["mapping_effort_at_base_t"] == centre
    model = measurement["equal_time"]["time_model"]
    assert model["all_inside_ci95"] is True and model["n_points"] == 6
    assert model["all_inside_ci95_role"] == "information (C6)"
    assert all(abs(e["relative_error"]) < 1e-6 for e in model["model_errors"])
    assert [e["effort"] for e in model["model_errors"]] == [1, 2, 3, 12, 13, 14]
    assert model["overhead_s"] == pytest.approx(OVERHEAD_S, rel=1e-6)
    assert model["r_sol_per_s"] == pytest.approx(centre / (TARGET_S - OVERHEAD_S), rel=1e-6)
    payload = frozen["backend_payload"]
    assert payload["r_sol_per_s"] == e8.dec(model["r_sol_per_s"], 6)
    c_vdf = json.loads(reference.read_text())["c_vdf_s_per_squaring"]
    assert payload["solve_overhead_s"] == e8.dec(
        e8.anchored_overhead(BASE_T, c_vdf, centre, payload["r_sol_per_s"]), 9)
    assert float(payload["solve_overhead_s"]) == pytest.approx(OVERHEAD_S, rel=1e-5)
    assert model["anchored"]["solve_overhead_s"] == payload["solve_overhead_s"]
    acceptance = measurement["equal_time"]["acceptance"]
    for role in ("candidates", "validation"):
        assert acceptance[role]["verdict"] == "PASS" and acceptance[role]["accepted"]
        assert abs(acceptance[role]["deviation"]) < 1e-6
    assert acceptance["same_run"] is False and acceptance["d3_nearest_raw_mean_effort"] == centre
    assert payload["r_sol_stats"]["probe_in_process"] == json.loads(record.read_text())[
        "backend_payload"]["r_sol_stats"]
    assert "fit:fit_summary" in measurement["raw_files"]
    assert payload["effort_check"]["source"].endswith("run ec (owner decision on 31.35)")
    assert payload["effort_check"]["stream"] == probe.EFFORT_CHECK_STREAM
    assert {"effort_check_result", "effort_check_csv"} <= set(measurement["raw_files"])
    assert measurement["equal_time"]["validation"]["within_bound"] is True
    assert set(measurement["owner_decisions"]) == {"D1", "D2", "D3", "D4", "C6", "L0"}
    assert measurement["equal_time"]["time_matched"]["works"] == [BASE_T]
    assert measurement["equal_time"]["time_matched"]["efforts"] == [centre]
    assert model["model_errors_beyond_bound"] == []
    assert model["model_error_role"] == "information (owner decision L0)"
    for name, item in measurement["raw_files"].items():
        assert _sha(pathlib_path(item["path"])) == item["sha256"], name
    assert frozen["raw_samples_sha256"] == measurement["raw_files"]["probe_samples_csv"]["sha256"]
    assert frozen["backend_payload"]["vdf_reference"]["reference_path"] == \
        measurement["raw_files"]["vdf_reference"]["path"]
    server = lambda: EquixBackend(hashx_mode="compiled", library_path=FAKE_LIBRARY, role="server")
    loaded = load_calibration(str(frozen_path), backend=server(), allow_non_experimental=True)
    assert mapping.effort_for_work(BASE_T, loaded.backend_obj).effort == centre
    with pytest.raises(CalibrationError, match="docs/POW/equix/calibration-2026-10/FROZEN.md"):
        load_calibration(str(frozen_path), backend=server())  # not listed: refused


def pathlib_path(text):
    import pathlib
    path = pathlib.Path(text)
    return path if path.is_absolute() else pathlib.Path(PROJECT_ROOT) / path


@pytest.mark.parametrize("case", ["not-d3", "deviation", "verification", "dirty",
                                  "half-width", "not-calibration-grade", "out-exists",
                                  "archived", "same-id", "other-code",
                                  "effort-fails", "effort-fixed-stream", "effort-missing",
                                  "other-base-t", "no-attempts", "candidates-fail"])
def test_promote_refuses_and_writes_nothing(env, capsys, monkeypatch, case):
    reference = _reference(env)
    extra = ("--skip", "latency") if case == "not-calibration-grade" else ()
    record = _probe_record(env, reference, *extra)
    centre = CENTRE
    kw, chosen, out, cid = {}, centre, None, "equix-e8-frozen-test"
    fit_run = _fit_run(env, centre)
    if case == "not-d3":
        chosen = centre + 1
    elif case == "deviation":
        kw = dict(validation_dev=0.08)
    elif case == "verification":
        kw = dict(failed=1)
    elif case == "dirty":
        kw = dict(dirty=True)
    elif case == "half-width":
        kw = dict(validation_rel=0.9, n=3)
    elif case == "out-exists":
        out = env["dir"] / "existing"
        out.mkdir()
    elif case == "archived":
        out = os.path.join(PROJECT_ROOT, "docs", "POW", "equix", "calibration", "never")
    elif case == "same-id":
        cid = "equix-e8-probe-test"
    elif case == "no-attempts":           # C6: the estimator needs equix_attempts
        kw = dict(no_attempts=True)
    elif case == "candidates-fail":       # C6: the candidates run must pass too
        kw = dict(candidates_dev=0.08)
    elif case == "other-base-t":          # C2: a run at another T than the reference's
        fit_run = _write_run(env, "fit-2t", efforts={e: _spread(_line(centre, e), 0.001, 100)
                                                     for e in (1, 2, 3)}, base_t=2 * BASE_T)
    elif case == "other-code":
        monkeypatch.setattr(e8, "measuring_code_changes",
                            lambda a, b: ["src/pow/backends/equix/backend.py"])
    effort = True
    if case == "effort-fails":
        effort = _effort_check(env, passing=False, name="ec-fails")
    elif case == "effort-fixed-stream":
        effort = _effort_check(env, stream="one solution stream per grid E", name="ec-fixed")
    elif case == "effort-missing":
        effort = None
    candidates, validation = _equal_time_runs(env, centre, **kw)
    rc, out = _promote(env, record, reference, candidates, validation, "--fit-run", str(fit_run),
                       chosen=chosen, cid=cid, out=out, effort_check=effort)
    err = capsys.readouterr().err
    assert rc == 2, err
    expected = {"not-d3": "the validation run did not measure E=14",
                "deviation": "validation run: E=13 count-normalized deviation +8.0000%",
                "verification": "failed verification", "dirty": "dirty",
                "half-width": "UNCERTAIN", "not-calibration-grade": "calibration-grade",
                "out-exists": "never overwritten", "archived": "archived",
                "same-id": "new calibration_id",
                "other-code": "measured with other code", "effort-fails": "23.2 bound",
                "effort-fixed-stream": "fixed stream", "effort-missing": "--effort-check",
                "other-base-t": f"base_t {2 * BASE_T} is not the VDF reference's {BASE_T}",
                "no-attempts": "equix_attempts",
                "candidates-fail": "candidates run: E=13 count-normalized deviation"}[case]
    assert expected in err
    if case == "out-exists":
        assert list(out.iterdir()) == []
    else:
        assert not os.path.lexists(out)


# --- O-11 (Part B): new records and references name the CPU topology they were measured on ---

def _fake_topology(tmp_path, cores=4):
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tests" / "experiments"))
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "experiments" / "seed" / "lib"))
    from fake_sysfs import build_sysfs, one_thread_per_core
    import cpu_topology
    root = build_sysfs(tmp_path / "sysfs", one_thread_per_core(cores))
    snap = cpu_topology.read_topology(str(root))
    return root, {"schema": "cpu-topology/2", "sha256": cpu_topology.snapshot_sha256(snap),
                  "snapshot": snap}


def test_the_vdf_reference_carries_its_cpu_topology(env, tmp_path):
    root, entry = _fake_topology(tmp_path)
    summary = _write_run(env, "vdf-ref-topo", vdf=_spread(TARGET_S, 0.01, 21))
    out = env["dir"] / "reference-topo.json"
    assert e8.main(["vdf-reference", "--summary", str(summary), "--reference-id", "vdf-ref-t",
                    "--out", str(out), "--topology-root", str(root)]) == 0
    assert json.loads(out.read_text())["cpu_topology"] == entry


def test_a_promoted_record_carries_its_cpu_topology(env, capsys, tmp_path):
    root, entry = _fake_topology(tmp_path)
    reference = _reference(env)
    record = _probe_record(env, reference)
    candidates, validation = _equal_time_runs(env, CENTRE)
    fit_run = _fit_run(env, CENTRE)
    rc, out = _promote(env, record, reference, candidates, validation, "--fit-run", str(fit_run),
                       "--topology-root", str(root), chosen=CENTRE)
    assert rc == 0, capsys.readouterr().err
    frozen = json.loads((out / "equix-e8-frozen-test.json").read_text())
    assert frozen["measurement"]["cpu_topology"] == entry


def test_no_record_or_reference_is_written_without_a_readable_topology(env, capsys, tmp_path):
    summary = _write_run(env, "vdf-ref-none", vdf=_spread(TARGET_S, 0.01, 21))
    out = env["dir"] / "reference-none.json"
    assert e8.main(["vdf-reference", "--summary", str(summary), "--reference-id", "x",
                    "--out", str(out), "--topology-root", str(tmp_path / "empty")]) != 0
    assert not out.exists()
    reference = _reference(env)
    record = _probe_record(env, reference)
    candidates, validation = _equal_time_runs(env, CENTRE)
    fit_run = _fit_run(env, CENTRE)
    rc, frozen_dir = _promote(env, record, reference, candidates, validation, "--fit-run",
                              str(fit_run), "--topology-root", str(tmp_path / "empty"),
                              chosen=CENTRE)
    assert rc != 0 and not os.path.lexists(frozen_dir)    # nothing written, not even the dir


def test_new_records_and_references_name_the_host_they_were_made_on(env, capsys, tmp_path):
    """F-02: the reference and the promoted record carry the salted hostname hash of the
    host that made them (records must be made on the measuring host)."""
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "experiments" / "seed" / "lib"))
    import seed_arms
    root, _ = _fake_topology(tmp_path)
    summary = _write_run(env, "vdf-ref-host", vdf=_spread(TARGET_S, 0.01, 21))
    ref_out = env["dir"] / "reference-host.json"
    assert e8.main(["vdf-reference", "--summary", str(summary), "--reference-id", "vdf-ref-h",
                    "--out", str(ref_out), "--topology-root", str(root)]) == 0
    assert json.loads(ref_out.read_text())["host_fingerprint"] == seed_arms.host_fingerprint()
    reference = _reference(env)
    record = _probe_record(env, reference)
    candidates, validation = _equal_time_runs(env, CENTRE)
    fit_run = _fit_run(env, CENTRE)
    rc, out = _promote(env, record, reference, candidates, validation, "--fit-run", str(fit_run),
                       "--topology-root", str(root), chosen=CENTRE)
    assert rc == 0, capsys.readouterr().err
    frozen = json.loads((out / "equix-e8-frozen-test.json").read_text())
    assert frozen["measurement"]["host_fingerprint"] == seed_arms.host_fingerprint()


def test_the_reference_and_promote_helpers_read_the_fake_sysfs_not_the_real_host(env, capsys):
    """OB-7: _reference and _promote without a --topology-root record the module's fake
    topology."""
    reference = _reference(env)
    snap = json.loads(reference.read_text())["cpu_topology"]["snapshot"]
    assert sorted(c["core_id"] for c in snap["cpus"].values()) == CORE_IDS
    record = _probe_record(env, reference)
    candidates, validation = _equal_time_runs(env, CENTRE)
    rc, out = _promote(env, record, reference, candidates, validation, "--fit-run",
                       str(_fit_run(env, CENTRE)), chosen=CENTRE)
    assert rc == 0, capsys.readouterr().err
    frozen = json.loads((out / "equix-e8-frozen-test.json").read_text())
    snap = frozen["measurement"]["cpu_topology"]["snapshot"]
    assert sorted(c["core_id"] for c in snap["cpus"].values()) == CORE_IDS


# --- C6 (owner decisions 3 and 4 and D2, 2026-11-10): promote's estimator, acceptance and model ---

def test_the_count_normalized_estimator_by_hand(env):
    """(sum t / sum a) / p_E and its delta-method SE, as analyze_v2.py (job 591) computes it."""
    t, a = [0.10, 0.30, 0.20, 0.40], [10, 14, 9, 15]
    raw = _write_run(env, "cn", efforts={12: t}, attempts={12: a})
    run = e8.load_run(raw)
    est = e8.count_normalized(run["raw"], 12)
    expected = float(1 / mapping.p_effort(12))
    r = sum(t) / sum(a)
    res = [ti - r * ai for ti, ai in zip(t, a)]
    se = (sum(x * x for x in res) / 3 / 4) ** 0.5 / (sum(a) / 4)
    assert est["n"] == 4 and est["mean_attempts"] == 12.0
    assert est["expected_attempts"] == float(Fraction(2 ** 32, (2 ** 32 - 1) // 12 + 1))
    assert est["expected_attempts"] == pytest.approx(12.0, rel=1e-8)
    assert est["mean_s"] == pytest.approx(r * expected, rel=1e-12)
    assert est["se_s"] == pytest.approx(se * expected, rel=1e-12)


@pytest.mark.parametrize("mean, se, verdict", [(1.00, 0.01, "PASS"), (1.04, 0.01, "UNCERTAIN"),
                                               (0.90, 0.01, "FAIL"), (1.00, 0.03, "UNCERTAIN")])
def test_the_acceptance_is_the_ci_inside_five_percent(mean, se, verdict):
    target = {"mean": 1.0, "sem": 0.001}
    block = e8.acceptance_block({"mean_s": mean, "se_s": se}, target)
    rel = ((se / mean) ** 2 + 0.001 ** 2) ** 0.5
    assert block["deviation"] == pytest.approx(mean - 1, abs=1e-12)
    assert block["ci95_deviation"] == pytest.approx([mean * (1 - e8.Z95 * rel) - 1,
                                                     mean * (1 + e8.Z95 * rel) - 1])
    assert block["verdict"] == verdict and block["accepted"] == (verdict == "PASS")


def test_the_anchored_overhead_maps_base_t_to_the_chosen_effort():
    # plan-next's job-3 example: c_vdf 0.114952 / 10000, r_sol 188.138781 -> 0.0511693 s
    c_vdf, r_sol = "0.0000114952", "188.138781"
    o = e8.anchored_overhead(10000, c_vdf, 12, r_sol)
    assert float(o) == pytest.approx(0.0511693, abs=1e-7)
    calib = dict(c_vdf=c_vdf)
    x = (10000 * Fraction(c_vdf) - Fraction(e8.dec(o, 9))) * Fraction(r_sol)
    assert mapping.round_half_up(x) == 12 and abs(x - 12) < Fraction(1, 10 ** 5)
    assert e8.anchored_overhead(10000, c_vdf, 30, r_sol) < 0
    assert calib


def test_the_model_errors_are_relative_to_the_measured_mean():
    points = [{"effort": 1, "n": 5, "runs": ["r"], "mean_s": 0.030},
              {"effort": 100, "n": 5, "runs": ["r"], "mean_s": 0.600}]
    errors = e8.model_errors(points, "0.05", "200")
    assert errors[0]["predicted_s"] == pytest.approx(0.055)
    assert errors[0]["relative_error"] == pytest.approx(0.055 / 0.030 - 1)
    assert errors[1]["relative_error"] == pytest.approx(0.55 / 0.600 - 1)
    assert [e["within_bound"] for e in errors] == [False, False]


def test_one_interleaved_run_serves_as_candidates_and_validation(env, capsys):
    """C6: one interleaved run (VDF and E in one schedule) is both roles; its files are copied
    once and the record says so."""
    reference = _reference(env)
    record = _probe_record(env, reference)
    run = _write_run(env, "interleaved", vdf=_spread(TARGET_S, 0.01, 21),
                     efforts={CENTRE: _spread(TARGET_S, 0.005, 60)})
    fit_run = _fit_run(env, CENTRE)
    rc, out = _promote(env, record, reference, run, run, "--fit-run", str(fit_run),
                       chosen=CENTRE)
    assert rc == 0, capsys.readouterr().err
    frozen = json.loads((out / "equix-e8-frozen-test.json").read_text())
    equal_time = frozen["measurement"]["equal_time"]
    assert equal_time["acceptance"]["same_run"] is True
    assert equal_time["acceptance"]["candidates"] == equal_time["acceptance"]["validation"]
    raw_files = frozen["measurement"]["raw_files"]
    assert raw_files["candidates_summary"] == raw_files["validation_summary"]
    assert sorted(p.name for p in out.iterdir()).count("interleaved_raw.csv") == 1
    # the run's E points enter the time model once, not twice
    point = [p for p in equal_time["time_model"]["points"] if p["effort"] == CENTRE][0]
    assert point["n"] == 60


@pytest.mark.parametrize("case", ["fit-off-the-line", "candidates-off-the-fit"])
def test_promote_reports_the_model_error_and_does_not_refuse(env, capsys, case):
    """Owner decision L0 (2026-11-10, after job 592): a model error above 5 % at fit points is
    reported (stderr and the record), never a refusal; the record is time-matched at W = base_t
    only, and it still maps W = base_t to the chosen E."""
    reference = _reference(env)
    record = _probe_record(env, reference)
    chosen = CENTRE
    if case == "fit-off-the-line":            # 20 % below the line at E = 30
        candidates, validation = _equal_time_runs(env, CENTRE)
        fit_run = _fit_run(env, CENTRE, efforts=(1, 2, 3, 30), off=0.8)
    else:   # D3 and the validation agree on centre + 1; the fit run lies on the centre line
        candidates, validation = _equal_time_runs(env, CENTRE + 1)
        fit_run = _fit_run(env, CENTRE)
        chosen = CENTRE + 1
    capsys.readouterr()
    rc, out = _promote(env, record, reference, candidates, validation, "--fit-run", str(fit_run),
                       chosen=chosen)
    err = capsys.readouterr().err
    assert rc == 0, err
    assert "[note] the anchored time model's relative error exceeds 5% at [" in err
    assert "predicted / measured mean - 1 at every fit point: E=1 " in err
    frozen = json.loads((out / "equix-e8-frozen-test.json").read_text())
    equal_time = frozen["measurement"]["equal_time"]
    model = equal_time["time_model"]
    beyond = [e["effort"] for e in model["model_errors"] if not e["within_bound"]]
    assert beyond and model["model_errors_beyond_bound"] == beyond
    assert model["model_error_bound"] == 0.05
    assert equal_time["time_matched"]["works"] == [BASE_T]
    assert equal_time["time_matched"]["efforts"] == [chosen]
    assert equal_time["mapping_effort_at_base_t"] == chosen
    server = EquixBackend(hashx_mode="compiled", library_path=FAKE_LIBRARY, role="server")
    loaded = load_calibration(str(out / "equix-e8-frozen-test.json"), backend=server,
                              allow_non_experimental=True)
    assert mapping.effort_for_work(BASE_T, loaded.backend_obj).effort == chosen


def test_analyze_reports_the_primary_estimate_and_the_accepted_efforts(env, capsys):
    reference = _reference(env)
    candidates, _ = _equal_time_runs(env, CENTRE)
    capsys.readouterr()
    assert e8.main(["analyze", "--vdf-reference", str(reference), "--run", str(candidates)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["accepted_efforts"] == [CENTRE]
    primary = report["efforts"][str(CENTRE)]["measurements"][0]["primary"]
    assert primary["verdict"] == "PASS" and abs(primary["deviation"]) < 1e-6


def test_promote_has_no_half_width_option():
    with pytest.raises(SystemExit):
        e8.build_parser().parse_args(["promote", "--probe-record", "p", "--vdf-reference", "r",
                                      "--run", "candidates=c", "--chosen-effort", "1",
                                      "--calibration-id", "x", "--host-class", "local",
                                      "--out-dir", "o", "--half-width-rel", "0.025"])


def test_a_byte_identical_copy_may_share_a_file_name_and_a_different_one_may_not(env, capsys):
    """C6: the interleaved run's gate archive and the VDF reference's copy of it share a name
    and bytes (accepted, copied once); a same-named file with other bytes is refused."""
    reference = _reference(env)
    record = _probe_record(env, reference)
    candidates, validation = _equal_time_runs(env, CENTRE)
    fit_run = _fit_run(env, CENTRE)
    raw = pathlib.Path(str(candidates).replace("_summary.json", "_raw.csv"))
    same, other = env["dir"] / "copy-same", env["dir"] / "copy-other"
    same.mkdir()
    other.mkdir()
    (same / raw.name).write_bytes(raw.read_bytes())
    (other / raw.name).write_bytes(raw.read_bytes() + b"\n")
    rc, out = _promote(env, record, reference, candidates, validation, "--fit-run", str(fit_run),
                       "--attach", str(same / raw.name), chosen=CENTRE)
    assert rc == 0, capsys.readouterr().err
    assert sorted(p.name for p in out.iterdir()).count(raw.name) == 1
    capsys.readouterr()
    rc, out2 = _promote(env, record, reference, candidates, validation, "--fit-run", str(fit_run),
                        "--attach", str(other / raw.name), chosen=CENTRE,
                        cid="equix-e8-frozen-test-2")
    assert rc == 2 and "share a file name with different contents" in capsys.readouterr().err
    assert not os.path.lexists(out2)
