"""Campaign fixes, stage 8 (F-26; owner 2026-11-07: clock regime = cold, as the campaign runs).
The F-01 diagnosis's Run C-a supports it (an eval after a 2-s idle gap is the campaign clients'
eval; after a steady spin it is 3.2 x faster at T = 5,000). Here:
- the warm-up's regime (SEED_CLOCK_REGIME, default cold): a 2-s idle gap with /proc/cpuinfo MHz
  evidence (COLD_SCHEMA) instead of the busy spin, and the same gap before every timed sample of
  the calibration tools (sample_gap; nothing outside in_node);
- the regime in the manifest (v13 pins clock_regime cold and the MHz sampler's 1-s interval), in
  every run (the driver exports both) and in the T-level record (a v13 render refuses a record of
  another regime);
- V-3 extended: the run's regime is its calibration check's; the per-core MHz sampler covered
  every cpu of the map."""

import copy
import csv
import inspect
import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
for _path in (PROJECT_ROOT, SEED_DIR / "calibration", SEED_DIR / "lib", SEED_DIR / "validation",
              PROJECT_ROOT / "tests" / "experiments", HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import in_node  # noqa: E402
import seed_arms  # noqa: E402
import seed_render  # noqa: E402
import steady_warmup as sw  # noqa: E402
import test_cf1_v13_draft as cf1  # noqa: E402
import validate_seed_run as vsr  # noqa: E402
from experiments.scripts.pow_equix import cores_vs_time_report as cvtr  # noqa: E402
from seed_comparison_root import edit_campaign  # noqa: E402
from test_steady_warmup import Fake  # noqa: E402

UTC = "2026-11-08T00:00:00Z"


def fake_cold(mhz=lambda t, cpu: 800.0, cpus=(9,)):
    fake = Fake(mhz, cpus_in_cpuinfo=list(cpus))
    fake.t0 = fake.now
    kw = fake.kw()
    kw.pop("start_workers")
    kw["utcnow"] = lambda: UTC
    return fake, kw


# --- the warm-up's regime --------------------------------------------------------------------

def test_the_regime_constants():
    assert sw.DEFAULT_REGIME == "cold" and sw.REGIMES == ("cold", "steady")
    assert sw.IDLE_GAP_S == 2.0 == cf1.DRAFT["pinned"]["legit_interval"]["value"]
    assert seed_arms.CLOCK_REGIME == "cold" and seed_arms.MHZ_SAMPLE_INTERVAL_S == 1


def test_the_cold_warm_up_idles_2_s_and_writes_its_evidence(tmp_path):
    fake, kw = fake_cold()
    path = tmp_path / "warmup-l.jsonl"
    entry = sw.idle_gap("cold-1", [9], path=str(path), **kw)
    assert entry["passed"] and entry["schema"] == sw.COLD_SCHEMA and entry["regime"] == "cold"
    assert entry["duration_s"] == sw.IDLE_GAP_S and len(entry["samples"]) == 9
    assert fake.started is None                         # no busy worker
    (written,) = [json.loads(x) for x in path.read_text().splitlines()]
    assert written == entry and sw.evidence_problems(written, cpus=[9]) == []


def test_maybe_warm_up_follows_the_regime(tmp_path, monkeypatch):
    path = tmp_path / "w.jsonl"
    monkeypatch.setenv(sw.ENV, str(path))
    monkeypatch.delenv(sw.REGIME_ENV, raising=False)
    fake, kw = fake_cold()
    entry = sw.maybe_warm_up("x", [9], start_workers=fake.start_workers, **kw)
    assert entry["schema"] == sw.COLD_SCHEMA and fake.started is None
    monkeypatch.setenv(sw.REGIME_ENV, "warm")
    with pytest.raises(sw.SteadyWarmupError, match="is not one of"):
        sw.maybe_warm_up("x", [9], **kw)


@pytest.mark.parametrize("change, text", [
    (lambda e: e.update(regime="steady"), "regime 'steady' is not 'cold'"),
    (lambda e: e.update(passed=False), "did not pass"),
    (lambda e: e.update(constants=dict(e["constants"], gap_s=1.0)), "constants"),
    (lambda e: e.update(samples=e["samples"][:4]), "not at the 2.0-s gap's end"),
    (lambda e: e.update(cpus=[9, 30]), "are not measured cpus"),
])
def test_cold_evidence_is_rechecked(tmp_path, change, text):
    _fake, kw = fake_cold()
    entry = copy.deepcopy(sw.idle_gap("c", [9], path=str(tmp_path / "w"), **kw))
    change(entry)
    assert any(text in p for p in sw.evidence_problems(entry, cpus=[9])), \
        sw.evidence_problems(entry, cpus=[9])


def test_in_node_accepts_cold_evidence(tmp_path):
    _fake, kw = fake_cold()
    entry = sw.idle_gap("c", [9], path=str(tmp_path / "w"), **kw)
    doc = {"cpus": [9], "start": {"utc": UTC}, "end": {"utc": UTC},
           "steady_warmup": {"path": "w", "entries": [entry], "read_error": None}}
    assert in_node.warmup_problems(doc) == []


def test_sample_gap_sleeps_only_in_the_cold_regime_inside_in_node(monkeypatch):
    slept = []
    monkeypatch.delenv(sw.ENV, raising=False)
    assert sw.sample_gap(sleep=slept.append) == 0.0 and slept == []
    monkeypatch.setenv(sw.ENV, "/x/warmup.jsonl")
    monkeypatch.delenv(sw.REGIME_ENV, raising=False)
    assert sw.sample_gap(sleep=slept.append) == 2.0 and slept == [2.0]
    monkeypatch.setenv(sw.REGIME_ENV, "steady")
    assert sw.sample_gap(sleep=slept.append) == 0.0 and slept == [2.0]


TOOLS = {"experiments/scripts/pow_calibration/run_d1_stage.py": 1,
         "experiments/scripts/pow_calibration/run_hash_rate.py": 1,
         "experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py": 4,
         "experiments/scripts/pow_equix/pow_equix_probe.py": 1}


@pytest.mark.parametrize("rel, n", sorted(TOOLS.items()))
def test_every_timed_sample_loop_starts_with_the_gap(rel, n):
    text = (PROJECT_ROOT / rel).read_text()
    assert text.count("steady_warmup.sample_gap()") == n


# --- the regime in the T-level record, the manifest and the runs ------------------------------

def test_the_t_level_record_carries_its_regime():
    run = {"run_id": "r", "host_fingerprint": "0" * 64, "measured_utc": "x",
           "c_ref_candidates": ["a"], "c_client_evaluator": "b", "labels": {"a": "A", "b": "B"},
           "clock_regime": "cold"}
    eq = {"level": "L2", "t": 10, "vdf": {"mean_s": 1, "n": 20}, "pow": {}}
    rec = cvtr.t_level_record(run, {"a": 1e-6, "b": 2e-6}, eq)
    assert rec["clock_regime"] == "cold"
    assert "clock_regime" in seed_arms.T_LEVEL_RECORD_OPTIONAL_KEYS
    del run["clock_regime"]
    assert "clock_regime" not in cvtr.t_level_record(run, {"a": 1e-6, "b": 2e-6}, eq)


@pytest.mark.parametrize("regime", (None, "steady"))
def test_a_v13_render_refuses_a_record_of_another_regime(tmp_path, regime):
    root = cf1.filled_root(tmp_path, regime=regime)
    with pytest.raises(SystemExit) as info:
        seed_render.render(cf1.TOPOLOGY, root, cf1.render_env(tmp_path, "vdf", 2, "L1"))
    assert f"was measured in the clock regime {regime!r}; the campaign manifest pins 'cold'" \
        in str(info.value.code)


def test_a_v13_render_records_the_regime_and_the_sampler_interval(tmp_path):
    _commands, m = cf1.render(tmp_path)
    assert (m["clock_regime"], m["mhz_sample_interval_s"]) == ("cold", "1")


def test_a_v13_render_off_the_regime_is_refused(tmp_path):
    with pytest.raises(SystemExit) as info:
        cf1.render(tmp_path, SEED_CLOCK_REGIME="steady")
    assert "pinned.clock_regime: expected 'cold', got 'steady'" in str(info.value.code)


def test_the_driver_runs_the_sampler_at_the_pinned_interval():
    driver = (SEED_DIR / "run_comparison_apptainer.sh").read_text()
    for text in ("CLOCK_REGIME=cold", "MHZ_SAMPLE_INTERVAL_S=1",
                 'SEED_CLOCK_REGIME="${CLOCK_REGIME}"',
                 'SEED_MHZ_SAMPLE_INTERVAL_S="${MHZ_SAMPLE_INTERVAL_S}"',
                 '--interval "${MHZ_SAMPLE_INTERVAL_S}"'):
        assert text in driver, text
    assert "--interval 10" not in driver


# --- V-3 -------------------------------------------------------------------------------------

def run_dir(tmp_path, *, cpus=range(1, 15), samples=2, calcheck="cold", run="cold"):
    rd = tmp_path / "run"
    rd.mkdir(parents=True)
    with open(rd / "cpu-mhz.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["tick", "utc", "cpu", "mhz"])
        for tick in range(1, samples + 1):
            for cpu in cpus:
                w.writerow([tick, UTC, cpu, "1200.0"])
    cal = tmp_path / "cal" / "check"
    cal.mkdir(parents=True)
    lines = [] if calcheck is None else [f"clock_regime={calcheck}"]
    (cal / "run_manifest.txt").write_text("\n".join(lines) + "\n")
    m = {"cpu_map.vdf-server": "7", "cpu_map.infra": "6", "cpu_map.monitor": "1",
         "cpu_map.driver": "2-5", "cpu_map.legit-1": "8-9", "cpu_map.attacker-1": "10-14",
         "cpu_map_sha256": "x", "calcheck_run_dir": "check"}
    if run is not None:
        m["clock_regime"] = run
    return rd, m, str(tmp_path / "cal")


def regime_codes(tmp_path, monkeypatch, **kw):
    rd, m, cal_root = run_dir(tmp_path, **kw)
    monkeypatch.setattr(vsr, "CALIBRATION_ROOT", cal_root)
    v = vsr.Validation(str(rd), "attack")
    vsr.check_clock_regime(v, m, cf1.DRAFT)
    return [r["reason_code"] for r in v.voids], v.report["clock_regime"]


def test_v3_accepts_a_cold_run_with_its_mhz_samples(tmp_path, monkeypatch):
    codes, report = regime_codes(tmp_path, monkeypatch, cpus=range(6, 15))
    assert codes == [] and report["calcheck"] == "cold"
    assert set(report["mhz_samples"]) == {str(c) for c in range(6, 15)}


@pytest.mark.parametrize("kw, code", [
    ({"calcheck": "steady"}, "CLOCK_REGIME_CHANGED"),
    ({"calcheck": None}, "CLOCK_REGIME_UNRECORDED"),
    ({"run": None}, "CLOCK_REGIME_UNRECORDED"),
    ({"samples": 1}, "MHZ_UNSAMPLED"),
    ({"cpus": range(6, 14)}, "MHZ_UNSAMPLED"),             # cpu 14 never sampled
])
def test_v3_voids_a_regime_change_or_a_missing_sampler(tmp_path, monkeypatch, kw, code):
    codes, _report = regime_codes(tmp_path, monkeypatch, **{"cpus": range(6, 15), **kw})
    assert codes == [code]


def test_v3_runs_for_v13_runs_only():
    src = inspect.getsource(vsr.validate)
    assert "check_clock_regime(v, m, campaign)" in src
    assert src.index("v13_campaign(campaign)") < src.index("check_clock_regime(v, m, campaign)")
