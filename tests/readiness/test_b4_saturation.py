"""B4 — W3b: the saturation guard (PLAN.md W3's guard; the batch brief's section 4 B4 and section 2
override 1). The mechanics, by the owner's B1/C2 rule: schema 7's saturation policy and the call
from validate() are C2's.

- server_busy_steady: the server container's CPU usage over wall time between its monitor ticks
  inside the attackers' common steady window (W5).
- SERVER_BUSY_HIGH (a flag) above the policy's flag_above, SERVER_SATURATED (VOID) above its
  void_above; the values (0.40, 0.50) live in the policy, never in the code; a window the monitor
  does not measure is VOID (SERVER_LOAD_UNMEASURED).
- Per-process attacker throughput in every run (process_throughputs), count-based and steady.
- Both carried into the aggregate; v10 decisions and values unchanged.
"""
import json
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "experiments" / "seed" / "validation"))
sys.path.insert(0, str(PROJECT_ROOT / "tests" / "experiments"))
sys.path.insert(0, str(HERE))

import aggregate_campaign as agg  # noqa: E402
import test_b3_time_bounded as tb3  # noqa: E402
import test_seed_aggregate_campaign as tagg  # noqa: E402
import test_seed_validator as tsv  # noqa: E402

vsr = tsv.vsr
# make_run points the validator at its scratch calibration set: restore its defaults
_restore_validator_paths = tsv._restore_validator_paths

# the commit before B4: its validator is the reference for v10
PRE_B4 = "bd833866cdae4354f6a2d540239635b34220c6a6"
# override 1's provisional values, as the v11 manifest's policy will carry them
POLICY = {"flag_above": 0.40, "void_above": 0.50}
WINDOW = (tsv.T0 + 3, tsv.T0 + 9)


@pytest.fixture(autouse=True)
def _quick(monkeypatch, tmp_path):
    monkeypatch.setattr(agg, "BOOTSTRAP_REPLICATES", 200)
    monkeypatch.setattr(agg, "REPO_ROOT", str(tmp_path))


def busy_samples(busy, *, seconds=19):
    """Server monitor samples every second from T0 - 6 (the fixture's span) whose CPU counter
    grows by busy x 10^6 us a second, on an exact monotonic clock."""
    return [(i + 1, tsv.T0 - 6 + i, round(busy * 1_000_000) * i, 4096, 4096, 1, i * 10 ** 9)
            for i in range(seconds)]


# --- the measure -------------------------------------------------------------------------------

def test_server_busy_is_the_cpu_delta_over_the_wall_delta_inside_the_window():
    """Ticks at 0..10 s; the CPU counter grows 0.3 s a second, except 1 s a second before 2 s:
    only the ticks inside [3, 9] count, so the busy is 0.3."""
    samples, cpu = [], 0
    for t in range(11):
        samples.append((float(t), t * 10 ** 9, cpu))
        cpu += 1_000_000 if t < 2 else 300_000
    assert vsr.server_busy(samples, (3.0, 9.0)) == pytest.approx(0.3)
    assert vsr.server_busy(samples, (3.5, 3.9)) is None        # no two ticks inside


def test_the_common_steady_window_is_every_processs_window():
    steady = {"processes": {"w1": {"window": [110.0, 200.0]}, "w2": {"window": [110.4, 200.4]}}}
    assert vsr.steady_overlap(steady) == (110.4, 200.0)
    assert vsr.steady_overlap({"processes": {"w1": {"window": None}}}) is None
    assert vsr.steady_overlap({"processes": {"w1": {"window": [1.0, 2.0]},
                                             "w2": {"window": [3.0, 4.0]}}}) is None


# --- the guard, synthetic monitor series ----------------------------------------------------------

def saturation(tmp_path, busy, policy=POLICY, window=WINDOW):
    rel = tagg.build(tmp_path, f"b{round(busy * 100)}", samples=busy_samples(busy))
    run = tmp_path / rel
    m = vsr.read_manifest(str(run / "run_manifest.txt"))
    v = vsr.Validation(str(run), "attack")
    out = vsr.check_server_saturation(v, m, window, policy=policy)
    return v, out


@pytest.mark.parametrize("busy,flagged,void", [
    (0.39, False, False), (0.41, True, False), (0.49, True, False), (0.51, False, True)])
def test_the_guard_flags_above_0_40_and_voids_above_0_50(tmp_path, busy, flagged, void):
    v, out = saturation(tmp_path, busy)
    assert out["busy_steady"] == pytest.approx(busy)
    assert v.report["server_load"] == out and out["policy"] == POLICY
    codes = {f["code"] for f in v.report.get("flags", [])}
    assert ("SERVER_BUSY_HIGH" in codes) == flagged
    assert [x["reason_code"] for x in v.voids] == (["SERVER_SATURATED"] if void else [])


def test_the_thresholds_are_the_policys(tmp_path):
    policy = {"flag_above": 0.30, "void_above": 0.44}
    v, _out = saturation(tmp_path, 0.45, policy=policy)
    assert [x["reason_code"] for x in v.voids] == ["SERVER_SATURATED"]
    v, _out = saturation(tmp_path, 0.35, policy=policy)
    assert v.voids == [] and "SERVER_BUSY_HIGH" in {f["code"] for f in v.report["flags"]}
    source = (PROJECT_ROOT / "experiments" / "seed" / "validation" /
              "validate_seed_run.py").read_text()
    assert "0.40" not in source and "0.50" not in source


def test_a_window_the_monitor_does_not_measure_is_void(tmp_path):
    v, out = saturation(tmp_path, 0.2, window=(tsv.T0 + 3.2, tsv.T0 + 3.8))
    assert out["busy_steady"] is None
    assert [x["reason_code"] for x in v.voids] == ["SERVER_LOAD_UNMEASURED"]


# --- per-process attacker throughput ------------------------------------------------------------

def test_every_run_records_each_attacker_processs_throughput():
    """Count-based: w1 served 3 in its 2-s window, w2 2 in 4 s; steady (warm-up 1, D = 4): w1's
    counted 2 and w2's 1 over 4 s (w2's first request ended in its warm-up)."""
    req = tb3.req
    attackers = {"w1": [req(0.0, 0.5), req(0.5, 1.0), req(1.5, 2.0)],
                 "w2": [req(10.0, 10.5), req(12.0, 14.0, "completed_denied"), req(13.0, 14.0)]}
    assert vsr.attacker_throughput(attackers)["process_throughputs"] == {
        "w1": pytest.approx(3 / 2.0), "w2": pytest.approx(2 / 4.0)}
    steady = vsr.attacker_throughput_steady(attackers, warmup_s=1.0, duration_s=4.0)
    assert steady["process_throughputs"] == {"w1": pytest.approx(2 / 4.0),
                                             "w2": pytest.approx(1 / 4.0)}


def test_a_v10_runs_report_carries_the_per_process_throughput(tmp_path):
    rel = tagg.build(tmp_path, "a", k=2)
    out = vsr.validate(str(tmp_path / rel), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    rates = out["report"]["attacker_throughput"]["process_throughputs"]
    assert set(rates) == {"attacker-1-w1", "attacker-1-w2"} and all(r > 0 for r in rates.values())


# --- into the aggregate ---------------------------------------------------------------------------

def guarded_run(tmp_path, name, *, busy):
    """A VALID time-bounded run whose attacker's 400 requests end between T0 + 3 and T0 + 7
    (its steady window: [T0 + 4, T0 + 7]), its server monitor at ``busy``."""
    n = tsv.ATTACKER_N
    return tagg.build(tmp_path, name, manifest={"count_based": "False"},
                      campaign_edit=tb3.time_bounded, samples=busy_samples(busy), attackers={
                          "attacker-1-w1": tagg._timed("completed_redeemed", tsv.T0 + 3,
                                                       4.0 / n)})


@pytest.fixture
def with_guard(monkeypatch):
    """validate_run as C2 wires it for a time-bounded run: the steady throughput (warm-up 1 s,
    D = 3 s) and the saturation guard over its window."""
    real = agg.validate_run

    def validate_run(run_dir, profile):
        out = real(run_dir, profile)
        attackers = {p.stem: [json.loads(line) for line in p.read_text().splitlines()]
                     for p in pathlib.Path(run_dir, "clients").glob("attacker-*.jsonl")}
        steady = vsr.attacker_throughput_steady(attackers, warmup_s=1.0, duration_s=3.0)
        v = vsr.Validation(run_dir, "attack")
        vsr.check_server_saturation(v, vsr.read_manifest(str(pathlib.Path(
            run_dir, "run_manifest.txt"))), vsr.steady_overlap(steady), policy=POLICY)
        out["report"].update(attacker_throughput_steady=steady,
                             server_load=v.report["server_load"])
        return out
    monkeypatch.setattr(agg, "validate_run", validate_run)


def test_the_aggregate_carries_the_server_load_and_the_process_throughputs(tmp_path,
                                                                           with_guard):
    runs = [("vdf", 1, idx, guarded_run(tmp_path, f"r{idx}", busy=busy))
            for idx, busy in ((1, 0.2), (2, 0.45))]
    cell = tagg.aggregate(tmp_path, runs)["cells"]["vdf/k=1"]
    per_run = [r["values"] for r in cell["runs"]["per_run"]]
    assert [v["server_load"]["busy_steady"] for v in per_run] == [pytest.approx(0.2),
                                                                 pytest.approx(0.45)]
    assert cell["runs"]["server_load"] == {"max_busy_steady": pytest.approx(0.45),
                                           "runs_measured": 2, "runs_busy_high": 1}
    # 300 counted requests over D = 3 s in each run's one attacker process
    assert [v["process_throughputs"] for v in per_run] == [{"attacker-1-w1": 100.0}] * 2
    rate = cell["attackers"]["process_throughput"]
    assert (rate["n"], rate["median"]) == (2, 100.0)


def test_a_v10_aggregate_has_no_server_load_and_the_process_throughputs(tmp_path):
    cell = tagg.aggregate(tmp_path, [("vdf", 2, 1, tagg.build(tmp_path, "a", k=2))])[
        "cells"]["vdf/k=2"]
    assert cell["runs"]["per_run"][0]["values"]["server_load"] is None
    assert cell["runs"]["server_load"] == {"max_busy_steady": None, "runs_measured": 0,
                                           "runs_busy_high": 0}
    assert cell["attackers"]["process_throughput"]["n"] == 2


# --- v10 unchanged ----------------------------------------------------------------------------

@pytest.fixture
def pre_b4(tmp_path):
    """The validator of PRE_B4, beside the current one, its paths set to the current one's."""
    blob = subprocess.run(["git", "-C", str(PROJECT_ROOT), "show",
                           f"{PRE_B4}:experiments/seed/validation/validate_seed_run.py"],
                          check=True, capture_output=True, text=True).stdout
    path = tmp_path / "pre_b4_validate_seed_run.py"
    path.write_text(blob)
    saved = list(sys.path)
    try:
        module = tb3._load(path, "pre_b4_validate_seed_run")
    finally:
        sys.path[:] = saved

    def validate(run_dir):
        for name in ("HERE", "REPO_ROOT", "SEED_LIB", "CAMPAIGN_MANIFEST_PATH",
                     "CALIBRATION_ROOT", "RESULTS_CHECKOUT"):
            setattr(module, name, getattr(vsr, name))
        return module.validate(run_dir, "attack")
    return validate


@pytest.mark.parametrize("arm,defense,k", [("vdf", "on", 2), ("vdf", "off", 1),
                                           ("hashcash", "on", 1), ("equix", "on", 1)])
def test_v10_validation_is_unchanged(tmp_path, pre_b4, arm, defense, k):
    rd = tmp_path / tagg.build(tmp_path, "a", arm, defense=defense, k=k)
    new, old = vsr.validate(str(rd), "attack"), pre_b4(str(rd))
    for key in ("structured_status", "void_reasons"):
        assert old[key] == new[key], key
    assert old["report"].get("flags") == new["report"].get("flags")
    assert tb3.same_or_added(old, new) == []
