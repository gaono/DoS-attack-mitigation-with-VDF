"""B3 — W5: the time-bounded attack (PLAN.md W5 with A25-29, A25-33, A25-34 and A3-09; the batch
prompt's section 4 B3, with section 2's D4 and D5). The mechanics, by the owner's B1/C2 rule:
schema 7 wires them in C2.

- The unified client's --duration S: no request is issued S seconds after the first one, the
  request in flight then finishes, the exit status is the usual one, and every row records the
  process's schedule end (schedule_end_ts_wall); the render helper passes the option.
- The counting rule: a request counts when it ended inside its own process's steady window
  [first issue + warm-up, + D]; the throughput is the served counted requests over D, summed.
- Legit coverage of the attack window (D5: 0.9), the drift rule (PLAN W5's, as policy values) and
  A3-09's monitor stall check.
- A25-29: a time-bounded defense-off run is not VOID for a Phase A lag above epsilon; A25-33: a
  time-bounded run has no attacker shortfall.
- The RF and the aggregate of time-bounded runs divide by the steady throughput.
- v10, count-based, is unchanged: validate() before B3 and after it agree on v10 runs.
"""
import importlib.util
import io
import json
import math
import os
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "experiments" / "seed" / "validation"))
sys.path.insert(0, str(PROJECT_ROOT / "tests" / "experiments"))

import aggregate_campaign as agg  # noqa: E402
import reduction_factor as rf  # noqa: E402
import seed_arms  # noqa: E402
import test_seed_aggregate_campaign as tagg  # noqa: E402
import test_seed_validator as tsv  # noqa: E402
from src.split_client import client  # noqa: E402
from tests.pow.conftest import launch_vdf_stateless_server  # noqa: E402

vsr = tsv.vsr
# make_run points the validator at its scratch calibration set: restore its defaults
_restore_validator_paths = tsv._restore_validator_paths

# the commit before B3: its validator is v10's
PRE_B3 = "4560f24111140662088b3475a99ef959f3dc385e"
DRIFT = {"block_s": 10, "max_relative_change": 0.05, "max_block_sigma": 4,
         "false_void_per_host": 0.01,       # X4 (2026-10-28): the significance-scaled limit
         "max_block_relative": 0.05}        # X8 (2026-10-28): the block test's floor


@pytest.fixture(autouse=True)
def _quick(monkeypatch, tmp_path):
    monkeypatch.setattr(agg, "BOOTSTRAP_REPLICATES", 200)
    monkeypatch.setattr(agg, "REPO_ROOT", str(tmp_path))


# --- --duration, on a fake clock --------------------------------------------------------------

class FakeClock:
    """The client's time.time, time.monotonic, time.perf_counter and time.sleep on one clock."""

    def __init__(self, wall0=1_800_000_000.0):
        self.now, self.wall0, self.sleeps = 0.0, wall0, []

    def time(self):
        return self.wall0 + self.now

    def monotonic(self):
        return self.now

    def perf_counter(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class NeverSet:
    def is_set(self):
        return False


def run_loop(monkeypatch, argv, request_s):
    """run_client_loop with every request taking ``request_s`` on the fake clock: (exit
    status, rows, the clock, the requests' (issue, end) times)."""
    clock, spans = FakeClock(), []

    def request(*_a, **_kw):
        start = clock.now
        clock.now += request_s
        spans.append((start, clock.now))
        return {"outcome": "completed_redeemed"}
    monkeypatch.setattr(client, "time", clock)
    monkeypatch.setattr(client, "do_one_request", request)
    args = client.build_arg_parser().parse_args(
        ["--arm", "vdf", "-t", "127.0.0.1"] + [str(a) for a in argv])
    out = io.StringIO()
    code = client.run_client_loop(args, arm=None, cancel=NeverSet(), out=out)
    return code, [json.loads(line) for line in out.getvalue().splitlines()], clock, spans


def test_the_request_in_flight_at_the_duration_finishes_and_nothing_is_issued_after_it(
        monkeypatch):
    """Requests of 0.375 s, 0.25 s apart, for 2 s: issued at 0, 0.625, 1.25 and 1.875; the last
    ends at 2.25, after the duration, and is kept; no request is issued at or after 2 s."""
    code, rows, clock, spans = run_loop(
        monkeypatch, ["--count", 0, "--interval", 0.25, "--duration", 2], 0.375)
    assert code == 0
    assert spans == [(0.0, 0.375), (0.625, 1.0), (1.25, 1.625), (1.875, 2.25)]
    assert [r["issue_ts_wall"] - clock.wall0 for r in rows] == [0.0, 0.625, 1.25, 1.875]
    assert rows[-1]["terminal_ts_wall"] - clock.wall0 == 2.25
    assert {r["schedule_end_ts_wall"] for r in rows} == {clock.wall0 + 2.0}
    assert clock.now == 2.25                     # it stopped when the last request ended


def test_no_pause_runs_past_the_duration(monkeypatch):
    """Requests of 0.125 s, 0.75 s apart, for 2 s: issued at 0, 0.875 and 1.75; the pause after
    the third is cut to the 0.125 s left, and the client stops at 2 s."""
    code, rows, clock, spans = run_loop(
        monkeypatch, ["--count", 0, "--interval", 0.75, "--duration", 2], 0.125)
    assert code == 0 and [s for s, _e in spans] == [0.0, 0.875, 1.75]
    assert clock.sleeps == [0.75, 0.75, 0.125] and clock.now == 2.0


def test_the_count_still_applies_with_a_duration(monkeypatch):
    code, rows, _clock, _spans = run_loop(
        monkeypatch, ["--count", 2, "--interval", 0.25, "--duration", 2], 0.125)
    assert code == 0 and len(rows) == 2


def test_without_a_duration_a_row_has_no_schedule_end(monkeypatch):
    code, rows, _clock, _spans = run_loop(monkeypatch, ["--count", 3], 0.125)
    assert code == 0 and len(rows) == 3
    assert {r["schedule_end_ts_wall"] for r in rows} == {None}


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "x"])
def test_a_duration_that_is_not_a_positive_number_is_refused(value, capsys):
    with pytest.raises(SystemExit):
        client.build_arg_parser().parse_args(["--arm", "vdf", "-t", "h", "--duration", value])
    # the option's own refusal, not argparse's "unrecognized arguments"
    assert "argument --duration:" in capsys.readouterr().err


@pytest.fixture
def vdf_server(tmp_path):
    port, proc = launch_vdf_stateless_server(tmp_path)
    yield port
    proc.terminate()
    proc.wait(timeout=30)


def test_a_real_client_stops_at_its_duration_and_exits_0(vdf_server):
    env = {k: v for k, v in os.environ.items() if k != "VDF_TRACE_FILE"}
    env["PYTHONPATH"] = str(PROJECT_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, "-m", "src.split_client.client", "--arm", "vdf", "-t", "127.0.0.1",
         "-p", str(vdf_server), "--count", "0", "--interval", "0.2", "--duration", "1.5"],
        capture_output=True, text=True, cwd=PROJECT_ROOT, env=env, timeout=120)
    assert proc.returncode == 0, proc.stderr
    rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    first = rows[0]["issue_ts_wall"]
    assert len(rows) >= 3
    # the client stops by the monotonic clock; the rows carry wall times, and this laptop's
    # wall clock steps now and then (NEW-2): a margin here, the exact rule on the fake clock
    assert all(r["issue_ts_wall"] < first + 1.5 + 0.25 for r in rows)
    assert len({r["schedule_end_ts_wall"] for r in rows}) == 1
    assert rows[0]["schedule_end_ts_wall"] == pytest.approx(first + 1.5)


def test_the_render_passes_the_duration_to_the_unified_client():
    cfg = seed_arms.arm_config_from_env({"COMPARISON": "1", "ARM": "vdf"},
                                        selector_mode="stateless")
    frozen = ("sleep 0 && cd /vdf && PYTHONPATH=/vdf python3 -u -m src.dos.vdf_client "
              "-t 10.150.0.100 -p 65432 --count 0 --interval 0.0 --seed 1 --tag a "
              "--protocol-mode split > out.jsonl 2> out.err")
    timed = seed_arms.unified_client_command(frozen, cfg, mount="/vdf", duration_s=100)
    plain = seed_arms.unified_client_command(frozen, cfg, mount="/vdf")
    assert "--duration 100 " in timed and "--duration" not in plain
    assert timed.replace("--duration 100 ", "") == plain


# --- the counting rule ---------------------------------------------------------------------------

def req(issue, end, outcome="completed_redeemed"):
    return {"issue_ts_wall": issue, "terminal_ts_wall": end, "outcome": outcome}


def test_a_request_counts_when_it_ended_inside_its_own_processs_steady_window():
    """Warm-up 10 s, D = 90 s. w1 first issues at 100: its window is [110, 200]; w2 at 103:
    [113, 203]. Counted: w1's ends at 110 (the bound), 150 and 200 (the bound), one of them
    denied; w2's at 150 and 203. Not counted: w1's end at 109 (warm-up) and 200.5 (after its
    window), w2's at 112 (before its window). 4 served in 90 s."""
    attackers = {
        "attacker-1-w1": [req(100.0, 109.0), req(105.0, 110.0), req(140.0, 150.0),
                          req(195.0, 200.0, "completed_denied"), req(199.0, 200.5)],
        "attacker-1-w2": [req(103.0, 112.0), req(140.0, 150.0), req(190.0, 203.0)]}
    tp = vsr.attacker_throughput_steady(attackers, warmup_s=10, duration_s=90)
    assert tp["processes"]["attacker-1-w1"] == {"window": [110.0, 200.0], "requests": 3,
                                                "successes": 2}
    assert tp["processes"]["attacker-1-w2"] == {"window": [113.0, 203.0], "requests": 2,
                                                "successes": 2}
    assert (tp["requests"], tp["successes"], tp["span_s"]) == (5, 4, 90)
    assert tp["successes_per_s"] == pytest.approx(4 / 90)
    assert (tp["warmup_s"], tp["duration_s"]) == (10, 90)


def test_a_process_without_usable_times_leaves_the_span_undefined():
    attackers = {"attacker-1-w1": [req(100.0, 150.0), req(float("nan"), 151.0)]}
    tp = vsr.attacker_throughput_steady(attackers, warmup_s=10, duration_s=90)
    assert tp["span_s"] is None and tp["successes_per_s"] is None


# --- coverage, drift, A3-09 --------------------------------------------------------------------

def test_legit_coverage_is_the_share_of_the_attack_window_its_schedule_spans():
    """The attack spans [100, 200]: a legit host from 102 to 199 covers 0.97; one from 95 to 185
    covers 0.85, below the minimum 0.9: VOID."""
    attackers = [req(100.0, 140.0), req(150.0, 200.0)]
    legit = {"legit-1": [req(102.0, 102.1), req(198.0, 199.0)],
             "legit-2": [req(95.0, 95.1), req(180.0, 185.0)]}
    assert vsr.legit_coverage(legit["legit-1"], (100.0, 200.0)) == pytest.approx(0.97)
    v = vsr.Validation("unused", "attack")
    out = vsr.check_legit_coverage(v, legit, attackers, minimum=0.9)
    assert out["hosts"] == {"legit-1": pytest.approx(0.97), "legit-2": pytest.approx(0.85)}
    assert [x["reason_code"] for x in v.voids] == ["LEGIT_COVERAGE"]
    assert "legit-2" in v.voids[0]["detail"]


def blocks(counts, *, first=1000.0, warmup=10.0, block=10.0):
    """One process's rows: a warm-up request issued at ``first``, then counts[i] requests
    ending in the middle of block i of its steady window."""
    rows = [req(first, first + 1.0)]
    for i, n in enumerate(counts):
        end = first + warmup + i * block + block / 2
        rows += [req(end - 0.05, end) for _ in range(n)]
    return rows


@pytest.mark.parametrize("counts,change,sigma,void", [
    # flat with noise: mean 100, slope -8/60 a block, x 9 / 100 = -0.012; largest |dev| 4 = 0.4 sigma
    ([100, 104, 96, 101, 99, 103, 97, 100, 100], -0.012, 0.4, False),
    # a 51 % rise: sum (i-4)(c-10) = 34 over 60, x 9 / 10
    ([8, 8, 9, 9, 10, 11, 11, 12, 12], 0.51, 2 / math.sqrt(10), True),
    # one block 4.33 sigma out, in the middle: no slope
    ([100, 100, 100, 100, 150, 100, 100, 100, 100], 0.0, (150 - 950 / 9) / math.sqrt(950 / 9),
     True),
])
def test_the_drift_rule_by_hand(counts, change, sigma, void):
    got = vsr.stationarity({"attacker-1-w1": blocks(counts)}, warmup_s=10, duration_s=90,
                           block_s=10)
    assert got["counts"] == counts
    assert got["relative_change"] == pytest.approx(change, abs=1e-9)
    assert got["max_deviation_sigma"] == pytest.approx(sigma)
    v = vsr.Validation("unused", "attack")
    vsr.check_stationarity(v, {"attacker-1": {"attacker-1-w1": blocks(counts)}}, warmup_s=10,
                           duration_s=90, policy=DRIFT)
    assert [x["reason_code"] for x in v.voids] == (["ATTACK_DRIFT"] if void else [])


def test_a_host_without_a_counted_request_is_drift_void():
    v = vsr.Validation("unused", "attack")
    vsr.check_stationarity(v, {"attacker-1": {"attacker-1-w1": blocks([0] * 9)}}, warmup_s=10,
                           duration_s=90, policy=DRIFT)
    assert [x["reason_code"] for x in v.voids] == ["ATTACK_DRIFT"]


def test_the_largest_monitor_gap_counts_only_where_it_touches_the_window():
    """A3-09: ticks at 0, 1, 2, 3, 8, 9, 10 s; the 5-s stall lies between 3 and 8."""
    samples = [(float(t), int(t * 1e9)) for t in (0, 1, 2, 3, 8, 9, 10)]
    assert vsr.monitor_max_gap(samples, (2.0, 9.0)) == 5.0
    assert vsr.monitor_max_gap(samples, (8.5, 10.0)) == 1.0
    assert vsr.monitor_max_gap(samples, (0.0, 2.5)) == 1.0


def test_a_monitor_stall_inside_the_attack_is_void(tmp_path):
    """A3-09 on a run: server ticks every second from T0 - 6 except a 5-s stall after T0 + 4."""
    times = [tsv.T0 - 6 + i for i in range(11)] + [tsv.T0 + 9 + i for i in range(4)]
    samples = [(i + 1, t, 1000 * i, 4096) for i, t in enumerate(times)]
    run = tmp_path / tagg.build(tmp_path, "a", samples=samples)
    m = vsr.read_manifest(str(run / "run_manifest.txt"))
    v = vsr.Validation(str(run), "attack")
    gap = vsr.check_monitor_stall(v, m, (tsv.T0 + 3, tsv.T0 + 9), max_gap_s=3.0)
    assert gap == pytest.approx(5.0)
    assert [x["reason_code"] for x in v.voids] == ["MONITOR_STALL"]
    v = vsr.Validation(str(run), "attack")
    assert vsr.check_monitor_stall(v, m, (tsv.T0 - 5, tsv.T0 + 3), max_gap_s=3.0) == \
        pytest.approx(1.0)
    assert v.voids == []


# --- A25-29 and A25-33 -------------------------------------------------------------------------

def time_bounded(data):
    """A campaign manifest of time-bounded runs (W5): count_based pinned false."""
    data["pinned"]["count_based"]["value"] = False


def lagged_defense_off(tmp_path, name, *, count_based):
    kw = {} if count_based else {"manifest": {"count_based": "False"},
                                 "campaign_edit": time_bounded}
    rel = tagg.build(tmp_path, name, defense="off", **kw)
    tsv.set_lag(tmp_path / rel, tsv.IPS["legit-1"], 0.07)       # above epsilon, 0.05 s
    return vsr.validate(str(tmp_path / rel), "attack")


def test_a_time_bounded_defense_off_run_is_flagged_not_void_for_its_phase_a_lag(tmp_path):
    """A25-29: a defense-off run challenges nothing, so the replay's timing model is unused."""
    out = lagged_defense_off(tmp_path, "tb", count_based=False)
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert "PHASE_A_LAG_ABOVE_EPSILON" in {f["code"] for f in out["report"]["flags"]}


def test_a_count_based_defense_off_run_keeps_the_phase_a_lag_void(tmp_path):
    """v10 unchanged: every v10 run is count-based."""
    out = lagged_defense_off(tmp_path, "cb", count_based=True)
    assert "PHASE_A_LAG_ABOVE_EPSILON" in {x["reason_code"] for x in out["void_reasons"]}


def test_a_time_bounded_defended_run_keeps_the_phase_a_lag_void(tmp_path):
    rel = tagg.build(tmp_path, "d", manifest={"count_based": "False"},
                     campaign_edit=time_bounded)
    tsv.set_lag(tmp_path / rel, tsv.IPS["legit-1"], 0.07)
    out = vsr.validate(str(tmp_path / rel), "attack")
    assert "PHASE_A_LAG_ABOVE_EPSILON" in {x["reason_code"] for x in out["void_reasons"]}


def test_a_time_bounded_run_has_no_attacker_shortfall(tmp_path):
    """A25-33: the shortfall needs a requested count."""
    rel = tagg.build(tmp_path, "s", defense="off", manifest={"count_based": "False"},
                     campaign_edit=time_bounded)
    out = vsr.validate(str(tmp_path / rel), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert {s["shortfall"] for s in out["report"]["attacker_shortfall"].values()} == {None}


# --- the RF and the aggregate of time-bounded runs ----------------------------------------------

def manifest(**over):
    m = {"arm": "vdf", "defense": "off", "attacker_k": "2", "attacker_workers": "2",
         "run_idx": "1", "campaign_manifest_version": "11", "campaign_manifest_sha256": "a" * 64,
         "campaign_profile": "campaign", "count_based": "False"}
    m.update({key: f"value-of-{key}" for key in rf.TIMELINE_KEYS if key != "count_based"})
    m.update(over)
    return {k: v for k, v in m.items() if v is not None}


def result(successes, duration, *, steady=True):
    report = {"attacker_throughput": {"successes": 1, "span_s": 1.0}}
    if steady:
        report["attacker_throughput_steady"] = {"successes": successes, "span_s": duration}
    return {"structured_status": "RUN_VALID", "report": report}


def test_a_time_bounded_rf_divides_steady_throughputs_of_different_durations():
    """D5: one 90-s defense-off baseline serves a 600-s defended run of another T level, whose
    solve timeout and windows differ; the RF is 900/90 over 60/600 = 100."""
    off = manifest(solve_timeout="30", window_b_sec="90")
    defended = manifest(defense="on", solve_timeout="120", window_b_sec="600")
    got = rf.reduction_factor(result(900, 90.0), off, result(60, 600.0), defended)
    assert got["reduction_factor"] == pytest.approx(100.0)
    assert (got["defense_off"]["span_s"], got["defended"]["span_s"]) == (90.0, 600.0)


@pytest.mark.parametrize("key", ["attacker_interval", "phase_b_delay", "bgp_warmup_sec",
                                 "count_based"])
def test_a_time_bounded_pair_still_needs_the_same_pace_and_mode(key):
    off, defended = manifest(), manifest(defense="on", **{key: "other"})
    with pytest.raises(rf.ReductionFactorError) as info:
        rf.reduction_factor(result(900, 90.0), off, result(60, 600.0), defended)
    assert info.value.code == "RF_DURATION_MISMATCH"


def test_a_time_bounded_run_without_a_steady_throughput_is_refused():
    with pytest.raises(rf.ReductionFactorError) as info:
        rf.reduction_factor(result(900, 90.0), manifest(), result(60, 600.0, steady=False),
                            manifest(defense="on"))
    assert info.value.code == "RF_SPAN_INVALID"


WARMUP, STEADY = 1.0, 3.0


def time_bounded_run(tmp_path, name, *, defense="on", span):
    """A VALID time-bounded run whose attacker's 400 requests are spread over ``span`` s from
    T0 + 100 (its steady window: [T0 + 101, T0 + 104])."""
    n = tsv.ATTACKER_N
    outcome = "completed_granted" if defense == "off" else "completed_redeemed"
    return tagg.build(tmp_path, name, defense=defense, manifest={"count_based": "False"},
                      campaign_edit=time_bounded, attackers={
                          "attacker-1-w1": tagg._timed(outcome, tsv.T0 + 100, span / n)})


def with_steady(monkeypatch, tmp_path):
    """validate_run as C2 wires it for a time-bounded run: the report gains the steady
    throughput of the attackers (warm-up 1 s, D = 3 s)."""
    real = agg.validate_run

    def validate_run(run_dir, profile):
        out = real(run_dir, profile)
        attackers = {p.stem: [json.loads(line) for line in p.read_text().splitlines()]
                     for p in pathlib.Path(run_dir, "clients").glob("attacker-*.jsonl")}
        out["report"]["attacker_throughput_steady"] = vsr.attacker_throughput_steady(
            attackers, warmup_s=WARMUP, duration_s=STEADY)
        return out
    monkeypatch.setattr(agg, "validate_run", validate_run)


def counted(span, n=None):
    """_timed's requests (issue T0 + 100 + i * step, end half a step later) that end inside
    [T0 + 101, T0 + 104]."""
    n = tsv.ATTACKER_N if n is None else n
    step = span / n
    return sum(1 for i in range(n) if 1.0 <= i * step + step / 2 <= 4.0)


def test_the_aggregate_of_time_bounded_runs_uses_the_steady_throughput(tmp_path, monkeypatch):
    with_steady(monkeypatch, tmp_path)
    off = time_bounded_run(tmp_path, "off", defense="off", span=8.0)
    defended = time_bounded_run(tmp_path, "def", span=40.0)
    out = tagg.aggregate(tmp_path, [("vdf-defense-off", 1, 1, off), ("vdf", 1, 1, defended)])
    tp = out["cells"]["vdf/k=1"]["attackers"]["throughput"]
    assert (tp["successes"], tp["span_s"]) == (counted(40.0), STEADY)
    host = out["cells"]["vdf/k=1"]["attackers"]["hosts"]["attacker-1"]["throughput"]
    assert host["successes"] == counted(40.0)
    [pair] = out["reduction_factor"]["vdf"]["1"]["pairs"]
    assert pair["reduction_factor"] == pytest.approx(counted(8.0) / counted(40.0))
    assert pair["defense_off"]["hosts"]["attacker-1"]["successes"] == counted(8.0)


def test_a_time_bounded_run_without_a_steady_throughput_is_not_aggregated(tmp_path):
    rel = time_bounded_run(tmp_path, "def", span=40.0)
    err = tagg.refused(tmp_path, [("vdf", 1, 1, rel)])
    assert err.code == "AGGREGATE_MISMATCH" and "steady" in str(err)


# --- v10 unchanged -----------------------------------------------------------------------------

def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def pre_b3(tmp_path):
    """The validator of PRE_B3, beside the current one, its paths set to the current one's."""
    blob = subprocess.run(["git", "-C", str(PROJECT_ROOT), "show",
                           f"{PRE_B3}:experiments/seed/validation/validate_seed_run.py"],
                          check=True, capture_output=True, text=True).stdout
    path = tmp_path / "pre_b3_validate_seed_run.py"
    path.write_text(blob)
    saved = list(sys.path)
    try:
        module = _load(path, "pre_b3_validate_seed_run")
    finally:
        sys.path[:] = saved

    def validate(run_dir):
        for name in ("HERE", "REPO_ROOT", "SEED_LIB", "CAMPAIGN_MANIFEST_PATH",
                     "CALIBRATION_ROOT", "RESULTS_CHECKOUT"):
            setattr(module, name, getattr(vsr, name))
        return module.validate(run_dir, "attack")
    return validate


def leaves(tree, path=()):
    """(path, value) of every leaf of a JSON tree: a scalar, an empty dict or a list of scalars."""
    if isinstance(tree, dict) and tree:
        for key, value in tree.items():
            yield from leaves(value, path + (key,))
    elif isinstance(tree, list) and any(isinstance(x, (dict, list)) for x in tree):
        for i, value in enumerate(tree):
            yield from leaves(value, path + (i,))
    else:
        yield path, tree


def value_at(tree, path):
    for key in path:
        tree = tree[key]
    return tree


def same_or_added(old, new):
    """Every leaf of ``old`` has the same value in ``new`` (a later item may add report keys)."""
    changed = []
    for where, value in leaves(old):
        try:
            same = value_at(new, where) == value
        except (KeyError, IndexError, TypeError):
            same = False
        if not same:
            changed.append(where)
    return changed


@pytest.mark.parametrize("case", ["vdf", "vdf-lagged", "defense-off", "defense-off-lagged",
                                  "hashcash", "equix", "two-by-two"])
def test_v10_validation_is_unchanged(tmp_path, pre_b3, case):
    if case == "two-by-two":
        base = tmp_path / "a"
        base.mkdir()
        rd = tsv.multi_run(base)
    else:
        arm = case if case in ("hashcash", "equix") else "vdf"
        defense = "off" if case.startswith("defense-off") else "on"
        rd = tmp_path / tagg.build(tmp_path, "a", arm, defense=defense)
        if case.endswith("lagged"):
            tsv.set_lag(rd, tsv.IPS["legit-1"], 0.07)
    new = vsr.validate(str(rd), "attack")
    old = pre_b3(str(rd))
    # the decisions are the same, and every value the pre-B3 validator reported
    for key in ("structured_status", "void_reasons"):
        assert old[key] == new[key], key
    assert old["report"].get("flags") == new["report"].get("flags")
    assert same_or_added(old, new) == []
    lagged = case.endswith("lagged")
    assert ("PHASE_A_LAG_ABOVE_EPSILON" in {x["reason_code"] for x in new["void_reasons"]}) \
        == lagged
