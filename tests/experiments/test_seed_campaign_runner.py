"""The campaign runner of the Apptainer backend and V-4's shared rule (owner mandate of
2026-10-30, §6, §7, §9.3, §9.4 and §12): windows and the UTC blackout, the seeded order, the
pre-run gate, the abort arithmetic, the retry queue, rule (3) and the run loop with a fake
driver. Nothing here starts a node or reads the live campaign manifest (D5)."""

import copy
import datetime
import json
import math
import os
import pathlib
import stat
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(SEED_DIR / "lib"))

import campaign_runner as cr  # noqa: E402
import foreign_load as fl  # noqa: E402
import host_clock_guard as hcg  # noqa: E402
import seed_arms  # noqa: E402

V11_FIXTURE = PROJECT_ROOT / "tests" / "readiness" / "fixtures" / "campaign_manifest_v11.json"
POLICY = {"flag_above": 0.01, "void_above": 0.05, "rule": "V-4"}
UTC = datetime.timezone.utc
H100 = cr.window_policy_for("workstation-h100")       # the runner tests are host-independent
L40 = cr.window_policy_for("cluster-l40")


def utc(text):
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M").replace(tzinfo=UTC)


def campaign(seed=20261030, edit=None):
    doc = json.loads(V11_FIXTURE.read_text())
    doc["foreign_load_policy"] = dict(POLICY)
    if edit is not None:
        edit(doc)
    doc["campaign_order"] = cr.order_document(doc, seed)
    return doc


# --- windows and the blackout (§6) ------------------------------------------------------------

@pytest.mark.parametrize("instant, ok", [
    ("2026-10-30T11:59", False),   # Fri 13:59 IST (UTC+2 after 2026-10-25)
    ("2026-10-30T12:00", True),    # Fri 14:00
    ("2026-10-31T06:29", True),    # Sat 08:29
    ("2026-10-31T06:30", False),   # Sat 08:30 = 06:30 UTC: the blackout
    ("2026-10-31T07:14", False),
    ("2026-10-31T07:15", True),    # Sat 09:15
    ("2026-11-01T04:59", True),    # Sun 06:59
    ("2026-11-01T05:00", False),   # Sun 07:00: the weekend ends
    ("2026-11-02T19:59", False),   # Mon 21:59
    ("2026-11-02T20:00", True),    # Mon 22:00
    ("2026-11-03T04:59", True),    # Tue 06:59
    ("2026-11-03T05:00", False),   # Tue 07:00
    ("2026-06-02T03:59", True),    # Tue 06:59 IDT (UTC+3): the zone, not a fixed offset
    ("2026-06-02T04:00", False),   # Tue 07:00 IDT
    ("2026-06-01T18:59", False),   # Mon 21:59 IDT
    ("2026-06-01T19:00", True)])   # Mon 22:00 IDT
def test_the_measurement_windows(instant, ok):
    assert cr.allowed(utc(instant)) is ok


def test_a_run_fits_only_if_it_ends_before_the_window_or_the_blackout():
    assert cr.window_end(utc("2026-10-30T21:00")) == utc("2026-10-31T06:30")
    assert cr.fits(utc("2026-10-31T06:04"), 26 * 60)
    assert not cr.fits(utc("2026-10-31T06:05"), 26 * 60)
    assert not cr.fits(utc("2026-10-30T11:00"), 60)          # not inside a window
    assert cr.next_window_start(utc("2026-10-31T06:40")) == utc("2026-10-31T07:15")
    assert cr.window_end(utc("2026-10-31T07:15")) == utc("2026-11-01T05:00")


# --- OPEN-1, owner decision A (2026-11-05): the §6 windows are a per-host policy ----------------

def test_the_window_policy_table_names_the_two_hosts_and_defaults_to_s6(monkeypatch):
    assert cr.WINDOW_POLICIES["cluster-l40"]["windows"] is False          # Q12 lifts §6
    assert cr.WINDOW_POLICIES["workstation-h100"]["windows"] is True          # §6 applies
    assert cr.window_policy_for("some-laptop")["windows"] is True       # the stricter rule
    monkeypatch.setattr(cr.socket, "gethostname", lambda: "cluster-l40.example")
    assert cr.window_policy_for() == dict(cr.WINDOW_POLICIES["cluster-l40"], host="cluster-l40")


@pytest.mark.parametrize("instant", [
    "2026-11-04T06:45",            # Wed 06:45 UTC: inside the 06:30-07:15 UTC blackout
    "2026-11-06T18:00",            # Fri 20:00 Asia/Jerusalem
    "2026-11-04T10:00"])           # Wed 12:00 Asia/Jerusalem: outside every §6 window
def test_the_l40_policy_allows_every_hour(instant):
    t = utc(instant)
    assert cr.allowed(t, L40) and cr.fits(t, 5 * 3600, L40)
    assert cr.next_window_start(t, policy=L40) == t
    assert cr.windows(t, 24, L40) == [(t, t + datetime.timedelta(hours=24))]


def test_the_h100_policy_keeps_s6():
    assert not cr.allowed(utc("2026-11-04T06:45"), H100)              # the blackout
    assert not cr.fits(utc("2026-11-04T06:45"), 60, H100)
    assert not cr.allowed(utc("2026-11-04T10:00"), H100)              # Wed 12:00 local
    # MANDATE §6 itself allows Friday 20:00 local (the weekend window opens at Friday 14:00)
    assert cr.allowed(utc("2026-11-06T18:00"), H100)
    assert not cr.allowed(utc("2026-11-06T11:59"), H100)              # Fri 13:59 local
    # no policy named: §6 (every caller before decision A)
    assert cr.allowed(utc("2026-11-04T06:45")) is False


def test_a_policy_must_be_one_of_the_tables_shape():
    with pytest.raises(cr.RunnerError):
        cr.allowed(utc("2026-11-04T06:45"), {"name": "x"})


def test_the_l40_runner_starts_at_once_where_the_h100_runner_waits(tmp_path, monkeypatch):
    c = short_campaign()
    start = utc("2026-11-02T08:00")                                    # Mon 10:00 local
    (tmp_path / "l40").mkdir()
    (tmp_path / "h100").mkdir()
    l40, _repo, _t = make_runner(tmp_path / "l40", c, start, monkeypatch=monkeypatch,
                                 window_policy=L40)
    l40.run()
    first = l40.attempts()[0]
    assert "2026-11-02T08:05:00Z" <= first["start_utc"] < "2026-11-02T08:10:00Z"
    assert first["window_policy"] == cr.Q12_POLICY == first["gate"]["window_policy"]
    h100, _repo, _t = make_runner(tmp_path / "h100", c, start, monkeypatch=monkeypatch)
    h100.run()
    assert h100.attempts()[0]["start_utc"] >= "2026-11-02T20:05:00Z"
    assert h100.attempts()[0]["window_policy"] == cr.S6_POLICY


def test_the_l40_runner_runs_across_the_blackout(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-31T06:20"), monkeypatch=monkeypatch,
                                    window_policy=L40)
    runner.run()
    assert runner.attempts()[0]["start_utc"] < "2026-10-31T06:30:00Z"
    status = json.loads((tmp_path / "state" / "status.json").read_text())
    assert status["window_policy"]["name"] == cr.Q12_POLICY


def test_gate_until_returns_its_result_under_the_policy_it_is_given(tmp_path, monkeypatch):
    t = FakeTime(utc("2026-11-04T06:40"))                             # in the blackout
    monkeypatch.setattr(cr, "read_proc_stat", advancing_stat(t))
    out = cr.gate_until([8, 24], str(tmp_path / "l40"), window_policy=L40,
                        proc_root=str(tmp_path), clock=t.clock, sleep=t.sleep,
                        monotonic=t.monotonic, log=lambda s: None)
    assert out["passed"] is True and out["window_policy"] == cr.Q12_POLICY
    assert (out["threshold"], out["seconds"], out["subwindow_s"], out["sample_interval_s"],
            out["max_gap_s"]) == (cr.GATE_THRESHOLD, cr.GATE_SECONDS, cr.GATE_SUBWINDOW_S,
                                  cr.SAMPLE_INTERVAL_S, cr.MAX_SAMPLE_GAP_S)
    assert out["contiguous_s"] == cr.GATE_SECONDS and len(out["shares"]) == 5
    assert out["max_share"] == 0.0 and set(out["shares"][0]) == {"8", "24"}
    assert out["passed_monotonic"] is not None and out["waited_s"] >= cr.GATE_SECONDS
    assert os.path.isfile(out["samples_csv"]) and os.path.isfile(out["foreign_processes"])
    t2 = FakeTime(utc("2026-11-04T06:40"))
    monkeypatch.setattr(cr, "read_proc_stat", advancing_stat(t2))
    out = cr.gate_until([8, 24], str(tmp_path / "h100"), window_policy=H100,
                        proc_root=str(tmp_path), clock=t2.clock, sleep=t2.sleep,
                        monotonic=t2.monotonic, log=lambda s: None)
    assert out["passed"] is False and out["passed_utc"] is None and out["reason"]


def test_the_standalone_gate_writes_its_result(tmp_path, monkeypatch):
    t = FakeTime(utc("2026-11-04T06:40"))
    monkeypatch.setattr(cr, "read_proc_stat", advancing_stat(t))
    code = cr.standalone_gate([8], str(tmp_path), window_policy=L40, proc_root=str(tmp_path),
                              clock=t.clock, sleep=t.sleep, monotonic=t.monotonic,
                              log=lambda s: None)
    doc = json.loads((tmp_path / "gate.json").read_text())
    assert code == 0 and doc["passed"] and doc["window_policy"] == cr.Q12_POLICY
    assert "passed_monotonic" not in doc


def test_the_gate_command_reads_this_hosts_policy(tmp_path, monkeypatch):
    seen = {}

    def fake_gate(cpus, out_dir, **kw):
        seen.update(kw)
        return 0
    monkeypatch.setattr(cr, "standalone_gate", fake_gate)
    monkeypatch.setattr(cr.socket, "gethostname", lambda: "cluster-l40")
    assert cr.main(["gate", "--cpus", "8", "--out-dir", str(tmp_path)]) == 0
    assert seen["window_policy"]["name"] == cr.Q12_POLICY


def test_the_windows_command_lists_the_hosts_policy(capsys):
    assert cr.main(["windows", "--at", "2026-11-04T06:45:00Z", "--hours", "2",
                    "--host", "cluster-l40"]) == 0
    out = capsys.readouterr().out
    assert cr.Q12_POLICY in out and "2026-11-04T06:45:00Z .. 2026-11-04T08:45:00Z" in out


def test_the_windows_listing():
    got = cr.windows(utc("2026-10-30T10:00"), 60)
    assert got[0] == (utc("2026-10-30T12:00"), utc("2026-10-31T06:30"))
    assert got[1] == (utc("2026-10-31T07:15"), utc("2026-11-01T05:00"))
    assert got[2][0] == utc("2026-11-01T20:00")


# --- the seeded order (§12) -------------------------------------------------------------------

def test_the_order_covers_every_cell_once():
    c = campaign()
    cells = cr.campaign_cells(c)
    ids = [e["id"] for e in cells]
    assert len(ids) == len(set(ids))
    # fixture: L0 3 arms × k {1,2,4}, L1-L3 3 arms × k {1,2,4,8}, 5 replicates; baselines VDF
    # at every k a VDF cell uses, each PoW arm at k = 1
    assert len(cells) == (9 + 3 * 12) * 5 + (4 + 2) * 5
    assert sorted(e["id"] for e in c["campaign_order"]["entries"]) == sorted(ids)
    off = [e for e in cells if e["defense"] == "off"]
    assert {(e["arm"], e["k"]) for e in off} == {("vdf", 1), ("vdf", 2), ("vdf", 4), ("vdf", 8),
                                                  ("hashcash", 1), ("equix", 1)}
    assert {e["level"] for e in off} == {"L0"}


def test_the_order_is_deterministic_from_its_seed():
    a, b, other = (campaign(seed)["campaign_order"] for seed in (7, 7, 8))
    assert a == b and a["sha256"] == b["sha256"]
    assert a["entries"] != other["entries"] and a["sha256"] != other["sha256"]
    assert a["sha256"] == __import__("hashlib").sha256(
        cr.canonical_order_bytes(a["entries"])).hexdigest()


def test_the_generator_is_pinned_by_a_known_answer():
    cells = [{"id": str(i)} for i in range(6)]
    assert [e["id"] for e in cr.shuffled(cells, 1)] == KNOWN_SEED1


KNOWN_SEED1 = None   # filled below from the generator's definition, checked independently


def _reference_shuffle(n, seed):
    import hashlib
    out = list(range(n))
    for i in range(n - 1, 0, -1):
        j = int(hashlib.sha256(f"sha256-fisher-yates/1:{seed}:{i}".encode()).hexdigest(), 16)
        j %= i + 1
        out[i], out[j] = out[j], out[i]
    return [str(x) for x in out]


KNOWN_SEED1 = _reference_shuffle(6, 1)


def test_a_valid_order_has_no_problems():
    assert cr.order_problems(campaign()) == []


@pytest.mark.parametrize("edit, text", [
    (lambda o: o["entries"].reverse(), "not the order of seed"),
    (lambda o: o.update(sha256="0" * 64), "the entries hash to"),
    (lambda o: o.update(seed=o["seed"] + 1), "not the order of seed"),
    (lambda o: o["entries"][0].update(k=3), "is not a k of the campaign profile"),
    (lambda o: o["entries"][0].update(id="x"), "does not name the entry"),
    (lambda o: o["entries"].pop(), "entry_count"),
    (lambda o: o.update(generator="random.shuffle"), "campaign_order.generator")])
def test_an_order_that_is_not_its_seeds_is_refused(edit, text):
    c = campaign()
    edit(c["campaign_order"])
    assert any(text in p for p in cr.order_problems(c)), cr.order_problems(c)


def test_a_manifest_without_an_order_is_refused():
    c = campaign()
    del c["campaign_order"]
    assert cr.order_problems(c) == ["the campaign manifest has no campaign_order"]


# --- durations, MAX_WAIT_SEC and the estimate -------------------------------------------------

def test_max_wait_sec_must_cover_the_longest_level():
    c = campaign()
    longest = max(cr.client_wait_s(c, e) for e in cr.campaign_cells(c))
    # L1-L3: legit from 20 s for 680 s, a 180-s solve timeout at the end
    assert longest == 20 + 680 + 180
    assert cr.max_wait_problems(c, 1800) == []
    assert cr.max_wait_problems(c, int(longest) + cr.MAX_WAIT_MARGIN_S) == []
    assert cr.max_wait_problems(c, int(longest) + cr.MAX_WAIT_MARGIN_S - 1)


def test_the_planned_load_window_is_the_recorded_legit_span():
    c = campaign()
    l0 = {"level": "L0", "arm": "vdf", "k": 1, "defense": "on", "run_idx": 1}
    l1 = dict(l0, level="L1")
    off = dict(l0, defense="off")
    assert cr.planned_load_window_s(c, l0) == 30 + 30 + 90 + 10 - 20
    assert cr.planned_load_window_s(c, l1) == 30 + 60 + 600 + 10 - 20
    assert cr.planned_load_window_s(c, off) == cr.planned_load_window_s(c, l0)
    assert cr.planned_run_s(c, l1) == cr.SETUP_S + 880 + cr.TEARDOWN_S + cr.MARGIN_S


def test_the_estimate_counts_every_run():
    est = cr.estimate(campaign())
    assert est["runs"] == len(cr.campaign_cells(campaign()))
    assert est["nights"] == -(-est["seconds"] // (3600 * 9))


# --- the pre-run gate (§9.4 B) ----------------------------------------------------------------

def stat_rows(cpus, busy, total):
    """/proc/stat rows whose busy part is user."""
    return {c: {"user": busy[c], "nice": 0, "system": 0, "idle": total - busy[c], "iowait": 0,
                "irq": 0, "softirq": 0, "steal": 0, "guest": 0, "guest_nice": 0} for c in cpus}


def feed(gate, seconds, per_second, cpus=(8, 9), start=0, t0=0.0, gap_at=None):
    busy = {c: start for c in cpus}
    t = t0
    for i in range(seconds + 1):
        if gap_at is not None and i == gap_at:
            t += 3.0
        gate.add(t, stat_rows(cpus, busy, 100 * i + 1_000_000))
        busy = {c: busy[c] + per_second(i, c) for c in cpus}
        t += 1.0
    return gate


def test_the_gate_passes_after_five_quiet_minutes():
    gate = cr.Gate([8, 9])
    for i in range(301):
        gate.add(float(i), stat_rows((8, 9), {8: 0, 9: 0}, 100 * i + 1_000_000))
        assert gate.passed() is (i == 300), i      # 300 one-second deltas are needed
    assert len(gate.deltas) == 300


def test_a_sub_window_at_one_percent_fails_the_gate():
    # 0.6 s (60 jiffies at USER_HZ 100) of foreign time in one minute is exactly 1 %
    gate = feed(cr.Gate([8, 9]), 300,
                lambda i, c: 60 if (c == 9 and i == 150) else 0)
    assert not gate.passed()
    gate = feed(cr.Gate([8, 9]), 300, lambda i, c: 59 if (c == 9 and i == 150) else 0)
    assert gate.passed()


def test_a_sample_gap_restarts_the_gate():
    gate = feed(cr.Gate([8]), 300, lambda i, c: 0, cpus=(8,), gap_at=200)
    assert not gate.passed() and len(gate.deltas) < 300


# --- V-4 and the abort arithmetic (§9.3, §9.4 D) ----------------------------------------------

def ticks_for(foreign_s_by_cpu, own_usec, seconds=140, user_hz=100):
    first = {c: {f: 0 for f in fl.CPU_STAT_FIELDS} for c in foreign_s_by_cpu}
    last = {}
    for c, foreign in foreign_s_by_cpu.items():
        busy = int(round((foreign + own_usec.get(c, 0) / 1e6) * user_hz))
        last[c] = dict(first[c], user=busy, idle=seconds * user_hz - busy)
    return {1: (1000.0, first), 2: (1000.0 + seconds, last)}


@pytest.mark.parametrize("foreign, verdict", [(1.0, "ok"), (1.41, "flag"), (7.0, "flag"),
                                              (7.1, "void")])
def test_v4_two_tiers_on_the_planned_window(foreign, verdict):
    # W = 140 s (L0): 1 % is 1.4 s, 5 % is 7 s, strictly above each
    ticks = ticks_for({16: foreign}, {16: 50_000_000})
    usage = {("srv", 1): 0, ("srv", 2): 50_000_000}
    report = fl.evaluate(POLICY, ticks=ticks, usage=usage, window_start=999.0, window_end=None,
                         sets={"vdf-server": ({16}, ["srv"])}, planned_s=140, user_hz=100)
    assert report["verdict"] == verdict
    assert report["hosts"]["vdf-server"]["foreign_s"] == pytest.approx(foreign, abs=0.011)


def test_v4_sums_a_multi_cpu_node_set():
    ticks = ticks_for({17: 4.0, 18: 4.0}, {17: 10_000_000, 18: 10_000_000})
    usage = {("l1", 1): 0, ("l1", 2): 20_000_000}
    report = fl.evaluate(POLICY, ticks=ticks, usage=usage, window_start=0.0, window_end=None,
                         sets={"legit-1": ({17, 18}, ["l1"])}, planned_s=140, user_hz=100)
    assert report["hosts"]["legit-1"]["foreign_s"] == pytest.approx(8.0, abs=0.02)
    assert report["verdict"] == "void"


def test_v4_cannot_measure_a_host_without_its_node():
    ticks = ticks_for({16: 0.0}, {})
    report = fl.evaluate(POLICY, ticks=ticks, usage={}, window_start=0.0, window_end=None,
                         sets={"vdf-server": ({16}, [])}, planned_s=140, user_hz=100)
    assert report["verdict"] == "unmeasured"


def test_the_abort_needs_the_sampling_margin_above_the_void_tier():
    # 2 cpus, 100 s of the window left: 7 s (5 % of 140) + 3 jiffies per cpu (user, nice and
    # system each truncated, RUN-2) + 1 % per cpu-s
    limit = fl.abort_limit_s(POLICY, 140, 2, 100, 100.0)
    assert limit == pytest.approx(7.0 + 0.06 + 2.0)
    assert fl.abort_limit_s(POLICY, 140, 2, 100, -5.0) == pytest.approx(7.06)
    base = {"status": "measured", "abort_limit_s": limit}
    assert fl.abort_hosts({"hosts": {"a": dict(base, foreign_s=9.05)}}) == []
    assert fl.abort_hosts({"hosts": {"a": dict(base, foreign_s=9.07)}}) == ["a"]
    assert fl.abort_hosts({"hosts": {"a": {"status": "measured", "foreign_s": 99.0}}}) == []


def test_the_validators_report_has_no_abort_limit():
    ticks = ticks_for({16: 9.0}, {16: 0})
    usage = {("srv", 1): 0, ("srv", 2): 0}
    report = fl.evaluate(POLICY, ticks=ticks, usage=usage, window_start=0.0, window_end=None,
                         sets={"vdf-server": ({16}, ["srv"])}, planned_s=140, user_hz=100)
    assert "abort_limit_s" not in report["hosts"]["vdf-server"]
    assert fl.abort_hosts(report) == []


def test_the_live_abort_limit_covers_the_rest_of_the_window(tmp_path):
    """live_foreign_load: the remaining time is the rest of the planned window from the latest
    complete tick, plus the tail (the longest solve timeout and the grace)."""
    rd = tmp_path / "run"
    (rd / "server_logs").mkdir(parents=True)
    (rd / "apptainer").mkdir()
    (rd / "server_logs" / "connections_start.csv").write_text("Timestamp\n1000.0\n")
    (rd / "apptainer" / "cgroups.txt").write_text("srv=/x\n")
    stamp = lambda s: __import__("datetime").datetime.fromtimestamp(s, UTC).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ")
    head = "sample_index,monotonic_ns,timestamp_utc,cpu," + ",".join(fl.CPU_STAT_FIELDS)
    rows = [head] + [f"{i},0,{stamp(1000 + 10 * i)},16,{busy},0,0,{3000 * i - busy},0,0,0,0,0,0"
                     for i, busy in ((1, 0), (2, 1500), (3, 1600))]
    (rd / "cpu-stats.csv").write_text("\n".join(rows) + "\n")
    (rd / "docker-stats.csv").write_text(
        "sample_index,container,cpu_usage_usec\n1,srv,0\n2,srv,0\n3,srv,0\n")
    report = cr.live_foreign_load(str(rd), POLICY, {"vdf-server": {16}}, 140, 100,
                                  lambda n: "vdf-server", 182)
    server = report["hosts"]["vdf-server"]
    # the newest tick (3) is dropped: ticks 1-2, 15 s foreign by tick 2 at 1020 s
    assert server["foreign_s"] == pytest.approx(15.0)
    remaining = (1000 + 140 - 1020) + 182
    assert server["abort_limit_s"] == pytest.approx(7.0 + 0.03 + 0.01 * remaining)
    assert fl.abort_hosts(report) == ["vdf-server"]


@pytest.mark.parametrize("policy, ok", [
    ({"flag_above": 0.01, "void_above": 0.05}, True), ({"flag_above": 0.05, "void_above": 0.05},
                                                       False),
    ({"flag_above": 0.01}, False), ({"flag_above": "0.01", "void_above": 0.05}, False),
    ({"flag_above": 0.0, "void_above": 0.05}, False), (None, False)])
def test_the_policy_must_be_two_ordered_tiers(policy, ok):
    assert (fl.policy_problems(policy) == []) is ok


def test_a_live_cpu_stats_file_uses_complete_samples_only(tmp_path):
    head = "sample_index,monotonic_ns,timestamp_utc,cpu," + ",".join(fl.CPU_STAT_FIELDS) + "\n"
    row = "{i},0,2026-10-30T08:00:4{i}.000000Z,{c}," + ",".join(["1"] * 10) + "\n"
    text = head + "".join(row.format(i=i, c=c) for i in (1, 2, 3) for c in (16, 17))
    path = tmp_path / "cpu-stats.csv"
    path.write_text(text + "4,0,2026-10-30T08:00:44.0")       # an unfinished line
    ticks = fl.read_cpu_ticks(str(path), live=True)
    assert sorted(ticks) == [1, 2]                               # the newest (3) dropped
    with pytest.raises(fl.ForeignLoadError):
        fl.read_cpu_ticks(str(path))


# --- retries, the VOID table and rule (3) (§7, §9.4 E, §12) -----------------------------------

def item(eid="L1-vdf-k1-on-r1", retry=0):
    level, arm, k, defense, r = eid.split("-")
    return {"entry": {"id": eid, "level": level, "arm": arm, "k": int(k[1:]),
                      "defense": defense, "run_idx": int(r[1:])}, "retry": retry}


def test_a_foreign_load_abort_is_retried_later_at_most_three_times():
    a, b = item("L1-vdf-k1-on-r1"), item("L0-equix-k2-on-r3")
    q = cr.after_attempt([a, b], a, "FOREIGN_LOAD")
    assert [x["entry"]["id"] for x in q] == [b["entry"]["id"], a["entry"]["id"]]
    assert q[-1]["retry"] == 1
    last = item("L1-vdf-k1-on-r1", retry=3)
    assert cr.after_attempt([last], last, "FOREIGN_LOAD") == []


@pytest.mark.parametrize("outcome", ["VALID", "VOID", "INTERRUPTED"])
def test_nothing_else_is_retried(outcome):
    a = item()
    assert cr.after_attempt([a], a, outcome) == []


def attempt(n, eid, codes=(), outcome=None):
    return {"attempt": n, "entry": item(eid)["entry"], "retry": 0,
            "outcome": outcome or ("VOID" if codes else "VALID"),
            "void_reasons": [{"reason_code": c, "detail": ""} for c in codes]}


def test_the_void_table_keeps_every_void_attempt():
    rows = cr.void_table([attempt(1, "L0-vdf-k1-on-r1", ["X"]),
                          attempt(2, "L0-vdf-k1-on-r2"),
                          attempt(3, "L0-vdf-k1-on-r1", ["FOREIGN_LOAD"], "FOREIGN_LOAD")])
    assert [r["attempt"] for r in rows] == [1, 3]


def test_rule3_flags_a_code_in_three_runs_of_one_arm_only():
    runs = [attempt(i, f"L1-hashcash-k{k}-on-r1", ["ATTACK_DRIFT"])
            for i, k in enumerate((1, 2, 4), 1)]
    runs += [attempt(10 + i, f"L1-{arm}-k1-on-r2") for i, arm in enumerate(("vdf", "equix"))]
    flags = cr.rule3_flags(runs)
    assert {"level": "L1", "dimension": "arm", "group": "hashcash",
            "reason_code": "ATTACK_DRIFT", "runs": 3} in flags


def test_rule3_needs_three_and_none_elsewhere():
    two = [attempt(i, f"L1-hashcash-k{k}-on-r1", ["X"]) for i, k in enumerate((1, 2), 1)]
    assert [f for f in cr.rule3_flags(two) if f["dimension"] == "arm"] == []
    three = [attempt(i, f"L1-hashcash-k{k}-on-r1", ["X"]) for i, k in enumerate((1, 2, 4), 1)]
    elsewhere = three + [attempt(9, "L1-vdf-k1-on-r1", ["X"])]
    assert [f for f in cr.rule3_flags(elsewhere) if f["dimension"] == "arm"] == []
    other_level = three[:2] + [attempt(9, "L2-hashcash-k1-on-r1", ["X"])]
    assert [f for f in cr.rule3_flags(other_level) if f["dimension"] == "arm"] == []


# --- the run loop with a fake driver ----------------------------------------------------------

class FakeTime:
    def __init__(self, start):
        self.now, self.mono = start, 0.0

    def clock(self):
        return self.now

    def monotonic(self):
        return self.mono

    def sleep(self, seconds):
        seconds = max(seconds, 0.25)
        self.mono += seconds
        self.now += datetime.timedelta(seconds=seconds)


def fake_proc(tmp_path, cpus):
    proc = tmp_path / "proc"
    proc.mkdir()
    lines = ["cpu  0 0 0 0 0 0 0 0 0 0"] + [f"cpu{c} 10 0 10 1000 0 0 0 0 0 0" for c in cpus]
    (proc / "stat").write_text("\n".join(lines) + "\n")
    return str(proc)


FAKE_DRIVER = r"""#!/usr/bin/env bash
# a fake run_comparison_apptainer.sh: records its environment, "starts", writes a validation
set -eu
rel="experiments/results/fake/${CAMPAIGN_ENTRY_ID}-a${CAMPAIGN_ATTEMPT}"
mkdir -p "${rel}"
echo "${rel}" > "${CAMPAIGN_ATTEMPT_DIR}/run_dir"
touch "${CAMPAIGN_ATTEMPT_DIR}/started"
env | grep -E '^(ARM|ATTACKER_K|DEFENSE|T_LEVEL|CAMPAIGN_[A-Z0-9_]+|LEGIT_HOSTS|ATTACKER_HOSTS|MAX_WAIT_SEC|EXPERIMENT)=' | sort > "${rel}/env.txt"
echo "$1" > "${rel}/run_idx"
# the host-clock guard's start record is in the attempt directory before the driver starts
[[ -f "${CAMPAIGN_ATTEMPT_DIR}/host-clock-start.json" ]] \
    && cp "${CAMPAIGN_ATTEMPT_DIR}/host-clock-start.json" "${rel}/host_clock_guard.json"
mode="$(cat "${FAKE_MODE_FILE}")"
if [[ "${mode}" == "abort-once" && "${CAMPAIGN_RETRY}" == "0" ]]; then
    # foreign load: wait for the runner's abort request, then a VOID FOREIGN_LOAD run
    for _ in $(seq 1 200); do [[ -f "${CAMPAIGN_ATTEMPT_DIR}/abort" ]] && break; sleep 0.05; done
    # the driver acts on the request: it keeps it as the run's campaign_abort.json (R1-4)
    [[ -f "${CAMPAIGN_ATTEMPT_DIR}/abort" ]] && cp "${CAMPAIGN_ATTEMPT_DIR}/abort" "${rel}/campaign_abort.json"
    echo '{"structured_status": "RUN_VOID", "void_reasons": [{"reason_code": "FOREIGN_LOAD", "detail": "abort"}]}' > "${rel}/validation.json"
    echo "FOREIGN_LOAD: abort" > "${rel}/VOID"
    exit 1
fi
sed -n 's/^Cpus_allowed_list:[[:space:]]*//p' /proc/$$/status > "${rel}/affinity"
if [[ "${mode}" == "band-once" && "${CAMPAIGN_RETRY}" == "0" ]]; then
    # RUN-2: completed, VOID with V-4's FOREIGN_LOAD only, no abort acted on
    echo '{"structured_status": "RUN_VOID", "void_reasons": [{"reason_code": "FOREIGN_LOAD", "detail": "0.06"}]}' > "${rel}/validation.json"
    echo "validate_seed_run.py: VOID (exit 1; see validation.json)" > "${rel}/VOID"
    exit 1
fi
if [[ "${mode}" == "band-other" ]]; then
    echo '{"structured_status": "RUN_VOID", "void_reasons": [{"reason_code": "FOREIGN_LOAD", "detail": "0.06"}, {"reason_code": "LEGIT_COVERAGE", "detail": "x"}]}' > "${rel}/validation.json"
    echo "validate_seed_run.py: VOID (exit 1; see validation.json)" > "${rel}/VOID"
    exit 1
fi
if [[ "${mode}" == "unmeasured" ]]; then
    echo '{"structured_status": "RUN_VOID", "void_reasons": [{"reason_code": "FOREIGN_LOAD_UNMEASURED", "detail": "x"}], "report": {"foreign_load": {"verdict": "unmeasured"}}}' > "${rel}/validation.json"
    echo "validate_seed_run.py: VOID (exit 1; see validation.json)" > "${rel}/VOID"
    exit 1
fi
if [[ "${mode}" == "late-abort" ]]; then
    # the clients have exited: the driver ignores the request and the run completes
    for _ in $(seq 1 200); do [[ -f "${CAMPAIGN_ATTEMPT_DIR}/abort" ]] && break; sleep 0.05; done
fi
echo '{"structured_status": "RUN_VALID", "void_reasons": []}' > "${rel}/validation.json"
if [[ "${mode}" == "driver-void" ]]; then
    echo "the cgroup monitor stopped during the run" > "${rel}/VOID"
    exit 1
fi
echo "arm=x" > "${rel}/VALID"
"""


def clock_probe_doc(cpu, state="stable"):
    """What host_clock_guard.probe_cpu returns for a cpu in ``state`` (base 2100 MHz)."""
    if state == hcg.UNAVAILABLE:
        return {"core": cpu, "base_mhz": None, "busy_mhz": None, "threshold_mhz": None,
                "samples": [], "state": state}
    return {"core": cpu, "base_mhz": 2100.0, "busy_mhz": 2100.0 if state == "stable" else 1512.0,
            "threshold_mhz": 1890.0, "samples": [{"t": 5.0, "mhz": 2100.0}], "state": state}


class FakeClock:
    """A host-clock probe for the runner: round r (every guard cpu once) is in ``script[r]``
    (stable past its end); every probe takes the fake clock PROBE_S; ``on_round(r)`` runs when
    a round begins."""

    PROBE_S = 5.0

    def __init__(self, t, per_round, script=(), on_round=None):
        self.t, self.per_round, self.script, self.on_round = t, per_round, list(script), on_round
        self.calls = []

    def __call__(self, cpu):
        r = len(self.calls) // self.per_round
        if len(self.calls) % self.per_round == 0 and self.on_round is not None:
            self.on_round(r)
        state = self.script[r] if r < len(self.script) else "stable"
        self.calls.append((self.t.now, cpu, state))
        self.t.sleep(self.PROBE_S)
        return clock_probe_doc(cpu, state)


def make_runner(tmp_path, c, start, mode="valid", monkeypatch=None, live=None, env=None,
                **kw):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    driver = tmp_path / "driver.sh"
    driver.write_text(FAKE_DRIVER)
    driver.chmod(driver.stat().st_mode | stat.S_IEXEC)
    (tmp_path / "mode").write_text(mode)
    cpus = sorted(set().union(*cr.measured_sets(c, 8).values()))
    t = FakeTime(start)
    runner = cr.Runner(campaign=c, state_dir=str(tmp_path / "state"), repo_root=str(repo),
                       driver=str(driver), driver_env=dict(os.environ,
                                                           FAKE_MODE_FILE=str(tmp_path / "mode"),
                                                           **(env or {})),
                       max_wait_sec=1800, experiment="campaign-test", user_hz=100,
                       proc_root=fake_proc(tmp_path, cpus), clock=t.clock, sleep=t.sleep,
                       monotonic=t.monotonic, host_of=lambda n: n, log=lambda text: None,
                       **dict({"job_id": "", "window_policy": H100,
                               "clock_probe": clock_probe_doc}, **kw))
    if live is not None:
        monkeypatch.setattr(cr, "live_foreign_load", live)
    if monkeypatch is not None:
        # a quiet host whose /proc/stat advances with the fake clock (100 jiffies a second)
        def fake_stat(cpus, proc_root="/proc"):
            idle = int(t.mono * 100)
            return {c: dict({f: 0 for f in fl.CPU_STAT_FIELDS}, idle=idle) for c in cpus}
        monkeypatch.setattr(cr, "read_proc_stat", fake_stat)
    return runner, repo, t


def short_campaign(seed=3):
    def edit(doc):
        doc["profiles"]["campaign"]["repetitions_per_cell"] = 1
        doc["levels"] = {"L0": doc["levels"]["L0"]}
        doc["levels"]["L0"]["attacker_k_allowed"] = [1]
        doc["profiles"]["campaign"]["attacker_k_allowed"] = [1]
        doc["arms"] = {"vdf": doc["arms"]["vdf"]}
    return campaign(seed, edit)


def test_the_loop_gates_then_runs_every_entry_in_order(tmp_path, monkeypatch):
    c = short_campaign()
    runner, repo, t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    assert runner.run() == 0
    attempts = runner.attempts()
    assert [a["entry"]["id"] for a in attempts] == [e["id"] for e in c["campaign_order"]["entries"]]
    assert all(a["outcome"] == "VALID" and a["started"] for a in attempts)
    first = attempts[0]
    env = dict(line.split("=", 1) for line in
               (repo / first["run_dir"] / "env.txt").read_text().splitlines())
    assert env["T_LEVEL"] == first["entry"]["level"] and env["DEFENSE"] == first["entry"]["defense"]
    assert env["LEGIT_HOSTS"] == "4" and env["ATTACKER_HOSTS"] == "2"
    assert env["CAMPAIGN_ORDER_SHA256"] == c["campaign_order"]["sha256"]
    assert (repo / first["run_dir"] / "run_idx").read_text().strip() == str(first["entry"]["run_idx"])
    # every run started after a full gate: at least 300 s after the previous one's end
    assert first["gate"]["passed"] and first["start_utc"] >= "2026-10-30T21:05:00Z"
    status = json.loads((tmp_path / "state" / "status.json").read_text())
    assert status["remaining"] == 0 and status["valid"] == len(attempts)


def test_a_start_outside_a_window_waits_for_the_next_one(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-11-02T08:00"), monkeypatch=monkeypatch)   # Mon 10:00 IST
    runner.run()
    assert runner.attempts()[0]["start_utc"] >= "2026-11-02T20:05:00Z"      # 22:00 + the gate


def test_a_run_that_cannot_fit_before_the_blackout_is_not_started(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-31T06:10"), monkeypatch=monkeypatch)   # 20 min to 06:30Z
    runner.run()
    assert runner.attempts()[0]["start_utc"] >= "2026-10-31T07:20:00Z"


def test_a_foreign_load_abort_is_kept_and_retried_later(tmp_path, monkeypatch):
    c = short_campaign()
    calls = []

    def live(run_dir, policy, sets, planned_s, user_hz, host_of, tail_s, **_kw):
        calls.append(run_dir)
        return {"hosts": {"vdf-server": {"status": "measured", "foreign_s": 99.0,
                                         "abort_limit_s": 7.02}}, "verdict": "void"}
    runner, repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), mode="abort-once",
                                   monkeypatch=monkeypatch, live=live)
    runner.run()
    attempts = runner.attempts()
    entries = c["campaign_order"]["entries"]
    first = [a for a in attempts if a["entry"]["id"] == entries[0]["id"]]
    assert [a["outcome"] for a in first][0] == "FOREIGN_LOAD" and first[0]["aborted"]
    # every entry aborted once (retry 0 aborts), then retried after the rest of the order
    assert [a["retry"] for a in attempts] == [0] * len(entries) + [1] * len(entries)
    assert all(a["outcome"] == "VALID" for a in attempts[len(entries):])
    abort = json.loads(pathlib.Path(first[0]["attempt_dir"], "abort").read_text())
    assert abort["code"] == "FOREIGN_LOAD" and abort["hosts"] == ["vdf-server"]
    table = json.loads((tmp_path / "state" / "status.json").read_text())["void_table"]
    assert len(table) == len(entries)


def test_a_driver_that_starts_nothing_stops_the_runner(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    (tmp_path / "driver.sh").write_text("#!/usr/bin/env bash\nexit 1\n")
    with pytest.raises(cr.RunnerError, match="before it started any node"):
        runner.run()
    assert runner.attempts()[0]["started"] is False


def test_an_interrupted_attempt_is_kept_and_not_rerun(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    head = c["campaign_order"]["entries"][0]
    runner.state.append("attempts.jsonl", {"event": "start", "attempt": 1, "entry": head,
                                           "retry": 0})
    runner.run()
    attempts = runner.attempts()
    assert attempts[0]["outcome"] == "INTERRUPTED"
    assert [a["entry"]["id"] for a in attempts[1:]] == [e["id"] for e in
                                                        c["campaign_order"]["entries"][1:]]


# --- owner decision 1 (2026-11-03): Slurm time limits ------------------------------------------

class FakeSlurm:
    """squeue %L and sacct State answers, and every call."""

    def __init__(self, left="12:00:00", state="COMPLETED", squeue_rc=0):
        self.left, self.state, self.squeue_rc, self.calls = left, state, squeue_rc, []

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        if argv[0] == "squeue":
            return subprocess.CompletedProcess(argv, self.squeue_rc, self.left + "\n", "")
        return subprocess.CompletedProcess(argv, 0, self.state + "\n", "")


@pytest.mark.parametrize("text, seconds", [("12:00:00", 43200), ("1-02:03:04", 93784),
                                           ("45:10", 2710), ("7", 7), ("UNLIMITED", 10 ** 9),
                                           ("INVALID", None), ("", None), ("1:2:3:4", None)])
def test_squeue_remaining_time(text, seconds):
    assert cr.slurm_seconds(text) == seconds


def test_outside_slurm_no_squeue_is_asked(tmp_path, monkeypatch):
    c = short_campaign()
    slurm = FakeSlurm()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                    slurm=slurm)
    assert runner.run() == 0 and slurm.calls == []
    assert "slurm_job_id" not in runner.state.read_lines("attempts.jsonl")[0]


def test_a_run_starts_only_when_the_job_time_covers_it_plus_30_min(tmp_path, monkeypatch):
    c = short_campaign()
    need = cr.GATE_SECONDS + cr.planned_run_s(c, c["campaign_order"]["entries"][0])
    short = math.ceil(need) + cr.TIME_MARGIN_S - 1
    slurm = FakeSlurm(left=f"{short // 3600}:{short % 3600 // 60:02d}:{short % 60:02d}")
    logs = []
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                    slurm=slurm, job_id="77")
    runner._log = logs.append
    assert runner.run() == 0
    assert runner.attempts() == [] and runner.stop_requested
    assert any("no new run starts in this job" in line for line in logs)
    assert slurm.calls[0] == ["squeue", "-h", "-j", "77", "-o", "%L"]


def test_an_unreadable_remaining_time_starts_nothing(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                    slurm=FakeSlurm(squeue_rc=1), job_id="77")
    runner.run()
    assert runner.attempts() == []


def test_squeue_is_asked_again_before_its_answer_counts_as_unknown(tmp_path, monkeypatch):
    """One failed squeue (a busy controller) does not end the job: SQUEUE_TRIES calls,
    SQUEUE_RETRY_S apart; only when every one fails is the remaining time unknown (0)."""
    c = short_campaign()
    answers = []

    def slurm(argv, **kw):
        rc, text = answers.pop(0)
        return subprocess.CompletedProcess(argv, rc, text + "\n", "")
    runner, _repo, t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                   slurm=slurm, job_id="77")
    answers[:] = [(1, ""), (0, "INVALID"), (0, "2:00:00")]
    assert runner.remaining_s() == 7200 and answers == []
    assert t.mono == 2 * cr.SQUEUE_RETRY_S
    answers[:] = [(0, "5:00")]
    assert runner.remaining_s() == 300 and t.mono == 2 * cr.SQUEUE_RETRY_S    # no wait
    answers[:] = [(1, "")] * cr.SQUEUE_TRIES
    assert runner.remaining_s() == 0 and answers == []
    assert t.mono == 4 * cr.SQUEUE_RETRY_S and cr.SQUEUE_TRIES == 3
    # a run starts after a squeue that failed once
    entry = c["campaign_order"]["entries"][0]
    answers[:] = [(1, ""), (0, "12:00:00")]
    assert runner.job_time_covers(entry, 100) and not runner.stop_requested


def test_inside_a_long_enough_job_every_run_starts_and_records_its_job(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                    slurm=FakeSlurm(), job_id="77")
    assert runner.run() == 0
    starts = [d for d in runner.state.read_lines("attempts.jsonl") if d["event"] == "start"]
    assert len(starts) == len(c["campaign_order"]["entries"])
    assert all(d["slurm_job_id"] == "77" and "rerun_of" not in d for d in starts)


def test_usr1_marks_the_running_attempt_and_stops_new_starts(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                    job_id="77")
    runner.on_time_limit_signal()
    assert runner.stop_requested
    adir = tmp_path / "adir"
    adir.mkdir()
    runner.current_adir = str(adir)
    runner.on_time_limit_signal()
    marker = json.loads((adir / cr.CUT_MARKER).read_text())
    assert marker["signal"] == "USR1" and marker["slurm_job_id"] == "77"


def test_the_cli_installs_the_usr1_handler():
    text = (SEED_DIR / "lib" / "campaign_runner.py").read_text()
    assert "signal.signal(signal.SIGUSR1, lambda signum, _frame: runner.on_time_limit_signal(signum))" in text


def interrupted(runner, tmp_path, head, n=1, marker=True, job=None, run_dir=None, verdict=None,
                extra=None, started=True):
    """An attempt that has a start line only, as a cut leaves it (``started``: its driver had
    started the nodes, R1R-5)."""
    adir = tmp_path / f"cut-{n}"
    adir.mkdir()
    if started:
        (adir / cr.STARTED_FILE).touch()
    if marker:
        (adir / cr.CUT_MARKER).write_text('{"signal": "USR1"}')
    if run_dir is not None:
        (adir / cr.RUN_DIR_FILE).write_text(run_dir + "\n")
        path = pathlib.Path(runner.repo_root) / run_dir
        path.mkdir(parents=True, exist_ok=True)
        if verdict:
            (path / verdict).write_text("x\n")
    doc = {"event": "start", "attempt": n, "entry": head, "retry": 0, "attempt_dir": str(adir)}
    if job:
        doc["slurm_job_id"] = job
    runner.state.append("attempts.jsonl", dict(doc, **(extra or {})))


def test_a_cut_attempt_is_kept_and_rerun_once_as_a_new_linked_attempt(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    entries = c["campaign_order"]["entries"]
    interrupted(runner, tmp_path, entries[0])
    assert runner.run() == 0
    attempts = runner.attempts()
    assert attempts[0]["outcome"] == "INTERRUPTED" and attempts[0]["attempt"] == 1
    assert attempts[1]["entry"]["id"] == entries[0]["id"] and attempts[1]["rerun_of"] == 1
    assert attempts[1]["cut_evidence"]["kind"] == "USR1" and attempts[1]["outcome"] == "VALID"
    assert [a["entry"]["id"] for a in attempts[2:]] == [e["id"] for e in entries[1:]]
    requeues = runner.state.read_lines("requeues.jsonl")
    assert [(r["entry"], r["interrupted_attempt"]) for r in requeues] == [(entries[0]["id"], 1)]


def test_a_timeout_in_sacct_is_cut_evidence(tmp_path, monkeypatch):
    c = short_campaign()
    slurm = FakeSlurm(state="TIMEOUT")
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                    slurm=slurm)
    interrupted(runner, tmp_path, c["campaign_order"]["entries"][0], marker=False, job="501")
    runner.run()
    assert runner.attempts()[1]["cut_evidence"] == {"kind": "TIMEOUT", "slurm_job_id": "501"}
    assert ["sacct", "-j", "501", "-X", "-n", "-P", "-o", "State"] in slurm.calls


@pytest.mark.parametrize("state", ["CANCELLED by 1020", "FAILED", "COMPLETED", "NODE_FAIL"])
def test_an_interruption_without_cut_evidence_stays_dropped(tmp_path, monkeypatch, state):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                    slurm=FakeSlurm(state=state))
    entries = c["campaign_order"]["entries"]
    interrupted(runner, tmp_path, entries[0], marker=False, job="501")
    runner.run()
    assert [a["entry"]["id"] for a in runner.attempts()[1:]] == [e["id"] for e in entries[1:]]
    assert runner.state.read_lines("requeues.jsonl") == []


@pytest.mark.parametrize("verdict", ["VOID", "VALID"])
def test_a_run_that_finished_validation_is_never_requeued(tmp_path, monkeypatch, verdict):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    entries = c["campaign_order"]["entries"]
    interrupted(runner, tmp_path, entries[0], run_dir="experiments/results/fake/x",
                verdict=verdict)
    runner.run()
    assert [a["entry"]["id"] for a in runner.attempts()[1:]] == [e["id"] for e in entries[1:]]
    assert runner.state.read_lines("requeues.jsonl") == []


def test_a_second_cut_of_the_same_entry_stops_the_campaign(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    head = c["campaign_order"]["entries"][0]
    interrupted(runner, tmp_path, head, n=1)
    runner.state.write("queue.json", {"order_sha256": c["campaign_order"]["sha256"], "items": [
        {"entry": head, "retry": 0, "rerun_of": 1, "cut_requeues": 1}]})
    runner.state.append("requeues.jsonl", {"entry": head["id"], "interrupted_attempt": 1})
    interrupted(runner, tmp_path, head, n=2, extra={"rerun_of": 1})
    with pytest.raises(cr.RunnerError, match="a second time-limit cut"):
        runner.run()
    assert [a["outcome"] for a in runner.attempts()] == ["INTERRUPTED", "INTERRUPTED"]


def test_a_restart_after_the_requeue_runs_the_rerun_and_requeues_nothing_more(tmp_path,
                                                                              monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    head = c["campaign_order"]["entries"][0]
    interrupted(runner, tmp_path, head, n=1)
    runner.state.write("queue.json", {"order_sha256": c["campaign_order"]["sha256"], "items": [
        {"entry": head, "retry": 0, "rerun_of": 1, "cut_requeues": 1}]})
    runner.state.append("requeues.jsonl", {"entry": head["id"], "interrupted_attempt": 1})
    runner.run()
    assert [(a["attempt"], a["outcome"], a.get("rerun_of")) for a in runner.attempts()] == [
        (1, "INTERRUPTED", None), (2, "VALID", 1)]
    assert len(runner.state.read_lines("requeues.jsonl")) == 1


def test_the_cut_runs_state_is_removed_before_the_rerun(tmp_path, monkeypatch):
    c = short_campaign()
    root = tmp_path / "state-root"
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                    env={"APPTAINER_STATE_DIR": str(root)})
    name = "20261103T010203Z_r1"
    (root / name / "apptainer-tmp").mkdir(parents=True)
    (root / "20261103T999999Z_r9").mkdir()     # not the cut run's: never touched
    interrupted(runner, tmp_path, c["campaign_order"]["entries"][0],
                run_dir=f"experiments/results/fake/{name}")
    runner.run()
    assert not (root / name).exists() and (root / "20261103T999999Z_r9").exists()
    assert runner.attempts()[1]["rerun_of"] == 1


def test_left_state_that_no_run_names_stops_the_campaign(tmp_path, monkeypatch):
    c = short_campaign()
    root = tmp_path / "state-root"
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                    env={"APPTAINER_STATE_DIR": str(root)})
    (root / "20261103T010203Z_r1").mkdir(parents=True)
    interrupted(runner, tmp_path, c["campaign_order"]["entries"][0])      # no run_dir written
    with pytest.raises(cr.RunnerError, match="cannot be removed"):
        runner.run()
    assert (root / "20261103T010203Z_r1").exists()


# --- preflight --------------------------------------------------------------------------------

def test_the_preflight_refuses_what_is_not_campaign_ready(tmp_path):
    c = campaign()
    inside = PROJECT_ROOT / "CAMPAIGN_COMMIT"
    problems = cr.preflight_problems(c, repo_root=str(PROJECT_ROOT),
                                     campaign_commit_file=str(inside),
                                     state_dir=str(PROJECT_ROOT / "state"), max_wait_sec=600,
                                     driver_cpus=frozenset({68, 69}), own_cpus=[64, 65])
    text = "\n".join(problems)
    for needle in ("lies inside the checkout", "does not hold a full CAMPAIGN_COMMIT",
                   "state directory", "pinned.execution_backend", "MAX_WAIT_SEC=600",
                   "not the map's driver cpus"):
        assert needle in text, text


def test_the_entry_point_runs_the_module():
    text = (SEED_DIR / "run_campaign_apptainer.sh").read_text()
    assert 'exec "${HOST_PYTHON}" "${SEED_DIR}/lib/campaign_runner.py" "$@"' in text


# --- V-4 in the validator (one rule with the runner's abort) ----------------------------------

sys.path.insert(0, str(SEED_DIR / "validation"))
import validate_seed_run as vsr  # noqa: E402

CPU_HEAD = "sample_index,monotonic_ns,timestamp_utc,cpu," + ",".join(fl.CPU_STAT_FIELDS)
USAGE_HEAD = ("sample_index,monotonic_ns,timestamp_utc,container,cpu_usage_usec,cpu_user_usec,"
              "cpu_system_usec,nr_throttled,memory_current_bytes,memory_peak_bytes,anon_bytes,"
              "file_bytes,pids")


def v4_run(tmp_path, *, foreign_s=0.0, k=1, seconds=140, own_s=20.0, drop_usage=False):
    """A run directory with the monitor's files of a run whose every measured host is busy with
    its own node for own_s and whose server cpu also ran foreign_s of another process."""
    c = campaign()
    sets = cr.measured_sets(c, k)
    rd = tmp_path / "run"
    (rd / "server_logs").mkdir(parents=True)
    t0 = 1793347266.0
    (rd / "server_logs" / "connections_start.csv").write_text(
        f"schema_version,connection_id,Timestamp\n2,0,{t0 + 0.5}\n")
    (rd / "server_logs" / "connections_end_sorted.csv").write_text(
        f"schema_version,connection_id,Timestamp\n2,0,{t0 + seconds}\n")
    server = seed_arms.campaign_hosts(c)["server"]["name"]
    stamp = lambda s: datetime.datetime.fromtimestamp(s, UTC).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ")
    rows, usage, meta = [CPU_HEAD], [USAGE_HEAD], {"containers": {}}
    for index, t in ((1, t0 + 1), (2, t0 + seconds - 1)):
        span = 0 if index == 1 else seconds - 2
        for host, cpus in sorted(sets.items()):
            for cpu in sorted(cpus):
                own = own_s / len(cpus) if index == 2 else 0
                extra = foreign_s if (index == 2 and host == server) else 0
                busy = int(round((own + extra) * 100))
                rows.append(f"{index},0,{stamp(t)},{cpu},{busy},0,0,{span * 100 - busy},0,0,0,0,"
                            f"0,0")
            name = f"node-{host}"
            meta["containers"][name] = {"cpuset_effective": ",".join(map(str, sorted(cpus)))}
            if not (drop_usage and host == server):
                usage.append(f"{index},0,{stamp(t)},{name},{int(own_s * 1e6) if index == 2 else 0}"
                             f",0,0,0,0,0,0,0,0")
    (rd / "cpu-stats.csv").write_text("\n".join(rows) + "\n")
    (rd / "docker-stats.csv").write_text("\n".join(usage) + "\n")
    (rd / "docker-stats.csv.meta.json").write_text(json.dumps(meta))
    v = vsr.Validation(str(rd), "attack")
    vsr.check_foreign_load(v, {"attacker_k": str(k), "legit_duration_s": str(seconds)}, c)
    return v


@pytest.mark.parametrize("foreign, codes, flagged", [
    (0.0, [], False), (2.0, [], True), (7.5, ["FOREIGN_LOAD"], False)])
def test_the_validator_applies_v4s_two_tiers(tmp_path, foreign, codes, flagged):
    v = v4_run(tmp_path, foreign_s=foreign)
    assert [x["reason_code"] for x in v.voids] == codes, v.voids
    assert any(f["code"] == "FOREIGN_LOAD_FLAGGED" for f in v.report.get("flags", [])) is flagged
    server = v.report["foreign_load"]["hosts"]["vdf-server"]
    assert server["foreign_s"] == pytest.approx(foreign, abs=0.02)


def test_the_validator_voids_a_host_it_cannot_measure(tmp_path):
    v = v4_run(tmp_path, drop_usage=True)
    assert [x["reason_code"] for x in v.voids] == ["FOREIGN_LOAD_UNMEASURED"]


def test_a_manifest_without_the_policy_does_not_apply_v4(tmp_path):
    v = vsr.Validation(str(tmp_path), "attack")
    c = campaign()
    del c["foreign_load_policy"]
    vsr.check_foreign_load(v, {}, c)
    assert v.voids == [] and "foreign_load" not in v.report


def test_the_runners_abort_is_void_foreign_load():
    v = vsr.Validation("/nonexistent", "attack")
    vsr.check_campaign_abort(v, {"campaign_abort": "FOREIGN_LOAD"})
    assert [x["reason_code"] for x in v.voids] == ["FOREIGN_LOAD"]
    v = vsr.Validation("/nonexistent", "attack")
    vsr.check_campaign_abort(v, {})
    assert v.voids == []


def test_the_driver_stops_waiting_on_the_abort_and_marks_the_attempt():
    text = (SEED_DIR / "run_comparison_apptainer.sh").read_text()
    wait = text[text.index('say "waiting for ${#EXPECTED[@]} client(s)'):
                text.index('say "clients done after about')]
    assert '-f "${CAMPAIGN_ATTEMPT_DIR}/abort"' in wait
    assert "campaign_abort=FOREIGN_LOAD" in wait and "break" in wait
    started = text.index('touch "${CAMPAIGN_ATTEMPT_DIR}/started"')
    assert text.index('[[ -e "${RUN_DIR}" ]] && fail') < started < text.index("backend up --plan")
    assert text.index('> "${CAMPAIGN_ATTEMPT_DIR}/run_dir"') < started


def test_a_run_the_driver_voids_is_not_valid_even_if_the_validator_passes(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), mode="driver-void",
                                    monkeypatch=monkeypatch)
    runner.run()
    attempts = runner.attempts()
    assert {a["outcome"] for a in attempts} == {"VOID"}
    assert attempts[0]["driver_void"] == "the cgroup monitor stopped during the run"
    assert len(runner.attempts()) == len(c["campaign_order"]["entries"])   # not retried



# --- pilot and smoke profiles (the qualification pilot, configuration 1) ----------------------

PILOT_IDS = ["L0-vdf-k4-on-r1", "L0-hashcash-k4-on-r1", "L0-vdf-k1-off-r1", "L0-equix-k1-off-r1"]


def test_a_pilot_order_holds_the_named_cells_of_the_profile_in_seed_order():
    c = campaign()
    a = cr.order_document(c, 5, "pilot", PILOT_IDS)
    b = cr.order_document(c, 5, "pilot", list(reversed(PILOT_IDS)))
    assert a == b and a["profile"] == "pilot"
    assert sorted(e["id"] for e in a["entries"]) == sorted(PILOT_IDS)
    assert a["entries"] == cr.shuffled([e for e in cr.campaign_cells(c, "pilot")
                                        if e["id"] in PILOT_IDS], 5)


@pytest.mark.parametrize("ids", [["L0-vdf-k4-on-r2"], ["L0-vdf-k8-on-r1"], [],
                                 ["L0-vdf-k4-on-r1", "L0-vdf-k4-on-r1"]])
def test_a_pilot_order_refuses_cells_the_profile_does_not_have(ids):
    with pytest.raises(cr.RunnerError):
        cr.order_document(campaign(), 5, "pilot", ids)


def test_a_pilot_runs_under_its_profile_with_the_same_gate_and_records(tmp_path, monkeypatch):
    c = campaign()
    order = cr.order_document(c, 5, "pilot", PILOT_IDS)
    runner, repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    runner.order, runner.profile = order, "pilot"
    runner.run()
    attempts = runner.attempts()
    assert [a["entry"]["id"] for a in attempts] == [e["id"] for e in order["entries"]]
    env = dict(line.split("=", 1) for line in
               (repo / attempts[0]["run_dir"] / "env.txt").read_text().splitlines())
    assert env["CAMPAIGN_PROFILE"] == "pilot"
    assert env["CAMPAIGN_ORDER_SHA256"] == order["sha256"]
    assert all(a["gate"]["passed"] for a in attempts)


def test_the_preflight_of_a_pilot_checks_its_own_order_not_the_campaigns():
    c = campaign()
    del c["campaign_order"]
    order = cr.order_document(c, 5, "pilot", PILOT_IDS)
    problems = cr.preflight_problems(c, repo_root=str(PROJECT_ROOT),
                                     campaign_commit_file="/nonexistent/x", state_dir="/tmp/x",
                                     max_wait_sec=1800, driver_cpus=frozenset({1}),
                                     own_cpus=[1], order=order)
    assert not any("campaign_order" in p for p in problems)
    assert any("campaign_order" in p for p in cr.preflight_problems(
        c, repo_root=str(PROJECT_ROOT), campaign_commit_file="/nonexistent/x",
        state_dir="/tmp/x", max_wait_sec=1800, driver_cpus=frozenset({1}), own_cpus=[1]))



# --- the gate and the watch on their own (pre-campaign measurements) --------------------------

def advancing_stat(t, busy_of=lambda cpu, mono: 0):
    def stat(cpus, proc_root="/proc"):
        jiffies = int(t.mono * 100)
        return {c: dict({f: 0 for f in fl.CPU_STAT_FIELDS}, user=busy_of(c, t.mono),
                        idle=jiffies - busy_of(c, t.mono)) for c in cpus}
    return stat


def test_the_standalone_gate_passes_a_quiet_host_inside_a_window(tmp_path, monkeypatch):
    t = FakeTime(utc("2026-10-30T21:00"))
    monkeypatch.setattr(cr, "read_proc_stat", advancing_stat(t))
    code = cr.standalone_gate([8, 24], str(tmp_path), fit_seconds=600, proc_root=str(tmp_path),
                              clock=t.clock, sleep=t.sleep, monotonic=t.monotonic,
                              log=lambda s: None, window_policy=H100)
    assert code == 0 and t.now >= utc("2026-10-30T21:05")
    assert (tmp_path / "gate-samples.csv").read_text().count("\n") > 300


def test_the_standalone_gate_never_passes_a_busy_cpu_and_stops_at_the_window(tmp_path, monkeypatch):
    t = FakeTime(utc("2026-10-31T05:00"))             # 90 min before the 06:30 UTC blackout
    monkeypatch.setattr(cr, "read_proc_stat", advancing_stat(
        t, lambda cpu, mono: int(mono * 100 * 0.02) if cpu == 24 else 0))   # 2 % busy
    code = cr.standalone_gate([8, 24], str(tmp_path), fit_seconds=600, proc_root=str(tmp_path),
                              clock=t.clock, sleep=t.sleep, monotonic=t.monotonic,
                              log=lambda s: None, window_policy=H100)
    assert code == 3 and t.now <= utc("2026-10-31T06:30")


def test_the_standalone_gate_respects_a_deadline(tmp_path, monkeypatch):
    t = FakeTime(utc("2026-10-30T21:00"))
    monkeypatch.setattr(cr, "read_proc_stat", advancing_stat(t))
    code = cr.standalone_gate([8], str(tmp_path), fit_seconds=0, deadline=utc("2026-10-30T21:03"),
                              proc_root=str(tmp_path), clock=t.clock, sleep=t.sleep,
                              monotonic=t.monotonic, log=lambda s: None, window_policy=H100)
    assert code == 3


def test_the_standalone_watch_records_until_stopped(tmp_path, monkeypatch):
    t = FakeTime(utc("2026-10-30T21:00"))
    monkeypatch.setattr(cr, "read_proc_stat", advancing_stat(t))
    ticks = iter(range(10))
    got = cr.standalone_watch([8], str(tmp_path), proc_root=str(tmp_path),
                              stop=lambda: next(ticks) >= 5, clock=t.clock, sleep=t.sleep,
                              monotonic=t.monotonic)
    assert got == {}
    assert len((tmp_path / "watch-samples.csv").read_text().splitlines()) == 1 + 4


# --- plan §9: under slurm-step the run's own processes sit in Slurm step cgroups ---------------

def _task(proc, pid, cpu, ticks, cgroup, uid=1020):
    d = proc / str(pid)
    (d / "task" / str(pid)).mkdir(parents=True, exist_ok=True)
    fields = ["S"] + ["0"] * 10 + [str(ticks), "0"] + ["0"] * 23 + [str(cpu)] + ["0"] * 10
    (d / "task" / str(pid) / "stat").write_text(f"{pid} (x) " + " ".join(fields) + "\n")
    (d / "cgroup").write_text(f"0::{cgroup}\n")
    (d / "status").write_text(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (d / "comm").write_text("x\n")
    (d / "cmdline").write_text("x")


def test_own_markers_are_the_runs_node_cgroups(tmp_path):
    rd = tmp_path / "run"
    assert cr.own_markers_of(str(rd)) == ()
    (rd / "apptainer").mkdir(parents=True)
    (rd / "apptainer" / "cgroups.txt").write_text(
        "a=/system.slice/s.scope/job_9/step_1/user/task_special\n"
        "b=/system.slice/s.scope/job_9/step_2/user/task_special\n")
    assert cr.own_markers_of(str(rd)) == (
        "/system.slice/s.scope/job_9/step_1/user/task_special",
        "/system.slice/s.scope/job_9/step_2/user/task_special")


def test_evidence_skips_threads_of_any_own_marker(tmp_path):
    proc = tmp_path / "proc"
    proc.mkdir()
    ev = cr.Evidence({5}, str(proc), own_marker=("seed-R-", "/job_9/step_1/user/task_special"))
    _task(proc, 101, 5, 7, "/system.slice/s.scope/job_9/step_1/user/task_special")   # a node
    _task(proc, 102, 5, 7, "/user.slice/user-1020.slice/seed-R-x.scope")              # systemd
    _task(proc, 103, 5, 7, "/system.slice/s.scope/job_77/step_0/user/task_0", uid=0)  # foreign
    rows = ev.scan("T")
    assert [r["pid"] for r in rows] == [103]


# --- the pre-anchor fixes (the internal design notes, 2026-11-04) ----------------------------

def _always_over(run_dir, policy, sets, planned_s, user_hz, host_of, tail_s, **_kw):
    return {"hosts": {"vdf-server": {"status": "measured", "foreign_s": 99.0,
                                     "abort_limit_s": 7.03}}, "verdict": "void"}


def test_r1_10_the_time_limit_margin_and_requeue_count_are_pinned():
    assert cr.TIME_MARGIN_S == 1800
    assert cr.MAX_CUT_REQUEUES == 1


def test_run2_a_completed_v4_void_in_the_band_is_retried(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), mode="band-once",
                                    monkeypatch=monkeypatch)
    runner.run()
    attempts = runner.attempts()
    n = len(c["campaign_order"]["entries"])
    assert [a["retry"] for a in attempts] == [0] * n + [1] * n
    first = attempts[0]
    assert first["outcome"] == "FOREIGN_LOAD" and first["retry_reason"] == "completed-v4-void"
    assert first["aborted"] is False and first["void_codes"] == ["FOREIGN_LOAD"]
    assert all(a["outcome"] == "VALID" for a in attempts[n:])


def test_run2_a_band_void_with_another_reason_is_not_retried(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), mode="band-other",
                                    monkeypatch=monkeypatch)
    runner.run()
    attempts = runner.attempts()
    assert all(a["outcome"] == "VOID" and a["retry"] == 0 for a in attempts)
    assert len(attempts) == len(c["campaign_order"]["entries"])


def test_run2_the_band_retry_keeps_the_bounded_count():
    queue = [item()]
    for retry in range(cr.MAX_RETRIES):
        queue = cr.after_attempt(queue, queue[0], "FOREIGN_LOAD")
        assert queue[0]["retry"] == retry + 1
    assert cr.after_attempt(queue, queue[0], "FOREIGN_LOAD") == []


def test_run2_the_band_rule_reads_the_reasons_and_the_driver():
    ok = "validate_seed_run.py: VOID (exit 1; see validation.json)\n"
    assert cr.foreign_load_band_void({"FOREIGN_LOAD"}, ok)
    assert cr.foreign_load_band_void({"FOREIGN_LOAD", "FOREIGN_LOAD_FLAGGED"}, ok)
    assert not cr.foreign_load_band_void({"FOREIGN_LOAD_FLAGGED"}, ok)
    assert not cr.foreign_load_band_void({"FOREIGN_LOAD", "BASE_T"}, ok)
    assert not cr.foreign_load_band_void({"FOREIGN_LOAD"}, ok + "the cgroup monitor stopped\n")


def test_r1_4_a_late_abort_request_is_not_an_abort(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), mode="late-abort",
                                    monkeypatch=monkeypatch, live=_always_over)
    runner.run()
    first = runner.attempts()[0]
    assert first["outcome"] == "VALID" and first["retry"] == 0
    assert first["abort_requested"] is True and first["aborted"] is False


def test_r1_4_an_abort_the_driver_acted_on_is_recorded(tmp_path, monkeypatch):
    c = short_campaign()
    runner, repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), mode="abort-once",
                                   monkeypatch=monkeypatch, live=_always_over)
    runner.run()
    first = runner.attempts()[0]
    assert first["aborted"] is True and first["retry_reason"] == "aborted"
    assert (repo / first["run_dir"] / "campaign_abort.json").exists()


def test_r1_6_a_refusal_is_not_started_and_not_in_the_void_table(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    (tmp_path / "driver.sh").write_text("#!/usr/bin/env bash\nexit 1\n")
    with pytest.raises(cr.RunnerError, match="before it started any node"):
        runner.run()
    first = runner.attempts()[0]
    assert first["outcome"] == cr.NOT_STARTED and first["started"] is False
    status = json.loads((tmp_path / "state" / "status.json").read_text())
    assert status["void_table"] == [] and status["attempts"] == 0
    assert cr.void_table(runner.attempts()) == [] and cr.rule3_flags(runner.attempts()) == []
    waits = runner.state.read_lines("gate-waits.jsonl")
    assert waits[-1]["not_started"] is True and waits[-1]["attempt"] == first["attempt"]


def test_r1_7_a_driver_that_cannot_be_started_is_not_started(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    runner.driver = str(tmp_path / "no-such-driver")
    with pytest.raises(cr.RunnerError, match="could not be started"):
        runner.run()
    assert runner.attempts()[0]["outcome"] == cr.NOT_STARTED


def test_r1_7_resume_applies_an_end_line_the_queue_missed(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    queue = runner.queue()
    head = queue[0]
    for event, extra in (("start", {}), ("end", {"outcome": "VALID"})):
        runner.state.append("attempts.jsonl", dict({"event": event, "attempt": 1,
                                                    "entry": head["entry"], "retry": 0}, **extra))
    got = runner.resume(queue)
    assert [q["entry"]["id"] for q in got] == [q["entry"]["id"] for q in queue[1:]]
    assert runner.state.read("queue.json")["items"] == got
    # a FOREIGN_LOAD end goes to the end of the queue with its retry
    (tmp_path / "b").mkdir()
    runner2, _r, _t2 = make_runner(tmp_path / "b", c, utc("2026-10-30T21:00"),
                                   monkeypatch=monkeypatch)
    q2 = runner2.queue()
    for event, extra in (("start", {}), ("end", {"outcome": "FOREIGN_LOAD"})):
        runner2.state.append("attempts.jsonl", dict({"event": event, "attempt": 1,
                                                     "entry": q2[0]["entry"], "retry": 0},
                                                    **extra))
    got2 = runner2.resume(q2)
    assert got2[-1] == {"entry": q2[0]["entry"], "retry": 1}


def test_r1_11_an_unmeasured_first_validation_stops_the_campaign(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), mode="unmeasured",
                                    monkeypatch=monkeypatch)
    with pytest.raises(cr.RunnerError, match="owner decision R5"):
        runner.run()
    assert len(runner.attempts()) == 1
    # a restart (a chained job) refuses the same way and starts nothing
    runner.stop_requested = False
    with pytest.raises(cr.RunnerError, match="owner decision R5"):
        runner.run()
    assert len(runner.attempts()) == 1
    # pilot and smoke state directories do not stop on it
    runner.profile = "pilot"
    assert runner.unmeasured_stop() is None


def test_run4_the_manifest_must_be_the_checkouts(tmp_path):
    repo = tmp_path / "repo"
    (repo / "experiments" / "seed").mkdir(parents=True)
    own = repo / "experiments" / "seed" / "campaign_manifest.json"
    own.write_text('{"a": 1}\n')
    assert cr.manifest_binding_problems(str(own), str(repo)) == []
    copy_ = tmp_path / "copy.json"
    copy_.write_text('{"a": 1}\n')
    assert "is not the checkout's" in cr.manifest_binding_problems(str(copy_), str(repo))[0]
    link = tmp_path / "link.json"
    link.symlink_to(own)
    assert cr.manifest_binding_problems(str(link), str(repo)) == []


# --- R1-1, RUN-8: the live V-4 ----------------------------------------------------------------

def live_run(tmp_path, ticks, ends=None):
    """A live run directory: server cpu 16, one connection start at 1000 s, ``ticks`` [(epoch,
    busy jiffies)] of cpu 16 (100 jiffies a second), the node's own usage 0."""
    rd = tmp_path / "run"
    (rd / "server_logs").mkdir(parents=True, exist_ok=True)
    (rd / "apptainer").mkdir(exist_ok=True)
    (rd / "server_logs" / "connections_start.csv").write_text("Timestamp\n1000.0\n")
    if ends is not None:
        (rd / "server_logs" / "connections_end_sorted.csv").write_text(
            "Timestamp\n" + "".join(f"{t}\n" for t in ends))
    (rd / "apptainer" / "cgroups.txt").write_text("srv=/x\n")
    stamp = lambda s: datetime.datetime.fromtimestamp(s, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    head = "sample_index,monotonic_ns,timestamp_utc,cpu," + ",".join(fl.CPU_STAT_FIELDS)
    rows = [head] + [f"{i},0,{stamp(t)},16,{busy},0,0,{int((t - 1000) * 100) - busy},0,0,0,0,0,0"
                     for i, (t, busy) in enumerate(ticks, 1)]
    (rd / "cpu-stats.csv").write_text("\n".join(rows) + "\n")
    (rd / "docker-stats.csv").write_text("sample_index,container,cpu_usage_usec\n" + "".join(
        f"{i},srv,0\n" for i in range(1, len(ticks) + 1)))
    return rd


def test_r1_1_foreign_load_after_the_last_connection_end_is_not_counted(tmp_path):
    # 3 s foreign inside the window, then 10 s more after the last end (1100) + grace (1)
    ticks = [(1001.0, 0), (1100.0, 300), (1120.0, 1300), (1121.0, 1300)]
    rd = live_run(tmp_path, ticks, ends=[1050.0, 1100.0])
    report = cr.live_foreign_load(str(rd), POLICY, {"vdf-server": {16}}, 140, 100,
                                  lambda n: "vdf-server", 182, grace_s=1.0)
    assert report["hosts"]["vdf-server"]["foreign_s"] == pytest.approx(3.0)
    assert fl.abort_hosts(report) == []
    # without the cap (no end observed yet) the same prefix would abort
    rd2 = live_run(tmp_path / "b", ticks)
    report2 = cr.live_foreign_load(str(rd2), POLICY, {"vdf-server": {16}}, 140, 100,
                                   lambda n: "vdf-server", 0, grace_s=1.0)
    assert report2["hosts"]["vdf-server"]["foreign_s"] == pytest.approx(13.0)
    assert fl.abort_hosts(report2) == ["vdf-server"]


def test_r1_1_no_abort_after_the_load_window(tmp_path):
    # the latest complete tick is past min(starts) + W + tail = 1000 + 140 + 10
    ticks = [(1001.0, 0), (1151.0, 5000), (1152.0, 5000)]
    report = cr.live_foreign_load(str(live_run(tmp_path, ticks)), POLICY, {"vdf-server": {16}},
                                  140, 100, lambda n: "vdf-server", 10, grace_s=1.0)
    assert report["live"]["abort_window_closed"] is True
    assert fl.abort_hosts(report) == []


def test_run2_remaining_runs_up_to_the_window_bound_from_the_evaluated_end(tmp_path):
    ticks = [(1001.0, 0), (1150.0, 1000), (1151.0, 1000)]
    report = cr.live_foreign_load(str(live_run(tmp_path, ticks)), POLICY, {"vdf-server": {16}},
                                  140, 100, lambda n: "vdf-server", 182, grace_s=1.0)
    remaining = 1000 + 140 + 182 - 1150
    assert report["hosts"]["vdf-server"]["abort_limit_s"] == pytest.approx(
        7.0 + 0.03 + 0.01 * remaining)


def test_run8_live_files_read_incrementally_match_a_fresh_read(tmp_path):
    ticks = [(1001.0 + i, 10 * i) for i in range(6)]
    rd = live_run(tmp_path, ticks[:3], ends=[1002.0])
    files = cr.LiveFiles(str(rd), {16})
    cr.live_foreign_load(str(rd), POLICY, {"vdf-server": {16}}, 140, 100,
                         lambda n: "vdf-server", 182, grace_s=1.0, files=files)
    rd = live_run(tmp_path, ticks, ends=[1002.0, 1004.0])          # the files grew
    inc = cr.live_foreign_load(str(rd), POLICY, {"vdf-server": {16}}, 140, 100,
                               lambda n: "vdf-server", 182, grace_s=1.0, files=files)
    fresh = cr.live_foreign_load(str(rd), POLICY, {"vdf-server": {16}}, 140, 100,
                                 lambda n: "vdf-server", 182, grace_s=1.0)
    assert inc["hosts"] == fresh["hosts"] and inc["ticks"] == fresh["ticks"]
    assert files.ends == [1002.0, 1004.0]


def test_run8_a_file_that_shrank_is_read_again(tmp_path):
    path = tmp_path / "s.csv"
    path.write_text("Timestamp\n1.0\n2.0\n3.0\n")
    tail = cr._Tail(str(path))
    assert [r["Timestamp"] for r in tail.rows()[1]] == ["1.0", "2.0", "3.0"]
    path.write_text("Timestamp\n9.0\n")                 # rewritten sorted, shorter
    reset, rows = tail.rows()
    assert reset and [r["Timestamp"] for r in rows] == ["9.0"]
    with open(path, "a") as fh:
        fh.write("10.")                                  # an unfinished line is not read
    assert tail.rows() == (False, [])


# --- R1-2: the SMT siblings -------------------------------------------------------------------

def test_r1_2_sibling_sets_leave_out_map_cpus():
    topo = {c: [c % 64, c % 64 + 64] for c in range(128)}
    assert fl.sibling_sets({"srv": {7}, "atk": {9, 10}}, topo, {7, 9, 10, 74}) == {
        "atk~siblings": [73], "srv~siblings": [71]}
    assert fl.sibling_sets({"srv": {7}}, topo, {7, 71}) == {}
    with pytest.raises(fl.ForeignLoadError):
        fl.sibling_sets({"srv": {7}}, {}, {7})


def test_r1_2_a_busy_sibling_is_classified_with_the_same_tiers():
    ticks = ticks_for({16: 0.0, 80: 8.0}, {16: 0})
    usage = {("srv", 1): 0, ("srv", 2): 0}
    report = fl.evaluate(POLICY, ticks=ticks, usage=usage, window_start=0.0, window_end=None,
                         sets={"vdf-server": ({16}, ["srv"])}, planned_s=140, user_hz=100,
                         idle_sets={"vdf-server~siblings": [80]}, remaining_s=0.0)
    sib = report["hosts"]["vdf-server~siblings"]
    assert sib["kind"] == "siblings" and sib["own_s"] == 0.0
    assert sib["foreign_s"] == pytest.approx(8.0) and sib["tier"] == "void"
    assert report["verdict"] == "void" and fl.abort_hosts(report) == ["vdf-server~siblings"]
    assert report["hosts"]["vdf-server"]["foreign_s"] == pytest.approx(0.0)


def l40_tree(root):
    for c in range(128):
        core = c % 64
        d = root / "devices" / "system" / "cpu" / f"cpu{c}"
        (d / "topology").mkdir(parents=True)
        (d / "topology" / "thread_siblings_list").write_text(f"{core},{core + 64}\n")
        (d / f"node{0 if core < 32 else 1}").mkdir()
    return str(root)


def slurm_step(doc):
    doc["pinned"]["isolation_mode"] = {"value": "slurm-step", "run_manifest_key":
                                       "isolation_mode", "scope": "all"}


def test_r1_2_the_runner_watches_the_siblings_in_slurm_step_only(tmp_path):
    sysr = l40_tree(tmp_path / "sys")
    plain = campaign()
    assert cr.campaign_sibling_sets(plain, 1, sysr) == {}
    c = campaign(edit=slurm_step)
    sib = cr.campaign_sibling_sets(c, 1, sysr)
    measured = set().union(*cr.measured_sets(c, 1).values())
    assert set().union(*map(set, sib.values())) == {x + 64 for x in measured}
    runner = cr.Runner(campaign=c, state_dir=str(tmp_path / "st"), repo_root=str(tmp_path),
                       driver="x", driver_env={}, max_wait_sec=1, experiment="e", user_hz=100,
                       sys_root=sysr, job_id="")
    assert set(runner.watched_cpus(1)) == measured | {x + 64 for x in measured}


def test_r1_2_the_validator_measures_the_siblings_of_a_slurm_step_run(tmp_path):
    v = v4_run(tmp_path)                           # quiet: systemd-scope, no sibling set
    assert not any(h.endswith("~siblings") for h in v.report["foreign_load"]["hosts"])
    rd = tmp_path / "run"
    rows = (rd / "cpu-stats.csv").read_text().splitlines()
    c = campaign()
    measured = set().union(*cr.measured_sets(c, 1).values())
    extra = []
    for line in rows[1:]:
        f = line.split(",")
        if int(f[3]) in measured:
            busy = 800 if (f[0] == "2" and int(f[3]) == 0) else 0       # server's sibling 64
            wall = int(f[4]) + int(f[7])
            extra.append(",".join(f[:3] + [str(int(f[3]) + 64), str(busy), "0", "0",
                                            str(wall - busy)] + f[8:]))
    (rd / "cpu-stats.csv").write_text("\n".join(rows + extra) + "\n")
    (rd / "topology.json").write_text(json.dumps({"cpus": {
        str(x): {"siblings": [x % 64, x % 64 + 64]} for x in range(128)}}))
    v = vsr.Validation(str(rd), "attack")
    vsr.check_foreign_load(v, {"attacker_k": "1", "legit_duration_s": "140",
                               "isolation_mode": "slurm-step"}, c)
    hosts = v.report["foreign_load"]["hosts"]
    server = seed_arms.campaign_hosts(c)["server"]["name"]
    assert hosts[f"{server}~siblings"]["foreign_s"] == pytest.approx(8.0)
    assert [x["reason_code"] for x in v.voids] == ["FOREIGN_LOAD"]
    (rd / "topology.json").unlink()
    v = vsr.Validation(str(rd), "attack")
    vsr.check_foreign_load(v, {"attacker_k": "1", "legit_duration_s": "140",
                               "isolation_mode": "slurm-step"}, c)
    assert [x["reason_code"] for x in v.voids] == ["FOREIGN_LOAD_UNMEASURED"]


# --- APP-1, Q13: the runner and the driver in the allocation ----------------------------------

def test_app1_the_allocation_and_the_watcher_cpu(tmp_path):
    sysr = l40_tree(tmp_path / "sys")
    live = cr.load_manifest(str(SEED_DIR / "campaign_manifest.json"))       # v12: map 1-12
    alloc = list(range(0, 32)) + list(range(64, 96))
    assert cr.allocation_problems(live, alloc, slurm_cpus="64", sys_root=sysr) == []
    assert any("SLURM_CPUS_ON_NODE" in p for p in cr.allocation_problems(
        live, alloc, slurm_cpus="8", sys_root=sysr))
    assert any("outside the allocation" in p for p in cr.allocation_problems(
        live, [0, 64, 6, 7], sys_root=sysr))
    assert any("watcher cpu 0 is not in the allocation" in p for p in cr.allocation_problems(
        live, [c for c in alloc if c != 0], sys_root=sysr))
    # a map that uses cpu 0 (the v11 shape) leaves no watcher cpu: stop and report
    assert any("Q13" in p for p in cr.allocation_problems(
        campaign(edit=slurm_step), alloc, sys_root=sysr))


def test_app1_slurm_step_preflight_does_not_ask_for_the_driver_cpus(tmp_path):
    sysr = l40_tree(tmp_path / "sys")
    c = campaign(edit=slurm_step)
    problems = cr.preflight_problems(c, repo_root=str(PROJECT_ROOT),
                                     campaign_commit_file="/nonexistent/commit",
                                     state_dir="/nonexistent/state", max_wait_sec=1800,
                                     driver_cpus=None, own_cpus=[0, 64], sys_root=sysr)
    assert not any("taskset -c <cpu_map.driver>" in p for p in problems)
    assert any("Q13" in p or "driver cpus" in p for p in problems)


def test_app1_the_driver_starts_on_the_allocation(tmp_path, monkeypatch):
    own = sorted(os.sched_getaffinity(0))
    want = own[:2] if len(own) > 1 else own
    c = short_campaign()
    runner, repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                   driver_affinity=want)
    runner.run()
    first = runner.attempts()[0]
    got = (repo / first["run_dir"] / "affinity").read_text().strip()
    assert sorted(int(x) for x in seed_arms_cpu_list(got)) == want
    assert first["driver_affinity"] == want


def seed_arms_cpu_list(text):
    sys.path.insert(0, str(SEED_DIR / "lib"))
    import apptainer_backend
    return apptainer_backend.parse_cpu_list(text)


# --- RUN-4, APP-2: the validator ----------------------------------------------------------------

def order_manifest(c, entry, **kw):
    level, arm, k, defense, r = (entry[x] for x in ("level", "arm", "k", "defense", "run_idx"))
    m = {"campaign_entry_id": entry["id"], "campaign_order_sha256": c["campaign_order"]["sha256"],
         "t_level": level, "arm": arm, "attacker_k": str(k), "defense": defense,
         "run_idx": str(r)}
    m.update(kw)
    return m


def test_run4_a_run_of_the_order_passes():
    c = campaign()
    v = vsr.Validation("/nonexistent", "attack")
    vsr.check_campaign_order(v, order_manifest(c, c["campaign_order"]["entries"][0]), c,
                             "campaign")
    assert v.voids == []
    v = vsr.Validation("/nonexistent", "attack")
    vsr.check_campaign_order(v, {"arm": "vdf"}, c, "campaign")      # not a runner run
    assert v.voids == []


@pytest.mark.parametrize("change", [{"campaign_order_sha256": "0" * 64}, {"run_idx": "9"},
                                    {"arm": "no-such-arm"}, {"campaign_entry_id": "L9-vdf-k1-on-r1"}])
def test_run4_an_order_mismatch_is_void(change):
    c = campaign()
    m = order_manifest(c, c["campaign_order"]["entries"][0])
    m.update(change)
    v = vsr.Validation("/nonexistent", "attack")
    vsr.check_campaign_order(v, m, c, "campaign")
    assert [x["reason_code"] for x in v.voids] == ["CAMPAIGN_ORDER_MISMATCH"]


def test_run4_a_pilot_run_checks_the_entry_only():
    c = campaign()
    entry = c["campaign_order"]["entries"][0]
    v = vsr.Validation("/nonexistent", "attack")
    vsr.check_campaign_order(v, order_manifest(c, entry, campaign_order_sha256="1" * 64), c,
                             "pilot")
    assert v.voids == []


# --- step 5 of the pre-anchor batch (2026-11-05): R1R-5, R1R-6, R1R-14 -------------------------

def test_r1r5_an_attempt_cut_before_its_driver_started_is_not_started_and_stays_next(
        tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    entries = c["campaign_order"]["entries"]
    interrupted(runner, tmp_path, entries[0], marker=False, started=False)
    queue = runner.resume(runner.queue())
    assert queue[0]["entry"]["id"] == entries[0]["id"] and len(queue) == len(entries)
    first = runner.attempts()[0]
    assert first["outcome"] == cr.NOT_STARTED and first["started"] is False
    assert cr.void_table(runner.attempts()) == [] and cr.rule3_flags(runner.attempts()) == []
    waits = runner.state.read_lines("gate-waits.jsonl")
    assert waits[-1]["not_started"] is True and waits[-1]["attempt"] == 1
    assert runner.state.read_lines("requeues.jsonl") == []
    # the loop then runs the entry as a new attempt, and every other one
    assert runner.run() == 0
    attempts = runner.attempts()
    assert attempts[1]["entry"]["id"] == entries[0]["id"] and attempts[1]["outcome"] == "VALID"
    assert [a["entry"]["id"] for a in attempts[1:]] == [e["id"] for e in entries]


def test_r1r5_a_started_attempt_without_cut_evidence_is_still_dropped(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    entries = c["campaign_order"]["entries"]
    interrupted(runner, tmp_path, entries[0], marker=False, started=True)
    queue = runner.resume(runner.queue())
    assert [q["entry"]["id"] for q in queue] == [e["id"] for e in entries[1:]]
    assert runner.attempts()[0]["outcome"] == "INTERRUPTED"


def test_r1r6_the_status_after_a_not_started_stop_counts_it_as_such(tmp_path, monkeypatch):
    c = short_campaign()
    runner, _repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch)
    (tmp_path / "driver.sh").write_text("#!/usr/bin/env bash\nexit 1\n")
    with pytest.raises(cr.RunnerError):
        runner.run()
    status = json.loads((tmp_path / "state" / "status.json").read_text())
    # written after the attempt ended (R1R-6): the stale pre-attempt status had not_started 0
    assert status["not_started"] == 1 and status["attempts"] == 0 and status["void_table"] == []


def test_r1r6_the_unmeasured_stop_reads_the_validators_report_shape(tmp_path):
    c = short_campaign()
    runner, repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"))
    run_dir = "experiments/results/fake/r1"
    (repo / run_dir).mkdir(parents=True)
    (repo / run_dir / "validation.json").write_text(json.dumps(
        {"structured_status": "RUN_VOID", "void_reasons": [],
         "report": {"foreign_load": {"verdict": "unmeasured"}}}))
    runner.state.append("attempts.jsonl", {"event": "start", "attempt": 1,
                                           "entry": c["campaign_order"]["entries"][0],
                                           "retry": 0, "run_dir": run_dir})
    assert "owner decision R5" in runner.unmeasured_stop()


def test_r1r14_the_abort_request_is_written_whole(tmp_path, monkeypatch):
    c = short_campaign()
    seen = []
    real = os.replace

    def spy(src, dst):
        if os.path.basename(dst) == cr.ABORT_FILE:
            seen.append((os.path.basename(src), os.path.basename(dst),
                         json.loads(pathlib.Path(src).read_text())["code"]))
        return real(src, dst)
    monkeypatch.setattr(cr.os, "replace", spy)
    runner, repo, _t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), mode="abort-once",
                                   monkeypatch=monkeypatch, live=_always_over)
    runner.run()
    assert ("abort.tmp", "abort", fl.VOID_CODE) in seen


def test_r1r6_run4_an_entry_of_the_right_shape_outside_the_order_is_void():
    """Membership alone (R1R-6, VA-3): the entry id agrees with the run's level, arm, k,
    defense and replicate, and is still not an entry of the bound order."""
    c = campaign()
    entry = c["campaign_order"]["entries"][0]
    ids = {e["id"] for e in c["campaign_order"]["entries"]}
    outside = cr.entry_id(entry["level"], entry["arm"], entry["k"], entry["defense"], 999)
    assert outside not in ids
    m = order_manifest(c, entry, campaign_entry_id=outside, run_idx="999")
    v = vsr.Validation("/nonexistent", "attack")
    vsr.check_campaign_order(v, m, c, "campaign")
    assert [x["reason_code"] for x in v.voids] == ["CAMPAIGN_ORDER_MISMATCH"]


# --- the host-clock guard (owner, 2026-11-12: option F of the slow-clock brief) ----------------

def guarded_runner(tmp_path, monkeypatch, script=(), on_round=None, **kw):
    c = short_campaign()
    runner, repo, t = make_runner(tmp_path, c, utc("2026-10-30T21:00"), monkeypatch=monkeypatch,
                                  **kw)
    k = c["campaign_order"]["entries"][0]["k"]
    runner.clock_probe = FakeClock(t, len(runner.guard_cpus(k)), script, on_round)
    return c, runner, repo, t


def rounds_of(runner):
    return runner.state.read_lines("host-clock.jsonl")


def test_clock_guard_probes_the_first_cpu_of_every_measured_host(tmp_path):
    c = campaign()
    runner = cr.Runner(campaign=c, state_dir=str(tmp_path / "st"), repo_root=str(tmp_path),
                       driver="x", driver_env={}, max_wait_sec=1, experiment="e", user_hz=100,
                       job_id="", window_policy=H100)
    for k in (1, 8):
        sets = cr.measured_sets(c, k)
        assert runner.guard_cpus(k) == sorted(min(cpus) for cpus in sets.values())
        assert len(runner.guard_cpus(k)) == len(sets)
    assert runner.clock_probe is hcg.probe_cpu          # the default is the real probe


def test_clock_guard_a_stable_round_starts_the_run_and_is_its_start_record(tmp_path,
                                                                             monkeypatch):
    c, runner, repo, _t = guarded_runner(tmp_path, monkeypatch)
    assert runner.run() == 0
    attempts = runner.attempts()
    entries = c["campaign_order"]["entries"]
    assert [a["outcome"] for a in attempts] == ["VALID"] * len(entries)
    assert runner.state.read_lines("clock-waits.jsonl") == []
    rounds = rounds_of(runner)
    assert [r["phase"] for r in rounds] == ["pre-run", "post-run"] * len(entries)
    for a in attempts:
        cpus = runner.guard_cpus(a["entry"]["k"])
        start = a["host_clock"]
        assert start["state"] == "stable"
        assert start["busy_mhz"] == {str(cpu): 2100.0 for cpu in cpus}
        assert start["threshold_mhz"] == {str(cpu): 1890.0 for cpu in cpus}
        # the round came after the gate passed and before the driver started
        assert a["gate"]["end_utc"] <= start["start_utc"] <= start["end_utc"] <= a["start_utc"]
        adir = pathlib.Path(a["attempt_dir"])
        kept = json.loads((adir / hcg.START_FILE).read_text())
        assert kept["attempt"] == a["attempt"] and kept["state"] == "stable"
        assert [p["core"] for p in kept["probes"]] == cpus and kept["probes"][0]["samples"]
        assert kept["constants"] == hcg.constants()
        # the driver found the record before it started (it keeps it in the run directory)
        assert json.loads((repo / a["run_dir"] / "host_clock_guard.json").read_text()) == kept
        end = json.loads((adir / hcg.END_FILE).read_text())
        assert end["phase"] == "post-run" and end["attempt"] == a["attempt"]
        assert end["start_utc"] >= a["end_utc"]            # after the attempt's end line
    post = [r for r in rounds if r["phase"] == "post-run"]
    assert [r["attempt"] for r in post] == [a["attempt"] for a in attempts]


def test_clock_guard_a_slow_clock_starts_nothing_until_three_stable_rounds_and_a_new_gate(
        tmp_path, monkeypatch):
    # round 0 (after the first gate) slow; the wait: stable, stable, slow, then three stable
    script = ["slow", "stable", "stable", "slow", "stable", "stable", "stable"]
    c, runner, _repo, _t = guarded_runner(tmp_path, monkeypatch, script)
    logs = []
    runner._log = logs.append
    assert runner.run() == 0
    attempts = runner.attempts()
    entries = c["campaign_order"]["entries"]
    assert [a["entry"]["id"] for a in attempts] == [e["id"] for e in entries]
    assert all(a["outcome"] == "VALID" for a in attempts)        # the wait is not an attempt
    first_id = entries[0]["id"]
    mine = [r for r in rounds_of(runner) if r["entry"] == first_id]
    assert [r["phase"] for r in mine] == ["pre-run"] + ["wait"] * 6 + ["pre-run", "post-run"]
    assert [r["state"] for r in mine] == script + ["stable", "stable"]
    waits = runner.state.read_lines("clock-waits.jsonl")
    assert len(waits) == 1
    wait = waits[0]
    assert wait["entry"] == first_id and wait["ended"] == "stable" and wait["rounds"] == 7
    assert wait["first"]["state"] == "slow" and wait["unused_gate"]["passed"] is True
    # six more rounds, each after HOST_CLOCK_RECHECK_S of sleep
    per_round = hcg.recheck_s() + FakeClock.PROBE_S * len(runner.guard_cpus(entries[0]["k"]))
    assert wait["waited_s"] == pytest.approx(6 * per_round)
    # the run started only after a whole new gate that began after the wait ended, and after
    # one more stable round
    first = attempts[0]
    assert first["gate"]["start_utc"] >= wait["end_utc"]
    assert first["gate"]["start_utc"] != wait["unused_gate"]["start_utc"]
    assert first["host_clock"]["start_utc"] >= first["gate"]["end_utc"]
    assert first["start_utc"] >= "2026-10-30T21:10:00Z"          # two gates of 300 s
    assert any("the run does not start" in line for line in logs)
    assert any("the gate runs again" in line for line in logs)


def test_clock_guard_no_probe_overlaps_a_gate(tmp_path, monkeypatch):
    """The probe loads measured cpus: a round is never inside a gate's samples."""
    script = ["stable", "stable", "slow", "stable", "stable", "stable"]
    _c, runner, _repo, _t = guarded_runner(tmp_path, monkeypatch, script)
    assert runner.run() == 0
    gates = [a["gate"] for a in runner.attempts()] + \
        [w["unused_gate"] for w in runner.state.read_lines("clock-waits.jsonl")]
    rounds = rounds_of(runner)
    assert len(gates) >= 3 and len(rounds) >= 8
    for r in rounds:
        for g in gates:
            assert r["end_utc"] <= g["start_utc"] or r["start_utc"] >= g["end_utc"], (r, g)


def test_clock_guard_an_unavailable_reading_never_starts_a_run(tmp_path, monkeypatch):
    stop_at = 4

    def on_round(r):
        if r == stop_at:
            runner.stop_requested = True
    _c, runner, _repo, _t = guarded_runner(tmp_path, monkeypatch, ["unavailable"] * 50, on_round)
    assert runner.run() == 0
    assert runner.attempts() == []
    waits = runner.state.read_lines("clock-waits.jsonl")
    assert len(waits) == 1 and waits[0]["ended"] == "runner stopped"
    assert waits[0]["first"]["state"] == "unavailable"
    assert {r["state"] for r in rounds_of(runner)} == {"unavailable"}
    assert json.loads((tmp_path / "state" / "status.json").read_text())["attempts"] == 0


def test_clock_guard_the_wait_ends_with_the_jobs_time_and_the_next_job_goes_on(tmp_path,
                                                                                monkeypatch):
    c = short_campaign()
    entry = c["campaign_order"]["entries"][0]
    need = cr.GATE_SECONDS + cr.planned_run_s(c, entry) + cr.TIME_MARGIN_S
    holder = {}

    def slurm(argv, **kw):                  # a job whose time runs with the fake clock
        left = int(need + 1000 - holder["t"].mono)
        return subprocess.CompletedProcess(argv, 0, f"{max(left, 0)}\n", "")
    _c, runner, _repo, t = guarded_runner(tmp_path, monkeypatch, ["slow"] * 500, slurm=slurm,
                                          job_id="77")
    holder["t"] = t
    assert runner.run() == 0
    assert runner.attempts() == [] and runner.stop_requested
    waits = runner.state.read_lines("clock-waits.jsonl")
    assert len(waits) == 1 and waits[0]["ended"] == "the Slurm job's remaining time"
    assert waits[0]["slurm_job_id"] == "77"
    # the next chained job (a new job's time, the clock stable again): every entry runs
    runner.stop_requested, runner.slurm = False, FakeSlurm()
    runner.clock_probe = clock_probe_doc
    assert runner.run() == 0
    assert [a["outcome"] for a in runner.attempts()] == \
        ["VALID"] * len(c["campaign_order"]["entries"])


def test_clock_guard_a_stop_during_the_stable_round_starts_no_run(tmp_path, monkeypatch):
    """The round takes seconds: a stop that arrives during it (SIGTERM, scancel) is seen
    before the driver starts, as a stop before the round is."""
    holder = {}
    _c, runner, _repo, _t = guarded_runner(
        tmp_path, monkeypatch,
        on_round=lambda r: setattr(holder["runner"], "stop_requested", True))
    holder["runner"] = runner
    assert runner.run() == 0
    assert runner.attempts() == [] and [r["phase"] for r in rounds_of(runner)] == ["pre-run"]
    assert rounds_of(runner)[0]["state"] == "stable"
    assert not (tmp_path / "state" / "clock-waits.jsonl").exists()


def test_clock_guard_a_stop_during_the_waits_sleep_ends_the_wait_at_once(tmp_path, monkeypatch):
    """The wait sleeps in 5-s slices and looks for a stop after each: no further round, and
    the wait's line is written within seconds (Slurm kills 30 s after scancel)."""
    _c, runner, _repo, t = guarded_runner(tmp_path, monkeypatch, ["slow"] * 50)
    real, seen = runner.sleep, []

    def sleep(seconds):
        real(seconds)
        if len(rounds_of(runner)) == 2:          # during the sleep after the first wait round
            seen.append(seconds)
            runner.stop_requested = True
    runner.sleep = sleep
    assert runner.run() == 0
    assert seen == [5.0] and runner.attempts() == []
    assert [r["phase"] for r in rounds_of(runner)] == ["pre-run", "wait"]
    waits = runner.state.read_lines("clock-waits.jsonl")
    assert len(waits) == 1 and waits[0]["ended"] == "runner stopped" and waits[0]["rounds"] == 2


def test_clock_guard_a_slow_clock_after_the_run_is_evidence_only(tmp_path, monkeypatch):
    c, runner, _repo, _t = guarded_runner(tmp_path, monkeypatch, ["stable", "slow"])
    logs = []
    runner._log = logs.append
    assert runner.run() == 0
    attempts = runner.attempts()
    assert attempts[0]["outcome"] == "VALID" and attempts[0]["host_clock"]["state"] == "stable"
    end = json.loads((pathlib.Path(attempts[0]["attempt_dir"]) / hcg.END_FILE).read_text())
    assert end["state"] == "slow" and end["probes"][0]["busy_mhz"] == 1512.0
    assert any("recorded as evidence" in line for line in logs)
    status = json.loads((tmp_path / "state" / "status.json").read_text())
    assert status["valid"] == len(c["campaign_order"]["entries"]) and status["void_table"] == []


def test_clock_guard_round_state_needs_every_probe_stable():
    probes = [clock_probe_doc(7), clock_probe_doc(8), clock_probe_doc(10)]
    assert hcg.round_state(probes) == "stable"
    assert hcg.round_state(probes[:2] + [clock_probe_doc(10, "slow")]) == "slow"
    assert hcg.round_state(probes[:2] + [clock_probe_doc(10, "unavailable")]) == "unavailable"
    assert hcg.round_state([clock_probe_doc(7, "slow"),
                            clock_probe_doc(8, "unavailable")]) == "slow"
    assert hcg.round_state([]) == "unavailable"


def test_clock_guard_uses_the_checks_probe_and_constants():
    check = hcg._check()
    assert check.__name__ == "container_calibration_check"
    assert hcg.recheck_s() == check.HOST_CLOCK_RECHECK_S == 60.0
    assert hcg.constants() == dict(check.HOST_CLOCK_CONSTANTS, consecutive_stable=3)
    assert check.HOST_CLOCK_SLOW_FRACTION == 0.9 and check.HOST_CLOCK_PROBE_S == 5.0
    text = pathlib.Path(hcg.__file__).read_text()
    assert "_check().host_clock_probe(args.cpu)" in text      # no second probe of its own


def test_clock_guard_a_probe_that_cannot_run_is_unavailable():
    def run_as(rc=0, out="", raises=None):
        def run(argv, **kw):
            assert argv[-3:] == ["probe", "--cpu", "7"] and kw["timeout"] == hcg.PROBE_TIMEOUT_S
            if raises is not None:
                raise raises
            return subprocess.CompletedProcess(argv, rc, out, "boom")
        return run
    good = dict(clock_probe_doc(7), affinity=[7])
    assert hcg.probe_cpu(7, run=run_as(out=json.dumps(good))) == good
    for run in (run_as(rc=1), run_as(out="not json"),
                run_as(out=json.dumps(dict(clock_probe_doc(8), affinity=[8]))),
                run_as(out=json.dumps(dict(good, state="fast"))),
                # a probe that did not run on its cpu alone is no probe of it
                run_as(out=json.dumps(clock_probe_doc(7))),
                run_as(out=json.dumps(dict(good, affinity=[0]))),
                run_as(out=json.dumps(dict(good, affinity=[0, 7]))),
                # JSON that is no probe at all
                run_as(out="null"), run_as(out="5"), run_as(out="[1]"), run_as(out='"x"'),
                run_as(raises=subprocess.TimeoutExpired("x", 1)), run_as(raises=OSError("no"))):
        doc = hcg.probe_cpu(7, run=run)
        assert doc["state"] == "unavailable" and doc["core"] == 7 and doc["error"]


def test_clock_guard_the_probe_command_pins_itself_and_prints_one_probe():
    """As on the L40: the runner is pinned to its own cpu, and the probe's process, which
    starts with that affinity, moves itself to the cpu it probes and says so."""
    allowed = sorted(os.sched_getaffinity(0))
    if len(allowed) < 2:
        pytest.skip("needs two cpus")
    mine, cpu = allowed[0], allowed[-1]
    os.sched_setaffinity(0, {mine})
    try:
        doc = hcg.probe_cpu(cpu)
    finally:
        os.sched_setaffinity(0, set(allowed))
    assert doc["core"] == cpu and doc["affinity"] == [cpu]
    assert doc["state"] in ("stable", "slow", "unavailable")
    assert "error" not in doc and len(doc["samples"]) >= 20
    assert doc["samples"][-1]["t"] >= 5.0


def test_clock_guard_the_driver_keeps_the_start_record_in_the_run():
    text = (SEED_DIR / "run_comparison_apptainer.sh").read_text()
    assert ('cp "${CAMPAIGN_ATTEMPT_DIR}/host-clock-start.json" '
            '"${RUN_DIR}/host_clock_guard.json"') in text
    assert "host_clock_guard=host_clock_guard.json" in text
    assert hcg.START_FILE == "host-clock-start.json"
