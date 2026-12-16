"""B2 — W7: the analysis (PLAN.md W7 without A25-27; the batch brief's section 4 B2, with section
2's D3 (a), D5, D8 and override 10).

- The Reduction Factor per arm, against a defense-off baseline of the arm's own attacker structure
  (VDF: k processes; PoW: one process, its k free): no cross-arm RF is computed anywhere.
- The T level (a run manifest's t_level, B1) is a cell dimension; a cell without one keeps its v10
  name, and a defense-off cell has none (one baseline is reused across T, D5).
- The legit end-to-end latency in two strata, challenged and granted, with the interval on the
  challenged one at cell and cohort level; the pooled value is kept and labelled descriptive
  (A25-22).
- The legit outcomes per cohort and level, with the eval/proof attribution of every lost token
  (runs with a T level only: owner condition 1 of the B1/C2 answer), and override 10's labels at
  L1-L3.
- Each run's validator flag codes in per_run, and per-cell flag counts (A25-26).
- The aggregate schema seed-campaign-aggregate/2.
- A known-answer cell computed by hand, and v10 aggregation unchanged against the pre-B2 aggregator.
"""
import datetime
import importlib.util
import json
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "experiments" / "seed" / "validation"))
sys.path.insert(0, str(PROJECT_ROOT / "tests" / "experiments"))

import aggregate_campaign as agg  # noqa: E402
import reduction_factor as rf  # noqa: E402
import test_seed_aggregate_campaign as tagg  # noqa: E402
import test_seed_validator as tsv  # noqa: E402

# make_run points the validator at its scratch calibration set: restore its defaults
_restore_validator_paths = tsv._restore_validator_paths

# the last commit that changed the aggregator, the RF tool or the bootstrap rule before B2
PRE_B2 = "7d63a2f413b56ad390a3f32adb122e79a9c3d02d"
# override 10's labels, verbatim
CHALLENGED_COST = "challenged-client cost at uniform T"
SERVICE_AVAILABILITY = "service availability"
EPOCH_S = 5                     # the pinned epoch_duration of the fixture's runs


@pytest.fixture(autouse=True)
def _quick(monkeypatch, tmp_path):
    monkeypatch.setattr(agg, "BOOTSTRAP_REPLICATES", 200)
    monkeypatch.setattr(agg, "REPO_ROOT", str(tmp_path))


# --- the RF per arm (D3 (a)) ------------------------------------------------------------------

def manifest(**over):
    m = {"arm": "vdf", "defense": "off", "attacker_k": "2", "attacker_workers": "2",
         "run_idx": "1", "campaign_manifest_version": "11", "campaign_manifest_sha256": "a" * 64,
         "campaign_profile": "campaign"}
    m.update({key: f"value-of-{key}" for key in rf.TIMELINE_KEYS})
    m.update(over)
    return {k: v for k, v in m.items() if v is not None}


def result(successes, span):
    return {"structured_status": "RUN_VALID",
            "report": {"attacker_throughput": {"successes": successes, "span_s": span}}}


@pytest.mark.parametrize("off_arm,defended_arm", [("vdf", "hashcash"), ("vdf", "equix"),
                                                  ("hashcash", "vdf"), ("equix", "hashcash")])
def test_a_cross_arm_rf_is_refused(off_arm, defended_arm):
    """D3 (a): no cross-arm RF is computed anywhere, whichever arm the baseline is."""
    with pytest.raises(rf.ReductionFactorError) as info:
        rf.reduction_factor(
            result(800, 4.0), manifest(arm=off_arm, attacker_k="1", attacker_workers="1"),
            result(20, 400.0), manifest(arm=defended_arm, defense="on", attacker_k="1",
                                        attacker_workers="1"))
    assert info.value.code == "RF_CROSS_ARM"


def test_a_pow_rf_divides_by_its_own_one_process_baseline_whatever_its_k():
    """D3 (a): a PoW attacker is one process; with the defense off its k solver workers serve no
    puzzle, so one 1-process baseline of the same arm serves every k."""
    off = manifest(arm="hashcash", attacker_k="1", attacker_workers="1")
    defended = manifest(arm="hashcash", defense="on", attacker_k="4", attacker_workers="1")
    out = rf.reduction_factor(result(900, 3.0), off, result(30, 300.0), defended)
    assert out["reduction_factor"] == pytest.approx((900 / 3.0) / (30 / 300.0))   # 3000
    assert out["attacker_k"] == "4"
    assert (out["defense_off"]["arm"], out["defense_off"]["attacker_k"]) == ("hashcash", "1")
    assert out["defended"]["arm"] == "hashcash"


@pytest.mark.parametrize("off_workers,defended_workers", [("2", "1"), (None, "1"), ("1", None)])
def test_a_pow_baseline_of_another_structure_is_refused(off_workers, defended_workers):
    off = manifest(arm="equix", attacker_k="1", attacker_workers=off_workers)
    defended = manifest(arm="equix", defense="on", attacker_k="2",
                        attacker_workers=defended_workers)
    with pytest.raises(rf.ReductionFactorError) as info:
        rf.reduction_factor(result(10, 1.0), off, result(5, 1.0), defended)
    assert info.value.code == "RF_STRUCTURE_MISMATCH"


def test_a_vdf_baseline_still_needs_the_defended_runs_k():
    """VDF parallelism is k processes (D-1): its baseline is the defense-off run of its k."""
    with pytest.raises(rf.ReductionFactorError) as info:
        rf.reduction_factor(result(10, 1.0), manifest(attacker_k="2"), result(5, 1.0),
                            manifest(defense="on", attacker_k="4", attacker_workers="4"))
    assert info.value.code == "RF_K_MISMATCH"


def crafted_run(arm, defense, k, run_idx, successes, span, *, workers):
    """A VALID run as aggregate() keeps it, with what reduction_factors reads: its manifest and
    the validator's attacker throughput."""
    m = manifest(arm=arm, defense=defense, attacker_k=str(k), attacker_workers=str(workers),
                 run_idx=str(run_idx))
    return {"run_dir": f"{arm}-{defense}-k{k}-r{run_idx}", "path": None, "status": "RUN_VALID",
            "run_idx": run_idx, "manifest": m, "out": result(successes, span)}


@pytest.fixture
def no_host_throughputs(monkeypatch):
    """The crafted runs have no directory: their per-host throughputs are empty."""
    monkeypatch.setattr(rf, "host_throughputs", lambda run_dir, m, steady=None: {})


def test_each_pow_cell_pairs_with_its_own_arms_baseline_and_never_the_vdf_one(
        no_host_throughputs):
    hc_off = crafted_run("hashcash", "off", 1, 1, 900, 3.0, workers=1)
    vdf_off = crafted_run("vdf", "off", 1, 1, 800, 4.0, workers=1)
    cells = {("hashcash-defense-off", 1, None): [hc_off],
             ("vdf-defense-off", 1, None): [vdf_off],
             ("hashcash", 1, None): [crafted_run("hashcash", "on", 1, 1, 30, 300.0, workers=1)],
             ("hashcash", 4, None): [crafted_run("hashcash", "on", 4, 1, 60, 300.0, workers=1)],
             ("equix", 1, None): [crafted_run("equix", "on", 1, 1, 10, 300.0, workers=1)],
             ("vdf", 1, None): [crafted_run("vdf", "on", 1, 1, 20, 400.0, workers=1)]}
    out = agg.reduction_factors(cells)
    assert set(out) == {"vdf", "hashcash"}          # Equi-X has no baseline of its own
    for k, defended_tp in (("1", 30 / 300.0), ("4", 60 / 300.0)):
        [pair] = out["hashcash"][k]["pairs"]
        assert pair["defense_off_run"] == [hc_off["run_dir"]]
        assert pair["reduction_factor"] == pytest.approx((900 / 3.0) / defended_tp)
    [pair] = out["vdf"]["1"]["pairs"]
    assert pair["defense_off_run"] == [vdf_off["run_dir"]]
    assert pair["reduction_factor"] == pytest.approx((800 / 4.0) / (20 / 400.0))


def test_a_pow_baseline_of_the_same_k_wins_and_two_others_pair_none(no_host_throughputs):
    """Per-k PoW baselines (B3's "PoW 1 x k", if run per k): a cell pairs with its own k's;
    with several baselines and none of its k, a cell pairs with none."""
    off1 = crafted_run("hashcash", "off", 1, 1, 900, 3.0, workers=1)
    off4 = crafted_run("hashcash", "off", 4, 1, 1200, 3.0, workers=1)
    cells = {("hashcash-defense-off", 1, None): [off1],
             ("hashcash-defense-off", 4, None): [off4],
             ("hashcash", 4, None): [crafted_run("hashcash", "on", 4, 1, 60, 300.0, workers=1)],
             ("hashcash", 2, None): [crafted_run("hashcash", "on", 2, 1, 60, 300.0, workers=1)]}
    out = agg.reduction_factors(cells)
    assert out["hashcash"]["4"]["pairs"][0]["defense_off_run"] == [off4["run_dir"]]
    assert set(out["hashcash"]) == {"4"}


def test_a_leveled_cell_pairs_with_the_baseline_reused_across_t(no_host_throughputs):
    """D5: one defense-off baseline per attacker configuration, reused for every T level."""
    vdf_off = crafted_run("vdf", "off", 2, 1, 800, 4.0, workers=2)
    hc_off = crafted_run("hashcash", "off", 1, 1, 900, 3.0, workers=1)
    cells = {("vdf-defense-off", 2, None): [vdf_off], ("hashcash-defense-off", 1, None): [hc_off]}
    for level in ("L0", "L2"):
        cells[("vdf", 2, level)] = [crafted_run("vdf", "on", 2, 1, 20, 400.0, workers=2)]
        cells[("hashcash", 4, level)] = [crafted_run("hashcash", "on", 4, 1, 30, 300.0,
                                                     workers=1)]
    out = agg.reduction_factors(cells)
    for level in ("L0", "L2"):
        assert out["vdf"][level]["2"]["pairs"][0]["defense_off_run"] == [vdf_off["run_dir"]]
        assert out["hashcash"][level]["4"]["pairs"][0]["defense_off_run"] == [hc_off["run_dir"]]


def test_v10_pow_cells_get_no_rf_against_the_vdf_baseline(tmp_path):
    """D3 (a) on v10 runs: v10 has no PoW defense-off run (run_comparison.sh refuses one), so its
    PoW cells get no RF. Before B2 they were divided by the VDF arm's baseline."""
    n = tsv.ATTACKER_N
    off = tagg.build(tmp_path, "off", defense="off", attackers={
        "attacker-1-w1": tagg._timed("completed_granted", 100.0, 4.0 / n)})
    vdf = tagg.build(tmp_path, "vdf", attackers={
        "attacker-1-w1": tagg._timed("completed_redeemed", 100.0, 400.0 / n)})
    hashcash = tagg.build(tmp_path, "hc", "hashcash")
    out = tagg.aggregate(tmp_path, [("vdf-defense-off", 1, 1, off), ("vdf", 1, 1, vdf),
                                    ("hashcash", 1, 1, hashcash)])
    assert set(out["reduction_factor"]) == {"vdf"}
    assert out["reduction_factor"]["vdf"]["1"]["pairs_computed"] == 1


# --- the T level as a cell dimension ---------------------------------------------------------

def test_the_t_level_is_a_cell_dimension_and_a_baseline_has_none(tmp_path):
    n = tsv.ATTACKER_N
    off = tagg.build(tmp_path, "off", defense="off", manifest={"t_level": "L0"}, attackers={
        "attacker-1-w1": tagg._timed("completed_granted", 100.0, 4.0 / n)})
    entries = [("vdf-defense-off", 1, 1, off)]
    # spans up to 400 s: _timed's rows end half a step after their issue, and the validator
    # allows 0.5 s between that and their 0.06-s duration (CLIENT_TIMING_INCONSISTENT)
    for level, span in (("L1", 400.0), ("L2", 200.0)):
        entries.append(("vdf", 1, 1, tagg.build(tmp_path, level, manifest={"t_level": level},
                                                attackers={"attacker-1-w1": tagg._timed(
                                                    "completed_redeemed", 100.0, span / n)})))
    out = tagg.aggregate(tmp_path, entries)
    assert set(out["cells"]) == {"vdf-defense-off/k=1", "vdf/k=1/L1", "vdf/k=1/L2"}
    assert out["cells"]["vdf/k=1/L2"]["t_level"] == "L2"
    assert "t_level" not in out["cells"]["vdf-defense-off/k=1"]
    for level in ("L1", "L2"):
        [pair] = out["reduction_factor"]["vdf"][level]["1"]["pairs"]
        assert pair["defense_off_run"] == [off] and "reduction_factor" in pair


def test_a_v10_cell_keeps_its_name_and_has_no_level(tmp_path):
    out = tagg.aggregate(tmp_path, [("vdf", 1, 1, tagg.build(tmp_path, "a"))])
    assert set(out["cells"]) == {"vdf/k=1"} and "t_level" not in out["cells"]["vdf/k=1"]


def test_defended_runs_with_and_without_a_t_level_are_refused(tmp_path):
    a = tagg.build(tmp_path, "a", manifest={"t_level": "L1"})
    b = tagg.build(tmp_path, "b", run_idx=2)
    err = tagg.refused(tmp_path, [("vdf", 1, 1, a), ("vdf", 1, 2, b)])
    assert err.code == "AGGREGATE_MIXED_PROVENANCE" and "t_level" in str(err)


def test_scaling_is_per_level(tmp_path):
    one = tagg.build(tmp_path, "a", k=1, manifest={"t_level": "L1"})
    two = tagg.build(tmp_path, "b", k=2, manifest={"t_level": "L1"})
    out = tagg.aggregate(tmp_path, [("vdf", 1, 1, one), ("vdf", 2, 1, two)])
    by_k = out["scaling"]["vdf"]["L1"]["by_k"]
    assert set(by_k["2"]) == {"per_instance_latency_ratio", "throughput_ratio"}
    assert by_k["2"]["per_instance_latency_ratio"] == pytest.approx(1.0)


# --- the known-answer cell, computed by hand ---------------------------------------------------

def legit_entry(cohort, *, challenged, granted, outcomes, stale=0, lockout=None):
    """A legit host-run's values as run_values gives them, with B2's strata, outcomes and
    lockout. Every request that was not granted was challenged."""
    requests = (outcomes["granted"] + outcomes["redeemed"] + outcomes["denied"]
                + sum(outcomes["unserved"].values()))
    e = tagg.legit_values(cohort, requests, requests - outcomes["granted"] - outcomes["redeemed"],
                          requests - outcomes["granted"], 0, e2e=list(challenged) + list(granted))
    e.update(end_to_end={"challenged": list(challenged), "granted": list(granted)},
             outcomes=dict(outcomes), lockout=lockout,
             invalid_verdicts_by_reason={"stale_epoch": stale} if stale else {})
    return e


def no_lockout():
    return {"attempts": 0, "redeemed": 0, "lost_token": 0, "by_kind": {}, "by_source": {},
            "remaining_life_s": []}


def flagged(run, *codes):
    run["out"] = {"report": {"flags": [{"code": c, "detail": "fixture"} for c in codes]}}
    return run


def known_answer_runs():
    r1 = flagged(tagg.synthetic_run("r1", {
        "attacker-1": tagg.attacker_values("DETECTED", 399, 399, 0, 400, 390, 10.0),
        "legit-1": legit_entry(
            "default", challenged=[0.20, 0.30], granted=[0.002],
            outcomes={"granted": 1, "redeemed": 2, "denied": 1,
                      "unserved": {"abandoned_deadline": 1}},
            stale=1, lockout={"attempts": 4, "redeemed": 2, "lost_token": 1,
                              "by_kind": {"eval_bound": 1}, "by_source": {"measured": 1},
                              "remaining_life_s": [11.0, 12.0, 13.0, 14.0]}),
        "legit-3": legit_entry(
            "quiet", challenged=[], granted=[0.001, 0.003],
            outcomes={"granted": 2, "redeemed": 0, "denied": 0, "unserved": {}},
            lockout=no_lockout())}), "DELIVERY_FAILURE", "INTERFERENCE_UNMEASURED",
        "INTERFERENCE_UNMEASURED")
    void = flagged(tagg.synthetic_run("r3", {}, status="RUN_VOID", reasons=["BASE_T"]),
                   "PHASE_A_LAG_NEAR_EPSILON")
    r2 = flagged(tagg.synthetic_run("r2", {
        "attacker-1": tagg.attacker_values("DETECTED", 399, 400, 1, 400, 395, 12.0),
        "legit-1": legit_entry(
            "default", challenged=[0.40], granted=[0.004],
            outcomes={"granted": 1, "redeemed": 1, "denied": 1, "unserved": {}},
            stale=1, lockout={"attempts": 2, "redeemed": 1, "lost_token": 1,
                              "by_kind": {"proof_bound": 1}, "by_source": {"measured": 1},
                              "remaining_life_s": [10.5, 12.5]}),
        "legit-3": legit_entry(
            "quiet", challenged=[], granted=[0.002],
            outcomes={"granted": 1, "redeemed": 0, "denied": 0, "unserved": {}},
            lockout=no_lockout())}))
    return [r1, void, r2]


def test_the_known_answer_cell_at_l2():
    block = agg.cell_block("vdf", 2, known_answer_runs(), level="L2")
    assert block["t_level"] == "L2"
    legit = block["legit"]
    # strata: challenged 0.20, 0.30 | 0.40; granted 0.002 | 0.004 (default), 0.001, 0.003 | 0.002
    e2e = legit["end_to_end"]
    assert (e2e["challenged"]["n"], e2e["challenged"]["median"]) == (3, 0.30)
    assert (e2e["challenged"]["q1"], e2e["challenged"]["q3"]) == (0.20, 0.40)
    assert e2e["challenged"]["median_ci95"] is not None
    assert (e2e["granted"]["n"], e2e["granted"]["median"]) == (5, 0.002)
    assert e2e["granted"]["median_ci95"] is None
    assert legit["latency"]["total_duration_s"]["label"].startswith("descriptive")
    assert legit["latency"]["total_duration_s"]["n"] == 8
    default, quiet = legit["cohorts"]["default"], legit["cohorts"]["quiet"]
    assert (default["end_to_end"]["challenged"]["n"],
            default["end_to_end"]["challenged"]["median"]) == (3, 0.30)
    assert default["end_to_end"]["challenged"]["median_ci95"] is not None   # cohort level too
    assert default["end_to_end"]["granted"]["median"] == pytest.approx(0.003)
    assert (quiet["end_to_end"]["granted"]["n"], quiet["end_to_end"]["granted"]["median"]) == \
        (3, 0.002)
    assert quiet["end_to_end"]["challenged"]["n"] == 0
    assert legit["hosts"]["legit-1"]["end_to_end"]["challenged"]["median_ci95"] is None
    # outcomes: default 5 + 3 requests, 1 + 1 granted, 4 + 2 challenged, 2 + 1 redeemed,
    # 1 + 1 denied, 1 abandoned; two stale verdicts, one eval-bound and one proof-bound
    lockout = {"attempts": 6, "redeemed": 3, "lost_token": 2,
               "by_kind": {"eval_bound": 1, "proof_bound": 1}, "by_source": {"measured": 2}}
    outcomes = default["outcomes"]
    assert {k: outcomes[k] for k in ("requests_sent", "granted", "challenged", "redeemed",
                                     "denied", "not_served", "stale_verdicts")} == {
        "requests_sent": 8, "granted": 2, "challenged": 6, "redeemed": 3, "denied": 2,
        "not_served": {"abandoned_deadline": 1}, "stale_verdicts": 2}
    assert {k: outcomes["lockout"][k] for k in lockout} == lockout
    # remaining lives 11, 12, 13, 14 | 10.5, 12.5: sorted 10.5 11 12 12.5 13 14
    life = outcomes["lockout"]["remaining_life_s"]
    assert (life["n"], life["median"], life["q1"], life["q3"]) == (6, 12.25, 11.0, 13.0)
    assert outcomes["label"] == CHALLENGED_COST
    assert quiet["end_to_end"]["label"] == SERVICE_AVAILABILITY
    assert quiet["outcomes"]["lockout"]["lost_token"] == 0 and "label" not in quiet["outcomes"]
    cell = legit["outcomes"]
    assert (cell["requests_sent"], cell["granted"], cell["challenged"]) == (11, 5, 6)
    assert {k: cell["lockout"][k] for k in lockout} == lockout
    # A25-26: every run's flags (the VOID one's too), and the VALID runs' per code
    per_run = block["runs"]["per_run"]
    assert [r["flags"] for r in per_run] == [
        {"DELIVERY_FAILURE": 1, "INTERFERENCE_UNMEASURED": 2},
        {"PHASE_A_LAG_NEAR_EPSILON": 1}, {}]
    assert block["runs"]["flags"] == {
        "valid_runs_flagged": 1,
        "by_code": {"DELIVERY_FAILURE": {"runs": 1, "occurrences": 1},
                    "INTERFERENCE_UNMEASURED": {"runs": 1, "occurrences": 2}}}


@pytest.mark.parametrize("level", ["L1", "L3"])
def test_override_10s_labels_hold_at_l1_and_l3(level):
    legit = agg.cell_block("vdf", 2, known_answer_runs(), level=level)["legit"]
    assert legit["cohorts"]["default"]["outcomes"]["label"] == CHALLENGED_COST
    assert legit["cohorts"]["quiet"]["end_to_end"]["label"] == SERVICE_AVAILABILITY


@pytest.mark.parametrize("level", ["L0", None])
def test_override_10s_labels_are_for_l1_to_l3_only(level):
    block = agg.cell_block("vdf", 2, known_answer_runs(), level=level)
    for cohort in ("default", "quiet"):
        c = block["legit"]["cohorts"][cohort]
        assert "label" not in c["outcomes"] and "label" not in c["end_to_end"]
    assert ("t_level" in block) == (level is not None)


def test_a_cell_of_runs_without_a_t_level_has_no_attribution():
    runs = known_answer_runs()
    for r in runs:
        for e in ((r["values"] or {}).get("hosts") or {}).values():
            if e["role"] == "legit":
                e["lockout"] = None
    legit = agg.cell_block("vdf", 2, runs)["legit"]
    assert legit["outcomes"]["lockout"] is None
    assert legit["cohorts"]["default"]["outcomes"]["lockout"] is None


# --- run_values on real runs ------------------------------------------------------------------

def stale_run(tmp_path, *, level):
    """A VALID VDF run whose legit-1 lost three tokens (stale_epoch verdicts): one eval-bound (its
    eval, 16 s, outlived any token life, at most 15 s), one proof-bound (9 s of eval inside the
    life of more than 10 s) and one without a token bucket. Every other challenged row carries
    the bucket of its issue time. ``level``: the run manifest's t_level (None: a v10 run)."""
    n = tsv.LEGIT_N
    rows = ([tsv.row("vdf", "completed_granted", i=0)]
            + [tsv.row("vdf", "completed_redeemed", i=i) for i in range(1, n - 3)]
            + [tsv.row("vdf", "completed_denied", i=n - 3, eval_duration_s=16.0,
                       solve_wall_s=16.5),
               tsv.row("vdf", "completed_denied", i=n - 2, eval_duration_s=9.0,
                       solve_wall_s=9.5),
               tsv.row("vdf", "completed_denied", i=n - 1, eval_duration_s=9.0,
                       solve_wall_s=9.5)])
    extra = {"t_level": level, "c_client_s_per_squaring": "0.000004"} if level else None
    rel = tagg.build(tmp_path, "a", legit=rows, manifest=extra)
    rd = tmp_path / rel
    path = rd / "clients" / "legit-1.jsonl"
    written = [json.loads(line) for line in path.read_text().splitlines()]
    for r in written[:-1]:
        if r.get("handle_digest"):
            r["token_ts_bucket"] = int(r["issue_ts_wall"] // EPOCH_S)
    path.write_text("".join(json.dumps(r) + "\n" for r in written))
    stale = {r["handle_digest"] for r in written if r["outcome"] == "completed_denied"}

    def mark(verdicts):
        # the VDF server's row of a stale token: a rejection before the proof check
        # (detection_server.py, _STATELESS_VERIFICATION_OUTCOME's default)
        for v in verdicts:
            if v["handle_digest"] in stale:
                v.update(reason="stale_epoch", verification="not_run",
                         failure_category="pre_verification")
    tsv.edit_jsonl(rd / "phase_b_verdicts.jsonl", mark)
    return rel, written


def legit_values_of(tmp_path, rel):
    run_dir = str(tmp_path / rel)
    out = tsv.vsr.validate(run_dir, "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    m = tsv.vsr.read_manifest(str(tmp_path / rel / "run_manifest.txt"))
    return agg.run_values(run_dir, m, out, "vdf")["hosts"]["legit-1"]


def test_run_values_attributes_every_lost_legit_token_of_a_leveled_run(tmp_path):
    rel, rows = stale_run(tmp_path, level="L2")
    host = legit_values_of(tmp_path, rel)
    lives = [(r["token_ts_bucket"] + 3) * EPOCH_S - r["issue_ts_wall"] for r in rows
             if r.get("token_ts_bucket") is not None]
    assert len(lives) == 8 and all(10 < x <= 15 for x in lives)
    assert host["lockout"] == {"attempts": 9, "redeemed": 6, "lost_token": 3,
                               "by_kind": {"eval_bound": 1, "proof_bound": 1,
                                           "unattributed": 1},
                               "by_source": {"measured": 2},
                               "remaining_life_s": pytest.approx(lives)}
    record = tagg.hosts_of(tmp_path, rel)["legit-1"]["client"]
    assert host["outcomes"] == {key: record[key]
                                for key in ("granted", "redeemed", "denied", "unserved")}
    assert host["invalid_verdicts_by_reason"] == {"stale_epoch": 3}
    assert host["end_to_end"] == {
        "challenged": [r["total_duration_s"] for r in rows if r["outcome"] == "completed_redeemed"],
        "granted": [rows[0]["total_duration_s"]]}


def test_a_run_without_a_t_level_gets_strata_and_outcomes_but_no_attribution(tmp_path):
    """Owner condition 1 (B1/C2): a v10 run aggregates the same with or without the new row
    fields, so its lost tokens are not attributed, whatever its rows carry."""
    rel, _rows = stale_run(tmp_path, level=None)
    host = legit_values_of(tmp_path, rel)
    assert host["lockout"] is None
    assert host["outcomes"]["denied"] == 3
    assert sorted(host["end_to_end"]["challenged"] + host["end_to_end"]["granted"]) == \
        sorted(host["latency"]["total_duration_s"])


# --- the schema --------------------------------------------------------------------------------

def test_the_aggregate_schema_is_version_2_and_its_methods_name_every_change(tmp_path):
    out = tagg.aggregate(tmp_path, [("vdf", 1, 1, tagg.build(tmp_path, "a"))])
    assert out["schema"] == agg.SCHEMA == "seed-campaign-aggregate/2"
    methods = out["methods"]
    assert {"t_level", "legit_end_to_end", "legit_outcomes", "flags"} <= set(methods)
    assert methods["bootstrap"]["status"].startswith("descriptive")
    assert "own arm" in methods["reduction_factor"]


# --- v10 aggregation unchanged ------------------------------------------------------------------

def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def pre_b2_aggregator(tmp_path, monkeypatch):
    """The aggregator and the RF tool of PRE_B2, loaded beside the current ones. The old
    aggregator imports reduction_factor by name and finds runs_index.py next to its own file."""
    old = tmp_path / "pre_b2"
    old.mkdir()
    for name in ("reduction_factor", "aggregate_campaign"):
        blob = subprocess.run(["git", "-C", str(PROJECT_ROOT), "show",
                               f"{PRE_B2}:experiments/seed/validation/{name}.py"],
                              check=True, capture_output=True, text=True).stdout
        (old / f"{name}.py").write_text(blob)
    saved_path, saved_rf = list(sys.path), sys.modules["reduction_factor"]
    try:
        sys.modules["reduction_factor"] = _load(old / "reduction_factor.py",
                                                "pre_b2_reduction_factor")
        module = _load(old / "aggregate_campaign.py", "pre_b2_aggregate_campaign")
    finally:
        sys.modules["reduction_factor"] = saved_rf
        sys.path[:] = saved_path
    monkeypatch.setattr(module, "RUNS_INDEX", agg.RUNS_INDEX)
    monkeypatch.setattr(module, "REPO_ROOT", str(tmp_path))
    monkeypatch.setattr(module, "BOOTSTRAP_REPLICATES", 200)
    return module


def v10_campaign(tmp_path):
    """Two VDF pairs at k = 1, a VDF run at k = 2 with a denied legit request, a VOID run and a
    run of each PoW arm, every one rendered under the v10 manifest."""
    n = tsv.ATTACKER_N
    entries = []
    for idx, (off_s, def_s) in enumerate(((4.0, 400.0), (8.0, 200.0)), 1):
        off = tagg.build(tmp_path, f"off{idx}", run_idx=idx, defense="off", attackers={
            "attacker-1-w1": tagg._timed("completed_granted", 100.0, off_s / n)})
        defended = tagg.build(tmp_path, f"vdf{idx}", run_idx=idx, attackers={
            "attacker-1-w1": tagg._timed("completed_redeemed", 100.0, def_s / n)})
        entries += [("vdf-defense-off", 1, idx, off), ("vdf", 1, idx, defended)]
    legit = tagg.legit_rows("vdf", ["completed_granted"] + ["completed_redeemed"]
                            * (tsv.LEGIT_N - 2) + ["completed_denied"])
    entries.append(("vdf", 2, 1, tagg.build(tmp_path, "vdf-k2", k=2, legit=legit)))
    entries.append(("vdf", 1, 3, tagg.build(tmp_path, "void", run_idx=3,
                                            manifest={"base_t": "6000"})))
    entries.append(("hashcash", 1, 1, tagg.build(tmp_path, "hc", "hashcash")))
    entries.append(("equix", 1, 1, tagg.build(tmp_path, "eq", "equix")))
    return entries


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


# B2's deliberate changes of a v10 aggregate: the schema, the RF's method text, and no RF of the
# PoW arms against the VDF baseline (D3 (a))
DELIBERATE = {("schema",), ("methods", "reduction_factor")}
CROSS_ARM = {("reduction_factor", "hashcash"), ("reduction_factor", "equix")}


def test_v10_aggregation_is_unchanged_but_for_the_schema_and_the_cross_arm_rf(tmp_path,
                                                                             monkeypatch):
    path = tagg.index(tmp_path, v10_campaign(tmp_path))
    now = datetime.datetime(2026, 10, 26, 12, 0, tzinfo=datetime.timezone.utc)
    old, _ = pre_b2_aggregator(tmp_path, monkeypatch).aggregate([path], "campaign", now)
    new, _ = agg.aggregate([path], "campaign", now)
    changed = []
    for where, value in leaves(old):
        if where in DELIBERATE or where[:2] in CROSS_ARM:
            continue
        try:
            same = value_at(new, where) == value
        except (KeyError, IndexError, TypeError):
            same = False
        if not same:
            changed.append(where)
    assert changed == []
    assert (old["schema"], new["schema"]) == ("seed-campaign-aggregate/1",
                                              "seed-campaign-aggregate/2")
    assert {"hashcash", "equix"} <= set(old["reduction_factor"])   # the fixture shows the change
    assert set(new["reduction_factor"]) == {"vdf"}
    assert sorted(new["cells"]) == sorted(old["cells"])
