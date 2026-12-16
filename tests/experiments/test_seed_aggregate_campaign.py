"""experiments/seed/validation/aggregate_campaign.py: the campaign aggregator
(docs/plan_multihost.md N1, N2, §15.4, U8, N8, N10; C7a, owner decisions of 2026-10-15 on its
items 1-9).

Synthetic run directories built by the validator's fixture (test_seed_validator.make_run) and
runs.json indexes, all under tmp_path; the aggregator reads run directories relative to its
REPO_ROOT, set here to tmp_path. Whole-run tests resample 200 times to stay quick; the
bootstrap itself is tested at the module's B = 10 000 against an independent implementation.
"""

import copy
import json
import math
import pathlib
import random
import statistics
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(SEED_DIR / "validation"))
sys.path.insert(0, str(HERE))

import aggregate_campaign as agg  # noqa: E402
import reduction_factor as rf  # noqa: E402
import test_seed_validator as tsv  # noqa: E402

# make_run points the validator at its scratch calibration set: restore its defaults
_restore_validator_paths = tsv._restore_validator_paths
DEFAULT_REPLICATES = agg.BOOTSTRAP_REPLICATES       # the module's own, before any patch
EXPERIMENT = "seed-comparison"


@pytest.fixture(autouse=True)
def _quick(monkeypatch, tmp_path):
    monkeypatch.setattr(agg, "BOOTSTRAP_REPLICATES", 200)
    monkeypatch.setattr(agg, "REPO_ROOT", str(tmp_path))


def build(tmp_path, name, arm="vdf", k=1, run_idx=1, **kw):
    """A run directory (make_run) under tmp_path/<name>; its tmp_path-relative path."""
    base = tmp_path / name
    base.mkdir()
    return tsv.make_run(base, arm, k=k, run_idx=run_idx, **kw).relative_to(tmp_path).as_posix()


def index(tmp_path, entries, experiment=EXPERIMENT, name="runs.json"):
    """A runs.json of (arm, k, run_idx, run_dir) entries."""
    path = tmp_path / name
    path.write_text(json.dumps({"schema": "seed-comparison-runs/2", "experiment": experiment,
                                "runs": [{"arm": arm, "k": k, "run_idx": idx,
                                          "run_name": rel.split("/")[-1], "run_dir": rel,
                                          "added_utc": "2026-10-15T00:00:00Z"}
                                         for arm, k, idx, rel in entries]}))
    return str(path)


def aggregate(tmp_path, entries, profile="campaign"):
    result, _experiments = agg.aggregate([index(tmp_path, entries)], profile)
    return result


def refused(tmp_path, entries, profile="campaign"):
    with pytest.raises(agg.AggregateError) as info:
        aggregate(tmp_path, entries, profile)
    return info.value


def hosts_of(tmp_path, rel):
    """The validator's host records of one run, keyed by host."""
    out = tsv.vsr.validate(str(tmp_path / rel), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    return {h["host"]: h for h in out["report"]["hosts"]}


def legit_rows(arm, outcomes):
    return [tsv.row(arm, o, i=i) for i, o in enumerate(outcomes)]


def pow_rows(arm, solver, ttf, n=None):
    """Redeemed PoW attacker rows whose first-solution time is ``ttf``."""
    bm = tsv.challenged_fields(arm, solver)["backend_metrics"]
    return [tsv.row(arm, "completed_redeemed", i=i,
                    backend_metrics=dict(bm, time_to_first_solution_s=ttf))
            for i in range(tsv.ATTACKER_N if n is None else n)]


def keys_of(tree):
    """Every dict key in a JSON tree."""
    if isinstance(tree, dict):
        return set(tree) | {k for v in tree.values() for k in keys_of(v)}
    if isinstance(tree, list):
        return {k for v in tree for k in keys_of(v)}
    return set()


# --- the statistics ---------------------------------------------------------------------------

def test_the_bootstrap_is_the_percentile_interval_of_10000_replicates_with_seed_0():
    """Owner (C7a item 1): the percentile interval, B = 10 000, seed 0. An independent
    implementation of that definition gives the same interval, whatever the input order."""
    assert (DEFAULT_REPLICATES, agg.BOOTSTRAP_SEED, agg.CONFIDENCE) == (10_000, 0, 0.95)
    gen = random.Random(7)
    data = [gen.uniform(0.01, 0.09) for _ in range(31)]
    rng = random.Random(0)
    xs = sorted(data)
    reps = sorted(statistics.median(rng.choices(xs, k=len(xs))) for _ in range(10_000))
    want = [reps[math.ceil(0.025 * 10_000) - 1], reps[math.ceil(0.975 * 10_000) - 1]]
    got = agg.bootstrap_ci(statistics.median, [data], replicates=10_000)
    assert got == want
    shuffled = data[:]
    random.Random(3).shuffle(shuffled)
    assert agg.bootstrap_ci(statistics.median, [shuffled], replicates=10_000) == want
    assert agg.bootstrap_ci(statistics.median, [[]]) is None


def test_the_bootstrap_bounds_are_the_ranks_250_and_9750_of_10000():
    """AGG-5 (owner, 2026-10-18): the nearest-rank 2.5 % and 97.5 % of B = 10 000 replicates
    are ranks 250 and 9 750 (C7a, CI-1), in exact arithmetic. A statistic without ties (the
    mean of distinct values) tells rank 250 from 251, which 1.0 - 0.95 in floating point gave
    (the median above has ties there)."""
    gen = random.Random(11)
    data = [gen.uniform(0.01, 0.09) for _ in range(40)]
    rng = random.Random(0)
    xs = sorted(data)
    reps = sorted(statistics.fmean(rng.choices(xs, k=len(xs))) for _ in range(10_000))
    assert reps[249] != reps[250]
    assert agg.bootstrap_ci(statistics.fmean, [data], replicates=10_000) == \
        [reps[249], reps[9749]]


def test_a_ratio_interval_resamples_the_two_samples_independently():
    """C7a item 2: per replicate the first sample, then the second, from one generator."""
    a = [0.04 + i / 1000 for i in range(15)]
    b = [0.02 + i / 2000 for i in range(9)]
    rng = random.Random(0)
    xa, xb = sorted(a), sorted(b)
    reps = sorted(statistics.median(rng.choices(xa, k=len(xa)))
                  / statistics.median(rng.choices(xb, k=len(xb))) for _ in range(500))
    want = [reps[math.ceil(0.025 * 500) - 1], reps[math.ceil(0.975 * 500) - 1]]
    assert agg.bootstrap_ci(agg.median_ratio, [a, b], replicates=500) == want


def test_quantiles_are_nearest_rank():
    """C7a item 3: q1, q3 and p95 are nearest-rank, as C4's p95."""
    s = agg.describe(list(range(10, 0, -1)), ci=False)
    assert (s["n"], s["median"], s["mean"]) == (10, 5.5, 5.5)
    assert (s["q1"], s["q3"], s["iqr"], s["p95"]) == (3, 8, 5, 10)
    assert s["median_ci95"] is None
    assert agg.describe([float("nan"), None, 2.0], ci=False)["n"] == 1


@pytest.mark.parametrize("events,trials,lo,hi", [
    (0, 10, 0.0, 0.308497), (1, 10, 0.002529, 0.445016), (5, 10, 0.187086, 0.812914),
    (10, 10, 0.691503, 1.0), (1, 2, 0.012579, 0.987421)])
def test_clopper_pearson_matches_the_exact_binomial_interval(events, trials, lo, hi):
    assert agg.clopper_pearson(events, trials) == pytest.approx([lo, hi], abs=1e-6)


def test_every_rate_has_the_zero_event_bound_only_at_zero_and_a_clopper_pearson_interval():
    """§15.4 and C7a item 8: 1 - 0.05^(1/n) for 0 events (n = 10: 0.259), None otherwise; the
    Clopper-Pearson interval for every proportion, None for a ratio above 1 or no trials."""
    zero = agg.rate(0, 10)
    assert zero["rate"] == 0.0
    assert zero["zero_event_upper_95"] == pytest.approx(1 - 0.05 ** 0.1)
    assert zero["zero_event_upper_95"] == pytest.approx(0.2589, abs=1e-4)
    assert zero["clopper_pearson_95"] == pytest.approx([0.0, 0.308497], abs=1e-6)
    one = agg.rate(1, 10)
    assert one["zero_event_upper_95"] is None and one["clopper_pearson_95"] is not None
    assert agg.rate(12, 10)["clopper_pearson_95"] is None
    empty = agg.rate(0, 0)
    assert empty["rate"] is None and empty["zero_event_upper_95"] is None
    assert empty["clopper_pearson_95"] is None


# --- the cell formulas on hand-made run values -------------------------------------------------

def mismatches(missed=0, crossed=0):
    """VAL-04: a host-run's replay mismatches by direction, as run_values carries them."""
    return {"predicted_not_observed": missed, "observed_not_predicted": crossed}


def attacker_values(cls, predicted, observed, fn, requests, successes, span, processes=1,
                    ttf=()):
    return {"role": "attacker", "class": cls, "predicted_challenges": predicted,
            "observed_challenges": observed, "false_negatives": fn,
            "throughput": {"requests": requests, "successes": successes, "span_s": span,
                           "processes": processes},
            "latency": {"time_to_first_solution_s": list(ttf)},
            "replay_mismatches": mismatches(missed=fn), "invalid_verdicts_by_reason": {}}


def legit_values(cohort, requests, fpr_b, challenged, cross, e2e=(), before=(), during=(),
                 phase_a=None):
    """``phase_a``: the requests the server saw (VALH-8), by default every one sent."""
    return {"role": "legit", "class": "DEGRADED" if fpr_b else "COMPLETED", "cohort": cohort,
            "requests": requests, "phase_a": requests if phase_a is None else phase_a,
            "fpr_b_events": fpr_b, "challenged": challenged,
            "cross_events": cross, "latency": {"total_duration_s": list(e2e)},
            "before_attack": list(before), "during_attack": list(during),
            "replay_mismatches": mismatches(crossed=cross), "invalid_verdicts_by_reason": {}}


def synthetic_run(name, hosts, status="RUN_VALID", reasons=()):
    attackers = [h for h in hosts.values() if h["role"] == "attacker"]
    spans = [h["throughput"]["span_s"] for h in attackers]
    values = None if status != "RUN_VALID" else {
        "attacker_throughput": {
            "requests": sum(h["throughput"]["requests"] for h in attackers),
            "successes": sum(h["throughput"]["successes"] for h in attackers),
            "span_s": max(spans), "processes": sum(h["throughput"]["processes"]
                                                    for h in attackers)},
        "phase_a_lag_max_s": 0.003, "hosts": hosts}
    return {"run_dir": name, "index": "runs.json", "run_name": name, "run_idx": 1,
            "status": status, "void_reasons": list(reasons), "values": values}


def test_the_cell_formulas_pool_events_and_trials_over_runs_and_hosts():
    """§15.4: detection over host-runs the replay predicts to be challenged; coverage and FNR
    over predicted challenges; FPR-B, FPR-A and FPR-A_cross per request and per host-run;
    throughput = sum of successes / sum of spans; per host and per cohort; VOID runs counted
    by reason and never pooled."""
    r1 = synthetic_run("r1", {
        "attacker-1": attacker_values("DETECTED", 399, 399, 0, 400, 390, 10.0, ttf=[0.1, 0.2]),
        "attacker-2": attacker_values("UNDETECTED", 10, 0, 10, 400, 400, 8.0, ttf=[0.3]),
        "legit-1": legit_values("default", 10, 1, 9, 0, e2e=[1.0, 2.0], before=[1.0],
                                during=[2.0]),
        "legit-2": legit_values("quiet", 10, 0, 0, 0, e2e=[1.5])})
    r2 = synthetic_run("r2", {
        "attacker-1": attacker_values("DETECTED", 399, 400, 1, 400, 395, 12.0, ttf=[0.4]),
        "attacker-2": attacker_values("DETECTED", 0, 1, 0, 400, 380, 9.0),
        "legit-1": legit_values("default", 10, 0, 9, 2, e2e=[3.0], before=[3.0], during=[4.0]),
        "legit-2": legit_values("quiet", 10, 0, 0, 0)})
    void = synthetic_run("r3", {}, status="RUN_VOID", reasons=["BASE_T", "GIT_DIRTY"])
    block = agg.cell_block("hashcash", 2, [r1, void, r2])
    assert block["runs"]["indexed"] == 3 and block["runs"]["valid"] == 2
    assert block["runs"]["void"] == 1
    assert block["runs"]["void_reasons"] == {"BASE_T": 1, "GIT_DIRTY": 1}
    a = block["attackers"]
    # attacker-2 of r2 was challenged without a prediction: beside the rate, never in it
    assert (a["detection"]["events"], a["detection"]["trials"]) == (2, 3)
    assert a["detection"]["detected_without_prediction"] == 1
    assert (a["detection"]["misses"]["events"], a["detection"]["misses"]["trials"]) == (1, 3)
    predicted = 399 + 10 + 399 + 0
    assert a["challenge_coverage"]["events"] == 399 + 0 + 400 + 1
    assert a["challenge_coverage"]["trials"] == predicted
    assert a["false_negative_rate"]["per_request"]["events"] == 11
    assert a["false_negative_rate"]["per_request"]["trials"] == predicted
    assert (a["false_negative_rate"]["per_host_run"]["events"],
            a["false_negative_rate"]["per_host_run"]["trials"]) == (2, 4)
    tp = a["throughput"]                # the runs' spans (VAL's), not the hosts'
    assert (tp["requests"], tp["successes"], tp["span_s"]) == (1600, 1565, 10.0 + 12.0)
    assert tp["successes_per_s"] == pytest.approx(1565 / 22.0)
    assert tp["successes_per_request"] == pytest.approx(1565 / 1600)
    assert tp["successes_per_s_per_process"] == pytest.approx(1565 / (10.0 * 2 + 12.0 * 2))
    assert a["latency"]["time_to_first_solution_s"]["n"] == 4
    assert a["latency"]["time_to_first_solution_s"]["median_ci95"] is not None
    host1 = a["hosts"]["attacker-1"]
    assert host1["throughput"]["successes_per_s"] == pytest.approx((390 + 395) / 22.0)
    assert host1["latency"]["time_to_first_solution_s"]["median_ci95"] is None
    # N8: the pooled counts are the sums over the host blocks
    for key in ("challenge_coverage",):
        assert a[key]["events"] == sum(h[key]["events"] for h in a["hosts"].values())
    legit = block["legit"]
    assert legit["fpr_b"]["per_request"]["events"] == 1
    assert legit["fpr_b"]["per_request"]["trials"] == 40
    assert legit["fpr_b"]["per_host_run"]["events"] == 1
    assert legit["fpr_b"]["per_host_run"]["trials"] == 4
    assert legit["fpr_a"]["per_request"]["events"] == 18
    assert legit["fpr_a_cross"]["per_request"]["events"] == 2
    assert legit["fpr_a_cross"]["per_host_run"]["events"] == 1
    assert legit["fpr_b"]["per_request"]["zero_event_upper_95"] is None
    assert legit["fpr_a_cross"]["per_request"]["clopper_pearson_95"] == pytest.approx(
        agg.clopper_pearson(2, 40))
    # VAL-04: the mismatches by direction, pooled; O4(a) fails on legit-1's two
    assert a["replay_mismatches"] == mismatches(missed=11)
    assert legit["replay_mismatches"] == mismatches(crossed=2)
    assert (legit["o4a"]["mismatches"], legit["o4a"]["result"]) == (2, "FAIL")
    assert legit["cohorts"]["quiet"]["o4a"]["result"] == "PASS"
    o4 = legit["end_to_end_during_over_before"]
    assert o4["ratio_of_medians"] == pytest.approx(statistics.median([2.0, 4.0])
                                                   / statistics.median([1.0, 3.0]))
    assert o4["ratio_ci95"] is not None
    assert set(legit["cohorts"]) == {"default", "quiet"}
    assert legit["cohorts"]["quiet"]["fpr_a"]["per_request"]["events"] == 0
    assert legit["cohorts"]["quiet"]["fpr_a"]["per_request"]["zero_event_upper_95"] == \
        pytest.approx(1 - 0.05 ** (1 / 20))
    assert legit["hosts"]["legit-1"]["fpr_a_cross"]["per_request"]["events"] == 2
    # every run's own values are in the output, the VOID one without values
    per_run = block["runs"]["per_run"]
    assert [r["run_dir"] for r in per_run] == ["r1", "r3", "r2"]
    assert per_run[1]["values"] is None and per_run[0]["values"] == r1["values"]


def test_a_defense_off_cell_reports_its_throughput_only():
    run = synthetic_run("off", {"attacker-1": attacker_values("DEFENSE_OFF", 399, 0, 0, 400,
                                                              400, 4.0)})
    block = agg.cell_block("vdf-defense-off", 1, [run])
    assert set(block) == {"arm", "k", "runs", "attackers", "note"}
    assert block["attackers"]["throughput"]["successes_per_s"] == 100.0


def test_fpr_a_and_fpr_a_cross_divide_by_the_legit_requests_the_server_saw():
    """VALH-8 (owner, 2026-10-18; plan §15.4): FPR-A = challenged Phase A requests / the legit
    Phase A requests the server saw, FPR-A_cross over the same; FPR-B stays over the requests
    sent. The requests sent, seen by the server and never seen are reported apart."""
    run = synthetic_run("r1", {
        "attacker-1": attacker_values("DETECTED", 399, 399, 0, 400, 390, 10.0),
        "legit-1": legit_values("default", 10, 2, 3, 1, phase_a=8),
        "legit-2": legit_values("default", 10, 0, 0, 0)})
    legit = agg.cell_block("hashcash", 1, [run])["legit"]
    assert (legit["requests_sent"], legit["requests_seen_by_server"],
            legit["requests_never_seen"]) == (20, 18, 2)
    for name, events in (("fpr_a", 3), ("fpr_a_cross", 1)):
        got = legit[name]["per_request"]
        assert (got["events"], got["trials"]) == (events, 18)
        assert got["clopper_pearson_95"] == pytest.approx(agg.clopper_pearson(events, 18))
    assert (legit["fpr_b"]["per_request"]["events"], legit["fpr_b"]["per_request"]["trials"]) \
        == (2, 20)
    host = legit["hosts"]["legit-1"]
    assert (host["requests_never_seen"], host["fpr_a"]["per_request"]["trials"]) == (2, 8)


# --- whole runs ---------------------------------------------------------------------------------

def test_two_valid_runs_are_validated_again_and_pooled_from_their_host_records(tmp_path):
    """U8: the aggregate of two VALID runs of one cell equals the sums over the validator's
    host records, and the latency median is the pooled rows'."""
    r1 = build(tmp_path, "a", run_idx=1)
    r2 = build(tmp_path, "b", run_idx=2, legit=legit_rows("vdf", ["completed_granted"]
                                                         + ["completed_redeemed"] * 8
                                                         + ["completed_denied"]))
    out = aggregate(tmp_path, [("vdf", 1, 1, r1), ("vdf", 1, 2, r2)])
    assert out["schema"] == "seed-campaign-aggregate/2" and out["profile"] == "campaign"
    cell = out["cells"]["vdf/k=1"]
    assert (cell["runs"]["indexed"], cell["runs"]["valid"], cell["runs"]["void"]) == (2, 2, 0)
    records = [hosts_of(tmp_path, r1), hosts_of(tmp_path, r2)]
    legit = [h["legit-1"] for h in records]
    attackers = [h["attacker-1"] for h in records]
    assert cell["legit"]["fpr_b"]["per_request"]["events"] == \
        sum(h["false_positive"]["events"] for h in legit) == 1
    assert cell["legit"]["fpr_b"]["per_request"]["trials"] == 20
    assert cell["legit"]["fpr_a"]["per_request"]["events"] == \
        sum(h["client"]["challenged"] for h in legit)
    assert cell["attackers"]["challenge_coverage"]["trials"] == \
        sum(h["replay"]["predicted_challenges"] for h in attackers)
    assert cell["attackers"]["detection"]["events"] == 2
    evals = [x for r in cell["runs"]["per_run"]
             for x in r["values"]["hosts"]["attacker-1"]["latency"]["eval_duration_s"]]
    assert len(evals) == 2 * tsv.ATTACKER_N
    assert cell["attackers"]["latency"]["eval_duration_s"]["median"] == statistics.median(evals)
    assert out["methods"]["bootstrap"]["interval"] == "percentile"
    assert (out["methods"]["bootstrap"]["replicates"], out["methods"]["bootstrap"]["seed"]) == \
        (200, 0)
    # D5: the scratch checkouts' commit (equal files, equal commits), which both runs record
    heads = {dict(line.split("=", 1) for line in (tmp_path / r / "run_manifest.txt")
                  .read_text().splitlines() if "=" in line)["git_head"] for r in (r1, r2)}
    assert heads == {out["provenance"]["git_head"]} and len(out["provenance"]["git_head"]) == 40
    # D5 part 3: and the foundation commit their checkout's anchor names
    foundations = {dict(line.split("=", 1) for line in (tmp_path / r / "run_manifest.txt")
                        .read_text().splitlines() if "=" in line)["foundation_commit"]
                   for r in (r1, r2)}
    assert foundations == {out["provenance"]["foundation_commit"]}
    assert len(out["provenance"]["foundation_commit"]) == 40


def test_a_void_run_is_counted_by_its_reasons_and_never_pooled(tmp_path):
    good = build(tmp_path, "a")
    bad = build(tmp_path, "b", run_idx=2, manifest={"base_t": "6000"})
    cell = aggregate(tmp_path, [("vdf", 1, 1, good), ("vdf", 1, 2, bad)])["cells"]["vdf/k=1"]
    assert (cell["runs"]["valid"], cell["runs"]["void"]) == (1, 1)
    assert cell["runs"]["void_reasons"]["BASE_T"] == 1
    assert cell["legit"]["fpr_b"]["per_request"]["trials"] == tsv.LEGIT_N
    assert [r["values"] is None for r in cell["runs"]["per_run"]] == [False, True]


def test_a_run_without_a_manifest_is_only_counted_void(tmp_path):
    good = build(tmp_path, "a")
    (tmp_path / "empty" / "run").mkdir(parents=True)
    cell = aggregate(tmp_path, [("vdf", 1, 1, good), ("vdf", 1, 2, "empty/run")])["cells"][
        "vdf/k=1"]
    assert cell["runs"]["void_reasons"] == {"MANIFEST_MISSING": 1}
    assert cell["runs"]["valid"] == 1


@pytest.mark.parametrize("key,value", [
    ("git_head", "b" * 40), ("host_fingerprint", "c" * 64), ("cpu_map_sha256", "d" * 64),
    ("topology_sha256", "e" * 64), ("calcheck_run_dir", "experiments/results/misc/other"),
    ("campaign_manifest_sha256", "f" * 64), ("results_class", "misc"),
    ("foundation_commit", "9" * 40)])
def test_mixed_provenance_is_refused_even_through_a_void_run(tmp_path, key, value):
    """Plan N1 and C7a item 7: every run with a readable manifest, VOID ones included."""
    good = build(tmp_path, "a")
    other = build(tmp_path, "b", run_idx=2, manifest={key: value})
    err = refused(tmp_path, [("vdf", 1, 1, good), ("vdf", 1, 2, other)])
    assert err.code == "AGGREGATE_MIXED_PROVENANCE" and key in str(err)


@pytest.mark.parametrize("arm,k", [("vdf", 2), ("hashcash", 1), ("vdf-defense-off", 1)])
def test_an_index_entry_whose_arm_or_k_is_not_the_runs_is_refused(tmp_path, arm, k):
    """C7a item 7: the index's arm and k must be the run manifest's."""
    run = build(tmp_path, "a")
    err = refused(tmp_path, [(arm, k, 1, run)])
    assert err.code == "AGGREGATE_INDEX_MISMATCH"


def test_the_campaign_profile_refuses_a_run_that_is_not_campaign_data(tmp_path):
    run = build(tmp_path, "a", manifest={"virtualized_host_opt_in": "True"})
    assert refused(tmp_path, [("vdf", 1, 1, run)]).code == "AGGREGATE_RUN_INELIGIBLE"
    cell = aggregate(tmp_path, [("vdf", 1, 1, run)], profile="smoke")["cells"]["vdf/k=1"]
    assert cell["runs"]["valid"] == 0       # validated as smoke data it is VOID, not refused


def test_a_run_whose_pooled_counts_are_not_its_host_sums_is_refused(tmp_path, monkeypatch):
    """N8: the aggregator refuses a result whose pooled block is not the host sums."""
    run = build(tmp_path, "a")
    real = agg.validate_run

    def tampered(run_dir, profile):
        out = copy.deepcopy(real(run_dir, profile))
        out["report"]["security_outcome"]["fpr_b_events"] += 1
        return out
    monkeypatch.setattr(agg, "validate_run", tampered)
    err = refused(tmp_path, [("vdf", 1, 1, run)])
    assert err.code == "AGGREGATE_MISMATCH" and "fpr_b_events" in str(err)


@pytest.mark.parametrize("role,direction", tsv.MISMATCH_KINDS)
def test_a_valid_run_with_replay_mismatches_of_either_role_is_pooled(tmp_path, role, direction):
    """F-VALH1 (readiness audit 2026-10-16): a replay mismatch is reported, never VOID, so its
    VALID run is pooled and N8's sums hold. The cell's false negatives are the attacker hosts'
    unchallenged predictions only, its FPR-A_cross events the legit hosts' unpredicted
    challenges only. Before the fix a legit host's unchallenged prediction, or an attacker's
    unpredicted challenge, refused the whole aggregate (AGGREGATE_MISMATCH)."""
    base = tmp_path / "a"
    base.mkdir()
    run = tsv.mismatch_run(base, role, direction).relative_to(tmp_path).as_posix()
    hosts = hosts_of(tmp_path, run)
    cell = aggregate(tmp_path, [("vdf", 1, 1, run)])["cells"]["vdf/k=1"]
    assert cell["runs"]["valid"] == 1
    fn = cell["attackers"]["false_negative_rate"]["per_request"]["events"]
    cross = cell["legit"]["fpr_a_cross"]["per_request"]["events"]
    assert fn == sum(h.get("false_negatives", 0) for h in hosts.values()
                     if h["role"] == "attacker")
    assert cross == sum(h["cross_penalised"]["events"] for h in hosts.values()
                        if h["role"] == "legit")
    assert (fn > 0, cross > 0) == ((role, direction) == ("attacker", "predicted_not_observed"),
                                   (role, direction) == ("legit", "observed_not_predicted"))


@pytest.mark.parametrize("role,direction", tsv.MISMATCH_KINDS)
def test_the_aggregate_carries_every_replay_mismatch_and_evaluates_o4a(tmp_path, role,
                                                                       direction):
    """VAL-04 (owner, 2026-10-19): every cell carries its VALID runs' replay mismatches by
    role and direction, per run (the validator's security_outcome.replay.by_role), per host
    and pooled (N8 checks the sums), and evaluates O4(a) on the legit ones in either
    direction: mismatch > 0 -> FAIL (plan §7). Before, only the legit observed-not-predicted
    direction reached the aggregate, as FPR-A_cross."""
    base = tmp_path / "a"
    base.mkdir()
    run = tsv.mismatch_run(base, role, direction).relative_to(tmp_path).as_posix()
    out = tsv.vsr.validate(str(tmp_path / run), "attack")
    by_role = out["report"]["security_outcome"]["replay"]["by_role"]
    cell = aggregate(tmp_path, [("vdf", 1, 1, run)])["cells"]["vdf/k=1"]
    assert cell["runs"]["per_run"][0]["values"]["replay_mismatches"] == by_role
    assert cell["attackers"]["replay_mismatches"] == by_role["attacker"]
    assert cell["legit"]["replay_mismatches"] == by_role["legit"]
    o4a = cell["legit"]["o4a"]
    assert o4a["mismatches"] == sum(by_role["legit"].values())
    assert o4a["result"] == ("FAIL" if role == "legit" else "PASS")
    if role == "legit":
        assert cell["legit"]["hosts"]["legit-1"]["o4a"]["result"] == "FAIL"


def test_the_cell_reports_the_largest_phase_a_lag_of_its_valid_runs(tmp_path):
    """VAL-08 (owner, 2026-10-19): every run's largest Phase A end-minus-accept, the
    validator's, and per cell the largest over its VALID runs and the VALID runs flagged above
    epsilon/2, the values the server runbook's Step 10 reviews at configuration 1."""
    calm, flagged, void = (build(tmp_path, name, run_idx=i)
                           for i, name in enumerate(("calm", "flagged", "void"), 1))
    tsv.set_lag(tmp_path / flagged, tsv.IPS["attacker-1"], 0.03)
    tsv.set_lag(tmp_path / void, tsv.IPS["legit-1"], 0.07)
    cell = aggregate(tmp_path, [("vdf", 1, 1, calm), ("vdf", 1, 2, flagged),
                                ("vdf", 1, 3, void)])["cells"]["vdf/k=1"]
    assert cell["runs"]["void_reasons"] == {"PHASE_A_LAG_ABOVE_EPSILON": 1}
    per_run = {r["run_idx"]: r["values"] for r in cell["runs"]["per_run"]}
    assert per_run[1]["phase_a_lag_max_s"] == pytest.approx(0.003, abs=1e-6)
    assert per_run[2]["phase_a_lag_max_s"] == pytest.approx(0.03, abs=1e-6)
    assert per_run[3] is None
    lag = cell["runs"]["phase_a_lag"]
    assert lag["max_s"] == pytest.approx(0.03, abs=1e-6)
    assert (lag["runs_above_half_epsilon"], lag["epsilon_s"]) == (1, 0.05)


def test_infrastructure_rejections_are_counted_beside_fpr_b(tmp_path):
    """CRYPTO-1 (owner, 2026-10-19): a legit client solves honestly, so every invalid verdict
    of a legit request is a server-side (infrastructure) rejection, such as Equi-X's
    native_unavailable when the verify pool lends no context in time. It stays an FPR-B event
    and is counted per cell, host and cohort by reason beside FPR-B; the attackers' invalid
    verdicts are counted per cell too. Before, the reason stayed in validation.json only."""
    n = tsv.LEGIT_N
    rel = build(tmp_path, "a", "equix", legit=legit_rows(
        "equix", ["completed_granted"] + ["completed_redeemed"] * (n - 2)
        + ["completed_denied"]))

    def unavailable(rows):
        r = next(r for r in rows if r["result"] == "invalid" and r["ip"] == tsv.IPS["legit-1"])
        r["reason"] = "native_unavailable"
    tsv.edit_jsonl(tmp_path / rel / "phase_b_verdicts.jsonl", unavailable)
    assert hosts_of(tmp_path, rel)["legit-1"]["server"]["verdicts"]["invalid_by_reason"] == \
        {"native_unavailable": 1}
    cell = aggregate(tmp_path, [("equix", 1, 1, rel)])["cells"]["equix/k=1"]
    legit = cell["legit"]
    assert legit["fpr_b"]["per_request"]["events"] == 1
    assert legit["infrastructure_rejections"] == {"count": 1,
                                                  "by_reason": {"native_unavailable": 1}}
    assert legit["hosts"]["legit-1"]["infrastructure_rejections"]["count"] == 1
    assert legit["cohorts"]["default"]["infrastructure_rejections"]["count"] == 1
    assert cell["attackers"]["invalid_verdicts"] == {"count": 0, "by_reason": {}}
    values = cell["runs"]["per_run"][0]["values"]["hosts"]["legit-1"]
    assert values["invalid_verdicts_by_reason"] == {"native_unavailable": 1}


audit_pilot_run = tsv.audit_pilot_run


def test_the_audit_pilot_run_with_a_flipped_legit_decision_keeps_its_host_sums(
        audit_pilot_run):
    """F-VALH1 on the audit's real pilot run (its m_replay_flip): with legit-1's first challenge
    recorded as unchallenged, the run's pooled counts are still the sums over its host records,
    so N8 accepts its values. The run is VOID on the laptop's calibration binding, so
    aggregate() would not pool it: check_pooled is called on its values directly. Before the
    fix: refused, security_outcome.false_negatives 1 against 0 over its hosts."""
    rd = audit_pilot_run
    tsv.flip_first_challenge(rd, "legit-1")
    out = tsv.validate_pilot(rd)
    m = tsv.vsr.read_manifest(str(rd / "run_manifest.txt"))
    agg.check_pooled(str(rd), out, agg.run_values(str(rd), m, out, "vdf"))


def test_pow_scaling_is_s_and_e_with_an_interval_and_the_drain_is_derived(tmp_path):
    """§15.4 and C7a items 2, 6: S(k) = median T(1) / median T(k) of the first-solution time,
    E(k) = S(k)/k, the mean ratio beside it; the drain = solve_wall_s - the first-solution
    time of a redeemed row."""
    one = build(tmp_path, "a", "hashcash", k=1,
                attackers={"attacker-1-w1": pow_rows("hashcash", 1, 0.04)})
    two = build(tmp_path, "b", "hashcash", k=2,
                attackers={"attacker-1-w1": pow_rows("hashcash", 2, 0.02)})
    out = aggregate(tmp_path, [("hashcash", 1, 1, one), ("hashcash", 2, 1, two)])
    s = out["scaling"]["hashcash"]
    assert s["metric"] == "time_to_first_solution_s" and s["baseline_k"] == 1
    k2 = s["by_k"]["2"]
    assert k2["S"] == pytest.approx(2.0) and k2["E"] == pytest.approx(1.0)
    assert k2["S_mean_ratio"] == pytest.approx(2.0)
    assert k2["S_ci95"] == pytest.approx([2.0, 2.0])
    drain = out["cells"]["hashcash/k=2"]["attackers"]["latency"]["post_winner_drain_s"]
    assert drain["n"] == tsv.ATTACKER_N and drain["median"] == pytest.approx(0.05 - 0.02)


def test_vdf_has_a_latency_and_a_throughput_ratio_and_no_speedup_field(tmp_path):
    """N10 (O9): arm vdf reports per_instance_latency_ratio and throughput_ratio as two fields,
    and no speedup or efficiency key anywhere."""
    one = build(tmp_path, "a", k=1)
    two = build(tmp_path, "b", k=2)
    out = aggregate(tmp_path, [("vdf", 1, 1, one), ("vdf", 2, 1, two)])
    by_k = out["scaling"]["vdf"]["by_k"]
    assert set(by_k["2"]) == {"per_instance_latency_ratio", "throughput_ratio"}
    assert by_k["2"]["per_instance_latency_ratio"] == pytest.approx(1.0)
    x = {k: out["cells"][f"vdf/k={k}"]["attackers"]["throughput"]["successes_per_s"]
         for k in (1, 2)}
    assert by_k["2"]["throughput_ratio"] == pytest.approx(x[2] / x[1])
    vdf_keys = keys_of(out["scaling"]["vdf"]) | keys_of(out["cells"]["vdf/k=2"])
    assert not {key for key in vdf_keys
                if "speedup" in key.lower() or "efficiency" in key.lower()} | (
        vdf_keys & {"S", "E", "S_ci95", "S_mean_ratio"})


def _timed(outcome, start, step):
    n = tsv.ATTACKER_N
    return [tsv.row("vdf", outcome, i=i, issue_ts_wall=start + i * step,
                    terminal_ts_wall=start + i * step + step / 2) for i in range(n)]


def test_the_reduction_factor_pairs_runs_by_run_idx_and_reports_the_median(tmp_path):
    """C7a item 5: defense-off and defended runs of one k paired by run_idx; each pair's RF
    (reduction_factor.reduction_factor, with per-host throughputs) and the median."""
    n = tsv.ATTACKER_N
    entries = []
    for idx, (off_s, def_s) in enumerate(((4.0, 400.0), (8.0, 200.0)), 1):
        off = build(tmp_path, f"off{idx}", run_idx=idx, defense="off",
                    attackers={"attacker-1-w1": _timed("completed_granted", 100.0, off_s / n)})
        defended = build(tmp_path, f"def{idx}", run_idx=idx,
                         attackers={"attacker-1-w1": _timed("completed_redeemed", 100.0,
                                                            def_s / n)})
        entries += [("vdf-defense-off", 1, idx, off), ("vdf", 1, idx, defended)]
    lone = build(tmp_path, "def3", run_idx=3)
    entries.append(("vdf", 1, 3, lone))
    out = aggregate(tmp_path, entries)
    block = out["reduction_factor"]["vdf"]["1"]
    assert [p["run_idx"] for p in block["pairs"]] == [1, 2]
    assert block["unpaired"] == [lone]
    rfs = []
    for idx, pair in enumerate(block["pairs"], 1):
        want = rf.compute(str(tmp_path / f"off{idx}/run"), str(tmp_path / f"def{idx}/run"))
        assert pair["reduction_factor"] == pytest.approx(want["reduction_factor"])
        assert pair["defended"]["hosts"] == want["defended"]["hosts"]
        rfs.append(want["reduction_factor"])
    assert block["pairs_computed"] == 2
    assert block["median_reduction_factor"] == pytest.approx(statistics.median(rfs))
    off_cell = out["cells"]["vdf-defense-off/k=1"]
    assert "legit" not in off_cell and off_cell["attackers"]["throughput"]["runs"] == 2


def test_the_rf_and_the_throughputs_count_no_launch_stagger_as_attack_time(tmp_path):
    """TOPO-02 (owner, 2026-10-19): a defense-off run at k = 2 whose second attacker process
    started 0.3 s after the first; each served its 400 requests in 0.2 s. The cell's
    throughput, the pair's defense-off throughput and its RF divide by the mean of the
    processes' active windows, 0.2 s, never by the first start to the last end (0.5 s)."""
    n = tsv.ATTACKER_N
    off = build(tmp_path, "off1", k=2, defense="off", attackers={
        "attacker-1-w1": _timed("completed_granted", 100.0, 0.2 / n),
        "attacker-1-w2": _timed("completed_granted", 100.3, 0.2 / n)})
    defended = build(tmp_path, "def1", k=2, attackers={
        "attacker-1-w1": _timed("completed_redeemed", 100.0, 400.0 / n),
        "attacker-1-w2": _timed("completed_redeemed", 100.0, 400.0 / n)})
    out = aggregate(tmp_path, [("vdf-defense-off", 2, 1, off), ("vdf", 2, 1, defended)])
    window_off, window_def = 0.2 - 0.2 / n / 2, 400.0 - 400.0 / n / 2
    tp = out["cells"]["vdf-defense-off/k=2"]["attackers"]["throughput"]
    assert tp["successes_per_s"] == pytest.approx(2 * n / window_off)
    assert tp["successes_per_s_per_process"] == pytest.approx(n / window_off)
    [pair] = out["reduction_factor"]["vdf"]["2"]["pairs"]
    assert pair["defense_off"]["span_s"] == pytest.approx(window_off)
    assert pair["reduction_factor"] == pytest.approx(window_def / window_off)


def test_a_legit_request_the_server_never_saw_leaves_the_fpr_a_denominator(tmp_path,
                                                                           monkeypatch):
    """VALH-8: a legit request that timed out before the server accepted it (a Phase A
    network_timeout: no server row) is an FPR-B event and is not in FPR-A's denominator. The
    validator's host record and the cell count the requests the server saw and report the
    one it never saw."""
    original = tsv.server_streams

    def lose_the_last_legit_arrival(arm, clients, host_list):
        streams = original(arm, clients, host_list)
        ip = host_list["legit"][0]["ip"]
        lost = max((r for r in streams["starts"] if r[4] == ip), key=lambda r: r[2])[1]
        streams["starts"] = [r for r in streams["starts"] if r[1] != lost]
        streams["ends"] = [r for r in streams["ends"] if r[1] != lost]
        latest = max(range(len(streams["ends"])), key=lambda i: streams["ends"][i][2])
        streams["ends"][latest][2] = tsv.T0 + 9           # the fixture's memory window
        return streams

    monkeypatch.setattr(tsv, "server_streams", lose_the_last_legit_arrival)
    n = tsv.LEGIT_N
    rel = build(tmp_path, "a", legit=legit_rows(
        "vdf", ["completed_granted"] + ["completed_redeemed"] * (n - 2) + ["network_timeout"]))
    host = hosts_of(tmp_path, rel)["legit-1"]
    assert host["cost"]["fpr_a"] == {"challenged": n - 2, "phase_a": n - 1,
                                     "rate": (n - 2) / (n - 1), "requests_sent": n,
                                     "never_seen": 1}
    legit = aggregate(tmp_path, [("vdf", 1, 1, rel)])["cells"]["vdf/k=1"]["legit"]
    assert (legit["requests_sent"], legit["requests_seen_by_server"],
            legit["requests_never_seen"]) == (n, n - 1, 1)
    assert (legit["fpr_a"]["per_request"]["events"],
            legit["fpr_a"]["per_request"]["trials"]) == (n - 2, n - 1)
    assert (legit["fpr_b"]["per_request"]["events"],
            legit["fpr_b"]["per_request"]["trials"]) == (1, n)


def test_a_re_run_of_a_void_run_keeps_its_run_idx_and_only_valid_runs_pair(tmp_path):
    """AGG-6 (owner, 2026-10-18): Reduction Factor pairs per (cell, RUN_IDX) of VALID runs. A
    VOID run and its re-run under the same RUN_IDX give one pair; the VOID run is listed
    apart, never paired, and a VALID run without a partner is listed, with the counts."""
    n = tsv.ATTACKER_N
    off = build(tmp_path, "off1", run_idx=1, defense="off",
                attackers={"attacker-1-w1": _timed("completed_granted", 100.0, 4.0 / n)})
    void = build(tmp_path, "def1-void", run_idx=1, manifest={"base_t": "6000"})
    rerun = build(tmp_path, "def1", run_idx=1,
                  attackers={"attacker-1-w1": _timed("completed_redeemed", 100.0, 400.0 / n)})
    lone = build(tmp_path, "def2", run_idx=2)
    out = aggregate(tmp_path, [("vdf-defense-off", 1, 1, off), ("vdf", 1, 1, void),
                               ("vdf", 1, 1, rerun), ("vdf", 1, 2, lone)])
    block = out["reduction_factor"]["vdf"]["1"]
    [pair] = block["pairs"]
    assert (pair["run_idx"], pair["defended_run"], "refused" in pair) == (1, [rerun], False)
    want = rf.compute(str(tmp_path / "off1/run"), str(tmp_path / "def1/run"))
    assert pair["reduction_factor"] == pytest.approx(want["reduction_factor"])
    assert (block["excluded_void"], block["unpaired"]) == ([void], [lone])
    assert block["counts"] == {"pairs": 1, "computed": 1, "infinite": 0, "refused": {},
                               "unpaired_valid": 1, "excluded_void": 1}
    assert block["median_reduction_factor"] == pytest.approx(want["reduction_factor"])


def test_an_infinite_reduction_factor_stays_in_the_median_and_its_bootstrap(tmp_path):
    """AGG-6: a defended run that served no attacker request, against a defense-off run that
    served some, has an infinite RF. It stays in the median and in the median's bootstrap
    interval, and is counted."""
    n = tsv.ATTACKER_N
    entries = []
    for idx, defended in ((1, _timed("completed_redeemed", 100.0, 400.0 / n)),
                          (2, _timed("completed_redeemed", 100.0, 200.0 / n)),
                          (3, _timed("completed_denied", 100.0, 300.0 / n))):
        off = build(tmp_path, f"off{idx}", run_idx=idx, defense="off",
                    attackers={"attacker-1-w1": _timed("completed_granted", 100.0, 4.0 / n)})
        dfd = build(tmp_path, f"def{idx}", run_idx=idx, attackers={"attacker-1-w1": defended})
        entries += [("vdf-defense-off", 1, idx, off), ("vdf", 1, idx, dfd)]
    block = aggregate(tmp_path, entries)["reduction_factor"]["vdf"]["1"]
    rfs = [p["reduction_factor"] for p in block["pairs"]]
    assert math.isinf(rfs[2]) and all(math.isfinite(x) for x in rfs[:2])
    assert block["median_reduction_factor"] == pytest.approx(sorted(rfs)[1])
    assert (block["pairs_computed"], block["counts"]["infinite"]) == (3, 1)
    lo, hi = block["median_reduction_factor_ci95"]
    assert math.isfinite(lo) and math.isinf(hi)


# --- STATS-01 (owner, 2026-10-19): O4 over challenged requests, the default cohort official --

def o4_legit_rows(before, during, *, first=0.002):
    """A default-cohort legit host's rows: its first request granted (``first`` s, issued at
    T0, before the attack), then challenged requests that were served, issued before the
    attack window (from T0 + 0.1) with the latencies ``before`` and inside it (from T0 + 3.5,
    0.5 s apart) with ``during``."""
    assert 1 + len(before) + len(during) == tsv.LEGIT_N

    def timed(outcome, i, issued, latency):
        return tsv.row("vdf", outcome, i=i, issue_ts_wall=issued,
                       terminal_ts_wall=issued + latency, total_duration_s=latency)
    rows = [timed("completed_granted", 0, tsv.T0, first)]
    rows += [timed("completed_redeemed", 1 + j, tsv.T0 + 0.1 * (j + 1), x)
             for j, x in enumerate(before)]
    rows += [timed("completed_redeemed", 1 + len(before) + j, tsv.T0 + 3.5 + 0.5 * j, x)
             for j, x in enumerate(during)]
    return rows


def cohort_run(tmp_path, name, default_rows, run_idx=1):
    """A 4+2 run shaped like v11 (legit-1 and legit-2 default, legit-3 and legit-4 quiet; the
    quiet hosts never challenged, their requests 7 s apart and granted in about 1 ms during the
    attack window), the default hosts with ``default_rows``."""
    quiet = {h: [tsv.row("vdf", "completed_granted", i=i, total_duration_s=0.001)
                 for i in range(tsv.LEGIT_N)] for h in ("legit-3", "legit-4")}
    base = tmp_path / name
    base.mkdir()
    rd = tsv.make_run(base, hosts=(4, 2), topology=tsv.topo_snapshot(tsv.THIRTEEN_CORES),
                      campaign_edit=tsv.quiet_cohort_campaign, run_idx=run_idx,
                      legit={"legit-1": default_rows, "legit-2": copy.deepcopy(default_rows),
                             **quiet})
    for ip in ("10.151.0.103", "10.151.0.104"):
        tsv.respace(rd, ip, 7.0)
    return rd.relative_to(tmp_path).as_posix()


# STATS (readiness audit 2026-10-18): a minimal no-effect case, which the pooled definition
# read as 1.10 (each host's first, granted request in "before"), and a real 2x cost, which it
# read as 0.667 with the quiet cohort's granted requests pooled
NO_EFFECT = ([0.08, 0.10, 0.12, 0.14], [0.08, 0.10, 0.12, 0.14, 0.11])
DOUBLED = ([0.08, 0.10, 0.12, 0.14], [0.16, 0.20, 0.24, 0.28, 0.22])


@pytest.mark.parametrize("case,want", [(NO_EFFECT, 1.0), (DOUBLED, 2.0)],
                         ids=["no-effect", "doubled"])
def test_o4_is_the_default_cohorts_challenged_latency_during_over_before(tmp_path, case,
                                                                         want):
    """STATS-01 (owner, 2026-10-19): O4 compares challenged requests only, per cohort; the
    official value is the default cohort's, with C7a's bootstrap interval, and a quiet cohort
    is descriptive only. A host's first request is granted, so it is never a sample. The
    pooled definition gave 1.10 for no effect and hid a 2x cost behind the quiet cohort."""
    run = cohort_run(tmp_path, "a", o4_legit_rows(*case))
    legit = aggregate(tmp_path, [("vdf", 1, 1, run)])["cells"]["vdf/k=1"]["legit"]
    o4 = legit["end_to_end_during_over_before"]
    assert o4["ratio_of_medians"] == pytest.approx(want)
    assert (o4["before"]["n"], o4["during"]["n"]) == (2 * len(case[0]), 2 * len(case[1]))
    assert o4["cohort"] == "default"
    assert o4["ratio_ci95"] is not None
    assert o4["ratio_ci95"][0] <= o4["ratio_of_medians"] <= o4["ratio_ci95"][1]
    default = legit["cohorts"]["default"]["end_to_end_during_over_before"]
    assert default["ratio_of_medians"] == pytest.approx(want)
    assert default["ratio_ci95"] is None                    # descriptive (C7a)
    quiet = legit["cohorts"]["quiet"]["end_to_end_during_over_before"]
    assert (quiet["before"]["n"], quiet["during"]["n"], quiet["ratio_of_medians"]) == \
        (0, 0, None)
    host = legit["hosts"]["legit-1"]["end_to_end_during_over_before"]
    assert host["ratio_of_medians"] == pytest.approx(want) and host["ratio_ci95"] is None


def test_the_validator_and_the_aggregator_take_o4s_samples_from_one_function(tmp_path):
    """STATS-01: one O4 definition. Every legit host's descriptive cost block in the
    validator and its values in the aggregate are the same lists, made by
    validate_seed_run.o4_samples over validate_seed_run.attack_issue_window."""
    run = cohort_run(tmp_path, "a", o4_legit_rows(*DOUBLED))
    out = tsv.vsr.validate(str(tmp_path / run), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    cell = aggregate(tmp_path, [("vdf", 1, 1, run)])["cells"]["vdf/k=1"]
    values = cell["runs"]["per_run"][0]["values"]["hosts"]
    records = {h["host"]: h for h in out["report"]["hosts"]}
    for name in ("legit-1", "legit-2", "legit-3", "legit-4"):
        cost = records[name]["cost"]
        before, during = values[name]["before_attack"], values[name]["during_attack"]
        assert (cost["before_attack"]["n"], cost["during_attack"]["n"]) == \
            (len(before), len(during))
        if before:
            assert cost["before_attack"]["median"] == pytest.approx(statistics.median(before))
    assert values["legit-1"]["before_attack"] == pytest.approx(DOUBLED[0])
    assert values["legit-1"]["during_attack"] == pytest.approx(DOUBLED[1])
    assert values["legit-3"]["before_attack"] == values["legit-3"]["during_attack"] == []


def test_two_by_two_runs_have_a_block_per_host_and_per_cohort(tmp_path):
    base = tmp_path / "a"
    base.mkdir()
    run = tsv.multi_run(base).relative_to(tmp_path).as_posix()
    cell = aggregate(tmp_path, [("vdf", 1, 1, run)])["cells"]["vdf/k=1"]
    assert set(cell["attackers"]["hosts"]) == {"attacker-1", "attacker-2"}
    assert set(cell["legit"]["hosts"]) == {"legit-1", "legit-2"}
    assert set(cell["legit"]["cohorts"]) == {"default"}
    a = cell["attackers"]
    assert a["detection"]["trials"] == sum(h["detection"]["trials"]
                                           for h in a["hosts"].values()) == 2
    assert cell["legit"]["fpr_a"]["per_request"]["events"] == sum(
        h["fpr_a"]["per_request"]["events"] for h in cell["legit"]["hosts"].values())


# --- the command line ---------------------------------------------------------------------------

def test_the_command_writes_a_new_file_and_never_overwrites(tmp_path, capsys):
    run = build(tmp_path, "a")
    out = tmp_path / "aggregate.json"
    argv = ["--index", index(tmp_path, [("vdf", 1, 1, run)]), "--profile", "campaign",
            "--out", str(out)]
    assert agg.main(argv) == 0
    assert json.loads(capsys.readouterr().out)["out"] == str(out)
    written = json.loads(out.read_text())
    assert written["schema"] == agg.SCHEMA and "vdf/k=1" in written["cells"]
    before = out.read_bytes()
    assert agg.main(argv) == 2
    assert json.loads(capsys.readouterr().out)["refused"] == "AGGREGATE_OUT_EXISTS"
    assert out.read_bytes() == before


def test_the_default_path_needs_one_experiment_and_one_results_class(tmp_path, capsys,
                                                                     monkeypatch):
    """C7a item 9: experiments/results/<class>/<EXPERIMENT>/aggregate-<UTC>.json, else --out."""
    plain = build(tmp_path, "a")
    assert agg.main(["--index", index(tmp_path, [("vdf", 1, 1, plain)]),
                     "--profile", "campaign"]) == 2
    assert json.loads(capsys.readouterr().out)["refused"] == "AGGREGATE_OUT_REQUIRED"
    first = index(tmp_path, [("vdf", 1, 1, plain)], experiment="batch-a", name="a.json")
    other = build(tmp_path, "b", run_idx=2)
    second = index(tmp_path, [("vdf", 1, 2, other)], experiment="batch-b", name="b.json")
    assert agg.main(["--index", first, "--index", second, "--profile", "campaign"]) == 2
    assert json.loads(capsys.readouterr().out)["refused"] == "AGGREGATE_OUT_REQUIRED"
    classed = build(tmp_path, "c", manifest={"results_class": "misc"})
    assert agg.main(["--index", index(tmp_path, [("vdf", 1, 1, classed)], name="c.json"),
                     "--profile", "smoke"]) == 0
    path = pathlib.Path(json.loads(capsys.readouterr().out)["out"])
    assert path.parent == tmp_path / "experiments" / "results" / "misc" / EXPERIMENT
    assert path.name.startswith("aggregate-") and path.suffix == ".json"


@pytest.mark.parametrize("problem", ["missing", "malformed", "twice", "absolute"])
def test_an_index_that_does_not_load_is_refused(tmp_path, problem):
    run = build(tmp_path, "a")
    path = tmp_path / "runs.json"
    if problem == "malformed":
        path.write_text("{")
    elif problem == "twice":
        index(tmp_path, [("vdf", 1, 1, run), ("vdf", 1, 2, run)])
    elif problem == "absolute":
        index(tmp_path, [("vdf", 1, 1, str(tmp_path / run))])
    with pytest.raises(agg.AggregateError) as info:
        agg.aggregate([str(path)], "campaign")
    assert info.value.code == "AGGREGATE_INDEX_INVALID"


# --- plan §9: no mixed isolation modes in one aggregate -----------------------------------------

def _prov_runs(*isolations):
    base = {k: "same" for k in agg.PROVENANCE_KEYS}
    return [{"manifest": {**base, **iso}} for iso in isolations]


def test_one_isolation_mode_per_aggregate():
    step = {"isolation_mode": "slurm-step", "isolation_signature": "s1"}
    assert agg.check_provenance(_prov_runs(step, step))["isolation_mode"] == "slurm-step"
    for other in ({}, {"isolation_mode": "systemd-scope"},
                  {"isolation_mode": "slurm-step", "isolation_signature": "s2"}):
        with pytest.raises(agg.AggregateError) as info:
            agg.check_provenance(_prov_runs(step, other))
        assert info.value.code == "AGGREGATE_MIXED_PROVENANCE"


def test_r1r_2_slurm_step_runs_at_k_1_2_4_aggregate_in_cells_by_k(tmp_path):
    """Fix round 2 (R1R-2): one signature over k (the backend's, at every k of the map), so a
    campaign over k = 1, 2, 4 aggregates; k is the cells' parameter; another signature is
    still refused."""
    iso = {"isolation_mode": "slurm-step", "isolation_signature": "one-policy"}
    entries = [("vdf", k, i, build(tmp_path, f"k{k}", k=k, run_idx=i, manifest=iso))
               for i, k in enumerate((1, 2, 4), 1)]
    out = aggregate(tmp_path, entries, profile="smoke")
    assert {"vdf/k=1", "vdf/k=2", "vdf/k=4"} <= set(out["cells"])
    assert [out["cells"][f"vdf/k={k}"]["k"] for k in (1, 2, 4)] == [1, 2, 4]
    other = build(tmp_path, "k4b", k=4, run_idx=4,
                  manifest=dict(iso, isolation_signature="another-policy"))
    err = refused(tmp_path, entries + [("vdf", 4, 4, other)], profile="smoke")
    assert err.code == "AGGREGATE_MIXED_PROVENANCE" and "isolation_signature" in str(err)


def test_an_aggregate_of_runs_without_an_isolation_mode_is_unchanged():
    common = agg.check_provenance(_prov_runs({}, {}))
    assert "isolation_mode" not in common and "isolation_signature" not in common


# --- RED-4 (owner Q3): the unchallenged grants beside the redeemed successes -------------------

# the aggregator before RED-4: a v10 or Docker aggregate must stay byte-identical to its output
PRE_RED4 = "256bd509e694d5a49c5a785a9f284786a5e9d316"
SPLIT_KEY = "successes_by_kind"


def apptainer_run(tmp_path, name, *, level="L1", run_idx=1, attackers=None, manifest=None,
                  **kw):
    """make_run's consistent run as the Apptainer driver records it (test_seed_apptainer_backend
    .affinity_run: pinning_method affinity, allow_unbound_pilot 0, the host identity in the run
    and its calibration check, both affinity snapshots), at the T level ``level``, with
    ``manifest`` and make_run's ``kw`` besides; its tmp_path-relative path."""
    import test_seed_apptainer_backend as tab
    base = tmp_path / name
    base.mkdir()
    manifest = {"pinning_method": "affinity", "execution_backend": "apptainer", "up_started": "1",
                "allow_unbound_pilot": "0", **tab.HOST_RECORDS, **(manifest or {})}
    if level is not None:
        manifest["t_level"] = level
    rd = tsv.make_run(base, "vdf", run_idx=run_idx, manifest=manifest, attackers=attackers,
                      **kw)
    rel = tsv.vsr.read_manifest(str(rd / "run_manifest.txt")).get("calcheck_run_dir")
    with open(pathlib.Path(tsv.vsr.CALIBRATION_ROOT) / rel / "run_manifest.txt", "a") as fh:
        fh.write("".join(f"{k}={v}\n" for k, v in tab.HOST_RECORDS.items()))
    meta_path = rd / "docker-stats.csv.meta.json"
    meta = json.loads(meta_path.read_text())
    assigned = {c: e["cpuset_effective"] for c, e in meta["containers"].items()}
    for entry in meta["containers"].values():
        entry["cpuset_effective"] = None
    meta_path.write_text(json.dumps(meta))
    for label in ("start", "end"):
        (rd / f"affinity-{label}.json").write_text(json.dumps({
            "schema": "seed-affinity-snapshot/1", "label": label, "nodes": {
                c: {"cgroup": f"/{c}", "vanished": 0, "error": None,
                    "threads": [{"tid": 10 + i, "tgid": 10, "name": "python3",
                                 "cpus_allowed_list": cpus} for i in range(2)]}
                for c, cpus in assigned.items()}}))
    return rd.relative_to(tmp_path).as_posix()


def granted_first(granted):
    """An attacker process's rows: the first ``granted`` unchallenged grants, the rest
    redeemed."""
    return {"attacker-1-w1": [tsv.row("vdf", "completed_granted" if i < granted
                                      else "completed_redeemed", i=i)
                              for i in range(tsv.ATTACKER_N)]}


def test_apptainer_runs_of_a_t_level_report_granted_and_redeemed_successes(tmp_path):
    n = tsv.ATTACKER_N
    a = apptainer_run(tmp_path, "a", attackers=granted_first(1))
    b = apptainer_run(tmp_path, "b", run_idx=2, attackers=granted_first(3))
    out = aggregate(tmp_path, [("vdf", 1, 1, a), ("vdf", 1, 2, b)])
    cell = out["cells"]["vdf/k=1/L1"]
    assert cell["runs"]["valid"] == 2, cell["runs"]["void_reasons"]
    assert out["methods"][SPLIT_KEY] == agg.SUCCESSES_BY_KIND_METHOD
    # per run: the attackers' counts are the throughput's rows, split
    for r, granted in zip(cell["runs"]["per_run"], (1, 3)):
        tp = r["values"]["attacker_throughput"]
        kinds = r["values"][SPLIT_KEY]["attackers"]
        assert (kinds["granted"], kinds["redeemed"], kinds["successes"], kinds["requests"]) == \
            (granted, n - granted, tp["successes"], tp["requests"]) == \
            (granted, n - granted, n, n)
        assert kinds["granted_share"]["events"] == granted
        assert kinds["granted_share"]["trials"] == n
        assert kinds["granted_per_request"]["rate"] == granted / n
        assert kinds["redeemed_per_request"]["rate"] == (n - granted) / n
        assert kinds["granted_per_s"] == pytest.approx(granted / tp["span_s"])
        assert kinds["redeemed_per_s"] == pytest.approx((n - granted) / tp["span_s"])
        assert r["values"]["hosts"]["attacker-1"][SPLIT_KEY] == \
            {"granted": granted, "redeemed": n - granted}
        legit = r["values"][SPLIT_KEY]["legit"]
        outcomes = [h["outcomes"] for h in r["values"]["hosts"].values()
                    if h["role"] == "legit"]
        assert legit["granted"] == sum(o["granted"] for o in outcomes) > 0
        assert legit["redeemed"] == sum(o["redeemed"] for o in outcomes) > 0
        assert legit["granted_share"]["trials"] == legit["granted"] + legit["redeemed"]
    # per cell: pooled over the runs as the throughput is; the throughput itself is unchanged
    kinds = cell["attackers"][SPLIT_KEY]
    span = cell["attackers"]["throughput"]["span_s"]
    assert (kinds["granted"], kinds["redeemed"], kinds["successes"]) == (4, 2 * n - 4, 2 * n)
    assert cell["attackers"]["throughput"]["successes"] == 2 * n
    assert kinds["granted_share"]["rate"] == 4 / (2 * n)
    assert kinds["granted_per_s"] == pytest.approx(4 / span)
    # per host: the host's own throughput parts
    host = cell["attackers"]["hosts"]["attacker-1"]
    assert (host[SPLIT_KEY]["granted"], host[SPLIT_KEY]["successes"]) == \
        (4, host["throughput"]["successes"])
    # the legit rates per cell, host and cohort, over the requests sent
    legit = cell["legit"][SPLIT_KEY]
    assert legit["requests_sent"] == cell["legit"]["requests_sent"]
    assert (legit["granted"], legit["redeemed"]) == \
        (cell["legit"]["outcomes"]["granted"], cell["legit"]["outcomes"]["redeemed"])
    assert legit["granted_per_request"]["rate"] == legit["granted"] / legit["requests_sent"]
    assert legit["redeemed_per_request"]["trials"] == legit["requests_sent"]
    for block in list(cell["legit"]["hosts"].values()) + list(cell["legit"]["cohorts"].values()):
        assert block[SPLIT_KEY]["granted"] == block["outcomes"]["granted"]
        assert block[SPLIT_KEY]["redeemed"] == block["outcomes"]["redeemed"]


def test_a_time_bounded_run_splits_the_rows_its_steady_throughput_counts(tmp_path,
                                                                        monkeypatch):
    """The rows that ended inside their process's steady window only (W5: warm-up 1 s, D =
    3 s, as test_b3_time_bounded wires it): a grant outside the window is not counted."""
    warmup, steady = 1.0, 3.0
    real = agg.validate_run

    def with_steady(run_dir, profile):
        out = real(run_dir, profile)
        attackers = {p.stem: [json.loads(line) for line in p.read_text().splitlines()]
                     for p in pathlib.Path(run_dir, "clients").glob("attacker-*.jsonl")}
        out["report"]["attacker_throughput_steady"] = tsv.vsr.attacker_throughput_steady(
            attackers, warmup_s=warmup, duration_s=steady)
        return out
    monkeypatch.setattr(agg, "validate_run", with_steady)

    def time_bounded(data):
        data["pinned"]["count_based"]["value"] = False
    n, step = tsv.ATTACKER_N, 40.0 / tsv.ATTACKER_N
    rows = _timed("completed_redeemed", tsv.T0 + 100, step)
    inside = [i for i in range(n) if warmup <= i * step + step / 2 <= warmup + steady]
    for i in [0] + inside[:5]:          # row 0 ended before its window: not counted
        rows[i] = tsv.row("vdf", "completed_granted", i=i,
                          issue_ts_wall=rows[i]["issue_ts_wall"],
                          terminal_ts_wall=rows[i]["terminal_ts_wall"])
    run = apptainer_run(tmp_path, "tb", manifest={"count_based": "False"},
                        campaign_edit=time_bounded, attackers={"attacker-1-w1": rows})
    cell = aggregate(tmp_path, [("vdf", 1, 1, run)])["cells"]["vdf/k=1/L1"]
    assert cell["runs"]["valid"] == 1, cell["runs"]["void_reasons"]
    kinds = cell["attackers"][SPLIT_KEY]
    assert cell["attackers"]["throughput"]["successes"] == len(inside)
    assert (kinds["granted"], kinds["redeemed"]) == (5, len(inside) - 5)
    assert kinds["granted_per_s"] == pytest.approx(5 / steady)
    assert cell["attackers"]["hosts"]["attacker-1"][SPLIT_KEY]["granted"] == 5


def test_granted_and_redeemed_that_are_not_the_successes_are_refused(tmp_path, monkeypatch):
    run = apptainer_run(tmp_path, "a", attackers=granted_first(1))
    real = agg.success_counts

    def one_more(*args, **kw):
        counts = real(*args, **kw)
        return dict(counts, granted=counts["granted"] + 1)
    monkeypatch.setattr(agg, "success_counts", one_more)
    err = refused(tmp_path, [("vdf", 1, 1, run)])
    assert err.code == "AGGREGATE_MISMATCH" and "granted 2 + redeemed" in str(err)


def test_a_run_whose_host_kinds_do_not_add_up_is_refused():
    run = synthetic_run("r", {"attacker-1": dict(
        attacker_values("DETECTED", 10, 10, 0, 10, 10, 5.0),
        successes_by_kind={"granted": 2, "redeemed": 7})})
    with pytest.raises(agg.AggregateError) as info:
        agg.run_successes_by_kind("r", run["values"])
    assert info.value.code == "AGGREGATE_MISMATCH" and "hosts.attacker-1" in str(info.value)
    run["values"]["hosts"]["attacker-1"]["successes_by_kind"]["redeemed"] = 8
    block = agg.run_successes_by_kind("r", run["values"])
    assert (block["attackers"]["granted"], block["attackers"]["redeemed"]) == (2, 8)


def test_a_cell_of_apptainer_and_docker_runs_of_a_t_level_is_refused(tmp_path):
    # the Docker run first: the validator's calibration root is the last run's, and only the
    # Apptainer run's check records the host identity (V-3)
    b = build(tmp_path, "b", run_idx=2, manifest={"t_level": "L1"})
    a = apptainer_run(tmp_path, "a")
    err = refused(tmp_path, [("vdf", 1, 1, a), ("vdf", 1, 2, b)])
    assert err.code == "AGGREGATE_MIXED_PROVENANCE" and SPLIT_KEY in str(err)


@pytest.fixture
def pre_red4(tmp_path, monkeypatch):
    """The aggregator of PRE_RED4, beside the current one, with the same patches."""
    import importlib.util
    import subprocess
    blob = subprocess.run(["git", "-C", str(PROJECT_ROOT), "show",
                           f"{PRE_RED4}:experiments/seed/validation/aggregate_campaign.py"],
                          check=True, capture_output=True, text=True).stdout
    path = tmp_path / "pre_red4_aggregate_campaign.py"
    path.write_text(blob)
    spec = importlib.util.spec_from_file_location("pre_red4_aggregate_campaign", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "BOOTSTRAP_REPLICATES", agg.BOOTSTRAP_REPLICATES)
    for name in ("REPO_ROOT", "RUNS_INDEX"):
        monkeypatch.setattr(module, name, getattr(agg, name))
    return module


@pytest.mark.parametrize("case", ["v10", "docker-t-level", "apptainer-without-level"])
def test_v10_and_docker_aggregates_are_byte_identical(tmp_path, pre_red4, case):
    n = tsv.ATTACKER_N
    if case == "v10":
        entries = [("vdf", 1, 1, build(tmp_path, "a")), ("vdf", 1, 2, build(
            tmp_path, "b", run_idx=2, attackers=granted_first(2)))]
    elif case == "docker-t-level":
        off = build(tmp_path, "off", defense="off", manifest={"t_level": "L0"}, attackers={
            "attacker-1-w1": _timed("completed_granted", 100.0, 4.0 / n)})
        entries = [("vdf-defense-off", 1, 1, off)] + [
            ("vdf", 1, 1, build(tmp_path, level, manifest={"t_level": level},
                                attackers=granted_first(2))) for level in ("L1", "L2")]
    else:
        entries = [("vdf", 1, 1, apptainer_run(tmp_path, "a", level=None,
                                               attackers=granted_first(2)))]
    path = index(tmp_path, entries)
    now = agg.datetime.datetime(2026, 11, 4, tzinfo=agg.datetime.timezone.utc)
    new, _ = agg.aggregate([path], "campaign", now)
    old, _ = pre_red4.aggregate([path], "campaign", now)
    assert all(c["runs"]["valid"] == c["runs"]["indexed"] for c in new["cells"].values())
    assert SPLIT_KEY not in keys_of(new)
    assert json.dumps(new, indent=1) == json.dumps(old, indent=1)


# --- fix round 2 (R1R-3): a run VOID at up, a run refused after the render ----------------------

STEP = {"isolation_mode": "slurm-step", "isolation_signature": "one-policy"}


def drop_manifest_keys(tmp_path, rel, *keys):
    """The run manifest of ``rel`` without ``keys`` (a driver that stopped before writing them)."""
    path = tmp_path / rel / "run_manifest.txt"
    lines = [ln for ln in path.read_text().splitlines(keepends=True)
             if ln.partition("=")[0] not in keys]
    path.write_text("".join(lines))


def test_r1r_3_a_slurm_step_run_void_at_up_is_counted_void(tmp_path):
    """The driver wrote the mode after the render and up_started before up; up failed, so
    isolation-lines never ran: no signature. The aggregate is not refused."""
    good = apptainer_run(tmp_path, "a", manifest=STEP)
    at_up = apptainer_run(tmp_path, "b", run_idx=2, manifest={"isolation_mode": "slurm-step"})
    cell = aggregate(tmp_path, [("vdf", 1, 1, good), ("vdf", 1, 2, at_up)],
                     profile="smoke")["cells"]["vdf/k=1/L1"]
    assert cell["runs"]["indexed"] == 2 and "not_started" not in cell["runs"]
    statuses = {r["run_idx"]: r["status"] for r in cell["runs"]["per_run"]}
    assert statuses[2] == "RUN_VOID" and cell["runs"]["void"] >= 1


def test_r1r_3_a_run_refused_after_the_render_is_not_started_not_void(tmp_path):
    """MANDATE §9.4 F: no up_started (and none of the later keys): NOT_STARTED, counted apart,
    never validated, out of the provenance check."""
    good = apptainer_run(tmp_path, "a", manifest=STEP)
    alone = aggregate(tmp_path, [("vdf", 1, 1, good)], profile="smoke")["cells"]["vdf/k=1/L1"]
    refused_early = apptainer_run(tmp_path, "b", run_idx=2,
                                  manifest={"isolation_mode": "slurm-step"})
    drop_manifest_keys(tmp_path, refused_early, "up_started", "calcheck_run_dir")
    cell = aggregate(tmp_path, [("vdf", 1, 1, good), ("vdf", 1, 2, refused_early)],
                     profile="smoke")["cells"]["vdf/k=1/L1"]
    assert cell["runs"]["not_started"] == 1 and cell["runs"]["indexed"] == 2
    assert (cell["runs"]["valid"], cell["runs"]["void"], cell["runs"]["void_reasons"]) == (
        alone["runs"]["valid"], alone["runs"]["void"], alone["runs"]["void_reasons"])
    statuses = {r["run_idx"]: r["status"] for r in cell["runs"]["per_run"]}
    assert statuses[2] == agg.NOT_STARTED


def test_r1r_3_real_isolation_mismatches_of_started_runs_are_still_refused(tmp_path):
    good = apptainer_run(tmp_path, "a", manifest=STEP)
    for i, other in enumerate(({}, dict(STEP, isolation_signature="another-policy"),
                               {"isolation_mode": "systemd-scope"}), 2):
        run = apptainer_run(tmp_path, f"o{i}", run_idx=i, manifest=other)
        err = refused(tmp_path, [("vdf", 1, 1, good), ("vdf", 1, i, run)], profile="smoke")
        assert err.code == "AGGREGATE_MIXED_PROVENANCE", other


def test_r1r_3_a_docker_run_without_up_started_is_started():
    """run_comparison.sh is unchanged and writes no up_started: never NOT_STARTED."""
    assert not agg.never_started({"arm": "vdf"})
    assert agg.never_started({"execution_backend": "apptainer"})
    assert not agg.never_started({"execution_backend": "apptainer", "up_started": "1"})
    assert not agg.never_started(None)


def test_r1r_3_the_signature_is_compared_over_the_runs_that_record_one():
    base = {k: "same" for k in agg.PROVENANCE_KEYS}
    runs = [{"manifest": {**base, **iso}} for iso in (STEP, {"isolation_mode": "slurm-step"})]
    assert agg.check_provenance(runs)["isolation_signature"] == "one-policy"

