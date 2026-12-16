#!/usr/bin/env python3
"""The campaign aggregator of the SEED comparison (docs/plan_multihost.md N1, §15.4; C7a).

    python3 experiments/seed/validation/aggregate_campaign.py --index <runs.json> \\
        [--index <runs.json> ...] --profile {campaign,smoke,pilot} [--out PATH]

Every run the indexes list (experiments/seed/tools/runs_index.py; run directories relative to
this checkout) is validated again with validate_seed_run.validate(run_dir, "attack",
profile): a VALID marker or a stored validation.json is never trusted (D-MH-7). Only
RUN_VALID runs are pooled; a VOID run is counted by its reason codes in its cell (arm x k x T
level), so the survivors can be judged. A run directory without a readable run_manifest.txt
is only counted VOID (MANIFEST_MISSING). Fix round 2 (R1R-3, MANDATE §9.4 F): an Apptainer run
(execution_backend recorded) whose manifest has no up_started=1 never started its nodes; it
is NOT_STARTED: counted apart in its cell (runs.not_started), never validated, pooled,
counted VOID or compared (provenance, eligibility, T levels).

Refused (exit 2, nothing written; the code names the reason):
- AGGREGATE_INDEX_INVALID: an index that does not load, a run listed twice, a run directory
  that is not repository-relative;
- AGGREGATE_INDEX_MISMATCH: an index entry whose arm or k is not its run manifest's (an arm
  <arm>-defense-off is that arm with defense off);
- AGGREGATE_MIXED_PROVENANCE: two runs with a readable manifest, VALID or VOID, that differ
  in a key of PROVENANCE_KEYS (one campaign manifest, results class and host, host, commit,
  foundation commit, topology, CPU map, calibration check and profile) or, when a run records
  one, of T_LEVEL_PROVENANCE_KEYS (C2: one T-level record), or defended runs of which only
  some carry a T level (t_level); and (plan §9, no mixed isolation modes) runs that differ in
  isolation_mode (a run that records none is systemd-scope) or, when a run records one, in
  isolation_signature;
- AGGREGATE_RUN_INELIGIBLE: under the campaign profile, a run the validator does not find
  campaign-eligible;
- AGGREGATE_MISMATCH (N8): a run whose pooled counts (the validator's run-level totals) are
  not the sums over its host records, or (RED-4) whose attacker granted and redeemed counts
  do not add up to its or a host's throughput successes;
- AGGREGATE_OUT_REQUIRED: no --out, and the indexes name several experiments or the runs no
  results class (the default path needs one of each);
- AGGREGATE_OUT_EXISTS: the output exists (a result is never overwritten);
- AGGREGATE_NO_RUNS: the indexes list no run.

Output (schema seed-campaign-aggregate/2), written to --out or to
experiments/results/<class>/<EXPERIMENT>/aggregate-<UTC>.json (scripts/lib/results_layout.py):
per cell arm x k x T level (B2: a run manifest's t_level, B1; a cell of runs without one keeps
its v10 name <arm>/k=<k>, one with a level is <arm>/k=<k>/<level>, and a defense-off cell has
none: D5 reuses one baseline across T), the §15.4 formulas over the cell's VALID runs and
hosts, with per-host and (legit) per-cohort blocks and every run's own values and validator
flag codes (per_run; A25-26: per cell the VALID runs flagged, per code), from which a
run-level (cluster) bootstrap can be computed later without a change here:
- attackers: detection = DETECTED host-runs / host-runs whose replay predicts >= 1 challenge
  (a DETECTED host-run without a prediction is counted beside it); request-level challenge
  coverage = observed challenges / predicted challenges; FNR = false negatives / predicted
  challenges; throughput = successes / attacker span (validate_seed_run.attacker_throughput:
  the mean of the attacker processes' active windows, TOPO-02, owner 2026-10-19), pooled as
  sum of successes / sum of spans, also per attacker request and per attacker process
  (MH-08); on runs of a T level, the lost tokens attributed as the legit hosts' are (C2,
  attackers.lockout, per host too);
- legit: FPR-B (the primary false-positive metric, OD-4) = requests not served / requests
  sent, a delivery failure (AUD-01: a request the server verified valid whose verdict never
  reached the client) one of them, counted apart in delivery_failure_count (per cell, host
  and cohort, and over the VALID runs per arm in delivery_failure_count_by_arm); F-08
  (quick audit 2026-11-08): a run whose legit requests were sent and none completed is VALID
  (the validator flags it) and is pooled with FPR-B = 1.0; the cell's runs without a legit
  completion are listed apart in legit.zero_completion_runs (in FPR-B, VOID for other codes,
  and no legit request sent), present only when the cell has one;
  FPR-A = challenged Phase A requests / the legit Phase A requests the server saw;
  FPR-A_cross = challenges the replay does not predict / the same (plan §15.4; VALH-8,
  owner 2026-10-18), with the requests sent, seen by the server and never seen beside
  them; the end-to-end latency (total_duration_s); O4(b) (STATS-01, owner 2026-10-19) =
  the median end-to-end latency of the served challenged requests issued during the attack
  (the first to the last attacker issue time) over that of those issued before it
  (validate_seed_run.o4_samples), per cell over the default cohort, with the bootstrap
  interval (the official value, cells.<cell>.legit.end_to_end_during_over_before), and per
  cohort and per host without one (descriptive); the end-to-end latency in two strata (A25-22,
  end_to_end): challenged (a handle digest), with the bootstrap interval at cell and cohort
  level, and granted, while the pooled value (latency.total_duration_s) is kept, labelled
  descriptive; the legit outcomes (override 10, outcomes): the requests by outcome, the
  server's stale_epoch verdicts and, on runs of a T level, every lost token attributed eval-
  or proof-bound (validate_seed_run.lockout_attribution) with the remaining token lives; at
  L1-L3 the default cohort's outcomes are labelled "challenged-client cost at uniform T" and
  the quiet cohort's end-to-end latency "service availability";
- RED-4 (owner Q3, 2026-11-04: reported separately, no change to the server, the validator,
  the RF or src/): on the Apptainer runs of a T level only (execution_backend apptainer in
  the run manifest, a defended run with a t_level; every other aggregate, v10 and Docker,
  is unchanged), successes_by_kind splits the attackers' successes into the unchallenged
  grants (completed_granted) and the redeemed (challenge-solved, completed_redeemed) ones:
  their counts over the rows the throughput counts, per attacker request, per second (over
  the same spans as the throughput) and the granted share of the successes, per run
  (values.successes_by_kind.attackers), per host and per cell; and the legit requests'
  granted and redeemed rates per request sent and the granted share of the served ones,
  per run (values.successes_by_kind.legit), cell, host and cohort. granted + redeemed must
  be the throughput's successes of every attacker host and run (else AGGREGATE_MISMATCH);
- the server's invalid verdicts (CRYPTO-1, owner 2026-10-19), by reason: a legit one is an
  infrastructure rejection of an honest solver (Equi-X native_unavailable, for example),
  an FPR-B event counted beside FPR-B in every legit block (infrastructure_rejections); the
  attackers' in every attacker block (invalid_verdicts);
- the Phase A lag (VAL-08, owner 2026-10-19): each run's largest end-minus-accept (the
  validator's) and per cell the largest over its VALID runs and the VALID runs flagged above
  epsilon/2 (runs.phase_a_lag), for the server runbook's Step 10;
- replay mismatches (VAL-04, owner 2026-10-19): per run, host and cell, by role and
  direction (the validator's security_outcome.replay.by_role and its hosts'
  replay.by_direction); O4(a) on the legit ones in either direction, FAIL on any (plan §7);
- every rate per request and per host-run, with the one-sided 95 % zero-event upper bound
  1 - 0.05^(1/n) when it counts no event (None otherwise) and the two-sided 95 %
  Clopper-Pearson interval when it is a proportion (events <= trials);
- latency per role: VDF eval_duration_s, proof_duration_s, solve_wall_s; PoW
  time_to_first_solution_s (primary), solve_wall_s and post_winner_drain_s =
  solve_wall_s - time_to_first_solution_s; n, median, p95, q1, q3 (nearest rank), IQR, mean
  and the bootstrap 95 % interval of the median;
- scaling: PoW S(k) = median T(1) / median T(k) of time_to_first_solution_s with its bootstrap
  interval (the k = 1 and k cells resampled independently), the mean ratio and E(k) = S(k)/k;
  VDF per_instance_latency_ratio = median eval(k) / median eval(1) and throughput_ratio =
  X(k) / X(1), and no speedup or efficiency field (O9);
- the Reduction Factor per arm, k and T level (AGG-6, owner 2026-10-18; D3 (a): against the
  arm's own defense-off baseline of its attacker structure, reused across T, never another
  arm's): the VALID defense-off and
  defended runs paired per RUN_IDX (a re-run of a VOID run keeps the RUN_IDX of the run it
  replaces; a VOID run is listed in excluded_void, never paired; a RUN_IDX with more than
  one VALID run on a side is refused, RF_PAIR_AMBIGUOUS), each pair's RF
  (reduction_factor.reduction_factor with allow_infinite: +inf when the defended run
  served no attacker request and its pair served some) with its per-host throughputs, the
  median of the pairs' RFs and its bootstrap interval, infinite RFs included (written as
  the JSON token Infinity, which Python's json reads as float('inf')), and the counts:
  pairs, computed, infinite, refused by code, unpaired VALID runs, excluded VOID runs.

Owner decision of 2026-10-15 (C7a items 1-9): the percentile bootstrap, B = 10 000
replicates, seed 0, recorded in the output. Each statistic draws its own replicates from a
fresh random.Random(seed): every sample is sorted, then resampled with replacement
(Random.choices); the interval is the 2.5 % and 97.5 % nearest-rank percentiles of the B
replicate values, the tails taken in exact arithmetic (ranks 250 and 9 750 of 10 000;
AGG-5, owner 2026-10-18). Standard library only.
"""

import argparse
import collections
import datetime
import hashlib
import json
import math
import os
import random
import statistics
import sys

SEED_LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'lib')
if os.path.isdir(SEED_LIB) and SEED_LIB not in sys.path:
    sys.path.insert(0, SEED_LIB)
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import bootstrap_bounds  # noqa: E402
import reduction_factor as rf  # noqa: E402
import seed_arms  # noqa: E402
import validate_seed_run as vsr  # noqa: E402

# 2 (B2, W7): the T level as a cell dimension, the RF per arm (D3 (a)), the legit end-to-end
# strata and outcomes, and the runs' flags
SCHEMA = "seed-campaign-aggregate/2"
# the checkout whose repository-relative run directories the indexes list (the validator's)
REPO_ROOT = vsr.REPO_ROOT
RUNS_INDEX = os.path.join(os.path.dirname(HERE), "tools", "runs_index.py")
PROFILES = ("campaign", "smoke", "pilot")          # pilot: schema 7's (C2)
# owner, 2026-10-15 (C7a item 1): the percentile bootstrap, B = 10 000, seed 0
BOOTSTRAP_REPLICATES = 10_000
BOOTSTRAP_SEED = 0
# AGG-5 (owner, 2026-10-18): each tail in exact arithmetic, so the bounds are the documented
# nearest-rank 2.5 % and 97.5 %: ranks 250 and 9 750 of 10 000. STATS-05 (owner, 2026-10-19):
# the one rule of the aggregator and the calibration check (lib/bootstrap_bounds)
CONFIDENCE = bootstrap_bounds.CONFIDENCE
TAIL = bootstrap_bounds.TAIL
# the run manifest keys one aggregate never mixes (plan N1; C7a item 7: every run with a
# readable manifest, VOID ones included)
PROVENANCE_KEYS = ("campaign_manifest_sha256", "results_class", "results_host_class",
                   "host_fingerprint", "git_head", "foundation_commit", "topology_sha256",
                   "cpu_map_sha256", "calcheck_run_dir", "campaign_profile")
# C2 (pending item 16, W10): the T-level record of time-bounded runs, never mixed either; in
# the provenance only when the runs record one (a v10 aggregate is unchanged)
T_LEVEL_PROVENANCE_KEYS = ("t_level_record_id", "t_level_record_sha256")
# plan §9: the isolation mode (missing = systemd-scope) and the isolation policy's signature
ISOLATION_PROVENANCE_KEYS = ("isolation_mode", "isolation_signature")
# fix round 2 (R1R-3): the driver's mark, written just before up, and the category of a run
# without it (MANDATE §9.4 F: a candidate that never starts is not a VOID run)
UP_STARTED_KEY = "up_started"
NOT_STARTED = "NOT_STARTED"


def never_started(m):
    """An Apptainer run's manifest without up_started=1 (a Docker run records no
    execution_backend: always started, as before)."""
    return m is not None and m.get("execution_backend") is not None \
        and m.get(UP_STARTED_KEY) != "1"
# an index arm and the (arm, defense) its run manifest records; D3 (a): each arm's defense-off
# runs are its own index arm (the PoW ones from the v11 tooling)
INDEX_ARMS = {"vdf": ("vdf", "on"), "vdf-defense-off": ("vdf", "off"),
              "hashcash": ("hashcash", "on"), "hashcash-defense-off": ("hashcash", "off"),
              "equix": ("equix", "on"), "equix-defense-off": ("equix", "off")}
DEFENSE_OFF_ARM = "vdf-defense-off"
DEFENSE_OFF_ARMS = {index: arm for index, (arm, defense) in INDEX_ARMS.items()
                    if defense == "off"}
# override 10 (batch brief, 2026-10-26): the legit labels at L1-L3, verbatim
LABELLED_LEVELS = seed_arms.T_LEVELS[1:]
CHALLENGED_COST_LABEL = "challenged-client cost at uniform T"
SERVICE_AVAILABILITY_LABEL = "service availability"
QUIET_COHORT = "quiet"                  # the v11 cohort below the rate threshold (W10, OD-3 b)
# A25-22: the pooled end-to-end latency mixes the two strata
POOLED_LABEL = ("descriptive: pools the challenged and the granted requests (A25-22); the "
                "strata are end_to_end")
STALE_REASON = "stale_epoch"            # both servers' verdict reason for an expired token
LATENCY_METRICS = {"vdf": ("eval_duration_s", "proof_duration_s", "solve_wall_s"),
                   "pow": ("time_to_first_solution_s", "solve_wall_s", "post_winner_drain_s")}
END_TO_END = "total_duration_s"         # OD-4: the legit end-to-end latency
# STATS-01 (owner, 2026-10-19): the cohort whose O4 is the official value (with its interval)
OFFICIAL_O4_COHORT = seed_arms.DEFAULT_COHORT
PHASE_A_CORRELATION = vsr.PHASE_A_CORRELATION          # STATS-06: the validator's
SCALING_METRIC = {"vdf": "eval_duration_s", "pow": "time_to_first_solution_s"}
# RED-4 (owner Q3): the backend whose runs of a T level split their successes by kind
SUCCESS_SPLIT_BACKEND = "apptainer"
GRANTED, REDEEMED = vsr.SUCCESS             # completed_granted, completed_redeemed
SUCCESSES_BY_KIND_METHOD = (
    "RED-4 (owner Q3, 2026-11-04): on the Apptainer runs of a T level, the successes split "
    "by kind: an attacker success is an unchallenged grant (completed_granted: the server's "
    "rate rule let the request through without a challenge) or redeemed (completed_redeemed: "
    "a challenge solved), counted over the rows the throughput counts (a time-bounded run: "
    "those that ended inside their process's steady window), per attacker request, per "
    "second over the throughput's spans and as the granted share of the successes, per run, "
    "host and cell; granted + redeemed = the throughput's successes of every attacker host "
    "and run. The legit requests' granted and redeemed per request sent and the granted share "
    "of the served ones, per run, cell, host and cohort. Reporting only: the throughput, FPR, "
    "RF and the validator are unchanged")


class AggregateError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code


_finite = vsr._finite


def _progress(text):
    print(f"[aggregate] {text}", file=sys.stderr)


# --- statistics ---------------------------------------------------------------------------

nearest_rank = bootstrap_bounds.nearest_rank         # C4's p95; C7a item 3; STATS-05


def bootstrap_ci(statistic, samples, *, replicates=None, seed=None, allow_infinite=False):
    """The percentile bootstrap interval of ``statistic(*samples)`` (C7a items 1, 2): each
    replicate resamples every sample, sorted, with replacement (random.Random(seed).choices,
    the samples in order), and the interval is the nearest-rank 2.5 % and 97.5 % percentiles
    of the replicate values (ranks 250 and 9 750 of 10 000: TAIL). None when a sample is
    empty or a replicate has no value; with ``allow_infinite`` (AGG-6) a replicate value
    may be +inf, never NaN."""
    replicates = BOOTSTRAP_REPLICATES if replicates is None else replicates
    rng = random.Random(BOOTSTRAP_SEED if seed is None else seed)
    samples = [sorted(s) for s in samples]
    if not replicates or any(not s for s in samples):
        return None
    choices, values = rng.choices, []
    for _ in range(replicates):
        value = statistic(*(choices(s, k=len(s)) for s in samples))
        if value is None or math.isnan(value) or (math.isinf(value) and not allow_infinite):
            return None
        values.append(value)
    values.sort()
    return bootstrap_bounds.percentile_interval(values)


def median_ratio(a, b):
    """median(a) / median(b), None when the denominator is 0."""
    denominator = statistics.median(b)
    return statistics.median(a) / denominator if denominator else None


def describe(values, *, ci=True):
    """n, median, p95, q1, q3 (nearest rank), IQR, mean and, with ``ci``, the bootstrap
    95 % interval of the median of finite ``values``."""
    xs = sorted(x for x in values if _finite(x))
    if not xs:
        return {"n": 0, "median": None, "p95": None, "q1": None, "q3": None, "iqr": None,
                "mean": None, "median_ci95": None}
    q1, q3 = nearest_rank(xs, 0.25), nearest_rank(xs, 0.75)
    return {"n": len(xs), "median": statistics.median(xs), "p95": nearest_rank(xs, 0.95),
            "q1": q1, "q3": q3, "iqr": q3 - q1, "mean": statistics.fmean(xs),
            "median_ci95": bootstrap_ci(statistics.median, [xs]) if ci else None}


def zero_event_upper_95(trials):
    """§15.4: the one-sided 95 % upper bound of a rate with 0 events in ``trials`` trials."""
    return 1.0 - 0.05 ** (1.0 / trials) if trials else None


def _betacf(a, b, x):
    """Continued fraction of the regularized incomplete beta function (modified Lentz;
    mirrored from experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py, more iterations for
    large counts)."""
    tiny = 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 100_000):
        m2 = 2 * m
        for aa in (m * (b - m) * x / ((qam + m2) * (a + m2)),
                   -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))):
            d = 1.0 + aa * d
            d = 1.0 / (d if abs(d) > tiny else tiny)
            c = 1.0 + aa / c
            c = c if abs(c) > tiny else tiny
            h *= d * c
        if abs(d * c - 1.0) < 1e-15:
            return h
    raise ArithmeticError("incomplete beta continued fraction did not converge")


def regularized_beta(a, b, x):
    """I_x(a, b), the regularized incomplete beta function."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    front = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
                     + a * math.log(x) + b * math.log1p(-x))
    if x < (a + 1.0) / (a + b + 2.0):
        return front * _betacf(a, b, x) / a
    return 1.0 - front * _betacf(b, a, 1.0 - x) / b


def beta_quantile(p, a, b):
    """The x with I_x(a, b) = p, by bisection."""
    lo, hi = 0.0, 1.0
    for _ in range(200):
        mid = (lo + hi) / 2.0
        lo, hi = (mid, hi) if regularized_beta(a, b, mid) < p else (lo, mid)
    return (lo + hi) / 2.0


def clopper_pearson(events, trials):
    """The two-sided 95 % Clopper-Pearson interval of ``events`` in ``trials`` (C7a item 8);
    None without trials or when the count is not a proportion (events > trials)."""
    if not trials or not 0 <= events <= trials:
        return None
    alpha = 1.0 - CONFIDENCE
    lo = 0.0 if events == 0 else beta_quantile(alpha / 2, events, trials - events + 1)
    hi = 1.0 if events == trials else beta_quantile(1 - alpha / 2, events + 1, trials - events)
    return [lo, hi]


def rate(events, trials):
    """A rate with its zero-event bound (0 events only) and its Clopper-Pearson interval."""
    return {"events": events, "trials": trials,
            "rate": events / trials if trials else None,
            "zero_event_upper_95": zero_event_upper_95(trials) if events == 0 else None,
            "clopper_pearson_95": clopper_pearson(events, trials)}


# --- the indexes and the runs -------------------------------------------------------------

def load_indexes(paths):
    """[(index path, experiment, entry)] of every index, in order (runs_index.load)."""
    module = vsr._load(RUNS_INDEX, "runs_index_for_aggregate")
    entries, seen = [], set()
    for path in paths:
        try:
            index = module.load(path)
        except module.RunsIndexError as exc:
            raise AggregateError("AGGREGATE_INDEX_INVALID", str(exc)) from None
        if index is None:
            raise AggregateError("AGGREGATE_INDEX_INVALID", f"no index {path}")
        for entry in index["runs"]:
            rel = entry.get("run_dir")
            parts = rel.split("/") if isinstance(rel, str) else []
            if not parts or os.path.isabs(rel) or ".." in parts or "" in parts:
                raise AggregateError("AGGREGATE_INDEX_INVALID",
                                     f"{path}: run directory {rel!r} is not repository-relative")
            if rel in seen:
                raise AggregateError("AGGREGATE_INDEX_INVALID", f"{rel} is listed twice")
            if entry.get("arm") not in INDEX_ARMS or type(entry.get("k")) is not int:
                raise AggregateError("AGGREGATE_INDEX_INVALID",
                                     f"{path}: {rel}: arm {entry.get('arm')!r} / k "
                                     f"{entry.get('k')!r}")
            seen.add(rel)
            entries.append((path, index.get("experiment"), entry))
    if not entries:
        raise AggregateError("AGGREGATE_NO_RUNS", "the indexes list no run")
    return entries


def validate_run(run_dir, profile):
    """The validator's verdict on one run (validated again: D-MH-7)."""
    return vsr.validate(run_dir, "attack", profile)


def check_index_agreement(entry, m):
    """C7a item 7: the index's arm and k are the run manifest's."""
    want = INDEX_ARMS[entry["arm"]]
    got = (m.get("arm"), m.get("defense"))
    if got != want or m.get("attacker_k") != str(entry["k"]):
        raise AggregateError("AGGREGATE_INDEX_MISMATCH",
                             f"{entry['run_dir']}: the index says arm {entry['arm']} k "
                             f"{entry['k']}; the run manifest says arm {got[0]!r} defense "
                             f"{got[1]!r} attacker_k {m.get('attacker_k')!r}")


def check_provenance(runs):
    """{key: value} of PROVENANCE_KEYS, equal in every run with a readable manifest, and of
    T_LEVEL_PROVENANCE_KEYS when a run records one (C2)."""
    readable = [r for r in runs if r["manifest"] is not None]
    common = {}
    recorded = [key for key in T_LEVEL_PROVENANCE_KEYS
                if any(key in r["manifest"] for r in readable)]
    for key in PROVENANCE_KEYS + tuple(recorded):
        values = {r["manifest"].get(key) for r in readable}
        if len(values) > 1:
            raise AggregateError("AGGREGATE_MIXED_PROVENANCE",
                                 f"{key} differs between runs: "
                                 + ", ".join(sorted(repr(v) for v in values)))
        common[key] = values.pop() if values else None
    # plan §9: one isolation mode and policy per dataset; in the provenance only when a run
    # records one (an aggregate of earlier runs is unchanged)
    # fix round 2 (R1R-3): the mode over every run; the signature over the runs that record
    # one (a run VOID at up never read it; a started slurm-step run without one is VOID)
    if any(key in r["manifest"] for r in readable for key in ISOLATION_PROVENANCE_KEYS):
        for key, default in zip(ISOLATION_PROVENANCE_KEYS, ("systemd-scope", None)):
            values = {r["manifest"].get(key, default) for r in readable
                      if default is not None or key in r["manifest"]}
            if len(values) > 1:
                raise AggregateError("AGGREGATE_MIXED_PROVENANCE",
                                     f"{key} differs between runs (no mixed isolation modes): "
                                     + ", ".join(sorted(repr(v) for v in values)))
            common[key] = values.pop() if values else None
    return common


def check_eligibility(runs, profile):
    """Plan N1: under the campaign profile every run with a readable manifest is campaign
    data (the validator's campaign_eligible)."""
    if profile != "campaign":
        return
    for r in runs:
        if r["manifest"] is not None and r["out"]["report"].get("campaign_eligible") is not True:
            raise AggregateError("AGGREGATE_RUN_INELIGIBLE",
                                 f"{r['run_dir']} is not campaign-eligible "
                                 f"(campaign_eligible="
                                 f"{r['out']['report'].get('campaign_eligible')!r})")


def check_levels(runs):
    """B2: a T level (t_level) is a cell dimension of the runs that carry one, so the defended
    runs with a readable manifest carry one all or none (a defense-off run has none: D5 reuses
    one baseline across T)."""
    defended = [r for r in runs if r["manifest"] is not None and r["arm"] not in DEFENSE_OFF_ARMS]
    leveled = [r for r in defended if r["t_level"] is not None]
    if leveled and len(leveled) != len(defended):
        raise AggregateError("AGGREGATE_MIXED_PROVENANCE",
                             f"t_level: {len(leveled)} of the {len(defended)} defended runs carry "
                             f"a T level")


def splits_successes(r):
    """RED-4 (owner Q3): whether run ``r`` reports its successes by kind (successes_by_kind):
    a run of the Apptainer driver (its run manifest's execution_backend) at a T level (the
    run's cell level, B2: a defended run's t_level; a defense-off run has none). A v10 or
    Docker run never does, so its aggregate is unchanged."""
    m = r["manifest"]
    return m is not None and r["t_level"] is not None and \
        m.get("execution_backend") == SUCCESS_SPLIT_BACKEND


def cell_name(arm, k, level=None):
    """A cell's name: <arm>/k=<k>, and /<level> for a cell of a T level (B2)."""
    return f"{arm}/k={k}" if level is None else f"{arm}/k={k}/{level}"


def _cell_order(key):
    """The cells' order: arm, k, then T level (a cell without one first)."""
    arm, k, level = key
    return arm, k, level or ""


def latency_values(rows, arm_kind, role):
    """{metric: [values]} of one host's client rows: a challenged row's finite solve values;
    on the PoW arms the first-solution time and the drain of a redeemed row (C7a item 6); for
    a legit host also the end-to-end latency of a served request (OD-4)."""
    challenged = [r for r in rows if r.get("handle_digest")]
    out = {}
    if arm_kind == "vdf":
        for key in LATENCY_METRICS["vdf"]:
            out[key] = [r[key] for r in challenged if _finite(r.get(key))]
    else:
        ttf, drain = [], []
        for r in rows:
            metrics = r.get("backend_metrics")
            t = metrics.get("time_to_first_solution_s") if isinstance(metrics, dict) else None
            if r.get("outcome") != "completed_redeemed" or not _finite(t):
                continue
            ttf.append(t)
            if _finite(r.get("solve_wall_s")):
                drain.append(r["solve_wall_s"] - t)
        out["time_to_first_solution_s"] = ttf
        out["solve_wall_s"] = [r["solve_wall_s"] for r in challenged if _finite(r.get("solve_wall_s"))]
        out["post_winner_drain_s"] = drain
    if role == "legit":
        out[END_TO_END] = [r[END_TO_END] for r in rows
                           if r.get("outcome") in vsr.SUCCESS and _finite(r.get(END_TO_END))]
    return out


def end_to_end_strata(rows):
    """A25-22: a legit host's served requests' end-to-end latency in two strata, challenged (a
    handle digest) and granted (none); together they are latency_values's pooled list."""
    served = [r for r in rows if r.get("outcome") in vsr.SUCCESS and _finite(r.get(END_TO_END))]
    return {"challenged": [r[END_TO_END] for r in served if r.get("handle_digest")],
            "granted": [r[END_TO_END] for r in served if not r.get("handle_digest")]}


def lockout_values(rows, stale, *, epoch_s, c_client):
    """D4 and override 10: one legit host-run's challenged requests (attempts), those redeemed,
    those that lost their token by attribution kind and source
    (validate_seed_run.lockout_attribution, B1) and every challenged request's remaining token
    life at issue. ``stale``: the handle digests whose verdict is stale_epoch. A lost request
    without a token bucket, which lockout_attribution does not attribute (None), counts as
    unattributed, so every lost token is counted."""
    attempts = [r for r in rows if r.get("handle_digest")]
    by_kind, by_source, lives = collections.Counter(), collections.Counter(), []
    for r in attempts:
        if r.get("token_ts_bucket") is not None:
            lives.append(vsr.token_expiry_wall(r["token_ts_bucket"], epoch_s) - r["issue_ts_wall"])
        lost = r["handle_digest"] in stale
        got = vsr.lockout_attribution(r, epoch_s=epoch_s, stale=lost, c_client=c_client)
        if got is None and lost:
            got = {"kind": vsr.LOCKOUT_UNATTRIBUTED, "source": None}
        if got is not None:
            by_kind[got["kind"]] += 1
            if got["source"] is not None:
                by_source[got["source"]] += 1
    return {"attempts": len(attempts),
            "redeemed": sum(1 for r in attempts if r.get("outcome") == "completed_redeemed"),
            "lost_token": sum(by_kind.values()), "by_kind": dict(sorted(by_kind.items())),
            "by_source": dict(sorted(by_source.items())), "remaining_life_s": lives}


def success_counts(processes, tp, *, timed):
    """RED-4: {"granted": n, "redeemed": n} of one attacker host's processes ({process:
    rows}) over the rows its throughput ``tp`` counts: every row of a count-based run; of a
    time-bounded one (``timed``) the rows that ended inside their process's steady window
    (the windows ``tp``, validate_seed_run.attacker_throughput_steady's, gives)."""
    counts = {"granted": 0, "redeemed": 0}
    for proc, rows in processes.items():
        if timed:
            window = (tp["processes"].get(proc) or {}).get("window")
            if window is None:
                continue
            lo, hi = window
            rows = [r for r in rows if _finite(r.get("terminal_ts_wall"))
                    and lo <= r["terminal_ts_wall"] <= hi]
        counts["granted"] += sum(1 for r in rows if r.get("outcome") == GRANTED)
        counts["redeemed"] += sum(1 for r in rows if r.get("outcome") == REDEEMED)
    return counts


def run_values(run_dir, m, out, arm_kind, *, split_successes=False):
    """The values one VALID run contributes to its cell: per host the counts of its record
    (report.hosts), its throughput and latencies from its client rows; for a legit host also
    its end-to-end strata, its outcomes and, on a run of a T level, its lost tokens attributed
    (owner condition 1 of the B1/C2 answer: a v10 run aggregates the same with or without the
    clients' new row fields). With ``split_successes`` (RED-4, splits_successes) also every
    attacker host's successes by kind (successes_by_kind; the run's: run_successes_by_kind)."""
    v = vsr.Validation(run_dir, "attack")
    hosts = vsr.check_host_map(v, m)
    records = vsr.load_clients(v, m, hosts)
    if hosts is None or v.voids:
        raise AggregateError("AGGREGATE_MISMATCH", f"{run_dir}: VALID, but its host map or "
                                                   f"client rows do not load ({v.voids})")
    level, stale, epoch_s = m.get("t_level"), collections.defaultdict(set), None
    if level is not None:
        try:
            epoch_s = float(m["epoch_duration"])
        except (KeyError, TypeError, ValueError):
            epoch_s = None
        if epoch_s is None or not (math.isfinite(epoch_s) and epoch_s > 0):
            raise AggregateError("AGGREGATE_MISMATCH",
                                 f"{run_dir}: VALID at T level {level!r}, but its epoch_duration "
                                 f"{m.get('epoch_duration')!r} is not a duration")
        # the handles each IP's tokens expired on: the servers' stale_epoch verdicts
        for row in vsr._read_verdict_rows(v):
            if row.get("reason") == STALE_REASON:
                stale[row.get("ip")].add(row.get("handle_digest"))
    rows_of = collections.defaultdict(list)
    procs_of = collections.Counter()
    # TOPO-02: a host's throughput counts each of its processes over its own active window
    process_rows = collections.defaultdict(dict)
    for proc, (_role, rows) in records.items():
        rows_of[hosts["procs"].get(proc)].extend(rows)
        procs_of[hosts["procs"].get(proc)] += 1
        process_rows[hosts["procs"].get(proc)][proc] = rows
    # O4's attack window, the validator's (STATS-01)
    window = vsr.attack_issue_window(r for h in hosts["clients"] if h["role"] == "attacker"
                                     for r in rows_of[h["name"]])
    # W5: a time-bounded run's attacker throughput is the steady one (the validator's block,
    # from schema 7), per host with its warm-up and duration
    steady = out["report"].get("attacker_throughput_steady")
    if vsr.time_bounded(m) and steady is None:
        raise AggregateError("AGGREGATE_MISMATCH", f"{run_dir}: a time-bounded run without a "
                                                   f"steady attacker throughput")
    values = {}
    for rec in out["report"]["hosts"]:
        name, role = rec["host"], rec["role"]
        rows = rows_of[name]
        entry = {"role": role, "class": rec["class"],
                 "latency": latency_values(rows, arm_kind, role),
                 # VAL-04: the host's replay mismatches by direction (the validator's)
                 "replay_mismatches": dict(rec["replay"]["by_direction"]),
                 # CRYPTO-1: the server's invalid verdicts for the host's IP, by reason
                 "invalid_verdicts_by_reason": dict(
                     rec["server"]["verdicts"]["invalid_by_reason"])}
        if role == "attacker":
            tp = vsr.attacker_throughput(process_rows[name]) if not vsr.time_bounded(m) else \
                vsr.attacker_throughput_steady(process_rows[name], warmup_s=steady["warmup_s"],
                                               duration_s=steady["duration_s"])
            entry.update(predicted_challenges=rec["replay"]["predicted_challenges"],
                         observed_challenges=rec["replay"]["observed_challenges"],
                         false_negatives=rec.get("false_negatives", 0),
                         throughput={"requests": tp["requests"], "successes": tp["successes"],
                                     "span_s": tp["span_s"], "processes": procs_of[name]})
            if split_successes:
                # RED-4: the unchallenged grants and the redeemed among the same successes
                entry["successes_by_kind"] = success_counts(process_rows[name], tp,
                                                            timed=vsr.time_bounded(m))
            if level is not None:
                # C2 (pending item 15): the attackers' lost tokens too, on a run of a T level
                entry["lockout"] = lockout_values(rows, stale[rec["ip"]], epoch_s=epoch_s,
                                                  c_client=m.get("c_client_s_per_squaring"))
        else:
            # O4(b) (STATS-01): the host's served challenged requests, the validator's samples
            before, during = vsr.o4_samples(rows, window)
            client = rec["client"]
            entry.update(cohort=rec.get("cohort"), requests=rec["client"]["rows"],
                         phase_a=rec["server"]["phase_a"],
                         fpr_b_events=(rec.get("false_positive") or {}).get("events", 0),
                         delivery_failures=rec["delivery_failures"],
                         challenged=rec["client"]["challenged"],
                         cross_events=(rec.get("cross_penalised") or {}).get("events", 0),
                         before_attack=before, during_attack=during,
                         end_to_end=end_to_end_strata(rows),
                         # override 10: the host's requests by outcome (the validator's counts)
                         outcomes={"granted": client["granted"], "redeemed": client["redeemed"],
                                   "denied": client["denied"],
                                   "unserved": dict(client["unserved"])},
                         lockout=None if level is None else lockout_values(
                             rows, stale[rec["ip"]], epoch_s=epoch_s,
                             c_client=m.get("c_client_s_per_squaring")))
        values[name] = entry
    tp = steady if vsr.time_bounded(m) else out["report"]["attacker_throughput"]
    attacker_procs = sum(n for h, n in procs_of.items() if values.get(h, {}).get("role")
                         == "attacker")
    return {"attacker_throughput": {"requests": tp["requests"], "successes": tp["successes"],
                                    "span_s": tp["span_s"], "processes": attacker_procs},
            "delivery_failure_count": out["report"]["delivery_failure_count"],
            # VAL-04: the run's replay mismatches by role and direction (the validator's)
            "replay_mismatches": {role: dict(counts) for role, counts in
                                  out["report"]["security_outcome"]["replay"]["by_role"].items()},
            # VAL-08: the run's largest Phase A end-minus-accept (the validator's)
            "phase_a_lag_max_s":
                out["report"]["security_outcome"]["replay"]["phase_a_lag"]["max_s"],
            # W3b (override 1): the server's load in the steady window (the validator's guard;
            # None without one, as in every v10 run) and each attacker process's throughput
            "server_load": out["report"].get("server_load"),
            "process_throughputs": dict(tp.get("process_throughputs") or {}),
            "hosts": values}


def check_pooled(run_dir, out, values):
    """N8: the validator's run-level totals are the sums over the run's host records."""
    hosts = values["hosts"].values()
    attackers = [h for h in hosts if h["role"] == "attacker"]
    legit = [h for h in hosts if h["role"] == "legit"]
    outcome = out["report"]["security_outcome"]
    pairs = {
        "security_outcome.fpr_b_events": (outcome["fpr_b_events"],
                                          sum(h["fpr_b_events"] for h in legit)),
        "delivery_failure_count": (out["report"]["delivery_failure_count"],
                                   sum(h["delivery_failures"] for h in legit)),
        "security_outcome.fpr_a_cross_events": (outcome["fpr_a_cross_events"],
                                                sum(h["cross_events"] for h in legit)),
        "security_outcome.false_negatives": (outcome["false_negatives"],
                                             sum(h["false_negatives"] for h in attackers)),
        "aggregates.attackers.detected": (out["report"]["aggregates"]["attackers"]["detected"],
                                          sum(h["class"] == "DETECTED" for h in attackers)),
        "attacker_throughput.successes": (values["attacker_throughput"]["successes"],
                                          sum(h["throughput"]["successes"] for h in attackers)),
        "attacker_throughput.requests": (values["attacker_throughput"]["requests"],
                                         sum(h["throughput"]["requests"] for h in attackers))}
    # VAL-04: the run's replay mismatches by role and direction are its hosts' sums
    for role, group in (("attacker", attackers), ("legit", legit)):
        for direction, pooled in values["replay_mismatches"][role].items():
            pairs[f"security_outcome.replay.by_role.{role}.{direction}"] = (
                pooled, sum(h["replay_mismatches"][direction] for h in group))
    for field, (pooled, summed) in pairs.items():
        if pooled != summed:
            raise AggregateError("AGGREGATE_MISMATCH", f"{run_dir}: {field} is {pooled}, the "
                                                       f"sum over its hosts {summed}")


def run_successes_by_kind(run_dir, values):
    """RED-4 (owner Q3): a run's successes by kind (successes_by_kind) from its attacker hosts'
    counts (run_values with split_successes) and its legit hosts' outcomes. granted + redeemed
    must be the throughput's successes of every attacker host and of the run, else the run is
    refused (AGGREGATE_MISMATCH)."""
    hosts = values["hosts"]
    attackers = [(name, h) for name, h in sorted(hosts.items()) if h["role"] == "attacker"]
    pairs = [(f"hosts.{name}", h["successes_by_kind"], h["throughput"]["successes"])
             for name, h in attackers]
    counts = {kind: sum(h["successes_by_kind"][kind] for _n, h in attackers)
              for kind in ("granted", "redeemed")}
    pairs.append(("attacker_throughput", counts, values["attacker_throughput"]["successes"]))
    for where, got, successes in pairs:
        if got["granted"] + got["redeemed"] != successes:
            raise AggregateError("AGGREGATE_MISMATCH",
                                 f"{run_dir}: {where}: granted {got['granted']} + redeemed "
                                 f"{got['redeemed']} is not the throughput's {successes} "
                                 f"successes")
    return {"attackers": attacker_successes_by_kind([dict(values["attacker_throughput"],
                                                          **counts)]),
            "legit": legit_successes_by_kind([h for h in hosts.values()
                                              if h["role"] == "legit"])}


# --- pooling ------------------------------------------------------------------------------

def attacker_successes_by_kind(parts):
    """RED-4: the unchallenged grants and the redeemed among the attacker successes of
    ``parts`` (each a throughput part, {requests, successes, span_s, ...}, with its granted and
    redeemed counts): their counts, their rates per attacker request, per second (pooled as
    throughput's: over the parts with a span, sum of counts / sum of spans) and the granted
    share of the successes."""
    timed = [p for p in parts if _finite(p["span_s"]) and p["span_s"] > 0]
    span = sum(p["span_s"] for p in timed)
    requests = sum(p["requests"] for p in parts)
    successes = sum(p["successes"] for p in parts)
    block = {"requests": requests, "successes": successes}
    for kind in ("granted", "redeemed"):
        block[kind] = sum(p[kind] for p in parts)
    for kind in ("granted", "redeemed"):
        block[f"{kind}_per_request"] = rate(block[kind], requests)
        block[f"{kind}_per_s"] = sum(p[kind] for p in timed) / span if span else None
    block["granted_share"] = rate(block["granted"], successes)
    return block


def legit_successes_by_kind(entries):
    """RED-4: the legit requests of host-runs ``entries`` granted (unchallenged) and redeemed
    (their outcomes, the validator's counts): their rates per request sent and the granted
    share of the served (granted + redeemed) ones."""
    requests = sum(e["requests"] for e in entries)
    granted = sum((e.get("outcomes") or {}).get("granted", 0) for e in entries)
    redeemed = sum((e.get("outcomes") or {}).get("redeemed", 0) for e in entries)
    return {"requests_sent": requests, "granted": granted, "redeemed": redeemed,
            "granted_per_request": rate(granted, requests),
            "redeemed_per_request": rate(redeemed, requests),
            "granted_share": rate(granted, granted + redeemed)}


def throughput(parts):
    """Pooled throughput (C7a item 4): sum of successes / sum of spans of the runs with a
    span; also per attacker request and per attacker process (MH-08)."""
    timed = [p for p in parts if _finite(p["span_s"]) and p["span_s"] > 0]
    successes = sum(p["successes"] for p in timed)
    span = sum(p["span_s"] for p in timed)
    process_span = sum(p["span_s"] * p["processes"] for p in timed)
    requests = sum(p["requests"] for p in parts)
    served = sum(p["successes"] for p in parts)
    return {"runs": len(parts), "runs_without_span": len(parts) - len(timed),
            "requests": requests, "successes": served, "span_s": span,
            "successes_per_s": successes / span if span else None,
            "successes_per_request": served / requests if requests else None,
            "successes_per_s_per_process": successes / process_span if process_span else None}


def latencies(entries, *, ci):
    metrics = {}
    for e in entries:
        for key, xs in e["latency"].items():
            metrics.setdefault(key, []).extend(xs)
    return {key: describe(xs, ci=ci) for key, xs in metrics.items()}


def replay_mismatches(entries):
    """VAL-04: the replay mismatches of host-runs ``entries``, summed by direction
    (predicted_not_observed: the replay predicts a challenge the server did not issue;
    observed_not_predicted: the server challenged where the replay predicts none)."""
    return {direction: sum(e["replay_mismatches"][direction] for e in entries)
            for direction in vsr.REPLAY_DIRECTIONS}


def phase_a_lag(valid):
    """VAL-08 (owner, 2026-10-19): the largest Phase A end-minus-accept over the VALID runs
    ``valid`` (a run above epsilon is VOID) and how many of them the validator flagged above
    epsilon/2, for the server runbook's review at configuration 1."""
    lags = [r["values"]["phase_a_lag_max_s"] for r in valid
            if r["values"]["phase_a_lag_max_s"] is not None]
    return {"max_s": max(lags, default=None), "epsilon_s": vsr.REPLAY_EPSILON_S,
            "flag_threshold_s": vsr.PHASE_A_LAG_FLAG_S,
            "runs_above_half_epsilon": sum(1 for x in lags if x > vsr.PHASE_A_LAG_FLAG_S)}


def phase_a_void_runs(runs, role):
    """STATS-06 (owner, 2026-10-19): the cell's VOID runs in which a host of ``role`` failed
    its Phase A correlation (the validator's per-host correlation booleans: challenged_equal,
    granted_equal, issued_equal), per VOID code, and the runs with any. A Phase A reply lost
    after the server decided VOIDs its run this way: the run is re-run, and that failure never
    enters FPR-B, so the count stands beside it."""
    out = dict.fromkeys(("runs",) + tuple(PHASE_A_CORRELATION), 0)
    for r in runs:
        if r["status"] == "RUN_VALID":
            continue
        hosts = [h for h in ((r.get("out") or {}).get("report") or {}).get("hosts") or []
                 if h.get("role") == role and h.get("class") != "NO_TRAFFIC"]
        failed = [code for code, key in PHASE_A_CORRELATION.items()
                  if any((h.get("correlation") or {}).get(key) is False for h in hosts)]
        out["runs"] += bool(failed)
        for code in failed:
            out[code] += 1
    return out


def zero_completion_runs(runs):
    """F-08 (quick audit 2026-11-08; owner: such runs must never vanish from FPR-B): the
    cell's started runs (VALID or VOID) of a defended arm in which no legit request completed,
    read from the validator's liveness record (legit_completed 0; legit_sent is recorded
    then):
    - in_fpr_b: the VALID runs whose legit requests were sent and none completed. They are
      pooled in FPR-B like every VALID run, each with FPR-B = 1.0 (every request an event);
      per run its legit requests sent, FPR-B events and FPR-B;
    - void_other: the VOID runs whose legit requests were sent and none completed, VOID for
      other codes (re-run, never pooled), with the runs per code;
    - no_legit_sent: the runs in which no legit request was sent (VOID LIVENESS: FPR-B has
      no request to count), with their run directories.
    None when the cell has no such run, so every other aggregate is unchanged."""
    in_fpr_b, void_other, no_sent = [], collections.Counter(), []
    n_void = 0
    for r in runs:
        live = ((r.get("out") or {}).get("report") or {}).get("liveness") or {}
        if live.get("legit_completed") != 0 or "legit_sent" not in live:
            continue
        if live["legit_sent"] == 0:
            no_sent.append(r["run_dir"])
        elif r["status"] == "RUN_VALID":
            legit = [e for e in r["values"]["hosts"].values() if e["role"] == "legit"]
            sent, events = (sum(e[key] for e in legit) for key in ("requests", "fpr_b_events"))
            in_fpr_b.append({"run_dir": r["run_dir"], "requests_sent": sent,
                             "fpr_b_events": events,
                             "fpr_b": events / sent if sent else None})
        else:
            n_void += 1
            void_other.update(r["void_reasons"])
    if not (in_fpr_b or n_void or no_sent):
        return None
    return {"in_fpr_b": {"runs": len(in_fpr_b), "per_run": in_fpr_b},
            "void_other": {"runs": n_void, "by_code": dict(sorted(void_other.items()))},
            "no_legit_sent": {"runs": len(no_sent), "run_dirs": no_sent}}


def invalid_verdicts(entries):
    """CRYPTO-1: the server's invalid verdicts of host-runs ``entries``: their count and the
    count per reason (the verdict rows' reason, as the validator's invalid_by_reason has
    it)."""
    by_reason = collections.Counter()
    for e in entries:
        by_reason.update(e["invalid_verdicts_by_reason"])
    return {"count": sum(by_reason.values()), "by_reason": dict(sorted(by_reason.items()))}


def attacker_block(entries, *, ci):
    """§15.4's attacker rates of host-runs ``entries`` (per request and per host-run)."""
    eligible = [e for e in entries if e["predicted_challenges"] >= 1]
    detected = sum(1 for e in eligible if e["class"] == "DETECTED")
    predicted = sum(e["predicted_challenges"] for e in entries)
    return {"host_runs": len(entries),
            "detection": dict(rate(detected, len(eligible)),
                              misses=rate(len(eligible) - detected, len(eligible)),
                              detected_without_prediction=sum(
                                  1 for e in entries if e["class"] == "DETECTED"
                                  and e["predicted_challenges"] < 1)),
            "challenge_coverage": rate(sum(e["observed_challenges"] for e in entries), predicted),
            "false_negative_rate": {
                "per_request": rate(sum(e["false_negatives"] for e in entries), predicted),
                "per_host_run": rate(sum(1 for e in entries if e["false_negatives"]),
                                     len(entries))},
            "throughput": throughput([e["throughput"] for e in entries]),
            "replay_mismatches": replay_mismatches(entries),
            "invalid_verdicts": invalid_verdicts(entries),
            "latency": latencies(entries, ci=ci)}


def o4_block(entries, *, ci):
    """O4(b) (plan §7, OD-6; STATS-01, owner 2026-10-19) of host-runs ``entries``: the median
    end-to-end latency of their served challenged requests (validate_seed_run.o4_samples)
    during the attack over before it, with, when ``ci``, C7a item 2's bootstrap interval
    (during, then before, resampled independently)."""
    before = [x for e in entries for x in e["before_attack"]]
    during = [x for e in entries for x in e["during_attack"]]
    ratio = median_ratio(during, before) if before and during else None
    return {"before": describe(before, ci=False), "during": describe(during, ci=False),
            "ratio_of_medians": ratio,
            "ratio_ci95": bootstrap_ci(median_ratio, [during, before]) if ci and ratio is not None
            else None}


def end_to_end_block(entries, *, ci):
    """A25-22: the end-to-end latency of host-runs ``entries`` by stratum: challenged, with its
    bootstrap interval when ``ci``, and granted, descriptive."""
    strata = {s: [x for e in entries for x in (e.get("end_to_end") or {}).get(s, [])]
              for s in ("challenged", "granted")}
    return {"challenged": describe(strata["challenged"], ci=ci),
            "granted": describe(strata["granted"], ci=False)}


def legit_outcomes(entries):
    """Override 10 (D4): the legit requests of host-runs ``entries`` by outcome and the
    server's stale_epoch verdicts; when every host-run has one (a run of a T level), the lost
    tokens by attribution kind and source, with the remaining token lives described."""
    def total(key):
        return sum((e.get("outcomes") or {}).get(key, 0) for e in entries)
    not_served = collections.Counter()
    for e in entries:
        not_served.update((e.get("outcomes") or {}).get("unserved") or {})
    block = {"requests_sent": sum(e["requests"] for e in entries), "granted": total("granted"),
             "challenged": sum(e["challenged"] for e in entries), "redeemed": total("redeemed"),
             "denied": total("denied"), "not_served": dict(sorted(not_served.items())),
             "stale_verdicts": sum(e["invalid_verdicts_by_reason"].get(STALE_REASON, 0)
                                   for e in entries)}
    block["lockout"] = lockout_summary([e.get("lockout") for e in entries])
    return block


def lockout_summary(lockouts):
    """D4: the lost tokens of host-runs' lockout blocks (lockout_values) by attribution kind
    and source, with the remaining token lives described; None unless every host-run has one
    (a run of a T level)."""
    if not lockouts or any(x is None for x in lockouts):
        return None
    kinds, sources = collections.Counter(), collections.Counter()
    for x in lockouts:
        kinds.update(x["by_kind"])
        sources.update(x["by_source"])
    return {
        "attempts": sum(x["attempts"] for x in lockouts),
        "redeemed": sum(x["redeemed"] for x in lockouts),
        "lost_token": sum(x["lost_token"] for x in lockouts),
        "by_kind": dict(sorted(kinds.items())), "by_source": dict(sorted(sources.items())),
        "remaining_life_s": describe([v for x in lockouts for v in x["remaining_life_s"]],
                                     ci=False)}


def legit_block(entries, *, ci, o4_entries=None, strata_ci=None):
    """§15.4's legit rates of host-runs ``entries`` (per request and per host-run), the
    end-to-end latency (its interval when ``ci``) and O4 (o4_block) over ``o4_entries``
    (default: ``entries``), with its interval when ``ci``; the end-to-end strata, the
    challenged one's interval when ``strata_ci`` (default: ``ci``), and the outcomes."""
    # VALH-8 (owner, 2026-10-18; plan §15.4): FPR-B over the legit requests sent, FPR-A and
    # FPR-A_cross over the legit Phase A requests the server saw. A request the server
    # never saw (lost before it was accepted) is an FPR-B event only.
    requests = sum(e["requests"] for e in entries)
    seen = sum(e["phase_a"] for e in entries)
    block = {"host_runs": len(entries), "requests_sent": requests,
             "requests_seen_by_server": seen, "requests_never_seen": requests - seen}
    for name, key, trials in (("fpr_b", "fpr_b_events", requests),
                              ("fpr_a", "challenged", seen),
                              ("fpr_a_cross", "cross_events", seen)):
        block[name] = {"per_request": rate(sum(e[key] for e in entries), trials),
                       "per_host_run": rate(sum(1 for e in entries if e[key]), len(entries))}
    # AUD-01: the FPR-B events that are delivery failures (run_values gives every legit
    # host-run its count)
    block["delivery_failure_count"] = sum(e.get("delivery_failures", 0) for e in entries)
    # CRYPTO-1 (owner, 2026-10-19): a legit client solves honestly, so every invalid verdict
    # of a legit request is a server-side (infrastructure) rejection, such as Equi-X's
    # native_unavailable; each stays an FPR-B event and is counted here, beside FPR-B
    block["infrastructure_rejections"] = invalid_verdicts(entries)
    # VAL-04 (owner, 2026-10-19; plan §7 O4(a)): the legit replay mismatches in either
    # direction; any one fails O4(a)
    block["replay_mismatches"] = replay_mismatches(entries)
    mismatches = sum(block["replay_mismatches"].values())
    block["o4a"] = {"mismatches": mismatches, "threshold": 0,
                    "result": "PASS" if mismatches == 0 else "FAIL"}
    block["latency"] = latencies(entries, ci=ci)
    # A25-22: the pooled end-to-end latency is kept, labelled descriptive; the strata beside it
    if END_TO_END in block["latency"]:
        block["latency"][END_TO_END]["label"] = POOLED_LABEL
    block["end_to_end"] = end_to_end_block(entries, ci=ci if strata_ci is None else strata_ci)
    block["outcomes"] = legit_outcomes(entries)
    block["end_to_end_during_over_before"] = o4_block(
        entries if o4_entries is None else o4_entries, ci=ci)
    return block


def server_load(valid):
    """W3b (override 1): the largest server_busy_steady of the VALID runs ``valid``, the runs
    with one, and the runs above their policy's flag threshold; and, when their blocks carry
    D-2's server CPU per request (the owner, the final review: schema 7, never v10), its
    largest."""
    loads = [x for x in (r["values"].get("server_load") for r in valid)
             if x and x.get("busy_steady") is not None]
    out = {"max_busy_steady": max((x["busy_steady"] for x in loads), default=None),
           "runs_measured": len(loads),
           "runs_busy_high": sum(1 for x in loads
                                 if x["busy_steady"] > x["policy"]["flag_above"])}
    if any("cpu_ms_per_request" in x for x in loads):
        out["max_cpu_ms_per_request"] = max(
            (x["cpu_ms_per_request"] for x in loads if x["cpu_ms_per_request"] is not None),
            default=None)
    return out


def process_throughput(valid):
    """Override 1: every attacker process's throughput in the VALID runs ``valid``,
    described."""
    return describe([x for r in valid
                     for x in (r["values"].get("process_throughputs") or {}).values()
                     if x is not None], ci=False)


def run_flags(r):
    """A25-26: {flag code: occurrences} of one run's validator report (§12: the flags never
    VOID; flagged runs go to the owner)."""
    flags = ((r.get("out") or {}).get("report") or {}).get("flags") or []
    return dict(sorted(collections.Counter(str(f.get("code")) for f in flags).items()))


def flag_counts(runs):
    """A25-26: the VALID runs of ``runs`` that carry a flag, and per code its runs and
    occurrences."""
    flags = [run_flags(r) for r in runs if r["status"] == "RUN_VALID"]
    return {"valid_runs_flagged": sum(1 for f in flags if f),
            "by_code": {code: {"runs": sum(1 for f in flags if code in f),
                               "occurrences": sum(f.get(code, 0) for f in flags)}
                        for code in sorted({code for f in flags for code in f})}}


def cell_block(arm, k, runs, level=None):
    """One arm x k cell, of the T level ``level`` when it has one: the run accounting, every
    run's values and flags, the pooled blocks and the per-host and per-cohort blocks."""
    valid = [r for r in runs if r["status"] == "RUN_VALID"]
    not_started = [r for r in runs if r["status"] == NOT_STARTED]          # R1R-3
    started = [r for r in runs if r["status"] != NOT_STARTED]
    reasons = collections.Counter(code for r in started if r["status"] != "RUN_VALID"
                                  for code in r["void_reasons"])
    block = {"arm": arm, "k": k, "runs": {
        "indexed": len(runs), "valid": len(valid), "void": len(started) - len(valid),
        "void_reasons": dict(sorted(reasons.items())),
        "per_run": [dict({key: r[key] for key in ("run_dir", "index", "run_name", "run_idx",
                                                  "status", "void_reasons", "values")},
                         flags=run_flags(r)) for r in runs],
        "phase_a_lag": phase_a_lag(valid), "flags": flag_counts(started),
        "server_load": server_load(valid)}}
    if not_started:                      # R1R-3: only then, so other aggregates are unchanged
        block["runs"]["not_started"] = len(not_started)
    if level is not None:
        block["t_level"] = level
    host_runs = [(name, e) for r in valid for name, e in r["values"]["hosts"].items()]
    attackers = [(n, e) for n, e in host_runs if e["role"] == "attacker"]
    if arm in DEFENSE_OFF_ARMS:
        # a saturated baseline biases the RF too: its load and per-process throughput as well
        block["attackers"] = {"throughput": throughput(
            [r["values"]["attacker_throughput"] for r in valid]),
            "process_throughput": process_throughput(valid)}
        block["note"] = ("defense off (D-A3): no request is challenged; the cell serves the "
                         "Reduction Factor")
        return block
    _progress(f"{arm} k={k}{'' if level is None else ' ' + level}: {len(valid)} VALID runs")
    attacker = attacker_block([e for _n, e in attackers], ci=True)
    # the pooled throughput is the runs' (the attacker span of a run, VAL's definition)
    attacker["throughput"] = throughput([r["values"]["attacker_throughput"] for r in valid])
    attacker["process_throughput"] = process_throughput(valid)
    attacker["hosts"] = {name: attacker_block([e for n, e in attackers if n == name], ci=False)
                         for name in sorted({n for n, _e in attackers})}
    if level is not None:
        # C2 (pending item 15): the attackers' lost tokens of a T level's cell, as the legit
        # hosts' (legit_outcomes)
        attacker["lockout"] = lockout_summary([e.get("lockout") for _n, e in attackers])
        for name, host in attacker["hosts"].items():
            host["lockout"] = lockout_summary([e.get("lockout") for n, e in attackers
                                               if n == name])
    attacker["phase_a_void_runs"] = phase_a_void_runs(runs, "attacker")
    legit_runs = [(n, e) for n, e in host_runs if e["role"] == "legit"]
    # STATS-01 (owner, 2026-10-19): the official O4 is the default cohort's, with its interval;
    # every cohort's and host's O4 below is descriptive
    legit = legit_block([e for _n, e in legit_runs], ci=True,
                        o4_entries=[e for _n, e in legit_runs
                                    if str(e["cohort"]) == OFFICIAL_O4_COHORT])
    legit["end_to_end_during_over_before"]["cohort"] = OFFICIAL_O4_COHORT
    # STATS-06: beside FPR-B, the VOID runs of a lost legit Phase A reply
    legit["phase_a_void_runs"] = phase_a_void_runs(runs, "legit")
    # F-08: the runs in which no legit request completed, never dropped silently (only when
    # the cell has one)
    zero = zero_completion_runs(started)
    if zero is not None:
        legit["zero_completion_runs"] = zero
    legit["hosts"] = {name: legit_block([e for n, e in legit_runs if n == name], ci=False)
                      for name in sorted({n for n, _e in legit_runs})}
    cohorts = sorted({str(e["cohort"]) for _n, e in legit_runs})
    # A25-22: a cohort's challenged stratum has its interval too
    legit["cohorts"] = {c: legit_block([e for _n, e in legit_runs if str(e["cohort"]) == c],
                                       ci=False, strata_ci=True) for c in cohorts}
    # override 10: at L1-L3 the default cohort's outcome is the cost of a challenged client at a
    # uniform T, and the quiet cohort's latency the service's availability
    if level in LABELLED_LEVELS:
        if seed_arms.DEFAULT_COHORT in legit["cohorts"]:
            legit["cohorts"][seed_arms.DEFAULT_COHORT]["outcomes"]["label"] = \
                CHALLENGED_COST_LABEL
        if QUIET_COHORT in legit["cohorts"]:
            legit["cohorts"][QUIET_COHORT]["end_to_end"]["label"] = SERVICE_AVAILABILITY_LABEL
    if successes_by_kind(valid):
        # RED-4 (owner Q3): the unchallenged grants beside the redeemed successes, the cell's
        # over its runs' throughput parts (as the pooled throughput), a host's over its own
        attacker["successes_by_kind"] = attacker_successes_by_kind(
            [dict(r["values"]["attacker_throughput"],
                  **{kind: r["values"]["successes_by_kind"]["attackers"][kind]
                     for kind in ("granted", "redeemed")}) for r in valid])
        for name, host in attacker["hosts"].items():
            host["successes_by_kind"] = attacker_successes_by_kind(
                [dict(e["throughput"], **e["successes_by_kind"]) for n, e in attackers
                 if n == name])
        legit["successes_by_kind"] = legit_successes_by_kind([e for _n, e in legit_runs])
        for name, host in legit["hosts"].items():
            host["successes_by_kind"] = legit_successes_by_kind(
                [e for n, e in legit_runs if n == name])
        for c, cohort in legit["cohorts"].items():
            cohort["successes_by_kind"] = legit_successes_by_kind(
                [e for _n, e in legit_runs if str(e["cohort"]) == c])
    block.update(attackers=attacker, legit=legit)
    return block


def successes_by_kind(valid):
    """RED-4: whether the VALID runs ``valid`` of a cell report their successes by kind
    (splits_successes): all of them or none, else AGGREGATE_MIXED_PROVENANCE."""
    split = [r["values"] is not None and "successes_by_kind" in r["values"] for r in valid]
    if any(split) and not all(split):
        raise AggregateError("AGGREGATE_MIXED_PROVENANCE",
                             f"successes_by_kind: {sum(split)} of the {len(split)} VALID runs of "
                             f"a cell are Apptainer runs of a T level")
    return bool(split) and all(split)


def _cell_values(cells, arm, k, level, metric):
    cell = cells.get((arm, k, level))
    if cell is None:
        return []
    return [x for r in cell if r["status"] == "RUN_VALID"
            for e in r["values"]["hosts"].values() if e["role"] == "attacker"
            for x in e["latency"].get(metric, [])]


def scaling(cells, blocks):
    """PoW S(k), its interval, the mean ratio and E(k); VDF per_instance_latency_ratio and
    throughput_ratio (O9: no speedup or efficiency field). Against the arm's k = 1 cell of the
    same T level; an arm's levels each have their entry (scaling[arm][level])."""
    out = {}
    for arm, level in sorted({(a, lv) for a, _k, lv in cells if a not in DEFENSE_OFF_ARMS},
                             key=lambda pair: (pair[0], pair[1] or "")):
        kind = "vdf" if arm == "vdf" else "pow"
        metric = SCALING_METRIC[kind]
        base = _cell_values(cells, arm, 1, level, metric)
        by_k = {}
        for k in sorted(k for a, k, lv in cells if a == arm and lv == level and k != 1):
            xs = _cell_values(cells, arm, k, level, metric)
            if kind == "vdf":
                x1 = blocks.get(cell_name(arm, 1, level), {}).get("attackers", {}).get(
                    "throughput", {})
                xk = blocks[cell_name(arm, k, level)].get("attackers", {}).get("throughput", {})
                by_k[str(k)] = {
                    "per_instance_latency_ratio": median_ratio(xs, base) if base and xs else None,
                    "throughput_ratio": (xk["successes_per_s"] / x1["successes_per_s"]
                                         if x1.get("successes_per_s")
                                         and xk.get("successes_per_s") is not None else None)}
                continue
            s = median_ratio(base, xs) if base and xs else None
            by_k[str(k)] = {
                "S": s, "S_ci95": bootstrap_ci(median_ratio, [base, xs]) if s is not None
                else None,
                "S_mean_ratio": statistics.fmean(base) / statistics.fmean(xs) if base and xs
                else None,
                "E": s / k if s is not None else None}
        entry = {"metric": metric, "baseline_k": 1, "by_k": by_k}
        if level is None:
            out[arm] = entry
        else:
            out.setdefault(arm, {})[level] = entry
    return out


def baseline_runs(cells, arm, k):
    """D3 (a): the defense-off runs of a defended cell of ``arm`` and ``k``: its own arm's of
    the same k, else, for a PoW arm, its arm's single defense-off cell whatever its k (a PoW
    attacker is one process whose k solver workers serve no puzzle with the defense off), never
    another arm's. A defense-off cell has no T level: D5 reuses one baseline across T. None
    without one."""
    off_arm = next(index for index, of in DEFENSE_OFF_ARMS.items() if of == arm)
    if (off_arm, k, None) in cells or arm == "vdf":
        return cells.get((off_arm, k, None))
    others = [key for key in cells if key[0] == off_arm]
    return cells[others[0]] if len(others) == 1 else None


def reduction_factors(cells):
    """C7a item 5, with AGG-6 (owner, 2026-10-18): per defended arm, k and T level, its VALID
    runs and the VALID runs of its baseline (baseline_runs, D3 (a)), paired per RUN_IDX. A
    re-run of a VOID run keeps the RUN_IDX of the run it replaces, so a VOID run is listed
    (excluded_void) and never paired. A RUN_IDX with more than one VALID run on a side is
    refused (RF_PAIR_AMBIGUOUS). Each pair's RF comes with its per-host throughputs. A defended
    run that served no attacker request against a pair that served some gives RF = +inf, kept
    in the median of the pairs' RFs and in its bootstrap interval. The VALID runs without a pair
    (unpaired) and the refused pairs are listed, with the counts. An arm's levels each have
    their entries (reduction_factor[arm][level][k])."""
    out = {}
    # a baseline serves several cells (D5: every T level; a PoW one every k): each run's
    # per-host throughputs are read from its client rows once
    host_tps = {}

    def hosts_of(r):
        if r["run_dir"] not in host_tps:
            host_tps[r["run_dir"]] = rf.host_throughputs(
                r["path"], r["manifest"],
                steady=r["out"]["report"].get("attacker_throughput_steady"))
        return dict(host_tps[r["run_dir"]])
    for (arm, k, level), runs in sorted(cells.items(), key=lambda item: _cell_order(item[0])):
        off = None if arm in DEFENSE_OFF_ARMS else baseline_runs(cells, arm, k)
        if off is None:
            continue
        by_idx = collections.defaultdict(lambda: ([], []))
        excluded = []
        for side, side_runs in ((0, off), (1, runs)):
            for r in side_runs:
                if r["status"] == "RUN_VALID":
                    by_idx[r["run_idx"]][side].append(r)
                else:
                    excluded.append(r["run_dir"])
        pairs, unpaired = [], []
        for idx in sorted(by_idx, key=lambda i: (i is None, i)):
            offs, defended = by_idx[idx]
            if not offs or not defended:
                unpaired += [r["run_dir"] for r in offs + defended]
                continue
            pair = {"run_idx": idx, "defense_off_run": [r["run_dir"] for r in offs],
                    "defended_run": [r["run_dir"] for r in defended]}
            if len(offs) > 1 or len(defended) > 1:
                pair["refused"] = "RF_PAIR_AMBIGUOUS"
                pair["detail"] = f"run_idx {idx} names more than one VALID run on a side"
            else:
                try:
                    result = rf.reduction_factor(offs[0]["out"], offs[0]["manifest"],
                                                 defended[0]["out"], defended[0]["manifest"],
                                                 allow_infinite=True)
                    for label, r in (("defense_off", offs[0]), ("defended", defended[0])):
                        result[label]["hosts"] = hosts_of(r)
                    pair.update(reduction_factor=result["reduction_factor"],
                                defense_off=result["defense_off"], defended=result["defended"])
                except rf.ReductionFactorError as exc:
                    pair.update(refused=exc.code, detail=str(exc))
            pairs.append(pair)
        computed = [p["reduction_factor"] for p in pairs if "reduction_factor" in p]
        refused = collections.Counter(p["refused"] for p in pairs if "refused" in p)
        slot = out.setdefault(arm, {})
        if level is not None:
            slot = slot.setdefault(level, {})
        slot[str(k)] = {
            "pairs": pairs, "unpaired": unpaired, "excluded_void": excluded,
            "counts": {"pairs": len(pairs), "computed": len(computed),
                       "infinite": sum(1 for x in computed if math.isinf(x)),
                       "refused": dict(sorted(refused.items())),
                       "unpaired_valid": len(unpaired), "excluded_void": len(excluded)},
            "pairs_computed": len(computed),
            "median_reduction_factor": statistics.median(computed) if computed else None,
            "median_reduction_factor_ci95": bootstrap_ci(statistics.median, [computed],
                                                         allow_infinite=True)
            if computed else None}
    return out


# --- the aggregate ------------------------------------------------------------------------

def default_out(experiments, provenance, now):
    """experiments/results/<class>/<EXPERIMENT>/aggregate-<UTC>.json (C7a item 9: one
    experiment and one class, else --out)."""
    if len(experiments) != 1 or None in experiments or provenance.get("results_class") is None:
        raise AggregateError("AGGREGATE_OUT_REQUIRED",
                             f"the default path needs one experiment and one results class "
                             f"(experiments {sorted(map(repr, experiments))}, results_class "
                             f"{provenance.get('results_class')!r}): give --out")
    layout = seed_arms.results_layout(REPO_ROOT)
    directory = layout.experiment_dir(provenance["results_class"], next(iter(experiments)))
    return os.path.join(REPO_ROOT, directory, f"aggregate-{now.strftime('%Y%m%dT%H%M%SZ')}.json")


def _sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def aggregate(index_paths, profile, now=None):
    """(the aggregate of the runs the indexes list, as a dict (see the module docstring),
    the set of experiments the indexes name)."""
    if profile not in PROFILES:
        raise AggregateError("AGGREGATE_PROFILE", f"profile {profile!r} is not one of {PROFILES}")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    entries = load_indexes(index_paths)
    runs = []
    for i, (index_path, _experiment, entry) in enumerate(entries, 1):
        path = os.path.join(REPO_ROOT, entry["run_dir"])
        try:
            m = vsr.read_manifest(os.path.join(path, "run_manifest.txt"))
        except (OSError, ValueError):
            m = None                        # C7a item 7: counted VOID, never checked
        if m is not None:
            check_index_agreement(entry, m)
        if never_started(m):                # R1R-3: not validated, not VOID
            out = {"structured_status": NOT_STARTED, "report": {}, "void_reasons": []}
        else:
            _progress(f"validating {entry['run_dir']} ({i}/{len(entries)})")
            out = validate_run(path, profile) if m is not None else {
                "structured_status": "RUN_VOID", "report": {},
                "void_reasons": [{"reason_code": "MANIFEST_MISSING",
                                  "detail": f"{path}: no readable run_manifest.txt"}]}
        run_idx = m.get("run_idx") if m else None
        runs.append({"run_dir": entry["run_dir"], "path": path, "index": index_path,
                     "run_name": entry.get("run_name"), "arm": entry["arm"], "k": entry["k"],
                     "run_idx": int(run_idx) if run_idx and run_idx.isdigit() else None,
                     # B2: a defended run's T level; a defense-off run has none (D5)
                     "t_level": None if m is None or entry["arm"] in DEFENSE_OFF_ARMS
                     else m.get("t_level"),
                     "manifest": m, "out": out, "status": out["structured_status"],
                     "void_reasons": sorted({v["reason_code"] for v in out["void_reasons"]}),
                     "values": None})
    started = [r for r in runs if r["status"] != NOT_STARTED]
    provenance = check_provenance(started)
    check_eligibility(started, profile)
    check_levels(started)
    for r in started:
        if r["status"] == "RUN_VALID":
            kind = "vdf" if INDEX_ARMS[r["arm"]][0] == "vdf" else "pow"
            split = splits_successes(r)
            r["values"] = run_values(r["path"], r["manifest"], r["out"], kind,
                                     split_successes=split)
            check_pooled(r["run_dir"], r["out"], r["values"])
            if split:
                # RED-4: checks granted + redeemed = successes of every attacker host and run
                r["values"]["successes_by_kind"] = run_successes_by_kind(r["run_dir"],
                                                                         r["values"])
    cells = collections.OrderedDict()
    for r in runs:
        cells.setdefault((r["arm"], r["k"], r["t_level"]), []).append(r)
    blocks = {cell_name(arm, k, level): cell_block(arm, k, cell_runs, level=level)
              for (arm, k, level), cell_runs in sorted(cells.items(),
                                                       key=lambda item: _cell_order(item[0]))}
    experiments = {experiment for _p, experiment, _e in entries}
    result = {
        "schema": SCHEMA, "created_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": profile,
        "indexes": [{"path": p, "sha256": _sha256(p),
                     "experiment": next(e for q, e, _x in entries if q == p),
                     "runs": sum(1 for q, _e, _x in entries if q == p)}
                    for p in dict.fromkeys(q for q, _e, _x in entries)],
        "provenance": provenance,
        "methods": {
            "validation": "every run validated again (validate_seed_run.validate, scenario "
                          "attack, this profile); only RUN_VALID runs are pooled; a VOID run is "
                          "counted by its reason codes in its cell",
            "bootstrap": {"interval": "percentile", "replicates": BOOTSTRAP_REPLICATES,
                          "seed": BOOTSTRAP_SEED, "level": CONFIDENCE,
                          "resampling": "per statistic a fresh random.Random(seed); every "
                                        "sample sorted, then resampled with replacement "
                                        "(Random.choices), the samples in order",
                          "percentiles": "nearest rank of the replicate values, 2.5 % and "
                                         "97.5 % (ranks 250 and 9 750 of 10 000, in "
                                         "exact arithmetic: AGG-5)",
                          "ratio": "two samples resampled independently (S(k): k = 1 then k; "
                                   "O4: during then before)",
                          "implementation": "Python standard library",
                          "status": "descriptive: requests are resampled as independent within "
                                    "the cell; a run-level interval is D8's (with the "
                                    "advisor), outside this aggregate"},
            "quantiles": "nearest rank (q1, q3, p95)",
            "rates": "sums of events and trials over the cell's VALID runs and hosts, per "
                     "request and per host-run; FPR-B over the legit requests sent, FPR-A "
                     "and FPR-A_cross over the legit Phase A requests the server saw "
                     "(VALH-8)",
            "o4": "STATS-01 (owner, 2026-10-19): median end-to-end latency (total_duration_s) "
                  "of the challenged requests served (a handle digest, completed_redeemed) "
                  "issued from the first to the last attacker issue time over that of those "
                  "issued before it; granted requests are never samples. The official value "
                  "is the default cohort's, with the bootstrap interval; every cohort's and "
                  "host's is descriptive",
            "delivery_failures": "AUD-01: a legit request the server verified valid whose "
                                 "verdict never reached the client (matched 1:1 with its "
                                 "verdict row) is one FPR-B event, counted apart in "
                                 "delivery_failure_count per cell, host and cohort and per "
                                 "arm over the VALID runs",
            "zero_event_bound": "one-sided 95 % upper bound 1 - 0.05^(1/n), for a count of 0 "
                                "events only",
            "clopper_pearson": "two-sided 95 % exact binomial interval, for every rate that "
                               "is a proportion",
            "throughput": "sum of successes / sum of attacker spans (VAL's span: the mean of "
                          "the attacker processes' active windows, each its first issue to "
                          "its last end, so no launch stagger is attack time: TOPO-02), also "
                          "per attacker request and per attacker process",
            "throughput_time_bounded": "W5: a time-bounded run's successes are the served "
                                       "requests that ended inside their process's steady "
                                       "window (its first issue + the warm-up, + D) and its "
                                       "span is D (validate_seed_run."
                                       "attacker_throughput_steady)",
            "server_load": "W3b (override 1): each run's server_busy_steady (the validator's "
                           "guard: the server's CPU over wall time between its monitor ticks "
                           "inside every attacker process's steady window) in per_run, and per "
                           "cell the largest over the VALID runs, the runs measured and the "
                           "runs above the policy's flag threshold; None without a steady "
                           "window (count-based runs)",
            "process_throughput": "override 1: each run's attacker processes' throughputs "
                                  "(served requests over the process's window: its active "
                                  "window, or D in a time-bounded run) in per_run, described "
                                  "per cell over the VALID runs",
            "drain": "post_winner_drain_s = solve_wall_s - time_to_first_solution_s, redeemed "
                     "PoW rows",
            "reduction_factor": "per arm (D3 (a): no cross-arm RF): a defended cell's VALID "
                                "runs and the VALID defense-off runs of its own arm and "
                                "attacker structure (VDF: the same k; PoW, one process: the "
                                "same k, else the arm's single k-independent baseline), "
                                "reused across T (D5), paired per RUN_IDX "
                                "(AGG-6: a VOID run is listed in excluded_void, and its "
                                "re-run keeps its RUN_IDX); the median of the pairs' RFs "
                                "and its bootstrap interval, infinite RFs included (the "
                                "JSON token Infinity); unpaired runs and refused pairs "
                                "listed, with counts",
            "t_level": "B2: a run's T level (its run manifest's t_level, B1) is a cell "
                       "dimension, <arm>/k=<k>/<level>; a cell of runs without one keeps its "
                       "v10 name <arm>/k=<k>, and a defense-off cell has none (D5: one baseline "
                       "per attacker configuration, reused across T); defended runs carry one "
                       "all or none. Scaling and the RF are per level (scaling[arm][level], "
                       "reduction_factor[arm][level][k])",
            "legit_end_to_end": "A25-22: the served legit requests' end-to-end latency "
                                "(total_duration_s) in two strata, challenged (a handle "
                                "digest) and granted (none), per cell, cohort and host; the "
                                "bootstrap interval on the challenged stratum at cell and "
                                "cohort level, the granted stratum descriptive. The pooled "
                                "value (latency.total_duration_s) is kept, labelled "
                                "descriptive",
            "legit_outcomes": "override 10 (D4): the legit requests per cell, cohort and host by "
                              "outcome (granted, challenged, redeemed, denied, not served by "
                              "outcome) and the server's stale_epoch verdicts; on runs of a T "
                              "level, the lost tokens (a stale_epoch verdict, or abandoned at "
                              "the token's expiry) by attribution "
                              "(validate_seed_run.lockout_attribution: eval_bound when issue + "
                              "eval passes the token's expiry, else proof_bound; PoW "
                              "solve_bound; unattributed without a measured or modelled eval "
                              "or a token bucket) and every challenged request's remaining "
                              "token life at issue. At L1-L3 the default cohort's outcomes are "
                              "labelled 'challenged-client cost at uniform T' and the quiet "
                              "cohort's end-to-end latency 'service availability'",
            "flags": "A25-26: each run's validator flags (report.flags, never VOID) as {code: "
                     "occurrences} in per_run; per cell the VALID runs flagged and, per code, "
                     "its VALID runs and occurrences"},
        "cells": blocks,
        # AUD-01: the delivery failures of each arm's VALID runs (every k)
        "delivery_failure_count_by_arm": {
            arm: sum(r["values"]["delivery_failure_count"] for r in runs
                     if r["arm"] == arm and r["status"] == "RUN_VALID")
            for arm in sorted({r["arm"] for r in runs})},
        "scaling": scaling(cells, blocks),
        "reduction_factor": reduction_factors(cells)}
    # RED-4: the method only when a run reports its successes by kind (a v10 or Docker
    # aggregate is unchanged)
    if any(r["values"] is not None and "successes_by_kind" in r["values"] for r in runs):
        result["methods"]["successes_by_kind"] = SUCCESSES_BY_KIND_METHOD
    return result, experiments


def write(result, path):
    """The aggregate, written only to a new file."""
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "x") as fh:
            json.dump(result, fh, indent=1)
            fh.write("\n")
    except FileExistsError:
        raise AggregateError("AGGREGATE_OUT_EXISTS", f"{path} exists; a result is never "
                                                     f"overwritten") from None


def main(argv=None):
    p = argparse.ArgumentParser(description="The campaign aggregate of SEED comparison runs "
                                            "(docs/plan_multihost.md N1, §15.4).")
    p.add_argument("--index", action="append", required=True,
                   help="a batch's runs.json (repeatable)")
    p.add_argument("--profile", choices=PROFILES, required=True)
    p.add_argument("--out", default=None, help="the output file (never overwritten); default "
                                               "aggregate-<UTC>.json in the batch's experiment "
                                               "directory of the results layout "
                                               "(scripts/lib/results_layout.py)")
    args = p.parse_args(argv)
    try:
        if args.out is not None and os.path.lexists(args.out):
            raise AggregateError("AGGREGATE_OUT_EXISTS", f"{args.out} exists; a result is "
                                                         f"never overwritten")
        now = datetime.datetime.now(datetime.timezone.utc)
        result, experiments = aggregate(args.index, args.profile, now)
        path = args.out or default_out(experiments, result["provenance"], now)
        write(result, path)
    except AggregateError as exc:
        print(json.dumps({"schema": SCHEMA, "refused": exc.code, "detail": str(exc)}))
        return 2
    print(json.dumps({"schema": SCHEMA, "out": path, "cells": sorted(result["cells"]),
                      "runs": sum(c["runs"]["indexed"] for c in result["cells"].values())}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
