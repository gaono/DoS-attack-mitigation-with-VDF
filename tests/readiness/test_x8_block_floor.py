"""X8 (the 2026-10-28 pre-server fixes; the owner's choice after the rehearsal's R1): the drift test's
block test has a materiality floor. Per attacker host a block makes the run VOID ATTACK_DRIFT only when
the largest block deviation exceeds both max_block_sigma x sqrt(mean) and max_block_relative x the mean
(a drift_policy key, the fixture's default 0.05). After X1 a defense-off baseline runs at about 33,000
counts per 10-s block on the laptop, and its blocks vary by throughput (2.2 %), not by Poisson noise
(0.55 %): without the floor the block test VOIDed it for a 3.5 % wobble. Below
(max_block_sigma / max_block_relative)^2 = 6,400 counts per block the floor never binds. The validator
records each attacker host's block coefficient of variation. v10 validation is untouched.
"""

import copy
import json
import math
import pathlib
import statistics
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
for _path in (HERE, PROJECT_ROOT / "tests" / "experiments"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import test_b3_time_bounded as tb3  # noqa: E402
import test_c2_v11_tooling as c2  # noqa: E402
import test_x4_drift_policy as x4  # noqa: E402

vsr, tsv, seed_arms = c2.vsr, c2.tsv, c2.seed_arms
# make_run points the validator at its scratch calibration set: restore its defaults
_restore_validator_paths = tsv._restore_validator_paths
validator_at_anchor = x4.validator_at_anchor        # the validator at 436e00c, before X4 and X8
FIXTURE = json.loads(c2.V11_PATH.read_text())
POLICY = FIXTURE["drift_policy"]
KEYS = "max_relative_change, max_block_sigma, false_void_per_host, max_block_relative"

# the rehearsal's R1 (VDF defense-off baseline, k = 2, after X1): the attacker host's blocks in its
# validation.json, VOID by the block test without the floor (6.45 sqrt(mean) but 3.5 % of the mean)
R1 = [33191, 32013, 33651, 33680, 32059, 32869, 33816, 33665, 33747]
DIP = [33000] * 4 + [31000] + [33000] * 4             # one block 5.4 % below the mean
LOW_OUT = [400] * 4 + [500] + [400] * 4               # 4.38 sqrt(mean), 21.6 % of the mean
LOW_IN = [400] * 4 + [470] + [400] * 4                # 3.08 sqrt(mean)


def decide(counts):
    """check_stationarity on one attacker host's blocks (L0: 10-s blocks after a 10-s warm-up of
    tb3.blocks): the VOIDs it raised and the host's statistics."""
    v = vsr.Validation("unused", "attack")
    out = vsr.check_stationarity(
        v, {"attacker-1": {"attacker-1-w1": tb3.blocks(counts)}}, warmup_s=10.0,
        duration_s=10.0 * len(counts), policy={"block_s": 10.0, **POLICY})
    return v.voids, out["hosts"]["attacker-1"]


# --- the fixture and the loader ------------------------------------------------------------------

def test_the_fixture_pins_the_floor_at_five_per_cent():
    assert POLICY["max_block_relative"] == 0.05


def test_the_fixture_states_the_floor():
    rule = FIXTURE["drift_policy_rule"]
    for phrase in ("max_block_relative", "6,400 counts per block", "block_cv", "D-14"):
        assert phrase in rule, phrase


def test_the_loader_reads_the_floor(tmp_path):
    doc = copy.deepcopy(c2.V11)
    doc["drift_policy"]["max_block_relative"] = 0.075
    assert c2.load(doc, tmp_path)["drift_policy"]["max_block_relative"] == 0.075


@pytest.mark.parametrize("value", [None, 0, -0.05, "0.05"])
def test_the_loader_requires_a_positive_floor(tmp_path, value):
    def edit(d):
        d["drift_policy"]["max_block_relative"] = value
        if value is None:
            del d["drift_policy"]["max_block_relative"]
    assert f"drift_policy must be {{{KEYS}}}, positive numbers" in c2.refused_doc(tmp_path, edit)


def test_the_loader_refuses_a_floor_above_one_half(tmp_path):
    text = c2.refused_doc(tmp_path, lambda d: d["drift_policy"].update(max_block_relative=0.6))
    assert "drift_policy.max_block_relative is a share of a block's mean, in (0, 0.5]" in text


# --- the statistics and the rule ---------------------------------------------------------------------

def test_drift_stats_records_the_block_cv_and_the_relative_deviation():
    got = vsr.drift_stats(R1)
    mean = statistics.fmean(R1)
    assert got["block_cv"] == pytest.approx(statistics.stdev(R1) / mean, abs=1e-12)
    assert got["max_deviation_relative"] == pytest.approx(
        max(abs(c - mean) for c in R1) / mean, abs=1e-12)
    assert (round(got["block_cv"], 4), round(got["max_deviation_relative"], 4),
            round(got["max_deviation_sigma"], 2)) == (0.0217, 0.0354, 6.45)
    empty = vsr.drift_stats([0] * 9)
    assert empty["block_cv"] is None and empty["max_deviation_relative"] is None


@pytest.mark.parametrize("counts,beyond,beyond_sigma", [
    (R1, False, True),          # 6.45 sqrt(mean), 3.5 % of the mean: the floor keeps it
    (DIP, True, True),          # 9.82 sqrt(mean), 5.4 %: beyond both
    (LOW_OUT, True, True),      # low counts: 4 sqrt(mean) is 19.7 % of the mean, the floor never binds
    (LOW_IN, False, False),
])
def test_a_block_is_beyond_only_when_beyond_both_limits(counts, beyond, beyond_sigma):
    got = vsr.drift_stats(counts)
    assert vsr.block_beyond(got, POLICY) is beyond
    assert (got["max_deviation_sigma"] > POLICY["max_block_sigma"]) is beyond_sigma


@pytest.mark.parametrize("mean", [50, 400, 1750, 6000])
@pytest.mark.parametrize("sigma", [3.9, 4.1, 6.0, 20.0])
def test_below_6400_counts_per_block_the_rule_is_x4s(mean, sigma):
    """Below (4 / 0.05)^2 counts per block a block beyond 4 sqrt(mean) is always beyond 5 % of the
    mean: every defended cell keeps X4's block test."""
    counts = [mean] * 8 + [mean + round(sigma * math.sqrt(mean) * 9 / 8)]
    got = vsr.drift_stats(counts)
    assert got["mean"] < 6400
    assert vsr.block_beyond(got, POLICY) is (got["max_deviation_sigma"] > POLICY["max_block_sigma"])


def test_the_rehearsals_r1_baseline_is_not_void():
    voids, host = decide(R1)
    assert voids == []
    assert host["max_deviation_sigma"] > POLICY["max_block_sigma"]
    assert host["max_deviation_relative"] < POLICY["max_block_relative"]


def test_a_material_dip_at_baseline_counts_is_void_and_the_detail_names_both_limits():
    voids, host = decide(DIP)
    assert [x["reason_code"] for x in voids] == ["ATTACK_DRIFT"]
    detail = voids[0]["detail"]
    for phrase in ("9.82 sqrt(mean)", "0.0542 of the mean", "beyond both 4 and 0.05",
                   "block CV 0.0203"):
        assert phrase in detail, (phrase, detail)


@pytest.mark.parametrize("counts", [x4.SPIKE, x4.L059, x4.RISE, LOW_OUT, [0] * 9])
def test_the_clear_cases_stay_void(counts):
    """A 4.33-sigma block at 100 counts, the port-exhausted laptop baseline (its 17,829 block is
    225 % off), the 51 % rise, a low-count block 4.38 sigma out, a host without a request."""
    assert [x["reason_code"] for x in decide(counts)[0]] == ["ATTACK_DRIFT"]


def test_the_report_carries_the_floor_and_every_hosts_block_cv(tmp_path, monkeypatch):
    out = c2.validate(c2.v11_run(tmp_path, monkeypatch, defense="off", k=1))
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    block = out["report"]["stationarity"]
    assert block["policy"]["max_block_relative"] == 0.05
    assert block["hosts"]
    for host in block["hosts"].values():
        assert host["block_cv"] == pytest.approx(
            statistics.stdev(host["counts"]) / statistics.fmean(host["counts"]))
        assert host["max_deviation_relative"] is not None


# --- v10 unchanged ---------------------------------------------------------------------------------

@pytest.mark.parametrize("arm,defense,k", [("vdf", "on", 2), ("vdf", "off", 1),
                                           ("hashcash", "on", 2), ("equix", "on", 4)])
def test_v10_validation_is_the_anchors(tmp_path, validator_at_anchor, arm, defense, k):
    rd = tsv.make_run(tmp_path, arm, k=k, defense=defense)
    now = vsr.validate(str(rd), "attack")
    assert now["structured_status"] == "RUN_VALID", now["void_reasons"]
    assert now == validator_at_anchor(str(rd))


# --- the documents ---------------------------------------------------------------------------------

def test_the_readme_names_the_floor():
    readme = (PROJECT_ROOT / "experiments" / "seed" / "README.md").read_text()
    assert "`max_block_relative` × the mean" in readme and "`block_cv`" in readme
