"""X4 (the 2026-10-28 pre-server fixes; the owner's option 1): the drift test's relative-change limit
is significance-scaled. Per attacker host a run is VOID ATTACK_DRIFT when its relative change exceeds
max(max_relative_change, t(1 - false_void_per_host / 2, n - 2) x SE), SE the OLS slope's standard error
from the host's own block residuals, scaled like the change; the block test (max_block_sigma x
sqrt(mean)) is unchanged. Policy values are the manifest's (schema 7); v10 validation is untouched.
"""

import importlib.util
import json
import math
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
for _path in (HERE, PROJECT_ROOT / "tests" / "experiments",
              PROJECT_ROOT / "experiments" / "scripts" / "pow_equix"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import test_b3_time_bounded as tb3  # noqa: E402
import test_c2_v11_tooling as c2  # noqa: E402

vsr, tsv = c2.vsr, c2.tsv
# make_run points the validator at its scratch calibration set: restore its defaults
_restore_validator_paths = tsv._restore_validator_paths
ANCHOR = "436e00c5849c3fc076f2b0c8dd9f50f8d77a13bd"     # the anchor before X4
FIXTURE = json.loads(c2.V11_PATH.read_text())
POLICY = FIXTURE["drift_policy"]

# the laptop rehearsal's blocks (validation.json): L-069, Hashcash k = 1, a false VOID by noise under
# the old rule; L-057, Equi-X k = 1, a start ramp after the 10-s warm-up; L-059, a VDF baseline
# exhausting its ports; the batch's own hand cases (test_b3_time_bounded)
L069 = [184, 187, 177, 185, 202, 201, 228, 182, 196]
L057 = [173, 166, 201, 214, 201, 188, 198, 207, 211]
L059 = [4359, 4371, 4377, 2897, 2838, 17829, 4287, 4222, 4226]
RISE = [8, 8, 9, 9, 10, 11, 11, 12, 12]
SPIKE = [100, 100, 100, 100, 150, 100, 100, 100, 100]


def reference(counts):
    """An independent computation of the statistics: (r, SE of r, block deviation in sqrt(mean))."""
    n, mean = len(counts), sum(counts) / len(counts)
    xs = [i - (n - 1) / 2 for i in range(n)]
    sxx = sum(x * x for x in xs)
    slope = sum(x * (c - mean) for x, c in zip(xs, counts)) / sxx
    resid = [c - mean - slope * x for x, c in zip(xs, counts)]
    se = math.sqrt(sum(e * e for e in resid) / (n - 2) / sxx) * n / mean
    return slope * n / mean, se, max(abs(c - mean) for c in counts) / math.sqrt(mean)


def decide(counts, *, block_s=10.0, warmup=10.0, policy=POLICY):
    v = vsr.Validation("unused", "attack")
    out = vsr.check_stationarity(
        v, {"attacker-1": {"attacker-1-w1": tb3.blocks(counts, warmup=warmup, block=block_s)}},
        warmup_s=warmup, duration_s=block_s * len(counts), policy={"block_s": block_s, **policy})
    return [x["reason_code"] for x in v.voids], out["hosts"]["attacker-1"]


# --- the fixture and the loader ------------------------------------------------------------------

def test_the_fixture_pins_the_significance_scaled_policy():
    assert POLICY == {"max_relative_change": 0.05, "max_block_sigma": 4, "false_void_per_host": 0.01,
                      "max_block_relative": 0.05}      # X8 (2026-10-28): the block test's floor


def test_the_fixture_states_the_per_host_and_per_run_false_void_rates():
    rule = FIXTURE["drift_policy_rule"]
    for phrase in ("1 % per host", "1.99 % per two-host run", "simulated", "max_block_sigma"):
        assert phrase in rule, phrase


@pytest.mark.parametrize("edit,text", [
    (lambda d: d["drift_policy"].pop("false_void_per_host"), "drift_policy"),
    (lambda d: d["drift_policy"].update(false_void_per_host=0.6), "false_void_per_host"),
    (lambda d: d["drift_policy"].update(false_void_per_host=0), "drift_policy"),
])
def test_the_loader_requires_a_false_void_rate_in_0_to_one_half(tmp_path, edit, text):
    assert text in c2.refused_doc(tmp_path, edit)


# --- the statistics --------------------------------------------------------------------------------

def test_the_t_quantile_is_the_calibration_tools():
    import calibrate_pow_vs_vdf as cal
    for p, df, want in ((0.995, 7, 3.4995), (0.995, 18, 2.8784), (0.995, 16, 2.9208)):
        assert vsr.t_quantile(p, df) == pytest.approx(want, abs=1e-4)
        assert vsr.t_quantile(p, df) == pytest.approx(cal.t_quantile(p, df), abs=1e-9)


@pytest.mark.parametrize("counts", [L069, L057, RISE, SPIKE, [71, 72, 69, 72, 70, 72, 71, 72, 71]])
def test_the_standard_error_is_the_ols_residuals(counts):
    got = vsr.drift_stats(counts)
    r, se, dev = reference(counts)
    assert got["relative_change"] == pytest.approx(r, abs=1e-12)
    assert got["se_relative_change"] == pytest.approx(se, abs=1e-12)
    assert got["max_deviation_sigma"] == pytest.approx(dev, abs=1e-12)


def test_the_limit_is_the_floor_or_t_times_se():
    t7 = vsr.t_quantile(1 - POLICY["false_void_per_host"] / 2, 7)
    for counts in (L069, RISE):
        got = vsr.drift_stats(counts)
        assert vsr.drift_limit(got, POLICY) == pytest.approx(
            max(POLICY["max_relative_change"], t7 * got["se_relative_change"]))
    flat = vsr.drift_stats([2] * 20)
    assert flat["se_relative_change"] == 0 and vsr.drift_limit(flat, POLICY) == 0.05
    two = vsr.drift_stats([5, 7])                       # no residual degree of freedom
    assert two["se_relative_change"] is None and vsr.drift_limit(two, POLICY) == 0.05


# --- the decisions -----------------------------------------------------------------------------------

def test_the_laptops_false_void_by_noise_is_valid():
    """L-069: relative change 0.117 > 0.10 (old rule VOID) is 1.5 SE: noise at PoW k = 1."""
    voids, host = decide(L069)
    assert voids == [] and host["relative_change"] == pytest.approx(0.117, abs=5e-4)
    assert host["limit"] > host["relative_change"]


def test_a_start_ramp_at_pow_k1_is_below_the_tests_power():
    """L-057's start ramp (0.186) is within t x SE at PoW k = 1's counts: the drift test cannot
    tell it from noise there; X3's 30-s warm-up keeps such a ramp out of the window."""
    voids, host = decide(L057)
    assert voids == [] and host["limit"] > host["relative_change"] > 0.15


def test_a_10_percent_ramp_at_vdf_counts_is_void():
    ramp = [round(71 * (0.95 + 0.10 * (i + 0.5) / 9)) for i in range(9)]
    voids, host = decide(ramp)
    assert voids == ["ATTACK_DRIFT"] and host["relative_change"] > host["limit"] >= 0.05


@pytest.mark.parametrize("counts", [RISE, SPIKE, L059, [0] * 9])
def test_the_old_rules_clear_cases_stay_void(counts):
    """The 51 % rise (slope), the 4.33 sigma block and the port-exhausted baseline (block test,
    unchanged) and a host without a counted request."""
    assert decide(counts)[0] == ["ATTACK_DRIFT"]


@pytest.mark.parametrize("counts", [[2] * 20, [2] * 19 + [1], [1] + [2] * 19])
def test_l1_to_l3_token_clock_counts_with_an_edge_event_are_valid(counts):
    """At L1-L3 every VDF attempt ends at its token's expiry: 2 per 30-s block and process. One
    attempt more or less at a window edge gave |change| 0.15 > 0.10 under the old rule."""
    assert decide(counts, block_s=30.0, warmup=60.0)[0] == []


def test_the_report_carries_the_standard_error_and_the_limit(tmp_path, monkeypatch):
    out = c2.validate(c2.v11_run(tmp_path, monkeypatch))
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    block = out["report"]["stationarity"]
    assert block["policy"] == {"block_s": 10, **POLICY}
    for host in block["hosts"].values():
        assert {"se_relative_change", "limit"} <= set(host)


# --- v10 unchanged ---------------------------------------------------------------------------------

@pytest.fixture
def validator_at_anchor(tmp_path):
    dest = tmp_path / "anchor" / "validate_seed_run.py"
    dest.parent.mkdir(parents=True)
    dest.write_bytes(subprocess.run(
        ["git", "-C", str(PROJECT_ROOT), "show",
         f"{ANCHOR}:experiments/seed/validation/validate_seed_run.py"],
        check=True, capture_output=True).stdout)
    spec = importlib.util.spec_from_file_location("validate_seed_run_at_anchor", dest)
    module = importlib.util.module_from_spec(spec)
    saved = list(sys.path)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved

    def validate(run_dir):
        for name in ("HERE", "REPO_ROOT", "SEED_LIB", "CAMPAIGN_MANIFEST_PATH",
                     "CALIBRATION_ROOT", "RESULTS_CHECKOUT"):
            setattr(module, name, getattr(vsr, name))
        return module.validate(run_dir, "attack")
    return validate


@pytest.mark.parametrize("arm,defense,k", [("vdf", "on", 2), ("vdf", "off", 1),
                                           ("hashcash", "on", 2), ("equix", "on", 4)])
def test_v10_validation_is_the_anchors(tmp_path, validator_at_anchor, arm, defense, k):
    rd = tsv.make_run(tmp_path, arm, k=k, defense=defense)
    now = vsr.validate(str(rd), "attack")
    assert now["structured_status"] == "RUN_VALID", now["void_reasons"]
    assert now == validator_at_anchor(str(rd))
