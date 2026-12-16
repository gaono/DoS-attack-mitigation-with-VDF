"""Unit tests for src/vdf_selector/growth.py — the canonical T-growth module.

Test classes are added step by step (R1..R7 of the approved plan); each class
tests only capability that exists at its step.
"""

import logging
import math
import os
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf_selector import growth  # noqa: E402
from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector, MAX_TIME_PARAMETER  # noqa: E402
from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector  # noqa: E402

N, G = 1000003, 2
MODELS = sorted(growth.SUPPORTED_GROWTH_MODELS)
ESCALATIONS = [0, 1, 2, 5, 9, 10, 11, 19, 20, 21, 29, 30, 31, 50, 100, 710, 1000, 10**6]


def _make_logger():
    lg = logging.getLogger("test-growth")
    lg.handlers[:] = [logging.NullHandler()]
    lg.propagate = False
    lg.setLevel(logging.CRITICAL)
    return lg


def _stateful_roles(base):
    """Stateful role bindings: scale is the initial base (fixed 1000),
    step base and logistic floor are the (possibly adaptive) current base,
    the logistic ceiling is MAX_TIME_PARAMETER."""
    return dict(scale_t=1000, step_base_t=base, logistic_floor_t=base,
                logistic_ceiling_t=MAX_TIME_PARAMETER)


def _stateless_roles(m, M):
    """Stateless role bindings: every base role is min_difficulty_t, the
    logistic ceiling is max_difficulty_t."""
    return dict(scale_t=m, step_base_t=m, logistic_floor_t=m,
                logistic_ceiling_t=M)


# ===========================================================================
# R1 — raw formula extraction
# ===========================================================================

# NOTE (R13): the former TestRawAgainstOldStateful compared compute_raw_t
# against the live stateful model methods. Those methods were removed when
# the stateful selector migrated to this module; the identical equality is
# pinned permanently by the golden-fixture equivalence gate
# (tests/test_growth_equivalence.py) against the recorded pre-refactor
# behavior, which supersedes the live comparison.


# NOTE (R8): the former TestRawAgainstOldStateless compared compute_raw_t
# against the live StatelessVDFSelector._compute_base_difficulty. That method
# was removed when the selector migrated to this module; the identical
# equality is pinned permanently by the golden-fixture equivalence gate
# (tests/test_growth_equivalence.py) against the recorded pre-refactor
# behavior, which supersedes the live comparison.


class TestRawHandComputed:
    def test_linear(self):
        assert growth.compute_raw_t("linear", 5, **_stateless_roles(1000, 10**9)) == 5000
        assert growth.compute_raw_t("linear", 0, **_stateless_roles(1000, 10**9)) == 0

    def test_exponential(self):
        assert growth.compute_raw_t("exponential", 10, **_stateless_roles(1000, 10**9)) == 100000
        assert growth.compute_raw_t("exponential", 0, **_stateless_roles(1000, 10**9)) == 0

    def test_step_thresholds(self):
        r = _stateful_roles(2000)
        assert growth.compute_raw_t("step", 9, **r) == 8000
        assert growth.compute_raw_t("step", 10, **r) == 32000
        assert growth.compute_raw_t("step", 29, **r) == 32000
        assert growth.compute_raw_t("step", 30, **r) == 128000
        assert growth.compute_raw_t("step", 0, **r) == 8000  # raw: 4 * step base

    def test_logarithmic_truncation_not_rounding(self):
        # 1000 * 10 * ln(2) = 6931.47... -> int() truncates to 6931
        assert growth.compute_raw_t("logarithmic", 2, **_stateless_roles(1000, 10**9)) == 6931
        assert growth.compute_raw_t("logarithmic", 0, **_stateless_roles(1000, 10**9)) == 1000
        assert growth.compute_raw_t("logarithmic", 1, **_stateless_roles(1000, 10**9)) == 1000

    def test_logistic_truncation_and_floor(self, fixture_era_growth):
        # Hand computation at the baseline-tag constants (x0=20, L=64_000_000),
        # where escalation x0+2 is rounding-sensitive; the ceiling is passed
        # explicitly and x0 comes from the fixture-era pin.
        L = fixture_era_growth["MAX_TIME_PARAMETER"]
        x0 = fixture_era_growth["LOGISTIC_X0"]
        a = x0 + 2
        val = L / (1 + math.exp(-1.0 * (a - x0)))
        expected = max(1000, int(val))
        assert expected != round(val), "case must be rounding-sensitive"
        roles = dict(_stateful_roles(1000), logistic_ceiling_t=L)
        assert growth.compute_raw_t("logistic", a, **roles) == expected
        # in-model floor: below-midpoint value collapses to the floor
        assert growth.compute_raw_t("logistic", 1, **_stateful_roles(8000)) == 8000

    def test_logistic_saturation_region(self):
        # exp(-(710-20)) underflows toward 0 -> val ~= L
        assert growth.compute_raw_t("logistic", 710, **_stateful_roles(1000)) == MAX_TIME_PARAMETER

    def test_unknown_model_raises(self):
        with pytest.raises(ValueError, match="model must be one of"):
            growth.compute_raw_t("unknown", 1, **_stateless_roles(1, 5))


class TestRawMonotonicity:
    @pytest.mark.parametrize("model", MODELS)
    def test_nondecreasing_in_escalation(self, model):
        r = _stateful_roles(1000)
        values = [growth.compute_raw_t(model, a, **r) for a in ESCALATIONS]
        assert values == sorted(values), model

    def test_monotone_in_scale(self):
        for model in ("linear", "exponential", "logarithmic"):
            lo = growth.compute_raw_t(model, 5, **_stateless_roles(100, 10**9))
            hi = growth.compute_raw_t(model, 5, **_stateless_roles(1000, 10**9))
            assert lo <= hi, model

    def test_monotone_in_step_base_and_floor(self):
        assert (growth.compute_raw_t("step", 5, **_stateful_roles(1000))
                <= growth.compute_raw_t("step", 5, **_stateful_roles(8000)))
        assert (growth.compute_raw_t("logistic", 1, **_stateful_roles(1000))
                <= growth.compute_raw_t("logistic", 1, **_stateful_roles(8000)))


# ===========================================================================
# R2 — escalation validation helper (D6 contract)
# ===========================================================================

class TestValidateEscalation:
    UINT32_MAX = 2**32 - 1

    @pytest.mark.parametrize("bad", [True, False])
    def test_bool_raises_type_error(self, bad):
        with pytest.raises(TypeError, match="escalation must be int"):
            growth._validate_escalation(bad)

    @pytest.mark.parametrize("bad", [1.5, 0.0, "3", None, 2 + 0j])
    def test_non_integer_raises_type_error(self, bad):
        with pytest.raises(TypeError, match="escalation must be int"):
            growth._validate_escalation(bad)

    @pytest.mark.parametrize("bad", [-1, -1000])
    def test_negative_raises_value_error(self, bad):
        with pytest.raises(ValueError, match="must be >= 0"):
            growth._validate_escalation(bad)

    def test_zero_is_accepted_for_d1_handling(self):
        assert growth._validate_escalation(0) is None

    @pytest.mark.parametrize("ok", [1, 5, 1000, 2**32 - 1])
    def test_valid_range_accepted(self, ok):
        assert growth._validate_escalation(ok) is None

    def test_above_uint32_raises_value_error(self):
        with pytest.raises(ValueError, match="must be <="):
            growth._validate_escalation(self.UINT32_MAX + 1)


# ===========================================================================
# R3 — zero-escalation policy stage (D1)
# ===========================================================================

class TestZeroEscalationPolicy:
    ROLES = dict(scale_t=1000, step_base_t=2000, logistic_floor_t=2000,
                 logistic_ceiling_t=64_000_000)

    @pytest.mark.parametrize("model", MODELS)
    def test_zero_selects_min_t_as_base_for_every_model(self, model):
        assert growth._select_base_t(model, 0, min_t=1000, **self.ROLES) == 1000
        assert growth._select_base_t(model, 0, min_t=777, **self.ROLES) == 777

    @pytest.mark.parametrize("model", MODELS)
    def test_zero_skips_model_dispatch(self, model, monkeypatch):
        for helper in ("_linear_t", "_exponential_t", "_step_t",
                       "_logarithmic_t", "_logistic_t"):
            monkeypatch.setattr(growth, helper, _raise_if_called(helper))
        assert growth._select_base_t(model, 0, min_t=1000, **self.ROLES) == 1000

    def test_all_models_identical_at_zero(self):
        results = {growth._select_base_t(m, 0, min_t=1234, **self.ROLES)
                   for m in MODELS}
        assert results == {1234}

    @pytest.mark.parametrize("model", MODELS)
    def test_positive_escalation_proceeds_to_model_evaluation(self, model):
        expected = growth.compute_raw_t(model, 5, **self.ROLES)
        assert growth._select_base_t(model, 5, min_t=1000, **self.ROLES) == expected

    def test_validation_precedes_zero_handling(self):
        with pytest.raises(TypeError):
            growth._select_base_t("linear", False, min_t=1000, **self.ROLES)
        with pytest.raises(ValueError):
            growth._select_base_t("linear", -1, min_t=1000, **self.ROLES)

    def test_unknown_model_rejected_even_at_zero(self):
        with pytest.raises(ValueError, match="model must be one of"):
            growth._select_base_t("unknown", 0, min_t=1000, **self.ROLES)


def _raise_if_called(name):
    def _boom(*args, **kwargs):
        raise AssertionError(f"model helper {name} must not be called")
    return _boom


# ===========================================================================
# R4 — pre/post randomness clamp stages (D3)
# ===========================================================================

class TestClampStages:
    @pytest.mark.parametrize("raw,expected", [
        (0, 1000.0),          # below min
        (999, 1000.0),        # just below min
        (1000, 1000.0),       # equal to min
        (5000, 5000.0),       # inside range
        (64_000_000, 64_000_000.0),   # equal to max
        (10**15, 64_000_000.0),       # above max
    ])
    def test_pre_clamp(self, raw, expected):
        got = growth._pre_randomness_clamp(raw, min_t=1000, max_t=64_000_000)
        assert got == expected and isinstance(got, float)

    @pytest.mark.parametrize("t,expected", [
        (0, 1000), (999, 1000), (1000, 1000), (5000, 5000),
        (64_000_000, 64_000_000), (64_000_001, 64_000_000),
    ])
    def test_post_clamp(self, t, expected):
        assert growth._post_randomness_clamp(t, min_t=1000, max_t=64_000_000) == expected

    @pytest.mark.parametrize("model", MODELS)
    def test_d1_base_flows_through_clamps(self, model):
        roles = dict(scale_t=1000, step_base_t=8000, logistic_floor_t=8000,
                     logistic_ceiling_t=64_000_000)
        base = growth._select_base_t(model, 0, min_t=1000, **roles)
        pre = growth._pre_randomness_clamp(base, min_t=1000, max_t=64_000_000)
        assert pre == 1000.0  # the D1 base is a no-op for the pre-clamp
        assert growth._post_randomness_clamp(int(pre), min_t=1000,
                                             max_t=64_000_000) == 1000


# ===========================================================================
# R5 — pure randomness-sample application (D4, pure half)
# ===========================================================================

class TestApplyRandomnessSample:
    def test_zero_sample_is_identity_for_integral_bases(self):
        assert growth.apply_randomness_sample(1000.0, 0.0) == 1000
        assert growth.apply_randomness_sample(64_000_000.0, 0.0) == 64_000_000

    def test_positive_sample_increases(self):
        assert growth.apply_randomness_sample(1000.0, 0.5) == 1500
        assert growth.apply_randomness_sample(1000.0, 0.2) == 1200

    def test_negative_sample_decreases(self):
        assert growth.apply_randomness_sample(1000.0, -0.5) == 500
        assert growth.apply_randomness_sample(1000.0, -0.2) == 800

    def test_bankers_rounding_at_exact_half_points(self):
        # products chosen to be exactly representable in binary
        assert growth.apply_randomness_sample(1.0, 0.5) == 2      # 1.5 -> 2
        assert growth.apply_randomness_sample(3.0, -0.5) == 2     # 1.5 -> 2
        assert growth.apply_randomness_sample(5.0, -0.5) == 2     # 2.5 -> 2
        assert growth.apply_randomness_sample(2.0, 0.25) == 2     # 2.5 -> 2

    def test_just_below_and_above_half_points(self):
        assert growth.apply_randomness_sample(2.0, 0.249999999999999) == 2
        assert growth.apply_randomness_sample(2.0, 0.250000000000001) == 3
        assert growth.apply_randomness_sample(2.0, -0.250000000000001) == 1
        assert growth.apply_randomness_sample(2.0, -0.249999999999999) == 2

    def test_sample_applied_exactly_once(self):
        # applying the definition once must equal the function; applying it
        # twice must not (guards against double application)
        t, s = 1000.0, 0.3
        once = int(round(t * (1.0 + s)))
        assert growth.apply_randomness_sample(t, s) == once
        assert growth.apply_randomness_sample(t, s) != int(round(once * (1.0 + s)))

    def test_nan_and_infinity_characterization(self):
        with pytest.raises(ValueError):
            growth.apply_randomness_sample(1000.0, float("nan"))
        with pytest.raises(OverflowError):
            growth.apply_randomness_sample(1000.0, float("inf"))
        with pytest.raises(OverflowError):
            growth.apply_randomness_sample(1000.0, float("-inf"))


# ===========================================================================
# R6 — non-pure injectable RNG sampling adapter (D4, sampling half)
# ===========================================================================

class FakeRNG:
    """Injectable fake: records uniform() calls and returns scripted values.
    New tests inject this object; nothing patches growth.random.uniform."""

    def __init__(self, values):
        self.values = list(values)
        self.calls = []

    def uniform(self, a, b):
        self.calls.append((a, b))
        return self.values.pop(0)


class TestSampleRandomness:
    def test_alpha_zero_returns_zero_and_consumes_no_rng(self):
        rng = FakeRNG([])
        assert growth.sample_randomness(0.0, rng=rng) == 0.0
        assert rng.calls == []

    def test_alpha_zero_int_also_consumes_no_rng(self):
        rng = FakeRNG([])
        assert growth.sample_randomness(0, rng=rng) == 0.0
        assert rng.calls == []

    def test_positive_alpha_exactly_one_uniform_with_exact_bounds(self):
        rng = FakeRNG([0.123])
        got = growth.sample_randomness(0.2, rng=rng)
        assert rng.calls == [(-0.2, 0.2)]
        assert got == 0.123  # forwarded unchanged

    def test_forwarding_is_unmodified_for_negative_samples(self):
        rng = FakeRNG([-0.499])
        assert growth.sample_randomness(0.5, rng=rng) == -0.499
        assert rng.calls == [(-0.5, 0.5)]

    def test_deterministic_under_controlled_fake(self):
        assert growth.sample_randomness(0.3, rng=FakeRNG([0.25])) == 0.25
        assert growth.sample_randomness(0.3, rng=FakeRNG([0.25])) == 0.25

    def test_accepts_private_random_instance(self):
        import random as _random
        r1 = _random.Random(1234)
        r2 = _random.Random(1234)
        s = growth.sample_randomness(0.2, rng=r1)
        assert s == r2.uniform(-0.2, 0.2)
        assert -0.2 <= s <= 0.2
        # exactly one draw consumed: subsequent state matches
        assert r1.random() == r2.random()


# ===========================================================================
# R7 — canonical pipeline composition
# ===========================================================================

STATEFUL_PIPE = dict(scale_t=1000, step_base_t=1000, logistic_floor_t=1000,
                     logistic_ceiling_t=64_000_000, min_t=1000, max_t=64_000_000)


class TestComputeChallengeTComposition:
    @pytest.mark.parametrize("model", MODELS)
    def test_zero_escalation_alpha_zero_returns_exactly_min_t(self, model):
        assert growth.compute_challenge_t(model, 0, **STATEFUL_PIPE) == 1000

    @pytest.mark.parametrize("model", MODELS)
    def test_zero_escalation_skips_model_helpers(self, model, monkeypatch):
        for helper in ("_linear_t", "_exponential_t", "_step_t",
                       "_logarithmic_t", "_logistic_t"):
            monkeypatch.setattr(growth, helper, _raise_if_called(helper))
        result = growth.compute_challenge_t(model, 0, **STATEFUL_PIPE,
                                            randomness_sample=0.1)
        if model == "constant":
            assert result == 1000
        else:
            assert result == 1100

    def test_all_models_identical_at_zero_for_same_explicit_sample(self):
        non_constant = [m for m in MODELS if m != "constant"]
        for sample in (-0.5, -0.2, 0.0, 0.2, 0.5):
            results = {growth.compute_challenge_t(m, 0, **STATEFUL_PIPE,
                                                  randomness_sample=sample)
                       for m in non_constant}
            assert len(results) == 1, sample
        for sample in (-0.5, -0.2, 0.0, 0.2, 0.5):
            assert growth.compute_challenge_t("constant", 0, **STATEFUL_PIPE,
                                              randomness_sample=sample) == 1000

    def test_negative_sample_reaches_lower_clamp_at_zero(self):
        assert growth.compute_challenge_t("linear", 0, **STATEFUL_PIPE,
                                          randomness_sample=-0.5) == 1000

    def test_positive_sample_raises_above_min_at_zero(self):
        assert growth.compute_challenge_t("linear", 0, **STATEFUL_PIPE,
                                          randomness_sample=0.5) == 1500

    @pytest.mark.parametrize("sample", [-0.99, -0.5, 0.0, 0.5, 0.99])
    @pytest.mark.parametrize("a", [0, 1, 50, 10**6])
    def test_result_always_within_bounds(self, a, sample):
        for model in MODELS:
            t = growth.compute_challenge_t(model, a, **STATEFUL_PIPE,
                                           randomness_sample=sample)
            assert 1000 <= t <= 64_000_000, (model, a, sample)

    def test_pure_no_global_rng_consumption(self):
        import random as _random
        _random.seed(99)
        state = _random.getstate()
        growth.compute_challenge_t("logistic", 25, **STATEFUL_PIPE,
                                   randomness_sample=0.3)
        assert _random.getstate() == state

    def test_validation_first(self):
        with pytest.raises(TypeError):
            growth.compute_challenge_t("linear", True, **STATEFUL_PIPE)
        with pytest.raises(ValueError):
            growth.compute_challenge_t("linear", -1, **STATEFUL_PIPE)


class TestDrawChallengeT:
    def test_alpha_zero_consumes_no_rng(self):
        rng = FakeRNG([])
        t = growth.draw_challenge_t("linear", 5, **STATEFUL_PIPE,
                                    alpha=0.0, rng=rng)
        assert t == 5000 and rng.calls == []

    def test_zero_escalation_positive_alpha_consumes_exactly_one_sample(self):
        rng = FakeRNG([0.2])
        t = growth.draw_challenge_t("linear", 0, **STATEFUL_PIPE,
                                    alpha=0.5, rng=rng)
        assert rng.calls == [(-0.5, 0.5)]
        assert t == 1200  # min_t is the pre-randomness base, not the final T


# ===========================================================================
# Post-R13 audit — role-mapping drift guard and exhaustive dispatch coverage
# ===========================================================================

class TestModelRoleMappingGuard:
    """Pins which role each model consumes (linear/exponential/logarithmic ->
    scale_t; step -> step_base_t; logistic -> logistic_floor_t +
    logistic_ceiling_t) so the mapping cannot drift without a test failure,
    and proves the dispatch handles every SUPPORTED_GROWTH_MODELS member."""

    BASE = dict(scale_t=1000, step_base_t=3000, logistic_floor_t=3000,
                logistic_ceiling_t=64_000_000)
    ROLE_SENSITIVITY = {
        "linear": {"scale_t"},
        "exponential": {"scale_t"},
        "logarithmic": {"scale_t"},
        "step": {"step_base_t"},
        "logistic": {"logistic_floor_t", "logistic_ceiling_t"},
        "constant": {"scale_t"},
    }

    def test_mapping_is_exhaustive_over_supported_models(self):
        assert set(self.ROLE_SENSITIVITY) == set(growth.SUPPORTED_GROWTH_MODELS)

    @pytest.mark.parametrize("model", MODELS)
    def test_each_model_reads_only_its_mapped_roles(self, model, fixture_era_growth):
        # escalation chosen so every model is in a role-sensitive regime
        # (logistic below midpoint -> floor-bound; step in first tier). The
        # grid (BASE, a=5, probe at 50) was designed for the baseline-tag
        # midpoint x0=20, which fixture_era_growth pins for this test.
        a = 5
        baseline = growth.compute_raw_t(model, a, **self.BASE)
        for role in ("scale_t", "step_base_t", "logistic_floor_t",
                     "logistic_ceiling_t"):
            bumped = dict(self.BASE)
            bumped[role] = self.BASE[role] * 2
            changed = growth.compute_raw_t(model, a, **bumped) != baseline
            should_change = role in self.ROLE_SENSITIVITY[model]
            if role == "logistic_ceiling_t" and model == "logistic":
                # ceiling sensitivity shows past the midpoint instead
                changed = (growth.compute_raw_t(model, 50, **bumped)
                           != growth.compute_raw_t(model, 50, **self.BASE))
                should_change = True
            assert changed == should_change, (model, role)

    def test_every_supported_model_is_dispatched_and_unknown_raises(self):
        for model in growth.SUPPORTED_GROWTH_MODELS:
            assert isinstance(growth.compute_raw_t(model, 3, **self.BASE), int)
            assert isinstance(
                growth._select_base_t(model, 0, min_t=1000, **self.BASE), int)
        with pytest.raises(ValueError):
            growth.compute_raw_t("novel-model", 3, **self.BASE)
        with pytest.raises(ValueError):
            growth._select_base_t("novel-model", 0, min_t=1000, **self.BASE)
