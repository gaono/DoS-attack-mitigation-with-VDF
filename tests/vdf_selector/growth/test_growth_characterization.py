"""Characterization tests for growth-model pipeline (CP1-B §7).

Lock down the exact integer output of every existing model before adding
the ``constant`` model. Every assertion uses exact integer equality.
"""

import math
import unittest

from src.vdf_selector.growth import (
    DEFAULT_INITIAL_BASE_T,
    MAX_TIME_PARAMETER,
    SUPPORTED_GROWTH_MODELS,
    DEFAULT_GROWTH_MODEL,
    LOGISTIC_K,
    LOGISTIC_X0,
    STEP_THRESHOLD_LOW,
    STEP_THRESHOLD_HIGH,
    STEP_MULTIPLIERS,
    LOGARITHMIC_MULTIPLIER,
    compute_challenge_t,
    compute_raw_t,
    draw_challenge_t,
    sample_randomness,
    apply_randomness_sample,
    _validate_escalation,
    _select_base_t,
)
from src.vdf_selector.constants import UINT32_MAX


BASE = DEFAULT_INITIAL_BASE_T
MAX_T = MAX_TIME_PARAMETER


class TestLinearCharacterization(unittest.TestCase):

    def test_escalation_0_d1(self):
        t = compute_challenge_t("linear", 0, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE)

    def test_escalation_1(self):
        t = compute_challenge_t("linear", 1, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, 1 * BASE)

    def test_escalation_5(self):
        t = compute_challenge_t("linear", 5, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, 5 * BASE)

    def test_escalation_100(self):
        raw = 100 * BASE
        expected = min(raw, MAX_T)
        t = compute_challenge_t("linear", 100, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, expected)

    def test_clamped_at_max(self):
        esc = MAX_T // BASE + 1
        t = compute_challenge_t("linear", esc, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, MAX_T)

    def test_different_scale(self):
        t = compute_challenge_t("linear", 10, scale_t=500, step_base_t=500,
                                logistic_floor_t=500, logistic_ceiling_t=MAX_T,
                                min_t=500, max_t=MAX_T)
        self.assertEqual(t, 5000)

    def test_raw_value(self):
        raw = compute_raw_t("linear", 7, scale_t=BASE, step_base_t=BASE,
                            logistic_floor_t=BASE, logistic_ceiling_t=MAX_T)
        self.assertEqual(raw, 7 * BASE)


class TestExponentialCharacterization(unittest.TestCase):

    def test_escalation_0_d1(self):
        t = compute_challenge_t("exponential", 0, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE)

    def test_escalation_1(self):
        t = compute_challenge_t("exponential", 1, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE * 1)

    def test_escalation_5(self):
        t = compute_challenge_t("exponential", 5, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE * 25)

    def test_escalation_10(self):
        t = compute_challenge_t("exponential", 10, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE * 100)

    def test_clamped_at_max(self):
        esc = int(math.sqrt(MAX_T / BASE)) + 1
        t = compute_challenge_t("exponential", esc, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, MAX_T)

    def test_raw_value(self):
        raw = compute_raw_t("exponential", 3, scale_t=BASE, step_base_t=BASE,
                            logistic_floor_t=BASE, logistic_ceiling_t=MAX_T)
        self.assertEqual(raw, BASE * 9)


class TestStepCharacterization(unittest.TestCase):

    def test_escalation_0_d1(self):
        t = compute_challenge_t("step", 0, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE)

    def test_below_low_threshold(self):
        t = compute_challenge_t("step", 5, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE * STEP_MULTIPLIERS[0])

    def test_at_low_threshold(self):
        t = compute_challenge_t("step", STEP_THRESHOLD_LOW, scale_t=BASE,
                                step_base_t=BASE, logistic_floor_t=BASE,
                                logistic_ceiling_t=MAX_T, min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE * STEP_MULTIPLIERS[1])

    def test_just_below_low_threshold(self):
        t = compute_challenge_t("step", STEP_THRESHOLD_LOW - 1, scale_t=BASE,
                                step_base_t=BASE, logistic_floor_t=BASE,
                                logistic_ceiling_t=MAX_T, min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE * STEP_MULTIPLIERS[0])

    def test_between_thresholds(self):
        t = compute_challenge_t("step", 20, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE * STEP_MULTIPLIERS[1])

    def test_at_high_threshold(self):
        t = compute_challenge_t("step", STEP_THRESHOLD_HIGH, scale_t=BASE,
                                step_base_t=BASE, logistic_floor_t=BASE,
                                logistic_ceiling_t=MAX_T, min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE * STEP_MULTIPLIERS[2])

    def test_just_below_high_threshold(self):
        t = compute_challenge_t("step", STEP_THRESHOLD_HIGH - 1, scale_t=BASE,
                                step_base_t=BASE, logistic_floor_t=BASE,
                                logistic_ceiling_t=MAX_T, min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE * STEP_MULTIPLIERS[1])

    def test_above_high_threshold(self):
        t = compute_challenge_t("step", 50, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE * STEP_MULTIPLIERS[2])

    def test_adaptive_base(self):
        adaptive = BASE * 2
        t = compute_challenge_t("step", 5, scale_t=BASE, step_base_t=adaptive,
                                logistic_floor_t=adaptive, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, adaptive * STEP_MULTIPLIERS[0])


class TestLogarithmicCharacterization(unittest.TestCase):

    def test_escalation_0_d1(self):
        t = compute_challenge_t("logarithmic", 0, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE)

    def test_escalation_1(self):
        t = compute_challenge_t("logarithmic", 1, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE)

    def test_escalation_2(self):
        expected = int(BASE * LOGARITHMIC_MULTIPLIER * math.log(2))
        t = compute_challenge_t("logarithmic", 2, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, max(BASE, expected))

    def test_escalation_100(self):
        expected = int(BASE * LOGARITHMIC_MULTIPLIER * math.log(100))
        t = compute_challenge_t("logarithmic", 100, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, max(BASE, expected))

    def test_raw_at_1(self):
        raw = compute_raw_t("logarithmic", 1, scale_t=BASE, step_base_t=BASE,
                            logistic_floor_t=BASE, logistic_ceiling_t=MAX_T)
        self.assertEqual(raw, BASE)

    def test_raw_at_2(self):
        raw = compute_raw_t("logarithmic", 2, scale_t=BASE, step_base_t=BASE,
                            logistic_floor_t=BASE, logistic_ceiling_t=MAX_T)
        self.assertEqual(raw, int(BASE * LOGARITHMIC_MULTIPLIER * math.log(2)))


class TestLogisticCharacterization(unittest.TestCase):

    def test_escalation_0_d1(self):
        t = compute_challenge_t("logistic", 0, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE)

    def test_escalation_1(self):
        L, k, x0 = MAX_T, LOGISTIC_K, LOGISTIC_X0
        expected_raw = max(BASE, int(L / (1 + math.exp(-k * (1 - x0)))))
        t = compute_challenge_t("logistic", 1, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, max(BASE, expected_raw))

    def test_at_midpoint(self):
        L, k, x0 = MAX_T, LOGISTIC_K, LOGISTIC_X0
        expected_raw = max(BASE, int(L / (1 + math.exp(-k * (x0 - x0)))))
        t = compute_challenge_t("logistic", x0, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, expected_raw)
        self.assertEqual(t, max(BASE, int(L / 2)))

    def test_high_escalation_saturates(self):
        t = compute_challenge_t("logistic", 100, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        L, k, x0 = MAX_T, LOGISTIC_K, LOGISTIC_X0
        expected = max(BASE, int(L / (1 + math.exp(-k * (100 - x0)))))
        self.assertEqual(t, expected)
        self.assertGreater(t, MAX_T * 0.99)

    def test_floor_applies(self):
        floor = 5000
        t = compute_challenge_t("logistic", 1, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=floor, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        L, k, x0 = MAX_T, LOGISTIC_K, LOGISTIC_X0
        raw_val = int(L / (1 + math.exp(-k * (1 - x0))))
        expected = max(floor, raw_val)
        self.assertEqual(t, max(BASE, expected))

    def test_adaptive_floor(self):
        adaptive = BASE * 4
        t = compute_challenge_t("logistic", 1, scale_t=BASE, step_base_t=adaptive,
                                logistic_floor_t=adaptive, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        L, k, x0 = MAX_T, LOGISTIC_K, LOGISTIC_X0
        raw_val = int(L / (1 + math.exp(-k * (1 - x0))))
        expected = max(adaptive, raw_val)
        self.assertEqual(t, max(BASE, expected))


class TestD1ZeroPolicy(unittest.TestCase):
    """Verify D1 zero-escalation policy for all existing models."""

    def _compute_at_zero(self, model):
        return compute_challenge_t(model, 0, scale_t=BASE, step_base_t=BASE,
                                   logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                   min_t=BASE, max_t=MAX_T)

    def test_linear_zero(self):
        self.assertEqual(self._compute_at_zero("linear"), BASE)

    def test_exponential_zero(self):
        self.assertEqual(self._compute_at_zero("exponential"), BASE)

    def test_step_zero(self):
        self.assertEqual(self._compute_at_zero("step"), BASE)

    def test_logarithmic_zero(self):
        self.assertEqual(self._compute_at_zero("logarithmic"), BASE)

    def test_logistic_zero(self):
        self.assertEqual(self._compute_at_zero("logistic"), BASE)

    def test_d1_returns_min_t_not_scale_t(self):
        """D1 returns min_t, not scale_t, when they differ."""
        min_val = 500
        scale_val = 2000
        for model in ["linear", "exponential", "step", "logarithmic", "logistic"]:
            t = compute_challenge_t(model, 0, scale_t=scale_val, step_base_t=scale_val,
                                    logistic_floor_t=scale_val, logistic_ceiling_t=MAX_T,
                                    min_t=min_val, max_t=MAX_T)
            self.assertEqual(t, min_val, f"D1 failed for {model}: expected {min_val}, got {t}")


class TestRandomnessBehavior(unittest.TestCase):
    """Characterize randomness behavior for existing models."""

    def test_zero_alpha_no_change(self):
        for model in ["linear", "exponential", "step", "logarithmic", "logistic"]:
            t = compute_challenge_t(model, 5, scale_t=BASE, step_base_t=BASE,
                                    logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                    min_t=BASE, max_t=MAX_T, randomness_sample=0.0)
            t2 = compute_challenge_t(model, 5, scale_t=BASE, step_base_t=BASE,
                                     logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                     min_t=BASE, max_t=MAX_T)
            self.assertEqual(t, t2, f"zero randomness changed {model}")

    def test_positive_sample_increases(self):
        t_base = compute_challenge_t("linear", 5, scale_t=BASE, step_base_t=BASE,
                                     logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                     min_t=BASE, max_t=MAX_T)
        t_up = compute_challenge_t("linear", 5, scale_t=BASE, step_base_t=BASE,
                                   logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                   min_t=BASE, max_t=MAX_T, randomness_sample=0.5)
        self.assertGreater(t_up, t_base)

    def test_negative_sample_decreases(self):
        t_base = compute_challenge_t("linear", 10, scale_t=BASE, step_base_t=BASE,
                                     logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                     min_t=BASE, max_t=MAX_T)
        t_down = compute_challenge_t("linear", 10, scale_t=BASE, step_base_t=BASE,
                                     logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                     min_t=BASE, max_t=MAX_T, randomness_sample=-0.3)
        self.assertLess(t_down, t_base)

    def test_randomness_exact_formula(self):
        raw = 5 * BASE
        sample = 0.25
        expected = int(round(float(raw) * (1.0 + sample)))
        t = compute_challenge_t("linear", 5, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T, randomness_sample=sample)
        self.assertEqual(t, expected)

    def test_sample_randomness_zero_alpha(self):
        s = sample_randomness(0)
        self.assertEqual(s, 0.0)

    def test_apply_randomness_sample_exact(self):
        self.assertEqual(apply_randomness_sample(5000.0, 0.0), 5000)
        self.assertEqual(apply_randomness_sample(5000.0, 0.5), 7500)
        self.assertEqual(apply_randomness_sample(5000.0, -0.5), 2500)


class TestValidationBehavior(unittest.TestCase):

    def test_negative_escalation_raises(self):
        with self.assertRaises(ValueError):
            compute_challenge_t("linear", -1, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)

    def test_bool_escalation_raises(self):
        with self.assertRaises(TypeError):
            compute_challenge_t("linear", True, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)

    def test_float_escalation_raises(self):
        with self.assertRaises(TypeError):
            compute_challenge_t("linear", 1.5, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)

    def test_over_uint32_raises(self):
        with self.assertRaises(ValueError):
            compute_challenge_t("linear", UINT32_MAX + 1, scale_t=BASE,
                                step_base_t=BASE, logistic_floor_t=BASE,
                                logistic_ceiling_t=MAX_T, min_t=BASE, max_t=MAX_T)

    def test_unknown_model_raises(self):
        with self.assertRaises(ValueError):
            compute_challenge_t("unknown", 1, scale_t=BASE, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)

    def test_uint32_max_accepted(self):
        t = compute_challenge_t("linear", UINT32_MAX, scale_t=BASE,
                                step_base_t=BASE, logistic_floor_t=BASE,
                                logistic_ceiling_t=MAX_T, min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, MAX_T)


class TestReturnType(unittest.TestCase):

    def test_all_models_return_int(self):
        for model in SUPPORTED_GROWTH_MODELS:
            t = compute_challenge_t(model, 5, scale_t=BASE, step_base_t=BASE,
                                    logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                    min_t=BASE, max_t=MAX_T)
            self.assertIsInstance(t, int, f"{model} returned {type(t)}")


class TestStatefulBindings(unittest.TestCase):
    """Characterize with stateful-style bindings (adaptive _current_base_t)."""

    def test_step_with_adaptive_base(self):
        adaptive = BASE * 4
        t = compute_challenge_t("step", 5, scale_t=BASE, step_base_t=adaptive,
                                logistic_floor_t=adaptive, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, adaptive * STEP_MULTIPLIERS[0])

    def test_logistic_with_adaptive_floor(self):
        adaptive = BASE * 4
        L, k, x0 = MAX_T, LOGISTIC_K, LOGISTIC_X0
        raw = int(L / (1 + math.exp(-k * (5 - x0))))
        expected = max(adaptive, raw)
        expected = max(BASE, min(expected, MAX_T))
        t = compute_challenge_t("logistic", 5, scale_t=BASE, step_base_t=adaptive,
                                logistic_floor_t=adaptive, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, expected)


class TestStatelessBindings(unittest.TestCase):
    """Characterize with stateless-style bindings (min == scale)."""

    def test_linear_stateless(self):
        min_d = BASE
        max_d = MAX_T
        t = compute_challenge_t("linear", 5, scale_t=min_d, step_base_t=min_d,
                                logistic_floor_t=min_d, logistic_ceiling_t=max_d,
                                min_t=min_d, max_t=max_d)
        self.assertEqual(t, 5 * min_d)


# ---------------------------------------------------------------------------
# Constant model structural tests (CP1-B §8)
# ---------------------------------------------------------------------------

CONST_T = 7000  # must differ from BASE (= DEFAULT_INITIAL_BASE_T = 5000 since 871debe)


class TestConstantStructural(unittest.TestCase):
    """Constant model with min_t != configured_constant_t."""

    def test_escalation_0(self):
        t = compute_challenge_t("constant", 0, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, CONST_T)

    def test_escalation_1(self):
        t = compute_challenge_t("constant", 1, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, CONST_T)

    def test_escalation_100(self):
        t = compute_challenge_t("constant", 100, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, CONST_T)

    def test_max_escalation(self):
        t = compute_challenge_t("constant", UINT32_MAX, scale_t=CONST_T,
                                step_base_t=BASE, logistic_floor_t=BASE,
                                logistic_ceiling_t=MAX_T, min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, CONST_T)

    def test_nonzero_randomness_ignored(self):
        t = compute_challenge_t("constant", 5, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T, randomness_sample=0.9)
        self.assertEqual(t, CONST_T)

    def test_negative_randomness_ignored(self):
        t = compute_challenge_t("constant", 5, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T, randomness_sample=-0.9)
        self.assertEqual(t, CONST_T)

    def test_repeated_invocations(self):
        for _ in range(20):
            t = compute_challenge_t("constant", 5, scale_t=CONST_T,
                                    step_base_t=BASE, logistic_floor_t=BASE,
                                    logistic_ceiling_t=MAX_T, min_t=BASE, max_t=MAX_T)
            self.assertEqual(t, CONST_T)

    def test_min_t_different_from_constant(self):
        t = compute_challenge_t("constant", 0, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=200, max_t=MAX_T)
        self.assertEqual(t, CONST_T)

    def test_min_t_larger_than_constant(self):
        t = compute_challenge_t("constant", 1, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=10000, max_t=MAX_T)
        self.assertEqual(t, CONST_T)

    def test_max_t_smaller_than_constant_still_returns_constant(self):
        """Constant bypasses clamping — returns scale_t even if > max_t."""
        t = compute_challenge_t("constant", 1, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=100, max_t=3000)
        self.assertEqual(t, CONST_T)


class TestConstantD1Bypass(unittest.TestCase):
    """D1 is bypassed only for constant; existing models retain D1."""

    def test_constant_ignores_d1(self):
        t = compute_challenge_t("constant", 0, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, CONST_T)
        self.assertNotEqual(t, BASE)

    def test_linear_still_uses_d1(self):
        t = compute_challenge_t("linear", 0, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE)

    def test_exponential_still_uses_d1(self):
        t = compute_challenge_t("exponential", 0, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE)

    def test_step_still_uses_d1(self):
        t = compute_challenge_t("step", 0, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE)

    def test_logarithmic_still_uses_d1(self):
        t = compute_challenge_t("logarithmic", 0, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE)

    def test_logistic_still_uses_d1(self):
        t = compute_challenge_t("logistic", 0, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertEqual(t, BASE)


class TestConstantRandomnessBypass(unittest.TestCase):
    """Randomness bypassed only for constant; existing models retain it."""

    def test_constant_unaffected_by_randomness(self):
        for sample in [-0.9, -0.5, 0.0, 0.5, 0.9]:
            t = compute_challenge_t("constant", 10, scale_t=CONST_T,
                                    step_base_t=BASE, logistic_floor_t=BASE,
                                    logistic_ceiling_t=MAX_T, min_t=BASE, max_t=MAX_T,
                                    randomness_sample=sample)
            self.assertEqual(t, CONST_T, f"constant changed with sample={sample}")

    def test_linear_affected_by_randomness(self):
        t0 = compute_challenge_t("linear", 10, scale_t=BASE, step_base_t=BASE,
                                 logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                 min_t=BASE, max_t=MAX_T)
        t1 = compute_challenge_t("linear", 10, scale_t=BASE, step_base_t=BASE,
                                 logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                 min_t=BASE, max_t=MAX_T, randomness_sample=0.5)
        self.assertNotEqual(t0, t1)

    def test_constant_draw_no_rng_consumption(self):
        """draw_challenge_t with constant model does not consume RNG state."""
        import random as rng_module
        r = rng_module.Random(42)
        draw_challenge_t("constant", 5, scale_t=CONST_T, step_base_t=BASE,
                         logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                         min_t=BASE, max_t=MAX_T, alpha=0.5, rng=r)
        state_after_constant = r.getstate()
        r2 = rng_module.Random(42)
        state_fresh = r2.getstate()
        self.assertEqual(state_after_constant, state_fresh)


class TestConstantAdaptiveBase(unittest.TestCase):
    """Stateful adaptive base changes do not affect constant output."""

    def test_adaptive_base_different_from_constant(self):
        for adaptive in [BASE, BASE * 2, BASE * 4, BASE * 8]:
            t = compute_challenge_t("constant", 5, scale_t=CONST_T,
                                    step_base_t=adaptive, logistic_floor_t=adaptive,
                                    logistic_ceiling_t=MAX_T, min_t=BASE, max_t=MAX_T)
            self.assertEqual(t, CONST_T, f"constant changed with adaptive={adaptive}")

    def test_stateless_min_different_from_constant(self):
        for min_d in [100, 500, BASE, 3000, CONST_T, 10000]:
            t = compute_challenge_t("constant", 5, scale_t=CONST_T,
                                    step_base_t=min_d, logistic_floor_t=min_d,
                                    logistic_ceiling_t=MAX_T, min_t=min_d, max_t=MAX_T)
            self.assertEqual(t, CONST_T, f"constant changed with min_d={min_d}")


class TestConstantValidation(unittest.TestCase):

    def test_negative_escalation_still_rejected(self):
        with self.assertRaises(ValueError):
            compute_challenge_t("constant", -1, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)

    def test_bool_escalation_still_rejected(self):
        with self.assertRaises(TypeError):
            compute_challenge_t("constant", True, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)

    def test_return_type_is_int(self):
        t = compute_challenge_t("constant", 5, scale_t=CONST_T, step_base_t=BASE,
                                logistic_floor_t=BASE, logistic_ceiling_t=MAX_T,
                                min_t=BASE, max_t=MAX_T)
        self.assertIsInstance(t, int)

    def test_constant_in_supported_models(self):
        self.assertIn("constant", SUPPORTED_GROWTH_MODELS)

    def test_raw_constant(self):
        raw = compute_raw_t("constant", 99, scale_t=CONST_T, step_base_t=BASE,
                            logistic_floor_t=BASE, logistic_ceiling_t=MAX_T)
        self.assertEqual(raw, CONST_T)


class TestConstantSelectorEquality(unittest.TestCase):
    """Verify both selectors issue the same T via draw_challenge_t with constant."""

    def test_stateful_bindings_match_constant(self):
        initial = BASE
        adaptive = BASE * 4
        for esc in [0, 1, 5, 100]:
            t = draw_challenge_t("constant", esc, scale_t=CONST_T,
                                 step_base_t=adaptive, logistic_floor_t=adaptive,
                                 logistic_ceiling_t=MAX_T,
                                 min_t=initial, max_t=MAX_T, alpha=0.3)
            self.assertEqual(t, CONST_T, f"stateful esc={esc}")

    def test_stateless_bindings_match_constant(self):
        min_d = BASE
        for esc in [0, 1, 5, 100]:
            t = draw_challenge_t("constant", esc, scale_t=CONST_T,
                                 step_base_t=min_d, logistic_floor_t=min_d,
                                 logistic_ceiling_t=MAX_T,
                                 min_t=min_d, max_t=MAX_T, alpha=0.3)
            self.assertEqual(t, CONST_T, f"stateless esc={esc}")

    def test_both_selectors_equal(self):
        """Stateful and stateless produce equal T for constant model."""
        adaptive = BASE * 4
        min_d = BASE
        for esc in [0, 1, 5, 100]:
            t_sf = draw_challenge_t("constant", esc, scale_t=CONST_T,
                                    step_base_t=adaptive, logistic_floor_t=adaptive,
                                    logistic_ceiling_t=MAX_T,
                                    min_t=BASE, max_t=MAX_T, alpha=0.5)
            t_sl = draw_challenge_t("constant", esc, scale_t=CONST_T,
                                    step_base_t=min_d, logistic_floor_t=min_d,
                                    logistic_ceiling_t=MAX_T,
                                    min_t=min_d, max_t=MAX_T, alpha=0.5)
            self.assertEqual(t_sf, t_sl, f"esc={esc}")
            self.assertEqual(t_sf, CONST_T, f"esc={esc}")


if __name__ == "__main__":
    unittest.main()
