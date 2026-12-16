"""Step-by-step tests for the stateful D1/D3/D4/D6 reconciliation (R9-R12)
and the R13 shared-call migration.

Each class is added at its step and updated only as the approved plan
specifies. Legacy randint-stage checks (R9/R10) drive the still-legacy
randomness through a recording RNG bound into the stateful selector module —
sanctioned legacy characterization until the D4 step replaces that stage.
"""

import logging
import os
import random
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import src.vdf_selector.stateful_vdf_selector as stateful_mod  # noqa: E402
from src.vdf_selector.stateful_vdf_selector import (  # noqa: E402
    StatefulVDFSelector,
    MAX_TIME_PARAMETER,
)

N, G = 1000003, 2
I = 5000  # DEFAULT_INITIAL_BASE_T at this phase
MODELS = ["linear", "exponential", "step", "logarithmic", "logistic"]


def _make_logger():
    lg = logging.getLogger("test-stateful-reconciliation")
    lg.handlers[:] = [logging.NullHandler()]
    lg.propagate = False
    lg.setLevel(logging.CRITICAL)
    return lg


def _sel(model="linear", alpha=0.0, base=None):
    s = StatefulVDFSelector(n=N, g=G, logger=_make_logger(),
                    growth_model=model, randomness_factor=alpha)
    if base is not None:
        s._current_base_t = base
    return s


class RecordingRNG:
    """Recorder around a private seeded random.Random; bound in place of the
    stateful module's `random` for legacy-stage characterization."""

    def __init__(self, seed=1234):
        self._rng = random.Random(seed)
        self.calls = []

    def randint(self, a, b):
        r = self._rng.randint(a, b)
        self.calls.append(("randint", a, b, r))
        return r

    def uniform(self, a, b):
        r = self._rng.uniform(a, b)
        self.calls.append(("uniform", a, b, r))
        return r


# (The legacy `_swap_rng` module-random swap was removed at R13 together
# with the stateful module's own `random` binding; canonical-stage recording
# goes through `_inject_growth_rng` below.)

from src.vdf_selector import growth  # noqa: E402


class _inject_growth_rng:
    """Route the canonical sampling stage through a recording RNG by
    wrapping the REAL growth.sample_randomness (new tests inject RNG objects;
    nothing patches growth.random.uniform)."""

    def __init__(self, rec):
        self.rec = rec

    def __enter__(self):
        self.real = growth.sample_randomness
        growth.sample_randomness = lambda a, rng=None: self.real(a, rng=self.rec)
        return self.rec

    def __exit__(self, *exc):
        growth.sample_randomness = self.real


class _force_sample:
    """Force a specific explicit randomness sample through the canonical
    sampling stage."""

    def __init__(self, value):
        self.value = value

    def __enter__(self):
        self.real = growth.sample_randomness
        growth.sample_randomness = lambda a, rng=None: self.value
        return self

    def __exit__(self, *exc):
        growth.sample_randomness = self.real


# ===========================================================================
# R9 — D1: escalation zero uses I as the PRE-RANDOMNESS base
# ===========================================================================

class TestR9ZeroEscalation:
    @pytest.mark.parametrize("model", MODELS)
    def test_alpha_zero_returns_exactly_I_for_every_model(self, model):
        t, payload = _sel(model, alpha=0.0, base=8000).generate_challenge("1.2.3.4", 0)
        assert t == I
        assert payload is not None

    @pytest.mark.parametrize("model", MODELS)
    def test_alpha_zero_consumes_no_rng(self, model):
        rec = RecordingRNG()
        with _inject_growth_rng(rec):
            t, _ = _sel(model, alpha=0.0).generate_challenge("1.2.3.4", 0)
        assert t == I and rec.calls == []

    @pytest.mark.parametrize("alpha", [0.2, 0.5])
    @pytest.mark.parametrize("model", MODELS)
    def test_positive_alpha_canonical_single_uniform_at_zero(self, model, alpha):
        # Post-D4 zero-escalation: I is the pre-randomness base; exactly one
        # uniform(-alpha, alpha); result = clamp(int(round(I*(1+u))), I, MTP).
        # (The temporary randint(I, I + int(I*alpha)) stage existed only
        # between the D1 and D4 commits and was verified there.)
        rec = RecordingRNG()
        with _inject_growth_rng(rec):
            t, _ = _sel(model, alpha=alpha, base=8000).generate_challenge("1.2.3.4", 0)
        assert len(rec.calls) == 1
        op, lo, hi, u = rec.calls[0]
        assert (op, lo, hi) == ("uniform", -alpha, alpha)
        assert t == max(I, min(MAX_TIME_PARAMETER, int(round(I * (1.0 + u)))))
        assert I <= t <= round(I * (1 + alpha))

    def test_no_model_helper_called_at_zero(self, monkeypatch):
        for helper in ("_linear_t", "_exponential_t", "_step_t",
                       "_logarithmic_t", "_logistic_t"):
            def boom(*a, _h=helper, **k):
                raise AssertionError(f"model helper {_h} ran at escalation zero")
            monkeypatch.setattr(growth, helper, boom)
        t, _ = _sel("logistic", alpha=0.5, base=8000).generate_challenge("1.2.3.4", 0)
        assert t >= I

    @pytest.mark.parametrize("model", MODELS)
    def test_positive_escalation_matches_canonical_raw(self, model):
        expected = growth.compute_raw_t(
            model, 5, scale_t=I, step_base_t=2000,
            logistic_floor_t=2000, logistic_ceiling_t=MAX_TIME_PARAMETER)
        t, _ = _sel(model, alpha=0.0, base=2000).generate_challenge("1.2.3.4", 5)
        assert t == max(I, min(expected, MAX_TIME_PARAMETER))


# ===========================================================================
# R10 — D3: pre/post clamps; legacy randint consumes the pre-clamped base
# ===========================================================================

class TestR10ClampPolicy:
    """D3 clamp semantics, expressed post-D4 through forced explicit samples
    (the interim randint-stage bound checks were verified at the D3 commit
    itself; the pre-clamped base is now consumed by the canonical sampling
    stage)."""

    MTP = MAX_TIME_PARAMETER

    def test_raw_inside_range_scales_from_raw(self):
        with _force_sample(0.1):
            t, _ = _sel("linear", alpha=0.5).generate_challenge("1.2.3.4", 5)
        assert t == int(round(25000 * 1.1))  # base == raw when inside [I, MTP]

    def test_raw_equal_to_I_lower_clamp(self):
        with _force_sample(-0.99):
            t, _ = _sel("logarithmic", alpha=0.5).generate_challenge("1.2.3.4", 1)
        assert t == I  # post-clamp floor

    def test_raw_equal_to_MTP(self):
        with _force_sample(-0.2):
            t, _ = _sel("logistic", alpha=0.5).generate_challenge("1.2.3.4", 710)
        assert t == int(round(self.MTP * 0.8))
        with _force_sample(0.2):
            t, _ = _sel("logistic", alpha=0.5).generate_challenge("1.2.3.4", 710)
        assert t == self.MTP  # upper post-clamp

    def test_raw_above_MTP_base_is_cap_not_raw(self):
        # exponential a=1000 -> raw = 1e9 > MTP; the sample scales the
        # pre-clamped base (MTP), never raw.
        raw = 5000 * 1000 ** 2
        assert raw > self.MTP
        with _force_sample(-0.5):
            t, _ = _sel("exponential", alpha=0.5).generate_challenge("1.2.3.4", 1000)
        assert t == int(round(self.MTP * 0.5))
        assert t != int(round(raw * 0.5))  # delta/scale source is the cap

    def test_lower_sample_after_raw_above_MTP_lands_below_MTP(self):
        with _force_sample(-0.3):
            t, _ = _sel("exponential", alpha=0.5).generate_challenge("1.2.3.4", 1000)
        assert t == int(round(self.MTP * 0.7)) < self.MTP

    def test_upper_sample_after_raw_above_MTP_post_clamped_to_MTP(self):
        with _force_sample(0.5):
            t, _ = _sel("exponential", alpha=0.5).generate_challenge("1.2.3.4", 1000)
        assert t == self.MTP

    def test_alpha_zero_no_rng_and_expected_values(self):
        rec = RecordingRNG()
        with _inject_growth_rng(rec):
            t1, _ = _sel("linear", alpha=0.0).generate_challenge("1.2.3.4", 5)
            t2, _ = _sel("exponential", alpha=0.0).generate_challenge("1.2.3.4", 1000)
            t0, _ = _sel("step", alpha=0.0, base=8000).generate_challenge("1.2.3.4", 0)
        assert rec.calls == []
        assert t1 == 25000
        assert t2 == self.MTP     # raw above cap -> pre-clamp (alpha=0 identity)
        assert t0 == I            # D1 base flows through both clamps


# ===========================================================================
# R11 — D4: canonical scaled-uniform randomness replaces randint
# ===========================================================================

class TestR11CanonicalRandomness:
    MTP = MAX_TIME_PARAMETER

    def test_alpha_zero_consumes_no_rng(self):
        rec = RecordingRNG()
        with _inject_growth_rng(rec):
            _sel("linear", alpha=0.0).generate_challenge("1.2.3.4", 7)
        assert rec.calls == []

    @pytest.mark.parametrize("alpha", [0.2, 0.5])
    def test_positive_alpha_exactly_one_uniform_with_exact_bounds(self, alpha):
        rec = RecordingRNG()
        with _inject_growth_rng(rec):
            t, _ = _sel("linear", alpha=alpha).generate_challenge("1.2.3.4", 7)
        assert len(rec.calls) == 1
        op, lo, hi, u = rec.calls[0]
        assert (op, lo, hi) == ("uniform", -alpha, alpha)
        assert t == max(I, min(self.MTP, int(round(35000 * (1.0 + u)))))

    def test_negative_zero_positive_explicit_samples(self):
        for sample, expected in ((-0.2, 28000), (0.0, 35000), (0.2, 42000)):
            with _force_sample(sample):
                t, _ = _sel("linear", alpha=0.5).generate_challenge("1.2.3.4", 7)
            assert t == expected, sample

    def test_lower_post_clamp(self):
        with _force_sample(-0.99):
            t, _ = _sel("linear", alpha=0.5).generate_challenge("1.2.3.4", 1)
        assert t == I

    def test_upper_post_clamp(self):
        with _force_sample(0.99):
            t, _ = _sel("logistic", alpha=0.99, base=8000).generate_challenge("1.2.3.4", 710)
        assert t == self.MTP

    def test_half_point_rounding_matches_pure_function_exactly(self):
        # Exact half-points are not representable for base 1000 in binary
        # float, so banker's rounding itself is pinned at growth level with
        # binary-exact bases (tests/test_growth.py, R5). Here the selector
        # must match the pure function bit-for-bit for rounding-sensitive
        # samples near half-points.
        for sample in (0.0005, 0.0015, -0.0005, 0.4995):
            with _force_sample(sample):
                t, _ = _sel("linear", alpha=0.5).generate_challenge("1.2.3.4", 1)
            expected = max(I, min(MAX_TIME_PARAMETER,
                              growth.apply_randomness_sample(5000.0, sample)))
            assert t == expected, sample

    def test_zero_escalation_uses_I_as_randomness_base(self):
        with _force_sample(0.2):
            t, _ = _sel("exponential", alpha=0.5, base=8000).generate_challenge("1.2.3.4", 0)
        assert t == int(round(I * 1.2))

    def test_old_randint_path_no_longer_exists(self):
        # R13: the legacy randomness helper, model methods, and the module's
        # own `random` binding were removed with the shared-call migration.
        assert not hasattr(StatefulVDFSelector, "_apply_randomness")
        assert not hasattr(stateful_mod, "random")
        for name in ("_linear_growth", "_exponential_growth",
                     "_step_function_growth", "_logarithmic_growth",
                     "_logistic_growth"):
            assert not hasattr(StatefulVDFSelector, name), name


# ===========================================================================
# R12 — D6: canonical validation with full downstream suppression
# ===========================================================================

class TestR12ValidationSuppression:
    """D6 is a control-flow change: for invalid inputs, execution stops at
    validation -- proven by an armed lock (every later stage sits inside the
    lock), an armed dispatch, an armed sampling stage, RNG-state capture,
    and state snapshots."""

    INVALID = [
        (True, TypeError), (False, TypeError),          # bool
        (1.5, TypeError), ("3", TypeError), (None, TypeError),  # non-integer
        (-1, ValueError), (-1000, ValueError),          # negative
        (2**32, ValueError),                            # above UINT32_MAX
    ]

    def _armed_selector(self):
        s = _sel("linear", alpha=0.5)

        class ArmedLock:
            def __enter__(self):
                raise AssertionError("pipeline entered despite invalid input")

            def __exit__(self, *exc):
                return False

        s._lock = ArmedLock()
        return s

    @pytest.mark.parametrize("bad,exc", INVALID)
    def test_raises_canonical_error_before_any_pipeline_stage(self, bad, exc):
        s = self._armed_selector()
        real_sample = growth.sample_randomness

        def armed_sample(alpha, rng=None):
            raise AssertionError("sampling stage ran despite invalid input")

        growth.sample_randomness = armed_sample
        try:
            state_before = random.getstate()
            tracker_before = dict(s._ip_tracker)
            base_before = s._current_base_t
            with pytest.raises(exc, match="escalation"):
                s.generate_challenge("1.2.3.4", bad)
            # RNG state unchanged; no tracker or selector-state mutation.
            assert random.getstate() == state_before
            assert s._ip_tracker == tracker_before
            assert s._current_base_t == base_before
        finally:
            growth.sample_randomness = real_sample

    @pytest.mark.parametrize("bad,exc", INVALID)
    def test_no_challenge_and_no_log_output(self, bad, exc):
        import logging as _logging
        records = []

        class Capture(_logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        lg = _logging.getLogger("r12-capture")
        lg.handlers[:] = [Capture()]
        lg.propagate = False
        lg.setLevel(_logging.DEBUG)
        s = StatefulVDFSelector(n=N, g=G, logger=lg, growth_model="linear",
                        randomness_factor=0.5)
        records.clear()  # drop constructor init logs
        with pytest.raises(exc):
            s.generate_challenge("1.2.3.4", bad)
        assert records == []  # no challenge-issued log or output

    def test_valid_inputs_still_flow_through_the_full_pipeline(self):
        s = _sel("linear", alpha=0.0)
        t, payload = s.generate_challenge("1.2.3.4", 5)
        assert t == 25000 and payload == f"{N},{G},25000".encode()
        assert s._ip_tracker["1.2.3.4"] == (25000, 5)  # tracker written on success


# ===========================================================================
# Post-R13 audit — inert tracker contract
# ===========================================================================

class TestTrackerContract:
    """The inert per-IP tracker stores (pre-clamp deterministic base,
    escalation) -- exactly growth._select_base_t's output -- independent of
    the randomness sample, preserving the historical pre-R13 semantics."""

    @pytest.mark.parametrize("model", MODELS)
    @pytest.mark.parametrize("base", [1000, 2000, 8000])
    @pytest.mark.parametrize("a", [0, 1, 5, 10, 30, 50])
    def test_tracker_stores_select_base_t_output(self, model, base, a):
        s = _sel(model, alpha=0.0, base=base)
        s.generate_challenge("6.6.6.6", a)
        expected = growth._select_base_t(
            model, a, scale_t=I, step_base_t=base, logistic_floor_t=base,
            logistic_ceiling_t=MAX_TIME_PARAMETER, min_t=I)
        assert s._ip_tracker["6.6.6.6"] == (expected, a)

    def test_tracker_independent_of_randomness_sample(self):
        values = []
        for smp in (-0.3, 0.0, 0.3):
            with _force_sample(smp):
                s = _sel("logistic", alpha=0.5, base=8000)
                s.generate_challenge("6.6.6.6", 25)
                values.append(s._ip_tracker["6.6.6.6"])
        assert len(set(values)) == 1
