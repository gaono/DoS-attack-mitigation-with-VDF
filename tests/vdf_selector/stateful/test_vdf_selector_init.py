"""Unit tests for StatefulVDFSelector.__init__ parameter validation and proof bounds."""

import logging
from unittest.mock import patch

import pytest

from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector

VALID_N = 15
VALID_G = 2


def _make_logger():
    return logging.getLogger("test_vdf_selector_init")


# ── n: type checks ──────────────────────────────────────────────────

class TestNTypeValidation:

    @pytest.mark.parametrize("bad_n", [
        pytest.param("15", id="str"),
        pytest.param(15.0, id="float"),
        pytest.param(None, id="None"),
    ])
    def test_n_not_int_raises_type_error(self, bad_n):
        with pytest.raises(TypeError, match="n must be int"):
            StatefulVDFSelector(n=bad_n, g=VALID_G, logger=_make_logger())

    @pytest.mark.parametrize("bad_n", [
        pytest.param(True, id="True"),
        pytest.param(False, id="False"),
    ])
    def test_n_bool_raises_type_error(self, bad_n):
        with pytest.raises(TypeError, match="n must be int"):
            StatefulVDFSelector(n=bad_n, g=VALID_G, logger=_make_logger())


# ── n: value checks ─────────────────────────────────────────────────

class TestNValueValidation:

    @pytest.mark.parametrize("bad_n", [
        pytest.param(3, id="equal_to_3"),
        pytest.param(0, id="zero"),
        pytest.param(-1, id="negative"),
    ])
    def test_n_too_small_raises_value_error(self, bad_n):
        with pytest.raises(ValueError, match="n must be > 3"):
            StatefulVDFSelector(n=bad_n, g=VALID_G, logger=_make_logger())

    @pytest.mark.parametrize("bad_n", [
        pytest.param(4, id="4"),
        pytest.param(100, id="100"),
    ])
    def test_n_even_raises_value_error(self, bad_n):
        with pytest.raises(ValueError, match="n must be odd"):
            StatefulVDFSelector(n=bad_n, g=VALID_G, logger=_make_logger())


# ── g: type checks ──────────────────────────────────────────────────

class TestGTypeValidation:

    @pytest.mark.parametrize("bad_g", [
        pytest.param("2", id="str"),
        pytest.param(2.0, id="float"),
        pytest.param(None, id="None"),
    ])
    def test_g_not_int_raises_type_error(self, bad_g):
        with pytest.raises(TypeError, match="g must be int"):
            StatefulVDFSelector(n=VALID_N, g=bad_g, logger=_make_logger())

    @pytest.mark.parametrize("bad_g", [
        pytest.param(True, id="True"),
        pytest.param(False, id="False"),
    ])
    def test_g_bool_raises_type_error(self, bad_g):
        with pytest.raises(TypeError, match="g must be int"):
            StatefulVDFSelector(n=VALID_N, g=bad_g, logger=_make_logger())


# ── randomness_factor validation ─────────────────────────────────────

class TestRandomnessFactorValidation:

    @pytest.mark.parametrize("bad_rf", [
        pytest.param(True, id="True"),
        pytest.param(False, id="False"),
    ])
    def test_randomness_factor_bool_raises_type_error(self, bad_rf):
        with pytest.raises(TypeError, match="randomness_factor must be int or float"):
            StatefulVDFSelector(n=VALID_N, g=VALID_G, logger=_make_logger(), randomness_factor=bad_rf)

    def test_randomness_factor_string_raises_type_error(self):
        with pytest.raises(TypeError, match="randomness_factor must be int or float"):
            StatefulVDFSelector(n=VALID_N, g=VALID_G, logger=_make_logger(), randomness_factor="0.5")

    @pytest.mark.parametrize("bad_rf", [
        pytest.param(-0.1, id="negative"),
        pytest.param(1.0, id="one"),
        pytest.param(1.5, id="above_one"),
        pytest.param(float("nan"), id="nan"),
        pytest.param(float("inf"), id="pos_inf"),
        pytest.param(float("-inf"), id="neg_inf"),
    ])
    def test_randomness_factor_out_of_range_raises_value_error(self, bad_rf):
        with pytest.raises(ValueError, match=r"randomness_factor must be in \[0, 1\)"):
            StatefulVDFSelector(n=VALID_N, g=VALID_G, logger=_make_logger(), randomness_factor=bad_rf)


# ── growth_model validation ──────────────────────────────────────────

class TestGrowthModelValidation:

    def test_growth_model_not_string_raises_type_error(self):
        with pytest.raises(TypeError, match="growth_model must be str"):
            StatefulVDFSelector(n=VALID_N, g=VALID_G, logger=_make_logger(), growth_model=42)

    def test_growth_model_unknown_raises_value_error(self):
        with pytest.raises(ValueError, match="growth_model must be one of"):
            StatefulVDFSelector(n=VALID_N, g=VALID_G, logger=_make_logger(), growth_model="unknown")


# ── valid construction ───────────────────────────────────────────────

class TestValidConstruction:

    def test_default_construction_succeeds(self):
        sel = StatefulVDFSelector(n=VALID_N, g=VALID_G, logger=_make_logger())
        assert sel._n == VALID_N
        assert sel._g == VALID_G
        assert sel.randomness_factor == 0.0
        from src.vdf_selector import growth
        assert sel.growth_model == growth.DEFAULT_GROWTH_MODEL  # unified default (M11)

    @pytest.mark.parametrize("model", [
        "linear", "exponential", "step", "logarithmic", "logistic",
    ])
    def test_all_growth_models_accepted(self, model):
        sel = StatefulVDFSelector(n=VALID_N, g=VALID_G, logger=_make_logger(), growth_model=model)
        assert sel.growth_model == model


# ── active_connections == 0 edge case (regression) ──────────────────

class TestZeroActiveConnectionsEdgeCase:

    @pytest.mark.parametrize("model", [
        pytest.param("linear", id="linear"),
        pytest.param("exponential", id="exponential"),
    ])
    def test_generate_challenge_zero_connections_does_not_raise(self, model):
        sel = StatefulVDFSelector(
            n=VALID_N, g=VALID_G, logger=_make_logger(),
            growth_model=model, randomness_factor=0.5,
        )
        final_t, payload = sel.generate_challenge("127.0.0.1", active_connections=0)
        assert final_t >= sel._initial_base_t
        assert payload is not None

    # NOTE (R13): test_apply_randomness_base_t_zero_no_inverted_range was
    # removed together with the legacy _apply_randomness helper it exercised
    # directly; the zero-base guarantee it protected is superseded by the D1
    # policy (min_t is the pre-randomness base) and by the canonical
    # pipeline's post-clamp, both covered in tests/test_growth.py and
    # tests/test_stateful_reconciliation.py.

    def test_positive_connections_randomized_value_canonical(self):
        # D4 (approved): the legacy randint stage was replaced by the
        # canonical scaled-uniform policy. A controlled sample through the
        # canonical sampling stage must scale the (pre-clamped) linear base
        # exactly once.
        from src.vdf_selector import growth
        sel = StatefulVDFSelector(
            n=VALID_N, g=VALID_G, logger=_make_logger(),
            growth_model="linear", randomness_factor=0.5,
        )
        base_t = 5 * sel._initial_base_t  # linear: active_connections * initial_base_t
        with patch.object(growth, "sample_randomness", return_value=0.25) as mock_sample:
            t, _ = sel.generate_challenge("127.0.0.1", active_connections=5)
            mock_sample.assert_called_once()
        assert t == int(round(base_t * 1.25))


# ── proof bounds rejection (y, pi >= N) ─────────────────────────────

class TestProofBoundsRejection:

    PATCH_TARGET = "src.vdf_selector.stateful_vdf_selector.vdf_lib.verify_wesolowski_proof"

    @staticmethod
    def _make_selector():
        return StatefulVDFSelector(n=VALID_N, g=VALID_G, logger=_make_logger(),
                           growth_model="linear", randomness_factor=0.0)

    @staticmethod
    def _build_proof(sel, challenge_t, *, y, pi):
        return f"{sel._n},{sel._g},{challenge_t},{y},{pi}".encode()

    @pytest.mark.parametrize("y, pi, reason", [
        pytest.param(0, 2, "y_zero", id="y_zero"),
        pytest.param(VALID_N, 2, "y_equals_N", id="y_equals_N"),
        pytest.param(VALID_N + 1, 2, "y_exceeds_N", id="y_exceeds_N"),
        pytest.param(2, 0, "pi_zero", id="pi_zero"),
        pytest.param(2, VALID_N, "pi_equals_N", id="pi_equals_N"),
        pytest.param(2, VALID_N + 1, "pi_exceeds_N", id="pi_exceeds_N"),
    ])
    def test_out_of_range_rejected_before_crypto_verify(self, y, pi, reason):
        sel = self._make_selector()
        challenge_t, _ = sel.generate_challenge("127.0.0.1", active_connections=1)
        proof_bytes = self._build_proof(sel, challenge_t, y=y, pi=pi)

        with patch(self.PATCH_TARGET) as mock_verify:
            parsed = sel.parse_proof(proof_bytes)
            assert parsed is None, f"parse_proof should reject {reason}"

            result = sel.verify_proof(challenge_t, parsed)
            assert result is False

            mock_verify.assert_not_called()

    @pytest.mark.parametrize("y, pi", [
        pytest.param(VALID_N - 1, 2, id="y_max_valid"),
        pytest.param(2, VALID_N - 1, id="pi_max_valid"),
    ])
    def test_in_range_values_reach_crypto_verify(self, y, pi):
        sel = self._make_selector()
        challenge_t, _ = sel.generate_challenge("127.0.0.1", active_connections=1)
        proof_bytes = self._build_proof(sel, challenge_t, y=y, pi=pi)

        with patch(self.PATCH_TARGET, return_value=True) as mock_verify:
            parsed = sel.parse_proof(proof_bytes)
            assert parsed is not None, "parse_proof should accept in-range values"

            sel.verify_proof(challenge_t, parsed, challenge_input=sel._g)
            mock_verify.assert_called_once()
