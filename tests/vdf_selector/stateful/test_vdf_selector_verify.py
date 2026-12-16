"""Regression tests for StatefulVDFSelector proof-element bounds validation.

Ensures that invalid y and pi values are rejected by parse_proof before
verify_wesolowski_proof is ever invoked.
"""

import logging
from unittest.mock import patch

import pytest

from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector

VALID_N = 15
VALID_G = 2
CHALLENGE_T = 100


def _make_logger():
    return logging.getLogger("test_vdf_selector_verify")


def _make_selector(**kwargs):
    defaults = dict(n=VALID_N, g=VALID_G, logger=_make_logger())
    defaults.update(kwargs)
    return StatefulVDFSelector(**defaults)


def _proof_bytes(n, g, t, y, pi):
    return f"{n},{g},{t},{y},{pi}".encode("utf-8")


# ── Precomputation ──────────────────────────────────────────────────


class TestMaxGroupElementDigitsPrecomputation:

    def test_small_n(self):
        sel = _make_selector(n=15)
        assert sel._max_group_element_decimal_digits == len(str(14))  # 2

    def test_large_n(self):
        sel = _make_selector(n=1000000007)
        assert sel._max_group_element_decimal_digits == len(str(1000000006))  # 10


# ── parse_proof: y/pi bounds validation ─────────────────────────────


class TestParseProofYPiBoundsValidation:

    def setup_method(self):
        self.sel = _make_selector()

    def test_negative_y_rejected(self):
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, -1, 5))
        assert result is None

    def test_negative_pi_rejected(self):
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 5, -1))
        assert result is None

    def test_y_equals_n_rejected(self):
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, VALID_N, 5))
        assert result is None

    def test_pi_equals_n_rejected(self):
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 5, VALID_N))
        assert result is None

    def test_y_greater_than_n_rejected(self):
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, VALID_N + 1, 5))
        assert result is None

    def test_pi_greater_than_n_rejected(self):
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 5, VALID_N + 1))
        assert result is None

    def test_oversized_y_decimal_string_rejected(self):
        max_digits = self.sel._max_group_element_decimal_digits
        oversized_y = "1" * (max_digits + 1)
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, oversized_y, 5))
        assert result is None

    def test_oversized_pi_decimal_string_rejected(self):
        max_digits = self.sel._max_group_element_decimal_digits
        oversized_pi = "1" * (max_digits + 1)
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 5, oversized_pi))
        assert result is None

    def test_non_decimal_y_rejected(self):
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, "abc", 5))
        assert result is None

    def test_non_decimal_pi_rejected(self):
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 5, "12x"))
        assert result is None

    def test_empty_y_rejected(self):
        proof = f"{VALID_N},{VALID_G},{CHALLENGE_T},,5".encode("utf-8")
        result = self.sel.parse_proof(proof)
        assert result is None

    def test_empty_pi_rejected(self):
        proof = f"{VALID_N},{VALID_G},{CHALLENGE_T},5,".encode("utf-8")
        result = self.sel.parse_proof(proof)
        assert result is None

    def test_leading_zeros_accepted(self):
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, "07", "03"))
        assert result is not None
        assert result == (VALID_N, VALID_G, CHALLENGE_T, 7, 3)

    def test_valid_proof_parsed(self):
        result = self.sel.parse_proof(_proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 7, 3))
        assert result == (VALID_N, VALID_G, CHALLENGE_T, 7, 3)


# ── verify_proof: rejects before VDF ────────────────────────────────


MOCK_TARGET = "src.vdf_selector.stateful_vdf_selector.vdf_lib.verify_wesolowski_proof"


class TestVerifyProofRejectsBeforeVDF:

    def setup_method(self):
        self.sel = _make_selector()

    @pytest.mark.parametrize("y,pi,case_id", [
        pytest.param(-1, 5, "negative_y"),
        pytest.param(5, -1, "negative_pi"),
        pytest.param(VALID_N, 5, "y_equals_n"),
        pytest.param(5, VALID_N, "pi_equals_n"),
        pytest.param(VALID_N + 1, 5, "y_greater_than_n"),
        pytest.param(5, VALID_N + 1, "pi_greater_than_n"),
    ])
    def test_out_of_range_rejected_before_vdf(self, y, pi, case_id):
        proof = _proof_bytes(VALID_N, VALID_G, CHALLENGE_T, y, pi)
        with patch(MOCK_TARGET) as mock_verify:
            parsed = self.sel.parse_proof(proof)
            result = self.sel.verify_proof(CHALLENGE_T, parsed)
            assert result is False
            mock_verify.assert_not_called()

    def test_oversized_y_rejected_before_vdf(self):
        max_digits = self.sel._max_group_element_decimal_digits
        oversized_y = "1" * (max_digits + 1)
        proof = _proof_bytes(VALID_N, VALID_G, CHALLENGE_T, oversized_y, 5)
        with patch(MOCK_TARGET) as mock_verify:
            parsed = self.sel.parse_proof(proof)
            result = self.sel.verify_proof(CHALLENGE_T, parsed)
            assert result is False
            mock_verify.assert_not_called()

    def test_oversized_pi_rejected_before_vdf(self):
        max_digits = self.sel._max_group_element_decimal_digits
        oversized_pi = "1" * (max_digits + 1)
        proof = _proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 5, oversized_pi)
        with patch(MOCK_TARGET) as mock_verify:
            parsed = self.sel.parse_proof(proof)
            result = self.sel.verify_proof(CHALLENGE_T, parsed)
            assert result is False
            mock_verify.assert_not_called()

    def test_valid_proof_calls_vdf_verify_returns_true(self):
        proof = _proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 7, 3)
        with patch(MOCK_TARGET, return_value=True) as mock_verify:
            parsed = self.sel.parse_proof(proof)
            result = self.sel.verify_proof(CHALLENGE_T, parsed, challenge_input=VALID_G)
            assert result is True
            mock_verify.assert_called_once_with(VALID_N, VALID_G, CHALLENGE_T, 7, 3)

    def test_valid_proof_calls_vdf_verify_returns_false(self):
        proof = _proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 7, 3)
        with patch(MOCK_TARGET, return_value=False) as mock_verify:
            parsed = self.sel.parse_proof(proof)
            result = self.sel.verify_proof(CHALLENGE_T, parsed, challenge_input=VALID_G)
            assert result is False
            mock_verify.assert_called_once()

    def test_y_zero_rejected_before_vdf(self):
        proof = _proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 0, 3)
        with patch(MOCK_TARGET, return_value=True) as mock_verify:
            parsed = self.sel.parse_proof(proof)
            assert parsed is None
            result = self.sel.verify_proof(CHALLENGE_T, parsed)
            assert result is False
            mock_verify.assert_not_called()

    def test_pi_zero_rejected_before_vdf(self):
        proof = _proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 7, 0)
        with patch(MOCK_TARGET, return_value=True) as mock_verify:
            parsed = self.sel.parse_proof(proof)
            assert parsed is None
            result = self.sel.verify_proof(CHALLENGE_T, parsed)
            assert result is False
            mock_verify.assert_not_called()

    def test_y_n_minus_one_reaches_vdf_verify(self):
        proof = _proof_bytes(VALID_N, VALID_G, CHALLENGE_T, VALID_N - 1, 3)
        with patch(MOCK_TARGET, return_value=True) as mock_verify:
            parsed = self.sel.parse_proof(proof)
            result = self.sel.verify_proof(CHALLENGE_T, parsed, challenge_input=VALID_G)
            assert result is True
            mock_verify.assert_called_once_with(VALID_N, VALID_G, CHALLENGE_T, VALID_N - 1, 3)

    def test_pi_n_minus_one_reaches_vdf_verify(self):
        proof = _proof_bytes(VALID_N, VALID_G, CHALLENGE_T, 7, VALID_N - 1)
        with patch(MOCK_TARGET, return_value=True) as mock_verify:
            parsed = self.sel.parse_proof(proof)
            result = self.sel.verify_proof(CHALLENGE_T, parsed, challenge_input=VALID_G)
            assert result is True
            mock_verify.assert_called_once_with(VALID_N, VALID_G, CHALLENGE_T, 7, VALID_N - 1)

    def test_malformed_non_decimal_rejected_before_vdf(self):
        proof = _proof_bytes(VALID_N, VALID_G, CHALLENGE_T, "abc", "def")
        with patch(MOCK_TARGET) as mock_verify:
            parsed = self.sel.parse_proof(proof)
            result = self.sel.verify_proof(CHALLENGE_T, parsed)
            assert result is False
            mock_verify.assert_not_called()
