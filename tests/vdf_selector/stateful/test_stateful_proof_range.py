"""F-01 regression: StatefulVDFSelector must reject y and pi outside [1, N-1].

parse_proof is the parse-time check of the inline path. The split server calls
verify_proof directly with framing-parsed values (it never calls parse_proof), so
verify_proof must also reject them, through the library verifier.
"""

import logging

import pytest

from src.vdf import wesolowski_library as vdf_lib
from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector

TEST_N_BITS = 64
T = 50
G = 2

N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)
Y = vdf_lib.evaluate_vdf(N, G, T)
PI, _ = vdf_lib.generate_wesolowski_proof(N, G, T, Y)


def _selector():
    return StatefulVDFSelector(N, G, logging.getLogger("test_stateful_proof_range"),
                               growth_model="constant", base_t=T)


def _proof(y, pi):
    return f"{N},{G},{T},{y},{pi}".encode("utf-8")


@pytest.mark.parametrize("y,pi", [
    pytest.param(0, 0, id="y0_pi0"),
    pytest.param(0, PI, id="y0"),
    pytest.param(Y, 0, id="pi0"),
    pytest.param(N, PI, id="y_equals_N"),
    pytest.param(Y, N, id="pi_equals_N"),
    pytest.param(N + 1, PI, id="y_greater_than_N_minus_1"),
    pytest.param(Y, N + 1, id="pi_greater_than_N_minus_1"),
    pytest.param(-1, PI, id="negative_y"),
    pytest.param(Y, -1, id="negative_pi"),
])
def test_parse_proof_rejects_out_of_range(y, pi):
    assert _selector().parse_proof(_proof(y, pi)) is None


@pytest.mark.parametrize("y,pi", [
    pytest.param(1, 1, id="lower_bound"),
    pytest.param(N - 1, N - 1, id="upper_bound"),
])
def test_parse_proof_accepts_range_bounds(y, pi):
    assert _selector().parse_proof(_proof(y, pi)) == (N, G, T, y, pi)


def test_trivial_forgery_rejected_through_parse_and_verify():
    sel = _selector()
    assert sel.verify_proof(T, sel.parse_proof(_proof(0, 0))) is False


@pytest.mark.parametrize("y,pi", [
    pytest.param(0, 0, id="y0_pi0_trivial_forgery"),
    pytest.param(0, N, id="y0_piN_forgery"),
    pytest.param(Y, PI + N, id="pi_plus_N_congruent_to_honest"),
    pytest.param(Y, PI - N, id="negative_pi_congruent_to_honest"),
])
def test_verify_proof_rejects_out_of_range_without_parse(y, pi):
    # The split server path: framing-parsed values go straight to verify_proof.
    assert _selector().verify_proof(T, (N, G, T, y, pi)) is False


def test_honest_proof_still_accepted():
    sel = _selector()
    assert sel.verify_proof(T, sel.parse_proof(_proof(Y, PI)), challenge_input=G) is True
