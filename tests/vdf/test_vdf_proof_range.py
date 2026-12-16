"""F-01 regression: verify_wesolowski_proof must reject y and pi outside [1, N-1].

y = 0 with pi = 0 (or any pi that is 0 mod N) satisfies pi^l * g^r = 0 = y (mod N)
for every (N, g, T), so it passed verification without any squaring. Values that
are congruent to the honest proof mod N but outside [1, N-1] (pi + N, pi - N) are
non-canonical encodings of a proof and must not verify either.
"""

import os
import sys
from unittest.mock import patch

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib  # noqa: E402

TEST_N_BITS = 64
T = 50
G = 2

N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)
Y = vdf_lib.evaluate_vdf(N, G, T)
PI, _ = vdf_lib.generate_wesolowski_proof(N, G, T, Y)

OUT_OF_RANGE = [
    pytest.param(0, 0, id="y0_pi0_trivial_forgery"),
    pytest.param(0, N, id="y0_piN_forgery"),
    pytest.param(0, PI, id="y0"),
    pytest.param(Y, 0, id="pi0"),
    pytest.param(N, PI, id="y_equals_N"),
    pytest.param(Y, N, id="pi_equals_N"),
    pytest.param(N, N, id="y_and_pi_equal_N"),
    pytest.param(Y + N, PI, id="y_plus_N"),
    pytest.param(Y, PI + N, id="pi_plus_N_congruent_to_honest"),
    pytest.param(-1, PI, id="negative_y"),
    pytest.param(Y, -1, id="negative_pi"),
    pytest.param(Y, PI - N, id="negative_pi_congruent_to_honest"),
]


def test_honest_proof_verifies():
    assert vdf_lib.verify_wesolowski_proof(N, G, T, Y, PI) is True


@pytest.mark.parametrize("y,pi", OUT_OF_RANGE)
def test_out_of_range_is_rejected(y, pi):
    assert vdf_lib.verify_wesolowski_proof(N, G, T, y, pi) is False


@pytest.mark.parametrize("y,pi", OUT_OF_RANGE)
def test_out_of_range_is_rejected_before_hash_to_prime(y, pi):
    with patch.object(vdf_lib, "hash_for_challenge_l") as hash_l:
        assert vdf_lib.verify_wesolowski_proof(N, G, T, y, pi) is False
        hash_l.assert_not_called()


@pytest.mark.parametrize("y,pi", [
    pytest.param(1, 1, id="lower_bound"),
    pytest.param(N - 1, N - 1, id="upper_bound"),
])
def test_range_bounds_reach_hash_to_prime(y, pi):
    real = vdf_lib.hash_for_challenge_l
    with patch.object(vdf_lib, "hash_for_challenge_l", side_effect=real) as hash_l:
        vdf_lib.verify_wesolowski_proof(N, G, T, y, pi)
        hash_l.assert_called_once_with(G, y, T)
