"""F-01 verification (Wave 2): library verifier with a NONTRIVIAL honest pi.

Gap G8: every existing range test uses T <= 100, so q = 2^T // l = 0 for the
256-bit prime l and the honest pi is always 1. Here T = 400 gives q ~ 2^144,
so "congruent to the honest pi" is a genuine forgery attempt.

Every out-of-range element must be rejected before hash-to-prime
(hash_for_challenge_l), i.e. before the verification equation.
Also covers the 2048-bit modulus at the approved T = 5000 (gap G7, library leg).

From the P1 remediation session's F-01 verification (2026-10-04); added to the suite in
the 2026-10 repository cleanup.
"""
import os
import sys
from unittest import mock

import pytest


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.vdf import wesolowski_library as vdf_lib  # noqa: E402
from src.vdf_selector.growth import DEFAULT_INITIAL_BASE_T  # noqa: E402

T = 400
G = 2
N = vdf_lib.generate_rsa_modulus_for_setup(32)
Y = vdf_lib.evaluate_vdf(N, G, T)
PI, _ = vdf_lib.generate_wesolowski_proof(N, G, T, Y)


def test_honest_values_are_nontrivial_and_verify():
    assert Y not in (0, 1) and PI not in (0, 1)
    assert vdf_lib.verify_wesolowski_proof(N, G, T, Y, PI) is True


FORGERIES = [
    ("y0_pi0", lambda: (0, 0)),
    ("y0_honest_pi", lambda: (0, PI)),
    ("y0_other_nonzero_pi", lambda: (0, 12345)),
    ("honest_y_pi0", lambda: (Y, 0)),
    ("y_equals_N", lambda: (N, PI)),
    ("pi_equals_N", lambda: (Y, N)),
    ("y_plus_N_congruent", lambda: (Y + N, PI)),
    ("pi_plus_N_congruent", lambda: (Y, PI + N)),
    ("pi_plus_2N_congruent", lambda: (Y, PI + 2 * N)),
    ("pi_minus_N_negative_congruent", lambda: (Y, PI - N)),
    ("y_minus_N_negative_congruent", lambda: (Y - N, PI)),
    ("y_negative_one", lambda: (-1, PI)),
    ("pi_negative_honest", lambda: (Y, -PI)),
    ("both_huge", lambda: (Y + N * 2 ** 64, PI + N * 2 ** 64)),
]


@pytest.mark.parametrize("case_id,build", FORGERIES, ids=[c[0] for c in FORGERIES])
def test_out_of_range_rejected_before_hash_to_prime(case_id, build):
    y, pi = build()
    with mock.patch.object(vdf_lib, "hash_for_challenge_l", wraps=vdf_lib.hash_for_challenge_l) as h2p:
        assert vdf_lib.verify_wesolowski_proof(N, G, T, y, pi) is False
    h2p.assert_not_called()


@pytest.mark.parametrize("y,pi", [(1, 1), (N - 1, N - 1), (Y, 1)], ids=["one_one", "Nm1_Nm1", "honest_y_pi1"])
def test_in_range_invalid_reaches_equation_and_fails(y, pi):
    """Control: in-range values go through hash-to-prime and the equation."""
    with mock.patch.object(vdf_lib, "hash_for_challenge_l", wraps=vdf_lib.hash_for_challenge_l) as h2p:
        assert vdf_lib.verify_wesolowski_proof(N, G, T, y, pi) is False
    assert h2p.call_count == 1


def _repo_params():
    with open(os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")) as f:
        lines = [l.strip() for l in f if l.strip()]
    return int(lines[0]), int(lines[1])


def test_honest_2048_bit_proof_at_approved_t_verifies_and_forgeries_fail():
    n, g = _repo_params()
    assert n.bit_length() == 2048
    t = DEFAULT_INITIAL_BASE_T
    assert t == 5000
    y = vdf_lib.evaluate_vdf(n, g, t)
    pi, _ = vdf_lib.generate_wesolowski_proof(n, g, t, y)
    assert vdf_lib.verify_wesolowski_proof(n, g, t, y, pi) is True
    with mock.patch.object(vdf_lib, "hash_for_challenge_l", wraps=vdf_lib.hash_for_challenge_l) as h2p:
        for fy, fpi in ((0, 0), (0, pi), (y, 0), (y, pi + n), (y + n, pi), (y, pi - n), (n, pi), (y, n)):
            assert vdf_lib.verify_wesolowski_proof(n, g, t, fy, fpi) is False
    h2p.assert_not_called()
