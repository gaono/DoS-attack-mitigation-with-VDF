"""F-01 regression: StatelessVDFSelector must reject y and pi outside [1, N-1].

The range check runs before the VDF check, so an out-of-range value is a cheap
rejection ("y_pi_out_of_range", or "bad_y_pi_format" for a non-decimal or
over-long field) and never consumes the token.
"""

import logging

import pytest

from src.vdf import wesolowski_library as vdf_lib
from src.vdf_selector.constants import (
    DEFAULT_ACCEPTED_EPOCH_COUNT,
    DEFAULT_EPOCH_DURATION_SECONDS,
)
from src.vdf_selector.crypto_utils import base64url_decode_nopad, derive_vdf_input_x
from src.vdf_selector.stateless_token import TokenParser
from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector
from tests.vdf_selector.stateless.constants import (
    TEST_CLIENT_BINDING_STRATEGY,
    TEST_MASTER_KEY,
    TEST_PARAMETER_VERSION,
    TEST_POLICY_VERSION,
    TEST_SCOPE_ID,
)

TEST_N_BITS = 64
BASE_T = 4
CLIENT_IP = "10.1.2.3"

N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)


def _selector():
    return StatelessVDFSelector(
        n=N, g=2, master_key=TEST_MASTER_KEY,
        logger=logging.getLogger("test_stateless_proof_range"),
        min_difficulty_t=BASE_T, max_difficulty_t=BASE_T * 1000,
        scope_id=TEST_SCOPE_ID, epoch_duration=DEFAULT_EPOCH_DURATION_SECONDS,
        accepted_epoch_count=DEFAULT_ACCEPTED_EPOCH_COUNT,
        policy_version=TEST_POLICY_VERSION, parameter_version=TEST_PARAMETER_VERSION,
        time_fn=lambda: 1000.0, growth_model="constant", randomness_factor=0.0,
        client_binding_strategy=TEST_CLIENT_BINDING_STRATEGY)


def _issue_and_solve(sel):
    _t, challenge = sel.issue_challenge(CLIENT_IP, 1)
    token_b64 = challenge.decode("ascii").split(",")[0]
    token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
    x = derive_vdf_input_x(
        ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
        client_binding=token.client_binding, scope_hash=token.scope_hash,
        params_id=token.params_id, policy_version=token.policy_version, n=N)
    y = vdf_lib.evaluate_vdf(N, x, token.difficulty_t)
    pi, _ = vdf_lib.generate_wesolowski_proof(N, x, token.difficulty_t, y)
    return token_b64, y, pi


def _verify(sel, token_b64, y, pi):
    return sel.verify_challenge_result(f"{token_b64},{y},{pi}".encode("ascii"), CLIENT_IP)


# (case id, builder of (y, pi) from the honest (y, pi), accepted reject reasons)
OUT_OF_RANGE = [
    ("y0_pi0_trivial_forgery", lambda y, pi: (0, 0), {"y_pi_out_of_range"}),
    ("y0_piN_forgery", lambda y, pi: (0, N), {"y_pi_out_of_range"}),
    ("y0", lambda y, pi: (0, pi), {"y_pi_out_of_range"}),
    ("pi0", lambda y, pi: (y, 0), {"y_pi_out_of_range"}),
    ("y_equals_N", lambda y, pi: (N, pi), {"y_pi_out_of_range"}),
    ("pi_equals_N", lambda y, pi: (y, N), {"y_pi_out_of_range"}),
    ("pi_plus_N_congruent_to_honest", lambda y, pi: (y, pi + N),
     {"y_pi_out_of_range", "bad_y_pi_format"}),
    ("negative_y", lambda y, pi: (-1, pi), {"bad_y_pi_format"}),
    ("negative_pi", lambda y, pi: (y, pi - N), {"bad_y_pi_format"}),
]


@pytest.mark.parametrize("case_id,build,reasons", OUT_OF_RANGE,
                         ids=[c[0] for c in OUT_OF_RANGE])
def test_out_of_range_rejected_and_token_not_consumed(case_id, build, reasons):
    sel = _selector()
    token_b64, y, pi = _issue_and_solve(sel)
    bad_y, bad_pi = build(y, pi)
    result = _verify(sel, token_b64, bad_y, bad_pi)
    assert result.accepted is False
    assert result.reject_reason in reasons
    honest = _verify(sel, token_b64, y, pi)
    assert honest.accepted is True, honest.reject_reason


def test_honest_proof_accepted_once():
    sel = _selector()
    token_b64, y, pi = _issue_and_solve(sel)
    assert _verify(sel, token_b64, y, pi).accepted is True
    assert _verify(sel, token_b64, y, pi).reject_reason == "replay"
