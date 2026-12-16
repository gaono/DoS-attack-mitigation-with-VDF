"""Request-local verification results for StatelessVDFSelector.

Regression tests for the shared-state defect where the selector recorded the
difficulty of the most recently authenticated token in a selector-wide
attribute (``last_challenge_t``) that Phase B verdict evidence later read.
Every verification now returns its own immutable ``StatelessVerifyResult``;
these tests prove the difficulty it carries belongs to that request only.

Concurrency is coordinated with ``threading.Event`` (no sleeps).
"""

import dataclasses
import logging
import threading

import pytest

from src.vdf import wesolowski_library as vdf_lib
from src.vdf_selector import stateless_vdf_selector as selector_module
from src.vdf_selector.constants import (
    DEFAULT_ACCEPTED_EPOCH_COUNT,
    DEFAULT_EPOCH_DURATION_SECONDS,
)
from src.vdf_selector.crypto_utils import (
    base64url_decode_nopad,
    base64url_encode_nopad,
    derive_vdf_input_x,
)
from src.vdf_selector.stateless_token import TokenParser
from src.vdf_selector.stateless_vdf_selector import (
    StatelessVDFSelector,
    StatelessVerifyResult,
)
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
EVENT_TIMEOUT_S = 30.0

_N = vdf_lib.generate_rsa_modulus_for_setup(TEST_N_BITS // 2)


def _make_selector():
    return StatelessVDFSelector(
        n=_N,
        g=2,
        master_key=TEST_MASTER_KEY,
        logger=logging.getLogger("test.verify_result_request_local"),
        min_difficulty_t=BASE_T,
        max_difficulty_t=BASE_T * 1000,
        scope_id=TEST_SCOPE_ID,
        epoch_duration=DEFAULT_EPOCH_DURATION_SECONDS,
        accepted_epoch_count=DEFAULT_ACCEPTED_EPOCH_COUNT,
        policy_version=TEST_POLICY_VERSION,
        parameter_version=TEST_PARAMETER_VERSION,
        time_fn=lambda: 1000.0,
        growth_model="linear",
        randomness_factor=0.0,
        client_binding_strategy=TEST_CLIENT_BINDING_STRATEGY,
    )


def _issue(selector, escalation):
    """Issue a challenge; return (T, token_b64)."""
    t, challenge = selector.issue_challenge(CLIENT_IP, escalation)
    return t, challenge.decode("ascii").split(",")[0]


def _solve(selector, token_b64):
    token = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
    x = derive_vdf_input_x(
        ts_bucket=token.ts_bucket, nonce_id=token.nonce_id,
        client_binding=token.client_binding, scope_hash=token.scope_hash,
        params_id=token.params_id, policy_version=token.policy_version,
        n=selector._n)
    y = vdf_lib.evaluate_vdf(selector._n, x, token.difficulty_t)
    pi, _l = vdf_lib.generate_wesolowski_proof(selector._n, x, token.difficulty_t, y)
    return y, pi


def _proof(token_b64, y, pi):
    return f"{token_b64},{y},{pi}".encode("ascii")


def _tamper_tag(token_b64):
    raw = bytearray(base64url_decode_nopad(token_b64))
    raw[-1] ^= 0x01  # last byte is inside the HMAC tag
    return base64url_encode_nopad(bytes(raw))


class TestResultShape:

    def test_result_is_immutable(self):
        sel = _make_selector()
        result = sel.verify_challenge_result(b"garbage", CLIENT_IP)
        assert isinstance(result, StatelessVerifyResult)
        with pytest.raises(dataclasses.FrozenInstanceError):
            result.authenticated_t = 1

    def test_selector_has_no_shared_last_challenge_t(self):
        sel = _make_selector()
        t, token_b64 = _issue(sel, 1)
        y, pi = _solve(sel, token_b64)
        sel.verify_challenge_result(_proof(token_b64, y, pi), CLIENT_IP)
        assert not hasattr(sel, "last_challenge_t")


class TestRequestLocalT:

    def test_success_records_own_authenticated_t(self):
        sel = _make_selector()
        t, token_b64 = _issue(sel, 3)
        y, pi = _solve(sel, token_b64)
        result = sel.verify_challenge_result(_proof(token_b64, y, pi), CLIENT_IP)
        assert result.accepted is True
        assert result.authenticated_t == t
        assert result.reject_reason is None
        assert result.elapsed_s > 0

    def test_proof_failure_after_token_auth_records_t(self):
        sel = _make_selector()
        t, token_b64 = _issue(sel, 2)
        y, pi = _solve(sel, token_b64)
        bad_y = (y + 1) % sel._n
        result = sel.verify_challenge_result(_proof(token_b64, bad_y, pi), CLIENT_IP)
        assert result.accepted is False
        assert result.reject_reason == "invalid_vdf"
        assert result.authenticated_t == t

    def test_binding_failure_after_token_auth_records_t(self):
        sel = _make_selector()
        t, token_b64 = _issue(sel, 2)
        result = sel.verify_challenge_result(_proof(token_b64, 1, 1), "192.0.2.9")
        assert result.accepted is False
        assert result.reject_reason == "wrong_binding"
        assert result.authenticated_t == t

    def test_hmac_failure_records_t_none(self):
        sel = _make_selector()
        _t, token_b64 = _issue(sel, 2)
        y, pi = _solve(sel, token_b64)
        result = sel.verify_challenge_result(
            _proof(_tamper_tag(token_b64), y, pi), CLIENT_IP)
        assert result.accepted is False
        assert result.reject_reason == "bad_hmac"
        assert result.authenticated_t is None

    @pytest.mark.parametrize("payload,reason", [
        (b"not-a-proof", "bad_format"),
        (b"short,1,1", "bad_token_b64_length"),
        (b"\xff\xfe,1,1", "bad_format"),
    ])
    def test_malformed_token_records_t_none(self, payload, reason):
        sel = _make_selector()
        result = sel.verify_challenge_result(payload, CLIENT_IP)
        assert result.accepted is False
        assert result.reject_reason == reason
        assert result.authenticated_t is None

    def test_early_rejection_after_valid_request_does_not_leak_t(self):
        sel = _make_selector()
        t, token_b64 = _issue(sel, 5)
        y, pi = _solve(sel, token_b64)
        first = sel.verify_challenge_result(_proof(token_b64, y, pi), CLIENT_IP)
        assert first.accepted is True and first.authenticated_t == t

        second = sel.verify_challenge_result(
            _proof(_tamper_tag(token_b64), y, pi), CLIENT_IP)
        assert second.accepted is False
        assert second.reject_reason == "bad_hmac"
        assert second.authenticated_t is None

        third = sel.verify_challenge_result(b"garbage", CLIENT_IP)
        assert third.authenticated_t is None


class TestBehaviourPreserved:

    def test_bool_wrapper_matches_result(self):
        sel = _make_selector()
        _t, token_b64 = _issue(sel, 1)
        y, pi = _solve(sel, token_b64)
        accepted, elapsed = sel.verify_challenge(_proof(token_b64, y, pi), CLIENT_IP)
        assert accepted is True
        assert isinstance(elapsed, float) and elapsed > 0
        assert sel.verify_challenge(b"garbage", CLIENT_IP)[0] is False

    def test_replay_still_rejected(self):
        sel = _make_selector()
        t, token_b64 = _issue(sel, 1)
        y, pi = _solve(sel, token_b64)
        proof = _proof(token_b64, y, pi)
        assert sel.verify_challenge_result(proof, CLIENT_IP).accepted is True
        replay = sel.verify_challenge_result(proof, CLIENT_IP)
        assert replay.accepted is False
        assert replay.reject_reason == "replay"
        assert replay.authenticated_t == t
        snap = sel.get_metrics_snapshot()
        assert snap["proofs_accepted_total"] == 1
        assert snap["reject_replay_total"] == 1


class TestConcurrentVerifications:

    def test_interleaved_verifications_do_not_cross_contaminate(self, monkeypatch):
        """Request A is held inside VDF verification while request B runs to
        completion; under the old shared attribute A would observe B's T."""
        sel = _make_selector()
        t_a, token_a = _issue(sel, 2)
        t_b, token_b = _issue(sel, 7)
        assert t_a != t_b
        proof_a = _proof(token_a, *_solve(sel, token_a))
        proof_b = _proof(token_b, *_solve(sel, token_b))

        a_in_verify = threading.Event()
        release_a = threading.Event()
        real_verify = selector_module.verify_wesolowski_proof

        def gated_verify(n, x, t, y, pi):
            if t == t_a:
                a_in_verify.set()
                assert release_a.wait(EVENT_TIMEOUT_S)
            return real_verify(n, x, t, y, pi)

        monkeypatch.setattr(selector_module, "verify_wesolowski_proof", gated_verify)

        results = {}

        def run_a():
            results["a"] = sel.verify_challenge_result(proof_a, CLIENT_IP)

        thread_a = threading.Thread(target=run_a)
        thread_a.start()
        try:
            assert a_in_verify.wait(EVENT_TIMEOUT_S)
            results["b"] = sel.verify_challenge_result(proof_b, CLIENT_IP)
        finally:
            release_a.set()
            thread_a.join(EVENT_TIMEOUT_S)
        assert not thread_a.is_alive()

        assert results["a"].accepted is True
        assert results["a"].authenticated_t == t_a
        assert results["b"].accepted is True
        assert results["b"].authenticated_t == t_b
