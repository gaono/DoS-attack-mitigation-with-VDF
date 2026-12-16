"""
Phase 7D — Benchmark smoke tests for stateless VDF-Selector.

These are NOT performance SLAs.  They are smoke tests for catastrophic
regressions only.  Cheap-path guards assert avg < 2000 ms per call;
VDF-computation benchmarks assert only correctness.
"""

import logging
import time

import pytest

from src.vdf_selector.constants import (
    DEFAULT_ACCEPTED_EPOCH_COUNT,
    DEFAULT_EPOCH_DURATION_SECONDS,
    NONCE_ID_SIZE,
    TOKEN_V1_B64URL_LENGTH,
    VDF_ALGORITHM_ID,
)
from src.vdf_selector.crypto_utils import (
    base64url_decode_nopad,
    base64url_encode_nopad,
    derive_vdf_input_x,
)
from src.vdf.wesolowski_library import (
    evaluate_vdf,
    generate_wesolowski_proof,
)
from src.vdf_selector.replay_cache import ReplayCache
from src.vdf_selector.stateless_token import TokenParser
from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector
from tests.vdf_selector.stateless.constants import (
    TEST_CLIENT_BINDING_STRATEGY,
    TEST_MASTER_KEY,
    TEST_PARAMETER_VERSION,
    TEST_POLICY_VERSION,
    TEST_SCOPE_ID,
)

pytestmark = pytest.mark.benchmark

# ---------------------------------------------------------------------------
# Small VDF parameters (matches existing test conventions)
# ---------------------------------------------------------------------------
_TEST_N = 15  # 3 * 5, odd, > 3
_TEST_G = 2
_CLIENT_IP = "1.2.3.4"
_ACTIVE_CONNS = 1
_FROZEN_TIME = lambda: 1000.0
_CATASTROPHIC_AVG_MS = 2000.0


# ---------------------------------------------------------------------------
# Timing helpers
# ---------------------------------------------------------------------------

def _percentile(sorted_values, pct):
    idx = int(len(sorted_values) * pct / 100)
    idx = min(idx, len(sorted_values) - 1)
    return sorted_values[idx]


def _print_stats(name, durations_ms):
    s = sorted(durations_ms)
    avg = sum(s) / len(s)
    p50 = _percentile(s, 50)
    p95 = _percentile(s, 95)
    p99 = _percentile(s, 99)
    print(f"{name},{len(s)},{avg:.3f},{p50:.3f},{p95:.3f},{p99:.3f}")
    return avg


def _time_operation(name, count, fn):
    durations = []
    for _ in range(count):
        t0 = time.perf_counter()
        result = fn()
        elapsed_ms = (time.perf_counter() - t0) * 1000
        durations.append(elapsed_ms)
    avg = _print_stats(name, durations)
    return avg


# ---------------------------------------------------------------------------
# Selector factory
# ---------------------------------------------------------------------------

def _make_selector(replay_cache=None):
    return StatelessVDFSelector(
        n=_TEST_N,
        g=_TEST_G,
        master_key=TEST_MASTER_KEY,
        logger=logging.getLogger("bench"),
        min_difficulty_t=2,
        max_difficulty_t=5,
        scope_id=TEST_SCOPE_ID,
        epoch_duration=DEFAULT_EPOCH_DURATION_SECONDS,
        accepted_epoch_count=DEFAULT_ACCEPTED_EPOCH_COUNT,
        policy_version=TEST_POLICY_VERSION,
        parameter_version=TEST_PARAMETER_VERSION,
        algorithm_id=VDF_ALGORITHM_ID,
        time_fn=_FROZEN_TIME,
        growth_model="logistic",
        randomness_factor=0.0,
        client_binding_strategy=TEST_CLIENT_BINDING_STRATEGY,
        replay_cache=replay_cache,
    )


def _issue_and_solve(sel):
    _, challenge_bytes = sel.issue_challenge(_CLIENT_IP, _ACTIVE_CONNS)
    token_b64 = challenge_bytes.decode("ascii").split(",")[0]
    token_bytes = base64url_decode_nopad(token_b64)
    token = TokenParser.parse_unverified(token_bytes)
    x = derive_vdf_input_x(
        ts_bucket=token.ts_bucket,
        nonce_id=token.nonce_id,
        client_binding=token.client_binding,
        scope_hash=token.scope_hash,
        params_id=token.params_id,
        policy_version=token.policy_version,
        n=sel._n,
    )
    y = evaluate_vdf(sel._n, x, token.difficulty_t)
    pi, _ = generate_wesolowski_proof(sel._n, x, token.difficulty_t, y)
    proof_response = (token_b64 + "," + str(y) + "," + str(pi)).encode("ascii")
    return proof_response


# ===========================================================================
class TestBenchmarkIssuance:

    def test_issue_challenge_throughput(self):
        sel = _make_selector()
        results = []

        def fn():
            t, challenge = sel.issue_challenge(_CLIENT_IP, _ACTIVE_CONNS)
            results.append(challenge)
            return challenge

        avg = _time_operation("issue_challenge", 100, fn)
        assert len(results) == 100
        assert all(r is not None for r in results)
        assert avg < _CATASTROPHIC_AVG_MS


# ===========================================================================
class TestBenchmarkCheapRejection:

    def test_reject_bad_base64_throughput(self):
        sel = _make_selector()
        bad_proof = b"!!!not-valid-base64!!!,1,1"
        results = []

        def fn():
            ok, _ = sel.verify_challenge(bad_proof, _CLIENT_IP)
            results.append(ok)
            return ok

        avg = _time_operation("reject_bad_base64", 100, fn)
        assert len(results) == 100
        assert all(r is False for r in results)
        assert avg < _CATASTROPHIC_AVG_MS

    def test_reject_bad_hmac_throughput(self):
        sel = _make_selector()
        _, challenge_bytes = sel.issue_challenge(_CLIENT_IP, _ACTIVE_CONNS)
        token_b64 = challenge_bytes.decode("ascii").split(",")[0]
        token_bytes = base64url_decode_nopad(token_b64)
        tampered = bytearray(token_bytes)
        tampered[5] ^= 0xFF
        tampered_b64 = base64url_encode_nopad(bytes(tampered))
        bad_proof = (tampered_b64 + ",1,1").encode("ascii")

        results = []

        def fn():
            ok, _ = sel.verify_challenge(bad_proof, _CLIENT_IP)
            results.append(ok)
            return ok

        avg = _time_operation("reject_bad_hmac", 100, fn)
        assert len(results) == 100
        assert all(r is False for r in results)
        assert avg < _CATASTROPHIC_AVG_MS

    def test_reject_replay_throughput(self):
        sel = _make_selector()
        proof = _issue_and_solve(sel)
        ok, _ = sel.verify_challenge(proof, _CLIENT_IP)
        assert ok is True

        results = []

        def fn():
            ok, _ = sel.verify_challenge(proof, _CLIENT_IP)
            results.append(ok)
            return ok

        avg = _time_operation("reject_replay", 100, fn)
        assert len(results) == 100
        assert all(r is False for r in results)
        assert avg < _CATASTROPHIC_AVG_MS

    def test_reject_cache_full_throughput(self):
        cache = ReplayCache(
            max_entries_per_epoch=1,
            accepted_epoch_count=DEFAULT_ACCEPTED_EPOCH_COUNT,
            epoch_duration=DEFAULT_EPOCH_DURATION_SECONDS,
            time_fn=_FROZEN_TIME,
        )
        sel = _make_selector(replay_cache=cache)

        first_proof = _issue_and_solve(sel)
        ok, _ = sel.verify_challenge(first_proof, _CLIENT_IP)
        assert ok is True

        results = []

        def fn():
            _, challenge_bytes = sel.issue_challenge(_CLIENT_IP, _ACTIVE_CONNS)
            token_b64 = challenge_bytes.decode("ascii").split(",")[0]
            proof = (token_b64 + ",1,1").encode("ascii")
            ok, _ = sel.verify_challenge(proof, _CLIENT_IP)
            results.append(ok)
            return ok

        avg = _time_operation("reject_cache_full", 100, fn)
        assert len(results) == 100
        assert all(r is False for r in results)
        assert avg < _CATASTROPHIC_AVG_MS


# ===========================================================================
class TestBenchmarkProofVerification:

    def test_valid_proof_throughput(self):
        sel = _make_selector()
        results = []

        durations = []
        for _ in range(20):
            t0 = time.perf_counter()
            proof = _issue_and_solve(sel)
            ok, _ = sel.verify_challenge(proof, _CLIENT_IP)
            durations.append((time.perf_counter() - t0) * 1000)
            results.append(ok)

        _print_stats("valid_proof", durations)
        assert len(results) == 20
        assert all(r is True for r in results)

    def test_invalid_proof_throughput(self):
        sel = _make_selector()
        results = []

        durations = []
        for _ in range(20):
            _, challenge_bytes = sel.issue_challenge(_CLIENT_IP, _ACTIVE_CONNS)
            token_b64 = challenge_bytes.decode("ascii").split(",")[0]
            proof = (token_b64 + ",3,7").encode("ascii")
            t0 = time.perf_counter()
            ok, _ = sel.verify_challenge(proof, _CLIENT_IP)
            durations.append((time.perf_counter() - t0) * 1000)
            results.append(ok)

        _print_stats("invalid_proof", durations)
        assert len(results) == 20
        assert all(r is False for r in results)


# ===========================================================================
class TestBenchmarkEndToEnd:

    def test_issue_solve_verify_throughput(self):
        sel = _make_selector()
        results = []

        durations = []
        for _ in range(20):
            t0 = time.perf_counter()
            _, challenge_bytes = sel.issue_challenge(_CLIENT_IP, _ACTIVE_CONNS)
            token_b64 = challenge_bytes.decode("ascii").split(",")[0]
            token_bytes = base64url_decode_nopad(token_b64)
            token = TokenParser.parse_unverified(token_bytes)
            x = derive_vdf_input_x(
                ts_bucket=token.ts_bucket,
                nonce_id=token.nonce_id,
                client_binding=token.client_binding,
                scope_hash=token.scope_hash,
                params_id=token.params_id,
                policy_version=token.policy_version,
                n=sel._n,
            )
            y = evaluate_vdf(sel._n, x, token.difficulty_t)
            pi, _ = generate_wesolowski_proof(sel._n, x, token.difficulty_t, y)
            proof = (token_b64 + "," + str(y) + "," + str(pi)).encode("ascii")
            ok, _ = sel.verify_challenge(proof, _CLIENT_IP)
            durations.append((time.perf_counter() - t0) * 1000)
            results.append(ok)

        _print_stats("e2e_issue_solve_verify", durations)
        assert len(results) == 20
        assert all(r is True for r in results)
