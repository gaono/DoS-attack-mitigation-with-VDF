"""Tests for StatelessVDFSelector (Phases 4A–4D)."""

import logging
import logging.handlers
from unittest.mock import patch, MagicMock

import pytest

from src.vdf_selector.constants import (
    DEFAULT_ACCEPTED_EPOCH_COUNT,
    DEFAULT_EPOCH_DURATION_SECONDS,
    MASTER_KEY_SIZE,
    NONCE_ID_SIZE,
    TOKEN_V1_B64URL_LENGTH,
    TOKEN_V1_SIZE,
    UINT32_MAX,
    UINT64_MAX,
    VDF_ALGORITHM_ID,
)
from src.dos.constants import DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES
from src.vdf_selector import growth
from src.vdf_selector.crypto_utils import (
    base64url_decode_nopad,
    base64url_encode_nopad,
    compute_client_binding,
    compute_params_id,
    compute_scope_hash,
    derive_epoch_key,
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

_TEST_N = 15  # 3 * 5, odd, > 3
_TEST_G = 2


def _make_selector(**overrides):
    defaults = dict(
        n=_TEST_N,
        g=_TEST_G,
        master_key=TEST_MASTER_KEY,
        logger=logging.getLogger("test"),
        min_difficulty_t=100,
        max_difficulty_t=1_000_000,
        scope_id=TEST_SCOPE_ID,
        epoch_duration=DEFAULT_EPOCH_DURATION_SECONDS,
        accepted_epoch_count=DEFAULT_ACCEPTED_EPOCH_COUNT,
        policy_version=TEST_POLICY_VERSION,
        parameter_version=TEST_PARAMETER_VERSION,
        algorithm_id=VDF_ALGORITHM_ID,
        time_fn=lambda: 1000.0,
        growth_model="logistic",
        randomness_factor=0.0,
        client_binding_strategy=TEST_CLIENT_BINDING_STRATEGY,
    )
    defaults.update(overrides)
    return StatelessVDFSelector(**defaults)


class TestStatelessVDFSelectorConstructor:

    def test_valid_construction(self):
        s = _make_selector()
        assert s._n == _TEST_N
        assert s._g == _TEST_G
        assert s._master_key == TEST_MASTER_KEY
        assert s._min_difficulty_t == 100
        assert s._max_difficulty_t == 1_000_000

    # --- n validation ---

    def test_rejects_bool_n(self):
        with pytest.raises(TypeError, match="n must be int"):
            _make_selector(n=True)

    def test_rejects_non_int_n(self):
        with pytest.raises(TypeError, match="n must be int"):
            _make_selector(n="123")

    def test_rejects_n_le_3(self):
        with pytest.raises(ValueError, match="n must be > 3"):
            _make_selector(n=3)
        with pytest.raises(ValueError, match="n must be > 3"):
            _make_selector(n=2)
        with pytest.raises(ValueError, match="n must be > 3"):
            _make_selector(n=1)

    def test_rejects_even_n(self):
        with pytest.raises(ValueError, match="n must be odd"):
            _make_selector(n=100)

    def test_accepts_small_odd_n_gt_3(self):
        s = _make_selector(n=_TEST_N)
        assert s._n == _TEST_N

    # --- g validation ---

    def test_rejects_bool_g(self):
        with pytest.raises(TypeError, match="g must be int"):
            _make_selector(g=True)

    def test_rejects_non_int_g(self):
        with pytest.raises(TypeError, match="g must be int"):
            _make_selector(g="2")

    # --- master_key ---

    def test_rejects_non_bytes_master_key(self):
        with pytest.raises(TypeError, match="master_key must be bytes"):
            _make_selector(master_key="not bytes")

    def test_rejects_short_master_key(self):
        with pytest.raises(ValueError, match=f"exactly {MASTER_KEY_SIZE} bytes"):
            _make_selector(master_key=b"\x00" * 16)

    def test_rejects_long_master_key(self):
        with pytest.raises(ValueError, match=f"exactly {MASTER_KEY_SIZE} bytes"):
            _make_selector(master_key=b"\x00" * 64)

    # --- epoch_duration ---

    def test_rejects_bool_epoch_duration(self):
        with pytest.raises(TypeError, match="epoch_duration must be int"):
            _make_selector(epoch_duration=True)

    def test_rejects_zero_epoch_duration(self):
        with pytest.raises(ValueError, match="epoch_duration must be > 0"):
            _make_selector(epoch_duration=0)

    def test_rejects_negative_epoch_duration(self):
        with pytest.raises(ValueError, match="epoch_duration must be > 0"):
            _make_selector(epoch_duration=-1)

    # --- accepted_epoch_count ---

    def test_rejects_bool_accepted_epoch_count(self):
        with pytest.raises(TypeError, match="accepted_epoch_count must be int"):
            _make_selector(accepted_epoch_count=True)

    def test_rejects_zero_accepted_epoch_count(self):
        with pytest.raises(ValueError, match="accepted_epoch_count must be >= 1"):
            _make_selector(accepted_epoch_count=0)

    # --- difficulty ---

    def test_rejects_bool_min_difficulty(self):
        with pytest.raises(TypeError, match="min_difficulty_t must be int"):
            _make_selector(min_difficulty_t=True)

    def test_rejects_bool_max_difficulty(self):
        with pytest.raises(TypeError, match="max_difficulty_t must be int"):
            _make_selector(max_difficulty_t=True)

    def test_rejects_min_gt_max_difficulty(self):
        with pytest.raises(ValueError, match="min_difficulty_t.*must be <= max_difficulty_t"):
            _make_selector(min_difficulty_t=500, max_difficulty_t=100)

    def test_rejects_min_difficulty_zero(self):
        with pytest.raises(ValueError, match="min_difficulty_t must be >= 1"):
            _make_selector(min_difficulty_t=0)

    def test_rejects_max_difficulty_exceeds_uint64(self):
        with pytest.raises(ValueError, match="exceeds uint64"):
            _make_selector(max_difficulty_t=UINT64_MAX + 1)

    # --- randomness_factor ---

    def test_rejects_bool_randomness_factor(self):
        with pytest.raises(TypeError, match="randomness_factor must be"):
            _make_selector(randomness_factor=True)

    def test_rejects_negative_randomness_factor(self):
        with pytest.raises(ValueError, match="randomness_factor must be in"):
            _make_selector(randomness_factor=-0.1)

    def test_rejects_randomness_factor_ge_1(self):
        with pytest.raises(ValueError, match="randomness_factor must be in"):
            _make_selector(randomness_factor=1.0)

    def test_accepts_zero_randomness_factor(self):
        s = _make_selector(randomness_factor=0.0)
        assert s._randomness_factor == 0.0

    def test_accepts_valid_randomness_factor(self):
        s = _make_selector(randomness_factor=0.15)
        assert s._randomness_factor == 0.15

    # --- policy_version / parameter_version ---

    def test_rejects_bool_policy_version(self):
        with pytest.raises(TypeError, match="policy_version must be int"):
            _make_selector(policy_version=True)

    def test_rejects_policy_version_exceeds_uint32(self):
        with pytest.raises(ValueError, match="policy_version must be in"):
            _make_selector(policy_version=UINT32_MAX + 1)

    def test_rejects_bool_parameter_version(self):
        with pytest.raises(TypeError, match="parameter_version must be int"):
            _make_selector(parameter_version=True)

    def test_rejects_parameter_version_exceeds_uint32(self):
        with pytest.raises(ValueError, match="parameter_version must be in"):
            _make_selector(parameter_version=UINT32_MAX + 1)

    # --- string/bytes params ---

    def test_rejects_invalid_binding_strategy(self):
        with pytest.raises(ValueError, match="client_binding_strategy"):
            _make_selector(client_binding_strategy="invalid")

    def test_rejects_non_string_binding_strategy(self):
        with pytest.raises(ValueError, match="client_binding_strategy"):
            _make_selector(client_binding_strategy=["ip-prefix"])

    def test_rejects_empty_algorithm_id(self):
        with pytest.raises(ValueError, match="algorithm_id must not be empty"):
            _make_selector(algorithm_id=b"")

    def test_rejects_empty_scope_id(self):
        with pytest.raises(ValueError, match="scope_id must not be empty"):
            _make_selector(scope_id="")

    # --- time_fn ---

    def test_rejects_non_callable_time_fn(self):
        with pytest.raises(TypeError, match="time_fn must be callable"):
            _make_selector(time_fn=42)

    # --- replay_cache ---

    def test_rejects_replay_cache_missing_methods(self):
        class FakeCache:
            def contains(self): ...
            def has_capacity(self): ...

        with pytest.raises(TypeError, match="replay_cache missing required method"):
            _make_selector(replay_cache=FakeCache())

    # --- growth_model ---

    def test_rejects_non_string_growth_model(self):
        with pytest.raises(ValueError, match="growth_model must be one of"):
            _make_selector(growth_model=42)

    def test_rejects_empty_growth_model(self):
        with pytest.raises(ValueError, match="growth_model must be one of"):
            _make_selector(growth_model="")

    def test_rejects_unsupported_growth_model(self):
        with pytest.raises(ValueError, match="growth_model must be one of"):
            _make_selector(growth_model="unknown")

    def test_accepts_all_supported_growth_models(self):
        for model in ["linear", "exponential", "step", "logarithmic", "logistic"]:
            s = _make_selector(growth_model=model)
            assert s._growth_model == model

    # --- algorithm_id type ---

    def test_rejects_non_bytes_algorithm_id(self):
        with pytest.raises(TypeError, match="algorithm_id must be bytes"):
            _make_selector(algorithm_id="not-bytes")

    # --- scope_id type ---

    def test_rejects_non_string_scope_id(self):
        with pytest.raises(TypeError, match="scope_id must be str"):
            _make_selector(scope_id=123)

    # --- logger ---

    def test_rejects_invalid_logger(self):
        with pytest.raises(TypeError, match="logger must be logging.Logger"):
            _make_selector(logger="not a logger")

    # --- time_fn positive ---

    def test_accepts_callable_time_fn(self):
        s = _make_selector(time_fn=lambda: 1.0)
        assert callable(s._time_fn)

    # --- attribute existence ---

    def test_all_attributes_exist(self):
        s = _make_selector()
        for attr in [
            "_n", "_g", "_master_key", "_logger",
            "_scope_id", "_epoch_duration", "_accepted_epoch_count",
            "_min_difficulty_t", "_max_difficulty_t",
            "_policy_version", "_parameter_version",
            "_algorithm_id", "_time_fn",
            "_growth_model", "_randomness_factor",
            "_client_binding_strategy",
            "_replay_cache",
            "_params_id", "_scope_hash",
            "_max_group_element_decimal_digits",
        ]:
            assert hasattr(s, attr), f"Missing attribute: {attr}"

    # --- replay_cache positive ---

    def test_accepts_valid_replay_cache(self):
        cache = ReplayCache(
            max_entries_per_epoch=10,
            accepted_epoch_count=DEFAULT_ACCEPTED_EPOCH_COUNT,
            epoch_duration=DEFAULT_EPOCH_DURATION_SECONDS,
            time_fn=lambda: 0.0,
        )
        s = _make_selector(replay_cache=cache)
        assert s._replay_cache is cache

    def test_injected_replay_cache_epoch_duration_mismatch_rejected(self):
        cache = ReplayCache(
            max_entries_per_epoch=10,
            accepted_epoch_count=DEFAULT_ACCEPTED_EPOCH_COUNT,
            epoch_duration=10,
            time_fn=lambda: 0.0,
        )
        with pytest.raises(ValueError, match="epoch_duration"):
            _make_selector(replay_cache=cache)

    def test_injected_replay_cache_accepted_epoch_count_mismatch_rejected(self):
        cache = ReplayCache(
            max_entries_per_epoch=10,
            accepted_epoch_count=5,
            epoch_duration=DEFAULT_EPOCH_DURATION_SECONDS,
            time_fn=lambda: 0.0,
        )
        with pytest.raises(ValueError, match="accepted_epoch_count"):
            _make_selector(replay_cache=cache)

    def test_injected_replay_cache_matching_config_accepted(self):
        cache = ReplayCache(
            max_entries_per_epoch=10,
            accepted_epoch_count=7,
            epoch_duration=10,
            time_fn=lambda: 0.0,
        )
        s = _make_selector(
            replay_cache=cache,
            accepted_epoch_count=7,
            epoch_duration=10,
        )
        assert s._replay_cache is cache

    # --- precomputation ---

    def test_params_id_precomputed(self):
        s = _make_selector()
        expected = compute_params_id(
            _TEST_N, VDF_ALGORITHM_ID, TEST_PARAMETER_VERSION
        )
        assert s._params_id == expected

    def test_scope_hash_precomputed(self):
        s = _make_selector()
        expected = compute_scope_hash(TEST_SCOPE_ID)
        assert s._scope_hash == expected

    def test_max_group_element_digits_precomputed(self):
        s = _make_selector()
        assert s._max_group_element_decimal_digits == len(str(_TEST_N - 1))

    # --- default replay_cache construction ---

    def test_default_replay_cache_constructed(self):
        s = _make_selector(replay_cache=None)
        assert isinstance(s._replay_cache, ReplayCache)
        assert s._replay_cache.entry_count() == 0


def _extract_token_bytes(challenge_bytes):
    """Helper: decode challenge bytes and return raw token bytes."""
    parts = challenge_bytes.decode("ascii").split(",")
    return base64url_decode_nopad(parts[0])


def _parse_token(challenge_bytes):
    """Helper: decode and parse token from challenge bytes."""
    return TokenParser.parse_unverified(_extract_token_bytes(challenge_bytes))


class TestIssueChallenge:

    # --- A. Return format ---

    def test_returns_tuple_int_bytes(self):
        s = _make_selector()
        result = s.issue_challenge("1.2.3.4", 10)
        assert isinstance(result, tuple)
        assert len(result) == 2
        assert isinstance(result[0], int)
        assert isinstance(result[1], bytes)

    def test_challenge_bytes_has_exactly_two_parts(self):
        s = _make_selector()
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        parts = challenge.decode("ascii").split(",")
        assert len(parts) == 2

    def test_second_field_is_n_decimal(self):
        s = _make_selector()
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        parts = challenge.decode("ascii").split(",")
        assert parts[1] == str(_TEST_N)

    # --- B. Token encoding ---

    def test_token_decodes_to_correct_size(self):
        s = _make_selector()
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        token_bytes = _extract_token_bytes(challenge)
        assert len(token_bytes) == TOKEN_V1_SIZE

    def test_encoded_token_is_correct_length(self):
        s = _make_selector()
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        token_b64 = challenge.decode("ascii").split(",")[0]
        assert len(token_b64) == TOKEN_V1_B64URL_LENGTH

    # --- C. Replay cache untouched ---

    def test_replay_cache_entry_count_zero_after_issue(self):
        s = _make_selector()
        s.issue_challenge("1.2.3.4", 10)
        assert s._replay_cache.entry_count() == 0

    def test_replay_cache_epoch_count_zero_after_issue(self):
        s = _make_selector()
        s.issue_challenge("1.2.3.4", 10)
        assert s._replay_cache.epoch_count() == 0

    def test_mark_consumed_not_called_during_issue(self):
        mock_cache = MagicMock()
        mock_cache.contains = MagicMock(return_value=False)
        mock_cache.has_capacity = MagicMock(return_value=True)
        mock_cache.mark_consumed = MagicMock(return_value=True)
        mock_cache.evict_old_epochs = MagicMock()
        mock_cache.entry_count = MagicMock(return_value=0)
        mock_cache.epoch_entry_count = MagicMock(return_value=0)
        mock_cache.epoch_count = MagicMock(return_value=0)
        s = _make_selector(replay_cache=mock_cache)
        s.issue_challenge("1.2.3.4", 10)
        mock_cache.mark_consumed.assert_not_called()
        mock_cache.contains.assert_not_called()
        mock_cache.has_capacity.assert_not_called()
        mock_cache.evict_old_epochs.assert_not_called()

    # --- D. No x derivation ---

    def test_no_x_derivation_during_issuance(self):
        s = _make_selector()
        with patch(
            "src.vdf_selector.stateless_vdf_selector.derive_vdf_input_x",
            side_effect=AssertionError(
                "derive_vdf_input_x must not be called during issue_challenge"
            ),
            create=True,
        ) as mock_derive_x:
            s.issue_challenge("1.2.3.4", 10)
            mock_derive_x.assert_not_called()

    # --- E. active_connections validation ---

    def test_rejects_bool_active_connections(self):
        s = _make_selector()
        with pytest.raises(TypeError, match="active_connections must be int"):
            s.issue_challenge("1.2.3.4", True)
        with pytest.raises(TypeError, match="active_connections must be int"):
            s.issue_challenge("1.2.3.4", False)

    def test_rejects_non_int_active_connections(self):
        s = _make_selector()
        with pytest.raises(TypeError, match="active_connections must be int"):
            s.issue_challenge("1.2.3.4", "5")
        with pytest.raises(TypeError, match="active_connections must be int"):
            s.issue_challenge("1.2.3.4", 1.0)

    def test_rejects_negative_active_connections(self):
        s = _make_selector()
        with pytest.raises(ValueError, match="active_connections must be >= 0"):
            s.issue_challenge("1.2.3.4", -1)

    def test_rejects_active_connections_exceeds_uint32(self):
        s = _make_selector()
        with pytest.raises(ValueError, match="active_connections must be <="):
            s.issue_challenge("1.2.3.4", UINT32_MAX + 1)

    def test_accepts_zero_active_connections(self):
        s = _make_selector()
        result = s.issue_challenge("1.2.3.4", 0)
        assert isinstance(result[0], int)
        assert isinstance(result[1], bytes)

    # --- F. Difficulty behavior ---

    def test_difficulty_no_randomness(self):
        s = _make_selector(randomness_factor=0.0, growth_model="linear")
        difficulty_t, _ = s.issue_challenge("1.2.3.4", 10)
        expected = growth.compute_challenge_t(
            "linear", 10,
            scale_t=s._min_difficulty_t, step_base_t=s._min_difficulty_t,
            logistic_floor_t=s._min_difficulty_t,
            logistic_ceiling_t=s._max_difficulty_t,
            min_t=s._min_difficulty_t, max_t=s._max_difficulty_t,
            randomness_sample=0.0,
        )
        assert difficulty_t == expected == 1000

    def test_difficulty_zero_connections_returns_min(self):
        s = _make_selector(randomness_factor=0.0)
        difficulty_t, _ = s.issue_challenge("1.2.3.4", 0)
        assert difficulty_t == s._min_difficulty_t

    def test_difficulty_scales_with_active_connections(self):
        s = _make_selector(randomness_factor=0.0, growth_model="linear")
        d0, _ = s.issue_challenge("1.2.3.4", 0)
        d100, _ = s.issue_challenge("1.2.3.4", 100)
        assert d100 >= d0

    def test_difficulty_controlled_randomness(self):
        # Controlled sample injected through the canonical sampling stage
        # (new tests never patch growth.random.uniform).
        s = _make_selector(randomness_factor=0.2, growth_model="linear")
        with patch.object(growth, "sample_randomness", return_value=0.1):
            difficulty_t, _ = s.issue_challenge("1.2.3.4", 10)
        base_t = 10 * s._min_difficulty_t  # linear, within [min, max]
        expected = int(round(base_t * 1.1))
        expected = max(s._min_difficulty_t, min(s._max_difficulty_t, expected))
        assert difficulty_t == expected == 1100

    def test_difficulty_clamped_to_min(self):
        s = _make_selector(randomness_factor=0.5, growth_model="linear")
        with patch.object(growth, "sample_randomness", return_value=-0.99):
            difficulty_t, _ = s.issue_challenge("1.2.3.4", 1)
        assert difficulty_t >= s._min_difficulty_t

    def test_difficulty_clamped_to_max(self):
        s = _make_selector(
            randomness_factor=0.0,
            growth_model="exponential",
            min_difficulty_t=100,
            max_difficulty_t=500,
        )
        difficulty_t, _ = s.issue_challenge("1.2.3.4", 100)
        assert difficulty_t <= s._max_difficulty_t

    def test_difficulty_fits_uint64(self):
        s = _make_selector()
        difficulty_t, _ = s.issue_challenge("1.2.3.4", 10)
        assert difficulty_t <= UINT64_MAX

    def test_random_uniform_not_called_when_randomness_zero(self):
        # Injected-RNG form: route the real sampling stage through an rng
        # object that fails on any uniform() call. alpha == 0 must consume
        # no RNG value anywhere in the issuance path.
        s = _make_selector(randomness_factor=0.0)
        real_sample = growth.sample_randomness

        class _BoomRNG:
            def uniform(self, a, b):
                raise AssertionError("RNG consumed although alpha == 0")

        def sample_via_boom(alpha, rng=None):
            return real_sample(alpha, rng=_BoomRNG())

        with patch.object(growth, "sample_randomness", side_effect=sample_via_boom):
            s.issue_challenge("1.2.3.4", 10)

    # --- G. Base-difficulty behavior (previously direct _compute_base_difficulty
    # tests; the implementation moved to the canonical growth module in R8, so
    # the same behavior is asserted through issue_challenge at alpha = 0) ---

    def test_compute_base_difficulty_linear(self):
        s = _make_selector(growth_model="linear", min_difficulty_t=100,
                           max_difficulty_t=1_000_000, randomness_factor=0.0)
        difficulty_t, _ = s.issue_challenge("1.2.3.4", 5)
        assert difficulty_t == 500

    def test_compute_base_difficulty_logistic(self):
        s = _make_selector(growth_model="logistic", min_difficulty_t=100,
                           max_difficulty_t=1_000_000, randomness_factor=0.0)
        low, _ = s.issue_challenge("1.2.3.4", 1)
        high, _ = s.issue_challenge("1.2.3.4", 200)
        assert s._min_difficulty_t <= low <= s._max_difficulty_t
        assert s._min_difficulty_t <= high <= s._max_difficulty_t
        assert high >= low

    def test_compute_base_difficulty_all_models_return_within_bounds(self):
        for model in ["linear", "exponential", "step", "logarithmic", "logistic"]:
            s = _make_selector(
                growth_model=model, min_difficulty_t=100, max_difficulty_t=1_000_000,
                randomness_factor=0.0,
            )
            for ac in [0, 1, 5, 10, 50, 100]:
                result, _ = s.issue_challenge("1.2.3.4", ac)
                assert s._min_difficulty_t <= result <= s._max_difficulty_t, (
                    f"model={model}, ac={ac}, result={result}"
                )

    # --- H. Token content ---

    def test_token_contains_correct_params_id(self):
        s = _make_selector()
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        token = _parse_token(challenge)
        assert token.params_id == s._params_id

    def test_token_contains_correct_scope_hash(self):
        s = _make_selector()
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        token = _parse_token(challenge)
        assert token.scope_hash == s._scope_hash

    def test_token_contains_correct_policy_version(self):
        s = _make_selector(policy_version=42)
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        token = _parse_token(challenge)
        assert token.policy_version == 42

    def test_token_hmac_valid(self):
        s = _make_selector()
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        token_bytes = _extract_token_bytes(challenge)
        token = TokenParser.parse_unverified(token_bytes)
        epoch_key = derive_epoch_key(s._master_key, token.ts_bucket)
        verified = TokenParser.verify_and_parse(token_bytes, epoch_key)
        assert verified.ts_bucket == token.ts_bucket

    def test_token_contains_correct_ts_bucket(self):
        s = _make_selector(time_fn=lambda: 1000.0, epoch_duration=5)
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        token = _parse_token(challenge)
        assert token.ts_bucket == int(1000.0) // 5

    def test_token_contains_returned_difficulty(self):
        s = _make_selector(randomness_factor=0.0)
        difficulty_t, challenge = s.issue_challenge("1.2.3.4", 10)
        token = _parse_token(challenge)
        assert token.difficulty_t == difficulty_t

    def test_token_nonce_has_correct_size(self):
        s = _make_selector()
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        token = _parse_token(challenge)
        assert len(token.nonce_id) == NONCE_ID_SIZE

    def test_token_contains_expected_client_binding(self):
        s = _make_selector(client_binding_strategy="ip-prefix")
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        token = _parse_token(challenge)
        expected = compute_client_binding("1.2.3.4", "ip-prefix")
        assert token.client_binding == expected

    # --- I. Nonce and binding ---

    def test_different_calls_get_different_nonces(self):
        s = _make_selector()
        _, c1 = s.issue_challenge("1.2.3.4", 10)
        _, c2 = s.issue_challenge("1.2.3.4", 10)
        t1 = _parse_token(c1)
        t2 = _parse_token(c2)
        assert t1.nonce_id != t2.nonce_id

    def test_different_clients_get_different_bindings(self):
        s = _make_selector(client_binding_strategy="ip-prefix")
        _, c1 = s.issue_challenge("1.2.3.4", 10)
        _, c2 = s.issue_challenge("5.6.7.8", 10)
        t1 = _parse_token(c1)
        t2 = _parse_token(c2)
        assert t1.client_binding != t2.client_binding

    # --- J. Invalid IP propagation ---

    def test_invalid_ip_propagates_exception(self):
        s = _make_selector(client_binding_strategy="ip-prefix")
        with pytest.raises(Exception):
            s.issue_challenge("not-an-ip", 10)

    # --- K. Half-to-even rounding ---

    def test_difficulty_half_to_even_rounds_down(self):
        # linear model, active_connections=1: base_t = 1 * 8 = 8.0
        # 8.0 * (1 + 0.0625) = 8.5 exactly (0.0625 = 1/16, exact in float)
        # Python round(8.5) = 8 (half-to-even: 8 is even)
        s = _make_selector(
            growth_model="linear",
            min_difficulty_t=8,
            max_difficulty_t=1_000_000,
            randomness_factor=0.5,
        )
        with patch.object(growth, "sample_randomness", return_value=0.0625):
            difficulty_t, _ = s.issue_challenge("1.2.3.4", 1)
        assert difficulty_t == 8

    def test_difficulty_half_to_even_rounds_up(self):
        # linear model, active_connections=1: base_t = 1 * 8 = 8.0
        # 8.0 * (1 + 0.1875) = 9.5 exactly (0.1875 = 3/16, exact in float)
        # Python round(9.5) = 10 (half-to-even: 10 is even)
        s = _make_selector(
            growth_model="linear",
            min_difficulty_t=8,
            max_difficulty_t=1_000_000,
            randomness_factor=0.5,
        )
        with patch.object(growth, "sample_randomness", return_value=0.1875):
            difficulty_t, _ = s.issue_challenge("1.2.3.4", 1)
        assert difficulty_t == 10


# --- Phase 4C test helpers ---

def _proof_from_challenge(challenge_bytes, y="1", pi="1"):
    """Build a proof_response from challenge bytes with dummy y/pi."""
    token_b64 = challenge_bytes.decode("ascii").split(",")[0]
    return (token_b64 + "," + y + "," + pi).encode("ascii")


def _replace_token_in_proof(token_bytes, y="1", pi="1"):
    """Build a proof_response from raw token bytes with dummy y/pi."""
    token_b64 = base64url_encode_nopad(token_bytes)
    return (token_b64 + "," + y + "," + pi).encode("ascii")


def _issue_and_build_proof(selector, client_ip="1.2.3.4", active_connections=10,
                           y="1", pi="1"):
    """Issue a challenge and return a proof_response with dummy y/pi."""
    _, challenge = selector.issue_challenge(client_ip, active_connections)
    return _proof_from_challenge(challenge, y, pi)


def _issue_and_solve(selector, client_ip="1.2.3.4", active_connections=1):
    """Issue a challenge, solve VDF, and return a valid proof_response."""
    _, challenge_bytes = selector.issue_challenge(client_ip, active_connections)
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
        n=selector._n,
    )
    y = evaluate_vdf(selector._n, x, token.difficulty_t)
    pi, _l = generate_wesolowski_proof(selector._n, x, token.difficulty_t, y)
    proof_response = (token_b64 + "," + str(y) + "," + str(pi)).encode("ascii")
    return proof_response


def _make_mock_replay_cache():
    """Create a mock replay cache that passes constructor duck-type checks."""
    mock_cache = MagicMock()
    mock_cache.contains = MagicMock(return_value=False)
    mock_cache.has_capacity = MagicMock(return_value=True)
    mock_cache.mark_consumed = MagicMock(return_value=True)
    mock_cache.evict_old_epochs = MagicMock()
    mock_cache.entry_count = MagicMock(return_value=0)
    mock_cache.epoch_entry_count = MagicMock(return_value=0)
    mock_cache.epoch_count = MagicMock(return_value=0)
    return mock_cache


class TestVerifyCheapRejection:

    # --- A. Input validation ---

    def test_proof_response_str_raises_type_error(self):
        s = _make_selector()
        with pytest.raises(TypeError, match="proof_response must be bytes"):
            s.verify_challenge("string", "1.2.3.4")

    def test_proof_response_none_raises_type_error(self):
        s = _make_selector()
        with pytest.raises(TypeError, match="proof_response must be bytes"):
            s.verify_challenge(None, "1.2.3.4")

    # --- B. Step 1 — Size guard ---

    def test_oversized_proof_rejected(self):
        s = _make_selector()
        big = b"x" * (DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES + 1)
        result = s.verify_challenge(big, "1.2.3.4")
        assert result[0] is False
        assert isinstance(result[1], float)
        assert result[1] >= 0

    # --- C. Step 2 — Wire format ---

    def test_too_few_fields_rejected(self):
        s = _make_selector()
        result = s.verify_challenge(b"only_one_field", "1.2.3.4")
        assert result[0] is False

    def test_too_many_fields_rejected(self):
        s = _make_selector()
        result = s.verify_challenge(b"a,b,c,d", "1.2.3.4")
        assert result[0] is False

    def test_non_ascii_field_rejected(self):
        s = _make_selector()
        result = s.verify_challenge(b"\xff,\xff,\xff", "1.2.3.4")
        assert result[0] is False

    # --- D. Step 3 — Token b64 length ---

    def test_wrong_token_b64_length_rejected(self):
        s = _make_selector()
        short_token = "A" * (TOKEN_V1_B64URL_LENGTH - 1)
        proof = (short_token + ",123,456").encode("ascii")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- E. Step 4 — Base64url decode ---

    def test_invalid_base64url_rejected(self):
        s = _make_selector()
        bad_b64 = "+" * TOKEN_V1_B64URL_LENGTH
        proof = (bad_b64 + ",123,456").encode("ascii")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- F. Step 5 — Token version ---

    def test_wrong_token_version_rejected(self):
        s = _make_selector()
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        token_bytes = _extract_token_bytes(challenge)
        bad_token = bytes([99]) + token_bytes[1:]
        proof = _replace_token_in_proof(bad_token)
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- G. Step 8 — Epoch window ---

    def test_stale_epoch_rejected(self):
        s = _make_selector(epoch_duration=1, time_fn=lambda: 200.0)
        proof = _issue_and_build_proof(s)
        s._time_fn = lambda: 210.0
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_future_epoch_rejected(self):
        s = _make_selector(epoch_duration=1, time_fn=lambda: 200.0)
        proof = _issue_and_build_proof(s)
        s._time_fn = lambda: 190.0
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_current_epoch_passes_cheap_checks(self):
        s = _make_selector(epoch_duration=1, time_fn=lambda: 200.0)
        proof = _issue_and_build_proof(s)
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()

    def test_previous_epoch_passes_cheap_checks(self):
        s = _make_selector(epoch_duration=1, time_fn=lambda: 199.0)
        proof = _issue_and_build_proof(s)
        s._time_fn = lambda: 200.0
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()

    def test_oldest_accepted_epoch_passes_cheap_checks(self):
        s = _make_selector(epoch_duration=1, accepted_epoch_count=3,
                           time_fn=lambda: 198.0)
        proof = _issue_and_build_proof(s)
        s._time_fn = lambda: 200.0
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()

    # --- H. Step 10 — HMAC ---

    def test_tampered_token_hmac_failure(self):
        s = _make_selector()
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        token_bytes = _extract_token_bytes(challenge)
        tampered = token_bytes[:50] + bytes([token_bytes[50] ^ 0xFF]) + token_bytes[51:]
        proof = _replace_token_in_proof(tampered)
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_wrong_master_key_hmac_failure(self):
        key_a = b"\x00" * MASTER_KEY_SIZE
        key_b = b"\x01" * MASTER_KEY_SIZE
        issuer = _make_selector(master_key=key_a)
        proof = _issue_and_build_proof(issuer)
        verifier = _make_selector(master_key=key_b)
        result = verifier.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- I. Step 12 — Policy version ---

    def test_wrong_policy_version_rejected(self):
        issuer = _make_selector(policy_version=1)
        proof = _issue_and_build_proof(issuer)
        verifier = _make_selector(policy_version=2)
        result = verifier.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- J. Step 13 — params_id ---

    def test_wrong_params_id_rejected(self):
        issuer = _make_selector(n=15)
        proof = _issue_and_build_proof(issuer)
        verifier = _make_selector(n=21)
        result = verifier.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- K. Step 14 — Difficulty bounds ---

    def test_difficulty_below_verifier_min_rejected(self):
        issuer = _make_selector(
            growth_model="linear", randomness_factor=0.0,
            min_difficulty_t=100, max_difficulty_t=1_000_000,
        )
        proof = _issue_and_build_proof(issuer, active_connections=1)
        verifier = _make_selector(min_difficulty_t=200, max_difficulty_t=1_000_000)
        result = verifier.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_difficulty_above_verifier_max_rejected(self):
        issuer = _make_selector(
            growth_model="linear", randomness_factor=0.0,
            min_difficulty_t=100, max_difficulty_t=1_000_000,
        )
        proof = _issue_and_build_proof(issuer, active_connections=10)
        verifier = _make_selector(min_difficulty_t=1, max_difficulty_t=50)
        result = verifier.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- L. Step 15 — Scope hash ---

    def test_wrong_scope_id_rejected(self):
        issuer = _make_selector(scope_id="scope-a")
        proof = _issue_and_build_proof(issuer)
        verifier = _make_selector(scope_id="scope-b")
        result = verifier.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- M. Step 16 — Client binding ---

    def test_wrong_client_ip_rejected(self):
        s = _make_selector(client_binding_strategy="ip-prefix")
        proof = _issue_and_build_proof(s, client_ip="1.2.3.4")
        result = s.verify_challenge(proof, "9.9.9.9")
        assert result[0] is False

    def test_same_24_subnet_passes_cheap_checks(self):
        s = _make_selector(client_binding_strategy="ip-prefix")
        proof = _issue_and_build_proof(s, client_ip="1.2.3.4")
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.99")
        assert result[0] is False
        mock_verify.assert_called_once()

    def test_invalid_verifier_ip_propagates_exception(self):
        s = _make_selector(client_binding_strategy="ip-prefix")
        proof = _issue_and_build_proof(s)
        with pytest.raises(Exception):
            s.verify_challenge(proof, "not-an-ip")

    # --- N. Step 17 — Replay ---

    def test_replay_rejection(self):
        s = _make_selector()
        _, challenge = s.issue_challenge("1.2.3.4", 10)
        proof = _proof_from_challenge(challenge)
        token = _parse_token(challenge)
        consumed = s._replay_cache.mark_consumed(
            token.ts_bucket, token.nonce_id, token.scope_hash,
            token.params_id, token.policy_version,
        )
        assert consumed is True
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- O. Step 18 — Capacity ---

    def test_cache_full_rejection(self):
        cache = ReplayCache(
            max_entries_per_epoch=1, accepted_epoch_count=3,
            epoch_duration=5, time_fn=lambda: 1000.0,
        )
        # The selector refuses a replay cache whose epoch_duration differs from
        # its own, so the cache's value is passed explicitly.
        s = _make_selector(replay_cache=cache, epoch_duration=5)
        _, c1 = s.issue_challenge("1.2.3.4", 10)
        _, c2 = s.issue_challenge("1.2.3.4", 10)
        t1 = _parse_token(c1)
        cache.mark_consumed(
            t1.ts_bucket, t1.nonce_id, t1.scope_hash,
            t1.params_id, t1.policy_version,
        )
        proof2 = _proof_from_challenge(c2)
        result = s.verify_challenge(proof2, "1.2.3.4")
        assert result[0] is False

    # --- P. Ordering invariants ---

    def test_evict_before_contains(self):
        mock_cache = _make_mock_replay_cache()
        call_order = []
        mock_cache.evict_old_epochs.side_effect = lambda *a: call_order.append("evict")
        mock_cache.contains.side_effect = lambda *a: (call_order.append("contains"), False)[1]
        mock_cache.has_capacity.side_effect = lambda *a: (call_order.append("has_capacity"), True)[1]
        s = _make_selector(replay_cache=mock_cache)
        proof = _issue_and_build_proof(s)
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()
        assert call_order.index("evict") < call_order.index("contains")

    def test_contains_before_has_capacity(self):
        mock_cache = _make_mock_replay_cache()
        call_order = []
        mock_cache.evict_old_epochs.side_effect = lambda *a: call_order.append("evict")
        mock_cache.contains.side_effect = lambda *a: (call_order.append("contains"), False)[1]
        mock_cache.has_capacity.side_effect = lambda *a: (call_order.append("has_capacity"), True)[1]
        s = _make_selector(replay_cache=mock_cache)
        proof = _issue_and_build_proof(s)
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()
        assert call_order.index("contains") < call_order.index("has_capacity")

    # --- Q. Ordering and Phase 4D boundary behavior ---

    def test_y_pi_checks_before_x_derivation(self):
        s = _make_selector()
        proof = _issue_and_build_proof(s, y="abc", pi="def")
        with patch(
            "src.vdf_selector.stateless_vdf_selector.derive_vdf_input_x",
            side_effect=AssertionError("must not be called"),
        ) as mock_derive_x:
            result = s.verify_challenge(proof, "1.2.3.4")
            assert result[0] is False
            mock_derive_x.assert_not_called()

    def test_non_digit_y_pi_rejected(self):
        s = _make_selector()
        proof = _issue_and_build_proof(s, y="abc", pi="def")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_mark_consumed_not_called_on_invalid_vdf(self):
        mock_cache = _make_mock_replay_cache()
        s = _make_selector(replay_cache=mock_cache)
        proof = _issue_and_build_proof(s)
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()
        mock_cache.mark_consumed.assert_not_called()

    # --- R. Return type and duration ---

    def test_rejection_returns_tuple_bool_float(self):
        s = _make_selector()
        result = s.verify_challenge(b"bad", "1.2.3.4")
        assert isinstance(result, tuple)
        assert result[0] is False
        assert isinstance(result[1], float)
        assert result[1] >= 0

    def test_invalid_vdf_rejected(self):
        s = _make_selector()
        proof = _issue_and_build_proof(s)
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()
        assert isinstance(result[1], float)
        assert result[1] > 0


def _make_vdf_selector(**overrides):
    """Construct a selector with small difficulty for fast VDF tests."""
    defaults = dict(
        min_difficulty_t=2,
        max_difficulty_t=5,
        growth_model="linear",
        randomness_factor=0.0,
    )
    defaults.update(overrides)
    return _make_selector(**defaults)


class TestVerifyVDFPipeline:

    # --- A. Success path ---

    def test_full_issue_solve_verify_succeeds(self):
        s = _make_vdf_selector()
        proof = _issue_and_solve(s)
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is True
        assert isinstance(result[1], float)
        assert result[1] > 0

    def test_verification_duration_positive(self):
        s = _make_vdf_selector()
        proof = _issue_and_solve(s)
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is True
        assert result[1] > 0

    # --- B. Replay ---

    def test_replay_rejected_on_second_submission(self):
        s = _make_vdf_selector()
        proof = _issue_and_solve(s)
        first = s.verify_challenge(proof, "1.2.3.4")
        assert first[0] is True
        second = s.verify_challenge(proof, "1.2.3.4")
        assert second[0] is False

    def test_success_marks_token_consumed(self):
        s = _make_vdf_selector()
        proof = _issue_and_solve(s)
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is True
        token_b64 = proof.decode("ascii").split(",")[0]
        token_bytes = base64url_decode_nopad(token_b64)
        token = TokenParser.parse_unverified(token_bytes)
        assert s._replay_cache.contains(
            token.ts_bucket, token.nonce_id, token.scope_hash,
            token.params_id, token.policy_version,
        )

    # --- C. Invalid proof ---

    def test_invalid_proof_does_not_consume(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(s, active_connections=1)
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()
        assert s._replay_cache.entry_count() == 0

    def test_reject_wrong_y(self):
        s = _make_vdf_selector()
        proof = _issue_and_solve(s)
        parts = proof.split(b",")
        y_val = int(parts[1])
        bad_y = (y_val + 1) % s._n
        if bad_y == y_val:
            bad_y = (y_val + 2) % s._n
        bad_proof = parts[0] + b"," + str(bad_y).encode() + b"," + parts[2]
        result = s.verify_challenge(bad_proof, "1.2.3.4")
        assert result[0] is False
        assert s._replay_cache.entry_count() == 0

    def test_reject_wrong_pi(self):
        s = _make_vdf_selector()
        proof = _issue_and_solve(s)
        parts = proof.split(b",")
        pi_val = int(parts[2])
        bad_pi = (pi_val + 1) % s._n
        if bad_pi == pi_val:
            bad_pi = (pi_val + 2) % s._n
        bad_proof = parts[0] + b"," + parts[1] + b"," + str(bad_pi).encode()
        result = s.verify_challenge(bad_proof, "1.2.3.4")
        assert result[0] is False
        assert s._replay_cache.entry_count() == 0

    # --- D. mark_consumed ordering ---

    def test_mark_consumed_called_only_after_valid_vdf(self):
        mock_cache = _make_mock_replay_cache()
        s = _make_vdf_selector(replay_cache=mock_cache)
        proof = _issue_and_build_proof(s, active_connections=1)
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()
        mock_cache.mark_consumed.assert_not_called()

    def test_mark_consumed_false_rejects(self):
        mock_cache = _make_mock_replay_cache()
        mock_cache.mark_consumed.return_value = False
        s = _make_vdf_selector(replay_cache=mock_cache)
        proof = _issue_and_solve(s)
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_cache.mark_consumed.assert_called_once()

    def test_mark_consumed_false_emits_warning(self):
        handler = logging.handlers.MemoryHandler(capacity=1000)
        logger = logging.getLogger(f"test_mc_warn.{id(object())}")
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        mock_cache = _make_mock_replay_cache()
        mock_cache.mark_consumed.return_value = False
        s = _make_vdf_selector(replay_cache=mock_cache, logger=logger)
        proof = _issue_and_solve(s)
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        warnings = [r for r in handler.buffer if r.levelno == logging.WARNING]
        assert len(warnings) >= 1
        assert "mark_consumed" in warnings[0].getMessage()

    def test_vdf_verify_exception_rejects_without_consuming(self):
        mock_cache = _make_mock_replay_cache()
        s = _make_vdf_selector(replay_cache=mock_cache)
        proof = _issue_and_build_proof(s, active_connections=1)
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            side_effect=RuntimeError("boom"),
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()
        mock_cache.mark_consumed.assert_not_called()

    # --- E. y/pi format validation (Step 19) ---

    def test_non_digit_y_rejected(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(s, active_connections=1, y="abc", pi="1")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_empty_y_rejected(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(s, active_connections=1, y="", pi="1")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_oversized_y_rejected(self):
        s = _make_vdf_selector()
        oversized = "9" * (s._max_group_element_decimal_digits + 1)
        proof = _issue_and_build_proof(s, active_connections=1, y=oversized, pi="1")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_non_digit_pi_rejected(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(s, active_connections=1, y="1", pi="abc")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_empty_pi_rejected(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(s, active_connections=1, y="1", pi="")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_oversized_pi_rejected(self):
        s = _make_vdf_selector()
        oversized = "9" * (s._max_group_element_decimal_digits + 1)
        proof = _issue_and_build_proof(s, active_connections=1, y="1", pi=oversized)
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_negative_string_y_rejected(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(s, active_connections=1, y="-1", pi="1")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_negative_string_pi_rejected(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(s, active_connections=1, y="1", pi="-1")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- F. y/pi range checks (Step 21) ---

    def test_y_equals_n_rejected(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(
            s, active_connections=1, y=str(_TEST_N), pi="1")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_y_exceeds_n_rejected(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(
            s, active_connections=1, y=str(_TEST_N + 1), pi="1")
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_pi_equals_n_rejected(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(
            s, active_connections=1, y="1", pi=str(_TEST_N))
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    def test_pi_exceeds_n_rejected(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(
            s, active_connections=1, y="1", pi=str(_TEST_N + 1))
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- G. Ordering invariant ---

    def test_y_pi_checks_before_x_derivation(self):
        s = _make_vdf_selector()
        proof = _issue_and_build_proof(s, active_connections=1, y="abc", pi="1")
        with patch(
            "src.vdf_selector.stateless_vdf_selector.derive_vdf_input_x",
            side_effect=RuntimeError("must not be called"),
        ) as mock_derive:
            result = s.verify_challenge(proof, "1.2.3.4")
            assert result[0] is False
            mock_derive.assert_not_called()

    # --- H. y/pi exact digit-boundary tests ---

    def test_y_length_exactly_at_digit_bound_accepted(self):
        s = _make_vdf_selector()
        boundary_y = str(s._n - 1)
        assert len(boundary_y) == s._max_group_element_decimal_digits
        proof = _issue_and_build_proof(s, active_connections=1, y=boundary_y, pi="1")
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()

    def test_pi_length_exactly_at_digit_bound_accepted(self):
        s = _make_vdf_selector()
        boundary_pi = str(s._n - 1)
        assert len(boundary_pi) == s._max_group_element_decimal_digits
        proof = _issue_and_build_proof(s, active_connections=1, y="1", pi=boundary_pi)
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ) as mock_verify:
            result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_called_once()


class TestStatelessVDFSelectorIntegration:

    # --- 1. Multiple clients ---

    def test_multiple_clients_independent(self):
        s = _make_vdf_selector()
        proof_a = _issue_and_solve(s, client_ip="1.2.3.4")
        proof_b = _issue_and_solve(s, client_ip="5.6.7.8")
        result_a = s.verify_challenge(proof_a, "1.2.3.4")
        result_b = s.verify_challenge(proof_b, "5.6.7.8")
        assert result_a[0] is True
        assert result_b[0] is True

    # --- 2. Epoch transition during solve ---

    def test_epoch_transition_during_solve(self):
        clock = {"t": 100.0}
        s = _make_vdf_selector(
            epoch_duration=1,
            time_fn=lambda: clock["t"],
        )
        proof = _issue_and_solve(s)
        clock["t"] = 101.0
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is True

    # --- 3. Epoch expiry after solve ---

    def test_epoch_expiry_after_solve(self):
        clock = {"t": 100.0}
        s = _make_vdf_selector(
            epoch_duration=1,
            accepted_epoch_count=3,
            time_fn=lambda: clock["t"],
        )
        proof = _issue_and_solve(s)
        clock["t"] = 103.0
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- 4. Per-epoch capacity ---

    def test_capacity_across_epochs(self):
        clock = {"t": 100.0}
        cache = ReplayCache(
            max_entries_per_epoch=1,
            accepted_epoch_count=3,
            epoch_duration=1,
            time_fn=lambda: clock["t"],
        )
        s = _make_vdf_selector(
            epoch_duration=1,
            time_fn=lambda: clock["t"],
            replay_cache=cache,
        )
        proof1 = _issue_and_solve(s)
        r1 = s.verify_challenge(proof1, "1.2.3.4")
        assert r1[0] is True

        proof2 = _issue_and_solve(s)
        r2 = s.verify_challenge(proof2, "1.2.3.4")
        assert r2[0] is False

        clock["t"] = 101.0
        proof3 = _issue_and_solve(s)
        r3 = s.verify_challenge(proof3, "1.2.3.4")
        assert r3[0] is True

    # --- 5. Scope mismatch ---

    def test_scope_mismatch_rejected(self):
        issuer = _make_vdf_selector(scope_id="scope-a")
        proof = _issue_and_solve(issuer)
        verifier = _make_vdf_selector(scope_id="scope-b")
        result = verifier.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False

    # --- 6. Binding: ip-prefix ---

    def test_binding_strategy_ip_prefix(self):
        s = _make_vdf_selector(client_binding_strategy="ip-prefix")
        proof = _issue_and_solve(s, client_ip="1.2.3.4")
        result = s.verify_challenge(proof, "1.2.3.99")
        assert result[0] is True

    # --- 7. Binding: full-ip ---

    def test_binding_strategy_full_ip(self):
        s = _make_vdf_selector(client_binding_strategy="full-ip")
        proof_match = _issue_and_solve(s, client_ip="1.2.3.4")
        result_match = s.verify_challenge(proof_match, "1.2.3.4")
        assert result_match[0] is True

        proof_mismatch = _issue_and_solve(s, client_ip="1.2.3.4")
        result_mismatch = s.verify_challenge(proof_mismatch, "1.2.3.99")
        assert result_mismatch[0] is False

    # --- 8. Binding: none ---

    def test_binding_strategy_none(self):
        s = _make_vdf_selector(client_binding_strategy="none")
        proof = _issue_and_solve(s, client_ip="1.2.3.4")
        result = s.verify_challenge(proof, "5.6.7.8")
        assert result[0] is True

    # --- 9. Max response size ---

    def test_max_response_size_sufficient(self):
        s = _make_vdf_selector()
        proof = _issue_and_solve(s)
        assert len(proof) <= DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES
        result = s.verify_challenge(proof, "1.2.3.4")
        assert result[0] is True

    # --- 10. Scope/params rejection before VDF ---

    def test_scope_rejection_before_vdf(self):
        issuer = _make_vdf_selector(scope_id="scope-a")
        proof = _issue_and_solve(issuer)
        verifier = _make_vdf_selector(scope_id="scope-b")
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            side_effect=AssertionError("must not be called"),
        ) as mock_verify:
            result = verifier.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_not_called()

    def test_params_rejection_before_vdf(self):
        issuer = _make_vdf_selector(n=15)
        proof = _issue_and_solve(issuer)
        verifier = _make_vdf_selector(n=21)
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            side_effect=AssertionError("must not be called"),
        ) as mock_verify:
            result = verifier.verify_challenge(proof, "1.2.3.4")
        assert result[0] is False
        mock_verify.assert_not_called()


# ---------------------------------------------------------------------------
# Phase 5F: Metrics / Observability tests
# ---------------------------------------------------------------------------

class TestMetrics:

    # --- Counters: issue / accept / receive ---

    def test_tokens_issued_counter_incremented(self):
        sel = _make_selector()
        assert sel.get_metrics_snapshot()["tokens_issued_total"] == 0
        sel.issue_challenge("1.2.3.4", 1)
        assert sel.get_metrics_snapshot()["tokens_issued_total"] == 1
        sel.issue_challenge("1.2.3.4", 1)
        assert sel.get_metrics_snapshot()["tokens_issued_total"] == 2

    def test_proofs_received_counter_incremented_on_any_verify_call(self):
        sel = _make_selector()
        sel.verify_challenge(b"junk", "1.2.3.4")
        assert sel.get_metrics_snapshot()["proofs_received_total"] == 1
        sel.verify_challenge(b"junk", "1.2.3.4")
        assert sel.get_metrics_snapshot()["proofs_received_total"] == 2

    def test_proofs_accepted_counter_incremented_on_success(self):
        sel = _make_selector()
        proof = _issue_and_solve(sel, "1.2.3.4", active_connections=1)
        ok, _ = sel.verify_challenge(proof, "1.2.3.4")
        assert ok is True
        snap = sel.get_metrics_snapshot()
        assert snap["proofs_accepted_total"] == 1
        assert snap["proofs_received_total"] == 1

    # --- Reject counters ---

    def test_reject_proof_too_large(self):
        sel = _make_selector()
        big = b"x" * (DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES + 1)
        sel.verify_challenge(big, "1.2.3.4")
        snap = sel.get_metrics_snapshot()
        assert snap["reject_proof_too_large_total"] == 1
        assert snap["proofs_received_total"] == 1

    def test_reject_bad_format_wrong_parts(self):
        sel = _make_selector()
        sel.verify_challenge(b"only_one_part", "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_bad_format_total"] == 1

    def test_reject_bad_format_non_ascii(self):
        sel = _make_selector()
        sel.verify_challenge(b"\xff,\xff,\xff", "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_bad_format_total"] == 1

    def test_reject_bad_token_b64_length(self):
        sel = _make_selector()
        sel.verify_challenge(b"short_token,1,1", "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_bad_token_b64_length_total"] == 1

    def test_reject_bad_base64(self):
        sel = _make_selector()
        bad_b64 = "!" * TOKEN_V1_B64URL_LENGTH
        sel.verify_challenge((bad_b64 + ",1,1").encode("ascii"), "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_bad_base64_total"] == 1

    def test_reject_bad_token_length(self):
        sel = _make_selector()
        _, challenge = sel.issue_challenge("1.2.3.4", 1)
        token_b64 = challenge.decode("ascii").split(",")[0]
        with patch(
            "src.vdf_selector.stateless_vdf_selector.base64url_decode_nopad",
            return_value=b"\x00" * (TOKEN_V1_SIZE - 1),
        ):
            sel.verify_challenge((token_b64 + ",1,1").encode("ascii"), "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_bad_token_length_total"] == 1

    def test_reject_bad_token_version(self):
        sel = _make_selector()
        _, challenge = sel.issue_challenge("1.2.3.4", 1)
        token_b64 = challenge.decode("ascii").split(",")[0]
        token_bytes = base64url_decode_nopad(token_b64)
        bad_version = bytes([0xFF]) + token_bytes[1:]
        with patch(
            "src.vdf_selector.stateless_vdf_selector.base64url_decode_nopad",
            return_value=bad_version,
        ):
            sel.verify_challenge((token_b64 + ",1,1").encode("ascii"), "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_bad_token_version_total"] == 1

    def test_reject_stale_epoch(self):
        current_time = [1000.0]
        sel = _make_selector(time_fn=lambda: current_time[0])
        _, challenge = sel.issue_challenge("1.2.3.4", 1)
        proof = _proof_from_challenge(challenge, "1", "1")
        current_time[0] = 1000.0 + DEFAULT_EPOCH_DURATION_SECONDS * (DEFAULT_ACCEPTED_EPOCH_COUNT + 1)
        sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_stale_epoch_total"] == 1

    def test_reject_future_epoch(self):
        # Start late enough that stepping back ten epochs keeps the clock, and
        # therefore the current epoch, non-negative (the replay cache rejects a
        # negative epoch before the token can be classified).
        start = DEFAULT_EPOCH_DURATION_SECONDS * 20.0
        current_time = [start]
        sel = _make_selector(time_fn=lambda: current_time[0])
        _, challenge = sel.issue_challenge("1.2.3.4", 1)
        proof = _proof_from_challenge(challenge, "1", "1")
        current_time[0] = start - DEFAULT_EPOCH_DURATION_SECONDS * 10
        sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_future_epoch_total"] == 1

    def test_reject_bad_hmac(self):
        sel = _make_selector()
        _, challenge = sel.issue_challenge("1.2.3.4", 1)
        token_b64 = challenge.decode("ascii").split(",")[0]
        token_bytes = base64url_decode_nopad(token_b64)
        corrupted = token_bytes[:-1] + bytes([(token_bytes[-1] ^ 0xFF)])
        corrupted_b64 = base64url_encode_nopad(corrupted)
        sel.verify_challenge((corrupted_b64 + ",1,1").encode("ascii"), "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_bad_hmac_total"] == 1

    def test_reject_wrong_policy(self):
        sel = _make_selector(policy_version=1)
        sel2 = _make_selector(policy_version=2)
        _, challenge = sel2.issue_challenge("1.2.3.4", 1)
        proof = _proof_from_challenge(challenge, "1", "1")
        sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_wrong_policy_total"] == 1

    def test_reject_wrong_params_id(self):
        sel = _make_selector(parameter_version=1)
        sel2 = _make_selector(parameter_version=2)
        _, challenge = sel2.issue_challenge("1.2.3.4", 1)
        proof = _proof_from_challenge(challenge, "1", "1")
        sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_wrong_params_id_total"] == 1

    def test_reject_bad_difficulty(self):
        sel = _make_selector(min_difficulty_t=100, max_difficulty_t=1000)
        sel_wide = _make_selector(min_difficulty_t=1, max_difficulty_t=10_000_000)
        _, challenge = sel_wide.issue_challenge("1.2.3.4", 100)
        proof = _proof_from_challenge(challenge, "1", "1")
        sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_bad_difficulty_total"] == 1

    def test_reject_wrong_scope(self):
        sel = _make_selector(scope_id="scope_a")
        sel2 = _make_selector(scope_id="scope_b")
        _, challenge = sel2.issue_challenge("1.2.3.4", 1)
        proof = _proof_from_challenge(challenge, "1", "1")
        sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_wrong_scope_total"] == 1

    def test_reject_wrong_binding(self):
        sel = _make_selector()
        _, challenge = sel.issue_challenge("1.2.3.4", 1)
        proof = _proof_from_challenge(challenge, "1", "1")
        sel.verify_challenge(proof, "9.9.9.9")
        assert sel.get_metrics_snapshot()["reject_wrong_binding_total"] == 1

    def test_reject_replay(self):
        sel = _make_selector()
        proof = _issue_and_solve(sel, "1.2.3.4", active_connections=1)
        ok1, _ = sel.verify_challenge(proof, "1.2.3.4")
        assert ok1 is True
        ok2, _ = sel.verify_challenge(proof, "1.2.3.4")
        assert ok2 is False
        assert sel.get_metrics_snapshot()["reject_replay_total"] == 1

    def test_reject_cache_full(self):
        mock_cache = _make_mock_replay_cache()
        mock_cache.has_capacity.return_value = False
        sel = _make_selector(replay_cache=mock_cache)
        proof = _issue_and_build_proof(sel, "1.2.3.4", active_connections=1)
        sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_cache_full_total"] == 1

    def test_reject_bad_y_pi_format_empty_y(self):
        sel = _make_selector()
        proof = _issue_and_build_proof(sel, "1.2.3.4", active_connections=1, y="", pi="1")
        sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_bad_y_pi_format_total"] == 1

    def test_reject_bad_y_pi_format_non_digit(self):
        sel = _make_selector()
        proof = _issue_and_build_proof(sel, "1.2.3.4", active_connections=1, y="abc", pi="1")
        sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_bad_y_pi_format_total"] == 1

    def test_reject_bad_y_pi_format_empty_pi(self):
        sel = _make_selector()
        proof = _issue_and_build_proof(sel, "1.2.3.4", active_connections=1, y="1", pi="")
        sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_bad_y_pi_format_total"] == 1

    def test_reject_y_pi_out_of_range(self):
        sel = _make_selector()
        proof = _issue_and_build_proof(sel, "1.2.3.4", active_connections=1,
                                       y=str(_TEST_N), pi="1")
        sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_y_pi_out_of_range_total"] == 1

    def test_reject_invalid_vdf(self):
        sel = _make_selector()
        proof = _issue_and_build_proof(sel, "1.2.3.4", active_connections=1, y="1", pi="1")
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ):
            sel.verify_challenge(proof, "1.2.3.4")
        assert sel.get_metrics_snapshot()["reject_invalid_vdf_total"] == 1

    def test_reject_mark_consumed_failed(self):
        mock_cache = _make_mock_replay_cache()
        mock_cache.mark_consumed.return_value = False
        sel = _make_selector(replay_cache=mock_cache)
        proof = _issue_and_solve(sel, "1.2.3.4", active_connections=1)
        ok, _ = sel.verify_challenge(proof, "1.2.3.4")
        assert ok is False
        assert sel.get_metrics_snapshot()["reject_mark_consumed_failed_total"] == 1

    # --- Exactly-one reject counter ---

    def test_each_rejection_path_increments_exactly_one_reject_counter(self):
        reject_keys = [k for k in _make_selector().get_metrics_snapshot()
                       if k.startswith("reject_")]

        def _assert_one_reject(sel):
            snap = sel.get_metrics_snapshot()
            nonzero = [k for k in reject_keys if snap[k] != 0]
            assert len(nonzero) == 1, f"Expected exactly 1 reject counter, got: {nonzero}"
            assert snap[nonzero[0]] == 1

        # proof too large
        sel = _make_selector()
        sel.verify_challenge(b"x" * (DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES + 1), "1.2.3.4")
        _assert_one_reject(sel)

        # bad format
        sel = _make_selector()
        sel.verify_challenge(b"no_commas", "1.2.3.4")
        _assert_one_reject(sel)

        # bad b64 length
        sel = _make_selector()
        sel.verify_challenge(b"short,1,1", "1.2.3.4")
        _assert_one_reject(sel)

        # bad base64
        sel = _make_selector()
        sel.verify_challenge(("!" * TOKEN_V1_B64URL_LENGTH + ",1,1").encode(), "1.2.3.4")
        _assert_one_reject(sel)

        # invalid VDF (mock verifier to return False)
        sel = _make_selector()
        proof = _issue_and_build_proof(sel, "1.2.3.4", active_connections=1, y="1", pi="1")
        with patch(
            "src.vdf_selector.stateless_vdf_selector.verify_wesolowski_proof",
            return_value=False,
        ):
            sel.verify_challenge(proof, "1.2.3.4")
        _assert_one_reject(sel)

    # --- Snapshot safety ---

    def test_metrics_snapshot_does_not_expose_secrets(self):
        sel = _make_selector()
        sel.issue_challenge("1.2.3.4", 1)
        proof = _issue_and_solve(sel, "1.2.3.4", active_connections=1)
        sel.verify_challenge(proof, "1.2.3.4")
        snap = sel.get_metrics_snapshot()
        for key, value in snap.items():
            assert isinstance(value, (int, float)), (
                f"Metric {key!r} has non-numeric value type {type(value).__name__}"
            )

    def test_metrics_snapshot_includes_replay_cache_entries(self):
        sel = _make_selector()
        proof = _issue_and_solve(sel, "1.2.3.4", active_connections=1)
        sel.verify_challenge(proof, "1.2.3.4")
        snap = sel.get_metrics_snapshot()
        assert "replay_cache_entries" in snap
        assert "replay_cache_epoch_count" in snap
        assert snap["replay_cache_entries"] == 1
        assert snap["replay_cache_epoch_count"] >= 1

    # --- Thread safety ---

    def test_metrics_updates_are_thread_safe(self):
        import threading
        sel = _make_selector()
        n_threads = 20
        barrier = threading.Barrier(n_threads)

        def worker():
            barrier.wait()
            sel.verify_challenge(b"junk", "1.2.3.4")

        threads = [threading.Thread(target=worker) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert sel.get_metrics_snapshot()["proofs_received_total"] == n_threads

    # --- Timing metrics ---

    def test_vdf_verify_duration_recorded(self):
        sel = _make_selector()
        proof = _issue_and_solve(sel, "1.2.3.4", active_connections=1)
        sel.verify_challenge(proof, "1.2.3.4")
        snap = sel.get_metrics_snapshot()
        assert snap["vdf_verify_count"] == 1
        assert snap["vdf_verify_sum_ms"] >= 0

    def test_cheap_reject_duration_recorded(self):
        sel = _make_selector()
        sel.verify_challenge(b"junk", "1.2.3.4")
        snap = sel.get_metrics_snapshot()
        assert snap["cheap_reject_count"] == 1
        assert snap["cheap_reject_sum_ms"] >= 0
