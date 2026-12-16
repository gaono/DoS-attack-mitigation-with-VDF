"""Phase 0 tests: verify Token v1 layout, domain constants, and runtime defaults."""

import pytest

from src.vdf_selector.constants import (
    TOKEN_VERSION,
    TOKEN_V1_SIZE,
    TOKEN_V1_PAYLOAD_SIZE,
    TOKEN_V1_TAG_OFFSET,
    TOKEN_V1_TAG_SIZE,
    TOKEN_V1_B64URL_LENGTH,
    VERSION_OFFSET,
    VERSION_SIZE,
    TS_BUCKET_OFFSET,
    TS_BUCKET_SIZE,
    NONCE_ID_OFFSET,
    NONCE_ID_SIZE,
    CLIENT_BINDING_OFFSET,
    CLIENT_BINDING_SIZE,
    SCOPE_HASH_OFFSET,
    SCOPE_HASH_SIZE,
    PARAMS_ID_OFFSET,
    PARAMS_ID_SIZE,
    DIFFICULTY_T_OFFSET,
    DIFFICULTY_T_SIZE,
    POLICY_VERSION_OFFSET,
    POLICY_VERSION_SIZE,
    UINT32_BITS,
    UINT32_MAX,
    UINT64_BITS,
    UINT64_MAX,
    HKDF_SALT,
    HKDF_INFO_PREFIX,
    VDF_CHALLENGE_DOMAIN,
    PARAMS_ID_DOMAIN,
    SCOPE_DOMAIN,
    FULL_IP_BINDING_DOMAIN,
    IPV4_PREFIX_BINDING_DOMAIN,
    IPV4_PREFIX_BYTES,
    IPV6_PREFIX_BINDING_DOMAIN,
    IPV6_PREFIX_BYTES,
    IPV4_PREFIX_SUFFIX,
    IPV6_PREFIX_SUFFIX,
    VDF_ALGORITHM_ID,
    BASE64URL_NOPAD_ALPHABET,
    MASTER_KEY_SIZE,
    DEFAULT_ACCEPTED_EPOCH_COUNT,
)

from src.dos.constants import (
    SELECTOR_MODE_STATEFUL,
    SELECTOR_MODE_STATELESS,
    DEFAULT_SELECTOR_MODE,
    DEFAULT_SCOPE_ID,
    CLIENT_BINDING_STRATEGIES,
    DEFAULT_CLIENT_BINDING_STRATEGY,
    VDF_MASTER_KEY_ENV_VAR,
    DEFAULT_REPLAY_CACHE_MAX_ENTRIES_PER_EPOCH,
    DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES,
    DEFAULT_RECV_BUFFER_BYTES,
)

# Safety margin used by the symbolic proof-response bound below. Moved
# here from src/dos/constants.py in R16: production-dead, the margin is
# a parameter of this proof, not of the server.
PROOF_RESPONSE_SAFETY_MARGIN = 128

from tests.vdf_selector.stateless.constants import (
    TEST_MASTER_KEY,
    TEST_EPOCH_DURATION_SECONDS,
    TEST_ACCEPTED_EPOCH_COUNT,
    TEST_SCOPE_ID,
    TEST_POLICY_VERSION,
    TEST_PARAMETER_VERSION,
    TEST_CLIENT_BINDING_STRATEGY,
)


# ── Token v1 layout ──────────────────────────────────────────────────────────

class TestTokenV1Layout:
    def test_token_size(self):
        assert TOKEN_V1_SIZE == 117

    def test_payload_size(self):
        assert TOKEN_V1_PAYLOAD_SIZE == 85

    def test_tag_offset(self):
        assert TOKEN_V1_TAG_OFFSET == 85

    def test_tag_size(self):
        assert TOKEN_V1_TAG_SIZE == 32

    def test_tag_covers_remainder(self):
        assert TOKEN_V1_TAG_OFFSET + TOKEN_V1_TAG_SIZE == TOKEN_V1_SIZE

    def test_b64url_length(self):
        assert TOKEN_V1_B64URL_LENGTH == 156


# ── Contiguous field offsets ──────────────────────────────────────────────────

class TestFieldContiguity:
    def test_version_to_ts_bucket(self):
        assert VERSION_OFFSET + VERSION_SIZE == TS_BUCKET_OFFSET

    def test_ts_bucket_to_nonce_id(self):
        assert TS_BUCKET_OFFSET + TS_BUCKET_SIZE == NONCE_ID_OFFSET

    def test_nonce_id_to_client_binding(self):
        assert NONCE_ID_OFFSET + NONCE_ID_SIZE == CLIENT_BINDING_OFFSET

    def test_client_binding_to_scope_hash(self):
        assert CLIENT_BINDING_OFFSET + CLIENT_BINDING_SIZE == SCOPE_HASH_OFFSET

    def test_scope_hash_to_params_id(self):
        assert SCOPE_HASH_OFFSET + SCOPE_HASH_SIZE == PARAMS_ID_OFFSET

    def test_params_id_to_difficulty_t(self):
        assert PARAMS_ID_OFFSET + PARAMS_ID_SIZE == DIFFICULTY_T_OFFSET

    def test_difficulty_t_to_policy_version(self):
        assert DIFFICULTY_T_OFFSET + DIFFICULTY_T_SIZE == POLICY_VERSION_OFFSET

    def test_policy_version_to_tag(self):
        assert POLICY_VERSION_OFFSET + POLICY_VERSION_SIZE == TOKEN_V1_TAG_OFFSET

    def test_tag_to_end(self):
        assert TOKEN_V1_TAG_OFFSET + TOKEN_V1_TAG_SIZE == TOKEN_V1_SIZE


# ── HMAC coverage constants ──────────────────────────────────────────────────

class TestHmacCoverage:
    def test_payload_size_equals_tag_offset(self):
        assert TOKEN_V1_PAYLOAD_SIZE == TOKEN_V1_TAG_OFFSET

    # (TAG_OFFSET/TAG_SIZE alias-identity tests removed in R16 together
    # with the duplicated aliases themselves.)


# ── Domain constants are bytes ───────────────────────────────────────────────

class TestDomainConstantsAreBytes:
    @pytest.mark.parametrize("value", [
        HKDF_SALT,
        HKDF_INFO_PREFIX,
        VDF_CHALLENGE_DOMAIN,
        PARAMS_ID_DOMAIN,
        SCOPE_DOMAIN,
        FULL_IP_BINDING_DOMAIN,
        IPV4_PREFIX_BINDING_DOMAIN,
        IPV6_PREFIX_BINDING_DOMAIN,
        IPV4_PREFIX_SUFFIX,
        IPV6_PREFIX_SUFFIX,
        VDF_ALGORITHM_ID,
    ])
    def test_is_bytes(self, value):
        assert isinstance(value, bytes)


# ── Integer bounds ───────────────────────────────────────────────────────────

class TestIntegerBounds:
    def test_uint32_max(self):
        assert UINT32_MAX == 4_294_967_295

    def test_uint64_max(self):
        assert UINT64_MAX == 18_446_744_073_709_551_615


# ── Integer bit widths ──────────────────────────────────────────────────────

class TestIntegerBitWidths:
    def test_uint32_bits(self):
        assert UINT32_BITS == 32

    def test_uint64_bits(self):
        assert UINT64_BITS == 64

    def test_uint32_bits_matches_policy_version(self):
        assert UINT32_BITS == POLICY_VERSION_SIZE * 8

    def test_uint64_bits_matches_ts_bucket(self):
        assert UINT64_BITS == TS_BUCKET_SIZE * 8


# ── IP prefix byte counts ──────────────────────────────────────────────────

class TestIpPrefixBytes:
    def test_ipv4_prefix_bytes(self):
        assert IPV4_PREFIX_BYTES == 3

    def test_ipv6_prefix_bytes(self):
        assert IPV6_PREFIX_BYTES == 7


# ── Base64url alphabet ───────────────────────────────────────────────────────

class TestBase64UrlAlphabet:
    def test_no_padding(self):
        assert "=" not in BASE64URL_NOPAD_ALPHABET

    def test_no_plus(self):
        assert "+" not in BASE64URL_NOPAD_ALPHABET

    def test_no_slash(self):
        assert "/" not in BASE64URL_NOPAD_ALPHABET

    def test_has_dash(self):
        assert "-" in BASE64URL_NOPAD_ALPHABET

    def test_has_underscore(self):
        assert "_" in BASE64URL_NOPAD_ALPHABET


# ── Runtime defaults (src/dos/constants.py) ──────────────────────────────────

class TestRuntimeDefaults:
    def test_default_selector_mode_is_stateful(self):
        assert DEFAULT_SELECTOR_MODE == "stateful"

    def test_stateful_value(self):
        assert SELECTOR_MODE_STATEFUL == "stateful"

    def test_stateless_value(self):
        assert SELECTOR_MODE_STATELESS == "stateless"

    def test_default_scope_id(self):
        assert DEFAULT_SCOPE_ID == "default"

    def test_default_client_binding_strategy(self):
        assert DEFAULT_CLIENT_BINDING_STRATEGY == "ip-prefix"

    def test_ip_prefix_in_strategies(self):
        assert "ip-prefix" in CLIENT_BINDING_STRATEGIES

    def test_full_ip_in_strategies(self):
        assert "full-ip" in CLIENT_BINDING_STRATEGIES

    def test_none_in_strategies(self):
        assert "none" in CLIENT_BINDING_STRATEGIES

    def test_master_key_env_var(self):
        assert VDF_MASTER_KEY_ENV_VAR == "VDF_MASTER_KEY"

    def test_replay_cache_max_entries(self):
        assert DEFAULT_REPLAY_CACHE_MAX_ENTRIES_PER_EPOCH == 100_000

    def test_replay_cache_accepted_epoch_count(self):
        # canonical surviving constant (duplicate alias removed in R16)
        assert DEFAULT_ACCEPTED_EPOCH_COUNT == 3

    def test_proof_response_safety_margin(self):
        assert PROOF_RESPONSE_SAFETY_MARGIN == 128

    def test_max_proof_response_bytes(self):
        assert DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES >= 4096

    def test_recv_buffer_bytes(self):
        assert DEFAULT_RECV_BUFFER_BYTES >= 4096


# ── Test-only constants (tests/constants.py) ─────────────────────────────────

class TestTestConstants:
    def test_master_key_length(self):
        assert len(TEST_MASTER_KEY) == 32

    def test_master_key_value(self):
        assert TEST_MASTER_KEY == b"\x00" * 32

    def test_epoch_duration(self):
        assert TEST_EPOCH_DURATION_SECONDS == 5

    def test_accepted_epoch_count(self):
        assert TEST_ACCEPTED_EPOCH_COUNT == 3

    def test_scope_id(self):
        assert TEST_SCOPE_ID == "test-scope"

    def test_policy_version(self):
        assert TEST_POLICY_VERSION == 1

    def test_parameter_version(self):
        assert TEST_PARAMETER_VERSION == 1

    def test_client_binding_strategy(self):
        assert TEST_CLIENT_BINDING_STRATEGY == "ip-prefix"


# ── Symbolic bound tests ───────────────────────────────────────────────────

class TestSymbolicBounds:

    def test_master_key_size(self):
        assert MASTER_KEY_SIZE == 32

    def test_max_proof_response_bytes_symbolic_bound_small_modulus(self):
        N = 15
        min_safe = (
            TOKEN_V1_B64URL_LENGTH
            + 2
            + 2 * len(str(N - 1))
            + PROOF_RESPONSE_SAFETY_MARGIN
        )
        assert DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES >= min_safe

    def test_max_proof_response_bytes_symbolic_bound_rsa2048_scale(self):
        N = (1 << 2048) - 1
        min_safe = (
            TOKEN_V1_B64URL_LENGTH
            + 2
            + 2 * len(str(N - 1))
            + PROOF_RESPONSE_SAFETY_MARGIN
        )
        assert DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES >= min_safe
