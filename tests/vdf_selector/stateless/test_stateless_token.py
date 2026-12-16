"""Phase 2 tests: Token v1 binary format, builder, and parser."""

import hashlib
import hmac

import pytest

from src.vdf_selector.constants import (
    CLIENT_BINDING_SIZE,
    EPOCH_KEY_SIZE,
    NONCE_ID_SIZE,
    PARAMS_ID_SIZE,
    SCOPE_HASH_SIZE,
    TOKEN_V1_B64URL_LENGTH,
    TOKEN_V1_PAYLOAD_SIZE,
    TOKEN_V1_SIZE,
    TOKEN_V1_TAG_OFFSET,
    TOKEN_V1_TAG_SIZE,
    TOKEN_VERSION,
    UINT32_MAX,
    UINT64_MAX,
)
from src.vdf_selector.crypto_utils import base64url_encode_nopad
from src.vdf_selector.stateless_token import (
    ChallengeToken,
    TokenBuilder,
    TokenParser,
)

# ---------------------------------------------------------------------------
# Deterministic test fixtures
# ---------------------------------------------------------------------------

_EPOCH_KEY = b"\x11" * EPOCH_KEY_SIZE
_NONCE_ID = b"\x22" * NONCE_ID_SIZE
_CLIENT_BINDING = b"\x33" * CLIENT_BINDING_SIZE
_SCOPE_HASH = b"\x44" * SCOPE_HASH_SIZE
_PARAMS_ID = b"\x55" * PARAMS_ID_SIZE
_TS_BUCKET = 1_000_000
_DIFFICULTY_T = 500_000
_POLICY_VERSION = 1


def _build_token() -> bytes:
    return TokenBuilder.build(
        ts_bucket=_TS_BUCKET,
        nonce_id=_NONCE_ID,
        client_binding=_CLIENT_BINDING,
        scope_hash=_SCOPE_HASH,
        params_id=_PARAMS_ID,
        difficulty_t=_DIFFICULTY_T,
        policy_version=_POLICY_VERSION,
        epoch_key=_EPOCH_KEY,
    )


# ── TokenBuilder ────────────────────────────────────────────────────────────


class TestTokenBuilder:
    def test_output_length_exactly_117(self):
        token = _build_token()
        assert len(token) == TOKEN_V1_SIZE

    def test_base64url_length_exactly_156(self):
        token = _build_token()
        encoded = base64url_encode_nopad(token)
        assert len(encoded) == TOKEN_V1_B64URL_LENGTH

    def test_rejects_invalid_nonce_id_length(self):
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, b"\x22" * (NONCE_ID_SIZE - 1), _CLIENT_BINDING,
                _SCOPE_HASH, _PARAMS_ID, _DIFFICULTY_T,
                _POLICY_VERSION, _EPOCH_KEY,
            )
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, b"\x22" * (NONCE_ID_SIZE + 1), _CLIENT_BINDING,
                _SCOPE_HASH, _PARAMS_ID, _DIFFICULTY_T,
                _POLICY_VERSION, _EPOCH_KEY,
            )

    def test_rejects_invalid_client_binding_length(self):
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, b"\x33" * (CLIENT_BINDING_SIZE - 1),
                _SCOPE_HASH, _PARAMS_ID, _DIFFICULTY_T,
                _POLICY_VERSION, _EPOCH_KEY,
            )
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, b"\x33" * (CLIENT_BINDING_SIZE + 1),
                _SCOPE_HASH, _PARAMS_ID, _DIFFICULTY_T,
                _POLICY_VERSION, _EPOCH_KEY,
            )

    def test_rejects_invalid_scope_hash_length(self):
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, _CLIENT_BINDING,
                b"\x44" * (SCOPE_HASH_SIZE - 1), _PARAMS_ID, _DIFFICULTY_T,
                _POLICY_VERSION, _EPOCH_KEY,
            )
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, _CLIENT_BINDING,
                b"\x44" * (SCOPE_HASH_SIZE + 1), _PARAMS_ID, _DIFFICULTY_T,
                _POLICY_VERSION, _EPOCH_KEY,
            )

    def test_rejects_invalid_params_id_length(self):
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, _CLIENT_BINDING,
                _SCOPE_HASH, b"\x55" * (PARAMS_ID_SIZE - 1), _DIFFICULTY_T,
                _POLICY_VERSION, _EPOCH_KEY,
            )
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, _CLIENT_BINDING,
                _SCOPE_HASH, b"\x55" * (PARAMS_ID_SIZE + 1), _DIFFICULTY_T,
                _POLICY_VERSION, _EPOCH_KEY,
            )

    def test_rejects_invalid_epoch_key_length(self):
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, _CLIENT_BINDING,
                _SCOPE_HASH, _PARAMS_ID, _DIFFICULTY_T,
                _POLICY_VERSION, b"\x11" * (EPOCH_KEY_SIZE - 1),
            )
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, _CLIENT_BINDING,
                _SCOPE_HASH, _PARAMS_ID, _DIFFICULTY_T,
                _POLICY_VERSION, b"\x11" * (EPOCH_KEY_SIZE + 1),
            )

    def test_rejects_ts_bucket_out_of_range(self):
        with pytest.raises(ValueError):
            TokenBuilder.build(
                -1, _NONCE_ID, _CLIENT_BINDING,
                _SCOPE_HASH, _PARAMS_ID, _DIFFICULTY_T,
                _POLICY_VERSION, _EPOCH_KEY,
            )
        with pytest.raises(ValueError):
            TokenBuilder.build(
                UINT64_MAX + 1, _NONCE_ID, _CLIENT_BINDING,
                _SCOPE_HASH, _PARAMS_ID, _DIFFICULTY_T,
                _POLICY_VERSION, _EPOCH_KEY,
            )

    def test_rejects_difficulty_t_out_of_range(self):
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, _CLIENT_BINDING,
                _SCOPE_HASH, _PARAMS_ID, -1,
                _POLICY_VERSION, _EPOCH_KEY,
            )
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, _CLIENT_BINDING,
                _SCOPE_HASH, _PARAMS_ID, UINT64_MAX + 1,
                _POLICY_VERSION, _EPOCH_KEY,
            )

    def test_rejects_policy_version_out_of_range(self):
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, _CLIENT_BINDING,
                _SCOPE_HASH, _PARAMS_ID, _DIFFICULTY_T,
                -1, _EPOCH_KEY,
            )
        with pytest.raises(ValueError):
            TokenBuilder.build(
                _TS_BUCKET, _NONCE_ID, _CLIENT_BINDING,
                _SCOPE_HASH, _PARAMS_ID, _DIFFICULTY_T,
                UINT32_MAX + 1, _EPOCH_KEY,
            )


# ── TokenParser ─────────────────────────────────────────────────────────────


class TestTokenParser:
    def test_build_parse_roundtrip(self):
        token = _build_token()
        ct = TokenParser.parse_unverified(token)
        assert ct.version == TOKEN_VERSION
        assert ct.ts_bucket == _TS_BUCKET
        assert ct.nonce_id == _NONCE_ID
        assert ct.client_binding == _CLIENT_BINDING
        assert ct.scope_hash == _SCOPE_HASH
        assert ct.params_id == _PARAMS_ID
        assert ct.difficulty_t == _DIFFICULTY_T
        assert ct.policy_version == _POLICY_VERSION
        assert ct.tag == token[TOKEN_V1_TAG_OFFSET:]

    def test_parse_unverified_no_key_needed(self):
        token = _build_token()
        ct = TokenParser.parse_unverified(token)
        assert isinstance(ct, ChallengeToken)

    def test_verify_and_parse_correct_key(self):
        token = _build_token()
        ct = TokenParser.verify_and_parse(token, _EPOCH_KEY)
        assert ct.version == TOKEN_VERSION
        assert ct.ts_bucket == _TS_BUCKET
        assert ct.nonce_id == _NONCE_ID
        assert ct.difficulty_t == _DIFFICULTY_T

    def test_verify_and_parse_wrong_key(self):
        token = _build_token()
        wrong_key = b"\xff" * EPOCH_KEY_SIZE
        with pytest.raises(ValueError, match="HMAC"):
            TokenParser.verify_and_parse(token, wrong_key)

    def test_tampered_payload_rejected(self):
        token = bytearray(_build_token())
        token[10] ^= 0x01
        with pytest.raises(ValueError, match="HMAC"):
            TokenParser.verify_and_parse(bytes(token), _EPOCH_KEY)

    def test_tampered_tag_rejected(self):
        token = bytearray(_build_token())
        token[TOKEN_V1_TAG_OFFSET] ^= 0x01
        with pytest.raises(ValueError, match="HMAC"):
            TokenParser.verify_and_parse(bytes(token), _EPOCH_KEY)

    def test_wrong_length_too_short(self):
        token = _build_token()[:TOKEN_V1_SIZE - 1]
        with pytest.raises(ValueError):
            TokenParser.parse_unverified(token)
        with pytest.raises(ValueError):
            TokenParser.verify_and_parse(token, _EPOCH_KEY)

    def test_wrong_length_too_long(self):
        token = _build_token() + b"\x00"
        with pytest.raises(ValueError):
            TokenParser.parse_unverified(token)
        with pytest.raises(ValueError):
            TokenParser.verify_and_parse(token, _EPOCH_KEY)

    def test_wrong_version_rejected(self):
        token = bytearray(_build_token())
        token[0] = 0xFF
        with pytest.raises(ValueError, match="version"):
            TokenParser.parse_unverified(bytes(token))
        with pytest.raises(ValueError, match="version"):
            TokenParser.verify_and_parse(bytes(token), _EPOCH_KEY)


# ── HMAC coverage ───────────────────────────────────────────────────────────


class TestTokenHMAC:
    def test_hmac_covers_payload_bytes(self):
        token = _build_token()
        payload = token[:TOKEN_V1_TAG_OFFSET]
        expected_tag = hmac.new(_EPOCH_KEY, payload, hashlib.sha256).digest()
        assert token[TOKEN_V1_TAG_OFFSET:] == expected_tag


# ── Offset / tag boundary ──────────────────────────────────────────────────


class TestTokenBoundary:
    def test_payload_tag_boundary_at_offset_85(self):
        token = _build_token()
        assert len(token[:TOKEN_V1_TAG_OFFSET]) == TOKEN_V1_PAYLOAD_SIZE
        assert len(token[TOKEN_V1_TAG_OFFSET:]) == TOKEN_V1_TAG_SIZE

    def test_version_byte_is_first(self):
        token = _build_token()
        assert token[0] == TOKEN_VERSION
