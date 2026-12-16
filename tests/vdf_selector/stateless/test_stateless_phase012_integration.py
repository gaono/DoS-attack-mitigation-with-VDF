"""Phase 0/1/2 integration tests: constants + crypto_utils + stateless_token."""

import math

import pytest

from src.vdf_selector.constants import (
    MASTER_KEY_SIZE,
    NONCE_ID_SIZE,
    TOKEN_V1_B64URL_LENGTH,
    TOKEN_V1_SIZE,
    TOKEN_V1_TAG_SIZE,
    TOKEN_VERSION,
)
from src.vdf_selector.crypto_utils import (
    base64url_decode_nopad,
    base64url_encode_nopad,
    compute_client_binding,
    compute_params_id,
    compute_scope_hash,
    derive_epoch_key,
    derive_vdf_input_x,
)
from src.vdf_selector.stateless_token import TokenBuilder, TokenParser

# ---------------------------------------------------------------------------
# Deterministic test fixtures
# ---------------------------------------------------------------------------

_MASTER_KEY = b"\x01" * MASTER_KEY_SIZE
_TS_BUCKET = 12345
_NONCE_ID = b"\xaa" * NONCE_ID_SIZE
_N = 101 * 113
_DIFFICULTY_T = 100
_POLICY_VERSION = 1
_CLIENT_IP = "192.168.1.55"
_SCOPE_ID = "default"


def _build_verified_token_context():
    master_key = _MASTER_KEY
    ts_bucket = _TS_BUCKET
    epoch_key = derive_epoch_key(master_key, ts_bucket)
    params_id = compute_params_id(_N)
    scope_hash = compute_scope_hash(_SCOPE_ID)
    client_binding = compute_client_binding(_CLIENT_IP, "ip-prefix")

    token = TokenBuilder.build(
        ts_bucket=ts_bucket,
        nonce_id=_NONCE_ID,
        client_binding=client_binding,
        scope_hash=scope_hash,
        params_id=params_id,
        difficulty_t=_DIFFICULTY_T,
        policy_version=_POLICY_VERSION,
        epoch_key=epoch_key,
    )

    verified = TokenParser.verify_and_parse(token, epoch_key)

    return {
        "master_key": master_key,
        "ts_bucket": ts_bucket,
        "epoch_key": epoch_key,
        "params_id": params_id,
        "scope_hash": scope_hash,
        "client_binding": client_binding,
        "token": token,
        "verified": verified,
    }


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_full_token_crypto_roundtrip():
    epoch_key = derive_epoch_key(_MASTER_KEY, _TS_BUCKET)
    params_id = compute_params_id(_N)
    scope_hash = compute_scope_hash(_SCOPE_ID)
    client_binding = compute_client_binding(_CLIENT_IP, "ip-prefix")

    token = TokenBuilder.build(
        ts_bucket=_TS_BUCKET,
        nonce_id=_NONCE_ID,
        client_binding=client_binding,
        scope_hash=scope_hash,
        params_id=params_id,
        difficulty_t=_DIFFICULTY_T,
        policy_version=_POLICY_VERSION,
        epoch_key=epoch_key,
    )
    assert len(token) == TOKEN_V1_SIZE

    encoded = base64url_encode_nopad(token)
    assert len(encoded) == TOKEN_V1_B64URL_LENGTH
    assert "=" not in encoded

    decoded = base64url_decode_nopad(encoded)
    assert decoded == token

    verified = TokenParser.verify_and_parse(decoded, epoch_key)
    assert verified.version == TOKEN_VERSION
    assert verified.ts_bucket == _TS_BUCKET
    assert verified.nonce_id == _NONCE_ID
    assert verified.client_binding == client_binding
    assert verified.scope_hash == scope_hash
    assert verified.params_id == params_id
    assert verified.difficulty_t == _DIFFICULTY_T
    assert verified.policy_version == _POLICY_VERSION
    assert len(verified.tag) == TOKEN_V1_TAG_SIZE


def test_token_fields_feed_x_derivation():
    ctx = _build_verified_token_context()
    v = ctx["verified"]

    x1 = derive_vdf_input_x(
        v.ts_bucket, v.nonce_id, v.client_binding,
        v.scope_hash, v.params_id, v.policy_version, _N,
    )
    x2 = derive_vdf_input_x(
        v.ts_bucket, v.nonce_id, v.client_binding,
        v.scope_hash, v.params_id, v.policy_version, _N,
    )
    assert x1 == x2
    assert 1 < x1 < _N
    assert math.gcd(x1, _N) == 1


def test_wrong_epoch_key_rejects_token():
    epoch_key = derive_epoch_key(_MASTER_KEY, _TS_BUCKET)
    params_id = compute_params_id(_N)
    scope_hash = compute_scope_hash(_SCOPE_ID)
    client_binding = compute_client_binding(_CLIENT_IP, "ip-prefix")

    token = TokenBuilder.build(
        ts_bucket=_TS_BUCKET,
        nonce_id=_NONCE_ID,
        client_binding=client_binding,
        scope_hash=scope_hash,
        params_id=params_id,
        difficulty_t=_DIFFICULTY_T,
        policy_version=_POLICY_VERSION,
        epoch_key=epoch_key,
    )

    wrong_epoch_key = derive_epoch_key(_MASTER_KEY, _TS_BUCKET + 1)
    assert wrong_epoch_key != epoch_key

    with pytest.raises(ValueError):
        TokenParser.verify_and_parse(token, wrong_epoch_key)


def test_client_binding_and_scope_survive_token_roundtrip():
    ctx = _build_verified_token_context()
    assert ctx["verified"].client_binding == ctx["client_binding"]
    assert ctx["verified"].scope_hash == ctx["scope_hash"]


def test_params_id_survives_token_roundtrip():
    ctx = _build_verified_token_context()
    assert ctx["verified"].params_id == ctx["params_id"]


def test_tampered_decoded_token_rejected():
    ctx = _build_verified_token_context()
    encoded = base64url_encode_nopad(ctx["token"])
    decoded = base64url_decode_nopad(encoded)

    tampered = bytearray(decoded)
    tampered[10] ^= 0x01

    with pytest.raises(ValueError):
        TokenParser.verify_and_parse(bytes(tampered), ctx["epoch_key"])
