"""Token v1 binary packing, parsing, and HMAC-SHA256 tag verification."""

import hashlib
import hmac
import struct
from dataclasses import dataclass

from src.vdf_selector.constants import (
    CLIENT_BINDING_SIZE,
    EPOCH_KEY_SIZE,
    NONCE_ID_SIZE,
    PARAMS_ID_SIZE,
    SCOPE_HASH_SIZE,
    TOKEN_V1_PAYLOAD_SIZE,
    TOKEN_V1_SIZE,
    TOKEN_V1_TAG_OFFSET,
    TOKEN_V1_TAG_SIZE,
    TOKEN_VERSION,
    UINT32_MAX,
    UINT64_MAX,
)

_PAYLOAD_STRUCT = struct.Struct(">BQ16s16s16s16sQI")
assert _PAYLOAD_STRUCT.size == TOKEN_V1_PAYLOAD_SIZE
assert TOKEN_V1_TAG_OFFSET == TOKEN_V1_PAYLOAD_SIZE
assert TOKEN_V1_TAG_OFFSET + TOKEN_V1_TAG_SIZE == TOKEN_V1_SIZE


def _check_uint(value, max_val, name):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int")
    if value < 0 or value > max_val:
        raise ValueError(f"{name} must be in [0, {max_val}]")


def _check_bytes_len(value, expected_len, name):
    if not isinstance(value, bytes) or len(value) != expected_len:
        raise ValueError(f"{name} must be exactly {expected_len} bytes")


@dataclass(frozen=True)
class ChallengeToken:
    version: int
    ts_bucket: int
    nonce_id: bytes
    client_binding: bytes
    scope_hash: bytes
    params_id: bytes
    difficulty_t: int
    policy_version: int
    tag: bytes


class TokenBuilder:

    @staticmethod
    def build(
        ts_bucket: int,
        nonce_id: bytes,
        client_binding: bytes,
        scope_hash: bytes,
        params_id: bytes,
        difficulty_t: int,
        policy_version: int,
        epoch_key: bytes,
    ) -> bytes:
        _check_uint(ts_bucket, UINT64_MAX, "ts_bucket")
        _check_bytes_len(nonce_id, NONCE_ID_SIZE, "nonce_id")
        _check_bytes_len(client_binding, CLIENT_BINDING_SIZE, "client_binding")
        _check_bytes_len(scope_hash, SCOPE_HASH_SIZE, "scope_hash")
        _check_bytes_len(params_id, PARAMS_ID_SIZE, "params_id")
        _check_uint(difficulty_t, UINT64_MAX, "difficulty_t")
        _check_uint(policy_version, UINT32_MAX, "policy_version")
        _check_bytes_len(epoch_key, EPOCH_KEY_SIZE, "epoch_key")

        payload = _PAYLOAD_STRUCT.pack(
            TOKEN_VERSION,
            ts_bucket,
            nonce_id,
            client_binding,
            scope_hash,
            params_id,
            difficulty_t,
            policy_version,
        )

        tag = hmac.new(epoch_key, payload, hashlib.sha256).digest()
        token_bytes = payload + tag

        assert len(token_bytes) == TOKEN_V1_SIZE
        return token_bytes


class TokenParser:

    @staticmethod
    def parse_unverified(token_bytes: bytes) -> ChallengeToken:
        """Parse token fields without HMAC verification.

        WARNING: The returned ChallengeToken is NOT authenticated.  Do not
        trust any field for security-relevant decisions.  This method exists
        only for cheap pre-filtering (e.g. reading ts_bucket to select the
        correct epoch key before calling verify_and_parse).
        """
        if not isinstance(token_bytes, bytes) or len(token_bytes) != TOKEN_V1_SIZE:
            raise ValueError(f"token must be exactly {TOKEN_V1_SIZE} bytes")

        version = token_bytes[0]
        if version != TOKEN_VERSION:
            raise ValueError(f"unsupported token version {version}")

        fields = _PAYLOAD_STRUCT.unpack(token_bytes[:TOKEN_V1_PAYLOAD_SIZE])
        tag = token_bytes[TOKEN_V1_TAG_OFFSET:TOKEN_V1_TAG_OFFSET + TOKEN_V1_TAG_SIZE]

        return ChallengeToken(
            version=fields[0],
            ts_bucket=fields[1],
            nonce_id=fields[2],
            client_binding=fields[3],
            scope_hash=fields[4],
            params_id=fields[5],
            difficulty_t=fields[6],
            policy_version=fields[7],
            tag=tag,
        )

    @staticmethod
    def verify_and_parse(token_bytes: bytes, epoch_key: bytes) -> ChallengeToken:
        if not isinstance(token_bytes, bytes) or len(token_bytes) != TOKEN_V1_SIZE:
            raise ValueError(f"token must be exactly {TOKEN_V1_SIZE} bytes")

        version = token_bytes[0]
        if version != TOKEN_VERSION:
            raise ValueError(f"unsupported token version {version}")

        _check_bytes_len(epoch_key, EPOCH_KEY_SIZE, "epoch_key")

        payload = token_bytes[:TOKEN_V1_TAG_OFFSET]
        provided_tag = token_bytes[TOKEN_V1_TAG_OFFSET:TOKEN_V1_TAG_OFFSET + TOKEN_V1_TAG_SIZE]
        expected_tag = hmac.new(epoch_key, payload, hashlib.sha256).digest()

        if not hmac.compare_digest(provided_tag, expected_tag):
            raise ValueError("HMAC verification failed")

        fields = _PAYLOAD_STRUCT.unpack(payload)

        return ChallengeToken(
            version=fields[0],
            ts_bucket=fields[1],
            nonce_id=fields[2],
            client_binding=fields[3],
            scope_hash=fields[4],
            params_id=fields[5],
            difficulty_t=fields[6],
            policy_version=fields[7],
            tag=provided_tag,
        )
