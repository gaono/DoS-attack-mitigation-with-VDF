"""PoW token v1: the shared authenticated stateless token envelope.

Layout (big-endian; header struct ``">4sBBQI16s16s16sQ16sH"``, 92 bytes):

    magic(4) version(1) backend_id(1) ts_bucket(8) policy_version(4)
    scope_hash(16) client_binding(16) challenge_id(16) work_param(8)
    calibration_digest(16) payload_len(2) | challenge_payload(L) | tag(32)

``tag = HMAC-SHA256(k_epoch, POW_TOKEN_HMAC_DOMAIN || token[0:92+L])``.

The parser validates structure only: it rejects the reserved ``backend_id``
value ``0`` and holds no table of known backend IDs; the selector compares
``backend_id`` with the selected backend's ``wire_id``.
"""

import hashlib
import hmac
import struct
from dataclasses import dataclass

from src.vdf_selector.constants import (
    CLIENT_BINDING_SIZE,
    EPOCH_KEY_SIZE,
    SCOPE_HASH_SIZE,
    UINT32_MAX,
    UINT64_MAX,
)

POW_TOKEN_MAGIC = b"POWT"
POW_TOKEN_VERSION = 1
POW_TOKEN_HMAC_DOMAIN = b"POW-TOKEN/v1"

HEADER_STRUCT = struct.Struct(">4sBBQI16s16s16sQ16sH")
HEADER_SIZE = 92
TAG_SIZE = 32
MAX_PAYLOAD_BYTES = 256
MIN_TOKEN_BYTES = 124
MAX_TOKEN_BYTES = 380
MIN_TOKEN_B64_LEN = 166
MAX_TOKEN_B64_LEN = 507

CHALLENGE_ID_SIZE = 16
CALIBRATION_DIGEST_SIZE = 16

assert HEADER_STRUCT.size == HEADER_SIZE
assert HEADER_SIZE + TAG_SIZE == MIN_TOKEN_BYTES
assert HEADER_SIZE + MAX_PAYLOAD_BYTES + TAG_SIZE == MAX_TOKEN_BYTES
assert (MIN_TOKEN_BYTES * 4 + 2) // 3 == MIN_TOKEN_B64_LEN
assert (MAX_TOKEN_BYTES * 4 + 2) // 3 == MAX_TOKEN_B64_LEN


class TokenError(ValueError):
    """Structural or authentication failure of a PoW token."""


@dataclass(frozen=True)
class PoWToken:
    """Parsed PoW token.

    ``authenticated`` is ``False`` for values returned by ``parse_unverified``:
    do not trust any field of an unauthenticated token for a
    security-relevant decision. ``parse_unverified`` exists only for cheap
    pre-filtering (reading ``ts_bucket`` for key selection) and for the
    client's structural read of ``work_param`` / ``challenge_id`` /
    ``backend_id`` / ``calibration_digest``.
    """

    version: int
    backend_id: int
    ts_bucket: int
    policy_version: int
    scope_hash: bytes
    client_binding: bytes
    challenge_id: bytes
    work_param: int
    calibration_digest: bytes
    challenge_payload: bytes
    tag: bytes
    authenticated: bool


def _check_uint(value, max_val, name):
    if isinstance(value, bool) or not isinstance(value, int):
        raise TokenError(f"{name} must be an int")
    if value < 0 or value > max_val:
        raise TokenError(f"{name} must be in [0, {max_val}]")


def _check_bytes_len(value, expected_len, name):
    if not isinstance(value, bytes) or len(value) != expected_len:
        raise TokenError(f"{name} must be exactly {expected_len} bytes")


def build_token(backend_id: int, ts_bucket: int, policy_version: int,
                scope_hash: bytes, client_binding: bytes, challenge_id: bytes,
                work_param: int, calibration_digest: bytes,
                challenge_payload: bytes, epoch_key: bytes) -> bytes:
    _check_uint(backend_id, 255, "backend_id")
    if backend_id == 0:
        raise TokenError("backend_id 0 is reserved")
    _check_uint(ts_bucket, UINT64_MAX, "ts_bucket")
    _check_uint(policy_version, UINT32_MAX, "policy_version")
    _check_bytes_len(scope_hash, SCOPE_HASH_SIZE, "scope_hash")
    _check_bytes_len(client_binding, CLIENT_BINDING_SIZE, "client_binding")
    _check_bytes_len(challenge_id, CHALLENGE_ID_SIZE, "challenge_id")
    _check_uint(work_param, UINT64_MAX, "work_param")
    _check_bytes_len(calibration_digest, CALIBRATION_DIGEST_SIZE, "calibration_digest")
    if not isinstance(challenge_payload, bytes):
        raise TokenError("challenge_payload must be bytes")
    if len(challenge_payload) > MAX_PAYLOAD_BYTES:
        raise TokenError(f"challenge_payload exceeds {MAX_PAYLOAD_BYTES} bytes")
    _check_bytes_len(epoch_key, EPOCH_KEY_SIZE, "epoch_key")

    header = HEADER_STRUCT.pack(
        POW_TOKEN_MAGIC, POW_TOKEN_VERSION, backend_id, ts_bucket, policy_version,
        scope_hash, client_binding, challenge_id, work_param, calibration_digest,
        len(challenge_payload),
    )
    body = header + challenge_payload
    tag = hmac.new(epoch_key, POW_TOKEN_HMAC_DOMAIN + body, hashlib.sha256).digest()
    token = body + tag
    assert MIN_TOKEN_BYTES <= len(token) <= MAX_TOKEN_BYTES
    return token


def _parse_structure(token_bytes: bytes):
    if not isinstance(token_bytes, bytes):
        raise TokenError("token must be bytes")
    if not (MIN_TOKEN_BYTES <= len(token_bytes) <= MAX_TOKEN_BYTES):
        raise TokenError(
            f"token length must be in [{MIN_TOKEN_BYTES}, {MAX_TOKEN_BYTES}], got {len(token_bytes)}"
        )
    if token_bytes[:4] != POW_TOKEN_MAGIC:
        raise TokenError("bad token magic")
    if token_bytes[4] != POW_TOKEN_VERSION:
        raise TokenError(f"unsupported token version {token_bytes[4]}")
    fields = HEADER_STRUCT.unpack(token_bytes[:HEADER_SIZE])
    backend_id = fields[2]
    if backend_id == 0:
        raise TokenError("backend_id 0 is reserved")
    payload_len = fields[10]
    if payload_len > MAX_PAYLOAD_BYTES:
        raise TokenError(f"payload_len {payload_len} exceeds {MAX_PAYLOAD_BYTES}")
    if HEADER_SIZE + payload_len + TAG_SIZE != len(token_bytes):
        raise TokenError("payload_len inconsistent with token length")
    body = token_bytes[:HEADER_SIZE + payload_len]
    payload = token_bytes[HEADER_SIZE:HEADER_SIZE + payload_len]
    tag = token_bytes[HEADER_SIZE + payload_len:]
    return fields, body, payload, tag


def _make(fields, payload, tag, authenticated):
    return PoWToken(
        version=fields[1],
        backend_id=fields[2],
        ts_bucket=fields[3],
        policy_version=fields[4],
        scope_hash=fields[5],
        client_binding=fields[6],
        challenge_id=fields[7],
        work_param=fields[8],
        calibration_digest=fields[9],
        challenge_payload=payload,
        tag=tag,
        authenticated=authenticated,
    )


def parse_unverified(token_bytes: bytes) -> PoWToken:
    """Parse token fields without HMAC verification.

    WARNING: the returned ``PoWToken`` is NOT authenticated (``authenticated``
    is ``False``). Do not trust any field for a security-relevant decision.
    """
    fields, _body, payload, tag = _parse_structure(token_bytes)
    return _make(fields, payload, tag, False)


def verify_and_parse(token_bytes: bytes, epoch_key: bytes) -> PoWToken:
    fields, body, payload, tag = _parse_structure(token_bytes)
    _check_bytes_len(epoch_key, EPOCH_KEY_SIZE, "epoch_key")
    expected = hmac.new(epoch_key, POW_TOKEN_HMAC_DOMAIN + body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise TokenError("HMAC verification failed")
    return _make(fields, payload, tag, True)
