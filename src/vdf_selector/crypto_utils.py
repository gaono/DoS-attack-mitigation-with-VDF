"""Cryptographic utility functions for the stateless VDF-Selector protocol."""

import base64
import binascii
import hashlib
import hmac
import ipaddress
import math

from src.vdf_selector.constants import (
    BASE64URL_NOPAD_ALPHABET,
    CLIENT_BINDING_SIZE,
    DEFAULT_PARAMETER_VERSION,
    EPOCH_KEY_SIZE,
    MASTER_KEY_SIZE,
    FULL_IP_BINDING_DOMAIN,
    HKDF_INFO_PREFIX,
    HKDF_SALT,
    IPV4_PREFIX_BINDING_DOMAIN,
    IPV4_PREFIX_BYTES,
    IPV4_PREFIX_SUFFIX,
    IPV6_PREFIX_BINDING_DOMAIN,
    IPV6_PREFIX_BYTES,
    IPV6_PREFIX_SUFFIX,
    NONCE_ID_SIZE,
    PARAMS_ID_DOMAIN,
    PARAMS_ID_SIZE,
    POLICY_VERSION_SIZE,
    SCOPE_DOMAIN,
    SCOPE_HASH_SIZE,
    TS_BUCKET_SIZE,
    UINT32_BITS,
    UINT64_BITS,
    VDF_ALGORITHM_ID,
    VDF_CHALLENGE_DOMAIN,
)


# ---------------------------------------------------------------------------
# Internal validation helpers
# ---------------------------------------------------------------------------

def _require_uint(value: object, bits: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    max_val = (1 << bits) - 1
    if value < 0 or value > max_val:
        raise ValueError(
            f"{name} must be in range [0, {max_val}], got {value}"
        )


def _require_bytes_len(value: object, expected_len: int, name: str) -> None:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes, got {type(value).__name__}")
    if len(value) != expected_len:
        raise ValueError(
            f"{name} must be exactly {expected_len} bytes, got {len(value)}"
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def derive_epoch_key(master_key: bytes, ts_bucket: int) -> bytes:
    """Derive a per-epoch key using HKDF-SHA256 (one output block).

    PRK  = HMAC-SHA256(salt, master_key)          -- HKDF-Extract
    info = HKDF_INFO_PREFIX || ts_bucket (8 big)
    T1   = HMAC-SHA256(PRK, info || 0x01)         -- HKDF-Expand
    K_epoch = T1[:32]
    """
    _require_bytes_len(master_key, MASTER_KEY_SIZE, "master_key")
    _require_uint(ts_bucket, UINT64_BITS, "ts_bucket")

    # One-block HKDF-SHA256: SHA-256 output is exactly 32 bytes, so a
    # single Expand block (T1) suffices for a 32-byte epoch key.
    prk = hmac.new(HKDF_SALT, master_key, hashlib.sha256).digest()
    info = HKDF_INFO_PREFIX + ts_bucket.to_bytes(TS_BUCKET_SIZE, "big")
    t1 = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    return t1[:EPOCH_KEY_SIZE]


def compute_params_id(
    n: int,
    algorithm_id: bytes = VDF_ALGORITHM_ID,
    parameter_version: int = DEFAULT_PARAMETER_VERSION,
) -> bytes:
    """Compute a 16-byte params_id binding the token to a VDF parameter set."""
    if isinstance(n, bool) or not isinstance(n, int):
        raise TypeError(f"n must be an int, got {type(n).__name__}")
    if n <= 0:
        raise ValueError(f"n must be a positive integer, got {n}")
    if not isinstance(algorithm_id, bytes):
        raise TypeError(
            f"algorithm_id must be bytes, got {type(algorithm_id).__name__}"
        )
    if len(algorithm_id) == 0:
        raise ValueError("algorithm_id must not be empty")
    _require_uint(parameter_version, UINT32_BITS, "parameter_version")

    n_bytes = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pv_bytes = parameter_version.to_bytes(POLICY_VERSION_SIZE, "big")
    digest = hashlib.sha256(
        PARAMS_ID_DOMAIN + n_bytes + algorithm_id + pv_bytes
    ).digest()
    return digest[:PARAMS_ID_SIZE]


def compute_scope_hash(scope_id: str) -> bytes:
    """Compute a 16-byte scope hash with VDF-SCOPE/v1 domain separation."""
    if not isinstance(scope_id, str):
        raise TypeError(
            f"scope_id must be str, got {type(scope_id).__name__}"
        )
    if len(scope_id) == 0:
        raise ValueError("scope_id must not be empty")

    return hashlib.sha256(
        SCOPE_DOMAIN + scope_id.encode("utf-8")
    ).digest()[:SCOPE_HASH_SIZE]


def compute_client_binding(
    client_ip: str, strategy: str = "ip-prefix"
) -> bytes:
    """Compute a 16-byte client binding from the client IP and strategy."""
    if strategy == "none":
        return b"\x00" * CLIENT_BINDING_SIZE

    if strategy not in ("full-ip", "ip-prefix"):
        raise ValueError(f"Unknown client binding strategy: {strategy!r}")

    ip = ipaddress.ip_address(client_ip)

    if strategy == "full-ip":
        return hashlib.sha256(
            FULL_IP_BINDING_DOMAIN + ip.packed
        ).digest()[:CLIENT_BINDING_SIZE]

    # strategy == "ip-prefix"
    if isinstance(ip, ipaddress.IPv4Address):
        prefix_bytes = ip.packed[:IPV4_PREFIX_BYTES]  # /24 prefix
        return hashlib.sha256(
            IPV4_PREFIX_BINDING_DOMAIN + prefix_bytes + IPV4_PREFIX_SUFFIX
        ).digest()[:CLIENT_BINDING_SIZE]
    else:
        prefix_bytes = ip.packed[:IPV6_PREFIX_BYTES]  # /56 prefix
        return hashlib.sha256(
            IPV6_PREFIX_BINDING_DOMAIN + prefix_bytes + IPV6_PREFIX_SUFFIX
        ).digest()[:CLIENT_BINDING_SIZE]


_MAX_X_DERIVATION_ATTEMPTS = 257  # attempt 0 + 256 retries


def derive_vdf_input_x(
    ts_bucket: int,
    nonce_id: bytes,
    client_binding: bytes,
    scope_hash: bytes,
    params_id: bytes,
    policy_version: int,
    n: int,
) -> int:
    """Deterministic hash-to-Z_N* mapping for the VDF input x.

    Maps token fields into Z_N* using SHAKE-256.  Attempt 0
    hashes the base input as-is; retry attempts 1..256 append a 4-byte
    big-endian counter.  Failure after all retries raises ValueError, which
    is expected to be negligible for valid RSA-style moduli.
    """
    _require_uint(ts_bucket, UINT64_BITS, "ts_bucket")
    _require_bytes_len(nonce_id, NONCE_ID_SIZE, "nonce_id")
    _require_bytes_len(client_binding, CLIENT_BINDING_SIZE, "client_binding")
    _require_bytes_len(scope_hash, SCOPE_HASH_SIZE, "scope_hash")
    _require_bytes_len(params_id, PARAMS_ID_SIZE, "params_id")
    _require_uint(policy_version, UINT32_BITS, "policy_version")

    if isinstance(n, bool) or not isinstance(n, int):
        raise TypeError(f"n must be an int, got {type(n).__name__}")
    if n <= 3:
        raise ValueError(f"n must be > 3, got {n}")

    base_input = (
        VDF_CHALLENGE_DOMAIN
        + ts_bucket.to_bytes(TS_BUCKET_SIZE, "big")
        + nonce_id
        + client_binding
        + scope_hash
        + params_id
        + policy_version.to_bytes(POLICY_VERSION_SIZE, "big")
    )

    n_len = (n.bit_length() + 7) // 8

    for attempt in range(_MAX_X_DERIVATION_ATTEMPTS):
        if attempt == 0:
            input_bytes = base_input
        else:
            input_bytes = base_input + attempt.to_bytes(4, "big")

        expanded = hashlib.shake_256(input_bytes).digest(n_len + 16)
        expanded_integer = int.from_bytes(expanded, "big")
        candidate = 2 + (expanded_integer % (n - 2))

        # Do not log gcd(candidate, n): a non-trivial gcd could reveal a factor of n.
        if math.gcd(candidate, n) == 1:
            return candidate

    raise ValueError(
        f"Failed to derive valid x after {_MAX_X_DERIVATION_ATTEMPTS} attempts"
    )


def base64url_encode_nopad(data: bytes) -> str:
    """Strict base64url encoding without padding."""
    if not isinstance(data, bytes):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_B64URL_VALID_CHARS = frozenset(BASE64URL_NOPAD_ALPHABET)


def base64url_decode_nopad(s: str) -> bytes:
    """Strict base64url decoding without padding.

    Rejects =, +, /, whitespace, and any character outside the RFC 4648
    base64url alphabet.
    """
    if not isinstance(s, str):
        raise TypeError(f"input must be str, got {type(s).__name__}")
    # Stage 1: enforce canonical base64url-no-padding policy (reject =, +, /,
    # whitespace, and any character outside the strict alphabet).
    if not all(c in _B64URL_VALID_CHARS for c in s):
        raise ValueError("Input contains invalid base64url characters")
    # Stage 2: reject structurally malformed encodings (e.g. length % 4 == 1).
    padded = s + "=" * (-len(s) % 4)
    try:
        return base64.b64decode(padded, altchars=b"-_", validate=True)
    except binascii.Error as e:
        raise ValueError(f"Malformed base64url encoding: {e}") from e
