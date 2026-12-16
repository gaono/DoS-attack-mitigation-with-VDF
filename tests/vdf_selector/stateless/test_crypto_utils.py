"""Phase 1 tests: cryptographic utility functions for stateless VDF-Selector."""

import hashlib
import hmac
import ipaddress
import math

import pytest

from src.vdf_selector.crypto_utils import (
    base64url_decode_nopad,
    base64url_encode_nopad,
    compute_client_binding,
    compute_params_id,
    compute_scope_hash,
    derive_epoch_key,
    derive_vdf_input_x,
)
from src.vdf_selector.constants import (
    CLIENT_BINDING_SIZE,
    DEFAULT_PARAMETER_VERSION,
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
    SCOPE_DOMAIN,
    SCOPE_HASH_SIZE,
    UINT32_MAX,
    UINT64_MAX,
    VDF_ALGORITHM_ID,
)
from tests.vdf_selector.stateless.constants import (
    TEST_MASTER_KEY,
    TEST_POLICY_VERSION,
    TEST_SCOPE_ID,
)


# ---------------------------------------------------------------------------
# Deterministic test fixtures
# ---------------------------------------------------------------------------

_NONCE_ID = b"\x01" * NONCE_ID_SIZE
_CLIENT_BINDING = b"\x02" * CLIENT_BINDING_SIZE
_SCOPE_HASH = b"\x03" * SCOPE_HASH_SIZE
_PARAMS_ID = b"\x04" * PARAMS_ID_SIZE
_TS_BUCKET = 1000

# Small composite for range/gcd/basic-functionality tests.
_N_COMPOSITE = 143  # 11 * 13

# Large composite for sensitivity tests where collisions under a small
# modulus would produce false negatives (assert a != b).
_N_SENSITIVITY = (2**127 - 1) * (2**61 - 1)

_N_PRIME = 17


# ── derive_epoch_key ─────────────────────────────────────────────────────────

class TestDeriveEpochKey:
    def test_determinism(self):
        a = derive_epoch_key(TEST_MASTER_KEY, 0)
        b = derive_epoch_key(TEST_MASTER_KEY, 0)
        assert a == b

    def test_epoch_separation(self):
        k0 = derive_epoch_key(TEST_MASTER_KEY, 0)
        k1 = derive_epoch_key(TEST_MASTER_KEY, 1)
        assert k0 != k1

    def test_byte_exact_formula(self):
        ts = 42
        prk = hmac.new(HKDF_SALT, TEST_MASTER_KEY, hashlib.sha256).digest()
        info = HKDF_INFO_PREFIX + ts.to_bytes(8, "big")
        t1 = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
        expected = t1[:32]
        assert derive_epoch_key(TEST_MASTER_KEY, ts) == expected

    def test_output_length(self):
        assert len(derive_epoch_key(TEST_MASTER_KEY, 0)) == 32

    def test_reject_short_master_key(self):
        with pytest.raises((TypeError, ValueError)):
            derive_epoch_key(b"\x00" * 16, 0)

    def test_reject_long_master_key(self):
        with pytest.raises((TypeError, ValueError)):
            derive_epoch_key(b"\x00" * 64, 0)

    def test_reject_non_bytes_master_key(self):
        with pytest.raises(TypeError):
            derive_epoch_key("not-bytes", 0)

    def test_reject_negative_ts_bucket(self):
        with pytest.raises(ValueError):
            derive_epoch_key(TEST_MASTER_KEY, -1)

    def test_reject_ts_bucket_overflow(self):
        with pytest.raises(ValueError):
            derive_epoch_key(TEST_MASTER_KEY, UINT64_MAX + 1)

    def test_ts_bucket_zero(self):
        result = derive_epoch_key(TEST_MASTER_KEY, 0)
        assert len(result) == 32

    def test_ts_bucket_max(self):
        result = derive_epoch_key(TEST_MASTER_KEY, UINT64_MAX)
        assert len(result) == 32


# ── compute_params_id ────────────────────────────────────────────────────────

class TestComputeParamsId:
    def test_determinism(self):
        a = compute_params_id(_N_COMPOSITE)
        b = compute_params_id(_N_COMPOSITE)
        assert a == b

    def test_output_length(self):
        assert len(compute_params_id(_N_COMPOSITE)) == 16

    def test_sensitive_to_n(self):
        a = compute_params_id(143)
        b = compute_params_id(221)
        assert a != b

    def test_sensitive_to_algorithm(self):
        a = compute_params_id(_N_COMPOSITE, algorithm_id=b"wesolowski-rsa-v1")
        b = compute_params_id(_N_COMPOSITE, algorithm_id=b"other-algorithm")
        assert a != b

    def test_sensitive_to_version(self):
        a = compute_params_id(_N_COMPOSITE, parameter_version=1)
        b = compute_params_id(_N_COMPOSITE, parameter_version=2)
        assert a != b

    def test_defaults_match_constants(self):
        explicit = compute_params_id(
            _N_COMPOSITE,
            algorithm_id=VDF_ALGORITHM_ID,
            parameter_version=DEFAULT_PARAMETER_VERSION,
        )
        default = compute_params_id(_N_COMPOSITE)
        assert explicit == default

    def test_byte_exact(self):
        n = _N_COMPOSITE
        n_bytes = n.to_bytes((n.bit_length() + 7) // 8, "big")
        pv_bytes = (1).to_bytes(4, "big")
        expected = hashlib.sha256(
            PARAMS_ID_DOMAIN + n_bytes + VDF_ALGORITHM_ID + pv_bytes
        ).digest()[:16]
        assert compute_params_id(n) == expected

    def test_reject_empty_algorithm(self):
        with pytest.raises(ValueError):
            compute_params_id(_N_COMPOSITE, algorithm_id=b"")

    def test_reject_non_bytes_algorithm(self):
        with pytest.raises(TypeError):
            compute_params_id(_N_COMPOSITE, algorithm_id="string")

    def test_reject_invalid_version(self):
        with pytest.raises(ValueError):
            compute_params_id(_N_COMPOSITE, parameter_version=UINT32_MAX + 1)

    def test_reject_negative_version(self):
        with pytest.raises(ValueError):
            compute_params_id(_N_COMPOSITE, parameter_version=-1)


# ── compute_scope_hash ───────────────────────────────────────────────────────

class TestComputeScopeHash:
    def test_determinism(self):
        a = compute_scope_hash(TEST_SCOPE_ID)
        b = compute_scope_hash(TEST_SCOPE_ID)
        assert a == b

    def test_output_length(self):
        assert len(compute_scope_hash(TEST_SCOPE_ID)) == 16

    def test_domain_separation(self):
        a = compute_scope_hash("scope-a")
        b = compute_scope_hash("scope-b")
        assert a != b

    def test_byte_exact(self):
        expected = hashlib.sha256(
            SCOPE_DOMAIN + TEST_SCOPE_ID.encode("utf-8")
        ).digest()[:16]
        assert compute_scope_hash(TEST_SCOPE_ID) == expected

    def test_unicode_scope(self):
        result = compute_scope_hash("api/v2")
        assert len(result) == 16

    def test_reject_empty_string(self):
        with pytest.raises(ValueError):
            compute_scope_hash("")

    def test_reject_non_string(self):
        with pytest.raises(TypeError):
            compute_scope_hash(b"bytes-value")

    def test_reject_none(self):
        with pytest.raises(TypeError):
            compute_scope_hash(None)


# ── compute_client_binding ───────────────────────────────────────────────────

class TestComputeClientBinding:
    def test_none_returns_zeroes(self):
        assert compute_client_binding("ignored", strategy="none") == b"\x00" * CLIENT_BINDING_SIZE

    def test_none_ignores_invalid_ip(self):
        result = compute_client_binding("not-an-ip", strategy="none")
        assert result == b"\x00" * CLIENT_BINDING_SIZE

    def test_output_length_full_ip(self):
        assert len(compute_client_binding("192.168.1.1", strategy="full-ip")) == 16

    def test_output_length_ip_prefix(self):
        assert len(compute_client_binding("192.168.1.1", strategy="ip-prefix")) == 16

    def test_ipv4_prefix_same_24(self):
        a = compute_client_binding("192.168.1.1", strategy="ip-prefix")
        b = compute_client_binding("192.168.1.200", strategy="ip-prefix")
        assert a == b

    def test_ipv4_prefix_different_24(self):
        a = compute_client_binding("192.168.1.1", strategy="ip-prefix")
        b = compute_client_binding("192.168.2.1", strategy="ip-prefix")
        assert a != b

    def test_ipv6_prefix_same_56(self):
        a = compute_client_binding("2001:db8:85a3:0100::1", strategy="ip-prefix")
        b = compute_client_binding("2001:db8:85a3:01ff::1", strategy="ip-prefix")
        assert a == b

    def test_ipv6_prefix_different_56(self):
        a = compute_client_binding("2001:db8:85a3:0100::1", strategy="ip-prefix")
        b = compute_client_binding("2001:db8:85a4:0100::1", strategy="ip-prefix")
        assert a != b

    def test_full_ip_packed_bytes(self):
        ip = ipaddress.ip_address("192.168.1.1")
        expected = hashlib.sha256(
            FULL_IP_BINDING_DOMAIN + ip.packed
        ).digest()[:16]
        assert compute_client_binding("192.168.1.1", strategy="full-ip") == expected

    def test_full_ip_equivalent_ipv6_forms(self):
        a = compute_client_binding("::1", strategy="full-ip")
        b = compute_client_binding("0:0:0:0:0:0:0:1", strategy="full-ip")
        assert a == b

    def test_full_ip_differs_from_ip_prefix(self):
        full = compute_client_binding("192.168.1.1", strategy="full-ip")
        prefix = compute_client_binding("192.168.1.1", strategy="ip-prefix")
        assert full != prefix

    def test_ipv4_prefix_byte_exact(self):
        ip = ipaddress.ip_address("10.20.30.40")
        expected = hashlib.sha256(
            IPV4_PREFIX_BINDING_DOMAIN + ip.packed[:IPV4_PREFIX_BYTES] + IPV4_PREFIX_SUFFIX
        ).digest()[:16]
        assert compute_client_binding("10.20.30.40", strategy="ip-prefix") == expected

    def test_ipv6_prefix_byte_exact(self):
        ip = ipaddress.ip_address("2001:db8:85a3:0100::1")
        expected = hashlib.sha256(
            IPV6_PREFIX_BINDING_DOMAIN + ip.packed[:IPV6_PREFIX_BYTES] + IPV6_PREFIX_SUFFIX
        ).digest()[:16]
        assert compute_client_binding("2001:db8:85a3:0100::1", strategy="ip-prefix") == expected

    def test_invalid_ip_rejected_full_ip(self):
        with pytest.raises(ValueError):
            compute_client_binding("not.valid", strategy="full-ip")

    def test_invalid_ip_rejected_ip_prefix(self):
        with pytest.raises(ValueError):
            compute_client_binding("not.valid", strategy="ip-prefix")

    def test_invalid_strategy(self):
        with pytest.raises(ValueError):
            compute_client_binding("192.168.1.1", strategy="unknown")


# ── derive_vdf_input_x ──────────────────────────────────────────────────────

class TestDeriveVdfInputX:
    def _call(self, **overrides):
        defaults = dict(
            ts_bucket=_TS_BUCKET,
            nonce_id=_NONCE_ID,
            client_binding=_CLIENT_BINDING,
            scope_hash=_SCOPE_HASH,
            params_id=_PARAMS_ID,
            policy_version=TEST_POLICY_VERSION,
            n=_N_COMPOSITE,
        )
        defaults.update(overrides)
        return derive_vdf_input_x(**defaults)

    # -- correctness --

    def test_determinism(self):
        a = self._call()
        b = self._call()
        assert a == b

    def test_range_valid(self):
        x = self._call()
        assert 2 <= x <= _N_COMPOSITE - 1

    def test_coprime_with_n(self):
        x = self._call()
        assert math.gcd(x, _N_COMPOSITE) == 1

    def test_works_with_small_composite(self):
        x = self._call(n=15)
        assert 2 <= x <= 14
        assert math.gcd(x, 15) == 1

    def test_works_with_prime_n(self):
        x = self._call(n=_N_PRIME)
        assert 2 <= x <= _N_PRIME - 1
        assert math.gcd(x, _N_PRIME) == 1

    def test_large_n(self):
        x = self._call(n=_N_SENSITIVITY)
        assert 2 <= x <= _N_SENSITIVITY - 1
        assert math.gcd(x, _N_SENSITIVITY) == 1

    # -- sensitivity (use large modulus to avoid spurious collisions) --

    def test_sensitive_to_ts_bucket(self):
        a = self._call(n=_N_SENSITIVITY, ts_bucket=1000)
        b = self._call(n=_N_SENSITIVITY, ts_bucket=1001)
        assert a != b

    def test_sensitive_to_nonce_id(self):
        a = self._call(n=_N_SENSITIVITY, nonce_id=b"\x01" * NONCE_ID_SIZE)
        b = self._call(n=_N_SENSITIVITY, nonce_id=b"\xaa" * NONCE_ID_SIZE)
        assert a != b

    def test_sensitive_to_client_binding(self):
        a = self._call(n=_N_SENSITIVITY, client_binding=b"\x02" * CLIENT_BINDING_SIZE)
        b = self._call(n=_N_SENSITIVITY, client_binding=b"\xbb" * CLIENT_BINDING_SIZE)
        assert a != b

    def test_sensitive_to_scope_hash(self):
        a = self._call(n=_N_SENSITIVITY, scope_hash=b"\x03" * SCOPE_HASH_SIZE)
        b = self._call(n=_N_SENSITIVITY, scope_hash=b"\xcc" * SCOPE_HASH_SIZE)
        assert a != b

    def test_sensitive_to_params_id(self):
        a = self._call(n=_N_SENSITIVITY, params_id=b"\x04" * PARAMS_ID_SIZE)
        b = self._call(n=_N_SENSITIVITY, params_id=b"\xdd" * PARAMS_ID_SIZE)
        assert a != b

    def test_sensitive_to_policy_version(self):
        a = self._call(n=_N_SENSITIVITY, policy_version=1)
        b = self._call(n=_N_SENSITIVITY, policy_version=2)
        assert a != b

    def test_sensitive_to_n(self):
        a = self._call(n=_N_SENSITIVITY)
        b = self._call(n=_N_SENSITIVITY - 2)
        assert a != b

    # -- rejection --

    def test_reject_n_le_3(self):
        for bad_n in (0, 1, 2, 3):
            with pytest.raises((TypeError, ValueError)):
                self._call(n=bad_n)

    def test_reject_bad_nonce_id_length(self):
        with pytest.raises(ValueError):
            self._call(nonce_id=b"\x01" * 8)

    def test_reject_bad_client_binding_length(self):
        with pytest.raises(ValueError):
            self._call(client_binding=b"\x02" * 8)

    def test_reject_bad_scope_hash_length(self):
        with pytest.raises(ValueError):
            self._call(scope_hash=b"\x03" * 8)

    def test_reject_bad_params_id_length(self):
        with pytest.raises(ValueError):
            self._call(params_id=b"\x04" * 8)

    def test_reject_ts_bucket_overflow(self):
        with pytest.raises(ValueError):
            self._call(ts_bucket=UINT64_MAX + 1)

    def test_reject_policy_version_overflow(self):
        with pytest.raises(ValueError):
            self._call(policy_version=UINT32_MAX + 1)

    def test_reject_negative_ts_bucket(self):
        with pytest.raises(ValueError):
            self._call(ts_bucket=-1)

    def test_reject_negative_policy_version(self):
        with pytest.raises(ValueError):
            self._call(policy_version=-1)


# ── base64url_encode_nopad ───────────────────────────────────────────────────

class TestBase64UrlEncodeNopad:
    def test_roundtrip(self):
        for length in (0, 1, 2, 3, 4, 5, 16, 32, 117):
            data = bytes(range(length % 256)) * (length // 256 + 1)
            data = data[:length]
            assert base64url_decode_nopad(base64url_encode_nopad(data)) == data

    def test_no_padding_in_output(self):
        for length in (1, 2, 3, 4, 5):
            encoded = base64url_encode_nopad(b"\xff" * length)
            assert "=" not in encoded

    def test_empty_input(self):
        assert base64url_encode_nopad(b"") == ""

    def test_known_vector(self):
        assert base64url_encode_nopad(b"\x00") == "AA"
        assert base64url_encode_nopad(b"\xff\xff") == "__8"

    def test_reject_non_bytes(self):
        with pytest.raises(TypeError):
            base64url_encode_nopad("string")


# ── base64url_decode_nopad ───────────────────────────────────────────────────

class TestBase64UrlDecodeNopad:
    def test_reject_padding_char(self):
        with pytest.raises(ValueError):
            base64url_decode_nopad("AA==")

    def test_reject_plus(self):
        with pytest.raises(ValueError):
            base64url_decode_nopad("A+B")

    def test_reject_slash(self):
        with pytest.raises(ValueError):
            base64url_decode_nopad("A/B")

    def test_reject_invalid_chars(self):
        with pytest.raises(ValueError):
            base64url_decode_nopad("A!B")

    def test_reject_spaces(self):
        with pytest.raises(ValueError):
            base64url_decode_nopad("A B")

    def test_reject_newline(self):
        with pytest.raises(ValueError):
            base64url_decode_nopad("A\nB")

    def test_reject_malformed_length(self):
        with pytest.raises(ValueError):
            base64url_decode_nopad("A")

    def test_valid_alphabet_roundtrip(self):
        encoded = base64url_encode_nopad(b"\x00" * 48)
        result = base64url_decode_nopad(encoded)
        assert result == b"\x00" * 48

    def test_empty_string(self):
        assert base64url_decode_nopad("") == b""

    def test_reject_non_string(self):
        with pytest.raises(TypeError):
            base64url_decode_nopad(b"bytes")
