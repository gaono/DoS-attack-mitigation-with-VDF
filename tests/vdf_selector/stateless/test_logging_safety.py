"""
Phase 7B — Logging safety tests.

Verify that sensitive cryptographic material (master key, epoch key,
full token, full nonce, proof values, derived x) never appears in log
output from stateless VDF selector flows or master-key loading.
"""

import logging
import os
from unittest.mock import Mock, MagicMock

import pytest

from src.vdf_selector.constants import (
    DEFAULT_ACCEPTED_EPOCH_COUNT,
    DEFAULT_EPOCH_DURATION_SECONDS,
    VDF_ALGORITHM_ID,
)
from src.vdf_selector.crypto_utils import (
    base64url_decode_nopad,
    derive_epoch_key,
    derive_vdf_input_x,
)
from src.vdf.wesolowski_library import (
    evaluate_vdf,
    generate_wesolowski_proof,
)
from src.vdf_selector.stateless_token import TokenParser
from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector
from src.dos.constants import VDF_MASTER_KEY_ENV_VAR
from src.dos.detection_server import load_master_key
from tests.vdf_selector.stateless.constants import (
    TEST_CLIENT_BINDING_STRATEGY,
    TEST_MASTER_KEY,
    TEST_PARAMETER_VERSION,
    TEST_POLICY_VERSION,
    TEST_SCOPE_ID,
)


# ---------------------------------------------------------------------------
# Capturing handler infrastructure
# ---------------------------------------------------------------------------

class _CapturingHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(self.format(record))


def _all_log_text(handler):
    return "\n".join(handler.records)


def _assert_not_in_logs(handler, sensitive_values):
    """Assert none of the sensitive values appear in captured log text.

    sensitive_values: dict mapping description to string value.
    """
    text = _all_log_text(handler)
    for desc, val in sensitive_values.items():
        assert val not in text, f"{desc} found in logs"


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------

_TEST_N_SMALL = 15  # 3 * 5 — used for issue-only tests (no VDF computation)
_TEST_G = 2
_TEST_MASTER_KEY = b"\xab\xcd" * 16  # 32 bytes, distinctive hex "abcd" repeating

# Larger modulus for verify tests so y/pi/x are long enough for safe
# decimal absence checks (>= 6 digits).  Two 32-bit primes.
from src.vdf import wesolowski_library as _vdf_lib
_TEST_N_LARGE = _vdf_lib.generate_rsa_modulus_for_setup(32)
_TEST_TIME_FN = lambda: 1000.0
_TEST_CLIENT_IP = "10.0.0.1"
_TEST_ACTIVE_CONNECTIONS = 5

_DISTINCTIVE_Y = "999888777666555"
_DISTINCTIVE_PI = "888777666555444"


def _make_logger_and_handler():
    handler = _CapturingHandler()
    logger = logging.getLogger(f"test_logging_safety.{id(object())}")
    logger.handlers.clear()
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    logger.propagate = False
    return logger, handler


def _make_selector(logger, master_key=None, n=None):
    return StatelessVDFSelector(
        n=n if n is not None else _TEST_N_SMALL,
        g=_TEST_G,
        master_key=master_key or _TEST_MASTER_KEY,
        logger=logger,
        min_difficulty_t=100,
        max_difficulty_t=1_000_000,
        scope_id=TEST_SCOPE_ID,
        epoch_duration=DEFAULT_EPOCH_DURATION_SECONDS,
        accepted_epoch_count=DEFAULT_ACCEPTED_EPOCH_COUNT,
        policy_version=TEST_POLICY_VERSION,
        parameter_version=TEST_PARAMETER_VERSION,
        algorithm_id=VDF_ALGORITHM_ID,
        time_fn=_TEST_TIME_FN,
        growth_model="logistic",
        randomness_factor=0.0,
        client_binding_strategy=TEST_CLIENT_BINDING_STRATEGY,
    )


def _issue_challenge(selector):
    """Issue a challenge and return (difficulty_t, challenge_bytes)."""
    return selector.issue_challenge(_TEST_CLIENT_IP, _TEST_ACTIVE_CONNECTIONS)


def _extract_token_parts(challenge_bytes):
    """Parse challenge bytes and return (token_b64url, token_bytes, parsed_token)."""
    token_b64url = challenge_bytes.decode("ascii").split(",")[0]
    token_bytes = base64url_decode_nopad(token_b64url)
    token = TokenParser.parse_unverified(token_bytes)
    return token_b64url, token_bytes, token


def _build_sensitive_map_for_issue(master_key, token_b64url, token):
    """Build the sensitive values dict for issue_challenge tests."""
    ts_bucket = token.ts_bucket
    epoch_key = derive_epoch_key(master_key, ts_bucket)
    nonce_id = token.nonce_id
    return {
        "master_key hex": master_key.hex(),
        "master_key repr": repr(master_key),
        "epoch_key hex": epoch_key.hex(),
        "epoch_key repr": repr(epoch_key),
        "full token b64url": token_b64url,
        "full nonce_id hex": nonce_id.hex(),
        "full nonce_id repr": repr(nonce_id),
    }


# ===========================================================================
# Issue challenge logging
# ===========================================================================


class TestIssueChallengeLogging:

    def _setup(self):
        logger, handler = _make_logger_and_handler()
        sel = _make_selector(logger)
        _, challenge_bytes = _issue_challenge(sel)
        token_b64url, _, token = _extract_token_parts(challenge_bytes)
        sensitive = _build_sensitive_map_for_issue(
            _TEST_MASTER_KEY, token_b64url, token,
        )
        return handler, sensitive

    def test_does_not_log_master_key_hex(self):
        handler, sensitive = self._setup()
        _assert_not_in_logs(handler, {"master_key hex": sensitive["master_key hex"]})

    def test_does_not_log_master_key_repr(self):
        handler, sensitive = self._setup()
        _assert_not_in_logs(handler, {"master_key repr": sensitive["master_key repr"]})

    def test_does_not_log_epoch_key_hex(self):
        handler, sensitive = self._setup()
        _assert_not_in_logs(handler, {"epoch_key hex": sensitive["epoch_key hex"]})

    def test_does_not_log_epoch_key_repr(self):
        handler, sensitive = self._setup()
        _assert_not_in_logs(handler, {"epoch_key repr": sensitive["epoch_key repr"]})

    def test_does_not_log_full_token_b64url(self):
        handler, sensitive = self._setup()
        _assert_not_in_logs(handler, {"full token b64url": sensitive["full token b64url"]})

    def test_does_not_log_full_nonce_hex(self):
        handler, sensitive = self._setup()
        _assert_not_in_logs(handler, {"full nonce_id hex": sensitive["full nonce_id hex"]})

    def test_does_not_log_full_nonce_repr(self):
        handler, sensitive = self._setup()
        _assert_not_in_logs(handler, {"full nonce_id repr": sensitive["full nonce_id repr"]})


# ===========================================================================
# Verify challenge logging — valid proof
# ===========================================================================


class TestVerifyChallengeLogging:

    def _issue_and_solve(self):
        """Issue challenge, solve VDF, verify, return (handler, sensitive_map, verified)."""
        logger, handler = _make_logger_and_handler()
        sel = _make_selector(logger, n=_TEST_N_LARGE)
        _, challenge_bytes = _issue_challenge(sel)
        token_b64url, _, token = _extract_token_parts(challenge_bytes)

        x = derive_vdf_input_x(
            ts_bucket=token.ts_bucket,
            nonce_id=token.nonce_id,
            client_binding=token.client_binding,
            scope_hash=token.scope_hash,
            params_id=token.params_id,
            policy_version=token.policy_version,
            n=_TEST_N_LARGE,
        )
        y = evaluate_vdf(_TEST_N_LARGE, x, token.difficulty_t)
        pi, _ = generate_wesolowski_proof(_TEST_N_LARGE, x, token.difficulty_t, y)

        proof_response = (
            token_b64url + "," + str(y) + "," + str(pi)
        ).encode("ascii")
        verified, _ = sel.verify_challenge(proof_response, _TEST_CLIENT_IP)

        epoch_key = derive_epoch_key(_TEST_MASTER_KEY, token.ts_bucket)

        sensitive = {
            "master_key hex": _TEST_MASTER_KEY.hex(),
            "epoch_key hex": epoch_key.hex(),
            "full token b64url": token_b64url,
        }

        # Only add y/pi/x decimal checks if they are long enough to avoid
        # false positives against numeric values in normal log fields.
        y_str = str(y)
        pi_str = str(pi)
        x_dec = str(x)
        x_hex = hex(x)
        if len(y_str) >= 6:
            sensitive["proof y decimal"] = y_str
        if len(pi_str) >= 6:
            sensitive["proof pi decimal"] = pi_str
        if len(x_dec) >= 6:
            sensitive["derived x decimal"] = x_dec
        if len(x_hex) >= 8:  # "0x" prefix + 6+ hex chars
            sensitive["derived x hex"] = x_hex

        return handler, sensitive, verified, y_str, pi_str, x_dec, x_hex

    def test_valid_verify_does_not_log_master_key_hex(self):
        handler, sensitive, verified, *_ = self._issue_and_solve()
        assert verified is True
        _assert_not_in_logs(handler, {"master_key hex": sensitive["master_key hex"]})

    def test_valid_verify_does_not_log_epoch_key_hex(self):
        handler, sensitive, verified, *_ = self._issue_and_solve()
        assert verified is True
        _assert_not_in_logs(handler, {"epoch_key hex": sensitive["epoch_key hex"]})

    def test_valid_verify_does_not_log_full_token_b64url(self):
        handler, sensitive, verified, *_ = self._issue_and_solve()
        assert verified is True
        _assert_not_in_logs(handler, {"full token b64url": sensitive["full token b64url"]})

    def test_valid_verify_does_not_log_proof_y_decimal(self):
        handler, sensitive, verified, y_str, *_ = self._issue_and_solve()
        assert verified is True
        if len(y_str) < 6:
            pytest.skip(f"y={y_str} too short for safe decimal absence check")
        _assert_not_in_logs(handler, {"proof y decimal": y_str})

    def test_valid_verify_does_not_log_proof_pi_decimal(self):
        handler, sensitive, verified, _, pi_str, *_ = self._issue_and_solve()
        assert verified is True
        if len(pi_str) < 6:
            pytest.skip(f"pi={pi_str} too short for safe decimal absence check")
        _assert_not_in_logs(handler, {"proof pi decimal": pi_str})

    def test_valid_verify_does_not_log_derived_x_decimal(self):
        handler, sensitive, verified, _, _, x_dec, *_ = self._issue_and_solve()
        assert verified is True
        if len(x_dec) < 6:
            pytest.skip(f"x decimal={x_dec} too short for safe absence check")
        _assert_not_in_logs(handler, {"derived x decimal": x_dec})

    def test_valid_verify_does_not_log_derived_x_hex(self):
        handler, sensitive, verified, _, _, _, x_hex = self._issue_and_solve()
        assert verified is True
        if len(x_hex) < 8:
            pytest.skip(f"x hex={x_hex} too short for safe absence check")
        _assert_not_in_logs(handler, {"derived x hex": x_hex})

    def test_rejected_proof_does_not_log_submitted_y_pi(self):
        logger, handler = _make_logger_and_handler()
        sel = _make_selector(logger, n=_TEST_N_LARGE)
        _, challenge_bytes = _issue_challenge(sel)
        token_b64url = challenge_bytes.decode("ascii").split(",")[0]

        proof_response = (
            token_b64url + "," + _DISTINCTIVE_Y + "," + _DISTINCTIVE_PI
        ).encode("ascii")
        verified, _ = sel.verify_challenge(proof_response, _TEST_CLIENT_IP)
        assert verified is False

        _assert_not_in_logs(handler, {
            "submitted y": _DISTINCTIVE_Y,
            "submitted pi": _DISTINCTIVE_PI,
        })


# ===========================================================================
# Verify challenge logging — mark_consumed failure after valid VDF
# ===========================================================================


class TestMarkConsumedFailureLogging:

    def _issue_solve_and_fail_mark_consumed(self):
        """Issue, solve VDF, then fail mark_consumed. Return (handler, sensitive_map)."""
        logger, handler = _make_logger_and_handler()

        mock_cache = MagicMock()
        mock_cache.contains = MagicMock(return_value=False)
        mock_cache.has_capacity = MagicMock(return_value=True)
        mock_cache.mark_consumed = MagicMock(return_value=False)
        mock_cache.evict_old_epochs = MagicMock()
        mock_cache.entry_count = MagicMock(return_value=0)
        mock_cache.epoch_entry_count = MagicMock(return_value=0)
        mock_cache.epoch_count = MagicMock(return_value=0)

        sel = StatelessVDFSelector(
            n=_TEST_N_LARGE,
            g=_TEST_G,
            master_key=_TEST_MASTER_KEY,
            logger=logger,
            min_difficulty_t=2,
            max_difficulty_t=5,
            scope_id=TEST_SCOPE_ID,
            epoch_duration=DEFAULT_EPOCH_DURATION_SECONDS,
            accepted_epoch_count=DEFAULT_ACCEPTED_EPOCH_COUNT,
            policy_version=TEST_POLICY_VERSION,
            parameter_version=TEST_PARAMETER_VERSION,
            algorithm_id=VDF_ALGORITHM_ID,
            time_fn=_TEST_TIME_FN,
            growth_model="linear",
            randomness_factor=0.0,
            client_binding_strategy=TEST_CLIENT_BINDING_STRATEGY,
            replay_cache=mock_cache,
        )

        _, challenge_bytes = sel.issue_challenge(_TEST_CLIENT_IP, _TEST_ACTIVE_CONNECTIONS)
        token_b64url, _, token = _extract_token_parts(challenge_bytes)

        x = derive_vdf_input_x(
            ts_bucket=token.ts_bucket,
            nonce_id=token.nonce_id,
            client_binding=token.client_binding,
            scope_hash=token.scope_hash,
            params_id=token.params_id,
            policy_version=token.policy_version,
            n=_TEST_N_LARGE,
        )
        y = evaluate_vdf(_TEST_N_LARGE, x, token.difficulty_t)
        pi, _ = generate_wesolowski_proof(_TEST_N_LARGE, x, token.difficulty_t, y)

        proof_response = (
            token_b64url + "," + str(y) + "," + str(pi)
        ).encode("ascii")
        verified, _ = sel.verify_challenge(proof_response, _TEST_CLIENT_IP)
        assert verified is False

        epoch_key = derive_epoch_key(_TEST_MASTER_KEY, token.ts_bucket)

        sensitive = {
            "master_key hex": _TEST_MASTER_KEY.hex(),
            "master_key repr": repr(_TEST_MASTER_KEY),
            "epoch_key hex": epoch_key.hex(),
            "epoch_key repr": repr(epoch_key),
            "full token b64url": token_b64url,
            "full nonce_id hex": token.nonce_id.hex(),
            "full nonce_id repr": repr(token.nonce_id),
        }

        y_str = str(y)
        pi_str = str(pi)
        x_dec = str(x)
        x_hex = hex(x)
        if len(y_str) >= 6:
            sensitive["proof y decimal"] = y_str
        if len(pi_str) >= 6:
            sensitive["proof pi decimal"] = pi_str
        if len(x_dec) >= 6:
            sensitive["derived x decimal"] = x_dec
        if len(x_hex) >= 8:
            sensitive["derived x hex"] = x_hex

        return handler, sensitive, y_str, pi_str, x_dec, x_hex

    def test_does_not_log_master_key(self):
        handler, sensitive, *_ = self._issue_solve_and_fail_mark_consumed()
        _assert_not_in_logs(handler, {
            "master_key hex": sensitive["master_key hex"],
            "master_key repr": sensitive["master_key repr"],
        })

    def test_does_not_log_epoch_key(self):
        handler, sensitive, *_ = self._issue_solve_and_fail_mark_consumed()
        _assert_not_in_logs(handler, {
            "epoch_key hex": sensitive["epoch_key hex"],
            "epoch_key repr": sensitive["epoch_key repr"],
        })

    def test_does_not_log_full_token(self):
        handler, sensitive, *_ = self._issue_solve_and_fail_mark_consumed()
        _assert_not_in_logs(handler, {
            "full token b64url": sensitive["full token b64url"],
        })

    def test_does_not_log_full_nonce(self):
        handler, sensitive, *_ = self._issue_solve_and_fail_mark_consumed()
        _assert_not_in_logs(handler, {
            "full nonce_id hex": sensitive["full nonce_id hex"],
            "full nonce_id repr": sensitive["full nonce_id repr"],
        })

    def test_does_not_log_proof_y(self):
        handler, sensitive, y_str, *_ = self._issue_solve_and_fail_mark_consumed()
        if len(y_str) < 6:
            pytest.skip(f"y={y_str} too short for safe decimal absence check")
        _assert_not_in_logs(handler, {"proof y decimal": y_str})

    def test_does_not_log_proof_pi(self):
        handler, sensitive, _, pi_str, *_ = self._issue_solve_and_fail_mark_consumed()
        if len(pi_str) < 6:
            pytest.skip(f"pi={pi_str} too short for safe decimal absence check")
        _assert_not_in_logs(handler, {"proof pi decimal": pi_str})

    def test_does_not_log_derived_x_decimal(self):
        handler, sensitive, _, _, x_dec, *_ = self._issue_solve_and_fail_mark_consumed()
        if len(x_dec) < 6:
            pytest.skip(f"x decimal={x_dec} too short for safe absence check")
        _assert_not_in_logs(handler, {"derived x decimal": x_dec})

    def test_does_not_log_derived_x_hex(self):
        handler, sensitive, _, _, _, x_hex = self._issue_solve_and_fail_mark_consumed()
        if len(x_hex) < 8:
            pytest.skip(f"x hex={x_hex} too short for safe absence check")
        _assert_not_in_logs(handler, {"derived x hex": x_hex})


# ===========================================================================
# Server master key loading
# ===========================================================================

# gcd(x, N) details: the stateless_vdf_selector checks gcd(x, N) == 1
# during derive_vdf_input_x via crypto_utils, but neither the derivation
# function nor the selector logs gcd details on rejection (it raises
# ValueError internally).  This cannot be reliably tested via log
# capture — it would require injecting an x with gcd != 1 for a
# contrived N, which the SHAKE-256 derivation makes impractical.
# Treating this as a code-review-only limitation.


class TestServerMasterKeyLogging:

    def test_load_from_env_does_not_log_hex_value(self, monkeypatch):
        key_data = b"\xde\xad" * 16  # 32 bytes
        hex_value = key_data.hex()
        monkeypatch.setenv(VDF_MASTER_KEY_ENV_VAR, hex_value)

        logger, handler = _make_logger_and_handler()
        result = load_master_key(None, logger)

        assert result == key_data
        _assert_not_in_logs(handler, {
            "master_key hex": hex_value,
            "master_key repr": repr(key_data),
        })

    def test_load_from_file_does_not_log_content(self, tmp_path):
        key_data = b"\xca\xfe" * 16  # 32 bytes
        key_file = tmp_path / "master.key"
        key_file.write_bytes(key_data)

        logger, handler = _make_logger_and_handler()
        result = load_master_key(str(key_file), logger)

        assert result == key_data
        _assert_not_in_logs(handler, {
            "master_key hex": key_data.hex(),
            "master_key repr": repr(key_data),
        })
