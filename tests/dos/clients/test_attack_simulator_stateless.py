# tests/dos/clients/test_attack_simulator_stateless.py
"""Unit tests for stateless challenge detection and handling in attack_simulator."""
import ast
import socket
from unittest.mock import patch, MagicMock

import pytest

from src.vdf_selector.constants import (
    CLIENT_BINDING_SIZE,
    EPOCH_KEY_SIZE,
    NONCE_ID_SIZE,
    PARAMS_ID_SIZE,
    SCOPE_HASH_SIZE,
    TOKEN_V1_B64URL_LENGTH,
    TOKEN_V1_SIZE,
)
from src.vdf_selector.crypto_utils import (
    base64url_encode_nopad,
    derive_vdf_input_x,
)
from src.vdf_selector.stateless_token import TokenBuilder
from src.dos.attack_simulator import (
    _detect_challenge_mode,
    _handle_stateless_challenge,
    attempt_connection,
    parse_vdf_params,
)


# ---------------------------------------------------------------------------
# Test fixtures — cheap token construction, no real VDF
# ---------------------------------------------------------------------------

_EPOCH_KEY = b"\x11" * EPOCH_KEY_SIZE
_TS_BUCKET = 1000
_NONCE_ID = b"\xaa" * NONCE_ID_SIZE
_CLIENT_BINDING = b"\xbb" * CLIENT_BINDING_SIZE
_SCOPE_HASH = b"\xcc" * SCOPE_HASH_SIZE
_PARAMS_ID = b"\xdd" * PARAMS_ID_SIZE
_DIFFICULTY_T = 500
_POLICY_VERSION = 1
_TEST_N = 15


def _build_token_bytes() -> bytes:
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


def _build_challenge_str(n: int = _TEST_N) -> str:
    token_bytes = _build_token_bytes()
    token_b64 = base64url_encode_nopad(token_bytes)
    return f"{token_b64},{n}"


# ===========================================================================
# _detect_challenge_mode tests
# ===========================================================================


class TestDetectChallengeMode:
    def test_detect_stateful_challenge(self):
        assert _detect_challenge_mode("12345,2,1000") == "stateful"

    def test_detect_stateless_challenge(self):
        challenge = _build_challenge_str()
        assert _detect_challenge_mode(challenge) == "stateless"

    def test_detect_unknown_bad_base64(self):
        bad_b64 = "!" * TOKEN_V1_B64URL_LENGTH
        assert _detect_challenge_mode(f"{bad_b64},999") == "unknown"

    def test_detect_unknown_wrong_decoded_length(self):
        short_data = b"\x00" * 100
        encoded = base64url_encode_nopad(short_data)
        assert len(encoded) != TOKEN_V1_B64URL_LENGTH
        assert _detect_challenge_mode(f"{encoded},999") == "unknown"

    def test_detect_unknown_wrong_part_count_one(self):
        assert _detect_challenge_mode("single_field") == "unknown"

    def test_detect_unknown_wrong_part_count_four(self):
        assert _detect_challenge_mode("a,b,c,d") == "unknown"

    def test_detect_uses_decoded_length_not_encoded(self):
        padded = base64url_encode_nopad(b"\x00" * 116)
        if len(padded) != TOKEN_V1_B64URL_LENGTH:
            assert _detect_challenge_mode(f"{padded},999") == "unknown"
            return
        assert _detect_challenge_mode(f"{padded},999") == "unknown"


# ===========================================================================
# _handle_stateless_challenge tests
# ===========================================================================


class TestHandleStatelessChallenge:
    @patch("src.dos.attack_simulator.vdf_lib")
    def test_handle_stateless_success(self, mock_vdf_lib):
        mock_vdf_lib.evaluate_vdf.return_value = 42
        mock_vdf_lib.generate_wesolowski_proof.return_value = (7, 13)

        challenge = _build_challenge_str()
        result = _handle_stateless_challenge(challenge, connection_id=1)

        assert result is not None
        parts = result.split(",")
        assert len(parts) == 3
        token_b64 = challenge.split(",")[0]
        assert parts[0] == token_b64
        assert parts[1] == "42"
        assert parts[2] == "7"

    @patch("src.dos.attack_simulator.vdf_lib")
    def test_handle_stateless_bad_N(self, mock_vdf_lib):
        token_bytes = _build_token_bytes()
        token_b64 = base64url_encode_nopad(token_bytes)
        result = _handle_stateless_challenge(f"{token_b64},not_a_number", connection_id=1)
        assert result is None
        mock_vdf_lib.evaluate_vdf.assert_not_called()

    @patch("src.dos.attack_simulator.vdf_lib")
    def test_handle_stateless_wrong_field_count(self, mock_vdf_lib):
        result = _handle_stateless_challenge("a,b,c", connection_id=1)
        assert result is None
        mock_vdf_lib.evaluate_vdf.assert_not_called()

    @patch("src.dos.attack_simulator.vdf_lib")
    def test_derive_x_called_with_correct_args(self, mock_vdf_lib):
        mock_vdf_lib.evaluate_vdf.return_value = 42
        mock_vdf_lib.generate_wesolowski_proof.return_value = (7, 13)

        challenge = _build_challenge_str(n=_TEST_N)

        with patch("src.dos.attack_simulator.derive_vdf_input_x", wraps=derive_vdf_input_x) as spy:
            _handle_stateless_challenge(challenge, connection_id=1)

            spy.assert_called_once_with(
                ts_bucket=_TS_BUCKET,
                nonce_id=_NONCE_ID,
                client_binding=_CLIENT_BINDING,
                scope_hash=_SCOPE_HASH,
                params_id=_PARAMS_ID,
                policy_version=_POLICY_VERSION,
                n=_TEST_N,
            )

    @patch("src.dos.attack_simulator.vdf_lib")
    def test_difficulty_t_used_for_vdf_not_derivation(self, mock_vdf_lib):
        mock_vdf_lib.evaluate_vdf.return_value = 42
        mock_vdf_lib.generate_wesolowski_proof.return_value = (7, 13)

        challenge = _build_challenge_str(n=_TEST_N)

        with patch("src.dos.attack_simulator.derive_vdf_input_x", wraps=derive_vdf_input_x) as spy:
            _handle_stateless_challenge(challenge, connection_id=1)

            call_kwargs = spy.call_args[1]
            assert "difficulty_t" not in call_kwargs

        eval_args = mock_vdf_lib.evaluate_vdf.call_args[0]
        assert eval_args[2] == _DIFFICULTY_T

        proof_args = mock_vdf_lib.generate_wesolowski_proof.call_args[0]
        assert proof_args[2] == _DIFFICULTY_T


# ===========================================================================
# Regression: parse_vdf_params unchanged
# ===========================================================================


class TestParseVdfParamsRegression:
    def test_parse_vdf_params_valid(self):
        result = parse_vdf_params("12345,2,1000")
        assert result == (12345, 2, 1000)

    def test_parse_vdf_params_invalid(self):
        assert parse_vdf_params("bad,data") is None

    def test_parse_vdf_params_non_numeric(self):
        assert parse_vdf_params("a,b,c") is None


# ===========================================================================
# Part E: Legacy Fallback Flow invariants
# ===========================================================================


class TestLegacyFallbackFlow:
    """Verify the four Part E invariants that protect the legacy stateful path."""

    def test_stateful_path_returns_stateful_mode(self):
        assert _detect_challenge_mode("12345,2,1000") == "stateful"
        assert _detect_challenge_mode("99,3,500") == "stateful"
        assert _detect_challenge_mode("0,0,0") == "stateful"

    def test_unknown_mode_no_crash(self):
        for challenge in ["", "single_field", "a,b,c,d", "a,b,c,d,e"]:
            result = _detect_challenge_mode(challenge)
            assert result == "unknown"

    def test_malformed_stateless_never_returns_stateful(self):
        bad_b64 = "!" * TOKEN_V1_B64URL_LENGTH
        assert _detect_challenge_mode(f"{bad_b64},999") == "unknown"

        short_data = b"\x00" * 100
        encoded = base64url_encode_nopad(short_data)
        assert _detect_challenge_mode(f"{encoded},999") == "unknown"

        long_data = b"\xff" * 200
        encoded_long = base64url_encode_nopad(long_data)
        assert _detect_challenge_mode(f"{encoded_long},999") == "unknown"

    def test_no_cross_fallback_structural_distinction(self):
        valid_stateless = _build_challenge_str()
        assert _detect_challenge_mode(valid_stateless) == "stateless"
        assert _detect_challenge_mode(valid_stateless) != "stateful"

        for stateful in ["12345,2,1000", "99,3,500", "0,0,0"]:
            result = _detect_challenge_mode(stateful)
            assert result == "stateful"
            assert result != "stateless"

    @patch("src.dos.attack_simulator.vdf_lib")
    @patch("src.dos.attack_simulator.socket.socket")
    def test_stateful_attempt_connection_path_unchanged(self, mock_socket_cls, mock_vdf_lib):
        fake_socket = MagicMock()
        mock_socket_cls.return_value = fake_socket

        challenge = "12345,2,1000"
        final_response = "Access granted"
        fake_socket.recv.side_effect = [
            challenge.encode("utf-8"),
            final_response.encode("utf-8"),
        ]

        mock_vdf_lib.evaluate_vdf.return_value = 42
        mock_vdf_lib.generate_wesolowski_proof.return_value = (7, 13)

        attempt_connection("127.0.0.1", 9999, connection_id=1, delay_ms=0)

        mock_vdf_lib.evaluate_vdf.assert_called_once_with(12345, 2, 1000)
        mock_vdf_lib.generate_wesolowski_proof.assert_called_once_with(12345, 2, 1000, 42)

        sent_data = fake_socket.sendall.call_args[0][0].decode("utf-8")
        assert sent_data == "12345,2,1000,42,7"


# ===========================================================================
# Part F: Error Handling verification
# ===========================================================================


class TestPartFErrorHandling:
    """Verify Part F error cases that were not covered by earlier test phases."""

    @patch("src.dos.attack_simulator._STATELESS_AVAILABLE", False)
    def test_stateless_unavailable_returns_unknown(self):
        """Case #1: _STATELESS_AVAILABLE=False → 2-field challenge is 'unknown'."""
        challenge = _build_challenge_str()
        assert _detect_challenge_mode(challenge) == "unknown"

    @patch("src.dos.attack_simulator.vdf_lib")
    @patch("src.dos.attack_simulator.TokenParser.parse_unverified", side_effect=ValueError("corrupt"))
    def test_token_parse_unverified_raises_returns_none(self, _mock_parse, mock_vdf_lib):
        """Case #4: TokenParser.parse_unverified raises → returns None."""
        challenge = _build_challenge_str()
        assert _handle_stateless_challenge(challenge, connection_id=1) is None
        mock_vdf_lib.evaluate_vdf.assert_not_called()

    @patch("src.dos.attack_simulator.vdf_lib")
    @patch("src.dos.attack_simulator.derive_vdf_input_x", side_effect=ValueError("bad input"))
    def test_derive_vdf_input_x_raises_returns_none(self, _mock_derive, mock_vdf_lib):
        """Case #6: derive_vdf_input_x raises → returns None."""
        challenge = _build_challenge_str()
        assert _handle_stateless_challenge(challenge, connection_id=1) is None
        mock_vdf_lib.evaluate_vdf.assert_not_called()

    @patch("src.dos.attack_simulator.vdf_lib")
    def test_vdf_evaluate_error_returns_none(self, mock_vdf_lib):
        """Case #7a: evaluate_vdf raises → returns None (caught in _handle_stateless_challenge)."""
        mock_vdf_lib.evaluate_vdf.side_effect = RuntimeError("VDF failed")
        challenge = _build_challenge_str()
        assert _handle_stateless_challenge(challenge, connection_id=1) is None

    @patch("src.dos.attack_simulator.vdf_lib")
    def test_vdf_proof_generation_error_returns_none(self, mock_vdf_lib):
        """Case #7b: generate_wesolowski_proof raises → returns None."""
        mock_vdf_lib.evaluate_vdf.return_value = 42
        mock_vdf_lib.generate_wesolowski_proof.side_effect = RuntimeError("proof failed")
        challenge = _build_challenge_str()
        assert _handle_stateless_challenge(challenge, connection_id=1) is None

    @patch("src.dos.attack_simulator.vdf_lib")
    @patch("src.dos.attack_simulator.socket.socket")
    def test_socket_error_on_stateless_final_recv(self, mock_socket_cls, mock_vdf_lib):
        """Case #8: socket.error on final recv after stateless proof sent."""
        fake_socket = MagicMock()
        mock_socket_cls.return_value = fake_socket

        challenge = _build_challenge_str()
        fake_socket.recv.side_effect = [
            challenge.encode("utf-8"),
            socket.error("connection reset"),
        ]

        mock_vdf_lib.evaluate_vdf.return_value = 42
        mock_vdf_lib.generate_wesolowski_proof.return_value = (7, 13)

        attempt_connection("127.0.0.1", 9999, connection_id=1, delay_ms=0)

        fake_socket.sendall.assert_called_once()


# ===========================================================================
# Part G: Test Plan — gap coverage
# ===========================================================================


class TestPartGTestPlan:
    """Cover Part G test-plan items not already exercised by Parts C/E/F."""

    @patch("src.dos.attack_simulator.vdf_lib")
    def test_handle_stateless_bad_token(self, mock_vdf_lib):
        """G#8: Malformed base64url token_b64 inside _handle_stateless_challenge → None."""
        bad_b64 = "!!invalid!!base64"
        result = _handle_stateless_challenge(f"{bad_b64},15", connection_id=1)
        assert result is None
        mock_vdf_lib.evaluate_vdf.assert_not_called()

    @patch("src.dos.attack_simulator.vdf_lib")
    def test_stateless_x_derivation_matches_server(self, mock_vdf_lib):
        """G#10: Client-side and server-side x derivation produce identical values."""
        mock_vdf_lib.evaluate_vdf.return_value = 42
        mock_vdf_lib.generate_wesolowski_proof.return_value = (7, 13)

        challenge = _build_challenge_str(n=_TEST_N)
        _handle_stateless_challenge(challenge, connection_id=1)

        x_from_handler = mock_vdf_lib.evaluate_vdf.call_args[0][1]

        x_independent = derive_vdf_input_x(
            ts_bucket=_TS_BUCKET,
            nonce_id=_NONCE_ID,
            client_binding=_CLIENT_BINDING,
            scope_hash=_SCOPE_HASH,
            params_id=_PARAMS_ID,
            policy_version=_POLICY_VERSION,
            n=_TEST_N,
        )

        assert x_from_handler == x_independent

    @patch("src.dos.attack_simulator.vdf_lib")
    @patch("src.dos.attack_simulator.socket.socket")
    def test_stateless_attempt_connection_e2e(self, mock_socket_cls, mock_vdf_lib):
        """G#14 (mocked): Full stateless happy path through attempt_connection."""
        fake_socket = MagicMock()
        mock_socket_cls.return_value = fake_socket

        challenge = _build_challenge_str()
        token_b64 = challenge.split(",")[0]
        final_response = "Access granted"
        fake_socket.recv.side_effect = [
            challenge.encode("utf-8"),
            final_response.encode("utf-8"),
        ]

        mock_vdf_lib.evaluate_vdf.return_value = 42
        mock_vdf_lib.generate_wesolowski_proof.return_value = (7, 13)

        attempt_connection("127.0.0.1", 9999, connection_id=1, delay_ms=0)

        sent_data = fake_socket.sendall.call_args[0][0].decode("utf-8")
        parts = sent_data.split(",")
        assert len(parts) == 3
        assert parts[0] == token_b64
        assert parts[1] == "42"
        assert parts[2] == "7"

        assert fake_socket.recv.call_count == 2


# ===========================================================================
# No duplicated Token v1 constants
# ===========================================================================


class TestNoDuplicatedConstants:
    def test_no_hardcoded_117_or_156(self):
        import pathlib
        src = pathlib.Path(__file__).resolve().parents[3] / "src" / "dos" / "attack_simulator.py"
        source_code = src.read_text(encoding="utf-8")

        tree = ast.parse(source_code)

        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, int):
                if node.value in (117, 156):
                    pytest.fail(
                        f"Hardcoded token constant {node.value} found at line {node.lineno}. "
                        f"Use TOKEN_V1_SIZE or TOKEN_V1_B64URL_LENGTH instead."
                    )
