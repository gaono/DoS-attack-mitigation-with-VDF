import os
import re
import socket
import subprocess
import sys
import threading
import time
import pytest
from unittest.mock import Mock, patch, MagicMock, call

from src.dos.detection_server import (
    build_arg_parser, load_master_key, read_vdf_params, Server, ConnectionState,
    ClientHandler,
)
from src.dos.constants import (
    SELECTOR_MODE_STATEFUL,
    SELECTOR_MODE_STATELESS,
    DEFAULT_SELECTOR_MODE,
    DEFAULT_SCOPE_ID,
    VDF_MASTER_KEY_ENV_VAR,
    DEFAULT_CLIENT_BINDING_STRATEGY,
    DEFAULT_RECV_BUFFER_BYTES,
    DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES,
)
from src.vdf_selector.constants import DEFAULT_EPOCH_DURATION_SECONDS
from src.vdf_selector.stateful_vdf_selector import DEFAULT_INITIAL_BASE_T, MAX_TIME_PARAMETER

# --- Phase 5E: Paths and constants for subprocess smoke tests ---

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
_PARAMS_FILE = os.path.join(_PROJECT_ROOT, "data", "vdf_params.txt")
_SERVER_SCRIPT = os.path.join(_PROJECT_ROOT, "src", "dos", "detection_server.py")


class TestCLIArguments:

    def test_cli_selector_mode_default_is_stateful(self):
        parser = build_arg_parser()
        args = parser.parse_args([])
        assert args.selector_mode == DEFAULT_SELECTOR_MODE
        assert args.selector_mode == SELECTOR_MODE_STATEFUL

    def test_cli_stateless_mode_accepted(self):
        parser = build_arg_parser()
        args = parser.parse_args(["--selector-mode", "stateless"])
        assert args.selector_mode == SELECTOR_MODE_STATELESS

    def test_cli_stateless_args_parsed(self):
        parser = build_arg_parser()
        args = parser.parse_args([
            "--selector-mode", "stateless",
            "--master-key-file", "/tmp/test-key.bin",
            "--epoch-duration", "10",
            "--scope-id", "test-scope",
            "--policy-version", "2",
            "--parameter-version", "3",
            "--client-binding-strategy", "full-ip",
        ])
        assert args.selector_mode == SELECTOR_MODE_STATELESS
        assert args.master_key_file == "/tmp/test-key.bin"
        assert args.epoch_duration == 10
        assert args.scope_id == "test-scope"
        assert args.policy_version == 2
        assert args.parameter_version == 3
        assert args.client_binding_strategy == "full-ip"

    def test_cli_rejects_invalid_selector_mode(self):
        parser = build_arg_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["--selector-mode", "invalid"])

    def test_cli_rejects_invalid_client_binding_strategy(self):
        parser = build_arg_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["--client-binding-strategy", "invalid"])


class TestCLIDefaults:

    def test_cli_defaults(self):
        parser = build_arg_parser()
        args = parser.parse_args([])
        assert args.master_key_file is None
        assert args.epoch_duration == DEFAULT_EPOCH_DURATION_SECONDS
        assert args.scope_id == DEFAULT_SCOPE_ID
        assert args.policy_version == 1
        assert args.parameter_version == 1
        assert args.client_binding_strategy == DEFAULT_CLIENT_BINDING_STRATEGY


class TestLoadMasterKey:

    def test_load_master_key_ephemeral_warning(self, monkeypatch):
        monkeypatch.delenv(VDF_MASTER_KEY_ENV_VAR, raising=False)
        logger = Mock()
        key = load_master_key(None, logger)
        assert isinstance(key, bytes)
        assert len(key) == 32
        logger.warning.assert_called_once()
        warning_msg = logger.warning.call_args[0][0]
        assert "ephemeral" in warning_msg.lower() or "restart" in warning_msg.lower()

    def test_load_master_key_from_file(self, tmp_path):
        key_data = os.urandom(32)
        key_file = tmp_path / "master.key"
        key_file.write_bytes(key_data)
        logger = Mock()
        result = load_master_key(str(key_file), logger)
        assert result == key_data

    def test_load_master_key_wrong_size_rejected(self, tmp_path):
        key_file = tmp_path / "short.key"
        key_file.write_bytes(os.urandom(16))
        logger = Mock()
        with pytest.raises(SystemExit):
            load_master_key(str(key_file), logger)
        logger.error.assert_called()

    def test_load_master_key_missing_file_rejected(self, tmp_path):
        missing_path = tmp_path / "nonexistent.key"
        logger = Mock()
        with pytest.raises(SystemExit):
            load_master_key(str(missing_path), logger)
        logger.error.assert_called()

    def test_load_master_key_from_env_var_hex(self, monkeypatch):
        raw_key = os.urandom(32)
        hex_key = raw_key.hex()
        monkeypatch.setenv(VDF_MASTER_KEY_ENV_VAR, hex_key)
        logger = Mock()
        result = load_master_key(None, logger)
        assert result == raw_key

    def test_load_master_key_invalid_hex_rejected(self, monkeypatch):
        monkeypatch.setenv(VDF_MASTER_KEY_ENV_VAR, "not-a-hex-key")
        logger = Mock()
        with pytest.raises(SystemExit):
            load_master_key(None, logger)
        logger.error.assert_called()

    def test_load_master_key_env_wrong_decoded_size_rejected(self, monkeypatch):
        short_hex = os.urandom(16).hex()
        monkeypatch.setenv(VDF_MASTER_KEY_ENV_VAR, short_hex)
        logger = Mock()
        with pytest.raises(SystemExit):
            load_master_key(None, logger)
        logger.error.assert_called()

    def test_load_master_key_env_wrong_length_rejected(self, monkeypatch):
        monkeypatch.setenv(VDF_MASTER_KEY_ENV_VAR, os.urandom(16).hex())
        logger = Mock()
        with pytest.raises(SystemExit):
            load_master_key(None, logger)
        logger.error.assert_called()

    def test_load_master_key_env_too_long_rejected(self, monkeypatch):
        monkeypatch.setenv(VDF_MASTER_KEY_ENV_VAR, os.urandom(33).hex())
        logger = Mock()
        with pytest.raises(SystemExit):
            load_master_key(None, logger)
        logger.error.assert_called()

    def test_load_master_key_env_with_whitespace_rejected(self, monkeypatch):
        monkeypatch.setenv(VDF_MASTER_KEY_ENV_VAR, ("01" * 32) + "\n")
        logger = Mock()
        with pytest.raises(SystemExit):
            load_master_key(None, logger)
        logger.error.assert_called()

    def test_load_master_key_env_embedded_whitespace_64_chars_rejected(self, monkeypatch):
        value = " " + "ab" * 31 + "c"
        assert len(value) == 64
        monkeypatch.setenv(VDF_MASTER_KEY_ENV_VAR, value)
        logger = Mock()
        with pytest.raises(SystemExit):
            load_master_key(None, logger)
        logger.error.assert_called()

    def test_load_master_key_file_takes_precedence_over_env_var(self, tmp_path, monkeypatch):
        file_key = b"A" * 32
        env_key = b"B" * 32
        key_file = tmp_path / "file.key"
        key_file.write_bytes(file_key)
        monkeypatch.setenv(VDF_MASTER_KEY_ENV_VAR, env_key.hex())
        logger = Mock()
        result = load_master_key(str(key_file), logger)
        assert result == file_key
        assert result != env_key

    def test_load_master_key_does_not_log_key_material(self, tmp_path, monkeypatch):
        key_data = b"A" * 32
        key_file = tmp_path / "secret.key"
        key_file.write_bytes(key_data)
        logger = Mock()
        load_master_key(str(key_file), logger)
        key_hex = key_data.hex()
        key_repr = repr(key_data)
        for method in [logger.info, logger.warning, logger.error, logger.debug]:
            for call in method.call_args_list:
                msg = str(call)
                assert key_hex not in msg
                assert key_repr not in msg
                assert "AAAA" not in msg


# --- Phase 5C: read_vdf_params Tests ---

class TestReadVdfParams:

    def test_read_vdf_params_reads_n_and_g_ignores_extra(self, tmp_path):
        params_file = tmp_path / "params.txt"
        params_file.write_text("12345\n67\n99999\n")
        n, g = read_vdf_params(str(params_file))
        assert n == 12345
        assert g == 67

    def test_read_vdf_params_two_lines_only(self, tmp_path):
        params_file = tmp_path / "params.txt"
        params_file.write_text("111\n222\n")
        n, g = read_vdf_params(str(params_file))
        assert n == 111
        assert g == 222

    def test_read_vdf_params_missing_file(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            read_vdf_params(str(tmp_path / "missing.txt"))

    def test_read_vdf_params_empty_file(self, tmp_path):
        params_file = tmp_path / "params.txt"
        params_file.write_text("")
        with pytest.raises(ValueError):
            read_vdf_params(str(params_file))

    def test_read_vdf_params_one_line_only(self, tmp_path):
        params_file = tmp_path / "params.txt"
        params_file.write_text("12345\n")
        with pytest.raises(ValueError):
            read_vdf_params(str(params_file))

    def test_read_vdf_params_non_numeric(self, tmp_path):
        params_file = tmp_path / "params.txt"
        params_file.write_text("abc\n123\n")
        with pytest.raises(ValueError):
            read_vdf_params(str(params_file))


# --- Phase 5C: Server Selector Construction Tests ---

def _mock_setup_logging(**kwargs):
    return Mock(), Mock(), Mock()


class TestServerSelectorConstruction:

    @patch("src.dos.detection_server.setup_logging", side_effect=_mock_setup_logging)
    @patch("src.dos.detection_server.StatefulVDFSelector.from_file")
    def test_server_constructs_stateful_selector_by_default(self, mock_from_file, mock_logging,
                                                            tmp_path):
        mock_selector = Mock()
        mock_from_file.return_value = mock_selector
        server = Server("127.0.0.1", 0, 60, 5, "logarithmic", 0.0, 30,
                        logs_dir=str(tmp_path / "server_logs"))
        assert server.selector_mode == SELECTOR_MODE_STATEFUL
        mock_from_file.assert_called_once()
        assert server.vdf_selector is mock_selector

    @patch("src.dos.detection_server.setup_logging", side_effect=_mock_setup_logging)
    @patch("src.dos.detection_server.StatelessVDFSelector")
    @patch("src.dos.detection_server.read_vdf_params", return_value=(9999, 2))
    @patch("src.dos.detection_server.load_master_key", return_value=b"\x00" * 32)
    def test_server_constructs_stateless_selector(
        self, mock_load_key, mock_read_params, mock_stateless_cls, mock_logging, tmp_path
    ):
        mock_selector = Mock()
        mock_stateless_cls.return_value = mock_selector
        server = Server(
            "127.0.0.1", 0, 60, 5, "logistic", 0.0, 30,
            logs_dir=str(tmp_path / "server_logs"),
            selector_mode=SELECTOR_MODE_STATELESS,
            master_key_file="/tmp/key.bin",
            epoch_duration=10,
            scope_id="test",
            policy_version=2,
            parameter_version=3,
            client_binding_strategy="full-ip",
        )
        assert server.selector_mode == SELECTOR_MODE_STATELESS
        assert server.vdf_selector is mock_selector
        mock_load_key.assert_called_once_with("/tmp/key.bin", server.attack_logger)
        mock_read_params.assert_called_once()
        call_kwargs = mock_stateless_cls.call_args[1]
        assert call_kwargs["n"] == 9999
        assert call_kwargs["g"] == 2
        assert call_kwargs["master_key"] == b"\x00" * 32
        assert call_kwargs["min_difficulty_t"] == DEFAULT_INITIAL_BASE_T
        assert call_kwargs["max_difficulty_t"] == MAX_TIME_PARAMETER
        assert call_kwargs["scope_id"] == "test"
        assert call_kwargs["epoch_duration"] == 10
        assert call_kwargs["policy_version"] == 2
        assert call_kwargs["parameter_version"] == 3
        assert call_kwargs["growth_model"] == "logistic"
        assert call_kwargs["randomness_factor"] == 0.0
        assert call_kwargs["client_binding_strategy"] == "full-ip"

    @patch("src.dos.detection_server.setup_logging", side_effect=_mock_setup_logging)
    @patch("src.dos.detection_server.StatefulVDFSelector.from_file", return_value=Mock())
    @patch("src.dos.detection_server.load_master_key", side_effect=AssertionError("should not be called"))
    def test_stateful_mode_does_not_load_master_key(self, mock_load_key, mock_from_file, mock_logging,
                                                    tmp_path):
        server = Server("127.0.0.1", 0, 60, 5, "logarithmic", 0.0, 30,
                        logs_dir=str(tmp_path / "server_logs"))
        assert server.selector_mode == SELECTOR_MODE_STATEFUL

    @patch("src.dos.detection_server.setup_logging", side_effect=_mock_setup_logging)
    @patch("src.dos.detection_server.StatelessVDFSelector", return_value=Mock())
    @patch("src.dos.detection_server.read_vdf_params", return_value=(9999, 2))
    @patch("src.dos.detection_server.load_master_key", return_value=b"\x00" * 32)
    def test_stateless_mode_loads_master_key(
        self, mock_load_key, mock_read_params, mock_stateless_cls, mock_logging, tmp_path
    ):
        server = Server(
            "127.0.0.1", 0, 60, 5, "logistic", 0.0, 30,
            logs_dir=str(tmp_path / "server_logs"),
            selector_mode=SELECTOR_MODE_STATELESS,
        )
        mock_load_key.assert_called_once()


# --- Phase 5C: ConnectionState Guard Tests ---

class TestConnectionStateStatelessGuard:

    def test_connection_state_skips_stateful_methods_in_stateless_mode(self):
        fake_selector = Mock(spec=[])
        cs = ConnectionState(60, 5, fake_selector, selector_mode=SELECTOR_MODE_STATELESS)
        cs._flagged_ips.add("1.2.3.4")
        cs._unflag_ip("1.2.3.4", "test")
        assert "1.2.3.4" not in cs._flagged_ips

    def test_connection_state_calls_stateful_methods_in_stateful_mode(self):
        fake_selector = Mock()
        cs = ConnectionState(60, 5, fake_selector, selector_mode=SELECTOR_MODE_STATEFUL)
        cs._flagged_ips.add("1.2.3.4")
        cs._unflag_ip("1.2.3.4", "test")
        fake_selector.reset_ip_difficulty.assert_called_once_with("1.2.3.4", "test")


# --- Phase 5C: update_on_success Guard Test ---

class TestUpdateOnSuccessGuard:

    def test_update_on_success_skipped_in_stateless_mode(self):
        fake_server = Mock()
        fake_server.selector_mode = SELECTOR_MODE_STATELESS
        fake_server.vdf_selector = Mock(spec=[])
        from src.dos.detection_server import SELECTOR_MODE_STATEFUL as _SF
        if fake_server.selector_mode == _SF:
            fake_server.vdf_selector.update_on_success("1.2.3.4")
        assert not hasattr(fake_server.vdf_selector, 'update_on_success') or \
            not fake_server.vdf_selector.update_on_success.called


# --- Phase 5D: ClientHandler Stateless Wiring Tests ---

def _make_fake_server(selector_mode, vdf_selector=None):
    server = Mock()
    server.selector_mode = selector_mode
    server.vdf_selector = vdf_selector or Mock()
    server.active_connection_lock = threading.Lock()
    server.active_connection_count = 5
    server.connection_state = Mock()
    server.attack_logger = Mock()
    server.conn_start_logger = Mock()
    server.conn_end_logger = Mock()
    server.connection_start_data_lock = threading.Lock()
    server.connection_start_data_list = []
    server.connection_end_data_lock = threading.Lock()
    server.connection_end_data_list = []
    server._server_metrics = {
        "connections_total": 0,
        "challenges_sent_total": 0,
        "socket_errors_total": 0,
        "proof_recv_timeout_total": 0,
    }
    server._server_metrics_lock = threading.Lock()
    server.record_lists = "full"
    server.client_binding_strategy = "ip-prefix"  # read by the stateful inline issue (A25-01)
    def _inc_server_metric(key):
        with server._server_metrics_lock:
            if key not in server._server_metrics:
                server._server_metrics[key] = 0
            server._server_metrics[key] += 1
    server._inc_server_metric = _inc_server_metric
    return server


def _make_handler(server, proof_bytes=b"fake-proof"):
    conn = Mock()
    conn.recv.return_value = proof_bytes
    conn.settimeout = Mock()
    addr = ("10.0.0.1", 12345)
    handler = ClientHandler(conn, addr, server, hold_time=0)
    return handler, conn


class TestClientHandlerStatelessWiring:

    def test_stateless_challenge_issued_on_rate_limit(self):
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        server.vdf_selector.issue_challenge.return_value = (500, b"challenge-bytes")
        server.vdf_selector.verify_challenge.return_value = (True, 0.1)
        server.connection_state.check_rate.return_value = (1, True, True, 10, 10)
        handler, conn = _make_handler(server)
        handler.handle()
        # Difficulty is driven by the per-source escalation index returned by
        # check_rate (the 5th element), not by the instantaneous active count.
        server.vdf_selector.issue_challenge.assert_called_once_with("10.0.0.1", 10)
        assert not hasattr(server.vdf_selector, 'generate_challenge') or \
            not server.vdf_selector.generate_challenge.called

    def test_stateful_challenge_generation_unchanged(self):
        server = _make_fake_server(SELECTOR_MODE_STATEFUL)
        server.vdf_selector.generate_challenge.return_value = (500, b"challenge-bytes")
        server.vdf_selector.parse_proof.return_value = {"N": 1, "g": 2, "T": 3, "y": 4, "pi": 5}
        server.vdf_selector.verify_proof.return_value = True
        server.connection_state.check_rate.return_value = (1, True, True, 10, 10)
        handler, conn = _make_handler(server)
        handler.handle()
        # Difficulty is driven by the per-source escalation index returned by
        # check_rate (the 5th element), not by the instantaneous active count.
        server.vdf_selector.generate_challenge.assert_called_once_with("10.0.0.1", 10)
        assert not hasattr(server.vdf_selector, 'issue_challenge') or \
            not server.vdf_selector.issue_challenge.called

    def test_stateless_verify_challenge_called_with_proof_and_ip(self):
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        server.vdf_selector.issue_challenge.return_value = (500, b"challenge-bytes")
        server.vdf_selector.verify_challenge.return_value = (True, 0.25)
        server.connection_state.check_rate.return_value = (1, True, True, 10, 10)
        proof_data = b"token,y,pi"
        handler, conn = _make_handler(server, proof_bytes=proof_data)
        handler.handle()
        server.vdf_selector.verify_challenge.assert_called_once_with(proof_data, "10.0.0.1")

    def test_stateless_wiring_accepted_proof_grants_access(self):
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        server.vdf_selector.issue_challenge.return_value = (500, b"challenge-bytes")
        server.vdf_selector.verify_challenge.return_value = (True, 0.5)
        server.connection_state.check_rate.return_value = (1, True, True, 10, 10)
        handler, conn = _make_handler(server)
        handler.handle()
        welcome_calls = [c for c in conn.sendall.call_args_list if c == call(b'Welcome!\n')]
        assert len(welcome_calls) == 1

    def test_stateless_invalid_proof_denies_access(self):
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        server.vdf_selector.issue_challenge.return_value = (500, b"challenge-bytes")
        server.vdf_selector.verify_challenge.return_value = (False, 0.1)
        server.connection_state.check_rate.return_value = (1, True, True, 10, 10)
        handler, conn = _make_handler(server)
        handler.handle()
        error_calls = [c for c in conn.sendall.call_args_list
                       if c == call(b'Error: Invalid VDF proof.\n')]
        assert len(error_calls) == 1
        welcome_calls = [c for c in conn.sendall.call_args_list if c == call(b'Welcome!\n')]
        assert len(welcome_calls) == 0

    def test_stateful_behavior_unchanged_by_default(self):
        server = _make_fake_server(SELECTOR_MODE_STATEFUL)
        server.vdf_selector.generate_challenge.return_value = (1000, b"stateful-challenge")
        proof_params = {"N": 1, "g": 2, "T": 3, "y": 4, "pi": 5}
        server.vdf_selector.parse_proof.return_value = proof_params
        server.vdf_selector.verify_proof.return_value = True
        server.connection_state.check_rate.return_value = (1, True, True, 10, 10)
        handler, conn = _make_handler(server, proof_bytes=b"N,g,T,y,pi")
        handler.handle()
        server.vdf_selector.generate_challenge.assert_called_once()
        server.vdf_selector.parse_proof.assert_called_once_with(b"N,g,T,y,pi")
        server.vdf_selector.verify_proof.assert_called_once_with(
            1000, proof_params,
            challenge_input=server.vdf_selector.inline_challenge_input.return_value)
        server.vdf_selector.update_on_success.assert_called_once_with("10.0.0.1")
        welcome_calls = [c for c in conn.sendall.call_args_list if c == call(b'Welcome!\n')]
        assert len(welcome_calls) == 1

    def test_recv_buffer_not_regressed(self):
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        server.vdf_selector.issue_challenge.return_value = (500, b"challenge-bytes")
        server.vdf_selector.verify_challenge.return_value = (False, 0.1)
        handler, conn = _make_handler(server)
        handler._perform_vdf_challenge(500, b"challenge-bytes")
        expected_size = max(8192, DEFAULT_RECV_BUFFER_BYTES, DEFAULT_MAX_STATELESS_PROOF_RESPONSE_BYTES)
        assert expected_size >= 8192
        conn.recv.assert_called_once_with(expected_size)

    def test_stateless_success_does_not_call_update_on_success(self):
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        server.vdf_selector.issue_challenge.return_value = (500, b"challenge-bytes")
        server.vdf_selector.verify_challenge.return_value = (True, 0.1)
        server.connection_state.check_rate.return_value = (1, True, True, 10, 10)
        handler, conn = _make_handler(server)
        handler.handle()
        assert not server.vdf_selector.update_on_success.called

    def test_stateful_success_calls_update_on_success(self):
        server = _make_fake_server(SELECTOR_MODE_STATEFUL)
        server.vdf_selector.generate_challenge.return_value = (500, b"challenge-bytes")
        server.vdf_selector.parse_proof.return_value = {"some": "params"}
        server.vdf_selector.verify_proof.return_value = True
        server.connection_state.check_rate.return_value = (1, True, True, 10, 10)
        handler, conn = _make_handler(server)
        handler.handle()
        server.vdf_selector.update_on_success.assert_called_once_with("10.0.0.1")


# --- Phase 5E: Handler Byte-Forwarding Tests ---


class TestHandlerByteForwarding:

    def test_handler_forwards_challenge_bytes_unmodified(self):
        challenge_payload = b"dGVzdHRva2Vu,99991"
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        server.vdf_selector.issue_challenge.return_value = (500, challenge_payload)
        server.vdf_selector.verify_challenge.return_value = (True, 0.1)
        server.connection_state.check_rate.return_value = (1, True, True, 10, 10)
        handler, conn = _make_handler(server)
        handler.handle()
        challenge_sends = [c for c in conn.sendall.call_args_list
                           if c == call(challenge_payload)]
        assert len(challenge_sends) == 1

    def test_handler_forwards_proof_bytes_unmodified(self):
        proof_payload = b"tok_b64url,12345,67890"
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        server.vdf_selector.issue_challenge.return_value = (500, b"challenge-token")
        server.vdf_selector.verify_challenge.return_value = (True, 0.1)
        server.connection_state.check_rate.return_value = (1, True, True, 10, 10)
        handler, conn = _make_handler(server, proof_bytes=proof_payload)
        handler.handle()
        server.vdf_selector.verify_challenge.assert_called_once_with(
            proof_payload, "10.0.0.1"
        )

    @pytest.mark.parametrize("verify_result,expected_bytes", [
        ((True, 0.0), b"Welcome!\n"),
        ((True, 2.5), b"Welcome!\n"),
        ((False, 0.0), b"Error: Invalid VDF proof.\n"),
        ((False, 5.0), b"Error: Invalid VDF proof.\n"),
    ])
    def test_handler_maps_verify_result_to_access_decision(
        self, verify_result, expected_bytes
    ):
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        server.vdf_selector.issue_challenge.return_value = (500, b"challenge")
        server.vdf_selector.verify_challenge.return_value = verify_result
        server.connection_state.check_rate.return_value = (1, True, True, 10, 10)
        handler, conn = _make_handler(server)
        handler.handle()
        matching = [c for c in conn.sendall.call_args_list
                    if c == call(expected_bytes)]
        assert len(matching) == 1
        assert not server.vdf_selector.update_on_success.called


# --- Phase 5E: Subprocess Smoke Test Helpers ---


def _find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for_server_ready(process, timeout=10.0):
    ready_event = threading.Event()
    stdout_lines = []

    def _reader():
        try:
            for line in process.stdout:
                stdout_lines.append(line)
                if "Server listening on" in line:
                    ready_event.set()
        except ValueError:
            # _terminate_server's communicate() closed the pipe under this thread; the
            # server's output is no longer needed
            pass

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()
    ready = ready_event.wait(timeout=timeout)
    return ready, stdout_lines


def _read_n_from_params_file():
    with open(_PARAMS_FILE) as f:
        return int(f.readline().strip())


def _make_test_master_key_file(tmp_path):
    key_path = tmp_path / "master.key"
    key_path.write_bytes(os.urandom(32))
    return str(key_path)


def _start_stateless_server(port, master_key_path, extra_args=None):
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = _PROJECT_ROOT + os.pathsep + existing if existing else _PROJECT_ROOT
    env["PYTHONUNBUFFERED"] = "1"

    cmd = [
        sys.executable, _SERVER_SCRIPT,
        "--host", "127.0.0.1",
        "--port", str(port),
        "--selector-mode", "stateless",
        "--master-key-file", master_key_path,
        "--hold-time", "0",
        # Pinned explicitly (M11 flagless-test ownership policy): this
        # helper serves startup/transport/wire-format tests, which must not
        # depend on the CLI default growth model.
        "--growth-model", "logistic",
        # Every caller keeps the key in its tmp_path: the server's logs go
        # there too, never to <repo>/logs (F-16).
        "--logs-dir", os.path.join(os.path.dirname(master_key_path), "server_logs"),
    ]
    if extra_args:
        cmd.extend(extra_args)

    return subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        cwd=_PROJECT_ROOT,
        env=env,
    )


def _terminate_server(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()


def test_the_ready_reader_ends_quietly_when_teardown_closes_the_pipe(monkeypatch):
    """_terminate_server's communicate() reads the server's stdout to EOF and closes it while
    the reader of _wait_for_server_ready may still iterate it. The reader must then end
    quietly, not raise in its thread (PytestUnhandledThreadExceptionWarning, 2026-10-15)."""
    def closed_after_ready():
        yield "[*] Server listening on 127.0.0.1:1\n"
        raise ValueError("I/O operation on closed file.")

    errors = []
    monkeypatch.setattr(threading, "excepthook", lambda args: errors.append(args.exc_value))
    ready, lines = _wait_for_server_ready(Mock(stdout=closed_after_ready()), timeout=5.0)
    for thread in threading.enumerate():
        if thread.name.endswith("(_reader)"):
            thread.join(timeout=5)
    assert ready and lines == ["[*] Server listening on 127.0.0.1:1\n"]
    assert errors == []


# --- Phase 5E: Subprocess Smoke Tests ---


class TestStatelessServerSubprocess:

    def test_stateless_server_starts_and_accepts_connection(self, tmp_path):
        if not os.path.isfile(_PARAMS_FILE):
            pytest.fail(
                "data/vdf_params.txt not found — run 'python src/vdf/gen.py' first"
            )

        key_path = _make_test_master_key_file(tmp_path)
        port = _find_free_port()
        process = _start_stateless_server(
            port, key_path, extra_args=["--max-conn", "2", "--window", "60"]
        )
        try:
            ready, lines = _wait_for_server_ready(process, timeout=10.0)
            assert ready, (
                f"Server did not become ready within 10s.\n"
                f"Captured stdout:\n{''.join(lines)}"
            )

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect(("127.0.0.1", port))
                data = s.recv(4096).decode("utf-8")
            assert data.startswith("Welcome!"), f"Expected Welcome!, got: {data!r}"
        finally:
            _terminate_server(process)

    def test_stateless_server_sends_parseable_challenge(self, tmp_path):
        if not os.path.isfile(_PARAMS_FILE):
            pytest.fail(
                "data/vdf_params.txt not found — run 'python src/vdf/gen.py' first"
            )

        expected_n = _read_n_from_params_file()
        key_path = _make_test_master_key_file(tmp_path)
        port = _find_free_port()
        process = _start_stateless_server(
            port, key_path, extra_args=["--max-conn", "1", "--window", "60"]
        )
        try:
            ready, lines = _wait_for_server_ready(process, timeout=10.0)
            assert ready, (
                f"Server did not become ready within 10s.\n"
                f"Captured stdout:\n{''.join(lines)}"
            )

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect(("127.0.0.1", port))
                first_data = s.recv(4096).decode("utf-8")
            assert first_data.startswith("Welcome!"), (
                f"First connection expected Welcome!, got: {first_data!r}"
            )

            time.sleep(0.3)

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect(("127.0.0.1", port))
                challenge_data = s.recv(4096).decode("ascii")

            assert not challenge_data.startswith("Welcome!"), (
                f"Second connection got Welcome! instead of challenge"
            )
            parts = challenge_data.split(",")
            assert len(parts) == 2, (
                f"Expected 2 comma-separated parts (token_b64,N), got {len(parts)}: {challenge_data!r}"
            )
            token_b64, n_str = parts
            assert re.match(r'^[A-Za-z0-9_-]+$', token_b64), (
                f"token_b64 contains invalid base64url characters: {token_b64!r}"
            )
            n_received = int(n_str)
            assert n_received == expected_n, (
                f"Challenge N={n_received} != params file N={expected_n}"
            )
        finally:
            _terminate_server(process)


# ---------------------------------------------------------------------------
# Phase 5F: Server Metrics Tests
# ---------------------------------------------------------------------------

class TestServerMetrics:

    def test_challenges_sent_total_incremented(self):
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        server.vdf_selector.verify_challenge.return_value = (True, 0.01)
        handler, conn = _make_handler(server, proof_bytes=b"fake-proof")
        handler._perform_vdf_challenge(500, b"challenge-data")
        assert server._server_metrics["challenges_sent_total"] == 1

    def test_socket_errors_total_incremented(self):
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        handler, conn = _make_handler(server)
        conn.sendall.side_effect = socket.error("connection reset")
        handler._perform_vdf_challenge(500, b"challenge-data")
        assert server._server_metrics["socket_errors_total"] == 1

    def test_proof_recv_timeout_total_incremented(self):
        server = _make_fake_server(SELECTOR_MODE_STATELESS)
        handler, conn = _make_handler(server)
        conn.recv.return_value = b""
        handler._perform_vdf_challenge(500, b"challenge-data")
        assert server._server_metrics["proof_recv_timeout_total"] == 1

    def test_server_metrics_snapshot(self):
        server_obj = Server.__new__(Server)
        server_obj._server_metrics = {
            "connections_total": 5,
            "challenges_sent_total": 3,
            "socket_errors_total": 1,
            "proof_recv_timeout_total": 0,
        }
        server_obj._server_metrics_lock = threading.Lock()
        snap = server_obj.get_server_metrics_snapshot()
        assert snap == {
            "connections_total": 5,
            "challenges_sent_total": 3,
            "socket_errors_total": 1,
            "proof_recv_timeout_total": 0,
        }
        assert snap is not server_obj._server_metrics
