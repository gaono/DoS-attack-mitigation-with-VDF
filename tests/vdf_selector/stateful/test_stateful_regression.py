"""
Phase 7 — Stateful behavior regression tests.

Verify that adding stateless mode did not change the original stateful
StatefulVDFSelector behavior.  Prefer behavior-level assertions over mock-heavy
implementation-detail checks.  Mock only at stable routing boundaries
(which selector class is instantiated, whether master key loading is
invoked).
"""

import logging
import threading
from unittest.mock import Mock, patch

import pytest

from src.vdf import wesolowski_library as vdf_lib
from src.vdf_selector.stateful_vdf_selector import (
    DEFAULT_INITIAL_BASE_T,
    LOAD_THRESHOLD_HIGH,
    LOAD_THRESHOLD_LOW,
    MAX_BASE_T_MULTIPLIER,
    MAX_TIME_PARAMETER,
    StatefulVDFSelector,
)
from src.dos.constants import (
    DEFAULT_SELECTOR_MODE,
    SELECTOR_MODE_STATEFUL,
    SELECTOR_MODE_STATELESS,
)

# ---------------------------------------------------------------------------
# Small VDF parameters for fast tests
# ---------------------------------------------------------------------------
_TEST_N_BITS = 64
_TEST_T = 5


def _generate_small_params():
    prime_len = _TEST_N_BITS // 2
    n = vdf_lib.generate_rsa_modulus_for_setup(prime_len)
    g = 2
    return n, g


def _make_logger():
    logger = logging.getLogger(f"test_stateful_regression.{id(object())}")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()
    logger.propagate = False
    return logger


def _make_selector(n, g, *, growth_model="logistic", randomness_factor=0.0):
    return StatefulVDFSelector(
        n=n, g=g, logger=_make_logger(),
        growth_model=growth_model, randomness_factor=randomness_factor,
    )


# ---------------------------------------------------------------------------
# Module-level fixtures (generated once, reused across tests)
# ---------------------------------------------------------------------------
_N, _G = _generate_small_params()


# ===========================================================================
class TestStatefulBehaviorRegression:
    """Stateful StatefulVDFSelector behavior must remain unchanged after stateless
    additions."""

    # --- 1. Default mode ---------------------------------------------------

    def test_default_selector_mode_is_stateful(self):
        from src.dos.detection_server import build_arg_parser
        parser = build_arg_parser()
        args = parser.parse_args([])
        assert args.selector_mode == SELECTOR_MODE_STATEFUL

    # --- 2. Wire format ----------------------------------------------------

    def test_stateful_challenge_wire_format_is_three_fields(self):
        sel = _make_selector(_N, _G)
        t, challenge_bytes = sel.generate_challenge("10.0.0.1", 5)
        assert challenge_bytes is not None
        parts = challenge_bytes.decode("utf-8").split(",")
        assert len(parts) == 3, f"Expected 3 comma-separated fields, got {len(parts)}"
        n_val, g_val, t_val = int(parts[0]), int(parts[1]), int(parts[2])
        assert n_val == _N
        assert g_val == _G
        assert t_val == t

    def test_stateful_proof_wire_format_is_five_fields(self):
        sel = _make_selector(_N, _G)
        proof_bytes = f"{_N},{_G},{_TEST_T},42,99".encode("utf-8")
        result = sel.parse_proof(proof_bytes)
        assert result is not None
        assert len(result) == 5
        assert result == (_N, _G, _TEST_T, 42, 99)

    # --- 3. Real VDF E2E ---------------------------------------------------

    def test_stateful_valid_proof_accepted(self):
        sel = _make_selector(_N, _G)
        challenge_t, challenge_bytes = sel.generate_challenge("10.0.0.1", 5)
        y = vdf_lib.evaluate_vdf(_N, _G, challenge_t)
        pi, _ = vdf_lib.generate_wesolowski_proof(_N, _G, challenge_t, y)
        proof_bytes = f"{_N},{_G},{challenge_t},{y},{pi}".encode("utf-8")
        parsed = sel.parse_proof(proof_bytes)
        assert parsed is not None
        assert sel.verify_proof(challenge_t, parsed, challenge_input=_G) is True

    def test_stateful_invalid_proof_rejected(self):
        sel = _make_selector(_N, _G)
        challenge_t, _ = sel.generate_challenge("10.0.0.1", 5)
        wrong_y = 42
        wrong_pi = 99
        proof_bytes = f"{_N},{_G},{challenge_t},{wrong_y},{wrong_pi}".encode("utf-8")
        parsed = sel.parse_proof(proof_bytes)
        assert parsed is not None
        assert sel.verify_proof(challenge_t, parsed) is False

    # --- 4. Routing boundaries (mocked) ------------------------------------

    def test_stateless_selector_not_instantiated_in_default_mode(self, tmp_path):
        with patch(
            "src.dos.detection_server.StatelessVDFSelector",
            side_effect=AssertionError("StatelessVDFSelector should not be used"),
        ), patch(
            "src.dos.detection_server.StatefulVDFSelector.from_file",
            return_value=Mock(),
        ), patch(
            "src.dos.detection_server.setup_logging",
            return_value=(Mock(), Mock(), Mock()),
        ), patch(
            "src.dos.detection_server.ConnectionState",
            return_value=Mock(),
        ):
            from src.dos.detection_server import Server
            server = Server(
                "127.0.0.1", 0, 10, 5, "logistic", 0.0, 30,
                selector_mode=SELECTOR_MODE_STATEFUL,
                logs_dir=str(tmp_path / "server_logs"),
            )
            assert server.selector_mode == SELECTOR_MODE_STATEFUL

    def test_master_key_not_loaded_in_stateful_mode(self, tmp_path):
        with patch(
            "src.dos.detection_server.load_master_key",
            side_effect=AssertionError("load_master_key should not be called"),
        ), patch(
            "src.dos.detection_server.StatefulVDFSelector.from_file",
            return_value=Mock(),
        ), patch(
            "src.dos.detection_server.setup_logging",
            return_value=(Mock(), Mock(), Mock()),
        ), patch(
            "src.dos.detection_server.ConnectionState",
            return_value=Mock(),
        ):
            from src.dos.detection_server import Server
            server = Server(
                "127.0.0.1", 0, 10, 5, "logistic", 0.0, 30,
                selector_mode=SELECTOR_MODE_STATEFUL,
                logs_dir=str(tmp_path / "server_logs"),
            )
            assert server.selector_mode == SELECTOR_MODE_STATEFUL

    # --- 5. Growth models --------------------------------------------------

    def test_stateful_growth_models_available(self):
        models = ["linear", "exponential", "step", "logarithmic", "logistic"]
        for model in models:
            sel = _make_selector(_N, _G, growth_model=model)
            t, challenge = sel.generate_challenge("10.0.0.1", 5)
            assert t > 0, f"growth_model={model} returned t={t}"
            assert challenge is not None

    # --- 6. Adaptive difficulty --------------------------------------------

    def test_stateful_adaptive_difficulty_unchanged(self):
        sel = _make_selector(_N, _G)
        initial = sel._current_base_t
        assert initial == DEFAULT_INITIAL_BASE_T

        sel.adjust_base_difficulty(LOAD_THRESHOLD_HIGH + 1)
        assert sel._current_base_t > initial

        max_base = DEFAULT_INITIAL_BASE_T * MAX_BASE_T_MULTIPLIER
        for _ in range(20):
            sel.adjust_base_difficulty(LOAD_THRESHOLD_HIGH + 1)
        assert sel._current_base_t <= max_base

        for _ in range(20):
            sel.adjust_base_difficulty(LOAD_THRESHOLD_LOW - 1)
        assert sel._current_base_t == DEFAULT_INITIAL_BASE_T

    # --- 7. Per-IP tracking ------------------------------------------------

    def test_stateful_per_ip_tracking_unchanged(self):
        sel = _make_selector(_N, _G, growth_model="linear")
        ip = "10.0.0.1"

        t1, _ = sel.generate_challenge(ip, 1)
        t2, _ = sel.generate_challenge(ip, 5)
        t3, _ = sel.generate_challenge(ip, 10)
        assert t1 <= t2 <= t3

        sel.update_on_success(ip)
        t_after_reset, _ = sel.generate_challenge(ip, 1)
        assert t_after_reset <= t1
