"""Architecture gate: both selectors compute T exclusively through the one
canonical entry point growth.draw_challenge_t (module-object access), with
no duplicated formulas and no post-processing of the returned T."""

import logging
import os
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf_selector import growth  # noqa: E402
from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector, MAX_TIME_PARAMETER  # noqa: E402
from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector  # noqa: E402
from src.vdf_selector.stateless_token import TokenParser  # noqa: E402
from src.vdf_selector.crypto_utils import base64url_decode_nopad  # noqa: E402

N, G = 1000003, 2
SENTINEL = 424242


def _make_logger(name="arch"):
    lg = logging.getLogger(f"test-arch-{name}")
    lg.handlers[:] = [logging.NullHandler()]
    lg.propagate = False
    lg.setLevel(logging.CRITICAL)
    return lg


def _stateful():
    return StatefulVDFSelector(n=N, g=G, logger=_make_logger("sf"),
                       growth_model="logistic", randomness_factor=0.0)


def _stateless():
    return StatelessVDFSelector(
        n=N, g=G, master_key=b"\x00" * 32, logger=_make_logger("sl"),
        min_difficulty_t=5000, max_difficulty_t=5_000_000,
        scope_id="arch", time_fn=lambda: 1000000.0,
        growth_model="logistic", randomness_factor=0.0,
    )


class TestSharedCanonicalEntryPoint:
    def test_single_monkeypatch_intercepts_both_selectors(self, monkeypatch):
        calls = []

        def sentinel_draw(model, escalation, **kwargs):
            calls.append((model, escalation, kwargs))
            return SENTINEL

        monkeypatch.setattr(growth, "draw_challenge_t", sentinel_draw)
        t_sf, _ = _stateful().generate_challenge("10.0.0.1", 5)
        t_sl, _ = _stateless().issue_challenge("10.0.0.1", 5)
        assert t_sf == SENTINEL and t_sl == SENTINEL
        assert len(calls) == 2  # one patch, both callers intercepted

    def test_sentinel_reaches_stateful_challenge_bytes_unchanged(self, monkeypatch):
        monkeypatch.setattr(growth, "draw_challenge_t",
                            lambda *a, **k: SENTINEL)
        t, payload = _stateful().generate_challenge("10.0.0.1", 5)
        assert t == SENTINEL
        assert payload == f"{N},{G},{SENTINEL}".encode()

    def test_sentinel_reaches_stateless_token_unchanged(self, monkeypatch):
        monkeypatch.setattr(growth, "draw_challenge_t",
                            lambda *a, **k: SENTINEL)
        t, challenge = _stateless().issue_challenge("10.0.0.1", 5)
        assert t == SENTINEL
        token_b64 = challenge.decode("ascii").split(",")[0]
        parsed = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
        assert parsed.difficulty_t == SENTINEL

    def test_stateful_seven_role_bindings(self, monkeypatch):
        captured = {}

        def spy(model, escalation, **kwargs):
            captured.update(kwargs, model=model, escalation=escalation)
            return 1000

        monkeypatch.setattr(growth, "draw_challenge_t", spy)
        sel = _stateful()
        sel._current_base_t = 4000  # adaptive base moved
        sel.generate_challenge("10.0.0.1", 7)
        assert captured == dict(
            model="logistic", escalation=7,
            scale_t=5000, step_base_t=4000, logistic_floor_t=4000,
            logistic_ceiling_t=MAX_TIME_PARAMETER,
            min_t=5000, max_t=MAX_TIME_PARAMETER, alpha=0.0,
        )

    def test_stateless_seven_role_bindings(self, monkeypatch):
        captured = {}

        def spy(model, escalation, **kwargs):
            captured.update(kwargs, model=model, escalation=escalation)
            return 1000

        monkeypatch.setattr(growth, "draw_challenge_t", spy)
        sel = StatelessVDFSelector(
            n=N, g=G, master_key=b"\x00" * 32, logger=_make_logger("slb"),
            min_difficulty_t=100, max_difficulty_t=1_000_000,
            scope_id="arch", time_fn=lambda: 1000000.0,
            growth_model="step", randomness_factor=0.2,
        )
        sel.issue_challenge("10.0.0.1", 9)
        assert captured == dict(
            model="step", escalation=9,
            scale_t=100, step_base_t=100, logistic_floor_t=100,
            logistic_ceiling_t=1_000_000,
            min_t=100, max_t=1_000_000, alpha=0.2,
        )


class TestOldHelperExtinction:
    def test_stateful_model_helpers_absent(self):
        for name in ("_linear_growth", "_exponential_growth",
                     "_step_function_growth", "_logarithmic_growth",
                     "_logistic_growth"):
            assert not hasattr(StatefulVDFSelector, name), name

    def test_stateful_randomness_helper_absent(self):
        assert not hasattr(StatefulVDFSelector, "_apply_randomness")

    def test_stateless_base_difficulty_helper_absent(self):
        assert not hasattr(StatelessVDFSelector, "_compute_base_difficulty")


class TestSecondaryTokenScan:
    def test_math_exp_and_log_only_in_growth_module(self):
        src_dir = os.path.join(PROJECT_ROOT, "src")
        offenders = []
        for root, _dirs, files in os.walk(src_dir):
            for fn in files:
                if not fn.endswith(".py"):
                    continue
                path = os.path.join(root, fn)
                with open(path) as fh:
                    text = fh.read()
                if ("math.exp" in text or "math.log" in text) and \
                        not path.endswith(os.path.join("vdf_selector", "growth.py")):
                    offenders.append(os.path.relpath(path, PROJECT_ROOT))
        assert offenders == []
