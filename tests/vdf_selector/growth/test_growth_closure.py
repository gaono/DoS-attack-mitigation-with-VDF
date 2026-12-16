"""Gate B: independent closure condition of the T-growth refactor.

Identical complete inputs must produce identical integer T, regardless of
whether the call originated from the stateful or the stateless selector.

Deliberately independent of the seven-role spy assertions in
tests/test_growth_architecture.py: this gate does NOT reuse an
expected-binding dictionary. It captures the ACTUAL arguments each selector
supplies at runtime, normalizes both captures to explicit complete inputs
plus an explicit randomness sample, invokes the pure canonical computation
separately for both, and compares exact integer outputs — so a wrong caller
binding shows up as a closure mismatch even if a spy expectation elsewhere
were wrong too.
"""

import logging
import os
import random
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf_selector import growth  # noqa: E402
from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector  # noqa: E402
from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector  # noqa: E402

N, G = 1000003, 2
MODELS = ["linear", "exponential", "step", "logarithmic", "logistic"]
ESCALATIONS = [0, 1, 2, 5, 9, 10, 11, 19, 20, 21, 29, 30, 31, 50, 100, 710, 1000, 10**6]
SAMPLES = [-0.3, 0.0, 0.3]
ROLE_KEYS = ("scale_t", "step_base_t", "logistic_floor_t",
             "logistic_ceiling_t", "min_t", "max_t")


def _make_logger(name):
    lg = logging.getLogger(f"test-closure-{name}")
    lg.handlers[:] = [logging.NullHandler()]
    lg.propagate = False
    lg.setLevel(logging.CRITICAL)
    return lg


def _capture_bindings(drive, monkeypatch):
    """Run `drive()` with a spy on growth.draw_challenge_t and return the
    ACTUAL (model, escalation, kwargs) the selector supplied."""
    captured = []

    def spy(model, escalation, **kwargs):
        captured.append((model, escalation, dict(kwargs)))
        return 1000  # placeholder; T value irrelevant for capture

    monkeypatch.setattr(growth, "draw_challenge_t", spy)
    drive()
    assert len(captured) == 1
    return captured[0]


def _stateful_capture(model, escalation, base, monkeypatch):
    sel = StatefulVDFSelector(n=N, g=G, logger=_make_logger("sf"),
                      growth_model=model, randomness_factor=0.0)
    sel._current_base_t = base
    return _capture_bindings(
        lambda: sel.generate_challenge("10.0.0.1", escalation), monkeypatch)


def _stateless_capture(model, escalation, m, M, monkeypatch):
    sel = StatelessVDFSelector(
        n=N, g=G, master_key=b"\x00" * 32, logger=_make_logger("sl"),
        min_difficulty_t=m, max_difficulty_t=M,
        scope_id="closure", time_fn=lambda: 1000000.0,
        growth_model=model, randomness_factor=0.0,
    )
    return _capture_bindings(
        lambda: sel.issue_challenge("10.0.0.1", escalation), monkeypatch)


def _pure(model, escalation, kwargs, sample):
    inputs = {k: kwargs[k] for k in ROLE_KEYS}
    return growth.compute_challenge_t(model, escalation,
                                      randomness_sample=sample, **inputs)


class TestClosureCondition:
    def test_identical_complete_inputs_produce_identical_t(self, monkeypatch):
        # Stateful at initial adaptive base 5000 binds exactly the same
        # complete inputs as stateless (5000, 5_000_000): the closure
        # condition demands byte-equal integer T for every cell.
        identical_cells = 0
        mismatches = []
        for model in MODELS:
            for a in ESCALATIONS:
                mf, ef, kf = _stateful_capture(model, a, 5000, monkeypatch)
                ml, el, kl = _stateless_capture(model, a, 5000, 5_000_000,
                                                monkeypatch)
                # normalize: both captures reduced to explicit complete inputs
                assert (mf, ef) == (ml, el) == (model, a)
                complete_f = {k: kf[k] for k in ROLE_KEYS}
                complete_l = {k: kl[k] for k in ROLE_KEYS}
                assert complete_f == complete_l, (model, a)  # identical inputs
                for s in SAMPLES:
                    t_f = _pure(mf, ef, kf, s)
                    t_l = _pure(ml, el, kl, s)
                    identical_cells += 1
                    if t_f != t_l:
                        mismatches.append((model, a, s, t_f, t_l))
        assert identical_cells == len(MODELS) * len(ESCALATIONS) * len(SAMPLES) == 270
        assert mismatches == [], mismatches

    def test_differing_bindings_differ_only_in_binding_fields(self, monkeypatch):
        # Stateful with a moved adaptive base (2000/8000) vs stateless
        # (1000, 64e6): the ONLY differing complete-input fields may be
        # step_base_t and logistic_floor_t (D2, adaptive base as explicit
        # input). Forcing those fields equal must erase every output
        # difference — proving no difference originates anywhere but the
        # bindings themselves.
        differing_cells = 0
        explained = 0
        field_reports = set()
        for base in (2000, 8000):
            for model in MODELS:
                for a in ESCALATIONS:
                    mf, ef, kf = _stateful_capture(model, a, base, monkeypatch)
                    ml, el, kl = _stateless_capture(model, a, 5000, 5_000_000,
                                                    monkeypatch)
                    diff_fields = {k for k in ROLE_KEYS if kf[k] != kl[k]}
                    assert diff_fields == {"step_base_t", "logistic_floor_t"}, \
                        (model, a, base, diff_fields)
                    field_reports.add(
                        (f"step_base_t: {kf['step_base_t']} vs {kl['step_base_t']}",
                         f"logistic_floor_t: {kf['logistic_floor_t']} vs "
                         f"{kl['logistic_floor_t']}"))
                    for s in SAMPLES:
                        differing_cells += 1
                        t_f = _pure(mf, ef, kf, s)
                        # force the differing fields equal -> outputs must equal
                        forced = dict(kf)
                        forced["step_base_t"] = kl["step_base_t"]
                        forced["logistic_floor_t"] = kl["logistic_floor_t"]
                        t_forced = _pure(mf, ef, forced, s)
                        t_l = _pure(ml, el, kl, s)
                        assert t_forced == t_l, (model, a, base, s)
                        explained += 1
        assert differing_cells == 2 * len(MODELS) * len(ESCALATIONS) * len(SAMPLES) == 540
        assert explained == differing_cells
        assert field_reports == {
            ("step_base_t: 2000 vs 5000", "logistic_floor_t: 2000 vs 5000"),
            ("step_base_t: 8000 vs 5000", "logistic_floor_t: 8000 vs 5000"),
        }

    def test_rng_adapter_closure_same_seed_same_sample_same_t(self):
        # RNG-adapter form: isolated RNG objects with identical initial
        # state must draw the same sample and yield the same T on both
        # canonical paths (never comparing independently sampled global-RNG
        # results).
        for seed in (7, 99):
            for alpha in (0.2, 0.5):
                r1, r2 = random.Random(seed), random.Random(seed)
                kwargs = dict(scale_t=5000, step_base_t=5000,
                              logistic_floor_t=5000,
                              logistic_ceiling_t=5_000_000,
                              min_t=5000, max_t=5_000_000)
                t1 = growth.draw_challenge_t("linear", 7, alpha=alpha,
                                             rng=r1, **kwargs)
                t2 = growth.draw_challenge_t("linear", 7, alpha=alpha,
                                             rng=r2, **kwargs)
                assert t1 == t2
                assert r1.getstate() == r2.getstate()

    def test_selector_level_t_reaches_output_unchanged(self, monkeypatch):
        # Separately from the pure-path comparison: the returned canonical T
        # reaches challenge construction unchanged in both selectors
        # (sentinel form; complements the architecture gate).
        monkeypatch.setattr(growth, "draw_challenge_t", lambda *a, **k: 31337)
        sf = StatefulVDFSelector(n=N, g=G, logger=_make_logger("sfo"),
                         growth_model="linear", randomness_factor=0.0)
        t, payload = sf.generate_challenge("10.0.0.1", 3)
        assert t == 31337 and payload == f"{N},{G},31337".encode()
        sl = StatelessVDFSelector(
            n=N, g=G, master_key=b"\x00" * 32, logger=_make_logger("slo"),
            min_difficulty_t=5000, max_difficulty_t=5_000_000,
            scope_id="closure", time_fn=lambda: 1000000.0,
            growth_model="linear", randomness_factor=0.0,
        )
        t2, _ = sl.issue_challenge("10.0.0.1", 3)
        assert t2 == 31337
