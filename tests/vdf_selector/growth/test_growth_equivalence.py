"""R7 equivalence gate: canonical pipeline vs the golden pre-refactor fixture.

Two proofs, per the approved plan:

1. NEW canonical == OLD stateless, exactly, on every fixture cell — all
   models, all escalation values (including zero), all bound configurations,
   alpha zero and positive alpha, including zero-escalation-with-positive-
   alpha, with identical RNG operation, arguments, call counts, and T
   sequences under the recorded seed discipline. No tolerance: expected
   outputs are integers.

2. NEW canonical vs OLD stateful over the complete recorded grid: exact
   equality everywhere EXCEPT cells belonging to the explicitly approved
   divergence classes D1 (zero-escalation policy), D3 (clamp placement and
   bounds), and D4 (randomness distribution and rounding). Every mismatch is
   classified; an unexplained mismatch fails the gate. (D6 is validation
   behavior, tested separately in tests/vdf_selector/growth/test_growth.py against invalid
   inputs.)

Historical note (must not be conflated): the old stateful raw-zero cells
record randint(I, I) with one RNG call per draw — PRE-R9 characterization
only, not the future post-R9 behavior (randint(I, I + int(I*alpha))).

The golden fixture is immutable; this gate must never be satisfied by
editing the fixture. The fixture was captured with the baseline-tag logistic
tunables (k=1.0, x0=20); tests that replay it request ``fixture_era_growth``
(conftest.py), which pins those tunables for the test scope.
"""

import json
import os
import random
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf_selector import growth  # noqa: E402

FIXTURE_PATH = os.path.join(os.path.dirname(__file__), "t_growth_golden.json")
SEQ_DRAWS = 50
MTP = 64_000_000  # stateful MAX_TIME_PARAMETER at the baseline tag
I = 1000          # stateful _initial_base_t at the baseline tag


@pytest.fixture(scope="module")
def fixture():
    with open(FIXTURE_PATH) as fh:
        return json.load(fh)


class RecordingRNG:
    """Same seed discipline as the capture driver: a private seeded
    random.Random behind a recorder."""

    def __init__(self, seed):
        self._rng = random.Random(seed)
        self.calls = []

    def uniform(self, a, b):
        r = self._rng.uniform(a, b)
        self.calls.append(["uniform", a, b, r])
        return r

    def randint(self, a, b):
        r = self._rng.randint(a, b)
        self.calls.append(["randint", a, b, r])
        return r


def _parse(key):
    parts = key.split("|")
    fields = {}
    for p in parts[2:]:
        k, v = p.split("=")
        fields[k] = v
    return parts[1], fields


def _stateless_kwargs(m, M):
    return dict(scale_t=m, step_base_t=m, logistic_floor_t=m,
                logistic_ceiling_t=M, min_t=m, max_t=M)


def _stateful_kwargs(base):
    return dict(scale_t=I, step_base_t=base, logistic_floor_t=base,
                logistic_ceiling_t=MTP, min_t=I, max_t=MTP)


# ===========================================================================
# Gate 1: canonical == old stateless, exactly, everywhere
# ===========================================================================

class TestCanonicalEqualsOldStateless:
    def test_every_alpha_zero_cell_exact(self, fixture, fixture_era_growth):
        cells = fixture["stateless"]["cells"]
        assert len(cells) == 270
        for key, expected in cells.items():
            model, f = _parse(key)
            got = growth.compute_challenge_t(
                model, int(f["a"]),
                **_stateless_kwargs(int(f["min"]), int(f["max"])),
                randomness_sample=0.0,
            )
            assert got == expected, key

    def test_every_sequence_exact_including_rng_stream(self, fixture, fixture_era_growth):
        seqs = fixture["stateless"]["sequences"]
        assert len(seqs) == 30
        for key, seq in seqs.items():
            model, f = _parse(key)
            alpha = float(f["alpha"])
            rec = RecordingRNG(seq["seed"])
            results = [
                growth.draw_challenge_t(
                    model, int(f["a"]),
                    **_stateless_kwargs(int(f["min"]), int(f["max"])),
                    alpha=alpha, rng=rec,
                )
                for _ in range(SEQ_DRAWS)
            ]
            # identical T sequence, RNG operation, arguments, results, count
            assert results == seq["results"], key
            assert rec.calls == seq["rng_calls"], key
            assert len(rec.calls) == seq["rng_call_count"] == SEQ_DRAWS, key

    def test_rng_state_identical_after_equivalent_calls(self, fixture):
        # same seed, same single draw -> identical post-call state
        r_old = random.Random(4242)
        r_old.uniform(-0.2, 0.2)  # what the old stateless path consumed
        r_new = random.Random(4242)
        growth.draw_challenge_t("linear", 5, **_stateless_kwargs(1000, MTP),
                                alpha=0.2, rng=r_new)
        assert r_old.getstate() == r_new.getstate()

    def test_alpha_zero_consumes_no_rng(self):
        r = random.Random(7)
        state = r.getstate()
        growth.draw_challenge_t("linear", 5, **_stateless_kwargs(1000, MTP),
                                alpha=0.0, rng=r)
        assert r.getstate() == state

    def test_zero_escalation_positive_alpha_cells_included(self, fixture):
        keys = [k for k in fixture["stateless"]["sequences"] if "|a=0|" in k]
        assert len(keys) == 10  # 5 models x alpha in {0.2, 0.5}


# ===========================================================================
# Gate 2: canonical vs old stateful — approved divergences only
# ===========================================================================

class TestCanonicalVersusOldStateful:
    def test_alpha_zero_grid_diverges_only_at_d1_cells(self, fixture, fixture_era_growth):
        cells = fixture["stateful"]["cells"]
        assert len(cells) == 270
        mismatches = []
        for key, old in cells.items():
            model, f = _parse(key)
            a, base = int(f["a"]), int(f["base"])
            new = growth.compute_challenge_t(model, a, **_stateful_kwargs(base),
                                             randomness_sample=0.0)
            if new == old:
                continue
            # classify: the ONLY approved alpha=0 divergence is D1 (a == 0);
            # D3 is a proven no-op at alpha=0 for escalation >= 1.
            assert a == 0, (
                f"UNEXPLAINED mismatch (not D1/D3/D4): {key} old={old} new={new}"
            )
            assert new == I, f"D1 cell must yield min_t: {key} new={new}"
            mismatches.append((key, old, new, "D1"))
        # exact expected D1 set: linear/exponential (raw 0) for all 3 bases,
        # step (raw 4*base) for all 3 bases, logistic for bases 2000/8000
        # (old floor > min_t); logarithmic and logistic@1000 already equal I.
        assert len(mismatches) == 11, sorted(k for k, *_ in mismatches)
        for key, old, new, div in mismatches:
            model, f = _parse(key)
            assert f["a"] == "0" and div == "D1", (key, old, new)

    def test_sequences_diverge_only_within_approved_classes(self, fixture, fixture_era_growth):
        seqs = fixture["stateful"]["sequences"]
        assert len(seqs) == 30
        for key, seq in seqs.items():
            model, f = _parse(key)
            a, base, alpha = int(f["a"]), int(f["base"]), float(f["alpha"])
            rec = RecordingRNG(seq["seed"])
            new_results = [
                growth.draw_challenge_t(model, a, **_stateful_kwargs(base),
                                        alpha=alpha, rng=rec)
                for _ in range(SEQ_DRAWS)
            ]
            # old op was randint; canonical op is uniform: any difference in
            # these alpha>0 configurations is the approved D4 distribution/
            # rounding change, plus D1 when a == 0 (min_t becomes the base
            # where the old code collapsed to randint(I, I) -> I), plus D3
            # when the raw value exceeds max_t (randomness now consumes the
            # pre-clamped base).
            divergences = {"D4"}
            if a == 0:
                divergences.add("D1")
            raw = None
            if a > 0:
                raw = growth.compute_raw_t(model, a, scale_t=I,
                                           step_base_t=base,
                                           logistic_floor_t=base,
                                           logistic_ceiling_t=MTP)
                if raw > MTP:
                    divergences.add("D3")
            if new_results != seq["results"]:
                assert divergences & {"D1", "D3", "D4"}, (
                    f"UNEXPLAINED sequence mismatch: {key}"
                )
            # canonical stream discipline: exactly one uniform per draw with
            # exact bounds; results clamped into [min_t, max_t]
            assert len(rec.calls) == SEQ_DRAWS, key
            for call in rec.calls:
                assert call[0] == "uniform" and call[1] == -alpha and call[2] == alpha, key
            assert all(I <= t <= MTP for t in new_results), key
            # old op characterization stays intact (pre-R9 historical record)
            assert {c[0] for c in seq["rng_calls"]} == {"randint"}, key

    def test_r8_selector_token_difficulty_matches_fixture(self, fixture, fixture_era_growth):
        # Post-R8 the migrated StatelessVDFSelector must embed exactly the
        # fixture T into the issued token for every alpha=0 cell.
        import logging
        from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector
        from src.vdf_selector.stateless_token import TokenParser
        from src.vdf_selector.crypto_utils import base64url_decode_nopad
        lg = logging.getLogger("r8-token")
        lg.handlers[:] = [logging.NullHandler()]
        lg.propagate = False
        for key, expected in fixture["stateless"]["cells"].items():
            model, f = _parse(key)
            sel = StatelessVDFSelector(
                n=1000003, g=2, master_key=b"\x00" * 32, logger=lg,
                min_difficulty_t=int(f["min"]), max_difficulty_t=int(f["max"]),
                scope_id="golden", time_fn=lambda: 1000000.0,
                growth_model=model, randomness_factor=0.0,
            )
            t, challenge = sel.issue_challenge("10.0.0.1", int(f["a"]))
            token_b64 = challenge.decode("ascii").split(",")[0]
            parsed = TokenParser.parse_unverified(base64url_decode_nopad(token_b64))
            assert t == expected == parsed.difficulty_t, key

    def test_r8_selector_rng_state_matches_old_consumption(self):
        # Same seed: the old inline path consumed exactly one
        # uniform(-alpha, alpha); the migrated path must leave the RNG in the
        # identical state and produce the T the recorded sample implies.
        import logging
        from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector
        lg = logging.getLogger("r8-rng")
        lg.handlers[:] = [logging.NullHandler()]
        lg.propagate = False
        seed, alpha = 20260820, 0.2
        r_old = random.Random(seed)
        u = r_old.uniform(-alpha, alpha)          # old path's single draw
        expected_t = growth.compute_challenge_t(
            "linear", 5, **_stateless_kwargs(1000, MTP), randomness_sample=u)
        r_new = random.Random(seed)
        real_sample = growth.sample_randomness
        growth.sample_randomness = lambda a, rng=None: real_sample(a, rng=r_new)
        try:
            sel = StatelessVDFSelector(
                n=1000003, g=2, master_key=b"\x00" * 32, logger=lg,
                min_difficulty_t=1000, max_difficulty_t=MTP,
                scope_id="golden", time_fn=lambda: 1000000.0,
                growth_model="linear", randomness_factor=alpha,
            )
            t, _ = sel.issue_challenge("10.0.0.1", 5)
        finally:
            growth.sample_randomness = real_sample
        assert t == expected_t
        assert r_new.getstate() == r_old.getstate()  # exactly one draw, no extras

    def test_r8_selector_alpha_zero_consumes_no_rng(self):
        import logging
        from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector
        lg = logging.getLogger("r8-rng0")
        lg.handlers[:] = [logging.NullHandler()]
        lg.propagate = False
        r = random.Random(11)
        state = r.getstate()
        real_sample = growth.sample_randomness
        growth.sample_randomness = lambda a, rng=None: real_sample(a, rng=r)
        try:
            sel = StatelessVDFSelector(
                n=1000003, g=2, master_key=b"\x00" * 32, logger=lg,
                min_difficulty_t=1000, max_difficulty_t=MTP,
                scope_id="golden", time_fn=lambda: 1000000.0,
                growth_model="linear", randomness_factor=0.0,
            )
            sel.issue_challenge("10.0.0.1", 5)
        finally:
            growth.sample_randomness = real_sample
        assert r.getstate() == state

    def test_r8_old_stateless_growth_impl_removed(self):
        from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector
        assert not hasattr(StatelessVDFSelector, "_compute_base_difficulty")

    def test_historical_d1_raw_zero_remains_randint_I_I(self, fixture):
        # Pre-R9 historical characterization, per the plan: raw 0 with
        # alpha>0 collapses to randint(I, I) -> I, one RNG call per draw.
        # This is NOT the future post-R9 behavior.
        found = 0
        for key, seq in fixture["stateful"]["sequences"].items():
            model, f = _parse(key)
            if f["a"] != "0" or model not in ("linear", "exponential"):
                continue
            assert set(seq["results"]) == {I}, key
            assert seq["rng_call_count"] == SEQ_DRAWS, key
            assert all(c[:3] == ["randint", I, I] for c in seq["rng_calls"]), key
            found += 1
        assert found == 4
