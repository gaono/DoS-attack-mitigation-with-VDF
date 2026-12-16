"""Replay of the measurement-tag golden fixture against the current tree.

``t_growth_golden_exp123.json`` was captured by ``capture_t_golden.py`` from a
clean worktree of the tag ``measurements-exp123`` (``ae57d1b``), the revision
that produced the frozen Experiment 1-3 measurements. Unlike the pre-refactor
fixture (``t_growth_golden.json``, replayed under fixture-era constants), this
one records the canonical pipeline with the constants in force today
(DEFAULT_INITIAL_BASE_T=5000, LOGISTIC_X0=10), so every cell and every
randomized sequence of BOTH selectors must replay exactly on HEAD with no
constant pinning. Any mismatch means the difficulty a client would be issued
has drifted from the measured revision.

The fixture is immutable; never edit it to make a refactor pass. Re-capture a
new file from a new tag instead.
"""

import hashlib
import json
import logging
import os
import random
import subprocess
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf_selector import growth  # noqa: E402
from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector  # noqa: E402
from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector  # noqa: E402

FIXTURE_PATH = os.path.join(os.path.dirname(__file__), "t_growth_golden_exp123.json")
SOURCE_TAG = "measurements-exp123"
N, G = 1000003, 2
SEQ_DRAWS = 50
EXPECTED_CELLS = 270       # 5 models x 3 bases/bounds x 18 escalations
EXPECTED_SEQUENCES = 30    # 5 models x 3 escalations x 2 alphas


@pytest.fixture(scope="module")
def fixture():
    with open(FIXTURE_PATH) as fh:
        return json.load(fh)


def _make_logger():
    lg = logging.getLogger("golden-replay-exp123")
    lg.handlers[:] = [logging.NullHandler()]
    lg.propagate = False
    lg.setLevel(logging.CRITICAL)
    return lg


class RecordingRNG:
    """Mirror of the capture driver's recorder."""

    def __init__(self, seed):
        self._rng = random.Random(seed)
        self.calls = []

    def randint(self, a, b):
        r = self._rng.randint(a, b)
        self.calls.append(["randint", a, b, r])
        return r

    def uniform(self, a, b):
        r = self._rng.uniform(a, b)
        self.calls.append(["uniform", a, b, r])
        return r


def _parse(key):
    parts = key.split("|")
    fields = {}
    for p in parts[2:]:
        k, v = p.split("=")
        fields[k] = v
    return parts[0], parts[1], fields


def _stateful(model, alpha, base):
    sel = StatefulVDFSelector(n=N, g=G, logger=_make_logger(),
                              growth_model=model, randomness_factor=alpha)
    sel._current_base_t = base
    return sel


def _stateless(model, alpha, m, M):
    return StatelessVDFSelector(
        n=N, g=G, master_key=b"\x00" * 32, logger=_make_logger(),
        min_difficulty_t=m, max_difficulty_t=M,
        scope_id="golden", policy_version=1, parameter_version=1,
        time_fn=lambda: 1000000.0,
        growth_model=model, randomness_factor=alpha,
    )


@pytest.fixture
def recorded_growth_rng(monkeypatch):
    """Route growth.sample_randomness through a seeded recorder, exactly as the
    capture driver's ``install_recorder`` does for post-refactor trees."""
    real = growth.sample_randomness

    def install(seed):
        rec = RecordingRNG(seed)
        monkeypatch.setattr(growth, "sample_randomness",
                            lambda alpha, rng=None, _rec=rec: real(alpha, rng=_rec))
        return rec

    return install


# ---------------------------------------------------------------------------
# Schema and provenance
# ---------------------------------------------------------------------------

class TestFixtureSchema:
    def test_schema_and_metadata(self, fixture):
        assert fixture["schema_version"] == 1
        for k in ("source_commit", "source_tag", "capture_driver_sha256",
                  "python_version", "platform", "vdf_params_sha256", "modules"):
            assert k in fixture, k
        assert fixture["source_tag"] == SOURCE_TAG
        assert fixture["source_commit"].startswith("ae57d1b")

    def test_module_checksums_match_the_tag(self, fixture):
        probe = subprocess.run(
            ["git", "-C", PROJECT_ROOT, "rev-parse", "--verify", f"{SOURCE_TAG}^{{commit}}"],
            capture_output=True, text=True)
        if probe.returncode != 0:
            pytest.skip("git repository / measurement tag unavailable")
        assert probe.stdout.strip() == fixture["source_commit"]
        for name, info in fixture["modules"].items():
            assert info["file"].replace(os.sep, "/").startswith("src/"), name
            blob = subprocess.run(["git", "-C", PROJECT_ROOT, "show", f"{SOURCE_TAG}:{info['file']}"],
                                  capture_output=True)
            assert blob.returncode == 0, (name, blob.stderr)
            assert hashlib.sha256(blob.stdout).hexdigest() == info["sha256"], name

    def test_growth_module_unchanged_since_the_tag(self, fixture):
        # The difficulty pipeline both arms import must be byte-identical to the
        # measured revision; a change here requires a new fixture, not an edit.
        info = fixture["modules"]["src.vdf_selector.growth"]
        with open(os.path.join(PROJECT_ROOT, info["file"]), "rb") as fh:
            assert hashlib.sha256(fh.read()).hexdigest() == info["sha256"]

    def test_vdf_params_checksum_matches(self, fixture):
        path = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
        if not os.path.exists(path):
            pytest.skip("data/vdf_params.txt not present")
        with open(path, "rb") as fh:
            assert hashlib.sha256(fh.read()).hexdigest() == fixture["vdf_params_sha256"]

    def test_cell_and_sequence_counts(self, fixture):
        assert len(fixture["stateful"]["cells"]) == EXPECTED_CELLS
        assert len(fixture["stateless"]["cells"]) == EXPECTED_CELLS
        assert len(fixture["stateful"]["sequences"]) == EXPECTED_SEQUENCES
        assert len(fixture["stateless"]["sequences"]) == EXPECTED_SEQUENCES

    def test_current_constants_are_the_fixture_era(self):
        # Documents why no constant pinning is needed for this fixture.
        assert growth.LOGISTIC_X0 == 10 and growth.LOGISTIC_K == 1.0
        assert growth.DEFAULT_INITIAL_BASE_T == 5000


# ---------------------------------------------------------------------------
# alpha == 0 replay (deterministic, no RNG involved)
# ---------------------------------------------------------------------------

class TestAlphaZeroReplay:
    def test_stateful_cells_replay_exactly(self, fixture):
        for key, expected in fixture["stateful"]["cells"].items():
            _, model, f = _parse(key)
            t, payload = _stateful(model, 0.0, int(f["base"])).generate_challenge(
                "10.0.0.1", int(f["a"]))
            assert t == expected, key

    def test_stateless_cells_replay_exactly(self, fixture):
        for key, expected in fixture["stateless"]["cells"].items():
            _, model, f = _parse(key)
            t, _ = _stateless(model, 0.0, int(f["min"]), int(f["max"])).issue_challenge(
                "10.0.0.1", int(f["a"]))
            assert t == expected, key


# ---------------------------------------------------------------------------
# alpha > 0 sequence replay (seeded recorder, exact results + RNG metadata)
# ---------------------------------------------------------------------------

class TestSequenceReplay:
    def test_stateful_sequences_replay_exactly(self, fixture, recorded_growth_rng):
        for key, seq in fixture["stateful"]["sequences"].items():
            _, model, f = _parse(key)
            rec = recorded_growth_rng(seq["seed"])
            sel = _stateful(model, float(f["alpha"]), int(f["base"]))
            results = [sel.generate_challenge("10.0.0.1", int(f["a"]))[0] for _ in range(SEQ_DRAWS)]
            assert results == seq["results"], key
            assert rec.calls == seq["rng_calls"], key
            assert len(rec.calls) == seq["rng_call_count"] == SEQ_DRAWS, key

    def test_stateless_sequences_replay_exactly(self, fixture, recorded_growth_rng):
        for key, seq in fixture["stateless"]["sequences"].items():
            _, model, f = _parse(key)
            rec = recorded_growth_rng(seq["seed"])
            sel = _stateless(model, float(f["alpha"]), int(f["min"]), int(f["max"]))
            results = [sel.issue_challenge("10.0.0.1", int(f["a"]))[0] for _ in range(SEQ_DRAWS)]
            assert results == seq["results"], key
            assert rec.calls == seq["rng_calls"], key
            assert len(rec.calls) == seq["rng_call_count"] == SEQ_DRAWS, key

    def test_canonical_rng_discipline(self, fixture):
        # one uniform(-alpha, alpha) per draw for both selectors at this revision
        for arm in ("stateful", "stateless"):
            for key, seq in fixture[arm]["sequences"].items():
                _, _, f = _parse(key)
                alpha = float(f["alpha"])
                assert seq["rng_call_count"] == SEQ_DRAWS, key
                assert all(c[0] == "uniform" and c[1] == -alpha and c[2] == alpha
                           for c in seq["rng_calls"]), key
