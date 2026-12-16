"""Shared fixtures for the T-growth test suite.

``fixture_era_growth`` pins the growth-model tunables to the values that were
inline in both selectors at the tag ``thesis-t-growth-refactor-baseline``, where
``tests/vdf_selector/growth/t_growth_golden.json`` was captured:

    stateless_vdf_selector.py:343   k, x0 = 1.0, 20
    vdf_selector.py:214             L, k, x0 = MAX_TIME_PARAMETER, 1.0, 20
    (git show thesis-t-growth-refactor-baseline:<file>)

The pipeline reads ``LOGISTIC_K`` / ``LOGISTIC_X0`` from ``src.vdf_selector.growth``
at call time, so a test-scoped ``monkeypatch.setattr`` is enough; the fixture-era
base (1000) and ceiling (64_000_000) are already passed explicitly by the tests
that use this fixture. Nothing under ``src/`` is changed; the module constants
are restored when the test ends.
"""
import pytest

from src.vdf_selector import growth

FIXTURE_ERA_GROWTH = {
    "LOGISTIC_K": 1.0,
    "LOGISTIC_X0": 20,
    "DEFAULT_INITIAL_BASE_T": 1000,
    "MAX_TIME_PARAMETER": 64_000_000,
}


@pytest.fixture
def fixture_era_growth(monkeypatch):
    """Historical equivalence tests compare against the immutable baseline fixture
    and must run with the constants of that era, not the current ones
    (LOGISTIC_X0 moved 20 -> 10 in 56509f6; the fixture is unchanged)."""
    monkeypatch.setattr(growth, "LOGISTIC_K", FIXTURE_ERA_GROWTH["LOGISTIC_K"])
    monkeypatch.setattr(growth, "LOGISTIC_X0", FIXTURE_ERA_GROWTH["LOGISTIC_X0"])
    return dict(FIXTURE_ERA_GROWTH)
