"""F-08 / owner decision (E8 follow-up, option C): the Equi-X time model.

The expected end-to-end one-worker solve time is ``solve_overhead_s + E / r_sol_per_s``.
``E(W)`` is the integer E whose modelled time is nearest ``W · c_vdf`` (the D3 rounding: ties
round up, at least 1), i.e. ``max(1, round_half_up((W · c_vdf − solve_overhead_s) · r_sol))``.
A record without ``solve_overhead_s`` keeps plan 10.5's overhead-free mapping.

The second half pins the E8 fit. ``e8_time_model_fit.json`` holds every effort the E8
calibration measured with fresh challenges:
- per effort, the pooled mean solve time with its 95 % Student-t interval;
- the weighted least-squares fit;
- the decimal strings the frozen record carries.

The fitted model must give E = 13 at W = 5000 and reproduce every measured mean within its
interval.
"""

import importlib
import json
import math
import os
import random
from fractions import Fraction

import pytest

from src.pow.backends.base import CalibrationError
from src.pow.backends.equix import mapping
from src.pow.backends.equix.mapping import EquixCalibration

e8 = importlib.import_module("experiments.scripts.pow_equix.e8_record")
FIXTURE = os.path.join(os.path.dirname(__file__), "e8_time_model_fit.json")


def _calibration(r_sol, c_vdf, overhead=None, limit=2 ** 20):
    fields = dict(r_sol_per_s=r_sol, c_vdf_s_per_squaring=c_vdf, effort_limit=limit,
                  library_so_sha256="1f" * 32, library_commit="1" * 40,
                  library_hashx_commit="2" * 40, hashx_mode="compiled", hugepages=False,
                  abi_revision="abi", solution_representation="u16le-x8", cpu_features=("ssse3",))
    if overhead is not None:
        fields["solve_overhead_s"] = overhead
    return EquixCalibration(**fields)


def _fixture():
    with open(FIXTURE, encoding="utf-8") as fh:
        return json.load(fh)


def _fixture_calibration(doc):
    strings = doc["record_strings"]
    return _calibration(strings["r_sol_per_s"], doc["target"]["c_vdf_s_per_squaring"],
                        strings["solve_overhead_s"])


# --- the mapping ------------------------------------------------------------------------------

def test_a_record_without_overhead_keeps_the_plan_mapping():
    rng = random.Random(7)
    for _ in range(300):
        w = rng.randrange(1, 10 ** 7)
        c_vdf = f"0.0000{rng.randrange(10 ** 6, 10 ** 7)}"
        r_sol = f"{rng.randrange(1, 2000)}.{rng.randrange(10 ** 6):06d}"
        expected = max(1, mapping.round_half_up(w * Fraction(c_vdf) * Fraction(r_sol)))
        try:
            assert mapping.effort_for_work(w, _calibration(r_sol, c_vdf)).effort == expected
        except ValueError:
            assert expected > 2 ** 20


def test_the_mapping_is_the_integer_with_the_nearest_modelled_time():
    """D3 rounding: argmin over E of |overhead + E / r_sol − W · c_vdf|, ties to the larger E."""
    rng = random.Random(13)
    for _ in range(400):
        w = rng.randrange(1, 10 ** 6)
        c_vdf = f"0.0000{rng.randrange(10 ** 6, 10 ** 7)}"
        r_sol = f"{rng.randrange(1, 600)}.{rng.randrange(10 ** 3):03d}"
        overhead = f"0.00{rng.randrange(10 ** 4):04d}"
        calib = _calibration(r_sol, c_vdf, overhead)
        effort = mapping.effort_for_work(w, calib).effort
        target = w * Fraction(c_vdf)
        x = (target - Fraction(overhead)) * Fraction(r_sol)
        assert effort == max(1, mapping.round_half_up(max(x, Fraction(0))))
        upper = max(2, math.ceil(x) + 2)
        best = min(range(1, upper + 1),
                   key=lambda e: (abs(mapping.expected_solve_time(e, calib) - target), -e))
        assert effort == best


def test_an_overhead_beyond_the_target_gives_effort_one():
    calib = _calibration("300", "0.000001", "0.01")  # W = 5000: t* = 5 ms < 10 ms overhead
    assert mapping.effort_for_work(5000, calib).effort == 1


def test_expected_solve_time_is_overhead_plus_effort_over_rate():
    calib = _calibration("295.054964", "0.0000096022302184", "0.004803303")
    assert mapping.expected_solve_time(13, calib) == (Fraction("0.004803303")
                                                      + Fraction(13) / Fraction("295.054964"))
    assert mapping.expected_solve_time(13, _calibration("300", "0.00001")) == Fraction(13, 300)


def test_the_payload_overhead_is_optional_and_validated(make_equix_calibration):
    from src.pow.backends.equix.backend import EquixBackend
    from tests.pow.backends.equix_fake_native import FakeNativeConfig, build_fake
    record = make_equix_calibration(EquixBackend(native=build_fake(FakeNativeConfig()),
                                                 hashx_mode="interpreted"))
    good = json.loads(json.dumps(dict(record.backend_payload)))
    assert mapping.validate_payload(good).solve_overhead_s == "0"
    assert mapping.validate_payload(dict(good, solve_overhead_s="0.004803303")).solve_overhead_s \
        == "0.004803303"
    mapping.validate_payload(dict(good, solve_overhead_s="1"))
    for bad in ("-0.001", "1.000001", "4.8e-3", "", None, 0.0048, True):
        with pytest.raises(CalibrationError):
            mapping.validate_payload(dict(good, solve_overhead_s=bad))
    with pytest.raises(CalibrationError):
        mapping.validate_payload(dict(good, solve_overhead=" 0.1"))  # still a closed key set


# --- the E8 fit -------------------------------------------------------------------------------

def test_the_fit_recovers_known_parameters_and_reports_residuals():
    points = [{"run_id": f"r{e}", "effort": e, "n": 100, "mean_s": 0.005 + e / 250.0,
               "sd_s": 0.01, "sem_s": 0.001, "ci95_mean_s": [0.003 + e / 250.0, 0.007 + e / 250.0]}
              for e in (1, 4, 16, 64)]
    fit = e8.fit_time_model(points)
    assert fit["overhead_s"] == pytest.approx(0.005, abs=1e-12)
    assert fit["r_sol_per_s"] == pytest.approx(250.0, rel=1e-12)
    assert fit["chi2"] == pytest.approx(0.0, abs=1e-12) and fit["dof"] == 2
    assert fit["all_inside_ci95"] is True
    assert all(p["z"] == pytest.approx(0.0, abs=1e-6) for p in fit["points"])


@pytest.mark.parametrize("x, dof, sf", [(3.841458820694124, 1, 0.05), (5.0, 2, math.exp(-2.5)),
                                        (20.0, 10, 0.029252688076961127), (2.0, 4, 0.7357588823428847)])
def test_chi2_survival_function(x, dof, sf):
    assert e8.chi2_sf(x, dof) == pytest.approx(sf, rel=1e-9)


def test_the_e8_fixture_reproduces_its_fit():
    doc = _fixture()
    fit = e8.fit_time_model([dict(p, run_id="+".join(p["runs"])) for p in doc["points"]])
    assert fit["overhead_s"] == pytest.approx(doc["fit"]["overhead_s"], rel=1e-12)
    assert fit["r_sol_per_s"] == pytest.approx(doc["fit"]["r_sol_per_s"], rel=1e-12)
    assert fit["chi2"] == pytest.approx(doc["fit"]["chi2"], rel=1e-9)
    assert doc["record_strings"] == {"r_sol_per_s": e8.dec(fit["r_sol_per_s"], 6),
                                     "solve_overhead_s": e8.dec(fit["overhead_s"], 9)}
    assert {p["effort"] for p in doc["points"]} == {1, 4, 12, 13, 14, 16, 64, 256, 1024, 4096}


def test_the_e8_fit_gives_effort_13_at_w_5000():
    doc = _fixture()
    assert mapping.effort_for_work(5000, _fixture_calibration(doc)).effort == 13
    assert doc["expected"]["E_5000"] == 13


def test_the_e8_fit_reproduces_every_measured_mean_within_its_interval():
    doc = _fixture()
    calib = _fixture_calibration(doc)
    for point in doc["points"]:
        low, high = point["ci95_mean_s"]
        predicted = float(mapping.expected_solve_time(point["effort"], calib))
        assert low <= predicted <= high, (point["effort"], low, predicted, high)
