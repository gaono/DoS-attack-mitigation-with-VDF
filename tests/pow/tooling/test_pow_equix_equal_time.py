"""F-08 / owner decision D1: the equal-time options of the cost tool and its timed regions
(``experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py``).

D1 sets the target as the MEAN client VDF evaluation time (evaluation only), and the Equi-X
cost as the MEAN client solve time with one worker, both on one pinned core. These tests
pin:
- what is inside and outside each timed region;
- that warm-up rows are labelled and never enter a statistic;
- that inputs are fresh within and across runs;
- the VDF-only and Equi-X-only runs;
- the Student-t interval of the mean.

Tier F: the Equi-X arm runs on the fake native adapter and the VDF arm on a 64-bit
modulus under ``tmp_path``. No server is started and no port is bound.
"""

import csv
import importlib
import json
import os
import signal
import sys
import time

import pytest

from src.pow.backends.equix import native
from src.vdf import wesolowski_library as vdf_lib
from tests.pow.backends.equix_fake_native import FakeNativeConfig, build_fake

cal = importlib.import_module("experiments.scripts.pow_equix.calibrate_pow_vs_vdf")

LINUX = sys.platform.startswith("linux")
pytestmark = pytest.mark.skipif(not LINUX, reason="the cost tool pins a CPU and forks a Linux worker")

FAKE_LIBRARY = "/opt/test-only/libequix.so"  # syntax-checked only: the fake adapter is virtual
BASE_T, DELAY_S = 300, 0.3
CORE = min(os.sched_getaffinity(0)) if LINUX else 0


@pytest.fixture(autouse=True)
def _sigalrm_watchdog():
    def _expire(signum, frame):
        raise TimeoutError("equal-time test exceeded its 60 s watchdog")

    previous = signal.signal(signal.SIGALRM, _expire)
    signal.setitimer(signal.ITIMER_REAL, 60)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@pytest.fixture(autouse=True)
def _restore_affinity():
    saved = os.sched_getaffinity(0)
    yield
    os.sched_setaffinity(0, saved)


@pytest.fixture
def fake_native(monkeypatch):
    monkeypatch.delenv("POW_EQUIX_LIBRARY", raising=False)
    monkeypatch.setattr(native, "NativeAdapter", lambda: build_fake(FakeNativeConfig()))


@pytest.fixture
def params_file(tmp_path):
    path = tmp_path / "vdf_params.txt"
    path.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    return path


def _argv(out_dir, params, *extra, run_id="r1", efforts="1,2", n=2):
    return ["--out-dir", str(out_dir), "--run-id", run_id, "--allow-busy",
            "--library", FAKE_LIBRARY, "--params-file", str(params), "--core", str(CORE),
            "--n", str(n), "--efforts", efforts, "--base-t", str(BASE_T), "--seed", "42",
            "--solve-deadline-s", "10", *extra]


def _rows(out, run_id="r1"):
    with open(out / f"{run_id}_raw.csv", newline="") as fh:
        return list(csv.DictReader(fh))


def _summary(out, run_id="r1"):
    return json.loads((out / f"{run_id}_summary.json").read_text())


def _assert_stats(stats, values):
    """``stats`` equals describe() of the 9-decimal raw values, key by key."""
    expected = cal.describe(values)
    assert set(stats) == set(expected)
    for key, value in expected.items():
        if value is None:
            assert stats[key] is None, key
        else:
            assert stats[key] == pytest.approx(value, abs=1e-8), key


def _sleeping(fn, calls=None):
    def wrapper(*args, **kwargs):
        if calls is not None:
            calls.append(1)
        time.sleep(DELAY_S)
        return fn(*args, **kwargs)
    return wrapper


# --- timed regions --------------------------------------------------------------------------

def test_vdf_sample_times_the_evaluation_only(tmp_path, monkeypatch, fake_native, params_file):
    """Deriving the input, the proof and the verification lie outside vdf_eval_s;
    evaluate_vdf lies inside it."""
    derived = []
    monkeypatch.setattr(cal, "derive_vdf_input_x", _sleeping(cal.derive_vdf_input_x, derived))
    monkeypatch.setattr(vdf_lib, "generate_wesolowski_proof",
                        _sleeping(vdf_lib.generate_wesolowski_proof))
    monkeypatch.setattr(vdf_lib, "verify_wesolowski_proof", _sleeping(vdf_lib.verify_wesolowski_proof))
    out = tmp_path / "outside"
    assert cal.main(_argv(out, params_file, "--fresh-inputs", "--warmup", "1", efforts="")) == 0
    rows = _rows(out)
    assert len(rows) == len(derived) == 3 and {r["arm"] for r in rows} == {"vdf"}
    for row in rows:
        assert float(row["vdf_eval_s"]) < DELAY_S, row
        assert float(row["vdf_proof_s"]) >= DELAY_S, row  # the proof has its own region
    monkeypatch.setattr(vdf_lib, "evaluate_vdf", _sleeping(vdf_lib.evaluate_vdf))
    out = tmp_path / "inside"
    assert cal.main(_argv(out, params_file, "--fresh-inputs", efforts="")) == 0
    assert all(float(r["vdf_eval_s"]) >= DELAY_S for r in _rows(out))


def test_equix_sample_times_the_solve_only(tmp_path, monkeypatch, fake_native, params_file):
    """Building the challenge and the verification lie outside value_s; the one-worker
    EquixBackend.solve lies inside it."""
    built = []
    monkeypatch.setattr(cal, "new_challenge_id", _sleeping(cal.new_challenge_id, built))
    real_verify = cal.EquixBackend.verify
    monkeypatch.setattr(cal.EquixBackend, "verify",
                        lambda self, *a, **k: _sleeping(real_verify)(self, *a, **k))
    out = tmp_path / "outside"
    assert cal.main(_argv(out, params_file, "--fresh-inputs", "--warmup", "1", "--vdf-n", "0")) == 0
    rows = _rows(out)
    assert len(rows) == len(built) == 6 and {r["arm"] for r in rows} == {"equix"}
    assert all(float(r["value_s"]) < DELAY_S for r in rows)
    real_solve = cal.EquixBackend.solve
    monkeypatch.setattr(cal.EquixBackend, "solve",
                        lambda self, *a, **k: _sleeping(real_solve)(self, *a, **k))
    out = tmp_path / "inside"
    assert cal.main(_argv(out, params_file, "--fresh-inputs", "--vdf-n", "0")) == 0
    assert all(float(r["value_s"]) >= DELAY_S for r in _rows(out))


# --- warm-up, fresh inputs, run shapes --------------------------------------------------------

def test_warmup_rows_come_first_labelled_and_never_in_a_statistic(tmp_path, fake_native,
                                                                  params_file):
    out = tmp_path / "out"
    assert cal.main(_argv(out, params_file, "--fresh-inputs", "--warmup", "2")) == 0
    rows, summary = _rows(out), _summary(out)
    assert [r["phase"] for r in rows] == ["warmup"] * 6 + ["measured"] * 6
    assert [int(r["order"]) for r in rows] == list(range(12))
    assert summary["sampling"]["warmup_rows"] == 6 and summary["sampling"]["measured_rows"] == 6
    measured = [r for r in rows if r["phase"] == "measured"]
    _assert_stats(summary["vdf"]["eval"],
                  [float(r["vdf_eval_s"]) for r in measured if r["arm"] == "vdf"])
    for effort in (1, 2):
        values = [float(r["value_s"]) for r in measured
                  if r["arm"] == "equix" and int(r["point"]) == effort]
        assert summary["equix"][str(effort)]["n"] == 2
        _assert_stats(summary["equix"][str(effort)], values)


def test_fresh_inputs_are_unique_within_and_across_runs(tmp_path, fake_native, params_file):
    out = tmp_path / "out"
    for run_id in ("r1", "r2"):  # the same seed: the schedule repeats, the inputs never do
        assert cal.main(_argv(out, params_file, "--fresh-inputs", "--warmup", "1",
                              run_id=run_id)) == 0
    ids = {run_id: [(r["arm"], r["point"], r["input_id"]) for r in _rows(out, run_id)]
           for run_id in ("r1", "r2")}
    for run_id, items in ids.items():
        assert len({i[2] for i in items}) == len(items) == 9
        assert all(v["rows"] == v["distinct"]
                   for v in _summary(out, run_id)["sampling"]["distinct_inputs"].values())
    assert not {i[2] for i in ids["r1"]} & {i[2] for i in ids["r2"]}
    # without --fresh-inputs: one VDF input, and the seeded challenge ids repeat across runs
    for run_id in ("s1", "s2"):
        assert cal.main(_argv(out, params_file, run_id=run_id)) == 0
    legacy = {run_id: _rows(out, run_id) for run_id in ("s1", "s2")}
    assert len({r["input_id"] for r in legacy["s1"] if r["arm"] == "vdf"}) == 1
    assert ([r["input_id"] for r in legacy["s1"] if r["arm"] == "equix"]
            == [r["input_id"] for r in legacy["s2"] if r["arm"] == "equix"])


def test_vdf_only_and_equix_only_runs(tmp_path, fake_native, params_file):
    out = tmp_path / "out"
    assert cal.main(_argv(out, params_file, "--fresh-inputs", efforts="", run_id="vdf")) == 0
    summary = _summary(out, "vdf")
    assert {r["arm"] for r in _rows(out, "vdf")} == {"vdf"} and summary["equix"] == {}
    assert summary["matches"]["E_for_vdf_eval_mean"]["effort"] is None
    assert summary["matches"]["E_for_vdf_eval_mean"]["target_s"] == summary["vdf"]["eval"]["mean"]
    assert cal.main(_argv(out, params_file, "--fresh-inputs", "--vdf-n", "0", run_id="eqx")) == 0
    summary = _summary(out, "eqx")
    assert {r["arm"] for r in _rows(out, "eqx")} == {"equix"}
    assert summary["vdf"]["eval"]["n"] == 0 and summary["sampling"]["vdf_n"] == 0


def test_summary_records_the_sampling_timed_regions_and_load(tmp_path, fake_native, params_file):
    out = tmp_path / "out"
    assert cal.main(_argv(out, params_file, "--fresh-inputs", "--warmup", "1")) == 0
    summary = _summary(out)
    assert summary["timed_regions"] == cal.TIMED_REGIONS
    assert summary["sampling"]["fresh_inputs"] is True
    assert summary["sampling"]["warmup_per_point"] == 1
    assert all(len(summary["loadavg"][k]) == 3 for k in ("start", "end"))


# --- the interval of the mean ------------------------------------------------------------------

@pytest.mark.parametrize("df, quantile", [(1, 12.7062047362), (2, 4.30265272975),
                                          (10, 2.22813885196), (30, 2.04227245630),
                                          (199, 1.97195654475)])
def test_t_quantile_matches_the_table(df, quantile):
    assert cal.t_quantile(0.975, df) == pytest.approx(quantile, abs=1e-6)


def test_describe_reports_the_mean_with_a_student_t_interval():
    stats = cal.describe([1.0, 2.0, 3.0, 4.0])
    sem = 1.2909944487358056 / 2
    assert stats["mean"] == 2.5 and stats["sem"] == pytest.approx(sem)
    assert stats["ci95_mean"] == pytest.approx([2.5 - 3.18244630528 * sem, 2.5 + 3.18244630528 * sem])
    single = cal.describe([5.0])
    assert (single["sem"], single["ci95_mean"]) == (None, None)
