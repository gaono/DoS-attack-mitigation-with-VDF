"""C1 (W6; the owner's c_ref decision of 2026-10-27, which replaces override 8; A2 condition 5): the
cores-vs-time benchmark.

* The gmpy2 eval arm (``experiments/scripts/pow_equix/vdf_evaluators.py``) gives the library's y and
  proof for T in {1, 2, 1000, 5000}, and imports gmpy2 lazily.
* The C8 tool's two new options: ``--vdf-evaluator`` (the VDF cells time a named evaluator) and
  ``--dispatcher-cpu`` (the PoW dispatcher on its own core, disjoint from the k worker cores). Both
  tool defaults are unchanged.
* The driver (``cores_vs_time.py``): the owner's grid in ``cores_vs_time_cells.json`` and its time
  estimate (under 10 h laptop-equivalent), the run plan, a smaller host's k restriction, the levels
  through ``seed_arms``, the 1-s frequency sampler, and no overwrite.
* The report (``cores_vs_time_report.py``): the rate estimator, the direct means and the consistency
  check, S(k) and the work-rate ratio with intervals, the per-solve overhead, the figure inputs, and
  the T-level record that B1's reader and gate accept.
* One end-to-end driver run: VDF and Hashcash on the canonical modulus, a test record, k <= 2.
"""

import csv
import hashlib
import importlib
import json
import math
import os
import pathlib
import signal
import statistics
import subprocess
import sys
import threading
import time
from fractions import Fraction

import pytest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOL_DIR = PROJECT_ROOT / "experiments" / "scripts" / "pow_equix"
SEED_LIB = PROJECT_ROOT / "experiments" / "seed" / "lib"
FAKE_SYSFS = PROJECT_ROOT / "tests" / "experiments"
for _path in (PROJECT_ROOT, TOOL_DIR, SEED_LIB, FAKE_SYSFS):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import seed_arms  # noqa: E402
from fake_sysfs import build_sysfs  # noqa: E402
from src.pow.calibration import canonical_json  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402

cal = importlib.import_module("calibrate_pow_vs_vdf")

PARAMS_FILE = PROJECT_ROOT / "data" / "vdf_params.txt"        # the canonical modulus, read only
CELLS_FILE = TOOL_DIR / "cores_vs_time_cells.json"
CPUS = sorted(os.sched_getaffinity(0))
# B-522 (laptop estimate, cpu 3, T = 1,000,000): seconds per squaring of the three evaluators
LAPTOP_C = {"library": 9.6064e-6, "gmpy2-loop": 3.6576e-6, "gmpy2-powmod": 0.9581e-6}
EVALUATORS = ("library", "gmpy2-loop", "gmpy2-powmod")


def _mod(name):
    """A module next to the C8 tool, imported inside the test (before C1 it does not exist)."""
    return importlib.import_module(name)


@pytest.fixture(autouse=True)
def _watchdog():
    """A hard per-test bound by SIGALRM on the main thread, as the cost-tool tests have."""
    def _expire(signum, frame):
        raise TimeoutError("C1 test exceeded its 300 s watchdog")

    previous = signal.signal(signal.SIGALRM, _expire)
    signal.setitimer(signal.ITIMER_REAL, 300)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@pytest.fixture(autouse=True)
def _restore_affinity():
    """The tool pins this process; give the test session its cpus back."""
    saved = os.sched_getaffinity(0)
    yield
    os.sched_setaffinity(0, saved)


@pytest.fixture
def small_params(tmp_path):
    """A 64-bit modulus under tmp_path, for the tool's in-process VDF runs."""
    path = tmp_path / "vdf_params.txt"
    path.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    return path


@pytest.fixture
def topology_root(tmp_path):
    """Every cpu of this process one thread of its own core, on one NUMA node."""
    return build_sysfs(tmp_path / "sysfs", [(0, i, [c]) for i, c in enumerate(CPUS)])


def _hashcash_record(tmp_path):
    """A synthetic test-only Hashcash record, built as tests/pow/conftest.py builds one: W = 5000
    is 48,000 expected hashes."""
    payload = {"hash_fn": "sha256", "inner_hash_preimage_bytes": 40, "r_hash_per_s": "1000000",
               "c_vdf_s_per_squaring": "0.0000096"}
    record = {"schema": "pow-calibration/v1", "calibration_id": "hashcash-c1-test",
              "backend": "hashcash-sha256", "experimental": False, "label": "synthetic-test-only",
              "created_utc": "2026-01-01T00:00:00Z", "git_commit": "0" * 40,
              "implementation_version": {"python": "3.12"}, "hardware": {"cpu_model": "test"},
              "cpu_affinity": {"cpuset": "0"}, "measurement": {"mode": "synthetic"},
              "backend_payload": payload, "raw_samples_path": None, "raw_samples_sha256": None}
    record["integrity_sha256"] = hashlib.sha256(canonical_json(record)).hexdigest()
    path = tmp_path / "hashcash_record.json"
    path.write_text(json.dumps(record))
    return path


def _fresh_input():
    N, g = cal.read_params(PARAMS_FILE)
    return N, cal.vdf_input(N, g, True)[0]


# --- the gmpy2 eval arm ------------------------------------------------------------------------

@pytest.mark.parametrize("T", (1, 2, 1000, 5000))
def test_the_gmpy2_evaluators_give_the_library_y(T):
    ev = _mod("vdf_evaluators")
    N, x = _fresh_input()
    y = vdf_lib.evaluate_vdf(N, x, T)
    assert ev.EVALUATOR_NAMES == EVALUATORS
    assert ev.EVALUATORS["library"] is vdf_lib.evaluate_vdf     # the clients' own code
    for name in ("gmpy2-loop", "gmpy2-powmod"):
        assert ev.EVALUATORS[name](N, x, T) == y, name


@pytest.mark.parametrize("T", (1, 2, 1000, 5000))
def test_the_gmpy2_proof_is_the_library_proof(T):
    ev = _mod("vdf_evaluators")
    N, x = _fresh_input()
    y = vdf_lib.evaluate_vdf(N, x, T)
    expected = vdf_lib.generate_wesolowski_proof(N, x, T, y)     # (pi, l)
    for name in EVALUATORS:
        assert ev.PROVERS[name](N, x, T, y) == expected, name
    assert vdf_lib.verify_wesolowski_proof(N, x, T, y, expected[0]) is True


def test_the_evaluators_load_without_gmpy2():
    """gmpy2 is imported lazily: the evaluator module and the C8 tool load without it, and a gmpy2
    evaluator then fails with an error that names gmpy2."""
    code = ("import sys; sys.modules['gmpy2'] = None; "
            f"sys.path[:0] = [{str(PROJECT_ROOT)!r}, {str(TOOL_DIR)!r}]\n"
            "import vdf_evaluators as ev, calibrate_pow_vs_vdf\n"
            "try:\n    ev.EVALUATORS['gmpy2-powmod'](15, 2, 3)\n"
            "except RuntimeError as exc:\n    print('refused:', exc)\n")
    out = subprocess.run([sys.executable, "-B", "-c", code], cwd=PROJECT_ROOT,
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    assert "refused:" in out.stdout and "gmpy2" in out.stdout


def test_the_evaluator_identity_names_the_code_and_the_versions():
    ev = _mod("vdf_evaluators")
    import gmpy2
    assert "src.vdf.wesolowski_library.evaluate_vdf" in ev.identity("library")["eval"]
    powmod = ev.identity("gmpy2-powmod")
    assert powmod["name"] == "gmpy2-powmod"
    assert (powmod["gmpy2_version"], powmod["gmp_version"]) == (gmpy2.version(), gmpy2.mp_version())
    assert ev.label("gmpy2-powmod").startswith("gmpy2-powmod (")
    assert gmpy2.version() in ev.label("gmpy2-powmod")
    assert ev.label("library").startswith("library (")
    with pytest.raises(KeyError):
        ev.identity("gmpy3")


# --- the C8 tool: --vdf-evaluator ----------------------------------------------------------------

def _bench_argv(out_dir, params, root, *extra, n=2, run_id="c1"):
    return ["--out-dir", str(out_dir), "--run-id", run_id, "--allow-busy", "--params-file",
            str(params), "--core", str(CPUS[0]), "--n", str(n), "--seed", "42",
            "--topology-root", str(root), *extra]


def _summary(out, run_id="c1"):
    return json.loads((out / f"{run_id}_summary.json").read_text())


def _raw(out, run_id="c1"):
    with open(out / f"{run_id}_raw.csv", newline="") as fh:
        return list(csv.DictReader(fh))


def _spy(monkeypatch, table, name, calls):
    real = table[name]

    def spy(*args):
        calls.append(name)
        return real(*args)
    monkeypatch.setitem(table, name, spy)


def test_the_t_series_times_the_named_evaluator(tmp_path, monkeypatch, small_params,
                                                topology_root):
    ev = _mod("vdf_evaluators")
    calls = []
    _spy(monkeypatch, ev.EVALUATORS, "gmpy2-powmod", calls)
    _spy(monkeypatch, ev.PROVERS, "gmpy2-powmod", calls)

    def _no_library(*args):
        raise AssertionError("the library's eval ran in a gmpy2-powmod run")
    monkeypatch.setattr(cal.vdf_lib, "evaluate_vdf", _no_library)
    out = tmp_path / "out"
    assert cal.main(_bench_argv(out, small_params, topology_root, "--vdf-t-series", "100,200",
                                "--vdf-evaluator", "gmpy2-powmod", "--warmup", "1")) == 0
    assert calls.count("gmpy2-powmod") == 2 * 2 * (2 + 1)   # eval and proof; 2 T; n 2 + 1 warm-up
    summary = _summary(out)
    assert summary["config"]["vdf_evaluator"] == "gmpy2-powmod"
    assert summary["vdf_evaluator"]["name"] == "gmpy2-powmod"
    assert summary["verification"]["failed"] == 0
    assert {r["verified"] for r in _raw(out)} == {"true"}


def test_the_cpuset_cells_time_the_named_evaluator(tmp_path, monkeypatch, small_params,
                                                   topology_root):
    ev = _mod("vdf_evaluators")
    calls = []
    _spy(monkeypatch, ev.EVALUATORS, "gmpy2-loop", calls)
    out = tmp_path / "out"
    assert cal.main(_bench_argv(out, small_params, topology_root, "--vdf-cpuset",
                                cal.cpu_topology.cpulist(CPUS[:2]), "--base-t", "300",
                                "--vdf-evaluator", "gmpy2-loop", n=3)) == 0
    assert calls == ["gmpy2-loop"] * 6                      # the core and cpuset cells, n = 3 each
    summary = _summary(out)
    assert summary["config"]["vdf_evaluator"] == "gmpy2-loop" and summary["config"]["t"] == 300
    assert summary["ratio"]["eval_mean"] is not None and summary["verification"]["failed"] == 0


def test_the_vdf_cells_default_to_the_library(tmp_path, monkeypatch, small_params, topology_root):
    calls = []
    for name in ("evaluate_vdf", "generate_wesolowski_proof"):
        real = getattr(cal.vdf_lib, name)
        monkeypatch.setattr(cal.vdf_lib, name,
                            lambda *a, _real=real, _name=name: calls.append(_name) or _real(*a))
    out = tmp_path / "out"
    assert cal.main(_bench_argv(out, small_params, topology_root, "--vdf-t-series", "100")) == 0
    assert calls == ["evaluate_vdf", "generate_wesolowski_proof"] * 2
    assert _summary(out)["config"]["vdf_evaluator"] == "library"
    # the CALCHECK caller's positional form (container_calibration_check.py:180) is unchanged
    N, g = cal.read_params(small_params)
    calls.clear()
    _ev, _pr, _tot, y, pi = cal.vdf_sample(N, g, 50)
    assert calls == ["evaluate_vdf", "generate_wesolowski_proof"]
    assert vdf_lib.verify_wesolowski_proof(N, g, 50, y, pi) is True


@pytest.mark.parametrize("extra", (
    (),                                                     # the interleaved run
    ("--vdf-instances", "1"),
    ("--arm", "hashcash", "--workers", "1", "--calibration-file", "unused.json"),
))
def test_the_evaluator_option_belongs_to_the_vdf_cells(tmp_path, capsys, small_params, extra):
    with pytest.raises(SystemExit) as exc:
        cal.main(["--out-dir", str(tmp_path / "out"), "--run-id", "c1", "--params-file",
                  str(small_params), "--vdf-evaluator", "gmpy2-powmod", *extra])
    assert exc.value.code == 2
    assert "--vdf-evaluator: not an option of" in capsys.readouterr().err


def test_an_unknown_evaluator_is_refused(tmp_path, capsys, small_params, topology_root):
    with pytest.raises(SystemExit) as exc:
        cal.main(_bench_argv(tmp_path / "out", small_params, topology_root, "--vdf-t-series",
                             "100", "--vdf-evaluator", "gmpy3"))
    assert exc.value.code == 2
    assert "argument --vdf-evaluator: invalid choice: 'gmpy3'" in capsys.readouterr().err


# --- the C8 tool: --dispatcher-cpu (A2 condition 5) --------------------------------------------

def _sweep_argv(out, params, root, record, *extra, workers="1,2", n=2):
    return _bench_argv(out, params, root, "--arm", "hashcash", "--workers", workers,
                       "--work-params", "50", "--calibration-file", str(record),
                       "--allow-test-calibration", "--cpus", cal.cpu_topology.cpulist(CPUS[:2]),
                       *extra, n=n)


def test_the_dispatcher_runs_on_its_own_core(tmp_path, small_params, topology_root):
    """Every thread of each solver process (the dispatcher) on --dispatcher-cpu, its k workers on
    the k lowest worker cpus, and the tool's own process on the dispatcher cpu."""
    record = _hashcash_record(tmp_path)
    out, dispatcher = tmp_path / "out", CPUS[2]
    assert cal.main(_sweep_argv(out, small_params, topology_root, record,
                                "--dispatcher-cpu", str(dispatcher))) == 0
    summary = _summary(out)
    assert summary["config"]["dispatcher_cpu"] == dispatcher
    assert summary["topology"]["cpus"] == sorted(CPUS[:2] + [dispatcher])
    assert summary["environment"]["affinity_after_pin"] == [dispatcher]
    for k, proc in summary["solver_processes"].items():
        pool = CPUS[:int(k)]
        assert proc["affinity"] == pool
        placement = proc["placement"]
        assert placement["dispatcher_cpu"] == dispatcher
        assert placement["dispatcher_threads"]
        assert all(cpus == [dispatcher] for cpus in placement["dispatcher_threads"].values())
        workers = proc["lifecycle_at_start"]["worker_pids"]
        assert len(workers) == int(k) and sorted(map(int, placement["workers"])) == sorted(workers)
        assert all(cpus == pool for cpus in placement["workers"].values())
    assert summary["verification"]["failed"] == 0


def test_without_the_option_the_dispatcher_stays_with_its_workers(tmp_path, small_params,
                                                                 topology_root):
    record = _hashcash_record(tmp_path)
    out = tmp_path / "out"
    assert cal.main(_sweep_argv(out, small_params, topology_root, record)) == 0
    summary = _summary(out)
    assert summary["config"]["dispatcher_cpu"] is None
    assert summary["topology"]["cpus"] == CPUS[:2]
    for k, proc in summary["solver_processes"].items():
        assert proc["affinity"] == CPUS[:int(k)] and proc["placement"] is None


def test_a_dispatcher_cpu_among_the_workers_is_refused(tmp_path, capsys, small_params,
                                                       topology_root):
    record = _hashcash_record(tmp_path)
    with pytest.raises(SystemExit) as exc:
        cal.main(_sweep_argv(tmp_path / "out", small_params, topology_root, record,
                             "--dispatcher-cpu", str(CPUS[1])))
    assert exc.value.code == 2
    assert f"--dispatcher-cpu {CPUS[1]} is one of the worker cpus" in capsys.readouterr().err


def test_the_dispatcher_option_belongs_to_the_worker_sweep(tmp_path, capsys, small_params,
                                                           topology_root):
    with pytest.raises(SystemExit) as exc:
        cal.main(_bench_argv(tmp_path / "out", small_params, topology_root, "--vdf-t-series",
                             "100", "--dispatcher-cpu", str(CPUS[2])))
    assert exc.value.code == 2
    assert "--dispatcher-cpu: not an option of vdf-t-series" in capsys.readouterr().err


def test_the_dispatcher_moves_only_with_a_persistent_pool():
    """Per-challenge workers fork from the dispatcher at every solve: they would share its cpu."""
    class _PerChallenge:
        def lifecycle_summary(self):
            return {"solver_lifecycle": "per-challenge", "worker_pids": []}
    with pytest.raises(RuntimeError, match="persistent"):
        cal.move_dispatcher(_PerChallenge(), CPUS[0])


def test_the_placement_check_catches_a_misplaced_dispatcher():
    rep = _mod("cores_vs_time_report")

    def summary(threads, workers, lifecycle="persistent", starts=1):
        return {"config": {"dispatcher_cpu": 5, "pool_cpus": {"2": [1, 2]}},
                "solver_processes": {"2": {
                    "placement": {"dispatcher_cpu": 5, "dispatcher_threads": threads,
                                  "workers": workers},
                    "lifecycle_at_start": {"solver_lifecycle": lifecycle},
                    "lifecycle_at_close": {"start_count": starts}}}}
    run = {"name": "r"}
    good = summary({"10": [5], "11": [5]}, {"20": [1, 2], "21": [1, 2]})
    assert rep.placement_check(run, good, 5) == {"run": "r", "ok": True, "problems": []}
    for bad in (summary({"10": [5], "11": [1, 2]}, {"20": [1, 2], "21": [1, 2]}),  # a thread
                summary({"10": [5]}, {"20": [1, 2], "21": [5]}),     # a worker on the dispatcher
                summary({"10": [5]}, {"20": [1, 2]}),                # a worker missing
                summary({"10": [5]}, {"20": [1, 2], "21": [1, 2]}, lifecycle="per-challenge"),
                summary({"10": [5]}, {"20": [1, 2], "21": [1, 2]}, starts=2)):
        assert rep.placement_check(run, bad, 5)["ok"] is False
    assert rep.placement_check(run, good, 4)["ok"] is False          # another dispatcher cpu


def test_the_dispatcher_must_be_a_distinct_physical_core(tmp_path, small_params):
    """The topology check covers the dispatcher: an SMT sibling of a worker cpu is refused."""
    record = _hashcash_record(tmp_path)
    a, b, c = CPUS[:3]
    cores = [(0, 0, [a, c]), (0, 1, [b])] + [(0, i + 2, [x]) for i, x in enumerate(CPUS[3:])]
    root = build_sysfs(tmp_path / "smt", cores)
    with pytest.raises(SystemExit) as exc:
        cal.main(_sweep_argv(tmp_path / "out", small_params, root, record,
                             "--dispatcher-cpu", str(c)))
    assert "refusing cpus" in str(exc.value.code)


# --- the driver ---------------------------------------------------------------------------------

def _cells(path=CELLS_FILE):
    return _mod("cores_vs_time").load_cells(path)


def _laptop_levels(drv):
    return drv.derive_levels(drv.c_decimal(LAPTOP_C["gmpy2-powmod"]))[0]


def test_the_cells_file_is_the_owners_grid():
    """The C1 contract with the owner's decision of 2026-10-27 (it replaces override 8)."""
    cells = _cells()
    assert cells["k_grid"] == [1, 2, 4, 8, 16] and cells["levels"] == ["L0", "L1", "L2", "L3"]
    assert not cells.get("t_override")
    assert cells["c_ref_candidates"] == ["gmpy2-powmod"]
    assert cells["c_client_evaluator"] == "library"
    assert cells["t_series"]["evaluators"] == list(EVALUATORS)
    assert cells["t_series"]["n"] >= 20                     # PLAN W4: >= 20 samples per T
    vdf = cells["vdf"]
    assert (vdf["L0"]["evaluators"], vdf["L0"]["k"], vdf["L0"]["n"]) == (
        list(EVALUATORS), [1, 2, 4, 8, 16], 20)
    assert (vdf["high"]["evaluators"], vdf["high"]["k"], vdf["high"]["n"]) == (
        ["library", "gmpy2-powmod"], [1, 16], 5)
    eq = cells["equal_time"]
    assert (eq["level"], eq["evaluator"], eq["n"], eq["pow_k"]) == ("L2", "library", 20, 1)
    pow_cells = cells["pow"]
    assert pow_cells["arms"] == ["equix"]          # owner, 2026-11-10: Hashcash dropped
    assert (pow_cells["L0"]["k"], pow_cells["L0"]["n"]) == ([1, 2, 4, 8, 16], 1500)
    rate = pow_cells["rate"]
    assert rate["levels"] == ["L1", "L2", "L3"] and rate["k"] == [1, 2, 4, 8, 16]
    assert rate["windows"] >= 30 and rate["windows"] * rate["window_s"] >= 30
    assert rate["min_total_s"] == 30
    val = pow_cells["validation"]
    assert (val["levels"], val["k"], val["n"]) == (["L1"], [1, 4, 16], 30)


def test_the_time_estimate_is_reproducible_and_under_ten_hours():
    drv = _mod("cores_vs_time")
    cells = _cells()
    est = cells["time_estimate"]
    assert est["inputs"]["c_s_per_squaring"] == LAPTOP_C
    again = drv.estimate_seconds(cells, _laptop_levels(drv), LAPTOP_C)
    assert set(est["stages_s"]) == {"t-series", "vdf-L0", "pow-L0", "vdf-high", "pow-rate",
                                    "equal-time", "pow-validation", "tool-starts"}
    assert again["stages_s"] == pytest.approx(est["stages_s"], abs=1)
    assert again["total_s"] == pytest.approx(est["total_s"], abs=1)
    assert est["total_h"] == pytest.approx(est["total_s"] / 3600, abs=0.01)
    assert est["target_h"] == 10 and est["total_h"] < 10


@pytest.mark.parametrize("ks,k_max,expected", (
    ([1, 2, 4, 8, 16], None, [1, 2, 4, 8, 16]),
    ([1, 2, 4, 8, 16], 4, [1, 2, 4]),
    ([1, 16], 4, [1, 4]),
    ([1, 4, 16], 4, [1, 4]),
    ([1, 4, 16], 2, [1, 2]),
    ([1, 2], 16, [1, 2]),
))
def test_a_smaller_host_keeps_k_one_and_its_largest_k(ks, k_max, expected):
    assert _mod("cores_vs_time").restrict_ks(ks, k_max) == expected


def test_the_levels_come_from_the_c_ref_decimal_through_seed_arms():
    drv = _mod("cores_vs_time")
    dec = drv.c_decimal(LAPTOP_C["gmpy2-powmod"])
    assert dec == "0.0000009581" and seed_arms._DECIMAL_RE.match(dec)
    levels, overridden = drv.derive_levels(dec)
    assert levels == seed_arms.derive_t_levels({"c_ref_s_per_squaring": dec}) and overridden == []
    assert levels == {"L0": 10000, "L1": 5218662, "L2": 10437324, "L3": 20874648}   # B-523, L0 2026-11-10
    small, overridden = drv.derive_levels(dec, {"L2": 100000})
    assert small == dict(levels, L2=100000) and overridden == ["L2"]
    for bad in ({"L9": 5000}, {"L2": 0}, {"L2": seed_arms.MAX_BASE_T + 1}):
        with pytest.raises(drv.CellsError):
            drv.derive_levels(dec, bad)


def _ctx(drv, tmp_path, cpus=tuple(range(1, 17)), dispatcher=0, k_max=None,
         arms=("hashcash", "equix")):
    return drv.RunContext(cpus=list(cpus), dispatcher_cpu=dispatcher, k_max=k_max,
                          out_dir=str(tmp_path / "runs"), run_id="r", params_file="P",
                          topology_root="/", records={a: f"{a}.json" for a in arms},
                          library="libequix.so", allow_busy=False, allow_test_calibration=False)


def _opts(argv):
    """A tool argv as {option: value}; a flag maps to True."""
    out, i = {}, 0
    while i < len(argv):
        if i + 1 < len(argv) and not argv[i + 1].startswith("--"):
            out[argv[i]], i = argv[i + 1], i + 2
        else:
            out[argv[i]], i = True, i + 1
    return out


def stage_runs(runs, prefix):
    return [r for r in runs if r.stage.startswith(prefix)]


def test_the_plan_of_the_owners_grid(tmp_path):
    drv = _mod("cores_vs_time")
    cells = _cells()
    levels = _laptop_levels(drv)
    ctx = _ctx(drv, tmp_path)
    t_series = drv.plan_t_series(cells, ctx)
    assert [r.meta["evaluator"] for r in t_series] == list(EVALUATORS)
    for r in t_series:
        o = _opts(r.argv)
        assert o["--vdf-t-series"] == ",".join(map(str, cells["t_series"]["t_values"]))
        assert (o["--core"], o["--vdf-evaluator"]) == ("1", r.meta["evaluator"])
        assert o["--n"] == str(cells["t_series"]["n"]) and o["--fresh-inputs"] is True
    runs = drv.plan_runs(cells, levels, LAPTOP_C, ctx)
    # one run per PoW stage: Equi-X is the only arm (owner, 2026-11-10)
    assert [r.stage for r in runs] == (["vdf-L0"] * 12 + ["pow-L0"] + ["vdf-high"] * 6
                                       + ["pow-rate"] + ["equal-time"] + ["pow-validation"])
    assert {r.meta["arm"] for r in stage_runs(runs, "pow")} == {"equix"}

    def stage(name):
        return [r for r in runs if r.stage == name]
    # L0 VDF: every evaluator, one cpuset run per k > 1 against the one-core cell, n = 20, T = L0
    assert sorted((r.meta["evaluator"], r.meta["k"]) for r in stage("vdf-L0")) == sorted(
        (e, k) for e in EVALUATORS for k in (2, 4, 8, 16))
    for r in stage("vdf-L0"):
        o = _opts(r.argv)
        assert o["--vdf-cpuset"] == cal.cpu_topology.cpulist(list(range(1, 1 + r.meta["k"])))
        assert (o["--core"], o["--base-t"], o["--n"]) == ("1", str(seed_arms.T_LEVEL_L0_T), "20")
        assert o["--vdf-evaluator"] == r.meta["evaluator"]
    # L1-L3 VDF: the library and one powmod, k in {1, 16}, n = 5
    assert sorted((r.meta["evaluator"], r.meta["level"]) for r in stage("vdf-high")) == sorted(
        (e, lv) for e in ("library", "gmpy2-powmod") for lv in ("L1", "L2", "L3"))
    for r in stage("vdf-high"):
        o = _opts(r.argv)
        assert (o["--vdf-cpuset"], o["--core"], o["--n"]) == ("1-16", "1", "5")
        assert o["--base-t"] == str(levels[r.meta["level"]])
    # PoW: the dispatcher on its own core, the 16 worker cpus, the arm's record
    for r in stage("pow-L0") + stage("pow-rate") + stage("pow-validation"):
        o = _opts(r.argv)
        assert (o["--dispatcher-cpu"], o["--cpus"]) == ("0", "1-16")
        assert o["--arm"] == r.meta["arm"] and o["--calibration-file"] == f"{r.meta['arm']}.json"
        assert o["--fresh-inputs"] is True and ("--library" in o) == (r.meta["arm"] == "equix")
    for r in stage("pow-L0"):
        o = _opts(r.argv)
        assert (o["--workers"], o["--work-params"], o["--n"]) == (
            "1,2,4,8,16", str(seed_arms.T_LEVEL_L0_T), "1500")
    rate = cells["pow"]["rate"]
    for r in stage("pow-rate"):
        o = _opts(r.argv)
        assert o["--workers"] == "1,2,4,8,16" and o["--n"] == str(rate["windows"])
        assert o["--work-params"] == ",".join(str(levels[lv]) for lv in ("L1", "L2", "L3"))
        assert float(o["--solve-deadline-s"]) == rate["window_s"]
    for r in stage("pow-validation"):
        o = _opts(r.argv)
        assert (o["--workers"], o["--work-params"], o["--n"]) == ("1,4,16", str(levels["L1"]), "30")
        assert float(o["--solve-deadline-s"]) >= 20 * LAPTOP_C["library"] * levels["L1"]
    (eq,) = stage("equal-time")
    o = _opts(eq.argv)
    assert (o["--vdf-t-series"], o["--core"], o["--n"], o["--vdf-evaluator"]) == (
        str(levels["L2"]), "1", "20", "library")
    run_ids = [_opts(r.argv)["--run-id"] for r in t_series + runs]
    assert len(set(run_ids)) == len(run_ids)


def test_the_plan_of_a_smaller_host(tmp_path):
    drv = _mod("cores_vs_time")
    runs = drv.plan_runs(_cells(), _laptop_levels(drv), LAPTOP_C,
                         _ctx(drv, tmp_path, cpus=(2, 3, 4, 5), dispatcher=1, k_max=4))
    assert sorted({r.meta["k"] for r in runs if r.stage == "vdf-L0"}) == [2, 4]
    assert {_opts(r.argv)["--vdf-cpuset"] for r in runs if r.stage == "vdf-high"} == {"2-5"}
    workers = {"pow-L0": "1,2,4", "pow-rate": "1,2,4", "pow-validation": "1,4"}
    for r in runs:
        if r.stage in workers:
            o = _opts(r.argv)
            assert (o["--cpus"], o["--dispatcher-cpu"], o["--workers"]) == (
                "2-5", "1", workers[r.stage])


def _freq_root(tmp_path):
    root = tmp_path / "freq"
    for cpu, khz in ((2, "2400000"), (3, "3100000")):
        d = root / "sys" / "devices" / "system" / "cpu" / f"cpu{cpu}" / "cpufreq"
        d.mkdir(parents=True)
        (d / "scaling_cur_freq").write_text(khz + "\n")
    (root / "proc").mkdir()
    (root / "proc" / "cpuinfo").write_text(
        "processor\t: 2\ncpu MHz\t\t: 2400.123\n\nprocessor\t: 3\ncpu MHz\t\t: 3099.5\n\n"
        "processor\t: 4\ncpu MHz\t\t: 1800.000\n\n")
    return root


def test_the_frequency_sampler_reads_sysfs_and_cpuinfo(tmp_path):
    drv = _mod("cores_vs_time")
    root = _freq_root(tmp_path)
    assert drv.parse_cpuinfo_mhz((root / "proc" / "cpuinfo").read_text()) == {
        2: "2400.123", 3: "3099.5", 4: "1800.000"}
    sampler = drv.FrequencySampler(str(root), [2, 3, 4], str(tmp_path / "f.csv"))
    rows = sampler.sample_once("vdf-L0")
    assert [(r["cpu"], r["scaling_cur_freq_khz"], r["cpuinfo_mhz"], r["stage"]) for r in rows] == [
        (2, "2400000", "2400.123", "vdf-L0"), (3, "3100000", "3099.5", "vdf-L0"),
        (4, "", "1800.000", "vdf-L0")]                       # cpu 4 has no cpufreq directory


def test_the_frequency_sampler_writes_one_row_per_cpu_and_tick(tmp_path):
    drv = _mod("cores_vs_time")
    path = tmp_path / "f.csv"
    before = threading.active_count()
    sampler = drv.FrequencySampler(str(_freq_root(tmp_path)), [2, 3], str(path), interval_s=0.05)
    sampler.start()
    sampler.set_stage("pow-rate")
    time.sleep(0.4)
    sampler.stop()
    assert threading.active_count() == before
    with open(path, newline="") as fh:
        reader = csv.DictReader(fh)
        assert tuple(reader.fieldnames) == drv.FREQ_FIELDS
        rows = list(reader)
    ticks = {r["tick"] for r in rows}
    assert len(ticks) >= 2
    assert all(sorted(r["cpu"] for r in rows if r["tick"] == t) == ["2", "3"] for t in ticks)
    assert any(r["stage"] == "pow-rate" for r in rows)


def _driver_argv(out, *extra):
    return ["--out-dir", str(out), "--run-id", "r", "--label", "test", "--hashcash-record",
            "h.json", "--equix-record", "e.json", *extra]


def test_the_driver_never_overwrites_a_run(tmp_path, monkeypatch, capsys):
    drv = _mod("cores_vs_time")
    out = tmp_path / "out"
    out.mkdir()
    (out / "r_manifest.json").write_text("{}")
    monkeypatch.setattr(drv.subprocess, "run", lambda *a, **k: pytest.fail("a tool run started"))
    with pytest.raises(SystemExit) as exc:
        drv.main(_driver_argv(out, "--cpus", "1-2", "--dispatcher-cpu", "0"))
    assert exc.value.code == 2 and "never overwritten" in capsys.readouterr().err


def test_the_committed_cells_need_the_equix_record_only(tmp_path, monkeypatch, capsys):
    """Owner, 2026-11-10: Equi-X is the only PoW arm. The committed cells ask for the Equi-X
    record and never for a Hashcash one: a dry run with --equix-record alone lists the cells."""
    drv = _mod("cores_vs_time")
    monkeypatch.setattr(drv.subprocess, "run", lambda *a, **k: pytest.fail("a tool run started"))
    base = ["--out-dir", str(tmp_path / "out"), "--run-id", "r", "--label", "test",
            "--cpus", "1-16", "--dispatcher-cpu", "0"]
    with pytest.raises(SystemExit) as exc:
        drv.main(base)
    err = capsys.readouterr().err
    assert exc.value.code == 2
    assert "--equix-record: the cells' arm equix needs its calibration record" in err
    assert "--hashcash-record:" not in err
    assert drv.main(base + ["--equix-record", "e.json", "--dry-run"]) == 0
    assert not (tmp_path / "out").exists()


def test_the_driver_refuses_a_dispatcher_among_the_workers(tmp_path, monkeypatch, capsys):
    drv = _mod("cores_vs_time")
    monkeypatch.setattr(drv.subprocess, "run", lambda *a, **k: pytest.fail("a tool run started"))
    with pytest.raises(SystemExit) as exc:
        drv.main(_driver_argv(tmp_path / "out", "--cpus", "1-4", "--dispatcher-cpu", "2"))
    assert exc.value.code == 2
    assert "--dispatcher-cpu 2 is one of the worker cpus" in capsys.readouterr().err


# --- the report ---------------------------------------------------------------------------------

def _row(outcome, attempts, wall, ttf=None, *, phase="measured", k=1, w=5000, expected=48000):
    """One raw worker-sweep row, as csv.DictReader gives it."""
    return {"phase": phase, "outcome": outcome, "verified": "true" if outcome == "solved" else "",
            "attempts_total": str(attempts), "solve_wall_s": f"{wall:.9f}",
            "time_to_first_solution_s": "" if ttf is None else f"{ttf:.9f}", "k": str(k),
            "work_param": str(w), "intended_expected_hashes": str(expected), "effort": ""}


def test_the_rate_estimator_by_hand():
    rep = _mod("cores_vs_time_report")
    rows = [_row("deadline", 2000, 2.0), _row("deadline", 2100, 2.0), _row("deadline", 1900, 1.9),
            _row("solved", 500, 0.5, 0.49),
            _row("deadline", 99999, 1.0, phase="warmup"),      # a warm-up never counts
            _row("error", "", 0.1)]                             # neither does an error
    got = rep.rate_estimate(rows)
    a, t = [2000, 2100, 1900, 500], [2.0, 2.0, 1.9, 0.5]
    r = sum(a) / sum(t)
    assert (got["n"], got["attempts"]) == (4, 6500) and got["time_s"] == pytest.approx(6.4)
    assert got["rate_per_s"] == pytest.approx(r) == pytest.approx(1015.625)
    residuals = [ai - r * ti for ai, ti in zip(a, t)]
    se = math.sqrt(sum(e * e for e in residuals) / 3) / (math.sqrt(4) * (sum(t) / 4))
    half = cal.t_quantile(0.975, 3) * se
    assert got["se_per_s"] == pytest.approx(se)
    assert got["ci95_per_s"] == pytest.approx([r - half, r + half])


def test_the_rate_derived_mean_and_its_interval():
    rep = _mod("cores_vs_time_report")
    got = rep.rate_derived(48000, {"rate_per_s": 1000.0, "ci95_per_s": [900.0, 1100.0]})
    assert got["mean_s"] == pytest.approx(48.0)
    assert got["ci95_s"] == pytest.approx([48000 / 1100, 48000 / 900])


def test_the_direct_mean_and_the_consistency_check():
    rep = _mod("cores_vs_time_report")
    direct = cal.describe([1.0, 1.2, 0.8, 1.1, 0.9])
    lo, hi = direct["ci95_mean"]
    inside = rep.consistency(direct, 1.05)
    assert inside["passed"] is True and inside["direct_mean_s"] == pytest.approx(1.0)
    assert inside["direct_ci95_s"] == pytest.approx([lo, hi])
    assert inside["rate_derived_s"] == pytest.approx(1.05)
    assert inside["relative_difference"] == pytest.approx(0.05)
    assert rep.consistency(direct, hi * 1.01)["passed"] is False
    assert rep.consistency(direct, lo * 0.99)["passed"] is False


def test_the_per_solve_overhead_is_the_intercept_of_wall_on_work():
    rep = _mod("cores_vs_time_report")
    rows = [_row("solved", a, 0.004 + a / 1e6, 0.004 + a / 1e6)
            for a in (10000, 20000, 40000, 80000)]
    rows.append(_row("deadline", 5000, 0.5))              # a window is not a real solve
    got = rep.overhead_fit(rows)
    assert got["n"] == 4
    assert got["overhead_s"] == pytest.approx(0.004, abs=1e-9)
    assert got["rate_per_s"] == pytest.approx(1e6, rel=1e-6)


def test_a_ratio_interval_by_the_delta_method():
    rep = _mod("cores_vs_time_report")
    ratio, (lo, hi) = rep.ratio_ci(2.0, 0.1, 0.5, 0.05)
    se = math.sqrt((0.1 / 2.0) ** 2 + (0.05 / 0.5) ** 2)
    z = 1.959963984540054
    assert ratio == pytest.approx(4.0)
    assert (lo, hi) == pytest.approx((4.0 * math.exp(-z * se), 4.0 * math.exp(z * se)))


def test_the_headline_speedup_per_estimator():
    rep = _mod("cores_vs_time_report")
    # L0: real solves, the direct mean ratio; the work-rate ratio beside it
    k1 = [_row("solved", 48000 + i, 0.050 + 0.001 * (i % 3), 0.048 + 0.001 * (i % 3))
          for i in range(30)]
    k4 = [_row("solved", 48000 + i, 0.015 + 0.001 * (i % 3), 0.0135 + 0.001 * (i % 3), k=4)
          for i in range(30)]
    cells = {1: rep.pow_cell(k1, 48000, "direct"), 4: rep.pow_cell(k4, 48000, "direct")}
    s = rep.speedups(cells)
    m1 = statistics.fmean(float(r["time_to_first_solution_s"]) for r in k1)
    m4 = statistics.fmean(float(r["time_to_first_solution_s"]) for r in k4)
    assert s[1]["S"] == pytest.approx(1.0)
    assert s[4]["S"] == pytest.approx(m1 / m4) and s[4]["basis"] == "direct mean ratio"
    r1 = sum(int(r["attempts_total"]) for r in k1) / sum(float(r["solve_wall_s"]) for r in k1)
    r4 = sum(int(r["attempts_total"]) for r in k4) / sum(float(r["solve_wall_s"]) for r in k4)
    assert s[4]["work_rate_ratio"]["value"] == pytest.approx(r4 / r1)
    assert s[4]["ci95"][0] < s[4]["S"] < s[4]["ci95"][1]
    # L1-L3: rate windows, the rate-derived mean ratio (equal to the work-rate ratio)
    w1 = [_row("deadline", 2000 + 10 * i, 2.0) for i in range(30)]
    w4 = [_row("deadline", 7800 + 10 * i, 2.0, k=4) for i in range(30)]
    cells = {1: rep.pow_cell(w1, 10 ** 6, "rate"), 4: rep.pow_cell(w4, 10 ** 6, "rate")}
    s = rep.speedups(cells)
    assert s[4]["basis"] == "rate-derived mean ratio"
    assert s[4]["S"] == pytest.approx(cells[1]["time_to_solution"]["mean_s"]
                                      / cells[4]["time_to_solution"]["mean_s"])
    assert s[4]["S"] == pytest.approx(s[4]["work_rate_ratio"]["value"])


def test_the_figure_inputs():
    rep = _mod("cores_vs_time_report")
    report = {"vdf": [{"evaluator": "library", "level": "L0", "t": 5000, "k": 1,
                       "eval": {"mean": 0.05, "ci95_mean": [0.049, 0.051], "n": 20}}],
              "pow": [{"arm": "hashcash", "level": "L1", "w": 5218662, "k": 4, "estimator": "rate",
                       "time_to_solution": {"mean_s": 12.5, "ci95_s": [12.0, 13.0], "n": 30}}]}
    report["vdf"][0]["run"], report["pow"][0]["run"] = "r-vdf", "r-pow"
    assert rep.FIGURE_FIELDS == ("series", "level", "t_or_w", "k", "mean_s", "ci95_low_s",
                                 "ci95_high_s", "estimator", "n", "run")
    assert rep.figure_rows(report) == [
        {"series": "vdf:library", "level": "L0", "t_or_w": 5000, "k": 1, "mean_s": 0.05,
         "ci95_low_s": 0.049, "ci95_high_s": 0.051, "estimator": "direct", "n": 20,
         "run": "r-vdf"},
        {"series": "pow:hashcash", "level": "L1", "t_or_w": 5218662, "k": 4, "mean_s": 12.5,
         "ci95_low_s": 12.0, "ci95_high_s": 13.0, "estimator": "rate", "n": 30, "run": "r-pow"}]


def _record_run():
    return {"run_id": "r1", "host_fingerprint": seed_arms.host_fingerprint(),
            "measured_utc": "20261027T060000Z", "c_ref_candidates": ["gmpy2-powmod"],
            "c_client_evaluator": "library",
            "labels": {"library": "library (CPython 3.12)",
                       "gmpy2-loop": "gmpy2-loop (gmpy2 2.2.1)",
                       "gmpy2-powmod": "gmpy2-powmod (gmpy2 2.2.1, GMP 6.3.0)"}}


def test_the_record_is_read_by_seed_arms_and_gated(tmp_path):
    rep = _mod("cores_vs_time_report")
    run = _record_run()
    levels = seed_arms.derive_t_levels(
        {"c_ref_s_per_squaring": rep.decimal_string(LAPTOP_C["gmpy2-powmod"])})
    vdf_mean = levels["L2"] * LAPTOP_C["library"]           # about 100 s
    equal = {"level": "L2", "t": levels["L2"], "vdf": {"mean_s": vdf_mean, "n": 20},
             "pow": {"hashcash": {"mean_s": vdf_mean * 1.02, "n": 30},
                     "equix": {"mean_s": vdf_mean * 0.99, "n": 30}}}
    path = tmp_path / "record.json"
    path.write_text(json.dumps(rep.t_level_record(run, LAPTOP_C, equal), indent=1))
    record = seed_arms.read_t_level_record(path)
    assert Fraction(record["c_ref_s_per_squaring"]) == Fraction("0.0000009581")
    assert Fraction(record["c_client_s_per_squaring"]) == Fraction("0.0000096064")
    assert record["c_ref_evaluator"] == run["labels"]["gmpy2-powmod"]
    assert record["c_client_evaluator"] == run["labels"]["library"]
    assert seed_arms.derive_t_levels(record) == levels
    assert seed_arms.equal_time_gate(record, levels)["passed"] is True
    far = dict(equal, pow={"hashcash": {"mean_s": vdf_mean * 1.04, "n": 30}})
    assert seed_arms.equal_time_gate(rep.t_level_record(run, LAPTOP_C, far), levels)["passed"] \
        is False
    with pytest.raises(ValueError):                         # no slope for the c_ref candidate
        rep.t_level_record(run, {"library": LAPTOP_C["library"]}, equal)


def test_a_faster_evaluator_outside_the_candidates_is_reported():
    rep = _mod("cores_vs_time_report")
    c = rep.c_values({"library": 9.6e-6, "gmpy2-loop": 0.5e-6, "gmpy2-powmod": 0.96e-6},
                     ["gmpy2-powmod"], "library")
    assert (c["c_ref"]["evaluator"], c["c_client"]["evaluator"]) == ("gmpy2-powmod", "library")
    assert c["ratios"]["library/gmpy2-powmod"] == pytest.approx(10.0)
    assert any("gmpy2-loop" in w and "faster" in w for w in c["warnings"])


# --- one driver run, end to end -----------------------------------------------------------------

TINY_CELLS = {
    "schema": "cores-vs-time-cells", "schema_version": 1, "description": "the C1 test grid",
    "seed": 42, "k_grid": [1, 2], "levels": ["L0", "L2"], "t_override": {"L2": 3000},
    "c_ref_candidates": ["gmpy2-powmod"], "c_client_evaluator": "library",
    "t_series": {"evaluators": list(EVALUATORS), "t_values": [1000, 2000, 4000], "n": 2,
                 "warmup": 0},
    "vdf": {"L0": {"evaluators": list(EVALUATORS), "k": [1, 2], "n": 2, "warmup": 0},
            "high": {"evaluators": ["library", "gmpy2-powmod"], "k": [1, 2], "n": 2, "warmup": 0}},
    "equal_time": {"level": "L2", "evaluator": "library", "n": 3, "warmup": 0, "pow_k": 1},
    "pow": {"arms": ["hashcash"],
            "L0": {"k": [1, 2], "n": 3, "warmup": 0},
            "rate": {"levels": ["L2"], "k": [1, 2], "window_s": 0.2, "windows": 3, "warmup": 0,
                     "min_total_s": 0.1},
            "validation": {"levels": ["L2"], "k": [1, 2], "n": 3, "warmup": 0,
                           "deadline_factor": 20}},
    "time_estimate": None,
}


def test_one_driver_run_end_to_end(tmp_path):
    """The driver over a tiny grid: VDF (three evaluators) and Hashcash on the canonical modulus, a
    test record, two worker cpus and the dispatcher on a third; L0 and one small T for L2."""
    drv, rep = _mod("cores_vs_time"), _mod("cores_vs_time_report")
    cells_path = tmp_path / "cells.json"
    cells_path.write_text(json.dumps(TINY_CELLS))
    out = tmp_path / "out"
    root = build_sysfs(tmp_path / "sysfs", [(0, i, [c]) for i, c in enumerate(CPUS)])
    assert drv.main(["--cells", str(cells_path), "--out-dir", str(out), "--run-id", "e2e",
                     "--label", "test estimate", "--cpus", cal.cpu_topology.cpulist(CPUS[:2]),
                     "--dispatcher-cpu", str(CPUS[2]), "--hashcash-record",
                     str(_hashcash_record(tmp_path)), "--allow-test-calibration", "--allow-busy",
                     "--topology-root", str(root), "--params-file", str(PARAMS_FILE)]) == 0
    manifest = json.loads((out / "e2e_manifest.json").read_text())
    assert manifest["status"] == "complete" and manifest["label"] == "test estimate"
    assert [r["exit_code"] for r in manifest["runs"]] == [0] * len(manifest["runs"])
    assert {r["stage"] for r in manifest["runs"]} == {
        "t-series", "vdf-L0", "pow-L0", "vdf-high", "pow-rate", "equal-time", "pow-validation"}
    assert manifest["levels"]["L2"] == 3000 and manifest["levels_overridden"] == ["L2"]
    assert manifest["projected_s"]["total_s"] > 0
    report = json.loads((out / "e2e_report.json").read_text())
    assert report["label"] == "test estimate"
    assert report["c"]["c_ref"]["evaluator"] == "gmpy2-powmod"
    assert report["c"]["c_client"]["evaluator"] == "library"
    assert report["placement"] and all(p["ok"] for p in report["placement"])
    assert {(e["evaluator"], e["level"]) for e in report["vdf"]} >= {
        ("library", "L0"), ("gmpy2-loop", "L0"), ("gmpy2-powmod", "L0"), ("library", "L2"),
        ("gmpy2-powmod", "L2")}
    assert {(p["arm"], p["level"], p["estimator"]) for p in report["pow"]} >= {
        ("hashcash", "L0", "direct"), ("hashcash", "L2", "rate"), ("hashcash", "L2", "direct")}
    assert all(p["consistency"] is not None for p in report["pow"]
               if p["level"] == "L2" and p["estimator"] == "direct")
    record = seed_arms.read_t_level_record(out / "e2e_t_level_record.json")
    gate = seed_arms.equal_time_gate(record, seed_arms.derive_t_levels(record))
    assert gate["passed"] is False                          # an overridden L2 never passes
    assert any("not the derived L2 T" in p for p in gate["problems"])
    assert report["equal_time_gate"]["passed"] is False
    with open(out / "e2e_frequency.csv", newline="") as fh:
        assert {int(r["cpu"]) for r in csv.DictReader(fh)} == set(CPUS[:3])
    with open(out / "e2e_figure.csv", newline="") as fh:
        assert tuple(csv.DictReader(fh).fieldnames) == rep.FIGURE_FIELDS


def test_inside_in_node_the_run_leaves_the_report_to_r7_step_3(tmp_path, monkeypatch):
    """R7 job 594 (2026-11-10): inside in_node the run's T-level record would pin the in-node
    record, which in_node writes only after the command exits; writing the report in the run
    made the reader refuse the pin (sha256 None) and the measurement exit 1. Inside in_node the
    run writes its manifest only; RUNBOOK R7.3 writes the report once the in-node record exists."""
    drv = _mod("cores_vs_time")
    cells_path = tmp_path / "cells.json"
    cells_path.write_text(json.dumps(TINY_CELLS))
    out = tmp_path / "out"
    pending = tmp_path / "in-node-e2e.json"                 # in_node writes it after the exit
    monkeypatch.setenv("SEED_IN_NODE_RECORD", str(pending))
    root = build_sysfs(tmp_path / "sysfs", [(0, i, [c]) for i, c in enumerate(CPUS)])
    assert drv.main(["--cells", str(cells_path), "--out-dir", str(out), "--run-id", "e2e",
                     "--label", "test estimate", "--cpus", cal.cpu_topology.cpulist(CPUS[:2]),
                     "--dispatcher-cpu", str(CPUS[2]), "--hashcash-record",
                     str(_hashcash_record(tmp_path)), "--allow-test-calibration", "--allow-busy",
                     "--topology-root", str(root), "--params-file", str(PARAMS_FILE)]) == 0
    manifest = json.loads((out / "e2e_manifest.json").read_text())
    assert manifest["status"] == "complete" and manifest["in_node_record"] == str(pending)
    assert not [p.name for p in out.iterdir() if p.name.startswith("e2e_")
                and p.name not in ("e2e_manifest.json", "e2e_frequency.csv")]
