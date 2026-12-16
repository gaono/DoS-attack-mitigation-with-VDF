"""F-14: the PoW(Equi-X)-vs-VDF cost tool verifies every timed sample and never
overwrites its outputs (``experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py``).
E14 (C8, U9): its micro-benchmarks (worker sweep, VDF T-series, cpuset and concurrent
instances) keep every sample in the raw CSV, report the point values of those rows,
refuse cpus that are not distinct physical cores on one NUMA node, and take their
default output directory from the results layout.

Tier F: the Equi-X arm runs on the fake native adapter
(``tests/pow/backends/equix_fake_native.py``) under a syntax-only library path, and
the VDF arm uses a 64-bit modulus written under ``tmp_path``. Every output stays under
``tmp_path``; no server is started and no port is bound. A run forks one solver worker
before any thread exists and pins this process to one CPU, which a fixture restores.
A benchmark checks its cpus against a fake topology of this process's cpus
(``tests/experiments/fake_sysfs.py``) and forks its solver or instance processes
before any thread exists.
"""

import csv
import dataclasses
import hashlib
import importlib
import json
import multiprocessing
import os
import pathlib
import random
import shutil
import signal
import statistics
import sys
import time
import types

import pytest

from src.pow.backends.equix import native
from src.pow.backends.equix.mapping import effort_for_work
from src.vdf import wesolowski_library as vdf_lib
from tests.pow.backends.equix_fake_native import FakeNativeConfig, build_fake

cal = importlib.import_module("experiments.scripts.pow_equix.calibrate_pow_vs_vdf")

LINUX = sys.platform.startswith("linux")
pytestmark = pytest.mark.skipif(not LINUX, reason="the cost tool pins a CPU and forks a Linux worker")

FAKE_LIBRARY = "/opt/test-only/libequix.so"  # syntax-checked only: the fake adapter is virtual
N_PER_POINT, EFFORTS, BASE_T, SEED = 2, (1, 2), 300, 42
SPY_DELAY_S = 0.3
# The outputs before F-14: the backward-compatible part of the contract.
LEGACY_RAW_FIELDS = ("order", "arm", "point", "sample", "ts_monotonic", "value_s", "vdf_eval_s",
                     "vdf_proof_s", "vdf_total_s", "equix_solve_wall_s", "equix_solve_cpu_s",
                     "equix_attempts", "equix_outcome")
LEGACY_SUMMARY_KEYS = frozenset({"schema", "run_id", "config", "environment", "elapsed_s", "vdf",
                                 "equix", "equix_failures", "matches", "raw_csv"})
TIMED_COLUMNS = ("value_s", "vdf_eval_s", "vdf_proof_s", "vdf_total_s", "equix_solve_wall_s")


@pytest.fixture(autouse=True)
def _sigalrm_watchdog():
    """Hard per-test bound by SIGALRM on the main thread (never a thread), as in
    tests/pow/backends/test_pow_equix.py."""
    def _expire(signum, frame):
        raise TimeoutError("cost-tool test exceeded its 60 s watchdog")

    previous = signal.signal(signal.SIGALRM, _expire)
    signal.setitimer(signal.ITIMER_REAL, 60)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@pytest.fixture(autouse=True)
def _restore_affinity():
    """The tool pins this process to --core; give the test session its CPUs back."""
    saved = os.sched_getaffinity(0)
    yield
    os.sched_setaffinity(0, saved)


@pytest.fixture
def fake_native(monkeypatch):
    """Every EquixBackend the tool builds gets a fresh fake adapter of one library."""
    monkeypatch.delenv("POW_EQUIX_LIBRARY", raising=False)
    monkeypatch.setattr(native, "NativeAdapter", lambda: build_fake(FakeNativeConfig()))


@pytest.fixture
def params_file(tmp_path):
    """A 64-bit VDF modulus under tmp_path; data/vdf_params.txt is never read."""
    path = tmp_path / "vdf_params.txt"
    path.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    return path


CORE = min(os.sched_getaffinity(0)) if LINUX else 0


def _argv(out_dir, params, run_id="r1"):
    return ["--out-dir", str(out_dir), "--run-id", run_id, "--allow-busy",
            "--library", FAKE_LIBRARY, "--params-file", str(params), "--core", str(CORE),
            "--n", str(N_PER_POINT), "--efforts", ",".join(map(str, EFFORTS)),
            "--base-t", str(BASE_T), "--seed", str(SEED), "--solve-deadline-s", "10"]


def _rows(path):
    with open(path, newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader)
        return header, [dict(zip(header, row)) for row in reader]


def _snapshot(directory):
    """Names, bytes (sha256) and mtimes of every file: proves nothing was rewritten."""
    return {p.name: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
            for p in sorted(directory.iterdir())}


def _assert_describe(stats, raw_values):
    """``stats`` (full precision) equals describe() of the 9-decimal raw CSV values."""
    expected = cal.describe([float(v) for v in raw_values])
    assert set(stats) == set(expected) and stats["n"] == expected["n"]
    for key, value in expected.items():
        if value is None:
            assert stats[key] is None, key
        elif key != "n":
            assert stats[key] == pytest.approx(value, abs=1e-8), key


def _must_not_run(name):
    def _fail(*args, **kwargs):
        pytest.fail(f"{name} ran although the run's output already exists")
    return _fail


# --- T14-1, T14-2: outputs are never overwritten ---------------------------------------------

@pytest.mark.parametrize("stray", (("r1_raw.csv",), ("r1_summary.json",),
                                   ("r1_raw.csv", "r1_summary.json")))
def test_existing_output_is_refused_before_any_work(tmp_path, monkeypatch, capsys, params_file,
                                                     stray):
    out = tmp_path / "out"
    out.mkdir()
    for name in stray:
        (out / name).write_bytes(b"an earlier run's output\n")
    before = _snapshot(out)
    for name in ("busy_processes", "pin_to_core", "read_params", "environment_block",
                 "EquixBackend"):
        monkeypatch.setattr(cal, name, _must_not_run(name))
    with pytest.raises(SystemExit) as exc:
        cal.main(_argv(out, params_file))
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "exists" in err
    for name in stray:
        assert str(out / name) in err
    assert _snapshot(out) == before


def test_same_run_id_second_invocation_is_refused(tmp_path, capsys, fake_native, params_file):
    out = tmp_path / "out"
    assert cal.main(_argv(out, params_file)) == 0
    before = _snapshot(out)
    assert set(before) == {"r1_raw.csv", "r1_summary.json"}
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc:
        cal.main(_argv(out, params_file))
    assert exc.value.code == 2
    assert "exists" in capsys.readouterr().err
    assert _snapshot(out) == before


# --- T14-3 .. T14-5: every timed sample is verified, outside its timed region ----------------

def test_every_sample_is_verified_outside_the_timed_region(tmp_path, monkeypatch, fake_native,
                                                           params_file):
    calls = {"vdf": 0, "equix": 0}
    real_vdf_verify = vdf_lib.verify_wesolowski_proof
    real_equix_verify = cal.EquixBackend.verify

    def vdf_spy(*args, **kwargs):
        calls["vdf"] += 1
        time.sleep(SPY_DELAY_S)  # would show up in a timed value if verified inside it
        return real_vdf_verify(*args, **kwargs)

    def equix_spy(self, *args, **kwargs):
        calls["equix"] += 1
        time.sleep(SPY_DELAY_S)
        return real_equix_verify(self, *args, **kwargs)

    monkeypatch.setattr(vdf_lib, "verify_wesolowski_proof", vdf_spy)
    monkeypatch.setattr(cal.EquixBackend, "verify", equix_spy)
    out = tmp_path / "out"
    assert cal.main(_argv(out, params_file)) == 0
    _, rows = _rows(out / "r1_raw.csv")
    vdf_rows = [r for r in rows if r["arm"] == "vdf"]
    solved = [r for r in rows if r["arm"] == "equix" and r["equix_outcome"] == "solved"]
    assert len(vdf_rows) == N_PER_POINT and len(solved) == N_PER_POINT * len(EFFORTS)
    assert calls == {"vdf": len(vdf_rows), "equix": len(solved)}
    assert all(r["verified"] == "true" and r["verify_reason"] == "ok" for r in vdf_rows + solved)
    for row in rows:
        for column in TIMED_COLUMNS:
            if row[column]:
                assert float(row[column]) < SPY_DELAY_S, (column, row)
    summary = json.loads((out / "r1_summary.json").read_text())
    assert summary["status"] == "complete" and summary["verification_failures"] == []
    assert summary["verification"]["inside_timed_region"] is False
    assert summary["verification"]["failed"] == 0
    assert summary["verification"]["verified"] == {"vdf": len(vdf_rows), "equix": len(solved)}


def test_corrupted_equix_solution_is_a_failure_not_a_sample(tmp_path, monkeypatch, capsys,
                                                            fake_native, params_file):
    real_solve = cal.EquixBackend.solve
    corrupted = []

    def solve(self, ctx, work, **kwargs):
        result = real_solve(self, ctx, work, **kwargs)
        if result.outcome == "solved" and not corrupted:
            corrupted.append(work.effort)
            payload = bytes([result.solution_payload[0] ^ 0x01]) + result.solution_payload[1:]
            return dataclasses.replace(result, solution_payload=payload)
        return result

    monkeypatch.setattr(cal.EquixBackend, "solve", solve)
    out = tmp_path / "out"
    rc = cal.main(_argv(out, params_file))
    assert rc == 1  # D14-1: a sample that fails verification fails the run; outputs are kept
    _, rows = _rows(out / "r1_raw.csv")
    summary = json.loads((out / "r1_summary.json").read_text())
    bad = [r for r in rows if r["verified"] == "false"]
    assert len(bad) == 1 and bad[0]["arm"] == "equix" and bad[0]["equix_outcome"] == "solved"
    assert int(bad[0]["point"]) == corrupted[0]
    assert bad[0]["verify_reason"] not in ("", "ok")
    assert summary["verification_failures"] == [
        {"arm": "equix", "point": int(bad[0]["point"]), "sample": int(bad[0]["sample"]),
         "order": int(bad[0]["order"]), "reason": bad[0]["verify_reason"]}]
    assert summary["equix_failures"] == []  # it solved; it is not an unsolved sample
    for effort in EFFORTS:
        good = [r["value_s"] for r in rows if r["arm"] == "equix" and int(r["point"]) == effort
                and r["verified"] == "true"]
        assert len(good) == N_PER_POINT - (effort == corrupted[0])
        _assert_describe(summary["equix"][str(effort)], good)
    assert summary["status"] == "verification_failed"
    assert summary["verification"]["failed"] == 1
    assert "1 samples failed verification (excluded)" in capsys.readouterr().out


def test_corrupted_vdf_proof_is_a_failure_not_a_sample(tmp_path, monkeypatch, capsys,
                                                       fake_native, params_file):
    real_prove = vdf_lib.generate_wesolowski_proof
    corrupted = []

    def prove(N, g, T, y):
        pi, l = real_prove(N, g, T, y)
        if not corrupted:
            corrupted.append(pi)
            return pi + 1, l
        return pi, l

    monkeypatch.setattr(vdf_lib, "generate_wesolowski_proof", prove)
    out = tmp_path / "out"
    rc = cal.main(_argv(out, params_file))
    assert rc == 1
    _, rows = _rows(out / "r1_raw.csv")
    summary = json.loads((out / "r1_summary.json").read_text())
    bad = [r for r in rows if r["verified"] == "false"]
    assert len(bad) == 1 and bad[0]["arm"] == "vdf" and bad[0]["verify_reason"] == "proof_invalid"
    assert summary["verification_failures"] == [
        {"arm": "vdf", "point": BASE_T, "sample": int(bad[0]["sample"]),
         "order": int(bad[0]["order"]), "reason": "proof_invalid"}]
    good = [r for r in rows if r["arm"] == "vdf" and r["verified"] == "true"]
    assert len(good) == N_PER_POINT - 1
    for name, column in (("eval", "vdf_eval_s"), ("proof", "vdf_proof_s"), ("total", "vdf_total_s")):
        _assert_describe(summary["vdf"][name], [r[column] for r in good])
    assert summary["status"] == "verification_failed"
    assert "1 samples failed verification (excluded)" in capsys.readouterr().out


def test_verifier_on_another_library_aborts_before_any_sample(tmp_path, monkeypatch, params_file):
    """The Equi-X verifier must be the very library the solver measures (same so_sha256)."""
    monkeypatch.delenv("POW_EQUIX_LIBRARY", raising=False)
    adapters = iter([build_fake(FakeNativeConfig()),
                     build_fake(FakeNativeConfig(so_sha256="ab" * 32))])
    monkeypatch.setattr(native, "NativeAdapter", lambda: next(adapters))
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as exc:
        cal.main(_argv(out, params_file))
    assert "so_sha256" in str(exc.value.code)
    assert not (out / "r1_raw.csv").exists() and not (out / "r1_summary.json").exists()
    assert multiprocessing.active_children() == []  # the solver worker was closed


# --- T14-6: backward compatibility of a clean run ---------------------------------------------

def test_clean_run_keeps_the_legacy_outputs(tmp_path, fake_native, params_file):
    out = tmp_path / "out"
    assert cal.main(_argv(out, params_file)) == 0
    header, rows = _rows(out / "r1_raw.csv")
    assert tuple(header[:len(LEGACY_RAW_FIELDS)]) == LEGACY_RAW_FIELDS
    schedule = [("vdf", BASE_T, i) for i in range(N_PER_POINT)]
    for effort in EFFORTS:
        schedule += [("equix", effort, i) for i in range(N_PER_POINT)]
    random.Random(SEED).shuffle(schedule)
    assert [(int(r["order"]), r["arm"], int(r["point"]), int(r["sample"])) for r in rows] == \
        [(order, *item) for order, item in enumerate(schedule)]
    summary = json.loads((out / "r1_summary.json").read_text())
    assert LEGACY_SUMMARY_KEYS <= set(summary)
    assert summary["schema"] == "pow-vs-vdf-calibration/v1" and summary["run_id"] == "r1"
    assert summary["equix_failures"] == []
    assert summary["config"] == {"n": N_PER_POINT, "efforts": list(EFFORTS), "base_t": BASE_T,
                                 "seed": SEED, "core": CORE, "mode": "compiled",
                                 "solve_deadline_s": 10.0, "interleaved": True}
    assert summary["raw_csv"] == str(out / "r1_raw.csv")
    vdf_rows = [r for r in rows if r["arm"] == "vdf"]
    for name, column in (("eval", "vdf_eval_s"), ("proof", "vdf_proof_s"), ("total", "vdf_total_s")):
        _assert_describe(summary["vdf"][name], [r[column] for r in vdf_rows])
    for effort in EFFORTS:
        _assert_describe(summary["equix"][str(effort)],
                         [r["value_s"] for r in rows if r["arm"] == "equix"
                          and int(r["point"]) == effort])
    # the shared --out-dir still takes another run id
    assert cal.main(_argv(out, params_file, run_id="r2")) == 0
    assert {p.name for p in out.iterdir()} == {"r1_raw.csv", "r1_summary.json",
                                               "r2_raw.csv", "r2_summary.json"}


# --- E14 (C8, U9): the micro-benchmarks --------------------------------------------------------

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[3]
BENCH_CPUS = sorted(os.sched_getaffinity(0))[:2] if LINUX else []
needs_two_cpus = pytest.mark.skipif(len(BENCH_CPUS) < 2, reason="a benchmark of k = 2 needs "
                                                                 "two cpus")


def _sysfs(tmp_path, cores, **kw):
    """A fake topology tree (tests/experiments/fake_sysfs.py) under tmp_path."""
    helpers = str(PROJECT_ROOT / "tests" / "experiments")
    if helpers not in sys.path:
        sys.path.insert(0, helpers)
    from fake_sysfs import build_sysfs
    return build_sysfs(tmp_path / "sysfs", cores, **kw)


@pytest.fixture
def topology_root(tmp_path):
    """Every cpu of this process one thread of its own core, on one NUMA node."""
    return _sysfs(tmp_path, [(0, i, [c]) for i, c in enumerate(sorted(os.sched_getaffinity(0)))])


@pytest.fixture
def equix_record(tmp_path, fake_native, make_equix_calibration):
    """A synthetic Equi-X record bound to the fake library: (path, loaded record)."""
    backend = cal.EquixBackend(hashx_mode="compiled", library_path=FAKE_LIBRARY, role="server")
    backend.start()
    try:
        record = make_equix_calibration(backend)
    finally:
        backend.close()
    return tmp_path / "equix_calibration.json", record


@pytest.fixture
def hashcash_record(tmp_path, hashcash_record_dict):
    """The synthetic Hashcash record (W = 50 maps to H = 480): (path, loaded record)."""
    path = tmp_path / "hashcash_calibration.json"
    path.write_text(json.dumps(hashcash_record_dict))
    return path, cal.load_calibration(str(path), backend=cal.HashcashBackend(role="server"),
                                      allow_non_experimental=True)


def _bench_argv(out_dir, params, root, *extra, run_id="b1", n=2):
    return ["--out-dir", str(out_dir), "--run-id", run_id, "--allow-busy",
            "--params-file", str(params), "--core", str(BENCH_CPUS[0] if BENCH_CPUS else CORE),
            "--n", str(n), "--seed", str(SEED), "--solve-deadline-s", "10",
            "--topology-root", str(root), *extra]


def _cpus(n):
    return cal.cpu_topology.cpulist(BENCH_CPUS[:n])


def _summary(out, run_id="b1"):
    return json.loads((out / f"{run_id}_summary.json").read_text())


def _plan(cells, n, warmup):
    """The tool's seeded interleaved plan: the measured permutation is drawn first."""
    rng = random.Random(SEED)
    schedule = [(c, i) for c in cells for i in range(n)]
    rng.shuffle(schedule)
    warm = [(c, i) for c in cells for i in range(warmup)]
    rng.shuffle(warm)
    return [("warmup", c, i) for c, i in warm] + [("measured", c, i) for c, i in schedule]


@needs_two_cpus
def test_equix_worker_sweep_keeps_every_challenge_and_reports_its_point_values(
        tmp_path, params_file, topology_root, equix_record):
    """U9: one raw row per challenge, with every per-worker list; the cell statistics, S(k),
    E(k) and the round model are point values of those rows; one solver per k, pinned to the
    k lowest cpus."""
    path, record = equix_record
    out = tmp_path / "out"
    ws, ks, n = (5000, 20000), (1, 2), 3
    assert cal.main(_bench_argv(out, params_file, topology_root, "--library", FAKE_LIBRARY,
                                "--workers", "1,2", "--work-params", "5000,20000",
                                "--calibration-file", str(path), "--allow-test-calibration",
                                "--cpus", _cpus(2), "--warmup", "1", n=n)) == 0
    assert multiprocessing.active_children() == []
    header, rows = _rows(out / "b1_raw.csv")
    assert tuple(header) == cal.WORKER_RAW_FIELDS
    assert [(r["phase"], (int(r["work_param"]), int(r["k"])), int(r["sample"])) for r in rows] \
        == _plan([(w, k) for w in ws for k in ks], n, 1)
    for r in rows:
        k = int(r["k"])
        assert int(r["effort"]) == effort_for_work(int(r["work_param"]), record.backend_obj).effort
        assert r["cpus"] == _cpus(k) and r["outcome"] == "solved" and r["verified"] == "true"
        for column in ("nonces_tried_per_worker", "solutions_examined_per_worker",
                       "native_call_ms_max_per_worker"):
            assert len(json.loads(r[column])) == k, column
        assert float(r["post_winner_drain_s"]) == pytest.approx(
            float(r["solve_wall_s"]) - float(r["time_to_first_solution_s"]), abs=2e-9)
        metrics = json.loads(r["backend_metrics"])
        assert metrics["time_to_first_solution_s"] == pytest.approx(
            float(r["time_to_first_solution_s"]), abs=1e-9)
    summary = _summary(out)
    assert summary["schema"] == cal.BENCHMARK_SCHEMA and summary["benchmark"] == "workers"
    assert summary["status"] == "complete" and summary["verification"]["failed"] == 0
    assert summary["topology"]["cpus"] == BENCH_CPUS
    assert summary["config"]["pool_cpus"] == {"1": BENCH_CPUS[:1], "2": BENCH_CPUS}
    assert {k: p["affinity"] for k, p in summary["solver_processes"].items()} == \
        {"1": BENCH_CPUS[:1], "2": BENCH_CPUS}
    assert summary["record"]["calibration_id"] == record.calibration_id
    assert "no interval" in summary["intervals"] and summary["results_layout"] is None
    measured = [r for r in rows if r["phase"] == "measured"]
    for w in ws:
        cells = {k: summary["cells"][f"W={w},k={k}"] for k in ks}
        for k in ks:
            mine = [r for r in measured if int(r["work_param"]) == w and int(r["k"]) == k]
            for column in ("time_to_first_solution_s", "solve_wall_s", "post_winner_drain_s",
                           "solver_dispatch_overhead_s", "value_s", "result_collection_wait_s"):
                _assert_describe(cells[k][column], [r[column] for r in mine])
            base, cell = cells[1]["time_to_first_solution_s"], cells[k]["time_to_first_solution_s"]
            got = summary["scaling"][str(w)][str(k)]["time_to_first_solution_s"]
            assert got["S_median"] == pytest.approx(base["median"] / cell["median"])
            assert got["S_mean"] == pytest.approx(base["mean"] / cell["mean"])
            assert got["E_median"] == pytest.approx(got["S_median"] / k)
        k1 = [r for r in measured if int(r["work_param"]) == w and int(r["k"]) == 1]
        nonces = [sum(json.loads(r["nonces_tried_per_worker"])) for r in k1]
        times = [float(r["time_to_first_solution_s"]) for r in k1]
        model = summary["model"][str(w)]
        if len(set(nonces)) < 2:
            assert "unavailable" in model
            continue
        fit, q = cal.ols(nonces, times), len(nonces) / sum(nonces)
        assert model["inputs"]["q"] == pytest.approx(q)
        assert model["inputs"]["c_s_per_nonce"] == pytest.approx(fit["slope"], abs=1e-8)
        for k in ks:
            assert model["by_k"][str(k)] == pytest.approx(
                cal.round_model(q, fit["intercept"], fit["slope"], k), rel=1e-3, abs=1e-6)


@needs_two_cpus
def test_hashcash_worker_sweep_maps_w_through_the_record(tmp_path, params_file, topology_root,
                                                        hashcash_record):
    path, record = hashcash_record
    out = tmp_path / "out"
    assert cal.main(_bench_argv(out, params_file, topology_root, "--arm", "hashcash",
                                "--workers", "1,2", "--work-params", "50",
                                "--calibration-file", str(path), "--allow-test-calibration",
                                "--cpus", _cpus(2), n=3)) == 0
    work = cal.HashcashBackend(role="server").work_params(50, record.backend_obj)
    _, rows = _rows(out / "b1_raw.csv")
    assert len(rows) == 2 * 3 and all(r["verified"] == "true" for r in rows)
    for r in rows:
        assert int(r["intended_expected_hashes"]) == work.intended_expected_hashes
        assert r["effort"] == "" and r["nonces_tried_per_worker"] == ""
        per_worker = json.loads(r["hashes_attempted_per_worker"])
        assert len(per_worker) == int(r["k"]) and sum(per_worker) == int(r["attempts_total"])
    summary = _summary(out)
    assert summary["config"]["batch_size"] == cal.HASHCASH_BATCH_SIZE == 512
    assert summary["work"] == {"50": {"intended_expected_hashes": work.intended_expected_hashes,
                                      "target_hex": format(work.target, "x")}}
    assert summary["model"] is None
    assert "result_collection_wait_s" not in summary["cells"]["W=50,k=1"]
    base = summary["cells"]["W=50,k=1"]["time_to_first_solution_s"]
    two = summary["cells"]["W=50,k=2"]["time_to_first_solution_s"]
    assert summary["scaling"]["50"]["2"]["time_to_first_solution_s"]["S_median"] == \
        pytest.approx(base["median"] / two["median"])


@needs_two_cpus
def test_a_worker_sweep_row_counts_the_attempts_of_every_worker(tmp_path, params_file,
                                                                 topology_root, hashcash_record):
    """OPEN-7b (owner 2026-11-08, workaround): the solver child merges the attempts of the
    workers drained after the first solution (F-03) once its timed region has ended, so
    attempts_total and the per-worker list of a k = 2 row cover both workers."""
    path, _record = hashcash_record
    out = tmp_path / "out"
    assert cal.main(_bench_argv(out, params_file, topology_root, "--arm", "hashcash",
                                "--workers", "1,2", "--work-params", "5000",
                                "--calibration-file", str(path), "--allow-test-calibration",
                                "--cpus", _cpus(2), n=6)) == 0
    _, rows = _rows(out / "b1_raw.csv")
    drained = []
    for r in rows:
        assert r["outcome"] == "solved" and r["verified"] == "true"
        metrics = json.loads(r["backend_metrics"])
        per_worker = json.loads(r["hashes_attempted_per_worker"])
        assert metrics["attempts_complete"] is True
        # a worker stopped before its first batch legitimately reports 0 hashes
        assert len(per_worker) == int(r["k"]) and sum(per_worker) == int(r["attempts_total"])
        if metrics["workers_pending_at_return"]:
            assert int(r["k"]) == 2
            drained.append(metrics["drained_attempts"])
    # not vacuous: some k = 2 rows returned before their loser reported, and its hashes count
    assert any(n >= 1 for n in drained), drained


@needs_two_cpus
def test_a_corrupted_sweep_solution_is_a_failure_and_verification_is_outside_the_timing(
        tmp_path, monkeypatch, params_file, topology_root, equix_record):
    real_solve, real_verify = cal.EquixBackend.solve, cal.EquixBackend.verify

    def solve(self, ctx, work, **kwargs):  # runs in the solver processes, forked after the patch
        result = real_solve(self, ctx, work, **kwargs)
        if result.outcome == "solved" and kwargs.get("workers") == 2:
            payload = bytes([result.solution_payload[0] ^ 0x01]) + result.solution_payload[1:]
            return dataclasses.replace(result, solution_payload=payload)
        return result

    def verify(self, *args, **kwargs):  # runs here, after the timed region
        time.sleep(SPY_DELAY_S)
        return real_verify(self, *args, **kwargs)

    monkeypatch.setattr(cal.EquixBackend, "solve", solve)
    monkeypatch.setattr(cal.EquixBackend, "verify", verify)
    out = tmp_path / "out"
    assert cal.main(_bench_argv(out, params_file, topology_root, "--library", FAKE_LIBRARY,
                                "--workers", "1,2", "--calibration-file", str(equix_record[0]),
                                "--allow-test-calibration", "--cpus", _cpus(2), n=2)) == 1
    _, rows = _rows(out / "b1_raw.csv")
    bad = [r for r in rows if r["verified"] == "false"]
    assert len(bad) == 2 and {r["k"] for r in bad} == {"2"}
    assert all(r["verify_reason"] not in ("", "ok") for r in bad)
    for r in rows:
        for column in ("value_s", "solve_wall_s", "time_to_first_solution_s"):
            assert float(r[column]) < SPY_DELAY_S, (column, r)
    summary = _summary(out)
    assert summary["status"] == "verification_failed" and summary["verification"]["failed"] == 2
    assert sorted((f["k"], f["sample"]) for f in summary["verification_failures"]) == \
        [(2, 0), (2, 1)]
    assert summary["cells"]["W=5000,k=2"]["time_to_first_solution_s"]["n"] == 0
    assert summary["cells"]["W=5000,k=1"]["time_to_first_solution_s"]["n"] == 2
    assert summary["scaling"]["5000"]["2"]["time_to_first_solution_s"]["S_median"] is None


@needs_two_cpus
def test_a_solver_on_another_library_stops_the_sweep_before_any_sample(
        tmp_path, monkeypatch, params_file, topology_root, equix_record):
    """The solver processes must load the verifier's library (one so_sha256)."""
    parent = os.getpid()
    monkeypatch.setattr(native, "NativeAdapter", lambda: build_fake(FakeNativeConfig(
        so_sha256=FakeNativeConfig().so_sha256 if os.getpid() == parent else "ab" * 32)))
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as exc:
        cal.main(_bench_argv(out, params_file, topology_root, "--library", FAKE_LIBRARY,
                             "--workers", "1,2", "--calibration-file", str(equix_record[0]),
                             "--allow-test-calibration", "--cpus", _cpus(2)))
    assert "so_sha256" in str(exc.value.code)
    assert not (out / "b1_raw.csv").exists() and not (out / "b1_summary.json").exists()
    assert multiprocessing.active_children() == []


@needs_two_cpus
@pytest.mark.parametrize("benchmark", ("workers", "vdf-instances"))
@pytest.mark.parametrize("layout, code", (("smt-siblings", "TOPOLOGY_SHARED_PHYSICAL_CORE"),
                                          ("two-numa-nodes", "TOPOLOGY_NUMA_SPLIT")))
def test_cpus_on_smt_siblings_or_two_numa_nodes_are_refused_before_any_work(
        tmp_path, monkeypatch, params_file, hashcash_record, benchmark, layout, code):
    """U9: a sibling or a 2-node cpuset is refused: nothing forks, starts or is written."""
    a, b = BENCH_CPUS
    others = [c for c in sorted(os.sched_getaffinity(0)) if c not in (a, b)]
    if layout == "smt-siblings":
        root = _sysfs(tmp_path, [(0, 0, [a, b])] + [(0, i + 1, [c]) for i, c in enumerate(others)])
    else:
        root = _sysfs(tmp_path, [(0, i, [c]) for i, c in enumerate([a, b] + others)],
                      numa={0: [a] + others, 1: [b]})
    for name in ("read_params", "environment_block", "EquixBackend", "HashcashBackend"):
        monkeypatch.setattr(cal, name, _must_not_run(name))
    extra = (("--arm", "hashcash", "--workers", "1,2", "--calibration-file",
              str(hashcash_record[0]), "--allow-test-calibration") if benchmark == "workers"
             else ("--vdf-instances", "1,2"))
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as exc:
        cal.main(_bench_argv(out, params_file, root, *extra, "--cpus", _cpus(2)))
    assert code in str(exc.value.code)
    assert not out.exists()
    assert multiprocessing.active_children() == []


def test_vdf_t_series_keeps_every_sample_and_fits_eval_against_t(tmp_path, params_file,
                                                                 topology_root):
    out = tmp_path / "out"
    ts, n = (100, 200, 300), 3
    assert cal.main(_bench_argv(out, params_file, topology_root, "--vdf-t-series", "100,200,300",
                                "--warmup", "1", n=n)) == 0
    header, rows = _rows(out / "b1_raw.csv")
    assert tuple(header) == cal.VDF_RAW_FIELDS
    labels = [f"T={t}" for t in ts]
    assert [(r["phase"], labels.index(r["cell"]), int(r["sample"])) for r in rows] == \
        _plan(range(len(ts)), n, 1)
    assert all(r["verified"] == "true" and r["cpus"] == str(BENCH_CPUS[0] if BENCH_CPUS else CORE)
               and int(r["pid"]) == os.getpid() for r in rows)
    summary = _summary(out)
    assert summary["benchmark"] == "vdf-t-series" and summary["config"]["t_values"] == list(ts)
    measured = [r for r in rows if r["phase"] == "measured"]
    for t in ts:
        mine = [r for r in measured if int(r["t"]) == t]
        assert len(mine) == n
        for name in ("eval", "proof", "total"):
            _assert_describe(summary["cells"][f"T={t}"][name], [r[f"vdf_{name}_s"] for r in mine])
    fit = summary["fit"]["vdf_eval_s"]
    expected = cal.ols([int(r["t"]) for r in measured], [float(r["vdf_eval_s"]) for r in measured])
    assert fit["samples"]["n"] == len(measured)
    assert fit["samples"]["intercept"] == pytest.approx(expected["intercept"], abs=1e-8)
    assert fit["samples"]["slope"] == pytest.approx(expected["slope"], abs=1e-10)
    assert fit["samples"]["r_squared"] == pytest.approx(expected["r_squared"], abs=1e-3)
    means = cal.ols(list(ts), [summary["cells"][f"T={t}"]["eval"]["mean"] for t in ts])
    assert fit["point_means"] == pytest.approx(means)


@needs_two_cpus
def test_vdf_cpuset_alternates_one_core_and_the_cpuset_before_each_timed_region(
        tmp_path, monkeypatch, params_file, topology_root):
    seen, real_sample = [], cal.vdf_sample

    def spy(N, x, T):
        seen.append(sorted(os.sched_getaffinity(0)))
        return real_sample(N, x, T)

    monkeypatch.setattr(cal, "vdf_sample", spy)
    out = tmp_path / "out"
    assert cal.main(_bench_argv(out, params_file, topology_root, "--vdf-cpuset", _cpus(2),
                                "--base-t", "200", n=3)) == 0
    _, rows = _rows(out / "b1_raw.csv")
    assert sorted(r["cell"] for r in rows) == ["core"] * 3 + ["cpuset"] * 3
    assert seen == [BENCH_CPUS[:1] if r["cell"] == "core" else BENCH_CPUS for r in rows]
    summary = _summary(out)
    core, cpuset = summary["cells"]["core"], summary["cells"]["cpuset"]
    assert core["cpus"] == BENCH_CPUS[:1] and cpuset["cpus"] == BENCH_CPUS
    assert summary["config"]["t"] == 200 and summary["topology"]["cpus"] == BENCH_CPUS
    for name in ("eval", "total"):
        for stat in ("median", "mean"):
            assert summary["ratio"][f"{name}_{stat}"] == pytest.approx(
                cpuset[name][stat] / core[name][stat])


@needs_two_cpus
def test_vdf_instances_run_k_processes_per_batch_on_the_k_lowest_cpus(
        tmp_path, params_file, topology_root):
    out = tmp_path / "out"
    n = 3
    assert cal.main(_bench_argv(out, params_file, topology_root, "--vdf-instances", "1,2",
                                "--cpus", _cpus(2), "--base-t", "2000", "--warmup", "1",
                                n=n)) == 0
    assert multiprocessing.active_children() == []
    _, rows = _rows(out / "b1_raw.csv")
    assert len(rows) == (1 + 2) * (n + 1)
    batches = {}
    for r in rows:
        batches.setdefault(int(r["order"]), []).append(r)
    assert [(b[0]["phase"], int(b[0]["k"]), int(b[0]["sample"])) for _, b in
            sorted(batches.items())] == _plan((1, 2), n, 1)
    for batch in batches.values():
        k = int(batch[0]["k"])
        assert sorted(int(r["instance"]) for r in batch) == list(range(k))
        pids = {int(r["pid"]) for r in batch}
        assert len(pids) == k and os.getpid() not in pids
        assert all(r["cpus"] == _cpus(k) and r["verified"] == "true" for r in batch)
    summary = _summary(out)
    assert [p["affinity"] for p in summary["instance_processes"]["k=1"]] == [BENCH_CPUS[:1]]
    assert [p["affinity"] for p in summary["instance_processes"]["k=2"]] == [BENCH_CPUS] * 2
    for k in (1, 2):
        cell = summary["cells"][f"k={k}"]
        measured = [b for b in batches.values() if b[0]["phase"] == "measured"
                    and int(b[0]["k"]) == k]
        _assert_describe(cell["eval"], [r["vdf_eval_s"] for b in measured for r in b])
        starts = [[float(r["eval_start_s"]) for r in b] for b in measured]
        ends = [[float(r["eval_end_s"]) for r in b] for b in measured]
        _assert_describe(cell["span"], [f"{max(e) - min(s):.9f}" for s, e in zip(starts, ends)])
        assert cell["batches"] == n
        assert cell["batches_overlapping"] == sum(min(e) > max(s) for s, e in zip(starts, ends))
    base, two = summary["cells"]["k=1"], summary["cells"]["k=2"]
    assert summary["by_k"]["2"]["R_median"] == pytest.approx(
        two["eval"]["median"] / base["eval"]["median"])
    assert summary["by_k"]["2"]["R_mean"] == pytest.approx(two["eval"]["mean"] / base["eval"]["mean"])
    assert summary["by_k"]["2"]["throughput_ratio"] == pytest.approx(
        (2 / two["span"]["median"]) / (1 / base["span"]["median"]))
    assert summary["by_k"]["1"]["R_median"] == pytest.approx(1.0)


def test_the_round_model_reproduces_the_e1_quantisation_ratio():
    """§10.2 with the E-1 inputs (DLOG:92): q = 0.14206 at E = 13, a = 0.428 ms, c = 6.869 ms per
    nonce. The median challenge needs 5 nonces, four workers 2 rounds, so T(4)/T(1) at the median
    is 0.407: the note's ratio without the collection wait, which the first-solution time
    excludes."""
    q, a, c = 0.14206, 0.000428, 0.006869
    assert cal.geometric_median(q) == 5
    four = cal.round_model(q, a, c, 4)
    assert four["rounds_median"] == 2
    assert 1 / four["S_median"] == pytest.approx(0.407, abs=5e-4)
    assert four["rounds_mean"] == pytest.approx(1 / (1 - (1 - q) ** 4))
    assert four["S_mean"] == pytest.approx((a + c / q) / (a + c * four["rounds_mean"]))
    one = cal.round_model(q, a, c, 1)
    assert one["S_median"] == pytest.approx(1.0) and one["S_mean"] == pytest.approx(1.0)
    assert cal.geometric_median(1.0) == 1


def test_ols_fits_a_line_and_needs_two_distinct_x():
    assert cal.ols([1, 2, 3], [5, 7, 9]) == {"n": 3, "intercept": pytest.approx(3.0),
                                             "slope": pytest.approx(2.0),
                                             "r_squared": pytest.approx(1.0)}
    assert cal.ols([4, 4, 4], [1, 2, 3]) is None and cal.ols([1], [1]) is None


@pytest.mark.parametrize("kind, results_class, source", (
    ("pilot", "misc", "kind:pilot"), ("experiment", "exp-pc", "env:RESULTS_HOST_CLASS")))
def test_without_out_dir_a_benchmark_goes_to_the_results_layout(
        tmp_path, monkeypatch, params_file, topology_root, kind, results_class, source):
    monkeypatch.setattr(cal, "LAYOUT_BASE", tmp_path)
    for name in ("RESULTS_CLASS", "RESULTS_CLASS_SOURCE", "RESULTS_CLASS_EVIDENCE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("RESULTS_HOST_CLASS", "exp-pc")
    argv = _bench_argv(tmp_path / "unused", params_file, topology_root, "--vdf-t-series", "100",
                       n=1)[2:]
    assert cal.main([*argv, "--kind", kind]) == 0
    run_dir = tmp_path / "experiments/results" / results_class / "client-cost/vdf-t-series/b1"
    assert {p.name for p in run_dir.iterdir()} == {"b1_raw.csv", "b1_summary.json"}
    layout = _summary(run_dir)["results_layout"]
    assert layout["kind"] == kind and layout["results_class"] == results_class
    assert layout["results_class_source"] == source
    assert {"hostname", "cpu_model", "gpu_model", "kernel"} <= set(layout)
    assert not (tmp_path / "unused").exists()


def test_the_interleaved_run_takes_the_results_layout_and_an_explicit_out_dir_wins(
        tmp_path, monkeypatch, fake_native, params_file):
    monkeypatch.setattr(cal, "LAYOUT_BASE", tmp_path / "layout")
    for name in ("RESULTS_CLASS", "RESULTS_CLASS_SOURCE", "RESULTS_CLASS_EVIDENCE"):
        monkeypatch.delenv(name, raising=False)
    assert cal.main(_argv(tmp_path / "unused", params_file)[2:] + ["--kind", "pilot"]) == 0
    run_dir = tmp_path / "layout/experiments/results/misc/client-cost/interleaved/r1"
    summary = json.loads((run_dir / "r1_summary.json").read_text())
    assert summary["schema"] == "pow-vs-vdf-calibration/v1"
    assert summary["results_layout"]["results_class"] == "misc"
    out = tmp_path / "out"
    assert cal.main(_argv(out, params_file, run_id="r2") + ["--kind", "experiment"]) == 0
    assert "results_layout" not in json.loads((out / "r2_summary.json").read_text())
    assert [p.name for p in (tmp_path / "layout/experiments/results").iterdir()] == ["misc"]


@pytest.mark.parametrize("extra, message", (
    (["--workers", "1", "--vdf-t-series", "100"], "one benchmark per run"),
    (["--arm", "hashcash", "--vdf-instances", "1"], "one benchmark per run"),
    (["--workers", "1,2"], "needs --calibration-file"),
    (["--workers", "1,1", "--calibration-file", "rec.json"], "distinct positive integers"),
    (["--workers", "0", "--calibration-file", "rec.json"], "distinct positive integers"),
    (["--work-params", "x", "--calibration-file", "rec.json"], "comma list of integers"),
    (["--vdf-t-series", "100", "--efforts", "1"], "--efforts: not an option of vdf-t-series"),
    (["--vdf-t-series", "100", "--base-t", "200"], "--base-t: not an option of vdf-t-series"),
    (["--vdf-t-series", "100", "--cpus", "0"], "--cpus: not an option of vdf-t-series"),
    (["--vdf-instances", "1", "--vdf-n", "2"], "--vdf-n: not an option of vdf-instances"),
    (["--calibration-file", "rec.json"],
     "--calibration-file: not an option of the interleaved run"),
    (["--topology-root", "/"], "--topology-root: not an option of the interleaved run"),
    (["--arm", "hashcash", "--calibration-file", "rec.json", "--library", "/opt/x/libequix.so"],
     "--library: not an option of workers"),
    (["--vdf-instances", "1,2", "--cpus", "0"], "needs 2"),
    (["--vdf-instances", "1", "--cpus", "2-1"], "runs backwards"),
    (["--vdf-cpuset", "0"], "has one cpu"),
))
def test_benchmark_usage_errors_exit_2_before_any_work(tmp_path, monkeypatch, capsys, extra,
                                                       message):
    for name in ("busy_processes", "pin_to_core", "read_params", "environment_block",
                 "check_benchmark_cpus"):
        monkeypatch.setattr(cal, name, _must_not_run(name))
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as exc:
        cal.main(["--out-dir", str(out), *extra])
    assert exc.value.code == 2
    assert message in capsys.readouterr().err
    assert not out.exists()


def test_without_out_dir_or_kind_nothing_runs(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cal, "LAYOUT_BASE", tmp_path)
    with pytest.raises(SystemExit) as exc:
        cal.main(["--vdf-t-series", "100"])
    assert exc.value.code == 2 and "--kind" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


# --- CI-1, RM-2, RM-1 (c) (owner, 2026-10-15): the intervals of a finished run -----------------
# C7a's method (experiments/seed/validation/aggregate_campaign.py), mirrored in the tool: the
# percentile bootstrap, B = 10 000, seed 0, the cells of a ratio resampled independently. A
# whole run's intervals resample STATS_REPLICATES times to stay quick; the bootstrap itself is
# compared with the aggregator's at the default B.

STATS_REPLICATES = 200


def _aggregator():
    """C7a's implementation, experiments/seed/validation/aggregate_campaign.py."""
    path = str(PROJECT_ROOT / "experiments" / "seed" / "validation")
    if path not in sys.path:
        sys.path.insert(0, path)
    return importlib.import_module("aggregate_campaign")


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(cal, "BOOTSTRAP_REPLICATES", STATS_REPLICATES)


def _intervals(out, run_id="b1"):
    assert cal.main(["--intervals", str(out)]) == 0
    return json.loads((out / f"{run_id}_intervals.json").read_text())


def _verified_floats(rows, column, **match):
    """A column of the measured, verified rows whose columns equal ``match``."""
    return [float(r[column]) for r in rows if r["phase"] == "measured" and r["verified"] == "true"
            and all(r[key] == str(value) for key, value in match.items())]


# RA2-14 (re-audit 2026-10-18): how far a point estimate the --intervals run recomputes from
# the raw CSV may lie from the summary's, which uses the times as measured. The CSV keeps every
# time with 9 decimals (calibrate_pow_vs_vdf._f9, 1 ns resolution), so a stored time lies
# within e = CSV_TIME_ERROR_S = 0.5 ns of the measured one, and a span of two stored times
# within 2e. When every value of a sample moves by at most e, so does every order statistic
# and the mean: a statistic a' of the stored values (median or mean) lies within e of the
# measured a. For a ratio,
#     |(a'/b') / (a/b) - 1| <= (e/a + e/b) / (1 - e/b),
# and since a >= a' - e and b >= b' - e, the stored statistics minus e give a bound at least as
# large. For the ~42 us evaluations of the T = 200 cpuset cells it is about 2.4e-5. The
# rel=1e-6 it replaces was finer than the CSV resolves: the re-audit saw rel 1.12e-6 in a full
# suite and 2 failures in 30 runs of the test alone.
CSV_TIME_ERROR_S = 0.5e-9
# RA2-14b: time.perf_counter counts seconds since boot as a double, whose spacing grows with
# the host's uptime: 0.06 ns at 4 days, 1.9 ns at 116 days (1e7 s). On a long-running host a
# stored time is therefore up to the full CSV_TIME_ERROR_S from the measured one, where on a
# freshly booted one the rounding removes only a float residue. Shifting perf_counter by this
# much makes that case happen on any host.
UPTIME_116_DAYS_S = 1e7


def _csv_ratio_rel(statistic, a, b, error=CSV_TIME_ERROR_S):
    """The relative bound of statistic(a) / statistic(b) over stored values, each within
    ``error`` of its measured value, against the same ratio of the measured values."""
    lo_a, lo_b = statistic(a) - error, statistic(b) - error
    return (error / lo_a + error / lo_b) / (1 - error / lo_b)


# RA2-14b, the same resolution propagated to the T-series fit: the OLS slope over (x_i, y_i)
# is sum(w_i * y_i) with w_i = (x_i - mean(x)) / sum((x_j - mean(x))^2), so stored times each
# within e of the measured ones move it by at most e * sum(|w_i|), an absolute bound. With
# two T values a < b it is 2e / (b - a): 1e-11 s per unit of T for T = 100 and 200. The
# rel=1e-6 it replaces (in effect pytest's default abs=1e-12) failed 11 of 20 runs of the
# long-uptime test below.
def _csv_slope_abs(xs, error=CSV_TIME_ERROR_S):
    """The absolute bound of an OLS slope over ``xs`` when every y is a stored time within
    ``error`` of its measured value."""
    mean = statistics.fmean(xs)
    return error * sum(abs(x - mean) for x in xs) / sum((x - mean) ** 2 for x in xs)


def _forbidden(name):
    def _fail(*args, **kwargs):
        pytest.fail(f"{name} ran in the read-only --intervals")
    return _fail


def test_the_intervals_use_c7a_s_bootstrap():
    """CI-1, mirrored: the constants, the quantile, the ratio and the bootstrap are the
    aggregator's, so configuration 2 and the campaign share one method."""
    agg = _aggregator()
    assert (cal.BOOTSTRAP_REPLICATES, cal.BOOTSTRAP_SEED, cal.CONFIDENCE) == \
        (agg.BOOTSTRAP_REPLICATES, agg.BOOTSTRAP_SEED, agg.CONFIDENCE) == (10_000, 0, 0.95)
    rng = random.Random(7)
    a = [rng.lognormvariate(0, 0.3) for _ in range(40)]
    b = [rng.lognormvariate(0.5, 0.3) for _ in range(25)]
    pairs = [(rng.randint(1, 9), rng.random()) for _ in range(30)]
    for p in (0.025, 0.25, 0.5, 0.975):
        assert cal.nearest_rank(sorted(a), p) == agg.nearest_rank(sorted(a), p)
    assert cal.median_ratio(a, b) == agg.median_ratio(a, b)
    assert cal.median_ratio(a, [0.0]) is None and agg.median_ratio(a, [0.0]) is None

    def per_nonce(p):
        return sum(t for _, t in p) / sum(n for n, _ in p)
    for statistic, samples in ((statistics.median, [a]), (cal.median_ratio, [a, b]),
                               (cal.mean_ratio, [a, b]), (per_nonce, [pairs])):
        assert cal.bootstrap_ci(statistic, samples, replicates=STATS_REPLICATES) == \
            agg.bootstrap_ci(statistic, samples, replicates=STATS_REPLICATES)
    assert cal.bootstrap_ci(statistics.median, [a]) == agg.bootstrap_ci(statistics.median, [a])
    assert cal.bootstrap_ci(statistics.median, [[]]) is None
    assert cal.bootstrap_ci(lambda xs: None, [a], replicates=5) is None


def test_the_intervals_bootstrap_bounds_are_the_ranks_250_and_9750_of_10000():
    """AGG-5 (owner, 2026-10-18): the mirrored bootstrap's bounds are ranks 250 and 9 750 of
    B = 10 000 (C7a, CI-1), as the aggregator's; a statistic without ties tells 250 from 251."""
    gen = random.Random(11)
    data = [gen.uniform(0.01, 0.09) for _ in range(40)]
    rng = random.Random(0)
    xs = sorted(data)
    reps = sorted(statistics.fmean(rng.choices(xs, k=len(xs))) for _ in range(10_000))
    assert reps[249] != reps[250]
    assert cal.bootstrap_ci(statistics.fmean, [data], replicates=10_000) == \
        [reps[249], reps[9749]]


@needs_two_cpus
def test_the_intervals_of_an_equix_sweep_are_c7a_s_on_its_raw_rows(
        tmp_path, params_file, topology_root, equix_record, quick):
    """CI-1, RM-2: per cell the median's interval; per W and k > 1 S(k) and E(k), median and
    mean ratios on both times, the k = 1 and k cells resampled independently (C7a's call);
    the round model's S(k) from the k = 1 cell's (nonces, time) pairs. The run's directory
    gains only <run_id>_intervals.json."""
    path, _record = equix_record
    out = tmp_path / "out"
    assert cal.main(_bench_argv(out, params_file, topology_root, "--library", FAKE_LIBRARY,
                                "--workers", "1,2", "--work-params", "5000",
                                "--calibration-file", str(path), "--allow-test-calibration",
                                "--cpus", _cpus(2), "--warmup", "1", n=8)) == 0
    before = _snapshot(out)
    got = _intervals(out)
    after = _snapshot(out)
    assert set(after) - set(before) == {"b1_intervals.json"}
    assert {name: after[name] for name in before} == before
    summary, (_, rows) = _summary(out), _rows(out / "b1_raw.csv")
    agg = _aggregator()
    assert got["schema"] == cal.INTERVALS_SCHEMA and got["benchmark"] == "workers"
    for name, key in (("b1_summary.json", "summary_sha256"), ("b1_raw.csv", "raw_csv_sha256")):
        assert got[key] == hashlib.sha256((out / name).read_bytes()).hexdigest()
    assert (got["bootstrap"]["replicates"], got["bootstrap"]["seed"],
            got["bootstrap"]["level"]) == (STATS_REPLICATES, 0, 0.95)
    for metric in cal.SCALING_TIMES:
        base = _verified_floats(rows, metric, work_param=5000, k=1)
        two = _verified_floats(rows, metric, work_param=5000, k=2)
        assert len(base) == len(two) == 8
        for k, xs in ((1, base), (2, two)):
            cell = got["cells"][f"W=5000,k={k}"][metric]
            assert cell["n"] == 8
            assert cell["median_ci95"] == agg.bootstrap_ci(statistics.median, [xs],
                                                           replicates=STATS_REPLICATES)
        s, point = got["scaling"]["5000"]["2"][metric], summary["scaling"]["5000"]["2"][metric]
        assert s["S_median"]["ci95"] == agg.bootstrap_ci(agg.median_ratio, [base, two],
                                                         replicates=STATS_REPLICATES)
        assert s["S_mean"]["ci95"] == cal.bootstrap_ci(cal.mean_ratio, [base, two])
        assert s["S_median"]["point"] == pytest.approx(point["S_median"], rel=1e-6)
        assert s["S_mean"]["point"] == pytest.approx(point["S_mean"], rel=1e-6)
        assert s["E_median_ci95"] == [x / 2 for x in s["S_median"]["ci95"]]
        assert s["E_mean_ci95"] == [x / 2 for x in s["S_mean"]["ci95"]]
    assert set(got["scaling"]["5000"]) == {"2"}             # k = 1 is the baseline (C7a)
    pairs = [(sum(json.loads(r["nonces_tried_per_worker"])), float(r["time_to_first_solution_s"]))
             for r in rows
             if r["phase"] == "measured" and r["verified"] == "true" and r["k"] == "1"]
    model = got["model"]["5000"]
    assert model["challenges"] == len(pairs) == 8 and set(model["by_k"]) == {"2"}
    assert len({n for n, _ in pairs}) >= 2        # the seeded run's k = 1 cell has a fit
    for key in ("S_median", "S_mean"):
        entry = model["by_k"]["2"][key]
        assert entry["point"] == pytest.approx(summary["model"]["5000"]["by_k"]["2"][key],
                                               rel=1e-3)
        assert entry["ci95"] == cal.bootstrap_ci(lambda p, key=key: cal._model_stat(p, 2, key),
                                                 [pairs])


def test_the_round_model_interval_resamples_the_k1_pairs_together(quick):
    """RM-2 (a): pairs drawn from a known q and a linear time. The interval holds the model's
    point, narrows as the cell grows (by about the square root of its size) and holds the
    model at the true inputs for the larger cell; one distinct nonce count has no fit, so
    there is no value and no interval."""
    q, a, c = 0.15, 0.0004, 0.0068
    rng = random.Random(3)

    def draw(n):
        pairs = []
        for _ in range(n):
            nonces = 1
            while rng.random() >= q:
                nonces += 1
            pairs.append((nonces, a + c * nonces + rng.gauss(0, 0.0002)))
        return pairs
    small, large = cal._model_ci(draw(100), 4, "S_mean"), cal._model_ci(draw(1600), 4, "S_mean")
    for entry in (small, large):
        assert entry["ci95"][0] <= entry["point"] <= entry["ci95"][1]
    assert large["ci95"][1] - large["ci95"][0] < (small["ci95"][1] - small["ci95"][0]) / 2
    assert large["ci95"][0] <= cal.round_model(q, a, c, 4)["S_mean"] <= large["ci95"][1]
    assert cal._model_ci([(5, 0.03)] * 20, 4, "S_mean") == {"point": None, "ci95": None}


def test_the_intervals_use_the_summary_s_rows_and_refuse_another_count(
        tmp_path, capsys, params_file, topology_root, quick):
    """Warm-up rows never enter an interval, and the slope of eval on T resamples each T's
    cell independently. A raw CSV whose measured, verified rows are not the summary's count
    is refused (exit 2) and nothing is written."""
    out = tmp_path / "out"
    assert cal.main(_bench_argv(out, params_file, topology_root, "--vdf-t-series", "100,200",
                                "--warmup", "1", n=4)) == 0
    bad = tmp_path / "bad"
    shutil.copytree(out, bad)
    header, rows = _rows(bad / "b1_raw.csv")
    next(r for r in rows if r["phase"] == "measured")["verified"] = "false"
    with open(bad / "b1_raw.csv", "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=header)
        writer.writeheader()
        writer.writerows(rows)
    with pytest.raises(SystemExit) as exc:
        cal.main(["--intervals", str(bad)])
    assert exc.value.code == 2 and "the summary counted 4" in capsys.readouterr().err
    assert not (bad / "b1_intervals.json").exists()

    got, summary, (_, rows) = _intervals(out), _summary(out), _rows(out / "b1_raw.csv")
    assert any(r["phase"] == "warmup" for r in rows)
    cells = {t: _verified_floats(rows, "vdf_eval_s", cell=f"T={t}") for t in (100, 200)}
    for t, xs in cells.items():
        entry, stats = got["cells"][f"T={t}"], summary["cells"][f"T={t}"]["eval"]
        assert entry["n"] == stats["n"] == 4
        assert entry["median"] == pytest.approx(stats["median"], abs=1e-8)
        assert entry["median_ci95"] == cal.bootstrap_ci(statistics.median, [xs])

    def slope(at_100, at_200):
        return cal.ols([100] * len(at_100) + [200] * len(at_200), at_100 + at_200)["slope"]
    fit = got["fit"]["vdf_eval_s"]["samples"]
    assert fit["slope"] == pytest.approx(             # RA2-14b: the CSV's resolution
        summary["fit"]["vdf_eval_s"]["samples"]["slope"],
        abs=_csv_slope_abs([t for t, xs in cells.items() for _ in xs]))
    assert fit["slope_ci95"] == cal.bootstrap_ci(slope, [cells[100], cells[200]])


def test_the_t_series_slope_agrees_within_the_csv_resolution_at_a_long_uptime(
        tmp_path, params_file, topology_root, monkeypatch):
    """RA2-14b: the T-series slope that --intervals recomputes from the raw CSV agrees with
    the summary's on a host up for 116 days, where a stored time is up to the CSV's full
    0.5 ns from the measured one."""
    real = time.perf_counter
    monkeypatch.setattr(time, "perf_counter", lambda: real() + UPTIME_116_DAYS_S)
    out = tmp_path / "out"
    assert cal.main(_bench_argv(out, params_file, topology_root, "--vdf-t-series", "100,200",
                                "--warmup", "1", n=4)) == 0
    got, summary, (_, rows) = _intervals(out), _summary(out), _rows(out / "b1_raw.csv")
    # the shift reached the timed regions: every stored time lies on the shifted clock's
    # 2^-29 s grid, to the CSV's 0.5 ns (a time of an unshifted clock does not)
    grid = 2.0 ** -29
    assert all(abs(x / grid - round(x / grid)) <= CSV_TIME_ERROR_S / grid + 1e-6
               for x in _verified_floats(rows, "vdf_eval_s"))
    xs = [t for t in (100, 200) for _ in _verified_floats(rows, "vdf_eval_s", cell=f"T={t}")]
    assert got["fit"]["vdf_eval_s"]["samples"]["slope"] == pytest.approx(
        summary["fit"]["vdf_eval_s"]["samples"]["slope"], abs=_csv_slope_abs(xs))


@needs_two_cpus
def test_the_intervals_of_the_cpuset_and_instances_runs(tmp_path, params_file, topology_root,
                                                        quick):
    """The cpuset ratios (cpuset over core); against k = 1, R(k) over the instance samples and
    the throughput ratio over the batch spans; each pair of cells resampled independently.
    The point estimates agree with the summary's within the CSV's resolution (RA2-14)."""
    agg = _aggregator()
    out = tmp_path / "cpuset"
    assert cal.main(_bench_argv(out, params_file, topology_root, "--vdf-cpuset", _cpus(2),
                                "--base-t", "200", n=4)) == 0
    got, summary, (_, rows) = _intervals(out), _summary(out), _rows(out / "b1_raw.csv")
    for name in ("eval", "total"):
        core = _verified_floats(rows, f"vdf_{name}_s", cell="core")
        cpuset = _verified_floats(rows, f"vdf_{name}_s", cell="cpuset")
        median, mean = got["ratio"][f"{name}_median"], got["ratio"][f"{name}_mean"]
        assert median["ci95"] == agg.bootstrap_ci(agg.median_ratio, [cpuset, core],
                                                  replicates=STATS_REPLICATES)
        assert mean["ci95"] == cal.bootstrap_ci(cal.mean_ratio, [cpuset, core])
        assert median["point"] == pytest.approx(
            summary["ratio"][f"{name}_median"], rel=_csv_ratio_rel(statistics.median, cpuset, core))
        assert mean["point"] == pytest.approx(
            summary["ratio"][f"{name}_mean"], rel=_csv_ratio_rel(statistics.fmean, cpuset, core))

    out = tmp_path / "instances"
    assert cal.main(_bench_argv(out, params_file, topology_root, "--vdf-instances", "1,2",
                                "--cpus", _cpus(2), "--base-t", "2000", n=4)) == 0
    got, summary, (_, rows) = _intervals(out), _summary(out), _rows(out / "b1_raw.csv")
    assert set(got["by_k"]) == {"2"}                        # k = 1 is the baseline
    one, two = (_verified_floats(rows, "vdf_eval_s", k=k) for k in (1, 2))
    r_median = got["by_k"]["2"]["R_median"]
    assert r_median["ci95"] == agg.bootstrap_ci(agg.median_ratio, [two, one],
                                                replicates=STATS_REPLICATES)
    assert r_median["point"] == pytest.approx(
        summary["by_k"]["2"]["R_median"], rel=_csv_ratio_rel(statistics.median, two, one))
    assert got["by_k"]["2"]["R_mean"]["point"] == pytest.approx(
        summary["by_k"]["2"]["R_mean"], rel=_csv_ratio_rel(statistics.fmean, two, one))
    spans = {}
    for k in (1, 2):
        batches = {}
        for r in rows:
            if r["phase"] == "measured" and r["k"] == str(k):
                batches.setdefault(r["order"], []).append(r)
        spans[k] = [max(float(r["eval_end_s"]) for r in b) - min(float(r["eval_start_s"])
                                                                for r in b)
                    for b in batches.values()]
    throughput = got["by_k"]["2"]["throughput_ratio"]
    assert len(spans[1]) == len(spans[2]) == 4
    assert throughput["point"] == pytest.approx(        # a span is two stored times: 2e
        summary["by_k"]["2"]["throughput_ratio"],
        rel=_csv_ratio_rel(statistics.median, spans[1], spans[2], error=2 * CSV_TIME_ERROR_S))
    assert throughput["ci95"] == cal.bootstrap_ci(
        lambda s1, s2: 2 * statistics.median(s1) / statistics.median(s2), [spans[1], spans[2]])


def test_intervals_measure_nothing_never_overwrite_and_repeat(
        tmp_path, monkeypatch, capsys, params_file, topology_root, quick):
    """Read-only: no pinning, process, backend, library or VDF evaluation; an existing
    intervals file is refused (exit 2) and kept; a copy of the run gives the same intervals."""
    out = tmp_path / "out"
    assert cal.main(_bench_argv(out, params_file, topology_root, "--vdf-t-series", "100,200",
                                n=3)) == 0
    shutil.copytree(out, tmp_path / "copy")
    for name in ("pin_to_core", "vdf_sample", "read_params", "environment_block",
                 "check_benchmark_cpus", "busy_processes", "EquixBackend", "HashcashBackend",
                 "resolve_library_path", "run_benchmark", "run"):
        monkeypatch.setattr(cal, name, _forbidden(name))
    monkeypatch.setattr(cal.os, "sched_setaffinity", _forbidden("sched_setaffinity"))
    monkeypatch.setattr(cal.multiprocessing, "get_context", _forbidden("get_context"))
    first = _intervals(out)
    kept = _snapshot(out)
    with pytest.raises(SystemExit) as exc:
        cal.main(["--intervals", str(out / "b1_summary.json")])
    assert exc.value.code == 2 and "never overwritten" in capsys.readouterr().err
    assert _snapshot(out) == kept
    second = _intervals(tmp_path / "copy")
    paths = ("summary", "raw_csv")
    assert {k: v for k, v in first.items() if k not in paths} == \
        {k: v for k, v in second.items() if k not in paths}


@pytest.mark.parametrize("extra, message", (
    (["--workers", "1,2"], "--workers: not an option of --intervals"),
    (["--n", "5", "--seed", "1"], "--n, --seed: not an option of --intervals"),
))
def test_intervals_take_no_other_option(tmp_path, capsys, extra, message):
    with pytest.raises(SystemExit) as exc:
        cal.main(["--intervals", str(tmp_path), *extra])
    assert exc.value.code == 2 and message in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("files, message", (
    ({}, "holds 0 *_summary.json files"),
    ({"a_summary.json": {}, "b_summary.json": {}}, "holds 2 *_summary.json files"),
    ({"r1_summary.json": {"schema": "pow-vs-vdf-calibration/2", "run_id": "r1"}},
     "is not a pow-vs-vdf-benchmark/v1 benchmark summary"),
    ({"r1_summary.json": {"schema": cal.BENCHMARK_SCHEMA, "benchmark": "workers",
                          "run_id": "r1", "raw_csv": "/elsewhere/r1_raw.csv"}},
     "r1_raw.csv, the summary's raw_csv beside it, is missing"),
))
def test_intervals_refuse_what_is_not_a_finished_benchmark_run(tmp_path, capsys, files, message):
    for name, content in files.items():
        (tmp_path / name).write_text(json.dumps(content))
    with pytest.raises(SystemExit) as exc:
        cal.main(["--intervals", str(tmp_path)])
    assert exc.value.code == 2 and message in capsys.readouterr().err
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(files)


def test_the_record_s_round_model_is_reported_beside_the_measured_one():
    """RM-1 (c): beside the measured-q model, the prediction with the record's q = 1 - (1 -
    p_effort(E))^s, s the record's solutions per call, and this run's per-nonce time fit."""
    pairs = [(1, 0.0072), (2, 0.0140), (4, 0.0276), (7, 0.0480), (3, 0.0208)]
    work = types.SimpleNamespace(effort=13)
    block = cal.equix_model_block({5000: pairs}, [1, 4], {5000: work}, 1.991833)["5000"]
    fit = cal.ols([n for n, _ in pairs], [t for _, t in pairs])
    q = 1 - (1 - float(cal.p_effort(13))) ** 1.991833
    assert q == pytest.approx(1 - (1 - 1 / 13) ** 1.991833, rel=1e-8)    # §10.2's 1/E
    prediction = block["record_prediction"]
    assert prediction["q"] == pytest.approx(q) and prediction["solutions_per_call"] == 1.991833
    assert prediction["effort"] == 13
    for k in ("1", "4"):
        assert prediction["by_k"][k] == pytest.approx(
            cal.round_model(q, fit["intercept"], fit["slope"], int(k)))
        assert block["by_k"][k] == pytest.approx(
            cal.round_model(len(pairs) / 17, fit["intercept"], fit["slope"], int(k)))
    assert cal.equix_model_block({5000: pairs}, [1], {5000: work})["5000"][
        "record_prediction"] is None


@pytest.mark.parametrize("value, expected", (("1.991833", 1.991833), ("2", 2.0), (None, None)))
def test_the_record_s_solutions_per_call_is_read_as_a_number(value, expected):
    payload = {} if value is None else {"solutions_per_solve_mean": value}
    record = types.SimpleNamespace(calibration_id="r", backend_payload=payload)
    assert cal.record_solutions_per_call(record) == expected


@pytest.mark.parametrize("value", ("abc", "0", "-1", "nan", "inf"))
def test_a_record_s_solutions_per_call_that_is_not_a_positive_number_is_refused(value):
    record = types.SimpleNamespace(calibration_id="r",
                                   backend_payload={"solutions_per_solve_mean": value})
    with pytest.raises(SystemExit, match="is not a positive number"):
        cal.record_solutions_per_call(record)


# --- R1R-6 (W): every calibrate_pow_vs_vdf path warms up before its first timed sample ---------
# Behavioural: SEED_STEADY_WARMUP is set, steady_warmup.warm_up is a spy, and the in-process
# timed primitives (vdf_sample, equix_sample) are spies; the worker and instance processes time
# in forked children, so for those the spy records whether any raw row exists yet.

def _warm_spy(monkeypatch, tmp_path, events, raw=None):
    monkeypatch.setenv(cal.steady_warmup.ENV, str(tmp_path / "warmup.jsonl"))
    # campaign fixes stage 8: these tests place the steady regime's warm-up (cold is the
    # default; test_the_cold_regime_gaps_before_every_timed_sample covers it)
    monkeypatch.setenv(cal.steady_warmup.REGIME_ENV, "steady")

    def warm(label, cpus=None, **kw):
        rows = None
        if raw is not None and raw.exists():
            rows = max(0, len(raw.read_text().splitlines()) - 1)
        events.append(("warm", label, sorted(cpus) if cpus is not None else None, rows))
        return {"passed": True}
    monkeypatch.setattr(cal.steady_warmup, "warm_up", warm)


def _timed_spy(monkeypatch, events, name):
    real = getattr(cal, name)

    def spy(*a, **kw):
        events.append(("timed", name))
        return real(*a, **kw)
    monkeypatch.setattr(cal, name, spy)


def test_the_interleaved_run_warms_its_core_before_the_first_timed_sample(
        tmp_path, monkeypatch, fake_native, params_file):
    events = []
    _warm_spy(monkeypatch, tmp_path, events)
    _timed_spy(monkeypatch, events, "vdf_sample")
    _timed_spy(monkeypatch, events, "equix_sample")
    assert cal.main(_argv(tmp_path / "out", params_file)) == 0
    assert events[0][:3] == ("warm", "r1 interleaved", [CORE])
    assert [e for e in events if e[0] == "warm"] == [events[0]]
    assert any(e[0] == "timed" for e in events)


def test_the_cold_regime_gaps_before_every_timed_sample(tmp_path, monkeypatch, fake_native,
                                                        params_file):
    """Stage 8 (F-26): in the cold regime (the default) the interleaved run's warm-up is the idle
    gap (no busy loop) and every timed sample follows a 2-s gap (sample_gap)."""
    events = []
    monkeypatch.setenv(cal.steady_warmup.ENV, str(tmp_path / "warmup.jsonl"))
    monkeypatch.delenv(cal.steady_warmup.REGIME_ENV, raising=False)

    def gap_warm(label, cpus=None, **kw):
        events.append(("gap-warm", label, sorted(cpus) if cpus is not None else None))
        return {"passed": True}

    def steady(*a, **kw):
        raise AssertionError("the steady warm-up ran in the cold regime")
    monkeypatch.setattr(cal.steady_warmup, "idle_gap", gap_warm)
    monkeypatch.setattr(cal.steady_warmup, "warm_up", steady)
    real_gap = cal.steady_warmup.sample_gap

    def gap():                         # the real decision, without the 2-s sleep
        return events.append(("gap", real_gap(sleep=lambda s: None))) or 2.0
    monkeypatch.setattr(cal.steady_warmup, "sample_gap", gap)
    _timed_spy(monkeypatch, events, "vdf_sample")
    _timed_spy(monkeypatch, events, "equix_sample")
    assert cal.main(_argv(tmp_path / "out", params_file)) == 0
    assert events[0] == ("gap-warm", "r1 interleaved", [CORE])
    timed = [i for i, e in enumerate(events) if e[0] == "timed"]
    assert timed and all(events[i - 1] == ("gap", 2.0) for i in timed)


def test_the_t_series_benchmark_warms_before_the_first_timed_sample(
        tmp_path, monkeypatch, params_file, topology_root):
    events = []
    _warm_spy(monkeypatch, tmp_path, events)
    _timed_spy(monkeypatch, events, "vdf_sample")
    assert cal.main(_bench_argv(tmp_path / "out", params_file, topology_root,
                                "--vdf-t-series", "100,200", "--warmup", "1")) == 0
    assert events[0][0] == "warm" and events[0][1] == "b1 vdf-t-series"
    assert sum(1 for e in events if e[0] == "timed") >= 4


@needs_two_cpus
def test_the_worker_sweep_and_the_instances_warm_before_any_raw_row(
        tmp_path, monkeypatch, params_file, topology_root, hashcash_record):
    for extra, label in ((("--arm", "hashcash", "--workers", "1,2", "--work-params", "50",
                           "--calibration-file", str(hashcash_record[0]),
                           "--allow-test-calibration", "--cpus", _cpus(2)), "workers"),
                         (("--vdf-instances", "1,2", "--cpus", _cpus(2), "--base-t", "200"),
                          "vdf-instances")):
        out, events = tmp_path / label, []
        _warm_spy(monkeypatch, tmp_path, events, raw=out / "b1_raw.csv")
        assert cal.main(_bench_argv(out, params_file, topology_root, *extra)) == 0
        warms = [e for e in events if e[0] == "warm"]
        assert len(warms) == 1 and warms[0][1] == f"b1 {label}"
        assert warms[0][3] in (None, 0)                     # no raw row before the warm-up
        assert set(BENCH_CPUS[:2]) <= set(warms[0][2])
        _, rows = _rows(out / "b1_raw.csv")
        assert rows                                          # and timed rows after it
