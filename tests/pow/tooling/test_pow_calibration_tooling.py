"""Tests for the Hashcash calibration tooling (readiness plan sections 13-19, phases C2-C3).

The end-to-end fixture runs the real tools as subprocesses with tiny parameters
and a lightweight 64-bit VDF modulus under a temporary directory: nothing is
written inside the repository and no VDF file is modified.
"""

import copy
import hashlib
import json
import os
import pathlib
import shutil
import statistics
import subprocess
import sys

import pytest

from tests.pow.tooling.fake_topology import CORE_IDS, topology_args

from experiments.scripts.pow_calibration import (
    compat_check, estimate, make_record, run_hash_rate, run_vdf_cvdf, samples, validate_record)
from experiments.scripts.pow_pilot import hashes, manifest
from src.pow.backends.hashcash import backend as hashcash_backend
from src.pow.backends.hashcash.backend import HashcashBackend, exact_geometric_median
from src.pow.calibration import CalibrationError, canonical_json, load_calibration

REPO = pathlib.Path(__file__).resolve().parents[3]
SCRIPTS = REPO / "experiments" / "scripts" / "pow_calibration"
POLICY_DIR = SCRIPTS / "config"  # committed policies, read only
ENV_CLASS = "local-development"
W = 100
CAL_ID = "hashcash-localdev-20260101-1"


def _tool(name, *args, timeout=300):
    return subprocess.run([sys.executable, str(SCRIPTS / name), *map(str, args)],
                          capture_output=True, text=True, timeout=timeout, cwd=str(REPO))


@pytest.fixture
def keep_affinity():
    saved = os.sched_getaffinity(0)
    yield
    os.sched_setaffinity(0, saved)


def _sha_of_repo_logs():
    logs = REPO / "logs"
    return {p.name: hashes.sha256_file(p) for p in sorted(logs.glob("*"))
            if p.is_file()} if logs.is_dir() else {}


def session_once(request, key, build):
    """Build ``key`` once per pytest session. Importing a session fixture into another
    test module registers it a second time; this keeps the expensive real runs single."""
    cache = getattr(request.session, "_pow_session_cache", None)
    if cache is None:
        cache = request.session._pow_session_cache = {}
    if key not in cache:
        cache[key] = build()
    return cache[key]


@pytest.fixture(scope="session")
def stage(request, tmp_path_factory):
    """One complete calibration stage: two r_hash runs, one VDF run, all under tmp."""
    return session_once(request, "stage", lambda: _build_stage(tmp_path_factory))


def _build_stage(tmp_path_factory):
    root = tmp_path_factory.mktemp("calstage")
    from src.vdf import wesolowski_library as vdf_lib
    params = root / "vdf_params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    logs_before = _sha_of_repo_logs()
    frozen_params = hashes.sha256_file(REPO / "data" / "vdf_params.txt")
    for run_id in ("r1", "r2"):
        r = _tool("run_hash_rate.py", "--environment-class", ENV_CLASS, "--cpuset", "1",
                  "--warmup-samples", 5, "--measured-samples", 30,
                  "--attempts-per-sample", 200704, "--output-root", root, "--run-id", run_id)
        assert r.returncode == 0, r.stderr
        r = _tool("estimate.py", root / "calibration" / ENV_CLASS / run_id,
                  "--grid", "8,32", "--n-per-point", 30, "--bootstrap-seed", 7)
        assert r.returncode == 0, r.stderr
    r = _tool("run_vdf_cvdf.py", "--environment-class", ENV_CLASS, "--w", W,
              "--cpuset-server", "0", "--cpuset-client", "1", "--warmup-invocations", 5,
              "--measured-invocations", 30, "--output-root", root, "--run-id", "vdf-r1",
              "--params-file", params, "--approved-by", "test-owner",
              "--approved-utc", "2026-01-01T00:00:00Z", "--approval-statement", "test only")
    assert r.returncode == 0, r.stdout + r.stderr
    assert _sha_of_repo_logs() == logs_before  # repository logs/ restored exactly
    assert hashes.sha256_file(REPO / "data" / "vdf_params.txt") == frozen_params
    base = root / "calibration" / ENV_CLASS
    return {"root": root, "r1": base / "r1", "r2": base / "r2", "vdf": base / "vdf-r1",
            "params": params}


# --- injected r_hash samples (deterministic; no timing measurement) --------------------------------
# The r_hash runner's only timing seam is ``run_hash_rate.take_sample``. These helpers run the real
# tool (affinity, raw-sample writer, manifest) in a subprocess with that one function replaced by a
# fixed sample plan; validity is still assigned by the tool's own ``samples.classify_validity`` and
# ``estimate.py`` runs unchanged, so the tests are deterministic under host load.

_INJECTED_ATTEMPTS = 200704  # whole batches of 4096 and of 512 (A25-38: the probe runs whole batches)
_INJECTED_RUNNER = """
import json, os, sys
from experiments.scripts.pow_calibration import run_hash_rate, samples
plan = json.loads(sys.argv[1])
def take_sample(index, phase, attempts, cpuset, *, batch_size=None):
    wall_s, cpu_s = plan[index]
    row = {"sample_index": index, "phase": phase, "attempts": attempts, "wall_s": wall_s,
           "hashes_per_s": attempts / wall_s, "cpu_s": cpu_s, "cpu_wall_ratio": cpu_s / wall_s,
           "ts_monotonic": 1000.0 + index, "ts_wall": 1767225600.0 + index}
    row["validity"] = samples.classify_validity(
        row, requested_attempts=attempts,
        affinity_ok=frozenset(os.sched_getaffinity(0)) == cpuset)
    return row
run_hash_rate.take_sample = take_sample
sys.exit(run_hash_rate.main(sys.argv[2:]))
"""
_LOW_CPU_WALL_RATIO = 0.8658  # the value observed when host load invalidated a real sample (E4)


def _sample_plan(n_warmup=5, n_measured=30, *, invalid=(), base_rate=1_500_000.0):
    """``[wall_s, cpu_s]`` per sample index; indices in ``invalid`` get a low CPU/wall ratio."""
    plan = []
    for i in range(n_warmup + n_measured):
        rate = base_rate * (1 + 0.004 * ((i * 7) % 11 - 5) / 5)
        wall_s = _INJECTED_ATTEMPTS / rate
        plan.append([wall_s, wall_s * (_LOW_CPU_WALL_RATIO if i in invalid else 0.999)])
    return plan


def _injected_r_hash_run(root, run_id, plan, n_warmup=5, n_measured=30):
    assert len(plan) == n_warmup + n_measured
    r = subprocess.run(
        [sys.executable, "-c", _INJECTED_RUNNER, json.dumps(plan), "--environment-class",
         ENV_CLASS, "--cpuset", "1", "--warmup-samples", str(n_warmup), "--measured-samples",
         str(n_measured), "--attempts-per-sample", str(_INJECTED_ATTEMPTS), "--output-root",
         str(root), "--run-id", run_id],
        capture_output=True, text=True, timeout=120, cwd=str(REPO))
    assert r.returncode == 0, r.stdout + r.stderr
    run_dir = root / "calibration" / ENV_CLASS / run_id
    r = _tool("estimate.py", run_dir, "--grid", "8,32", "--n-per-point", 30, "--bootstrap-seed", 7)
    assert r.returncode == 0, r.stderr
    return run_dir


@pytest.fixture(scope="session")
def fixed_stage(request, stage, tmp_path_factory):
    """``stage`` with both r_hash runs replaced by injected, all-valid sample plans.

    The VDF run is copied from ``stage``: its validity depends only on the protocol outcome
    and a generous invocation timeout, never on a timing bound."""
    return session_once(request, "fixed_stage",
                        lambda: _build_fixed_stage(stage, tmp_path_factory))


def _build_fixed_stage(stage, tmp_path_factory):
    root = tmp_path_factory.mktemp("calfixed")
    base = root / "calibration" / ENV_CLASS
    base.mkdir(parents=True)
    shutil.copytree(stage["vdf"], base / "vdf-r1")
    r1 = _injected_r_hash_run(root, "r1", _sample_plan())
    r2 = _injected_r_hash_run(root, "r2", _sample_plan(base_rate=1_510_000.0))
    return {"root": root, "r1": r1, "r2": r2, "vdf": base / "vdf-r1", "params": stage["params"]}


def _copy_stage(stage, tmp_path):
    """A private, mutable copy of the stage with the same run:// layout."""
    root = tmp_path / "results"
    shutil.copytree(stage["root"] / "calibration", root / "calibration")
    base = root / "calibration" / ENV_CLASS
    return {"root": root, "r1": base / "r1", "r2": base / "r2", "vdf": base / "vdf-r1"}


# OB-7: every record-tool call passes the session fake sysfs (tests/pow/tooling/fake_topology.py)
_topology_args = topology_args


def _generate(st, out_dir, *, cal_id=CAL_ID, label=make_record.LABEL_FREEZE_CANDIDATE,
              extra=()):
    argv = ["--r-hash-run", str(st["r1"]), "--vdf-run", str(st["vdf"]),
            "--reproducibility-run", str(st["r2"]), "--calibration-id", cal_id,
            "--label", label, "--environment-class", ENV_CLASS,
            "--raw-samples-storage", "run-local", "--out-dir", str(out_dir),
            "--allow-dirty-development", *extra]
    return make_record.generate(make_record.build_parser().parse_args(_topology_args(argv)))


def _wide_policy(**bounds):
    policy = validate_record.load_policy(POLICY_DIR / "policy-development.json")
    policy = copy.deepcopy(policy)
    policy["head_stage"] = "C1-C9"
    policy["bounds"].update({"cv_max": 10.0, "half_median_ratio": [0.01, 100.0],
                             "cpu_wall_ratio_median_min": 0.0,
                             "geometric_median_ratio": [0.001, 1000.0],
                             "reproducibility_rel_diff_max": 10.0})
    policy["bounds"].update(bounds)
    return policy


def _validate(record_path, st, policy, stage_name="b", **kw):
    return validate_record.validate(
        record_path, stage=stage_name, policy=policy,
        environment_path=st["r1"] / "environment.json", results_root=st["root"],
        foundation=manifest.git_head_full(), **kw)


def _reseal(record_path, mutate):
    """Write a VARIANT record (new integrity) next to the original; used to build the
    experimental-versus-official cases without ever editing a generated record."""
    record = json.loads(pathlib.Path(record_path).read_text())
    mutate(record)
    record.pop("integrity_sha256")
    record["integrity_sha256"] = hashlib.sha256(canonical_json(record)).hexdigest()
    pathlib.Path(record_path).write_text(json.dumps(record))
    return record


def _codes(result):
    return set(result["reason_codes"])


# --- 13.1 raw-sample writer ---------------------------------------------------------

def _row(i, phase="measured", rate=1000.0, validity="valid", ratio=1.0):
    return {"sample_index": i, "phase": phase, "attempts": 100, "wall_s": 100 / rate,
            "hashes_per_s": rate, "cpu_s": ratio * 100 / rate, "cpu_wall_ratio": ratio,
            "ts_monotonic": float(i), "ts_wall": 1.0e9 + i, "validity": validity}


def test_sample_writer_header_no_overwrite_reproducible(tmp_path):
    assert samples.HEADER == ("sample_index", "phase", "attempts", "wall_s", "hashes_per_s",
                              "cpu_s", "cpu_wall_ratio", "ts_monotonic", "ts_wall", "validity")
    for name in ("a.csv", "b.csv"):
        with samples.SampleWriter(tmp_path / name) as writer:
            for i in range(3):
                writer.append(_row(i))
            assert writer.rows_written == 3
    assert hashes.sha256_file(tmp_path / "a.csv") == hashes.sha256_file(tmp_path / "b.csv")
    assert (tmp_path / "a.csv").read_text().splitlines()[0] == ",".join(samples.HEADER)
    assert len(samples.read_samples(tmp_path / "a.csv")) == 3
    with pytest.raises(FileExistsError):
        samples.SampleWriter(tmp_path / "a.csv")
    with samples.SampleWriter(tmp_path / "c.csv") as writer:
        with pytest.raises(ValueError, match="phase"):
            writer.append(_row(0, phase="pilot"))
        with pytest.raises(ValueError, match="validity"):
            writer.append(_row(0, validity="invalid:because"))
        with pytest.raises(ValueError, match="row keys"):
            writer.append({"sample_index": 0})


def test_sample_reader_rejects_malformed(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("x,y\n1,2\n")
    with pytest.raises(ValueError, match="header"):
        samples.read_samples(bad)
    bad.write_text(",".join(samples.HEADER) + "\n0,measured,100\n")
    with pytest.raises(ValueError, match="columns"):
        samples.read_samples(bad)
    bad.write_text(",".join(samples.HEADER) + "\n0,measured,x,1,1,1,1,1,1,valid\n")
    with pytest.raises(ValueError, match="line 2"):
        samples.read_samples(bad)


@pytest.mark.parametrize("change,expected", [
    ({}, "valid"),
    ({"wall_s": 0.0}, "invalid:wall_nonpositive"),
    ({"cpu_s": None}, "invalid:missing_field"),
    ({"attempts": 99}, "invalid:attempts_mismatch"),
    ({"cpu_wall_ratio": 0.89}, "invalid:cpu_wall_ratio_low"),
    ({"cpu_wall_ratio": 0.9}, "valid"),
])
def test_validity_taxonomy(change, expected):
    row = _row(0)
    row.update(change)
    assert samples.classify_validity(row, requested_attempts=100) == expected
    assert samples.classify_validity(_row(0), requested_attempts=100,
                                     affinity_ok=False) == "invalid:affinity_mismatch"


# --- 13.2 hash-rate runner ---------------------------------------------------------------

def _probe_args(root, run_id="p1", **over):
    args = {"--cpuset": "1", "--warmup-samples": "2", "--measured-samples": "3",
            "--attempts-per-sample": "4096", "--output-root": str(root), "--run-id": run_id,
            "--environment-class": ENV_CLASS}
    args.update(over)
    return [x for pair in args.items() for x in pair]


def test_probe_is_the_backend_function_and_counts(tmp_path, monkeypatch, keep_affinity):
    calls, batches = [], []
    real = hashcash_backend.probe_hash_rate
    spy_log = tmp_path / "probe_calls.jsonl"  # the probe runs in a forked worker (A25-38)

    def spy(hash_fn, seed, attempts, *, batch_size):
        with open(spy_log, "a") as fh:
            fh.write(json.dumps([hash_fn is hashlib.sha256, len(seed), attempts, batch_size]) + "\n")
        return real(hash_fn, seed, attempts, batch_size=batch_size)

    monkeypatch.setattr(hashcash_backend, "probe_hash_rate", spy)
    import socket
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("network used"))
    assert run_hash_rate.main(_probe_args(tmp_path)) == 0
    for is_sha256, seed_len, attempts, batch_size in map(json.loads, spy_log.read_text().splitlines()):
        calls.append((hashlib.sha256 if is_sha256 else None, seed_len, attempts))
        batches.append(batch_size)
    assert calls == [(hashlib.sha256, 32, 4096)] * 5  # the backend probe, fresh 32-byte seeds
    run_dir = tmp_path / "calibration" / ENV_CLASS / "p1"
    rows = samples.read_samples(run_dir / "raw_samples.csv")
    assert [r["phase"] for r in rows] == ["warmup"] * 2 + ["measured"] * 3
    assert [r["sample_index"] for r in rows] == [0, 1, 2, 3, 4]
    probe = json.loads((run_dir / "probe_manifest.json").read_text())
    assert probe["run_type"] == "calibration" and probe["status"] == "complete"
    assert probe["affinity_before"] == probe["affinity_after"] == [1]
    assert probe["git_head_full"] == manifest.git_head_full()
    assert probe["raw_samples_sha256"] == hashes.sha256_file(run_dir / "raw_samples.csv")
    assert probe["probe_function"].endswith("probe_hash_rate")
    # the solver's default batch size reaches the probe and is recorded with the probe method
    assert batches == [hashcash_backend._DEFAULT_BATCH_SIZE] * 5
    assert probe["batch_size"] == hashcash_backend._DEFAULT_BATCH_SIZE
    assert probe["probe_method"] == "solver-job-loop/v2"
    assert (run_dir / "stdout.log").is_file() and (run_dir / "environment.json").is_file()
    assert run_hash_rate.main(_probe_args(tmp_path)) == 3  # an existing run is never overwritten


def test_probe_passes_the_requested_batch_size(tmp_path, monkeypatch, keep_affinity):
    real = hashcash_backend.probe_hash_rate
    spy_log = tmp_path / "probe_batches.txt"  # the probe runs in a forked worker (A25-38)

    def spy(hash_fn, seed, attempts, *, batch_size):
        with open(spy_log, "a") as fh:
            fh.write(f"{batch_size}\n")
        return real(hash_fn, seed, attempts, batch_size=batch_size)

    monkeypatch.setattr(hashcash_backend, "probe_hash_rate", spy)
    assert run_hash_rate.main(_probe_args(tmp_path, **{"--batch-size": "512"})) == 0
    batches = [int(line) for line in spy_log.read_text().splitlines()]
    assert batches == [512] * 5
    probe = json.loads((tmp_path / "calibration" / ENV_CLASS / "p1"
                        / "probe_manifest.json").read_text())
    assert probe["batch_size"] == 512
    assert run_hash_rate.main(_probe_args(tmp_path, "p2", **{"--batch-size": "0"})) == 3


def test_probe_refuses_when_affinity_differs(tmp_path, monkeypatch, keep_affinity):
    monkeypatch.setattr(os, "sched_getaffinity", lambda pid: {0, 1})
    assert run_hash_rate.main(_probe_args(tmp_path)) == 1
    assert not (tmp_path / "calibration").exists()  # refused before creating anything


def test_probe_run_type_and_output_root_rules(tmp_path, keep_affinity):
    assert run_hash_rate.main(_probe_args(tmp_path, **{"--run-type": "dryrun"})) == 3
    assert run_hash_rate.main(_probe_args(tmp_path, "dryrun-x")) == 3
    assert run_hash_rate.main(_probe_args(tmp_path, "dryrun-x", **{"--run-type": "dryrun"})) == 0
    probe = json.loads((tmp_path / "calibration" / ENV_CLASS / "dryrun-x"
                        / "probe_manifest.json").read_text())
    assert probe["run_type"] == "dryrun"
    foreign = REPO / "experiments" / "results" / "pow-equix"
    existed = foreign.exists()  # git-ignored; a host may hold Equi-X runs there (F-16)
    assert run_hash_rate.main(_probe_args(foreign)) == 3  # output-root guard
    assert foreign.exists() == existed  # the refused probe created no root ...
    assert not (foreign / "calibration" / ENV_CLASS / "p1").exists()  # ... and no run


# --- 13.3 / 15 estimator ---------------------------------------------------------------------

def test_describe_exact_statistics():
    values = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0]
    d = estimate.describe(values, bootstrap_seed=1)
    assert d["n_measured"] == 10 and d["mean"] == 55.0
    assert d["median"] == d["p50"] == 55.0
    assert d["std"] == pytest.approx(30.276503540974915)  # n - 1 denominator
    assert d["cv"] == pytest.approx(30.276503540974915 / 55.0)
    assert d["p10"] == pytest.approx(19.0) and d["p90"] == pytest.approx(91.0)  # type 7
    assert d["p95"] == {"value": pytest.approx(95.5), "insufficient_n": True}
    assert (d["min"], d["max"]) == (10.0, 100.0)
    assert d["sample_order_stability"] == {"spearman_rho": pytest.approx(1.0),
                                           "half_median_ratio": pytest.approx(30.0 / 80.0)}
    assert estimate.describe(list(range(1, 41)), bootstrap_seed=1)["p95"]["insufficient_n"] is False
    odd = estimate.describe([1.0, 2.0, 3.0, 4.0, 5.0], bootstrap_seed=1)
    assert odd["sample_order_stability"]["half_median_ratio"] == pytest.approx(1.5 / 4.0)
    one = estimate.describe([7.0], bootstrap_seed=1)
    assert one["std"] is None and one["cv"] is None and one["sample_order_stability"] is None
    assert estimate.describe([], bootstrap_seed=1)["median"] is None


def test_bootstrap_is_deterministic_under_a_seed():
    values = [float(v) for v in (3, 9, 4, 1, 7, 8, 2, 6, 5, 10)]
    a = estimate.bootstrap_median_ci(values, seed=42)
    assert a == estimate.bootstrap_median_ci(values, seed=42)
    assert a != estimate.bootstrap_median_ci(values, seed=43)
    assert a["B"] == 10000 and a["method"] == "percentile" and a["seed"] == 42
    assert min(values) <= a["low"] <= statistics.median(values) <= a["high"] <= max(values)


def test_spearman_average_ranks_for_ties():
    assert estimate.spearman_rho([1, 2, 3, 4], [10, 20, 20, 40]) == pytest.approx(
        0.9486832980505138)
    assert estimate.spearman_rho([1, 2, 3], [3, 2, 1]) == pytest.approx(-1.0)
    assert estimate.spearman_rho([1, 2, 3], [5, 5, 5]) is None
    assert estimate._average_ranks([10, 20, 20, 40]) == [1.0, 2.5, 2.5, 4.0]


def test_summary_excludes_and_counts_without_deleting():
    rows = [_row(0, "warmup", 5.0), _row(1, rate=100.0), _row(2, rate=300.0),
            _row(3, rate=1.0, validity="invalid:cpu_wall_ratio_low", ratio=0.5),
            _row(4, rate=200.0), _row(5, rate=2.0, validity="invalid:attempts_mismatch")]
    s = estimate.summarize_samples(rows, bootstrap_seed=3)
    assert (s["n_total"], s["n_warmup"], s["n_measured_attempted"], s["n_measured"]) == (6, 1, 5, 3)
    assert s["invalid_sample_count"] == 2 and s["infrastructure_anomaly_count"] == 1
    assert s["invalid_sample_reasons"]["cpu_wall_ratio_low"] == 1
    assert s["invalid_sample_reasons"]["attempts_mismatch"] == 1
    assert s["median"] == 200.0 and s["mean"] == 200.0  # invalid and warm-up rows unused
    assert s["censored_count"] == 0 and s["warmup_median"] == 5.0
    assert len(rows) == 6  # nothing was removed
    rows.append(_row(6, validity="invalid:unknown_reason"))
    with pytest.raises(ValueError, match="unknown validity"):
        estimate.summarize_samples(rows, bootstrap_seed=3)


def test_geometric_check_uses_exact_median(tmp_path):
    check = estimate.geometric_check((4, 16), 7, tmp_path / "g.csv")
    assert check["grid"] == [4, 16] and check["n_per_point"] == 7
    for point in check["points"]:
        target = hashcash_backend.target_from_expected_hashes(point["expected_hashes"])
        assert point["m_star"] == exact_geometric_median(target) and point["n"] == 7
        assert point["median_ratio"] == point["median_attempts"] / point["m_star"]
    lines = (tmp_path / "g.csv").read_text().splitlines()
    assert lines[0] == ",".join(estimate.GEOMETRIC_HEADER) and len(lines) == 15
    with pytest.raises(FileExistsError):
        estimate.geometric_check((4,), 1, tmp_path / "g.csv")


def test_estimate_file_contents(fixed_stage):
    est = json.loads((fixed_stage["r1"] / "estimate.json").read_text())
    assert est["n_warmup"] == 5 and est["n_measured"] == 30 and est["bootstrap_seed"] == 7
    assert est["r_hash_estimator"] == "median" and est["r_hash_per_s"] == repr(est["median"])
    assert est["estimator_rationale"] == estimate.ESTIMATOR_RATIONALE
    assert est["raw_samples_sha256"] == hashes.sha256_file(fixed_stage["r1"] / "raw_samples.csv")
    assert _tool("estimate.py", fixed_stage["r1"]).returncode == 3  # never overwrites estimate.json



def _injected_variant(fixed_stage, tmp_path, run_id, plan, n_measured):
    """A private copy of ``fixed_stage`` whose ``r1`` is a new injected run."""
    st = _copy_stage(fixed_stage, tmp_path)
    st["r1"] = _injected_r_hash_run(st["root"], run_id, plan, n_measured=n_measured)
    return st


def _estimate_of(run_dir):
    return json.loads((run_dir / "estimate.json").read_text())


def _counts_status(result):
    (check,) = [c for c in result["checks"] if c["id"] == "B-D1-counts"]
    return check["status"]


def _planned_rates(plan, skip=()):
    return [_INJECTED_ATTEMPTS / wall for i, (wall, _cpu) in enumerate(plan)
            if i >= 5 and i not in skip]


def test_injected_all_thirty_samples_valid(fixed_stage, tmp_path):
    est = _estimate_of(fixed_stage["r1"])
    assert (est["n_measured_attempted"], est["n_measured"], est["invalid_sample_count"]) == (30, 30, 0)
    assert est["infrastructure_anomaly_count"] == 0
    assert est["median"] == statistics.median(_planned_rates(_sample_plan()))
    st = _copy_stage(fixed_stage, tmp_path)
    _generate(st, tmp_path / "out")
    result = _validate(tmp_path / "out" / f"{CAL_ID}.json", st, _wide_policy())
    assert result["status"] == "VALID" and _counts_status(result) == "VALID"


def test_injected_one_invalid_sample_is_rejected_and_29_of_30_reported(fixed_stage, tmp_path):
    bad = 5 + 17  # a measured sample
    plan = _sample_plan(invalid=(bad,))
    st = _injected_variant(fixed_stage, tmp_path, "r1-one-invalid", plan, 30)
    rows = samples.read_samples(st["r1"] / "raw_samples.csv")
    assert len(rows) == 35  # the invalid row is kept, labelled, never deleted
    assert [(r["sample_index"], r["validity"]) for r in rows if r["validity"] != "valid"] == \
        [(bad, "invalid:cpu_wall_ratio_low")]
    est = _estimate_of(st["r1"])
    assert (est["n_measured_attempted"], est["n_measured"], est["invalid_sample_count"]) == (30, 29, 1)
    assert est["invalid_sample_reasons"]["cpu_wall_ratio_low"] == 1
    assert est["infrastructure_anomaly_count"] == 1
    assert est["median"] == statistics.median(_planned_rates(plan, skip=(bad,)))
    _generate(st, tmp_path / "out")
    result = _validate(tmp_path / "out" / f"{CAL_ID}.json", st, _wide_policy())
    assert result["status"] == "INVALID" and "SAMPLE_COUNTS" in _codes(result)
    assert _counts_status(result) == "INVALID"


@pytest.mark.parametrize("n_invalid", [1, 2])
def test_injected_invalid_sample_count_max_boundary(fixed_stage, tmp_path, n_invalid):
    """B-D1 needs exactly ``n_measured`` valid samples AND ``invalid <= invalid_sample_count_max``
    (0 in the committed development policy). Attempting ``30 + k`` samples with ``k`` invalid
    keeps 30 valid, so only the invalid-count bound decides: ``k - 1`` rejects, ``k`` accepts."""
    n = 30 + n_invalid
    invalid = tuple(5 + 3 + 7 * k for k in range(n_invalid))
    st = _injected_variant(fixed_stage, tmp_path, f"r1-{n_invalid}-invalid",
                           _sample_plan(n_measured=n, invalid=invalid), n)
    est = _estimate_of(st["r1"])
    assert (est["n_measured_attempted"], est["n_measured"], est["invalid_sample_count"]) == \
        (n, 30, n_invalid)
    _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    committed_max = validate_record.load_policy(
        POLICY_DIR / "policy-development.json")["bounds"]["invalid_sample_count_max"]
    assert committed_max == 0
    for bound, expected in ((n_invalid - 1, "INVALID"), (n_invalid, "VALID")):
        result = _validate(record_path, st, _wide_policy(invalid_sample_count_max=bound))
        assert _counts_status(result) == expected, bound
        assert result["status"] == expected, (bound, result["reason_codes"])
        assert ("SAMPLE_COUNTS" in _codes(result)) == (expected == "INVALID")


# --- 13.9 VDF c_vdf calibration runner ------------------------------------------------------------

def test_vdf_stage_outputs(stage):
    vdf = stage["vdf"]
    rows = run_vdf_cvdf.read_invocations(vdf / "vdf_invocations.csv")
    assert [r["phase"] for r in rows] == ["warmup"] * 5 + ["measured"] * 30
    assert all(r["validity"] == "valid" and r["T"] == str(W) for r in rows)
    wrapped = [json.loads(line) for line in (vdf / "vdf_samples.jsonl").read_text().splitlines()]
    assert [w["invocation_index"] for w in wrapped] == list(range(35))  # one record each
    run_manifest = json.loads((vdf / "vdf_run_manifest.json").read_text())
    assert run_manifest["run_type"] == "calibration" and run_manifest["status"] == "complete"
    assert run_manifest["params_sha256_before"] == run_manifest["params_sha256_after"] \
        == hashes.sha256_file(stage["params"])
    assert run_manifest["server_exit"] == {"exit_code": 0, "killed": False}
    assert run_manifest["server_port_closed_after"] is True
    assert not (vdf / "master.key").exists()  # the run-local key is never kept
    est = json.loads((vdf / "vdf_estimate.json").read_text())
    measured = [w["record"]["eval_duration_s"] for w in wrapped[5:]]
    assert est["median"] == statistics.median(measured) and est["n_measured"] == 30
    prov = json.loads((vdf / "c_vdf_provenance.json").read_text())
    assert run_vdf_cvdf.validate_provenance(prov) == []
    assert prov["policy"] == "local-measured" and prov["approval"]["scope"] == "development-only"
    assert prov["source_path"] == "run://vdf-r1/vdf_samples.jsonl"
    assert prov["recomputed_value"] == est["c_vdf_s_per_squaring"] \
        == run_vdf_cvdf.recompute(vdf) == run_vdf_cvdf.c_vdf_from_median(est["median"], W)
    assert run_manifest["c_vdf_provenance_sha256"] == hashes.sha256_file(
        vdf / "c_vdf_provenance.json")


def test_c_vdf_arithmetic_and_invocation_classes():
    assert run_vdf_cvdf.c_vdf_from_median(0.05, 5000) == "0.00001"
    ok = {"timed_out": False, "exit_code": 0,
          "stdout": json.dumps({"outcome": "completed_redeemed", "T": 5, "eval_duration_s": 0.1})}
    assert run_vdf_cvdf.classify_invocation(ok, 5)[1] == "valid"
    assert run_vdf_cvdf.classify_invocation(ok, 6)[1] == "invalid:work_mismatch"
    for change, expected in (({"timed_out": True}, "invalid:invocation_timeout"),
                             ({"stdout": ""}, "invalid:record_count"),
                             ({"stdout": "{}\n{}\n"}, "invalid:record_count"),
                             ({"stdout": "not json"}, "invalid:record_unparseable"),
                             ({"exit_code": 1}, "invalid:client_exit")):
        assert run_vdf_cvdf.classify_invocation({**ok, **change}, 5)[1] == expected
    denied = {**ok, "stdout": json.dumps({"outcome": "completed_denied", "T": 5})}
    assert run_vdf_cvdf.classify_invocation(denied, 5)[1] == "invalid:outcome"


def test_provenance_validation_rejections(stage):
    good = json.loads((stage["vdf"] / "c_vdf_provenance.json").read_text())
    for mutate, text in (
            (lambda p: p.pop("source_sha256"), "missing key source_sha256"),
            (lambda p: p.update(extra=1), "unknown key extra"),
            (lambda p: p.update(policy="guess"), "unknown policy"),
            (lambda p: p.update(source_kind="pilot-run"), "unknown source_kind"),
            (lambda p: p.update(source_run_type="pilot"), "source_run_type"),
            (lambda p: p.update(recomputed_value="2"), "outside (0, 1]"),
            (lambda p: p.update(recomputed_value="fast"), "not a decimal"),
            (lambda p: p["approval"].pop("statement"), "approval block"),
            (lambda p: p["approval"].update(scope="everywhere"), "approval scope"),
            (lambda p: p.update(policy="development-external"), "mandatory sentence")):
        bad = copy.deepcopy(good)
        mutate(bad)
        assert any(text in problem for problem in run_vdf_cvdf.validate_provenance(bad)), text


def test_vdf_runner_usage_errors(tmp_path):
    base = ["--environment-class", ENV_CLASS, "--w", "10", "--cpuset-server", "0",
            "--cpuset-client", "1", "--warmup-invocations", "0", "--measured-invocations", "1",
            "--output-root", str(tmp_path), "--approved-by", "t", "--approved-utc", "t",
            "--approval-statement", "t"]
    assert run_vdf_cvdf.main(base + ["--run-id", "not-vdf-prefixed"]) == 1
    assert not (tmp_path / "calibration").exists()
    assert run_vdf_cvdf.main(["--recompute", str(tmp_path / "absent")]) == 3


# --- 13.4 record generator -----------------------------------------------------------------------

def test_generated_record_loads_and_binds_everything(stage, tmp_path):
    st = _copy_stage(stage, tmp_path)
    report = _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    sidecar_path = tmp_path / "out" / f"{CAL_ID}_calibration_manifest.json"
    loaded = load_calibration(str(record_path), backend=HashcashBackend(role="server"))
    record = json.loads(record_path.read_text())
    assert loaded.digest.hex() == report["calibration_digest_hex"]
    assert record["git_commit"] == manifest.git_head_full() and len(record["git_commit"]) == 40
    assert record["experimental"] is True and record["backend"] == HashcashBackend.name
    assert set(record["backend_payload"]) == {"hash_fn", "inner_hash_preimage_bytes",
                                              "r_hash_per_s", "c_vdf_s_per_squaring"}
    assert record["raw_samples_path"] == "run://r1/raw_samples.csv"
    assert record["raw_samples_sha256"] == hashes.sha256_file(st["r1"] / "raw_samples.csv")
    m = record["measurement"]
    assert m["calibration_manifest_sha256"] == hashes.sha256_file(sidecar_path)
    assert m["environment_class"] == ENV_CLASS and m["run_type"] == "calibration"
    assert m["mode"] == "probe-only" and m["iteration"] == 1 and m["dirty_tree"] in (True, False)
    provenance = json.loads((st["vdf"] / "c_vdf_provenance.json").read_text())
    assert set(m["vdf_reference"]) == {"provenance_file_path", "provenance_file_sha256", "content"}
    assert canonical_json(m["vdf_reference"]["content"]) == canonical_json(provenance)
    assert record["backend_payload"]["c_vdf_s_per_squaring"] == provenance["recomputed_value"]
    assert record["hardware"] == json.loads((st["r1"] / "environment.json").read_text())
    # acyclic hash graph: the sidecar never holds the record file hash
    sidecar_text = sidecar_path.read_text()
    assert report["record_sha256"] == hashes.sha256_file(record_path)
    assert report["record_sha256"] not in sidecar_text
    assert report["record_sha256"] not in record_path.read_text()
    sidecar = json.loads(sidecar_text)
    assert sidecar["vdf_provenance_index"] == {
        "provenance_file_path": m["vdf_reference"]["provenance_file_path"],
        "provenance_file_sha256": m["vdf_reference"]["provenance_file_sha256"]}
    assert sidecar["reproducibility_run"]["run_id"] == "r2"
    assert "/home/" not in record_path.read_text() and "/tmp/" not in record_path.read_text()
    # an edited record fails the loader's integrity check
    record["backend_payload"]["r_hash_per_s"] = "1.0"
    record_path.write_text(json.dumps(record))
    with pytest.raises(CalibrationError, match="integrity"):
        load_calibration(str(record_path), backend=HashcashBackend(role="server"))


def test_generator_never_reuses_an_id_and_respects_the_dirty_flag(stage, tmp_path, monkeypatch):
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "out")
    with pytest.raises(make_record.RecordGenerationRefused) as err:
        _generate(st, tmp_path / "out")
    assert err.value.code == make_record.OUTPUT_EXISTS
    monkeypatch.setattr(manifest, "git_status_porcelain", lambda cwd=None: " M src/x.py\n")
    args = make_record.build_parser().parse_args([
        "--r-hash-run", str(st["r1"]), "--vdf-run", str(st["vdf"]), "--calibration-id",
        "hashcash-localdev-20260101-2", "--label", make_record.LABEL_FREEZE_CANDIDATE,
        "--environment-class", ENV_CLASS, "--raw-samples-storage", "run-local",
        "--out-dir", str(tmp_path / "out2"), *_topology_args()])
    with pytest.raises(make_record.RecordGenerationRefused) as err:
        make_record.generate(args)
    assert err.value.code == make_record.DIRTY_TREE and not (tmp_path / "out2").exists()
    args.allow_dirty_development = True
    make_record.generate(args)
    record = json.loads((tmp_path / "out2" / "hashcash-localdev-20260101-2.json").read_text())
    assert record["measurement"]["dirty_tree"] is True  # permitted only when recorded


def test_new_runs_default_to_fresh_folders_and_never_touch_the_archive(
        stage, tmp_path, monkeypatch):
    from src.pow.backends import ArchiveWriteRefused
    # defaults: the new run's own folder and FROZEN.md, never the archived ones
    assert make_record.build_parser().get_default("out_dir") == \
        str(REPO / "docs/POW/hashcash/calibration-2026-10")
    assert compat_check.DEFAULT_FROZEN_MD == "docs/POW/hashcash/calibration-2026-10/FROZEN.md"
    archived_md = REPO / "docs/POW/hashcash/calibration/FROZEN.md"
    # the archived record is not in this repository: a scratch folder stands in for it
    archived_id, archive = "hashcash-localdev-20260918-2", tmp_path / "archive"
    archive.mkdir()
    (archive / f"{archived_id}.json").write_text("{}")
    monkeypatch.setattr(make_record, "HASHCASH_ARCHIVE_CALIBRATION_DIR", str(archive))
    monkeypatch.setattr(validate_record, "HASHCASH_ARCHIVE_FROZEN_MD", str(archive / "FROZEN.md"))
    st = _copy_stage(stage, tmp_path)
    # an explicit archived (or legacy) output folder is refused before anything is written
    for out in (REPO / "docs/POW/hashcash/calibration", REPO / "docs/pow-hashcash/calibration",
                REPO / "docs/POW/hashcash/calibration-2026-10/../calibration"):
        with pytest.raises(make_record.RecordGenerationRefused) as err:
            _generate(st, out, cal_id="hashcash-localdev-20260101-7")
        assert err.value.code == make_record.OUTPUT_LOCATION
    assert not (REPO / "docs/POW/hashcash/calibration/hashcash-localdev-20260101-7.json").exists()
    # an id that exists in the archive is never reused, even in a fresh folder
    with pytest.raises(make_record.RecordGenerationRefused) as err:
        _generate(st, tmp_path / "fresh", cal_id=archived_id)
    assert err.value.code == make_record.OUTPUT_EXISTS and not (tmp_path / "fresh").exists()
    # the archived FROZEN.md is never appended to
    _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    result = _validate(record_path, st, _wide_policy(), "c1", frozen_md=tmp_path / "FROZEN.md")
    candidate = validate_record.candidate_entry(result, record_path)
    with pytest.raises(ArchiveWriteRefused):
        validate_record.append_frozen_line(archived_md, candidate)
    # an id listed in the archived FROZEN.md counts as reused against a new FROZEN.md
    validate_record.append_frozen_line(archive / "FROZEN.md",
                                       dict(candidate, calibration_id=archived_id))
    _reseal(record_path, lambda r: r.update(calibration_id=archived_id))
    reused = _validate(record_path, st, _wide_policy(), "c1", frozen_md=tmp_path / "FROZEN.md")
    assert "CALIBRATION_ID_REUSED" in _codes(reused)
    # Pilot promotion into an archived folder is refused
    for dest in (REPO / "docs/POW/hashcash/pilot/new", REPO / "docs/POW/equix/memory/new"):
        with pytest.raises(hashes.PromotionRefused):
            hashes.promote(tmp_path, dest, ["x.json"])
        assert not dest.exists()
    assert not archived_md.exists()


def _rebind_provenance(st, mutate):
    path = st["vdf"] / "c_vdf_provenance.json"
    prov = json.loads(path.read_text())
    mutate(prov)
    path.write_text(json.dumps(prov))
    run_manifest = json.loads((st["vdf"] / "vdf_run_manifest.json").read_text())
    run_manifest["c_vdf_provenance_sha256"] = hashes.sha256_file(path)
    (st["vdf"] / "vdf_run_manifest.json").write_text(json.dumps(run_manifest))


def test_four_independent_pilot_source_mutations(stage, tmp_path):
    # 1. source_kind mutated to an unknown value
    st = _copy_stage(stage, tmp_path / "m1")
    _rebind_provenance(st, lambda p: p.update(source_kind="pilot-run"))
    with pytest.raises(make_record.RecordGenerationRefused) as err:
        _generate(st, tmp_path / "o1")
    assert err.value.code == make_record.SOURCE_KIND
    # 2. run_type mutated to pilot
    st = _copy_stage(stage, tmp_path / "m2")
    probe = json.loads((st["r1"] / "probe_manifest.json").read_text())
    probe["run_type"] = "pilot"
    (st["r1"] / "probe_manifest.json").write_text(json.dumps(probe))
    with pytest.raises(make_record.RecordGenerationRefused) as err:
        _generate(st, tmp_path / "o2")
    assert err.value.code == make_record.SOURCE_RUN_TYPE
    # 3. lexical path under calibration/, real path under pilot/
    st = _copy_stage(stage, tmp_path / "m3")
    real = tmp_path / "m3" / "results" / "pilot" / ENV_CLASS / "r1"
    real.parent.mkdir(parents=True)
    shutil.move(str(st["r1"]), str(real))
    st["r1"].symlink_to(real, target_is_directory=True)
    assert "pilot" not in st["r1"].parts
    with pytest.raises(make_record.RecordGenerationRefused) as err:
        _generate(st, tmp_path / "o3")
    assert err.value.code == make_record.PILOT_SOURCE_PATH
    # 4. a provenance file whose hash no longer matches
    st = _copy_stage(stage, tmp_path / "m4")
    path = st["vdf"] / "c_vdf_provenance.json"
    path.write_text(path.read_text() + " ")
    with pytest.raises(make_record.RecordGenerationRefused) as err:
        _generate(st, tmp_path / "o4")
    assert err.value.code == make_record.PROVENANCE_HASH_MISMATCH
    for out in ("o1", "o2", "o3", "o4"):
        assert not list((tmp_path / out).glob("*.json")) if (tmp_path / out).exists() else True


def test_generator_refuses_inconsistent_inputs(stage, tmp_path):
    st = _copy_stage(stage, tmp_path / "a")
    _rebind_provenance(st, lambda p: p.update(recomputed_value="0.5"))
    with pytest.raises(make_record.RecordGenerationRefused) as err:
        _generate(st, tmp_path / "oa")
    assert err.value.code == make_record.C_VDF_DISAGREEMENT
    st = _copy_stage(stage, tmp_path / "b")
    _rebind_provenance(st, lambda p: p.update(source_git_commit="f" * 40))
    with pytest.raises(make_record.RecordGenerationRefused) as err:
        _generate(st, tmp_path / "ob")
    assert err.value.code == make_record.SOURCE_COMMIT_MISMATCH
    st = _copy_stage(stage, tmp_path / "c")
    (st["r1"] / "raw_samples.csv").write_text((st["r1"] / "raw_samples.csv").read_text() + "\n")
    with pytest.raises(make_record.RecordGenerationRefused) as err:
        _generate(st, tmp_path / "oc")
    assert err.value.code == make_record.ARTIFACT_HASH_MISMATCH
    st = _copy_stage(stage, tmp_path / "d")
    for cal_id, label, code in (
            ("my-record", make_record.LABEL_FREEZE_CANDIDATE, make_record.CALIBRATION_ID_INVALID),
            ("hashcash-target-20260101-1", make_record.LABEL_FREEZE_CANDIDATE,
             make_record.CALIBRATION_ID_INVALID),
            ("hashcash-localdev-20260101-1", make_record.LABEL_DRY_RUN, make_record.LABEL_POLICY),
            ("hashcash-dryrun-20260101-1", make_record.LABEL_DRY_RUN, make_record.LABEL_POLICY)):
        with pytest.raises(make_record.RecordGenerationRefused) as err:
            _generate(st, tmp_path / "od", cal_id=cal_id, label=label)
        assert err.value.code == code, (cal_id, label)


# --- 13.5 validator: Gate B --------------------------------------------------------------------------

def test_gate_b_valid_and_each_bound_rejects(fixed_stage, tmp_path):
    st = _copy_stage(fixed_stage, tmp_path)
    _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    result = _validate(record_path, st, _wide_policy())
    assert result["status"] == "VALID" and result["verdict"] == "CALIBRATION VALID"
    assert result["reason_codes"] == [] and len(result["calibration_digest_hex"]) == 32
    soft = {"cv_max": (0.0, "B-D2-D3-r-hash-cv"),
            "half_median_ratio": ([2.0, 3.0], "B-D2-D3-r-hash-half-median-ratio"),
            "cpu_wall_ratio_median_min": (5.0, "B-D4-cpu-wall-ratio"),
            "geometric_median_ratio": ([500.0, 1000.0], "B-D5-geometric-check"),
            "geometric_n_per_point_min": (31, "B-D5-geometric-check"),
            "reproducibility_rel_diff_max": (0.0, "B-D6-reproducibility")}
    for key, (value, code) in soft.items():
        if key in ("cv_max", "half_median_ratio"):
            continue  # shared with the VDF stage, where B-D8 makes them HARD (checked below)
        result = _validate(record_path, st, _wide_policy(**{key: value}))
        assert result["status"] == "INCONCLUSIVE", key
        assert result["verdict"] == "CALIBRATION INCONCLUSIVE" and code in _codes(result), key
    for key, value, code in (("cv_max", 0.0, "B-D2-D3-r-hash-cv"),
                             ("half_median_ratio", [2.0, 3.0],
                              "B-D2-D3-r-hash-half-median-ratio")):
        result = _validate(record_path, st, _wide_policy(**{key: value}))
        assert result["status"] == "INVALID" and {code, "VDF_STABILITY"} <= _codes(result)
        soft_only = [c for c in result["checks"] if c["id"] == code]
        assert [c["status"] for c in soft_only] == ["INCONCLUSIVE"]  # r_hash side stays soft
    for key, value, code in (("n_measured", 31, "SAMPLE_COUNTS"), ("n_warmup", 4, "SAMPLE_COUNTS")):
        result = _validate(record_path, st, _wide_policy(**{key: value}))
        assert result["status"] == "INVALID" and result["verdict"] == "CALIBRATION INVALID"
        assert {code, "VDF_SAMPLE_COUNTS"} <= _codes(result)


def test_gate_b_requires_the_reproducibility_iteration(fixed_stage, tmp_path):
    st = _copy_stage(fixed_stage, tmp_path)
    args = make_record.build_parser().parse_args([
        "--r-hash-run", str(st["r1"]), "--vdf-run", str(st["vdf"]), "--calibration-id", CAL_ID,
        "--label", make_record.LABEL_FREEZE_CANDIDATE, "--environment-class", ENV_CLASS,
        "--raw-samples-storage", "run-local", "--out-dir", str(tmp_path / "out"),
        "--allow-dirty-development", *_topology_args()])
    make_record.generate(args)
    result = _validate(tmp_path / "out" / f"{CAL_ID}.json", st, _wide_policy())
    assert result["status"] == "INCONCLUSIVE" and "B-D6-reproducibility" in _codes(result)


def test_portable_reference_storage_classes(fixed_stage, tmp_path):
    st = _copy_stage(fixed_stage, tmp_path)
    _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    sha = hashes.sha256_file(st["r1"] / "raw_samples.csv")
    resolve = validate_record.resolve_reference
    assert resolve("run://r1/raw_samples.csv", sha, results_root=st["root"])[0] is None
    assert resolve("run://absent/raw_samples.csv", sha, results_root=st["root"])[0] == \
        "ARTIFACT_OFFLINE"
    assert resolve("run://r1/raw_samples.csv", "0" * 64, results_root=st["root"])[0] == \
        "HASH_MISMATCH"
    assert resolve("store://alias/object", sha)[0] == "ARTIFACT_OFFLINE"
    for ref in ("/home/x/raw.csv", "C:\\raw.csv", "docs\\raw.csv", "http://x/raw.csv", "", None):
        assert resolve(ref, sha)[0] == "PATH_NOT_PORTABLE", ref
    assert resolve("docs/../../etc/passwd", sha)[0] == "PATH_ESCAPES_REPOSITORY"
    assert resolve("docs/POW/hashcash/absent.csv", sha)[0] == "ARTIFACT_MISSING"
    policy_rel = "docs/POW/hashcash/calibration-2026-10/policy-d1-development.json"
    policy_sha = hashes.sha256_file(REPO / policy_rel)
    assert resolve(policy_rel, policy_sha) == (None, REPO / policy_rel, "committed")
    # archived records cite the pre-migration root: translated to the current one
    assert resolve("docs/pow-hashcash/calibration-2026-10/policy-d1-development.json",
                   policy_sha) == (None, REPO / policy_rel, "committed")
    assert resolve("docs/pow-hashcash/absent.csv", sha)[0] == "ARTIFACT_MISSING"
    # component comparison: a textual extension of the legacy root is not translated
    assert resolve("docs/pow-hashcashX/calibration-2026-10/policy-d1-development.json",
                   policy_sha)[0] == "ARTIFACT_MISSING"
    link = tmp_path / "repo" / "docs" / "escape.csv"
    link.parent.mkdir(parents=True)
    link.symlink_to(st["r1"] / "raw_samples.csv")
    assert resolve("docs/escape.csv", sha, repo_root=tmp_path / "repo")[0] == \
        "PATH_ESCAPES_REPOSITORY"
    # through the validator: offline and mismatched artifacts are reported separately
    shutil.move(str(st["r1"]), str(tmp_path / "moved"))
    st["r1"] = tmp_path / "moved"
    assert "ARTIFACT_OFFLINE" in _codes(_validate(record_path, st, _wide_policy()))
    shutil.move(str(tmp_path / "moved"), str(st["root"] / "calibration" / ENV_CLASS / "r1"))
    st["r1"] = st["root"] / "calibration" / ENV_CLASS / "r1"
    raw = st["r1"] / "raw_samples.csv"
    raw.write_text(raw.read_text().replace("measured", "measured", 1) + "")
    assert _validate(record_path, st, _wide_policy())["status"] == "VALID"
    raw.write_text(raw.read_text() + "\n")
    result = _validate(record_path, st, _wide_policy())
    assert result["status"] == "INVALID" and "HASH_MISMATCH" in _codes(result)
    assert result["raw_samples_availability"] == "unavailable"


def test_experimental_versus_official_cases(fixed_stage, tmp_path):
    st = _copy_stage(fixed_stage, tmp_path)
    _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    dev = _wide_policy()
    target = copy.deepcopy(dev)
    target.update(environment_class="target", policy_name="target",
                  allowed_labels=[make_record.LABEL_FREEZE_CANDIDATE],
                  c_vdf={"policy": "target-measured", "scope": "official"})
    hardware = json.loads(record_path.read_text())["hardware"]
    target["target_identity"] = {"kernel": hardware["kernel"], "lscpu": hardware["lscpu"]}
    assert validate_record.validate_policy(target) == []

    # 1. experimental=true + local-development: development accepts, target rejects
    assert _validate(record_path, st, dev)["status"] == "VALID"
    result = _validate(record_path, st, target)
    assert result["status"] == "INVALID" and "ENVIRONMENT_CLASS_NOT_TARGET" in _codes(result)
    assert json.loads(record_path.read_text())["experimental"] is True  # regardless of the flag

    # 2. environment_class=target with a development-only approval scope
    variant = tmp_path / "v2" / f"{CAL_ID}.json"
    variant.parent.mkdir()
    shutil.copy(record_path, variant)
    shutil.copy(record_path.with_name(f"{CAL_ID}_calibration_manifest.json"), variant.parent)
    _reseal(variant, lambda r: r["measurement"].update(environment_class="target"))
    codes = _codes(_validate(variant, st, target))
    assert "APPROVAL_SCOPE_MISMATCH" in codes and "ENVIRONMENT_CLASS_NOT_TARGET" not in codes

    # 3. experimental=false: refused by the loader and by the validator
    _reseal(variant, lambda r: r.update(experimental=False, raw_samples_path=None,
                                        raw_samples_sha256=None))
    with pytest.raises(CalibrationError, match="experimental"):
        load_calibration(str(variant), backend=HashcashBackend(role="server"))
    assert "SYNTHETIC_RECORD" in _codes(_validate(variant, st, dev))

    # 4. target class with a hardware identity that differs from the approved specification
    shutil.copy(record_path, variant)
    _reseal(variant, lambda r: r["measurement"].update(environment_class="target"))
    other = copy.deepcopy(target)
    other["target_identity"] = {"kernel": "some-other-kernel"}
    assert "TARGET_IDENTITY_MISMATCH" in _codes(_validate(variant, st, other))
    undefined = copy.deepcopy(target)
    undefined["target_identity"] = None
    assert "TARGET_IDENTITY_UNDEFINED" in _codes(_validate(variant, st, undefined))

    # 5. no frozen line: not usable by a Pilot
    frozen_md = tmp_path / "FROZEN.md"
    assert validate_record.require_frozen(frozen_md, CAL_ID, record_path) == "RECORD_NOT_FROZEN"
    result = _validate(record_path, st, dev, "c1", frozen_md=frozen_md)
    entry = validate_record.candidate_entry(result, record_path)
    validate_record.append_frozen_line(frozen_md, entry)
    assert validate_record.require_frozen(frozen_md, CAL_ID, record_path) == "RECORD_NOT_FROZEN"
    validate_record.append_frozen_line(frozen_md, {**entry, "status": "frozen"})
    assert validate_record.require_frozen(frozen_md, CAL_ID, record_path) is None
    validate_record.append_frozen_line(frozen_md, {**entry, "record_sha256": "0" * 64,
                                                   "status": "frozen"})
    assert validate_record.require_frozen(frozen_md, CAL_ID, record_path) == "FROZEN_HASH_MISMATCH"

    # 6. frozen target record without a target Pilot: valid, yet nothing is authorized
    status = validate_record.official_use_status(
        record_valid_for_target=True, frozen=True, target_pilot_operationally_valid=False,
        gate_e_ready=False, execution_authorized=False)
    assert status == {"cryptographically_valid": True, "pilot_authorized": True,
                      "experiment_authorized": False}
    assert validate_record.official_use_status(
        record_valid_for_target=True, frozen=True, target_pilot_operationally_valid=True,
        gate_e_ready=True, execution_authorized=False)["experiment_authorized"] is False


# --- Gate C1 and FROZEN.md ------------------------------------------------------------------------------

def test_gate_c1_label_lifecycle_and_frozen_md(stage, tmp_path):
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "out")
    _generate(st, tmp_path / "out", cal_id="hashcash-localdev-20260101-2",
              label=make_record.LABEL_PILOT_CANDIDATE)
    frozen_md = tmp_path / "FROZEN.md"
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    result = _validate(record_path, st, _wide_policy(), "c1", frozen_md=frozen_md)
    assert result["status"] == "VALID" and result["record_sha256"] == hashes.sha256_file(record_path)
    exploratory = tmp_path / "out" / "hashcash-localdev-20260101-2.json"
    rejected = _validate(exploratory, st, _wide_policy(), "c1", frozen_md=frozen_md)
    assert rejected["verdict"] == "CALIBRATION RECORD REJECTED"
    assert "LABEL_NOT_FREEZABLE" in _codes(rejected)
    _reseal(exploratory, lambda r: (r.update(label="dry-run"),
                                    r["measurement"].update(run_type="dryrun")))
    dry = _validate(exploratory, st, _wide_policy(), "c1", frozen_md=frozen_md)
    assert {"DRYRUN_RECORD", "LABEL_NOT_ALLOWED"} <= _codes(dry)

    validate_record.append_frozen_line(frozen_md, validate_record.candidate_entry(
        result, record_path))
    entries = validate_record.read_frozen(frozen_md)
    assert [e["status"] for e in entries] == ["candidate"]
    assert entries[0]["record_sha256"] == result["record_sha256"]
    assert entries[0]["raw_samples_availability"] == "locally-present"
    assert len(entries[0]["git_head_full"]) == 40
    again = _validate(record_path, st, _wide_policy(), "c1", frozen_md=frozen_md)
    assert "CALIBRATION_ID_REUSED" in _codes(again)  # a calibration_id is used once
    with pytest.raises(ValueError):
        validate_record.append_frozen_line(frozen_md, {"calibration_id": "x"})
    with pytest.raises(ValueError):
        validate_record.append_frozen_line(frozen_md, {**entries[0], "status": "approved"})
    # the record and the sidecar were never touched by the gate
    assert hashes.sha256_file(record_path) == result["record_sha256"]


def test_validator_detects_a_tampered_sidecar_or_environment(stage, tmp_path):
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    sidecar = record_path.with_name(f"{CAL_ID}_calibration_manifest.json")
    doc = json.loads(sidecar.read_text())
    doc["estimate"]["median"] *= 2
    sidecar.write_text(json.dumps(doc))
    codes = _codes(_validate(record_path, st, _wide_policy()))
    assert {"HASH_MISMATCH", "STATS_MISMATCH"} <= codes
    env = json.loads((st["r1"] / "environment.json").read_text())
    env["kernel"] = "another-kernel"
    (st["r1"] / "environment.json").write_text(json.dumps(env))
    assert "ENVIRONMENT_MISMATCH" in _codes(_validate(record_path, st, _wide_policy()))


def test_validator_cli_exit_codes(stage, tmp_path):
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "out")
    record = tmp_path / "out" / f"{CAL_ID}.json"
    common = [str(record), "--environment", str(st["r1"] / "environment.json"),
              "--results-root", str(st["root"])]
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(_wide_policy(n_measured=31)))
    report = tmp_path / "report.json"
    assert validate_record.main(common + ["--stage", "b", "--policy", str(policy),
                                          "--report", str(report)]) == 1
    assert json.loads(report.read_text())["status"] == "INVALID"
    assert validate_record.main(common + ["--stage", "b", "--policy", str(policy),
                                          "--report", str(report)]) == 3  # never overwritten
    assert validate_record.main(common + ["--stage", "b", "--policy", str(tmp_path / "nope")]) == 3
    assert validate_record.main(common + ["--stage", "b", "--append-candidate",
                                          "--policy", str(policy)]) == 3


# --- policy files -------------------------------------------------------------------------------------------

def test_committed_policy_files():
    dev = validate_record.load_policy(POLICY_DIR / "policy-development.json")
    assert dev["environment_class"] == "local-development" and dev["head_stage"] == "C1-C3"
    assert dev["bounds"] == {
        "n_warmup": 5, "n_measured": 30, "invalid_sample_count_max": 0, "cv_max": 0.10,
        "half_median_ratio": [0.95, 1.05], "cpu_wall_ratio_median_min": 0.95,
        "geometric_median_ratio": [0.85, 1.15], "geometric_n_per_point_min": 30,
        "reproducibility_rel_diff_max": 0.10}
    assert dev["c_vdf"] == {"policy": "local-measured", "scope": "development-only"}
    assert "dry-run" not in dev["allowed_labels"]
    target = validate_record.load_policy(POLICY_DIR / "policy-target.json")
    assert target["environment_class"] == "target" and target["head_stage"] == "C1-C9"
    assert target["c_vdf"]["scope"] == "official" and target["target_identity"] is None


@pytest.mark.parametrize("mutate,text", [
    (lambda p: p.pop("bounds"), "missing key bounds"),
    (lambda p: p.update(extra=True), "unknown key extra"),
    (lambda p: p["bounds"].pop("cv_max"), "bounds must have exactly"),
    (lambda p: p["bounds"].update(cv_max=-1), "cv_max must be"),
    (lambda p: p["bounds"].update(half_median_ratio=[1.05, 0.95]), "half_median_ratio"),
    (lambda p: p.update(allowed_labels=["official"]), "allowed_labels"),
    (lambda p: p.update(head_stage="C0"), "head_stage"),
    (lambda p: p.update(environment_class="aws"), "environment_class"),
    (lambda p: p.update(c_vdf={"policy": "local-measured", "scope": "official"}), "c_vdf"),
])
def test_policy_schema_rejections(mutate, text):
    policy = json.loads((POLICY_DIR / "policy-development.json").read_text())
    mutate(policy)
    assert any(text in problem for problem in validate_record.validate_policy(policy))


# --- 17.0 HEAD and ancestry criterion ----------------------------------------------------------------------------

def _git(repo, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    out = subprocess.run(["git", *args], cwd=repo, env=env, capture_output=True, text=True,
                         check=True)
    return out.stdout.strip()


def _commit(repo, path, text="x"):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    _git(repo, "add", path)
    _git(repo, "commit", "-q", "-m", f"touch {path}")
    return _git(repo, "rev-parse", "HEAD")


def test_head_ancestry_criterion(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    foundation = _commit(repo, "README.md")
    check = validate_record.check_head_ancestry
    tooling = _commit(repo, "experiments/scripts/pow_calibration/estimate.py")
    docs = _commit(repo, "docs/pow-hashcash/readiness/gate-a1.md")  # pre-migration history
    assert check(docs, "C1-C3", repo=repo, foundation=foundation) == []
    docs = _commit(repo, "docs/POW/hashcash/calibration/policy-development.json")
    assert check(docs, "C1-C3", repo=repo, foundation=foundation) == []
    pilot = _commit(repo, "experiments/scripts/pow_pilot/run_pilot.py")
    problems = check(pilot, "C1-C3", repo=repo, foundation=foundation)
    assert len(problems) == 1 and "run_pilot.py, outside the C1-C3 manifest" in problems[0]
    assert check(pilot, "C1-C7", repo=repo, foundation=foundation) == []
    assert check(tooling, "C1-C3", repo=repo, foundation=foundation) == []
    protected = _commit(repo, "src/vdf/wesolowski_library.py")
    assert any("src/vdf/wesolowski_library.py" in p
               for p in check(protected, "C1-C9", repo=repo, foundation=foundation))
    assert check("abc123", "C1-C3", repo=repo, foundation=foundation) == [
        "git_commit is not 40 lowercase hex"]
    assert "does not resolve" in check("0" * 40, "C1-C3", repo=repo, foundation=foundation)[0]
    assert "foundation" in check(docs, "C1-C3", repo=repo, foundation="1" * 40)[0]
    # a commit that does not descend from the foundation
    _git(repo, "checkout", "-q", "--orphan", "other")
    orphan = _commit(repo, "docs/other.md")
    assert check(orphan, "C1-C3", repo=repo, foundation=foundation) == [
        "the foundation commit is not an ancestor of git_commit"]
    # a merge commit on the first-parent path fails the gate
    _git(repo, "checkout", "-q", "main")
    _git(repo, "reset", "-q", "--hard", docs)
    _git(repo, "checkout", "-q", "-b", "side")
    _commit(repo, "docs/side.md")
    _git(repo, "checkout", "-q", "main")
    _commit(repo, "docs/main.md")
    _git(repo, "merge", "-q", "--no-ff", "-m", "merge", "side")
    merged = _git(repo, "rev-parse", "HEAD")
    assert any("merge commit" in p for p in check(merged, "C1-C3", repo=repo,
                                                   foundation=foundation))
    # only a merge named in the allowlist is admitted
    assert check(merged, "C1-C3", repo=repo, foundation=foundation,
                 merge_allowlist=frozenset({merged})) == []


def test_ancestry_anchor_is_chosen_by_record_location(tmp_path):
    pick = validate_record.anchor_for_record
    archived, new = validate_record.ANCHOR_ARCHIVED, validate_record.ANCHOR_RECALIBRATION
    for rel in ("docs/POW/hashcash/calibration/hashcash-localdev-20260918-2.json",
                "docs/pow-hashcash/calibration/hashcash-localdev-20260918-2.json",  # FROZEN.md form
                "docs/POW/equix/calibration/equix-localdev-20260930-1/x.json",
                "docs/POW/hashcash/calibration-2026-10/../calibration/x.json"):
        assert pick(rel) == archived, rel
        assert pick(REPO / rel) == archived, rel
    for rel in ("docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261005-1.json",
                "docs/POW/equix/calibration-2026-10/x.json", "docs/POW/hashcash/calibrationX/x"):
        assert pick(rel) == new, rel
    assert pick(tmp_path / "out" / "x.json") == new  # a record outside the repository is new


def _anchor_doc(foundation_commit):
    return json.dumps({"schema_family": "pow-recalibration-anchor", "schema_version": 1,
                       "foundation_commit": foundation_commit, "note": "test"}, indent=2) + "\n"


def _anchored_repo(tmp_path):
    """A repository shaped like the real one: the anchor file is committed as a placeholder."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, "README.md")
    _commit(repo, ANCHOR_FILE, _anchor_doc(None))
    return repo


ANCHOR_FILE = "docs/POW/recalibration-anchor.json"


def test_ancestry_anchors_keep_separate_foundations_and_manifests(tmp_path):
    check = validate_record.check_head_ancestry
    new = validate_record.ANCHOR_RECALIBRATION
    # the archived anchor is the original one, remapped only by the 2026-10-11 history
    # rewrite (pre-rewrite 843bbf1)
    assert validate_record.anchor_foundation(validate_record.ANCHOR_ARCHIVED) == \
        manifest.FOUNDATION_COMMIT == "5ed3d3711c724d72ced63e313a5ab959a459aba2"
    assert validate_record.ANCHORS[validate_record.ANCHOR_ARCHIVED]["stage_patterns"] is \
        validate_record.STAGE_PATTERNS
    # the recalibration anchor is data. It was committed as a placeholder until the owner set
    # it (2026-10-06, E8 follow-up item 1): the committed file now names a commit of HEAD's
    # history.
    assert validate_record.RECALIBRATION_ANCHOR_FILE == ANCHOR_FILE
    committed = json.loads((REPO / ANCHOR_FILE).read_text())["foundation_commit"]
    assert validate_record.read_recalibration_anchor() == committed
    _git(REPO, "merge-base", "--is-ancestor", committed, "HEAD")  # raises unless an ancestor
    # a placeholder anchor fails every new record
    (tmp_path / "placeholder").mkdir()
    placeholder = _anchored_repo(tmp_path / "placeholder")
    (problem,) = check(_commit(placeholder, "docs/x.md"), "C1-C3", repo=placeholder, anchor=new)
    assert "placeholder" in problem and ANCHOR_FILE in problem
    # once set, only docs, the anchor file and the new-run folders may change after it
    repo = _anchored_repo(tmp_path)
    frozen = _commit(repo, "src/pow/server.py")  # the commit frozen before recalibration
    _commit(repo, ANCHOR_FILE, _anchor_doc(frozen))
    record = _commit(repo, "docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261005-1.json")
    record = _commit(repo, "docs/POW/equix/pilot-2026-10/run/manifest.json")
    record = _commit(repo, "docs/POW/README.md")
    for stage_name in validate_record.STAGE_PATTERNS:
        assert check(record, stage_name, repo=repo, anchor=new) == []
    for touched, why in (
            ("experiments/scripts/pow_calibration/estimate.py", "outside the C1-C9 manifest"),
            ("docs/POW/hashcash/calibration/FROZEN.md", "an archived record"),  # also *.md
            ("docs/POW/hashcash/readiness/gate-x.md", "an archived record"),
            ("docs/pow-hashcash/calibration/x.json", "an archived record")):
        base = _git(repo, "rev-parse", "HEAD")
        bad = _commit(repo, touched)
        assert f"{bad} touches {touched}, {why}" in check(bad, "C1-C9", repo=repo, anchor=new)
        # anchored at the commit before it (an explicit foundation keeps the anchor's
        # manifest): refused by the recalibration list, admitted by the archived one
        assert check(bad, "C1-C9", repo=repo, foundation=base, anchor=new) == [
            f"{bad} touches {touched}, {why}"]
        assert check(bad, "C1-C9", repo=repo, foundation=base) == []


def test_setting_the_recalibration_anchor_does_not_fail_ancestry(tmp_path):
    """The real sequence: freeze -> set the anchor -> measure -> commit the record."""
    check = validate_record.check_head_ancestry
    new = validate_record.ANCHOR_RECALIBRATION
    repo = _anchored_repo(tmp_path)
    frozen = _commit(repo, "src/pow/server.py", "frozen tooling")       # 1. the anchor commit
    set_anchor = _commit(repo, ANCHOR_FILE, _anchor_doc(frozen))         # 2. sets the anchor
    assert validate_record.read_recalibration_anchor(repo) == frozen
    # 3. the calibration runs at set_anchor (the record's git_commit), then its files
    # are committed under calibration-2026-10/
    record = _commit(repo, "docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261005-1.json",
                     "{}")
    for stage_name in validate_record.STAGE_PATTERNS:
        assert check(set_anchor, stage_name, repo=repo, anchor=new) == []
        assert check(record, stage_name, repo=repo, anchor=new) == []
    # a second run measured after the first record was committed passes too
    second = _commit(repo, "docs/POW/equix/calibration-2026-10/equix-localdev-20261006-1/x.json")
    assert check(second, "C1-C9", repo=repo, anchor=new) == []


@pytest.mark.parametrize("code_path", ("src/pow/server.py",
                                       "experiments/scripts/pow_pilot/manifest.py",
                                       "experiments/scripts/pow_calibration/validate_record.py"))
def test_a_code_change_after_the_recalibration_anchor_fails_ancestry(tmp_path, code_path):
    check = validate_record.check_head_ancestry
    new = validate_record.ANCHOR_RECALIBRATION
    repo = _anchored_repo(tmp_path)
    frozen = _commit(repo, "src/pow/server.py", "frozen tooling")
    _commit(repo, ANCHOR_FILE, _anchor_doc(frozen))
    _commit(repo, "docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261005-1.json", "{}")
    changed = _commit(repo, code_path, "changed after the anchor")
    record = _commit(repo, "docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261005-2.json",
                     "{}")
    for commit in (changed, record):
        assert check(commit, "C1-C3", repo=repo, anchor=new) == [
            f"{changed} touches {code_path}, outside the C1-C3 manifest"]


def test_vdf_results_committed_between_pow_runs_do_not_fail_ancestry(tmp_path):
    """anchor -> set anchor -> commit VDF results -> commit a PoW record -> passes."""
    check = validate_record.check_head_ancestry
    new = validate_record.ANCHOR_RECALIBRATION
    assert validate_record.VDF_RECALIBRATION_DIRS == ("docs/calibration-2026-10",)
    repo = _anchored_repo(tmp_path)
    frozen = _commit(repo, "src/pow/server.py", "frozen tooling")
    _commit(repo, ANCHOR_FILE, _anchor_doc(frozen))
    # VDF Experiment 1 outputs, run with --output-dir docs/calibration-2026-10
    vdf = _commit(repo, "docs/calibration-2026-10/exp1_lclient_2026-10-05_120000.csv", "csv")
    vdf = _commit(repo, "docs/calibration-2026-10/exp1_lclient_2026-10-05_120000_summary.txt", "s")
    vdf = _commit(repo, "docs/calibration-2026-10/stateful/run-1/metrics.csv", "m")
    hashcash = _commit(repo, "docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261005-1.json")
    more_vdf = _commit(repo, "docs/calibration-2026-10/exp1_lclient_2026-10-06_090000.csv", "csv")
    equix = _commit(repo, "docs/POW/equix/calibration-2026-10/equix-localdev-20261006-1/x.json")
    for stage_name in validate_record.STAGE_PATTERNS:
        for commit in (vdf, hashcash, more_vdf, equix):
            assert check(commit, stage_name, repo=repo, anchor=new) == []


@pytest.mark.parametrize("path, why", (
    ("src/vdf/wesolowski_library.py", "outside the C1-C3 manifest"),                # VDF code
    ("src/vdf_selector/growth.py", "outside the C1-C3 manifest"),
    ("src/dos/detection_server.py", "outside the C1-C3 manifest"),
    ("experiments/scripts/vdf/run_experiment_1_lclient.py", "outside the C1-C3 manifest"),
    ("experiments/seed/topologies/vdf_seed_attack.py", "outside the C1-C3 manifest"),
    ("data/vdf_params.txt", "outside the C1-C3 manifest"),
    ("docs/calibration/vdf_timing_calibration.md", "an archived record"),          # frozen VDF
    ("docs/mserver/summary.md", "an archived record"),                              # data, also *.md
    ("docs/asr-fpr/raw/x.jsonl", "an archived record"),
    ("docs/calibration-2026-10X/x.csv", "outside the C1-C3 manifest"),             # not the folder
))
def test_vdf_code_or_frozen_vdf_data_after_the_anchor_fails_ancestry(tmp_path, path, why):
    check = validate_record.check_head_ancestry
    new = validate_record.ANCHOR_RECALIBRATION
    repo = _anchored_repo(tmp_path)
    frozen = _commit(repo, "src/pow/server.py", "frozen tooling")
    _commit(repo, ANCHOR_FILE, _anchor_doc(frozen))
    _commit(repo, "docs/calibration-2026-10/exp1_lclient_2026-10-05_120000.csv", "csv")
    changed = _commit(repo, path, "changed after the anchor")
    record = _commit(repo, "docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261005-1.json")
    assert check(record, "C1-C3", repo=repo, anchor=new) == [f"{changed} touches {path}, {why}"]


def test_frozen_vdf_docs_roots_match_the_server_guard():
    from src.pow import server
    from src.pow.backends import FROZEN_VDF_DOCS_ROOTS
    assert set(FROZEN_VDF_DOCS_ROOTS) == {r for r in server.FROZEN_OUTPUT_ROOTS
                                         if r.startswith("docs/")}


def test_recalibration_anchor_file_is_validated(tmp_path):
    check = validate_record.check_head_ancestry
    new = validate_record.ANCHOR_RECALIBRATION
    repo = _anchored_repo(tmp_path)
    head = _git(repo, "rev-parse", "HEAD")
    for text in ("not json", _anchor_doc("abc123"), _anchor_doc(head.upper()),
                 json.dumps({"schema_family": "x", "schema_version": 1, "foundation_commit": None})):
        (repo / ANCHOR_FILE).write_text(text)
        (problem,) = check(head, "C1-C3", repo=repo, anchor=new)
        assert "unreadable" in problem, problem
    (repo / ANCHOR_FILE).unlink()  # a missing file is never taken for an unset anchor
    (problem,) = check(head, "C1-C3", repo=repo, anchor=new)
    assert "unreadable" in problem


def test_validator_reports_the_placeholder_anchor_for_a_new_record(stage, tmp_path,
                                                                   monkeypatch):
    # the committed anchor is set (2026-10-06); the placeholder it was is simulated
    monkeypatch.setitem(validate_record.ANCHORS[validate_record.ANCHOR_RECALIBRATION],
                        "foundation", lambda repo: None)
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "out")
    result = validate_record.validate(
        tmp_path / "out" / f"{CAL_ID}.json", stage="b", policy=_wide_policy(),
        environment_path=st["r1"] / "environment.json", results_root=st["root"])
    (head,) = [c for c in result["checks"] if c["id"] == "head-ancestry"]
    assert head["status"] == "INVALID" and head["reason_code"] == "HEAD_CRITERION"
    assert "recalibration-2026-10 ancestry anchor is a placeholder" in head["details"]


_ALLOWLISTED_MERGE = "a81a1c8eb06f2ac884989f5c743d726f18ebb2e2"  # pre-rewrite c3c4d3f
# hashcash-localdev-20260918-2, head_stage C1-C3 (pre-rewrite 63cf4898c7f2)
_FROZEN_RECORD_COMMIT = "b117d65ee50e"


def test_head_ancestry_on_real_repository_history(tmp_path):
    if _git(REPO, "rev-parse", "--is-shallow-repository") != "false":
        pytest.skip("the real-history check needs a full, non-shallow clone")
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", "--no-checkout", str(REPO), str(clone)], check=True,
                   capture_output=True, timeout=120)
    check = validate_record.check_head_ancestry
    head = _git(clone, "rev-parse", "HEAD")
    assert head == _git(REPO, "rev-parse", "HEAD")
    assert _git(clone, "merge-base", "--is-ancestor", _ALLOWLISTED_MERGE, head) == ""
    # the committed allowlist admits the merge; without it the merge is rejected
    assert _ALLOWLISTED_MERGE in validate_record.load_merge_allowlist()
    assert check(_ALLOWLISTED_MERGE, "C1-C9", repo=clone) == []
    assert check(_ALLOWLISTED_MERGE, "C1-C9", repo=clone, merge_allowlist=frozenset()) == [
        f"{_ALLOWLISTED_MERGE} is a merge commit on the first-parent path"]
    # pre-reorganization test paths stay admitted for the frozen record's history
    frozen = _git(clone, "rev-parse", _FROZEN_RECORD_COMMIT)
    assert check(frozen, "C1-C3", repo=clone) == []
    # current HEAD: no merge rejection and no rejection of a current manifest test path
    current = [p for p in validate_record.STAGE_PATTERNS["C1-C9"]
               if p.startswith(("tests/pow/protocol/", "tests/pow/tooling/"))]
    assert all((REPO / p).is_file() or p.endswith("_survival.py") for p in current)
    for problem in check(head, "C1-C9", repo=clone):
        assert "merge commit" not in problem, problem
        assert not any(f" touches {p}," in problem for p in current), problem


# --- Gate C2 compatibility check ------------------------------------------------------------------------------------

def test_timeout_policy_arithmetic():
    assert compat_check.policy_timeout_s(70000, "1400000") == 10.0  # floor: 20 * 0.05 s = 1 s
    assert compat_check.policy_timeout_s(7_000_000, "1400000") == pytest.approx(100.0)
    assert compat_check.policy_timeout_s(10, "1", multiplier=20, floor_s=5, cap_s=600) == 200.0
    with pytest.raises(compat_check.TimeoutCapExceeded):
        compat_check.policy_timeout_s(70_000_000, "1400000")  # 20 * 50 s > 600 s cap


def test_gate_c2_exchange_and_refusals(stage, tmp_path):
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "out")
    record = tmp_path / "out" / f"{CAL_ID}.json"
    frozen_md = tmp_path / "FROZEN.md"
    out_root = tmp_path / "c2"
    argv = ["--calibration-record", str(record), "--cpuset-server", "0", "--cpuset-client", "1-5",
            "--mode", "solve-one", "--output-root", str(out_root), "--w", str(W),
            "--batch-size", "256", "--frozen-md", str(frozen_md)]
    # Gate C1 must come first
    assert compat_check.main(argv + ["--run-id", "c2-early"]) == 3
    assert not (out_root / "compatibility").exists()
    result = _validate(record, st, _wide_policy(), "c1", frozen_md=frozen_md)
    validate_record.append_frozen_line(frozen_md, validate_record.candidate_entry(result, record))
    # never under a pilot/ root
    assert compat_check.main(argv[:9] + [str(tmp_path / "pilot" / "x")] + argv[10:]
                             + ["--run-id", "c2-pilot"]) == 3
    logs_before = _sha_of_repo_logs()
    r = _tool("compat_check.py", *argv, "--run-id", "c2-ok")
    assert r.returncode == 0, r.stdout + r.stderr
    assert compat_check.VERDICT_FROZEN in r.stdout
    assert _sha_of_repo_logs() == logs_before
    run_dir = out_root / "compatibility" / "c2-ok"
    assert "pilot" not in run_dir.parts and hashes.verify_sums(run_dir) == []
    status = json.loads((run_dir / "run_status.json").read_text())
    assert status["pilot_observation"] is False and status["port_closed_after"] is True
    assert all(c["status"] == "VALID" for c in status["checks"])
    run_manifest = json.loads((run_dir / "manifest.json").read_text())
    assert run_manifest["run_type"] == "compatibility"
    assert manifest.validate_manifest(run_manifest) == []
    assert run_manifest["calibration_record_sha256"] == hashes.sha256_file(record)
    assert not (run_dir / "master.key").exists()
    (line,) = [json.loads(x) for x in (run_dir / "client.stdout.jsonl").read_text().splitlines()]
    assert line["outcome"] == "completed_redeemed" and line["work_param"] == W
    assert line["calibration_digest"] == run_manifest["calibration_digest"]
    entries = validate_record.read_frozen(frozen_md)
    assert [e["status"] for e in entries] == ["candidate", "frozen"]
    assert validate_record.require_frozen(frozen_md, CAL_ID, record) is None
    assert hashes.sha256_file(record) == entries[0]["record_sha256"]  # the record is only read
    # a second exchange for an already-frozen record is refused (no candidate line is pending)
    assert compat_check.main(argv + ["--run-id", "c2-again"]) == 3


def test_gate_c2_abandon_mode_passes(stage, tmp_path):
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "out")
    record = tmp_path / "out" / f"{CAL_ID}.json"
    frozen_md = tmp_path / "FROZEN.md"
    result = _validate(record, st, _wide_policy(), "c1", frozen_md=frozen_md)
    validate_record.append_frozen_line(frozen_md, validate_record.candidate_entry(result, record))
    assert compat_check.main([
        "--calibration-record", str(record), "--cpuset-server", "0", "--cpuset-client", "1-5",
        "--mode", "abandon", "--output-root", str(tmp_path / "c2"), "--run-id", "c2-abandon",
        "--w", str(W), "--frozen-md", str(frozen_md)]) == 0
    status = json.loads((tmp_path / "c2" / "compatibility" / "c2-abandon" / "run_status.json")
                        .read_text())
    assert status["mode"] == "abandon" and status["verdict"] == compat_check.VERDICT_FROZEN


def test_gate_c2_rejects_a_record_that_differs_from_the_candidate(stage, tmp_path):
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "out")
    record = tmp_path / "out" / f"{CAL_ID}.json"
    frozen_md = tmp_path / "FROZEN.md"
    result = _validate(record, st, _wide_policy(), "c1", frozen_md=frozen_md)
    entry = validate_record.candidate_entry(result, record)
    validate_record.append_frozen_line(frozen_md, {**entry, "record_sha256": "0" * 64})
    r = _tool("compat_check.py", "--calibration-record", record, "--cpuset-server", "0",
              "--cpuset-client", "1-5", "--mode", "abandon", "--output-root", tmp_path / "c2",
              "--run-id", "c2-bad", "--w", W, "--frozen-md", frozen_md)
    assert r.returncode == 1 and compat_check.VERDICT_REJECTED in r.stdout
    assert "INVALID  C2-3-identical-record" in r.stdout
    assert [e["status"] for e in validate_record.read_frozen(frozen_md)] == ["candidate", "rejected"]
    status = json.loads((tmp_path / "c2" / "compatibility" / "c2-bad" / "run_status.json")
                        .read_text())
    assert status["mode"] == "abandon" and status["verdict"] == compat_check.VERDICT_REJECTED


# --- O-11 (Part B): a new record names the CPU topology it was measured on ---------------------

def _fake_topology(tmp_path, cores=4):
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tests" / "experiments"))
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "experiments" / "seed" / "lib"))
    from fake_sysfs import build_sysfs, one_thread_per_core
    import cpu_topology
    root = build_sysfs(tmp_path / "sysfs", one_thread_per_core(cores))
    return root, cpu_topology


def test_a_generated_record_carries_its_cpu_topology(stage, tmp_path):
    root, cpu_topology = _fake_topology(tmp_path)
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "out", extra=("--topology-root", str(root)))
    record = json.loads((tmp_path / "out" / f"{CAL_ID}.json").read_text())
    entry = record["measurement"]["cpu_topology"]
    snap = cpu_topology.read_topology(str(root))
    assert entry == {"schema": "cpu-topology/2", "sha256": cpu_topology.snapshot_sha256(snap),
                     "snapshot": snap}
    load_calibration(str(tmp_path / "out" / f"{CAL_ID}.json"),
                     backend=HashcashBackend(role="server"))      # still a loadable record


def test_no_record_is_written_without_a_readable_topology(stage, tmp_path):
    st = _copy_stage(stage, tmp_path)
    with pytest.raises(make_record.RecordGenerationRefused) as err:
        _generate(st, tmp_path / "out", extra=("--topology-root", str(tmp_path / "empty")))
    assert err.value.code == make_record.TOPOLOGY_UNREADABLE
    assert not (tmp_path / "out").exists()       # nothing written: no record, no sidecar


def test_a_generated_record_names_the_host_it_was_measured_on(stage, tmp_path):
    """F-02: measurement.host_fingerprint is the salted hostname hash of the measurement
    run (the r_hash run's environment), the same value hardware already carries."""
    root, _ = _fake_topology(tmp_path)
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "out", extra=("--topology-root", str(root)))
    record = json.loads((tmp_path / "out" / f"{CAL_ID}.json").read_text())
    host = record["measurement"]["host_fingerprint"]
    assert len(host) == 64 and host == record["hardware"]["hostname_salted_sha256"]


def test_the_record_helper_reads_the_fake_sysfs_not_the_real_host(stage, tmp_path):
    """OB-7: _generate without a --topology-root records the module's fake topology."""
    st = _copy_stage(stage, tmp_path)
    _generate(st, tmp_path / "out")
    snap = json.loads((tmp_path / "out" / f"{CAL_ID}.json").read_text())[
        "measurement"]["cpu_topology"]["snapshot"]
    assert sorted(c["core_id"] for c in snap["cpus"].values()) == CORE_IDS


def test_owner_decision_d_a_target_record_without_in_node_provenance_is_invalid(fixed_stage,
                                                                               tmp_path):
    """IN_NODE_PROVENANCE (2026-11-05): validate() applies the in-node check to every target
    record (its sidecar must pin every run's in-node record); a development record without
    any is not checked."""
    st = _copy_stage(fixed_stage, tmp_path)
    _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    dev = _wide_policy()
    assert "IN_NODE_PROVENANCE" not in _codes(_validate(record_path, st, dev))
    target = copy.deepcopy(dev)
    target.update(environment_class="target", policy_name="target",
                  allowed_labels=[make_record.LABEL_FREEZE_CANDIDATE],
                  c_vdf={"policy": "target-measured", "scope": "official"})
    result = _validate(record_path, st, target)
    assert "IN_NODE_PROVENANCE" in _codes(result)
    check = [c for c in result["checks"] if c["id"] == "in-node-provenance"]
    assert check and "no in_node_records" in check[0]["details"]
