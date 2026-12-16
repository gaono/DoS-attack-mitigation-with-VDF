"""Hashcash calibration under owner decision D1 (E8 follow-up, item 1, 2026-10-06).

Under the D1 policy (`docs/POW/hashcash/calibration-2026-10/policy-d1-development.json`):
- `r_hash = attempts_per_sample / mean(wall_s)`. Equal mean time: 1 / r_hash is the mean time
  per attempt. Its Student-t 95 % half-width must be at most 2.5 %.
- `c_vdf` comes from the shared host VDF reference that the recalibration anchor names
  (`vdf-d1-localdev-20261005-1` on this host), recomputed from the reference's raw CSV.
- The r_hash probe uses batch size 512, the comparison client's.
- The D1 stage run (`run_d1_stage.py`) holds the c_vdf provenance and a solve-time
  validation at the mapped H. The validation's mean must lie within 5 % of the target, with a
  95 % half-width of at most 2.5 % (D1/D3).

Every tool runs on temporary inputs. The tests read only the committed D1 reference (next to
the frozen Equi-X record); nothing is written inside the repository.
"""

import copy
import csv
import json
import pathlib
import shutil
import statistics
import subprocess
import sys

import pytest

from tests.pow.tooling.fake_topology import CORE_IDS, topology_args

from experiments.scripts.pow_calibration import (
    d1, make_record, run_vdf_cvdf, samples, validate_record)
from experiments.scripts.pow_pilot import hashes, manifest
from src.pow.backends.hashcash.backend import HashcashBackend
from src.pow.calibration import load_calibration
from tests.pow.tooling.test_pow_calibration_tooling import (
    ENV_CLASS, REPO, SCRIPTS, _INJECTED_ATTEMPTS, _INJECTED_RUNNER, _codes, _sample_plan,
    _tool, session_once)

REFERENCE_DIR = "docs/POW/equix/calibration-2026-10/equix-localdev-20261006-1"
REFERENCE = f"{REFERENCE_DIR}/vdf-d1-localdev-20261005-1.json"
POLICY = REPO / "docs/POW/hashcash/calibration-2026-10/policy-d1-development.json"
CAL_ID = "hashcash-localdev-20260102-1"
APPROVAL = ["--approved-by", "test-owner", "--approved-utc", "2026-01-02T00:00:00Z",
            "--approval-statement", "test only"]


def _d1_stage_run(root, r_hash_run, run_id, *, reference=None, solves=12, warmup=2):
    return _tool("run_d1_stage.py", "--r-hash-run", r_hash_run, "--vdf-reference",
                 reference or REPO / REFERENCE, *APPROVAL, "--cpuset", 1, "--solves", solves,
                 "--warmup", warmup, "--output-root", root, "--run-id", run_id,
                 "--environment-class", ENV_CLASS)


def _anchor_reference():
    return {"reference_id": "vdf-d1-localdev-20261005-1", "path": REFERENCE,
            "sha256": hashes.sha256_file(REPO / REFERENCE)}


def _injected_d1_run(root, run_id, plan, batch_size=512):
    r = subprocess.run(
        [sys.executable, "-c", _INJECTED_RUNNER, json.dumps(plan), "--environment-class",
         ENV_CLASS, "--cpuset", "1", "--warmup-samples", "5", "--measured-samples", "30",
         "--attempts-per-sample", str(_INJECTED_ATTEMPTS), "--batch-size", str(batch_size),
         "--output-root", str(root), "--run-id", run_id],
        capture_output=True, text=True, timeout=120, cwd=str(REPO))
    assert r.returncode == 0, r.stdout + r.stderr
    run_dir = root / "calibration" / ENV_CLASS / run_id
    r = _tool("estimate.py", run_dir, "--grid", "8,32", "--n-per-point", 30,
              "--bootstrap-seed", 7, "--estimator", d1.R_HASH_ESTIMATOR)
    assert r.returncode == 0, r.stderr
    return run_dir


@pytest.fixture(scope="session")
def d1_stage(request, tmp_path_factory):
    return session_once(request, "d1_stage", lambda: _build_d1_stage(tmp_path_factory))


def _build_d1_stage(tmp_path_factory):
    root = tmp_path_factory.mktemp("d1stage")
    r1 = _injected_d1_run(root, "d1r1", _sample_plan())
    r2 = _injected_d1_run(root, "d1r2", _sample_plan(base_rate=1_510_000.0))
    r = _d1_stage_run(root, r1, "d1v1")
    assert r.returncode == 0, r.stdout + r.stderr
    return {"root": root, "r1": r1, "r2": r2, "d1": root / "calibration" / ENV_CLASS / "d1v1"}


def _copy(stage, tmp_path):
    root = tmp_path / "results"
    shutil.copytree(stage["root"], root)
    base = root / "calibration" / ENV_CLASS
    return {"root": root, "r1": base / "d1r1", "r2": base / "d1r2", "d1": base / "d1v1"}


# OB-7: every record-tool call passes the session fake sysfs (tests/pow/tooling/fake_topology.py)
_topology_args = topology_args


def _generate(st, out_dir, *, extra=(), d1_run=None):
    argv = ["--r-hash-run", str(st["r1"]), "--d1-run", str(d1_run or st["d1"]),
            "--reproducibility-run", str(st["r2"]), "--calibration-id", CAL_ID,
            "--label", make_record.LABEL_FREEZE_CANDIDATE, "--environment-class", ENV_CLASS,
            "--raw-samples-storage", "run-local", "--out-dir", str(out_dir),
            "--allow-dirty-development", *extra]
    return make_record.generate(make_record.build_parser().parse_args(_topology_args(argv)))


def _policy(**d1_over):
    policy = copy.deepcopy(validate_record.load_policy(POLICY))
    policy["head_stage"] = "C1-C9"
    policy["bounds"].update({"cv_max": 10.0, "half_median_ratio": [0.01, 100.0],
                             "cpu_wall_ratio_median_min": 0.0,
                             "geometric_median_ratio": [0.001, 1000.0],
                             "reproducibility_rel_diff_max": 10.0})
    # the test validation runs at a synthetic r_hash, far from this host's rate
    policy["d1"]["validation_deviation_max"] = 1000.0
    policy["d1"]["validation_half_width_rel_max"] = 1000.0
    policy["d1"].update(d1_over)
    return policy


def _validate(record_path, st, policy, stage_name="b", anchor=None, **kw):
    return validate_record.validate(
        record_path, stage=stage_name, policy=policy,
        environment_path=st["r1"] / "environment.json", results_root=st["root"],
        foundation=manifest.git_head_full(),
        anchor_vdf_reference=_anchor_reference() if anchor is None else anchor, **kw)


# --- the D1 estimator -----------------------------------------------------------------

def test_d1_estimator_is_attempts_over_the_mean_wall_time(d1_stage):
    est = json.loads((d1_stage["r1"] / "estimate.json").read_text())
    rows = [r for r in samples.read_samples(d1_stage["r1"] / "raw_samples.csv")
            if r["phase"] == "measured" and r["validity"] == "valid"]
    walls = [r["wall_s"] for r in rows]
    mean_wall = statistics.fmean(walls)
    assert est["r_hash_estimator"] == d1.R_HASH_ESTIMATOR == "attempts-per-mean-wall"
    assert est["r_hash_per_s"] == repr(_INJECTED_ATTEMPTS / mean_wall)
    block = est["d1"]
    assert block["n"] == 30 and block["attempts_per_sample"] == _INJECTED_ATTEMPTS
    assert block["mean_wall_s"] == mean_wall
    sem = statistics.stdev(walls) / len(walls) ** 0.5
    assert block["ci95_half_width_rel"] == pytest.approx(d1.t_quantile(0.975, 29) * sem / mean_wall)
    lo, hi = block["ci95_wall_s"]
    assert block["r_hash_ci95_per_s"] == [_INJECTED_ATTEMPTS / hi, _INJECTED_ATTEMPTS / lo]
    # the median estimate (the default) is still what it was
    assert est["median"] == statistics.median(r["hashes_per_s"] for r in rows)


def test_the_default_estimator_is_unchanged(tmp_path):
    root = tmp_path / "res"
    r = subprocess.run(
        [sys.executable, "-c", _INJECTED_RUNNER, json.dumps(_sample_plan()),
         "--environment-class", ENV_CLASS, "--cpuset", "1", "--warmup-samples", "5",
         "--measured-samples", "30", "--attempts-per-sample", str(_INJECTED_ATTEMPTS),
         "--output-root", str(root), "--run-id", "m1"],
        capture_output=True, text=True, timeout=120, cwd=str(REPO))
    assert r.returncode == 0, r.stderr
    run_dir = root / "calibration" / ENV_CLASS / "m1"
    assert _tool("estimate.py", run_dir, "--grid", "8", "--n-per-point", 5,
                 "--bootstrap-seed", 7).returncode == 0
    est = json.loads((run_dir / "estimate.json").read_text())
    assert est["r_hash_estimator"] == "median" and "d1" not in est
    assert est["r_hash_per_s"] == repr(est["median"])


def test_t_quantile_matches_known_values():
    assert d1.t_quantile(0.975, 29) == pytest.approx(2.045229642, abs=1e-8)
    # Cornish-Fisher to the third term: 1.959963985 + 0.004754050 + 0.0000113353 + 2.1e-8
    assert d1.t_quantile(0.975, 499) == pytest.approx(1.964729391, abs=1e-8)
    assert d1.t_quantile(0.975, 10 ** 6) == pytest.approx(1.959966, abs=1e-5)


# --- the shared host reference ---------------------------------------------------------

def test_the_committed_reference_recomputes_exactly():
    ref = d1.load_reference(REPO / REFERENCE)
    again = d1.recompute_reference(ref, REPO / REFERENCE)
    assert again["c_vdf_s_per_squaring"] == ref["c_vdf_s_per_squaring"] == "0.0000096022302184"
    assert again["mean"] == ref["target_mean_s"] and again["n"] == 500
    assert again["ci95_half_width_rel"] < 0.002
    assert hashes.sha256_file(REPO / REFERENCE) == _anchor_reference()["sha256"]


def test_a_reference_whose_raw_csv_changed_is_refused(tmp_path):
    copy_dir = tmp_path / "ref"
    shutil.copytree(REPO / REFERENCE_DIR, copy_dir)
    ref_path = copy_dir / pathlib.Path(REFERENCE).name
    ref = d1.load_reference(ref_path)
    raw = copy_dir / pathlib.Path(ref["source"]["raw_csv"]["path"]).name
    raw.write_text(raw.read_text() + "\n")
    with pytest.raises(ValueError, match="sha256"):
        d1.recompute_reference(ref, ref_path)


def test_the_anchor_file_names_the_reference(tmp_path):
    anchor = tmp_path / "docs" / "POW" / "recalibration-anchor.json"
    anchor.parent.mkdir(parents=True)
    doc = {"schema_family": "pow-recalibration-anchor", "schema_version": 1,
           "foundation_commit": None, "note": "x"}
    anchor.write_text(json.dumps(doc))
    assert validate_record.read_recalibration_vdf_reference(tmp_path) is None
    anchor.write_text(json.dumps(dict(doc, vdf_reference=_anchor_reference())))
    assert validate_record.read_recalibration_vdf_reference(tmp_path) == _anchor_reference()
    for bad in ({"reference_id": "x"}, dict(_anchor_reference(), sha256="z" * 64),
                dict(_anchor_reference(), extra=1), "vdf-d1-localdev-20261005-1"):
        anchor.write_text(json.dumps(dict(doc, vdf_reference=bad)))
        with pytest.raises(ValueError):
            validate_record.read_recalibration_vdf_reference(tmp_path)


# --- the policy ---------------------------------------------------------------------------

def test_the_committed_d1_policy():
    policy = validate_record.load_policy(POLICY)
    assert policy["policy_name"] == "d1-development"
    assert policy["c_vdf"] == {"policy": d1.C_VDF_POLICY, "scope": "development-only"}
    assert d1.C_VDF_POLICY == "d1-shared-reference" in run_vdf_cvdf.PROVENANCE_POLICIES
    assert policy["d1"] == {"r_hash_estimator": "attempts-per-mean-wall", "batch_size": 512,
                            "ci95_half_width_rel_max": 0.025,
                            "validation_deviation_max": 0.05,
                            "validation_half_width_rel_max": 0.025}
    development = validate_record.load_policy(
        REPO / "experiments/scripts/pow_calibration/config/policy-development.json")
    assert "d1" not in development


@pytest.mark.parametrize("mutate", [
    lambda p: p["d1"].pop("batch_size"),
    lambda p: p["d1"].update(extra=1),
    lambda p: p["d1"].update(ci95_half_width_rel_max=-1),
    lambda p: p.update(c_vdf={"policy": "local-measured", "scope": "development-only"}),
    lambda p: p.pop("d1"),
])
def test_d1_policy_rejections(mutate):
    policy = json.loads(POLICY.read_text())
    mutate(policy)
    assert validate_record.validate_policy(policy)


# --- the solve-time validation tool ---------------------------------------------------------

def test_the_d1_stage_run(d1_stage):
    run_dir = d1_stage["d1"]
    run_manifest = json.loads((run_dir / "d1_run_manifest.json").read_text())
    summary = json.loads((run_dir / "d1_validation_summary.json").read_text())
    est = json.loads((d1_stage["r1"] / "estimate.json").read_text())
    ref = d1.load_reference(REPO / REFERENCE)
    payload = {"hash_fn": "sha256", "inner_hash_preimage_bytes": 40,
               "r_hash_per_s": est["r_hash_per_s"],
               "c_vdf_s_per_squaring": ref["c_vdf_s_per_squaring"]}
    backend = HashcashBackend(role="server")
    work = backend.work_params(5000, backend.validate_calibration(payload))
    assert summary["intended_expected_hashes"] == work.intended_expected_hashes
    assert (summary["batch_size"], summary["workers"], summary["W"]) == (512, 1, 5000)
    assert summary["n_warmup"] == 2 and summary["n_measured"] == 12
    assert summary["verify_failures"] == 0
    with open(run_dir / "d1_validation_solves.csv", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 14 and len({r["challenge_id_hex"] for r in rows}) == 14
    walls = [float(r["solve_wall_s"]) for r in rows if r["phase"] == "measured"]
    assert summary["solve_wall_s"]["mean"] == statistics.fmean(walls)
    assert summary["target_s"] == ref["target_mean_s"]
    assert summary["deviation"] == statistics.fmean(walls) / ref["target_mean_s"] - 1
    assert run_manifest["status"] == "complete" and run_manifest["stage"] == "d1"
    for name, sha in run_manifest["artifacts"].items():
        assert hashes.sha256_file(run_dir / name) == sha
    inputs = run_manifest["inputs"]
    assert inputs["estimate_sha256"] == hashes.sha256_file(d1_stage["r1"] / "estimate.json")
    assert inputs["vdf_reference_path"] == REFERENCE
    assert inputs["vdf_reference_sha256"] == hashes.sha256_file(REPO / REFERENCE)
    provenance = json.loads((run_dir / "c_vdf_provenance.json").read_text())
    assert provenance["policy"] == d1.C_VDF_POLICY and provenance["source_path"] == REFERENCE
    assert provenance["recomputed_value"] == ref["c_vdf_s_per_squaring"]
    assert not run_vdf_cvdf.validate_provenance(provenance)


def test_the_d1_stage_refuses_reuse_and_an_uncommitted_reference(d1_stage, tmp_path):
    r = _d1_stage_run(d1_stage["root"], d1_stage["r1"], "d1v1", solves=2, warmup=0)
    assert r.returncode == 3 and "exist" in r.stderr
    outside = tmp_path / "ref"
    shutil.copytree(REPO / REFERENCE_DIR, outside)
    r = _d1_stage_run(tmp_path / "res", d1_stage["r1"], "d1v9", solves=2, warmup=0,
                      reference=outside / pathlib.Path(REFERENCE).name)
    assert r.returncode == 3 and "repository" in r.stderr
    assert not (tmp_path / "res").exists()


# --- the record and the gates -------------------------------------------------------------

def test_d1_record_binds_the_estimate_the_reference_and_the_validation(d1_stage, tmp_path):
    st = _copy(d1_stage, tmp_path)
    report = _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    record = json.loads(record_path.read_text())
    est = json.loads((st["r1"] / "estimate.json").read_text())
    ref = d1.load_reference(REPO / REFERENCE)
    payload = record["backend_payload"]
    assert payload["r_hash_per_s"] == est["r_hash_per_s"] == report["r_hash_per_s"]
    assert payload["c_vdf_s_per_squaring"] == ref["c_vdf_s_per_squaring"]
    m = record["measurement"]
    assert m["estimator"] == d1.R_HASH_ESTIMATOR
    assert m["vdf_run_id"] is None and m["vdf_run_manifest_sha256"] is None
    content = m["vdf_reference"]["content"]
    assert content["policy"] == d1.C_VDF_POLICY
    assert content["source_path"] == REFERENCE
    assert content["source_sha256"] == hashes.sha256_file(REPO / REFERENCE)
    assert content["recomputed_value"] == ref["c_vdf_s_per_squaring"]
    assert content["approval"]["scope"] == "development-only"
    assert not run_vdf_cvdf.validate_provenance(content)
    assert m["d1"]["batch_size"] == 512 and m["d1"]["r_hash"] == est["d1"]
    assert m["d1"]["vdf_reference"]["reference_id"] == "vdf-d1-localdev-20261005-1"
    assert m["vdf_reference"]["provenance_file_path"] == "run://d1v1/c_vdf_provenance.json"
    assert m["d1"]["run_id"] == "d1v1"
    sidecar = json.loads((tmp_path / "out" / f"{CAL_ID}_calibration_manifest.json").read_text())
    block = sidecar["d1_run"]
    assert block["run_id"] == "d1v1"
    for name, sha in block["artifacts"].items():
        assert hashes.sha256_file(st["d1"] / name) == sha
    assert sidecar["d1_validation"] == json.loads(
        (st["d1"] / "d1_validation_summary.json").read_text())
    loaded = load_calibration(str(record_path), backend=HashcashBackend(role="server"))
    assert loaded.digest.hex() == report["calibration_digest_hex"]


def test_gate_b_and_c1_accept_a_d1_record(d1_stage, tmp_path):
    st = _copy(d1_stage, tmp_path)
    _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    for stage_name in ("b", "c1"):
        result = _validate(record_path, st, _policy(), stage_name=stage_name,
                           frozen_md=tmp_path / "FROZEN.md")
        assert result["status"] == "VALID", [c for c in result["checks"]
                                             if c["status"] != "VALID"]
        ids = {c["id"] for c in result["checks"]}
        assert {"r-hash-equals-estimate", "d1-r-hash-ci", "d1-batch-size",
                "d1-vdf-reference", "d1-validation"} <= ids
        assert "r-hash-equals-median" not in ids


@pytest.mark.parametrize("case, code", [
    ("anchor-names-another-reference", "D1_VDF_REFERENCE"),
    ("anchor-names-no-reference", "D1_VDF_REFERENCE"),
    ("ci-bound", "D1_R_HASH_CI"),
    ("batch-size", "D1_BATCH_SIZE"),
    ("validation-bound", "D1_VALIDATION"),
    ("median-policy", "STATS_MISMATCH"),
])
def test_d1_gate_rejections(d1_stage, tmp_path, case, code):
    st = _copy(d1_stage, tmp_path)
    _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    policy, anchor = _policy(), None
    if case == "anchor-names-another-reference":
        anchor = dict(_anchor_reference(), sha256="0" * 64)
    elif case == "anchor-names-no-reference":
        anchor = {}
    elif case == "ci-bound":
        policy = _policy(ci95_half_width_rel_max=1e-9)
    elif case == "batch-size":
        policy = _policy(batch_size=4096)
    elif case == "validation-bound":
        policy = _policy(validation_deviation_max=1e-9)
    elif case == "median-policy":
        policy = copy.deepcopy(policy)
        del policy["d1"]
        policy["c_vdf"] = {"policy": "local-measured", "scope": "development-only"}
    result = _validate(record_path, st, policy, anchor=anchor)
    assert result["status"] == "INVALID" and code in _codes(result), _codes(result)


def test_a_tampered_validation_is_detected(d1_stage, tmp_path):
    st = _copy(d1_stage, tmp_path)
    _generate(st, tmp_path / "out")
    record_path = tmp_path / "out" / f"{CAL_ID}.json"
    solves = st["d1"] / "d1_validation_solves.csv"
    solves.write_text(solves.read_text() + "\n")
    result = _validate(record_path, st, _policy())
    assert result["status"] == "INVALID" and "D1_VALIDATION" in _codes(result)


@pytest.mark.parametrize("case, match", [
    ("median-estimate", "D1 estimate"),
    ("d1-estimate-with-a-vdf-run", "--d1-run"),
    ("d1-run-and-vdf-run", "--d1-run"),
    ("tampered-d1-artifact", "no longer matches"),
    ("d1-run-of-another-r-hash-run", "another r_hash run"),
])
def test_generator_refuses_inconsistent_d1_inputs(d1_stage, tmp_path, case, match):
    st = _copy(d1_stage, tmp_path)
    if case == "median-estimate":
        est_path = st["r1"] / "estimate.json"
        est = json.loads(est_path.read_text())
        est["r_hash_estimator"], est["r_hash_per_s"] = "median", repr(est["median"])
        del est["d1"]
        est_path.write_text(json.dumps(est))
    with pytest.raises(make_record.RecordGenerationRefused, match=match):
        if case == "d1-estimate-with-a-vdf-run":
            argv = ["--r-hash-run", str(st["r1"]), "--vdf-run", str(st["d1"]),
                    "--calibration-id", CAL_ID, "--label", make_record.LABEL_FREEZE_CANDIDATE,
                    "--environment-class", ENV_CLASS, "--raw-samples-storage", "run-local",
                    "--out-dir", str(tmp_path / "out"), "--allow-dirty-development"]
            make_record.generate(make_record.build_parser().parse_args(_topology_args(argv)))
        elif case == "d1-run-and-vdf-run":
            _generate(st, tmp_path / "out", extra=("--vdf-run", str(st["d1"])))
        elif case == "tampered-d1-artifact":
            summary = st["d1"] / "d1_validation_summary.json"
            summary.write_text(summary.read_text() + " ")
            _generate(st, tmp_path / "out")
        elif case == "d1-run-of-another-r-hash-run":
            _generate(st, tmp_path / "out", extra=("--r-hash-run", str(st["r2"])))
        else:
            _generate(st, tmp_path / "out")


def test_the_record_helper_reads_the_fake_sysfs_not_the_real_host(d1_stage, tmp_path):
    """OB-7: _generate without a --topology-root records the module's fake topology."""
    st = _copy(d1_stage, tmp_path)
    _generate(st, tmp_path / "out")
    snap = json.loads((tmp_path / "out" / f"{CAL_ID}.json").read_text())[
        "measurement"]["cpu_topology"]["snapshot"]
    assert sorted(c["core_id"] for c in snap["cpus"].values()) == CORE_IDS
