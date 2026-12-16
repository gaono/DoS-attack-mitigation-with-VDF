"""Calibration record generator (plan sections 13.4, 16).

Assembles the loader's exact envelope from CALIBRATION-STAGE run manifests only
(the ``r_hash`` run's ``probe_manifest.json`` and the VDF run's
``vdf_run_manifest.json``) plus the validated ``c_vdf`` provenance file. The
generation order is the acyclic hash graph of section 16.5:

    raw artifacts -> their hashes -> sidecar -> sidecar hash -> record
    (measurement.calibration_manifest_sha256) -> integrity_sha256 -> record file hash

The record file hash is only reported (``record_generation.log``); it is never
stored in the record or the sidecar. Nothing is overwritten, no record is ever
edited, and the generated record is immediately re-loaded through the
authoritative loader as the acceptance test.

Under owner decision D1 (E8 follow-up, 2026-10-06), ``--d1-run`` (a ``run_d1_stage.py`` run)
takes the place of ``--vdf-run``:
- ``c_vdf`` comes from the shared host VDF reference that run cites, and its provenance is the
  run's ``c_vdf_provenance.json`` (policy ``d1-shared-reference``);
- ``r_hash`` is the D1 estimate of the ``r_hash`` run (``attempts-per-mean-wall``);
- the run's solve-time validation goes into the sidecar.

A D1 estimate needs ``--d1-run``, and ``--d1-run`` needs a D1 estimate.

Owner decision D (2026-11-05, IN_NODE_PROVENANCE): every run of a target record is measured
inside the containers through in_node.py (D-9), so each run manifest names its in-node record
(``in_node_record``, from SEED_IN_NODE_RECORD). The record generator checks each one
(in_node.provenance_problems: every refusal of in_node, and its label, command and cpus are
the run's), copies it beside the record as ``<calibration_id>_in-node-<role>.json`` and pins
it in the sidecar (``in_node_records``: role -> the copy's file name, sha256, the source path,
the tool, the run id and the cpus); validate_record re-checks them (IN_NODE_PROVENANCE). A target record whose
run names none is refused; other classes copy the ones they have.
"""

import argparse
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import ssl
import statistics
import sys
import time
from fractions import Fraction

def _find_repo_root(start):
    """Walk up from ``start`` to the directory that holds both ``src/`` and ``.git``."""
    here = pathlib.Path(start).resolve()
    for candidate in (here, *here.parents):
        if (candidate / "src").is_dir() and (candidate / ".git").exists():
            return candidate
    raise RuntimeError(f"repository root (src/ and .git) not found above {start}")


_REPO_ROOT = _find_repo_root(__file__)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from experiments.scripts.pow_calibration import d1, run_d1_stage, run_vdf_cvdf  # noqa: E402
from experiments.scripts.pow_pilot import hashes, manifest as manifest_mod  # noqa: E402
if str(_REPO_ROOT / "experiments" / "seed" / "lib") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "experiments" / "seed" / "lib"))
import cpu_topology  # noqa: E402  (O-11: the record names the topology it was measured on)
from src.pow.backends import (  # noqa: E402
    HASHCASH_ARCHIVE_CALIBRATION_DIR, HASHCASH_CALIBRATION_DIR, ArchiveWriteRefused,
    refuse_archive_write)
from src.pow.backends.hashcash import backend as hashcash_backend  # noqa: E402
from src.pow.backends.hashcash.backend import HashcashBackend  # noqa: E402
from src.pow.calibration import (  # noqa: E402
    CALIBRATION_SCHEMA, CalibrationError, canonical_json, load_calibration)

TOOL_VERSION = "pow-calibration-make-record/1"
SIDECAR_SCHEMA_FAMILY = "pow-calibration-manifest"
LABEL_DRY_RUN = "dry-run"
LABEL_PILOT_CANDIDATE = "pilot candidate"
LABEL_FREEZE_CANDIDATE = "frozen experimental calibration"
ALLOWED_LABELS = (LABEL_DRY_RUN, LABEL_PILOT_CANDIDATE, LABEL_FREEZE_CANDIDATE)
STORAGE_CLASSES = ("committed", "run-local", "archived")
FORBIDDEN_SOURCE_ROOTS = ("pilot", "compatibility", "failure_paths")
DEFAULT_OUT_DIR = HASHCASH_CALIBRATION_DIR
R_HASH_STATS_KEYS = ("n_measured", "n_warmup", "invalid_sample_count", "mean", "median",
                     "std", "cv", "p10", "p90", "min", "max", "ci_median_95")
_CALIBRATION_ID_RE = re.compile(
    r"^hashcash-(localdev|local-development|target|dryrun)-(\d{8})-(\d{1,4})$")
_ID_CLASSES = {"localdev": "local-development", "local-development": "local-development",
               "target": "target"}
R_HASH_ARTIFACTS = ("raw_samples.csv", "environment.json", "probe_manifest.json",
                    "estimate.json", "geometric_check.csv")
VDF_ARTIFACTS = ("vdf_samples.jsonl", "vdf_invocations.csv", "environment.json",
                 "vdf_run_manifest.json", "vdf_estimate.json", "c_vdf_provenance.json")
D1_ARTIFACTS = run_d1_stage.ARTIFACTS + ("d1_run_manifest.json",)

# reason codes
PILOT_SOURCE_PATH = "PILOT_SOURCE_PATH"
SOURCE_RUN_TYPE = "SOURCE_RUN_TYPE"
SOURCE_KIND = "SOURCE_KIND"
PROVENANCE_HASH_MISMATCH = "PROVENANCE_HASH_MISMATCH"
PROVENANCE_INVALID = "PROVENANCE_INVALID"
ARTIFACT_HASH_MISMATCH = "ARTIFACT_HASH_MISMATCH"
SOURCE_INCOMPLETE = "SOURCE_INCOMPLETE"
SOURCE_COMMIT_MISMATCH = "SOURCE_COMMIT_MISMATCH"
C_VDF_DISAGREEMENT = "C_VDF_DISAGREEMENT"
APPROVAL_SCOPE_MISMATCH = "APPROVAL_SCOPE_MISMATCH"
LABEL_POLICY = "LABEL_POLICY"
CALIBRATION_ID_INVALID = "CALIBRATION_ID_INVALID"
DIRTY_TREE = "DIRTY_TREE"
OUTPUT_EXISTS = "OUTPUT_EXISTS"
OUTPUT_LOCATION = "OUTPUT_LOCATION"
LOADER_REJECTED = "LOADER_REJECTED"
TOPOLOGY_UNREADABLE = "TOPOLOGY_UNREADABLE"
HOST_UNKNOWN = "HOST_UNKNOWN"
D1_INPUTS = "D1_INPUTS"
IN_NODE_PROVENANCE = "IN_NODE_PROVENANCE"
# owner decision D: the measuring tool of each run of a record
IN_NODE_TOOLS = {"r_hash": "experiments/scripts/pow_calibration/run_hash_rate.py",
                 "d1": "experiments/scripts/pow_calibration/run_d1_stage.py",
                 "reproducibility": "experiments/scripts/pow_calibration/run_hash_rate.py"}


class RecordGenerationRefused(Exception):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code


def _refuse(code, message):
    raise RecordGenerationRefused(code, message)


def check_source_path(path) -> pathlib.Path:
    """Reject any source whose RESOLVED real path lies under a Pilot-side root."""
    real = pathlib.Path(os.path.realpath(path))
    hit = [part for part in real.parts if part in FORBIDDEN_SOURCE_ROOTS]
    if hit:
        _refuse(PILOT_SOURCE_PATH, f"{path} resolves under a {hit[0]}/ root ({real})")
    return real


def _verify_artifacts(run_dir, run_manifest, pairs):
    for key, name in pairs:
        if run_manifest.get(key) != hashes.sha256_file(run_dir / name):
            code = PROVENANCE_HASH_MISMATCH if name == "c_vdf_provenance.json" \
                else ARTIFACT_HASH_MISMATCH
            _refuse(code, f"{name} no longer matches {key} of its run manifest")


def load_r_hash_run(run_dir, *, expected_run_type, environment_class) -> dict:
    run_dir = check_source_path(run_dir)
    for name in R_HASH_ARTIFACTS:
        check_source_path(run_dir / name)
        if not (run_dir / name).is_file():
            _refuse(SOURCE_INCOMPLETE, f"{name} is missing from the r_hash run")
    probe = manifest_mod.load_json(run_dir / "probe_manifest.json")
    if probe.get("run_type") != expected_run_type or probe.get("stage") != "r_hash":
        _refuse(SOURCE_RUN_TYPE, f"r_hash run manifest has run_type "
                f"{probe.get('run_type')!r}, expected {expected_run_type!r}")
    if probe.get("status") != "complete":
        _refuse(SOURCE_INCOMPLETE, f"r_hash run status is {probe.get('status')!r}")
    if probe.get("environment_class") != environment_class:
        _refuse(SOURCE_RUN_TYPE, "r_hash run environment class differs from the record's")
    _verify_artifacts(run_dir, probe, (("raw_samples_sha256", "raw_samples.csv"),
                                       ("environment_sha256", "environment.json")))
    estimate = manifest_mod.load_json(run_dir / "estimate.json")
    if estimate.get("raw_samples_sha256") != probe["raw_samples_sha256"]:
        _refuse(ARTIFACT_HASH_MISMATCH, "estimate.json was computed from other samples")
    if estimate.get("geometric_check_sha256") != hashes.sha256_file(
            run_dir / "geometric_check.csv"):
        _refuse(ARTIFACT_HASH_MISMATCH, "geometric_check.csv no longer matches estimate.json")
    return {"dir": run_dir, "manifest": probe, "estimate": estimate,
            "environment": manifest_mod.load_json(run_dir / "environment.json")}


def load_vdf_run(run_dir, *, environment_class) -> dict:
    run_dir = check_source_path(run_dir)
    for name in VDF_ARTIFACTS:
        check_source_path(run_dir / name)
        if not (run_dir / name).is_file():
            _refuse(SOURCE_INCOMPLETE, f"{name} is missing from the VDF run")
    run_manifest = manifest_mod.load_json(run_dir / "vdf_run_manifest.json")
    if run_manifest.get("run_type") != "calibration" or run_manifest.get("stage") != "c_vdf":
        _refuse(SOURCE_RUN_TYPE, f"VDF run manifest has run_type "
                f"{run_manifest.get('run_type')!r}, expected 'calibration'")
    if run_manifest.get("status") != "complete":
        _refuse(SOURCE_INCOMPLETE, f"VDF run status is {run_manifest.get('status')!r}")
    if run_manifest.get("environment_class") != environment_class:
        _refuse(SOURCE_RUN_TYPE, "VDF run environment class differs from the record's")
    _verify_artifacts(run_dir, run_manifest, (
        ("c_vdf_provenance_sha256", "c_vdf_provenance.json"),
        ("vdf_samples_sha256", "vdf_samples.jsonl"),
        ("vdf_invocations_sha256", "vdf_invocations.csv"),
        ("vdf_estimate_sha256", "vdf_estimate.json"),
        ("environment_sha256", "environment.json")))
    return {"dir": run_dir, "manifest": run_manifest,
            "estimate": manifest_mod.load_json(run_dir / "vdf_estimate.json")}


def load_d1_run(run_dir, *, environment_class, r_run) -> dict:
    """A ``run_d1_stage.py`` run: artifacts as its manifest hashes them, measured on this
    ``r_run``, with a committed reference whose raw CSV still gives its c_vdf."""
    run_dir = check_source_path(run_dir)
    for name in D1_ARTIFACTS:
        check_source_path(run_dir / name)
        if not (run_dir / name).is_file():
            _refuse(SOURCE_INCOMPLETE, f"{name} is missing from the D1 run")
    run_manifest = manifest_mod.load_json(run_dir / "d1_run_manifest.json")
    if run_manifest.get("run_type") != "calibration" or run_manifest.get("stage") != "d1":
        _refuse(SOURCE_RUN_TYPE, "not a calibration D1 stage run")
    if run_manifest.get("status") != "complete":
        _refuse(SOURCE_INCOMPLETE, f"D1 run status is {run_manifest.get('status')!r}")
    if run_manifest.get("environment_class") != environment_class:
        _refuse(SOURCE_RUN_TYPE, "D1 run environment class differs from the record's")
    _verify_artifacts(run_dir, run_manifest["artifacts"],
                      tuple((name, name) for name in run_d1_stage.ARTIFACTS))
    inputs = run_manifest["inputs"]
    if (inputs.get("r_hash_run_id") != r_run["manifest"]["run_id"]
            or inputs.get("estimate_sha256") != hashes.sha256_file(r_run["dir"] / "estimate.json")):
        _refuse(D1_INPUTS, "the D1 run measured another r_hash run")
    reference_path = _REPO_ROOT / inputs["vdf_reference_path"]
    if not reference_path.is_file() or hashes.sha256_file(reference_path) != \
            inputs["vdf_reference_sha256"]:
        _refuse(D1_INPUTS, f"the D1 reference {inputs['vdf_reference_path']} is not the "
                "committed file the D1 run used")
    try:
        reference = d1.load_reference(reference_path)
        recomputed = d1.recompute_reference(reference, reference_path)
    except ValueError as exc:
        _refuse(D1_INPUTS, str(exc))
    summary = manifest_mod.load_json(run_dir / "d1_validation_summary.json")
    rows = run_d1_stage.read_solves(run_dir / "d1_validation_solves.csv")
    again = run_d1_stage.validation_summary(rows, target_s=reference["target_mean_s"],
                                            intended=summary["intended_expected_hashes"])
    if any(summary.get(k) != v for k, v in again.items()):
        _refuse(D1_INPUTS, "the D1 validation summary is not that of its solves")
    payload = run_d1_stage.payload_for(r_run["estimate"], reference)
    if summary.get("payload") != payload or summary.get("batch_size") != \
            r_run["manifest"].get("batch_size"):
        _refuse(D1_INPUTS, "the D1 validation ran another payload or batch size")
    return {"dir": run_dir, "manifest": run_manifest, "summary": summary,
            "reference": reference, "reference_ref": inputs["vdf_reference_path"],
            "reference_sha256": inputs["vdf_reference_sha256"], "recomputed": recomputed}


def check_provenance(content, *, environment_class, dry_run, vdf_run=None, d1_run=None) -> None:
    kind = content.get("source_kind") if isinstance(content, dict) else None
    if kind not in run_vdf_cvdf.PROVENANCE_SOURCE_KINDS:
        _refuse(SOURCE_KIND, f"provenance source_kind {kind!r} is not accepted")
    problems = run_vdf_cvdf.validate_provenance(content)
    if problems:
        _refuse(PROVENANCE_INVALID, "; ".join(problems))
    if content["source_run_type"] not in ("calibration", "historical"):
        _refuse(SOURCE_RUN_TYPE, f"provenance source_run_type {content['source_run_type']!r}")
    if content["approval"]["scope"] != run_vdf_cvdf.APPROVAL_SCOPES[environment_class]:
        _refuse(APPROVAL_SCOPE_MISMATCH, f"approval scope {content['approval']['scope']!r} "
                f"does not match environment class {environment_class!r}")
    if dry_run:
        if content["policy"] != "development-external":
            _refuse(LABEL_POLICY, "a dry run takes a development-external provenance file only")
        return
    if d1_run is not None:  # owner decision D1: the shared host reference
        if content["policy"] != d1.C_VDF_POLICY or kind != "calibration-run":
            _refuse(LABEL_POLICY, f"policy {content['policy']!r} cannot back a D1 record")
        if (content["source_path"] != d1_run["reference_ref"]
                or content["source_sha256"] != d1_run["reference_sha256"]):
            _refuse(PROVENANCE_INVALID, "the provenance cites another reference than the D1 run")
        if Fraction(content["recomputed_value"]) != Fraction(
                d1_run["recomputed"]["c_vdf_s_per_squaring"]):
            _refuse(C_VDF_DISAGREEMENT, "recomputed_value differs from the value re-derived "
                    "from the reference's raw CSV")
        return
    if content["policy"] != run_vdf_cvdf.MEASURED_POLICY[environment_class] \
            or kind != "calibration-run":
        _refuse(LABEL_POLICY, f"policy {content['policy']!r} cannot back a "
                f"{environment_class} record")
    run_manifest = vdf_run["manifest"]
    if content["source_git_commit"] != run_manifest["git_head_full"]:
        _refuse(SOURCE_COMMIT_MISMATCH, "provenance source_git_commit is not the tooling "
                "HEAD recorded by the VDF run")
    if content["source_run_id"] != run_manifest["run_id"] \
            or content["source_sha256"] != run_manifest["vdf_samples_sha256"]:
        _refuse(PROVENANCE_INVALID, "provenance does not describe the supplied VDF run")
    if Fraction(content["recomputed_value"]) != Fraction(run_vdf_cvdf.recompute(vdf_run["dir"])):
        _refuse(C_VDF_DISAGREEMENT, "recomputed_value differs from the value re-derived "
                "from the VDF samples")


def historical_reference(path, w) -> dict:
    """Report-only sensitivity reference from a historical VDF client JSONL."""
    evals = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rec = json.loads(line)
                if rec.get("outcome") == "completed_redeemed" and rec.get("T") == w:
                    evals.append(rec["eval_duration_s"])
    if not evals:
        raise ValueError("the historical artifact has no completed record at this W")
    median = statistics.median(evals)
    return {"role": "sensitivity reference only; never a record input",
            "artifact_sha256": hashes.sha256_file(path), "W": w, "samples_used": len(evals),
            "median_eval_duration_s": median,
            "c_vdf_s_per_squaring": run_vdf_cvdf.c_vdf_from_median(median, w)}


def _portable_committed_path(path) -> str:
    real = pathlib.Path(os.path.realpath(path))
    try:
        return real.relative_to(_REPO_ROOT.resolve()).as_posix()
    except ValueError:
        _refuse(OUTPUT_LOCATION, f"{path} is outside the repository; a committed "
                "reference must be repository-relative")


def _in_node():
    calibration = str(_REPO_ROOT / "experiments" / "seed" / "calibration")
    if calibration not in sys.path:
        sys.path.insert(0, calibration)
    import in_node
    return in_node


def run_cpus(manifest) -> list:
    """The cpus a run manifest says it measured on (its cpuset)."""
    return sorted(manifest_mod.parse_cpuset(str(manifest["cpuset"])))


def in_node_block(role, run, *, copy_path, required):
    """Owner decision D: the sidecar's entry for ``run``'s in-node record (None when it names
    none and none is required), checked with in_node.provenance_problems; refused otherwise."""
    m = run["manifest"]
    source = m.get("in_node_record")
    if not source:
        if required:
            _refuse(IN_NODE_PROVENANCE, f"the {role} run {m['run_id']} names no in-node record "
                    "(SEED_IN_NODE_RECORD): a target record's runs are measured inside the "
                    "containers through in_node.py (D-9, owner decision D)")
        return None
    tool, cpus = IN_NODE_TOOLS[role], run_cpus(m)
    problems = _in_node().provenance_problems(source, tool=tool, run_id=m["run_id"], cpus=cpus)
    if problems:
        _refuse(IN_NODE_PROVENANCE, f"the {role} run {m['run_id']}'s in-node record {source}: "
                + "; ".join(problems))
    block = {"file": copy_path.name, "sha256": hashes.sha256_file(source),
             "source_path": source, "tool": tool, "run_id": m["run_id"], "cpus": cpus}
    pin = _gate_pin(source)          # OPEN-c: the gate evidence archive travels with it
    if pin is not None:
        block["gate_evidence"] = pin
        if (copy_path.parent / pin["file"]).exists():
            _refuse(OUTPUT_EXISTS, f"{copy_path.parent / pin['file']} exists")
    return block


def _gate_pin(source):
    """OPEN-c: the in-node record's pin of its gate evidence archive (None for an untimed one)."""
    pin = manifest_mod.load_json(pathlib.Path(source)).get("gate_evidence")
    return dict(pin) if isinstance(pin, dict) else None


def _display(path) -> str:
    """Repository-relative when possible; a personal absolute path is never logged."""
    real = pathlib.Path(os.path.realpath(path))
    try:
        return real.relative_to(_REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return real.name


def generate(args) -> dict:
    match = _CALIBRATION_ID_RE.match(args.calibration_id)
    if not match:
        _refuse(CALIBRATION_ID_INVALID, "calibration_id must look like "
                "hashcash-<localdev|target|dryrun>-<YYYYMMDD>-<iteration>")
    id_class, iteration = match.group(1), int(match.group(3))
    dry_run = args.label == LABEL_DRY_RUN
    if dry_run != (id_class == "dryrun"):
        _refuse(LABEL_POLICY, "the dry-run label and the hashcash-dryrun- id go together")
    if not dry_run and _ID_CLASSES[id_class] != args.environment_class:
        _refuse(CALIBRATION_ID_INVALID, "calibration_id names another environment class")
    d1_mode = args.d1_run is not None
    if d1_mode:
        if dry_run or args.vdf_run is not None or args.c_vdf_provenance is not None:
            _refuse(LABEL_POLICY, "--d1-run (owner decision D1) backs a measured record on its "
                    "own, without --vdf-run or --c-vdf-provenance")
    elif dry_run == (args.vdf_run is not None) or dry_run != (args.c_vdf_provenance is not None):
        _refuse(LABEL_POLICY, "--vdf-run backs measured records; --c-vdf-provenance backs "
                "a dry run only")
    if dry_run and args.environment_class != "local-development":
        _refuse(LABEL_POLICY, "a dry run is a local-development exercise")

    head = manifest_mod.git_head_full()
    porcelain = manifest_mod.git_status_porcelain()
    dirty = bool(porcelain.strip())
    if dirty and not (args.allow_dirty_development
                      and args.environment_class == "local-development"):
        _refuse(DIRTY_TREE, "the working tree is dirty (development runs may pass "
                "--allow-dirty-development; the flag is recorded)")

    r_run = load_r_hash_run(args.r_hash_run, environment_class=args.environment_class,
                            expected_run_type="dryrun" if dry_run else "calibration")
    d1_estimate = r_run["estimate"].get("r_hash_estimator") == d1.R_HASH_ESTIMATOR
    if d1_estimate and not d1_mode:
        _refuse(D1_INPUTS, "a D1 estimate (attempts-per-mean-wall) needs --d1-run: its c_vdf "
                "is the shared host reference")
    if d1_mode and not d1_estimate:
        _refuse(D1_INPUTS, "--d1-run needs a D1 estimate (estimate.py --estimator "
                "attempts-per-mean-wall)")
    vdf_run = d1_run = None
    if dry_run:
        provenance_path = check_source_path(args.c_vdf_provenance)
        provenance_ref = _portable_committed_path(provenance_path)
    elif d1_mode:
        d1_run = load_d1_run(args.d1_run, environment_class=args.environment_class, r_run=r_run)
        provenance_path = d1_run["dir"] / "c_vdf_provenance.json"
        provenance_ref = (f"{manifest_mod.RUN_REF_PREFIX}{d1_run['manifest']['run_id']}"
                          "/c_vdf_provenance.json")
    else:
        vdf_run = load_vdf_run(args.vdf_run, environment_class=args.environment_class)
        provenance_path = vdf_run["dir"] / "c_vdf_provenance.json"
        provenance_ref = (f"{manifest_mod.RUN_REF_PREFIX}{vdf_run['manifest']['run_id']}"
                          "/c_vdf_provenance.json")
    provenance = manifest_mod.load_json(provenance_path)
    check_provenance(provenance, environment_class=args.environment_class,
                     dry_run=dry_run, vdf_run=vdf_run, d1_run=d1_run)

    out_dir = pathlib.Path(args.out_dir)
    if dry_run and pathlib.Path(os.path.realpath(out_dir)) != r_run["dir"]:
        _refuse(OUTPUT_LOCATION, "a dry-run record is written inside its dryrun- run "
                "directory only")
    try:
        refuse_archive_write(out_dir)
    except ArchiveWriteRefused as exc:
        _refuse(OUTPUT_LOCATION, str(exc))
    archived = _REPO_ROOT / HASHCASH_ARCHIVE_CALIBRATION_DIR / f"{args.calibration_id}.json"
    if archived.exists():
        _refuse(OUTPUT_EXISTS, f"{archived} exists in the archive; a calibration_id is never reused")
    record_path = out_dir / f"{args.calibration_id}.json"
    sidecar_path = out_dir / f"{args.calibration_id}_calibration_manifest.json"
    samples_copy = out_dir / f"{args.calibration_id}_samples.csv"
    log_path = out_dir / f"{args.calibration_id}_record_generation.log"
    in_node_copies = {role: out_dir / f"{args.calibration_id}_in-node-{role}.json"
                      for role in IN_NODE_TOOLS}
    for path in (record_path, sidecar_path, samples_copy, log_path, *in_node_copies.values()):
        if path.exists():
            _refuse(OUTPUT_EXISTS, f"{path} exists; a calibration_id is never reused")
    # O-11: the CPU topology this host has when the record is made, read before anything is
    # written (a record is never made without it, and a refusal leaves nothing behind)
    try:
        topology_entry = cpu_topology.record_entry(args.topology_root)
    except cpu_topology.TopologyError as exc:
        _refuse(TOPOLOGY_UNREADABLE, f"cannot read the CPU topology under "
                                     f"{args.topology_root}: {exc}")
    # F-02: the host the measurement ran on, read before anything is written
    host_fingerprint = (r_run.get("environment") or {}).get("hostname_salted_sha256")
    if not isinstance(host_fingerprint, str) or not re.match(r"^[0-9a-f]{64}$", host_fingerprint):
        _refuse(HOST_UNKNOWN, f"the r_hash run names no valid hostname_salted_sha256 "
                              f"({host_fingerprint!r})")
    out_dir.mkdir(parents=True, exist_ok=True)

    probe, estimate = r_run["manifest"], r_run["estimate"]
    raw_sha = probe["raw_samples_sha256"]
    if args.raw_samples_storage == "run-local":
        raw_ref = f"{manifest_mod.RUN_REF_PREFIX}{probe['run_id']}/raw_samples.csv"
    elif args.raw_samples_storage == "committed":
        raw_ref = _portable_committed_path(samples_copy)
    else:
        if not (args.raw_samples_uri or "").startswith(manifest_mod.STORE_REF_PREFIX):
            _refuse(OUTPUT_LOCATION, "archived storage needs --raw-samples-uri store://...")
        raw_ref = args.raw_samples_uri

    def run_block(run, names):
        m = run["manifest"]
        return {"run_id": m["run_id"], "run_type": m["run_type"],
                "storage_class": "run-local",
                "run_root_identity": {
                    "run_id": m["run_id"], "environment_class": m["environment_class"],
                    "git_head_full": m["git_head_full"],
                    "environment_sha256": m["environment_sha256"],
                    "hostname_salted_sha256": m["hostname_salted_sha256"]},
                "artifacts": {n: hashes.sha256_file(run["dir"] / n) for n in names}}

    provenance_sha = hashes.sha256_file(provenance_path)
    sidecar = {
        "schema_family": SIDECAR_SCHEMA_FAMILY, "schema_version": 1,
        "tool_version": TOOL_VERSION, "calibration_id": args.calibration_id,
        "intended_record_file_name": record_path.name,
        "environment_class": args.environment_class, "label": args.label,
        "raw_samples_storage": args.raw_samples_storage,
        "r_hash_run": run_block(r_run, R_HASH_ARTIFACTS),
        "vdf_run": run_block(vdf_run, VDF_ARTIFACTS) if vdf_run else None,
        "estimate": estimate,
        "vdf_estimate": vdf_run["estimate"] if vdf_run else None,
        "vdf_provenance_index": {"provenance_file_path": provenance_ref,
                                 "provenance_file_sha256": provenance_sha},
        "reproducibility_run": None,
        "historical_sensitivity_reference": None,
    }
    if d1_run is not None:
        sidecar["d1_run"] = run_block(d1_run, D1_ARTIFACTS)
        sidecar["d1_validation"] = d1_run["summary"]
        sidecar["d1_vdf_reference"] = dict(
            path=d1_run["reference_ref"], sha256=d1_run["reference_sha256"],
            reference_id=d1_run["reference"]["reference_id"], recomputed=d1_run["recomputed"])
    if args.reproducibility_run is not None:
        rep = load_r_hash_run(args.reproducibility_run, expected_run_type="calibration",
                              environment_class=args.environment_class)
        sidecar["reproducibility_run"] = {
            "run_id": rep["manifest"]["run_id"],
            "estimate_sha256": hashes.sha256_file(rep["dir"] / "estimate.json"),
            "raw_samples_sha256": rep["manifest"]["raw_samples_sha256"],
            "median": rep["estimate"]["median"], "cv": rep["estimate"]["cv"],
            "n_measured": rep["estimate"]["n_measured"]}
        if d1_run is not None:
            if rep["estimate"].get("r_hash_estimator") != d1.R_HASH_ESTIMATOR:
                _refuse(D1_INPUTS, "the reproducibility run of a D1 record needs a D1 estimate")
            sidecar["reproducibility_run"].update(
                r_hash_estimator=d1.R_HASH_ESTIMATOR, r_hash_per_s=rep["estimate"]["r_hash_per_s"])
    if args.historical_artifact is not None:
        sidecar["historical_sensitivity_reference"] = historical_reference(
            args.historical_artifact, args.historical_w)
    # owner decision D: the runs' in-node records, checked, copied beside the record, pinned
    required = args.environment_class == "target" and not dry_run
    runs = {"r_hash": r_run, "d1": d1_run,
            "reproducibility": rep if args.reproducibility_run is not None else None}
    blocks = {role: in_node_block(role, run, copy_path=in_node_copies[role], required=required)
              for role, run in runs.items() if run is not None}
    blocks = {role: b for role, b in blocks.items() if b is not None}
    if blocks or required:
        sidecar["in_node_records"] = blocks
    manifest_mod.write_json_exclusive(sidecar_path, sidecar)
    sidecar_sha = hashes.sha256_file(sidecar_path)

    verified = (f"sched_getaffinity before={probe['affinity_before']} "
                f"after={probe['affinity_after']}; taskset before: {probe['taskset_before']}; "
                f"taskset after: {probe['taskset_after']}")
    record = {
        "schema": CALIBRATION_SCHEMA,
        "calibration_id": args.calibration_id,
        "backend": HashcashBackend.name,
        "experimental": True,
        "label": args.label,
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git_commit": head,
        "implementation_version": {
            "src_pow_hashcash_backend_sha256": hashes.sha256_file(hashcash_backend.__file__),
            "python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION},
        "hardware": r_run["environment"],
        "cpu_affinity": {"cpuset": probe["cpuset"],
                         "verified_by": "os.sched_getaffinity before/after; taskset -cp",
                         "verified_output": verified},
        "measurement": {
            "timestamp_utc": probe["finished_utc"], "mode": "probe-only",
            "environment_class": args.environment_class, "run_type": probe["run_type"],
            "dirty_tree": dirty, "warmup_samples": probe["warmup_samples"],
            "measured_samples": probe["measured_samples"],
            "attempts_per_sample": probe["attempts_per_sample"], "solver_workers": 1,
            "solver_lifecycle": "n/a (in-process probe)",
            "cpu_accounting_method": "process_time", "iteration": iteration,
            "estimator": d1.R_HASH_ESTIMATOR if d1_run else "median",
            "r_hash_run_id": probe["run_id"],
            "r_hash_run_manifest_sha256": hashes.sha256_file(
                r_run["dir"] / "probe_manifest.json"),
            "vdf_run_id": vdf_run["manifest"]["run_id"] if vdf_run else None,
            "vdf_run_manifest_sha256": hashes.sha256_file(
                vdf_run["dir"] / "vdf_run_manifest.json") if vdf_run else None,
            "r_hash_stats": {key: estimate[key] for key in R_HASH_STATS_KEYS},
            "vdf_reference": {"provenance_file_path": provenance_ref,
                              "provenance_file_sha256": provenance_sha,
                              "content": provenance},
            "geometric_check": estimate["geometric_check"],
            "raw_samples_storage": args.raw_samples_storage,
            "calibration_manifest_sha256": sidecar_sha,
        },
        "backend_payload": {
            "hash_fn": "sha256", "inner_hash_preimage_bytes": 40,
            "r_hash_per_s": estimate["r_hash_per_s"],
            "c_vdf_s_per_squaring": provenance["recomputed_value"]},
        "raw_samples_path": raw_ref,
        "raw_samples_sha256": raw_sha,
    }
    if d1_run is not None:
        summary = d1_run["summary"]
        record["measurement"]["d1"] = {
            "policy": ("owner decision D1 (E8 follow-up, 2026-10-06): equal mean time; c_vdf "
                       "from the shared host reference; r_hash = attempts / mean wall time"),
            "run_id": d1_run["manifest"]["run_id"],
            "d1_run_manifest_sha256": hashes.sha256_file(d1_run["dir"] / "d1_run_manifest.json"),
            "batch_size": probe["batch_size"], "r_hash": estimate["d1"],
            "vdf_reference": {"reference_id": d1_run["reference"]["reference_id"],
                              "path": d1_run["reference_ref"],
                              "sha256": d1_run["reference_sha256"]},
            "validation": {k: summary[k] for k in (
                "n_warmup", "n_measured", "W", "intended_expected_hashes", "batch_size",
                "target_s", "deviation", "deviation_ci95_target_fixed",
                "ci95_half_width_rel_target", "mean_attempts_over_H", "verify_failures")},
        }
        record["measurement"]["d1"]["validation"]["mean_solve_s"] = summary["solve_wall_s"]["mean"]
        if Fraction(record["backend_payload"]["r_hash_per_s"]) != Fraction(
                estimate["d1"]["r_hash_per_s"]):
            _refuse(ARTIFACT_HASH_MISMATCH, "estimate.json r_hash_per_s is not its D1 estimate")
    elif Fraction(record["backend_payload"]["r_hash_per_s"]) != Fraction(repr(estimate["median"])):
        _refuse(ARTIFACT_HASH_MISMATCH, "estimate.json r_hash_per_s is not its own median")
    # O-11: a SEED run binds to a record only on the same topology
    # (experiments/seed/lib/calibration_binding.py)
    record["measurement"]["cpu_topology"] = topology_entry
    # F-02: the host the measurement ran on (the r_hash run's salted hostname hash, the value
    # hardware already carries); a SEED run binds to a record of its own host only
    record["measurement"]["host_fingerprint"] = host_fingerprint
    record["integrity_sha256"] = hashlib.sha256(canonical_json(record)).hexdigest()
    with open(record_path, "x", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2, sort_keys=True, allow_nan=False)
        fh.write("\n")
    if args.raw_samples_storage == "committed":
        shutil.copyfile(r_run["dir"] / "raw_samples.csv", samples_copy)
    for role, block in blocks.items():
        shutil.copyfile(block["source_path"], in_node_copies[role])
        if hashes.sha256_file(in_node_copies[role]) != block["sha256"]:
            _refuse(IN_NODE_PROVENANCE, f"the {role} in-node record changed while it was copied")
        pin = block.get("gate_evidence")
        if pin is not None:              # OPEN-c: beside the copy, as the reader looks for it
            src = pathlib.Path(block["source_path"]).parent / pin["file"]
            dst = out_dir / pin["file"]
            shutil.copyfile(src, dst)
            if hashes.sha256_file(dst) != pin["sha256"]:
                _refuse(IN_NODE_PROVENANCE, f"the {role} gate archive {src} is not the pinned one")

    try:  # acceptance test: the authoritative loader, no test-calibration allowance
        loaded = load_calibration(str(record_path), backend=HashcashBackend(role="server"))
    except CalibrationError as exc:
        _refuse(LOADER_REJECTED, f"the loader rejected the generated record: {exc}")
    report = {"calibration_id": args.calibration_id, "record_path": _display(record_path),
              "record_sha256": hashes.sha256_file(record_path),
              "calibration_digest_hex": loaded.digest.hex(),
              "sidecar_path": _display(sidecar_path), "sidecar_sha256": sidecar_sha,
              "git_head_full": head, "dirty_tree": dirty, "label": args.label,
              "r_hash_per_s": record["backend_payload"]["r_hash_per_s"],
              "c_vdf_s_per_squaring": record["backend_payload"]["c_vdf_s_per_squaring"]}
    with open(log_path, "x", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return report


def build_parser():
    parser = argparse.ArgumentParser(description="Generate a Hashcash calibration record.")
    parser.add_argument("--r-hash-run", required=True)
    parser.add_argument("--vdf-run", default=None)
    parser.add_argument("--d1-run", default=None,
                        help="run_d1_stage.py run (owner decision D1): the c_vdf of the shared "
                             "host reference and the solve-time validation; replaces --vdf-run")
    parser.add_argument("--c-vdf-provenance", default=None,
                        help="development-external provenance file (A0-DRYRUN only)")
    parser.add_argument("--reproducibility-run", default=None)
    parser.add_argument("--calibration-id", required=True)
    parser.add_argument("--label", required=True, choices=ALLOWED_LABELS)
    parser.add_argument("--environment-class", required=True,
                        choices=manifest_mod.ENVIRONMENT_CLASSES)
    parser.add_argument("--raw-samples-storage", required=True, choices=STORAGE_CLASSES)
    parser.add_argument("--raw-samples-uri", default=None)
    parser.add_argument("--out-dir", default=str(_REPO_ROOT / DEFAULT_OUT_DIR))
    parser.add_argument("--allow-dirty-development", action="store_true", default=False)
    parser.add_argument("--historical-artifact", default=None)
    parser.add_argument("--historical-w", type=int, default=5000)
    parser.add_argument("--topology-root", default="/",
                        help="where the CPU topology is read (O-11; / on a real host)")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = generate(args)
    except RecordGenerationRefused as exc:
        print(f"[!] refused: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
