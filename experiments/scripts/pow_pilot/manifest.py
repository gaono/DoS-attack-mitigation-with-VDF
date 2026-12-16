"""Run manifest writer for PoW runs (plan section 13.6).

New tooling: ``scripts/split/manifest.py`` (the VDF manifest generator) is neither
modified nor reused, because its configuration-id field list is VDF-shaped.
This module also owns the small Git, cpuset and JSON helpers shared by the
calibration and Pilot tooling.
"""

import base64
import hashlib
import json
import os
import pathlib
import re
import subprocess
import time
from fractions import Fraction

from src.pow.backends import HASHCASH_RESULTS_ROOT

MANIFEST_SCHEMA_FAMILY = "pow-run-manifest"
MANIFEST_SCHEMA_VERSION = 1
RUN_TYPES = ("pilot", "compatibility", "failure-path", "vdf-control")
CALIBRATION_RUN_TYPES = ("calibration", "dryrun")
ENVIRONMENT_CLASSES = ("local-development", "target")
# Ancestry anchor of the archived, pre-migration records (validate_record.ANCHORS);
# changed only by the 2026-10-11 history rewrite (pre-rewrite 843bbf1, kept reachable by
# the local tag pre-rewrite-backup). The recalibration anchor is data:
# docs/POW/recalibration-anchor.json.
FOUNDATION_COMMIT = "5ed3d3711c724d72ced63e313a5ab959a459aba2"

REQUIRED_FIELDS = (
    "schema_family", "schema_version", "run_type", "run_id", "cell_id",
    "environment_class", "git_head_full", "dirty_tree", "calibration_id",
    "calibration_digest", "calibration_record_sha256", "backend", "lifecycle",
    "workers_requested", "batch_size", "W", "H", "target_hex",
    "post_win_overshoot_bound", "post_win_overshoot_ratio",
    "configuration_batch_budget", "configuration_batch_ratio", "growth_model",
    "randomness", "window", "max_conn", "sticky_flag", "epoch_duration",
    "warmup_count", "measured_count", "solve_timeout_s", "timeout_policy",
    "cpuset_server", "cpuset_client_tree", "affinity_model",
    "affinity_verification", "cpu_accounting", "survival_analysis", "seeds",
    "launched_commands", "environment", "artifact_paths", "configuration_id",
)
# The controlled-field subset hashed into ``configuration_id``: everything that
# defines the experimental condition, nothing that identifies one execution.
CONFIGURATION_ID_FIELDS = (
    "run_type", "environment_class", "git_head_full", "calibration_id",
    "calibration_digest", "calibration_record_sha256", "backend", "lifecycle",
    "workers_requested", "batch_size", "W", "H", "target_hex", "growth_model",
    "randomness", "window", "max_conn", "sticky_flag", "epoch_duration",
    "warmup_count", "measured_count", "solve_timeout_s", "cpuset_server",
    "cpuset_client_tree", "affinity_model",
)
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_CPUSET_RE = re.compile(r"^\d+(-\d+)?(,\d+(-\d+)?)*$")


def _find_repo_root(start):
    """Walk up from ``start`` to the directory that holds both ``src/`` and ``.git``."""
    here = pathlib.Path(start).resolve()
    for candidate in (here, *here.parents):
        if (candidate / "src").is_dir() and (candidate / ".git").exists():
            return candidate
    raise RuntimeError(f"repository root (src/ and .git) not found above {start}")


def repo_root() -> pathlib.Path:
    return _find_repo_root(__file__)


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _git(args, cwd=None) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd or repo_root()), capture_output=True,
                          text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def git_head_full(cwd=None) -> str:
    """The real full HEAD (40 lowercase hex); raises if it cannot be obtained."""
    head = _git(["rev-parse", "HEAD"], cwd).strip()
    if not _HEX40_RE.match(head):
        raise RuntimeError(f"git rev-parse HEAD returned {head!r}, not a full hash")
    return head


def git_status_porcelain(cwd=None) -> str:
    return _git(["status", "--porcelain"], cwd)


def parse_cpuset(text) -> frozenset:
    """Parse ``"1"``, ``"1-5"`` or ``"0,2-3"`` into a set of CPU indexes."""
    if not isinstance(text, str) or not _CPUSET_RE.match(text):
        raise ValueError(f"invalid cpuset {text!r}")
    cpus = set()
    for part in text.split(","):
        low, _, high = part.partition("-")
        low, high = int(low), int(high or low)
        if high < low:
            raise ValueError(f"invalid cpuset range {part!r}")
        cpus.update(range(low, high + 1))
    return frozenset(cpus)


def parse_taskset_output(text) -> frozenset:
    """Parse ``pid N's current affinity list: 1-5`` (``taskset -cp``) semantically."""
    _, sep, tail = text.strip().rpartition(":")
    if not sep:
        raise ValueError(f"unrecognised taskset output {text!r}")
    return parse_cpuset(tail.strip())


def overshoot_fields(workers_effective: int, batch_size: int, expected_hashes: int) -> dict:
    """The section-11 quantities; the post-win bound is zero for one worker."""
    if min(workers_effective, batch_size, expected_hashes) < 1:
        raise ValueError("workers, batch_size and H must be positive")
    bound = max(0, workers_effective - 1) * batch_size
    budget = workers_effective * batch_size
    return {
        "post_win_overshoot_bound": bound,
        "post_win_overshoot_ratio": float(Fraction(bound, expected_hashes)),
        "configuration_batch_budget": budget,
        "configuration_batch_ratio": float(Fraction(budget, expected_hashes)),
    }


def configuration_id(manifest: dict) -> str:
    subset = {field: manifest[field] for field in CONFIGURATION_ID_FIELDS}
    return hashlib.sha256(canonical_json(subset)).hexdigest()


def validate_manifest(manifest) -> list:
    """Return a list of problems (empty when the manifest is valid)."""
    if not isinstance(manifest, dict):
        return ["manifest is not an object"]
    problems = [f"missing field {f}" for f in REQUIRED_FIELDS if f not in manifest]
    if problems:
        return problems
    if manifest["schema_family"] != MANIFEST_SCHEMA_FAMILY:
        problems.append("unknown schema_family")
    if manifest["schema_version"] != MANIFEST_SCHEMA_VERSION:
        problems.append("unknown schema_version")
    if manifest["run_type"] not in RUN_TYPES:
        problems.append(f"run_type {manifest['run_type']!r} not in {RUN_TYPES}")
    if manifest["environment_class"] not in ENVIRONMENT_CLASSES:
        problems.append("unknown environment_class")
    if not (isinstance(manifest["git_head_full"], str)
            and _HEX40_RE.match(manifest["git_head_full"])):
        problems.append("git_head_full is not 40 lowercase hex")
    if not isinstance(manifest["dirty_tree"], bool):
        problems.append("dirty_tree is not a bool")
    for field in ("cpuset_server", "cpuset_client_tree"):
        try:
            parse_cpuset(manifest[field])
        except ValueError as exc:
            problems.append(f"{field}: {exc}")
    if not isinstance(manifest["environment"], dict):
        problems.append("environment is not an object")
    if manifest["configuration_id"] != configuration_id(manifest):
        problems.append("configuration_id does not match the controlled fields")
    try:
        canonical_json(manifest)
    except (TypeError, ValueError) as exc:
        problems.append(f"manifest is not JSON-safe: {exc}")
    return problems


def build_manifest(**fields) -> dict:
    """Assemble and validate a run manifest; ``configuration_id`` is computed here."""
    manifest = {"schema_family": MANIFEST_SCHEMA_FAMILY,
                "schema_version": MANIFEST_SCHEMA_VERSION, **fields}
    missing = [f for f in REQUIRED_FIELDS if f not in manifest and f != "configuration_id"]
    if missing:
        raise ValueError(f"manifest fields missing: {missing}")
    unknown = sorted(set(manifest) - set(REQUIRED_FIELDS))
    if unknown:
        raise ValueError(f"unknown manifest fields: {unknown}")
    manifest["configuration_id"] = configuration_id(manifest)
    problems = validate_manifest(manifest)
    if problems:
        raise ValueError(f"manifest invalid: {problems}")
    return manifest


def assert_no_secret(obj, secrets) -> None:
    """Raise ``ValueError`` if any byte secret appears (raw, hex or base64) in ``obj``.

    The master key *path* may be recorded; its bytes never.
    """
    text = canonical_json(obj).decode("utf-8")
    for secret in secrets:
        if not secret:
            continue
        forms = {secret.hex(), base64.b64encode(secret).decode("ascii"),
                 base64.urlsafe_b64encode(secret).decode("ascii").rstrip("=")}
        try:
            forms.add(secret.decode("utf-8"))
        except UnicodeDecodeError:
            pass
        if any(form and form in text for form in forms):
            raise ValueError("secret bytes found in a manifest")


def write_json_exclusive(path, obj) -> None:
    """Write pretty JSON without overwriting (``x`` mode) and without NaN."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "x", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True, allow_nan=False)
        fh.write("\n")


def write_manifest(path, manifest, *, secrets=()) -> None:
    problems = validate_manifest(manifest)
    if problems:
        raise ValueError(f"manifest invalid: {problems}")
    assert_no_secret(manifest, secrets)
    write_json_exclusive(path, manifest)


def load_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


# -- portable artifact references (plan section 16.4) ----------------------------

RESULTS_ROOT_RELATIVE = HASHCASH_RESULTS_ROOT
RUN_REF_PREFIX = "run://"
STORE_REF_PREFIX = "store://"
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,96}$")


def resolve_run_dir(run_id, results_root=None):
    """Locate the run directory of ``run_id`` under the (ignored) results root.

    Returns ``None`` when the run is not present on this machine (the artifact
    is then offline); raises ``ValueError`` for an ambiguous or unsafe id.
    """
    if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id) or run_id in (".", ".."):
        raise ValueError(f"unsafe run id {run_id!r}")
    root = pathlib.Path(results_root) if results_root is not None else (
        repo_root() / RESULTS_ROOT_RELATIVE)
    matches = [p for pattern in ("calibration/*", "compatibility", "pilot/*")
               for p in root.glob(f"{pattern}/{run_id}") if p.is_dir()]
    if len(matches) > 1:
        raise ValueError(f"run id {run_id!r} is ambiguous under {root}")
    return matches[0] if matches else None


def split_run_reference(reference):
    """``run://<RUN_ID>/<relative path>`` -> ``(run_id, relative_path)``."""
    if not isinstance(reference, str) or not reference.startswith(RUN_REF_PREFIX):
        raise ValueError(f"not a run:// reference: {reference!r}")
    run_id, sep, rel = reference[len(RUN_REF_PREFIX):].partition("/")
    parts = rel.split("/")
    if not sep or not rel or "\\" in rel or any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"malformed run:// reference: {reference!r}")
    return run_id, rel
