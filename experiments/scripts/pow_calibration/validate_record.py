"""Calibration record validator: Gate B and Gate C1 (plan sections 13.5, 16-19).

``--stage b`` evaluates calibration validity (section 18), ``--stage c1`` the
static record integrity (section 19.1). A policy with a ``d1`` block (owner decision D1,
E8 follow-up, 2026-10-06) checks a D1 record instead of a median one. Its r_hash is
``attempts / mean(wall_s)`` within the policy's CI bound, measured at the policy's batch
size. Its c_vdf is the shared host reference that the recalibration anchor names,
recomputed from its raw CSV. Its D1 stage run holds a solve-time validation, which must
meet the policy's bounds. Every rule is recomputed from the
record, its sidecar, the referenced artifacts and the repository history; no
check compares file text. Owner decision D (2026-11-05, IN_NODE_PROVENANCE): a target-class
record's runs were measured inside the containers through in_node.py, so each run's in-node
record (the sidecar's ``in_node_records``, copied beside the record) and the D1 VDF reference's
are opened, must have the pinned sha256, and must pass in_node.provenance_problems: every
refusal of in_node, and their label, command and cpus are the run's. Exit codes: 0 VALID,
1 INVALID, 2 INCONCLUSIVE,
3 usage or I/O error. The validator never edits a record; on a passing C1 it
can append the ``candidate`` line to ``FROZEN.md`` (C1-10).
"""

import argparse
import fnmatch
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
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

from experiments.scripts.pow_calibration import (  # noqa: E402
    d1, estimate as estimate_mod, make_record, run_d1_stage, run_vdf_cvdf,
    samples as samples_mod)
from experiments.scripts.pow_pilot import hashes, manifest as manifest_mod  # noqa: E402
from src.pow.backends import (  # noqa: E402
    ARCHIVED_ARTIFACT_DIRS, HASHCASH_ARCHIVE_FROZEN_MD, HASHCASH_DOCS_ROOT, LEGACY_DOCS_ROOTS,
    FROZEN_VDF_DOCS_ROOTS, NEW_RUN_DIRS, RECALIBRATION_ANCHOR_FILE, RECALIBRATION_TAG,
    VDF_RECALIBRATION_DIRS,
    archived_root_of, map_legacy_artifact_path, refuse_archive_write)
from src.pow.backends.hashcash.backend import HashcashBackend  # noqa: E402
from src.pow.calibration import CalibrationError, canonical_json, load_calibration  # noqa: E402
from src.vdf_selector.growth import DEFAULT_INITIAL_BASE_T  # noqa: E402

VALID, INVALID, INCONCLUSIVE = "VALID", "INVALID", "INCONCLUSIVE"
EXIT_CODES = {VALID: 0, INVALID: 1, INCONCLUSIVE: 2}
EXIT_USAGE = 3
VERDICTS = {
    "b": {VALID: "CALIBRATION VALID", INVALID: "CALIBRATION INVALID",
          INCONCLUSIVE: "CALIBRATION INCONCLUSIVE"},
    "c1": {VALID: "GATE C1 PASSED: FREEZE CANDIDATE",
           INVALID: "CALIBRATION RECORD REJECTED",
           INCONCLUSIVE: "CALIBRATION RECORD REJECTED"},
}
POLICY_SCHEMA_FAMILY = "pow-calibration-policy"
POLICY_BOUND_KEYS = frozenset({
    "n_warmup", "n_measured", "invalid_sample_count_max", "cv_max", "half_median_ratio",
    "cpu_wall_ratio_median_min", "geometric_median_ratio", "geometric_n_per_point_min",
    "reproducibility_rel_diff_max"})
POLICY_KEYS = frozenset({
    "schema_family", "schema_version", "policy_name", "environment_class", "allowed_labels",
    "freezable_label", "bounds", "c_vdf", "head_stage", "target_identity", "notes"})
# owner decision D1 (E8 follow-up, 2026-10-06): the optional "d1" block of a policy
D1_POLICY_KEYS = frozenset({"r_hash_estimator", "batch_size", "ci95_half_width_rel_max",
                            "validation_deviation_max", "validation_half_width_rel_max"})
ANCHOR_VDF_REFERENCE_KEYS = frozenset({"reference_id", "path", "sha256"})
_FROM_ANCHOR_FILE = object()
PAYLOAD_KEYS = frozenset({"hash_fn", "inner_hash_preimage_bytes", "r_hash_per_s",
                          "c_vdf_s_per_squaring"})
WRAPPER_KEYS = frozenset({"provenance_file_path", "provenance_file_sha256", "content"})
FROZEN_COLUMNS = ("calibration_id", "record_path", "record_sha256", "calibration_digest",
                  "sidecar_path", "sidecar_sha256", "raw_samples_availability",
                  "git_head_full", "utc", "status")
FROZEN_STATUSES = ("candidate", "frozen", "rejected")
AVAILABILITY = {"committed": "committed", "run-local": "locally-present",
                "archived": "archived"}

# Files each stage may touch since the foundation commit (plan 17.0, section 33).
# Documentation-only commits are admitted by Gate criterion A0-1. The legacy
# root stays listed: commits on the first-parent path before the Q1 reversal
# (2026-10-01) touched it, and the 2026-10-11 rewrite kept every commit's contents.
_DOC_PATTERNS = ("docs/*.md", "docs/pow-hashcash/*", f"{HASHCASH_DOCS_ROOT}/*")
# Test paths appear twice: the pre-reorganization location (still named by commits
# on the first-parent path before merge a81a1c8, pre-rewrite c3c4d3f) and the current
# tests/pow/<area>/ one.
_C1_C3 = ("src/pow/client.py", "tests/pow/test_pow_client_server.py",
          "tests/pow/protocol/test_pow_client_server.py",
          "experiments/scripts/pow_calibration/__init__.py",
          "experiments/scripts/pow_calibration/samples.py",
          "experiments/scripts/pow_calibration/run_hash_rate.py",
          "experiments/scripts/pow_calibration/run_vdf_cvdf.py",
          "experiments/scripts/pow_calibration/estimate.py",
          "experiments/scripts/pow_calibration/make_record.py",
          "experiments/scripts/pow_calibration/validate_record.py",
          "experiments/scripts/pow_calibration/compat_check.py",
          "tests/pow/test_pow_calibration_tooling.py",
          "tests/pow/tooling/test_pow_calibration_tooling.py",
          "experiments/scripts/pow_pilot/__init__.py",
          "experiments/scripts/pow_pilot/environment.py",
          "experiments/scripts/pow_pilot/manifest.py",
          "experiments/scripts/pow_pilot/hashes.py",
          "tests/pow/test_pow_pilot_tooling.py",
          "tests/pow/tooling/test_pow_pilot_tooling.py")
_C5_C7 = ("experiments/scripts/pow_pilot/run_pilot.py",
          "experiments/scripts/pow_pilot/validate_run.py",
          "experiments/scripts/pow_pilot/analyze.py",
          "tests/pow/test_pow_pilot_validators.py", "tests/pow/test_pow_pilot_analysis.py",
          "tests/pow/tooling/test_pow_pilot_validators.py",
          "tests/pow/tooling/test_pow_pilot_analysis.py")
_C9 = ("experiments/scripts/pow_pilot/survival.py", "tests/pow/test_pow_pilot_survival.py",
       "tests/pow/tooling/test_pow_pilot_survival.py")
STAGE_PATTERNS = {"C1-C3": _DOC_PATTERNS + _C1_C3,
                  "C1-C7": _DOC_PATTERNS + _C1_C3 + _C5_C7,
                  "C1-C9": _DOC_PATTERNS + _C1_C3 + _C5_C7 + _C9}
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")

# Ancestry anchors. Archived records (inside an archived folder, or cited by a
# legacy docs/pow-* path) keep the original foundation and per-stage manifests
# above. Records of the 2026-10 recalibration have their own foundation, read from
# the data file RECALIBRATION_ANCHOR_FILE (null = placeholder): from it to the
# record's git_commit only documentation, the new-run folders (PoW and the VDF
# recalibration folder, so VDF results can be committed between PoW runs) and that file may
# change, at every stage, because the tooling is frozen at that commit. The file
# is data rather than code precisely so that the commit setting the anchor (made
# after the anchor commit, which cannot name itself) passes this list. A commit
# that touches an archived folder, a legacy root or the frozen VDF data is refused
# outright (fnmatch "docs/*.md" would otherwise admit the archived gate records,
# FROZEN.md and the VDF summaries).
ANCHOR_ARCHIVED = "archived"
ANCHOR_RECALIBRATION = f"recalibration-{RECALIBRATION_TAG}"
RECALIBRATION_PATTERNS = (("docs/*.md", RECALIBRATION_ANCHOR_FILE)
                          + tuple(f"{d}/*" for d in NEW_RUN_DIRS + VDF_RECALIBRATION_DIRS))
RECALIBRATION_ANCHOR_SCHEMA_FAMILY = "pow-recalibration-anchor"
RECALIBRATION_STAGE_PATTERNS = {stage: RECALIBRATION_PATTERNS for stage in STAGE_PATTERNS}
ANCHORS = {
    ANCHOR_ARCHIVED: {"foundation": lambda repo: manifest_mod.FOUNDATION_COMMIT,
                      "source": "manifest.FOUNDATION_COMMIT",
                      "stage_patterns": STAGE_PATTERNS, "forbidden_roots": ()},
    ANCHOR_RECALIBRATION: {"foundation": lambda repo: read_recalibration_anchor(repo),
                           "source": f"foundation_commit in {RECALIBRATION_ANCHOR_FILE}",
                           "stage_patterns": RECALIBRATION_STAGE_PATTERNS,
                           "forbidden_roots": (ARCHIVED_ARTIFACT_DIRS + tuple(LEGACY_DOCS_ROOTS)
                                               + FROZEN_VDF_DOCS_ROOTS)},
}


def anchor_for_record(record_path, *, repo_root=None) -> str:
    """ANCHOR_ARCHIVED for a record in an archived folder, else ANCHOR_RECALIBRATION."""
    record_path = map_legacy_artifact_path(os.fspath(record_path))
    if not os.path.isabs(record_path):  # repository-relative, as FROZEN.md cites records
        record_path = os.path.join(repo_root or _REPO_ROOT, record_path)
    archived = archived_root_of(record_path, repo_root=repo_root)
    return ANCHOR_ARCHIVED if archived is not None else ANCHOR_RECALIBRATION


def read_recalibration_anchor(repo=None):
    """``foundation_commit`` of the anchor file in ``repo``'s working tree; ``None`` = placeholder.

    Raises ValueError for a missing or malformed file: an unreadable anchor is never
    taken for an unset one.
    """
    path = pathlib.Path(repo or _REPO_ROOT) / RECALIBRATION_ANCHOR_FILE
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{RECALIBRATION_ANCHOR_FILE}: {exc}") from exc
    if (not isinstance(doc, dict) or doc.get("schema_family") != RECALIBRATION_ANCHOR_SCHEMA_FAMILY
            or doc.get("schema_version") != 1 or "foundation_commit" not in doc):
        raise ValueError(f"{RECALIBRATION_ANCHOR_FILE}: unexpected schema")
    value = doc["foundation_commit"]
    if value is not None and not (isinstance(value, str) and _HEX40_RE.match(value)):
        raise ValueError(f"{RECALIBRATION_ANCHOR_FILE}: foundation_commit must be null or "
                         "40 lowercase hex")
    return value


def read_recalibration_vdf_reference(repo=None):
    """``vdf_reference`` of the anchor file: the shared host VDF reference of the 2026-10
    recalibration (owner decision of 2026-10-06), or ``None`` while the file names none.

    Raises ValueError for a malformed file or block; an unreadable anchor is never taken
    for one that names no reference.
    """
    path = pathlib.Path(repo or _REPO_ROOT) / RECALIBRATION_ANCHOR_FILE
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{RECALIBRATION_ANCHOR_FILE}: {exc}") from exc
    if (not isinstance(doc, dict) or doc.get("schema_family") != RECALIBRATION_ANCHOR_SCHEMA_FAMILY
            or doc.get("schema_version") != 1):
        raise ValueError(f"{RECALIBRATION_ANCHOR_FILE}: unexpected schema")
    value = doc.get("vdf_reference")
    if value is None:
        return None
    if (not isinstance(value, dict) or set(value) != ANCHOR_VDF_REFERENCE_KEYS
            or not all(isinstance(value[k], str) and value[k] for k in value)
            or not _HEX64_RE.match(value["sha256"])):
        raise ValueError(f"{RECALIBRATION_ANCHOR_FILE}: vdf_reference must have exactly "
                         f"{sorted(ANCHOR_VDF_REFERENCE_KEYS)} with a 64-hex sha256")
    return value


def anchor_foundation(anchor, repo=None):
    """The anchor's foundation commit, read at call time; ``None`` while a placeholder."""
    return ANCHORS[anchor]["foundation"](repo)

# Merge commits admitted on the first-parent path; every other merge is rejected.
MERGE_ALLOWLIST_PATH = pathlib.Path(__file__).resolve().with_name("merge_allowlist.txt")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class Report:
    def __init__(self):
        self.checks = []

    def add(self, check_id, ok, details, *, code=None, soft=False):
        status = VALID if ok else (INCONCLUSIVE if soft else INVALID)
        self.checks.append({"id": check_id, "status": status, "details": details,
                            "reason_code": None if ok else (code or check_id)})
        return ok

    @property
    def status(self):
        statuses = {c["status"] for c in self.checks}
        if INVALID in statuses:
            return INVALID
        return INCONCLUSIVE if INCONCLUSIVE in statuses else VALID

    @property
    def reason_codes(self):
        return sorted({c["reason_code"] for c in self.checks if c["reason_code"]})


# -- policy ----------------------------------------------------------------------

def load_policy(path) -> dict:
    policy = manifest_mod.load_json(path)
    problems = validate_policy(policy)
    if problems:
        raise ValueError(f"policy file invalid: {problems}")
    return policy


def validate_policy(policy) -> list:
    if not isinstance(policy, dict):
        return ["policy is not an object"]
    problems = [f"missing key {k}" for k in sorted(POLICY_KEYS - set(policy))]
    problems += [f"unknown key {k}" for k in sorted(set(policy) - POLICY_KEYS - {"d1"})]
    if problems:
        return problems
    if policy["schema_family"] != POLICY_SCHEMA_FAMILY or policy["schema_version"] != 1:
        problems.append("unknown policy schema")
    if policy["environment_class"] not in manifest_mod.ENVIRONMENT_CLASSES:
        problems.append("unknown environment_class")
    if policy["head_stage"] not in STAGE_PATTERNS:
        problems.append("unknown head_stage")
    labels = policy["allowed_labels"]
    if not (isinstance(labels, list) and labels
            and set(labels) <= set(make_record.ALLOWED_LABELS)):
        problems.append("allowed_labels must be a non-empty subset of the plan's labels")
    if policy["freezable_label"] != make_record.LABEL_FREEZE_CANDIDATE:
        problems.append("freezable_label must be the freeze-candidate label")
    bounds = policy["bounds"]
    if not isinstance(bounds, dict) or set(bounds) != POLICY_BOUND_KEYS:
        problems.append(f"bounds must have exactly {sorted(POLICY_BOUND_KEYS)}")
    else:
        for key in ("half_median_ratio", "geometric_median_ratio"):
            pair = bounds[key]
            if not (isinstance(pair, list) and len(pair) == 2 and 0 < pair[0] <= pair[1]):
                problems.append(f"{key} must be [low, high]")
        for key in POLICY_BOUND_KEYS - {"half_median_ratio", "geometric_median_ratio"}:
            value = bounds[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
                problems.append(f"{key} must be a non-negative number")
    c_vdf = policy["c_vdf"]
    if not (isinstance(c_vdf, dict) and set(c_vdf) == {"policy", "scope"}
            and c_vdf["policy"] in run_vdf_cvdf.PROVENANCE_POLICIES
            and c_vdf["scope"] == run_vdf_cvdf.APPROVAL_SCOPES.get(policy["environment_class"])):
        problems.append("c_vdf must be {policy, scope} with the scope of the environment class")
    if policy["target_identity"] is not None and not isinstance(policy["target_identity"], dict):
        problems.append("target_identity must be an object or null")
    d1_block = policy.get("d1")
    c_vdf_d1 = isinstance(c_vdf, dict) and c_vdf.get("policy") == d1.C_VDF_POLICY
    if d1_block is None:
        if c_vdf_d1:
            problems.append(f"c_vdf policy {d1.C_VDF_POLICY} needs the d1 block")
        return problems
    if not c_vdf_d1:
        problems.append(f"a d1 policy takes the c_vdf policy {d1.C_VDF_POLICY}")
    if not isinstance(d1_block, dict) or set(d1_block) != D1_POLICY_KEYS:
        problems.append(f"d1 must have exactly {sorted(D1_POLICY_KEYS)}")
        return problems
    if d1_block["r_hash_estimator"] != d1.R_HASH_ESTIMATOR:
        problems.append(f"d1.r_hash_estimator must be {d1.R_HASH_ESTIMATOR}")
    size = d1_block["batch_size"]
    if isinstance(size, bool) or not isinstance(size, int) or size < 1:
        problems.append("d1.batch_size must be a positive integer")
    for key in D1_POLICY_KEYS - {"r_hash_estimator", "batch_size"}:
        value = d1_block[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0:
            problems.append(f"d1.{key} must be a positive number")
    return problems


# -- portable artifact references (section 16.4) ----------------------------------

def resolve_reference(reference, sha256, *, repo_root=None, results_root=None):
    """Return ``(reason_code_or_None, resolved_path_or_None, storage_class)``."""
    repo_root = pathlib.Path(repo_root or _REPO_ROOT).resolve()
    if not isinstance(reference, str) or not reference:
        return "PATH_NOT_PORTABLE", None, None
    if reference.startswith(manifest_mod.STORE_REF_PREFIX):
        return "ARTIFACT_OFFLINE", None, "archived"  # no store alias is configured here
    if reference.startswith(manifest_mod.RUN_REF_PREFIX):
        try:
            run_id, rel = manifest_mod.split_run_reference(reference)
            run_dir = manifest_mod.resolve_run_dir(run_id, results_root)
        except ValueError:
            return "PATH_NOT_PORTABLE", None, "run-local"
        if run_dir is None:
            return "ARTIFACT_OFFLINE", None, "run-local"
        path = run_dir / rel
        if not pathlib.Path(os.path.realpath(path)).is_relative_to(run_dir.resolve()):
            return "PATH_ESCAPES_REPOSITORY", None, "run-local"
        if not path.is_file():
            return "ARTIFACT_OFFLINE", None, "run-local"
    else:
        if ("\\" in reference or reference.startswith("/") or re.match(r"^[A-Za-z]:", reference)
                or "://" in reference):
            return "PATH_NOT_PORTABLE", None, "committed"
        if ".." in reference.split("/"):
            return "PATH_ESCAPES_REPOSITORY", None, "committed"
        # archived records cite the pre-migration docs roots; translate, never edit them
        path = repo_root / map_legacy_artifact_path(reference)
        if not pathlib.Path(os.path.realpath(path)).is_relative_to(repo_root):
            return "PATH_ESCAPES_REPOSITORY", None, "committed"
        if not path.is_file():
            return "ARTIFACT_MISSING", None, "committed"
    storage = "run-local" if reference.startswith(manifest_mod.RUN_REF_PREFIX) else "committed"
    if hashes.sha256_file(path) != sha256:
        return "HASH_MISMATCH", path, storage
    return None, path, storage


# -- HEAD and ancestry criterion (section 17.0) -------------------------------------

def _git(args, repo):
    return subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True,
                          timeout=60, check=False)


def load_merge_allowlist(path=None) -> frozenset:
    """Full merge hashes from the allowlist: ``<40 hex> <justification>`` per line, ``#`` comments."""
    allowed = set()
    with open(path or MERGE_ALLOWLIST_PATH, "r", encoding="utf-8") as fh:
        for number, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            sha, _, why = line.partition(" ")
            if not _HEX40_RE.match(sha) or not why.strip():
                raise ValueError(f"merge allowlist line {number}: expected '<40 hex> <justification>'")
            allowed.add(sha)
    return frozenset(allowed)


def check_head_ancestry(commit, stage, *, repo=None, foundation=None,
                        merge_allowlist=None, anchor=ANCHOR_ARCHIVED) -> list:
    """Problems with ``commit`` under the 17.0 criterion for ``stage``; empty when it holds.

    ``anchor`` selects the foundation and the per-stage manifests (ANCHORS); an
    explicit ``foundation`` overrides the anchor's commit but not its manifests.
    """
    repo = repo or _REPO_ROOT
    if not foundation:
        try:
            foundation = anchor_foundation(anchor, repo)
        except ValueError as exc:
            return [f"the {anchor} ancestry anchor is unreadable: {exc}"]
    if foundation is None:
        return [f"the {anchor} ancestry anchor is a placeholder: set "
                f"{ANCHORS[anchor]['source']} to the commit frozen before the recalibration"]
    if merge_allowlist is None:
        merge_allowlist = load_merge_allowlist()
    if not isinstance(commit, str) or not _HEX40_RE.match(commit):
        return ["git_commit is not 40 lowercase hex"]
    for name, value in (("foundation", foundation), ("git_commit", commit)):
        if _git(["cat-file", "-t", value], repo).stdout.strip() != "commit":
            return [f"{name} {value} does not resolve to a commit object"]
    if _git(["merge-base", "--is-ancestor", foundation, commit], repo).returncode != 0:
        return ["the foundation commit is not an ancestor of git_commit"]
    problems = []
    patterns = ANCHORS[anchor]["stage_patterns"][stage]
    forbidden = ANCHORS[anchor]["forbidden_roots"]
    log = _git(["log", "--first-parent", "--format=%H %P", f"{foundation}..{commit}"], repo)
    for line in log.stdout.splitlines():
        sha, *parents = line.split()
        if len(parents) != 1:
            if len(parents) > 1 and sha in merge_allowlist:
                continue
            problems.append(f"{sha} is a merge commit on the first-parent path")
            continue
        changed = _git(["diff-tree", "--no-commit-id", "--name-only", "-r", sha], repo)
        for path in changed.stdout.splitlines():
            if any(path == root or path.startswith(root + "/") for root in forbidden):
                problems.append(f"{sha} touches {path}, an archived record")
            elif not any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns):
                problems.append(f"{sha} touches {path}, outside the {stage} manifest")
    return problems


# -- FROZEN.md (section 16.5; the external join, hashed by nothing) -------------------

_FROZEN_HEADER = ("# Frozen calibration records\n\n"
                  "Append-only. One line per status change; a record file is never edited.\n\n"
                  "| " + " | ".join(FROZEN_COLUMNS) + " |\n"
                  "|" + "---|" * len(FROZEN_COLUMNS) + "\n")


def read_frozen(path) -> list:
    entries = []
    if not os.path.exists(path):
        return entries
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
            if len(cells) == len(FROZEN_COLUMNS) and cells[-1] in FROZEN_STATUSES:
                entries.append(dict(zip(FROZEN_COLUMNS, cells)))
    return entries


def frozen_entry(path, calibration_id):
    """The latest ``FROZEN.md`` entry of ``calibration_id`` or ``None``."""
    matching = [e for e in read_frozen(path) if e["calibration_id"] == calibration_id]
    return matching[-1] if matching else None


def append_frozen_line(path, entry) -> None:
    if tuple(entry) != FROZEN_COLUMNS or entry["status"] not in FROZEN_STATUSES:
        raise ValueError("FROZEN.md entry must carry exactly the columns of section 16.5")
    if any("|" in str(v) or "\n" in str(v) for v in entry.values()):
        raise ValueError("FROZEN.md cell values must not contain '|' or newlines")
    refuse_archive_write(path)  # the archived FROZEN.md is never appended to
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    new = not os.path.exists(path)
    with open(path, "a", encoding="utf-8") as fh:
        if new:
            fh.write(_FROZEN_HEADER)
        fh.write("| " + " | ".join(f"`{entry[c]}`" for c in FROZEN_COLUMNS) + " |\n")


def require_frozen(frozen_md, calibration_id, record_path):
    """``None`` when the record is listed ``frozen`` with a matching hash, else a reason code."""
    entry = frozen_entry(frozen_md, calibration_id)
    if entry is None or entry["status"] != "frozen":
        return "RECORD_NOT_FROZEN"
    if entry["record_sha256"] != hashes.sha256_file(record_path):
        return "FROZEN_HASH_MISMATCH"
    return None


def official_use_status(*, record_valid_for_target, frozen, target_pilot_operationally_valid,
                        gate_e_ready, execution_authorized) -> dict:
    """Section 16.3: a frozen target record is cryptographically valid long before it is
    authorized; every later condition is separate and none is implied by an earlier one."""
    cryptographically_valid = bool(record_valid_for_target and frozen)
    return {"cryptographically_valid": cryptographically_valid,
            "pilot_authorized": cryptographically_valid,
            "experiment_authorized": bool(cryptographically_valid
                                          and target_pilot_operationally_valid
                                          and gate_e_ready and execution_authorized)}


# -- the validator ----------------------------------------------------------------------

def _in_range(value, pair):
    return value is not None and pair[0] <= value <= pair[1]


def _stability(report, prefix, stats, bounds, *, soft, code=None):
    report.add(f"{prefix}-cv", stats.get("cv") is not None and stats["cv"] <= bounds["cv_max"],
               f"cv={stats.get('cv')} bound={bounds['cv_max']}", soft=soft, code=code)
    stability = stats.get("sample_order_stability") or {}
    ratio = stability.get("half_median_ratio")
    report.add(f"{prefix}-half-median-ratio", _in_range(ratio, bounds["half_median_ratio"]),
               f"ratio={ratio} bound={bounds['half_median_ratio']}", soft=soft, code=code)


def _counts_ok(stats, bounds):
    return (stats.get("n_warmup") == bounds["n_warmup"]
            and stats.get("n_measured") == bounds["n_measured"]
            and stats.get("invalid_sample_count") is not None
            and stats["invalid_sample_count"] <= bounds["invalid_sample_count_max"]
            and stats.get("censored_count") == 0)


def _d1_reference_check(content, payload, anchor_reference, d1_policy, bounds, repo_root):
    """Problems with a D1 record's c_vdf: the provenance's reference must be the committed
    file that the recalibration anchor names, and its raw CSV must still give the value."""
    if not anchor_reference:
        return ["the recalibration anchor names no VDF reference"]
    if content.get("policy") != d1.C_VDF_POLICY:
        return [f"the provenance policy is {content.get('policy')!r}, not {d1.C_VDF_POLICY}"]
    if (anchor_reference["path"] != content.get("source_path")
            or anchor_reference["sha256"] != content.get("source_sha256")):
        return [f"the provenance cites {content.get('source_path')} "
                f"({content.get('source_sha256')}), the anchor {anchor_reference['path']} "
                f"({anchor_reference['sha256']})"]
    code, path, storage = resolve_reference(content["source_path"], content["source_sha256"],
                                            repo_root=repo_root)
    if code is not None or storage != "committed":
        return [f"the reference {content['source_path']}: {code or storage}"]
    try:
        reference = d1.load_reference(path)
        again = d1.recompute_reference(reference, path)
    except ValueError as exc:
        return [str(exc)]
    problems = []
    if reference["reference_id"] != anchor_reference["reference_id"]:
        problems.append(f"reference_id {reference['reference_id']} is not the anchor's")
    if reference["base_t"] != DEFAULT_INITIAL_BASE_T:
        problems.append(f"base_t {reference['base_t']} is not {DEFAULT_INITIAL_BASE_T}")
    try:
        same = (again["c_vdf_s_per_squaring"] == reference["c_vdf_s_per_squaring"]
                and Fraction(again["c_vdf_s_per_squaring"])
                == Fraction(content["recomputed_value"])
                == Fraction(payload["c_vdf_s_per_squaring"]))
    except (KeyError, ValueError, TypeError, ZeroDivisionError):
        same = False
    if not same:
        problems.append(f"the raw CSV gives c_vdf {again['c_vdf_s_per_squaring']}, not the "
                        "reference's, the provenance's and the payload's single value")
    if again["n"] < bounds["n_measured"]:
        problems.append(f"the reference has {again['n']} samples (< {bounds['n_measured']})")
    if again["ci95_half_width_rel"] > d1_policy["ci95_half_width_rel_max"]:
        problems.append(f"the reference's 95 % half-width {again['ci95_half_width_rel']:.6f} "
                        f"exceeds {d1_policy['ci95_half_width_rel_max']}")
    return problems


def _in_node():
    calibration = str(_REPO_ROOT / "experiments" / "seed" / "calibration")
    if calibration not in sys.path:
        sys.path.insert(0, calibration)
    import in_node
    return in_node


# owner decision D: the role of each in-node record of a Hashcash record, with its tool and the
# sidecar block that names the run
IN_NODE_ROLES = (("r_hash", "r_hash_run"), ("d1", "d1_run"),
                 ("reproducibility", "reproducibility_run"))


def in_node_provenance_problems(record_path, sidecar, *, repo_root=None, required=True):
    """Owner decision D: why the record's runs' in-node records (the sidecar's
    ``in_node_records``) and its D1 VDF reference's do not back it (empty when they do). Each
    run the sidecar names needs its block; each block's file (beside the record, else its
    source path) must have the block's sha256 and pass in_node.provenance_problems for that
    run's tool, run id and cpus."""
    in_node = _in_node()
    base = pathlib.Path(record_path).resolve().parent
    blocks = sidecar.get("in_node_records")
    if not isinstance(blocks, dict):
        return ["the sidecar has no in_node_records"] if required else []
    problems = []
    for role, key in IN_NODE_ROLES:
        run = sidecar.get(key)
        if not isinstance(run, dict):
            continue
        block = blocks.get(role)
        if block is None:
            if required:
                problems.append(f"the {role} run {run.get('run_id')} has no in-node record")
            continue
        problems += [f"{role}: {p}" for p in in_node.block_problems(
            block, base, tool=make_record.IN_NODE_TOOLS[role], run_id=run.get("run_id"))]
    extra = sorted(set(blocks) - {role for role, _key in IN_NODE_ROLES})
    if extra:
        problems.append(f"in_node_records names unknown roles {extra}")
    reference = sidecar.get("d1_vdf_reference")
    if isinstance(reference, dict) and reference.get("path"):
        code, path, _storage = resolve_reference(reference["path"], reference.get("sha256"),
                                                 repo_root=repo_root)
        if code is not None:
            problems.append(f"the D1 VDF reference {reference['path']}: {code}")
        else:
            problems += [f"the D1 VDF reference: {p}" for p in
                         in_node.reference_in_node_problems(path, required=required)]
    return problems


def _d1_validation_check(sidecar, measurement, payload, d1_policy, results_root):
    """Problems with a D1 record's solve-time validation (its D1 stage run)."""
    block = sidecar.get("d1_run") if isinstance(sidecar.get("d1_run"), dict) else {}
    summary = sidecar.get("d1_validation") if isinstance(sidecar.get("d1_validation"),
                                                          dict) else {}
    d1_measured = measurement.get("d1") if isinstance(measurement.get("d1"), dict) else {}
    if not block or not summary:
        return ["the sidecar holds no D1 stage run"]
    if d1_measured.get("run_id") != block.get("run_id"):
        return ["measurement.d1.run_id is not the sidecar's D1 run"]
    try:
        run_dir = manifest_mod.resolve_run_dir(block.get("run_id"), results_root)
    except ValueError as exc:
        return [str(exc)]
    if run_dir is None:
        return [f"the D1 run {block.get('run_id')} is offline (ARTIFACT_OFFLINE)"]
    problems = [f"{name} no longer has its cited sha256"
                for name, sha in (block.get("artifacts") or {}).items()
                if not (run_dir / name).is_file() or hashes.sha256_file(run_dir / name) != sha]
    if problems:
        return problems
    if manifest_mod.load_json(run_dir / "d1_validation_summary.json") != summary:
        return ["the sidecar's d1_validation is not the run's summary"]
    rows = run_d1_stage.read_solves(run_dir / "d1_validation_solves.csv")
    again = run_d1_stage.validation_summary(rows, target_s=summary["target_s"],
                                            intended=summary["intended_expected_hashes"])
    if any(summary.get(k) != v for k, v in again.items()):
        problems.append("the summary is not that of its solves")
    work = HashcashBackend(role="server")
    try:
        mapped = work.work_params(summary["W"], work.validate_calibration(payload))
    except (CalibrationError, ValueError) as exc:
        return problems + [f"the record's payload does not map: {exc}"]
    if summary.get("payload") != payload:
        problems.append("the validation ran another payload than the record's")
    if summary["intended_expected_hashes"] != mapped.intended_expected_hashes:
        problems.append("the validation's H is not the record's mapping")
    if summary.get("batch_size") != d1_policy["batch_size"]:
        problems.append(f"the validation ran batch size {summary.get('batch_size')}")
    if summary.get("verify_failures") != 0:
        problems.append(f"{summary.get('verify_failures')} solutions failed verification")
    if abs(summary["deviation"]) > d1_policy["validation_deviation_max"]:
        problems.append(f"deviation {summary['deviation']:+.4%} exceeds "
                        f"{d1_policy['validation_deviation_max']}")
    if summary["ci95_half_width_rel_target"] > d1_policy["validation_half_width_rel_max"]:
        problems.append(f"95 % half-width {summary['ci95_half_width_rel_target']:.4%} exceeds "
                        f"{d1_policy['validation_half_width_rel_max']}")
    return problems


def validate(record_path, *, stage, policy, environment_path, repo_root=None,
             results_root=None, frozen_md=None, foundation=None,
             anchor_vdf_reference=_FROM_ANCHOR_FILE) -> dict:
    """``anchor_vdf_reference`` overrides the anchor file's ``vdf_reference`` (tests only, as
    ``foundation`` overrides its commit)."""
    report = Report()
    record_path = pathlib.Path(record_path)
    bounds = policy["bounds"]
    d1_policy = policy.get("d1")
    try:
        raw = manifest_mod.load_json(record_path)
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read the record: {exc}")
    if not isinstance(raw, dict):
        raise ValueError("the record is not a JSON object")

    # loader (C1-1, C1-2, C1-4, C1-9) -------------------------------------------------
    digest_hex = None
    if raw.get("experimental") is False:
        report.add("loader", False, "experimental=false marks a synthetic fixture",
                   code="SYNTHETIC_RECORD")
    try:
        loaded = load_calibration(str(record_path), backend=HashcashBackend(role="server"))
        digest_hex = loaded.digest.hex()
        report.add("loader", True, "load_calibration accepted the record")
    except CalibrationError as exc:
        report.add("loader", False, str(exc), code="LOADER_REJECTED")
    measurement = raw.get("measurement") if isinstance(raw.get("measurement"), dict) else {}
    payload = raw.get("backend_payload") if isinstance(raw.get("backend_payload"), dict) else {}
    report.add("payload-keys", set(payload) == PAYLOAD_KEYS,
               f"backend_payload keys: {sorted(payload)}", code="PAYLOAD_KEYS")
    without = {k: v for k, v in raw.items() if k != "integrity_sha256"}
    report.add("canonical-integrity",
               hashlib.sha256(canonical_json(without)).hexdigest() == raw.get("integrity_sha256"),
               "canonical_json re-serialization reproduces integrity_sha256",
               code="INTEGRITY_MISMATCH")

    # label, lifecycle and environment class (16.3, B-D9, C1-6, C1-7a) ------------------
    label, run_type = raw.get("label"), measurement.get("run_type")
    report.add("label-allowed", label in policy["allowed_labels"], f"label={label!r}",
               code="LABEL_NOT_ALLOWED")
    env_class = measurement.get("environment_class")
    class_code = ("ENVIRONMENT_CLASS_NOT_TARGET" if policy["environment_class"] == "target"
                  else "ENVIRONMENT_CLASS_MISMATCH")
    report.add("environment-class", env_class == policy["environment_class"],
               f"record={env_class!r} policy={policy['environment_class']!r}", code=class_code)
    report.add("experimental-real-samples",
               raw.get("experimental") is True and raw.get("raw_samples_path") is not None
               and raw.get("raw_samples_sha256") is not None,
               "experimental=true with non-null raw-sample provenance (real samples; "
               "says nothing about official status)", code="SYNTHETIC_RECORD")
    if policy["environment_class"] == "target":
        identity = policy["target_identity"]
        hardware = raw.get("hardware") if isinstance(raw.get("hardware"), dict) else {}
        if identity is None:
            report.add("target-identity", False, "no approved target specification exists",
                       code="TARGET_IDENTITY_UNDEFINED")
        else:
            differing = sorted(k for k, v in identity.items() if hardware.get(k) != v)
            report.add("target-identity", not differing, f"differing fields: {differing}",
                       code="TARGET_IDENTITY_MISMATCH")

    # raw samples and sidecar (B-D1, C1-3) -----------------------------------------------
    code, raw_path, storage = resolve_reference(
        raw.get("raw_samples_path"), raw.get("raw_samples_sha256"),
        repo_root=repo_root, results_root=results_root)
    report.add("raw-samples-reference", code is None,
               f"{raw.get('raw_samples_path')!r} storage={storage}", code=code)
    report.add("raw-samples-storage-class",
               storage == measurement.get("raw_samples_storage")
               and not (policy["environment_class"] == "target" and storage == "run-local"),
               f"declared={measurement.get('raw_samples_storage')!r} resolved={storage!r}",
               code="STORAGE_CLASS_MISMATCH")
    sidecar_path = record_path.with_name(f"{raw.get('calibration_id')}_calibration_manifest.json")
    sidecar = {}
    if sidecar_path.is_file():
        sidecar = manifest_mod.load_json(sidecar_path)
        report.add("sidecar-hash", hashes.sha256_file(sidecar_path)
                   == measurement.get("calibration_manifest_sha256"),
                   "measurement.calibration_manifest_sha256 equals the sidecar hash",
                   code="HASH_MISMATCH")
        record_sha = hashes.sha256_file(record_path)
        sidecar_text = json.dumps(sidecar)
        report.add("sidecar-no-record-hash", record_sha not in sidecar_text
                   and not any("record" in k and "sha256" in k for k in sidecar),
                   "the sidecar holds no record file hash (16.5)", code="HASH_GRAPH_CYCLE")
    else:
        report.add("sidecar-hash", False, f"{sidecar_path.name} is missing",
                   code="ARTIFACT_MISSING")
    estimate = sidecar.get("estimate") if isinstance(sidecar.get("estimate"), dict) else {}
    stats = measurement.get("r_hash_stats") if isinstance(
        measurement.get("r_hash_stats"), dict) else {}
    report.add("r-hash-stats-equal-estimate",
               set(stats) == set(make_record.R_HASH_STATS_KEYS)
               and all(stats[k] == estimate.get(k) for k in stats),
               "every r_hash_stats value equals the sidecar estimate", code="STATS_MISMATCH")
    median = estimate.get("median")
    rows = samples_mod.read_samples(raw_path) if raw_path is not None and code is None else None
    if d1_policy is None:
        report.add("r-hash-equals-median",
                   median is not None and "r_hash_per_s" in payload
                   and Fraction(payload["r_hash_per_s"]) == Fraction(repr(median)),
                   "backend_payload.r_hash_per_s is the estimate's median",
                   code="STATS_MISMATCH")
    else:  # owner decision D1: attempts / mean wall time, recomputed from the raw samples
        d1_estimate = estimate.get("d1") if isinstance(estimate.get("d1"), dict) else {}
        try:
            recomputed_d1 = None if rows is None else d1.r_hash_statistics(
                [r for r in rows if r["phase"] == "measured"
                 and r["validity"] == samples_mod.VALID])
        except ValueError:
            recomputed_d1 = {}
        try:
            same = (estimate.get("r_hash_estimator") == d1_policy["r_hash_estimator"]
                    and d1_estimate.get("r_hash_per_s") == estimate.get("r_hash_per_s")
                    and Fraction(payload["r_hash_per_s"]) == Fraction(estimate["r_hash_per_s"])
                    and recomputed_d1 is not None and recomputed_d1 == d1_estimate)
        except (KeyError, ValueError, TypeError, ZeroDivisionError):
            same = False
        report.add("r-hash-equals-estimate", same,
                   "backend_payload.r_hash_per_s is the D1 estimate attempts / mean(wall_s), "
                   "recomputed from the raw samples", code="STATS_MISMATCH")
        half = d1_estimate.get("ci95_half_width_rel")
        report.add("d1-r-hash-ci", isinstance(half, float)
                   and half <= d1_policy["ci95_half_width_rel_max"],
                   f"95 % half-width {half} bound {d1_policy['ci95_half_width_rel_max']}",
                   code="D1_R_HASH_CI")
    if rows is not None:
        recomputed = estimate_mod.summarize_samples(
            rows, bootstrap_seed=estimate.get("bootstrap_seed", 0))
        same = all(recomputed.get(k) == estimate.get(k) for k in
                   ("n_warmup", "n_measured", "invalid_sample_count", "median", "mean", "cv"))
        report.add("estimate-recomputed", same,
                   "statistics recomputed from the raw samples equal estimate.json",
                   code="STATS_MISMATCH")

    # c_vdf provenance wrapper (16.2, B-D8, C1-7) ------------------------------------------
    wrapper = measurement.get("vdf_reference")
    content = {}
    if not isinstance(wrapper, dict) or set(wrapper) != WRAPPER_KEYS:
        report.add("vdf-reference-wrapper", False, "vdf_reference must have exactly "
                   f"{sorted(WRAPPER_KEYS)}", code="VDF_REFERENCE_WRAPPER")
    else:
        content = wrapper["content"] if isinstance(wrapper["content"], dict) else {}
        p_code, p_path, _ = resolve_reference(
            wrapper["provenance_file_path"], wrapper["provenance_file_sha256"],
            repo_root=repo_root, results_root=results_root)
        report.add("vdf-reference-file", p_code is None,
                   f"{wrapper['provenance_file_path']!r}", code=p_code)
        if p_path is not None and p_code is None:
            report.add("vdf-reference-content",
                       canonical_json(content) == canonical_json(manifest_mod.load_json(p_path)),
                       "content equals the provenance file under canonical JSON",
                       code="VDF_REFERENCE_CONTENT")
        problems = run_vdf_cvdf.validate_provenance(content)
        report.add("vdf-provenance-schema", not problems, "; ".join(problems) or "valid",
                   code="PROVENANCE_INVALID")
        approval = content.get("approval") if isinstance(content.get("approval"), dict) else {}
        report.add("vdf-approval-scope", approval.get("scope") == policy["c_vdf"]["scope"],
                   f"scope={approval.get('scope')!r}", code="APPROVAL_SCOPE_MISMATCH")
        report.add("vdf-policy", content.get("policy") == policy["c_vdf"]["policy"]
                   and content.get("source_kind") == "calibration-run"
                   and content.get("source_run_type") == "calibration",
                   f"policy={content.get('policy')!r} source_kind={content.get('source_kind')!r}",
                   code="C_VDF_POLICY")
        try:
            agree = Fraction(payload["c_vdf_s_per_squaring"]) == Fraction(
                content["recomputed_value"])
        except (KeyError, ValueError, TypeError, ZeroDivisionError):
            agree = False
        report.add("c-vdf-equals-provenance", agree,
                   "backend_payload.c_vdf_s_per_squaring == content.recomputed_value",
                   code="C_VDF_DISAGREEMENT")
        index = sidecar.get("vdf_provenance_index")
        report.add("vdf-provenance-index", index == {
            "provenance_file_path": wrapper["provenance_file_path"],
            "provenance_file_sha256": wrapper["provenance_file_sha256"]},
            "the sidecar index equals the wrapper fields", code="VDF_REFERENCE_WRAPPER")
    report.add("payload-no-vdf-reference", "vdf_reference" not in payload,
               "backend_payload never carries vdf_reference", code="PAYLOAD_KEYS")
    if d1_policy is not None:
        try:
            anchor_reference = (read_recalibration_vdf_reference(repo_root)
                                if anchor_vdf_reference is _FROM_ANCHOR_FILE
                                else anchor_vdf_reference)
            problems = _d1_reference_check(content, payload, anchor_reference, d1_policy,
                                           bounds, repo_root)
        except ValueError as exc:
            problems = [str(exc)]
        report.add("d1-vdf-reference", not problems, "; ".join(problems) or
                   "c_vdf is the anchor's shared host reference, recomputed from its raw CSV",
                   code="D1_VDF_REFERENCE")
        try:
            problems = _d1_validation_check(sidecar, measurement, payload, d1_policy,
                                            results_root)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problems = [f"{type(exc).__name__}: {exc}"]
        report.add("d1-validation", not problems, "; ".join(problems) or
                   "the solve-time validation meets the policy's bounds", code="D1_VALIDATION")

    # owner decision D (IN_NODE_PROVENANCE) -------------------------------------------------
    if policy["environment_class"] == "target" or isinstance(sidecar.get("in_node_records"),
                                                              dict):
        try:
            problems = in_node_provenance_problems(
                record_path, sidecar, repo_root=repo_root,
                required=policy["environment_class"] == "target")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problems = [f"{type(exc).__name__}: {exc}"]
        report.add("in-node-provenance", not problems, "; ".join(problems) or
                   "every run's in-node record passes every refusal of in_node and is the run's",
                   code="IN_NODE_PROVENANCE")

    # HEAD criterion (B-D10, C1-5) ----------------------------------------------------------
    anchor = anchor_for_record(record_path, repo_root=repo_root)
    problems = check_head_ancestry(raw.get("git_commit"), policy["head_stage"],
                                   repo=repo_root, foundation=foundation, anchor=anchor)
    report.add("head-ancestry", not problems, "; ".join(problems) or
               f"{raw.get('git_commit')} satisfies 17.0 for {policy['head_stage']} "
               f"(anchor {anchor})", code="HEAD_CRITERION")
    if policy["environment_class"] == "target":
        report.add("clean-tree", measurement.get("dirty_tree") is False,
                   "a dirty tree is forbidden for official work", code="DIRTY_TREE")

    # environment of the calibration run (B-D7, C1-6) -----------------------------------------
    environment_path = pathlib.Path(environment_path)
    probe = {}
    try:
        environment = manifest_mod.load_json(environment_path)
        probe = manifest_mod.load_json(environment_path.with_name("probe_manifest.json"))
    except (OSError, ValueError) as exc:
        environment = None
        report.add("environment-manifest", False, f"cannot read: {exc}", code="ARTIFACT_MISSING")
    if environment is not None:
        report.add("hardware-equals-environment", raw.get("hardware") == environment,
                   "the record's hardware block equals the run's environment manifest",
                   code="ENVIRONMENT_MISMATCH")
        affinity = raw.get("cpu_affinity") if isinstance(raw.get("cpu_affinity"), dict) else {}
        try:
            wanted = sorted(manifest_mod.parse_cpuset(probe.get("cpuset")))
        except ValueError:
            wanted = None
        report.add("affinity-verified",
                   wanted is not None and affinity.get("cpuset") == probe.get("cpuset")
                   and probe.get("affinity_before") == wanted
                   and probe.get("affinity_after") == wanted
                   and probe.get("run_id") == measurement.get("r_hash_run_id"),
                   f"cpuset={probe.get('cpuset')!r} before={probe.get('affinity_before')} "
                   f"after={probe.get('affinity_after')} (process-level; no per-worker claim)",
                   code="AFFINITY_NOT_VERIFIED")
    if d1_policy is not None:
        report.add("d1-batch-size", probe.get("batch_size") == d1_policy["batch_size"],
                   f"r_hash run batch size {probe.get('batch_size')}, policy "
                   f"{d1_policy['batch_size']}", code="D1_BATCH_SIZE")

    if stage == "b":
        report.add("B-D1-counts", _counts_ok(estimate, bounds),
                   f"n_warmup={estimate.get('n_warmup')} n_measured={estimate.get('n_measured')} "
                   f"invalid={estimate.get('invalid_sample_count')}", code="SAMPLE_COUNTS")
        _stability(report, "B-D2-D3-r-hash", estimate, bounds, soft=True)
        ratio = estimate.get("cpu_wall_ratio_median")
        report.add("B-D4-cpu-wall-ratio",
                   ratio is not None and ratio >= bounds["cpu_wall_ratio_median_min"],
                   f"median cpu_wall_ratio={ratio}", soft=True)
        check = estimate.get("geometric_check") or {}
        points = check.get("points") or []
        geometric_ok = bool(points) and all(
            p.get("n", 0) >= bounds["geometric_n_per_point_min"]
            and _in_range(p.get("median_ratio"), bounds["geometric_median_ratio"])
            for p in points)
        report.add("B-D5-geometric-check", geometric_ok,
                   "; ".join(f"H={p.get('expected_hashes')} n={p.get('n')} "
                             f"ratio={p.get('median_ratio'):.4f}" for p in points) or "no points",
                   soft=True)
        rep = sidecar.get("reproducibility_run")
        if d1_policy is not None:  # D1: the two D1 estimates
            first = estimate.get("r_hash_per_s")
            second = rep.get("r_hash_per_s") if isinstance(rep, dict) else None
            if second is not None and first is not None and \
                    rep.get("r_hash_estimator") == d1.R_HASH_ESTIMATOR:
                a, b = float(first), float(second)
                diff = abs(a - b) / ((a + b) / 2)
                report.add("B-D6-reproducibility",
                           diff <= bounds["reproducibility_rel_diff_max"]
                           and rep.get("n_measured") == bounds["n_measured"],
                           f"relative difference of the two D1 estimates = {diff:.6f}",
                           soft=True)
            else:
                report.add("B-D6-reproducibility", False,
                           "no D1 reproducibility iteration recorded", soft=True)
        elif isinstance(rep, dict) and rep.get("median") and median:
            diff = abs(rep["median"] - median) / ((rep["median"] + median) / 2)
            report.add("B-D6-reproducibility",
                       diff <= bounds["reproducibility_rel_diff_max"]
                       and rep.get("n_measured") == bounds["n_measured"],
                       f"relative difference of the two medians = {diff:.6f}", soft=True)
        else:
            report.add("B-D6-reproducibility", False, "no reproducibility iteration recorded",
                       soft=True)
        if d1_policy is None:  # under D1, d1-vdf-reference checks the reference instead
            vdf_estimate = sidecar.get("vdf_estimate") if isinstance(
                sidecar.get("vdf_estimate"), dict) else {}
            report.add("B-D8-vdf-counts", _counts_ok(vdf_estimate, bounds),
                       f"n_warmup={vdf_estimate.get('n_warmup')} "
                       f"n_measured={vdf_estimate.get('n_measured')}", code="VDF_SAMPLE_COUNTS")
            _stability(report, "B-D8-vdf", vdf_estimate, bounds, soft=False,
                       code="VDF_STABILITY")

    if stage == "c1":
        dry = label == make_record.LABEL_DRY_RUN or run_type == "dryrun"
        report.add("C1-7a-label", label == policy["freezable_label"] and run_type == "calibration",
                   f"label={label!r} run_type={run_type!r}",
                   code="DRYRUN_RECORD" if dry else "LABEL_NOT_FREEZABLE")
        if frozen_md is not None:
            # new runs keep their own FROZEN.md; an id listed in the archived one is reused too
            unused = all(frozen_entry(md, raw.get("calibration_id")) is None
                         for md in (frozen_md, _REPO_ROOT / HASHCASH_ARCHIVE_FROZEN_MD))
            report.add("C1-7a-id-unused", unused,
                       "the calibration_id is unused in FROZEN.md and in the archived FROZEN.md",
                       code="CALIBRATION_ID_REUSED")

    status = report.status
    return {
        "schema_family": "pow-calibration-validation", "schema_version": 1,
        "stage": stage, "policy_name": policy["policy_name"],
        "calibration_id": raw.get("calibration_id"), "status": status,
        "verdict": VERDICTS[stage][status], "reason_codes": report.reason_codes,
        "checks": report.checks, "calibration_digest_hex": digest_hex,
        "record_sha256": hashes.sha256_file(record_path),
        "sidecar_sha256": hashes.sha256_file(sidecar_path) if sidecar_path.is_file() else None,
        "raw_samples_availability": AVAILABILITY.get(storage, "unavailable")
        if code is None else "unavailable",
        "validated_utc": manifest_mod.utc_now(),
        "validator_git_head_full": manifest_mod.git_head_full(repo_root),
    }


def candidate_entry(result, record_path, *, repo_root=None) -> dict:
    root = pathlib.Path(repo_root or _REPO_ROOT).resolve()
    record = pathlib.Path(os.path.realpath(record_path))
    sidecar = record.with_name(f"{result['calibration_id']}_calibration_manifest.json")

    def rel(path):
        return path.relative_to(root).as_posix() if path.is_relative_to(root) else path.name

    return dict(zip(FROZEN_COLUMNS, (
        result["calibration_id"], rel(record), result["record_sha256"],
        result["calibration_digest_hex"], rel(sidecar), result["sidecar_sha256"],
        result["raw_samples_availability"], result["validator_git_head_full"],
        result["validated_utc"], "candidate")))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Validate a calibration record (Gate B / C1).")
    parser.add_argument("record")
    parser.add_argument("--stage", required=True, choices=("b", "c1"))
    parser.add_argument("--environment", required=True)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--report", default=None, help="validation_report.json (never overwritten)")
    parser.add_argument("--frozen-md", default=None)
    parser.add_argument("--results-root", default=None,
                        help="where run:// references resolve (default: the repository's "
                             "experiments/results/pow-hashcash)")
    parser.add_argument("--append-candidate", action="store_true", default=False,
                        help="on a passing C1, append the candidate line to --frozen-md")
    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.policy)
        if args.append_candidate and (args.stage != "c1" or args.frozen_md is None):
            raise ValueError("--append-candidate needs --stage c1 and --frozen-md")
        result = validate(args.record, stage=args.stage, policy=policy,
                          environment_path=args.environment, frozen_md=args.frozen_md,
                          results_root=args.results_root)
        if args.report is not None:
            refuse_archive_write(args.report)
            manifest_mod.write_json_exclusive(args.report, result)
        if args.append_candidate and result["status"] == VALID:
            append_frozen_line(args.frozen_md, candidate_entry(result, args.record))
    except (OSError, ValueError, KeyError) as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"{result['verdict']} reason_codes={result['reason_codes']} "
          f"record_sha256={result['record_sha256']} digest={result['calibration_digest_hex']}")
    return EXIT_CODES[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
