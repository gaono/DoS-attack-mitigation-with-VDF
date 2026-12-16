#!/usr/bin/env python3
"""Single-run validator for split-protocol experiments.

Reads the manifest, parameter file, client JSONL, and server_metrics.csv
from a run directory and classifies the run as RUN_VALID or RUN_VOID with
a stable reason code.

Usage:
    python3 scripts/split/validate_split_run.py <run_dir> [--expect-<field> <value> ...]

Structured output is written to stdout as JSON. Human-readable output
goes to stderr.
"""
import collections
import csv
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys

def _find_repo_root(start):
    """Walk up from ``start`` to the directory that holds both ``src/`` and ``.git``."""
    here = os.path.abspath(start)
    while True:
        if os.path.isdir(os.path.join(here, "src")) and os.path.exists(os.path.join(here, ".git")):
            return here
        parent = os.path.dirname(here)
        if parent == here:
            raise RuntimeError(f"repository root (src/ and .git) not found above {start}")
        here = parent


sys.path.insert(0, _find_repo_root(__file__))
from scripts.lib import results_layout
from scripts.split.manifest import (
    CONFIGURATION_ID_FIELDS,
    REQUIRED_MANIFEST_FIELDS,
    SCHEMA_VERSION,
    compute_configuration_id,
    fingerprint_params,
    validate_manifest_schema,
)


SUPPORTED_SCHEMA_VERSIONS = {1, 2}
SUPPORTED_GROWTH_MODELS = {"constant", "linear", "exponential", "step", "logarithmic", "logistic"}
SUPPORTED_SELECTOR_MODES = {"stateful", "stateless"}
SUPPORTED_PROTOCOL_MODES = {"inline", "split"}
SUPPORTED_EXPERIMENT_TYPES = {"accumulation", "saturation"}
SUPPORTED_RECORD_LISTS_MODES = {"off", "full", "bounded"}
RESEARCH_RECORD_LISTS_MODE = "off"

# Default artifact names inside a run directory. The runner records the exact
# absolute paths it passed to the server in manifest["artifact_paths"]; the
# validator resolves those against the run directory (one documented base)
# and refuses to read a different file than the server wrote.
DEFAULT_ARTIFACT_NAMES = {
    "server_metrics_csv": "server_metrics.csv",
    "stream_start_csv": "connections_start.csv",
    "stream_end_csv": "connections_end_sorted.csv",
    "docker_stats_csv": "docker-stats.csv",
    "legit_client_jsonl": "legit_client.jsonl",
    "attacker_client_jsonl": "attacker_client.jsonl",
}
RUN_STATUS_NAME = "run_status.json"
SERVER_LOG_RELPATH = os.path.join("server_logs", "dos_detection.log")

# Server-side handle_digest correlation events (plan §29.3/§29.4, Gate B 6),
# as written by detection_server.py's AttackLogger at INFO.
_DIGEST_RE = re.compile(r"^[0-9a-f]{16}$")
_SERVER_DIGEST_EVENT_RE = re.compile(
    r" - INFO - Phase (?P<phase>[AB]) (?P<event>issued|verdict|reject): "
    r"handle_digest=(?P<digest>\S+)")


def _reject_json_constant(name):
    raise ValueError(f"non-finite JSON constant {name}")


# Run-local VDF verdict evidence (F-03): schema vdf-verdict v1 rows.
VERDICT_EVIDENCE_SCHEMA = ("vdf-verdict", 1)
VERDICT_PARTIAL_SUFFIX = ".partial"
_NONE = type(None)
_VERDICT_ROW_TYPES = {
    "schema_family": str, "schema_version": int, "run_id": str, "selector_mode": str,
    "connection_id": int, "handle_digest": (str, _NONE), "result": str,
    "verification": str, "failure_category": (str, _NONE), "reason": str,
    "T": (int, _NONE), "params_sha256": str, "modulus_bits": int, "ts": (int, float),
    "ts_utc": str, "verify_duration_ms": (int, float, _NONE), "escalation": (int, _NONE),
    "ip": str,
}
_VERDICT_CATEGORIES = {None, "pre_verification", "verification", "post_verification"}
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _verdict_row_problem(row):
    """Why a verdict row is malformed, or None."""
    if not isinstance(row, dict):
        return "row is not an object"
    missing = sorted(set(_VERDICT_ROW_TYPES) - set(row))
    if missing:
        return f"missing fields {missing}"
    for key, types in _VERDICT_ROW_TYPES.items():
        value = row[key]
        if isinstance(value, bool) or not isinstance(value, types):
            return f"{key} has type {type(value).__name__}"
    if (row["schema_family"], row["schema_version"]) != VERDICT_EVIDENCE_SCHEMA:
        return f"schema {row['schema_family']!r} v{row['schema_version']}"
    if row["result"] not in ("valid", "invalid") \
            or row["verification"] not in ("passed", "failed", "not_run") \
            or row["failure_category"] not in _VERDICT_CATEGORIES:
        return "result, verification or failure_category out of vocabulary"
    valid = row["result"] == "valid"
    if valid != (row["verification"] == "passed" and row["failure_category"] is None):
        return "result does not agree with verification and failure_category"
    expected_category = {"not_run": "pre_verification", "failed": "verification"}.get(
        row["verification"])
    if expected_category and row["failure_category"] != expected_category:
        return "failure_category does not agree with verification"
    if row["handle_digest"] is not None and not _DIGEST_RE.match(row["handle_digest"]):
        return "handle_digest malformed"
    if row["connection_id"] < 0 or (row["T"] is not None and row["T"] < 1) \
            or row["modulus_bits"] < 1 or not row["reason"] \
            or not _HEX64_RE.match(row["params_sha256"]):
        return "connection_id, T, modulus_bits, reason or params_sha256 out of range"
    try:
        stamp = datetime.datetime.strptime(row["ts_utc"], "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return "ts_utc malformed"
    if abs(stamp.replace(tzinfo=datetime.timezone.utc).timestamp() - row["ts"]) > 1.0:
        return "ts_utc does not match ts"
    return None


def check_verdict_evidence(run_dir, manifest, expectations, final_metrics=None,
                           rows_out=None):
    """Step 17c (F-03): the run's own VDF verdict evidence.

    Applies when the manifest declares run-local verdicts (every runner VDF run since
    F-03) or the launch expectations require them. The server writes one row per Phase B
    attempt, so the rows must reconcile with its final Phase B counters
    (``final_metrics``, the last server_metrics.csv row). Returns (void, detail); a run
    with neither declaration nor expectation is not checked and gets no detail, so older
    runs validate as before. When the check passes, the parsed rows are appended to
    ``rows_out`` (if given), so later checks use exactly the rows validated here."""
    declared = manifest.get("verdict_evidence")
    if declared is None and expectations.get("verdict_evidence") is not True:
        return None, None
    if declared is None:
        return _void("VERDICTS_DECLARATION_MISSING",
                     "the launch requires run-local verdict evidence but the manifest "
                     "does not declare it"), None
    artifact = declared.get("artifact") if isinstance(declared, dict) else None
    if not isinstance(declared, dict) \
            or (declared.get("schema_family"), declared.get("schema_version")) \
            != VERDICT_EVIDENCE_SCHEMA \
            or not isinstance(artifact, str) or not artifact \
            or os.path.basename(artifact) != artifact or artifact in (".", ".."):
        return _void("VERDICTS_DECLARATION_MALFORMED",
                     f"manifest verdict_evidence declaration is malformed: {declared!r}"), None
    final = os.path.join(run_dir, artifact)
    if os.path.lexists(final + VERDICT_PARTIAL_SUFFIX):
        return _void("VERDICTS_PARTIAL",
                     f"{artifact}{VERDICT_PARTIAL_SUFFIX} is present: the server did not "
                     f"publish its verdict evidence (no clean shutdown)"), None
    if not os.path.isfile(final):
        return _void("VERDICTS_MISSING", f"{artifact} not found"), None
    with open(final, "rb") as f:
        data = f.read()
    if data and not data.endswith(b"\n"):
        return _void("VERDICTS_PARTIAL", f"{artifact}: the last row is incomplete"), None
    try:
        lines = data.decode("utf-8").split("\n")[:-1] if data else []
    except UnicodeDecodeError as e:
        return _void("VERDICTS_MALFORMED", f"{artifact} is not UTF-8: {e}"), None
    rows, seen = [], set()
    for number, line in enumerate(lines, 1):
        try:
            row = json.loads(line, parse_constant=_reject_json_constant)
        except ValueError as e:
            return _void("VERDICTS_MALFORMED", f"{artifact} row {number}: {e}"), None
        problem = _verdict_row_problem(row)
        if problem is None and row["connection_id"] in seen:
            problem = f"duplicate connection_id {row['connection_id']}"
        if problem is not None:
            return _void("VERDICTS_MALFORMED", f"{artifact} row {number}: {problem}",
                         [{"row": number, "issue": problem}]), None
        seen.add(row["connection_id"])
        rows.append(row)
    identity = {"run_id": manifest.get("run_id"),
                "selector_mode": manifest.get("selector_mode"),
                "params_sha256": manifest.get("params_sha256"),
                "modulus_bits": manifest.get("params_modulus_bits")}
    for number, row in enumerate(rows, 1):
        foreign = {k: row[k] for k, v in identity.items() if row[k] != v}
        if foreign:
            return _void("VERDICTS_FOREIGN_RUN",
                         f"{artifact} row {number} belongs to another run or parameter set",
                         [{"row": number, "row_values": foreign,
                           "manifest_values": {k: identity[k] for k in foreign}}]), None
    valid = sum(1 for r in rows if r["result"] == "valid")
    expected = {"phase_b_attempts": len(rows), "phase_b_successes": valid,
                "phase_b_failures": len(rows) - valid}
    counters = {}
    for name in expected:
        try:
            counters[name] = int((final_metrics or {})[name])
        except (KeyError, TypeError, ValueError):
            return _void("VERDICTS_COUNT_MISMATCH",
                         f"the final server metrics lack {name}; the verdict rows cannot be "
                         f"reconciled"), None
    if counters != expected:
        return _void("VERDICTS_COUNT_MISMATCH",
                     f"{artifact} does not hold one row per Phase B attempt",
                     [{"verdict_rows": expected, "server_counters": counters}]), None
    if rows_out is not None:
        rows_out.extend(rows)
    return None, {"check": "verdict_evidence", "status": "passed", "artifact": artifact,
                  "rows": len(rows), "valid": valid, "invalid": len(rows) - valid}


def load_jsonl(path):
    records = []
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def load_metrics_csv(path):
    rows = []
    with open(path, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(row)
    return rows


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_artifact_paths(run_dir, manifest):
    """Resolve the artifact files the validator must read.

    Returns (paths, mismatch) where `paths` maps artifact key → path inside
    run_dir, and `mismatch` is a detail dict when a recorded absolute path
    points at a different existing file than the run-directory copy.
    """
    recorded = manifest.get("artifact_paths") or {}
    paths = {}
    for key, default_name in DEFAULT_ARTIFACT_NAMES.items():
        rec = recorded.get(key)
        if isinstance(rec, str) and rec:
            name = os.path.basename(rec)
            local = os.path.join(run_dir, name)
            rec_abs = rec if os.path.isabs(rec) else os.path.join(run_dir, rec)
            if (os.path.isfile(rec_abs) and os.path.isfile(local)
                    and os.path.realpath(rec_abs) != os.path.realpath(local)
                    and _sha256(rec_abs) != _sha256(local)):
                return paths, {"artifact": key, "recorded": rec, "run_dir_copy": local,
                               "issue": "recorded path and run-directory file differ"}
            paths[key] = local
        else:
            paths[key] = os.path.join(run_dir, default_name)
    return paths, None


def _load_csv_rows(path):
    with open(path, "r", newline="") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames
        rows = list(reader)
    return header, rows


def _phase_b_attempts(records):
    return sum(1 for r in records if r.get("phase_b_open_ts") is not None)


def _parse_server_digest_events(path):
    """Return (phase_a_digests, phase_b_digests, malformed) from the server's
    attack log: Counter of Phase A issuance digests, Counter of Phase B
    (verdict/reject) digests, and the list of malformed digest lines."""
    phase_a, phase_b, malformed = {}, {}, []
    with open(path, "r", errors="replace") as f:
        for line in f:
            m = _SERVER_DIGEST_EVENT_RE.search(line)
            if m is None:
                if "handle_digest=" in line:
                    malformed.append(line.rstrip("\n"))
                continue
            digest = m.group("digest")
            if not _DIGEST_RE.match(digest):
                malformed.append(line.rstrip("\n"))
                continue
            target = phase_a if m.group("phase") == "A" else phase_b
            target[digest] = target.get(digest, 0) + 1
    return phase_a, phase_b, malformed


def _client_connections(records):
    """Physical connections a client produced: one Phase A connection per
    record whose connect succeeded, plus one Phase B connection when opened."""
    total = 0
    for r in records:
        if r.get("outcome") == "connection_refused":
            continue
        total += 1
        if r.get("phase_b_open_ts") is not None:
            total += 1
    return total


def _void(reason_code, human_readable, details=None):
    return {
        "structured_status": "RUN_VOID",
        "reason_code": reason_code,
        "human_readable": f"VOID: {reason_code} — {human_readable}",
        "details": details or [],
        "research_run": None,
    }


def _valid(details=None):
    return {
        "structured_status": "RUN_VALID",
        "reason_code": None,
        "human_readable": "VALID",
        "details": details or [],
    }


RECONCILED_COUNTERS = ("phase_b_attempts", "phase_b_successes", "phase_b_failures")


def check_raw_summary_reconciliation(legit_records, attack_records, final_metrics,
                                     verdict_rows=None):
    """Raw-vs-summary reconciliation (F-12): counts recomputed from the raw client
    records must equal the server's final Phase B counters. Client redemptions equal
    phase_b_successes, client Phase B connections (phase_b_open_ts set) equal
    phase_b_attempts, and their difference equals phase_b_failures. When the run's own
    verdict rows are available (verdict_rows, from a passed step 17c), the redeemed
    requests must be exactly the valid verdict rows (handle_digest multisets).

    Returns (voids, report). A final metrics row without the Phase B counters (a
    synthetic fixture; every server-written row has them) is not applicable."""
    records = list(legit_records) + list(attack_records)
    report = {"check": "raw_summary_reconciliation", "identities": [],
              "verdict_digests": {"applicable": False}}
    if not all(name in final_metrics for name in RECONCILED_COUNTERS):
        report["status"] = "not_applicable"
        report["reason"] = "the final server metrics row carries no Phase B counters"
        return [], report
    redeemed = [r for r in records if r.get("outcome") == "completed_redeemed"]
    phase_b = _phase_b_attempts(records)
    client = {"phase_b_attempts": phase_b, "phase_b_successes": len(redeemed),
              "phase_b_failures": phase_b - len(redeemed)}
    voids, failing = [], []
    for name in RECONCILED_COUNTERS:
        try:
            server = int(final_metrics[name])
        except (TypeError, ValueError):
            server = None
        report["identities"].append({"identity": name, "client_records": client[name],
                                     "server_counter": server, "equal": server == client[name]})
        if server != client[name]:
            failing.append({"identity": name, "client_records": client[name],
                            "server_counter": server})
    if failing:
        voids.append(_void("CLIENT_SERVER_COUNT_MISMATCH",
                           "client records do not reconcile with the server's final Phase B "
                           "counters", failing))
    if verdict_rows is not None:
        valid = collections.Counter(r["handle_digest"] for r in verdict_rows
                                    if r["result"] == "valid")
        claimed = collections.Counter(r.get("handle_digest") for r in redeemed)
        equal = valid == claimed
        report["verdict_digests"] = {"applicable": True, "valid_rows": sum(valid.values()),
                                     "client_redemptions": sum(claimed.values()),
                                     "equal": equal}
        if not equal:
            voids.append(_void(
                "CLIENT_VERDICT_MISMATCH",
                "client redemptions and valid verdict rows do not name the same requests",
                [{"redeemed_without_valid_verdict": sorted(map(str, claimed - valid))[:20],
                  "valid_verdict_without_redemption": sorted(map(str, valid - claimed))[:20],
                  "counts": {"client_redemptions": sum(claimed.values()),
                             "valid_verdict_rows": sum(valid.values())}}]))
    report["status"] = "failed" if voids else "passed"
    return voids, report


class _Run:
    """What the checks of one validation share: the inputs, the artifacts loaded so far,
    the facts established by passed checks, and the details of passed checks."""

    def __init__(self, run_dir, expectations):
        self.run_dir = run_dir
        self.expectations = expectations
        self.research_run = bool(expectations.get("research_run", True))
        self.details = []
        self.facts = set()
        self.fact_failures = {}  # fact -> reason codes of the check that did not produce it
        self.not_run = []
        self.manifest = self.sv = self.schema_issues = self.fp = None
        self.record_lists = self.paths = self.metrics_rows = None
        self.legit_records = self.attack_records = None
        self.attacker_processes = self.attacker_strategy = self.expected_attack = None
        self.verdict_rows = None
        self.start_rows = self.end_rows = self.term = self.readiness = None
        self.reconciliation = None

    def int_field(self, name):
        try:
            return int(self.metrics_rows[-1].get(name, 0) or 0)
        except (TypeError, ValueError):
            return None


# --- 1-3. Manifest existence, parse, schema version: fatal --------------------------

def _check_manifest_present(run):
    if not os.path.isfile(os.path.join(run.run_dir, "manifest.json")):
        return _void("MANIFEST_MISSING", "manifest.json not found")


def _check_manifest_parse(run):
    try:
        with open(os.path.join(run.run_dir, "manifest.json"), "r") as f:
            manifest = json.load(f)
    except (json.JSONDecodeError, ValueError) as e:
        return _void("MANIFEST_MALFORMED", f"manifest.json is not valid JSON: {e}")
    if not isinstance(manifest, dict):
        return _void("MANIFEST_MALFORMED", "manifest.json root is not an object")
    run.manifest = manifest


def _check_schema_version(run):
    sv = run.manifest.get("schema_version")
    if sv is None:
        return _void("UNSUPPORTED_SCHEMA_VERSION", "schema_version field missing")
    if sv not in SUPPORTED_SCHEMA_VERSIONS:
        return _void("UNSUPPORTED_SCHEMA_VERSION",
                      f"schema_version {sv} not in {SUPPORTED_SCHEMA_VERSIONS}")
    run.sv = sv


# --- 4-6. Required fields, field format, vocabulary: every later check needs them ---

def _check_required_fields(run):
    run.schema_issues = validate_manifest_schema(run.manifest)
    missing = [(f, i) for f, i in run.schema_issues if i == "missing"]
    if missing:
        fields = ", ".join(f for f, _ in missing)
        return _void("MISSING_REQUIRED_FIELD",
                      f"missing required field(s): {fields}",
                      [{"field": f, "issue": i} for f, i in missing])


def _check_field_formats(run):
    format_issues = [(f, i) for f, i in run.schema_issues if i != "missing"]
    if format_issues:
        desc = "; ".join(f"{f}: {i}" for f, i in format_issues)
        return _void("INVALID_FIELD_FORMAT", desc,
                      [{"field": f, "issue": i} for f, i in format_issues])


def _check_growth_model(run):
    gm = run.manifest.get("growth_model")
    if isinstance(gm, str) and gm not in SUPPORTED_GROWTH_MODELS:
        return _void("INVALID_FIELD_FORMAT",
                      f"growth_model '{gm}' not in {SUPPORTED_GROWTH_MODELS}")


def _check_selector_mode(run):
    sm = run.manifest.get("selector_mode")
    if isinstance(sm, str) and sm not in SUPPORTED_SELECTOR_MODES:
        return _void("INVALID_FIELD_FORMAT",
                      f"selector_mode '{sm}' not in {SUPPORTED_SELECTOR_MODES}")


def _check_protocol_mode(run):
    pm = run.manifest.get("protocol_mode")
    if isinstance(pm, str) and pm not in SUPPORTED_PROTOCOL_MODES:
        return _void("INVALID_FIELD_FORMAT",
                      f"protocol_mode '{pm}' not in {SUPPORTED_PROTOCOL_MODES}")


def _check_experiment_type(run):
    et = run.manifest.get("experiment_type")
    if not isinstance(et, str) or not et:
        return _void("MISSING_REQUIRED_FIELD",
                      "experiment_type must be a nonempty string",
                      [{"field": "experiment_type", "issue": "missing or invalid type"}])
    if et not in SUPPORTED_EXPERIMENT_TYPES:
        return _void("UNSUPPORTED_EXPERIMENT_TYPE",
                      f"experiment_type '{et}' not in {SUPPORTED_EXPERIMENT_TYPES}")


# --- 7-13d. Parameters, revision, configuration, expectations, provenance -----------

def _check_parameter_file(run):
    manifest = run.manifest
    params_file = manifest.get("params_file", "")
    if not params_file:
        return _void("PARAMETER_FILE_MISSING", "params_file is empty in manifest")

    params_path = params_file
    if not os.path.isabs(params_path):
        params_path = os.path.join(run.run_dir, params_path)
        if not os.path.isfile(params_path):
            params_path = params_file

    if not os.path.isfile(params_path):
        return _void("PARAMETER_FILE_MISSING",
                      f"parameter file not found: {params_file}")

    try:
        run.fp = fingerprint_params(params_path)
    except ValueError as e:
        return _void("PARAMETER_FILE_MALFORMED", str(e))
    run.facts.add("params")


def _check_parameter_sha256(run):
    manifest, fp = run.manifest, run.fp
    if fp["sha256"] != manifest.get("params_sha256"):
        return _void("PARAMETER_SHA256_MISMATCH",
                      f"computed {fp['sha256'][:16]}... vs manifest "
                      f"{manifest.get('params_sha256', '')[:16]}...",
                      [{"computed": fp["sha256"],
                        "manifest": manifest.get("params_sha256")}])


def _check_parameter_modulus_bits(run):
    if run.fp["modulus_bits"] != run.manifest.get("params_modulus_bits"):
        return _void("PARAMETER_MODULUS_BITS_MISMATCH",
                      f"computed {run.fp['modulus_bits']} vs manifest "
                      f"{run.manifest.get('params_modulus_bits')}")


def _check_parameter_digits(run):
    if run.fp["decimal_digits"] != run.manifest.get("params_decimal_digits"):
        return _void("PARAMETER_DIGITS_MISMATCH",
                      f"computed {run.fp['decimal_digits']} vs manifest "
                      f"{run.manifest.get('params_decimal_digits')}")


def _check_repository_revision(run):
    manifest = run.manifest
    rev = manifest.get("repo_revision", "")
    if not rev:
        return _void("REPOSITORY_REVISION_MISSING",
                      "repo_revision is empty")

    if len(rev) != 40 or not all(c in "0123456789abcdef" for c in rev):
        return _void("REPOSITORY_REVISION_MALFORMED",
                      f"repo_revision is not a 40-char hex hash: '{rev[:20]}...'")

    git_cmd = ["git"]
    repo_root = manifest.get("repo_root")
    if isinstance(repo_root, str) and os.path.isdir(repo_root):
        git_cmd += ["-C", repo_root]
    try:
        result = subprocess.run(
            git_cmd + ["cat-file", "-t", rev],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0:
            run.details.append(f"repo_revision {rev[:12]}... is a local {result.stdout.strip()}")
        else:
            run.details.append(f"repo_revision {rev[:12]}... not found locally (format OK)")
    except (subprocess.TimeoutExpired, FileNotFoundError):
        run.details.append(f"repo_revision {rev[:12]}... git not available for verification")


def _check_results_location(run):
    """The results layout (scripts/lib/results_layout.py): a manifest that records
    results_class names a result_dir under experiments/results/<results_class>/ of its
    repo_root. A run that records no class (older runs, --result-base runs) passes."""
    cls = run.manifest.get("results_class")
    if cls is None:
        return None
    result_dir, repo_root = run.manifest.get("result_dir"), run.manifest.get("repo_root")
    if not isinstance(result_dir, str) or not isinstance(repo_root, str):
        return _void("RESULTS_LOCATION", "results_class is recorded without result_dir and "
                                         "repo_root")
    rel = os.path.relpath(os.path.abspath(result_dir), os.path.abspath(repo_root))
    if cls not in results_layout.CLASSES or results_layout.classify(rel) != cls:
        return _void("RESULTS_LOCATION", f"results_class={cls!r} but result_dir is {rel} (a "
                                         f"run lies under {results_layout.RESULTS_ROOT}/"
                                         f"<results_class>/)")
    return None


def _check_configuration_id(run):
    expected_cid = compute_configuration_id(run.manifest)
    actual_cid = run.manifest.get("configuration_id")
    if actual_cid is not None and actual_cid != expected_cid:
        return _void("CONFIGURATION_ID_MISMATCH",
                      f"recomputed {expected_cid[:16]}... vs manifest {actual_cid[:16]}...",
                      [{"recomputed": expected_cid, "manifest": actual_cid}])


EXPECTATION_MISMATCH_CODES = {
    "growth_model": "GROWTH_MODEL_MISMATCH",
    "base_t": "BASE_T_MISMATCH",
    "selector_mode": "SELECTOR_MODE_MISMATCH",
    "protocol_mode": "PROTOCOL_MODE_MISMATCH",
    "experiment_type": "EXPERIMENT_TYPE_MISMATCH",
    "record_lists": "RECORD_LISTS_MODE_MISMATCH",
    "legit_count": "LEGIT_COUNT_MISMATCH",
    "attack_count": "ATTACK_COUNT_MISMATCH",
}


def _check_expectations(run):
    """One VOID per mismatching field, in this order."""
    voids = []
    for field, reason in EXPECTATION_MISMATCH_CODES.items():
        if field in run.expectations:
            expected = run.expectations[field]
            actual = run.manifest.get(field)
            if actual != expected:
                voids.append(_void(reason,
                                   f"{field}: expected {expected!r}, manifest has {actual!r}",
                                   [{"field": field, "expected": expected, "actual": actual}]))
    return voids


def _check_record_lists(run):
    """13b. record_lists contract (plan §39.4, §39.5)."""
    manifest, research_run = run.manifest, run.research_run
    if "record_lists" not in manifest:
        return _void("MISSING_REQUIRED_FIELD",
                      "record_lists is missing from the manifest",
                      [{"field": "record_lists", "issue": "missing"}])
    record_lists = manifest["record_lists"]
    if not isinstance(record_lists, str) or record_lists not in SUPPORTED_RECORD_LISTS_MODES:
        return _void("INVALID_FIELD_FORMAT",
                      f"record_lists {record_lists!r} not in {sorted(SUPPORTED_RECORD_LISTS_MODES)}",
                      [{"field": "record_lists", "issue": "invalid value"}])
    run.record_lists = record_lists
    run.facts.add("record_lists")
    if research_run and record_lists != RESEARCH_RECORD_LISTS_MODE:
        return _void("RECORD_LISTS_MODE_MISMATCH",
                      f"research run recorded with record_lists={record_lists!r}; "
                      f"research runs require {RESEARCH_RECORD_LISTS_MODE!r}",
                      [{"check": "record_lists_mode", "status": "invalid_research_mode",
                        "record_lists": record_lists, "research_run": True}])
    run.details.append({"check": "record_lists_mode", "status": "passed" if research_run
                        else "not_applicable", "record_lists": record_lists,
                        "research_run": research_run})


def _check_provenance(run):
    """13d. Run provenance (schema_version 2 manifests; F-05). Version 1 manifests
    predate it and take no new branch."""
    if run.sv != 2:
        return None
    manifest = run.manifest
    from scripts.split.provenance import validate_provenance
    issues = validate_provenance(manifest)
    missing = [(f, i) for f, i in issues if i == "missing"]
    if missing:
        return _void("MISSING_REQUIRED_FIELD",
                     "missing provenance field(s): " + ", ".join(f for f, _ in missing),
                     [{"field": f, "issue": i} for f, i in missing])
    if issues:
        return _void("INVALID_FIELD_FORMAT",
                     "; ".join(f"{f}: {i}" for f, i in issues),
                     [{"field": f, "issue": i} for f, i in issues])
    prov, life = manifest["provenance"], manifest["run_lifecycle"]
    run.details.append({"check": "provenance", "status": "passed",
                        "dirty_tree": prov["git"]["dirty_tree"],
                        "launcher": prov["invocation"]["launcher"],
                        "completion_state": life["completion_state"]})


# --- 13c-17c. Artifacts read by every run ---------------------------------------------

def _check_artifact_paths(run):
    """13c. Artifact path resolution (one documented base: run_dir)."""
    paths, mismatch = resolve_artifact_paths(run.run_dir, run.manifest)
    if mismatch is not None:
        return _void("LIFECYCLE_PATH_MISMATCH",
                      "recorded artifact path differs from the run-directory file",
                      [mismatch])
    run.paths = paths
    run.facts.add("paths")


def _check_server_metrics(run):
    """14. Server metrics existence."""
    metrics_path = run.paths["server_metrics_csv"]
    if not os.path.isfile(metrics_path):
        return _void("SERVER_METRICS_MISSING", "server_metrics.csv not found")

    try:
        metrics_rows = load_metrics_csv(metrics_path)
    except Exception as e:
        return _void("SERVER_METRICS_MALFORMED", f"cannot parse server_metrics.csv: {e}")

    if len(metrics_rows) == 0:
        return _void("SERVER_METRICS_MALFORMED", "server_metrics.csv has no data rows")

    run.metrics_rows = metrics_rows
    run.facts.add("metrics")
    run.details.append(f"metrics rows: {len(metrics_rows)}")


def _check_record_memory_confound(run):
    """15. Connection record memory confound (plan §39.5, all rows)."""
    metrics_rows, record_lists = run.metrics_rows, run.record_lists
    max_start = max_end = None
    confound_applicable = record_lists == RESEARCH_RECORD_LISTS_MODE
    for i, row in enumerate(metrics_rows):
        for field in ("start_list_len", "end_list_len"):
            if field not in row or row[field] in (None, ""):
                return _void("SERVER_METRICS_MALFORMED",
                              f"row {i}: missing {field}",
                              [{"row": i, "field": field, "issue": "missing"}])
        try:
            s_len = int(row["start_list_len"])
            e_len = int(row["end_list_len"])
        except (TypeError, ValueError):
            return _void("SERVER_METRICS_MALFORMED",
                          f"row {i}: start_list_len/end_list_len not integers",
                          [{"row": i, "start_list_len": row["start_list_len"],
                            "end_list_len": row["end_list_len"]}])
        max_start = s_len if max_start is None else max(max_start, s_len)
        max_end = e_len if max_end is None else max(max_end, e_len)
        if confound_applicable and (s_len > 0 or e_len > 0):
            return _void("CONNECTION_RECORD_MEMORY_CONFOUND",
                          f"row {i}: start_list_len={s_len}, end_list_len={e_len} "
                          f"(must be 0 when record_lists=off)",
                          [{"check": "connection_record_memory_confound",
                            "status": "failed", "row": i,
                            "start_list_len": s_len, "end_list_len": e_len}])
    run.details.append({"check": "connection_record_memory_confound",
                        "status": "passed" if confound_applicable else "not_applicable",
                        "record_lists": record_lists, "rows": len(metrics_rows),
                        "max_start_list_len": max_start, "max_end_list_len": max_end})


def _check_legit_records(run):
    """16. Legit JSONL."""
    legit_path = run.paths["legit_client_jsonl"]
    expected_legit = run.manifest.get("legit_count", 0)
    legit_records = []
    if expected_legit > 0 or os.path.isfile(legit_path):
        if not os.path.isfile(legit_path):
            return _void("MISSING_LEGIT_JSONL", "legit_client.jsonl not found")
        try:
            legit_records = load_jsonl(legit_path)
        except (json.JSONDecodeError, ValueError) as e:
            return _void("MISSING_LEGIT_JSONL", f"legit_client.jsonl malformed: {e}")
    run.legit_records = legit_records
    run.facts.add("legit")
    if len(legit_records) != expected_legit:
        return _void("LEGIT_COUNT_MISMATCH",
                      f"legit count: {len(legit_records)} vs expected {expected_legit}",
                      [{"actual": len(legit_records), "expected": expected_legit}])


def _check_attacker_config(run):
    """17 (first part): the launch configuration, not the manifest, decides the threat
    model (one attacker JSONL per attacker process; F-04)."""
    client_config = run.manifest.get("client_config") or {}
    run.attacker_processes = client_config.get("attacker_processes", 1)
    run.attacker_strategy = client_config.get("attacker_strategy", "abandon")
    for field, value in (("attacker_strategy", run.attacker_strategy),
                         ("attacker_processes", run.attacker_processes)):
        if field in run.expectations and run.expectations[field] != value:
            return _void("ATTACKER_CONFIG_MISMATCH",
                          f"{field}: expected {run.expectations[field]!r}, manifest has {value!r}",
                          [{"field": field, "expected": run.expectations[field],
                            "actual": value}])


def _check_attack_expectation(run):
    """The expected number of attacker records (attack_count × attacker processes)."""
    if run.attacker_processes is None:  # client_config was not readable
        client_config = run.manifest.get("client_config") or {}
        run.attacker_processes = client_config.get("attacker_processes", 1)
        run.attacker_strategy = client_config.get("attacker_strategy", "abandon")
    run.expected_attack = run.manifest.get("attack_count", 0) * run.attacker_processes
    run.facts.add("attack_expectation")


def _check_attacker_records(run):
    """17. Attacker JSONL (one file per attacker process; F-04)."""
    expected_attack = run.expected_attack
    attacker_paths = [run.paths["attacker_client_jsonl"]] + [
        os.path.join(run.run_dir, f"attacker_client_{i}.jsonl")
        for i in range(1, run.attacker_processes)]
    attack_records = []
    if expected_attack > 0:
        for attacker_path in attacker_paths:
            if not os.path.isfile(attacker_path):
                return _void("ATTACK_COUNT_MISMATCH",
                              f"{os.path.basename(attacker_path)} not found "
                              f"but attack_count > 0")
            try:
                attack_records += load_jsonl(attacker_path)
            except (json.JSONDecodeError, ValueError) as e:
                return _void("ATTACK_COUNT_MISMATCH",
                              f"{os.path.basename(attacker_path)} malformed: {e}")
        run.attack_records = attack_records
        run.facts.add("attackers")
        if len(attack_records) != expected_attack:
            return _void("ATTACK_COUNT_MISMATCH",
                          f"attack count: {len(attack_records)} vs expected {expected_attack}",
                          [{"actual": len(attack_records), "expected": expected_attack}])
    run.attack_records = attack_records
    run.facts.add("attackers")


def _check_attacker_phase_b(run):
    """17b. Threat-model enforcement: attacker Phase B attempts == 0 (plan §32.6,
    §44.19; attacker is abandon-only in §30.3). A solving attacker (attacker_strategy
    "solve", F-04) is a declared different threat model: its Phase B attempts are
    reported, not voided."""
    attacker_phase_b = _phase_b_attempts(run.attack_records)
    run.details.append(f"attacker phase_b_attempts: {attacker_phase_b} "
                       f"(strategy {run.attacker_strategy})")
    if attacker_phase_b > 0 and run.attacker_strategy == "abandon":
        return _void("ATTACKER_PHASE_B_NONZERO",
                      f"attacker opened {attacker_phase_b} Phase B connection(s)",
                      [{"attacker_phase_b_attempts": attacker_phase_b}])


def _check_verdict_evidence(run):
    """17c. Run-local VDF verdict evidence (F-03): present, complete, well-formed and
    from this run; checked for research and diagnostic runs alike."""
    rows = []
    verdict_void, verdict_detail = check_verdict_evidence(run.run_dir, run.manifest,
                                                          run.expectations, run.metrics_rows[-1],
                                                          rows_out=rows)
    if verdict_void is not None:
        return verdict_void
    if verdict_detail is not None:
        run.details.append(verdict_detail)
        run.verdict_rows = rows  # the rows validated above; the file is not read again
        run.facts.add("verdicts")


# --- 18. Research artifact enforcement (plan §25.1, §30.5, §32.6, §38.3, §38.4,
#         §44.14–44.17) ------------------------------------------------------------------

def _check_lifecycle_records(run):
    """18a. Streamed lifecycle records written by the server."""
    paths = run.paths
    for key, label in (("stream_start_csv", "start"), ("stream_end_csv", "end")):
        p = paths[key]
        if not os.path.isfile(p):
            return _void("LIFECYCLE_RECORDS_MISSING",
                          f"streamed {label} record CSV not found: {os.path.basename(p)}",
                          [{"artifact": key, "path": p}])
    try:
        start_header, start_rows = _load_csv_rows(paths["stream_start_csv"])
        end_header, end_rows = _load_csv_rows(paths["stream_end_csv"])
    except Exception as e:
        return _void("LIFECYCLE_RECORDS_MALFORMED", f"cannot parse lifecycle CSV: {e}")
    for header, label in ((start_header, "start"), (end_header, "end")):
        if not header or "connection_id" not in header \
                or "connection_classification" not in header:
            return _void("LIFECYCLE_RECORDS_MALFORMED",
                          f"streamed {label} CSV lacks connection_id/"
                          f"connection_classification columns",
                          [{"header": header}])
    run.start_rows, run.end_rows = start_rows, end_rows
    run.facts.add("streams")
    run.details.append(f"lifecycle records: start={len(start_rows)} end={len(end_rows)}")


def _check_docker_stats(run):
    """18b. Container monitoring data (plan §38.4, §44.14)."""
    ds = run.paths["docker_stats_csv"]
    if not os.path.isfile(ds):
        return _void("DOCKER_STATS_MISSING", "docker-stats.csv not found",
                      [{"artifact": "docker_stats_csv", "path": ds}])
    try:
        ds_header, ds_rows = _load_csv_rows(ds)
    except Exception as e:
        return _void("DOCKER_STATS_MALFORMED", f"cannot parse docker-stats.csv: {e}")
    if not ds_header or "sample_index" not in ds_header:
        return _void("DOCKER_STATS_MALFORMED",
                      "docker-stats.csv has no readable header with sample_index",
                      [{"header": ds_header}])
    if len(ds_rows) == 0:
        return _void("DOCKER_STATS_EMPTY", "docker-stats.csv has a header but no samples")
    for i, row in enumerate(ds_rows):
        if row.get("sample_index") in (None, "") or any(
                v is None for v in row.values()):
            return _void("DOCKER_STATS_MALFORMED",
                          f"docker-stats.csv row {i} is incomplete",
                          [{"row": i}])
    run.details.append(f"docker-stats samples: {len(ds_rows)}")


def _check_termination_evidence(run):
    """18c (load). Termination, drain and final-snapshot evidence (plan §25.1 steps
    8–10, §38.3) from the runner's run_status."""
    rs_path = os.path.join(run.run_dir, RUN_STATUS_NAME)
    if not os.path.isfile(rs_path):
        return _void("TERMINATION_EVIDENCE_MISSING",
                      "run_status.json not found; no termination evidence")
    try:
        with open(rs_path, "r") as f:
            run_status = json.load(f)
        term = run_status.get("termination") or {}
        readiness = run_status.get("readiness") or {}
    except (json.JSONDecodeError, ValueError, AttributeError) as e:
        return _void("TERMINATION_EVIDENCE_MISSING",
                      f"run_status.json unreadable: {e}")
    run.term, run.readiness = term, readiness
    run.facts.add("run_status")


def _check_termination_outcome(run):
    """18c. Graceful termination and the final metrics snapshot."""
    term, voids = run.term, []
    if term.get("graceful") is not True:
        voids.append(_void("TERMINATION_NOT_GRACEFUL",
                           "server termination evidence is not graceful "
                           "(SIGTERM, exit 0, TERMINATION line, drain and output complete)",
                           [{k: term.get(k) for k in (
                               "sigterm_sent", "sigkill_used", "server_exit_code",
                               "termination_line_present", "drain_complete",
                               "output_complete")}]))
    if term.get("final_snapshot_evidence") is not True:
        voids.append(_void("FINAL_SNAPSHOT_MISSING",
                           "no metrics row after SIGTERM with TERMINATION line",
                           [{"final_snapshot_evidence": term.get("final_snapshot_evidence"),
                             "metrics_rows_written": term.get("metrics_rows_written")}]))
    if voids:
        return voids
    run.details.append({"check": "termination_evidence", "status": "passed",
                        "drained": f"{term.get('drained_joined')}/{term.get('drained_total')}",
                        "final_snapshot_evidence": True})


def _check_count_reconciliation(run):
    """18d. Count reconciliation (plan §28.4, §30.5, §32.6, §44.15–44.16)."""
    start_rows, end_rows = run.start_rows, run.end_rows
    physical = run.int_field("physical_connections")
    probes = run.readiness.get("readiness_probe_successes")
    eof_rows = sum(1 for r in end_rows
                   if r.get("connection_classification") == "eof_before_frame")
    expected_physical = None
    if isinstance(probes, int):
        expected_physical = (probes + _client_connections(run.legit_records)
                             + _client_connections(run.attack_records))
    recon = {"physical_connections": physical, "start_rows": len(start_rows),
             "end_rows": len(end_rows), "readiness_probe_successes": probes,
             "eof_before_frame_rows": eof_rows,
             "expected_physical_connections": expected_physical}
    if physical is None or len(start_rows) != physical or len(end_rows) != physical:
        return _void("LIFECYCLE_COUNT_MISMATCH",
                      "start/end record counts do not match physical_connections",
                      [recon])
    if expected_physical is not None and expected_physical != physical:
        return _void("LIFECYCLE_COUNT_MISMATCH",
                      "physical_connections does not reconcile with readiness "
                      "probes plus client connections", [recon])
    if isinstance(probes, int) and eof_rows != probes:
        return _void("LIFECYCLE_COUNT_MISMATCH",
                      "eof_before_frame records do not equal readiness probe successes",
                      [recon])
    run.details.append({"check": "count_reconciliation", "status": "passed", **recon})


def _check_handle_digest_correlation(run):
    """18f. Client/server handle_digest correlation (plan §29.3, §29.4, §44.22; Gate B
    item 6). Applies whenever any client record carries a handle_digest: every client
    digest must appear as a server Phase A issuance, every server Phase B digest must
    correspond to a server Phase A issuance, digests must be well-formed, and the
    server log must exist."""
    client_digests = {}
    malformed_client = []
    for rec in run.legit_records + run.attack_records:
        d = rec.get("handle_digest")
        if d is None:
            continue
        if not isinstance(d, str) or not _DIGEST_RE.match(d):
            malformed_client.append(d)
            continue
        client_digests[d] = client_digests.get(d, 0) + 1
    if malformed_client:
        return _void("HANDLE_DIGEST_CORRELATION_MISMATCH",
                      f"{len(malformed_client)} malformed client handle_digest value(s)",
                      [{"check": "handle_digest_correlation", "status": "failed",
                        "malformed_client_digests": malformed_client[:10]}])
    if client_digests:
        server_log = os.path.join(run.run_dir, SERVER_LOG_RELPATH)
        if not os.path.isfile(server_log):
            return _void("HANDLE_DIGEST_CORRELATION_MISSING",
                          f"client records carry handle_digest but the server log "
                          f"{SERVER_LOG_RELPATH} is absent",
                          [{"check": "handle_digest_correlation", "status": "failed",
                            "server_log": server_log,
                            "client_unique_digests": len(client_digests)}])
        srv_a, srv_b, malformed_srv = _parse_server_digest_events(server_log)
        if malformed_srv:
            return _void("HANDLE_DIGEST_CORRELATION_MISMATCH",
                          f"{len(malformed_srv)} malformed server handle_digest event(s)",
                          [{"check": "handle_digest_correlation", "status": "failed",
                            "malformed_server_events": malformed_srv[:10]}])
        missing = sorted(d for d in client_digests if d not in srv_a)
        if not srv_a or missing:
            return _void("HANDLE_DIGEST_CORRELATION_MISSING",
                          f"{len(missing)} of {len(client_digests)} client digest(s) "
                          f"have no server Phase A issuance event",
                          [{"check": "handle_digest_correlation", "status": "failed",
                            "client_unique_digests": len(client_digests),
                            "server_phase_a_unique_digests": len(srv_a),
                            "missing_on_server": missing[:20]}])
        orphan_b = sorted(d for d in srv_b if d not in srv_a)
        if orphan_b:
            return _void("HANDLE_DIGEST_CORRELATION_MISMATCH",
                          f"{len(orphan_b)} server Phase B digest(s) have no "
                          f"Phase A issuance event",
                          [{"check": "handle_digest_correlation", "status": "failed",
                            "phase_b_without_phase_a": orphan_b[:20]}])
        run.details.append({"check": "handle_digest_correlation", "status": "passed",
                            "client_digest_records": sum(client_digests.values()),
                            "client_unique_digests": len(client_digests),
                            "server_phase_a_events": sum(srv_a.values()),
                            "server_phase_a_unique_digests": len(srv_a),
                            "server_phase_b_events": sum(srv_b.values()),
                            "server_phase_b_unique_digests": len(srv_b),
                            "server_phase_a_not_in_client":
                                len(set(srv_a) - set(client_digests))})
    else:
        run.details.append({"check": "handle_digest_correlation",
                            "status": "not_applicable",
                            "reason": "no client record carries handle_digest"})


def _check_expiry(run):
    """18e. Expiry must be inactive (plan §27.3, §30.5, §32.6)."""
    expired = run.int_field("pending_expired") or 0
    stale = run.int_field("stale_token") or 0
    if expired > 0 or stale > 0:
        return _void("EXPIRY_OBSERVED",
                      f"pending_expired={expired}, stale_token={stale}",
                      [{"pending_expired": expired, "stale_token": stale}])


def _note_research_artifacts_not_applicable(run):
    run.details.append({"check": "research_artifacts", "status": "not_applicable",
                        "research_run": False})


# --- 19. Experiment-specific checks ---------------------------------------------------

def _pending(run):
    return (run.int_field("pending_current") or 0, run.int_field("pending_peak") or 0,
            run.int_field("pending_capacity_rejections") or 0)


def _check_pending_summary(run):
    pending_current, pending_peak, pending_capacity_rejections = _pending(run)
    run.details.append(f"final pending_current: {pending_current}")
    run.details.append(f"pending_peak: {pending_peak}")
    run.details.append(f"pending_capacity_rejections: {pending_capacity_rejections}")


def _check_stateless_pending(run):
    pending_current, pending_peak, _ = _pending(run)
    if run.manifest.get("selector_mode", "stateful") == "stateless" \
            and (pending_current != 0 or pending_peak != 0):
        return _void("STATELESS_PENDING_NONZERO",
                      f"stateless run has pending_current={pending_current}, "
                      f"pending_peak={pending_peak} (must be 0, plan §30.4/§32.5)",
                      [{"pending_current": pending_current, "pending_peak": pending_peak}])


def _check_accumulation_capacity(run):
    _, _, pending_capacity_rejections = _pending(run)
    if run.manifest["experiment_type"] == "accumulation" and pending_capacity_rejections > 0:
        return _void("UNEXPECTED_CAPACITY_REJECTION",
                      "unexpected capacity rejections in accumulation run",
                      [{"pending_capacity_rejections": pending_capacity_rejections}])


def _check_accumulation_observed(run):
    pending_current, pending_peak, _ = _pending(run)
    if run.manifest["experiment_type"] == "accumulation" \
            and run.manifest.get("selector_mode", "stateful") == "stateful" \
            and run.expected_attack > 0 and run.research_run and pending_current == 0:
        return _void("ACCUMULATION_NOT_OBSERVED",
                      "stateful accumulation run ended with pending_current == 0 "
                      "(plan §30.5 requires pending_current(C3) > 0)",
                      [{"pending_current": pending_current,
                        "pending_peak": pending_peak}])


def _check_saturation_reached(run):
    _, pending_peak, pending_capacity_rejections = _pending(run)
    max_pending = run.manifest.get("max_pending")
    if run.manifest["experiment_type"] == "saturation" \
            and run.manifest.get("selector_mode", "stateful") == "stateful":
        if pending_capacity_rejections == 0 or (
                isinstance(max_pending, int) and pending_peak < max_pending):
            return _void("SATURATION_NOT_REACHED",
                          "saturation never reached (plan §32.4.7: pending_peak == "
                          "max_pending and pending_capacity_rejections > 0)",
                          [{"pending_peak": pending_peak, "max_pending": max_pending,
                            "pending_capacity_rejections": pending_capacity_rejections}])


def _check_raw_summary_reconciliation(run):
    """20 (F-12). Last, so it never displaces an earlier reason; research and
    diagnostic runs alike."""
    voids, run.reconciliation = check_raw_summary_reconciliation(
        run.legit_records, run.attack_records, run.metrics_rows[-1], run.verdict_rows)
    return voids


_FATAL_CHECKS = (("manifest_present", _check_manifest_present),
                 ("manifest_parse", _check_manifest_parse),
                 ("schema_version", _check_schema_version))
_MANIFEST_CHECKS = (("required_fields", _check_required_fields),
                    ("field_formats", _check_field_formats),
                    ("growth_model", _check_growth_model),
                    ("selector_mode", _check_selector_mode),
                    ("protocol_mode", _check_protocol_mode),
                    ("experiment_type", _check_experiment_type))
RESEARCH, DIAGNOSTIC = "research", "diagnostic"
# (name, check, facts it needs, facts it produces, runs for: None = every run)
_CHECKS = (
    ("parameter_file", _check_parameter_file, (), ("params",), None),
    ("parameter_sha256", _check_parameter_sha256, ("params",), (), None),
    ("parameter_modulus_bits", _check_parameter_modulus_bits, ("params",), (), None),
    ("parameter_digits", _check_parameter_digits, ("params",), (), None),
    ("repository_revision", _check_repository_revision, (), (), None),
    ("results_location", _check_results_location, (), (), None),
    ("configuration_id", _check_configuration_id, (), (), None),
    ("expectations", _check_expectations, (), (), None),
    ("record_lists", _check_record_lists, (), ("record_lists",), None),
    ("provenance", _check_provenance, (), (), None),
    ("artifact_paths", _check_artifact_paths, (), ("paths",), None),
    ("server_metrics", _check_server_metrics, ("paths",), ("metrics",), None),
    ("record_memory_confound", _check_record_memory_confound, ("metrics", "record_lists"), (),
     None),
    ("legit_records", _check_legit_records, ("paths",), ("legit",), None),
    ("attacker_config", _check_attacker_config, (), (), None),
    ("attack_expectation", _check_attack_expectation, (), ("attack_expectation",), None),
    ("attacker_records", _check_attacker_records, ("paths", "attack_expectation"),
     ("attackers",), None),
    ("attacker_phase_b", _check_attacker_phase_b, ("attackers",), (), None),
    ("verdict_evidence", _check_verdict_evidence, ("metrics",), (), None),
    ("lifecycle_records", _check_lifecycle_records, ("paths",), ("streams",), RESEARCH),
    ("docker_stats", _check_docker_stats, ("paths",), (), RESEARCH),
    ("termination_evidence", _check_termination_evidence, (), ("run_status",), RESEARCH),
    ("termination_outcome", _check_termination_outcome, ("run_status",), (), RESEARCH),
    ("count_reconciliation", _check_count_reconciliation,
     ("metrics", "legit", "attackers", "streams", "run_status"), (), RESEARCH),
    ("handle_digest_correlation", _check_handle_digest_correlation, ("legit", "attackers"), (),
     RESEARCH),
    ("expiry", _check_expiry, ("metrics",), (), RESEARCH),
    ("research_artifacts", _note_research_artifacts_not_applicable, (), (), DIAGNOSTIC),
    ("pending_summary", _check_pending_summary, ("metrics",), (), None),
    ("stateless_pending", _check_stateless_pending, ("metrics",), (), None),
    ("accumulation_capacity", _check_accumulation_capacity, ("metrics",), (), None),
    ("accumulation_observed", _check_accumulation_observed, ("metrics", "attack_expectation"),
     (), None),
    ("saturation_reached", _check_saturation_reached, ("metrics",), (), None),
    ("raw_summary_reconciliation", _check_raw_summary_reconciliation,
     ("metrics", "legit", "attackers"), (), None),
)


def _applies(run, scope):
    return scope is None or scope == (RESEARCH if run.research_run else DIAGNOSTIC)


def _run_check(run, voids, name, check, produces=()):
    """Runs one check and appends what it found to voids. Before the first VOID a
    check runs exactly as it always did (an exception propagates); after it, an
    exception is recorded in checks_not_run, so malformed input never turns a VOID
    into a crash."""
    if not voids:
        found = check(run)
    else:
        try:
            found = check(run)
        except Exception as e:
            run.not_run.append({"check": name, "status": "error",
                                "error": f"{type(e).__name__}: {e}"})
            for fact in produces:
                if fact not in run.facts:
                    run.fact_failures[fact] = [f"{name}: {type(e).__name__}"]
            return
    found = [] if found is None else found if isinstance(found, list) else [found]
    voids.extend(found)
    for fact in produces:
        if fact not in run.facts:
            run.fact_failures[fact] = [v["reason_code"] for v in found]


def _block_remaining(run, names, codes):
    for name in names:
        run.not_run.append({"check": name, "status": "blocked", "blocked_by": codes})


def _result(run, voids):
    if voids:
        result = dict(voids[0])
    else:
        # --- Summary stats ---
        legit_records = run.legit_records
        outcome_counts = {}
        for rec in legit_records:
            outcome = rec.get("outcome", "unknown")
            outcome_counts[outcome] = outcome_counts.get(outcome, 0) + 1
        run.details.append(f"legit outcomes: {json.dumps(outcome_counts)}")

        grants = sum(1 for r in legit_records
                     if r.get("outcome") in ("completed_granted", "completed_redeemed"))
        total = len(legit_records)
        rate = grants / total if total > 0 else 0.0
        run.details.append(f"legit_grant_rate: {rate:.4f} ({grants}/{total})")

        result = _valid(run.details)
        result["research_run"] = run.research_run
        if not run.research_run:
            result["human_readable"] = ("VALID (non-research fixture; research artifact "
                                        "checks not applied)")
    # F-12: every VOID reason (the first is the top-level one), the checks that could
    # not run, and the raw-vs-summary reconciliation report.
    result["void_reasons"] = [{"reason_code": v["reason_code"],
                               "human_readable": v["human_readable"],
                               "details": v["details"]} for v in voids]
    result["checks_not_run"] = run.not_run
    result["reconciliation"] = run.reconciliation
    return result


def validate_run(run_dir, expectations=None):
    """Validate a single experiment run.

    Returns a dict with structured_status, reason_code, human_readable,
    and details. Validation checks are ordered by deterministic precedence.
    The top-level fields describe the first failing check, exactly as when the
    validator stopped there; every later check still runs, unless an input it needs
    came from a failed check, so "void_reasons" lists every reason (the first is the
    top-level one) and "checks_not_run" names what could not be evaluated (F-12).
    "reconciliation" reports the raw-vs-summary reconciliation.

    expectations: optional dict of field expectations for mismatch checks
        (e.g. {"growth_model": "constant", "base_t": 1000}).
        When an expectation is provided, the manifest value is compared
        against it. When absent, only presence/type/format is checked.
    """
    if expectations is None:
        expectations = {}
    run = _Run(run_dir, expectations)
    voids = []
    later = [n for n, _ in _MANIFEST_CHECKS] + [
        c[0] for c in _CHECKS if _applies(run, c[4])]

    # 1-3: nothing else can be read without the manifest.
    for index, (name, check) in enumerate(_FATAL_CHECKS):
        _run_check(run, voids, name, check)
        if voids:
            _block_remaining(run, [n for n, _ in _FATAL_CHECKS[index + 1:]] + later,
                             [voids[0]["reason_code"]])
            return _result(run, voids)

    # 4-6: every later check reads the manifest fields, so a defect here stops them.
    for name, check in _MANIFEST_CHECKS:
        _run_check(run, voids, name, check)
    if voids:
        _block_remaining(run, [c[0] for c in _CHECKS if _applies(run, c[4])],
                         sorted({v["reason_code"] for v in voids}))
        return _result(run, voids)
    run.facts.add("manifest")

    for name, check, needs, produces, scope in _CHECKS:
        if not _applies(run, scope):
            continue
        missing = [fact for fact in needs if fact not in run.facts]
        if missing:
            if not voids:  # not an assert: the invariant must hold under python -O too
                raise RuntimeError(f"validator bug: {name} lacks {missing} without a VOID")
            blocked_by = sorted({code for fact in missing
                                 for code in run.fact_failures.get(fact, [fact])})
            run.not_run.append({"check": name, "status": "blocked", "blocked_by": blocked_by})
            for fact in produces:
                run.fact_failures.setdefault(fact, blocked_by)
            continue
        _run_check(run, voids, name, check, produces)
    return _result(run, voids)


def main():
    if len(sys.argv) < 2:
        print("Usage: validate_split_run.py <run_dir> [--expect-<field> <value> ...]",
              file=sys.stderr)
        sys.exit(1)

    run_dir = sys.argv[1]

    expectations = {}
    i = 2
    while i < len(sys.argv):
        arg = sys.argv[i]
        if arg == "--non-research":
            expectations["research_run"] = False
            i += 1
            continue
        if arg.startswith("--expect-") and i + 1 < len(sys.argv):
            field = arg[len("--expect-"):]
            value = sys.argv[i + 1]
            try:
                value = json.loads(value)
            except (json.JSONDecodeError, ValueError):
                pass
            expectations[field] = value
            i += 2
        else:
            i += 1

    result = validate_run(run_dir, expectations=expectations)

    print(json.dumps(result, indent=2))

    status = result["structured_status"]
    reason = result["reason_code"]
    human = result["human_readable"]

    print(f"\n=== Run Validation: {human} ===", file=sys.stderr)
    for d in result.get("details", []):
        if isinstance(d, str):
            print(f"  {d}", file=sys.stderr)
        else:
            print(f"  {json.dumps(d)}", file=sys.stderr)
    for extra in result.get("void_reasons", [])[1:]:
        print(f"  also {extra['human_readable']}", file=sys.stderr)
    for check in result.get("checks_not_run", []):
        print(f"  not run: {json.dumps(check)}", file=sys.stderr)
    print(f"  directory: {run_dir}", file=sys.stderr)
    print(file=sys.stderr)

    sys.exit(0 if status == "RUN_VALID" else 1)


if __name__ == "__main__":
    main()
