#!/usr/bin/env python3
"""Experiment manifest generation and configuration identity.

Reusable helper for split-protocol experiment tooling. Generates run
manifests with provenance, computes selector-independent configuration
identifiers, and validates manifest structure.
"""
import hashlib
import json
import os
import subprocess


# 2: the manifest carries "provenance" and "run_lifecycle" (scripts/split/provenance.py);
# 1: earlier manifests, validated as before.
SCHEMA_VERSION = 2

CONFIGURATION_ID_FIELDS = sorted([
    "attack_count",
    "attack_interval",
    "attack_jitter",
    "base_t",
    # present only when the run is not the historical default client path
    "client_config",
    "experiment_type",
    "fixed_t",
    "grace_secs",
    "growth_model",
    "hold_time",
    "legit_count",
    "legit_interval",
    "legit_jitter",
    "max_conn",
    "max_pending",
    "metrics_interval",
    "params_sha256",
    "pending_ttl",
    "protocol_mode",
    "record_lists",
    "seed",
    "warmup_secs",
    "window",
])

# Optional provenance fields copied verbatim from the runner configuration
# when present. None of them participates in configuration_id except
# client_config (also listed in CONFIGURATION_ID_FIELDS). "arm" is excluded on
# purpose: like selector_mode, it is the compared variable, so a VDF run and a
# PoW run of the same configuration share a configuration_id.
OPTIONAL_PROVENANCE_FIELDS = [
    "repo_root",
    "result_dir",
    "artifact_paths",
    "legit_socket_timeout",
    "attacker_socket_timeout",
    "monitor_target",
    "monitor_interval",
    "server_container_image",
    "server_container_name",
    "arm",
    "client_config",
    "pow_calibration_file",
    "pow_calibration_sha256",
    "verdict_evidence",
    "provenance",
    "run_lifecycle",
    # the results class of a run under experiments/results (scripts/lib/results_layout.py);
    # absent with --result-base. Provenance only: the same configuration keeps one
    # configuration_id on every host.
    "results_class",
    "results_class_source",
    "results_class_evidence",
]

REQUIRED_MANIFEST_FIELDS = {
    "schema_version": int,
    "experiment_type": str,
    "selector_mode": str,
    "protocol_mode": str,
    "run_id": str,
    "growth_model": str,
    "base_t": (int, float),
    "params_sha256": str,
    "params_file": str,
    "params_modulus_bits": int,
    "params_decimal_digits": int,
    "repo_revision": str,
    "timestamp_utc": str,
}


def fingerprint_params(params_path):
    """Hash and inspect the parameter file at the given path.

    Returns a dict with sha256, modulus_bits, and decimal_digits.
    Raises FileNotFoundError if the path does not exist.
    Raises ValueError if the file cannot be parsed.
    """
    with open(params_path, "rb") as f:
        raw = f.read()
    sha256 = hashlib.sha256(raw).hexdigest()

    text = raw.decode("utf-8", errors="replace").strip()
    lines = text.split("\n")
    if len(lines) < 2:
        raise ValueError(
            f"Parameter file must have at least 2 lines (N, g), got {len(lines)}"
        )
    try:
        n = int(lines[0].strip())
    except ValueError:
        raise ValueError("First line of parameter file is not a valid integer (N)")

    return {
        "sha256": sha256,
        "modulus_bits": n.bit_length(),
        "decimal_digits": len(str(n)),
    }


def get_repo_revision(repo_root=None):
    """Return the full 40-character commit hash of HEAD.

    repo_root: repository to query. When None the process cwd is used,
    which is only correct if the caller already runs inside the repository.
    """
    cmd = ["git"]
    if repo_root:
        cmd += ["-C", repo_root]
    cmd += ["rev-parse", "HEAD"]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0:
            rev = result.stdout.strip()
            if len(rev) == 40:
                return rev
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return None


def compute_configuration_id(manifest):
    """Compute a selector-independent configuration identifier.

    Uses an explicit allow-list of controlled fields, canonical JSON
    with sorted keys and compact separators, SHA-256, and returns
    exactly 64 lowercase hexadecimal characters.
    """
    controlled = {}
    for field in CONFIGURATION_ID_FIELDS:
        if field in manifest:
            controlled[field] = manifest[field]
    canonical = json.dumps(controlled, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def write_json_atomic(path, obj):
    """Write JSON to ``path`` atomically: an exclusively created temporary file in the
    same directory, flushed and fsynced, then renamed over ``path``. A reader sees the
    previous content or the new one, never a partial file."""
    tmp = f"{path}.tmp-{os.getpid()}"
    try:
        with open(tmp, "x") as f:
            json.dump(obj, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def generate_manifest(config, params_path=None, include_calibration=True):
    """Generate a complete experiment manifest dict.

    config: dict of run configuration values (from runner environment).
    params_path: path to the parameter file. If None, uses config['params_file']
                 or falls back to 'data/vdf_params.txt'.
    include_calibration: whether to include calibration provenance fields.
    """
    import time as _time

    if params_path is None:
        params_path = config.get("params_file", "data/vdf_params.txt")

    fp = fingerprint_params(params_path)

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "experiment_type": config.get("experiment_type", "accumulation"),
        "selector_mode": config["selector_mode"],
        "protocol_mode": config.get("protocol_mode", "split"),
        "run_id": config["run_id"],
        "fixed_t": config.get("fixed_t", config.get("base_t")),
        "base_t": config.get("base_t", config.get("fixed_t")),
        "max_pending": config.get("max_pending", 10000),
        "pending_ttl": config.get("pending_ttl", 900),
        "growth_model": config.get("growth_model", "constant"),
        "max_conn": config.get("max_conn", 5),
        "window": config.get("window", 60),
        "hold_time": config.get("hold_time", 0),
        "metrics_interval": config.get("metrics_interval", 5),
        "legit_count": config.get("legit_count", 100),
        "legit_interval": config.get("legit_interval", 3),
        "legit_jitter": config.get("legit_jitter", 0.1),
        "attack_count": config.get("attack_count", 500),
        "attack_interval": config.get("attack_interval", 0.5),
        "attack_jitter": config.get("attack_jitter", 0.1),
        "warmup_secs": config.get("warmup_secs", 30),
        "grace_secs": config.get("grace_secs", 10),
        "seed": config.get("seed", 42),
        "record_lists": config.get("record_lists", "off"),
        "timestamp_utc": config.get(
            "timestamp_utc",
            _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime()),
        ),
        "params_file": params_path,
        "params_sha256": fp["sha256"],
        "params_modulus_bits": fp["modulus_bits"],
        "params_decimal_digits": fp["decimal_digits"],
    }

    rev = config.get("repo_revision") or get_repo_revision(config.get("repo_root"))
    manifest["repo_revision"] = rev if rev else ""

    for field in OPTIONAL_PROVENANCE_FIELDS:
        if field in config:
            manifest[field] = config[field]

    if include_calibration:
        cal_fields = [
            "calibration_commit",
            "calibration_record_path",
            "calibration_record_sha256",
            "calibration_samples_path",
            "calibration_samples_sha256",
            "calibration_measurement_mode",
            "calibration_concurrency_level",
        ]
        for field in cal_fields:
            if field in config:
                manifest[field] = config[field]

    manifest["configuration_id"] = compute_configuration_id(manifest)

    return manifest


def validate_manifest_schema(manifest):
    """Check that a manifest has required fields with correct types.

    Returns a list of (field, issue) tuples. Empty list means valid.
    """
    issues = []
    for field, expected_type in REQUIRED_MANIFEST_FIELDS.items():
        if field not in manifest:
            issues.append((field, "missing"))
        elif not isinstance(manifest[field], expected_type):
            issues.append((
                field,
                f"expected {expected_type}, got {type(manifest[field]).__name__}",
            ))

    if "params_sha256" in manifest:
        v = manifest["params_sha256"]
        if not isinstance(v, str) or len(v) != 64 or not all(
            c in "0123456789abcdef" for c in v
        ):
            issues.append(("params_sha256", "not a 64-char lowercase hex string"))

    # repo_revision format is validated by the domain-specific check in
    # validate_split_run.py (REPOSITORY_REVISION_MALFORMED), not here.

    if "configuration_id" in manifest:
        v = manifest["configuration_id"]
        if not isinstance(v, str) or len(v) != 64 or not all(
            c in "0123456789abcdef" for c in v
        ):
            issues.append(("configuration_id", "not a 64-char lowercase hex string"))

    return issues
