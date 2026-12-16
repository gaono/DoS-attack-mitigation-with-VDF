"""Calibration record loader: envelope validation, integrity, token digest.

There is one loader entry point, ``load_calibration(path, *, backend, ...)``.
It receives the constructed backend (never a name string), checks the
record's ``backend`` field against the canonical ``backend.name``, and calls
``backend.validate_calibration`` exactly once. It never measures and never
writes. For a backend with a frozen-record registry (``BACKEND_FROZEN_REGISTRIES``:
Equi-X, owner decision D4) it loads, without the explicit test flag, only a
record listed there as ``frozen`` with the file's sha256 and host class.
"""

import dataclasses
import hashlib
import hmac
import json
import re
import types
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from src.pow.backends import frozen_registry_path
from src.pow.backends.base import CalibrationError  # re-exported

__all__ = [
    "CALIBRATION_DIGEST_DOMAIN",
    "CALIBRATION_SCHEMA",
    "FROZEN_REGISTRY_COLUMNS",
    "FROZEN_REGISTRY_STATUSES",
    "MAX_CALIBRATION_FILE_BYTES",
    "CalibrationError",
    "CalibrationRecord",
    "calibration_digest",
    "canonical_json",
    "load_calibration",
    "read_frozen_registry",
    "require_frozen_record",
    "verify_integrity",
]

CALIBRATION_SCHEMA = "pow-calibration/v1"
CALIBRATION_DIGEST_DOMAIN = b"POW-CALIB/v1"

# Upper bound on a calibration file (bytes). Records are small JSON envelopes
# (raw samples live in a separate CSV referenced by path), so 1 MiB is ample
# for every approved record class; a larger file is refused before parsing so
# no partial untrusted content is ever accepted.
MAX_CALIBRATION_FILE_BYTES = 1_048_576

_REQUIRED_KEYS = frozenset({
    "schema", "calibration_id", "backend", "experimental", "label",
    "created_utc", "git_commit", "implementation_version", "hardware",
    "cpu_affinity", "measurement", "backend_payload", "raw_samples_path",
    "raw_samples_sha256", "integrity_sha256",
})
_CALIBRATION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# The frozen-record registry table (owner decision D4): the Hashcash FROZEN.md columns,
# with the record's host class in place of the Hashcash calibration sidecar pair. Append
# only; the latest row of a calibration_id is its status.
FROZEN_REGISTRY_COLUMNS = ("calibration_id", "record_path", "record_sha256",
                           "calibration_digest", "host_class", "raw_samples_availability",
                           "git_head_full", "utc", "status")
FROZEN_REGISTRY_STATUSES = ("candidate", "frozen", "rejected")
_TEST_FLAG = "the explicit test flag (allow_non_experimental, --allow-test-calibration)"


@dataclass(frozen=True)
class CalibrationRecord:
    schema: str
    calibration_id: str
    backend: str
    experimental: bool
    label: str
    created_utc: str
    git_commit: str
    implementation_version: Mapping
    hardware: Mapping
    cpu_affinity: Mapping
    measurement: Mapping
    backend_payload: Mapping
    backend_obj: Any
    raw_samples_path: Optional[str]
    raw_samples_sha256: Optional[str]
    integrity: bytes
    digest: bytes


def canonical_json(obj) -> bytes:
    """Canonical JSON: sorted keys, no insignificant whitespace, UTF-8, no NaN."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def verify_integrity(obj) -> bytes:
    """Return the 32-byte verified integrity value or raise ``CalibrationError``."""
    if not isinstance(obj, dict):
        raise CalibrationError("calibration record must be a JSON object")
    stored = obj.get("integrity_sha256")
    if not isinstance(stored, str) or not _HEX64_RE.match(stored):
        raise CalibrationError("integrity_sha256 must be 64 lowercase hex characters")
    without = {k: v for k, v in obj.items() if k != "integrity_sha256"}
    try:
        computed = hashlib.sha256(canonical_json(without)).digest()
    except (TypeError, ValueError) as exc:
        raise CalibrationError(f"record is not canonical-JSON serialisable: {exc}") from exc
    if not hmac.compare_digest(computed.hex(), stored):
        raise CalibrationError("calibration record integrity mismatch")
    return computed


def _u16_prefixed(text: str) -> bytes:
    data = text.encode("utf-8")
    return len(data).to_bytes(2, "big") + data


def _compute_digest(backend_name: str, calibration_id: str, integrity: bytes) -> bytes:
    return hashlib.sha256(
        CALIBRATION_DIGEST_DOMAIN
        + _u16_prefixed(backend_name)
        + _u16_prefixed(calibration_id)
        + integrity
    ).digest()[:16]


def calibration_digest(record: CalibrationRecord) -> bytes:
    """The 16-byte token-binding id computed once by the loader."""
    if not isinstance(record, CalibrationRecord):
        raise TypeError("calibration_digest expects a CalibrationRecord")
    return record.digest


def _is_immutable_backend_obj(obj) -> bool:
    if obj is None:
        return False
    if isinstance(obj, (dict, list, set, bytearray)):
        return False
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return bool(getattr(type(obj), "__dataclass_params__").frozen)
    if isinstance(obj, tuple):
        return True
    return False


def _read_only(mapping: dict) -> Mapping:
    return types.MappingProxyType(dict(mapping))


def _read_record(path):
    """``(raw bytes, parsed object)`` of a calibration file: bounded read, JSON object."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_CALIBRATION_FILE_BYTES + 1)
    except OSError as exc:
        raise CalibrationError(f"cannot read calibration file {path!s}: {exc}") from exc
    if len(raw) > MAX_CALIBRATION_FILE_BYTES:
        raise CalibrationError(
            f"calibration file {path!s} exceeds {MAX_CALIBRATION_FILE_BYTES} bytes")
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CalibrationError(f"calibration file is not valid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise CalibrationError("calibration record must be a JSON object")
    return raw, obj


def read_frozen_registry(path) -> list:
    """The rows of a FROZEN.md registry table in file order; a missing file has none."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as exc:
        raise CalibrationError(f"cannot read the frozen-record registry {path!s}: {exc}") from exc
    rows = []
    for line in lines:
        cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
        if len(cells) == len(FROZEN_REGISTRY_COLUMNS) and cells[-1] in FROZEN_REGISTRY_STATUSES:
            rows.append(dict(zip(FROZEN_REGISTRY_COLUMNS, cells)))
    return rows


def _require_listed(registry, calibration_id, record_sha256, host_class) -> None:
    """Raise unless the latest registry row of ``calibration_id`` is ``frozen`` with this
    sha256 and host class (the Hashcash RECORD_NOT_FROZEN / FROZEN_HASH_MISMATCH rule)."""
    rows = [r for r in read_frozen_registry(registry) if r["calibration_id"] == calibration_id]
    row = rows[-1] if rows else None
    if row is None or row["status"] != "frozen":
        state = "not listed" if row is None else f"listed {row['status']!r}, not 'frozen',"
        raise CalibrationError(
            f"calibration record {calibration_id!r} (sha256 {record_sha256}) is {state} in the "
            f"frozen-record registry {registry}; only {_TEST_FLAG} loads it")
    if row["record_sha256"] != record_sha256:
        raise CalibrationError(
            f"calibration record {calibration_id!r} is listed frozen in {registry} with "
            f"record_sha256 {row['record_sha256']}, but the file has sha256 {record_sha256}")
    if row["host_class"] != host_class:
        raise CalibrationError(
            f"calibration record {calibration_id!r} states host class {host_class!r}, but "
            f"{registry} lists it with host class {row['host_class']!r}")


def _host_class(obj):
    measurement = obj.get("measurement")
    return measurement.get("host_class") if isinstance(measurement, dict) else None


def require_frozen_record(path, backend_name) -> None:
    """Raise ``CalibrationError`` unless the record file at ``path`` is listed frozen in
    ``backend_name``'s registry; a backend without a registry needs no listing."""
    registry = frozen_registry_path(backend_name)
    if registry is None:
        return
    raw, obj = _read_record(path)
    _require_listed(registry, obj.get("calibration_id"), hashlib.sha256(raw).hexdigest(),
                    _host_class(obj))


def load_calibration(path, *, backend, allow_non_experimental: bool = False) -> CalibrationRecord:
    # Step 1: read (bounded) and parse.
    raw, obj = _read_record(path)

    # Step 2: integrity.
    integrity = verify_integrity(obj)

    # Step 3: generic envelope validation.
    keys = set(obj.keys())
    unknown = keys - _REQUIRED_KEYS
    if unknown:
        raise CalibrationError(f"unknown top-level keys: {sorted(unknown)}")
    missing = _REQUIRED_KEYS - keys
    if missing:
        raise CalibrationError(f"missing top-level keys: {sorted(missing)}")
    if obj["schema"] != CALIBRATION_SCHEMA:
        raise CalibrationError(f"unknown schema {obj['schema']!r}")
    cal_id = obj["calibration_id"]
    if not isinstance(cal_id, str) or not _CALIBRATION_ID_RE.match(cal_id):
        raise CalibrationError("calibration_id must match [A-Za-z0-9._-]{1,64}")
    experimental = obj["experimental"]
    if not isinstance(experimental, bool):
        raise CalibrationError("experimental must be a boolean")
    if experimental is False and not allow_non_experimental:
        raise CalibrationError(
            "non-experimental calibration record refused (allow_non_experimental is False)"
        )
    for key in ("label", "created_utc", "git_commit"):
        if not isinstance(obj[key], str):
            raise CalibrationError(f"{key} must be a string")
    for key in ("implementation_version", "hardware", "cpu_affinity", "measurement",
                "backend_payload"):
        if not isinstance(obj[key], dict):
            raise CalibrationError(f"{key} must be a JSON object")
    # N-07: null marks an unmeasured value, allowed only in a non-experimental (pilot/test)
    # record; an experimental record, the only kind loadable without the flag, has none.
    unmeasured = sorted(k for k, v in obj["backend_payload"].items() if v is None)
    if experimental and unmeasured:
        raise CalibrationError(
            f"experimental calibration record carries unmeasured (null) backend_payload "
            f"values: {unmeasured}")
    backend_field = obj["backend"]
    if not isinstance(backend_field, str) or not backend_field:
        raise CalibrationError("backend must be a non-empty string")
    rsp = obj["raw_samples_path"]
    rss = obj["raw_samples_sha256"]
    if (rsp is None) != (rss is None):
        raise CalibrationError("raw_samples_path and raw_samples_sha256 must both be null or both set")
    if rsp is not None:
        if not isinstance(rsp, str) or not rsp:
            raise CalibrationError("raw_samples_path must be a non-empty string")
        if not isinstance(rss, str) or not _HEX64_RE.match(rss):
            raise CalibrationError("raw_samples_sha256 must be 64 lowercase hex characters")
    elif experimental:
        raise CalibrationError("experimental records require raw_samples_path and raw_samples_sha256")

    # Step 4: backend identity (canonical name; the CLI name never matches).
    expected_name = getattr(backend, "name", None)
    if backend_field != expected_name:
        raise CalibrationError(
            f"calibration record backend '{backend_field}' != expected '{expected_name}'"
        )

    # Step 4b (owner decision D4): a backend with a frozen-record registry loads only a
    # record listed there as frozen, unless the explicit test flag is given.
    if not allow_non_experimental:
        registry = frozen_registry_path(backend_field)
        if registry is not None:
            _require_listed(registry, cal_id, hashlib.sha256(raw).hexdigest(), _host_class(obj))

    # Step 5: backend payload validation, exactly once.
    payload_view = _read_only(obj["backend_payload"])
    try:
        backend_obj = backend.validate_calibration(payload_view)
    except CalibrationError:
        raise
    except Exception as exc:  # contract violation: wrap
        raise CalibrationError(
            f"backend.validate_calibration raised {type(exc).__name__}: {exc}"
        ) from exc
    if not _is_immutable_backend_obj(backend_obj):
        raise CalibrationError(
            "backend.validate_calibration must return an immutable object "
            f"(frozen dataclass or tuple), got {type(backend_obj).__name__}"
        )

    # Step 6: token-binding digest, only after steps 2-5 succeeded.
    digest = _compute_digest(backend_field, cal_id, integrity)

    # Step 7: frozen record.
    return CalibrationRecord(
        schema=obj["schema"],
        calibration_id=cal_id,
        backend=backend_field,
        experimental=experimental,
        label=obj["label"],
        created_utc=obj["created_utc"],
        git_commit=obj["git_commit"],
        implementation_version=_read_only(obj["implementation_version"]),
        hardware=_read_only(obj["hardware"]),
        cpu_affinity=_read_only(obj["cpu_affinity"]),
        measurement=_read_only(obj["measurement"]),
        backend_payload=payload_view,
        backend_obj=backend_obj,
        raw_samples_path=rsp,
        raw_samples_sha256=rss,
        integrity=integrity,
        digest=digest,
    )
