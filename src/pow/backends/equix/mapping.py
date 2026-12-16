"""Pure, native-free Equi-X arithmetic and record validation (plan sections 7.2, 10.5, 11.2).

Calibration-payload schema validation, the ``W -> E`` mapping, local exact
round-half-up, the exact effort pass probability and record-analysis helpers.
The mapping uses the time model of owner decision C (E8): an expected one-worker
solve time of ``solve_overhead_s + E / r_sol_per_s``; a payload without
``solve_overhead_s`` has no overhead (plan 10.5).
Imports only the standard library and ``src.pow.backends.base``; never
``ctypes``, a sibling module or the package initializer by name, so an analysis
host without the native library can import it by file path.
"""

import re
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Mapping

from src.pow.backends.base import CalibrationError

CONSTRUCTION = "effort-v1"
NATIVE_EFFORT_UNIT = "equix-solution"
SOLUTION_REPRESENTATION = "u16le-x8"
LIBRARY_NAME = "equix"
CONTEXT_REUSE_POLICY = "one-per-worker-persistent"
HASHX_MODES = ("interpreted", "compiled")
NONCE_BYTES = 16
SOLUTION_BYTES = 16
EFFORT_BITS = 32
U32_MAX = 2 ** 32 - 1
UINT64_MAX = 2 ** 64 - 1
INITIAL_EFFORT_LIMIT = 2 ** 20  # decision 31.33 (initial safety and operational limit)
R_SOL_MAX = Fraction(10 ** 9)
C_VDF_MAX = Fraction(1)
SOLVE_OVERHEAD_MAX = Fraction(1)
NATIVE_CALL_ERROR = "NativeCallError"

# Section 11.2: the exact backend_payload key set (unknown keys are rejected).
PAYLOAD_KEYS = frozenset({
    "construction", "native_effort_unit", "c_vdf_s_per_squaring", "vdf_reference",
    "r_sol_per_s", "r_sol_stats", "solve_ms_median", "solve_ms_p90",
    "solutions_per_solve_mean", "zero_solution_rate", "challenge_invalid_rate",
    "verify_us_median", "verify_us_p90", "effort_test_us_median", "effort_check",
    "context_init_ms", "context_reuse_policy", "memory", "library", "runtime", "abi",
    "effort_limit", "cpu_features", "nonce_bytes", "solution_bytes", "effort_bits",
    "warmup_samples", "measured_samples", "timeout_policy", "native_thread_count",
    "failure_rate",
})
# Owner decision C (E8): the fixed per-solve overhead of the time model. Optional, so a record
# written before it keeps the overhead-free mapping of plan 10.5.
OPTIONAL_PAYLOAD_KEYS = frozenset({"solve_overhead_s"})
LIBRARY_KEYS = frozenset({"name", "upstream", "tag", "commit", "hashx_commit", "so_sha256",
                          "compiler", "cflags", "hashx_salt", "hashx_size", "block_mode"})
# Probe provenance the E6 probe writes into ``library`` (F-07): optional and informational
# only, never compared with the runtime (8.6) and never read to configure it (7.2).
LIBRARY_OPTIONAL_KEYS = frozenset({"library_path", "library_path_source", "abi_revision"})
RUNTIME_KEYS = frozenset({"hashx_mode", "hugepages", "worker_count_probe", "ctypes",
                          "python", "start_method"})
ABI_KEYS = frozenset({"revision", "solution_representation"})
# Section 11.2 names these fields without pinning their inner structure (decision of
# 2026-09-23, item 1.4): presence and container type only.
_MAPPING_FIELDS = ("vdf_reference", "r_sol_stats", "effort_check", "memory", "timeout_policy")
_DECIMAL_FIELDS = ("solve_ms_median", "solve_ms_p90", "solutions_per_solve_mean",
                   "zero_solution_rate", "challenge_invalid_rate", "verify_us_median",
                   "verify_us_p90", "effort_test_us_median", "context_init_ms", "failure_rate")
# Plan 23.4 (N-07): null marks a rate the probe did not measure (the reason is in the
# record's measurement.unmeasured_rates); the loader refuses null in an experimental record.
_UNMEASURED_DECIMAL_FIELDS = ("challenge_invalid_rate",)
_COUNT_FIELDS = ("warmup_samples", "measured_samples", "native_thread_count")

_DECIMAL_RE = re.compile(r"^[0-9]+(\.[0-9]+)?$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CPU_FEATURE_RE = re.compile(r"^[a-z0-9_]+$")


@dataclass(frozen=True)
class EquixCalibration:
    r_sol_per_s: str
    c_vdf_s_per_squaring: str
    effort_limit: int
    library_so_sha256: str
    library_commit: str
    library_hashx_commit: str
    hashx_mode: str
    hugepages: bool
    abi_revision: str
    solution_representation: str
    cpu_features: tuple
    solve_overhead_s: str = "0"


@dataclass(frozen=True)
class EquixWork:
    effort: int
    intended_expected_solutions: int


# --- exact arithmetic ---------------------------------------------------------

def round_half_up(value: Fraction) -> int:
    """``floor(x + 1/2)`` for a non-negative ``Fraction``, integer arithmetic only."""
    value = Fraction(value)
    if value < 0:
        raise ValueError("round_half_up needs a non-negative value")
    n, d = value.numerator, value.denominator
    return (2 * n + d) // (2 * d)


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def p_effort(effort: int) -> Fraction:
    """Exact probability that a uniform 32-bit ``R`` passes ``R * E <= 2^32 - 1``."""
    if not _is_int(effort) or not (1 <= effort <= U32_MAX):
        raise ValueError(f"effort must be an int in [1, 2^32 - 1], got {effort!r}")
    return Fraction(U32_MAX // effort + 1, 2 ** 32)


def effort_passes(r_value: int, effort: int) -> bool:
    """The construction-A effort rule: pass iff ``R * E <= 2^32 - 1``."""
    return r_value * effort <= U32_MAX


def expected_solve_time(effort: int, calibration: EquixCalibration) -> Fraction:
    """The modelled one-worker solve time ``solve_overhead_s + E / r_sol_per_s`` (seconds)."""
    return Fraction(calibration.solve_overhead_s) + Fraction(effort) / Fraction(calibration.r_sol_per_s)


def effort_for_work(work_param: int, calibration: EquixCalibration) -> EquixWork:
    """The integer E whose modelled time ``solve_overhead_s + E / r_sol`` is nearest
    ``t* = W * c_vdf`` (the D3 rounding, ties up, at least 1):
    ``E = max(1, round_half_up((W * c_vdf - solve_overhead_s) * r_sol))``. Without an
    overhead this is plan 10.5's ``round_half_up(W * c_vdf * r_sol)``. Fails closed above
    the limit."""
    if not _is_int(work_param) or not (1 <= work_param <= UINT64_MAX):
        raise ValueError(f"work_param must be an int in [1, 2^64 - 1], got {work_param!r}")
    if not isinstance(calibration, EquixCalibration):
        raise ValueError("calibration must be an EquixCalibration")
    limit = calibration.effort_limit
    if not _is_int(limit) or not (1 <= limit <= U32_MAX):
        raise ValueError("calibration effort_limit out of range")
    t_star = work_param * Fraction(calibration.c_vdf_s_per_squaring)
    x = (t_star - Fraction(calibration.solve_overhead_s)) * Fraction(calibration.r_sol_per_s)
    effort = max(1, round_half_up(max(x, Fraction(0))))
    if effort > limit:
        raise ValueError(f"effort {effort} exceeds the calibration effort_limit {limit}")
    return EquixWork(effort=effort, intended_expected_solutions=effort)


# --- payload validation (pure part of validate_calibration) --------------------

def _decimal(payload, key, *, high=None, positive=False) -> Fraction:
    raw = payload[key]
    if not isinstance(raw, str) or not _DECIMAL_RE.match(raw):
        raise CalibrationError(f"{key} must be a decimal string, got {raw!r}")
    value = Fraction(raw)
    if positive and value <= 0:
        raise CalibrationError(f"{key} must be > 0, got {raw}")
    if high is not None and value > high:
        raise CalibrationError(f"{key} must be <= {high}, got {raw}")
    return value


def _sub_mapping(payload, key, keys, optional=frozenset()) -> Mapping:
    value = payload[key]
    if not isinstance(value, Mapping):
        raise CalibrationError(f"{key} must be a JSON object")
    found = set(value)
    missing, unknown = keys - found, found - keys - optional
    if missing or unknown:
        raise CalibrationError(
            f"{key} keys differ: missing {sorted(missing)}, unknown {sorted(unknown)}")
    return value


def _hex(value, regex, what) -> str:
    if not isinstance(value, str) or not regex.match(value):
        raise CalibrationError(f"{what} must be lowercase hex of the documented length")
    return value


def validate_payload(payload: Mapping[str, Any]) -> EquixCalibration:
    """Validate an Equi-X ``backend_payload`` (plan 7.2 part 1); ``CalibrationError`` only."""
    if not isinstance(payload, Mapping):
        raise CalibrationError("backend_payload must be a mapping")
    found = set(payload)
    missing, unknown = PAYLOAD_KEYS - found, found - PAYLOAD_KEYS - OPTIONAL_PAYLOAD_KEYS
    if missing or unknown:
        raise CalibrationError(
            f"backend_payload keys differ: missing {sorted(missing)}, unknown {sorted(unknown)}")
    if payload["construction"] != CONSTRUCTION:
        raise CalibrationError(f"construction must be {CONSTRUCTION!r}")
    if payload["native_effort_unit"] != NATIVE_EFFORT_UNIT:
        raise CalibrationError(f"native_effort_unit must be {NATIVE_EFFORT_UNIT!r}")
    if payload["context_reuse_policy"] != CONTEXT_REUSE_POLICY:
        raise CalibrationError(f"context_reuse_policy must be {CONTEXT_REUSE_POLICY!r}")
    _decimal(payload, "r_sol_per_s", high=R_SOL_MAX, positive=True)
    _decimal(payload, "c_vdf_s_per_squaring", high=C_VDF_MAX, positive=True)
    for key in _DECIMAL_FIELDS:
        if key in _UNMEASURED_DECIMAL_FIELDS and payload[key] is None:
            continue
        _decimal(payload, key)
    overhead = "0"
    if "solve_overhead_s" in payload:
        _decimal(payload, "solve_overhead_s", high=SOLVE_OVERHEAD_MAX)
        overhead = payload["solve_overhead_s"]
    for key in _MAPPING_FIELDS:
        if not isinstance(payload[key], Mapping):
            raise CalibrationError(f"{key} must be a JSON object")
    for key in _COUNT_FIELDS:
        if not _is_int(payload[key]) or payload[key] < 0:
            raise CalibrationError(f"{key} must be a non-negative int")
    library = _sub_mapping(payload, "library", LIBRARY_KEYS, LIBRARY_OPTIONAL_KEYS)
    if library["name"] != LIBRARY_NAME:
        raise CalibrationError(f"library.name must be {LIBRARY_NAME!r}")
    _hex(library["commit"], _HEX40_RE, "library.commit")
    _hex(library["hashx_commit"], _HEX40_RE, "library.hashx_commit")
    _hex(library["so_sha256"], _HEX64_RE, "library.so_sha256")
    for key in sorted(LIBRARY_OPTIONAL_KEYS & set(library)):
        if not isinstance(library[key], str) or not library[key]:
            raise CalibrationError(f"library.{key} must be a non-empty string")
    runtime = _sub_mapping(payload, "runtime", RUNTIME_KEYS)
    if runtime["hashx_mode"] not in HASHX_MODES:
        raise CalibrationError(f"runtime.hashx_mode must be one of {list(HASHX_MODES)}")
    if not isinstance(runtime["hugepages"], bool):
        raise CalibrationError("runtime.hugepages must be a boolean")
    abi = _sub_mapping(payload, "abi", ABI_KEYS)
    if not isinstance(abi["revision"], str) or not abi["revision"]:
        raise CalibrationError("abi.revision must be a non-empty string")
    if abi["solution_representation"] != SOLUTION_REPRESENTATION:
        raise CalibrationError(f"abi.solution_representation must be {SOLUTION_REPRESENTATION!r}")
    if "abi_revision" in library and library["abi_revision"] != abi["revision"]:
        raise CalibrationError("library.abi_revision must equal abi.revision")
    for key, expected in (("solution_bytes", SOLUTION_BYTES), ("nonce_bytes", NONCE_BYTES),
                          ("effort_bits", EFFORT_BITS)):
        if not _is_int(payload[key]) or payload[key] != expected:
            raise CalibrationError(f"{key} must be {expected}")
    limit = payload["effort_limit"]
    if not _is_int(limit) or not (1 <= limit <= U32_MAX):
        raise CalibrationError("effort_limit must be an int in [1, 2^32 - 1]")
    features = payload["cpu_features"]
    if (not isinstance(features, (list, tuple)) or not features
            or not all(isinstance(f, str) and _CPU_FEATURE_RE.match(f) for f in features)):
        raise CalibrationError("cpu_features must be a non-empty list of lowercase tokens")
    return EquixCalibration(
        r_sol_per_s=payload["r_sol_per_s"],
        c_vdf_s_per_squaring=payload["c_vdf_s_per_squaring"],
        effort_limit=limit,
        library_so_sha256=library["so_sha256"],
        library_commit=library["commit"],
        library_hashx_commit=library["hashx_commit"],
        hashx_mode=runtime["hashx_mode"],
        hugepages=runtime["hugepages"],
        abi_revision=abi["revision"],
        solution_representation=abi["solution_representation"],
        cpu_features=tuple(features),
        solve_overhead_s=overhead,
    )


# --- record-analysis helpers ---------------------------------------------------

_D5_ERROR_CLASSES = ("worker_failure", "native_unavailable", "native_alloc",
                     "native_unsupported", "internal")


def invariant_d5(records) -> tuple:
    """``(ok, details)`` for invariant 20.5 D5 over the client records of an official run.

    A record violates D5 when its ``backend_metrics.error_class`` is one of the
    D5 classes, or when its ``backend_metrics.worker_exception_classes`` contains
    ``"NativeCallError"`` whatever its outcome (decision D-M1). ``details`` names
    every violating record by position and ``handle_digest``, deterministically.
    """
    violations = []
    for position, record in enumerate(records):
        metrics = record.get("backend_metrics") or {}
        error_class = metrics.get("error_class")
        if error_class in _D5_ERROR_CLASSES:
            violations.append(f"record {position} ({record.get('handle_digest')}): "
                              f"error_class={error_class}")
        if NATIVE_CALL_ERROR in (metrics.get("worker_exception_classes") or ()):
            violations.append(f"record {position} ({record.get('handle_digest')}): "
                              f"worker_exception_classes contains {NATIVE_CALL_ERROR}")
    return (not violations, "; ".join(violations) if violations else "no D5 violation")
