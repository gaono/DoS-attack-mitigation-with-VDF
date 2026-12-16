"""Backend-neutral PoW contract: Protocol, dataclasses, exceptions.

This module owns no registry, imports no backend, performs no arithmetic and
knows nothing about any specific puzzle. ``backend_work`` objects and
``backend_calibration`` objects are opaque here.
"""

import json
import types
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Protocol, runtime_checkable


# --- Exceptions ---------------------------------------------------------------

class UnknownBackendError(ValueError):
    """The CLI name is not a registered backend name."""


class UnsupportedBackendError(RuntimeError):
    """A registered backend cannot be constructed on this host."""


class CalibrationError(ValueError):
    """A calibration record failed loading, integrity or validation."""


class BackendOptionError(ValueError):
    """A backend option was syntactically or semantically invalid before any probe."""


class BackendLifecycleError(RuntimeError):
    """``start()`` failed after cleaning up every partially acquired resource."""


# --- Immutable solve-options default ---------------------------------------------

NO_OPTIONS: Mapping[str, str] = types.MappingProxyType({})


# --- Frozen result / context dataclasses ---------------------------------------

@dataclass(frozen=True)
class ChallengeContext:
    handle: str
    challenge_id: bytes
    work_param: int
    challenge_payload: bytes


@runtime_checkable
class CancellationToken(Protocol):
    """Backend-neutral cancellation interface; only ``is_set()`` is required."""

    def is_set(self) -> bool: ...


@dataclass(frozen=True)
class SolveResult:
    solution_payload: Optional[bytes]
    outcome: str
    solve_wall_s: float
    solve_cpu_s: Optional[float]
    workers: int
    attempts_total: Optional[int]
    backend_metrics: dict


@dataclass(frozen=True)
class VerifyResult:
    valid: bool
    reason: str
    backend_verify_s: float
    backend_metrics: dict


# --- The nine-member backend Protocol ------------------------------------------

@runtime_checkable
class PoWBackend(Protocol):
    name: str
    wire_id: int
    challenge_payload_max_bytes: int
    solution_max_bytes: int

    def validate_calibration(self, payload: Mapping[str, Any]) -> Any: ...

    def work_params(self, work_param: int, backend_calibration: Any) -> Any: ...

    def build_challenge_payload(self, challenge_id: bytes, backend_work: Any) -> bytes: ...

    def decode_solution(self, solution_payload: bytes) -> Any: ...

    def solve(self, ctx: ChallengeContext, backend_work: Any, *,
              workers: int,
              deadline_monotonic: Optional[float],
              cancel: Optional[CancellationToken] = None,
              options: Mapping[str, str] = NO_OPTIONS) -> SolveResult: ...

    def verify(self, ctx: ChallengeContext, backend_work: Any,
               solution_payload: bytes) -> VerifyResult: ...

    def start(self) -> None: ...

    def close(self) -> None: ...

    def lifecycle_summary(self) -> dict: ...


# --- Helpers --------------------------------------------------------------------

def _check_str_keys(obj: Any, where: str) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise TypeError(
                    f"{where}: mapping key {key!r} is not a str"
                )
            _check_str_keys(value, where)
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            _check_str_keys(value, where)


def ensure_json_safe(obj: Any, *, where: str) -> None:
    """Raise ``TypeError`` unless ``obj`` is JSON-serialisable with str keys.

    ``json.dumps(obj, allow_nan=False)`` must succeed and every mapping key at
    any depth must be a ``str``. Used by the client, the server and the tests
    to validate ``backend_metrics`` and ``lifecycle_summary()``.
    """
    if not isinstance(obj, (dict, list, tuple, str, int, float, bool, type(None))):
        raise TypeError(f"{where}: {type(obj).__name__} is not JSON-safe")
    _check_str_keys(obj, where)
    try:
        json.dumps(obj, allow_nan=False)
    except (TypeError, ValueError, OverflowError) as exc:
        raise TypeError(f"{where}: not JSON-safe: {exc}") from exc


def validate_backend_attributes(backend: Any, *, max_payload_bytes: int,
                                max_solution_bytes: int) -> None:
    """Basic runtime attribute validation of a backend instance.

    Checks only that the object satisfies the Protocol structurally and that
    its identity/limit attributes have the documented types and ranges; it
    does not check method signatures or behaviour (those are covered by the
    contract tests).
    """
    if not isinstance(backend, PoWBackend):
        raise TypeError(
            f"backend {type(backend).__name__} does not satisfy PoWBackend"
        )
    name = getattr(backend, "name", None)
    if not isinstance(name, str) or not name:
        raise TypeError("backend.name must be a non-empty str")
    wire_id = getattr(backend, "wire_id", None)
    if isinstance(wire_id, bool) or not isinstance(wire_id, int) or not (1 <= wire_id <= 255):
        raise ValueError(f"backend.wire_id must be an int in [1, 255], got {wire_id!r}")
    for attr, cap in (("challenge_payload_max_bytes", max_payload_bytes),
                      ("solution_max_bytes", max_solution_bytes)):
        value = getattr(backend, attr, None)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"backend.{attr} must be a non-negative int, got {value!r}")
        if value > cap:
            raise ValueError(f"backend.{attr} ({value}) exceeds the cap {cap}")
