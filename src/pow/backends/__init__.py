"""PoW backend registry and explicit re-exports of the generic contract.

Three backend identifiers exist for every backend: the CLI name (the
``--backend`` value and registry key), the canonical backend name
(``backend.name``, written to records and logs) and the wire ID
(``backend.wire_id``, the token ``backend_id`` byte). The registry is keyed
by CLI name only; canonical name and wire ID are attributes of the backend
instance, defined in exactly one place each.
"""

import os
import pathlib
import re

from src.pow.backends.base import (
    BackendLifecycleError,
    BackendOptionError,
    CalibrationError,
    CancellationToken,
    ChallengeContext,
    NO_OPTIONS,
    PoWBackend,
    SolveResult,
    UnknownBackendError,
    UnsupportedBackendError,
    VerifyResult,
    ensure_json_safe,
    validate_backend_attributes,
)

__all__ = [
    "ARCHIVED_ARTIFACT_DIRS",
    "ARCHIVED_SUBDIRS",
    "ArchiveWriteRefused",
    "BACKEND_CALIBRATION_DIRS",
    "BACKEND_FROZEN_REGISTRIES",
    "BACKEND_PILOT_DIRS",
    "EQUIX_CALIBRATION_DIR",
    "EQUIX_DOCS_ROOT",
    "EQUIX_FROZEN_MD",
    "EQUIX_PILOT_DIR",
    "HASHCASH_ARCHIVE_CALIBRATION_DIR",
    "HASHCASH_ARCHIVE_FROZEN_MD",
    "HASHCASH_ARCHIVE_PILOT_DIR",
    "NEW_RUN_DIRS",
    "RECALIBRATION_ANCHOR_FILE",
    "RECALIBRATION_TAG",
    "FROZEN_VDF_DOCS_ROOTS",
    "VDF_RECALIBRATION_DIRS",
    "BACKEND_CLI_NAMES",
    "BACKEND_DOCS_ROOTS",
    "BACKEND_OUTPUT_ROOT_SLUGS",
    "BACKEND_RESULTS_ROOTS",
    "HASHCASH_CALIBRATION_DIR",
    "HASHCASH_DOCS_ROOT",
    "HASHCASH_FROZEN_MD",
    "HASHCASH_PILOT_DIR",
    "HASHCASH_RESULTS_ROOT",
    "LEGACY_DOCS_ROOTS",
    "POW_DOCS_ROOT",
    "POW_RESULTS_ROOT",
    "BackendLifecycleError",
    "BackendOptionError",
    "CalibrationError",
    "CancellationToken",
    "ChallengeContext",
    "NO_OPTIONS",
    "PoWBackend",
    "SolveResult",
    "UnknownBackendError",
    "UnsupportedBackendError",
    "VerifyResult",
    "ensure_json_safe",
    "get_backend",
    "archived_root_of",
    "archived_roots",
    "frozen_registry_path",
    "map_legacy_artifact_path",
    "parse_backend_options",
    "record_backend_options",
    "refuse_archive_write",
    "validate_backend_attributes",
]

# The ``--backend`` choices.
BACKEND_CLI_NAMES = ("hashcash", "equix")

# --- artifact roots ------------------------------------------------------------
# The single definition of where each backend's measurement artifacts live,
# relative to the repository root. The output-root guard of the server and the
# calibration/Pilot tooling import these; nothing else spells the paths.

POW_DOCS_ROOT = "docs/POW"
POW_RESULTS_ROOT = "experiments/results"

# Canonical backend name -> output-root slug under POW_RESULTS_ROOT.
BACKEND_OUTPUT_ROOT_SLUGS: dict = {"hashcash-sha256": "pow-hashcash", "equix-hashx": "pow-equix"}

# Canonical backend name -> committed artifact root under POW_DOCS_ROOT.
BACKEND_DOCS_ROOTS: dict = {"hashcash-sha256": f"{POW_DOCS_ROOT}/hashcash",
                            "equix-hashx": f"{POW_DOCS_ROOT}/equix"}

# Canonical backend name -> run-output root under POW_RESULTS_ROOT.
BACKEND_RESULTS_ROOTS: dict = {name: f"{POW_RESULTS_ROOT}/{slug}"
                               for name, slug in BACKEND_OUTPUT_ROOT_SLUGS.items()}

# Pre-migration docs root -> current root (Q1 reversed 2026-10-01). The archived
# records under the current roots are byte-identical to their signed-off
# versions and still cite the old paths; readers translate them with
# map_legacy_artifact_path. The guard refuses every legacy root.
LEGACY_DOCS_ROOTS: dict = {"docs/pow-hashcash": BACKEND_DOCS_ROOTS["hashcash-sha256"],
                           "docs/pow-equix": BACKEND_DOCS_ROOTS["equix-hashx"]}

# The pre-migration records: these subfolders of every backend docs root are an
# archive, byte-identical to their signed-off versions. Nothing writes into them,
# whatever path a caller passes (the server guard and refuse_archive_write).
ARCHIVED_SUBDIRS = ("calibration", "memory", "pilot", "readiness")
ARCHIVED_ARTIFACT_DIRS = tuple(f"{root}/{sub}" for root in BACKEND_DOCS_ROOTS.values()
                               for sub in ARCHIVED_SUBDIRS)

# New runs (the 2026-10 recalibration) write to fresh folders next to the archive.
RECALIBRATION_TAG = "2026-10"
BACKEND_CALIBRATION_DIRS: dict = {name: f"{root}/calibration-{RECALIBRATION_TAG}"
                                  for name, root in BACKEND_DOCS_ROOTS.items()}
BACKEND_PILOT_DIRS: dict = {name: f"{root}/pilot-{RECALIBRATION_TAG}"
                            for name, root in BACKEND_DOCS_ROOTS.items()}
NEW_RUN_DIRS = tuple(BACKEND_CALIBRATION_DIRS.values()) + tuple(BACKEND_PILOT_DIRS.values())
# VDF side of the recalibration (Experiment 1 Lclient calibration, run with an
# explicit --output-dir): the only VDF folder whose commits the recalibration
# ancestry list admits. It is not a backend root; the server guard does not
# allow PoW backends to write there.
VDF_RECALIBRATION_DIRS = (f"docs/calibration-{RECALIBRATION_TAG}",)
# The frozen VDF measurement data under docs/ (the docs/ entries of the server's
# FROZEN_OUTPUT_ROOTS): commits touching them fail the recalibration ancestry list.
FROZEN_VDF_DOCS_ROOTS = ("docs/asr-fpr", "docs/asr-fpr-pilot", "docs/mserver", "docs/calibration")

# Ancestry anchor of the new runs' records: a data file, not code, so the commit
# that sets it is admitted by the recalibration manifest (validate_record.ANCHORS).
RECALIBRATION_ANCHOR_FILE = f"{POW_DOCS_ROOT}/recalibration-anchor.json"

HASHCASH_DOCS_ROOT = BACKEND_DOCS_ROOTS["hashcash-sha256"]
HASHCASH_CALIBRATION_DIR = BACKEND_CALIBRATION_DIRS["hashcash-sha256"]
HASHCASH_PILOT_DIR = BACKEND_PILOT_DIRS["hashcash-sha256"]
HASHCASH_FROZEN_MD = f"{HASHCASH_CALIBRATION_DIR}/FROZEN.md"
HASHCASH_RESULTS_ROOT = BACKEND_RESULTS_ROOTS["hashcash-sha256"]
EQUIX_CALIBRATION_DIR = BACKEND_CALIBRATION_DIRS["equix-hashx"]
EQUIX_PILOT_DIR = BACKEND_PILOT_DIRS["equix-hashx"]
EQUIX_DOCS_ROOT = BACKEND_DOCS_ROOTS["equix-hashx"]

# Canonical backend name -> the FROZEN.md registry that load_calibration enforces for that
# backend's records unless the explicit test flag is given (owner decision D4, E8). Equi-X
# only: Hashcash's FROZEN.md files are enforced by its Pilot tooling (run_pilot, validate_run).
# Like HASHCASH_FROZEN_MD it sits next to the 2026-10 records (docs/POW/README.md layout rule).
EQUIX_FROZEN_MD = f"{EQUIX_CALIBRATION_DIR}/FROZEN.md"
BACKEND_FROZEN_REGISTRIES: dict = {"equix-hashx": EQUIX_FROZEN_MD}

# Archived Hashcash inputs and records (read-only): the policies, Pilot cell
# definitions and the FROZEN.md that lists hashcash-localdev-20260918-2.
HASHCASH_ARCHIVE_CALIBRATION_DIR = f"{HASHCASH_DOCS_ROOT}/calibration"
HASHCASH_ARCHIVE_PILOT_DIR = f"{HASHCASH_DOCS_ROOT}/pilot"
HASHCASH_ARCHIVE_FROZEN_MD = f"{HASHCASH_ARCHIVE_CALIBRATION_DIR}/FROZEN.md"

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]


class ArchiveWriteRefused(ValueError):
    """A write into an archived artifact folder or a legacy docs root."""


def archived_roots(repo_root=None) -> tuple:
    """Absolute archived folders and legacy docs roots, in deterministic order."""
    root = pathlib.Path(repo_root) if repo_root is not None else _REPO_ROOT
    return tuple(root / rel for rel in sorted((*ARCHIVED_ARTIFACT_DIRS, *LEGACY_DOCS_ROOTS)))


def archived_root_of(path, *, repo_root=None):
    """The archived folder or legacy root that holds ``path``, or ``None``.

    Compares path components of both the lexical and the resolved form, so
    ``..`` and symlinks are seen through.
    """
    p = pathlib.Path(os.fspath(path)).expanduser()
    forms = {p.absolute(), p.resolve(strict=False)}
    for root in archived_roots(repo_root):
        for r in sorted({root.absolute(), root.resolve(strict=False)}, key=str):
            if any(f == r or r in f.parents for f in forms):
                return r
    return None


def frozen_registry_path(backend_name, *, repo_root=None):
    """The absolute FROZEN.md registry of ``backend_name``'s records, or ``None``."""
    relative = BACKEND_FROZEN_REGISTRIES.get(backend_name)
    if relative is None:
        return None
    return (pathlib.Path(repo_root) if repo_root is not None else _REPO_ROOT) / relative


def refuse_archive_write(path, *, repo_root=None) -> None:
    """Raise ArchiveWriteRefused when ``path`` lies in an archived folder or a legacy root.

    Backend-neutral counterpart of the server's output-root guard for the tools
    that write records without it (make_record, FROZEN.md appends, Pilot
    promotion, the Equi-X probes). ``..`` and symlinks cannot reach the archive.
    """
    root = archived_root_of(path, repo_root=repo_root)
    if root is not None:
        raise ArchiveWriteRefused(
            f"{os.fspath(path)!r} is under the archived folder {root}; "
            f"new runs write to {', '.join(NEW_RUN_DIRS)}")


def map_legacy_artifact_path(reference: str) -> str:
    """Translate a repository-relative path under a legacy docs root to its current root.

    Path-component comparison: ``docs/pow-hashcashX/...`` is not under
    ``docs/pow-hashcash``. Any other string is returned unchanged.
    """
    for old, new in LEGACY_DOCS_ROOTS.items():
        if reference == old:
            return new
        if reference.startswith(old + "/"):
            return new + reference[len(old):]
    return reference

_OPTION_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Redaction rule of the ``--backend-option`` contract (plan section 14.6a): a
# value whose key contains one of these substrings (case-insensitive) is
# never written to a manifest, log or metrics file.
REDACTED_OPTION_KEY_SUBSTRINGS = ("key", "secret", "token", "password")
REDACTED_VALUE = "<redacted>"


def parse_backend_options(values) -> dict:
    """Parse repeated ``KEY=VALUE`` strings into an ordered ``dict[str, str]``.

    Shared by the server and client CLIs. Splits on the first ``=``; the key
    must match ``^[A-Za-z_][A-Za-z0-9_]*$``; the value is any string including
    the empty string, preserved verbatim; a duplicate key is an error; no
    type conversion is performed here (each backend owns that). Raises
    ``ValueError`` with the documented message; the CLIs map it to an
    argparse error (exit 2).
    """
    options: dict = {}
    for item in values or ():
        if not isinstance(item, str) or "=" not in item:
            raise ValueError("--backend-option expects KEY=VALUE")
        key, value = item.split("=", 1)
        if not _OPTION_KEY_RE.match(key):
            raise ValueError(f"invalid --backend-option key {key!r}")
        if key in options:
            raise ValueError(f"duplicate --backend-option key '{key}'")
        options[key] = value
    return options


def record_backend_options(options) -> dict:
    """The recordable form of a backend-options mapping (plan section 14.6a).

    Returns a new ``dict`` with keys in sorted order whose values are the
    canonical string form of each option (``str`` unchanged; ``bool`` as
    ``"true"``/``"false"``; ``int`` as its decimal string; ``None`` as
    ``"none"``); callables and every other non-scalar (Python-only test seams
    such as an injected ``hash_fn``) are omitted, never stringified. A value
    whose key contains ``key``, ``secret``, ``token`` or ``password``
    (case-insensitive) is written as ``"<redacted>"``. ``None`` maps to ``{}``.
    """
    recorded = {}
    if options is None:
        return recorded
    for key in sorted(options):
        if not isinstance(key, str):
            continue
        value = options[key]
        lowered = key.lower()
        if any(sub in lowered for sub in REDACTED_OPTION_KEY_SUBSTRINGS):
            recorded[key] = REDACTED_VALUE
            continue
        if isinstance(value, bool):
            recorded[key] = "true" if value else "false"
        elif isinstance(value, str):
            recorded[key] = value
        elif isinstance(value, int):
            recorded[key] = str(value)
        elif value is None:
            recorded[key] = "none"
        else:
            continue  # callable / object test seam: never recorded
    return recorded


def get_backend(cli_name, **options):
    """Resolve a CLI name to a constructed backend instance.

    The options mapping is forwarded to the backend constructor unchanged;
    the registry never interprets a key. Unknown names raise
    ``UnknownBackendError``. The Equi-X package is imported lazily, only when
    ``equix`` is selected; an ``ImportError`` of that import raises
    ``UnsupportedBackendError``, and every constructor exception propagates
    unchanged.
    """
    if cli_name == "hashcash":
        from src.pow.backends.hashcash.backend import HashcashBackend
        backend = HashcashBackend(**options)
    elif cli_name == "equix":
        try:
            from src.pow.backends.equix.backend import EquixBackend  # lazy: only when selected
        except ImportError as exc:
            raise UnsupportedBackendError(
                f"backend 'equix' is not importable: {type(exc).__name__}") from exc
        backend = EquixBackend(**options)
    else:
        raise UnknownBackendError(f"unknown backend {cli_name!r}")
    # Basic runtime attribute validation (section 7, layer 1). The caps are
    # the token payload cap and the framing solution cap.
    from src.pow.token import MAX_PAYLOAD_BYTES
    from src.pow.framing import MAX_SOLUTION_BYTES
    validate_backend_attributes(
        backend,
        max_payload_bytes=MAX_PAYLOAD_BYTES,
        max_solution_bytes=MAX_SOLUTION_BYTES,
    )
    return backend
