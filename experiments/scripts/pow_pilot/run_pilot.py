"""Local/target Pilot orchestrator (plan sections 20, 23, 27; phase C5).

Consumes ONLY a calibration record listed ``frozen`` in ``FROZEN.md`` and never
writes under a calibration root: a Pilot observation is never a calibration
input. One server and one client process per Hashcash cell, cells and
invocations strictly sequential, process-tree allowed CPU sets applied with
``taskset`` (no per-worker pinning exists or is claimed), a ``/proc`` sampler
running in a runner thread (so that no sampler child is ever reaped inside a
``RUSAGE_CHILDREN`` interval), and the UNCHANGED VDF stack for control cells.
"""

import argparse
import base64
import csv
import hashlib
import json
import os
import pathlib
import re
import resource
import signal
import socket
import subprocess
import sys
import threading
import time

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
    compat_check, run_vdf_cvdf, validate_record)
from experiments.scripts.pow_pilot import environment, hashes, manifest as manifest_mod  # noqa: E402
from src.pow.backends.hashcash.backend import HashcashBackend  # noqa: E402
from src.pow.calibration import CalibrationError  # noqa: E402
from src.pow.backends import (  # noqa: E402
    HASHCASH_ARCHIVE_FROZEN_MD, HASHCASH_DOCS_ROOT, HASHCASH_FROZEN_MD, map_legacy_artifact_path)
from src.pow.server import OutputRootRefused, check_output_path  # noqa: E402

CELLS_SCHEMA_FAMILY = "pow-pilot-cells"
TIMEOUT_POLICY_SCHEMA_FAMILY = "pow-pilot-timeout-policy"
PROFILE_SCHEMA_FAMILY = "pow-pilot-profile"
RUN_MANIFEST_SCHEMA_FAMILY = "pow-pilot-run"
CELL_KINDS = ("hashcash", "failure", "vdf-control")
FAILURE_MODES = ("deadline", "wrong-nonce", "killed-worker")
CELL_DIRS = {"hashcash": "cells", "failure": "failure_paths", "vdf-control": "vdf_control"}
# Each cell's servers write their logs here (--logs-dir), never to <repo>/logs.
SERVER_LOGS_DIR = "server_logs"
RUN_TYPES = {"hashcash": "pilot", "failure": "failure-path", "vdf-control": "vdf-control"}
SAMPLER_INTERVAL_S = 0.05
SAMPLE_HEADER = ("ts_unix", "pid", "ppid", "role", "comm", "stage", "utime_ticks",
                 "stime_ticks", "processor", "cpus_allowed_list")
# stage: "pre-exec" (a fork of the runner that has not exec'd yet and still carries the
# runner's allowed set), "taskset" (the wrapper, before it exec's the target) or "target"
CPU_SAMPLE_HEADER = ("run_id", "cell_id", "invocation_index", "phase", "pid", "wall_s", "user_s",
                     "sys_s", "method", "unrelated_reaps_in_interval")
VDF_INVOCATION_HEADER = ("invocation_index", "phase", "pid", "exit_code", "start_unix_s",
                         "end_unix_s", "wall_s", "outcome", "T", "eval_duration_s",
                         "proof_duration_s", "total_duration_s", "validity")
# Execution order and overlap of VDF invocations are judged on these monotonic readings (the
# InvocationCpu interval around one child's whole lifetime); the *_unix_s fields above are
# informational correlation timestamps only, because the host wall clock may step backwards.
VDF_TIMING_NAME = "invocation_timing.csv"
VDF_TIMING_HEADER = ("invocation_index", "pid", "start_monotonic_s", "end_monotonic_s")
VDF_INVOCATION_TIMING = "monotonic-interval-v1"
ORACLE_TOLERANCE_REL, ORACLE_TOLERANCE_ABS_S = 0.05, 0.020
FORBIDDEN_OUTPUT_PARTS = ("calibration",)
# VDF control cells (F-04): "per-invocation" is the frozen path (the unchanged VDF
# server with its own flags, one src.dos.vdf_client process per request);
# "unified" runs them through the Hashcash cell launch path: the same server policy
# flags, one src.split_client.client process for all requests, the same solve
# deadline and the same client.stdout.jsonl layout.
VDF_CLIENT_IMPLS = ("per-invocation", "unified")
# PoW-server-only flags, with their value; every other flag is shared server policy.
_POW_ONLY_SERVER_FLAGS = {"--backend": 1, "--calibration-file": 1,
                          "--pow-selector-metrics-path": 1, "--allow-test-calibration": 0}
EXIT_OK, EXIT_FAILED, EXIT_USAGE = 0, 1, 3


class PilotRefused(Exception):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code


def _frozen_md_required() -> PilotRefused:
    """F-09: no single FROZEN.md is correct for every record, so --frozen-md has no default."""
    new = _REPO_ROOT / HASHCASH_FROZEN_MD
    state = "present" if new.is_file() else "absent until Gate C1 records a candidate"
    return PilotRefused("FROZEN_MD_REQUIRED", (
        "--frozen-md is required: no single FROZEN.md is correct for every record. "
        f"{HASHCASH_ARCHIVE_FROZEN_MD} lists the archived records; a 2026-10 recalibration "
        f"record is listed in {HASHCASH_FROZEN_MD} ({state}). Pass the FROZEN.md that lists "
        "--calibration-record as frozen (a --profile names it in inputs.frozen_md)"))


# -- input files -------------------------------------------------------------------------

def load_cells(path) -> dict:
    doc = manifest_mod.load_json(path)
    problems = validate_cells(doc)
    if problems:
        raise ValueError(f"cells file invalid: {problems}")
    return doc


def validate_cells(doc) -> list:
    if not isinstance(doc, dict):
        return ["cells file is not an object"]
    wanted = {"schema_family", "schema_version", "environment_class", "cpuset_server", "cells",
              "notes"}
    problems = [f"missing key {k}" for k in sorted(wanted - set(doc))]
    problems += [f"unknown key {k}" for k in sorted(set(doc) - wanted)]
    if problems:
        return problems
    if doc["schema_family"] != CELLS_SCHEMA_FAMILY or doc["schema_version"] != 1:
        problems.append("unknown cells schema")
    if doc["environment_class"] not in manifest_mod.ENVIRONMENT_CLASSES:
        problems.append("unknown environment_class")
    try:
        manifest_mod.parse_cpuset(doc["cpuset_server"])
    except ValueError as exc:
        problems.append(f"cpuset_server: {exc}")
    seen = set()
    for cell in doc["cells"] if isinstance(doc["cells"], list) else []:
        cid = cell.get("cell_id") if isinstance(cell, dict) else None
        if not isinstance(cid, str) or not cid or "/" in cid or cid in seen:
            problems.append(f"bad or duplicate cell_id {cid!r}")
            continue
        seen.add(cid)
        kind = cell.get("kind")
        if kind not in CELL_KINDS:
            problems.append(f"{cid}: unknown kind {kind!r}")
            continue
        try:
            allowed = manifest_mod.parse_cpuset(cell.get("cpuset_client"))
        except ValueError as exc:
            problems.append(f"{cid}: cpuset_client: {exc}")
            continue
        prefix = {"hashcash": "hc-", "failure": "hc-fail-", "vdf-control": "vdf-"}[kind]
        if not cid.startswith(prefix) or (kind == "hashcash" and cid.startswith("hc-fail-")):
            problems.append(f"{cid}: a {kind} cell id must start with {prefix!r}")
        if kind == "vdf-control":
            continue
        if cell.get("lifecycle") not in ("persistent", "per-challenge"):
            problems.append(f"{cid}: unknown lifecycle")
        workers = cell.get("workers")
        if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
            problems.append(f"{cid}: workers must be a positive int")
            continue
        if kind == "failure" and cell.get("mode") not in FAILURE_MODES:
            problems.append(f"{cid}: unknown failure mode")
        if kind == "hashcash":
            scaling = cell.get("scaling")
            if not isinstance(scaling, bool):
                problems.append(f"{cid}: scaling must be a bool")
            elif scaling and workers > len(allowed) - 1:
                # a scaling cell is never oversubscribed (parent + workers inside the set)
                problems.append(f"{cid}: scaling cell with workers > |allowed set| - 1")
            if not isinstance(cell.get("group"), (str, type(None))):
                problems.append(f"{cid}: group must be a string or null")
    if not seen:
        problems.append("no cells")
    return problems


def load_timeout_policy(path) -> dict:
    doc = manifest_mod.load_json(path)
    wanted = {"schema_family", "schema_version", "formula", "timeout_multiplier",
              "minimum_timeout_s", "cap_s", "same_absolute_timeout_per_group", "decisions"}
    if not isinstance(doc, dict) or set(doc) != wanted:
        raise ValueError(f"timeout policy must have exactly {sorted(wanted)}")
    if doc["schema_family"] != TIMEOUT_POLICY_SCHEMA_FAMILY or doc["schema_version"] != 1:
        raise ValueError("unknown timeout policy schema")
    for key in ("timeout_multiplier", "minimum_timeout_s", "cap_s"):
        if isinstance(doc[key], bool) or not isinstance(doc[key], (int, float)) or doc[key] <= 0:
            raise ValueError(f"{key} must be a positive number")
    if doc["minimum_timeout_s"] > doc["cap_s"] or doc["same_absolute_timeout_per_group"] is not True:
        raise ValueError("timeout policy is inconsistent")
    return doc


# -- target profiles (F-17) ------------------------------------------------------------------
#
# A profile (docs/POW/hashcash/pilot-2026-10/profile-<name>.json) holds every run_pilot
# setting except the run id, plus the worker counts, core counts and CPU sets it is meant
# for (cross-checked against its cells file). Every field is required and the key set is
# closed. null (or a sentinel such as "<REQUIRED>" or "TBD") is a template's placeholder:
# such a profile is refused, never completed with a default.

# field type per dotted path; a dict is a nested block
PROFILE_SCHEMA = {
    "schema_family": str, "schema_version": int, "profile_name": str,
    "environment_class": str,
    "inputs": {"cells": str, "calibration_record": str, "frozen_md": str,
               "vdf_params_file": str},
    "work": {"w": int, "batch_size": int},
    "workers": {"hashcash_worker_counts": list},
    "cores": {"server_core_count": int, "client_core_count": int},
    "affinity": {"affinity_model": str, "cpuset_server": str,
                 "hashcash_client_cpusets": list, "vdf_control_cpusets": list},
    "samples": {"warmup_count": int, "measured_count": int},
    "timeouts": {"solve_timeout_policy": str, "vdf_invocation_timeout_s": (int, float)},
    "run": {"seed": int, "cooldown_s": (int, float), "vdf_client_impl": str},
    "output_root": str,
    "decisions": list,
    "notes": str,
}
# profile field -> run_pilot argument (every argument except --run-id)
PROFILE_ARGS = {
    "inputs.cells": "cells", "inputs.calibration_record": "calibration_record",
    "inputs.frozen_md": "frozen_md", "inputs.vdf_params_file": "vdf_params_file",
    "work.w": "w", "work.batch_size": "batch_size",
    "samples.warmup_count": "warmup_count", "samples.measured_count": "measured_count",
    "timeouts.solve_timeout_policy": "solve_timeout_policy",
    "timeouts.vdf_invocation_timeout_s": "vdf_invocation_timeout",
    "run.seed": "seed", "run.cooldown_s": "cooldown", "run.vdf_client_impl": "vdf_client_impl",
    "output_root": "output_root", "environment_class": "environment_class",
}
PROFILE_PATH_FIELDS = ("inputs.cells", "inputs.calibration_record", "inputs.frozen_md",
                       "inputs.vdf_params_file", "timeouts.solve_timeout_policy")
IMPLEMENTED_AFFINITY_MODELS = ("process-tree-taskset",)
_PLACEHOLDER_RE = re.compile(r"^\s*(<[^<>]*>|tbd|todo|required|placeholder|fixme|\?+)\s*$",
                             re.IGNORECASE)


def _profile_walk(doc, schema, prefix, missing, unknown, unset, wrong):
    for key in sorted(set(doc) - set(schema)):
        unknown.append(prefix + key)
    for key, kind in schema.items():
        path = prefix + key
        if key not in doc:
            missing.append(path)
            continue
        value = doc[key]
        if isinstance(kind, dict):
            if value is None:
                unset.append(path)
            elif not isinstance(value, dict):
                wrong.append(path)
            else:
                _profile_walk(value, kind, path + ".", missing, unknown, unset, wrong)
            continue
        items = list(enumerate(value)) if isinstance(value, list) else [(None, value)]
        if isinstance(value, list) and not value:
            unset.append(path)
        for index, item in items:
            where = path if index is None else f"{path}[{index}]"
            if item is None or (isinstance(item, str) and _PLACEHOLDER_RE.match(item)):
                unset.append(where)
        if value is not None and (isinstance(value, bool) or not isinstance(value, kind)):
            wrong.append(path)


def _profile_get(doc, path):
    for key in path.split("."):
        doc = doc[key]
    return doc


def _reject_constant(name):
    raise ValueError(f"non-finite JSON constant {name}")


def _repo_path(value) -> pathlib.Path:
    path = pathlib.Path(value)
    return path if path.is_absolute() else _REPO_ROOT / path


def load_profile(path) -> dict:
    """Read and check a target profile. Any problem raises PilotRefused (exit 3) before
    any side effect: PROFILE_INCOMPLETE (missing or placeholder fields, all listed),
    PROFILE_INVALID (unknown field, wrong type or value, absent input file)."""
    path = pathlib.Path(path)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_constant)
    except (OSError, ValueError) as exc:
        raise PilotRefused("PROFILE_INVALID", f"{path}: {exc}") from None
    if not isinstance(doc, dict) or (doc.get("schema_family"), doc.get("schema_version")) \
            != (PROFILE_SCHEMA_FAMILY, 1):
        raise PilotRefused("PROFILE_INVALID",
                           f"{path}: schema must be {PROFILE_SCHEMA_FAMILY} version 1")
    missing, unknown, unset, wrong = [], [], [], []
    _profile_walk(doc, PROFILE_SCHEMA, "", missing, unknown, unset, wrong)
    name = doc.get("profile_name")
    if unknown:
        raise PilotRefused("PROFILE_INVALID", f"{path} (profile {name!r}): unknown fields "
                           f"{unknown}")
    if missing or unset:
        raise PilotRefused(
            "PROFILE_INCOMPLETE",
            f"{path} (profile {name!r}) cannot run: {len(unset)} field(s) unset (placeholder): "
            f"{', '.join(sorted(unset)) or 'none'}; missing: {', '.join(sorted(missing)) or 'none'}. "
            "A profile never falls back to a default.")
    if wrong:
        raise PilotRefused("PROFILE_INVALID", f"{path}: wrong type for {wrong}")
    problems = []
    for field in ("work.w", "work.batch_size", "samples.measured_count",
                  "cores.server_core_count", "cores.client_core_count"):
        if _profile_get(doc, field) < 1:
            problems.append(f"{field} must be positive")
    if doc["samples"]["warmup_count"] < 0:
        problems.append("samples.warmup_count must be >= 0")
    if doc["timeouts"]["vdf_invocation_timeout_s"] <= 0 or doc["run"]["cooldown_s"] < 0:
        problems.append("timeouts.vdf_invocation_timeout_s must be > 0 and run.cooldown_s >= 0")
    if doc["environment_class"] not in manifest_mod.ENVIRONMENT_CLASSES:
        problems.append(f"environment_class must be one of {manifest_mod.ENVIRONMENT_CLASSES}")
    if doc["run"]["vdf_client_impl"] not in VDF_CLIENT_IMPLS:
        problems.append(f"run.vdf_client_impl must be one of {VDF_CLIENT_IMPLS}")
    if doc["affinity"]["affinity_model"] not in IMPLEMENTED_AFFINITY_MODELS:
        problems.append(f"affinity.affinity_model must be one of {IMPLEMENTED_AFFINITY_MODELS} "
                        "(the only implemented model)")
    workers = doc["workers"]["hashcash_worker_counts"]
    if not all(isinstance(w, int) and not isinstance(w, bool) and w > 0 for w in workers):
        problems.append("workers.hashcash_worker_counts must be positive integers")
    try:
        server = manifest_mod.parse_cpuset(doc["affinity"]["cpuset_server"])
        clients = [manifest_mod.parse_cpuset(c) for c in doc["affinity"]["hashcash_client_cpusets"]]
        [manifest_mod.parse_cpuset(c) for c in doc["affinity"]["vdf_control_cpusets"]]
    except (TypeError, ValueError) as exc:
        problems.append(f"affinity: {exc}")
    else:
        if doc["cores"]["server_core_count"] != len(server):
            problems.append("cores.server_core_count differs from affinity.cpuset_server")
        if doc["cores"]["client_core_count"] != len(set().union(*clients)):
            problems.append("cores.client_core_count differs from affinity.hashcash_client_cpusets")
    for field in PROFILE_PATH_FIELDS:
        if not _repo_path(_profile_get(doc, field)).is_file():
            problems.append(f"{field}: {_profile_get(doc, field)} is not a file")
    if problems:
        raise PilotRefused("PROFILE_INVALID", f"{path}: {'; '.join(problems)}")
    return doc


def check_profile_topology(topology, cells_doc) -> None:
    """The profile's workers, CPU sets and environment class must be those of its cells
    file (PROFILE_CELLS_MISMATCH otherwise)."""
    hashcash = [c for c in cells_doc["cells"] if c["kind"] == "hashcash"]
    clients = {frozenset(manifest_mod.parse_cpuset(c["cpuset_client"]))
               for c in cells_doc["cells"] if c["kind"] in ("hashcash", "failure")}
    actual = {
        "cpuset_server": frozenset(manifest_mod.parse_cpuset(cells_doc["cpuset_server"])),
        "hashcash_client_cpusets": clients,
        "vdf_control_cpusets": {frozenset(manifest_mod.parse_cpuset(c["cpuset_client"]))
                                for c in cells_doc["cells"] if c["kind"] == "vdf-control"},
        "hashcash_worker_counts": {c["workers"] for c in hashcash},
    }
    declared = {
        "cpuset_server": frozenset(manifest_mod.parse_cpuset(topology["cpuset_server"])),
        "hashcash_client_cpusets": {frozenset(manifest_mod.parse_cpuset(c))
                                    for c in topology["hashcash_client_cpusets"]},
        "vdf_control_cpusets": {frozenset(manifest_mod.parse_cpuset(c))
                                for c in topology["vdf_control_cpusets"]},
        "hashcash_worker_counts": set(topology["hashcash_worker_counts"]),
    }
    differ = sorted(k for k in actual if actual[k] != declared[k])
    if differ:
        raise PilotRefused("PROFILE_CELLS_MISMATCH",
                           f"the profile's {', '.join(differ)} differ from its cells file")


def profile_namespace(argv) -> argparse.Namespace:
    """``--profile PATH [--run-id ID]``: the run_pilot arguments of a complete profile.
    Every other option is refused (PROFILE_CONFLICT): a profile run takes all its settings
    from the profile. Without --run-id the run id follows the documented convention."""
    parser = argparse.ArgumentParser(description="Run a Pilot from a target profile.",
                                     allow_abbrev=False)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--run-id", default=None)
    ns, extra = parser.parse_known_args(argv)
    if extra:
        raise PilotRefused("PROFILE_CONFLICT",
                           f"{' '.join(extra)}: a profile run takes every setting from the "
                           "profile (only --run-id may be given)")
    doc = load_profile(ns.profile)
    values = {dest: _profile_get(doc, field) for field, dest in PROFILE_ARGS.items()}
    for field in PROFILE_PATH_FIELDS + ("output_root",):
        dest = PROFILE_ARGS[field]
        values[dest] = str(_repo_path(values[dest]))
    values["cooldown"] = float(values["cooldown"])
    values["vdf_invocation_timeout"] = float(values["vdf_invocation_timeout"])
    values["run_id"] = ns.run_id or environment.make_run_id(doc["environment_class"])
    args = argparse.Namespace(**values)
    args.profile = {"name": doc["profile_name"], "path": _portable(ns.profile),
                    "sha256": hashes.sha256_file(ns.profile)}
    args.profile_topology = dict(doc["affinity"], **doc["workers"])
    return args


# -- guards --------------------------------------------------------------------------------

def check_output_root(output_root, run_dir, frozen_md, record=None) -> None:
    real = pathlib.Path(os.path.realpath(run_dir))
    if record is not None:
        holder = pathlib.Path(os.path.realpath(record)).parent
        if real == holder or holder in real.parents:
            raise PilotRefused("OUTPUT_ROOT_REFUSED",
                               "the root holds the calibration record being consumed")
    docs_root = pathlib.Path(os.path.realpath(_REPO_ROOT / HASHCASH_DOCS_ROOT))
    if any(part in FORBIDDEN_OUTPUT_PARTS for part in real.parts):
        raise PilotRefused("OUTPUT_ROOT_REFUSED", "a Pilot never writes under a calibration/ root")
    if real == docs_root or docs_root in real.parents:
        raise PilotRefused("OUTPUT_ROOT_REFUSED", f"a Pilot never writes under {HASHCASH_DOCS_ROOT}/")
    for entry in validate_record.read_frozen(frozen_md):
        listed = pathlib.Path(os.path.realpath(_REPO_ROOT / map_legacy_artifact_path(entry["record_path"]))).parent
        if real == listed or listed in real.parents:
            raise PilotRefused("OUTPUT_ROOT_REFUSED", "the root holds a FROZEN.md-listed record")
    try:
        check_output_path(str(run_dir), HashcashBackend.name)
    except OutputRootRefused as exc:
        raise PilotRefused("OUTPUT_ROOT_REFUSED", str(exc))


def stray_processes() -> list:
    """PoW/VDF server or client processes that would contaminate a cell."""
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as fh:
                argv = fh.read().split(b"\0")
        except OSError:
            continue
        joined = b" ".join(argv)
        if any(marker in joined for marker in (b"src.pow.server", b"src.pow.client",
                                               b"detection_server.py", b"src.dos.vdf_client")):
            found.append(int(entry))
    return found


def tree_digest(paths) -> str:
    """One digest over every file below ``paths`` (used to prove calibration/ is untouched)."""
    digest = hashlib.sha256()
    for root in sorted(str(p) for p in paths):
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                digest.update(os.path.relpath(full, root).encode() + b"\0")
                digest.update(hashes.sha256_file(full).encode() + b"\0")
    return digest.hexdigest()


# -- /proc sampler ----------------------------------------------------------------------------

def _cmdline(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            return fh.read().split(b"\0")
    except OSError:
        return None


_RUNNER_CMDLINE = None


def _stage_of(pid):
    global _RUNNER_CMDLINE
    if _RUNNER_CMDLINE is None:
        _RUNNER_CMDLINE = _cmdline(os.getpid())
    argv = _cmdline(pid)
    # an empty command line (read mid-exec) is no evidence of the target
    if argv is None or not any(argv) or argv == _RUNNER_CMDLINE:
        return "pre-exec"
    if argv and os.path.basename(argv[0]) == b"taskset":
        return "taskset"
    return "target"


def _read_stat(pid):
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="ascii", errors="replace") as fh:
            text = fh.read()
        with open(f"/proc/{pid}/status", "r", encoding="ascii", errors="replace") as fh:
            allowed = next((ln.split(":", 1)[1].strip() for ln in fh
                            if ln.startswith("Cpus_allowed_list:")), "")
    except OSError:
        return None
    comm = text[text.index("(") + 1:text.rindex(")")]
    fields = text[text.rindex(")") + 2:].split()
    # after "pid (comm)": state=0 ppid=1 ... utime=11 stime=12 ... processor=36
    return {"ppid": int(fields[1]), "comm": comm, "utime": int(fields[11]),
            "stime": int(fields[12]), "processor": int(fields[36]), "allowed": allowed}


def sample_process(pid, *, read_stat=None, stage_of=None):
    """``(stat, stage)`` for one sampler row, or ``(None, None)`` when the process is gone.

    The ``/proc`` reads of a stat sample and of the command line are not atomic, and a
    launched client execs from the runner's fork into ``taskset`` and then into its
    target. The stage is therefore read before and after the stat sample; the sample is
    attributed to the later stage only when both readings agree, otherwise to the earlier
    one, so a sample that straddles an ``exec`` is never labelled ``target`` (stages only
    move forward: ``pre-exec`` -> ``taskset`` -> ``target``).
    """
    read_stat = _read_stat if read_stat is None else read_stat
    stage_of = _stage_of if stage_of is None else stage_of
    before = stage_of(pid)
    stat = read_stat(pid)
    if stat is None:
        return None, None
    after = stage_of(pid)
    return stat, (after if after == before else before)


def _children_of(pid):
    try:
        with open(f"/proc/{pid}/task/{pid}/children", "r", encoding="ascii") as fh:
            return [int(tok) for tok in fh.read().split()]
    except (OSError, ValueError):
        return []


class ProcSampler:
    """Samples the server, the current client and the client's children every 50 ms."""

    def __init__(self, path):
        self._fh = open(path, "x", encoding="utf-8", newline="")
        self._writer = csv.writer(self._fh, lineterminator="\n")
        self._writer.writerow(SAMPLE_HEADER)
        self._lock = threading.Lock()
        self._roots = {}
        self._stop = threading.Event()
        self.last_allowed = {}
        self.rows = 0
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def track(self, pid, role):
        with self._lock:
            self._roots[pid] = role

    def untrack(self, pid):
        with self._lock:
            self._roots.pop(pid, None)

    def _loop(self):
        while not self._stop.is_set():
            with self._lock:
                roots = dict(self._roots)
            now = time.time()
            for pid, role in roots.items():
                targets = [(pid, role)]
                if role == "client":
                    targets += [(child, "worker") for child in _children_of(pid)]
                for target, target_role in targets:
                    stat, stage = sample_process(target)
                    if stat is None:
                        continue
                    self._writer.writerow([repr(now), target, stat["ppid"], target_role,
                                           stat["comm"], stage, stat["utime"],
                                           stat["stime"], stat["processor"], stat["allowed"]])
                    self.rows += 1
                    self.last_allowed[target] = stat["allowed"]
            self._fh.flush()
            self._stop.wait(SAMPLER_INTERVAL_S)

    def close(self):
        self._stop.set()
        self._thread.join(timeout=5)
        self._fh.close()


# -- RUSAGE_CHILDREN bookkeeping (section 8.8) --------------------------------------------------

def _children_cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime, usage.ru_stime


class InvocationCpu:
    """Before/after RUSAGE_CHILDREN delta around exactly one reaped child invocation."""

    def __enter__(self):
        self.user0, self.sys0 = _children_cpu()
        self.t0 = time.monotonic()
        return self

    def __exit__(self, *exc):
        user1, sys1 = _children_cpu()
        self.t1 = time.monotonic()
        self.wall_s = self.t1 - self.t0
        self.user_s, self.sys_s = user1 - self.user0, sys1 - self.sys0
        return False


_ORACLE_CHILD = r"""
import json, os, resource, sys
def burn(n):
    x = 0
    for i in range(n):
        x += i * i
    return x
pids = []
for _ in range(2):
    pid = os.fork()
    if pid == 0:
        burn(int(sys.argv[1])); os._exit(0)
    pids.append(pid)
burn(int(sys.argv[1]))
for pid in pids:
    os.waitpid(pid, 0)
own = resource.getrusage(resource.RUSAGE_SELF)
kids = resource.getrusage(resource.RUSAGE_CHILDREN)
print(json.dumps({"cpu_s": own.ru_utime + own.ru_stime + kids.ru_utime + kids.ru_stime}))
"""


def rusage_oracle_check(iterations=1_500_000) -> dict:
    """Compare the runner's delta with the child's own accounting of itself and of the
    descendants it reaped (the oracle). Expected differences: the child's figure is read
    just before exit, so it excludes its own interpreter teardown (a few milliseconds)."""
    with InvocationCpu() as cpu:
        proc = subprocess.run([sys.executable, "-c", _ORACLE_CHILD, str(iterations)],
                              capture_output=True, text=True, timeout=300, check=False)
    oracle = json.loads(proc.stdout)["cpu_s"] if proc.returncode == 0 else None
    measured = cpu.user_s + cpu.sys_s
    tolerance = None if oracle is None else max(ORACLE_TOLERANCE_REL * oracle,
                                                ORACLE_TOLERANCE_ABS_S)
    ok = oracle is not None and abs(measured - oracle) <= tolerance
    return {"status": "proven" if ok else "diagnostic", "runner_delta_s": measured,
            "oracle_cpu_s": oracle, "tolerance_s": tolerance,
            "oracle": "child RUSAGE_SELF + RUSAGE_CHILDREN read before exit",
            "expected_difference": "interpreter teardown after the child's own reading"}


# -- cell execution -------------------------------------------------------------------------------

class _StderrTee(threading.Thread):
    """Writes the client's stderr to a file and exposes the LIFECYCLE_START object live."""

    def __init__(self, stream, path):
        super().__init__(daemon=True)
        self._stream, self._fh = stream, open(path, "x", encoding="utf-8")
        self.lifecycle_start = None
        self.started = threading.Event()
        self.start()

    def run(self):
        for line in self._stream:
            self._fh.write(line)
            self._fh.flush()
            if line.startswith("LIFECYCLE_START ") and self.lifecycle_start is None:
                try:
                    self.lifecycle_start = json.loads(line[len("LIFECYCLE_START "):])
                except ValueError:
                    pass
                self.started.set()
        self.started.set()
        self._fh.close()


def _alive(pid) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class ClientAffinityError(RuntimeError):
    """A launched client was never observed in exactly its assigned CPU set."""


def await_assigned_affinity(proc, wanted, timeout_s, *, read=None, stage_of=None) -> str:
    """Return the ``taskset -cp`` line that observes ``proc`` in exactly ``wanted``.

    A client is launched as ``taskset -c <set> <target>``; until the fork has exec'd
    ``taskset`` it still carries the runner's inherited set (``_stage_of`` == "pre-exec"),
    so an observation taken then is not the client's affinity. Observations are therefore
    polled every ``SAMPLER_INTERVAL_S`` and accepted only when the process has left the
    pre-exec stage **and** its parsed set equals ``wanted`` exactly (a subset, superset,
    intersecting or unrelated set is never accepted). Raises ``ClientAffinityError`` when
    the process exits first, when ``taskset`` output is unavailable or unparsable, or when
    ``timeout_s`` (the calling path's existing startup bound) elapses. ``read`` and
    ``stage_of`` default to ``compat_check.taskset_of`` and ``_stage_of``.
    """
    read = compat_check.taskset_of if read is None else read
    stage_of = _stage_of if stage_of is None else stage_of
    deadline = time.monotonic() + timeout_s
    last = "none"
    while True:
        if proc.poll() is not None:
            raise ClientAffinityError(
                f"client pid {proc.pid} exited (code {proc.returncode}) before it was observed "
                f"in its assigned CPU set {sorted(wanted)}; last observation: {last}")
        stage = stage_of(proc.pid)
        if stage != "pre-exec":
            line = read(proc.pid)
            try:
                observed = manifest_mod.parse_taskset_output(line)
            except ValueError as exc:
                if proc.poll() is not None:
                    continue  # the process vanished during the read: reported as an exit
                raise ClientAffinityError(
                    f"client pid {proc.pid} affinity unavailable at stage {stage}: {exc}") from exc
            if observed == wanted:
                return line
            last = f"stage={stage} set={sorted(observed)}"
        else:
            last = "stage=pre-exec (inherited runner set)"
        if time.monotonic() >= deadline:
            raise ClientAffinityError(
                f"client pid {proc.pid} not observed in its assigned CPU set {sorted(wanted)} "
                f"within {timeout_s}s; last observation: {last}")
        time.sleep(SAMPLER_INTERVAL_S)


def _proc_affinity_line(role, pid, allowed) -> str:
    return (f"{role} pid={pid} source=/proc/<pid>/status Cpus_allowed_list={allowed} "
            f"observed_utc={manifest_mod.utc_now()}")


def _wrong_nonce_attack(port, count, out_path) -> int:
    """Failure path: obtain a challenge, answer with a random 8-byte nonce (no solving)."""
    from src.pow import client as pow_client
    from src.pow.framing import read_framed_line
    denied = 0
    with open(out_path, "x", encoding="utf-8") as out:
        for request_id in range(1, count + 1):
            record = {"schema_family": "pow-pilot-attacker", "schema_version": 1,
                      "request_id": request_id, "outcome": "error", "handle_digest": None}
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
                    sock.sendall(b"A\n")
                    line = read_framed_line(sock, pow_client.MAX_LINE, 10).decode("ascii")
                handle, _body = pow_client._parse_split_challenge(line)
                record["handle_digest"] = pow_client.compute_handle_digest(handle)
                nonce = base64.urlsafe_b64encode(os.urandom(8)).decode("ascii").rstrip("=")
                with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
                    sock.sendall(f"B{handle}|{handle},{nonce}\n".encode("ascii"))
                    verdict = read_framed_line(sock, pow_client.MAX_LINE, 10).decode("ascii")
                record["outcome"] = pow_client._classify_split_verdict(verdict)
                denied += record["outcome"] == "completed_denied"
            except (OSError, ValueError, TypeError) as exc:
                record["error"] = type(exc).__name__
            out.write(json.dumps(record) + "\n")
    return denied


def vdf_server_argv_from(pow_argv, *, params_file, port) -> list:
    """The VDF server argv with every shared policy flag of a Hashcash cell's server argv,
    with the same value: PoW-only flags are removed, the port is fixed (the VDF server
    reports the configured port, so it cannot use port 0), and the VDF-only flags added."""
    module = pow_argv.index("-m")
    rest, shared, i = pow_argv[module + 2:], [], 0
    while i < len(rest):
        flag = rest[i]
        if flag in _POW_ONLY_SERVER_FLAGS:
            i += 1 + _POW_ONLY_SERVER_FLAGS[flag]
            continue
        takes_value = i + 1 < len(rest) and not rest[i + 1].startswith("--")
        shared += rest[i:i + 2] if takes_value else [flag]
        i += 2 if takes_value else 1
    shared[shared.index("--port") + 1] = str(port)
    return pow_argv[:module] + ["-m", "src.dos.detection_server", "--selector-mode",
                                "stateless", "--protocol-mode", "split",
                                "--params-file", str(params_file)] + shared


def unified_vdf_client_argv(*, port, count, seed, cell_id, run_id, solve_timeout_s,
                            warmup_count, cpuset) -> list:
    return ["taskset", "-c", cpuset, sys.executable, "-m", "src.split_client.client",
            "--arm", "vdf", "-t", "127.0.0.1", "-p", str(port), "--count", str(count),
            "--interval", "0", "--jitter", "0", "--seed", str(seed),
            "--tag", cell_id, "--cell-id", cell_id, "--run-id", run_id,
            "--solver-lifecycle", "persistent",
            "--solve-timeout", repr(float(solve_timeout_s)),
            "--warmup-count", str(warmup_count)]


def _vdf_params(ctx):
    return (_REPO_ROOT / run_vdf_cvdf.DEFAULT_PARAMS_FILE if ctx["params_file"] is None
            else pathlib.Path(ctx["params_file"]))


def run_hashcash_cell(ctx, cell, cell_dir) -> dict:
    """One server + one client invocation (normal or failure-path cell, or a VDF
    control cell with the unified client)."""
    vdf = cell["kind"] == "vdf-control"
    failure_mode = cell.get("mode") if cell["kind"] == "failure" else None
    count = ctx["warmup_count"] + ctx["measured_count"]
    warmup, timeout_s, extra, interval = ctx["warmup_count"], ctx["solve_timeout_s"], (), "0"
    if failure_mode is not None:
        count, warmup = int(cell.get("count", 6)), 0
    if failure_mode == "deadline":
        timeout_s = float(cell.get("solve_timeout_s", 0.0005))
    master_key = cell_dir / "master.key"
    compat_check.write_master_key(master_key)
    key_bytes = master_key.read_bytes()
    s_argv = compat_check.server_argv(
        record=ctx["record"], w=ctx["w"], cell_dir=cell_dir, master_key=master_key,
        run_id=ctx["run_id"], cpuset=ctx["cpuset_server"],
        # a forced-deadline client never opens Phase B: one connection per request
        shutdown_after=count if failure_mode == "deadline" else 2 * count,
        # the server logs go to this cell, never to <repo>/logs
        logs_dir=cell_dir / SERVER_LOGS_DIR)
    vdf_port = None
    if vdf:
        params = _vdf_params(ctx)
        vdf_port = run_vdf_cvdf._free_port()
        s_argv = vdf_server_argv_from(s_argv, params_file=params, port=vdf_port)
    sampler = ProcSampler(cell_dir / "proc_samples.csv")
    server = client = tee = None
    status = {"cell_id": cell["cell_id"], "kind": cell["kind"], "failure_mode": failure_mode,
              "readiness_probe_successes": 0, "client_exit": None, "killed_worker_pid": None}
    if vdf:
        status.update(vdf_client_impl="unified", params_sha256_before=hashes.sha256_file(params))
    c_argv = None
    cpu_rows = []
    try:
        server = compat_check.ServerProcess(s_argv, cell_dir)
        port = server.wait_ready()
        if vdf:
            port = vdf_port  # the VDF server prints the configured port once it listens
        status["port"] = port
        sampler.track(server.proc.pid, "server")
        before = [compat_check.taskset_of(server.proc.pid).replace(
            str(server.proc.pid), "<server-pid>")]
        if failure_mode == "wrong-nonce":
            status["attacker_denied"] = _wrong_nonce_attack(
                port, count, cell_dir / "client.stdout.jsonl")
            (cell_dir / "client.stderr.log").write_text("")
            status["client_exit"] = 0
        else:
            if failure_mode == "killed-worker":
                interval = "0.4"
            if vdf:
                c_argv = unified_vdf_client_argv(
                    port=port, count=count, seed=ctx["seed"], cell_id=cell["cell_id"],
                    run_id=ctx["run_id"], solve_timeout_s=timeout_s, warmup_count=warmup,
                    cpuset=cell["cpuset_client"])
            else:
                c_argv = compat_check.client_argv(
                    record=ctx["record"], port=port, count=count, seed=ctx["seed"],
                    cell_id=cell["cell_id"], run_id=ctx["run_id"], workers=cell["workers"],
                    lifecycle=cell["lifecycle"], solve_timeout_s=timeout_s,
                    warmup_count=warmup, batch_size=ctx["batch_size"],
                    cpuset=cell["cpuset_client"], extra=extra)
            c_argv[c_argv.index("--interval") + 1] = interval
            start_unix = time.time()
            with open(cell_dir / "client.stdout.jsonl", "x", encoding="utf-8") as out, \
                    InvocationCpu() as cpu:
                client = subprocess.Popen(c_argv, stdout=out, stderr=subprocess.PIPE, text=True,
                                          cwd=str(_REPO_ROOT), env=compat_check.child_env())
                sampler.track(client.pid, "client")
                tee = _StderrTee(client.stderr, cell_dir / "client.stderr.log")
                before.append(await_assigned_affinity(
                    client, manifest_mod.parse_cpuset(cell["cpuset_client"]), 60).replace(
                    str(client.pid), "<client-pid>"))
                tee.started.wait(timeout=60)
                if failure_mode == "killed-worker" and tee.lifecycle_start:
                    time.sleep(0.6)
                    victim = tee.lifecycle_start["worker_pids"][0]
                    os.kill(victim, signal.SIGKILL)
                    status["killed_worker_pid"] = victim
                try:
                    client.wait(timeout=count * (timeout_s + 30) + 120)
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait(timeout=30)
                    status["client_timed_out"] = True
            tee.join(timeout=10)
            status["client_exit"] = client.returncode
            status["client_start_unix_s"], status["client_end_unix_s"] = start_unix, time.time()
            start = tee.lifecycle_start or {}
            status["worker_pids_alive_after_exit"] = [
                pid for pid in start.get("worker_pids", []) if _alive(pid)]
            cpu_rows.append([ctx["run_id"], cell["cell_id"], 0, "all", client.pid,
                             repr(cpu.wall_s), repr(cpu.user_s), repr(cpu.sys_s),
                             "rusage_children_delta", 0])
            sampler.untrack(client.pid)
        after = [_proc_affinity_line("server", "<server-pid>",
                                     sampler.last_allowed.get(server.proc.pid, ""))]
        if client is not None:
            after.append(_proc_affinity_line("client", "<client-pid>",
                                             sampler.last_allowed.get(client.pid, "")))
        # after a killed worker the failed requests never reach Phase B, so the connection
        # target is not reached: the runner stops the server (recorded, expected there only)
        status["server"] = server.finish(grace=2.0 if failure_mode == "killed-worker" else
                                         compat_check.SERVER_EXIT_GRACE_S)
        status["port_closed_after"] = compat_check.port_is_closed(port)
        (cell_dir / "affinity_before.txt").write_text("\n".join(before) + "\n")
        (cell_dir / "affinity_after.txt").write_text("\n".join(after) + "\n")
    finally:
        if client is not None and client.poll() is None:
            client.kill()
            client.wait(timeout=30)
        if server is not None and server.proc.poll() is None:
            server.proc.kill()
            server.proc.wait(timeout=30)
        sampler.close()
    with open(cell_dir / "cpu_samples.csv", "x", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(CPU_SAMPLE_HEADER)
        writer.writerows(cpu_rows)
    if vdf:
        status["params_sha256_after"] = hashes.sha256_file(params)
    status["secret_scan"] = scan_for_key(cell_dir, key_bytes)
    os.remove(master_key)
    status["sampler_rows"] = sampler.rows
    return {"status": status, "launched": {"server": s_argv, "client": c_argv},
            "affinity": {"before": before, "after": after}, "timeout_s": timeout_s,
            "count": count, "warmup": warmup, "key": key_bytes}


def scan_for_key(cell_dir, key_bytes) -> dict:
    forms = [key_bytes, key_bytes.hex().encode(), base64.b64encode(key_bytes),
             base64.urlsafe_b64encode(key_bytes).rstrip(b"=")]
    hits = []
    for root, _dirs, files in os.walk(cell_dir):
        for name in files:
            if name == "master.key":
                continue
            data = (pathlib.Path(root) / name).read_bytes()
            if any(form in data for form in forms):
                hits.append(name)
    return {"master_key_hits": sorted(hits)}


def run_vdf_cell(ctx, cell, cell_dir) -> dict:
    """VDF control: the unchanged stateless VDF server and one client process per request."""
    params = _REPO_ROOT / run_vdf_cvdf.DEFAULT_PARAMS_FILE if ctx["params_file"] is None \
        else pathlib.Path(ctx["params_file"])
    params_sha = hashes.sha256_file(params)
    master_key = cell_dir / "master.key"
    compat_check.write_master_key(master_key)
    key_bytes = master_key.read_bytes()
    port = run_vdf_cvdf._free_port()
    sampler = ProcSampler(cell_dir / "proc_samples.csv")
    server = None
    rows, cpu_rows, timing_rows, launched = [], [], [], {}
    status = {"cell_id": cell["cell_id"], "kind": "vdf-control", "port": port}
    total = ctx["warmup_count"] + ctx["measured_count"]
    try:
        server, s_argv, handles, probes = run_vdf_cvdf.start_vdf_server(
            cell_dir, w=ctx["w"], cpuset_server=ctx["cpuset_server"], params_file=params,
            master_key=master_key, port=port, idle_timeout=600,
            logs_dir=cell_dir / SERVER_LOGS_DIR)
        launched["server"] = s_argv
        status["readiness_probe_successes"] = probes
        sampler.track(server.pid, "server")
        before = [compat_check.taskset_of(server.pid).replace(str(server.pid), "<server-pid>")]
        # index -1: start-up control against a closed port (measures interpreter start-up,
        # reported beside the requests, never subtracted silently)
        closed_port = run_vdf_cvdf._free_port()
        for index in range(-1, total):
            phase = "startup-control" if index < 0 else (
                "warmup" if index < ctx["warmup_count"] else "measured")
            argv = ["taskset", "-c", cell["cpuset_client"], sys.executable, "-m",
                    "src.dos.vdf_client", "-t", "127.0.0.1",
                    "-p", str(closed_port if index < 0 else port), "--count", "1",
                    "--protocol-mode", "split", "--run-id", ctx["run_id"],
                    "--tag", cell["cell_id"]]
            launched.setdefault("client", argv)
            name = "startup" if index < 0 else str(index)
            start_unix = time.time()
            with open(cell_dir / f"client_{name}.stdout.jsonl", "x", encoding="utf-8") as out, \
                    open(cell_dir / f"client_{name}.stderr.log", "x", encoding="utf-8") as err, \
                    InvocationCpu() as cpu:
                proc = subprocess.Popen(argv, stdout=out, stderr=err, text=True,
                                        cwd=str(_REPO_ROOT), env=compat_check.child_env())
                sampler.track(proc.pid, "client")
                if index == 0:
                    before.append(await_assigned_affinity(
                        proc, manifest_mod.parse_cpuset(cell["cpuset_client"]),
                        ctx["vdf_invocation_timeout_s"]).replace(str(proc.pid), "<client-pid>"))
                timed_out = False
                try:
                    proc.wait(timeout=ctx["vdf_invocation_timeout_s"])
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=30)
                    timed_out = True
            sampler.untrack(proc.pid)
            end_unix = time.time()
            stdout = (cell_dir / f"client_{name}.stdout.jsonl").read_text()
            result = {"timed_out": timed_out, "exit_code": proc.returncode, "stdout": stdout}
            record, validity = run_vdf_cvdf.classify_invocation(result, ctx["w"])
            if index < 0:
                validity = "startup-control"
            record = record or {}
            rows.append([index, phase, proc.pid, proc.returncode, repr(start_unix),
                         repr(end_unix), repr(cpu.wall_s), record.get("outcome"),
                         record.get("T"), record.get("eval_duration_s"),
                         record.get("proof_duration_s"), record.get("total_duration_s"),
                         validity])
            cpu_rows.append([ctx["run_id"], cell["cell_id"], index, phase, proc.pid,
                             repr(cpu.wall_s), repr(cpu.user_s), repr(cpu.sys_s),
                             "rusage_children_delta", 0])
            timing_rows.append([index, proc.pid, repr(cpu.t0), repr(cpu.t1)])
            status["last_client_pid"] = proc.pid
        after = [_proc_affinity_line("server", "<server-pid>",
                                     sampler.last_allowed.get(server.pid, "")),
                 _proc_affinity_line("client", "<client-pid>",
                                     sampler.last_allowed.get(status["last_client_pid"], ""))]
    finally:
        if server is not None:
            status["server"] = run_vdf_cvdf.stop_process(server)
            for handle in handles:
                handle.close()
        sampler.close()
    status["port_closed_after"] = run_vdf_cvdf.port_is_closed(port)
    status["params_sha256_before"] = params_sha
    status["params_sha256_after"] = hashes.sha256_file(params)
    (cell_dir / "affinity_before.txt").write_text("\n".join(before) + "\n")
    (cell_dir / "affinity_after.txt").write_text("\n".join(after) + "\n")
    for name, header, data in (("invocations.csv", VDF_INVOCATION_HEADER, rows),
                               ("cpu_samples.csv", CPU_SAMPLE_HEADER, cpu_rows),
                               (VDF_TIMING_NAME, VDF_TIMING_HEADER, timing_rows)):
        with open(cell_dir / name, "x", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh, lineterminator="\n")
            writer.writerow(header)
            writer.writerows(data)
    status["secret_scan"] = scan_for_key(cell_dir, key_bytes)
    os.remove(master_key)
    status["sampler_rows"] = sampler.rows
    return {"status": status, "launched": launched, "affinity": {"before": before, "after": after},
            "timeout_s": None, "count": total, "warmup": ctx["warmup_count"], "key": key_bytes}


def run_cell(ctx, cell) -> dict:
    cell_dir = ctx["run_dir"] / CELL_DIRS[cell["kind"]] / cell["cell_id"]
    os.makedirs(cell_dir, exist_ok=False)
    started = manifest_mod.utc_now()
    hashcash = cell["kind"] != "vdf-control"
    unified_vdf = not hashcash and ctx["vdf_client_impl"] == "unified"
    runner = run_hashcash_cell if hashcash or unified_vdf else run_vdf_cell
    outcome = runner(ctx, cell, cell_dir)
    workers = cell["workers"] if hashcash else 1
    lifecycle = cell["lifecycle"] if hashcash else ("persistent" if unified_vdf else "n/a")
    cell_manifest = manifest_mod.build_manifest(
        run_type=RUN_TYPES[cell["kind"]], run_id=ctx["run_id"], cell_id=cell["cell_id"],
        environment_class=ctx["environment_class"], git_head_full=ctx["git_head_full"],
        dirty_tree=ctx["dirty_tree"], calibration_id=ctx["calibration_id"],
        calibration_digest=ctx["calibration_digest"],
        calibration_record_sha256=ctx["record_sha256"],
        backend=HashcashBackend.name if hashcash else "vdf-wesolowski",
        lifecycle=lifecycle, workers_requested=workers,
        batch_size=ctx["batch_size"], W=ctx["w"], H=ctx["expected_hashes"],
        target_hex=ctx["target_hex"],
        **manifest_mod.overshoot_fields(workers, ctx["batch_size"], ctx["expected_hashes"]),
        # the per-invocation VDF server is started without --sticky-flag (run_vdf_cvdf)
        growth_model="constant", randomness=0.0, window=3600, max_conn=0,
        sticky_flag=hashcash or unified_vdf,
        epoch_duration=1200, warmup_count=outcome["warmup"],
        measured_count=outcome["count"] - outcome["warmup"],
        solve_timeout_s=outcome["timeout_s"], timeout_policy=ctx["timeout_policy"],
        cpuset_server=ctx["cpuset_server"], cpuset_client_tree=cell["cpuset_client"],
        affinity_model="process-tree-taskset", affinity_verification=outcome["affinity"],
        cpu_accounting={"solve_cpu_method": "worker_process_time",
                        "invocation_method": "rusage_children_delta",
                        "invocation_method_status": ctx["rusage_oracle"]["status"],
                        "sampler": "proc",
                        **({} if hashcash or unified_vdf
                           else {"invocation_timing": VDF_INVOCATION_TIMING})},
        survival_analysis=None, seeds={"client": ctx["seed"]},
        launched_commands=outcome["launched"], environment=ctx["environment"],
        artifact_paths={"cell_dir": f"{CELL_DIRS[cell['kind']]}/{cell['cell_id']}",
                        "environment_sha256": ctx["environment_sha256"],
                        "role": cell.get("role"), "group": cell.get("group"),
                        "scaling": cell.get("scaling", False),
                        "failure_mode": cell.get("mode"),
                        **({} if hashcash else {"vdf_client_impl": ctx["vdf_client_impl"]})})
    manifest_mod.write_manifest(cell_dir / "manifest.json", cell_manifest,
                                secrets=[outcome["key"]])
    manifest_mod.write_json_exclusive(cell_dir / "launched_commands.json", outcome["launched"])
    outcome["status"].update({"started_utc": started, "finished_utc": manifest_mod.utc_now(),
                              "stray_processes_after": stray_processes()})
    manifest_mod.write_json_exclusive(cell_dir / "run_status.json", outcome["status"])
    return {"cell_id": cell["cell_id"], "kind": cell["kind"],
            "dir": f"{CELL_DIRS[cell['kind']]}/{cell['cell_id']}",
            "sha256sums_sha256": hashes.write_sums(cell_dir),
            "client_exit": outcome["status"].get("client_exit")}


def _portable(path) -> str:
    real = pathlib.Path(os.path.realpath(path))
    root = _REPO_ROOT.resolve()
    return real.relative_to(root).as_posix() if real.is_relative_to(root) else real.name


# -- the run ----------------------------------------------------------------------------------------

def run(args) -> dict:
    cells_doc = load_cells(args.cells)
    policy = load_timeout_policy(args.solve_timeout_policy)
    if cells_doc["environment_class"] != args.environment_class:
        raise PilotRefused("ENVIRONMENT_CLASS", "the cells file is for another environment class")
    if getattr(args, "profile_topology", None) is not None:
        check_profile_topology(args.profile_topology, cells_doc)
    record = pathlib.Path(args.calibration_record).resolve()
    run_dir = pathlib.Path(args.output_root) / "pilot" / args.environment_class / args.run_id
    if args.frozen_md is None:
        raise _frozen_md_required()
    check_output_root(args.output_root, run_dir, args.frozen_md, record)
    calibration, expected_hashes, target_hex = compat_check.work_for_record(record, args.w)
    reason = validate_record.require_frozen(args.frozen_md, calibration.calibration_id, record)
    if reason is not None:
        raise PilotRefused(reason, "a Pilot consumes only a record listed frozen in FROZEN.md "
                                   f"({args.frozen_md})")
    if calibration.measurement.get("environment_class") != args.environment_class:
        raise PilotRefused("ENVIRONMENT_CLASS", "the record belongs to another environment class")
    strays = stray_processes()
    if strays:
        raise PilotRefused("STRAY_PROCESSES", f"PoW/VDF processes are already running: {strays}")
    timeout_s = compat_check.policy_timeout_s(
        expected_hashes, calibration.backend_payload["r_hash_per_s"],
        multiplier=policy["timeout_multiplier"], floor_s=policy["minimum_timeout_s"],
        cap_s=policy["cap_s"])
    head = manifest_mod.git_head_full()
    porcelain = manifest_mod.git_status_porcelain()
    calibration_roots = [record.parent, pathlib.Path(args.output_root) / "calibration"]
    calibration_before = tree_digest(calibration_roots)
    runner_cpuset = manifest_mod.parse_cpuset(cells_doc["cpuset_server"])
    os.sched_setaffinity(0, runner_cpuset)  # the runner never competes with a client tree
    os.makedirs(run_dir, exist_ok=False)
    env = environment.write_environment(run_dir / "environment.json")
    ctx = {
        "run_dir": run_dir, "run_id": args.run_id, "environment_class": args.environment_class,
        "record": record, "record_sha256": hashes.sha256_file(record), "w": args.w,
        "batch_size": args.batch_size, "warmup_count": args.warmup_count,
        "measured_count": args.measured_count, "solve_timeout_s": timeout_s,
        "timeout_policy": policy, "cpuset_server": cells_doc["cpuset_server"],
        "git_head_full": head, "dirty_tree": bool(porcelain.strip()),
        "calibration_id": calibration.calibration_id,
        "calibration_digest": calibration.digest.hex(), "expected_hashes": expected_hashes,
        "target_hex": target_hex, "environment": env, "seed": args.seed,
        "environment_sha256": hashes.sha256_file(run_dir / "environment.json"),
        "rusage_oracle": rusage_oracle_check(), "params_file": args.vdf_params_file,
        "vdf_invocation_timeout_s": args.vdf_invocation_timeout,
        "vdf_client_impl": args.vdf_client_impl,
    }
    started = manifest_mod.utc_now()
    results = []
    for cell in cells_doc["cells"]:
        print(f"[pilot] cell {cell['cell_id']} ...", flush=True)
        results.append(run_cell(ctx, cell))
        time.sleep(args.cooldown)
    calibration_after = tree_digest(calibration_roots)
    run_manifest = {
        "schema_family": RUN_MANIFEST_SCHEMA_FAMILY, "schema_version": 1,
        "run_type": "pilot", "run_id": args.run_id, "environment_class": args.environment_class,
        "git_head_full": head, "dirty_tree": ctx["dirty_tree"],
        "calibration_id": ctx["calibration_id"], "calibration_digest": ctx["calibration_digest"],
        "calibration_record_sha256": ctx["record_sha256"],
        "calibration_record_path": _portable(record),
        "W": args.w, "H": expected_hashes, "target_hex": target_hex,
        "batch_size": args.batch_size, "warmup_count": args.warmup_count,
        "measured_count": args.measured_count, "solve_timeout_s": timeout_s,
        "timeout_policy": policy, "cells_file_sha256": hashes.sha256_file(args.cells),
        "timeout_policy_sha256": hashes.sha256_file(args.solve_timeout_policy),
        "cells": results, "cooldown_s": args.cooldown, "runner_cpuset": cells_doc["cpuset_server"],
        "vdf_client_impl": args.vdf_client_impl,
        "cpu_accounting": {"invocation_method": "rusage_children_delta",
                           "invocation_method_status": ctx["rusage_oracle"]["status"],
                           "oracle_check": ctx["rusage_oracle"], "sampler": "proc",
                           "sampler_interval_s": SAMPLER_INTERVAL_S},
        "calibration_tree_sha256_before": calibration_before,
        "calibration_tree_sha256_after": calibration_after,
        "environment_sha256": ctx["environment_sha256"],
        "started_utc": started, "finished_utc": manifest_mod.utc_now(),
        "stray_processes_after": stray_processes(),
    }
    if getattr(args, "profile", None) is not None:
        run_manifest["profile"] = args.profile  # name, portable path and sha256 (F-17)
    manifest_mod.write_json_exclusive(run_dir / "manifest.json", run_manifest)
    return run_manifest


def build_parser():
    parser = argparse.ArgumentParser(description="Run a bounded PoW Pilot matrix.")
    parser.add_argument("--cells", required=True)
    parser.add_argument("--calibration-record", required=True)
    parser.add_argument("--w", type=int, required=True)
    parser.add_argument("--batch-size", type=int, required=True)
    parser.add_argument("--warmup-count", type=int, required=True)
    parser.add_argument("--measured-count", type=int, required=True)
    parser.add_argument("--solve-timeout-policy", required=True)
    parser.add_argument("--output-root", required=True)  # no default output root
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--environment-class", required=True,
                        choices=manifest_mod.ENVIRONMENT_CLASSES)
    parser.add_argument("--frozen-md", default=None,
                        help="required: the FROZEN.md that lists --calibration-record as frozen "
                             f"({HASHCASH_ARCHIVE_FROZEN_MD} for the archived record, "
                             f"{HASHCASH_FROZEN_MD} for a 2026-10 record)")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--cooldown", type=float, default=2.0)
    parser.add_argument("--vdf-params-file", default=None)
    parser.add_argument("--vdf-invocation-timeout", type=float, default=300.0)
    parser.add_argument("--vdf-client-impl", choices=VDF_CLIENT_IMPLS, default="per-invocation",
                        help="per-invocation: the frozen VDF control path; unified: VDF cells "
                             "run through the Hashcash cell launch path")
    return parser


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if any(a == "--profile" or a.startswith("--profile=") for a in argv):
        try:
            args = profile_namespace(argv)
        except PilotRefused as exc:
            print(f"[!] refused: {exc}", file=sys.stderr)
            return EXIT_USAGE
    else:
        args = build_parser().parse_args(argv)
    if min(args.w, args.batch_size, args.measured_count) < 1 or args.warmup_count < 0:
        print("[!] --w, --batch-size and --measured-count must be positive", file=sys.stderr)
        return EXIT_USAGE
    saved_affinity = os.sched_getaffinity(0)
    try:
        run_manifest = run(args)
    except PilotRefused as exc:
        print(f"[!] refused: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except FileExistsError as exc:
        print(f"[!] refusing to overwrite an existing run: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except (CalibrationError, compat_check.TimeoutCapExceeded, OSError, ValueError,
            RuntimeError) as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_FAILED
    finally:
        os.sched_setaffinity(0, saved_affinity)
    print(f"[pilot] run {run_manifest['run_id']} finished: {len(run_manifest['cells'])} cells; "
          f"strays after: {run_manifest['stray_processes_after']}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
