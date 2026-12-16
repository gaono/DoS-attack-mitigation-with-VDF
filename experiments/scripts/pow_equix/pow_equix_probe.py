"""Equi-X pilot calibration probe (plan sections 11.2, 23.1-23.4; phase E6).

Measures, against the real ``libequix.so`` and on the current host:

* ``r_sol``  -- examined solutions per second, single worker, persistent context (23.1);
* ``context_init_ms`` over fresh contexts (23.1);
* ``effort_check`` -- Bernoulli pass rate of the effort test per grid ``E``, Wilson 95 % (23.2),
  one trial per fresh random challenge id (owner decision on 31.35, E8 follow-up);
* ``verify_us`` / ``effort_test_us`` on valid solutions (23.3);
* ``challenge_invalid_rate`` with the eight-zero dummy array ``D`` (23.4); a rate that was
  not measured (``--skip invalid``, or the ``D`` precondition failed) is recorded as null
  with its reason in ``measurement.unmeasured_rates``, never as 0 (N-07), and a
  calibration-grade run (no ``--skip``) aborts instead when the precondition fails;
* an end-to-end latency sweep through ``EquixBackend.solve`` / ``verify`` per ``E``
  (the usable-difficulty evidence of this pilot; not a plan-23 quantity);
* ``native_thread_count`` (11.2, 16.1): ``/proc/self/status`` ``Threads:`` right after
  native calls in this process, and ``/proc/<pid>/task`` of a child polled while it loops
  native solves; and ``failure_rate`` (11.2): native zero returns per native solve of the
  measured ``r_sol`` solves, a written record having 0 crashes because any native or
  worker error aborts the probe (E8 follow-up; both were constants before).

Writes raw CSVs, a probe report and a ``label = "pilot"`` record under ``--out-dir``.
The record is written to ``<id>.json.partial`` (exclusive, fsynced), validated there with
``load_calibration``, and published as ``<id>.json`` last, by hard link (never
overwriting), after the report; so ``<id>.json`` exists only for a complete, validated
run. Any failure once ``--out-dir`` exists (a native error included, 23 failure
handling) exits 1 and publishes no record: it leaves ``<id>.json.failed``, an envelope
with the stage, the error and the attempted record that the loader rejects.

Owner Q4 (FIX-LIST W): with SEED_STEADY_WARMUP set (in_node.py sets it), this process's cpus
(its affinity) are warmed to a steady frequency (experiments/seed/calibration/steady_warmup.py)
before the first timed measurement; without it, nothing.

``c_vdf_s_per_squaring`` comes from ``--vdf-reference``, the owner-decision-D1 equal-time
VDF reference that ``e8_record.py vdf-reference`` builds (the MEAN client VDF evaluation time
at the reference's base T divided by T); the record's ``vdf_reference`` cites that file by path and
sha256 with its policy. ``--vdf-record`` keeps the pilot behaviour: reuse the c_vdf of a
frozen calibration record. C4 (2026-11-10): the base work W of the effort check's ``Ebase``
and of the report's E(W) table is the reference's ``base_t`` (10,000 for the campaign);
with ``--vdf-record`` it stays the pilot's 5000 (PILOT_BASE_WORK).

Build facts the binary does not carry (upstream, tag, commits, compiler, cflags, HashX
salt, size and block mode; plan 8.1/8.2, 31.26) come from a build record bound to the
loaded library through its measured SHA-256: the pinned E5 record by default, or
``--build-record``. An unbound library is refused (exit 2) before ``--out-dir`` is
created, as is a checkout whose git HEAD cannot be read. The record also carries the
run's ``measurement.dirty_tree``, the build-record provenance with the ELF evidence read
from the loaded file, and the interpreter. The effort check draws a fresh random challenge
id for every trial (``EFFORT_CHECK_STREAM``); ``C_native`` embeds ``E`` (9.3), so trials are
never shared between grid values.
"""

import argparse
import csv
import errno
import hashlib
import json
import math
import multiprocessing
import os
import pathlib
import platform
import re
import secrets
import statistics
import struct
import subprocess
import sys
import time
import traceback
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

from src.pow.backends import ArchiveWriteRefused, refuse_archive_write  # noqa: E402
from src.pow.backends.base import ChallengeContext  # noqa: E402
from src.pow.backends.equix import backend as equix_backend, mapping, native  # noqa: E402
from src.pow.backends.equix.backend import (  # noqa: E402
    EquixBackend, challenge_prefix, effort_value, nonce_to_bytes, solution_bytes)
from src.pow.calibration import canonical_json, load_calibration  # noqa: E402
from experiments.scripts.pow_pilot import manifest as pilot_manifest  # noqa: E402
if str(_REPO_ROOT / "experiments" / "seed" / "calibration") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "experiments" / "seed" / "calibration"))
import steady_warmup  # noqa: E402  (owner Q4: the warm-up before the first timed sample)
import in_node_env  # noqa: E402  (owner decision D: the in-node record path)

TOOL_VERSION = "pow-equix-probe/1"
HANDLE = "equix-probe"
CHALLENGE_ID = bytes(range(16))
PROBE_EFFORT = 1                       # 23.1: fixed probe effort; the loop never stops on it
WARMUP_SOLVES = 5
UPSTREAM = "https://github.com/tevador/equix"
TAG, COMMIT, HASHX_COMMIT = ("v1.0.0", "1d3fc1334e531aae2ad893e9caaa393c04437328",
                             "28e3ab20ed44c9bce245be0fc5c1eda0e137266d")
# The E5 build record (committed log): the build facts of exactly one library, bound to it
# by its SHA-256. Never emitted for another library (that needs --build-record).
PINNED_BUILD_SOURCE = "docs/POW/equix/calibration/build-20260930T0736Z.log"
PINNED_BUILD_RECORD = {
    "so_sha256": "18623f29f722072501494f2e2515d8b7db5a6c1944f7672bf4f4ef0e009dc2ee",
    "upstream": UPSTREAM, "tag": TAG, "commit": COMMIT, "hashx_commit": HASHX_COMMIT,
    "compiler": "cc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
    "cflags": "-O3 -DNDEBUG -fPIC (CMAKE_BUILD_TYPE=Release)",
    "hashx_salt": "", "hashx_size": 8, "block_mode": "OFF",
}
BUILD_FACT_KEYS = ("upstream", "tag", "commit", "hashx_commit", "compiler", "cflags",
                   "hashx_salt", "hashx_size", "block_mode")
# --build-record JSON: exactly these keys; "source" names where its facts come from.
BUILD_RECORD_KEYS = frozenset({"so_sha256", "source", *BUILD_FACT_KEYS})
MAX_BUILD_RECORD_BYTES = 65536
_HEX40_RE = re.compile(r"[0-9a-f]{40}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
WILSON_Z = 1.959963984540054
EXPECTED_PASSES = 400                  # 23.2 trial budget (31.35 recommended value)
HALF_WIDTH_BOUND = 0.15                # 23.2 acceptance bound (31.35 recommended value)
VDF_REFERENCE_SCHEMA = ("pow-equix-vdf-reference", 1)   # e8_record.py vdf-reference (D1)
PILOT_BASE_WORK = 5000          # C4: the --vdf-record (pilot) path's base W, unchanged
EFFORT_CHECK_FIELDS = ("grid", "effort", "trial_index", "challenge_id_hex", "nonce_hex",
                       "solution_index", "r_value", "passed", "solutions_returned")
EFFORT_CHECK_STREAM = ("fresh challenge id per trial (secrets.token_bytes(16)), nonce 0; the trial "
                       "is the first solution of that challenge in u16le-x8 order")
_DECIMAL_RE = re.compile(r"[0-9]+(\.[0-9]+)?")
THREAD_CHILD_TIMEOUT_S = 30.0          # child start, and its loop beyond --threads-loop-s
THREAD_POLL_S = 0.0005                 # /proc/<pid>/task polling period (16.1)
NATIVE_THREADS_DEFINITION = (
    "plan 11.2 / 16.1: 1 + the extra threads observed by (a) /proc/self/status Threads: read "
    "right after each of the in-process native solves, against the count before the first, "
    "and (b) /proc/<pid>/task of a spawned child (its adapter built from the adapter's worker "
    "spec) polled while it loops native solves, against the child's count before its loop; "
    "native_thread_count is the larger")
FAILURE_RATE_DEFINITION = (
    "plan 11.2: native_zero_returns / native_solves over the measured r_sol solves; a native "
    "error (r_sol) or a worker error (latency) aborts the probe, so a written record has 0 "
    "worker crashes")


class ProbeAbort(RuntimeError):
    pass


class ProvenanceRefused(RuntimeError):
    """A pre-flight refusal: exit 2 before the output directory exists."""


# --- statistics -----------------------------------------------------------------

def stats(values):
    values = list(values)
    n = len(values)
    if n == 0:
        return {"n": 0}
    q = statistics.quantiles(values, n=100, method="inclusive") if n > 1 else [values[0]] * 99
    mean = statistics.fmean(values)
    std = statistics.stdev(values) if n > 1 else 0.0
    return {"n": n, "median": statistics.median(values), "mean": mean, "std": std,
            "cv": (std / mean) if mean else None, "p10": q[9], "p90": q[89],
            "min": min(values), "max": max(values)}


def wilson(passes, trials, z=WILSON_Z):
    p = passes / trials
    denom = 1 + z * z / trials
    centre = (p + z * z / (2 * trials)) / denom
    half = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials)) / denom
    return centre - half, centre + half


def dec(value, places=9):
    """A decimal string accepted by the ``mapping`` grammar (no sign, no exponent)."""
    text = f"{Fraction(value).__float__():.{places}f}".rstrip("0").rstrip(".")
    return text or "0"


# --- host facts -----------------------------------------------------------------

def host_facts():
    cpu_model = None
    try:
        with open("/proc/cpuinfo", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("model name"):
                    cpu_model = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    cpuset = None
    for path in ("/sys/fs/cgroup/cpuset.cpus.effective",):
        try:
            cpuset = pathlib.Path(path).read_text().strip()
        except OSError:
            pass
    return {
        "hardware": {"cpu_model": cpu_model, "logical_cpus": os.cpu_count(),
                     "machine": platform.machine(), "kernel": platform.release(),
                     "mem_total_kib": _meminfo("MemTotal")},
        "cpu_affinity": {"sched_getaffinity": sorted(os.sched_getaffinity(0)),
                         "cgroup_cpuset_cpus_effective": cpuset},
    }


def _meminfo(key):
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                if line.startswith(key + ":"):
                    return int(line.split()[1])
    except OSError:
        pass
    return None


def rss_kib():
    with open("/proc/self/status") as fh:
        for line in fh:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return None


def git_head():
    """Kept for calibrate_pow_vs_vdf.py; the probe's record uses git_provenance()."""
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=_REPO_ROOT, capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "0" * 40


def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def recordable_path(path):
    """A library path for the record without the user's home directory: relative to
    the repository root inside the checkout, ``<HOME>/...`` inside the home directory
    (the convention for personal paths in records), unchanged otherwise."""
    if not os.path.isabs(path):
        return path
    forms = list(dict.fromkeys((path, os.path.realpath(path))))
    for form in forms:
        p = pathlib.PurePosixPath(form)
        if p.is_relative_to(_REPO_ROOT):
            return p.relative_to(_REPO_ROOT).as_posix()
    home = os.path.expanduser("~")
    if home and home != "/":
        for base in dict.fromkeys((home, os.path.realpath(home))):
            for form in forms:
                p = pathlib.PurePosixPath(form)
                if p.is_relative_to(base):
                    return "<HOME>/" + p.relative_to(base).as_posix()
    return path


# --- provenance of the run and of the loaded build (F-15) -----------------------------

def git_provenance():
    """``(HEAD, dirty_tree)`` of this checkout, read by the run itself (never an invented
    commit). ``dirty_tree`` has the pilot and Hashcash tooling's semantics: any ``git status
    --porcelain`` output, untracked files included. Raises ProvenanceRefused."""
    try:
        head = pilot_manifest.git_head_full(_REPO_ROOT)
        porcelain = pilot_manifest.git_status_porcelain(_REPO_ROOT)
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        raise ProvenanceRefused(f"git provenance unavailable ({type(exc).__name__}: {exc}); "
                                "the probe never records an invented commit") from exc
    return head, bool(porcelain.strip())


def load_build_record(path):
    """Read a ``--build-record`` JSON: exactly BUILD_RECORD_KEYS, each type-checked.
    Returns ``(record, sha256 of the file)``; raises ProvenanceRefused otherwise."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BUILD_RECORD_BYTES + 1)
    except OSError as exc:
        raise ProvenanceRefused(f"build record {path}: {exc}") from exc
    if len(raw) > MAX_BUILD_RECORD_BYTES:
        raise ProvenanceRefused(f"build record {path}: larger than {MAX_BUILD_RECORD_BYTES} bytes")
    try:
        record = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProvenanceRefused(f"build record {path}: not JSON: {exc}") from exc
    if not isinstance(record, dict):
        raise ProvenanceRefused(f"build record {path}: not a JSON object")
    missing, unknown = BUILD_RECORD_KEYS - set(record), set(record) - BUILD_RECORD_KEYS
    if missing or unknown:
        raise ProvenanceRefused(f"build record {path}: keys differ: missing {sorted(missing)}, "
                                f"unknown {sorted(unknown)}")
    problems = []
    for key, pattern in (("so_sha256", _HEX64_RE), ("commit", _HEX40_RE),
                         ("hashx_commit", _HEX40_RE)):
        if not isinstance(record[key], str) or not pattern.fullmatch(record[key]):
            problems.append(f"{key} must be lowercase hex of its documented length")
    for key in ("upstream", "tag", "compiler", "cflags", "block_mode", "source"):
        if not isinstance(record[key], str) or not record[key]:
            problems.append(f"{key} must be a non-empty string")
    if not isinstance(record["hashx_salt"], str):
        problems.append("hashx_salt must be a string (empty for no salt)")
    size = record["hashx_size"]
    if isinstance(size, bool) or not isinstance(size, int) or size < 1:
        problems.append("hashx_size must be a positive integer")
    if problems:
        raise ProvenanceRefused(f"build record {path}: " + "; ".join(problems))
    return record, hashlib.sha256(raw).hexdigest()


def bind_build_record(ident, build_record_path=None):
    """The build facts of the loaded library (plan 8.1/8.2, 31.26: build-record provenance,
    bound to the binary through its SHA-256, never presented as runtime-observed).

    Returns ``(facts, provenance)``; the facts come from the pinned E5 build record or
    from ``build_record_path``, and only if that record names the loaded library's
    measured so_sha256. Raises ProvenanceRefused otherwise (nothing is written)."""
    measured = ident["so_sha256"]
    if build_record_path is None:
        record, source = PINNED_BUILD_RECORD, PINNED_BUILD_SOURCE
        if record["so_sha256"] != measured:
            raise ProvenanceRefused(
                f"the loaded library (so_sha256 {measured}) is not the build the pinned build "
                f"record {PINNED_BUILD_SOURCE} names (so_sha256 {record['so_sha256']}); pass "
                "--build-record <json> naming this library's build")
        try:
            raw = (_REPO_ROOT / PINNED_BUILD_SOURCE).read_bytes()
        except OSError as exc:
            raise ProvenanceRefused(f"pinned build record {PINNED_BUILD_SOURCE}: {exc}") from exc
        lines = [line.strip() for line in raw.decode("utf-8", "replace").splitlines()]
        if f"so_sha256: {measured}" not in lines:
            raise ProvenanceRefused(f"pinned build record {PINNED_BUILD_SOURCE} does not name "
                                    f"so_sha256 {measured}")
        source_sha256 = hashlib.sha256(raw).hexdigest()
    else:
        record, source_sha256 = load_build_record(build_record_path)
        source = recordable_path(os.path.abspath(build_record_path))
        if record["so_sha256"] != measured:
            raise ProvenanceRefused(
                f"build record {build_record_path} names so_sha256 {record['so_sha256']}, but "
                f"the loaded library has so_sha256 {measured}")
    facts = {key: record[key] for key in BUILD_FACT_KEYS}
    return facts, {"source": source, "source_sha256": source_sha256, "binding": "so_sha256",
                   "bound_so_sha256": measured}


def elf_build_evidence(data):
    """What an ELF64 little-endian image says about its own build: the ``.comment``
    strings (the compiler ident) and the GNU build-id. Recorded only, never enforced; the
    cflags and the upstream commits cannot be read back from the binary."""
    if data[:4] != b"\x7fELF" or data[4:6] != b"\x02\x01":
        return {"elf_comment": None, "gnu_build_id": None,
                "reason": "not an ELF64 little-endian image"}
    try:
        (shoff,) = struct.unpack_from("<Q", data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        if shnum == 0 or shentsize != 64 or shstrndx >= shnum:
            raise ValueError(f"section header table: shnum={shnum}, shentsize={shentsize}, "
                             f"shstrndx={shstrndx}")
        sections = []
        for index in range(shnum):
            name, sh_type, _flags, _addr, offset, size = struct.unpack_from(
                "<IIQQQQ", data, shoff + 64 * index)
            if sh_type != 8 and offset + size > len(data):  # 8 = SHT_NOBITS (no file bytes)
                raise ValueError(f"section {index} lies outside the file")
            sections.append((name, sh_type, offset, size))
        _, _, names_at, names_size = sections[shstrndx]
        names = data[names_at:names_at + names_size]
        comment, build_id = [], None
        for name, sh_type, offset, size in sections:
            label = names[name:names.index(b"\0", name)].decode("ascii", "replace")
            body = data[offset:offset + size]
            if label == ".comment":
                comment += [s.decode("utf-8", "replace") for s in body.split(b"\0") if s]
            elif label == ".note.gnu.build-id":
                namesz, descsz, note_type = struct.unpack_from("<III", body, 0)
                desc_at = 12 + (namesz + 3) // 4 * 4
                if (note_type != 3 or body[12:12 + namesz] != b"GNU\0"  # NT_GNU_BUILD_ID
                        or desc_at + descsz > len(body)):
                    raise ValueError("malformed .note.gnu.build-id")
                build_id = body[desc_at:desc_at + descsz].hex()
        return {"elf_comment": comment, "gnu_build_id": build_id, "reason": None}
    except (struct.error, ValueError, IndexError) as exc:
        return {"elf_comment": None, "gnu_build_id": None, "reason": f"unparseable ELF: {exc}"}


def measured_build_evidence(ident):
    """ELF evidence of the library actually loaded, read from bytes whose SHA-256 must be
    the measured so_sha256; a virtual library (a test adapter) has no file to read."""
    if ident.get("library_path_kind") != "file":
        return {"elf_comment": None, "gnu_build_id": None,
                "reason": "virtual library: no file to inspect"}
    with open(ident["library_path"], "rb") as fh:
        data = fh.read()
    if hashlib.sha256(data).hexdigest() != ident["so_sha256"]:
        raise ProbeAbort(f"{ident['library_path']} no longer has the loaded library's "
                         f"so_sha256 {ident['so_sha256']}")
    return elf_build_evidence(data)


def base_work(vdf_reference):
    """C4: the base W (``Ebase``, the E(W) table's first W): the VDF reference's base_t
    (``--vdf-reference``), else the pilot's PILOT_BASE_WORK (``--vdf-record``)."""
    base_t = vdf_reference.get("base_t")
    return base_t if isinstance(base_t, int) and not isinstance(base_t, bool) \
        else PILOT_BASE_WORK


def c_vdf_source(args):
    """``(c_vdf, vdf_reference block)``: from ``--vdf-reference`` (owner decision D1), or the
    reused c_vdf of the frozen record ``--vdf-record``. Raises ProvenanceRefused."""
    if args.vdf_reference is None:
        vdf_raw = json.loads(pathlib.Path(args.vdf_record).read_text())
        return vdf_raw["backend_payload"]["c_vdf_s_per_squaring"], {
            "calibration_id": vdf_raw["calibration_id"],
            "record_path": str(args.vdf_record),
            "record_sha256": sha256_file(args.vdf_record),
            "policy": "reuse of the frozen same-host Hashcash c_vdf (development)"}
    path = args.vdf_reference
    try:
        ref = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ProvenanceRefused(f"VDF reference {path}: {exc}") from exc
    if (not isinstance(ref, dict)
            or (ref.get("schema_family"), ref.get("schema_version")) != VDF_REFERENCE_SCHEMA):
        raise ProvenanceRefused(f"VDF reference {path}: not a {VDF_REFERENCE_SCHEMA[0]}/"
                                f"{VDF_REFERENCE_SCHEMA[1]} document")
    c_vdf = ref.get("c_vdf_s_per_squaring")
    if (not isinstance(c_vdf, str) or not _DECIMAL_RE.fullmatch(c_vdf)
            or not 0 < Fraction(c_vdf) <= mapping.C_VDF_MAX):
        raise ProvenanceRefused(f"VDF reference {path}: c_vdf_s_per_squaring must be a "
                                "positive decimal string")
    problems = [key for key in ("reference_id", "policy", "c_vdf_estimator")
                if not isinstance(ref.get(key), str) or not ref[key]]
    if isinstance(ref.get("base_t"), bool) or not isinstance(ref.get("base_t"), int):
        problems.append("base_t")
    target = ref.get("target_mean_s")
    if isinstance(target, bool) or not isinstance(target, (int, float)) or not target > 0:
        problems.append("target_mean_s")
    if problems:
        raise ProvenanceRefused(f"VDF reference {path}: invalid {', '.join(problems)}")
    return c_vdf, {"reference_id": ref["reference_id"],
                   "reference_path": recordable_path(os.path.abspath(path)),
                   "reference_sha256": sha256_file(path), "policy": ref["policy"],
                   "c_vdf_estimator": ref["c_vdf_estimator"], "base_t": ref["base_t"],
                   "target_mean_s": target}


# --- native helpers --------------------------------------------------------------

def alloc(adapter, flags):
    status, handle = adapter.alloc(flags)
    if status != native.ALLOC_OK:
        raise ProbeAbort(f"equix_alloc(flags={flags}) returned {status}")
    return handle


def examine(adapter, handle, prefix, nonce, effort):
    """One native solve plus the effort hash of every returned solution."""
    nonce_bytes = nonce_to_bytes(nonce)
    c_native = prefix + nonce_bytes
    sols = adapter.solve(handle, c_native)  # NativeCallError propagates -> abort
    out = []
    for idx in sorted((tuple(s) for s in sols), key=solution_bytes):
        r_value = effort_value(c_native, solution_bytes(idx))
        out.append((idx, r_value, mapping.effort_passes(r_value, effort)))
    return c_native, out


# --- measurements -----------------------------------------------------------------

def proc_threads(pid="self"):
    """``Threads:`` of ``/proc/<pid>/status``."""
    with open(f"/proc/{pid}/status", encoding="ascii") as fh:
        for line in fh:
            if line.startswith("Threads:"):
                return int(line.split()[1])
    raise ProbeAbort(f"/proc/{pid}/status has no Threads: line")


def _native_thread_child(factory, config, flags, loop_s, conn):
    """The child of ``measure_native_threads``: its own adapter and context, then native
    solves for ``loop_s`` seconds; reports ``("done", solves)`` or ``("error", text)``."""
    try:
        adapter = factory(config)
        handle = alloc(adapter, flags)
        prefix = challenge_prefix(HANDLE, secrets.token_bytes(16), PROBE_EFFORT)
        conn.send("ready")
        conn.recv()
        solves, end = 0, time.monotonic() + loop_s
        while time.monotonic() < end:
            adapter.solve(handle, prefix + nonce_to_bytes(solves))
            solves += 1
        adapter.free(handle)
        conn.send(("done", solves))
    except Exception as exc:  # reported to the parent, which aborts
        conn.send(("error", f"{type(exc).__name__}: {exc}"))


def measure_native_threads(adapter, handle, flags, calls, loop_s):
    """``native_thread_count`` by both methods of 16.1 (see NATIVE_THREADS_DEFINITION)."""
    prefix = challenge_prefix(HANDLE, secrets.token_bytes(16), PROBE_EFFORT)
    before = proc_threads()
    after = []
    for nonce in range(calls):
        adapter.solve(handle, prefix + nonce_to_bytes(nonce))
        after.append(proc_threads())
    in_process = {"calls": calls, "threads_before": before, "threads_after_max": max(after),
                  "count": 1 + max(0, max(after) - before)}

    factory, config = adapter.worker_spec()
    # spawn, never fork: a native library that leaves threads behind makes this process
    # multi-threaded, and fork from a multi-threaded process may deadlock the child
    mp = multiprocessing.get_context("spawn")
    parent, child = mp.Pipe()
    proc = mp.Process(target=_native_thread_child,
                      args=(factory, config, flags, loop_s, child), daemon=True)
    proc.start()
    try:
        if not parent.poll(THREAD_CHILD_TIMEOUT_S):
            raise ProbeAbort("native_thread_count: the child loop did not start")
        msg = parent.recv()
        if msg != "ready":
            raise ProbeAbort(f"native_thread_count: the child loop failed: {msg[1]}")
        task = f"/proc/{proc.pid}/task"
        baseline = peak = len(os.listdir(task))
        polls = 0
        parent.send("go")
        deadline = time.monotonic() + loop_s + THREAD_CHILD_TIMEOUT_S
        while not parent.poll():
            if time.monotonic() > deadline:
                raise ProbeAbort("native_thread_count: the child loop did not finish")
            try:
                peak = max(peak, len(os.listdir(task)))
            except FileNotFoundError:
                break
            polls += 1
            time.sleep(THREAD_POLL_S)
        kind, value = parent.recv()
        if kind != "done":
            raise ProbeAbort(f"native_thread_count: the child loop failed: {value}")
        if polls == 0:
            raise ProbeAbort("native_thread_count: no /proc poll fell inside the child loop")
    finally:
        proc.join(THREAD_CHILD_TIMEOUT_S)
        if proc.is_alive():
            proc.kill()
            proc.join(THREAD_CHILD_TIMEOUT_S)
    child_loop = {"start_method": mp.get_start_method(), "loop_s": loop_s,
                  "native_solves": value, "polls": polls, "threads_before": baseline,
                  "threads_max": peak, "count": 1 + max(0, peak - baseline)}
    return {"definition": NATIVE_THREADS_DEFINITION, "in_process": in_process,
            "child_loop": child_loop,
            "native_thread_count": max(in_process["count"], child_loop["count"])}

def measure_context_init(adapter, flags, count, writer):
    times = []
    for i in range(count):
        t0 = time.perf_counter()
        handle = alloc(adapter, flags)
        dt = 1000.0 * (time.perf_counter() - t0)
        adapter.free(handle)
        times.append(dt)
        writer.writerow([i, f"{dt:.6f}"])
    return times


def measure_r_sol(adapter, handle, samples, solves_per_sample, writer, valid_out, keep_valid):
    # Every solve, warm-up included, is the first nonce (0) of a fresh challenge id drawn as real
    # runs draw them (secrets.token_bytes(16), src/pow/selector.py), not one fixed id with nonces
    # 0, 1, 2, ..., a stream no real solve examines (DLOG E8 round 4, A25-38).
    def fresh_prefix():
        return challenge_prefix(HANDLE, secrets.token_bytes(16), PROBE_EFFORT)

    for _ in range(WARMUP_SOLVES):
        examine(adapter, handle, fresh_prefix(), 0, PROBE_EFFORT)
    rates, solve_ms, per_solve, zero = [], [], [], 0
    for s in range(samples):
        steady_warmup.sample_gap()   # stage 8 (F-26): the in-run idle gap, cold regime
        returned = examined = zeros = 0
        t0 = time.monotonic()
        for _ in range(solves_per_sample):
            prefix = fresh_prefix()
            c0 = time.monotonic()
            c_native, out = examine(adapter, handle, prefix, 0, PROBE_EFFORT)
            solve_ms.append(1000.0 * (time.monotonic() - c0))
            returned += len(out)
            examined += len(out)
            per_solve.append(len(out))
            if not out:
                zeros += 1
            if len(valid_out) < keep_valid:
                valid_out.extend((c_native, idx) for idx, _, _ in out)
        wall = time.monotonic() - t0
        rate = examined / wall
        rates.append(rate)
        zero += zeros
        writer.writerow([s, "measured", solves_per_sample, returned, examined, zeros,
                         f"{wall:.6f}", f"{rate:.6f}"])
    return rates, solve_ms, per_solve, zero


def effort_budget(effort):
    """Plan 23.2's trial budget ``ceil(400 / p_E)``, in exact arithmetic."""
    return math.ceil(Fraction(EXPECTED_PASSES) / mapping.p_effort(effort))


def measure_effort_check(adapter, handle, grid, writer, max_trials):
    """Plan 23.2's effort check (owner decision on 31.35, E8 follow-up). Each Bernoulli trial
    is the first solution, in u16le-x8 order, of one native solve of a FRESH random challenge
    id, so no two trials share a challenge and no run replays a stream. A solve without a
    solution is counted, not tried. ``ceil(400 / p_E)`` trials per grid value; a value passes
    when the exact p_E lies in the Wilson 95 % interval and the half-width is <= 0.15 p_E."""
    results = {}
    trial_index = 0
    nonce = nonce_to_bytes(0)
    for label, effort in grid:
        p_exact = mapping.p_effort(effort)
        full = effort_budget(effort)
        budget = min(full, max_trials)
        for _ in range(WARMUP_SOLVES):  # warm-up solves on fresh challenges, never trials
            examine(adapter, handle, challenge_prefix(HANDLE, secrets.token_bytes(16), effort), 0,
                    effort)
        trials = passes = zero = 0
        t0 = time.monotonic()
        while trials < budget:
            challenge_id = secrets.token_bytes(16)
            _, out = examine(adapter, handle, challenge_prefix(HANDLE, challenge_id, effort), 0,
                             effort)
            if not out:
                zero += 1
                continue
            _, r_value, passed = out[0]
            trials += 1
            passes += passed
            trial_index += 1
            writer.writerow([label, effort, trial_index, challenge_id.hex(), nonce.hex(), 0,
                             r_value, int(passed), len(out)])
        low, high = wilson(passes, trials)
        half = (high - low) / 2
        p = float(p_exact)
        results[label] = {
            "effort": effort, "trials": trials, "passes": passes, "p_exact": str(p_exact),
            "p_exact_float": p, "p_hat": passes / trials, "wilson95": [low, high],
            "half_width_rel": half / p, "budget": budget, "budget_full": budget == full,
            "pass": bool(low <= p <= high and half <= HALF_WIDTH_BOUND * p),
            "zero_solution_challenges": zero, "stream": EFFORT_CHECK_STREAM,
            "wall_s": time.monotonic() - t0,
        }
        print(f"[effort_check] {label} E={effort} trials={trials} passes={passes} "
              f"p_hat={passes / trials:.6g} p={p:.6g} pass={results[label]['pass']}",
              file=sys.stderr)
    return results


def measure_verify(adapter, valid, samples, calls, writer):
    vhandle = alloc(adapter, native.EQUIX_CTX_VERIFY | adapter_flags)
    try:
        pool = list(valid)
        for c_native, idx in pool[:WARMUP_SOLVES]:
            adapter.verify(vhandle, c_native, idx)
        verify_us, effort_us = [], []
        for s in range(samples):
            t0 = time.perf_counter()
            for k in range(calls):
                c_native, idx = pool[(s * calls + k) % len(pool)]
                code = adapter.verify(vhandle, c_native, idx)
                if code != native.EQUIX_OK:
                    raise ProbeAbort(f"valid solution rejected: {native.result_name(code)}")
            v_us = 1e6 * (time.perf_counter() - t0) / calls
            t0 = time.perf_counter()
            for k in range(calls):
                c_native, idx = pool[(s * calls + k) % len(pool)]
                effort_value(c_native, solution_bytes(idx))
            e_us = 1e6 * (time.perf_counter() - t0) / calls
            verify_us.append(v_us)
            effort_us.append(e_us)
            writer.writerow([s, calls, f"{v_us:.4f}", f"{e_us:.4f}"])
        return verify_us, effort_us
    finally:
        adapter.free(vhandle)


def measure_challenge_invalid(adapter, shandle, n, writer):
    vhandle = alloc(adapter, native.EQUIX_CTX_VERIFY | adapter_flags)
    dummy = (0,) * 8
    prefix = challenge_prefix(HANDLE, CHALLENGE_ID, PROBE_EFFORT)
    try:
        # precondition: D must fail on a sum, never on order, for a solvable challenge
        pre = None
        for nonce in range(2 * 10 ** 9, 2 * 10 ** 9 + 64):
            c = prefix + nonce_to_bytes(nonce)
            if adapter.solve(shandle, c):
                pre = native.result_name(adapter.verify(vhandle, c, dummy))
                break
        if pre not in ("EQUIX_PARTIAL_SUM", "EQUIX_FINAL_SUM"):
            # 23.4: not measured; the record carries null with this reason (N-07)
            return {"measured": False, "precondition_result": pre,
                    "reason": (f"precondition failed: the dummy array D returned {pre} on a "
                               "solvable challenge (expected EQUIX_PARTIAL_SUM or "
                               "EQUIX_FINAL_SUM); decision 31.24 is reopened (plan 23.4)")}
        invalid = disagreements = 0
        start = 3 * 10 ** 9
        for nonce in range(start, start + n):
            c = prefix + nonce_to_bytes(nonce)
            code = adapter.verify(vhandle, c, dummy)
            solve_count = ""
            if code == native.EQUIX_CHALLENGE:
                invalid += 1
                solve_count = len(adapter.solve(shandle, c))
                disagreements += solve_count != 0
            if code == native.EQUIX_CHALLENGE or nonce % 100 == 0:
                writer.writerow([nonce_to_bytes(nonce).hex(), native.result_name(code),
                                 solve_count])
        if disagreements:
            raise ProbeAbort(f"{disagreements} EQUIX_CHALLENGE nonce(s) with solutions")
        low, high = wilson(invalid, n) if invalid else (0.0, 3.0 / n)
        return {"measured": True, "n": n, "invalid": invalid, "rate": invalid / n,
                "interval": [low, high], "interval_kind": "wilson95" if invalid else "rule-of-three",
                "precondition_result": pre, "cross_check_disagreements": disagreements,
                "csv_rows": "every EQUIX_CHALLENGE nonce plus every 100th nonce"}
    finally:
        adapter.free(vhandle)


def measure_latency(mode, library, grid, writer, deadline_s):
    """End-to-end ``EquixBackend.solve`` + ``verify`` per effort (one persistent worker)."""
    client = EquixBackend(hashx_mode=mode, library_path=library, workers=1)
    client.start()
    server = EquixBackend(hashx_mode=mode, library_path=library, role="server")
    server.start()
    results = {}
    try:
        for effort, count in grid:
            work = mapping.EquixWork(effort=effort, intended_expected_solutions=effort)
            walls, examined, verify_ms = [], [], []
            for i in range(count):
                # a fresh challenge id per trial, drawn as real runs draw them (DLOG E8 round 4)
                ctx = ChallengeContext(handle=f"lat-{effort}-{i}",
                                       challenge_id=secrets.token_bytes(16),
                                       work_param=1, challenge_payload=b"")
                r = client.solve(ctx, work, workers=1,
                                 deadline_monotonic=time.monotonic() + deadline_s)
                m = r.backend_metrics
                if r.outcome != "solved":
                    writer.writerow([effort, i, r.outcome, f"{r.solve_wall_s:.6f}", "", "", "",
                                     m.get("error_class")])
                    if r.outcome == "error":
                        raise ProbeAbort(f"solve error at E={effort}: {m.get('error_class')}")
                    continue
                v = server.verify(ctx, work, r.solution_payload)
                if not v.valid:
                    raise ProbeAbort(f"own solution rejected at E={effort}: {v.reason}")
                walls.append(r.solve_wall_s)
                examined.append(m.get("solutions_examined"))
                verify_ms.append(1000.0 * v.backend_verify_s)
                writer.writerow([effort, i, r.outcome, f"{r.solve_wall_s:.6f}",
                                 f"{r.solve_cpu_s:.6f}" if r.solve_cpu_s is not None else "",
                                 m.get("solutions_examined"), f"{1000.0 * v.backend_verify_s:.4f}",
                                 ""])
            results[str(effort)] = {"count": count, "solved": len(walls),
                                    "solve_wall_s": stats(walls),
                                    "solutions_examined": stats(examined),
                                    "backend_verify_ms": stats(verify_ms)}
            s = results[str(effort)]["solve_wall_s"]
            print(f"[latency] E={effort} n={len(walls)} median={s.get('median')} "
                  f"p90={s.get('p90')} cv={s.get('cv')}", file=sys.stderr)
    finally:
        client.close()
        server.close()
    return results, client.lifecycle_summary(), server.lifecycle_summary()


# --- publishing ----------------------------------------------------------------------

def _write_exclusive_fsynced(path, data):
    """Create ``path`` (never an existing file), write ``data`` and fsync it."""
    with open(path, "xb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _publish(partial, final, published):
    """Give the fsynced ``partial`` its final name without ever overwriting, as
    ``_publish_run_local_verdicts`` in src/dos/detection_server.py does: a hard link
    (EEXIST instead of overwriting), then unlink the partial; ``os.rename`` only where hard
    links are unavailable and ``final`` is absent. ``final`` joins ``published`` once it
    exists, so a later failure can withdraw it."""
    try:
        os.link(partial, final)
    except OSError as exc:
        if exc.errno == errno.EEXIST or os.path.lexists(final):
            raise
        os.rename(partial, final)  # no hard links here; final checked absent
        published.append(final)
    else:
        published.append(final)
        os.unlink(partial)


def _record_failure(out, cid, run, exc):
    """Mark a failed run; never raises. No ``<cid>.json`` and no partial file remain (a
    report published just before the failure becomes ``<cid>_probe_report.json.failed``),
    and ``<cid>.json.failed`` holds the stage, the error and the attempted record (null
    before one was built) in an envelope the loader rejects: it has no top-level
    integrity_sha256 and none of the record keys. Returns the marker path, or None."""
    problems = []
    for path in reversed(run["published"]):  # the record (published last) first
        try:
            if path.name == f"{cid}.json":
                os.unlink(path)
            else:
                _publish(path, path.with_name(path.name + ".failed"), [])
        except OSError as e:
            problems.append(f"{path.name}: {type(e).__name__}: {e}")
    for name in (f"{cid}.json.partial", f"{cid}_probe_report.json.partial"):
        try:
            os.unlink(out / name)
        except FileNotFoundError:
            pass
        except OSError as e:
            problems.append(f"{name}: {type(e).__name__}: {e}")
    envelope = {
        "status": "failed", "stage": run["stage"], "error": f"{type(exc).__name__}: {exc}",
        "traceback": "".join(traceback.format_exception(exc)),
        "note": (f"not a calibration record: the probe failed at stage {run['stage']!r} and "
                 f"published no {cid}.json; load_calibration rejects this file"),
        "cleanup_errors": problems, "attempted_record": run["record"]}
    marker = out / f"{cid}.json.failed"
    try:
        text = json.dumps(envelope, indent=2, sort_keys=True, default=str) + "\n"
        with open(marker, "x", encoding="utf-8") as fh:
            fh.write(text)
    except Exception as e:  # never mask the run's own failure
        print(f"[!] failure marker {marker} not written: {type(e).__name__}: {e}\n"
              + envelope["traceback"], file=sys.stderr)
        return None
    for problem in problems:
        print(f"[!] cleanup after the failure: {problem}", file=sys.stderr)
    return marker


# --- driver ------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--library", default=None,
                    help="absolute path of libequix.so (default: POW_EQUIX_LIBRARY, then "
                         "~/.local/opt/equix/lib/libequix.so, then /opt/equix/lib/libequix.so)")
    ap.add_argument("--mode", choices=mapping.HASHX_MODES, required=True)
    ap.add_argument("--calibration-id", required=True)
    ap.add_argument("--out-dir", required=True)
    vdf_source = ap.add_mutually_exclusive_group(required=True)
    vdf_source.add_argument("--vdf-record",
                            help="frozen calibration record that supplies c_vdf_s_per_squaring")
    vdf_source.add_argument("--vdf-reference",
                            help="equal-time VDF reference (pow-equix-vdf-reference/1, owner "
                                 "decision D1) that supplies c_vdf_s_per_squaring")
    ap.add_argument("--samples", type=int, default=30)
    ap.add_argument("--solves-per-sample", type=int, default=200)
    ap.add_argument("--context-init-count", type=int, default=10)
    ap.add_argument("--verify-samples", type=int, default=30)
    ap.add_argument("--verify-calls", type=int, default=1000)
    ap.add_argument("--challenge-invalid-n", type=int, default=100_000)
    ap.add_argument("--threads-calls", type=int, default=20,
                    help="in-process native solves read for Threads: (16.1, first method)")
    ap.add_argument("--threads-loop-s", type=float, default=0.5,
                    help="seconds a child loops native solves under /proc polling (16.1)")
    ap.add_argument("--effort-grid", default="4,16,64,256")
    ap.add_argument("--effort-max-trials", type=int, default=150_000)
    ap.add_argument("--latency-grid", default="1:30,4:30,16:30,64:30,256:30,1024:20,4096:10")
    ap.add_argument("--latency-deadline-s", type=float, default=600.0)
    ap.add_argument("--skip", default="",
                    help="comma list of: effort,invalid,latency (a run that skips nothing is "
                         "calibration-grade: an unmeasurable challenge_invalid_rate aborts it)")
    ap.add_argument("--build-record", default=None,
                    help="JSON build record of the loaded library: exactly the keys "
                         f"{', '.join(sorted(BUILD_RECORD_KEYS))}; it must name the library's "
                         "so_sha256 (default: the pinned E5 build record "
                         f"{PINNED_BUILD_SOURCE}, which binds only that build)")
    args = ap.parse_args(argv)
    if args.threads_calls < 1 or not args.threads_loop_s > 0:
        ap.error("--threads-calls must be >= 1 and --threads-loop-s > 0")
    try:
        refuse_archive_write(args.out_dir)
    except ArchiveWriteRefused as exc:
        ap.error(str(exc))
    skip = {s for s in args.skip.split(",") if s}

    out = pathlib.Path(args.out_dir)
    cid = args.calibration_id
    library, library_source, _tried = equix_backend.resolve_library_path(args.library)
    library = os.path.realpath(library)
    global adapter_flags
    adapter_flags = native.mode_flags(args.mode)

    adapter = native.NativeAdapter()
    adapter.load(library)
    ident = adapter.identity()
    try:  # pre-flight: a refusal exits 2 before the output directory exists
        c_vdf, vdf_reference = c_vdf_source(args)
        build_facts, build_provenance = bind_build_record(ident, args.build_record)
        git_commit, dirty_tree = git_provenance()
    except ProvenanceRefused as exc:
        ap.error(str(exc))

    out.mkdir(parents=True, exist_ok=False)
    run = {"stage": "measure", "record": None, "published": []}
    try:
        summary = _measure_and_publish(args, out, cid, skip, library, library_source,
                                       vdf_reference, c_vdf, adapter, ident, build_facts,
                                       build_provenance, git_commit, dirty_tree, run)
    except BaseException as exc:
        marker = _record_failure(out, cid, run, exc)
        print(f"[!] probe failed at stage {run['stage']}, no record published: "
              f"{type(exc).__name__}: {exc} (failure marker: {marker})", file=sys.stderr)
        if not isinstance(exc, Exception):
            raise
        return 1
    print(json.dumps(summary, indent=2))
    return 0


def _measure_and_publish(args, out, cid, skip, library, library_source, vdf_reference, c_vdf,
                         adapter, ident, build_facts, build_provenance, git_commit, dirty_tree,
                         run):
    """Everything once the output directory exists. ``run`` carries the stage, the attempted
    record and the published paths to main()'s failure path. Returns the stdout summary."""
    if steady_warmup.active():           # owner Q4 (FIX-LIST W); nothing without it
        run["stage"] = "steady-warmup"
        steady_warmup.maybe_warm_up(f"{cid} pow_equix_probe")       # this process's affinity
        run["stage"] = "measure"
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    t_start = time.monotonic()
    rss0 = rss_kib()
    # N-07: a run that skips nothing is calibration-grade; it never records an unmeasured rate
    calibration_grade = not skip

    files = {}

    def open_csv(name, header):
        path = out / f"{cid}_{name}.csv"
        fh = open(path, "w", newline="")
        w = csv.writer(fh)
        w.writerow(header)
        files[name] = (path, fh)
        return w

    try:
        w_ctx = open_csv("context_init", ["index", "alloc_ms"])
        ctx_ms = measure_context_init(adapter, native.EQUIX_CTX_SOLVE | adapter_flags,
                                      args.context_init_count, w_ctx)
        rss_before_ctx = rss_kib()
        shandle = alloc(adapter, native.EQUIX_CTX_SOLVE | adapter_flags)
        rss_after_ctx = rss_kib()
        valid = []
        w_s = open_csv("samples", ["sample_index", "phase", "native_solves", "solutions_returned",
                                   "solutions_examined", "zero_returns", "wall_s", "sol_per_s"])
        rates, solve_ms, per_solve, zero = measure_r_sol(
            adapter, shandle, args.samples, args.solves_per_sample, w_s, valid, 5000)
        rss_after_solves = rss_kib()
        r_sol = statistics.median(rates)
        print(f"[r_sol] median={r_sol:.3f} sol/s", file=sys.stderr)
        native_threads = measure_native_threads(adapter, shandle,
                                                native.EQUIX_CTX_SOLVE | adapter_flags,
                                                args.threads_calls, args.threads_loop_s)
        print(f"[threads] native_thread_count={native_threads['native_thread_count']}",
              file=sys.stderr)

        base_w = base_work(vdf_reference)                    # C4
        effort_base = mapping.round_half_up(base_w * Fraction(c_vdf) * Fraction(repr(r_sol)))
        from src.vdf_selector.growth import MAX_TIME_PARAMETER
        effort_plateau = mapping.round_half_up(MAX_TIME_PARAMETER * Fraction(c_vdf)
                                               * Fraction(repr(r_sol)))
        grid = [(f"E{e}", int(e)) for e in args.effort_grid.split(",") if e]
        grid.append(("Ebase", max(1, effort_base)))
        effort_check = {"skipped": True}
        if "effort" not in skip:
            w_e = open_csv("effort_check", list(EFFORT_CHECK_FIELDS))
            effort_check = measure_effort_check(adapter, shandle, grid, w_e,
                                                args.effort_max_trials)
            effort_check["Eplateau"] = {
                "effort": effort_plateau, "measured": False,
                "reason": (f"budget ceil(400/p_E) = {effort_budget(effort_plateau)}"
                           " trials is infeasible for a development pilot on this host")}

        w_v = open_csv("verify", ["sample_index", "calls", "verify_us", "effort_test_us"])
        verify_us, effort_us = measure_verify(adapter, valid, args.verify_samples,
                                              args.verify_calls, w_v)

        invalid = {"measured": False, "reason": "skipped by --skip invalid"}
        if "invalid" not in skip:
            w_i = open_csv("challenge_invalid", ["nonce_hex", "verify_result", "solve_count"])
            invalid = measure_challenge_invalid(adapter, shandle, args.challenge_invalid_n, w_i)
            if not invalid["measured"] and calibration_grade:
                raise ProbeAbort(f"challenge_invalid_rate not measured: {invalid['reason']}; "
                                 "a calibration-grade run (no --skip) aborts (N-07)")
        adapter.free(shandle)
        rss_after_free = rss_kib()

        latency = {"skipped": True}
        client_summary = server_summary = None
        if "latency" not in skip:
            lat_grid = [tuple(int(x) for x in item.split(":")) for item in args.latency_grid.split(",")]
            w_l = open_csv("latency", ["effort", "index", "outcome", "solve_wall_s", "solve_cpu_s",
                                       "solutions_examined", "backend_verify_ms", "error_class"])
            latency, client_summary, server_summary = measure_latency(
                args.mode, library, lat_grid, w_l, args.latency_deadline_s)
    finally:  # ProbeAbort / NativeCallError reach main()'s failure path (no record)
        for _, fh in files.values():
            fh.close()

    run["stage"] = "record"
    # measured: the latency sweep's worker start method, otherwise this interpreter's default
    start_method = (client_summary["start_method"] if client_summary
                    else multiprocessing.get_context().get_start_method())
    counters = adapter.counters()
    r_stats = stats(rates)
    s_ms = stats(solve_ms)
    csv_hashes = {name: {"path": str(path), "sha256": sha256_file(path)}
                  for name, (path, _) in files.items()}
    facts = host_facts()
    effort_limit = mapping.INITIAL_EFFORT_LIMIT
    payload = {
        "construction": mapping.CONSTRUCTION,
        "native_effort_unit": mapping.NATIVE_EFFORT_UNIT,
        "c_vdf_s_per_squaring": c_vdf,
        "vdf_reference": vdf_reference,
        "r_sol_per_s": dec(Fraction(repr(r_sol)), 6),
        "r_sol_stats": {k: (dec(Fraction(repr(v)), 6) if isinstance(v, float) else v)
                        for k, v in r_stats.items() if v is not None},
        "solve_ms_median": dec(Fraction(repr(s_ms["median"])), 4),
        "solve_ms_p90": dec(Fraction(repr(s_ms["p90"])), 4),
        "solutions_per_solve_mean": dec(Fraction(repr(statistics.fmean(per_solve))), 6),
        "zero_solution_rate": dec(Fraction(zero, len(per_solve)), 6),
        # null when not measured, never 0 (N-07); the reason is measurement.unmeasured_rates
        "challenge_invalid_rate": (dec(Fraction(repr(invalid["rate"])), 8) if invalid["measured"]
                                   else None),
        "verify_us_median": dec(Fraction(repr(statistics.median(verify_us))), 4),
        "verify_us_p90": dec(Fraction(repr(stats(verify_us)["p90"])), 4),
        "effort_test_us_median": dec(Fraction(repr(statistics.median(effort_us))), 4),
        "effort_check": effort_check,
        "context_init_ms": dec(Fraction(repr(statistics.median(ctx_ms))), 4),
        "context_reuse_policy": mapping.CONTEXT_REUSE_POLICY,
        "memory": {"method": "VmRSS of the probe process (KiB)", "rss_start_kib": rss0,
                   "rss_before_solve_ctx_kib": rss_before_ctx, "rss_after_solve_ctx_kib": rss_after_ctx,
                   "rss_after_solves_kib": rss_after_solves, "rss_after_free_kib": rss_after_free,
                   "note": "full lifecycle memory accounting is E7"},
        # build facts from the build record bound to this library's so_sha256 (pre-flight)
        "library": {"name": mapping.LIBRARY_NAME, "upstream": build_facts["upstream"],
                    "tag": build_facts["tag"], "commit": build_facts["commit"],
                    "hashx_commit": build_facts["hashx_commit"],
                    "so_sha256": ident["so_sha256"],
                    "library_path": recordable_path(ident["library_path"]),
                    "library_path_source": library_source,
                    "abi_revision": ident["abi_revision"],
                    "compiler": build_facts["compiler"],
                    "cflags": build_facts["cflags"],
                    "hashx_salt": build_facts["hashx_salt"], "hashx_size": build_facts["hashx_size"],
                    "block_mode": build_facts["block_mode"]},
        "runtime": {"hashx_mode": args.mode, "hugepages": False, "worker_count_probe": 1,
                    "ctypes": True, "python": platform.python_version(),
                    "start_method": start_method},
        "abi": {"revision": ident["abi_revision"],
                "solution_representation": mapping.SOLUTION_REPRESENTATION},
        "effort_limit": effort_limit,
        "cpu_features": ident["cpu_features"],
        "nonce_bytes": mapping.NONCE_BYTES, "solution_bytes": mapping.SOLUTION_BYTES,
        "effort_bits": mapping.EFFORT_BITS,
        "warmup_samples": WARMUP_SOLVES, "measured_samples": args.samples,
        "timeout_policy": {"status": "not-set-in-pilot"},
        "native_thread_count": native_threads["native_thread_count"],
        "failure_rate": dec(Fraction(zero, len(per_solve)), 6),
    }
    record = {
        "schema": "pow-calibration/v1",
        "calibration_id": cid,
        "backend": equix_backend.NAME,
        "experimental": False,
        "label": "pilot",
        "created_utc": started,
        "git_commit": git_commit,
        "implementation_version": {
            "tool": TOOL_VERSION, "python": platform.python_version(),
            "python_executable": recordable_path(sys.executable),
            "python_implementation": platform.python_implementation(),
            "python_build": sys.version,
            "backend_sha256": sha256_file(equix_backend.__file__),
            "native_sha256": sha256_file(native.__file__),
            "mapping_sha256": sha256_file(mapping.__file__)},
        "hardware": facts["hardware"],
        "cpu_affinity": facts["cpu_affinity"],
        "measurement": {"tool": TOOL_VERSION, "wall_s": time.monotonic() - t_start,
                        # owner decision D: this run's in-node record (None outside in_node)
                        "in_node_record": in_node_env.recorded(),
                        "samples": args.samples, "solves_per_sample": args.solves_per_sample,
                        "verify_samples": args.verify_samples, "verify_calls": args.verify_calls,
                        "raw_csv": csv_hashes, "native_counters": counters,
                        "effort_stream_note": EFFORT_CHECK_STREAM,
                        "native_threads": native_threads,
                        "failure_accounting": {"definition": FAILURE_RATE_DEFINITION,
                                               "native_solves": len(per_solve),
                                               "native_zero_returns": zero,
                                               "worker_crashes": 0},
                        "dirty_tree": dirty_tree,
                        "calibration_grade": calibration_grade,
                        "unmeasured_rates": ({} if invalid["measured"]
                                             else {"challenge_invalid_rate": invalid["reason"]}),
                        "build_provenance": dict(build_provenance, measured=None)},
        "backend_payload": payload,
        "raw_samples_path": str(files["samples"][0]),
        "raw_samples_sha256": csv_hashes["samples"]["sha256"],
    }
    run["record"] = record
    run["stage"] = "evidence"  # read after the measurement and after wall_s
    record["measurement"]["build_provenance"]["measured"] = measured_build_evidence(ident)
    run["stage"] = "write"
    record["integrity_sha256"] = hashlib.sha256(canonical_json(record)).hexdigest()
    data = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    record_path, partial = out / f"{cid}.json", out / f"{cid}.json.partial"
    _write_exclusive_fsynced(partial, data)

    run["stage"] = "validate"  # the partial file is validated; <cid>.json does not exist yet
    loaded = load_calibration(str(partial),
                              backend=EquixBackend(hashx_mode=args.mode, library_path=library,
                                                   role="server"),
                              allow_non_experimental=True)
    run["stage"] = "report"
    grid_w = [base_work(vdf_reference) * m for m in (1, 10, 100, 1000)]       # C4
    mapping_table = {}
    for w in grid_w:
        try:
            e = mapping.effort_for_work(w, loaded.backend_obj).effort
            mapping_table[str(w)] = {"E": e, "t_star_s": float(w * Fraction(c_vdf)),
                                     "expected_single_worker_s": e / r_sol}
        except ValueError as exc:
            mapping_table[str(w)] = {"error": str(exc)}
    report = {"calibration_id": cid, "record": str(record_path),
              "record_sha256": hashlib.sha256(data).hexdigest(),
              "calibration_digest": loaded.digest.hex(), "hashx_mode": args.mode,
              "r_sol": r_stats, "solve_ms": s_ms, "context_init_ms": stats(ctx_ms),
              "verify_us": stats(verify_us), "effort_test_us": stats(effort_us),
              "effort_check": effort_check, "challenge_invalid": invalid, "latency": latency,
              "E_of_W": mapping_table, "client_lifecycle": client_summary,
              "server_lifecycle": server_summary, "wall_s": time.monotonic() - t_start}
    report_path = out / f"{cid}_probe_report.json"
    report_partial = out / f"{cid}_probe_report.json.partial"
    _write_exclusive_fsynced(report_partial,
                             (json.dumps(report, indent=2, default=str) + "\n").encode("utf-8"))
    run["stage"] = "publish"
    _publish(report_partial, report_path, run["published"])
    _publish(partial, record_path, run["published"])  # last: <cid>.json marks a complete run
    return {"record": str(record_path), "digest": loaded.digest.hex(),
            "r_sol": r_sol, "E_of_W": mapping_table}


adapter_flags = 0

if __name__ == "__main__":
    sys.exit(main())
