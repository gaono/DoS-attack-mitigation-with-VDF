"""The only ``ctypes`` module of the Equi-X backend (plan sections 6.1, 8.2, 13.1).

Loads ``libequix.so`` from one explicit absolute path (never a search), resolves the
four public symbols, applies their signatures, mirrors the public struct, hashes the
file actually loaded, and wraps context allocation, solving and verification. It
imports only ``.errors``; importing it loads no library.
"""

import ctypes
import hashlib
import os
import platform
import sys
from dataclasses import dataclass

from .errors import NativeCallError, NativeLibraryUnavailableError

# --- designated native identity block (every constant cites the E0 evidence) --------
# Pinned header: tevador/equix v1.0.0, commit 1d3fc1334e531aae2ad893e9caaa393c04437328,
# include/equix.h blob 01ab249437a3a77e1b0d0b5f3c2096a97c7be951 (decisions 31.1, 31.23).
ABI_REVISION = ("tevador/equix@1d3fc1334e531aae2ad893e9caaa393c04437328:"
                "include/equix.h#01ab249437a3a77e1b0d0b5f3c2096a97c7be951")
EQUIX_MAX_SOLS = 8        # include/equix.h:13-135 "#define EQUIX_MAX_SOLS 8" (E0 report sec. 9; plan S2)
EQUIX_NUM_IDX = 8         # include/equix.h "#define EQUIX_NUM_IDX 8" (E0 report sec. 9; plan S2)
EQUIX_CTX_VERIFY = 0      # include/equix.h enum equix_ctx_flags (plan S2; E0-10.s)
EQUIX_CTX_SOLVE = 1       # include/equix.h enum equix_ctx_flags (plan S2; E0-10.s)
EQUIX_CTX_COMPILE = 2     # include/equix.h enum equix_ctx_flags (plan S2; E0 report sec. 11 item 1)
EQUIX_OK = 0              # include/equix.h enum equix_result (plan S2; E0-14.s)
EQUIX_CHALLENGE = 1       # include/equix.h enum equix_result (plan S2; E0-14.s)
EQUIX_ORDER = 2           # include/equix.h enum equix_result (plan S2; E0-14.s)
EQUIX_PARTIAL_SUM = 3     # include/equix.h enum equix_result (plan S2; E0-14.s)
EQUIX_FINAL_SUM = 4       # include/equix.h enum equix_result (plan S2; E0-14.s)
# EQUIX_NOTSUPP is ((equix_ctx*)-1) (include/equix.h; E0 report sec. 9): all pointer bits set.
EQUIX_NOTSUPP_ADDRESS = (1 << (8 * ctypes.sizeof(ctypes.c_void_p))) - 1
RESULT_NAMES = {EQUIX_OK: "EQUIX_OK", EQUIX_CHALLENGE: "EQUIX_CHALLENGE",
                EQUIX_ORDER: "EQUIX_ORDER", EQUIX_PARTIAL_SUM: "EQUIX_PARTIAL_SUM",
                EQUIX_FINAL_SUM: "EQUIX_FINAL_SUM"}
REQUIRED_SYMBOLS = ("equix_alloc", "equix_free", "equix_solve", "equix_verify")
# Plan 8.2 architecture note: x86-64 flag names only.
CPU_FEATURE_ALLOWLIST = ("ssse3", "sse4_1", "sse4_2", "aes", "avx", "avx2", "bmi1", "bmi2",
                         "avx512f")

ALLOC_OK, ALLOC_NULL, ALLOC_NOTSUPP = "ok", "null", "notsupp"


def mode_flags(hashx_mode: str) -> int:
    """The allocation flags of one HashX mode: ``COMPILE`` for compiled, none otherwise."""
    return EQUIX_CTX_COMPILE if hashx_mode == "compiled" else 0


def validate_solution_count(count) -> int:
    """Return a possible ``equix_solve`` count or raise ``NativeCallError`` (C-02).

    Called before any element of the output array is read; the count is never clamped.
    """
    if isinstance(count, bool) or not isinstance(count, int) or not (0 <= count <= EQUIX_MAX_SOLS):
        raise NativeCallError(f"equix_solve returned impossible solution count {count!r}")
    return count


def result_name(code) -> str:
    return RESULT_NAMES.get(code, f"UNKNOWN({code})")


def host_cpu_features() -> list:
    """Allow-listed ``/proc/cpuinfo`` flags (Linux); an empty list elsewhere."""
    try:
        with open("/proc/cpuinfo", "r", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("flags"):
                    flags = set(line.split(":", 1)[1].split())
                    return sorted(f for f in CPU_FEATURE_ALLOWLIST if f in flags)
    except OSError:
        pass
    return []


class _EquixSolution(ctypes.Structure):
    _fields_ = [("idx", ctypes.c_uint16 * EQUIX_NUM_IDX)]


_SolutionArray = _EquixSolution * EQUIX_MAX_SOLS


@dataclass(frozen=True)
class NativeConfig:
    """The picklable worker configuration of the real adapter: the loaded path only."""
    path: str


class NativeAdapter:
    """``ctypes`` adapter over the four public Equi-X functions."""

    path_handling = "file"

    def __init__(self):
        self._lib = None
        self._identity = None
        self._counters = {"loads": 0, "allocations": 0, "frees": 0, "alloc_flags": [],
                          "solve_calls": 0, "verify_calls": 0}

    def load(self, path: str) -> None:
        real = os.path.realpath(path)
        try:
            lib = ctypes.CDLL(real)
        except OSError as exc:
            raise NativeLibraryUnavailableError(f"cannot load {real}: {exc}") from exc
        try:
            funcs = {name: getattr(lib, name) for name in REQUIRED_SYMBOLS}
        except AttributeError as exc:
            raise NativeLibraryUnavailableError(f"{real} lacks a required symbol: {exc}") from exc
        funcs["equix_alloc"].argtypes = [ctypes.c_int]
        funcs["equix_alloc"].restype = ctypes.c_void_p
        funcs["equix_free"].argtypes = [ctypes.c_void_p]
        funcs["equix_free"].restype = None
        funcs["equix_solve"].argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                                         ctypes.POINTER(_EquixSolution)]
        funcs["equix_solve"].restype = ctypes.c_int
        funcs["equix_verify"].argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                                          ctypes.POINTER(_EquixSolution)]
        funcs["equix_verify"].restype = ctypes.c_int
        try:
            with open(real, "rb") as fh:
                digest = hashlib.sha256(fh.read()).hexdigest()
        except OSError as exc:
            raise NativeLibraryUnavailableError(f"cannot read {real}: {exc}") from exc
        self._lib = funcs
        self._counters["loads"] += 1
        self._identity = {
            "library_path": real,
            "library_path_kind": "file",
            "so_sha256": digest,
            "required_symbols_present": True,
            "abi_revision": ABI_REVISION,
            "abi_mirror_sizeof_solution": ctypes.sizeof(_EquixSolution),
            "cpu_arch": platform.machine(),
            "cpu_features": host_cpu_features(),
            "python": sys.version.split()[0],
            "ctypes_available": True,
        }

    def identity(self) -> dict:
        return dict(self._identity or {})

    def alloc(self, flags: int):
        """``(status, handle)`` with status ``ok``, ``null`` or ``notsupp``."""
        address = self._lib["equix_alloc"](flags)
        self._counters["alloc_flags"].append(flags)
        if not address:
            return ALLOC_NULL, None
        if address == EQUIX_NOTSUPP_ADDRESS:
            return ALLOC_NOTSUPP, None
        self._counters["allocations"] += 1
        return ALLOC_OK, address

    def free(self, handle) -> None:
        self._lib["equix_free"](handle)
        self._counters["frees"] += 1

    def solve(self, handle, challenge: bytes) -> list:
        output = _SolutionArray()
        self._counters["solve_calls"] += 1
        count = validate_solution_count(
            self._lib["equix_solve"](handle, challenge, len(challenge), output))
        return [tuple(output[i].idx) for i in range(count)]

    def verify(self, handle, challenge: bytes, indices) -> int:
        solution = _EquixSolution()
        for position, value in enumerate(indices):
            solution.idx[position] = value
        self._counters["verify_calls"] += 1
        return int(self._lib["equix_verify"](handle, challenge, len(challenge),
                                             ctypes.byref(solution)))

    def counters(self) -> dict:
        return {k: (list(v) if isinstance(v, list) else v) for k, v in self._counters.items()}

    def worker_spec(self):
        return open_adapter, NativeConfig(path=self._identity["library_path"])


def open_adapter(config: NativeConfig, worker_index=None) -> NativeAdapter:
    """Worker-side factory: a fresh adapter loaded from the parent's resolved path."""
    adapter = NativeAdapter()
    adapter.load(config.path)
    return adapter
