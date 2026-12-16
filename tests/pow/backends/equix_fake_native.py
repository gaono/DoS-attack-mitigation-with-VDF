"""Child-process-safe fake Equi-X native adapter (plan section 21.1). Test code only.

The fake implements the same small interface as ``src.pow.backends.equix.native``
(``load``, ``identity``, ``alloc``, ``free``, ``solve``, ``verify``, ``counters``,
``path_handling``, ``worker_spec``). It never claims to implement Equi-X
mathematics: its deterministic "solver" returns 0-2 pseudo-solutions derived from
``sha256(challenge)`` and its verifier accepts exactly those. It exists to test
control flow, codec, error mapping, lifecycle, accounting and the contract.

``FakeNativeConfig`` holds picklable primitives only; a worker process builds its
own fake with ``build_fake(config, worker_index)`` and never receives the parent's
object. Worker-visible counters reach the parent only through the backend's IPC.
"""

import hashlib
import threading
import time
from dataclasses import dataclass
from typing import Optional

from src.pow.backends.equix import native as native_module

FAKE_PATH = "<fake>"
DEFAULT_DIGEST = "1f" * 32
DEFAULT_ABI_REVISION = "fake-abi-revision-1"


@dataclass(frozen=True)
class FakeNativeConfig:
    so_sha256: str = DEFAULT_DIGEST
    abi_revision: str = DEFAULT_ABI_REVISION
    supported_modes: tuple = ("interpreted", "compiled")
    path_handling: str = "virtual"
    # ((path, digest), ...): the digest observed after load(path); default so_sha256
    digests_by_path: tuple = ()
    # ((allocation call index starting at 0, "null" | "notsupp"), ...)
    alloc_script: tuple = ()
    worker_alloc_script: tuple = ()  # the same, only in an adapter built for a worker process
    # "hash-derived" | "zero-forever" | "always-one" | "raise-at-k:<k>" | "block-forever"
    # | "sleep-per-call:<ms>" | "sleep-then-one:<ms>" | "raw-count:<n>"
    # | "thread-during-call:<ms>" (a second thread alive only inside the call)
    # | "thread-lingering:<ms>" (a second thread that outlives the call by <ms>)
    solve_script: str = "hash-derived"
    solve_scripts_by_worker: tuple = ()  # one script per worker index; overrides solve_script
    verify_script: str = "honest"         # "honest" | "result:<int>" | "raise" | "argument-error"
    load_error: Optional[str] = None      # an exception class name raised by load()


def fake_solutions(challenge: bytes, count: Optional[int] = None) -> list:
    """The deterministic pseudo-solutions of one challenge (each canonically ordered)."""
    digest = hashlib.sha256(challenge).digest()
    n = digest[0] % 3 if count is None else count
    out = []
    for j in range(n):
        h = hashlib.sha256(challenge + bytes([j])).digest()
        idx = sorted(int.from_bytes(h[2 * k:2 * k + 2], "little") for k in range(8))
        out.append(tuple(idx))
    return out


class _ArgumentError(Exception):
    """Stands in for ``ctypes.ArgumentError`` raised by a mismatched foreign call."""


class FakeNative:
    def __init__(self, config: FakeNativeConfig, script: str, alloc_script: tuple = ()):
        self.config = config
        self._alloc_script = dict(alloc_script)
        self.path_handling = config.path_handling
        self._script = script
        self._path = None
        self._alloc_calls = 0
        self._next_handle = 1
        self._counters = {"loads": 0, "load_paths": [], "allocations": 0, "frees": 0,
                          "alloc_flags": [], "freed_handles": [], "solve_calls": 0,
                          "verify_calls": 0, "max_output_index_read": None}
        # in-process only (server-role tests): set by the test after construction
        self.verify_gate = None
        self.verify_entered = None

    # -- identity -------------------------------------------------------------

    def load(self, path: str) -> None:
        self._counters["loads"] += 1
        self._counters["load_paths"].append(path)
        if self.config.load_error:
            raise {"OSError": OSError, "RuntimeError": RuntimeError}[self.config.load_error](
                "fake load failure")
        self._path = path

    def identity(self) -> dict:
        digest = dict(self.config.digests_by_path).get(self._path, self.config.so_sha256)
        return {"library_path": FAKE_PATH, "library_path_kind": self.config.path_handling,
                "so_sha256": digest, "required_symbols_present": True,
                "abi_revision": self.config.abi_revision, "abi_mirror_sizeof_solution": 16,
                "cpu_arch": "x86_64", "cpu_features": ["ssse3"], "python": "3",
                "ctypes_available": True}

    # -- contexts ---------------------------------------------------------------

    def alloc(self, flags: int):
        index = self._alloc_calls
        self._alloc_calls += 1
        self._counters["alloc_flags"].append(flags)
        scripted = self._alloc_script.get(index)
        if scripted == "null":
            return native_module.ALLOC_NULL, None
        if scripted == "notsupp" or (flags & native_module.EQUIX_CTX_COMPILE
                                     and "compiled" not in self.config.supported_modes):
            return native_module.ALLOC_NOTSUPP, None
        handle = self._next_handle
        self._next_handle += 1
        self._counters["allocations"] += 1
        return native_module.ALLOC_OK, handle

    def free(self, handle) -> None:
        if handle in self._counters["freed_handles"]:
            raise RuntimeError(f"double free of fake handle {handle}")
        self._counters["frees"] += 1
        self._counters["freed_handles"].append(handle)

    # -- native calls -------------------------------------------------------------

    def solve(self, handle, challenge: bytes) -> list:
        self._counters["solve_calls"] += 1
        script = self._script
        if script.startswith("raw-count:"):
            count = native_module.validate_solution_count(int(script.split(":", 1)[1]))
            buffer = fake_solutions(challenge, count=native_module.EQUIX_MAX_SOLS)
            out = []
            for i in range(count):
                self._counters["max_output_index_read"] = i
                out.append(buffer[i])
            return out
        if script.startswith("raise-at-k:"):
            if self._counters["solve_calls"] == int(script.split(":", 1)[1]):
                raise RuntimeError("injected fake solve exception")
            return fake_solutions(challenge)
        if script == "block-forever":
            while True:
                time.sleep(3600)
        if script.startswith("sleep-per-call:"):
            time.sleep(int(script.split(":", 1)[1]) / 1000.0)
            return fake_solutions(challenge)
        if script.startswith("sleep-then-one:"):
            time.sleep(int(script.split(":", 1)[1]) / 1000.0)
            return fake_solutions(challenge, count=1)
        if script.startswith("thread-during-call:"):
            helper = threading.Thread(target=time.sleep,
                                      args=(int(script.split(":", 1)[1]) / 1000.0,))
            helper.start()
            helper.join()
            return fake_solutions(challenge)
        if script.startswith("thread-lingering:"):
            threading.Thread(target=time.sleep, args=(int(script.split(":", 1)[1]) / 1000.0,),
                             daemon=True).start()
            return fake_solutions(challenge)
        if script == "zero-forever":
            return []
        if script == "always-one":
            return fake_solutions(challenge, count=1)
        return fake_solutions(challenge)

    def verify(self, handle, challenge: bytes, indices) -> int:
        self._counters["verify_calls"] += 1
        if self.verify_entered is not None:
            self.verify_entered.set()
        if self.verify_gate is not None:
            self.verify_gate.wait()
        script = self.config.verify_script
        if script == "raise":
            raise RuntimeError("injected fake verify exception")
        if script == "argument-error":
            raise _ArgumentError("argument 2: wrong type")
        if script.startswith("result:"):
            return int(script.split(":", 1)[1])
        indices = tuple(indices)
        # every derived pseudo-solution of this challenge (solve returns a prefix of them)
        if indices in fake_solutions(challenge, count=native_module.EQUIX_MAX_SOLS):
            return native_module.EQUIX_OK
        return native_module.EQUIX_PARTIAL_SUM

    def counters(self) -> dict:
        return {k: (list(v) if isinstance(v, list) else v) for k, v in self._counters.items()}

    def worker_spec(self):
        return build_fake, self.config


def build_fake(config: FakeNativeConfig, worker_index=None) -> FakeNative:
    """Module-level factory (the worker-side half of ``worker_spec``)."""
    script = config.solve_script
    if config.solve_scripts_by_worker and worker_index is not None:
        script = config.solve_scripts_by_worker[worker_index]
    alloc_script = config.worker_alloc_script if worker_index is not None else config.alloc_script
    return FakeNative(config, script, alloc_script)
