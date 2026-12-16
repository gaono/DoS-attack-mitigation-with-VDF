"""Repository-root bootstrap and shared fixtures for the PoW test suite.

The bootstrap resolves the repository root deterministically from this file's
own location and inserts it at the front of ``sys.path`` before any ``import
src...`` statement, mirroring the existing repository convention. It does not
depend on the current working directory, does not install the project and
creates no artifact. Because pytest imports a package's ``conftest.py`` before
collecting its test modules, every ``tests/pow/**/test_pow_*.py`` may
``import src.pow...`` at module level under both ``python3 -m pytest`` and
``pytest``.
"""

import hashlib
import json
import os
import subprocess
import sys
import time
import warnings
from dataclasses import dataclass
from typing import Any, Mapping, Optional

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import pytest  # noqa: E402

from src.pow.backends.base import (  # noqa: E402
    BackendLifecycleError,
    BackendOptionError,
    CalibrationError,
    ChallengeContext,
    NO_OPTIONS,
    SolveResult,
    VerifyResult,
)
from src.pow.calibration import canonical_json, load_calibration  # noqa: E402


# --- Synthetic calibration records -------------------------------------------

def make_hashcash_record_dict(*, calibration_id="hashcash-synthetic-test",
                              backend_name="hashcash-sha256",
                              r_hash="1000000", c_vdf="0.0000096",
                              experimental=False,
                              inner_hash_preimage_bytes=40,
                              extra_payload=None):
    """Build a synthetic ``hashcash-sha256`` calibration dict with valid integrity.

    ``experimental=False`` records leave the raw-sample fields ``null``; these
    synthetic test records are the only calibration Phases 1-4 use.
    """
    payload = {
        "hash_fn": "sha256",
        "inner_hash_preimage_bytes": inner_hash_preimage_bytes,
        "r_hash_per_s": r_hash,
        "c_vdf_s_per_squaring": c_vdf,
    }
    if extra_payload:
        payload.update(extra_payload)
    record = {
        "schema": "pow-calibration/v1",
        "calibration_id": calibration_id,
        "backend": backend_name,
        "experimental": experimental,
        "label": "synthetic-test-only",
        "created_utc": "2026-01-01T00:00:00Z",
        "git_commit": "0" * 40,
        "implementation_version": {"python": "3.12"},
        "hardware": {"cpu_model": "test"},
        "cpu_affinity": {"cpuset": "0"},
        "measurement": {"mode": "synthetic"},
        "backend_payload": payload,
        "raw_samples_path": None,
        "raw_samples_sha256": None,
    }
    without = {k: v for k, v in record.items()}
    record["integrity_sha256"] = hashlib.sha256(canonical_json(without)).hexdigest()
    return record


def write_record(tmp_path, record, name="calibration.json"):
    path = tmp_path / name
    path.write_text(json.dumps(record), encoding="utf-8")
    return str(path)


@pytest.fixture
def hashcash_record_dict():
    return make_hashcash_record_dict()


@pytest.fixture
def hashcash_calibration(tmp_path):
    """A loaded synthetic ``hashcash-sha256`` CalibrationRecord."""
    from src.pow.backends.hashcash.backend import HashcashBackend
    record = make_hashcash_record_dict()
    path = write_record(tmp_path, record)
    return load_calibration(path, backend=HashcashBackend(), allow_non_experimental=True)


# --- FakeBackend --------------------------------------------------------------

@dataclass(frozen=True)
class _FakeCalibration:
    marker: str


@dataclass(frozen=True)
class _FakeWork:
    work_param: int


class FakeBackend:
    """Protocol-complete fake backend for injection tests.

    Deterministic accept/reject; a configurable native-failure class and
    verify-exception; a lifecycle with counters whose constructor performs a
    fake transient probe (allocate-and-release, recorded); ``workers`` and
    ``role`` options with the generic mismatch results.
    """

    name = "fake-backend"
    wire_id = 200
    challenge_payload_max_bytes = 100
    solution_max_bytes = 64

    def __init__(self, *, workers=1, role="client", solver_lifecycle="persistent",
                 accept=True, native_failure_class=None, raise_in_verify=False,
                 attempts_total=3, attempt_unit="fake-unit",
                 solve_solution=b"\x02" * 64, extra_solve_metrics=None,
                 validate_returns_mutable=False, validate_raises=None,
                 decode_raises=None, verify_metrics=None, solution_max_bytes=None,
                 lifecycle_extra=None):
        self._workers = int(workers)
        if self._workers < 1:
            raise BackendOptionError("workers must be >= 1")
        if role not in ("client", "server"):
            raise BackendOptionError("role must be client or server")
        self._role = role
        self._solver_lifecycle = solver_lifecycle
        self._accept = accept
        self._native_failure_class = native_failure_class
        self._raise_in_verify = raise_in_verify
        self._attempts_total = attempts_total
        self._attempt_unit = attempt_unit
        self._solve_solution = solve_solution
        self._extra_solve_metrics = extra_solve_metrics or {}
        self._validate_returns_mutable = validate_returns_mutable
        self._validate_raises = validate_raises
        self._decode_raises = decode_raises
        self._verify_metrics = verify_metrics
        # extra keys merged into lifecycle_summary() (may be deliberately
        # non-JSON-safe to exercise the server's fallback)
        self._lifecycle_extra = dict(lifecycle_extra) if lifecycle_extra else {}
        # the exact solution bytes the last verify() call received
        self.last_verify_solution = None
        if solution_max_bytes is not None:
            self.solution_max_bytes = solution_max_bytes
        self.calls = {"decode_solution": 0, "work_params": 0, "verify": 0, "solve": 0}
        # Fake transient probe: allocate and release one handle.
        self._probe_allocated = True
        self._probe_released = True
        self._state = "constructed"
        self._start_count = 0
        self._close_count = 0
        self._workers_active = 0

    def validate_calibration(self, payload: Mapping[str, Any]):
        if self._validate_raises is not None:
            raise self._validate_raises
        if self._validate_returns_mutable:
            return {"mutable": True}
        return _FakeCalibration(marker="fake")

    def work_params(self, work_param, backend_calibration):
        self.calls["work_params"] += 1
        if not isinstance(work_param, int):
            raise ValueError("work_param must be int")
        return _FakeWork(work_param=work_param)

    def build_challenge_payload(self, challenge_id, backend_work):
        return b"\x07" * self.challenge_payload_max_bytes

    def decode_solution(self, solution_payload):
        self.calls["decode_solution"] += 1
        if self._decode_raises is not None:
            raise self._decode_raises
        if not isinstance(solution_payload, (bytes, bytearray)):
            raise ValueError("solution must be bytes")
        if len(solution_payload) > self.solution_max_bytes:
            raise ValueError("solution too long")
        return bytes(solution_payload)

    def solve(self, ctx, backend_work, *, workers, deadline_monotonic,
              cancel=None, options=NO_OPTIONS):
        self.calls["solve"] += 1
        if self._state != "started":
            ec = "not_started" if self._state == "constructed" else "closed"
            return SolveResult(None, "error", 0.0, None, workers, None,
                               {"error_class": ec})
        if self._role != "client":
            return SolveResult(None, "error", 0.0, None, workers, None,
                               {"error_class": "role_mismatch"})
        # attempt_unit=None means the reserved key is OMITTED (contract
        # violation when attempts_total is not None; plan section 17.1a)
        metrics = {} if self._attempt_unit is None else {"attempt_unit": self._attempt_unit}
        metrics.update(self._extra_solve_metrics)
        return SolveResult(self._solve_solution, "solved", 0.001, 0.001, workers,
                           self._attempts_total, metrics)

    def verify(self, ctx, backend_work, solution_payload):
        self.calls["verify"] += 1
        self.last_verify_solution = bytes(solution_payload)
        if self._state != "started":
            ec = "not_started" if self._state == "constructed" else "closed"
            return VerifyResult(False, ec, 0.0, {"error_class": ec})
        if self._raise_in_verify:
            raise RuntimeError("injected verify exception")
        metrics = dict(self._verify_metrics) if self._verify_metrics is not None else {"fake": 1}
        if self._native_failure_class is not None:
            metrics.setdefault("native_failure_class", self._native_failure_class)
            return VerifyResult(False, self._native_failure_class, 0.0, metrics)
        if self._accept:
            return VerifyResult(True, "ok", 0.0, metrics)
        return VerifyResult(False, "target_not_met", 0.0, metrics)

    def start(self):
        if self._state == "started":
            return
        if self._state == "closed":
            raise BackendLifecycleError("cannot restart")
        self._workers_active = self._workers if self._role == "client" else 0
        self._start_count += 1
        self._state = "started"

    def close(self):
        self._workers_active = 0
        self._close_count += 1
        self._state = "closed"

    def lifecycle_summary(self):
        summary = {
            "backend": self.name, "state": self._state, "role": self._role,
            "start_count": self._start_count, "close_count": self._close_count,
            "backend_start_s": None, "backend_close_s": None, "close_errors": [],
            "resources_owned": self._workers_active, "workers": self._workers,
            "workers_active": self._workers_active,
            "probe_allocated": self._probe_allocated,
            "probe_released": self._probe_released,
        }
        summary.update(self._lifecycle_extra)
        return summary


@pytest.fixture
def fake_backend_cls():
    return FakeBackend


# --- fork-from-thread hygiene (plan F-18, P2-7) --------------------------------

_FORK_WARNING_TEXT = "multi-threaded, use of fork()"


@pytest.fixture(autouse=True)
def _no_fork_from_threaded_process(recwarn):
    """Fail any PoW test that forks a worker from a multi-threaded process.

    CPython 3.12 emits ``DeprecationWarning: This process ... is multi-threaded,
    use of fork() may lead to deadlocks`` from ``os.fork`` **without** honouring
    an ``error`` filter (the warning is best-effort and its exception is
    discarded), so ``-W error`` cannot gate it. The recorded warnings can. The
    production client starts persistent workers before any thread exists; a
    test that forks after starting an in-process server thread would hide a
    real lifecycle hazard, so it fails here instead of emitting a warning.
    """
    yield
    forks = [w for w in recwarn
             if issubclass(w.category, DeprecationWarning) and _FORK_WARNING_TEXT in str(w.message)]
    assert not forks, (
        f"{len(forks)} fork-from-threaded-process warning(s) recorded: {forks[0].message}")


@pytest.fixture
def make_fake_calibration(tmp_path):
    """A CalibrationRecord loaded for a FakeBackend (backend name 'fake-backend')."""
    def _make(backend=None, **kwargs):
        backend = backend or FakeBackend()
        record = make_hashcash_record_dict(backend_name=backend.name, **kwargs)
        path = write_record(tmp_path, record, name="fake_calibration.json")
        return load_calibration(path, backend=backend, allow_non_experimental=True)
    return _make


# --- VDF behavioural-parity fixture (plan §20, P2-5) ---------------------------

def _free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def launch_vdf_stateless_server(tmp_path, extra_args=()):
    """Start a real stateless VDF detection server subprocess (lightweight 64-bit
    modulus, dynamic port, every output path under tmp_path, its logs included:
    --logs-dir, so <repo>/logs is never written). Returns ``(port, proc)``; the caller
    terminates ``proc``. Readiness is a successful connect within 10 s."""
    import socket
    import subprocess
    from src.vdf import wesolowski_library as vdf_lib
    n = vdf_lib.generate_rsa_modulus_for_setup(32)  # 64-bit modulus
    params = tmp_path / "vdf_params.txt"
    params.write_text(f"{n}\n2\n")
    master = tmp_path / "master.key"
    master.write_bytes(os.urandom(32))
    port = _free_port()
    env = os.environ.copy()
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.Popen(
        [sys.executable, os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py"),
         "--host", "127.0.0.1", "--port", str(port), "--selector-mode", "stateless",
         "--protocol-mode", "split", "--master-key-file", str(master),
         "--params-file", str(params), "--hold-time", "0", "--max-conn", "0",
         "--window", "600", "--growth-model", "logistic", "--metrics-interval", "0",
         "--record-lists", "off",
         "--stream-start-csv-path", str(tmp_path / "vdf_start.csv"),
         "--stream-end-csv-path", str(tmp_path / "vdf_end.csv"),
         "--metrics-csv-path", str(tmp_path / "vdf_metrics.csv"),
         "--verdicts-jsonl-path", str(tmp_path / "vdf_verdicts.jsonl"),
         "--logs-dir", str(tmp_path / "vdf_server_logs"),
         "--idle-timeout", "30"] + list(extra_args),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        cwd=str(tmp_path), env=env)
    deadline = time.time() + 10
    ready = False
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                ready = True
                break
        except OSError:
            time.sleep(0.05)
    if not ready:
        proc.kill()
        out, _ = proc.communicate()
        raise RuntimeError(f"VDF server did not become ready: {out}")
    return port, proc


def launch_pow_server_subprocess(tmp_path, calibration_path, extra_args=()):
    """Start a real PoW server subprocess (dynamic port, outputs under tmp_path, its
    logs included: --logs-dir, so <repo>/logs is never written).

    Returns ``(port, proc)``; the caller terminates ``proc``. Used by tests whose
    client side must fork solver workers from a process with no live thread
    (a server thread inside the test process would make every such fork a
    fork-from-threaded-process hazard).
    """
    import socket
    port = _free_port()
    env = os.environ.copy()
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.Popen(
        [sys.executable, "-m", "src.pow.server", "--backend", "hashcash",
         "--calibration-file", calibration_path, "--allow-test-calibration",
         "--host", "127.0.0.1", "--port", str(port), "--max-conn", "0",
         "--metrics-interval", "0", "--idle-timeout", "60",
         "--pow-selector-metrics-path", str(tmp_path / "sub_psm.json"),
         "--verdicts-jsonl-path", str(tmp_path / "sub_v.jsonl"),
         "--stream-start-csv-path", str(tmp_path / "sub_s.csv"),
         "--stream-end-csv-path", str(tmp_path / "sub_e.csv"),
         "--logs-dir", str(tmp_path / "pow_server_logs")] + list(extra_args),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        cwd=PROJECT_ROOT, env=env)
    deadline = time.time() + 10
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return port, proc
        except OSError:
            time.sleep(0.05)
    proc.kill()
    out, _ = proc.communicate()
    raise RuntimeError(f"PoW server subprocess did not become ready: {out}")


def stop_pow_server_subprocess(proc):
    proc.terminate()
    try:
        proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()


@pytest.fixture
def vdf_stateless_server(tmp_path):
    """A real stateless VDF detection server subprocess with lightweight params.

    Re-implements the repository's server-launch helper shape (it must not
    import tests/test_detection_server_stateless.py, which would pull the VDF
    selectors into the pytest process). Uses a 64-bit modulus so no
    production-size VDF work runs. Every output, the server's three logs
    included (--logs-dir), is under ``tmp_path``; <repo>/logs is never written.
    """
    port, proc = launch_vdf_stateless_server(tmp_path)
    try:
        yield port
    finally:
        proc.terminate()
        try:
            proc.communicate(timeout=5)
        except __import__("subprocess").TimeoutExpired:
            proc.kill()
            proc.communicate()


# --- Equi-X fixtures (shared edit S-2; additive and lazy) ---------------------
#
# Every Equi-X import happens inside a fixture body, never at module level, so
# collecting or running any non-Equi-X PoW test imports neither
# ``src.pow.backends.equix`` nor ``tests.pow.backends.equix_fake_native``.

@pytest.fixture
def make_equix_fake_native():
    """Factory for the child-process-safe fake Equi-X native adapter.

    ``make_equix_fake_native(**config)`` builds ``FakeNativeConfig(**config)`` (picklable
    primitives only) and returns the adapter made by the module-level factory
    ``build_fake``, the same pair a worker process uses to build its own fake. The
    fake never claims to implement Equi-X mathematics.
    """
    from tests.pow.backends import equix_fake_native as fake_module

    def _make(**config):
        return fake_module.build_fake(fake_module.FakeNativeConfig(**config))
    return _make


@pytest.fixture
def make_equix_calibration(tmp_path):
    """Synthetic ``equix-hashx`` test records (plan section 11.3), loaded for real.

    ``_make(backend, mutate=None, name=...)`` binds the record to ``backend``'s
    runtime identity (``library_so_sha256``, ``hashx_mode`` and ``abi_revision``
    of its ``lifecycle_summary()``), lets ``mutate(record)`` change any field
    before the integrity hash is computed, writes it under ``tmp_path`` and
    returns ``load_calibration(path, backend=backend, allow_non_experimental=True)``.
    A mutation that breaks the binding therefore makes the real
    ``validate_calibration`` raise ``CalibrationError``.
    """
    def _payload(*, so_sha256, hashx_mode, abi_revision):
        """A synthetic Equi-X ``backend_payload`` with every key of plan section 11.2.

        ``c_vdf`` and ``r_sol`` are tiny so that ``E(5000) == 3``. Values are
        test-only; nothing here is a measurement.
        """
        return {
            "construction": "effort-v1",
            "native_effort_unit": "equix-solution",
            "c_vdf_s_per_squaring": "0.0000096",
            "vdf_reference": {"calibration_id": "synthetic-test-only", "policy": "synthetic"},
            "r_sol_per_s": "62.5",
            "r_sol_stats": {"median": "62.5", "mean": "62.5", "std": "0", "cv": "0",
                            "p10": "62.5", "p90": "62.5", "n": 1},
            "solve_ms_median": "8", "solve_ms_p90": "8",
            "solutions_per_solve_mean": "2",
            "zero_solution_rate": "0",
            "challenge_invalid_rate": "0",
            "verify_us_median": "50", "verify_us_p90": "50",
            "effort_test_us_median": "1",
            "effort_check": {},
            "context_init_ms": "1",
            "context_reuse_policy": "one-per-worker-persistent",
            "memory": {},
            "library": {"name": "equix", "upstream": "https://github.com/tevador/equix",
                        "tag": "v1.0.0", "commit": "1" * 40, "hashx_commit": "2" * 40,
                        "so_sha256": so_sha256, "compiler": "synthetic", "cflags": "synthetic",
                        "hashx_salt": "synthetic", "hashx_size": 8, "block_mode": "synthetic"},
            "runtime": {"hashx_mode": hashx_mode, "hugepages": False, "worker_count_probe": 1,
                        "ctypes": True, "python": "3.12", "start_method": "fork"},
            "abi": {"revision": abi_revision, "solution_representation": "u16le-x8"},
            "effort_limit": 2 ** 20,
            "cpu_features": ["ssse3"],
            "nonce_bytes": 16, "solution_bytes": 16, "effort_bits": 32,
            "warmup_samples": 0, "measured_samples": 0, "timeout_policy": {},
            "native_thread_count": 1,
            "failure_rate": "0",
        }

    def _make(backend, mutate=None, name="equix_calibration.json"):
        summary = backend.lifecycle_summary()
        record = make_hashcash_record_dict(
            calibration_id="equix-synthetic-test", backend_name="equix-hashx")
        record["backend_payload"] = _payload(
            so_sha256=summary["library_so_sha256"], hashx_mode=summary["hashx_mode"],
            abi_revision=summary["abi_revision"])
        record.pop("integrity_sha256")
        if mutate is not None:
            mutate(record)
        record["integrity_sha256"] = hashlib.sha256(canonical_json(record)).hexdigest()
        path = write_record(tmp_path, record, name=name)
        return load_calibration(path, backend=backend, allow_non_experimental=True)
    return _make
