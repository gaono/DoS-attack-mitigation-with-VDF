"""Equi-X backend tests, pre-registry (plan section 21; phase E2).

Tiers P (pure) and F (fake native adapter). No test here uses the generic
registry (21.0); N/V tests need a real ``libequix.so`` and are owed to E5.
Process-sensitive tests are Linux ``fork`` tests whose workers are created by
``start()`` before any thread exists (21.13); their watchdog is ``SIGALRM``.
"""

import ast
import dataclasses
import hashlib
import inspect
import io
import json
import logging
import multiprocessing
import os
import queue
import random
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import types
from fractions import Fraction

import pytest

from src.pow.backends.base import (
    BackendLifecycleError,
    BackendOptionError,
    CalibrationError,
    ChallengeContext,
    NO_OPTIONS,
    PoWBackend,
    SolveResult,
    VerifyResult,
    ensure_json_safe,
    validate_backend_attributes,
)
from src.pow.backends.equix import backend as equix_backend
from src.pow.backends.equix import mapping, native
from src.pow.backends.equix.backend import (
    EquixBackend,
    EquixSolution,
    challenge_prefix,
    decode_solution_bytes,
    effort_value,
    encode_solution,
    native_challenge,
    nonce_to_bytes,
    order_ok,
    solution_bytes,
)
from src.pow.backends.equix.errors import (
    NativeCallError,
    NativeInitializationError,
    NativeLibraryUnavailableError,
    UnsupportedCpuError,
)
from src.pow.backends.equix.mapping import EquixCalibration, EquixWork
from src.dos.pending_store import compute_handle_digest
from src.dos.split_framing import VERDICT_INVALID, VERDICT_WELCOME
from src.pow import client as pc
from src.pow.calibration import load_calibration
from src.pow.framing import MAX_SOLUTION_BYTES
from src.pow.framing import parse_phase_a_body
from src.pow.server import PoWServer
from src.pow.token import MAX_PAYLOAD_BYTES
from src.pow.token import parse_unverified
from src.vdf_selector.constants import MASTER_KEY_SIZE
from src.vdf_selector.crypto_utils import base64url_decode_nopad, base64url_encode_nopad
from tests.pow.backends.equix_fake_native import FakeNativeConfig, build_fake, fake_solutions

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
PACKAGE_DIR = os.path.join(PROJECT_ROOT, "src", "pow", "backends", "equix")
PACKAGE_FILES = ("__init__", "errors", "mapping", "native", "backend")
LINUX = sys.platform.startswith("linux")
needs_fork = pytest.mark.skipif(not LINUX, reason="process tests need Linux fork (plan 21.13)")
CTX = ChallengeContext(handle="A" * 166, challenge_id=b"\x03" * 16, work_param=5000,
                       challenge_payload=b"")
HUGE_EFFORT = 2 ** 20  # the initial effort limit: a pass is practically never seen


@pytest.fixture(autouse=True)
def _sigalrm_watchdog():
    """Hard per-test bound by SIGALRM on the main thread (plan 21.13; never a thread)."""
    if not LINUX:
        yield
        return

    def _expire(signum, frame):
        raise TimeoutError("Equi-X test exceeded its 30 s watchdog")

    previous = signal.signal(signal.SIGALRM, _expire)
    signal.setitimer(signal.ITIMER_REAL, 30)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def fake(**config):
    return build_fake(FakeNativeConfig(**config))


def backend(mode="interpreted", fake_config=None, **options):
    return EquixBackend(native=fake(**(fake_config or {})), hashx_mode=mode, **options)


_STARTED = []


@pytest.fixture(autouse=True)
def _close_started_backends():
    """Close every backend a test started, so one failure never leaks live workers."""
    yield
    while _STARTED:
        _STARTED.pop().close()


def started(mode="interpreted", fake_config=None, **options):
    b = backend(mode, fake_config, **options)
    b.start()
    _STARTED.append(b)
    return b


def summary(b):
    s = b.lifecycle_summary()
    ensure_json_safe(s, where="lifecycle_summary")
    return s


def contexts(b):
    return summary(b)["contexts"]


def no_children():
    return multiprocessing.active_children() == []


def first_nonce_with_solutions(effort, start=0, ctx=CTX):
    prefix = challenge_prefix(ctx.handle, ctx.challenge_id, effort)
    nonce = start
    while not fake_solutions(prefix + nonce_to_bytes(nonce)):
        nonce += 1
    return nonce


def check_counter_relations(m):
    for w in range(len(m["nonces_tried_per_worker"])):
        solves, tried = m["native_solves_per_worker"][w], m["nonces_tried_per_worker"][w]
        zero, examined = m["native_zero_returns_per_worker"][w], m["solutions_examined_per_worker"][w]
        assert solves <= tried <= solves + 1
        assert zero <= solves
        assert examined <= 8 * (solves - zero)
    assert m["nonces_tried"] == sum(m["nonces_tried_per_worker"])
    assert m["native_solves"] == sum(m["native_solves_per_worker"])
    assert m["native_zero_returns"] == sum(m["native_zero_returns_per_worker"])
    assert m["solutions_examined"] == sum(m["solutions_examined_per_worker"])
    if m.get("error_class") != "worker_failure":
        assert m["nonces_tried"] == m["native_solves"]


def run_python(code, timeout=30):
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          cwd=PROJECT_ROOT, timeout=timeout)


# --- 21.2 import isolation (P) -------------------------------------------------------------

def _package_tree(name):
    with open(os.path.join(PACKAGE_DIR, name + ".py"), encoding="utf-8") as fh:
        return ast.parse(fh.read())


def _imports(tree):
    siblings, absolute = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level == 1:
                if node.module:
                    siblings.add(node.module.split(".")[0])
                else:
                    siblings.update(a.name for a in node.names)
            elif node.module:
                absolute.add(node.module)
        elif isinstance(node, ast.Import):
            absolute.update(a.name for a in node.names)
    return siblings, absolute


def test_import_graph_matches_plan_and_is_acyclic():
    graph = {name: _imports(_package_tree(name))[0] for name in PACKAGE_FILES}
    assert graph["errors"] == set() and graph["mapping"] == set()
    assert graph["native"] == {"errors"}
    assert graph["backend"] == {"errors", "mapping", "native"}
    assert graph["__init__"] <= {"errors", "mapping", "backend"}
    shim = ".".join(("src", "vdf_selector", "vdf_" + "selector"))
    for name in PACKAGE_FILES:
        absolute = _imports(_package_tree(name))[1]
        assert not any(m.startswith("src.pow.backends.hashcash") for m in absolute), name
        assert not absolute & {"src.dos.vdf_client", "src.vdf.wesolowski_library", shim}, name
    # acyclic: a topological order exists
    order, pending = [], dict(graph)
    while pending:
        ready = [n for n, deps in pending.items() if deps <= set(order)]
        assert ready, f"import cycle among {sorted(pending)}"
        order.extend(sorted(ready))
        for n in ready:
            del pending[n]


@pytest.mark.parametrize("module", ["src.pow.backends.equix.errors", "src.pow.backends.equix.mapping",
                                    "src.pow.backends.equix.native", "src.pow.backends.equix.backend",
                                    "src.pow.backends.equix"])
def test_fresh_subprocess_import_smoke(module):
    r = run_python(f"import sys; sys.path.insert(0, {PROJECT_ROOT!r}); import {module}")
    assert r.returncode == 0, r.stderr


def test_mapping_is_native_free_by_file_path():
    code = (
        "import sys, importlib.util\n"
        f"sys.path.insert(0, {PROJECT_ROOT!r})\n"
        "for name in ('ctypes', 'src.pow.backends.equix', 'src.pow.backends.equix.native',\n"
        "             'src.pow.backends.equix.backend', 'src.pow.backends.equix.errors'):\n"
        "    sys.modules[name] = None\n"
        f"spec = importlib.util.spec_from_file_location('m', {os.path.join(PACKAGE_DIR, 'mapping.py')!r})\n"
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
        "print(m.p_effort(1), m.round_half_up(m.Fraction(5, 2)))\n")
    r = run_python(code)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["1", "3"]


def test_backend_module_set_is_scoped():
    code = (
        "import sys, json\n"
        f"sys.path.insert(0, {PROJECT_ROOT!r})\n"
        "from tests.pow.backends.equix_fake_native import FakeNativeConfig, build_fake\n"
        "from src.pow.backends.equix.backend import EquixBackend\n"
        "EquixBackend(native=build_fake(FakeNativeConfig()), hashx_mode='interpreted')\n"
        "print(json.dumps(sorted(m for m in sys.modules if m.startswith('src.pow.backends'))))\n")
    r = run_python(code)
    assert r.returncode == 0, r.stderr
    loaded = set(json.loads(r.stdout.strip().splitlines()[-1]))
    assert loaded == {"src.pow.backends", "src.pow.backends.base", "src.pow.backends.equix",
                      "src.pow.backends.equix.errors", "src.pow.backends.equix.mapping",
                      "src.pow.backends.equix.native", "src.pow.backends.equix.backend"}


def test_conftest_import_loads_no_equix_module():
    code = (
        "import sys, json, importlib.util\n"
        f"sys.path.insert(0, {PROJECT_ROOT!r})\n"
        f"spec = importlib.util.spec_from_file_location('c', {os.path.join(PROJECT_ROOT, 'tests', 'pow', 'conftest.py')!r})\n"
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
        "print(json.dumps(sorted(k for k in sys.modules if 'equix' in k)))\n")
    r = run_python(code)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == []


def test_no_e2_test_uses_the_registry():
    with open(__file__, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and getattr(n.func, "id", getattr(n.func, "attr", None)) == "get_backend"]
    assert calls == []


# --- 21.9 source guards (AST) -----------------------------------------------------------------

def _all_package_sources():
    return {name: open(os.path.join(PACKAGE_DIR, name + ".py"), encoding="utf-8").read()
            for name in PACKAGE_FILES}


def _string_constants(tree):
    return [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def test_source_guard_library_paths_and_environment():
    for name, text in _all_package_sources().items():
        tree = ast.parse(text)
        paths = [s for s in _string_constants(tree)
                 if any(s.endswith(ext) for ext in (".so", ".dll", ".dylib"))
                 or (s.startswith("/") and "lib" in s)]
        assert paths == ([equix_backend.DEFAULT_LIBRARY_PATH] if name == "backend" else []), name
        environ = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == "environ"]
        if name != "backend":
            assert environ == [], name
    backend_tree = _package_tree("backend")
    keys = set()
    for node in ast.walk(backend_tree):
        if isinstance(node, ast.Subscript) and "environ" in ast.unparse(node.value):
            keys.add(ast.unparse(node.slice))
        if isinstance(node, ast.Call) and ast.unparse(node.func).endswith("environ.get"):
            keys.add(ast.unparse(node.args[0]))
    assert keys == {"LIBRARY_PATH_ENV"}
    assert equix_backend.LIBRARY_PATH_ENV == "POW_EQUIX_LIBRARY"


def test_source_guard_no_test_switches_fallbacks_or_shell():
    banned_words = ("fake", "mock", "stub", "POW_TEST_", "fallback", "try_compile", "TryCompile")
    for name, text in _all_package_sources().items():
        tree = ast.parse(text)
        identifiers = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        identifiers |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        identifiers |= {n.name for n in ast.walk(tree)
                        if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        texts = list(identifiers) + _string_constants(tree)
        for word in banned_words:
            assert not any(word.lower() in t.lower() for t in texts), (name, word)
        modules = _imports(tree)[1]
        assert not any(m.startswith("tests") for m in modules), name
        assert "socket" not in modules and "subprocess" not in modules, name
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = ast.unparse(node.func)
                assert func not in ("eval", "exec", "os.system", "os.popen",
                                    "ctypes.util.find_library"), (name, func)
        assert ("ctypes" in modules) == (name == "native"), name


def test_source_guard_structure():
    sources = _all_package_sources()
    for name, text in sources.items():
        tree = ast.parse(text)
        classes = [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
        for cls in classes:
            for banned in ("Server", "Client", "Selector", "Token", "ReplayCache",
                           "CalibrationRecord"):
                assert not cls.name.endswith(banned), (name, cls.name)
            is_exception = any(ast.unparse(b).endswith(("Error", "Exception")) for b in cls.bases)
            if is_exception:
                assert name == "errors", (name, cls.name)
        assert "_round_half_up" not in text and "HASHCASH_DOMAIN" not in text
        assert "target_from_expected_hashes" not in text and "derive_seed" not in text
    init = ast.parse(sources["__init__"])
    for node in init.body:
        assert isinstance(node, (ast.ImportFrom, ast.Assign, ast.Expr)), ast.dump(node)
        if isinstance(node, ast.Assign):
            assert [t.id for t in node.targets] == ["__all__"]


def test_source_guard_native_constants_live_in_native():
    """Allocation flags and result codes are referenced by name, never by literal."""
    tree = _package_tree("backend")
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func).endswith(".alloc"):
            assert all(not isinstance(a, ast.Constant) for a in ast.walk(node.args[0])), ast.unparse(node)
    for name in ("EQUIX_CTX_VERIFY", "EQUIX_CTX_SOLVE", "EQUIX_CTX_COMPILE", "EQUIX_OK",
                 "EQUIX_CHALLENGE", "EQUIX_ORDER", "EQUIX_PARTIAL_SUM", "EQUIX_FINAL_SUM",
                 "EQUIX_MAX_SOLS"):
        assert hasattr(native, name)
    src = open(os.path.join(PACKAGE_DIR, "native.py"), encoding="utf-8").read()
    block = src.split("# --- designated native identity block", 1)[1].split("ALLOC_OK", 1)[0]
    for line in block.splitlines():
        if line.startswith("EQUIX_") and "=" in line and "RESULT_NAMES" not in line:
            assert "#" in line or "(" in line, line  # every constant cites its E0 evidence


# --- 21.2 options (P) -----------------------------------------------------------------------

def test_hashx_mode_required_and_validated():
    with pytest.raises(BackendOptionError):
        EquixBackend(native=fake())
    for bad in ("Compiled", "jit", "", " compiled", "fake", None):
        with pytest.raises(BackendOptionError):
            EquixBackend(native=fake(), hashx_mode=bad)
    for good in ("interpreted", "compiled"):
        assert summary(EquixBackend(native=fake(), hashx_mode=good))["hashx_mode"] == good


@pytest.mark.parametrize("key", ["verify_ctx_pool_size", "workers"])
def test_integer_option_grammar(key):
    assert summary(backend(**{key: "4"}))[key] == 4
    bad = ["abc", " 4", "4 ", "+4", "-4", "1_0", "0x4", "4.0", True, 4.0, ""]
    bad += ["0", "65"] if key == "verify_ctx_pool_size" else ["0"]
    for value in bad:
        with pytest.raises(BackendOptionError):
            backend(**{key: value})


def test_decimal_option_grammar():
    assert summary(backend(role="server", verify_ctx_wait_s="0.2"))["verify_ctx_wait_s"] == 0.2
    backend(verify_ctx_wait_s="1")
    for value in (".5", "1e-1", "+1", " 1", "1_0", "inf", "nan", "0", "61", 0.5, True):
        with pytest.raises(BackendOptionError):
            backend(verify_ctx_wait_s=value)
    for key, high in (("close_borrow_wait_s", "61"), ("deadline_poll_s", "11")):
        backend(**{key: "0.2"})
        with pytest.raises(BackendOptionError):
            backend(**{key: high})


def test_other_options_rejected_or_validated():
    for kwargs in ({"role": "admin"}, {"bogus": "1"}, {"adapter": "fake"}, {"effort": "3"},
                   {"E": "3"}, {"hugepages": "true"}, {"solver_lifecycle": "forever"}):
        with pytest.raises(BackendOptionError):
            backend(**kwargs)
    with pytest.raises(BackendOptionError):
        EquixBackend(native="fake", hashx_mode="interpreted")  # a string is never an adapter
    backend(nonce_start="00" * 16)
    for bad in ("ff" * 15, "FF" * 16, "0x" + "00" * 15, 0):
        with pytest.raises(BackendOptionError):
            backend(nonce_start=bad)


# --- 21.2 / 8.7a library path policy (P/F) ------------------------------------------------------

def test_library_path_syntax_rejected_before_any_load(monkeypatch):
    monkeypatch.delenv("POW_EQUIX_LIBRARY", raising=False)
    for bad in ("", "relative/libequix.so", "/opt/equix/\0lib"):
        adapter = fake()
        with pytest.raises(BackendOptionError):
            EquixBackend(native=adapter, hashx_mode="interpreted", library_path=bad)
        assert adapter.counters()["loads"] == 0


def test_nonexistent_file_path_rejected_before_the_adapter(tmp_path, monkeypatch):
    monkeypatch.delenv("POW_EQUIX_LIBRARY", raising=False)
    missing = str(tmp_path / "absent" / "libequix.so")
    adapter = fake(path_handling="file")
    with pytest.raises(NativeLibraryUnavailableError) as exc:
        EquixBackend(native=adapter, hashx_mode="interpreted", library_path=missing)
    assert type(exc.value) is NativeLibraryUnavailableError
    assert missing in str(exc.value) and "backend_option" in str(exc.value)
    assert adapter.counters()["loads"] == 0


def test_library_path_precedence(monkeypatch):
    digest_opt, digest_env = "aa" * 32, "bb" * 32
    assert digest_opt != digest_env
    cfg = {"digests_by_path": (("/opt/by-option/libequix.so", digest_opt),
                               ("/opt/by-env/libequix.so", digest_env))}
    monkeypatch.setenv("POW_EQUIX_LIBRARY", "/opt/by-env/libequix.so")
    both = backend(fake_config=cfg, library_path="/opt/by-option/libequix.so")
    assert summary(both)["library_so_sha256"] == digest_opt
    assert summary(both)["library_path_source"] == "backend_option"
    env_only = backend(fake_config=cfg)
    assert summary(env_only)["library_so_sha256"] == digest_env
    assert summary(env_only)["library_path_source"] == "environment"
    monkeypatch.setenv("POW_EQUIX_LIBRARY", "relative/path")
    with pytest.raises(BackendOptionError):
        backend(fake_config=cfg)
    monkeypatch.delenv("POW_EQUIX_LIBRARY")
    adapter = fake(path_handling="file")
    if os.path.exists(equix_backend.DEFAULT_LIBRARY_PATH) or os.path.exists(
            equix_backend.user_default_library_path()):
        pytest.skip("a real library exists at a default path on this host")
    with pytest.raises(NativeLibraryUnavailableError) as exc:
        EquixBackend(native=adapter, hashx_mode="interpreted")
    assert equix_backend.DEFAULT_LIBRARY_PATH in str(exc.value) and "default" in str(exc.value)
    assert adapter.counters()["loads"] == 0


def _user_default_under(home):
    return os.path.join(str(home), ".local", "opt", "equix", "lib", "libequix.so")


def test_resolve_library_path_order(tmp_path, monkeypatch):
    """Option beats environment beats the per-user default beats the system default."""
    monkeypatch.setenv("HOME", str(tmp_path))
    user_path = _user_default_under(tmp_path)
    assert equix_backend.user_default_library_path() == user_path
    monkeypatch.setenv("POW_EQUIX_LIBRARY", "/opt/by-env/libequix.so")
    path, source, tried = equix_backend.resolve_library_path("/opt/by-option/libequix.so")
    assert (path, source, tried) == ("/opt/by-option/libequix.so", "backend_option",
                                     ["/opt/by-option/libequix.so"])
    path, source, _ = equix_backend.resolve_library_path(None)
    assert (path, source) == ("/opt/by-env/libequix.so", "environment")
    monkeypatch.delenv("POW_EQUIX_LIBRARY")
    os.makedirs(os.path.dirname(user_path))
    open(user_path, "wb").close()
    path, source, tried = equix_backend.resolve_library_path(None)
    assert (path, source) == (user_path, "user_default")
    assert tried == [user_path, equix_backend.DEFAULT_LIBRARY_PATH]
    # a virtual adapter never consults the file system and keeps the system default
    assert equix_backend.resolve_library_path(None, path_kind="virtual")[:2] == (
        equix_backend.DEFAULT_LIBRARY_PATH, "default")


def test_user_default_library_is_used_when_option_and_environment_are_absent(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("POW_EQUIX_LIBRARY", raising=False)
    user_path = _user_default_under(tmp_path)
    os.makedirs(os.path.dirname(user_path))
    open(user_path, "wb").close()
    adapter = fake(path_handling="file")
    b = EquixBackend(native=adapter, hashx_mode="interpreted")
    assert adapter.counters()["load_paths"] == [user_path]
    assert summary(b)["library_path_source"] == "user_default"


def test_missing_library_error_lists_every_path_tried(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))  # empty home: no per-user default
    monkeypatch.delenv("POW_EQUIX_LIBRARY", raising=False)
    if os.path.exists(equix_backend.DEFAULT_LIBRARY_PATH):
        pytest.skip("a real library exists at the system default path on this host")
    adapter = fake(path_handling="file")
    with pytest.raises(NativeLibraryUnavailableError) as exc:
        EquixBackend(native=adapter, hashx_mode="interpreted")
    message = str(exc.value)
    assert _user_default_under(tmp_path) in message
    assert equix_backend.DEFAULT_LIBRARY_PATH in message
    assert "POW_EQUIX_LIBRARY" in message and "tried (in order)" in message
    assert adapter.counters()["loads"] == 0


def test_real_adapter_load_failures(tmp_path):
    not_a_library = tmp_path / "libequix.so"
    not_a_library.write_bytes(b"not an ELF file")
    adapter = native.NativeAdapter()
    with pytest.raises(NativeLibraryUnavailableError):
        adapter.load(str(not_a_library))
    with pytest.raises(NativeLibraryUnavailableError):
        EquixBackend(hashx_mode="interpreted", library_path=str(not_a_library))


def test_adapter_load_failure_is_unsupported_backend():
    with pytest.raises(NativeLibraryUnavailableError):
        backend(fake_config={"load_error": "RuntimeError"})


# --- 21.2 constructor probe and HashX mode (F; F-01) ------------------------------------------

@pytest.mark.parametrize("mode", ["interpreted", "compiled"])
def test_constructor_probe_allocates_once_in_the_requested_mode(mode):
    adapter = fake()
    b = EquixBackend(native=adapter, hashx_mode=mode)
    counters = adapter.counters()
    assert counters["alloc_flags"] == [native.EQUIX_CTX_VERIFY | native.mode_flags(mode)]
    assert counters["allocations"] == 1 and counters["frees"] == 1
    s = summary(b)
    assert s["state"] == "constructed" and s["resources_owned"] == 0
    c = s["contexts"]
    assert (c["probe_contexts_allocated"], c["probe_contexts_freed"]) == (1, 1)
    assert (c["verify_contexts_allocated"], c["solver_contexts_allocated"]) == (0, 0)
    assert (c["contexts_allocated_total"], c["contexts_freed_total"]) == (1, 1)


def test_compiled_notsupp_is_never_retried_as_interpreted():
    adapter = fake(supported_modes=("interpreted",))
    with pytest.raises(UnsupportedCpuError):
        EquixBackend(native=adapter, hashx_mode="compiled")
    assert adapter.counters()["alloc_flags"] == [native.EQUIX_CTX_VERIFY | native.EQUIX_CTX_COMPILE]
    null_adapter = fake(alloc_script=((0, "null"),))
    with pytest.raises(NativeLibraryUnavailableError):
        EquixBackend(native=null_adapter, hashx_mode="interpreted")


def test_notsupp_in_server_start_is_initialization_error():
    adapter = fake(alloc_script=((1, "notsupp"),))
    b = EquixBackend(native=adapter, hashx_mode="compiled", role="server", verify_ctx_pool_size="2")
    with pytest.raises(NativeInitializationError):
        b.start()
    flags = adapter.counters()["alloc_flags"]
    assert flags == [native.EQUIX_CTX_VERIFY | native.EQUIX_CTX_COMPILE] * 2  # no interpreted retry
    assert summary(b)["state"] == "closed"


@needs_fork
def test_notsupp_in_worker_bootstrap_is_initialization_error():
    # the parent's probe succeeds; the worker's own first allocation returns NOTSUPP
    b = backend("compiled", fake_config={"worker_alloc_script": ((0, "notsupp"),)}, workers="1")
    with pytest.raises(NativeInitializationError):
        b.start()
    s = summary(b)
    assert s["state"] == "closed" and s["worker_adapter_counters"]["0"]["alloc_flags"] == [
        native.EQUIX_CTX_SOLVE | native.EQUIX_CTX_COMPILE]
    assert no_children()


# --- 21.2 lifecycle, server role (F; no fork) ---------------------------------------------------

@pytest.mark.parametrize("pool, total", [(1, 2), (4, 5)])
def test_server_lifecycle_accounting(pool, total):
    adapter = fake()
    b = EquixBackend(native=adapter, hashx_mode="interpreted", role="server",
                     verify_ctx_pool_size=str(pool))
    b.start()
    s = summary(b)
    assert s["state"] == "started" and s["resources_owned"] == pool and s["workers_active"] == 0
    assert s["contexts"]["verify_contexts_allocated"] == pool
    b.close()
    c = contexts(b)
    assert (c["verify_contexts_allocated"], c["verify_contexts_freed"]) == (pool, pool)
    assert (c["contexts_allocated_total"], c["contexts_freed_total"]) == (total, total)
    assert summary(b)["resources_owned"] == 0 and summary(b)["close_errors"] == []
    freed = adapter.counters()["freed_handles"]
    assert len(freed) == len(set(freed)) == total  # never a double free
    assert all(f == native.EQUIX_CTX_VERIFY for f in adapter.counters()["alloc_flags"])


def test_server_start_null_on_third_of_four_frees_the_two():
    b = backend(role="server", verify_ctx_pool_size="4", fake_config={"alloc_script": ((3, "null"),)})
    with pytest.raises(NativeInitializationError):
        b.start()
    c = contexts(b)
    assert summary(b)["state"] == "closed"
    assert (c["verify_contexts_allocated"], c["verify_contexts_freed"]) == (2, 2)


def test_lifecycle_edges_and_pre_post_shapes():
    for role in ("client", "server"):
        b = backend(role=role)
        v = b.verify(CTX, EquixWork(3, 3), b"\x00" * 32)
        assert (v.valid, v.reason) == (False, "native_unavailable")
        assert v.backend_metrics["error_class"] == "not_started"
        assert v.backend_metrics["native_failure_class"] == "native_unavailable"
        r = b.solve(CTX, EquixWork(3, 3), workers=1, deadline_monotonic=None)
        assert r.outcome == "error" and r.backend_metrics["error_class"] == "not_started"
        assert r.backend_metrics["worker_exception_classes"] == [] and r.attempts_total is None
        b.close()  # close before start is valid
        b.close()
        assert summary(b)["state"] == "closed"
        with pytest.raises(BackendLifecycleError):
            b.start()
        v = b.verify(CTX, EquixWork(3, 3), b"\x00" * 32)
        assert v.backend_metrics["error_class"] == "closed" and v.reason == "native_unavailable"
        r = b.solve(CTX, EquixWork(3, 3), workers=1, deadline_monotonic=None)
        assert r.backend_metrics["error_class"] == "closed"


def test_role_mismatch_both_ways_server_side():
    s = started(role="server")
    r = s.solve(CTX, EquixWork(3, 3), workers=1, deadline_monotonic=None)
    assert r.backend_metrics["error_class"] == "role_mismatch" and r.attempts_total is None
    s.close()


# --- 21.2 lifecycle, client role (F; Linux fork) ----------------------------------------------

@needs_fork
def test_client_lifecycle_two_workers_counts_reported_by_children():
    adapter = fake()
    b = EquixBackend(native=adapter, hashx_mode="interpreted", workers="2")
    b.start()
    s = summary(b)
    assert s["start_method"] == "fork" and s["workers_active"] == 2 and len(s["worker_pids"]) == 2
    assert s["contexts"]["verify_contexts_allocated"] == 0
    for k in (1, 3, 0):
        r = b.solve(CTX, EquixWork(3, 3), workers=k, deadline_monotonic=None)
        assert r.backend_metrics["error_class"] == "workers_mismatch" and r.attempts_total is None
    v = b.verify(CTX, EquixWork(3, 3), b"\x00" * 32)
    assert v.backend_metrics["error_class"] == "role_mismatch"
    assert v.backend_metrics["native_failure_class"] == "native_unavailable"
    assert summary(b)["worker_pids"] == s["worker_pids"]
    b.close()
    s = summary(b)
    c = s["contexts"]
    assert (c["solver_contexts_allocated"], c["solver_contexts_freed"]) == (2, 2)
    assert (c["contexts_allocated_total"], c["contexts_freed_total"]) == (3, 3)
    assert s["workers_active"] == 0 and s["resources_owned"] == 0 and s["close_errors"] == []
    # every child allocated exactly the requested mode's flags (read from IPC evidence)
    for index in ("0", "1"):
        assert s["worker_adapter_counters"][index]["alloc_flags"] == [native.EQUIX_CTX_SOLVE]
        assert s["worker_adapter_counters"][index]["frees"] == 1
    assert adapter.counters()["alloc_flags"] == [native.EQUIX_CTX_VERIFY]  # parent: probe only
    assert no_children()


@needs_fork
def test_compiled_mode_propagates_to_every_worker():
    b = started("compiled", workers="2")
    b.close()
    flags = [summary(b)["worker_adapter_counters"][i]["alloc_flags"] for i in ("0", "1")]
    assert flags == [[native.EQUIX_CTX_SOLVE | native.EQUIX_CTX_COMPILE]] * 2


@needs_fork
def test_interpreted_mode_never_uses_the_compile_flag_anywhere():
    adapter = fake()
    b = EquixBackend(native=adapter, hashx_mode="interpreted", workers="2")
    b.start()
    b.close()
    s = EquixBackend(native=fake(), hashx_mode="interpreted", role="server", verify_ctx_pool_size="2")
    s.start()
    s.close()
    flags = list(adapter.counters()["alloc_flags"]) + list(s._adapter.counters()["alloc_flags"])
    for index in ("0", "1"):
        flags += summary(b)["worker_adapter_counters"][index]["alloc_flags"]
    assert flags and all(not f & native.EQUIX_CTX_COMPILE for f in flags)


@needs_fork
def test_killed_worker_context_is_lost_not_freed():
    b = started(workers="2")
    victim = summary(b)["worker_pids"][1]
    os.kill(victim, signal.SIGKILL)
    r = b.solve(CTX, EquixWork(3, 3), workers=2, deadline_monotonic=time.monotonic() + 5)
    # stage 7: a worker dead when the winner arrives is missing in this row; one the kernel has
    # not reaped yet is drained in the background and found missing there
    drain = b.wait_drained()
    assert r.backend_metrics["worker_failures"] >= 1 or (drain and 1 in drain["workers_missing"])
    assert summary(b)["pool_degraded"] is True
    b.close()
    c = contexts(b)
    assert (c["solver_contexts_allocated"], c["solver_contexts_freed"]) == (2, 1)
    assert c["solver_contexts_lost_with_worker"] == 1
    assert c["contexts_allocated_total"] != c["contexts_freed_total"]
    assert no_children()


# --- 14.5a busy, worker failure and health check (F; Linux fork) --------------------------------

@needs_fork
def test_concurrent_solve_is_busy_and_harmless():
    b = started(workers="1", fake_config={"solve_script": "sleep-per-call:100"})
    pids = summary(b)["worker_pids"]  # every worker exists before any thread is created
    results = {}
    first_in = threading.Event()

    def call(name, delay):
        time.sleep(delay)
        if name == "second":
            first_in.wait(5)
        results[name] = b.solve(CTX, EquixWork(HUGE_EFFORT, HUGE_EFFORT), workers=1,
                                deadline_monotonic=time.monotonic() + 1.0)

    t1 = threading.Thread(target=lambda: (first_in.set(), call("first", 0)))
    t2 = threading.Thread(target=call, args=("second", 0.2))
    t1.start()
    t2.start()
    t1.join(10)
    t2.join(10)
    busy = results["second"]
    assert busy.outcome == "error" and busy.backend_metrics["error_class"] == "busy"
    assert busy.attempts_total is None and busy.backend_metrics["worker_exception_classes"] == []
    assert results["first"].outcome in ("deadline", "solved")
    s = summary(b)
    assert s["pool_degraded"] is False and s["worker_pids"] == pids
    b.close()
    assert no_children()


@needs_fork
def test_reported_worker_failure_then_health_check_passes_on_same_pids():
    b = started(workers="1", fake_config={"solve_script": "raise-at-k:1"})
    pids = summary(b)["worker_pids"]
    r = b.solve(CTX, EquixWork(3, 3), workers=1, deadline_monotonic=time.monotonic() + 5)
    m = r.backend_metrics
    assert r.outcome == "error" and m["error_class"] == "worker_failure"
    assert m["exception"] == "RuntimeError" and m["worker_exception_classes"] == ["RuntimeError"]
    assert m["pool_degraded"] is False and m["health_check_pending"] is True
    check_counter_relations(m)
    r2 = b.solve(CTX, EquixWork(3, 3), workers=1, deadline_monotonic=time.monotonic() + 5)
    assert r2.backend_metrics["health_check"]["passed"] is True
    assert r2.outcome == "solved" and summary(b)["worker_pids"] == pids
    assert summary(b)["health_checks_passed"] == 1
    b.close()
    assert no_children()


@needs_fork
def test_failed_health_check_degrades_and_never_replaces():
    b = started(workers="1", fake_config={"solve_script": "raise-at-k:1"})
    pid = summary(b)["worker_pids"][0]
    b.solve(CTX, EquixWork(3, 3), workers=1, deadline_monotonic=time.monotonic() + 5)
    os.kill(pid, signal.SIGSTOP)
    r = b.solve(CTX, EquixWork(3, 3), workers=1, deadline_monotonic=time.monotonic() + 5)
    assert r.backend_metrics["error_class"] == "workers_mismatch"
    assert r.backend_metrics["health_check"]["passed"] is False
    assert summary(b)["pool_degraded"] is True and summary(b)["worker_pids"] == [pid]
    again = b.solve(CTX, EquixWork(3, 3), workers=1, deadline_monotonic=time.monotonic() + 5)
    assert again.backend_metrics["error_class"] == "workers_mismatch"
    b.close()
    assert contexts(b)["solver_contexts_lost_with_worker"] == 1
    assert no_children()


# --- 15.4 / 15.4a verify-context pool (F; server role, threads only, no fork) ---------------------

def _valid_payload(effort=1):
    nonce = first_nonce_with_solutions(effort)
    prefix = challenge_prefix(CTX.handle, CTX.challenge_id, effort)
    indices = fake_solutions(prefix + nonce_to_bytes(nonce))[0]
    return encode_solution(nonce_to_bytes(nonce), indices)


def test_verify_pool_exhaustion_is_bounded_and_counted():
    b = backend(role="server", verify_ctx_pool_size="1", verify_ctx_wait_s="0.2")
    b.start()
    gate, entered = threading.Event(), threading.Event()
    b._adapter.verify_gate, b._adapter.verify_entered = gate, entered
    payload = _valid_payload()
    out = {}
    t1 = threading.Thread(target=lambda: out.__setitem__("first", b.verify(CTX, EquixWork(1, 1), payload)))
    t1.start()
    assert entered.wait(5)
    assert contexts(b)["contexts_borrowed"] == 1
    t0 = time.monotonic()
    second = b.verify(CTX, EquixWork(1, 1), payload)
    waited = time.monotonic() - t0
    assert (second.valid, second.reason) == (False, "native_unavailable")
    assert second.backend_metrics["native_failure_class"] == "native_unavailable"
    assert second.backend_metrics["error_class"] == "verify_ctx_timeout"
    assert second.backend_metrics["verify_ctx_wait_us"] >= 200_000
    assert 0.2 <= waited < 2.0
    b._adapter.verify_gate = None
    gate.set()
    t1.join(5)
    assert out["first"].valid is True and contexts(b)["contexts_borrowed"] == 0
    third = b.verify(CTX, EquixWork(1, 1), payload)
    assert third.valid is True
    b.close()
    c = contexts(b)
    assert (c["probe_contexts_allocated"], c["probe_contexts_freed"]) == (1, 1)
    assert (c["verify_contexts_allocated"], c["verify_contexts_freed"]) == (1, 1)
    assert (c["contexts_allocated_total"], c["contexts_freed_total"]) == (2, 2)
    assert c["contexts_peak_borrowed"] == 1


@pytest.mark.parametrize("release_before_expiry", [False, True])
def test_close_with_a_borrowed_context(release_before_expiry):
    b = backend(role="server", verify_ctx_pool_size="1", close_borrow_wait_s="0.2")
    b.start()
    gate, entered = threading.Event(), threading.Event()
    adapter = b._adapter
    adapter.verify_gate, adapter.verify_entered = gate, entered
    payload = _valid_payload()
    out = {}
    t1 = threading.Thread(target=lambda: out.__setitem__("r", b.verify(CTX, EquixWork(1, 1), payload)))
    t1.start()
    assert entered.wait(5)
    if release_before_expiry:
        threading.Timer(0.05, gate.set).start()  # released while close() is waiting
    t0 = time.monotonic()
    closer = threading.Thread(target=b.close)
    closer.start()
    time.sleep(0.02)
    during = b.verify(CTX, EquixWork(1, 1), payload)
    assert during.backend_metrics["error_class"] == "closed"
    closer.join(5)
    assert time.monotonic() - t0 < 2.0
    if release_before_expiry:
        t1.join(5)
        c = contexts(b)
        assert (c["verify_contexts_allocated"], c["verify_contexts_freed"]) == (1, 1)
        assert c["contexts_abandoned_after_timeout"] == 0 and summary(b)["close_errors"] == []
        return
    c = contexts(b)
    assert c["contexts_abandoned_after_timeout"] == 1 and summary(b)["resources_owned"] == 1
    assert summary(b)["close_errors"] != []
    assert adapter.counters()["frees"] == 1  # only the probe context; the borrowed one is not freed
    adapter.verify_gate = None
    gate.set()
    t1.join(5)
    assert out["r"].valid is True
    c = contexts(b)
    assert (c["verify_contexts_allocated"], c["verify_contexts_freed"]) == (1, 1)
    assert c["contexts_abandoned_after_timeout"] == 1  # the abandonment stays recorded
    freed = adapter.counters()["freed_handles"]
    assert len(freed) == len(set(freed)) == 2


# --- 21.3 contract (F; Equi-X-specific copies of the generic helpers) ----------------------------

_NINE_MEMBERS = ("validate_calibration", "work_params", "build_challenge_payload",
                 "decode_solution", "solve", "verify", "start", "close",
                 "lifecycle_summary")


def test_nine_member_signatures_and_no_options_default():
    for member in _NINE_MEMBERS:
        assert callable(getattr(EquixBackend, member)), member
    sig = inspect.signature(EquixBackend.solve)
    opt = sig.parameters["options"]
    assert opt.default is NO_OPTIONS
    assert opt.kind == inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["workers"].kind == inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["deadline_monotonic"].kind == inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["cancel"].kind == inspect.Parameter.KEYWORD_ONLY
    assert list(inspect.signature(EquixBackend.start).parameters) == ["self"]
    assert list(inspect.signature(EquixBackend.close).parameters) == ["self"]


def _behavioral_contract(b, calibration_obj):
    ctx = ChallengeContext(handle="A" * 166, challenge_id=b"\x03" * 16,
                           work_param=5000, challenge_payload=b"")
    vr = b.verify(ctx, None, b"\x00" * 8)
    assert isinstance(vr, VerifyResult) and vr.valid is False
    ensure_json_safe(vr.backend_metrics, where="pre_start")
    assert vr.backend_metrics.get("error_class") == "not_started"
    assert vr.reason == "native_unavailable"
    assert vr.backend_metrics.get("native_failure_class") == "native_unavailable"
    sr = b.solve(ctx, None, workers=1, deadline_monotonic=None)
    assert isinstance(sr, SolveResult) and sr.outcome == "error"
    assert sr.backend_metrics.get("error_class") == "not_started"
    assert b.lifecycle_summary()["resources_owned"] == 0
    b.start()
    work = b.work_params(5000, calibration_obj)
    ensure_json_safe(b.lifecycle_summary(), where="summary")
    b.close()
    sr2 = b.solve(ctx, work, workers=1, deadline_monotonic=None)
    assert sr2.backend_metrics.get("error_class") == "closed"


def test_behavioral_contract_equix(make_equix_calibration):
    b = backend()
    cal = make_equix_calibration(backend())  # a second backend with the same fake identity
    _behavioral_contract(b, cal.backend_obj)


def test_attributes_and_protocol():
    b = backend()
    assert isinstance(b, PoWBackend)
    validate_backend_attributes(b, max_payload_bytes=MAX_PAYLOAD_BYTES,
                                max_solution_bytes=MAX_SOLUTION_BYTES)
    assert (b.name, b.wire_id) == ("equix-hashx", 2)
    assert (b.challenge_payload_max_bytes, b.solution_max_bytes) == (0, 32)


@pytest.mark.parametrize("script", ["raise", "argument-error"])
def test_verify_never_raises(script):
    b = started(role="server", fake_config={"verify_script": script})
    r = b.verify(CTX, EquixWork(1, 1), _valid_payload())
    assert (r.valid, r.reason) == (False, "verify_exception") and r.backend_metrics["exception"]
    assert r.backend_metrics["native_failure_class"] is None
    bad = b.verify(CTX, "not a work object", _valid_payload())
    assert bad.reason == "verify_exception"
    assert contexts(b)["contexts_borrowed"] == 0  # returned on every path
    b.close()


@needs_fork
def test_solve_never_raises_and_never_mutates_options():
    b = started(workers="1")
    inner = {"k": "v"}
    proxy = types.MappingProxyType(inner)
    bad = b.solve(CTX, "not a work object", workers=1, deadline_monotonic=None, options=proxy)
    assert bad.outcome == "error" and bad.backend_metrics["error_class"] == "internal"
    good = b.solve(CTX, EquixWork(1, 1), workers=1, deadline_monotonic=time.monotonic() + 5,
                   options=proxy)
    assert good.outcome == "solved" and inner == {"k": "v"}
    b.close()


# --- 21.4 pure mapping and challenge (P) ------------------------------------------------------

def test_round_half_up_exact_values():
    cases = {Fraction(0): 0, Fraction(1, 2): 1, Fraction(3, 2): 2, Fraction(5, 2): 3,
             Fraction(2499999, 1000000): 2, Fraction(7, 2): 4}
    for value, expected in cases.items():
        assert mapping.round_half_up(value) == expected, value
    big = Fraction(10 ** 60 + 5, 10)  # a 60-digit numerator, exact half
    assert mapping.round_half_up(big) == 10 ** 59 + 1
    assert max(1, mapping.round_half_up(Fraction(0))) == 1
    with pytest.raises(ValueError):
        mapping.round_half_up(Fraction(-1, 2))


def _calibration(r_sol="62.5", c_vdf="0.0000096", limit=2 ** 20):
    return EquixCalibration(r_sol_per_s=r_sol, c_vdf_s_per_squaring=c_vdf, effort_limit=limit,
                            library_so_sha256="1f" * 32, library_commit="1" * 40,
                            library_hashx_commit="2" * 40, hashx_mode="interpreted",
                            hugepages=False, abi_revision="r", solution_representation="u16le-x8",
                            cpu_features=("ssse3",))


def test_effort_for_work_hand_computed_and_monotonic():
    assert mapping.effort_for_work(5000, _calibration()).effort == 3  # 5000*9.6e-6*62.5 = 3
    assert mapping.effort_for_work(5000, _calibration(r_sol="300")).effort == 14  # 14.4
    assert mapping.effort_for_work(1, _calibration()).effort == 1  # max(1, 0)
    work = mapping.effort_for_work(250000, _calibration())
    assert work.effort == work.intended_expected_solutions == 150
    rng = random.Random(7)
    grid = sorted(rng.randrange(1, 5_000_000) for _ in range(300))
    efforts = [mapping.effort_for_work(w, _calibration()).effort for w in grid]
    assert efforts == sorted(efforts)
    with pytest.raises(ValueError):
        mapping.effort_for_work(5000, _calibration(limit=2))
    for bad in (0, -1, 2 ** 64, True, 5000.0):
        with pytest.raises(ValueError):
            mapping.effort_for_work(bad, _calibration())
    assert mapping.effort_for_work(5000, _calibration(r_sol="300")) != \
        mapping.effort_for_work(5000, _calibration())  # two records, different E


def test_p_effort_exact_values_and_bound():
    assert mapping.p_effort(1) == 1
    assert mapping.p_effort(2 ** 31 + 1) == Fraction(2, 2 ** 32)
    assert mapping.p_effort(2 ** 32 - 1) == Fraction(2, 2 ** 32)
    rng = random.Random(11)
    for e in [rng.randrange(1, 2 ** 32) for _ in range(500)]:
        inverse = 1 / mapping.p_effort(e)
        assert Fraction(e * 2 ** 32, 2 ** 32 - 1 + e) <= inverse < Fraction(e * 2 ** 32, 2 ** 32 - 1)
    for bad in (0, 2 ** 32, True):
        with pytest.raises(ValueError):
            mapping.p_effort(bad)


def _valid_payload_dict(make_equix_calibration):
    record = make_equix_calibration(backend())
    return json.loads(json.dumps(dict(record.backend_payload)))


def test_validate_payload_schema(make_equix_calibration):
    good = _valid_payload_dict(make_equix_calibration)
    calib = mapping.validate_payload(good)
    assert calib.hashx_mode == "interpreted" and calib.effort_limit == 2 ** 20
    assert set(good) == mapping.PAYLOAD_KEYS
    with pytest.raises(CalibrationError):
        mapping.validate_payload(dict(good, unknown=1))
    for key in sorted(mapping.PAYLOAD_KEYS):
        missing = {k: v for k, v in good.items() if k != key}
        with pytest.raises(CalibrationError):
            mapping.validate_payload(missing)
    bad_values = {
        "construction": "effort-v2", "native_effort_unit": "sha256-hash",
        "r_sol_per_s": "0", "c_vdf_s_per_squaring": "1.5", "effort_limit": 2 ** 32,
        "solution_bytes": 32, "nonce_bytes": 8, "effort_bits": 64, "cpu_features": [],
        "context_reuse_policy": "per-call", "failure_rate": 0.0, "native_thread_count": -1,
        "vdf_reference": [], "effort_check": "none", "memory": None, "timeout_policy": 1,
        "r_sol_stats": "x", "solve_ms_p90": "1e3",
    }
    for key, value in bad_values.items():
        with pytest.raises(CalibrationError):
            mapping.validate_payload(dict(good, **{key: value}))
    edges = {"r_sol_per_s": ("1000000000", "1000000000.1"),
             "c_vdf_s_per_squaring": ("1", "1.0000001"),
             "effort_limit": (2 ** 32 - 1, 0)}
    for key, (ok_value, bad_value) in edges.items():
        mapping.validate_payload(dict(good, **{key: ok_value}))
        with pytest.raises(CalibrationError):
            mapping.validate_payload(dict(good, **{key: bad_value}))
    nested = {("library", "name"): "tor-equix", ("library", "commit"): "X" * 40,
              ("library", "so_sha256"): "1f" * 31, ("runtime", "hashx_mode"): "jit",
              ("runtime", "hugepages"): "false", ("abi", "revision"): "",
              ("abi", "solution_representation"): "u16be-x8"}
    for (outer, inner), value in nested.items():
        broken = json.loads(json.dumps(good))
        broken[outer][inner] = value
        with pytest.raises(CalibrationError):
            mapping.validate_payload(broken)
        extra = json.loads(json.dumps(good))
        extra[outer]["unexpected"] = 1
        with pytest.raises(CalibrationError):
            mapping.validate_payload(extra)
    # unpinned inner schemas: presence and container type only (decision 1.4)
    mapping.validate_payload(dict(good, effort_check={"any": ["shape"]}, memory={"k": 1}))


def test_native_challenge_binding():
    base = native_challenge(CTX.handle, CTX.challenge_id, 3, b"\x00" * 16)
    assert base == native_challenge(CTX.handle, CTX.challenge_id, 3, b"\x00" * 16)
    assert len(base) == 56 + len(CTX.handle)
    assert base.startswith(b"POW-EQUIX-HASHX/v1")
    from src.pow.backends.hashcash.backend import HASHCASH_DOMAIN
    assert equix_backend.EQUIX_DOMAIN != HASHCASH_DOMAIN
    variants = {
        "handle": native_challenge("B" + CTX.handle[1:], CTX.challenge_id, 3, b"\x00" * 16),
        "challenge_id": native_challenge(CTX.handle, b"\x02" + CTX.challenge_id[1:], 3, b"\x00" * 16),
        "effort": native_challenge(CTX.handle, CTX.challenge_id, 2, b"\x00" * 16),
        "nonce": native_challenge(CTX.handle, CTX.challenge_id, 3, b"\x01" + b"\x00" * 15),
    }
    assert all(v != base for v in variants.values()) and len(set(variants.values())) == 4


def test_build_challenge_payload():
    b = backend()
    assert b.build_challenge_payload(b"\x01" * 16, EquixWork(3, 3)) == b""
    for cid, work in ((b"\x01" * 15, EquixWork(3, 3)), (b"\x01" * 16, None)):
        with pytest.raises(ValueError):
            b.build_challenge_payload(cid, work)


# --- 21.5 solution codec (P) -------------------------------------------------------------------

def _canonical_indices(rng):
    return tuple(sorted(rng.randrange(65536) for _ in range(8)))


def test_codec_round_trips_and_uniqueness():
    rng = random.Random(3)
    for _ in range(10_000):
        nonce, idx = rng.randbytes(16), _canonical_indices(rng)
        decoded = decode_solution_bytes(encode_solution(nonce, idx))
        assert (decoded.nonce, decoded.indices) == (nonce, idx)
    accepted = 0
    for _ in range(10_000):
        raw = rng.randbytes(32)
        try:
            sol = decode_solution_bytes(raw)
        except ValueError:
            continue
        accepted += 1
        assert encode_solution(sol.nonce, sol.indices) == raw
    assert accepted > 0


def test_codec_little_endian_and_s_bytes():
    idx = (1, 2, 3, 4, 5, 6, 7, 0x0102)
    payload = encode_solution(b"\x09" * 16, idx)
    assert payload[16:18] == b"\x01\x00" and payload[30:32] == b"\x02\x01"
    assert solution_bytes(idx) == payload[16:32] == struct.pack("<8H", *idx)
    big_endian = b"\x09" * 16 + struct.pack(">8H", *idx)
    assert big_endian != payload
    try:
        assert decode_solution_bytes(big_endian).indices != idx
    except ValueError:
        pass  # the big-endian reading is not even canonical: never silently equal


def test_codec_rejects_malformed_input():
    good = encode_solution(b"\x00" * 16, (0,) * 8)
    for bad in (good[:31], good + b"\x00", b"", b"\x00" * 8, bytearray(good), "x" * 32, None):
        with pytest.raises(ValueError):
            decode_solution_bytes(bad)
    rng = random.Random(5)
    for _ in range(10_000):
        raw = rng.randbytes(rng.choice((0, 1, 16, 31, 32, 33, 64)))
        try:
            assert isinstance(decode_solution_bytes(raw), EquixSolution)
        except ValueError:
            pass


def test_canonical_order_rule():
    ok = (0x2227, 0xa173, 0x365a, 0xb47d, 0x1bb2, 0xa077, 0x0d5e, 0xf25f)  # E0-17 X8 example
    assert ok[0] > ok[4] and order_ok(ok)  # the last index of a group is most significant
    assert order_ok((0,) * 8)  # the dummy D of eight zeros
    assert order_ok((5, 5, 5, 5, 5, 5, 5, 5))  # equal neighbours: <=, duplicates permitted
    assert not order_ok((2, 1, 3, 4, 5, 6, 7, 8))  # pair (0,1)
    assert not order_ok((1, 2, 3, 4, 5, 6, 8, 7))  # pair (6,7)
    assert not order_ok((1, 5, 1, 4, 6, 7, 8, 9))  # group (0,2): 5 > 4 in the significant index
    assert order_ok((3, 4, 1, 5, 6, 7, 8, 9))      # group (0,2): 4 <= 5 though 3 > 1
    assert not order_ok((1, 2, 3, 9, 1, 2, 3, 8))  # group (0,4): 9 > 8 most significant
    for bad in ((2, 1, 3, 4, 5, 6, 7, 8), (1, 2, 3, 9, 1, 2, 3, 8)):
        with pytest.raises(ValueError, match="order_invalid"):
            decode_solution_bytes(encode_solution(b"\x00" * 16, bad))
    b = backend()
    assert b.decode_solution(encode_solution(b"\x00" * 16, (0,) * 8)).indices == (0,) * 8


# --- 8.6 / 11.3 calibration binding through the S-2 fixture (F) -----------------------------

def test_record_loads_through_the_real_loader(make_equix_calibration):
    b = backend()
    cal = make_equix_calibration(b)
    assert cal.backend == "equix-hashx" and isinstance(cal.backend_obj, EquixCalibration)
    assert b.work_params(5000, cal.backend_obj).effort == 3
    s = summary(b)
    assert cal.backend_obj.library_so_sha256 == s["library_so_sha256"]
    assert cal.backend_obj.hashx_mode == s["hashx_mode"]
    assert cal.backend_obj.abi_revision == s["abi_revision"]


def _set(path, value):
    def mutate(record):
        target = record["backend_payload"]
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
    return mutate


@pytest.mark.parametrize("path, other", [
    (("library", "so_sha256"), "ab" * 32),
    (("runtime", "hashx_mode"), "compiled"),
    (("abi", "revision"), "another-abi-revision"),
    (("abi", "solution_representation"), "u16be-x8"),
    (("cpu_features",), ["avx512f"]),
])
def test_single_field_mismatch_raises_calibration_error(make_equix_calibration, path, other):
    b = backend()
    control = make_equix_calibration(b, name="control.json")  # the all-equal control passes
    current = dict(control.backend_payload)
    for key in path:
        current = current[key]
    assert current != other  # the compared values really differ
    with pytest.raises(CalibrationError):
        make_equix_calibration(b, mutate=_set(path, other), name="mismatch.json")


def test_digest_mismatch_between_two_configured_fakes(make_equix_calibration, tmp_path):
    a = backend(fake_config={"so_sha256": "aa" * 32})
    b = backend(fake_config={"so_sha256": "bb" * 32})
    assert summary(a)["library_so_sha256"] != summary(b)["library_so_sha256"]
    captured = {}
    make_equix_calibration(a, mutate=lambda r: captured.setdefault("r", json.loads(json.dumps(r))))
    from src.pow.calibration import canonical_json, load_calibration
    record = captured["r"]
    record["integrity_sha256"] = hashlib.sha256(canonical_json(record)).hexdigest()
    target = tmp_path / "bound_to_a.json"
    target.write_text(json.dumps(record), encoding="utf-8")
    load_calibration(str(target), backend=a, allow_non_experimental=True)
    with pytest.raises(CalibrationError):
        load_calibration(str(target), backend=b, allow_non_experimental=True)


# --- 21.6 solve and verify (F) --------------------------------------------------------------------

REJECT_REASONS = {"effort_not_met", "order_invalid", "partial_sum_invalid", "final_sum_invalid",
                  "challenge_invalid"}


@needs_fork
def test_solved_payload_verifies_and_modified_payloads_are_rejected():
    client = started(workers="1")
    r = client.solve(CTX, EquixWork(3, 3), workers=1, deadline_monotonic=time.monotonic() + 10)
    client.close()
    assert r.outcome == "solved" and len(r.solution_payload) == 32
    m = r.backend_metrics
    assert r.attempts_total == m["solutions_examined"] >= 1 and m["attempt_unit"] == "equix-solution"
    assert m["solution_payload_len"] == 32 and m["worker_exception_classes"] == []
    assert m["p_effort"] == str(mapping.p_effort(3)) and m["effort"] == 3
    check_counter_relations(m)
    server = started(role="server")
    ok = server.verify(CTX, EquixWork(3, 3), r.solution_payload)
    assert ok.valid and ok.reason == "ok" and ok.backend_metrics["native_result"] == "EQUIX_OK"
    ensure_json_safe(ok.backend_metrics, where="verify")
    for bit in range(256):
        flipped = bytearray(r.solution_payload)
        flipped[bit // 8] ^= 1 << (bit % 8)
        v = server.verify(CTX, EquixWork(3, 3), bytes(flipped))
        assert v.valid is False and v.reason in REJECT_REASONS, (bit, v.reason)
    other = ChallengeContext(CTX.handle, b"\x04" * 16, CTX.work_param, b"")
    v = server.verify(other, EquixWork(3, 3), r.solution_payload)
    assert v.valid is False and v.reason in REJECT_REASONS
    server.close()


def test_wrong_calibration_effort_is_exactly_effort_not_met():
    e1, e2 = 2, HUGE_EFFORT
    for nonce in range(10_000):
        c1 = native_challenge(CTX.handle, CTX.challenge_id, e1, nonce_to_bytes(nonce))
        c2 = native_challenge(CTX.handle, CTX.challenge_id, e2, nonce_to_bytes(nonce))
        chosen = [s for s in fake_solutions(c1)
                  if mapping.effort_passes(effort_value(c1, solution_bytes(s)), e1)
                  and not mapping.effort_passes(effort_value(c2, solution_bytes(s)), e2)]
        if chosen:
            break
    payload = encode_solution(nonce_to_bytes(nonce), chosen[0])
    server = started(role="server")
    assert server.verify(CTX, EquixWork(e1, e1), payload).valid is True  # valid under E1
    v = server.verify(CTX, EquixWork(e2, e2), payload)  # the server's own E decides
    assert (v.valid, v.reason) == (False, "effort_not_met")
    assert "native_result" not in v.backend_metrics  # rejected before any native call
    server.close()


@pytest.mark.parametrize("code, reason, failure_class", [
    (native.EQUIX_CHALLENGE, "challenge_invalid", None),
    (native.EQUIX_ORDER, "order_invalid", None),
    (native.EQUIX_PARTIAL_SUM, "partial_sum_invalid", None),
    (native.EQUIX_FINAL_SUM, "final_sum_invalid", None),
    (7, "native_result_unknown", "native_result_unknown"),
])
def test_native_result_translation(code, reason, failure_class):
    server = started(role="server", fake_config={"verify_script": f"result:{code}"})
    v = server.verify(CTX, EquixWork(1, 1), _valid_payload())
    assert (v.valid, v.reason) == (False, reason)
    assert v.backend_metrics["native_failure_class"] == failure_class
    assert v.backend_metrics["native_result"] == native.result_name(code)
    server.close()


def test_verify_defensive_checks():
    server = started(role="server")
    assert server.verify(CTX, EquixWork(1, 1), b"\x00" * 31).reason == "bad_solution_length"
    bad_order = encode_solution(b"\x00" * 16, (2, 1, 3, 4, 5, 6, 7, 8))
    v = server.verify(CTX, EquixWork(1, 1), bad_order)
    assert v.reason == "order_invalid" and v.backend_metrics["native_failure_class"] is None
    server.close()


# deadline boundary (C-03): the three layers of 14.5 are asserted separately

@needs_fork
def test_deadline_i_late_winner_is_solved():
    start = first_nonce_with_solutions(1)
    b = started(workers="1", nonce_start=nonce_to_bytes(start).hex(),
                fake_config={"solve_script": "sleep-per-call:400"})
    t0 = time.monotonic()
    deadline = t0 + 0.1
    r = b.solve(CTX, EquixWork(1, 1), workers=1, deadline_monotonic=deadline)
    m = r.backend_metrics
    assert r.outcome == "solved" and len(r.solution_payload) == 32          # layer 1
    assert r.solve_wall_s > deadline - t0 and m["deadline_overshoot_s"] > 0
    assert m["native_call_precheck_after_deadline"] is False
    prechecks = [x for x in m["native_call_precheck_monotonic_max_per_worker"] if x is not None]
    assert prechecks and max(prechecks) < deadline
    assert summary(b)["pool_degraded"] is False                              # layer 2
    b.close()
    assert no_children()


@needs_fork
def test_deadline_ii_no_call_after_a_failed_precheck():
    b = started(workers="1", fake_config={"solve_script": "sleep-per-call:50"})
    deadline = time.monotonic() + 0.3
    r = b.solve(CTX, EquixWork(HUGE_EFFORT, HUGE_EFFORT), workers=1, deadline_monotonic=deadline)
    m = r.backend_metrics
    assert r.outcome == "deadline" and isinstance(r.attempts_total, int)
    assert m["native_call_precheck_after_deadline"] is False
    assert all(x < deadline for x in m["native_call_precheck_monotonic_max_per_worker"] if x is not None)
    assert m["result_collection_wait_s"] <= equix_backend.JOIN_TIMEOUT_S + 0.5
    check_counter_relations(m)
    b.close()


@needs_fork
def test_deadline_iii_stuck_worker_without_winner():
    b = started(workers="1", fake_config={"solve_script": "block-forever"})
    r = b.solve(CTX, EquixWork(1, 1), workers=1, deadline_monotonic=time.monotonic() + 0.3)
    m = r.backend_metrics
    assert r.outcome == "deadline"                                            # layer 1
    assert m["workers_terminated"] >= 1 and m["worker_termination_s"] > 0     # layer 2
    assert m["result_collection_wait_s"] <= equix_backend.JOIN_TIMEOUT_S + 0.5
    assert summary(b)["pool_degraded"] is True
    assert contexts(b)["solver_contexts_lost_with_worker"] == 1
    nxt = b.solve(CTX, EquixWork(1, 1), workers=1, deadline_monotonic=time.monotonic() + 1)
    assert nxt.backend_metrics["error_class"] == "workers_mismatch"
    b.close()
    assert no_children()


@needs_fork
def test_deadline_iv_winner_plus_stuck_worker():
    # the winner returns only after 300 ms, so worker 1 is already blocked inside its call
    b = started(workers="2", fake_config={"solve_scripts_by_worker": ("sleep-then-one:300",
                                                                      "block-forever")})
    r = b.solve(CTX, EquixWork(1, 1), workers=2, deadline_monotonic=time.monotonic() + 10)
    m = r.backend_metrics
    assert r.outcome == "solved" and m["winner_worker"] == 0                  # layer 1
    assert decode_solution_bytes(r.solution_payload).nonce == nonce_to_bytes(0)
    # stage 7 (F-03): the winner is returned at once; the stuck worker is drained in the
    # background, which terminates it after the bounded wait (layer 2)
    assert m["workers_pending_at_return"] == 1 and m["worker_failures"] == 0
    assert m["worker_exception_classes"] == []  # a stuck worker reported no exception
    drain = b.wait_drained()
    assert drain["workers_missing"] == [1] and drain["workers_terminated"] == 1
    s = summary(b)
    assert s["pool_degraded"] is True and s["contexts"]["solver_contexts_lost_with_worker"] == 1
    nxt = b.solve(CTX, EquixWork(1, 1), workers=2, deadline_monotonic=time.monotonic() + 1)
    assert nxt.backend_metrics["error_class"] == "workers_mismatch"
    b.close()
    assert summary(b)["pool_degraded"] is True  # layer 3: invariant 20.5 E2 would fail
    assert no_children()


@needs_fork
def test_zero_examined_deadline():
    b = started(workers="1", fake_config={"solve_script": "zero-forever"})
    r = b.solve(CTX, EquixWork(1, 1), workers=1, deadline_monotonic=time.monotonic() + 0.3)
    m = r.backend_metrics
    assert r.outcome == "deadline" and r.attempts_total == 0 and m["attempt_unit"] == "equix-solution"
    assert m["native_zero_returns"] == m["native_solves"] == m["nonces_tried"] > 0
    b.close()


@needs_fork
def test_cancellation_between_native_calls():
    class TimedCancel:
        def __init__(self, at):
            self.at = at

        def is_set(self):
            return time.monotonic() >= self.at

    b = started(workers="1", fake_config={"solve_script": "sleep-per-call:50"})
    r = b.solve(CTX, EquixWork(HUGE_EFFORT, HUGE_EFFORT), workers=1, deadline_monotonic=None,
                cancel=TimedCancel(time.monotonic() + 0.2))
    assert r.outcome == "cancelled" and r.backend_metrics["deadline_overshoot_s"] is None
    b.close()


@needs_fork
def test_nonce_space_exhaustion_never_wraps():
    b = started(workers="2", nonce_start="ff" * 16, fake_config={"solve_script": "zero-forever"})
    r = b.solve(CTX, EquixWork(1, 1), workers=2, deadline_monotonic=time.monotonic() + 5)
    assert r.outcome == "exhausted"
    assert r.backend_metrics["nonces_tried_per_worker"] == [1, 0]
    b.close()


@needs_fork
def test_parallel_winner_belongs_to_its_partition():
    b = started(workers="2")
    for challenge_id in (b"\x05" * 16, b"\x06" * 16, b"\x07" * 16):
        ctx = ChallengeContext(CTX.handle, challenge_id, 5000, b"")
        r = b.solve(ctx, EquixWork(3, 3), workers=2, deadline_monotonic=time.monotonic() + 10)
        assert r.outcome == "solved"
        sol = decode_solution_bytes(r.solution_payload)
        nonce = int.from_bytes(sol.nonce, "little")
        assert nonce % 2 == r.backend_metrics["winner_worker"]
        prefix = challenge_prefix(ctx.handle, ctx.challenge_id, 3)
        assert sol.indices in fake_solutions(prefix + sol.nonce)  # same whichever worker
        check_counter_relations(r.backend_metrics)
    b.close()


# impossible native counts (C-02) and decision D-M1

@needs_fork
@pytest.mark.parametrize("count", [9, -1])
def test_impossible_count_single_worker(count):
    b = started(workers="1", fake_config={"solve_script": f"raw-count:{count}"})
    r = b.solve(CTX, EquixWork(1, 1), workers=1, deadline_monotonic=time.monotonic() + 5)
    m = r.backend_metrics
    assert r.outcome == "error" and m["error_class"] == "worker_failure"
    assert m["exception"] == "NativeCallError" and str(count) in m["error"]
    assert m["worker_exception_classes"] == ["NativeCallError"]
    assert m["nonces_tried_per_worker"] == [m["native_solves_per_worker"][0] + 1]
    assert m["solutions_examined"] == 0 and m["native_zero_returns"] == 0
    assert m["pool_degraded"] is False and m["health_check_pending"] is True
    counters = summary(b)["worker_adapter_counters"]["0"]
    assert counters["solve_calls"] == 1 and counters["max_output_index_read"] is None
    record = {"handle_digest": "h1", "backend_metrics": m}
    assert mapping.invariant_d5([record])[0] is False
    nxt = b.solve(CTX, EquixWork(1, 1), workers=1, deadline_monotonic=time.monotonic() + 5)
    assert nxt.backend_metrics["health_check"]["passed"] is True
    assert m["error_class"] == "worker_failure"  # the first result stays a failure
    b.close()


@needs_fork
@pytest.mark.parametrize("scripts, failing, winning", [
    # the winner returns after 300 ms, so the failing worker's first call has always happened
    (("raw-count:9", "sleep-then-one:300"), 0, 1),
    (("sleep-then-one:300", "raw-count:9"), 1, 0),
])
def test_impossible_count_with_a_concurrent_winner(scripts, failing, winning):
    b = started(workers="2", fake_config={"solve_scripts_by_worker": scripts})
    r = b.solve(CTX, EquixWork(1, 1), workers=2, deadline_monotonic=time.monotonic() + 10)
    b.close()
    m = r.backend_metrics
    assert failing != winning and m["winner_worker"] == winning   # distinct workers
    assert m["nonces_tried_per_worker"][failing] == m["native_solves_per_worker"][failing] + 1
    assert r.outcome == "solved" and "error_class" not in m       # the winner keeps precedence
    assert m["worker_failures"] == 1
    classes = m["worker_exception_classes"]
    assert classes, "the exception field must be populated"
    assert classes == ["NativeCallError"]
    ensure_json_safe(m, where="solve metrics")
    server = started(role="server")
    assert server.verify(CTX, EquixWork(1, 1), r.solution_payload).valid is True  # normally verified
    server.close()
    record = {"handle_digest": "w", "backend_metrics": m}
    ok, details = mapping.invariant_d5([record])
    assert ok is False and "record 0 (w)" in details and "NativeCallError" in details
    clean = dict(record, backend_metrics=dict(m, worker_exception_classes=[]))
    assert mapping.invariant_d5([clean]) == (True, "no D5 violation")


@needs_fork
def test_exception_classes_duplicates_and_unrelated_classes():
    b = started(workers="2", fake_config={"solve_script": "raw-count:9"})
    r = b.solve(CTX, EquixWork(1, 1), workers=2, deadline_monotonic=time.monotonic() + 5)
    b.close()
    assert r.backend_metrics["worker_exception_classes"] == ["NativeCallError", "NativeCallError"]
    b = started(workers="1", fake_config={"solve_script": "raise-at-k:1"})
    r = b.solve(CTX, EquixWork(1, 1), workers=1, deadline_monotonic=time.monotonic() + 5)
    b.close()
    assert r.backend_metrics["worker_exception_classes"] == ["RuntimeError"]  # never renamed
    assert mapping.invariant_d5([{"backend_metrics": {"worker_exception_classes": ["RuntimeError"]}}])[0]


class _Proc:
    pid = 0

    def is_alive(self):
        return True


def _stand_in_pool(messages, workers):
    pool = types.SimpleNamespace(
        job_queues=[queue.Queue() for _ in range(workers)], result_queue=queue.Queue(),
        procs=[_Proc() for _ in range(workers)], stop_job=types.SimpleNamespace(value=0),
        failed=set(), ready=set(), lost_counted=set(), health_check_pending=False)
    for message in messages:
        pool.result_queue.put(message)
    return pool


def _job_result(winner=None, exception=None, examined=0, winner_at=None):
    out = equix_backend._empty_job_result()
    if winner is not None and winner_at is None:
        winner_at = time.monotonic()    # a real winner always carries its stamp (F-04)
    out.update(winner=winner, solutions_examined=examined, cpu_s=0.0, winner_at=winner_at,
               nonces_tried=1 if (winner or exception) else 0,
               native_solves=0 if exception else (1 if winner else 0))
    if exception:
        out.update(error_class="worker_failure", exception=exception, error=exception)
    return out


def _collect(messages, workers, job_id=1):
    b = backend(workers=str(workers))
    b._pool = _stand_in_pool(messages, workers)
    job = ("job", job_id, challenge_prefix(CTX.handle, CTX.challenge_id, 1), 1, 0, workers, None)
    collected = b._dispatch_persistent(job, workers, None, None)
    result = b._assemble_result(EquixWork(1, 1), job, workers, collected, 0.0, 0.0, None)
    # stage 7: a solve that returned at its first winner drains the rest in the background
    collected["drain"] = b.wait_drained()
    collected["health_check_pending"] = b._pool.health_check_pending
    return result, collected


def test_rereading_one_worker_result_does_not_duplicate():
    fail = ("result", 1, 0, _job_result(exception="NativeCallError"), {})
    other = ("result", 1, 1, _job_result(exception="RuntimeError"), {})
    r, collected = _collect([fail, fail, other], 2)
    assert r.backend_metrics["worker_exception_classes"] == ["NativeCallError", "RuntimeError"]
    assert collected["stale"] == 1


def _valid_winner(nonce):
    prefix = challenge_prefix(CTX.handle, CTX.challenge_id, 1)
    return (nonce, fake_solutions(prefix + nonce_to_bytes(nonce), count=1)[0])


def test_the_first_valid_solution_to_arrive_wins():
    """Stage 7 (F-03; owner 2026-11-07): D-M2's smallest-nonce rule is dropped; the first valid
    winner to arrive is returned at once and the other is drained."""
    w_small, w_large = _valid_winner(4), _valid_winner(9)
    assert w_small[0] != w_large[0]
    server = started(role="server")
    for w in (w_small, w_large):  # both candidates are valid
        assert server.verify(CTX, EquixWork(1, 1), encode_solution(nonce_to_bytes(w[0]), w[1])).valid
    server.close()
    a = ("result", 1, 0, _job_result(winner=w_small, examined=1), {})
    b_ = ("result", 1, 1, _job_result(winner=w_large, examined=1), {})
    first, c1 = _collect([a, b_], 2)
    second, c2 = _collect([b_, a], 2)
    assert first.outcome == second.outcome == "solved"
    assert first.backend_metrics["winner_worker"] == 0 and second.backend_metrics["winner_worker"] == 1
    assert decode_solution_bytes(first.solution_payload).nonce == nonce_to_bytes(4)
    assert decode_solution_bytes(second.solution_payload).nonce == nonce_to_bytes(9)
    for c in (c1, c2):
        assert len(c["results"]) == 1 and len(c["pending"]) == 1
        assert c["drain"]["workers_pending"] == 1 and c["drain"]["workers_missing"] == []


def test_a_failure_reported_after_the_winner_is_recorded_by_the_drain():
    """Decision D-M1 (one entry per exception report, sorted, class names only) within a row.
    Stage 7 (F-03): a failure that arrives before the winner is in the solve's row; one that
    arrives after it is drained in the background, which marks the pool for the next solve's
    health check. The returned solution is the same."""
    win = ("result", 1, 1, _job_result(winner=_valid_winner(1), examined=1), {})
    fail = ("result", 1, 0, _job_result(exception="NativeCallError"), {})
    r1, c1 = _collect([win, fail], 2)
    r2, c2 = _collect([fail, win], 2)
    assert r1.outcome == r2.outcome == "solved" and r1.solution_payload == r2.solution_payload
    assert r2.backend_metrics["worker_exception_classes"] == ["NativeCallError"]
    assert r2.backend_metrics["worker_failures"] == 1 and c2["drain"] is None
    assert r1.backend_metrics["worker_exception_classes"] == []
    assert r1.backend_metrics["worker_failures"] == 0
    assert r1.backend_metrics["workers_pending_at_return"] == 1
    assert c1["drain"]["worker_failures"] == 1 and c1["health_check_pending"] is True
    assert c2["health_check_pending"] is True


def test_return_order_sort_is_permutation_invariant():
    """Decision D-M3: the examined order is the u16le-x8 byte order of the returned set."""
    prefix = challenge_prefix(CTX.handle, CTX.challenge_id, 1)
    returned = fake_solutions(prefix + nonce_to_bytes(0), count=3)
    forward, backward = list(returned), list(reversed(returned))
    assert forward[0] != backward[0]  # without the sort the first-examined solution would differ

    class OneCall:
        def __init__(self, order):
            self.order = order

        def solve(self, handle, challenge):
            return list(self.order)

    job = ("job", 1, prefix, 1, 0, 1, None)
    outs = [equix_backend._run_job(OneCall(order), None, job, 0, lambda: False)
            for order in (forward, backward)]
    expected = min(returned, key=solution_bytes)
    for out in outs:
        assert out["winner"] == (0, expected)
    keys = ("nonces_tried", "native_solves", "solutions_examined", "native_zero_returns",
            "error_class", "exception")
    assert [outs[0][k] for k in keys] == [outs[1][k] for k in keys]
    assert summary(backend())["return_order_policy"] == "sorted-u16le-x8"


def test_error_results_always_carry_the_exception_field():
    b = backend()
    r = b.solve(CTX, EquixWork(1, 1), workers=1, deadline_monotonic=None)
    assert r.backend_metrics["worker_exception_classes"] == []


# --- 21.10 registry tier (R; post-registry, E3) ---------------------------------------------------
# The registry cases of 8.3a live in tests/pow/protocol/test_pow_token_selector.py (S-3) and the
# edited guard in tests/pow/test_pow_regression_guards.py (S-4). The native-available case needs
# the E5 library and is owed to E5.

def _run_module(module, args):
    env = os.environ.copy()
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    env.pop("POW_EQUIX_LIBRARY", None)
    return subprocess.run([sys.executable, "-m", module] + args, capture_output=True, text=True,
                          cwd=PROJECT_ROOT, env=env, timeout=30)


def _hashcash_record_file(tmp_path):
    from tests.pow.conftest import make_hashcash_record_dict, write_record
    return write_record(tmp_path, make_hashcash_record_dict(), name="any_record.json")


_MAIN_ARGS = {
    "src.pow.client": ["-t", "127.0.0.1", "--count", "1"],
    "src.pow.server": ["--port", "0", "--strict-exit"],
}
_MISSING_LIBRARY = "/nonexistent-equix-main/lib/libequix.so"


@pytest.mark.parametrize("module", sorted(_MAIN_ARGS))
def test_main_exit_2_when_the_library_is_unavailable(tmp_path, module):
    assert not os.path.exists(_MISSING_LIBRARY)
    r = _run_module(module, ["--backend", "equix", "--calibration-file",
                             _hashcash_record_file(tmp_path), "--allow-test-calibration",
                             "--backend-option", "hashx_mode=interpreted",
                             "--backend-option", f"library_path={_MISSING_LIBRARY}"]
                    + _MAIN_ARGS[module])
    assert r.returncode == 2, r.stderr
    assert _MISSING_LIBRARY in r.stderr and "backend_option" in r.stderr  # the reason, not only the code
    assert "LIFECYCLE_START " not in r.stderr  # no backend was started


@pytest.mark.parametrize("module", sorted(_MAIN_ARGS))
def test_main_exit_2_when_hashx_mode_is_missing(tmp_path, module):
    r = _run_module(module, ["--backend", "equix", "--calibration-file",
                             _hashcash_record_file(tmp_path), "--allow-test-calibration"]
                    + _MAIN_ARGS[module])
    assert r.returncode == 2, r.stderr
    assert "hashx_mode is required" in r.stderr


def test_output_root_slug_for_the_equix_server(tmp_path, monkeypatch):
    import src.pow.server as srv
    from src.pow.backends import BACKEND_DOCS_ROOTS, BACKEND_OUTPUT_ROOT_SLUGS
    assert BACKEND_OUTPUT_ROOT_SLUGS["equix-hashx"] == "pow-equix"
    assert BACKEND_OUTPUT_ROOT_SLUGS["hashcash-sha256"] == "pow-hashcash"
    assert BACKEND_DOCS_ROOTS["equix-hashx"] == "docs/POW/equix"
    assert BACKEND_DOCS_ROOTS["hashcash-sha256"] == "docs/POW/hashcash"
    fake_repo = tmp_path
    for rel in ("docs/POW/equix", "docs/POW/hashcash", "docs/asr-fpr"):
        (fake_repo / rel).mkdir(parents=True)
    monkeypatch.setattr(srv, "_REPO_ROOT", fake_repo)
    srv.check_output_path(str(fake_repo / "docs" / "POW" / "equix" / "x"), "equix-hashx")
    with pytest.raises(srv.OutputRootRefused):
        srv.check_output_path(str(fake_repo / "docs" / "POW" / "hashcash" / "x"), "equix-hashx")
    with pytest.raises(srv.OutputRootRefused):  # and the reverse: Hashcash may not write to equix
        srv.check_output_path(str(fake_repo / "docs" / "POW" / "equix" / "x"), "hashcash-sha256")
    with pytest.raises(srv.OutputRootRefused):  # nor may Equi-X write to its pre-migration root
        srv.check_output_path(str(fake_repo / "docs" / "pow-equix" / "x"), "equix-hashx")
    link = fake_repo / "docs" / "POW" / "equix" / "sneaky"
    try:
        link.symlink_to(fake_repo / "docs" / "asr-fpr")
    except (OSError, NotImplementedError):
        pytest.skip("platform cannot create symlinks")
    with pytest.raises(srv.OutputRootRefused):
        srv.check_output_path(str(link / "x.csv"), "equix-hashx")


# --- 21.7 token, selector, client, server (F; E4) -------------------------------------------------
# Server-role cases run an in-process PoWServer (threads only; the server role never forks) and
# redeem hand-searched fake solutions, so no worker is forked while a server thread runs. Client
# cases either start the persistent client backend BEFORE the server thread (21.13) or run the
# client as a thread-free subprocess against it (per-challenge, and every case that asserts the
# client's own LIFECYCLE lines); the subprocess injects the fake through the constructor.

_E4_MASTER_KEY = b"\x00" * MASTER_KEY_SIZE


def _effort_one(record):
    """``E(5000) = max(1, round_half_up(5000 * 0.0000096 * 20)) = 1``: every solution passes."""
    record["backend_payload"]["r_sol_per_s"] = "20"


def _other_calibration_id(record):
    record["calibration_id"] = "equix-synthetic-other"


def _e4_record(make_equix_calibration, tmp_path, mutate=None, name="equix_e4.json"):
    """Write a synthetic Equi-X record bound to the default fake identity; return its path."""
    make_equix_calibration(backend(role="server"), mutate=mutate, name=name)
    return str(tmp_path / name)


def _make_equix_server(tmp_path, backend, calibration_path, max_conn=0, **over):
    """``PoWServer`` with every output under ``tmp_path`` (mirrors ``_make_server``, 21.7)."""
    if backend.lifecycle_summary()["state"] == "constructed":
        backend.start()
    cal = load_calibration(calibration_path, backend=backend, allow_non_experimental=True)
    logger = logging.getLogger(f"pow-equix-e4-{id(backend)}")
    logger.addHandler(logging.NullHandler())
    out = tmp_path / f"server-{id(backend)}"
    out.mkdir()
    kwargs = dict(
        host="127.0.0.1", port=0, window=600, max_conn=max_conn, hold_time=0,
        decay_interval=3600, escalation_ttl=300, max_tracked_sources=1000,
        sticky_flag=False, growth_model="logistic", randomness_factor=0.0,
        min_work_param=5000, max_work_param=5_000_000, scope_id="default",
        epoch_duration=1200, accepted_epoch_count=3, policy_version=1,
        client_binding_strategy="full-ip", metrics_interval=0, logger=logger,
        verdicts_jsonl_path=str(out / "v.jsonl"),
        pow_selector_metrics_path=str(out / "psm.json"),
        stream_start_csv_path=str(out / "conn_start.csv"),
        stream_end_csv_path=str(out / "conn_end.csv"),
    )
    kwargs.update(over)
    return PoWServer(backend, cal, _E4_MASTER_KEY, **kwargs), cal, out


class _Serving:
    """Run ``server.start`` in a thread; ``__exit__`` shuts it down and joins the thread."""

    def __init__(self, server):
        self.server = server
        self.thread = threading.Thread(target=server.start, daemon=True)

    def __enter__(self):
        self.thread.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.server.port:
                try:
                    with socket.create_connection(("127.0.0.1", self.server.port), timeout=0.3):
                        return self.server.port
                except OSError:
                    pass
            time.sleep(0.02)
        raise RuntimeError("server did not become ready")

    def __exit__(self, *exc):
        self.server.request_shutdown("test done")
        self.thread.join(timeout=15)
        assert not self.thread.is_alive()


def _e4_send(port, payload, timeout=10):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(payload)
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    return buf


def _phase_a(port):
    handle, body = _e4_send(port, b"A\n").decode("ascii").rstrip("\n").split("|", 1)
    assert parse_phase_a_body(body) == handle
    return handle


def _token(handle):
    return parse_unverified(base64url_decode_nopad(handle))


def _hand_solution(handle, server_backend, cal):
    """A valid payload for ``handle`` from a pure in-process search of the fake's solutions."""
    tok = _token(handle)
    effort = server_backend.work_params(tok.work_param, cal.backend_obj).effort
    prefix = challenge_prefix(handle, tok.challenge_id, effort)
    for n in range(100_000):
        nonce = nonce_to_bytes(n)
        for indices in fake_solutions(prefix + nonce):
            if mapping.effort_passes(effort_value(prefix + nonce, solution_bytes(indices)), effort):
                return encode_solution(nonce, indices)
    raise AssertionError("no fake solution passes the effort gate")


def _phase_b_line(handle, solution):
    return f"B{handle}|{handle},{base64url_encode_nopad(solution)}\n".encode("ascii")


def _e4_verdicts(out):
    return [json.loads(x) for x in (out / "v.jsonl").read_text().splitlines()]


def _counters(server):
    return server.selector.get_metrics_snapshot()


def _e4_run_client(port, path, client_backend, cal, **over):
    args = types.SimpleNamespace(
        target="127.0.0.1", port=port, socket_timeout=30, split_read_timeout=5,
        solver_workers=1, solve_timeout=15, solver_lifecycle="persistent", phase_b_delay=0,
        split_abandon=False, count=1, interval=0, jitter=0, initial_delay_max=0, seed=None,
        tag="e4", run_id="e4", _backend_options=pc.NO_OPTIONS, calibration_file=path)
    for key, value in over.items():
        setattr(args, key, value)
    buf = io.StringIO()
    status = pc.run_client_loop(args, backend=client_backend, calibration=cal,
                                cancel=pc.ShutdownFlag(), out=buf)
    return status, [json.loads(x) for x in buf.getvalue().splitlines() if x]


def _assert_equix_jsonl(d):
    assert d["outcome"] == "completed_redeemed" and d["redeemed"] is True
    assert d["backend"] == "equix-hashx" and d["T"] is None
    assert d["pow_nonce"] is None
    assert d["hashes_attempted_total"] is None
    assert d["intended_expected_hashes"] is None
    assert d["attempt_unit"] == "equix-solution"
    assert isinstance(d["attempts_total"], int) and d["attempts_total"] >= 1
    assert d["attempts_total"] == d["backend_metrics"]["solutions_examined"]


def test_e4_backend_id_2_empty_payload_round_trip_and_nested_verdict_metrics(
        tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path)
    sb = started(role="server")
    server, cal, out = _make_equix_server(tmp_path, sb, path)
    with _Serving(server) as port:
        handle = _phase_a(port)
        tok = _token(handle)
        assert tok.backend_id == sb.wire_id == 2
        assert tok.challenge_payload == b""
        assert _e4_send(port, _phase_b_line(handle, _hand_solution(handle, sb, cal))) == VERDICT_WELCOME
    (v,) = _e4_verdicts(out)
    assert v["result"] == "valid" and v["reason"] == "ok" and v["backend"] == "equix-hashx"
    assert v["handle_digest"] == compute_handle_digest(handle)
    m = v["backend_metrics"]
    assert m["native_result"] == "EQUIX_OK" and m["native_failure_class"] is None
    assert m["effort"] == 3 and m["solution_payload_len"] == 32 and m["decode_ok"] is True


def test_e4_cross_backend_rejection_both_ways(tmp_path, make_equix_calibration):
    from src.pow.backends.hashcash.backend import HashcashBackend
    path = _e4_record(make_equix_calibration, tmp_path)
    equix_server, _ecal, eout = _make_equix_server(tmp_path, started(role="server"), path)
    hb = HashcashBackend(role="server")
    try:
        hashcash_server, _hcal, hout = _make_equix_server(tmp_path, hb,
                                                          _hashcash_record_file(tmp_path))
        with _Serving(equix_server) as eport, _Serving(hashcash_server) as hport:
            e_handle, h_handle = _phase_a(eport), _phase_a(hport)
            assert (_token(e_handle).backend_id, _token(h_handle).backend_id) == (2, 1)
            # both tokens authenticate under the shared master key; step 10 rejects them
            assert _e4_send(eport, _phase_b_line(h_handle, b"\x00" * 32)) == VERDICT_INVALID
            assert _e4_send(hport, _phase_b_line(e_handle, b"\x00" * 8)) == VERDICT_INVALID
    finally:
        hb.close()
    for server, out in ((equix_server, eout), (hashcash_server, hout)):
        assert _counters(server)["reject_wrong_backend_total"] == 1
        assert _counters(server)["reject_bad_hmac_total"] == 0
        assert [v["reason"] for v in _e4_verdicts(out)] == ["wrong_backend"]


def test_e4_replay_is_rejected_after_one_acceptance(tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path)
    sb = started(role="server")
    server, cal, out = _make_equix_server(tmp_path, sb, path)
    with _Serving(server) as port:
        handle = _phase_a(port)
        line = _phase_b_line(handle, _hand_solution(handle, sb, cal))
        assert _e4_send(port, line) == VERDICT_WELCOME
        assert _e4_send(port, line) == VERDICT_INVALID
    c = _counters(server)
    assert c["solutions_accepted_total"] == 1 and c["reject_replay_total"] == 1
    assert [v["reason"] for v in _e4_verdicts(out)] == ["ok", "replay"]


def test_e4_binding_and_epoch_are_enforced(tmp_path, make_equix_calibration):
    clock = [1_000_000.0]
    path = _e4_record(make_equix_calibration, tmp_path)
    sb = started(role="server")
    server, cal, _out = _make_equix_server(tmp_path, sb, path, time_fn=lambda: clock[0])
    with _Serving(server) as port:
        handle = _phase_a(port)
        payload = f"{handle},{base64url_encode_nopad(_hand_solution(handle, sb, cal))}".encode()
        verify = server.selector.verify_challenge
        assert verify(payload, "10.1.2.3").reason == "wrong_binding"
        clock[0] += 3 * 1200  # the token's epoch left the accepted window
        assert verify(payload, "127.0.0.1").reason == "stale_epoch"
        clock[0] -= 2 * 3 * 1200  # the token's epoch now lies in the future
        assert verify(payload, "127.0.0.1").reason == "future_epoch"
        clock[0] += 3 * 1200
        assert verify(payload, "127.0.0.1").accepted is True
    c = _counters(server)
    assert (c["reject_wrong_binding_total"], c["reject_stale_epoch_total"],
            c["reject_future_epoch_total"], c["solutions_accepted_total"]) == (1, 1, 1, 1)


def test_e4_calibration_mismatch_client_stops_and_server_rejects_at_step_12(
        tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path)
    other = _e4_record(make_equix_calibration, tmp_path, mutate=_other_calibration_id,
                       name="equix_other.json")
    client = started(workers="1")  # persistent workers forked before any thread exists
    ccal = load_calibration(other, backend=client, allow_non_experimental=True)
    sb = started(role="server")
    server_a, cal_a, _out_a = _make_equix_server(tmp_path, sb, path)
    server_b, _cal_b, out_b = _make_equix_server(tmp_path, started(role="server"), other)
    assert cal_a.digest != ccal.digest
    with _Serving(server_a) as port_a, _Serving(server_b) as port_b:
        status, lines = _e4_run_client(port_a, other, client, ccal)
        handle = _phase_a(port_a)
        line = _phase_b_line(handle, _hand_solution(handle, sb, cal_a))
        assert _e4_send(port_b, line) == VERDICT_INVALID
    (d,) = lines
    assert status == pc.EXIT_CONFIGURATION_ERROR == 2
    assert d["outcome"] == "calibration_mismatch" and d["censoring_class"] == "configuration_error"
    assert d["phase"] == "challenge_recv" and d["solve_start_ts"] is None  # stopped before solving
    assert d["attempts_total"] is None and d["phase_b_open_ts"] is None
    assert _counters(server_b)["reject_wrong_calibration_total"] == 1
    assert [v["reason"] for v in _e4_verdicts(out_b)] == ["wrong_calibration"]


def test_e4_request_correlation_sixteen_tokens_sixteen_threads(tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path)
    sb = started(role="server")
    server, cal, out = _make_equix_server(tmp_path, sb, path)
    results = {}
    with _Serving(server) as port:
        handles = [_phase_a(port) for _ in range(16)]
        lines = {h: _phase_b_line(h, _hand_solution(h, sb, cal)) for h in handles}
        barrier = threading.Barrier(16)

        def redeem(h):
            barrier.wait(10)
            results[h] = _e4_send(port, lines[h])

        threads = [threading.Thread(target=redeem, args=(h,)) for h in handles]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
        assert not any(t.is_alive() for t in threads)
    assert len(set(handles)) == 16 and results == {h: VERDICT_WELCOME for h in handles}
    verdicts = _e4_verdicts(out)
    assert sorted(v["handle_digest"] for v in verdicts) == sorted(map(compute_handle_digest, handles))
    assert all(v["result"] == "valid" for v in verdicts)
    assert _counters(server)["solutions_accepted_total"] == 16


def test_e4_concurrent_replay_of_one_token_is_accepted_exactly_once(tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path)
    sb = started(role="server")
    server, cal, out = _make_equix_server(tmp_path, sb, path)
    results = []
    with _Serving(server) as port:
        handle = _phase_a(port)
        line = _phase_b_line(handle, _hand_solution(handle, sb, cal))
        barrier = threading.Barrier(8)

        def redeem():
            barrier.wait(10)
            results.append(_e4_send(port, line))

        threads = [threading.Thread(target=redeem) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
        assert not any(t.is_alive() for t in threads)
    assert sorted(results) == sorted([VERDICT_WELCOME] + [VERDICT_INVALID] * 7)
    c = _counters(server)
    assert c["solutions_accepted_total"] == 1
    assert c["reject_replay_total"] + c["reject_consumed_race_total"] == 7
    assert [v["result"] for v in _e4_verdicts(out)].count("valid") == 1


def test_e4_wrong_order_solution_is_bad_solution_format_at_step_19(tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path)
    sb = started(role="server")
    server, cal, out = _make_equix_server(tmp_path, sb, path)
    with _Serving(server) as port:
        handle = _phase_a(port)
        good = _hand_solution(handle, sb, cal)
        indices = struct.unpack("<8H", good[16:])
        bad = encode_solution(good[:16], tuple(reversed(indices)))
        with pytest.raises(ValueError):  # the 31.24 order rule refuses it (the E2 codec cases)
            sb.decode_solution(bad)
        assert _e4_send(port, _phase_b_line(handle, bad)) == VERDICT_INVALID
    c = _counters(server)
    assert c["reject_bad_solution_format_total"] == 1 and c["reject_invalid_solution_total"] == 0
    assert sb._adapter.counters()["verify_calls"] == 0  # rejected before any native call
    assert [v["reason"] for v in _e4_verdicts(out)] == ["bad_solution_format"]


@pytest.mark.parametrize("script, reason, native_result, native_failure", [
    ("result:7", "native_result_unknown", "UNKNOWN(7)", True),
    ("result:1", "challenge_invalid", "EQUIX_CHALLENGE", False),
])
def test_e4_native_result_accounting(tmp_path, make_equix_calibration, caplog,
                                     script, reason, native_result, native_failure):
    path = _e4_record(make_equix_calibration, tmp_path)
    sb = started(role="server", fake_config={"verify_script": script})
    server, cal, out = _make_equix_server(tmp_path, sb, path)
    with caplog.at_level(logging.DEBUG):
        with _Serving(server) as port:
            handle = _phase_a(port)
            assert _e4_send(port, _phase_b_line(handle, _hand_solution(handle, sb, cal))) \
                == VERDICT_INVALID
    c = _counters(server)
    assert c["backend_native_failure_total"] == (1 if native_failure else 0)
    assert c["reject_invalid_solution_total"] == (0 if native_failure else 1)
    (v,) = _e4_verdicts(out)
    assert v["reason"] == reason and v["backend_metrics"]["native_result"] == native_result
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    if native_failure:
        assert any("native failure" in r.getMessage() for r in errors)  # the 20n record
    else:
        assert errors == []


class _BytesMetricsEquix(EquixBackend):
    """Test subclass: a verify result whose ``backend_metrics`` are not JSON-safe."""

    def verify(self, ctx, backend_work, solution_payload):
        r = super().verify(ctx, backend_work, solution_payload)
        return dataclasses.replace(r, backend_metrics={**r.backend_metrics, "raw": b"\x00"})


def test_e4_non_json_safe_verdict_metrics_use_the_fallback(tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path)
    sb = _BytesMetricsEquix(native=fake(), hashx_mode="interpreted", role="server")
    sb.start()
    _STARTED.append(sb)
    server, cal, out = _make_equix_server(tmp_path, sb, path)
    with _Serving(server) as port:
        handle = _phase_a(port)
        assert _e4_send(port, _phase_b_line(handle, _hand_solution(handle, sb, cal))) \
            == VERDICT_WELCOME
    (v,) = _e4_verdicts(out)
    assert v["result"] == "valid"
    assert v["backend_metrics"] == {"error_class": "metrics_not_json_safe", "exception": "TypeError"}
    assert server.get_server_metrics_snapshot()["verdict_metrics_serialization_errors_total"] == 1


def test_e4_full_phase_a_b_with_a_persistent_client_started_before_the_server(
        tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path)
    client = started(workers="1")  # 21.13: the fork precedes the server thread
    ccal = load_calibration(path, backend=client, allow_non_experimental=True)
    server, _cal, out = _make_equix_server(tmp_path, started(role="server"), path)
    with _Serving(server) as port:
        status, lines = _e4_run_client(port, path, client, ccal, count=2)
    assert status == pc.EXIT_OK and len(lines) == 2
    for d in lines:
        _assert_equix_jsonl(d)
        assert d["work_param"] == 5000 and d["backend_metrics"]["effort"] == 3
    assert [v["result"] for v in _e4_verdicts(out)] == ["valid", "valid"]
    client.close()
    assert no_children()


def test_e4_granted_record_has_no_attempt_fields(tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path)
    client = started(workers="1")
    ccal = load_calibration(path, backend=client, allow_non_experimental=True)
    server, _cal, out = _make_equix_server(tmp_path, started(role="server"), path, max_conn=1000)
    with _Serving(server) as port:
        status, (d,) = _e4_run_client(port, path, client, ccal)
    assert status == pc.EXIT_OK and d["outcome"] == "completed_granted"
    assert d["attempts_total"] is None and d["attempt_unit"] is None
    assert d["solve_start_ts"] is None and not (out / "v.jsonl").read_text()


def test_e4_phase_a_read_timeout_is_network_timeout(tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path)
    client = started(workers="1")
    ccal = load_calibration(path, backend=client, allow_non_experimental=True)
    # a listening socket that is never accepted: the kernel completes the handshake and no
    # byte ever arrives, so no server thread is needed
    with socket.socket() as silent:
        silent.bind(("127.0.0.1", 0))
        silent.listen(5)
        result = pc.do_one_pow_split_request(
            "127.0.0.1", silent.getsockname()[1], 5, 0.3, backend=client, calibration=ccal,
            local_calibration_digest=ccal.digest, workers=1, solve_timeout_s=5)
    assert result["outcome"] == "network_timeout" and result["phase"] == "challenge_recv"
    assert result["censoring_class"] is None and result["solve_start_ts"] is None


@needs_fork
def test_e4_deadline_i_late_winner_is_redeemed(tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path, mutate=_effort_one)
    client = started(workers="1", fake_config={"solve_script": "sleep-then-one:400"})
    ccal = load_calibration(path, backend=client, allow_non_experimental=True)
    server, _cal, out = _make_equix_server(tmp_path, started(role="server"), path)
    with _Serving(server) as port:
        status, (d,) = _e4_run_client(port, path, client, ccal, solve_timeout=0.1)
    assert status == pc.EXIT_OK
    _assert_equix_jsonl(d)  # the winner found inside the late native call is redeemed
    m = d["backend_metrics"]
    assert m["effort"] == 1 and m["deadline_overshoot_s"] > 0
    assert m["native_call_precheck_after_deadline"] is False
    assert summary(client)["pool_degraded"] is False
    assert [v["result"] for v in _e4_verdicts(out)] == ["valid"]


_CLIENT_MAIN = (
    "import json, sys\n"
    "from src.pow import client as pc\n"
    "from src.pow.backends.equix.backend import EquixBackend\n"
    "from tests.pow.backends.equix_fake_native import FakeNativeConfig, build_fake\n"
    "config = FakeNativeConfig(**{k: tuple(v) if isinstance(v, list) else v\n"
    "                             for k, v in json.loads(sys.argv[1]).items()})\n"
    "def constructor_injection(cli_name, **options):\n"
    "    assert cli_name == 'equix', cli_name\n"
    "    return EquixBackend(native=build_fake(config), **options)\n"
    "pc.get_backend = constructor_injection  # test code only; the registry is the R tier (E3)\n"
    "status = pc.main(sys.argv[2:])\n"
    "print('MODULES ' + json.dumps(sorted(sys.modules)), file=sys.stderr, flush=True)\n"
    "sys.exit(status)\n")


def _run_client_process(port, path, fake_config, *extra):
    """The production client ``main()`` in a thread-free subprocess, fake injected (21.13)."""
    env = os.environ.copy()
    env.pop("POW_EQUIX_LIBRARY", None)
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONWARNINGS"] = "always::DeprecationWarning"  # make a fork-from-threads warning visible
    return subprocess.run(
        [sys.executable, "-c", _CLIENT_MAIN, json.dumps(fake_config), "--backend", "equix",
         "--calibration-file", path, "--allow-test-calibration",
         "--backend-option", "hashx_mode=interpreted", "-t", "127.0.0.1", "-p", str(port),
         "--solve-timeout", "20", *extra],
        capture_output=True, text=True, cwd=PROJECT_ROOT, env=env, timeout=25)


def _prefixed_line(stderr, prefix):
    """The single stderr line starting with exactly ``prefix`` (20.5 E3, E3a), parsed."""
    lines = [line[len(prefix):] for line in stderr.splitlines() if line.startswith(prefix)]
    assert len(lines) == 1, stderr
    return json.loads(lines[0])


def _client_process_checks(r):
    assert r.returncode == pc.EXIT_OK, r.stderr
    assert "fork()" not in r.stderr and "multi-threaded" not in r.stderr
    modules = _prefixed_line(r.stderr, "MODULES ")
    forbidden = [m for m in modules
                 if "wesolowski" in m or "vdf_client" in m
                 or m.startswith("src.pow.backends.hashcash")
                 or m in ("src.pow.server", "src.pow.selector", "src.dos.detection_server",
                          "src.vdf_selector.stateful_vdf_selector",
                          "src.vdf_selector.stateless_vdf_selector")]
    assert forbidden == []  # import isolation of the client process
    return ([json.loads(x) for x in r.stdout.splitlines() if x.strip()],
            _prefixed_line(r.stderr, "LIFECYCLE_START "), _prefixed_line(r.stderr, "LIFECYCLE "))


@needs_fork
@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_e4_client_process_end_to_end_with_lifecycle_lines(tmp_path, make_equix_calibration,
                                                           lifecycle):
    path = _e4_record(make_equix_calibration, tmp_path)
    server, _cal, out = _make_equix_server(tmp_path, started(role="server"), path)
    with _Serving(server) as port:
        r = _run_client_process(port, path, {}, "--count", "2", "--solver-workers", "2",
                                "--solver-lifecycle", lifecycle)
    lines, start, final = _client_process_checks(r)
    assert len(lines) == 2
    for d in lines:
        _assert_equix_jsonl(d)
        assert d["pow_solver_workers"] == 2 and d["solver_lifecycle"] == lifecycle
    assert start["state"] == "started" and final["state"] == "closed"
    for s in (start, final):
        assert s["backend"] == "equix-hashx" and s["hashx_mode"] == "interpreted"
        assert s["solver_lifecycle"] == lifecycle and s["pool_degraded"] is False
    assert [v["result"] for v in _e4_verdicts(out)] == ["valid", "valid"]


@needs_fork
def test_e4_deadline_iv_winner_plus_stuck_worker_is_redeemed_and_pool_degraded(
        tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path, mutate=_effort_one)
    server, _cal, out = _make_equix_server(tmp_path, started(role="server"), path)
    with _Serving(server) as port:
        r = _run_client_process(
            port, path, {"solve_scripts_by_worker": ["sleep-then-one:300", "block-forever"]},
            "--count", "1", "--solver-workers", "2")
    (d,), start, final = _client_process_checks(r)
    _assert_equix_jsonl(d)
    m = d["backend_metrics"]
    # stage 7: returned at the winner; the stuck worker is drained (terminated) in the
    # background, joined before the end records, so the pool ends degraded
    assert m["winner_worker"] == 0 and m["workers_pending_at_return"] == 1
    assert m["workers_terminated"] == 0 and m["worker_failures"] == 0
    assert start["pool_degraded"] is False
    assert final["state"] == "closed" and final["pool_degraded"] is True  # 20.5 E2 would fail
    assert [v["result"] for v in _e4_verdicts(out)] == ["valid"]


# --- 21.8 regression -------------------------------------------------------------------------------

def test_regression_vdf_params_digest_unchanged_with_the_equix_package_present():
    # The no-native-library precondition is established in a child with a cleaned
    # environment, so the check holds whether or not the parent has POW_EQUIX_LIBRARY.
    env = {k: v for k, v in os.environ.items() if k != equix_backend.LIBRARY_PATH_ENV}
    code = (
        "import os, sys\n"
        "import src.pow.backends.equix.backend\n"
        "from tests.pow import test_pow_regression_guards as guards\n"
        "assert \"src.pow.backends.equix.backend\" in sys.modules"
        " and os.environ.get(\"POW_EQUIX_LIBRARY\") is None\n"
        "guards.test_vdf_params_hash_frozen()\n"
        "print('ok')\n"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                          cwd=PROJECT_ROOT, env=env, timeout=30)
    assert proc.returncode == 0 and proc.stdout.strip() == "ok", proc.stderr
    # And in this process, with whatever native-library setting the suite runs under.
    from tests.pow import test_pow_regression_guards as guards
    assert "src.pow.backends.equix.backend" in sys.modules
    guards.test_vdf_params_hash_frozen()


def test_regression_substring_scanners_cover_the_equix_package():
    from tests.pow import test_pow_regression_guards as guards
    scanned = set(guards._py_files(guards.SRC_POW))
    assert {os.path.join(PACKAGE_DIR, f + ".py") for f in PACKAGE_FILES} <= scanned
    guards.test_no_math_exp_or_log_in_src_pow()
    guards.test_no_logistic_literal_in_src_pow()
    guards.test_no_default_initial_base_t_assignment_in_src_pow()
    guards.test_no_legacy_shim_path_in_src_pow_and_tests_pow()


def test_regression_equix_server_refuses_frozen_and_hashcash_roots():
    import src.pow.server as srv
    assert srv.refused_output_roots("equix-hashx")[1] == "pow-equix"
    targets = [srv._REPO_ROOT / rel for rel in srv.FROZEN_OUTPUT_ROOTS]
    targets += [srv._REPO_ROOT / "docs" / "POW" / "hashcash",
                srv._REPO_ROOT / "docs" / "pow-hashcash",
                srv._REPO_ROOT / "docs" / "pow-equix",
                srv._REPO_ROOT / "experiments" / "results" / "pow-hashcash"]
    assert len(targets) > 2
    for root in targets:
        with pytest.raises(srv.OutputRootRefused):
            srv.check_output_path(str(root / "e4-never-written.jsonl"), "equix-hashx")
        assert not (root / "e4-never-written.jsonl").exists()


def test_regression_equix_server_has_no_stateful_path(tmp_path, make_equix_calibration):
    path = _e4_record(make_equix_calibration, tmp_path)
    server, _cal, _out = _make_equix_server(tmp_path, started(role="server"), path)
    assert server.pending_store is None
    assert type(server.selector).__name__ == "StatelessPoWSelector"
    server._close_output_files()  # never started: release the opened outputs


def test_regression_fork_hygiene_and_watchdog_fixtures_guard_every_equix_test(request):
    assert "_no_fork_from_threaded_process" in request.fixturenames
    assert "_sigalrm_watchdog" in request.fixturenames


# --- F-07: the probe's optional library provenance keys ---------------------------------

PROBE_LIBRARY_VALUES = {"library_path": "<HOME>/.local/opt/equix/lib/libequix.so",
                        "library_path_source": "user_default"}


def _with_probe_keys(payload, **over):
    probe = json.loads(json.dumps(payload))
    probe["library"].update(PROBE_LIBRARY_VALUES, abi_revision=probe["abi"]["revision"])
    probe["library"].update(over)
    return probe


def test_probe_library_keys_are_optional_and_unknown_keys_still_rejected(make_equix_calibration):
    good = _valid_payload_dict(make_equix_calibration)
    assert set(good["library"]) == mapping.LIBRARY_KEYS  # E6-shaped: none of the three keys
    expected = mapping.validate_payload(good)
    assert mapping.validate_payload(_with_probe_keys(good)) == expected  # informational only
    for key in sorted(mapping.LIBRARY_OPTIONAL_KEYS):  # each key alone is accepted too
        single = json.loads(json.dumps(good))
        single["library"][key] = _with_probe_keys(good)["library"][key]
        mapping.validate_payload(single)
    for unknown in ("unexpected", "library_path_kind", "library_so_sha256"):
        with pytest.raises(CalibrationError, match="library keys differ"):
            mapping.validate_payload(_with_probe_keys(good, **{unknown: "x"}))
    for outer in ("runtime", "abi"):  # only library admits them
        misplaced = json.loads(json.dumps(good))
        misplaced[outer]["library_path"] = "x"
        with pytest.raises(CalibrationError):
            mapping.validate_payload(misplaced)
    with pytest.raises(CalibrationError):
        mapping.validate_payload(dict(good, library_path="x"))
    for key, bad in (("library_path", ""), ("library_path", 7), ("library_path_source", None),
                     ("abi_revision", "not-the-abi-revision")):
        with pytest.raises(CalibrationError):
            mapping.validate_payload(_with_probe_keys(good, **{key: bad}))


def test_probe_shaped_record_passes_the_loader(make_equix_calibration):
    """Tier F: load_calibration plus the identity binding accept the three keys; they
    are never compared with the runtime (the fake's path is "<fake>")."""
    plain = make_equix_calibration(backend())

    def add(record):
        record["backend_payload"]["library"].update(
            library_path="/elsewhere/libequix.so", library_path_source="environment",
            abi_revision=record["backend_payload"]["abi"]["revision"])
    loaded = make_equix_calibration(backend(), mutate=add, name="probe_shaped.json")
    assert loaded.backend_obj == plain.backend_obj

    def add_unknown(record):
        add(record)
        record["backend_payload"]["library"]["unexpected"] = 1
    with pytest.raises(CalibrationError):
        make_equix_calibration(backend(), mutate=add_unknown, name="unknown_key.json")


def test_probe_records_library_paths_without_the_home_directory(monkeypatch, tmp_path):
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    assert probe.recordable_path(str(home / ".local/opt/equix/lib/libequix.so")) == \
        "<HOME>/.local/opt/equix/lib/libequix.so"
    assert probe.recordable_path(os.path.join(PROJECT_ROOT, "build", "libequix.so")) == \
        "build/libequix.so"
    assert probe.recordable_path("/opt/equix/lib/libequix.so") == "/opt/equix/lib/libequix.so"
    assert probe.recordable_path("<fake>") == "<fake>"
    monkeypatch.setenv("HOME", "/")
    assert probe.recordable_path("/opt/equix/lib/libequix.so") == "/opt/equix/lib/libequix.so"


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_record_round_trips_through_loader_and_validator(tmp_path, monkeypatch):
    """Tier F producer round trip: the probe's own record (fake native) loads with
    load_calibration and passes validate_payload."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    monkeypatch.setattr(native, "NativeAdapter", lambda: fake())
    vdf = tmp_path / "vdf.json"
    vdf.write_text(json.dumps({"calibration_id": "vdf-synthetic-test",
                               "backend_payload": {"c_vdf_s_per_squaring": "0.0000096"}}))
    # F-15 (D15-2): the build facts come from a build record bound to the fake's own so_sha256
    build = _write_build_record(tmp_path, so_sha256=FakeNativeConfig().so_sha256)
    out, cid = tmp_path / "run", "equix-probe-roundtrip"
    assert not str(out).startswith(PROJECT_ROOT)
    rc = probe.main(["--library", "/opt/test-only/libequix.so", "--mode", "compiled",
                     "--calibration-id", cid, "--out-dir", str(out), "--vdf-record", str(vdf),
                     "--samples", "2", "--solves-per-sample", "10", "--context-init-count", "1",
                     "--verify-samples", "1", "--verify-calls", "5",
                     "--skip", "effort,invalid,latency", "--build-record", str(build)])
    assert rc == 0
    record_path = out / f"{cid}.json"
    report = json.loads((out / f"{cid}_probe_report.json").read_text())
    loaded = load_calibration(str(record_path),
                              backend=EquixBackend(native=fake(), hashx_mode="compiled",
                                                   role="server"),
                              allow_non_experimental=True)
    assert loaded.digest.hex() == report["calibration_digest"]
    payload = json.loads(record_path.read_text())["backend_payload"]
    mapping.validate_payload(payload)
    assert set(payload["library"]) == mapping.LIBRARY_KEYS | mapping.LIBRARY_OPTIONAL_KEYS
    assert payload["library"]["library_path_source"] == "backend_option"


# --- F-15: probe provenance bound to the run; the record is published last -------------------

PINNED_SO_SHA256 = "18623f29f722072501494f2e2515d8b7db5a6c1944f7672bf4f4ef0e009dc2ee"
E5_BUILD_LOG = "docs/POW/equix/calibration/build-20260930T0736Z.log"
# The nine build facts the probe wrote as literals before F-15: the pinned E5 build's.
E5_BUILD_FACTS = {"upstream": "https://github.com/tevador/equix", "tag": "v1.0.0",
                  "commit": "1d3fc1334e531aae2ad893e9caaa393c04437328",
                  "hashx_commit": "28e3ab20ed44c9bce245be0fc5c1eda0e137266d",
                  "compiler": "cc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
                  "cflags": "-O3 -DNDEBUG -fPIC (CMAKE_BUILD_TYPE=Release)",
                  "hashx_salt": "", "hashx_size": 8, "block_mode": "OFF"}
PROBE_REPORT_KEYS = frozenset({
    "calibration_id", "record", "record_sha256", "calibration_digest", "hashx_mode", "r_sol",
    "solve_ms", "context_init_ms", "verify_us", "effort_test_us", "effort_check",
    "challenge_invalid", "latency", "E_of_W", "client_lifecycle", "server_lifecycle", "wall_s"})


def _probe_inputs(tmp_path, monkeypatch, *adapters):
    """Each NativeAdapter() call returns the next fake (the probe's own adapter first, then
    the reload backend's); returns a synthetic VDF reference record under tmp_path."""
    monkeypatch.delenv("POW_EQUIX_LIBRARY", raising=False)
    queue_ = iter(adapters)
    monkeypatch.setattr(native, "NativeAdapter", lambda: next(queue_))
    vdf = tmp_path / "vdf.json"
    vdf.write_text(json.dumps({"calibration_id": "vdf-synthetic-test",
                               "backend_payload": {"c_vdf_s_per_squaring": "0.0000096"}}))
    return vdf


def _probe_argv(out, vdf, cid, *extra):
    return ["--library", "/opt/test-only/libequix.so", "--mode", "compiled",
            "--calibration-id", cid, "--out-dir", str(out), "--vdf-record", str(vdf),
            "--samples", "2", "--solves-per-sample", "10", "--context-init-count", "1",
            "--verify-samples", "1", "--verify-calls", "5", "--skip", "effort,invalid,latency",
            *extra]


def _write_build_record(tmp_path, name="build-record.json", drop=(), **over):
    """A synthetic --build-record (the closed key set); ``so_sha256`` binds it to a fake."""
    facts = {"so_sha256": "ab" * 32, "upstream": "https://example.invalid/equix", "tag": "v9",
             "commit": "3" * 40, "hashx_commit": "4" * 40, "compiler": "test-cc 1.0",
             "cflags": "-O0", "hashx_salt": "test-salt", "hashx_size": 4, "block_mode": "ON",
             "source": "synthetic build log (test only)"}
    facts.update(over)
    for key in drop:
        del facts[key]
    path = tmp_path / name
    path.write_text(json.dumps(facts))
    return path


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_failed_reload_publishes_no_record(tmp_path, monkeypatch, capsys):
    """T15-1: the reload sees another library, so validation fails: no <cid>.json, no
    partial and no report remain; <cid>.json.failed holds the attempted record in an
    envelope the loader rejects."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch, fake(so_sha256=PINNED_SO_SHA256), fake())
    out, cid = tmp_path / "run", "equix-probe-failed-reload"
    assert probe.main(_probe_argv(out, vdf, cid)) == 1
    names = {p.name for p in out.iterdir()}
    assert {f"{cid}.json", f"{cid}.json.partial", f"{cid}_probe_report.json"}.isdisjoint(names)
    assert {f"{cid}_context_init.csv", f"{cid}_samples.csv", f"{cid}_verify.csv",
            f"{cid}.json.failed"} <= names
    envelope = json.loads((out / f"{cid}.json.failed").read_text())
    assert envelope["status"] == "failed" and envelope["stage"] == "validate"
    assert "library.so_sha256" in envelope["error"]
    assert "integrity_sha256" not in envelope
    assert envelope["attempted_record"]["calibration_id"] == cid
    with pytest.raises(CalibrationError):
        load_calibration(str(out / f"{cid}.json.failed"),
                         backend=EquixBackend(native=fake(so_sha256=PINNED_SO_SHA256),
                                              hashx_mode="compiled", role="server"),
                         allow_non_experimental=True)
    err = capsys.readouterr().err
    assert "validate" in err and "no record published" in err


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_validates_the_record_before_publishing_it(tmp_path, monkeypatch):
    """T15-2: the loader validates the exclusive partial file; <cid>.json appears only
    afterwards, with exactly the validated bytes."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch, fake(so_sha256=PINNED_SO_SHA256),
                        fake(so_sha256=PINNED_SO_SHA256))
    out, cid = tmp_path / "run", "equix-probe-publish-last"
    seen = []
    real_load = probe.load_calibration

    def spy(path, **kwargs):
        seen.append((str(path), (out / f"{cid}.json").exists()))
        return real_load(path, **kwargs)

    monkeypatch.setattr(probe, "load_calibration", spy)
    assert probe.main(_probe_argv(out, vdf, cid)) == 0
    assert seen == [(str(out / f"{cid}.json.partial"), False)]
    assert not [p.name for p in out.iterdir() if p.name.endswith((".partial", ".failed"))]
    data = (out / f"{cid}.json").read_bytes()
    report = json.loads((out / f"{cid}_probe_report.json").read_text())
    assert hashlib.sha256(data).hexdigest() == report["record_sha256"]
    assert data == (json.dumps(json.loads(data), indent=2, sort_keys=True) + "\n").encode("utf-8")
    assert report["record"] == str(out / f"{cid}.json")


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_records_provenance_of_the_actual_run(tmp_path, monkeypatch):
    """T15-3: git HEAD and the dirty flag of this checkout, the interpreter, the start
    method and the build-record binding (a virtual library carries no ELF evidence)."""
    import platform
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch, fake(so_sha256=PINNED_SO_SHA256),
                        fake(so_sha256=PINNED_SO_SHA256))
    git = ["git", "-C", PROJECT_ROOT]
    head = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True, text=True,
                          check=True).stdout.strip()
    dirty = bool(subprocess.run(git + ["status", "--porcelain"], capture_output=True, text=True,
                                check=True).stdout.strip())
    out, cid = tmp_path / "run", "equix-probe-provenance"
    assert not str(out).startswith(PROJECT_ROOT)  # the run itself cannot change the tree
    assert probe.main(_probe_argv(out, vdf, cid)) == 0
    record = json.loads((out / f"{cid}.json").read_text())
    assert record["git_commit"] == head
    measurement, version = record["measurement"], record["implementation_version"]
    assert measurement["dirty_tree"] is dirty
    assert version["python_executable"] == probe.recordable_path(sys.executable)
    assert version["python_implementation"] == platform.python_implementation()
    assert version["python_build"] == sys.version
    assert record["backend_payload"]["runtime"]["start_method"] == \
        multiprocessing.get_context().get_start_method()
    with open(os.path.join(PROJECT_ROOT, E5_BUILD_LOG), "rb") as f:
        log_sha256 = hashlib.sha256(f.read()).hexdigest()
    provenance = dict(measurement["build_provenance"])
    measured = provenance.pop("measured")
    assert provenance == {"source": E5_BUILD_LOG, "source_sha256": log_sha256,
                          "binding": "so_sha256", "bound_so_sha256": PINNED_SO_SHA256}
    assert measured["elf_comment"] is None and measured["gnu_build_id"] is None
    assert "virtual" in measured["reason"]


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_refuses_unbound_build_provenance_before_writing(tmp_path, monkeypatch, capsys):
    """T15-4: a library the pinned E5 build record does not name, and no --build-record:
    exit 2 before the output directory exists."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch, fake(), fake())
    out = tmp_path / "run"
    with pytest.raises(SystemExit) as exc:
        probe.main(_probe_argv(out, vdf, "equix-probe-unbound"))
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert FakeNativeConfig().so_sha256 in err and E5_BUILD_LOG in err and "--build-record" in err
    assert not out.exists()


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_build_record_supplies_the_build_facts(tmp_path, monkeypatch, capsys):
    """T15-5: --build-record binds by so_sha256 and supplies the build facts; a record
    for another library, or a malformed one, is refused before anything is written."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    build = _write_build_record(tmp_path)
    facts = json.loads(build.read_text())
    vdf = _probe_inputs(tmp_path, monkeypatch, fake(so_sha256="ab" * 32), fake(so_sha256="ab" * 32))
    out, cid = tmp_path / "run", "equix-probe-build-record"
    assert probe.main(_probe_argv(out, vdf, cid, "--build-record", str(build))) == 0
    record = json.loads((out / f"{cid}.json").read_text())
    library = record["backend_payload"]["library"]
    assert {k: library[k] for k in E5_BUILD_FACTS} == {k: facts[k] for k in E5_BUILD_FACTS}
    assert library["so_sha256"] == "ab" * 32
    provenance = record["measurement"]["build_provenance"]
    assert provenance["source"] == probe.recordable_path(str(build))
    assert provenance["source_sha256"] == hashlib.sha256(build.read_bytes()).hexdigest()
    assert (provenance["binding"], provenance["bound_so_sha256"]) == ("so_sha256", "ab" * 32)
    malformed = {
        "another-library": _write_build_record(tmp_path, "b1.json", so_sha256="cd" * 32),
        "unknown-key": _write_build_record(tmp_path, "b2.json", extra="x"),
        "missing-key": _write_build_record(tmp_path, "b3.json", drop=("source",)),
        "size-as-text": _write_build_record(tmp_path, "b4.json", hashx_size="4"),
        "size-as-bool": _write_build_record(tmp_path, "b5.json", hashx_size=True),
        "short-commit": _write_build_record(tmp_path, "b6.json", commit="3" * 39),
        "empty-compiler": _write_build_record(tmp_path, "b7.json", compiler=""),
        "not-json": tmp_path / "b8.json",
        "absent": tmp_path / "b9-absent.json",
    }
    malformed["not-json"].write_text("{not json")
    capsys.readouterr()
    for label, path in malformed.items():
        refused_out = tmp_path / f"run-{label}"
        _probe_inputs(tmp_path, monkeypatch, fake(so_sha256="ab" * 32), fake(so_sha256="ab" * 32))
        with pytest.raises(SystemExit) as exc:
            probe.main(_probe_argv(refused_out, vdf, cid, "--build-record", str(path)))
        assert exc.value.code == 2, label
        assert path.name in capsys.readouterr().err, label
        assert not refused_out.exists(), label


def _elf64(sections):
    """A minimal ELF64 little-endian image: header, section bodies, then the section header
    table; ``sections`` is [(name, sh_type, body)] and .shstrtab is appended last."""
    entries = list(sections) + [(".shstrtab", 3, None)]
    names, name_at = b"\0", {}
    for name, _, _ in entries:
        name_at[name] = len(names)
        names += name.encode("ascii") + b"\0"
    body, headers = b"", [bytes(64)]  # section 0 is the null section
    for name, sh_type, data in entries:
        data = names if data is None else data
        headers.append(struct.pack("<IIQQQQIIQQ", name_at[name], sh_type, 0, 0, 64 + len(body),
                                   len(data), 0, 0, 1, 0))
        body += data
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    header = ident + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, 64 + len(body), 0, 64, 0, 0,
                                 64, len(headers), len(headers) - 1)
    return header + body + b"".join(headers)


def test_elf_build_evidence_reads_comment_and_build_id():
    """T15-6 (pure): the compiler ident and build-id come from the image's own sections."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    build_id = bytes(range(20))
    note = struct.pack("<III", 4, len(build_id), 3) + b"GNU\0" + build_id
    image = _elf64([(".text", 1, b"\x90" * 8), (".comment", 1, b"GCC: (Test) 1.0\0"),
                    (".note.gnu.build-id", 7, note)])
    assert probe.elf_build_evidence(image) == {
        "elf_comment": ["GCC: (Test) 1.0"], "gnu_build_id": build_id.hex(), "reason": None}
    assert probe.elf_build_evidence(_elf64([(".text", 1, b"\x90" * 8)])) == {
        "elf_comment": [], "gnu_build_id": None, "reason": None}
    for not_elf64 in (b"", b"not an ELF image", b"\x7fELF" + bytes([1, 1, 1]) + bytes(57)):
        evidence = probe.elf_build_evidence(not_elf64)
        assert (evidence["elf_comment"], evidence["gnu_build_id"]) == (None, None)
        assert "not an ELF64" in evidence["reason"]
    truncated = probe.elf_build_evidence(image[:100])
    assert (truncated["elf_comment"], truncated["gnu_build_id"]) == (None, None)
    assert "unparseable" in truncated["reason"]


def test_pinned_build_record_matches_the_committed_e5_build_log():
    """T15-7 (pure): every pinned build fact is the committed E5 build log's."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    pinned = probe.PINNED_BUILD_RECORD
    assert probe.PINNED_BUILD_SOURCE == E5_BUILD_LOG
    assert pinned["so_sha256"] == PINNED_SO_SHA256
    assert {k: pinned[k] for k in E5_BUILD_FACTS} == E5_BUILD_FACTS  # values unchanged
    with open(os.path.join(PROJECT_ROOT, E5_BUILD_LOG), encoding="utf-8") as f:
        lines = [line.rstrip("\n") for line in f]
    for expected in (f"so_sha256: {pinned['so_sha256']}", f"tag: {pinned['tag']}",
                     f"equix_commit: {pinned['commit']}", f"hashx_commit: {pinned['hashx_commit']}",
                     f"cc: {pinned['compiler']}", f"HASHX_BLOCK_MODE:BOOL={pinned['block_mode']}",
                     f"HASHX_SALT:STRING={pinned['hashx_salt']}"):
        assert expected in lines, expected
    assert [line for line in lines if line.startswith(f"upstream: {pinned['upstream']} ")]
    flags, build_type = pinned["cflags"].removesuffix(")").split(" (CMAKE_BUILD_TYPE=")
    assert f"CMAKE_BUILD_TYPE:STRING={build_type}" in lines
    (definitions,) = [line for line in lines if line.startswith("compile definitions (equix):")]
    assert f"-DHASHX_SIZE={pinned['hashx_size']} " in definitions
    assert f"flags: {flags};" in definitions


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_default_run_keeps_the_record_contract(tmp_path, monkeypatch, capsys):
    """T15-8 (backward compatibility): the pinned library with no new option gives the
    same record key sets, the same build values, a loadable record and the same report
    and stdout keys."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    from src.pow.calibration import _REQUIRED_KEYS
    vdf = _probe_inputs(tmp_path, monkeypatch, fake(so_sha256=PINNED_SO_SHA256),
                        fake(so_sha256=PINNED_SO_SHA256))
    out, cid = tmp_path / "run", "equix-probe-contract"
    assert probe.main(_probe_argv(out, vdf, cid)) == 0
    stdout = json.loads(capsys.readouterr().out)
    assert set(stdout) == {"record", "digest", "r_sol", "E_of_W"}
    assert stdout["record"] == str(out / f"{cid}.json")
    record = json.loads((out / f"{cid}.json").read_text())
    assert set(record) == _REQUIRED_KEYS
    payload = record["backend_payload"]
    assert set(payload) == mapping.PAYLOAD_KEYS
    assert set(payload["library"]) == mapping.LIBRARY_KEYS | mapping.LIBRARY_OPTIONAL_KEYS
    assert set(payload["runtime"]) == mapping.RUNTIME_KEYS
    assert {k: payload["library"][k] for k in E5_BUILD_FACTS} == E5_BUILD_FACTS
    assert payload["library"]["so_sha256"] == PINNED_SO_SHA256
    loaded = load_calibration(str(out / f"{cid}.json"),
                              backend=EquixBackend(native=fake(so_sha256=PINNED_SO_SHA256),
                                                   hashx_mode="compiled", role="server"),
                              allow_non_experimental=True)
    report = json.loads((out / f"{cid}_probe_report.json").read_text())
    assert set(report) == PROBE_REPORT_KEYS
    assert loaded.digest.hex() == report["calibration_digest"] == stdout["digest"]


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_refuses_without_git_provenance(tmp_path, monkeypatch, capsys):
    """D15-6: no invented commit; when git cannot name HEAD the probe refuses (exit 2)
    before the output directory exists."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch, fake(so_sha256=PINNED_SO_SHA256),
                        fake(so_sha256=PINNED_SO_SHA256))
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "not-a-repository"))
    out = tmp_path / "run"
    with pytest.raises(SystemExit) as exc:
        probe.main(_probe_argv(out, vdf, "equix-probe-no-git"))
    assert exc.value.code == 2
    assert "git" in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_measurement_abort_leaves_a_failure_marker(tmp_path, monkeypatch, capsys):
    """A failure after the output directory exists, here a native verify rejecting a
    valid solution, leaves <cid>.json.failed (no attempted record yet) and no record."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch,
                        fake(so_sha256=PINNED_SO_SHA256, verify_script="result:3"))
    out, cid = tmp_path / "run", "equix-probe-abort"
    assert probe.main(_probe_argv(out, vdf, cid)) == 1
    names = {p.name for p in out.iterdir()}
    assert {f"{cid}.json", f"{cid}.json.partial", f"{cid}_probe_report.json"}.isdisjoint(names)
    envelope = json.loads((out / f"{cid}.json.failed").read_text())
    assert (envelope["status"], envelope["stage"]) == ("failed", "measure")
    assert envelope["error"].startswith("ProbeAbort: valid solution rejected")
    assert envelope["attempted_record"] is None
    assert "no record published" in capsys.readouterr().err


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_never_overwrites_a_record_and_withdraws_its_report(tmp_path, monkeypatch):
    """D15-5: the record is published last by hard link and never over an existing name;
    when that fails the run's report is withdrawn and the foreign file stays untouched."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch, fake(so_sha256=PINNED_SO_SHA256),
                        fake(so_sha256=PINNED_SO_SHA256))
    out, cid = tmp_path / "run", "equix-probe-publish-race"
    real_publish = probe._publish

    def racing_publish(partial, final, published):
        if final.name == f"{cid}.json":  # another writer takes the final name first
            final.write_text("foreign\n")
        return real_publish(partial, final, published)

    monkeypatch.setattr(probe, "_publish", racing_publish)
    assert probe.main(_probe_argv(out, vdf, cid)) == 1
    assert (out / f"{cid}.json").read_text() == "foreign\n"  # neither overwritten nor removed
    names = {p.name for p in out.iterdir()}
    assert {f"{cid}.json.partial", f"{cid}_probe_report.json.partial",
            f"{cid}_probe_report.json"}.isdisjoint(names)
    assert {f"{cid}_probe_report.json.failed", f"{cid}.json.failed"} <= names
    envelope = json.loads((out / f"{cid}.json.failed").read_text())
    assert envelope["stage"] == "publish" and envelope["error"].startswith("FileExistsError")
    assert envelope["cleanup_errors"] == []


# --- N-07: an unmeasured rate is null with its reason, never 0 ---------------------------------

ACCEPT_ALL = "result:0"  # a fake verifier that accepts everything, the dummy array D included


def _calibration_grade_argv(out, vdf, cid, *extra):
    """No --skip: every plan-23 step runs (a calibration-grade run), at the smallest sizes."""
    return ["--library", "/opt/test-only/libequix.so", "--mode", "compiled",
            "--calibration-id", cid, "--out-dir", str(out), "--vdf-record", str(vdf),
            "--samples", "2", "--solves-per-sample", "10", "--context-init-count", "1",
            "--verify-samples", "1", "--verify-calls", "5", "--effort-grid", "4",
            "--effort-max-trials", "20", "--challenge-invalid-n", "20",
            "--latency-grid", "1:1", *extra]


def _with_skip(argv, skip):
    argv = list(argv)
    argv[argv.index("--skip") + 1] = skip
    return argv


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_calibration_grade_run_aborts_when_the_dummy_precondition_fails(
        tmp_path, monkeypatch, capsys):
    """N-07: an accept-all verifier accepts the dummy array D, so challenge_invalid_rate
    cannot be measured; a calibration-grade run (no --skip) aborts and publishes no record."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch,
                        *[fake(so_sha256=PINNED_SO_SHA256, verify_script=ACCEPT_ALL)
                          for _ in range(4)])
    out, cid = tmp_path / "run", "equix-probe-n07-abort"
    assert probe.main(_calibration_grade_argv(out, vdf, cid)) == 1
    names = {p.name for p in out.iterdir()}
    assert {f"{cid}.json", f"{cid}.json.partial", f"{cid}_probe_report.json"}.isdisjoint(names)
    envelope = json.loads((out / f"{cid}.json.failed").read_text())
    assert (envelope["status"], envelope["stage"]) == ("failed", "measure")
    assert "challenge_invalid_rate" in envelope["error"] and "EQUIX_OK" in envelope["error"]
    assert "no record published" in capsys.readouterr().err


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_calibration_grade_run_measures_challenge_invalid_rate(tmp_path, monkeypatch):
    """N-07: with an order-valid D (the honest fake fails it on a sum) the rate is measured;
    the record says the run was calibration-grade and lists no unmeasured rate."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch,
                        *[fake(so_sha256=PINNED_SO_SHA256) for _ in range(4)])
    out, cid = tmp_path / "run", "equix-probe-n07-measured"
    assert probe.main(_calibration_grade_argv(out, vdf, cid)) == 0
    record = json.loads((out / f"{cid}.json").read_text())
    assert record["measurement"]["calibration_grade"] is True
    assert record["measurement"]["unmeasured_rates"] == {}
    assert record["backend_payload"]["challenge_invalid_rate"] == "0"  # measured: 0 of 20
    report = json.loads((out / f"{cid}_probe_report.json").read_text())
    assert report["challenge_invalid"]["measured"] is True
    assert (report["challenge_invalid"]["n"], report["challenge_invalid"]["invalid"]) == (20, 0)
    assert report["challenge_invalid"]["precondition_result"] == "EQUIX_PARTIAL_SUM"


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_skipped_challenge_invalid_rate_is_null_with_its_reason(tmp_path, monkeypatch):
    """N-07: --skip invalid records challenge_invalid_rate as null (never 0) and the reason
    in measurement.unmeasured_rates; the pilot record still loads with the test flag."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch, fake(so_sha256=PINNED_SO_SHA256),
                        fake(so_sha256=PINNED_SO_SHA256))
    out, cid = tmp_path / "run", "equix-probe-n07-skip"
    assert probe.main(_probe_argv(out, vdf, cid)) == 0
    record = json.loads((out / f"{cid}.json").read_text())
    assert record["backend_payload"]["challenge_invalid_rate"] is None
    assert record["measurement"]["calibration_grade"] is False
    assert "--skip invalid" in record["measurement"]["unmeasured_rates"]["challenge_invalid_rate"]
    report = json.loads((out / f"{cid}_probe_report.json").read_text())
    assert report["challenge_invalid"]["measured"] is False
    loaded = load_calibration(str(out / f"{cid}.json"),
                              backend=EquixBackend(native=fake(so_sha256=PINNED_SO_SHA256),
                                                   hashx_mode="compiled", role="server"),
                              allow_non_experimental=True)
    assert loaded.backend_payload["challenge_invalid_rate"] is None


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_development_run_records_a_failed_precondition_as_null(tmp_path, monkeypatch):
    """N-07 / plan 23.4: outside a calibration-grade run a failed D precondition is recorded
    as null with the native result, never as a measured 0."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch,
                        fake(so_sha256=PINNED_SO_SHA256, verify_script=ACCEPT_ALL),
                        fake(so_sha256=PINNED_SO_SHA256, verify_script=ACCEPT_ALL))
    out, cid = tmp_path / "run", "equix-probe-n07-precondition"
    argv = _with_skip(_probe_argv(out, vdf, cid), "effort,latency")
    assert probe.main(argv + ["--challenge-invalid-n", "20"]) == 0
    record = json.loads((out / f"{cid}.json").read_text())
    assert record["backend_payload"]["challenge_invalid_rate"] is None
    assert record["measurement"]["calibration_grade"] is False
    reason = record["measurement"]["unmeasured_rates"]["challenge_invalid_rate"]
    assert "precondition" in reason and "EQUIX_OK" in reason
    report = json.loads((out / f"{cid}_probe_report.json").read_text())
    assert report["challenge_invalid"]["measured"] is False
    assert report["challenge_invalid"]["precondition_result"] == "EQUIX_OK"


def test_validate_payload_takes_null_only_for_an_unmeasured_challenge_invalid_rate(
        make_equix_calibration):
    """N-07 / plan 23.4: null marks an unmeasured challenge_invalid_rate; every other
    decimal field still requires a decimal string."""
    good = _valid_payload_dict(make_equix_calibration)
    mapping.validate_payload(dict(good, challenge_invalid_rate=None))
    for key in ("zero_solution_rate", "failure_rate", "solve_ms_median", "verify_us_median",
                "context_init_ms"):
        with pytest.raises(CalibrationError):
            mapping.validate_payload(dict(good, **{key: None}))


def test_loader_refuses_an_unmeasured_rate_in_an_experimental_record(make_equix_calibration):
    """N-07: null is a pilot/test value only. An experimental record, the only kind that
    loads without the test flag, must carry every rate measured, with or without the flag."""
    def unmeasured(record):
        record["backend_payload"]["challenge_invalid_rate"] = None

    loaded = make_equix_calibration(backend(), mutate=unmeasured, name="pilot_null.json")
    assert loaded.backend_payload["challenge_invalid_rate"] is None

    def experimental_unmeasured(record):
        unmeasured(record)
        record["experimental"] = True
        record["raw_samples_path"] = "samples.csv"
        record["raw_samples_sha256"] = "0" * 64

    with pytest.raises(CalibrationError, match=r"experimental.*null.*challenge_invalid_rate"):
        make_equix_calibration(backend(), mutate=experimental_unmeasured, name="exp_null.json")


# --- E8 follow-up item 3 (2026-10-06): the probe measures failure_rate and
# native_thread_count (plan 11.2, 16.1); both were hard-coded constants before.

def _measured_counts(out, cid):
    import csv as _csv
    with open(out / f"{cid}_samples.csv", newline="") as fh:
        rows = [r for r in _csv.DictReader(fh) if r["phase"] == "measured"]
    return (sum(int(r["native_solves"]) for r in rows), sum(int(r["zero_returns"]) for r in rows))


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_measures_failure_rate_as_zero_returns_per_native_solve(tmp_path, monkeypatch):
    """Plan 11.2: failure_rate = native_zero_returns / native_solves of the measured r_sol
    solves. A native error or a worker error aborts the probe, so a written record states
    0 crashes."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch, fake(so_sha256=PINNED_SO_SHA256),
                        fake(so_sha256=PINNED_SO_SHA256))
    out, cid = tmp_path / "run", "equix-probe-failure-rate"
    assert probe.main(_probe_argv(out, vdf, cid)) == 0
    record = json.loads((out / f"{cid}.json").read_text())
    solves, zeros = _measured_counts(out, cid)
    assert zeros > 0  # the fake returns no solution for about a third of the challenges
    assert record["backend_payload"]["failure_rate"] == probe.dec(Fraction(zeros, solves), 6)
    accounting = record["measurement"]["failure_accounting"]
    assert (accounting["native_solves"], accounting["native_zero_returns"],
            accounting["worker_crashes"]) == (solves, zeros, 0)


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
def test_probe_measures_native_thread_count(tmp_path, monkeypatch):
    """Plan 11.2 / 16.1: native_thread_count is measured two ways.
    - In process: /proc/self/status Threads: right after native calls.
    - In a child: its /proc/<pid>/task is listed while it loops native solves.
    The plain fake starts no thread, so both methods give 1."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch, fake(so_sha256=PINNED_SO_SHA256),
                        fake(so_sha256=PINNED_SO_SHA256))
    out, cid = tmp_path / "run", "equix-probe-threads"
    assert probe.main(_probe_argv(out, vdf, cid)) == 0
    record = json.loads((out / f"{cid}.json").read_text())
    threads = record["measurement"]["native_threads"]
    assert record["backend_payload"]["native_thread_count"] == threads["native_thread_count"] == 1
    assert threads["in_process"]["calls"] > 0 and threads["in_process"]["count"] == 1
    child = threads["child_loop"]
    assert child["native_solves"] > 0 and child["polls"] > 0 and child["count"] == 1


@pytest.mark.skipif(not LINUX, reason="the probe reads /proc")
@pytest.mark.parametrize("script, in_process_sees_it",
                         [("thread-during-call:5", False), ("thread-lingering:300", True)])
def test_probe_counts_a_thread_the_native_solve_starts(tmp_path, monkeypatch, script,
                                                       in_process_sees_it):
    """A second thread started by the native solve is counted.
    - A thread alive only inside the call is seen by the child-loop sampler (16.1, second
      method).
    - A thread that outlives the call is seen in process too (first method)."""
    from experiments.scripts.pow_equix import pow_equix_probe as probe
    vdf = _probe_inputs(tmp_path, monkeypatch,
                        fake(so_sha256=PINNED_SO_SHA256, solve_script=script),
                        fake(so_sha256=PINNED_SO_SHA256))
    out, cid = tmp_path / "run", "equix-probe-native-thread"
    assert probe.main(_probe_argv(out, vdf, cid)) == 0
    record = json.loads((out / f"{cid}.json").read_text())
    threads = record["measurement"]["native_threads"]
    assert threads["child_loop"]["count"] >= 2
    assert (threads["in_process"]["count"] >= 2) is in_process_sees_it
    assert record["backend_payload"]["native_thread_count"] == max(
        threads["in_process"]["count"], threads["child_loop"]["count"])


# --- time to the first solution (F-04) -----------------------------------------------------
#
# backend_metrics["time_to_first_solution_s"]: from the solve's start to the first solution
# found by any worker (stamped by the winning worker itself). Stage 7 (F-03, owner
# 2026-11-07): the returned solution is the first to arrive (D-M2's smallest nonce dropped); a
# persistent pool returns it at once and drains the other workers in the background, so its
# solve_wall_s holds no drain; a per-challenge solve still reaps its workers first.
# Lower bounds come from the fake's scripted sleeps; comparisons with solve_wall_s are
# orderings of one monotonic clock.

TTF = "time_to_first_solution_s"


@needs_fork
def test_time_to_first_solution_excludes_the_post_winner_drain_k4():
    scripts = ("sleep-then-one:200",) + ("sleep-then-one:1000",) * 3
    b = started(workers="4", fake_config={"solve_scripts_by_worker": scripts})
    r = b.solve(CTX, EquixWork(1, 1), workers=4, deadline_monotonic=time.monotonic() + 10)
    m = r.backend_metrics
    assert r.outcome == "solved" and m["winner_worker"] == 0
    assert decode_solution_bytes(r.solution_payload).nonce == nonce_to_bytes(0)
    assert m["workers_terminated"] == 0
    ttf = m[TTF]
    assert type(ttf) is float and 0.2 <= ttf <= r.solve_wall_s
    # stage 7: returned at the first solution; the three others drain in the background
    assert r.solve_wall_s < 1.0 and r.solve_wall_s - ttf < 0.25
    assert m["workers_pending_at_return"] == 3 and m["result_collection_wait_s"] == 0
    drain = b.wait_drained()
    assert drain["workers_pending"] == 3 and drain["workers_missing"] == []
    assert drain["drain_s"] > 0.3
    b.close()
    assert no_children()


@needs_fork
@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_time_to_first_solution_follows_the_first_found_solution_not_the_returned_winner(
        lifecycle):
    # worker 1 (nonce 1) finds first, at 0.2 s; worker 0 (nonce 0) at 1.0 s. Stage 7 (D-M2's
    # smallest nonce dropped): worker 1's solution, the first to arrive, is returned
    b = started(workers="2", solver_lifecycle=lifecycle,
                fake_config={"solve_scripts_by_worker": ("sleep-then-one:1000",
                                                         "sleep-then-one:200")})
    r = b.solve(CTX, EquixWork(1, 1), workers=2, deadline_monotonic=time.monotonic() + 10)
    m = r.backend_metrics
    assert r.outcome == "solved" and m["winner_worker"] == 1
    assert decode_solution_bytes(r.solution_payload).nonce == nonce_to_bytes(1)
    ttf = m[TTF]
    assert ttf is not None and 0.2 <= ttf <= r.solve_wall_s
    if lifecycle == "persistent":
        assert r.solve_wall_s < 1.0 and m["workers_pending_at_return"] == 1
    else:
        assert r.solve_wall_s >= 1.0 and r.solve_wall_s - ttf > 0.3
    b.close()
    assert no_children()


@needs_fork
def test_time_to_first_solution_with_one_worker_is_the_solve_wall_less_overhead():
    b = started(workers="1", fake_config={"solve_script": "sleep-then-one:300"})
    r = b.solve(CTX, EquixWork(1, 1), workers=1, deadline_monotonic=time.monotonic() + 10)
    ttf = r.backend_metrics[TTF]
    assert r.outcome == "solved"
    assert 0.3 <= ttf <= r.solve_wall_s and r.solve_wall_s - ttf < 0.25
    b.close()


@needs_fork
@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_time_to_first_solution_is_none_without_a_solution(lifecycle):
    class TimedCancel:
        def __init__(self, at):
            self.at = at

        def is_set(self):
            return time.monotonic() >= self.at

    b = started(workers="1", solver_lifecycle=lifecycle,
                fake_config={"solve_script": "sleep-per-call:50"})
    late = b.solve(CTX, EquixWork(HUGE_EFFORT, HUGE_EFFORT), workers=1,
                   deadline_monotonic=time.monotonic() + 0.3)
    stopped = b.solve(CTX, EquixWork(HUGE_EFFORT, HUGE_EFFORT), workers=1,
                      deadline_monotonic=None, cancel=TimedCancel(time.monotonic() + 0.2))
    b.close()
    b = started(workers="2", nonce_start="ff" * 16, solver_lifecycle=lifecycle,
                fake_config={"solve_script": "zero-forever"})
    empty = b.solve(CTX, EquixWork(1, 1), workers=2, deadline_monotonic=time.monotonic() + 5)
    b.close()
    assert (late.outcome, stopped.outcome, empty.outcome) == ("deadline", "cancelled",
                                                              "exhausted")
    for r in (late, stopped, empty):
        assert TTF in r.backend_metrics and r.backend_metrics[TTF] is None


def test_first_solution_is_the_earliest_winning_workers_own_stamp():
    fail = ("result", 1, 0, _job_result(exception="NativeCallError"), {})
    win = ("result", 1, 1, _job_result(winner=_valid_winner(1), examined=1, winner_at=12.5), {})
    _, collected = _collect([fail, win], 2)
    assert collected["first_solution_at"] == 12.5
    # stage 7: the first winner to arrive ends the collection; a later message (even with an
    # earlier stamp) is drained, so the stamp is the returned winner's
    late = ("result", 1, 0, _job_result(winner=_valid_winner(0), examined=1, winner_at=13.0), {})
    early = ("result", 1, 1, _job_result(winner=_valid_winner(1), examined=1, winner_at=12.0),
             {})
    _, collected = _collect([late, early], 2)
    assert collected["first_solution_at"] == 13.0
    _, collected = _collect([fail, ("result", 1, 1, _job_result(exception="RuntimeError"),
                                    {})], 2)
    assert collected["first_solution_at"] is None


@needs_fork
@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_every_solved_result_has_a_time_to_first_solution_within_its_wall(lifecycle):
    b = started(workers="2", solver_lifecycle=lifecycle)
    results = [b.solve(CTX, EquixWork(1, 1), workers=2, deadline_monotonic=time.monotonic() + 10)
               for _ in range(4)]
    b.close()
    for r in results:
        assert r.outcome == "solved"
        ttf = r.backend_metrics[TTF]
        assert type(ttf) is float and 0 < ttf <= r.solve_wall_s


@needs_fork
def test_a_single_per_challenge_worker_always_reports_its_time_to_first_solution():
    b = started(workers="1", solver_lifecycle="per-challenge")
    results = [b.solve(CTX, EquixWork(1, 1), workers=1, deadline_monotonic=time.monotonic() + 10)
               for _ in range(4)]
    b.close()
    for r in results:
        assert r.outcome == "solved"
        assert r.backend_metrics[TTF] is not None and 0 < r.backend_metrics[TTF] <= r.solve_wall_s


def test_time_to_first_solution_is_measured_from_the_solve_start():
    win = ("result", 1, 0, _job_result(winner=_valid_winner(0), examined=1), {})
    b = backend(workers="1")
    b._pool = _stand_in_pool([win], 1)
    job = ("job", 1, challenge_prefix(CTX.handle, CTX.challenge_id, 1), 1, 0, 1, None)
    collected = b._dispatch_persistent(job, 1, None, None)
    # wall_start = t_end - wall = 10.0; the values are exact binary fractions
    pinned = b._assemble_result(EquixWork(1, 1), job, 1, dict(collected, first_solution_at=10.25),
                                0.5, 10.5, None)
    assert pinned.backend_metrics[TTF] == 0.25
    none = b._assemble_result(EquixWork(1, 1), job, 1, dict(collected, first_solution_at=None),
                              0.5, 10.5, None)
    assert TTF in none.backend_metrics and none.backend_metrics[TTF] is None
