"""Phase 1 guard cases: scanners, AST import guards, param hash, collection smoke.

(Phase 4 appends the output-root-guard and import-isolation cases.)
"""

import ast
import hashlib
import importlib
import os
import pathlib

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SRC_POW = os.path.join(PROJECT_ROOT, "src", "pow")
TESTS_POW = os.path.join(PROJECT_ROOT, "tests", "pow")

# Built from fragments so the contiguous legacy shim path never appears as a
# literal in a scanned file (F-04).
LEGACY_SHIM_PATH = ".".join(("src", "vdf_selector", "vdf_" + "selector"))


def _text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _py_files(root):
    for dirpath, _dirs, files in os.walk(root):
        if "__pycache__" in dirpath:
            continue
        for fn in files:
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


# --- (17a) replay of the existing substring scanners on src/pow and tests/pow

def test_no_math_exp_or_log_in_src_pow():
    offenders = [p for p in _py_files(SRC_POW)
                 if "math.exp" in _text(p) or "math.log" in _text(p)]
    assert offenders == []


def test_no_logistic_literal_in_src_pow():
    offenders = [p for p in _py_files(SRC_POW)
                 if '"logistic"' in _text(p).replace("'", '"')]
    assert offenders == []


def test_no_default_initial_base_t_assignment_in_src_pow():
    import re
    pattern = re.compile(r"^\s*DEFAULT_INITIAL_BASE_T\s*=\s*\d", re.M)
    offenders = [p for p in _py_files(SRC_POW) if pattern.search(_text(p))]
    assert offenders == []


def test_no_legacy_shim_path_in_src_pow_and_tests_pow():
    offenders = []
    for root in (SRC_POW, TESTS_POW):
        for p in _py_files(root):
            if LEGACY_SHIM_PATH in _text(p):
                offenders.append(p)
    assert offenders == []


# --- (17b) AST-based guards for the new PoW rules -----------------------------

_FORBIDDEN_IMPORT_MODULES = {
    "src.dos.vdf_client",
    "src.vdf.wesolowski_library",
    LEGACY_SHIM_PATH,
    "src.vdf_selector.stateful_vdf_selector",
    "src.vdf_selector.stateless_vdf_selector",
}
_FORBIDDEN_IMPORT_NAMES = {
    "StatefulVDFSelector", "PendingChallengeStore",
    "evaluate_vdf", "generate_wesolowski_proof", "verify_wesolowski_proof",
}


def _imports_of(path):
    tree = ast.parse(_text(path))
    modules, names = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                modules.add(a.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                modules.add(node.module)
            for a in node.names:
                names.add(a.name)
    return modules, names


def test_no_forbidden_imports_in_src_pow():
    offenders = []
    for p in _py_files(SRC_POW):
        modules, names = _imports_of(p)
        if modules & _FORBIDDEN_IMPORT_MODULES:
            offenders.append((p, modules & _FORBIDDEN_IMPORT_MODULES))
        if names & _FORBIDDEN_IMPORT_NAMES:
            offenders.append((p, names & _FORBIDDEN_IMPORT_NAMES))
    assert offenders == [], offenders


def test_hashcash_backend_never_imports_math():
    path = os.path.join(SRC_POW, "backends", "hashcash", "backend.py")
    modules, names = _imports_of(path)
    assert "math" not in modules
    assert "math" not in names


def test_no_math_call_nodes_in_src_pow():
    offenders = []
    for p in _py_files(SRC_POW):
        tree = ast.parse(_text(p))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                if node.value.id == "math" and node.attr in ("exp", "log"):
                    offenders.append((p, node.lineno))
    assert offenders == []


# --- (16) parameter-file hash -------------------------------------------------

_FROZEN_PARAMS_SHA256 = "96666d5cd0a23e9d5a84d8342c70737d215968680a0d1c0e4c16c2063d3694e7"


def test_vdf_params_hash_frozen():
    path = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
    with open(path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    assert digest == _FROZEN_PARAMS_SHA256


# --- (18) collection smoke ----------------------------------------------------

def test_src_pow_imports_from_repository_checkout():
    mod = importlib.import_module("src.pow")
    resolved = pathlib.Path(mod.__file__).resolve()
    assert str(resolved).startswith(os.path.abspath(PROJECT_ROOT))


# ============================================================================
# Phase 4: output-root guard, import isolation.
# ============================================================================

import subprocess
import sys

import pytest

from src.pow.server import (
    FROZEN_OUTPUT_ROOTS,
    OutputRootRefused,
    check_output_path,
    refused_output_roots,
)


def test_output_root_allows_active_backend_roots():
    for rel in ("experiments/results/pow-hashcash/x", "docs/POW/hashcash/x"):
        check_output_path(os.path.join(PROJECT_ROOT, rel), "hashcash-sha256")
    for rel in ("experiments/results/pow-equix/x", "docs/POW/equix/x"):
        check_output_path(os.path.join(PROJECT_ROOT, rel), "equix-hashx")


def test_output_root_refuses_frozen_roots():
    for rel in FROZEN_OUTPUT_ROOTS:
        with pytest.raises(OutputRootRefused):
            check_output_path(os.path.join(PROJECT_ROOT, rel, "out.csv"), "hashcash-sha256")
        # nested path under a frozen root
        with pytest.raises(OutputRootRefused):
            check_output_path(os.path.join(PROJECT_ROOT, rel, "raw", "x.jsonl"), "hashcash-sha256")


def test_output_root_refuses_other_pow_slug_after_registration():
    # simulate an equix entry in the slug table (rule 2)
    slugs = {"hashcash-sha256": "pow-hashcash", "equix-sha": "pow-equix"}
    docs_roots = {"hashcash-sha256": "docs/POW/hashcash", "equix-sha": "docs/POW/equix"}
    with pytest.raises(OutputRootRefused):
        check_output_path(os.path.join(PROJECT_ROOT, "docs", "POW", "equix", "x"),
                          "hashcash-sha256", output_root_slugs=slugs, docs_roots=docs_roots)
    with pytest.raises(OutputRootRefused):
        check_output_path(os.path.join(PROJECT_ROOT, "experiments", "results", "pow-equix", "x"),
                          "hashcash-sha256", output_root_slugs=slugs)


def test_output_root_refuses_unregistered_pow_dir(tmp_path, monkeypatch):
    # rule 3: an existing pow-* results dir that is not the active slug, and an
    # existing docs/POW/ subdirectory that is not the active docs root, are refused
    import src.pow.server as srv
    fake_repo = tmp_path
    for rel in ("experiments/results/pow-other", "experiments/results/pow-hashcash",
                "docs/POW/other", "docs/POW/hashcash"):
        (fake_repo / rel).mkdir(parents=True)
    monkeypatch.setattr(srv, "_REPO_ROOT", fake_repo)
    for rel in ("experiments/results/pow-other/x", "docs/POW/other/x"):
        with pytest.raises(OutputRootRefused):
            srv.check_output_path(str(fake_repo / rel), "hashcash-sha256")
    # active roots allowed
    srv.check_output_path(str(fake_repo / "docs" / "POW" / "hashcash" / "x"), "hashcash-sha256")
    srv.check_output_path(str(fake_repo / "experiments" / "results" / "pow-hashcash" / "x"),
                          "hashcash-sha256")


def test_output_root_unknown_active_name_refused():
    with pytest.raises(OutputRootRefused):
        check_output_path(os.path.join(PROJECT_ROOT, "docs", "POW", "hashcash", "x"), "hashcash")
    with pytest.raises(OutputRootRefused):
        check_output_path(os.path.join(PROJECT_ROOT, "docs", "anything", "x"), "nope")


def test_output_root_empty_and_nul_refused():
    with pytest.raises(OutputRootRefused):
        check_output_path("", "hashcash-sha256")
    with pytest.raises(OutputRootRefused):
        check_output_path("a\x00b", "hashcash-sha256")


def test_output_root_outside_parents_allowed(tmp_path):
    # paths outside docs/ and experiments/results/ are subject only to rules 1-3
    p = check_output_path(str(tmp_path / "out.csv"), "hashcash-sha256")
    assert str(p).endswith("out.csv")


def test_output_root_symlink_into_frozen_refused(tmp_path):
    frozen = PROJECT_ROOT + "/docs/asr-fpr"
    link = tmp_path / "sneaky"
    try:
        link.symlink_to(frozen)
    except (OSError, NotImplementedError):
        pytest.skip("platform cannot create symlinks")
    with pytest.raises(OutputRootRefused):
        check_output_path(str(link / "x.csv"), "hashcash-sha256")


# --- import isolation (fresh subprocess) -------------------------------------

def _loaded_bad_modules(import_stmt, extra=""):
    code = (
        "import sys\n"
        f"sys.path.insert(0, {PROJECT_ROOT!r})\n"
        f"{import_stmt}\n"
        f"{extra}\n"
        "import json\n"
        "bad=[m for m in sys.modules if 'wesolowski' in m or 'vdf_client' in m]\n"
        "print(json.dumps(bad))\n"
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       cwd=os.path.join(PROJECT_ROOT, "tests", "pow"))
    assert r.returncode == 0, r.stderr
    import json
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_import_isolation_client():
    assert _loaded_bad_modules("import src.pow.client") == []


def test_import_isolation_selector_token_framing_calibration_backends():
    for mod in ("src.pow.selector", "src.pow.token", "src.pow.framing",
                "src.pow.calibration", "src.pow.backends"):
        assert _loaded_bad_modules(f"import {mod}") == [], mod


def test_import_isolation_registry_get_backend():
    code = (
        "import sys\n"
        f"sys.path.insert(0, {PROJECT_ROOT!r})\n"
        "import importlib.util\n"
        "from src.pow.backends import get_backend, UnsupportedBackendError\n"
        "get_backend('hashcash')\n"
        "import json\n"
        "equix_absent = 'src.pow.backends.equix' not in sys.modules\n"
        "print(json.dumps({'equix_absent': equix_absent}))\n"
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    import json
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["equix_absent"] is True


def test_import_isolation_equix_unsupported_no_module():
    code = (
        "import sys\n"
        f"sys.path.insert(0, {PROJECT_ROOT!r})\n"
        "import importlib.util\n"
        "from src.pow.backends import get_backend, UnsupportedBackendError\n"
        "spec = importlib.util.find_spec('src.pow.backends.equix')\n"
        "kind = None\n"
        "try:\n"
        "    get_backend('equix', hashx_mode='interpreted',\n"
        "                library_path='/nonexistent-equix-guard/lib/libequix.so')\n"
        "except UnsupportedBackendError as exc:\n"
        "    kind = type(exc).__name__\n"
        "import json\n"
        "print(json.dumps({'spec_none': spec is None, 'kind': kind, "
        "'absent': 'src.pow.backends.equix' not in sys.modules, "
        "'backends': sorted(m for m in sys.modules if m.startswith('src.pow.backends'))}))\n"
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    import json
    out = json.loads(r.stdout.strip().splitlines()[-1])
    if out["spec_none"]:
        assert out["kind"] == "UnsupportedBackendError" and out["absent"]
    else:
        # package present, native library unavailable: the approved subclass, and only the
        # Equi-X modules under src.pow.backends are loaded (Hashcash absent; plan 21.2)
        assert out["kind"] == "NativeLibraryUnavailableError"
        assert out["backends"] == [
            "src.pow.backends", "src.pow.backends.base", "src.pow.backends.equix",
            "src.pow.backends.equix.backend", "src.pow.backends.equix.errors",
            "src.pow.backends.equix.mapping", "src.pow.backends.equix.native"]


# --- sibling-prefix roots: component comparison, never string prefix (F-02) ---

def _fake_repo(tmp_path, monkeypatch):
    import src.pow.server as srv
    repo = tmp_path / "repo"
    for rel in ("docs/POW/hashcash", "docs/POW/hashcashX", "docs/POW/hash", "docs/POW/equix",
                "docs/pow-hashcash", "docs/pow-equix", "docs/asr-fpr", "docs/asr-fprX",
                "experiments/results/pow-hashcash", "experiments/results/pow-equix",
                "experiments/results/exp2-asr-fpr", "experiments/results/exp2-asr-fpr-copy"):
        (repo / rel).mkdir(parents=True)
    (repo / "docs" / "POW" / "README.md").write_text("prose\n")
    monkeypatch.setattr(srv, "_REPO_ROOT", repo)
    return srv, repo


def test_output_root_sibling_prefix_component_comparison(tmp_path, monkeypatch):
    srv, repo = _fake_repo(tmp_path, monkeypatch)
    ok = srv.check_output_path(str(repo / "docs" / "POW" / "hashcash" / "run" / "x.csv"),
                               "hashcash-sha256")
    assert ok == (repo / "docs" / "POW" / "hashcash" / "run" / "x.csv").resolve()
    # active root allowed even though a refused sibling ("docs/POW/hash") is a
    # textual prefix of it
    srv.check_output_path(str(repo / "docs" / "POW" / "hashcash" / "x"), "hashcash-sha256")
    srv.check_output_path(str(repo / "experiments" / "results" / "pow-hashcash" / "x"), "hashcash-sha256")
    for rel in ("docs/POW/hashcashX/x",         # textual extension of the active root
                "docs/POW/hash/x",              # textual prefix of the active root
                "docs/asr-fprX/x",              # textual extension of a frozen root
                "docs/asr-fpr/x",               # frozen root
                "docs/POW/README.md",           # the PoW prose, outside every backend root
                "docs/POW/x",                   # docs/POW/ itself is not a backend root
                "experiments/results/exp2-asr-fpr-copy/x",
                "docs/POW/hashcash/../../asr-fpr/x",   # normalised into a frozen root
                "docs/nonexistent/deeper/x"):   # nonexistent components: not the active root
        with pytest.raises(OutputRootRefused):
            srv.check_output_path(str(repo / rel), "hashcash-sha256")
    # non-existent components inside the active root are allowed
    srv.check_output_path(str(repo / "docs" / "POW" / "hashcash" / "no" / "such" / "dir" / "x"),
                          "hashcash-sha256")


# --- output-root guard under the docs/POW/ layout (Q1 reversed 2026-10-01) ------

_BACKENDS = ("hashcash-sha256", "equix-hashx")
_OWN_ROOTS = {"hashcash-sha256": ("docs/POW/hashcash", "experiments/results/pow-hashcash"),
              "equix-hashx": ("docs/POW/equix", "experiments/results/pow-equix")}


def test_artifact_roots_are_defined_once():
    from src.pow import backends
    assert backends.BACKEND_DOCS_ROOTS == {"hashcash-sha256": "docs/POW/hashcash",
                                           "equix-hashx": "docs/POW/equix"}
    assert backends.BACKEND_RESULTS_ROOTS == {
        "hashcash-sha256": "experiments/results/pow-hashcash",
        "equix-hashx": "experiments/results/pow-equix"}
    assert backends.LEGACY_DOCS_ROOTS == {"docs/pow-hashcash": "docs/POW/hashcash",
                                          "docs/pow-equix": "docs/POW/equix"}
    assert set(backends.BACKEND_DOCS_ROOTS) == set(backends.BACKEND_OUTPUT_ROOT_SLUGS)
    assert backends.BACKEND_CALIBRATION_DIRS == {
        "hashcash-sha256": "docs/POW/hashcash/calibration-2026-10",
        "equix-hashx": "docs/POW/equix/calibration-2026-10"}
    assert backends.BACKEND_PILOT_DIRS == {
        "hashcash-sha256": "docs/POW/hashcash/pilot-2026-10",
        "equix-hashx": "docs/POW/equix/pilot-2026-10"}
    assert backends.HASHCASH_FROZEN_MD == "docs/POW/hashcash/calibration-2026-10/FROZEN.md"
    assert set(backends.ARCHIVED_ARTIFACT_DIRS) == set(_ARCHIVED)
    assert not set(backends.NEW_RUN_DIRS) & set(backends.ARCHIVED_ARTIFACT_DIRS)


@pytest.mark.parametrize("backend", _BACKENDS)
def test_output_root_own_root_allowed(tmp_path, monkeypatch, backend):
    srv, repo = _fake_repo(tmp_path, monkeypatch)
    for rel in _OWN_ROOTS[backend]:
        for leaf in ("x.csv", "calibration-2026-10/run-1/x.json", "pilot-2026-10/x.json"):
            assert srv.check_output_path(str(repo / rel / leaf), backend) == \
                (repo / rel / leaf).resolve()


@pytest.mark.parametrize("backend", _BACKENDS)
def test_output_root_other_backend_root_refused(tmp_path, monkeypatch, backend):
    srv, repo = _fake_repo(tmp_path, monkeypatch)
    (other,) = [b for b in _BACKENDS if b != backend]
    for rel in _OWN_ROOTS[other]:
        for leaf in ("x.csv", "calibration-2026-10/run-1/x.json"):
            with pytest.raises(OutputRootRefused, match="refused root"):
                srv.check_output_path(str(repo / rel / leaf), backend)


@pytest.mark.parametrize("backend", _BACKENDS)
@pytest.mark.parametrize("legacy", ("docs/pow-hashcash", "docs/pow-equix"))
def test_output_root_legacy_docs_roots_refused(tmp_path, monkeypatch, backend, legacy):
    # refused whether or not the legacy directory exists, for every backend
    # (including the one it used to belong to)
    srv, repo = _fake_repo(tmp_path, monkeypatch)
    for leaf in ("x.csv", "calibration/x.json"):
        with pytest.raises(OutputRootRefused, match="refused root"):
            srv.check_output_path(str(repo / legacy / leaf), backend)
    (repo / legacy).rmdir()
    with pytest.raises(OutputRootRefused, match="refused root"):
        srv.check_output_path(str(repo / legacy / "x.csv"), backend)


_ARCHIVED = [f"docs/POW/{b}/{sub}" for b in ("hashcash", "equix")
             for sub in ("calibration", "memory", "pilot", "readiness")]


@pytest.mark.parametrize("backend", _BACKENDS)
@pytest.mark.parametrize("archived", _ARCHIVED)
def test_output_root_archived_subfolders_refused(tmp_path, monkeypatch, backend, archived):
    # the pre-migration records are refused for every backend -- also inside the
    # backend's own docs root, and whether or not the folder exists
    srv, repo = _fake_repo(tmp_path, monkeypatch)
    for leaf in ("x.json", "FROZEN.md", "local-development/run/manifest.json"):
        with pytest.raises(OutputRootRefused, match="refused root"):
            srv.check_output_path(str(repo / archived / leaf), backend)
    (repo / archived).mkdir(parents=True, exist_ok=True)
    with pytest.raises(OutputRootRefused, match="refused root"):
        srv.check_output_path(str(repo / archived / "x.json"), backend)
    with pytest.raises(OutputRootRefused, match="refused root"):  # the folder itself
        srv.check_output_path(str(repo / archived), backend)


@pytest.mark.parametrize("backend", _BACKENDS)
def test_output_root_archived_subfolders_refused_by_traversal_and_symlink(tmp_path, monkeypatch,
                                                                           backend):
    srv, repo = _fake_repo(tmp_path, monkeypatch)
    own_docs = _OWN_ROOTS[backend][0]
    (repo / own_docs / "calibration").mkdir()
    for rel in (f"{own_docs}/calibration-2026-10/../calibration/x.json",
                f"{own_docs}/pilot-2026-10/../pilot/x.json",
                f"{own_docs}/calibration-2026-10/../../hashcash/readiness/x.md",
                f"{own_docs}/calibration-2026-10/../../equix/memory/x.csv"):
        with pytest.raises(OutputRootRefused):
            srv.check_output_path(str(repo / rel), backend)
    (repo / own_docs / "calibration-2026-10").mkdir()
    try:
        (repo / own_docs / "calibration-2026-10" / "old").symlink_to(repo / own_docs / "calibration")
    except (OSError, NotImplementedError):
        pytest.skip("platform cannot create symlinks")
    with pytest.raises(OutputRootRefused):
        srv.check_output_path(str(repo / own_docs / "calibration-2026-10" / "old" / "x.json"),
                              backend)


def test_output_root_archived_subfolders_refused_in_the_real_repository():
    for backend in _BACKENDS:
        for archived in _ARCHIVED:
            with pytest.raises(OutputRootRefused):
                check_output_path(os.path.join(PROJECT_ROOT, archived, "x.json"), backend)


def test_archive_write_check_for_tools_without_the_server_guard(tmp_path):
    from src.pow.backends import ArchiveWriteRefused, refuse_archive_write
    repo = tmp_path / "repo"
    for rel in _ARCHIVED + ["docs/pow-hashcash", "docs/pow-equix"]:
        for path in (repo / rel / "x.json", repo / rel):
            with pytest.raises(ArchiveWriteRefused):
                refuse_archive_write(path, repo_root=repo)
    with pytest.raises(ArchiveWriteRefused):
        refuse_archive_write(repo / "docs/POW/equix/calibration-2026-10/../calibration/x",
                             repo_root=repo)
    for rel in ("docs/POW/hashcash/calibration-2026-10/x.json", "docs/POW/equix/pilot-2026-10/x",
                "docs/POW/hashcash/calibrationX/x", "experiments/results/pow-equix/x"):
        refuse_archive_write(repo / rel, repo_root=repo)  # not archived: no refusal
    refuse_archive_write(tmp_path / "elsewhere" / "x.json", repo_root=repo)
    # the real repository, default root
    with pytest.raises(ArchiveWriteRefused):
        refuse_archive_write(os.path.join(PROJECT_ROOT, "docs/POW/hashcash/calibration/FROZEN.md"))


_EQUIX_TOOL_ARGV = {
    "experiments.scripts.pow_equix.pow_equix_probe": [
        "--mode", "compiled", "--calibration-id", "equix-localdev-20261005-1",
        "--vdf-record", "unused.json", "--out-dir", "{out}"],
    "experiments.scripts.pow_equix.calibrate_pow_vs_vdf": ["--out-dir", "{out}"],
    "experiments.scripts.pow_equix.pow_equix_lifecycle_probe": [
        "all", "--mode", "compiled", "--out-dir", "{out}", "--stamp", "20261005"],
}


@pytest.mark.parametrize("module", sorted(_EQUIX_TOOL_ARGV))
@pytest.mark.parametrize("out", ("docs/POW/equix/calibration/new", "docs/POW/equix/memory/new",
                                 "docs/pow-equix/calibration/new"))
def test_equix_tools_refuse_archived_output_before_any_work(module, out, capsys):
    mod = importlib.import_module(module)
    target = os.path.join(PROJECT_ROOT, out)
    argv = [a.replace("{out}", target) for a in _EQUIX_TOOL_ARGV[module]]
    with pytest.raises(SystemExit) as exc:
        mod.main(argv)
    assert exc.value.code == 2
    assert "archived folder" in capsys.readouterr().err
    assert not os.path.exists(target)


def test_output_root_legacy_docs_roots_refused_in_the_real_repository():
    for backend in _BACKENDS:
        for legacy in ("docs/pow-hashcash", "docs/pow-equix"):
            with pytest.raises(OutputRootRefused):
                check_output_path(os.path.join(PROJECT_ROOT, legacy, "x.csv"), backend)


@pytest.mark.parametrize("backend", _BACKENDS)
def test_output_root_path_traversal_refused(tmp_path, monkeypatch, backend):
    srv, repo = _fake_repo(tmp_path, monkeypatch)
    own_docs, own_results = _OWN_ROOTS[backend]
    (other,) = [b for b in _BACKENDS if b != backend]
    other_docs, other_results = _OWN_ROOTS[other]
    other_docs_leaf = other_docs.rsplit("/", 1)[1]
    other_slug = other_results.rsplit("/", 1)[1]
    for rel in (f"{own_docs}/../{other_docs_leaf}/x.csv",        # into the other backend
                f"{own_docs}/../../pow-hashcash/x.csv",         # into a legacy root
                f"{own_docs}/../../pow-equix/x.csv",
                f"{own_docs}/../README.md",                     # into the PoW prose
                f"{own_docs}/../../asr-fpr/x.csv",              # into a frozen root
                f"{own_docs}/sub/../../{other_docs_leaf}/x.csv",
                f"{own_results}/../{other_slug}/x.csv",
                f"{own_results}/../exp2-asr-fpr/x.csv"):
        with pytest.raises(OutputRootRefused):
            srv.check_output_path(str(repo / rel), backend)
        # the relative spelling is refused the same way
        monkeypatch.chdir(repo)
        with pytest.raises(OutputRootRefused):
            srv.check_output_path(rel, backend)
    # traversal that stays inside the own root is allowed
    assert srv.check_output_path(str(repo / own_docs / "a" / ".." / "b.csv"), backend) == \
        (repo / own_docs / "b.csv").resolve()


def test_output_root_relative_and_absolute_forms_agree(tmp_path, monkeypatch):
    srv, repo = _fake_repo(tmp_path, monkeypatch)
    monkeypatch.chdir(repo)
    rel_ok = srv.check_output_path("docs/POW/hashcash/x", "hashcash-sha256")
    abs_ok = srv.check_output_path(str(repo / "docs" / "POW" / "hashcash" / "x"), "hashcash-sha256")
    assert rel_ok == abs_ok
    with pytest.raises(OutputRootRefused):
        srv.check_output_path("docs/POW/hashcashX/x", "hashcash-sha256")
    with pytest.raises(OutputRootRefused):
        srv.check_output_path("docs/pow-hashcash/x", "hashcash-sha256")
    with pytest.raises(OutputRootRefused):
        srv.check_output_path("./docs/asr-fpr/x", "hashcash-sha256")


def test_output_root_symlinks_both_directions(tmp_path, monkeypatch):
    srv, repo = _fake_repo(tmp_path, monkeypatch)
    try:
        (tmp_path / "into_frozen").symlink_to(repo / "docs" / "asr-fpr")
        (repo / "docs" / "POW" / "hashcash" / "escape").symlink_to(repo / "docs" / "asr-fpr")
        (repo / "docs" / "POW" / "hashcash" / "to_equix").symlink_to(repo / "docs" / "POW" / "equix")
        (tmp_path / "into_active").symlink_to(repo / "docs" / "POW" / "hashcash")
    except (OSError, NotImplementedError):
        pytest.skip("platform cannot create symlinks")
    with pytest.raises(OutputRootRefused):
        srv.check_output_path(str(tmp_path / "into_frozen" / "x.csv"), "hashcash-sha256")
    with pytest.raises(OutputRootRefused):
        srv.check_output_path(str(repo / "docs" / "POW" / "hashcash" / "escape" / "x.csv"),
                              "hashcash-sha256")
    with pytest.raises(OutputRootRefused):
        srv.check_output_path(str(repo / "docs" / "POW" / "hashcash" / "to_equix" / "x.csv"),
                              "hashcash-sha256")
    # a symlink from outside into the active root resolves into the active root: allowed
    srv.check_output_path(str(tmp_path / "into_active" / "x.csv"), "hashcash-sha256")


def test_output_root_refusal_is_deterministic(tmp_path, monkeypatch):
    srv, repo = _fake_repo(tmp_path, monkeypatch)
    # docs/POW/equix is refused by rule 2 (injected table) AND rule 3 (unregistered
    # docs/POW/ dir): two overlapping refused roots; the error text must be identical
    slugs = {"hashcash-sha256": "pow-hashcash", "equix-x": "pow-equix"}
    docs_roots = {"hashcash-sha256": "docs/POW/hashcash", "equix-x": "docs/POW/equix"}
    msgs = set()
    for _ in range(20):
        with pytest.raises(OutputRootRefused) as ei:
            srv.check_output_path(str(repo / "docs" / "POW" / "equix" / "sub" / "x"),
                                  "hashcash-sha256", output_root_slugs=slugs, docs_roots=docs_roots)
        msgs.add(str(ei.value))
    assert len(msgs) == 1
    assert isinstance(srv.refused_output_roots("hashcash-sha256")[0], tuple)
    returned = {srv.check_output_path(str(repo / "docs" / "POW" / "hashcash" / "x"), "hashcash-sha256")
                for _ in range(10)}
    assert len(returned) == 1


# --- F-19: the selector reuses the neutral handle-digest helper ---------------

def test_selector_imports_compute_handle_digest_from_pending_store():
    path = os.path.join(SRC_POW, "selector.py")
    tree = ast.parse(_text(path))
    imported = {(n.module, a.name) for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
                for a in n.names}
    assert ("src.dos.pending_store", "compute_handle_digest") in imported
    defs = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    assert "_handle_digest" not in defs
    # pending_store must stay stdlib-only so the import keeps the selector isolated
    ps_tree = ast.parse(_text(os.path.join(PROJECT_ROOT, "src", "dos", "pending_store.py")))
    mods = {n.module for n in ast.walk(ps_tree) if isinstance(n, ast.ImportFrom)} | \
           {a.name for n in ast.walk(ps_tree) if isinstance(n, ast.Import) for a in n.names}
    assert not any(m.startswith("src.") for m in mods if m)


def test_persistent_start_in_fresh_process_has_no_fork_warning(tmp_path):
    code = (
        "import sys, warnings\n"
        f"sys.path.insert(0, {PROJECT_ROOT!r})\n"
        "warnings.simplefilter('error', DeprecationWarning)\n"
        "from src.pow.backends.hashcash.backend import HashcashBackend\n"
        "b = HashcashBackend(workers=2, solver_lifecycle='persistent')\n"
        "b.start()\n"
        "import multiprocessing\n"
        "n = len(multiprocessing.active_children())\n"
        "b.close()\n"
        "print(n, len(multiprocessing.active_children()))\n"
    )
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["2", "0"]
