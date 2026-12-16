"""No module under src/dos, src/vdf, src/vdf_selector or src/pow imports the unified client.

An AST scan of every module under those packages: ``import``, ``from ... import``
(absolute and relative), and ``importlib.import_module`` / ``__import__`` with a
literal module name.
"""

import ast
import os

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
GUARDED = ("dos", "vdf", "vdf_selector", "pow")


def _py_files(root):
    for dirpath, _dirs, files in os.walk(root):
        if "__pycache__" in dirpath:
            continue
        for fn in files:
            if fn.endswith(".py"):
                yield os.path.join(dirpath, fn)


def _imported_names(path):
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node.lineno, node.module or ""
            for alias in node.names:
                yield node.lineno, f"{node.module or ''}.{alias.name}"
        elif (isinstance(node, ast.Call) and node.args
              and isinstance(node.args[0], ast.Constant)
              and isinstance(node.args[0].value, str)
              and getattr(node.func, "attr", getattr(node.func, "id", None))
              in ("import_module", "__import__")):
            yield node.lineno, node.args[0].value


def _offending_lines(paths):
    return sorted({(path, lineno) for path in paths
                   for lineno, name in _imported_names(path)
                   if "split_client" in name.split(".")})


def test_no_module_below_the_client_imports_it():
    roots = [os.path.join(PROJECT_ROOT, "src", package) for package in GUARDED]
    paths = [p for root in roots for p in _py_files(root)]
    assert all(any(p.startswith(root + os.sep) for p in paths) for root in roots)
    assert _offending_lines(paths) == []


def test_the_scan_sees_every_import_form(tmp_path):
    planted = tmp_path / "planted.py"
    planted.write_text("import src.split_client.client\n"
                       "from src.split_client.solvers import vdf_solver\n"
                       "from src import split_client\n"
                       "from ..split_client import client\n"
                       "import importlib\n"
                       "importlib.import_module('src.split_client.client')\n"
                       "__import__('src.split_client.client')\n"
                       "import src.split_clientele\n")
    assert [line for _path, line in _offending_lines([str(planted)])] == [1, 2, 3, 4, 6, 7]
