"""Every non-PoW writer and reader takes its results path from scripts/lib/results_layout.py.

A static scan of the SEED topologies and drivers (experiments/seed/ and its subfolders: *.py, *.sh), the VDF
experiment drivers (experiments/scripts/vdf/*.py) and the split runner and its wrappers
(scripts/split/*.py, *.sh): no ``experiments/results`` literal and no ``"experiments",
"results"`` (or ``"experiments" / "results"``) join in code. Comments and docstrings may
describe the layout. Allowed: a PoW output root (``experiments/results/pow-...``: the PoW
writers keep their own roots, e.g. the mirror seed_arms.POW_RESULTS_ROOTS) and the helper
itself, which is not in the scanned trees.
"""

import ast
import glob
import os
import re

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCANNED = ("experiments/seed/*.py", "experiments/seed/*.sh", "experiments/seed/*/*.py",
           "experiments/seed/*/*.sh", "experiments/scripts/vdf/*.py",
           "scripts/split/*.py", "scripts/split/*.sh")
LITERAL = re.compile(r"experiments/results(?!/pow-)")


def scanned_files():
    files = sorted({os.path.relpath(p, PROJECT_ROOT) for pattern in SCANNED
                    for p in glob.glob(os.path.join(PROJECT_ROOT, pattern))})
    assert files, "nothing to scan"
    return files


def _docstring_nodes(tree):
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                out.add(id(body[0].value))
    return out


def _div_operands(node):
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _div_operands(node.left) + [node.right]
    return [node]


def _tail_value(node):
    """The string a path operand ends with: a constant, or a call's last constant argument
    (``Path("experiments") / "results"``)."""
    if isinstance(node, ast.Call) and node.args:
        node = node.args[-1]
    return node.value if isinstance(node, ast.Constant) else None


def _joins_experiments_results(operands):
    values = [_tail_value(o) for o in operands]
    return any(a == "experiments" and b == "results" for a, b in zip(values, values[1:]))


def python_findings(rel, source):
    tree = ast.parse(source, filename=rel)
    docstrings, found = _docstring_nodes(tree), []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                and id(node) not in docstrings and LITERAL.search(node.value):
            found.append(f"{rel}:{node.lineno}: literal {node.value!r}")
        elif isinstance(node, ast.Call) and _joins_experiments_results(node.args):
            found.append(f"{rel}:{node.lineno}: join of 'experiments', 'results'")
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) \
                and _joins_experiments_results(_div_operands(node)):
            found.append(f"{rel}:{node.lineno}: join 'experiments' / 'results'")
    return sorted(set(found))


def shell_findings(rel, source):
    found = []
    for n, line in enumerate(source.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        code = re.sub(r"\s#.*$", "", line)            # a trailing comment
        if LITERAL.search(code):
            found.append(f"{rel}:{n}: {line.strip()}")
    return found


def findings(rel, source):
    return python_findings(rel, source) if rel.endswith(".py") else shell_findings(rel, source)


@pytest.mark.parametrize("rel", scanned_files())
def test_no_results_path_is_spelled_outside_the_helper(rel):
    with open(os.path.join(PROJECT_ROOT, rel), encoding="utf-8") as fh:
        assert findings(rel, fh.read()) == []


def test_the_scan_covers_every_writer_and_reader():
    files = set(scanned_files())
    for rel in ("experiments/seed/topologies/vdf_seed_attack.py",
                "experiments/seed/topologies/vdf_seed_baseline.py",
                "experiments/seed/run_attack.sh", "experiments/seed/run_baseline.sh",
                "experiments/seed/run_comparison.sh", "experiments/seed/lib/seed_arms.py",
                "experiments/seed/tools/runs_index.py",
                "experiments/seed/lib/calibration_binding.py",
                "experiments/seed/validation/validate_seed_run.py",
                "experiments/scripts/vdf/run_experiment_1_lclient.py",
                "experiments/scripts/vdf/run_experiment_2_asr_fpr.py",
                "experiments/scripts/vdf/run_experiment_3_mserver.py",
                "experiments/scripts/vdf/verify_experiment_3_invariants.py",
                "experiments/scripts/vdf/verify_experiment_3_window.py",
                "scripts/split/split_experiment_runner.py", "scripts/split/validate_split_run.py"):
        assert rel in files, rel


@pytest.mark.parametrize("source", [
    'RUN = f"experiments/results/{name}/stateless"\n',
    'RUN = "experiments/results"\n',
    'p = os.path.join(ROOT, "experiments", "results", name)\n',
    'p = ROOT / "experiments" / "results" / name\n',
    'p = pathlib.Path("experiments") / "results"\n',
])
def test_the_scan_finds_a_python_spelling(source):
    assert python_findings("x.py", source)


@pytest.mark.parametrize("source", [
    '"""Runs live in experiments/results/<class>/."""\n',
    '# experiments/results/<class>/\nX = 1\n',
    'POW = {"hashcash": "experiments/results/pow-hashcash"}\n',
    'def f():\n    """experiments/results/misc/"""\n    return RESULTS_ROOT\n',
])
def test_the_scan_allows_comments_docstrings_and_pow_roots(source):
    assert python_findings("x.py", source) == []


def test_the_scan_reads_shell_code_not_comments():
    assert shell_findings("x.sh", 'D="experiments/results/${EXP}/stateless"\n')
    assert shell_findings("x.sh", 'D="experiments/results/${EXP}" # experiments/results\n')
    assert shell_findings("x.sh", "# experiments/results/<class>/\n") == []
    assert shell_findings("x.sh", 'D="x" # experiments/results/<class>/\n') == []
    assert shell_findings("x.sh", 'D="experiments/results/pow-${ARM}/x"\n') == []
