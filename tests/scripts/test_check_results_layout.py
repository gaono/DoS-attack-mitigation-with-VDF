"""scripts/check_results_layout.py: nothing but the layout at the top of experiments/results/.

Allowed: exp-pc/, exp-h100/, misc/ (scripts/lib/results_layout.py), pow-hashcash/ and
pow-equix/ (the PoW output roots, read from src.pow.backends) and the file README.md.
"""

import os
import subprocess
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts import check_results_layout as crl  # noqa: E402
from src.pow.backends import BACKEND_OUTPUT_ROOT_SLUGS  # noqa: E402

SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "check_results_layout.py")
ALLOWED_DIRS = ("exp-pc", "exp-h100", "misc", "pow-hashcash", "pow-equix")


def layout(root, dirs=ALLOWED_DIRS, readme=True):
    root.mkdir(parents=True, exist_ok=True)
    for name in dirs:
        (root / name).mkdir()
    if readme:
        (root / "README.md").write_text("# experiments/results\n")
    return root


def run(root):
    return subprocess.run([sys.executable, SCRIPT, "--root", str(root)], capture_output=True,
                          text=True, timeout=60)


def test_the_allowed_set_is_the_classes_the_pow_roots_and_the_readme():
    assert crl.allowed_dirs() == set(ALLOWED_DIRS)
    assert set(BACKEND_OUTPUT_ROOT_SLUGS.values()) == {"pow-hashcash", "pow-equix"}


def test_the_allowed_layout_passes(tmp_path):
    root = layout(tmp_path / "results")
    (root / "exp-pc" / "seed-attack").mkdir()            # below the top: not checked
    (root / "misc" / "stray.txt").write_text("x")
    assert crl.stray_entries(str(root)) == []
    r = run(root)
    assert (r.returncode, r.stdout, r.stderr) == (0, "", "")


@pytest.mark.parametrize("dirs,readme", [((), False), (("misc",), False), (("exp-pc",), True)])
def test_a_partial_layout_passes(tmp_path, dirs, readme):
    assert run(layout(tmp_path / "results", dirs, readme)).returncode == 0


def test_a_missing_root_passes(tmp_path):
    r = run(tmp_path / "absent")
    assert (r.returncode, r.stdout) == (0, "")


@pytest.mark.parametrize("make,name", [
    (lambda p: (p / "seed-attack").mkdir(), "seed-attack"),             # the flat layout
    (lambda p: (p / "exp2-asr-fpr").mkdir(), "exp2-asr-fpr"),
    (lambda p: (p / "pow-x").mkdir(), "pow-x"),                         # an unknown PoW root
    (lambda p: (p / "notes.txt").write_text("x"), "notes.txt"),
    (lambda p: (p / "README.txt").write_text("x"), "README.txt"),
    (lambda p: (p / ".hidden").mkdir(), ".hidden"),
])
def test_a_stray_entry_is_flagged(tmp_path, make, name):
    root = layout(tmp_path / "results")
    make(root)
    assert [n for n, _reason in crl.stray_entries(str(root))] == [name]
    r = run(root)
    assert r.returncode == 1
    assert r.stdout == f"stray: {name}: not part of the layout\n"


def test_an_allowed_name_of_the_wrong_type_is_flagged(tmp_path):
    root = layout(tmp_path / "results", dirs=("exp-pc", "pow-equix"), readme=False)
    (root / "misc").write_text("a file, not the class directory")
    (root / "README.md").mkdir()
    (root / "exp-h100").symlink_to(root / "exp-pc")
    r = run(root)
    assert r.returncode == 1
    assert r.stdout.splitlines() == [
        "stray: README.md: README.md is not a regular file",
        "stray: exp-h100: an allowed directory name that is not a directory",
        "stray: misc: an allowed directory name that is not a directory",
    ]


def test_every_stray_entry_is_listed_once_in_name_order(tmp_path):
    root = layout(tmp_path / "results")
    for name in ("zz", "aa", "exp3"):
        (root / name).mkdir()
    r = run(root)
    assert r.returncode == 1
    assert [line.split(":")[1].strip() for line in r.stdout.splitlines()] == ["aa", "exp3", "zz"]


def test_a_usage_error_exits_2():
    r = subprocess.run([sys.executable, SCRIPT, "--bogus"], capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 2
