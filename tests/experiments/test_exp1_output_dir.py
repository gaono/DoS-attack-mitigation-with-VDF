"""Experiment 1 requires --output-dir and refuses the frozen VDF folders.

The driver used to default to docs/calibration/, so a forgotten flag recreated a
frozen folder. Each case runs the real script with --dry-run, which exits before
any Docker or SEED step and before anything is written.
"""

import pathlib
import subprocess
import sys

import pytest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]
DRIVER = PROJECT_ROOT / "experiments" / "scripts" / "vdf" / "run_experiment_1_lclient.py"


def _run(*args):
    return subprocess.run([sys.executable, str(DRIVER), "--dry-run", *args],
                          cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60)


def test_missing_output_dir_fails():
    r = _run()
    assert r.returncode == 2
    assert "the following arguments are required: --output-dir" in r.stderr
    assert not (PROJECT_ROOT / "docs" / "calibration").exists()


@pytest.mark.parametrize("path", (
    "docs/calibration",
    "docs/calibration/",
    "docs/calibration/nested",
    "docs/calibration-2026-10/../calibration",
    str(PROJECT_ROOT / "docs" / "calibration"),
    "docs/asr-fpr",
    "docs/asr-fpr-pilot/x",
    "docs/mserver",
))
def test_frozen_vdf_folder_is_refused(path):
    r = _run("--output-dir", path)
    assert r.returncode == 2
    assert "frozen VDF folder" in r.stderr
    assert not (PROJECT_ROOT / "docs" / "calibration").exists()


def _content(path):
    """Every entry under ``path`` with its size and modification time; None when absent."""
    if not path.exists():
        return None
    return sorted((str(p.relative_to(path)), p.stat().st_size, p.stat().st_mtime_ns)
                  for p in (path, *path.rglob("*")))


@pytest.mark.parametrize("rel", ("docs/calibration-2026-10", "docs/calibrationX"))
def test_similar_names_are_not_refused(rel):
    # the directory may hold committed files (docs/calibration-2026-10/t-levels, the T-level
    # record a v13 manifest pins): a dry run leaves it as it was, present or absent
    before = _content(PROJECT_ROOT / rel)
    r = _run("--output-dir", rel)
    assert r.returncode == 0, r.stderr
    assert "--dry-run: exiting without running." in r.stdout
    assert _content(PROJECT_ROOT / rel) == before  # a dry run writes nothing


def test_frozen_list_mirrors_the_pow_guard():
    sys.path.insert(0, str(DRIVER.parent))
    import run_experiment_1_lclient as exp1
    from src.pow.backends import FROZEN_VDF_DOCS_ROOTS
    assert set(exp1.FROZEN_VDF_DOCS_ROOTS) == set(FROZEN_VDF_DOCS_ROOTS)
