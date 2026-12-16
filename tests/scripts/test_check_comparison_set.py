"""Comparison preflight (audit finding M4): every run of a comparison uses the unified client."""

import json
import os
import subprocess
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split import check_comparison_set as ccs  # noqa: E402

SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "split", "check_comparison_set.py")


def _split_run(tmp_path, name, arm, client_impl=None):
    run = tmp_path / name
    run.mkdir()
    manifest = {"arm": arm}
    if client_impl is not None:
        manifest["client_config"] = {"client_impl": client_impl}
    (run / "manifest.json").write_text(json.dumps(manifest))
    return str(run)


def _seed_run(tmp_path, name, lines):
    run = tmp_path / name
    run.mkdir()
    (run / "run_manifest.txt").write_text("".join(f"{line}\n" for line in lines))
    return str(run)


def _main(*run_dirs):
    return subprocess.run([sys.executable, SCRIPT, *run_dirs], capture_output=True, text=True,
                          timeout=60)


def test_all_unified_is_accepted():
    entries = [("a", "vdf", "unified"), ("b", "hashcash", "unified"), ("c", "equix", "unified")]
    assert ccs.check_comparison_set(entries) == entries


@pytest.mark.parametrize("entries", [
    [("a", "vdf", "vdf_client"), ("b", "hashcash", "unified")],   # mixed
    [("a", "vdf", "vdf_client"), ("b", "vdf", "vdf_client")],     # same, but not unified
    [("a", "hashcash", None)],
    [],
])
def test_any_other_set_is_refused(entries):
    with pytest.raises(ccs.ComparisonSetError):
        ccs.check_comparison_set(entries)


def test_refusal_names_the_offending_run():
    with pytest.raises(ccs.ComparisonSetError) as info:
        ccs.check_comparison_set([("runs/vdf-1", "vdf", "vdf_client"),
                                  ("runs/hc-1", "hashcash", "unified")])
    assert "runs/vdf-1: arm=vdf client_impl=vdf_client" in str(info.value)
    assert "runs/hc-1" not in str(info.value)


def test_read_run_understands_both_manifest_kinds(tmp_path):
    assert ccs.read_run(_split_run(tmp_path, "s1", "hashcash", "unified"))[1:] == (
        "hashcash", "unified")
    # no client_config / no client_impl line: the historical default
    assert ccs.read_run(_split_run(tmp_path, "s2", "vdf"))[1:] == ("vdf", "vdf_client")
    assert ccs.read_run(_seed_run(tmp_path, "e1", ["experiment=x", "selector_mode=stateless"]))[1:] \
        == ("vdf", "vdf_client")
    assert ccs.read_run(_seed_run(tmp_path, "e2", ["arm=hashcash", "client_impl=unified"]))[1:] \
        == ("hashcash", "unified")
    with pytest.raises(FileNotFoundError):
        ccs.read_run(str(tmp_path))


def test_command_line_exit_codes(tmp_path):
    vdf_unified = _split_run(tmp_path, "vdf-u", "vdf", "unified")
    pow_unified = _seed_run(tmp_path, "pow-u", ["arm=hashcash", "client_impl=unified"])
    vdf_frozen = _split_run(tmp_path, "vdf-f", "vdf")
    ok = _main(vdf_unified, pow_unified)
    assert ok.returncode == 0 and "OK: 2 run(s)" in ok.stdout
    mixed = _main(vdf_frozen, pow_unified)
    assert mixed.returncode == 1 and "NOT COMPARABLE" in mixed.stderr
    assert _main(str(tmp_path / "missing")).returncode == 2
    assert _main().returncode == 2
