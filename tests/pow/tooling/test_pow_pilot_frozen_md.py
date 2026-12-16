"""F-09: run_pilot.py has no default --frozen-md.

No single FROZEN.md is correct for every calibration record: an archived record and a
2026-10 recalibration record are listed in different files. The old default named one of
them, so a Pilot started without --frozen-md could be refused with an unactionable
RECORD_NOT_FROZEN. It is now refused with FROZEN_MD_REQUIRED (exit 3, before any side
effect), naming both files. An explicit --frozen-md behaves as before, and --profile runs
always name one.
Only committed inputs and tmp_path are used; no server is started.
"""

import os
import pathlib

from experiments.scripts.pow_pilot import run_pilot
from src.pow.backends import HASHCASH_ARCHIVE_FROZEN_MD, HASHCASH_FROZEN_MD

REPO = pathlib.Path(__file__).resolve().parents[3]


def _argv(out_root, *extra):
    """The documented Gate D settings, with the committed inputs and the current record."""
    return ["--cells",
            str(REPO / "experiments/scripts/pow_pilot/config/cells-local-development.json"),
            "--calibration-record",
            str(REPO / "docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261006-1.json"),
            "--w", "5000", "--batch-size", "512", "--warmup-count", "5", "--measured-count", "30",
            "--solve-timeout-policy",
            str(REPO / "experiments/scripts/pow_pilot/config/timeout-policy-development.json"),
            "--output-root", str(out_root), "--run-id", "f09",
            "--environment-class", "local-development", *extra]


def test_missing_frozen_md_is_refused_before_any_side_effect(tmp_path, capsys):
    affinity = os.sched_getaffinity(0)
    rc = run_pilot.main(_argv(tmp_path / "out"))
    err = capsys.readouterr().err
    assert rc == run_pilot.EXIT_USAGE
    assert "FROZEN_MD_REQUIRED" in err, err
    assert HASHCASH_ARCHIVE_FROZEN_MD in err and HASHCASH_FROZEN_MD in err, err
    assert "RECORD_NOT_FROZEN" not in err, err
    assert not (tmp_path / "out").exists()
    assert os.sched_getaffinity(0) == affinity


def test_explicit_frozen_md_still_passes_the_frozen_guard(tmp_path, capsys, monkeypatch):
    """Backward compatibility: with the FROZEN.md that lists the record named
    explicitly, the record passes the frozen guard as before. The stray-process guard, which
    runs right after it, is made to refuse, so the run stops before any side effect."""
    monkeypatch.setattr(run_pilot, "stray_processes", lambda: [4242])
    rc = run_pilot.main(_argv(tmp_path / "out",
                              "--frozen-md", str(REPO / HASHCASH_FROZEN_MD)))
    err = capsys.readouterr().err
    assert rc == run_pilot.EXIT_USAGE
    assert "STRAY_PROCESSES" in err, err
    assert "RECORD_NOT_FROZEN" not in err and "FROZEN_MD_REQUIRED" not in err, err
    assert not (tmp_path / "out").exists()


def test_parser_has_no_frozen_md_default():
    assert run_pilot.build_parser().get_default("frozen_md") is None
