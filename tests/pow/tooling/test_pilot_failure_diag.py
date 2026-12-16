"""Deterministic tests for ``pilot_failure_diag``: failure-only evidence preservation for
the Pilot tooling tests. Synthetic run directories only: no Pilot, no timing, no network."""

import hashlib
import io
import json
import shutil

import pytest

from experiments.scripts.pow_pilot import validate_run
from tests.pow.tooling import pilot_failure_diag as diag

EXPECTED = {"hc-persist-w1": "VALID", "hc-fail-deadline": "VALID"}


def _write(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj) if not isinstance(obj, str) else obj)


def _run(tmp_path, deadline_status="INVALID", reasons=("failure-expectation",), name="run"):
    """A run directory shaped like run_pilot + validate_run output."""
    run_dir = tmp_path / name
    cells = [{"cell_id": "hc-persist-w1", "dir": "cells/hc-persist-w1", "kind": "hashcash"},
             {"cell_id": "hc-fail-deadline", "dir": "failure_paths/hc-fail-deadline",
              "kind": "failure"}]
    _write(run_dir / "manifest.json", {"run_id": "p1", "cells": cells})
    _write(run_dir / "environment.json", {"os": "synthetic"})
    reasons = list(reasons) if deadline_status != "VALID" else []
    _write(run_dir / validate_run.REPORT_NAME, {
        "run_id": "p1", "status": "VALID", "run_checks": [
            {"id": "RUN-frozen-record", "status": "VALID", "details": ""}],
        "cells": [{"cell_id": "hc-persist-w1", "kind": "hashcash", "status": "VALID",
                   "reason_codes": []},
                  {"cell_id": "hc-fail-deadline", "kind": "failure",
                   "status": deadline_status, "reason_codes": reasons}],
        "failure_path_status": {"hc-fail-deadline": deadline_status}})
    w1 = run_dir / "cells/hc-persist-w1"
    _write(w1 / validate_run.REPORT_NAME, {"status": "VALID", "reason_codes": [], "checks": []})
    _write(w1 / "client.stdout.jsonl", "{}\n")
    fd = run_dir / "failure_paths/hc-fail-deadline"
    _write(fd / validate_run.REPORT_NAME, {
        "status": deadline_status, "reason_codes": reasons, "kind": "failure",
        "failure_mode": "deadline", "cell_id": "hc-fail-deadline",
        "checks": [{"id": "V-21", "status": "VALID", "details": "server=0 client=0"},
                   {"id": "failure-expectation",
                    "status": "VALID" if deadline_status == "VALID" else deadline_status,
                    "details": "mode='deadline' records=2 verdicts=1"}]})
    _write(fd / "run_status.json", {"client_exit": 0, "port_closed_after": True,
                                    "failure_mode": "deadline", "client_timed_out": False,
                                    "server": {"exit_code": 0, "forced": None,
                                               "termination": {"reason": "completed"}}})
    _write(fd / "client.stdout.jsonl", '{"outcome": "completed_accepted"}\n')
    _write(fd / "phase_b_verdicts.jsonl", '{"result": "valid"}\n')
    _write(fd / "master.key", "secret")
    _write(fd / "logs_backup" / "attack.log", "repo log copy")
    return run_dir


def _tree_digest(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


@pytest.fixture(autouse=True)
def diag_dir(tmp_path, monkeypatch):
    out = tmp_path / "diag"
    monkeypatch.setenv(diag.DIAG_DIR_ENV, str(out))
    monkeypatch.setattr(diag, "_preserved", {})
    return out


def test_mismatch_preserves_the_failed_cell_and_a_record(tmp_path, diag_dir):
    run_dir = _run(tmp_path)
    stream = io.StringIO()
    out = diag.preserve_on_mismatch(run_dir, EXPECTED, "t::x", runner_exit=0, stream=stream)
    assert out is not None and out.parent == diag_dir
    record = json.loads((out / "record.json").read_text())
    assert record["run_id"] == "p1" and record["runner_exit"] == 0
    assert record["copy_errors"] == [] and record["skipped"] == []
    [cell] = record["cells"]
    assert (cell["cell_id"], cell["expected"], cell["actual"]) == (
        "hc-fail-deadline", "VALID", "INVALID")
    assert cell["reason_codes"] == ["failure-expectation"]
    assert [c["id"] for c in cell["failed_checks"]] == ["failure-expectation"]
    assert cell["failure_mode"] == "deadline" and cell["v26_involved"] is False
    assert cell["server"]["exit_code"] == 0 and cell["client_exit"] == 0
    kept = out / "run" / "failure_paths" / "hc-fail-deadline"
    assert sorted(p.name for p in kept.iterdir()) == [
        "client.stdout.jsonl", "phase_b_verdicts.jsonl", "run_status.json",
        validate_run.REPORT_NAME]
    assert not (kept / "master.key").exists() and not (kept / "logs_backup").exists()
    assert not (out / "run" / "cells").exists()  # the matching cell is not copied
    assert not (out / "run" / "environment.json").exists()
    assert (out / "run" / "manifest.json").is_file()
    assert (out / "run" / validate_run.REPORT_NAME).is_file()
    line = stream.getvalue().strip()
    assert line == (f"[pilot-diag] cell=hc-fail-deadline expected=VALID actual=INVALID "
                    f"reason=failure-expectation artifacts={out}")


def test_missing_reason_is_marked_unavailable(tmp_path):
    run_dir = _run(tmp_path, reasons=())
    (run_dir / "failure_paths/hc-fail-deadline" / validate_run.REPORT_NAME).unlink()
    stream = io.StringIO()
    out = diag.preserve_on_mismatch(run_dir, EXPECTED, "t::x", stream=stream)
    [cell] = json.loads((out / "record.json").read_text())["cells"]
    assert cell["reason_codes"] == diag.REASON_UNAVAILABLE and cell["report_error"]
    assert "reason=REASON_UNAVAILABLE" in stream.getvalue()


def test_a_cell_absent_from_the_report_is_a_mismatch_without_reason(tmp_path):
    run_dir = _run(tmp_path, deadline_status="VALID")
    out = diag.preserve_on_mismatch(run_dir, {**EXPECTED, "vdf-c2": "VALID"}, "t::x",
                                    stream=io.StringIO())
    [cell] = json.loads((out / "record.json").read_text())["cells"]
    assert (cell["cell_id"], cell["actual"], cell["reason_codes"]) == (
        "vdf-c2", None, diag.REASON_UNAVAILABLE)


def test_v26_is_flagged(tmp_path):
    run_dir = _run(tmp_path, reasons=("V-26",))
    out = diag.preserve_on_mismatch(run_dir, EXPECTED, "t::x", stream=io.StringIO())
    [cell] = json.loads((out / "record.json").read_text())["cells"]
    assert cell["v26_involved"] is True


def test_no_overwrite_of_an_earlier_failed_run(tmp_path, monkeypatch):
    first = diag.preserve_on_mismatch(_run(tmp_path, name="a"), EXPECTED, "t::x",
                                      stream=io.StringIO())
    before = _tree_digest(first)
    monkeypatch.setattr(diag, "_preserved", {})  # a later session
    second = diag.preserve_on_mismatch(_run(tmp_path, name="b"), EXPECTED, "t::x",
                                       stream=io.StringIO())
    assert second != first and _tree_digest(first) == before


def test_a_second_caller_on_the_same_run_reuses_the_evidence(tmp_path, diag_dir):
    run_dir = _run(tmp_path)
    first = diag.preserve_on_mismatch(run_dir, EXPECTED, "fixture", stream=io.StringIO())
    stream = io.StringIO()
    again = diag.preserve_on_mismatch(run_dir, EXPECTED, "test", stream=stream)
    assert again == first and len(list(diag_dir.iterdir())) == 1
    assert f"artifacts={first}" in stream.getvalue()


def test_success_creates_no_artifacts(tmp_path, diag_dir):
    run_dir = _run(tmp_path, deadline_status="VALID")
    stream = io.StringIO()
    assert diag.preserve_on_mismatch(run_dir, EXPECTED, "t::x", stream=stream) is None
    assert not diag_dir.exists() and stream.getvalue() == ""


def test_copy_failure_is_recorded_and_never_raises(tmp_path, monkeypatch):
    run_dir = _run(tmp_path)

    def broken_copy(src, dst):
        raise PermissionError("denied")

    monkeypatch.setattr(shutil, "copy2", broken_copy)
    out = diag.preserve_on_mismatch(run_dir, EXPECTED, "t::x", stream=io.StringIO())
    record = json.loads((out / "record.json").read_text())
    assert record["copied"] == [] and record["copy_errors"]
    assert record["cells"][0]["reason_codes"] == ["failure-expectation"]


def test_preservation_error_does_not_mask_the_assertion(tmp_path, monkeypatch):
    run_dir = _run(tmp_path)
    monkeypatch.setattr(diag, "_new_dir", lambda root, test_id: 1 / 0)
    stream = io.StringIO()

    def failing_test():  # the call pattern used in the Pilot tests
        result = json.loads((run_dir / validate_run.REPORT_NAME).read_text())
        diag.preserve_on_mismatch(run_dir, EXPECTED, "t::x", stream=stream)
        assert {c["cell_id"]: c["status"] for c in result["cells"]} == EXPECTED

    with pytest.raises(AssertionError):
        failing_test()
    assert "preservation failed for t::x: ZeroDivisionError" in stream.getvalue()


def test_size_bound_skips_oversized_files(tmp_path, monkeypatch):
    run_dir = _run(tmp_path)
    monkeypatch.setattr(diag, "MAX_FILE_BYTES", 10)
    out = diag.preserve_on_mismatch(run_dir, EXPECTED, "t::x", stream=io.StringIO())
    record = json.loads((out / "record.json").read_text())
    assert record["skipped"] and all(s["why"] == "size bound" for s in record["skipped"])
    assert all(s["bytes"] > 10 for s in record["skipped"])


def test_run_directory_and_verdicts_are_untouched(tmp_path):
    run_dir = _run(tmp_path)
    before = _tree_digest(run_dir)
    diag.preserve_on_mismatch(run_dir, EXPECTED, "t::x", stream=io.StringIO())
    assert _tree_digest(run_dir) == before


def test_default_root_is_outside_the_repository(monkeypatch):
    monkeypatch.delenv(diag.DIAG_DIR_ENV, raising=False)
    repo = diag.pathlib.Path(__file__).resolve().parents[3]
    root = diag.diag_root().resolve()
    assert repo not in root.parents and root != repo
