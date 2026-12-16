"""Failure-only evidence preservation for the short real Pilot used by the tooling tests.

A cell verdict that differs from the test's expectation is only visible as ``VALID !=
INVALID`` in the pytest diff; the validator's reason codes and check details live in the
run directory under pytest's basetemp, which pytest deletes a few sessions later. This
module copies the mismatching cells' files, with a record naming cell, expected verdict,
actual verdict and reason codes, to a directory that survives the session.

It never changes a verdict and never raises: the caller's own assertion still decides the
test, and a preservation error is reported next to it instead of replacing it.
"""

import datetime
import json
import os
import pathlib
import shutil
import sys
import tempfile
import uuid

DIAG_DIR_ENV = "POW_PILOT_DIAG_DIR"
REASON_UNAVAILABLE = "REASON_UNAVAILABLE"
REPORT_NAME = "validation_report.json"  # validate_run.REPORT_NAME
RUN_FILES = ("manifest.json", REPORT_NAME)
# never copied: the per-cell server key and the repository-logs backup directory
EXCLUDED = frozenset({"master.key"})
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
# run_status.json fields that tell a server/client exit problem from a record problem
STATUS_FIELDS = ("client_exit", "client_timed_out", "port_closed_after", "failure_mode",
                 "killed_worker_pid", "stray_processes_after")

_preserved = {}  # resolved run_dir -> preservation dir already written this session


def diag_root() -> pathlib.Path:
    """``$POW_PILOT_DIAG_DIR``, else ``<system temp>/pow-pilot-diagnostics``: outside the
    repository and outside pytest's basetemp rotation."""
    configured = os.environ.get(DIAG_DIR_ENV)
    if configured:
        return pathlib.Path(configured)
    return pathlib.Path(tempfile.gettempdir()) / "pow-pilot-diagnostics"


def _load_json(path):
    try:
        return json.loads(pathlib.Path(path).read_text(encoding="utf-8")), None
    except (OSError, ValueError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def mismatches(run_dir, expected) -> list:
    """``[(cell_id, expected, actual)]`` for every expected cell whose verdict in the run's
    ``validation_report.json`` differs (a missing cell or report reads as ``None``)."""
    report, _ = _load_json(pathlib.Path(run_dir) / REPORT_NAME)
    actual = {c.get("cell_id"): c.get("status") for c in (report or {}).get("cells", [])}
    return [(cell_id, want, actual.get(cell_id)) for cell_id, want in expected.items()
            if actual.get(cell_id) != want]


def _new_dir(root, test_id):
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    slug = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in test_id)[-60:]
    path = root / f"{stamp}-{os.getpid()}-{uuid.uuid4().hex[:8]}-{slug}"
    path.mkdir(parents=True, exist_ok=False)  # a new directory, never an earlier one
    return path


def _copy_bounded(src, dst, budget, copied, skipped, errors):
    try:
        size = src.stat().st_size
        if size > MAX_FILE_BYTES or size > budget[0]:
            skipped.append({"path": str(src), "bytes": size, "why": "size bound"})
            return
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        budget[0] -= size
        copied.append(str(dst))
    except OSError as exc:
        errors.append(f"copy {src}: {type(exc).__name__}: {exc}")


def _cell_entry(run_dir, run_manifest, cell_id, want, got):
    dirs = {c.get("cell_id"): c.get("dir") for c in (run_manifest or {}).get("cells", [])}
    rel = dirs.get(cell_id)
    cell_dir = pathlib.Path(run_dir) / rel if rel else None
    report, report_error = (_load_json(cell_dir / REPORT_NAME) if cell_dir
                            else (None, "cell directory not in the run manifest"))
    status, _ = _load_json(cell_dir / "run_status.json") if cell_dir else (None, None)
    reasons = (report or {}).get("reason_codes")
    entry = {
        "cell_id": cell_id, "expected": want, "actual": got,
        "kind": (report or {}).get("kind"), "failure_mode": (report or {}).get("failure_mode"),
        "reason_codes": reasons if reasons else REASON_UNAVAILABLE,
        "failed_checks": [c for c in (report or {}).get("checks", [])
                          if c.get("status") != "VALID"],
        "report_error": report_error, "cell_dir": str(cell_dir) if cell_dir else None,
        "v26_involved": bool(reasons) and "V-26" in reasons,
    }
    if isinstance(status, dict):
        entry["server"] = {k: (status.get("server") or {}).get(k)
                           for k in ("exit_code", "forced", "termination")}
        entry.update({k: status.get(k) for k in STATUS_FIELDS})
    return entry, cell_dir


def preserve_on_mismatch(run_dir, expected, test_id, *, runner_exit=None, stream=None):
    """Preserve evidence for every cell of ``run_dir`` whose verdict differs from
    ``expected`` (``{cell_id: verdict}``). Returns the preservation directory, or ``None``
    when nothing differs or preservation itself failed. Never raises."""
    stream = stream if stream is not None else sys.stderr
    try:
        found = mismatches(run_dir, expected)
        if not found:
            return None
        return _preserve(pathlib.Path(run_dir), found, test_id, runner_exit, stream)
    except Exception as exc:  # noqa: BLE001 (a diagnostic must never replace the failure)
        print(f"[pilot-diag] preservation failed for {test_id}: {type(exc).__name__}: {exc}",
              file=stream)
        return None


def _preserve(run_dir, found, test_id, runner_exit, stream):
    key = str(run_dir.resolve())
    run_manifest, _ = _load_json(run_dir / "manifest.json")
    run_report, run_report_error = _load_json(run_dir / REPORT_NAME)
    cells, cell_dirs = [], []
    for cell_id, want, got in found:
        entry, cell_dir = _cell_entry(run_dir, run_manifest, cell_id, want, got)
        cells.append(entry)
        cell_dirs.append(cell_dir)
    out = _preserved.get(key)
    if out is None:
        out = _new_dir(diag_root(), test_id)
        budget, copied, skipped, errors = [MAX_TOTAL_BYTES], [], [], []
        for name in RUN_FILES:
            if (run_dir / name).is_file():
                _copy_bounded(run_dir / name, out / "run" / name, budget, copied, skipped,
                              errors)
        for cell_dir in cell_dirs:
            if cell_dir is None or not cell_dir.is_dir():
                continue
            rel = cell_dir.relative_to(run_dir)
            for src in sorted(cell_dir.iterdir()):
                if src.is_file() and src.name not in EXCLUDED:  # top-level files only
                    _copy_bounded(src, out / "run" / rel / src.name, budget, copied, skipped,
                                  errors)
        record = {
            "schema_family": "pow-pilot-failure-diagnostic", "schema_version": 1,
            "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "test_id": test_id, "run_dir": str(run_dir),
            "run_id": (run_manifest or {}).get("run_id"),
            "run_status": (run_report or {}).get("status"),
            "run_report_error": run_report_error,
            "failed_run_checks": [c for c in (run_report or {}).get("run_checks", [])
                                  if c.get("status") != "VALID"],
            "runner_exit": runner_exit, "cells": cells,
            "copied": copied, "skipped": skipped, "copy_errors": errors,
        }
        with open(out / "record.json", "x", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2, sort_keys=True, default=str)
            fh.write("\n")
        _preserved[key] = out
    for entry in cells:
        reasons = entry["reason_codes"]
        print(f"[pilot-diag] cell={entry['cell_id']} expected={entry['expected']} "
              f"actual={entry['actual']} reason="
              f"{reasons if reasons == REASON_UNAVAILABLE else ','.join(reasons)} "
              f"artifacts={out}", file=stream)
    return out
