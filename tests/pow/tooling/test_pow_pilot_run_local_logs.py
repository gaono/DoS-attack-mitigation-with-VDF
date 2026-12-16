"""F-02: a Pilot run keeps every server log inside its own cell directories and never
reads, backs up, restores or embeds <repo>/logs.

A short real Pilot (one Hashcash cell, one failure-path cell, one per-invocation VDF
control cell; the session's frozen test record; every output under tmp). The
repository logs/ must be left untouched (content, mtime, ctime and inode), no cell
may carry a logs_backup/ or pre-existing log data, and V-12 must take its evidence
from the cell's own server_logs/dos_detection.log.
"""

import hashlib
import json
import pathlib
import subprocess
import sys

from experiments.scripts.pow_pilot import hashes, validate_run
from tests.pow.tooling.test_pow_calibration_tooling import (  # noqa: F401 (fixture reuse)
    ENV_CLASS, session_once, stage)
from tests.pow.tooling.test_pow_pilot_validators import (  # noqa: F401 (fixture reuse)
    CELLS, _pilot_args, frozen)

REPO = pathlib.Path(__file__).resolve().parents[3]
KEEP = ("hc-persist-w1", "hc-fail-wrong-nonce", "vdf-c1")
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def _stat_inventory(path: pathlib.Path):
    if not path.is_dir():
        return None
    out = {}
    for p in sorted(path.iterdir()):
        if p.is_file():
            st = p.stat()
            out[p.name] = (hashes.sha256_file(p), st.st_mtime_ns, st.st_ctime_ns, st.st_ino)
    return out


def test_pilot_cells_keep_run_local_server_logs_and_never_touch_repo_logs(frozen, tmp_path):
    cells = dict(CELLS, cells=[c for c in CELLS["cells"] if c["cell_id"] in KEEP])
    cells_path = tmp_path / "cells.json"
    cells_path.write_text(json.dumps(cells))
    out_root = tmp_path / "out"
    repo_logs_before = _stat_inventory(REPO / "logs")
    pre_existing = {sha for sha, *_ in (repo_logs_before or {}).values()} - {EMPTY_SHA256}
    params_sha = hashes.sha256_file(frozen["params"])
    r = subprocess.run([sys.executable, str(REPO / "experiments/scripts/pow_pilot/run_pilot.py"),
                        *_pilot_args(frozen, out_root, "p-f02", cells_path)],
                       capture_output=True, text=True, timeout=600, cwd=str(REPO))
    assert r.returncode == 0, r.stdout + r.stderr
    assert _stat_inventory(REPO / "logs") == repo_logs_before

    run_dir = out_root / "pilot" / ENV_CLASS / "p-f02"
    manifest = json.loads((run_dir / "manifest.json").read_text())
    cell_dirs = [run_dir / c["dir"] for c in manifest["cells"]]
    assert sorted(c["cell_id"] for c in manifest["cells"]) == sorted(KEEP)
    for cell_dir in cell_dirs:
        assert not (cell_dir / "logs_backup").exists(), cell_dir
        assert not (cell_dir / "server_events.log").exists(), cell_dir
        server_log = cell_dir / "server_logs" / "dos_detection.log"
        assert server_log.is_file(), cell_dir
        sums = json.loads((cell_dir / hashes.SUMS_NAME).read_text())
        listed = [e["path"] for e in sums["files"]]
        assert "server_logs/dos_detection.log" in listed
        assert not any(p.startswith("logs_backup/") for p in listed)
        # no cell file is a byte copy of a pre-existing repository log
        assert not ({e["sha256"] for e in sums["files"]} & pre_existing), cell_dir
    hashcash_log = (run_dir / "cells" / "hc-persist-w1" / "server_logs" /
                    "dos_detection.log").read_text()
    assert "Phase A issued: handle_digest=" in hashcash_log

    result = validate_run.validate_run(run_dir, frozen_md=frozen["frozen_md"],
                                       vdf_params_sha256=params_sha, record=frozen["record"])
    assert result["status"] == "VALID", result
