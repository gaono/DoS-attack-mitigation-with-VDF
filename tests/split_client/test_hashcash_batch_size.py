"""Owner decision of 2026-10-06 (E8 follow-up, item 1): the comparison client's Hashcash arm
solves with batch size 512, the batch size of the D1 Hashcash calibration.

When one worker finds a solution, the other workers finish their current batch before they
stop. `_run_job` checks the stop flag only at a batch boundary
(`src/pow/backends/hashcash/backend.py`), and the parent waits until every worker has
reported. So the batch size sets the tail of a multi-worker solve, and the solver must use
the batch size its r_hash was calibrated with.

Building the arm constructs the backend and loads the record; it starts no worker, so no
process is forked here.
"""

import os
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.split_client import client as split_client  # noqa: E402
from src.split_client.solvers import hashcash_solver  # noqa: E402
from tests.pow.conftest import make_hashcash_record_dict, write_record  # noqa: E402


def _args(tmp_path, *extra):
    record = write_record(tmp_path, make_hashcash_record_dict(), name="batch.json")
    return split_client.build_arg_parser().parse_args(
        ["--arm", "hashcash", "-t", "127.0.0.1", "--calibration-file", str(record),
         "--allow-test-calibration", *extra])


def test_the_hashcash_arm_solves_with_the_calibrated_batch_size(tmp_path):
    arm, error = hashcash_solver.build(_args(tmp_path))
    assert error is None
    assert hashcash_solver.BATCH_SIZE == 512
    assert arm.backend.lifecycle_summary()["batch_size"] == hashcash_solver.BATCH_SIZE
    assert arm.backend.lifecycle_summary()["state"] == "constructed"


def test_an_explicit_batch_size_option_still_wins(tmp_path):
    arm, error = hashcash_solver.build(
        _args(tmp_path, "--backend-option", "batch_size=4096"))
    assert error is None
    assert arm.backend.lifecycle_summary()["batch_size"] == 4096


def test_other_options_keep_their_meaning(tmp_path):
    arm, error = hashcash_solver.build(
        _args(tmp_path, "--solver-workers", "2", "--backend-option", "nonce_start=7"))
    assert error is None
    summary = arm.backend.lifecycle_summary()
    assert (summary["workers"], summary["nonce_start"], summary["batch_size"]) == (2, 7, 512)
