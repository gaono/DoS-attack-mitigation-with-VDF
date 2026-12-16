"""Hashcash solver: the shared PoW adapter (``pow_common.py``) on the
``hashcash`` backend.

The backend (``src/pow/backends/hashcash``) already provides the worker,
deadline and cancellation; this module only parses the challenge, calls the
backend, and encodes the Phase B body, through the adapter it shares with the
Equi-X solver.
"""

from src.split_client.solvers.pow_common import _build_pow_arm

BACKEND = "hashcash"
# The batch size of the D1 Hashcash calibration (owner decision of 2026-10-06). When one
# worker finds a solution, the others finish their current batch: the backend's job loop
# checks the stop flag only at a batch boundary. So the solver uses the batch size its
# r_hash was measured with. An explicit --backend-option batch_size still wins.
BATCH_SIZE = 512


def build(args):
    """Returns (solver, None) or (None, error message)."""
    return _build_pow_arm(args, BACKEND, default_options={"batch_size": str(BATCH_SIZE)})
