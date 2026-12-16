"""Equi-X solver: the shared PoW adapter (``pow_common.py``) on the ``equix``
backend.

The backend (``src/pow/backends/equix``) already provides the worker,
deadline and cancellation; this module only parses the challenge, calls the
backend, and encodes the Phase B body, through the adapter it shares with the
Hashcash solver.
"""

from src.split_client.solvers.pow_common import _build_pow_arm

BACKEND = "equix"


def build(args):
    """Returns (solver, None) or (None, error message)."""
    return _build_pow_arm(args, BACKEND)
