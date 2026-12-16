"""The solver interface of the unified split client, and the names the client
and the solvers share.

A solver is the only puzzle-specific object the client holds. Each solver
module exposes ``build(args)``, which returns ``(solver, None)`` or
``(None, error message)``; the solver implements ``Solver`` below.

``_Rejected``, ``_refuse`` and ``PHASE_SOLVE`` live here, not in
``client.py``: the solvers raise and use them and the client catches them,
and a solver that imported ``client.py`` would load a second copy of it when
the client runs as ``__main__``, whose ``except _Rejected`` would then miss.
"""

from typing import Any, Optional, Protocol

from src.pow import client as pc
from src.pow.backends.base import CancellationToken, SolveResult

PHASE_SOLVE = "solve"


class _Rejected(Exception):
    """The challenge body was refused before solving (outcome already set)."""


def _refuse(result, outcome, censoring=None):
    result["outcome"], result["phase"] = outcome, pc.PHASE_CHALLENGE_RECV
    if censoring is not None:
        result["censoring_class"] = censoring
    raise _Rejected()


class Solver(Protocol):
    """What ``client.py`` calls, in order: ``annotate`` (fixed record fields),
    ``accept`` (check and parse the Phase A body; returns the prepared
    challenge, or sets the outcome and raises ``_Rejected``), ``solve``,
    ``annotate_solve`` (record fields taken from the solve metrics) and
    ``phase_b_body`` (the body after ``handle|``). ``start``, ``close`` and
    ``lifecycle_summary`` (the ``LIFECYCLE_START``/``LIFECYCLE`` stderr lines)
    bracket the run."""

    name: str     # canonical solver name, the record's ``backend``
    arm: str      # the record's ``arm``: "vdf" or "pow"
    workers: int  # the record's ``pow_solver_workers`` and ``workers_requested``

    def annotate(self, result: dict) -> None: ...

    def accept(self, handle: str, body: str, result: dict) -> Any: ...

    def solve(self, prepared: Any, deadline: float,
              cancel: Optional[CancellationToken]) -> SolveResult: ...

    def annotate_solve(self, result: dict, metrics: dict) -> None: ...

    def phase_b_body(self, prepared: Any, payload: bytes) -> str: ...

    def start(self) -> None: ...

    def close(self) -> None: ...

    def lifecycle_summary(self) -> dict: ...
