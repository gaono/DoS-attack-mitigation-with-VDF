"""The per-solve CPU fields of a split-client row (owner decision 2 of 2026-11-12; A44).

``solve_sched_cpu_start`` and ``solve_sched_cpu_end``: for each solver worker of the solve, by
worker index, the CPU (libc ``sched_getcpu``, ``src.pow.sched_cpu``) the worker was on when its
part of the solve started and when it ended. The worker reads it itself: the VDF worker before
its timers start and after they stop, an Equi-X worker before its nonce-striding job and after
it (for a worker stopped by another worker's solution: at its stop). A VDF row has one entry,
an Equi-X row one per worker; ``backend_metrics.winner_worker`` indexes the winner.

Both fields are null in a row without a completed solver report: no solve, a VDF solve ended
by its deadline or a cancel (its worker is killed and reports nothing), and a backend that
records no CPU (Hashcash). An entry is null for a worker that did not report.
"""

ROW_FIELDS = ("solve_sched_cpu_start", "solve_sched_cpu_end")
METRIC_KEYS = ("sched_cpu_start_per_worker", "sched_cpu_end_per_worker")


def defaults():
    return {field: None for field in ROW_FIELDS}


def annotate_row(result, metrics):
    """Copy the backend's per-worker lists into the row's two fields (null when absent)."""
    for field, key in zip(ROW_FIELDS, METRIC_KEYS):
        value = metrics.get(key)
        result[field] = list(value) if isinstance(value, (list, tuple)) else None
