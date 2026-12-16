"""The in-node record's path as the measured command sees it (owner decision D, 2026-11-05:
full IN_NODE_PROVENANCE). in_node.py exports SEED_IN_NODE_RECORD=<record dir>/in-node-<label>.json
to the command it launches (``--env`` of the container, as SEED_STEADY_WARMUP); the measuring
tools store that path in their own output (run_hash_rate, run_d1_stage, calibrate_pow_vs_vdf,
pow_equix_probe, effort_check, cores_vs_time), and the record writers carry it into the records
(make_record, e8_record, cores_vs_time_report) with the record's sha256, so the readers
(validate_record, e8_record, seed_arms.read_t_level_record) can open it and apply
in_node.provenance_problems. Standard library only: the tools import it inside the images.

Without the variable (a laptop or Docker run, or a tool run outside in_node) ``recorded()`` is
None and the tools write None.
"""

import os

ENV = "SEED_IN_NODE_RECORD"


def recorded(environ=None):
    """The in-node record path in_node.py exported, or None outside in_node."""
    environ = os.environ if environ is None else environ
    return environ.get(ENV) or None
