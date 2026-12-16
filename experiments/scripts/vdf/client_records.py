"""Client-record accessors shared by the Experiment 1-3 readers (F-04).

The readers accept both client schemas: ``src.dos.vdf_client`` rows (the
frozen experiments) and ``split-client`` v1 rows from ``src.split_client``. For
vdf_client rows every accessor returns exactly what the readers read before.
A split-client VDF row carries the same fields. A split-client PoW row has
``T``, ``eval_duration_s`` and ``proof_duration_s`` null and reports its issued
difficulty (VDF-squaring units) in ``work_param``.
"""


def issued_difficulty(rec, default=""):
    """``T`` for VDF rows; ``work_param`` for PoW rows of the split-client schema."""
    if rec.get("schema_family") == "split-client" and rec.get("arm") != "vdf":
        return rec.get("work_param")
    return rec.get("T", rec.get("difficulty_t", default))


def present(values):
    """The values that are not null (PoW rows have no eval/proof durations)."""
    return [v for v in values if v is not None]


def fmt(value, spec=".6f"):
    """``format(value, spec)``, or an empty cell for a null value."""
    return "" if value is None else format(value, spec)
