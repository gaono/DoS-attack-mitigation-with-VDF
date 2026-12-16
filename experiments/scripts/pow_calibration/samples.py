"""Raw calibration sample CSV writer and reader (plan sections 13.1, 15.1).

One row per timed probe sample. The file is created with ``x`` mode and only
ever appended to by the writer that created it; rows are never deleted or
rewritten. An infrastructure-invalid sample stays in the file with its
``validity`` label (section 15.1).
"""

import csv
import os

# Section 13.1 columns followed by the ``validity`` column section 15.1 requires
# on every row.
HEADER = ("sample_index", "phase", "attempts", "wall_s", "hashes_per_s", "cpu_s",
          "cpu_wall_ratio", "ts_monotonic", "ts_wall", "validity")
PHASES = ("warmup", "measured")
VALID = "valid"
INVALID_REASONS = ("wall_nonpositive", "missing_field", "affinity_mismatch",
                   "cpu_wall_ratio_low", "attempts_mismatch")
CPU_WALL_RATIO_MIN = 0.9
_INT_FIELDS = ("sample_index", "attempts")
_FLOAT_FIELDS = ("wall_s", "hashes_per_s", "cpu_s", "cpu_wall_ratio", "ts_monotonic", "ts_wall")


def classify_validity(row, *, requested_attempts, affinity_ok=True) -> str:
    """Return ``"valid"`` or ``"invalid:<reason>"`` using the exact taxonomy of 15.1."""
    for field in HEADER[:-1]:
        if row.get(field) is None:
            return "invalid:missing_field"
    if row["attempts"] != requested_attempts:
        return "invalid:attempts_mismatch"
    if not row["wall_s"] > 0:
        return "invalid:wall_nonpositive"
    if not affinity_ok:
        return "invalid:affinity_mismatch"
    if row["cpu_wall_ratio"] < CPU_WALL_RATIO_MIN:
        return "invalid:cpu_wall_ratio_low"
    return VALID


class SampleWriter:
    """Append-only CSV writer; refuses to overwrite an existing file."""

    def __init__(self, path):
        self.path = os.fspath(path)
        self._fh = open(self.path, "x", encoding="utf-8", newline="")
        self._writer = csv.writer(self._fh, lineterminator="\n")
        self._writer.writerow(HEADER)
        self._fh.flush()
        self.rows_written = 0

    def append(self, row) -> None:
        if set(row) != set(HEADER):
            raise ValueError(f"row keys {sorted(row)} differ from the header")
        if row["phase"] not in PHASES:
            raise ValueError(f"unknown phase {row['phase']!r}")
        validity = row["validity"]
        if validity != VALID and validity not in {f"invalid:{r}" for r in INVALID_REASONS}:
            raise ValueError(f"unknown validity {validity!r}")
        self._writer.writerow(["" if row[f] is None else
                               (repr(row[f]) if isinstance(row[f], float) else row[f])
                               for f in HEADER])
        self._fh.flush()
        os.fsync(self._fh.fileno())
        self.rows_written += 1

    def close(self) -> None:
        if not self._fh.closed:
            self._fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def read_samples(path) -> list:
    """Parse a raw-sample CSV; raises ``ValueError`` on any malformed content."""
    with open(path, "r", encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        try:
            header = tuple(next(reader))
        except StopIteration:
            raise ValueError("raw-sample CSV is empty")
        if header != HEADER:
            raise ValueError(f"unexpected raw-sample header {header}")
        rows = []
        for line_no, fields in enumerate(reader, start=2):
            if len(fields) != len(HEADER):
                raise ValueError(f"line {line_no}: expected {len(HEADER)} columns")
            row = dict(zip(HEADER, fields))
            try:
                for field in _INT_FIELDS:
                    row[field] = int(row[field]) if row[field] != "" else None
                for field in _FLOAT_FIELDS:
                    row[field] = float(row[field]) if row[field] != "" else None
            except ValueError as exc:
                raise ValueError(f"line {line_no}: {exc}")
            if row["phase"] not in PHASES:
                raise ValueError(f"line {line_no}: unknown phase {row['phase']!r}")
            rows.append(row)
    return rows
