"""Experiment 1-3 readers accept both client schemas (F-04).

For src.dos.vdf_client rows (which always carry "T") every accessor returns what
the readers computed before; split-client PoW rows report work_param and null
VDF durations.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]
                       / "experiments" / "scripts" / "vdf"))

from client_records import fmt, issued_difficulty, present  # noqa: E402


def test_vdf_client_rows_read_as_before():
    for row in ({"T": 5000}, {"T": None}, {"T": 0}):
        assert issued_difficulty(row) == row.get("T", row.get("difficulty_t", ""))
        assert issued_difficulty(row, None) == row.get("T")


def test_split_client_rows():
    vdf = {"schema_family": "split-client", "arm": "vdf", "T": 5000, "work_param": 5000}
    pow_ = {"schema_family": "split-client", "arm": "pow", "T": None, "work_param": 74831,
            "eval_duration_s": None}
    assert issued_difficulty(vdf) == 5000 and issued_difficulty(pow_) == 74831
    assert issued_difficulty(dict(pow_, work_param=None), None) is None


def test_null_safe_helpers():
    assert present([0.5, None, 0.25]) == [0.5, 0.25]
    assert fmt(0.1234567) == "0.123457" and fmt(None) == ""
