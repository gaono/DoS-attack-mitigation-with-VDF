"""Two findings of the quick audit of cad9c35 (2026-11-08), fixed in the validator and the
aggregator.

QA-03: a cut last record of server_logs/connections_end_sorted.csv added no reason code
(csv.DictReader reads a short record silently). The validator now VOIDs a file that does not
end with a newline or holds a record whose field count is not the header's
(SERVER_STREAM_MALFORMED), as a cut client JSONL (CLIENT_JSONL_MALFORMED) or verdict file
(VERDICTS_UNREADABLE) already was.

F-08: a defended run in which no legit request completed was VOID LIVENESS and left FPR-B,
which only pools VALID runs. Now a run whose legit requests were sent and none completed is
VALID (flagged LEGIT_ZERO_COMPLETIONS) and enters FPR-B with FPR-B = 1.0; a run in which no
legit request was sent stays VOID LIVENESS and is counted apart, explicitly, in the cell's
legit.zero_completion_runs."""

import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
for _path in (PROJECT_ROOT / "experiments" / "seed" / "validation",
              PROJECT_ROOT / "tests" / "experiments"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import aggregate_campaign as agg  # noqa: E402
import test_seed_aggregate_campaign as tagg  # noqa: E402
import test_seed_validator as tsv  # noqa: E402

vsr = tsv.vsr
_restore_validator_paths = tsv._restore_validator_paths     # make_run repoints the validator
END_CSV = ("server_logs", "connections_end_sorted.csv")
LEGIT = "legit-1"


@pytest.fixture(autouse=True)
def _quick(monkeypatch, tmp_path):
    monkeypatch.setattr(agg, "BOOTSTRAP_REPLICATES", 200)
    monkeypatch.setattr(agg, "REPO_ROOT", str(tmp_path))


def codes(out):
    return {v["reason_code"] for v in out["void_reasons"]}


def flag_codes(out):
    return {f["code"] for f in out["report"].get("flags", [])}


# --- QA-03 -------------------------------------------------------------------------------------

def cut_mid_last_record(path):
    """The audit probe's cut (measurement/q29/corrupt.py): the last record cut in its
    middle, no final newline."""
    data = path.read_bytes()
    body = data.rstrip(b"\n")
    start = body.rfind(b"\n") + 1
    last = body[start:]
    path.write_bytes(body[:start] + last[:len(last) // 2])


def test_the_fixture_run_is_valid_and_its_end_stream_is_whole(tmp_path):
    rd = tsv.make_run(tmp_path)
    assert vsr.csv_integrity_problem(str(rd.joinpath(*END_CSV))) is None
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


def test_a_truncated_last_record_of_the_end_stream_is_void(tmp_path):
    rd = tsv.make_run(tmp_path)
    cut_mid_last_record(rd.joinpath(*END_CSV))
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VOID"
    (detail,) = [v["detail"] for v in out["void_reasons"]
                 if v["reason_code"] == "SERVER_STREAM_MALFORMED"]
    assert "does not end with a newline" in detail


@pytest.mark.parametrize("keep", [1, 3])
def test_a_partial_final_record_with_its_newline_is_void(tmp_path, keep):
    """A last record with fewer fields than the header, though the file ends with a newline."""
    rd = tsv.make_run(tmp_path)
    path = rd.joinpath(*END_CSV)
    lines = path.read_text().splitlines()
    lines[-1] = ",".join(lines[-1].split(",")[:keep])
    path.write_text("\n".join(lines) + "\n")
    out = vsr.validate(str(rd), "attack")
    assert "SERVER_STREAM_MALFORMED" in codes(out), out["void_reasons"]
    assert any("fields, the header" in v["detail"] for v in out["void_reasons"]
               if v["reason_code"] == "SERVER_STREAM_MALFORMED")


def test_every_cut_point_inside_the_last_record_is_void(tmp_path):
    """The audit's sweep left half of its cut points undetected (E-MEA-016): every cut inside
    the last record, its final newline included, is VOID now."""
    rd = tsv.make_run(tmp_path)
    path = rd.joinpath(*END_CSV)
    data = path.read_bytes()
    start = data.rstrip(b"\r\n").rfind(b"\n") + 1
    for cut in range(start + 1, len(data)):
        path.write_bytes(data[:cut])
        assert vsr.csv_integrity_problem(str(path)) is not None, cut
    path.write_bytes(data[:start + 3])
    assert "SERVER_STREAM_MALFORMED" in codes(vsr.validate(str(rd), "attack"))


@pytest.mark.parametrize("text,whole", [
    (b"", True), (b"a,b,c\r\n", True), (b"a,b,c\r\n1,2,3\r\n", True), (b"a,b,c\n1,2,3\n", True),
    (b'a,b\r\n"x,y",2\r\n', True), (b"a,b,c\r\n1,2,3\r\n4,5", False),
    (b"a,b,c\r\n1,2,3\r", False), (b"a,b,c\r\n1,2\r\n", False), (b"a,b,c", False)])
def test_csv_integrity_problem(tmp_path, text, whole):
    path = tmp_path / "f.csv"
    path.write_bytes(text)
    assert (vsr.csv_integrity_problem(str(path)) is None) == whole


# --- F-08: the validator -----------------------------------------------------------------------

def denied(n=tsv.LEGIT_N, arm="vdf"):
    return [tsv.row(arm, "completed_denied", i=i) for i in range(n)]


@pytest.mark.parametrize("arm", ["vdf", "hashcash", "equix"])
def test_a_run_whose_legit_requests_all_failed_is_valid_with_fpr_b_one(tmp_path, arm):
    out = vsr.validate(str(tsv.make_run(tmp_path, arm, legit=denied(arm=arm))), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert "LEGIT_ZERO_COMPLETIONS" in flag_codes(out)
    assert out["report"]["liveness"]["legit_completed"] == 0
    assert out["report"]["liveness"]["legit_sent"] == tsv.LEGIT_N
    (host,) = [h for h in out["report"]["hosts"] if h["host"] == LEGIT]
    assert host["false_positive"] == {"metric": "FPR-B", "events": tsv.LEGIT_N,
                                      "requests": tsv.LEGIT_N, "rate": 1.0}
    assert host["class"] == "DEGRADED"


def test_a_run_without_a_legit_request_sent_stays_void_liveness(tmp_path):
    out = vsr.validate(str(tsv.make_run(tmp_path, legit=[])), "attack")
    assert "LIVENESS" in codes(out), out["void_reasons"]
    assert out["report"]["liveness"]["legit_sent"] == 0
    assert "LEGIT_ZERO_COMPLETIONS" not in flag_codes(out)


def test_a_run_with_a_legit_completion_reports_as_before(tmp_path):
    out = vsr.validate(str(tsv.make_run(tmp_path)), "attack")
    assert out["report"]["liveness"] == {"attacker_phase_a_issued": tsv.ATTACKER_N,
                                         "legit_completed": tsv.LEGIT_N}
    assert "LEGIT_ZERO_COMPLETIONS" not in flag_codes(out)


def test_attacker_liveness_still_voids_a_zero_completion_run(tmp_path):
    attackers = {"attacker-1-w1": [tsv.row("vdf", "completed_granted", i=i)
                                   for i in range(tsv.ATTACKER_N)]}
    out = vsr.validate(str(tsv.make_run(tmp_path, legit=denied(), attackers=attackers)),
                       "attack")
    assert "LIVENESS" in codes(out)


# --- F-08: the aggregator ----------------------------------------------------------------------

def test_a_zero_completion_run_enters_fpr_b_with_one(tmp_path):
    good = tagg.build(tmp_path, "a", run_idx=1)
    zero = tagg.build(tmp_path, "b", run_idx=2, legit=denied())
    cell = tagg.aggregate(tmp_path, [("vdf", 1, 1, good), ("vdf", 1, 2, zero)])["cells"][
        "vdf/k=1"]
    assert (cell["runs"]["valid"], cell["runs"]["void"]) == (2, 0)
    fpr_b = cell["legit"]["fpr_b"]["per_request"]
    good_events = tagg.hosts_of(tmp_path, good)[LEGIT]["false_positive"]["events"]
    assert (fpr_b["events"], fpr_b["trials"]) == (good_events + tsv.LEGIT_N, 2 * tsv.LEGIT_N)
    assert cell["legit"]["fpr_b"]["per_host_run"]["events"] == 1 + (good_events > 0)
    per_run = {r["run_dir"]: r for r in cell["runs"]["per_run"]}
    host = per_run[zero]["values"]["hosts"][LEGIT]
    assert host["fpr_b_events"] == host["requests"] == tsv.LEGIT_N
    assert per_run[zero]["flags"].get("LEGIT_ZERO_COMPLETIONS") == 1
    assert cell["legit"]["zero_completion_runs"] == {
        "in_fpr_b": {"runs": 1, "per_run": [{"run_dir": zero, "requests_sent": tsv.LEGIT_N,
                                             "fpr_b_events": tsv.LEGIT_N, "fpr_b": 1.0}]},
        "void_other": {"runs": 0, "by_code": {}},
        "no_legit_sent": {"runs": 0, "run_dirs": []}}


def test_a_run_without_a_legit_request_is_counted_explicitly(tmp_path):
    good = tagg.build(tmp_path, "a", run_idx=1)
    none = tagg.build(tmp_path, "b", run_idx=2, legit=[])
    cell = tagg.aggregate(tmp_path, [("vdf", 1, 1, good), ("vdf", 1, 2, none)])["cells"][
        "vdf/k=1"]
    assert (cell["runs"]["valid"], cell["runs"]["void"]) == (1, 1)
    assert cell["runs"]["void_reasons"]["LIVENESS"] == 1
    assert cell["legit"]["fpr_b"]["per_request"]["trials"] == tsv.LEGIT_N
    zero = cell["legit"]["zero_completion_runs"]
    assert zero["no_legit_sent"] == {"runs": 1, "run_dirs": [none]}
    assert zero["in_fpr_b"]["runs"] == 0 and zero["void_other"]["runs"] == 0


def test_a_zero_completion_run_void_for_another_code_is_counted(tmp_path):
    good = tagg.build(tmp_path, "a", run_idx=1)
    bad = tagg.build(tmp_path, "b", run_idx=2, legit=denied(), manifest={"base_t": "6000"})
    cell = tagg.aggregate(tmp_path, [("vdf", 1, 1, good), ("vdf", 1, 2, bad)])["cells"][
        "vdf/k=1"]
    zero = cell["legit"]["zero_completion_runs"]
    assert zero["void_other"]["runs"] == 1 and zero["void_other"]["by_code"]["BASE_T"] == 1
    assert "LIVENESS" not in zero["void_other"]["by_code"]
    assert zero["in_fpr_b"]["runs"] == 0 and zero["no_legit_sent"]["runs"] == 0


def test_a_cell_without_zero_completion_runs_has_no_block(tmp_path):
    good = tagg.build(tmp_path, "a", run_idx=1)
    cell = tagg.aggregate(tmp_path, [("vdf", 1, 1, good)])["cells"]["vdf/k=1"]
    assert "zero_completion_runs" not in cell["legit"]
