"""experiments/seed/validation/reduction_factor.py: the Reduction Factor of owner decision D-A3.

RF = the attacker's measured successful throughput in a VALID defense-off run of the VDF arm
divided by the one in a VALID defended run of the same k, campaign manifest, profile and
pinned timeline. Synthetic validator results and synthetic run directories only: no RF of a
real run is computed (every current run is VOID).
"""

import json
import math
import pathlib
import re
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(SEED_DIR / "validation"))
sys.path.insert(0, str(HERE))

import reduction_factor as rf  # noqa: E402
import test_seed_validator as tsv  # noqa: E402

# make_run points the validator at its scratch calibration set: restore its defaults
_restore_validator_paths = tsv._restore_validator_paths


def manifest(**over):
    m = {"arm": "vdf", "defense": "off", "attacker_k": "2", "run_idx": "1",
         "campaign_manifest_version": "7", "campaign_manifest_sha256": "a" * 64,
         "campaign_profile": "campaign"}
    m.update({key: f"value-of-{key}" for key in rf.TIMELINE_KEYS})
    m.update(over)
    return {k: v for k, v in m.items() if v is not None}


def result(successes, span, status="RUN_VALID"):
    return {"structured_status": status,
            "report": {"attacker_throughput": {"successes": successes, "span_s": span}}}


OFF, DEFENDED = manifest(), manifest(defense="on")


def test_the_rf_is_the_ratio_of_the_measured_throughputs():
    out = rf.reduction_factor(result(800, 4.0), OFF, result(20, 400.0), DEFENDED)
    assert out["reduction_factor"] == pytest.approx((800 / 4.0) / (20 / 400.0))
    assert out["defense_off"]["successes_per_s"] == 200.0
    assert out["defended"]["successes_per_s"] == 0.05
    assert (out["attacker_k"], out["campaign_profile"]) == ("2", "campaign")


def test_a_defended_run_of_another_arm_is_reported_by_arm():
    with pytest.raises(rf.ReductionFactorError) as info:      # D3 (a): no cross-arm RF
        rf.reduction_factor(result(10, 1.0), OFF, result(5, 1.0), manifest(
            arm="hashcash", defense="on"))
    assert info.value.code == "RF_CROSS_ARM"


@pytest.mark.parametrize("off_out,off_m,def_out,def_m,code", [
    (result(1, 1.0, "RUN_VOID"), OFF, result(1, 1.0), DEFENDED, "RF_RUN_VOID"),
    (result(1, 1.0), OFF, result(1, 1.0, "RUN_VOID"), DEFENDED, "RF_RUN_VOID"),
    (result(1, 1.0), manifest(defense="on"), result(1, 1.0), DEFENDED, "RF_NOT_BASELINE"),
    (result(1, 1.0), manifest(arm="hashcash"), result(1, 1.0), DEFENDED, "RF_CROSS_ARM"),
    (result(1, 1.0), OFF, result(1, 1.0), manifest(defense="off"), "RF_NOT_DEFENDED"),
    (result(1, 1.0), OFF, result(1, 1.0), manifest(defense=None), "RF_NOT_DEFENDED"),
    (result(1, 1.0), OFF, result(1, 1.0), manifest(defense="on", attacker_k="4"),
     "RF_K_MISMATCH"),
    (result(1, 1.0), OFF, result(1, 1.0), manifest(defense="on",
                                                   campaign_manifest_sha256="b" * 64),
     "RF_MANIFEST_MISMATCH"),
    (result(1, 1.0), OFF, result(1, 1.0), manifest(defense="on", campaign_manifest_version="6"),
     "RF_MANIFEST_MISMATCH"),
    (result(1, 1.0), OFF, result(1, 1.0), manifest(defense="on", campaign_profile="smoke"),
     "RF_PROFILE_MISMATCH"),
    (result(1, 1.0), OFF, result(1, 1.0), manifest(defense="on", window_b_sec="60"),
     "RF_DURATION_MISMATCH"),
    (result(1, 1.0), OFF, result(1, 1.0), manifest(defense="on", attacker_count=None),
     "RF_DURATION_MISMATCH"),
    (result(1, None), OFF, result(1, 1.0), DEFENDED, "RF_SPAN_INVALID"),
    (result(1, 1.0), OFF, result(1, 0.0), DEFENDED, "RF_SPAN_INVALID"),
    (result(1, 1.0), OFF, result(1, float("nan")), DEFENDED, "RF_SPAN_INVALID"),
    (result(1, 1.0), OFF, result(0, 5.0), DEFENDED, "RF_UNDEFINED"),
])
def test_every_refusal_has_its_code_and_never_an_infinite_rf(off_out, off_m, def_out, def_m,
                                                             code):
    with pytest.raises(rf.ReductionFactorError) as info:
        rf.reduction_factor(off_out, off_m, def_out, def_m)
    assert info.value.code == code


def test_an_infinite_rf_only_where_the_aggregate_asks_for_it():
    """AGG-6 (owner, 2026-10-18): with allow_infinite (the aggregate's pairs) a defended run
    that served no attacker request gives RF = inf when its defense-off run served some;
    without it the refusal stays (RF_UNDEFINED, above), and 0 / 0 is refused either way."""
    got = rf.reduction_factor(result(1, 1.0), OFF, result(0, 5.0), DEFENDED,
                              allow_infinite=True)
    assert math.isinf(got["reduction_factor"]) and got["defended"]["successes_per_s"] == 0.0
    with pytest.raises(rf.ReductionFactorError) as info:
        rf.reduction_factor(result(0, 1.0), OFF, result(0, 5.0), DEFENDED, allow_infinite=True)
    assert info.value.code == "RF_UNDEFINED"


def test_no_request_count_is_written_in_the_module():
    source = (SEED_DIR / "validation" / "reduction_factor.py").read_text()
    assert "400" not in source
    assert not re.search(r"ATTACKER_REQUESTS|\* *2\b", source)


def _timed_rows(outcome, n, start, step):
    return [tsv.row("vdf", outcome, i=i, issue_ts_wall=start + i * step,
                    terminal_ts_wall=start + i * step + step / 2) for i in range(n)]


def _runs(tmp_path):
    """A VALID defense-off run (every request granted within 4 s) and a VALID defended run
    (every request solved within 400 s) of the same k, built by the validator's fixture."""
    n = tsv.ATTACKER_N
    off = tsv.make_run(tmp_path / "off", defense="off",
                       attackers={"attacker-1-w1": _timed_rows("completed_granted", n, 100.0,
                                                               4.0 / n)})
    defended = tsv.make_run(tmp_path / "defended", attackers={
        "attacker-1-w1": _timed_rows("completed_redeemed", n, 100.0, 400.0 / n)})
    return off, defended


def test_the_rf_of_two_synthetic_runs_is_computed_from_their_rows(tmp_path):
    (tmp_path / "off").mkdir()
    (tmp_path / "defended").mkdir()
    off, defended = _runs(tmp_path)
    out = rf.compute(str(off), str(defended))
    span_off = 4.0 - 4.0 / tsv.ATTACKER_N / 2
    span_def = 400.0 - 400.0 / tsv.ATTACKER_N / 2
    assert out["defense_off"]["span_s"] == pytest.approx(span_off)
    assert out["defended"]["span_s"] == pytest.approx(span_def)
    assert out["reduction_factor"] == pytest.approx(span_def / span_off)


def test_the_rf_reports_each_attacker_hosts_throughput_beside_the_pooled_one(tmp_path):
    """C7b (E13): with two attacker hosts the RF stays pooled over them, and each host's
    throughput (its own span) is reported beside it. TOPO-02 (owner, 2026-10-19): a span is
    the mean of the processes' active windows, so attacker-2's later start (2 s on the
    defense-off side) and attacker-2's earlier end (on the defended side) are no attack time;
    the first start to the last end stays as wall_span_s (before 2026-10-19 it was the span)."""
    n = tsv.ATTACKER_N
    for d in ("off", "defended"):
        (tmp_path / d).mkdir()
    off = tsv.multi_run(tmp_path / "off", defense="off", attackers={
        "attacker-1-w1": _timed_rows("completed_granted", n, 100.0, 4.0 / n),
        "attacker-2-w1": _timed_rows("completed_granted", n, 102.0, 4.0 / n)})
    defended = tsv.multi_run(tmp_path / "defended", attackers={
        "attacker-1-w1": _timed_rows("completed_redeemed", n, 100.0, 400.0 / n),
        "attacker-2-w1": _timed_rows("completed_redeemed", n, 100.0, 200.0 / n)})
    out = rf.compute(str(off), str(defended))
    for label in ("defense_off", "defended"):
        hosts = out[label]["hosts"]
        assert set(hosts) == {"attacker-1", "attacker-2"}
        assert sum(h["successes"] for h in hosts.values()) == out[label]["successes"]
    assert out["defended"]["hosts"]["attacker-2"]["span_s"] == pytest.approx(200.0 - 200.0 / n / 2)
    # the mean of the two processes' windows, 400 s and 200 s
    assert out["defended"]["span_s"] == pytest.approx(300.0 - 300.0 / n / 2)
    assert out["defense_off"]["span_s"] == pytest.approx(4.0 - 4.0 / n / 2)
    defended = tsv.vsr.validate(str(tmp_path / "defended" / "run"), "attack")
    off_out = tsv.vsr.validate(str(tmp_path / "off" / "run"), "attack")
    assert defended["report"]["attacker_throughput"]["wall_span_s"] == \
        pytest.approx(400.0 - 400.0 / n / 2)
    assert off_out["report"]["attacker_throughput"]["wall_span_s"] == \
        pytest.approx(6.0 - 4.0 / n / 2)


def test_the_rf_counts_no_attacker_launch_stagger_as_attack_time(tmp_path):
    """TOPO-02 (owner, 2026-10-19): the seeded random attacker starts stay, and the RF is
    computed over each attacker process's active window. A VDF defense-off run at k = 2 whose
    second process started 0.3 s after the first (every request granted within 0.2 s) against
    a defended run whose two processes ran 400 s each: the RF is the ratio of the active-window
    throughputs, about 2000; the first start to the last end (0.5 s on the defense-off side)
    gave about 800, 60 % low."""
    n = tsv.ATTACKER_N
    for d in ("off", "defended"):
        (tmp_path / d).mkdir()
    off = tsv.make_run(tmp_path / "off", k=2, defense="off", attackers={
        "attacker-1-w1": _timed_rows("completed_granted", n, 100.0, 0.2 / n),
        "attacker-1-w2": _timed_rows("completed_granted", n, 100.3, 0.2 / n)})
    defended = tsv.make_run(tmp_path / "defended", k=2, attackers={
        "attacker-1-w1": _timed_rows("completed_redeemed", n, 100.0, 400.0 / n),
        "attacker-1-w2": _timed_rows("completed_redeemed", n, 100.0, 400.0 / n)})
    out = rf.compute(str(off), str(defended))
    window_off, window_def = 0.2 - 0.2 / n / 2, 400.0 - 400.0 / n / 2
    assert out["defense_off"]["span_s"] == pytest.approx(window_off)
    assert out["defended"]["span_s"] == pytest.approx(window_def)
    assert out["reduction_factor"] == pytest.approx(window_def / window_off)
    assert out["reduction_factor"] == pytest.approx(2000, rel=1e-3)
    host = out["defense_off"]["hosts"]["attacker-1"]
    assert host["span_s"] == pytest.approx(window_off)
    assert host["wall_span_s"] == pytest.approx(0.3 + window_off)


def test_out_writes_the_result_once_and_never_overwrites(tmp_path, capsys):
    """C7b (E13): --out PATH writes the computed result; an existing file is never
    overwritten (RF_OUT_EXISTS)."""
    (tmp_path / "off").mkdir()
    (tmp_path / "defended").mkdir()
    off, defended = _runs(tmp_path)
    path = tmp_path / "rf-k1.json"
    assert rf.main([str(off), str(defended), "--out", str(path)]) == 0
    assert json.loads(path.read_text()) == json.loads(capsys.readouterr().out)
    before = path.read_bytes()
    assert rf.main([str(off), str(defended), "--out", str(path)]) == 2
    assert json.loads(capsys.readouterr().out)["refused"] == "RF_OUT_EXISTS"
    assert path.read_bytes() == before


def test_the_rf_revalidates_and_ignores_valid_markers(tmp_path):
    (tmp_path / "off").mkdir()
    (tmp_path / "defended").mkdir()
    off, defended = _runs(tmp_path)
    (defended / "VALID").write_text("arm=vdf\n")
    (defended / "validation.json").write_text(json.dumps({"structured_status": "RUN_VALID"}))
    (defended / "phase_b_verdicts.jsonl").unlink()           # the defended run is now VOID
    with pytest.raises(rf.ReductionFactorError) as info:
        rf.compute(str(off), str(defended))
    assert info.value.code == "RF_RUN_VOID"
    assert rf.main([str(off), str(defended)]) == 2
