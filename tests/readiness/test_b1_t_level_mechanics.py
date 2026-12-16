"""B1 (batch item W4, overrides 2 and 5): the T-level mechanics C2 wires into schema 7.

experiments/seed/lib/seed_arms.py reads a measurement record (schema seed-t-level-record v1: c_ref,
the per-squaring time of the fastest evaluator on the campaign host; c_client, the client's; the L2
equal-time point) and derives the levels L0 = 5,000 and Lk = round half up(target_s / c_ref) for
5 / 10 / 20 s, never a hard-coded laptop value. It checks the L2 equal-time gate (3 %, EQT-1), the
per-level attacker k sets (k = 8 only at L1-L3) and the per-level solve timeouts, and gives the
run_manifest entries that record a run's level. experiments/seed/validation/validate_seed_run.py
attributes each request that lost its token: eval_bound when issue + eval > the token's expiry,
else proof_bound (VDF), solve_bound (PoW).
"""
import json
import os
import sys
from fractions import Fraction

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
SEED_DIR = os.path.join(PROJECT_ROOT, "experiments", "seed")
for _sub in ("lib", "validation"):
    if os.path.join(SEED_DIR, _sub) not in sys.path:
        sys.path.insert(0, os.path.join(SEED_DIR, _sub))

import seed_arms  # noqa: E402
import validate_seed_run as vsr  # noqa: E402
import src.dos.detection_server as ds  # noqa: E402

RECORD = {
    "schema": "seed-t-level-record",
    "schema_version": 1,
    "record_id": "t-levels-fixture-1",
    "host_fingerprint": "ab" * 32,
    "measured_utc": "20261026T120000Z",
    "c_ref_s_per_squaring": "0.000001",
    "c_ref_evaluator": "gmpy2",
    "c_client_s_per_squaring": "0.000004",
    "c_client_evaluator": "library",
    "equal_time": {
        "level": "L2", "t": 10_000_000, "vdf_eval_mean_s": "40", "vdf_eval_n": 20,
        "pow": {"hashcash": {"mean_s": "40.8", "n": 30}, "equix": {"mean_s": "39.5", "n": 30}},
    },
}
LEVELS = {"L0": 10_000, "L1": 5_000_000, "L2": 10_000_000, "L3": 20_000_000}


def _write(tmp_path, doc, name="t_levels.json"):
    path = tmp_path / name
    path.write_text(json.dumps(doc))
    return str(path)


def _edited(**changes):
    doc = json.loads(json.dumps(RECORD))
    for key, value in changes.items():
        if value is None:
            doc.pop(key)
        else:
            doc[key] = value
    return doc


# --------------------------------------------------------------------------- the record and the levels

def test_the_seed_tooling_spells_out_the_servers_max_base_t():
    assert seed_arms.MAX_BASE_T == ds.MAX_BASE_T == 50_000_000


def test_levels_derive_from_a_fixture_record(tmp_path):
    record = seed_arms.read_t_level_record(_write(tmp_path, RECORD))
    assert record["_sha256"] == __import__("hashlib").sha256(
        (tmp_path / "t_levels.json").read_bytes()).hexdigest()
    assert seed_arms.derive_t_levels(record) == LEVELS
    assert seed_arms.T_LEVELS == ("L0", "L1", "L2", "L3")


def test_levels_round_half_up_in_exact_arithmetic(tmp_path):
    # c_ref = 0.000128: 5 / c_ref = 39,062.5 exactly (banker's rounding would give 39,062)
    record = seed_arms.read_t_level_record(_write(tmp_path, _edited(
        c_ref_s_per_squaring="0.000128", c_client_s_per_squaring="0.000128",
        equal_time={**RECORD["equal_time"], "t": 78_125})))
    assert seed_arms.derive_t_levels(record) == {"L0": 10_000, "L1": 39_063, "L2": 78_125, "L3": 156_250}


@pytest.mark.parametrize("c_ref,reason", [
    ("0.0000003", "MAX_BASE_T"),            # L3 = 66,666,667 > 50,000,000
    ("0.002", "strictly increasing"),        # L1 = 2,500 <= L0 = 5,000
])
def test_levels_the_servers_cannot_run_are_refused(tmp_path, c_ref, reason):
    record = seed_arms.read_t_level_record(_write(tmp_path, _edited(
        c_ref_s_per_squaring=c_ref, c_client_s_per_squaring="0.01")))
    with pytest.raises(seed_arms.ArmConfigError, match=reason):
        seed_arms.derive_t_levels(record)


@pytest.mark.parametrize("change,reason", [
    ({"schema": "other"}, "seed-t-level-record"),
    ({"schema_version": 2}, "schema_version"),
    ({"record_id": ""}, "record_id"),
    ({"host_fingerprint": "xyz"}, "host_fingerprint"),
    ({"measured_utc": "2026-10-26"}, "measured_utc"),
    ({"c_ref_s_per_squaring": 0.000001}, "decimal string"),
    ({"c_ref_s_per_squaring": "0"}, "positive"),
    ({"c_client_s_per_squaring": "-1"}, "positive"),
    ({"c_client_s_per_squaring": "0.0000005"}, "fastest"),
    ({"c_ref_evaluator": ""}, "c_ref_evaluator"),
    ({"equal_time": None}, "lacks"),
    ({"surprise": 1}, "unknown"),
])
def test_a_malformed_record_is_refused(tmp_path, change, reason):
    doc = json.loads(json.dumps(RECORD))
    for key, value in change.items():
        if value is None:
            doc.pop(key)
        else:
            doc[key] = value
    with pytest.raises(seed_arms.ArmConfigError, match=reason):
        seed_arms.read_t_level_record(_write(tmp_path, doc))


def test_a_record_with_a_duplicate_key_is_refused(tmp_path):
    text = json.dumps(RECORD)
    path = tmp_path / "dup.json"
    path.write_text(text[:-1] + ', "record_id": "again"}')
    with pytest.raises(seed_arms.ArmConfigError, match="duplicate"):
        seed_arms.read_t_level_record(str(path))


# --------------------------------------------------------------------------- the L2 equal-time gate

def test_the_equal_time_gate_passes_within_three_percent(tmp_path):
    record = seed_arms.read_t_level_record(_write(tmp_path, RECORD))
    gate = seed_arms.equal_time_gate(record, LEVELS)
    assert gate["passed"] is True and gate["problems"] == []
    assert gate["level"] == "L2" and gate["t"] == 10_000_000
    assert gate["relative_errors"] == {"equix": "0.012500", "hashcash": "0.020000"}
    assert seed_arms.EQUAL_TIME_TOLERANCE == Fraction(3, 100)
    for level in seed_arms.T_LEVELS:
        assert seed_arms.level_refusal(level, gate) is None


@pytest.mark.parametrize("equal_time,problem", [
    ({"pow": {"hashcash": {"mean_s": "41.3", "n": 30}}}, "hashcash"),       # 3.25 %
    ({"t": 9_999_999}, "not the derived L2 T"),
    ({"vdf_eval_n": 19}, "vdf_eval_n"),
    ({"pow": {"equix": {"mean_s": "40", "n": 29}}}, "equix"),
])
def test_a_failed_gate_is_reported_and_refuses_no_level(tmp_path, equal_time, problem):
    """Owner decision B2 (a) (2026-11-11): the L2 equal-time result is reported information
    (value, tolerance, pass/fail). A failed gate still fails as before, and refuses no level:
    L1-L3 are allowed. Only a level that is not one of T_LEVELS is refused."""
    record = seed_arms.read_t_level_record(_write(tmp_path, _edited(
        equal_time={**RECORD["equal_time"], **equal_time})))
    gate = seed_arms.equal_time_gate(record, LEVELS)
    assert gate["passed"] is False and any(problem in p for p in gate["problems"])
    for level in seed_arms.T_LEVELS:
        assert seed_arms.level_refusal(level, gate) is None
    assert "unknown level" in seed_arms.level_refusal("L4", gate)
    info = seed_arms.equal_time_information(gate)
    assert info == {"level": "L2", "t": gate["t"], "tolerance": "0.030000",
                    "relative_errors": gate["relative_errors"],
                    "max_relative_error": gate["max_relative_error"],
                    "passed": False, "problems": gate["problems"]}
    items = dict(seed_arms.t_level_manifest_items(record, LEVELS, "L3", gate))
    assert (items["equal_time_gate"], items["equal_time_max_relative_error"],
            items["equal_time_tolerance"]) == ("fail", gate["max_relative_error"], "0.030000")


def test_job_594s_l2_result_is_reported_and_l1_to_l3_stay_allowed(tmp_path):
    """The case behind owner decision B2 (a): R7's first record (job 594) measured Equi-X
    31.276779803636998 s against a VDF eval of 19.58160742239561 s at L2, 59.7 % apart."""
    record = seed_arms.read_t_level_record(_write(tmp_path, _edited(equal_time={
        **RECORD["equal_time"], "vdf_eval_mean_s": "19.58160742239561",
        "pow": {"equix": {"mean_s": "31.276779803636998", "n": 30}}})))
    gate = seed_arms.equal_time_gate(record, LEVELS)
    assert gate["problems"] == ["equix: |PoW - VDF| / VDF = 0.597253 > 0.030000"]
    info = seed_arms.equal_time_information(gate)
    assert (info["max_relative_error"], info["tolerance"], info["passed"]) == (
        "0.597253", "0.030000", False)
    assert [seed_arms.level_refusal(level, gate) for level in seed_arms.T_LEVELS] == [None] * 4


# --------------------------------------------------------------------------- k sets, timeouts, items

def test_k_eight_is_allowed_only_at_l1_to_l3():
    seed_arms.check_level_k_sets({"L0": [1, 2, 4], "L1": [1, 2, 4, 8], "L2": [1, 2, 4, 8],
                                  "L3": [1, 2, 4, 8]})
    with pytest.raises(seed_arms.ArmConfigError, match="k = 8 only at L1-L3"):
        seed_arms.check_level_k_sets({"L0": [1, 2, 4, 8], "L1": [1], "L2": [1], "L3": [1]})
    for bad in ({"L0": [1], "L1": [1], "L2": [1]}, {"L0": [], "L1": [1], "L2": [1], "L3": [1]},
                {"L0": [1, 1], "L1": [1], "L2": [1], "L3": [1]},
                {"L0": [1], "L1": [True], "L2": [1], "L3": [1]}):
        with pytest.raises(seed_arms.ArmConfigError):
            seed_arms.check_level_k_sets(bad)


def test_solve_timeouts_are_given_per_level():
    timeouts = {"L0": 180, "L1": 240.0, "L2": 300, "L3": 600}
    assert [seed_arms.solve_timeout_for_level(timeouts, lv) for lv in seed_arms.T_LEVELS] == \
        [180.0, 240.0, 300.0, 600.0]
    for bad in ({"L0": 180, "L1": 240, "L2": 300}, {**timeouts, "L1": 0}, {**timeouts, "L2": -5},
                {**timeouts, "L3": True}, {**timeouts, "L0": float("inf")}, {**timeouts, "L1": "240"}):
        with pytest.raises(seed_arms.ArmConfigError):
            seed_arms.solve_timeout_for_level(bad, "L0")


def test_a_runs_level_is_recorded_with_both_per_squaring_times(tmp_path):
    record = seed_arms.read_t_level_record(_write(tmp_path, RECORD))
    gate = seed_arms.equal_time_gate(record, LEVELS)
    items = seed_arms.t_level_manifest_items(record, LEVELS, "L2", gate)
    assert items == [
        ("t_level", "L2"), ("t_level_t", 10_000_000), ("t_levels", "10000,5000000,10000000,20000000"),
        ("t_level_record_id", "t-levels-fixture-1"), ("t_level_record_sha256", record["_sha256"]),
        ("c_ref_s_per_squaring", "0.000001"), ("c_ref_evaluator", "gmpy2"),
        ("c_client_s_per_squaring", "0.000004"), ("c_client_evaluator", "library"),
        ("equal_time_gate", "pass"), ("equal_time_max_relative_error", "0.020000"),
        ("equal_time_tolerance", "0.030000")]


# --------------------------------------------------------------------------- lockout attribution

def _row(arm="vdf", **kw):
    r = {"arm": arm, "outcome": "completed_denied", "handle_digest": "00" * 8, "T": 2_000_000,
         "issue_ts_wall": 1000.0, "token_ts_bucket": 199, "deadline_kind": "solve_timeout",
         "eval_duration_s": None, "proof_duration_s": None}
    r.update(kw)
    return r


def test_the_token_expires_where_both_servers_stop_accepting_it():
    # accepted while int(now) // E <= ts_bucket + (A - 1): dies at (ts_bucket + A) x E
    assert vsr.TOKEN_ACCEPTED_EPOCHS == 3
    assert vsr.token_expiry_wall(199, 5) == 1010


@pytest.mark.parametrize("eval_s,kind", [(10.5, "eval_bound"), (9.5, "proof_bound")])
def test_a_stale_vdf_rejection_is_eval_or_proof_bound_by_its_measured_eval(eval_s, kind):
    # issue 1000.0, expiry (199 + 3) x 5 = 1010: remaining life 10 s
    got = vsr.lockout_attribution(_row(eval_duration_s=eval_s, proof_duration_s=8.0),
                                  epoch_s=5, stale=True)
    assert got == {"kind": kind, "source": "measured", "eval_s": eval_s, "remaining_life_s": 10.0}


@pytest.mark.parametrize("c_client,kind", [("0.0000055", "eval_bound"), ("0.0000045", "proof_bound")])
def test_a_solve_abandoned_at_the_expiry_is_attributed_by_the_modelled_eval(c_client, kind):
    row = _row(outcome="abandoned_deadline", deadline_kind="token_expiry")
    got = vsr.lockout_attribution(row, epoch_s=5, stale=False, c_client=c_client)
    assert got["kind"] == kind and got["source"] == "model"
    assert got["eval_s"] == pytest.approx(2_000_000 * float(c_client))
    unattributed = vsr.lockout_attribution(row, epoch_s=5, stale=False)
    assert unattributed["kind"] == "unattributed" and unattributed["source"] is None


def test_a_pow_request_that_lost_its_token_is_solve_bound():
    got = vsr.lockout_attribution(_row(arm="pow", T=None), epoch_s=5, stale=True)
    assert got == {"kind": "solve_bound", "source": None, "eval_s": None, "remaining_life_s": 10.0}


@pytest.mark.parametrize("row,stale", [
    (_row(outcome="completed_redeemed"), False),
    (_row(outcome="abandoned_deadline", deadline_kind="solve_timeout"), False),
    (_row(), False),
    (_row(token_ts_bucket=None), True),
])
def test_a_request_that_kept_its_token_is_not_attributed(row, stale):
    assert vsr.lockout_attribution(row, epoch_s=5, stale=stale, c_client="0.000005") is None


def test_the_lockout_block_counts_attempts_redemptions_and_attributions():
    rows = [
        _row(outcome="completed_redeemed", handle_digest="01" * 8, eval_duration_s=1.0),
        _row(handle_digest="02" * 8, eval_duration_s=10.5),                    # stale, eval-bound
        _row(handle_digest="03" * 8, eval_duration_s=9.5),                     # stale, proof-bound
        _row(outcome="abandoned_deadline", deadline_kind="token_expiry", handle_digest="04" * 8),
        _row(outcome="completed_granted", handle_digest=None, token_ts_bucket=None),
    ]
    block = vsr.lockout_block(rows, {"02" * 8, "03" * 8}, epoch_s=5, c_client="0.0000055")
    assert block == {
        "attempts": 4, "redeemed": 1, "lost_token": 3,
        "by_kind": {"eval_bound": 2, "proof_bound": 1},
        "by_source": {"measured": 2, "model": 1},
        "remaining_life_s": {"n": 4, "min": 10.0, "median": 10.0, "max": 10.0}}
