"""AUD-01 (O5 amended): a legit verdict the server decided valid and the client never got.

A legitimate Phase B request whose proof the server verified VALID, but whose verdict never
reached the client (a read timeout, EOF or socket error in verdict_recv: src/split_client/
client.py with src/pow/client.classify_exception), is a delivery failure. The validator
matches it 1:1 with its verdict row by (source IP, handle_digest): it is one FPR-B event, the
run stays VALID (report delivery_failure_count, flag DELIVERY_FAILURE), and the aggregate
carries the count per cell, host, cohort and arm. Before the fix such a run was VOID
(CLIENT_SERVER_COUNT_MISMATCH, CLIENT_VERDICT_MISMATCH, HOST_VERDICT_MISMATCH).

Every other disagreement between the client rows and the server's records VOIDs the run as
before: UNCHANGED pins the void codes the validator gave at f21c967, arm by arm. A Phase A
reply lost after the server decided stays VOID too: the client row of a lost challenge or
grant carries no identifier the server's records share.

Runs come from test_seed_validator.make_run (RUN_VALID); a test edits only what it names. The
aggregator reads run directories relative to its REPO_ROOT, set here to tmp_path.
"""

import csv
import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(SEED_DIR / "validation"))
sys.path.insert(0, str(HERE))

import aggregate_campaign as agg  # noqa: E402
import test_seed_validator as tsv  # noqa: E402

# make_run points the validator at its scratch calibration set: restore its defaults
_restore_validator_paths = tsv._restore_validator_paths
vsr = tsv.vsr
ARMS = ("vdf", "hashcash", "equix")
LEGIT, ATTACKER = "legit-1", "attacker-1-w1"
LEGIT_IP, ATTACKER_IP = tsv.IPS["legit-1"], tsv.IPS["attacker-1"]
SPLIT_READ_TIMEOUT_S = 5.0      # src/dos/split_framing.py; the SEED render passes no other value
# the row src.split_client.client writes when the verdict of a proof it sent never arrives
LOST = {"outcome": "network_timeout", "phase": "verdict_recv",
        "censoring_class": "network_failure", "redeemed": False, "phase_b_close_ts": None}


@pytest.fixture(autouse=True)
def _quick(monkeypatch, tmp_path):
    monkeypatch.setattr(agg, "BOOTSTRAP_REPLICATES", 200)
    monkeypatch.setattr(agg, "REPO_ROOT", str(tmp_path))


def jsonl(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def client_rows(rd, proc=LEGIT):
    return jsonl(rd / "clients" / f"{proc}.jsonl")


def lose_verdict(rd, proc=LEGIT, **fields):
    """Make the last completed_redeemed row of ``proc`` the row the client writes when the
    verdict of its sent proof never arrives (LOST, the read timeout in its duration), with
    ``fields`` on top. The server's files are not touched. Returns the row and its line."""
    lost = {}

    def edit(rows):
        i = max(j for j, r in enumerate(rows) if r["outcome"] == "completed_redeemed")
        # the read timeout is in the row's duration and its wall-clock span (T1-K1)
        rows[i].update(LOST, total_duration_s=rows[i]["total_duration_s"] + SPLIT_READ_TIMEOUT_S,
                       terminal_ts_wall=rows[i]["terminal_ts_wall"] + SPLIT_READ_TIMEOUT_S)
        rows[i].update(fields)
        lost.update(rows[i], line=i + 1)
    tsv.edit_jsonl(rd / "clients" / f"{proc}.jsonl", edit)
    return lost


def edit_verdicts(rd, fn):
    tsv.edit_jsonl(rd / "phase_b_verdicts.jsonl", fn)


def verdicts_of(rd, digest):
    return [v for v in jsonl(rd / "phase_b_verdicts.jsonl") if v["handle_digest"] == digest]


def drop_verdict(rd, digest):
    edit_verdicts(rd, lambda rows: rows.remove(next(r for r in rows
                                                    if r["handle_digest"] == digest)))


def copy_verdict(rd, digest, **fields):
    """Append a copy of ``digest``'s verdict row with ``fields``; a run-local VDF row gets a
    connection_id of its own (one verdict row per connection)."""
    def edit(rows):
        new = dict(next(r for r in rows if r["handle_digest"] == digest), **fields)
        if "connection_id" in new:
            new["connection_id"] = max(r["connection_id"] for r in rows) + 1
        rows.append(new)
    edit_verdicts(rd, edit)


def invalid_fields(arm):
    """A verdict row's fields for a proof the server rejected."""
    if arm == "vdf":
        return {"result": "invalid", "verification": "failed",
                "failure_category": "verification", "reason": "proof_invalid"}
    return {"result": "invalid"}


def edit_final_metrics(rd, **delta):
    """Add ``delta`` to counters of the server's last metrics row."""
    path = rd / "metrics.csv"
    with open(path, newline="") as fh:
        reader = csv.DictReader(fh)
        header, rows = reader.fieldnames, list(reader)
    for key, d in delta.items():
        rows[-1][key] = str(int(rows[-1][key]) + d)
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, header)
        w.writeheader()
        w.writerows(rows)


def aggregate(tmp_path, entries):
    """The aggregate of one runs.json of (arm, k, run_idx, run_dir) entries."""
    path = tmp_path / "runs.json"
    path.write_text(json.dumps({"schema": "seed-comparison-runs/2", "experiment": "seed-comparison",
                                "runs": [{"arm": arm, "k": k, "run_idx": idx,
                                          "run_name": rel.split("/")[-1], "run_dir": rel,
                                          "added_utc": "2026-10-18T00:00:00Z"}
                                         for arm, k, idx, rel in entries]}))
    result, _experiments = agg.aggregate([str(path)], "campaign")
    return result


# --- the runs of every disagreement that stays VOID ---------------------------------------------

def success_without_verdict(tmp_path, arm):
    """A redemption whose verdict row is missing."""
    rd = tsv.make_run(tmp_path, arm)
    drop_verdict(rd, client_rows(rd)[-1]["handle_digest"])
    return rd


def verdict_without_request(tmp_path, arm):
    """A valid verdict row from legit-1's address for a handle no client row carries."""
    rd = tsv.make_run(tmp_path, arm)
    copy_verdict(rd, client_rows(rd)[-1]["handle_digest"], handle_digest="feedfacefeedface")
    return rd


def lost_without_verdict(tmp_path, arm):
    """A lost verdict whose verdict row is missing."""
    rd = tsv.make_run(tmp_path, arm)
    drop_verdict(rd, lose_verdict(rd)["handle_digest"])
    return rd


def lost_with_two_valid_verdicts(tmp_path, arm):
    rd = tsv.make_run(tmp_path, arm)
    copy_verdict(rd, lose_verdict(rd)["handle_digest"])
    return rd


def lost_with_a_valid_and_an_invalid_verdict(tmp_path, arm):
    rd = tsv.make_run(tmp_path, arm)
    copy_verdict(rd, lose_verdict(rd)["handle_digest"], **invalid_fields(arm))
    return rd


def lost_with_an_invalid_verdict_counted_as_a_success(tmp_path, arm):
    """VAL-06 (fix round item 28): the lost verdict's only row is invalid while the server's
    counters count the request as a success. With the counters at a failure instead, client and
    server agree the request was not served: VALID (test_a_lost_reply_to_a_rejected_proof...)."""
    rd = tsv.make_run(tmp_path, arm)
    digest = lose_verdict(rd)["handle_digest"]
    edit_verdicts(rd, lambda rows: next(r for r in rows if r["handle_digest"] == digest)
                  .update(invalid_fields(arm)))
    return rd


def lost_on_two_client_rows(tmp_path, arm):
    """Two client rows carry the lost request's handle (row 2 replaced by a copy of it)."""
    rd = tsv.make_run(tmp_path, arm)
    line = lose_verdict(rd)["line"]
    tsv.edit_jsonl(rd / "clients" / f"{LEGIT}.jsonl",
                   lambda rows: rows.__setitem__(1, dict(rows[line - 1])))
    return rd


def denied_but_valid(tmp_path, arm):
    """The client got Error (completed_denied) for a proof the server verified valid."""
    rd = tsv.make_run(tmp_path, arm)
    tsv.edit_jsonl(rd / "clients" / f"{LEGIT}.jsonl",
                   lambda rows: rows[-1].update(outcome="completed_denied"))
    return rd


def attacker_lost(tmp_path, arm):
    """An attacker's lost verdict: AUD-01 covers legitimate requests only."""
    rd = tsv.make_run(tmp_path, arm)
    lose_verdict(rd, ATTACKER)
    return rd


def lost_in_proof_send(tmp_path, arm):
    """The send of the proof failed: the server cannot hold the whole proof."""
    rd = tsv.make_run(tmp_path, arm)
    lose_verdict(rd, phase="proof_send")
    return rd


def lost_without_network_failure(tmp_path, arm):
    rd = tsv.make_run(tmp_path, arm)
    lose_verdict(rd, censoring_class=None)
    return rd


def lost_but_marked_redeemed(tmp_path, arm):
    rd = tsv.make_run(tmp_path, arm)
    lose_verdict(rd, redeemed=True)
    return rd


def lost_verdict_from_another_address(tmp_path, arm):
    """The lost request's only verdict row comes from the attacker host's address."""
    rd = tsv.make_run(tmp_path, arm)
    digest = lose_verdict(rd)["handle_digest"]
    edit_verdicts(rd, lambda rows: next(r for r in rows
                                        if r["handle_digest"] == digest).update(ip=ATTACKER_IP))
    return rd


def challenge_lost(tmp_path, arm):
    """The server challenged legit-1's last request (Challenged end row, issuance line); the
    challenge never reached the client, whose row is a Phase A read timeout without a handle."""
    n = tsv.LEGIT_N
    legit = ([tsv.row(arm, "completed_granted", i=0)]
             + [tsv.row(arm, "completed_redeemed", i=i) for i in range(1, n - 1)]
             + [tsv.row(arm, "network_timeout", i=n - 1, digest="ffff000000000009")])
    rd = tsv.make_run(tmp_path, arm, legit=legit)

    def edit(rows):
        for key in ("handle_digest", "T", "work_param", "intended_expected_hashes",
                    "attempts_total", "workers_requested", "workers_effective", "solve_wall_s",
                    "eval_duration_s"):
            rows[-1][key] = None
        rows[-1].update(backend_metrics={}, phase="challenge_recv", censoring_class=None)
    tsv.edit_jsonl(rd / "clients" / f"{LEGIT}.jsonl", edit)
    return rd


def grant_lost(tmp_path, arm):
    """The server granted legit-1's first request (Access Granted end row); the Welcome never
    reached the client."""
    rd = tsv.make_run(tmp_path, arm)
    tsv.edit_jsonl(rd / "clients" / f"{LEGIT}.jsonl", lambda rows: rows[0].update(
        outcome="network_timeout", phase="challenge_recv", censoring_class=None))
    return rd


BUILDERS = {f.__name__: f for f in (
    success_without_verdict, verdict_without_request, lost_without_verdict,
    lost_with_two_valid_verdicts, lost_with_a_valid_and_an_invalid_verdict,
    lost_with_an_invalid_verdict_counted_as_a_success, lost_on_two_client_rows, denied_but_valid, attacker_lost, lost_in_proof_send,
    lost_without_network_failure, lost_but_marked_redeemed, lost_verdict_from_another_address,
    challenge_lost, grant_lost)}
_COUNT, _VERDICT, _HOST = ("CLIENT_SERVER_COUNT_MISMATCH", "CLIENT_VERDICT_MISMATCH",
                           "HOST_VERDICT_MISMATCH")


def _every_arm(codes):
    return {arm: set(codes) for arm in ARMS}


# the void codes of each run at f21c967, before AUD-01's fix
UNCHANGED = {
    "attacker_lost": _every_arm({_COUNT, _VERDICT, _HOST}),
    "challenge_lost": _every_arm({"HOST_CHALLENGE_MISMATCH", "HOST_ISSUED_DIGEST_MISMATCH"}),
    "denied_but_valid": _every_arm({_COUNT, _VERDICT, _HOST}),
    "grant_lost": _every_arm({"HOST_GRANT_MISMATCH"}),
    "lost_but_marked_redeemed": _every_arm({_COUNT, _VERDICT, _HOST}),
    "lost_in_proof_send": _every_arm({_COUNT, _VERDICT, _HOST}),
    "lost_on_two_client_rows": _every_arm({_COUNT, _VERDICT, _HOST,
                                           "HOST_ISSUED_DIGEST_MISMATCH"}),
    "lost_verdict_from_another_address": _every_arm({_COUNT, _VERDICT, _HOST}),
    "lost_with_a_valid_and_an_invalid_verdict": _every_arm({_COUNT, _VERDICT, _HOST}),
    # VAL-06: checked at f21c967 too (the fix round's logs/381)
    "lost_with_an_invalid_verdict_counted_as_a_success": _every_arm({_COUNT}),
    "lost_with_two_valid_verdicts": _every_arm({_COUNT, _VERDICT, _HOST}),
    "lost_without_network_failure": _every_arm({_COUNT, _VERDICT, _HOST}),
    # a PoW verdict row carries no connection_id: only VDF compares Phase B attempts with rows
    "lost_without_verdict": {"vdf": {_COUNT, _HOST}, "hashcash": {_COUNT}, "equix": {_COUNT}},
    "success_without_verdict": _every_arm({_VERDICT, _HOST}),
    "verdict_without_request": _every_arm({_VERDICT, _HOST}),
}


# --- a lost legit verdict ---------------------------------------------------------------------

@pytest.mark.parametrize("arm", ARMS)
@pytest.mark.parametrize("outcome", ["network_timeout", "empty", "error"])
def test_a_lost_legit_verdict_is_one_fpr_b_event_and_the_run_stays_valid(tmp_path, arm,
                                                                         outcome):
    """AUD-01: the client's read of the verdict timed out, hit EOF or a socket error; the
    server's verdict row is valid and its counters count the success. Before the fix the run
    was VOID (CLIENT_SERVER_COUNT_MISMATCH, CLIENT_VERDICT_MISMATCH, HOST_VERDICT_MISMATCH)."""
    rd = tsv.make_run(tmp_path, arm)
    lost = lose_verdict(rd, outcome=outcome)
    assert [v["result"] for v in verdicts_of(rd, lost["handle_digest"])] == ["valid"]
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    host = tsv.hosts_of(out)["legit-1"]
    assert host["false_positive"] == {"metric": "FPR-B", "events": 1, "requests": tsv.LEGIT_N,
                                      "rate": 1 / tsv.LEGIT_N}
    assert (host["class"], host["failure_reasons"]) == ("DEGRADED", ["FPR_B"])
    assert host["client"]["unserved"] == {outcome: 1}
    assert host["delivery_failures"] == 1
    assert host["correlation"] == {"issued_equal": True, "verdicts_equal": True,
                                   "unmatched_client": 0, "unmatched_server": 0,
                                   "challenged_equal": True, "granted_equal": True}
    report = out["report"]
    assert report["delivery_failure_count"] == 1
    assert report["delivery_failures"] == [
        {"host": "legit-1", "ip": LEGIT_IP, "process": LEGIT, "line": lost["line"],
         "request_id": lost.get("request_id"), "handle_digest": lost["handle_digest"],
         "outcome": outcome}]
    assert report["security_outcome"]["fpr_b_events"] == 1
    assert report["reconciliation"]["status"] == "passed"
    assert report["reconciliation"]["delivery_failures"] == 1
    assert tsv.flag_codes(out) == {"DELIVERY_FAILURE"}


@pytest.mark.parametrize("arm", ARMS)
def test_the_aggregate_pools_a_lost_verdict_once_and_counts_it_per_arm(tmp_path, arm):
    """The VALID run is pooled: its delivery failure is one of the cell's FPR-B events and the
    cell, host and cohort blocks and the per-arm total count it."""
    base = tmp_path / "a"
    base.mkdir()
    rd = tsv.make_run(base, arm)
    lose_verdict(rd)
    out = aggregate(tmp_path, [(arm, 1, 1, rd.relative_to(tmp_path).as_posix())])
    cell = out["cells"][f"{arm}/k=1"]
    assert (cell["runs"]["valid"], cell["runs"]["void"]) == (1, 0)
    legit = cell["legit"]
    assert (legit["fpr_b"]["per_request"]["events"],
            legit["fpr_b"]["per_request"]["trials"]) == (1, tsv.LEGIT_N)
    assert legit["delivery_failure_count"] == 1
    assert legit["hosts"]["legit-1"]["delivery_failure_count"] == 1
    assert legit["cohorts"]["default"]["delivery_failure_count"] == 1
    assert cell["runs"]["per_run"][0]["values"]["delivery_failure_count"] == 1
    assert out["delivery_failure_count_by_arm"] == {arm: 1}


def test_failures_before_the_decision_and_a_lost_verdict_are_each_counted_once(tmp_path,
                                                                                monkeypatch):
    """No double count: a request the server never accepted (VALH-8: no server row), a solved
    challenge whose Phase B connect never reached the server and a lost verdict are three
    FPR-B events; only the lost verdict is a delivery failure."""
    original = tsv.server_streams

    def lose_the_last_legit_arrival(arm, clients, host_list):
        streams = original(arm, clients, host_list)
        ip = host_list["legit"][0]["ip"]
        lost = max((r for r in streams["starts"] if r[4] == ip), key=lambda r: r[2])[1]
        streams["starts"] = [r for r in streams["starts"] if r[1] != lost]
        streams["ends"] = [r for r in streams["ends"] if r[1] != lost]
        latest = max(range(len(streams["ends"])), key=lambda i: streams["ends"][i][2])
        streams["ends"][latest][2] = tsv.T0 + 9           # the fixture's memory window
        return streams

    monkeypatch.setattr(tsv, "server_streams", lose_the_last_legit_arrival)
    n = tsv.LEGIT_N
    legit = ([tsv.row("vdf", "completed_granted", i=0)]
             + [tsv.row("vdf", "completed_redeemed", i=i) for i in range(1, n - 2)]
             + [tsv.row("vdf", "network_timeout", i=n - 2, digest="eeee000000000008",
                        phase="connect", censoring_class="network_failure")]
             + [tsv.row("vdf", "network_timeout", i=n - 1)])
    base = tmp_path / "a"
    base.mkdir()
    rd = tsv.make_run(base, "vdf", legit=legit)
    lose_verdict(rd)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    host = tsv.hosts_of(out)["legit-1"]
    assert host["false_positive"]["events"] == 3
    assert host["client"]["unserved"] == {"network_timeout": 3}
    assert host["cost"]["fpr_a"]["never_seen"] == 1
    assert host["delivery_failures"] == out["report"]["delivery_failure_count"] == 1
    assert out["report"]["security_outcome"]["fpr_b_events"] == 3
    legit_block = aggregate(tmp_path, [("vdf", 1, 1, rd.relative_to(tmp_path).as_posix())])[
        "cells"]["vdf/k=1"]["legit"]
    assert (legit_block["fpr_b"]["per_request"]["events"],
            legit_block["fpr_b"]["per_request"]["trials"]) == (3, n)
    assert legit_block["delivery_failure_count"] == 1


@pytest.mark.parametrize("arm", ARMS)
def test_a_lost_reply_to_a_rejected_proof_is_no_delivery_failure(tmp_path, arm):
    """The server rejected the proof and its Error never arrived: the client's failure and
    the server's invalid verdict reconcile as before (VALID), one FPR-B event, no delivery
    failure."""
    rd = tsv.make_run(tmp_path, arm)
    digest = lose_verdict(rd)["handle_digest"]
    edit_verdicts(rd, lambda rows: next(r for r in rows if r["handle_digest"] == digest)
                  .update(invalid_fields(arm)))
    edit_final_metrics(rd, phase_b_successes=-1, phase_b_failures=1)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert tsv.hosts_of(out)["legit-1"]["false_positive"]["events"] == 1
    assert out["report"].get("delivery_failure_count", 0) == 0
    assert "DELIVERY_FAILURE" not in tsv.flag_codes(out)


@pytest.mark.parametrize("arm", ARMS)
def test_a_lost_verdict_never_hides_another_missing_verdict(tmp_path, arm):
    """A delivery failure and, in the same run, a redemption whose verdict row is missing: VOID
    for that redemption alone, the delivery failure matched and counted."""
    rd = tsv.make_run(tmp_path, arm)
    lose_verdict(rd)
    missing = client_rows(rd)[-2]["handle_digest"]
    drop_verdict(rd, missing)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VOID"
    assert {"CLIENT_VERDICT_MISMATCH", "HOST_VERDICT_MISMATCH"} <= tsv.codes(out)
    assert tsv.details(out, "CLIENT_VERDICT_MISMATCH")[0][0] == {
        "counts": {"client_redemptions": 409, "valid_verdict_rows": 408},
        "redeemed_without_valid_verdict": [missing], "valid_verdict_without_redemption": []}
    assert out["report"]["delivery_failure_count"] == 1


# --- every other disagreement: VOID as at f21c967 ---------------------------------------------

@pytest.mark.parametrize("arm", ARMS)
@pytest.mark.parametrize("case", sorted(BUILDERS))
def test_every_other_disagreement_is_void_as_before(tmp_path, arm, case):
    """The client rows and the server's records disagree in a way no delivery failure
    explains (or the request is an attacker's, or a lost Phase A reply): VOID with exactly the
    codes of f21c967, and no delivery failure counted (the key is absent before AUD-01)."""
    out = vsr.validate(str(BUILDERS[case](tmp_path, arm)), "attack")
    assert out["structured_status"] == "RUN_VOID"
    assert tsv.codes(out) == UNCHANGED[case][arm], out["void_reasons"]
    assert out["report"].get("delivery_failure_count", 0) == 0


# --- STATS-06 (owner, 2026-10-19): the VOID runs of a lost Phase A reply, beside FPR-B --------

PHASE_A_CODES = ("HOST_CHALLENGE_MISMATCH", "HOST_GRANT_MISMATCH", "HOST_ISSUED_DIGEST_MISMATCH")


@pytest.mark.parametrize("arm", ARMS)
def test_void_runs_of_a_lost_phase_a_reply_are_counted_beside_fpr_b(tmp_path, arm):
    """STATS-06 (owner, 2026-10-19): a Phase A reply lost after the server decided VOIDs its
    run (the client row of a lost challenge or grant shares no identifier with the server's
    records), so the run is re-run and that failure never enters FPR-B. Beside FPR-B, the
    cell counts its VOID runs in which a legit host's Phase A correlation failed, per code,
    from the validator's per-host correlation (challenged_equal, granted_equal,
    issued_equal), and the attacker block counts its own the same way."""
    entries = []
    for i, builder in enumerate((challenge_lost, grant_lost, None), 1):
        base = tmp_path / f"r{i}"
        base.mkdir()
        rd = builder(base, arm) if builder else tsv.make_run(base, arm)
        entries.append((arm, 1, i, rd.relative_to(tmp_path).as_posix()))
    lost = vsr.validate(str(tmp_path / entries[0][3]), "attack")
    assert hosts_correlation(lost)["legit-1"]["challenged_equal"] is False
    assert hosts_correlation(lost)["attacker-1"]["challenged_equal"] is True
    cell = aggregate(tmp_path, entries)["cells"][f"{arm}/k=1"]
    assert (cell["runs"]["valid"], cell["runs"]["void"]) == (1, 2)
    assert cell["legit"]["phase_a_void_runs"] == {
        "runs": 2, "HOST_CHALLENGE_MISMATCH": 1, "HOST_GRANT_MISMATCH": 1,
        "HOST_ISSUED_DIGEST_MISMATCH": 1}
    assert cell["attackers"]["phase_a_void_runs"] == dict.fromkeys(("runs",) + PHASE_A_CODES, 0)


def hosts_correlation(out):
    return {h["host"]: h["correlation"] for h in out["report"]["hosts"]}
