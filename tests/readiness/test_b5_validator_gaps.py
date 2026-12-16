"""B5 — the validator's gaps: A25-35 and A25-28 (c) (PLAN.md W14; the batch brief's section 4 B5).

- CLIENT_SCHEMA_UNKNOWN: a client row that is not the unified client's schema, split-client v1.
- CONNECTION_END_MISSING: a connection the server started and never ended. A25-35's Phase B start
  without an end row: the server writes a start row at accept, before it knows the phase, and a
  Phase B connection's missing end row broke no other check.
- CLIENT_RUN_ID from campaign manifest version 11 (already enforced; pinned here).
- SERVER_ARGS_PINNED (A25-28 (c)): every pinned server flag at its pinned value among the
  recorded server arguments, not only --record-lists and --hold-time.
Each case by corruption injection through the validator's command line: a non-zero exit and the
right code. v10 unchanged: runs rendered as the render renders them stay VALID, and the real
pilot run of the readiness audit gains none of the new codes.
"""
import contextlib
import io
import json
import pathlib
import shlex
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "experiments" / "seed" / "validation"))
sys.path.insert(0, str(PROJECT_ROOT / "tests" / "experiments"))
sys.path.insert(0, str(HERE))

import test_b3_time_bounded as tb3  # noqa: E402
import test_seed_validator as tsv  # noqa: E402

vsr = tsv.vsr
# make_run points the validator at its scratch calibration set: restore its defaults
_restore_validator_paths = tsv._restore_validator_paths
audit_pilot_run = tsv.audit_pilot_run

# the commit before B5: its validator is the reference for v10
PRE_B5 = "15bab1dfc348d532ee33a7b18f1c9a5f13585bee"
NEW_CODES = {"CLIENT_SCHEMA_UNKNOWN", "CONNECTION_END_MISSING", "SERVER_ARGS_PINNED"}
# v10's pinned server flags, as vdf_seed_attack.py writes them, and a value off each pin
PINNED_FLAGS = {"--base-t": "4999", "--growth-model": "linear", "--randomness": "0.5",
                "--max-conn": "2", "--window": "6", "--hold-time": "1",
                "--decay-interval": "30", "--epoch-duration": "6",
                "--client-binding-strategy": "subnet", "--metrics-interval": "1",
                "--idle-timeout": "60", "--drain-timeout": "1", "--selector-mode": "stateful",
                "--pending-ttl": "16"}


def run_cli(rd):
    """The validator's command line on ``rd``: (exit status, the VOID codes)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        status = vsr.main([str(rd), "--scenario", "attack"])
    return status, {x["reason_code"] for x in json.loads(out.getvalue())["void_reasons"]}


@pytest.mark.parametrize("arm,defense", [("vdf", "on"), ("vdf", "off"), ("hashcash", "on"),
                                         ("equix", "on")])
def test_runs_recorded_as_the_render_records_them_stay_valid(tmp_path, arm, defense):
    status, voids = run_cli(tsv.make_run(tmp_path, arm, defense=defense))
    assert (status, voids) == (0, set())


# --- CLIENT_SCHEMA_UNKNOWN ------------------------------------------------------------------------

@pytest.mark.parametrize("field,value", [("schema_family", "pow-client"), ("schema_version", 2),
                                         ("schema_family", None), ("schema_version", None)])
def test_a_client_row_of_another_schema_is_void(tmp_path, field, value):
    rd = tsv.make_run(tmp_path)

    def corrupt(rows):
        if value is None:
            rows[3].pop(field, None)
        else:
            rows[3][field] = value
    tsv.edit_jsonl(rd / "clients" / "attacker-1-w1.jsonl", corrupt)
    status, voids = run_cli(rd)
    assert status != 0 and "CLIENT_SCHEMA_UNKNOWN" in voids


# --- CONNECTION_END_MISSING ------------------------------------------------------------------------

@pytest.fixture
def pre_b5(tmp_path):
    """The validator of PRE_B5, beside the current one, its paths set to the current one's."""
    blob = subprocess.run(["git", "-C", str(PROJECT_ROOT), "show",
                           f"{PRE_B5}:experiments/seed/validation/validate_seed_run.py"],
                          check=True, capture_output=True, text=True).stdout
    path = tmp_path / "pre_b5_validate_seed_run.py"
    path.write_text(blob)
    saved = list(sys.path)
    try:
        module = tb3._load(path, "pre_b5_validate_seed_run")
    finally:
        sys.path[:] = saved

    def validate(run_dir):
        for name in ("HERE", "REPO_ROOT", "SEED_LIB", "CAMPAIGN_MANIFEST_PATH",
                     "CALIBRATION_ROOT", "RESULTS_CHECKOUT"):
            setattr(module, name, getattr(vsr, name))
        return module.validate(str(run_dir), "attack")
    return validate


def test_a_phase_b_connection_without_its_end_row_is_void(tmp_path, pre_b5):
    """A25-35: before B5 the run was VALID without one Phase B end row."""
    rd = tsv.make_run(tmp_path)
    tsv.edit_csv(tsv.stream_path(rd, "end"), lambda rows: rows.remove(
        next(r for r in rows if r["connection_classification"] == "phase_b")))
    assert pre_b5(rd)["structured_status"] == "RUN_VALID"
    status, voids = run_cli(rd)
    assert status != 0 and "CONNECTION_END_MISSING" in voids


# --- CLIENT_RUN_ID from v11 ----------------------------------------------------------------------

def other_run_id(rd):
    tsv.edit_jsonl(rd / "clients" / "legit-1.jsonl", lambda rows: rows[0].update(run_id="x"))
    return rd


def test_a_client_row_of_another_run_is_void_from_v11(tmp_path):
    status, voids = run_cli(other_run_id(tsv.make_run(tmp_path, campaign_edit=tsv.v11_campaign)))
    assert status != 0 and "CLIENT_RUN_ID" in voids


def test_v10_does_not_check_the_client_run_id(tmp_path):
    status, voids = run_cli(other_run_id(tsv.make_run(tmp_path)))
    assert (status, voids) == (0, set())


# --- SERVER_ARGS_PINNED --------------------------------------------------------------------------

def args_without(words, flag):
    i = words.index(flag)
    return words[:i] + words[i + 2:]


@pytest.mark.parametrize("flag", sorted(PINNED_FLAGS))
@pytest.mark.parametrize("how", ["off-pin", "missing"])
def test_a_pinned_server_flag_off_its_value_or_missing_is_void(tmp_path, flag, how):
    words = shlex.split(tsv.server_args("vdf", "on"))
    if how == "missing":
        words = args_without(words, flag)
    else:
        words[words.index(flag) + 1] = PINNED_FLAGS[flag]
    status, voids = run_cli(tsv.make_run(tmp_path, manifest={"server_args": shlex.join(words)}))
    assert status != 0 and "SERVER_ARGS_PINNED" in voids


def test_a_pow_run_needs_no_vdf_only_flag(tmp_path):
    words = shlex.split(tsv.server_args("hashcash", "on"))
    assert not {"--selector-mode", "--pending-ttl", "--protocol-mode"} & set(words)
    status, voids = run_cli(tsv.make_run(tmp_path, "hashcash"))
    assert (status, voids) == (0, set())


def test_a_defense_off_run_needs_its_own_max_conn(tmp_path):
    words = shlex.split(tsv.server_args("vdf", "off"))
    assert words[words.index("--max-conn") + 1] == "1000000000"
    words[words.index("--max-conn") + 1] = "1"                     # the defended pin
    status, voids = run_cli(tsv.make_run(tmp_path, defense="off",
                                         manifest={"server_args": shlex.join(words)}))
    assert status != 0 and "SERVER_ARGS_PINNED" in voids


# --- v10 unchanged ----------------------------------------------------------------------------

def test_the_real_audit_pilot_run_gains_no_new_code(audit_pilot_run):
    """The readiness audit's real pilot run (VOID on the laptop's calibration binding alone):
    its server arguments, streams and client rows satisfy every new rule."""
    out = tsv.validate_pilot(audit_pilot_run)
    assert not NEW_CODES & {x["reason_code"] for x in out["void_reasons"]}


@pytest.mark.parametrize("arm,defense", [("vdf", "on"), ("vdf", "off"), ("hashcash", "on")])
def test_v10_validation_is_unchanged(tmp_path, pre_b5, arm, defense):
    rd = tsv.make_run(tmp_path, arm, defense=defense)
    new, old = vsr.validate(str(rd), "attack"), pre_b5(rd)
    for key in ("structured_status", "void_reasons"):
        assert old[key] == new[key], key
    assert old["report"].get("flags") == new["report"].get("flags")
    assert tb3.same_or_added(old, new) == []
