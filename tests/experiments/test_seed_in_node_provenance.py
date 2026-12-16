"""Owner decision D (2026-11-05, IN_NODE_PROVENANCE) and R1R-8: in_node exports the in-node
record's path to the measured command (SEED_IN_NODE_RECORD), the measuring tools store it, the
record writers check and pin it, and the readers (validate_record, e8_record,
seed_arms.read_t_level_record) re-check the pin: every refusal of in_node, and the record's
label, command and cpus are the run's. R1R-8: the idle-spread and V-1 readers bind a record set
to one plan, checkout, image and host state. Nothing here starts a container."""

import copy
import hashlib
import json
import os
import pathlib
import shutil
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
for _p in (SEED_DIR / "calibration", SEED_DIR / "lib", HERE, PROJECT_ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import in_node  # noqa: E402
import in_node_env  # noqa: E402
import seed_arms  # noqa: E402
import idle_spread_check as isc  # noqa: E402
import v1_reference as v1  # noqa: E402
from test_seed_in_node import valid_doc, write_steady, fake_default_run, run_default  # noqa: E402
from test_seed_c11_tools import write_cells, v1_dir, bound  # noqa: E402
from experiments.scripts.pow_calibration import make_record, validate_record  # noqa: E402
from experiments.scripts.pow_equix import cores_vs_time_report as cvtr  # noqa: E402
from experiments.scripts.pow_equix import e8_record  # noqa: E402

HC_TOOL = "experiments/scripts/pow_calibration/run_hash_rate.py"
D1_TOOL = "experiments/scripts/pow_calibration/run_d1_stage.py"
EFFORT = "experiments/scripts/pow_equix/effort_check.py"
T_LEVEL_RECORD = PROJECT_ROOT / "tests" / "readiness" / "fixtures" / "t_level_record_v11.json"


def in_node_record(directory, run_id, tool=HC_TOOL, cpus=(16,), **over):
    """A written in-node record of ``python3 <tool> --run-id <run_id>`` that passes every refusal
    (its image verified, as a real record's is)."""
    directory = pathlib.Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    doc = valid_doc(directory, cpus=cpus)
    doc["image"]["verified"] = True
    doc.update(label=run_id, argv=["python3", tool, "--run-id", run_id, "--x", "1"])
    gate = directory / f"gate-{run_id}"                 # OPEN-c: its gate evidence archive
    gate.mkdir(exist_ok=True)
    (gate / "gate.json").write_text('{"passed": true}\n')
    doc["gate_evidence"] = in_node.write_gate_archive(str(gate), str(directory /
                                                                     f"gate-{run_id}.tar.gz"))
    doc.update(over)
    path = directory / f"in-node-{run_id}.json"
    path.write_text(json.dumps(doc, sort_keys=True))
    return path


def copy_with_archive(src, dst):
    """An in-node record copied as a writer copies it: with its gate archive beside it."""
    shutil.copyfile(src, dst)
    pin = json.loads(pathlib.Path(src).read_text()).get("gate_evidence")
    if pin:
        shutil.copyfile(pathlib.Path(src).parent / pin["file"],
                        pathlib.Path(dst).parent / pin["file"])


def sha(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


# --- the export and the tools' record of it ---------------------------------------------------

def test_in_node_exports_the_record_path_to_the_measured_command(monkeypatch, tmp_path):
    launched = fake_default_run(monkeypatch, tmp_path, warm=lambda p: write_steady(p, [72]))
    assert run_default(tmp_path) == 0
    want = f"{in_node_env.ENV}={tmp_path / 'rec' / 'in-node-w1.json'}"
    assert want in launched[0]


def test_the_tools_record_the_exported_path_and_none_outside_in_node(monkeypatch, tmp_path):
    assert in_node_env.recorded({}) is None
    assert in_node_env.recorded({in_node_env.ENV: "/r/in-node-x.json"}) == "/r/in-node-x.json"
    sys.path.insert(0, str(PROJECT_ROOT / "experiments" / "scripts" / "pow_equix"))
    import calibrate_pow_vs_vdf as cal
    params = tmp_path / "params.txt"
    params.write_text("7\n2\n")

    class Args:
        params_file = str(params)
    monkeypatch.setenv(in_node_env.ENV, "/r/in-node-x.json")
    assert cal.environment_block(16, [16], None, Args)["in_node_record"] == "/r/in-node-x.json"
    monkeypatch.delenv(in_node_env.ENV)
    assert cal.environment_block(16, [16], None, Args)["in_node_record"] is None


# --- provenance_problems and block_problems ---------------------------------------------------

def test_a_matching_in_node_record_backs_the_run(tmp_path):
    path = in_node_record(tmp_path, "hc-r1")
    assert in_node.provenance_problems(str(path), tool=HC_TOOL, run_id="hc-r1", cpus=[16],
                                       sha256=sha(path)) == []


@pytest.mark.parametrize("kw, over, text", [
    ({"run_id": "hc-r2"}, {}, "is not the run id 'hc-r2'"),
    ({"tool": D1_TOOL}, {}, "not experiments/scripts/pow_calibration/run_d1_stage.py"),
    ({"cpus": [17]}, {}, "not the run's [17]"),
    ({"sha256": "0" * 64}, {}, "not the pinned one"),
    ({}, {"argv": ["python3", HC_TOOL, "--run-id", "other"]}, "no --run-id 'hc-r1'"),
    ({}, {"exit_code": 1}, "the measurement exited 1"),
    ({}, {"pre_gate": None}, "pre-launch CPU gate"),
    ({}, {"untimed": True}, "backs no timed measurement"),
])
def test_a_record_that_is_not_the_runs_or_is_refused_does_not_back_it(tmp_path, kw, over, text):
    path = in_node_record(tmp_path, "hc-r1", **over)
    args = dict({"tool": HC_TOOL, "run_id": "hc-r1", "cpus": [16]}, **kw)
    problems = in_node.provenance_problems(str(path), **args)
    assert any(text in p for p in problems), problems


def test_an_untimed_commands_record_backs_it_only_as_untimed(tmp_path):
    path = in_node_record(tmp_path, "eff-1", tool=EFFORT, untimed=True,
                          argv=["python3", EFFORT, "--run-id", "eff-1"])
    doc = json.loads(path.read_text())
    doc.pop("pre_gate")                   # an untimed command is not gated
    path.write_text(json.dumps(doc))
    assert in_node.provenance_problems(str(path), tool=EFFORT, run_id="eff-1", cpus=[16],
                                       untimed=True) == []
    assert any("backs no timed measurement" in p for p in in_node.provenance_problems(
        str(path), tool=EFFORT, run_id="eff-1", cpus=[16]))


def test_a_pin_resolves_beside_the_record_then_its_source_path(tmp_path):
    source = in_node_record(tmp_path / "l40", "tl-1", tool=seed_arms.T_LEVEL_TOOL,
                            cpus=(15, 16))
    block = {"file": "in-node-tl-1.json", "sha256": sha(source), "source_path": str(source),
             "tool": seed_arms.T_LEVEL_TOOL, "run_id": "tl-1", "cpus": [15, 16]}
    record_dir = tmp_path / "docs"
    record_dir.mkdir()
    assert in_node.block_problems(block, record_dir, tool=seed_arms.T_LEVEL_TOOL,
                                  run_id="tl-1") == []                  # by its source path
    copy_with_archive(source, record_dir / "in-node-tl-1.json")
    source.unlink()
    assert in_node.block_problems(block, record_dir, tool=seed_arms.T_LEVEL_TOOL,
                                  run_id="tl-1") == []                  # beside the record
    (record_dir / "in-node-tl-1.json").write_text("{}")
    assert any("not the pinned one" in p for p in in_node.block_problems(
        block, record_dir, tool=seed_arms.T_LEVEL_TOOL, run_id="tl-1"))
    (record_dir / "in-node-tl-1.json").unlink()
    assert any("neither beside" in p for p in in_node.block_problems(
        block, record_dir, tool=seed_arms.T_LEVEL_TOOL, run_id="tl-1"))
    assert any("not experiments/scripts" in p or "names" in p for p in in_node.block_problems(
        dict(block, tool=HC_TOOL), record_dir, tool=seed_arms.T_LEVEL_TOOL, run_id="tl-1"))


# --- make_record and validate_record (the Hashcash record) ------------------------------------

def _run(manifest_extra=None, **kw):
    m = {"run_id": "hc-r1", "cpuset": "16"}
    m.update(manifest_extra or {})
    return {"manifest": m, **kw}


def test_make_record_refuses_a_target_run_without_an_in_node_record(tmp_path):
    with pytest.raises(make_record.RecordGenerationRefused) as exc:
        make_record.in_node_block("r_hash", _run(), copy_path=tmp_path / "x.json", required=True)
    assert exc.value.code == make_record.IN_NODE_PROVENANCE
    assert make_record.in_node_block("r_hash", _run(), copy_path=tmp_path / "x.json",
                                     required=False) is None


def test_make_record_pins_a_checked_in_node_record(tmp_path):
    path = in_node_record(tmp_path / "runs", "hc-r1")
    block = make_record.in_node_block("r_hash", _run({"in_node_record": str(path)}),
                                      copy_path=tmp_path / "hc_in-node-r_hash.json", required=True)
    assert block == {"file": "hc_in-node-r_hash.json", "sha256": sha(path),
                     "source_path": str(path), "tool": HC_TOOL, "run_id": "hc-r1", "cpus": [16],
                     "gate_evidence": json.loads(path.read_text())["gate_evidence"]}
    bad = in_node_record(tmp_path / "bad", "hc-r1", exit_code=2)
    with pytest.raises(make_record.RecordGenerationRefused, match="measurement exited 2"):
        make_record.in_node_block("r_hash", _run({"in_node_record": str(bad)}),
                                  copy_path=tmp_path / "y.json", required=True)


def _sidecar(tmp_path, roles=("r_hash", "d1")):
    record_dir = tmp_path / "docs"
    record_dir.mkdir(parents=True)
    record = record_dir / "hashcash-target-20261105-1.json"
    record.write_text("{}")
    sidecar = {"r_hash_run": {"run_id": "hc-r1"}, "d1_run": {"run_id": "hc-d1"},
               "in_node_records": {}}
    for role, run_id in (("r_hash", "hc-r1"), ("d1", "hc-d1")):
        if role not in roles:
            continue
        src = in_node_record(tmp_path / "runs", run_id, tool=make_record.IN_NODE_TOOLS[role])
        copy_name = f"hashcash-target-20261105-1_in-node-{role}.json"
        copy_with_archive(src, record_dir / copy_name)
        sidecar["in_node_records"][role] = {
            "file": copy_name, "sha256": sha(src), "source_path": "/gone/" + src.name,
            "tool": make_record.IN_NODE_TOOLS[role], "run_id": run_id, "cpus": [16]}
    return record, sidecar


def test_validate_record_accepts_pinned_in_node_records_beside_the_record(tmp_path):
    record, sidecar = _sidecar(tmp_path)
    assert validate_record.in_node_provenance_problems(record, sidecar) == []


def test_validate_record_refuses_a_missing_tampered_or_foreign_in_node_record(tmp_path):
    record, sidecar = _sidecar(tmp_path, roles=("r_hash",))
    assert any("the d1 run hc-d1 has no in-node record" in p
               for p in validate_record.in_node_provenance_problems(record, sidecar))
    assert validate_record.in_node_provenance_problems(record, sidecar, required=False) == []
    record, sidecar = _sidecar(tmp_path / "b")
    copy_path = record.parent / sidecar["in_node_records"]["d1"]["file"]
    doc = json.loads(copy_path.read_text())
    copy_path.write_text(json.dumps(dict(doc, exit_code=0, cpus=[17])))
    assert any("not the pinned one" in p
               for p in validate_record.in_node_provenance_problems(record, sidecar))
    record, sidecar = _sidecar(tmp_path / "c")
    sidecar["in_node_records"]["d1"]["run_id"] = "hc-r1"   # another run's record
    assert validate_record.in_node_provenance_problems(record, sidecar)
    assert validate_record.in_node_provenance_problems(record, {"r_hash_run": {}}) == [
        "the sidecar has no in_node_records"]


def test_validate_record_requires_the_d1_references_in_node_record(tmp_path, monkeypatch):
    record, sidecar = _sidecar(tmp_path)
    ref = tmp_path / "docs" / "vdf-d1-target-20261105-1.json"
    ref.write_text(json.dumps({"source": {"run_id": "vdfref-1"}}))
    monkeypatch.setattr(validate_record, "resolve_reference",
                        lambda path, sha256, repo_root=None: (None, ref, "committed"))
    sidecar["d1_vdf_reference"] = {"path": "docs/x.json", "sha256": "s"}
    assert any("the reference pins no in-node record" in p
               for p in validate_record.in_node_provenance_problems(record, sidecar))
    src = in_node_record(tmp_path / "runs", "vdfref-1", tool=in_node.REFERENCE_TOOL)
    copy_with_archive(src, tmp_path / "docs" / "vdf-d1-target-20261105-1_in-node.json")
    ref.write_text(json.dumps({"source": {"run_id": "vdfref-1", "in_node_record": {
        "file": "vdf-d1-target-20261105-1_in-node.json", "sha256": sha(src),
        "source_path": str(src), "tool": in_node.REFERENCE_TOOL, "run_id": "vdfref-1",
        "cpus": [16]}}}))
    assert validate_record.in_node_provenance_problems(record, sidecar) == []


# --- e8_record --------------------------------------------------------------------------------

def test_e8_record_refuses_an_input_whose_in_node_record_does_not_back_it(tmp_path):
    path = in_node_record(tmp_path, "e8-cand", tool=e8_record.CAL_TOOL)
    block = e8_record.in_node_input(str(path), tool=e8_record.CAL_TOOL, run_id="e8-cand",
                                    cpus=[16], where="candidates")
    assert block["sha256"] == sha(path) and block["file"] == path.name
    with pytest.raises(e8_record.Refused, match="candidates: its in-node record"):
        e8_record.in_node_input(str(path), tool=e8_record.CAL_TOOL, run_id="e8-cand",
                                cpus=[24], where="candidates")


# --- the T-level record (R7) -------------------------------------------------------------------

def t_level_with_pin(tmp_path, *, tamper=False, beside=True):
    doc = json.loads(T_LEVEL_RECORD.read_text())
    run_id = doc["record_id"][len("t-level-"):]
    src = in_node_record(tmp_path / "l40", run_id, tool=seed_arms.T_LEVEL_TOOL, cpus=(15, 16))
    out = tmp_path / "docs"
    out.mkdir(exist_ok=True)
    doc["in_node_record"] = {"file": src.name, "sha256": sha(src), "source_path": "/gone/x",
                             "tool": seed_arms.T_LEVEL_TOOL, "run_id": run_id, "cpus": [15, 16]}
    if beside:
        copy_with_archive(src, out / src.name)
    if tamper:
        (out / src.name).write_text(json.dumps(dict(json.loads(src.read_text()), cpus=[15])))
    path = out / "t_level_record.json"
    path.write_text(json.dumps(doc, indent=1))
    return path


def test_read_t_level_record_checks_its_in_node_pin(tmp_path):
    assert seed_arms.read_t_level_record(t_level_with_pin(tmp_path))["in_node_record"]
    with pytest.raises(seed_arms.ArmConfigError, match="its in-node record"):
        seed_arms.read_t_level_record(t_level_with_pin(tmp_path / "b", tamper=True))
    with pytest.raises(seed_arms.ArmConfigError, match="neither beside"):
        seed_arms.read_t_level_record(t_level_with_pin(tmp_path / "c", beside=False))


def test_an_l40_campaign_binds_only_a_t_level_record_with_its_in_node_pin(tmp_path):
    assert "in_node_record" not in json.loads(T_LEVEL_RECORD.read_text())
    seed_arms.read_t_level_record(T_LEVEL_RECORD)              # optional by default
    with pytest.raises(seed_arms.ArmConfigError, match="pins no in-node record"):
        seed_arms.read_t_level_record(T_LEVEL_RECORD, require_in_node=True)
    rec = T_LEVEL_RECORD
    campaign = {"t_level_record": {"path": str(rec), "sha256": sha(rec)},
                "pinned": {"isolation_mode": {"value": "slurm-step"}}}
    with pytest.raises(seed_arms.ArmConfigError, match="pins no in-node record"):
        seed_arms.campaign_t_levels(campaign, "/", check_host=False)


def test_the_report_pins_the_runs_in_node_record(tmp_path):
    src = in_node_record(tmp_path, "tl-1", tool=seed_arms.T_LEVEL_TOOL, cpus=(15, 16))
    manifest = {"in_node_record": str(src), "run_id": "tl-1", "cpus": [16], "dispatcher_cpu": 15}
    assert cvtr.in_node_block(manifest) == {
        "file": src.name, "sha256": sha(src), "source_path": str(src),
        "tool": seed_arms.T_LEVEL_TOOL, "run_id": "tl-1", "cpus": [15, 16],
        "gate_evidence": json.loads(src.read_text())["gate_evidence"]}
    assert cvtr.in_node_block({"in_node_record": None}) is None


# --- R1R-8: the readers bind a record set to one plan, checkout, image and host ----------------

SPEEDS = {(p, c): (1000.0, 2e6, 50.0) for p in (1, 2) for c in (8, 9)}


def test_the_spread_check_needs_exactly_the_plans_cells(tmp_path):
    write_cells(tmp_path / "a", SPEEDS, plan={"cpus": [8, 9, 24], "passes": 3})
    report, code = isc.analyze(str(tmp_path / "a"))
    assert (report["verdict"], code) == ("INCOMPLETE", 1)
    assert (3, 24) in [tuple(m) for m in report["missing"]]
    write_cells(tmp_path / "b", SPEEDS, plan={"cpus": [8], "passes": 2})
    report, _ = isc.analyze(str(tmp_path / "b"))
    assert report["verdict"] == "INCOMPLETE" and [tuple(e) for e in report["extra"]] == \
        [(1, 9), (2, 9)]
    write_cells(tmp_path / "c", SPEEDS, plan=False)
    report, _ = isc.analyze(str(tmp_path / "c"))
    assert report["verdict"] == "INCOMPLETE" and any("plan.json" in p for p in report["problems"])
    write_cells(tmp_path / "d", SPEEDS)
    assert isc.analyze(str(tmp_path / "d"))[0]["verdict"] == "PASS"


@pytest.mark.parametrize("edit, text", [
    (lambda d: d["git_before"].update(head="b" * 40), "different HEADs"),
    (lambda d: d["image"].update(tree_sha256="other"), "different images"),
    (lambda d: d["host_env_start"].update(boot_id="other-boot"), "different host identities"),
    (lambda d: d.update(cpus=[31]), "not this cell"),
    (lambda d: d.update(label="p1-cpu31"), "not this cell"),
])
def test_the_spread_check_binds_every_record_to_its_cell_and_one_state(tmp_path, edit, text):
    write_cells(tmp_path, SPEEDS)
    path = tmp_path / "in-node-p2-cpu9.json"
    doc = json.loads(path.read_text())
    doc.setdefault("git_before", {"head": "a" * 40})
    for p_c in SPEEDS:
        other = tmp_path / f"in-node-p{p_c[0]}-cpu{p_c[1]}.json"
        d2 = json.loads(other.read_text())
        d2.setdefault("git_before", {"head": "a" * 40})
        other.write_text(json.dumps(d2))
    doc = json.loads(path.read_text())
    edit(doc)
    path.write_text(json.dumps(doc))
    report, code = isc.analyze(str(tmp_path))
    assert (report["verdict"], code) == ("INVALID", 1)
    assert any(text in p for p in report["problems"]), report["problems"]


def test_v1_collect_refuses_runs_of_different_host_states(tmp_path):
    out, rec = v1_dir(tmp_path, cpus=(8, 24))
    assert v1.collect(str(out), str(rec))["problems"] == []
    path = out / "in-node-v1-cpu24-high.json"
    doc = json.loads(path.read_text())
    doc["host_env_start"]["kernel"] = "6.9"
    doc["host_env_end"]["kernel"] = "6.9"
    path.write_text(json.dumps(doc))
    assert any("different host identities" in p for p in v1.collect(str(out), str(rec))["problems"])


def test_v1_compare_needs_the_runs_t_and_t_level_record(tmp_path):
    out, rec = v1_dir(tmp_path, cpus=(8,))
    record = v1.collect(str(out), str(rec))
    ref8 = record["cpus"]["8"]["levels"]["L1"]["median_eval_s"]
    mode = {"isolation_mode": "systemd-scope"}
    ok = v1.compare(record, "L1", [8], [ref8], **mode, **bound(record, "L1"))
    assert ok["verdict"] == "VALID"
    for over in ({"t": bound(record, "L1")["t"] + 1}, {"t_level_sha256": "0" * 64}):
        bad = v1.compare(record, "L1", [8], [ref8], **mode, **dict(bound(record, "L1"), **over))
        assert bad["verdict"] == "VOID" and "t_level_mismatch" in bad


def test_open_c_a_copied_record_without_its_gate_archive_does_not_back_the_run(tmp_path):
    """OPEN-c (owner, 2026-11-05): the gate evidence archive travels with the in-node record;
    a copy without it (or with another one) is refused by every reader."""
    src = in_node_record(tmp_path / "l40", "hc-r1")
    docs = tmp_path / "docs"
    docs.mkdir()
    shutil.copyfile(src, docs / src.name)                 # the archive left behind
    problems = in_node.provenance_problems(str(docs / src.name), tool=HC_TOOL, run_id="hc-r1",
                                           cpus=[16])
    assert any("not beside the in-node record" in p for p in problems), problems
    (docs / "gate-hc-r1.tar.gz").write_bytes(b"another archive")
    assert any("not the pinned one" in p for p in in_node.provenance_problems(
        str(docs / src.name), tool=HC_TOOL, run_id="hc-r1", cpus=[16]))
    shutil.copyfile(tmp_path / "l40" / "gate-hc-r1.tar.gz", docs / "gate-hc-r1.tar.gz")
    assert in_node.provenance_problems(str(docs / src.name), tool=HC_TOOL, run_id="hc-r1",
                                       cpus=[16]) == []
    block = e8_record.in_node_input(str(src), tool=HC_TOOL, run_id="hc-r1", cpus=[16],
                                    where="x")
    assert e8_record.gate_archive_of(block) == tmp_path / "l40" / "gate-hc-r1.tar.gz"
