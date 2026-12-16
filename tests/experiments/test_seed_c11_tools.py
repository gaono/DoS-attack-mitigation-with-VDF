"""The pre-campaign measurement tools of the Apptainer backend (owner mandate of 2026-10-30):
the idle per-cpu spread and drift check (calibration/idle_spread_check.py, §8 item 10) and
V-1's per-T-level idle references (calibration/v1_reference.py, §9.1). Analysis only: nothing
here measures or starts a container."""

import csv
import json
import pathlib
import shutil
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(SEED_DIR / "calibration"))
sys.path.insert(0, str(SEED_DIR / "lib"))

import idle_spread_check as isc  # noqa: E402
import in_node  # noqa: E402
import v1_reference as v1  # noqa: E402
sys.path.insert(0, str(HERE))
from test_seed_in_node import fake_pre_gate, valid_doc  # noqa: E402  (records passing every refusal)

T_LEVEL_RECORD = PROJECT_ROOT / "tests" / "readiness" / "fixtures" / "t_level_record_v11.json"

# the in-node record's launch chain of the default (systemd-scope) mode, as in_node.py writes it
DEFAULT_CHAIN = in_node.launch_argv(unit="in-node-t", cpus="8", apptainer="/a", sandbox="/img",
                                    shim_dir="/tmp/s/shim", binds=[], argv=["python3", "t.py"])


def gated(doc):
    """A slurm-step record's pre-launch gate covers the SMT siblings too (owner decision B)."""
    if doc.get("isolation_mode") == "slurm-step" and isinstance(doc.get("cpus"), list):
        doc = dict(doc, pre_gate=fake_pre_gate(doc["cpus"], [c + 64 for c in doc["cpus"]],
                                               host="cluster-l40"))
    return doc


def slurm_step_prov(**over):
    """The isolation part of a valid slurm-step in-node record (owner decision B4)."""
    idmap = {"uid": [[0, 1020, 1], [1, 1279648, 65536]], "gid": [[0, 1020, 1], [1, 1279648, 65536]]}
    chain = in_node.launch_argv(unit="in-node-t", cpus="8", apptainer="/a", sandbox="/img",
                                shim_dir="/tmp/s/shim", binds=[], argv=["python3", "t.py"],
                                isolation="slurm-step", holder_pid=4242)
    iso = {"systemd_run_used": False, "slurm_job_id": "507", "measurement_step": "507.3",
           "measurement_cgroup": "/s/job_507/step_3/user/task_0",
           "cgroup_path": [{"cgroup": "/s/job_507/step_3/user/task_0", "cpu.weight": "100",
                            "cpu.max": "max 100000", "memory.max": "max"},
                           {"cgroup": "/", "cpu.weight": None, "cpu.max": None,
                            "memory.max": None}],
           "holder": {"pid": 4242, "uid_map": idmap["uid"], "gid_map": idmap["gid"],
                      "idmap_expected": idmap, "problems": []}}
    iso.update(over)
    return {"isolation_mode": "slurm-step", "launch_chain": chain, "isolation": iso}


# --- the spread and drift check ---------------------------------------------------------------

def write_cells(out, speeds, prov=None, plan=None):
    """speeds: {(pass, cpu): (vdf, hashcash, equix)}; each cell with its in-node record (a
    valid default-chain record with its steady warm-up evidence, labelled as the tool labels it,
    or ``prov``'s keys over it), and the plan (R1R-8: by default the cells' passes and cpus)."""
    out.mkdir(parents=True, exist_ok=True)
    if plan is None:
        plan = {"cpus": sorted({c for _p, c in speeds}), "passes": max(p for p, _c in speeds)}
    if plan is not False:
        (out / "plan.json").write_text(json.dumps(plan))
    for (p, cpu), values in speeds.items():
        (out / f"cell-p{p}-cpu{cpu}.json").write_text(json.dumps(
            {"pass": p, "cpu": cpu, "speeds": dict(zip(isc.QUANTITIES, values))}))
        (out / f"in-node-p{p}-cpu{cpu}.json").write_text(json.dumps(gated(
            {**valid_doc(out, [cpu]), "launch_chain": DEFAULT_CHAIN, "label": f"p{p}-cpu{cpu}",
             **(prov or {})})))


def test_a_quiet_host_passes(tmp_path):
    speeds = {(p, c): (1000.0, 2e6, 50.0) for p in (1, 2) for c in (8, 9, 24)}
    speeds[(2, 9)] = (1029.0, 2e6 * 0.971, 51.4)          # every drift inside ±3 %
    write_cells(tmp_path, speeds)
    report, code = isc.analyze(str(tmp_path))
    assert (report["verdict"], code) == ("PASS", 0)
    assert report["drift"]["9"]["vdf_squarings_per_s"] == pytest.approx(0.029)


@pytest.mark.parametrize("index, value", [(0, 1031.0), (1, 2e6 * 0.969), (2, 51.6)])
def test_a_drift_above_three_percent_on_one_cpu_is_a_stop(tmp_path, index, value):
    speeds = {(p, c): (1000.0, 2e6, 50.0) for p in (1, 2) for c in (8, 24)}
    cell = list(speeds[(2, 24)])
    cell[index] = value
    speeds[(2, 24)] = tuple(cell)
    write_cells(tmp_path, speeds)
    report, code = isc.analyze(str(tmp_path))
    assert (report["verdict"], code) == ("STOP", 1)
    assert [(s["cpu"], s["quantity"]) for s in report["stops"]] == [(24, isc.QUANTITIES[index])]


def test_the_spread_is_reported_but_does_not_gate(tmp_path):
    speeds = {(p, c): (1000.0 * (1 + 0.1 * (c == 24)), 2e6, 50.0)
              for p in (1, 2) for c in (8, 9, 24)}
    write_cells(tmp_path, speeds)
    report, code = isc.analyze(str(tmp_path))
    assert code == 0
    assert report["spread"]["1"]["vdf_squarings_per_s"]["spread"] == pytest.approx(0.1)


def test_a_missing_cell_is_incomplete(tmp_path):
    write_cells(tmp_path, {(1, 8): (1, 1, 1), (2, 9): (1, 1, 1), (1, 9): (1, 1, 1)})
    report, code = isc.analyze(str(tmp_path))
    assert (report["verdict"], code) == ("INCOMPLETE", 1)
    assert report["missing"] == [(2, 8)]


def test_the_check_measures_with_the_campaign_tools_sampling_code():
    text = (SEED_DIR / "calibration" / "idle_spread_check.py").read_text()
    for call in ("cal.vdf_sample(", "cal.vdf_input(", "run_hash_rate.take_sample(",
                 "cal.equix_sample(", '"--image-key", "host"'):
        assert call in text
    assert isc.DRIFT_BOUND == 0.03


# --- V-1: the per-T-level idle references -----------------------------------------------------

LEVELS = {"L0": 10000, "L1": 5_218_662, "L2": 10_437_324, "L3": 20_874_648}
C = 8.6e-6                                     # seconds per squaring


def write_run(out, cpu, run_id, samples, *, commit="c" * 40, dirty=False, affinity=None,
              exit_code=0, prov=None):
    """A T-series summary, its raw CSV and its in-node record: samples {t: [eval_s, ...]}."""
    raw = out / f"{run_id}_raw.csv"
    with open(raw, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["order", "phase", "cell", "t", "vdf_eval_s", "verified"])
        i = 0
        for t, xs in samples.items():
            for x in xs:
                w.writerow([i, "measured", f"T={t}", t, x, "true"])
                i += 1
        w.writerow([i, "warmup", "T=5000", 5000, 99.0, "true"])     # never counted
    (out / f"{run_id}_summary.json").write_text(json.dumps({
        "raw_csv": str(raw), "verification_failures": 0,
        "environment": {"git_commit": commit, "git_dirty": dirty,
                        "affinity_after_pin": affinity or [cpu]}}))
    doc = valid_doc(out, [cpu])
    doc["host_env_end"]["cpu_freq_khz"] = {str(cpu): 3690000}
    (out / f"in-node-{run_id}.json").write_text(json.dumps(gated({
        **doc, "exit_code": exit_code, "wrapper_exit_code": exit_code,
        "launch_chain": DEFAULT_CHAIN, **(prov or {})})))


def bound(record, level):
    """R1R-8: the T and the T-level record a run bound to ``record``'s levels states."""
    return {"t": record["t_levels"][level], "t_level_sha256": record["t_level_record"]["sha256"]}


def v1_dir(tmp_path, cpus=(8, 24), slow=None, provs=None, **kw):
    out = tmp_path / "v1"
    out.mkdir()
    (out / "plan.json").write_text(json.dumps({"cpus": list(cpus), "t_levels": LEVELS}))
    for cpu in cpus:
        c = C * (slow or {}).get(cpu, 1.0)
        l0, high = v1.run_ids(cpu)
        prov = (provs or {}).get(cpu)
        t0 = LEVELS["L0"]
        write_run(out, cpu, l0, {t0: [c * t0 * (1 + d) for d in (-0.01, 0, 0.01)]},
                  prov=prov, **kw)
        write_run(out, cpu, high, {t: [c * t, c * t * 1.002] for n, t in LEVELS.items()
                                   if n != "L0"}, prov=prov, **kw)
    record = tmp_path / "t_level_record.json"          # its derived levels are LEVELS
    shutil.copyfile(T_LEVEL_RECORD, record)
    return out, record


def test_the_record_has_every_cpu_and_level_with_a_linear_fit(tmp_path):
    out, rec = v1_dir(tmp_path)
    record = v1.collect(str(out), str(rec))
    assert record["problems"] == []
    entry = record["cpus"]["24"]
    assert set(entry["levels"]) == set(LEVELS)
    assert entry["levels"]["L0"]["n"] == 3 and entry["levels"]["L3"]["n"] == 2
    assert entry["levels"]["L0"]["median_s_per_squaring"] == pytest.approx(C)
    assert entry["fit"]["slope_s_per_squaring"] == pytest.approx(C, rel=0.01)
    assert entry["fit"]["r_squared"] > 0.999
    assert record["git"] == [{"commit": "c" * 40, "dirty": False}]
    assert record["ratio_bound"] == 0.05


@pytest.mark.parametrize("kw, text", [({"dirty": True}, "one clean commit"),
                                      ({"affinity": [8, 9]}, "alone on its cpu"),
                                      ({"exit_code": 1}, "alone on its cpu")])
def test_a_run_that_is_not_one_cpu_at_one_clean_commit_is_a_problem(tmp_path, kw, text):
    out, rec = v1_dir(tmp_path, cpus=(8,), **kw)
    assert any(text in p for p in v1.collect(str(out), str(rec))["problems"])


def test_a_missing_level_is_a_problem(tmp_path):
    out, rec = v1_dir(tmp_path, cpus=(8,))
    (out / "v1-cpu8-high_summary.json").unlink()
    problems = v1.collect(str(out), str(rec))["problems"]
    assert any("v1-cpu8-high_summary.json is missing" in p for p in problems)
    assert any("no samples at ['L1', 'L2', 'L3']" in p for p in problems)


def test_v1_compares_a_process_with_its_own_level_and_cpus(tmp_path):
    out, rec = v1_dir(tmp_path, cpus=(8, 9), slow={9: 1.04})
    record = v1.collect(str(out), str(rec))
    ref8 = record["cpus"]["8"]["levels"]["L1"]["median_eval_s"]
    mode = {"isolation_mode": "systemd-scope", **bound(record, "L1")}
    ok = v1.compare(record, "L1", [8], [ref8 * 1.049], **mode)
    bad = v1.compare(record, "L1", [8], [ref8 * 1.051], **mode)
    low = v1.compare(record, "L1", [8], [ref8 * 0.949], **mode)
    assert (ok["verdict"], bad["verdict"], low["verdict"]) == ("VALID", "VOID", "VOID")
    both = v1.compare(record, "L1", [8, 9], [ref8 * 1.02], **mode)   # the median of the two
    assert both["reference_median_s"] == pytest.approx(ref8 * 1.02, rel=1e-3)


def test_the_levels_argument():
    assert v1.parse_levels("L0=5000,L1=7") == {"L0": 5000, "L1": 7}
    for bad in ("L1=7", "L0=x", "L0=1,L0=2"):
        with pytest.raises(ValueError):
            v1.parse_levels(bad)


@pytest.mark.parametrize("module, argv", [
    (isc, ["run", "--cpus", "72"]),
    (v1, ["run", "--cpus", "72", "--t-levels", "L0=5000"])])
def test_an_out_dir_outside_the_checkout_is_refused(tmp_path, module, argv, capsys):
    assert module.main(argv + ["--out-dir", str(tmp_path / "out")]) == 2
    assert "must lie inside the checkout" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


# --- owner decision B4: the isolation each in-node record states -----------------------------

def test_the_default_record_states_no_isolation_and_is_valid(tmp_path):
    out, rec = v1_dir(tmp_path)
    record = v1.collect(str(out), str(rec))
    assert record["problems"] == [] and "isolation_mode" not in record
    write_cells(tmp_path / "isc", {(p, c): (1.0, 1.0, 1.0) for p in (1, 2) for c in (8, 9)})
    report, code = isc.analyze(str(tmp_path / "isc"))
    assert (report["verdict"], code, report["isolation_mode"]) == ("PASS", 0, "systemd-scope")


def test_a_slurm_step_set_is_recorded_as_such(tmp_path):
    out, rec = v1_dir(tmp_path, provs={8: slurm_step_prov(), 24: slurm_step_prov()})
    record = v1.collect(str(out), str(rec))
    assert record["problems"] == [] and record["isolation_mode"] == "slurm-step"
    write_cells(tmp_path / "isc", {(p, c): (1.0, 1.0, 1.0) for p in (1, 2) for c in (8, 9)},
                prov=slurm_step_prov())
    report, code = isc.analyze(str(tmp_path / "isc"))
    assert (report["verdict"], code, report["isolation_mode"]) == ("PASS", 0, "slurm-step")


def test_mixed_isolation_mechanisms_are_a_problem(tmp_path):
    out, rec = v1_dir(tmp_path, provs={8: slurm_step_prov()})
    problems = v1.collect(str(out), str(rec))["problems"]
    assert any("different isolation mechanisms" in p for p in problems)
    d = tmp_path / "isc"
    write_cells(d, {(p, c): (1.0, 1.0, 1.0) for p in (1, 2) for c in (8, 9)})
    (d / "in-node-p2-cpu9.json").write_text(json.dumps(slurm_step_prov()))
    report, code = isc.analyze(str(d))
    assert (report["verdict"], code) == ("INVALID", 1)
    assert any("different isolation mechanisms" in p for p in report["problems"])


@pytest.mark.parametrize("prov, text", [
    (slurm_step_prov(cgroup_path=[{"cgroup": "/l", "cpu.weight": "200", "cpu.max": "max 100000"}]),
     "cpu.weight is not 100"),
    (slurm_step_prov(cgroup_path=[{"cgroup": "/l", "cpu.weight": "100",
                                   "cpu.max": "50000 100000"}]), "cpu.max quota"),
    ({**slurm_step_prov(), "isolation": None}, "without its isolation evidence"),
    ({**slurm_step_prov(), "launch_chain": DEFAULT_CHAIN}, "launch chain is not srun"),
])
def test_an_invalid_slurm_step_record_invalidates_both_tools(tmp_path, prov, text):
    out, rec = v1_dir(tmp_path, cpus=(8,), provs={8: prov})
    assert any(text in p for p in v1.collect(str(out), str(rec))["problems"])
    write_cells(tmp_path / "isc", {(p, 8): (1.0, 1.0, 1.0) for p in (1, 2)}, prov=prov)
    report, code = isc.analyze(str(tmp_path / "isc"))
    assert (report["verdict"], code) == ("INVALID", 1)
    assert any(text in p for p in report["problems"])


def test_a_cell_without_its_in_node_record_is_invalid(tmp_path):
    write_cells(tmp_path, {(p, c): (1.0, 1.0, 1.0) for p in (1, 2) for c in (8, 9)})
    (tmp_path / "in-node-p1-cpu9.json").unlink()
    report, code = isc.analyze(str(tmp_path))
    assert (report["verdict"], code) == ("INVALID", 1)
    assert any("no in-node record" in p for p in report["problems"])


def test_v1_compare_voids_a_reference_of_another_isolation(tmp_path):
    out, rec = v1_dir(tmp_path, cpus=(8,), provs={8: slurm_step_prov()})
    record = v1.collect(str(out), str(rec))
    ref8 = record["cpus"]["8"]["levels"]["L1"]["median_eval_s"]
    assert v1.compare(record, "L1", [8], [ref8], isolation_mode="slurm-step",
                      **bound(record, "L1"))["verdict"] == "VALID"
    bad = v1.compare(record, "L1", [8], [ref8], isolation_mode="systemd-scope",
                     **bound(record, "L1"))
    assert bad["verdict"] == "VOID"
    assert bad["isolation_mismatch"] == {"reference": "slurm-step", "run": "systemd-scope"}
    with pytest.raises(TypeError):        # R1-8: the run's isolation mode is required
        v1.compare(record, "L1", [8], [ref8], **bound(record, "L1"))


@pytest.mark.parametrize("module", [isc, v1])
def test_the_tools_pass_the_isolation_to_in_node_only_when_slurm_step(module):
    import argparse
    assert module.isolation_args(argparse.Namespace(isolation="systemd-scope",
                                                    fabric_image=None)) == []
    assert module.isolation_args(argparse.Namespace(isolation="slurm-step", fabric_image="/f")) \
        == ["--isolation", "slurm-step", "--fabric-image", "/f"]


@pytest.mark.parametrize("module, argv", [
    (isc, ["run", "--cpus", "72"]),
    (v1, ["run", "--cpus", "72", "--t-levels", "L0=5000"])])
def test_slurm_step_without_a_fabric_image_is_refused(module, argv, capsys):
    out = PROJECT_ROOT / "experiments" / "results" / "b4-refusal-test-never-created"
    assert module.main(argv + ["--out-dir", str(out), "--isolation", "slurm-step"]) == 2
    assert "needs --fabric-image" in capsys.readouterr().err
    assert not out.exists()


# --- R1-8: every refusal of in_node, one image, the T-level record's levels -------------------

def _host_change(doc):
    doc["host_env_end"] = dict(doc["host_env_end"], microcode="0x2")


REFUSALS = [
    ({"git_changed": ["porcelain"]}, "the git state changed"),
    ({"governor_or_boost_changed": True}, "governor, boost"),
    (_host_change, "['microcode']"),
    ({"image": {"software_key": "3e39", "tree_sha256": "t", "sif_sha256": "s",
                "verified": False}}, "image was not verified"),
    ({"wrapper_exit_code": 1}, "in_node exited 1"),
    ({"steady_warmup": None}, "no steady warm-up evidence"),
    ({"steady_warmup": {"path": "/x", "entries": [], "read_error": None}},
     "no steady warm-up evidence in /x"),
]


def _apply(doc, change):
    if callable(change):
        change(doc)
    else:
        doc.update(change)
    return doc


@pytest.mark.parametrize("change, text", REFUSALS)
def test_the_spread_check_refuses_a_cell_with_any_in_node_refusal(tmp_path, change, text):
    write_cells(tmp_path, {(p, c): (1.0, 1.0, 1.0) for p in (1, 2) for c in (8, 9)})
    prov = tmp_path / "in-node-p2-cpu9.json"
    prov.write_text(json.dumps(_apply(json.loads(prov.read_text()), change)))
    report, code = isc.analyze(str(tmp_path))
    assert (report["verdict"], code) == ("INVALID", 1)
    assert any(p.startswith("pass 2 cpu 9:") and text in p for p in report["problems"]), \
        report["problems"]


@pytest.mark.parametrize("change, text", REFUSALS)
def test_v1_collect_refuses_a_run_with_any_in_node_refusal(tmp_path, change, text):
    out, rec = v1_dir(tmp_path, cpus=(8,))
    prov = out / "in-node-v1-cpu8-high.json"
    prov.write_text(json.dumps(_apply(json.loads(prov.read_text()), change)))
    problems = v1.collect(str(out), str(rec))["problems"]
    assert any("v1-cpu8-high" in p and text in p for p in problems), problems


def test_v1_collect_refuses_mixed_images(tmp_path):
    out, rec = v1_dir(tmp_path, cpus=(8, 24))
    prov = out / "in-node-v1-cpu24-l0.json"
    doc = json.loads(prov.read_text())
    doc["image"] = dict(doc["image"], tree_sha256="other")
    prov.write_text(json.dumps(doc))
    problems = v1.collect(str(out), str(rec))["problems"]
    assert any("different images" in p for p in problems), problems


def test_v1_collect_checks_the_plans_levels_against_the_t_level_record(tmp_path):
    out, rec = v1_dir(tmp_path, cpus=(8,))
    assert v1.collect(str(out), str(rec))["problems"] == []
    plan = json.loads((out / "plan.json").read_text())
    plan["t_levels"] = dict(plan["t_levels"], L3=plan["t_levels"]["L3"] + 1)
    (out / "plan.json").write_text(json.dumps(plan))
    problems = v1.collect(str(out), str(rec))["problems"]
    assert any("are not the T-level record's" in p for p in problems), problems
    rec.write_text("{}")
    problems = v1.collect(str(out), str(rec))["problems"]
    assert any("the T-level record gives no levels" in p for p in problems), problems


def test_v1_compare_refuses_a_reference_with_problems(tmp_path):
    out, rec = v1_dir(tmp_path, cpus=(8,))
    record = v1.collect(str(out), str(rec))
    ref8 = record["cpus"]["8"]["levels"]["L1"]["median_eval_s"]
    mode = {"isolation_mode": "systemd-scope", **bound(record, "L1")}
    assert v1.compare(record, "L1", [8], [ref8], **mode)["verdict"] == "VALID"
    bad = v1.compare(dict(record, problems=["cpu 8: x"]), "L1", [8], [ref8], **mode)
    assert bad["verdict"] == "VOID" and bad["reference_problems"] == ["cpu 8: x"]
    none = v1.compare({k: v for k, v in record.items() if k != "problems"}, "L1", [8], [ref8],
                      **mode)
    assert none["verdict"] == "VOID" and "no problems list" in none["reference_problems"][0]


def test_v1_compare_requires_the_isolation_mode(tmp_path, capsys):
    out, rec = v1_dir(tmp_path, cpus=(8,))
    ref = tmp_path / "ref.json"
    assert v1.main(["collect", "--out-dir", str(out), "--t-level-record", str(rec),
                    "--out", str(ref)]) == 0
    argv = ["compare", "--reference", str(ref), "--level", "L1", "--cpus", "8",
            "--eval-s", str(json.loads(ref.read_text())["cpus"]["8"]["levels"]["L1"]
                            ["median_eval_s"])]
    with pytest.raises(SystemExit) as exc:
        v1.main(argv)
    assert exc.value.code == 2 and "--isolation-mode" in capsys.readouterr().err
    doc = json.loads(ref.read_text())
    argv += ["--t", str(doc["t_levels"]["L1"]), "--t-level-record-sha256",
             doc["t_level_record"]["sha256"]]
    assert v1.main(argv + ["--isolation-mode", "systemd-scope"]) == 0
    assert v1.main(argv + ["--isolation-mode", "slurm-step"]) == 1
