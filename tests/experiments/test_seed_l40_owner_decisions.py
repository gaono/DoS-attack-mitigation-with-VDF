"""Owner decisions 1 and 2 of 2026-11-03 for cluster-l40 (docs/decisions/decision-log.md):

- decision 1, the backend side: the stale-state guard over run state left by a cut run, and its
  removal (a direct child of the state root, named like a run, only);
- decision 2: "not exposed by host" as a recorded cpufreq value, only with the run-time evidence
  of a host without a cpufreq sysfs interface; V-3 accepts it only when both the run and its
  calibration check record it; the T-level record stores it (host_cpufreq) and a bound run must
  match it; the per-run effective-frequency sample (report only).

Nothing here starts a container, a Slurm job or a network connection: fake /sys and /proc trees
under tmp_path.
"""

import fnmatch
import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(SEED_DIR / "lib"))
sys.path.insert(0, str(SEED_DIR / "validation"))
sys.path.insert(0, str(PROJECT_ROOT / "experiments" / "scripts" / "pow_equix"))
sys.path.insert(0, str(HERE))

import apptainer_backend as ab  # noqa: E402
import seed_arms  # noqa: E402
import validate_seed_run as vsr  # noqa: E402
from test_seed_apptainer_backend import fake_proc, fake_sys  # noqa: E402

DRIVER = SEED_DIR / "run_comparison_apptainer.sh"
NOT_EXPOSED = "not exposed by host"


def l40_sys(tmp_path, cpus=4, boost=False, policy=False, one_cpufreq=False):
    """A /sys like cluster-l40's: cpu0..cpuN with topology, no cpufreq anywhere (optionally one
    trace of an interface)."""
    base = tmp_path / "sys" / "devices" / "system" / "cpu"
    for cpu in range(cpus):
        (base / f"cpu{cpu}" / "topology").mkdir(parents=True)
        (base / f"cpu{cpu}" / "node0").mkdir()
    if one_cpufreq:
        (base / "cpu1" / "cpufreq").mkdir()
    if boost or policy:
        (base / "cpufreq").mkdir()
        if boost:
            (base / "cpufreq" / "boost").write_text("1\n")
        if policy:
            (base / "cpufreq" / "policy0").mkdir()
    return str(tmp_path / "sys")


# --- decision 2: the recorded value and its evidence ------------------------------------------

def test_the_constant_is_the_same_in_every_module():
    assert ab.NOT_EXPOSED == seed_arms.CPUFREQ_NOT_EXPOSED == vsr.CPUFREQ_NOT_EXPOSED == NOT_EXPOSED


def test_a_host_without_cpufreq_records_not_exposed_with_its_evidence(tmp_path):
    doc = ab.host_env(proc_root=fake_proc(tmp_path), sys_root=l40_sys(tmp_path), cpus=[1, 2])
    assert (doc["governor"], doc["cpufreq_driver"], doc["boost"]) == (NOT_EXPOSED,) * 3
    assert doc["cpufreq_interface"] == "absent"
    assert "cpu*/cpufreq" in doc["cpufreq_evidence"] and "policy*" in doc["cpufreq_evidence"]
    assert doc["cpu_freq_khz"] == {"1": None, "2": None}


@pytest.mark.parametrize("trace", ["boost", "policy", "one_cpufreq"])
def test_any_trace_of_a_cpufreq_interface_is_not_evidence(tmp_path, trace):
    root = l40_sys(tmp_path, **{trace: True})
    assert ab.cpufreq_interface_absent(root) is None
    doc = ab.cpufreq_state(root)
    assert "cpufreq_interface" not in doc and doc["governor"] != NOT_EXPOSED


def test_no_cpu_directory_or_no_cpus_is_not_evidence(tmp_path):
    assert ab.cpufreq_interface_absent(str(tmp_path / "none")) is None
    (tmp_path / "s" / "devices" / "system" / "cpu").mkdir(parents=True)
    assert ab.cpufreq_interface_absent(str(tmp_path / "s")) is None


def test_a_host_with_cpufreq_is_recorded_as_before(tmp_path):
    doc = ab.cpufreq_state(fake_sys(tmp_path), cpus=[0])
    assert (doc["governor"], doc["boost"]) == ("schedutil", "1")
    assert "cpufreq_interface" not in doc and "cpufreq_evidence" not in doc


@pytest.mark.parametrize("kind", ["l40", "boost", "policy", "one_cpufreq", "cpufreq"])
def test_the_t_level_record_and_the_driver_use_one_absence_test(tmp_path, kind):
    root = fake_sys(tmp_path) if kind == "cpufreq" else \
        l40_sys(tmp_path, **({} if kind == "l40" else {kind: True}))
    stored = seed_arms.host_cpufreq_identity(root)
    assert (stored is not None) == (ab.cpufreq_interface_absent(root) is not None)
    if stored is not None:
        doc = ab.cpufreq_state(root)
        assert stored == {"governor": doc["governor"], "boost": doc["boost"],
                          "interface": doc["cpufreq_interface"]}


def test_the_driver_records_the_interface_and_the_mhz_sample():
    text = DRIVER.read_text()
    assert 'print(f"host_cpufreq_interface={doc[\'cpufreq_interface\']}")' in text
    assert "cpu-mhz-sample \\\n            --cpus \"${RECORD_CPUS}\" --out \"${RUN_DIR}/cpu-mhz.csv\"" in text
    assert 'backend cpu-mhz-summary --csv "${RUN_DIR}/cpu-mhz.csv" >> "${MANIFEST}"' in text
    assert 'stale-rootfs --state-root "${STATE_ROOT}"' in text
    # the before/after comparison covers the interface too
    after = text[text.index("# ------------------------------------------------------------------ host records after the run"):]
    assert "cpufreq_interface" in after


# --- decision 2: the effective-frequency sample (report only) ---------------------------------

def cpuinfo(tmp_path, mhz):
    proc = tmp_path / "p"
    proc.mkdir(exist_ok=True)
    (proc / "cpuinfo").write_text("".join(f"processor\t: {c}\ncpu MHz\t\t: {m}\n\n"
                                          for c, m in mhz.items()))
    return str(proc)


def test_cpuinfo_mhz_reads_every_cpu(tmp_path):
    assert ab.cpuinfo_mhz(cpuinfo(tmp_path, {0: "2400.000", 1: "3701.250"})) == {0: 2400.0,
                                                                                1: 3701.25}


def test_the_mhz_sample_and_its_start_middle_end_summary(tmp_path):
    proc = cpuinfo(tmp_path, {1: "1000.0", 2: "2000.0", 3: "3000.0"})
    sleeps = []

    def stop():
        return len(sleeps) >= 80         # 0.5-s steps: four 10-s intervals, then the stop

    out = tmp_path / "mhz.csv"
    n = ab.cpu_mhz_sample([2, 1], str(out), interval=10, proc_root=proc, stop=stop,
                          sleep=sleeps.append)
    lines = out.read_text().splitlines()
    assert lines[0] == "tick,utc,cpu,mhz" and len(lines) == 1 + 2 * n
    assert n == 5 and set(sleeps) == {0.5}
    summary = dict(ab.cpu_mhz_summary(str(out)))
    assert summary["cpu_mhz.ticks"] == str(n)
    for label in ("start", "middle", "end"):
        assert summary[f"cpu_mhz.{label}.1"] == "1000.0"
        assert summary[f"cpu_mhz.{label}.2"] == "2000.0"
    assert "cpu_mhz.start.3" not in summary


def test_an_empty_mhz_sample_summarises_to_no_ticks(tmp_path):
    (tmp_path / "e.csv").write_text("tick,utc,cpu,mhz\n")
    assert ab.cpu_mhz_summary(str(tmp_path / "e.csv")) == [("cpu_mhz.ticks", "0")]


# --- decision 2: V-3 ------------------------------------------------------------------------

V3_L40 = {"execution_backend": "apptainer", "host_boot_id": "b-1",
          "host_kernel": "6.8.0-87-generic", "host_microcode": "0xa101154",
          "host_governor": NOT_EXPOSED, "host_boost": NOT_EXPOSED,
          "host_cpufreq_interface": "absent"}


def v3(tmp_path, monkeypatch, run=None, calcheck=None):
    rel = "experiments/results/misc/seed-calcheck-x/stateless/x_r1"
    d = tmp_path / rel
    d.mkdir(parents=True)
    ref = {k: v for k, v in dict(V3_L40, **(calcheck or {})).items() if v is not None}
    d.joinpath("run_manifest.txt").write_text("".join(f"{k}={v}\n" for k, v in ref.items()))
    monkeypatch.setattr(vsr, "CALIBRATION_ROOT", str(tmp_path))
    v = vsr.Validation(str(tmp_path / "run"), "attack")
    m = {k: x for k, x in dict(V3_L40, calcheck_run_dir=rel, **(run or {})).items()
         if x is not None}
    vsr.check_host_identity(v, m)
    return [x["reason_code"] for x in v.voids], v


def test_v3_accepts_not_exposed_recorded_identically_on_both_sides(tmp_path, monkeypatch):
    codes, v = v3(tmp_path, monkeypatch)
    assert codes == []
    assert v.report["host_identity"]["keys"]["host_cpufreq_interface"] == {
        "run": "absent", "calcheck": "absent"}


@pytest.mark.parametrize("side", ["run", "calcheck"])
def test_v3_not_exposed_without_the_evidence_is_unrecorded(tmp_path, monkeypatch, side):
    edit = {"host_cpufreq_interface": None}
    codes, _v = v3(tmp_path, monkeypatch, **{side: edit})
    assert "HOST_IDENTITY_UNRECORDED" in codes


@pytest.mark.parametrize("side", ["run", "calcheck"])
def test_v3_not_exposed_against_a_value_is_unrecorded(tmp_path, monkeypatch, side):
    edit = {"host_governor": "performance", "host_boost": "1", "host_cpufreq_interface": None}
    codes, _v = v3(tmp_path, monkeypatch, **{side: edit})
    assert set(codes) == {"HOST_IDENTITY_UNRECORDED", "HOST_IDENTITY_CHANGED"}


@pytest.mark.parametrize("key", ["host_governor", "host_boost"])
def test_v3_a_missing_field_still_voids(tmp_path, monkeypatch, key):
    codes, _v = v3(tmp_path, monkeypatch, run={key: None})
    assert codes == ["HOST_IDENTITY_UNRECORDED"]


def test_v3_an_unknown_interface_value_is_not_evidence(tmp_path, monkeypatch):
    codes, _v = v3(tmp_path, monkeypatch, run={"host_cpufreq_interface": "present"},
                   calcheck={"host_cpufreq_interface": "present"})
    assert codes == ["HOST_IDENTITY_UNRECORDED"] * 2


def test_v3_hosts_with_cpufreq_are_judged_as_before(tmp_path, monkeypatch):
    exposed = {"host_governor": "schedutil", "host_boost": "1", "host_cpufreq_interface": None}
    assert v3(tmp_path, monkeypatch, run=exposed, calcheck=exposed)[0] == []


# --- decision 2: the T-level record stores it -------------------------------------------------

RECORD_HOST_CPUFREQ = {"governor": NOT_EXPOSED, "boost": NOT_EXPOSED, "interface": "absent"}


SLOPES = {"library": 9.6064e-6, "gmpy2-loop": 3.6576e-6, "gmpy2-powmod": 0.9581e-6}


def record_inputs():
    """A run, its slopes and an equal-time point (tests/readiness/test_c1_cores_vs_time.py's
    laptop values), for cores_vs_time_report.t_level_record."""
    import cores_vs_time_report as rep
    run = {"run_id": "r1", "host_fingerprint": seed_arms.host_fingerprint(),
           "measured_utc": "20261027T060000Z", "c_ref_candidates": ["gmpy2-powmod"],
           "c_client_evaluator": "library",
           "labels": {"library": "library (CPython 3.12)",
                      "gmpy2-loop": "gmpy2-loop (gmpy2 2.2.1)",
                      "gmpy2-powmod": "gmpy2-powmod (gmpy2 2.2.1, GMP 6.3.0)"}}
    levels = seed_arms.derive_t_levels(
        {"c_ref_s_per_squaring": rep.decimal_string(SLOPES["gmpy2-powmod"])})
    mean = levels["L2"] * SLOPES["library"]
    equal = {"level": "L2", "t": levels["L2"], "vdf": {"mean_s": mean, "n": 20},
             "pow": {"hashcash": {"mean_s": mean * 1.02, "n": 30}}}
    return rep, run, equal


@pytest.fixture
def record_doc():
    rep, run, equal = record_inputs()
    return rep.t_level_record(run, SLOPES, equal)


def write(tmp_path, doc, name="r.json"):
    path = tmp_path / name
    path.write_text(json.dumps(doc))
    return str(path)


def test_a_record_may_store_host_cpufreq(tmp_path, record_doc):
    record = seed_arms.read_t_level_record(write(tmp_path, dict(record_doc,
                                                                host_cpufreq=RECORD_HOST_CPUFREQ)))
    assert record["host_cpufreq"] == RECORD_HOST_CPUFREQ
    assert "host_cpufreq" not in seed_arms.read_t_level_record(write(tmp_path, record_doc, "b"))


@pytest.mark.parametrize("value", [
    {"governor": "performance", "boost": "1", "interface": "present"},
    dict(RECORD_HOST_CPUFREQ, interface="unknown"),
    {"governor": NOT_EXPOSED, "boost": NOT_EXPOSED},
    None, "absent"])
def test_a_record_with_another_host_cpufreq_is_refused(tmp_path, record_doc, value):
    with pytest.raises(seed_arms.ArmConfigError, match="host_cpufreq"):
        seed_arms.read_t_level_record(write(tmp_path, dict(record_doc, host_cpufreq=value)))


def test_other_unknown_record_keys_are_still_refused(tmp_path, record_doc):
    with pytest.raises(seed_arms.ArmConfigError, match="unknown keys"):
        seed_arms.read_t_level_record(write(tmp_path, dict(record_doc, host_governor="x")))


def test_the_report_writes_host_cpufreq_only_for_a_host_without_cpufreq(tmp_path):
    rep, run, equal = record_inputs()
    assert "host_cpufreq" not in rep.t_level_record(run, SLOPES, equal)
    doc = rep.t_level_record(dict(run, host_cpufreq=RECORD_HOST_CPUFREQ), SLOPES, equal)
    assert doc["host_cpufreq"] == RECORD_HOST_CPUFREQ
    assert seed_arms.read_t_level_record(write(tmp_path, doc))["host_cpufreq"] == \
        RECORD_HOST_CPUFREQ


@pytest.mark.parametrize("identity", [None, RECORD_HOST_CPUFREQ])
def test_cores_vs_time_records_the_host_cpufreq(monkeypatch, identity):
    """APP-2: the manifest's host carries "cpufreq" only on a host without a cpufreq interface
    (no "cpufreq": null on a host with one); the report reads it with .get."""
    import cores_vs_time as cvt
    monkeypatch.setattr(cvt.seed_arms, "host_cpufreq_identity", lambda: identity)
    host = cvt._host({"t_series": {"evaluators": []}})
    if identity is None:
        assert "cpufreq" not in host
    else:
        assert host["cpufreq"] == RECORD_HOST_CPUFREQ
    assert {"hostname_fingerprint", "cpu_model", "git_commit", "evaluators"} <= set(host)
    report = (PROJECT_ROOT / "experiments" / "scripts" / "pow_equix" /
              "cores_vs_time_report.py").read_text()
    assert '"host_cpufreq": manifest["host"].get("cpufreq")' in report


# --- fix round 2 (R1R-1): the record's cpufreq identity is the host's ---------------------------

NO_CPUFREQ_TEXT = "not exposed by host;not exposed by host;absent"


def test_the_host_cpufreq_text_has_no_comma():
    """apptainer --env splits its value on commas."""
    assert seed_arms.host_cpufreq_text(None) == "none"
    assert seed_arms.host_cpufreq_text(RECORD_HOST_CPUFREQ) == NO_CPUFREQ_TEXT
    assert "," not in NO_CPUFREQ_TEXT


@pytest.mark.parametrize("host,identity,refused", [
    (None, None, False),                        # not under in_node: as before
    (None, RECORD_HOST_CPUFREQ, False),
    ("none", None, False),                      # host and container with cpufreq
    (NO_CPUFREQ_TEXT, RECORD_HOST_CPUFREQ, False),   # cluster-l40: both without
    (NO_CPUFREQ_TEXT, None, True),              # the container sees a cpufreq the host lacks
    ("none", RECORD_HOST_CPUFREQ, True),        # the container hides the host's cpufreq
])
def test_cores_vs_time_refuses_a_cpufreq_identity_unlike_the_hosts(monkeypatch, host, identity,
                                                                   refused):
    import cores_vs_time as cvt
    monkeypatch.setattr(cvt.seed_arms, "host_cpufreq_identity", lambda: identity)
    environ = {} if host is None else {seed_arms.HOST_CPUFREQ_ENV: host}
    assert (cvt.cpufreq_refusal(environ) is not None) == refused


def test_cores_vs_time_refuses_before_any_work(monkeypatch, tmp_path):
    """main() refuses first, the dry run included: nothing is created."""
    import cores_vs_time as cvt
    monkeypatch.setattr(cvt.seed_arms, "host_cpufreq_identity", lambda: None)
    monkeypatch.setenv(seed_arms.HOST_CPUFREQ_ENV, NO_CPUFREQ_TEXT)
    out = tmp_path / "out"
    with pytest.raises(SystemExit, match="cpufreq identity"):
        cvt.main(["--out-dir", str(out), "--label", "x", "--cpus", "1", "--dispatcher-cpu", "0",
                  "--run-id", "r", "--dry-run"])
    assert not out.exists()


@pytest.mark.parametrize("stored, run, ok", [
    (None, {"host_governor": "schedutil", "host_boost": "1"}, True),
    (None, {"host_governor": NOT_EXPOSED, "host_boost": NOT_EXPOSED,
            "host_cpufreq_interface": "absent"}, False),
    (RECORD_HOST_CPUFREQ, {"host_governor": NOT_EXPOSED, "host_boost": NOT_EXPOSED,
                           "host_cpufreq_interface": "absent"}, True),
    (RECORD_HOST_CPUFREQ, {"host_governor": NOT_EXPOSED, "host_boost": NOT_EXPOSED}, False),
    (RECORD_HOST_CPUFREQ, {"host_governor": "schedutil", "host_boost": "1"}, False),
])
def test_a_bound_run_matches_the_records_host_cpufreq(stored, run, ok):
    record = {} if stored is None else {"host_cpufreq": stored}
    why = vsr.t_level_cpufreq_mismatch(record, run)
    assert (why is None) == ok, why


# --- decision 1, the backend side: leftover run state -----------------------------------------

def test_stale_run_states_lists_the_users_directories(tmp_path):
    (tmp_path / "20261103T010203Z_r1").mkdir()
    (tmp_path / "file").write_text("")
    assert ab.stale_run_states(str(tmp_path)) == [str(tmp_path / "20261103T010203Z_r1")]
    assert ab.stale_run_states(str(tmp_path), uid=os.getuid() + 1) == []
    assert ab.stale_run_states(str(tmp_path / "absent")) == []


def test_the_guard_refuses_left_state_and_names_the_remedy(tmp_path, capsys):
    (tmp_path / "st" / "20261103T010203Z_r1").mkdir(parents=True)
    (tmp_path / "tmp").mkdir()
    assert ab.main(["stale-rootfs", "--dirs", str(tmp_path / "tmp"),
                    "--state-root", str(tmp_path / "st")]) == 1
    assert "remove-stale-state" in capsys.readouterr().err
    assert ab.main(["stale-rootfs", "--dirs", str(tmp_path / "tmp"),
                    "--state-root", str(tmp_path / "absent")]) == 0


def test_remove_stale_state_only_removes_a_run_directory_under_the_root(tmp_path):
    root = tmp_path / "st"
    run = root / "20261103T010203Z_r1"
    (run / "apptainer-tmp").mkdir(parents=True)
    (root / "keep").mkdir()
    deep = root / "x" / "20261103T010203Z_r2"
    deep.mkdir(parents=True)
    assert "is not a run state directory" in ab.remove_stale_state(
        str(root / "keep"), str(root), "apptainer", None)[0]
    assert ab.remove_stale_state(str(deep), str(root), "apptainer", None)
    assert ab.remove_stale_state(str(run), str(root), "apptainer", None) == []
    assert not run.exists() and (root / "keep").exists() and deep.exists()


def test_remove_tree_reports_what_it_cannot_remove(tmp_path, monkeypatch):
    target = tmp_path / "20261103T010203Z_r1"
    target.mkdir()
    monkeypatch.setattr(ab.shutil, "rmtree", lambda p: (_ for _ in ()).throw(OSError("EPERM")))
    assert "no fabric sandbox" in ab.remove_tree(str(target), "apptainer", None)[0]
    calls = []
    monkeypatch.setattr(ab.subprocess, "run", lambda argv, **kw: calls.append(argv))
    assert "could not be removed" in ab.remove_tree(str(target), "apptainer", "/sb")[0]
    assert calls[0][:4] == ["apptainer", "exec", "--fakeroot", "--contain"]
    assert calls[0][-4:] == ["/sb", "rm", "-rf", str(target)]


def test_the_driver_removes_its_own_state_on_exit():
    text = DRIVER.read_text()
    cleanup = text[text.index("cleanup()"):]
    cleanup = cleanup[:cleanup.index("\n}\n")]
    assert 'backend remove-run-state --plan "${PLAN}"' in cleanup
    assert 'kill "${MHZ_PID}"' in cleanup or "MHZ_PID" in cleanup
