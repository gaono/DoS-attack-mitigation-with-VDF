"""O-11 / O-12 (Part B): a comparison run is bound to a passing calibration check of its own
host topology, under its campaign manifest, whose records carry that topology.

Everything is built in scratch checkouts (calibration_fixture.py); the real records,
registries and manifest are only read. No SEED, no Docker.
"""

import hashlib
import json
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SEED_DIR / "lib"))

import calibration_binding as cb  # noqa: E402
import calibration_fixture as cf  # noqa: E402
import seed_arms  # noqa: E402


def snapshot(n=6, hypervisor=False, core_offset=0, governor=None, no_turbo=None):
    cpus = list(range(n))
    return {"schema": "cpu-topology/2", "online": cpus,
            "cpus": {str(c): {"package": 0, "die": None, "core_id": c + core_offset,
                              "siblings": [c], "scaling_driver": None,
                              "scaling_governor": governor, "cpuinfo_max_freq": None}
                     for c in cpus},
            "numa_nodes": {"0": cpus}, "cpuset_effective": cpus, "hypervisor": hypervisor,
            "turbo": {"intel_pstate_no_turbo": no_turbo, "cpufreq_boost": None}}


SNAP = snapshot()
OTHER = snapshot(core_offset=10)


def map_items(cal, k=2):
    """C6: the run's resolved map as its manifest records it (cpu_map.<role>, cpu_map_sha256),
    with its k (attacker_k, F-CALK)."""
    return {**dict(seed_arms.campaign_cpu_map_items(cal["campaign"], k)), "attacker_k": str(k)}


def run_of(cal, arm="vdf", **over):
    run = {"calcheck_run_dir": cal.get("calcheck_rel"), "arm": arm,
           "topology_sha256": cal["topology_sha256"],
           "campaign_manifest_sha256": cal["campaign_sha256"],
           "virtualized_host_opt_in": "False",
           "host_fingerprint": cal["host_fingerprint"], "git_head": cal["git_head"],
           "foundation_commit": cal["foundation"],
           "kernel_release": cal["kernel_release"], "cpu_microcode": cal["cpu_microcode"],
           **map_items(cal)}
    if arm in cal["records"]:
        run.update(pow_calibration_id=cal["records"][arm]["calibration_id"],
                   pow_calibration_sha256=cal["records"][arm]["sha256"])
    run.update(over)
    return run


def problems(root, cal, **run_over):
    campaign = seed_arms.load_campaign_manifest_file(str(cal["campaign_path"]))
    return cb.binding_problems(str(root), campaign, run_of(cal, **run_over))


def codes(found):
    return {p["code"] for p in found}


@pytest.mark.parametrize("arm", ["vdf", "hashcash", "equix"])
def test_a_matching_calibration_binds_the_run(tmp_path, arm):
    cal = cf.build(tmp_path, SNAP)
    assert problems(tmp_path, cal, arm=arm) == []


def test_frozen_records_without_topology_need_a_fresh_calibration(tmp_path):
    cal = cf.build(tmp_path, SNAP, with_topology=False)
    found = problems(tmp_path, cal)
    assert codes(found) == {"CALIBRATION_PREDATES_TOPOLOGY"}
    assert len(found) == 3          # one per pinned PoW record and the VDF reference (F-02)
    assert all("predates topology recording" in p["detail"]
               and "fresh calibration on this host is required" in p["detail"] for p in found)


def test_the_real_frozen_records_predate_topology_recording():
    campaign = seed_arms.load_campaign_manifest_file(str(cf.CAMPAIGN_FIXTURE))
    for arm in ("hashcash", "equix"):
        record = json.loads((PROJECT_ROOT / campaign["arms"][arm]["record_path"]).read_text())
        found, digest = cb.record_topology(record, label=arm)
        assert digest is None and codes(found) == {"CALIBRATION_PREDATES_TOPOLOGY"}


@pytest.mark.parametrize("rel", [None, "", "/abs/experiments/results/x",
                                 "experiments/results/../x", "logs/calcheck", "docs/x",
                                 # D-5: a calibration check lives in misc, never elsewhere
                                 "experiments/results/exp-pc/x",
                                 "experiments/results/seed-calcheck-x/stateless/r1"])
def test_a_calcheck_path_outside_the_results_tree_is_refused(tmp_path, rel):
    cal = cf.build(tmp_path, SNAP)
    assert codes(problems(tmp_path, cal, calcheck_run_dir=rel)) == {"CALIBRATION_CALCHECK_PATH"}


def test_a_missing_calcheck_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP, calcheck=False)
    found = problems(tmp_path, cal, calcheck_run_dir=cf.CALCHECK_REL)
    assert codes(found) == {"CALIBRATION_CALCHECK_MISSING"}


@pytest.mark.parametrize("kw", [dict(marker=None), dict(marker="FAIL"), dict(overall="FAIL"),
                                dict(fail_marker=True)])
def test_a_calcheck_that_did_not_pass_is_refused(tmp_path, kw):
    cal = cf.build(tmp_path, SNAP, **kw)
    assert "CALIBRATION_NOT_PASSED" in codes(problems(tmp_path, cal))


def test_a_calcheck_of_another_topology_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP, calcheck_topology=OTHER)
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_TOPOLOGY_MISMATCH"}


def test_records_measured_on_another_topology_are_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP, record_snapshot=OTHER)
    found = problems(tmp_path, cal)
    assert codes(found) == {"CALIBRATION_TOPOLOGY_MISMATCH"} and len(found) == 3


def test_a_run_on_another_topology_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    found = problems(tmp_path, cal, topology_sha256=cf.snapshot_sha256(OTHER))
    assert codes(found) == {"CALIBRATION_TOPOLOGY_MISMATCH"}


@pytest.mark.parametrize("other", [snapshot(governor="powersave"), snapshot(no_turbo=1)],
                         ids=["governor", "turbo"])
def test_another_governor_or_turbo_setting_does_not_bind(tmp_path, other):
    """OD-14 (MH-14): the frequency settings are part of the topology. A run under another
    governor or turbo setting than its calibration check and records is not bound; so are a
    check and records made under another setting than the run's."""
    cal = cf.build(tmp_path / "run", SNAP)
    found = problems(tmp_path / "run", cal, topology_sha256=cf.snapshot_sha256(other))
    assert codes(found) == {"CALIBRATION_TOPOLOGY_MISMATCH"}
    cal = cf.build(tmp_path / "check", SNAP, calcheck_topology=other, record_snapshot=other)
    assert codes(problems(tmp_path / "check", cal)) == {"CALIBRATION_TOPOLOGY_MISMATCH"}


def test_a_record_of_schema_1_does_not_bind(tmp_path):
    """OD-14: a record made before schema 2 names a cpu-topology/1 snapshot; it must be made
    again (the server recalibration makes new records)."""
    old = {"schema": "cpu-topology/1", "online": [0], "cpus": {"0": {
        "package": 0, "die": None, "core_id": 0, "siblings": [0]}}, "numa_nodes": {"0": [0]},
        "cpuset_effective": [0], "hypervisor": False}
    cal = cf.build(tmp_path, SNAP, record_snapshot=old)
    assert "CALIBRATION_TOPOLOGY_MALFORMED" in codes(problems(tmp_path, cal))


def test_a_calcheck_under_another_campaign_manifest_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP, calcheck_campaign_sha="0" * 64)
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_MANIFEST_MISMATCH"}


def test_a_calcheck_of_other_records_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP, calcheck_records={"hashcash": ("hashcash-x", "1" * 64)})
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_RECORD_MISMATCH"}


def test_a_pow_run_with_another_record_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    found = problems(tmp_path, cal, arm="equix", pow_calibration_sha256="2" * 64)
    assert codes(found) == {"CALIBRATION_RECORD_MISMATCH"}


def test_a_calcheck_with_another_virtualized_host_opt_in_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP, opt_in="True")
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_HOST_MISMATCH"}


def test_a_record_whose_topology_digest_is_not_its_snapshots_is_malformed(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    rel = cal["records"]["hashcash"]["rel"]
    record = json.loads((tmp_path / rel).read_text())
    record["measurement"]["cpu_topology"]["sha256"] = "3" * 64
    found, digest = cb.record_topology(record, label="x")
    assert digest is None and codes(found) == {"CALIBRATION_TOPOLOGY_MALFORMED"}


def cli(tmp_path, cal, kv, arm="vdf", k=2):
    kv_path = tmp_path / "topology.kv"
    kv_path.write_text("".join(f"{k}={v}\n" for k, v in kv.items()))
    return subprocess.run([sys.executable, str(SEED_DIR / "lib" / "calibration_binding.py"), "check",
                           "--repo-root", str(tmp_path), "--campaign-manifest",
                           str(cal["campaign_path"]), "--calcheck-run", cf.CALCHECK_REL,
                           "--topology-kv", str(kv_path), "--arm", arm,
                           "--attacker-k", str(k)],
                          capture_output=True, text=True, timeout=60)


def committed(root):
    """``root``'s HEAD after a commit of whatever it holds now (the CLI reads the run's HEAD
    from the repository, as the render does). D5: cf.build made ``root`` a repository whose
    .gitignore already ignores the check and topology.kv, so the commit may be empty."""
    cf.git(root, "add", "-A")
    cf.git(root, "commit", "-q", "--allow-empty", "-m", "scratch")
    return cf.git(root, "rev-parse", "HEAD")


def test_the_cli_binds_or_refuses(tmp_path):
    cal = cf.build(tmp_path / "ok", SNAP, calcheck=False)
    cf.write_calcheck(tmp_path / "ok", cal, git_head=committed(tmp_path / "ok"))
    kv = {"topology_sha256": cal["topology_sha256"], "virtualized_host_opt_in": "False",
          "kernel_release": cf.KERNEL_RELEASE, "cpu_microcode": cf.CPU_MICROCODE,
          **map_items(cal)}
    r = cli(tmp_path / "ok", cal, kv, arm="equix")
    assert r.returncode == 0, r.stderr
    old = cf.build(tmp_path / "old", SNAP, with_topology=False, calcheck=False)
    cf.write_calcheck(tmp_path / "old", old, git_head=committed(tmp_path / "old"))
    r = cli(tmp_path / "old", old, kv)
    assert r.returncode == 1 and "CALIBRATION_PREDATES_TOPOLOGY" in r.stderr
    stale = cf.build(tmp_path / "stale", SNAP, calcheck=False)
    cf.write_calcheck(tmp_path / "stale", stale, git_head="d" * 40)
    committed(tmp_path / "stale")
    r = cli(tmp_path / "stale", stale, kv)
    assert r.returncode == 1 and "CALIBRATION_HEAD_MISMATCH" in r.stderr


# --- review round 1 (C4): malformed check files void the binding, never crash it ----------

def test_a_non_utf8_marker_is_not_a_pass(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    (tmp_path / cf.CALCHECK_REL / "CALCHECK_PASS").write_bytes(b"PASS\n\xff\xfe\n")
    assert "CALIBRATION_NOT_PASSED" in codes(problems(tmp_path, cal))


def test_a_non_utf8_check_manifest_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    (tmp_path / cf.CALCHECK_REL / "run_manifest.txt").write_bytes(b"calcheck=1\n\xff\n")
    assert "CALIBRATION_CALCHECK_MISSING" in codes(problems(tmp_path, cal))


def test_a_run_directory_that_is_not_a_calibration_check_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    path = tmp_path / cf.CALCHECK_REL / "run_manifest.txt"
    path.write_text(path.read_text().replace("calcheck=1", "calcheck=0"))
    assert "CALIBRATION_CALCHECK_MISSING" in codes(problems(tmp_path, cal))


@pytest.mark.parametrize("where", ["CALCHECK_PASS", "run_manifest.txt"])
def test_one_source_naming_another_topology_is_refused(tmp_path, where):
    cal = cf.build(tmp_path, SNAP)
    path = tmp_path / cf.CALCHECK_REL / where
    path.write_text(path.read_text().replace(cal["topology_sha256"], "4" * 64))
    found = problems(tmp_path, cal)
    assert codes(found) == {"CALIBRATION_TOPOLOGY_MISMATCH"} and len(found) == 1
    assert where in found[0]["detail"]


@pytest.mark.parametrize("content", ["{not json", json.dumps({"schema": "cpu-topology/1"})])
def test_a_malformed_check_snapshot_is_a_topology_mismatch(tmp_path, content):
    cal = cf.build(tmp_path, SNAP)
    (tmp_path / cf.CALCHECK_REL / "topology.json").write_text(content)
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_TOPOLOGY_MISMATCH"}


def test_a_non_utf8_result_is_not_a_pass(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    (tmp_path / cf.CALCHECK_REL / "calcheck" / "calcheck_result.json").write_bytes(b"\xff")
    assert "CALIBRATION_NOT_PASSED" in codes(problems(tmp_path, cal))



# --- F-02 (Part B): the calibration of this host, at this commit ----------------------------

OTHER_HOST = seed_arms.host_fingerprint("another-host")


def test_the_host_fingerprint_is_the_pow_pilot_salted_hostname_hash():
    sys.path.insert(0, str(PROJECT_ROOT))
    from experiments.scripts.pow_pilot import environment
    import hashlib
    for name in ("server-h100", "laptop", "dös-vdf", ""):
        assert seed_arms.host_fingerprint(name) == hashlib.sha256(
            environment.HOSTNAME_SALT + name.encode("utf-8")).hexdigest()


def test_the_real_records_and_reference_name_no_host():
    campaign = seed_arms.load_campaign_manifest_file(str(cf.CAMPAIGN_FIXTURE))
    paths = [campaign["arms"][a]["record_path"] for a in ("hashcash", "equix")]
    paths.append(campaign["arms"]["vdf"]["reference_path"])
    for rel in paths:
        doc = json.loads((PROJECT_ROOT / rel).read_text())
        found, host = cb.record_host(doc, label=rel)
        assert host is None and codes(found) == {"CALIBRATION_HOST_UNKNOWN"}, rel


def test_records_without_a_host_need_a_fresh_calibration(tmp_path):
    cal = cf.build(tmp_path, SNAP, with_host=False)
    found = problems(tmp_path, cal)
    assert codes(found) == {"CALIBRATION_HOST_UNKNOWN"} and len(found) == 3


def test_records_made_on_another_host_are_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP, host=OTHER_HOST)
    found = problems(tmp_path, cal, host_fingerprint=cf.this_host())
    assert "CALIBRATION_HOST_MISMATCH" in codes(found)
    assert sum(p["code"] == "CALIBRATION_HOST_MISMATCH" for p in found) >= 3


def test_a_record_whose_two_host_fields_disagree_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    rel = cal["records"]["hashcash"]["rel"]
    record = json.loads((tmp_path / rel).read_text())
    record["hardware"]["hostname_salted_sha256"] = OTHER_HOST
    found, host = cb.record_host(record, label="x")
    assert host is None and codes(found) == {"CALIBRATION_HOST_MISMATCH"}


@pytest.mark.parametrize("value", ["", "ABC", "sha256:" + "a" * 64, "a" * 63, 123, None])
def test_a_malformed_host_fingerprint_is_refused(tmp_path, value):
    record = {"measurement": {"host_fingerprint": value}, "hardware": {}}
    found, host = cb.record_host(record, label="x")
    assert host is None and found


def test_a_calcheck_on_another_host_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP, calcheck_host=OTHER_HOST)
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_HOST_MISMATCH"}


def test_a_calcheck_that_names_no_host_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    path = tmp_path / cf.CALCHECK_REL / "run_manifest.txt"
    path.write_text("".join(l + "\n" for l in path.read_text().splitlines()
                            if not l.startswith("host_fingerprint=")))
    assert "CALIBRATION_HOST_UNKNOWN" in codes(problems(tmp_path, cal))


@pytest.mark.parametrize("kw", [dict(git_head="b" * 40), dict(git_dirty="True"),
                                dict(git_head=None), dict(git_dirty=None)])
def test_a_calcheck_of_another_or_a_dirty_commit_is_refused(tmp_path, kw):
    """A check that records no commit or dirty flag has none to compare after teardown
    either: CAL-5 refuses that too (CALIBRATION_GIT_STATE_CHANGED, owner 2026-10-19)."""
    cal = cf.build(tmp_path, SNAP, **kw)
    unrecorded = None in kw.values()
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_HEAD_MISMATCH"} | (
        {"CALIBRATION_GIT_STATE_CHANGED"} if unrecorded else set())


def test_a_run_of_another_commit_is_refused(tmp_path):
    """D5: the other commit is a real one in the foundation's scope (a docs/*.md change), so
    only the commit mismatch refuses the run."""
    cal = cf.build(tmp_path, SNAP)
    (tmp_path / "docs" / "note.md").write_text("a later note\n")
    cf.git(tmp_path, "add", "docs/note.md")
    cf.git(tmp_path, "commit", "-q", "-m", "a note")
    later = cf.git(tmp_path, "rev-parse", "HEAD")
    assert codes(problems(tmp_path, cal, git_head=later)) == {"CALIBRATION_HEAD_MISMATCH"}


def test_a_reference_other_than_the_pinned_one_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    path = tmp_path / cf.VDF_REFERENCE_REL
    path.write_text(path.read_text().replace('"base_t": 5000', '"base_t": 5001'))
    assert "CALIBRATION_RECORD_MISMATCH" in codes(problems(tmp_path, cal))


@pytest.mark.parametrize("edit", [
    lambda r: r.pop("vdf_reference"),
    lambda r: r["hashcash"].update(sha256="5" * 64),
    lambda r: r["equix"].update(path="docs/elsewhere.json"),
    lambda r: r.clear(),
])
def test_a_calcheck_that_read_other_references_is_refused(tmp_path, edit):
    cal = cf.build(tmp_path, SNAP, calcheck=False)
    refs = cf.pinned_references(cal)
    edit(refs)
    cf.write_calcheck(tmp_path, cal, reference_records=refs)
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_RECORD_MISMATCH"}


def test_same_host_other_topology_is_only_a_topology_problem(tmp_path):
    cal = cf.build(tmp_path, SNAP, record_snapshot=OTHER)
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_TOPOLOGY_MISMATCH"}


def test_same_topology_other_host_is_only_a_host_problem(tmp_path):
    cal = cf.build(tmp_path, SNAP, host=OTHER_HOST, calcheck_host=cf.this_host())
    found = problems(tmp_path, cal, host_fingerprint=cf.this_host())
    assert codes(found) == {"CALIBRATION_HOST_MISMATCH"}


def test_the_record_path_cli_reads_the_manifest(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    for arm in ("hashcash", "equix"):
        r = subprocess.run([sys.executable, str(SEED_DIR / "lib" / "calibration_binding.py"),
                            "record-path", "--campaign-manifest", str(cal["campaign_path"]),
                            "--arm", arm], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and r.stdout.strip() == cal["records"][arm]["rel"], r.stderr
    r = subprocess.run([sys.executable, str(SEED_DIR / "lib" / "calibration_binding.py"),
                        "record-path", "--campaign-manifest", str(cal["campaign_path"]),
                        "--arm", "vdf"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "vdf" in r.stderr


# --- P-B11 (owner round 2): the same kernel release and CPU microcode -------------------

@pytest.mark.parametrize("kw,code", [(dict(calcheck_kernel="6.9.0-other"),
                                      "CALIBRATION_KERNEL_MISMATCH"),
                                     (dict(calcheck_microcode="0xb4"),
                                      "CALIBRATION_MICROCODE_MISMATCH")])
def test_a_calcheck_on_another_kernel_or_microcode_is_refused(tmp_path, kw, code):
    cal = cf.build(tmp_path, SNAP, **kw)
    assert codes(problems(tmp_path, cal)) == {code}


@pytest.mark.parametrize("value", [None, "", "unknown"])
@pytest.mark.parametrize("key,code", [("calcheck_kernel", "CALIBRATION_KERNEL_UNKNOWN"),
                                      ("calcheck_microcode", "CALIBRATION_MICROCODE_UNKNOWN")])
def test_a_calcheck_that_does_not_record_the_kernel_or_microcode_does_not_bind(tmp_path, key,
                                                                               code, value):
    cal = cf.build(tmp_path, SNAP, **{key: value})
    assert codes(problems(tmp_path, cal)) == {code}


@pytest.mark.parametrize("value", [None, "", "unknown"])
@pytest.mark.parametrize("key,code", [("kernel_release", "CALIBRATION_KERNEL_UNKNOWN"),
                                      ("cpu_microcode", "CALIBRATION_MICROCODE_UNKNOWN")])
def test_a_run_that_does_not_record_the_kernel_or_microcode_is_not_bound(tmp_path, key, code,
                                                                         value):
    cal = cf.build(tmp_path, SNAP)
    assert codes(problems(tmp_path, cal, **{key: value})) == {code}


def test_the_cli_refuses_a_run_on_another_kernel(tmp_path):
    cal = cf.build(tmp_path, SNAP, calcheck=False)
    cf.write_calcheck(tmp_path, cal, git_head=committed(tmp_path))
    kv = {"topology_sha256": cal["topology_sha256"], "virtualized_host_opt_in": "False",
          "kernel_release": "6.9.0-other", "cpu_microcode": cf.CPU_MICROCODE,
          **map_items(cal)}
    r = cli(tmp_path, cal, kv)
    assert r.returncode == 1 and "CALIBRATION_KERNEL_MISMATCH" in r.stderr


def test_a_check_and_a_run_that_both_lack_the_kernel_report_both(tmp_path):
    cal = cf.build(tmp_path, SNAP, calcheck_kernel=None)
    found = [p for p in problems(tmp_path, cal, kernel_release=None)
             if p["code"] == "CALIBRATION_KERNEL_UNKNOWN"]
    assert len(found) == 2
    assert {("the run" in p["detail"]) for p in found} == {True, False}


# --- C6 (docs/plan_multihost.md E7): the check measured the run's map, every host ---------

def test_a_check_of_another_cpu_map_does_not_bind(tmp_path):
    cal = cf.build(tmp_path, SNAP, calcheck_cpu_map_sha="0" * 64)
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_CPU_MAP_MISMATCH"}


def test_a_check_made_before_c6_does_not_bind(tmp_path):
    """A seed-calcheck/2 result names neither the map nor the hosts' cells: check again."""
    cal = cf.build(tmp_path, SNAP)
    path = tmp_path / cf.CALCHECK_REL / "calcheck" / "calcheck_result.json"
    result = json.loads(path.read_text())
    del result["cpu_map_sha256"], result["cells"]
    path.write_text(json.dumps(result))
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_CPU_MAP_MISMATCH",
                                              "CALIBRATION_ROLE_UNMEASURED"}


@pytest.mark.parametrize("node,cell", [("legit-1", None), ("attacker-1", {"core": 3}),
                                       ("vdf-server", {"missing": "raw/x.json"})])
def test_a_host_the_check_did_not_measure_on_its_cpu_does_not_bind(tmp_path, node, cell):
    cal = cf.build(tmp_path, SNAP, calcheck=False)
    cells = cf.measured_cells(cal["campaign"])
    if cell is None:
        del cells[f"idle/{node}"]
    else:
        cells[f"idle/{node}"] = cell
    cf.write_calcheck(tmp_path, cal, calcheck_cells=cells)
    found = problems(tmp_path, cal)
    assert codes(found) == {"CALIBRATION_ROLE_UNMEASURED"} and node in found[0]["detail"]


def test_a_run_whose_map_gives_a_host_another_cpu_does_not_bind(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    assert codes(problems(tmp_path, cal, **{"cpu_map.legit-1": "4"})) == {
        "CALIBRATION_ROLE_UNMEASURED"}


def test_a_check_at_another_k_binds_only_where_that_k_starts_at_the_same_cpu(tmp_path):
    """The check measures an attacker host on its first cpu at the check's k. A run of
    another k is bound only when its attacker cpus start there too; the D-2 and the server
    maps (§9.7) start every k at one cpu."""
    def edit(data):
        data["cpu_map"]["attacker"]["attacker-1"]["2"] = "4-5"
    cal = cf.build(tmp_path, SNAP, campaign_edit=edit, calcheck_k=4)
    assert problems(tmp_path, cal, **map_items(cal, 4)) == []
    assert problems(tmp_path, cal, **map_items(cal, 1)) == []
    found = problems(tmp_path, cal, **map_items(cal, 2))
    assert codes(found) == {"CALIBRATION_ROLE_UNMEASURED"} and "attacker-1" in found[0]["detail"]


@pytest.mark.parametrize("k", [1, 2, 4])
def test_a_two_by_two_check_binds_runs_of_every_k(tmp_path, k):
    """The map's digest covers every k, and an attacker host measures on its first cpu at
    every k: one check binds the runs of every allowed k."""
    from seed_comparison_root import multi_host_campaign
    cal = cf.build(tmp_path, SNAP, campaign_edit=lambda d: multi_host_campaign(d, 2, 2))
    campaign = seed_arms.load_campaign_manifest_file(str(cal["campaign_path"]))
    run = run_of(cal, **map_items(cal, k))
    assert cb.binding_problems(str(tmp_path), campaign, run) == []
    assert set(cb.measuring_cpus(run, campaign)) == {"vdf-server", "legit-1", "legit-2",
                                                     "attacker-1", "attacker-2"}


# --- F-CALK (readiness audit 2026-10-16; owner 2026-10-17): one check at the largest k ------

@pytest.mark.parametrize("k", [1, 2, 4])
def test_a_check_at_the_largest_k_binds_the_runs_of_every_k(tmp_path, k):
    """CAL-K: one check at the largest k the campaign manifest configures (4 in v10) binds
    the runs of every k up to its own."""
    cal = cf.build(tmp_path, SNAP)
    assert problems(tmp_path, cal, **map_items(cal, k)) == []


@pytest.mark.parametrize("k,extra", [(1, set()), (2, set()),
                                     (4, {"CALIBRATION_K_ABOVE_CHECK"})])
def test_a_check_below_the_largest_k_binds_no_run(tmp_path, k, extra):
    """F-CALK: the GO rule reads the check's loaded cells, so the check must carry the
    heaviest attacker load. One made at k = 2 when the campaign manifest's largest k is 4
    binds no run (CALIBRATION_K_NOT_LARGEST), and a run above the check's k is refused for
    that as well (CALIBRATION_K_ABOVE_CHECK). Before the fix every run bound, whatever the
    check's k."""
    cal = cf.build(tmp_path, SNAP, calcheck_k=2)
    found = problems(tmp_path, cal, **map_items(cal, k))
    assert codes(found) == {"CALIBRATION_K_NOT_LARGEST"} | extra, found
    (largest,) = [p for p in found if p["code"] == "CALIBRATION_K_NOT_LARGEST"]
    assert "k=2" in largest["detail"] and "largest k is 4" in largest["detail"]


@pytest.mark.parametrize("where", ["check", "run"])
def test_a_check_or_a_run_that_records_no_k_does_not_bind(tmp_path, where):
    cal = cf.build(tmp_path, SNAP)
    if where == "check":
        path = tmp_path / cf.CALCHECK_REL / "run_manifest.txt"
        path.write_text("".join(line + "\n" for line in path.read_text().splitlines()
                                if not line.startswith("attacker_k=")))
        found = problems(tmp_path, cal)
    else:
        found = problems(tmp_path, cal, attacker_k=None)
    assert codes(found) == {"CALIBRATION_K_UNKNOWN"}, found


def test_a_run_whose_attacker_cpus_the_check_did_not_load_does_not_bind(tmp_path):
    """F-CALK, the audit's case: attacker-1's cpus at k = 2 (2 and 6) are not among its cpus
    at the check's k = 4 (2-5), so the check neither measured nor loaded cpu 6. The first cpu
    is the same, so C6's first-cpu rule passes: the k = 2 run is refused for the cpus
    (CALIBRATION_K_CPUS_UNCOVERED); the k = 1 and k = 4 runs bind."""
    def edit(data):
        data["cpu_map"]["attacker"]["attacker-1"]["2"] = "2,6"
    cal = cf.build(tmp_path, snapshot(n=8), campaign_edit=edit)
    for k in (1, 4):
        assert problems(tmp_path, cal, **map_items(cal, k)) == []
    found = problems(tmp_path, cal, **map_items(cal, 2))
    assert codes(found) == {"CALIBRATION_K_CPUS_UNCOVERED"}, found
    assert "attacker-1" in found[0]["detail"] and "[6]" in found[0]["detail"]


def test_the_cli_refuses_a_run_above_its_checks_k(tmp_path):
    """F-CALK: the driver passes the run's k (--attacker-k)."""
    cal = cf.build(tmp_path, SNAP, calcheck=False)
    cf.write_calcheck(tmp_path, cal, git_head=committed(tmp_path), calcheck_k=2)
    kv = {"topology_sha256": cal["topology_sha256"], "virtualized_host_opt_in": "False",
          "kernel_release": cf.KERNEL_RELEASE, "cpu_microcode": cf.CPU_MICROCODE,
          **dict(seed_arms.campaign_cpu_map_items(cal["campaign"], 4))}
    r = cli(tmp_path, cal, kv, k=4)
    assert r.returncode == 1, r.stderr
    assert "CALIBRATION_K_ABOVE_CHECK" in r.stderr and "CALIBRATION_K_NOT_LARGEST" in r.stderr


def test_the_largest_k_cli_reads_the_campaign_manifest(tmp_path):
    """F-CALK: the driver's CALCHECK=1 k (calibration_binding.py largest-k)."""
    cal = cf.build(tmp_path, SNAP, calcheck=False)
    r = subprocess.run([sys.executable, str(SEED_DIR / "lib" / "calibration_binding.py"),
                        "largest-k", "--campaign-manifest", str(cal["campaign_path"])],
                       capture_output=True, text=True, timeout=60)
    assert (r.returncode, r.stdout) == (0, "4\n"), r.stderr


# --- D5 (owner, 2026-10-15): the run's commit lies in the foundation commit's scope --------

def commit_file(root, rel, text="x\n"):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    cf.git(root, "add", rel)
    cf.git(root, "commit", "-q", "-m", f"change {rel}")
    return cf.git(root, "rev-parse", "HEAD")


def scope_details(root, head):
    return [p["detail"] for p in cb.foundation_problems(str(root), head)
            if p["code"] == "CALIBRATION_FOUNDATION_SCOPE"]


DELETE = object()
ANCHOR_DOCS = {
    "set": {"foundation_commit": "a" * 40},
    "placeholder": {"foundation_commit": None},
    "short": {"foundation_commit": "abc"},
    "upper": {"foundation_commit": "A" * 40},
    "no key": {"foundation_commit": DELETE},
    "other family": {"schema_family": "other"},
    "schema 2": {"schema_version": 2},
}


def test_the_foundation_scope_is_validate_records_with_the_campaign_manifest():
    """D5: the paths a commit after the foundation may touch are validate_record's
    recalibration patterns and the campaign manifest; the forbidden roots, the anchor file and
    the merge allowlist are validate_record's (built from src.pow.backends, never spelled in
    the SEED code: F-02)."""
    from experiments.scripts.pow_calibration import validate_record as vr
    patterns, forbidden = cb.campaign_scope()
    assert patterns == vr.RECALIBRATION_PATTERNS + (seed_arms.CAMPAIGN_MANIFEST_REL,)
    assert forbidden == vr.ANCHORS[vr.ANCHOR_RECALIBRATION]["forbidden_roots"]
    assert (seed_arms.ANCHOR_FILE, seed_arms.ANCHOR_SCHEMA_FAMILY) == (
        vr.RECALIBRATION_ANCHOR_FILE, vr.RECALIBRATION_ANCHOR_SCHEMA_FAMILY)
    assert PROJECT_ROOT / cb.MERGE_ALLOWLIST_REL == vr.MERGE_ALLOWLIST_PATH
    assert cb.merge_allowlist(str(PROJECT_ROOT)) == vr.load_merge_allowlist()


@pytest.mark.parametrize("name", sorted(ANCHOR_DOCS))
def test_the_anchor_is_read_as_validate_record_reads_it(tmp_path, name):
    """D5: the anchor file, read here with the standard library alone, gives
    validate_record.read_recalibration_anchor's foundation, and a document it refuses (or a
    missing file) names none."""
    from experiments.scripts.pow_calibration import validate_record as vr
    doc = json.loads((PROJECT_ROOT / seed_arms.ANCHOR_FILE).read_text())
    for key, value in ANCHOR_DOCS[name].items():
        if value is DELETE:
            doc.pop(key)
        else:
            doc[key] = value
    path = tmp_path / seed_arms.ANCHOR_FILE
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(doc))
    try:
        expected = vr.read_recalibration_anchor(tmp_path)
    except ValueError:
        expected = None
    foundation, reason = seed_arms.read_foundation(str(tmp_path))
    assert foundation == expected and (reason is None) == (expected is not None)
    (tmp_path / seed_arms.ANCHOR_FILE).unlink()
    assert seed_arms.read_foundation(str(tmp_path))[0] is None


def test_records_docs_the_anchor_and_the_manifest_may_follow_the_foundation(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    anchor = json.loads((tmp_path / cf.ANCHOR_REL).read_text())
    anchor["note"] = "a later note"             # the anchor stays readable, same foundation
    texts = {cf.ANCHOR_REL: json.dumps(anchor, indent=2) + "\n"}
    for rel in ("docs/POW/hashcash/calibration-2026-10/new-record.json",
                "docs/POW/equix/pilot-2026-10/run/manifest.json",
                "docs/calibration-2026-10/vdf-reference.json", "docs/decisions/note.md",
                cf.ANCHOR_REL, cf.CAMPAIGN_REL):
        head = commit_file(tmp_path, rel, texts.get(rel, "x\n"))
    assert cb.foundation_problems(str(tmp_path), head) == []
    assert cb.foundation_problems(str(tmp_path), cal["git_head"]) == []


@pytest.mark.parametrize("rel,why", [
    ("src/pow/server.py", "which may not change after the foundation commit"),
    ("experiments/seed/validation/validate_seed_run.py",
     "which may not change after the foundation commit"),
    ("tests/experiments/test_x.py", "which may not change after the foundation commit"),
    ("docs/POW/hashcash/calibration/FROZEN.md", "an archived or frozen record"),
    ("docs/calibration/summary.json", "an archived or frozen record"),
])
def test_a_commit_outside_the_campaign_allow_list_is_refused(tmp_path, rel, why):
    cf.build(tmp_path, SNAP)
    head = commit_file(tmp_path, rel)
    (detail,) = scope_details(tmp_path, head)
    assert f"touches {rel}, {why}" in detail


def test_a_merge_after_the_foundation_is_refused(tmp_path):
    cf.build(tmp_path, SNAP)
    cf.git(tmp_path, "checkout", "-q", "-b", "side")
    commit_file(tmp_path, "docs/side.md")
    cf.git(tmp_path, "checkout", "-q", "-")
    commit_file(tmp_path, "docs/main.md")
    cf.git(tmp_path, "merge", "-q", "--no-ff", "-m", "merge side", "side")
    (detail,) = scope_details(tmp_path, cf.git(tmp_path, "rev-parse", "HEAD"))
    assert "is a merge commit after the foundation" in detail


def test_a_commit_the_foundation_does_not_precede_is_refused(tmp_path):
    cf.build(tmp_path, SNAP)
    cf.git(tmp_path, "checkout", "-q", "--orphan", "other")
    cf.git(tmp_path, "commit", "-q", "-m", "unrelated")
    (detail,) = scope_details(tmp_path, cf.git(tmp_path, "rev-parse", "HEAD"))
    assert "is not an ancestor of the run's commit" in detail


@pytest.mark.parametrize("edit,text", [
    (lambda doc: doc.update(foundation_commit=None), "names no foundation commit"),
    (lambda doc: doc.update(foundation_commit="abc"), "is not 40 lowercase hex"),
    (lambda doc: doc.update(schema_family="other"), "is not a pow-recalibration-anchor"),
])
def test_an_unset_or_malformed_anchor_is_refused(tmp_path, edit, text):
    cal = cf.build(tmp_path, SNAP)
    path = tmp_path / cf.ANCHOR_REL
    doc = json.loads(path.read_text())
    edit(doc)
    path.write_text(json.dumps(doc))
    (detail,) = scope_details(tmp_path, cal["git_head"])
    assert text in detail


def test_a_missing_anchor_or_an_unknown_commit_is_refused(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    assert "is not a commit of" in scope_details(tmp_path, "c" * 40)[0]
    assert "is not 40 lowercase hex" in scope_details(tmp_path, "HEAD")[0]
    (tmp_path / cf.ANCHOR_REL).unlink()
    assert "is unreadable" in scope_details(tmp_path, cal["git_head"])[0]


def test_the_binding_refuses_a_check_and_run_after_a_code_change(tmp_path):
    """End to end: a check and a run at a commit that changed code after the foundation
    match in every other fact, and are not bound."""
    cal = cf.build(tmp_path, SNAP, calcheck=False)
    head = commit_file(tmp_path, "experiments/seed/lib/seed_arms.py", "# changed\n")
    cf.write_calcheck(tmp_path, cal, git_head=head)
    found = problems(tmp_path, cal, git_head=head)
    assert codes(found) == {"CALIBRATION_FOUNDATION_SCOPE"}
    assert "experiments/seed/lib/seed_arms.py" in found[0]["detail"]


def test_the_run_and_the_check_record_the_anchors_foundation(tmp_path):
    """D5 part 3: the run and its check record the foundation commit the anchor names;
    another value, wherever it is recorded, is CALIBRATION_FOUNDATION_MISMATCH."""
    cal = cf.build(tmp_path, SNAP)
    assert problems(tmp_path, cal) == []
    other = "9" * 40
    found = problems(tmp_path, cal, foundation_commit=other)
    assert codes(found) == {"CALIBRATION_FOUNDATION_MISMATCH"}
    assert f"the run records foundation_commit {other!r}" in found[0]["detail"]
    for recorded in (other, None):
        cf.write_calcheck(tmp_path, cal, foundation_commit=recorded)
        found = problems(tmp_path, cal)
        assert codes(found) == {"CALIBRATION_FOUNDATION_MISMATCH"}
        assert f"{cf.CALCHECK_REL} records foundation_commit {recorded!r}" in found[0]["detail"]


def test_an_anchor_without_a_foundation_refuses_by_scope_only(tmp_path):
    """Without the anchor's foundation commit there is nothing to compare the records with:
    the run is refused by CALIBRATION_FOUNDATION_SCOPE alone."""
    cal = cf.build(tmp_path, SNAP)
    path = tmp_path / cf.ANCHOR_REL
    doc = json.loads(path.read_text())
    doc["foundation_commit"] = None
    path.write_text(json.dumps(doc))
    assert codes(problems(tmp_path, cal)) == {"CALIBRATION_FOUNDATION_SCOPE"}


# --- CAL-1 + OBS-1 (owner, 2026-10-19): the provenance of every pinned record and reference --
# A record or the VDF reference binds a run only when it was made at a commit of the run's
# foundation scope, an ancestor of the run's commit, on a clean tree (CAL-1); every PoW record
# cites the VDF reference the campaign pins (OBS-1). The audit's scenarios: S1 a dirty record,
# S2 a record commit that is no repository commit, S3 a record made under the previous
# foundation after a re-anchor.

DOCS = ("hashcash", "equix", "vdf_reference")


def provenance(name):
    """The (commit path, dirty-flag path) of a record or the reference."""
    return cb.RECORD_PROVENANCE["reference" if name == "vdf_reference" else "record"]


def edit_one(name, path, value):
    """A record_edit setting ``path`` of record or reference ``name`` to ``value`` (DROP:
    removing it)."""
    def edit(which, doc):
        if which != name:
            return
        for key in path[:-1]:
            doc = doc[key]
        if value is DELETE:
            doc.pop(path[-1])
        else:
            doc[path[-1]] = value
    return edit


def provenance_details(found):
    return [p["detail"] for p in found if p["code"] == "CALIBRATION_RECORD_PROVENANCE"]


def test_the_fixtures_records_were_made_at_the_anchor_and_cite_the_pinned_reference(tmp_path):
    cal = cf.build(tmp_path, SNAP)
    for name in DOCS:
        rel = cf.VDF_REFERENCE_REL if name == "vdf_reference" else cal["records"][name]["rel"]
        doc = json.loads((tmp_path / rel).read_text())
        commit_path, dirty_path = provenance(name)
        assert (cb._field(doc, commit_path), cb._field(doc, dirty_path)) == (cal["made_at"],
                                                                           False)
    for arm in cb.POW_ARMS:
        doc = json.loads((tmp_path / cal["records"][arm]["rel"]).read_text())
        assert {cb._field(doc, p) for p in cb.RECORD_CITED_REFERENCE[arm]} == \
            {cal["vdf_reference"]["sha256"]}
    assert cf.git(tmp_path, "merge-base", "--is-ancestor", cal["made_at"], cal["git_head"]) == ""
    assert problems(tmp_path, cal) == []


@pytest.mark.parametrize("value", [True, None, "False", DELETE])
@pytest.mark.parametrize("name", DOCS)
def test_s1_a_record_made_on_a_tree_that_was_not_clean_does_not_bind(tmp_path, name, value):
    cal = cf.build(tmp_path, SNAP, record_edit=edit_one(name, provenance(name)[1], value))
    found = problems(tmp_path, cal)
    assert codes(found) == {"CALIBRATION_RECORD_PROVENANCE"}
    (detail,) = provenance_details(found)
    assert "was made on a tree that was not clean" in detail


@pytest.mark.parametrize("value,text", [("f" * 40, "is not a commit of"),
                                        ("abc", "names no commit it was made at"),
                                        (None, "names no commit it was made at"),
                                        (DELETE, "names no commit it was made at")])
@pytest.mark.parametrize("name", DOCS)
def test_s2_a_record_whose_commit_is_no_repository_commit_does_not_bind(tmp_path, name, value,
                                                                        text):
    cal = cf.build(tmp_path, SNAP, record_edit=edit_one(name, provenance(name)[0], value))
    found = problems(tmp_path, cal)
    assert codes(found) == {"CALIBRATION_RECORD_PROVENANCE"}
    (detail,) = provenance_details(found)
    assert text in detail


def test_s3_records_made_under_the_previous_foundation_do_not_bind_after_a_re_anchor(tmp_path):
    """A re-anchor without a C11 redo: a code change becomes the new foundation and the
    anchor names it; the run and its check are made at the new anchor. The records were made
    at the old anchor, which the new foundation does not precede."""
    cal = cf.build(tmp_path, SNAP, calcheck=False)
    foundation = commit_file(tmp_path, "src/pow/server.py", "# reviewed again\n")
    head = cf.set_anchor(tmp_path, foundation)
    cf.write_calcheck(tmp_path, cal, git_head=head, foundation_commit=foundation)
    found = problems(tmp_path, cal, git_head=head, foundation_commit=foundation)
    assert codes(found) == {"CALIBRATION_RECORD_PROVENANCE"}
    details = provenance_details(found)
    assert len(details) == 3
    assert all(f"the foundation commit {foundation} is not an ancestor of the commit it was "
               f"made at {cal['made_at']}" in d for d in details)


def test_a_record_made_at_a_commit_the_run_does_not_descend_from_does_not_bind(tmp_path):
    """The Equi-X record was made at a commit of the foundation's scope on a side branch the
    run's commit does not contain."""
    root = tmp_path / "root"
    root.mkdir()
    (root / "README.md").write_text("scratch\n")
    cf.anchor_repository(root)
    cf.git(root, "checkout", "-q", "-b", "side")
    side = commit_file(root, "docs/side.md")
    cf.git(root, "checkout", "-q", "-")
    cal = cf.build(root, SNAP, calcheck=False,
                   record_edit=edit_one("equix", provenance("equix")[0], side))
    head = committed(root)
    cf.write_calcheck(root, cal, git_head=head)
    found = problems(root, cal, git_head=head)
    assert codes(found) == {"CALIBRATION_RECORD_PROVENANCE"}
    (detail,) = provenance_details(found)
    assert cal["records"]["equix"]["calibration_id"] in detail
    assert f"made at {side}, which is not an ancestor of the run's commit {head}" in detail


@pytest.mark.parametrize("arm,path", [(arm, path) for arm in cb.POW_ARMS
                                      for path in cb.RECORD_CITED_REFERENCE[arm]])
@pytest.mark.parametrize("value", ["5" * 64, None, DELETE])
def test_obs1_a_record_citing_another_vdf_reference_does_not_bind(tmp_path, arm, path, value):
    cal = cf.build(tmp_path, SNAP, record_edit=edit_one(arm, path, value))
    found = problems(tmp_path, cal)
    assert codes(found) == {"CALIBRATION_RECORD_REFERENCE"}
    (detail,) = [p["detail"] for p in found]
    assert ".".join(path) in detail and cal["vdf_reference"]["sha256"] in detail


# --- Owner decision B3 (2026-11-11): the CAL-1 exception of the two job-592 record files ------
# After a re-anchor CAL-1 refuses every record made under the previous foundation (S3). The
# owner's exception lets exactly two record files stand. cb.CAL1_EXCEPTIONS names each by the
# sha256 of its bytes, with the commit it was made at and the foundation of that commit; CAL-1
# then checks that commit against the previous foundation. Nothing else is excepted.

JOB_592_COMMIT = "9b81523e2e5ffabfe6701592a13485abb5370182"
JOB_592_FOUNDATION = "7312bfb6ded2b8e1f2e7659116dc0b917d4d7bc1"
JOB_592_FILES = {
    "docs/POW/equix/calibration-2026-10/equix-target-20261110-1/equix-target-20261110-1.json":
        ("record", "b6879cc2e0f4cf5e869e87e58e2d2a0aefe7a25783e0835a6391ab4fc4b83d1f"),
    "docs/POW/equix/calibration-2026-10/vdf-d1-target-20261110-1/vdf-d1-target-20261110-1.json":
        ("reference", "73edb80a2aedada5b9372fd190e5102c8ef1dc17cd06e19be8925da7b7b95cea"),
}


def re_anchored(root, record_edit=None):
    """S3's scenario: (cal, the new foundation, the run's commit). The calibration set was
    made at cal["made_at"] under the previous foundation, cal["foundation"]; a code change
    became the new foundation, and the run and its check are made at the new anchor."""
    cal = cf.build(root, SNAP, calcheck=False, record_edit=record_edit)
    foundation = commit_file(root, "src/pow/server.py", "# reviewed again\n")
    head = cf.set_anchor(root, foundation)
    cf.write_calcheck(root, cal, git_head=head, foundation_commit=foundation)
    return cal, foundation, head


def file_sha256(cal, name):
    return (cal["vdf_reference"] if name == "vdf_reference" else cal["records"][name])["sha256"]


def excepted(cal, *names, **over):
    """A CAL1_EXCEPTIONS table of the files of ``names`` as the fixture made them."""
    return {file_sha256(cal, name): {"made_at": cal["made_at"], "foundation": cal["foundation"],
                                     **over} for name in names}


def bound(root, cal, foundation, head, notes=None):
    campaign = seed_arms.load_campaign_manifest_file(str(cal["campaign_path"]))
    run = run_of(cal, git_head=head, foundation_commit=foundation)
    return cb.binding_problems(str(root), campaign, run, notes=notes)


def test_b3_the_excepted_files_bind_after_a_re_anchor_and_any_other_record_is_refused(
        tmp_path, monkeypatch):
    """The Equi-X record and the VDF reference are excepted, as job 592's are. The Hashcash
    record was made at the same commit and is not in the table: it is refused as in S3."""
    cal, foundation, head = re_anchored(tmp_path)
    monkeypatch.setattr(cb, "CAL1_EXCEPTIONS", excepted(cal, "equix", "vdf_reference"))
    notes = []
    found = bound(tmp_path, cal, foundation, head, notes)
    assert codes(found) == {"CALIBRATION_RECORD_PROVENANCE"}
    (detail,) = provenance_details(found)
    assert cal["records"]["hashcash"]["calibration_id"] in detail
    assert (f"the foundation commit {foundation} is not an ancestor of the commit it was made "
            f"at {cal['made_at']}") in detail
    # each use of the exception is noted, with the file's sha256 and the previous foundation
    assert [n["code"] for n in notes] == ["CAL1_EXCEPTION"] * 2
    for note, name in zip(notes, ("equix", "vdf_reference")):
        assert file_sha256(cal, name) in note["detail"] and cal["foundation"] in note["detail"]
    # with the third file excepted too the run binds: no other check of the binding differs
    monkeypatch.setattr(cb, "CAL1_EXCEPTIONS", excepted(cal, *DOCS))
    assert bound(tmp_path, cal, foundation, head) == []


@pytest.mark.parametrize("table", ["empty", "the committed table", "another file",
                                   "another commit", "a foundation the commit does not follow"])
def test_b3_an_entry_that_is_not_the_files_own_excepts_nothing(tmp_path, monkeypatch, table):
    """Every record made under the previous foundation is refused unless the table names its
    own bytes with its own commit and a foundation that commit follows."""
    cal, foundation, head = re_anchored(tmp_path)
    tables = {
        "empty": {},
        "the committed table": cb.CAL1_EXCEPTIONS,
        "another file": {"5" * 64: {"made_at": cal["made_at"],
                                    "foundation": cal["foundation"]}},
        "another commit": excepted(cal, *DOCS, made_at=cal["foundation"]),
        "a foundation the commit does not follow": excepted(cal, *DOCS, foundation=foundation),
    }
    monkeypatch.setattr(cb, "CAL1_EXCEPTIONS", tables[table])
    found = bound(tmp_path, cal, foundation, head)
    assert codes(found) == {"CALIBRATION_RECORD_PROVENANCE"}
    details = provenance_details(found)
    assert len(details) == 3
    assert all(f"the foundation commit {foundation} is not an ancestor of the commit it was "
               f"made at {cal['made_at']}" in d for d in details)


def test_b3_the_exception_is_for_the_files_bytes(tmp_path, monkeypatch):
    """An excepted file with one byte more is another file: it is no longer the pinned record
    (CALIBRATION_RECORD_MISMATCH) and no longer excepted (CALIBRATION_RECORD_PROVENANCE)."""
    cal, foundation, head = re_anchored(tmp_path)
    monkeypatch.setattr(cb, "CAL1_EXCEPTIONS", excepted(cal, *DOCS))
    assert bound(tmp_path, cal, foundation, head) == []
    path = tmp_path / cal["records"]["equix"]["rel"]
    path.write_bytes(path.read_bytes() + b"\n")
    found = bound(tmp_path, cal, foundation, head)
    assert codes(found) == {"CALIBRATION_RECORD_MISMATCH", "CALIBRATION_RECORD_PROVENANCE"}
    (detail,) = provenance_details(found)
    assert cal["records"]["equix"]["calibration_id"] in detail


@pytest.mark.parametrize("name", DOCS)
def test_b3_an_excepted_file_made_on_a_dirty_tree_is_refused(tmp_path, monkeypatch, name):
    cal, foundation, head = re_anchored(
        tmp_path, record_edit=edit_one(name, provenance(name)[1], True))
    monkeypatch.setattr(cb, "CAL1_EXCEPTIONS", excepted(cal, *DOCS))
    (detail,) = provenance_details(bound(tmp_path, cal, foundation, head))
    assert "was made on a tree that was not clean" in detail


def scratch_root(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "README.md").write_text("scratch\n")
    cf.anchor_repository(root)
    return root


def test_b3_an_excepted_file_made_outside_the_previous_foundations_scope_is_refused(
        tmp_path, monkeypatch):
    """The exception replaces the foundation, not the scope rule: the Equi-X record names a
    commit that changed code after the previous foundation."""
    root = scratch_root(tmp_path)
    code = commit_file(root, "src/pow/server.py", "# changed after the foundation\n")
    cal = cf.build(root, SNAP, calcheck=False,
                   record_edit=edit_one("equix", provenance("equix")[0], code))
    committed(root)
    foundation = commit_file(root, "src/pow/client.py", "# reviewed again\n")
    head = cf.set_anchor(root, foundation)
    cf.write_calcheck(root, cal, git_head=head, foundation_commit=foundation)
    table = excepted(cal, *DOCS)
    table[file_sha256(cal, "equix")]["made_at"] = code
    monkeypatch.setattr(cb, "CAL1_EXCEPTIONS", table)
    (detail,) = provenance_details(bound(root, cal, foundation, head))
    assert cal["records"]["equix"]["calibration_id"] in detail
    assert (f"touches src/pow/server.py, which may not change after the foundation commit "
            f"{cal['foundation']}") in detail


def test_b3_an_excepted_file_made_at_a_commit_the_run_does_not_descend_from_is_refused(
        tmp_path, monkeypatch):
    root = scratch_root(tmp_path)
    cf.git(root, "checkout", "-q", "-b", "side")
    side = commit_file(root, "docs/side.md")
    cf.git(root, "checkout", "-q", "-")
    cal = cf.build(root, SNAP, calcheck=False,
                   record_edit=edit_one("equix", provenance("equix")[0], side))
    committed(root)
    foundation = commit_file(root, "src/pow/server.py", "# reviewed again\n")
    head = cf.set_anchor(root, foundation)
    cf.write_calcheck(root, cal, git_head=head, foundation_commit=foundation)
    table = excepted(cal, *DOCS)
    table[file_sha256(cal, "equix")]["made_at"] = side
    monkeypatch.setattr(cb, "CAL1_EXCEPTIONS", table)
    (detail,) = provenance_details(bound(root, cal, foundation, head))
    assert f"made at {side}, which is not an ancestor of the run's commit {head}" in detail


def test_b3_the_cli_notes_each_use_and_still_refuses_any_other_record(tmp_path, monkeypatch,
                                                                     capsys):
    """The driver's bind step (calibration_binding.py check): a NOTE line on stderr for each
    use of the exception, and FATAL (exit 1) for the record the table does not name."""
    cal, _foundation, _head = re_anchored(tmp_path)
    kv_path = tmp_path / "topology.kv"
    kv = {"topology_sha256": cal["topology_sha256"], "virtualized_host_opt_in": "False",
          "kernel_release": cf.KERNEL_RELEASE, "cpu_microcode": cf.CPU_MICROCODE,
          **map_items(cal)}
    kv_path.write_text("".join(f"{k}={v}\n" for k, v in kv.items()))
    argv = ["check", "--repo-root", str(tmp_path), "--campaign-manifest",
            str(cal["campaign_path"]), "--calcheck-run", cf.CALCHECK_REL, "--topology-kv",
            str(kv_path), "--arm", "equix", "--attacker-k", "2"]
    monkeypatch.setattr(cb, "CAL1_EXCEPTIONS", excepted(cal, "equix", "vdf_reference"))
    assert cb.main(argv) == 1
    lines = capsys.readouterr().err.splitlines()
    notes = [line for line in lines if line.startswith("NOTE: CAL1_EXCEPTION: ")]
    assert len(notes) == 2 and file_sha256(cal, "equix") in notes[0]
    assert file_sha256(cal, "vdf_reference") in notes[1]
    (fatal,) = [line for line in lines if line.startswith("FATAL: ")]
    assert fatal.startswith("FATAL: CALIBRATION_RECORD_PROVENANCE: ")
    assert cal["records"]["hashcash"]["calibration_id"] in fatal
    monkeypatch.setattr(cb, "CAL1_EXCEPTIONS", excepted(cal, *DOCS))
    assert cb.main(argv) == 0
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 3 and all(line.startswith("NOTE: CAL1_EXCEPTION: ") for line in lines)
    monkeypatch.setattr(cb, "CAL1_EXCEPTIONS", {})
    assert cb.main(argv) == 1
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 3
    assert all(line.startswith("FATAL: CALIBRATION_RECORD_PROVENANCE: ") for line in lines)


def test_b3_the_committed_table_names_exactly_the_two_job_592_files():
    """The table of the code: two entries, the sha256 of each job-592 file as it is committed,
    the commit each names as made at (on a clean tree) and the foundation of job 592. The
    Equi-X record cites the excepted reference, and FROZEN.md lists it frozen by this sha256."""
    assert cb.CAL1_EXCEPTIONS == {sha: {"made_at": JOB_592_COMMIT, "foundation": JOB_592_FOUNDATION}
                                  for _kind, sha in JOB_592_FILES.values()}
    for rel, (kind, sha) in JOB_592_FILES.items():
        raw = (PROJECT_ROOT / rel).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == sha
        commit_path, dirty_path = cb.RECORD_PROVENANCE[kind]
        doc = json.loads(raw)
        assert (cb._field(doc, commit_path), cb._field(doc, dirty_path)) == (JOB_592_COMMIT, False)
        assert cb.cal1_exception(sha, JOB_592_COMMIT) == cb.CAL1_EXCEPTIONS[sha]
        assert cb.cal1_exception(sha, JOB_592_FOUNDATION) is None
        assert cb.cal1_exception(None, JOB_592_COMMIT) is None
    (record_rel, (_k, record_sha)), (_ref_rel, (_k2, ref_sha)) = JOB_592_FILES.items()
    record = json.loads((PROJECT_ROOT / record_rel).read_text())
    assert {cb._field(record, p) for p in cb.RECORD_CITED_REFERENCE["equix"]} == {ref_sha}
    frozen = (PROJECT_ROOT / pathlib.Path(record_rel).parents[1] / "FROZEN.md").read_text()
    assert any(f"`{record_sha}`" in line and line.rstrip().endswith("| `frozen` |")
               for line in frozen.splitlines())


def test_b3_the_two_job_592_files_pass_cal_1_at_this_checkouts_commit():
    """In this repository, whatever foundation the anchor names now: with its sha256 each
    file passes CAL-1 at HEAD; without it (no exception) it passes only while the anchor's
    foundation still precedes job 592's commit."""
    root = str(PROJECT_ROOT)
    head = cf.git(PROJECT_ROOT, "rev-parse", "HEAD")
    foundation = seed_arms.read_foundation(root)[0]
    assert foundation is not None
    follows = cb._is_ancestor(root, foundation, JOB_592_COMMIT)
    for rel, (kind, sha) in JOB_592_FILES.items():
        doc = json.loads((PROJECT_ROOT / rel).read_text())
        notes = []
        assert cb.provenance_problems(root, doc, rel, kind, head, sha256=sha, notes=notes) == []
        assert [n["code"] for n in notes] == ["CAL1_EXCEPTION"]
        plain = cb.provenance_problems(root, doc, rel, kind, head)
        assert (plain == []) is follows
        if not follows:
            assert all(p["code"] == "CALIBRATION_RECORD_PROVENANCE" for p in plain)


# --- CAL-5 (owner, 2026-10-19): a check's tree after teardown is the one it started with ------

@pytest.mark.parametrize("key,value", [("git_head", "e" * 40), ("git_dirty", "True"),
                                       ("git_status_sha256", "0" * 64)])
def test_a_check_whose_git_state_changed_before_teardown_does_not_bind(tmp_path, key, value):
    cal = cf.build(tmp_path, SNAP, git_after_teardown={key: value})
    found = problems(tmp_path, cal)
    assert codes(found) == {"CALIBRATION_GIT_STATE_CHANGED"}
    (detail,) = [p["detail"] for p in found]
    assert detail.startswith(f"{cf.CALCHECK_REL}: {key} ") and repr(value) in detail


def test_a_check_that_records_no_git_state_after_teardown_does_not_bind(tmp_path):
    cal = cf.build(tmp_path, SNAP, git_after_teardown=None)
    found = problems(tmp_path, cal)
    assert codes(found) == {"CALIBRATION_GIT_STATE_CHANGED"}
    assert len(found) == len(seed_arms.GIT_STATE_KEYS)
    assert all("_after_teardown not recorded" in p["detail"] for p in found)


# --- CAL-3 (owner, 2026-10-19): the one reading of a check's verdict, and every check listed ---

@pytest.mark.parametrize("kw,passed", [({}, True), (dict(marker=None), False),
                                       (dict(marker="FAIL"), False), (dict(overall="FAIL"), False),
                                       (dict(fail_marker=True), False)])
def test_check_verdict_is_the_binding_s_pass_rule(tmp_path, kw, passed):
    cal = cf.build(tmp_path, SNAP, **kw)
    _marker, _result, not_passed = cb.check_verdict(str(tmp_path / cf.CALCHECK_REL),
                                                    cf.CALCHECK_REL)
    assert (not not_passed) is passed
    # the binding reads a check's verdict through it: the same problems, no other reading
    assert [p for p in problems(tmp_path, cal)
            if p["code"] == "CALIBRATION_NOT_PASSED"] == not_passed


def test_every_calibration_check_of_the_checkout_is_listed(tmp_path):
    cf.build(tmp_path, SNAP)
    misc = tmp_path / "experiments" / "results" / "misc"
    other = misc / "seed-calcheck-20261020T000000Z" / "stateless" / "20261020T000000Z_r1"
    (other / "nested").mkdir(parents=True)
    (other / "run_manifest.txt").write_text("calcheck=1\n")
    (other / "nested" / "run_manifest.txt").write_text("calcheck=1\n")   # not searched
    smoke = misc / "smoke-config1" / "stateless" / "r1"
    smoke.mkdir(parents=True)
    (smoke / "run_manifest.txt").write_text("comparison=1\narm=vdf\n")
    broken = misc / "seed-calcheck-broken" / "stateless" / "r1"
    broken.mkdir(parents=True)
    (broken / "run_manifest.txt").write_bytes(b"calcheck=1\n\xff\xfe\n")
    checks, unreadable = cb.calibration_checks(str(tmp_path))
    assert checks == sorted([cf.CALCHECK_REL, str(other.relative_to(tmp_path))])
    assert unreadable == [str(broken.relative_to(tmp_path))]



# --- owner decision A40 (2026-11-12): the scoped waiver of the Equi-X calibration criterion ---
# A failed check binds only under the campaign manifest CALCHECK_WAIVERS names, and only when
# it failed in the two waived quantities (equix, equal_time_equix) and in nothing else.

V13_SHA256 = "bba9c2ee1b29ca59c538239932390cd3ec6543a2dc5e7fbb46b3db6a55057579"
A40 = cf.WAIVER_A40
quantity = cf.waiver_quantity
failed_as_job_649 = cf.fail_as_job_649


def waived(tmp_path, monkeypatch, edit=None, table=None, **build):
    """A scratch checkout whose check failed as job 649 did (then ``edit``), under a waiver
    table naming the fixture's campaign manifest (or ``table``)."""
    build = {"marker": None, "fail_marker": True, "overall": "FAIL", **build}
    cal = cf.build(tmp_path, SNAP, **build)
    failed_as_job_649(tmp_path, edit)
    monkeypatch.setattr(cb, "CALCHECK_WAIVERS",
                        {cal["campaign_sha256"]: dict(A40)} if table is None else table)
    return cal


def bind(root, cal, notes=None, **run_over):
    campaign = seed_arms.load_campaign_manifest_file(str(cal["campaign_path"]))
    return cb.binding_problems(str(root), campaign, run_of(cal, **run_over), notes=notes)


@pytest.mark.parametrize("arm", ["vdf", "equix"])
def test_a40_a_check_that_failed_in_the_waived_equix_quantities_only_binds(tmp_path, monkeypatch,
                                                                         arm):
    cal = waived(tmp_path, monkeypatch)
    notes = []
    assert bind(tmp_path, cal, notes, arm=arm) == []
    (note,) = notes
    assert note["code"] == "CALCHECK_WAIVER" and note["decision"] == "A40"
    assert note["label"] == "CALCHECK_WAIVER:A40" == cb.waiver_used(notes)
    assert cf.CALCHECK_REL in note["detail"] and cal["campaign_sha256"] in note["detail"]
    assert "equix fails in 9 of 9 cells" in note["detail"]
    assert "equal_time_equix fails in 9 of 9 cells" in note["detail"]
    assert "vdf passes in 9 of 9 cells" in note["detail"]
    # the check's own verdict is untouched: it still reads as not passed
    _marker, result, not_passed = cb.check_verdict(str(tmp_path / cf.CALCHECK_REL),
                                                   cf.CALCHECK_REL)
    assert len(not_passed) == 3 and result["overall"] == "FAIL"
    assert (tmp_path / cf.CALCHECK_REL / "CALCHECK_FAIL").exists()
    assert not (tmp_path / cf.CALCHECK_REL / "CALCHECK_PASS").exists()


def test_a40_without_an_entry_for_the_campaign_the_failed_check_is_refused_as_before(
        tmp_path, monkeypatch):
    """The committed table names campaign manifest v13 alone; the fixture's campaign (and so
    every other one) has no waiver: the same three problems as before A40, and no note."""
    cal = waived(tmp_path, monkeypatch, table=dict(cb.CALCHECK_WAIVERS))
    notes = []
    found = bind(tmp_path, cal, notes)
    assert [p["code"] for p in found] == ["CALIBRATION_NOT_PASSED"] * 3 + [
        "CALIBRATION_TOPOLOGY_MISMATCH"]
    assert notes == [] and cb.waiver_used(notes) == "none"
    monkeypatch.setattr(cb, "CALCHECK_WAIVERS", {})
    assert codes(bind(tmp_path, cal)) == {"CALIBRATION_NOT_PASSED",
                                          "CALIBRATION_TOPOLOGY_MISMATCH"}


def test_a40_the_committed_table_names_campaign_v13_and_the_two_equix_quantities_only():
    # A45 (owner, 2026-11-12) added the Equi-X part of a drift or confound row
    assert cb.CALCHECK_WAIVERS == {V13_SHA256: dict(A40, waived_rows=("equix",),
                                                    rows_decision="A45")}
    live = seed_arms.load_campaign_manifest_file(
        str(SEED_DIR / "campaign_manifest.json"))
    if live["manifest_version"] == 13:
        assert live["_sha256"] == V13_SHA256


def _cell(result, key="loaded/legit-1"):
    return result["cells"][key if key in result["cells"] else sorted(result["cells"])[0]]


def _vdf_fails(result):
    _cell(result)["vdf"].update({"pass": False, "pass_ratio": False})


def _vdf_fails_in_a_gate_cell(result):
    key = next(k for k, c in result["cells"].items() if c["gating"])
    result["cells"][key]["vdf"].update({"pass": False, "pass_ci": False})


def _drift_fails(result, quantity_name="vdf"):
    row = result["drift"]["cores"][sorted(result["drift"]["cores"])[0]]
    row[quantity_name]["pass"] = False
    row["pass"] = False
    result["fail_reasons"].append("CALCHECK_DRIFT_FAILED: cpus whose idle speed moved")


def _drift_row_fails_without_a_reason(result):
    result["drift"]["cores"][sorted(result["drift"]["cores"])[0]]["pass"] = False


def _confound_fails(result):
    row = result["confound"]["cores"][sorted(result["confound"]["cores"])[0]]
    row["equix"]["pass"] = False
    row["pass"] = False


def _regime_fails(result):
    result["clock_regime"].update({"pass": False, "problems": {"idle/x": ["warm"]}})
    result["fail_reasons"].append("CALCHECK_REGIME_MISMATCH: not measured in the campaign's "
                                  "clock regime (cold): idle/x")


def _load_failed(result):
    key = sorted(k for k in result["cells"] if k.startswith("loaded/"))[0]
    result["cells"][key] = {"load_failed": ["no load ran"], "gating": False, "pass": False}
    result["load_failures"] = {key: ["no load ran"]}
    result["fail_reasons"].append(f"CALCHECK_LOAD_FAILED: cells not loaded as planned: {key}")


def _cell_missing(result):
    key = sorted(result["cells"])[0]
    result["cells"][key] = {"missing": "x.json", "gating": False, "pass": False}


def _equix_undersampled(result):
    _cell(result)["equix"]["pass_n"] = False


def _equix_throttled(result):
    _cell(result)["equix"]["pass_throttle"] = False


def _a_third_quantity_fails(result):
    _cell(result)["hashcash"] = {"ratio": 0.5, "pass": False}


def _other_quantities(result):
    result["quantities"] = ["vdf", "hashcash", "equix"]


def _another_reason(result):
    result["fail_reasons"].append("CALCHECK_SOMETHING_NEW: unknown to the waiver")


def _no_reason(result):
    result["fail_reasons"] = []


def _nothing_waived_fails(result):
    for cell in result["cells"].values():
        cell["equix"].update(quantity())
        cell["equal_time_equix"]["pass"] = True


def _another_schema(result):
    result["schema"] = "seed-calcheck/2"


def _no_drift(result):
    del result["drift"]


def _no_confound(result):
    result["confound"]["cores"] = {}


def _no_regime(result):
    del result["clock_regime"]


def _equix_without_a_verdict(result):
    del _cell(result)["equal_time_equix"]


@pytest.mark.parametrize("edit,why", [
    (_vdf_fails, "vdf does not pass"),
    (_vdf_fails_in_a_gate_cell, "vdf does not pass"),
    (_drift_fails, "drift does not pass"),
    (lambda r: _drift_fails(r, "equix"), "drift does not pass"),
    (_drift_row_fails_without_a_reason, "drift does not pass"),
    (_confound_fails, "confound does not pass"),
    (_regime_fails, "clock_regime does not pass"),
    (_load_failed, "not every planned load ran"),
    (_cell_missing, "not measured"),
    (_equix_undersampled, "equix pass_n is not true"),
    (_equix_throttled, "equix pass_throttle is not true"),
    (_a_third_quantity_fails, "hashcash fails and is not waived"),
    (_other_quantities, "the check measured ['vdf', 'hashcash', 'equix']"),
    (_another_reason, "fail reason outside the waiver: CALCHECK_SOMETHING_NEW"),
    (_no_reason, "the check names no fail reason"),
    (_nothing_waived_fails, "the waiver explains no failure"),
    (_another_schema, "result schema 'seed-calcheck/2'"),
    (_no_drift, "drift names no cpu"),
    (_no_confound, "confound names no cpu"),
    (_no_regime, "clock_regime does not pass"),
    (_equix_without_a_verdict, "equal_time_equix has no verdict"),
], ids=lambda v: getattr(v, "__name__", None))
def test_a40_the_waiver_refuses_a_check_that_failed_in_anything_else(tmp_path, monkeypatch,
                                                                    edit, why):
    """VDF, drift, confound, the clock regime, the loads and the wholeness of every
    measurement are required in full: a check that fails in one of them does not bind, with
    the waiver's refusal named next to the unchanged CALIBRATION_NOT_PASSED problems."""
    cal = waived(tmp_path, monkeypatch, edit)
    notes = []
    found = bind(tmp_path, cal, notes)
    assert notes == []
    assert [p["code"] for p in found][:4] == ["CALIBRATION_NOT_PASSED"] * 3 + [
        "CALIBRATION_WAIVER_REFUSED"]
    assert "CALIBRATION_TOPOLOGY_MISMATCH" in codes(found)
    (refused,) = [p["detail"] for p in found if p["code"] == "CALIBRATION_WAIVER_REFUSED"]
    assert refused.startswith(f"waiver A40 does not cover {cf.CALCHECK_REL}: ") and why in refused


@pytest.mark.parametrize("build,why", [
    (dict(marker="PASS"), "has CALCHECK_PASS next to a FAIL verdict"),
    (dict(fail_marker=False), "has no readable CALCHECK_FAIL"),
])
def test_a40_the_waiver_needs_the_failed_checks_own_markers(tmp_path, monkeypatch, build, why):
    cal = waived(tmp_path, monkeypatch, **build)
    found = bind(tmp_path, cal)
    (refused,) = [p["detail"] for p in found if p["code"] == "CALIBRATION_WAIVER_REFUSED"]
    assert why in refused and "CALIBRATION_NOT_PASSED" in codes(found)


def test_a40_a_passing_check_binds_without_the_waiver(tmp_path, monkeypatch):
    cal = cf.build(tmp_path, SNAP)
    monkeypatch.setattr(cb, "CALCHECK_WAIVERS", {cal["campaign_sha256"]: dict(A40)})
    notes = []
    assert bind(tmp_path, cal, notes) == [] and notes == []


def test_a40_the_waiver_lifts_the_verdict_only(tmp_path, monkeypatch):
    """Every other rule of the binding holds for a waived check: another topology (read from
    its CALCHECK_FAIL), another campaign manifest, another commit, another host."""
    cal = waived(tmp_path / "topology", monkeypatch, calcheck_topology=OTHER)
    found = bind(tmp_path / "topology", cal)
    assert codes(found) == {"CALIBRATION_TOPOLOGY_MISMATCH"}
    assert any(f"{cf.CALCHECK_REL}/CALCHECK_FAIL names topology" in p["detail"] for p in found)
    cal = waived(tmp_path / "head", monkeypatch, git_head="d" * 40)
    assert "CALIBRATION_HEAD_MISMATCH" in codes(bind(tmp_path / "head", cal))
    cal = waived(tmp_path / "host", monkeypatch, calcheck_host=OTHER_HOST)
    assert codes(bind(tmp_path / "host", cal)) == {"CALIBRATION_HOST_MISMATCH"}
    # the check ran under another campaign manifest than the run's: no waiver for the pair
    cal = waived(tmp_path / "campaign", monkeypatch, calcheck_campaign_sha="e" * 64)
    assert codes(bind(tmp_path / "campaign", cal)) == {"CALIBRATION_MANIFEST_MISMATCH"}
    # the run names another campaign manifest than the loaded one: the waiver is not read
    cal = waived(tmp_path / "run", monkeypatch)
    found = bind(tmp_path / "run", cal, campaign_manifest_sha256="e" * 64)
    assert {"CALIBRATION_NOT_PASSED", "CALIBRATION_MANIFEST_MISMATCH"} <= codes(found)


def test_a40_the_real_job_649_result_is_what_the_waiver_covers():
    """The committed rule read on the shape job 649 recorded (a trimmed copy of its
    calcheck_result.json: verdicts only). One VDF or drift verdict flipped refuses it."""
    cells = {}
    for condition in ("idle", "loaded", "idle_after"):
        for node, equix_ok in (("vdf-server", False), ("legit-1", True), ("attacker-1", False)):
            equal = condition == "idle_after" and node == "legit-1"
            cells[f"{condition}/{node}"] = {
                "gating": condition == "idle" and node != "vdf-server", "vdf": quantity(),
                "equix": quantity(equix_ok), "equal_time_equix": {"pass": equal},
                "pass": equal}
    nodes = ("vdf-server", "legit-1", "attacker-1")
    result = {"schema": "seed-calcheck/3", "overall": "FAIL", "quantities": ["vdf", "equix"],
              "fail_reasons": ["CALCHECK_GATE_FAILED: idle cells failing the gate: idle/legit-1, "
                               "idle/attacker-1"],
              "load_failures": {}, "cells": cells,
              "drift": {"cores": {n: {"core": 1, "vdf": {"pass": True}, "equix": {"pass": True},
                                      "pass": True} for n in nodes}},
              "confound": {"cores": {n: {"core": 1, "vdf": {"pass": True},
                                         "equix": {"pass": True}, "pass": True}
                                     for n in nodes[:2]}},
              "clock_regime": {"pass": True}}
    waiver = cb.CALCHECK_WAIVERS[V13_SHA256]
    assert cb.waiver_refusals(result, waiver) == []
    result["cells"]["idle/attacker-1"]["vdf"]["pass"] = False
    assert cb.waiver_refusals(result, waiver) == ["idle/attacker-1: vdf does not pass"]
    result["cells"]["idle/attacker-1"]["vdf"]["pass"] = True
    result["drift"]["cores"]["legit-1"]["pass"] = False
    assert cb.waiver_refusals(result, waiver) == ["drift does not pass on legit-1"]


def _as_job_657():
    """The shape job 657 recorded (verdicts only): the gate fails in waived Equi-X cells, the
    Equi-X drift of attacker-1 and the Equi-X confound of legit-1 fail, every VDF passes."""
    nodes = ("vdf-server", "legit-1", "attacker-1")
    cells = {f"{condition}/{node}": {
        "gating": condition == "idle" and node != "vdf-server", "vdf": quantity(),
        "equix": quantity(False), "equal_time_equix": {"pass": False}, "pass": False}
        for condition in ("idle", "loaded", "idle_after") for node in nodes}

    def row(equix_ok):
        return {"core": 1, "vdf": {"pass": True}, "equix": {"pass": equix_ok}, "pass": equix_ok}
    return {"schema": "seed-calcheck/3", "overall": "FAIL", "quantities": ["vdf", "equix"],
            "fail_reasons": ["CALCHECK_GATE_FAILED: idle cells failing the gate: idle/legit-1, "
                             "idle/attacker-1",
                             "CALCHECK_DRIFT_FAILED: cpus whose idle speed moved more than "
                             "+-3% across their loaded measurement, or was not measured again: "
                             "attacker-1 (calcheck_result.json drift)"],
            "load_failures": {}, "cells": cells,
            "drift": {"cores": {n: row(n != "attacker-1") for n in nodes}},
            "confound": {"cores": {n: row(n != "legit-1") for n in nodes[:2]}},
            "clock_regime": {"pass": True}}


def test_a45_an_equix_only_drift_or_confound_failure_is_covered_for_v13():
    """Owner decision A45: the committed v13 rule covers job 657's shape, and an entry
    without ``waived_rows`` (A40 alone) refuses it."""
    waiver = cb.CALCHECK_WAIVERS[V13_SHA256]
    assert waiver["waived_rows"] == ("equix",) and waiver["rows_decision"] == "A45"
    result = _as_job_657()
    assert cb.waiver_refusals(result, waiver) == []
    assert cb.waived_rows(result, waiver) == {"drift": ["attacker-1"], "confound": ["legit-1"]}
    assert cb.waiver_refusals(result, dict(A40)) == [
        "fail reason outside the waiver: " + result["fail_reasons"][1],
        "drift does not pass on attacker-1", "confound does not pass on legit-1"]
    # a drift failure alone (every cell passes) is a failure the waiver explains
    for cell in result["cells"].values():
        cell["equix"].update(quantity())
        cell["equal_time_equix"]["pass"] = True
    del result["fail_reasons"][0]
    assert cb.waiver_refusals(result, waiver) == []


def _vdf_drift(result):
    result["drift"]["cores"]["attacker-1"]["vdf"]["pass"] = False


def _vdf_confound(result):
    result["confound"]["cores"]["legit-1"]["vdf"]["pass"] = False


def _vdf_drift_elsewhere(result):
    result["drift"]["cores"]["legit-1"].update({"vdf": {"pass": False}, "pass": False})


def _drift_row_missing(result):
    result["drift"]["cores"]["attacker-1"] = {"core": 1, "missing": True, "pass": False}


def _drift_row_without_vdf(result):
    del result["drift"]["cores"]["attacker-1"]["vdf"]


def _drift_row_says_pass(result):
    result["drift"]["cores"]["attacker-1"]["pass"] = True


def _drift_reason_without_a_row(result):
    result["drift"]["cores"]["attacker-1"].update({"equix": {"pass": True}, "pass": True})


def _host_clock_reason(result):
    result["fail_reasons"].append("CALCHECK_HOST_CLOCK_FAILED: the host clock is not shown")


def _vdf_cell(result):
    result["cells"]["loaded/legit-1"]["vdf"]["pass"] = False


@pytest.mark.parametrize("edit,why", [
    (_vdf_drift, "drift does not pass on attacker-1"),
    (_vdf_confound, "confound does not pass on legit-1"),
    (_vdf_drift_elsewhere, "drift does not pass on legit-1"),
    (_drift_row_missing, "drift does not pass on attacker-1"),
    (_drift_row_without_vdf, "drift does not pass on attacker-1"),
    (_drift_row_says_pass, "drift does not pass on attacker-1"),
    (_drift_reason_without_a_row, "fail reason outside the waiver: CALCHECK_DRIFT_FAILED"),
    (_host_clock_reason, "fail reason outside the waiver: CALCHECK_HOST_CLOCK_FAILED"),
    (_vdf_cell, "loaded/legit-1: vdf does not pass"),
], ids=lambda v: getattr(v, "__name__", None))
def test_a45_the_vdf_part_of_every_row_and_the_host_clock_stay_required(edit, why):
    result = _as_job_657()
    edit(result)
    assert any(why in text for text in cb.waiver_refusals(result, cb.CALCHECK_WAIVERS[V13_SHA256]))


def test_a45_the_note_names_the_rows_it_covers(tmp_path, monkeypatch):
    """The CALCHECK_WAIVER note of a run bound under A45 names the drift and confound rows."""
    def edit(result):
        node = sorted(result["drift"]["cores"])[0]
        result["drift"]["cores"][node].update({"equix": {"pass": False}, "pass": False})
        result["fail_reasons"].append("CALCHECK_DRIFT_FAILED: cpus whose idle speed moved")
    cal = waived(tmp_path, monkeypatch, edit)
    monkeypatch.setattr(cb, "CALCHECK_WAIVERS", {cal["campaign_sha256"]: dict(
        A40, waived_rows=("equix",), rows_decision="A45")})
    notes = []
    assert bind(tmp_path, cal, notes) == []
    (note,) = notes
    assert note["label"] == "CALCHECK_WAIVER:A40"
    assert "drift fails in equix only on " in note["detail"] and "confound passes (A45" in note["detail"]


def test_a40_the_cli_notes_the_waiver_and_writes_what_the_run_records(tmp_path, monkeypatch,
                                                                     capsys):
    """The driver's bind step: exit 0 with one NOTE line, and --waiver-out receives
    CALCHECK_WAIVER:A40; a check outside the waiver is FATAL and the file says none; a
    passing check says none too."""
    root = tmp_path / "ok"
    cal = cf.build(root, SNAP, calcheck=False)
    cf.write_calcheck(root, cal, git_head=committed(root), marker=None, fail_marker=True,
                      overall="FAIL")
    failed_as_job_649(root)
    kv_path, out = tmp_path / "topology.kv", tmp_path / "waiver"
    kv = {"topology_sha256": cal["topology_sha256"], "virtualized_host_opt_in": "False",
          "kernel_release": cf.KERNEL_RELEASE, "cpu_microcode": cf.CPU_MICROCODE,
          **map_items(cal)}
    kv_path.write_text("".join(f"{k}={v}\n" for k, v in kv.items()))
    argv = ["check", "--repo-root", str(root), "--campaign-manifest", str(cal["campaign_path"]),
            "--calcheck-run", cf.CALCHECK_REL, "--topology-kv", str(kv_path), "--arm", "equix",
            "--attacker-k", "2", "--waiver-out", str(out)]
    monkeypatch.setattr(cb, "CALCHECK_WAIVERS", {cal["campaign_sha256"]: dict(A40)})
    assert cb.main(argv) == 0
    (line,) = capsys.readouterr().err.splitlines()
    assert line.startswith("NOTE: CALCHECK_WAIVER: A40 (owner, 2026-11-12): ")
    assert out.read_text() == "CALCHECK_WAIVER:A40\n"
    failed_as_job_649(root, _vdf_fails)
    assert cb.main(argv) == 1
    err = capsys.readouterr().err
    assert "FATAL: CALIBRATION_WAIVER_REFUSED: waiver A40 does not cover" in err
    assert "NOTE: " not in err and out.read_text() == "none\n"
    monkeypatch.setattr(cb, "CALCHECK_WAIVERS", {})
    assert cb.main(argv) == 1 and out.read_text() == "none\n"
    capsys.readouterr()
    assert cb.main(argv[:-2]) == 1      # without --waiver-out nothing else changes


def test_a40_the_apptainer_driver_records_the_waiver_the_binding_reports(tmp_path):
    """run_comparison_apptainer.sh: the bind step hands the binding --waiver-out, refuses any
    other answer than none or CALCHECK_WAIVER:<id>, and writes calcheck_waiver= into
    run_manifest.txt for every run (after binding_preflight)."""
    text = (SEED_DIR / "run_comparison_apptainer.sh").read_text()
    assert text.count('--waiver-out "${TOPOLOGY_TMP}/calcheck_waiver"') == 1
    assert text.index("CALCHECK_WAIVER=none") < text.index("--waiver-out") < text.index(
        "printf 'calcheck_waiver=%s\\n' \"${CALCHECK_WAIVER}\" >> \"${MANIFEST}\"")
    assert text.index("binding_preflight=%s") < text.index("printf 'calcheck_waiver=%s")
    lines = text.splitlines()
    first = next(i for i, line in enumerate(lines)
                 if line.strip().startswith('CALCHECK_WAIVER="$(head -n 1'))
    block = "\n".join(lines[first:first + 3])
    assert block.rstrip().endswith("nothing was started\"") and "|| fail" in block
    for content, ok in (("none\n", True), ("CALCHECK_WAIVER:A40\n", True), ("", False),
                        ("CALCHECK_WAIVER\n", False), ("CALCHECK_WAIVER:A40 x\n", False),
                        ("waived\n", False), (None, False)):
        work = tmp_path / f"case-{ok}-{abs(hash(content))}"
        work.mkdir()
        if content is not None:
            (work / "calcheck_waiver").write_text(content)
        script = ("fail() { echo \"FATAL: $*\" >&2; exit 1; }\n"
                  f"TOPOLOGY_TMP={work}\n{block}\necho \"waiver=${{CALCHECK_WAIVER}}\"\n")
        proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        assert (proc.returncode == 0) is ok, (content, proc.stderr)
        if ok:
            assert proc.stdout == f"waiver={content.strip()}\n"
        else:
            assert "did not say whether a calibration waiver is in use" in proc.stderr
