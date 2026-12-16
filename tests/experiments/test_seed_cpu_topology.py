"""experiments/seed/lib/cpu_topology.py (finding F-21): the CPU topology detector, the layout
policy of the D-2 core map (0 / 1 / 2..1+k) and its CLI. Synthetic sysfs trees only, except
test_the_real_host_topology_is_read_or_refused (a recorded probe, no policy assertion)."""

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

import cpu_topology  # noqa: E402
import seed_arms  # noqa: E402

from fake_sysfs import (  # noqa: E402
    build_sysfs, one_thread_per_core, smt_adjacent, smt_interleaved,
)

# D5 (owner, 2026-10-15): the pinned copy of manifest v10, never the live file
from seed_comparison_root import CAMPAIGN_FIXTURE as CAMPAIGN_PATH  # noqa: E402
DEFAULT_POLICY = {"policy": "distinct-physical-cores", "allow_smt_siblings": False,
                  "require_single_numa_node": True}
OPT_IN = dict(DEFAULT_POLICY, allow_smt_siblings=True)
DROP = object()


def roles(k):
    """The D-2 layout, restated independently of the implementation (the monitor shares
    core 1)."""
    return {"server": {0}, "shared": {1}, "attacker": set(range(2, 2 + k))}


def canon_sha(snap):
    return hashlib.sha256(json.dumps(snap, sort_keys=True, separators=(",", ":"))
                          .encode()).hexdigest()


def codes(problems):
    return {p["code"] for p in problems}


def details(problems, code):
    return " | ".join(p["detail"] for p in problems if p["code"] == code)


def read(tmp_path, cores, **kw):
    return cpu_topology.read_topology(str(build_sysfs(tmp_path / "fs", cores, **kw)))


def refused(tmp_path, cores, code, text, **kw):
    with pytest.raises(cpu_topology.TopologyError) as info:
        read(tmp_path, cores, **kw)
    assert info.value.code == code and text in str(info.value), str(info.value)


def layout(tmp_path, cores, k, policy=DEFAULT_POLICY, **kw):
    return cpu_topology.check_layout(read(tmp_path, cores, **kw), roles(k), policy)


# --- the detector ------------------------------------------------------------------------

def test_one_thread_per_core_is_read_exactly(tmp_path):
    snap = read(tmp_path, one_thread_per_core(6))
    # OD-14: the fake tree has no cpufreq files, so every frequency setting is null
    assert snap == {"schema": "cpu-topology/2", "online": [0, 1, 2, 3, 4, 5],
                    "cpus": {str(c): {"package": 0, "die": None, "core_id": c, "siblings": [c],
                                      "scaling_driver": None, "scaling_governor": None,
                                      "cpuinfo_max_freq": None}
                             for c in range(6)},
                    "numa_nodes": {"0": [0, 1, 2, 3, 4, 5]},
                    "cpuset_effective": [0, 1, 2, 3, 4, 5], "hypervisor": False,
                    "turbo": {"intel_pstate_no_turbo": None, "cpufreq_boost": None}}
    assert cpu_topology.snapshot_sha256(snap) == canon_sha(snap)


def test_the_hypervisor_flag_is_recorded_and_absent_cpuinfo_is_null(tmp_path):
    assert read(tmp_path / "a", one_thread_per_core(2), hypervisor=True)["hypervisor"] is True
    assert read(tmp_path / "b", one_thread_per_core(2), hypervisor=None)["hypervisor"] is None


def test_cpuinfo_without_a_flags_line_records_an_unknown_hypervisor(tmp_path):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(2), hypervisor=None)
    (root / "proc").mkdir(exist_ok=True)       # build_sysfs writes proc/sys/kernel (P-B11)
    (root / "proc" / "cpuinfo").write_text("processor\t: 0\nmodel name\t: arm\n")
    assert cpu_topology.read_topology(str(root))["hypervisor"] is None


def test_a_memory_only_numa_node_is_accepted(tmp_path):
    snap = read(tmp_path, one_thread_per_core(6), numa={0: [0, 1, 2, 3, 4, 5], 1: []})
    assert snap["numa_nodes"] == {"0": [0, 1, 2, 3, 4, 5], "1": []}
    assert cpu_topology.check_layout(snap, roles(4), DEFAULT_POLICY) == []


def test_an_unwritable_snapshot_path_is_a_clean_refusal(tmp_path):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(6))
    r = subprocess.run([sys.executable, str(SEED_DIR / "lib" / "cpu_topology.py"), "check-layout",
                        "--manifest", str(CAMPAIGN_PATH), "--attacker-k", "1",
                        "--root", str(root), "--snapshot-out", str(tmp_path / "no" / "x.json")],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "cannot write" in r.stderr and "Traceback" not in r.stderr


def test_sibling_ranges_and_lists_normalize_to_one_snapshot(tmp_path):
    cores = one_thread_per_core(2) + [(0, 2, [2, 3]), (0, 3, [4, 5])]
    a = read(tmp_path / "a", cores, raw={"cpu2/topology/thread_siblings_list": "2-3",
                                         "cpu3/topology/thread_siblings_list": "2-3"})
    b = read(tmp_path / "b", cores, raw={"cpu2/topology/thread_siblings_list": "2,3",
                                         "cpu3/topology/thread_siblings_list": "3,2"})
    assert a == b and a["cpus"]["2"]["siblings"] == [2, 3]
    assert cpu_topology.snapshot_sha256(a) == cpu_topology.snapshot_sha256(b)


def test_a_core_id_reused_on_another_package_is_another_physical_core(tmp_path):
    cores = [(0, c, [c]) for c in range(3)] + [(1, c, [3 + c]) for c in range(3)]
    assert layout(tmp_path, cores, 4) == []


def test_a_core_id_reused_on_another_die_is_another_physical_core(tmp_path):
    cores = [(0, c, [c]) for c in range(3)] + [(0, c, [3 + c]) for c in range(3)]
    raw = {f"cpu{c}/topology/die_id": "0" if c < 3 else "1" for c in range(6)}
    assert layout(tmp_path, cores, 4, raw=raw) == []


def test_reused_core_ids_on_two_numa_nodes_split_numa_not_a_core(tmp_path):
    cores = [(0, c, [c]) for c in range(3)] + [(1, c, [3 + c]) for c in range(3)]
    problems = layout(tmp_path, cores, 4, numa={0: [0, 1, 2], 1: [3, 4, 5]})
    assert codes(problems) == {"TOPOLOGY_NUMA_SPLIT"}, problems


def test_offline_cpu_directories_are_not_part_of_the_snapshot(tmp_path):
    snap = read(tmp_path, one_thread_per_core(6), extra_cpu_dirs=(6, 7))
    assert snap["online"] == [0, 1, 2, 3, 4, 5] and "6" not in snap["cpus"]


def test_an_assigned_offline_cpu_fails(tmp_path):
    problems = layout(tmp_path, one_thread_per_core(6), 4, online="0-3,5",
                      cpuset="0-3,5", numa={0: [0, 1, 2, 3, 5]},
                      drop=("cpu4",))
    assert "cpu 4" in details(problems, "TOPOLOGY_CPU_OFFLINE"), problems


def test_an_online_cpu_without_its_directory_is_unreadable(tmp_path):
    refused(tmp_path, one_thread_per_core(6), "TOPOLOGY_UNREADABLE", "cpu3", drop=("cpu3",))


def test_a_missing_online_file_is_unreadable(tmp_path):
    refused(tmp_path, one_thread_per_core(6), "TOPOLOGY_UNREADABLE", "online", drop=("online",))


@pytest.mark.parametrize("raw", [
    {"online": "0-"}, {"online": "5-2"}, {"online": "a"}, {"online": ""},
    {"cpu2/topology/core_id": "x"}, {"cpu2/topology/physical_package_id": "-1"},
    {"cpu2/topology/thread_siblings_list": ""},
])
def test_malformed_topology_files_are_refused(tmp_path, raw):
    refused(tmp_path, one_thread_per_core(6), "TOPOLOGY_MALFORMED", "", raw=raw)


@pytest.mark.parametrize("raw", [
    {"cpu2/topology/thread_siblings_list": "3"},                       # not itself
    {"cpu3/topology/thread_siblings_list": "3"},                       # asymmetric
    {"cpu3/topology/core_id": "9"},                                    # siblings, two cores
    {"cpu3/topology/thread_siblings_list": "3", "cpu2/topology/thread_siblings_list": "2"},
])                                                                     # one core, two sets
def test_inconsistent_sibling_lists_are_refused(tmp_path, raw):
    cores = one_thread_per_core(2) + [(0, 2, [2, 3]), (0, 3, [4, 5])]
    refused(tmp_path, cores, "TOPOLOGY_INCONSISTENT", "cpu", raw=raw)


def test_a_sibling_that_is_offline_is_inconsistent(tmp_path):
    cores = one_thread_per_core(2) + [(0, 2, [2, 3]), (0, 3, [4]), (0, 4, [5])]
    refused(tmp_path, cores, "TOPOLOGY_INCONSISTENT", "cpu 2", online="0-2,4-5",
            cpuset="0-2,4-5", numa={0: [0, 1, 2, 4, 5]})


@pytest.mark.parametrize("cgroup", ["v2", "v1"])
def test_both_cgroup_versions_give_the_effective_cpuset(tmp_path, cgroup):
    snap = read(tmp_path, one_thread_per_core(8), cgroup=cgroup, cpuset="0-3")
    assert snap["cpuset_effective"] == [0, 1, 2, 3]


def test_no_cpuset_file_is_refused_not_assumed(tmp_path):
    refused(tmp_path, one_thread_per_core(6), "TOPOLOGY_CPUSET_UNREADABLE", "cpuset",
            cgroup=None)


def test_an_empty_cpuset_file_is_malformed(tmp_path):
    refused(tmp_path, one_thread_per_core(6), "TOPOLOGY_MALFORMED", "cpuset", cpuset="")


def test_a_cpuset_naming_cpus_that_are_not_online_is_inconsistent(tmp_path):
    refused(tmp_path, one_thread_per_core(6), "TOPOLOGY_INCONSISTENT", "cpuset", cpuset="0-7")


def test_a_cpu_in_no_numa_node_is_inconsistent(tmp_path):
    refused(tmp_path, one_thread_per_core(6), "TOPOLOGY_INCONSISTENT", "cpu 5",
            numa={0: [0, 1, 2, 3, 4]})


def test_numa_absent_is_null_and_fails_the_single_node_rule(tmp_path):
    snap = read(tmp_path, one_thread_per_core(6), numa=None)
    assert snap["numa_nodes"] is None
    problems = cpu_topology.check_layout(snap, roles(4), DEFAULT_POLICY)
    assert codes(problems) == {"TOPOLOGY_NUMA_UNKNOWN"}
    assert cpu_topology.check_layout(
        snap, roles(4), dict(DEFAULT_POLICY, require_single_numa_node=False)) == []


# --- the layout policy -------------------------------------------------------------------

@pytest.mark.parametrize("k", [1, 2, 4])
def test_one_thread_per_core_passes_every_k(tmp_path, k):
    assert layout(tmp_path, one_thread_per_core(6), k) == []


def test_k4_on_four_cores_eight_threads_interleaved_fails_with_diagnostics(tmp_path):
    problems = layout(tmp_path, smt_interleaved(4), 4)
    assert codes(problems) == {"TOPOLOGY_SHARED_PHYSICAL_CORE"}, problems
    text = details(problems, "TOPOLOGY_SHARED_PHYSICAL_CORE")
    for part in ("server cpu 0", "cpu 4", "package 0 core 0", "siblings 0,4",
                 "shared cpu 1", "cpu 5", "siblings 1,5"):
        assert part in text, text


def test_k4_on_four_cores_eight_threads_adjacent_fails_both_rules(tmp_path):
    problems = layout(tmp_path, smt_adjacent(4), 4)
    assert {"TOPOLOGY_SHARED_PHYSICAL_CORE", "TOPOLOGY_ROLE_SIBLINGS"} <= codes(problems)
    assert "siblings 0,1" in details(problems, "TOPOLOGY_SHARED_PHYSICAL_CORE")
    text = details(problems, "TOPOLOGY_ROLE_SIBLINGS")
    assert "siblings 2,3" in text and "siblings 4,5" in text


@pytest.mark.parametrize("cores,ok", [
    (one_thread_per_core(8), True),
    (smt_interleaved(8), True),       # cpus 0..5 are six distinct cores
    (smt_adjacent(8), False),
])
def test_k4_on_eight_cores_depends_on_the_sibling_map_not_the_count(tmp_path, cores, ok):
    assert (layout(tmp_path, cores, 4) == []) is ok


@pytest.mark.parametrize("k,ok", [(1, True), (2, True), (4, False)])
def test_the_same_smt_host_passes_small_k_and_fails_k4(tmp_path, k, ok):
    assert (layout(tmp_path, smt_interleaved(4), k) == []) is ok


@pytest.mark.parametrize("cpuset,k,missing", [("0-3", 2, None), ("0-3", 4, ["cpu 4", "cpu 5"]),
                                              ("0-1,4-7", 2, ["cpu 2", "cpu 3"])])
def test_the_cpuset_restricts_the_layout(tmp_path, cpuset, k, missing):
    problems = layout(tmp_path, one_thread_per_core(8), k, cpuset=cpuset)
    if missing is None:
        assert problems == []
    else:
        text = details(problems, "TOPOLOGY_CPU_OUTSIDE_CPUSET")
        assert all(m in text for m in missing), problems


def test_a_layout_across_numa_nodes_fails_unless_the_policy_allows_it(tmp_path):
    numa = {0: [0, 1, 2, 3], 1: [4, 5, 6, 7]}
    problems = layout(tmp_path / "a", one_thread_per_core(8), 4, numa=numa)
    assert codes(problems) == {"TOPOLOGY_NUMA_SPLIT"}
    assert "node 0" in details(problems, "TOPOLOGY_NUMA_SPLIT")
    assert "node 1" in details(problems, "TOPOLOGY_NUMA_SPLIT")
    assert layout(tmp_path / "b", one_thread_per_core(8), 4, numa=numa,
                  policy=dict(DEFAULT_POLICY, require_single_numa_node=False)) == []


def test_the_opt_in_admits_siblings_and_still_names_them(tmp_path):
    snap = read(tmp_path, smt_interleaved(4))
    assert cpu_topology.check_layout(snap, roles(4), OPT_IN) == []
    shared = cpu_topology.smt_shared(snap, roles(4))
    assert "cpu 0" in details(shared, "TOPOLOGY_SHARED_PHYSICAL_CORE")
    assert "cpu 4" in details(shared, "TOPOLOGY_SHARED_PHYSICAL_CORE")


def test_the_opt_in_relaxes_nothing_else(tmp_path):
    problems = layout(tmp_path, smt_interleaved(4), 4, policy=OPT_IN, cpuset="0-4")
    assert "cpu 5" in details(problems, "TOPOLOGY_CPU_OUTSIDE_CPUSET")


@pytest.mark.parametrize("policy", [DEFAULT_POLICY, OPT_IN])
def test_one_logical_cpu_in_two_roles_always_fails(tmp_path, policy):
    snap = read(tmp_path, one_thread_per_core(6))
    problems = cpu_topology.check_layout(
        snap, {"server": {0}, "shared": {1}, "attacker": {0, 2}}, policy)
    assert "cpu 0" in details(problems, "TOPOLOGY_ROLE_OVERLAP")


@pytest.mark.parametrize("policy", [dict(DEFAULT_POLICY, policy="any"),
                                    dict(DEFAULT_POLICY, allow_smt_siblings="false"),
                                    {"policy": "distinct-physical-cores"}])
def test_an_unknown_or_ill_typed_policy_is_refused(tmp_path, policy):
    snap = read(tmp_path, one_thread_per_core(6))
    with pytest.raises(cpu_topology.TopologyError) as info:
        cpu_topology.check_layout(snap, roles(1), policy)
    assert info.value.code == "TOPOLOGY_POLICY"


@pytest.mark.parametrize("k", [1, 2, 4])
def test_roles_are_the_campaign_d2_layout(k):
    """The D-2 layout per host (docs/plan_multihost.md C3), restated independently of the
    implementation: the server on core 0; legit-1, the routers and the IX, and the monitor
    on core 1, which only those three may share; attacker-1 on cores 2..1+k."""
    campaign = seed_arms.load_campaign_manifest_file(str(CAMPAIGN_PATH))
    assert cpu_topology.comparison_roles(campaign, k) == {
        "server": {0}, "infra": {1}, "monitor": {1}, "legit-1": {1},
        "attacker-1": set(range(2, 2 + k))}
    assert cpu_topology.comparison_overlaps(campaign) == {
        frozenset({"legit-1", "infra"}), frozenset({"legit-1", "monitor"}),
        frozenset({"infra", "monitor"})}


# --- the CLI -----------------------------------------------------------------------------

def campaign_file(tmp_path, policy):
    data = json.loads(CAMPAIGN_PATH.read_text())
    if policy is DROP:
        data.pop("cpu_topology_policy", None)
    else:
        data["cpu_topology_policy"] = policy
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(data, indent=2) + "\n")
    return path


def cli(tmp_path, root, k, policy=DEFAULT_POLICY, extra=()):
    out = tmp_path / "snapshot.json"
    r = subprocess.run([sys.executable, str(SEED_DIR / "lib" / "cpu_topology.py"), "check-layout",
                        "--manifest", str(campaign_file(tmp_path, policy)),
                        "--attacker-k", str(k), "--root", str(root), "--snapshot-out", str(out),
                        *extra],
                       capture_output=True, text=True, timeout=60)
    return r, out


def kv(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def test_the_cli_prints_the_manifest_lines_and_writes_the_snapshot(tmp_path):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(6))
    r, out = cli(tmp_path, root, 4)
    assert r.returncode == 0, r.stderr
    snap = json.loads(out.read_text())
    assert snap == cpu_topology.read_topology(str(root))
    cpu_map = json.loads(CAMPAIGN_PATH.read_text())["cpu_map"]
    assert kv(r.stdout) == {"topology_schema": "cpu-topology/2",
                            "topology_sha256": canon_sha(snap),
                            "topology_policy": "distinct-physical-cores",
                            "topology_allow_smt_siblings": "False",
                            "topology_require_single_numa_node": "True",
                            "topology_root": str(root), "topology_smt_shared": "none",
                            "topology_hypervisor": "False",
                            "virtualized_host_policy": "refuse",
                            "virtualized_host_opt_in": "False",
                            "kernel_release": "6.8.0-fake-seed", "cpu_microcode": "0xfa4e",
                            # C3: the resolved map for the driver; OD-7 reported only
                            "cpu_map.server": "0", "cpu_map.infra": "1", "cpu_map.monitor": "1",
                            "cpu_map.legit-1": "1", "cpu_map.attacker-1": "2-5",
                            "cpu_map_sha256": hashlib.sha256(json.dumps(
                                cpu_map, sort_keys=True, separators=(",", ":")).encode()
                            ).hexdigest(),
                            "server_on_cpu0": "True"}


def test_the_cli_refuses_an_smt_layout_with_diagnostics_and_no_manifest_lines(tmp_path):
    r, out = cli(tmp_path, build_sysfs(tmp_path / "fs", smt_interleaved(4)), 4)
    assert r.returncode == 1 and r.stdout == "" and not out.exists()
    for part in ("TOPOLOGY_SHARED_PHYSICAL_CORE", "cpu 0", "cpu 4", "package 0 core 0",
                 "siblings 0,4"):
        assert part in r.stderr, r.stderr


def test_the_cli_refuses_a_manifest_without_a_topology_policy(tmp_path):
    r, _ = cli(tmp_path, build_sysfs(tmp_path / "fs", one_thread_per_core(6)), 1, policy=DROP)
    assert r.returncode == 1 and "cpu_topology_policy" in r.stderr


def test_the_cli_records_and_surfaces_the_opt_in(tmp_path):
    r, _ = cli(tmp_path, build_sysfs(tmp_path / "fs", smt_interleaved(4)), 4, policy=OPT_IN)
    assert r.returncode == 0, r.stderr
    lines = kv(r.stdout)
    assert lines["topology_allow_smt_siblings"] == "True"
    assert lines["topology_smt_shared"] != "none" and "0,4" in lines["topology_smt_shared"]


def test_the_cli_refuses_an_unreadable_root(tmp_path):
    r, _ = cli(tmp_path, tmp_path / "empty", 1)
    assert r.returncode == 1 and "TOPOLOGY_UNREADABLE" in r.stderr


def test_the_cli_refuses_a_k_outside_the_campaign(tmp_path):
    r, _ = cli(tmp_path, build_sysfs(tmp_path / "fs", one_thread_per_core(6)), 3)
    assert r.returncode != 0 and "attacker_k" in r.stderr


def test_the_real_host_topology_is_read_or_refused():
    """The one real-/sys probe: records what this host exposes; asserts no policy."""
    try:
        snap = cpu_topology.read_topology("/")
    except cpu_topology.TopologyError as exc:
        assert exc.code.startswith("TOPOLOGY_")
        return
    assert snap["schema"] == "cpu-topology/2" and snap["online"]
    assert cpu_topology.validate_snapshot(snap) == []


# --- D-A5 (Part B): a virtualized host is refused unless explicitly opted in -------------

@pytest.mark.parametrize("hypervisor", [True, None])
@pytest.mark.parametrize("profile", ["campaign", "smoke"])
def test_the_cli_refuses_a_virtualized_host_without_the_opt_in(tmp_path, hypervisor, profile):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(6), hypervisor=hypervisor)
    r, out = cli(tmp_path, root, 4, extra=("--profile", profile))
    assert r.returncode == 1 and r.stdout == "" and not out.exists()
    assert "VIRTUALIZED_HOST" in r.stderr and "ALLOW_VIRTUALIZED_HOST" in r.stderr


def test_the_cli_records_the_virtualized_host_opt_in(tmp_path):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(6), hypervisor=True)
    r, _ = cli(tmp_path, root, 4, extra=("--profile", "smoke", "--allow-virtualized-host"))
    assert r.returncode == 0, r.stderr
    lines = kv(r.stdout)
    assert lines["topology_hypervisor"] == "True"
    assert lines["virtualized_host_policy"] == "refuse"
    assert lines["virtualized_host_opt_in"] == "True"


def test_the_opt_in_is_recorded_false_on_bare_metal(tmp_path):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(6), hypervisor=False)
    r, _ = cli(tmp_path, root, 4, extra=("--allow-virtualized-host",))
    assert r.returncode == 0, r.stderr
    assert kv(r.stdout)["virtualized_host_opt_in"] == "False"     # nothing to opt into


@pytest.mark.parametrize("profile,k", [("smoke", 1), ("smoke", 2), ("bogus", 4)])
def test_the_cli_refuses_a_k_or_profile_outside_the_manifest(tmp_path, profile, k):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(6))
    r, out = cli(tmp_path, root, k, extra=("--profile", profile))
    assert r.returncode == 2 and not out.exists()
    assert "profile" in r.stderr


# --- P-B11 (owner round 2): the host kernel release and CPU microcode -------------------

def test_the_host_identity_is_the_kernel_release_and_the_microcode(tmp_path):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(4))
    assert cpu_topology.host_identity(str(root)) == ("6.8.0-fake-seed", "0xfa4e")


def test_cpus_with_different_microcode_record_every_revision(tmp_path):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(2))
    (root / "proc" / "cpuinfo").write_text(
        "processor\t: 0\nmicrocode\t: 0xb4\n\nprocessor\t: 1\nmicrocode\t: 0xa1\n\n")
    assert cpu_topology.host_identity(str(root))[1] == "0xa1,0xb4"


@pytest.mark.parametrize("kw,want", [
    (dict(kernel=None), ("unknown", "0xfa4e")),
    (dict(microcode=None), ("6.8.0-fake-seed", "unknown")),
    (dict(hypervisor=None), ("6.8.0-fake-seed", "unknown")),        # no proc/cpuinfo at all
])
def test_an_unreadable_identity_is_unknown(tmp_path, kw, want):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(2), **kw)
    assert cpu_topology.host_identity(str(root)) == want


def test_the_cli_records_an_unknown_identity_it_cannot_read(tmp_path):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(6), kernel=None, microcode=None)
    r, _out = cli(tmp_path, root, 4)
    assert r.returncode == 0, r.stderr
    assert (kv(r.stdout)["kernel_release"], kv(r.stdout)["cpu_microcode"]) == ("unknown",
                                                                               "unknown")


def test_the_real_host_kernel_release_is_what_uname_reports():
    """Explicitly about the real host: proc/sys/kernel/osrelease is uname -r."""
    import platform
    assert cpu_topology.host_identity("/")[0] == platform.release()


# --- OD-1 (schema_version 6): roles from the campaign manifest's cpu_map -----------------

def test_two_cpus_of_one_attacker_host_on_one_core_are_refused(tmp_path):
    """MH-09: the sibling rule covers a per-host attacker role (attacker-1, ...), not only the
    role named "attacker"."""
    snap = read(tmp_path, smt_adjacent(4))
    problems = cpu_topology.check_layout(
        snap, {"server": {0}, "shared": {2}, "attacker-1": {4, 5}}, DEFAULT_POLICY)
    assert codes(problems) == {"TOPOLOGY_ROLE_SIBLINGS"}, problems
    assert "siblings 4,5" in details(problems, "TOPOLOGY_ROLE_SIBLINGS")


@pytest.mark.parametrize("role", ["server", "legit-1", "legit-2", "infra", "monitor",
                                  "driver"])
def test_two_cpus_of_any_role_on_one_core_are_refused(tmp_path, role):
    """TOPO-06 (owner, 2026-10-19): the sibling rule holds for every role, not only the
    attacker hosts: a server or legit host given two threads of one physical core measures
    another machine than one given two cores."""
    snap = read(tmp_path, smt_adjacent(4))
    roles = {"server": {0}, "legit-1": {2}, "attacker-1": {4}}
    roles[role] = {6, 7}
    problems = cpu_topology.check_layout(snap, roles, DEFAULT_POLICY)
    assert codes(problems) == {"TOPOLOGY_ROLE_SIBLINGS"}, problems
    (detail,) = details(problems, "TOPOLOGY_ROLE_SIBLINGS").splitlines()
    assert f"{role} cpu 6 and {role} cpu 7" in detail and "siblings 6,7" in detail


def test_the_opt_in_admits_a_roles_siblings_and_still_names_them(tmp_path):
    snap = read(tmp_path, smt_adjacent(4))
    roles = {"server": {0, 1}, "legit-1": {2}, "attacker-1": {4}}
    assert cpu_topology.check_layout(snap, roles, OPT_IN) == []
    assert "server cpu 0 and server cpu 1" in details(cpu_topology.smt_shared(snap, roles),
                                                     "TOPOLOGY_ROLE_SIBLINGS")


def test_two_cpus_of_one_role_on_two_cores_pass(tmp_path):
    snap = read(tmp_path, smt_adjacent(4))
    assert cpu_topology.check_layout(snap, {"server": {0, 2}, "legit-1": {4}},
                                     DEFAULT_POLICY) == []


def test_roles_follow_the_manifest_cpu_map(tmp_path):
    data = json.loads(CAMPAIGN_PATH.read_text())
    data["cpu_map"]["attacker"]["attacker-1"]["2"] = "4-5"
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(data))
    campaign = seed_arms.load_campaign_manifest_file(str(path))
    assert cpu_topology.comparison_roles(campaign, 2) == {
        "server": {0}, "infra": {1}, "monitor": {1}, "legit-1": {1}, "attacker-1": {4, 5}}


def test_roles_of_a_k_without_a_cpuset_are_a_topology_error():
    campaign = seed_arms.load_campaign_manifest_file(str(CAMPAIGN_PATH))
    with pytest.raises(cpu_topology.TopologyError) as info:
        cpu_topology.comparison_roles(campaign, 3)
    assert info.value.code == "TOPOLOGY_ROLES" and "k=3" in info.value.detail


# --- docs/plan_multihost.md C3: per-host roles, allowed overlaps, the map in topology.kv ---

from seed_comparison_root import multi_host_campaign  # noqa: E402


def manifest_file(tmp_path, edit=None, hosts=None):
    data = json.loads(CAMPAIGN_PATH.read_text())
    if hosts is not None:
        multi_host_campaign(data, *hosts)
    if edit is not None:
        edit(data)
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(data, indent=2) + "\n")
    return path


def load(path):
    return seed_arms.load_campaign_manifest_file(str(path))


def cli_with(tmp_path, root, k, manifest, extra=()):
    out = tmp_path / "snapshot.json"
    r = subprocess.run([sys.executable, str(SEED_DIR / "lib" / "cpu_topology.py"), "check-layout",
                        "--manifest", str(manifest), "--attacker-k", str(k), "--root", str(root),
                        "--snapshot-out", str(out), *extra],
                       capture_output=True, text=True, timeout=60)
    return r, out


def test_roles_are_per_host_with_the_manifests_allowed_overlaps(tmp_path):
    campaign = load(manifest_file(tmp_path, hosts=(2, 2)))
    assert cpu_topology.comparison_roles(campaign, 4) == {
        "server": {0}, "infra": {1}, "monitor": {1}, "legit-1": {1}, "legit-2": {10},
        "attacker-1": {2, 3, 4, 5}, "attacker-2": {6, 7, 8, 9}}
    assert cpu_topology.comparison_roles(campaign, None) == {
        "server": {0}, "infra": {1}, "monitor": {1}, "legit-1": {1}, "legit-2": {10}}
    assert cpu_topology.comparison_overlaps(campaign) == {
        frozenset({"legit-1", "infra"}), frozenset({"legit-1", "monitor"}),
        frozenset({"infra", "monitor"})}


def test_a_pinned_driver_is_a_role_of_its_own(tmp_path):
    campaign = load(manifest_file(tmp_path, lambda d: d["cpu_map"].update(driver="11"),
                                  hosts=(2, 2)))
    assert cpu_topology.comparison_roles(campaign, 2)["driver"] == {11}


def test_the_d2_layout_needs_its_allowed_overlaps(tmp_path):
    """D-2 puts legit-1, the routers, the IX and the monitor on core 1: allowed by the
    manifest's allowed_overlaps, an overlap anywhere else."""
    snap = read(tmp_path, one_thread_per_core(6))
    campaign = load(CAMPAIGN_PATH)
    roles = cpu_topology.comparison_roles(campaign, 4)
    allowed = cpu_topology.comparison_overlaps(campaign)
    assert cpu_topology.check_layout(snap, roles, DEFAULT_POLICY, allowed) == []
    problems = cpu_topology.check_layout(snap, roles, DEFAULT_POLICY)
    assert codes(problems) == {"TOPOLOGY_ROLE_OVERLAP"} and "cpu 1" in details(
        problems, "TOPOLOGY_ROLE_OVERLAP")


def test_siblings_are_shared_only_between_allowed_roles(tmp_path):
    snap = read(tmp_path, smt_adjacent(4))                     # cpus 2c and 2c+1 share core c
    allowed = {frozenset({"legit-1", "infra"})}
    assert cpu_topology.check_layout(snap, {"server": {0}, "legit-1": {2}, "infra": {3}},
                                     DEFAULT_POLICY, allowed) == []
    problems = cpu_topology.check_layout(snap, {"server": {0}, "monitor": {1}},
                                         DEFAULT_POLICY, allowed)
    assert codes(problems) == {"TOPOLOGY_SHARED_PHYSICAL_CORE"}
    assert "monitor cpu 1" in details(problems, "TOPOLOGY_SHARED_PHYSICAL_CORE")


def test_the_cli_prints_the_resolved_cpu_map_and_reports_a_server_on_cpu0(tmp_path):
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(6))
    r, _out = cli_with(tmp_path, root, 2, CAMPAIGN_PATH)
    assert r.returncode == 0, r.stderr
    lines = kv(r.stdout)
    assert {k: v for k, v in lines.items() if k.startswith("cpu_map.")} == {
        "cpu_map.server": "0", "cpu_map.infra": "1", "cpu_map.monitor": "1",
        "cpu_map.legit-1": "1", "cpu_map.attacker-1": "2-3"}
    cpu_map = json.loads(CAMPAIGN_PATH.read_text())["cpu_map"]
    assert lines["cpu_map_sha256"] == hashlib.sha256(json.dumps(
        cpu_map, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert lines["server_on_cpu0"] == "True"                   # OD-7: reported, not refused


def test_a_server_off_cpu0_is_reported_false(tmp_path):
    def edit(d):
        d["cpu_map"]["server"] = "6"
        d["pinned"]["server_core"]["value"] = "6"
    root = build_sysfs(tmp_path / "fs", one_thread_per_core(8))
    r, _out = cli_with(tmp_path, root, 4, manifest_file(tmp_path, edit))
    assert r.returncode == 0, r.stderr
    assert kv(r.stdout)["server_on_cpu0"] == "False" and kv(r.stdout)["cpu_map.server"] == "6"


def test_a_multi_host_layout_is_checked_host_by_host(tmp_path):
    manifest = manifest_file(tmp_path, hosts=(2, 2))
    (tmp_path / "eleven").mkdir()
    r, _out = cli_with(tmp_path / "eleven",
                       build_sysfs(tmp_path / "fs11", one_thread_per_core(11)), 4, manifest)
    assert r.returncode == 0, r.stderr
    assert kv(r.stdout)["cpu_map.legit-2"] == "10" and kv(r.stdout)["cpu_map.attacker-2"] == "6-9"
    (tmp_path / "ten").mkdir()
    r, out = cli_with(tmp_path / "ten", build_sysfs(tmp_path / "fs10", one_thread_per_core(10)),
                      4, manifest)
    assert r.returncode == 1 and not out.exists()
    assert "TOPOLOGY_CPU_OFFLINE" in r.stderr and "legit-2 cpu 10" in r.stderr


# --- OD-14 (MH-14): schema cpu-topology/2 records the frequency settings ------------------

def cpufreq(cpus, governor="performance", max_khz="4100000", driver="intel_pstate"):
    """fake_sysfs raw entries (relative to sys/devices/system/cpu): cpufreq files for cpus."""
    raw = {}
    for cpu in cpus:
        if driver is not None:
            raw[f"cpu{cpu}/cpufreq/scaling_driver"] = driver
        if governor is not None:
            raw[f"cpu{cpu}/cpufreq/scaling_governor"] = governor
        if max_khz is not None:
            raw[f"cpu{cpu}/cpufreq/cpuinfo_max_freq"] = max_khz
    return raw


def test_the_governor_and_max_frequency_are_read_per_cpu_with_the_turbo_switches(tmp_path):
    raw = {**cpufreq([0, 1, 2]), **cpufreq([3], "powersave", "2900000"),
           "intel_pstate/no_turbo": "0", "cpufreq/boost": "1"}
    snap = read(tmp_path, one_thread_per_core(4), raw=raw)
    assert snap["schema"] == "cpu-topology/2"
    assert {c: (info["scaling_governor"], info["cpuinfo_max_freq"])
            for c, info in snap["cpus"].items()} == {
        "0": ("performance", 4100000), "1": ("performance", 4100000),
        "2": ("performance", 4100000), "3": ("powersave", 2900000)}
    assert snap["turbo"] == {"intel_pstate_no_turbo": 0, "cpufreq_boost": 1}
    assert cpu_topology.validate_snapshot(snap) == []


def test_the_scaling_driver_is_read_per_cpu(tmp_path):
    """OD-14 (owner, 2026-10-15): the driver names what a governor means ("powersave" scales
    under intel_pstate and pins the minimum frequency under acpi-cpufreq)."""
    raw = {**cpufreq([0, 1]), **cpufreq([2], "powersave", driver="acpi-cpufreq")}
    snap = read(tmp_path, one_thread_per_core(4), raw=raw)
    assert {c: info["scaling_driver"] for c, info in snap["cpus"].items()} == {
        "0": "intel_pstate", "1": "intel_pstate", "2": "acpi-cpufreq", "3": None}
    assert cpu_topology.validate_snapshot(snap) == []


def test_a_setting_the_kernel_does_not_expose_is_null(tmp_path):
    """A VM guest or WSL2 has no cpufreq: each missing file is null, never assumed."""
    snap = read(tmp_path, one_thread_per_core(2),
                raw={"cpu1/cpufreq/scaling_governor": "schedutil", "intel_pstate/no_turbo": "1"})
    assert (snap["cpus"]["0"]["scaling_governor"], snap["cpus"]["0"]["cpuinfo_max_freq"]) == \
        (None, None)
    assert (snap["cpus"]["1"]["scaling_governor"], snap["cpus"]["1"]["cpuinfo_max_freq"]) == \
        ("schedutil", None)
    assert snap["cpus"]["0"]["scaling_driver"] is None
    assert snap["cpus"]["1"]["scaling_driver"] is None
    assert snap["turbo"] == {"intel_pstate_no_turbo": 1, "cpufreq_boost": None}
    assert cpu_topology.validate_snapshot(snap) == []


@pytest.mark.parametrize("rel,text", [
    ("cpu1/cpufreq/scaling_driver", "intel pstate"),
    ("cpu1/cpufreq/scaling_driver", ""),
    ("cpu1/cpufreq/scaling_governor", "perf ormance"),
    ("cpu1/cpufreq/scaling_governor", ""),
    ("cpu1/cpufreq/cpuinfo_max_freq", "4.1GHz"),
    ("cpu1/cpufreq/cpuinfo_max_freq", "0"),
    ("intel_pstate/no_turbo", "2"),
    ("cpufreq/boost", "on"),
])
def test_a_malformed_frequency_setting_is_refused(tmp_path, rel, text):
    refused(tmp_path, one_thread_per_core(2), "TOPOLOGY_MALFORMED", rel.split("/")[-1],
            raw={rel: text})


def test_a_governor_turbo_or_max_frequency_change_is_another_topology(tmp_path):
    """OD-14: a calibration check or record made under another setting does not bind (its
    topology_sha256 differs), the scaling driver included."""
    base = {**cpufreq(range(4)), "intel_pstate/no_turbo": "0"}
    variants = [base, {**base, "cpu2/cpufreq/scaling_governor": "powersave"},
                {**base, "intel_pstate/no_turbo": "1"},
                {**base, "cpu0/cpufreq/cpuinfo_max_freq": "3900000"},
                {**base, "cpu1/cpufreq/scaling_driver": "acpi-cpufreq"}]
    digests = {cpu_topology.snapshot_sha256(read(tmp_path / str(i), one_thread_per_core(4),
                                                 raw=raw))
               for i, raw in enumerate(variants)}
    assert len(digests) == len(variants)


@pytest.mark.parametrize("patch,code", [
    (lambda s: s["cpus"]["0"].update(scaling_driver=5), "TOPOLOGY_MALFORMED"),
    (lambda s: s["cpus"]["0"].update(scaling_driver="two words"), "TOPOLOGY_MALFORMED"),
    (lambda s: s["cpus"]["0"].pop("scaling_driver"), "TOPOLOGY_MALFORMED"),
    (lambda s: s["cpus"]["0"].update(scaling_governor=5), "TOPOLOGY_MALFORMED"),
    (lambda s: s["cpus"]["0"].update(scaling_governor="two words"), "TOPOLOGY_MALFORMED"),
    (lambda s: s["cpus"]["0"].update(cpuinfo_max_freq="4100000"), "TOPOLOGY_MALFORMED"),
    (lambda s: s["cpus"]["0"].update(cpuinfo_max_freq=True), "TOPOLOGY_MALFORMED"),
    (lambda s: s["cpus"]["0"].update(cpuinfo_max_freq=0), "TOPOLOGY_MALFORMED"),
    (lambda s: s["cpus"]["0"].pop("scaling_governor"), "TOPOLOGY_MALFORMED"),
    (lambda s: s["turbo"].update(cpufreq_boost=2), "TOPOLOGY_MALFORMED"),
    (lambda s: s["turbo"].update(cpufreq_boost=True), "TOPOLOGY_MALFORMED"),
    (lambda s: s["turbo"].pop("intel_pstate_no_turbo"), "TOPOLOGY_MALFORMED"),
    (lambda s: s.update(turbo=None), "TOPOLOGY_MALFORMED"),
    (lambda s: s.pop("turbo"), "TOPOLOGY_SCHEMA"),
])
def test_the_snapshot_check_covers_the_frequency_settings(tmp_path, patch, code):
    snap = read(tmp_path, one_thread_per_core(2), raw=cpufreq([0, 1]))
    patch(snap)
    assert code in codes(cpu_topology.validate_snapshot(snap))


def test_a_schema_1_snapshot_no_longer_validates(tmp_path):
    """Records, calibration checks and runs of cpu-topology/1 do not bind after OD-14."""
    snap = read(tmp_path, one_thread_per_core(2))
    old = {key: value for key, value in snap.items() if key != "turbo"}
    old["schema"] = "cpu-topology/1"
    old["cpus"] = {c: {k: v for k, v in info.items()
                       if k in ("package", "die", "core_id", "siblings")}
                   for c, info in snap["cpus"].items()}
    assert codes(cpu_topology.validate_snapshot(old)) == {"TOPOLOGY_SCHEMA"}
