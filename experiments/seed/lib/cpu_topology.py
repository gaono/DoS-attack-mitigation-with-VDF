#!/usr/bin/env python3
"""CPU topology of the measuring host, and the campaign's core-layout policy (finding F-21).

    python3 experiments/seed/lib/cpu_topology.py check-layout --manifest <campaign_manifest.json> \\
        --attacker-k K [--root /] --snapshot-out <topology.json>

Reads the kernel's view, under an injectable filesystem root (tests use a fake tree):
online CPUs (sys/devices/system/cpu/online), per CPU the package, die and core ids and the
thread siblings (sys/devices/system/cpu/cpuN/topology/), the NUMA nodes
(sys/devices/system/node/nodeN/cpulist), the effective cpuset of the root cgroup (v2
sys/fs/cgroup/cpuset.cpus.effective or v1 sys/fs/cgroup/cpuset/cpuset.effective_cpus) and
whether the CPU reports a hypervisor (proc/cpuinfo). A VM guest cannot see whether its vCPUs
share host cores, so ``hypervisor`` is recorded and surfaced, never taken as proof.

Schema cpu-topology/2 (OD-14, MH-14) adds the frequency settings: per online CPU the cpufreq
scaling driver and governor (cpuN/cpufreq/scaling_driver, scaling_governor; a governor name
means different things under different drivers) and the hardware maximum frequency in kHz
(cpuN/cpufreq/cpuinfo_max_freq), and the host's turbo switches (intel_pstate/no_turbo,
cpufreq/boost), each null when the kernel exposes no such file (a VM guest or WSL2 often has
no cpufreq). They are settings, so a calibration check or record made under another driver,
governor or turbo setting has another topology_sha256 and does not bind the run. Every online
CPU is recorded, not only the cpus a map assigns: the snapshot is a host property that
records bind without knowing the map. The current frequency is never recorded; it changes
all the time.

check-layout checks the core map of the campaign manifest's cpu_map (OD-1, C3: one role per
host plus server, infra, monitor and a pinned driver; the D-2 layout 0 / 1 / 2..1+k in
manifest_version 10) against the manifest's cpu_topology_policy; roles share cpus or
physical cores only as cpu_map.allowed_overlaps allows. On success it writes the normalized
snapshot to --snapshot-out and prints run_manifest.txt lines (topology_*, the virtualized-host
policy and opt-in, the host's kernel_release and cpu_microcode, P-B11), the resolved map
(cpu_map.<role>, cpu_map_sha256) and server_on_cpu0 (reported, never refused: OD-7). On any
problem it prints nothing on stdout, the diagnostics on stderr, and exits 1. Standard
library only; seed_arms (a sibling module) loads the campaign manifest.
"""

import argparse
import hashlib
import json
import os
import re
import sys

SCHEMA = "cpu-topology/2"     # 2: cpufreq driver, governor, max frequency, turbo (OD-14)
POLICY_NAME = "distinct-physical-cores"
POLICY_KEYS = ("policy", "allow_smt_siblings", "require_single_numa_node")
SNAPSHOT_KEYS = ("schema", "online", "cpus", "numa_nodes", "cpuset_effective", "hypervisor",
                 "turbo")
CPU_KEYS = ("package", "die", "core_id", "siblings", "scaling_driver", "scaling_governor",
            "cpuinfo_max_freq")
# the turbo switches, under sys/devices/system/cpu: 0, 1 or null (no such file)
TURBO_FILES = {"intel_pstate_no_turbo": ("intel_pstate", "no_turbo"),
               "cpufreq_boost": ("cpufreq", "boost")}
_CPULIST_RE = re.compile(r"^\d+(-\d+)?(,\d+(-\d+)?)*$")
_INT_RE = re.compile(r"^\d+$")
_GOVERNOR_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class TopologyError(Exception):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def parse_cpulist(text, what):
    """A kernel cpulist ("0-2,4") as a sorted list; TOPOLOGY_MALFORMED otherwise."""
    text = (text or "").strip()
    if not _CPULIST_RE.match(text):
        raise TopologyError("TOPOLOGY_MALFORMED", f"{what}: {text!r} is not a cpu list")
    cpus = set()
    for part in text.split(","):
        lo, _, hi = part.partition("-")
        lo, hi = int(lo), int(hi or lo)
        if hi < lo:
            raise TopologyError("TOPOLOGY_MALFORMED", f"{what}: range {part!r} runs backwards")
        cpus.update(range(lo, hi + 1))
    return sorted(cpus)


def cpulist(cpus):
    """[0, 1, 2, 4] -> "0-2,4"."""
    cpus, out, i = sorted(set(cpus)), [], 0
    while i < len(cpus):
        j = i
        while j + 1 < len(cpus) and cpus[j + 1] == cpus[j] + 1:
            j += 1
        out.append(str(cpus[i]) if i == j else f"{cpus[i]}-{cpus[j]}")
        i = j + 1
    return ",".join(out)


def _read(root, rel, code="TOPOLOGY_UNREADABLE"):
    path = os.path.join(root, rel)
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            return fh.read().strip()
    except OSError as exc:
        raise TopologyError(code, f"{rel}: {exc.strerror or exc}") from exc


def _read_int(root, rel, what):
    text = _read(root, rel)
    if not _INT_RE.match(text):
        raise TopologyError("TOPOLOGY_MALFORMED", f"{what}: {text!r} is not a non-negative integer")
    return int(text)


def _read_optional(root, rel):
    """The text of a file the kernel may not expose, or None when there is no such file."""
    return _read(root, rel) if os.path.exists(os.path.join(root, rel)) else None


def _cpufreq(root, cpu_dir, cpu):
    """OD-14: the cpu's scaling driver, scaling governor and cpuinfo_max_freq (kHz), each
    None when the kernel exposes no such file."""
    freq = os.path.join(cpu_dir, f"cpu{cpu}", "cpufreq")
    names = {}
    for key, what in (("scaling_driver", "driver"), ("scaling_governor", "governor")):
        names[key] = _read_optional(root, os.path.join(freq, key))
        if names[key] is not None and not _GOVERNOR_RE.match(names[key]):
            raise TopologyError("TOPOLOGY_MALFORMED",
                                f"cpu {cpu} {key}: {names[key]!r} is not a {what} name")
    max_freq = _read_optional(root, os.path.join(freq, "cpuinfo_max_freq"))
    if max_freq is not None:
        if not _INT_RE.match(max_freq) or int(max_freq) == 0:
            raise TopologyError("TOPOLOGY_MALFORMED",
                                f"cpu {cpu} cpuinfo_max_freq: {max_freq!r} is not a positive "
                                f"frequency in kHz")
        max_freq = int(max_freq)
    return names["scaling_driver"], names["scaling_governor"], max_freq


def _turbo(root, cpu_dir):
    """OD-14: the host's turbo switches (TURBO_FILES), each 0, 1 or None when absent."""
    out = {}
    for key, parts in TURBO_FILES.items():
        text = _read_optional(root, os.path.join(cpu_dir, *parts))
        if text is not None and text not in ("0", "1"):
            raise TopologyError("TOPOLOGY_MALFORMED",
                                f"{'/'.join(parts)}: {text!r} is not 0 or 1")
        out[key] = None if text is None else int(text)
    return out


def read_topology(root="/"):
    """The normalized topology snapshot of the tree under ``root``. Raises TopologyError
    for anything missing, malformed or inconsistent: nothing is assumed."""
    cpu_dir = os.path.join("sys", "devices", "system", "cpu")
    online = parse_cpulist(_read(root, os.path.join(cpu_dir, "online")), "online")
    cpus = {}
    for cpu in online:
        topo = os.path.join(cpu_dir, f"cpu{cpu}", "topology")
        die_rel = os.path.join(topo, "die_id")
        die = (_read_int(root, die_rel, f"cpu {cpu} die_id")
               if os.path.exists(os.path.join(root, die_rel)) else None)
        driver, governor, max_freq = _cpufreq(root, cpu_dir, cpu)
        cpus[str(cpu)] = {
            "package": _read_int(root, os.path.join(topo, "physical_package_id"),
                                 f"cpu {cpu} physical_package_id"),
            "die": die,
            "core_id": _read_int(root, os.path.join(topo, "core_id"), f"cpu {cpu} core_id"),
            "siblings": parse_cpulist(_read(root, os.path.join(topo, "thread_siblings_list")),
                                      f"cpu {cpu} thread_siblings_list"),
            "scaling_driver": driver,
            "scaling_governor": governor,
            "cpuinfo_max_freq": max_freq,
        }
    node_dir = os.path.join(root, "sys", "devices", "system", "node")
    numa = None
    if os.path.isdir(node_dir):
        numa = {}
        for name in sorted(os.listdir(node_dir)):
            m = re.match(r"^node(\d+)$", name)
            if m:
                text = _read(root, os.path.join("sys", "devices", "system", "node", name,
                                                "cpulist"))
                # a memory-only node lists no cpus
                numa[m.group(1)] = parse_cpulist(text, f"{name} cpulist") if text else []
    cpuset = None
    for rel in (os.path.join("sys", "fs", "cgroup", "cpuset.cpus.effective"),
                os.path.join("sys", "fs", "cgroup", "cpuset", "cpuset.effective_cpus")):
        if os.path.exists(os.path.join(root, rel)):
            cpuset = parse_cpulist(_read(root, rel), "cpuset")
            break
    if cpuset is None:
        raise TopologyError("TOPOLOGY_CPUSET_UNREADABLE",
                            "no cgroup cpuset file (cpuset.cpus.effective or "
                            "cpuset/cpuset.effective_cpus)")
    hypervisor = None
    cpuinfo = os.path.join(root, "proc", "cpuinfo")
    if os.path.exists(cpuinfo):
        flags = [line.split(":", 1)[1].split() for line in _read(root, "proc/cpuinfo").splitlines()
                 if line.startswith("flags")]
        # no flags line (e.g. some arm64 kernels): unknown, never "not a VM"
        hypervisor = ("hypervisor" in flags[0]) if flags else None
    snap = {"schema": SCHEMA, "online": online, "cpus": cpus, "numa_nodes": numa,
            "cpuset_effective": cpuset, "hypervisor": hypervisor,
            "turbo": _turbo(root, cpu_dir)}
    problems = validate_snapshot(snap)
    if problems:
        raise TopologyError(problems[0]["code"], "; ".join(p["detail"] for p in problems))
    return snap


def _int_list(value):
    return isinstance(value, list) and all(type(c) is int and c >= 0 for c in value) \
        and value == sorted(set(value))


def validate_snapshot(snap):
    """Structural and consistency problems of a snapshot, as [{"code", "detail"}]."""
    if not isinstance(snap, dict) or set(snap) != set(SNAPSHOT_KEYS):
        keys = sorted(snap) if isinstance(snap, dict) else type(snap).__name__
        return [{"code": "TOPOLOGY_SCHEMA", "detail": f"snapshot keys {keys} are not "
                                                     f"{sorted(SNAPSHOT_KEYS)}"}]
    if snap["schema"] != SCHEMA:
        return [{"code": "TOPOLOGY_SCHEMA", "detail": f"schema {snap['schema']!r} is not "
                                                     f"{SCHEMA!r}"}]
    problems = []

    def bad(detail, code="TOPOLOGY_INCONSISTENT"):
        problems.append({"code": code, "detail": detail})

    online = snap["online"]
    if not _int_list(online) or not online:
        return [{"code": "TOPOLOGY_MALFORMED", "detail": "online is not a sorted list of cpus"}]
    cpus = snap["cpus"]
    if not isinstance(cpus, dict) or sorted(cpus, key=lambda c: int(c) if c.isdigit() else -1) \
            != [str(c) for c in online]:
        return [{"code": "TOPOLOGY_INCONSISTENT", "detail": "cpus do not cover exactly the "
                                                           "online cpus"}]
    core_sets = {}
    for name, info in cpus.items():
        cpu = int(name)
        if not isinstance(info, dict) or set(info) != set(CPU_KEYS) \
                or type(info["package"]) is not int or info["package"] < 0 \
                or type(info["core_id"]) is not int or info["core_id"] < 0 \
                or not (info["die"] is None or (type(info["die"]) is int and info["die"] >= 0)) \
                or not _int_list(info["siblings"]) or not info["siblings"] \
                or not all(info[key] is None or (isinstance(info[key], str)
                                                 and _GOVERNOR_RE.match(info[key]))
                           for key in ("scaling_driver", "scaling_governor")) \
                or not (info["cpuinfo_max_freq"] is None
                        or (type(info["cpuinfo_max_freq"]) is int
                            and info["cpuinfo_max_freq"] > 0)):
            bad(f"cpu {cpu}: malformed entry {info!r}", "TOPOLOGY_MALFORMED")
            continue
        sibs = info["siblings"]
        if cpu not in sibs:
            bad(f"cpu {cpu}: thread siblings {cpulist(sibs)} do not include it")
        for s in sibs:
            other = cpus.get(str(s))
            if other is None:
                bad(f"cpu {cpu}: sibling cpu {s} is not online")
            elif isinstance(other, dict) and (other.get("siblings") != sibs or any(
                    other.get(k) != info[k] for k in ("package", "die", "core_id"))):
                bad(f"cpu {cpu}: sibling cpu {s} reports another core or sibling set")
        key = (info["package"], info["die"], info["core_id"])
        if core_sets.setdefault(key, sibs) != sibs:
            bad(f"cpu {cpu}: package {key[0]} core {key[2]} has two sibling sets "
                f"{cpulist(core_sets[key])} and {cpulist(sibs)}")
    numa = snap["numa_nodes"]
    if numa is not None:
        if not isinstance(numa, dict) or any(not _INT_RE.match(str(n)) for n in numa) \
                or any(not _int_list(v) for v in numa.values()):
            bad("numa_nodes is malformed", "TOPOLOGY_MALFORMED")
        else:
            placed = [c for v in numa.values() for c in v]
            for cpu in online:
                if placed.count(cpu) != 1:
                    bad(f"cpu {cpu} is in {placed.count(cpu)} NUMA nodes")
    cpuset = snap["cpuset_effective"]
    if not _int_list(cpuset) or not cpuset:
        bad("cpuset_effective is not a non-empty sorted list", "TOPOLOGY_MALFORMED")
    elif set(cpuset) - set(online):
        bad(f"cpuset {cpulist(cpuset)} names cpus that are not online")
    if snap["hypervisor"] not in (None, True, False):
        bad("hypervisor is not a boolean or null", "TOPOLOGY_MALFORMED")
    turbo = snap["turbo"]
    if not isinstance(turbo, dict) or set(turbo) != set(TURBO_FILES) or any(
            not (value is None or (type(value) is int and value in (0, 1)))
            for value in turbo.values()):
        bad(f"turbo is not {{{', '.join(sorted(TURBO_FILES))}}} of 0, 1 or null",
            "TOPOLOGY_MALFORMED")
    return problems


UNKNOWN_IDENTITY = "unknown"


def host_identity(root="/"):
    """(kernel_release, cpu_microcode) of the host under ``root`` (P-B11, owner round 2): the
    kernel release from proc/sys/kernel/osrelease (what ``uname -r`` prints) and the CPU
    microcode revision from the ``microcode`` lines of proc/cpuinfo (the one value when every
    CPU agrees, the sorted distinct values joined by "," otherwise). An unreadable or absent
    value is "unknown", which never binds a calibration."""
    try:
        kernel = _read(root, os.path.join("proc", "sys", "kernel", "osrelease")) or None
    except TopologyError:
        kernel = None
    try:
        text = _read(root, os.path.join("proc", "cpuinfo"))
    except TopologyError:
        text = ""
    revisions = sorted({line.split(":", 1)[1].strip() for line in text.splitlines()
                        if line.split(":", 1)[0].strip() == "microcode" and ":" in line} - {""})
    return (kernel or UNKNOWN_IDENTITY,
            ",".join(revisions) if revisions else UNKNOWN_IDENTITY)


def snapshot_sha256(snap):
    return hashlib.sha256(json.dumps(snap, sort_keys=True, separators=(",", ":"))
                          .encode()).hexdigest()


def record_entry(root="/"):
    """O-11: the topology a calibration record was measured on, for its
    ``measurement.cpu_topology``: {schema, sha256, snapshot}. Raises TopologyError when the
    topology cannot be read: a record is never written without it."""
    snap = read_topology(root)
    return {"schema": SCHEMA, "sha256": snapshot_sha256(snap), "snapshot": snap}


def check_policy(policy):
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS) \
            or policy["policy"] != POLICY_NAME \
            or type(policy["allow_smt_siblings"]) is not bool \
            or type(policy["require_single_numa_node"]) is not bool:
        raise TopologyError("TOPOLOGY_POLICY", f"cpu_topology_policy {policy!r} is not "
                                               f"{{policy: {POLICY_NAME!r}, allow_smt_siblings: "
                                               f"bool, require_single_numa_node: bool}}")


def comparison_roles(campaign, k):
    """{role: set of cpus} of the campaign manifest's cpu_map for k attacker cores (OD-1, C3):
    server, infra (the routers and the IX), monitor, driver (when the map pins it), every
    legit host and, for k not None, every attacker host. A manifest this cannot map (a k
    without cpus) is TOPOLOGY_ROLES."""
    import seed_arms
    try:
        cpu_map = seed_arms.campaign_cpu_map(campaign, k)
    except seed_arms.ArmConfigError as exc:
        raise TopologyError("TOPOLOGY_ROLES", str(exc)) from exc
    return {role: set(cpus) for role, cpus in cpu_map.items()}


def comparison_overlaps(campaign):
    """The role pairs that may share cpus or physical cores: cpu_map.allowed_overlaps, as
    frozensets."""
    return {frozenset(pair) for pair in campaign["cpu_map"]["allowed_overlaps"]}


def _core(snap, cpu):
    info = snap["cpus"][str(cpu)]
    return (info["package"], info["die"], info["core_id"]), info["siblings"]


def _share_detail(a_role, a, b_role, b, key, sibs):
    return (f"{a_role} cpu {a} and {b_role} cpu {b} are threads of one physical core "
            f"(package {key[0]} core {key[2]}, siblings {','.join(map(str, sibs))})")


def smt_shared(snap, roles, allowed=frozenset()):
    """Every pair of assigned cpus on one physical core: between two roles that ``allowed``
    (pairs of roles, frozensets) does not let share (TOPOLOGY_SHARED_PHYSICAL_CORE), or two
    cpus of one role (TOPOLOGY_ROLE_SIBLINGS; TOPO-06, owner 2026-10-19: every role, the
    server and the legit hosts as the attacker hosts, MH-09). Reported whatever the policy
    (an opt-in run surfaces it)."""
    out, assigned = [], [(role, cpu) for role in sorted(roles) for cpu in sorted(roles[role])
                         if str(cpu) in snap["cpus"]]
    for i, (ra, a) in enumerate(assigned):
        for rb, b in assigned[i + 1:]:
            if a == b or (ra != rb and frozenset((ra, rb)) in allowed):
                continue
            ka, sibs = _core(snap, a)
            kb, _ = _core(snap, b)
            if ka == kb:
                code = "TOPOLOGY_ROLE_SIBLINGS" if ra == rb else "TOPOLOGY_SHARED_PHYSICAL_CORE"
                out.append({"code": code, "detail": _share_detail(ra, a, rb, b, ka, sibs)})
    return out


def check_layout(snap, roles, policy, allowed=frozenset()):
    """Problems of assigning ``roles`` ({role: set of cpus}) on ``snap`` under ``policy``;
    ``allowed`` (pairs of roles, frozensets) may share cpus and physical cores."""
    check_policy(policy)
    problems = list(validate_snapshot(snap))
    if problems:
        return problems
    online, cpuset = set(snap["online"]), set(snap["cpuset_effective"])
    owners = {}
    for role in sorted(roles):
        for cpu in sorted(roles[role]):
            for other in owners.get(cpu, ()):
                if frozenset((other, role)) not in allowed:
                    problems.append({"code": "TOPOLOGY_ROLE_OVERLAP",
                                     "detail": f"cpu {cpu} is assigned to {other} and {role}"})
            owners.setdefault(cpu, []).append(role)
            if cpu not in online:
                problems.append({"code": "TOPOLOGY_CPU_OFFLINE",
                                 "detail": f"{role} cpu {cpu} is not online"})
            elif cpu not in cpuset:
                problems.append({"code": "TOPOLOGY_CPU_OUTSIDE_CPUSET",
                                 "detail": f"{role} cpu {cpu} is outside the effective cpuset "
                                           f"{cpulist(snap['cpuset_effective'])}"})
    if not policy["allow_smt_siblings"]:
        problems += smt_shared(snap, roles, allowed)
    if policy["require_single_numa_node"]:
        numa = snap["numa_nodes"]
        assigned = {c for cpus in roles.values() for c in cpus if c in online}
        if numa is None:
            problems.append({"code": "TOPOLOGY_NUMA_UNKNOWN",
                             "detail": "the host exposes no NUMA nodes, but the policy requires "
                                       "every assigned cpu on one NUMA node"})
        else:
            nodes = sorted({n for n, cpus in numa.items() for c in cpus if c in assigned},
                           key=int)
            if len(nodes) > 1:
                problems.append({"code": "TOPOLOGY_NUMA_SPLIT",
                                 "detail": "assigned cpus span NUMA nodes " + ", ".join(
                                     f"node {n} ({cpulist([c for c in numa[n] if c in assigned])})"
                                     for n in nodes)})
    return problems


def manifest_lines(snap, policy, root, shared):
    return [("topology_schema", SCHEMA), ("topology_sha256", snapshot_sha256(snap)),
            ("topology_policy", policy["policy"]),
            ("topology_allow_smt_siblings", policy["allow_smt_siblings"]),
            ("topology_require_single_numa_node", policy["require_single_numa_node"]),
            ("topology_root", root),
            ("topology_smt_shared", "; ".join(p["detail"] for p in shared) or "none"),
            ("topology_hypervisor", snap["hypervisor"])]


def main(argv=None):
    p = argparse.ArgumentParser(description="CPU topology check of the campaign core map (F-21).")
    sub = p.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check-layout")
    c.add_argument("--manifest", required=True)
    c.add_argument("--attacker-k", type=int, required=True)
    c.add_argument("--root", default="/")
    c.add_argument("--snapshot-out", required=True)
    c.add_argument("--profile", default="campaign",
                   help="the campaign profile of the run (D-A1): its k and its "
                        "virtualized_host_policy apply")
    c.add_argument("--allow-virtualized-host", action="store_true",
                   help="D-A5: run on a host whose CPU reports a hypervisor (or no flag); "
                        "recorded, and the run is never campaign data")
    args = p.parse_args(argv)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import seed_arms
    try:
        campaign = seed_arms.load_campaign_manifest_file(args.manifest)
    except seed_arms.ArmConfigError as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        return 1
    try:
        seed_arms.campaign_worker_layout(campaign, "vdf", args.attacker_k)
    except seed_arms.ArmConfigError as exc:
        print(f"FATAL: --attacker-k: {exc}", file=sys.stderr)
        return 2
    try:
        profile = seed_arms.campaign_profile(campaign, args.profile)
    except seed_arms.ArmConfigError as exc:
        print(f"FATAL: --profile: {exc}", file=sys.stderr)
        return 2
    if args.attacker_k not in profile["attacker_k_allowed"]:
        print(f"FATAL: --attacker-k: profiles.{args.profile}.attacker_k_allowed: "
              f"k={args.attacker_k} is not one of {profile['attacker_k_allowed']}",
              file=sys.stderr)
        return 2
    policy = campaign["cpu_topology_policy"]
    allowed = comparison_overlaps(campaign)
    try:
        snap = read_topology(args.root)
        roles = comparison_roles(campaign, args.attacker_k)
        problems = check_layout(snap, roles, policy, allowed)
    except TopologyError as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        return 1
    if problems:
        for prob in problems:
            print(f"FATAL: {prob['code']}: {prob['detail']}", file=sys.stderr)
        print(f"FATAL: the CPU topology under {args.root} does not satisfy "
              f"cpu_topology_policy {policy}", file=sys.stderr)
        return 1
    # D-A5: a VM guest cannot show whether its vCPUs share host cores. An unknown flag counts
    # as virtualized (it cannot be shown to be bare metal).
    virtualized = snap["hypervisor"] is not False
    if virtualized and profile["virtualized_host_policy"] == "refuse" \
            and not args.allow_virtualized_host:
        print(f"FATAL: VIRTUALIZED_HOST: the CPU under {args.root} reports hypervisor="
              f"{snap['hypervisor']} and profiles.{args.profile}.virtualized_host_policy is "
              f"refuse; set ALLOW_VIRTUALIZED_HOST=1 to run anyway (recorded; the run is "
              f"never campaign data)", file=sys.stderr)
        return 1
    try:
        with open(args.snapshot_out, "w") as fh:
            json.dump(snap, fh, indent=1, sort_keys=True)
            fh.write("\n")
    except OSError as exc:
        print(f"FATAL: cannot write {args.snapshot_out}: {exc}", file=sys.stderr)
        return 1
    for key, value in manifest_lines(snap, policy, args.root, smt_shared(snap, roles, allowed)):
        print(f"{key}={value}")
    print(f"virtualized_host_policy={profile['virtualized_host_policy']}")
    print(f"virtualized_host_opt_in={virtualized and args.allow_virtualized_host}")
    # P-B11: a calibration binds only runs on the same kernel and CPU microcode
    kernel, microcode = host_identity(args.root)
    print(f"kernel_release={kernel}")
    print(f"cpu_microcode={microcode}")
    # C3: the resolved map, for the driver (its monitor, driver and calibration-check cpus),
    # and OD-7's report-only rule: the server should not be on CPU 0
    for key, value in seed_arms.campaign_cpu_map_items(campaign, args.attacker_k):
        print(f"{key}={value}")
    print(f"server_on_cpu0={0 in roles['server']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
