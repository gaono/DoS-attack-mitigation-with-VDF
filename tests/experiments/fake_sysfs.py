"""A fake sysfs / cgroup / cpuinfo tree for experiments/seed/lib/cpu_topology.py (tests only, F-21).

``cores`` is [(package, core_id, [cpu, ...])]; the cpus of one entry are SMT siblings."""

import pathlib


def cpulist(cpus):
    """Kernel cpulist spelling: [0, 1, 2, 4] -> "0-2,4"."""
    cpus, out, i = sorted(set(cpus)), [], 0
    while i < len(cpus):
        j = i
        while j + 1 < len(cpus) and cpus[j + 1] == cpus[j] + 1:
            j += 1
        out.append(str(cpus[i]) if i == j else f"{cpus[i]}-{cpus[j]}")
        i = j + 1
    return ",".join(out)


def one_thread_per_core(n, package=0):
    return [(package, c, [c]) for c in range(n)]


def smt_interleaved(cores, package=0):
    """cpu c and c+cores share a core (a common Intel enumeration)."""
    return [(package, c, [c, c + cores]) for c in range(cores)]


def smt_adjacent(cores, package=0):
    """cpu 2c and 2c+1 share a core."""
    return [(package, c, [2 * c, 2 * c + 1]) for c in range(cores)]


KERNEL_RELEASE = "6.8.0-fake-seed"      # P-B11: the fake host's kernel and CPU microcode
CPU_MICROCODE = "0xfa4e"


def build_sysfs(root, cores, *, online=None, numa="single", cgroup="v2", cpuset=None,
                raw=None, drop=(), extra_cpu_dirs=(), hypervisor=False,
                kernel=KERNEL_RELEASE, microcode=CPU_MICROCODE):
    """raw: {path relative to sys/devices/system/cpu: text} overrides; drop: such paths or
    directory prefixes to leave out; numa: "single", None (no node dir) or {node: [cpus]};
    cgroup: "v2", "v1" or None; cpuset: a cpulist string (default: every cpu); hypervisor:
    True/False writes proc/cpuinfo flags, None writes no proc/cpuinfo; kernel: the text of
    proc/sys/kernel/osrelease (None: no file); microcode: each cpu's proc/cpuinfo microcode
    line (None: no such line)."""
    root = pathlib.Path(root)
    cpu_dir = root / "sys" / "devices" / "system" / "cpu"
    all_cpus = sorted(c for _p, _c, sibs in cores for c in sibs)
    files = {"online": cpulist(all_cpus) if online is None else online}
    for package, core_id, sibs in cores:
        for cpu in sibs:
            topo = f"cpu{cpu}/topology"
            files[f"{topo}/physical_package_id"] = str(package)
            files[f"{topo}/core_id"] = str(core_id)
            files[f"{topo}/thread_siblings_list"] = cpulist(sibs)
    files.update(raw or {})
    files = {rel: text for rel, text in files.items()
             if not any(rel == d or rel.startswith(d.rstrip("/") + "/") for d in drop)}
    cpu_dir.mkdir(parents=True, exist_ok=True)
    for cpu in extra_cpu_dirs:
        (cpu_dir / f"cpu{cpu}").mkdir(exist_ok=True)
    for rel, text in files.items():
        path = cpu_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n")
    if numa is not None:
        nodes = {0: all_cpus} if numa == "single" else numa
        for node, cpus in nodes.items():
            d = root / "sys" / "devices" / "system" / "node" / f"node{node}"
            d.mkdir(parents=True, exist_ok=True)
            (d / "cpulist").write_text(cpulist(cpus) + "\n")
    effective = cpulist(all_cpus) if cpuset is None else cpuset
    path = {"v2": root / "sys/fs/cgroup/cpuset.cpus.effective",
            "v1": root / "sys/fs/cgroup/cpuset/cpuset.effective_cpus"}.get(cgroup)
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(effective + "\n")
    if hypervisor is not None:
        (root / "proc").mkdir(parents=True, exist_ok=True)
        flags = "fpu sse2 ht" + (" hypervisor" if hypervisor else "")
        code = "" if microcode is None else f"microcode\t: {microcode}\n"
        (root / "proc" / "cpuinfo").write_text(
            "".join(f"processor\t: {c}\n{code}flags\t\t: {flags}\n\n" for c in all_cpus))
    if kernel is not None:
        (root / "proc" / "sys" / "kernel").mkdir(parents=True, exist_ok=True)
        (root / "proc" / "sys" / "kernel" / "osrelease").write_text(kernel + "\n")
    return root
