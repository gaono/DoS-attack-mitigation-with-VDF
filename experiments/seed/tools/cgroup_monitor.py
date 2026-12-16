#!/usr/bin/env python3
"""Host-side cgroup v2 sampler for SEED comparison runs (owner decision D-3).

    taskset -c 1 python3 experiments/seed/tools/cgroup_monitor.py \\
        --output <run>/docker-stats.csv --interval 1 --core 1 \\
        --container vdf-server-container --container attacker-container ...

Reads each container's cgroup files from the host, never from inside the container:
no ``docker exec`` (which would run, and be billed, in the measured container) and no
``docker stats``, and no sudo (the files are world-readable). Each container's cgroup
scope is resolved once at start, from ``docker inspect --format {{.Id}}`` or from a
given ``NAME=ID``: ``<root>/system.slice/docker-<id>.scope`` (systemd driver) or
``<root>/docker/<id>`` (cgroupfs driver). ``--cgroup NAME=PATH`` names a target by its
cgroup path under ``--cgroup-root`` instead (the Apptainer backend's node scopes; no
``docker inspect``); its meta entry has no id and ``"source": "path"``.

Per tick, one row per container:

    sample_index,monotonic_ns,timestamp_utc,container,cpu_usage_usec,cpu_user_usec,
    cpu_system_usec,nr_throttled,memory_current_bytes,memory_peak_bytes,anon_bytes,
    file_bytes,pids

CPU values are the cumulative counters of ``cpu.stat`` (microseconds; rates are
differences between rows), memory values are bytes. ``sample_index`` counts ticks from
1; every container of a tick shares it.

With ``--cpu-stat-output PATH`` (docs/plan_multihost.md C3), every tick also writes one
row per CPU from the per-CPU lines of ``<proc-root>/stat`` (cumulative jiffies; interference
accounting: busy, irq, softirq and steal time on every core, the unassigned siblings
included):

    sample_index,monotonic_ns,timestamp_utc,cpu,user,nice,system,idle,iowait,irq,softirq,
    steal,guest,guest_nice

``--pids-source cgroup.threads`` (the Apptainer backend's slurm-step mode: Slurm's step cgroups
have no pids controller) fills the pids column with the number of lines of the cgroup's
``cgroup.threads`` (the threads of that cgroup itself; equal to pids.current for a leaf) instead of
``pids.current`` (the default); the meta records the source.

A read error ends the sampler with exit status 3 and a message on stderr: a value is
never replaced by 0 and a tick is written only when every read of it succeeded. SIGTERM
or SIGINT ends it with exit status 0 after the current tick. ``<output>.meta.json``
records the containers, their cgroup paths and the cpuset each one runs on
(``cpuset.cpus.effective`` of its scope at start, null where the file is absent: this
observes the routers and the IX too), the interval, the CPU affinity, the per-CPU output,
the start and stop times, the number of ticks and the stop reason.
"""

import argparse
import contextlib
import csv
import json
import os
import signal
import subprocess
import sys
import time

COLUMNS = ["sample_index", "monotonic_ns", "timestamp_utc", "container", "cpu_usage_usec",
           "cpu_user_usec", "cpu_system_usec", "nr_throttled", "memory_current_bytes",
           "memory_peak_bytes", "anon_bytes", "file_bytes", "pids"]
CPU_STAT_FIELDS = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal",
                   "guest", "guest_nice"]
CPU_STAT_COLUMNS = ["sample_index", "monotonic_ns", "timestamp_utc", "cpu", *CPU_STAT_FIELDS]
EXIT_READ_ERROR = 3
EXIT_SETUP_ERROR = 2


class ReadError(Exception):
    pass


def utc_now():
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t % 1 * 1e6):06d}Z"


def resolve_id(name):
    try:
        r = subprocess.run(["docker", "inspect", "--format", "{{.Id}}", name],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(f"cgroup_monitor: cannot run docker inspect for {name}: {exc}")
    cid = r.stdout.strip()
    if r.returncode != 0 or not cid:
        raise SystemExit(f"cgroup_monitor: docker inspect found no container {name!r}: "
                         f"{r.stderr.strip()}")
    return cid


def scope_path(root, cid):
    for candidate in (os.path.join(root, "system.slice", f"docker-{cid}.scope"),
                      os.path.join(root, "docker", cid)):
        if os.path.isdir(candidate):
            return candidate
    return None


def _read_text(path):
    try:
        with open(path, "r", encoding="ascii") as fh:
            return fh.read()
    except OSError as exc:
        raise ReadError(f"{path}: {exc.strerror or exc}") from exc


def _read_int(path):
    text = _read_text(path).strip()
    try:
        return int(text)
    except ValueError as exc:
        raise ReadError(f"{path}: not an integer: {text!r}") from exc


def _read_keys(path, keys):
    values = {}
    for line in _read_text(path).splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] in keys:
            try:
                values[parts[0]] = int(parts[1])
            except ValueError as exc:
                raise ReadError(f"{path}: {parts[0]} is not an integer") from exc
    missing = [k for k in keys if k not in values]
    if missing:
        raise ReadError(f"{path}: missing {', '.join(missing)}")
    return values


PIDS_SOURCES = ("pids.current", "cgroup.threads")


def _count_lines(path):
    return len(_read_text(path).split())


def sample(cgroup, pids_source="pids.current"):
    cpu = _read_keys(os.path.join(cgroup, "cpu.stat"),
                     ("usage_usec", "user_usec", "system_usec", "nr_throttled"))
    mem = _read_keys(os.path.join(cgroup, "memory.stat"), ("anon", "file"))
    return [cpu["usage_usec"], cpu["user_usec"], cpu["system_usec"], cpu["nr_throttled"],
            _read_int(os.path.join(cgroup, "memory.current")),
            _read_int(os.path.join(cgroup, "memory.peak")),
            mem["anon"], mem["file"],
            _read_int(os.path.join(cgroup, "pids.current")) if pids_source == "pids.current"
            else _count_lines(os.path.join(cgroup, "cgroup.threads"))]


def sample_cpu_stat(path):
    """[(cpu, [user .. guest_nice]), ...] of the per-CPU lines of /proc/stat."""
    out = []
    for line in _read_text(path).splitlines():
        parts = line.split()
        if not parts or not parts[0].startswith("cpu") or parts[0] == "cpu":
            continue
        if not parts[0][3:].isdigit() or len(parts) < 1 + len(CPU_STAT_FIELDS):
            raise ReadError(f"{path}: malformed per-cpu line {line!r}")
        try:
            out.append((int(parts[0][3:]), [int(v) for v in parts[1:1 + len(CPU_STAT_FIELDS)]]))
        except ValueError as exc:
            raise ReadError(f"{path}: {parts[0]} has a field that is not an integer") from exc
    if not out:
        raise ReadError(f"{path}: no per-cpu lines")
    return out


def parse_args(argv):
    p = argparse.ArgumentParser(description="Host-side cgroup v2 sampler (no docker exec).")
    p.add_argument("--output", required=True)
    p.add_argument("--interval", type=float, default=1.0)
    p.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    p.add_argument("--cpu-stat-output", default=None,
                   help="also write the per-CPU lines of <proc-root>/stat each tick to this CSV")
    p.add_argument("--proc-root", default="/proc",
                   help="where /proc is (a fake tree in tests)")
    p.add_argument("--core", type=int, default=None,
                   help="pin this process to one CPU (D-3: core 1)")
    p.add_argument("--container", action="append", default=[],
                   help="NAME (resolved with docker inspect) or NAME=ID; repeatable")
    p.add_argument("--cgroup", action="append", default=[],
                   help="NAME=PATH: the cgroup PATH under --cgroup-root; repeatable")
    p.add_argument("--pids-source", choices=PIDS_SOURCES, default="pids.current",
                   help="the pids column: pids.current (default) or the cgroup.threads count")
    args = p.parse_args(argv)
    if not args.container and not args.cgroup:
        p.error("at least one --container is required")
    if not args.interval > 0:
        p.error("--interval must be > 0")
    return args


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    meta = {"schema": "seed-cgroup-monitor/1", "columns": COLUMNS, "interval_s": args.interval,
            "cgroup_root": args.cgroup_root, "containers": {}, "pid": os.getpid()}
    if args.pids_source != "pids.current":          # the default meta is unchanged
        meta["pids_source"] = args.pids_source
    if args.core is not None:
        try:
            os.sched_setaffinity(0, {args.core})
        except (OSError, ValueError) as exc:
            print(f"cgroup_monitor: cannot pin to core {args.core}: {exc}", file=sys.stderr)
            return EXIT_SETUP_ERROR
    meta["affinity"] = sorted(os.sched_getaffinity(0))
    targets = []
    for spec in args.container:
        name, sep, cid = spec.partition("=")
        if not name or (sep and not cid):
            print(f"cgroup_monitor: bad --container {spec!r}", file=sys.stderr)
            return EXIT_SETUP_ERROR
        try:
            cid = cid or resolve_id(name)
        except SystemExit as exc:
            print(exc, file=sys.stderr)
            return EXIT_SETUP_ERROR
        path = scope_path(args.cgroup_root, cid)
        if path is None:
            print(f"cgroup_monitor: no cgroup scope for {name} ({cid}) under "
                  f"{args.cgroup_root}", file=sys.stderr)
            return EXIT_SETUP_ERROR
        cpuset_file = os.path.join(path, "cpuset.cpus.effective")
        try:
            cpuset = _read_text(cpuset_file).strip() if os.path.exists(cpuset_file) else None
        except ReadError as exc:
            print(f"cgroup_monitor: {exc}", file=sys.stderr)
            return EXIT_SETUP_ERROR
        targets.append((name, path))
        meta["containers"][name] = {"id": cid, "cgroup": path, "cpuset_effective": cpuset}
    for spec in args.cgroup:
        name, sep, rel = spec.partition("=")
        if not name or not sep or not rel.startswith("/") or name in meta["containers"]:
            print(f"cgroup_monitor: bad --cgroup {spec!r}", file=sys.stderr)
            return EXIT_SETUP_ERROR
        path = os.path.join(args.cgroup_root, rel.lstrip("/"))
        if not os.path.isdir(path):
            print(f"cgroup_monitor: no cgroup {rel} under {args.cgroup_root}", file=sys.stderr)
            return EXIT_SETUP_ERROR
        cpuset_file = os.path.join(path, "cpuset.cpus.effective")
        try:
            cpuset = _read_text(cpuset_file).strip() if os.path.exists(cpuset_file) else None
        except ReadError as exc:
            print(f"cgroup_monitor: {exc}", file=sys.stderr)
            return EXIT_SETUP_ERROR
        targets.append((name, path))
        meta["containers"][name] = {"id": None, "cgroup": path, "cpuset_effective": cpuset,
                                    "source": "path"}
    stat_path = None
    meta["cpu_stat"] = None
    if args.cpu_stat_output is not None:
        stat_path = os.path.join(args.proc_root, "stat")
        meta["cpu_stat"] = {"output": args.cpu_stat_output, "columns": CPU_STAT_COLUMNS,
                            "proc_root": args.proc_root}

    stopping = []
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda signum, _frame: stopping.append(signal.Signals(signum).name))

    meta_path = args.output + ".meta.json"
    meta["start_utc"] = utc_now()
    ticks, reason, code = 0, None, 0
    with contextlib.ExitStack() as files:
        fh = files.enter_context(open(args.output, "w", newline="", buffering=1))
        writer = csv.writer(fh)
        writer.writerow(COLUMNS)
        cpu_fh = cpu_writer = None
        if stat_path is not None:
            cpu_fh = files.enter_context(open(args.cpu_stat_output, "w", newline="",
                                              buffering=1))
            cpu_writer = csv.writer(cpu_fh)
            cpu_writer.writerow(CPU_STAT_COLUMNS)
        next_tick = time.monotonic()
        while not stopping:
            mono = time.monotonic_ns()
            stamp = utc_now()
            try:
                values = [(name, sample(path, args.pids_source)) for name, path in targets]
                cpus = sample_cpu_stat(stat_path) if stat_path is not None else ()
            except ReadError as exc:
                reason, code = f"read_error: {exc}", EXIT_READ_ERROR
                print(f"cgroup_monitor: READ ERROR after {ticks} ticks: {exc}",
                      file=sys.stderr)
                break
            ticks += 1
            for name, row in values:
                writer.writerow([ticks, mono, stamp, name, *row])
            fh.flush()
            for cpu, fields in cpus:
                cpu_writer.writerow([ticks, mono, stamp, cpu, *fields])
            if cpu_fh is not None:
                cpu_fh.flush()
            next_tick += args.interval
            delay = next_tick - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            else:
                next_tick = time.monotonic()
    if reason is None:
        reason = stopping[0].lower() if stopping else "stopped"
    meta.update(stop_utc=utc_now(), samples=ticks, stop_reason=reason)
    with open(meta_path, "w") as fh:
        json.dump(meta, fh, indent=1, sort_keys=True)
    return code


if __name__ == "__main__":
    sys.exit(main())
