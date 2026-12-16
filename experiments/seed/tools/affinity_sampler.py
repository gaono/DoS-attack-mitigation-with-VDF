#!/usr/bin/env python3
"""One affinity snapshot of the SEED nodes of an Apptainer run (pinning_method affinity,
the internal design notes step 5).

    taskset -c <harness cpu> python3 experiments/seed/tools/affinity_sampler.py \\
        --label start --output <run>/affinity-start.json \\
        --node as150h-vdf-server-10.150.0.100=/user.slice/.../seed-<run>-hnode_150_vdf-server.scope ...

For every node (NAME=CGROUP, the node scope's cgroup path under --cgroup-root), every thread
of ``cgroup.threads`` with its process (Tgid), name and ``Cpus_allowed_list`` from
``<proc-root>/<tid>/status``, read from the host: nothing enters a node. A thread that ends
between the listing and the read is counted under ``vanished``, never invented. A node whose
``cgroup.threads`` cannot be read has ``error`` set and no threads. Standard library only;
imports nothing from experiments/seed.

Exit status: 0 written, 2 usage error.
"""

import argparse
import json
import os
import sys
import time

SCHEMA = "seed-affinity-snapshot/1"


def utc_now():
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t % 1 * 1e6):06d}Z"


def _status(proc_root, tid):
    """{"tgid", "name", "cpus_allowed_list"} of /proc/<tid>/status, or None once it is gone."""
    try:
        with open(os.path.join(proc_root, str(tid), "status")) as fh:
            text = fh.read()
    except OSError:
        return None
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key] = value.strip()
    if "Cpus_allowed_list" not in fields or "Tgid" not in fields:
        return None
    return {"tgid": int(fields["Tgid"]), "name": fields.get("Name"),
            "cpus_allowed_list": fields["Cpus_allowed_list"]}


def snapshot_node(cgroup_root, proc_root, cgroup):
    entry = {"cgroup": cgroup, "threads": [], "vanished": 0, "error": None}
    path = os.path.join(cgroup_root, cgroup.lstrip("/"), "cgroup.threads")
    try:
        with open(path) as fh:
            tids = [int(line) for line in fh.read().split()]
    except (OSError, ValueError) as exc:
        entry["error"] = f"{path}: {getattr(exc, 'strerror', None) or exc}"
        return entry
    for tid in sorted(tids):
        status = _status(proc_root, tid)
        if status is None:
            entry["vanished"] += 1
        else:
            entry["threads"].append({"tid": tid, **status})
    return entry


def main(argv=None):
    p = argparse.ArgumentParser(description="Affinity snapshot of every thread of every node.")
    p.add_argument("--label", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    p.add_argument("--proc-root", default="/proc")
    p.add_argument("--node", action="append", default=[], help="NAME=CGROUP; repeatable")
    args = p.parse_args(argv)
    nodes = {}
    for spec in args.node:
        name, sep, cgroup = spec.partition("=")
        if not name or not sep or not cgroup.startswith("/") or name in nodes:
            p.error(f"bad --node {spec!r}")
        nodes[name] = cgroup
    if not nodes:
        p.error("at least one --node is required")
    doc = {"schema": SCHEMA, "label": args.label, "start_utc": utc_now(),
           "affinity": sorted(os.sched_getaffinity(0)), "nodes": {}}
    for name, cgroup in sorted(nodes.items()):
        doc["nodes"][name] = snapshot_node(args.cgroup_root, args.proc_root, cgroup)
    doc["end_utc"] = utc_now()
    tmp = args.output + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
