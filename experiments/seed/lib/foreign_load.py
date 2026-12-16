#!/usr/bin/env python3
"""V-4, the two-tier foreign-load rule (owner mandate of 2026-10-30, §9.3 and §12; apptainer
plan §10). One implementation for the validator (validate_seed_run.check_foreign_load) and the
campaign runner's live watcher (campaign_runner), so that the runner aborts a run only when
the validator would VOID it.

The measured hosts are the server, every legit host and every attacker host of the run's
cpu_map (infra, monitor and driver are not measured). A host's node set S is its cpus at the
run's k. Over F-20's load window (the first connection start to the last connection end plus
the memory policy's window_end_grace_s), cut to the cgroup monitor's ticks inside it, the
foreign time of S is

    F(S) = sum over c in S of (busy_c - irq_c - softirq_c - steal_c) - own(S)

busy_c from /proc/stat (cpu-stats.csv, jiffies), own(S) the cgroup cpu usage (docker-stats.csv,
µs) of the node whose cpus are exactly S (TOPO-04's foreign-process time, summed over the set).
On a host with several cpus F(S) is the set's total, so it bounds the foreign time of every one
of its cpus from above (AQ-20: own time is not separable per cpu). The share is
F(S) / W, W the run's planned load window: the legit clients' scheduled span
(``legit_duration_s`` of run_manifest.txt), which covers the attack's warm-up and D.

    share > flag_above (0.01)  FLAGGED  FOREIGN_LOAD_FLAGGED
    share > void_above (0.05)  VOID     FOREIGN_LOAD

The SMT siblings (owner, 2026-11-04, R1-2; slurm-step runs only, the L40's SMT policy). Each
measured host's sibling set, the SMT siblings of its cpus that are no cpu of the map, runs no node
of the run: its foreign time is its busy time as V-4 counts it, user + nice + system jiffies
(irq, softirq and steal are not counted; own = 0). It is a set of its own,
``<host>~siblings`` (sibling_set_name), with the same share over W and the same two tiers, and the
same abort limit; the host sets' own numbers are unchanged.

The thresholds are campaign manifest policy (``foreign_load_policy``, pinned in v11); a manifest
without the section does not apply the rule (v10, unchanged).

The runner's abort (mandate §9.4 D): the watcher evaluates the same quantity on the prefix of the
monitor's files that exists while the run is live (the first tick at or after the first
connection start to the latest complete tick, and never past the validator's own window end: the
latest observed connection end plus the grace). The true foreign time of the rest of the window is
never negative, so the final sum can fall below the prefix only through measurement: the counters'
jiffy truncation at the cut points (busy is the sum of three counters, user, nice and system, each
truncated: three jiffies per cpu) and the tick sampling of
/proc/stat against the exact cgroup usage over the rest of the window, which undercounts busy
time slightly (pilot 3 on this host, 2026-10-30: -0.2 % to -0.34 % of each cpu's time once the
nodes were busy). The abort therefore needs the prefix above

    void_above × W + 3 |S| / USER_HZ + SAMPLING_BIAS_BOUND × |S| × remaining_s

remaining_s bounding the rest of the validator's window from the evaluated end (the rest of the
planned window, the longest solve timeout and the memory policy's grace, up to min(starts) + W +
tail); SAMPLING_BIAS_BOUND = 0.01 is about three times the drift observed. V-4 itself is
unchanged. The margin makes the abort's effective limit higher than void_above × W: at the end of
the planned window, at L0 (W = 140 s, tail 181 s, USER_HZ 100), 7 s + 0.03 |S| + 0.01 |S| ×
remaining_s. A run whose prefix stays between void_above × W and that limit is not aborted and
completes VOID FOREIGN_LOAD; the runner retries it like an aborted one (owner, 2026-11-04,
RUN-2).
"""

import csv
import datetime
import math

SCHEMA = "seed-foreign-load/1"
CPU_STAT_FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal",
                   "guest", "guest_nice")
CPU_STAT_TOTAL = CPU_STAT_FIELDS[:8]
POLICY_KEYS = ("flag_above", "void_above")
FLAG_CODE = "FOREIGN_LOAD_FLAGGED"
VOID_CODE = "FOREIGN_LOAD"
UNMEASURED_CODE = "FOREIGN_LOAD_UNMEASURED"
SAMPLING_BIAS_BOUND = 0.01      # undercount of busy per cpu-second the abort tolerates
MEASURED_ROLES = ("server", "legit", "attacker")
TRUNCATION_JIFFIES_PER_CPU = 3  # user, nice, system: each counter truncated at a cut point
SIBLING_SUFFIX = "~siblings"


def sibling_set_name(host):
    """The V-4 set of ``host``'s SMT siblings (R1-2)."""
    return host + SIBLING_SUFFIX


def sibling_sets(host_cpus, topology, map_cpus):
    """{sibling_set_name(host): sorted cpus} for every host of ``host_cpus`` ({host: cpus}):
    the SMT siblings of its cpus (``topology``: {cpu: [siblings, itself included]}) that are no
    cpu of ``map_cpus``. A host without such a sibling has no set. Raises ForeignLoadError when
    a cpu of a host has no topology row (the siblings cannot be named)."""
    out, taken = {}, set(map_cpus)
    for host, cpus in sorted(host_cpus.items()):
        sib = set()
        for c in cpus:
            if c not in topology:
                raise ForeignLoadError(f"the topology has no siblings of cpu {c} ({host})")
            sib.update(int(x) for x in topology[c])
        sib -= taken
        if sib:
            out[sibling_set_name(host)] = sorted(sib)
    return out


class ForeignLoadError(Exception):
    pass


def policy_problems(policy):
    """Why ``policy`` (the manifest's foreign_load_policy) is not a two-tier rule: both
    thresholds numbers with 0 < flag_above < void_above <= 1."""
    if not isinstance(policy, dict):
        return [f"foreign_load_policy is not an object: {policy!r}"]
    values = {k: policy.get(k) for k in POLICY_KEYS}
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
               for v in values.values()):
        return [f"foreign_load_policy needs numbers {POLICY_KEYS}, got {values}"]
    if not 0 < values["flag_above"] < values["void_above"] <= 1:
        return [f"foreign_load_policy needs 0 < flag_above < void_above <= 1, got {values}"]
    return []


def classify(share, policy):
    """'void', 'flag' or 'ok' for a share (strictly above each threshold)."""
    if share > policy["void_above"]:
        return "void"
    if share > policy["flag_above"]:
        return "flag"
    return "ok"


def abort_margin_s(ncpus, user_hz, remaining_s):
    """How far the rest of the window can lower a prefix sum by measurement alone (module
    docstring): the cut points' truncation and the sampling drift over ``remaining_s``."""
    return (float(TRUNCATION_JIFFIES_PER_CPU) * ncpus / user_hz
            + SAMPLING_BIAS_BOUND * ncpus * max(0.0, remaining_s))


def abort_limit_s(policy, planned_s, ncpus, user_hz, remaining_s):
    """Foreign seconds of a node set above which a live run can no longer pass V-4."""
    return policy["void_above"] * planned_s + abort_margin_s(ncpus, user_hz, remaining_s)


def utc_epoch(text):
    """'2026-10-30T08:00:48.107352Z' -> POSIX seconds (UTC)."""
    stamp = datetime.datetime.strptime(text.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S.%f%z")
    return stamp.timestamp()


def read_cpu_ticks(path, *, live=False):
    """{sample_index: (epoch, {cpu: {field: jiffies}})} of the monitor's cpu-stats.csv; a row
    that does not parse raises. With ``live`` the file may still be growing (the monitor
    flushes once per sample): an unfinished last line is ignored and the newest tick is
    dropped, so only complete samples are used."""
    with open(path, newline="") as fh:
        text = fh.read()
    if live and not text.endswith("\n"):
        text = text[:text.rfind("\n") + 1]
    ticks = {}
    for line, r in enumerate(csv.DictReader(text.splitlines()), 2):
        try:
            index, cpu = int(r["sample_index"]), int(r["cpu"])
            stamp = utc_epoch(r["timestamp_utc"])
            fields = {f: int(r[f]) for f in CPU_STAT_FIELDS}
        except (KeyError, TypeError, ValueError) as exc:
            raise ForeignLoadError(f"{path} line {line}: {type(exc).__name__}: {exc}") from None
        when, cpus = ticks.setdefault(index, (stamp, {}))
        if when != stamp or cpu in cpus:
            raise ForeignLoadError(f"{path} line {line}: sample {index} has another timestamp "
                                   f"or cpu {cpu} twice")
        cpus[cpu] = fields
    if live and ticks:
        del ticks[max(ticks)]
    return ticks


def read_usage(path, indexes=None):
    """{(container, sample_index): cpu_usage_usec} of docker-stats.csv at ``indexes`` (None:
    every sample); a row that does not parse is left out."""
    usage = {}
    with open(path, newline="") as fh:
        for r in csv.DictReader(fh):
            try:
                index = int(r["sample_index"])
                if indexes is None or index in indexes:
                    usage[(r["container"], index)] = int(r["cpu_usage_usec"])
            except (KeyError, TypeError, ValueError):
                continue
    return usage


def read_stream_times(path):
    """The Timestamp column of a server stream CSV (connections_start.csv); NaN for a row
    that does not parse."""
    out = []
    with open(path, newline="") as fh:
        for r in csv.DictReader(fh):
            try:
                out.append(float(r["Timestamp"]))
            except (KeyError, TypeError, ValueError):
                out.append(float("nan"))
    return out


def set_foreign_s(first, last, cpus, own_usec, user_hz):
    """(foreign seconds of the node set ``cpus`` between two ticks, None) or (None, reason).
    ``first`` and ``last`` are {cpu: {field: jiffies}}; ``own_usec`` the node's cgroup usage over
    the same ticks."""
    busy = 0
    for cpu in sorted(cpus):
        a, b = first.get(cpu), last.get(cpu)
        if a is None or b is None:
            return None, f"cpu-stats.csv has no row of cpu {cpu} at a cut tick"
        d = {f: b[f] - a[f] for f in CPU_STAT_FIELDS}
        if any(x < 0 for x in d.values()):
            return None, f"a /proc/stat counter of cpu {cpu} decreased"
        wall = sum(d[f] for f in CPU_STAT_TOTAL)
        busy += wall - d["idle"] - d["iowait"] - d["irq"] - d["softirq"] - d["steal"]
    if own_usec is None:
        return None, "no cgroup usage of the node at both cut ticks"
    return busy / user_hz - own_usec / 1e6, None


def evaluate(policy, *, ticks, usage, window_start, window_end, sets, planned_s, user_hz,
             remaining_s=None, idle_sets=None):
    """V-4 over the ticks inside [window_start, window_end] (window_end None: the latest tick,
    the live watcher, which passes ``remaining_s``, the bound on the rest of the window, for
    each host's abort limit). ``sets``: {host: (cpus, [containers])}, the containers whose cpus
    are exactly the host's; ``usage`` as read_usage. ``idle_sets``: {name: cpus} of sets that run
    no node (the SMT siblings, R1-2): own = 0, the same tiers. Returns a report with every set's
    foreign seconds, share and tier, and the run's verdict 'ok', 'flag', 'void' or
    'unmeasured'."""
    report = {"schema": SCHEMA, "policy": {k: policy[k] for k in POLICY_KEYS},
              "planned_load_window_s": planned_s, "window": {"start": window_start,
                                                             "end": window_end},
              "hosts": {}, "verdict": "unmeasured"}
    if not isinstance(planned_s, (int, float)) or not planned_s > 0:
        report["reason"] = f"no planned load window (legit_duration_s={planned_s!r})"
        return report
    inside = sorted(i for i, (t, _c) in ticks.items()
                    if t >= window_start and (window_end is None or t <= window_end))
    if len(inside) < 2:
        report["reason"] = f"{len(inside)} monitor tick(s) inside the load window; two are needed"
        return report
    first, last = inside[0], inside[-1]
    report["ticks"] = {"first": first, "last": last, "count": len(inside),
                       "first_epoch": ticks[first][0], "last_epoch": ticks[last][0]}
    tiers = []
    for host, (cpus, containers) in sorted(sets.items()):
        entry = report["hosts"][host] = {"cpus": sorted(cpus), "containers": sorted(containers)}
        if len(containers) != 1:
            entry.update(status="unmeasured", reason=f"{len(containers)} node(s) on exactly "
                                                     f"these cpus; one is needed")
            tiers.append("unmeasured")
            continue
        name = containers[0]
        own = (None if (name, first) not in usage or (name, last) not in usage
               else usage[(name, last)] - usage[(name, first)])
        foreign, reason = set_foreign_s(ticks[first][1], ticks[last][1], cpus, own, user_hz)
        if foreign is None:
            entry.update(status="unmeasured", reason=reason)
            tiers.append("unmeasured")
            continue
        share = foreign / planned_s
        tier = classify(share, policy)
        entry.update(status="measured", foreign_s=foreign, own_s=own / 1e6, share=share,
                     tier=tier)
        if remaining_s is not None:
            entry["abort_limit_s"] = abort_limit_s(policy, planned_s, len(cpus), user_hz,
                                                   remaining_s)
        tiers.append(tier)
    for name, cpus in sorted((idle_sets or {}).items()):
        entry = report["hosts"][name] = {"cpus": sorted(cpus), "containers": [],
                                         "kind": "siblings"}
        foreign, reason = set_foreign_s(ticks[first][1], ticks[last][1], cpus, 0, user_hz)
        if foreign is None:
            entry.update(status="unmeasured", reason=reason)
            tiers.append("unmeasured")
            continue
        share = foreign / planned_s
        tier = classify(share, policy)
        entry.update(status="measured", foreign_s=foreign, own_s=0.0, share=share, tier=tier)
        if remaining_s is not None:
            entry["abort_limit_s"] = abort_limit_s(policy, planned_s, len(cpus), user_hz,
                                                   remaining_s)
        tiers.append(tier)
    for verdict in ("unmeasured", "void", "flag"):
        if verdict in tiers:
            report["verdict"] = verdict
            break
    else:
        report["verdict"] = "ok"
    return report


def abort_hosts(report):
    """Hosts whose live foreign seconds exceed their abort limit (the run cannot pass V-4)."""
    return sorted(h for h, e in report.get("hosts", {}).items()
                  if e.get("status") == "measured" and "abort_limit_s" in e
                  and e["foreign_s"] > e["abort_limit_s"])
