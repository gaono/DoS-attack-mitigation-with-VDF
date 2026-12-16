#!/usr/bin/env python3
"""The campaign runner of the Apptainer backend (owner mandate of 2026-10-30, §6, §7, §9.4 and
§12; apptainer plan §11). It runs the seeded campaign order of the campaign manifest, one entry
at a time, through run_comparison_apptainer.sh, and never starts a run that the rules below
do not allow. run_campaign_apptainer.sh is its hand-run entry point.

Order (§12). The manifest's ``campaign_order`` holds every cell of the campaign profile (every
level × arm × k × replicate, defense on; the defense-off cells at their level: VDF at every k,
each PoW arm at ``pow_attacker_k``) shuffled by ORDER_GENERATOR from its recorded seed: a
Fisher-Yates shuffle of the canonical cell list whose index i swaps with
int(sha256("<generator>:<seed>:<i>")) mod (i + 1). Its sha256 is over the canonical
serialization of the entries (canonical_order_bytes). ``check`` regenerates the order from the
seed and refuses any difference.

Windows (§6), per host (OPEN-1, owner decision A of 2026-11-05). WINDOW_POLICIES is the one
table of which hosts apply MANDATE §6; the runner, the ``gate`` command and in_node.py read it
(window_policy_for, by the host's short name). On a host whose policy applies §6 (workstation-h100,
and every host the table does not name) a measurement runs only inside Asia/Jerusalem windows
(Friday 14:00 to Sunday 07:00, and every night 22:00 to 07:00) and never overlaps 06:30-07:15
UTC. On cluster-l40 the owner's decision Q12 (decision log, 2026-11-04) lifts §6: measurements may
run at any hour; the Q12 guard (no other Slurm job on the node, no busy foreign process) stays
and is the pre-run gate's and the operator's. A run starts only when its planned duration
(setup, the planned load, the longest solve timeout, teardown and validation, and a margin:
planned_run_s) ends before the window does (always, when no window applies).

Pre-run gate (§9.4 B, F). Before every start, every measured cpu of the entry's cpu map (the
server, legit and attacker cpus) must have had a foreign share strictly below 1 % for five
minutes on end: 300 contiguous one-second /proc/stat samples, each of their five 60-s
sub-windows below 1 % on every measured cpu (foreign = busy - irq - softirq - steal; no run of
this campaign is up, so nothing on those cpus is its own). Waiting is never an attempt: a wait
that ends with the window, or a gate passed too late for the run to fit, is a gate wait
(gate-waits.jsonl), not a run and not VOID.

Host-clock guard (owner, 2026-11-12, option F of the slow-clock brief; host_clock_guard.py).
After the gate has passed and before the driver starts, the runner probes the host clock on the
first cpu of every measured host with the calibration check's own probe. Every probe stable: the
run starts, and the round is the run's start record (the attempt's host-clock-start.json, kept
by the driver in the run directory, and host_clock in the attempt's start line). Otherwise the
run does not start: the runner probes every HOST_CLOCK_RECHECK_S until CONSECUTIVE_STABLE rounds
in a row are stable, then passes the whole gate again and probes once more (the probe's load is
on measured cpus, so it never overlaps a gate's samples). The wait is a clock wait
(clock-waits.jsonl), never an attempt; only the Slurm job's remaining time or a stop ends it.
When the driver has exited and the attempt's end line is written the runner probes again (the
attempt's host-clock-end.json): evidence only. Every round is a line of host-clock.jsonl.

Live watcher (§9.4 C, D). While a run is up the runner, on the driver's harness cpus (socket
1; slurm-step on the L40: cpu 0, owner Q13, with the driver started on the allocation, APP-1),
reads every measured cpu's (and, slurm-step, their SMT siblings', R1-2) /proc/stat each second (watch-samples.csv) and records every
thread outside the run's node scopes that consumed time on a measured cpu, with its pid, user
and command (foreign-processes.jsonl). It never reads the run's results. Its abort uses V-4
itself (foreign_load.py) on the cgroup monitor's live files: once a node set's foreign seconds
exceed void_above x the planned load window plus the sampling margin, the run can no longer
pass V-4 and the runner asks the driver to stop (the attempt's ``abort`` file). The driver
then stops waiting for the clients, stops the server, tears every node down, keeps every file,
records campaign_abort=FOREIGN_LOAD and validates the run, which is VOID FOREIGN_LOAD. A
running run is never paused.

Time limits (owner decision 1, 2026-11-03, cluster-l40; it narrows D-FIX below). Inside a Slurm job
(SLURM_JOB_ID set) a run starts only when the job's remaining time (squeue %L) covers the gate,
the planned run and 30 minutes (TIME_MARGIN_S). SIGUSR1 (sbatch --signal=B:USR1@<lead>) stops new
starts and writes cut-signal.json into the running attempt's directory. On a restart, an
INTERRUPTED attempt cut by the time limit (that marker, or sacct State TIMEOUT for the job that
ran it) whose run did not finish validation is re-queued once: the cut attempt stays recorded as
INTERRUPTED, its run state directory is removed (it would refuse the driver's next start), and
the rerun is a new attempt with rerun_of = the cut attempt (requeues.jsonl). A second cut of the
same entry stops the campaign (FATAL). A run VOIDed by validation is never re-queued, and an
INTERRUPTED attempt without that evidence stays as D-FIX has it.

Retries (§7, §9.4 E). Only a FOREIGN_LOAD run is retried (an abort the driver acted on, or,
owner RUN-2 of 2026-11-04, a run that completed VOID with V-4's FOREIGN_LOAD as its only reason,
FOREIGN_LOAD_FLAGGED aside, and no VOID reason of the driver's own, wherever above void_above
its load lies: foreign_load_band_void): the slot goes to the end of the
queue (later in the seeded order) and starts again only after the gate passes, at most
MAX_RETRIES times after the original attempt. Every started attempt is appended to
attempts.jsonl and never rewritten; the VOID table lists every VOID attempt. A run that is
VOID for any other reason is not retried here (D-FIX: a rerun follows only an identified, fixed
environmental cause, on the owner's decision; owner decision 1 of 2026-11-03 names one: a cut by
the Slurm time limit, re-queued once, see "Time limits" above).

§12 rule (3) (owner mandate §12): per T level, a VOID reason code that occurs in three or more
runs of one group (an arm, over the level's k; or a k, over the arms) and in no run of the
other groups is flagged in status.json. It is never a reason to discard or rerun a run.

Pilot and smoke runs (the qualification pilot, configuration 1): ``run --profile pilot|smoke
--entries ID,... --order-seed S`` runs those cells of that profile, in the order the seed gives
them, under the same windows, gate, watcher, abort and records; only the campaign profile uses
the manifest's campaign_order.

Non-attempts (§9.4 F, R1-6, R1R-5): a driver that started no node, or an attempt cut before its
driver started any node (found on the restart: no ``started`` file), is NOT_STARTED, a gate
wait, out of the VOID table and rule (3).

Subcommands:
  order  --campaign-manifest M --seed S [--out F]    the order document (stdout or F)
  check  --campaign-manifest M --max-wait-sec N      the order, its entries and MAX_WAIT_SEC
  windows [--at UTC] [--hours H] [--host H]          the allowed windows from now (or --at)
                                                     under this host's (or H's) window policy
  estimate --campaign-manifest M                     the campaign's duration in nights
  gate   --cpus LIST --out-dir D [--fit-seconds N]   the pre-run gate on its own, for every
         [--deadline-utc T]                          pre-campaign measurement (C11, the spread
                                                     check, calibration checks): exit 0 once
                                                     passed with N more seconds fitting the
                                                     window (this host's window policy), 3
                                                     when the window or the deadline ends
                                                     first; gate.json holds gate_until's result
  watch  --cpus LIST --out-dir D [--own-marker M]    one-second samples and foreign-thread
                                                     evidence until SIGTERM (beside a
                                                     measurement; threads whose cgroup holds M
                                                     are its own)
  run    --campaign-manifest M --state-dir D --calcheck-run REL --campaign-commit-file F
         --seed-python P --apptainer-images I [--max-wait-sec N] [--experiment E]
"""

import argparse
import collections
import csv
import datetime
import hashlib
import json
import math
import os
import pwd
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import foreign_load  # noqa: E402
import host_clock_guard  # noqa: E402

SCHEMA = "seed-campaign-runner/1"
ORDER_SCHEMA = "seed-campaign-order/1"
ORDER_GENERATOR = "sha256-fisher-yates/1"
ORDER_SERIALIZATION = ("json.dumps(entries, sort_keys=True, separators=(',', ':'), "
                       "ensure_ascii=True), UTF-8")
LOCAL_TZ = "Asia/Jerusalem"
UTC = datetime.timezone.utc
# §6: (weekday, minute of day) bounds of the weekend window; Monday = 0
WEEKEND_START = (4, 14 * 60)            # Friday 14:00
WEEKEND_END = (6, 7 * 60)               # Sunday 07:00
NIGHT_START, NIGHT_END = 22 * 60, 7 * 60
BLACKOUT_UTC = (6 * 60 + 30, 7 * 60 + 15)   # 06:30-07:15 UTC, every day
GATE_SECONDS = 300
GATE_SUBWINDOW_S = 60
GATE_THRESHOLD = 0.01                   # strictly below
SAMPLE_INTERVAL_S = 1.0
MAX_SAMPLE_GAP_S = 2.0
MAX_RETRIES = 3
# planned_run_s: driver setup (render, image check, fabric, scopes, BGP), teardown with
# validation, and a margin; the longest solve timeout covers the clients' last solves
SETUP_S, TEARDOWN_S, MARGIN_S = 180, 180, 300
MAX_WAIT_MARGIN_S = 60
# owner decision 1 (2026-11-03): a run starts only with this much Slurm time left beyond its gate
# and planned run; a time-limit cut is re-queued at most once per entry
SQUEUE_TRIES = 3                # squeue is asked again before its answer counts as unknown
SQUEUE_RETRY_S = 10.0
TIME_MARGIN_S = 1800
MAX_CUT_REQUEUES = 1
CUT_MARKER = "cut-signal.json"
CAMPAIGN_PROFILE = "campaign"
ABORT_FILE, STARTED_FILE, RUN_DIR_FILE = "abort", "started", "run_dir"
CPU_STAT_FIELDS = foreign_load.CPU_STAT_FIELDS


class RunnerError(Exception):
    pass


def _seed_arms():
    import seed_arms
    return seed_arms


def _zone():
    from zoneinfo import ZoneInfo
    return ZoneInfo(LOCAL_TZ)


def utc_text(instant):
    return instant.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_text(instant):
    return instant.astimezone(_zone()).strftime("%Y-%m-%d %H:%M %Z")


# ------------------------------------------------------------------ windows (§6), per host

# OPEN-1, owner decision A (2026-11-05): the one table of the §6 windows per host. "windows":
# True applies MANDATE §6 (the Asia/Jerusalem windows and the UTC blackout); False is the owner's
# decision Q12 (decision log, 2026-11-04: cluster-l40 is unused, measurements at any hour; its
# guard, no other job and no busy foreign process, is the gate's and the operator's). A host the
# table does not name applies §6 (the stricter rule).
S6_POLICY = "mandate-s6"
Q12_POLICY = "q12-no-windows"
WINDOW_POLICIES = {
    "workstation-h100": {"name": S6_POLICY, "windows": True,
                   "source": "the internal design notes section 6"},
    "cluster-l40": {"name": Q12_POLICY, "windows": False,
                  "source": "docs/decisions/decision-log.md, L40 decision Q12 (2026-11-04)"},
}
DEFAULT_WINDOW_POLICY = {"name": S6_POLICY, "windows": True,
                         "source": "the internal design notes section 6 (a host WINDOW_POLICIES "
                                   "does not name)"}


def current_host():
    """This host's short name (WINDOW_POLICIES' key)."""
    return socket.gethostname().split(".")[0]


def window_policy_for(host=None):
    """{name, windows, source, host}: the window policy of ``host`` (default: this host)."""
    host = current_host() if host is None else host
    return dict(WINDOW_POLICIES.get(host, DEFAULT_WINDOW_POLICY), host=host)


def _applies_s6(policy):
    """Whether ``policy`` applies §6; None (a caller that names no policy) applies it."""
    if policy is None:
        return True
    if not isinstance(policy, dict) or not isinstance(policy.get("windows"), bool):
        raise RunnerError(f"not a window policy: {policy!r}")
    return policy["windows"]


def allowed(instant, policy=None):
    """Whether a measurement may run at ``instant`` (an aware datetime) under ``policy``."""
    if not _applies_s6(policy):
        return True
    local = instant.astimezone(_zone())
    day, minute = local.weekday(), local.hour * 60 + local.minute
    weekend = ((day == WEEKEND_START[0] and minute >= WEEKEND_START[1])
               or WEEKEND_START[0] < day < WEEKEND_END[0]
               or (day == WEEKEND_END[0] and minute < WEEKEND_END[1]))
    night = minute >= NIGHT_START or minute < NIGHT_END
    u = instant.astimezone(UTC)
    blackout = BLACKOUT_UTC[0] <= u.hour * 60 + u.minute < BLACKOUT_UTC[1]
    return (weekend or night) and not blackout


def _next_minute(instant):
    return instant.replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)


def window_end(instant, horizon_h=200, policy=None):
    """The first instant after ``instant`` at which measurement is no longer allowed (a
    minute boundary), or None when ``instant`` itself is not allowed. Every bound of §6 is a
    whole minute, so minute steps are exact. A policy without windows never ends within the
    horizon (``instant`` + horizon_h)."""
    limit = instant + datetime.timedelta(hours=horizon_h)
    if not _applies_s6(policy):
        return limit
    if not allowed(instant):
        return None
    m = _next_minute(instant)
    while m < limit:
        if not allowed(m):
            return m
        m += datetime.timedelta(minutes=1)
    return limit


def next_window_start(instant, horizon_h=200, policy=None):
    """``instant`` when allowed, else the first allowed minute boundary after it."""
    if allowed(instant, policy):
        return instant
    m = _next_minute(instant)
    limit = instant + datetime.timedelta(hours=horizon_h)
    while m < limit:
        if allowed(m, policy):
            return m
        m += datetime.timedelta(minutes=1)
    raise RunnerError(f"no measurement window within {horizon_h} h of {utc_text(instant)}")


def fits(start, duration_s, policy=None):
    """Whether a run of ``duration_s`` starting at ``start`` lies inside one window."""
    end = window_end(start, horizon_h=max(200, duration_s / 3600 + 1), policy=policy)
    return end is not None and start + datetime.timedelta(seconds=duration_s) <= end


def windows(start, hours, policy=None):
    """[(begin, end)] of the allowed intervals in [start, start + hours]."""
    out, t, stop = [], start, start + datetime.timedelta(hours=hours)
    while t < stop:
        t = next_window_start(t, policy=policy)
        if t >= stop:
            break
        end = window_end(t, policy=policy)
        out.append((t, min(end, stop)))
        t = end
    return out


# ------------------------------------------------------------------ the order (§12)

def entry_id(level, arm, k, defense, run_idx):
    return f"{level}-{arm}-k{k}-{defense}-r{run_idx}"


def _entry(level, arm, k, defense, run_idx):
    return {"id": entry_id(level, arm, k, defense, run_idx), "level": level, "arm": arm,
            "k": k, "defense": defense, "run_idx": run_idx}


def campaign_cells(campaign, profile=CAMPAIGN_PROFILE):
    """Every run of ``profile`` (the campaign's by default), in canonical order: each level ×
    arm × k (the
    level's k that the profile allows) × replicate with the defense on, then the defense-off
    baselines at their level: VDF at every k a defended VDF cell uses (SR-D3: each VDF RF
    pairs with the baseline of its own k), each PoW arm at pow_attacker_k."""
    spec = campaign["profiles"][profile]
    reps, allowed_k = spec["repetitions_per_cell"], set(spec["attacker_k_allowed"])
    out = []
    for level in sorted(campaign["levels"]):
        ks = [k for k in campaign["levels"][level]["attacker_k_allowed"] if k in allowed_k]
        for arm in sorted(campaign["arms"]):
            for k in ks:
                out += [_entry(level, arm, k, "on", r) for r in range(1, reps + 1)]
    off = campaign["defense_off"]
    level = off["level"]
    vdf_ks = sorted({k for spec in campaign["levels"].values()
                     for k in spec["attacker_k_allowed"] if k in allowed_k})
    for arm in sorted(campaign["arms"]):
        ks = vdf_ks if arm == "vdf" else [off["pow_attacker_k"]]
        for k in ks:
            out += [_entry(level, arm, k, "off", r) for r in range(1, reps + 1)]
    return out


def shuffled(entries, seed):
    """ORDER_GENERATOR: a Fisher-Yates shuffle driven by sha256, so the order depends only on
    the seed and the canonical cell list (no library's random generator)."""
    out = [dict(e) for e in entries]
    for i in range(len(out) - 1, 0, -1):
        digest = hashlib.sha256(f"{ORDER_GENERATOR}:{seed}:{i}".encode("ascii")).digest()
        j = int.from_bytes(digest, "big") % (i + 1)
        out[i], out[j] = out[j], out[i]
    return out


def canonical_order_bytes(entries):
    return json.dumps(entries, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")


def order_document(campaign, seed, profile=CAMPAIGN_PROFILE, entry_ids=None):
    """The order of ``profile``'s cells (only ``entry_ids`` of them when given) for ``seed``."""
    if not isinstance(seed, int) or isinstance(seed, bool) or seed < 0:
        raise RunnerError(f"the order's seed must be a non-negative integer, got {seed!r}")
    cells = campaign_cells(campaign, profile)
    if entry_ids is not None:
        known = {e["id"] for e in cells}
        unknown = [i for i in entry_ids if i not in known]
        if unknown or not entry_ids or len(set(entry_ids)) != len(entry_ids):
            raise RunnerError(f"--entries must name distinct cells of profile {profile}; not "
                              f"cells: {unknown}")
        cells = [e for e in cells if e["id"] in set(entry_ids)]
    entries = shuffled(cells, seed)
    doc = {"schema": ORDER_SCHEMA, "generator": ORDER_GENERATOR, "seed": seed,
           "serialization": ORDER_SERIALIZATION, "entry_count": len(entries),
           "sha256": hashlib.sha256(canonical_order_bytes(entries)).hexdigest(),
           "entries": entries}
    if profile != CAMPAIGN_PROFILE:
        doc["profile"] = profile
    return doc


def order_problems(campaign):
    """Why the manifest's campaign_order is not the order its seed gives (every entry parsed
    and compared, the sha256 recomputed over the canonical serialization)."""
    doc = campaign.get("campaign_order")
    if not isinstance(doc, dict):
        return ["the campaign manifest has no campaign_order"]
    problems = []
    for key, want in (("schema", ORDER_SCHEMA), ("generator", ORDER_GENERATOR),
                      ("serialization", ORDER_SERIALIZATION)):
        if doc.get(key) != want:
            problems.append(f"campaign_order.{key} is {doc.get(key)!r}, not {want!r}")
    entries = doc.get("entries")
    if not isinstance(entries, list):
        return problems + ["campaign_order.entries is not a list"]
    for i, e in enumerate(entries):
        problems += [f"campaign_order.entries[{i}]: {p}" for p in entry_problems(campaign, e)]
    digest = hashlib.sha256(canonical_order_bytes(entries)).hexdigest()
    if doc.get("sha256") != digest:
        problems.append(f"campaign_order.sha256 is {doc.get('sha256')!r}; the entries hash to "
                        f"{digest}")
    if doc.get("entry_count") != len(entries):
        problems.append(f"campaign_order.entry_count is {doc.get('entry_count')!r}, the entries "
                        f"are {len(entries)}")
    try:
        want = order_document(campaign, doc.get("seed"))
    except RunnerError as exc:
        return problems + [str(exc)]
    if entries != want["entries"]:
        problems.append(f"campaign_order.entries are not the order of seed {doc.get('seed')} "
                        f"({ORDER_GENERATOR} over the campaign's cells)")
    return problems


def entry_problems(campaign, e):
    if not isinstance(e, dict) or set(e) != {"id", "level", "arm", "k", "defense", "run_idx"}:
        return [f"not an entry {{id, level, arm, k, defense, run_idx}}: {e!r}"]
    problems = []
    if e["level"] not in campaign["levels"]:
        problems.append(f"level {e['level']!r} is not a level of the manifest")
    if e["arm"] not in campaign["arms"]:
        problems.append(f"arm {e['arm']!r} is not an arm of the manifest")
    if e["defense"] not in ("on", "off"):
        problems.append(f"defense {e['defense']!r} is not on or off")
    if not isinstance(e["k"], int) or e["k"] not in \
            campaign["profiles"][CAMPAIGN_PROFILE]["attacker_k_allowed"]:
        problems.append(f"k {e['k']!r} is not a k of the campaign profile")
    reps = campaign["profiles"][CAMPAIGN_PROFILE]["repetitions_per_cell"]
    if not isinstance(e["run_idx"], int) or not 1 <= e["run_idx"] <= reps:
        problems.append(f"run_idx {e['run_idx']!r} is not in 1..{reps}")
    if not problems and e["id"] != entry_id(e["level"], e["arm"], e["k"], e["defense"],
                                            e["run_idx"]):
        problems.append(f"id {e['id']!r} does not name the entry")
    return problems


# ------------------------------------------------------------------ planned durations

def level_spec(campaign, entry):
    """The schedule inputs of an entry: its level, or the defense-off baseline's durations."""
    level = campaign["levels"][entry["level"]]
    if entry["defense"] == "off":
        off = campaign["defense_off"]
        return {"warmup_s": off["warmup_s"], "attack_duration_s": off["attack_duration_s"],
                "solve_timeout_s": level["solve_timeout_s"]}
    return level


def planned_load_window_s(campaign, entry):
    """V-4's W: the legit clients' scheduled span (legit_duration_s), as the render records it."""
    return _seed_arms().time_bounded_schedule(campaign, level_spec(campaign, entry))[
        "legit_duration_s"]


def client_wait_s(campaign, entry):
    """The longest time the driver waits for this entry's clients: their scheduled end plus
    the longest solve timeout (a solve started at the end)."""
    spec = level_spec(campaign, entry)
    schedule = _seed_arms().time_bounded_schedule(campaign, spec)
    return (schedule["legit_start_s"] + schedule["legit_duration_s"]
            + max(spec["solve_timeout_s"].values()))


def expected_run_s(campaign, entry):
    """The estimate's run time: setup, the scheduled clients, teardown and validation."""
    schedule = _seed_arms().time_bounded_schedule(campaign, level_spec(campaign, entry))
    return SETUP_S + schedule["legit_start_s"] + schedule["legit_duration_s"] + TEARDOWN_S


def planned_run_s(campaign, entry):
    """The window-fit duration: setup, the longest client wait, teardown, validation, margin."""
    return SETUP_S + client_wait_s(campaign, entry) + TEARDOWN_S + MARGIN_S


def max_wait_problems(campaign, max_wait_sec, entries=None):
    """§9.4 I: the driver's MAX_WAIT_SEC must cover the longest level's client wait (of
    ``entries``, by default every campaign cell)."""
    longest = max(client_wait_s(campaign, e) for e in (entries or campaign_cells(campaign)))
    need = longest + MAX_WAIT_MARGIN_S
    if not isinstance(max_wait_sec, int) or max_wait_sec < need:
        return [f"MAX_WAIT_SEC={max_wait_sec!r} is below the longest level's client wait "
                f"({longest} s) plus {MAX_WAIT_MARGIN_S} s: at least {need}"]
    return []


def estimate(campaign, *, gate_s=GATE_SECONDS, night_h=9.0):
    """{runs, hours, nights}: every entry's expected run time plus one gate each, over the
    night window's length (the weekend window is longer; nights are the conservative unit)."""
    cells = campaign_cells(campaign)
    seconds = sum(expected_run_s(campaign, e) + gate_s for e in cells)
    by_level = collections.Counter()
    for e in cells:
        by_level[e["level"] + ("" if e["defense"] == "on" else "-off")] += 1
    return {"runs": len(cells), "runs_by_level": dict(sorted(by_level.items())),
            "seconds": seconds, "hours": round(seconds / 3600, 2),
            "nights": math.ceil(seconds / 3600 / night_h), "night_hours": night_h,
            "assumptions": f"setup {SETUP_S} s, teardown and validation {TEARDOWN_S} s, the "
                           f"scheduled client span, one {gate_s}-s gate per run that passes at "
                           f"once, no retries, no window-fit loss"}


# ------------------------------------------------------------------ measured cpus and sets

def measured_sets(campaign, k):
    """{host: frozenset(cpus)} of the measured hosts at k: the server, every legit host and
    every attacker host (V-4's node sets; infra, monitor and driver are not measured)."""
    arms = _seed_arms()
    hosts, cpu_map = arms.campaign_hosts(campaign), arms.campaign_cpu_map(campaign, k)
    out = {hosts["server"]["name"]: cpu_map["server"]}
    for role in ("legit", "attacker"):
        out.update({h["name"]: cpu_map[h["name"]] for h in hosts[role]})
    return out


def isolation_mode(campaign):
    """The manifest's pinned isolation_mode (slurm-step on the L40), or None."""
    return ((campaign.get("pinned") or {}).get("isolation_mode") or {}).get("value")


def map_cpus_at(campaign, k):
    """Every cpu of the entry's cpu map at k (measured, infra, monitor and driver)."""
    return set().union(*_seed_arms().campaign_cpu_map(campaign, k).values())


def campaign_sibling_sets(campaign, k, sys_root="/sys"):
    """R1-2 (owner, 2026-11-04): in slurm-step campaigns (the L40's SMT policy), every measured
    host's SMT siblings that are no map cpu, as V-4 sets {"<host>~siblings": cpus}; {} in every
    other mode (systemd-scope, Docker: unchanged). The siblings come from sysfs
    (apptainer_backend._cpu_topology), as the driver's topology.json snapshot records them."""
    if isolation_mode(campaign) != "slurm-step":
        return {}
    import apptainer_backend
    sets = measured_sets(campaign, k)
    topology = {c: apptainer_backend._cpu_topology(c, sys_root)["siblings"]
                for c in set().union(*sets.values())}
    return foreign_load.sibling_sets(sets, topology, map_cpus_at(campaign, k))


def read_proc_stat(cpus, proc_root="/proc"):
    """{cpu: {field: jiffies}} of /proc/stat for ``cpus``."""
    out = {}
    with open(os.path.join(proc_root, "stat")) as fh:
        for line in fh:
            name, *values = line.split()
            if name.startswith("cpu") and name[3:].isdigit() and int(name[3:]) in cpus:
                out[int(name[3:])] = dict(zip(CPU_STAT_FIELDS, map(int, values)))
    missing = set(cpus) - set(out)
    if missing:
        raise RunnerError(f"/proc/stat has no row of cpus {sorted(missing)}")
    return out


def foreign_delta(a, b):
    """(foreign jiffies, wall jiffies) of one cpu between two /proc/stat rows; foreign is
    busy - irq - softirq - steal (no own process on the cpu)."""
    d = {f: b[f] - a[f] for f in CPU_STAT_FIELDS}
    if any(x < 0 for x in d.values()):
        return None
    wall = sum(d[f] for f in foreign_load.CPU_STAT_TOTAL)
    busy = wall - d["idle"] - d["iowait"]
    return busy - d["irq"] - d["softirq"] - d["steal"], wall


class Gate:
    """§9.4 B: every measured cpu strictly below GATE_THRESHOLD in each of the last
    GATE_SECONDS / GATE_SUBWINDOW_S sub-windows of contiguous one-second samples."""

    def __init__(self, cpus, seconds=GATE_SECONDS, sub=GATE_SUBWINDOW_S,
                 threshold=GATE_THRESHOLD):
        self.cpus, self.seconds, self.sub, self.threshold = sorted(cpus), seconds, sub, threshold
        self.deltas = collections.deque(maxlen=seconds)
        self.last = None

    def add(self, t, rows):
        """One sample at monotonic time ``t``; a gap or a counter that went back restarts."""
        if self.last is not None:
            t0, rows0 = self.last
            per_cpu = {c: foreign_delta(rows0[c], rows[c]) for c in self.cpus}
            if t - t0 > MAX_SAMPLE_GAP_S or any(v is None for v in per_cpu.values()):
                self.deltas.clear()
            else:
                self.deltas.append(per_cpu)
        self.last = (t, rows)

    def shares(self):
        """[{cpu: share}] of the complete sub-windows, oldest first."""
        out, deltas = [], list(self.deltas)
        for start in range(0, len(deltas) - self.sub + 1, self.sub):
            chunk = deltas[start:start + self.sub]
            out.append({c: (sum(d[c][0] for d in chunk) / sum(d[c][1] for d in chunk)
                            if sum(d[c][1] for d in chunk) > 0 else math.inf)
                        for c in self.cpus})
        return out

    def passed(self):
        if len(self.deltas) < self.seconds:
            return False
        return all(share < self.threshold for window in self.shares()
                   for share in window.values())


# ------------------------------------------------------------------ foreign-process evidence

def _task_times(proc_root):
    """{tid: (pid, cpu, utime + stime)} of every thread."""
    out = {}
    for pid in os.listdir(proc_root):
        if not pid.isdigit():
            continue
        try:
            tids = os.listdir(os.path.join(proc_root, pid, "task"))
        except OSError:
            continue
        for tid in tids:
            try:
                with open(os.path.join(proc_root, pid, "task", tid, "stat"), "rb") as fh:
                    raw = fh.read()
                fields = raw[raw.rfind(b")") + 2:].split()
                out[int(tid)] = (int(pid), int(fields[36]), int(fields[11]) + int(fields[12]))
            except (OSError, IndexError, ValueError):
                continue
    return out


def _proc_text(proc_root, pid, leaf):
    try:
        with open(os.path.join(proc_root, str(pid), leaf), "rb") as fh:
            return fh.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
    except OSError:
        return None


def _uid(proc_root, pid):
    for line in (_proc_text(proc_root, pid, "status") or "").splitlines():
        if line.startswith("Uid:"):
            return int(line.split()[1])
    return None


class Evidence:
    """§9.4 C: every thread that consumed time on a measured cpu since the previous scan and is
    not in this run's node scopes (``own_marker`` in its cgroup path; a tuple of markers too:
    under the Apptainer backend's slurm-step mode the node cgroups are Slurm step cgroups, whose
    paths own_markers_of adds), with its pid, user and
    command. The cpu is the thread's last cpu (field 39), so a thread that ran there and moved
    on before the scan is attributed to the cpu it is on: evidence, not the measure."""

    def __init__(self, cpus, proc_root="/proc", own_marker=None):
        self.cpus, self.proc_root, self.own_marker = set(cpus), proc_root, own_marker
        self.prev = _task_times(proc_root)

    def scan(self, stamp):
        now, rows = _task_times(self.proc_root), []
        for tid, (pid, cpu, ticks) in now.items():
            before = self.prev.get(tid)
            delta = ticks - (before[2] if before else 0)
            if cpu not in self.cpus or delta <= 0:
                continue
            cgroup = _proc_text(self.proc_root, pid, "cgroup") or ""
            markers = (self.own_marker,) if isinstance(self.own_marker, str) \
                else tuple(self.own_marker or ())
            if any(m and m in cgroup for m in markers):
                continue
            uid = _uid(self.proc_root, pid)
            try:
                user = pwd.getpwuid(uid).pw_name if uid is not None else None
            except KeyError:
                user = str(uid)
            rows.append({"utc": stamp, "tid": tid, "pid": pid, "uid": uid, "user": user,
                         "cpu": cpu, "jiffies": delta, "new_thread": before is None,
                         "comm": _proc_text(self.proc_root, pid, "comm"),
                         "cmdline": (_proc_text(self.proc_root, pid, "cmdline") or "")[:300]})
        self.prev = now
        return rows


# ------------------------------------------------------------------ state (append-only)

class State:
    """The runner's records under ``root``: attempts.jsonl (every started attempt, appended,
    never rewritten), gate-waits.jsonl (non-attempts), queue.json (the remaining queue,
    replaced atomically) and status.json; attempts/<n>-<entry>/ holds each attempt's log,
    watcher samples and evidence."""

    def __init__(self, root):
        self.root = root
        os.makedirs(os.path.join(root, "attempts"), exist_ok=True)

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def append(self, name, doc):
        with open(self.path(name), "a") as fh:
            fh.write(json.dumps(doc, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def read_lines(self, name):
        try:
            with open(self.path(name)) as fh:
                return [json.loads(line) for line in fh if line.strip()]
        except FileNotFoundError:
            return []

    def write(self, name, doc):
        tmp = self.path(name + ".tmp")
        with open(tmp, "w") as fh:
            json.dump(doc, fh, indent=1, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, self.path(name))

    def read(self, name):
        try:
            with open(self.path(name)) as fh:
                return json.load(fh)
        except FileNotFoundError:
            return None


def initial_queue(order):
    return [{"entry": e, "retry": 0} for e in order["entries"]]


FINAL_OUTCOMES = ("VALID", "VOID", "FOREIGN_LOAD")
NOT_STARTED = "NOT_STARTED"


def after_attempt(queue, item, outcome):
    """The queue once ``item`` (its head) ended with ``outcome``: a FOREIGN_LOAD run (aborted,
    or completed VOID FOREIGN_LOAD inside the abort margin's band, owner RUN-2) goes to the end
    (later in the seeded order) while retries remain; anything else leaves it."""
    rest = [q for q in queue if q is not item]
    if outcome == "FOREIGN_LOAD" and item["retry"] < MAX_RETRIES:
        rest.append({"entry": item["entry"], "retry": item["retry"] + 1})
    return rest


def void_table(attempts):
    """Every VOID attempt with its reasons, in start order (§9.4 E: none is ever left out)."""
    return [{"attempt": a["attempt"], "entry": a["entry"]["id"], "retry": a["retry"],
             "outcome": a["outcome"], "aborted": a.get("aborted", False),
             "void_reasons": a.get("void_reasons", []), "run_dir": a.get("run_dir")}
            for a in attempts if a.get("outcome") not in ("VALID", NOT_STARTED)]


def rule3_flags(attempts, threshold=3):
    """§12 rule (3), per T level: a VOID reason code in >= threshold runs of one group and in
    no run of the level's other groups; groups are the arms (over k) and the k (over arms).
    Defense-off runs are not compared. Flags only."""
    flags = []
    by_level = collections.defaultdict(list)
    for a in attempts:
        if a.get("outcome") not in (None, NOT_STARTED) and a["entry"]["defense"] == "on":
            by_level[a["entry"]["level"]].append(a)
    for level, runs in sorted(by_level.items()):
        for dimension in ("arm", "k"):
            counts = collections.defaultdict(collections.Counter)
            for a in runs:
                for code in {r.get("reason_code") for r in a.get("void_reasons", [])}:
                    counts[code][a["entry"][dimension]] += 1
            groups = {a["entry"][dimension] for a in runs}
            for code, per in sorted(counts.items(), key=lambda kv: str(kv[0])):
                for group, n in per.items():
                    if n >= threshold and all(per.get(g, 0) == 0 for g in groups - {group}):
                        flags.append({"level": level, "dimension": dimension, "group": group,
                                      "reason_code": code, "runs": n})
    return flags


# ------------------------------------------------------------------ the live V-4 (abort)

def own_markers_of(run_dir):
    """The node cgroup paths of a run's apptainer/cgroups.txt (NAME=PATH lines, written by the
    backend's up), or () before up."""
    text = _read_text(os.path.join(run_dir, "apptainer", "cgroups.txt"))
    return tuple(sorted({line.split("=", 1)[1].strip() for line in (text or "").splitlines()
                         if "=" in line and line.split("=", 1)[1].strip()}))


def foreign_load_band_void(codes, driver_void):
    """RUN-2: a completed run whose only VOID is V-4's FOREIGN_LOAD (FOREIGN_LOAD_FLAGGED may
    accompany it) and whose driver recorded no reason of its own but the validator's verdict."""
    if foreign_load.VOID_CODE not in codes \
            or not codes <= {foreign_load.VOID_CODE, foreign_load.FLAG_CODE}:
        return False
    lines = [x for x in (driver_void or "").splitlines() if x.strip()]
    return all(x.startswith("validate_seed_run.py: VOID") for x in lines)


class _Tail:
    """The complete new lines of a growing CSV file since the previous call (RUN-8: the watcher
    reads each live file once, by byte offset, not whole every second). A file that shrank (the
    server rewrites its end stream sorted when it stops) is read again from its start."""

    def __init__(self, path):
        self.path, self.offset, self.header, self.buf = path, 0, None, b""

    def rows(self):
        """(reset, [row dicts]); (False, None) while the file does not exist."""
        try:
            with open(self.path, "rb") as fh:
                size = os.fstat(fh.fileno()).st_size
                reset = size < self.offset
                if reset:
                    self.offset, self.header, self.buf = 0, None, b""
                fh.seek(self.offset)
                data = fh.read()
        except FileNotFoundError:
            return False, None
        self.offset += len(data)
        self.buf += data
        cut = self.buf.rfind(b"\n")
        if cut < 0:
            return reset, []
        complete, self.buf = self.buf[:cut + 1], self.buf[cut + 1:]
        lines = [x for x in complete.decode("utf-8", "replace").splitlines() if x.strip()]
        if self.header is None and lines:
            self.header, lines = next(csv.reader([lines[0]])), lines[1:]
        return reset, [dict(zip(self.header, r)) for r in csv.reader(lines)]


class LiveFiles:
    """The monitor's and the server's live files of one run, read incrementally (RUN-8): the
    cgroup monitor's cpu-stats.csv (only ``cpus`` kept, every row still parsed and checked as
    foreign_load.read_cpu_ticks does), docker-stats.csv, and the server's connection start and
    end streams (Timestamp column; rows that do not parse are left out)."""

    def __init__(self, run_dir, cpus=None):
        self.run_dir, self.cpus = run_dir, None if cpus is None else set(cpus)
        j = lambda *parts: os.path.join(run_dir, *parts)
        self.tails = {"cpu": _Tail(j("cpu-stats.csv")), "usage": _Tail(j("docker-stats.csv")),
                      "starts": _Tail(j("server_logs", "connections_start.csv")),
                      "ends": _Tail(j("server_logs", "connections_end_sorted.csv"))}
        self.ticks, self.usage, self.starts, self.ends = {}, {}, [], []
        self.cpu_line = 1

    def update(self):
        """Read what was appended; False while a file the live V-4 needs does not exist."""
        ok = True
        for name, tail in self.tails.items():
            reset, rows = tail.rows()
            if rows is None:
                ok = ok and name == "ends"          # the end stream is optional
                continue
            if name == "cpu":
                if reset:
                    self.ticks, self.cpu_line = {}, 1
                for r in rows:
                    self.cpu_line += 1
                    try:
                        index, cpu = int(r["sample_index"]), int(r["cpu"])
                        stamp = foreign_load.utc_epoch(r["timestamp_utc"])
                        fields = {f: int(r[f]) for f in CPU_STAT_FIELDS}
                    except (KeyError, TypeError, ValueError) as exc:
                        raise foreign_load.ForeignLoadError(
                            f"{tail.path} line {self.cpu_line}: {type(exc).__name__}: "
                            f"{exc}") from None
                    when, cpus = self.ticks.setdefault(index, (stamp, {}))
                    if when != stamp or cpu in cpus:
                        raise foreign_load.ForeignLoadError(
                            f"{tail.path} line {self.cpu_line}: sample {index} has another "
                            f"timestamp or cpu {cpu} twice")
                    cpus[cpu] = fields if self.cpus is None or cpu in self.cpus else {}
            elif name == "usage":
                if reset:
                    self.usage = {}
                for r in rows:
                    try:
                        self.usage[(r["container"], int(r["sample_index"]))] = \
                            int(r["cpu_usage_usec"])
                    except (KeyError, TypeError, ValueError):
                        continue
            else:
                times = getattr(self, name)
                if reset:
                    times.clear()
                for r in rows:
                    try:
                        t = float(r["Timestamp"])
                    except (KeyError, TypeError, ValueError):
                        continue
                    if math.isfinite(t):
                        times.append(t)
        return ok

    def complete_ticks(self):
        """The ticks without the newest one (it may still be incomplete), as
        read_cpu_ticks(live=True); a cpu outside ``cpus`` is kept as an empty row."""
        if not self.ticks:
            return {}
        newest = max(self.ticks)
        return {i: v for i, v in self.ticks.items() if i != newest}


def live_foreign_load(run_dir, policy, sets, planned_s, user_hz, host_of, tail_s, *,
                      grace_s=None, idle_sets=None, files=None):
    """V-4 on the live files of ``run_dir``, or None while a file it needs does not exist yet.
    ``host_of(container)`` names a node's host (apptainer_backend.host_name); ``tail_s`` bounds
    how far the validator's window can reach past the planned window (the longest solve timeout
    and the grace). R1-1: the evaluation ends at the latest complete monitor tick and, once a
    connection end has been observed and ``grace_s`` is given, at the latest observed end plus
    the grace, which never lies after the validator's own window end (max(ends) + grace). The
    abort limits cover the rest, from that end up to min(starts) + W + tail; past that point no
    abort is asked (``abort_window_closed``). ``idle_sets``: the SMT sibling sets (R1-2).
    ``files``: a LiveFiles to read incrementally (the watcher's); a fresh one otherwise."""
    files = files or LiveFiles(run_dir)
    cgroups = os.path.join(run_dir, "apptainer", "cgroups.txt")
    if not files.update() or not os.path.exists(cgroups):
        return None
    if not files.starts:
        return None
    with open(cgroups) as fh:
        names = [line.split("=", 1)[0] for line in fh if "=" in line]
    by_host = {host: (cpus, [n for n in names if host_of(n) == host])
               for host, cpus in sets.items()}
    ticks = files.complete_ticks()
    start = min(files.starts)
    latest = max((t for t, _c in ticks.values()), default=start)
    window_end = (max(files.ends) + grace_s
                  if files.ends and isinstance(grace_s, (int, float)) else None)
    evaluated_end = latest if window_end is None else min(latest, window_end)
    closes = start + planned_s + tail_s
    closed = latest > closes
    report = foreign_load.evaluate(
        policy, ticks=ticks, usage=files.usage, window_start=start, window_end=window_end,
        sets=by_host, planned_s=planned_s, user_hz=user_hz,
        remaining_s=None if closed else max(0.0, closes - evaluated_end),
        idle_sets=idle_sets)
    report["live"] = {"latest_tick_epoch": latest, "evaluated_end_epoch": evaluated_end,
                      "abort_window_closes_epoch": closes, "abort_window_closed": closed,
                      "observed_ends": len(files.ends)}
    return report


# ------------------------------------------------------------------ the runner

class Runner:
    """The run loop. Every dependency on the host (clock, sleep, /proc, the driver) is an
    attribute, so the tests drive it with fakes."""

    def __init__(self, *, campaign, state_dir, repo_root, driver, driver_env, max_wait_sec,
                 experiment, user_hz=None, proc_root="/proc", clock=None, sleep=time.sleep,
                 monotonic=time.monotonic, host_of=None, log=None, order=None,
                 profile=CAMPAIGN_PROFILE, slurm=subprocess.run, job_id=None,
                 driver_affinity=None, sys_root="/sys", window_policy=None,
                 clock_probe=None):
        self.campaign, self.state = campaign, State(state_dir)
        self.repo_root, self.driver, self.driver_env = repo_root, driver, dict(driver_env)
        self.max_wait_sec, self.experiment = max_wait_sec, experiment
        self.user_hz = user_hz or os.sysconf("SC_CLK_TCK")
        self.proc_root, self.sleep, self.monotonic = proc_root, sleep, monotonic
        self.clock = clock or (lambda: datetime.datetime.now(UTC))
        self.host_of = host_of
        self.policy = campaign["foreign_load_policy"]
        self.order = campaign["campaign_order"] if order is None else order
        self.profile = profile
        self.stop_requested = False
        self._log = log or (lambda text: print(text, flush=True))
        self.slurm = slurm
        self.job_id = job_id if job_id is not None else (os.environ.get("SLURM_JOB_ID") or None)
        self.current_adir = None
        # APP-1 (slurm-step): the allocation's cpus, the driver's starting affinity
        self.driver_affinity = None if driver_affinity is None else sorted(driver_affinity)
        self.sys_root = sys_root
        # owner decision A (OPEN-1): this host's §6 policy, from WINDOW_POLICIES
        self.window_policy = window_policy_for() if window_policy is None else dict(window_policy)
        _applies_s6(self.window_policy)
        # owner, 2026-11-12: the host-clock guard's probe of one cpu (host_clock_guard.probe_cpu)
        self.clock_probe = host_clock_guard.probe_cpu if clock_probe is None else clock_probe

    def log(self, text):
        now = self.clock()
        self._log(f"[campaign] {utc_text(now)} ({local_text(now)}) {text}")

    # --- records ---------------------------------------------------------------------
    def attempts(self):
        """Every started attempt: its start line merged with its end line (an attempt whose
        end was never written is INTERRUPTED)."""
        merged = {}
        for doc in self.state.read_lines("attempts.jsonl"):
            merged.setdefault(doc["attempt"], {}).update(doc)
        return [dict({"outcome": "INTERRUPTED"}, **a) if a.get("event") == "start" else a
                for _n, a in sorted(merged.items())]

    def queue(self):
        doc = self.state.read("queue.json")
        if doc is None:
            doc = {"order_sha256": self.order["sha256"], "items": initial_queue(self.order)}
            self.state.write("queue.json", doc)
        if doc["order_sha256"] != self.order["sha256"]:
            raise RunnerError(f"{self.state.path('queue.json')} belongs to another order "
                              f"({doc['order_sha256']})")
        return doc["items"]

    def write_status(self, queue, current=None):
        attempts = self.attempts()
        self.state.write("status.json", {
            "schema": SCHEMA, "updated_utc": utc_text(self.clock()),
            "order_sha256": self.order["sha256"], "remaining": len(queue),
            "next": queue[0]["entry"]["id"] if queue else None, "current": current,
            "window_policy": self.window_policy,
            "attempts": sum(1 for a in attempts if a.get("outcome") != NOT_STARTED),
            "not_started": sum(1 for a in attempts if a.get("outcome") == NOT_STARTED),
            "valid": sum(1 for a in attempts if a.get("outcome") == "VALID"),
            "void_table": void_table(attempts), "rule3_flags": rule3_flags(attempts)})

    # --- time limits (owner decision 1) ------------------------------------------------
    def remaining_s(self):
        """The Slurm job's remaining seconds (squeue %L); None outside a Slurm job, 0 when
        squeue cannot say (no run starts on an unknown remaining time). squeue is asked
        SQUEUE_TRIES times, SQUEUE_RETRY_S apart, before it "cannot say": one failed call (a
        busy controller) must not end a 12-h job, and a clock wait asks every minute."""
        if not self.job_id:
            return None
        for attempt in range(SQUEUE_TRIES):
            r = self.slurm(["squeue", "-h", "-j", str(self.job_id), "-o", "%L"],
                           capture_output=True, text=True)
            seconds = slurm_seconds((r.stdout or "").strip()) if r.returncode == 0 else None
            if seconds is not None:
                return seconds
            if attempt + 1 < SQUEUE_TRIES:
                self.sleep(SQUEUE_RETRY_S)
        return 0

    def job_time_covers(self, entry, seconds):
        """Whether the Slurm job's remaining time covers ``seconds`` plus TIME_MARGIN_S; outside
        Slurm always. A refusal stops the loop cleanly (the next chained job continues)."""
        left = self.remaining_s()
        if left is None or left >= seconds + TIME_MARGIN_S:
            return True
        self.log(f"the Slurm job {self.job_id} has {left} s left; {entry['id']} needs "
                 f"{seconds:.0f} s plus {TIME_MARGIN_S} s: no new run starts in this job")
        self.stop_requested = True
        return False

    def on_time_limit_signal(self, signum=None):
        """SIGUSR1 (the job's --signal lead): no new run starts; the running attempt is marked
        as being cut by the time limit (its directory's cut-signal.json)."""
        self.stop_requested = True
        doc = {"utc": utc_text(self.clock()), "signal": "USR1", "slurm_job_id": self.job_id}
        if self.current_adir:
            with open(os.path.join(self.current_adir, CUT_MARKER), "w") as fh:
                json.dump(doc, fh, sort_keys=True)
        self.log(f"time-limit signal: no new run starts (running attempt marked: "
                 f"{self.current_adir})")

    def cut_evidence(self, attempt):
        """{"kind": "USR1" | "TIMEOUT", ...} when ``attempt`` was cut by the Slurm time limit,
        else None."""
        adir = attempt.get("attempt_dir")
        marker = _read_json(os.path.join(adir, CUT_MARKER)) if adir else None
        if marker is not None:
            return {"kind": "USR1", "marker": marker}
        job = attempt.get("slurm_job_id")
        if job:
            r = self.slurm(["sacct", "-j", str(job), "-X", "-n", "-P", "-o", "State"],
                           capture_output=True, text=True)
            state = (r.stdout or "").strip().splitlines()[:1]
            if r.returncode == 0 and state and state[0].startswith("TIMEOUT"):
                return {"kind": "TIMEOUT", "slurm_job_id": job}
        return None

    def _attempt_run_dir(self, attempt):
        adir = attempt.get("attempt_dir")
        return _read_text(os.path.join(adir, RUN_DIR_FILE)) if adir else None

    def _finished_validation(self, attempt):
        """Whether the driver had validated the attempt's run (a VALID or VOID marker): such a
        run is the validator's, never re-queued."""
        run_dir = self._attempt_run_dir(attempt)
        if not run_dir:
            return False
        path = os.path.join(self.repo_root, run_dir)
        return os.path.exists(os.path.join(path, "VALID")) or \
            os.path.exists(os.path.join(path, "VOID"))

    def _state_root(self):
        env = self.driver_env
        return env.get("APPTAINER_STATE_DIR") or os.path.join(env.get("TMPDIR") or "/tmp",
                                                              "seed-apptainer")

    def remove_cut_state(self, attempt):
        """The cut run's state directory (the driver's STATE_DIR; the driver's stale-state
        guard would refuse the rerun while it exists), removed through the fabric sandbox under
        --fakeroot when needed. Problems, if any; a leftover state that cannot be tied to the
        cut run is a problem, never removed."""
        import apptainer_backend
        root = self._state_root()
        run_dir = self._attempt_run_dir(attempt)
        if not run_dir:
            left = apptainer_backend.stale_run_states(root)
            return [f"run state {p} is left but the cut attempt names no run" for p in left]
        path = os.path.join(root, os.path.basename(run_dir.rstrip("/")))
        if not os.path.lexists(path):
            return []
        image = self.driver_env.get("FABRIC_IMAGE")
        sandbox = os.path.join(image, "sandbox") if image else None
        return apptainer_backend.remove_stale_state(
            path, root, self.driver_env.get("APPTAINER_BIN") or "apptainer", sandbox)

    def resume(self, queue):
        """The queue on a (re)start. When the head entry's last attempt is INTERRUPTED: cut by
        the time limit (cut_evidence) before its validation, it is re-queued once with
        rerun_of; a second cut stops the campaign (RunnerError); without that evidence it is
        dropped (D-FIX, as before)."""
        if not queue:
            return queue
        head = queue[0]
        mine = [a for a in self.attempts() if a["entry"]["id"] == head["entry"]["id"]
                and a.get("retry") == head["retry"]]
        if mine and mine[-1]["outcome"] in FINAL_OUTCOMES:
            # R1-7: the end line was written but the queue was not (a crash in between)
            queue = after_attempt(queue, head, mine[-1]["outcome"])
            self.state.write("queue.json", {"order_sha256": self.order["sha256"], "items": queue})
            self.log(f"attempt {mine[-1]['attempt']} ({head['entry']['id']}) ended "
                     f"{mine[-1]['outcome']} before the queue was written: queue updated")
            return self.resume(queue)
        if not mine or mine[-1]["outcome"] != "INTERRUPTED":
            return queue
        last = mine[-1]
        if head.get("rerun_of") == last["attempt"]:
            return queue                           # re-queued already; the rerun is next
        adir = last.get("attempt_dir")
        if adir and not os.path.exists(os.path.join(adir, STARTED_FILE)):
            # R1R-5 (MANDATE §9.4 F): cut before its driver started any node: no attempt's
            # measurement; NOT_STARTED and a gate wait, the entry stays at the head
            problems = self.remove_cut_state(last)
            if problems:
                raise RunnerError(f"{head['entry']['id']}: the interrupted attempt's state "
                                  f"cannot be removed: {'; '.join(problems)}")
            why = "interrupted before its driver started any node"
            self._end(last["attempt"], head["entry"], head, NOT_STARTED, started=False,
                      run_dir=_read_text(os.path.join(adir, RUN_DIR_FILE)),
                      not_started_reason=why, end_written_by="resume")
            self.state.append("gate-waits.jsonl", {
                "entry": head["entry"]["id"], "attempt": last["attempt"], "passed": False,
                "not_started": True, "reason": why, "end_utc": utc_text(self.clock())})
            self.log(f"attempt {last['attempt']} ({head['entry']['id']}) {why}: "
                     f"{NOT_STARTED}; the entry stays next")
            return queue
        evidence = None if self._finished_validation(last) else self.cut_evidence(last)
        if evidence is None:
            queue = queue[1:]
            self.state.write("queue.json", {"order_sha256": self.order["sha256"], "items": queue})
            return queue
        done = [r for r in self.state.read_lines("requeues.jsonl")
                if r.get("entry") == head["entry"]["id"]]
        if len(done) >= MAX_CUT_REQUEUES:                  # per entry, over its retries too
            raise RunnerError(f"{head['entry']['id']}: a second time-limit cut (attempt "
                              f"{last['attempt']}; re-queued before: attempt "
                              f"{done[0]['interrupted_attempt']}): "
                              f"the campaign stops (owner decision 1); nothing is re-queued")
        problems = self.remove_cut_state(last)
        if problems:
            raise RunnerError(f"{head['entry']['id']}: the cut run's state cannot be removed: "
                              f"{'; '.join(problems)}")
        new = dict(head, cut_requeues=len(done) + 1, rerun_of=last["attempt"],
                   cut_evidence=evidence)
        queue = [new] + queue[1:]
        self.state.write("queue.json", {"order_sha256": self.order["sha256"], "items": queue})
        self.state.append("requeues.jsonl", {"utc": utc_text(self.clock()),
                                             "entry": head["entry"]["id"],
                                             "interrupted_attempt": last["attempt"],
                                             "evidence": evidence})
        self.log(f"attempt {last['attempt']} ({head['entry']['id']}) was cut by the time limit "
                 f"({evidence['kind']}): re-queued once as a new attempt (rerun_of "
                 f"{last['attempt']}); the cut attempt stays INTERRUPTED")
        return queue

    # --- waiting -----------------------------------------------------------------------
    def wait_until(self, instant, slice_s=60.0):
        while not self.stop_requested:
            left = (instant - self.clock()).total_seconds()
            if left <= 0:
                return
            self.sleep(min(left, slice_s))

    def pause(self, seconds, slice_s=5.0):
        """Sleeps ``seconds`` in slices, returning early once a stop is requested."""
        self.wait_until(self.clock() + datetime.timedelta(seconds=seconds), slice_s)

    def gate(self, entry):
        """The pre-run gate for ``entry`` (§9.4 B); True once passed with the run still fitting
        its window, False (a gate wait, recorded) when the window ends first or the gate passed
        too late. Evidence of every foreign thread is kept."""
        cpus = self.watched_cpus(entry["k"])
        need = planned_run_s(self.campaign, entry)
        gate, began = Gate(cpus), self.clock()
        waits = self.state.path("gate", f"{utc_text(began)}-{entry['id']}")
        os.makedirs(waits, exist_ok=True)
        evidence = Evidence(cpus, self.proc_root)
        reason = None
        with open(os.path.join(waits, "samples.csv"), "w", newline="") as fh, \
                open(os.path.join(waits, "foreign-processes.jsonl"), "w") as ev:
            out = csv.writer(fh)
            out.writerow(["utc", "cpu", "foreign_jiffies", "wall_jiffies"])
            prev = None
            while True:
                now, t = self.clock(), self.monotonic()
                rows = read_proc_stat(cpus, self.proc_root)
                gate.add(t, rows)
                if prev is not None:
                    for c in cpus:
                        d = foreign_delta(prev[c], rows[c])
                        out.writerow([utc_text(now), c] + (list(d) if d else ["", ""]))
                for row in evidence.scan(utc_text(now)):
                    ev.write(json.dumps(row, sort_keys=True) + "\n")
                prev = rows
                if gate.passed():
                    reason = None if fits(now, need, self.window_policy) \
                        else "passed too late for the run to fit"
                    break
                if self.stop_requested:
                    reason = "runner stopped"
                    break
                if not fits(now + datetime.timedelta(seconds=max(
                        0, GATE_SECONDS - len(gate.deltas))), need, self.window_policy):
                    reason = "the window cannot hold the rest of the gate and the run"
                    break
                self.sleep(max(0.0, SAMPLE_INTERVAL_S - (self.monotonic() - t)))
        end = self.clock()
        doc = {"entry": entry["id"], "start_utc": utc_text(began), "end_utc": utc_text(end),
               "start_local": local_text(began), "end_local": local_text(end),
               "passed": reason is None, "reason": reason, "samples_dir": waits,
               "window_policy": self.window_policy["name"],
               "last_shares": gate.shares()[-1:] if gate.shares() else []}
        if reason is not None:
            self.state.append("gate-waits.jsonl", doc)
            self.log(f"gate wait for {entry['id']} ended without a start: {reason}")
        else:
            self.log(f"gate passed for {entry['id']} ({len(cpus)} cpus, {GATE_SECONDS} s)")
        return reason is None, doc

    # --- the host-clock guard (owner, 2026-11-12) ------------------------------------------
    def guard_cpus(self, k):
        """The guard's cpus at k: the first cpu of every measured host (v13: 7, 8 and 10, the
        cpus of the calibration check's cells)."""
        return sorted(min(cpus) for cpus in measured_sets(self.campaign, k).values())

    def clock_round(self, entry, phase, attempt=None):
        """One round of probes, recorded in host-clock.jsonl with every reading."""
        doc = host_clock_guard.probe_round(self.guard_cpus(entry["k"]), probe=self.clock_probe,
                                           utc=lambda: utc_text(self.clock()))
        doc.update(entry=entry["id"], phase=phase, constants=host_clock_guard.constants())
        if attempt is not None:
            doc["attempt"] = attempt
        if self.job_id:
            doc["slurm_job_id"] = self.job_id
        self.state.append("host-clock.jsonl", doc)
        return doc

    def clock_guard(self, entry, gate_doc=None):
        """The guard before ``entry``'s start (the gate has just passed: ``gate_doc``): (True,
        the stable round) when every probe of one round is stable. Otherwise the run does not
        start: (False, None) after a clock wait that ends with CONSECUTIVE_STABLE stable rounds
        in a row, with a stop or with the Slurm job's time; the caller passes the gate again
        (the passed gate is kept in the wait's line: no run used it)."""
        first = self.clock_round(entry, "pre-run")
        if first["state"] == host_clock_guard.STABLE:
            return True, first
        began, need = self.clock(), planned_run_s(self.campaign, entry)
        recheck = host_clock_guard.recheck_s()
        brief = host_clock_guard.summary(first)
        self.log(f"host clock {first['state']} before {entry['id']} (busy MHz "
                 f"{brief['busy_mhz']}, threshold {brief['threshold_mhz']}): the run does not "
                 f"start; probing every {recheck:.0f} s until "
                 f"{host_clock_guard.CONSECUTIVE_STABLE} rounds in a row are stable")
        rounds, stable, ended = 1, 0, "stable"
        while stable < host_clock_guard.CONSECUTIVE_STABLE:
            if self.stop_requested:
                ended = "runner stopped"
                break
            if not self.job_time_covers(entry, GATE_SECONDS + need):
                ended = "the Slurm job's remaining time"
                break
            self.pause(recheck)
            if self.stop_requested:         # a stop during the sleep: no further round
                ended = "runner stopped"
                break
            doc = self.clock_round(entry, "wait")
            rounds += 1
            stable = stable + 1 if doc["state"] == host_clock_guard.STABLE else 0
        end = self.clock()
        self.state.append("clock-waits.jsonl", {
            "entry": entry["id"], "start_utc": utc_text(began), "end_utc": utc_text(end),
            "start_local": local_text(began), "end_local": local_text(end),
            "waited_s": round((end - began).total_seconds(), 3), "rounds": rounds,
            "ended": ended, "first": brief, "slurm_job_id": self.job_id,
            "unused_gate": gate_doc})
        self.log(f"clock wait for {entry['id']} ended after {rounds} rounds: {ended}"
                 + ("; the gate runs again" if ended == "stable" else ""))
        return False, None

    # --- one attempt ---------------------------------------------------------------------
    def watched_cpus(self, k):
        """The gate's and the watcher's cpus at k: the measured cpus and, in slurm-step
        campaigns, their SMT siblings (R1-2)."""
        sib = campaign_sibling_sets(self.campaign, k, self.sys_root)
        return sorted(set().union(*measured_sets(self.campaign, k).values(), *sib.values()))

    def _popen_affinity(self):
        """APP-1 (slurm-step): the driver starts on the allocation's cpus (it checks the map
        against its own affinity, then pins itself to cpu_map.driver), not on the runner's."""
        if self.driver_affinity is None:
            return None
        cpus = set(self.driver_affinity)
        return lambda: os.sched_setaffinity(0, cpus)

    def _end(self, number, entry, item, outcome, **fields):
        end = self.clock()
        doc = dict({"event": "end", "attempt": number, "entry": entry, "retry": item["retry"],
                    "end_utc": utc_text(end), "end_local": local_text(end),
                    "outcome": outcome}, **fields)
        self.state.append("attempts.jsonl", doc)
        self.current_adir = None
        return doc

    def _not_started(self, number, entry, item, adir, rc, why):
        """R1-6: a driver that started no node is no attempt's measurement: NOT_STARTED (kept
        in attempts.jsonl, out of the VOID table and rule (3)) and a gate wait too; the runner
        stops for a diagnosis."""
        self._end(number, entry, item, NOT_STARTED, driver_rc=rc, started=False,
                  run_dir=_read_text(os.path.join(adir, RUN_DIR_FILE)), not_started_reason=why)
        self.state.append("gate-waits.jsonl", {
            "entry": entry["id"], "attempt": number, "passed": False, "not_started": True,
            "reason": why, "end_utc": utc_text(self.clock())})
        self.log(f"attempt {number}: {entry['id']} ended {NOT_STARTED} ({why})")
        self.write_status(self.queue())      # R1R-6: the status after the stop, not before it
        raise RunnerError(f"attempt {number} ({entry['id']}): {why} (see {adir}/driver.log); "
                          f"the runner stops for a diagnosis")

    def run_attempt(self, item, gate_doc, clock_doc=None):
        entry = item["entry"]
        # R1-7: everything that can fail is computed before the start line
        sets = measured_sets(self.campaign, entry["k"])
        siblings = campaign_sibling_sets(self.campaign, entry["k"], self.sys_root)
        cpus = sorted(set().union(*sets.values(), *siblings.values()))
        planned = planned_load_window_s(self.campaign, entry)
        grace = self.campaign["memory_attribution_policy"]["window_end_grace_s"]
        tail = max(level_spec(self.campaign, entry)["solve_timeout_s"].values()) + grace
        preexec = self._popen_affinity()
        number = 1 + max([a["attempt"] for a in self.attempts()] or [0])
        adir = self.state.path("attempts", f"{number:04d}-{entry['id']}")
        os.makedirs(adir)
        hosts = _seed_arms().campaign_hosts(self.campaign)
        env = dict(self.driver_env, ARM=entry["arm"], ATTACKER_K=str(entry["k"]),
                   DEFENSE=entry["defense"], T_LEVEL=entry["level"],
                   CAMPAIGN_PROFILE=self.profile, EXPERIMENT=self.experiment,
                   LEGIT_HOSTS=str(len(hosts["legit"])),
                   ATTACKER_HOSTS=str(len(hosts["attacker"])),
                   MAX_WAIT_SEC=str(self.max_wait_sec), CAMPAIGN_ATTEMPT_DIR=adir,
                   CAMPAIGN_ENTRY_ID=entry["id"], CAMPAIGN_ATTEMPT=str(number),
                   CAMPAIGN_RETRY=str(item["retry"]),
                   CAMPAIGN_ORDER_SHA256=self.order["sha256"])
        start = self.clock()
        doc = {"event": "start", "attempt": number, "entry": entry, "retry": item["retry"],
               "start_utc": utc_text(start), "start_local": local_text(start),
               "attempt_dir": adir, "gate": gate_doc,
               "window_policy": self.window_policy["name"]}
        if siblings:
            doc["sibling_sets"] = siblings
        if self.driver_affinity is not None:
            doc["driver_affinity"] = self.driver_affinity
        if self.job_id:                              # owner decision 1: the job that runs it
            doc["slurm_job_id"] = self.job_id
        if item.get("rerun_of") is not None:         # the rerun of a time-limit cut
            doc["rerun_of"] = item["rerun_of"]
            doc["cut_evidence"] = item.get("cut_evidence")
        if clock_doc is not None:                    # the guard's stable round: the start record
            doc["host_clock"] = host_clock_guard.summary(clock_doc)
            host_clock_guard.write_json(os.path.join(adir, host_clock_guard.START_FILE),
                                        dict(clock_doc, attempt=number))
        self.state.append("attempts.jsonl", doc)
        self.current_adir = adir
        self.log(f"attempt {number}: {entry['id']} (retry {item['retry']}) starts")
        try:
            with open(os.path.join(adir, "driver.log"), "w") as log:
                proc = subprocess.Popen([self.driver, str(entry["run_idx"])], env=env,
                                        cwd=self.repo_root, stdout=log,
                                        stderr=subprocess.STDOUT, start_new_session=True,
                                        preexec_fn=preexec)
        except (OSError, subprocess.SubprocessError) as exc:
            self._not_started(number, entry, item, adir, None,
                              f"the driver could not be started: {type(exc).__name__}: {exc}")
        abort_requested = self.watch(proc, adir, sets, cpus, planned, tail, grace=grace,
                                     siblings=siblings)
        rc = proc.wait()
        run_dir = _read_text(os.path.join(adir, RUN_DIR_FILE))
        started = os.path.exists(os.path.join(adir, STARTED_FILE))
        if not started:
            self._not_started(number, entry, item, adir, rc,
                              f"the driver exited {rc} before it started any node")
        run_path = os.path.join(self.repo_root, run_dir) if run_dir else None
        validation = _read_json(os.path.join(run_path, "validation.json")) if run_path else None
        status = (validation or {}).get("structured_status")
        reasons = (validation or {}).get("void_reasons", [])
        codes = {r.get("reason_code") for r in reasons}
        # the driver's verdict: VALID needs its VALID marker and no VOID file as well as the
        # validator's RUN_VALID (the driver's own VOID reasons are not in validation.json)
        driver_void = _read_text(os.path.join(run_path, "VOID")) if run_path else None
        valid_marker = bool(run_path) and os.path.exists(os.path.join(run_path, "VALID"))
        # R1-4: aborted is what the driver did (it keeps the request as campaign_abort.json)
        aborted = bool(run_path) and os.path.exists(os.path.join(run_path, "campaign_abort.json"))
        retry_reason = None
        if status == "RUN_VALID" and valid_marker and driver_void is None:
            outcome = "VALID"
        elif aborted and foreign_load.VOID_CODE in codes:
            outcome, retry_reason = "FOREIGN_LOAD", "aborted"
        elif foreign_load_band_void(codes, driver_void):
            # RUN-2 (owner, 2026-11-04): VOID FOREIGN_LOAD only, completed inside the abort
            # margin's band (no abort acted on): retried as an abort is
            outcome, retry_reason = "FOREIGN_LOAD", "completed-v4-void"
        else:
            outcome = "VOID"
        self._end(number, entry, item, outcome, driver_rc=rc, started=started, run_dir=run_dir,
                  structured_status=status, void_reasons=reasons,
                  void_codes=sorted(str(c) for c in codes), driver_void=driver_void,
                  aborted=aborted, abort_requested=abort_requested, retry_reason=retry_reason)
        self.log(f"attempt {number}: {entry['id']} ended {outcome} (driver rc {rc}, "
                 f"run {run_dir})")
        if clock_doc is not None:
            # after the end line: a stop during the probe never costs the attempt its record
            self.clock_end(entry, number, adir)
        return outcome

    def clock_end(self, entry, number, adir):
        """The host clock when the driver has exited (every node is down) and the attempt's
        end line is written: one round, kept as the attempt's host-clock-end.json and as a
        host-clock.jsonl line with the attempt's number. Evidence only: no outcome depends on
        it."""
        doc = self.clock_round(entry, "post-run", attempt=number)
        try:
            host_clock_guard.write_json(os.path.join(adir, host_clock_guard.END_FILE), doc)
        except OSError as exc:              # evidence only: host-clock.jsonl has the round
            self.log(f"attempt {number}: {host_clock_guard.END_FILE} was not written ({exc})")
        if doc["state"] != host_clock_guard.STABLE:
            brief = host_clock_guard.summary(doc)
            self.log(f"attempt {number}: host clock {doc['state']} after {entry['id']} ended "
                     f"(busy MHz {brief['busy_mhz']}, threshold {brief['threshold_mhz']}): "
                     f"recorded as evidence ({host_clock_guard.END_FILE}); the run's verdict "
                     f"is unchanged")
        return doc

    def watch(self, proc, adir, sets, cpus, planned, tail, grace=None, siblings=None):
        """§9.4 C, D: one-second samples and evidence while the driver runs; the abort request
        once V-4 can no longer pass. Returns whether the abort was requested."""
        evidence, aborted, prev, own = Evidence(cpus, self.proc_root), False, None, None
        files = None
        with open(os.path.join(adir, "watch-samples.csv"), "w", newline="") as fh, \
                open(os.path.join(adir, "foreign-processes.jsonl"), "w") as ev, \
                open(os.path.join(adir, "watch-v4.jsonl"), "w") as v4:
            out = csv.writer(fh)
            out.writerow(["utc", "cpu", "busy_minus_interrupt_jiffies", "wall_jiffies"])
            while proc.poll() is None:
                t, now = self.monotonic(), utc_text(self.clock())
                rows = read_proc_stat(cpus, self.proc_root)
                if prev is not None:
                    for c in cpus:
                        d = foreign_delta(prev[c], rows[c])
                        out.writerow([now, c] + (list(d) if d else ["", ""]))
                prev = rows
                run_dir = _read_text(os.path.join(adir, RUN_DIR_FILE))
                if run_dir and own is None:
                    own = evidence.own_marker = f"seed-{os.path.basename(run_dir)}-"
                if own is not None and isinstance(evidence.own_marker, str):
                    paths = own_markers_of(os.path.join(self.repo_root, run_dir))
                    if paths:                  # slurm-step: the node step cgroups are the run's
                        evidence.own_marker = (own, *paths)
                for row in evidence.scan(now):
                    ev.write(json.dumps(row, sort_keys=True) + "\n")
                if run_dir and not aborted:
                    run_path = os.path.join(self.repo_root, run_dir)
                    if files is None:
                        files = LiveFiles(run_path, cpus)
                    try:
                        report = live_foreign_load(run_path, self.policy, sets, planned,
                                                   self.user_hz, self.host_of, tail,
                                                   grace_s=grace, idle_sets=siblings or None,
                                                   files=files)
                    except (OSError, foreign_load.ForeignLoadError, ValueError) as exc:
                        report = {"error": f"{type(exc).__name__}: {exc}"}
                    if report is not None:
                        v4.write(json.dumps({"utc": now, **report}, sort_keys=True) + "\n")
                        over = foreign_load.abort_hosts(report)
                        if over:
                            # R1R-14: written whole (the driver copies it as it finds it)
                            tmp = os.path.join(adir, ABORT_FILE + ".tmp")
                            with open(tmp, "w") as fh_abort:
                                json.dump({"code": foreign_load.VOID_CODE, "utc": now,
                                           "hosts": over, "report": report}, fh_abort)
                                fh_abort.flush()
                                os.fsync(fh_abort.fileno())
                            os.replace(tmp, os.path.join(adir, ABORT_FILE))
                            aborted = True
                            self.log(f"abort requested: V-4 can no longer pass on {over}")
                fh.flush()
                ev.flush()
                v4.flush()
                self.sleep(max(0.0, SAMPLE_INTERVAL_S - (self.monotonic() - t)))
        return aborted

    # --- owner decision R5 (R1-11 / RUN-3) ---------------------------------------------
    def unmeasured_stop(self):
        """Campaign profile: the reason to stop when the first attempt of this state directory
        that has a validation.json lists FOREIGN_LOAD_UNMEASURED or a foreign-load verdict
        'unmeasured' (owner decision R5); None otherwise (and always for pilot and smoke)."""
        if self.profile != CAMPAIGN_PROFILE:
            return None
        for a in self.attempts():
            run_dir = a.get("run_dir") or self._attempt_run_dir(a)
            validation = _read_json(os.path.join(self.repo_root, run_dir,
                                                 "validation.json")) if run_dir else None
            if validation is None:
                continue
            codes = {r.get("reason_code") for r in validation.get("void_reasons") or []}
            # R1R-6: the validator writes V-4's verdict under report (validation.json)
            verdict = (((validation.get("report") or {}).get("foreign_load") or {})
                       .get("verdict") or (validation.get("foreign_load") or {}).get("verdict"))
            if foreign_load.UNMEASURED_CODE in codes or verdict == "unmeasured":
                return (f"the first validated attempt ({a['attempt']}, {a['entry']['id']}, run "
                        f"{run_dir}) has V-4 unmeasured ({foreign_load.UNMEASURED_CODE}): the "
                        f"campaign stops (owner decision R5)")
            return None
        return None

    def check_unmeasured(self, queue):
        why = self.unmeasured_stop()
        if why:
            self.write_status(queue)
            self.log(why)
            raise RunnerError(why)

    # --- the loop ------------------------------------------------------------------------
    def run(self):
        for a in self.attempts():
            if a["outcome"] == "INTERRUPTED":
                self.log(f"attempt {a['attempt']} ({a['entry']['id']}) has no end record: "
                         f"INTERRUPTED (kept; re-queued only when cut by the time limit)")
        queue = self.resume(self.queue())
        self.write_status(queue)
        self.check_unmeasured(queue)
        while queue and not self.stop_requested:
            item = queue[0]
            entry, need = item["entry"], planned_run_s(self.campaign, item["entry"])
            if not self.job_time_covers(entry, GATE_SECONDS + need):
                break
            now, policy = self.clock(), self.window_policy
            if not fits(now + datetime.timedelta(seconds=GATE_SECONDS), need, policy):
                start = next_window_start(window_end(now, policy=policy) or now, policy=policy)
                self.log(f"{entry['id']} needs {GATE_SECONDS} s of gate and {need} s of run: "
                         f"waiting for the window at {utc_text(start)} ({local_text(start)})")
                self.wait_until(start)
                continue
            self.write_status(queue, current={"entry": entry["id"], "phase": "gate"})
            passed, gate_doc = self.gate(entry)
            if not passed:
                if not self.stop_requested:
                    end = window_end(self.clock(), policy=policy) or self.clock()
                    self.wait_until(next_window_start(end, policy=policy))
                continue
            if self.stop_requested or not self.job_time_covers(entry, need):
                break
            # owner, 2026-11-12: no run starts while the host clock is slow
            self.write_status(queue, current={"entry": entry["id"], "phase": "clock"})
            clock_ok, clock_doc = self.clock_guard(entry, gate_doc)
            if not clock_ok:
                continue                    # after the wait: the whole gate again, then a round
            if self.stop_requested:         # a stop during the round: no new run starts
                break
            self.write_status(queue, current={"entry": entry["id"], "phase": "run"})
            outcome = self.run_attempt(item, gate_doc, clock_doc)
            queue = after_attempt(queue, item, outcome)
            self.state.write("queue.json", {"order_sha256": self.order["sha256"], "items": queue})
            self.write_status(queue)
            self.check_unmeasured(queue)
        self.write_status(queue)
        self.log("stopped on request" if queue else "the order is complete")
        return 0


def slurm_seconds(text):
    """squeue %L ([D-]HH:MM:SS, MM:SS, UNLIMITED) in seconds; None when unreadable."""
    if text == "UNLIMITED":
        return 10 ** 9
    days, _, rest = text.rpartition("-")
    try:
        parts = [int(x) for x in rest.split(":")]
        days = int(days) if days else 0
    except ValueError:
        return None
    if not 1 <= len(parts) <= 3:
        return None
    while len(parts) < 3:
        parts.insert(0, 0)
    return days * 86400 + parts[0] * 3600 + parts[1] * 60 + parts[2]


def _read_text(path):
    try:
        with open(path) as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def _read_json(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------------ gate and watch on their own

GATE_RESULT_SCHEMA = "seed-gate-result/1"


def gate_until(cpus, out_dir, *, window_policy, deadline=None, fit_seconds=0, proc_root="/proc",
               clock=None, sleep=time.sleep, monotonic=time.monotonic, log=print):
    """The pre-run gate (Gate, §9.4 B) for a measurement outside the campaign, until it passes
    or cannot pass in time (owner decision B, 2026-11-05: the runner's ``gate`` command and
    in_node.py share it). It passes once every cpu has been strictly below GATE_THRESHOLD in each
    of the last GATE_SECONDS / GATE_SUBWINDOW_S sub-windows of contiguous samples and
    ``fit_seconds`` more fit the current window of ``window_policy`` (window_policy_for); it
    fails when that window (or ``deadline``, an aware datetime) cannot hold the rest of the gate
    and the measurement. Samples (gate-samples.csv) and the foreign-thread evidence
    (gate-foreign-processes.jsonl) go to ``out_dir``. Returns the result dict: the constants it
    applied, when it began and passed, how long it waited, the contiguous seconds, the
    sub-window shares of the last gate window, their maximum, the two files, and
    ``passed_monotonic`` (``monotonic()`` at the passing sample, None when it failed)."""
    clock = clock or (lambda: datetime.datetime.now(UTC))
    _applies_s6(window_policy)
    cpus = sorted(set(cpus))
    if not cpus:
        raise RunnerError("the gate names no cpu")
    os.makedirs(out_dir, exist_ok=True)
    samples = os.path.join(out_dir, "gate-samples.csv")
    foreign = os.path.join(out_dir, "gate-foreign-processes.jsonl")
    gate, evidence, prev = Gate(cpus), Evidence(cpus, proc_root), None
    began, t_began = clock(), monotonic()
    result = {"schema": GATE_RESULT_SCHEMA, "cpus": cpus,
              "window_policy": window_policy.get("name"),
              "window_policy_host": window_policy.get("host"),
              "threshold": GATE_THRESHOLD, "seconds": GATE_SECONDS,
              "subwindow_s": GATE_SUBWINDOW_S, "sample_interval_s": SAMPLE_INTERVAL_S,
              "max_gap_s": MAX_SAMPLE_GAP_S, "fit_seconds": fit_seconds,
              "deadline_utc": utc_text(deadline) if deadline is not None else None,
              "began_utc": utc_text(began), "began_local": local_text(began),
              "samples_csv": samples, "foreign_processes": foreign}
    with open(samples, "a", newline="") as fh, open(foreign, "a") as ev:
        out = csv.writer(fh)
        out.writerow(["utc", "cpu", "foreign_jiffies", "wall_jiffies"])
        last_log = None
        while True:
            now, t = clock(), monotonic()
            rows = read_proc_stat(cpus, proc_root)
            gate.add(t, rows)
            if prev is not None:
                for c in cpus:
                    d = foreign_delta(prev[c], rows[c])
                    out.writerow([utc_text(now), c] + (list(d) if d else ["", ""]))
            for row in evidence.scan(utc_text(now)):
                ev.write(json.dumps(row, sort_keys=True) + "\n")
            prev = rows
            rest = datetime.timedelta(seconds=max(0, GATE_SECONDS - len(gate.deltas))
                                      + fit_seconds)
            passed = gate.passed() and fits(now, fit_seconds, window_policy)
            failed = not passed and (
                not fits(now + rest - datetime.timedelta(seconds=fit_seconds), fit_seconds,
                         window_policy)
                or (deadline is not None and now + rest > deadline))
            if passed or failed:
                fh.flush()
                ev.flush()
                shares = gate.shares()
                result.update({
                    "passed": passed,
                    "reason": None if passed else ("the window or the deadline cannot hold the "
                                                   f"rest of the gate and {fit_seconds} s"),
                    "ended_utc": utc_text(now), "ended_local": local_text(now),
                    "passed_utc": utc_text(now) if passed else None,
                    "passed_monotonic": t if passed else None,
                    "waited_s": t - t_began, "contiguous_s": len(gate.deltas),
                    "shares": [{str(c): v for c, v in w.items()} for w in shares],
                    "max_share": max((v for w in shares for v in w.values()), default=None)})
                if passed:
                    log(f"[gate] passed at {utc_text(now)} ({local_text(now)}) after "
                        f"{(now - began).total_seconds():.0f} s ({window_policy.get('name')})")
                else:
                    log(f"[gate] not passed by {utc_text(now)} ({local_text(now)}): the window "
                        f"({window_policy.get('name')}) or the deadline cannot hold the rest of "
                        f"the gate and {fit_seconds} s")
                return result
            if last_log is None or (now - last_log).total_seconds() >= 300:
                shares = gate.shares()
                worst = max(shares[-1].items(), key=lambda kv: kv[1]) if shares else None
                log(f"[gate] {utc_text(now)}: {len(gate.deltas)} contiguous s; worst cpu in the "
                    f"last minute {worst}")
                last_log = now
            fh.flush()
            ev.flush()
            sleep(max(0.0, SAMPLE_INTERVAL_S - (monotonic() - t)))


def standalone_gate(cpus, out_dir, *, fit_seconds=0, deadline=None, window_policy=None,
                    proc_root="/proc", clock=None, sleep=time.sleep, monotonic=time.monotonic,
                    log=print):
    """gate_until as an exit status: 0 once passed, 3 when the window (this host's policy,
    window_policy_for, unless ``window_policy`` names one) or ``deadline`` ends first. The result
    goes to ``out_dir``/gate.json as well."""
    policy = window_policy_for() if window_policy is None else window_policy
    result = gate_until(cpus, out_dir, window_policy=policy, deadline=deadline,
                        fit_seconds=fit_seconds, proc_root=proc_root, clock=clock, sleep=sleep,
                        monotonic=monotonic, log=log)
    doc = {k: v for k, v in result.items() if k != "passed_monotonic"}
    with open(os.path.join(out_dir, "gate.json"), "w") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")
    return 0 if result["passed"] else 3


def standalone_watch(cpus, out_dir, *, own_marker=None, proc_root="/proc", stop=lambda: False,
                     clock=None, sleep=time.sleep, monotonic=time.monotonic):
    """One-second /proc/stat samples of ``cpus`` and the foreign threads on them until
    ``stop()``; returns {cpu: foreign jiffies the evidence attributes} (threads whose cgroup
    holds ``own_marker`` are the measurement's own)."""
    clock = clock or (lambda: datetime.datetime.now(UTC))
    os.makedirs(out_dir, exist_ok=True)
    evidence, prev = Evidence(cpus, proc_root, own_marker), None
    attributed = collections.Counter()
    with open(os.path.join(out_dir, "watch-samples.csv"), "a", newline="") as fh, \
            open(os.path.join(out_dir, "watch-foreign-processes.jsonl"), "a") as ev:
        out = csv.writer(fh)
        out.writerow(["utc", "cpu", "busy_minus_interrupt_jiffies", "wall_jiffies"])
        while not stop():
            now, t = utc_text(clock()), monotonic()
            rows = read_proc_stat(cpus, proc_root)
            if prev is not None:
                for c in cpus:
                    d = foreign_delta(prev[c], rows[c])
                    out.writerow([now, c] + (list(d) if d else ["", ""]))
            prev = rows
            for row in evidence.scan(now):
                attributed[row["cpu"]] += row["jiffies"]
                ev.write(json.dumps(row, sort_keys=True) + "\n")
            fh.flush()
            ev.flush()
            sleep(max(0.0, SAMPLE_INTERVAL_S - (monotonic() - t)))
    return dict(attributed)


# ------------------------------------------------------------------ preflight and CLI

def _git(repo_root, *args):
    r = subprocess.run(["git", "-C", repo_root, *args], capture_output=True, text=True,
                       timeout=60, check=False)
    return r.stdout.strip() if r.returncode == 0 else None


def _outside(path, repo_root):
    real, root = os.path.realpath(path), os.path.realpath(repo_root)
    return real != root and not real.startswith(root + os.sep)


WATCHER_CPU = 0          # owner Q13 (2026-11-04): the L40 runner's gate and watcher cpu
CHECKOUT_MANIFEST = os.path.join("experiments", "seed", "campaign_manifest.json")


def manifest_binding_problems(manifest_path, repo_root):
    """RUN-4: the campaign manifest must be the checkout's own (same real path and bytes)."""
    want = os.path.join(repo_root, CHECKOUT_MANIFEST)
    if os.path.realpath(manifest_path) != os.path.realpath(want):
        return [f"--campaign-manifest {manifest_path} is not the checkout's {want}"]
    try:
        with open(manifest_path, "rb") as a, open(want, "rb") as b:
            same = a.read() == b.read()
    except OSError as exc:
        return [f"cannot compare {manifest_path} with {want}: {exc}"]
    return [] if same else [f"{manifest_path} differs from the checkout's {want}"]


def all_map_cpus(campaign):
    """Every cpu of the cpu map at every k the manifest's levels allow (and k = 0's map)."""
    ks = {k for spec in (campaign.get("levels") or {}).values()
          for k in spec.get("attacker_k_allowed", [])}
    ks |= {k for spec in (campaign.get("profiles") or {}).values()
           for k in spec.get("attacker_k_allowed", [])}
    out = set().union(*_seed_arms().campaign_cpu_map(campaign).values())
    for k in sorted(ks):
        out |= map_cpus_at(campaign, k)
    return out


def allocation_problems(campaign, allocation, *, slurm_cpus=None, sys_root="/sys",
                        watcher_cpu=WATCHER_CPU):
    """APP-1 and Q13 (slurm-step): the runner starts unpinned inside the allocation and takes
    its own affinity as the allocation (the source the driver checks): the map's driver cpus
    lie in it, it has SLURM_CPUS_ON_NODE cpus when that is set, every cpu of the map at every k
    passes the driver's check_allocation (stage 3), and the watcher cpu is in it, no cpu of the
    map at any k and no sibling of one (else stop and report, Q13)."""
    import apptainer_backend
    allocation, problems = set(allocation), []
    driver = set(_seed_arms().campaign_cpu_map(campaign).get("driver") or ())
    if not driver:
        problems.append("the cpu map has no driver cpus")
    elif not driver <= allocation:
        problems.append(f"the driver cpus {sorted(driver - allocation)} are outside the "
                        f"allocation {sorted(allocation)}")
    if slurm_cpus is not None and str(slurm_cpus).strip():
        try:
            if int(slurm_cpus) != len(allocation):
                problems.append(f"the runner's affinity has {len(allocation)} cpus, "
                                f"SLURM_CPUS_ON_NODE={slurm_cpus}: start it unpinned in the job")
        except ValueError:
            problems.append(f"SLURM_CPUS_ON_NODE={slurm_cpus!r} is not a number")
    if watcher_cpu not in allocation:
        problems.append(f"the watcher cpu {watcher_cpu} is not in the allocation")
    mapped = all_map_cpus(campaign)
    # campaign fixes, stage 3 (owner 2026-11-07): the driver's own allocation rule
    # (apptainer_backend.check_allocation: a primary thread of an allocated core of NUMA node 0,
    # its siblings allocated and no map cpu, not cpu 0) for every cpu of the map at every k, before
    # the campaign starts; the driver checks only its run's k. v13's map (k = 8 on 10-18) needs
    # the primary threads 0-18 (19, cpu 0 for the system).
    problems += [f"the cpu map at every k: {p}" for p in
                 apptainer_backend.check_allocation(sorted(mapped), allocation, sys_root)]
    sib = set(apptainer_backend._cpu_topology(watcher_cpu, sys_root)["siblings"]) | {watcher_cpu}
    if sib & mapped:
        problems.append(f"the watcher cpu {watcher_cpu} or its siblings {sorted(sib)} include "
                        f"map cpus {sorted(sib & mapped)} (Q13: stop and report)")
    for c in sorted(mapped):
        csib = set(apptainer_backend._cpu_topology(c, sys_root)["siblings"])
        if watcher_cpu in csib - {c}:
            problems.append(f"the watcher cpu {watcher_cpu} is a sibling of map cpu {c}")
    return problems


def preflight_problems(campaign, *, repo_root, campaign_commit_file, state_dir, max_wait_sec,
                       driver_cpus, own_cpus, order=None, manifest_path=None,
                       slurm_cpus=None, sys_root="/sys"):
    """Everything that keeps the campaign from starting: the checkout must be clean at the
    CAMPAIGN_COMMIT a host-local file outside it names; the manifest must be the checkout's own
    (``manifest_path``, RUN-4), pin the Apptainer backend, a valid foreign_load_policy and the
    order its seed gives; MAX_WAIT_SEC must cover the longest level; its state lies outside the
    checkout. The runner's cpus: systemd-scope, it runs on the driver's cpus (the driver
    inherits them); slurm-step (APP-1), it runs unpinned in the allocation
    (allocation_problems), then pins itself to the watcher cpu and starts the driver on the
    allocation."""
    import apptainer_backend
    problems = []
    if not _outside(campaign_commit_file, repo_root):
        problems.append(f"the CAMPAIGN_COMMIT file {campaign_commit_file} lies inside the "
                        f"checkout (it would dirty the tree)")
    want = _read_text(campaign_commit_file)
    head, porcelain = _git(repo_root, "rev-parse", "HEAD"), _git(repo_root, "status",
                                                                 "--porcelain")
    if want is None or len(want) != 40:
        problems.append(f"{campaign_commit_file} does not hold a full CAMPAIGN_COMMIT hash")
    elif head != want:
        problems.append(f"HEAD {head} is not the CAMPAIGN_COMMIT {want}")
    if porcelain is None or porcelain:
        problems.append(f"the checkout is not clean: {porcelain!r}")
    if not _outside(state_dir, repo_root):
        problems.append(f"the state directory {state_dir} lies inside the checkout")
    problems += apptainer_backend.backend_pin_problems(campaign)
    problems += foreign_load.policy_problems(campaign.get("foreign_load_policy"))
    if order is None:                   # the campaign: the manifest's own order
        problems += order_problems(campaign)
    problems += max_wait_problems(campaign, max_wait_sec,
                                  None if order is None else order["entries"])
    if manifest_path is not None:
        problems += manifest_binding_problems(manifest_path, repo_root)
    if isolation_mode(campaign) == "slurm-step":
        problems += allocation_problems(campaign, own_cpus, slurm_cpus=slurm_cpus,
                                        sys_root=sys_root)
    elif driver_cpus is None or set(own_cpus) != set(driver_cpus):
        problems.append(f"the runner runs on cpus {sorted(own_cpus)}, not the map's driver cpus "
                        f"{sorted(driver_cpus or [])}: start it under taskset -c <cpu_map.driver>")
    return problems


def load_manifest(path):
    return _seed_arms().load_campaign_manifest_file(path)


def main(argv=None):
    p = argparse.ArgumentParser(description="The campaign runner of the Apptainer backend.")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("order")
    s.add_argument("--campaign-manifest", required=True)
    s.add_argument("--seed", type=int, required=True)
    s.add_argument("--out")
    s = sub.add_parser("check")
    s.add_argument("--campaign-manifest", required=True)
    s.add_argument("--max-wait-sec", type=int, required=True)
    s = sub.add_parser("windows")
    s.add_argument("--at", help="UTC, YYYY-MM-DDTHH:MM:SSZ (default: now)")
    s.add_argument("--hours", type=float, default=72.0)
    s.add_argument("--host", help="the host whose window policy to list (default: this host)")
    s = sub.add_parser("estimate")
    s.add_argument("--campaign-manifest", required=True)
    s = sub.add_parser("gate")
    s.add_argument("--cpus", required=True)
    s.add_argument("--out-dir", required=True)
    s.add_argument("--fit-seconds", type=int, default=0)
    s.add_argument("--deadline-utc", help="YYYY-MM-DDTHH:MM:SSZ")
    s = sub.add_parser("watch")
    s.add_argument("--cpus", required=True)
    s.add_argument("--out-dir", required=True)
    s.add_argument("--own-marker")
    s = sub.add_parser("run")
    for name in ("--campaign-manifest", "--state-dir", "--calcheck-run",
                 "--campaign-commit-file", "--seed-python", "--apptainer-images"):
        s.add_argument(name, required=True)
    s.add_argument("--max-wait-sec", type=int, default=1800)
    s.add_argument("--experiment", default="campaign-v11")
    s.add_argument("--profile", default=CAMPAIGN_PROFILE, choices=("campaign", "pilot", "smoke"))
    s.add_argument("--entries", help="pilot or smoke: the cells to run, comma separated")
    s.add_argument("--order-seed", type=int, help="pilot or smoke: the seed of their order")
    args = p.parse_args(argv)
    try:
        if args.command == "order":
            doc = order_document(load_manifest(args.campaign_manifest), args.seed)
            text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
            if args.out:
                with open(args.out, "w") as fh:
                    fh.write(text)
            else:
                sys.stdout.write(text)
            print(f"sha256={doc['sha256']} entries={doc['entry_count']}", file=sys.stderr)
        elif args.command == "check":
            campaign = load_manifest(args.campaign_manifest)
            problems = (order_problems(campaign) + max_wait_problems(campaign, args.max_wait_sec)
                        + foreign_load.policy_problems(campaign.get("foreign_load_policy")))
            for problem in problems:
                print(f"PROBLEM: {problem}")
            if problems:
                return 1
            order = campaign["campaign_order"]
            print(f"OK: {order['entry_count']} entries, seed {order['seed']}, sha256 "
                  f"{order['sha256']}; MAX_WAIT_SEC {args.max_wait_sec} covers the longest "
                  f"client wait")
        elif args.command == "windows":
            at = (datetime.datetime.strptime(args.at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                  if args.at else datetime.datetime.now(UTC))
            policy = window_policy_for(args.host)
            print(f"window policy {policy['name']} of {policy['host']} ({policy['source']})")
            for begin, end in windows(at, args.hours, policy):
                print(f"{utc_text(begin)} .. {utc_text(end)}  ({local_text(begin)} .. "
                      f"{local_text(end)})")
        elif args.command == "estimate":
            print(json.dumps(estimate(load_manifest(args.campaign_manifest)), indent=1))
        elif args.command in ("gate", "watch"):
            import apptainer_backend
            cpus = apptainer_backend.parse_cpu_list(args.cpus)
            if args.command == "gate":
                deadline = (datetime.datetime.strptime(args.deadline_utc, "%Y-%m-%dT%H:%M:%SZ")
                            .replace(tzinfo=UTC) if args.deadline_utc else None)
                policy = window_policy_for()
                print(f"[gate] window policy {policy['name']} of {policy['host']}", flush=True)
                return standalone_gate(cpus, args.out_dir, fit_seconds=args.fit_seconds,
                                       deadline=deadline, window_policy=policy,
                                       log=lambda t: print(t, flush=True))
            import signal
            stopped = []
            signal.signal(signal.SIGTERM, lambda *_: stopped.append(1))
            signal.signal(signal.SIGINT, lambda *_: stopped.append(1))
            got = standalone_watch(cpus, args.out_dir, own_marker=args.own_marker,
                                   stop=lambda: bool(stopped))
            with open(os.path.join(args.out_dir, "watch-summary.json"), "w") as fh:
                json.dump({"cpus": cpus, "attributed_foreign_jiffies": got,
                           "own_marker": args.own_marker}, fh, indent=1, sort_keys=True)
        elif args.command == "run":
            return run_main(args)
    except (RunnerError, OSError, KeyError, ValueError) as exc:
        print(f"FATAL: {args.command}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    except _seed_arms().ArmConfigError as exc:
        print(f"FATAL: {args.command}: {exc}", file=sys.stderr)
        return 1
    return 0


def run_main(args):
    import signal
    import apptainer_backend
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
    campaign = load_manifest(args.campaign_manifest)
    arms = _seed_arms()
    own = sorted(os.sched_getaffinity(0))
    driver_cpus = arms.campaign_cpu_map(campaign).get("driver")
    order = None
    if args.profile != CAMPAIGN_PROFILE:
        if not args.entries or args.order_seed is None:
            print("FATAL: run: --profile pilot or smoke needs --entries and --order-seed",
                  file=sys.stderr)
            return 1
        order = order_document(campaign, args.order_seed, args.profile,
                               args.entries.split(","))
    elif args.entries or args.order_seed is not None:
        print("FATAL: run: the campaign profile runs the manifest's campaign_order (no --entries "
              "or --order-seed)", file=sys.stderr)
        return 1
    problems = preflight_problems(campaign, repo_root=repo_root,
                                  campaign_commit_file=args.campaign_commit_file,
                                  state_dir=args.state_dir, max_wait_sec=args.max_wait_sec,
                                  driver_cpus=driver_cpus, own_cpus=own, order=order,
                                  manifest_path=args.campaign_manifest,
                                  slurm_cpus=os.environ.get("SLURM_CPUS_ON_NODE"))
    for problem in problems:
        print(f"PROBLEM: {problem}", file=sys.stderr)
    if problems:
        print("FATAL: run: the campaign does not start (nothing was started)", file=sys.stderr)
        return 1
    driver_affinity = None
    if isolation_mode(campaign) == "slurm-step":
        # APP-1, Q13: the driver starts on the allocation; the gate and the watcher run on cpu 0
        driver_affinity = own
        os.sched_setaffinity(0, {WATCHER_CPU})
    env = dict(os.environ, SEED_PYTHON=args.seed_python, APPTAINER_IMAGES=args.apptainer_images,
               HOST_PYTHON=sys.executable, CALCHECK_RUN=args.calcheck_run)
    env.pop("PROJECT_DIR", None)
    runner = Runner(campaign=campaign, state_dir=args.state_dir, repo_root=repo_root,
                    driver=os.path.join(repo_root, "experiments", "seed",
                                        "run_comparison_apptainer.sh"),
                    driver_env=env, max_wait_sec=args.max_wait_sec, experiment=args.experiment,
                    host_of=apptainer_backend.host_name, order=order, profile=args.profile,
                    driver_affinity=driver_affinity)

    def stop(signum, _frame):
        if runner.stop_requested:
            raise SystemExit(128 + signum)
        runner.stop_requested = True
        runner.log("stop requested: no new run starts; a running run is never paused and ends "
                   "on its own (a second signal exits now and leaves it running)")
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGUSR1, lambda signum, _frame: runner.on_time_limit_signal(signum))
    runner.log(f"campaign {campaign['campaign_id']}, profile {args.profile}, order "
               f"{runner.order['sha256']} ({runner.order['entry_count']} entries), state "
               f"{args.state_dir}, window policy {runner.window_policy['name']} of "
               f"{runner.window_policy['host']}")
    return runner.run()


if __name__ == "__main__":
    sys.exit(main())
