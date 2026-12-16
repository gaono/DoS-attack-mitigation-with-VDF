#!/usr/bin/env python3
"""In-container calibration check (section E of
docs/reference/seed-feasibility.md; owner decisions
D-9 and D-12).

The pinned records (the campaign manifest's arms, F-02) name the host and core they were
measured on. This check measures the same three
quantities inside the SEED nodes, on the cores a comparison run uses (D-2 layout), with the
records' own sampling functions, and compares each with its host reference:

  VDF       evaluate_vdf(N, x, T), T the base_t of the VDF reference the manifest pins
            (arms.vdf; C1, 2026-11-10: no constant T), fresh x per sample, verified rows
            only (calibrate_pow_vs_vdf.vdf_input / vdf_sample; against that reference's
            mean; a cell measured at another T fails)
  Hashcash  the solver job loop at batch 512, 1 worker, 2^20 attempts per sample
            (run_hash_rate.take_sample); r = attempts / mean wall, against the record's
            r_hash_per_s (D1 estimator "attempts-per-mean-wall")
  Equi-X    compiled HashX, 1 worker, the probe's nonce stream, 200 native solves per
            sample (pow_equix_probe.measure_r_sol); r = mean of the per-sample rates,
            against the record's in-process probe mean (r_sol_stats.probe_in_process.mean,
            the same estimator); the record's fitted r_sol_per_s is reported as well

5 warm-up and 30 measured samples each. A cell (node, condition) passes when every
quantity has |ratio - 1| <= 5 %, the bootstrap 95 % CI of the ratio inside [0.93, 1.07]
and no CPU throttling (cpu.stat nr_throttled unchanged), and for each PoW backend the
equal-time ratio (PoW speed ratio / VDF speed ratio, same cell) is within +-3 %.

Per host (docs/plan_multihost.md C6): the server and every legit and attacker host of the
campaign manifest's map are measured, each on its map cpu (an attacker host on its first
cpu), idle (nothing else busy) and loaded. Under load every attacker host's cpus are busy;
an attacker host is measured loaded with every other attacker cpu busy. Raw files are named
by node, condition and core.

CAL-4 (the readiness audit of 2026-10-18; owner, 2026-10-19): one cpu at a time, idle, loaded
under a load of its own and idle again (idle_after), so the three are consecutive. The drift,
idle_after/idle per quantity (speed ratios), must stay within the equal-time bound, +-3 %;
outside it, or with either idle cell missing, the check fails (CALCHECK_DRIFT_FAILED), as a
failed gate or load does. The gate is the first idle cells.

F-LOAD (the readiness audit of 2026-10-16, CAL-3; owner, 2026-10-17): "a failed or missing
load worker must make the affected loaded cell fail explicitly, never count as loaded". Every
load worker pins itself and reports the affinity it got; the loader reports when every
worker has started and when every worker has ended, and exits 1 unless each ran pinned to
exactly its cpu until the stop file appeared. The agents relay both reports, the
orchestration keeps them per loaded cell (--loads), and the analysis checks each loaded
cell's load against the plan (load_plan). A loaded cell with a failed or missing worker on a
planned cpu is load_failed: it fails, carries no measured value, and its confound row fails.
The gate (the idle cells) does not change, but the whole check fails (owner, 2026-10-18):
overall FAIL with the reason CALCHECK_LOAD_FAILED in fail_reasons, exit status 1, so the
driver writes CALCHECK_FAIL, no CALCHECK_PASS can exist when a planned load did not run, and
no run binds to the check. A failed gate is named the same way (CALCHECK_GATE_FAILED).

The gate (owner decision D-A, extended per host by OD-7 on 2026-10-15): c_vdf defines equal
benign CLIENT time, so the check gates on the idle cell of every legit and attacker host.
The server-node cells and every loaded cell are measured and reported, never gating: the
server does not solve, and the load effect on PoW rates is reported as a result. (A loaded
cell's values never gate; a planned load that did not run fails the check: F-LOAD above.)

Revision R-1 (owner decision), in the owner's words: "D-2 already accepted that legit timing
is indicative only, because core 1 is shared with the routers, IX and the monitor by design.
The parallelism claim is measured on the attacker node." So an idle legit cell gated on its
three quantities only, its equal-time ratios reported. GATE-1 (owner, 2026-10-15) ends that
exemption, since the server map gives every legit host a core of its own: an idle legit
cell, like an idle attacker cell, gates on everything (the three quantities: ratio, CI,
throttling; and both equal-time ratios). This holds on every map: on the laptop's D-2 map
legit-1 shares core 1, so a laptop check is expected to fail the gate (laptop runs are
engineering-only).

The confound criterion (O10; OD-7, owner 2026-10-15): on every legit host's cpu and on the
server's, loaded/idle per quantity (speed ratios; 1 means no load effect) within the
equal-time bound, +-3 %. It is reported, and no PASS or FAIL of this check depends on it.
The owner's GO rule (2026-10-15): the campaign is GO only if every required legit cpu and the
server cpu pass the loaded/idle 3 % criterion; a failed check is kept and reported, never run
again merely to obtain a pass.

Clock regime (campaign fixes stage 8, F-26, owner 2026-11-07: "clock regime = cold, as the
campaign runs"; this check: owner, 2026-11-11, after job 647): the pinned references were
measured in the cold regime, an idle gap of steady_warmup.IDLE_GAP_S = 2 s before every timed
sample, and a back-to-back sample runs on a hot clock (job 647: the VDF at 0.29 of its
reference's time, Equi-X at 1.66 of its reference's rate, at 4000 MHz). So ``measure`` runs in
the regime SEED_CLOCK_REGIME names (default cold, as every run node's), through the records'
own tools' functions: steady_warmup.maybe_warm_up before each quantity's first sample and
steady_warmup.sample_gap before every timed sample, warm-up samples included (the probe's
measure_r_sol calls it itself). Each raw cell records its regime, the gap and the warm-up
evidence. ``analyze`` fails the whole check with CALCHECK_REGIME_MISMATCH when a measured cell
has no recorded regime, a regime other than the campaign manifest's pinned clock_regime (the
default regime when the manifest pins none), a cold cell whose quantity took less time than
its gaps, or a pinned reference whose in-node evidence records another regime. No criterion
and no reference changes with the regime.

Host clock (owner, 2026-11-11: "before the timed samples, check that the host clock is
stable. If it is in the slow state, wait and re-check before you measure"): the L40 was seen
twice (2026-11-11 12:30-13:35 and 17:37-17:41 UTC) with busy cpus held at about 1400-1600 MHz,
below their 2100 MHz base, instead of 4000 MHz. Before each quantity ``measure`` runs
host_clock_wait on its cpu: a busy loop of HOST_CLOCK_PROBE_S with the cpu's /proc/cpuinfo
"cpu MHz" read every HOST_CLOCK_SAMPLE_S; the clock is slow when the median of the last
HOST_CLOCK_WINDOW_S of readings is under HOST_CLOCK_SLOW_FRACTION of the cpu's base frequency
(half its bogomips). While slow it sleeps HOST_CLOCK_RECHECK_S and probes again; after
HOST_CLOCK_MAX_WAIT_S it exits with CALCHECK_HOST_CLOCK_SLOW and measures nothing (a transient
host state: the check is run again). Every probe is kept in the raw cell. The regime's own
warm-up and gaps follow the probe, so the timed samples start as the references' did.

Owner, 2026-11-12 ("If any slow reading shows up during a calibration run, throw that run away
and repeat it. Never accept values measured in the slow state"): a probe before the samples
does not see a slow state that starts during them. So (a) ``measure`` probes again after each
quantity's samples (host_clock_after): slow there exits with CALCHECK_HOST_CLOCK_SLOW and the
cell is not written; (b) every sample row records its time (utc) and the cpu's "cpu MHz" right
after the sample, outside the timed region (mhz_after); (c) ``analyze`` fails the whole check
with CALCHECK_HOST_CLOCK_FAILED (host_clock_problems) unless, for every quantity of every
measured cell, the probe before and the probe after are "stable" ("unavailable" is no evidence
and fails), and, for the quantities of HOST_CLOCK_SAMPLE_JUDGED, the median of every
HOST_CLOCK_SAMPLE_WINDOW consecutive per-sample readings (warm-up samples included) is at least
the probe's threshold, the probe's own statistic (a median of 5 readings on the busy cpu) and
bound. Only Equi-X is judged per sample: one sample is about a second of work, far past the
cpu's wake-up ramp (0.1-0.2 s from the idle gap); a VDF sample ends inside that ramp, so its
reading is recorded and not judged, and the two probes bracket its quantity. No measured value,
reference or ratio criterion changes.

Subcommands:
  measure      one node's three measurements on one core (run inside a node)
  load         busy workers pinned to cores until a stop file appears, and their reports
               (inside a node)
  agent        a node's command loop: waits for <ctrl>/<node>.<seq>.cmd.json files
  orchestrate  the host side: idle, loaded and idle again, one cpu of the map at a time, and
               the load evidence
  analyze      ratios, bootstrap CIs, the PASS/FAIL verdict, the loads and the confound (host)

The hosts and cpus come from the driver, from the run's map: --server-core CPU,
--legit-core HOST=CPU and --attacker-cores HOST=CPUS (repeatable; a value without HOST= is
legit-1's or attacker-1's, the 1+1 layout).

Throttle evidence (owner, 2026-10-30, for the Apptainer backend): by default a cell's
throttling is the node's own /sys/fs/cgroup/cpu.stat, read inside the node before and after
each quantity (Docker gives every node its cgroup namespace). An Apptainer node has none: its
/sys/fs/cgroup is the host's root. There the driver runs ``orchestrate --node-scope
NODE=CGROUP`` (every node's scope, under --cgroup-root), which reads on the host, before and
after every measurement, the scope's own nr_throttled (its cpu controller is on: CPUWeight)
and cpu.max of the scope and of every ancestor below the root, into --throttle-log; and
``analyze --throttle-evidence host-scope --throttle-log`` judges each quantity of a cell on
that: nr_throttled unchanged over the cell and every cpu.max "max". Missing evidence fails.
"""

import argparse
import csv
import hashlib
import json
import os
import pathlib
import random
import select
import statistics
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
SEED_LIB = HERE.parent / "lib"                 # seed_arms, imported by name
SAMPLES, WARMUP = 30, 5
HASHCASH_ATTEMPTS = 1 << 20
HASHCASH_BATCH = 512
EQUIX_SOLVES_PER_SAMPLE = 200
RATIO_BOUND = 0.05
CI_BOUNDS = (0.93, 1.07)
EQUAL_TIME_BOUND = 0.03
BOOTSTRAP_B = 10000
BOOTSTRAP_SEED = 20261006
PARAMS_REL = "data/vdf_params.txt"
CAMPAIGN_MANIFEST_REL = "experiments/seed/campaign_manifest.json"
QUANTITIES = ("vdf", "hashcash", "equix")   # every known quantity; a check measures quantities()
SERVER_NODE = "vdf-server"
# CAL-4 (owner, 2026-10-19): every cpu is measured idle, loaded and idle again (idle_after)
CONDITIONS = ("idle", "loaded", "idle_after")
# D-A per host (OD-7): every idle legit and attacker cell gates; what each must pass (GATE-1,
# owner 2026-10-15: legit cells too gate on equal time, R-1's exemption ended)
GATE_CRITERIA_BY_ROLE = {"attacker": "quantities+equal_time", "legit": "quantities+equal_time"}
# O10 (OD-7): loaded/idle on legit and server cpus, reported; the campaign is GO only if every
# one passes (the owner's GO rule, applied by the owner)
CONFOUND_BOUND = EQUAL_TIME_BOUND
# CAL-4 (owner, 2026-10-19): a cpu's idle speed after its loaded measurement over before, per
# quantity, within the existing 3 % bound; outside it the whole check fails
DRIFT_BOUND = EQUAL_TIME_BOUND
GO_RULE = (f"the owner's GO rule (2026-10-15): the campaign is GO only if every required legit "
           f"cpu and the server cpu pass the loaded/idle criterion (within "
           f"+-{CONFOUND_BOUND:.0%}); no PASS or FAIL of this check depends on it")
DEFAULT_LEGIT_CORE, DEFAULT_ATTACKER_CORES = "legit-1=1", "attacker-1=2,3,4,5"   # D-2
LOAD_REPORT_TIMEOUT_S = 60.0    # F-LOAD: the loader reports its pinned workers within this
# Host clock (owner, 2026-11-11): the probe before each quantity's timed samples
HOST_CLOCK_PROBE_S = 5.0        # busy time on the measured cpu per probe
HOST_CLOCK_WINDOW_S = 1.0       # the readings judged: the last second of the probe
HOST_CLOCK_SAMPLE_S = 0.25      # one "cpu MHz" reading every 0.25 s (steady_warmup.SAMPLE_S)
HOST_CLOCK_SLOW_FRACTION = 0.9  # slow: the busy cpu under 90 % of its base frequency
HOST_CLOCK_RECHECK_S = 60.0     # idle wait before the next probe while slow
HOST_CLOCK_MAX_WAIT_S = 600.0   # still slow after this: CALCHECK_HOST_CLOCK_SLOW, no measurement
# owner, 2026-11-12: the per-sample "cpu MHz" readings judged together, as the probe judges its
# window (the median of the 5 readings of its last second), and the quantities whose samples
# are long enough for the reading to be past the wake-up ramp
HOST_CLOCK_SAMPLE_WINDOW = 5
HOST_CLOCK_SAMPLE_JUDGED = ("equix",)
HOST_CLOCK_CONSTANTS = {"probe_s": HOST_CLOCK_PROBE_S, "window_s": HOST_CLOCK_WINDOW_S,
                        "sample_s": HOST_CLOCK_SAMPLE_S,
                        "slow_fraction": HOST_CLOCK_SLOW_FRACTION,
                        "recheck_s": HOST_CLOCK_RECHECK_S, "max_wait_s": HOST_CLOCK_MAX_WAIT_S,
                        "source": "/proc/cpuinfo cpu MHz; base = bogomips / 2"}


def _repo_path():
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))


def _nr_throttled():
    try:
        with open("/sys/fs/cgroup/cpu.stat") as fh:
            for line in fh:
                key, _, value = line.partition(" ")
                if key == "nr_throttled":
                    return int(value)
    except OSError:
        pass
    return None


def scope_throttle(cgroup_root, cgroup):
    """Host side, --node-scope: {"cgroup", "nr_throttled", "cpu_max"} of a node scope: its own
    cpu.stat nr_throttled (None when unreadable) and the cpu.max of the scope and of every
    ancestor below the root ({cgroup path: text, None when unreadable})."""
    out = {"cgroup": cgroup, "nr_throttled": None, "cpu_max": {}}
    parts = [p for p in cgroup.strip("/").split("/") if p]
    try:
        with open(os.path.join(cgroup_root, *parts, "cpu.stat")) as fh:
            for line in fh:
                key, _, value = line.partition(" ")
                if key == "nr_throttled":
                    out["nr_throttled"] = int(value)
    except (OSError, ValueError):
        pass
    for i in range(len(parts), 0, -1):
        try:
            with open(os.path.join(cgroup_root, *parts[:i], "cpu.max")) as fh:
                out["cpu_max"]["/" + "/".join(parts[:i])] = fh.read().strip()
        except OSError:
            out["cpu_max"]["/" + "/".join(parts[:i])] = None
    return out


def host_throttle(entry):
    """One cell's host-side throttle evidence (a --throttle-log entry): the scope's
    nr_throttled change over the cell (None without both readings) and whether every cpu.max
    read before and after was unlimited ("max ...")."""
    before = entry.get("before") if isinstance(entry, dict) else None
    after = entry.get("after") if isinstance(entry, dict) else None
    if not isinstance(before, dict) or not isinstance(after, dict):
        return {"cgroup": None, "nr_throttled_delta": None, "cpu_max_unlimited": False}
    counts = before.get("nr_throttled"), after.get("nr_throttled")
    delta = counts[1] - counts[0] if all(type(c) is int for c in counts) else None
    maxes = [v for side in (before, after) for v in (side.get("cpu_max") or {}).values()]
    unlimited = bool(maxes) and all(isinstance(v, str) and v.split()[:1] == ["max"]
                                    for v in maxes)
    return {"cgroup": before.get("cgroup"), "nr_throttled_delta": delta,
            "cpu_max_unlimited": unlimited}


def _core_mhz(core):
    try:
        with open("/proc/cpuinfo") as fh:
            current = None
            for line in fh:
                if line.startswith("processor"):
                    current = int(line.split(":")[1])
                elif line.startswith("cpu MHz") and current == core:
                    return float(line.split(":")[1])
    except (OSError, ValueError):
        pass
    return None


def _pin(core):
    os.sched_setaffinity(0, {core})
    actual = sorted(os.sched_getaffinity(0))
    if actual != [core]:
        raise SystemExit(f"affinity is {actual}, wanted [{core}]")
    return actual


# --- clock regime and host clock (owner, 2026-11-11) -------------------------------------

def _steady_warmup():
    """steady_warmup (this directory), imported by name as the records' sampling tools import
    it: the check and they share one module, one regime and one gap."""
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import steady_warmup
    return steady_warmup


def _core_base_mhz(core):
    """The cpu's base (TSC) frequency in MHz: half its /proc/cpuinfo bogomips (x86; the L40:
    4200.00 on all 128 cpus, base 2100 MHz). None when unreadable."""
    try:
        with open("/proc/cpuinfo") as fh:
            current = None
            for line in fh:
                if line.startswith("processor"):
                    current = int(line.split(":")[1])
                elif line.lower().startswith("bogomips") and current == core:
                    return float(line.split(":")[1]) / 2.0
    except (OSError, ValueError):
        pass
    return None


def host_clock_probe(core, *, clock=time.monotonic, mhz=None, base=None):
    """One probe of the host clock on ``core`` (this process is pinned to it): a busy loop of
    HOST_CLOCK_PROBE_S, the cpu's "cpu MHz" read every HOST_CLOCK_SAMPLE_S. "stable" when the
    median of the last HOST_CLOCK_WINDOW_S of readings is at least HOST_CLOCK_SLOW_FRACTION of
    the cpu's base frequency; "slow" under it; "unavailable" when a figure cannot be read."""
    read = mhz or _core_mhz
    base_mhz = (base or _core_base_mhz)(core)
    samples, t0, k = [], clock(), 0
    while True:
        t = clock() - t0
        if t >= k * HOST_CLOCK_SAMPLE_S:
            samples.append({"t": round(t, 3), "mhz": read(core)})
            k += 1
        if t >= HOST_CLOCK_PROBE_S:
            break
    window = [s["mhz"] for s in samples if s["t"] >= HOST_CLOCK_PROBE_S - HOST_CLOCK_WINDOW_S]
    out = {"core": core, "base_mhz": base_mhz, "busy_mhz": None, "threshold_mhz": None,
           "samples": samples}
    if base_mhz is None or not window or any(v is None for v in window):
        out["state"] = "unavailable"
        return out
    out["busy_mhz"] = statistics.median(window)
    out["threshold_mhz"] = HOST_CLOCK_SLOW_FRACTION * base_mhz
    out["state"] = "stable" if out["busy_mhz"] >= out["threshold_mhz"] else "slow"
    return out


def host_clock_wait(core, *, probe=host_clock_probe, sleep=time.sleep, clock=time.monotonic):
    """Owner, 2026-11-11: "before the timed samples, check that the host clock is stable. If
    it is in the slow state, wait and re-check before you measure." Probes ``core``; while the
    probe says slow, sleeps HOST_CLOCK_RECHECK_S and probes again; still slow after
    HOST_CLOCK_MAX_WAIT_S: SystemExit naming CALCHECK_HOST_CLOCK_SLOW (nothing is measured).
    Returns the evidence: the final state, the seconds waited and every probe."""
    probes, t0 = [], clock()
    while True:
        p = dict(probe(core), utc=_utc())
        probes.append(p)
        waited = clock() - t0
        if p["state"] != "slow":
            return {"state": p["state"], "waited_s": round(waited, 3), "probes": probes,
                    "constants": dict(HOST_CLOCK_CONSTANTS)}
        if waited + HOST_CLOCK_RECHECK_S > HOST_CLOCK_MAX_WAIT_S:
            raise SystemExit(
                f"CALCHECK_HOST_CLOCK_SLOW: cpu {core} busy at {p['busy_mhz']:.0f} MHz, under "
                f"{p['threshold_mhz']:.0f} MHz ({HOST_CLOCK_SLOW_FRACTION:.0%} of its base "
                f"{p['base_mhz']:.0f} MHz) in {len(probes)} probes over {waited:.0f} s: the "
                f"host clock is in the slow state, nothing was measured (transient: run the "
                f"check again)")
        print(f"[calcheck] host clock slow on cpu {core}: busy at {p['busy_mhz']:.0f} MHz, "
              f"under {p['threshold_mhz']:.0f} MHz; waiting {HOST_CLOCK_RECHECK_S:.0f} s "
              f"(probe {len(probes)})", file=sys.stderr, flush=True)
        sleep(HOST_CLOCK_RECHECK_S)


def host_clock_after(core, what="", *, probe=host_clock_probe):
    """Owner, 2026-11-12: one probe of ``core`` right after a quantity's samples (``what``
    names them). Slow: SystemExit naming CALCHECK_HOST_CLOCK_SLOW, so the cell is not written
    (the samples were taken in or next to the slow state). Otherwise the evidence, as
    host_clock_wait's; "unavailable" is recorded and fails in ``analyze``."""
    p = dict(probe(core), utc=_utc())
    if p["state"] == "slow":
        raise SystemExit(
            f"CALCHECK_HOST_CLOCK_SLOW: cpu {core} busy at {p['busy_mhz']:.0f} MHz, under "
            f"{p['threshold_mhz']:.0f} MHz ({HOST_CLOCK_SLOW_FRACTION:.0%} of its base "
            f"{p['base_mhz']:.0f} MHz) right after the samples of {what or 'a quantity'}: the "
            f"host clock went into the slow state during them, so they are discarded and the "
            f"cell is not written (transient: run the check again)")
    return {"state": p["state"], "probes": [p], "constants": dict(HOST_CLOCK_CONSTANTS)}


# --- measurements (inside a node) ------------------------------------------------------

def measure_vdf(n, t, core=None):
    """``n`` VDF samples at T = ``t`` (C1: the pinned VDF reference's base_t). Before every
    sample the regime's gap, where the reference's tool takes it (calibrate_pow_vs_vdf: the
    gap, then the fresh input, then the timed evaluation); each row records it, and, after the
    sample and its verification (outside every timed region), the time and ``core``'s "cpu
    MHz" (owner, 2026-11-12)."""
    _repo_path()
    from experiments.scripts.pow_equix import calibrate_pow_vs_vdf as cal
    gap = _steady_warmup().sample_gap
    N, g = cal.read_params(REPO_ROOT / PARAMS_REL)
    rows = []
    for i in range(n):
        slept = gap()                # cold regime: 2 s idle before the timed sample
        x, _input_id = cal.vdf_input(N, g, True)
        eval_s, proof_s, _total, y, pi = cal.vdf_sample(N, x, t)
        ok = cal.vdf_lib.verify_wesolowski_proof(N, x, t, y, pi)
        rows.append({"index": i, "eval_s": eval_s, "proof_s": proof_s, "verified": bool(ok),
                     "gap_s": slept, "utc": _utc(),
                     "mhz_after": None if core is None else _core_mhz(core)})
    return rows


def measure_hashcash(n, core):
    _repo_path()
    from experiments.scripts.pow_calibration import run_hash_rate as rh
    gap = _steady_warmup().sample_gap
    rows = []
    for i in range(n):
        slept = gap()                # cold regime: 2 s idle before the timed sample
        s = rh.take_sample(i, "sample", HASHCASH_ATTEMPTS, frozenset({core}),
                           batch_size=HASHCASH_BATCH)
        rows.append({"index": i, "wall_s": s["wall_s"], "hashes_per_s": s["hashes_per_s"],
                     "cpu_s": s["cpu_s"], "validity": s["validity"], "gap_s": slept,
                     "utc": _utc(), "mhz_after": _core_mhz(core)})
    return rows


def measure_equix(n, core=None):
    """``n`` probe samples (pow_equix_probe.measure_r_sol, the record's own sampling function,
    which takes the regime's gap before every sample itself: steady_warmup.sample_gap). The
    function hands every finished sample to its writer, after the sample's timed region: there
    each row gets its time, its wall time and ``core``'s "cpu MHz" (owner, 2026-11-12)."""
    _repo_path()
    sys.path.insert(0, str(REPO_ROOT / "experiments" / "scripts" / "pow_equix"))
    import pow_equix_probe as probe
    from src.pow.backends.equix import backend as eb, native
    path, source, _tried = eb.resolve_library_path()
    adapter = native.NativeAdapter()
    adapter.load(path)
    handle = probe.alloc(adapter, native.EQUIX_CTX_SOLVE | native.mode_flags("compiled"))

    seen = []

    class _Sink:
        def writerow(self, row):         # one call per sample, right after its timed region
            seen.append({"utc": _utc(), "mhz_after": None if core is None else _core_mhz(core),
                         "wall_s": float(row[6])})
    try:
        rates, _ms, per_solve, zeros = probe.measure_r_sol(
            adapter, handle, n, EQUIX_SOLVES_PER_SAMPLE, _Sink(), [], 0)
    finally:
        adapter.free(handle)
    ident = adapter.identity()
    if len(seen) != len(rates):          # the sampling function's contract: a row per sample
        raise SystemExit(f"measure_r_sol wrote {len(seen)} rows for {len(rates)} samples")
    rows = [{"index": i, "sol_per_s": r, **seen[i]} for i, r in enumerate(rates)]
    return rows, {"library_path": ident["library_path"], "library_path_source": source,
                  "so_sha256": ident["so_sha256"], "cpu_features": ident["cpu_features"],
                  "zero_solution_returns": zeros, "native_solves": len(per_solve)}


def _seed_arms():
    if SEED_LIB.is_dir() and str(SEED_LIB) not in sys.path:
        sys.path.insert(0, str(SEED_LIB))
    import seed_arms
    return seed_arms


def _campaign():
    """The campaign manifest (the one place this tool reads it)."""
    return _seed_arms().load_campaign_manifest_file(str(REPO_ROOT / CAMPAIGN_MANIFEST_REL))


def campaign_references():
    """F-02: the records and the VDF reference the campaign manifest pins (paths, sha256,
    ids, Equi-X hashx mode): the only source of record identity, never a constant here.
    B3 (owner, 2026-11-10): one entry per PoW arm the manifest has (seed_arms.campaign_pow_arms;
    Equi-X only since Hashcash was dropped), listed under "_pow_arms"."""
    campaign = _campaign()
    arms = campaign["arms"]
    pow_arms = _seed_arms().campaign_pow_arms(campaign)
    if not pow_arms:
        raise SystemExit(f"{CAMPAIGN_MANIFEST_REL}: the campaign manifest has no PoW arm to check")
    refs = {arm: {"path": arms[arm]["record_path"], "sha256": arms[arm]["record_sha256"],
                  "calibration_id": arms[arm]["calibration_id"]} for arm in pow_arms}
    refs["vdf_reference"] = {"path": arms["vdf"]["reference_path"],
                             "sha256": arms["vdf"]["reference_sha256"],
                             "reference_id": arms["vdf"]["reference_id"]}
    refs["_pow_arms"] = pow_arms
    if "equix" in pow_arms:
        refs["_equix_hashx_mode"] = arms["equix"]["hashx_mode"]
    return refs


def vdf_reference_base_t(refs=None):
    """C1 (2026-11-10): the T the check measures the VDF at, the base_t of the VDF reference
    the campaign manifest pins (arms.vdf), so the measured mean and the reference's mean are
    of the same T."""
    refs = refs or campaign_references()
    doc = json.loads((REPO_ROOT / refs["vdf_reference"]["path"]).read_text())
    base_t = doc.get("base_t")
    if not isinstance(base_t, int) or isinstance(base_t, bool) or base_t <= 0:
        raise SystemExit(f"{refs['vdf_reference']['path']}: the VDF reference has no positive "
                         f"integer base_t ({base_t!r})")
    return base_t


def quantities(pow_arms):
    """B3: the quantities a check measures and judges: the VDF and the manifest's PoW arms."""
    return ("vdf", *pow_arms)


def load_records():
    """The manifest's frozen PoW records, loaded without the test flag (decision: frozen
    records only)."""
    _repo_path()
    from src.pow.backends import get_backend
    from src.pow.calibration import load_calibration
    refs = campaign_references()
    out = {}
    for name in refs["_pow_arms"]:
        rel = refs[name]["path"]
        opts = {"hashx_mode": refs["_equix_hashx_mode"]} if name == "equix" else {}
        backend = get_backend(name, role="server", **opts)
        record = load_calibration(str(REPO_ROOT / rel), backend=backend)
        out[name] = {"calibration_id": record.calibration_id, "loaded_without_test_flag": True}
        close = getattr(backend, "close", None)
        if close:
            close()
    return out


def cmd_measure(args):
    affinity = _pin(args.core)
    out = {"node": args.node, "condition": args.condition, "core": args.core,
           "affinity": affinity, "samples": args.samples, "warmup": args.warmup,
           "python": sys.version.split()[0], "utc_start": _utc()}
    # the clock regime (owner, 2026-11-11): SEED_CLOCK_REGIME, default cold, an unknown value
    # fails. SEED_STEADY_WARMUP names this cell's warm-up evidence, which is what makes the
    # sampling tools' sample_gap take the gap (it does nothing without the variable)
    sw = _steady_warmup()
    regime = sw.regime()
    evidence = pathlib.Path(f"{args.out}.warmup.jsonl")
    evidence.unlink(missing_ok=True)
    previous = os.environ.get(sw.ENV)
    os.environ[sw.ENV] = str(evidence)
    try:
        return _measure_cell(args, out, sw, regime, evidence)
    finally:                    # a caller inside one process keeps its own environment
        if previous is None:
            os.environ.pop(sw.ENV, None)
        else:
            os.environ[sw.ENV] = previous


def _measure_cell(args, out, sw, regime, evidence):
    """cmd_measure with the regime's environment set: the cell's quantities and its file."""
    out["clock_regime"] = {"regime": regime,
                           "gap_s": sw.IDLE_GAP_S if regime == "cold" else 0.0,
                           "regime_env": os.environ.get(sw.REGIME_ENV),
                           "warmup_evidence": evidence.name}
    try:
        import Crypto
        out["pycryptodome"] = Crypto.__version__
    except ImportError:
        out["pycryptodome"] = None
    out["records"] = load_records()
    out["quantities"] = list(quantities(tuple(out["records"])))
    vdf_t = vdf_reference_base_t()                       # C1: the reference's T
    total = args.samples + args.warmup
    for name in out["quantities"]:
        # the host clock first (slow: wait and probe again, or exit and measure nothing), then
        # the regime's warm-up (cold: the idle gap), as the records' tools start
        host_clock = host_clock_wait(args.core)
        warm = sw.maybe_warm_up(f"calcheck {args.node} {args.condition} {name}", [args.core])
        before = {"nr_throttled": _nr_throttled(), "mhz": _core_mhz(args.core),
                  "t": time.monotonic()}
        if name == "vdf":
            rows, extra = measure_vdf(total, vdf_t, core=args.core), {"t": vdf_t}
        elif name == "hashcash":
            rows, extra = measure_hashcash(total, args.core), {}
        else:
            rows, extra = measure_equix(total, core=args.core)
        after = {"nr_throttled": _nr_throttled(), "mhz": _core_mhz(args.core),
                 "t": time.monotonic()}
        # owner, 2026-11-12: the host clock again, after the samples (slow: exit, no cell)
        clock_after = host_clock_after(args.core, f"{args.node} {args.condition} {name}")
        out[name] = {"warmup_rows": rows[:args.warmup], "rows": rows[args.warmup:],
                     "before": before, "after": after, "host_clock": host_clock,
                     "host_clock_after": clock_after, "regime_warmup": warm, **extra}
    out["utc_end"] = _utc()
    pathlib.Path(args.out).write_text(json.dumps(out, indent=1))
    return 0


def _utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def cmd_load(args):
    """F-LOAD: one busy worker pinned to each cpu of --cores until the stop file appears, and
    a report of each. Every worker pins itself and reports the affinity it got (or the
    error). The loader prints one JSON line when every worker has reported (phase
    "started") and one when every worker has ended (phase "ended": each one's exit status,
    and whether it ended before the stop file appeared). It exits 1 unless every worker ran
    pinned to exactly its cpu until the stop file appeared."""
    cores = [int(c) for c in args.cores.split(",") if c != ""]
    workers = []
    for core in cores:
        worker = {"core": core, "pid": None, "affinity": None, "error": None}
        workers.append(worker)
        read_end, write_end = os.pipe()
        try:
            pid = os.fork()
        except OSError as exc:
            os.close(read_end)
            os.close(write_end)
            worker["error"] = f"fork: {type(exc).__name__}: {exc}"
            continue
        if pid == 0:                    # the worker: never returns into the loader
            code = 4
            try:
                os.close(read_end)
                try:
                    os.sched_setaffinity(0, {core})
                    report = {"affinity": sorted(os.sched_getaffinity(0)), "error": None}
                except OSError as exc:
                    report = {"affinity": None, "error": f"{type(exc).__name__}: {exc}"}
                os.write(write_end, json.dumps(report).encode())
                os.close(write_end)
                code = 3
                if report["affinity"] == [core]:
                    block = os.urandom(40)
                    while not os.path.exists(args.stop_file):
                        for _ in range(1 << 15):
                            block = hashlib.sha256(block).digest() + block[:8]
                    code = 0
            finally:
                os._exit(code)
        os.close(write_end)
        worker["pid"] = pid
        with os.fdopen(read_end) as fh:
            text = fh.read()
        try:
            report = json.loads(text)
            worker.update(affinity=report["affinity"], error=report["error"])
        except (ValueError, KeyError, TypeError):
            worker["error"] = f"no report from the worker ({text[:200]!r})"
    for worker in workers:
        worker["pinned"] = worker["affinity"] == [worker["core"]]
    print(json.dumps({"phase": "started", "cores": cores, "workers": workers}), flush=True)
    running = {w["pid"]: w for w in workers if w["pid"] is not None}
    for worker in workers:
        worker.update(exit=None, before_stop=None)
    while running:
        pid, status = os.wait()
        worker = running.pop(pid, None)
        if worker is not None:
            worker.update(exit=os.waitstatus_to_exitcode(status),
                          before_stop=not os.path.exists(args.stop_file))
    ok = all(w["pinned"] and w["exit"] == 0 and w["before_stop"] is False for w in workers)
    print(json.dumps({"phase": "ended", "cores": cores, "workers": workers, "ok": ok}),
          flush=True)
    return 0 if ok else 1


# --- the node agent and the host orchestration -----------------------------------------

def _write_atomic(path, text):
    """Write ``text`` so that a reader polling for ``path`` never sees it half written: a
    temporary file in the same directory, then os.replace (atomic on one filesystem, the
    bind mount included). The handshake files are polled from the other side of the mount."""
    path = pathlib.Path(path)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def _read_handshake(path, timeout=10.0):
    """The JSON of a handshake file, read again while it does not parse yet (a writer that
    is not atomic may still be writing it); ValueError after ``timeout`` seconds."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return json.loads(path.read_text())
        except ValueError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)


def _load_report(text, phase, why):
    """F-LOAD: the loader's ``phase`` report, its last JSON line in ``text``, or an error
    record saying ``why`` there is none."""
    lines = [line for line in (text or "").splitlines() if line.strip()]
    try:
        report = json.loads(lines[-1])
    except (IndexError, ValueError):
        report = None
    if isinstance(report, dict) and report.get("phase") == phase:
        return report
    return {"phase": phase, "error": f"no {phase} report from the loader ({why}; its output: "
                                     f"{(text or '')[-300:]!r})"}


def cmd_agent(args):
    ctrl, raw = pathlib.Path(args.ctrl), pathlib.Path(args.raw)
    raw.mkdir(parents=True, exist_ok=True)
    _write_atomic(ctrl / f"{args.node}.ready.json", json.dumps(
        {"node": args.node, "affinity": sorted(os.sched_getaffinity(0)), "utc": _utc()}))
    seq, loader = 1, None
    while True:
        cmd_path = ctrl / f"{args.node}.{seq:03d}.cmd.json"
        if not cmd_path.exists():
            time.sleep(0.2)
            continue
        cmd = _read_handshake(cmd_path)
        done = {"seq": seq, "op": cmd["op"], "utc_start": _utc()}
        try:
            if cmd["op"] == "measure":
                out = raw / raw_name(args.node, cmd["condition"], cmd["core"])
                r = subprocess.run([sys.executable, __file__, "measure", "--node", args.node,
                                    "--condition", cmd["condition"], "--core", str(cmd["core"]),
                                    "--out", str(out), "--samples", str(args.samples),
                                    "--warmup", str(args.warmup)],
                                   capture_output=True, text=True)
                done.update(returncode=r.returncode, stderr=r.stderr[-4000:], out=str(out))
            elif cmd["op"] == "load_start":
                stop = raw / f"{args.node}-load-{seq}.stop"
                proc = subprocess.Popen([sys.executable, __file__, "load", "--cores",
                                         cmd["cores"], "--stop-file", str(stop)],
                                        stdout=subprocess.PIPE, text=True)
                loader = (proc, stop)
                # F-LOAD: the loader's report once every worker is pinned or has failed. A
                # failed worker fails the cells measured under this load (analyze), never
                # this command, which would end the whole check
                ready = select.select([proc.stdout], [], [], LOAD_REPORT_TIMEOUT_S)[0]
                done.update(returncode=0, cores=cmd["cores"], load=_load_report(
                    proc.stdout.readline() if ready else "", "started",
                    f"waited {LOAD_REPORT_TIMEOUT_S:.0f} s; loader exit status {proc.poll()}"))
            elif cmd["op"] == "load_stop":
                proc, stop = loader
                stop.write_text("stop\n")
                out, _err = proc.communicate(timeout=60)
                done.update(returncode=0, loader_returncode=proc.returncode,
                            load=_load_report(out, "ended",
                                              f"loader exit status {proc.returncode}"))
                loader = None
            elif cmd["op"] == "exit":
                done.update(returncode=0)
            else:
                done.update(returncode=2, error=f"unknown op {cmd['op']!r}")
        except Exception as exc:  # reported to the host, never silent
            done.update(returncode=1, error=f"{type(exc).__name__}: {exc}")
        done["utc_end"] = _utc()
        _write_atomic(ctrl / f"{args.node}.{seq:03d}.done.json", json.dumps(done))
        if cmd["op"] == "exit":
            return 0
        seq += 1


class Orchestrator:
    def __init__(self, ctrl, timeout):
        self.ctrl, self.timeout, self.seq = pathlib.Path(ctrl), timeout, {}
        self.log = []

    def send(self, node, **cmd):
        seq = self.seq.get(node, 0) + 1
        self.seq[node] = seq
        _write_atomic(self.ctrl / f"{node}.{seq:03d}.cmd.json", json.dumps(cmd))
        done = self.ctrl / f"{node}.{seq:03d}.done.json"
        deadline = time.monotonic() + self.timeout
        while not done.exists():
            if time.monotonic() > deadline:
                raise SystemExit(f"calcheck: {node} did not finish {cmd} in {self.timeout}s")
            time.sleep(0.5)
        try:
            result = _read_handshake(done)
        except ValueError as exc:
            raise SystemExit(f"calcheck: {node}'s {done.name} is not JSON: {exc}") from exc
        self.log.append({"node": node, "cmd": cmd, "done": result})
        print(f"[calcheck] {node} {cmd} -> returncode {result.get('returncode')}", flush=True)
        if result.get("returncode") != 0:
            raise SystemExit(f"calcheck: {node} {cmd} failed: {result}")
        return result


def raw_name(node, condition, core):
    """A raw cell file: node, condition and core (a node measured on two cores keeps both)."""
    return f"{node}-{condition}-core{core}.json"


def _host_cpus(values, role, default):
    """{host: [cpu, ...]} of --legit-core / --attacker-cores values HOST=CPUS, in order; a
    value without HOST= is the 1+1 layout's <role>-1."""
    out = {}
    for value in values or [default]:
        host, sep, cpus = value.partition("=")
        if not sep:
            host, cpus = f"{role}-1", value
        try:
            out[host] = [int(c) for c in cpus.split(",") if c != ""]
        except ValueError:
            raise SystemExit(f"calcheck: {host}: {cpus!r} is not a list of cpus") from None
        if not out[host]:
            raise SystemExit(f"calcheck: {host} has no cpu")
    return out


def check_layout(args):
    """[(node, role, measuring cpu, cpus)] of the check, from the driver's map arguments:
    the server, every legit host, every attacker host (its first cpu measures, all load)."""
    legit = _host_cpus(args.legit_core, "legit", DEFAULT_LEGIT_CORE)
    attackers = _host_cpus(args.attacker_cores, "attacker", DEFAULT_ATTACKER_CORES)
    return ([(SERVER_NODE, "server", args.server_core, [args.server_core])]
            + [(h, "legit", cpus[0], cpus) for h, cpus in legit.items()]
            + [(h, "attacker", cpus[0], cpus) for h, cpus in attackers.items()])


def load_plan(layout):
    """The loaded condition (E8), in the order the orchestration runs it, as [(cells, busy)]:
    the cells [(node, core)] are measured while busy {attacker host: cpus} run load workers.
    First the server and every legit host, with every attacker host's cpus busy; then each
    attacker host on its first cpu, with every other attacker cpu busy. CAL-4: each cell of a
    group is measured idle, loaded under a load of its own and idle again. F-LOAD: the
    analysis checks each loaded cell's load against this plan."""
    attackers = [(node, core, cpus) for node, role, core, cpus in layout if role == "attacker"]
    first = [(node, core) for wanted in ("server", "legit")
             for node, role, core, _cpus in layout if role == wanted]
    plan = [(first, {node: list(cpus) for node, _core, cpus in attackers})]
    for node, core, _cpus in attackers:
        plan.append(([(node, core)], {other: [c for c in cpus if c != core]
                                      for other, _other_core, cpus in attackers}))
    return plan


def node_scopes(values, layout):
    """{node: cgroup} of --node-scope NODE=CGROUP values; every node of the layout needs one
    once any is given (host-side throttle evidence, the Apptainer backend)."""
    scopes = {}
    for value in values or ():
        node, sep, cgroup = value.partition("=")
        if not node or not sep or not cgroup.startswith("/") or node in scopes:
            raise SystemExit(f"calcheck: bad --node-scope {value!r}")
        scopes[node] = cgroup
    missing = [node for node, *_ in layout if scopes and node not in scopes]
    if missing:
        raise SystemExit(f"calcheck: no --node-scope for {', '.join(missing)}")
    return scopes


def cmd_orchestrate(args):
    ctrl = pathlib.Path(args.ctrl)
    layout = check_layout(args)
    scopes = node_scopes(args.node_scope, layout)
    if scopes and not args.throttle_log:
        raise SystemExit("calcheck: --node-scope needs --throttle-log")
    deadline = time.monotonic() + args.ready_timeout
    for node, *_ in layout:
        while not (ctrl / f"{node}.ready.json").exists():
            if time.monotonic() > deadline:
                raise SystemExit(f"calcheck: the {node} agent never became ready")
            time.sleep(0.5)
    o = Orchestrator(ctrl, args.step_timeout)
    loads, throttle = {}, {}

    def measure(node, condition, core):
        """One cell; with --node-scope, the node scope read on the host around it."""
        before = scope_throttle(args.cgroup_root, scopes[node]) if scopes else None
        o.send(node, op="measure", condition=condition, core=core)
        if scopes:
            throttle[f"{condition}/{node}"] = {
                "before": before, "after": scope_throttle(args.cgroup_root, scopes[node])}
    try:
        # CAL-4 (owner, 2026-10-19): one cpu at a time, idle (nothing else busy), loaded and
        # idle again, the loads of load_plan: the server and legit cells with every attacker
        # host's cpus busy, each attacker cell with every other attacker cpu busy. A load
        # settles before the loaded measurement and after its stop. F-LOAD: every loader's
        # started and ended reports are kept as the evidence of each cell's load
        for cells, busy in load_plan(layout):
            for node, core in cells:
                measure(node, "idle", core)
                started = {}
                for other, cpus in busy.items():
                    started[other] = o.send(other, op="load_start",
                                            cores=",".join(map(str, cpus)))
                time.sleep(args.settle)
                measure(node, "loaded", core)
                evidence = []
                for other, cpus in busy.items():
                    ended = o.send(other, op="load_stop")
                    evidence.append({"node": other, "cores": cpus,
                                     "started": started[other].get("load"),
                                     "ended": ended.get("load"),
                                     "loader_returncode": ended.get("loader_returncode")})
                loads[f"loaded/{node}"] = evidence
                time.sleep(args.settle)
                measure(node, "idle_after", core)
    finally:
        for node, *_ in layout:
            try:
                o.send(node, op="exit")
            except SystemExit as exc:
                print(exc, file=sys.stderr)
        pathlib.Path(args.log).write_text(json.dumps(o.log, indent=1))
        pathlib.Path(args.loads).write_text(json.dumps(loads, indent=1))
        if scopes:
            pathlib.Path(args.throttle_log).write_text(json.dumps(throttle, indent=1))
    return 0


# --- analysis (host) ----------------------------------------------------------------------

def references():
    """The reference values of the pinned records and VDF reference, and their identity
    (F-02: paths and sha256 as read, recorded in the result for the calibration binding)."""
    pinned = campaign_references()
    pow_arms = pinned["_pow_arms"]
    docs, identity = {}, {}
    for name in (*pow_arms, "vdf_reference"):
        ref = pinned[name]
        raw = (REPO_ROOT / ref["path"]).read_bytes()
        docs[name] = json.loads(raw)
        identity[name] = dict(ref, sha256=hashlib.sha256(raw).hexdigest())
    out = {"vdf_eval_mean_s": float(docs["vdf_reference"]["statistics"]["mean"]),
           "vdf_base_t": docs["vdf_reference"]["base_t"],     # C1: the T of that mean
           "pow_arms": list(pow_arms)}
    # mean solve times at the frozen work levels (the records' D1 / E8 validation), for the
    # derived, informational solve times only
    if "hashcash" in docs:
        hc = docs["hashcash"]
        out.update(hashcash_r_hash_per_s=float(hc["backend_payload"]["r_hash_per_s"]),
                   hashcash_mean_solve_ms=1000.0 * float(
                       hc["measurement"]["d1"]["validation"]["mean_solve_s"]))
    if "equix" in docs:
        eq = docs["equix"]
        out.update(equix_r_sol_probe_mean_per_s=float(
                       eq["backend_payload"]["r_sol_stats"]["probe_in_process"]["mean"]),
                   equix_r_sol_fitted_per_s=float(eq["backend_payload"]["r_sol_per_s"]),
                   equix_mean_solve_ms=1000.0 * float(
                       eq["measurement"]["equal_time"]["validation"]["stats"]["mean"]))
    out["reference_records"] = identity
    return out


def _dig(doc, *keys):
    """doc[k1][k2]..., None as soon as a level is no dict or has no such key."""
    for key in keys:
        if not isinstance(doc, dict):
            return None
        doc = doc.get(key)
    return doc


def in_node_regime(path):
    """The clock regime an in-node record's warm-up evidence shows (its steady_warmup
    entries): their one regime; None when the record has no entry (written before stage 8, or
    without a warm-up); a text naming the problem when it cannot be read or its entries
    disagree (which matches no regime)."""
    try:
        doc = json.loads(pathlib.Path(path).read_text())
    except (OSError, ValueError) as exc:
        return f"unreadable in-node record ({type(exc).__name__})"
    sw = _steady_warmup()
    entries = _dig(doc, "steady_warmup", "entries")
    found = sorted({str(e.get("regime") or ("steady" if e.get("schema") == sw.SCHEMA else None))
                    for e in entries if isinstance(e, dict)} - {"None"}) \
        if isinstance(entries, list) else []
    if not found:
        return None
    return found[0] if len(found) == 1 else "mixed regimes (" + ", ".join(found) + ")"


def clock_regimes():
    """Owner, 2026-11-11: the regime this check must be measured in and the regime of what it
    is compared with. "expected": the campaign manifest's pinned clock_regime (the regime
    every run records and the validator requires), steady_warmup's default when the manifest
    pins none. "references": per pinned reference, the in-node record it names for the
    estimator the check compares with (the VDF reference's source run; the Equi-X record's
    probe run) and the regime that record's warm-up evidence shows (None: no such evidence)."""
    sw = _steady_warmup()
    pinned = _dig(_campaign(), "pinned", "clock_regime", "value")
    refs = campaign_references()
    out = {"campaign": pinned, "expected": pinned or sw.DEFAULT_REGIME,
           "gap_s": sw.IDLE_GAP_S, "references": {}}
    vdf_path = REPO_ROOT / refs["vdf_reference"]["path"]
    named = {"vdf_reference": (vdf_path.parent, _dig(json.loads(vdf_path.read_text()),
                                                      "source", "in_node_record", "file"))}
    if "equix" in refs["_pow_arms"]:
        record = json.loads((REPO_ROOT / refs["equix"]["path"]).read_text())
        named["equix"] = (REPO_ROOT, _dig(record, "measurement", "raw_files", "probe_in_node",
                                          "path"))
    for name, (base, rel) in named.items():
        rel = rel if isinstance(rel, str) and rel else None
        out["references"][name] = {
            "in_node_record": rel, "regime": in_node_regime(base / rel) if rel else None}
    return out


def cell_regime_problems(data, qs, expected, gap_s):
    """Why a raw cell is not shown to be measured in the regime ``expected`` ([] when it is):
    no recorded regime or another one; in the cold regime, another gap than ``gap_s``, or a
    quantity whose samples (warm-up included) took less time than their gaps."""
    record = data.get("clock_regime")
    regime = record.get("regime") if isinstance(record, dict) else None
    if regime != expected:
        return [(f"measured in the regime {regime!r}" if regime else "no recorded clock regime")
                + f", not {expected!r}"]
    problems = []
    if regime == "cold":
        if record.get("gap_s") != gap_s:
            problems.append(f"a gap of {record.get('gap_s')!r} s, not {gap_s:g} s")
        for name in qs:
            q = data[name]
            n = len(q.get("rows") or []) + len(q.get("warmup_rows") or [])
            times = [_dig(q, edge, "t") for edge in ("before", "after")]
            if not all(isinstance(t, (int, float)) and not isinstance(t, bool) for t in times):
                problems.append(f"{name}: no times around its samples, so its gaps are not "
                                f"shown")
            elif times[1] - times[0] < n * gap_s:
                problems.append(f"{name}: {n} samples in {times[1] - times[0]:.1f} s, less than "
                                f"their {n} gaps of {gap_s:g} s")
    return problems


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def host_clock_evidence(data, name):
    """One quantity's host-clock evidence in a raw cell ``data``: (what the result reports,
    the problems). Owner, 2026-11-12: no value measured in the slow state is accepted, so the
    probe before and the probe after the samples must both be "stable" (an "unavailable"
    reading is no evidence), and for a quantity of HOST_CLOCK_SAMPLE_JUDGED the median of every
    HOST_CLOCK_SAMPLE_WINDOW consecutive per-sample "cpu MHz" readings, warm-up samples
    included, must be at least the probe's threshold."""
    q = data.get(name) if isinstance(data.get(name), dict) else {}
    before, after = q.get("host_clock"), q.get("host_clock_after")
    before = before if isinstance(before, dict) else {}
    after = after if isinstance(after, dict) else {}

    def last(doc):
        probes = doc.get("probes")
        return probes[-1] if isinstance(probes, list) and probes \
            and isinstance(probes[-1], dict) else {}
    report = {"state": before.get("state"), "waited_s": before.get("waited_s"),
              "probes": len(before.get("probes") or []),
              "busy_mhz": last(before).get("busy_mhz"),
              "after_state": after.get("state"), "after_busy_mhz": last(after).get("busy_mhz")}
    problems = []
    if report["state"] != "stable":
        problems.append(f"{name}: the probe before the samples says {report['state']!r}, "
                        f"not 'stable'")
    if report["after_state"] != "stable":
        problems.append(f"{name}: the probe after the samples says {report['after_state']!r}, "
                        f"not 'stable'")
    if name in HOST_CLOCK_SAMPLE_JUDGED:
        rows = list(q.get("warmup_rows") or []) + list(q.get("rows") or [])
        readings = [r.get("mhz_after") if isinstance(r, dict) else None for r in rows]
        threshold = last(before).get("threshold_mhz")
        report.update(sample_readings=len(readings), sample_threshold_mhz=threshold,
                      sample_min_mhz=None, sample_min_window_median_mhz=None)
        if not readings or not all(_number(v) for v in readings):
            missing = sum(1 for v in readings if not _number(v))
            problems.append(f"{name}: {missing} of {len(readings)} samples have no cpu MHz "
                            f"reading after the sample")
        elif not _number(threshold):
            problems.append(f"{name}: the probe before the samples names no threshold for the "
                            f"per-sample readings")
        else:
            w = min(HOST_CLOCK_SAMPLE_WINDOW, len(readings))
            medians = [statistics.median(readings[i:i + w])
                       for i in range(len(readings) - w + 1)]
            low = min(range(len(medians)), key=medians.__getitem__)
            report.update(sample_min_mhz=min(readings),
                          sample_min_window_median_mhz=medians[low])
            if medians[low] < threshold:
                problems.append(
                    f"{name}: the median cpu MHz after samples {low}..{low + w - 1} (warm-up "
                    f"included) is {medians[low]:.0f}, under {threshold:.0f}: samples in the "
                    f"slow state")
    return report, problems


def host_clock_line(block):
    """One line on a result's host_clock block (the printed line and the summary's)."""
    if block["pass"]:
        return ("every quantity of every measured cell has a stable probe before and after "
                "its samples, and no window of per-sample readings is under the threshold ("
                + ", ".join(block["sample_judged"]) + ")")
    return ("FAILED, so the check fails (CALCHECK_HOST_CLOCK_FAILED): " + "; ".join(
        f"{key}: {', '.join(problems)}" for key, problems in block["problems"].items()))


def _bootstrap_bounds():
    """STATS-05 (owner, 2026-10-19): the campaign's one percentile rule (lib/bootstrap_bounds,
    imported by name as seed_arms is)."""
    if SEED_LIB.is_dir() and str(SEED_LIB) not in sys.path:
        sys.path.insert(0, str(SEED_LIB))
    import bootstrap_bounds
    return bootstrap_bounds


def _bootstrap_ci(values, stat, rng):
    """The percentile bootstrap interval of ``stat``: BOOTSTRAP_B replicates, each a resample
    of ``values`` with replacement, and their nearest-rank 2.5 % and 97.5 % percentiles in
    exact arithmetic (ranks 250 and 9 750 of 10 000; STATS-05: the index int(0.025 B) was
    rank 251)."""
    n = len(values)
    reps = sorted(stat([values[rng.randrange(n)] for _ in range(n)]) for _ in range(BOOTSTRAP_B))
    return tuple(_bootstrap_bounds().percentile_interval(reps))


def quantity_result(name, data, refs, rng, host=None):
    """``host``: the cell's host-side throttle evidence (host_throttle), which replaces the
    in-node nr_throttled under --throttle-evidence host-scope."""
    rows = data["rows"]
    if name == "vdf":
        values = [r["eval_s"] for r in rows if r["verified"]]
        ref = refs["vdf_eval_mean_s"]
        stat = statistics.fmean               # container mean eval time
        ratio_of = lambda s: s / ref           # noqa: E731  time ratio: >1 is slower
        speed_of = lambda s: ref / s           # noqa: E731
        unverified = sum(1 for r in rows if not r["verified"])
    elif name == "hashcash":
        values = [r["wall_s"] for r in rows if r["validity"] == "valid"]
        ref = refs["hashcash_r_hash_per_s"]
        stat = lambda w: HASHCASH_ATTEMPTS / statistics.fmean(w)  # noqa: E731
        ratio_of = lambda s: s / ref           # noqa: E731  rate ratio: >1 is faster
        speed_of = ratio_of
        unverified = len(rows) - len(values)
    else:
        values = [r["sol_per_s"] for r in rows]
        ref = refs["equix_r_sol_probe_mean_per_s"]
        stat = statistics.fmean
        ratio_of = lambda s: s / ref           # noqa: E731
        speed_of = ratio_of
        unverified = 0
    point = stat(values)
    lo, hi = _bootstrap_ci(values, stat, rng)
    ratio = ratio_of(point)
    ci = sorted((ratio_of(lo), ratio_of(hi)))
    throttled = None
    if data["before"]["nr_throttled"] is not None and data["after"]["nr_throttled"] is not None:
        throttled = data["after"]["nr_throttled"] - data["before"]["nr_throttled"]
    if host is not None:
        throttled = host["nr_throttled_delta"]
    res = {"n": len(values), "excluded": unverified, "statistic": point, "reference": ref,
           "ratio": ratio, "ratio_ci95": ci, "speed_ratio": speed_of(point),
           "nr_throttled_delta": throttled,
           "mhz_before": data["before"]["mhz"], "mhz_after": data["after"]["mhz"],
           "pass_ratio": abs(ratio - 1) <= RATIO_BOUND,
           "pass_ci": CI_BOUNDS[0] <= ci[0] and ci[1] <= CI_BOUNDS[1],
           "pass_n": len(values) == SAMPLES,
           "pass_throttle": throttled == 0}
    if host is not None:
        res.update(throttle_evidence="host-scope", cpu_max_unlimited=host["cpu_max_unlimited"],
                   pass_throttle=throttled == 0 and host["cpu_max_unlimited"])
    if name == "equix":
        fitted = refs["equix_r_sol_fitted_per_s"]
        res["ratio_vs_fitted_r_sol"] = point / fitted
        res["derived_mean_solve_ms"] = refs["equix_mean_solve_ms"] / ratio
    if name == "hashcash":
        res["derived_mean_solve_ms"] = refs["hashcash_mean_solve_ms"] / ratio
    keys = ["pass_ratio", "pass_ci", "pass_n", "pass_throttle"]
    if name == "vdf":                 # C1: measured at the reference's T, or no comparison
        res.update(t=data.get("t"), reference_t=refs["vdf_base_t"],
                   pass_t=data.get("t") == refs["vdf_base_t"])
        keys.append("pass_t")
    res["pass"] = all(res[k] for k in keys)
    return res


def load_problems(busy, record):
    """F-LOAD: why one loaded cell was not loaded as planned ([] when it was). ``busy`` is the
    plan of its load, {attacker host: cpus} (load_plan); ``record`` its evidence from the
    orchestration's loads file. Every planned cpu needs a worker pinned to exactly that cpu
    in its loader's started report (read before the measurement began) and, in the ended
    report, a worker that ran until the stop file appeared (exit status 0); every loader
    must have exited 0."""
    if not isinstance(record, list):
        return ["no load evidence: the orchestration recorded no load for this cell"]
    entries = {}
    for entry in record:
        if isinstance(entry, dict):
            entries.setdefault(entry.get("node"), []).append(entry)
    found = [f"{node}: a load the plan does not have" for node in entries if node not in busy]
    for node, cpus in busy.items():
        mine = entries.get(node, [])
        if len(mine) != 1:
            found.append(f"{node}: {len(mine)} load records, not one")
            continue
        entry = mine[0]
        if entry.get("cores") != cpus:
            found.append(f"{node}: cpus {entry.get('cores')} were loaded, the plan has {cpus}")
        if entry.get("loader_returncode") != 0:
            found.append(f"{node}: the loader exited {entry.get('loader_returncode')!r}")
        workers = {}
        for phase in ("started", "ended"):
            report = entry.get(phase)
            if not isinstance(report, dict) or report.get("phase") != phase or "error" in report:
                found.append(f"{node}: no {phase} report from the loader "
                             f"({json.dumps(report)[:300]})")
                continue
            if report.get("cores") != cpus:
                found.append(f"{node}: the loader ran on cpus {report.get('cores')} ({phase}), "
                             f"the plan has {cpus}")
            workers[phase] = {w.get("core"): w for w in report.get("workers") or []
                              if isinstance(w, dict)}
        for cpu in cpus:
            if "started" in workers:
                w = workers["started"].get(cpu)
                if w is None or w.get("affinity") != [cpu]:
                    found.append(f"{node} cpu {cpu}: no worker pinned to it at the start "
                                 f"({json.dumps(w)[:300]})")
            if "ended" in workers:
                w = workers["ended"].get(cpu)
                if w is None or w.get("exit") != 0 or w.get("before_stop") is not False:
                    found.append(f"{node} cpu {cpu}: no worker ran on it until the stop file "
                                 f"({json.dumps(w)[:300]})")
    return found


def confound(cells, layout, qs=QUANTITIES):
    """O10 (OD-7): {node: per quantity loaded/idle speed ratio and pass} on every legit host's
    cpu and the server's; reported, never gating. F-LOAD: a loaded cell that was not loaded
    as planned gives no ratio, and the row fails."""
    out = {}
    for node, role, core, _cpus in layout:
        if role not in ("server", "legit"):
            continue
        idle, loaded = cells.get(f"idle/{node}"), cells.get(f"loaded/{node}")
        if idle is None or loaded is None or "missing" in idle or "missing" in loaded:
            out[node] = {"core": core, "missing": True, "pass": False}
            continue
        if "load_failed" in loaded:
            out[node] = {"core": core, "load_failed": True, "pass": False}
            continue
        per = {}
        for q in qs:
            ratio = loaded[q]["speed_ratio"] / idle[q]["speed_ratio"]
            per[q] = {"loaded_over_idle": ratio, "pass": abs(ratio - 1) <= CONFOUND_BOUND}
        out[node] = {"core": core, **per, "pass": all(per[q]["pass"] for q in qs)}
    return out


def drift(cells, layout, qs=QUANTITIES):
    """CAL-4 (owner, 2026-10-19): {node: per quantity idle_after/idle speed ratio and pass} of
    every measured cpu: the same cpu's idle speed right after its loaded measurement over
    right before, within DRIFT_BOUND. A missing idle or idle_after cell fails its row."""
    out = {}
    for node, _role, core, _cpus in layout:
        idle, after = cells.get(f"idle/{node}"), cells.get(f"idle_after/{node}")
        if idle is None or after is None or "missing" in idle or "missing" in after:
            out[node] = {"core": core, "missing": True, "pass": False}
            continue
        per = {}
        for q in qs:
            ratio = after[q]["speed_ratio"] / idle[q]["speed_ratio"]
            per[q] = {"idle_after_over_idle": ratio, "pass": abs(ratio - 1) <= DRIFT_BOUND}
        out[node] = {"core": core, **per, "pass": all(per[q]["pass"] for q in qs)}
    return out


def cmd_analyze(args):
    refs = references()
    pow_arms = tuple(refs["pow_arms"])          # B3: the manifest's PoW arms
    qs = quantities(pow_arms)
    rng = random.Random(BOOTSTRAP_SEED)
    raw = pathlib.Path(args.raw)
    layout = check_layout(args)
    # F-LOAD: each loaded cell's planned load and the orchestration's evidence of it; a
    # missing or unreadable loads file is no evidence, so every loaded cell then fails
    planned = {f"loaded/{node}": busy for group, busy in load_plan(layout)
               for node, _core in group}
    try:
        loads = json.loads(pathlib.Path(args.loads).read_text())
    except (OSError, ValueError):
        loads = {}
    if not isinstance(loads, dict):
        loads = {}
    # the Apptainer backend: the node scopes' throttle evidence, read on the host (a missing
    # or unreadable log is no evidence, so every cell then fails its throttle criterion)
    host_scope = args.throttle_evidence == "host-scope"
    throttle_log = {}
    if host_scope:
        try:
            throttle_log = json.loads(pathlib.Path(args.throttle_log).read_text())
        except (OSError, ValueError):
            throttle_log = {}
        if not isinstance(throttle_log, dict):
            throttle_log = {}
    # the clock regime (owner, 2026-11-11): every measured cell in the campaign's regime, and
    # every reference whose in-node evidence names a regime in it too
    regimes = clock_regimes()
    regime_mismatch = {
        f"reference/{name}": [f"its in-node record {ref['in_node_record']} shows "
                              f"{ref['regime']!r}, not {regimes['expected']!r}"]
        for name, ref in regimes["references"].items()
        if ref["regime"] is not None and ref["regime"] != regimes["expected"]}
    clock_problems = {}                  # owner, 2026-11-12: host_clock_evidence, per cell
    cells, gate, gated, criteria = {}, True, [], {}
    for node, role, core, _cpus in layout:
        for condition in CONDITIONS:
            path = raw / raw_name(node, condition, core)
            key = f"{condition}/{node}"
            gating = condition == "idle" and role in GATE_CRITERIA_BY_ROLE
            if gating:
                gated.append(key)
                criteria[key] = GATE_CRITERIA_BY_ROLE[role]
            if not path.exists():
                cells[key] = {"missing": str(path), "gating": gating, "pass": False}
                gate = gate and not gating
                continue
            problems = load_problems(planned[key], loads.get(key)) \
                if condition == "loaded" else []
            if problems:            # never counted as loaded: no measured value at all
                cells[key] = {"load_failed": problems, "raw": str(path), "gating": gating,
                              "pass": False}
                gate = gate and not gating
                continue
            data = json.loads(path.read_text())
            cell = {"gating": gating, "core": data["core"], "affinity": data["affinity"],
                    "pycryptodome": data["pycryptodome"], "records": data["records"],
                    "equix_library": {k: data["equix"].get(k) for k in
                                      ("so_sha256", "library_path", "library_path_source")}
                    if "equix" in pow_arms else None}
            host = host_throttle(throttle_log.get(key)) if host_scope else None
            if host is not None:
                cell["throttle_host_scope"] = host
            cell["clock_regime"] = data.get("clock_regime")
            cell["host_clock"] = {}
            for q in qs:
                cell["host_clock"][q], bad = host_clock_evidence(data, q)
                if bad:
                    clock_problems.setdefault(key, []).extend(bad)
            mismatch = cell_regime_problems(data, qs, regimes["expected"], regimes["gap_s"])
            if mismatch:
                regime_mismatch[key] = mismatch
            for name in qs:
                cell[name] = quantity_result(name, data[name], refs, rng, host)
            for pow_name in pow_arms:
                et = cell[pow_name]["speed_ratio"] / cell["vdf"]["speed_ratio"]
                cell[f"equal_time_{pow_name}"] = {
                    "ratio": et, "pass": abs(et - 1) <= EQUAL_TIME_BOUND}
            quantities_pass = all(cell[q]["pass"] for q in qs)
            equal_time_pass = all(cell[f"equal_time_{p}"]["pass"] for p in pow_arms)
            cell["pass"] = quantities_pass and equal_time_pass
            if gating:
                cell["gate_pass"] = quantities_pass and (
                    equal_time_pass or criteria[key] == "quantities")
                gate = gate and cell["gate_pass"]
            cells[key] = cell
    reported = [k for k in cells if k not in gated]
    found = confound(cells, layout, qs)
    drifted = drift(cells, layout, qs)
    load_failures = {k: c["load_failed"] for k, c in cells.items() if "load_failed" in c}
    # F-LOAD (owner, 2026-10-18): a planned load that did not run fails the whole check, as a
    # failed gate does, so the driver writes no PASS marker and no run binds to it. Every
    # FAIL names its reasons
    fail_reasons = []
    if not gate:
        fail_reasons.append("CALCHECK_GATE_FAILED: idle cells failing the gate: " + ", ".join(
            k for k in gated if not cells[k].get("gate_pass")))
    if load_failures:
        fail_reasons.append("CALCHECK_LOAD_FAILED: cells not loaded as planned: "
                            + ", ".join(sorted(load_failures))
                            + " (calcheck_result.json load_failures)")
    # CAL-4 (owner, 2026-10-19): an idle speed that moved across the loaded measurement is
    # host drift inside the confound, and fails the whole check
    moved = [node for node, row in drifted.items() if not row["pass"]]
    if moved:
        fail_reasons.append(f"CALCHECK_DRIFT_FAILED: cpus whose idle speed moved more than "
                            f"+-{DRIFT_BOUND:.0%} across their loaded measurement, or was not "
                            f"measured again: {', '.join(moved)} (calcheck_result.json drift)")
    # owner, 2026-11-11: a check measured in another clock regime than the campaign's (or than
    # its references') compares two different quantities, whatever its ratios say
    if regime_mismatch:
        fail_reasons.append(f"CALCHECK_REGIME_MISMATCH: not measured in the campaign's clock "
                            f"regime ({regimes['expected']}): {', '.join(regime_mismatch)} "
                            f"(calcheck_result.json clock_regime.problems)")
    # owner, 2026-11-12: no value measured in the slow state is accepted; a cell whose samples
    # are not shown to be outside it (host_clock_evidence) fails the whole check
    if clock_problems:
        fail_reasons.append(f"CALCHECK_HOST_CLOCK_FAILED: the host clock is not shown stable "
                            f"before, during and after the samples of: "
                            f"{', '.join(clock_problems)} (calcheck_result.json "
                            f"host_clock.problems)")
    host_clock_block = {"pass": not clock_problems, "problems": clock_problems,
                        "constants": dict(HOST_CLOCK_CONSTANTS),
                        "sample_window": HOST_CLOCK_SAMPLE_WINDOW,
                        "sample_judged": [q for q in qs if q in HOST_CLOCK_SAMPLE_JUDGED]}
    overall = "FAIL" if fail_reasons else "PASS"
    # F-02: the identity of what the check compared against, read by calibration_binding;
    # C6: the map it measured (cpu_map_sha256) and every host's cpu
    result = {"schema": "seed-calcheck/3", "references": refs, "quantities": list(qs),
              "reference_records": refs["reference_records"],
              "cpu_map_sha256": args.cpu_map_sha256,
              "nodes": [{"node": n, "role": r, "core": c, "cpus": cpus}
                        for n, r, c, cpus in layout],
              "gate": "PASS" if gate else "FAIL", "gated_cells": gated,
              "gate_criteria": criteria,
              "gate_revision": "GATE-1, every host (C6, OD-7; R-1 ended 2026-10-15)",
              "reported_cells": reported,
              "reported_failures": [k for k in reported if not cells[k]["pass"]],
              # F-LOAD: the loaded cells not loaded as planned, each with its problems
              "load_failures": load_failures, "fail_reasons": fail_reasons,
              "gated_cells_failing_reported_criteria": [
                  k for k in gated if k in cells and cells[k].get("gate_pass")
                  and not cells[k]["pass"]],
              "confound": {"bound": CONFOUND_BOUND, "gating": False, "decision": GO_RULE,
                           "cores": found},
              "drift": {"bound": DRIFT_BOUND, "gating": True, "cores": drifted},
              "clock_regime": dict(regimes, problems=regime_mismatch,
                                   **{"pass": not regime_mismatch}),
              "host_clock": host_clock_block,
              "criteria": {"ratio_bound": RATIO_BOUND, "ci95_bounds": CI_BOUNDS,
                           "equal_time_bound": EQUAL_TIME_BOUND, "samples": SAMPLES,
                           "warmup": WARMUP, "bootstrap_b": BOOTSTRAP_B,
                           "bootstrap_seed": BOOTSTRAP_SEED},
              "cells": cells, "overall": overall}
    if host_scope:
        result["throttle_evidence"] = "host-scope"
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "calcheck_result.json").write_text(json.dumps(result, indent=1, default=str))
    (out / "calcheck_summary.md").write_text(summary_markdown(result))
    outside = [n for n, c in found.items() if not c["pass"]]
    print(f"[calcheck] gate (idle host cells) {result['gate']}; reported cells failing: "
          f"{result['reported_failures'] or 'none'}; confound outside "
          f"+-{CONFOUND_BOUND:.0%}: {outside or 'none'} (the campaign is GO only if none: the "
          f"owner's GO rule)")
    failed = sorted(load_failures)
    print("[calcheck] load (F-LOAD): " + (
        f"FAILED in {', '.join(failed)}: not loaded as planned, so these cells carry no "
        f"measurement and the check fails (CALCHECK_LOAD_FAILED)" if failed
        else "every loaded cell was loaded as planned"), flush=True)
    print(f"[calcheck] drift (CAL-4): " + (f"outside +-{DRIFT_BOUND:.0%} in {moved}, so the check "
                                           f"fails (CALCHECK_DRIFT_FAILED)" if moved
                                           else f"every cpu within +-{DRIFT_BOUND:.0%}"),
          flush=True)
    print("[calcheck] clock regime: " + clock_regime_line(result["clock_regime"]), flush=True)
    print("[calcheck] host clock: " + host_clock_line(host_clock_block), flush=True)
    print(f"[calcheck] overall {overall}"
          + (f": {'; '.join(fail_reasons)}" if fail_reasons else ""), flush=True)
    return 0 if overall == "PASS" else 1


def clock_regime_line(regime):
    """One line on a result's clock_regime block (the printed line and the summary's)."""
    refs = ", ".join(f"{name} {ref['regime'] or 'no regime evidence'}"
                     for name, ref in regime["references"].items())
    gap = f", an idle gap of {regime['gap_s']:g} s before every timed sample" \
        if regime["expected"] == "cold" else ""
    source = "the campaign manifest's clock_regime" if regime["campaign"] \
        else "the default; the campaign manifest pins none"
    verdict = "every measured cell in it" if regime["pass"] else (
        "MISMATCH, so the check fails (CALCHECK_REGIME_MISMATCH): " + "; ".join(
            f"{key}: {', '.join(problems)}" for key, problems in regime["problems"].items()))
    return f"{regime['expected']} ({source}{gap}); references: {refs}; {verdict}"


def summary_markdown(result):
    qs = tuple(result.get("quantities", QUANTITIES))   # B3: the quantities the check judged
    overall = result.get("overall", result["gate"])
    lines = [f"# In-container calibration check: gate {result['gate']}"
             + (f", overall {overall}" if overall != result["gate"] else ""), ""]
    if result.get("fail_reasons"):
        lines += [f"Overall: FAIL ({'; '.join(result['fail_reasons'])}).", ""]
    lines += [f"Gate (D-A per host, GATE-1): "
              f"{'; '.join(f'{k} on {v}' for k, v in result['gate_criteria'].items())}. "
              f"Every other cell is reported, not gating.",
              ""]
    failed = sorted(result.get("load_failures", {}))
    lines += [f"Load (F-LOAD): FAILED in {', '.join(failed)}: not loaded as planned, so these "
              f"cells carry no measurement and the check fails (CALCHECK_LOAD_FAILED; "
              f"calcheck_result.json load_failures)."
              if failed else "Load (F-LOAD): every loaded cell was loaded as planned.", ""]
    if result.get("clock_regime"):
        lines += ["Clock regime: " + clock_regime_line(result["clock_regime"]) + ".", ""]
    if result.get("host_clock"):
        lines += ["Host clock: " + host_clock_line(result["host_clock"]) + ".", ""]
    con = result.get("confound")
    if con:
        lines += [f"Confound (O10, loaded/idle speed ratio, bound +-{con['bound']:.0%}): "
                  f"{con['decision']}.", "",
                  "| node | core | " + " | ".join(qs) + " | within bound |",
                  "|---|---|" + "---|" * len(qs) + "---|"]
        for node, c in con["cores"].items():
            ratios = ["missing"] * len(qs) if c.get("missing") else \
                ["load failed"] * len(qs) if c.get("load_failed") else \
                [f"{c[q]['loaded_over_idle']:.4f}" for q in qs]
            lines.append(f"| {node} | {c['core']} | " + " | ".join(ratios) +
                         f" | {'yes' if c['pass'] else 'NO'} |")
        lines.append("")
    drift_rows = result.get("drift")
    if drift_rows:
        lines += [f"Drift (CAL-4, idle_after/idle speed ratio, bound "
                  f"+-{drift_rows['bound']:.0%}): a cpu outside it fails the check.", "",
                  "| node | core | " + " | ".join(qs) + " | within bound |",
                  "|---|---|" + "---|" * len(qs) + "---|"]
        for node, c in drift_rows["cores"].items():
            ratios = ["missing"] * len(qs) if c.get("missing") else \
                [f"{c[q]['idle_after_over_idle']:.4f}" for q in qs]
            lines.append(f"| {node} | {c['core']} | " + " | ".join(ratios) +
                         f" | {'yes' if c['pass'] else 'NO'} |")
        lines.append("")
    lines += ["| condition / node | role | quantity | statistic | reference | ratio | CI95 | "
              "nr_throttled Δ | pass |", "|---|---|---|---|---|---|---|---|---|"]
    for key, cell in result["cells"].items():
        role = "GATE" if cell.get("gating") else "reported"
        if "missing" in cell:
            lines.append(f"| {key} | {role} | — | missing | | | | | FAIL |")
            continue
        if "load_failed" in cell:
            lines.append(f"| {key} | {role} | — | load failed ({len(cell['load_failed'])} "
                         f"problem(s), see load_failures) | | | | | FAIL |")
            continue
        for q in qs:
            r = cell[q]
            lines.append(f"| {key} | {role} | {q} | {r['statistic']:.6g} | {r['reference']:.6g} | "
                         f"{r['ratio']:.4f} | [{r['ratio_ci95'][0]:.4f}, "
                         f"{r['ratio_ci95'][1]:.4f}] | {r['nr_throttled_delta']} | "
                         f"{'PASS' if r['pass'] else 'FAIL'} |")
        for p in qs[1:]:
            et = cell[f"equal_time_{p}"]
            et_role = role if result.get("gate_criteria", {}).get(key) != "quantities" \
                else "reported (R-1)"
            lines.append(f"| {key} | {et_role} | equal time {p}/vdf | | | {et['ratio']:.4f} | | | "
                         f"{'PASS' if et['pass'] else 'FAIL'} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("measure")
    m.add_argument("--node", required=True)
    m.add_argument("--condition", required=True)
    m.add_argument("--core", type=int, required=True)
    m.add_argument("--out", required=True)
    m.add_argument("--samples", type=int, default=SAMPLES)
    m.add_argument("--warmup", type=int, default=WARMUP)
    ld = sub.add_parser("load")
    ld.add_argument("--cores", required=True)
    ld.add_argument("--stop-file", required=True)
    a = sub.add_parser("agent")
    a.add_argument("--node", required=True)
    a.add_argument("--ctrl", required=True)
    a.add_argument("--raw", required=True)
    a.add_argument("--samples", type=int, default=SAMPLES)
    a.add_argument("--warmup", type=int, default=WARMUP)
    o = sub.add_parser("orchestrate")
    o.add_argument("--ctrl", required=True)
    o.add_argument("--log", required=True)
    o.add_argument("--loads", required=True,
                   help="F-LOAD: where each loaded cell's load evidence is written")
    an = sub.add_parser("analyze")
    an.add_argument("--raw", required=True)
    an.add_argument("--out", required=True)
    an.add_argument("--loads", required=True,
                    help="F-LOAD: the orchestration's load evidence (a missing or unreadable "
                         "file fails every loaded cell)")
    an.add_argument("--cpu-map-sha256", default=None,
                    help="the campaign map the check measured (recorded for the binding, C6)")
    for sp in (o, an):          # C6: the hosts and cpus of the run's map (check_layout)
        sp.add_argument("--server-core", type=int, default=0)
        sp.add_argument("--legit-core", action="append", default=None, metavar="HOST=CPU")
        sp.add_argument("--attacker-cores", action="append", default=None,
                        metavar="HOST=CPUS")
    o.add_argument("--settle", type=float, default=3.0)
    o.add_argument("--ready-timeout", type=float, default=600)
    o.add_argument("--step-timeout", type=float, default=1800)
    o.add_argument("--node-scope", action="append", default=None, metavar="NODE=CGROUP",
                   help="host-side throttle evidence: every node's scope (the Apptainer backend)")
    o.add_argument("--cgroup-root", default="/sys/fs/cgroup")
    o.add_argument("--throttle-log", default=None,
                   help="where the node scopes' throttle evidence is written (--node-scope)")
    an.add_argument("--throttle-evidence", choices=("in-node", "host-scope"), default="in-node",
                    help="in-node (default: the node's own cpu.stat) or host-scope (the "
                         "--throttle-log of orchestrate --node-scope)")
    an.add_argument("--throttle-log", default=None)
    args = p.parse_args(argv)
    if args.cmd == "analyze" and args.throttle_evidence == "host-scope" \
            and not args.throttle_log:
        p.error("--throttle-evidence host-scope needs --throttle-log")
    return {"measure": cmd_measure, "load": cmd_load, "agent": cmd_agent,
            "orchestrate": cmd_orchestrate, "analyze": cmd_analyze}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
