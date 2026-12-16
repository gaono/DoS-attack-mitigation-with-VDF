"""Equi-X native measurement, lifecycle and stability probe (plan 16.1, 16.1a, 16.1b; phase E7).

Subcommands (each measurement series runs in a fresh subprocess started by ``all``):

* ``leak-series``  -- 16.1b: one persistent context, 2 000 warm-up + N measured native calls,
  ``VmRSS`` every 100 calls, Theil-Sen slope with a 95 % bootstrap bound on the second half;
* ``ctx-memory``   -- 16.1a: solver/verify context RSS deltas against an empty-loop control,
  and the temporary solve peak through ``/proc/self/clear_refs``;
* ``lifecycle``    -- start/close cycles, restart rules, orphan/zombie/fd/thread checks,
  worker-kill handling, deadline overshoot, cancellation, concurrent verify pool;
* ``soak``         -- long-running client+server loop with periodic resource samples;
* ``all``          -- runs everything and writes ``<out>/<stamp>.jsonl`` plus CSVs.
"""

import argparse
import array
import csv
import gc
import json
import os
import pathlib
import random
import signal
import statistics
import subprocess
import sys
import threading
import time

def _find_repo_root(start):
    """Walk up from ``start`` to the directory that holds both ``src/`` and ``.git``."""
    here = pathlib.Path(start).resolve()
    for candidate in (here, *here.parents):
        if (candidate / "src").is_dir() and (candidate / ".git").exists():
            return candidate
    raise RuntimeError(f"repository root (src/ and .git) not found above {start}")


_REPO_ROOT = _find_repo_root(__file__)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.pow.backends import ArchiveWriteRefused, refuse_archive_write  # noqa: E402
from src.pow.backends.base import BackendLifecycleError, ChallengeContext  # noqa: E402
from src.pow.backends.equix import native  # noqa: E402
from src.pow.backends.equix.backend import resolve_library_path  # noqa: E402
from src.pow.backends.equix.backend import (  # noqa: E402
    EquixBackend, challenge_prefix, nonce_to_bytes)
from src.pow.backends.equix.mapping import EquixWork  # noqa: E402

TOOL_VERSION = "pow-equix-lifecycle-probe/1"
WARMUP = 2000
SAMPLE_EVERY = 100
SLOPE_BOUND_KIB_PER_1000 = 1.0
PLATEAU_BOUND_KIB = 256
BOOTSTRAP = 2000
BOOTSTRAP_SEED = 1635


# --- /proc helpers -------------------------------------------------------------------

def proc_status(pid="self"):
    out = {}
    try:
        with open(f"/proc/{pid}/status") as fh:
            for line in fh:
                key, _, value = line.partition(":")
                if key in ("VmRSS", "VmHWM", "Threads", "State"):
                    out[key] = value.strip()
    except OSError:
        return None
    return out


def rss_kib(pid="self"):
    s = proc_status(pid)
    return int(s["VmRSS"].split()[0]) if s and "VmRSS" in s else None


def hwm_kib(pid="self"):
    s = proc_status(pid)
    return int(s["VmHWM"].split()[0]) if s and "VmHWM" in s else None


def fd_count(pid="self"):
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None


def thread_count(pid="self"):
    s = proc_status(pid)
    return int(s["Threads"]) if s and "Threads" in s else None


def children(pid=None):
    """Direct children of ``pid`` (default: this process) from ``/proc/*/stat``."""
    pid = os.getpid() if pid is None else pid
    kids = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat") as fh:
                stat = fh.read()
        except OSError:
            continue
        rest = stat[stat.rfind(")") + 2:].split()
        if int(rest[1]) == pid:
            kids.append({"pid": int(entry), "state": rest[0]})
    return kids


# --- statistics ------------------------------------------------------------------------

def theil_sen(xs, ys):
    slopes = [(ys[j] - ys[i]) / (xs[j] - xs[i])
              for i in range(len(xs)) for j in range(i + 1, len(xs)) if xs[j] != xs[i]]
    return statistics.median(slopes)


def bootstrap_slope_ci(xs, ys, seed=BOOTSTRAP_SEED, resamples=BOOTSTRAP):
    rng = random.Random(seed)
    pts = list(zip(xs, ys))
    n = len(pts)
    slopes = []
    for _ in range(resamples):
        sample = [pts[rng.randrange(n)] for _ in range(n)]
        sx, sy = zip(*sample)
        try:
            slopes.append(theil_sen(sx, sy))
        except statistics.StatisticsError:
            continue
    slopes.sort()
    return slopes[int(0.025 * (len(slopes) - 1))], slopes[int(0.975 * (len(slopes) - 1))]


def leak_verdict(points):
    """16.1b acceptance rule over ``[(calls_completed, vmrss_kib), ...]`` measured points."""
    window = points[len(points) // 2:]
    xs = [p[0] for p in window]
    ys = [p[1] for p in window]
    # subsample to keep the O(n^2) Theil-Sen bootstrap bounded (every point kept up to 120)
    step = max(1, len(xs) // 120)
    bx, by = xs[::step], ys[::step]
    slope = theil_sen(xs, ys) * 1000.0
    low, high = bootstrap_slope_ci(bx, by)
    decile = max(1, len(ys) // 10)
    plateau = statistics.median(ys[-decile:]) - statistics.median(ys[:decile])
    return {"window_points": len(window), "slope_kib_per_1000": slope,
            "slope_ci95_kib_per_1000": [low * 1000.0, high * 1000.0],
            "plateau_growth_kib": plateau,
            "rule_a": high * 1000.0 <= SLOPE_BOUND_KIB_PER_1000,
            "rule_b": plateau <= PLATEAU_BOUND_KIB,
            "pass": high * 1000.0 <= SLOPE_BOUND_KIB_PER_1000 and plateau <= PLATEAU_BOUND_KIB,
            "rss_first_kib": points[0][1], "rss_last_kib": points[-1][1],
            "bootstrap": {"resamples": BOOTSTRAP, "seed": BOOTSTRAP_SEED,
                          "subsample_step": step}}


# --- 16.1b leak series ------------------------------------------------------------------

def cmd_leak_series(args):
    adapter = native.NativeAdapter()
    adapter.load(args.library)
    flags = native.mode_flags(args.mode)
    kind = args.kind
    prefix = challenge_prefix("leak", bytes(16), 1)
    if kind in ("solve", "control"):
        handle_status, handle = adapter.alloc(native.EQUIX_CTX_SOLVE | flags)
    else:
        handle_status, handle = adapter.alloc(native.EQUIX_CTX_VERIFY | flags)
        sstat, shandle = adapter.alloc(native.EQUIX_CTX_SOLVE | flags)
        pool = []
        n = 0
        while len(pool) < 512:
            c = prefix + nonce_to_bytes(n)
            pool.extend((c, s) for s in adapter.solve(shandle, c))
            n += 1
        adapter.free(shandle)
    if handle_status != native.ALLOC_OK:
        print(json.dumps({"error": f"alloc {handle_status}"}))
        return 1
    # Preallocated fixed-size storage: the sampler itself must not grow the heap
    # (a list of per-sample rows grows ~3.6 KiB per 1 000 calls at one sample per 100).
    n_points = args.calls // SAMPLE_EVERY
    xs = array.array("q", [0] * n_points)
    ys = array.array("q", [0] * n_points)
    ts = array.array("d", [0.0] * n_points)
    k = 0
    t0 = time.monotonic()
    total = WARMUP + args.calls
    call = 0
    nonce = 10 ** 6
    while call < total:
        if kind == "solve":
            adapter.solve(handle, prefix + nonce_to_bytes(nonce))
            nonce += 1
        elif kind == "control":  # every Python step of the solve loop, no native call
            _ = prefix + nonce_to_bytes(nonce)
            nonce += 1
        else:
            c, s = pool[call % len(pool)]
            if adapter.verify(handle, c, s) != native.EQUIX_OK:
                print(json.dumps({"error": "valid solution rejected"}))
                return 1
        call += 1
        if call > WARMUP and (call - WARMUP) % SAMPLE_EVERY == 0:
            xs[k], ys[k], ts[k] = call - WARMUP, rss_kib(), time.monotonic() - t0
            k += 1
    points = list(zip(xs, ys))
    rows = [[args.series_id, i, xs[i], ys[i], f"{ts[i]:.4f}"] for i in range(n_points)]
    adapter.free(handle)
    gc.collect()
    with open(args.csv, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["series_id", "sample_index", "calls_completed", "vmrss_kib", "monotonic_s"])
        w.writerows(rows)
    result = {"series_id": args.series_id, "mode": args.mode, "kind": kind,
              "warmup": WARMUP, "measured_calls": args.calls, "points": len(points),
              "wall_s": time.monotonic() - t0, "rss_after_free_kib": rss_kib(),
              "hwm_kib": hwm_kib(), "counters": adapter.counters(), **leak_verdict(points)}
    print(json.dumps(result))
    return 0


# --- 16.1a context memory ----------------------------------------------------------------

def cmd_ctx_memory(args):
    adapter = native.NativeAdapter()
    adapter.load(args.library)
    flags = native.mode_flags(args.mode)
    prefix = challenge_prefix("mem", bytes(16), 1)
    out = {"mode": args.mode, "variant": args.variant}
    if args.variant == "control":  # every Python step, no native call
        r0 = rss_kib()
        for n in range(200):
            c = prefix + nonce_to_bytes(n)
            _ = [tuple(range(8))] if c else []
        out["delta_kib"] = rss_kib() - r0
    elif args.variant == "solve":
        r0 = rss_kib()
        _, h = adapter.alloc(native.EQUIX_CTX_SOLVE | flags)
        out["alloc_only_delta_kib"] = rss_kib() - r0
        for n in range(200):
            adapter.solve(h, prefix + nonce_to_bytes(n))
        out["delta_kib"] = rss_kib() - r0
        # temporary peak (clear_refs primary method)
        try:
            with open("/proc/self/clear_refs", "w") as fh:
                fh.write("5")
            rss0 = rss_kib()
            for n in range(1000):
                adapter.solve(h, prefix + nonce_to_bytes(10_000 + n))
            out["solve_temp_peak_kib"] = hwm_kib() - max(rss0, rss_kib())
            out["temp_method"] = "clear_refs"
        except OSError as exc:
            out["solve_temp_peak_kib"] = None
            out["temp_method"] = f"unavailable: {exc}"
        before_free = rss_kib()
        adapter.free(h)
        gc.collect()
        out["freed_kib"] = before_free - rss_kib()
    else:  # verify
        _, sh = adapter.alloc(native.EQUIX_CTX_SOLVE | flags)
        pool = []
        n = 0
        while len(pool) < 200:
            c = prefix + nonce_to_bytes(n)
            pool.extend((c, s) for s in adapter.solve(sh, c))
            n += 1
        adapter.free(sh)
        gc.collect()
        r0 = rss_kib()
        _, vh = adapter.alloc(native.EQUIX_CTX_VERIFY | flags)
        for c, s in pool[:200]:
            adapter.verify(vh, c, s)
        out["delta_kib"] = rss_kib() - r0
        adapter.free(vh)
    print(json.dumps(out))
    return 0


# --- lifecycle ---------------------------------------------------------------------------

def _ctx(tag):
    return ChallengeContext(handle=f"lc-{tag}", challenge_id=(str(tag) * 16).encode()[:16],
                            work_param=1, challenge_payload=b"")


def _snapshot():
    kids = children()
    return {"rss_kib": rss_kib(), "fds": fd_count(), "threads": thread_count(),
            "children": len(kids), "zombies": sum(k["state"] == "Z" for k in kids)}


def cmd_lifecycle(args):
    lib, mode = args.library, args.mode
    res = {"mode": mode}
    base = _snapshot()
    res["baseline"] = base
    work = EquixWork(effort=4, intended_expected_solutions=4)

    # 1. start/close cycles, persistent and per-challenge, 1 and 2 workers
    cycles = []
    for lifecycle in ("persistent", "per-challenge"):
        for workers in (1, 2):
            snaps = []
            t0 = time.monotonic()
            for i in range(args.cycles):
                b = EquixBackend(hashx_mode=mode, library_path=lib, workers=workers,
                                 solver_lifecycle=lifecycle)
                b.start()
                pids = [p for p in b.lifecycle_summary()["worker_pids"]]
                r = b.solve(_ctx(i), work, workers=workers,
                            deadline_monotonic=time.monotonic() + 30)
                assert r.outcome == "solved", r.backend_metrics
                b.close()
                s = b.lifecycle_summary()
                c = s["contexts"]
                leaked_ctx = c["contexts_allocated_total"] - c["contexts_freed_total"]
                alive = [p for p in pids if os.path.exists(f"/proc/{p}")
                         and (proc_status(p) or {}).get("State", "Z").split()[0] != "Z"]
                snaps.append({**_snapshot(), "leaked_contexts": leaked_ctx,
                              "workers_alive_after_close": len(alive),
                              "resources_owned": s["resources_owned"],
                              "close_errors": len(s["close_errors"]),
                              "terminated_at_close": s["workers_terminated_at_close"]})
            cycles.append({
                "lifecycle": lifecycle, "workers": workers, "cycles": args.cycles,
                "wall_s": time.monotonic() - t0,
                "max_children_after_close": max(x["children"] for x in snaps),
                "max_zombies_after_close": max(x["zombies"] for x in snaps),
                "workers_alive_after_close": sum(x["workers_alive_after_close"] for x in snaps),
                "leaked_contexts": sum(x["leaked_contexts"] for x in snaps),
                "resources_owned_after_close": max(x["resources_owned"] for x in snaps),
                "close_errors": sum(x["close_errors"] for x in snaps),
                "terminated_at_close": sum(x["terminated_at_close"] for x in snaps),
                "fds_first_last": [snaps[0]["fds"], snaps[-1]["fds"]],
                "threads_first_last": [snaps[0]["threads"], snaps[-1]["threads"]],
                "rss_first_last_kib": [snaps[0]["rss_kib"], snaps[-1]["rss_kib"]],
            })
    res["start_close_cycles"] = cycles

    # 2. restart semantics
    b = EquixBackend(hashx_mode=mode, library_path=lib)
    b.start()
    b.start()  # idempotent
    first_pids = b.lifecycle_summary()["worker_pids"]
    b.close()
    b.close()  # idempotent
    try:
        b.start()
        restart_after_close = "allowed"
    except BackendLifecycleError:
        restart_after_close = "BackendLifecycleError"
    post = b.solve(_ctx("post"), work, workers=1, deadline_monotonic=time.monotonic() + 10)
    fresh = EquixBackend(hashx_mode=mode, library_path=lib)
    fresh.start()
    fresh_result = fresh.solve(_ctx("fresh"), work, workers=1,
                               deadline_monotonic=time.monotonic() + 30)
    fresh_pids = fresh.lifecycle_summary()["worker_pids"]
    fresh.close()
    s = b.lifecycle_summary()
    res["restart"] = {"double_start_single_pool": len(first_pids) == 1,
                      "close_count_after_double_close": s["close_count"],
                      "start_after_close": restart_after_close,
                      "solve_after_close": post.backend_metrics.get("error_class"),
                      "fresh_instance_after_close": fresh_result.outcome,
                      "fresh_pids_differ": set(fresh_pids).isdisjoint(first_pids)}

    # 3. worker killed while idle -> health check -> degraded, never replaced
    b = EquixBackend(hashx_mode=mode, library_path=lib, workers=2)
    b.start()
    pids = b.lifecycle_summary()["worker_pids"]
    ok = b.solve(_ctx("k0"), work, workers=2, deadline_monotonic=time.monotonic() + 30)
    os.kill(pids[0], signal.SIGKILL)
    time.sleep(0.2)
    after_kill = b.solve(_ctx("k1"), work, workers=2, deadline_monotonic=time.monotonic() + 30)
    again = b.solve(_ctx("k2"), work, workers=2, deadline_monotonic=time.monotonic() + 30)
    summary_mid = b.lifecycle_summary()
    b.close()
    s = b.lifecycle_summary()
    res["worker_kill_idle"] = {
        "before": ok.outcome, "after_kill_outcome": after_kill.outcome,
        "after_kill_error_class": after_kill.backend_metrics.get("error_class"),
        "next_error_class": again.backend_metrics.get("error_class"),
        "pool_degraded": summary_mid["pool_degraded"],
        "worker_pids_unchanged": summary_mid["worker_pids"] == pids,
        "resources_owned_after_close": s["resources_owned"],
        "solver_contexts_lost_with_worker": s["contexts"]["solver_contexts_lost_with_worker"],
        "children_after_close": _snapshot()["children"]}

    # 4. worker killed during a long solve
    b = EquixBackend(hashx_mode=mode, library_path=lib, workers=1)
    b.start()
    pid = b.lifecycle_summary()["worker_pids"][0]
    killer = threading.Timer(0.5, os.kill, (pid, signal.SIGKILL))
    killer.start()
    t0 = time.monotonic()
    r = b.solve(_ctx("kill-mid"), EquixWork(effort=2 ** 20, intended_expected_solutions=2 ** 20),
                workers=1, deadline_monotonic=time.monotonic() + 20)
    elapsed = time.monotonic() - t0
    killer.join()
    b.close()
    res["worker_kill_during_solve"] = {
        "outcome": r.outcome, "error_class": r.backend_metrics.get("error_class"),
        "returned_after_s": elapsed, "resources_owned_after_close":
        b.lifecycle_summary()["resources_owned"], "children_after_close": _snapshot()["children"]}

    # 5. deadline overshoot and cancellation
    b = EquixBackend(hashx_mode=mode, library_path=lib, workers=1)
    b.start()
    overs = []
    for i in range(args.deadline_trials):
        budget = 0.2 + 0.05 * (i % 5)
        deadline = time.monotonic() + budget
        r = b.solve(_ctx(f"dl{i}"), EquixWork(effort=2 ** 20, intended_expected_solutions=2 ** 20),
                    workers=1, deadline_monotonic=deadline)
        overs.append({"outcome": r.outcome, "overshoot_ms": 1000.0 * (time.monotonic() - deadline)})

    class Token:
        def __init__(self, at):
            self.at = at

        def is_set(self):
            return time.monotonic() >= self.at
    t0 = time.monotonic()
    rc = b.solve(_ctx("cancel"), EquixWork(effort=2 ** 20, intended_expected_solutions=2 ** 20),
                 workers=1, deadline_monotonic=None, cancel=Token(t0 + 0.3))
    cancel_latency = time.monotonic() - (t0 + 0.3)
    after = b.solve(_ctx("after-cancel"), work, workers=1,
                    deadline_monotonic=time.monotonic() + 30)
    b.close()
    ov = [o["overshoot_ms"] for o in overs]
    res["deadline"] = {"trials": len(overs), "outcomes": sorted({o["outcome"] for o in overs}),
                       "overshoot_ms": {"median": statistics.median(ov), "max": max(ov),
                                        "min": min(ov)}}
    res["cancel"] = {"outcome": rc.outcome, "latency_ms": 1000.0 * cancel_latency,
                     "next_solve": after.outcome}

    # 6. concurrent verify pool: more threads than contexts, bounded wait, no deadlock
    solver = EquixBackend(hashx_mode=mode, library_path=lib, workers=1)
    solver.start()
    sols = []
    for i in range(16):
        ctx = _ctx(f"v{i}")
        sols.append((ctx, solver.solve(ctx, work, workers=1,
                                       deadline_monotonic=time.monotonic() + 30).solution_payload))
    solver.close()
    server = EquixBackend(hashx_mode=mode, library_path=lib, role="server",
                          verify_ctx_pool_size=4, verify_ctx_wait_s="5")
    server.start()
    counts = {"ok": 0, "other": {}}
    lock = threading.Lock()

    def hammer(n):
        for k in range(n):
            ctx, payload = sols[k % len(sols)]
            v = server.verify(ctx, work, payload)
            with lock:
                if v.valid:
                    counts["ok"] += 1
                else:
                    counts["other"][v.reason] = counts["other"].get(v.reason, 0) + 1
    threads = [threading.Thread(target=hammer, args=(args.verify_per_thread,), daemon=True)
               for _ in range(16)]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    hung = sum(t.is_alive() for t in threads)
    wall = time.monotonic() - t0
    peak = server.lifecycle_summary()["contexts"]["contexts_peak_borrowed"]
    server.close()
    c = server.lifecycle_summary()["contexts"]
    res["concurrent_verify"] = {"threads": 16, "pool": 4, "calls": 16 * args.verify_per_thread,
                                "ok": counts["ok"], "rejections": counts["other"],
                                "hung_threads": hung, "wall_s": wall,
                                "verifies_per_s": 16 * args.verify_per_thread / wall,
                                "peak_borrowed": peak,
                                "verify_contexts_leaked": c["verify_contexts_allocated"]
                                - c["verify_contexts_freed"]}
    res["final"] = _snapshot()
    print(json.dumps(res))
    return 0


# --- soak --------------------------------------------------------------------------------

def cmd_soak(args):
    lib, mode = args.library, args.mode
    client = EquixBackend(hashx_mode=mode, library_path=lib, workers=args.workers)
    client.start()
    server = EquixBackend(hashx_mode=mode, library_path=lib, role="server")
    server.start()
    pids = client.lifecycle_summary()["worker_pids"]
    work = EquixWork(effort=args.effort, intended_expected_solutions=args.effort)
    rows = []
    outcomes = {}
    t0 = time.monotonic()
    end = t0 + 60.0 * args.minutes
    i = 0
    next_sample = t0
    while time.monotonic() < end:
        ctx = _ctx(i)
        r = client.solve(ctx, work, workers=args.workers, deadline_monotonic=time.monotonic() + 60)
        key = r.outcome if r.outcome != "error" else f"error:{r.backend_metrics.get('error_class')}"
        if r.outcome == "solved":
            v = server.verify(ctx, work, r.solution_payload)
            key += "+verified" if v.valid else f"+rejected:{v.reason}"
        outcomes[key] = outcomes.get(key, 0) + 1
        i += 1
        now = time.monotonic()
        if now >= next_sample:
            worker = [rss_kib(p) for p in pids]
            rows.append([f"{now - t0:.2f}", i, rss_kib(), fd_count(), thread_count(),
                         len(children())] + worker)
            next_sample = now + args.sample_s
    s = client.lifecycle_summary()
    client.close()
    server.close()
    with open(args.csv, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["elapsed_s", "solves", "parent_rss_kib", "parent_fds", "parent_threads",
                    "children"] + [f"worker{k}_rss_kib" for k in range(len(pids))])
        w.writerows(rows)
    half = rows[len(rows) // 2:]
    series = {}
    for col, name in [(2, "parent_rss_kib"), (3, "parent_fds"), (4, "parent_threads")] + [
            (6 + k, f"worker{k}_rss_kib") for k in range(len(pids))]:
        ys = [r[col] for r in rows if r[col] is not None]
        hs = [r[col] for r in half if r[col] is not None]
        series[name] = {"first": ys[0], "last": ys[-1], "min": min(ys), "max": max(ys),
                        "second_half_range": max(hs) - min(hs)}
    print(json.dumps({"mode": mode, "minutes": args.minutes, "workers": args.workers,
                      "effort": args.effort, "solves": i, "outcomes": outcomes,
                      "worker_pids_stable": s["worker_pids"] == pids,
                      "pool_degraded": s["pool_degraded"],
                      "stale_results_discarded_total": s["stale_results_discarded_total"],
                      "samples": len(rows), "series": series,
                      "children_after_close": len(children()),
                      "resources_owned_after_close": client.lifecycle_summary()["resources_owned"]}))
    return 0


# --- driver --------------------------------------------------------------------------------

def _run(sub, extra, timeout):
    cmd = [sys.executable, os.path.abspath(__file__), sub] + extra
    env = dict(os.environ, PYTHONPATH=str(_REPO_ROOT))
    t0 = time.monotonic()
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
    if p.returncode != 0:
        return {"subcommand": sub, "args": extra, "returncode": p.returncode,
                "stderr": p.stderr[-4000:]}
    out = json.loads(p.stdout.strip().splitlines()[-1])
    out.update(subcommand=sub, returncode=0, subprocess_wall_s=time.monotonic() - t0)
    return out


def cmd_all(args):
    out = pathlib.Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=False)
    stamp = args.stamp
    jsonl = out / f"lifecycle-benchmark-{stamp}.jsonl"
    common = ["--library", args.library, "--mode", args.mode]
    results = []

    def emit(r):
        r["tool"] = TOOL_VERSION
        results.append(r)
        with open(jsonl, "a") as fh:
            fh.write(json.dumps(r, default=str) + "\n")
        brief = {k: r.get(k) for k in ("subcommand", "series_id", "kind", "variant", "pass",
                                       "returncode")}
        print(f"[e7] {brief}", file=sys.stderr, flush=True)

    if "ctx-memory" in args.only:
        for variant in ("control", "solve", "verify"):
            for rep in range(5):
                emit(dict(_run("ctx-memory", common + ["--variant", variant], 600), rep=rep))
    for kind in ("control", "solve", "verify"):
        if "leak" not in args.only:
            break
        calls = args.solve_calls if kind == "solve" else args.verify_calls
        for k in range(3):
            sid = f"{args.mode}-{kind}-{k + 1}"
            emit(_run("leak-series", common + ["--kind", kind, "--series-id", sid,
                                               "--calls", str(calls),
                                               "--csv", str(out / f"leak-{sid}-{stamp}.csv")],
                      7200))
    if "lifecycle" in args.only:
        emit(_run("lifecycle", common + ["--cycles", str(args.cycles)], 3600))
    if "soak" in args.only:
        emit(_run("soak", common + ["--minutes", str(args.soak_minutes), "--workers", "2",
                                "--effort", "16",
                                "--csv", str(out / f"soak-{args.mode}-{stamp}.csv")],
                  int(60 * args.soak_minutes) + 600))
    print(json.dumps({"jsonl": str(jsonl), "entries": len(results),
                      "failed_subprocesses": [r for r in results if r.get("returncode")]},
                     default=str))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--library", default=None,
                       help="absolute path of libequix.so (default: POW_EQUIX_LIBRARY, "
                            "then ~/.local/opt/equix/lib/libequix.so, then /opt/equix/lib/libequix.so)")
        p.add_argument("--mode", choices=("compiled", "interpreted"), required=True)
    p = sub.add_parser("leak-series")
    common(p)
    p.add_argument("--kind", choices=("solve", "verify", "control"), required=True)
    p.add_argument("--series-id", required=True)
    p.add_argument("--calls", type=int, default=20_000)
    p.add_argument("--csv", required=True)
    p = sub.add_parser("ctx-memory")
    common(p)
    p.add_argument("--variant", choices=("control", "solve", "verify"), required=True)
    p = sub.add_parser("lifecycle")
    common(p)
    p.add_argument("--cycles", type=int, default=25)
    p.add_argument("--deadline-trials", type=int, default=20)
    p.add_argument("--verify-per-thread", type=int, default=500)
    p = sub.add_parser("soak")
    common(p)
    p.add_argument("--minutes", type=float, default=10.0)
    p.add_argument("--workers", type=int, default=2)
    p.add_argument("--effort", type=int, default=16)
    p.add_argument("--sample-s", type=float, default=5.0)
    p.add_argument("--csv", required=True)
    p = sub.add_parser("all")
    common(p)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--stamp", required=True)
    p.add_argument("--solve-calls", type=int, default=20_000)
    p.add_argument("--verify-calls", type=int, default=200_000)
    p.add_argument("--cycles", type=int, default=25)
    p.add_argument("--soak-minutes", type=float, default=10.0)
    p.add_argument("--only", default="ctx-memory,leak,lifecycle,soak",
                   type=lambda v: set(v.split(",")))
    args = ap.parse_args(argv)
    for attr in ("out_dir", "csv"):
        if getattr(args, attr, None) is not None:
            try:
                refuse_archive_write(getattr(args, attr))
            except ArchiveWriteRefused as exc:
                ap.error(str(exc))
    # Resolve once (option -> POW_EQUIX_LIBRARY -> ~/.local default -> system default)
    # so that every subcommand and every child process gets the same explicit path.
    args.library = os.path.realpath(resolve_library_path(args.library)[0])
    return {"leak-series": cmd_leak_series, "ctx-memory": cmd_ctx_memory,
            "lifecycle": cmd_lifecycle, "soak": cmd_soak, "all": cmd_all}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
