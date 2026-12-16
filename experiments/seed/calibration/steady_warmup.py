#!/usr/bin/env python3
"""The mandatory warm-up with a steady-frequency check before a C11 measurement's first timed
sample (owner Q4; the internal design notes item W).

The PILOT ramp (the internal design notes §5): job 526 ran 0-11.8 s
at 2100 MHz, then 4000 MHz; job 520 switched after about 3.9 s. So, before the first timed
sample, the measuring process's cpus (its affinity, or an explicit cpu list) run a busy loop,
one busy process per cpu pinned to it, for at least MIN_S = 20 s (11.8 s + 8.2 s margin) and
until the last WINDOW_S = 3 s of /proc/cpuinfo "cpu MHz" samples (one every SAMPLE_S = 0.25 s)
of every warmed cpu lie within TOLERANCE = 2 % of that cpu's median over the window. A cpu that
is not steady by MAX_S = 60 s fails the warm-up (SteadyWarmupError: the tool exits non-zero);
it never passes silently.

The evidence (every sample, the duration, each cpu's steady MHz, the constants, the UTC times
and the verdict) is appended as one JSON line to the file that SEED_STEADY_WARMUP names.
in_node.py sets the variable to <record dir>/warmup-<label>.jsonl, records the evidence and
refuses a measurement without steady evidence (evidence_problems, which every reader of an
in-node record re-applies through in_node.refusal_problems).

Without SEED_STEADY_WARMUP, maybe_warm_up does nothing: laptop and Docker runs are unchanged.

Campaign fixes stage 8 (F-26; owner 2026-11-07: "clock regime = cold, as the campaign runs"):
the warm-up has a clock regime, SEED_CLOCK_REGIME, default "cold". In the cold regime the
warm-up matches the campaign clients' in-run behaviour: no busy loop, an idle gap of IDLE_GAP_S
= 2 s (the legit cohort's interval) before the first timed sample, with its /proc/cpuinfo MHz
evidence (COLD_SCHEMA), and the same gap before every later timed sample (sample_gap, which the
measuring tools call; nothing without SEED_STEADY_WARMUP). The regime "steady" keeps the steady
warm-up above. The F-01 diagnosis's Run C-a: at T = 5,000 an eval after a 2-s idle gap takes
125.7 ms, after a 15-s spin 39.3 ms; the campaign's legit evals (Run D) 123.4 ms.
"""

import datetime
import json
import os
import statistics
import subprocess
import sys
import time

ENV = "SEED_STEADY_WARMUP"
SCHEMA = "seed-steady-warmup/1"
MIN_S = 20.0          # the longest observed ramp (11.8 s, job 526) + 8.2 s margin
WINDOW_S = 3.0        # the steady window
TOLERANCE = 0.02      # every window sample within 2 % of the cpu's window median
SAMPLE_S = 0.25       # one /proc/cpuinfo sample every 0.25 s
MAX_S = 60.0          # not steady by then: the warm-up fails
CPUINFO = "/proc/cpuinfo"
SOURCE = "/proc/cpuinfo cpu MHz"
CONSTANTS = {"min_s": MIN_S, "window_s": WINDOW_S, "tolerance": TOLERANCE,
             "sample_s": SAMPLE_S, "max_s": MAX_S, "source": SOURCE}
MIN_WINDOW_SAMPLES = int(round(WINDOW_S / SAMPLE_S))
# stage 8: the clock regime of the warm-up (SEED_CLOCK_REGIME)
REGIME_ENV = "SEED_CLOCK_REGIME"
REGIMES = ("cold", "steady")
DEFAULT_REGIME = "cold"
IDLE_GAP_S = 2.0      # the legit cohort's interval (legit_interval), the in-run idle gap
COLD_SCHEMA = "seed-cold-gap/1"
COLD_CONSTANTS = {"gap_s": IDLE_GAP_S, "sample_s": SAMPLE_S, "source": SOURCE}
# R1R-9 (2026-11-05): the evidence starts with the warm-up (its first sample within one sample
# period), its times strictly increase, and no two samples lie more than MAX_GAP_S apart
MAX_GAP_S = 4 * SAMPLE_S
_EPS = 1e-9
# one busy process per warmed cpu: it pins itself, checks the pin (exit 3 otherwise) and spins
_BUSY = ("import os, sys\n"
         "cpu = int(sys.argv[1])\n"
         "os.sched_setaffinity(0, {cpu})\n"
         "if os.sched_getaffinity(0) != {cpu}:\n"
         "    sys.exit(3)\n"
         "while True:\n"
         "    pass\n")


class SteadyWarmupError(SystemExit):
    """The warm-up failed (its evidence is written when the file can be): the tool exits 1."""

    def __init__(self, message):
        super().__init__(f"steady warm-up failed: {message}")
        self.reason = message


def active():
    return bool(os.environ.get(ENV))


def regime():
    """The warm-up's clock regime: SEED_CLOCK_REGIME, default DEFAULT_REGIME (stage 8); an
    unknown value fails (SteadyWarmupError), never falls back."""
    value = os.environ.get(REGIME_ENV) or DEFAULT_REGIME
    if value not in REGIMES:
        raise SteadyWarmupError(f"{REGIME_ENV}={value!r} is not one of {REGIMES}")
    return value


def sample_gap(sleep=time.sleep):
    """Stage 8: the in-run idle gap before a timed sample: IDLE_GAP_S of sleep in the cold
    regime when the warm-up is active (SEED_STEADY_WARMUP); nothing otherwise. Returns the
    seconds slept."""
    if not active() or regime() != "cold":
        return 0.0
    sleep(IDLE_GAP_S)
    return IDLE_GAP_S


def parse_cpuinfo_mhz(text):
    """{cpu: its "cpu MHz" as a float, or None when its processor block has none}."""
    out, cpu = {}, None
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if key == "processor":
            cpu = int(value) if value.isdigit() else None
            if cpu is not None:
                out.setdefault(cpu, None)
        elif key == "cpu MHz" and cpu is not None:
            try:
                out[cpu] = float(value)
            except ValueError:
                out[cpu] = None
    return out


def read_cpuinfo(path=CPUINFO):
    with open(path) as fh:
        return fh.read()


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class BusyWorkers:
    """One busy interpreter per cpu (a process, so each really loads its own cpu)."""

    def __init__(self, cpus):
        self.procs = {}
        try:
            for cpu in cpus:
                self.procs[cpu] = subprocess.Popen(
                    [sys.executable, "-I", "-c", _BUSY, str(cpu)], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
        except BaseException:
            self.stop()
            raise

    def exited(self):
        """{cpu: exit status} of the busy workers that ended (none expected)."""
        return {cpu: p.returncode for cpu, p in self.procs.items() if p.poll() is not None}

    def stop(self):
        for p in self.procs.values():
            if p.poll() is None:
                p.terminate()
        for p in self.procs.values():
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def window_stats(samples, cpus):
    """The steady window of ``samples`` (those within WINDOW_S of the last one): per cpu its n,
    median, min, max and whether every value lies within TOLERANCE of the median; None when the
    window holds fewer than MIN_WINDOW_SAMPLES samples."""
    if not samples:
        return None
    last = samples[-1]["t"]
    window = [s for s in samples if s["t"] >= last - WINDOW_S - _EPS]
    if len(window) < MIN_WINDOW_SAMPLES:
        return None
    out = {}
    for cpu in cpus:
        values = [s["mhz"].get(str(cpu)) for s in window]
        if any(not isinstance(v, (int, float)) or v <= 0 for v in values):
            out[str(cpu)] = {"n": len(values), "median": None, "min": None, "max": None,
                             "steady": False}
            continue
        med = statistics.median(values)
        out[str(cpu)] = {"n": len(values), "median": med, "min": min(values), "max": max(values),
                         "steady": all(abs(v - med) <= TOLERANCE * med for v in values)}
    return out


def is_steady(samples, cpus):
    """True when the last sample is at or after MIN_S and its window is steady on every cpu."""
    if not samples or samples[-1]["t"] < MIN_S - _EPS:
        return False
    stats = window_stats(samples, cpus)
    return stats is not None and all(v["steady"] for v in stats.values())


def _entry_time(text):
    if not isinstance(text, str):
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.datetime.strptime(text, fmt).replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
    return None


def evidence_problems(entry, cpus=None, span=None):
    """Why an evidence entry does not show a steady warm-up (empty when it does): re-checked from
    its own samples, so a reader needs only the entry. ``cpus``: the measurement's cpus, which
    must hold every warmed cpu. ``span``: (start, end), aware datetimes of the record that holds
    the entry (whole seconds): the entry's UTC times must lie inside it (R1R-9). Stage 8: a
    cold-regime entry (COLD_SCHEMA) is checked by cold_evidence_problems."""
    if not isinstance(entry, dict):
        return ["not an evidence object"]
    if entry.get("schema") == COLD_SCHEMA:
        return cold_evidence_problems(entry, cpus=cpus, span=span)
    out = []
    if entry.get("schema") != SCHEMA:
        out.append(f"schema {entry.get('schema')!r} is not {SCHEMA!r}")
    if entry.get("constants") != CONSTANTS:
        out.append(f"constants {entry.get('constants')!r} are not {CONSTANTS!r}")
    if entry.get("passed") is not True:
        out.append(f"the warm-up did not pass ({entry.get('reason')})")
    warmed = entry.get("cpus")
    if not isinstance(warmed, list) or not warmed or not all(type(c) is int for c in warmed):
        return out + [f"no warmed cpus ({warmed!r})"]
    if cpus is not None and not set(warmed) <= set(cpus):
        out.append(f"warmed cpus {sorted(set(warmed) - set(cpus))} are not measured cpus "
                   f"{sorted(cpus)}")
    samples = entry.get("samples")
    if not isinstance(samples, list) or not samples or not all(
            isinstance(s, dict) and isinstance(s.get("t"), (int, float))
            and isinstance(s.get("mhz"), dict) for s in samples):
        return out + ["no samples"]
    times = [s["t"] for s in samples]
    if times[0] > SAMPLE_S + _EPS or times[0] < 0:     # R1R-9: it starts with the warm-up
        out.append(f"the first sample is at {times[0]} s, not within {SAMPLE_S} s of the start")
    if any(b <= a for a, b in zip(times, times[1:])):
        out.append("the sample times do not strictly increase")
    gap = max((b - a for a, b in zip(times, times[1:])), default=0.0)
    if gap > MAX_GAP_S + _EPS:
        out.append(f"a gap of {gap:.3f} s between samples exceeds {MAX_GAP_S} s")
    if span is not None:
        begin, end = _entry_time(entry.get("utc_start")), _entry_time(entry.get("utc_end"))
        lo, hi = span
        if begin is None or end is None:
            out.append("the entry's utc_start or utc_end is unreadable")
        elif lo is None or hi is None:
            out.append("the record's start or end UTC is unreadable")
        elif begin < lo or end > hi + datetime.timedelta(seconds=1) or end < begin:
            out.append(f"the entry's span {entry.get('utc_start')} .. {entry.get('utc_end')} "
                       f"is not inside the record's")
    if times[-1] < MIN_S - _EPS:
        out.append(f"it lasted {times[-1]} s < MIN_S {MIN_S} s")
    if times[-1] > MAX_S + SAMPLE_S:
        out.append(f"it lasted {times[-1]} s > MAX_S {MAX_S} s")
    if not is_steady(samples, warmed):
        out.append(f"the last {WINDOW_S} s of samples are not within {TOLERANCE:.0%} of their "
                   "median on every warmed cpu")
    else:
        medians = {c: v["median"] for c, v in window_stats(samples, warmed).items()}
        if entry.get("steady_mhz") != medians:
            out.append(f"steady_mhz {entry.get('steady_mhz')!r} is not the window's {medians!r}")
    return out


def cold_evidence_problems(entry, cpus=None, span=None):
    """Stage 8: why a cold-regime entry does not show the in-run idle gap (empty when it does):
    its schema, constants and regime; a passed gap; the measured cpus; samples that start with
    the gap, strictly increase, have no gap above MAX_GAP_S and cover IDLE_GAP_S (to one sample
    period); the entry's UTC times inside the record's ``span``."""
    out = []
    if entry.get("constants") != COLD_CONSTANTS:
        out.append(f"constants {entry.get('constants')!r} are not {COLD_CONSTANTS!r}")
    if entry.get("regime") != "cold":
        out.append(f"regime {entry.get('regime')!r} is not 'cold'")
    if entry.get("passed") is not True:
        out.append(f"the idle gap did not pass ({entry.get('reason')})")
    gapped = entry.get("cpus")
    if not isinstance(gapped, list) or not gapped or not all(type(c) is int for c in gapped):
        return out + [f"no cpus ({gapped!r})"]
    if cpus is not None and not set(gapped) <= set(cpus):
        out.append(f"cpus {sorted(set(gapped) - set(cpus))} are not measured cpus "
                   f"{sorted(cpus)}")
    samples = entry.get("samples")
    if not isinstance(samples, list) or not samples or not all(
            isinstance(s, dict) and isinstance(s.get("t"), (int, float))
            and isinstance(s.get("mhz"), dict) for s in samples):
        return out + ["no samples"]
    times = [s["t"] for s in samples]
    if times[0] > SAMPLE_S + _EPS or times[0] < 0:
        out.append(f"the first sample is at {times[0]} s, not within {SAMPLE_S} s of the start")
    if any(b <= a for a, b in zip(times, times[1:])):
        out.append("the sample times do not strictly increase")
    gap = max((b - a for a, b in zip(times, times[1:])), default=0.0)
    if gap > MAX_GAP_S + _EPS:
        out.append(f"a gap of {gap:.3f} s between samples exceeds {MAX_GAP_S} s")
    if times[-1] < IDLE_GAP_S - SAMPLE_S - _EPS or times[-1] > IDLE_GAP_S + SAMPLE_S + _EPS:
        out.append(f"the samples end at {times[-1]} s, not at the {IDLE_GAP_S}-s gap's end")
    if span is not None:
        begin, end = _entry_time(entry.get("utc_start")), _entry_time(entry.get("utc_end"))
        lo, hi = span
        if begin is None or end is None:
            out.append("the entry's utc_start or utc_end is unreadable")
        elif lo is None or hi is None:
            out.append("the record's start or end UTC is unreadable")
        elif begin < lo or end > hi + datetime.timedelta(seconds=1) or end < begin:
            out.append(f"the entry's span {entry.get('utc_start')} .. {entry.get('utc_end')} "
                       f"is not inside the record's")
    return out


def idle_gap(label, cpus=None, *, path, clock=time.monotonic, sleep=time.sleep,
             read_cpuinfo=read_cpuinfo, utcnow=_utcnow, log=sys.stderr):
    """Stage 8: the cold regime's warm-up: no busy loop, an idle gap of IDLE_GAP_S with the
    cpus' "cpu MHz" sampled every SAMPLE_S; append the evidence (COLD_SCHEMA) to ``path`` and
    return it. SteadyWarmupError when a cpu has no "cpu MHz" or the evidence cannot be
    written."""
    cpus = sorted(set(os.sched_getaffinity(0) if cpus is None else cpus))
    entry = {"schema": COLD_SCHEMA, "regime": "cold", "label": label, "pid": os.getpid(),
             "cpus": cpus, "constants": dict(COLD_CONSTANTS), "utc_start": utcnow(),
             "utc_end": None, "passed": False, "reason": None, "duration_s": None,
             "samples": []}
    samples = entry["samples"]
    if not cpus:
        entry["reason"] = "no cpu"
    else:
        t0, k = clock(), 0
        while True:
            t = clock() - t0
            try:
                mhz = parse_cpuinfo_mhz(read_cpuinfo())
            except OSError as exc:
                entry["reason"] = f"cannot read {CPUINFO}: {exc}"
                break
            absent = [c for c in cpus if mhz.get(c) is None]
            if absent:
                entry["reason"] = f"{CPUINFO} gives no 'cpu MHz' for cpus {absent}"
                break
            samples.append({"t": round(t, 6), "mhz": {str(c): mhz[c] for c in cpus}})
            if t >= IDLE_GAP_S - _EPS:
                entry["passed"], entry["reason"] = True, "idle gap"
                break
            k += 1
            sleep(max(0.0, t0 + min(k * SAMPLE_S, IDLE_GAP_S) - clock()))
    entry["utc_end"] = utcnow()
    if samples:
        entry["duration_s"] = samples[-1]["t"]
    try:
        with open(path, "a") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        raise SteadyWarmupError(f"{label}: cannot write the evidence to {path}: {exc}") from exc
    if not entry["passed"]:
        raise SteadyWarmupError(f"{label}: {entry['reason']} (evidence: {path})")
    if log is not None:
        print(f"[cold-gap] {label}: idle {entry['duration_s']:.2f} s on cpus {cpus}",
              file=log, flush=True)
    return entry


def warm_up(label, cpus=None, *, path, clock=time.monotonic, sleep=time.sleep,
            read_cpuinfo=read_cpuinfo, start_workers=BusyWorkers, utcnow=_utcnow,
            log=sys.stderr):
    """Warm ``cpus`` (default: this process's affinity) until steady (module docstring); append
    the evidence to ``path`` and return it. SteadyWarmupError when not steady by MAX_S, when a
    cpu has no "cpu MHz", when a busy worker ends, or when the evidence cannot be written."""
    cpus = sorted(set(os.sched_getaffinity(0) if cpus is None else cpus))
    entry = {"schema": SCHEMA, "label": label, "pid": os.getpid(), "cpus": cpus,
             "constants": dict(CONSTANTS), "utc_start": utcnow(), "utc_end": None,
             "passed": False, "reason": None, "duration_s": None, "steady_mhz": None,
             "window": None, "samples": []}
    samples = entry["samples"]
    if not cpus:
        entry["reason"] = "no cpu to warm"
    else:
        workers = start_workers(cpus)
        try:
            t0, k = clock(), 0
            while True:
                t = clock() - t0
                dead = workers.exited()
                if dead:
                    entry["reason"] = f"busy workers ended: {dead}"
                    break
                try:
                    mhz = parse_cpuinfo_mhz(read_cpuinfo())
                except OSError as exc:
                    entry["reason"] = f"cannot read {CPUINFO}: {exc}"
                    break
                absent = [c for c in cpus if c not in mhz]
                missing = [c for c in cpus if c in mhz and mhz[c] is None]
                if absent or missing:
                    entry["reason"] = "; ".join(filter(None, [
                        absent and f"{CPUINFO} has no processor block for cpus {absent}",
                        missing and f"the processor block of cpus {missing} has no 'cpu MHz'"]))
                    break
                samples.append({"t": round(t, 6), "mhz": {str(c): mhz[c] for c in cpus}})
                if is_steady(samples, cpus):
                    entry["passed"] = True
                    entry["reason"] = "steady"
                    break
                if t >= MAX_S - _EPS:
                    entry["reason"] = (f"not steady within {MAX_S} s (the last {WINDOW_S} s "
                                       f"within {TOLERANCE:.0%} of the median on every cpu)")
                    break
                k += 1
                sleep(max(0.0, t0 + k * SAMPLE_S - clock()))
        finally:
            workers.stop()
    entry["utc_end"] = utcnow()
    if samples:
        entry["duration_s"] = samples[-1]["t"]
        stats = window_stats(samples, cpus)
        entry["window"] = stats
        if stats is not None:
            entry["steady_mhz"] = {c: v["median"] for c, v in stats.items()}
    try:
        with open(path, "a") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        raise SteadyWarmupError(f"{label}: cannot write the evidence to {path}: {exc}") from exc
    if not entry["passed"]:
        raise SteadyWarmupError(f"{label}: {entry['reason']} (evidence: {path})")
    if log is not None:
        print(f"[steady-warmup] {label}: steady after {entry['duration_s']:.2f} s on cpus "
              f"{cpus}: {entry['steady_mhz']} MHz", file=log, flush=True)
    return entry


def maybe_warm_up(label, cpus=None, **kw):
    """When SEED_STEADY_WARMUP names the evidence file: the regime's warm-up (stage 8: the cold
    regime's idle gap, idle_gap; the steady regime's warm_up); otherwise nothing (None)."""
    path = os.environ.get(ENV)
    if not path:
        return None
    if regime() == "cold":
        kw.pop("start_workers", None)
        return idle_gap(label, cpus, path=path, **kw)
    return warm_up(label, cpus, path=path, **kw)


def read_evidence(path):
    """(entries, error) of an evidence file: error is None, or why it cannot be read."""
    try:
        with open(path) as fh:
            lines = [line for line in fh.read().splitlines() if line.strip()]
    except FileNotFoundError:
        return [], f"{path} does not exist (the measured command wrote no warm-up evidence)"
    except OSError as exc:
        return [], f"cannot read {path}: {exc}"
    entries = []
    for i, line in enumerate(lines, 1):
        try:
            entries.append(json.loads(line))
        except ValueError as exc:
            return entries, f"{path} line {i} is not JSON: {exc}"
    return entries, None
