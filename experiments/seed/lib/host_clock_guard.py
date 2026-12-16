#!/usr/bin/env python3
"""The host-clock guard of the campaign runner (owner, 2026-11-12: "Add a host-clock check
before every campaign run: if the clock is slow, the run waits and doesn't start. Record the
frequency at the start and end of each run, as today.").

Why. cluster-l40 has a slow clock state: for minutes to hours a busy cpu is held near 1500 MHz
(0.72 of its 2100 MHz base) instead of the base and turbo clocks; it starts and ends abruptly
(the internal design notes, sessions 6 to 8). A run measured in
it is not comparable with the calibration. The calibration check already probes before each
quantity (container_calibration_check.host_clock_wait, owner 2026-11-11); this guard applies
the same probe before every campaign run.

The probe is the check's own (container_calibration_check.host_clock_probe, one function, one
set of constants): a busy loop of HOST_CLOCK_PROBE_S on the cpu, its /proc/cpuinfo "cpu MHz"
read every HOST_CLOCK_SAMPLE_S; "stable" when the median of the last HOST_CLOCK_WINDOW_S of
readings is at least HOST_CLOCK_SLOW_FRACTION of the cpu's base frequency, "slow" under it,
"unavailable" when a figure cannot be read. A round probes the first cpu of every measured
host, one after the other (campaign manifest v13: the server's 7, legit-1's 8, attacker-1's
10, the cpus of the check's cells and of the clockwait job). A round is stable only when every
probe is stable: "unavailable" never starts a run (a run without readable cpu MHz is VOID
MHZ_UNSAMPLED anyway).

The rule (campaign_runner.Runner.clock_guard). After the pre-run gate has passed, one round. All
stable: the run starts (the round is the run's start record). Otherwise the run does not start:
the runner sleeps RECHECK_S and probes again until CONSECUTIVE_STABLE rounds in a row are stable
(the clockwait job's criterion), then runs the whole pre-run gate again and one more round. The
probe's own load is on measured cpus, so it never overlaps the gate's samples: a round runs
after a gate has passed or before the next one starts, and it ends before the driver starts
(the driver needs minutes of setup before the first client request, so the probe leaves no
turbo or thermal state behind in the measurement). The wait has no limit of its own: the
Slurm job's remaining time ends it (the next chained job waits again). Waiting is never an
attempt.

Records. Every round, with every reading, is a line of the state directory's
host-clock.jsonl; a wait is a line of clock-waits.jsonl. The start round is the attempt's
host-clock-start.json, which the driver keeps in the run directory (host_clock_guard.json;
run_manifest.txt names it), and its summary is in the attempt's start line (host_clock). When
the driver has exited and the attempt's end line is written, the runner probes once more (the
attempt's host-clock-end.json and a host-clock.jsonl line with the attempt's number): evidence
only, a slow reading there voids nothing, and the validated run directory is not touched (the
run's own cpu-mhz.csv and cpu_mhz.start|middle|end stay the record of the clock during the
run).

CLI: ``host_clock_guard.py probe --cpu N`` pins itself to cpu N, probes and prints the probe as
one JSON line with its affinity after the probe (the runner starts it once per cpu and takes
only a probe that says it ran on that cpu alone; the runner itself stays on its own cpu).
"""

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CALIBRATION_DIR = os.path.join(os.path.dirname(HERE), "calibration")

SCHEMA = "seed-host-clock-guard/1"
CONSECUTIVE_STABLE = 3          # stable rounds in a row that end a wait (the clockwait job's)
PROBE_TIMEOUT_S = 60.0          # one probe process (the probe itself is HOST_CLOCK_PROBE_S)
START_FILE = "host-clock-start.json"    # in the attempt directory; the driver copies it
END_FILE = "host-clock-end.json"
STABLE, SLOW, UNAVAILABLE = "stable", "slow", "unavailable"


def _check():
    """container_calibration_check, imported by name from its directory: the guard and the
    check share one probe and one set of constants."""
    if CALIBRATION_DIR not in sys.path:
        sys.path.insert(0, CALIBRATION_DIR)
    import container_calibration_check
    return container_calibration_check


def constants():
    """The probe's constants (the check's) and the guard's own."""
    c = _check()
    return dict(c.HOST_CLOCK_CONSTANTS, consecutive_stable=CONSECUTIVE_STABLE)


def recheck_s():
    return _check().HOST_CLOCK_RECHECK_S


def probe_cpu(cpu, *, run=subprocess.run, python=None):
    """One probe of ``cpu`` in a process of its own, pinned to it. Never raises: a probe that
    cannot run is "unavailable" with the reason."""
    argv = [python or sys.executable, "-B", os.path.abspath(__file__), "probe", "--cpu", str(cpu)]
    try:
        r = run(argv, capture_output=True, text=True, timeout=PROBE_TIMEOUT_S)
        if r.returncode != 0:
            raise RuntimeError(f"exit {r.returncode}: {(r.stderr or '').strip()[-300:]}")
        doc = json.loads(r.stdout)
        # the probe ran on the cpu it names, pinned to it alone
        if not isinstance(doc, dict) or doc.get("core") != cpu \
                or doc.get("affinity") != [cpu] \
                or doc.get("state") not in (STABLE, SLOW, UNAVAILABLE):
            raise RuntimeError(f"unexpected probe output: {r.stdout.strip()[:300]}")
        return doc
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        return {"core": cpu, "base_mhz": None, "busy_mhz": None, "threshold_mhz": None,
                "samples": [], "state": UNAVAILABLE, "error": f"{type(exc).__name__}: {exc}"}


def round_state(probes):
    """A round's state: stable only when every probe is; slow when any probe is slow;
    otherwise unavailable."""
    states = [p.get("state") for p in probes]
    if states and all(s == STABLE for s in states):
        return STABLE
    return SLOW if SLOW in states else UNAVAILABLE


def probe_round(cpus, *, probe=probe_cpu, utc):
    """One round: every cpu of ``cpus`` probed in turn. ``utc()`` gives the stamp text."""
    start = utc()
    probes = [dict(probe(cpu)) for cpu in cpus]
    return {"schema": SCHEMA, "start_utc": start, "end_utc": utc(), "cpus": list(cpus),
            "state": round_state(probes), "probes": probes}


def summary(round_doc):
    """A round without its readings: what an attempt's start and end lines hold."""
    return {"state": round_doc["state"], "start_utc": round_doc["start_utc"],
            "end_utc": round_doc["end_utc"],
            "busy_mhz": {str(p["core"]): p.get("busy_mhz") for p in round_doc["probes"]},
            "threshold_mhz": {str(p["core"]): p.get("threshold_mhz")
                              for p in round_doc["probes"]},
            "states": {str(p["core"]): p.get("state") for p in round_doc["probes"]}}


def write_json(path, doc):
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(doc, fh, sort_keys=True, indent=1)
        fh.write("\n")
    os.replace(tmp, path)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("probe", help="pin to --cpu, probe the host clock, print one JSON line")
    p.add_argument("--cpu", type=int, required=True)
    args = ap.parse_args(argv)
    os.sched_setaffinity(0, {args.cpu})
    actual = sorted(os.sched_getaffinity(0))
    if actual != [args.cpu]:
        print(f"affinity is {actual}, wanted [{args.cpu}]", file=sys.stderr)
        return 1
    doc = dict(_check().host_clock_probe(args.cpu), affinity=sorted(os.sched_getaffinity(0)))
    print(json.dumps(doc, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
