#!/usr/bin/env python3
"""The Reduction Factor of the SEED comparison (owner decision D-A3).

    python3 experiments/seed/validation/reduction_factor.py DEFENSE_OFF_RUN DEFENDED_RUN \
        [--profile P] [--out PATH]

RF = the attacker's successful throughput in a defense-off run (DEFENSE=off) of the defended
run's own arm divided by the attacker's successful throughput in a defended run, both measured:

- successful requests: attacker client rows with outcome completed_granted or
  completed_redeemed (requests the server served);
- throughput: successful requests / the run's attacker span (validate_seed_run.
  attacker_throughput). TOPO-02 (owner, 2026-10-19): the span is the mean of the attacker
  processes' active windows, each from its first request's start (issue_ts_wall) to its last
  request's end (terminal_ts_wall), wall clock, so the seeded random start of each process
  (kept) and the time after its last request are never attack time.

Both runs are validated again here (a VALID marker or validation.json is never trusted) and
must be RUN_VALID under the same profile, campaign manifest (version and sha256) and attacker
structure, with the same pinned timeline (TIMELINE_KEYS: provisional reading P-B19 of "the
same run duration"; each run's own measured span is its denominator). No request count is
written here: every input is read from the two runs.

D3 (a) (server-readiness batch, 2026-10-26): no cross-arm RF (RF_CROSS_ARM). The baseline has
the defended run's attacker structure: a VDF attacker is k processes, so the same attacker_k
(RF_K_MISMATCH); a PoW attacker is one process, so the same attacker_workers
(RF_STRUCTURE_MISMATCH), and its baseline's k is free: with the defense off its k solver
workers serve no puzzle.

W5 (D5): a time-bounded run (count_based False) is measured by its steady throughput
(validate_seed_run.attacker_throughput_steady, the report's attacker_throughput_steady): the
served requests that ended inside each attacker process's steady window, over its length. A
pair of time-bounded runs needs only the same pace and mode (TIME_BOUNDED_TIMELINE_KEYS): one
90-s defense-off baseline per attacker configuration serves every T level.

With several attacker hosts (C7b, docs/plan_multihost.md E13) the RF stays pooled over them,
and each run's per-host throughputs are reported beside it (defense_off.hosts,
defended.hosts).

Prints one JSON object; --out PATH also writes a computed result to PATH (a path the caller
builds with scripts/lib/results_layout.py), never over an existing file. Exit status: 0
computed; 2 refused (ReductionFactorError: the code names the reason; never an infinite or
NaN RF) or a usage error. The aggregate asks for an infinite RF where the defended run
served no attacker request and the defense-off run served some (allow_infinite, AGG-6).
"""

import argparse
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import validate_seed_run as vsr  # noqa: E402

SCHEMA = "seed-reduction-factor/1"
# run_manifest.txt keys of the pinned timeline that must be equal in both runs (P-B19)
TIMELINE_KEYS = ("bgp_warmup_sec", "window_a_sec", "window_b_sec", "window_c_sec",
                 "count_based", "legit_count", "legit_interval", "legit_jitter",
                 "attacker_count", "attacker_interval", "solve_timeout", "phase_b_delay")
# W5 (D5): a pair of time-bounded runs divides steady throughputs, and one 90-s defense-off
# baseline per attacker configuration serves every T level, so their durations, warm-ups and
# solve timeouts may differ; their pace and mode may not
TIME_BOUNDED_TIMELINE_KEYS = ("bgp_warmup_sec", "count_based", "attacker_interval",
                              "phase_b_delay")
IDENTITY_KEYS = ("campaign_manifest_version", "campaign_manifest_sha256")


class ReductionFactorError(ValueError):
    def __init__(self, code, detail):
        super().__init__(f"{code}: {detail}")
        self.code = code


def _throughput(out, m, label):
    # W5: a time-bounded run's throughput is its steady one (validate_seed_run's
    # attacker_throughput_steady, in the report from schema 7); without it, no RF
    key = "attacker_throughput_steady" if vsr.time_bounded(m) else "attacker_throughput"
    tp = (out.get("report") or {}).get(key) or {}
    span, successes = tp.get("span_s"), tp.get("successes")
    if not (type(span) in (int, float) and math.isfinite(span) and span > 0) \
            or type(successes) is not int or successes < 0:
        raise ReductionFactorError("RF_SPAN_INVALID", f"the {label} run has no valid attacker "
                                                      f"span or success count ({tp!r})")
    return successes, span


def reduction_factor(off_out, off_m, defended_out, defended_m, *, allow_infinite=False):
    """The RF from two validator results and their run manifests (dicts). With
    ``allow_infinite`` (AGG-6, owner 2026-10-18: the aggregate's pairs) a defended run that
    served no attacker request gives RF = inf when the defense-off run served some; without
    it, as on the command line, that is refused (RF_UNDEFINED). 0 / 0 is refused either
    way."""
    for label, out in (("defense-off", off_out), ("defended", defended_out)):
        if out.get("structured_status") != "RUN_VALID":
            raise ReductionFactorError("RF_RUN_VOID", f"the {label} run is "
                                                      f"{out.get('structured_status')!r}")
    if off_m.get("defense") != "off":
        raise ReductionFactorError("RF_NOT_BASELINE", f"the first run is arm="
                                                      f"{off_m.get('arm')!r} defense="
                                                      f"{off_m.get('defense')!r}; the baseline "
                                                      f"is a run with defense off")
    if defended_m.get("defense") != "on":
        raise ReductionFactorError("RF_NOT_DEFENDED", f"the second run has defense="
                                                      f"{defended_m.get('defense')!r}")
    # D3 (a): no cross-arm RF; the baseline is the defended run's own arm
    if off_m.get("arm") is None or off_m.get("arm") != defended_m.get("arm"):
        raise ReductionFactorError("RF_CROSS_ARM", f"the baseline is arm {off_m.get('arm')!r}, "
                                                   f"the defended run arm "
                                                   f"{defended_m.get('arm')!r}: no cross-arm "
                                                   f"RF (D3 (a))")
    # its attacker structure: a VDF attacker is k processes (D-1), so the same k; a PoW attacker
    # is one process, whose k solver workers serve no puzzle with the defense off, so its
    # baseline's k is free
    if off_m["arm"] == "vdf":
        if off_m.get("attacker_k") is None or \
                off_m.get("attacker_k") != defended_m.get("attacker_k"):
            raise ReductionFactorError("RF_K_MISMATCH", f"attacker_k {off_m.get('attacker_k')!r} "
                                                        f"!= {defended_m.get('attacker_k')!r}")
    elif off_m.get("attacker_workers") is None or \
            off_m.get("attacker_workers") != defended_m.get("attacker_workers"):
        raise ReductionFactorError("RF_STRUCTURE_MISMATCH",
                                   f"attacker_workers {off_m.get('attacker_workers')!r} != "
                                   f"{defended_m.get('attacker_workers')!r}")
    for key in IDENTITY_KEYS:
        if off_m.get(key) is None or off_m.get(key) != defended_m.get(key):
            raise ReductionFactorError("RF_MANIFEST_MISMATCH", f"{key} {off_m.get(key)!r} != "
                                                               f"{defended_m.get(key)!r}")
    if off_m.get("campaign_profile") is None or \
            off_m.get("campaign_profile") != defended_m.get("campaign_profile"):
        raise ReductionFactorError("RF_PROFILE_MISMATCH",
                                   f"campaign_profile {off_m.get('campaign_profile')!r} != "
                                   f"{defended_m.get('campaign_profile')!r}")
    keys = TIME_BOUNDED_TIMELINE_KEYS if vsr.time_bounded(off_m) and \
        vsr.time_bounded(defended_m) else TIMELINE_KEYS
    for key in keys:
        if off_m.get(key) is None or off_m.get(key) != defended_m.get(key):
            raise ReductionFactorError("RF_DURATION_MISMATCH", f"{key} {off_m.get(key)!r} != "
                                                               f"{defended_m.get(key)!r}")
    off_s, off_span = _throughput(off_out, off_m, "defense-off")
    def_s, def_span = _throughput(defended_out, defended_m, "defended")
    if def_s == 0 and not (allow_infinite and off_s > 0):
        raise ReductionFactorError("RF_UNDEFINED", "the defended run served no attacker "
                                                   "request: the RF is undefined")
    off_tp, def_tp = off_s / off_span, def_s / def_span
    # the defended run's k (a PoW baseline's own k may differ: D3 (a))
    return {"schema": SCHEMA, "reduction_factor": off_tp / def_tp if def_s else math.inf,
            "attacker_k": defended_m.get("attacker_k"),
            "campaign_profile": off_m["campaign_profile"],
            "campaign_manifest_sha256": off_m["campaign_manifest_sha256"],
            "defense_off": {"arm": off_m.get("arm"), "run_idx": off_m.get("run_idx"),
                            "attacker_k": off_m.get("attacker_k"),
                            "successes": off_s, "span_s": off_span,
                            "successes_per_s": off_tp},
            "defended": {"arm": defended_m.get("arm"), "run_idx": defended_m.get("run_idx"),
                         "successes": def_s, "span_s": def_span, "successes_per_s": def_tp}}


def host_throughputs(run_dir, m, steady=None):
    """E13: {attacker host: validate_seed_run.attacker_throughput of its processes} of a
    RUN_VALID run, from the validator's host map and client rows; W5: of a time-bounded run,
    attacker_throughput_steady with the warm-up and duration of the run's ``steady`` block."""
    v = vsr.Validation(run_dir, "attack")
    hosts = vsr.check_host_map(v, m)
    records = vsr.load_clients(v, m, hosts)
    if hosts is None or v.voids:
        raise ReductionFactorError("RF_RUN_VOID", f"{run_dir}: the host map or the client rows "
                                                  f"do not load ({v.voids})")
    if vsr.time_bounded(m) and steady is None:
        raise ReductionFactorError("RF_SPAN_INVALID", f"{run_dir}: a time-bounded run without "
                                                      f"a steady throughput")

    def measure(processes):
        if not vsr.time_bounded(m):
            return vsr.attacker_throughput(processes)
        return vsr.attacker_throughput_steady(processes, warmup_s=steady["warmup_s"],
                                              duration_s=steady["duration_s"])
    return {h["name"]: measure(
        {proc: rows for proc, (_role, rows) in records.items()
         if hosts["procs"].get(proc) == h["name"]})
        for h in hosts["clients"] if h["role"] == "attacker"}


def compute(off_dir, defended_dir, profile="campaign"):
    """Validates both run directories again and returns the RF result."""
    outs, manifests = [], []
    for run_dir in (off_dir, defended_dir):
        outs.append(vsr.validate(run_dir, "attack", profile=profile))
        try:
            manifests.append(vsr.read_manifest(os.path.join(run_dir, "run_manifest.txt")))
        except OSError as exc:
            raise ReductionFactorError("RF_RUN_VOID", f"{run_dir}: {exc}") from exc
    result = reduction_factor(outs[0], manifests[0], outs[1], manifests[1])
    for label, run_dir, m, out in (("defense_off", off_dir, manifests[0], outs[0]),
                                   ("defended", defended_dir, manifests[1], outs[1])):
        result[label]["hosts"] = host_throughputs(
            run_dir, m, steady=out["report"].get("attacker_throughput_steady"))
    result.update(defense_off_run=os.path.abspath(off_dir),
                  defended_run=os.path.abspath(defended_dir))
    return result


def write_out(path, result):
    """--out: the result, written only to a new file (exclusive create)."""
    try:
        with open(path, "x") as fh:
            json.dump(result, fh, indent=1)
            fh.write("\n")
    except FileExistsError as exc:
        raise ReductionFactorError("RF_OUT_EXISTS", f"{path} exists; a result is never "
                                                    f"overwritten") from exc
    except OSError as exc:
        raise ReductionFactorError("RF_OUT_UNWRITABLE", f"{path}: {exc}") from exc


def main(argv=None):
    p = argparse.ArgumentParser(description="The Reduction Factor of two SEED comparison runs.")
    p.add_argument("defense_off_run")
    p.add_argument("defended_run")
    p.add_argument("--profile", default="campaign")
    p.add_argument("--out", default=None, help="also write the computed result to this new "
                                                "file (never overwritten)")
    args = p.parse_args(argv)
    try:
        result = compute(args.defense_off_run, args.defended_run, args.profile)
        if args.out is not None:
            write_out(args.out, result)
    except ReductionFactorError as exc:
        print(json.dumps({"schema": SCHEMA, "refused": exc.code, "detail": str(exc)}))
        return 2
    print(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
