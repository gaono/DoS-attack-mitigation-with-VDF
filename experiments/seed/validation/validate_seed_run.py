#!/usr/bin/env python3
"""Validate one SEED comparison run (owner decision D-4; the N-04 rule of section H of
docs/reference/seed-feasibility.md).

    python3 experiments/seed/validation/validate_seed_run.py <run-dir> --scenario {attack,baseline}

Prints a JSON verdict and exits 0 for RUN_VALID, 1 for RUN_VOID, 2 for a usage error.
Every check runs (a VOID does not hide the others); "void_reasons" lists them all.

Common to every run (VOID when any fails):
  1. exactly one TERMINATION line in server.log, in the VDF format (reason
     target_reached completed expected drained output failure exit) or the PoW format
     (reason target_reached completed drained output exit);
  2. output=complete, drained=a/a, exit=0, and failure=none for VDF; the server process
     exit status the driver observed (ctrl/server.exit) is 0;
  3. no traceback and no "[!] ... error" line in server.log; server_logs/
     connections_end_sorted.csv, when present, ends with a newline and every record has the
     header's field count (SERVER_STREAM_MALFORMED, QA-03: a truncated file or a partial
     final record, as a cut client JSONL or verdict file is already caught);
  4. every expected client ended normally: its JSONL parses, its stderr has no
     traceback, its exit status is 0 or 1 (1: a request failed, judged per row below;
     124 also in time-based runs) and, count-based, it wrote --count rows; every row's
     wall-clock span (terminal_ts_wall - issue_ts_wall) and duration (total_duration_s)
     are finite and at most 0.5 s apart (CLIENT_TIMING_INCONSISTENT, T1-K1);
  5. the client records reconcile with the server's final Phase B counters and with
     the valid verdict rows (validate_split_run.check_raw_summary_reconciliation), a legit
     delivery failure (item 13, AUD-01) counted as the success the server decided;
  6. every client row names the record of the manifest; that record is the frozen row
     of its FROZEN.md (same path and sha256) and its digest is the frozen digest;
     a VDF run names no PoW record;
  7. monitor coverage of the server container: sample_index 1..n without gaps, median
     interval <= 1.5 x nominal, samples from at least 1 s before the first Phase A
     connection to the server's final metrics snapshot, memory > 0 in every sample,
     cumulative CPU monotone;
  8. manifest provenance: params_sha256 is the pinned hash, git HEAD with a clean tree,
     the same HEAD and porcelain after teardown (the driver's second record; CAL-5,
     GIT_STATE_CHANGED), base_t 5000, container image ids, pycryptodome 3.22.0 in every
     node and, for
     Equi-X, the frozen libequix.so sha256 in the manifest and in every node;
  9. the campaign manifest (experiments/seed/campaign_manifest.json, F-01) of this
     checkout, whose sha256 is recomputed here: the run names it (schema, version, campaign
     id, path, sha256); every pinned value is recorded and equal; arm, record, worker
     layout, cores and seeds are the campaign's; every challenged client row and every
     verdict row carries the pinned work (VDF T, PoW W, Hashcash H, Equi-X E). A value the
     run does not record is VOID, never taken from a default; a run_manifest.txt key that
     occurs twice is VOID;
 10. workers and CPUs (F-18), observed, not only requested: every node's cpuset and
     affinity (nodes/<node>.json), the server process (ctrl/server.affinity) and the
     monitor (docker-stats.csv.meta.json) equal the campaign's assignment, with no forbidden
     overlap; every client has one LIFECYCLE_START (worker count, unique pids, persistent
     lifecycle) and one start and one end AFFINITY_OBSERVED record whose workers are those
     pids, each on the assigned CPUs; rows carry the expected worker counts; a client
     record outside expected_clients is VOID. Unobserved is VOID. C4: every host's node,
     every container's cgroup cpuset as the monitor read it (routers and the IX against
     infra), a pinned driver, and the recorded cpu_map (CPU_MAP_MISMATCH); no two owners
     share a cpu outside cpu_map.allowed_overlaps. A run that records pinning_method=affinity
     (the Apptainer backend, the internal design notes step 5) has no cgroup cpusets: its
     node's sched_getaffinity stands for the node's cpuset, and every thread of every
     container in the start and end snapshots (affinity-start.json, affinity-end.json) has
     its allowed cpus inside the container's assignment (AFFINITY_SNAPSHOTS); any other
     pinning_method than cpuset or affinity is VOID (PINNING_METHOD);
 11. CPU topology (F-21): topology.json (the driver's preflight snapshot) is present,
     well formed and has the recorded sha256; the recorded policy is the campaign's
     cpu_topology_policy and the snapshot was read from "/"; the core map passes the policy
     on the snapshot (distinct physical cores per role and per attacker cpu unless SMT
     siblings are opted in, one NUMA node); observed node cpus are online and in its cpuset.
     An opt-in and the shared cores are surfaced in report["topology"].
 12. the results layout (scripts/lib/results_layout.py): a run that records results_class
     lies under experiments/results/<results_class>/ (a PoW arm under its PoW root) and
     its run_dir is that location (RESULTS_LOCATION). A run that records no class predates
     the layout and is only reported (report["results_location"]).
 13. hosts (C4, docs/plan_multihost.md §12): the run's host map (host.<name>.*, a legit
     host's cohort and an attacker host's start offset included, F-VALH2; client.<proc>.host)
     is the campaign manifest's, with no other key (HOST_MAP_*, HOST_IDENTITY_DUPLICATE);
     every client host has client rows and server Phase A rows (HOST_MISSING); per IP, the
     client's challenged and granted counts equal the server's Challenged and Access
     Granted rows, its handle digests the issuance lines and its redemptions, with its
     delivery failures, the valid verdict rows (HOST_*_MISMATCH; the verdict-row count too
     on VDF). AUD-01 (O5 amended): a legit Phase B request whose proof was sent and whose
     verdict never arrived (network_timeout, empty or error in verdict_recv) is a delivery
     failure when exactly one client row and exactly one verdict row, valid, carry its IP
     and handle digest: an FPR-B event of its host, not an unmatched item; no server record
     from another address (UNKNOWN_SOURCE_IP); the streamed records (--record-lists off) join
     (REPLAY_INPUT_INVALID); the recorded server arguments (server_args) set
     --record-lists off and --hold-time 0, the replay's preconditions (REPLAY_SERVER_ARGS);
     no Phase A connection ended more than ε after its accept, the replay's timing
     assumption (PHASE_A_LAG_ABOVE_EPSILON, VAL-08; above ε/2 a flag);
     the pooled counts are the sums over the hosts (AGGREGATE_MISMATCH); run-local VDF
     verdict rows are well formed, one per connection; a Hashcash winner's nonce lies in its
     worker's stride; a host that issued no request did not run (HOST_MISSING); an attacker
     host that never exceeded the rate is LIVENESS (the attack did not happen from it).
 14. evidence (C5): every client host's node facts carry the source address it saw toward
     the server, equal to its manifest IP (HOST_SOURCE_IP_*); from campaign manifest_version
     11 every container's hostname is its host's name (HOST_HOSTNAME_*) and every client
     row carries the run's run_id (CLIENT_RUN_ID). A run of the Apptainer driver
     (execution_backend recorded) records allow_unbound_pilot as 0 or 1
     (UNBOUND_PILOT_FIELD), and one that records 1 is never campaign data
     (UNBOUND_PILOT_CAMPAIGN under a campaign-eligible profile). V-3 (owner mandate
     2026-10-30): such a run's host_boot_id, host_kernel, host_microcode, host_governor and
     host_boost equal those its calibration check recorded (HOST_IDENTITY_CHANGED; a value
     either side does not record: HOST_IDENTITY_UNRECORDED; owner decision 2 of 2026-11-03: a
     governor or boost recorded as "not exposed by host" counts as recorded only when both
     sides record it with host_cpufreq_interface=absent, and is then compared as any value).
     V-4 (owner mandate 2026-10-30;
     lib/foreign_load.py), under a manifest with a foreign_load_policy: each measured host's
     foreign seconds over the load window, as a share of the planned load window, flags the
     run above flag_above (FOREIGN_LOAD_FLAGGED) and VOIDs it above void_above
     (FOREIGN_LOAD; unmeasurable: FOREIGN_LOAD_UNMEASURED); a run the campaign runner
     aborted (campaign_abort) is VOID FOREIGN_LOAD. In a slurm-step run each measured host's
     SMT siblings that are no map cpu are a set of their own (<host>~siblings, own = 0, their
     user + nice + system jiffies; R1-2) with the same tiers; siblings the run's topology.json
     cannot name are FOREIGN_LOAD_UNMEASURED.
     Isolation (plan §9): a slurm-step run without its isolation metadata is
     ISOLATION_METADATA_MISSING; a node step's cgroup levels (read after up) with a cpu.max
     quota, a cpu.weight other than 100, an unread or malformed level, or no leaf cpu.weight are
     ISOLATION_LIMIT (R1-5, R1R-12). A campaign-runner run whose campaign_entry_id does not
     name it, or (campaign profile) whose campaign_order_sha256 is not the bound manifest's, is
     CAMPAIGN_ORDER_MISMATCH (RUN-4).
 15. a time-bounded run (C2: a schema-7 campaign manifest, check_time_bounded): its level
     is the manifest's and its T the level's (T_LEVEL; base_t, BASE_T; the server's --base-t,
     SERVER_ARGS_BASE_T; every challenge's work, EFFECTIVE_*); the T-level record is the one
     the manifest names (sha256, id, both per-squaring times, the levels it derives:
     T_LEVEL_RECORD), measured on the run's host (T_LEVEL_RECORD_HOST), and the manifest's
     equal_time_gate says what the record's L2 equal-time gate says (T_LEVEL_GATE). Owner
     decision B2 (a) (2026-11-11): a failed L2 gate voids no level; the result is reported
     (report.equal_time_gate: value, tolerance, pass/fail) and a failed one is flagged
     (EQUAL_TIME_L2_OUTSIDE_TOLERANCE, never VOID); for an Apptainer run only (APP-2: Docker
     runs are never compared), its cpufreq identity is the record's host_cpufreq
     (T_LEVEL_RECORD_HOST, owner decision 2); k is in the level's set, one process for a PoW
     baseline (T_LEVEL_K); the warm-up, D and the clients' schedule (T_LEVEL_TIMELINE), the
     per-role solve timeouts in the manifest and every row (T_LEVEL_SOLVE_TIMEOUT), the
     attackers' abandon at the token's expiry and its epoch (T_LEVEL_ABANDON) and the core
     budget (CORE_BUDGET) are the manifest's; the VDF server verified with the pinned gmpy2
     (its own log line, SERVER_VERIFIER); every Hashcash solve and the record ran at the
     pinned batch size (HASHCASH_BATCH_SIZE); a client exits 0 or 1, never a timeout's 124
     (CLIENT_EXIT); the steady throughput (attacker_throughput_steady), the legit coverage
     (LEGIT_COVERAGE), the drift (ATTACK_DRIFT), the monitor stall (MONITOR_STALL) and the
     server's saturation (SERVER_SATURATED; SERVER_BUSY_HIGH a flag) under the manifest's
     policies; and every host record carries its lockout block (D4).

Reported, never VOID (D-MH-5; owner decisions OD-4, OD-6, §12 of 2026-10-15):
report["hosts"], one record per client host: the client and server tallies, the
correlation, the rate-limit replay of the IP's own arrivals (ε = 0.05 s; every mismatch
with its predicted and observed decision and timing margin, and the counts by direction),
the class (attacker: DETECTED, UNDETECTED, NOT_EXCEEDED, MISSING; legit: COMPLETED,
DEGRADED, CROSS_PENALISED, MISSING) and acceptance (a legit host with a replay mismatch in
either direction fails it, REPLAY_MISMATCH: O4(a), VAL-04); for a legit host FPR-B (the primary false
positive metric) and the cost: FPR-A and the end-to-end latency (total_duration_s, the
puzzle solve included), and O4's samples before and during the attack (STATS-01: its
challenged requests that were served, o4_samples; descriptive here, the aggregator's
official value is the default cohort's). report["aggregates"],
report["security_outcome"] (the false negatives of the attacker hosts and the FPR-A_cross
events of the legit hosts, F-VALH1, and the per-run mismatch counts, also by host and by
role and direction; and the Phase A lags, VAL-08), and report["flags"]: mismatches
mostly near the ε edge (margin below 2ε), or any mismatch while no attack traffic had
reached the server (a run without attack traffic, or the legit-only window before the
server's first accepted attacker connection), or a Phase A connection that ended more than
ε/2 after its accept (PHASE_A_LAG_NEAR_EPSILON), printed to stderr for the owner.
report["delivery_failures"] and report["delivery_failure_count"] (AUD-01): the legit
delivery failures of item 13, each one FPR-B event of its host; a run with any is flagged
DELIVERY_FAILURE.
report["interference"] (§12 item 5; owner, 2026-10-15): over F-20's load window, every
server and legit cpu the map gives to one role, with its wall time and its busy, own,
foreign (the total), foreign-process, irq, softirq and steal shares (cpu-stats.csv; own: the
container whose cpuset is exactly that cpu, under pinning_method affinity whose snapshot cpus
are, E8); a cpu the map shares is reported as shared,
with no share. A foreign-process (TOPO-04: busy − irq − softirq − steal − own), irq or
softirq share above 1 % flags the run (FOREIGN_BUSY_ABOVE_THRESHOLD); interference that
cannot be measured, for the run or for one of those cpus, flags it INTERFERENCE_UNMEASURED.

Baseline runs (no attacker): target_reached=True and completed == expected, and every
legit row completed (granted or redeemed). Missing the target is VOID.

Attack runs: an attacker shortfall is an outcome, reported, never VOID. VOID only on
infrastructure causes: connection_refused, malformed or calibration/configuration
outcomes and worker errors (any client), an attacker process that never started, or a
failed liveness control (at least one attacker Phase A issued and at least one legit
request sent). target_reached/completed are not used: the driver ends the run. F-08
(quick audit 2026-11-08): a defended run whose legit requests were sent and none completed
is not VOID; it stays in FPR-B with FPR-B = 1.0 (every request an event), is flagged
LEGIT_ZERO_COMPLETIONS, and its report["liveness"] records legit_sent. A defended run in
which no legit request was sent stays VOID LIVENESS with legit_sent = 0, which the
aggregator counts apart (legit.zero_completion_runs.no_legit_sent). A defense-off run keeps
D-A3's rule (an attacker grant and a legit completion).
"""

import argparse
import bisect
import collections
import csv
import datetime
import hashlib
import importlib.util
import io
import json
import math
import os
import re
import shlex
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
# seed_arms, cpu_topology and calibration_binding: experiments/seed/lib, imported by name
SEED_LIB = os.path.join(os.path.dirname(HERE), "lib")
if os.path.isdir(SEED_LIB) and SEED_LIB not in sys.path:
    sys.path.insert(0, SEED_LIB)
# 2: memory report keys named load_window_* (P-B18); 3: per-host records, aggregates,
# security_outcome and flags (C4), and interference (§12 item 5)
SCHEMA = "seed-validation/3"
# tests/pow/test_pow_regression_guards.py::test_vdf_params_hash_frozen pins the same hash.
PINNED_PARAMS_SHA256 = "96666d5cd0a23e9d5a84d8342c70737d215968680a0d1c0e4c16c2063d3694e7"
BASE_T = 5000
PYCRYPTODOME = "3.22.0"
NODES = ("vdf-server", "legit-1", "attacker-1")
TERMINATION_KEYS = {
    "vdf": ("reason", "target_reached", "completed", "expected", "drained", "output",
            "failure", "exit"),
    "pow": ("reason", "target_reached", "completed", "drained", "output", "exit"),
}
SUCCESS = ("completed_granted", "completed_redeemed")
INFRA_OUTCOMES = ("connection_refused", "malformed", "calibration_mismatch",
                  "configuration_error")
INFRA_CENSORING = ("worker_error", "configuration_error")
CLIENT_EXIT_OK = {"0", "1"}
TIMEOUT_EXIT = "124"
# A25-35: the unified client's row schema (src/split_client/client.py SCHEMA_FAMILY,
# SCHEMA_VERSION); comparison runs pin client_impl unified
CLIENT_SCHEMA = ("split-client", 1)
# A25-28 (c): the run-manifest keys the campaign manifest pins whose value is a server flag (the
# render's server command, vdf_seed_attack.py); the last five are PLAN W10's names for v11's pins
SERVER_FLAG_PINS = {"base_t": "--base-t", "selector_mode": "--selector-mode",
                    "growth_model": "--growth-model", "randomness": "--randomness",
                    "max_conn": "--max-conn", "window": "--window", "hold_time": "--hold-time",
                    "decay_interval": "--decay-interval", "epoch_duration": "--epoch-duration",
                    "client_binding": "--client-binding-strategy",
                    "pending_ttl": "--pending-ttl", "metrics_interval": "--metrics-interval",
                    "idle_timeout_sec": "--idle-timeout", "drain_timeout_sec": "--drain-timeout",
                    "protocol_mode": "--protocol-mode", "record_lists": "--record-lists",
                    "split_read_timeout": "--split-read-timeout",
                    "escalation_ttl": "--escalation-ttl", "server_verifier": "--verifier",
                    # F-06 (campaign fixes, stage 1): the server flags manifest v13 pins
                    "max_tracked_sources": "--max-tracked-sources", "scope_id": "--scope-id",
                    "policy_version": "--policy-version",
                    "parameter_version": "--parameter-version"}
_TERMINATION_RE = re.compile(r"\[\*\] TERMINATION (.*)$")
# F-28 (stage 4): the stateless selector's reason for a proof that failed verification
# (src/dos/detection_server.py _STATELESS_VERIFICATION_OUTCOME)
LEGIT_INVALID_REASON = "invalid_vdf"
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_COUNT_RE = re.compile(r"^(0|[1-9][0-9]*)$")
# F-01: the campaign manifest of this checkout (read at validation time).
CAMPAIGN_MANIFEST_PATH = os.path.join(REPO_ROOT, "experiments", "seed", "campaign_manifest.json")
# O-11/O-12: where the calibration records, their FROZEN.md registries and the calibration
# check directories a run names are read (repository-relative paths); the repository itself.
CALIBRATION_ROOT = REPO_ROOT
# 12: the checkout whose experiments/results/ a run lies in; the repository itself.
RESULTS_CHECKOUT = REPO_ROOT


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _seed_arms():
    import seed_arms
    return seed_arms


def _split_validator():
    return _load(os.path.join(REPO_ROOT, "scripts", "split", "validate_split_run.py"),
                 "validate_split_run_for_seed")


def read_manifest(path):
    manifest = {}
    with open(path) as fh:
        for line in fh:
            key, sep, value = line.rstrip("\n").partition("=")
            if sep and key not in manifest:
                manifest[key] = value
    return manifest


def duplicate_keys(path):
    """Keys that occur more than once in run_manifest.txt (read_manifest keeps the first)."""
    seen, dups = set(), []
    with open(path) as fh:
        for line in fh:
            key, sep, _value = line.rstrip("\n").partition("=")
            if sep:
                if key in seen and key not in dups:
                    dups.append(key)
                seen.add(key)
    return dups


def _count(m, key):
    """A count from the manifest as an int, or None when it is missing or not canonical."""
    value = m.get(key)
    return int(value) if value is not None and _COUNT_RE.match(value) else None


def parse_termination(text):
    lines = [m.group(1) for m in map(_TERMINATION_RE.search, text.splitlines()) if m]
    if len(lines) != 1:
        return None, len(lines)
    fields = dict(tok.split("=", 1) for tok in lines[0].split() if "=" in tok)
    return fields, 1


def _utc_epoch(stamp):
    return datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
        tzinfo=datetime.timezone.utc).timestamp()


class Validation:
    def __init__(self, run_dir, scenario):
        self.run_dir, self.scenario = run_dir, scenario
        self.voids, self.report = [], {}

    def void(self, code, detail):
        self.voids.append({"reason_code": code, "detail": detail})

    def path(self, *parts):
        return os.path.join(self.run_dir, *parts)


# --- checks ---------------------------------------------------------------------------

END_STREAM_FILE = "connections_end_sorted.csv"


def csv_integrity_problem(path):
    """QA-03 (quick audit 2026-11-08): why the CSV file at ``path`` is cut or holds a partial
    record, or None when it is whole: a non-empty file that does not end with a newline (its
    last record was cut), or a record whose field count is not the header's. csv.DictReader
    reads a short last record silently (its missing fields None), so the check reads the
    raw bytes and the records apart. An empty file is not judged here. OSError propagates."""
    with open(path, "rb") as fh:
        data = fh.read()
    if not data:
        return None
    if not data.endswith(b"\n"):
        return "the file does not end with a newline: its last record is cut"
    rows = csv.reader(io.StringIO(data.decode("utf-8", errors="replace"), newline=""))
    header = next(rows, None) or []
    for number, row in enumerate(rows, 2):
        if row and len(row) != len(header):
            return (f"record {number} has {len(row)} fields, the header {len(header)}: a "
                    f"partial record")
    return None


def check_server_stream_integrity(v):
    """QA-03: server_logs/connections_end_sorted.csv, when present, is whole
    (csv_integrity_problem); a missing file is judged by the checks that read it."""
    try:
        problem = csv_integrity_problem(v.path("server_logs", END_STREAM_FILE))
    except OSError:
        return
    if problem is not None:
        v.void("SERVER_STREAM_MALFORMED", f"server_logs/{END_STREAM_FILE}: {problem}")


def check_termination(v, m, arm_kind):
    try:
        with open(v.path("server.log"), errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        v.void("SERVER_LOG_MISSING", str(exc))
        return None
    fields, count = parse_termination(text)
    if fields is None:
        v.void("TERMINATION_COUNT", f"{count} TERMINATION lines (exactly one required)")
        return None
    missing = [k for k in TERMINATION_KEYS[arm_kind] if k not in fields]
    if missing:
        v.void("TERMINATION_FORMAT", f"{arm_kind} TERMINATION line lacks {missing}")
        return fields
    if fields["output"] != "complete":
        v.void("TERMINATION_OUTPUT", f"output={fields['output']}")
    drained = fields["drained"].split("/")
    if len(drained) != 2 or drained[0] != drained[1]:
        v.void("TERMINATION_DRAIN", f"drained={fields['drained']}")
    if fields["exit"] != "0":
        v.void("TERMINATION_EXIT", f"exit={fields['exit']} reason={fields['reason']}")
    if arm_kind == "vdf" and fields["failure"] != "none":
        v.void("TERMINATION_FAILURE", f"failure={fields['failure']}")
    if m.get("ctrl_dir"):
        try:
            with open(v.path("ctrl", "server.exit")) as fh:
                observed = fh.read().strip()
        except OSError:
            observed = None
        if observed != "0":
            v.void("SERVER_PROCESS_EXIT", f"ctrl/server.exit={observed!r}")
    bad = [line for line in text.splitlines()
           if "Traceback (most recent call last)" in line
           or (line.startswith("[!]") and "error" in line.lower())]
    if bad:
        v.void("SERVER_LOG_ERROR", bad[:5])
    v.report["termination"] = fields
    return fields


def load_clients(v, m, hosts=None, *, time_bounded=False):
    """{process: (role, rows)} of the expected clients. C4: the role is the process's host's
    (the host map); a process the map does not place keeps the name-prefix rule (MH-24),
    and the host map check reports it. C2: a ``time_bounded`` (schema-7) client ends its own
    schedule (--duration), so a timeout wrapper's 124 is never its exit status."""
    expected = [c for c in m.get("expected_clients", "").split(",") if c]
    if not expected:
        v.void("NO_EXPECTED_CLIENTS", "the manifest names no expected clients")
    count_based = m.get("count_based") == "True"
    # A count that is missing or not canonical skips the row check here; the campaign check
    # reports it (F-01). It is never read as a default.
    counts = {"legit": _count(m, "legit_count"), "attacker": _count(m, "attacker_count")}
    records = {}
    for name in expected:
        host = (hosts or {}).get("procs", {}).get(name)
        role = hosts["by_name"][host]["role"] if host else (
            "legit" if name.startswith("legit") else "attacker")
        jsonl = v.path("clients", f"{name}.jsonl")
        if not os.path.isfile(jsonl):
            v.void("CLIENT_NEVER_STARTED", f"{name}: no JSONL")
            continue
        rows = []
        with open(jsonl) as fh:
            for i, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    v.void("CLIENT_JSONL_MALFORMED", f"{name} line {i}")
                    break
                if not isinstance(row, dict):
                    v.void("CLIENT_JSONL_MALFORMED", f"{name} line {i} is not an object")
                    break
                rows.append(row)
        records[name] = (role, rows)
        try:
            with open(v.path("clients", f"{name}.err"), errors="replace") as fh:
                err = fh.read()
        except OSError:
            err = ""
        if "Traceback (most recent call last)" in err:
            v.void("CLIENT_TRACEBACK", name)
        if m.get("ctrl_dir"):
            try:
                with open(v.path("ctrl", f"{name}.exit")) as fh:
                    code = fh.read().strip()
            except OSError:
                code = None
            allowed = CLIENT_EXIT_OK | (set() if count_based or time_bounded
                                        else {TIMEOUT_EXIT})
            if code not in allowed:
                v.void("CLIENT_EXIT", f"{name}: exit status {code!r}")
        if count_based and counts[role] is not None and len(rows) != counts[role]:
            v.void("CLIENT_ROW_COUNT", f"{name}: {len(rows)} rows, --count {counts[role]}")
    return records


def _ttf_problem(row):
    """F-04: why a redeemed PoW row's time to the first solution is unusable, or None."""
    metrics = row.get("backend_metrics") if isinstance(row.get("backend_metrics"), dict) else {}
    t, wall = metrics.get("time_to_first_solution_s"), row.get("solve_wall_s")
    if not (type(wall) in (int, float) and math.isfinite(wall)):
        return f"solve_wall_s={wall!r} is not a finite number"
    if not (type(t) in (int, float) and math.isfinite(t) and 0 < t <= wall):
        return (f"backend_metrics.time_to_first_solution_s={t!r} is not a finite number in "
                f"(0, solve_wall_s={wall!r}]")
    return None


# T1-K1 (owner, 2026-10-19): the largest difference between a client row's wall-clock span
# (terminal_ts_wall - issue_ts_wall, time.time() around the request) and its duration
# (total_duration_s, perf_counter inside it); beyond it the wall clock stepped or a timestamp
# is corrupt, and the spans and windows that read the wall clock are wrong
CLIENT_TIMING_TOLERANCE_S = 0.5
CLIENT_TIMING_FIELDS = ("issue_ts_wall", "terminal_ts_wall", "total_duration_s")


def timing_problem(row):
    """T1-K1: why a client row's wall-clock span and its duration disagree, or None."""
    issue, terminal, duration = (row.get(f) for f in CLIENT_TIMING_FIELDS)
    if not all(_finite(x) for x in (issue, terminal, duration)):
        return ", ".join(f"{f}={row.get(f)!r}" for f in CLIENT_TIMING_FIELDS) + \
            ": not finite numbers"
    if abs((terminal - issue) - duration) > CLIENT_TIMING_TOLERANCE_S:
        return (f"terminal_ts_wall - issue_ts_wall = {terminal - issue:.3f} s, "
                f"total_duration_s = {duration:.3f} s: more than {CLIENT_TIMING_TOLERANCE_S} s "
                f"apart")
    return None


def check_rows(v, m, records, arm_kind="vdf"):
    """Infrastructure outcomes VOID; everything else is reported per role.

    F-04: on a PoW arm every ``completed_redeemed`` row carries
    ``backend_metrics.time_to_first_solution_s``, the time from solve start to the first
    solution found by any worker; the returned solution is the first to arrive (campaign fixes
    stage 7, F-03: a persistent pool returns it at once and drains the other workers in the
    background, so solve_wall_s holds almost no drain). It must be finite, > 0 and <=
    solve_wall_s, otherwise the run is
    VOID (POW_TIME_TO_FIRST_SOLUTION). Unredeemed rows and the VDF arm are not checked.

    T1-K1: every row's wall-clock span and duration agree within CLIENT_TIMING_TOLERANCE_S
    (timing_problem), otherwise the run is VOID (CLIENT_TIMING_INCONSISTENT), once per
    process with its count and first row."""
    outcomes = {}
    for name, (role, rows) in records.items():
        tally = {}
        for row in rows:
            outcome = row.get("outcome")
            tally[outcome] = tally.get(outcome, 0) + 1
            if outcome in INFRA_OUTCOMES or row.get("censoring_class") in INFRA_CENSORING:
                v.void("CLIENT_INFRASTRUCTURE_OUTCOME",
                       f"{name}: outcome={outcome} censoring={row.get('censoring_class')}")
        outcomes[name] = tally
        timing = [(r.get("request_id", i), problem) for i, r in enumerate(rows, 1)
                  for problem in [timing_problem(r)] if problem is not None]
        if timing:
            request, problem = timing[0]
            v.void("CLIENT_TIMING_INCONSISTENT",
                   f"{name}: {len(timing)} row(s) whose wall-clock span and duration disagree "
                   f"(first: request {request}, {problem}): a wall-clock step or a corrupted "
                   f"timestamp")
        # A25-35: a row of another schema is not read as one of the unified client's
        foreign = [(r.get("schema_family"), r.get("schema_version")) for r in rows
                   if (r.get("schema_family"), r.get("schema_version")) != CLIENT_SCHEMA]
        if foreign:
            v.void("CLIENT_SCHEMA_UNKNOWN", f"{name}: {len(foreign)} row(s) of schema "
                                            f"{foreign[0]!r}, not {CLIENT_SCHEMA!r}")
    v.report["client_outcomes"] = outcomes
    solve = {}
    for name, (role, rows) in records.items():
        walls = [r["solve_wall_s"] for r in rows if isinstance(r.get("solve_wall_s"), (int, float))]
        evals = [r["eval_duration_s"] for r in rows
                 if isinstance(r.get("eval_duration_s"), (int, float))]
        solve[name] = {"n": len(walls),
                       "solve_wall_s_median": statistics.median(walls) if walls else None,
                       "eval_duration_s_median": statistics.median(evals) if evals else None}
        ttf, drain = [], []
        if arm_kind == "pow":
            for i, r in enumerate(rows, 1):
                if r.get("outcome") != "completed_redeemed":
                    continue
                problem = _ttf_problem(r)
                if problem is not None:
                    v.void("POW_TIME_TO_FIRST_SOLUTION",
                           f"{name} request {r.get('request_id', i)}: {problem}")
                    continue
                t = r["backend_metrics"]["time_to_first_solution_s"]
                ttf.append(t)
                drain.append(r["solve_wall_s"] - t)
        # the primary PoW time-to-solution (redeemed rows only; None on the VDF arm)
        solve[name].update(
            n_time_to_first_solution=len(ttf),
            time_to_first_solution_s_median=statistics.median(ttf) if ttf else None,
            post_winner_drain_s_median=statistics.median(drain) if drain else None)
    v.report["solve_times"] = solve


def check_scenario(v, m, records, term, arm_kind):
    legit = [r for role, rows in records.values() if role == "legit" for r in rows]
    attackers = {n: rows for n, (role, rows) in records.items() if role == "attacker"}
    if v.scenario == "baseline":
        expected = term.get("expected") if term else None
        if expected in (None, "none"):
            expected = m.get("expected_connections") or m.get("shutdown_after")
        if not term or term.get("target_reached") != "True" or \
                str(term.get("completed")) != str(expected):
            v.void("BASELINE_TARGET_NOT_REACHED",
                   f"target_reached={term and term.get('target_reached')} "
                   f"completed={term and term.get('completed')} expected={expected}")
        incomplete = [r.get("outcome") for r in legit if r.get("outcome") not in SUCCESS]
        if incomplete:
            v.void("BASELINE_LEGIT_INCOMPLETE", f"{len(incomplete)} legit rows: "
                                                f"{sorted(set(incomplete))}")
        return
    requested = {n: (_count(m, "attacker_count") if m.get("count_based") == "True" else None)
                 for n in attackers}
    redeemed = {n: sum(1 for r in rows if r.get("outcome") == "completed_redeemed")
                for n, rows in attackers.items()}
    v.report["attacker_shortfall"] = {
        n: {"requested": requested[n], "rows": len(rows), "redeemed": redeemed[n],
            "shortfall": (requested[n] - redeemed[n]) if requested[n] is not None else None}
        for n, rows in attackers.items()}
    issued = sum(1 for rows in attackers.values() for r in rows if r.get("handle_digest"))
    legit_done = sum(1 for r in legit if r.get("outcome") in SUCCESS)
    v.report["attacker_throughput"] = attacker_throughput(attackers)
    if m.get("defense") == "off":
        # D-A3: a defense-off run is live when an attacker request was granted (and, as for
        # every run, a legit request completed: P-B21)
        granted = sum(1 for rows in attackers.values() for r in rows
                      if r.get("outcome") == "completed_granted")
        v.report["liveness"] = {"attacker_granted": granted, "legit_completed": legit_done}
        if granted < 1 or legit_done < 1:
            v.void("LIVENESS", v.report["liveness"])
        return
    liveness = {"attacker_phase_a_issued": issued, "legit_completed": legit_done}
    if legit_done < 1:
        # F-08: the legit requests sent, recorded only when none completed (every other
        # run's report is unchanged), so the aggregator can tell the two cases apart
        liveness["legit_sent"] = len(legit)
    v.report["liveness"] = liveness
    # F-08 (quick audit 2026-11-08; owner: such runs must never vanish from FPR-B): a run in
    # which legit requests were sent and none completed is the defense's worst case for a
    # legitimate user, not a dead run: it is not VOID and enters FPR-B with FPR-B = 1.0
    # (every request is an FPR-B event of its host). A run in which no legit request was
    # sent measured nothing for FPR-B: still VOID LIVENESS, and counted apart by the
    # aggregator (legit_sent = 0)
    if issued < 1 or not legit:
        v.void("LIVENESS", liveness)
    if legit and legit_done < 1:
        v.report.setdefault("flags", []).append({
            "code": "LEGIT_ZERO_COMPLETIONS",
            "detail": f"{len(legit)} legit request(s) sent, none completed: kept in FPR-B "
                      f"with FPR-B = 1.0 (F-08), not VOID"})


def _finite(x):
    """True for an int or float (not a bool) that is finite."""
    return type(x) in (int, float) and math.isfinite(x)


# --- O4(b) (STATS-01, owner 2026-10-19; plan §7 O4, OD-4, OD-6): the one definition of the
# latency samples, shared by the per-host records here and the campaign aggregator ---------

def attack_issue_window(attacker_rows):
    """O4's attack window: (first, last) attacker issue time (client issue_ts_wall) over
    ``attacker_rows`` with a finite one; None without any. It marks when attack traffic is
    present, so a process that started later (its seeded initial delay, TOPO-02) is inside it
    from the first attacker request on."""
    starts = [r.get("issue_ts_wall") for r in attacker_rows if _finite(r.get("issue_ts_wall"))]
    return (min(starts), max(starts)) if starts else None


def o4_samples(rows, window):
    """(before, during): the end-to-end latencies (total_duration_s, OD-4) of a legit host's
    challenged requests that were served (a handle digest and a success outcome), issued
    before ``window`` or inside it (bounds included). Granted requests, every host's first
    among them, carry no puzzle and are never samples; nor is a request not served, one
    issued after the window, or a value that is not finite."""
    before, during = [], []
    if window is None:
        return before, during
    for r in rows:
        if not (r.get("handle_digest") and r.get("outcome") in SUCCESS
                and _finite(r.get("total_duration_s")) and _finite(r.get("issue_ts_wall"))):
            continue
        if r["issue_ts_wall"] < window[0]:
            before.append(r["total_duration_s"])
        elif r["issue_ts_wall"] <= window[1]:
            during.append(r["total_duration_s"])
    return before, during


def _active_window(rows):
    """The wall-clock window of ``rows``, the first issue_ts_wall to the last
    terminal_ts_wall, in seconds; None when a timestamp is missing or not finite, or the
    window is not positive."""
    starts = [r.get("issue_ts_wall") for r in rows]
    ends = [r.get("terminal_ts_wall") for r in rows]
    if not rows or not all(_finite(t) for t in starts + ends):
        return None
    window = max(ends) - min(starts)
    return window if window > 0 else None


def attacker_throughput(attackers):
    """D-A3: the attacker's measured successful throughput: requests served
    (completed_granted or completed_redeemed) over the attacker span. TOPO-02 (owner,
    2026-10-19): the span is the mean of the attacker processes' active windows (``attackers``
    is {process: rows}), each from its first request's start (issue_ts_wall) to its last
    request's end (terminal_ts_wall), wall clock. So a process's seeded random start (an
    initial delay of U(0, 0.5) s, kept on purpose: detection is tested whatever the start
    timing) and its time after its last request are never attack time, and successes / span
    is the attacker processes' served requests per process-second times their number.
    wall_span_s, the first start to the last end over every process, is reported beside it;
    process_spans_s gives every process's window, and process_throughputs (override 1: in
    every run) its served requests over its window (None without one). A process without a
    row has no window. The span is None when a timestamp of an attacker row is missing or not
    finite, or a window is not positive."""
    rows = [r for rs in attackers.values() for r in rs]
    successes = sum(1 for r in rows if r.get("outcome") in SUCCESS)
    windows = {proc: _active_window(rs) for proc, rs in attackers.items() if rs}
    span = None
    if windows and None not in windows.values():
        span = statistics.fmean(windows.values())
    return {"requests": len(rows), "successes": successes, "span_s": span,
            "successes_per_s": None if span is None else successes / span,
            "wall_span_s": _active_window(rows),
            "process_spans_s": {p: w for p, w in sorted(windows.items())},
            "process_throughputs": {
                p: None if w is None else sum(1 for r in attackers[p]
                                              if r.get("outcome") in SUCCESS) / w
                for p, w in sorted(windows.items())}}


# --- W5 (D5; the batch brief's B3): a time-bounded attack -------------------------------------
# A time-bounded run (count_based False) bounds each client's schedule with --duration. An
# attacker process's steady window is [its first issue + the warm-up, + D]: a request counts
# when it ended (terminal_ts_wall) inside its own process's window, so the windows have one
# length and no clock is compared between hosts. The warm-ups, durations and policy values are
# the campaign manifest's (schema 7, wired in C2); these functions take them as arguments.

def time_bounded(m):
    """W5: whether a run is time-bounded (count_based False) rather than count-based (v10)."""
    return m.get("count_based") == "False"


def steady_window(rows, *, warmup_s, duration_s):
    """W5: (start, end) of one process's steady window, from its first issue_ts_wall; None
    without rows or when an issue time is missing or not finite."""
    starts = [r.get("issue_ts_wall") for r in rows]
    if not rows or not all(_finite(t) for t in starts):
        return None
    first = min(starts)
    return first + warmup_s, first + warmup_s + duration_s


def attacker_throughput_steady(attackers, *, warmup_s, duration_s):
    """W5's counting rule over ``attackers`` ({process: rows}): every process's requests that
    ended inside its steady window (steady_window), the served ones (completed_granted or
    completed_redeemed) and their rate, the served count over duration_s summed over the
    processes; process_throughputs (override 1) is each process's served count over
    duration_s. span_s is duration_s; it is None (and so the rate) when a process has no
    usable times."""
    processes, requests, successes, usable = {}, 0, 0, bool(attackers)
    for proc, rows in sorted(attackers.items()):
        window = steady_window(rows, warmup_s=warmup_s, duration_s=duration_s)
        if window is None:
            processes[proc], usable = {"window": None}, False
            continue
        lo, hi = window
        ended = [r for r in rows if _finite(r.get("terminal_ts_wall"))
                 and lo <= r["terminal_ts_wall"] <= hi]
        served = sum(1 for r in ended if r.get("outcome") in SUCCESS)
        processes[proc] = {"window": [lo, hi], "requests": len(ended), "successes": served}
        requests, successes = requests + len(ended), successes + served
    span = duration_s if usable else None
    return {"requests": requests, "successes": successes, "span_s": span,
            "successes_per_s": None if span is None else successes / span,
            "warmup_s": warmup_s, "duration_s": duration_s, "processes": processes,
            "process_throughputs": {
                p: None if x["window"] is None else x["successes"] / duration_s
                for p, x in processes.items()}}


def _issue_to_end(rows):
    """(first issue_ts_wall, last terminal_ts_wall) of ``rows``; None without rows or when a
    time is missing or not finite."""
    starts = [r.get("issue_ts_wall") for r in rows]
    ends = [r.get("terminal_ts_wall") for r in rows]
    if not rows or not all(_finite(t) for t in starts + ends):
        return None
    return min(starts), max(ends)


def legit_coverage(rows, window):
    """W5: the share of the attack ``window`` (start, end) that a legit host's schedule spans,
    |[its first issue, its last end] ∩ window| / |window|; None without rows, times or a
    window of positive length."""
    span = _issue_to_end(rows)
    if span is None or window is None or not window[1] > window[0]:
        return None
    overlap = min(span[1], window[1]) - max(span[0], window[0])
    return max(0.0, overlap) / (window[1] - window[0])


def check_legit_coverage(v, legit_hosts, attacker_rows, *, minimum):
    """W5 (D5: coverage >= 0.9, in every arm and cohort): every legit host ({host: rows}) spans
    at least ``minimum`` of the attack window, the attackers' first issue to their last end;
    else the run is VOID (LEGIT_COVERAGE). The coverages go to the report."""
    window = _issue_to_end(attacker_rows)
    out = {"attack_window": None if window is None else list(window), "minimum": minimum,
           "hosts": {}}
    for host, rows in sorted(legit_hosts.items()):
        out["hosts"][host] = share = legit_coverage(rows, window)
        if share is None or share < minimum:
            v.void("LEGIT_COVERAGE", f"{host}: its schedule spans {share!r} of the attack "
                                     f"window {out['attack_window']}, below {minimum}")
    v.report["legit_coverage"] = out
    return out


def stationarity(processes, *, warmup_s, duration_s, block_s):
    """W5's drift rule for one attacker host ({process: rows}): its counted requests (ended
    inside their process's steady window) per block of block_s seconds from each window's
    start, summed over the processes, and their drift_stats. None when a process has no usable
    times."""
    n = round(duration_s / block_s)
    if n < 2 or not math.isclose(n * block_s, duration_s):
        raise ValueError(f"duration {duration_s} s is not a whole number of {block_s}-s blocks "
                         f"(at least two)")
    counts = [0] * n
    for rows in processes.values():
        window = steady_window(rows, warmup_s=warmup_s, duration_s=duration_s)
        if window is None:
            return None
        lo, hi = window
        for r in rows:
            t = r.get("terminal_ts_wall")
            if _finite(t) and lo <= t <= hi:
                counts[min(int((t - lo) // block_s), n - 1)] += 1
    return drift_stats(counts)


def drift_stats(counts):
    """One attacker host's counts per block: their mean; the OLS slope over the block index times
    the number of blocks over the mean (the relative change across the window, PLAN W5's "slope
    x D / mean"); its standard error from the OLS residuals, scaled the same way (X4: the host's
    own block-to-block noise, n - 2 degrees of freedom; None with fewer than three blocks); the
    largest block deviation from the mean in units of sqrt(mean) and as a share of the mean; and
    the blocks' coefficient of variation, their sample standard deviation over the mean (X8: the
    server pilot reads a baseline's block noise from it)."""
    n = len(counts)
    mean = statistics.fmean(counts)
    if mean == 0:
        return {"counts": counts, "mean": 0.0, "relative_change": None,
                "max_deviation_sigma": None, "se_relative_change": None,
                "max_deviation_relative": None, "block_cv": None}
    centre = (n - 1) / 2
    sxx = sum((i - centre) ** 2 for i in range(n))
    slope = sum((i - centre) * (c - mean) for i, c in enumerate(counts)) / sxx
    se = None
    if n > 2:
        resid = sum((c - mean - slope * (i - centre)) ** 2 for i, c in enumerate(counts))
        se = math.sqrt(resid / (n - 2) / sxx) * n / mean
    deviation = max(abs(c - mean) for c in counts)
    return {"counts": counts, "mean": mean, "relative_change": slope * n / mean,
            "max_deviation_sigma": deviation / math.sqrt(mean),
            "se_relative_change": se, "max_deviation_relative": deviation / mean,
            "block_cv": statistics.stdev(counts) / mean}


def drift_limit(got, policy):
    """X4 (the owner, 2026-10-28): the largest relative change a host's drift_stats ``got`` may
    show, max(policy["max_relative_change"], t x SE), t the quantile 1 -
    policy["false_void_per_host"] / 2 of Student's t at n - 2 degrees of freedom: a stationary
    host is VOID with about that probability, two-sided; max_relative_change alone without a
    standard error."""
    se = got["se_relative_change"]
    if se is None:
        return policy["max_relative_change"]
    t = t_quantile(1 - policy["false_void_per_host"] / 2, len(got["counts"]) - 2)
    return max(policy["max_relative_change"], t * se)


def block_beyond(got, policy):
    """X8 (the owner, 2026-10-28, after the rehearsal's R1): a host's largest block lies beyond
    both policy["max_block_sigma"] x sqrt(mean) and policy["max_block_relative"] x the mean. The
    floor keeps a high-count host, a defense-off baseline whose blocks vary by throughput and not
    by Poisson noise, from being VOID for an immaterial wobble; below (max_block_sigma /
    max_block_relative)^2 counts per block it never binds."""
    return got["max_deviation_sigma"] > policy["max_block_sigma"] \
        and got["max_deviation_relative"] > policy["max_block_relative"]


def check_stationarity(v, attacker_hosts, *, warmup_s, duration_s, policy):
    """W5 (D5: PLAN W5's drift rule as a manifest policy; X4: significance-scaled; X8: the block
    test's floor): every attacker host ({host: {process: rows}}) shows counted requests in its
    steady window, a relative change across it within ±drift_limit and no block beyond
    block_beyond, blocks of policy["block_s"] seconds; else the run is VOID (ATTACK_DRIFT)."""
    out = {"policy": dict(policy), "hosts": {}}
    for host, processes in sorted(attacker_hosts.items()):
        got = stationarity(processes, warmup_s=warmup_s, duration_s=duration_s,
                           block_s=policy["block_s"])
        out["hosts"][host] = got
        if got is None or got["mean"] == 0:
            v.void("ATTACK_DRIFT", f"{host}: no counted request in its steady window")
            continue
        got["limit"] = limit = drift_limit(got, policy)
        if abs(got["relative_change"]) > limit or block_beyond(got, policy):
            v.void("ATTACK_DRIFT", f"{host}: relative change {got['relative_change']:.4f} "
                                   f"(limit {limit:.4f}: the larger of "
                                   f"{policy['max_relative_change']} and t x SE, SE "
                                   f"{got['se_relative_change']}), largest block "
                                   f"{got['max_deviation_sigma']:.2f} sqrt(mean) and "
                                   f"{got['max_deviation_relative']:.4f} of the mean (VOID beyond "
                                   f"both {policy['max_block_sigma']} and "
                                   f"{policy['max_block_relative']}); block CV "
                                   f"{got['block_cv']:.4f}; blocks {got['counts']}")
    v.report["stationarity"] = out
    return out


# --- X4: Student's t, mirrored from experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py -----
# (_betacf, t_cdf, t_quantile; the validator imports no tool)

def _betacf(a, b, x):
    """Continued fraction of the regularized incomplete beta function (modified Lentz)."""
    tiny = 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 1000):
        m2 = 2 * m
        for aa in (m * (b - m) * x / ((qam + m2) * (a + m2)),
                   -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))):
            d = 1.0 + aa * d
            d = 1.0 / (d if abs(d) > tiny else tiny)
            c = 1.0 + aa / c
            c = c if abs(c) > tiny else tiny
            h *= d * c
        if abs(d * c - 1.0) < 1e-15:
            return h
    raise ArithmeticError("incomplete beta continued fraction did not converge")


def t_cdf(t, df):
    """Student-t distribution function with ``df`` degrees of freedom."""
    x = df / (df + t * t)
    a, b = df / 2.0, 0.5
    front = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
                     + a * math.log(x) + b * math.log1p(-x)) if 0.0 < x < 1.0 else 0.0
    if x >= 1.0:
        ibeta = 1.0
    elif x < (a + 1.0) / (a + b + 2.0):
        ibeta = front * _betacf(a, b, x) / a
    else:
        ibeta = 1.0 - front * _betacf(b, a, 1.0 - x) / b
    tail = 0.5 * ibeta
    return 1.0 - tail if t > 0 else tail


def t_quantile(p, df):
    """The ``p`` quantile (p > 0.5) of Student's t, by bisection on ``t_cdf``."""
    lo, hi = 0.0, 1.0
    while t_cdf(hi, df) < p:
        hi *= 2.0
    for _ in range(200):
        mid = (lo + hi) / 2.0
        lo, hi = (mid, hi) if t_cdf(mid, df) < p else (lo, mid)
    return (lo + hi) / 2.0


def server_monitor_samples(v, m, hosts=None):
    """[(wall time, monotonic_ns, cpu_usage_usec)] of the server container's monitor ticks in
    sample order (docker-stats.csv), or None when they cannot be read (check_monitor reports
    why)."""
    server_name = hosts["server"]["name"] if hosts else "vdf-server"
    server = [k[len("container."):-len(".id")] for k in m
              if k.startswith("container.") and k.endswith(".id")
              and container_owner(k[len("container."):-len(".id")]) == server_name]
    if len(server) != 1:
        return None
    try:
        with open(v.path("docker-stats.csv"), newline="") as fh:
            rows = [r for r in csv.DictReader(fh) if r.get("container") == server[0]]
        rows.sort(key=lambda r: int(r["sample_index"]))
        return [(_utc_epoch(r["timestamp_utc"]), int(r["monotonic_ns"]),
                 int(r["cpu_usage_usec"])) for r in rows]
    except (OSError, KeyError, ValueError, TypeError):
        return None


def monitor_max_gap(samples, window):
    """A3-09: the largest gap (s, monotonic) between consecutive monitor ticks ``samples``
    [(wall time, monotonic_ns, ...)] whose interval touches ``window`` (start, end), wall
    clock; None without such a pair."""
    gaps = [(b[1] - a[1]) / 1e9 for a, b in zip(samples, samples[1:])
            if b[0] >= window[0] and a[0] <= window[1]]
    return max(gaps, default=None)


def check_monitor_stall(v, m, window, *, max_gap_s, hosts=None):
    """A3-09 (PLAN W14: the drift check reads every monitor tick gap): no gap between the
    server's monitor ticks touching ``window`` exceeds max_gap_s, else the run is VOID
    (MONITOR_STALL); check_monitor alone judges only the median interval. The largest gap,
    or None when the samples do not load (check_monitor reports that)."""
    samples = server_monitor_samples(v, m, hosts)
    gap = None if samples is None else monitor_max_gap(samples, window)
    v.report["monitor_stall"] = {"window": list(window), "max_gap_s": gap,
                                 "limit_s": max_gap_s}
    if gap is not None and gap > max_gap_s:
        v.void("MONITOR_STALL", f"the server's monitor ticks are {gap:.3f} s apart inside the "
                                f"steady window {list(window)}, above {max_gap_s} s")
    return gap


# --- W3b (override 1; the batch brief's B4): the saturation guard --------------------------------
# The VDF arm's attacker throughput must measure the client puzzle, not the server's
# verification queue: every time-bounded run shows how busy its server was while every attacker
# process was in its steady window. The thresholds are the manifest policy's, never this
# code's (override 1: provisional values now, the server pilot's data finally; schema 7, C2).

def steady_overlap(steady):
    """W3b: (start, end) of the window in which every attacker process is in its steady window
    (attacker_throughput_steady's processes); None when a process has no window or the
    windows do not overlap."""
    windows = [p["window"] for p in steady["processes"].values()]
    if not windows or None in windows:
        return None
    start, end = max(w[0] for w in windows), min(w[1] for w in windows)
    return (start, end) if end > start else None


def server_busy(samples, window):
    """W3b's server_busy_steady: the server container's CPU usage over wall time (monotonic)
    between its first and its last monitor tick ``samples`` [(wall time, monotonic_ns,
    cpu_usage_usec)] inside ``window`` (start, end), as a share of a core; None with fewer
    than two ticks inside."""
    inside = [s for s in samples if window[0] <= s[0] <= window[1]]
    if len(inside) < 2 or not inside[-1][1] > inside[0][1]:
        return None
    return (inside[-1][2] - inside[0][2]) / ((inside[-1][1] - inside[0][1]) / 1e3)


CPU_PER_REQUEST_KEYS = ("server_cpu_ms", "requests_completed", "cpu_ms_per_request")


def server_cpu_per_request(samples, window, rows):
    """D-2 (the owner, the final review): the server's CPU in ms between its first and its last
    monitor tick ``samples`` inside ``window`` (server_busy's ticks), the client ``rows`` (every
    role and outcome) that ended (terminal_ts_wall) between those ticks' wall times, and the CPU
    per such request; all None with fewer than two ticks inside, the ratio None without a
    request."""
    inside = [s for s in samples if window[0] <= s[0] <= window[1]]
    if len(inside) < 2:
        return dict.fromkeys(CPU_PER_REQUEST_KEYS)
    cpu_ms = (inside[-1][2] - inside[0][2]) / 1e3
    first, last = inside[0][0], inside[-1][0]
    n = sum(1 for r in rows if _finite(r.get("terminal_ts_wall"))
            and first <= r["terminal_ts_wall"] <= last)
    return {"server_cpu_ms": cpu_ms, "requests_completed": n,
            "cpu_ms_per_request": cpu_ms / n if n else None}


def check_server_saturation(v, m, window, *, policy, hosts=None, void=True, rows=None):
    """W3b (override 1): server_busy_steady over ``window`` (steady_overlap) into the report's
    server_load. Above policy["flag_above"] a flag (SERVER_BUSY_HIGH), above
    policy["void_above"] VOID (SERVER_SATURATED); a window the monitor does not measure is
    VOID (SERVER_LOAD_UNMEASURED): every run shows whether its server saturated. ``void``
    False (a defense-off baseline) keeps the flag above policy["void_above"] instead of the
    VOID. With the run's client ``rows``, the block also gives D-2's server CPU per request
    (server_cpu_per_request; None when busy_steady is). The block."""
    samples = server_monitor_samples(v, m, hosts)
    busy = None if samples is None or window is None else server_busy(samples, window)
    out = {"window": None if window is None else list(window), "busy_steady": busy,
           "policy": dict(policy)}
    if rows is not None:
        out.update(dict.fromkeys(CPU_PER_REQUEST_KEYS) if busy is None
                   else server_cpu_per_request(samples, window, rows))
    v.report["server_load"] = out
    if busy is None:
        v.void("SERVER_LOAD_UNMEASURED", f"no two server monitor ticks inside the steady "
                                         f"window {out['window']}")
    elif busy > policy["void_above"] and void:
        v.void("SERVER_SATURATED", f"the server was {busy:.3f} busy in the steady window, above "
                                   f"{policy['void_above']}: the throughput may measure its "
                                   f"queue, not the puzzle")
    elif busy > policy["flag_above"]:
        exempt = "" if busy <= policy["void_above"] else (
            f", and above {policy['void_above']}: a defense-off baseline is not VOID for it (no "
            f"puzzle for a verification queue to distort)")
        v.report.setdefault("flags", []).append({
            "code": "SERVER_BUSY_HIGH",
            "detail": f"the server was {busy:.3f} busy in the steady window, above "
                      f"{policy['flag_above']}{exempt}"})
    return out


# --- C4 (docs/plan_multihost.md §12): the rate-limit replay, per source IP -----------------
# OD-6 (owner, 2026-10-15: the proposed values): the replay's window-boundary band, 0.05 s;
# the start stream's accept time precedes check_rate's time.time() by the framing read
# (F-10, about 4 ms).
REPLAY_EPSILON_S = 0.05


def phase_a_arrivals(start_rows, end_rows):
    """{ip: [(accept time, suspicious, connection_id), ...] in accept order} of the run's Phase A
    connections (§12): the start stream's accept Timestamp (one row per connection, every
    one 'pending', Phase B included) joined by connection_id with the end rows of class
    phase_a and their Suspicious flag. The streamed schema exists with --record-lists off
    only (every SEED render): with "full" the server rewrites both files at shutdown without
    connection_id. Raises ValueError for a start or a Phase A end row seen twice, a Phase A
    end row without its start row, or a field that is not what the server writes
    (REPLAY_INPUT_INVALID)."""
    accepted = {}
    for r in start_rows:
        cid = r.get("connection_id")
        if cid in accepted:
            raise ValueError(f"connection_id {cid!r} has two start rows")
        try:
            accepted[cid] = float(r["Timestamp"])
        except (KeyError, TypeError, ValueError):
            raise ValueError(f"connection_id {cid!r}: start Timestamp "
                             f"{r.get('Timestamp')!r} is not a number") from None
        if not math.isfinite(accepted[cid]):
            raise ValueError(f"connection_id {cid!r}: start Timestamp is not finite")
    out, seen = {}, set()
    for r in end_rows:
        if r.get("connection_classification") != "phase_a":
            continue
        cid = r.get("connection_id")
        if cid in seen:
            raise ValueError(f"connection_id {cid!r} has two phase_a end rows")
        seen.add(cid)
        if cid not in accepted:
            raise ValueError(f"phase_a connection {cid!r} has no start row")
        if r.get("Suspicious") not in ("True", "False") or not r.get("IP"):
            raise ValueError(f"phase_a connection {cid!r}: IP {r.get('IP')!r} / Suspicious "
                             f"{r.get('Suspicious')!r} are not what the server writes")
        out.setdefault(r["IP"], []).append((accepted[cid], r["Suspicious"] == "True", cid))
    return {ip: sorted(rows, key=lambda a: (a[0], a[2])) for ip, rows in out.items()}


# VAL-08 (owner, 2026-10-19): the replay assumes each check lags its accept by at most epsilon,
# and the run shows whether it did. With --hold-time 0 (REPLAY_SERVER_ARGS) only the decision's
# reply follows the check, so a Phase A connection's end minus its accept bounds the check's
# lag from above: a run whose largest is above epsilon is VOID (PHASE_A_LAG_ABOVE_EPSILON), one
# above epsilon/2 is flagged (PHASE_A_LAG_NEAR_EPSILON).
PHASE_A_LAG_FLAG_S = REPLAY_EPSILON_S / 2


def phase_a_lags(arrivals, end_rows):
    """VAL-08: {connection_id: (ip, end Timestamp - accept Timestamp)} of the Phase A
    connections of ``arrivals`` (phase_a_arrivals' join of the two streams): each one an upper
    bound of how long after its accept the server checked the request. Raises ValueError for
    an end Timestamp that is not a finite number (REPLAY_INPUT_INVALID)."""
    accepted = {cid: (ip, t) for ip, rows in arrivals.items() for t, _s, cid in rows}
    lags = {}
    for r in end_rows:
        cid = r.get("connection_id")
        if r.get("connection_classification") != "phase_a" or cid not in accepted:
            continue
        try:
            end = float(r["Timestamp"])
        except (KeyError, TypeError, ValueError):
            raise ValueError(f"phase_a connection {cid!r}: end Timestamp "
                             f"{r.get('Timestamp')!r} is not a number") from None
        if not math.isfinite(end):
            raise ValueError(f"phase_a connection {cid!r}: end Timestamp is not finite")
        ip, accept = accepted[cid]
        lags[cid] = (ip, end - accept)
    return lags


def check_phase_a_lag(v, lags, *, void=True):
    """VAL-08: the run's Phase A lags (phase_a_lags) summarised for the report; a largest lag
    above epsilon VOIDs the run, one above epsilon/2 flags it. Without ``void`` (A25-29: a
    time-bounded defense-off run, which challenges nothing, so the replay's timing model is
    unused) a lag above epsilon is flagged instead (PHASE_A_LAG_ABOVE_EPSILON)."""
    eps = REPLAY_EPSILON_S
    out = {"connections": len(lags), "epsilon_s": eps, "flag_threshold_s": PHASE_A_LAG_FLAG_S,
           "max_s": None, "min_s": None, "max_connection_id": None, "max_ip": None,
           "above_epsilon": sum(1 for _ip, lag in lags.values() if lag > eps),
           "above_half_epsilon": sum(1 for _ip, lag in lags.values()
                                     if lag > PHASE_A_LAG_FLAG_S)}
    if not lags:
        return out
    cid, (ip, worst) = max(lags.items(), key=lambda item: (item[1][1], item[0]))
    out.update(max_s=worst, min_s=min(lag for _ip, lag in lags.values()),
               max_connection_id=cid, max_ip=ip)
    where = f"largest {worst:.4f} s: connection {cid} from {ip}"
    if out["above_epsilon"] and void:
        v.void("PHASE_A_LAG_ABOVE_EPSILON",
               f"{out['above_epsilon']} Phase A connection(s) ended more than epsilon = {eps} s "
               f"after their accept ({where}): the replay's timing model, a check within "
               f"epsilon of its accept, is not shown to hold")
    elif out["above_epsilon"]:
        v.report.setdefault("flags", []).append({
            "code": "PHASE_A_LAG_ABOVE_EPSILON",
            "detail": f"{out['above_epsilon']} Phase A connection(s) ended more than epsilon = "
                      f"{eps} s after their accept ({where}); not VOID (A25-29): a time-bounded "
                      f"defense-off run challenges nothing"})
    elif out["above_half_epsilon"]:
        v.report.setdefault("flags", []).append({
            "code": "PHASE_A_LAG_NEAR_EPSILON",
            "detail": f"{out['above_half_epsilon']} Phase A connection(s) ended more than "
                      f"epsilon/2 = {PHASE_A_LAG_FLAG_S} s after their accept ({where})"})
    return out


def _predict(times, i, window, max_conn, epsilon):
    """The replayed decision for arrival ``i`` of the sorted accept times (replay_rate_limit):
    True, False, or None when a shift of ``epsilon`` could change it. sure counts the other
    arrivals whose gap g = t_i - t_j is surely inside the window (epsilon <= g <= window -
    epsilon), maybe those that might be (-epsilon < g < window + epsilon)."""
    t = times[i]
    sure = 1 + max(0, bisect.bisect_right(times, t - epsilon)
                   - bisect.bisect_left(times, t - (window - epsilon)))
    maybe = bisect.bisect_left(times, t + epsilon) - bisect.bisect_right(times, t - window - epsilon)
    return sure > max_conn if (sure > max_conn) == (maybe > max_conn) else None


def replay_rate_limit(arrivals, window, max_conn, epsilon=REPLAY_EPSILON_S):
    """The server's challenge decision for each Phase A arrival of one source IP, replayed
    from that IP's own arrivals (§12). ConnectionState.check_rate (src/dos/detection_server.py;
    the PoW server uses the same class) counts the IP's Phase A checks no more than
    ``window`` s before the current one, itself included, and challenges iff the count
    exceeds ``max_conn`` (the campaign sets no --sticky-flag).

    ``arrivals``: the accept times of the IP's Phase A connections. The check happens after
    the request is read, so each gap between two checks lies within ``epsilon`` of the gap
    between the accepts. An arrival whose decision such a shift could change is
    indeterminate (None); so are near-simultaneous arrivals whose order could flip it.
    Returns True, False or None per arrival, in accept order."""
    times = _relative(arrivals)
    return [_predict(times, i, window, max_conn, epsilon) for i in range(len(times))]


def _relative(arrivals):
    """The sorted accept times as seconds after the first one: an epoch timestamp (~1.8e9 s)
    resolves only ~2.4e-7 s, too coarse for replay_margin's comparisons; offsets keep the
    precision of the gaps."""
    times = sorted(arrivals)
    return [t - times[0] for t in times] if times else []


def replay_margin(arrivals, index, window, max_conn):
    """§12 (owner, 2026-10-15): the timing margin of arrival ``index`` (in accept order),
    in seconds: the smallest shift of its gaps to the other arrivals that makes its replayed
    decision indeterminate, i.e. the epsilon at which the prediction stops being sure. A
    gap g matters at min(|g|, |g - window|) from the inclusion boundaries; None when no
    shift makes it indeterminate. A mismatch with a margin just above epsilon points at the
    replay's timing model, a wide one at the server's behaviour."""
    times = _relative(arrivals)
    t = times[index]
    candidates = sorted({min(abs(t - s), abs(t - s - window))
                         for j, s in enumerate(times) if j != index})

    def unsure(d):
        return _predict(times, index, window, max_conn, d + 1e-9) is None
    # a wider band only removes sure arrivals and adds possible ones, so once the decision
    # is unsure it stays unsure: the smallest such candidate is a binary search away
    if not candidates or not unsure(candidates[-1]):
        return None
    lo, hi = 0, len(candidates) - 1
    while lo < hi:
        mid = (lo + hi) // 2
        if unsure(candidates[mid]):
            hi = mid
        else:
            lo = mid + 1
    return candidates[lo]


# --- C4 (docs/plan_multihost.md §9.5, §9.6, §12): a record per host ----------------------
# §12 (owner, 2026-10-15): a mismatch is near the epsilon edge when its margin is below
# NEAR_EDGE_FACTOR x epsilon; a run whose mismatches are at least NEAR_EDGE_SHARE near the edge
# is flagged (REPLAY_MISMATCH_NEAR_EPSILON), and so is a mismatch in a run without attack
# traffic (REPLAY_MISMATCH_WITHOUT_ATTACK). Flags are reported, never VOID.
NEAR_EDGE_FACTOR = 2
NEAR_EDGE_SHARE = 0.5
# F-VALH1, VAL-04: a mismatch's direction (the replay predicts a challenge the server did not
# issue; the server challenged where the replay predicts none)
REPLAY_DIRECTIONS = ("predicted_not_observed", "observed_not_predicted")
# STATS-06: a host's Phase A correlation: each VOID code and the boolean of the host record's
# correlation it fires on (False: client and server disagree; None: not observed)
PHASE_A_CORRELATION = {"HOST_CHALLENGE_MISMATCH": "challenged_equal",
                       "HOST_GRANT_MISMATCH": "granted_equal",
                       "HOST_ISSUED_DIGEST_MISMATCH": "issued_equal"}
START_STREAM_KEYS = ("connection_id", "Timestamp", "IP")
END_STREAM_KEYS = ("connection_id", "IP", "connection_classification", "Status", "Suspicious")
_SEED_NAME_RE = re.compile(r"^as(\d+)(h|rs|brd|r|cs)-(.+)-(\d{1,3}(?:\.\d{1,3}){3})$")
_ISSUED_RE = re.compile(r" - INFO - Phase A issued: handle_digest=(\S+) .*?\bip=(\S+)")
INFRA_KINDS = ("r", "brd", "rs")


def host_of_process(proc):
    """The host a client process belongs to by the render's naming (C2): a legit host's
    process is the host itself, an attacker host's are <host>-w<n>."""
    match = re.fullmatch(r"(.+)-w\d+", proc)
    return match.group(1) if match else proc


def container_owner(name):
    """The owner of a seedemu container name (as<asn><kind>-<name>-<ip>): the host name
    for a host container, "infra" for a router, border router or route server, or None."""
    match = _SEED_NAME_RE.match(name)
    if match is None or match.group(2) == "cs":
        return None
    return "infra" if match.group(2) in INFRA_KINDS else match.group(3)


def check_host_map(v, m):
    """C4 (§12): the run's hosts (host.<name>.role/asn/ip), every expected client's host
    (client.<proc>.host) and the host counts, against the campaign manifest's hosts.
    F-VALH2: the other host fields the render records (seed_arms.campaign_host_items) too: a
    legit host's cohort, 'default' when it names none, and an attacker host's
    start_offset_s, 0 when it gives none. The host map holds no other key: no
    host.<name>.<field> the render does not record for that host, no client.<proc>.<field>
    but an expected client's host and seed.
    Returns {"server": host, "clients": [host], "by_name": {name: host}, "procs": {process:
    host name}} (hosts from the campaign manifest, each with its role), or None when the
    campaign manifest cannot be read (check_campaign reports it) or the run records no
    host map at all."""
    arms = _seed_arms()
    try:
        c = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)
    except arms.ArmConfigError:
        return None
    want = arms.campaign_hosts(c)
    expected = {want["server"]["name"]: dict(want["server"], role="server")}
    for role in ("legit", "attacker"):
        expected.update({h["name"]: dict(h, role=role) for h in want[role]})
    recorded = {}
    for key, value in m.items():
        parts = key.split(".", 2)
        if parts[0] == "host" and len(parts) == 3:
            recorded.setdefault(parts[1], {})[parts[2]] = value
    if not recorded:
        v.void("HOST_MAP_MISSING", "the run manifest records no host.<name>.* entries")
        return None
    for name, host in expected.items():
        got = recorded.get(name, {})
        # F-VALH2: every field the render records for this host, with its campaign value
        fields = {f: host[f] for f in ("role", "asn", "ip")}
        if host["role"] == "legit":
            fields["cohort"] = host.get("cohort", arms.DEFAULT_COHORT)
        elif host["role"] == "attacker":
            fields["start_offset_s"] = host.get("start_offset_s", 0)
        missing = [f for f in fields if f not in got]
        if missing:
            v.void("HOST_MAP_MISSING", f"{name}: host.{name}.{'/'.join(missing)} not recorded")
        for f, value in fields.items():
            if f in got and got[f] != str(value):
                v.void("HOST_MAP_MALFORMED", f"{name}: host.{name}.{f}={got[f]!r}; the "
                                             f"campaign manifest has {value!r}")
        for f in sorted(set(got) - set(fields)):
            v.void("HOST_MAP_MALFORMED", f"{name}: host.{name}.{f}={got[f]!r} is not a field "
                                         f"the render records for a {host['role']} host")
    for name in sorted(set(recorded) - set(expected)):
        v.void("HOST_MAP_MALFORMED", f"host.{name}.* names a host the campaign manifest does "
                                     f"not have")
    owners = collections.defaultdict(list)
    for name, got in recorded.items():
        if "ip" in got:
            owners[got["ip"]].append(name)
    for ip, names in sorted(owners.items()):
        if len(names) > 1:
            v.void("HOST_IDENTITY_DUPLICATE", f"{ip} is the address of {', '.join(sorted(names))}")
    for role, key in (("legit", "legit_hosts"), ("attacker", "attacker_hosts")):
        if m.get(key) != str(len(want[role])):
            v.void("HOST_MAP_MALFORMED", f"{key}={m.get(key)!r}; the campaign manifest names "
                                         f"{len(want[role])} {role} host(s)")
    expected_clients = [n for n in m.get("expected_clients", "").split(",") if n]
    twice = sorted(n for n, k in collections.Counter(expected_clients).items() if k > 1)
    if twice:
        v.void("HOST_IDENTITY_DUPLICATE", f"expected_clients names {twice} more than once")
    # F-VALH2: the render records client.<proc>.host and .seed of the expected clients only
    for key in sorted(k for k in m if k.split(".", 1)[0] == "client"):
        parts = key.split(".", 2)
        if len(parts) != 3 or parts[1] not in expected_clients or parts[2] not in ("host",
                                                                                     "seed"):
            v.void("HOST_MAP_MALFORMED", f"{key}={m[key]!r}: the render records only "
                                         f"client.<process>.host and .seed, for the expected "
                                         f"clients")
    clients = [h for h in expected.values() if h["role"] != "server"]
    procs = {}
    for proc in expected_clients:
        host = m.get(f"client.{proc}.host")
        if host is None:
            v.void("HOST_MAP_MALFORMED", f"{proc}: client.{proc}.host is not recorded")
        elif host not in {h["name"] for h in clients}:
            v.void("HOST_MAP_MALFORMED", f"{proc}: client.{proc}.host={host!r} is not a client "
                                         f"host of the campaign manifest")
        elif host_of_process(proc) != host:
            v.void("HOST_MAP_MALFORMED", f"{proc}: client.{proc}.host={host!r}, but the render "
                                         f"names the processes of {host!r} after it")
        else:
            procs[proc] = host
    return {"server": expected[want["server"]["name"]], "clients": clients,
            "by_name": expected, "procs": procs}


def _host_names(hosts):
    """Every host name of the map (server first), or the 1+1 NODES without one."""
    if hosts is None:
        return list(NODES)
    return [hosts["server"]["name"]] + [h["name"] for h in hosts["clients"]]


def _server_streams(v):
    """[start rows, end rows] of the streamed schema (--record-lists off: connection_id,
    IP, classification), or None after REPLAY_INPUT_INVALID. With --record-lists full the
    server rewrites both files at shutdown without those columns."""
    out = []
    for name, keys in (("connections_start.csv", START_STREAM_KEYS),
                       ("connections_end_sorted.csv", END_STREAM_KEYS)):
        try:
            with open(v.path("server_logs", name), newline="") as fh:
                reader = csv.DictReader(fh)
                rows, fields = list(reader), reader.fieldnames or []
        except OSError as exc:
            v.void("REPLAY_INPUT_INVALID", f"{name}: {exc.strerror or exc}")
            return None
        missing = [k for k in keys if k not in fields]
        if missing:
            v.void("REPLAY_INPUT_INVALID", f"{name} lacks {missing}: not the streamed schema "
                                           f"(--record-lists off)")
            return None
        out.append(rows)
    return out


def _issued_by_ip(v):
    """{ip: Counter of handle digests} of the server's 'Phase A issued' lines (both arms,
    D-MH-6), or None when the log cannot be read."""
    try:
        with open(v.path("server_logs", "dos_detection.log"), errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        v.void("HOST_ISSUED_DIGEST_MISMATCH", f"server_logs/dos_detection.log: "
                                              f"{exc.strerror or exc}")
        return None
    issued = collections.defaultdict(collections.Counter)
    for match in _ISSUED_RE.finditer(text):
        issued[match.group(2)][match.group(1)] += 1
    return issued


def _stats(values):
    """{n, median, p95 (nearest rank), max} of finite numbers; the statistics are None
    without values."""
    values = sorted(x for x in values if type(x) in (int, float) and math.isfinite(x))
    if not values:
        return {"n": 0, "median": None, "p95": None, "max": None}
    return {"n": len(values), "median": statistics.median(values),
            "p95": values[math.ceil(0.95 * len(values)) - 1], "max": values[-1]}


def _quiet(c, cohort, window, max_conn):
    """True when a legit host's schedule never exceeds the rate by itself (§9.4): its
    smallest gap interval x (1 - jitter) exceeds window / max_conn (the quiet cohort, whose
    FPR-A must be 0)."""
    spec = c.get("legit_cohorts", {}).get(cohort) if cohort not in (None, "default") else None
    if spec is None:
        spec = {k: c["pinned"][k]["value"] for k in ("legit_interval", "legit_jitter")}
    return spec["legit_interval"] * (1 - spec["legit_jitter"]) > window / max_conn


def _flag_value(words, flag):
    """The value argparse gives ``flag`` among ``words``: the last occurrence wins, written
    ``flag value``, ``flag=value`` or abbreviated (allow_abbrev); None when it is absent."""
    value = None
    for i, word in enumerate(words):
        name, eq, inline = word.partition("=")
        if len(name) > 2 and name.startswith("--") and flag.startswith(name):
            value = inline if eq else (words[i + 1] if i + 1 < len(words) else "")
    return value


def check_server_args(v, m):
    """C4 (owner, 2026-10-15): the replay's server flags. The recorded server arguments
    (run_manifest.txt server_args) must set --record-lists off, which streams the start and
    end records the replay reads, and --hold-time 0, which ends a granted connection at once
    (the detection server's default of 30 s holds its end row past a stop). A flag left to
    the server's default is not recorded: VOID REPLAY_SERVER_ARGS as well."""
    text = m.get("server_args")
    if text is None:
        v.void("REPLAY_SERVER_ARGS", "the run records no server_args (the server's flags)")
        return
    try:
        words = shlex.split(text)
    except ValueError as exc:
        v.void("REPLAY_SERVER_ARGS", f"server_args is not a command line: {exc}")
        return
    record_lists = _flag_value(words, "--record-lists")
    if record_lists != "off":
        v.void("REPLAY_SERVER_ARGS", f"--record-lists is {record_lists!r}, not 'off': the "
                                     f"replay reads the streamed records")
    hold = _flag_value(words, "--hold-time")
    try:
        held = hold is None or float(hold) != 0
    except ValueError:
        held = True
    if held:
        v.void("REPLAY_SERVER_ARGS", f"--hold-time is {hold!r}, not 0: a held connection's "
                                     f"end row can miss the stop")
    check_pinned_server_flags(v, m, words)


def _pinned_value_equal(want, got):
    """A pinned value and a recorded flag value: numbers as numbers, anything else as text."""
    if isinstance(want, (int, float)) and not isinstance(want, bool):
        try:
            return float(got) == float(want)
        except (TypeError, ValueError):
            return False
    return got == str(want)


def check_pinned_server_flags(v, m, words):
    """A25-28 (c): every pinned entry of the run's scopes whose run-manifest key is a server
    flag (SERVER_FLAG_PINS) is among the recorded server arguments ``words`` at its pinned
    value, else the run is VOID (SERVER_ARGS_PINNED): the server ran with the campaign's
    configuration, not only the replay's two flags. A PoW run has no VDF-only flag (its render
    strips them: seed_arms.VDF_ONLY_SERVER_FLAGS). check_campaign reports a manifest that does
    not load or a defense it does not know."""
    arms = _seed_arms()
    try:
        c = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)
        scopes = arms.campaign_scopes(arm=m.get("arm"), calcheck=False,
                                      defense=m.get("defense") or arms.DEFENSE_ON, campaign=c)
    except arms.ArmConfigError:
        return
    for name, entry in sorted(c["pinned"].items()):
        flag = SERVER_FLAG_PINS.get(entry["run_manifest_key"])
        if flag is None or entry["scope"] not in scopes or \
                (m.get("arm") != "vdf" and flag in arms.VDF_ONLY_SERVER_FLAGS):
            continue
        got = _flag_value(words, flag)
        if got is None or not _pinned_value_equal(entry["value"], got):
            v.void("SERVER_ARGS_PINNED", f"{flag} is {got!r} among the server arguments; "
                                         f"pinned.{name} is {entry['value']!r}")
    # F-06 (stage 1): v13 pins the sticky flag off: the server ran without --sticky-flag
    sticky = (c["pinned"].get("sticky_flag") or {}).get("value")
    if sticky is not None and (("--sticky-flag" in words) != (sticky == "on")):
        v.void("SERVER_ARGS_PINNED", f"--sticky-flag is {'' if '--sticky-flag' in words else 'not '}"
                                     f"among the server arguments; pinned.sticky_flag is "
                                     f"{sticky!r}")


# --- C5 (docs/plan_multihost.md T6, E11, §12): observed identity and run evidence ----------

def _node_facts(v, node):
    """nodes/<node>.json as a dict, or None (check_workers_affinity reports it unreadable)."""
    try:
        with open(v.path("nodes", f"{node}.json")) as fh:
            facts = json.load(fh)
    except (OSError, ValueError):
        return None
    return facts if isinstance(facts, dict) else None


def check_evidence(v, m, records, hosts):
    """C5. Every client host's node facts carry the source address the node saw toward the
    server (node_info --route-to), and it is the host's manifest IP: VOID
    HOST_SOURCE_IP_UNOBSERVED or HOST_SOURCE_IP_MISMATCH (N5: a shared or a wrong address).
    From campaign manifest_version 11 (owner, 2026-10-15: OD-10, OD-11): every host's
    container hostname is the host's name (HOST_HOSTNAME_UNOBSERVED, HOST_HOSTNAME_MISMATCH;
    MH-02, M4), and every client row carries the run's run_id (CLIENT_RUN_ID, N15)."""
    if hosts is None:
        return
    for h in hosts["clients"]:
        facts = _node_facts(v, h["name"])
        got = None if facts is None else facts.get("source_ip_to_server")
        if got is None:
            v.void("HOST_SOURCE_IP_UNOBSERVED", f"{h['name']}: the node facts record no source "
                                                f"address toward the server")
        elif got != h["ip"]:
            v.void("HOST_SOURCE_IP_MISMATCH", f"{h['name']}: the node saw source address "
                                              f"{got}; its manifest IP is {h['ip']}")
    arms = _seed_arms()
    try:
        c = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)
    except arms.ArmConfigError:
        return                              # reported by check_campaign
    if not arms.evidence_v11(c):
        return
    for name in [hosts["server"]["name"]] + [h["name"] for h in hosts["clients"]]:
        facts = _node_facts(v, name)
        got = None if facts is None else facts.get("hostname")
        if got is None:
            v.void("HOST_HOSTNAME_UNOBSERVED", f"{name}: the node facts record no hostname")
        elif got != name:
            v.void("HOST_HOSTNAME_MISMATCH", f"{name}: the container's hostname is {got!r}, "
                                             f"not the host's name")
    run_id = m.get("run_id")
    for proc, (_role, rows) in sorted(records.items()):
        wrong = sorted({repr(r.get("run_id")) for r in rows if r.get("run_id") != run_id})
        if wrong:
            v.void("CLIENT_RUN_ID", f"{proc}: rows carry run_id {', '.join(wrong[:3])}, not "
                                    f"the run's {run_id!r}")


# --- AUD-01 (O5 amended): a legit verdict the server decided valid, never delivered -----------
# src/split_client/client.py sets phase_b_open_ts once its Phase B connection is up, sends the
# proof and reads the verdict in phase verdict_recv; a read timeout, an EOF or a socket error
# there is network_timeout, empty or error with censoring_class network_failure
# (src/pow/client.classify_exception), and redeemed stays false. Both servers write and count
# the verdict before they send it (src/dos/detection_server.py, src/pow/server.py).
LOST_VERDICT_OUTCOMES = ("network_timeout", "empty", "error")


def _lost_verdict(row):
    """True for the client row of a Phase B request whose proof was sent and whose verdict
    never arrived."""
    return (bool(row.get("handle_digest")) and row.get("phase_b_open_ts") is not None
            and row.get("phase") == "verdict_recv"
            and row.get("outcome") in LOST_VERDICT_OUTCOMES
            and row.get("censoring_class") == "network_failure" and row.get("redeemed") is False)


def match_delivery_failures(v, records, hosts):
    """AUD-01 (O5 amended): the legit delivery failures, matched 1:1 by (IP, handle digest).
    A legit client row is one when it is a lost verdict (_lost_verdict) and exactly one client
    row and exactly one verdict row carry its host's IP and its handle digest, that verdict
    valid: the server verified the proof and counted it, and the client never got the
    Welcome. Its outcome is not a success, so it is one FPR-B event of its host
    (check_hosts); check_reconciliation and check_hosts count it as the success the server
    decided, so the run stays VALID. Nothing else is matched and the checks judge it as
    before: a redemption without a valid verdict, a verdict without a request, a key on two
    client or two verdict rows, a lost verdict whose verdict is invalid, missing or from
    another address, an attacker's row, a run without a host map.
    Returns {(process, row index): item}; report["delivery_failures"] lists the items,
    report["delivery_failure_count"] counts them, and a run with any is flagged
    DELIVERY_FAILURE (never VOID)."""
    v.report["delivery_failures"], v.report["delivery_failure_count"] = [], 0
    if hosts is None:
        return {}
    verdicts, valid = collections.Counter(), collections.Counter()
    for r in _read_verdict_rows(v):
        key = (r.get("ip"), r.get("handle_digest"))
        verdicts[key] += 1
        if r.get("result") == "valid":
            valid[key] += 1
    keyed, lost = collections.Counter(), []
    for proc, (_role, rows) in records.items():
        host = hosts["by_name"].get(hosts["procs"].get(proc))
        if host is None:
            continue                        # reported by check_host_map
        for i, r in enumerate(rows):
            if r.get("handle_digest"):
                key = (host["ip"], r["handle_digest"])
                keyed[key] += 1
                if host["role"] == "legit" and _lost_verdict(r):
                    lost.append((proc, i, host["name"], key, r))
    out = {}
    for proc, i, name, key, r in lost:
        if keyed[key] == verdicts[key] == valid[key] == 1:
            out[(proc, i)] = {"host": name, "ip": key[0], "process": proc, "line": i + 1,
                              "request_id": r.get("request_id"), "handle_digest": key[1],
                              "outcome": r["outcome"]}
    v.report["delivery_failures"] = list(out.values())
    v.report["delivery_failure_count"] = len(out)
    if out:
        v.report.setdefault("flags", []).append({
            "code": "DELIVERY_FAILURE",
            "detail": f"{len(out)} legit Phase B request(s) the server verified valid never "
                      f"got their verdict: FPR-B events, matched to their verdict rows "
                      f"(AUD-01)"})
    return out


def check_hosts(v, m, records, hosts, arm, deliveries=None):
    """C4: a record per client host (§9.6) from its client rows and the server's records of
    its IP. VOID: HOST_MISSING, the HOST_*_MISMATCH correlation (§12, O5),
    UNKNOWN_SOURCE_IP, REPLAY_INPUT_INVALID, AGGREGATE_MISMATCH and LIVENESS of an attacker
    host that never exceeded the rate (read with N2 and D-MH-5). Reported, never VOID: the
    rate-limit replay with every mismatch (decisions, margin), the classes and acceptance
    (§9.5, OD-6), FPR-B (OD-4), the cost (FPR-A and the end-to-end latency, OD-4), the
    aggregates and the run flags (§12). ``deliveries``: match_delivery_failures's items; a
    legit host's delivery failures stand beside its redemptions against the valid verdict
    rows (AUD-01)."""
    v.report.setdefault("flags", [])
    deliveries = deliveries or {}
    if hosts is None:
        return
    arms = _seed_arms()
    try:
        c = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)
    except arms.ArmConfigError:
        return
    defense_off = m.get("defense") == "off"
    attack = v.scenario != "baseline"
    clients = hosts["clients"]
    by_ip = {h["ip"]: h["name"] for h in clients}
    rows_of = {h["name"]: [] for h in clients}
    procs_of = {h["name"]: [] for h in clients}
    for proc, (_role, rows) in records.items():
        host = hosts["procs"].get(proc)
        if host in rows_of:
            rows_of[host].extend(rows)
            procs_of[host].append(proc)
    streams = _server_streams(v)
    issued = _issued_by_ip(v)
    verdicts = _read_verdict_rows(v)
    server = {ip: {"phase_a": 0, "challenged": 0, "granted": 0, "phase_b": 0} for ip in by_ip}
    unknown = collections.Counter()
    arrivals, lags = {}, None
    totals = {"phase_a": 0, "phase_b": 0}
    if streams is not None:
        starts, ends = streams
        # A25-35: every connection the server accepted has its end row. A start row is written
        # at accept, before the server knows the phase; a Phase A connection without its end
        # row breaks the host correlation below, a Phase B one broke nothing
        ended = {r["connection_id"] for r in ends}
        never_ended = sorted({r["connection_id"] for r in starts} - ended, key=str)
        if never_ended:
            v.void("CONNECTION_END_MISSING", f"{len(never_ended)} connection(s) started and "
                                             f"never ended (first: connection_id "
                                             f"{never_ended[0]})")
        for r in starts:
            if r["IP"] not in by_ip:
                unknown[r["IP"]] += 1
        for r in ends:
            kind = r["connection_classification"]
            if kind in totals:
                totals[kind] += 1
            if r["IP"] not in by_ip:
                unknown[r["IP"]] += 1
                continue
            s = server[r["IP"]]
            if kind == "phase_a":
                s["phase_a"] += 1
                if r["Status"] == "Access Granted":
                    s["granted"] += 1
                elif r["Status"] == "Challenged":
                    s["challenged"] += 1
            elif kind == "phase_b":
                s["phase_b"] += 1
        try:
            arrivals = phase_a_arrivals(starts, ends)
            lags = phase_a_lags(arrivals, ends)
        except ValueError as exc:
            v.void("REPLAY_INPUT_INVALID", str(exc))
            arrivals = lags = None
    for ip in (issued or {}):
        if ip not in by_ip:
            unknown[ip] += sum(issued[ip].values())
    for r in verdicts:
        if r.get("ip") not in by_ip:
            unknown[str(r.get("ip"))] += 1
    for ip, n in sorted(unknown.items()):
        v.void("UNKNOWN_SOURCE_IP", f"{ip}: {n} server record(s) from an address no host of "
                                    f"the run has")
    try:
        window, max_conn = float(m["window"]), int(m["max_conn"])
    except (KeyError, ValueError):
        window = max_conn = None            # reported by check_campaign (pinned)
        v.void("REPLAY_INPUT_INVALID", f"window={m.get('window')!r} / max_conn="
                                       f"{m.get('max_conn')!r} are not a window and a count")
    eps = REPLAY_EPSILON_S
    # §12 (owner, 2026-10-15): no attack traffic has reached the server before its first
    # accepted attacker connection (the replay's clock); without one the whole run is so
    attack_accepts = [t for h in clients if h["role"] == "attacker"
                      for t, _s, _c in (arrivals or {}).get(h["ip"], [])]
    attack_start = min(attack_accepts) if attack_accepts else None
    # O4's window (STATS-01): the first to the last attacker issue time, client clocks
    o4_window = attack_issue_window(r for h in clients if h["role"] == "attacker"
                                    for r in rows_of[h["name"]])
    records_out, outcome = [], collections.Counter()
    replay_total = collections.Counter()
    by_host_mismatches = {}
    # F-VALH1: every mismatch once, by its host's role and its direction (a challenge the
    # replay predicts and the server did not issue, or one the server issued unpredicted)
    by_role = {role: dict.fromkeys(REPLAY_DIRECTIONS, 0) for role in ("attacker", "legit")}
    for host in clients:
        name, ip, role = host["name"], host["ip"], host["role"]
        rows, srv = rows_of[name], server[ip]
        idle = role == "attacker" and not attack
        challenged = sum(1 for r in rows if r.get("handle_digest"))
        granted = sum(1 for r in rows if r.get("outcome") == "completed_granted")
        redeemed = [r for r in rows if r.get("outcome") == "completed_redeemed"]
        phase_b = sum(1 for r in rows if r.get("phase_b_open_ts") is not None)
        unserved = collections.Counter(str(r.get("outcome")) for r in rows
                                       if r.get("outcome") not in SUCCESS
                                       and r.get("outcome") != "completed_denied")
        mine = [r for r in verdicts if r.get("ip") == ip]
        valid = collections.Counter(r.get("handle_digest") for r in mine
                                    if r.get("result") == "valid")
        invalid = collections.Counter(str(r.get("reason")) for r in mine
                                      if r.get("result") != "valid")
        digests = collections.Counter(r["handle_digest"] for r in rows if r.get("handle_digest"))
        claimed = collections.Counter(r.get("handle_digest") for r in redeemed)
        # AUD-01: a delivery failure is a success the server decided, matched 1:1 with its
        # valid verdict row; the redemptions and it are the valid verdicts
        delivered = collections.Counter(d["handle_digest"] for d in deliveries.values()
                                        if d["host"] == name)
        matched = claimed + delivered
        issued_ip = (issued or {}).get(ip, collections.Counter())
        issued_equal = issued is not None and digests == issued_ip
        verdicts_equal = matched == valid and (arm != "vdf" or phase_b == len(mine))
        record = {"host": name, "role": role, "ip": ip, "asn": host["asn"],
                  "processes": sorted(procs_of[name]), "arm": arm,
                  "k": _count(m, "attacker_k"),
                  "client": {"rows": len(rows), "challenged": challenged, "granted": granted,
                             "redeemed": len(redeemed),
                             "denied": sum(1 for r in rows
                                           if r.get("outcome") == "completed_denied"),
                             "unserved": dict(sorted(unserved.items()))},
                  "server": dict(srv, verdicts={"valid": sum(valid.values()),
                                                "invalid_by_reason": dict(invalid)}),
                  "correlation": {
                      "issued_equal": issued_equal, "verdicts_equal": verdicts_equal,
                      "unmatched_client": sum((digests - issued_ip).values())
                      + sum((matched - valid).values()),
                      "unmatched_server": sum((issued_ip - digests).values())
                      + sum((valid - matched).values())}}
        if role == "legit":
            record["cohort"] = m.get(f"host.{name}.cohort")
            record["delivery_failures"] = sum(delivered.values())
            # F-28 (campaign fixes, stage 4): an honest client never sends a proof that fails
            # verification, so a legit host's invalid_vdf verdicts are a client defect, not the
            # defense denying a legitimate user: flagged (owner's choice: flag, not VOID), so
            # FPR-B is not read from them unexamined
            bad_proofs = invalid.get(LEGIT_INVALID_REASON, 0)
            if bad_proofs:
                # recorded only when there are some, so a run without them reports as before
                # (stage 4 fix: test_v10_validation_is_unchanged)
                record["invalid_vdf"] = bad_proofs
                v.report.setdefault("flags", []).append({
                    "code": "LEGIT_INVALID_VDF",
                    "detail": f"{name} ({ip}): {bad_proofs} Phase B verdict(s) of this legit "
                              f"host failed verification ({LEGIT_INVALID_REASON}): an honest "
                              f"client never produces an invalid proof; its denials are a client "
                              f"defect, not FPR-B"})
        else:
            record["start_offset_s"] = m.get(f"host.{name}.start_offset_s")
        # without the streams (REPLAY_INPUT_INVALID) the server side of a host is unobserved
        unobserved = streams is None or arrivals is None
        # owner, 2026-10-15: a host that issued no request did not run, VOID (a legit host
        # that issued requests and completed none is DEGRADED, reported)
        missing = not rows or (not unobserved and srv["phase_a"] == 0)
        if missing and not idle:
            v.void("HOST_MISSING", f"{name} ({ip}): " + (
                "it issued no request (no client row): the host did not run" if not rows
                else f"{len(rows)} client rows, but the server recorded no Phase A request "
                     f"from its address"))
        # STATS-06: the Phase A correlation of the host, the booleans the VOID rules below use
        # (None where the server side is unobserved or the host is idle), recorded so the
        # aggregator can count the VOID runs of a lost Phase A reply by role
        record["correlation"].update(
            challenged_equal=None if idle or unobserved else challenged == srv["challenged"],
            granted_equal=None if idle or unobserved else granted == srv["granted"])
        if not idle:
            for code, client_n, server_n, what in (
                    ("HOST_CHALLENGE_MISMATCH", challenged, srv["challenged"], "Challenged"),
                    ("HOST_GRANT_MISMATCH", granted, srv["granted"], "Access Granted")):
                if record["correlation"][PHASE_A_CORRELATION[code]] is False:
                    v.void(code, f"{name} ({ip}): {client_n} client rows, {server_n} server "
                                 f"'{what}' rows")
            if issued is not None and not issued_equal:
                v.void("HOST_ISSUED_DIGEST_MISMATCH",
                       f"{name} ({ip}): client digests and the server's issuance lines differ "
                       f"({sum((digests - issued_ip).values())} only on the client, "
                       f"{sum((issued_ip - digests).values())} only on the server)")
            if not verdicts_equal:
                v.void("HOST_VERDICT_MISMATCH",
                       f"{name} ({ip}): {sum(claimed.values())} redemptions, "
                       + (f"{sum(delivered.values())} delivery failures, " if delivered else "")
                       + f"{sum(valid.values())} valid verdicts"
                       + (f"; {phase_b} Phase B attempts, {len(mine)} verdict rows"
                          if arm == "vdf" else ""))
        # the rate-limit replay of this IP's own arrivals (§12): reported, never VOID
        mine_arr = (arrivals or {}).get(ip, [])
        mismatches, predicted = [], []
        if arrivals is not None and window is not None:
            times = [t for t, _s, _c in mine_arr]
            predicted = replay_rate_limit(times, window, max_conn, eps)
            for index, ((t, observed, cid), p) in enumerate(zip(mine_arr, predicted)):
                if p is not None and p != observed:
                    margin = replay_margin(times, index, window, max_conn)
                    mismatches.append({"connection_id": cid, "accept_ts": t, "predicted": p,
                                       "observed": observed, "margin_s": margin,
                                       "near_edge": margin is not None
                                       and margin < NEAR_EDGE_FACTOR * eps,
                                       "before_attack": attack_start is None
                                       or t < attack_start})
        determinate = sum(1 for p in predicted if p is not None)
        record["replay"] = {"predicted_challenges": sum(1 for p in predicted if p is True),
                            "observed_challenges": sum(1 for _t, s, _c in mine_arr if s),
                            "determinate": determinate,
                            "indeterminate": len(predicted) - determinate,
                            "mismatches": mismatches}
        replay_total.update(determinate=determinate, indeterminate=len(predicted) - determinate,
                            mismatches=len(mismatches),
                            near_edge=sum(1 for x in mismatches if x["near_edge"]),
                            before_attack=sum(1 for x in mismatches if x["before_attack"]))
        by_host_mismatches[name] = len(mismatches)
        missed = sum(1 for x in mismatches if x["predicted"] and not x["observed"])
        crossed = sum(1 for x in mismatches if not x["predicted"] and x["observed"])
        # VAL-04: the host's mismatches by direction, the counts the aggregator pools
        record["replay"]["by_direction"] = dict(zip(REPLAY_DIRECTIONS, (missed, crossed)))
        for direction, n in record["replay"]["by_direction"].items():
            by_role[role][direction] += n
        reasons = []
        if idle:
            cls = "NO_TRAFFIC"
        elif missing:
            cls = "MISSING"
        elif unobserved:
            cls = "UNOBSERVED"
        elif defense_off:
            cls = "DEFENSE_OFF"
            if role == "attacker" and granted < 1:
                v.void("LIVENESS", f"{name}: no request granted on a defense-off run (D-A3)")
        elif role == "attacker":
            record["false_negatives"] = missed
            if srv["challenged"] > 0:
                cls = "DETECTED"
            elif record["replay"]["predicted_challenges"] > 0:
                cls = "UNDETECTED"
                reasons.append("UNDETECTED")
            else:
                cls = "NOT_EXCEEDED"
                reasons.append("NOT_EXCEEDED")
                v.void("LIVENESS", f"{name}: it never exceeded max_conn={max_conn} in "
                                   f"{window} s (no challenge observed or predicted), so the "
                                   f"attack did not happen from this host")
            if missed:
                reasons.append("FALSE_NEGATIVE")
            if mismatches and cls == "DETECTED":
                reasons.append("REPLAY_MISMATCH")
        else:
            fpr_b = sum(1 for r in rows if r.get("outcome") not in SUCCESS)
            record["false_positive"] = {"metric": "FPR-B", "events": fpr_b,
                                        "requests": len(rows),
                                        "rate": fpr_b / len(rows) if rows else None}
            record["cross_penalised"] = {"events": crossed, "determinate": determinate}
            if fpr_b:
                cls = "DEGRADED"
                reasons.append("FPR_B")
            elif crossed:
                cls = "CROSS_PENALISED"
            else:
                cls = "COMPLETED"
            if crossed:
                reasons.append("FPR_A_CROSS")
            # VAL-04 (owner, 2026-10-19; plan §7 O4(a): mismatch > 0 -> FAIL): a legit
            # decision that differs from the replay of the host's own arrivals, in either
            # direction, fails the host; reported, never VOID (§12)
            if mismatches:
                reasons.append("REPLAY_MISMATCH")
            if window is not None and challenged and _quiet(
                    c, record.get("cohort"), window, max_conn):
                reasons.append("FPR_A_QUIET")
            done = [r for r in rows if r.get("outcome") in SUCCESS]

            def window_stats(values):
                s = _stats(values)
                return {"n": s["n"], "median": s["median"]}
            # O4(b) (STATS-01): this host's samples, as the aggregator pools them
            b, d = (window_stats(values) for values in o4_samples(rows, o4_window))
            # VALH-8 (owner, 2026-10-18; plan §15.4): FPR-A over the Phase A requests the
            # server saw from this host; a request it never saw (lost before it was
            # accepted) is counted apart, and is an FPR-B event
            record["cost"] = {
                "fpr_a": {"challenged": challenged, "phase_a": srv["phase_a"],
                          "rate": challenged / srv["phase_a"] if srv["phase_a"] else None,
                          "requests_sent": len(rows),
                          "never_seen": len(rows) - srv["phase_a"]},
                "latency_end_to_end_s": _stats(r.get("total_duration_s") for r in done),
                "solve_wall_s": _stats(r.get("solve_wall_s") for r in rows
                                       if r.get("handle_digest")),
                "before_attack": b, "during_attack": d,
                "during_over_before": (d["median"] / b["median"]
                                       if b["median"] and d["median"] is not None else None)}
        if role == "attacker" and not idle:
            ttf = [r.get("backend_metrics", {}).get("time_to_first_solution_s")
                   for r in redeemed if isinstance(r.get("backend_metrics"), dict)]
            record["latency"] = {
                "end_to_end_s": _stats(r.get("total_duration_s") for r in rows
                                       if r.get("outcome") in SUCCESS),
                "solve_wall_s": _stats(r.get("solve_wall_s") for r in rows
                                       if r.get("handle_digest")),
                "time_to_first_solution_s": _stats(ttf) if arm != "vdf" else None}
        record["class"] = cls
        record["failure_reasons"] = reasons
        record["acceptance"] = ("PASS" if cls in ("COMPLETED", "DETECTED") and not reasons
                                else "N/A" if cls in ("NO_TRAFFIC", "DEFENSE_OFF", "UNOBSERVED")
                                else "FAIL")
        outcome[cls] += 1
        # F-VALH1: the run's false negatives are its attacker records', its FPR-A_cross events
        # its legit records'; a mismatch of the other role is neither (replay.by_role)
        outcome["false_negatives"] += record.get("false_negatives", 0)
        outcome["fpr_a_cross_events"] += record.get("cross_penalised", {}).get("events", 0)
        outcome["fpr_b_events"] += record.get("false_positive", {}).get("events", 0)
        records_out.append(record)
    v.report["hosts"] = records_out
    legit = [r for r in records_out if r["role"] == "legit"]
    attackers = [r for r in records_out if r["role"] == "attacker" and r["class"] != "NO_TRAFFIC"]
    v.report["aggregates"] = {
        "attackers": {"expected": len(attackers),
                      "observed": sum(1 for r in attackers if r["class"] != "MISSING"),
                      "detected": sum(1 for r in attackers if r["class"] == "DETECTED"),
                      "undetected": sum(1 for r in attackers if r["class"] == "UNDETECTED"),
                      "not_exceeded": sum(1 for r in attackers
                                          if r["class"] == "NOT_EXCEEDED"),
                      "missing": sum(1 for r in attackers if r["class"] == "MISSING")},
        "legit": {"expected": len(legit),
                  "observed": sum(1 for r in legit if r["class"] != "MISSING"),
                  "successful": sum(1 for r in legit if r["class"] == "COMPLETED"),
                  "challenged": sum(1 for r in legit if r["client"]["challenged"] > 0),
                  "blocked": sum(1 for r in legit if r["class"] == "DEGRADED"),
                  "cross_penalised": sum(1 for r in legit
                                         if r.get("cross_penalised", {}).get("events"))}}
    # the pooled counts are the sums over the host records (rows no host accounts for)
    pooled = {"client rows": (sum(len(rs) for _r, rs in records.values()),
                              sum(r["client"]["rows"] for r in records_out)),
              "verdict rows": (len(verdicts), sum(1 for r in verdicts if r.get("ip") in by_ip))}
    if streams is not None:
        pooled.update({kind: (totals[kind], sum(r["server"][kind] for r in records_out))
                       for kind in ("phase_a", "phase_b")})
    for what, (run_n, host_n) in pooled.items():
        if run_n != host_n:
            v.void("AGGREGATE_MISMATCH", f"{what}: {run_n} in the run, {host_n} over the host "
                                         f"records")
    replay = dict(epsilon_s=eps, near_edge_factor=NEAR_EDGE_FACTOR,
                  near_edge_share=NEAR_EDGE_SHARE, determinate=replay_total["determinate"],
                  indeterminate=replay_total["indeterminate"],
                  mismatches=replay_total["mismatches"], near_edge=replay_total["near_edge"],
                  before_attack=replay_total["before_attack"], attack_start_ts=attack_start,
                  by_host=by_host_mismatches, by_role=by_role,
                  # VAL-08: the run's Phase A lags (None without readable streams); A25-29:
                  # never VOID in a time-bounded defense-off run (count-based v10 runs keep it)
                  phase_a_lag=None if lags is None else check_phase_a_lag(
                      v, lags, void=not (time_bounded(m) and defense_off)))
    v.report["security_outcome"] = {
        "undetected": outcome["UNDETECTED"], "false_negatives": outcome["false_negatives"],
        "degraded": outcome["DEGRADED"], "cross_penalised": outcome["CROSS_PENALISED"],
        "fpr_a_cross_events": outcome["fpr_a_cross_events"],
        "fpr_b_events": outcome["fpr_b_events"], "replay": replay}
    total, near = replay_total["mismatches"], replay_total["near_edge"]
    if total and near / total >= NEAR_EDGE_SHARE:
        v.report["flags"].append({
            "code": "REPLAY_MISMATCH_NEAR_EPSILON",
            "detail": f"{near} of {total} replay mismatches have a margin below "
                      f"{NEAR_EDGE_FACTOR} x epsilon ({NEAR_EDGE_FACTOR * eps} s): the replay's "
                      f"timing model, not the defense, may be wrong"})
    before = replay_total["before_attack"]
    if before:
        v.report["flags"].append({
            "code": "REPLAY_MISMATCH_WITHOUT_ATTACK",
            "detail": f"{before} replay mismatches in a run without attack traffic"
            if attack_start is None else
            f"{before} of {total} replay mismatches before the first attacker connection "
            f"(accepted at {attack_start:.3f}), while no attack traffic had reached the "
            f"server"})


def check_pow_partition(v, records, arm):
    """N9 (§12): on the Hashcash arm a redeemed row's winning nonce lies in its winner's
    stride, (int(pow_nonce_hex, 16) - nonce_start) mod stride == winner_worker, and the
    per-worker hashes sum to attempts_total (the keys of the backend's _assemble_result).
    A row without those keys is not checked."""
    if arm != "hashcash":
        return
    keys = ("pow_nonce_hex", "nonce_start", "stride", "winner_worker",
            "hashes_attempted_per_worker")
    bad = []
    for name, (_role, rows) in records.items():
        for i, r in enumerate(rows, 1):
            metrics = r.get("backend_metrics")
            if r.get("outcome") != "completed_redeemed" or not isinstance(metrics, dict) \
                    or any(k not in metrics for k in keys) or "attempts_total" not in r:
                continue
            where = f"{name} request {r.get('request_id', i)}"
            try:
                stride_ok = (int(metrics["pow_nonce_hex"], 16) - metrics["nonce_start"]) \
                    % metrics["stride"] == metrics["winner_worker"]
                sum_ok = sum(metrics["hashes_attempted_per_worker"]) == r["attempts_total"]
            except (TypeError, ValueError, ZeroDivisionError) as exc:
                bad.append(f"{where}: {type(exc).__name__}: {exc}")
                continue
            if not stride_ok:
                bad.append(f"{where}: the nonce is not in winner_worker "
                           f"{metrics['winner_worker']}'s stride")
            if not sum_ok:
                bad.append(f"{where}: hashes_attempted_per_worker sums to "
                           f"{sum(metrics['hashes_attempted_per_worker'])}, attempts_total is "
                           f"{r['attempts_total']}")
    if bad:
        v.void("POW_PARTITION_INCONSISTENT", f"{len(bad)} problem(s): " + "; ".join(bad[:5]))


def check_verdict_rows(v, m, arm):
    """§12: every run-local VDF verdict row is well formed (validate_split_run's
    _verdict_row_problem) and names a connection no other row names. PoW verdict rows
    carry no connection_id (MH-05)."""
    if arm != "vdf" or m.get("verdict_evidence") != "run-local":
        return
    sv = _split_validator()
    rows = _read_verdict_rows(v)
    for i, row in enumerate(rows, 1):
        problem = sv._verdict_row_problem(row)
        if problem:
            v.void("VERDICT_ROW_MALFORMED", f"verdict row {i}: {problem}")
    seen = collections.Counter(r.get("connection_id") for r in rows
                               if r.get("connection_id") is not None)
    twice = sorted(cid for cid, n in seen.items() if n > 1)
    if twice:
        v.void("VERDICT_DUPLICATE_CONNECTION_ID", f"connection_id {twice[:5]} named by more "
                                                  f"than one verdict row")


def check_defense_off(v, m, records, metrics):
    """D-A3: a defense-off run is VALID only when the server issued exactly zero challenges,
    shown by four sources that must all be present (P-B22): the server's counters, the
    client rows, the verdict rows and the connection-end stream. A challenge in any source
    is DEFENSE_ENGAGED; a missing, unreadable or malformed source, counters that do not
    cover every request, a request that was not granted or a connection that did not end
    'Access Granted' (without a challenge) is DEFENSE_OFF_UNPROVEN."""
    sources, before = {}, len(v.voids)
    rows = [r for _role, rs in records.values() for r in rs]
    zero = ("phase_a_challenge_required", "phase_a_challenge_issued",
            "phase_a_issue_send_failures", "phase_a_issue_ambiguous_delivery",
            "phase_a_capacity_rejections", "phase_b_attempts")
    if not metrics:
        v.void("DEFENSE_OFF_UNPROVEN", "no server metrics rows")
    else:
        missing = [c for c in zero + ("phase_a_attempts", "phase_a_unchallenged_grants")
                   if c not in metrics[-1]]
        if missing:
            v.void("DEFENSE_OFF_UNPROVEN", f"metrics.csv lacks {missing}")
        else:
            try:
                engaged = [(i, c, row[c]) for i, row in enumerate(metrics, 1) for c in zero
                           if int(row[c]) != 0]
                attempts = int(metrics[-1]["phase_a_attempts"])
                grants = int(metrics[-1]["phase_a_unchallenged_grants"])
            except (TypeError, ValueError) as exc:
                v.void("DEFENSE_OFF_UNPROVEN", f"metrics.csv: {exc}")
            else:
                if engaged:
                    v.void("DEFENSE_ENGAGED", f"server counters: {engaged[:5]}")
                if not attempts == grants == len(rows):
                    v.void("DEFENSE_OFF_UNPROVEN", f"server counters: phase_a_attempts="
                                                   f"{attempts}, phase_a_unchallenged_grants="
                                                   f"{grants}, client rows={len(rows)} (must "
                                                   f"be equal)")
                sources["server_counters"] = {"phase_a_attempts": attempts,
                                              "phase_a_unchallenged_grants": grants}
    # a challenge handle, T or work level is a challenge; another outcome without one is a
    # request whose service is not shown (timeout, connect error ...)
    def has_challenge(r):
        return bool(r.get("handle_digest")) or r.get("T") is not None \
            or r.get("work_param") is not None

    challenged = [r for r in rows if has_challenge(r)]
    unserved = [r for r in rows if not has_challenge(r)
                and r.get("outcome") != "completed_granted"]
    if challenged:
        v.void("DEFENSE_ENGAGED", f"{len(challenged)} client rows carry a challenge")
    if unserved:
        v.void("DEFENSE_OFF_UNPROVEN", f"{len(unserved)} client rows were not granted "
                                       f"(outcomes {sorted({str(r.get('outcome')) for r in unserved})})")
    sources["client_rows"] = {"rows": len(rows), "challenged": len(challenged),
                              "not_granted": len(unserved)}
    path = v.path("phase_b_verdicts.jsonl")
    if os.path.exists(path + ".partial") or not os.path.isfile(path):
        v.void("DEFENSE_OFF_UNPROVEN", "phase_b_verdicts.jsonl is not published")
    else:
        with open(path) as fh:
            lines = [line for line in fh if line.strip()]
        if lines:
            v.void("DEFENSE_ENGAGED", f"{len(lines)} verdict rows")
        sources["verdict_rows"] = len(lines)
    try:
        with open(v.path("server_logs", "connections_end_sorted.csv"), newline="") as fh:
            ends = list(csv.DictReader(fh))
    except OSError as exc:
        v.void("DEFENSE_OFF_UNPROVEN", f"connections_end_sorted.csv: {exc}")
    else:
        if not ends or "Status" not in ends[0] or "Challenge_T" not in ends[0]:
            v.void("DEFENSE_OFF_UNPROVEN", "connections_end_sorted.csv has no rows or no "
                                           "Status / Challenge_T column")
        else:
            engaged = [r for r in ends if r["Challenge_T"] not in ("0", "")]
            other = [r for r in ends if r["Challenge_T"] in ("0", "")
                     and r["Status"] != "Access Granted"]
            if engaged:
                v.void("DEFENSE_ENGAGED", f"{len(engaged)} connection-end rows carry a "
                                          f"Challenge_T")
            if other:
                v.void("DEFENSE_OFF_UNPROVEN", f"{len(other)} connection-end rows are not "
                                               f"'Access Granted' (statuses "
                                               f"{sorted({r['Status'] for r in other})})")
            sources["connection_end_rows"] = len(ends)
    proven = len(v.voids) == before
    v.report["defense"] = {"mode": "off", "zero_challenges_proven": proven, "sources": sources}


def check_reconciliation(v, m, records, deliveries=None):
    deliveries = deliveries or {}
    sv = _split_validator()
    try:
        metrics = sv.load_metrics_csv(v.path("metrics.csv"))
    except OSError as exc:
        v.void("METRICS_MISSING", str(exc))
        return None
    if not metrics:
        v.void("METRICS_EMPTY", "metrics.csv has no rows")
        return None
    verdicts_path = v.path("phase_b_verdicts.jsonl")
    if os.path.exists(verdicts_path + ".partial"):
        v.void("VERDICTS_UNPUBLISHED", "phase_b_verdicts.jsonl.partial remains")
    try:
        verdicts = sv.load_jsonl(verdicts_path)
    except (OSError, ValueError) as exc:
        v.void("VERDICTS_UNREADABLE", str(exc))
        verdicts = None
    if verdicts and m.get("verdict_evidence") == "run-local":
        wrong = [r for r in verdicts if r.get("run_id") != m.get("run_id")
                 or r.get("params_sha256") != m.get("params_sha256")]
        if wrong:
            v.void("VERDICT_PROVENANCE", f"{len(wrong)} verdict rows name another run or "
                                         f"parameter file")
    # AUD-01: the identities hold against the server's decisions, so a legit delivery failure
    # (match_delivery_failures) enters them as the success the server decided and counted, its
    # one verdict row valid; client_records include it, report["delivery_failures"] counts it
    legit = [dict(r, outcome="completed_redeemed") if (proc, i) in deliveries else r
             for proc, (role, rows) in records.items() if role == "legit"
             for i, r in enumerate(rows)]
    attack = [r for role, rows in records.values() if role == "attacker" for r in rows]
    voids, report = sv.check_raw_summary_reconciliation(legit, attack, metrics[-1], verdicts)
    for item in voids:
        v.void(item["reason_code"], item["details"])
    report["delivery_failures"] = len(deliveries)
    v.report["reconciliation"] = report
    return metrics


def check_records(v, m, records, arm, hosts=None):
    rows = [r for _role, rs in records.values() for r in rs]
    if arm == "vdf":
        if m.get("pow_calibration_file"):
            v.void("RECORD_ON_VDF_ARM", m["pow_calibration_file"])
        if any(r.get("arm") != "vdf" for r in rows):
            v.void("CLIENT_ARM", "a client row is not arm=vdf")
        return
    arms = _seed_arms()
    rel = m.get("pow_calibration_file", "")
    try:
        record = arms.frozen_record(arm, rel, CALIBRATION_ROOT)
    except arms.ArmConfigError as exc:
        v.void("RECORD_NOT_FROZEN", str(exc))
        return
    if m.get("pow_calibration_sha256") != record["sha256"]:
        v.void("RECORD_SHA256", f"manifest {m.get('pow_calibration_sha256')} != "
                                f"{record['sha256']}")
    with open(os.path.join(CALIBRATION_ROOT, record["frozen_md"])) as fh:
        row = arms.latest_frozen_row(fh.read(), record["calibration_id"])
    digest = row.get("calibration_digest")
    bad = [r for r in rows if r.get("calibration_id") != record["calibration_id"]
           or r.get("calibration_digest") != digest]
    if bad:
        v.void("CLIENT_RECORD", f"{len(bad)} client rows name another record or digest "
                                f"(frozen digest {digest})")
    v.report["record"] = {"calibration_id": record["calibration_id"],
                          "sha256": record["sha256"], "calibration_digest": digest}
    if arm == "equix":
        payload = record["backend_payload"]
        want = payload["library"]["so_sha256"]
        if m.get("libequix_sha256") != want:
            v.void("LIBEQUIX_SHA256", f"manifest {m.get('libequix_sha256')} != {want}")
        if m.get("hashx_mode") != payload["runtime"]["hashx_mode"]:
            v.void("HASHX_MODE", f"manifest {m.get('hashx_mode')}")
        for node in _host_names(hosts):
            if m.get(f"node.{node}.libequix_sha256") != want:
                v.void("NODE_LIBEQUIX", f"{node}: {m.get(f'node.{node}.libequix_sha256')}")


_UINT = re.compile(r"[0-9]+")


def memory_attribution(rows, first_connection, last_connection_end, policy):
    """F-20: (problems, report) of the server memory's load-window growth. ``rows`` are the
    server container's monitor rows (docker-stats.csv dicts, in file order). Baseline: the
    median_low of anon_bytes over the samples at or before first_connection - margin
    (at least min_baseline_samples, spread at most max_baseline_spread_bytes); load window:
    first_connection .. last_connection_end + grace, inclusive; load-window growth =
    max(load window) - baseline, signed. The load window holds the legitimate clients' load as
    well as the attack's, so the figure is never attributed to the attack alone (P-B18).
    Nothing missing is defaulted: every problem is a VOID."""
    problems = []

    def bad(code, detail):
        problems.append((code, detail))

    anon, stamps, mono, malformed = [], [], [], []
    for i, r in enumerate(rows, 1):
        raw = r.get(policy["metric"])
        if raw is None or not _UINT.fullmatch(raw) or int(raw) <= 0:
            malformed.append((i, raw))
            continue
        try:
            stamps.append(_utc_epoch(r["timestamp_utc"]))
            mono.append(int(r["monotonic_ns"]))
        except (KeyError, ValueError, TypeError) as exc:
            bad("MEMORY_SAMPLE_MALFORMED", f"server sample {i}: {type(exc).__name__}: {exc}")
            continue
        anon.append(int(raw))
    if malformed:
        first_i, first_raw = malformed[0]
        bad("MEMORY_SAMPLE_MALFORMED", f"{len(malformed)} of {len(rows)} server samples have no "
                                       f"positive integer {policy['metric']} (first: sample "
                                       f"{first_i}, {first_raw!r})")
    if problems:
        return problems, None
    if any(b <= a for a, b in zip(stamps, stamps[1:])) or \
            any(b <= a for a, b in zip(mono, mono[1:])):
        bad("MONITOR_TIME_ORDER", "server samples are not strictly increasing in "
                                  "timestamp_utc and monotonic_ns")
    offsets = [t - n / 1e9 for t, n in zip(stamps, mono)]
    if offsets and max(offsets) - min(offsets) > policy["max_clock_step_s"]:
        bad("MONITOR_CLOCK_STEP", f"the wall clock moved {max(offsets) - min(offsets):.3f} s "
                                  f"against the monotonic clock during the run (more than "
                                  f"{policy['max_clock_step_s']} s)")
    if first_connection is None or not math.isfinite(first_connection):
        bad("MEMORY_ANCHOR", f"no finite first connection time ({first_connection!r})")
    if last_connection_end is None or not math.isfinite(last_connection_end):
        bad("MEMORY_WINDOW_END", f"no finite last connection end ({last_connection_end!r})")
    if problems:
        return problems, None
    cutoff = first_connection - policy["baseline_margin_s"]
    end = last_connection_end + policy["window_end_grace_s"]
    baseline = [a for a, t in zip(anon, stamps) if t <= cutoff]
    window = [a for a, t in zip(anon, stamps) if first_connection <= t <= end]
    if len(baseline) < policy["min_baseline_samples"]:
        bad("MEMORY_BASELINE_SAMPLES", f"{len(baseline)} samples at or before {cutoff:.3f}; "
                                       f"the policy needs {policy['min_baseline_samples']}")
    elif max(baseline) - min(baseline) > policy["max_baseline_spread_bytes"]:
        bad("MEMORY_BASELINE_UNSETTLED", f"baseline spread {max(baseline) - min(baseline)} B "
                                         f"exceeds {policy['max_baseline_spread_bytes']} B")
    if not window:
        bad("MEMORY_WINDOW_EMPTY", f"no sample between {first_connection:.3f} and {end:.3f}")
    if problems:
        return problems, None
    base = statistics.median_low(baseline)
    return [], {"metric": policy["metric"], "baseline_bytes": base,
                "baseline_samples": len(baseline),
                "baseline_spread_bytes": max(baseline) - min(baseline),
                "load_window_start": first_connection, "load_window_end": end,
                "load_window_samples": len(window),
                "load_window_sampled_max_bytes": max(window),
                "load_window_growth_bytes": max(window) - base}


def _stream_times(v, name):
    """Timestamp values of a server stream CSV, or None when the file cannot be read."""
    try:
        with open(v.path("server_logs", name), newline="") as fh:
            out = []
            for r in csv.DictReader(fh):
                try:
                    out.append(float(r["Timestamp"]))
                except (KeyError, TypeError, ValueError):
                    out.append(float("nan"))
            return out
    except OSError:
        return None


def check_monitor(v, m, metrics, hosts=None):
    # C4: the server container is the one whose seedemu name names the server host (MH-24:
    # never a substring match)
    server_name = hosts["server"]["name"] if hosts else "vdf-server"
    server = [k[len("container."):-len(".id")] for k in m
              if k.startswith("container.") and k.endswith(".id")
              and container_owner(k[len("container."):-len(".id")]) == server_name]
    if len(server) != 1:
        v.void("MONITOR_SERVER_CONTAINER", f"{len(server)} server containers in the manifest")
        return
    server = server[0]
    try:
        with open(v.path("docker-stats.csv"), newline="") as fh:
            rows = [r for r in csv.DictReader(fh) if r.get("container") == server]
    except OSError as exc:
        v.void("MONITOR_MISSING", str(exc))
        return
    if not rows:
        v.void("MONITOR_EMPTY", f"no samples of {server}")
        return
    try:
        index = [int(r["sample_index"]) for r in rows]
        mono = [int(r["monotonic_ns"]) for r in rows]
        cpu = [int(r["cpu_usage_usec"]) for r in rows]
        mem = [int(r["memory_current_bytes"]) for r in rows]
        stamps = [_utc_epoch(r["timestamp_utc"]) for r in rows]
    except (KeyError, ValueError, TypeError) as exc:
        v.void("MONITOR_MALFORMED", f"{type(exc).__name__}: {exc}")
        return
    if index != list(range(1, len(index) + 1)):
        v.void("MONITOR_GAP", "server sample_index is not 1..n without gaps")
    try:
        nominal = float(m["monitor_interval_s"])
    except (KeyError, ValueError):
        nominal = None          # missing or malformed: VOID by the campaign check (F-01)
    gaps = [(b - a) / 1e9 for a, b in zip(mono, mono[1:])]
    if nominal is not None and gaps and statistics.median(gaps) > 1.5 * nominal:
        v.void("MONITOR_INTERVAL", f"median interval {statistics.median(gaps):.3f}s > "
                                   f"1.5 x {nominal}s")
    if any(x <= 0 for x in mem):
        v.void("MONITOR_MEMORY_ZERO", "a server sample has memory_current_bytes <= 0")
    if any(b < a for a, b in zip(cpu, cpu[1:])):
        v.void("MONITOR_CPU_NOT_MONOTONE", "cpu_usage_usec decreases")
    first_a = None
    try:
        with open(v.path("server_logs", "connections_start.csv"), newline="") as fh:
            times = [float(r["Timestamp"]) for r in csv.DictReader(fh) if r.get("Timestamp")]
        first_a = min(times) if times else None
    except (OSError, KeyError, ValueError) as exc:
        v.void("SERVER_STREAM_MISSING", str(exc))
    end = None
    if metrics:
        try:
            end = max(float(r["ts_wall"]) for r in metrics if r.get("ts_wall"))
        except (KeyError, ValueError):
            v.void("METRICS_TS_WALL", "no ts_wall in metrics.csv")
    if first_a is not None and stamps[0] > first_a - 1.0:
        v.void("MONITOR_COVERAGE_START", f"first sample {stamps[0]:.3f} is not 1 s before "
                                         f"the first connection {first_a:.3f}")
    if end is not None and stamps[-1] < end:
        v.void("MONITOR_COVERAGE_END", f"last sample {stamps[-1]:.3f} precedes the final "
                                       f"snapshot {end:.3f}")
    v.report["server_resources"] = {
        "container": server, "samples": len(rows),
        "cpu_usage_usec_delta": cpu[-1] - cpu[0],
        "memory_current_bytes_max": max(mem),
        "memory_peak_bytes_last": int(rows[-1]["memory_peak_bytes"]),
    }
    # F-20: the load-window growth (anon above a settled pre-load baseline, P-B18)
    arms = _seed_arms()
    try:
        policy = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)[
            "memory_attribution_policy"]
    except arms.ArmConfigError:
        return                          # reported by check_campaign
    starts = _stream_times(v, "connections_start.csv")
    ends = _stream_times(v, "connections_end_sorted.csv")
    anchor = None if not starts or any(not math.isfinite(t) for t in starts) else min(starts)
    if starts and anchor is None:
        anchor = float("nan")
    last = None if not ends or any(not math.isfinite(t) for t in ends) else max(ends)
    if ends and last is None:
        last = float("nan")
    problems, attribution = memory_attribution(rows, anchor, last, policy)
    for code, detail in problems:
        v.void(code, detail)
    if attribution is not None:
        v.report["server_resources"]["anon_attribution"] = attribution


# §12 item 5 (owner, 2026-10-15: FB-1..FB-5 (a)): per-CPU interference. The per-CPU fields of
# /proc/stat as tools/cgroup_monitor.py writes them (C3); their total is user .. steal,
# since guest and guest_nice are already counted in user and nice.
CPU_STAT_FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal",
                   "guest", "guest_nice")
CPU_STAT_TOTAL = CPU_STAT_FIELDS[:8]
FOREIGN_BUSY_THRESHOLD = 0.01           # OD-6: 1 % of wall time
# TOPO-04 (owner, 2026-10-19): FB-0's gate is the foreign-process share (busy − irq − softirq −
# steal − own), the time of processes outside the cpu's own container; the total foreign share
# (busy − own) also holds the run's own interrupt work and a hypervisor's steal, and is
# reported beside it. irq and softirq keep their own gates (FB-4).
FLAGGED_SHARES = ("foreign_process", "irq", "softirq")
USER_HZ = os.sysconf("SC_CLK_TCK")      # /proc/stat's jiffies per second


def cpu_interference(first, last, own_usec, user_hz):
    """FB-2..FB-4: (record, None) or (None, reason) of one cpu between two monitor ticks.
    ``first`` and ``last`` are its /proc/stat rows ({field: jiffies}); ``own_usec`` is the
    cgroup usage (µs) over the same ticks of the containers whose cpuset is exactly this
    cpu, or None. wall = Δtotal; busy = wall − Δ(idle + iowait); own = own_usec in jiffies;
    foreign = busy − own, the total, signed (cgroup usage is exact, /proc/stat is sampled per
    tick); foreign_process = foreign − irq − softirq − steal (TOPO-04), signed; irq, softirq
    and steal apart. Every share is a fraction of wall."""
    d = {f: last[f] - first[f] for f in CPU_STAT_FIELDS}
    if any(x < 0 for x in d.values()):
        return None, "a /proc/stat counter of this cpu decreased between the two ticks"
    wall = sum(d[f] for f in CPU_STAT_TOTAL)
    if wall <= 0:
        return None, "no /proc/stat time passed on this cpu between the two ticks"
    busy = wall - d["idle"] - d["iowait"]
    own = None if own_usec is None else own_usec * user_hz / 1e6
    interrupt = d["irq"] + d["softirq"] + d["steal"]
    return {"wall_s": wall / user_hz, "busy_share": busy / wall,
            "own_share": None if own is None else own / wall,
            "foreign_share": None if own is None else (busy - own) / wall,
            "foreign_process_share": None if own is None else (busy - interrupt - own) / wall,
            "irq_share": d["irq"] / wall, "softirq_share": d["softirq"] / wall,
            "steal_share": d["steal"] / wall}, None


def _cpu_stat_ticks(v):
    """({sample_index: (epoch, {cpu: {field: jiffies}})}, None) of cpu-stats.csv, the
    monitor's per-CPU /proc/stat rows (C3), or (None, reason)."""
    try:
        with open(v.path("cpu-stats.csv"), newline="") as fh:
            rows = list(csv.DictReader(fh))
    except OSError as exc:
        return None, (f"no cpu-stats.csv ({exc.strerror or exc}): the monitor ran without "
                      f"--cpu-stat-output")
    ticks = {}
    try:
        for line, r in enumerate(rows, 2):
            index, cpu = int(r["sample_index"]), int(r["cpu"])
            stamp = _utc_epoch(r["timestamp_utc"])
            fields = {f: int(r[f]) for f in CPU_STAT_FIELDS}
            when, cpus = ticks.setdefault(index, (stamp, {}))
            if when != stamp or cpu in cpus:
                return None, (f"cpu-stats.csv line {line}: sample {index} has another timestamp "
                              f"or cpu {cpu} twice")
            cpus[cpu] = fields
    except (KeyError, TypeError, ValueError) as exc:
        return None, f"cpu-stats.csv is malformed: {type(exc).__name__}: {exc}"
    if not ticks:
        return None, "cpu-stats.csv has no rows"
    return ticks, None


def _monitor_cpusets(v):
    """{container: cpus} of docker-stats.csv.meta.json, each container's
    cpuset.cpus.effective as the monitor read it (unreadable entries left out)."""
    try:
        with open(v.path("docker-stats.csv.meta.json")) as fh:
            containers = json.load(fh).get("containers")
    except (OSError, ValueError, AttributeError):
        return {}
    if not isinstance(containers, dict):
        return {}
    out = {}
    for name, entry in containers.items():
        cpus = parse_cpuset(entry.get("cpuset_effective")) if isinstance(entry, dict) else None
        if cpus is not None:
            out[name] = cpus
    return out


def _affinity_cpusets(v):
    """E8, pinning_method affinity: {container: cpus} from the affinity snapshots, a
    container's cpus being the union of its threads' Cpus_allowed_list over the start and end
    snapshots. A container that is not in both, or with a thread whose list does not parse,
    is left out (unattributed, as an unreadable cpuset is)."""
    seen = {}
    for snapshot in AFFINITY_SNAPSHOTS:
        try:
            with open(v.path(snapshot)) as fh:
                nodes = json.load(fh).get("nodes")
        except (OSError, ValueError, AttributeError):
            return {}
        if not isinstance(nodes, dict):
            return {}
        for name, entry in nodes.items():
            threads = entry.get("threads") if isinstance(entry, dict) else None
            lists = [parse_cpuset(t.get("cpus_allowed_list")) if isinstance(t, dict) else None
                     for t in threads or []]
            ok = bool(lists) and all(c is not None for c in lists)
            seen.setdefault(name, []).append(set().union(*lists) if ok else None)
    return {name: set().union(*sets) for name, sets in seen.items()
            if len(sets) == len(AFFINITY_SNAPSHOTS) and all(s is not None for s in sets)}


def _container_usage(v, indexes):
    """{(container, sample_index): cpu_usage_usec} of docker-stats.csv at ``indexes``. A row
    that does not parse is left out (the server's rows are checked by check_monitor)."""
    usage = {}
    try:
        with open(v.path("docker-stats.csv"), newline="") as fh:
            for r in csv.DictReader(fh):
                try:
                    index = int(r["sample_index"])
                    if index in indexes:
                        usage[(r["container"], index)] = int(r["cpu_usage_usec"])
                except (KeyError, TypeError, ValueError):
                    continue
    except OSError:
        pass
    return usage


def _interference_unmeasured(flags, detail):
    """Owner, 2026-10-15: interference that cannot be measured flags the run."""
    flags.append({"code": "INTERFERENCE_UNMEASURED",
                  "detail": f"per-CPU interference not measured: {detail}"})


def check_interference(v, m):
    """§12 item 5 (owner, 2026-10-15: FB-1..FB-5 (a); OD-6: 1 %): per-CPU interference on
    the server's and every legit host's cpus (MH-12, MH-39, O10(b)), from cpu-stats.csv and
    docker-stats.csv. FB-1: over F-20's load window (the first connection start to the last
    connection end plus the memory policy's window_end_grace_s, as memory_attribution), cut
    to the monitor ticks inside it: the first and the last. FB-3: only a cpu the run's map
    gives to one role is measured; a cpu the map shares (the D-2 layout's core 1) is
    reported as "shared_by_map", with no share. Per measured core (FB-5): wall time and the
    busy, own, foreign (the total), foreign-process, irq, softirq and steal shares
    (cpu_interference). A foreign-process (TOPO-04), irq or softirq share above
    FOREIGN_BUSY_THRESHOLD flags the run (FOREIGN_BUSY_ABOVE_THRESHOLD).
    Interference that cannot be measured (owner, 2026-10-15) flags the run
    INTERFERENCE_UNMEASURED with its reason: the whole run (no cpu-stats.csv, no load window,
    fewer than two ticks inside it), or a core the map gives to one role that is unmeasured
    or has no foreign share. Reported, never VOID (until OD-7). E8 (owner, 2026-10-30): under
    pinning_method affinity the containers' cpus come from the affinity snapshots instead of
    the monitor's cpusets (_affinity_cpusets); a cpu whose owner spans several cpus stays
    unattributed, its reason naming the owner (AQ-20), and is still only flagged."""
    out = {"status": "unmeasured", "threshold_share": FOREIGN_BUSY_THRESHOLD}
    v.report["interference"] = out
    flags = v.report.setdefault("flags", [])

    def unmeasured(reason):
        out["reason"] = reason
        _interference_unmeasured(flags, reason)
    arms = _seed_arms()
    try:
        c = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)
        grace = c["memory_attribution_policy"]["window_end_grace_s"]
    except (arms.ArmConfigError, KeyError, TypeError):
        return unmeasured("no campaign manifest memory policy (reported by check_campaign)")
    expected = _expected_cpus(c, _count(m, "attacker_k"))
    hosts = arms.campaign_hosts(c)
    measured = [hosts["server"]["name"]] + [h["name"] for h in hosts["legit"]]
    starts = _stream_times(v, "connections_start.csv")
    ends = _stream_times(v, "connections_end_sorted.csv")
    if not starts or not ends or not all(math.isfinite(t) for t in starts + ends):
        return unmeasured("no load window: a server stream is missing, empty or malformed")
    start, end = min(starts), max(ends) + grace
    out["window"] = {"start": start, "end": end}
    ticks, reason = _cpu_stat_ticks(v)
    if ticks is None:
        return unmeasured(reason)
    inside = sorted(i for i, (t, _cpus) in ticks.items() if start <= t <= end)
    if len(inside) < 2:
        return unmeasured(f"{len(inside)} monitor tick(s) inside the load window; two are "
                          f"needed")
    first, last = inside[0], inside[-1]
    out["ticks"] = {"first": {"sample_index": first, "timestamp": ticks[first][0]},
                    "last": {"sample_index": last, "timestamp": ticks[last][0]},
                    "count": len(inside)}
    # E8 (owner, 2026-10-30): under pinning_method affinity a node scope has no cpuset, so a
    # cpu's owner comes from the affinity snapshots (the cpus the node's threads may run on)
    affinity = m.get("pinning_method") == "affinity"
    cpusets = _affinity_cpusets(v) if affinity else _monitor_cpusets(v)
    if affinity:
        out["owner_source"] = "affinity-snapshots"
    usage = _container_usage(v, {first, last})
    cores, above = {}, []
    for cpu in sorted(set().union(*(expected.get(name, set()) for name in measured))):
        owners = sorted(o for o, cpus in expected.items() if cpu in cpus)
        core = cores[str(cpu)] = {"owners": owners}
        if len(owners) > 1:
            core["status"] = "shared_by_map"
            continue
        a, b = ticks[first][1].get(cpu), ticks[last][1].get(cpu)
        if a is None or b is None:
            core.update(status="unmeasured", reason=f"cpu-stats.csv has no row of cpu {cpu} at "
                                                    f"sample {first if a is None else last}")
            continue
        mine = sorted(n for n, cpus in cpusets.items() if cpus == {cpu})
        missing = [n for n in mine if (n, first) not in usage or (n, last) not in usage]
        own_usec = None if not mine or missing else \
            sum(usage[(n, last)] - usage[(n, first)] for n in mine)
        record, reason = cpu_interference(a, b, own_usec, USER_HZ)
        if record is None:
            core.update(status="unmeasured", reason=reason)
            continue
        core.update(status="measured", own_containers=mine, **record)
        if own_usec is None:
            core["foreign_reason"] = (f"docker-stats.csv has no usage of {missing[0]} at the "
                                      f"first or last tick" if missing else
                                      "no container's cpuset is exactly this cpu")
            spans = sorted(n for n, cpus in cpusets.items() if cpu in cpus) if affinity else []
            if spans and not missing:
                core["foreign_reason"] = (f"the owner {', '.join(spans)} runs on cpus "
                                          f"{sorted(set().union(*(cpusets[n] for n in spans)))}: "
                                          f"its own time is not separable per cpu (AQ-20)")
        core["above_threshold"] = [s for s in FLAGGED_SHARES
                                   if record[f"{s}_share"] is not None
                                   and record[f"{s}_share"] > FOREIGN_BUSY_THRESHOLD]
        above += [f"cpu {cpu} ({owners[0]}): {s} {record[f'{s}_share']:.4f}"
                  for s in core["above_threshold"]]
    out.update(status="measured", user_hz=USER_HZ, cores=cores)
    if above:
        flags.append({"code": "FOREIGN_BUSY_ABOVE_THRESHOLD",
                      "detail": f"{'; '.join(above)} of wall time, above "
                                f"{FOREIGN_BUSY_THRESHOLD} (F-20's load window)"})
    gaps = [f"cpu {cpu} ({core['owners'][0]}): "
            f"{core['reason'] if core['status'] == 'unmeasured' else core['foreign_reason']}"
            for cpu, core in cores.items()
            if core["status"] == "unmeasured"
            or (core["status"] == "measured" and core["foreign_process_share"] is None)]
    if gaps:
        _interference_unmeasured(flags, "; ".join(gaps))


def _is_pinned_int(value, want):
    """True when ``value`` is an int (not a bool, float or string) equal to ``want``."""
    return type(value) is int and value == want


def _read_verdict_rows(v):
    rows = []
    try:
        with open(v.path("phase_b_verdicts.jsonl")) as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue            # reported by check_reconciliation
                if isinstance(row, dict):
                    rows.append(row)
    except OSError:
        pass                            # reported by check_reconciliation
    return rows


def _effective_work(v, campaign, arm, records, level=None):
    """Every challenged client row and every verdict row carries the pinned work: VDF T,
    PoW W (work_param), Hashcash H and Equi-X E. A missing value is VOID. C2: under a
    schema-7 campaign manifest the work is the run's ``level``'s (seed_arms.level_work); an
    unknown level is T_LEVEL (check_time_bounded), not checked here."""
    arms = _seed_arms()
    if arms.time_bounded_campaign(campaign):
        if level not in campaign["t_levels"]:
            return
        t_want = w_want = campaign["t_levels"][level]
        # only the run's own arm is looked up: a campaign manifest need not have every PoW arm
        # (v13 has vdf and equix only; smoke job 660, 2026-11-12: KeyError 'hashcash' here left
        # every run without a validation.json)
        h_want = arms.level_work(campaign, "hashcash", level)["intended_expected_hashes"] \
            if arm == "hashcash" else None
        e_want = arms.level_work(campaign, "equix", level)["effort"] if arm == "equix" else None
    else:
        t_want = campaign["effective_t_policy"]["vdf_t"]
        w_want = campaign["effective_t_policy"]["pow_work_param"]
        h_want = campaign["arms"]["hashcash"]["intended_expected_hashes"] \
            if arm == "hashcash" else None
        e_want = campaign["arms"]["equix"]["effort"] if arm == "equix" else None
    bad = {"EFFECTIVE_T": [], "EFFECTIVE_W": [], "EFFECTIVE_H": [], "EFFECTIVE_E": [],
           "CLIENT_ARM": []}

    def check(code, where, label, value, want):
        if not _is_pinned_int(value, want):
            bad[code].append(f"{where}: {label}={value!r}")

    for name, (_role, rows) in records.items():
        for i, r in enumerate(rows, 1):
            if r.get("handle_digest") is None:
                continue                # no challenge was issued (granted, refused ...)
            where = f"{name} request {r.get('request_id', i)}"
            metrics = r.get("backend_metrics") if isinstance(r.get("backend_metrics"), dict) \
                else {}
            solved = r.get("outcome") == "completed_redeemed"
            if arm == "vdf":
                check("EFFECTIVE_T", where, "T", r.get("T"), t_want)
                check("EFFECTIVE_T", where, "work_param", r.get("work_param"), t_want)
                continue
            if r.get("arm") != "pow":
                bad["CLIENT_ARM"].append(f"{where}: arm={r.get('arm')!r} on the {arm} arm")
            check("EFFECTIVE_W", where, "work_param", r.get("work_param"), w_want)
            if arm == "hashcash":
                for label, value in (("intended_expected_hashes", r.get("intended_expected_hashes")),
                                     ("backend_metrics.intended_expected_hashes",
                                      metrics.get("intended_expected_hashes"))):
                    if solved or value is not None:
                        check("EFFECTIVE_H", where, label, value, h_want)
            elif arm == "equix" and (solved or metrics.get("effort") is not None):
                check("EFFECTIVE_E", where, "backend_metrics.effort", metrics.get("effort"),
                      e_want)
    for i, row in enumerate(_read_verdict_rows(v), 1):
        where = f"verdict {i} ({row.get('handle_digest')})"
        valid = row.get("result") == "valid"
        metrics = row.get("backend_metrics") if isinstance(row.get("backend_metrics"), dict) \
            else {}
        if arm == "vdf":
            if valid or row.get("T") is not None:
                check("EFFECTIVE_T", where, "T", row.get("T"), t_want)
            continue
        if valid or row.get("work_param") is not None:
            check("EFFECTIVE_W", where, "work_param", row.get("work_param"), w_want)
        if arm == "hashcash" and (valid or metrics.get("intended_expected_hashes") is not None):
            check("EFFECTIVE_H", where, "backend_metrics.intended_expected_hashes",
                  metrics.get("intended_expected_hashes"), h_want)
        if arm == "equix" and (valid or metrics.get("effort") is not None):
            check("EFFECTIVE_E", where, "backend_metrics.effort", metrics.get("effort"), e_want)
    wants = {"EFFECTIVE_T": f"T={t_want}", "EFFECTIVE_W": f"W={w_want}",
             "EFFECTIVE_H": f"H={h_want}", "EFFECTIVE_E": f"E={e_want}",
             "CLIENT_ARM": "arm=pow"}
    for code, items in bad.items():
        if items:
            v.void(code, f"{len(items)} value(s) are not the pinned {wants[code]}: "
                         + "; ".join(items[:5]))


def check_foreign_load(v, m, c):
    """V-4, the two-tier foreign-load rule (owner mandate 2026-10-30, §9.3, §12;
    lib/foreign_load.py, shared with the campaign runner's abort). Only under a campaign
    manifest with a foreign_load_policy (v11; v10 has none and is unchanged). Every measured
    host (the server, each legit and each attacker host) is one node set, its cpus at the run's
    k, and in a slurm-step run each host's SMT siblings that are no map cpu are a set of their
    own (<host>~siblings, own = 0, R1-2); its foreign seconds over F-20's load window (cpu-stats.csv minus the node's cgroup
    usage) as a share of the planned load window (legit_duration_s): above flag_above flags
    the run (FOREIGN_LOAD_FLAGGED), above void_above it is VOID (FOREIGN_LOAD), and a set the
    run cannot measure is VOID (FOREIGN_LOAD_UNMEASURED). A node's cpus are matched as
    check_interference matches them (affinity snapshots under pinning_method affinity, the
    monitor's cpusets otherwise)."""
    if not isinstance(c, dict) or "foreign_load_policy" not in c:
        return
    import foreign_load as fl
    policy = c["foreign_load_policy"]
    problems = fl.policy_problems(policy)
    if problems:
        v.void("FOREIGN_LOAD_POLICY", "; ".join(problems))
        return
    arms = _seed_arms()
    try:
        planned = float(m.get("legit_duration_s"))
    except (TypeError, ValueError):
        planned = None
    starts = _stream_times(v, "connections_start.csv")
    ends = _stream_times(v, "connections_end_sorted.csv")
    grace = c.get("memory_attribution_policy", {}).get("window_end_grace_s")
    if not starts or not ends or not all(math.isfinite(t) for t in starts + ends) \
            or not isinstance(grace, (int, float)):
        v.report["foreign_load"] = {"verdict": "unmeasured", "reason": "no load window"}
        v.void(fl.UNMEASURED_CODE, "no load window: a server stream is missing, empty or "
                                   "malformed")
        return
    try:
        ticks = fl.read_cpu_ticks(v.path("cpu-stats.csv"))
        usage = fl.read_usage(v.path("docker-stats.csv"))
    except (OSError, fl.ForeignLoadError) as exc:
        v.report["foreign_load"] = {"verdict": "unmeasured", "reason": str(exc)}
        v.void(fl.UNMEASURED_CODE, f"the monitor's files do not read: {exc}")
        return
    expected = _expected_cpus(c, _count(m, "attacker_k"))
    hosts = arms.campaign_hosts(c)
    names = [hosts["server"]["name"]] + [h["name"] for role in ("legit", "attacker")
                                         for h in hosts[role]]
    cpusets = _affinity_cpusets(v) if m.get("pinning_method") == "affinity" \
        else _monitor_cpusets(v)
    sets = {name: (expected[name], sorted(n for n, cpus in cpusets.items()
                                          if cpus == expected[name]))
            for name in names if name in expected}
    idle_sets = None
    if m.get("isolation_mode") == "slurm-step":
        # R1-2 (owner, 2026-11-04): each measured host's SMT siblings that are no map cpu, from
        # the run's topology.json snapshot, as a set of its own (own = 0, the same tiers)
        try:
            with open(v.path("topology.json")) as fh:
                snap = json.load(fh)
            topology = {int(cpu): row["siblings"] for cpu, row in snap["cpus"].items()}
            mapped = set().union(*(set(x) for x in expected.values()))
            idle_sets = fl.sibling_sets({n: expected[n] for n in sets}, topology, mapped)
        except (OSError, ValueError, KeyError, TypeError, AttributeError,
                fl.ForeignLoadError) as exc:
            v.report["foreign_load"] = {"verdict": "unmeasured",
                                        "reason": f"no sibling topology: {exc}"}
            v.void(fl.UNMEASURED_CODE, f"slurm-step: the SMT siblings cannot be named from "
                                       f"topology.json: {type(exc).__name__}: {exc}")
            return
    report = fl.evaluate(policy, ticks=ticks, usage=usage, window_start=min(starts),
                         window_end=max(ends) + grace, sets=sets, planned_s=planned,
                         user_hz=USER_HZ, idle_sets=idle_sets)
    v.report["foreign_load"] = report
    tiers = {tier: [f"{host} (cpus {e['cpus']}): {e['foreign_s']:.3f} s = {e['share']:.4f} of "
                    f"{planned:g} s" for host, e in report["hosts"].items()
                    if e.get("tier") == tier] for tier in ("void", "flag")}
    if report["verdict"] == "unmeasured":
        why = report.get("reason") or "; ".join(
            f"{host}: {e['reason']}" for host, e in report["hosts"].items()
            if e.get("status") == "unmeasured")
        v.void(fl.UNMEASURED_CODE, why)
    if tiers["void"]:
        v.void(fl.VOID_CODE, f"{'; '.join(tiers['void'])}, above "
                             f"{policy['void_above']} of the planned load window")
    if tiers["flag"]:
        v.report.setdefault("flags", []).append(
            {"code": fl.FLAG_CODE, "detail": f"{'; '.join(tiers['flag'])}, above "
                                             f"{policy['flag_above']} of the planned load window"})


def check_campaign_order(v, m, c, profile):
    """RUN-4 (owner, 2026-11-04): a campaign-runner run (campaign_entry_id recorded) belongs to
    the bound manifest's order: its campaign_entry_id names the run's level, arm, k, defense
    and replicate, and under the campaign profile campaign_order_sha256 is the manifest's
    campaign_order.sha256 and the entry is one of that order. Else VOID CAMPAIGN_ORDER_MISMATCH.
    A run outside the runner records no such key and is not checked."""
    entry = m.get("campaign_entry_id")
    if entry is None:
        return
    problems = []
    want = (f"{m.get('t_level')}-{m.get('arm')}-k{m.get('attacker_k')}-{m.get('defense')}-"
            f"r{m.get('run_idx')}")
    if entry != want:
        problems.append(f"campaign_entry_id={entry!r} does not name this run ({want})")
    if profile == "campaign":
        order = c.get("campaign_order") if isinstance(c, dict) else None
        if not isinstance(order, dict):
            problems.append("the bound campaign manifest has no campaign_order")
        else:
            if m.get("campaign_order_sha256") != order.get("sha256"):
                problems.append(f"campaign_order_sha256={m.get('campaign_order_sha256')!r}; the "
                                f"manifest's order is {order.get('sha256')!r}")
            ids = {e.get("id") for e in order.get("entries") or [] if isinstance(e, dict)}
            if entry not in ids:
                problems.append(f"campaign_entry_id={entry!r} is not an entry of the order")
    if problems:
        v.void("CAMPAIGN_ORDER_MISMATCH", "; ".join(problems))


def check_campaign_abort(v, m):
    """The campaign runner's abort (owner mandate 2026-10-30, §9.4 D): a run whose driver
    recorded campaign_abort was stopped because V-4 could no longer pass; it is VOID with
    that code (FOREIGN_LOAD), its files and the watcher's request (campaign_abort.json)
    kept. A run outside the campaign runner records no such key."""
    value = m.get("campaign_abort")
    if value is None:
        return
    v.report["campaign_abort"] = value
    v.void("FOREIGN_LOAD" if value == "FOREIGN_LOAD" else "CAMPAIGN_ABORT",
           f"campaign_abort={value}: the campaign runner stopped the run (campaign_abort.json)")


def check_campaign(v, m, records):
    """F-01: the run against the campaign manifest of this checkout. The manifest's sha256
    is recomputed here; the run's stored digest is only compared with it. Every value is
    compared as the run recorded it; nothing missing is filled from a default."""
    arms = _seed_arms()
    try:
        c = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)
    except arms.ArmConfigError as exc:
        v.void("CAMPAIGN_MANIFEST_UNREADABLE", str(exc))
        return
    v.report["campaign"] = {"campaign_id": c["campaign_id"],
                            "manifest_version": c["manifest_version"], "sha256": c["_sha256"]}
    want_schema = f"{c['schema']}/{c['schema_version']}"
    got_schema = m.get("campaign_manifest_schema")
    if got_schema is None:
        v.void("CAMPAIGN_MANIFEST_SCHEMA", f"the run records no campaign_manifest_schema: it "
                                           f"predates the campaign manifest; this validator "
                                           f"checks {want_schema} runs only")
    elif got_schema != want_schema:
        v.void("CAMPAIGN_MANIFEST_SCHEMA", f"campaign_manifest_schema={got_schema!r}; this "
                                           f"validator checks {want_schema} runs only")
    for key, want, code in (
            ("campaign_manifest_version", str(c["manifest_version"]), "CAMPAIGN_MANIFEST_VERSION"),
            ("campaign_id", c["campaign_id"], "CAMPAIGN_MANIFEST_ID"),
            ("campaign_manifest_path", arms.CAMPAIGN_MANIFEST_REL, "CAMPAIGN_MANIFEST_PATH"),
            ("campaign_manifest_sha256", c["_sha256"], "CAMPAIGN_MANIFEST_DIGEST")):
        got = m.get(key)
        if got is None:
            v.void("CAMPAIGN_FIELD_MISSING", f"{key} is not recorded")
        elif got != want:
            v.void(code, f"{key}={got!r}; the campaign manifest of this checkout has {want!r}")
    defense = m.get("defense")
    if defense is None:
        v.void("CAMPAIGN_FIELD_MISSING", "defense is not recorded (D-A3: on or off)")
    try:
        scopes = arms.campaign_scopes(arm=m.get("arm"), calcheck=False,
                                      defense=defense or arms.DEFENSE_ON, campaign=c)
    except arms.ArmConfigError as exc:
        v.void("DEFENSE_VALUE", f"defense={defense!r} on arm {m.get('arm')!r}: {exc}")
        scopes = arms.campaign_scopes(arm=m.get("arm"), calcheck=False)
    owned = {e["run_manifest_key"] for e in c["pinned"].values() if e["scope"] in scopes}
    for name, entry in c["pinned"].items():
        key, want = entry["run_manifest_key"], str(entry["value"])
        if entry["scope"] not in scopes:
            if key in m and key not in owned:
                v.void("CAMPAIGN_FIELD_MISMATCH", f"pinned.{name} ({key}) applies to "
                                                  f"{entry['scope']} runs only, recorded on "
                                                  f"arm {m.get('arm')!r}")
            continue
        if key not in m:
            v.void("CAMPAIGN_FIELD_MISSING", f"pinned.{name}: {key} is not recorded")
        elif m[key] != want:
            v.void("CAMPAIGN_FIELD_MISMATCH", f"pinned.{name} ({key}): expected {want!r}, "
                                              f"got {m[key]!r}")
    arm = m.get("arm")
    if arm is None:
        v.void("CAMPAIGN_FIELD_MISSING", "arm is not recorded")
    elif arm not in c["arms"]:
        v.void("CAMPAIGN_ARM", f"arm={arm!r} is not an arm of the campaign "
                               f"({sorted(c['arms'])})")
    elif arm != "vdf":
        spec = c["arms"][arm]
        fields = [("calibration_id", "pow_calibration_id"), ("record_path", "pow_calibration_file"),
                  ("record_sha256", "pow_calibration_sha256"), ("frozen_md", "pow_frozen_md")]
        if arm == "equix":
            fields += [("hashx_mode", "hashx_mode"), ("libequix_sha256", "libequix_sha256")]
        for key, mkey in fields:
            if m.get(mkey) != spec[key]:
                v.void("CAMPAIGN_RECORD", f"arms.{arm}.{key}: expected {spec[key]!r}, got "
                                          f"{mkey}={m.get(mkey)!r}")
    k, processes = _count(m, "attacker_k"), None
    if k is None:
        v.void("CAMPAIGN_WORKERS", f"attacker_k={m.get('attacker_k')!r} is not a count")
    else:
        try:
            processes, solver = arms.campaign_worker_layout(c, arm or "", k)
            # every attacker host's cpus of the cpu_map (OD-1, C2)
            attacker_cores = arms.campaign_all_attacker_cpus(c, k)
        except arms.ArmConfigError as exc:
            v.void("CAMPAIGN_WORKERS", f"attacker_k={k}: {exc}")
            processes = None
        else:
            # the render's clients (C2): each legit host, then <attacker host>-w<n>
            hosts = arms.campaign_hosts(c)
            clients = ",".join([h["name"] for h in hosts["legit"]]
                               + [f"{h['name']}-w{w}" for h in hosts["attacker"]
                                  for w in range(1, processes + 1)])
            for key, want in (("attacker_workers", str(processes)),
                              ("attacker_solver_workers", str(solver)),
                              ("expected_clients", clients),
                              ("attacker_cores", attacker_cores)):
                if m.get(key) != want:
                    v.void("CAMPAIGN_WORKERS", f"{key}={m.get(key)!r}; attacker_k={k} on the "
                                               f"{arm} arm needs {want!r}")
    run_idx = _count(m, "run_idx")
    if not run_idx:
        v.void("CAMPAIGN_SEEDS", f"run_idx={m.get('run_idx')!r} is not a positive count")
    elif processes is not None:
        policy = c["seed_policy"]
        legit_seed, attacker_seeds = arms.campaign_seeds(c, run_idx, processes)
        for key, want in (("legit_seed", str(legit_seed)),
                          ("attacker_seeds", ",".join(map(str, attacker_seeds))),
                          ("legit_seed_base", str(policy["seed_base"] * run_idx)),
                          ("attacker_seed_base",
                           str(policy["seed_base"] * run_idx + policy["attacker_offset"]))):
            if m.get(key) != want:
                v.void("CAMPAIGN_SEEDS", f"{key}={m.get(key)!r}; run_idx={run_idx} needs "
                                         f"{want!r} (seed_policy)")
        # C2/C4: every client process's own seed (the host strides of the seed policy)
        host_seeds = arms.campaign_host_seeds(c, run_idx, processes)
        for proc in [n for n in m.get("expected_clients", "").split(",") if n]:
            seeds = host_seeds.get(host_of_process(proc))
            if isinstance(seeds, list):
                w = int(proc.rsplit("-w", 1)[1])
                seeds = seeds[w - 1] if w <= len(seeds) else None
            if seeds is not None and m.get(f"client.{proc}.seed") != str(seeds):
                v.void("CAMPAIGN_SEEDS", f"client.{proc}.seed={m.get(f'client.{proc}.seed')!r}; "
                                         f"run_idx={run_idx} needs {seeds} (seed_policy)")
    if arm in c["arms"]:
        _effective_work(v, c, arm, records, m.get("t_level"))


_CPUSET_RE = re.compile(r"^\d+(-\d+)?(,\d+(-\d+)?)*$")
AFFINITY_SCHEMA = "split-client-affinity/1"
PER_WORKER_LISTS = {"hashcash": "hashes_attempted_per_worker", "equix": "nonces_tried_per_worker"}


def parse_cpuset(text):
    """A kernel cpu list ("2-5", "0,2-3") as a set of ints, or None when malformed."""
    if not isinstance(text, str) or not _CPUSET_RE.match(text.strip()):
        return None
    cpus = set()
    for part in text.strip().split(","):
        lo, _, hi = part.partition("-")
        lo, hi = int(lo), int(hi or lo)
        if hi < lo:
            return None
        cpus.update(range(lo, hi + 1))
    return cpus


def _cpu_list(value):
    """A JSON list of distinct CPU numbers (ints, not bools) as a set, or None."""
    if not isinstance(value, list) or not value or \
            any(type(c) is not int or c < 0 for c in value) or len(set(value)) != len(value):
        return None
    return set(value)


def _err_records(v, name, tag):
    """(objects, malformed count) of the ``<tag> {json}`` lines of clients/<name>.err."""
    objects, malformed = [], 0
    try:
        with open(v.path("clients", f"{name}.err"), errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return objects, malformed
    for line in lines:
        head, _sep, body = line.partition(" ")
        if head != tag:
            continue
        try:
            obj = json.loads(body)
        except ValueError:
            malformed += 1
            continue
        if isinstance(obj, dict):
            objects.append(obj)
        else:
            malformed += 1
    return objects, malformed


def _expected_cpus(c, k):
    """{owner: cpus} the campaign manifest's cpu_map assigns (OD-1, C4): the server host,
    every legit host and, for a k the map gives cpus, every attacker host, by host name;
    "infra" (routers and the IX), "monitor" and, when the map pins it, "driver"
    (check_campaign reports a k without cpus)."""
    arms = _seed_arms()
    hosts = arms.campaign_hosts(c)
    try:
        cpu_map = arms.campaign_cpu_map(c, k)
    except arms.ArmConfigError:
        cpu_map = arms.campaign_cpu_map(c)
    expected = {hosts["server"]["name"]: set(cpu_map["server"])}
    expected.update({role: set(cpu_map[role]) for role in ("infra", "monitor", "driver")
                     if role in cpu_map})
    for role in ("legit", "attacker"):
        expected.update({h["name"]: set(cpu_map[h["name"]]) for h in hosts[role]
                         if h["name"] in cpu_map})
    return expected


def _check_nodes(v, m, expected, nodes=NODES):
    """Observed node cpusets (nodes/<node>.json, read inside each node) and the manifest's
    copy must equal the assignment, for every host. Returns {node: observed set}."""
    observed = {}
    for node in nodes:
        want = expected.get(node)
        try:
            with open(v.path("nodes", f"{node}.json")) as fh:
                facts = json.load(fh)
        except (OSError, ValueError) as exc:
            v.void("AFFINITY_UNOBSERVED", f"{node}: node facts unreadable ({exc})")
            continue
        if not isinstance(facts, dict):
            v.void("AFFINITY_UNOBSERVED", f"{node}: node facts are not a JSON object")
            continue
        cgroup = parse_cpuset(facts.get("cgroup_cpuset_cpus_effective"))
        sched = _cpu_list(facts.get("sched_getaffinity"))
        recorded = parse_cpuset(m.get(f"node.{node}.cgroup_cpuset_cpus_effective"))
        for label, value in (("cgroup cpuset.cpus.effective", cgroup),
                             ("sched_getaffinity", sched), ("run_manifest cpuset", recorded)):
            if value is None:
                v.void("AFFINITY_UNOBSERVED", f"{node}: {label} not observed")
        if cgroup is None:
            continue
        observed[node] = cgroup
        if want is not None and cgroup != want:
            v.void("AFFINITY_MISMATCH", f"{node}: cgroup cpuset {sorted(cgroup)} != assigned "
                                        f"{sorted(want)}")
        if sched is not None and sched != cgroup:
            v.void("AFFINITY_MISMATCH", f"{node}: sched_getaffinity {sorted(sched)} != cgroup "
                                        f"cpuset {sorted(cgroup)}")
        if recorded is not None and recorded != cgroup:
            v.void("AFFINITY_MISMATCH", f"{node}: run_manifest cpuset {sorted(recorded)} != "
                                        f"node facts {sorted(cgroup)}")
    return observed


PINNING_METHODS = ("cpuset", "affinity")
AFFINITY_SNAPSHOTS = ("affinity-start.json", "affinity-end.json")
AFFINITY_SNAPSHOT_SCHEMA = "seed-affinity-snapshot/1"


def _check_nodes_affinity(v, m, expected, nodes=NODES):
    """pinning_method affinity: a node has no cgroup cpuset of its own (its cgroup facts are
    the host's view, recorded but not compared), so its observed cpus are the node's own
    sched_getaffinity (nodes/<node>.json), which must equal the assignment. Returns
    {node: observed set}."""
    observed = {}
    for node in nodes:
        want = expected.get(node)
        try:
            with open(v.path("nodes", f"{node}.json")) as fh:
                facts = json.load(fh)
        except (OSError, ValueError) as exc:
            v.void("AFFINITY_UNOBSERVED", f"{node}: node facts unreadable ({exc})")
            continue
        if not isinstance(facts, dict):
            v.void("AFFINITY_UNOBSERVED", f"{node}: node facts are not a JSON object")
            continue
        sched = _cpu_list(facts.get("sched_getaffinity"))
        if sched is None:
            v.void("AFFINITY_UNOBSERVED", f"{node}: sched_getaffinity not observed")
            continue
        observed[node] = sched
        if want is not None and sched != want:
            v.void("AFFINITY_MISMATCH", f"{node}: sched_getaffinity {sorted(sched)} != assigned "
                                        f"{sorted(want)}")
    return observed


def _check_containers_affinity(v, m, expected):
    """pinning_method affinity: every container (node) of the run in both snapshots of the
    affinity sampler (AFFINITY_SNAPSHOTS, taken when every node is up and before the server
    stops): at least one thread, and every thread's Cpus_allowed_list inside the
    container's assignment (a host's cpu_map cpus, a router's or the IX's infra). Returns
    {owner: the union of the observed cpus}."""
    names = sorted(k[len("container."):-len(".id")] for k in m
                   if k.startswith("container.") and k.endswith(".id"))
    observed, threads = {}, {}
    for snapshot in AFFINITY_SNAPSHOTS:
        try:
            with open(v.path(snapshot)) as fh:
                doc = json.load(fh)
        except (OSError, ValueError) as exc:
            v.void("AFFINITY_UNOBSERVED", f"{snapshot} unreadable ({exc})")
            continue
        nodes = doc.get("nodes") if isinstance(doc, dict) else None
        if not isinstance(nodes, dict) or doc.get("schema") != AFFINITY_SNAPSHOT_SCHEMA:
            v.void("AFFINITY_UNOBSERVED", f"{snapshot} is not a {AFFINITY_SNAPSHOT_SCHEMA} "
                                          f"document")
            continue
        for name in names:
            owner = container_owner(name)
            if owner is None or (owner != "infra" and owner not in expected):
                v.void("AFFINITY_MISMATCH", f"{name}: neither a host of the campaign manifest "
                                            f"nor a router or route server")
                continue
            entry = nodes.get(name)
            seen = entry.get("threads") if isinstance(entry, dict) else None
            if not isinstance(seen, list) or not seen:
                v.void("AFFINITY_UNOBSERVED", f"{name}: no thread in {snapshot}"
                       + (f" ({entry.get('error')})" if isinstance(entry, dict)
                          and entry.get("error") else ""))
                continue
            want = expected.get(owner) or set()
            for t in seen:
                cpus = parse_cpuset(t.get("cpus_allowed_list")) if isinstance(t, dict) else None
                if cpus is None:
                    v.void("AFFINITY_UNOBSERVED", f"{name}: a thread in {snapshot} has no "
                                                  f"Cpus_allowed_list")
                    continue
                observed.setdefault(owner, set()).update(cpus)
                if not cpus <= want:
                    v.void("AFFINITY_MISMATCH", f"{name}: thread {t.get('tid')} "
                                                f"({t.get('name')}) allowed on {sorted(cpus)} "
                                                f"in {snapshot}, outside the assigned "
                                                f"{sorted(want)} ({owner})")
            threads[f"{snapshot}:{name}"] = len(seen)
    v.report["affinity_snapshots"] = {"threads": threads}
    return observed


def _check_server_and_monitor(v, expected, observed, server_name="vdf-server"):
    try:
        with open(v.path("ctrl", "server.affinity")) as fh:
            lines = [line for line in fh.read().splitlines() if line.strip()]
    except OSError:
        lines = []
    server = None
    if len(lines) == 1 and lines[0].startswith("Cpus_allowed_list:"):
        server = parse_cpuset(lines[0].split(":", 1)[1].strip())
    if server is None:
        v.void("AFFINITY_UNOBSERVED", f"server process: ctrl/server.affinity holds no single "
                                      f"Cpus_allowed_list line ({len(lines)} lines)")
    elif server != expected[server_name]:
        v.void("AFFINITY_MISMATCH", f"server process: Cpus_allowed_list {sorted(server)} != "
                                    f"assigned {sorted(expected[server_name])}")
    try:
        with open(v.path("docker-stats.csv.meta.json")) as fh:
            monitor = _cpu_list(json.load(fh).get("affinity"))
    except (OSError, ValueError, AttributeError):
        monitor = None
    if monitor is None:
        v.void("AFFINITY_UNOBSERVED", "monitor: docker-stats.csv.meta.json records no affinity")
    else:
        observed["monitor"] = monitor
        if monitor != expected["monitor"]:
            v.void("AFFINITY_MISMATCH", f"monitor: affinity {sorted(monitor)} != assigned "
                                        f"{sorted(expected['monitor'])}")


def _check_containers(v, m, expected):
    """C3/C4: every container's cgroup cpuset.cpus.effective as the monitor read it
    (docker-stats.csv.meta.json containers): a host's against its cpu_map cpus, a router's
    or the IX's against infra. Returns {owner: observed cpus}."""
    names = sorted(k[len("container."):-len(".id")] for k in m
                   if k.startswith("container.") and k.endswith(".id"))
    try:
        with open(v.path("docker-stats.csv.meta.json")) as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        meta = None
    containers = meta.get("containers") if isinstance(meta, dict) else None
    observed = {}
    if not isinstance(containers, dict):
        v.void("AFFINITY_UNOBSERVED", "containers: docker-stats.csv.meta.json records no "
                                      "container cpusets")
        return observed
    for name in names:
        owner = container_owner(name)
        if owner is None or (owner != "infra" and owner not in expected):
            v.void("AFFINITY_MISMATCH", f"{name}: neither a host of the campaign manifest nor a "
                                        f"router or route server")
            continue
        entry = containers.get(name)
        cpus = parse_cpuset(entry.get("cpuset_effective")) if isinstance(entry, dict) else None
        if cpus is None:
            v.void("AFFINITY_UNOBSERVED", f"{name}: the monitor recorded no "
                                          f"cpuset.cpus.effective")
            continue
        observed.setdefault(owner, set()).update(cpus)
        if cpus != expected.get(owner):
            v.void("AFFINITY_MISMATCH", f"{name}: container cpuset {sorted(cpus)} != assigned "
                                        f"{sorted(expected.get(owner) or [])} ({owner})")
    return observed


def _check_driver(v, m, expected, observed):
    """C3/C4: the driver's affinity (driver_affinity, from /proc/$$/status) must be the
    cpu_map's driver cpus when the map pins it; an unpinned driver is only recorded."""
    if "driver" not in expected:
        return
    driver = parse_cpuset(m.get("driver_affinity"))
    if driver is None:
        v.void("AFFINITY_UNOBSERVED", f"driver: driver_affinity={m.get('driver_affinity')!r}")
        return
    observed["driver"] = driver
    if driver != expected["driver"]:
        v.void("AFFINITY_MISMATCH", f"driver: affinity {sorted(driver)} != assigned "
                                    f"{sorted(expected['driver'])}")


def _check_cpu_map(v, m, c, k):
    """C4 (CPU_MAP_MISMATCH): the resolved map the run recorded (cpu_map.<role>,
    cpu_map_sha256, C2/C3) is the campaign manifest's for k."""
    arms = _seed_arms()
    try:
        want = {key: str(value) for key, value in arms.campaign_cpu_map_items(c, k)}
    except arms.ArmConfigError:
        return                          # a k without cpus: reported by check_campaign
    for key, value in sorted(want.items()):
        if m.get(key) != value:
            v.void("CPU_MAP_MISMATCH", f"{key}={m.get(key)!r}; the campaign manifest's cpu_map "
                                       f"gives {value!r} for k={k}")
    for key in sorted(k2 for k2 in m if k2.startswith("cpu_map.") and k2 not in want):
        v.void("CPU_MAP_MISMATCH", f"{key} is not a role of the campaign manifest's cpu_map")


def _check_overlap(v, observed, allowed=frozenset()):
    """No two owners share a cpu (hosts, infra, the monitor and a pinned driver), except the
    pairs the campaign manifest's cpu_map.allowed_overlaps allows (C3/C4; the D-2 layout
    puts legit-1, the routers and the IX, and the monitor on core 1)."""
    owners = sorted(observed)
    for i, a in enumerate(owners):
        for b in owners[i + 1:]:
            shared = observed[a] & observed[b]
            if shared and frozenset((a, b)) not in allowed:
                v.void("AFFINITY_OVERLAP", f"{a} and {b} share CPUs {sorted(shared)}")


def _check_client(v, c, name, rows, arm, solver, want_cpus):
    """One client process: LIFECYCLE_START, the start and end AFFINITY_OBSERVED records and
    the worker counts on its rows."""
    lifecycle = c["worker_policy"]["solver_lifecycle"]
    starts, bad_starts = _err_records(v, name, "LIFECYCLE_START")
    pids = None
    if len(starts) != 1 or bad_starts:
        v.void("WORKER_RECORDS", f"{name}: {len(starts)} LIFECYCLE_START line(s), {bad_starts} "
                                 f"malformed (exactly one required)")
    else:
        summary = starts[0]
        if type(summary.get("workers")) is not int or summary["workers"] != solver:
            v.void("WORKER_COUNT", f"{name}: LIFECYCLE_START workers={summary.get('workers')!r}, "
                                   f"expected {solver}")
        raw = summary.get("worker_pids")
        if not isinstance(raw, list) or any(type(p) is not int for p in raw):
            v.void("WORKER_RECORDS", f"{name}: LIFECYCLE_START has no worker_pids list")
        elif len(set(raw)) != len(raw):
            v.void("WORKER_RECORDS", f"{name}: duplicate worker pid in LIFECYCLE_START {raw}")
        else:
            pids = set(raw)
            if len(raw) != solver:
                v.void("WORKER_COUNT", f"{name}: {len(raw)} worker pids in LIFECYCLE_START, "
                                       f"expected {solver}")
        if summary.get("solver_lifecycle") != lifecycle:
            v.void("WORKER_LIFECYCLE", f"{name}: solver_lifecycle="
                                       f"{summary.get('solver_lifecycle')!r}, pinned {lifecycle!r}")
    records, malformed = _err_records(v, name, "AFFINITY_OBSERVED")
    by_point = {"start": [], "end": []}
    for rec in records:
        if rec.get("schema") == AFFINITY_SCHEMA and rec.get("point") in by_point:
            by_point[rec["point"]].append(rec)
        else:
            malformed += 1
    if malformed:
        v.void("AFFINITY_UNOBSERVED", f"{name}: {malformed} malformed AFFINITY_OBSERVED line(s)")
    client_pid, start_seen = None, None
    for point, recs in by_point.items():
        if not recs:
            v.void("AFFINITY_UNOBSERVED", f"{name}: no {point} AFFINITY_OBSERVED record")
            continue
        if len(recs) > 1:
            v.void("WORKER_RECORDS", f"{name}: {len(recs)} {point} AFFINITY_OBSERVED records")
            continue
        rec = recs[0]
        client = rec.get("client") if isinstance(rec.get("client"), dict) else {}
        cpus = _cpu_list(client.get("cpus"))
        if type(client.get("pid")) is not int:
            v.void("AFFINITY_UNOBSERVED", f"{name}: client process pid not observed ({point})")
        elif client_pid is None:
            client_pid = client["pid"]
        elif client["pid"] != client_pid:
            v.void("WORKER_RECORDS", f"{name}: client pid {client['pid']} at the end is not "
                                     f"the start's {client_pid}")
        if cpus is None:
            v.void("AFFINITY_UNOBSERVED", f"{name}: client process cpus not observed ({point})")
        elif cpus != want_cpus:
            v.void("AFFINITY_MISMATCH", f"{name}: client pid {client.get('pid')} cpus "
                                        f"{sorted(cpus)} != assigned {sorted(want_cpus)} ({point})")
        workers = rec.get("workers") if isinstance(rec.get("workers"), list) else []
        seen, live = [], 0
        for w in workers:
            w = w if isinstance(w, dict) else {}
            pid = w.get("pid")
            if type(pid) is not int:
                v.void("WORKER_RECORDS", f"{name}: worker record without a pid ({point})")
                continue
            if pid in seen or pid == client.get("pid"):
                v.void("WORKER_RECORDS", f"{name}: worker {pid} duplicated or equal to the "
                                         f"client pid ({point})")
                continue
            seen.append(pid)
            if point == "end" and w.get("gone") is True and w.get("cpus") is None:
                continue                    # a replaced worker that has exited
            live += 1
            wcpus = _cpu_list(w.get("cpus"))
            if wcpus is None:
                v.void("AFFINITY_UNOBSERVED", f"{name}: worker {pid} cpus not observed ({point})")
            elif wcpus != want_cpus:
                v.void("AFFINITY_MISMATCH", f"{name}: worker {pid} cpus {sorted(wcpus)} != "
                                            f"assigned {sorted(want_cpus)} ({point})")
        if point == "start":
            start_seen = set(seen)
        elif arm != "vdf" and start_seen is not None:
            # a persistent PoW pool never replaces workers: the end set is the start set
            live_pids = {w.get("pid") for w in workers if isinstance(w, dict)
                         and not (w.get("gone") is True and w.get("cpus") is None)}
            if live_pids != start_seen:
                v.void("WORKER_RECORDS", f"{name}: live workers {sorted(live_pids, key=str)} at "
                                         f"the end are not the start's {sorted(start_seen)}")
        if point == "start" and pids is not None:
            for pid in sorted(set(seen) - pids):
                v.void("WORKER_RECORDS", f"{name}: extra worker {pid} observed, not in "
                                         f"LIFECYCLE_START")
            for pid in sorted(pids - set(seen)):
                v.void("WORKER_RECORDS", f"{name}: missing worker {pid}: in LIFECYCLE_START, "
                                         f"not observed")
        if point == "end" and live != solver:
            v.void("WORKER_COUNT", f"{name}: {live} live worker(s) observed at the end, "
                                   f"expected {solver}")
    metric_key = PER_WORKER_LISTS.get(arm)
    for i, r in enumerate(rows, 1):
        where = f"{name} request {r.get('request_id', i)}"
        if client_pid is not None and r.get("process_id") != client_pid:
            v.void("WORKER_RECORDS", f"{where}: process_id={r.get('process_id')!r} is not the "
                                     f"observed client pid {client_pid}")
        if not (type(r.get("pow_solver_workers")) is int and r["pow_solver_workers"] == solver):
            v.void("WORKER_COUNT", f"{where}: pow_solver_workers={r.get('pow_solver_workers')!r}, "
                                   f"expected {solver}")
        solved = r.get("outcome") == "completed_redeemed"
        for key in ("workers_requested", "workers_effective"):
            value = r.get(key)
            if (solved or value is not None) and not (type(value) is int and value == solver):
                v.void("WORKER_COUNT", f"{where}: {key}={value!r}, expected {solver}")
        metrics = r.get("backend_metrics") if isinstance(r.get("backend_metrics"), dict) else {}
        if metric_key and (solved or metric_key in metrics):
            values = metrics.get(metric_key)
            if not isinstance(values, list) or len(values) != solver:
                v.void("WORKER_COUNT", f"{where}: backend_metrics.{metric_key} has "
                                       f"{len(values) if isinstance(values, list) else None} "
                                       f"entries, expected {solver}")


def check_workers_affinity(v, m, records, hosts=None):
    """F-18: requested vs observed worker counts and CPUs, for the server, the monitor, every
    node and every client process and solver worker. Anything not observed is VOID.
    C4: every host's node, every container (the monitor's cgroup cpusets, routers and IX
    included), a pinned driver and the recorded cpu_map (CPU_MAP_MISMATCH); no two owners
    share a cpu outside cpu_map.allowed_overlaps."""
    arms = _seed_arms()
    try:
        c = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)
    except arms.ArmConfigError:
        return                          # reported by check_campaign
    arm, k = m.get("arm"), _count(m, "attacker_k")
    expected = _expected_cpus(c, k)
    server_name = arms.campaign_hosts(c)["server"]["name"]
    # pinning_method (absent: cpuset, the Docker backend): affinity has no cgroup cpusets
    method = m.get("pinning_method", "cpuset")
    if method not in PINNING_METHODS:
        v.void("PINNING_METHOD", f"pinning_method={method!r} is not one of {PINNING_METHODS}")
    check_nodes, check_containers = ((_check_nodes_affinity, _check_containers_affinity)
                                     if method == "affinity" else
                                     (_check_nodes, _check_containers))
    observed = check_nodes(v, m, expected, _host_names(hosts) if hosts else
                           [server_name] + [h["name"] for role in ("legit", "attacker")
                                            for h in arms.campaign_hosts(c)[role]])
    _check_server_and_monitor(v, expected, observed, server_name)
    for owner, cpus in check_containers(v, m, expected).items():
        observed.setdefault(owner, set()).update(cpus)
    _check_driver(v, m, expected, observed)
    if k is not None:
        _check_cpu_map(v, m, c, k)
    _check_overlap(v, observed, _cpu_topology().comparison_overlaps(c))
    try:
        _processes, solver = arms.campaign_worker_layout(c, arm or "", k)
    except arms.ArmConfigError:
        solver = None                   # reported by check_campaign (CAMPAIGN_WORKERS)
    expected_clients = [n for n in m.get("expected_clients", "").split(",") if n]
    try:
        on_disk = sorted(f[:-len(".jsonl")] for f in os.listdir(v.path("clients"))
                         if f.endswith(".jsonl"))
    except OSError:
        on_disk = []
    for name in on_disk:
        if name not in expected_clients:
            v.void("CLIENT_UNEXPECTED", f"clients/{name}.jsonl is not an expected client")
    for name, (role, rows) in records.items():
        want_solver = c["workers"]["legit_solver_workers"] if role == "legit" else solver
        # C4: the process's host (the host map; the render's naming without one)
        node = (hosts or {}).get("procs", {}).get(name) or host_of_process(name)
        if want_solver is None or expected.get(node) is None:
            continue
        _check_client(v, c, name, rows, arm, want_solver, expected[node])
    v.report["workers_affinity"] = {"observed_cpus": {n: sorted(s) for n, s in observed.items()},
                                    "server_workers": "n/a: one thread per connection"}


TOPOLOGY_KEYS = ("topology_schema", "topology_sha256", "topology_policy",
                 "topology_allow_smt_siblings", "topology_require_single_numa_node",
                 "topology_root", "topology_smt_shared", "topology_hypervisor")


def _cpu_topology():
    import cpu_topology
    return cpu_topology


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def check_topology(v, m):
    """F-21: the run's CPU topology snapshot (topology.json, written by the driver's
    preflight) is re-checked here: its sha256 is recomputed, its policy fields must be the
    campaign manifest's, the core map is re-checked on it, and the CPUs observed in the
    nodes (F-18) must be online and inside its cpuset. An opt-in to SMT siblings is
    surfaced in the report."""
    arms, topo = _seed_arms(), _cpu_topology()
    try:
        c = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)
    except arms.ArmConfigError:
        return                          # reported by check_campaign
    policy = c["cpu_topology_policy"]
    for key in TOPOLOGY_KEYS:
        if key not in m:
            v.void("TOPOLOGY_FIELD_MISSING", f"{key} is not recorded")
    if m.get("topology_root", "/") != "/":
        v.void("TOPOLOGY_ROOT", f"topology_root={m['topology_root']!r}: the topology must be "
                                f"read from the host's / (a fake root is for tests only)")
    for key, want in (("topology_policy", policy["policy"]),
                      ("topology_allow_smt_siblings", str(policy["allow_smt_siblings"])),
                      ("topology_require_single_numa_node",
                       str(policy["require_single_numa_node"]))):
        if key in m and m[key] != want:
            v.void("TOPOLOGY_POLICY_MISMATCH", f"{key}={m[key]!r}; cpu_topology_policy has "
                                               f"{want!r}")
    if "topology_schema" in m and m["topology_schema"] != topo.SCHEMA:
        v.void("TOPOLOGY_SCHEMA", f"topology_schema={m['topology_schema']!r} is not "
                                  f"{topo.SCHEMA!r}")
    try:
        with open(v.path("topology.json")) as fh:
            snap = json.loads(fh.read(), object_pairs_hook=_no_duplicates)
    except OSError as exc:
        v.void("TOPOLOGY_MISSING", f"topology.json: {exc.strerror or exc}")
        return
    except ValueError as exc:
        v.void("TOPOLOGY_MALFORMED", f"topology.json is not valid JSON: {exc}")
        return
    problems = topo.validate_snapshot(snap)
    for p in problems:
        v.void(p["code"], f"topology.json: {p['detail']}")
    if problems:
        return
    digest = topo.snapshot_sha256(snap)
    if "topology_sha256" in m and m["topology_sha256"] != digest:
        v.void("TOPOLOGY_DIGEST", f"topology_sha256={m['topology_sha256']!r} is not the sha256 "
                                  f"of topology.json ({digest})")
    if "topology_hypervisor" in m and m["topology_hypervisor"] != str(snap["hypervisor"]):
        v.void("TOPOLOGY_FIELD_MISMATCH", f"topology_hypervisor={m['topology_hypervisor']!r}; "
                                          f"topology.json has {snap['hypervisor']!r}")
    k = _count(m, "attacker_k")
    try:
        roles = topo.comparison_roles(c, None)      # every role but the attacker hosts (C3)
    except topo.TopologyError as exc:
        v.void(exc.code, exc.detail)
        return
    try:
        with_attackers = topo.comparison_roles(c, k) if k is not None else None
    except topo.TopologyError:
        with_attackers = None                       # a k the map gives no cpus
    if with_attackers is None:
        v.void("TOPOLOGY_LAYOUT_UNCHECKED", f"attacker_k={m.get('attacker_k')!r}: the "
                                            f"attacker cpus cannot be checked on the snapshot")
    else:
        roles = with_attackers
    allowed = topo.comparison_overlaps(c)
    try:
        for p in topo.check_layout(snap, roles, policy, allowed):
            v.void(p["code"], p["detail"])
    except topo.TopologyError as exc:
        v.void(exc.code, exc.detail)
    shared = topo.smt_shared(snap, roles, allowed)
    shared_text = "; ".join(p["detail"] for p in shared) or "none"
    if "topology_smt_shared" in m and m["topology_smt_shared"] != shared_text:
        v.void("TOPOLOGY_SMT_SHARED_MISMATCH", f"topology_smt_shared={m['topology_smt_shared']!r}; "
                                               f"the snapshot gives {shared_text!r}")
    usable = set(snap["online"]) & set(snap["cpuset_effective"])
    observed = (v.report.get("workers_affinity") or {}).get("observed_cpus") or {}
    for name, cpus in sorted(observed.items()):
        outside = sorted(set(cpus) - usable)
        if outside:
            v.void("AFFINITY_OUTSIDE_TOPOLOGY", f"{name}: observed cpus {outside} are not "
                                                f"online or not in the snapshot's cpuset")
    v.report["topology"] = {"sha256": digest, "policy": policy["policy"],
                            "allow_smt_siblings": policy["allow_smt_siblings"],
                            "require_single_numa_node": policy["require_single_numa_node"],
                            "smt_shared": [p["detail"] for p in shared],
                            "hypervisor": snap["hypervisor"]}


def check_profile(v, m, profile):
    """D-A1, D-A2, D-A5: the run against the campaign profile it is validated as (``profile``,
    default campaign). The run must have been rendered under that profile, its run_idx must
    be one of the profile's repetitions and its k one the profile allows; a virtualized host
    (hypervisor True or unknown) needs the recorded opt-in, which makes the run ineligible.
    Campaign data is a VALID run of an eligible profile on a host that is not virtualized."""
    arms = _seed_arms()
    try:
        c = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)
    except arms.ArmConfigError:
        return                          # reported by check_campaign
    if profile not in c["profiles"]:
        v.void("PROFILE_UNKNOWN", f"--profile {profile!r} is not a profile of the campaign "
                                  f"manifest ({sorted(c['profiles'])})")
        return
    spec = c["profiles"][profile]
    got = m.get("campaign_profile")
    if got is None:
        v.void("CAMPAIGN_FIELD_MISSING", "campaign_profile is not recorded")
    elif got != profile:
        v.void("PROFILE_MISMATCH", f"campaign_profile={got!r}; validated as profile {profile!r} "
                                   f"(a smoke run is never campaign data, and a campaign run "
                                   f"is not a smoke run)")
    k = _count(m, "attacker_k")
    if k is not None and k not in spec["attacker_k_allowed"]:
        v.void("PROFILE_WORKERS", f"attacker_k={k}: profiles.{profile}.attacker_k_allowed is "
                                  f"{spec['attacker_k_allowed']}")
    run_idx = _count(m, "run_idx")
    if run_idx and not 1 <= run_idx <= spec["repetitions_per_cell"]:
        v.void("REPETITION_RANGE", f"run_idx={run_idx}: profiles.{profile}.repetitions_per_cell "
                                   f"is {spec['repetitions_per_cell']} (run_idx 1 .. "
                                   f"{spec['repetitions_per_cell']})")
    policy, opt_in = m.get("virtualized_host_policy"), m.get("virtualized_host_opt_in")
    for key, value in (("virtualized_host_policy", policy),
                       ("virtualized_host_opt_in", opt_in)):
        if value is None:
            v.void("CAMPAIGN_FIELD_MISSING", f"{key} is not recorded")
    if policy is not None and policy != spec["virtualized_host_policy"]:
        v.void("VIRTUALIZED_HOST_POLICY", f"virtualized_host_policy={policy!r}; "
                                          f"profiles.{profile} has "
                                          f"{spec['virtualized_host_policy']!r}")
    if opt_in is not None and opt_in not in ("True", "False"):
        v.void("VIRTUALIZED_HOST_POLICY", f"virtualized_host_opt_in={opt_in!r} is not True or "
                                          f"False")
    topo = v.report.get("topology") or {}
    if "hypervisor" in topo:
        hypervisor = topo["hypervisor"]
    else:
        hypervisor = {"True": True, "False": False}.get(m.get("topology_hypervisor"))
    virtualized = hypervisor is not False
    if virtualized and opt_in != "True":
        v.void("VIRTUALIZED_HOST", f"the host's CPU reports hypervisor={hypervisor} and "
                                   f"virtualized_host_policy is refuse; only a run started "
                                   f"with ALLOW_VIRTUALIZED_HOST=1 (recorded) may run there, "
                                   f"and it is never campaign data")
    if not virtualized and opt_in == "True":
        v.void("VIRTUALIZED_HOST_POLICY", "virtualized_host_opt_in=True is recorded on a host "
                                          "that reports no hypervisor")
    eligible = spec["campaign_eligible"] is True and got == profile and not virtualized \
        and opt_in == "False"
    v.report["campaign_profile"] = profile
    v.report["campaign_eligible"] = eligible
    v.report["virtualized_host"] = {"hypervisor": hypervisor, "opt_in": opt_in == "True",
                                    "policy": policy}
    if spec["campaign_eligible"] and not eligible:
        v.void("CAMPAIGN_INELIGIBLE", f"validated as campaign data (profile {profile!r}) but "
                                      f"the run is not eligible (campaign_profile={got!r}, "
                                      f"hypervisor={hypervisor}, opt-in={opt_in})")


def check_unbound_pilot(v, m, profile):
    """Owner, 2026-10-30: the Apptainer driver's ALLOW_UNBOUND_PILOT=1 lets a smoke or pilot
    run start without a passing calibration check. Every run of that driver
    (execution_backend recorded) records allow_unbound_pilot as 0 or 1, else VOID
    (UNBOUND_PILOT_FIELD); binding_preflight=unbound-pilot needs it at 1; and a run that
    records 1 is never campaign data: validated as a campaign-eligible (or unknown) profile it
    is VOID (UNBOUND_PILOT_CAMPAIGN), whatever its binding. A run of the Docker driver records
    neither key and is not checked here."""
    value = m.get("allow_unbound_pilot")
    if value is None and m.get("execution_backend") is None:
        return
    v.report["allow_unbound_pilot"] = value
    if value not in ("0", "1"):
        v.void("UNBOUND_PILOT_FIELD", f"allow_unbound_pilot={value!r} is not recorded as 0 or 1 "
                                      f"(execution_backend={m.get('execution_backend')!r})")
        return
    if m.get("binding_preflight") == "unbound-pilot" and value != "1":
        v.void("UNBOUND_PILOT_FIELD", "binding_preflight=unbound-pilot with "
                                      f"allow_unbound_pilot={value}")
    if value != "1":
        return
    arms = _seed_arms()
    try:
        spec = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)["profiles"].get(profile)
    except arms.ArmConfigError:
        spec = None
    if spec is None or spec["campaign_eligible"]:
        v.void("UNBOUND_PILOT_CAMPAIGN", f"allow_unbound_pilot=1: a run started without a "
                                         f"passing calibration check is never campaign data "
                                         f"(validated as profile {profile!r})")


def check_calibration_binding(v, m):
    """O-11 / O-12: the run must name the in-container calibration check it relies on
    (calcheck_run_dir, from CALCHECK_RUN), and that check must have passed on the run's CPU
    topology, under the run's campaign manifest and virtualized-host opt-in, for the records
    the campaign pins; every pinned record must carry that topology
    (calibration_binding.py). A record without it predates topology recording."""
    arms = _seed_arms()
    try:
        c = arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)
    except arms.ArmConfigError:
        return                          # reported by check_campaign
    rel = m.get("calcheck_run_dir")
    if rel is None:
        v.void("CALIBRATION_FIELD_MISSING", "calcheck_run_dir is not recorded: the run names no "
                                            "calibration check (run_comparison.sh CALCHECK_RUN)")
        return
    import calibration_binding as binding
    notes = []
    problems = binding.binding_problems(CALIBRATION_ROOT, c, m, notes=notes)
    for p in problems:
        v.void(p["code"], p["detail"])
    v.report["calibration"] = {"calcheck_run_dir": rel, "bound": not problems}
    exceptions = [note["detail"] for note in notes if note["code"] == "CAL1_EXCEPTION"]
    if exceptions:  # owner decision B3 (2026-11-11): the scoped CAL-1 exception, when used
        v.report["calibration"]["cal1_exceptions"] = exceptions
    # owner decision A40 (2026-11-12): a run bound to a failed check under the scoped waiver
    # of the Equi-X calibration criterion says so in its records: validation.json names the
    # waiver, and run_manifest.txt must record the same one (calcheck_waiver, written by the
    # driver from the same binding; a run without the key recorded none)
    waivers = [note for note in notes if note["code"] == binding.WAIVER_NOTE]
    used, recorded = binding.waiver_used(notes), m.get("calcheck_waiver", binding.WAIVER_NONE)
    if waivers:
        v.report["calibration"]["calcheck_waiver"] = {
            "code": binding.WAIVER_NOTE, "decision": waivers[0]["decision"],
            "recorded": m.get("calcheck_waiver"), "detail": waivers[0]["detail"]}
    if recorded != used:
        v.void("CALCHECK_WAIVER_FIELD", f"run_manifest.txt records calcheck_waiver="
                                        f"{m.get('calcheck_waiver')!r}; the binding to {rel} "
                                        f"gives {used!r}")


# V-3 (apptainer plan §10; owner mandate of 2026-10-30, §8 items 7-8 and §12): the host
# identity and frequency policy an Apptainer run shares with its calibration check
HOST_IDENTITY_KEYS = ("host_boot_id", "host_kernel", "host_microcode", "host_governor",
                      "host_boost")
# owner decision 2 (2026-11-03): the recorded value of a host without a cpufreq sysfs
# interface (apptainer_backend.NOT_EXPOSED), valid only with host_cpufreq_interface=absent
CPUFREQ_NOT_EXPOSED = "not exposed by host"
CPUFREQ_KEYS = ("host_governor", "host_boost")


def cpufreq_unrecorded(mine, theirs, key):
    """Owner decision 2: why ``key`` (a CPUFREQ_KEYS value) is not a recorded value for V-3,
    or None. "not exposed by host" is recorded only when both sides record it and both record
    host_cpufreq_interface=absent (the run-time evidence of a host without cpufreq sysfs)."""
    a, b = mine.get(key), theirs.get(key)
    if CPUFREQ_NOT_EXPOSED not in (a, b):
        return None
    for side, doc in (("run", mine), ("calibration check", theirs)):
        if doc.get(key) != CPUFREQ_NOT_EXPOSED:
            return f"the {side} records {doc.get(key)!r}, the other {CPUFREQ_NOT_EXPOSED!r}"
        if doc.get("host_cpufreq_interface") != "absent":
            return (f"the {side} records {CPUFREQ_NOT_EXPOSED!r} without "
                    f"host_cpufreq_interface=absent (it has "
                    f"{doc.get('host_cpufreq_interface')!r})")
    return None


def check_host_identity(v, m):
    """V-3: a run of the Apptainer driver (execution_backend recorded) ran on the host, boot,
    kernel, microcode, cpufreq governor and boost of the calibration check it names: each
    HOST_IDENTITY_KEYS value of its run_manifest.txt equals the check's. A value either side
    does not record (absent, or the driver's None) is VOID (HOST_IDENTITY_UNRECORDED), a
    difference is VOID (HOST_IDENTITY_CHANGED). Owner decision 2: a governor or boost of
    "not exposed by host" is a recorded value only as cpufreq_unrecorded allows (else
    HOST_IDENTITY_UNRECORDED), and host_cpufreq_interface, recorded by either side, must be
    equal (HOST_IDENTITY_CHANGED). A Docker run records none of them and is not
    checked; a missing or misplaced calibration check is check_calibration_binding's."""
    if m.get("execution_backend") is None:
        return
    rel = m.get("calcheck_run_dir")
    if not isinstance(rel, str) or not rel or os.path.isabs(rel) or ".." in rel.split("/"):
        return
    try:
        theirs = read_manifest(os.path.join(CALIBRATION_ROOT, rel, "run_manifest.txt"))
    except OSError:
        return
    keys = {}
    v.report["host_identity"] = {"calcheck_run_dir": rel, "keys": keys}
    for key in HOST_IDENTITY_KEYS:
        mine, ref = m.get(key), theirs.get(key)
        keys[key] = {"run": mine, "calcheck": ref}
        why = cpufreq_unrecorded(m, theirs, key) if key in CPUFREQ_KEYS else None
        if mine in (None, "None", "") or ref in (None, "None", ""):
            v.void("HOST_IDENTITY_UNRECORDED", f"{key}: run {mine!r}, calibration check {ref!r} "
                                               f"({rel})")
        elif why is not None:
            v.void("HOST_IDENTITY_UNRECORDED", f"{key}: {why} ({rel})")
        elif mine != ref:
            v.void("HOST_IDENTITY_CHANGED", f"{key}: run {mine!r}, calibration check {ref!r} "
                                            f"({rel})")
    iface = (m.get("host_cpufreq_interface"), theirs.get("host_cpufreq_interface"))
    if iface != (None, None):
        keys["host_cpufreq_interface"] = {"run": iface[0], "calcheck": iface[1]}
        if iface[0] != iface[1]:
            v.void("HOST_IDENTITY_CHANGED", f"host_cpufreq_interface: run {iface[0]!r}, "
                                            f"calibration check {iface[1]!r} ({rel})")


def check_clock_regime(v, m, c):
    """V-3 extended (campaign fixes stage 8, F-26; manifest_version 13 and later): the run's clock
    regime (its pinned value is checked with every pin) is the calibration check's
    (CLOCK_REGIME_CHANGED; unrecorded on either side: CLOCK_REGIME_UNRECORDED), and the per-core
    MHz sampler ran: cpu-mhz.csv has at least two readable samples of every measured and
    infrastructure cpu of the run's map (the driver's RECORD_CPUS: cpu_map.* but the monitor and
    the driver; MHZ_UNSAMPLED)."""
    want = c["pinned"]["clock_regime"]["value"]
    report = {"pinned": want, "run": m.get("clock_regime")}
    v.report["clock_regime"] = report
    rel = m.get("calcheck_run_dir")
    if isinstance(rel, str) and rel and not os.path.isabs(rel) and ".." not in rel.split("/"):
        try:
            theirs = read_manifest(os.path.join(CALIBRATION_ROOT, rel, "run_manifest.txt"))
        except OSError:
            theirs = None                # check_calibration_binding reports it
        if theirs is not None:
            report["calcheck"] = theirs.get("clock_regime")
            if m.get("clock_regime") in (None, "") or theirs.get("clock_regime") in (None, ""):
                v.void("CLOCK_REGIME_UNRECORDED",
                       f"clock_regime: run {m.get('clock_regime')!r}, calibration check "
                       f"{theirs.get('clock_regime')!r} ({rel})")
            elif theirs.get("clock_regime") != m.get("clock_regime"):
                v.void("CLOCK_REGIME_CHANGED",
                       f"clock_regime: run {m.get('clock_regime')!r}, calibration check "
                       f"{theirs.get('clock_regime')!r} ({rel})")
    cpus = set()
    for key, value in m.items():
        if key.startswith("cpu_map.") and key not in ("cpu_map.monitor", "cpu_map.driver") \
                and key != "cpu_map_sha256":
            parsed = parse_cpuset(value)
            if parsed is not None:
                cpus |= parsed
    counts = collections.Counter()
    try:
        with open(v.path("cpu-mhz.csv"), newline="") as fh:
            for row in csv.DictReader(fh):
                try:
                    float(row.get("mhz") or "")
                    counts[int(row["cpu"])] += 1
                except (TypeError, ValueError, KeyError):
                    continue
    except OSError:
        pass
    short = sorted(cpu for cpu in cpus if counts[cpu] < 2)
    report["mhz_samples"] = {str(cpu): counts[cpu] for cpu in sorted(cpus)}
    if not cpus or short:
        v.void("MHZ_UNSAMPLED", f"cpu-mhz.csv has fewer than two readable samples of cpus "
                                f"{short or 'of the map (none recorded)'}: the per-core MHz "
                                f"sampler did not cover the run")


def check_results_location(v, m, arm):
    """12: the run lies where its results class says, and its run_dir says where it is."""
    cls = m.get("results_class")
    if cls is None:
        v.report["results_location"] = "not recorded"
        return
    layout = _seed_arms().results_layout(RESULTS_CHECKOUT)
    rel = os.path.relpath(os.path.realpath(v.run_dir), os.path.realpath(RESULTS_CHECKOUT))
    v.report["results_location"] = {"results_class": cls, "run_dir": rel}
    if cls not in layout.CLASSES:
        v.void("RESULTS_LOCATION", f"results_class={cls!r} is not one of "
                                   f"{', '.join(layout.CLASSES)}")
        return
    if arm == "vdf":
        if layout.classify(rel) != cls:
            v.void("RESULTS_LOCATION", f"a run of class {cls} lies under "
                                       f"{layout.class_root(cls)}/; this one is {rel}")
    else:
        pow_root = f"{layout.RESULTS_ROOT}/{layout.POW_PREFIX}{arm}/"
        if not f"{rel}/".startswith(pow_root):
            v.void("RESULTS_LOCATION", f"a {arm} run lies under {pow_root}; this one is {rel}")
    if m.get("run_dir") != rel:
        v.void("RESULTS_LOCATION", f"run_dir={m.get('run_dir')!r} is not this run's "
                                   f"location {rel}")


# --- D4 lockout attribution (W4 mechanic; C2 wires it into the schema-7 host blocks) ----------
#
# A request loses its token when the server rejects its Phase B as stale, or when the client
# (--abandon-at-token-expiry) abandons the solve at the token's expiry. Both servers accept a
# token while int(now) // E <= ts_bucket + (A - 1), so it dies at wall time (ts_bucket + A) x E.

TOKEN_ACCEPTED_EPOCHS = 3      # src/vdf_selector/constants.py, mirrored by src/pow/selector.py
LOCKOUT_EVAL_BOUND, LOCKOUT_PROOF_BOUND = "eval_bound", "proof_bound"
LOCKOUT_SOLVE_BOUND, LOCKOUT_UNATTRIBUTED = "solve_bound", "unattributed"


def token_expiry_wall(ts_bucket, epoch_s, accepted_epochs=TOKEN_ACCEPTED_EPOCHS):
    """The wall time at which a token of epoch ``ts_bucket`` stops being accepted."""
    return (ts_bucket + accepted_epochs) * epoch_s


def lockout_attribution(row, *, epoch_s, stale, c_client=None,
                        accepted_epochs=TOKEN_ACCEPTED_EPOCHS):
    """Why a request lost its token, or None when it did not (D4; PLAN W4). ``stale``: the
    server's verdict for the row's handle is stale_epoch. A VDF request is eval_bound when
    issue + eval > expiry, else proof_bound. eval is the row's measured eval_duration_s or, for
    a solve killed at the expiry (no durations: the worker reports only when done), T x
    c_client ("model"; "unattributed" without c_client). A PoW request has one solve phase:
    solve_bound."""
    abandoned = row.get("outcome") == "abandoned_deadline" \
        and row.get("deadline_kind") == "token_expiry"
    ts_bucket = row.get("token_ts_bucket")
    if not (stale or abandoned) or ts_bucket is None:
        return None
    expiry = token_expiry_wall(ts_bucket, epoch_s, accepted_epochs)
    life = expiry - row["issue_ts_wall"]
    if row.get("arm") != "vdf":
        return {"kind": LOCKOUT_SOLVE_BOUND, "source": None, "eval_s": None,
                "remaining_life_s": life}
    eval_s, source = row.get("eval_duration_s"), "measured"
    if eval_s is None:
        if c_client is None:
            return {"kind": LOCKOUT_UNATTRIBUTED, "source": None, "eval_s": None,
                    "remaining_life_s": life}
        eval_s, source = row["T"] * float(c_client), "model"
    kind = LOCKOUT_EVAL_BOUND if row["issue_ts_wall"] + eval_s > expiry else LOCKOUT_PROOF_BOUND
    return {"kind": kind, "source": source, "eval_s": eval_s, "remaining_life_s": life}


def lockout_block(rows, stale_digests, *, epoch_s, c_client=None,
                  accepted_epochs=TOKEN_ACCEPTED_EPOCHS):
    """One host's D4 lockout block: its challenged requests (attempts), those redeemed, those
    that lost their token by attribution kind and source, and each request's remaining token
    life at issue (D4: every request's own life is reported)."""
    attempts = [r for r in rows if r.get("handle_digest")]
    by_kind, by_source, lives, lost = collections.Counter(), collections.Counter(), [], 0
    for r in attempts:
        if r.get("token_ts_bucket") is not None:
            lives.append(token_expiry_wall(r["token_ts_bucket"], epoch_s, accepted_epochs)
                         - r["issue_ts_wall"])
        got = lockout_attribution(r, epoch_s=epoch_s, stale=r["handle_digest"] in stale_digests,
                                  c_client=c_client, accepted_epochs=accepted_epochs)
        if got is not None:
            lost += 1
            by_kind[got["kind"]] += 1
            if got["source"] is not None:
                by_source[got["source"]] += 1
    life = ({"n": len(lives), "min": min(lives), "median": statistics.median(lives),
             "max": max(lives)} if lives else {"n": 0, "min": None, "median": None, "max": None})
    return {"attempts": len(attempts),
            "redeemed": sum(1 for r in attempts if r.get("outcome") == "completed_redeemed"),
            "lost_token": lost, "by_kind": dict(by_kind), "by_source": dict(by_source),
            "remaining_life_s": life}


# --- C2: a time-bounded run (schema 7; the B1-B5 mechanics wired) ------------------------------

STALE_EPOCH_REASON = "stale_epoch"      # both servers' verdict reason for an expired token
# the VDF server's startup record of its verifier (src/dos/detection_server.py, A25-05)
_VERIFIER_RE = re.compile(r"^\[\*\] VDF verifier: (\S+)(?: \(gmpy2 (\S+), GMP (\S+)\))?$")


def _campaign_manifest():
    """The campaign manifest of this checkout, or None when it does not load (check_campaign
    reports why)."""
    arms = _seed_arms()
    try:
        return arms.load_campaign_manifest_file(CAMPAIGN_MANIFEST_PATH)
    except arms.ArmConfigError:
        return None


def _host_rows(records, hosts):
    """({legit host: rows}, {attacker host: {process: rows}}) of the client records."""
    legit, attackers = {}, {}
    for proc, (role, rows) in records.items():
        host = (hosts or {}).get("procs", {}).get(proc) or host_of_process(proc)
        if role == "legit":
            legit.setdefault(host, []).extend(rows)
        else:
            attackers.setdefault(host, {})[proc] = rows
    return legit, attackers


def t_level_cpufreq_mismatch(record, m):
    """Owner decision 2: why the run's cpufreq record does not match the T-level record's
    host_cpufreq, or None. A run whose governor or boost is "not exposed by host" needs a
    record that stores the same (governor, boost, interface=absent); a record that stores
    host_cpufreq binds every run to its values."""
    stored = record.get("host_cpufreq")
    run = {"governor": m.get("host_governor"), "boost": m.get("host_boost"),
           "interface": m.get("host_cpufreq_interface")}
    exposed = CPUFREQ_NOT_EXPOSED not in (run["governor"], run["boost"])
    if stored is None:
        if exposed:
            return None
        return (f"the run's cpufreq is {CPUFREQ_NOT_EXPOSED!r} and the T-level record stores "
                f"no host_cpufreq to match it (owner decision 2)")
    for key in ("governor", "boost", "interface"):
        if stored.get(key) != run[key]:
            return (f"host_cpufreq.{key}: the T-level record has {stored.get(key)!r}, the run "
                    f"{run[key]!r} (owner decision 2)")
    return None


def check_time_bounded(v, m, c, records, hosts, arm):
    """C2 (item 15 of the module docstring): a time-bounded run against its schema-7 campaign
    manifest ``c``: the level, its record and gate, k, the schedule, the per-role solve
    timeouts and the abandon (manifest and rows), the core budget, the server's base T and
    verifier, the Hashcash batch size, the W5 and W3b mechanics under the manifest's policies
    and every host's D4 lockout block (the stale verdicts, c_client of the run's record)."""
    arms = _seed_arms()
    level, levels = m.get("t_level"), c["t_levels"]
    if level not in levels:
        v.void("T_LEVEL", f"t_level={level!r} is not a level of the campaign manifest "
                          f"({', '.join(levels)})")
        return
    defense_off = m.get("defense") == arms.DEFENSE_OFF
    off = c["defense_off"]
    spec = arms.run_level_spec(c, level, m.get("defense"))
    # the level and its T (pending items 1, 2 and 10)
    for key, want in (("t_level_t", str(levels[level])),
                      ("t_levels", ",".join(str(levels[n]) for n in arms.T_LEVELS))):
        if m.get(key) != want:
            v.void("T_LEVEL", f"{key}={m.get(key)!r}; the campaign manifest gives {want!r} for "
                              f"{level}")
    if defense_off and level != off["level"]:
        v.void("T_LEVEL", f"a defense-off run is the baseline at defense_off.level "
                          f"{off['level']}; this one is at {level}")
    try:
        words = shlex.split(m.get("server_args") or "")
    except ValueError:
        words = []                      # REPLAY_SERVER_ARGS (check_server_args) reports it
    if _flag_value(words, "--base-t") != str(levels[level]):
        v.void("SERVER_ARGS_BASE_T", f"--base-t is {_flag_value(words, '--base-t')!r} among the "
                                     f"server arguments; the T of {level} is {levels[level]}")
    # F-01, F-12 (campaign fixes, stage 2): the server's token epoch and idle timeout are the
    # level's, among its arguments and in run_manifest.txt
    for key, flag, mkey in (("epoch_duration_s", "--epoch-duration", "epoch_duration"),
                            ("idle_timeout_s", "--idle-timeout", "idle_timeout_sec")):
        want = str(spec[key])
        if _flag_value(words, flag) != want or m.get(mkey) != want:
            v.void("T_LEVEL_TIMING", f"{flag} is {_flag_value(words, flag)!r} among the server "
                                     f"arguments and {mkey}={m.get(mkey)!r}; levels.{level}."
                                     f"{key} is {want}")
    # stage 2: a defended run with fewer than the minimum challenged legit requests is flagged
    # (never VOID): its FPR-B rests on few challenges
    if not defense_off:
        policy = c.get("timing_policy") or {}
        minimum = policy.get("min_challenged_legit", arms.MIN_CHALLENGED_LEGIT)
        challenged = sum(1 for proc, (role, rows) in records.items() if role == "legit"
                         for r in rows if r.get("handle_digest"))
        v.report["challenged_legit_requests"] = challenged
        if challenged < minimum:
            v.report.setdefault("flags", []).append({
                "code": "LEGIT_CHALLENGED_FEW",
                "detail": f"{challenged} challenged legit request(s) in this run, fewer than "
                          f"{minimum} (stage 2: attack_duration_s is sized for at least "
                          f"{minimum})"})
    # the T-level record (pending items 1, 3, 11 and 14), read with the run's calibration set
    record = gate = None
    try:
        found = arms.campaign_t_levels(c, CALIBRATION_ROOT, check_host=False)
    except arms.ArmConfigError as exc:
        v.void("T_LEVEL_RECORD", str(exc))
    else:
        record, gate = found["record"], found["gate"]
        for key, want in (("t_level_record_id", record["record_id"]),
                          ("t_level_record_sha256", record["_sha256"]),
                          ("c_ref_s_per_squaring", record["c_ref_s_per_squaring"]),
                          ("c_client_s_per_squaring", record["c_client_s_per_squaring"])):
            if m.get(key) != want:
                v.void("T_LEVEL_RECORD", f"{key}={m.get(key)!r}; the T-level record "
                                         f"{c['t_level_record']['path']} has {want!r}")
        if record["host_fingerprint"] != m.get("host_fingerprint"):
            v.void("T_LEVEL_RECORD_HOST", f"the T-level record was measured on host_fingerprint "
                                          f"{record['host_fingerprint']}, the run on "
                                          f"{m.get('host_fingerprint')!r} (F-02: the levels "
                                          f"are the run's host's)")
        # APP-2: owner decision 2 is the Apptainer backend's (a Docker run records no cpufreq
        # interface; its check is unchanged), as check_host_identity
        why = (t_level_cpufreq_mismatch(record, m)
               if m.get("execution_backend") is not None else None)
        if why is not None:
            v.void("T_LEVEL_RECORD_HOST", why)
        if m.get("equal_time_gate") != ("pass" if gate["passed"] else "fail"):
            v.void("T_LEVEL_GATE", f"equal_time_gate={m.get('equal_time_gate')!r}; the record's "
                                   f"L2 gate {'passes' if gate['passed'] else 'fails'}")
        refusal = arms.level_refusal(level, gate)
        if refusal is not None:
            v.void("T_LEVEL_GATE", refusal)
        # owner decision B2 (a) (2026-11-11): the L2 equal-time result is reported information
        # (value, tolerance, pass/fail), at every level; a failed one is flagged, never VOID
        v.report["equal_time_gate"] = arms.equal_time_information(gate)
        if not gate["passed"]:
            v.report.setdefault("flags", []).append({
                "code": "EQUAL_TIME_L2_OUTSIDE_TOLERANCE",
                "detail": f"the T-level record's L2 equal-time result is outside its tolerance "
                          f"{gate['tolerance']}: {'; '.join(gate['problems'])} (reported "
                          f"information, owner decision B2 (a): no level is refused)"})
    # k: the level's set (override 2); a PoW baseline is one process (D3 (a))
    k = _count(m, "attacker_k")
    if defense_off:
        if arm != "vdf" and k != off["pow_attacker_k"]:
            v.void("T_LEVEL_K", f"attacker_k={m.get('attacker_k')!r}: a PoW defense-off baseline "
                                f"runs k = {off['pow_attacker_k']} (defense_off.pow_attacker_k)")
    elif k not in spec["attacker_k_allowed"]:
        v.void("T_LEVEL_K", f"attacker_k={m.get('attacker_k')!r} is not in "
                            f"levels.{level}.attacker_k_allowed {spec['attacker_k_allowed']} "
                            f"(override 2: k = 8 only at L1-L3)")
    # the schedule (pending items 17, 18 and 22) and the core budget (A2 condition 4)
    schedule = arms.time_bounded_schedule(c, spec)
    wants = {"warmup_s": spec["warmup_s"], "attack_duration_s": spec["attack_duration_s"],
             **{key: schedule[key] for key in ("legit_start_s", "attack_start_s",
                                               "legit_tail_s", "legit_duration_s",
                                               "attacker_duration_s")}}
    for key, want in wants.items():
        if not _pinned_value_equal(want, m.get(key)):
            v.void("T_LEVEL_TIMELINE", f"{key}={m.get(key)!r}; the campaign manifest gives "
                                       f"{want} for this {level} run")
    budget = arms.campaign_core_budget(c)
    if m.get("core_budget") != str(budget):
        v.void("CORE_BUDGET", f"core_budget={m.get('core_budget')!r}; the campaign manifest's "
                              f"cpu_map uses {budget} cpus (A2 condition 4)")
    # the per-role solve timeouts (pending items 5 and 27) and the abandon (item 6): the
    # manifest's values, recorded and on every row
    timeouts, abandon = spec["solve_timeout_s"], spec["attacker_abandon_at_token_expiry"]
    for key, want, code in (
            ("legit_solve_timeout", timeouts["legit"], "T_LEVEL_SOLVE_TIMEOUT"),
            ("attacker_solve_timeout", timeouts["attacker"], "T_LEVEL_SOLVE_TIMEOUT"),
            ("attacker_abandon_at_token_expiry", abandon, "T_LEVEL_ABANDON"),
            ("token_epoch_s", m.get("epoch_duration") if abandon else "none", "T_LEVEL_ABANDON")):
        if not _pinned_value_equal(want, m.get(key)):
            v.void(code, f"{key}={m.get(key)!r}; the campaign manifest gives {want!r} for this "
                         f"{level} run")
    bad = {"T_LEVEL_SOLVE_TIMEOUT": [], "T_LEVEL_ABANDON": []}
    for proc, (role, rows) in sorted(records.items()):
        for i, r in enumerate(rows, 1):
            where = f"{proc} request {r.get('request_id', i)}"
            if not _pinned_value_equal(timeouts.get(role), r.get("solve_timeout_s")):
                bad["T_LEVEL_SOLVE_TIMEOUT"].append(
                    f"{where}: solve_timeout_s={r.get('solve_timeout_s')!r}")
            if r.get("abandon_at_token_expiry") is not (abandon and role == "attacker"):
                bad["T_LEVEL_ABANDON"].append(
                    f"{where}: abandon_at_token_expiry={r.get('abandon_at_token_expiry')!r}")
    for code, items in bad.items():
        if items:
            v.void(code, f"{len(items)} row(s) off their role's value at {level}: "
                         + "; ".join(items[:5]))
    # the VDF server verified with the pinned gmpy2 (D2, pending item 26): its own record
    if arm == "vdf":
        want_v = c["pinned"]["server_verifier"]["value"]
        want_g = str(c["pinned"]["gmpy2_pin"]["value"])
        try:
            with open(v.path("server.log"), errors="replace") as fh:
                lines = [x for x in map(_VERIFIER_RE.match, fh.read().splitlines()) if x]
        except OSError:
            lines = []                  # SERVER_LOG_MISSING (check_termination)
        got = lines[0].groups() if len(lines) == 1 else None
        v.report["server_verifier"] = None if got is None else {
            "verifier": got[0], "gmpy2": got[1], "gmp": got[2]}
        if got is None or got[0] != want_v or (want_v == "gmpy2" and got[1] != want_g):
            v.void("SERVER_VERIFIER", f"server.log records the verifier {got!r} in {len(lines)} "
                                      f"line(s); the campaign manifest pins {want_v} (gmpy2 "
                                      f"{want_g})")
    # the Hashcash batch size (A25-28 (b)): every solve's, and the record's (D1: the client
    # solves at the batch size its r_hash was measured with)
    if arm == "hashcash":
        want_b = c["pinned"]["hashcash_batch_size"]["value"]
        off_size = []
        for proc, (_role, rows) in sorted(records.items()):
            for i, r in enumerate(rows, 1):
                metrics = r.get("backend_metrics") if isinstance(r.get("backend_metrics"), dict) \
                    else {}
                if (r.get("outcome") == "completed_redeemed" or "batch_size" in metrics) \
                        and metrics.get("batch_size") != want_b:
                    off_size.append(f"{proc} request {r.get('request_id', i)}: "
                                    f"backend_metrics.batch_size={metrics.get('batch_size')!r}")
        if off_size:
            v.void("HASHCASH_BATCH_SIZE", f"{len(off_size)} solve(s) not at the pinned batch "
                                          f"size {want_b}: " + "; ".join(off_size[:5]))
        try:
            with open(os.path.join(CALIBRATION_ROOT, m.get("pow_calibration_file") or "")) as fh:
                doc = json.load(fh)
        except (OSError, ValueError):
            doc = None                  # RECORD_NOT_FROZEN (check_records) reports it
        if doc is not None:
            measured = ((doc.get("measurement") or {}).get("d1") or {}).get("batch_size") \
                if isinstance(doc, dict) else None
            if measured != want_b:
                v.void("HASHCASH_BATCH_SIZE", f"the calibration record measured r_hash at batch "
                                              f"size {measured!r}; the campaign manifest pins "
                                              f"{want_b}")
    # W5 and W3b (pending items 19 and 23-25): the steady throughput (the RF and the
    # aggregator read it), the legit coverage, the drift, the monitor stall and the saturation
    legit_hosts, attacker_hosts = _host_rows(records, hosts)
    attackers = {proc: rows for procs in attacker_hosts.values() for proc, rows in procs.items()}
    warmup, duration = spec["warmup_s"], spec["attack_duration_s"]
    steady = attacker_throughput_steady(attackers, warmup_s=warmup, duration_s=duration)
    v.report["attacker_throughput_steady"] = steady
    check_legit_coverage(v, legit_hosts, [r for rows in attackers.values() for r in rows],
                         minimum=c["coverage_policy"]["minimum"])
    check_stationarity(v, attacker_hosts, warmup_s=warmup, duration_s=duration,
                       policy={"block_s": spec["drift_block_s"], **c["drift_policy"]})
    window = steady_overlap(steady)
    if window is None:
        # no common steady window (ATTACK_DRIFT and SERVER_LOAD_UNMEASURED say why)
        v.report["monitor_stall"] = {"window": None, "max_gap_s": None,
                                     "limit_s": c["monitor_stall_policy"]["max_gap_s"]}
    else:
        check_monitor_stall(v, m, window, max_gap_s=c["monitor_stall_policy"]["max_gap_s"],
                            hosts=hosts)
    # the owner (the final review, 2026-10-27): a defense-off baseline measures the undefended
    # server, which PLAN expects saturated, so it is never VOID for its load; as A25-29 for its
    # Phase A lag, it keeps the measure and the flag
    check_server_saturation(v, m, window, policy=c["saturation_policy"], hosts=hosts,
                            void=not defense_off,
                            rows=[r for _role, rows in records.values() for r in rows])
    # D4 (pending items 7 and 14): every host's lockout block, with the stale verdicts of its
    # IP and c_client of the run's record; a row without a finite issue time is VOID already
    # (CLIENT_TIMING_INCONSISTENT) and left out
    stale = collections.defaultdict(set)
    for row in _read_verdict_rows(v):
        if row.get("reason") == STALE_EPOCH_REASON:
            stale[row.get("ip")].add(row.get("handle_digest"))
    try:
        epoch_s = float(m.get("epoch_duration"))
    except (TypeError, ValueError):
        epoch_s = None                  # CAMPAIGN_FIELD_* (check_campaign) reports it
    c_client = record["c_client_s_per_squaring"] if record else m.get("c_client_s_per_squaring")
    rows_of = {host: rows for host, rows in legit_hosts.items()}
    rows_of.update({host: [r for rows in procs.values() for r in rows]
                    for host, procs in attacker_hosts.items()})
    for rec in v.report.get("hosts") or []:
        rows = [r for r in rows_of.get(rec["host"], []) if _finite(r.get("issue_ts_wall"))]
        rec["lockout"] = None if epoch_s is None else lockout_block(
            rows, stale[rec.get("ip")], epoch_s=epoch_s, c_client=c_client)
    v.report["t_level"] = {"level": level, "t": levels[level], "defense_off": defense_off,
                           "record_id": record and record["record_id"],
                           "record_sha256": record and record["_sha256"],
                           "gate_passed": None if gate is None else gate["passed"]}


def check_provenance(v, m, arm, hosts=None, campaign=None):
    """``campaign``: the campaign manifest of this checkout (or None); under a schema-7 one the
    run's base T is its level's (C2), else 5000 (D-10)."""
    if m.get("comparison") != "1":
        v.void("NOT_COMPARISON", "the manifest is not a comparison-mode manifest")
    if m.get("params_sha256") != PINNED_PARAMS_SHA256:
        v.void("PARAMS_SHA256", f"{m.get('params_sha256')} is not the pinned hash")
    if not _HEX40.match(m.get("git_head") or ""):
        v.void("GIT_HEAD", f"git_head={m.get('git_head')!r}")
    if m.get("git_dirty") != "False":
        v.void("GIT_DIRTY", f"git_dirty={m.get('git_dirty')!r}")
    # CAL-5 (owner, 2026-10-19): the driver's record after teardown is the render's: the run
    # ended on the commit and tree it started with
    changed = _seed_arms().git_state_problems(m)
    if changed:
        v.void("GIT_STATE_CHANGED", "; ".join(changed))
    if _seed_arms().time_bounded_campaign(campaign):
        # C2: an unknown level is T_LEVEL (check_time_bounded), not a base T problem
        want = campaign["t_levels"].get(m.get("t_level"))
        if want is not None and m.get("base_t") != str(want):
            v.void("BASE_T", f"base_t={m.get('base_t')!r}: the T of the run's level "
                             f"{m.get('t_level')} is {want}")
    elif m.get("base_t") != str(BASE_T):
        v.void("BASE_T", f"base_t={m.get('base_t')!r} (D-10: {BASE_T} only)")
    if not any(k.startswith("container.") and k.endswith(".image") for k in m):
        v.void("IMAGE_IDS", "the manifest records no container image ids")
    for node in _host_names(hosts):
        got = m.get(f"node.{node}.pycryptodome")
        if got != PYCRYPTODOME:
            v.void("NODE_PYCRYPTODOME", f"{node}: {got!r} (pinned {PYCRYPTODOME})")


# plan §9 (the internal design notes): the Apptainer backend's isolation
# modes; a run that records none is systemd-scope (every run before the slurm-step mode)
ISOLATION_MODES = ("systemd-scope", "slurm-step")
SLURM_STEP_METADATA = ("isolation.systemd_run_used", "isolation.slurm_job_id",
                       "isolation.slurm_alloc", "isolation.exclusive",
                       "isolation.allocation_affinity", "isolation.job_cgroup",
                       "isolation.cpu_layout", "isolation.sibling_policy", "isolation.membind",
                       "isolation.cpu_limit", "isolation.memory_limit", "isolation.measurement",
                       "isolation.pids_source", "isolation.cleanup", "isolation_signature")


def check_isolation(v, m):
    """Plan §9: a recorded isolation_mode is a known one (ISOLATION_MODE); a slurm-step run
    carries the isolation metadata (ISOLATION_METADATA_MISSING), including the Slurm step of
    every container it names. The campaign manifest's pin (v12) is checked by check_campaign."""
    mode = m.get("isolation_mode", "systemd-scope")
    if "isolation_mode" in m:                      # the default report is unchanged
        v.report["isolation"] = {"mode": mode, "signature": m.get("isolation_signature")}
    if mode not in ISOLATION_MODES:
        v.void("ISOLATION_MODE", f"isolation_mode={mode!r} is not one of {ISOLATION_MODES}")
        return
    if mode != "slurm-step":
        return
    missing = [k for k in SLURM_STEP_METADATA if not m.get(k)]
    containers = sorted(k[len("container."):-len(".id")] for k in m
                        if k.startswith("container.") and k.endswith(".id"))
    missing += [f"isolation.node.{c}.slurm_step" for c in containers
                if not m.get(f"isolation.node.{c}.slurm_step")]
    if missing:
        v.void("ISOLATION_METADATA_MISSING", f"a slurm-step run without {', '.join(missing)}")
    # R1-5: the node steps' cgroup levels as read after up (isolation.node.<c>.cgroup_limits)
    import apptainer_backend as ab
    limits = []
    for c in containers:
        raw = m.get(f"isolation.node.{c}.cgroup_limits")
        try:
            levels = json.loads(raw) if raw and raw != "unread" else None
        except ValueError:
            levels = None
        limits += [f"{c}: {p}" for p in ab.cgroup_limit_problems(levels)]
    if not containers:
        limits.append("no container is named")
    if limits:
        v.void("ISOLATION_LIMIT", "; ".join(limits[:10]))


def validate(run_dir, scenario, profile="campaign"):
    v = Validation(run_dir, scenario)
    try:
        m = read_manifest(v.path("run_manifest.txt"))
        dups = duplicate_keys(v.path("run_manifest.txt"))
    except OSError as exc:
        v.void("MANIFEST_MISSING", str(exc))
        return result(v)
    for key in dups:
        v.void("MANIFEST_DUPLICATE_KEY", f"{key} occurs more than once in run_manifest.txt")
    # a missing arm is VOID in check_campaign; "vdf" here only selects the TERMINATION format
    arm = m.get("arm", "vdf")
    arm_kind = "vdf" if arm == "vdf" else "pow"
    v.report["arm"], v.report["attacker_k"] = arm, m.get("attacker_k")
    # C2: a schema-7 campaign manifest's runs are time-bounded (check_time_bounded)
    campaign = _campaign_manifest()
    time_bounded = _seed_arms().time_bounded_campaign(campaign)
    hosts = check_host_map(v, m)
    check_provenance(v, m, arm, hosts, campaign)
    term = check_termination(v, m, arm_kind)
    check_server_stream_integrity(v)
    records = load_clients(v, m, hosts, time_bounded=time_bounded)
    check_rows(v, m, records, arm_kind)
    check_scenario(v, m, records, term, arm_kind)
    deliveries = match_delivery_failures(v, records, hosts)
    metrics = check_reconciliation(v, m, records, deliveries)
    if m.get("defense") == "off":
        check_defense_off(v, m, records, metrics)
    check_records(v, m, records, arm, hosts)
    check_campaign(v, m, records)
    check_isolation(v, m)
    check_workers_affinity(v, m, records, hosts)
    check_topology(v, m)
    check_monitor(v, m, metrics, hosts)
    check_interference(v, m)
    check_foreign_load(v, m, campaign)
    check_campaign_abort(v, m)
    check_campaign_order(v, m, campaign, profile)
    check_server_args(v, m)
    check_evidence(v, m, records, hosts)
    check_hosts(v, m, records, hosts, arm, deliveries)
    check_pow_partition(v, records, arm)
    check_verdict_rows(v, m, arm)
    check_profile(v, m, profile)
    check_unbound_pilot(v, m, profile)
    check_calibration_binding(v, m)
    check_host_identity(v, m)
    check_results_location(v, m, arm)
    if time_bounded:
        check_time_bounded(v, m, campaign, records, hosts, arm)
    if _seed_arms().v13_campaign(campaign):
        check_v13_environment(v, m, campaign)
        check_clock_regime(v, m, campaign)
    return result(v)


def check_v13_environment(v, m, c):
    """F-06 (campaign fixes, stage 1; owner 2026-11-07, problem 3): a run under manifest v13
    or later. The manifest has no pending value (MANIFEST_PENDING); the run's fabric and every
    node image are the manifest's pinned tree digests (IMAGE_PIN: the fabric is
    images.fabric, a node image one of host, router and vdf-server-tb); it ran on the pinned
    seed-emulator commit (SEEDEMU_COMMIT) and recorded its venv's pip-freeze sha256
    (ENVIRONMENT_UNRECORDED)."""
    arms = _seed_arms()
    pending = c.get("pending_values") or []
    if pending:
        v.void("MANIFEST_PENDING", f"the campaign manifest still has pending values: "
                                   f"{', '.join(pending[:5])}")
    images = c["images"]
    node_trees = {images[a]["tree_sha256"] for a in arms.V13_IMAGE_ALIASES if a != "fabric"}
    fabric = m.get("fabric_tree_sha256")
    if fabric is None or fabric != images["fabric"]["tree_sha256"]:
        v.void("IMAGE_PIN", f"fabric_tree_sha256={fabric!r}; the campaign manifest pins "
                            f"{images['fabric']['tree_sha256']!r}")
    recorded = {k: val for k, val in m.items()
                if k.startswith("image.") and k.endswith(".tree_sha256")}
    if not recorded:
        v.void("IMAGE_PIN", "no node image tree digest (image.<node>.tree_sha256) is recorded")
    off = sorted(f"{k}={val}" for k, val in recorded.items() if val not in node_trees)
    if off:
        v.void("IMAGE_PIN", f"{len(off)} node image(s) are not a pinned tree digest "
                            f"(images.host, router, vdf-server-tb): " + "; ".join(off[:5]))
    want = c["environment"]["seedemu_commit"]
    if m.get("seedemu_commit") != want:
        v.void("SEEDEMU_COMMIT", f"seedemu_commit={m.get('seedemu_commit')!r}; the campaign "
                                 f"manifest pins {want}")
    freeze = m.get("seedemu_pip_freeze_sha256")
    if freeze is None or not re.match(r"^[0-9a-f]{64}$", freeze):
        v.void("ENVIRONMENT_UNRECORDED", f"seedemu_pip_freeze_sha256={freeze!r}: the SEED "
                                         f"emulator venv's pip freeze is not recorded")


def result(v):
    return {"schema": SCHEMA, "run_dir": v.run_dir, "scenario": v.scenario,
            "structured_status": "RUN_VOID" if v.voids else "RUN_VALID",
            "void_reasons": v.voids, "report": v.report}


def main(argv=None):
    p = argparse.ArgumentParser(description="Validate a SEED comparison run (section H).")
    p.add_argument("run_dir")
    p.add_argument("--scenario", choices=("attack", "baseline"), required=True)
    p.add_argument("--profile", default="campaign",
                   help="the campaign profile the run is validated as (D-A1; default campaign: "
                        "only campaign data is VALID)")
    args = p.parse_args(argv)
    out = validate(args.run_dir, args.scenario, args.profile)
    # §12 (owner, 2026-10-15): flagged runs go to the owner; the flags never VOID
    for flag in out["report"].get("flags", []):
        print(f"[validate] FLAG {flag['code']}: {flag['detail']}", file=sys.stderr)
    print(json.dumps(out, indent=1, sort_keys=True, default=str))
    return 0 if out["structured_status"] == "RUN_VALID" else 1


if __name__ == "__main__":
    sys.exit(main())
