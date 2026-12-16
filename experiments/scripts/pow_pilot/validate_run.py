"""Pilot run validator: the semantic checks V-01 ... V-30 (plan section 25; phase C6).

Every check parses and compares values; none compares file text. One
``validation_report.json`` is written per cell and one for the run. Exit codes:
0 VALID, 1 INVALID, 2 INCONCLUSIVE, 3 usage or I/O error. Failure-path cells
are validated against their declared expectation and reported separately; they
never enter the operational status of the normal cells (section 31).
"""

import argparse
import csv
import json
import pathlib
import subprocess
import sys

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

from experiments.scripts.pow_calibration import compat_check, validate_record  # noqa: E402
from experiments.scripts.pow_pilot import hashes, manifest as manifest_mod, run_pilot  # noqa: E402
from src.pow.backends import map_legacy_artifact_path  # noqa: E402
from src.pow.client import POW_CLIENT_SCHEMA_FAMILY, POW_CLIENT_SCHEMA_VERSION  # noqa: E402
from src.pow.server import STREAM_END_HEADER, STREAM_START_HEADER  # noqa: E402

VALID, INVALID, INCONCLUSIVE = "VALID", "INVALID", "INCONCLUSIVE"
EXIT_CODES = {VALID: 0, INVALID: 1, INCONCLUSIVE: 2}
EXIT_USAGE = 3
OVERSHOOT_THRESHOLD = 0.05  # D-16 (approvals.md Entry 1, item 1.3)
REPORT_NAME = "validation_report.json"
C1_FIELDS = ("workers_requested", "workers_effective", "calibration_digest", "cell_id",
             "measurement_phase")
CLIENT_REQUIRED = ("schema_family", "schema_version", "run_id", "request_id", "outcome",
                   "censoring_class", "censored", "handle_digest", "work_param",
                   "calibration_id", "solve_wall_s", "solve_cpu_s", "solve_timeout_s",
                   "total_duration_s", "attempts_total", "backend_metrics", *C1_FIELDS)
VERDICT_REQUIRED = ("schema_family", "schema_version", "handle_digest", "result", "reason",
                    "work_param", "calibration_id", "backend_metrics")
LIFECYCLE_DEFECTS = frozenset({"not_started", "closed", "workers_mismatch", "role_mismatch",
                               "busy", "internal", "worker_failure", "metrics_contract",
                               "backend_contract"})
HASHCASH_FILES = ("manifest.json", "launched_commands.json", "server.stdout.log",
                  "server.stderr.log", "client.stdout.jsonl", "client.stderr.log",
                  "phase_b_verdicts.jsonl", "server_metrics.csv", "connections_start.csv",
                  "connections_end_sorted.csv", "pow_selector_metrics.json", "cpu_samples.csv",
                  "proc_samples.csv", "affinity_before.txt", "affinity_after.txt",
                  "run_status.json", "server_events.log", hashes.SUMS_NAME)
VDF_FILES = ("manifest.json", "launched_commands.json", "server.stdout.log", "server.stderr.log",
             "invocations.csv", "cpu_samples.csv", "proc_samples.csv", "affinity_before.txt",
             "affinity_after.txt", "run_status.json", hashes.SUMS_NAME)
# A VDF control cell run through the Hashcash launch path (run_pilot --vdf-client-impl
# unified): the Hashcash cell layout without the PoW-only selector metrics.
UNIFIED_VDF_FILES = tuple(n for n in HASHCASH_FILES if n != "pow_selector_metrics.json")
# The server's Phase A/B event log. Runs since the per-run log directory write it in the
# cell (server_logs/); older runs carry a copy of the shared <repo>/logs file instead.
SERVER_LOG = "server_logs/dos_detection.log"
LEGACY_SERVER_LOG = "server_events.log"
SPLIT_CLIENT_SCHEMA = ("split-client", 1)
FORBIDDEN_RECORD_KEYS = frozenset({"token", "handle", "master_key", "total_cpu_s",
                                   "combined_cpu_s"})


def _server_log(cell_dir):
    """The cell's own server log when present, else the legacy copy (older runs)."""
    own = cell_dir / SERVER_LOG
    return own if own.is_file() else cell_dir / LEGACY_SERVER_LOG


def _missing_files(cell_dir, names):
    """Required files that are absent; the legacy server-log name is satisfied by
    the cell's own server log."""
    return [name for name in names
            if not (cell_dir / name).is_file()
            and not (name == LEGACY_SERVER_LOG and _server_log(cell_dir).is_file())]


class Checks:
    def __init__(self):
        self.items = []

    def add(self, check_id, ok, details, *, status_if_failed=INVALID):
        self.items.append({"id": check_id, "status": VALID if ok else status_if_failed,
                           "details": details})
        return ok

    @property
    def status(self):
        statuses = {item["status"] for item in self.items}
        return INVALID if INVALID in statuses else (
            INCONCLUSIVE if INCONCLUSIVE in statuses else VALID)

    def report(self, **extra):
        return {"status": self.status,
                "reason_codes": sorted({i["id"] for i in self.items if i["status"] != VALID}),
                "checks": self.items, **extra}


def _no_constants(name):
    raise ValueError(f"non-finite JSON constant {name}")


def load_jsonl(path) -> list:
    records = []
    with open(path, "r", encoding="utf-8") as fh:
        for number, line in enumerate(fh, start=1):
            if line.strip():
                try:
                    records.append(json.loads(line, parse_constant=_no_constants))
                except ValueError as exc:
                    raise ValueError(f"{pathlib.Path(path).name} line {number}: {exc}")
    return records


def load_csv(path, header=None) -> list:
    with open(path, "r", encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        found = next(reader, None)
        if found is None:
            raise ValueError(f"{pathlib.Path(path).name} is empty")
        if header is not None and list(found) != list(header):
            raise ValueError(f"{pathlib.Path(path).name}: unexpected header")
        rows = []
        for number, fields in enumerate(reader, start=2):
            if len(fields) != len(found):
                raise ValueError(f"{pathlib.Path(path).name} line {number}: column count")
            rows.append(dict(zip(found, fields)))
    return rows


def _parse_affinity_lines(text) -> list:
    """Allowed sets from ``taskset -cp`` output or the runner's /proc status lines."""
    sets = []
    for line in text.splitlines():
        if "Cpus_allowed_list=" in line:
            value = line.split("Cpus_allowed_list=", 1)[1].split()[0]
            sets.append((line.split()[0], manifest_mod.parse_cpuset(value)))
        elif line.strip():
            role = "server" if "<server-pid>" in line else "client"
            sets.append((role, manifest_mod.parse_taskset_output(line)))
    return sets


def _affinity_ok(cell_dir, cell_manifest, checks, *, need_client=True):
    wanted = {"server": manifest_mod.parse_cpuset(cell_manifest["cpuset_server"]),
              "client": manifest_mod.parse_cpuset(cell_manifest["cpuset_client_tree"])}
    try:
        before = _parse_affinity_lines((cell_dir / "affinity_before.txt").read_text())
        after = _parse_affinity_lines((cell_dir / "affinity_after.txt").read_text())
        samples = load_csv(cell_dir / "proc_samples.csv", run_pilot.SAMPLE_HEADER)
    except (OSError, ValueError) as exc:
        return checks.add("V-26", False, f"affinity evidence unreadable: {exc}")
    roles = {"server", "client"} if need_client else {"server"}
    stable = all({r for r, _ in listing} >= roles and all(s == wanted[r] for r, s in listing)
                 for listing in (before, after))
    outside = []
    for row in samples:
        if row["stage"] != "target":
            continue  # sampled before taskset applied the allowed set and exec'd the target
        allowed = wanted["server" if row["role"] == "server" else "client"]
        try:
            inside = (int(row["processor"]) in allowed
                      and manifest_mod.parse_cpuset(row["cpus_allowed_list"]) == allowed)
        except ValueError:
            inside = False
        if not inside:
            outside.append((row["pid"], row["role"], row["processor"], row["cpus_allowed_list"]))
    return checks.add("V-26", stable and not outside and bool(samples),
                      f"before={before} after={after} samples={len(samples)} "
                      f"out_of_set={outside[:3]} (process-tree allowed sets; no per-worker "
                      f"CPU assignment is checked or claimed)")


def _common_manifest_checks(cell_dir, run_dir, run_manifest, entry, expected_type, checks):
    try:
        cell_manifest = manifest_mod.load_json(cell_dir / "manifest.json")
    except (OSError, ValueError) as exc:
        checks.add("V-05", False, f"manifest unreadable: {exc}")
        return None
    problems = manifest_mod.validate_manifest(cell_manifest)
    commit = cell_manifest.get("git_head_full", "")
    reachable = subprocess.run(["git", "cat-file", "-t", str(commit)], cwd=str(_REPO_ROOT),
                               capture_output=True, text=True, check=False).stdout.strip()
    env_path = run_dir / "environment.json"
    env_ok = (env_path.is_file()
              and cell_manifest.get("artifact_paths", {}).get("environment_sha256")
              == hashes.sha256_file(env_path)
              and cell_manifest.get("environment") == manifest_mod.load_json(env_path))
    checks.add("V-05", not problems and cell_manifest.get("run_type") == expected_type
               and cell_manifest.get("cell_id") == entry["cell_id"]
               and cell_manifest.get("run_id") == run_manifest["run_id"]
               and commit == run_manifest["git_head_full"] and reachable == "commit" and env_ok,
               f"problems={problems} run_type={cell_manifest.get('run_type')!r} "
               f"expected={expected_type!r} commit_object={reachable!r} environment_ok={env_ok}")
    return cell_manifest


def _sums_check(cell_dir, entry, checks):
    problems = [p for p in hashes.verify_sums(cell_dir)
                if p != (hashes.UNLISTED_ARTIFACT, REPORT_NAME)]  # the validator's own output
    own = (cell_dir / hashes.SUMS_NAME)
    external = own.is_file() and hashes.sha256_file(own) == entry.get("sha256sums_sha256")
    checks.add("V-28", not problems and external,
               f"problems={problems} externally_recorded_hash_matches={external}")


# -- Hashcash normal cell ---------------------------------------------------------------------------

def validate_hashcash_cell(cell_dir, run_dir, run_manifest, entry, frozen) -> dict:
    checks = Checks()
    missing = _missing_files(cell_dir, HASHCASH_FILES)
    checks.add("V-01", not missing, f"missing={missing}")
    cell_manifest = _common_manifest_checks(cell_dir, run_dir, run_manifest, entry, "pilot", checks)
    if missing or cell_manifest is None:
        return checks.report(cell_id=entry["cell_id"], kind="hashcash")
    try:
        records = load_jsonl(cell_dir / "client.stdout.jsonl")
        verdicts = load_jsonl(cell_dir / "phase_b_verdicts.jsonl")
        selector = json.loads((cell_dir / "pow_selector_metrics.json").read_text(),
                              parse_constant=_no_constants)
        status = json.loads((cell_dir / "run_status.json").read_text(),
                            parse_constant=_no_constants)
        checks.add("V-03", True, f"{len(records)} client and {len(verdicts)} verdict records")
    except (OSError, ValueError) as exc:
        checks.add("V-03", False, str(exc))
        return checks.report(cell_id=entry["cell_id"], kind="hashcash")
    try:
        starts = load_csv(cell_dir / "connections_start.csv", STREAM_START_HEADER)
        ends = load_csv(cell_dir / "connections_end_sorted.csv", STREAM_END_HEADER)
        metrics_rows = load_csv(cell_dir / "server_metrics.csv")
        cpu_rows = load_csv(cell_dir / "cpu_samples.csv", run_pilot.CPU_SAMPLE_HEADER)
        samples = load_csv(cell_dir / "proc_samples.csv", run_pilot.SAMPLE_HEADER)
        for row in starts + ends:
            float(row["Timestamp"]), int(row["connection_id"])
        checks.add("V-04", bool(metrics_rows) and "run_id" in metrics_rows[0],
                   f"start={len(starts)} end={len(ends)} metrics={len(metrics_rows)}")
    except (OSError, ValueError) as exc:
        checks.add("V-04", False, str(exc))
        return checks.report(cell_id=entry["cell_id"], kind="hashcash")

    checks.add("V-02", all(
        r.get("schema_family") == POW_CLIENT_SCHEMA_FAMILY
        and r.get("schema_version") == POW_CLIENT_SCHEMA_VERSION
        and all(k in r for k in CLIENT_REQUIRED) for r in records) and all(
        v.get("schema_family") == "pow-verdict" and v.get("schema_version") == 1
        and all(k in v for k in VERDICT_REQUIRED) for v in verdicts),
        "pow-client v1 with the C1 fields; pow-verdict v1; stream headers exact")

    workers = cell_manifest["workers_requested"]
    expected_hashes, w = cell_manifest["H"], cell_manifest["W"]
    count = cell_manifest["warmup_count"] + cell_manifest["measured_count"]
    solved = [r for r in records if r["workers_effective"] is not None]
    metrics_of = [r["backend_metrics"] for r in solved]

    # V-06 calibration agreement
    checks.add("V-06", frozen["ok"]
               and cell_manifest["calibration_record_sha256"] == frozen["record_sha256"]
               and cell_manifest["calibration_digest"] == frozen["digest"]
               and all(r["calibration_id"] == frozen["calibration_id"]
                       and r["calibration_digest"] == frozen["digest"] for r in records)
               and all(v["calibration_id"] == frozen["calibration_id"] for v in verdicts)
               and selector.get("calibration_id") == frozen["calibration_id"]
               and not any(r["outcome"] == "calibration_mismatch" for r in records),
               f"frozen={frozen}")

    # V-07 / V-19 workers and stable persistent PIDs
    lifecycle = compat_check.parse_lifecycle((cell_dir / "client.stderr.log").read_text())
    start, final = lifecycle["start"] or {}, lifecycle["final"] or {}
    rules = (len(solved) == len(records) and all(
        r["workers_requested"] == r["workers_effective"] == workers
        and len(m.get("hashes_attempted_per_worker", [])) == workers
        and m.get("stride") == workers for r, m in zip(solved, metrics_of))
        and start.get("workers") == workers)
    sampled = {}
    for row in samples:
        if row["role"] == "worker":
            ticks = int(row["utime_ticks"]) + int(row["stime_ticks"])
            first, _last = sampled.get(int(row["pid"]), (ticks, ticks))
            sampled[int(row["pid"])] = (first, ticks)
    pid_detail = "per-challenge: worker PIDs are created per solve"
    if cell_manifest["lifecycle"] == "persistent":
        pids = start.get("worker_pids", [])
        with_cpu = {pid for pid, (first, last) in sampled.items() if last > first or last > 0}
        rules = (rules and len(pids) == workers and len(set(pids)) == workers
                 and set(sampled) == set(pids) and with_cpu == set(pids)
                 and final.get("workers_terminated_at_close") == 0)
        pid_detail = (f"LIFECYCLE_START pids={len(pids)} sampled={len(sampled)} "
                      f"receiving_cpu={len(with_cpu)}")
    checks.add("V-07", rules, f"workers_requested={workers}; solved={len(solved)}/"
               f"{len(records)}; {pid_detail}")

    checks.add("V-08", all(sum(m["hashes_attempted_per_worker"]) == r["attempts_total"]
                           == r["hashes_attempted_total"] for r, m in zip(solved, metrics_of)),
               "sum(hashes_attempted_per_worker) == attempts_total == hashes_attempted_total")
    checks.add("V-09", all(m.get("stride") == r["workers_effective"] and m.get("nonce_start") == 0
                           for r, m in zip(solved, metrics_of)), "stride and nonce_start")
    checks.add("V-10", all(m.get("target_hex") == cell_manifest["target_hex"]
                           and m.get("intended_expected_hashes") == expected_hashes
                           for m in metrics_of)
               and cell_manifest["target_hex"] == frozen["target_hex"]
               and expected_hashes == frozen["H"],
               f"H={expected_hashes} recomputed from the frozen record={frozen['H']}")
    phase_a = [row for row in ends if row["connection_classification"] == "phase_a"]
    checks.add("V-11", all(r["work_param"] == w for r in records)
               and all(v["work_param"] == w for v in verdicts)
               and all(int(row["Challenge_T"]) == w for row in phase_a)
               and len(phase_a) == len(records) == count,
               f"W={w}; phase_a rows={len(phase_a)} records={len(records)} expected={count}")

    # V-12 client-server correlation by handle_digest
    digests = [r["handle_digest"] for r in records]
    by_digest = {}
    for v in verdicts:
        by_digest.setdefault(v["handle_digest"], []).append(v)
    events = _server_log(cell_dir).read_text()
    issued = {d: events.count(f"Phase A issued: handle_digest={d} ") for d in digests}
    checks.add("V-12", len(set(digests)) == len(digests) and None not in digests
               and set(by_digest) == {r["handle_digest"] for r in records
                                      if r["outcome"] == "completed_redeemed"}
               and all(len(vs) == 1 and vs[0]["result"] == "valid" for vs in by_digest.values())
               and all(n == 1 for n in issued.values()),
               f"client digests={len(digests)} verdict digests={len(by_digest)} "
               f"issue events per digest all 1: {all(n == 1 for n in issued.values())}")
    probes = status.get("readiness_probe_successes", 0)
    ids_start = [row["connection_id"] for row in starts]
    ids_end = [row["connection_id"] for row in ends]
    checks.add("V-13", len(starts) == len(ends) == selector.get("connections_total")
               == 2 * count + probes and len(set(ids_start)) == len(ids_start)
               and set(ids_start) == set(ids_end),
               f"start={len(starts)} end={len(ends)} connections_total="
               f"{selector.get('connections_total')} probes={probes}")
    checks.add("V-14", selector.get("reject_replay_total") == 0
               and selector.get("reject_consumed_race_total") == 0, "no replay in a normal cell")

    g = selector.get
    rejects = sum(v for k, v in selector.items()
                  if k.startswith("reject_") and k.endswith("_total"))
    before_selector = g("phase_b_parse_failures", 0) + g("phase_b_handle_token_mismatch", 0)
    checks.add("V-15", g("tokens_issued_total") == g("phase_a_challenge_issued")
               + g("phase_a_issue_send_failures")
               and g("phase_b_attempts") == g("phase_b_selector_calls") + before_selector
               and g("phase_b_selector_calls") == g("solutions_received_total") == len(verdicts)
               and g("phase_b_successes") == g("solutions_accepted_total")
               and g("phase_b_attempts") == g("phase_b_successes") + g("phase_b_failures")
               and g("solutions_accepted_total") + rejects + g("backend_native_failure_total")
               + g("backend_verify_exception_total") == g("solutions_received_total")
               and g("verdict_metrics_serialization_errors_total") == 0
               and g("stream_record_write_failures") == 0
               and g("phase_a_issue_send_failures") == 0
               and g("phase_b_verdict_send_failures") == 0,
               "approved plan 9.1a conservation rules; no send, stream or serialization failure")
    defects = [m.get("error_class") for m in (r["backend_metrics"] for r in records)
               if m.get("error_class") in LIFECYCLE_DEFECTS]
    checks.add("V-16", g("backend_verify_exception_total") == 0
               and g("backend_native_failure_total") == 0 and not defects, f"defects={defects}")

    termination = (status.get("server") or {}).get("termination") or {}
    end_unix = status.get("client_end_unix_s") or 0
    late = [row["pid"] for row in samples
            if row["role"] == "worker" and float(row["ts_unix"]) > end_unix + 0.5]
    checks.add("V-17", final.get("state") == "closed" and final.get("resources_owned") == 0
               and final.get("workers_active") == 0 and final.get("close_errors") == []
               and final.get("workers_terminated_at_close") == 0
               and final.get("pool_degraded") is False
               and status.get("worker_pids_alive_after_exit") == [] and not late
               and termination.get("output") == "complete" and termination.get("exit") == "0"
               and status.get("stray_processes_after") == [],
               f"lifecycle state={final.get('state')!r} termination={termination} late={late}")
    checks.add("V-18", status.get("port_closed_after") is True, "server port closed afterwards")
    checks.add("V-20", all(
        isinstance(r["solve_wall_s"], float) and r["solve_wall_s"] > 0
        and (r["solve_cpu_s"] is None or isinstance(r["solve_cpu_s"], float))
        and r["total_duration_s"] >= r["solve_wall_s"]
        and m.get("cpu_accounting_method") == "worker_process_time"
        and m.get("solver_coordination_cpu_s") is None for r, m in zip(solved, metrics_of)),
        "timing fields consistent; solver_coordination_cpu_s documented null")
    server = status.get("server") or {}
    checks.add("V-21", server.get("exit_code") == 0 and server.get("forced") is None
               and status.get("client_exit") == 0,
               f"server={server.get('exit_code')} forced={server.get('forced')} "
               f"client={status.get('client_exit')}")
    leaked = sorted({k for r in records + verdicts for k in r if k in FORBIDDEN_RECORD_KEYS})
    checks.add("V-22", (status.get("secret_scan") or {}).get("master_key_hits") == []
               and not leaked, f"master key hits={status.get('secret_scan')} keys={leaked}")
    warm = cell_manifest["warmup_count"]
    ordered = sorted(records, key=lambda r: r["request_id"])
    checks.add("V-23", [r["request_id"] for r in ordered] == list(range(1, count + 1))
               and all(r["measurement_phase"] == ("warmup" if r["request_id"] <= warm
                                                  else "measured") for r in ordered)
               and all(r["cell_id"] == entry["cell_id"] for r in records),
               f"warmup_count={warm}; labels semantic")
    checks.add("V-24", all(r["censored"] == (r["censoring_class"] == "deadline_censored")
                           and r["solve_timeout_s"] == cell_manifest["solve_timeout_s"]
                           for r in records), "censoring flags and the cell timeout")
    ratio = max(0, workers - 1) * cell_manifest["batch_size"] / expected_hashes
    batch_same = all(m.get("batch_size") == cell_manifest["batch_size"] for m in metrics_of)
    checks.add("V-25", batch_same and abs(
        ratio - cell_manifest["post_win_overshoot_ratio"]) < 1e-12,
        f"post_win_overshoot_ratio={ratio:.6f} threshold={OVERSHOOT_THRESHOLD} "
        f"configuration_batch_ratio={workers * cell_manifest['batch_size'] / expected_hashes:.6f}")
    _affinity_ok(cell_dir, cell_manifest, checks)
    _sums_check(cell_dir, entry, checks)
    accounting = cell_manifest["cpu_accounting"]
    checks.add("V-29", accounting.get("solve_cpu_method") == "worker_process_time"
               and accounting.get("invocation_method_status") in ("proven", "diagnostic")
               and len(cpu_rows) == 1 and cpu_rows[0]["unrelated_reaps_in_interval"] == "0"
               and cpu_rows[0]["method"] == "rusage_children_delta",
               f"cpu_accounting={accounting}; one invocation row")
    n_censored = sum(1 for r in records if r["measurement_phase"] == "measured" and r["censored"])
    checks.add("V-30", cell_manifest["survival_analysis"] is None
               or cell_manifest["survival_analysis"].get("validated") is True,
               f"measured censored={n_censored}; no validated survival implementation is "
               f"configured, so censored inferential summaries must be reported unavailable")
    return checks.report(
        cell_id=entry["cell_id"], kind="hashcash", group=cell_manifest["artifact_paths"]["group"],
        scaling=cell_manifest["artifact_paths"]["scaling"],
        overshoot_within_threshold=ratio <= OVERSHOOT_THRESHOLD,
        post_win_overshoot_ratio=ratio, n_measured_censored=n_censored,
        summary={"W": w, "H": expected_hashes, "target_hex": cell_manifest["target_hex"],
                 "batch_size": cell_manifest["batch_size"], "warmup_count": warm,
                 "solve_timeout_s": cell_manifest["solve_timeout_s"]})


# -- VDF control cell (V-27) -----------------------------------------------------------------------------

def validate_vdf_cell(cell_dir, run_dir, run_manifest, entry, frozen, vdf_params_sha256) -> dict:
    checks = Checks()
    missing = [name for name in VDF_FILES if not (cell_dir / name).is_file()]
    checks.add("V-01", not missing, f"missing={missing}")
    cell_manifest = _common_manifest_checks(cell_dir, run_dir, run_manifest, entry,
                                            "vdf-control", checks)
    if missing or cell_manifest is None:
        return checks.report(cell_id=entry["cell_id"], kind="vdf-control")
    try:
        invocations = load_csv(cell_dir / "invocations.csv", run_pilot.VDF_INVOCATION_HEADER)
        cpu_rows = load_csv(cell_dir / "cpu_samples.csv", run_pilot.CPU_SAMPLE_HEADER)
        status = json.loads((cell_dir / "run_status.json").read_text(),
                            parse_constant=_no_constants)
        per_file = {}
        for row in invocations:
            name = "startup" if int(row["invocation_index"]) < 0 else row["invocation_index"]
            per_file[row["invocation_index"]] = load_jsonl(
                cell_dir / f"client_{name}.stdout.jsonl")
        checks.add("V-03", True, f"{len(invocations)} invocations")
    except (OSError, ValueError) as exc:
        checks.add("V-03", False, str(exc))
        return checks.report(cell_id=entry["cell_id"], kind="vdf-control")
    requests = [row for row in invocations if row["phase"] != "startup-control"]
    w = cell_manifest["W"]
    ok_records = all(
        len(per_file[row["invocation_index"]]) == 1
        and per_file[row["invocation_index"]][0].get("outcome") == "completed_redeemed"
        and per_file[row["invocation_index"]][0].get("T") == w
        and per_file[row["invocation_index"]][0].get("eval_duration_s", 0) > 0
        and row["validity"] == "valid" and row["exit_code"] == "0" for row in requests)
    phases = [row["phase"] for row in requests]
    warm, measured = cell_manifest["warmup_count"], cell_manifest["measured_count"]
    checks.add("V-27", ok_records and phases == ["warmup"] * warm + ["measured"] * measured
               and cell_manifest["calibration_digest"] == frozen["digest"] and frozen["ok"]
               and run_manifest["calibration_tree_sha256_before"]
               == run_manifest["calibration_tree_sha256_after"]
               and status.get("params_sha256_before") == status.get("params_sha256_after")
               == vdf_params_sha256,
               f"requests={len(requests)} all completed_redeemed at T={w}: {ok_records}; "
               f"calibration tree unchanged; VDF parameter file unchanged")
    server = status.get("server") or {}
    checks.add("V-17", server.get("exit_code") == 0 and server.get("killed") is False
               and status.get("stray_processes_after") == [], f"server={server}")
    checks.add("V-18", status.get("port_closed_after") is True, "server port closed afterwards")
    checks.add("V-22", (status.get("secret_scan") or {}).get("master_key_hits") == [],
               f"{status.get('secret_scan')}")
    _affinity_ok(cell_dir, cell_manifest, checks)
    _sums_check(cell_dir, entry, checks)
    sequential, timing_detail = vdf_invocations_sequential(
        cell_dir, invocations, cell_manifest["cpu_accounting"])
    checks.add("V-29", len(cpu_rows) == len(invocations) and sequential
               and all(r["unrelated_reaps_in_interval"] == "0" for r in cpu_rows)
               and cell_manifest["cpu_accounting"].get("invocation_method_status")
               in ("proven", "diagnostic"),
               f"one CPU row per invocation ({len(cpu_rows)}); {timing_detail}")
    return checks.report(cell_id=entry["cell_id"], kind="vdf-control")


def validate_unified_vdf_cell(cell_dir, run_dir, run_manifest, entry, frozen,
                              vdf_params_sha256) -> dict:
    """A VDF control cell launched like a Hashcash cell (one unified client process for
    all requests, the Hashcash server policy flags, the cell's solve deadline). The
    check ids follow validate_hashcash_cell; PoW-only checks (calibration agreement
    of the requests, H, target, batch, worker striding) do not apply."""
    checks = Checks()
    kind = "vdf-control"
    missing = _missing_files(cell_dir, UNIFIED_VDF_FILES)
    checks.add("V-01", not missing, f"missing={missing}")
    cell_manifest = _common_manifest_checks(cell_dir, run_dir, run_manifest, entry,
                                            "vdf-control", checks)
    if missing or cell_manifest is None:
        return checks.report(cell_id=entry["cell_id"], kind=kind)
    try:
        records = load_jsonl(cell_dir / "client.stdout.jsonl")
        verdicts = load_jsonl(cell_dir / "phase_b_verdicts.jsonl")
        status = json.loads((cell_dir / "run_status.json").read_text(),
                            parse_constant=_no_constants)
        starts = load_csv(cell_dir / "connections_start.csv", STREAM_START_HEADER)
        ends = load_csv(cell_dir / "connections_end_sorted.csv", STREAM_END_HEADER)
        metrics_rows = load_csv(cell_dir / "server_metrics.csv")
        cpu_rows = load_csv(cell_dir / "cpu_samples.csv", run_pilot.CPU_SAMPLE_HEADER)
        checks.add("V-03", True, f"{len(records)} client and {len(verdicts)} verdict records")
    except (OSError, ValueError) as exc:
        checks.add("V-03", False, str(exc))
        return checks.report(cell_id=entry["cell_id"], kind=kind)
    w = cell_manifest["W"]
    count = cell_manifest["warmup_count"] + cell_manifest["measured_count"]
    final_metrics = metrics_rows[-1] if metrics_rows else {}

    def metric(name):
        try:
            return int(final_metrics.get(name))
        except (TypeError, ValueError):
            return None

    checks.add("V-02", all((r.get("schema_family"), r.get("schema_version"))
                           == SPLIT_CLIENT_SCHEMA and r.get("arm") == "vdf"
                           and all(k in r for k in CLIENT_REQUIRED) for r in records),
               "split-client v1, arm vdf, with the pow-client C1 fields")
    lifecycle = compat_check.parse_lifecycle((cell_dir / "client.stderr.log").read_text())
    start, final = lifecycle["start"] or {}, lifecycle["final"] or {}
    checks.add("V-07", all(r["workers_requested"] == r["workers_effective"] == 1
                           for r in records if r["workers_effective"] is not None)
               and start.get("workers") == 1 and len(start.get("worker_pids", [])) == 1,
               "one VDF worker (squaring is sequential)")
    phase_a = [row for row in ends if row["connection_classification"] == "phase_a"]
    checks.add("V-11", all(r["work_param"] == r["T"] == w for r in records)
                   and all(v["T"] == w for v in verdicts)
                   and all(int(row["Challenge_T"]) == w for row in phase_a)
                   and len(phase_a) == len(records) == count,
               f"T=W={w}; phase_a rows={len(phase_a)} records={len(records)} expected={count}")
    digests = [r["handle_digest"] for r in records]
    by_digest = {}
    for v in verdicts:
        by_digest.setdefault(v["handle_digest"], []).append(v)
    events = _server_log(cell_dir).read_text() if _server_log(cell_dir).is_file() else ""
    issued = {d: events.count(f"Phase A issued: handle_digest={d} ") for d in digests}
    checks.add("V-12", len(set(digests)) == len(digests) and None not in digests
               and set(by_digest) == {r["handle_digest"] for r in records
                                      if r["outcome"] == "completed_redeemed"}
               and all(len(vs) == 1 and vs[0]["result"] == "valid" for vs in by_digest.values())
               and all(n == 1 for n in issued.values()),
               f"client digests={len(digests)} verdict digests={len(by_digest)}")
    probes = status.get("readiness_probe_successes", 0)
    ids_start = [row["connection_id"] for row in starts]
    checks.add("V-13", len(starts) == len(ends) == 2 * count + probes
               and len(set(ids_start)) == len(ids_start)
               and set(ids_start) == {row["connection_id"] for row in ends},
               f"start={len(starts)} end={len(ends)} probes={probes}")
    checks.add("V-15", metric("phase_b_attempts") is not None
               and metric("phase_b_attempts") == metric("phase_b_successes")
               + metric("phase_b_failures") == len(verdicts),
               "phase_b_attempts == successes + failures == verdict rows")
    termination = (status.get("server") or {}).get("termination") or {}
    checks.add("V-17", final.get("state") == "closed"
               and termination.get("output") == "complete" and termination.get("exit") == "0"
               and status.get("stray_processes_after") == [],
               f"lifecycle state={final.get('state')!r} termination={termination}")
    checks.add("V-18", status.get("port_closed_after") is True, "server port closed afterwards")
    solved = [r for r in records if r["outcome"] == "completed_redeemed"]
    checks.add("V-20", len(solved) == count and all(
        r["eval_duration_s"] > 0 and r["proof_duration_s"] > 0
        and r["solve_wall_s"] >= r["eval_duration_s"]
        and r["backend_metrics"].get("cpu_accounting") == "worker_process_time"
        and r["total_duration_s"] >= r["solve_wall_s"] for r in solved),
        f"every request redeemed ({len(solved)}/{count}); timing fields consistent")
    server = status.get("server") or {}
    checks.add("V-21", server.get("exit_code") == 0 and server.get("forced") is None
               and status.get("client_exit") == 0,
               f"server={server.get('exit_code')} forced={server.get('forced')} "
               f"client={status.get('client_exit')}")
    leaked = sorted({k for r in records + verdicts for k in r if k in FORBIDDEN_RECORD_KEYS})
    checks.add("V-22", (status.get("secret_scan") or {}).get("master_key_hits") == []
               and not leaked, f"master key hits={status.get('secret_scan')} keys={leaked}")
    warm = cell_manifest["warmup_count"]
    ordered = sorted(records, key=lambda r: r["request_id"])
    checks.add("V-23", [r["request_id"] for r in ordered] == list(range(1, count + 1))
               and all(r["measurement_phase"] == ("warmup" if r["request_id"] <= warm
                                                  else "measured") for r in ordered)
               and all(r["cell_id"] == entry["cell_id"] for r in records),
               f"warmup_count={warm}; labels semantic")
    checks.add("V-24", all(r["censored"] == (r["censoring_class"] == "deadline_censored")
                           and r["solve_timeout_s"] == cell_manifest["solve_timeout_s"]
                           for r in records), "censoring flags and the cell timeout")
    checks.add("V-27", cell_manifest["calibration_digest"] == frozen["digest"] and frozen["ok"]
               and run_manifest["calibration_tree_sha256_before"]
               == run_manifest["calibration_tree_sha256_after"]
               and status.get("params_sha256_before") == status.get("params_sha256_after")
               == vdf_params_sha256,
               "calibration tree unchanged; VDF parameter file unchanged")
    _affinity_ok(cell_dir, cell_manifest, checks)
    _sums_check(cell_dir, entry, checks)
    accounting = cell_manifest["cpu_accounting"]
    checks.add("V-29", accounting.get("solve_cpu_method") == "worker_process_time"
               and accounting.get("invocation_method_status") in ("proven", "diagnostic")
               and len(cpu_rows) == 1 and cpu_rows[0]["unrelated_reaps_in_interval"] == "0"
               and cpu_rows[0]["method"] == "rusage_children_delta",
               f"cpu_accounting={accounting}; one invocation row")
    return checks.report(cell_id=entry["cell_id"], kind=kind)


LEGACY_WALL_CLOCK_TIMING = "wall-clock-legacy"
_TIMING_WALL_S_TOLERANCE_S = 1e-6


def _finite(text):
    try:
        value = float(text)
    except (TypeError, ValueError):
        return None
    return value if value - value == 0.0 else None  # rejects nan and +-inf


def vdf_invocations_sequential(cell_dir, invocations, accounting) -> tuple:
    """``(ok, detail)``: were the VDF invocations executed one after another, in index order?

    A cell whose manifest declares ``cpu_accounting.invocation_timing ==
    run_pilot.VDF_INVOCATION_TIMING`` is judged only on the monotonic readings of
    ``invocation_timing.csv``: one row per invocation (same index and PID), finite values,
    ``end >= start``, ``end - start`` equal to the monotonic ``wall_s`` of
    ``invocations.csv``, and every invocation starting no earlier than the previous one (in
    index order) ended. Its ``*_unix_s`` fields are informational and never consulted, so a
    wall-clock step cannot invalidate it.

    A cell without the declaration (artifacts written before the monotonic file existed)
    has only wall-clock spans. They are accepted only when they are themselves finite,
    non-inverted and non-overlapping in index order; a wall-clock step that makes the
    ordering unverifiable is reported as a failure, never assumed valid. Any other
    declared value is a failure.
    """
    mode = accounting.get("invocation_timing")
    try:
        ordered = sorted(invocations, key=lambda r: int(r["invocation_index"]))
    except (KeyError, ValueError):
        return False, "invocation_index is not an integer"
    spans = []
    if mode == run_pilot.VDF_INVOCATION_TIMING:
        source = mode
        try:
            timing = load_csv(cell_dir / run_pilot.VDF_TIMING_NAME, run_pilot.VDF_TIMING_HEADER)
        except (OSError, ValueError) as exc:
            return False, f"timing_source={source}; unreadable {run_pilot.VDF_TIMING_NAME}: {exc}"
        by_index = {row["invocation_index"]: row for row in timing}
        expected = {r["invocation_index"] for r in invocations}
        if len(by_index) != len(timing) or set(by_index) != expected:
            return False, f"timing_source={source}; timing rows do not match the invocations"
        for row in ordered:
            t = by_index[row["invocation_index"]]
            start, end = _finite(t["start_monotonic_s"]), _finite(t["end_monotonic_s"])
            wall = _finite(row["wall_s"])
            if start is None or end is None or wall is None or t["pid"] != row["pid"]:
                return False, (f"timing_source={source}; malformed timing for invocation "
                               f"{row['invocation_index']}")
            if end < start or abs((end - start) - wall) > _TIMING_WALL_S_TOLERANCE_S:
                return False, (f"timing_source={source}; inconsistent monotonic interval for "
                               f"invocation {row['invocation_index']}")
            spans.append((start, end))
    elif mode is None:
        source = LEGACY_WALL_CLOCK_TIMING
        for row in ordered:
            start, end = _finite(row["start_unix_s"]), _finite(row["end_unix_s"])
            if start is None or end is None:
                return False, (f"timing_source={source}; malformed wall-clock timing for "
                               f"invocation {row['invocation_index']}")
            if end < start:
                return False, (f"timing_source={source}; wall clock ran backwards during "
                               f"invocation {row['invocation_index']}: ordering unverifiable")
            spans.append((start, end))
    else:
        return False, f"unknown invocation_timing {mode!r}"
    overlap = any(prev[1] > nxt[0] for prev, nxt in zip(spans, spans[1:]))
    return not overlap, f"timing_source={source}; overlapping={overlap}"


# -- failure-path cell ----------------------------------------------------------------------------------------

def validate_failure_cell(cell_dir, run_dir, run_manifest, entry) -> dict:
    checks = Checks()
    cell_manifest = _common_manifest_checks(cell_dir, run_dir, run_manifest, entry,
                                            "failure-path", checks)
    try:
        records = load_jsonl(cell_dir / "client.stdout.jsonl")
        verdicts = load_jsonl(cell_dir / "phase_b_verdicts.jsonl")
        status = manifest_mod.load_json(cell_dir / "run_status.json")
        checks.add("V-03", True, f"{len(records)} records")
    except (OSError, ValueError) as exc:
        checks.add("V-03", False, str(exc))
        return checks.report(cell_id=entry["cell_id"], kind="failure")
    mode = (cell_manifest or {}).get("artifact_paths", {}).get("failure_mode")
    server = status.get("server") or {}
    checks.add("V-21", server.get("exit_code") == 0 and status.get("client_exit") in (0, 1),
               f"server={server.get('exit_code')} client={status.get('client_exit')} (never 2)")
    if mode == "deadline":
        ok = bool(records) and all(r["outcome"] == "abandoned_deadline" and r["censored"] is True
                                   and r["censoring_class"] == "deadline_censored"
                                   for r in records) and not verdicts
    elif mode == "wrong-nonce":
        ok = bool(records) and all(r["outcome"] == "completed_denied" for r in records) \
            and len(verdicts) == len(records) and all(v["result"] != "valid" for v in verdicts)
    elif mode == "killed-worker":
        classes = {r.get("backend_metrics", {}).get("error_class") for r in records}
        ok = status.get("client_exit") == 1 and status.get("killed_worker_pid") is not None \
            and bool(classes & {"worker_failure", "workers_mismatch"}) \
            and status.get("worker_pids_alive_after_exit") == []
    else:
        ok = False
    checks.add("failure-expectation", ok, f"mode={mode!r} records={len(records)} "
               f"verdicts={len(verdicts)}")
    checks.add("V-18", status.get("port_closed_after") is True, "server port closed afterwards")
    _sums_check(cell_dir, entry, checks)
    return checks.report(cell_id=entry["cell_id"], kind="failure", failure_mode=mode)


# -- the run -----------------------------------------------------------------------------------------------------

def frozen_context(run_manifest, frozen_md, record=None) -> dict:
    record = pathlib.Path(record) if record is not None else (
        _REPO_ROOT / map_legacy_artifact_path(run_manifest["calibration_record_path"]))
    context = {"ok": False, "calibration_id": run_manifest["calibration_id"],
               "record_sha256": None, "digest": None, "H": None, "target_hex": None}
    if not record.is_file():
        return context
    reason = validate_record.require_frozen(frozen_md, run_manifest["calibration_id"], record)
    calibration, expected_hashes, target_hex = compat_check.work_for_record(
        record, run_manifest["W"])
    context.update(ok=reason is None, reason=reason,
                   record_sha256=hashes.sha256_file(record), digest=calibration.digest.hex(),
                   H=expected_hashes, target_hex=target_hex)
    return context


def validate_run(run_dir, *, frozen_md=None, vdf_params_sha256=None, record=None) -> dict:
    """``record`` overrides the repository-relative record path of the run manifest (a
    record kept outside the repository, as in the tests); its hash must still match
    the frozen line."""
    run_dir = pathlib.Path(run_dir)
    run_manifest = manifest_mod.load_json(run_dir / "manifest.json")
    if run_manifest.get("schema_family") != run_pilot.RUN_MANIFEST_SCHEMA_FAMILY:
        raise ValueError("not a Pilot run directory")
    if frozen_md is None:
        # the FROZEN.md next to the run's calibration record: the archived one for a
        # pre-migration run, the new run's own one for a recalibration run
        record_rel = map_legacy_artifact_path(run_manifest["calibration_record_path"])
        frozen_md = _REPO_ROOT / pathlib.PurePosixPath(record_rel).parent / "FROZEN.md"
    if vdf_params_sha256 is None:
        vdf_params_sha256 = hashes.sha256_file(_REPO_ROOT / "data" / "vdf_params.txt")
    frozen = frozen_context(run_manifest, frozen_md, record)
    reports = []
    for entry in run_manifest["cells"]:
        cell_dir = run_dir / entry["dir"]
        if (cell_dir / REPORT_NAME).exists():
            raise FileExistsError(f"{entry['dir']}/{REPORT_NAME} exists; a run is validated once")
        if entry["kind"] == "hashcash":
            report = validate_hashcash_cell(cell_dir, run_dir, run_manifest, entry, frozen)
        elif entry["kind"] == "vdf-control":
            unified = run_manifest.get("vdf_client_impl") == "unified"
            report = (validate_unified_vdf_cell if unified else validate_vdf_cell)(
                cell_dir, run_dir, run_manifest, entry, frozen, vdf_params_sha256)
        else:
            report = validate_failure_cell(cell_dir, run_dir, run_manifest, entry)
        reports.append(report)

    run_checks = Checks()
    run_checks.add("RUN-frozen-record", frozen["ok"], f"{frozen}")
    run_checks.add("RUN-calibration-untouched",
                   run_manifest["calibration_tree_sha256_before"]
                   == run_manifest["calibration_tree_sha256_after"],
                   "no file under a calibration root changed during the Pilot")
    run_checks.add("RUN-no-stray-process", run_manifest.get("stray_processes_after") == [],
                   f"{run_manifest.get('stray_processes_after')}")
    normal = [r for r in reports if r["kind"] == "hashcash" and "summary" in r]
    groups = {}
    for report in normal:
        if report.get("group"):
            groups.setdefault(report["group"], []).append(report["summary"])
    consistent = all(all(s == members[0] for s in members) for members in groups.values())
    batch_sizes = {r["summary"]["batch_size"] for r in normal}
    run_checks.add("RUN-group-consistency", consistent and len(batch_sizes) <= 1,
                   f"identical W, H, target, batch size, warm-up count and timeout inside each "
                   f"comparison group: {consistent}; batch sizes={sorted(batch_sizes)}")
    operational = [r for r in reports if r["kind"] != "failure"]
    statuses = {r["status"] for r in operational} | {run_checks.status}
    status = INVALID if INVALID in statuses else (
        INCONCLUSIVE if INCONCLUSIVE in statuses else VALID)
    for entry, report in zip(run_manifest["cells"], reports):
        manifest_mod.write_json_exclusive(run_dir / entry["dir"] / REPORT_NAME, report)
    result = {"schema_family": "pow-pilot-validation", "schema_version": 1,
              "run_id": run_manifest["run_id"], "status": status,
              "run_checks": run_checks.items,
              "cells": [{"cell_id": r["cell_id"], "kind": r["kind"], "status": r["status"],
                         "reason_codes": r["reason_codes"]} for r in reports],
              "failure_path_status": {r["cell_id"]: r["status"] for r in reports
                                      if r["kind"] == "failure"},
              "validated_utc": manifest_mod.utc_now(),
              "validator_git_head_full": manifest_mod.git_head_full()}
    manifest_mod.write_json_exclusive(run_dir / REPORT_NAME, result)
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Validate a Pilot run directory (V-01..V-30).")
    parser.add_argument("run_dir")
    parser.add_argument("--frozen-md", default=None)
    parser.add_argument("--calibration-record", default=None)
    args = parser.parse_args(argv)
    try:
        result = validate_run(args.run_dir, frozen_md=args.frozen_md,
                              record=args.calibration_record)
    except (OSError, ValueError, KeyError) as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"run {result['run_id']}: {result['status']}")
    for cell in result["cells"]:
        print(f"  {cell['status']:12s} {cell['cell_id']} {cell['reason_codes']}")
    return EXIT_CODES[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
