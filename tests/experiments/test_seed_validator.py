"""experiments/seed/validation/validate_seed_run.py on synthetic SEED comparison run directories
(owner decision D-4; the N-04 rule of section H of the feasibility report).

``make_run`` writes one consistent run (manifest, TERMINATION, client JSONL and exit
files, metrics with Phase B counters, verdict rows, the server's start stream and the
cgroup monitor CSV); each test breaks exactly one thing. The run conforms to the campaign
manifest (experiments/seed/campaign_manifest.json, F-01): its pinned values, counts, worker
layout, seeds and per-challenge work are read from that file, never repeated here.
"""

import csv
import hashlib
import json
import math
import os
import pathlib
import shutil
import statistics
import subprocess
import sys
import time

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(SEED_DIR / "lib"))
sys.path.insert(0, str(SEED_DIR / "validation"))

import validate_seed_run as vsr  # noqa: E402
import seed_arms  # noqa: E402

sys.path.insert(0, str(HERE))
import calibration_fixture  # noqa: E402
from seed_comparison_root import multi_host_campaign  # noqa: E402

# the validator's own defaults (derived, so a value another module left behind never leaks in)
DEFAULT_CAMPAIGN_MANIFEST_PATH = os.path.join(vsr.REPO_ROOT, "experiments", "seed",
                                              "campaign_manifest.json")
DEFAULT_CALIBRATION_ROOT = vsr.REPO_ROOT


@pytest.fixture(autouse=True)
def _restore_validator_paths(monkeypatch):
    """make_run points the validator at its scratch calibration set (O-11/O-12); every test
    starts from the validator's defaults and gets them back afterwards."""
    monkeypatch.setattr(vsr, "CALIBRATION_ROOT", DEFAULT_CALIBRATION_ROOT)
    monkeypatch.setattr(vsr, "CAMPAIGN_MANIFEST_PATH", DEFAULT_CAMPAIGN_MANIFEST_PATH)

SERVER = "as150h-vdf-server-10.150.0.100"
T0 = 1_791_300_000.0
HC_REL = "docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261006-1.json"
HC_DIGEST = "7fa9e716c2bd803ee0b267484be1b493"
EQ_REL = ("docs/POW/equix/calibration-2026-10/equix-localdev-20261006-1/"
          "equix-localdev-20261006-1.json")
EQ_DIGEST = "d607e1b443a2f2fd3818d790d7335d25"
LIBEQUIX = "18623f29f722072501494f2e2515d8b7db5a6c1944f7672bf4f4ef0e009dc2ee"
RUN_ID = "20261006T170000Z_r1"
VDF_TERM = ("[*] TERMINATION reason=signal target_reached=False completed={c} "
            "expected=none drained=0/0 output=complete failure=none exit=0")
# C4: the server's flags as the comparison render records them (run_manifest server_args); B5
# (A25-28 (c)): every pinned server flag at its pinned value, as vdf_seed_attack.py's server
# command writes them, a PoW server's without the VDF-only flags its render strips
def server_args(arm="vdf", defense="on"):
    scopes = seed_arms.campaign_scopes(arm=arm, calcheck=False, defense=defense)
    pin = {e["run_manifest_key"]: e["value"] for e in CAMPAIGN["pinned"].values()
           if e["scope"] in scopes}
    vdf_only = (f"--selector-mode {pin['selector_mode']} --pending-ttl {pin['pending_ttl']} "
                f"--protocol-mode split " if arm == "vdf" else "")
    return (f"--host 0.0.0.0 --port 65432 --growth-model {pin['growth_model']} "
            f"--max-conn {pin['max_conn']} --window {pin['window']} "
            f"--randomness {pin['randomness']} --hold-time {pin['hold_time']} "
            f"--decay-interval {pin['decay_interval']} {vdf_only}--base-t {pin['base_t']} "
            f"--record-lists off --metrics-interval {pin['metrics_interval']} "
            f"--idle-timeout {pin['idle_timeout_sec']} --drain-timeout {pin['drain_timeout_sec']} "
            f"--epoch-duration {pin['epoch_duration']} "
            f"--client-binding-strategy {pin['client_binding']} --strict-exit")
POW_TERM = ("[*] TERMINATION reason=signal target_reached=False completed={c} "
            "drained=0/0 output=complete exit=0")
CAMPAIGN_REL = "experiments/seed/campaign_manifest.json"
# D5 (owner, 2026-10-15): synthetic runs are rendered under the pinned copy of manifest v10,
# never the live file, so the live manifest can become v11 without a test change
from seed_comparison_root import CAMPAIGN_FIXTURE  # noqa: E402
CAMPAIGN = json.loads(CAMPAIGN_FIXTURE.read_text())
CAMPAIGN_SHA = hashlib.sha256(CAMPAIGN_FIXTURE.read_bytes()).hexdigest()
PINNED = {e["run_manifest_key"]: str(e["value"]) for e in CAMPAIGN["pinned"].values()}
LEGIT_N = CAMPAIGN["pinned"]["legit_count"]["value"]
ATTACKER_N = CAMPAIGN["pinned"]["attacker_count"]["value"]
T_PIN = CAMPAIGN["effective_t_policy"]["vdf_t"]
W_PIN = CAMPAIGN["effective_t_policy"]["pow_work_param"]
H_PIN = CAMPAIGN["arms"]["hashcash"]["intended_expected_hashes"]
E_PIN = CAMPAIGN["arms"]["equix"]["effort"]
SEEDS = CAMPAIGN["seed_policy"]


def utc(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t % 1 * 1e6):06d}Z"


def row(arm, outcome="completed_redeemed", i=0, digest=None, **extra):
    r = {"schema_family": "split-client", "schema_version": 1,      # B5: the client's schema
         "arm": "vdf" if arm == "vdf" else "pow", "outcome": outcome,
         "handle_digest": digest, "censoring_class": None,
         "phase_b_open_ts": 1.0 if outcome in ("completed_redeemed", "completed_denied")
         else None, "solve_wall_s": 0.05, "eval_duration_s": 0.048 if arm == "vdf" else None}
    if arm != "vdf":
        r["calibration_id"] = ("hashcash-localdev-20261006-1" if arm == "hashcash"
                               else "equix-localdev-20261006-1")
        r["calibration_digest"] = HC_DIGEST if arm == "hashcash" else EQ_DIGEST
    r.update(extra)
    return r


DEFENSE_OFF_ZERO_COUNTERS = ("phase_a_challenge_required", "phase_a_challenge_issued",
                             "phase_a_issue_send_failures", "phase_a_issue_ambiguous_delivery",
                             "phase_a_capacity_rejections")
TTF_S = 0.04   # F-04: a PoW solve's time to the first solution (row solve_wall_s is 0.05)


def challenged_fields(arm, solver=1):
    """The per-challenge work a challenged client row carries (campaign manifest), and the
    per-worker lists of a PoW solve with ``solver`` workers."""
    if arm == "vdf":
        return {"T": T_PIN, "work_param": T_PIN}
    if arm == "hashcash":
        # C4 (N9): the winner's nonce is in its worker's stride, and the per-worker hashes sum
        # to attempts_total (the keys of the Hashcash backend's _assemble_result)
        return {"work_param": W_PIN, "intended_expected_hashes": H_PIN,
                "attempts_total": 1000 * solver,
                "backend_metrics": {"intended_expected_hashes": H_PIN,
                                    "hashes_attempted_per_worker": [1000] * solver,
                                    "time_to_first_solution_s": TTF_S,
                                    "nonce_start": 0, "stride": solver, "winner_worker": 0,
                                    "pow_nonce_hex": f"{7 * solver:016x}"}}
    return {"work_param": W_PIN, "backend_metrics": {"effort": E_PIN,
                                                     "nonces_tried_per_worker": [3] * solver,
                                                     "time_to_first_solution_s": TTF_S}}


# --- F-18: observed workers and CPUs of a synthetic run --------------------------------
CPU_MAP = CAMPAIGN["cpu_map"]
AFFINITY_SCHEMA = "split-client-affinity/1"
DROP = object()


# C4: the containers of the comparison topology besides the hosts (the IX and the routers)
INFRA_CONTAINERS = ("as100rs-ix100-10.100.0.100", "as150brd-router0-10.150.0.254",
                    "as151brd-router0-10.151.0.254", "as152brd-router0-10.152.0.254")


def host_of(proc):
    """The host of a client process: a legit host's process is the host itself, an attacker
    host's are <host>-w<n> (the render's naming, C2)."""
    return proc.rsplit("-w", 1)[0] if "-w" in proc else proc


def node_cpus(k, camp=CAMPAIGN):
    """{host: sorted CPUs} the campaign's cpu_map assigns for k attacker cores (OD-1): the
    server, every legit host and every attacker host."""
    m = seed_arms.campaign_cpu_map(camp, k)
    hosts = seed_arms.campaign_hosts(camp)
    out = {hosts["server"]["name"]: sorted(m["server"])}
    for role in ("legit", "attacker"):
        out.update({h["name"]: sorted(m[h["name"]]) for h in hosts[role]})
    return out


def container_of(host):
    """The seedemu container name of a host ({"name", "asn", "ip"})."""
    return f"as{host['asn']}h-{host['name']}-{host['ip']}"


def cpuset(cpus):
    return str(cpus[0]) if len(cpus) == 1 else f"{cpus[0]}-{cpus[-1]}"


def client_pids(name, solver):
    """(client pid, [worker pid]): legit-1 100/101 and legit-i 100 + 1000(i-1);
    attacker-1-wN 200+10N / 201+10N ... and attacker-a-wN 1000(a-1) above them."""
    host = host_of(name)
    index = int(host.rsplit("-", 1)[1])
    base = (100 if host.startswith("legit") else 200 + 10 * int(name.rsplit("-w", 1)[1])) \
        + 1000 * (index - 1)
    return base, [base + 1 + i for i in range(solver)]


def client_err(name, solver, cpus):
    pid, workers = client_pids(name, solver)
    summary = {"backend": "synthetic", "state": "started", "solver_lifecycle": "persistent",
               "workers": solver, "worker_pids": workers}

    def observed(point):
        return {"schema": AFFINITY_SCHEMA, "point": point, "client": {"pid": pid, "cpus": cpus},
                "workers": [{"pid": w, "cpus": cpus} for w in workers]}
    return (f"LIFECYCLE_START {json.dumps(summary)}\n"
            f"AFFINITY_OBSERVED {json.dumps(observed('start'))}\n"
            f"AFFINITY_OBSERVED {json.dumps(observed('end'))}\n"
            f"LIFECYCLE {json.dumps(dict(summary, state='closed', worker_pids=[]))}\n")


def verdict_fields(arm):
    if arm == "vdf":
        return {"T": T_PIN}
    if arm == "hashcash":       # a PoW verdict carries T=None (src/pow/server.py)
        return {"T": None, "work_param": W_PIN,
                "backend_metrics": {"intended_expected_hashes": H_PIN}}
    return {"T": None, "work_param": W_PIN, "backend_metrics": {"effort": E_PIN}}


def layout(arm, k):
    """(attacker processes, solver workers per process) of the campaign's worker policy."""
    spec = CAMPAIGN["workers"]["vdf" if arm == "vdf" else "pow"]
    return tuple(k if v == "k" else v for v in (spec["attacker_processes"],
                                                 spec["attacker_solver_workers"]))


# --- F-21: the CPU topology snapshot of a synthetic run ---------------------------------
TOPO_SCHEMA = "cpu-topology/2"          # OD-14: the frequency settings
SIX_CORES = [(0, c, [c]) for c in range(6)]
SMT_4C8T = [(0, c, [c, c + 4]) for c in range(4)]


def topo_snapshot(cores, *, online=None, cpuset=None, numa="single", hypervisor=False):
    """A cpu-topology/2 snapshot built here, independently of cpu_topology.py."""
    all_cpus = sorted(c for _p, _c, s in cores for c in s)
    online = sorted(online if online is not None else all_cpus)
    return {"schema": TOPO_SCHEMA, "online": online,
            "cpus": {str(c): {"package": p, "die": None, "core_id": ci, "siblings": sorted(s),
                              "scaling_driver": "intel_pstate",
                              "scaling_governor": "performance", "cpuinfo_max_freq": 4100000}
                     for p, ci, s in cores for c in s if c in online},
            "numa_nodes": None if numa is None else {"0": online} if numa == "single"
            else {str(n): sorted(v) for n, v in numa.items()},
            "cpuset_effective": sorted(cpuset if cpuset is not None else online),
            "hypervisor": hypervisor,
            "turbo": {"intel_pstate_no_turbo": 0, "cpufreq_boost": None}}


def topo_sha(snap):
    return hashlib.sha256(json.dumps(snap, sort_keys=True, separators=(",", ":"))
                          .encode()).hexdigest()


def topology_items(snap, **over):
    items = {"topology_schema": TOPO_SCHEMA, "topology_sha256": topo_sha(snap),
             "topology_policy": "distinct-physical-cores",
             "topology_allow_smt_siblings": "False",
             "topology_require_single_numa_node": "True", "topology_root": "/",
             "topology_smt_shared": "none", "topology_hypervisor": str(snap["hypervisor"])}
    items.update(over)
    return items


# seed_arms.git_provenance's status_sha256 of a clean tree (an empty git status --porcelain)
CLEAN_STATUS_SHA256 = hashlib.sha256(b"").hexdigest()

# C4: the server's streamed records (--record-lists off), in the server's column order
START_COLUMNS = ["schema_version", "connection_id", "Timestamp", "DateTime", "IP", "SeqNum",
                 "connection_classification", "Suspicious", "Escalation", "Challenge_T"]
END_COLUMNS = ["schema_version", "connection_id", "Timestamp", "DateTime", "IP", "SeqNum",
               "connection_classification", "Status", "Suspicious", "Escalation",
               "CalculationDuration_sec", "VerificationDuration_sec", "Challenge_T",
               "ActiveNow", "ChallengeGenDuration_sec"]


def verdict_row(arm, r, ip, connection_id, ts):
    """The verdict row of a Phase B connection: a complete vdf-verdict v1 row (run-local,
    F-03) or the PoW fields, valid for a redeemed request and invalid otherwise."""
    valid = r["outcome"] == "completed_redeemed"
    if arm == "vdf":
        return {"schema_family": "vdf-verdict", "schema_version": 1, "run_id": RUN_ID,
                "ts": ts, "ts_utc": utc(ts), "handle_digest": r["handle_digest"],
                "result": "valid" if valid else "invalid", "verify_duration_ms": 1.0,
                "T": T_PIN, "reason": "ok" if valid else "proof_invalid", "escalation": None,
                "ip": ip, "selector_mode": "stateless", "connection_id": connection_id,
                "verification": "passed" if valid else "failed",
                "failure_category": None if valid else "verification",
                "params_sha256": vsr.PINNED_PARAMS_SHA256, "modulus_bits": 2048}
    return {"handle_digest": r["handle_digest"], "result": "valid" if valid else "invalid",
            "run_id": RUN_ID, "params_sha256": vsr.PINNED_PARAMS_SHA256, "ip": ip,
            **verdict_fields(arm)}


def server_streams(arm, clients, host_list):
    """What the server writes for ``clients`` ({process: rows}), per IP (C4): a Phase A
    connection per row and a Phase B connection for a row that opened one, as start and end
    stream rows, issuance lines and verdict rows. A host's arrivals are its processes' rows
    in turn, spread over [T0+3, T0+9 - 3 ms]; the first start is T0+3 and the last end T0+9
    exactly (the memory window, F-20). A client row gets the matching issue_ts_wall,
    terminal_ts_wall and total_duration_s unless it carries its own."""
    ip_of = {h["name"]: h["ip"] for role in ("legit", "attacker") for h in host_list[role]}
    by_host = {}
    for name, rows in clients.items():
        by_host.setdefault(host_of(name), []).append(rows)
    starts, ends, log, verdicts = [], [], [], []
    work, unit = (T_PIN, "T") if arm == "vdf" else (W_PIN, "work_param")
    span = 6.0 - 0.003
    cid = 0
    for host, lists in by_host.items():
        order = [rows[i] for i in range(max(map(len, lists), default=0))
                 for rows in lists if i < len(rows)]
        ip = ip_of.get(host, "10.0.0.1")
        for j, r in enumerate(order):
            t = T0 + 3 + span * j / max(len(order) - 1, 1)
            challenged = r.get("handle_digest") is not None
            phase_b = r.get("phase_b_open_ts") is not None
            starts.append([2, cid, t, "", ip, "", "pending", "", "", ""])
            ends.append([2, cid, t + (0.001 if phase_b else 0.003), "", ip, j + 1, "phase_a",
                         "Challenged" if challenged else "Access Granted", str(challenged),
                         1 if challenged else 0, 0.0001, 0.0, work if challenged else 0, 0,
                         0.0001 if challenged else ""])
            if challenged:
                log.append(f"2026-10-06 17:00:00,000 - INFO - Phase A issued: handle_digest="
                           f"{r['handle_digest']} {unit}={work} ip={ip} escalation=1")
            cid += 1
            if phase_b:
                starts.append([2, cid, t + 0.002, "", ip, "", "pending", "", "", ""])
                ends.append([2, cid, t + 0.003, "", ip, "", "phase_b", "Phase-B", "", "",
                             0.0001, 0.001, "", 0, ""])
                verdicts.append(verdict_row(arm, r, ip, cid, t + 0.002))
                cid += 1
            r.setdefault("issue_ts_wall", t)
            r.setdefault("total_duration_s", (r.get("solve_wall_s") or 0) + 0.01
                         if challenged else 0.002)
            # T1-K1: the client's wall-clock span covers the request's duration
            r.setdefault("terminal_ts_wall", r["issue_ts_wall"] + r["total_duration_s"] + 0.001)
    if ends:
        latest = max(range(len(ends)), key=lambda i: ends[i][2])
        ends[latest][2] = T0 + 9
    return {"starts": starts, "ends": ends, "log": "".join(line + "\n" for line in log),
            "verdicts": verdicts}


def make_run(tmp_path, arm="vdf", scenario="attack", legit=None, attackers=None,
             manifest=None, term=None, samples=None, metrics_extra=None, verdict_patch=None,
             k=1, topology=None, run_idx=1, calibration=None, defense="on", hosts=None,
             campaign_edit=None):
    """``manifest`` overrides run_manifest.txt entries; a value of None removes the key.
    ``verdict_patch`` updates the first verdict row. ``k`` is the attacker core count.
    ``calibration``: keyword arguments of calibration_fixture.build (O-11/O-12): the run is
    bound to a scratch calibration set of its own topology unless a part is made wrong.

    C4: ``legit`` is legit-1's rows or {legit host: rows}; ``attackers`` is {process:
    rows}, an attacker host's processes named <host>-w<n>. ``hosts`` = (L, A) builds the
    hosts of a campaign manifest edited by multi_host_campaign, then by ``campaign_edit``
    (a function editing the manifest dict in place). The server's start and end
    streams, issuance lines and verdict rows are per IP, inside [T0+3, T0+9], and agree with
    the client rows and with the rate rule: the first arrival of an IP is never challenged
    at max_conn 1, so a host's default first legit row is a grant."""
    rd = tmp_path / "run"
    for sub in ("clients", "ctrl", "server_logs"):
        (rd / sub).mkdir(parents=True, exist_ok=True)
    processes, solver = layout(arm, k)
    # O-11/O-12: a scratch calibration set (records with this run's topology, their frozen
    # rows, the campaign manifest pinning them, a passing calibration check) bound to the run
    cal_kw = dict(calibration or {})
    cal_kw.setdefault("opt_in", (manifest or {}).get("virtualized_host_opt_in") or "False")
    edited = hosts is not None or campaign_edit is not None
    if edited:
        def edit(data):
            if hosts is not None:
                multi_host_campaign(data, *hosts)
            if campaign_edit is not None:
                campaign_edit(data)
        cal_kw["campaign_edit"] = edit
    elif vsr.CAMPAIGN_MANIFEST_PATH != DEFAULT_CAMPAIGN_MANIFEST_PATH and \
            pathlib.Path(vsr.CAMPAIGN_MANIFEST_PATH).is_file():
        # a test validates against its own campaign manifest: the check ran under it
        cal_kw.setdefault("calcheck_campaign_sha", hashlib.sha256(
            pathlib.Path(vsr.CAMPAIGN_MANIFEST_PATH).read_bytes()).hexdigest())
    cal = calibration_fixture.build(tmp_path / "repo", topology if topology is not None
                                    else topo_snapshot(SIX_CORES), **cal_kw)
    if edited or vsr.CAMPAIGN_MANIFEST_PATH == DEFAULT_CAMPAIGN_MANIFEST_PATH:
        vsr.CAMPAIGN_MANIFEST_PATH = str(cal["campaign_path"])
    # the manifest the run was rendered under: the canonical one, or its edit (a test may
    # validate the run against another manifest, vsr.CAMPAIGN_MANIFEST_PATH)
    camp = json.loads(cal["campaign_path"].read_text()) if edited else CAMPAIGN
    host_list = seed_arms.campaign_hosts(camp)
    server_host = host_list["server"]
    legit_hosts = [h["name"] for h in host_list["legit"]]
    # D-A3: a defense-off run grants every request without a challenge
    served = "completed_granted" if defense == "off" else "completed_redeemed"

    def default_legit():
        first = "completed_granted"         # an IP's first arrival is never challenged
        return [row(arm, first if i == 0 else served, i=i) for i in range(LEGIT_N)]
    if not isinstance(legit, dict):
        legit = {legit_hosts[0]: legit if legit is not None else default_legit()}
    # the manifest's host order, as the render names its clients (C2)
    legit = {**{h: legit[h] if h in legit else default_legit() for h in legit_hosts}, **legit}
    if attackers is None:
        attackers = {} if scenario == "baseline" else {
            f"{h['name']}-w{w}": [row(arm, served, i=i) for i in range(ATTACKER_N)]
            for h in host_list["attacker"] for w in range(1, processes + 1)}
    clients = {**legit, **attackers}
    cpus = node_cpus(k, camp)
    n = 0
    v11 = seed_arms.evidence_v11(camp)          # C5: client run ids from manifest v11
    for name, rows in clients.items():
        s = 1 if name in legit else solver
        pid, _workers = client_pids(name, s)
        for r in rows:
            r.setdefault("pow_solver_workers", s)
            r.setdefault("process_id", pid)
            r.setdefault("run_id", RUN_ID if v11 else "")
            if r["outcome"] in ("completed_redeemed", "completed_denied") or r["handle_digest"]:
                r["handle_digest"] = r["handle_digest"] or f"{n:016x}"
                n += 1
                for key, value in challenged_fields(arm, s).items():
                    r.setdefault(key, value)
                r.setdefault("workers_requested", s)
                r.setdefault("workers_effective", s)
    for r in (r for rows in clients.values() for r in rows):
        for a, old in (("hashcash", HC_DIGEST), ("equix", EQ_DIGEST)):
            if r.get("calibration_digest") == old:
                r["calibration_digest"] = cal["records"][a]["digest"]
    streams = server_streams(arm, clients, host_list)
    for name, rows in clients.items():
        s = 1 if name in legit else solver
        (rd / "clients" / f"{name}.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in rows))
        (rd / "clients" / f"{name}.err").write_text(client_err(name, s, cpus[host_of(name)]))
        (rd / "ctrl" / f"{name}.exit").write_text("0\n")
    (rd / "ctrl" / "server.exit").write_text("0\n")
    (rd / "nodes").mkdir(exist_ok=True)
    # C5: every node's hostname (its host's name from manifest v11, as pinned) and a client
    # node's source address toward the server (node_info --route-to)
    ips = {h["name"]: h["ip"] for role in ("legit", "attacker") for h in host_list[role]}
    for node, c in cpus.items():
        facts = {"node": node, "pycryptodome": "3.22.0", "sched_getaffinity": c,
                 "cgroup_cpuset_cpus_effective": cpuset(c), "unreadable": [],
                 "hostname": node if v11 else hashlib.sha256(node.encode()).hexdigest()[:12]}
        if node in ips:
            facts.update(route_to=server_host["ip"], source_ip_to_server=ips[node])
        (rd / "nodes" / f"{node}.json").write_text(json.dumps(facts))
    cpu_map = seed_arms.campaign_cpu_map(camp, k)
    (rd / "ctrl" / "server.affinity").write_text(
        f"Cpus_allowed_list:\t{seed_arms.cpuset_text(cpu_map['server'])}\n")
    # C3/C4: the monitor observes every container's cgroup cpuset
    every_host = [server_host] + host_list["legit"] + host_list["attacker"]
    containers = {container_of(h): cpuset(cpus[h["name"]]) for h in every_host}
    containers.update({c: seed_arms.cpuset_text(cpu_map["infra"]) for c in INFRA_CONTAINERS})
    (rd / "docker-stats.csv.meta.json").write_text(json.dumps(
        {"schema": "seed-cgroup-monitor/1", "affinity": sorted(cpu_map["monitor"]),
         "containers": {c: {"id": hashlib.sha256(c.encode()).hexdigest(), "cgroup": f"/{c}",
                            "cpuset_effective": s} for c, s in containers.items()}}))
    scopes = seed_arms.campaign_scopes(arm=arm, calcheck=False, defense=defense)
    m = {e["run_manifest_key"]: str(e["value"]) for e in CAMPAIGN["pinned"].values()
         if e["scope"] in scopes}
    host_seeds = seed_arms.campaign_host_seeds(camp, run_idx, processes)

    def seed_of(proc):
        seeds = host_seeds.get(host_of(proc))
        if not isinstance(seeds, list):
            return seeds
        w = int(proc.rsplit("-w", 1)[1])
        return seeds[w - 1] if w <= len(seeds) else None
    first_attackers = [c for c in attackers if host_of(c) == host_list["attacker"][0]["name"]]
    m.update({"comparison": "1", "arm": arm, "base_t": "5000", "run_id": RUN_ID,
              "scenario": scenario, "experiment": "seed-comparison", "run_stamp": "20261006T170000Z",
              "params_sha256": vsr.PINNED_PARAMS_SHA256, "git_head": cal["git_head"],
              "git_dirty": "False", "git_status_sha256": CLEAN_STATUS_SHA256,
              "foundation_commit": cal["foundation"],
              # CAL-5: the driver's record of the same state after teardown
              "git_head_after_teardown": cal["git_head"], "git_dirty_after_teardown": "False",
              "git_status_sha256_after_teardown": CLEAN_STATUS_SHA256,
              "count_based": "True",
              "legit_count": str(len(legit[legit_hosts[0]])),
              "attacker_count": str(len(next(iter(attackers.values()), []))),
              "expected_clients": ",".join(clients), "ctrl_dir": "x/ctrl",
              "verdict_evidence": "run-local" if arm == "vdf" else "pow-legacy",
              "monitor_interval_s": "1", "attacker_k": str(k),
              "attacker_cores": seed_arms.campaign_all_attacker_cpus(camp, k),
              "attacker_workers": str(processes), "attacker_solver_workers": str(solver),
              "run_idx": str(run_idx),
              "legit_seed_base": str(SEEDS["seed_base"] * run_idx),
              "attacker_seed_base": str(SEEDS["seed_base"] * run_idx + SEEDS["attacker_offset"]),
              "legit_seed": str(SEEDS["seed_base"] * run_idx + SEEDS["legit_offset"]),
              "attacker_seeds": ",".join(
                  str(SEEDS["seed_base"] * run_idx + SEEDS["attacker_offset"] + w)
                  for w in range(1, len(first_attackers) + 1)),
              "campaign_manifest_schema": f"{CAMPAIGN['schema']}/{CAMPAIGN['schema_version']}",
              "campaign_manifest_version": str(camp["manifest_version"]),
              "campaign_id": CAMPAIGN["campaign_id"],
              "campaign_manifest_path": CAMPAIGN_REL,
              "campaign_manifest_sha256": CAMPAIGN_SHA,
              "campaign_profile": "campaign", "virtualized_host_policy": "refuse",
              "virtualized_host_opt_in": "False", "driver_affinity": "0-5",
              "server_args": server_args(arm, defense)})
    # C2: the hosts, every client's host and seed, the resolved cpu_map and its sha256
    m.update((key, str(value)) for key, value in seed_arms.campaign_host_items(
        camp, k, [(proc, host_of(proc), seed_of(proc)) for proc in clients]))
    for c in list(containers):
        m[f"container.{c}.id"] = hashlib.sha256(c.encode()).hexdigest()
        m[f"container.{c}.image"] = "sha256:" + "e" * 64
    for node in cpus:
        m[f"node.{node}.pycryptodome"] = "3.22.0"
    for node, c in cpus.items():
        m[f"node.{node}.cgroup_cpuset_cpus_effective"] = cpuset(c)
    snap = topology if topology is not None else topo_snapshot(SIX_CORES)
    (rd / "topology.json").write_text(json.dumps(snap, indent=1))
    m.update(topology_items(snap))
    # P-B11: the run's kernel and CPU microcode, as the scratch calibration check recorded them
    m.update(kernel_release=cal["kernel_release"], cpu_microcode=cal["cpu_microcode"])
    vsr.CALIBRATION_ROOT = str(tmp_path / "repo")
    m["campaign_manifest_sha256"] = cal["campaign_sha256"]
    m["host_fingerprint"] = cal["host_fingerprint"]          # F-02: recorded at render
    m["host_fingerprint_source"] = "socket.gethostname"
    if "calcheck_rel" in cal:
        m["calcheck_run_dir"] = cal["calcheck_rel"]
    if arm == "hashcash":
        m.update(pow_calibration_file=HC_REL,
                 pow_calibration_sha256=cal["records"]["hashcash"]["sha256"],
                 pow_calibration_id=CAMPAIGN["arms"]["hashcash"]["calibration_id"],
                 pow_frozen_md=CAMPAIGN["arms"]["hashcash"]["frozen_md"])
    if arm == "equix":
        m.update(pow_calibration_file=EQ_REL,
                 pow_calibration_sha256=cal["records"]["equix"]["sha256"],
                 pow_calibration_id=CAMPAIGN["arms"]["equix"]["calibration_id"],
                 pow_frozen_md=CAMPAIGN["arms"]["equix"]["frozen_md"],
                 libequix_sha256=LIBEQUIX, hashx_mode="compiled")
        for node in cpus:
            m[f"node.{node}.libequix_sha256"] = LIBEQUIX
    if scenario == "baseline":
        m["expected_connections"] = "6"
    for key, value in (manifest or {}).items():
        if value is None:
            m.pop(key, None)
        else:
            m[key] = value
    (rd / "run_manifest.txt").write_text("".join(f"{k}={v}\n" for k, v in m.items()))
    rows_all = [r for rows in clients.values() for r in rows]
    attempts = sum(1 for r in rows_all if r["phase_b_open_ts"] is not None)
    successes = sum(1 for r in rows_all if r["outcome"] == "completed_redeemed")
    completed = sum(1 + (r["phase_b_open_ts"] is not None) for r in rows_all)
    template = VDF_TERM if arm == "vdf" else POW_TERM
    (rd / "server.log").write_text("[*] Server listening\n" + (term or template.format(
        c=completed)) + "\n")
    final = {"phase_b_attempts": attempts, "phase_b_successes": successes,
             "phase_b_failures": attempts - successes}
    first = {"phase_b_attempts": 0, "phase_b_successes": 0, "phase_b_failures": 0}
    if defense == "off":
        # D-A3: the server's Phase A counters of a run that never challenged
        zero = dict.fromkeys(DEFENSE_OFF_ZERO_COUNTERS, 0)
        first.update(zero, phase_a_attempts=0, phase_a_unchallenged_grants=0)
        final.update(zero, phase_a_attempts=len(rows_all),
                     phase_a_unchallenged_grants=len(rows_all))
    final.update(metrics_extra or {})
    with open(rd / "metrics.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, ["ts_wall", *final])
        w.writeheader()
        w.writerow({"ts_wall": T0 + 5, **first})
        w.writerow({"ts_wall": T0 + 10, **final})
    verdicts = streams["verdicts"]
    if verdict_patch and verdicts:
        verdicts[0].update(verdict_patch)
    (rd / "phase_b_verdicts.jsonl").write_text("".join(json.dumps(v) + "\n" for v in verdicts))
    # C4: the streamed records of every connection (--record-lists off), per IP; F-20: the
    # first start (T0+3) opens and the last end (T0+9) closes the memory window
    with open(rd / "server_logs" / "connections_start.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(START_COLUMNS)
        w.writerows(streams["starts"])
    with open(rd / "server_logs" / "connections_end_sorted.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(END_COLUMNS)
        w.writerows(streams["ends"])
    (rd / "server_logs" / "dos_detection.log").write_text(streams["log"])
    # samples from T0-6 (a settled pre-load baseline, F-20) to T0+12;
    # (index, t, cpu, memory_current[, anon[, file]])
    samples = samples if samples is not None else [
        (i + 1, T0 - 6 + i, 1000 * i, 4096) for i in range(19)]
    with open(rd / "docker-stats.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(vsr_columns())
        for sample in samples:
            idx, t, cpu, mem = sample[:4]
            anon = sample[4] if len(sample) > 4 else 4096
            file_bytes = sample[5] if len(sample) > 5 else 1
            mono = sample[6] if len(sample) > 6 else int(t * 1e9)
            w.writerow([idx, mono, utc(t), SERVER, cpu, cpu, 0, 0, mem, mem, anon,
                        file_bytes, 2])
        # §12 item 5: every client host container's usage on the same ticks (none used)
        for h in host_list["legit"] + host_list["attacker"]:
            for sample in samples:
                idx, t = sample[:2]
                mono = sample[6] if len(sample) > 6 else int(t * 1e9)
                w.writerow([idx, mono, utc(t), container_of(h), 0, 0, 0, 0, 4096, 4096, 4096,
                            1, 2])
    # C3: the monitor's per-CPU /proc/stat rows on the same ticks, every online cpu idle, so
    # a default run's interference is measured (§12 item 5)
    online = snap.get("online") if isinstance(snap, dict) else None
    with open(rd / "cpu-stats.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(CPU_STAT_COLUMNS)
        for n, sample in enumerate(samples):
            idx, t = sample[:2]
            mono = sample[6] if len(sample) > 6 else int(t * 1e9)
            for cpu in online if isinstance(online, list) else []:
                w.writerow([idx, mono, utc(t), cpu, 0, 0, 0, 100 * n, 0, 0, 0, 0, 0, 0])
    return rd


def vsr_columns():
    return ["sample_index", "monotonic_ns", "timestamp_utc", "container", "cpu_usage_usec",
            "cpu_user_usec", "cpu_system_usec", "nr_throttled", "memory_current_bytes",
            "memory_peak_bytes", "anon_bytes", "file_bytes", "pids"]


def codes(out):
    return {v["reason_code"] for v in out["void_reasons"]}


@pytest.mark.parametrize("arm", ["vdf", "hashcash", "equix"])
def test_a_consistent_attack_run_is_valid(tmp_path, arm):
    out = vsr.validate(str(make_run(tmp_path, arm)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["liveness"] == {"attacker_phase_a_issued": ATTACKER_N,
                                         "legit_completed": LEGIT_N}
    assert out["report"]["reconciliation"]["status"] == "passed"


def test_both_termination_formats_are_parsed(tmp_path):
    pow_out = vsr.validate(str(make_run(tmp_path / "p", "hashcash")), "attack")
    assert pow_out["report"]["termination"]["exit"] == "0"
    assert "failure" not in pow_out["report"]["termination"]
    vdf_out = vsr.validate(str(make_run(tmp_path / "v", "vdf")), "attack")
    assert vdf_out["report"]["termination"]["failure"] == "none"
    broken = make_run(tmp_path / "b", "vdf", term=POW_TERM.format(c=14))
    assert "TERMINATION_FORMAT" in codes(vsr.validate(str(broken), "attack"))


def test_a_slowed_attacker_is_valid_and_its_shortfall_is_reported(tmp_path):
    attackers = {"attacker-1-w1": [row("hashcash", i=i) for i in range(ATTACKER_N - 2)] +
                 [row("hashcash", "abandoned_deadline", i=i, digest=f"ab{i:014x}",
                      censoring_class="deadline_censored") for i in range(2)]}
    out = vsr.validate(str(make_run(tmp_path, "hashcash", attackers=attackers)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["attacker_shortfall"]["attacker-1-w1"] == {
        "requested": ATTACKER_N, "rows": ATTACKER_N, "redeemed": ATTACKER_N - 2, "shortfall": 2}


def test_a_baseline_that_misses_its_target_is_void(tmp_path):
    term = ("[*] TERMINATION reason=idle target_reached=False completed=5 expected=6 "
            "drained=0/0 output=complete failure=none exit=3")
    out = vsr.validate(str(make_run(tmp_path, "vdf", "baseline", term=term)), "baseline")
    assert {"BASELINE_TARGET_NOT_REACHED", "TERMINATION_EXIT"} <= codes(out)


def test_a_baseline_that_reaches_its_target_has_no_baseline_void(tmp_path):
    """The baseline rule itself passes; the run is still VOID because the campaign manifest
    covers attack runs only (pinned.scenario, F-01)."""
    term = ("[*] TERMINATION reason=target target_reached=True completed=6 expected=6 "
            "drained=0/0 output=complete failure=none exit=0")
    out = vsr.validate(str(make_run(tmp_path, "vdf", "baseline", term=term)), "baseline")
    # Part B item 7 (A): exactly the four consequences of an attack-only campaign -- scenario,
    # attacker count, expected clients and attacker seeds of a legit-only run -- and no other
    # void reason, so any other defect of a baseline run still fails this test
    got = sorted((v["reason_code"], str(v["detail"]).split(" ", 1)[0].split("=", 1)[0])
                 for v in out["void_reasons"])
    assert got == [("CAMPAIGN_FIELD_MISMATCH", "pinned.attacker_count"),
                   ("CAMPAIGN_FIELD_MISMATCH", "pinned.scenario"),
                   ("CAMPAIGN_SEEDS", "attacker_seeds"),
                   ("CAMPAIGN_WORKERS", "expected_clients")], out["void_reasons"]


def test_a_missing_monitor_sample_is_void(tmp_path):
    samples = [(i + 1, T0 + i, 1000 * i, 4096) for i in range(13) if i != 6]
    out = vsr.validate(str(make_run(tmp_path, samples=samples)), "attack")
    assert "MONITOR_GAP" in codes(out)


def test_a_record_that_is_not_frozen_is_void(tmp_path):
    other = HC_REL.replace("-20261006-1", "-20260101-1")     # a record no FROZEN.md lists
    record = json.loads((PROJECT_ROOT / HC_REL).read_text())
    record["calibration_id"] = pathlib.PurePosixPath(other).stem
    raw = json.dumps(record).encode()
    rd = make_run(tmp_path, "hashcash",
                  manifest={"pow_calibration_file": other,
                            "pow_calibration_sha256": hashlib.sha256(raw).hexdigest()})
    (tmp_path / "repo" / other).write_bytes(raw)
    assert "RECORD_NOT_FROZEN" in codes(vsr.validate(str(rd), "attack"))


@pytest.mark.parametrize("term,code", [
    (VDF_TERM.format(c=14).replace("failure=none", "failure=verdict"), "TERMINATION_FAILURE"),
    (VDF_TERM.format(c=14).replace("exit=0", "exit=3"), "TERMINATION_EXIT"),
    (VDF_TERM.format(c=14).replace("output=complete", "output=incomplete"),
     "TERMINATION_OUTPUT"),
    (VDF_TERM.format(c=14).replace("drained=0/0", "drained=1/2"), "TERMINATION_DRAIN"),
    (VDF_TERM.format(c=14) + "\n" + VDF_TERM.format(c=14), "TERMINATION_COUNT"),
    ("Traceback (most recent call last):\n" + VDF_TERM.format(c=14), "SERVER_LOG_ERROR"),
])
def test_server_termination_defects_are_void(tmp_path, term, code):
    assert code in codes(vsr.validate(str(make_run(tmp_path, term=term)), "attack"))


def test_the_observed_server_exit_status_must_be_zero(tmp_path):
    rd = make_run(tmp_path)
    (rd / "ctrl" / "server.exit").write_text("143\n")
    assert "SERVER_PROCESS_EXIT" in codes(vsr.validate(str(rd), "attack"))


@pytest.mark.parametrize("outcome,censoring", [("connection_refused", None),
                                               ("error", "worker_error"),
                                               ("calibration_mismatch", "configuration_error")])
def test_an_infrastructure_outcome_is_void(tmp_path, outcome, censoring):
    attackers = {"attacker-1-w1": [row("vdf", i=i) for i in range(3)] +
                 [row("vdf", outcome, censoring_class=censoring)]}
    out = vsr.validate(str(make_run(tmp_path, attackers=attackers)), "attack")
    assert "CLIENT_INFRASTRUCTURE_OUTCOME" in codes(out)


def test_legit_denials_only_are_reported_and_stay_in_fpr_b(tmp_path):
    """F-08 (quick audit 2026-11-08): a defended run whose legit requests were all denied is
    no longer VOID LIVENESS; it stays VALID with FPR-B = 1.0 and is flagged
    (tests/readiness/test_qa03_f08_validator_fixes.py has the rest)."""
    legit = [row("vdf", "completed_denied", i=i) for i in range(LEGIT_N)]
    out = vsr.validate(str(make_run(tmp_path, legit=legit)), "attack")
    assert codes(out) == set()
    assert out["report"]["client_outcomes"]["legit-1"] == {"completed_denied": LEGIT_N}
    assert "LEGIT_ZERO_COMPLETIONS" in {f["code"] for f in out["report"]["flags"]}


def test_a_client_that_never_started_is_void(tmp_path):
    rd = make_run(tmp_path)
    (rd / "clients" / "attacker-1-w1.jsonl").unlink()
    assert "CLIENT_NEVER_STARTED" in codes(vsr.validate(str(rd), "attack"))


def test_a_short_client_is_void(tmp_path):
    # Part B item 7 (B): fewer rows than its --count (the short direction, as originally)
    rows = [row("vdf", i=i) for i in range(ATTACKER_N - 1)]
    rd = make_run(tmp_path, attackers={"attacker-1-w1": rows},
                  manifest={"attacker_count": str(ATTACKER_N)})    # the pinned --count
    out = vsr.validate(str(rd), "attack")
    assert "CAMPAIGN_FIELD_MISMATCH" not in codes(out), out["void_reasons"]
    assert void_names(out, "CLIENT_ROW_COUNT", f"{ATTACKER_N - 1} rows, --count {ATTACKER_N}"), \
        out["void_reasons"]


def test_a_long_client_is_void(tmp_path):
    rows = [row("vdf", i=i) for i in range(ATTACKER_N + 1)]
    rd = make_run(tmp_path, attackers={"attacker-1-w1": rows},
                  manifest={"attacker_count": str(ATTACKER_N)})    # the pinned --count
    out = vsr.validate(str(rd), "attack")
    assert "CAMPAIGN_FIELD_MISMATCH" not in codes(out), out["void_reasons"]
    assert void_names(out, "CLIENT_ROW_COUNT", f"{ATTACKER_N + 1} rows, --count {ATTACKER_N}"), \
        out["void_reasons"]


def test_a_bad_client_exit_status_is_void(tmp_path):
    rd = make_run(tmp_path)
    (rd / "ctrl" / "legit-1.exit").write_text("2\n")
    assert "CLIENT_EXIT" in codes(vsr.validate(str(rd), "attack"))


def test_counts_that_do_not_reconcile_are_void(tmp_path):
    rd = make_run(tmp_path, metrics_extra={"phase_b_successes": 6, "phase_b_failures": 1})
    assert "CLIENT_SERVER_COUNT_MISMATCH" in codes(vsr.validate(str(rd), "attack"))


@pytest.mark.parametrize("manifest,code", [
    ({"git_dirty": "True"}, "GIT_DIRTY"),
    ({"params_sha256": "0" * 64}, "PARAMS_SHA256"),
    ({"base_t": "10400"}, "BASE_T"),
    ({"node.attacker-1.pycryptodome": "3.21.0"}, "NODE_PYCRYPTODOME"),
    ({"comparison": "0"}, "NOT_COMPARISON"),
])
def test_provenance_defects_are_void(tmp_path, manifest, code):
    assert code in codes(vsr.validate(str(make_run(tmp_path, manifest=manifest)), "attack"))


def test_a_zero_memory_sample_is_void(tmp_path):
    samples = [(i + 1, T0 + i, 1000 * i, 0 if i == 4 else 4096) for i in range(13)]
    assert "MONITOR_MEMORY_ZERO" in codes(vsr.validate(str(make_run(tmp_path, samples=samples)),
                                                       "attack"))


def test_a_monitor_that_starts_after_the_first_connection_is_void(tmp_path):
    samples = [(i + 1, T0 + 3 + i, 1000 * i, 4096) for i in range(10)]
    assert "MONITOR_COVERAGE_START" in codes(
        vsr.validate(str(make_run(tmp_path, samples=samples)), "attack"))


def test_a_monitor_that_stops_before_the_final_snapshot_is_void(tmp_path):
    samples = [(i + 1, T0 + i, 1000 * i, 4096) for i in range(8)]
    assert "MONITOR_COVERAGE_END" in codes(
        vsr.validate(str(make_run(tmp_path, samples=samples)), "attack"))


def test_an_equix_run_with_another_library_is_void(tmp_path):
    rd = make_run(tmp_path, "equix", manifest={"node.attacker-1.libequix_sha256": "0" * 64})
    assert "NODE_LIBEQUIX" in codes(vsr.validate(str(rd), "attack"))


def test_a_client_row_naming_another_digest_is_void(tmp_path):
    attackers = {"attacker-1-w1": [row("hashcash", i=i) for i in range(3)] +
                 [row("hashcash", calibration_digest="f" * 32)]}
    rd = make_run(tmp_path, "hashcash", attackers=attackers)
    assert "CLIENT_RECORD" in codes(vsr.validate(str(rd), "attack"))


def run_cli(*args):
    """validate_seed_run.main in a subprocess, reading the calibration set and campaign
    manifest this test's make_run built (O-11/O-12: never the repository's records)."""
    code = (f"import sys; sys.path.insert(0, {str(SEED_DIR / 'validation')!r}); import validate_seed_run as v; "
            f"v.CALIBRATION_ROOT = {vsr.CALIBRATION_ROOT!r}; "
            f"v.CAMPAIGN_MANIFEST_PATH = {vsr.CAMPAIGN_MANIFEST_PATH!r}; "
            f"sys.exit(v.main(sys.argv[1:]))")
    return subprocess.run([sys.executable, "-c", code, *map(str, args)], capture_output=True,
                          text=True, timeout=120)


def test_the_command_line_exit_status(tmp_path):
    good = make_run(tmp_path / "g")
    bad = make_run(tmp_path / "b", manifest={"git_dirty": "True"})
    for rd, code in ((good, 0), (bad, 1)):
        r = run_cli(rd, "--scenario", "attack")
        assert r.returncode == code, r.stderr
        assert json.loads(r.stdout)["schema"] == "seed-validation/3"


# --- F-01: the campaign manifest ---------------------------------------------------------

def details(out, code):
    return [v["detail"] for v in out["void_reasons"] if v["reason_code"] == code]


def void_names(out, code, text):
    """True when a VOID of ``code`` names ``text`` in its detail."""
    return any(text in str(d) for d in details(out, code))


def first_challenged(rows):
    return next(r for r in rows if r["outcome"] == "completed_redeemed")


@pytest.mark.parametrize("key,value,field", [
    ("growth_model", "logistic", "pinned.growth_model"),
    ("growth_model", "", "pinned.growth_model"),
    ("growth_model", "None", "pinned.growth_model"),
    ("epoch_duration", "6", "pinned.epoch_duration"),
    ("decay_interval", "30", "pinned.decay_interval"),
    ("phase_b_delay", "0.5", "pinned.phase_b_delay"),
    ("solve_timeout", "60.0", "pinned.solve_timeout"),
    ("legit_interval", "10.0", "pinned.legit_interval"),
    ("attacker_interval", "0.1", "pinned.attacker_interval"),
    ("randomness", "0.5", "pinned.randomness"),
    ("selector_mode", "stateful", "pinned.selector_mode"),
    ("pending_ttl", "16", "pinned.pending_ttl"),
    ("client_binding", "subnet", "pinned.client_binding"),
    ("monitor_interval_s", "0.2", "pinned.monitor_interval_s"),
    ("monitor_core", "2", "pinned.monitor_core"),
    ("base_t", "5000.0", "pinned.base_t"),
    ("base_t", "05000", "pinned.base_t"),
    ("base_t", "12363", "pinned.base_t"),
    ("bgp_warmup_sec", "0", "pinned.bgp_warmup_sec"),
    ("count_based", "False", "pinned.count_based"),
])
def test_a_run_whose_recorded_campaign_value_differs_is_void(tmp_path, key, value, field):
    out = vsr.validate(str(make_run(tmp_path, manifest={key: value})), "attack")
    assert void_names(out, "CAMPAIGN_FIELD_MISMATCH", field), out["void_reasons"]


@pytest.mark.parametrize("key", ["growth_model", "decay_interval", "epoch_duration",
                                 "pending_ttl", "metrics_interval", "client_binding",
                                 "solve_timeout", "phase_b_delay", "scenario"])
def test_a_missing_pinned_value_is_void_and_never_taken_from_a_default(tmp_path, key):
    out = vsr.validate(str(make_run(tmp_path, manifest={key: None})), "attack")
    assert void_names(out, "CAMPAIGN_FIELD_MISSING", key), out["void_reasons"]


def test_a_missing_arm_is_void_not_read_as_vdf(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, manifest={"arm": None})), "attack")
    assert void_names(out, "CAMPAIGN_FIELD_MISSING", "arm"), out["void_reasons"]


@pytest.mark.parametrize("key,code", [
    ("campaign_manifest_schema", "CAMPAIGN_MANIFEST_SCHEMA"),
    ("campaign_manifest_version", "CAMPAIGN_FIELD_MISSING"),
    ("campaign_id", "CAMPAIGN_FIELD_MISSING"),
    ("campaign_manifest_sha256", "CAMPAIGN_FIELD_MISSING"),
])
def test_a_run_without_the_campaign_manifest_identity_is_void(tmp_path, key, code):
    out = vsr.validate(str(make_run(tmp_path, manifest={key: None})), "attack")
    assert code in codes(out), out["void_reasons"]


@pytest.mark.parametrize("key,value,code", [
    ("campaign_manifest_schema", "seed-campaign-manifest/0", "CAMPAIGN_MANIFEST_SCHEMA"),
    ("campaign_manifest_version", "0", "CAMPAIGN_MANIFEST_VERSION"),
    ("campaign_id", "another-campaign", "CAMPAIGN_MANIFEST_ID"),
    ("campaign_manifest_sha256", "0" * 64, "CAMPAIGN_MANIFEST_DIGEST"),
    ("campaign_manifest_path", "elsewhere/campaign_manifest.json", "CAMPAIGN_MANIFEST_PATH"),
])
def test_a_run_made_under_another_campaign_manifest_is_void(tmp_path, key, value, code):
    """The recorded identity is compared with the manifest of this checkout, whose sha256
    the validator recomputes; a stored digest is never trusted."""
    out = vsr.validate(str(make_run(tmp_path, manifest={key: value})), "attack")
    assert code in codes(out), out["void_reasons"]


def test_a_run_from_before_the_campaign_manifest_is_void_with_a_schema_message(tmp_path):
    identity = {k: None for k in ("campaign_manifest_schema", "campaign_manifest_version",
                                  "campaign_id", "campaign_manifest_path",
                                  "campaign_manifest_sha256")}
    out = vsr.validate(str(make_run(tmp_path, manifest=identity)), "attack")
    assert any("predates the campaign manifest" in str(d)
               for d in details(out, "CAMPAIGN_MANIFEST_SCHEMA")), out["void_reasons"]


def test_a_duplicated_manifest_key_is_void(tmp_path):
    rd = make_run(tmp_path)
    with open(rd / "run_manifest.txt", "a") as fh:
        fh.write("growth_model=logistic\n")
    out = vsr.validate(str(rd), "attack")
    assert void_names(out, "MANIFEST_DUPLICATE_KEY", "growth_model"), out["void_reasons"]


@pytest.mark.parametrize("arm", ["vdf", "hashcash", "equix"])
def test_cosmetic_fields_do_not_invalidate(tmp_path, arm):
    rd = make_run(tmp_path, arm, manifest={"experiment": "another-batch-label",
                                           "run_stamp": "20991231T235959Z",
                                           "git_branch": "some-branch"})
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


def test_one_vdf_client_row_issued_above_base_t_is_void(tmp_path):
    rows = [row("vdf", i=i) for i in range(ATTACKER_N)]
    rows[3]["T"] = 12363
    out = vsr.validate(str(make_run(tmp_path, attackers={"attacker-1-w1": rows})), "attack")
    assert void_names(out, "EFFECTIVE_T", "12363"), out["void_reasons"]


def test_a_vdf_client_row_without_its_t_is_void(tmp_path):
    rows = [row("vdf", i=i) for i in range(ATTACKER_N)]
    rows[3]["T"] = None
    out = vsr.validate(str(make_run(tmp_path, attackers={"attacker-1-w1": rows})), "attack")
    assert "EFFECTIVE_T" in codes(out), out["void_reasons"]


def test_a_vdf_verdict_issued_above_base_t_is_void(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, verdict_patch={"T": 12363})), "attack")
    assert void_names(out, "EFFECTIVE_T", "12363"), out["void_reasons"]


@pytest.mark.parametrize("arm", ["hashcash", "equix"])
def test_a_pow_client_row_at_another_work_level_is_void(tmp_path, arm):
    rows = [row(arm, i=i) for i in range(ATTACKER_N)]
    rows[7]["work_param"] = 12363
    out = vsr.validate(str(make_run(tmp_path, arm, attackers={"attacker-1-w1": rows})), "attack")
    assert void_names(out, "EFFECTIVE_W", "12363"), out["void_reasons"]


@pytest.mark.parametrize("arm", ["hashcash", "equix"])
def test_a_pow_client_row_without_its_work_level_is_void(tmp_path, arm):
    rows = [row(arm, i=i) for i in range(ATTACKER_N)]
    rows[7]["work_param"] = None
    out = vsr.validate(str(make_run(tmp_path, arm, attackers={"attacker-1-w1": rows})), "attack")
    assert "EFFECTIVE_W" in codes(out), out["void_reasons"]


@pytest.mark.parametrize("arm", ["hashcash", "equix"])
def test_a_pow_verdict_at_another_work_level_is_void(tmp_path, arm):
    out = vsr.validate(str(make_run(tmp_path, arm, verdict_patch={"work_param": 12363})),
                       "attack")
    assert void_names(out, "EFFECTIVE_W", "12363"), out["void_reasons"]


def test_a_hashcash_row_at_another_difficulty_is_void(tmp_path):
    rows = [row("hashcash", i=i) for i in range(ATTACKER_N)]
    rows[5]["intended_expected_hashes"] = H_PIN + 1
    rows[5]["backend_metrics"] = {"intended_expected_hashes": H_PIN + 1}
    out = vsr.validate(str(make_run(tmp_path, "hashcash", attackers={"attacker-1-w1": rows})),
                       "attack")
    assert void_names(out, "EFFECTIVE_H", str(H_PIN + 1)), out["void_reasons"]


def test_a_hashcash_verdict_at_another_difficulty_is_void(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, "hashcash", verdict_patch={
        "backend_metrics": {"intended_expected_hashes": H_PIN + 1}})), "attack")
    assert void_names(out, "EFFECTIVE_H", str(H_PIN + 1)), out["void_reasons"]


def test_an_equix_row_at_another_effort_is_void(tmp_path):
    rows = [row("equix", i=i) for i in range(ATTACKER_N)]
    rows[5]["backend_metrics"] = {"effort": E_PIN + 1}
    out = vsr.validate(str(make_run(tmp_path, "equix", attackers={"attacker-1-w1": rows})),
                       "attack")
    assert void_names(out, "EFFECTIVE_E", str(E_PIN + 1)), out["void_reasons"]


def test_an_equix_row_without_its_effort_is_void(tmp_path):
    rows = [row("equix", i=i) for i in range(ATTACKER_N)]
    rows[5]["backend_metrics"] = {}
    out = vsr.validate(str(make_run(tmp_path, "equix", attackers={"attacker-1-w1": rows})),
                       "attack")
    assert "EFFECTIVE_E" in codes(out), out["void_reasons"]


def test_an_equix_verdict_at_another_effort_is_void(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, "equix", verdict_patch={
        "backend_metrics": {"effort": E_PIN + 1}})), "attack")
    assert void_names(out, "EFFECTIVE_E", str(E_PIN + 1)), out["void_reasons"]


@pytest.mark.parametrize("arm,manifest,text", [
    ("vdf", {"attacker_k": "3"}, "attacker_k"),
    ("vdf", {"attacker_k": "4", "attacker_cores": "2-5"}, "attacker_workers"),
    ("hashcash", {"attacker_k": "4", "attacker_cores": "2-5", "attacker_solver_workers": "2"},
     "attacker_solver_workers"),
    ("vdf", {"attacker_workers": "2"}, "attacker_workers"),
    ("vdf", {"expected_clients": "legit-1"}, "expected_clients"),
    ("vdf", {"attacker_cores": "2-3"}, "attacker_cores"),
    ("vdf", {"attacker_k": None}, "attacker_k"),
])
def test_a_worker_layout_other_than_the_campaign_is_void(tmp_path, arm, manifest, text):
    out = vsr.validate(str(make_run(tmp_path, arm, manifest=manifest)), "attack")
    assert void_names(out, "CAMPAIGN_WORKERS", text), out["void_reasons"]


@pytest.mark.parametrize("manifest,text", [
    ({"legit_seed": str(SEEDS["seed_base"] + SEEDS["legit_offset"] + 1)}, "legit_seed"),
    ({"attacker_seeds": str(SEEDS["seed_base"] + SEEDS["attacker_offset"] + 2)}, "attacker_seeds"),
    ({"attacker_seed_base": str(SEEDS["seed_base"] + SEEDS["attacker_offset"] + 1)},
     "attacker_seed_base"),
    ({"legit_seed_base": "0"}, "legit_seed_base"),
    ({"run_idx": "2"}, "legit_seed"),
    ({"legit_seed": None}, "legit_seed"),
])
def test_a_seed_other_than_the_campaign_seed_policy_is_void(tmp_path, manifest, text):
    out = vsr.validate(str(make_run(tmp_path, manifest=manifest)), "attack")
    assert void_names(out, "CAMPAIGN_SEEDS", text), out["void_reasons"]


@pytest.mark.parametrize("arm,manifest,text", [
    ("hashcash", {"pow_calibration_id": "hashcash-localdev-20260918-2"}, "calibration_id"),
    ("equix", {"hashx_mode": "interpreted"}, "hashx_mode"),
    ("equix", {"libequix_sha256": "0" * 64}, "libequix_sha256"),
    ("hashcash", {"pow_calibration_sha256": "0" * 64}, "record_sha256"),
])
def test_a_record_other_than_the_campaign_record_is_void(tmp_path, arm, manifest, text):
    out = vsr.validate(str(make_run(tmp_path, arm, manifest=manifest)), "attack")
    assert void_names(out, "CAMPAIGN_RECORD", text), out["void_reasons"]


def test_an_arm_outside_the_campaign_is_void(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, manifest={"arm": "scrypt"})), "attack")
    assert void_names(out, "CAMPAIGN_ARM", "scrypt"), out["void_reasons"]


@pytest.mark.parametrize("arm,k", [("vdf", 1), ("vdf", 2), ("vdf", 4), ("hashcash", 1),
                                   ("hashcash", 4), ("equix", 2), ("equix", 4)])
def test_a_conformant_run_is_valid_for_every_campaign_layout(tmp_path, arm, k):
    out = vsr.validate(str(make_run(tmp_path, arm, k=k)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


@pytest.mark.parametrize("key", sorted(PINNED))
def test_every_pinned_value_is_compared_and_a_bad_one_never_crashes(tmp_path, key):
    out = vsr.validate(str(make_run(tmp_path, manifest={key: "MUTATED"})), "attack")
    assert void_names(out, "CAMPAIGN_FIELD_MISMATCH", key), out["void_reasons"]


@pytest.mark.parametrize("key,value", [
    ("base_t", "+5000"), ("base_t", " 5000"), ("base_t", "5_000"),
    ("legit_interval", "2"), ("legit_interval", "2.00"), ("phase_b_delay", "-0.0"),
    ("phase_b_delay", "0"), ("count_based", "true"), ("attacker_abandon", "false"),
])
def test_a_non_canonical_spelling_of_a_pinned_value_is_void(tmp_path, key, value):
    out = vsr.validate(str(make_run(tmp_path, manifest={key: value})), "attack")
    assert void_names(out, "CAMPAIGN_FIELD_MISMATCH", key), out["void_reasons"]


@pytest.mark.parametrize("line", ["base_t=5000", "base_t=10400"])
def test_a_later_duplicate_key_is_void_even_when_identical(tmp_path, line):
    rd = make_run(tmp_path)
    with open(rd / "run_manifest.txt", "a") as fh:
        fh.write(line + "\n")
    out = vsr.validate(str(rd), "attack")
    assert void_names(out, "MANIFEST_DUPLICATE_KEY", "base_t"), out["void_reasons"]


def test_an_earlier_duplicate_key_is_void(tmp_path):
    rd = make_run(tmp_path)
    text = (rd / "run_manifest.txt").read_text()
    (rd / "run_manifest.txt").write_text("growth_model=logistic\n" + text)
    out = vsr.validate(str(rd), "attack")
    assert void_names(out, "MANIFEST_DUPLICATE_KEY", "growth_model"), out["void_reasons"]


def test_reordered_manifest_lines_and_records_stay_valid(tmp_path):
    import random
    rd = make_run(tmp_path, k=2)
    for rel in ("run_manifest.txt", "clients/attacker-1-w1.jsonl", "clients/legit-1.jsonl",
                "phase_b_verdicts.jsonl"):
        lines = (rd / rel).read_text().splitlines()
        random.Random(7).shuffle(lines)
        (rd / rel).write_text("".join(line + "\n" for line in lines))
    with open(rd / "run_manifest.txt", "a") as fh:
        fh.write("note=unrelated\n")
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


def test_a_canonical_manifest_edited_after_the_run_voids_it(tmp_path, monkeypatch):
    """The validator recomputes the sha256 of this checkout's manifest; the run's stored
    digest (of the manifest it was rendered under) no longer matches."""
    edited = tmp_path / "campaign_manifest.json"
    edited.write_bytes(CAMPAIGN_FIXTURE.read_bytes().replace(
        b'"constant"', b'"logistic"', 1))
    monkeypatch.setattr(vsr, "CAMPAIGN_MANIFEST_PATH", str(edited))
    out = vsr.validate(str(make_run(tmp_path)), "attack")
    assert "CAMPAIGN_MANIFEST_DIGEST" in codes(out), out["void_reasons"]


def test_a_missing_canonical_manifest_voids_the_run_without_a_crash(tmp_path, monkeypatch):
    monkeypatch.setattr(vsr, "CAMPAIGN_MANIFEST_PATH", str(tmp_path / "absent.json"))
    out = vsr.validate(str(make_run(tmp_path)), "attack")
    assert "CAMPAIGN_MANIFEST_UNREADABLE" in codes(out), out["void_reasons"]


@pytest.mark.parametrize("arm,field,value,code", [
    ("vdf", "T", "5000", "EFFECTIVE_T"),
    ("vdf", "T", 5000.0, "EFFECTIVE_T"),
    ("vdf", "T", 10000, "EFFECTIVE_T"),          # the params file's line 3 would show here
    ("vdf", "work_param", 12363, "EFFECTIVE_T"),
    ("hashcash", "work_param", 5000.0, "EFFECTIVE_W"),
    ("hashcash", "intended_expected_hashes", 49588.0, "EFFECTIVE_H"),
    ("hashcash", "backend_metrics", {}, "EFFECTIVE_H"),
    ("hashcash", "backend_metrics", {"intended_expected_hashes": "49588"}, "EFFECTIVE_H"),
    ("equix", "backend_metrics", {"effort": True}, "EFFECTIVE_E"),
    ("equix", "backend_metrics", {"effort": 13.0}, "EFFECTIVE_E"),
])
def test_effective_work_is_typed_and_never_defaulted(tmp_path, arm, field, value, code):
    rows = [row(arm, i=i) for i in range(ATTACKER_N)]
    rows[0][field] = value
    out = vsr.validate(str(make_run(tmp_path, arm, attackers={"attacker-1-w1": rows})),
                       "attack")
    assert code in codes(out), out["void_reasons"]


def _two_arm_time_bounded_campaign():
    """A schema-7 campaign manifest with the arms vdf and equix only (as v13 is)."""
    return {"schema_version": 7, "t_levels": {"L0": 10000},
            "arms": {"vdf": {}, "equix": {"effort_by_level": {"L0": 12}}}}


@pytest.mark.parametrize("arm,rows,verdict,want", [
    ("vdf", {"T": 10000, "work_param": 10000}, {"T": 10000}, []),
    ("vdf", {"T": 5000, "work_param": 10000}, {"T": 10000}, ["EFFECTIVE_T"]),
    ("equix", {"arm": "pow", "work_param": 10000, "backend_metrics": {"effort": 12}},
     {"work_param": 10000, "backend_metrics": {"effort": 12}}, []),
    ("equix", {"arm": "pow", "work_param": 10000, "backend_metrics": {"effort": 13}},
     {"work_param": 10000, "backend_metrics": {"effort": 12}}, ["EFFECTIVE_E"]),
    ("equix", {"arm": "pow", "work_param": 10000, "backend_metrics": {"effort": 12}},
     {"work_param": 10000, "backend_metrics": {"effort": 13}}, ["EFFECTIVE_E"]),
])
def test_effective_work_under_a_manifest_without_a_hashcash_arm(tmp_path, arm, rows, verdict,
                                                                want):
    """Smoke job 660 (2026-11-12): manifest v13 has no hashcash arm, and looking its H up for
    every run raised KeyError, so no run got a validation.json. Only the run's own arm is
    looked up, and its pinned work is still checked."""
    assert seed_arms.time_bounded_campaign(_two_arm_time_bounded_campaign())
    v = vsr.Validation(str(tmp_path), "attack")
    (tmp_path / "phase_b_verdicts.jsonl").write_text(
        json.dumps(dict(verdict, handle_digest="ab", result="valid")) + "\n")
    records = {"legit-1": ("legit", [dict(rows, handle_digest="ab", request_id=1,
                                          outcome="completed_redeemed")])}
    vsr._effective_work(v, _two_arm_time_bounded_campaign(), arm, records, "L0")
    assert sorted({x["reason_code"] for x in v.voids}) == want, v.voids


def test_effective_work_still_needs_the_arm_of_a_hashcash_run(tmp_path):
    """A hashcash run under a manifest without that arm is not silently accepted."""
    with pytest.raises(KeyError):
        vsr._effective_work(vsr.Validation(str(tmp_path), "attack"), _two_arm_time_bounded_campaign(),
                            "hashcash", {}, "L0")


@pytest.mark.parametrize("arm,manifest,text", [
    ("vdf", {"attacker_k": "5"}, "attacker_k"),
    ("hashcash", {"attacker_k": "x"}, "attacker_k"),
])
def test_an_attacker_k_outside_the_campaign_is_void(tmp_path, arm, manifest, text):
    out = vsr.validate(str(make_run(tmp_path, arm, manifest=manifest)), "attack")
    assert void_names(out, "CAMPAIGN_WORKERS", text), out["void_reasons"]


def test_a_vdf_run_with_fewer_attacker_processes_than_k_is_void(tmp_path):
    attackers = {f"attacker-1-w{w}": [row("vdf", i=i) for i in range(ATTACKER_N)]
                 for w in (1, 2, 3)}
    out = vsr.validate(str(make_run(tmp_path, k=4, attackers=attackers)), "attack")
    assert void_names(out, "CAMPAIGN_WORKERS", "expected_clients"), out["void_reasons"]


@pytest.mark.parametrize("manifest", [{"attacker_seeds": "12002,12001"},
                                      {"attacker_seeds": "12001"},
                                      {"run_idx": "x"}])
def test_a_seed_list_off_the_policy_is_void(tmp_path, manifest):
    out = vsr.validate(str(make_run(tmp_path, k=2, manifest=manifest)), "attack")
    assert "CAMPAIGN_SEEDS" in codes(out), out["void_reasons"]


def test_a_pow_run_whose_rows_are_vdf_rows_is_void(tmp_path):
    rows = [dict(row("hashcash", i=i), arm="vdf") for i in range(ATTACKER_N)]
    out = vsr.validate(str(make_run(tmp_path, "hashcash", attackers={"attacker-1-w1": rows})),
                       "attack")
    assert "CLIENT_ARM" in codes(out), out["void_reasons"]


@pytest.mark.parametrize("arm", ["hashcash", "equix"])
def test_a_vdf_only_value_recorded_on_a_pow_run_is_void(tmp_path, arm):
    out = vsr.validate(str(make_run(tmp_path, arm, manifest={"pending_ttl": "15"})), "attack")
    assert void_names(out, "CAMPAIGN_FIELD_MISMATCH", "pending_ttl"), out["void_reasons"]


def test_a_vdf_run_without_its_vdf_only_value_is_void(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, manifest={"pending_ttl": None})), "attack")
    assert void_names(out, "CAMPAIGN_FIELD_MISSING", "pending_ttl"), out["void_reasons"]


def test_the_pinned_h_and_e_are_the_frozen_records_values():
    hashcash = json.loads((PROJECT_ROOT / HC_REL).read_text())
    validation = hashcash["measurement"]["d1"]["validation"]
    assert (validation["W"], validation["intended_expected_hashes"]) == (W_PIN, H_PIN)
    equix = json.loads((PROJECT_ROOT / EQ_REL).read_text())
    assert equix["measurement"]["equal_time"]["chosen_effort"] == E_PIN
    assert equix["backend_payload"]["library"]["so_sha256"] == \
        CAMPAIGN["arms"]["equix"]["libequix_sha256"]


# --- F-18: worker counts and CPU affinity, requested vs observed -----------------------

def read_rows(rd, name):
    return [json.loads(line) for line in
            (rd / "clients" / f"{name}.jsonl").read_text().splitlines()]


def write_rows(rd, name, rows):
    (rd / "clients" / f"{name}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


def rewrite_err(rd, name, tag, fn, point=None):
    """Applies ``fn`` to every ``tag`` record (of ``point``) in clients/<name>.err; ``fn``
    returns the new object, or None to drop the line."""
    path = rd / "clients" / f"{name}.err"
    out = []
    for line in path.read_text().splitlines():
        head, _, body = line.partition(" ")
        if head == tag:
            obj = json.loads(body)
            if point is None or obj.get("point") == point:
                obj = fn(obj)
                if obj is None:
                    continue
                line = f"{tag} {json.dumps(obj)}"
        out.append(line)
    path.write_text("".join(line + "\n" for line in out))


def append_err(rd, name, line):
    path = rd / "clients" / f"{name}.err"
    path.write_text(path.read_text() + line + "\n")


def patch_node(rd, node, **facts):
    path = rd / "nodes" / f"{node}.json"
    data = json.loads(path.read_text())
    for key, value in facts.items():
        if value is DROP:
            data.pop(key, None)
        else:
            data[key] = value
    path.write_text(json.dumps(data))


def workers_fn(fn):
    def apply(obj):
        obj["workers"] = fn(obj["workers"])
        return obj
    return apply


def void_of(rd, code, text, profile="campaign"):
    out = vsr.validate(str(rd), "attack", profile=profile)
    assert out["structured_status"] == "RUN_VOID", out
    assert void_names(out, code, text), out["void_reasons"]
    return out


@pytest.mark.parametrize("arm,k", [("vdf", 1), ("vdf", 4), ("hashcash", 2), ("equix", 4)])
def test_observed_workers_and_cpus_equal_to_the_campaign_are_valid(tmp_path, arm, k):
    out = vsr.validate(str(make_run(tmp_path, arm, k=k)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


def test_the_audit_f18_copy_is_void(tmp_path):
    """The audit's copy: attacker cpuset reduced to one core and workers_effective 1 on the
    redeemed rows. It validated RUN_VALID before F-18."""
    rd = make_run(tmp_path, "equix", k=4,
                  manifest={"node.attacker-1.cgroup_cpuset_cpus_effective": "2"})
    patch_node(rd, "attacker-1", cgroup_cpuset_cpus_effective="2", sched_getaffinity=[2])
    rows = read_rows(rd, "attacker-1-w1")
    for r in rows[1:]:
        r["workers_effective"] = 1
    write_rows(rd, "attacker-1-w1", rows)
    out = void_of(rd, "AFFINITY_MISMATCH", "attacker-1")
    assert void_names(out, "WORKER_COUNT", "attacker-1-w1"), out["void_reasons"]


def test_a_manifest_cpuset_that_disagrees_with_the_node_facts_is_void(tmp_path):
    void_of(make_run(tmp_path, "hashcash", k=2,
                     manifest={"node.attacker-1.cgroup_cpuset_cpus_effective": "2"}),
            "AFFINITY_MISMATCH", "attacker-1")


@pytest.mark.parametrize("field,value", [
    ("workers_effective", 1), ("workers_requested", 1), ("pow_solver_workers", 1),
    ("workers_effective", True), ("workers_effective", "2"), ("workers_effective", 2.0),
    ("workers_effective", None),
])
def test_a_row_with_another_worker_count_is_void(tmp_path, field, value):
    rows = [row("hashcash", i=i) for i in range(ATTACKER_N)]
    rows[7][field] = value
    rd = make_run(tmp_path, "hashcash", k=2, attackers={"attacker-1-w1": rows})
    out = void_of(rd, "WORKER_COUNT", "attacker-1-w1")
    assert void_names(out, "WORKER_COUNT", field), out["void_reasons"]


def test_a_redeemed_row_without_its_worker_count_is_void(tmp_path):
    rd = make_run(tmp_path, "hashcash", k=2)
    rows = read_rows(rd, "attacker-1-w1")
    del rows[3]["workers_effective"]
    write_rows(rd, "attacker-1-w1", rows)
    void_of(rd, "WORKER_COUNT", "workers_effective")


@pytest.mark.parametrize("arm,key", [("hashcash", "hashes_attempted_per_worker"),
                                     ("equix", "nonces_tried_per_worker")])
def test_a_per_worker_metric_of_another_length_is_void(tmp_path, arm, key):
    rows = [row(arm, i=i) for i in range(ATTACKER_N)]
    rows[2]["backend_metrics"] = dict(challenged_fields(arm, 2)["backend_metrics"], **{key: [9]})
    rd = make_run(tmp_path, arm, k=2, attackers={"attacker-1-w1": rows})
    void_of(rd, "WORKER_COUNT", key)


@pytest.mark.parametrize("arm,k,name,patch,code", [
    ("hashcash", 2, "attacker-1-w1", {"workers": 1}, "WORKER_COUNT"),
    ("vdf", 2, "attacker-1-w2", {"workers": 2}, "WORKER_COUNT"),
    ("hashcash", 2, "attacker-1-w1", {"worker_pids": [211, 212, 213]}, "WORKER_COUNT"),
    ("hashcash", 2, "attacker-1-w1", {"worker_pids": [211, 211]}, "WORKER_RECORDS"),
    ("hashcash", 2, "attacker-1-w1", {"worker_pids": DROP}, "WORKER_RECORDS"),
    ("hashcash", 2, "attacker-1-w1", {"solver_lifecycle": "per-challenge"}, "WORKER_LIFECYCLE"),
])
def test_lifecycle_start_defects_are_void(tmp_path, arm, k, name, patch, code):
    rd = make_run(tmp_path, arm, k=k)

    def fn(obj):
        for key, value in patch.items():
            if value is DROP:
                obj.pop(key, None)
            else:
                obj[key] = value
        return obj
    rewrite_err(rd, name, "LIFECYCLE_START", fn)
    void_of(rd, code, name)


def test_a_client_without_lifecycle_start_is_void(tmp_path):
    rd = make_run(tmp_path)
    rewrite_err(rd, "legit-1", "LIFECYCLE_START", lambda o: None)
    void_of(rd, "WORKER_RECORDS", "legit-1")


def test_two_lifecycle_start_lines_are_void(tmp_path):
    rd = make_run(tmp_path)
    append_err(rd, "attacker-1-w1",
               (rd / "clients" / "attacker-1-w1.err").read_text().splitlines()[0])
    void_of(rd, "WORKER_RECORDS", "attacker-1-w1")


@pytest.mark.parametrize("fn,text", [
    (lambda ws: ws + [{"pid": 999, "cpus": [2, 3]}], "999"),          # extra worker
    (lambda ws: ws[:1], "212"),                                         # missing worker
    (lambda ws: ws + ws[:1], "211"),                                    # duplicate worker
    (lambda ws: [dict(ws[0], pid=210)] + ws[1:], "210"),                # worker == client pid
])
def test_an_observed_worker_set_other_than_lifecycle_start_is_void(tmp_path, fn, text):
    rd = make_run(tmp_path, "hashcash", k=2)
    rewrite_err(rd, "attacker-1-w1", "AFFINITY_OBSERVED", workers_fn(fn), point="start")
    out = void_of(rd, "WORKER_RECORDS", "attacker-1-w1")
    assert void_names(out, "WORKER_RECORDS", text), out["void_reasons"]


def test_duplicate_start_observations_are_void(tmp_path):
    rd = make_run(tmp_path)
    start = [line for line in (rd / "clients" / "legit-1.err").read_text().splitlines()
             if '"point": "start"' in line][0]
    append_err(rd, "legit-1", start)
    void_of(rd, "WORKER_RECORDS", "AFFINITY_OBSERVED")


@pytest.mark.parametrize("point", ["start", "end"])
def test_a_missing_observation_is_unobserved(tmp_path, point):
    rd = make_run(tmp_path)
    rewrite_err(rd, "attacker-1-w1", "AFFINITY_OBSERVED", lambda o: None, point=point)
    void_of(rd, "AFFINITY_UNOBSERVED", point)


@pytest.mark.parametrize("line", [
    "AFFINITY_OBSERVED {not json", "AFFINITY_OBSERVED [1, 2]",
    'AFFINITY_OBSERVED {"schema": "other/1", "point": "start"}',
    'AFFINITY_OBSERVED {"schema": "split-client-affinity/1", "point": "middle"}',
])
def test_a_malformed_observation_is_unobserved_not_a_crash(tmp_path, line):
    rd = make_run(tmp_path)
    rewrite_err(rd, "legit-1", "AFFINITY_OBSERVED", lambda o: None, point="start")
    append_err(rd, "legit-1", line)
    void_of(rd, "AFFINITY_UNOBSERVED", "legit-1")


@pytest.mark.parametrize("cpus", [None, ["1"], [True], [], [1, 1], "1"])
def test_client_cpus_that_are_not_a_list_of_cpu_numbers_are_unobserved(tmp_path, cpus):
    rd = make_run(tmp_path)
    rewrite_err(rd, "legit-1", "AFFINITY_OBSERVED",
                lambda o: dict(o, client=dict(o["client"], cpus=cpus)), point="start")
    void_of(rd, "AFFINITY_UNOBSERVED", "legit-1")


def test_a_worker_whose_cpus_are_null_is_unobserved_and_named(tmp_path):
    rd = make_run(tmp_path, "hashcash", k=2)
    rewrite_err(rd, "attacker-1-w1", "AFFINITY_OBSERVED",
                workers_fn(lambda ws: [dict(ws[0], cpus=None)] + ws[1:]), point="start")
    void_of(rd, "AFFINITY_UNOBSERVED", "worker 211")


def test_a_worker_on_another_cpu_is_void_and_named(tmp_path):
    rd = make_run(tmp_path, "hashcash", k=2)
    rewrite_err(rd, "attacker-1-w1", "AFFINITY_OBSERVED",
                workers_fn(lambda ws: [dict(ws[0], cpus=[3])] + ws[1:]), point="start")
    void_of(rd, "AFFINITY_MISMATCH", "worker 211")


def test_a_legit_client_on_the_server_core_is_void(tmp_path):
    rd = make_run(tmp_path)
    rewrite_err(rd, "legit-1", "AFFINITY_OBSERVED",
                lambda o: dict(o, client=dict(o["client"], cpus=[0])))
    void_of(rd, "AFFINITY_MISMATCH", "legit-1")


def test_rows_of_a_process_other_than_the_observed_client_are_void(tmp_path):
    rd = make_run(tmp_path)
    rows = read_rows(rd, "attacker-1-w1")
    rows[0]["process_id"] = 4242
    write_rows(rd, "attacker-1-w1", rows)
    void_of(rd, "WORKER_RECORDS", "4242")


@pytest.mark.parametrize("end_workers,code", [
    ([{"pid": 211, "cpus": None, "gone": True}, {"pid": 215, "cpus": [2]}], None),
    ([{"pid": 215, "cpus": [3]}], "AFFINITY_MISMATCH"),
    ([{"pid": 211, "cpus": None, "gone": True}], "WORKER_COUNT"),
    ([{"pid": 211, "cpus": None}], "AFFINITY_UNOBSERVED"),
])
def test_a_replaced_vdf_worker_is_observed_at_the_end(tmp_path, end_workers, code):
    rd = make_run(tmp_path, "vdf", k=1)
    rewrite_err(rd, "attacker-1-w1", "AFFINITY_OBSERVED", workers_fn(lambda ws: end_workers),
                point="end")
    out = vsr.validate(str(rd), "attack")
    if code is None:
        assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    else:
        assert void_names(out, code, "attacker-1-w1"), out["void_reasons"]


@pytest.mark.parametrize("facts", [
    {"cgroup_cpuset_cpus_effective": DROP},
    {"cgroup_cpuset_cpus_effective": None},
    {"sched_getaffinity": None},
    {"sched_getaffinity": [2, "3"]},
    {"cgroup_cpuset_cpus_effective": ""},
    {"cgroup_cpuset_cpus_effective": "5-2"},
    {"cgroup_cpuset_cpus_effective": "x"},
])
def test_unobservable_node_cpusets_are_void(tmp_path, facts):
    rd = make_run(tmp_path, "hashcash", k=2)
    patch_node(rd, "attacker-1", **facts)
    void_of(rd, "AFFINITY_UNOBSERVED", "attacker-1")


@pytest.mark.parametrize("value", ["None", None])
def test_a_manifest_node_cpuset_that_was_not_read_is_void(tmp_path, value):
    rd = make_run(tmp_path, manifest={"node.vdf-server.cgroup_cpuset_cpus_effective": value})
    void_of(rd, "AFFINITY_UNOBSERVED", "vdf-server")


def test_a_missing_node_fact_file_is_void(tmp_path):
    rd = make_run(tmp_path)
    (rd / "nodes" / "attacker-1.json").unlink()
    void_of(rd, "AFFINITY_UNOBSERVED", "attacker-1")


def test_node_affinity_that_disagrees_with_its_cgroup_is_void(tmp_path):
    rd = make_run(tmp_path, "hashcash", k=2)
    patch_node(rd, "attacker-1", sched_getaffinity=[2])
    void_of(rd, "AFFINITY_MISMATCH", "attacker-1")


def test_an_attacker_cpuset_wider_than_k_is_void(tmp_path):
    rd = make_run(tmp_path, "hashcash", k=2,
                  manifest={"node.attacker-1.cgroup_cpuset_cpus_effective": "2-4"})
    patch_node(rd, "attacker-1", cgroup_cpuset_cpus_effective="2-4", sched_getaffinity=[2, 3, 4])
    void_of(rd, "AFFINITY_MISMATCH", "attacker-1")


@pytest.mark.parametrize("spelling", ["2-5", "2,3,4,5", "2-3,4-5"])
def test_equivalent_cpuset_spellings_are_valid(tmp_path, spelling):
    rd = make_run(tmp_path, "vdf", k=4,
                  manifest={"node.attacker-1.cgroup_cpuset_cpus_effective": spelling})
    patch_node(rd, "attacker-1", cgroup_cpuset_cpus_effective=spelling)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


def test_an_attacker_on_the_shared_core_is_an_overlap(tmp_path):
    rd = make_run(tmp_path, "hashcash", k=2,
                  manifest={"node.attacker-1.cgroup_cpuset_cpus_effective": "1-2"})
    patch_node(rd, "attacker-1", cgroup_cpuset_cpus_effective="1-2", sched_getaffinity=[1, 2])
    out = void_of(rd, "AFFINITY_OVERLAP", "attacker-1")
    assert "AFFINITY_MISMATCH" in codes(out)


def test_a_server_sharing_a_core_is_an_overlap(tmp_path):
    rd = make_run(tmp_path, manifest={"node.vdf-server.cgroup_cpuset_cpus_effective": "0-1"})
    patch_node(rd, "vdf-server", cgroup_cpuset_cpus_effective="0-1", sched_getaffinity=[0, 1])
    (rd / "ctrl" / "server.affinity").write_text("Cpus_allowed_list:\t0-1\n")
    void_of(rd, "AFFINITY_OVERLAP", "vdf-server")


def test_the_campaign_sharing_of_core_1_is_not_an_overlap(tmp_path):
    out = vsr.validate(str(make_run(tmp_path)), "attack")
    assert "AFFINITY_OVERLAP" not in codes(out), out["void_reasons"]


@pytest.mark.parametrize("text,code", [
    (None, "AFFINITY_UNOBSERVED"), ("", "AFFINITY_UNOBSERVED"),
    ("garbage\n", "AFFINITY_UNOBSERVED"), ("Cpus_allowed_list:\tx\n", "AFFINITY_UNOBSERVED"),
    ("Cpus_allowed_list:\t0\nCpus_allowed_list:\t0\n", "AFFINITY_UNOBSERVED"),
    ("Cpus_allowed_list:\t0-1\n", "AFFINITY_MISMATCH"),
])
def test_server_process_affinity_defects_are_void(tmp_path, text, code):
    rd = make_run(tmp_path)
    path = rd / "ctrl" / "server.affinity"
    if text is None:
        path.unlink()
    else:
        path.write_text(text)
    void_of(rd, code, "server process")


@pytest.mark.parametrize("meta,code", [
    (None, "AFFINITY_UNOBSERVED"), ({"schema": "seed-cgroup-monitor/1"}, "AFFINITY_UNOBSERVED"),
    ({"affinity": [0]}, "AFFINITY_MISMATCH"), ({"affinity": [1, 2]}, "AFFINITY_MISMATCH"),
])
def test_monitor_affinity_defects_are_void(tmp_path, meta, code):
    rd = make_run(tmp_path)
    path = rd / "docker-stats.csv.meta.json"
    if meta is None:
        path.unlink()
    else:
        path.write_text(json.dumps(meta))
    void_of(rd, code, "monitor")


def test_a_client_record_outside_expected_clients_is_void(tmp_path):
    rd = make_run(tmp_path, "hashcash", k=2)
    (rd / "clients" / "attacker-1-w2.jsonl").write_text(
        (rd / "clients" / "attacker-1-w1.jsonl").read_text())
    void_of(rd, "CLIENT_UNEXPECTED", "attacker-1-w2")


@pytest.mark.parametrize("pid", [None, "100", True])
def test_a_client_pid_that_was_not_observed_is_void(tmp_path, pid):
    rd = make_run(tmp_path)
    rewrite_err(rd, "legit-1", "AFFINITY_OBSERVED",
                lambda o: dict(o, client=dict(o["client"], pid=pid)), point="start")
    void_of(rd, "AFFINITY_UNOBSERVED", "client process pid")


def test_a_client_pid_that_changes_between_start_and_end_is_void(tmp_path):
    rd = make_run(tmp_path)
    rewrite_err(rd, "legit-1", "AFFINITY_OBSERVED",
                lambda o: dict(o, client=dict(o["client"], pid=777)), point="end")
    void_of(rd, "WORKER_RECORDS", "777")


def test_a_pow_pool_whose_workers_changed_by_the_end_is_void(tmp_path):
    rd = make_run(tmp_path, "hashcash", k=2)
    rewrite_err(rd, "attacker-1-w1", "AFFINITY_OBSERVED",
                workers_fn(lambda ws: [ws[0], dict(ws[1], pid=299)]), point="end")
    void_of(rd, "WORKER_RECORDS", "299")


@pytest.mark.parametrize("text", ["[1, 2]", "\"facts\"", "null"])
def test_node_facts_that_are_not_an_object_are_unobserved(tmp_path, text):
    rd = make_run(tmp_path)
    (rd / "nodes" / "attacker-1.json").write_text(text)
    void_of(rd, "AFFINITY_UNOBSERVED", "attacker-1")


def test_reordered_stderr_lines_stay_valid(tmp_path):
    import random
    rd = make_run(tmp_path, "hashcash", k=2)
    path = rd / "clients" / "attacker-1-w1.err"
    lines = path.read_text().splitlines()
    random.Random(3).shuffle(lines)
    path.write_text("".join(line + "\n" for line in lines))
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


# --- F-21: the CPU topology snapshot ---------------------------------------------------

def test_a_run_with_its_topology_is_valid_and_reports_it(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, k=4)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    topo = out["report"]["topology"]
    assert topo["sha256"] == topo_sha(topo_snapshot(SIX_CORES))
    assert topo["allow_smt_siblings"] is False and topo["smt_shared"] == []
    assert topo["hypervisor"] is False


def test_a_run_without_its_topology_snapshot_is_void(tmp_path):
    rd = make_run(tmp_path)
    (rd / "topology.json").unlink()
    void_of(rd, "TOPOLOGY_MISSING", "topology.json")


def test_an_edited_topology_snapshot_is_void(tmp_path):
    rd = make_run(tmp_path)
    snap = json.loads((rd / "topology.json").read_text())
    snap["cpus"]["2"]["core_id"] = 9
    (rd / "topology.json").write_text(json.dumps(snap))
    void_of(rd, "TOPOLOGY_DIGEST", "topology_sha256")


def test_a_reserialized_snapshot_with_reordered_keys_stays_valid(tmp_path):
    rd = make_run(tmp_path)
    snap = json.loads((rd / "topology.json").read_text())
    reordered = {k: snap[k] for k in reversed(list(snap))}
    reordered["cpus"] = {c: dict(reversed(list(v.items())))
                         for c, v in reversed(list(snap["cpus"].items()))}
    (rd / "topology.json").write_text(json.dumps(reordered, indent=4))
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


def test_a_snapshot_with_an_extra_key_is_void_even_with_a_matching_digest(tmp_path):
    snap = dict(topo_snapshot(SIX_CORES), comment="hand-made")
    void_of(make_run(tmp_path, topology=snap), "TOPOLOGY_SCHEMA", "comment")


def test_a_snapshot_with_a_duplicate_key_is_void(tmp_path):
    rd = make_run(tmp_path)
    text = (rd / "topology.json").read_text()
    (rd / "topology.json").write_text(text.replace("{", '{"schema": "x", ', 1))
    void_of(rd, "TOPOLOGY_MALFORMED", "duplicate")


def test_a_snapshot_that_is_not_json_is_void(tmp_path):
    rd = make_run(tmp_path)
    (rd / "topology.json").write_text("{not json")
    void_of(rd, "TOPOLOGY_MALFORMED", "topology.json")


def test_a_snapshot_of_another_schema_is_void(tmp_path):
    snap = dict(topo_snapshot(SIX_CORES), schema="cpu-topology/0")
    void_of(make_run(tmp_path, topology=snap, manifest={"topology_schema": "cpu-topology/0"}),
            "TOPOLOGY_SCHEMA", "cpu-topology/0")


def test_a_run_recorded_with_schema_1_is_void(tmp_path):
    """OD-14: a run whose topology check wrote a cpu-topology/1 snapshot (no frequency
    settings) is VOID; it is validated at its own commit (decision log §1, 2026-10-14)."""
    snap = topo_snapshot(SIX_CORES)
    old = {k: v for k, v in snap.items() if k != "turbo"}
    old["schema"] = "cpu-topology/1"
    old["cpus"] = {c: {k: v for k, v in info.items()
                       if k not in ("scaling_driver", "scaling_governor", "cpuinfo_max_freq")}
                   for c, info in snap["cpus"].items()}
    void_of(make_run(tmp_path, topology=old, manifest={"topology_schema": "cpu-topology/1"}),
            "TOPOLOGY_SCHEMA", "cpu-topology/1")


def test_a_topology_read_from_another_root_is_void(tmp_path):
    void_of(make_run(tmp_path, manifest={"topology_root": "/tmp/fake"}),
            "TOPOLOGY_ROOT", "/tmp/fake")


@pytest.mark.parametrize("key", list(topology_items(topo_snapshot(SIX_CORES))))
def test_a_missing_topology_field_is_void(tmp_path, key):
    void_of(make_run(tmp_path, manifest={key: None}), "TOPOLOGY_FIELD_MISSING", key)


@pytest.mark.parametrize("key,value", [
    ("topology_policy", "any"), ("topology_allow_smt_siblings", "True"),
    ("topology_require_single_numa_node", "False"), ("topology_allow_smt_siblings", "false"),
])
def test_recorded_policy_fields_must_equal_the_campaign(tmp_path, key, value):
    void_of(make_run(tmp_path, manifest={key: value}), "TOPOLOGY_POLICY_MISMATCH", key)


def test_a_recorded_hypervisor_flag_must_match_the_snapshot(tmp_path):
    void_of(make_run(tmp_path, manifest={"topology_hypervisor": "True"}),
            "TOPOLOGY_FIELD_MISMATCH", "topology_hypervisor")


def test_an_smt_layout_is_void_by_the_re_run_layout_check(tmp_path):
    rd = make_run(tmp_path, k=4, topology=topo_snapshot(SMT_4C8T))
    out = void_of(rd, "TOPOLOGY_SHARED_PHYSICAL_CORE", "cpu 4")
    assert void_names(out, "TOPOLOGY_SHARED_PHYSICAL_CORE", "siblings 0,4")


def opt_in_campaign(tmp_path, monkeypatch, snap=None):
    # the campaign of the scratch calibration set make_run builds for this snapshot
    cal = calibration_fixture.build(tmp_path / "repo",
                                    snap if snap is not None else topo_snapshot(SIX_CORES))
    data = json.loads(pathlib.Path(cal["campaign_path"]).read_text())
    data["cpu_topology_policy"]["allow_smt_siblings"] = True
    path = tmp_path / "campaign_opt_in.json"
    path.write_text(json.dumps(data, indent=2) + "\n")
    monkeypatch.setattr(vsr, "CAMPAIGN_MANIFEST_PATH", str(path))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def smt_shared_text(snap, k):
    """The topology_smt_shared text of a run of the D-2 layout: per-host roles and the
    manifest's allowed_overlaps (docs/plan_multihost.md C3), restated here."""
    sys.path.insert(0, str(SEED_DIR / "lib"))
    import cpu_topology
    roles = {"server": {0}, "infra": {1}, "monitor": {1}, "legit-1": {1},
             "attacker-1": set(range(2, 2 + k))}
    allowed = {frozenset(pair) for pair in CPU_MAP["allowed_overlaps"]}
    return "; ".join(p["detail"] for p in cpu_topology.smt_shared(snap, roles, allowed)) \
        or "none"


def test_the_opt_in_is_valid_and_surfaced(tmp_path, monkeypatch):
    snap = topo_snapshot(SMT_4C8T)
    digest = opt_in_campaign(tmp_path, monkeypatch, snap)
    rd = make_run(tmp_path, k=4, topology=snap, manifest={
        "campaign_manifest_sha256": digest, "topology_allow_smt_siblings": "True",
        "topology_smt_shared": smt_shared_text(snap, 4)})
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    topo = out["report"]["topology"]
    assert topo["allow_smt_siblings"] is True
    assert any("siblings 0,4" in s for s in topo["smt_shared"])


def test_an_opt_in_campaign_with_a_run_recorded_false_is_void(tmp_path, monkeypatch):
    digest = opt_in_campaign(tmp_path, monkeypatch)
    rd = make_run(tmp_path, k=4, manifest={"campaign_manifest_sha256": digest})
    void_of(rd, "TOPOLOGY_POLICY_MISMATCH", "topology_allow_smt_siblings")


def test_an_opt_in_run_hiding_its_sibling_use_is_void(tmp_path, monkeypatch):
    digest = opt_in_campaign(tmp_path, monkeypatch)
    rd = make_run(tmp_path, k=4, topology=topo_snapshot(SMT_4C8T), manifest={
        "campaign_manifest_sha256": digest, "topology_allow_smt_siblings": "True"})
    void_of(rd, "TOPOLOGY_SMT_SHARED_MISMATCH", "topology_smt_shared")


def test_observed_cpus_outside_the_snapshot_online_set_are_void(tmp_path):
    rd = make_run(tmp_path, k=4, topology=topo_snapshot(SIX_CORES, online=[0, 1, 2, 3]))
    out = void_of(rd, "AFFINITY_OUTSIDE_TOPOLOGY", "attacker-1")
    assert "TOPOLOGY_CPU_OFFLINE" in codes(out)


def test_observed_cpus_outside_the_snapshot_cpuset_are_void(tmp_path):
    rd = make_run(tmp_path, k=4, topology=topo_snapshot(SIX_CORES, cpuset=[0, 1, 2, 3]))
    out = void_of(rd, "AFFINITY_OUTSIDE_TOPOLOGY", "attacker-1")
    assert "TOPOLOGY_CPU_OUTSIDE_CPUSET" in codes(out)


@pytest.mark.parametrize("edit,code", [
    (lambda s: s.update(numa_nodes={"a": s["online"]}), "TOPOLOGY_MALFORMED"),
    (lambda s: s["cpus"]["3"].update(core_id=-1), "TOPOLOGY_MALFORMED"),
    (lambda s: s["cpus"]["3"].update(die=-2), "TOPOLOGY_MALFORMED"),
])
def test_a_snapshot_with_ill_typed_ids_is_void_not_a_crash(tmp_path, edit, code):
    snap = topo_snapshot(SIX_CORES)
    edit(snap)
    void_of(make_run(tmp_path, topology=snap), code, "topology.json")


def test_a_run_whose_attacker_cpus_cannot_be_derived_is_not_layout_checked_silently(tmp_path):
    void_of(make_run(tmp_path, manifest={"attacker_k": "x"}),
            "TOPOLOGY_LAYOUT_UNCHECKED", "attacker_k")


def test_an_internally_inconsistent_snapshot_with_its_digest_is_void(tmp_path):
    snap = topo_snapshot(SIX_CORES)
    snap["cpus"]["2"]["siblings"] = [2, 3]           # cpu3 still lists only itself
    void_of(make_run(tmp_path, topology=snap), "TOPOLOGY_INCONSISTENT", "cpu")


# --- owner decisions D-A1, D-A2, D-A5 (campaign manifest v4): profiles ----------------------

def test_the_fifth_repetition_of_a_campaign_cell_is_valid(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, run_idx=5)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["campaign_profile"] == "campaign"
    assert out["report"]["campaign_eligible"] is True


def test_a_sixth_repetition_is_void(tmp_path):
    void_of(make_run(tmp_path, run_idx=6), "REPETITION_RANGE", "repetitions_per_cell")


def smoke_run(tmp_path, **kw):
    manifest = {"campaign_profile": "smoke", **kw.pop("manifest", {})}
    return make_run(tmp_path, "equix", k=4, manifest=manifest, **kw)


def test_a_smoke_run_is_valid_against_the_smoke_profile_but_never_campaign_data(tmp_path):
    rd = smoke_run(tmp_path)
    out = vsr.validate(str(rd), "attack", profile="smoke")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["campaign_profile"] == "smoke"
    assert out["report"]["campaign_eligible"] is False
    out = vsr.validate(str(rd), "attack")                  # default: campaign data
    assert out["structured_status"] == "RUN_VOID"
    assert "PROFILE_MISMATCH" in codes(out), out["void_reasons"]


def test_a_campaign_run_validated_as_smoke_is_void(tmp_path):
    void_of(make_run(tmp_path), "PROFILE_MISMATCH", "smoke", profile="smoke")


def test_a_smoke_run_outside_its_k_is_void(tmp_path):
    rd = make_run(tmp_path, "equix", k=1, manifest={"campaign_profile": "smoke"})
    void_of(rd, "PROFILE_WORKERS", "attacker_k_allowed", profile="smoke")


def test_a_second_smoke_repetition_is_void(tmp_path):
    void_of(smoke_run(tmp_path, run_idx=2), "REPETITION_RANGE", "repetitions_per_cell",
            profile="smoke")


@pytest.mark.parametrize("manifest,code", [
    ({"campaign_profile": None}, "CAMPAIGN_FIELD_MISSING"),
    ({"campaign_profile": "bogus"}, "PROFILE_MISMATCH"),
    ({"virtualized_host_policy": None}, "CAMPAIGN_FIELD_MISSING"),
    ({"virtualized_host_policy": "allow"}, "VIRTUALIZED_HOST_POLICY"),
    ({"virtualized_host_opt_in": None}, "CAMPAIGN_FIELD_MISSING"),
    ({"virtualized_host_opt_in": "yes"}, "VIRTUALIZED_HOST_POLICY"),
])
def test_profile_fields_must_be_recorded_as_the_manifest_says(tmp_path, manifest, code):
    out = vsr.validate(str(make_run(tmp_path, manifest=manifest)), "attack")
    assert code in codes(out), out["void_reasons"]


@pytest.mark.parametrize("hypervisor", [True, None])
@pytest.mark.parametrize("profile", ["campaign", "smoke"])
def test_a_virtualized_host_without_the_opt_in_is_void(tmp_path, hypervisor, profile):
    snap = topo_snapshot(SIX_CORES, hypervisor=hypervisor)
    manifest = {"campaign_profile": profile}
    rd = make_run(tmp_path, "equix", k=4, topology=snap, manifest=manifest)
    void_of(rd, "VIRTUALIZED_HOST", "ALLOW_VIRTUALIZED_HOST", profile=profile)


def test_a_virtualized_host_with_the_opt_in_is_recorded_and_ineligible(tmp_path):
    snap = topo_snapshot(SIX_CORES, hypervisor=True)
    rd = smoke_run(tmp_path, topology=snap, manifest={"virtualized_host_opt_in": "True"})
    out = vsr.validate(str(rd), "attack", profile="smoke")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["campaign_eligible"] is False
    assert out["report"]["virtualized_host"] == {"hypervisor": True, "opt_in": True,
                                                 "policy": "refuse"}


def test_a_campaign_run_on_an_opted_in_virtualized_host_is_not_campaign_data(tmp_path):
    snap = topo_snapshot(SIX_CORES, hypervisor=True)
    rd = make_run(tmp_path, topology=snap, manifest={"virtualized_host_opt_in": "True"})
    out = vsr.validate(str(rd), "attack")
    assert codes(out) == {"CAMPAIGN_INELIGIBLE"}, out["void_reasons"]
    assert out["report"]["campaign_eligible"] is False


def test_a_run_of_the_previous_manifest_schema_fails_with_a_schema_message(tmp_path):
    rd = make_run(tmp_path, manifest={"campaign_manifest_schema": "seed-campaign-manifest/5"})
    out = vsr.validate(str(rd), "attack")
    (reason,) = [v for v in out["void_reasons"] if v["reason_code"] == "CAMPAIGN_MANIFEST_SCHEMA"]
    assert "seed-campaign-manifest/5" in reason["detail"]
    assert "seed-campaign-manifest/6" in reason["detail"]


def test_the_cli_takes_the_profile(tmp_path):
    rd = smoke_run(tmp_path)
    r = run_cli(rd, "--scenario", "attack", "--profile", "smoke")
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr
    r = run_cli(rd, "--scenario", "attack")
    assert r.returncode == 1 and "PROFILE_MISMATCH" in r.stdout


def test_an_opt_in_recorded_on_bare_metal_is_void(tmp_path):
    """The preflight records an opt-in only on a virtualized host; one on bare metal is a
    hand-edited or foreign record."""
    void_of(make_run(tmp_path, manifest={"virtualized_host_opt_in": "True"}),
            "VIRTUALIZED_HOST_POLICY", "reports no hypervisor")


def test_without_a_usable_snapshot_the_recorded_hypervisor_flag_still_counts(tmp_path):
    rd = make_run(tmp_path, manifest={"topology_hypervisor": "True"})
    (rd / "topology.json").unlink()
    out = vsr.validate(str(rd), "attack")
    assert {"TOPOLOGY_MISSING", "VIRTUALIZED_HOST"} <= codes(out), out["void_reasons"]


def test_without_a_snapshot_a_recorded_bare_metal_flag_is_not_virtualized(tmp_path):
    """The fallback reads topology_hypervisor; it does not assume an unknown flag."""
    rd = make_run(tmp_path, manifest={"topology_hypervisor": "False"})
    (rd / "topology.json").unlink()
    out = vsr.validate(str(rd), "attack")
    assert "TOPOLOGY_MISSING" in codes(out) and "VIRTUALIZED_HOST" not in codes(out), \
        out["void_reasons"]


# --- O-11 / O-12 (Part B): a run is bound to a passing calibration of its own topology ------

@pytest.mark.parametrize("arm", ["vdf", "hashcash", "equix"])
def test_a_run_bound_to_its_calibration_is_valid_and_reported(tmp_path, arm):
    out = vsr.validate(str(make_run(tmp_path, arm)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["calibration"] == {"calcheck_run_dir": calibration_fixture.CALCHECK_REL,
                                            "bound": True}


def test_b3_a_binding_that_used_the_cal_1_exception_is_reported(tmp_path, monkeypatch):
    """Owner decision B3 (2026-11-11): the validator hands the binding a notes list and reports
    every use of the scoped CAL-1 exception (report.calibration.cal1_exceptions). Without a
    use the block is as before (the test above). The exception itself:
    test_seed_calibration_binding.py, test_b3_*."""
    import calibration_binding as binding
    real = binding.binding_problems
    detail = "calibration record equix-x (x.json): checked against the previous foundation"

    def with_a_use(root, campaign, run, notes=None):
        found = real(root, campaign, run, notes=notes)
        notes.append({"code": "CAL1_EXCEPTION", "detail": detail})
        return found
    monkeypatch.setattr(binding, "binding_problems", with_a_use)
    out = vsr.validate(str(make_run(tmp_path, "equix")), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["calibration"] == {"calcheck_run_dir": calibration_fixture.CALCHECK_REL,
                                            "bound": True, "cal1_exceptions": [detail]}


def waived_run(tmp_path, monkeypatch, arm, recorded="CALCHECK_WAIVER:A40", edit=None):
    """A run bound to a check that failed as job 649 did, under a waiver table naming the
    run's campaign manifest (owner decision A40). ``recorded``: its calcheck_waiver key."""
    import calibration_binding as binding
    rd = make_run(tmp_path, arm, manifest={"calcheck_waiver": recorded},
                  calibration=dict(marker=None, fail_marker=True, overall="FAIL"))
    calibration_fixture.fail_as_job_649(tmp_path / "repo", edit)
    campaign_sha = hashlib.sha256(pathlib.Path(vsr.CAMPAIGN_MANIFEST_PATH).read_bytes()).hexdigest()
    monkeypatch.setattr(binding, "CALCHECK_WAIVERS",
                        {campaign_sha: dict(calibration_fixture.WAIVER_A40)})
    return rd


@pytest.mark.parametrize("arm", ["vdf", "equix"])
def test_a40_a_run_bound_under_the_calibration_waiver_is_valid_and_names_it(tmp_path,
                                                                           monkeypatch, arm):
    """Owner decision A40 (2026-11-12): a run bound to a check that failed in the waived
    Equi-X quantities only is valid, and every record of it names the waiver: run_manifest.txt
    (calcheck_waiver, written by the driver) and validation.json
    (report.calibration.calcheck_waiver). The rule itself: test_seed_calibration_binding.py,
    test_a40_*."""
    out = vsr.validate(str(waived_run(tmp_path, monkeypatch, arm)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    block = out["report"]["calibration"]
    assert block["calcheck_run_dir"] == calibration_fixture.CALCHECK_REL and block["bound"] is True
    waiver = block["calcheck_waiver"]
    assert (waiver["code"], waiver["decision"], waiver["recorded"]) == (
        "CALCHECK_WAIVER", "A40", "CALCHECK_WAIVER:A40")
    assert "vdf passes in 9 of 9 cells" in waiver["detail"]
    assert "CALCHECK_WAIVER" in json.dumps(out)


@pytest.mark.parametrize("recorded", [None, "none", "CALCHECK_WAIVER:A41"])
def test_a40_a_waived_run_whose_manifest_does_not_record_the_waiver_is_void(tmp_path,
                                                                            monkeypatch, recorded):
    out = vsr.validate(str(waived_run(tmp_path, monkeypatch, "equix", recorded)), "attack")
    assert out["structured_status"] == "RUN_VOID"
    (reason,) = [r for r in out["void_reasons"] if r["reason_code"] == "CALCHECK_WAIVER_FIELD"]
    assert f"calcheck_waiver={recorded!r}" in reason["detail"]
    assert "gives 'CALCHECK_WAIVER:A40'" in reason["detail"]
    assert out["report"]["calibration"]["calcheck_waiver"]["recorded"] == recorded


def test_a40_a_run_that_records_a_waiver_it_does_not_bind_under_is_void(tmp_path):
    """A passing check needs no waiver: a manifest that names one disagrees with the binding."""
    out = vsr.validate(str(make_run(tmp_path, "equix",
                                    manifest={"calcheck_waiver": "CALCHECK_WAIVER:A40"})),
                       "attack")
    assert "CALCHECK_WAIVER_FIELD" in {r["reason_code"] for r in out["void_reasons"]}
    assert "calcheck_waiver" not in out["report"]["calibration"]
    # ... and a run that records none, or (a run made before A40) no key at all, is as before
    for recorded in ("none", None):
        out = vsr.validate(str(make_run(tmp_path / str(recorded), "equix",
                                        manifest={"calcheck_waiver": recorded})), "attack")
        assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


def test_a40_a_failed_check_outside_the_waiver_voids_the_run(tmp_path, monkeypatch):
    """The VDF failing in one cell: the waiver refuses the check and the run is not bound."""
    def vdf_fails(result):
        result["cells"][sorted(result["cells"])[0]]["vdf"]["pass"] = False
    out = vsr.validate(str(waived_run(tmp_path, monkeypatch, "vdf", edit=vdf_fails)), "attack")
    assert out["structured_status"] == "RUN_VOID"
    codes = {r["reason_code"] for r in out["void_reasons"]}
    assert {"CALIBRATION_NOT_PASSED", "CALIBRATION_WAIVER_REFUSED", "CALCHECK_WAIVER_FIELD"} <= codes
    assert out["report"]["calibration"]["bound"] is False
    assert "calcheck_waiver" not in out["report"]["calibration"]


def test_a_run_naming_no_calibration_check_is_void(tmp_path):
    void_of(make_run(tmp_path, manifest={"calcheck_run_dir": None}),
            "CALIBRATION_FIELD_MISSING", "CALCHECK_RUN")


@pytest.mark.parametrize("arm", ["vdf", "hashcash", "equix"])
def test_frozen_records_without_topology_void_every_campaign_run(tmp_path, arm):
    out = void_of(make_run(tmp_path, arm, calibration={"with_topology": False}),
                  "CALIBRATION_PREDATES_TOPOLOGY", "predates topology recording")
    assert void_names(out, "CALIBRATION_PREDATES_TOPOLOGY", "fresh calibration on this host")


@pytest.mark.parametrize("kw,code", [
    ({"calcheck": False}, "CALIBRATION_CALCHECK_MISSING"),
    ({"marker": None}, "CALIBRATION_NOT_PASSED"),
    ({"overall": "FAIL"}, "CALIBRATION_NOT_PASSED"),
    ({"fail_marker": True}, "CALIBRATION_NOT_PASSED"),
    ({"calcheck_campaign_sha": "0" * 64}, "CALIBRATION_MANIFEST_MISMATCH"),
    ({"calcheck_records": {"equix": ("equix-x", "1" * 64)}}, "CALIBRATION_RECORD_MISMATCH"),
])
def test_a_missing_failed_or_foreign_calibration_voids_the_run(tmp_path, kw, code):
    rd = make_run(tmp_path, "equix", k=4, calibration=kw,
                  manifest={"calcheck_run_dir": calibration_fixture.CALCHECK_REL})
    void_of(rd, code, "")


def test_a_calibration_of_another_topology_voids_the_run(tmp_path):
    other = topo_snapshot([(0, c + 10, [c]) for c in range(6)])
    void_of(make_run(tmp_path, calibration={"calcheck_topology": other,
                                            "record_snapshot": other}),
            "CALIBRATION_TOPOLOGY_MISMATCH", "")


def test_a_calcheck_path_outside_the_results_tree_voids_the_run(tmp_path):
    void_of(make_run(tmp_path, manifest={"calcheck_run_dir": "../elsewhere"}),
            "CALIBRATION_CALCHECK_PATH", "")



# --- F-02 (Part B): a run is bound to a calibration of its own host and commit -------------

def test_a_run_naming_no_host_is_void(tmp_path):
    void_of(make_run(tmp_path, manifest={"host_fingerprint": None}),
            "CALIBRATION_HOST_UNKNOWN", "")


def test_a_run_whose_calibration_is_of_another_host_is_void(tmp_path):
    import seed_arms
    void_of(make_run(tmp_path, manifest={"host_fingerprint": seed_arms.host_fingerprint("x")}),
            "CALIBRATION_HOST_MISMATCH", "")


def test_a_run_of_another_commit_than_its_calibration_is_void(tmp_path):
    void_of(make_run(tmp_path, manifest={"git_head": "e" * 40}), "CALIBRATION_HEAD_MISMATCH", "")


def test_records_without_a_host_void_every_run(tmp_path):
    void_of(make_run(tmp_path, "hashcash", calibration={"with_host": False}),
            "CALIBRATION_HOST_UNKNOWN", "")


@pytest.mark.parametrize("k", [1, 2, 4])
def test_a_run_of_any_k_binds_to_a_check_at_the_largest_k(tmp_path, k):
    """F-CALK (CAL-K): the scratch check is at the campaign manifest's largest k, 4."""
    out = vsr.validate(str(make_run(tmp_path, k=k)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


def test_a_run_bound_to_a_check_below_the_largest_k_is_void(tmp_path):
    """F-CALK: a k = 4 run bound to a check made at k = 2 (the largest k is 4)."""
    out = void_of(make_run(tmp_path, k=4, calibration={"calcheck_k": 2}),
                  "CALIBRATION_K_ABOVE_CHECK", "k=4")
    assert codes(out) == {"CALIBRATION_K_ABOVE_CHECK", "CALIBRATION_K_NOT_LARGEST"}



# --- F-20 (Part B): server memory load-window growth (settled anon baseline) --------------

def policy_mem():
    return CAMPAIGN["memory_attribution_policy"]


def mem_samples(baseline, window, *, start=-6, file_jump=0, end=12):
    """anon per second from T0+start to T0+end: ``baseline`` until T0+2, ``window(t)``
    after; memory.current/file follow anon (+ ``file_jump`` page cache from T0+4)."""
    out = []
    for i, t in enumerate(range(start, end + 1)):
        anon = baseline(t) if t <= 2 else window(t)
        cache = file_jump if t >= 4 else 0
        out.append((i + 1, T0 + t, 1000 * i, anon + cache + 4096, anon, 1 + cache))
    return out


A = 11_071_488


def attribution(out):
    return out["report"]["server_resources"]["anon_attribution"]


def test_a_page_cache_jump_leaves_the_attributed_growth_unchanged(tmp_path):
    plain = mem_samples(lambda t: A, lambda t: A + 40960 if t == 6 else A)
    cached = mem_samples(lambda t: A, lambda t: A + 40960 if t == 6 else A, file_jump=50 << 20)
    outs = [vsr.validate(str(make_run(tmp_path / n, samples=s)), "attack")
            for n, s in (("plain", plain), ("cached", cached))]
    for out in outs:
        assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
        assert attribution(out)["load_window_growth_bytes"] == 40960
    resources = outs[1]["report"]["server_resources"]
    assert resources["memory_current_bytes_max"] >= 50 << 20     # the old field keeps its meaning
    assert "memory_peak_bytes_last" in resources


def test_the_report_names_baseline_window_and_growth_as_integers(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, samples=mem_samples(
        lambda t: A + (4096 if t % 2 else 0), lambda t: A + 8192))), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    att = attribution(out)
    assert att["metric"] == "anon_bytes" and att["baseline_samples"] == 9
    assert type(att["baseline_bytes"]) is int and att["baseline_bytes"] in (A, A + 4096)
    assert att["baseline_spread_bytes"] == 4096
    assert att["load_window_samples"] == len(range(3, 11)) and type(att["load_window_growth_bytes"]) is int


def test_an_unsettled_baseline_is_void(tmp_path):
    limit = policy_mem()["max_baseline_spread_bytes"]
    rd = make_run(tmp_path / "bad", samples=mem_samples(
        lambda t: A + (limit + 4096 if t >= -3 else 0), lambda t: A + limit + 4096))
    void_of(rd, "MEMORY_BASELINE_UNSETTLED", str(limit + 4096))
    ok = make_run(tmp_path / "ok", samples=mem_samples(
        lambda t: A + (limit if t >= -3 else 0), lambda t: A + limit))
    assert vsr.validate(str(ok), "attack")["structured_status"] == "RUN_VALID"


def test_too_few_baseline_samples_are_void(tmp_path):
    need = policy_mem()["min_baseline_samples"]
    short = mem_samples(lambda t: A, lambda t: A, start=4 - need)          # need - 1 samples
    out = void_of(make_run(tmp_path / "short", samples=short), "MEMORY_BASELINE_SAMPLES", "")
    assert "MONITOR_COVERAGE_START" not in codes(out)
    exact = mem_samples(lambda t: A, lambda t: A, start=3 - need)          # exactly need
    out = vsr.validate(str(make_run(tmp_path / "exact", samples=exact)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


@pytest.mark.parametrize("value", ["", "abc", "4096.0", "nan", "-4096", "0", " 4096", "4_096",
                                   "+4096", "4096\n"])
def test_a_malformed_anon_sample_is_void(tmp_path, value):
    samples = mem_samples(lambda t: A, lambda t: A)
    samples[10] = samples[10][:4] + (value,) + samples[10][5:]
    void_of(make_run(tmp_path, samples=samples), "MEMORY_SAMPLE_MALFORMED", "")


def test_a_monitor_without_the_anon_column_is_void_once(tmp_path):
    rd = make_run(tmp_path)
    text = (rd / "docker-stats.csv").read_text().replace("anon_bytes", "anon_x", 1)
    (rd / "docker-stats.csv").write_text(text)
    out = void_of(rd, "MEMORY_SAMPLE_MALFORMED", "anon_bytes")
    assert len(details(out, "MEMORY_SAMPLE_MALFORMED")) == 1
    assert void_names(out, "MEMORY_SAMPLE_MALFORMED", "19 of 19")


@pytest.mark.parametrize("swap", ["timestamp", "monotonic"])
def test_samples_out_of_time_order_are_void(tmp_path, swap):
    samples = mem_samples(lambda t: A, lambda t: A)
    i = 12
    a, b = samples[i], samples[i + 1]
    if swap == "timestamp":
        samples[i], samples[i + 1] = (a[0],) + (b[1],) + a[2:], (b[0],) + (a[1],) + b[2:]
    else:
        samples[i] = a[:6] + (int(b[1] * 1e9),)
        samples[i + 1] = b[:6] + (int(a[1] * 1e9),)
    void_of(make_run(tmp_path, samples=samples), "MONITOR_TIME_ORDER", "")


@pytest.mark.parametrize("step,void", [(0.06, True), (0.04, False)])
def test_a_wall_clock_step_is_void_at_the_policy_limit(tmp_path, step, void):
    """Both clocks keep increasing; from T0+5 the wall clock runs ``step`` s ahead of the
    monotonic clock (a real step, e.g. NTP or a resumed VM)."""
    samples = mem_samples(lambda t: A, lambda t: A)
    samples = [s[:6] + (int((s[1] - (step if s[1] >= T0 + 5 else 0)) * 1e9),) for s in samples]
    out = vsr.validate(str(make_run(tmp_path, samples=samples)), "attack")
    assert ("MONITOR_CLOCK_STEP" in codes(out)) is void, out["void_reasons"]
    assert "MONITOR_TIME_ORDER" not in codes(out)
    if not void:
        assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


def test_a_window_without_samples_is_void(tmp_path):
    samples = [s for s in mem_samples(lambda t: A, lambda t: A) if not T0 + 3 <= s[1] <= T0 + 10]
    samples = [(i + 1,) + s[1:] for i, s in enumerate(samples)]
    out = void_of(make_run(tmp_path, samples=samples), "MEMORY_WINDOW_EMPTY", "")
    assert "anon_attribution" not in out["report"].get("server_resources", {})


def test_growth_below_the_baseline_is_reported_signed(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, samples=mem_samples(
        lambda t: A, lambda t: A - 8192))), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert attribution(out)["load_window_growth_bytes"] == -8192


def test_samples_between_the_baseline_cutoff_and_the_first_connection_are_in_neither(tmp_path):
    samples = mem_samples(lambda t: A, lambda t: A)
    extra = (0, T0 + 2.5, samples[8][2] + 1, A + (1 << 20) + 4096, A + (1 << 20), 1)
    samples = samples[:9] + [extra] + samples[9:]
    samples = [(i + 1,) + s[1:] for i, s in enumerate(samples)]
    out = vsr.validate(str(make_run(tmp_path, samples=samples)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert attribution(out)["baseline_bytes"] == A and attribution(out)["load_window_growth_bytes"] == 0


def test_the_boundaries_are_inclusive(tmp_path):
    """baseline: t <= first connection - margin; window: first connection <= t <= last end
    + grace."""
    out = vsr.validate(str(make_run(tmp_path, samples=mem_samples(
        lambda t: A + (4096 if t == 2 else 0), lambda t: A + (12288 if t in (3, 10) else 0)))),
        "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    att = attribution(out)
    assert att["baseline_spread_bytes"] == 4096          # T0+2 is in the baseline
    assert att["load_window_growth_bytes"] == 12288                  # T0+3 and T0+10 are in the window


def test_a_spike_after_the_last_connection_is_not_attributed(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, samples=mem_samples(
        lambda t: A, lambda t: A + (1 << 20) if t == 11 else A))), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert attribution(out)["load_window_growth_bytes"] == 0


@pytest.mark.parametrize("content", ["schema_version,connection_id,Timestamp\n",
                                     "schema_version,connection_id,Timestamp\n1,1,nan\n",
                                     "schema_version,connection_id,Timestamp\n1,1,-inf\n"])
def test_a_missing_or_non_finite_anchor_is_void(tmp_path, content):
    rd = make_run(tmp_path)
    (rd / "server_logs" / "connections_start.csv").write_text(content)
    void_of(rd, "MEMORY_ANCHOR", "")


def test_a_missing_window_end_is_void(tmp_path):
    rd = make_run(tmp_path)
    (rd / "server_logs" / "connections_end_sorted.csv").unlink()
    void_of(rd, "MEMORY_WINDOW_END", "")


def test_the_audit_pilot_baseline_and_growth_are_reproduced():
    """The audit's VDF k=1 pilot (logs/phase11/009): baseline 11,071,488 B over 19 samples,
    spread 0, growth 172,032 B (read-only copy of the audit's run)."""
    run = (PROJECT_ROOT / "experiments/results/misc/audit-runs"
           / "premeasurement_audit_20261008T081256Z_3e6a9e4/pilotA/stateless/20261008T113004Z_r1")
    if not run.is_dir():
        pytest.skip("the audit's pilot run is not on this host")
    with open(run / "docker-stats.csv", newline="") as fh:
        rows = [r for r in csv.DictReader(fh) if "vdf-server" in r["container"]]
    with open(run / "server_logs/connections_start.csv", newline="") as fh:
        first = min(float(r["Timestamp"]) for r in csv.DictReader(fh))
    with open(run / "server_logs/connections_end_sorted.csv", newline="") as fh:
        last = max(float(r["Timestamp"]) for r in csv.DictReader(fh))
    problems, att = vsr.memory_attribution(rows, first, last, policy_mem())
    assert problems == []
    assert (att["baseline_bytes"], att["baseline_samples"], att["baseline_spread_bytes"]) == \
        (11_071_488, 19, 0)
    assert att["load_window_growth_bytes"] == 172_032


# --- F-04: the PoW time to the first solution ------------------------------------------

def _ttf_rows(arm, value=DROP, wall=DROP):
    rows = [row(arm, i=i) for i in range(ATTACKER_N)]
    if value is not DROP or wall is not DROP:
        rows[4]["backend_metrics"] = dict(challenged_fields(arm)["backend_metrics"])
        if value is DROP:
            del rows[4]["backend_metrics"]["time_to_first_solution_s"]
        else:
            rows[4]["backend_metrics"]["time_to_first_solution_s"] = value
        if wall is None:
            del rows[4]["solve_wall_s"]
        elif wall is not DROP:
            rows[4]["solve_wall_s"] = wall
    return rows


@pytest.mark.parametrize("arm", ["hashcash", "equix"])
@pytest.mark.parametrize("value", [None, float("nan"), float("inf"), "0.04", True, 0, 0.0,
                                   -0.01, 0.06])
def test_a_redeemed_pow_row_without_a_valid_time_to_first_solution_is_void(tmp_path, arm,
                                                                           value):
    rd = make_run(tmp_path, arm, attackers={"attacker-1-w1": _ttf_rows(arm, value)})
    out = void_of(rd, "POW_TIME_TO_FIRST_SOLUTION", "time_to_first_solution_s")
    assert len(details(out, "POW_TIME_TO_FIRST_SOLUTION")) == 1


@pytest.mark.parametrize("arm", ["hashcash", "equix"])
def test_a_redeemed_pow_row_missing_the_time_to_first_solution_is_void(tmp_path, arm):
    rows = _ttf_rows(arm)
    rows[4]["backend_metrics"] = dict(challenged_fields(arm)["backend_metrics"])
    del rows[4]["backend_metrics"]["time_to_first_solution_s"]
    rd = make_run(tmp_path, arm, attackers={"attacker-1-w1": rows})
    void_of(rd, "POW_TIME_TO_FIRST_SOLUTION", "time_to_first_solution_s")


@pytest.mark.parametrize("arm", ["hashcash", "equix"])
def test_a_redeemed_pow_row_without_a_solve_wall_is_void(tmp_path, arm):
    rd = make_run(tmp_path, arm, attackers={"attacker-1-w1": _ttf_rows(arm, 0.04, wall=None)})
    void_of(rd, "POW_TIME_TO_FIRST_SOLUTION", "solve_wall_s")


@pytest.mark.parametrize("arm", ["hashcash", "equix"])
def test_a_time_to_first_solution_equal_to_the_solve_wall_is_valid(tmp_path, arm):
    rd = make_run(tmp_path, arm, attackers={"attacker-1-w1": _ttf_rows(arm, 0.05)})
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


# --- T1-K1 (owner, 2026-10-19): a client row's wall-clock span agrees with its duration ------
# The client takes issue_ts_wall and terminal_ts_wall from time.time() around the request and
# total_duration_s from perf_counter inside it, so the span exceeds the duration by the call
# overhead only. A wall-clock step or a corrupted timestamp breaks that: the spans of the
# throughput and the RF, and O4's window, read the wall clock.

def set_timing(rd, proc, i, span, duration):
    """Client row ``i`` of ``proc`` with the wall-clock span ``span`` (its terminal_ts_wall
    after its issue_ts_wall) and the duration ``duration``."""
    def edit(rows):
        rows[i]["terminal_ts_wall"] = rows[i]["issue_ts_wall"] + span
        rows[i]["total_duration_s"] = duration
    edit_jsonl(rd / "clients" / f"{proc}.jsonl", edit)


@pytest.mark.parametrize("proc", ["legit-1", "attacker-1-w1"])
@pytest.mark.parametrize("span,duration", [(3600.061, 0.06), (0.611, 0.1), (0.1, 0.611),
                                           (0.0, 0.6), (-0.5, 0.06)])
def test_a_row_whose_wall_span_and_duration_differ_by_over_half_a_second_is_void(
        tmp_path, proc, span, duration):
    rd = make_run(tmp_path)
    set_timing(rd, proc, 3, span, duration)
    out = void_of(rd, "CLIENT_TIMING_INCONSISTENT", f"{proc}: 1 row(s)")
    (detail,) = details(out, "CLIENT_TIMING_INCONSISTENT")
    assert "request 4" in detail


@pytest.mark.parametrize("span,duration", [(0.589, 0.1), (0.1, 0.589), (0.061, 0.06)])
def test_a_difference_within_half_a_second_is_valid(tmp_path, span, duration):
    rd = make_run(tmp_path)
    set_timing(rd, "legit-1", 3, span, duration)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


@pytest.mark.parametrize("field", ["issue_ts_wall", "terminal_ts_wall", "total_duration_s"])
def test_a_row_without_a_finite_timing_field_is_void(tmp_path, field):
    rd = make_run(tmp_path)
    edit_jsonl(rd / "clients" / "legit-1.jsonl", lambda rows: rows[3].update({field: None}))
    out = void_of(rd, "CLIENT_TIMING_INCONSISTENT", "legit-1: 1 row(s)")
    assert f"{field}=None" in details(out, "CLIENT_TIMING_INCONSISTENT")[0]


def test_the_vdf_arm_does_not_read_a_time_to_first_solution(tmp_path):
    rows = [row("vdf", i=i) for i in range(ATTACKER_N)]
    rows[4]["backend_metrics"] = {"time_to_first_solution_s": "junk"}
    out = vsr.validate(str(make_run(tmp_path, "vdf", attackers={"attacker-1-w1": rows})),
                       "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["solve_times"]["attacker-1-w1"]["time_to_first_solution_s_median"] is None


@pytest.mark.parametrize("arm", ["hashcash", "equix"])
def test_unredeemed_pow_rows_need_no_time_to_first_solution(tmp_path, arm):
    rows = [row(arm, i=i) for i in range(ATTACKER_N)]
    rows[3] = row(arm, outcome="completed_granted", i=3)
    rows[4] = row(arm, outcome="completed_denied", i=4,
                  backend_metrics=dict(challenged_fields(arm)["backend_metrics"]))
    del rows[4]["backend_metrics"]["time_to_first_solution_s"]
    out = vsr.validate(str(make_run(tmp_path, arm, attackers={"attacker-1-w1": rows})),
                       "attack")
    assert "POW_TIME_TO_FIRST_SOLUTION" not in codes(out), out["void_reasons"]


@pytest.mark.parametrize("arm", ["hashcash", "equix"])
def test_the_report_gives_the_pow_time_to_first_solution_and_the_drain(tmp_path, arm):
    rows = [row(arm, i=i) for i in range(ATTACKER_N)]
    for i, r in enumerate(rows):
        r["backend_metrics"] = dict(challenged_fields(arm)["backend_metrics"],
                                    time_to_first_solution_s=0.01 + 0.01 * (i % 5))
    out = vsr.validate(str(make_run(tmp_path, arm, attackers={"attacker-1-w1": rows})),
                       "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    solve = out["report"]["solve_times"]["attacker-1-w1"]
    assert solve["n_time_to_first_solution"] == ATTACKER_N
    assert solve["time_to_first_solution_s_median"] == pytest.approx(0.03)
    assert solve["post_winner_drain_s_median"] == pytest.approx(0.02)
    assert solve["solve_wall_s_median"] == pytest.approx(0.05)


# --- D-A3: the VDF arm's defense-off run -----------------------------------------------

def test_a_defense_off_run_with_zero_challenges_is_valid(tmp_path):
    out = vsr.validate(str(make_run(tmp_path, defense="off")), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    rep = out["report"]
    assert rep["defense"]["mode"] == "off" and rep["defense"]["zero_challenges_proven"] is True
    assert set(rep["defense"]["sources"]) == {"server_counters", "client_rows", "verdict_rows",
                                              "connection_end_rows"}
    # the default fixture is k=1: one attacker process
    assert rep["liveness"] == {"attacker_granted": ATTACKER_N, "legit_completed": LEGIT_N}
    assert rep["attacker_throughput"]["successes"] == ATTACKER_N


def test_defense_off_liveness_needs_an_attacker_grant(tmp_path):
    attackers = {"attacker-1-w1": [row("vdf", "completed_denied", i=i)
                                   for i in range(ATTACKER_N)]}
    out = vsr.validate(str(make_run(tmp_path, defense="off", attackers=attackers)), "attack")
    assert void_names(out, "LIVENESS", "attacker_granted"), out["void_reasons"]


def _engage(rd, source):
    """One challenge in one of the four sources of a defense-off run."""
    if source == "client_row":
        path = rd / "clients" / "attacker-1-w1.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        rows[3]["handle_digest"] = "f" * 16
        path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    elif source == "client_row_T":
        path = rd / "clients" / "attacker-1-w1.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        rows[3]["T"] = 5000
        path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    elif source == "verdict_row":
        (rd / "phase_b_verdicts.jsonl").write_text(json.dumps(
            {"handle_digest": "f" * 16, "result": "valid", "run_id": RUN_ID,
             "params_sha256": vsr.PINNED_PARAMS_SHA256}) + "\n")
    elif source == "connection_end":
        # the server's column order (C4 fixture): Status, Suspicious, Escalation,
        # CalculationDuration_sec, VerificationDuration_sec, Challenge_T
        path = rd / "server_logs" / "connections_end_sorted.csv"
        path.write_text(path.read_text().replace("Access Granted,False,0,0.0001,0.0,0,",
                                                 "Challenged,True,1,0.0001,0.0,5000,", 1))


@pytest.mark.parametrize("source", ["client_row", "client_row_T", "verdict_row",
                                    "connection_end"])
def test_a_challenge_in_any_source_voids_a_defense_off_run(tmp_path, source):
    rd = make_run(tmp_path, defense="off")
    _engage(rd, source)
    void_of(rd, "DEFENSE_ENGAGED", "")


@pytest.mark.parametrize("counter", ["phase_a_challenge_required", "phase_a_challenge_issued",
                                     "phase_a_issue_send_failures",
                                     "phase_a_issue_ambiguous_delivery",
                                     "phase_a_capacity_rejections", "phase_b_attempts"])
def test_a_server_challenge_counter_voids_a_defense_off_run(tmp_path, counter):
    rd = make_run(tmp_path, defense="off", metrics_extra={counter: 1})
    void_of(rd, "DEFENSE_ENGAGED", counter)


def test_unchallenged_grants_must_cover_every_request(tmp_path):
    rd = make_run(tmp_path, defense="off",
                  metrics_extra={"phase_a_unchallenged_grants": ATTACKER_N + LEGIT_N - 1})
    void_of(rd, "DEFENSE_OFF_UNPROVEN", "phase_a_unchallenged_grants")


@pytest.mark.parametrize("breakage", ["no-verdict-file", "partial-verdicts", "no-end-stream",
                                      "end-stream-without-status", "no-phase-a-counters",
                                      "non-integer-counter", "unserved-request",
                                      "disconnected-connection"])
def test_a_missing_zero_challenge_source_voids_a_defense_off_run(tmp_path, breakage):
    rd = make_run(tmp_path, defense="off")
    if breakage == "no-verdict-file":
        (rd / "phase_b_verdicts.jsonl").unlink()
    elif breakage == "partial-verdicts":
        (rd / "phase_b_verdicts.jsonl.partial").write_text("")
    elif breakage == "no-end-stream":
        (rd / "server_logs" / "connections_end_sorted.csv").unlink()
    elif breakage == "end-stream-without-status":
        (rd / "server_logs" / "connections_end_sorted.csv").write_text(
            f"schema_version,connection_id,Timestamp\n1,1,{T0 + 8}\n1,2,{T0 + 9}\n")
    elif breakage == "non-integer-counter":
        path = rd / "metrics.csv"
        rows = list(csv.DictReader(path.open()))
        rows[-1]["phase_a_challenge_issued"] = "n/a"
        with open(path, "w", newline="") as fh:
            w = csv.DictWriter(fh, list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    elif breakage == "unserved-request":
        # a request without a challenge whose service is not shown is not a challenge
        path = rd / "clients" / "attacker-1-w1.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        rows[3]["outcome"] = "timeout_phase_a"
        path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    elif breakage == "disconnected-connection":
        path = rd / "server_logs" / "connections_end_sorted.csv"
        path.write_text(path.read_text().replace("Access Granted,False,", "Disconnected,False,",
                                                 1))
    else:
        path = rd / "metrics.csv"
        rows = list(csv.DictReader(path.open()))
        keep = ["ts_wall", "phase_b_attempts", "phase_b_successes", "phase_b_failures"]
        with open(path, "w", newline="") as fh:
            w = csv.DictWriter(fh, keep)
            w.writeheader()
            for r in rows:
                w.writerow({k: r[k] for k in keep})
    out = void_of(rd, "DEFENSE_OFF_UNPROVEN", "")
    assert "DEFENSE_ENGAGED" not in codes(out), out["void_reasons"]


@pytest.mark.parametrize("arm", ["hashcash", "equix"])
def test_defense_off_recorded_on_a_pow_run_is_void(tmp_path, arm):
    void_of(make_run(tmp_path, arm, manifest={"defense": "off"}), "DEFENSE_VALUE", "off")


def test_a_run_without_its_defense_is_void(tmp_path):
    void_of(make_run(tmp_path, manifest={"defense": None}), "CAMPAIGN_FIELD_MISSING", "defense")


def test_a_defense_off_run_with_the_defended_max_conn_is_void(tmp_path):
    void_of(make_run(tmp_path, defense="off", manifest={"max_conn": "1"}),
            "CAMPAIGN_FIELD_MISMATCH", "max_conn")


def test_a_defended_run_with_the_defense_off_max_conn_is_void(tmp_path):
    void_of(make_run(tmp_path, manifest={"max_conn": "1000000000"}),
            "CAMPAIGN_FIELD_MISMATCH", "max_conn")


def test_a_defended_run_without_challenges_still_fails_liveness(tmp_path):
    """No loosening: the defended arms still need issued challenges."""
    attackers = {"attacker-1-w1": [row("vdf", "completed_granted", i=i)
                                   for i in range(ATTACKER_N)]}
    out = vsr.validate(str(make_run(tmp_path, attackers=attackers)), "attack")
    assert void_names(out, "LIVENESS", "attacker_phase_a_issued"), out["void_reasons"]
    assert "defense" not in out["report"]


def test_the_attacker_throughput_is_measured_from_the_rows():
    rows = [{"outcome": "completed_granted", "issue_ts_wall": 100.0 + i,
             "terminal_ts_wall": 100.5 + i} for i in range(4)]
    rows.append({"outcome": "completed_denied", "issue_ts_wall": 104.0,
                 "terminal_ts_wall": 108.0})
    assert vsr.attacker_throughput({"a": rows}) == {
        "requests": 5, "successes": 4, "span_s": 8.0, "successes_per_s": 0.5,
        "wall_span_s": 8.0, "process_spans_s": {"a": 8.0}, "process_throughputs": {"a": 0.5}}
    rows[0]["issue_ts_wall"] = float("nan")
    assert vsr.attacker_throughput({"a": rows})["span_s"] is None
    del rows[0]["issue_ts_wall"]
    assert vsr.attacker_throughput({"a": rows})["successes_per_s"] is None


def test_the_attacker_throughput_counts_each_process_over_its_own_active_window():
    """TOPO-02 (owner, 2026-10-19): the span is the mean of the attacker processes' active
    windows, each from its first request's issue to its last request's end, so a process's
    seeded initial delay (U(0, 0.5) s, kept on purpose) and the time after it ended are never
    attack time. The readiness audit's minimal case: two processes of 400 granted requests,
    0.2 s each, the second started 0.3 s after the first, give 800 / 0.2, not 800 / 0.5 (the
    first start to the last end, kept as wall_span_s)."""
    def process(start, length=0.2, n=400):
        return [{"outcome": "completed_granted", "issue_ts_wall": start + length * i / n,
                 "terminal_ts_wall": start + length * (i + 1) / n} for i in range(n)]
    got = vsr.attacker_throughput({"a-w1": process(100.0), "a-w2": process(100.3)})
    assert got["span_s"] == pytest.approx(0.2)
    assert got["successes_per_s"] == pytest.approx(800 / 0.2)
    assert got["wall_span_s"] == pytest.approx(0.5)
    assert got["process_spans_s"] == pytest.approx({"a-w1": 0.2, "a-w2": 0.2})
    # two processes that never overlap (the audit's pilot r2) count the same way
    apart = vsr.attacker_throughput({"a-w1": process(100.0), "a-w2": process(101.0)})
    assert apart["successes_per_s"] == pytest.approx(800 / 0.2)
    # every process counts by its own window: 0.2 s and 0.6 s give the mean, 0.4 s
    unequal = vsr.attacker_throughput({"a-w1": process(100.0), "a-w2": process(100.0, 0.6)})
    assert unequal["span_s"] == pytest.approx(0.4)
    # a process without a row has no window (CLIENT_ROW_COUNT voids the run); one non-finite
    # time leaves the run without a span, as before
    assert vsr.attacker_throughput({"a-w1": process(100.0), "a-w2": []})["span_s"] == \
        pytest.approx(0.2)
    broken = process(100.3)
    broken[5]["terminal_ts_wall"] = float("nan")
    assert vsr.attacker_throughput({"a-w1": process(100.0), "a-w2": broken})["span_s"] is None


# --- P-B11 (owner round 2): the run's kernel and CPU microcode bind its calibration ------

@pytest.mark.parametrize("extra,code", [
    ({"kernel_release": "6.9.0-other"}, "CALIBRATION_KERNEL_MISMATCH"),
    ({"cpu_microcode": "0xb4"}, "CALIBRATION_MICROCODE_MISMATCH"),
    ({"kernel_release": None}, "CALIBRATION_KERNEL_UNKNOWN"),
    ({"cpu_microcode": "unknown"}, "CALIBRATION_MICROCODE_UNKNOWN"),
])
def test_a_run_on_another_or_an_unknown_kernel_or_microcode_is_void(tmp_path, extra, code):
    void_of(make_run(tmp_path, manifest=extra), code, "")


# --- P-B18 (owner round 2): the memory figure is load-window growth, never attack growth ---

def test_the_memory_report_names_load_window_growth_and_nothing_else(tmp_path):
    out = vsr.validate(str(make_run(tmp_path)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["schema"] == "seed-validation/3"
    assert set(attribution(out)) == {
        "metric", "baseline_bytes", "baseline_samples", "baseline_spread_bytes",
        "load_window_start", "load_window_end", "load_window_samples",
        "load_window_sampled_max_bytes", "load_window_growth_bytes"}


def test_no_text_calls_the_memory_figure_attack_growth():
    for rel in ("experiments/seed/README.md", "experiments/seed/campaign_manifest.json",
                "experiments/seed/validation/validate_seed_run.py"):
        text = (PROJECT_ROOT / rel).read_text().lower()
        assert "attack growth" not in text and "attack-attributable" not in text, rel
    assert "load-window growth" in (PROJECT_ROOT / "experiments/seed/README.md").read_text()


def test_the_script_entry_point_validates_against_the_checkout(tmp_path):
    """Part B item 7: the script itself (its __main__ entry), not only main() in-process
    (run_cli): a run built against a scratch calibration set is VOID against the repository's
    own campaign manifest and records, with exit 1 and the JSON result on stdout; a missing
    run directory is VOID too."""
    rd = make_run(tmp_path / "run")
    for target, code in ((rd, "CAMPAIGN_MANIFEST_DIGEST"), (tmp_path / "missing",
                                                            "MANIFEST_MISSING")):
        r = subprocess.run([sys.executable, str(SEED_DIR / "validation" / "validate_seed_run.py"), str(target),
                            "--scenario", "attack", "--profile", "campaign"],
                           capture_output=True, text=True, timeout=120)
        assert r.returncode == 1, r.stderr
        out = json.loads(r.stdout)
        assert out["schema"] == "seed-validation/3" and out["structured_status"] == "RUN_VOID"
        assert code in codes(out), out["void_reasons"]


# --- OD-1 (schema_version 6): the assigned cpus are the manifest's cpu_map ---------------

def test_the_validator_takes_the_assigned_cpus_from_the_cpu_map(tmp_path, monkeypatch):
    """The synthetic run is observed on the reproduction layout (attacker-1 on 2-3 at k=2);
    a campaign manifest whose cpu_map puts that attacker on 4-5 voids it."""
    data = json.loads(CAMPAIGN_FIXTURE.read_text())
    data["cpu_map"]["attacker"]["attacker-1"]["2"] = "4-5"
    edited = tmp_path / "campaign_manifest.json"
    edited.write_text(json.dumps(data))
    monkeypatch.setattr(vsr, "CAMPAIGN_MANIFEST_PATH", str(edited))
    out = vsr.validate(str(make_run(tmp_path, k=2)), "attack")
    mismatch = [v["detail"] for v in out["void_reasons"] if v["reason_code"] == "AFFINITY_MISMATCH"]
    assert any("attacker-1" in d and "[4, 5]" in d for d in mismatch), out["void_reasons"]


# --- C4 (docs/plan_multihost.md §12): the rate-limit replay, per source IP ----------------
# U5, the replay part: predictions and the indeterminate band of ±ε (OD-6, proposed 0.05 s)

@pytest.mark.parametrize("arrivals,window,max_conn,want", [
    ([], 5, 1, []),
    ([0.0], 5, 1, [False]),
    ([0.0, 2.0, 4.0], 5, 1, [False, True, True]),           # D-A1: 2 s gaps < W/m
    ([0.0, 7.0, 14.0], 5, 1, [False, False, False]),        # the quiet cohort: 7 s > W
    ([0.0, 1.0, 2.0, 9.0], 5, 2, [False, False, True, False]),
    ([3.0, 0.0], 5, 1, [False, True]),                      # sorted by accept time
])
def test_the_replay_counts_each_arrival_against_its_own_window(arrivals, window, max_conn,
                                                               want):
    assert vsr.replay_rate_limit(arrivals, window, max_conn, epsilon=0.05) == want


@pytest.mark.parametrize("gap,want", [
    (4.94, True), (4.96, None), (5.0, None), (5.04, None), (5.06, False),
])
def test_a_gap_within_epsilon_of_the_window_is_indeterminate(gap, want):
    assert vsr.replay_rate_limit([0.0, gap], 5, 1, epsilon=0.05) == [False, want]


def test_near_simultaneous_arrivals_are_indeterminate_only_when_their_order_matters():
    # two arrivals 10 ms apart with max_conn 1: either may be checked first, and
    # the second checked is challenged; which one cannot be told
    assert vsr.replay_rate_limit([0.0, 0.01], 5, 1, epsilon=0.05) == [None, None]
    # with max_conn 2 neither is challenged whatever the order
    assert vsr.replay_rate_limit([0.0, 0.01], 5, 2, epsilon=0.05) == [False, False]
    # a third arrival long after both is challenged with max_conn 1 in every order
    assert vsr.replay_rate_limit([0.0, 0.01, 1.0], 5, 1, epsilon=0.05)[2] is True


def test_the_default_epsilon_is_the_proposed_od6_value():
    assert vsr.REPLAY_EPSILON_S == 0.05


def stream_rows():
    """Start and end rows as the server writes them (stored run 20261007T150749Z_r1's
    columns): connection 2 is a Phase B, connection 3 a framing error."""
    starts = [{"connection_id": str(c), "Timestamp": str(t), "IP": ip,
               "connection_classification": "pending"}
              for c, t, ip in ((0, 100.0, "10.151.0.101"), (1, 102.0, "10.151.0.101"),
                               (2, 102.5, "10.151.0.101"), (3, 103.0, "10.152.0.101"),
                               (4, 101.0, "10.152.0.101"))]
    ends = [{"connection_id": c, "IP": ip, "connection_classification": kind,
             "Suspicious": s}
            for c, ip, kind, s in (("1", "10.151.0.101", "phase_a", "True"),
                                   ("0", "10.151.0.101", "phase_a", "False"),
                                   ("2", "10.151.0.101", "phase_b", ""),
                                   ("3", "10.152.0.101", "framing_error", ""),
                                   ("4", "10.152.0.101", "phase_a", "False"))]
    return starts, ends


def test_phase_a_arrivals_join_the_accept_times_by_connection_id():
    starts, ends = stream_rows()
    assert vsr.phase_a_arrivals(starts, ends) == {
        "10.151.0.101": [(100.0, False, "0"), (102.0, True, "1")],
        "10.152.0.101": [(101.0, False, "4")]}


@pytest.mark.parametrize("edit,text", [
    (lambda s, e: e.append(dict(e[0])), "two phase_a end rows"),
    (lambda s, e: s.append(dict(s[0])), "two start rows"),
    (lambda s, e: s.pop(1), "no start row"),
    (lambda s, e: s[1].update(Timestamp="soon"), "is not a number"),
    (lambda s, e: s[1].update(Timestamp="nan"), "not finite"),
    (lambda s, e: e[0].update(Suspicious="yes"), "not what the server writes"),
    (lambda s, e: e[0].update(IP=""), "not what the server writes"),
])
def test_phase_a_arrivals_refuse_streams_the_server_does_not_write(edit, text):
    starts, ends = stream_rows()
    edit(starts, ends)
    with pytest.raises(ValueError) as info:
        vsr.phase_a_arrivals(starts, ends)
    assert text in str(info.value)


# --- C4 (docs/plan_multihost.md §9.5, §9.6, §12): a record per host, per-IP correlation ------
# Owner decisions of 2026-10-15: OD-4 (FPR-B is the primary false-positive metric; FPR-A and
# the legit end-to-end latency are the cost), OD-6 (the proposed values), §12 (a replay
# mismatch is reported with its predicted and observed decision and its timing margin,
# counted per run; mismatches near the epsilon edge or without attack traffic flag the run).

ELEVEN_CORES = [(0, c, [c]) for c in range(11)]     # multi_host_campaign's 2+2 map: cpus 0-10
IPS = {"legit-1": "10.151.0.101", "legit-2": "10.151.0.102",
       "attacker-1": "10.152.0.101", "attacker-2": "10.152.0.102"}


def multi_run(tmp_path, **kw):
    """A 2+2 run (two legit and two attacker hosts) on an eleven-cpu host."""
    return make_run(tmp_path, hosts=(2, 2), topology=topo_snapshot(ELEVEN_CORES), **kw)


def hosts_of(out):
    return {h["host"]: h for h in out["report"]["hosts"]}


def flag_codes(out):
    return {f["code"] for f in out["report"]["flags"]}


def stream_path(rd, which):
    return rd / "server_logs" / ("connections_start.csv" if which == "start"
                                 else "connections_end_sorted.csv")


def edit_csv(path, fn):
    """Rewrite a stream CSV; ``fn(rows)`` edits the row dicts in place."""
    with open(path, newline="") as fh:
        reader = csv.DictReader(fh)
        header, rows = reader.fieldnames, list(reader)
    fn(rows)
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, header)
        w.writeheader()
        w.writerows(rows)


def edit_jsonl(path, fn):
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    fn(rows)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))


def edit_manifest(rd, items):
    """Set (a value of None: remove) run_manifest.txt entries after make_run."""
    path = rd / "run_manifest.txt"
    m = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)
    for key, value in items.items():
        if value is None:
            m.pop(key, None)
        else:
            m[key] = value
    path.write_text("".join(f"{k}={v}\n" for k, v in m.items()))


def drop_ip(rd, ip):
    """Remove every server record of ``ip``: stream rows, issuance lines, verdict rows."""
    for which in ("start", "end"):
        edit_csv(stream_path(rd, which), lambda rows: rows.__setitem__(
            slice(None), [r for r in rows if r["IP"] != ip]))
    log = rd / "server_logs" / "dos_detection.log"
    log.write_text("".join(line + "\n" for line in log.read_text().splitlines()
                           if f"ip={ip} " not in line))
    edit_jsonl(rd / "phase_b_verdicts.jsonl", lambda rows: rows.__setitem__(
        slice(None), [r for r in rows if r.get("ip") != ip]))


def respace(rd, ip, gap, start=T0 + 3):
    """Move the accept times of ``ip``'s Phase A connections to start + gap * j, and each
    one's end row with it: the server ends a Phase A connection right after its accept
    (VAL-08 checks that lag)."""
    with open(stream_path(rd, "end"), newline="") as fh:
        phase_a = {r["connection_id"] for r in csv.DictReader(fh)
                   if r["IP"] == ip and r["connection_classification"] == "phase_a"}
    shift = {}

    def move(rows):
        mine = sorted((r for r in rows if r["connection_id"] in phase_a),
                      key=lambda r: float(r["Timestamp"]))
        for j, r in enumerate(mine):
            shift[r["connection_id"]] = start + gap * j - float(r["Timestamp"])
            r["Timestamp"] = repr(start + gap * j)
    edit_csv(stream_path(rd, "start"), move)

    def follow(rows):
        for r in rows:
            if r["connection_id"] in shift:
                r["Timestamp"] = repr(float(r["Timestamp"]) + shift[r["connection_id"]])
    edit_csv(stream_path(rd, "end"), follow)


def set_lag(rd, ip, lag):
    """VAL-08: the server ends ``ip``'s first Phase A connection ``lag`` s after its accept;
    its connection_id."""
    with open(stream_path(rd, "end"), newline="") as fh:
        phase_a = {r["connection_id"] for r in csv.DictReader(fh)
                   if r["IP"] == ip and r["connection_classification"] == "phase_a"}
    with open(stream_path(rd, "start"), newline="") as fh:
        first = min((r for r in csv.DictReader(fh) if r["connection_id"] in phase_a),
                    key=lambda r: float(r["Timestamp"]))
    edit_csv(stream_path(rd, "end"), lambda rows: next(
        r for r in rows if r["connection_id"] == first["connection_id"]).update(
            Timestamp=repr(float(first["Timestamp"]) + lag)))
    return first["connection_id"]


def add_connection(rd, ip, status="Access Granted"):
    """A Phase A connection from ``ip`` the server accepted and ended."""
    def add(rows):
        rows.append({**rows[0], "connection_id": "99999", "IP": ip,
                     "Timestamp": repr(T0 + 5)})
    edit_csv(stream_path(rd, "start"), add)

    def add_end(rows):
        rows.append({**rows[0], "connection_id": "99999", "IP": ip, "Timestamp": repr(T0 + 5),
                     "connection_classification": "phase_a", "Status": status,
                     "Suspicious": str(status == "Challenged")})
    edit_csv(stream_path(rd, "end"), add_end)


@pytest.mark.parametrize("arm", ["vdf", "hashcash", "equix"])
def test_a_consistent_run_has_a_record_for_every_client_host(tmp_path, arm):
    out = vsr.validate(str(make_run(tmp_path, arm)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["schema"] == "seed-validation/3"
    hosts = hosts_of(out)
    assert set(hosts) == {"legit-1", "attacker-1"}
    legit, attacker = hosts["legit-1"], hosts["attacker-1"]
    assert (legit["role"], legit["ip"], legit["asn"]) == ("legit", "10.151.0.101", 151)
    assert (attacker["role"], attacker["ip"], attacker["asn"]) == ("attacker", "10.152.0.101",
                                                                   152)
    assert (legit["class"], legit["acceptance"]) == ("COMPLETED", "PASS")
    assert (attacker["class"], attacker["acceptance"]) == ("DETECTED", "PASS")
    assert legit["client"]["rows"] == legit["server"]["phase_a"] == LEGIT_N
    assert attacker["server"]["challenged"] == attacker["client"]["challenged"] == ATTACKER_N
    for host in (legit, attacker):
        # STATS-06: the Phase A counts' booleans the HOST_CHALLENGE / GRANT rules fire on
        assert host["correlation"] == {"issued_equal": True, "verdicts_equal": True,
                                       "unmatched_client": 0, "unmatched_server": 0,
                                       "challenged_equal": True, "granted_equal": True}
        assert host["replay"]["mismatches"] == [] and host["failure_reasons"] == []
    replay = out["report"]["security_outcome"]["replay"]
    assert replay["mismatches"] == 0 and replay["epsilon_s"] == 0.05
    assert out["report"]["flags"] == []


def test_a_two_by_two_run_is_valid_with_a_record_per_host(tmp_path):
    out = vsr.validate(str(multi_run(tmp_path)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    hosts = hosts_of(out)
    assert {n: (h["ip"], h["class"], h["acceptance"]) for n, h in hosts.items()} == {
        "legit-1": (IPS["legit-1"], "COMPLETED", "PASS"),
        "legit-2": (IPS["legit-2"], "COMPLETED", "PASS"),
        "attacker-1": (IPS["attacker-1"], "DETECTED", "PASS"),
        "attacker-2": (IPS["attacker-2"], "DETECTED", "PASS")}
    agg = out["report"]["aggregates"]
    assert agg["attackers"] == {"expected": 2, "observed": 2, "detected": 2, "undetected": 0,
                                "not_exceeded": 0, "missing": 0}
    assert agg["legit"] == {"expected": 2, "observed": 2, "successful": 2, "challenged": 2,
                            "blocked": 0, "cross_penalised": 0}


def test_a_legit_record_reports_fpr_b_and_the_cost_of_challenges_and_latency(tmp_path):
    """OD-4: FPR-B (requests not served) is the false-positive metric; the cost is FPR-A,
    the legit challenge rate, next to the end-to-end latency (client total_duration_s, the
    puzzle solve included) and the solve part (solve_wall_s)."""
    legit = [row("vdf", "completed_granted", i=0, total_duration_s=0.002)] + [
        row("vdf", i=i, total_duration_s=0.1 * i, solve_wall_s=0.05 * i)
        for i in range(1, LEGIT_N)]
    out = vsr.validate(str(make_run(tmp_path, legit=legit)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    legit1 = hosts_of(out)["legit-1"]
    assert legit1["false_positive"] == {"metric": "FPR-B", "events": 0, "requests": LEGIT_N,
                                        "rate": 0.0}
    cost = legit1["cost"]
    # VALH-8 (owner, 2026-10-18): over the Phase A requests the server saw; every request
    # reached it here
    assert cost["fpr_a"] == {"challenged": LEGIT_N - 1, "phase_a": LEGIT_N,
                             "rate": (LEGIT_N - 1) / LEGIT_N, "requests_sent": LEGIT_N,
                             "never_seen": 0}
    values = sorted([0.002] + [0.1 * i for i in range(1, LEGIT_N)])
    assert cost["latency_end_to_end_s"] == {
        "n": LEGIT_N, "median": statistics.median(values),
        "p95": values[math.ceil(0.95 * LEGIT_N) - 1], "max": values[-1]}
    solves = sorted(0.05 * i for i in range(1, LEGIT_N))
    assert cost["solve_wall_s"] == {"n": LEGIT_N - 1, "median": statistics.median(solves),
                                    "p95": solves[math.ceil(0.95 * (LEGIT_N - 1)) - 1],
                                    "max": solves[-1]}


def test_the_legit_cost_compares_the_latency_during_and_before_the_attack(tmp_path):
    """O4(b): the legit end-to-end median during the attack (from the first to the last
    attacker issue) over the median before it; the CI is the aggregator's (C7a). STATS-01
    (owner, 2026-10-19): over challenged requests only, so the host's first request, granted,
    is no sample (before 2026-10-19 it was, and "before" held 5 values)."""
    legit = [row("vdf", "completed_granted", i=0, issue_ts_wall=T0, total_duration_s=0.1)] + [
        row("vdf", i=i, issue_ts_wall=T0 + 0.1 * i if i < 5 else T0 + 3.5 + 0.5 * (i - 5),
            total_duration_s=0.1 if i < 5 else 0.2) for i in range(1, LEGIT_N)]
    for r in legit:
        r["terminal_ts_wall"] = r["issue_ts_wall"] + r["total_duration_s"]
    out = vsr.validate(str(make_run(tmp_path, legit=legit)), "attack")
    cost = hosts_of(out)["legit-1"]["cost"]
    assert cost["before_attack"] == {"n": 4, "median": 0.1}
    assert cost["during_attack"] == {"n": 5, "median": 0.2}
    assert cost["during_over_before"] == pytest.approx(2.0)


def test_o4_samples_are_a_hosts_served_challenged_requests_in_the_attack_window():
    """STATS-01 (owner, 2026-10-19), the one O4 definition the validator and the aggregator
    share: the window runs from the first to the last attacker issue time (bounds included;
    a non-finite time is no bound), and a sample is the total_duration_s of a challenged
    request that was served, issued before the window or inside it. Granted, denied and lost
    requests are no samples, nor is a request issued after the window."""
    attackers = [{"issue_ts_wall": t} for t in (10.0, 12.0, 11.0, float("nan"))] + [{}]
    window = vsr.attack_issue_window(attackers)
    assert window == (10.0, 12.0)
    assert vsr.attack_issue_window([{}, {"issue_ts_wall": None}]) is None

    def r(t, latency, outcome="completed_redeemed", digest="d"):
        return {"issue_ts_wall": t, "total_duration_s": latency, "outcome": outcome,
                "handle_digest": digest}
    rows = [r(9.0, 0.001, "completed_granted", None),          # the first request, granted
            r(9.5, 0.1), r(10.0, 0.3), r(12.0, 0.4), r(12.5, 0.9),
            r(11.0, 0.5, "completed_denied"), r(11.0, 0.6, "network_timeout"),
            r(11.0, float("inf")), r(float("nan"), 0.7), r(11.5, 0.2, "completed_granted", None)]
    assert vsr.o4_samples(rows, window) == ([0.1], [0.3, 0.4])
    assert vsr.o4_samples(rows, None) == ([], [])


def test_a_missing_attacker_host_is_void_and_never_undetected(tmp_path):
    """N1: attacker-2 has no client result."""
    rd = multi_run(tmp_path)
    (rd / "clients" / "attacker-2-w1.jsonl").unlink()
    out = void_of(rd, "HOST_MISSING", "attacker-2")
    assert "CLIENT_NEVER_STARTED" in codes(out)
    assert hosts_of(out)["attacker-2"]["class"] == "MISSING"


def test_an_undetected_attacker_host_is_reported_and_the_run_stays_valid(tmp_path):
    """N2 (§9.5, D-MH-5): the server granted attacker-2's every request although its own
    rate predicts challenges: UNDETECTED, its false negatives counted, acceptance FAIL,
    never VOID; attacker-1 keeps the run live."""
    rd = multi_run(tmp_path, attackers={
        "attacker-1-w1": [row("vdf", i=i) for i in range(ATTACKER_N)],
        "attacker-2-w1": [row("vdf", "completed_granted", i=i) for i in range(ATTACKER_N)]})
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    a2 = hosts_of(out)["attacker-2"]
    assert (a2["class"], a2["acceptance"]) == ("UNDETECTED", "FAIL")
    assert a2["false_negatives"] > 0 and "UNDETECTED" in a2["failure_reasons"]
    assert out["report"]["security_outcome"]["undetected"] == 1
    assert out["report"]["aggregates"]["attackers"]["undetected"] == 1
    # the mismatches are spread over the margins, not near the epsilon edge: no flag
    assert flag_codes(out) == set()


def test_a_blocked_legit_host_is_degraded_with_fpr_b_events(tmp_path):
    """N3: legit-1's challenged requests were denied."""
    legit = [row("vdf", "completed_granted", i=0)] + [
        row("vdf", "completed_denied", i=i) for i in range(1, LEGIT_N)]
    out = vsr.validate(str(make_run(tmp_path, legit=legit)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    legit1 = hosts_of(out)["legit-1"]
    assert (legit1["class"], legit1["acceptance"]) == ("DEGRADED", "FAIL")
    assert legit1["false_positive"]["events"] == LEGIT_N - 1
    assert out["report"]["aggregates"]["legit"]["blocked"] == 1


def test_two_hosts_with_one_ip_are_void(tmp_path):
    """N4: legit-2 is recorded with attacker-1's address."""
    rd = multi_run(tmp_path)
    edit_manifest(rd, {"host.legit-2.ip": IPS["attacker-1"]})
    out = void_of(rd, "HOST_IDENTITY_DUPLICATE", IPS["attacker-1"])
    assert "HOST_MAP_MALFORMED" in codes(out)


@pytest.mark.parametrize("items,code,text", [
    ({"host.legit-1.ip": None}, "HOST_MAP_MISSING", "legit-1"),
    ({"host.attacker-1.asn": "151"}, "HOST_MAP_MALFORMED", "attacker-1"),
    ({"client.attacker-1-w1.host": "legit-1"}, "HOST_MAP_MALFORMED", "attacker-1-w1"),
    ({"client.legit-1.host": None}, "HOST_MAP_MALFORMED", "legit-1"),
])
def test_a_host_map_other_than_the_campaigns_is_void(tmp_path, items, code, text):
    rd = make_run(tmp_path)
    edit_manifest(rd, items)
    void_of(rd, code, text)


# --- F-VALH2 (readiness audit 2026-10-16): every host field is the campaign manifest's -----
THIRTEEN_CORES = [(0, c, [c]) for c in range(13)]   # multi_host_campaign's 4+2 map: cpus 0-12


def quiet_cohort_campaign(data):
    """The audit pilot's cohorts (v11's shape, OD-3 b): legit-3 and legit-4 run the quiet
    cohort, 10 requests at 7.0 s."""
    data["legit_cohorts"] = {"quiet": {"legit_count": 10, "legit_interval": 7.0,
                                       "legit_jitter": 0.2}}
    for host in data["hosts"]["legit"][2:]:
        host["cohort"] = "quiet"


def pilot_shaped_run(tmp_path, campaign_edit=quiet_cohort_campaign):
    """A 4+2 run shaped like the audit's pilot: quiet legit-3 and legit-4 sent their requests
    7 s apart, and none was challenged."""
    quiet = {h: [row("vdf", "completed_granted", i=i) for i in range(LEGIT_N)]
             for h in ("legit-3", "legit-4")}
    rd = make_run(tmp_path, hosts=(4, 2), topology=topo_snapshot(THIRTEEN_CORES),
                  campaign_edit=campaign_edit, legit=quiet)
    for ip in ("10.151.0.103", "10.151.0.104"):
        respace(rd, ip, 7.0)
    return rd


def test_a_pilot_shaped_run_is_valid_with_every_hosts_cohort_and_offset(tmp_path):
    out = vsr.validate(str(pilot_shaped_run(tmp_path)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    hosts = hosts_of(out)
    assert {n: h["cohort"] for n, h in hosts.items() if h["role"] == "legit"} == {
        "legit-1": "default", "legit-2": "default", "legit-3": "quiet", "legit-4": "quiet"}
    assert {n: h["start_offset_s"] for n, h in hosts.items() if h["role"] == "attacker"} == {
        "attacker-1": "0", "attacker-2": "0"}
    assert (hosts["legit-3"]["class"], hosts["legit-3"]["acceptance"]) == ("COMPLETED", "PASS")


@pytest.mark.parametrize("items,code,text", [
    # the audit's m_wrong_cohort: quiet legit-3 recorded in the default cohort
    ({"host.legit-3.cohort": "default"}, "HOST_MAP_MALFORMED",
     "legit-3: host.legit-3.cohort='default'; the campaign manifest has 'quiet'"),
    ({"host.legit-1.cohort": "quiet"}, "HOST_MAP_MALFORMED",
     "legit-1: host.legit-1.cohort='quiet'; the campaign manifest has 'default'"),
    ({"host.legit-4.cohort": "loud"}, "HOST_MAP_MALFORMED", "host.legit-4.cohort='loud'"),
    ({"host.legit-3.cohort": None}, "HOST_MAP_MISSING", "host.legit-3.cohort not recorded"),
    ({"host.attacker-2.start_offset_s": "7"}, "HOST_MAP_MALFORMED",
     "attacker-2: host.attacker-2.start_offset_s='7'; the campaign manifest has 0"),
    ({"host.attacker-1.start_offset_s": "0.0"}, "HOST_MAP_MALFORMED",
     "host.attacker-1.start_offset_s='0.0'"),
    ({"host.attacker-2.start_offset_s": None}, "HOST_MAP_MISSING",
     "host.attacker-2.start_offset_s not recorded"),
    ({"host.attacker-1.cohort": "quiet"}, "HOST_MAP_MALFORMED", "host.attacker-1.cohort="),
    ({"host.legit-2.start_offset_s": "0"}, "HOST_MAP_MALFORMED", "host.legit-2.start_offset_s="),
    ({"host.vdf-server.cohort": "default"}, "HOST_MAP_MALFORMED", "host.vdf-server.cohort="),
    ({"client.legit-1.cohort": "quiet"}, "HOST_MAP_MALFORMED", "client.legit-1.cohort="),
    ({"client.attacker-3-w1.host": "attacker-1"}, "HOST_MAP_MALFORMED",
     "client.attacker-3-w1.host="),
])
def test_a_host_field_other_than_the_campaigns_is_void(tmp_path, items, code, text):
    """F-VALH2: every host.<name>.<field> the render records (role, asn, ip; a legit host's
    cohort, 'default' when it names none; an attacker host's start_offset_s, 0 when it gives
    none) equals the campaign manifest's, and the host map holds no other key. The first case
    is the audit's: quiet legit-3 recorded in the default cohort was reported COMPLETED and
    PASS in cohort default, its FPR-A = 0 criterion skipped and its pooling cohort changed,
    and nothing was VOID."""
    rd = pilot_shaped_run(tmp_path)
    edit_manifest(rd, items)
    out = void_of(rd, code, text)
    assert codes(out) == {code}


def test_a_start_offset_the_campaign_gives_is_compared_with_the_run(tmp_path):
    """F-VALH2: attacker-2 starts 15 s after the nominal attack start (OD-9); the render
    records it, and a run that records 0 instead is VOID."""
    def offset(data):
        quiet_cohort_campaign(data)
        data["hosts"]["attacker"][1]["start_offset_s"] = 15
    rd = pilot_shaped_run(tmp_path, offset)
    assert vsr.read_manifest(str(rd / "run_manifest.txt"))[
        "host.attacker-2.start_offset_s"] == "15"
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    edit_manifest(rd, {"host.attacker-2.start_offset_s": "0"})
    out = void_of(rd, "HOST_MAP_MALFORMED",
                  "attacker-2: host.attacker-2.start_offset_s='0'; the campaign manifest has 15")
    assert codes(out) == {"HOST_MAP_MALFORMED"}


def test_a_verdict_attributed_to_another_host_is_void(tmp_path):
    """N6 (MH-03): one valid verdict row's ip is the other legit host's; the pooled digests
    still agree, the per-host ones do not."""
    rd = multi_run(tmp_path)

    def move(rows):
        r = next(r for r in rows if r["ip"] == IPS["legit-1"] and r["result"] == "valid")
        r["ip"] = IPS["legit-2"]
    edit_jsonl(rd / "phase_b_verdicts.jsonl", move)
    out = void_of(rd, "HOST_VERDICT_MISMATCH", "legit-1")
    assert "CLIENT_VERDICT_MISMATCH" not in codes(out)


def test_a_host_whose_requests_never_reached_the_server_is_missing_not_detected(tmp_path):
    """N7: attacker-2's requests all timed out and the server has no record of its IP."""
    rd = multi_run(tmp_path, attackers={
        "attacker-1-w1": [row("vdf", i=i) for i in range(ATTACKER_N)],
        "attacker-2-w1": [row("vdf", "network_timeout", i=i) for i in range(ATTACKER_N)]})
    drop_ip(rd, IPS["attacker-2"])
    out = void_of(rd, "HOST_MISSING", "attacker-2")
    assert hosts_of(out)["attacker-2"]["class"] == "MISSING"
    assert out["report"]["aggregates"]["attackers"]["detected"] == 1


def test_a_stream_row_from_an_unknown_ip_is_void_and_breaks_the_aggregate(tmp_path):
    """N12 and N8: a connection from an address no host has."""
    rd = make_run(tmp_path)
    add_connection(rd, "10.153.0.9")
    out = void_of(rd, "UNKNOWN_SOURCE_IP", "10.153.0.9")
    assert void_names(out, "AGGREGATE_MISMATCH", "phase_a")


def test_two_verdict_rows_of_one_connection_are_void(tmp_path):
    """N13 (VDF run-local verdict rows)."""
    rd = make_run(tmp_path)

    def duplicate(rows):
        rows[1]["connection_id"] = rows[0]["connection_id"]
    edit_jsonl(rd / "phase_b_verdicts.jsonl", duplicate)
    void_of(rd, "VERDICT_DUPLICATE_CONNECTION_ID", "")


def test_a_malformed_verdict_row_is_void(tmp_path):
    rd = make_run(tmp_path)
    edit_jsonl(rd / "phase_b_verdicts.jsonl", lambda rows: rows[0].pop("verification"))
    void_of(rd, "VERDICT_ROW_MALFORMED", "verification")


def test_an_attacker_host_that_never_exceeded_the_rate_is_void(tmp_path):
    """N14, read with N2 and D-MH-5: attacker-2 sent one request, so it never exceeded
    max_conn and the attack did not happen from it (LIVENESS), while the pooled liveness
    passes. A host that exceeded the rate and was never challenged is UNDETECTED instead."""
    rd = multi_run(tmp_path, attackers={
        "attacker-1-w1": [row("vdf", i=i) for i in range(ATTACKER_N)],
        "attacker-2-w1": [row("vdf", "completed_granted", i=0)]})
    out = void_of(rd, "LIVENESS", "attacker-2")
    assert hosts_of(out)["attacker-2"]["class"] == "NOT_EXCEEDED"


def test_a_legit_host_challenged_beyond_its_own_rate_is_cross_penalised(tmp_path):
    """N16: legit-1's arrivals are 6 s apart, more than W + eps, yet every one was
    challenged: FPR-A_cross events, each recorded with its decisions and timing margin."""
    rd = make_run(tmp_path, legit=[row("vdf", i=i) for i in range(LEGIT_N)])
    respace(rd, IPS["legit-1"], 6.0)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    legit1 = hosts_of(out)["legit-1"]
    assert (legit1["class"], legit1["acceptance"]) == ("CROSS_PENALISED", "FAIL")
    mismatches = legit1["replay"]["mismatches"]
    assert len(mismatches) == LEGIT_N
    assert all((m["predicted"], m["observed"]) == (False, True) for m in mismatches)
    assert all(m["margin_s"] >= 0.99 and m["near_edge"] is False for m in mismatches)
    assert {"connection_id", "accept_ts"} <= set(mismatches[0])
    replay = out["report"]["security_outcome"]["replay"]
    assert (replay["mismatches"], replay["near_edge"]) == (LEGIT_N, 0)
    assert legit1["cross_penalised"]["events"] == LEGIT_N
    assert flag_codes(out) == set()


def test_mismatches_near_the_epsilon_edge_flag_the_run(tmp_path):
    """§12: legit-1's arrivals are W + 70 ms apart, just outside the epsilon band, yet
    challenged: margins of 70 ms, below 2 eps, near the edge. Most mismatches there flag the
    run for the owner as a replay-model suspect."""
    rd = make_run(tmp_path, legit=[row("vdf", i=i) for i in range(LEGIT_N)])
    respace(rd, IPS["legit-1"], 5.07)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    mismatches = hosts_of(out)["legit-1"]["replay"]["mismatches"]
    near = [m for m in mismatches if m["near_edge"]]
    assert len(near) == LEGIT_N - 1
    assert all(m["margin_s"] == pytest.approx(0.07, abs=1e-6) for m in near)
    assert flag_codes(out) == {"REPLAY_MISMATCH_NEAR_EPSILON"}
    assert out["report"]["security_outcome"]["replay"]["near_edge"] == LEGIT_N - 1


def one_mismatch_legit():
    """legit-1's rows with one mismatch: its fifth request (accepted at T0+5.67) was granted
    although its own rate predicts a challenge, far from the epsilon edge."""
    return [row("vdf", "completed_granted" if i in (0, 4) else "completed_redeemed", i=i)
            for i in range(LEGIT_N)]


@pytest.mark.parametrize("scenario,flagged", [("baseline", True), ("attack", False)])
def test_one_mismatch_flags_a_run_without_attack_traffic(tmp_path, scenario, flagged):
    """§12 (owner, 2026-10-15): with no attacker, a mismatch is a replay-model or server
    problem, flagged for the owner even alone and far from the epsilon edge (this baseline
    run is VOID anyway: the campaign covers attack runs only). With attack traffic from
    legit-1's first arrival on (T0+3), the same mismatch flags nothing."""
    out = vsr.validate(str(make_run(tmp_path, "vdf", scenario, legit=one_mismatch_legit())),
                       scenario)
    (mismatch,) = hosts_of(out)["legit-1"]["replay"]["mismatches"]
    assert (mismatch["predicted"], mismatch["observed"], mismatch["near_edge"],
            mismatch["before_attack"]) == (True, False, False, flagged)
    replay = out["report"]["security_outcome"]["replay"]
    assert replay["attack_start_ts"] == (None if flagged else T0 + 3)
    assert replay["before_attack"] == (1 if flagged else 0)
    assert flag_codes(out) == ({"REPLAY_MISMATCH_WITHOUT_ATTACK"} if flagged else set())


def test_a_mismatch_before_the_first_attacker_connection_flags_the_run(tmp_path):
    """§12 extended (owner, 2026-10-15): the legit-only window before the attackers start
    counts as no attack traffic. attacker-1's connections reach the server only from T0+6,
    so legit-1's mismatch at T0+5.67 lies before the attack: flagged and counted, the run
    VALID."""
    rd = make_run(tmp_path, legit=one_mismatch_legit())
    respace(rd, IPS["attacker-1"], 0.001, start=T0 + 6)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    (mismatch,) = hosts_of(out)["legit-1"]["replay"]["mismatches"]
    assert mismatch["before_attack"] is True and mismatch["accept_ts"] < T0 + 6
    replay = out["report"]["security_outcome"]["replay"]
    assert (replay["before_attack"], replay["attack_start_ts"]) == (1, T0 + 6)
    (flag,) = out["report"]["flags"]
    assert flag["code"] == "REPLAY_MISMATCH_WITHOUT_ATTACK"
    assert "before the first attacker connection" in flag["detail"]


# --- VAL-08 (owner, 2026-10-19): the replay's timing assumption, checked per run ------------
# The replay assumes the server checks each Phase A request within epsilon of its accept. A
# Phase A connection's end (with --hold-time 0 only its reply follows the check) bounds that
# lag from above: a largest end-minus-accept above epsilon VOIDs the run, above epsilon/2
# flags it.

def lag_report(out):
    return out["report"]["security_outcome"]["replay"]["phase_a_lag"]


@pytest.mark.parametrize("arm", ["vdf", "hashcash", "equix"])
def test_the_phase_a_lag_of_every_run_is_reported(tmp_path, arm):
    """make_run's server ends each Phase A connection 1 or 3 ms after its accept."""
    out = vsr.validate(str(make_run(tmp_path, arm)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    lag = lag_report(out)
    assert lag["connections"] == LEGIT_N + ATTACKER_N
    assert lag["max_s"] == pytest.approx(0.003, abs=1e-6)
    assert lag["min_s"] == pytest.approx(0.001, abs=1e-6)
    assert (lag["above_epsilon"], lag["above_half_epsilon"]) == (0, 0)
    assert (lag["epsilon_s"], lag["flag_threshold_s"]) == (0.05, 0.025)
    assert flag_codes(out) == set()


@pytest.mark.parametrize("ip", [IPS["legit-1"], IPS["attacker-1"]])
@pytest.mark.parametrize("lag", [0.0501, 0.4])
def test_a_phase_a_lag_above_epsilon_voids_the_run(tmp_path, ip, lag):
    rd = make_run(tmp_path)
    cid = set_lag(rd, ip, lag)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VOID"
    assert codes(out) == {"PHASE_A_LAG_ABOVE_EPSILON"}, out["void_reasons"]
    (detail,) = details(out, "PHASE_A_LAG_ABOVE_EPSILON")
    assert f"connection {cid} from {ip}" in detail
    report = lag_report(out)
    assert report["max_s"] == pytest.approx(lag, abs=1e-6)
    assert (report["max_connection_id"], report["max_ip"]) == (cid, ip)
    assert (report["above_epsilon"], report["above_half_epsilon"]) == (1, 1)
    assert "PHASE_A_LAG_NEAR_EPSILON" not in flag_codes(out)


@pytest.mark.parametrize("lag,flagged", [(0.0249, False), (0.0251, True), (0.0499, True)])
def test_a_phase_a_lag_above_half_epsilon_flags_the_run(tmp_path, lag, flagged):
    rd = make_run(tmp_path)
    set_lag(rd, IPS["legit-1"], lag)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert lag_report(out)["max_s"] == pytest.approx(lag, abs=1e-6)
    assert lag_report(out)["above_half_epsilon"] == int(flagged)
    assert flag_codes(out) == ({"PHASE_A_LAG_NEAR_EPSILON"} if flagged else set())


def test_phase_a_lags_are_end_minus_accept_per_phase_a_connection():
    starts, ends = stream_rows()
    for r, t in zip(ends, (102.02, 100.004, 102.6, 103.1, 101.03)):
        r["Timestamp"] = str(t)
    lags = vsr.phase_a_lags(vsr.phase_a_arrivals(starts, ends), ends)
    assert {cid: (ip, round(lag, 6)) for cid, (ip, lag) in lags.items()} == {
        "0": ("10.151.0.101", 0.004), "1": ("10.151.0.101", 0.02),
        "4": ("10.152.0.101", 0.03)}


@pytest.mark.parametrize("value,text", [("soon", "is not a number"), ("nan", "not finite"),
                                        ("", "is not a number")])
def test_phase_a_lags_refuse_an_end_timestamp_the_server_does_not_write(value, text):
    starts, ends = stream_rows()
    for r in ends:
        r["Timestamp"] = "105.0"
    ends[0]["Timestamp"] = value
    with pytest.raises(ValueError) as info:
        vsr.phase_a_lags(vsr.phase_a_arrivals(starts, ends), ends)
    assert text in str(info.value)


def test_an_end_timestamp_the_server_does_not_write_voids_the_replay_input(tmp_path):
    rd = make_run(tmp_path)
    cid = set_lag(rd, IPS["legit-1"], 0.001)
    edit_csv(stream_path(rd, "end"), lambda rows: next(
        r for r in rows if r["connection_id"] == cid).update(Timestamp="soon"))
    out = vsr.validate(str(rd), "attack")
    assert "REPLAY_INPUT_INVALID" in codes(out)
    assert lag_report(out) is None


# --- F-VALH1 (readiness audit 2026-10-16): a replay mismatch counts under its host's role --
# A mismatch's direction: predicted_not_observed, the replay predicts a challenge the server
# did not issue; observed_not_predicted, the server challenged where the replay predicts none.
MISMATCH_DIRECTIONS = ("predicted_not_observed", "observed_not_predicted")
MISMATCH_KINDS = [(role, direction) for role in ("legit", "attacker")
                  for direction in MISMATCH_DIRECTIONS]


def mismatch_run(tmp_path, role, direction):
    """A VALID run whose replay mismatches are all of one host role and one direction:
    legit-1's fifth request granted though predicted challenged (one); legit-1 challenged on
    every request, 6 s apart (LEGIT_N); attacker-2 granted on every request though predicted
    challenged (UNDETECTED); attacker-2 challenged on every request, 6 s apart (ATTACKER_N)."""
    if (role, direction) == ("legit", "predicted_not_observed"):
        return make_run(tmp_path, legit=one_mismatch_legit())
    if (role, direction) == ("legit", "observed_not_predicted"):
        rd = make_run(tmp_path, legit=[row("vdf", i=i) for i in range(LEGIT_N)])
        respace(rd, IPS["legit-1"], 6.0)
        return rd
    if (role, direction) == ("attacker", "predicted_not_observed"):
        return multi_run(tmp_path, attackers={
            "attacker-1-w1": [row("vdf", i=i) for i in range(ATTACKER_N)],
            "attacker-2-w1": [row("vdf", "completed_granted", i=i) for i in range(ATTACKER_N)]})
    rd = multi_run(tmp_path)
    respace(rd, IPS["attacker-2"], 6.0)
    return rd


def mismatch_counts(out):
    """{role: {direction: count}} of the replay mismatches listed in the run's host records."""
    counts = {role: dict.fromkeys(MISMATCH_DIRECTIONS, 0) for role in ("attacker", "legit")}
    for h in out["report"]["hosts"]:
        for x in h["replay"]["mismatches"]:
            counts[h["role"]][MISMATCH_DIRECTIONS[0] if x["predicted"]
                              else MISMATCH_DIRECTIONS[1]] += 1
    return counts


@pytest.mark.parametrize("role,direction", MISMATCH_KINDS)
def test_a_runs_false_negatives_and_cross_events_are_its_attacker_and_legit_hosts(
        tmp_path, role, direction):
    """F-VALH1: the run's false negatives are its attacker hosts' (requests the replay
    predicts challenged that were not), its FPR-A_cross events its legit hosts' (challenges
    the replay does not predict), the sums aggregate_campaign's N8 check makes over the host
    records. A legit host's unchallenged prediction is no false negative, an attacker's
    unpredicted challenge no FPR-A_cross event: before the fix both were (VAL summed every
    host's mismatches), and the aggregator refused the whole aggregate."""
    out = vsr.validate(str(mismatch_run(tmp_path, role, direction)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    counts = mismatch_counts(out)
    assert counts[role][direction] > 0
    assert sum(n for by_dir in counts.values() for n in by_dir.values()) == counts[role][direction]
    hosts = out["report"]["hosts"]
    outcome = out["report"]["security_outcome"]
    assert outcome["false_negatives"] == sum(
        h.get("false_negatives", 0) for h in hosts if h["role"] == "attacker") == \
        counts["attacker"]["predicted_not_observed"]
    assert outcome["fpr_a_cross_events"] == sum(
        h["cross_penalised"]["events"] for h in hosts if h["role"] == "legit") == \
        counts["legit"]["observed_not_predicted"]


@pytest.mark.parametrize("direction", MISMATCH_DIRECTIONS)
def test_a_legit_replay_mismatch_in_either_direction_fails_o4a(tmp_path, direction):
    """VAL-04 (owner, 2026-10-19; plan §7 O4(a): "mismatch > 0 -> FAIL"): a legit host whose
    server decision differs from the replay of its own arrivals, in either direction, fails
    its acceptance (REPLAY_MISMATCH), reported, never VOID, and its record counts the
    mismatches by direction. Before, a challenge the replay predicts that the server did not
    issue left the host COMPLETED and PASS, and the other direction failed only as
    FPR_A_CROSS."""
    out = vsr.validate(str(mismatch_run(tmp_path, "legit", direction)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    legit1 = hosts_of(out)["legit-1"]
    assert "REPLAY_MISMATCH" in legit1["failure_reasons"]
    assert legit1["acceptance"] == "FAIL"
    counts = legit1["replay"]["by_direction"]
    assert counts[direction] == len(legit1["replay"]["mismatches"]) > 0
    assert sum(counts.values()) == counts[direction]


@pytest.mark.parametrize("role,direction", MISMATCH_KINDS)
def test_every_replay_mismatch_is_reported_under_its_hosts_role(tmp_path, role, direction):
    """F-VALH1: security_outcome.replay.by_role counts every mismatch of the host records
    once, under its host's role and direction, so the two kinds that are neither a false
    negative nor an FPR-A_cross event are reported too."""
    out = vsr.validate(str(mismatch_run(tmp_path, role, direction)), "attack")
    replay = out["report"]["security_outcome"]["replay"]
    assert replay["by_role"] == mismatch_counts(out)
    assert replay["mismatches"] == replay["by_role"][role][direction] > 0


# --- the audit's real pilot run (readiness audit 2026-10-16), read-only ------------------
# Pilot A's VDF run: 4+2 at k = 2 on the laptop, engineering only, VOID on the laptop's
# calibration binding alone (experiments/results/misc/audit-runs/<audit>/SOURCE.txt)
AUDIT_PILOT = (PROJECT_ROOT / "experiments/results/misc/audit-runs"
               / "readiness-audit-20261016T120709Z")
AUDIT_PILOT_RUN = AUDIT_PILOT / "audit-engineering-pilot/stateless/20261016T151413Z_r1"


@pytest.fixture
def audit_pilot_run(tmp_path, monkeypatch):
    """A copy of the audit's pilot run (its stop FIFO left out), validated against the campaign
    manifest it was rendered under; skipped where the run is not on this host."""
    if not AUDIT_PILOT_RUN.is_dir():
        pytest.skip("the audit's pilot run is not on this host")
    rd = tmp_path / "run"
    shutil.copytree(AUDIT_PILOT_RUN, rd, ignore=shutil.ignore_patterns("server.stop"))
    monkeypatch.setattr(vsr, "CAMPAIGN_MANIFEST_PATH",
                        str(AUDIT_PILOT / "campaign_manifest_2fe4991.json"))
    return rd


def validate_pilot(rd):
    """The validator's verdict on a copy of the audit's pilot run, as its profile."""
    profile = vsr.read_manifest(str(rd / "run_manifest.txt"))["campaign_profile"]
    return vsr.validate(str(rd), "attack", profile)


def flip_first_challenge(rd, host):
    """The audit's m_replay_flip: ``host``'s first challenged Phase A connection recorded as
    unchallenged (Suspicious False); returns its connection_id."""
    ip = vsr.read_manifest(str(rd / "run_manifest.txt"))[f"host.{host}.ip"]
    flipped = []

    def flip(rows):
        r = next(r for r in rows if r["IP"] == ip and r["Suspicious"] == "True"
                 and r["connection_classification"] == "phase_a")
        r["Suspicious"] = "False"
        flipped.append(r["connection_id"])
    edit_csv(stream_path(rd, "end"), flip)
    return flipped[0]


def test_the_audit_pilots_flipped_legit_decision_is_never_a_false_negative(audit_pilot_run):
    """F-VALH1 on the audit's real pilot run (its m_replay_flip): legit-1's first challenged
    Phase A connection recorded as unchallenged. The replay reports that one legit mismatch,
    flagged because it precedes the attack, and the run stays as the baseline left it
    (reported, never VOID); the run's false negatives stay its attacker hosts' (none).
    Before the fix: false_negatives 1."""
    rd = audit_pilot_run
    base = validate_pilot(rd)
    assert all(h["replay"]["mismatches"] == [] for h in base["report"]["hosts"])
    cid = flip_first_challenge(rd, "legit-1")
    out = validate_pilot(rd)
    assert codes(out) == codes(base)
    (mismatch,) = [x for h in out["report"]["hosts"] for x in h["replay"]["mismatches"]]
    assert (mismatch["connection_id"], mismatch["predicted"], mismatch["observed"]) == \
        (cid, True, False)
    assert mismatch in hosts_of(out)["legit-1"]["replay"]["mismatches"]
    assert "REPLAY_MISMATCH_WITHOUT_ATTACK" in flag_codes(out)
    outcome = out["report"]["security_outcome"]
    assert (outcome["false_negatives"], outcome["fpr_a_cross_events"]) == (0, 0)
    assert outcome["replay"]["by_role"]["legit"]["predicted_not_observed"] == 1


def test_the_audit_pilots_relabelled_quiet_host_is_void(audit_pilot_run):
    """F-VALH2 on the audit's real pilot run (its m_wrong_cohort): legit-3, a quiet-cohort
    host, recorded in the default cohort. Before the fix nothing noticed: legit-3 was reported
    COMPLETED and PASS in cohort default. Now the run is VOID HOST_MAP_MALFORMED, for that
    field alone."""
    rd = audit_pilot_run
    base = validate_pilot(rd)
    assert not [c for c in codes(base) if c.startswith("HOST_")]
    assert hosts_of(base)["legit-3"]["cohort"] == "quiet"
    edit_manifest(rd, {"host.legit-3.cohort": "default"})
    out = validate_pilot(rd)
    assert codes(out) - codes(base) == {"HOST_MAP_MALFORMED"}
    assert details(out, "HOST_MAP_MALFORMED") == [
        "legit-3: host.legit-3.cohort='default'; the campaign manifest has 'quiet'"]


def test_a_legit_host_that_issued_no_request_did_not_run_and_is_void(tmp_path):
    """Owner, 2026-10-15: legit-2 issued no request (an empty result), so the host did not
    run: VOID, and its class is MISSING, never DEGRADED."""
    out = void_of(multi_run(tmp_path, legit={"legit-2": []}), "HOST_MISSING",
                  f"legit-2 ({IPS['legit-2']}): it issued no request")
    assert hosts_of(out)["legit-2"]["class"] == "MISSING"
    assert out["report"]["aggregates"]["legit"]["blocked"] == 0


def test_a_legit_host_that_completed_none_of_its_requests_is_degraded(tmp_path):
    """Owner, 2026-10-15: legit-1 issued requests and none completed (all denied): DEGRADED
    with its FPR-B events, reported, never VOID; legit-2's completions keep the pooled
    liveness (P-B21)."""
    legit = {"legit-1": [row("vdf", "completed_denied", i=i) for i in range(LEGIT_N)]}
    out = vsr.validate(str(multi_run(tmp_path, legit=legit)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    legit1 = hosts_of(out)["legit-1"]
    assert (legit1["class"], legit1["acceptance"]) == ("DEGRADED", "FAIL")
    assert legit1["false_positive"] == {"metric": "FPR-B", "events": LEGIT_N,
                                        "requests": LEGIT_N, "rate": 1.0}


@pytest.mark.parametrize("args,text", [
    (None, "records no server_args"),
    ("--max-conn 1 --hold-time 0", "--record-lists is None"),      # the server's default
    ("--hold-time 0 --record-lists full", "--record-lists is 'full'"),
    ("--record-lists off --max-conn 1", "--hold-time is None"),     # the default, 30 s
    ("--record-lists off --hold-time 30", "--hold-time is '30'"),
    ("--record-lists off --hold-time 0 --hold-time 2", "--hold-time is '2'"),  # the last wins
    ("--record-lists off --hold-time 0 --hold 2", "--hold-time is '2'"),       # abbreviated
    ("--record-lists off --hold-time zero", "--hold-time is 'zero'"),
    ("--record-lists 'off --hold-time 0", "not a command line"),
])
def test_server_args_without_the_replays_flags_are_void(tmp_path, args, text):
    """C4 (owner, 2026-10-15): the replay needs --record-lists off (the streamed records) and
    --hold-time 0 (every end row before the stop) among the recorded server arguments."""
    void_of(make_run(tmp_path, manifest={"server_args": args}), "REPLAY_SERVER_ARGS", text)


@pytest.mark.parametrize("args", [
    "--record-lists=off --hold-time=0.0",
    "--hold-time 30 --record-lists full --record-lists off --hold-time 0"])
def test_server_args_with_the_replays_flags_are_valid(tmp_path, args):
    args = server_args() + " " + args      # B5: the pinned flags first (the last one wins)
    out = vsr.validate(str(make_run(tmp_path, manifest={"server_args": args})), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


# --- C5 (docs/plan_multihost.md T6, E11): observed source IP, hostnames, client run ids ---

def v11_campaign(data):
    """The campaign manifest as version 11, where C5's run ids and hostnames start."""
    data["manifest_version"] = 11


def edit_node_facts(rd, node, **fields):
    """Set (a value of None: remove) fields of nodes/<node>.json."""
    path = rd / "nodes" / f"{node}.json"
    facts = json.loads(path.read_text())
    for key, value in fields.items():
        if value is None:
            facts.pop(key, None)
        else:
            facts[key] = value
    path.write_text(json.dumps(facts))


def test_a_v11_run_with_pinned_hostnames_and_run_ids_is_valid(tmp_path):
    """OD-10, OD-11 (owner, 2026-10-15): from manifest v11 every container is named after
    its host and every client row carries the run id."""
    out = vsr.validate(str(make_run(tmp_path, campaign_edit=v11_campaign)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


def test_a_v10_run_needs_neither_pinned_hostnames_nor_run_ids(tmp_path):
    """v10 renders stay byte-identical: Docker's default hostnames, empty client run ids."""
    rd = make_run(tmp_path)
    first = json.loads((rd / "clients" / "legit-1.jsonl").read_text().splitlines()[0])
    assert first["run_id"] == ""
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]


def test_a_host_observed_with_another_hosts_address_is_void(tmp_path):
    """N5: legit-2's node saw legit-1's address toward the server (two hosts, one IP)."""
    rd = multi_run(tmp_path)
    edit_node_facts(rd, "legit-2", source_ip_to_server=IPS["legit-1"])
    void_of(rd, "HOST_SOURCE_IP_MISMATCH",
            f"legit-2: the node saw source address {IPS['legit-1']}")


def test_a_client_node_without_its_source_address_is_void(tmp_path):
    rd = make_run(tmp_path)
    edit_node_facts(rd, "attacker-1", source_ip_to_server=None)
    void_of(rd, "HOST_SOURCE_IP_UNOBSERVED", "attacker-1")


@pytest.mark.parametrize("node", ["vdf-server", "legit-1", "attacker-1"])
def test_a_v11_container_with_dockers_default_hostname_is_void(tmp_path, node):
    """OD-11 (MH-02): an unpinned hostname changes the clients' effective RNG seeds."""
    rd = make_run(tmp_path, campaign_edit=v11_campaign)
    edit_node_facts(rd, node, hostname="0a1b2c3d4e5f")
    void_of(rd, "HOST_HOSTNAME_MISMATCH", f"{node}: the container's hostname is '0a1b2c3d4e5f'")


def test_a_v11_node_without_its_hostname_is_void(tmp_path):
    rd = make_run(tmp_path, campaign_edit=v11_campaign)
    edit_node_facts(rd, "attacker-1", hostname=None)
    void_of(rd, "HOST_HOSTNAME_UNOBSERVED", "attacker-1")


def test_a_v11_client_row_without_the_run_id_is_void(tmp_path):
    """N15 (OD-10): every client row of a v11 run carries the run id."""
    legit = [row("vdf", "completed_granted", i=0, run_id="")] + [
        row("vdf", i=i) for i in range(1, LEGIT_N)]
    rd = make_run(tmp_path, legit=legit, campaign_edit=v11_campaign)
    void_of(rd, "CLIENT_RUN_ID", f"legit-1: rows carry run_id '', not the run's {RUN_ID!r}")


def test_a_challenge_the_client_never_saw_breaks_the_host_correlation(tmp_path):
    rd = make_run(tmp_path)

    def challenge(rows):
        r = next(r for r in rows if r["IP"] == IPS["legit-1"] and r["Status"] == "Access Granted")
        r["Status"], r["Suspicious"] = "Challenged", "True"
    edit_csv(stream_path(rd, "end"), challenge)
    out = void_of(rd, "HOST_CHALLENGE_MISMATCH", "legit-1")
    assert void_names(out, "HOST_GRANT_MISMATCH", "legit-1")


def test_an_issuance_line_missing_for_a_host_is_void(tmp_path):
    rd = make_run(tmp_path)
    log = rd / "server_logs" / "dos_detection.log"
    lines = log.read_text().splitlines()
    first = next(i for i, line in enumerate(lines) if f"ip={IPS['attacker-1']} " in line)
    log.write_text("".join(line + "\n" for i, line in enumerate(lines) if i != first))
    void_of(rd, "HOST_ISSUED_DIGEST_MISMATCH", "attacker-1")


def test_streams_without_the_streamed_schema_cannot_be_replayed(tmp_path):
    """--record-lists full rewrites the end stream at shutdown without connection_id and
    classification: no replay, no per-IP server tallies."""
    rd = make_run(tmp_path)
    stream_path(rd, "end").write_text(
        f"Timestamp,DateTime,IP,SeqNum,Status,Suspicious\n{T0 + 9},x,10.151.0.101,1,"
        f"Access Granted,False\n")
    void_of(rd, "REPLAY_INPUT_INVALID", "connection_id")


def test_a_recorded_cpu_map_other_than_the_manifests_is_void(tmp_path):
    rd = make_run(tmp_path)
    edit_manifest(rd, {"cpu_map.attacker-1": "3"})
    void_of(rd, "CPU_MAP_MISMATCH", "attacker-1")


def test_a_driver_off_its_pinned_cpus_is_void(tmp_path):
    """The map pins the driver on cpu 6 of a seven-cpu host (k = 4 takes 2-5); the driver
    ran on 0-5."""
    rd = make_run(tmp_path, topology=topo_snapshot([(0, c, [c]) for c in range(7)]),
                  campaign_edit=lambda d: d["cpu_map"].update(driver="6"))
    edit_manifest(rd, {"driver_affinity": "0-5"})
    void_of(rd, "AFFINITY_MISMATCH", "driver")


def test_container_cpusets_off_their_map_or_overlapping_are_void(tmp_path):
    """N11: legit-2's container observed on attacker-1's core, a router on legit-2's."""
    rd = multi_run(tmp_path)
    path = rd / "docker-stats.csv.meta.json"
    meta = json.loads(path.read_text())
    meta["containers"]["as151h-legit-2-10.151.0.102"]["cpuset_effective"] = "2"
    meta["containers"]["as151brd-router0-10.151.0.254"]["cpuset_effective"] = "10"
    path.write_text(json.dumps(meta))
    out = void_of(rd, "AFFINITY_OVERLAP", "legit-2")
    assert void_names(out, "AFFINITY_MISMATCH", "as151brd-router0")


def test_a_container_the_monitor_did_not_observe_is_void(tmp_path):
    rd = make_run(tmp_path)
    path = rd / "docker-stats.csv.meta.json"
    meta = json.loads(path.read_text())
    del meta["containers"]["as100rs-ix100-10.100.0.100"]
    path.write_text(json.dumps(meta))
    void_of(rd, "AFFINITY_UNOBSERVED", "as100rs-ix100-10.100.0.100")


def test_every_hosts_node_facts_are_checked(tmp_path):
    rd = multi_run(tmp_path)
    edit_manifest(rd, {"node.legit-2.pycryptodome": "3.21.0"})
    void_of(rd, "NODE_PYCRYPTODOME", "legit-2")


@pytest.mark.parametrize("edit", [
    lambda m: m.update(winner_worker=1),
    lambda m: m.update(hashes_attempted_per_worker=[999, 1000]),
], ids=["nonce-outside-the-winners-stride", "hashes-not-summing-to-attempts_total"])
def test_an_inconsistent_hashcash_partition_is_void(tmp_path, edit):
    """N9 (keys of the Hashcash backend's _assemble_result), k = 2."""
    rd = make_run(tmp_path, "hashcash", k=2)

    def corrupt(rows):
        edit(next(r for r in rows if r["outcome"] == "completed_redeemed")["backend_metrics"])
    edit_jsonl(rd / "clients" / "attacker-1-w1.jsonl", corrupt)
    void_of(rd, "POW_PARTITION_INCONSISTENT", "attacker-1-w1")


# --- §12 item 5 (owner, 2026-10-15: FB-1..FB-5 (a)): per-CPU interference ----------------
# make_run's load window (F-20) is T0+3 .. T0+9 plus the 1 s grace: its monitor ticks are
# samples 10..17 (sample i + 1 at T0 - 6 + i), so every share covers 7 s of its cpu.

CPU_STAT_COLUMNS = ["sample_index", "monotonic_ns", "timestamp_utc", "cpu", "user", "nice",
                    "system", "idle", "iowait", "irq", "softirq", "steal", "guest",
                    "guest_nice"]
LOAD_TICKS = range(10, 18)
IDLE = {"idle": 100}
LEGIT_2 = "as151h-legit-2-10.151.0.102"
MONITOR = SEED_DIR / "tools" / "cgroup_monitor.py"


def write_cpu_stats(rd, inside, outside=None, cpus=range(11), keep=None):
    """cpu-stats.csv on make_run's 19 ticks. Each second, a cpu's cumulative jiffies grow by
    inside.get(cpu, IDLE) between two ticks of the load window and by outside.get(cpu, IDLE)
    otherwise (``outside`` None: as inside). ``keep(index)`` False leaves a tick out."""
    outside = inside if outside is None else outside
    totals = {cpu: dict.fromkeys(CPU_STAT_COLUMNS[4:], 0) for cpu in cpus}
    with open(rd / "cpu-stats.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(CPU_STAT_COLUMNS)
        for i in range(19):
            index, t = i + 1, T0 - 6 + i
            rates = inside if {index - 1, index} <= set(LOAD_TICKS) else outside
            for cpu in cpus:
                if i:
                    for field, n in rates.get(cpu, IDLE).items():
                        totals[cpu][field] += n
                if keep is None or keep(index):
                    w.writerow([index, int(t * 1e9), utc(t), cpu,
                                *(totals[cpu][f] for f in CPU_STAT_COLUMNS[4:])])


def drop_usage(rd, container):
    """Remove ``container``'s rows from docker-stats.csv."""
    path = rd / "docker-stats.csv"
    with open(path, newline="") as fh:
        header, *body = list(csv.reader(fh))
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(r for r in body if r[3] != container)


def add_usage(rd, container, usec_per_second):
    """docker-stats.csv rows of ``container`` on make_run's 19 ticks (cumulative usage),
    instead of the ones make_run wrote."""
    drop_usage(rd, container)
    with open(rd / "docker-stats.csv", "a", newline="") as fh:
        w = csv.writer(fh)
        for i in range(19):
            t = T0 - 6 + i
            w.writerow([i + 1, int(t * 1e9), utc(t), container, usec_per_second * i,
                        usec_per_second * i, 0, 0, 4096, 4096, 4096, 1, 2])


def interference(out):
    return out["report"]["interference"]


def test_the_shares_of_one_cpu_between_two_ticks():
    """FB-2: wall = Δ(user .. steal), guest and guest_nice already inside user and nice;
    busy = wall − Δ(idle + iowait). FB-3: own is the cgroup usage in jiffies, foreign the
    rest of busy (the total). FB-4: irq and softirq apart. TOPO-04 (owner, 2026-10-19): the
    foreign-process share is busy − irq − softirq − steal − own, and steal is apart too.
    700 jiffies at 100 Hz: 7 s."""
    zero = dict.fromkeys(CPU_STAT_COLUMNS[4:], 0)
    last = dict(zero, user=28, nice=5, system=10, idle=640, iowait=7, irq=4, softirq=3,
                steal=3, guest=20, guest_nice=2)
    record, reason = vsr.cpu_interference(zero, last, 250_000, 100)
    assert reason is None
    assert record == pytest.approx({"wall_s": 7.0, "busy_share": 53 / 700,
                                    "own_share": 25 / 700, "foreign_share": 28 / 700,
                                    "foreign_process_share": 18 / 700,
                                    "irq_share": 4 / 700, "softirq_share": 3 / 700,
                                    "steal_share": 3 / 700})
    record, reason = vsr.cpu_interference(zero, last, None, 100)
    assert reason is None and record["own_share"] is None and record["foreign_share"] is None
    assert record["foreign_process_share"] is None
    assert record["steal_share"] == pytest.approx(3 / 700)
    assert record["busy_share"] == pytest.approx(53 / 700)
    assert vsr.cpu_interference(last, zero, 0, 100) == (
        None, "a /proc/stat counter of this cpu decreased between the two ticks")
    assert vsr.cpu_interference(zero, zero, 0, 100) == (
        None, "no /proc/stat time passed on this cpu between the two ticks")


def test_the_validator_reads_the_per_cpu_fields_the_monitor_writes():
    import importlib.util
    spec = importlib.util.spec_from_file_location("cgroup_monitor", MONITOR)
    monitor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(monitor)
    assert list(vsr.CPU_STAT_FIELDS) == monitor.CPU_STAT_FIELDS == CPU_STAT_COLUMNS[4:]
    assert monitor.CPU_STAT_COLUMNS == CPU_STAT_COLUMNS
    assert vsr.CPU_STAT_TOTAL == ("user", "nice", "system", "idle", "iowait", "irq", "softirq",
                                  "steal")


def test_interference_on_the_server_and_every_exclusive_legit_core(tmp_path, monkeypatch):
    """FB-1..FB-5 on a 2+2 run: the server's cpu 0 and legit-2's cpu 10 are measured;
    legit-1's core 1, which the map shares with the routers, the IX and the monitor, is not.
    On cpu 0, of 700 jiffies in 7 s: busy 49 (user 21, system 7, irq 7, softirq 14; iowait
    counts as idle) and own 28 (the server container's 40 ms a second), so foreign 21 =
    3 %, all of it irq and softirq: the foreign-process share, the gate (TOPO-04), is 0.
    softirq 2 % flags; irq exactly 1 % is not above the threshold. A flag, never VOID."""
    monkeypatch.setattr(vsr, "USER_HZ", 100)
    rd = multi_run(tmp_path, samples=[(i + 1, T0 - 6 + i, 40_000 * i, 4096) for i in range(19)])
    write_cpu_stats(rd, {0: {"user": 3, "system": 1, "irq": 1, "softirq": 2, "iowait": 1,
                             "idle": 92},
                         10: {"user": 4, "system": 1, "idle": 95}})
    add_usage(rd, LEGIT_2, 50_000)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    rep = interference(out)
    assert rep["status"] == "measured" and rep["user_hz"] == 100
    assert rep["threshold_share"] == 0.01
    assert rep["window"] == {"start": T0 + 3, "end": T0 + 10}
    assert rep["ticks"] == {"first": {"sample_index": 10, "timestamp": T0 + 3},
                            "last": {"sample_index": 17, "timestamp": T0 + 10}, "count": 8}
    assert set(rep["cores"]) == {"0", "1", "10"}
    assert rep["cores"]["1"] == {"owners": ["infra", "legit-1", "monitor"],
                                 "status": "shared_by_map"}
    server = rep["cores"]["0"]
    assert server["status"] == "measured" and server["owners"] == ["vdf-server"]
    assert server["own_containers"] == [SERVER] and server["wall_s"] == pytest.approx(7.0)
    assert {s: server[f"{s}_share"] for s in ("busy", "own", "foreign", "foreign_process",
                                              "irq", "softirq", "steal")} == \
        pytest.approx({"busy": 0.07, "own": 0.04, "foreign": 0.03, "foreign_process": 0.0,
                       "irq": 0.01, "softirq": 0.02, "steal": 0.0})
    assert server["above_threshold"] == ["softirq"]
    legit = rep["cores"]["10"]
    assert legit["owners"] == ["legit-2"] and legit["own_containers"] == [LEGIT_2]
    assert legit["busy_share"] == pytest.approx(0.05) and legit["own_share"] == pytest.approx(0.05)
    assert legit["foreign_share"] == pytest.approx(0.0) and legit["above_threshold"] == []
    flags = [f for f in out["report"]["flags"] if f["code"] == "FOREIGN_BUSY_ABOVE_THRESHOLD"]
    assert len(flags) == 1
    assert "cpu 0 (vdf-server): softirq 0.0200" in flags[0]["detail"]
    assert "foreign" not in flags[0]["detail"]
    assert "irq 0.0100" not in flags[0]["detail"] and "cpu 10" not in flags[0]["detail"]
    assert "INTERFERENCE_UNMEASURED" not in flag_codes(out)


def test_only_the_ticks_inside_the_load_window_count(tmp_path, monkeypatch):
    """FB-1: cpu 0 is fully busy before T0+3 and after T0+10 and idle inside. The server
    container's 1 ms a second is then more than the cpu's busy time: foreign is signed."""
    monkeypatch.setattr(vsr, "USER_HZ", 100)
    rd = make_run(tmp_path)
    write_cpu_stats(rd, {}, outside={0: {"user": 100}}, cpus=range(6))
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    rep = interference(out)
    assert set(rep["cores"]) == {"0", "1"} and rep["cores"]["1"]["status"] == "shared_by_map"
    core = rep["cores"]["0"]
    assert core["wall_s"] == pytest.approx(7.0) and core["busy_share"] == 0
    assert core["own_share"] == pytest.approx(0.001)
    assert core["foreign_share"] == pytest.approx(-0.001)
    assert not flag_codes(out) & {"FOREIGN_BUSY_ABOVE_THRESHOLD", "INTERFERENCE_UNMEASURED"}


@pytest.mark.parametrize("rates", [{"irq": 1, "softirq": 1, "steal": 2, "idle": 96},
                                   {"steal": 5, "idle": 95}])
def test_irq_softirq_and_steal_are_in_the_total_foreign_share_but_not_its_gate(
        tmp_path, monkeypatch, rates):
    """TOPO-04 (owner, 2026-10-19): FB-0's foreign share counted irq, softirq and steal
    time, so the run's own network softirq or a hypervisor's steal read as foreign load. The
    gate is now the foreign-process share, busy − irq − softirq − steal − own; the total
    (busy − own) is reported beside it. Server cpu 0 here: irq and softirq at most 1 %,
    steal 2 or 5 %, own 0.1 % (make_run's 1 ms a second): a total above 1 %, no flag."""
    monkeypatch.setattr(vsr, "USER_HZ", 100)
    rd = make_run(tmp_path)
    write_cpu_stats(rd, {0: rates}, cpus=range(6))
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert "FOREIGN_BUSY_ABOVE_THRESHOLD" not in flag_codes(out), out["report"]["flags"]
    core = interference(out)["cores"]["0"]
    assert core["above_threshold"] == []
    busy = (100 - rates["idle"]) / 100
    assert core["foreign_share"] == pytest.approx(busy - 0.001)
    assert core["foreign_process_share"] == pytest.approx(-0.001)
    assert core["steal_share"] == pytest.approx(rates["steal"] / 100)


def test_a_foreign_process_share_above_one_percent_flags_the_run(tmp_path, monkeypatch):
    """TOPO-04: a process outside the server container takes 1.9 % of its cpu (user time
    2 %, own 0.1 %): the gate flags it, never VOID."""
    monkeypatch.setattr(vsr, "USER_HZ", 100)
    rd = make_run(tmp_path)
    write_cpu_stats(rd, {0: {"user": 2, "idle": 98}}, cpus=range(6))
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    core = interference(out)["cores"]["0"]
    assert core["above_threshold"] == ["foreign_process"]
    assert core["foreign_process_share"] == pytest.approx(0.019)
    assert core["foreign_share"] == pytest.approx(0.019)
    (flag,) = [f for f in out["report"]["flags"] if f["code"] == "FOREIGN_BUSY_ABOVE_THRESHOLD"]
    assert "cpu 0 (vdf-server): foreign_process 0.0190" in flag["detail"]


def unmeasured_flags(out):
    return [f["detail"] for f in out["report"]["flags"] if f["code"] == "INTERFERENCE_UNMEASURED"]


@pytest.mark.parametrize("build", [make_run, multi_run], ids=["1+1", "2+2"])
def test_a_default_run_is_measured_and_not_flagged(tmp_path, build):
    """make_run writes what a comparison run has since C3: the per-CPU stats and every
    container's usage; its interference is measured, with no flag."""
    out = vsr.validate(str(build(tmp_path)), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    rep = interference(out)
    assert rep["status"] == "measured" and rep["cores"]["1"]["status"] == "shared_by_map"
    assert all(c["status"] in ("measured", "shared_by_map") for c in rep["cores"].values())
    assert not flag_codes(out) & {"FOREIGN_BUSY_ABOVE_THRESHOLD", "INTERFERENCE_UNMEASURED"}


def test_a_run_without_per_cpu_stats_is_flagged_unmeasured_and_stays_valid(tmp_path):
    """Owner, 2026-10-15: interference that cannot be measured flags the run, never VOID."""
    rd = make_run(tmp_path)
    (rd / "cpu-stats.csv").unlink()
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    rep = interference(out)
    assert rep["status"] == "unmeasured" and "cpu-stats.csv" in rep["reason"]
    assert "cores" not in rep and "FOREIGN_BUSY_ABOVE_THRESHOLD" not in flag_codes(out)
    assert unmeasured_flags(out) == [f"per-CPU interference not measured: {rep['reason']}"]


def test_one_tick_inside_the_load_window_is_flagged_unmeasured(tmp_path):
    rd = make_run(tmp_path)
    write_cpu_stats(rd, {}, cpus=range(6), keep=lambda index: index not in LOAD_TICKS[1:])
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    rep = interference(out)
    assert rep["status"] == "unmeasured"
    assert rep["reason"] == "1 monitor tick(s) inside the load window; two are needed"
    assert unmeasured_flags(out) == [
        "per-CPU interference not measured: 1 monitor tick(s) inside the load window; two "
        "are needed"]


def test_a_core_without_its_containers_usage_has_no_foreign_share(tmp_path):
    """FB-3: own is the usage of the container whose cpuset is exactly the cpu. Without
    legit-2's usage rows, or with no container on cpu 10 alone, cpu 10 has no own or foreign
    share; its busy, irq and softirq shares stay, and softirq still flags."""
    rd = multi_run(tmp_path)
    write_cpu_stats(rd, {10: {"user": 4, "softirq": 2, "idle": 94}})
    drop_usage(rd, LEGIT_2)
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    core = interference(out)["cores"]["10"]
    assert core["status"] == "measured" and core["own_containers"] == [LEGIT_2]
    assert core["own_share"] is None and core["foreign_share"] is None
    assert core["foreign_process_share"] is None
    assert core["foreign_reason"] == (f"docker-stats.csv has no usage of {LEGIT_2} at the "
                                      f"first or last tick")
    assert core["busy_share"] == pytest.approx(0.06) and core["above_threshold"] == ["softirq"]
    assert "FOREIGN_BUSY_ABOVE_THRESHOLD" in flag_codes(out)
    assert unmeasured_flags(out) == [f"per-CPU interference not measured: cpu 10 (legit-2): "
                                     f"{core['foreign_reason']}"]
    path = rd / "docker-stats.csv.meta.json"
    meta = json.loads(path.read_text())
    meta["containers"][LEGIT_2]["cpuset_effective"] = "9-10"   # also VOID (AFFINITY_*)
    path.write_text(json.dumps(meta))
    out = vsr.validate(str(rd), "attack")
    core = interference(out)["cores"]["10"]
    assert core["own_containers"] == [] and core["foreign_share"] is None
    assert core["foreign_reason"] == "no container's cpuset is exactly this cpu"
    assert unmeasured_flags(out) == ["per-CPU interference not measured: cpu 10 (legit-2): "
                                     "no container's cpuset is exactly this cpu"]


def test_a_core_without_its_cpu_row_is_flagged_unmeasured(tmp_path):
    """A core the map gives to one role with no row in cpu-stats.csv at the window's ticks
    is unmeasured, and the run is flagged."""
    rd = multi_run(tmp_path)
    write_cpu_stats(rd, {}, cpus=[c for c in range(11) if c != 10])
    out = vsr.validate(str(rd), "attack")
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    core = interference(out)["cores"]["10"]
    assert core["status"] == "unmeasured"
    assert unmeasured_flags(out) == [f"per-CPU interference not measured: cpu 10 (legit-2): "
                                     f"{core['reason']}"]


# --- D5 (owner, 2026-10-15): the run's commit lies in the foundation commit's scope --------

def test_a_run_whose_commit_changed_code_after_the_foundation_is_void(tmp_path):
    """make_run's scratch checkout (calibration_fixture.build) has the foundation and the
    anchor commits; a later commit of validator code takes the run out of the scope."""
    rd = make_run(tmp_path)
    root = pathlib.Path(vsr.CALIBRATION_ROOT)
    path = root / "experiments" / "seed" / "validation" / "validate_seed_run.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# changed\n")
    calibration_fixture.git(root, "add", "-A")
    calibration_fixture.git(root, "commit", "-q", "-m", "a code change")
    head = calibration_fixture.git(root, "rev-parse", "HEAD")
    edit_manifest(rd, {"git_head": head, "git_head_after_teardown": head})
    void_of(rd, "CALIBRATION_FOUNDATION_SCOPE", "experiments/seed/validation/validate_seed_run.py")


# --- CAL-5 (owner, 2026-10-19): the tree a run ended with is the one it started with --------
GIT_STATE = {"git_head": "e" * 40, "git_dirty": "True", "git_status_sha256": "0" * 64}


@pytest.mark.parametrize("key", sorted(GIT_STATE))
def test_a_run_whose_git_state_changed_before_teardown_is_void(tmp_path, key):
    """The driver records HEAD and the porcelain again after teardown; another value than
    the render's VOIDs the run."""
    rd = make_run(tmp_path, manifest={key + "_after_teardown": GIT_STATE[key]})
    out = void_of(rd, "GIT_STATE_CHANGED", f"{key} ")
    assert codes(out) == {"GIT_STATE_CHANGED"}, out["void_reasons"]
    (detail,) = details(out, "GIT_STATE_CHANGED")
    assert repr(GIT_STATE[key]) in detail and "after teardown" in detail


@pytest.mark.parametrize("key", sorted(GIT_STATE))
def test_a_run_without_its_git_state_after_teardown_is_void(tmp_path, key):
    rd = make_run(tmp_path, manifest={key + "_after_teardown": None})
    out = void_of(rd, "GIT_STATE_CHANGED", f"{key}_after_teardown not recorded")
    assert codes(out) == {"GIT_STATE_CHANGED"}, out["void_reasons"]


def test_the_validator_compares_the_keys_seed_arms_records():
    assert tuple(sorted(GIT_STATE)) == tuple(sorted(vsr._seed_arms().GIT_STATE_KEYS))


def test_a_run_that_records_another_foundation_is_void(tmp_path):
    """D5 part 3: the run's foundation_commit must be the anchor's."""
    rd = make_run(tmp_path, manifest={"foundation_commit": "9" * 40})
    void_of(rd, "CALIBRATION_FOUNDATION_MISMATCH", "the run records foundation_commit")
