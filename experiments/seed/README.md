# SEED Emulator experiment

**Status:** active · **Mechanism:** seedemu → Docker · **Results:** `experiments/results/<class>/<experiment>/` · **Scale:** 3 autonomous systems

Runs the detection server and its clients as a real routed network built with the
[SEED Emulator](https://github.com/seed-labs/seed-emulator), so that clients reach the server
across BGP-peered autonomous systems rather than over a local bridge. All experiments use the
split protocol (`--protocol-mode split`): Phase A issues the challenge, Phase B redeems the proof.

## File map

Top level: the hand-run drivers and the campaign contract.

- `README.md`: this procedure.
- `campaign_manifest.json`: the pinned settings of the comparison campaign (`COMPARISON=1`),
  among them the host map and the per-host CPU map (schema 6).
- `run_attack.sh`: one repetition of the attack experiment.
- `run_baseline.sh`: one repetition of the baseline experiment.
- `run_comparison.sh`: one comparison run, or the in-container calibration check (`CALCHECK=1`).
- `run_comparison_apptainer.sh`: one comparison run on the Apptainer backend (no Docker, no
  sudo; see "Apptainer backend" below).
- `run_campaign_apptainer.sh`: the campaign runner of the Apptainer backend (windows, pre-run
  gate, live foreign-load watcher, V-4 abort, retries; see "Campaign runner" below).

`topologies/`: the seedemu topologies and their CPU pinning.

- `vdf_seed_attack.py`: the attack topology (server, legit hosts, attacker hosts); comparison and
  CALCHECK modes.
- `vdf_seed_baseline.py`: the baseline topology (4 legit clients and control-1).
- `make_cpuset_override_attack.py`: the compose override that pins the attack topology to cores.

`lib/`: modules imported by another group, or run by a driver and imported by a group.

- `seed_arms.py`: the arm switch, the comparison contract and the campaign-manifest loader.
- `cpu_topology.py`: the host CPU topology and the core-map check (run by `run_comparison.sh` too).
- `calibration_binding.py`: binds a run to a passing calibration check (run by `run_comparison.sh` too).
- `apptainer_backend.py`: the Apptainer backend (images, node plan, network fabric, node
  scopes, host records), run by `run_comparison_apptainer.sh`.
- `foreign_load.py`: V-4, the two-tier foreign-load rule, imported by the validator and the
  campaign runner (one rule for the VOID and the abort).
- `campaign_runner.py`: the campaign runner (the seeded order, the windows, the gate, the
  watcher, the retries), run by `run_campaign_apptainer.sh`.
- `bootstrap_bounds.py`: the one nearest-rank percentile rule of every bootstrap interval, in exact
  arithmetic (ranks 250 and 9 750 of 10 000; AGG-5, STATS-05), imported by the aggregator, the
  calibration check and the analysis repository's `calcheck_equal_time_ci.py`.

`validation/`: verdicts and aggregates over run directories.

- `validate_seed_run.py`: the comparison-run validator (VALID or VOID), with a record per host.
- `reduction_factor.py`: the Reduction Factor of a defense-off run and a defended run.
- `aggregate_campaign.py`: the campaign aggregate of the runs a batch's `runs.json` lists, per
  arm × k.

`calibration/`: calibration of the SEED nodes.

- `container_calibration_check.py`: the in-container calibration check of every host (host side
  and node agent).
- `in_node.py`: runs one measurement inside a campaign image under the node's launch chain, with
  host-side provenance (git state, image identity, launch chain, host records) and a git shim
  inside that answers only the tools' own queries (C11 under D-9; the images have no git). Every
  timed measurement first passes the campaign runner's pre-run gate on its cpus (slurm-step:
  and their SMT siblings) under the host's window policy (owner decision B, 2026-11-05; exit 3
  and no record when it does not pass), and is sampled record-only while it runs (B2). The
  tools' own busy-process check is a no-op inside the container's pid namespace and says so
  (decision C). `refusal_problems`, `gate_problems` and `provenance_problems` are the checks
  every reader applies (owner decision D).
- `in_node_env.py`: the in-node record's path as the measured command sees it
  (`SEED_IN_NODE_RECORD`); the measuring tools store it, the record writers pin it (owner
  decision D, IN_NODE_PROVENANCE).
- `steady_warmup.py`: the mandatory warm-up with a steady-frequency check before a C11
  measurement's first timed sample (owner Q4, FIX-LIST W); in_node sets `SEED_STEADY_WARMUP`.
- `idle_spread_check.py`: the idle per-cpu spread and drift check (Step 6b's equivalent): VDF,
  Hashcash and Equi-X speed on every planned legit and attacker cpu in two interleaved passes; a
  drift above 3 % is a STOP.
- `v1_reference.py`: V-1's idle references, every measured VDF client cpu's eval time at every T
  level with a linear fit, and the V-1 comparison rule (ratio bound 0.05).

`tools/`: standalone helpers, run by path; they import nothing from `experiments/seed`.

- `affinity_sampler.py`: one affinity snapshot of every thread of every node of an Apptainer
  run.
- `cgroup_monitor.py`: the host-side cgroup v2 sampler of comparison runs.
- `docker_monitor.sh`: the docker-stats sampler of `run_attack.sh` and `run_baseline.sh`.
- `make_cpuset_override.py`: the compose override that pins the baseline topology to cores.
- `node_info.py`: a node's facts, run inside every comparison node.
- `runs_index.py`: adds a run directory to a comparison batch's `runs.json`, under a lock.

## Where new files go

- Extend an existing file before creating a new one.
- A new topology goes in `topologies/`. A variant extends an existing topology with
  parameters; it is never a copy.
- `lib/`: imported by another group, or run by a driver and imported by a group.
- Validators, per-host records and aggregators go in `validation/`.
- Calibration goes in `calibration/`.
- A standalone helper that imports nothing from `experiments/seed` goes in `tools/`.
- The top level holds only hand-run drivers, `README.md` and `campaign_manifest.json`.
- No new subfolder without owner approval.
- Import seed modules by plain name. A file outside `lib/` that imports a lib module starts
  with the SEED_LIB block:

  ```python
  SEED_LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'lib')
  if os.path.isdir(SEED_LIB) and SEED_LIB not in sys.path:
      sys.path.insert(0, SEED_LIB)
  ```

## Topology scripts

| Script | Scenario | Nodes |
|---|---|---|
| `topologies/vdf_seed_attack.py` | **Attack pilot and comparison runs.** 1 server (AS-150), legit hosts (AS-151), attacker hosts (AS-152). The pilot builds 1 legit client and 1 attacker with 2 worker processes; a comparison run builds the campaign manifest's `legit-1..L` and `attacker-1..A`. BGP peering via IX-100. `SELECTOR_MODE` env var: `stateful` (default) or `stateless`. | 1 + L + A hosts + 3 routers + IX (pilot: 3 hosts) |
| `topologies/vdf_seed_baseline.py` | **Baseline.** 1 server (AS-150), 4 legit clients + 1 control (AS-151), empty AS-152 (topology parity). `CONDITION` env var: `no-challenge` (max-conn 5) or `min-challenge` (max-conn 0). `SELECTOR_MODE`: `stateful` (default) or `stateless`. | 6 hosts + 3 routers + IX |

### CPU pinning

Every measured component runs on its own cores, so an experiment measures VDF or PoW behaviour
and not CPU contention. `topologies/make_cpuset_override_attack.py` writes the pinning:

- **Pilot (`run_attack.sh`; no `--attacker-k`):** a fixed layout for a 6-core host.

  | Core | Component |
  |---|---|
  | 0 | vdf-server |
  | 1 | legit-1 |
  | 2–3 | attacker-1 (2 worker processes, 1 source address) |
  | 4 | routers |
  | 5 | control / internet map |

  The attacker's two workers share one source IP (`10.152.0.101`), so both feed the same
  per-source counter: one adversary with a two-core machine, not two adversaries.
- **Comparison (`run_comparison.sh`; `--attacker-k K`):** the campaign manifest's `cpu_map`
  gives the cpus of every host, of the infrastructure (routers and IX), of the monitor and,
  optionally, of the driver ([Comparison mode](#comparison-mode-run_comparisonsh)). No core is
  fixed in code.

### Hosts

`vdf-server` (`10.150.0.100`). The pilot builds `legit-1` (`10.151.0.101`) and `attacker-1`
(`10.152.0.101`). A comparison run builds the campaign manifest's `hosts`: `legit-1..L` in
AS-151 and `attacker-1..A` in AS-152, one source IP each (manifest version 10: one of each, at
the pilot's addresses).

## Run from the repository root — always

Both scripts end with `emu.compile(Docker(), './output', override=True)`. **`./output` is
resolved against the current working directory, not the script's location.** Running a script
from inside `experiments/seed/` would create a nested `experiments/seed/output/` while
`cd output && docker compose up` at the repository root builds the *previous, stale* topology.
Neither mistake raises an error.

```bash
cd <checkout>                                # always the repository root
export SEED_PYTHON=<seed-emulator venv>/bin/python3   # no default (F-19)

sudo iptables -P FORWARD ACCEPT              # mandatory in every WSL session

# data/vdf_params.txt is tracked: never regenerate it (git checkout -- data/vdf_params.txt restores it)
# the render creates its run directory, experiments/results/<class>/<experiment>/<mode>/<stamp>_r<idx>/
# (<class>: RESULTS_CLASS, else exp-h100 on a host with an H100 GPU, else exp-pc)

# Compile one scenario. The `spy` alias does NOT resolve in non-interactive shells.
"$SEED_PYTHON" experiments/seed/topologies/vdf_seed_attack.py
#   ...or, for the baseline scenario:
"$SEED_PYTHON" experiments/seed/topologies/vdf_seed_baseline.py

cd output && docker compose build && docker compose up -d
```

## Prerequisites

- `data/vdf_params.txt` is tracked in git and used as is. It is **not** generated at container
  start under SEED, and it must never be regenerated on the host: that would change N and its
  pinned sha256.
- The output directories referenced in the start commands must exist on the host; shell
  redirection does not create them.
- `VDF_N_BITS=64` fast sanity runs are **not** available under SEED: the topologies pass no
  `--params-file`, so the server reads its default `/vdf/data/vdf_params.txt`, the tracked file.
  `VDF_PARAMS_FILE` in the attack server command is inert; the server refuses a value that names
  another file (F-20, `b0469d5`).
- The baseline topology gates on `MIN_MODULUS_BITS = 2047` and refuses to compile if the
  params file has a smaller modulus (override with `ALLOW_SMALL_MODULUS=1`).

## Running and shutting down

### Attack pilot (`topologies/vdf_seed_attack.py`)

- `docker compose up -d` starts everything, including clients.
- Clients wait `BGP_WARMUP_SEC` before dialing out: 0 s in a pilot render
  (`vdf_seed_attack.py`), 20 s in a comparison render (`seed_arms.COMPARISON_WARMUP_SEC`, which
  also lets the host monitor start first); only the baseline topology waits 90 s
  (`vdf_seed_baseline.py`).
- Timeline of a time-based pilot render (seconds after the warm-up; `WINDOW_A_SEC` 10,
  `WINDOW_B_SEC` 180, `WINDOW_C_SEC` 10 in `vdf_seed_attack.py`):
  - **0–10:** Window A — legit only
  - **10–190:** Window B — legit + attacker (2 workers, burst rate)
  - **190–200:** Window C — legit only, recovery
  A count-based render also starts the attackers `WINDOW_A_SEC` after the legit client; a
  schema-7 comparison render follows the campaign manifest's timeline (see "The time-bounded
  attack" below).
- The server exits cleanly via `--idle-timeout 60` after all clients finish and no new
  connections arrive for 60 seconds.
- **Generate the cpuset override before `docker compose up`:**
  ```bash
  python3 experiments/seed/topologies/make_cpuset_override_attack.py output
  ```
  This writes `output/docker-compose.override.yml` with the core pinning described above.
  Without it, VDF computation times include scheduling noise.

### Baseline (`topologies/vdf_seed_baseline.py`)

- Clients sleep 90 seconds for BGP convergence, then run autonomously.
- The server uses `--shutdown-after` and exits when all expected connections are served.
- `run_baseline.sh` orchestrates the full cycle: render → build → up → wait for
  `TERMINATION` log line → teardown → rescue logs → validate → VALID/VOID verdict.
- **Generate the cpuset override before running:**
  ```bash
  python3 experiments/seed/tools/make_cpuset_override.py output
  ```

### Shutdown rules

- **Attack pilot:** The server exits cleanly via `--idle-timeout 60` after clients finish.
  Then `docker compose down` (from `output/`) removes containers and resets rate-limit
  counters for the next run.
- **Baseline:** `run_baseline.sh` handles teardown automatically with `docker compose down`.
- Server-side CSVs land in `logs/`, not in the run directory. Copy them into the run directory
  immediately after stopping — log files are opened with `mode='w'` and the next run overwrites
  them.

## Arm switch (VDF or PoW, one client for both)

With no switch set, both topologies render exactly the commands they always
rendered: the VDF detection server and `src.dos.vdf_client`, the frozen
launchers of Experiments 1-3. `tests/experiments/seed_default_commands.json`
pins those commands. The switches are environment variables read by
`lib/seed_arms.py`:

| Variable | Effect |
|---|---|
| `ARM=hashcash` | The server node runs `src.pow.server` with every shared flag of the VDF command (same values), minus the VDF-only flags. Requires `SELECTOR_MODE=stateless` and `POW_CALIBRATION_FILE`. Outside comparison mode Equi-X is refused, because `libequix.so` is not provisioned on the nodes. |
| `CLIENT_IMPL=unified` | Every client runs `src.split_client.client` with the same flags as the frozen client. This is the default for `ARM=hashcash` and opt-in for `ARM=vdf`, where it gives both arms one client path. |
| `COMPARISON=1` | Comparison mode for VDF-vs-PoW runs: every arm defaults to the unified client and `CLIENT_IMPL=vdf_client` is refused (`scripts/split/check_comparison_set.py`). Requires `SELECTOR_MODE=stateless`. Unset, the defaults are unchanged; Experiments 1-3 do not set it. |
| `POW_CALIBRATION_FILE=<repo-relative path>` | The calibration record, mounted at `/vdf/<path>`; its SHA-256 goes into `run_manifest.txt`. |
| `SOLVE_TIMEOUT=<s>` | Solve deadline for the unified client (default 180). |
| `ATTACKER_SOLVER_WORKERS=<W>` | Intra-challenge workers per attacker process. PoW with `ATTACKER_ABANDON=false` only. The two attacker processes remain the inter-challenge dimension. |

`run_manifest.txt` lists these settings only when the run leaves the default
path. The Experiment 1-3 readers read both client schemas: see
`experiments/scripts/vdf/client_records.py`.

## Comparison mode (`run_comparison.sh`)

A comparison run is the attack topology under the campaign contract: the stateless VDF arm
against the Hashcash and Equi-X arms, every arm with the unified client, so that the arms differ
only in the puzzle. `run_comparison.sh` makes one run per call and sets `COMPARISON=1` itself.
The campaign manifest (`campaign_manifest.json`) pins every value that makes runs comparable;
the render refuses an effective value that differs from it, and the validator checks the run
against it again. Equi-X runs only here: the driver mounts `~/.local/opt/equix/lib` read-only
into the nodes (D-7).

```bash
EXPERIMENT=<batch> CALCHECK_RUN=<passing check's run directory> ARM=hashcash ATTACKER_K=4 \
    SEED_PYTHON=<seed-emulator venv>/bin/python3 ./experiments/seed/run_comparison.sh <run index>
```

| Variable | Meaning (default) |
|---|---|
| `ARM` | `vdf`, `hashcash` or `equix` (`vdf`) |
| `ATTACKER_K` | k: a value of the manifest's `attacker_k_allowed` for the profile, with attacker cpus for every attacker host |
| `EXPERIMENT` | the batch; required for a campaign-profile run (OD-13), else `seed-comparison` |
| `CAMPAIGN_PROFILE` | `campaign` or `smoke` (`campaign`); a smoke run goes to `misc` |
| `LEGIT_HOSTS`, `ATTACKER_HOSTS` | must equal the lengths of the manifest's host lists (1) |
| `CALCHECK_RUN` | the repository-relative directory of a passing calibration check; required unless `CALCHECK=1` |
| `CALCHECK` | `1`: the calibration check instead of a run (`0`) |
| `DEFENSE` | `on` or `off` (`on`; next section) |
| `POW_CALIBRATION_FILE` | the PoW arm's record; only the record the manifest pins is accepted |
| `MAX_WAIT_SEC`, `STOP_WAIT_SEC` | the waits for the clients (1800) and for the server's stop (120); recorded, not pinned |
| `ALLOW_VIRTUALIZED_HOST` | `1` accepts a host that reports a hypervisor; such a run is campaign-ineligible (0; D-A5) |
| `LEGIT_COUNT`, `LEGIT_INTERVAL`, `ATTACKER_COUNT`, `ATTACKER_INTERVAL`, ... | passed to the render, which compares them with the pinned values (schema 7: no counts, and `LEGIT_INTERVAL` may stay unset, below) |

Sequence: the CPU-topology check of the run's map and the calibration binding (nothing starts if
either fails) → `sudo -n /usr/sbin/iptables -P FORWARD ACCEPT` (D-8, the only privileged
command) → the render (`SKIP_TEARDOWN=1`, a UTC stamp) → the cpuset override from the map →
`docker compose build` and `up -d` → the host-side cgroup monitor, pinned to the map's monitor
cpu → the wait for every client's exit file → the server's stop through `ctrl/server.stop` →
`docker compose down` → the git state again (CAL-5) → `validate_seed_run.py` → `VALID` or
`VOID`. When the map pins the driver, the driver pins itself to those cpus first. The render
records the checkout's HEAD and porcelain (`git_head`, `git_dirty`, `git_status_sha256`, from
`seed_arms.git_provenance`); after teardown the driver records them again with the suffix
`_after_teardown` (`seed_arms.git_state_items`). A run whose two records differ, or that lacks
the second, is VOID (`GIT_STATE_CHANGED`), and such a calibration check binds no run
(`CALIBRATION_GIT_STATE_CHANGED`; DLOG 2026-10-19). An edit reverted before teardown leaves no
trace: RB-07 checks the tree before every batch. The run directory holds `run_manifest.txt`,
`topology.json`, the archived `docker-compose.yml` and override, the monitor's
`docker-stats.csv` and per-CPU `cpu-stats.csv`, `nodes/`, `ctrl/`, `server_logs/`, the client
files and `validation.json`. The driver never truncates `<repo>/logs` and never runs
`docker network prune`, `docker exec`, `docker stats` or another sudo command.

### Hosts and CPU map (campaign manifest schema 6)

- `hosts` names every host: `server` (`vdf-server`, AS-150), the list `legit` (`legit-1..L`)
  and the list `attacker` (`attacker-1..A`), each `{name, asn, ip}`. Names follow that order;
  an IP is unique and lies in `10.<asn>.0.100 .. 10.<asn>.0.199`. Every legit host is built in
  AS-151 and every attacker host in AS-152; the render refuses another AS (OD-23 deferred).
- A legit host may name a cohort of the optional top-level `legit_cohorts` (`legit_count`,
  `legit_interval`, `legit_jitter`; the name `default` is reserved) and runs that schedule
  instead of the pinned one (OD-3 b). An attacker host may give `start_offset_s` (default 0),
  added to the nominal attack start (OD-9).
- Seeds: legit host i gets `seed_base·r + legit_offset + (i−1)·legit_host_stride`; process w of
  attacker host a gets `seed_base·r + attacker_offset + (a−1)·attacker_host_stride + w`. The
  strides are required only for a role with more than one host.
- `cpu_map` gives the cpus of `server`, `infra` (the routers and the IX route server),
  `monitor`, `driver` (`null`: not pinned), every legit host, and every attacker host for every
  allowed k (exactly k cpus). Roles share no cpu except the pairs of `allowed_overlaps`, which
  never name the server. A VDF attacker host runs k processes of one worker; a PoW attacker host
  runs one process with k solver workers.
- `cpu_topology.py check-layout` checks the map on the host: distinct physical cores, also
  within one role, every role (TOPO-06, DLOG 2026-10-19: `TOPOLOGY_ROLE_SIBLINGS`); no SMT
  siblings; one NUMA node; every cpu online and in the effective cpuset. The run manifest records the resolved map (`cpu_map.<role>`,
  `cpu_map_sha256`) and `server_on_cpu0`, which is reported, never refused (OD-7).
- Manifest version 10 keeps version 9's layout: server 0; legit-1, the routers, the IX and the
  monitor 1; attacker-1 2..1+k for k ∈ {1, 2, 4}. On that layout the legit core is shared, and
  the laptop calibration check measured legit-1 ×1.12 slower (VDF) under attacker load. The
  server campaign's version 11 (owner) uses its own server map:
  the server off cpu 0, an exclusive core per legit host, and infra, monitor and driver on
  cores of their own (OD-7).
- From manifest version 11 every client also gets `--run-id <run name>` (OD-10), and every
  host's service gets `hostname: <host name>`, which fixes the clients' effective seeds
  (OD-11). Every comparison node records its facts in `nodes/<host>.json`, its hostname among
  them; a client node also records the source address it uses toward the server.

### Calibration check per host (`CALCHECK=1`)

`CALCHECK=1 ./experiments/seed/run_comparison.sh` renders the topology without server or client
programs and runs an agent of `container_calibration_check.py` in every host. The check takes
every host's cpu from the run's map at the largest k the campaign manifest configures
(`ATTACKER_K` defaults to it, and another k is refused: `CALCHECK_K_NOT_LARGEST`, F-CALK, CAL-K)
and measures the idle cell of each host one at a time. It binds only the runs of its k and
below, and only when every attacker cpu of the run's k is one it measured or loaded
(`CALIBRATION_K_NOT_LARGEST`, `CALIBRATION_K_ABOVE_CHECK`, `CALIBRATION_K_CPUS_UNCOVERED`);
a check or a run that records no k binds nothing (`CALIBRATION_K_UNKNOWN`).
It loads the server and every legit host with every attacker cpu busy, and each attacker host
with every other attacker cpu busy. Every cpu is measured idle, then loaded under a load of its
own, then idle again (`idle_after`), one right after the other (CAL-4, DLOG 2026-10-19); a cpu
whose idle speed moved by more than 3 % across its loaded measurement, in any quantity, or
was not measured again, fails the whole check (`CALCHECK_DRIFT_FAILED`; `drift` in
`calcheck_result.json`). The gate stays the first idle cells. Every load worker reports the cpu it is pinned to and
whether it ran until the stop file appeared. The orchestration keeps those reports in
`calcheck/loads.json`, and a loaded cell with a failed or missing worker on a planned cpu is
`load_failed`: it fails, carries no measurement, and its confound row fails (`load_failures`
in `calcheck_result.json`, F-LOAD). Such a cell also fails the whole check (owner,
2026-10-18): `CALCHECK_FAIL` names `CALCHECK_LOAD_FAILED` and the cells, so no
`CALCHECK_PASS` exists and no run binds to the check. A failed gate is named the same way
(`CALCHECK_GATE_FAILED`). The gate covers the idle cell of
every legit and attacker host, each on its three quantities and both equal-time ratios
(GATE-1, 2026-10-15). On the laptop's D-2 map legit-1 shares core 1, so a laptop check is
expected to fail the gate; laptop runs are engineering-only. The confound, the loaded/idle ratio
on every legit cpu and on the server cpu, is reported; no PASS or FAIL of the check depends on
it. The owner's GO rule (2026-10-15): the campaign is GO only if every required legit cpu and
the server cpu pass the loaded/idle 3 % criterion; a failed check is kept and reported, never
run again merely to obtain a pass. `calcheck_result.json`
(schema `seed-calcheck/3`) records the measured map's `cpu_map_sha256` and every host's cpu. A
run binds only to a check of its own map (`CALIBRATION_CPU_MAP_MISMATCH`, so checks made
before this schema must be made again). The check must also have measured, idle, every cpu the
run's map gives a host (`CALIBRATION_ROLE_UNMEASURED`); an attacker host counts by its first
cpu. The check's directory is `experiments/results/misc/seed-calcheck-<UTC>/...`.

### Validation per host

`validation.json` (schema `seed-validation/3`) holds a record per host under `report.hosts`.
The record joins the host's client rows with the server's rows for the host's source IP: the
start and end streams, the issuance-log lines and the verdict rows. Each record carries the
host's class, its correlation counts, its replay of the rate limiter and its costs and
latencies:

| Host | Class | Effect |
|---|---|---|
| attacker | DETECTED: the server challenged its IP | outcome |
| attacker | UNDETECTED: the replay predicts a challenge the server did not issue | outcome, reported |
| attacker | NOT_EXCEEDED: it never exceeded the rate | VOID `LIVENESS`: the attack did not happen from it |
| legit | COMPLETED; DEGRADED (a request not served, or none completed); CROSS_PENALISED (a challenge the replay does not predict) | outcome, reported |
| any | no request at all | VOID `HOST_MISSING` |

- Security outcomes are reported, never VOID (FPR-B, a legit request not served, is the
  primary false-positive metric; FPR-A is reported as a cost, OD-4).
- The replay predicts each Phase A decision from that IP's own arrivals, with an indeterminate
  band of ε = 0.05 s (OD-6). A mismatch is reported with its timing margin. The run is flagged
  in `report.flags` when at least half of its mismatches lie within 2ε of a window edge
  (`REPLAY_MISMATCH_NEAR_EPSILON`), or when one falls before the first attacker connection
  (`REPLAY_MISMATCH_WITHOUT_ATTACK`). The replay needs the
  server's `--record-lists off` and `--hold-time 0`; a run without them recorded in
  `server_args` is VOID (`REPLAY_SERVER_ARGS`). The replay also assumes the server checks
  each Phase A request within ε of its accept: a run in which a Phase A connection ended
  more than ε after its accept is VOID (`PHASE_A_LAG_ABOVE_EPSILON`), and one with a lag
  above ε/2 is flagged (`PHASE_A_LAG_NEAR_EPSILON`; VAL-08, DLOG 2026-10-19).
- Interference on the server and legit cores (§12 item 5; owner, 2026-10-15) is in
  `report.interference`, over F-20's load window cut to the monitor ticks inside it. Every
  server and legit cpu that the map gives to one role gets its wall time and its busy, own,
  foreign, foreign-process, irq, softirq and steal shares, from `cpu-stats.csv`. Own is the
  usage of the container whose cpuset is exactly that cpu, and foreign is the rest of busy
  (the total, reported). The foreign-process share leaves out irq, softirq and steal too: the
  time of processes outside the cpu's own container (TOPO-04, DLOG 2026-10-19). A cpu the map
  shares, such as the D-2 layout's core 1, is reported as shared, with no share. A
  foreign-process, irq or softirq share above 1 % flags the run
  (`FOREIGN_BUSY_ABOVE_THRESHOLD`) and never voids it.
  Interference that cannot be measured, for the whole run or for one of those cpus, flags it
  too (`INTERFERENCE_UNMEASURED`, with the reason).
- Correlation and identity are checked per host. A client host whose recorded source address
  toward the server differs from its manifest IP, or is missing, is VOID
  (`HOST_SOURCE_IP_MISMATCH`, `HOST_SOURCE_IP_UNOBSERVED`). From manifest version 11 a wrong
  hostname or client run id also voids the run (`HOST_HOSTNAME_*`, `CLIENT_RUN_ID`).

`runs_index.py` adds every run to the batch's `runs.json` with its profile and results class,
under an exclusive lock (`<runs.json>.lock`).

`python3 experiments/seed/validation/aggregate_campaign.py --index <runs.json> [--index ...]
--profile {campaign,smoke,pilot} [--out PATH]` validates every indexed run again and pools the VALID
ones per arm × k: the detection and false-positive rates per request and per host-run,
each with its zero-event bound and Clopper-Pearson interval; latencies with a percentile
bootstrap interval of the median (B = 10 000, seed 0); PoW S(k) and E(k); VDF R(k) and
X(k)/X(1); the Reduction Factor of runs paired by `run_idx`. Each cell has per-host and
per-cohort blocks, its VOID runs counted by reason, and every run's own values. It refuses
mixed provenance, an index entry whose arm or k is not the run's, and, under the campaign
profile, a run that is not campaign data. The output, never overwritten, is `--out` or
`experiments/results/<class>/<EXPERIMENT>/aggregate-<UTC>.json`.

## Apptainer backend (`run_comparison_apptainer.sh`)

A second backend for hosts without Docker (the Apptainer backend). `run_comparison.sh` stays the Docker backend, unchanged.

- Same environment, render, override, binding and validator as `run_comparison.sh`, plus
  `APPTAINER_IMAGES` (required): the directory of images built beforehand, one per software key
  (the rendered Dockerfile up to its first COPY):
  `lib/apptainer_backend.py image-defs --output-dir output --images-dir <dir>`, then
  `image-build --images-dir <dir> --key <key>` for each key. Nothing is built during a run.
- Each node runs in its own user scope (`systemd-run --user --scope`, `CPUWeight=100`) under
  `taskset -c <its cpus>`, `numactl --membind=0`, `apptainer exec --contain --pid --ipc` and
  `setarch x86_64 -R`, as root of the run's user namespace, in its own network and UTS
  namespace. The bridges live in that private namespace: no sudo and no D-8 FORWARD step.
- The run records `execution_backend=apptainer` and `pinning_method=affinity`. With no cgroup
  cpuset per node, the validator checks the node's `sched_getaffinity` and two affinity
  snapshots (`affinity-start.json`, `affinity-end.json`: every thread of every node scope inside
  the node's cpus) instead of the cgroup cpusets.
- Host records: `host_env_before.json` and `host_env_after.json` (boot_id, kernel, microcode, the
  user's linger state, the lsyncd check; set `APPTAINER_SYNC_HOST` to the host that lsyncd
  or rsync mirrors to, if any, so that connections to it are checked too). A running lsyncd or
  rsync stops the run before the render; seen after the run, or a boot_id, kernel or microcode change, the run is VOID.
- `CALCHECK=1` runs the calibration check as `run_comparison.sh` does, except for its throttle
  evidence: each node scope's own `nr_throttled` and `cpu.max` of the scope and every ancestor,
  read on the host around every cell (`orchestrate --node-scope`, `analyze
  --throttle-evidence host-scope`), since a node's `/sys/fs/cgroup` is the host's root here.
- Interference attribution (E8): a cpu's owner comes from the affinity snapshots; a flag, never
  VOID.
- `ALLOW_UNBOUND_PILOT=1` lets a smoke- or pilot-profile run start without a passing calibration
  check of this host (refused for every other profile and with `CALCHECK=1`). Every run records
  `allow_unbound_pilot`; the validator still VOIDs an unbound run on the binding, and VOIDs a
  recorded 1 under a campaign-eligible profile (`UNBOUND_PILOT_CAMPAIGN`).
- The campaign manifest must pin `execution_backend` = `apptainer` and `pinning_method` =
  `affinity` (v11); otherwise the driver starts nothing (`BACKEND_NOT_PINNED`) and a Docker render
  under such a manifest refuses.
- V-3: a run's `host_boot_id`, `host_kernel`, `host_microcode`, `host_governor` and `host_boost`
  must equal its calibration check's (`HOST_IDENTITY_CHANGED`, `HOST_IDENTITY_UNRECORDED`).
- cluster-l40 (a Slurm node without a systemd user manager; owner decisions of 2026-11-03). Both are opt-in; the defaults
  above are unchanged:
  - `ISOLATION_MODE=slurm-step` (default `systemd-scope`): every node and the fabric run as their
    own Slurm job step (`srun --overlap … --cpu-bind=none --job-name=<unit>`) inside the
    allocation the driver runs in; the monitor reads each step's task cgroup (`--pids-source
    cgroup.threads`: steps have no pids controller), `down` scancels the steps (KillWait must be
    30 s). Before the render the driver checks the allocation (`check-allocation`: every map cpu a
    primary thread of an allocated core of NUMA node 0, its siblings allocated and no map cpu, not
    cpu 0; the siblings' idleness is measured by the campaign runner's gate and watcher and by
    V-4, R1-2),
    the free space (`free-space`: at least max(5 GiB, 3 × the experiment's largest run directory))
    and records the node's co-tenancy before and after (report only); after `up` it records the
    isolation metadata and `isolation_signature` (`isolation-lines`). The validator VOIDs an
    unknown `isolation_mode` or a slurm-step run without its metadata; the aggregator refuses a
    dataset that mixes isolation modes or signatures. Manifest v12 pins `isolation_mode` =
    `slurm-step`.
  - `FABRIC_METHOD=fakeroot` with `FABRIC_IMAGE=<dir>`: the fabric runs in a dedicated fabric image
    (`lib/fabric_image.def`) under `apptainer exec --fakeroot --net --network none`, from its
    sandbox (`apptainer_backend.py fabric-sandbox --image-dir <dir>`, built once, without
    `--fakeroot`) and with the run's own Apptainer tmp directory, removed by `down`. A stale
    `/tmp/rootfs-*` of the user refuses the run; the fabric's id maps must be exactly the user's
    and the user's one subordinate range (P-3), and after the run nothing under the bound plan and
    state paths may belong to a subordinate id (`fabric-ownership`, VOID).

### Campaign runner (`run_campaign_apptainer.sh`)

`lib/campaign_runner.py` holds the rules (owner mandate of 2026-10-30, §6, §7, §9.4, §12):

- **Order.** The manifest's `campaign_order` (`order --seed S` writes it): every cell of the
  campaign profile, shuffled by a sha256-driven Fisher-Yates from the recorded seed; its sha256 is
  over the canonical JSON of the entries. `check` regenerates it from the seed and checks every
  entry and `MAX_WAIT_SEC` against the longest level's client wait.
- **Windows.** Asia/Jerusalem, Friday 14:00 to Sunday 07:00 and every night 22:00 to 07:00; never
  across 06:30-07:15 UTC. A run starts only when its planned duration ends inside the window.
- **Gate.** Before every start, every measured cpu (server, legit and attacker cpus; under
  slurm-step also their SMT siblings that are no map cpu, R1-2) below 1 %
  foreign share in each of five consecutive 60-s windows of one-second samples. A wait that ends
  without a start is a gate wait (`gate-waits.jsonl`), never a run or a VOID.
- **Watcher and abort.** One-second /proc/stat samples of the measured cpus (slurm-step: and
  their siblings, each host's `<host>~siblings` V-4 set) and every foreign thread on them (pid,
  user, command) for the whole run; V-4 (`lib/foreign_load.py`) on the monitor's live files, read
  incrementally, evaluated up to the latest observed connection end plus the grace (never past the
  validator's window, R1-1) and never after `min(starts) + W + tail`. Once a node set's foreign
  seconds exceed `void_above` × the planned load window plus the sampling margin (3 jiffies per
  cpu + 1 % per cpu-second of the rest of the window), the driver stops waiting, tears down, keeps
  every file, records `campaign_abort=FOREIGN_LOAD` (the request kept as `campaign_abort.json`)
  and validates: VOID `FOREIGN_LOAD`. A run is never paused. Under slurm-step the runner starts
  unpinned in the allocation, pins itself to cpu 0 (gate and watcher, Q13) and starts the driver
  on the allocation's cpus (APP-1).
- **Retries.** A FOREIGN_LOAD run: an abort the driver acted on (`aborted`, the run's
  `campaign_abort.json`), or a run that completed VOID with V-4's `FOREIGN_LOAD` as its only
  reason inside the abort margin's band (owner RUN-2, `retry_reason`); the slot goes to the end of
  the queue, at most three retries. A cut by the Slurm time limit is re-queued once (owner
  decision 1, see `lib/campaign_runner.py`). A driver that starts no node is `NOT_STARTED` (a gate
  wait too, out of the VOID table) and stops the runner. Under the campaign profile the first
  validated attempt with V-4 unmeasured stops the campaign (owner decision R5). The runner refuses
  a `--campaign-manifest` that is not the checkout's; the validator VOIDs
  `CAMPAIGN_ORDER_MISMATCH` (RUN-4). `attempts.jsonl` (append-only) keeps every started attempt; `status.json` holds the
  VOID table and §12 rule (3)'s flags (per T level, one group with three or more of a reason code
  and the others none; never a reason to discard or rerun).
- **Pre-campaign measurements.** `gate --cpus <measured cpus> --fit-seconds N` holds a measurement
  (C11, the spread check, a calibration check) until the same gate passes with N seconds left in
  the window; `watch` records the samples and the foreign threads beside it.
- **Pilot and smoke.** `run --profile pilot|smoke --entries <cell ids> --order-seed S` runs those
  cells of that profile (the qualification pilot, configuration 1) under the same rules; only the
  campaign profile uses the manifest's `campaign_order`.
- **V-4** (validator, under a manifest with `foreign_load_policy`): per measured host, its node
  set's foreign seconds over the load window as a share of the planned load window
  (`legit_duration_s`): above 1 % `FOREIGN_LOAD_FLAGGED`, above 5 % VOID `FOREIGN_LOAD`, not
  measurable VOID `FOREIGN_LOAD_UNMEASURED`.

## Defense-off run and the Reduction Factor (D-A3)

`DEFENSE=off ARM=vdf EXPERIMENT=<batch> ./experiments/seed/run_comparison.sh <idx>` runs the VDF arm with the
defense off: the server's `--max-conn` is `1000000000`, far above the 400 x k requests one
attacker source sends, so no request is challenged. Every other pinned value, the profiles
(campaign or smoke) and the seeds are the defended run's. The campaign manifest pins both sides
(scopes `defended` and `defense_off`: `max_conn` and `defense`); the run records `defense=off`,
lives in `experiments/results/<class>/<EXPERIMENT>/stateless-defense-off/<stamp>_r<idx>/` and is indexed
as arm `vdf-defense-off` (`runs.json` schema `seed-comparison-runs/2`). Under a schema-6 manifest
(v10) `DEFENSE=off` is refused before anything starts on a PoW arm. Under a schema-7 manifest a PoW
arm runs its baseline (D3 (a)):
- one process at k = 1 (`defense_off.pow_attacker_k`), at the manifest's `defense_off` level;
- in `experiments/results/pow-<arm>/seed-comparison/<EXPERIMENT>/defense-off/<stamp>_r<idx>/`;
- indexed as arm `<arm>-defense-off`.

`DEFENSE=off` is always refused with `CALCHECK=1`; `DEFENSE` defaults to `on`.

The validator accepts a defense-off run only when the server issued exactly zero challenges:
the server's Phase A counters (no challenge required, issued, failed or ambiguous, no capacity
rejection, no Phase B attempt; every attempt an unchallenged grant), every client row granted
without a challenge handle, an empty published verdict file, and every connection-end row
`Access Granted` with `Challenge_T` 0. Any challenge is `DEFENSE_ENGAGED`; a missing or malformed
source, counters that do not cover every request, a request that was not granted or a connection
that did not end `Access Granted` is `DEFENSE_OFF_UNPROVEN`. Liveness is at least one granted attacker request (and one completed
legit request). Every run's report carries `attacker_throughput`: served attacker requests
(granted or redeemed) over the attacker span. Since TOPO-02 (2026-10-19) the span is the mean of
the attacker processes' active windows, each from its first request's start to its last
request's end, so the seeded random start of each process (kept on purpose) is no attack time;
the first start to the last end is reported beside it as `wall_span_s`.

`python3 experiments/seed/validation/reduction_factor.py <defense-off run> <defended run> [--profile P]`
validates both runs again and divides the defense-off attacker throughput by the defended one.
- **Per arm only (D3 (a)).** The baseline must be of the defended run's own arm (`RF_CROSS_ARM`) and attacker
  structure. A VDF run's baseline has the same k (`RF_K_MISMATCH`); a PoW run's is one process, whatever its k
  (`RF_STRUCTURE_MISMATCH`).
- **The same conditions.** Both runs must be VALID under the same profile and campaign manifest. A count-based
  pair needs the same pinned timeline. A time-bounded pair needs the same pace and mode: its steady throughputs
  are divided, so one 90-s baseline serves every T level.
- **The command line** refuses a defended run that served no attacker request (`RF_UNDEFINED`, exit 2) and never
  prints an infinite value.
- **The aggregator** pairs each defended cell's VALID runs with its baseline's per `run_idx`. A VOID run is
  excluded, and its re-run keeps its `run_idx`. An infinite RF (a defended run that served no attacker request,
  against a baseline that served some) is written as the JSON token `Infinity` (AGG-6).

No Reduction Factor has been computed on campaign data yet.

## T levels (schema 7)

A schema-7 campaign manifest (v11, written on the server at C12) runs every arm at four T levels. Its
`manifest_version` is 11 or later: its runs' ids and pinned hostnames (A25-06) switch on at 11, so the loader
refuses a schema-7 manifest below it.

- **The levels.**
  - L0 is T = 5,000.
  - L1, L2 and L3 are the T at which the fastest evaluator measured on the campaign host evaluates in 5, 10 and
    20 s, rounded half up. That evaluator is one `gmpy2.powmod` per sample, and its per-squaring time is
    `c_ref`.
- **The T-level record** (`seed-t-level-record` v1) holds `c_ref`, the client's own `c_client` and the L2
  equal-time point. The manifest names it by path and sha256 (`t_level_record`) and lists the levels it
  derives (`t_levels`).
  - It must be measured on the run's host: the render refuses another host's record, and the validator voids
    the run (`T_LEVEL_RECORD_HOST`).
  - It must lie under a path the foundation scope admits after the anchor, for example
    `docs/calibration-2026-10/`; elsewhere the driver's calibration binding refuses every run
    (`CALIBRATION_FOUNDATION_SCOPE`).
- **`T_LEVEL=L0..L3`** selects a run's level. The server runs at its T (`--base-t`, at most `MAX_BASE_T` =
  50,000,000). A PoW server maps W = T to the level's H or E, which the manifest pins per level (`arms`).
- **The equal-time gate (reported information; owner decision B2 (a), 2026-11-11).** The record's L2
  equal-time point passes when every PoW arm's mean solve time is within 3 % of the VDF eval mean at T_L2, from
  at least 20 VDF and 30 PoW samples. A failed gate refuses no level: L1–L3 render and run either way. The
  owner's rationale: the arms only need a common starting point at L0; the campaign's purpose is that PoW
  parallelizes and the VDF does not, not time equality per level. Every run records the result in its manifest
  (`equal_time_gate`, `equal_time_max_relative_error`, `equal_time_tolerance`). The validator reports it
  (`report.equal_time_gate`), flags a failed one (`EQUAL_TIME_L2_OUTSIDE_TOLERANCE`, never VOID) and still
  voids a run whose manifest does not say what its record's gate says (`T_LEVEL_GATE`).
- **Per-level k.** Each level has its own attacker k set: k = 8 only at L1–L3 for a defended run (`T_LEVEL_K`);
  a defense-off baseline runs at `defense_off.level` with the k of its arm's defended cells (a PoW baseline is
  one process).
- **What a run records** (`run_manifest.txt`): its level and T, every level, the record's id and sha256, `c_ref`
  and `c_client` with their evaluators, and the gate's result.

## The time-bounded attack (schema 7)

- **No counts.** Every client runs `--count 0 --duration S`, with no timeout wrapper, and must exit 0 or 1.
  `LEGIT_COUNT`, `ATTACKER_COUNT` and `SOLVE_TIMEOUT` are refused.
- **The legit interval** of the default cohort is the manifest's `pinned.legit_interval`, which a schema-7
  manifest must pin (X5, the owner, 2026-10-28). `LEGIT_INTERVAL` need not be set; a value other than the pin
  is refused. The quiet cohort's interval is its `legit_cohorts` entry.
- **The timeline** is the manifest's:
  - the legit hosts start at `timeline.legit_start_s` and run until `legit_tail_s` after the attack's end;
  - every attacker process starts at `attack_start_s` (plus U(0, 0.5) s) and runs the level's warm-up + D: 30 +
    90 s at L0, 60 + 600 s at L1–L3. A defense-off baseline runs L0's 30 + 90 s. (The owner, 2026-10-28: L0's
    former 10-s warm-up left an Equi-X start ramp in the laptop rehearsal's steady window.)
- **Throughput.** An attacker request counts when it ends inside its process's steady window, [first issue +
  warm-up, + D] (`attacker_throughput_steady`). The RF divides steady throughputs, so one 90-s defense-off
  baseline per attacker configuration (VDF per k, PoW one process) serves every level.
- **Solve timeouts** are per level and per role, and every row records its own. The legit one is capped near the
  token life at L1–L3, so a challenged legit request cannot block the legit schedule.
- **Abandon at the token's expiry.** Attackers abandon a solve when its token dies where the level says so
  (`--abandon-at-token-expiry --token-epoch-s`, L1–L3). Every host's lockout block attributes each lost token as
  eval-bound or proof-bound (D4).
- **The validator also requires** (each under the manifest's policy):
  - every legit host to cover at least the coverage minimum of the attack window (`LEGIT_COVERAGE`);
  - every attacker host's counted requests to stay level across blocks of `drift_block_s` (`ATTACK_DRIFT`):
    a relative change beyond max(`max_relative_change`, t × its standard error from the host's own blocks), t of
    `false_void_per_host`, or a block beyond both `max_block_sigma` × √mean and `max_block_relative` × the mean
    (X4, X8; its power by cell type is design decision D-14). Each host's `block_cv` is recorded, and the server
    pilot sets `max_block_relative` from the baselines' CV (D-14);
  - no gap between the server's monitor ticks in the steady window above `max_gap_s` (`MONITOR_STALL`).

## The saturation guard (schema 7)

Every time-bounded run reports `server_load.busy_steady`: the server container's CPU over wall time between its
monitor ticks, inside the window in which every attacker process is in its steady window.
- Above `saturation_policy.flag_above` the run is flagged (`SERVER_BUSY_HIGH`).
- Above `void_above` it is VOID (`SERVER_SATURATED`).
- A defense-off baseline is never VOID for its load (the owner, 2026-10-27). It measures the undefended
  server, which is expected to saturate. It keeps `busy_steady` and the flag, as A25-29 keeps its Phase A lag.
- A window the monitor did not measure is VOID (`SERVER_LOAD_UNMEASURED`).
- D-2's measure (the owner, 2026-10-27): `server_cpu_ms`, the server's CPU between those ticks;
  `requests_completed`, the client requests of any role and outcome that ended between them; and their ratio,
  `server_load.cpu_ms_per_request`. The aggregate's cells give the largest (`max_cpu_ms_per_request`).

The thresholds are the manifest's: 0.40 and 0.50 now (override 1, provisional), with the final values from
server-pilot data. The aggregate carries each run's load and every attacker process's throughput.

## `output/` holds one scenario at a time

Both scripts compile to the same `./output` with `override=True`. There is no warning and no
confirmation prompt.

- Compiling either scenario **overwrites the output of the other**.
- Never compile the two concurrently.
- Nothing in the tree records which scenario produced it. Verify by node count before building —
  the attack scenario has attacker hosts (`attacker-1..A`), the baseline has none.
- Copy required logs and artifacts **before** regenerating.
- Stop running containers (`docker compose stop`) before recompiling; regenerating `output/`
  beneath live containers leaves them orphaned against a tree that no longer describes them.

## Verifying the right code is running

The bind mount maps the host checkout to `/vdf`, so containers read the live files:

```bash
docker exec <server> md5sum /vdf/src/dos/detection_server.py
```

Do not edit source files mid-run. Watch for stale containers from earlier runs — hosts named
`web` on `.71` addresses belong to the `A00_simple_as` example, not to this project.

## Rate limiting semantics (affects experiment design)

- `check_rate()` flags per-IP only: an IP exceeding `--max-conn` within `--window` (default 60 s)
  gets challenged. Server load never causes a well-behaved IP to be challenged.
- The challenge difficulty `T` comes from the requesting source's own escalation index (it grows
  by 1 on every flagged request), through the growth model (`--growth-model`,
  `src/vdf_selector/growth.py`), in both selector modes. Server load enters only through the
  stateful mode's adaptive base, which the 30-second `adjust_base_difficulty` loop sets from the
  number of flagged sources; that loop does **not** run in stateless mode, so the two modes are
  not guaranteed to see the same `T` under identical conditions. Comparison runs pin the
  `constant` model with no randomness, so every challenge is issued at exactly `BASE_T` = 5000
  (the campaign manifest's `effective_t_policy`).
- `--max-conn 1` forces challenges and is appropriate for attack runs. For baseline runs
  demonstrating "clients under the threshold pay nothing", use `--max-conn 5` and space client
  requests so they stay under it. Account for `--jitter`, which shortens intervals.

## Known measurement limitations

- **CPU contention.** The cpuset override pins each measured component to its own cores (the
  pilot's 6-core layout, or a comparison run's `cpu_map`) to prevent scheduling noise from
  inflating `eval_duration_s`. Always generate the override before running. Without pinning,
  VDF timings are not comparable across runs.
- **Historical note (seed-r1).** An early 25-node run without cpuset pinning showed
  `eval_duration_s / T` of ~4.7–5.7 µs during peak load, dropping to ~3.2–4.1 after — a ~45%
  difference from CPU contention alone. Pinning removes that confound, but not every shared
  resource: under manifest version 10, legit-1 shares core 1 with the routers, the IX and the
  monitor, and the laptop calibration check measured it ×1.12 slower (VDF) under attacker load.
  The per-host calibration check reports that loaded/idle ratio for every legit and server cpu.
- **Sampling window.** In a time-based render the legit client runs continuously across all three windows (A, B, C),
  so legit-vs-attacker latency comparisons are not confounded with time. A count-based render's legit client stops
  after its `--count` requests, possibly before the attack ends; a schema-7 run's legit hosts cover the whole
  attack (`LEGIT_COVERAGE`).

## Results

Written to `experiments/results/<class>/<experiment>/<selector-mode>/<stamp>_r<idx>/`
(`<experiment>`: `seed-attack`, or `seed-<condition>` for the baseline; `<class>` from
`scripts/lib/results_layout.py`: `RESULTS_CLASS` when set, e.g. `misc` for an ad-hoc smoke run,
else `exp-h100` on a host with an H100 GPU, else `exp-pc`). A comparison run (`run_comparison.sh`)
uses the same classes, except that a calibration check and a smoke-profile run go to `misc`
and a PoW arm's run to its batch's folder `experiments/results/pow-<arm>/seed-comparison/<experiment>/`
(OD-12). A campaign-profile comparison run names its batch with `EXPERIMENT`; the driver
refuses it otherwise (OD-13). Every
`run_manifest.txt` records the class, its source and evidence, and the host (`hostname`,
`cpu_model`, `gpu_model`, `kernel`). The early run `seed-r1` (`results/seed/`, with
`manifest-stateful-seed-r1.txt`) is a historical artifact — do not rename or overwrite it.

## Known limitations of these scripts

The host checkout that both topologies bind-mount at `/vdf` (F-19) is `--project-dir PATH`, else
`$PROJECT_DIR`, else the checkout that holds the script (a directory with `src/`, `.git` and
`experiments/seed/`); otherwise the render fails. The path is normalized (realpath) and must hold
`data/vdf_params.txt`; comparison renders must run from that directory and record
`host_project_dir`, `host_project_dir_source` and `container_project_dir` in `run_manifest.txt`,
and the topology script itself must lie in that directory. The drivers pass `PROJECT_DIR` and
require `SEED_PYTHON`; `run_comparison.sh` also records `driver_project_dir_origin` (`env` if the
operator set `PROJECT_DIR`, `script` if the driver derived it from its own location). A driver refuses a
`PROJECT_DIR` other than its own checkout (O-15): run the copy of the driver in the checkout you mean. The
Experiments 1-3 launchers in `experiments/scripts/vdf/` require `SEED_VENV_PYTHON` (absolute path, no default)
for anything past `--dry-run` (O-13).

A comparison run is bound to a calibration (O-11/O-12): `run_comparison.sh` needs
`CALCHECK_RUN=<repository-relative directory of a passing CALCHECK=1 run>` and refuses before
sudo unless that check passed on this host's CPU topology and the run's CPU map (measuring every
host's cpu), under this campaign manifest and
virtualized-host opt-in, for the records the campaign pins, and every pinned record carries
that topology (`measurement.cpu_topology`, written by `make_record.py` and `e8_record.py`
from Part B on; `experiments/seed/lib/calibration_binding.py`). The run records
`calcheck_run_dir`; the validator checks the binding again. The frozen laptop records predate
topology recording, so every run bound to them is VOID: a fresh calibration on the measuring
host is required. The tools read the topology when they make the record, so a record must be
made on the host that measured it.

Record identity is a parameter (F-02): the campaign manifest's `arms` name the Hashcash and
Equi-X records (`calibration_id`, `record_path`, `record_sha256`, `frozen_md`) and the VDF
reference (`arms.vdf.reference_*`, the recalibration anchor's `vdf_reference`); the render, the
driver (`POW_CALIBRATION_FILE` defaults to, and must be, the pinned record), the calibration
check and the validator read them, and no record id is written in the code. Every record,
reference, calibration check and run names its host by the pow_pilot salted hostname hash
(`host_fingerprint`); a run binds only to a check of its own host, commit (clean tree), topology
and manifest, whose records and reference were made on that host. That commit must also lie in
the foundation's scope (D5, owner 2026-10-15): it descends from the foundation commit the
recalibration anchor names (`docs/POW/recalibration-anchor.json`, `foundation_commit`, set at
C10), and every first-parent commit after the foundation touches only what the anchor allows
after it (the records, `docs/*.md`, the anchor file; `validate_record.py`'s rules) or the
campaign manifest, and a merge only when `merge_allowlist.txt` names it
(`CALIBRATION_FOUNDATION_SCOPE`). An anchor that names no foundation binds nothing. The run
and its check record that foundation commit (`foundation_commit` in `run_manifest.txt`); one
that is not the anchor's does not bind (`CALIBRATION_FOUNDATION_MISMATCH`), and an aggregate
never mixes two. Every pinned record and the VDF reference must have been made on a clean tree
at a commit of that same scope that the run's commit descends from (a record's `git_commit`
and `measurement.dirty_tree`, the reference's `source.git_commit` and `source.git_dirty`;
`CALIBRATION_RECORD_PROVENANCE`, CAL-1, DLOG 2026-10-19), and every PoW record must cite the
VDF reference the campaign pins (`CALIBRATION_RECORD_REFERENCE`, OBS-1). So records made
before a new anchor bind no run: C11 is redone after it. The topology check of the calibration check and of the run also records
the host kernel release (`kernel_release`, what
`uname -r` prints) and CPU microcode revision (`cpu_microcode`, from `/proc/cpuinfo`); both must
be equal, and a check or run that does not record them (or records `unknown`) does not bind
(P-B11, owner decision). Since OD-14 the snapshot is schema `cpu-topology/2`: it also records
each online CPU's cpufreq `scaling_driver`, `scaling_governor` and `cpuinfo_max_freq` and the
host's turbo switches (`intel_pstate/no_turbo`, `cpufreq/boost`), null where the kernel has
no such file. They are part of `topology_sha256`, so a check or record made under another
driver, governor or turbo setting does not bind; a record or check of schema 1 must be made
again.

Target-host recalibration (owner actions; `docs/POW` is changed only by the owner):
1. first set the new recalibration anchor: `foundation_commit` in
   `docs/POW/recalibration-anchor.json` names the commit to be measured, committed alone, and
   `check_head_ancestry` prints OK (`docs/POW/README.md`, "Ancestry anchors"). No record is
   measured before it: a record measured before its anchor fails its HEAD criterion;
2. on the measuring host, at that commit or a later one that changes only what the anchor
   allows: the VDF reference (`e8_record.py vdf-reference`), Hashcash D1 (`run_d1_stage.py`,
   `make_record.py`) and Equi-X E8 (`calibrate_pow_vs_vdf.py`, `e8_record.py promote`) on the
   measuring core; the tools record the topology and the host;
3. freeze the records in their FROZEN.md registries (the Equi-X loader reads only
   `docs/POW/equix/calibration-2026-10/FROZEN.md`) and write the VDF reference into the
   anchor's `vdf_reference` (the only part of the anchor that follows a measurement);
4. a new campaign manifest version whose `arms` name the new records and reference;
5. `CALCHECK=1 ./experiments/seed/run_comparison.sh` on that commit, every host checked on the
   new manifest's map: it must PASS;
6. measurement runs with `CALCHECK_RUN=<that check's run directory>` and `EXPERIMENT=<batch>`
   on the same commit.

Server memory (F-20): the validator reports `server_resources.anon_attribution`, the server
container's load-window growth: its `anon_bytes` (no page cache) above a settled pre-load baseline
(median_low of the samples at or before the first connection − 1 s; at least 5, spread ≤ 64 KiB),
as the maximum over the load window, first connection .. last connection end + 1 s
(`load_window_growth_bytes`, with `load_window_start`, `load_window_end`, `load_window_samples`
and `load_window_sampled_max_bytes`; the campaign manifest's `memory_attribution_policy`). The
load window carries the legitimate clients' load as well as the attack's, so the figure is
load-window growth, never attributable to the attack alone (P-B18). An unsettled or short
baseline, an empty load window, a malformed anon sample or a wall-clock step voids the run.
`validation.json` schema `seed-validation/2` introduced these names. `memory_current_bytes_max` and
`memory_peak_bytes_last` keep their old meaning and are diagnostics only.

PoW time to solution (F-04): every redeemed PoW client row carries
`backend_metrics.time_to_first_solution_s`, the time from solve start to the first solution
found by any worker (the winning worker stamps `time.monotonic()` itself); the returned solution
may come from a different worker (lowest nonce, D-M2). `solve_wall_s` also includes the
post-winner drain (stopping and collecting the other workers). A redeemed PoW row whose value is
missing, `None`, non-finite, not > 0 or above its `solve_wall_s` voids the run
(`POW_TIME_TO_FIRST_SOLUTION`). The report gives, per client, `time_to_first_solution_s_median`
(the primary PoW time to solution), `n_time_to_first_solution` and `post_winner_drain_s_median`
next to `solve_wall_s_median`; on the VDF arm the medians are `None` and the count is 0.

Client timing (T1-K1, DLOG 2026-10-19): a client row's wall-clock span (`terminal_ts_wall` −
`issue_ts_wall`, `time.time()` around the request) exceeds its duration (`total_duration_s`,
`perf_counter` inside it) by the call overhead only. A row whose three values are not finite
numbers, or whose span and duration are more than 0.5 s apart, voids the run
(`CLIENT_TIMING_INCONSISTENT`): the wall clock stepped or a timestamp is corrupt, and the
attacker spans, the Reduction Factor and O4's window read the wall clock.
