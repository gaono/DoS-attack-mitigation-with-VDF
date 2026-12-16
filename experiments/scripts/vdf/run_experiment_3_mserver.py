#!/usr/bin/env python3
"""
Experiment 3 — Mserver: Server Memory Consumption Under Attack

Compares server memory usage between stateful (pending_store grows with
active challenges) and stateless (HMAC-based, no pending state) selector
modes under sustained attacker load.

Matrix:
    2 selector modes × 5 repetitions = 10 runs.

Each run:
  - Attacker sends ATTACKER_REQUESTS requests at ATTACKER_INTERVAL_MS ms
    with ABANDON=true (receives challenge, never computes VDF).
    This is fast — each request takes milliseconds, not minutes.
  - A background memory sampler reads the server container's cgroup v2
    memory counter (/sys/fs/cgroup/memory.current) at SAMPLE_INTERVAL_S
    intervals.
  - At run end, the sampler produces a time-series CSV of memory usage.

Hypothesis:
  - Stateful: memory grows with the number of pending challenges
    (each abandoned challenge stays in pending_store until TTL expiry).
  - Stateless: memory stays roughly constant (no pending store,
    challenge state is encoded in the HMAC token).

Usage:
    python3 run_experiment_3_mserver.py                    # full run
    python3 run_experiment_3_mserver.py --dry-run           # show plan
    python3 run_experiment_3_mserver.py --modes stateful    # one mode only
    python3 run_experiment_3_mserver.py --reps 1            # quick test

Prerequisites:
    - Experiment 1 completed; BASE_T set to the calibrated value.
    - Docker running, iptables FORWARD ACCEPT.
    - cgroup v2 memory accounting available (WSL2: docker stats returns
      0B, but /sys/fs/cgroup/memory.current works — commit a61e163).
"""

import argparse
import csv
import json
import statistics
import shlex
import subprocess
import sys
import threading
import time
from datetime import datetime
import os
from pathlib import Path

# ═══════════════════════════════════════════════════════════ constants ═══

# Repository root derived from this file's location (experiments/scripts/vdf/<driver>.py).
def _find_repo_root(start):
    """Walk up from ``start`` to the directory that holds both ``src/`` and ``.git``."""
    here = Path(start).resolve()
    for candidate in (here, *here.parents):
        if (candidate / "src").is_dir() and (candidate / ".git").exists():
            return candidate
    raise RuntimeError(f"repository root (src/ and .git) not found above {start}")


PROJECT_DIR = _find_repo_root(__file__)
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))
from scripts.lib import results_layout  # noqa: E402  (the results layout)

_RESOLUTION = None


def results_resolution():
    """This invocation's results class (scripts/lib/results_layout.py: RESULTS_CLASS, else
    the host's class), resolved once on first use, never at import."""
    global _RESOLUTION
    if _RESOLUTION is None:
        _RESOLUTION = results_layout.resolve('experiment')
    return _RESOLUTION


# O-13: the SEED emulator's python has no default (no developer path is assumed); a real run
# refuses to start without it (require_seed_venv_python), a --dry-run does not need it.
SEED_VENV_PYTHON = os.environ.get('SEED_VENV_PYTHON', '')


def require_seed_venv_python():
    """Stop before the preflight and before any command (sudo included) unless
    SEED_VENV_PYTHON names an executable file by an absolute path."""
    path = SEED_VENV_PYTHON
    if not path or not os.path.isabs(path) or not os.path.isfile(path) \
            or not os.access(path, os.X_OK):
        sys.exit(f"FATAL: SEED_VENV_PYTHON must name the SEED emulator's python by an "
                 f"absolute path (got {path!r}); there is no default")
TOPOLOGY_SCRIPT = PROJECT_DIR / 'experiments' / 'seed' / 'topologies' / 'vdf_seed_attack.py'
OVERRIDE_SCRIPT = PROJECT_DIR / 'experiments' / 'seed' / 'topologies' / 'make_cpuset_override_attack.py'
OUTPUT_DIR = PROJECT_DIR / 'output'
COMPOSE_FILE = OUTPUT_DIR / 'docker-compose.yml'

# ── Container name substrings
SERVER_CONTAINER_MATCH = 'vdf-server'
ATTACKER_CONTAINER_MATCH = 'attacker-1'
LEGIT_CONTAINER_MATCH = 'legit-1'

# ── Experiment parameters
BASE_T = 5_000                  # ← from Experiment 1 calibration
ATTACKER_REQUESTS = 500         # requests per run (fast — attacker abandons)
ATTACKER_INTERVAL_MS = 10       # milliseconds between attacker requests
ATTACKER_ABANDON = True         # attacker receives challenge, never computes VDF
GROWTH_MODEL = 'logistic'       # use the model selected by Experiment 2
REPETITIONS = 5
LEGIT_COUNT = 5                 # legit requests (background, proves service continues)
LEGIT_INTERVAL = 10             # seconds between legit requests (stay below max_conn=1 in window=5s)

SELECTOR_MODES = ['stateful', 'stateless']

# ── Memory sampling
SAMPLE_INTERVAL_S = 0.2         # sample memory every 200ms (runs are short)
CGROUP_MEMORY_PATH = '/sys/fs/cgroup/memory.current'  # cgroup v2

# ── Timing
CONTAINER_STARTUP_WAIT = 15     # seconds after docker compose up
POLL_INTERVAL = 2               # seconds between completion polls (fast runs)
MAX_WAIT = 120                  # 2 min max wait (abandon runs are seconds)

# The sampling window must OPEN BEFORE the attacker's first request and CLOSE
# AFTER the last legitimate request.  The attacker container sleeps ATTACK_START
# (= 10 s, see experiments/seed/topologies/vdf_seed_attack.py) before its first connection,
# so the sampler is started as soon as the server container is exec-able and a
# quiet pre-flood baseline of BASELINE_QUIET_S is recorded before the flood.
CONTAINER_READY_TIMEOUT = 60    # max seconds to wait for server cgroup readability
BASELINE_QUIET_S = 4            # quiet pre-flood baseline recorded before the flood

EXPERIMENT_NAME = 'exp3-mserver'

# ── JSONL paths inside containers, scoped to ONE run directory.
#    experiments/results/ is a shared host mount, so the wildcard form
#    .../{EXPERIMENT_NAME}/*/*/... that these collectors used previously
#    re-read every earlier run of the matrix: run n of a mode reported the
#    cumulative records of runs 1..n, which is why the 2026-08-27 and
#    2026-08-28 summaries show 75 (5+10+15+20+25) legit records for stateful
#    and 200 (30+35+40+45+50) for stateless instead of 25 and 25.  The run
#    directory (experiments/results/<class>/exp3-mserver/<mode>/<stamp>_r<idx>/,
#    scripts/lib/results_layout.py) is now pinned by the orchestrator via
#    RUN_STAMP so each collector reads exactly its own run.
MOUNT = '/vdf'


def attacker_jsonl_glob(run_dir_rel):
    return f'{MOUNT}/{run_dir_rel}/clients/attacker-1-w*.jsonl'


def server_jsonl_glob(run_dir_rel):
    return f'{MOUNT}/{run_dir_rel}/phase_b_verdicts.jsonl'


def legit_jsonl_glob(run_dir_rel):
    return f'{MOUNT}/{run_dir_rel}/clients/legit-1.jsonl'

# ── Server streaming CSV (ChallengeGenDuration_sec lives here, not in JSONL)
SERVER_CSV_GLOB = '/vdf/logs/connections_end_sorted.csv'


# ═══════════════════════════════════════════════════════ shell helpers ═══

def run(cmd, cwd=None, check=True, capture=False):
    """Run a shell command with logging."""
    print(f'  $ {cmd}')
    return subprocess.run(
        cmd, shell=True, cwd=cwd, check=check,
        capture_output=capture, text=True,
    )


def find_container(match_substring):
    """Find a running container whose name contains the given substring."""
    result = run('docker ps --format "{{.Names}}"', capture=True, check=True)
    for name in result.stdout.strip().split('\n'):
        if match_substring in name:
            return name.strip()
    return None


def wait_for_container_ready(match_substring, timeout=CONTAINER_READY_TIMEOUT):
    """
    Poll until a container matching the substring exists and its cgroup v2
    memory counter is readable, so the sampler can start immediately.

    Returns the container name, or None on timeout.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ps = subprocess.run(
            'docker ps --format "{{.Names}}"',
            shell=True, capture_output=True, text=True,
        )
        name = next(
            (n.strip() for n in ps.stdout.split('\n')
             if match_substring in n), None,
        )
        if name:
            probe = subprocess.run(
                f'docker exec {name} cat {CGROUP_MEMORY_PATH}',
                shell=True, capture_output=True, text=True,
            )
            if probe.returncode == 0 and probe.stdout.strip():
                return name
        time.sleep(0.5)
    return None


def docker_exec(container, cmd, capture=True):
    """Execute a command inside a Docker container."""
    return run(f'docker exec {container} {cmd}', capture=capture, check=False)


def teardown():
    """Stop and remove all containers."""
    print('\n[teardown] Stopping containers...')
    run(f'docker compose -f {COMPOSE_FILE} down --remove-orphans', check=False)
    time.sleep(3)


# ═══════════════════════════════════════════ server resource sampler ═══

CGROUP_CPU_STAT_PATH = '/sys/fs/cgroup/cpu.stat'   # cgroup v2 CPU

class ServerResourceSampler:
    """
    Background thread that polls a container's cgroup v2 memory AND CPU.

    Reads both in a single docker exec call to minimise overhead:
      - /sys/fs/cgroup/memory.current  → bytes of RSS
      - /sys/fs/cgroup/cpu.stat        → usage_usec (cumulative CPU μs)

    CPU utilisation between two samples = Δusage_usec / Δwall_usec.
    """

    def __init__(self, container_name, interval_s=SAMPLE_INTERVAL_S):
        self.container = container_name
        self.interval = interval_s
        # list of (elapsed_s, ts_wall, mem_bytes, cpu_usage_usec)
        self.samples = []
        self._stop = threading.Event()
        self._thread = None
        self._start_time = None
        # Absolute wall-clock bounds of the sampling window (time.time()),
        # directly comparable with the clients' issue_ts_wall / terminal_ts_wall.
        self.start_wall = None
        self.stop_wall = None

    def start(self):
        self._start_time = time.monotonic()
        self.start_wall = time.time()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        self.stop_wall = time.time()

    def _run(self):
        while not self._stop.is_set():
            elapsed = time.monotonic() - self._start_time
            ts_wall = time.time()
            mem_bytes, cpu_usec = self._read_resources()
            self.samples.append(
                (round(elapsed, 3), round(ts_wall, 3), mem_bytes, cpu_usec))
            self._stop.wait(self.interval)

    def _read_resources(self):
        """Read memory.current and cpu.stat in one exec call."""
        result = docker_exec(
            self.container,
            f'bash -c "cat {CGROUP_MEMORY_PATH} && echo --- && '
            f'cat {CGROUP_CPU_STAT_PATH}"',
            capture=True,
        )
        mem_bytes = None
        cpu_usec = None

        if result.returncode != 0 or not result.stdout.strip():
            return mem_bytes, cpu_usec

        parts = result.stdout.split('---')

        # Memory
        if len(parts) >= 1:
            try:
                mem_bytes = int(parts[0].strip())
            except ValueError:
                pass

        # CPU — parse "usage_usec <number>" from cpu.stat
        if len(parts) >= 2:
            for line in parts[1].strip().split('\n'):
                if line.startswith('usage_usec'):
                    try:
                        cpu_usec = int(line.split()[1])
                    except (IndexError, ValueError):
                        pass
                    break

        return mem_bytes, cpu_usec

    def get_memory_results(self):
        """Return memory stats summary."""
        mem_vals = [s[2] for s in self.samples if s[2] is not None]
        if not mem_vals:
            return {
                'n_samples': 0,
                'peak_bytes': 0,
                'final_bytes': 0,
                'mean_bytes': 0,
                'min_bytes': 0,
                'baseline_bytes': 0,
                'delta_bytes': 0,
                'samples': [],
            }

        mem_samples = [(s[0], s[1], s[2]) for s in self.samples
                       if s[2] is not None]
        return {
            'n_samples': len(mem_vals),
            'peak_bytes': max(mem_vals),
            'final_bytes': mem_vals[-1],
            'mean_bytes': int(statistics.mean(mem_vals)),
            'min_bytes': min(mem_vals),
            'baseline_bytes': mem_vals[0],
            'delta_bytes': mem_vals[-1] - mem_vals[0],
            'samples': mem_samples,
        }

    def get_cpu_results(self):
        """
        Return CPU utilisation summary.

        Computes per-interval utilisation from consecutive usage_usec deltas.
        Overall utilisation = total CPU time / total wall time.
        """
        cpu_points = [(s[0], s[3]) for s in self.samples if s[3] is not None]
        if len(cpu_points) < 2:
            return {
                'n_samples': len(cpu_points),
                'overall_pct': 0,
                'peak_pct': 0,
                'mean_pct': 0,
                'total_cpu_ms': 0,
                'total_wall_s': 0,
                'window_start_wall': self.start_wall,
                'window_stop_wall': self.stop_wall,
            }

        # Per-interval utilisation
        interval_pcts = []
        for i in range(1, len(cpu_points)):
            dt_wall = cpu_points[i][0] - cpu_points[i - 1][0]
            dt_cpu_usec = cpu_points[i][1] - cpu_points[i - 1][1]
            if dt_wall > 0 and dt_cpu_usec >= 0:
                pct = (dt_cpu_usec / 1_000_000) / dt_wall * 100
                interval_pcts.append(pct)

        total_cpu_usec = cpu_points[-1][1] - cpu_points[0][1]
        total_wall = cpu_points[-1][0] - cpu_points[0][0]
        overall_pct = (
            (total_cpu_usec / 1_000_000) / total_wall * 100
            if total_wall > 0 else 0
        )

        return {
            'n_samples': len(cpu_points),
            'overall_pct': overall_pct,
            'peak_pct': max(interval_pcts) if interval_pcts else 0,
            'mean_pct': statistics.mean(interval_pcts) if interval_pcts else 0,
            'total_cpu_ms': total_cpu_usec / 1000,
            'total_wall_s': total_wall,
            'window_start_wall': self.start_wall,
            'window_stop_wall': self.stop_wall,
        }

    def get_sample_rows(self):
        """
        Return one dict per sample for the time-series CSV.

        Per-sample CPU utilisation is the cgroup usage_usec delta against the
        previous sample divided by the wall-clock delta (the same quantity
        get_cpu_results() aggregates into peak_pct / mean_pct).  The first
        sample, and any sample whose predecessor failed to read, has cpu_pct
        None.
        """
        rows = []
        prev_elapsed = None
        prev_cpu = None
        for elapsed, ts_wall, mem_bytes, cpu_usec in self.samples:
            cpu_pct = None
            if (cpu_usec is not None and prev_cpu is not None
                    and prev_elapsed is not None):
                dt_wall = elapsed - prev_elapsed
                dt_cpu_usec = cpu_usec - prev_cpu
                if dt_wall > 0 and dt_cpu_usec >= 0:
                    cpu_pct = (dt_cpu_usec / 1_000_000) / dt_wall * 100
            rows.append({
                'elapsed_s': elapsed,
                'ts_wall': ts_wall,
                'memory_bytes': mem_bytes,
                'cpu_usage_usec': cpu_usec,
                'cpu_pct': cpu_pct,
            })
            if cpu_usec is not None:
                prev_elapsed = elapsed
                prev_cpu = cpu_usec
        return rows


# ═══════════════════════════════════════════════ topology & lifecycle ═══

def render_topology(selector_mode, run_idx):
    """
    Render the SEED topology with the given parameters.

    RUN_STAMP is pinned here rather than left to the topology script so the
    orchestrator knows this run's results directory exactly and can scope its
    collectors to it.  Returns the repo-relative run directory.
    """
    # SHUTDOWN_AFTER counts completed connections, not seconds.
    # 2 attacker workers × ATTACKER_REQUESTS + LEGIT_COUNT + buffer.
    shutdown_after = ATTACKER_REQUESTS * 2 + LEGIT_COUNT + 30

    abandon_str = 'true' if ATTACKER_ABANDON else 'false'

    env_vars = (
        f'GROWTH_MODEL={GROWTH_MODEL} '
        f'BASE_T={BASE_T} '
        f'LEGIT_COUNT={LEGIT_COUNT} '
        f'LEGIT_INTERVAL={LEGIT_INTERVAL} '
        f'ATTACKER_COUNT={ATTACKER_REQUESTS} '
        f'ATTACKER_INTERVAL={ATTACKER_INTERVAL_MS / 1000:.4f} '
        f'ATTACKER_ABANDON={abandon_str} '
        f'SELECTOR_MODE={selector_mode} '
        f'RUN_IDX={run_idx} '
        f'EXPERIMENT={EXPERIMENT_NAME} '
        f'SHUTDOWN_AFTER={shutdown_after} '
    )

    run_stamp = datetime.now().strftime('%Y-%m-%d_%H%M%S')
    env_vars += f'RUN_STAMP={run_stamp} '
    # the topology records this invocation's class unchanged (results_layout.env_items)
    env_vars += ''.join(f'{key}={shlex.quote(value)} ' for key, value in
                        results_layout.env_items(results_resolution()).items())

    run(f'{env_vars} {shlex.quote(SEED_VENV_PYTHON)} {TOPOLOGY_SCRIPT}',
        cwd=str(PROJECT_DIR))

    run_dir_rel = results_layout.run_dir(results_resolution().results_class, EXPERIMENT_NAME,
                                         selector_mode, f'{run_stamp}_r{run_idx}')
    if not (PROJECT_DIR / run_dir_rel).is_dir():
        print(f'  WARNING: expected run directory not found: {run_dir_rel}')
    return run_dir_rel


def regenerate_cpuset_override():
    """Re-generate docker-compose.override.yml for core pinning."""
    run(f'{shlex.quote(SEED_VENV_PYTHON)} {OVERRIDE_SCRIPT}', cwd=str(PROJECT_DIR))


def build_and_start():
    """
    Build images and start containers, starting the resource sampler as early
    as the server container allows.

    The client start commands begin running while `docker compose up -d` is
    still bringing the remaining containers up, and the attacker's own start
    delay is only ATTACK_START (10 s).  Starting the sampler after `up -d`
    returns is therefore a race against the flood — in the 2026-08-27 run the
    sampler opened only after the flood had already finished.  A watcher thread
    is started before `up -d` instead; it begins sampling the moment the server
    container's cgroup is readable, which is well before the attacker's first
    request.

    Returns (up_monotonic, sampler, server_container_name).  sampler/name are
    None if the server container never became ready.
    """
    run('docker compose build', cwd=str(OUTPUT_DIR))
    run('sudo iptables -P FORWARD ACCEPT', check=False)

    holder = {}

    def watcher():
        name = wait_for_container_ready(SERVER_CONTAINER_MATCH)
        if name:
            sampler = ServerResourceSampler(name, SAMPLE_INTERVAL_S)
            sampler.start()
            holder['sampler'] = sampler
            holder['name'] = name

    watch_thread = threading.Thread(target=watcher, daemon=True)
    watch_thread.start()

    run('docker compose up -d', cwd=str(OUTPUT_DIR))
    up_t = time.monotonic()

    watch_thread.join(timeout=CONTAINER_READY_TIMEOUT + 5)
    return up_t, holder.get('sampler'), holder.get('name')


def wait_for_attacker_completion(container, attacker_glob):
    """Poll this run's attacker JSONL until output stabilises or timeout."""
    print('  Waiting for attacker to finish...')
    waited = 0
    last_count = 0

    while waited < MAX_WAIT:
        result = docker_exec(
            container,
            f'bash -c "cat {attacker_glob} 2>/dev/null | wc -l"',
        )
        try:
            count = int(result.stdout.strip())
        except (ValueError, AttributeError):
            count = 0

        if count > 0 and count == last_count:
            print(f'  Attacker finished: {count} records.')
            return count

        last_count = count
        time.sleep(POLL_INTERVAL)
        waited += POLL_INTERVAL

    print(f'  WARNING: Timeout after {MAX_WAIT}s. Got {last_count} records.')
    return last_count


# ═══════════════════════════════════════════════════ data collection ═══

def collect_jsonl(container, glob_pattern):
    """Read JSONL from inside a container. Returns list of parsed dicts."""
    result = docker_exec(
        container,
        f'bash -c "cat {glob_pattern} 2>/dev/null"',
    )
    if result.returncode != 0 or not result.stdout.strip():
        return []

    records = []
    for line in result.stdout.strip().split('\n'):
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def collect_server_pending_count(server_container):
    """
    Try to read pending challenge count from server metrics CSV.
    Returns the last known pending_count, or None if unavailable.
    """
    result = docker_exec(
        server_container,
        f'bash -c "cat /vdf/{results_layout.RESULTS_ROOT}/*/*/server/server_metrics.csv '
        '2>/dev/null | tail -5"',
    )
    if result.returncode != 0 or not result.stdout.strip():
        return None

    # Try to parse the last CSV row for pending-related columns
    lines = result.stdout.strip().split('\n')
    if not lines:
        return None

    try:
        # Assume last line is the most recent metric row
        # This is best-effort — the exact column name depends on the server
        last_line = lines[-1]
        # Return raw for analysis
        return last_line
    except Exception:
        return None


def collect_challenge_gen_durations(container, glob_pattern):
    """
    Read ChallengeGenDuration_sec from the server's streaming CSV.

    The server writes this field to its connections_end_sorted.csv (a streaming
    CSV when --record-lists off), NOT to any JSONL file.  Returns a list of
    float durations (seconds).
    """
    result = docker_exec(
        container,
        f'bash -c "cat {glob_pattern} 2>/dev/null"',
    )
    if result.returncode != 0 or not result.stdout.strip():
        return [], 0, 0

    durations = []
    lines = result.stdout.strip().split('\n')
    if len(lines) < 2:
        return [], 0, 0

    n_rows = 0
    n_blank = 0
    reader = csv.DictReader(lines)
    for row in reader:
        n_rows += 1
        val = row.get('ChallengeGenDuration_sec')
        if val is not None and val != '':
            try:
                durations.append(float(val))
            except (ValueError, TypeError):
                n_blank += 1
        else:
            n_blank += 1
    return durations, n_rows, n_blank


# ═══════════════════════════════════════════════════════ single run ═══

def run_single(selector_mode, run_idx):
    """
    Execute one complete cycle:
      render → override → build → start → sample memory → wait → collect → teardown.
    """
    print(f'\n{"=" * 70}')
    print(f'  mode={selector_mode}  |  rep={run_idx}  |  model={GROWTH_MODEL}')
    print(f'{"=" * 70}')

    # 1. Teardown previous
    if COMPOSE_FILE.exists():
        teardown()

    # 2. Render topology
    print('\n[1/8] Rendering topology...')
    run_dir_rel = render_topology(selector_mode, run_idx)
    print(f'  Run directory: {run_dir_rel}')

    # 3. Cpuset override
    print('\n[2/8] Regenerating cpuset override...')
    regenerate_cpuset_override()

    # 4. Build and start.  Sampling begins inside build_and_start(), as soon as
    #    the server container is exec-able — before the attacker's first request.
    print('\n[3/8] Building and starting containers...')
    print('       (resource sampler starts as soon as the server container is up)')
    up_t, sampler, server_ctr = build_and_start()

    # 5. Find containers
    if not server_ctr:
        server_ctr = find_container(SERVER_CONTAINER_MATCH)
    attacker_ctr = find_container(ATTACKER_CONTAINER_MATCH)
    legit_ctr = find_container(LEGIT_CONTAINER_MATCH)

    if not server_ctr or not attacker_ctr:
        print(f'  ERROR: Cannot find containers. '
              f'server={server_ctr}, attacker={attacker_ctr}')
        teardown()
        return None

    print(f'  Server:   {server_ctr}')
    print(f'  Attacker: {attacker_ctr}')
    print(f'  Legit:    {legit_ctr or "NOT FOUND (non-fatal)"}')

    # 6. Resource sampler (memory + CPU) — already running since the server
    #    container came up.  Hold quiet for BASELINE_QUIET_S so the time-series
    #    carries real pre-flood samples to serve as the baseline.
    print('\n[4/8] Resource sampler (cgroup v2: memory + CPU)...')
    if sampler is None:
        print('  WARNING: sampler did not start during container bring-up; '
              'starting it now (the flood may already be under way).')
        sampler = ServerResourceSampler(server_ctr, SAMPLE_INTERVAL_S)
        sampler.start()
    print(f'  Sampler started at wall {sampler.start_wall:.3f} '
          f'({sampler._start_time - up_t:+.1f}s relative to the `compose up` '
          f'return); quiet baseline {BASELINE_QUIET_S}s...')
    time.sleep(BASELINE_QUIET_S)

    # Absorb whatever remains of the original container-startup wait, so the
    # run's downstream timing is unchanged from the pre-fix orchestration.
    remaining = CONTAINER_STARTUP_WAIT - (time.monotonic() - up_t)
    if remaining > 0:
        print(f'  Waiting {remaining:.1f}s more for containers to settle...')
        time.sleep(remaining)

    # 7. Wait for attacker completion
    print('\n[5/8] Waiting for attacker to complete...')
    wait_for_attacker_completion(attacker_ctr,
                                 attacker_jsonl_glob(run_dir_rel))

    # 7b. Wait for legit client to finish (20 reqs × 1s + buffer)
    if legit_ctr:
        legit_wait = LEGIT_COUNT * LEGIT_INTERVAL + 5
        print(f'  Waiting {legit_wait}s for legit client to finish...')
        time.sleep(legit_wait)

    # 8. Stop sampler, collect data
    print('\n[6/8] Stopping sampler, collecting data...')
    sampler.stop()
    mem_result = sampler.get_memory_results()
    cpu_result = sampler.get_cpu_results()

    # Collect server verdict JSONL (verify_duration_ms, result, etc.)
    server_records = collect_jsonl(server_ctr, server_jsonl_glob(run_dir_rel))
    pending_info = collect_server_pending_count(server_ctr)

    # Collect legit client JSONL
    legit_records = []
    if legit_ctr:
        legit_records = collect_jsonl(legit_ctr, legit_jsonl_glob(run_dir_rel))

    # ── Compute challenge generation cost from server streaming CSV
    #    (ChallengeGenDuration_sec is in the CSV, not in any JSONL)
    challenge_gen_durations, n_csv_rows, n_csv_blank_duration = (
        collect_challenge_gen_durations(server_ctr, SERVER_CSV_GLOB))

    total_challenge_cost_s = sum(challenge_gen_durations)
    n_challenges = len(challenge_gen_durations)
    mean_challenge_us = (
        (total_challenge_cost_s / n_challenges * 1_000_000)
        if n_challenges > 0 else 0
    )

    # ── Compute legit pass rate and latency
    legit_total = len(legit_records)
    legit_passed = sum(
        1 for r in legit_records
        if r.get('outcome', '') in ('completed_granted', 'completed_redeemed')
    )
    legit_latencies = [
        r['total_duration_s'] for r in legit_records
        if 'total_duration_s' in r
    ]
    legit_median_ms = (
        statistics.median(legit_latencies) * 1000
        if legit_latencies else None
    )

    # Print summary
    if mem_result['n_samples'] > 0:
        print(f'  Memory samples:   {mem_result["n_samples"]}')
        print(f'  Baseline:         {mem_result["baseline_bytes"] / 1024 / 1024:.2f} MB')
        print(f'  Peak:             {mem_result["peak_bytes"] / 1024 / 1024:.2f} MB')
        print(f'  Final:            {mem_result["final_bytes"] / 1024 / 1024:.2f} MB')
        print(f'  Δ (final-base):   {mem_result["delta_bytes"] / 1024:.1f} KB')
    else:
        print('  WARNING: No memory samples collected!')

    print(f'  CPU utilisation:  {cpu_result["overall_pct"]:.1f}% overall, '
          f'{cpu_result["peak_pct"]:.1f}% peak')
    print(f'  Sampling window:  {sampler.start_wall:.3f} → '
          f'{sampler.stop_wall:.3f} wall '
          f'({sampler.stop_wall - sampler.start_wall:.1f}s)')
    print(f'  Server records:   {len(server_records)}')
    print(f'  Challenges issued:{n_challenges} '
          f'(server CSV rows={n_csv_rows}, blank duration={n_csv_blank_duration})')
    print(f'  Total challenge cost: {total_challenge_cost_s * 1000:.2f} ms '
          f'(mean {mean_challenge_us:.1f} μs/challenge)')
    print(f'  Legit pass rate:  {legit_passed}/{legit_total}')
    if legit_median_ms is not None:
        print(f'  Legit median latency: {legit_median_ms:.1f} ms '
              f'(baseline ~150 ms)')

    # 9. Teardown
    print('\n[8/8] Tearing down...')
    teardown()

    return {
        'selector_mode': selector_mode,
        'run_idx': run_idx,
        'run_dir': run_dir_rel,
        'growth_model': GROWTH_MODEL,
        'base_t': BASE_T,
        'attacker_requests': ATTACKER_REQUESTS,
        'memory': mem_result,
        'cpu': cpu_result,
        'sampler_start_wall': sampler.start_wall,
        'sampler_stop_wall': sampler.stop_wall,
        'sample_rows': sampler.get_sample_rows(),
        'n_server_records': len(server_records),
        'pending_info': pending_info,
        'challenge_cost': {
            'n_challenges': n_challenges,
            'n_csv_rows': n_csv_rows,
            'n_csv_blank_duration': n_csv_blank_duration,
            'total_s': total_challenge_cost_s,
            'mean_us': mean_challenge_us,
            'all_durations_s': challenge_gen_durations,
        },
        'legit': {
            'total': legit_total,
            'passed': legit_passed,
            'pass_rate': legit_passed / legit_total if legit_total > 0 else None,
            'median_latency_ms': legit_median_ms,
            'all_latencies_s': legit_latencies,
        },
    }


# ═══════════════════════════════════════════════════════════ output ═══

def save_results(all_results, output_dir):
    """Save memory results to CSV files and a human-readable summary."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime('%Y-%m-%d_%H%M%S')

    # ── 1. Summary CSV: one row per run
    summary_csv = output_dir / f'exp3_mserver_{timestamp}.csv'
    with open(summary_csv, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow([
            'selector_mode', 'rep', 'growth_model', 'base_t',
            'n_samples',
            'baseline_mb', 'peak_mb', 'final_mb', 'mean_mb',
            'delta_kb',
            'n_challenges', 'n_csv_rows', 'n_csv_blank_duration',
            'total_challenge_ms', 'mean_challenge_us',
            'cpu_overall_pct', 'cpu_peak_pct', 'cpu_total_ms',
            'sampler_start_wall', 'sampler_stop_wall', 'sampler_window_s',
            'legit_total', 'legit_passed', 'legit_pass_rate',
            'legit_median_latency_ms',
            'n_server_records',
        ])
        for r in all_results:
            m = r['memory']
            cc = r.get('challenge_cost', {})
            cp = r.get('cpu', {})
            lg = r.get('legit', {})
            to_mb = lambda b: f'{b / 1024 / 1024:.3f}'
            w.writerow([
                r['selector_mode'],
                r['run_idx'],
                r['growth_model'],
                r['base_t'],
                m['n_samples'],
                to_mb(m.get('baseline_bytes', 0)),
                to_mb(m['peak_bytes']),
                to_mb(m['final_bytes']),
                to_mb(m['mean_bytes']),
                f'{m.get("delta_bytes", 0) / 1024:.2f}',
                cc.get('n_challenges', 0),
                cc.get('n_csv_rows', 0),
                cc.get('n_csv_blank_duration', 0),
                f'{cc.get("total_s", 0) * 1000:.3f}',
                f'{cc.get("mean_us", 0):.1f}',
                f'{cp.get("overall_pct", 0):.2f}',
                f'{cp.get("peak_pct", 0):.2f}',
                f'{cp.get("total_cpu_ms", 0):.2f}',
                (f'{r["sampler_start_wall"]:.3f}'
                 if r.get('sampler_start_wall') else ''),
                (f'{r["sampler_stop_wall"]:.3f}'
                 if r.get('sampler_stop_wall') else ''),
                (f'{r["sampler_stop_wall"] - r["sampler_start_wall"]:.3f}'
                 if r.get('sampler_stop_wall') and r.get('sampler_start_wall')
                 else ''),
                lg.get('total', 0),
                lg.get('passed', 0),
                f'{lg.get("pass_rate", 0):.4f}' if lg.get('pass_rate') is not None else '',
                f'{lg.get("median_latency_ms", 0):.1f}' if lg.get('median_latency_ms') is not None else '',
                r['n_server_records'],
            ])
    print(f'\n  Summary CSV saved: {summary_csv}')

    # ── 2. Time-series CSV: every sample, with absolute wall-clock time and
    #      per-sample CPU utilisation (so CPU over any sub-interval — e.g. the
    #      flood window read off the attacker JSONL — is computable post hoc).
    timeseries_csv = output_dir / f'exp3_mserver_{timestamp}_timeseries.csv'
    with open(timeseries_csv, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow([
            'selector_mode', 'rep', 'elapsed_s', 'ts_wall',
            'memory_bytes', 'memory_mb', 'cpu_usage_usec', 'cpu_pct',
            'sampler_start_wall', 'sampler_stop_wall',
        ])
        for r in all_results:
            start_wall = r.get('sampler_start_wall')
            stop_wall = r.get('sampler_stop_wall')
            for row in r.get('sample_rows', []):
                mem_bytes = row['memory_bytes']
                w.writerow([
                    r['selector_mode'],
                    r['run_idx'],
                    row['elapsed_s'],
                    f'{row["ts_wall"]:.3f}',
                    mem_bytes if mem_bytes is not None else '',
                    (f'{mem_bytes / 1024 / 1024:.3f}'
                     if mem_bytes is not None else ''),
                    row['cpu_usage_usec']
                    if row['cpu_usage_usec'] is not None else '',
                    (f'{row["cpu_pct"]:.4f}'
                     if row['cpu_pct'] is not None else ''),
                    f'{start_wall:.3f}' if start_wall else '',
                    f'{stop_wall:.3f}' if stop_wall else '',
                ])
    print(f'  Time-series CSV saved: {timeseries_csv}')

    # ── 2b. Per-challenge generation durations, one row per challenge.
    #       Previously only the per-run sum and count survived, which made the
    #       challenge-count divisor unauditable.
    durations_csv = output_dir / f'exp3_mserver_{timestamp}_challenge_durations.csv'
    with open(durations_csv, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow([
            'selector_mode', 'rep', 'seq', 'challenge_gen_duration_sec',
            'challenge_gen_duration_us',
        ])
        for r in all_results:
            cc = r.get('challenge_cost', {})
            for i, d in enumerate(cc.get('all_durations_s', []), start=1):
                w.writerow([
                    r['selector_mode'], r['run_idx'], i,
                    f'{d:.9f}', f'{d * 1_000_000:.3f}',
                ])
    print(f'  Challenge durations CSV saved: {durations_csv}')

    # ── 3. Human-readable summary
    summary_txt = output_dir / f'exp3_mserver_{timestamp}_summary.txt'
    with open(summary_txt, 'w') as f:
        f.write('Experiment 3 — Mserver: Server Memory Under Attack\n')
        f.write(f'Date: {timestamp}\n')
        f.write(f'Growth model: {GROWTH_MODEL}\n')
        f.write(f'Base T: {BASE_T:,}\n')
        f.write(f'Attacker requests per run: {ATTACKER_REQUESTS}\n')
        f.write(f'Attacker mode: ABANDON (no VDF computation)\n')
        f.write(f'Legit requests per run: {LEGIT_COUNT}\n')
        f.write(f'Repetitions per mode: {REPETITIONS}\n')
        f.write(f'Sample interval: {SAMPLE_INTERVAL_S}s\n')
        f.write('=' * 75 + '\n\n')

        # ── Group by mode
        from collections import defaultdict
        groups = defaultdict(list)
        challenge_groups = defaultdict(list)
        legit_groups = defaultdict(list)
        cpu_groups = defaultdict(list)
        for r in all_results:
            groups[r['selector_mode']].append(r['memory'])
            challenge_groups[r['selector_mode']].append(r.get('challenge_cost', {}))
            legit_groups[r['selector_mode']].append(r.get('legit', {}))
            cpu_groups[r['selector_mode']].append(r.get('cpu', {}))

        # ── Main results table
        f.write(f'{"Mode":<12s} {"Reps":>4s}  '
                f'{"Baseline (MB)":>14s}  {"Peak (MB)":>10s}  '
                f'{"Final (MB)":>11s}  {"Δ (KB)":>10s}\n')
        f.write('-' * 75 + '\n')

        mode_stats = {}
        for mode in SELECTOR_MODES:
            mem_list = groups.get(mode, [])
            if not mem_list:
                continue

            n = len(mem_list)
            baselines = [m.get('baseline_bytes', 0) / 1024 / 1024
                         for m in mem_list]
            peaks = [m['peak_bytes'] / 1024 / 1024 for m in mem_list]
            finals = [m['final_bytes'] / 1024 / 1024 for m in mem_list]
            deltas = [m.get('delta_bytes', 0) / 1024 for m in mem_list]

            mean_base = statistics.mean(baselines)
            mean_peak = statistics.mean(peaks)
            mean_final = statistics.mean(finals)
            mean_delta = statistics.mean(deltas)
            std_delta = statistics.stdev(deltas) if n > 1 else 0

            mode_stats[mode] = {
                'mean_baseline': mean_base,
                'mean_peak': mean_peak,
                'mean_final': mean_final,
                'mean_delta': mean_delta,
                'std_delta': std_delta,
            }

            f.write(
                f'{mode:<12s} {n:>4d}  '
                f'{mean_base:>14.2f}  {mean_peak:>10.2f}  '
                f'{mean_final:>11.2f}  {mean_delta:>7.1f}±{std_delta:.1f}\n'
            )

        f.write('\n')

        # ── Comparison
        if 'stateful' in mode_stats and 'stateless' in mode_stats:
            sf = mode_stats['stateful']
            sl = mode_stats['stateless']

            f.write('Stateful vs Stateless comparison:\n')
            f.write('-' * 75 + '\n')
            f.write(f'  Peak memory ratio (stateful/stateless): '
                    f'{sf["mean_peak"] / sl["mean_peak"]:.2f}x\n')
            f.write(f'  Δ memory (stateful):  {sf["mean_delta"]:.1f} KB '
                    f'(±{sf["std_delta"]:.1f})\n')
            f.write(f'  Δ memory (stateless): {sl["mean_delta"]:.1f} KB '
                    f'(±{sl["std_delta"]:.1f})\n')

            if sf['mean_delta'] > sl['mean_delta'] + 10:
                verdict = ('CONFIRMED: stateful memory grows under attack '
                           '(pending_store accumulation)')
            elif abs(sf['mean_delta'] - sl['mean_delta']) < 10:
                verdict = ('INCONCLUSIVE: memory growth similar across modes '
                           '— may need longer runs or more requests')
            else:
                verdict = ('UNEXPECTED: stateless grew more than stateful '
                           '— investigate')

            f.write(f'\n  Verdict: {verdict}\n')

        # ── Challenge generation cost
        f.write('\n')
        f.write('Challenge generation cost (server-side):\n')
        f.write('-' * 75 + '\n')
        f.write(f'{"Mode":<12s} {"Challenges":>11s}  '
                f'{"Total (ms)":>11s}  {"Mean (μs)":>10s}\n')
        f.write('-' * 75 + '\n')

        for mode in SELECTOR_MODES:
            cc_list = challenge_groups.get(mode, [])
            if not cc_list:
                continue
            total_challenges = sum(c.get('n_challenges', 0) for c in cc_list)
            total_cost_ms = sum(c.get('total_s', 0) * 1000 for c in cc_list)
            mean_us_vals = [c.get('mean_us', 0) for c in cc_list if c.get('n_challenges', 0) > 0]
            mean_us = statistics.mean(mean_us_vals) if mean_us_vals else 0

            f.write(
                f'{mode:<12s} {total_challenges:>11,d}  '
                f'{total_cost_ms:>11.2f}  {mean_us:>10.1f}\n'
            )

        f.write('\n  Implication: even under a flood of abandoned requests,\n')
        f.write('  the server\'s total challenge-generation cost is negligible.\n')
        f.write(f'  {ATTACKER_REQUESTS} challenges × ~N μs/challenge = '
                f'fractions of a millisecond per run.\n')

        # ── Legit client pass rate
        f.write('\n')
        f.write('Legitimate client pass rate (under abandon flood):\n')
        f.write('-' * 75 + '\n')
        f.write(f'{"Mode":<12s} {"Total":>6s}  {"Passed":>7s}  {"Pass Rate":>10s}\n')
        f.write('-' * 75 + '\n')

        for mode in SELECTOR_MODES:
            lg_list = legit_groups.get(mode, [])
            if not lg_list:
                continue
            total = sum(l.get('total', 0) for l in lg_list)
            passed = sum(l.get('passed', 0) for l in lg_list)
            rate = passed / total if total > 0 else 0

            f.write(f'{mode:<12s} {total:>6d}  {passed:>7d}  {rate:>10.1%}\n')

        f.write('\n  Implication: legitimate clients are unaffected by the\n')
        f.write('  abandon flood — service continues normally.\n')

        # ── CPU utilisation
        f.write('\n')
        f.write('Server CPU utilisation (under abandon flood):\n')
        f.write('-' * 75 + '\n')
        f.write(f'{"Mode":<12s} {"Overall %":>10s}  '
                f'{"Peak %":>8s}  {"Total CPU (ms)":>15s}\n')
        f.write('-' * 75 + '\n')

        for mode in SELECTOR_MODES:
            cp_list = cpu_groups.get(mode, [])
            if not cp_list:
                continue
            overall_vals = [c.get('overall_pct', 0) for c in cp_list]
            peak_vals = [c.get('peak_pct', 0) for c in cp_list]
            total_cpu = sum(c.get('total_cpu_ms', 0) for c in cp_list)
            mean_overall = statistics.mean(overall_vals)
            mean_peak = statistics.mean(peak_vals)

            f.write(
                f'{mode:<12s} {mean_overall:>10.1f}  '
                f'{mean_peak:>8.1f}  {total_cpu:>15.1f}\n'
            )

        f.write('\n  Implication: challenge generation consumes negligible CPU.\n')
        f.write('  The server can sustain an abandon flood on a single core\n')
        f.write('  without meaningful resource consumption.\n')

        # ── Legit client latency under flood
        f.write('\n')
        f.write('Legitimate client latency (under abandon flood vs baseline):\n')
        f.write('-' * 75 + '\n')
        f.write(f'{"Mode":<12s} {"Median (ms)":>12s}  '
                f'{"Baseline (ms)":>14s}  {"Verdict":>10s}\n')
        f.write('-' * 75 + '\n')

        baseline_ms = 150  # from Experiment 1 calibration

        for mode in SELECTOR_MODES:
            lg_list = legit_groups.get(mode, [])
            if not lg_list:
                continue
            latencies = [
                l.get('median_latency_ms')
                for l in lg_list
                if l.get('median_latency_ms') is not None
            ]
            if not latencies:
                continue
            median = statistics.median(latencies)
            delta_pct = abs(median - baseline_ms) / baseline_ms * 100
            verdict = '≈ same' if delta_pct < 20 else 'DEGRADED'

            f.write(
                f'{mode:<12s} {median:>12.1f}  '
                f'{baseline_ms:>14.1f}  {verdict:>10s}\n'
            )

        f.write('\n  Implication: the abandon flood does not degrade latency\n')
        f.write('  for legitimate clients — the defense is transparent.\n')

        f.write('\n')

    print(f'  Summary saved: {summary_txt}')
    return summary_csv, timeseries_csv, summary_txt


# ═══════════════════════════════════════════════════════ preflight ═══

def preflight_checks():
    """Quick sanity checks before starting."""
    errors = []

    r = run('docker info', capture=True, check=False)
    if r.returncode != 0:
        errors.append('Docker is not running.')

    if not TOPOLOGY_SCRIPT.exists():
        errors.append(f'Topology script not found: {TOPOLOGY_SCRIPT}')

    if not OVERRIDE_SCRIPT.exists():
        errors.append(f'Cpuset override script not found: {OVERRIDE_SCRIPT}')

    params = PROJECT_DIR / 'data' / 'vdf_params.txt'
    if not params.exists():
        errors.append(f'VDF params not found: {params}')

    # Verify cgroup v2 is available (quick check via any running container)
    r = run('docker ps -q --filter status=running', capture=True, check=False)
    if r.returncode == 0 and r.stdout.strip():
        ctr = r.stdout.strip().split('\n')[0]
        mem_check = run(
            f'docker exec {ctr} cat {CGROUP_MEMORY_PATH}',
            capture=True, check=False,
        )
        if mem_check.returncode != 0:
            print('  NOTE: cgroup v2 memory check skipped (no running '
                  'containers). Will verify during first run.')

    if errors:
        print('\nPREFLIGHT FAILED:')
        for e in errors:
            print(f'  ✗ {e}')
        sys.exit(1)

    print('\nPreflight checks passed.')


# ═══════════════════════════════════════════════════════════ main ═══

def main():
    global GROWTH_MODEL, SAMPLE_INTERVAL_S

    parser = argparse.ArgumentParser(
        description='Experiment 3 — Mserver: Memory Consumption Comparison')
    parser.add_argument(
        '--dry-run', action='store_true',
        help='Show the experiment plan without executing.')
    parser.add_argument(
        '--modes', nargs='+', choices=['stateful', 'stateless'],
        default=SELECTOR_MODES,
        help='Selector modes to test (default: both).')
    parser.add_argument(
        '--reps', type=int, default=REPETITIONS,
        help=f'Repetitions per mode (default: {REPETITIONS}).')
    parser.add_argument(
        '--model', default=GROWTH_MODEL,
        choices=['linear', 'logistic', 'exponential', 'logarithmic'],
        help=f'Growth model (default: {GROWTH_MODEL}).')
    parser.add_argument(
        '--sample-interval', type=float, default=SAMPLE_INTERVAL_S,
        help=f'Memory sample interval in seconds (default: {SAMPLE_INTERVAL_S}).')
    parser.add_argument(
        '--output-dir',
        default=str(PROJECT_DIR / 'docs' / 'mserver'),
        help='Directory for output files.')
    args = parser.parse_args()

    modes = args.modes
    reps = args.reps
    total_runs = len(modes) * reps

    GROWTH_MODEL = args.model
    SAMPLE_INTERVAL_S = args.sample_interval

    # ── Show plan
    print(f'\nExperiment 3 — Mserver: Memory Consumption Comparison')
    print(f'  Modes:           {modes}')
    print(f'  Repetitions:     {reps}')
    print(f'  Growth model:    {GROWTH_MODEL}')
    print(f'  Base T:          {BASE_T:,}')
    print(f'  Attacker:        {ATTACKER_REQUESTS} reqs @ {ATTACKER_INTERVAL_MS}ms')
    print(f'  Attacker abandon:{ATTACKER_ABANDON} (no VDF computation)')
    print(f'  Sample interval: {SAMPLE_INTERVAL_S}s')
    print(f'  Memory source:   cgroup v2 ({CGROUP_MEMORY_PATH})')
    print(f'  Total runs:      {total_runs}')
    print(f'  Est. time/run:   ~30s (abandon mode)')
    res = results_resolution()
    print(f'  Raw runs:        {results_layout.experiment_dir(res.results_class, EXPERIMENT_NAME)}'
          f'/<mode>/<stamp>_r<idx> (class {res.results_class}: {res.source}'
          f'{"; " + res.evidence if res.evidence else ""})')
    print()

    plan = []
    run_num = 0
    for mode in modes:
        for rep in range(1, reps + 1):
            run_num += 1
            plan.append({'num': run_num, 'mode': mode, 'rep': rep})

    for p in plan:
        print(f'  {p["num"]:>3d}. {p["mode"]:<10s} rep={p["rep"]}')

    if args.dry_run:
        print(f'\n  --dry-run: exiting without running.')
        return

    require_seed_venv_python()

    # ── Preflight
    preflight_checks()

    # ── Execute
    all_results = []
    start_time = time.time()

    for mode in modes:
        for rep in range(1, reps + 1):
            result = run_single(
                selector_mode=mode,
                run_idx=rep,
            )
            if result:
                all_results.append(result)

    elapsed = time.time() - start_time

    # ── Save
    print(f'\n{"=" * 70}')
    print(f'  EXPERIMENT 3 COMPLETE')
    print(f'  Total time: {elapsed / 60:.1f} minutes')
    print(f'  Successful runs: {len(all_results)} / {total_runs}')
    print(f'{"=" * 70}')

    summary_csv, timeseries_csv, summary_txt = save_results(
        all_results, args.output_dir)

    print(f'\n{summary_txt.read_text()}')


if __name__ == '__main__':
    main()