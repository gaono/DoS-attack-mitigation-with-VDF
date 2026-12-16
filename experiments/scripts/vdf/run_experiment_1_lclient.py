#!/usr/bin/env python3
"""
Experiment 1 — Lclient Calibration

Finds the base difficulty T that produces a 0.1-second median VDF
evaluation time on the legitimate client's pinned core.

Runs a binary-search sweep over T values, then validates the selected T
with additional samples.  Both stateful and stateless selector modes are
tested.

The script automates the full cycle for each (selector_mode, T) pair:
  render topology → regenerate cpuset override → build containers →
  start containers → wait for completion → collect JSONL → compute
  statistics → tear down.

Usage:
    python3 run_experiment_1_lclient.py --output-dir DIR              # full run
    python3 run_experiment_1_lclient.py --output-dir DIR --dry-run     # show plan, don't execute
    python3 run_experiment_1_lclient.py --output-dir DIR --phase search # search only
    python3 run_experiment_1_lclient.py --output-dir DIR --phase validate # validation only

Prerequisites:
    - BGP_WARMUP_SEC = 0 in experiments/seed/topologies/vdf_seed_attack.py
    - Docker running, iptables FORWARD ACCEPT
    - data/vdf_params.txt with 2048-bit modulus
"""

import argparse
import csv
import json
import math
import os
import statistics
import shlex
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from client_records import fmt, present  # noqa: E402  (sibling module)

# ──────────────────────────────────────────────────────────── constants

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
RESULTS_BASE = PROJECT_DIR / results_layout.RESULTS_ROOT

# Containers (substrings for matching)
SERVER_CONTAINER_MATCH = 'vdf-server'
LEGIT_CONTAINER_MATCH = 'legit-1'

# T values for binary search sweep
SEARCH_T_VALUES = [3_000, 4_000, 5_000, 6_000, 7_000]
SEARCH_COUNT = 20          # requests per T value in search phase
VALIDATE_T = 5_000         # provisional — adjust after search results
VALIDATE_COUNT = 100        # requests in validation phase
REQUEST_INTERVAL = 0.5     # seconds between requests

SELECTOR_MODES = ['stateful', 'stateless']

# Timing
CONTAINER_STARTUP_WAIT = 15    # seconds to wait after docker compose up
POLL_INTERVAL = 5              # seconds between completion polls
MAX_WAIT = 600                 # maximum seconds to wait for completion

# Raw run trees: experiments/results/<class>/<EXPERIMENT_NAME>/<mode>/<stamp>_r<idx>/
# (scripts/lib/results_layout.py). exp1-lclient-calibration-v3 holds the frozen 2026-08 runs
# and is never written.
EXPERIMENT_NAME = 'exp1-lclient-calibration-2026-10'

# Frozen VDF evidence under docs/ (mirrors src.pow.backends.FROZEN_VDF_DOCS_ROOTS).
FROZEN_VDF_DOCS_ROOTS = ('docs/calibration', 'docs/asr-fpr', 'docs/asr-fpr-pilot', 'docs/mserver')


def _output_dir(value):
    """argparse type for --output-dir: refuse a path inside a frozen VDF folder."""
    path = Path(value).resolve()
    for rel in FROZEN_VDF_DOCS_ROOTS:
        root = (PROJECT_DIR / rel).resolve()
        if path == root or root in path.parents:
            raise argparse.ArgumentTypeError(
                f'{value!r} is inside the frozen VDF folder {rel}/; '
                f'use a new folder such as docs/calibration-2026-10')
    return value


# ──────────────────────────────────────────────────────── helpers

def run(cmd, cwd=None, check=True, capture=False):
    """Run a shell command with logging."""
    print(f'  $ {cmd}')
    result = subprocess.run(
        cmd, shell=True, cwd=cwd, check=check,
        capture_output=capture, text=True,
    )
    return result


def find_container(match_substring):
    """Find a running container whose name contains the given substring."""
    result = run(
        'docker ps --format "{{.Names}}"',
        capture=True, check=True,
    )
    for name in result.stdout.strip().split('\n'):
        if match_substring in name:
            return name.strip()
    return None


def docker_exec(container, cmd, capture=True):
    """Execute a command inside a Docker container."""
    return run(
        f'docker exec {container} {cmd}',
        capture=capture, check=False,
    )


def teardown():
    """Stop and remove all containers."""
    print('\n[teardown] Stopping containers...')
    run(f'docker compose -f {COMPOSE_FILE} down --remove-orphans',
        check=False)
    time.sleep(3)


def run_dir_rel(selector_mode, run_stamp, run_idx, results_class=None):
    """Repository-relative raw folder of one run (the topology's RUN_DIR_REL), under this
    invocation's results class unless ``results_class`` is given."""
    cls = results_class if results_class is not None else results_resolution().results_class
    return results_layout.run_dir(cls, EXPERIMENT_NAME, selector_mode,
                                  f'{run_stamp}_r{run_idx}')


def _run_stamp():
    return datetime.now().strftime('%Y-%m-%d_%H%M%S')


def render_topology(selector_mode, base_t, legit_count, run_idx, run_stamp):
    """Render the SEED topology with the given parameters."""
    env_vars = (
        f'GROWTH_MODEL=constant '
        f'BASE_T={base_t} '
        f'LEGIT_COUNT={legit_count} '
        f'LEGIT_INTERVAL={REQUEST_INTERVAL} '
        f'ATTACKER_COUNT=0 '
        f'ATTACKER_WORKERS=0 '
        f'SELECTOR_MODE={selector_mode} '
        f'RUN_IDX={run_idx} '
        f'RUN_STAMP={run_stamp} '
        f'EXPERIMENT={EXPERIMENT_NAME} '
        f'SHUTDOWN_AFTER={legit_count * 2 + 10} '
    )
    # the topology records this invocation's class unchanged (results_layout.env_items)
    env_vars += ''.join(f'{key}={shlex.quote(value)} ' for key, value in
                        results_layout.env_items(results_resolution()).items())
    run(f'{env_vars} {shlex.quote(SEED_VENV_PYTHON)} {TOPOLOGY_SCRIPT}',
        cwd=str(PROJECT_DIR))


def regenerate_cpuset_override():
    """Re-generate docker-compose.override.yml for core pinning."""
    run(f'{shlex.quote(SEED_VENV_PYTHON)} {OVERRIDE_SCRIPT}',
        cwd=str(PROJECT_DIR))


def build_and_start():
    """Build images and start containers."""
    run('docker compose build', cwd=str(OUTPUT_DIR))
    run('sudo iptables -P FORWARD ACCEPT', check=False)
    run('docker compose up -d', cwd=str(OUTPUT_DIR))
    print(f'  Waiting {CONTAINER_STARTUP_WAIT}s for containers to start...')
    time.sleep(CONTAINER_STARTUP_WAIT)


def wait_for_client_completion(container, jsonl_path):
    """
    Poll this run's client JSONL file (container path) until its line count
    stops growing or the max wait time is exceeded.
    """
    print('  Waiting for client to finish...')
    waited = 0
    last_count = 0

    while waited < MAX_WAIT:
        result = docker_exec(
            container,
            f'bash -c "cat {jsonl_path} 2>/dev/null | wc -l"',
        )
        try:
            count = int(result.stdout.strip())
        except (ValueError, AttributeError):
            count = 0

        if count > 0 and count == last_count:
            # Count stopped growing — client is done
            print(f'  Client finished: {count} records.')
            return count

        last_count = count
        time.sleep(POLL_INTERVAL)
        waited += POLL_INTERVAL

    print(f'  WARNING: Timeout after {MAX_WAIT}s. Got {last_count} records.')
    return last_count


def collect_jsonl(container, jsonl_path):
    """
    Read this run's client JSONL file (container path) and parse
    eval_duration_s values.
    """
    result = docker_exec(
        container,
        f'bash -c "cat {jsonl_path} 2>/dev/null"',
    )
    if result.returncode != 0 or not result.stdout.strip():
        return []

    durations = []
    for line in result.stdout.strip().split('\n'):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
            # Only include challenged requests (redeemed), not granted
            if record.get('outcome') == 'completed_redeemed' and 'total_duration_s' in record:
                durations.append({
                    'total_duration_s': record['total_duration_s'],
                    'eval_duration_s': record.get('eval_duration_s', 0),
                    'proof_duration_s': record.get('proof_duration_s', 0),
                })
        except json.JSONDecodeError:
            continue

    return durations


def compute_stats(durations):
    """Compute summary statistics for a list of durations."""
    if not durations:
        return None

    n = len(durations)
    sorted_d = sorted(durations)

    def percentile(data, p):
        k = (len(data) - 1) * (p / 100)
        f = math.floor(k)
        c = math.ceil(k)
        if f == c:
            return data[f]
        return data[f] * (c - k) + data[c] * (k - f)

    median = statistics.median(sorted_d)
    mean = statistics.mean(sorted_d)
    std = statistics.stdev(sorted_d) if n > 1 else 0.0
    cv = (std / mean * 100) if mean > 0 else 0.0

    return {
        'n': n,
        'median': median,
        'mean': mean,
        'std': std,
        'cv': cv,
        'min': sorted_d[0],
        'max': sorted_d[-1],
        'p5': percentile(sorted_d, 5),
        'p25': percentile(sorted_d, 25),
        'p75': percentile(sorted_d, 75),
        'p95': percentile(sorted_d, 95),
    }


def us_per_squaring(t, median):
    """Compute microseconds per modular squaring."""
    if t == 0:
        return 0.0
    return (median / t) * 1_000_000


# ──────────────────────────────────────────────────── single run

def run_single(selector_mode, base_t, legit_count, run_idx):
    """
    Execute one complete cycle:
    render → override → build → start → wait → collect → stats → teardown.

    Returns a dict with T, selector_mode, stats, and raw durations.
    """
    print(f'\n{"=" * 70}')
    print(f'  T={base_t:,}  |  mode={selector_mode}  |  '
          f'count={legit_count}  |  run_idx={run_idx}')
    print(f'{"=" * 70}')

    # 1. Teardown any previous run
    if COMPOSE_FILE.exists():
        teardown()

    # 2. Render into a fresh run folder; only that folder's JSONL is read back
    run_stamp = _run_stamp()
    run_rel = run_dir_rel(selector_mode, run_stamp, run_idx)
    if (PROJECT_DIR / run_rel).exists():
        raise RuntimeError(f'run folder {run_rel} already exists; refusing to reuse it')
    jsonl_path = f'/vdf/{run_rel}/clients/legit-1.jsonl'
    print('\n[1/6] Rendering topology...')
    render_topology(selector_mode, base_t, legit_count, run_idx, run_stamp)

    # 3. Regenerate cpuset override
    print('\n[2/6] Regenerating cpuset override...')
    regenerate_cpuset_override()

    # 4. Build and start
    print('\n[3/6] Building and starting containers...')
    build_and_start()

    # 5. Find containers
    server_container = find_container(SERVER_CONTAINER_MATCH)
    legit_container = find_container(LEGIT_CONTAINER_MATCH)

    if not server_container or not legit_container:
        print(f'  ERROR: Cannot find containers. '
              f'server={server_container}, legit={legit_container}')
        teardown()
        return None

    print(f'  Server: {server_container}')
    print(f'  Legit:  {legit_container}')

    # 6. Wait for completion
    print('\n[4/6] Waiting for client to complete...')
    record_count = wait_for_client_completion(legit_container, jsonl_path)

    # 7. Collect results
    print('\n[5/6] Collecting results...')
    records = collect_jsonl(legit_container, jsonl_path)
    print(f'  Collected {len(records)} challenged records '
          f'(from {record_count} total records).')

    # 8. Compute stats on total_duration_s
    total_durations = [r['total_duration_s'] for r in records]
    eval_durations = present(r['eval_duration_s'] for r in records)
    proof_durations = present(r['proof_duration_s'] for r in records)

    stats = compute_stats(total_durations)
    eval_stats = compute_stats(eval_durations)
    proof_stats = compute_stats(proof_durations)

    if stats:
        print(f'  Total:  median={stats["median"]:.4f}s  CV={stats["cv"]:.1f}%')
        if eval_stats:
            print(f'  Eval:   median={eval_stats["median"]:.4f}s')
        if proof_stats:
            print(f'  Proof:  median={proof_stats["median"]:.4f}s')

    # 9. Teardown
    print('\n[6/6] Tearing down...')
    teardown()

    return {
        'T': base_t,
        'selector_mode': selector_mode,
        'count': legit_count,
        'run_idx': run_idx,
        'stats': stats,
        'eval_stats': eval_stats,
        'proof_stats': proof_stats,
        'raw_records': records,
    }


# ──────────────────────────────────────────── experiment phases

def run_search_phase(selector_mode):
    """Run the search sweep for all T values."""
    print(f'\n{"#" * 70}')
    print(f'  SEARCH PHASE — {selector_mode}')
    print(f'  T values: {SEARCH_T_VALUES}')
    print(f'  {SEARCH_COUNT} requests per T')
    print(f'{"#" * 70}')

    results = []
    for t_val in SEARCH_T_VALUES:
        result = run_single(
            selector_mode=selector_mode,
            base_t=t_val,
            legit_count=SEARCH_COUNT,
            run_idx=1,
        )
        if result:
            results.append(result)

    return results


def run_validate_phase(selector_mode):
    """Run the validation phase at the selected T."""
    print(f'\n{"#" * 70}')
    print(f'  VALIDATION PHASE — {selector_mode}')
    print(f'  T = {VALIDATE_T}')
    print(f'  {VALIDATE_COUNT} requests')
    print(f'{"#" * 70}')

    result = run_single(
        selector_mode=selector_mode,
        base_t=VALIDATE_T,
        legit_count=VALIDATE_COUNT,
        run_idx=99,  # clearly separate from search
    )
    return result


# ──────────────────────────────────────────────── output

def save_results(all_results, output_dir):
    """Save results to CSV and a human-readable summary."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime('%Y-%m-%d_%H%M%S')

    # ── CSV with all stats
    csv_path = output_dir / f'exp1_lclient_{timestamp}.csv'
    with open(csv_path, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([
            'selector_mode', 'phase', 'T', 'count', 'run_idx',
            'n',
            'total_median_s', 'total_mean_s', 'total_std_s', 'total_cv_pct',
            'eval_median_s', 'proof_median_s',
            'total_min_s', 'total_max_s',
            'total_p5_s', 'total_p25_s', 'total_p75_s', 'total_p95_s',
        ])
        for r in all_results:
            s = r.get('stats')
            es = r.get('eval_stats')
            ps = r.get('proof_stats')
            if not s:
                continue
            writer.writerow([
                r['selector_mode'],
                r.get('phase', 'search'),
                r['T'],
                r['count'],
                r['run_idx'],
                s['n'],
                f'{s["median"]:.6f}', f'{s["mean"]:.6f}',
                f'{s["std"]:.6f}', f'{s["cv"]:.1f}',
                fmt((es or {}).get("median")), fmt((ps or {}).get("median")),
                f'{s["min"]:.6f}', f'{s["max"]:.6f}',
                f'{s["p5"]:.6f}', f'{s["p25"]:.6f}',
                f'{s["p75"]:.6f}', f'{s["p95"]:.6f}',
            ])
    print(f'\n  CSV saved: {csv_path}')

    # ── Raw durations (for reproducibility)
    raw_path = output_dir / f'exp1_lclient_{timestamp}_raw.csv'
    with open(raw_path, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['selector_mode', 'phase', 'T', 'run_idx',
                         'sample_idx', 'total_duration_s',
                         'eval_duration_s', 'proof_duration_s'])
        for r in all_results:
            for i, rec in enumerate(r.get('raw_records', []), 1):
                writer.writerow([
                    r['selector_mode'],
                    r.get('phase', 'search'),
                    r['T'],
                    r['run_idx'],
                    i,
                    f'{rec["total_duration_s"]:.6f}',
                    fmt(rec["eval_duration_s"]),
                    fmt(rec["proof_duration_s"]),
                ])
    print(f'  Raw data saved: {raw_path}')

    # ── Human-readable summary
    summary_path = output_dir / f'exp1_lclient_{timestamp}_summary.txt'
    with open(summary_path, 'w') as f:
        f.write('Experiment 1 — Lclient Calibration Summary\n')
        f.write(f'Date: {timestamp}\n')
        f.write(f'Target: 0.1s median VDF evaluation time\n')
        f.write('=' * 70 + '\n\n')

        for mode in SELECTOR_MODES:
            mode_results = [r for r in all_results
                            if r['selector_mode'] == mode and r.get('stats')]
            if not mode_results:
                continue

            f.write(f'Selector mode: {mode}\n')
            f.write('-' * 70 + '\n')
            f.write(f'{"T":>8s}  {"Phase":>10s}  {"n":>4s}  '
                    f'{"Total(s)":>10s}  {"Eval(s)":>10s}  '
                    f'{"Proof(s)":>10s}  {"CV%":>6s}\n')
            f.write('-' * 70 + '\n')

            for r in sorted(mode_results, key=lambda x: x['T']):
                s = r['stats']
                es = r.get('eval_stats') or {}
                ps = r.get('proof_stats') or {}
                f.write(
                    f'{r["T"]:>8,d}  {r.get("phase", "search"):>10s}  '
                    f'{s["n"]:>4d}  {s["median"]:>10.4f}  '
                    f'{es.get("median", 0):>10.4f}  '
                    f'{ps.get("median", 0):>10.4f}  '
                    f'{s["cv"]:>5.1f}%\n'
                )

            f.write('\n')

            # Linearity check
            f.write('Linearity check (µs per squaring across T ranges):\n')
            sorted_r = sorted(mode_results, key=lambda x: x['T'])
            for i in range(1, len(sorted_r)):
                t1 = sorted_r[i - 1]['T']
                t2 = sorted_r[i]['T']
                m1 = sorted_r[i - 1]['stats']['median']
                m2 = sorted_r[i]['stats']['median']
                delta_t = t2 - t1
                if delta_t > 0:
                    implied_us = ((m2 - m1) / delta_t) * 1_000_000
                    f.write(f'  {t1:,} → {t2:,}: {implied_us:.2f} µs/sq\n')

            f.write('\n\n')

    print(f'  Summary saved: {summary_path}')

    return csv_path, raw_path, summary_path


# ──────────────────────────────────────────── preflight

def preflight_checks():
    """Quick sanity checks before starting."""
    errors = []

    # Docker running
    r = run('docker info', capture=True, check=False)
    if r.returncode != 0:
        errors.append('Docker is not running.')

    # Topology script exists
    if not TOPOLOGY_SCRIPT.exists():
        errors.append(f'Topology script not found: {TOPOLOGY_SCRIPT}')

    # Override script exists
    if not OVERRIDE_SCRIPT.exists():
        errors.append(f'Cpuset override script not found: {OVERRIDE_SCRIPT}')

    # VDF params
    params = PROJECT_DIR / 'data' / 'vdf_params.txt'
    if not params.exists():
        errors.append(f'VDF params not found: {params}')

    # BGP warmup check
    topo_text = TOPOLOGY_SCRIPT.read_text()
    if 'BGP_WARMUP_SEC = 90' in topo_text:
        errors.append(
            'BGP_WARMUP_SEC is still 90 in vdf_seed_attack.py. '
            'Set it to 0 before running calibration.'
        )

    if errors:
        print('\nPREFLIGHT FAILED:')
        for e in errors:
            print(f'  ✗ {e}')
        sys.exit(1)

    print('\nPreflight checks passed.')


# ──────────────────────────────────────────────── main

def main():
    parser = argparse.ArgumentParser(
        description='Experiment 1 — Lclient Calibration')
    parser.add_argument(
        '--dry-run', action='store_true',
        help='Show the experiment plan without executing.')
    parser.add_argument(
        '--phase', choices=['search', 'validate', 'all'],
        default='all',
        help='Which phase to run (default: all).')
    parser.add_argument(
        '--modes', nargs='+', choices=['stateful', 'stateless'],
        default=SELECTOR_MODES,
        help='Selector modes to test (default: both).')
    parser.add_argument(
        '--output-dir', required=True, type=_output_dir,
        help='Directory for output files (required; e.g. docs/calibration-2026-10). '
             'The frozen VDF folders (docs/calibration, docs/asr-fpr*, docs/mserver) '
             'are refused.')
    args = parser.parse_args()

    # ── Plan
    total_runs = 0
    plan = []
    for mode in args.modes:
        if args.phase in ('search', 'all'):
            for t in SEARCH_T_VALUES:
                plan.append({
                    'phase': 'search', 'mode': mode,
                    'T': t, 'count': SEARCH_COUNT,
                })
                total_runs += 1
        if args.phase in ('validate', 'all'):
            plan.append({
                'phase': 'validate', 'mode': mode,
                'T': VALIDATE_T, 'count': VALIDATE_COUNT,
            })
            total_runs += 1

    print(f'\nExperiment 1 — Lclient Calibration')
    print(f'  Modes:  {args.modes}')
    print(f'  Phase:  {args.phase}')
    print(f'  Total runs: {total_runs}')
    print(f'  T values (search): {SEARCH_T_VALUES}')
    print(f'  Search requests per T: {SEARCH_COUNT}')
    print(f'  Validation T: {VALIDATE_T}')
    print(f'  Validation requests: {VALIDATE_COUNT}')
    res = results_resolution()
    print(f'  Raw runs: {results_layout.experiment_dir(res.results_class, EXPERIMENT_NAME)}'
          f'/<mode>/<stamp>_r<idx> (class {res.results_class}: {res.source}'
          f'{"; " + res.evidence if res.evidence else ""})')
    print()

    for i, p in enumerate(plan, 1):
        print(f'  {i:>3d}. [{p["phase"]:>8s}] {p["mode"]:>9s}  '
              f'T={p["T"]:>6,d}  count={p["count"]}')

    if args.dry_run:
        print('\n  --dry-run: exiting without running.')
        return

    require_seed_venv_python()

    # ── Preflight
    preflight_checks()

    # ── Execute
    all_results = []
    start_time = time.time()

    for mode in args.modes:
        # Search phase
        if args.phase in ('search', 'all'):
            search_results = run_search_phase(mode)
            for r in search_results:
                r['phase'] = 'search'
            all_results.extend(search_results)

        # Validation phase
        if args.phase in ('validate', 'all'):
            val_result = run_validate_phase(mode)
            if val_result:
                val_result['phase'] = 'validate'
                all_results.append(val_result)

    elapsed = time.time() - start_time

    # ── Save
    print(f'\n{"=" * 70}')
    print(f'  EXPERIMENT COMPLETE')
    print(f'  Total time: {elapsed / 60:.1f} minutes')
    print(f'  Successful runs: {len(all_results)} / {total_runs}')
    print(f'{"=" * 70}')

    csv_path, raw_path, summary_path = save_results(
        all_results, args.output_dir)

    # Print summary to console
    print(f'\n{summary_path.read_text()}')


if __name__ == '__main__':
    main()