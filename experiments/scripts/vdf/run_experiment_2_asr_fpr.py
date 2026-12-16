#!/usr/bin/env python3
"""
Experiment 2 — ASR+FPR: Growth-Model Selection & Stateful≡Stateless

Measures Attack Success Rate (ASR) and False Positive Rate (FPR) for
four growth models, in both stateful and stateless selector modes, to:
  (a) select the optimal growth model (lowest ASR with FPR=0),
  (b) show that ASR is equivalent across stateful and stateless modes.

Matrix:
    4 growth models × 2 selector modes × 5 repetitions = 40 runs.

Each run:
  - Attacker sends 100 requests as fast as possible.
  - Legit client sends requests every 10s in parallel (background).
  - Expiry window: 15s in both modes (epoch=5s×3, pending_ttl=15s).
  - ASR  = attacker requests redeemed / total attacker requests.
  - FPR  = legit requests blocked / total legit requests.
  - Server CSV provides rejection breakdown (stale_token, expired, etc.).

Usage:
    python3 run_experiment_2_asr_fpr.py                    # full run
    python3 run_experiment_2_asr_fpr.py --dry-run           # show plan
    python3 run_experiment_2_asr_fpr.py --models logistic --modes stateless --reps 1
"""

import argparse
import csv
import json
import re
import shutil
import statistics
import shlex
import subprocess
import sys
import time
from datetime import datetime
import os
from pathlib import Path
from client_records import issued_difficulty  # noqa: E402  (sibling module)


class TeeWriter:
    """Write to both the original stream and a log file."""

    def __init__(self, original, log_file):
        self._original = original
        self._log_file = log_file

    def write(self, data):
        self._original.write(data)
        self._log_file.write(data)

    def flush(self):
        self._original.flush()
        self._log_file.flush()

    def fileno(self):
        return self._original.fileno()

    def isatty(self):
        return self._original.isatty()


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
BASE_T = 5_000
ATTACKER_REQUESTS = 30
LEGIT_INTERVAL = 10             # seconds between legit requests
LEGIT_BACKGROUND_COUNT = 20     # legit requests per run
REPETITIONS = 5

# ── Expiry windows (synchronized: both modes = 15s)
EPOCH_DURATION = 5              # stateless: 5s × 3 epochs = 15s
PENDING_TTL = 15                # stateful: 15s TTL

# ── Growth models
GROWTH_MODELS = ['linear', 'logistic', 'exponential', 'logarithmic']
SELECTOR_MODES = ['stateful', 'stateless']

# ── Timing
CONTAINER_STARTUP_WAIT = 15
POLL_INTERVAL = 5
MAX_WAIT = 1800                 # 30 min

EXPERIMENT_NAME = 'exp2-asr-fpr'


# ═══════════════════════════════════════════════════════ shell helpers ═══

def run(cmd, cwd=None, check=True, capture=False):
    print(f'  $ {cmd}')
    return subprocess.run(
        cmd, shell=True, cwd=cwd, check=check,
        capture_output=capture, text=True,
    )


def find_container(match_substring):
    result = run('docker ps --format "{{.Names}}"', capture=True, check=True)
    for name in result.stdout.strip().split('\n'):
        if match_substring in name:
            return name.strip()
    return None


def docker_exec(container, cmd, capture=True):
    return run(f'docker exec {container} {cmd}', capture=capture, check=False)


def teardown():
    print('\n[teardown] Stopping containers...')
    run(f'docker compose -f {COMPOSE_FILE} stop -t 30', check=False)
    run(f'docker compose -f {COMPOSE_FILE} down --remove-orphans', check=False)
    time.sleep(3)


# ═══════════════════════════════════════════════ topology & lifecycle ═══

def render_topology(selector_mode, growth_model, run_idx):
    shutdown_after = max(ATTACKER_REQUESTS * 4, LEGIT_BACKGROUND_COUNT * LEGIT_INTERVAL) + 300

    env_vars = (
        f'GROWTH_MODEL={growth_model} '
        f'BASE_T={BASE_T} '
        f'LEGIT_COUNT={LEGIT_BACKGROUND_COUNT} '
        f'LEGIT_INTERVAL={LEGIT_INTERVAL} '
        f'ATTACKER_COUNT={ATTACKER_REQUESTS} '
        f'SELECTOR_MODE={selector_mode} '
        f'ATTACKER_ABANDON=false '
        f'EPOCH_DURATION={EPOCH_DURATION} '
        f'PENDING_TTL={PENDING_TTL} '
        f'RUN_IDX={run_idx} '
        f'EXPERIMENT={EXPERIMENT_NAME} '
        f'SHUTDOWN_AFTER={shutdown_after} '
    )
    # the topology records this invocation's class unchanged (results_layout.env_items)
    env_vars += ''.join(f'{key}={shlex.quote(value)} ' for key, value in
                        results_layout.env_items(results_resolution()).items())
    result = run(f'{env_vars} {shlex.quote(SEED_VENV_PYTHON)} {TOPOLOGY_SCRIPT}',
                 cwd=str(PROJECT_DIR), capture=True)
    if result.stdout:
        print(result.stdout, end='')
    if result.stderr:
        print(result.stderr, end='', file=sys.stderr)

    run_dir = None
    for line in (result.stdout or '').splitlines():
        m = re.search(r'\[\*\]\s*Run directory:\s*(.+)', line)
        if m:
            run_dir = m.group(1).strip()
            break
    return run_dir


def regenerate_cpuset_override():
    run(f'{shlex.quote(SEED_VENV_PYTHON)} {OVERRIDE_SCRIPT}', cwd=str(PROJECT_DIR))


def build_and_start():
    run('docker compose build', cwd=str(OUTPUT_DIR))
    run('sudo iptables -P FORWARD ACCEPT', check=False)
    run('docker compose up -d', cwd=str(OUTPUT_DIR))
    print(f'  Waiting {CONTAINER_STARTUP_WAIT}s for containers to start...')
    time.sleep(CONTAINER_STARTUP_WAIT)


def wait_for_attacker_completion(container, glob_pattern, expected_count):
    print(f'  Waiting for attacker to finish (expecting {expected_count} records)...')
    waited = 0
    last_count = 0
    stable_checks = 0

    while waited < MAX_WAIT:
        result = docker_exec(
            container,
            f'bash -c "cat {glob_pattern} 2>/dev/null | wc -l"',
        )
        try:
            count = int(result.stdout.strip())
        except (ValueError, AttributeError):
            count = 0

        if count >= expected_count:
            print(f'  Attacker finished: {count} records (reached expected {expected_count}).')
            return count

        if count > 0 and count == last_count:
            stable_checks += 1
            if stable_checks >= 24:  # stable for 120s (24 × 5s)
                print(f'  Attacker finished: {count} records (stable for 120s).')
                return count
        else:
            stable_checks = 0

        last_count = count
        time.sleep(POLL_INTERVAL)
        waited += POLL_INTERVAL

    print(f'  WARNING: Timeout after {MAX_WAIT}s. Got {last_count} records.')
    return last_count


# ═══════════════════════════════════════════════════ data collection ═══

def collect_jsonl(container, glob_pattern):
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


def collect_server_csv(container, glob_pattern):
    """Collect server CSV summary (contains rejection counters)."""
    result = docker_exec(
        container,
        f'bash -c "cat {glob_pattern} 2>/dev/null"',
    )
    if result.returncode != 0 or not result.stdout.strip():
        return {}

    # Parse the CSV — look for counter fields
    lines = result.stdout.strip().split('\n')
    if len(lines) < 2:
        return {'raw': result.stdout.strip()}

    # Try to parse as CSV with headers
    try:
        reader = csv.DictReader(lines)
        rows = list(reader)
        if rows:
            return rows[-1]  # last row = final state
    except Exception:
        pass

    return {'raw': result.stdout.strip()}


def collect_server_verdicts(container, glob_pattern):
    """Collect server Phase B verdict JSONL records."""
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


# ═══════════════════════════════════════════════ ASR / FPR compute ═══

def compute_asr(attacker_records):
    """
    ASR = requests that passed / total requests.
    'completed_redeemed' and 'completed_granted' count as passed.
    """
    if not attacker_records:
        return None

    total = len(attacker_records)
    passed = sum(
        1 for r in attacker_records
        if r.get('outcome', '') in ('completed_redeemed', 'completed_granted')
    )
    denied = total - passed

    # Breakdown by outcome
    outcomes = {}
    for r in attacker_records:
        o = r.get('outcome', 'unknown')
        outcomes[o] = outcomes.get(o, 0) + 1

    return {
        'asr': passed / total if total > 0 else 0,
        'total': total,
        'passed': passed,
        'denied': denied,
        'outcome_breakdown': outcomes,
    }


def compute_fpr(legit_records):
    """
    FPR = blocked legit requests / total legit requests.
    'completed_granted' and 'completed_redeemed' are successes.
    """
    if not legit_records:
        return None

    total = len(legit_records)
    blocked = sum(
        1 for r in legit_records
        if r.get('outcome', '') not in ('completed_granted', 'completed_redeemed')
    )

    return {
        'fpr': blocked / total if total > 0 else 0,
        'total': total,
        'blocked': blocked,
        'passed': total - blocked,
    }


def compute_throughput(attacker_records):
    """
    Throughput = passed requests / elapsed time across all attacker records.
    """
    if not attacker_records:
        return None

    timestamps = [r.get('start_unix_s') or r.get('issue_ts_wall') for r in attacker_records]
    timestamps = [t for t in timestamps if t is not None]
    if not timestamps:
        return None

    elapsed_s = max(timestamps) - min(timestamps)
    if elapsed_s == 0:
        elapsed_s = 1

    total = len(attacker_records)
    passed = sum(
        1 for r in attacker_records
        if r.get('outcome', '') in ('completed_redeemed', 'completed_granted')
    )

    return {
        'throughput_rps': passed / elapsed_s,
        'passed': passed,
        'total': total,
        'elapsed_s': elapsed_s,
    }


# ═══════════════════════════════════════════════════════ single run ═══

def run_single(selector_mode, growth_model, run_idx,
               output_dir=None):
    print(f'\n{"=" * 70}')
    print(f'  model={growth_model}  |  mode={selector_mode}  |  rep={run_idx}')
    print(f'{"=" * 70}')

    # 1. Teardown previous
    if COMPOSE_FILE.exists():
        teardown()

    # 2. Render topology
    print('\n[1/7] Rendering topology...')
    run_dir = render_topology(selector_mode, growth_model, run_idx)

    if run_dir:
        container_run_dir = f'/vdf/{run_dir}'
        attacker_glob = f'{container_run_dir}/clients/attacker-1-w*.jsonl'
        legit_glob = f'{container_run_dir}/clients/legit-1.jsonl'
        server_csv_glob = f'{container_run_dir}/metrics.csv'
        server_verdicts_glob = f'{container_run_dir}/phase_b_verdicts.jsonl'
        print(f'  Run directory: {run_dir}')
    else:
        print('  WARNING: Could not parse run directory; using broad globs')
        experiment_dir = results_layout.experiment_dir(results_resolution().results_class,
                                                       EXPERIMENT_NAME)
        attacker_glob = f'/vdf/{experiment_dir}/*/*/clients/attacker-1-w*.jsonl'
        legit_glob = f'/vdf/{experiment_dir}/*/*/clients/legit-1.jsonl'
        server_csv_glob = f'/vdf/{experiment_dir}/*/*/metrics.csv'
        server_verdicts_glob = f'/vdf/{experiment_dir}/*/*/phase_b_verdicts.jsonl'

    # 3. Cpuset override
    print('\n[2/7] Regenerating cpuset override...')
    regenerate_cpuset_override()

    # 4. Build and start
    print('\n[3/7] Building and starting containers...')
    build_and_start()

    # 5. Find containers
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
    if legit_ctr:
        print(f'  Legit:    {legit_ctr}')


    # 6. Wait for attacker completion
    print('\n[4/7] Waiting for attacker to complete...')
    wait_for_attacker_completion(attacker_ctr, attacker_glob, expected_count=ATTACKER_REQUESTS * 2)

    # 7. Collect data
    print('\n[5/7] Collecting data...')
    attacker_records = collect_jsonl(attacker_ctr, attacker_glob)
    print(f'  Attacker records: {len(attacker_records)}')

    legit_records = []
    if legit_ctr:
        legit_records = collect_jsonl(legit_ctr, legit_glob)
        print(f'  Legit records: {len(legit_records)}')

    server_csv = collect_server_csv(server_ctr, server_csv_glob)
    server_verdicts = collect_server_verdicts(server_ctr, server_verdicts_glob)
    print(f'  Server verdicts: {len(server_verdicts)}')

    # 7b. Archive raw results
    if run_dir:
        raw_dst = Path(output_dir or (PROJECT_DIR / 'docs' / 'asr-fpr')) / 'raw' / f'{growth_model}_{selector_mode}_r{run_idx}'
        try:
            shutil.copytree(PROJECT_DIR / run_dir, raw_dst, dirs_exist_ok=True)
            print(f'  Archived raw results → {raw_dst}')
        except Exception as e:
            print(f'  WARNING: Could not archive raw results: {e}')

    # 8. Compute metrics
    print('\n[6/7] Computing ASR + FPR...')
    asr_result = compute_asr(attacker_records)
    fpr_result = compute_fpr(legit_records)

    if asr_result:
        print(f'  ASR = {asr_result["asr"]:.2%}  '
              f'({asr_result["passed"]}/{asr_result["total"]} passed)')
        print(f'  Outcomes: {asr_result["outcome_breakdown"]}')

    if fpr_result:
        print(f'  FPR = {fpr_result["fpr"]:.2%}  '
              f'({fpr_result["blocked"]}/{fpr_result["total"]} blocked)')

    throughput_result = compute_throughput(attacker_records)
    if throughput_result:
        print(f'  Throughput = {throughput_result["throughput_rps"]:.2f} req/s  '
              f'({throughput_result["passed"]} passed in '
              f'{throughput_result["elapsed_s"]:.1f}s)')

    # 9. Teardown
    print('\n[7/7] Tearing down...')
    teardown()

    return {
        'growth_model': growth_model,
        'selector_mode': selector_mode,
        'run_idx': run_idx,
        'run_dir': run_dir,
        'asr_result': asr_result,
        'fpr_result': fpr_result,
        'server_csv': server_csv,
        'server_verdicts': server_verdicts,
        'throughput_result': throughput_result,
        'attacker_records': attacker_records,
        'legit_records': legit_records,
    }


# ═══════════════════════════════════════════════════════════ output ═══

def save_results(all_results, output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime('%Y-%m-%d_%H%M%S')

    # ── 1. Summary CSV: one row per run
    summary_csv = output_dir / f'exp2_asr_fpr_{timestamp}.csv'
    with open(summary_csv, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow([
            'growth_model', 'selector_mode', 'rep',
            'asr', 'attacker_passed', 'attacker_total',
            'fpr', 'legit_blocked', 'legit_total',
            'throughput_rps', 'throughput_elapsed_s',
            'server_stale_token', 'server_expired',
            'run_dir',
        ])
        for r in all_results:
            asr = r.get('asr_result') or {}
            fpr = r.get('fpr_result') or {}
            tp = r.get('throughput_result') or {}
            srv = r.get('server_csv') or {}
            w.writerow([
                r['growth_model'],
                r['selector_mode'],
                r['run_idx'],
                f'{asr.get("asr", ""):.4f}' if asr.get('asr') is not None else '',
                asr.get('passed', ''),
                asr.get('total', ''),
                f'{fpr.get("fpr", ""):.4f}' if fpr.get('fpr') is not None else '',
                fpr.get('blocked', ''),
                fpr.get('total', ''),
                f'{tp["throughput_rps"]:.4f}' if tp.get('throughput_rps') is not None else '',
                f'{tp["elapsed_s"]:.2f}' if tp.get('elapsed_s') is not None else '',
                srv.get('stale_token', srv.get('reject_stale_epoch_total', '')),
                srv.get('pending_expired', srv.get('reject_expired_total', '')),
                r.get('run_dir', ''),
            ])
    print(f'\n  Summary CSV: {summary_csv}')

    # ── 2. Per-request detail CSV
    detail_csv = output_dir / f'exp2_asr_fpr_{timestamp}_detail.csv'
    with open(detail_csv, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow([
            'growth_model', 'selector_mode', 'rep',
            'client_type', 'request_idx',
            'outcome', 'T', 'eval_duration_s', 'total_duration_s',
            'proof_duration_s', 'handle_digest', 'tag',
        ])
        for r in all_results:
            for i, rec in enumerate(r.get('attacker_records', []), 1):
                w.writerow([
                    r['growth_model'], r['selector_mode'], r['run_idx'],
                    'attacker', i,
                    rec.get('outcome', ''),
                    issued_difficulty(rec),
                    f'{(rec.get("eval_duration_s") or 0):.6f}',
                    f'{(rec.get("total_duration_s") or 0):.6f}',
                    f'{(rec.get("proof_duration_s") or 0):.6f}',
                    rec.get('handle_digest', ''),
                    rec.get('tag', ''),
                ])
            for i, rec in enumerate(r.get('legit_records', []), 1):
                w.writerow([
                    r['growth_model'], r['selector_mode'], r['run_idx'],
                    'legit', i,
                    rec.get('outcome', ''),
                    issued_difficulty(rec),
                    f'{(rec.get("eval_duration_s") or 0):.6f}',
                    f'{(rec.get("total_duration_s") or 0):.6f}',
                    f'{(rec.get("proof_duration_s") or 0):.6f}',
                    rec.get('handle_digest', ''),
                    rec.get('tag', ''),
                ])
    print(f'  Detail CSV: {detail_csv}')

    # ── 2b. Server verdicts JSONL: all runs, tagged
    verdicts_jsonl = output_dir / f'exp2_asr_fpr_{timestamp}_verdicts.jsonl'
    with open(verdicts_jsonl, 'w') as f:
        for r in all_results:
            for rec in r.get('server_verdicts', []):
                rec['_growth_model'] = r['growth_model']
                rec['_selector_mode'] = r['selector_mode']
                rec['_rep'] = r['run_idx']
                f.write(json.dumps(rec, separators=(',', ':')) + '\n')
    print(f'  Verdicts JSONL: {verdicts_jsonl}')

    # ── 2c. Raw JSONL archive: all client records, tagged
    raw_jsonl = output_dir / f'exp2_asr_fpr_{timestamp}_raw.jsonl'
    with open(raw_jsonl, 'w') as f:
        for r in all_results:
            for rec in r.get('attacker_records', []):
                row = dict(rec)
                row['_growth_model'] = r['growth_model']
                row['_selector_mode'] = r['selector_mode']
                row['_rep'] = r['run_idx']
                row['_client_type'] = 'attacker'
                f.write(json.dumps(row, separators=(',', ':')) + '\n')
            for rec in r.get('legit_records', []):
                row = dict(rec)
                row['_growth_model'] = r['growth_model']
                row['_selector_mode'] = r['selector_mode']
                row['_rep'] = r['run_idx']
                row['_client_type'] = 'legit'
                f.write(json.dumps(row, separators=(',', ':')) + '\n')
    print(f'  Raw JSONL: {raw_jsonl}')

    # ── 3. Human-readable summary
    summary_txt = output_dir / f'exp2_asr_fpr_{timestamp}_summary.txt'
    with open(summary_txt, 'w') as f:
        f.write('Experiment 2 — ASR+FPR: Growth-Model Comparison\n')
        f.write(f'Date: {timestamp}\n')
        f.write(f'Base T: {BASE_T:,}  |  Epoch: {EPOCH_DURATION}s  |  '
                f'Pending TTL: {PENDING_TTL}s  |  '
                f'Attacker: {ATTACKER_REQUESTS} reqs\n')
        f.write(f'Expiry window: 15s (both modes)\n')
        f.write('=' * 80 + '\n\n')

        # ── Group by (model, mode)
        from collections import defaultdict
        groups = defaultdict(list)
        for r in all_results:
            if r.get('asr_result'):
                groups[(r['growth_model'], r['selector_mode'])].append(r)

        # ── ASR table
        f.write('ASR (lower = better defense):\n')
        f.write('-' * 75 + '\n')
        f.write(f'{"Model":<14s} {"Mode":<10s} '
                f'{"Reps":>4s}  {"ASR mean":>10s}  '
                f'{"±σ":>8s}  {"Passed/Total":>14s}\n')
        f.write('-' * 75 + '\n')

        for (model, mode), runs in sorted(groups.items()):
            asr_vals = [r['asr_result']['asr'] for r in runs]
            passed_sum = sum(r['asr_result']['passed'] for r in runs)
            total_sum = sum(r['asr_result']['total'] for r in runs)
            n = len(asr_vals)
            mean_asr = statistics.mean(asr_vals)
            std_asr = statistics.stdev(asr_vals) if n > 1 else 0

            f.write(
                f'{model:<14s} {mode:<10s} '
                f'{n:>4d}  {mean_asr:>10.2%}  '
                f'{std_asr:>8.2%}  {passed_sum:>6d}/{total_sum:<6d}\n'
            )

        # ── FPR table
        f.write('\nFPR (should be 0.00%):\n')
        f.write('-' * 75 + '\n')
        f.write(f'{"Model":<14s} {"Mode":<10s} '
                f'{"FPR mean":>10s}  {"Blocked/Total":>14s}\n')
        f.write('-' * 75 + '\n')

        for (model, mode), runs in sorted(groups.items()):
            fpr_runs = [r for r in runs if r.get('fpr_result')]
            if not fpr_runs:
                continue
            fpr_vals = [r['fpr_result']['fpr'] for r in fpr_runs]
            blocked_sum = sum(r['fpr_result']['blocked'] for r in fpr_runs)
            total_sum = sum(r['fpr_result']['total'] for r in fpr_runs)
            mean_fpr = statistics.mean(fpr_vals)

            f.write(
                f'{model:<14s} {mode:<10s} '
                f'{mean_fpr:>10.2%}  {blocked_sum:>6d}/{total_sum:<6d}\n'
            )

        # ── Throughput table
        f.write('\nThroughput (attacker passed requests per second):\n')
        f.write('-' * 75 + '\n')
        f.write(f'{"Model":<14s} {"Mode":<10s} '
                f'{"Reps":>4s}  {"mean req/s":>10s}  '
                f'{"±σ":>8s}  {"Reduction":>10s}\n')
        f.write('-' * 75 + '\n')

        for (model, mode), runs in sorted(groups.items()):
            tp_vals = [
                r['throughput_result']['throughput_rps']
                for r in runs if r.get('throughput_result')
            ]
            if not tp_vals:
                continue
            n = len(tp_vals)
            mean_tp = statistics.mean(tp_vals)
            std_tp = statistics.stdev(tp_vals) if n > 1 else 0
            reduction = (ATTACKER_REQUESTS * 2) / mean_tp if mean_tp > 0 else float('inf')

            f.write(
                f'{model:<14s} {mode:<10s} '
                f'{n:>4d}  {mean_tp:>10.2f}  '
                f'{std_tp:>8.2f}  {reduction:>10.0f}x\n'
            )

        # ── Stateful vs Stateless comparison
        f.write('\nStateful ≡ Stateless comparison (ASR):\n')
        f.write('-' * 75 + '\n')
        f.write(f'{"Model":<14s} '
                f'{"ASR SF":>10s}  {"ASR SL":>10s}  '
                f'{"Δ":>8s}  {"Verdict"}\n')
        f.write('-' * 75 + '\n')

        seen = set()
        for (model, mode) in sorted(groups.keys()):
            if model in seen:
                continue
            seen.add(model)

            sf = groups.get((model, 'stateful'), [])
            sl = groups.get((model, 'stateless'), [])
            if not sf or not sl:
                continue

            mean_sf = statistics.mean([r['asr_result']['asr'] for r in sf])
            mean_sl = statistics.mean([r['asr_result']['asr'] for r in sl])
            delta = abs(mean_sf - mean_sl)
            verdict = '≈ equivalent' if delta < 0.05 else 'DIFFERS'

            f.write(
                f'{model:<14s} '
                f'{mean_sf:>10.2%}  {mean_sl:>10.2%}  '
                f'{delta:>8.2%}  {verdict}\n'
            )

        # ── Model ranking
        f.write('\nModel ranking (by mean ASR across both modes, lower = better):\n')
        f.write('-' * 75 + '\n')

        model_means = {}
        model_tp_means = {}
        for model in GROWTH_MODELS:
            all_asr = []
            all_tp = []
            for mode in SELECTOR_MODES:
                for r in groups.get((model, mode), []):
                    all_asr.append(r['asr_result']['asr'])
                    if r.get('throughput_result'):
                        all_tp.append(r['throughput_result']['throughput_rps'])
            if all_asr:
                model_means[model] = statistics.mean(all_asr)
            if all_tp:
                model_tp_means[model] = statistics.mean(all_tp)

        for rank, (model, mean_asr) in enumerate(
                sorted(model_means.items(), key=lambda x: x[1]), 1):
            marker = '  ← WINNER' if rank == 1 else ''
            tp_str = ''
            if model in model_tp_means:
                tp_str = f'  throughput = {model_tp_means[model]:.2f} req/s'
            f.write(f'  {rank}. {model:<14s}  ASR = {mean_asr:.2%}{tp_str}{marker}\n')

        f.write('\n')

    print(f'  Summary: {summary_txt}')
    return summary_csv, detail_csv, summary_txt


# ═══════════════════════════════════════════════════════ preflight ═══

def preflight_checks():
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

    if errors:
        print('\nPREFLIGHT FAILED:')
        for e in errors:
            print(f'  ✗ {e}')
        sys.exit(1)

    print('\nPreflight checks passed.')


# ═══════════════════════════════════════════════════════════ main ═══

def show_plan(models, modes, reps, total_runs, plan):
    print(f'\nExperiment 2 — ASR+FPR: Growth-Model Comparison')
    print(f'  Models:       {models}')
    print(f'  Modes:        {modes}')
    print(f'  Repetitions:  {reps}')
    print(f'  Base T:       {BASE_T:,}')
    print(f'  Epoch:        {EPOCH_DURATION}s (stateless window: {EPOCH_DURATION * 3}s)')
    print(f'  Pending TTL:  {PENDING_TTL}s (stateful window)')
    print(f'  Attacker:     {ATTACKER_REQUESTS} reqs')
    print(f'  Legit:        {LEGIT_BACKGROUND_COUNT} reqs @ {LEGIT_INTERVAL}s')
    print(f'  Total runs:   {total_runs}')
    res = results_resolution()
    print(f'  Raw runs:     {results_layout.experiment_dir(res.results_class, EXPERIMENT_NAME)}'
          f'/<mode>/<stamp>_r<idx> (class {res.results_class}: {res.source}'
          f'{"; " + res.evidence if res.evidence else ""})')
    print()
    for p in plan:
        print(f'  {p["num"]:>3d}. {p["model"]:<13s} {p["mode"]:<10s} rep={p["rep"]}')


def main():
    parser = argparse.ArgumentParser(
        description='Experiment 2 — ASR+FPR: Growth-Model Comparison')
    parser.add_argument(
        '--dry-run', action='store_true',
        help='Show the experiment plan without executing.')
    parser.add_argument(
        '--modes', nargs='+', choices=['stateful', 'stateless'],
        default=SELECTOR_MODES,
        help='Selector modes to test (default: both).')
    parser.add_argument(
        '--models', nargs='+',
        choices=['linear', 'logistic', 'exponential', 'logarithmic'],
        default=GROWTH_MODELS,
        help='Growth models to test (default: all four).')
    parser.add_argument(
        '--reps', type=int, default=REPETITIONS,
        help=f'Repetitions per variant (default: {REPETITIONS}).')
    parser.add_argument(
        '--output-dir',
        default=str(PROJECT_DIR / 'docs' / 'asr-fpr'),
        help='Directory for output files.')
    args = parser.parse_args()

    models = args.models
    modes = args.modes
    reps = args.reps
    total_runs = len(models) * len(modes) * reps

    plan = []
    run_num = 0
    for model in models:
        for mode in modes:
            for rep in range(1, reps + 1):
                run_num += 1
                plan.append({
                    'num': run_num, 'model': model,
                    'mode': mode, 'rep': rep,
                })

    show_plan(models, modes, reps, total_runs, plan)

    if args.dry_run:
        print(f'\n  --dry-run: exiting without running.')
        return

    require_seed_venv_python()

    # ── Set up automatic log file saving (tee stdout+stderr to file). OB-5: only after
    # the dry-run exit and the interpreter check, so neither writes anything; the plan is
    # shown again so that the log carries it.
    output_path = Path(args.output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    log_ts = datetime.now().strftime('%Y-%m-%d_%H%M%S')
    log_path = output_path / f'exp2_run_log_{log_ts}.txt'
    _log_fh = open(log_path, 'w')
    sys.stdout = TeeWriter(sys.__stdout__, _log_fh)
    sys.stderr = TeeWriter(sys.__stderr__, _log_fh)
    print(f'Log file: {log_path}')
    show_plan(models, modes, reps, total_runs, plan)

    # ── Preflight
    preflight_checks()

    # ── Execute
    all_results = []
    start_time = time.time()

    for model in models:
        for mode in modes:
            for rep in range(1, reps + 1):
                result = run_single(
                    selector_mode=mode,
                    growth_model=model,
                    run_idx=rep,
                    output_dir=args.output_dir,
                )
                if result:
                    all_results.append(result)

    elapsed = time.time() - start_time

    # ── Save
    print(f'\n{"=" * 70}')
    print(f'  EXPERIMENT 2 COMPLETE')
    print(f'  Total time: {elapsed / 60:.1f} minutes ({elapsed / 3600:.1f} hours)')
    print(f'  Successful runs: {len(all_results)} / {total_runs}')
    print(f'{"=" * 70}')

    summary_csv, detail_csv, summary_txt = save_results(
        all_results, args.output_dir)

    print(f'\n{summary_txt.read_text()}')


if __name__ == '__main__':
    main()