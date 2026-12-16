#!/usr/bin/env python3
"""
Step 3 verification for the Experiment 3 sampling-window fix.

Reads ONLY the on-disk artifacts of a run and reports, per run:
  - absolute sampling window bounds
  - absolute flood bounds from the attacker JSONL
  - overlap / pre-flood baseline coverage
  - CPU_flood, CPU_run, peak sampled CPU and where it falls
  - memory baseline / peak / end with the peak's timestamp

Every number printed here is read from a file; nothing is recomputed from
the orchestrator's in-memory state.
"""
import csv, json, statistics, sys
from collections import defaultdict
from pathlib import Path

def _find_repo_root(start):
    """Walk up from ``start`` to the directory that holds both ``src/`` and ``.git``."""
    here = Path(start).resolve()
    for candidate in (here, *here.parents):
        if (candidate / "src").is_dir() and (candidate / ".git").exists():
            return candidate
    raise RuntimeError(f"repository root (src/ and .git) not found above {start}")


PROJECT = _find_repo_root(__file__)
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))
from scripts.lib import results_layout  # noqa: E402  (the results layout)

# exp3-mserver under every experiment class it has runs in (exp-pc, exp-h100)
RESULTS_DIRS = [Path(p) for p in results_layout.find_runs(
    PROJECT, 'exp3-mserver', classes=results_layout.EXPERIMENT_CLASSES)]


def run_dirs(mode, rep):
    """The run directories of one mode and repetition, on every host, latest run last."""
    return sorted((d for base in RESULTS_DIRS for d in (base / mode).glob(f'*_r{rep}')
                   if d.is_dir()), key=lambda d: (d.name, str(d)))


def load_timeseries(path):
    runs = defaultdict(list)
    with open(path, newline='') as f:
        for row in csv.DictReader(f):
            runs[(row['selector_mode'], int(row['rep']))].append(row)
    return runs


def flood_bounds(mode, rep):
    """Min issue_ts_wall / max terminal_ts_wall across both attacker workers."""
    dirs = run_dirs(mode, rep)
    if not dirs:
        return None, None, 0, 'NOT FOUND'
    d = dirs[-1]
    starts, ends, n = [], [], 0
    files = sorted(d.glob('clients/attacker-1-w*.jsonl'))
    if not files:
        return None, None, 0, f'NOT FOUND ({d})'
    for fp in files:
        for line in fp.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            r = json.loads(line)
            n += 1
            if r.get('issue_ts_wall') is not None:
                starts.append(r['issue_ts_wall'])
            if r.get('terminal_ts_wall') is not None:
                ends.append(r['terminal_ts_wall'])
    if not starts or not ends:
        return None, None, n, str(d)
    return min(starts), max(ends), n, str(d)


def fnum(rows, key):
    return [float(r[key]) for r in rows if r.get(key) not in (None, '')]


def main(ts_csv):
    runs = load_timeseries(ts_csv)
    print(f'timeseries: {ts_csv}\n')
    for (mode, rep) in sorted(runs, key=lambda k: (k[0], k[1])):
        rows = runs[(mode, rep)]
        w_start = float(rows[0]['sampler_start_wall'])
        w_stop = float(rows[0]['sampler_stop_wall'])
        f_start, f_end, n_att, src = flood_bounds(mode, rep)

        print('=' * 78)
        print(f'{mode}  rep={rep}   ({len(rows)} samples)')
        print(f'  run dir                : {src}')
        print(f'  sampling window        : {w_start:.3f} -> {w_stop:.3f}  '
              f'({w_stop - w_start:.2f} s)')
        if f_start is None:
            print('  flood window           : NOT FOUND')
            continue
        print(f'  flood window           : {f_start:.3f} -> {f_end:.3f}  '
              f'({f_end - f_start:.2f} s, {n_att} attacker records)')
        pre = f_start - w_start
        post = w_stop - f_end
        inside = (w_start < f_start) and (w_stop > f_end)
        print(f'  pre-flood baseline     : {pre:+.2f} s '
              f'({sum(1 for r in rows if float(r["ts_wall"]) < f_start)} samples)')
        print(f'  post-flood tail        : {post:+.2f} s')
        print(f'  FLOOD INSIDE WINDOW    : {"YES" if inside else "NO"}')

        flood_rows = [r for r in rows
                      if f_start <= float(r['ts_wall']) <= f_end]
        base_rows = [r for r in rows if float(r['ts_wall']) < f_start]

        cpu_flood = fnum(flood_rows, 'cpu_pct')
        cpu_all = fnum(rows, 'cpu_pct')
        cpu_base = fnum(base_rows, 'cpu_pct')
        print(f'  CPU_flood (mean)       : '
              f'{statistics.mean(cpu_flood):.2f} %  over {len(cpu_flood)} samples'
              if cpu_flood else '  CPU_flood (mean)       : NOT FOUND')
        print(f'  CPU_baseline (pre)     : '
              f'{statistics.mean(cpu_base):.2f} %  over {len(cpu_base)} samples'
              if cpu_base else '  CPU_baseline (pre)     : NOT FOUND')
        print(f'  CPU_run (whole window) : '
              f'{statistics.mean(cpu_all):.2f} %  over {len(cpu_all)} samples'
              if cpu_all else '  CPU_run (whole window) : NOT FOUND')
        if cpu_all:
            pk = max((r for r in rows if r['cpu_pct'] not in (None, '')),
                     key=lambda r: float(r['cpu_pct']))
            pkt = float(pk['ts_wall'])
            where = ('IN flood' if f_start <= pkt <= f_end
                     else ('before flood' if pkt < f_start else 'after flood'))
            print(f'  CPU peak sample        : {float(pk["cpu_pct"]):.2f} % at '
                  f'{pkt:.3f} ({pkt - f_start:+.2f} s vs flood start, {where})')

        mem = [(float(r['ts_wall']), int(r['memory_bytes']))
               for r in rows if r['memory_bytes'] not in (None, '')]
        if mem:
            mpk = max(mem, key=lambda x: x[1])
            where = ('IN flood' if f_start <= mpk[0] <= f_end
                     else ('before flood' if mpk[0] < f_start else 'after flood'))
            print(f'  memory baseline        : {mem[0][1] / 1048576:.2f} MB '
                  f'at {mem[0][0]:.3f}')
            print(f'  memory peak            : {mpk[1] / 1048576:.2f} MB at '
                  f'{mpk[0]:.3f} ({mpk[0] - f_start:+.2f} s vs flood start, {where})')
            print(f'  memory end             : {mem[-1][1] / 1048576:.2f} MB '
                  f'at {mem[-1][0]:.3f}')
            print(f'  memory delta (end-base): '
                  f'{(mem[-1][1] - mem[0][1]) / 1024:+.1f} KB')
        else:
            print('  memory                 : NOT FOUND')
    print('=' * 78)


if __name__ == '__main__':
    main(sys.argv[1])
