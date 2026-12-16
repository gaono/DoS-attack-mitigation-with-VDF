#!/usr/bin/env python3
"""
Step 3 invariant check for Experiment 3, read from on-disk artifacts only.

Per run, from experiments/results/<class>/exp3-mserver/<mode>/<stamp>_r<rep>/metrics.csv
(every experiment class, scripts/lib/results_layout.py; the server's own counters, final row):
  physical_connections, phase_a_attempts, phase_a_challenge_issued, pending_peak
From clients/legit-1.jsonl: legit outcomes and whether T was null.
"""
import csv, json, sys
from pathlib import Path
from client_records import issued_difficulty  # noqa: E402  (sibling module)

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


COLS = ['physical_connections', 'phase_a_attempts', 'phase_a_challenge_required',
        'phase_a_challenge_issued', 'phase_a_unchallenged_grants',
        'pending_peak', 'pending_expired', 'phase_b_attempts']

hdr = (f'{"mode":<10s} {"rep":>3s} {"physconn":>9s} {"attempts":>9s} '
       f'{"chal_req":>9s} {"chal_iss":>9s} {"unchal":>7s} {"pend_peak":>10s} '
       f'{"pend_exp":>9s} {"legit":>12s} {"T_null":>7s}')
print(hdr)
print('-' * len(hdr))

for mode in ('stateful', 'stateless'):
    for rep in range(1, 6):
        dirs = run_dirs(mode, rep)
        if not dirs:
            print(f'{mode:<10s} {rep:>3d} NOT FOUND')
            continue
        d = dirs[-1]
        mpath = d / 'metrics.csv'
        if not mpath.exists():
            print(f'{mode:<10s} {rep:>3d} metrics.csv NOT FOUND')
            continue
        rows = list(csv.DictReader(mpath.read_text().splitlines()))
        last = rows[-1] if rows else {}
        vals = [last.get(c, 'NOT FOUND') for c in COLS]

        lp = d / 'clients' / 'legit-1.jsonl'
        if lp.exists():
            recs = [json.loads(l) for l in lp.read_text().splitlines() if l.strip()]
            passed = sum(1 for r in recs
                         if r.get('outcome') in ('completed_granted',
                                                 'completed_redeemed'))
            t_null = sum(1 for r in recs if issued_difficulty(r, None) is None)
            legit = f'{passed}/{len(recs)}'
            tn = f'{t_null}/{len(recs)}'
        else:
            legit, tn = 'NOT FOUND', 'NOT FOUND'

        print(f'{mode:<10s} {rep:>3d} {vals[0]:>9s} {vals[1]:>9s} {vals[2]:>9s} '
              f'{vals[3]:>9s} {vals[4]:>7s} {vals[5]:>10s} {vals[6]:>9s} '
              f'{legit:>12s} {tn:>7s}')
