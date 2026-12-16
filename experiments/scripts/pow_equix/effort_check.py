#!/usr/bin/env python3
"""Equi-X effort-check test, run on its own (plan 23.2; owner decision on 31.35, E8 follow-up).

Runs only the probe's ``measure_effort_check`` against the loaded ``libequix.so``.
- Each trial is the first solution, in u16le-x8 order, of one native solve of a fresh random
  challenge id.
- Each grid value gets plan 23.2's budget, ``ceil(400 / p_E)`` trials.
- A grid value passes when the exact ``p_E`` lies inside the Wilson 95 % interval and its
  half-width is at most ``0.15 · p_E``.

The grid is ``--effort-grid`` plus ``--base-effort`` (E at the base W). ``--plateau-effort``
records E(W_plateau) with its budget; that value is measured only with ``--measure-plateau``,
because its budget runs to millions of trials.

Outputs go into a new ``--out-dir``, which must not exist. ``<run-id>_effort_check.csv`` holds
one row per trial; ``<run-id>_effort_check.json`` holds the results with the CSV's sha256,
git provenance and the library identity. Both are created exclusively. The exit status is 0
when every measured grid value passes, 1 otherwise, and 2 when the run is refused before
measuring. Pin the process (``taskset``) as for the other E8 measurements.
"""

import argparse
import csv
import json
import os
import pathlib
import platform
import re
import sys
import time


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

from experiments.scripts.pow_equix import pow_equix_probe as probe  # noqa: E402
from src.pow.backends import ArchiveWriteRefused, refuse_archive_write  # noqa: E402
from src.pow.backends.equix import backend as equix_backend, mapping, native  # noqa: E402

TOOL_VERSION = "pow-equix-effort-check/1"
SCHEMA = "pow-equix-effort-check/1"
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--library", default=None, help="libequix.so (default: the src.pow policy)")
    ap.add_argument("--mode", choices=mapping.HASHX_MODES, required=True)
    ap.add_argument("--out-dir", required=True, help="a new directory (never reused)")
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--effort-grid", default="4,16,64,256")
    ap.add_argument("--base-effort", type=int, default=None, help="E(base W), tested as Ebase")
    ap.add_argument("--plateau-effort", type=int, default=None,
                    help="E(W_plateau): recorded with its budget; measured only with "
                         "--measure-plateau")
    ap.add_argument("--measure-plateau", action="store_true")
    ap.add_argument("--max-trials", type=int, default=None,
                    help="cap per grid value (tests only; a capped value is never budget_full)")
    args = ap.parse_args(argv)
    if not _RUN_ID_RE.match(args.run_id):
        ap.error("--run-id must match [A-Za-z0-9._-]{1,64}")
    try:
        refuse_archive_write(args.out_dir)
    except ArchiveWriteRefused as exc:
        ap.error(str(exc))
    out = pathlib.Path(args.out_dir)
    if os.path.lexists(out):
        ap.error(f"{out} exists; outputs are never overwritten")
    grid = [(f"E{e}", int(e)) for e in args.effort_grid.split(",") if e]
    if args.base_effort is not None:
        grid.append(("Ebase", args.base_effort))
    if args.plateau_effort is not None and args.measure_plateau:
        grid.append(("Eplateau", args.plateau_effort))
    for _, effort in grid:
        mapping.p_effort(effort)  # ValueError outside [1, 2^32 - 1]

    library, library_source, _tried = equix_backend.resolve_library_path(args.library)
    adapter = native.NativeAdapter()
    adapter.load(library)
    ident = adapter.identity()
    try:
        git_commit, dirty_tree = probe.git_provenance()
    except probe.ProvenanceRefused as exc:
        ap.error(str(exc))

    out.mkdir(parents=True)
    csv_path = out / f"{args.run_id}_effort_check.csv"
    json_path = out / f"{args.run_id}_effort_check.json"
    started, t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.monotonic()
    affinity_before = sorted(os.sched_getaffinity(0))
    handle = probe.alloc(adapter, native.EQUIX_CTX_SOLVE | native.mode_flags(args.mode))
    try:
        with open(csv_path, "x", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(probe.EFFORT_CHECK_FIELDS)
            results = probe.measure_effort_check(adapter, handle, grid, writer,
                                                 args.max_trials or 10 ** 12)
    finally:
        adapter.free(handle)
    if args.plateau_effort is not None and not args.measure_plateau:
        results["Eplateau"] = {
            "effort": args.plateau_effort, "measured": False,
            "budget": probe.effort_budget(args.plateau_effort),
            "reason": (f"not measured: the budget ceil(400 / p_E) = "
                       f"{probe.effort_budget(args.plateau_effort)} trials (one native solve "
                       "each) needs --measure-plateau")}
    measured = {k: v for k, v in results.items() if v.get("measured", True)}
    doc = {
        "schema": SCHEMA, "tool": TOOL_VERSION, "run_id": args.run_id,
        "started_utc": started, "wall_s": time.monotonic() - t0,
        # owner decision D: this run's in-node record (an untimed one; None outside in_node)
        "in_node_record": probe.in_node_env.recorded(),
        "git_commit": git_commit, "dirty_tree": dirty_tree,
        "rule": ("Tor hspow v1 (owner decision D2): R = ntohl(blake2b_32(C_native || S)), "
                 "pass iff R * E <= 2^32 - 1"),
        "budget_rule": "trials = ceil(400 / p_E) per grid value (plan 23.2)",
        "acceptance": ("exact p_E inside the Wilson 95 % interval and half-width <= 0.15 p_E "
                       "(plan 23.2)"),
        "stream": probe.EFFORT_CHECK_STREAM, "hashx_mode": args.mode,
        "library": {"so_sha256": ident["so_sha256"], "abi_revision": ident["abi_revision"],
                    "library_path": probe.recordable_path(ident["library_path"]),
                    "library_path_source": library_source},
        "affinity": {"before": affinity_before, "after": sorted(os.sched_getaffinity(0))},
        "host": probe.host_facts(), "python": platform.python_version(),
        "results": results,
        "all_pass": bool(measured) and all(r["pass"] and r["budget_full"]
                                           for r in measured.values()),
        "csv": {"path": probe.recordable_path(str(csv_path.resolve())),
                "sha256": probe.sha256_file(csv_path)},
    }
    with open(json_path, "x", encoding="utf-8") as fh:
        fh.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    for label, result in results.items():
        if result.get("measured", True):
            print(f"[effort_check] {label} E={result['effort']} trials={result['trials']} "
                  f"passes={result['passes']} p_hat={result['p_hat']:.6g} "
                  f"p={result['p_exact_float']:.6g} wilson95=[{result['wilson95'][0]:.6g}, "
                  f"{result['wilson95'][1]:.6g}] pass={result['pass']}")
        else:
            print(f"[effort_check] {label} E={result['effort']}: {result['reason']}")
    print(json.dumps({"result": str(json_path), "all_pass": doc["all_pass"]}))
    return 0 if doc["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
