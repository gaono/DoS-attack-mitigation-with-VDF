#!/usr/bin/env python3
"""The run index of a SEED comparison batch: experiments/results/<class>/<EXPERIMENT>/runs.json.

    python3 experiments/seed/tools/runs_index.py add --index <runs.json> --repo-root <dir> \\
        --experiment <EXPERIMENT> --arm {vdf,vdf-defense-off,hashcash,equix,
        hashcash-defense-off,equix-defense-off} --k <k> \\
        --run-idx <idx> \\
        --run-dir <repository-relative run directory> \\
        [--profile <campaign profile>] [--results-class <class>]

A PoW server writes only under its own results root (src/pow/server.py), so a PoW run
directory is experiments/results/pow-<arm>/seed-comparison/<EXPERIMENT>/<stamp>_r<idx>/
(the batch's folder there, OD-12), outside the batch directory, while a VDF run directory is
experiments/results/<class>/<EXPERIMENT>/stateless/<stamp>_r<idx>/ (owner decision S-2;
the class from scripts/lib/results_layout.py). The VDF arm's defense-off run
(DEFENSE=off, D-A3) is indexed as arm vdf-defense-off and lives in
experiments/results/<class>/<EXPERIMENT>/stateless-defense-off/<stamp>_r<idx>/; schema
seed-comparison-runs/2 added that label (a /1 index is refused). A PoW arm's defense-off
baseline (C2, D3 (a): a schema-7 campaign manifest) is indexed as <arm>-defense-off and lives
in experiments/results/pow-<arm>/seed-comparison/<EXPERIMENT>/defense-off/<stamp>_r<idx>/;
the labels are new, the schema is not (the readers of /2 take them).
run_comparison.sh adds every run directory its render created to the batch's index,
VALID or VOID, so an analysis finds every run of the batch here, by arm and k, in run
order. A run's verdict is its VALID or VOID marker; the index does not repeat it.

An entry may also record the run's campaign profile and results class (C7b,
docs/plan_multihost.md E12; optional fields, so older entries stay valid); a VDF run's class
is the one its directory lies under.

The index is rewritten atomically (a temporary file in the same directory, then rename),
under an exclusive lock on <runs.json>.lock (MH-18: two runs of one batch adding at once
never lose an update; the lock file stays). Exit status: 0 added; 2 refused (an index of
another experiment, a run directory listed twice, a run directory that does not exist or is
not repository-relative, a VDF run directory outside experiments/results/<class>/ or a PoW
one outside its PoW root, an unknown arm, a profile or class that is not a results name or
class, or that the run directory contradicts, a malformed index) or a usage error.
"""

import argparse
import contextlib
import datetime
import fcntl
import importlib.util
import json
import os
import re
import sys
import tempfile

SCHEMA = "seed-comparison-runs/2"            # 2: the vdf-defense-off arm label (D-A3)
ARMS = ("vdf", "vdf-defense-off", "hashcash", "equix", "hashcash-defense-off",
        "equix-defense-off")
POW_ARMS = ("hashcash", "equix")
DEFENSE_OFF_ARM, DEFENSE_OFF_DIR = "vdf-defense-off", "/stateless-defense-off/"
# C2 (D3 (a)): a PoW arm's defense-off baseline and the directory between its batch and its run
POW_DEFENSE_OFF_ARMS = {f"{arm}-defense-off": arm for arm in POW_ARMS}
POW_DEFENSE_OFF_DIR = "defense-off"
_PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_LAYOUT_REL = os.path.join("scripts", "lib", "results_layout.py")


class RunsIndexError(ValueError):
    pass


def load(path):
    """The index at ``path``, or None when there is none yet."""
    try:
        with open(path) as fh:
            index = json.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise RunsIndexError(f"cannot read {path}: {exc}") from exc
    if not isinstance(index, dict) or index.get("schema") != SCHEMA \
            or not isinstance(index.get("runs"), list):
        raise RunsIndexError(f"{path} is not a {SCHEMA} index")
    return index


def results_layout(repo_root):
    """scripts/lib/results_layout.py of ``repo_root``, else of this checkout (by file path:
    this script imports nothing from the repository)."""
    for root in (repo_root, os.path.dirname(os.path.dirname(os.path.dirname(HERE)))):
        path = os.path.join(root, RESULTS_LAYOUT_REL) if root else None
        if path and os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("results_layout", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise RunsIndexError(f"no {RESULTS_LAYOUT_REL} under {repo_root} or this checkout")


@contextlib.contextmanager
def locked(path):
    """MH-18: holds an exclusive lock on <path>.lock (created next to the index, kept)."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(os.path.abspath(path) + ".lock", "a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def add(path, *, repo_root, experiment, arm, k, run_idx, run_dir, profile=None,
        results_class=None, now=None):
    """Appends one run directory to the index at ``path`` and returns the index."""
    if arm not in ARMS:
        raise RunsIndexError(f"arm must be one of {ARMS}, got {arm!r}")
    parts = run_dir.split("/")
    if os.path.isabs(run_dir) or ".." in parts or "" in parts:
        raise RunsIndexError(f"the run directory must be repository-relative, got {run_dir!r}")
    if (arm == DEFENSE_OFF_ARM) != (DEFENSE_OFF_DIR in f"/{run_dir}/"):
        raise RunsIndexError(f"arm {arm!r} and the run directory {run_dir!r} disagree: a "
                             f"{DEFENSE_OFF_ARM} run, and only it, lives in a "
                             f"{DEFENSE_OFF_DIR.strip('/')} directory")
    # C2: a PoW run whose parent is a defense-off directory of its batch is a baseline
    pow_off_dir = len(parts) >= 3 and parts[-3] == experiment \
        and parts[-2] == POW_DEFENSE_OFF_DIR
    base = POW_DEFENSE_OFF_ARMS.get(arm, arm)
    if base in POW_ARMS and (arm in POW_DEFENSE_OFF_ARMS) != pow_off_dir:
        raise RunsIndexError(f"arm {arm!r} and the run directory {run_dir!r} disagree: a PoW "
                             f"defense-off baseline, and only it, lives in the "
                             f"{POW_DEFENSE_OFF_DIR} directory of its batch")
    if not os.path.isdir(os.path.join(repo_root, run_dir)):
        raise RunsIndexError(f"no run directory {run_dir} under {repo_root}")
    with locked(path):
        index = load(path)
        if index is None:
            index = {"schema": SCHEMA, "experiment": experiment, "runs": []}
        if index.get("experiment") != experiment:
            raise RunsIndexError(f"{path} indexes experiment {index.get('experiment')!r}, "
                                 f"not {experiment!r}")
        if any(entry.get("run_dir") == run_dir for entry in index["runs"]):
            raise RunsIndexError(f"{path} already lists {run_dir}")
        layout = results_layout(repo_root)
        if base in POW_ARMS:
            pow_root = f"{layout.RESULTS_ROOT}/{layout.POW_PREFIX}{base}/"
            if not run_dir.startswith(pow_root):
                raise RunsIndexError(f"a {arm} run directory lies under its PoW root "
                                     f"{pow_root}, got {run_dir!r}")
        elif layout.classify(run_dir) not in layout.CLASSES:
            raise RunsIndexError(f"a {arm} run directory lies under "
                                 f"{layout.RESULTS_ROOT}/<class>/ (<class>: "
                                 f"{', '.join(layout.CLASSES)}), got {run_dir!r}")
        extra = optional_fields(layout, arm, run_dir, profile, results_class)
        stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        index["runs"].append({"arm": arm, "k": k, "run_idx": run_idx, "run_name": parts[-1],
                              "run_dir": run_dir, **extra, "added_utc": stamp})
        directory = os.path.dirname(os.path.abspath(path))
        fd, tmp = tempfile.mkstemp(prefix=".runs-", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "w") as fh:
                json.dump(index, fh, indent=1)
                fh.write("\n")
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    return index


def optional_fields(layout, arm, run_dir, profile, results_class):
    """E12: the entry's profile and results class, when given. A profile is one name; a class
    is one of the layout's, and a VDF run's must be the class its directory lies under (a PoW
    run lies under its server's root, which names no class)."""
    extra = {}
    if profile is not None:
        if not _PROFILE_RE.match(profile):
            raise RunsIndexError(f"profile {profile!r} is not a profile name")
        extra["profile"] = profile
    if results_class is not None:
        if results_class not in layout.CLASSES:
            raise RunsIndexError(f"results class must be one of {', '.join(layout.CLASSES)}, "
                                 f"got {results_class!r}")
        if POW_DEFENSE_OFF_ARMS.get(arm, arm) not in POW_ARMS \
                and layout.classify(run_dir) != results_class:
            raise RunsIndexError(f"{run_dir} lies under class {layout.classify(run_dir)!r}, "
                                 f"not {results_class!r}")
        extra["results_class"] = results_class
    return extra


def main(argv=None):
    p = argparse.ArgumentParser(description="The run index of a SEED comparison batch.")
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("add", help="add one run directory")
    a.add_argument("--index", required=True)
    a.add_argument("--repo-root", required=True)
    a.add_argument("--experiment", required=True)
    a.add_argument("--arm", required=True)
    a.add_argument("--k", type=int, required=True)
    a.add_argument("--run-idx", type=int, required=True)
    a.add_argument("--run-dir", required=True)
    a.add_argument("--profile", default=None)
    a.add_argument("--results-class", default=None)
    args = p.parse_args(argv)
    try:
        add(args.index, repo_root=args.repo_root, experiment=args.experiment, arm=args.arm,
            k=args.k, run_idx=args.run_idx, run_dir=args.run_dir, profile=args.profile,
            results_class=args.results_class)
    except RunsIndexError as exc:
        print(f"runs_index: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
