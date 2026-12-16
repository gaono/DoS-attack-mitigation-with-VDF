"""Golden T-value capture driver (isolated-worktree protocol).

Captures the pre-refactor T-computation behavior of BOTH selectors (the
stateful ``VDFSelector`` and the ``StatelessVDFSelector``) from an OLD source
tree — normally a git worktree of the tag ``thesis-t-growth-refactor-baseline``
— and writes a deterministic JSON fixture.

Isolation contract (why this file imports no repository module):
  * This driver imports ONLY the Python standard library at module import
    time. Old code is executed exclusively inside a separate ``python -E -P``
    subprocess whose bootstrap inserts the old-tree path into ``sys.path``
    explicitly (``-E`` ignores PYTHONPATH, which is deliberately never used
    here; ``-P`` keeps the working directory off ``sys.path``; the user
    site-packages stay visible so the old tree can import pycryptodome).
  * The subprocess runs with the old tree as its working directory, verifies
    the ``__file__`` of every loaded ``src.*`` module against the old tree,
    and exits non-zero if any module resolves elsewhere.
  * The driver requires the old worktree to be git-clean, records its commit
    SHA, records SHA-256 checksums of the relevant source files and of the
    old tree's ``data/vdf_params.txt``, and records Python version + platform.
  * Output is deterministic (sorted keys, fixed separators, LF endings);
    ``--verify`` captures twice and asserts byte-identical output after
    stripping the single volatile metadata key (``generated_at``).

The driver never reads ``experiments/results/``.

Usage (from the repository root):
    python tests/vdf_selector/growth/capture_t_golden.py \
        --old-tree /abs/path/to/baseline-worktree \
        --source-tag thesis-t-growth-refactor-baseline \
        --require-src-match thesis-t-growth-historical-e539314 \
        --out tests/vdf_selector/growth/t_growth_golden.json --verify

The same driver captures post-refactor trees (the randomness hook follows the
module that owns the RNG, see ``install_recorder``), e.g. the measurement tag:
    python tests/vdf_selector/growth/capture_t_golden.py \
        --old-tree /abs/path/to/exp123-worktree --source-tag measurements-exp123 \
        --require-src-match measurements-exp123 \
        --out tests/vdf_selector/growth/t_growth_golden_exp123.json --verify
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import subprocess
import sys

SCHEMA_VERSION = 1

# The generator program below runs inside `python -I -c <GENERATOR_SOURCE>`
# with argv[1] = absolute old-tree path and argv[2] = mode
# ("stateful" | "stateless"). It prints one JSON document to stdout.
GENERATOR_SOURCE = r'''
import sys, os, json, hashlib, logging, random, zlib

OLD_TREE = os.path.abspath(sys.argv[1])
MODE = sys.argv[2]
sys.path.insert(0, OLD_TREE)

import src.vdf.wesolowski_library  # noqa: F401  (shared crypto module)
try:
    import src.vdf_selector.growth as growth_mod   # canonical pipeline (post-refactor trees)
except ImportError:
    growth_mod = None
if MODE == "stateful":
    from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector as VDFSelector
else:
    from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector
    import src.vdf_selector.constants        # noqa: F401
    import src.dos.constants                 # noqa: F401
    import src.vdf_selector.crypto_utils     # noqa: F401
    import src.vdf_selector.stateless_token  # noqa: F401
    import src.vdf_selector.replay_cache     # noqa: F401

# --- module-origin verification: every loaded src.* module must live in OLD_TREE
modules = {}
for name, mod in sorted(sys.modules.items()):
    if not name.startswith("src.") or mod is None:
        continue
    f = getattr(mod, "__file__", None)
    if f is None:
        continue
    f = os.path.abspath(f)
    if os.path.commonpath([OLD_TREE, f]) != OLD_TREE:
        sys.stderr.write("FATAL: module %s loaded from outside old tree: %s\n" % (name, f))
        sys.exit(3)
    with open(f, "rb") as fh:
        modules[name] = {"file": os.path.relpath(f, OLD_TREE),
                         "sha256": hashlib.sha256(fh.read()).hexdigest()}

N, G = 1000003, 2
MODELS = ["linear", "exponential", "step", "logarithmic", "logistic"]
ESCALATIONS = [0, 1, 2, 5, 9, 10, 11, 19, 20, 21, 29, 30, 31, 50, 100, 710, 1000, 10**6]
STATEFUL_BASES = [1000, 2000, 8000]
STATELESS_BOUNDS = [(1000, 64000000), (100, 1000000), (1, 5)]
ALPHAS = [0.2, 0.5]
SEQ_ESCALATIONS = [0, 5, 50]
SEQ_DRAWS = 50


def make_logger():
    lg = logging.getLogger("golden-capture")
    lg.handlers[:] = [logging.NullHandler()]
    lg.propagate = False
    lg.setLevel(logging.CRITICAL)
    return lg


class RecordingRNG(object):
    """Stands in for the module-bound `random` module inside old selector
    modules; delegates to a private seeded random.Random and records every
    call (operation name, args, result)."""

    def __init__(self, seed):
        self._rng = random.Random(seed)
        self.calls = []

    def randint(self, a, b):
        r = self._rng.randint(a, b)
        self.calls.append(["randint", a, b, r])
        return r

    def uniform(self, a, b):
        r = self._rng.uniform(a, b)
        self.calls.append(["uniform", a, b, r])
        return r


def seed_for(key):
    return zlib.crc32(key.encode("ascii"))


def install_recorder(sel_mod, rec):
    """Route the selector's randomness through ``rec`` and return a restore callable.

    Pre-refactor trees draw from the ``random`` module bound inside the selector
    module (``sel_mod.random``). Post-refactor trees draw through
    ``src.vdf_selector.growth.sample_randomness(alpha, rng=random)``, whose default
    ``rng`` is bound at definition time, so the function itself is wrapped. Exactly
    one of the two hooks is installed; the recorded call list has the same shape
    either way (operation, lower, upper, result).
    """
    if growth_mod is not None and hasattr(growth_mod, "sample_randomness"):
        real = growth_mod.sample_randomness

        def via_rec(alpha, rng=None, _rec=rec, _real=real):
            return _real(alpha, rng=_rec)

        growth_mod.sample_randomness = via_rec
        return lambda: setattr(growth_mod, "sample_randomness", real)
    old_random = sel_mod.random
    sel_mod.random = rec
    return lambda: setattr(sel_mod, "random", old_random)


cells = {}
sequences = {}

if MODE == "stateful":
    import src.vdf_selector.stateful_vdf_selector as sel_mod
    for model in MODELS:
        for base in STATEFUL_BASES:
            for a in ESCALATIONS:
                sel = VDFSelector(n=N, g=G, logger=make_logger(),
                                  growth_model=model, randomness_factor=0.0)
                sel._current_base_t = base
                t, payload = sel.generate_challenge("10.0.0.1", a)
                cells["stateful|%s|base=%d|a=%d|alpha=0" % (model, base, a)] = t
    for alpha in ALPHAS:
        for model in MODELS:
            for a in SEQ_ESCALATIONS:
                key = "stateful|%s|base=1000|a=%d|alpha=%s" % (model, a, alpha)
                seed = seed_for(key)
                rec = RecordingRNG(seed)
                restore = install_recorder(sel_mod, rec)
                try:
                    sel = VDFSelector(n=N, g=G, logger=make_logger(),
                                      growth_model=model, randomness_factor=alpha)
                    sel._current_base_t = 1000
                    results = []
                    for _ in range(SEQ_DRAWS):
                        t, payload = sel.generate_challenge("10.0.0.1", a)
                        results.append(t)
                finally:
                    restore()
                sequences[key] = {"seed": seed, "results": results,
                                  "rng_calls": rec.calls,
                                  "rng_call_count": len(rec.calls)}
else:
    import src.vdf_selector.stateless_vdf_selector as sel_mod

    def make_selector(model, m, M, alpha):
        return StatelessVDFSelector(
            n=N, g=G, master_key=b"\x00" * 32, logger=make_logger(),
            min_difficulty_t=m, max_difficulty_t=M,
            scope_id="golden", policy_version=1, parameter_version=1,
            time_fn=lambda: 1000000.0,
            growth_model=model, randomness_factor=alpha,
        )

    for model in MODELS:
        for (m, M) in STATELESS_BOUNDS:
            for a in ESCALATIONS:
                sel = make_selector(model, m, M, 0.0)
                t, ch = sel.issue_challenge("10.0.0.1", a)
                cells["stateless|%s|min=%d|max=%d|a=%d|alpha=0" % (model, m, M, a)] = t
    for alpha in ALPHAS:
        for model in MODELS:
            for a in SEQ_ESCALATIONS:
                key = "stateless|%s|min=1000|max=64000000|a=%d|alpha=%s" % (model, a, alpha)
                seed = seed_for(key)
                rec = RecordingRNG(seed)
                restore = install_recorder(sel_mod, rec)
                try:
                    sel = make_selector(model, 1000, 64000000, alpha)
                    results = []
                    for _ in range(SEQ_DRAWS):
                        t, ch = sel.issue_challenge("10.0.0.1", a)
                        results.append(t)
                finally:
                    restore()
                sequences[key] = {"seed": seed, "results": results,
                                  "rng_calls": rec.calls,
                                  "rng_call_count": len(rec.calls)}

out = {"mode": MODE, "modules": modules, "cells": cells, "sequences": sequences}
sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":")))
'''


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git(old_tree, *args):
    return subprocess.run(["git", "-C", old_tree] + list(args),
                          capture_output=True, text=True)


def run_generator(old_tree, mode):
    proc = subprocess.run(
        # -E ignores PYTHONPATH/PYTHON* (the old-tree path is inserted explicitly by
        # the generator), -P keeps the current directory off sys.path. -I is not
        # used because it also drops the user site-packages where pycryptodome
        # (the old tree's only dependency) may be installed; module origin is
        # verified inside the generator regardless.
        [sys.executable, "-E", "-P", "-c", GENERATOR_SOURCE, old_tree, mode],
        cwd=old_tree, capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise SystemExit(
            "generator (%s) failed rc=%d\nstderr:\n%s" % (mode, proc.returncode, proc.stderr)
        )
    return json.loads(proc.stdout)


def capture(old_tree, source_tag):
    stateful = run_generator(old_tree, "stateful")
    stateless = run_generator(old_tree, "stateless")
    modules = dict(stateful["modules"])
    modules.update(stateless["modules"])
    params_path = os.path.join(old_tree, "data", "vdf_params.txt")
    fixture = {
        "schema_version": SCHEMA_VERSION,
        "source_commit": git(old_tree, "rev-parse", "HEAD").stdout.strip(),
        "source_tag": source_tag,
        "capture_driver_sha256": sha256_file(os.path.abspath(__file__)),
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "generated_command": " ".join(sys.argv),
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "vdf_params_sha256": sha256_file(params_path) if os.path.exists(params_path) else None,
        "modules": modules,
        "stateful": {"cells": stateful["cells"], "sequences": stateful["sequences"]},
        "stateless": {"cells": stateless["cells"], "sequences": stateless["sequences"]},
    }
    return fixture


VOLATILE_KEYS = ("generated_at",)


def stripped(fixture):
    return {k: v for k, v in fixture.items() if k not in VOLATILE_KEYS}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--old-tree", required=True,
                    help="Absolute path to the OLD source worktree to capture from.")
    ap.add_argument("--out", default=os.path.join("tests", "vdf_selector", "growth", "t_growth_golden.json"))
    ap.add_argument("--source-tag", default=None,
                    help="Tag name the old tree is expected to represent (metadata).")
    ap.add_argument("--require-src-match", default=None, metavar="REV",
                    help="Fail unless `git diff REV -- src/` is empty in the old tree.")
    ap.add_argument("--verify", action="store_true",
                    help="Capture twice and require byte-identical deterministic output.")
    args = ap.parse_args()

    old_tree = os.path.abspath(args.old_tree)
    if not os.path.isdir(old_tree):
        raise SystemExit("old tree does not exist: %s" % old_tree)

    status = git(old_tree, "status", "--porcelain")
    if status.returncode != 0:
        raise SystemExit("old tree is not a git worktree: %s" % status.stderr)
    if status.stdout.strip():
        raise SystemExit("old worktree is not clean:\n%s" % status.stdout)

    if args.require_src_match:
        diff = git(old_tree, "diff", "--name-only", args.require_src_match, "--", "src")
        if diff.returncode != 0:
            raise SystemExit("src-match check failed: %s" % diff.stderr)
        if diff.stdout.strip():
            raise SystemExit(
                "src/ differs from %s:\n%s" % (args.require_src_match, diff.stdout)
            )

    fixture = capture(old_tree, args.source_tag)

    if args.verify:
        second = capture(old_tree, args.source_tag)
        a = json.dumps(stripped(fixture), sort_keys=True, indent=1)
        b = json.dumps(stripped(second), sort_keys=True, indent=1)
        if a != b:
            raise SystemExit("verify FAILED: two captures differ")
        print("verify OK: two captures byte-identical (excluding %s)" % (VOLATILE_KEYS,))

    with open(args.out, "w", newline="\n") as fh:
        json.dump(fixture, fh, sort_keys=True, indent=1)
        fh.write("\n")
    n_cells = len(fixture["stateful"]["cells"]) + len(fixture["stateless"]["cells"])
    n_seqs = len(fixture["stateful"]["sequences"]) + len(fixture["stateless"]["sequences"])
    print("wrote %s: %d cells, %d sequences, source %s"
          % (args.out, n_cells, n_seqs, fixture["source_commit"][:12]))


if __name__ == "__main__":
    main()
