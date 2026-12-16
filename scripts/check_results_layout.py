#!/usr/bin/env python3
"""List every entry at the top of experiments/results/ that the layout does not allow.

Allowed: the class directories exp-pc/, exp-h100/ and misc/ (scripts/lib/results_layout.py),
README.md (a file), and pow-<slug>/ for each PoW backend slug of src.pow.backends (read
only, so the two lists cannot drift apart). Anything else, or an allowed name of the wrong
type, is reported, one line each.

    python3 scripts/check_results_layout.py [--root DIR]

Exit status: 0 nothing else is there (also when the root does not exist, as on a fresh
clone); 1 at least one stray entry; 2 usage error.
"""

import argparse
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from scripts.lib import results_layout  # noqa: E402
from src.pow.backends import BACKEND_OUTPUT_ROOT_SLUGS  # noqa: E402


def allowed_dirs():
    return set(results_layout.CLASSES) | set(BACKEND_OUTPUT_ROOT_SLUGS.values())


def stray_entries(root):
    """``(name, reason)`` for every top-level entry of ``root`` the layout does not allow."""
    if not os.path.isdir(root):
        return []
    dirs, out = allowed_dirs(), []
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name)
        is_dir = os.path.isdir(path) and not os.path.islink(path)
        is_file = os.path.isfile(path) and not os.path.islink(path)
        if name in dirs:
            if not is_dir:
                out.append((name, "an allowed directory name that is not a directory"))
        elif name == results_layout.README:
            if not is_file:
                out.append((name, "README.md is not a regular file"))
        else:
            out.append((name, "not part of the layout"))
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--root", default=os.path.join(REPO_ROOT, results_layout.RESULTS_ROOT))
    args = p.parse_args(argv)
    strays = stray_entries(args.root)
    for name, reason in strays:
        print(f"stray: {name}: {reason}")
    return 1 if strays else 0


if __name__ == "__main__":
    sys.exit(main())
