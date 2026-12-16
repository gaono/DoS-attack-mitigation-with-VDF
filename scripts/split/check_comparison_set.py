#!/usr/bin/env python3
"""Comparison preflight: every arm of a VDF-vs-PoW comparison runs one client.

The frozen VDF launcher (src.dos.vdf_client) and the unified client
(src.split_client.client) differ in more than the puzzle: the unified client
solves in a worker process under a solve deadline. A comparison is only "the
puzzle differs" when every run in it used the unified client. This module
refuses any other set.

It is called two ways:

- by the launchers in comparison mode (``COMPARISON=1`` in the SEED topologies,
  ``--comparison`` in the split runner), on the one configuration about to run;
- from the command line on finished run directories, before they are compared:

      python3 scripts/split/check_comparison_set.py <run-dir> [<run-dir> ...]

  Exit 0 when the set is comparable, 1 when it is not, 2 when a run directory
  cannot be read. A run directory holds the split runner's ``manifest.json`` or
  a SEED ``run_manifest.txt``; a manifest that names no client is the historical
  default (VDF arm, vdf_client).

Standard library only, and no import of the repository, so the SEED topology
scripts can load it by file path.
"""

import json
import os
import sys

ARM_DEFAULT = "vdf"
CLIENT_IMPL_FROZEN = "vdf_client"
CLIENT_IMPL_UNIFIED = "unified"


class ComparisonSetError(ValueError):
    """The runs do not all use the unified client."""


def check_comparison_set(entries):
    """Raise ``ComparisonSetError`` unless every ``(label, arm, client_impl)`` in
    ``entries`` uses the unified client. Returns the entries as a list."""
    entries = list(entries)
    if not entries:
        raise ComparisonSetError("a comparison set needs at least one run")
    offenders = [(label, arm, impl) for label, arm, impl in entries
                 if impl != CLIENT_IMPL_UNIFIED]
    if offenders:
        impls = sorted({str(impl) for _label, _arm, impl in entries})
        listing = "; ".join(f"{label}: arm={arm} client_impl={impl}"
                            for label, arm, impl in offenders)
        raise ComparisonSetError(
            f"a comparison needs client_impl={CLIENT_IMPL_UNIFIED} for every arm "
            f"(found {', '.join(impls)}): {listing}")
    return entries


def read_run(run_dir):
    """``(label, arm, client_impl)`` of one run directory."""
    split_manifest = os.path.join(run_dir, "manifest.json")
    seed_manifest = os.path.join(run_dir, "run_manifest.txt")
    if os.path.isfile(split_manifest):
        with open(split_manifest, encoding="utf-8") as fh:
            manifest = json.load(fh)
        if not isinstance(manifest, dict):
            raise ValueError(f"{split_manifest} is not a JSON object")
        client = manifest.get("client_config") or {}
        return (run_dir, manifest.get("arm", ARM_DEFAULT),
                client.get("client_impl", CLIENT_IMPL_FROZEN))
    if os.path.isfile(seed_manifest):
        values = {}
        with open(seed_manifest, encoding="utf-8") as fh:
            for line in fh:
                key, sep, value = line.rstrip("\n").partition("=")
                if sep:
                    values[key] = value
        return (run_dir, values.get("arm", ARM_DEFAULT),
                values.get("client_impl", CLIENT_IMPL_FROZEN))
    raise FileNotFoundError(f"no manifest.json or run_manifest.txt in {run_dir}")


def main(argv=None) -> int:
    run_dirs = list(sys.argv[1:] if argv is None else argv)
    if not run_dirs or run_dirs[0] in ("-h", "--help"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        entries = [read_run(run_dir) for run_dir in run_dirs]
    except (OSError, ValueError) as exc:
        print(f"[!] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    for label, arm, impl in entries:
        print(f"{label}: arm={arm} client_impl={impl}")
    try:
        check_comparison_set(entries)
    except ComparisonSetError as exc:
        print(f"[!] NOT COMPARABLE: {exc}", file=sys.stderr)
        return 1
    print(f"OK: {len(entries)} run(s), all client_impl={CLIENT_IMPL_UNIFIED}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
