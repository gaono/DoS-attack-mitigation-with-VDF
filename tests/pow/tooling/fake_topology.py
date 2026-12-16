"""OB-7 (Part B, owner round 2): no record-tool test reads the real host's /sys.

The record tools read a CPU topology (--topology-root, default "/"). ``topology_args`` adds
--topology-root <a fake sysfs> to a tool's argv unless it names a root already. The fake
sysfs (8 CPUs, core ids from 100: unlike any real host) is built once per test session by
the session fixture in tests/pow/tooling/conftest.py; without it ``topology_args`` fails
rather than fall back to "/". Only a test explicitly about the real host may read "/".
"""

import pathlib
import sys

_ROOT = {}
CORE_IDS = list(range(100, 108))


def build(directory):
    """Builds the fake sysfs under ``directory`` and makes it the default root."""
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "experiments"))
    from fake_sysfs import build_sysfs
    _ROOT["root"] = str(build_sysfs(directory, [(0, core, [cpu])
                                                for cpu, core in enumerate(CORE_IDS)]))
    return _ROOT["root"]


def clear():
    _ROOT.clear()


def topology_args(args=()):
    """``args`` plus --topology-root <the fake sysfs> unless they name a root."""
    args = list(args)
    if "--topology-root" in args:
        return args
    if "root" not in _ROOT:
        raise RuntimeError("no fake sysfs: tests/pow/tooling/conftest.py builds it per session")
    return [*args, "--topology-root", _ROOT["root"]]
