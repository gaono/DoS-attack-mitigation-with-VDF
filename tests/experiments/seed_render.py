"""Render a SEED topology script without seedemu, Docker or a real run directory.

A stub ``seedemu`` records every start command and bind mount. The script is copied
unchanged into a scratch root and resolves its project directory itself (F-19):
``PROJECT_DIR`` is the scratch root unless the caller names another, and ``./output``
lives in the working directory (the scratch root by default). Returns
``{host_name: [command, ...]}`` plus the run_manifest.txt text.

The results layout helper (scripts/lib/results_layout.py) is copied next to the script,
and RESULTS_HOST_CLASS is pinned to exp-pc unless the caller sets it, so a render (and the
golden commands) never depends on the host's GPU.
"""

import os
import pathlib
import re
import runpy
import sys
import types

CHECKER_REL = pathlib.Path("scripts") / "split" / "check_comparison_set.py"
RESULTS_LAYOUT_REL = pathlib.Path("scripts") / "lib" / "results_layout.py"
# The host class a render sees unless the caller sets RESULTS_HOST_CLASS (determinism).
HOST_CLASS_PIN = "exp-pc"

# {host_name: [build command, ...]} of the last render (hosts only; routers are not
# recorded). Kept apart from the returned start commands, which the golden file pins.
BUILD_COMMANDS = {}
# The keyword arguments of every seedemu.compiler.Docker(...) of the last render.
COMPILER_KWARGS = []
# {host_name: [(node path, host path), ...]} of the last render: the bind-mount sources.
SHARED_FOLDERS = {}
# {host_name: [(asn, network, address), ...]} of the last render: every network a host joins
# (routers are not recorded), so a render test can check the address plan (MH-26).
NETWORKS = {}
_SCRATCH = object()
# F-19: a topology that still names a home directory would write there; never run it.
_HOME_PATH = re.compile(r"(?<![\w$])/(?:" + "home|Users" + r")/[A-Za-z0-9._-]+")


class _Node:
    def __init__(self, registry, name, asn=None, host=True):
        self._registry, self.name, self._asn, self._host = registry, name, asn, host
        registry.setdefault(name, [])

    def joinNetwork(self, network, *a, address=None, **k):
        if self._host:
            NETWORKS.setdefault(self.name, []).append((self._asn, network, address))
        return self

    def addSoftware(self, *a, **k):
        return self

    def addBuildCommand(self, command, *a, **k):
        BUILD_COMMANDS.setdefault(self.name, []).append(command)
        return self

    def addSharedFolder(self, node_path, host_path, *a, **k):
        SHARED_FOLDERS.setdefault(self.name, []).append((node_path, host_path))
        return self

    def appendStartCommand(self, command, **k):
        self._registry[self.name].append(command)
        return self


class _AS:
    def __init__(self, registry, asn=None):
        self._registry, self._asn = registry, asn

    def createNetwork(self, *a, **k):
        return self

    def createRouter(self, name):
        return _Node({}, name, self._asn, host=False)

    def createHost(self, name):
        return _Node(self._registry, name, self._asn)


def _stub_seedemu(registry):
    class Base:
        def createInternetExchange(self, *a):
            return None

        def createAutonomousSystem(self, *a):
            return _AS(registry, a[0] if a else None)

    class _Anything:
        def __init__(self, *a, **k):
            pass

        def __getattr__(self, name):
            return lambda *a, **k: None

    mods = {}
    for name in ("seedemu", "seedemu.core", "seedemu.layers", "seedemu.compiler",
                 "seedemu.services", "seedemu.utilities", "seedemu.mergers"):
        m = types.ModuleType(name)
        m.__getattr__ = lambda attr: _Anything
        mods[name] = m
    mods["seedemu.layers"].Base = Base

    class Docker(_Anything):
        def __init__(self, *a, **k):
            COMPILER_KWARGS.append(dict(k))

    mods["seedemu.compiler"].Docker = Docker
    mods["seedemu"].Base = Base
    return mods


def compose_text(networks=None):
    """A SEED-shaped docker-compose.yml for the hosts of the last render (``NETWORKS``): the
    IX route server, then per AS its hosts in render order and its router, under seedemu's
    service keys and container names (as{asn}{role}-{name}-{ip}). The stub records no
    routers, so the IX and the one router per AS are added as the attack topology builds
    them."""
    networks = NETWORKS if networks is None else networks
    services, by_asn = [("rs_ix_ix100", "as100rs-ix100-10.100.0.100")], {}
    for host, joins in networks.items():
        for asn, _network, ip in joins:
            by_asn.setdefault(asn, []).append((f"hnode_{asn}_{host}", f"as{asn}h-{host}-{ip}"))
    for asn in sorted(by_asn):
        services += by_asn[asn] + [(f"brdnode_{asn}_router0",
                                    f"as{asn}brd-router0-10.{asn}.0.254")]
    return "services:\n" + "".join(
        f"    {svc}:\n        build: ./{svc}\n        container_name: {name}\n"
        for svc, name in services)


def render(script_path, scratch_root, env, *, argv=(), cwd=None, project_dir=_SCRATCH):
    """Execute ``script_path`` (copied unchanged into ``scratch_root``); returns
    (commands, manifest_text). PROJECT_DIR is the scratch root unless ``env`` names one or
    ``project_dir`` is given (``project_dir=None`` passes ``env`` unchanged). ``argv`` is
    the topology's command line, never the test runner's; ``cwd`` defaults to the root."""
    scratch_root = pathlib.Path(scratch_root)
    (scratch_root / "output").mkdir(parents=True, exist_ok=True)
    source = pathlib.Path(script_path).read_text()
    if _HOME_PATH.search(source):
        raise AssertionError(f"{script_path} names a home directory (F-19): rendering it "
                             f"would write outside {scratch_root}")
    patched = scratch_root / pathlib.Path(script_path).name
    patched.write_text(source)
    env = dict(env)
    env.setdefault("RESULTS_HOST_CLASS", HOST_CLASS_PIN)
    if project_dir is _SCRATCH:
        env.setdefault("PROJECT_DIR", str(scratch_root))
    elif project_dir is not None:
        env["PROJECT_DIR"] = str(project_dir)
    workdir = pathlib.Path(cwd) if cwd is not None else scratch_root
    (workdir / "output").mkdir(parents=True, exist_ok=True)
    helper = pathlib.Path(script_path).resolve().parents[1] / "lib" / "seed_arms.py"
    if helper.exists():
        (scratch_root / "seed_arms.py").write_text(helper.read_text())
    checker = pathlib.Path(script_path).resolve().parents[3] / CHECKER_REL
    if checker.exists():
        (scratch_root / CHECKER_REL).parent.mkdir(parents=True, exist_ok=True)
        (scratch_root / CHECKER_REL).write_text(checker.read_text())
    layout = pathlib.Path(script_path).resolve().parents[3] / RESULTS_LAYOUT_REL
    if layout.exists():
        (scratch_root / RESULTS_LAYOUT_REL).parent.mkdir(parents=True, exist_ok=True)
        (scratch_root / RESULTS_LAYOUT_REL).write_text(layout.read_text())
    registry = {}
    BUILD_COMMANDS.clear()
    COMPILER_KWARGS.clear()
    SHARED_FOLDERS.clear()
    NETWORKS.clear()
    saved_env, saved_cwd, saved_mods = dict(os.environ), os.getcwd(), dict(sys.modules)
    saved_argv = sys.argv[:]
    try:
        os.environ.clear()
        # SKIP_TEARDOWN=1 always: the attack topology otherwise runs
        # `docker network prune -f` at import time.
        os.environ.update(env, SKIP_TEARDOWN="1", PATH=saved_env.get("PATH", ""))
        os.chdir(workdir)
        sys.argv = [str(patched), *argv]
        sys.modules.update(_stub_seedemu(registry))
        sys.modules.pop("seed_arms", None)
        sys.path.insert(0, str(scratch_root))
        runpy.run_path(str(patched), run_name="__main__")
    finally:
        sys.argv = saved_argv
        sys.path.remove(str(scratch_root))
        sys.modules.clear()
        sys.modules.update(saved_mods)
        os.chdir(saved_cwd)
        os.environ.clear()
        os.environ.update(saved_env)
    manifests = list(scratch_root.glob("experiments/results/**/run_manifest.txt"))
    return registry, (manifests[0].read_text() if manifests else None)
