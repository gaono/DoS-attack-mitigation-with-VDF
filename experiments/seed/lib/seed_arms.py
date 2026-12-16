"""Arm switch for the SEED topologies (F-04). Pure functions; no seedemu import.

With no switch set, the topologies render exactly what they rendered before:
the VDF detection server and ``src.dos.vdf_client`` (the frozen launchers of
Experiments 1-3). The switches, read from the environment:

- ``ARM``: ``vdf`` (default), ``hashcash``, or ``equix`` (comparison mode only:
  ``libequix.so`` reaches the nodes through the read-only mount and sha256
  preflight that only comparison mode provides, decision D-7).
- ``CLIENT_IMPL``: ``vdf_client`` (default for ``vdf``) or ``unified``
  (``src.split_client.client``; required for PoW arms).
- ``COMPARISON=1``: comparison mode. Every arm defaults to the unified client and
  any other client is refused (``scripts/split/check_comparison_set.py``), so the
  arms of a VDF-vs-PoW comparison differ only in the puzzle. Unset, nothing changes.
- ``POW_CALIBRATION_FILE``: repository-relative calibration record (PoW arms).
- ``SOLVE_TIMEOUT``: unified-client solve deadline in seconds (default 180).
- ``ATTACKER_SOLVER_WORKERS``: intra-challenge workers per attacker process
  (default 1; PoW arms with solving attackers only).

Both non-default commands are derived from the frozen VDF command string, so
every shared flag keeps its value: the PoW server command removes only the
VDF-only server flags, and the unified client command swaps only the module.

Comparison mode (``COMPARISON=1``) adds, and only then, the run contract of the
SEED comparison (owner decisions D-1, D-2, D-5, D-6, D-10, D-11 of
docs/reference/seed-feasibility.md):

- ``ATTACKER_K`` in the campaign manifest's ``workers.attacker_k_allowed`` (1, 2, 4): the
  VDF arm runs k single-worker attacker processes, a PoW arm one process with k solver
  workers, on the attacker cpus of the manifest's ``cpu_map`` (OD-1);
- base_t 5000 only; solving attackers only; no ``SHUTDOWN_AFTER`` (the driver
  stops the server through ``<run>/ctrl/server.stop`` once every client exited);
- a PoW arm loads only the frozen record of its ``FROZEN.md`` (sha256 match);
- per-run server logs, run id, run-local VDF verdicts, a UTC run stamp, a pinned
  pycryptodome and the provenance in ``run_manifest.txt``;
- the run directory of a PoW arm lies under its server's own results root (owner
  decision S-2), in its batch's folder (OD-12):
  ``experiments/results/pow-<arm>/seed-comparison/<experiment>/<stamp>_r<idx>/``.
  A VDF run lies in ``experiments/results/<class>/<experiment>/<selector-mode>/``, the
  class from ``scripts/lib/results_layout.py`` (``results_layout``, ``results_kind``).

C2 (W10): under a schema-7 campaign manifest (v11) the run is time-bounded at the T level
``T_LEVEL`` instead of count-based at base_t 5000 (``time_bounded_level``): the level's T on the
server, the T-level record measured on this host, the level's k set and, above L0, its L2
equal-time gate; every client runs ``--count 0 --duration`` on the manifest's timeline at its
role's solve timeout of the level, the attackers abandoning a solve at its token's expiry
where the level says so; the VDF server verifies with the pinned gmpy2; and a PoW arm has a
defense-off baseline (D3 (a)) in its batch's ``defense-off/`` directory.
"""

import dataclasses
import datetime
import hashlib
import importlib.util
import ipaddress
import json
import math
import os
import re
import shlex
import socket
import subprocess
from dataclasses import dataclass
from fractions import Fraction
from typing import Optional

ARM_VDF = "vdf"
ARM_EQUIX = "equix"
ARMS = (ARM_VDF, "hashcash", ARM_EQUIX)
CLIENT_IMPL_FROZEN = "vdf_client"
CLIENT_IMPL_UNIFIED = "unified"
FROZEN_CLIENT_MODULE = "-m src.dos.vdf_client "
FROZEN_SERVER_MODULE = "-m src.dos.detection_server "
POW_SERVER_MODULE = "-m src.pow.server "
# VDF-only server flags, each followed by one value; the last two are the v11 server flags of
# the VDF server alone (C2: the PoW server has neither)
VDF_ONLY_SERVER_FLAGS = ("--selector-mode", "--protocol-mode", "--pending-ttl",
                         "--max-pending", "--params-file", "--vdf-trace-file",
                         "--verdict-evidence", "--split-read-timeout", "--verifier")
VDF_ONLY_ENV = ("VDF_PARAMS_FILE",)
COMPARISON_CHECKER = os.path.join("scripts", "split", "check_comparison_set.py")
RESULTS_LAYOUT_REL = os.path.join("scripts", "lib", "results_layout.py")


class ArmConfigError(ValueError):
    pass


# --- the host project directory (F-19) ---------------------------------------------------

PROJECT_DIR_OPTION = "--project-dir"
PROJECT_DIR_ENV = "PROJECT_DIR"
CONTAINER_PROJECT_DIR = "/vdf"
PARAMS_FILE_REL = os.path.join("data", "vdf_params.txt")


def _project_dir_from_argv(argv):
    """The --project-dir value of a topology's command line, or None. Any other argument
    is refused, so a mistyped option never falls through to another source."""
    value, i = None, 0
    while i < len(argv):
        arg = argv[i]
        if arg == PROJECT_DIR_OPTION or arg.startswith(PROJECT_DIR_OPTION + "="):
            if value is not None:
                raise ArmConfigError(f"{PROJECT_DIR_OPTION} is given more than once")
            if arg == PROJECT_DIR_OPTION:
                given = argv[i + 1] if i + 1 < len(argv) else ""
                i += 2
            else:
                given = arg.split("=", 1)[1]
                i += 1
            if not given or given.startswith("--"):
                raise ArmConfigError(f"{PROJECT_DIR_OPTION} needs a value")
            value = given
            continue
        raise ArmConfigError(f"unexpected argument {arg!r} (the topology takes only "
                             f"{PROJECT_DIR_OPTION} PATH)")
    return value


def _discover_project_dir(script_file):
    """The checkout holding ``script_file``: the nearest directory above it that has src/,
    .git (directory or worktree file) and experiments/seed/."""
    if not script_file:
        return None
    here = os.path.dirname(os.path.realpath(script_file))
    while True:
        if os.path.isdir(os.path.join(here, "src")) \
                and os.path.exists(os.path.join(here, ".git")) \
                and os.path.isdir(os.path.join(here, "experiments", "seed")):
            return here
        parent = os.path.dirname(here)
        if parent == here:
            return None
        here = parent


def resolve_host_project_dir(argv, environ, script_file) -> tuple:
    """(host project directory, source) for a SEED topology: ``--project-dir PATH`` on its
    command line, else $PROJECT_DIR (empty = unset), else the checkout that holds the
    script, else a clear failure. No developer path is ever a fallback. The directory is
    normalized (realpath) and must hold data/vdf_params.txt; an explicit path that fails is
    never replaced by another source."""
    cli = _project_dir_from_argv(list(argv))
    env = environ.get(PROJECT_DIR_ENV) or None
    if cli is not None:
        given, source = cli, "cli"
    elif env is not None:
        given, source = env, "env"
    else:
        found = _discover_project_dir(script_file)
        if found is None:
            raise ArmConfigError(
                f"cannot find the project directory: give {PROJECT_DIR_OPTION} PATH or set "
                f"{PROJECT_DIR_ENV}, or run the topology from its checkout (a repository "
                f"root with src/, .git and experiments/seed/ above {script_file})")
        given, source = found, "discovered"
    label = {"cli": PROJECT_DIR_OPTION, "env": PROJECT_DIR_ENV,
             "discovered": "repository discovery"}[source]
    if "\n" in given or "\x00" in given:
        raise ArmConfigError(f"the project directory from {label} contains a newline or NUL")
    path = os.path.realpath(given)
    if not os.path.isdir(path):
        raise ArmConfigError(f"the project directory {given!r} (from {label}) is not a directory")
    if not os.path.isfile(os.path.join(path, PARAMS_FILE_REL)):
        raise ArmConfigError(f"the project directory {path} (from {label}) has no "
                             f"{PARAMS_FILE_REL}")
    return path, source


@dataclass(frozen=True)
class ArmConfig:
    arm: str = ARM_VDF
    client_impl: str = CLIENT_IMPL_FROZEN
    pow_calibration_file: Optional[str] = None
    solve_timeout: float = 180.0
    attacker_solver_workers: int = 1
    comparison: bool = False
    # D-A3: "off" only for a comparison run of the VDF arm, and of a PoW arm under a schema-7
    # campaign manifest (C2, D3 (a))
    defense: str = "on"

    @property
    def is_default(self):
        return self == ArmConfig()

    @property
    def unified(self):
        return self.client_impl == CLIENT_IMPL_UNIFIED


def _load_comparison_checker(repo_root):
    """The comparison preflight module, loaded by file path (this module, imported by name
    from experiments/seed/lib/, imports nothing from the repository)."""
    roots = [repo_root] if repo_root is not None else []
    roots.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))))
    for root in roots:
        path = os.path.join(root, COMPARISON_CHECKER)
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("check_comparison_set", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise ArmConfigError(f"COMPARISON=1 needs {COMPARISON_CHECKER} under the repository")


def results_layout(repo_root):
    """scripts/lib/results_layout.py (the results layout: class, run directories, host
    fields), loaded by file path like the comparison checker: this module imports nothing
    from the repository. The copy under ``repo_root``, else the one of the nearest directory
    above this file that holds it (this file's checkout)."""
    roots = [repo_root] if repo_root is not None else []
    here = os.path.dirname(os.path.abspath(__file__))
    while True:
        roots.append(here)
        parent = os.path.dirname(here)
        if parent == here:
            break
        here = parent
    for root in roots:
        path = os.path.join(root, RESULTS_LAYOUT_REL)
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("results_layout", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise ArmConfigError(f"the topologies need {RESULTS_LAYOUT_REL} under the repository")


def results_kind(environ) -> str:
    """The run kind that decides the results class: a calibration check (CALCHECK=1), a
    smoke-profile comparison run (CAMPAIGN_PROFILE=smoke) and a pilot-profile one (schema 7,
    C2) go to misc; anything else is an experiment run. Ad-hoc smoke runs of the other drivers
    set RESULTS_CLASS=misc."""
    if environ.get("CALCHECK") == "1":
        return "calcheck"
    if environ.get("COMPARISON") == "1":
        profile = environ.get("CAMPAIGN_PROFILE", DEFAULT_CAMPAIGN_PROFILE)
        if profile in ("smoke", "pilot"):
            return profile
    return "experiment"


def arm_config_from_env(environ, *, selector_mode, attackers_abandon=True,
                        repo_root=None) -> ArmConfig:
    arm = environ.get("ARM", ARM_VDF)
    if arm not in ARMS:
        raise ArmConfigError(f"ARM must be one of {ARMS}, got {arm!r}")
    comparison_raw = environ.get("COMPARISON") or "0"
    if comparison_raw not in ("0", "1"):
        raise ArmConfigError(f"COMPARISON must be 0 or 1, got {comparison_raw!r}")
    comparison = comparison_raw == "1"
    # D-A3: unset = on; an explicit empty value is refused (the CAMPAIGN_PROFILE convention)
    defense = environ.get("DEFENSE", DEFENSE_ON)
    if defense not in DEFENSES:
        raise ArmConfigError(f"DEFENSE must be one of {DEFENSES}, got {defense!r}")
    if defense == DEFENSE_OFF and not comparison:
        raise ArmConfigError("DEFENSE=off is a comparison-only run (D-A3): set COMPARISON=1")
    # C2 (D3 (a)): a PoW arm's defense-off baseline exists from schema 7 on
    if defense == DEFENSE_OFF and arm != ARM_VDF and not _time_bounded_checkout(repo_root):
        raise ArmConfigError("DEFENSE=off is the VDF arm's comparison-only defense-off run "
                             "(D-A3); a PoW arm runs defended only")
    if arm == ARM_EQUIX and not comparison:
        raise ArmConfigError("ARM=equix needs COMPARISON=1: the read-only libequix.so mount "
                             "and its sha256 preflight exist only in comparison mode (D-7)")
    impl = environ.get("CLIENT_IMPL") or (
        CLIENT_IMPL_FROZEN if arm == ARM_VDF and not comparison else CLIENT_IMPL_UNIFIED)
    if impl not in (CLIENT_IMPL_FROZEN, CLIENT_IMPL_UNIFIED):
        raise ArmConfigError(f"CLIENT_IMPL must be vdf_client or unified, got {impl!r}")
    if comparison:
        checker = _load_comparison_checker(repo_root)
        try:
            checker.check_comparison_set([(f"ARM={arm}", arm, impl)])
        except checker.ComparisonSetError as exc:
            raise ArmConfigError(f"COMPARISON=1: {exc}") from exc
    calibration = environ.get("POW_CALIBRATION_FILE") or None
    try:
        timeout = float(environ.get("SOLVE_TIMEOUT") or 180.0)
        workers = int(environ.get("ATTACKER_SOLVER_WORKERS") or 1)
    except ValueError as exc:
        raise ArmConfigError(str(exc)) from exc
    if arm != ARM_VDF:
        if impl != CLIENT_IMPL_UNIFIED:
            raise ArmConfigError("PoW arms run the unified client only")
        if selector_mode != "stateless":
            raise ArmConfigError("PoW arms are stateless: set SELECTOR_MODE=stateless")
        if not calibration:
            raise ArmConfigError("PoW arms need POW_CALIBRATION_FILE")
        if repo_root is not None and not os.path.isfile(os.path.join(repo_root, calibration)):
            raise ArmConfigError(f"POW_CALIBRATION_FILE not found under the repository: "
                                 f"{calibration}")
    elif calibration:
        raise ArmConfigError("POW_CALIBRATION_FILE applies to PoW arms only")
    if impl == CLIENT_IMPL_UNIFIED and selector_mode != "stateless":
        raise ArmConfigError("the unified client drives stateless servers only")
    if impl == CLIENT_IMPL_FROZEN and (timeout != 180.0 or workers != 1):
        raise ArmConfigError("SOLVE_TIMEOUT and ATTACKER_SOLVER_WORKERS need CLIENT_IMPL=unified")
    if workers < 1:
        raise ArmConfigError("ATTACKER_SOLVER_WORKERS must be >= 1")
    if workers > 1 and arm == ARM_VDF:
        raise ArmConfigError("VDF squaring is sequential: ATTACKER_SOLVER_WORKERS must be 1")
    if workers > 1 and attackers_abandon:
        raise ArmConfigError("abandoning attackers never solve: ATTACKER_SOLVER_WORKERS "
                             "must be 1 (set ATTACKER_ABANDON=false)")
    return ArmConfig(arm, impl, calibration, timeout, workers, comparison, defense)


def _backend_option_args(backend_options) -> str:
    return "".join(f"--backend-option {key}={value} " for key, value in backend_options)


def evidence_v11(campaign) -> bool:
    """C5 (OD-10, OD-11): whether a render of this campaign manifest passes the clients'
    --run-id and pins its container hostnames (manifest_version 11 and later)."""
    return campaign is not None and campaign["manifest_version"] >= EVIDENCE_MANIFEST_VERSION


def unified_client_command(frozen_command, cfg, *, mount, solver_workers=1,
                           backend_options=(), run_id=None, duration_s=None,
                           solve_timeout=None, socket_timeout=None, token_epoch_s=None,
                           split_read_timeout=None) -> str:
    """The frozen vdf_client command with the module swapped for the unified client;
    ``run_id`` (C5, manifest v11) is written into every client row; ``duration_s`` (W5)
    bounds the client's schedule (--duration). C2 (schema 7): ``solve_timeout`` replaces the
    configuration's (the level's, per role), ``socket_timeout`` is written out (the pinned
    value, not the client's default) and ``token_epoch_s`` makes the client abandon a solve at
    its token's expiry (D4)."""
    if FROZEN_CLIENT_MODULE not in frozen_command:
        raise ArmConfigError("not a vdf_client command")
    args = f"-m src.split_client.client --arm {cfg.arm} "
    if cfg.arm != ARM_VDF:
        args += f"--calibration-file {mount}/{cfg.pow_calibration_file} "
        args += _backend_option_args(backend_options)
    args += f"--solve-timeout {cfg.solve_timeout if solve_timeout is None else solve_timeout} "
    if solver_workers > 1:
        args += f"--solver-workers {solver_workers} "
    if run_id is not None:
        args += f"--run-id {run_id} "
    if duration_s is not None:
        args += f"--duration {duration_s} "
    if socket_timeout is not None:
        args += f"--socket-timeout {socket_timeout} "
    if token_epoch_s is not None:
        args += f"--abandon-at-token-expiry --token-epoch-s {token_epoch_s} "
    if split_read_timeout is not None:              # F-06 (stage 1): v13's pin, explicit
        args += f"--split-read-timeout {split_read_timeout} "
    return (frozen_command.replace(FROZEN_CLIENT_MODULE, args)
            .replace("--protocol-mode split ", ""))


def pow_server_command(frozen_command, cfg, *, mount, results_dir, backend_options=()) -> str:
    """The frozen VDF server command with every VDF-only flag removed and the PoW
    server's backend, calibration and selector-metrics flags added."""
    head, sep, tail = frozen_command.partition(FROZEN_SERVER_MODULE)
    if not sep:
        raise ArmConfigError("not a detection_server command")
    redirect_at = tail.find(" >")
    flags, redirect = (tail[:redirect_at], tail[redirect_at:]) if redirect_at >= 0 \
        else (tail, "")
    words, kept, i = shlex.split(flags), [], 0
    while i < len(words):
        if words[i] in VDF_ONLY_SERVER_FLAGS:
            i += 2
            continue
        kept.append(words[i])
        i += 1
    head = " ".join(w for w in head.split(" ")
                    if not any(w.startswith(v + "=") for v in VDF_ONLY_ENV))
    return (f"{head.rstrip()} {POW_SERVER_MODULE}--backend {cfg.arm} "
            f"--calibration-file {mount}/{cfg.pow_calibration_file} "
            f"{_backend_option_args(backend_options)}"
            f"{' '.join(kept)} "
            f"--pow-selector-metrics-path {results_dir}/pow_selector_metrics.json"
            f"{redirect}")


def server_args(command) -> str:
    """The arguments of the server in a rendered server command (VDF or PoW, wrapped by
    ``stoppable_server_command`` or not): the words after the server module up to its
    output redirect. Recorded as run_manifest.txt server_args (C4): validate_seed_run.py
    checks the flags its rate-limit replay depends on."""
    for module in (FROZEN_SERVER_MODULE, POW_SERVER_MODULE):
        _head, sep, tail = command.partition(module)
        if sep:
            redirect_at = tail.find(" >")
            return shlex.join(shlex.split(tail[:redirect_at] if redirect_at >= 0 else tail))
    raise ArmConfigError("not a server command")


def manifest_items(cfg, *, repo_root) -> list:
    """run_manifest.txt entries, only for a non-default configuration."""
    if cfg.is_default:
        return []
    items = [("arm", cfg.arm), ("client_impl", cfg.client_impl),
             ("solve_timeout", cfg.solve_timeout),
             ("attacker_solver_workers", cfg.attacker_solver_workers)]
    if cfg.comparison:
        items.append(("comparison", 1))
    if cfg.pow_calibration_file:
        with open(os.path.join(repo_root, cfg.pow_calibration_file), "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        items += [("pow_calibration_file", cfg.pow_calibration_file),
                  ("pow_calibration_sha256", digest)]
    return items


# --- comparison mode ------------------------------------------------------------------

COMPARISON_BASE_T = 5000                    # D-10
# The core map (D-2) and the allowed k are the campaign manifest's cpu_map and
# workers.attacker_k_allowed (OD-1, schema_version 6), read by campaign_cpu_map below.
COMPARISON_IDLE_TIMEOUT_SEC = 600           # D-11: a safety net only; the driver ends the run
# Clients wait this long after their node starts: the driver starts the host monitor only
# after `docker compose up` returns, and validate_seed_run.py requires samples from 1 s
# before the first Phase A connection (section H, item 7); it also lets BGP converge.
COMPARISON_WARMUP_SEC = 20
COMPARISON_PYCRYPTODOME = "3.22.0"          # D-6
COMPARISON_EXPERIMENT = "seed-comparison"
COMPARISON_SCHEMA = 1
# D-A3: the defense-off run of the VDF arm (DEFENSE=off): --max-conn far above the 400 x k
# requests one attacker source sends, so the server never challenges. Its run directory and
# runs_index arm label are its own.
DEFENSE_ON, DEFENSE_OFF = "on", "off"
DEFENSES = (DEFENSE_ON, DEFENSE_OFF)
DEFENSE_OFF_MAX_CONN = 10 ** 9
DEFENSE_OFF_DIR_SUFFIX = "-defense-off"
DEFENSE_OFF_INDEX_ARM = "vdf-defense-off"
# S-2: a PoW server writes only under its backend's results root (the output-root guard
# of src/pow/server.py; the roots are src.pow.backends.BACKEND_RESULTS_ROOTS), so a PoW
# comparison run lives there. Spelled out: this module imports nothing from src/.
POW_RESULTS_ROOTS = {"hashcash": "experiments/results/pow-hashcash",
                     ARM_EQUIX: "experiments/results/pow-equix"}
# C2 (D3 (a)): a PoW arm's defense-off baseline (schema 7) lies in this directory of its
# batch's folder under its server's results root
POW_DEFENSE_OFF_DIR = "defense-off"
# C2 (W10, A25-28 (b), D2): the values of a time-bounded render that a schema-7 campaign
# manifest pins (check_campaign compares them): the VDF server's split read timeout and
# verifier (gmpy2 at its pin, installed on the server node only), both servers' escalation
# TTL, the clients' socket timeout and the attackers' initial delay. Two code constants are
# mirrored (this module imports nothing from src/; a test pins each to the code's): the
# token's accepted epochs and the Hashcash solver's batch size.
SPLIT_READ_TIMEOUT = 5.0            # src/dos/split_framing.py SPLIT_READ_TIMEOUT_DEFAULT
ESCALATION_TTL = 300                # src/dos/constants.py DEFAULT_ESCALATION_TTL
SERVER_VERIFIER = "gmpy2"           # D2
GMPY2_PIN = "2.2.1"
CLIENT_SOCKET_TIMEOUT = 300         # src/split_client/client.py --socket-timeout's default
ATTACKER_INITIAL_DELAY_MAX = 0.5
ACCEPTED_EPOCH_COUNT = 3            # src/vdf_selector/constants.py DEFAULT_ACCEPTED_EPOCH_COUNT
HASHCASH_BATCH_SIZE = 512           # src/split_client/solvers/hashcash_solver.py BATCH_SIZE
# F-06 (campaign fixes, stage 1; owner 2026-11-07): manifest v13 also pins every run setting
# the audit's campaign-config-proposal marked IMPLICIT: server flags (passed explicitly to
# both servers; --parameter-version to the VDF server only), the clients' split read timeout
# (passed explicitly), code constants mirrored from src/ (a test pins each to the code's), and
# three driver values the driver exports to the render (SEED_FABRIC_METHOD,
# SEED_SERVER_LISTEN_WAIT_SEC, SEED_NODE_MEMORY_LIMIT).
MAX_TRACKED_SOURCES = 10000         # src/dos/constants.py DEFAULT_MAX_TRACKED_SOURCES
STICKY_FLAG = "off"                 # neither server is given --sticky-flag
SCOPE_ID = "default"                # src/dos/constants.py DEFAULT_SCOPE_ID
POLICY_VERSION = 1                  # src/dos/constants.py DEFAULT_POLICY_VERSION
PARAMETER_VERSION = 1               # src/vdf_selector/constants.py DEFAULT_PARAMETER_VERSION
REPLAY_CACHE_PER_EPOCH = 100_000    # src/dos/constants.py DEFAULT_REPLAY_CACHE_MAX_ENTRIES_PER_EPOCH
MAX_TIME_PARAMETER = 5_000_000      # src/vdf_selector/growth.py MAX_TIME_PARAMETER (D-13)
CLIENT_SPLIT_READ_TIMEOUT = 5.0     # src/split_client/client.py --split-read-timeout's default
NODE_MEMORY_LIMIT = "none"          # the Apptainer backend sets no per-node memory limit
# F-26 (campaign fixes, stage 8; owner 2026-11-07): the clock regime the campaign runs in and
# calibrates in: "cold" (no spinners; each legit request after its 2-s idle interval;
# experiments/seed/calibration/steady_warmup.py's cold regime for the calibration tools), and
# the per-core MHz sampler's interval during runs (the driver's cpu-mhz-sample)
CLOCK_REGIME = "cold"
MHZ_SAMPLE_INTERVAL_S = 1
V13_MANIFEST_VERSION = 13
# each is required, under its own name as run_manifest_key, in a schema-7 manifest from
# manifest_version 13 on; scope run unless V13_PIN_SCOPES names another
V13_PINS = ("max_tracked_sources", "sticky_flag", "scope_id", "policy_version",
            "parameter_version", "replay_cache_per_epoch", "max_time_parameter", "max_base_t",
            "client_split_read_timeout", "server_listen_wait_sec", "fabric_method",
            "node_memory_limit", "clock_regime", "mhz_sample_interval_s")
V13_PIN_SCOPES = {"parameter_version": "vdf", "max_time_parameter": "all", "max_base_t": "all",
                  "server_listen_wait_sec": "all", "fabric_method": "all",
                  "node_memory_limit": "all", "clock_regime": "all",
                  "mhz_sample_interval_s": "all"}
# the environment (owner 2026-11-07, problem 3): v13 pins the tree_sha256 of every image alias
# of the L40 RUNBOOK (R3, R3b) and of the fabric sandbox (images), and the seed-emulator commit
# (environment); a run records the seedemu venv's pip-freeze sha256. A value not yet measured
# is null and listed in pending_values; a manifest with pending values renders nothing.
V13_IMAGE_ALIASES = ("host", "router", "vdf-server-tb", "fabric")
V13_ENVIRONMENT_KEYS = ("seedemu_commit",)
V13_SECTIONS = ("images", "environment", "pending_values", "timing_policy")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
MASTER_KEY_REL = os.path.join("data", "master.key")
PARAMS_REL = os.path.join("data", "vdf_params.txt")
NODE_INFO_SCRIPT = "experiments/seed/tools/node_info.py"
# C5 (owner, 2026-10-15): the clients' --run-id (OD-10) and pinned container hostnames
# (OD-11) start with campaign manifest_version 11, the server campaign; v10 renders stay
# byte-identical.
EVIDENCE_MANIFEST_VERSION = 11
_UTC_STAMP_RE = re.compile(r"^\d{8}T\d{6}Z$")
_TIMEOUT_FIRST_RE = re.compile(r"timeout (\d+) (PYTHONPATH=\S+) ")
# arm -> (calibration_id, FROZEN.md): the only record a comparison run of that arm loads.
# F-02: record identity is a parameter: the campaign manifest's arms name the calibration
# record of every PoW arm and the VDF reference (no record id is written in the code).
# Hostname salt of the pow_pilot environment probe (experiments/scripts/pow_pilot/
# environment.py HOSTNAME_SALT): a record, a calibration check and a run name the host by
# the same salted hash.
HOST_FINGERPRINT_SALT = b"pow-environment/v1|"
HOST_FINGERPRINT_SOURCE = "socket.gethostname"


def host_fingerprint(hostname=None) -> str:
    """sha256 of the salt and this host's name (or ``hostname``), as pow_pilot records it."""
    name = socket.gethostname() if hostname is None else hostname
    return hashlib.sha256(HOST_FINGERPRINT_SALT + name.encode("utf-8")).hexdigest()


def campaign_record(campaign, arm) -> tuple:
    """(calibration id, FROZEN.md registry, record path) of a PoW arm in the manifest."""
    spec = (campaign.get("arms") or {}).get(arm)
    if arm == ARM_VDF or not isinstance(spec, dict):
        raise ArmConfigError(f"the campaign manifest names no calibration record for arm {arm!r}")
    return spec["calibration_id"], spec["frozen_md"], spec["record_path"]


def record_made_elsewhere(path, label):
    """F-02 (render): refuse a record or reference that names the host it was made on when
    that host is not this one. One without a host, and a missing file, are refused by the
    calibration binding (calibration_binding.py), before sudo and in the validator."""
    try:
        with open(path) as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        return
    except (OSError, ValueError) as exc:
        raise ArmConfigError(f"cannot read {label}: {exc}") from exc
    measurement = doc.get("measurement") if isinstance(doc, dict) else None
    made_on = (measurement or {}).get("host_fingerprint") if isinstance(measurement, dict) \
        else None
    if made_on is None and isinstance(doc, dict):
        made_on = doc.get("host_fingerprint")
    this = host_fingerprint()
    if made_on is not None and made_on != this:
        raise ArmConfigError(f"{label} was made on another host ({made_on}); this host is "
                             f"{this}: calibrate on this host first (F-02)")


# D-7: the host library directory, bind-mounted read-only where the Equi-X backend's
# default path resolves inside a node (it runs as root, so ~/.local does not exist there).
EQUIX_HOST_LIB_REL = os.path.join(".local", "opt", "equix", "lib")
EQUIX_LIB_MOUNT = "/opt/equix/lib"
EQUIX_LIB_NAME = "libequix.so"


@dataclass(frozen=True)
class ComparisonConfig:
    k: int
    attacker_workers: int
    solver_workers: int
    attacker_cores: str
    run_stamp: str
    git: dict
    params_sha256: str
    record: Optional[dict] = None
    equix: Optional[dict] = None
    campaign: Optional[dict] = None
    master_key_sha256: Optional[str] = None     # C5 (MH-15): the key that mints the tokens
    level: Optional[dict] = None                # C2: a time-bounded run's (time_bounded_level)

    @property
    def backend_options(self):
        """``--backend-option`` pairs for the PoW server and clients."""
        if self.equix is not None:
            return (("hashx_mode", self.equix["hashx_mode"]),)
        return ()


def _sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def latest_frozen_row(text, calibration_id):
    """The last row of ``calibration_id`` in a FROZEN.md table, as {column: value}
    (backticks stripped), or None. Each table's own header names its columns."""
    header, found = None, None
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip().strip("`") for c in line.strip("|").split("|")]
        if cells and cells[0] == "calibration_id":
            header = cells
            continue
        if header is None or set(line) <= set("|-: "):
            continue
        row = dict(zip(header, cells))
        if row.get("calibration_id") == calibration_id:
            found = row
    return found


def frozen_record(arm, record_rel, repo_root, campaign=None) -> dict:
    """Refuses unless ``record_rel`` is the frozen row of its arm's FROZEN.md: the
    calibration id the campaign manifest names (F-02), the latest row ``frozen``, the same
    path and sha256."""
    if campaign is None:
        campaign = load_campaign_manifest(repo_root)
    try:
        cid, frozen_md, _path = campaign_record(campaign, arm)
    except (ArmConfigError, KeyError) as exc:
        raise ArmConfigError(f"comparison mode has no frozen record for arm {arm!r}: "
                             f"{exc}") from exc
    path = os.path.join(repo_root, record_rel)
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        record_id = json.loads(raw).get("calibration_id")
    except (OSError, ValueError, AttributeError) as exc:
        raise ArmConfigError(f"cannot read the calibration record {record_rel}: {exc}") from exc
    if record_id != cid:
        raise ArmConfigError(f"comparison mode loads only the frozen record {cid} for arm "
                             f"{arm} (arms.{arm}.calibration_id of the campaign manifest), "
                             f"got {record_id!r} ({record_rel})")
    try:
        with open(os.path.join(repo_root, frozen_md), "rb") as fh:
            frozen_raw = fh.read()
    except OSError as exc:
        raise ArmConfigError(f"cannot read {frozen_md}: {exc}") from exc
    row = latest_frozen_row(frozen_raw.decode("utf-8"), cid)
    if row is None or row.get("status") != "frozen":
        raise ArmConfigError(f"{cid} is not frozen in {frozen_md} "
                             f"(latest status {row and row.get('status')!r})")
    if os.path.normpath(row.get("record_path", "")) != os.path.normpath(record_rel):
        raise ArmConfigError(f"{record_rel} is not the frozen record path of {cid} "
                             f"({row.get('record_path')!r} in {frozen_md})")
    digest = hashlib.sha256(raw).hexdigest()
    payload = json.loads(raw).get("backend_payload") or {}
    if row.get("record_sha256") != digest:
        raise ArmConfigError(f"the sha256 of {record_rel} ({digest}) differs from its "
                             f"frozen row in {frozen_md} ({row.get('record_sha256')})")
    return {"calibration_id": cid, "record_path": record_rel, "sha256": digest,
            "frozen_md": frozen_md, "frozen_md_sha256": hashlib.sha256(frozen_raw).hexdigest(),
            "backend_payload": payload}


def equix_preflight(record, *, home=None) -> dict:
    """D-7: the host libequix.so must be the frozen record's library (sha256), and the
    HashX mode is the record's own ``runtime.hashx_mode``, never a default."""
    payload = record["backend_payload"]
    try:
        want = payload["library"]["so_sha256"]
        mode = payload["runtime"]["hashx_mode"]
    except (KeyError, TypeError) as exc:
        raise ArmConfigError(f"{record['record_path']} lacks library.so_sha256 or "
                             f"runtime.hashx_mode") from exc
    host_dir = os.path.join(home if home is not None else os.path.expanduser("~"),
                            EQUIX_HOST_LIB_REL)
    lib = os.path.join(host_dir, EQUIX_LIB_NAME)
    try:
        got = _sha256_file(lib)
    except OSError as exc:
        raise ArmConfigError(f"the Equi-X arm needs {lib} ({exc.strerror})") from exc
    if got != want:
        raise ArmConfigError(f"{lib} has sha256 {got}; the frozen record "
                             f"{record['calibration_id']} needs {want}")
    return {"hashx_mode": mode, "so_sha256": got, "host_dir": host_dir,
            "mount": EQUIX_LIB_MOUNT}


def _git(repo_root, *args):
    try:
        r = subprocess.run(["git", "-C", repo_root, "--no-optional-locks", *args],
                           capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


# D5 (owner, 2026-10-15): the recalibration anchor names the foundation commit, the reviewed
# code base. Read here with the standard library alone and with
# validate_record.read_recalibration_anchor's checks: the render records it (git_provenance)
# under the SEED python, and calibration_binding checks a run's commit against it.
ANCHOR_FILE = "docs/POW/recalibration-anchor.json"
ANCHOR_SCHEMA_FAMILY = "pow-recalibration-anchor"
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")


def read_foundation(repo_root):
    """(foundation_commit, None) of the anchor file in ``repo_root``'s working tree, or
    (None, reason): missing, malformed or still the placeholder null."""
    path = os.path.join(repo_root, ANCHOR_FILE)
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        return None, f"{ANCHOR_FILE} is unreadable ({exc})"
    if not isinstance(doc, dict) or doc.get("schema_family") != ANCHOR_SCHEMA_FAMILY \
            or doc.get("schema_version") != 1 or "foundation_commit" not in doc:
        return None, f"{ANCHOR_FILE} is not a {ANCHOR_SCHEMA_FAMILY} document of schema 1"
    value = doc["foundation_commit"]
    if value is None:
        return None, f"{ANCHOR_FILE} names no foundation commit (the placeholder null)"
    if not isinstance(value, str) or not _HEX40_RE.match(value):
        return None, f"{ANCHOR_FILE}: foundation_commit {value!r} is not 40 lowercase hex"
    return value, None


def git_provenance(repo_root) -> dict:
    """HEAD, branch and the dirty flag (any `git status --porcelain` line, untracked
    files included; ignored files excluded), and (D5) the foundation commit the checkout's
    anchor names. Refuses outside a git checkout."""
    head = _git(repo_root, "rev-parse", "HEAD")
    status = _git(repo_root, "status", "--porcelain=v1")
    if head is None or status is None:
        raise ArmConfigError(f"comparison mode needs a git checkout at {repo_root}")
    branch = _git(repo_root, "symbolic-ref", "--short", "-q", "HEAD")
    return {"head": head.decode().strip(),
            "branch": (branch.decode().strip() or None) if branch is not None else None,
            "dirty": bool(status.strip()),
            "status_sha256": hashlib.sha256(status).hexdigest(),
            "foundation": read_foundation(repo_root)[0]}


# CAL-5 (owner, 2026-10-19): the git state a comparison render records (run_manifest.txt) and
# run_comparison.sh records again after teardown, with GIT_AFTER_TEARDOWN appended to each key:
# HEAD and the porcelain (its sha256 and the dirty flag it gives). The branch is cosmetic.
GIT_STATE_FIELDS = {"git_head": "head", "git_dirty": "dirty", "git_status_sha256": "status_sha256"}
GIT_STATE_KEYS = tuple(GIT_STATE_FIELDS)
GIT_AFTER_TEARDOWN = "_after_teardown"


def git_state_items(git, suffix="") -> list:
    """CAL-5: the run_manifest.txt items of git_provenance's HEAD and porcelain, each key with
    ``suffix`` (GIT_AFTER_TEARDOWN in the driver's second record)."""
    return [(key + suffix, git[field]) for key, field in GIT_STATE_FIELDS.items()]


def git_state_problems(manifest) -> list:
    """CAL-5: every difference between the git state a run or calibration check recorded at
    the render and after teardown (``manifest``: its run_manifest.txt values), a missing
    record included; [] when the run ended on the tree it started with."""
    out = []
    for key in GIT_STATE_KEYS:
        before, after = manifest.get(key), manifest.get(key + GIT_AFTER_TEARDOWN)
        if after is None:
            out.append(f"{key}{GIT_AFTER_TEARDOWN} not recorded (the render recorded "
                       f"{before!r})")
        elif after != before:
            out.append(f"{key} {before!r} at the render, {after!r} after teardown")
    return out


def _env_int(environ, name):
    raw = environ.get(name)
    if raw in (None, ""):
        return None
    try:
        return int(raw)
    except ValueError as exc:
        raise ArmConfigError(f"{name} must be an integer, got {raw!r}") from exc


def comparison_config_from_env(environ, cfg, *, base_t, attacker_abandon, shutdown_after,
                               repo_root, now=None) -> ComparisonConfig:
    """The comparison contract for one attack render (only with ``cfg.comparison``). C2: under
    a schema-7 campaign manifest a run is time-bounded at a T level (time_bounded_level), whose
    T replaces the count-based base_t 5000 (D-10); the schema-6 path is unchanged."""
    time_bounded = _time_bounded_checkout(repo_root)
    if not time_bounded and base_t != COMPARISON_BASE_T:
        raise ArmConfigError(f"comparison mode runs base_t {COMPARISON_BASE_T} only (D-10), "
                             f"got BASE_T={base_t}")
    if shutdown_after:
        raise ArmConfigError("SHUTDOWN_AFTER is not used in comparison mode: the driver "
                             "ends the run once every client exited (D-11)")
    if attacker_abandon:
        raise ArmConfigError("comparison mode needs solving attackers: set "
                             "ATTACKER_ABANDON=false")
    k = _env_int(environ, "ATTACKER_K")
    campaign = load_campaign_manifest(repo_root)
    allowed = campaign["workers"]["attacker_k_allowed"]
    if k not in allowed:
        shown = k if k is not None else repr(environ.get("ATTACKER_K"))
        raise ArmConfigError(f"ATTACKER_K: k={shown} is not supported: comparison mode needs "
                             f"ATTACKER_K in the campaign manifest's attacker_k_allowed "
                             f"({', '.join(map(str, allowed))}), each with attacker cpus in "
                             f"its cpu_map (OD-1)")
    # D-1: VDF parallelism is k processes; PoW parallelism is k workers in one process.
    workers, solver = (k, 1) if cfg.arm == ARM_VDF else (1, k)
    for name, want in (("ATTACKER_WORKERS", workers), ("ATTACKER_SOLVER_WORKERS", solver)):
        got = _env_int(environ, name)
        if got is not None and got != want:
            raise ArmConfigError(f"{name}={got} contradicts ATTACKER_K={k} on the {cfg.arm} "
                                 f"arm (D-1: {name} must be {want} or unset)")
    # the calibration check (CALCHECK=1) runs no server or client: it has no level
    level = time_bounded_level(environ, cfg, campaign, k, repo_root) \
        if time_bounded and environ.get("CALCHECK") != "1" else None
    stamp = environ.get("RUN_STAMP")
    if stamp is None:
        stamp = (now or datetime.datetime.now(datetime.timezone.utc)).strftime(
            "%Y%m%dT%H%M%SZ")
    if not _UTC_STAMP_RE.match(stamp):
        raise ArmConfigError(f"RUN_STAMP must be a UTC stamp YYYYmmddTHHMMSSZ in comparison "
                             f"mode, got {stamp!r}")
    if not os.path.isfile(os.path.join(repo_root, MASTER_KEY_REL)):
        raise ArmConfigError(f"comparison mode is stateless and needs {MASTER_KEY_REL}")
    if "RUN_LABEL" in environ:
        raise ArmConfigError("RUN_LABEL is not used in comparison mode (campaign manifest, "
                             "F-01): label a batch with EXPERIMENT")
    record = equix = None
    if cfg.arm != ARM_VDF:
        record = frozen_record(cfg.arm, cfg.pow_calibration_file, repo_root, campaign)
        record_made_elsewhere(os.path.join(repo_root, cfg.pow_calibration_file),
                              f"arms.{cfg.arm}: the calibration record {record['calibration_id']}")
    vdf = campaign["arms"][ARM_VDF]
    record_made_elsewhere(os.path.join(repo_root, vdf["reference_path"]),
                          f"arms.vdf: the VDF reference {vdf['reference_id']}")
    if cfg.arm == ARM_EQUIX:
        equix = equix_preflight(record, home=environ.get("HOME"))
    return ComparisonConfig(k=k, attacker_workers=workers, solver_workers=solver,
                            attacker_cores=campaign_all_attacker_cpus(campaign, k),
                            run_stamp=stamp,
                            git=git_provenance(repo_root),
                            params_sha256=_sha256_file(os.path.join(repo_root, PARAMS_REL)),
                            record=record, equix=equix, campaign=campaign,
                            master_key_sha256=_sha256_file(
                                os.path.join(repo_root, MASTER_KEY_REL)), level=level)


def comparison_run_dir_rel(arm, *, experiment, selector_mode, run_name, results_class,
                           defense=DEFENSE_ON, layout=None, campaign=None) -> str:
    """The repository-relative run directory of a comparison run (S-2). run_comparison.sh
    builds the same path (scripts/lib/results_layout.sh) and checks it against the render's
    output/.scenario. A VDF run lies under its results class; a defense-off run of the VDF
    arm (D-A3) lives in its own <selector_mode>-defense-off directory; a PoW run lies under
    its server's own results root, in the batch's folder
    pow-<arm>/seed-comparison/<experiment>/ (OD-12), and a PoW arm's defense-off baseline
    (``campaign`` of schema 7, C2) in its defense-off/ directory there. ``layout`` is the
    loaded results_layout module (default: this checkout's)."""
    pow_off = defense == DEFENSE_OFF and arm != ARM_VDF
    if defense not in DEFENSES or (pow_off and not time_bounded_campaign(campaign)):
        raise ArmConfigError(f"no run directory for arm {arm!r} with defense {defense!r}")
    suffix = DEFENSE_OFF_DIR_SUFFIX if defense == DEFENSE_OFF else ""
    layout = layout if layout is not None else results_layout(None)
    try:
        if arm in POW_RESULTS_ROOTS:
            return (f"{POW_RESULTS_ROOTS[arm]}/{COMPARISON_EXPERIMENT}/"
                    f"{layout.check_name(experiment, 'experiment')}/"
                    f"{POW_DEFENSE_OFF_DIR + '/' if pow_off else ''}"
                    f"{layout.check_run_name(run_name)}")
        return layout.run_dir(results_class, experiment, f"{selector_mode}{suffix}", run_name)
    except ValueError as exc:
        raise ArmConfigError(str(exc)) from exc


def comparison_arm_config(cfg, comp) -> ArmConfig:
    """``cfg`` with the attacker solver workers that ``comp`` derived from k."""
    return dataclasses.replace(cfg, attacker_solver_workers=comp.solver_workers)


def comparison_server_args(cfg, *, results_dir, run_name) -> str:
    """Flags appended to the frozen server command (VDF-only ones are stripped again
    for a PoW arm by ``pow_server_command``)."""
    return (f"--logs-dir {results_dir}/server_logs --run-id {run_name} "
            f"--verdict-evidence run-local ")


def stoppable_server_command(command, *, mount, ctrl) -> str:
    """Runs the server in the background of a subshell that waits on the FIFO
    ``<ctrl>/server.stop``; a write to it sends SIGTERM to the server, whose exit
    status is then written to ``<ctrl>/server.exit``. The CPUs the server process may run
    on (its ``Cpus_allowed_list``) are recorded in ``<ctrl>/server.affinity`` (F-18)."""
    prefix = f"cd {mount} && "
    if not command.startswith(prefix):
        raise ArmConfigError("not a server command of this topology")
    body = command[len(prefix):]
    return (f"( cd {mount} || exit 97; {body} & SP=$!; echo $SP > {ctrl}/server.pid; "
            f"grep Cpus_allowed_list /proc/$SP/status > {ctrl}/server.affinity 2>&1; "
            f"read _ < {ctrl}/server.stop; kill -TERM $SP 2>/dev/null; wait $SP; "
            f"echo $? > {ctrl}/server.exit )")


def comparison_client_command(command, *, ctrl, name) -> str:
    """The client command with the environment before ``timeout`` (``timeout`` cannot
    run an assignment) and its exit status written to ``<ctrl>/<name>.exit``."""
    command = _TIMEOUT_FIRST_RE.sub(r"\2 timeout \1 ", command)
    return f"( {command}; echo $? > {ctrl}/{name}.exit )"


def node_info_command(*, mount, results_dir, name, route_to=None) -> str:
    """Node facts read inside the node (interpreter, pycryptodome, OpenSSL, CPU, cgroup,
    hostname, IPv4 addresses), run before the node's server or clients. ``route_to`` (C5,
    E11): a client node also records its source address toward the server."""
    out = f"{results_dir}/nodes/{name}"
    route = f" --route-to {route_to}" if route_to is not None else ""
    return (f"mkdir -p {results_dir}/nodes && cd {mount} && "
            f"python3 {mount}/{NODE_INFO_SCRIPT} {name}{route} > {out}.json 2> {out}.err")


def comparison_manifest_items(cfg, comp, *, run_name, run_dir_rel, expected_clients,
                              clients=()) -> list:
    """run_manifest.txt entries added in comparison mode. ``clients`` are the (process, host,
    seed) of every client of the render (C2: campaign_host_items)."""
    cores = campaign_pinned_cores(comp.campaign)
    items = [("comparison_schema", COMPARISON_SCHEMA), ("run_id", run_name),
             ("attacker_k", comp.k), ("attacker_cores", comp.attacker_cores),
             ("server_core", cores["server_core"]), ("shared_core", cores["shared_core"]),
             ("expected_clients", ",".join(expected_clients)),
             ("params_sha256", comp.params_sha256),
             *git_state_items(comp.git), ("git_branch", comp.git["branch"]),
             ("foundation_commit", comp.git["foundation"]),
             ("pycryptodome_pin", COMPARISON_PYCRYPTODOME),
             ("logs_dir", f"{run_dir_rel}/server_logs"), ("ctrl_dir", f"{run_dir_rel}/ctrl"),
             ("verdict_evidence", "run-local" if cfg.arm == ARM_VDF else "pow-legacy"),
             ("defense", cfg.defense)]
    if comp.master_key_sha256 is not None:
        items.append(("master_key_sha256", comp.master_key_sha256))
    if comp.record is not None:
        items += [("pow_calibration_id", comp.record["calibration_id"]),
                  ("pow_frozen_md", comp.record["frozen_md"]),
                  ("pow_frozen_md_sha256", comp.record["frozen_md_sha256"])]
    if comp.equix is not None:
        items += [("hashx_mode", comp.equix["hashx_mode"]),
                  ("libequix_sha256", comp.equix["so_sha256"]),
                  ("libequix_host_dir", comp.equix["host_dir"]),
                  ("libequix_mount", comp.equix["mount"])]
    if comp.campaign is not None:
        items += campaign_identity_items(comp.campaign)
        items += campaign_host_items(comp.campaign, comp.k, clients)
    return items


# --- T levels (W4; overrides 2, 5 and 6) ---------------------------------------------------
#
# Mechanics only: C2 wires them into schema 7 (the owner's B1/C2 split). The levels are
# measured, never typed: L0 is the base T 10000 (owner, 2026-11-10; 5000 before); L1, L2 and
# L3 are the T at which the fastest evaluator measured on the campaign host (c_ref, seconds per
# squaring) evaluates in 5, 10 and 20 s, rounded half up. A measurement record (C1's report)
# gives c_ref, the clients' own c_client and the L2 equal-time point; every run records both
# per-squaring times.

T_LEVELS = ("L0", "L1", "L2", "L3")
# owner decision 1 (2026-11-10): the VDF base T is 10000; COMPARISON_BASE_T (schema 6) stays 5000
T_LEVEL_L0_T = 10000
T_LEVEL_TARGETS_S = {"L1": 5, "L2": 10, "L3": 20}
# The servers' hard base-T limit, src/dos/detection_server.py MAX_BASE_T, spelled out: this
# module imports nothing from the repository (a test pins the two equal).
MAX_BASE_T = 50_000_000
T_LEVEL_RECORD_SCHEMA = "seed-t-level-record"
T_LEVEL_RECORD_SCHEMA_VERSION = 1
T_LEVEL_RECORD_KEYS = ("schema", "schema_version", "record_id", "host_fingerprint",
                       "measured_utc", "c_ref_s_per_squaring", "c_ref_evaluator",
                       "c_client_s_per_squaring", "c_client_evaluator", "equal_time")
# owner decision 2 (2026-11-03): an optional key, stored by a record measured on a host without
# a cpufreq sysfs interface, so that a bound run can match it (validate_seed_run.py, V-3 and
# T_LEVEL_RECORD_HOST); apptainer_backend.NOT_EXPOSED spelled out (a test pins the two equal)
T_LEVEL_RECORD_OPTIONAL_KEYS = ("host_cpufreq", "in_node_record", "clock_regime")
# owner decision D (2026-11-05, IN_NODE_PROVENANCE): the run's in-node record, pinned by the report
T_LEVEL_TOOL = "experiments/scripts/pow_equix/cores_vs_time.py"
CPUFREQ_NOT_EXPOSED = "not exposed by host"
HOST_CPUFREQ_KEYS = ("governor", "boost", "interface")
EQUAL_TIME_KEYS = ("level", "t", "vdf_eval_mean_s", "vdf_eval_n", "pow")
EQUAL_TIME_POW_ARMS = ("hashcash", ARM_EQUIX)
# D4: the L2 equal-time point. Each PoW arm's mean solve time at W = T_L2 lies within 3 %
# (EQT-1's bound) of the client's mean VDF eval at T_L2, from at least 20 VDF evals and 30 PoW
# samples (PLAN W4).
# Owner decision B2 (a) (2026-11-11): the L2 equal-time result is reported information (value,
# tolerance, pass/fail), not a refusal: L1-L3 are allowed whether it passes or fails. The
# owner's rationale: per the job-592 decision, the arms only need a common starting point at L0;
# the campaign's purpose is that PoW parallelizes and the VDF does not, not time equality per
# level. Before this decision a failed gate refused every level above L0 (level_refusal) and
# voided such a run (validate_seed_run.py, T_LEVEL_GATE). What stays: the gate is computed from
# the record as before, every run records it (t_level_manifest_items), and the validator still
# voids a run whose manifest does not say what its record's gate says.
EQUAL_TIME_LEVEL = "L2"
EQUAL_TIME_TOLERANCE = Fraction(3, 100)
EQUAL_TIME_MIN_VDF_N = 20
EQUAL_TIME_MIN_POW_N = 30
L0_ATTACKER_K_ALLOWED = (1, 2, 4)           # override 2: k = 8 only at L1-L3
_DECIMAL_RE = re.compile(r"^-?\d+(\.\d+)?$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _positive_decimal(doc, key, where) -> Fraction:
    value = doc.get(key)
    if not isinstance(value, str) or not _DECIMAL_RE.match(value):
        raise ArmConfigError(f"{where}: {key} must be a decimal string, got {value!r}")
    if Fraction(value) <= 0:
        raise ArmConfigError(f"{where}: {key} must be positive, got {value!r}")
    return Fraction(value)


# Fix round 2 (R1R-1, owner 2026-11-04): in_node passes the host's host_cpufreq_identity to the
# measured command (``--env``, so no comma in the value), and cores_vs_time refuses to write a
# record when its own identity (the container's /sys) differs from the host's
HOST_CPUFREQ_ENV = "SEED_HOST_CPUFREQ"
HOST_CPUFREQ_FIELDS = ("governor", "boost", "interface")


def host_cpufreq_text(identity):
    """The HOST_CPUFREQ_ENV value of a host_cpufreq_identity: "none" (a host with cpufreq),
    else its fields joined by ";"."""
    if identity is None:
        return "none"
    return ";".join(str(identity.get(k)) for k in HOST_CPUFREQ_FIELDS)


def host_cpufreq_identity(sys_root="/sys"):
    """Owner decision 2: the host_cpufreq a T-level record stores, or None. It is stored only on
    a host without a cpufreq sysfs interface (no cpu*/cpufreq, cpufreq/boost or cpufreq/policy*
    under <sys_root>/devices/system/cpu, which must list cpus), the same test as
    apptainer_backend.cpufreq_interface_absent (a test pins the two equal)."""
    base = os.path.join(sys_root, "devices", "system", "cpu")
    try:
        names = os.listdir(base)
    except OSError:
        return None
    cpus = [n for n in names if re.fullmatch(r"cpu\d+", n)]
    if not cpus or any(os.path.isdir(os.path.join(base, n, "cpufreq")) for n in cpus):
        return None
    top = os.path.join(base, "cpufreq")
    if os.path.exists(os.path.join(top, "boost")) or (
            os.path.isdir(top) and any(n.startswith("policy") for n in os.listdir(top))):
        return None
    return {"governor": CPUFREQ_NOT_EXPOSED, "boost": CPUFREQ_NOT_EXPOSED, "interface": "absent"}


def _positive_int(value) -> bool:
    return type(value) is int and value >= 1


def read_t_level_record(path, *, require_in_node=False) -> dict:
    """The T-level measurement record at ``path`` (seed-t-level-record v1), with the sha256 of its
    bytes under ``"_sha256"``. Refuses a missing, malformed, unknown or incomplete record, and a
    c_ref slower than c_client (c_ref is the fastest evaluator's). Owner decision D: a record
    that pins its run's in-node record (``in_node_record``) is refused unless that file (beside
    the record, else its source path) has the pinned sha256 and passes
    in_node.provenance_problems (every refusal of in_node; the label, command and cpus are the
    run's); ``require_in_node`` refuses a record without one."""
    where = f"the T-level record {path}"
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        doc = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except (OSError, ValueError) as exc:
        raise ArmConfigError(f"cannot read {where}: {exc}") from exc
    if not isinstance(doc, dict):
        raise ArmConfigError(f"{where} is not a JSON object")
    missing = [k for k in T_LEVEL_RECORD_KEYS if k not in doc]
    if missing:
        raise ArmConfigError(f"{where} lacks {missing}")
    unknown = sorted(set(doc) - set(T_LEVEL_RECORD_KEYS) - set(T_LEVEL_RECORD_OPTIONAL_KEYS))
    if unknown:
        raise ArmConfigError(f"{where} has unknown keys {unknown}")
    if doc["schema"] != T_LEVEL_RECORD_SCHEMA or type(doc["schema_version"]) is not int \
            or doc["schema_version"] != T_LEVEL_RECORD_SCHEMA_VERSION:
        raise ArmConfigError(f"{where} is {doc['schema']!r} schema_version "
                             f"{doc['schema_version']!r}; this code reads "
                             f"{T_LEVEL_RECORD_SCHEMA!r} schema_version "
                             f"{T_LEVEL_RECORD_SCHEMA_VERSION}")
    if not isinstance(doc["record_id"], str) or not doc["record_id"]:
        raise ArmConfigError(f"{where}: record_id must be a non-empty string")
    if "host_cpufreq" in doc and doc["host_cpufreq"] != {
            "governor": CPUFREQ_NOT_EXPOSED, "boost": CPUFREQ_NOT_EXPOSED, "interface": "absent"}:
        raise ArmConfigError(f"{where}: host_cpufreq, when stored, must be "
                             f"{{governor, boost: {CPUFREQ_NOT_EXPOSED!r}, interface: 'absent'}} "
                             f"(owner decision 2), got {doc['host_cpufreq']!r}")
    if not isinstance(doc["host_fingerprint"], str) or not _HEX64_RE.match(doc["host_fingerprint"]):
        raise ArmConfigError(f"{where}: host_fingerprint must be 64 lowercase hex digits")
    if not isinstance(doc["measured_utc"], str) or not _UTC_STAMP_RE.match(doc["measured_utc"]):
        raise ArmConfigError(f"{where}: measured_utc must be a UTC stamp YYYYmmddTHHMMSSZ")
    c_ref = _positive_decimal(doc, "c_ref_s_per_squaring", where)
    c_client = _positive_decimal(doc, "c_client_s_per_squaring", where)
    if c_ref > c_client:
        raise ArmConfigError(f"{where}: c_ref_s_per_squaring must be the fastest evaluator's "
                             f"(<= c_client_s_per_squaring)")
    for key in ("c_ref_evaluator", "c_client_evaluator"):
        if not isinstance(doc[key], str) or not doc[key]:
            raise ArmConfigError(f"{where}: {key} must be a non-empty string")
    point = doc["equal_time"]
    if not isinstance(point, dict) or set(point) != set(EQUAL_TIME_KEYS):
        raise ArmConfigError(f"{where}: equal_time must have exactly {list(EQUAL_TIME_KEYS)}")
    if not isinstance(point["level"], str) or not _positive_int(point["t"]) \
            or not _positive_int(point["vdf_eval_n"]):
        raise ArmConfigError(f"{where}: equal_time.level must be a string, t and vdf_eval_n "
                             f"positive integers")
    _positive_decimal(point, "vdf_eval_mean_s", f"{where}: equal_time")
    pow_points = point["pow"]
    if not isinstance(pow_points, dict) or not pow_points \
            or not set(pow_points) <= set(EQUAL_TIME_POW_ARMS):
        raise ArmConfigError(f"{where}: equal_time.pow must map some of {EQUAL_TIME_POW_ARMS} "
                             f"to their samples")
    for arm, sample in pow_points.items():
        if not isinstance(sample, dict) or set(sample) != {"mean_s", "n"} \
                or not _positive_int(sample["n"]):
            raise ArmConfigError(f"{where}: equal_time.pow.{arm} must be {{mean_s, n}}, n a "
                                 f"positive integer")
        _positive_decimal(sample, "mean_s", f"{where}: equal_time.pow.{arm}")
    block = doc.get("in_node_record")
    if block is None:
        if require_in_node:
            raise ArmConfigError(f"{where} pins no in-node record: the T levels are measured "
                                 f"inside vdf-server-tb through in_node.py (owner decision D)")
    else:
        problems = _in_node_block_problems(block, path, doc["record_id"])
        if problems:
            raise ArmConfigError(f"{where}: its in-node record: " + "; ".join(problems))
    doc["_sha256"] = hashlib.sha256(raw).hexdigest()
    return doc


def _in_node_block_problems(block, path, record_id):
    """Owner decision D: the problems of a T-level record's in-node pin (in_node.block_problems,
    imported on use: only a record that pins one needs the calibration tools)."""
    import sys
    calibration = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "calibration")
    if calibration not in sys.path:
        sys.path.insert(0, calibration)
    import in_node
    if not isinstance(block, dict):
        return [f"in_node_record {block!r} is not an object"]
    prefix = "t-level-"
    run_id = record_id[len(prefix):] if record_id.startswith(prefix) else None
    return in_node.block_problems(block, os.path.dirname(os.path.abspath(path)),
                                  tool=T_LEVEL_TOOL, run_id=run_id)


def derive_t_levels(record) -> dict:
    """{"L0": T_LEVEL_L0_T, "L1": ..., "L2": ..., "L3": ...}: each level above L0 is its target
    time over c_ref, rounded half up in exact arithmetic. Refuses levels that do not increase
    strictly or that exceed MAX_BASE_T (the servers would refuse them)."""
    c_ref = Fraction(record["c_ref_s_per_squaring"])
    levels = {T_LEVELS[0]: T_LEVEL_L0_T}
    for name, target in T_LEVEL_TARGETS_S.items():
        levels[name] = math.floor(Fraction(target) / c_ref + Fraction(1, 2))
    values = [levels[name] for name in T_LEVELS]
    if any(later <= earlier for earlier, later in zip(values, values[1:])):
        raise ArmConfigError(f"the T levels {levels} from c_ref {record['c_ref_s_per_squaring']} "
                             f"are not strictly increasing")
    if values[-1] > MAX_BASE_T:
        raise ArmConfigError(f"the T levels {levels} from c_ref {record['c_ref_s_per_squaring']} "
                             f"exceed MAX_BASE_T ({MAX_BASE_T})")
    return levels


def equal_time_gate(record, levels, tolerance=EQUAL_TIME_TOLERANCE) -> dict:
    """The L2 equal-time gate of a record: its point is at the derived L2 T, from enough samples,
    and every PoW arm's mean is within ``tolerance`` of the VDF eval mean (relative error)."""
    point = record["equal_time"]
    problems = []
    if point["level"] != EQUAL_TIME_LEVEL:
        problems.append(f"equal_time.level is {point['level']!r}, not {EQUAL_TIME_LEVEL}")
    if point["t"] != levels[EQUAL_TIME_LEVEL]:
        problems.append(f"equal_time.t {point['t']} is not the derived L2 T "
                        f"{levels[EQUAL_TIME_LEVEL]}")
    if point["vdf_eval_n"] < EQUAL_TIME_MIN_VDF_N:
        problems.append(f"equal_time.vdf_eval_n {point['vdf_eval_n']} < {EQUAL_TIME_MIN_VDF_N}")
    vdf = Fraction(point["vdf_eval_mean_s"])
    errors = {}
    for arm, sample in sorted(point["pow"].items()):
        errors[arm] = abs(Fraction(sample["mean_s"]) - vdf) / vdf
        if sample["n"] < EQUAL_TIME_MIN_POW_N:
            problems.append(f"equal_time.pow.{arm}.n {sample['n']} < {EQUAL_TIME_MIN_POW_N}")
        if errors[arm] > tolerance:
            problems.append(f"{arm}: |PoW - VDF| / VDF = {float(errors[arm]):.6f} > "
                            f"{float(tolerance):.6f}")
    return {"level": EQUAL_TIME_LEVEL, "t": point["t"], "tolerance": f"{float(tolerance):.6f}",
            "relative_errors": {arm: f"{float(e):.6f}" for arm, e in errors.items()},
            "max_relative_error": f"{float(max(errors.values())):.6f}",
            "passed": not problems, "problems": problems}


def level_refusal(level, gate) -> Optional[str]:
    """None when a run may use ``level``; else why not: the level is not one of T_LEVELS.
    Owner decision B2 (a) (2026-11-11): the L2 equal-time ``gate`` refuses no level; its
    result is reported (equal_time_information)."""
    if level not in T_LEVELS:
        return f"unknown level {level!r} (the levels are {', '.join(T_LEVELS)})"
    return None


def equal_time_information(gate) -> dict:
    """Owner decision B2 (a): the L2 equal-time result as reported information: the value
    (every arm's relative error and the largest), the tolerance and pass/fail, with the gate's
    own problems when it fails."""
    return {"level": gate["level"], "t": gate["t"], "tolerance": gate["tolerance"],
            "relative_errors": dict(gate["relative_errors"]),
            "max_relative_error": gate["max_relative_error"],
            "passed": gate["passed"], "problems": list(gate["problems"])}


def check_level_k_sets(k_sets) -> None:
    """Override 2: one attacker k set per level, each of distinct positive integers; k = 8 only
    at L1-L3 (L0 allows 1, 2 and 4)."""
    if not isinstance(k_sets, dict) or set(k_sets) != set(T_LEVELS):
        raise ArmConfigError(f"the attacker k sets must name exactly the levels {T_LEVELS}, "
                             f"got {k_sets!r}")
    for level, ks in k_sets.items():
        if not isinstance(ks, list) or not ks or any(type(k) is not int or k < 1 for k in ks) \
                or len(set(ks)) != len(ks):
            raise ArmConfigError(f"the attacker k set of {level} must be distinct positive "
                                 f"integers, got {ks!r}")
    if any(k not in L0_ATTACKER_K_ALLOWED for k in k_sets[T_LEVELS[0]]):
        raise ArmConfigError(f"k = 8 only at L1-L3 (override 2): L0 allows "
                             f"{list(L0_ATTACKER_K_ALLOWED)}, got {k_sets[T_LEVELS[0]]!r}")


def solve_timeout_for_level(timeouts, level) -> float:
    """The clients' solve timeout at ``level`` from a per-level map: all four levels, each a
    positive finite number of seconds."""
    if not isinstance(timeouts, dict) or set(timeouts) != set(T_LEVELS):
        raise ArmConfigError(f"the solve timeouts must name exactly the levels {T_LEVELS}, "
                             f"got {timeouts!r}")
    for name, value in timeouts.items():
        if not _number(value) or value <= 0:
            raise ArmConfigError(f"the solve timeout of {name} must be a positive number of "
                                 f"seconds, got {value!r}")
    if level not in timeouts:
        raise ArmConfigError(f"unknown level {level!r}")
    return float(timeouts[level])


def t_level_manifest_items(record, levels, level, gate) -> list:
    """run_manifest.txt entries that record a run's T level: the level and its T, every level,
    the record (id and sha256), both per-squaring times with their evaluators, and the L2
    equal-time result (pass/fail, the largest relative error and the tolerance: reported
    information, owner decision B2 (a))."""
    return [("t_level", level), ("t_level_t", levels[level]),
            ("t_levels", ",".join(str(levels[name]) for name in T_LEVELS)),
            ("t_level_record_id", record["record_id"]),
            ("t_level_record_sha256", record["_sha256"]),
            ("c_ref_s_per_squaring", record["c_ref_s_per_squaring"]),
            ("c_ref_evaluator", record["c_ref_evaluator"]),
            ("c_client_s_per_squaring", record["c_client_s_per_squaring"]),
            ("c_client_evaluator", record["c_client_evaluator"]),
            ("equal_time_gate", "pass" if gate["passed"] else "fail"),
            ("equal_time_max_relative_error", gate["max_relative_error"]),
            ("equal_time_tolerance", gate["tolerance"])]


# --- the T levels of a schema-7 campaign manifest (C2: the B1 mechanics wired) ---------------

def campaign_t_levels(campaign, repo_root, *, check_host=True) -> dict:
    """C2 (pending items 1, 3 and 11): {"record", "levels", "gate"} of the T-level record a
    schema-7 campaign manifest names (t_level_record: its path under ``repo_root`` and its
    sha256), read and checked by read_t_level_record. Refused when its sha256 is not the
    manifest's, the levels it derives are not the manifest's t_levels or, with ``check_host``,
    it was measured on another host (F-02's rule: the levels are this host's)."""
    spec = campaign["t_level_record"]
    # owner decision D: an L40 (slurm-step) campaign binds a record measured through in_node
    pinned = ((campaign.get("pinned") or {}).get("isolation_mode") or {}).get("value")
    record = read_t_level_record(os.path.join(repo_root, spec["path"]),
                                 require_in_node=pinned == "slurm-step")
    if record["_sha256"] != spec["sha256"]:
        raise ArmConfigError(f"the T-level record {spec['path']} has sha256 "
                             f"{record['_sha256']}; the campaign manifest's "
                             f"t_level_record.sha256 is {spec['sha256']}")
    levels = derive_t_levels(record)
    if levels != campaign["t_levels"]:
        raise ArmConfigError(f"the T levels {levels} that {spec['path']} derives are not the "
                             f"campaign manifest's t_levels {campaign['t_levels']}")
    if check_host and record["host_fingerprint"] != host_fingerprint():
        raise ArmConfigError(f"the T-level record {spec['path']} was measured on "
                             f"host_fingerprint {record['host_fingerprint']}; this host is "
                             f"{host_fingerprint()}: measure the levels on this host first "
                             f"(F-02)")
    if v13_campaign(campaign):
        # stage 8 (F-26): the levels are measured in the regime the campaign runs in
        want = campaign["pinned"]["clock_regime"]["value"]
        if record.get("clock_regime") != want:
            raise ArmConfigError(f"the T-level record {spec['path']} was measured in the clock "
                                 f"regime {record.get('clock_regime')!r}; the campaign manifest "
                                 f"pins {want!r} (stage 8, F-26)")
        problems = token_life_problems(campaign, record, levels)
        if problems:
            raise ArmConfigError(f"the campaign manifest's per-level timing does not fit the "
                                 f"T-level record {spec['path']} (stage 2, F-01): "
                                 + "; ".join(problems))
    return {"record": record, "levels": levels, "gate": equal_time_gate(record, levels)}


def level_timing_needs(campaign, record, levels, level) -> dict:
    """F-01, F-12 (stage 2): what ``level`` needs, in seconds (Fractions), from the record's
    c_client (the legit client's eval, seconds per squaring) and the manifest's timing_policy:
    the legit VDF client's eval + proof with the margin (vdf_s), the PoW tail with the margin
    (pow_s: pow_tail_factor x the mean solve, equal-time to the VDF eval, D-1), the token's
    guaranteed life ((ACCEPTED_EPOCH_COUNT - 1) x the epoch), and the attack window that holds
    min_challenged_legit challenged legit requests when the challenges alternate (a granted
    request, the interval, a challenged one, the interval: window_s)."""
    policy = campaign["timing_policy"]
    spec = campaign["levels"][level]
    margin = Fraction(str(policy["margin"]))
    eval_s = Fraction(record["c_client_s_per_squaring"]) * levels[level]
    vdf_s = eval_s * (1 + Fraction(str(policy["proof_ratio"]))) * margin
    pow_s = eval_s * Fraction(str(policy["pow_tail_factor"])) * margin
    pinned = campaign["pinned"]
    interval = Fraction(str(pinned["legit_interval"]["value"]))
    jitter = Fraction(str(pinned["legit_jitter"]["value"]))
    cycle = vdf_s + 2 * interval * (1 + jitter)
    return {"eval_s": eval_s, "vdf_s": vdf_s, "pow_s": pow_s,
            "token_life_s": (ACCEPTED_EPOCH_COUNT - 1) * spec["epoch_duration_s"],
            "window_s": policy["min_challenged_legit"] * cycle}


def token_life_problems(campaign, record, levels) -> list:
    """F-01, F-12 (stage 2; manifest_version 13 and later): per level, the token's guaranteed
    life covers c_client x T x (1 + proof_ratio) x margin (the legit VDF client) and the PoW
    tail (pow_tail_factor x c_client x T x margin); the warm-up + D holds min_challenged_legit
    challenged legit requests (level_timing_needs' window); the pinned client socket timeout
    exceeds both split read timeouts (no socket is open during a solve in the split protocol:
    src/split_client/client.py closes Phase A's before solving, so the socket timeout bounds
    connect, the challenge read and the verdict wait only, at every level)."""
    problems = []
    pinned = campaign["pinned"]
    sock = pinned["socket_timeout"]["value"]
    reads = (pinned["split_read_timeout"]["value"], pinned["client_split_read_timeout"]["value"])
    for level in T_LEVELS:
        spec, need = campaign["levels"][level], level_timing_needs(campaign, record, levels, level)
        if need["token_life_s"] < max(need["vdf_s"], need["pow_s"]):
            problems.append(f"{level}: the token's guaranteed life "
                            f"{float(need['token_life_s']):.1f} s ((accepted epochs - 1) x "
                            f"epoch_duration_s {spec['epoch_duration_s']}) is below the legit VDF "
                            f"client's eval + proof {float(need['vdf_s']):.1f} s or the PoW tail "
                            f"{float(need['pow_s']):.1f} s (margin included)")
        window = spec["warmup_s"] + spec["attack_duration_s"]
        if window < need["window_s"]:
            problems.append(f"{level}: warmup_s + attack_duration_s = {window} s holds fewer "
                            f"than {campaign['timing_policy']['min_challenged_legit']} challenged "
                            f"legit requests (needs {float(need['window_s']):.1f} s)")
        if not all(sock > r for r in reads):
            problems.append(f"{level}: socket_timeout {sock} does not exceed the split read "
                            f"timeouts {reads}")
    return problems


def level_work(campaign, arm, level) -> dict:
    """C2 (pending item 8): the work of a challenge at ``level`` on ``arm`` under a schema-7
    campaign manifest: T (the VDF's, and the PoW work parameter W = T), with the Hashcash
    intended expected hashes H or the Equi-X effort E the manifest pins for the level (from
    the calibration records' mappings, as v10 pins them at T = 5000)."""
    t = campaign["t_levels"][level]
    work = {"t": t, "work_param": t}
    if arm == "hashcash":
        work["intended_expected_hashes"] = \
            campaign["arms"]["hashcash"]["intended_expected_hashes_by_level"][level]
    elif arm == ARM_EQUIX:
        work["effort"] = campaign["arms"][ARM_EQUIX]["effort_by_level"][level]
    return work


def run_level_spec(campaign, level, defense) -> dict:
    """C2: the levels.<level> entry a run follows: a defended run its level's; a defense-off
    run (the manifest's baseline, at defense_off.level) that level's with the baseline's
    warm-up and D and no abandon (it issues no challenge)."""
    spec = dict(campaign["levels"][level])
    if defense == DEFENSE_OFF:
        off = campaign["defense_off"]
        spec.update(warmup_s=off["warmup_s"], attack_duration_s=off["attack_duration_s"],
                    attacker_abandon_at_token_expiry=False)
    return spec


def time_bounded_level(environ, cfg, campaign, k, repo_root) -> dict:
    """C2 (pending items 1-6, 17 and 27): the level of a time-bounded render (schema 7).
    T_LEVEL names it; its T is the manifest's t_levels, from the T-level record measured on
    this host (campaign_t_levels); a BASE_T, when given, must be that T. The counts and the
    SOLVE_TIMEOUT of a count-based run are refused: the manifest gives every level's durations
    and per-role solve timeouts. A defended run needs k in its level's set (override 2); the
    L2 equal-time gate (D4) refuses no level (owner decision B2 (a): its result is recorded in
    the run's manifest); a defense-off run is the manifest's baseline: its level and, on a PoW
    arm, k = defense_off.pow_attacker_k (D3 (a))."""
    refusal = pending_values_refusal(campaign)
    if refusal is not None:
        raise ArmConfigError(refusal)
    for name in ("LEGIT_COUNT", "ATTACKER_COUNT", "SOLVE_TIMEOUT"):
        if environ.get(name):
            raise ArmConfigError(f"{name} is not used by a time-bounded run (schema 7): the "
                                 f"campaign manifest gives every level's durations and per-role "
                                 f"solve timeouts; unset {name}")
    level = environ.get("T_LEVEL")
    if level not in T_LEVELS:
        raise ArmConfigError(f"T_LEVEL must name a level of the campaign manifest "
                             f"({', '.join(T_LEVELS)}) for a time-bounded run, got {level!r}")
    found = campaign_t_levels(campaign, repo_root)
    t = found["levels"][level]
    base_t = environ.get("BASE_T")
    if base_t and base_t != str(t):
        raise ArmConfigError(f"BASE_T={base_t} is not the T of {level} ({t}): a time-bounded "
                             f"run takes its T from T_LEVEL")
    # X5 (the owner, 2026-10-28): the default cohort's interval is the manifest's pin, never the
    # environment's; a LEGIT_INTERVAL, when given, must be that value (as BASE_T must be T's)
    interval = campaign["pinned"]["legit_interval"]["value"]
    given = environ.get("LEGIT_INTERVAL")
    if given:
        try:
            same = float(given) == float(interval)
        except ValueError:
            same = False
        if not same:
            raise ArmConfigError(f"LEGIT_INTERVAL={given} is not the campaign manifest's pinned "
                                 f"legit_interval {interval}: a time-bounded run takes the "
                                 f"interval from the manifest; unset LEGIT_INTERVAL")
    spec = run_level_spec(campaign, level, cfg.defense)
    off = campaign["defense_off"]
    if cfg.defense == DEFENSE_OFF:
        if level != off["level"]:
            raise ArmConfigError(f"a defense-off run is the campaign manifest's baseline at "
                                 f"defense_off.level {off['level']} (D5: one per attacker "
                                 f"configuration, reused across T), got T_LEVEL={level}")
        if cfg.arm != ARM_VDF and k != off["pow_attacker_k"]:
            raise ArmConfigError(f"a PoW defense-off baseline runs one process at k = "
                                 f"{off['pow_attacker_k']} (defense_off.pow_attacker_k, D3 (a)), "
                                 f"got ATTACKER_K={k}")
    else:
        if k not in spec["attacker_k_allowed"]:
            note = " (override 2: k = 8 only at L1-L3)" if level == T_LEVELS[0] else ""
            raise ArmConfigError(f"ATTACKER_K={k} is not in levels.{level}.attacker_k_allowed "
                                 f"{spec['attacker_k_allowed']}{note}")
        refusal = level_refusal(level, found["gate"])
        if refusal is not None:
            raise ArmConfigError(refusal)
    return {"name": level, "t": t, "levels": found["levels"], "record": found["record"],
            "gate": found["gate"], "warmup_s": spec["warmup_s"],
            "attack_duration_s": spec["attack_duration_s"],
            "solve_timeout_s": dict(spec["solve_timeout_s"]),
            "abandon": spec["attacker_abandon_at_token_expiry"],
            "drift_block_s": spec["drift_block_s"], "legit_interval": float(interval),
            "epoch_duration_s": spec["epoch_duration_s"],
            "idle_timeout_s": spec["idle_timeout_s"]}


def time_bounded_schedule(campaign, level) -> dict:
    """C2 (pending items 17, 18 and 22): the clients' schedule of a time-bounded run whose
    level entry ``level`` gives warmup_s and attack_duration_s. Every attacker process starts
    at timeline.attack_start_s (plus its host's start_offset_s, OD-9, and the client's pinned
    initial delay of U(0, 0.5) s) and runs the warm-up + D; every legit host starts at
    timeline.legit_start_s and runs until timeline.legit_tail_s after the latest attacker
    host's nominal end, so it covers the attack (W5's coverage)."""
    timeline = campaign["timeline"]
    offset = max((h.get("start_offset_s", 0) for h in campaign["hosts"]["attacker"]), default=0)
    attack = level["warmup_s"] + level["attack_duration_s"]
    return {"legit_start_s": timeline["legit_start_s"],
            "attack_start_s": timeline["attack_start_s"],
            "legit_tail_s": timeline["legit_tail_s"], "attacker_duration_s": attack,
            "legit_duration_s": timeline["attack_start_s"] + offset + attack
            + timeline["legit_tail_s"] - timeline["legit_start_s"]}


def time_bounded_manifest_items(campaign, level, *, arm, epoch_s) -> list:
    """C2: run_manifest.txt entries of a time-bounded run at ``level`` (time_bounded_level's):
    the level (t_level_manifest_items: its T, every level, the record, both per-squaring times
    and the gate), the schedule with the warm-up and D, the per-role solve timeouts, the
    attackers' abandon at the token's expiry with its epoch ("none" without it), the v11
    contract values (a pin of scope vdf only on the VDF arm: check_campaign refuses one recorded
    on a PoW run) and the core budget (A2 condition 4)."""
    schedule = time_bounded_schedule(campaign, level)
    items = t_level_manifest_items(level["record"], level["levels"], level["name"], level["gate"])
    items += [(key, schedule[key]) for key in ("legit_start_s", "attack_start_s", "legit_tail_s",
                                               "legit_duration_s", "attacker_duration_s")]
    items += [("warmup_s", level["warmup_s"]), ("attack_duration_s", level["attack_duration_s"]),
              ("legit_solve_timeout", level["solve_timeout_s"]["legit"]),
              ("attacker_solve_timeout", level["solve_timeout_s"]["attacker"]),
              ("attacker_abandon_at_token_expiry", level["abandon"]),
              ("token_epoch_s", epoch_s if level["abandon"] else "none"),
              ("record_lists", "off"), ("escalation_ttl", ESCALATION_TTL),
              ("accepted_epoch_count", ACCEPTED_EPOCH_COUNT),
              ("socket_timeout", CLIENT_SOCKET_TIMEOUT),
              ("attacker_initial_delay_max", ATTACKER_INITIAL_DELAY_MAX),
              ("hashcash_batch_size", HASHCASH_BATCH_SIZE)]
    if arm == ARM_VDF:
        items += [("protocol_mode", "split"), ("split_read_timeout", SPLIT_READ_TIMEOUT),
                  ("server_verifier", SERVER_VERIFIER), ("gmpy2_pin", GMPY2_PIN)]
    return items + [("core_budget", campaign_core_budget(campaign))]


def v13_effective_values(environ, server_command) -> dict:
    """F-06 (stage 1): the render's effective value of every V13_PINS entry: the server flags as
    the command passes them (sticky_flag from the command itself), the mirrored code constants,
    the clients' split read timeout and the three driver values the driver exports (None when
    unset: a render outside the Apptainer driver)."""
    return {"max_tracked_sources": MAX_TRACKED_SOURCES,
            "sticky_flag": "on" if "--sticky-flag" in shlex.split(server_command) else "off",
            "scope_id": SCOPE_ID, "policy_version": POLICY_VERSION,
            "parameter_version": PARAMETER_VERSION,
            "replay_cache_per_epoch": REPLAY_CACHE_PER_EPOCH,
            "max_time_parameter": MAX_TIME_PARAMETER, "max_base_t": MAX_BASE_T,
            "client_split_read_timeout": CLIENT_SPLIT_READ_TIMEOUT,
            "server_listen_wait_sec": environ.get("SEED_SERVER_LISTEN_WAIT_SEC"),
            "fabric_method": environ.get("SEED_FABRIC_METHOD"),
            "node_memory_limit": environ.get("SEED_NODE_MEMORY_LIMIT"),
            # stage 8 (F-26): the regime the driver runs (no spinners) and its MHz sampler
            "clock_regime": environ.get("SEED_CLOCK_REGIME"),
            "mhz_sample_interval_s": environ.get("SEED_MHZ_SAMPLE_INTERVAL_S")}


def v13_campaign(campaign) -> bool:
    """F-06 (stage 1): whether ``campaign`` (or None) is a schema-7 manifest of version 13 or
    later, which pins the V13_PINS values, images and environment."""
    return time_bounded_campaign(campaign) and campaign["manifest_version"] >= V13_MANIFEST_VERSION


def v13_manifest_items(campaign, effective, *, arm) -> list:
    """F-06 (stage 1): run_manifest.txt entries of the v13 pins (their effective values; the
    VDF-only parameter_version on the VDF arm only), under manifest_version 13 and later."""
    if not v13_campaign(campaign):
        return []
    return [(name, effective[name]) for name in V13_PINS
            if arm == ARM_VDF or V13_PIN_SCOPES.get(name) != "vdf"]


def v13_server_args(campaign, *, arm) -> str:
    """F-06 (stage 1): the server flags v13 pins, passed explicitly (none before v13)."""
    if not v13_campaign(campaign):
        return ""
    args = (f"--max-tracked-sources {MAX_TRACKED_SOURCES} --scope-id {SCOPE_ID} "
            f"--policy-version {POLICY_VERSION} ")
    if arm == ARM_VDF:
        args += f"--parameter-version {PARAMETER_VERSION} "
    return args


# --- the campaign manifest (F-01) ---------------------------------------------------------
#
# experiments/seed/campaign_manifest.json pins every value that makes comparison runs
# comparable. The constants above are the implementation; the manifest is the contract: a
# comparison render refuses to start when an effective value differs (check_campaign), and
# validate_seed_run.py compares every run with the manifest of its own checkout.

CAMPAIGN_MANIFEST_REL = "experiments/seed/campaign_manifest.json"
CAMPAIGN_SCHEMA = "seed-campaign-manifest"
CAMPAIGN_SCHEMA_VERSION = 6               # 2: profiles (D-A1, D-A2, D-A5); 3: arms.vdf reference (F-02); 4: memory_attribution_policy (F-20); 5: defense scopes (D-A3); 6: hosts and the per-host cpu_map (OD-1)
CAMPAIGN_REQUIRED = ("schema", "schema_version", "manifest_version", "campaign_id", "pinned",
                     "effective_t_policy", "arms", "workers", "hosts", "cpu_map",
                     "seed_policy", "worker_policy", "cpu_topology_policy", "profiles",
                     "memory_attribution_policy")
# C2 (W10; overrides 1, 2 and 5): schema 7, time-bounded runs at four T levels. Its T is per
# level (t_levels, from the T-level record), so effective_t_policy goes; every count-based pin
# is replaced by a per-level value; the timeline, the defense-off baselines and the
# saturation, drift, coverage and monitor-stall policies are manifest sections. The loader
# reads schema 6 and 7; the schema-6 path is unchanged.
TIME_BOUNDED_SCHEMA_VERSION = 7
CAMPAIGN_SCHEMA_VERSIONS = (CAMPAIGN_SCHEMA_VERSION, TIME_BOUNDED_SCHEMA_VERSION)
TIME_BOUNDED_REQUIRED = tuple(k for k in CAMPAIGN_REQUIRED if k != "effective_t_policy") + (
    "t_level_record", "t_levels", "levels", "timeline", "defense_off", "saturation_policy",
    "drift_policy", "coverage_policy", "monitor_stall_policy")
COUNT_BASED_PINS = ("base_t", "legit_count", "attacker_count", "solve_timeout",
                    "window_a_sec", "window_b_sec", "window_c_sec")
# PLAN W10's pin list (A25-28 (b), D2), each pinned by name
TIME_BOUNDED_PINS = ("protocol_mode", "record_lists", "split_read_timeout", "escalation_ttl",
                     "accepted_epoch_count", "socket_timeout", "attacker_initial_delay_max",
                     "hashcash_batch_size", "server_verifier", "gmpy2_pin")
LEVEL_KEYS = ("attacker_k_allowed", "warmup_s", "attack_duration_s", "solve_timeout_s",
              "attacker_abandon_at_token_expiry", "drift_block_s",
              # F-01, F-12 (campaign fixes, stage 2; owner 2026-11-07, a design change): the
              # server's token epoch and idle timeout are per level
              "epoch_duration_s", "idle_timeout_s")
# stage 2: the run-level pins a schema-7 manifest may not have (each is per level now)
PER_LEVEL_PINS = ("epoch_duration", "idle_timeout_sec")
# stage 2 (F-01, F-12): the timing policy of manifest_version 13 and later, read with the
# T-level record (token_life_problems): the margin on the client's measured time, the proof /
# eval ratio of the legit client, the PoW tail as a multiple of the mean solve (equal to the
# VDF eval at the same T, D-1) and the challenged legit requests each defended run must reach
TIMING_POLICY_KEYS = ("margin", "proof_ratio", "pow_tail_factor", "min_challenged_legit")
# the owner's minimum (2026-11-07): a defended schema-7 run below it is flagged
# (LEGIT_CHALLENGED_FEW); a manifest's timing_policy.min_challenged_legit replaces it
MIN_CHALLENGED_LEGIT = 10
SOLVE_TIMEOUT_ROLES = ("legit", "attacker")
TIMELINE_KEYS = ("legit_start_s", "attack_start_s", "legit_tail_s")
DEFENSE_OFF_KEYS = ("level", "warmup_s", "attack_duration_s", "pow_attacker_k")
POLICY_KEYS = {"saturation_policy": ("flag_above", "void_above"),
               "drift_policy": ("max_relative_change", "max_block_sigma", "false_void_per_host",
                                "max_block_relative"),
               "coverage_policy": ("minimum",), "monitor_stall_policy": ("max_gap_s",)}
# a time-bounded cohort has no count (its hosts run for the schedule's duration)
TIME_BOUNDED_COHORT_KEYS = ("legit_interval", "legit_jitter")
# the per-level work a schema-7 arm pins instead of its T = 5000 value
LEVEL_WORK_KEYS = {"hashcash": "intended_expected_hashes_by_level",
                   "equix": "effort_by_level"}
CPU_MAP_KEYS = ("server", "infra", "monitor", "driver", "legit", "attacker", "allowed_overlaps")
# A profile selects which runs belong to it and nothing else: no pinned value, count or
# policy can live in a profile, so a smoke run is scientifically the same run as a campaign
# run (D-A1). Only the campaign profile is campaign data.
CAMPAIGN_PROFILES = {"campaign": True, "smoke": False}     # name -> campaign_eligible
# C2 (PLAN W10): schema 7 adds the pilot profile (the server pilot's configuration 1), never
# campaign data; its runs go to the results class misc (results_kind)
TIME_BOUNDED_PROFILES = {**CAMPAIGN_PROFILES, "pilot": False}
CAMPAIGN_PROFILE_KEYS = ("campaign_eligible", "repetitions_per_cell", "attacker_k_allowed",
                         "virtualized_host_policy")
VIRTUALIZED_HOST_POLICIES = ("refuse",)
DEFAULT_CAMPAIGN_PROFILE = "campaign"
# scope "all": every comparison render, the calibration check (CALCHECK=1) included;
# scope "run": renders that run a server and clients; scope "vdf": runs of the VDF arm only
# (a VDF-only server flag, stripped from the PoW server command); scope "defended": runs
# with the defense on (every PoW run, a VDF run unless DEFENSE=off); scope "defense_off": the
# VDF arm's defense-off run (D-A3). A defense_off pin replaces the defended pin of the same
# run_manifest_key, which must exist.
CAMPAIGN_SCOPES = ("all", "run", "vdf", "defended", "defense_off")
# The defense-off max_conn must exceed this many times attacker_count x the largest k (P-B20);
# schema 7 (C2), with no count, this many requests a second x the largest k x the run's seconds.
DEFENSE_OFF_MAX_CONN_FACTOR = 1000
# Sub-keys the render and the validator read; a manifest without them is refused.
CAMPAIGN_REQUIRED_SUBKEYS = {
    "effective_t_policy": ("vdf_t", "pow_work_param"),
    "workers": ("attacker_k_allowed", "vdf", "pow", "legit_processes", "legit_solver_workers"),
    "hosts": ("server", "legit", "attacker"),
    "cpu_map": CPU_MAP_KEYS,
    "seed_policy": ("seed_base", "legit_offset", "attacker_offset"),
    "worker_policy": ("solver_lifecycle", "observed_affinity_required"),
}
CAMPAIGN_ARM_KEYS = {
    ARM_VDF: ("reference_id", "reference_path", "reference_sha256"),
    "hashcash": ("calibration_id", "record_path", "record_sha256", "frozen_md",
                 "intended_expected_hashes"),
    ARM_EQUIX: ("calibration_id", "record_path", "record_sha256", "frozen_md", "effort",
                "hashx_mode", "libequix_sha256"),
}
# schema 7: each PoW arm pins its work per level instead (LEVEL_WORK_KEYS)
TIME_BOUNDED_ARM_KEYS = {
    arm: tuple(LEVEL_WORK_KEYS[arm] if k in ("intended_expected_hashes", "effort") else k
               for k in keys) for arm, keys in CAMPAIGN_ARM_KEYS.items()}


def time_bounded_campaign(campaign) -> bool:
    """C2: whether ``campaign`` (a campaign manifest, or None) is of schema 7: time-bounded
    runs at four T levels."""
    return isinstance(campaign, dict) \
        and campaign.get("schema_version") == TIME_BOUNDED_SCHEMA_VERSION


def _time_bounded_checkout(repo_root) -> bool:
    """C2: whether the campaign manifest of the checkout at ``repo_root`` is of schema 7; False
    without a checkout or when it does not load (its loader refuses it later, as before)."""
    if repo_root is None:
        return False
    try:
        return time_bounded_campaign(load_campaign_manifest(repo_root))
    except ArmConfigError:
        return False


def campaign_scopes(*, arm, calcheck, defense=DEFENSE_ON, campaign=None) -> tuple:
    """The pinned-value scopes that apply to a render or a run. C2 (D3 (a)): a PoW arm's
    defense-off baseline exists only under a schema-7 ``campaign``, where the defense_off scope
    is its too."""
    if defense not in DEFENSES or (defense == DEFENSE_OFF and arm != ARM_VDF
                                   and not time_bounded_campaign(campaign)):
        raise ArmConfigError(f"defense {defense!r} on arm {arm!r}: DEFENSE=off is the VDF "
                             f"arm's defense-off run only (D-A3)")
    if calcheck:
        return ("all",)
    side = "defense_off" if defense == DEFENSE_OFF else "defended"
    return ("all", "run", "vdf", side) if arm == ARM_VDF else ("all", "run", side)


def _check_defense_scopes(doc, path):
    """D-A3: one value per run_manifest_key in every reachable scope set; every defense_off
    pin replaces a defended pin of the same key; the defense-off max_conn is far above the
    attack (P-B20)."""
    pinned = doc["pinned"]
    by_scope = {}
    for name, entry in pinned.items():
        by_scope.setdefault(entry["scope"], {}).setdefault(entry["run_manifest_key"], []).append(name)
    for scopes in (("all", "run", "vdf", "defended"), ("all", "run", "vdf", "defense_off"),
                   ("all", "run", "defended"), ("all",)):
        seen = {}
        for scope in scopes:
            for key, names in by_scope.get(scope, {}).items():
                seen.setdefault(key, []).extend(names)
        dup = {k: v for k, v in seen.items() if len(v) > 1}
        if dup:
            raise ArmConfigError(f"the campaign manifest {path}: pinned values {dup} share a "
                                 f"run_manifest_key in the scopes {scopes}")
    defended = by_scope.get("defended", {})
    off = by_scope.get("defense_off", {})
    if set(off) != set(defended):
        raise ArmConfigError(f"the campaign manifest {path}: the defense_off pins "
                             f"{sorted(off)} must replace exactly the defended pins "
                             f"{sorted(defended)} (same run_manifest_key)")
    for key in ("max_conn", "defense"):
        if key not in off:
            raise ArmConfigError(f"the campaign manifest {path}: the defended and defense_off "
                                 f"scopes must pin {key!r}")
    (on_name,), (off_name,) = defended["defense"], off["defense"]
    if pinned[on_name]["value"] != DEFENSE_ON or pinned[off_name]["value"] != DEFENSE_OFF:
        raise ArmConfigError(f"the campaign manifest {path}: pinned defense must be "
                             f"{DEFENSE_ON!r} (defended) and {DEFENSE_OFF!r} (defense_off)")
    (name,) = off["max_conn"]
    value = pinned[name]["value"]
    ks = doc["workers"]["attacker_k_allowed"]
    if time_bounded_campaign(doc):
        # C2: a time-bounded attack has no count: the bound is FACTOR requests a second from
        # each of the largest k processes for the whole defense-off run (_check_time_bounded
        # checked its warm-up and D)
        if not isinstance(ks, list) or not ks or any(type(k) is not int for k in ks):
            raise ArmConfigError(f"the campaign manifest {path}: cannot bound the defense-off "
                                 f"max_conn: attacker_k_allowed {ks!r} must be integers")
        seconds = doc["defense_off"]["warmup_s"] + doc["defense_off"]["attack_duration_s"]
        bound = math.ceil(DEFENSE_OFF_MAX_CONN_FACTOR * max(ks) * seconds)
        if type(value) is not int or value <= bound:
            raise ArmConfigError(f"the campaign manifest {path}: pinned.{name} must be an "
                                 f"integer above {bound} ({DEFENSE_OFF_MAX_CONN_FACTOR} requests "
                                 f"a second x the largest k x the defense-off warm-up + D: far "
                                 f"above the attack, D-A3), got {value!r}")
        return
    count = (pinned.get("attacker_count") or {}).get("value")
    if type(count) is not int or not isinstance(ks, list) or not ks \
            or any(type(k) is not int for k in ks):
        raise ArmConfigError(f"the campaign manifest {path}: cannot bound the defense-off "
                             f"max_conn: attacker_count {count!r}, attacker_k_allowed {ks!r} "
                             f"must be integers")
    bound = DEFENSE_OFF_MAX_CONN_FACTOR * count * max(ks)
    if type(value) is not int or value <= bound:
        raise ArmConfigError(f"the campaign manifest {path}: pinned.{name} must be an integer "
                             f"above {bound} ({DEFENSE_OFF_MAX_CONN_FACTOR} x attacker_count x "
                             f"the largest k: far above the attack, D-A3), got {value!r}")


def _no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def load_campaign_manifest_file(path) -> dict:
    """The campaign manifest at ``path``, with the sha256 of its bytes under ``"_sha256"``.
    Refuses a missing, unreadable or malformed file; nothing is taken from a default."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        doc = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except (OSError, ValueError) as exc:
        raise ArmConfigError(f"cannot read the campaign manifest {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise ArmConfigError(f"the campaign manifest {path} is not a JSON object")
    time_bounded = time_bounded_campaign(doc)
    missing = [key for key in (TIME_BOUNDED_REQUIRED if time_bounded else CAMPAIGN_REQUIRED)
               if key not in doc]
    if missing:
        raise ArmConfigError(f"the campaign manifest {path} lacks {missing}")
    if doc["schema"] != CAMPAIGN_SCHEMA or doc["schema_version"] not in CAMPAIGN_SCHEMA_VERSIONS:
        raise ArmConfigError(
            f"the campaign manifest {path} is {doc['schema']!r} schema_version "
            f"{doc['schema_version']!r}; this code reads {CAMPAIGN_SCHEMA!r} schema_version "
            f"{CAMPAIGN_SCHEMA_VERSION} or {TIME_BOUNDED_SCHEMA_VERSION}")
    if type(doc["manifest_version"]) is not int or doc["manifest_version"] < 1:
        raise ArmConfigError(f"the campaign manifest {path}: manifest_version must be a "
                             f"positive integer, got {doc['manifest_version']!r}")
    if not isinstance(doc["pinned"], dict) or not doc["pinned"]:
        raise ArmConfigError(f"the campaign manifest {path}: pinned must be a non-empty object")
    for name, entry in doc["pinned"].items():
        if not isinstance(entry, dict) or set(entry) != {"value", "run_manifest_key", "scope"} \
                or not isinstance(entry["run_manifest_key"], str) \
                or entry["scope"] not in CAMPAIGN_SCOPES:
            raise ArmConfigError(f"the campaign manifest {path}: pinned.{name} needs exactly "
                                 f"value, run_manifest_key and scope {CAMPAIGN_SCOPES}")
    for section, keys in CAMPAIGN_REQUIRED_SUBKEYS.items():
        if time_bounded and section == "effective_t_policy":
            continue                    # schema 7 has none (_check_time_bounded refuses one)
        missing = [k for k in keys if not isinstance(doc[section], dict) or k not in doc[section]]
        if missing:
            raise ArmConfigError(f"the campaign manifest {path}: {section} lacks {missing}")
    if doc["worker_policy"]["observed_affinity_required"] is not True:
        raise ArmConfigError(f"the campaign manifest {path}: "
                             f"worker_policy.observed_affinity_required must be true (F-18: an "
                             f"unobserved worker or CPU layout is never accepted)")
    topo = doc["cpu_topology_policy"]
    if not isinstance(topo, dict) \
            or set(topo) != {"policy", "allow_smt_siblings", "require_single_numa_node"} \
            or topo["policy"] != "distinct-physical-cores" \
            or type(topo["allow_smt_siblings"]) is not bool \
            or type(topo["require_single_numa_node"]) is not bool:
        raise ArmConfigError(f"the campaign manifest {path}: cpu_topology_policy must be "
                             f"{{policy: 'distinct-physical-cores', allow_smt_siblings: bool, "
                             f"require_single_numa_node: bool}}, got {topo!r} (F-21)")
    if time_bounded:
        _check_time_bounded(doc, path)      # before the defense-off bound reads its sections
    _check_profiles(doc, path)
    _check_memory_policy(doc, path)
    _check_defense_scopes(doc, path)
    _check_hosts(doc, path)
    _check_cohorts(doc, path)
    _check_seed_policy(doc, path)
    _check_cpu_map(doc, path)
    if not isinstance(doc["arms"], dict):
        raise ArmConfigError(f"the campaign manifest {path}: arms must be an object")
    arm_keys = TIME_BOUNDED_ARM_KEYS if time_bounded else CAMPAIGN_ARM_KEYS
    for arm_name, spec in doc["arms"].items():
        missing = [k for k in arm_keys.get(arm_name, ())
                   if not isinstance(spec, dict) or k not in spec]
        if arm_name not in arm_keys or missing:
            raise ArmConfigError(f"the campaign manifest {path}: arms.{arm_name} is not a "
                                 f"known arm or lacks {missing}")
        work = spec.get(LEVEL_WORK_KEYS.get(arm_name)) if time_bounded else None
        if time_bounded and arm_name in LEVEL_WORK_KEYS and (
                not isinstance(work, dict) or set(work) != set(T_LEVELS)
                or not all(_positive_int(x) for x in work.values())):
            raise ArmConfigError(f"the campaign manifest {path}: "
                                 f"arms.{arm_name}.{LEVEL_WORK_KEYS[arm_name]} must give a "
                                 f"positive integer for every level {list(T_LEVELS)}, got "
                                 f"{work!r}")
    doc["_sha256"] = hashlib.sha256(raw).hexdigest()
    return doc


def _check_seconds(value, where, *, minimum=0, strict=True):
    """A finite JSON number above ``minimum`` (``strict``) or at least it, else refused."""
    if not _number(value) or (value <= minimum if strict else value < minimum):
        raise ArmConfigError(f"{where} must be a number of seconds "
                             f"{'>' if strict else '>='} {minimum}, got {value!r}")


def _check_blocks(duration, block, where):
    """W5's drift rule needs D to be a whole number of at least two blocks."""
    n = round(duration / block)
    if n < 2 or not math.isclose(n * block, duration):
        raise ArmConfigError(f"{where}: attack_duration_s {duration} must be a whole number of "
                             f"at least two drift_block_s blocks ({block} s)")


def _check_time_bounded(doc, path):
    """C2 (W10; overrides 1, 2 and 5): the sections of a schema-7 campaign manifest. No
    count-based pin (each is per level) and count_based pinned false; PLAN W10's pins; the
    T-level record {path, sha256} and t_levels (L0 = T_LEVEL_L0_T, increasing, within
    MAX_BASE_T; the record's own levels are checked where it is read, campaign_t_levels); every
    level's k set (override 2: k = 8 only at L1-L3), within workers.attacker_k_allowed, its
    warm-up and D (a whole number of drift blocks), per-role solve timeouts (C1 item 4) and
    abandon flag (D4); the timeline (the attack starts with or after the legit traffic); the
    defense-off baselines (at L0, D5; one PoW process, D3 (a)); and the policies (override 1,
    W5, A3-09)."""
    where = f"the campaign manifest {path}"
    # the owner (the final review, 2026-10-27): its runs' ids and pinned hostnames switch on at
    # manifest_version 11 (evidence_v11; A25-06's fix), so no schema-7 manifest is below it
    if doc["manifest_version"] < EVIDENCE_MANIFEST_VERSION:
        raise ArmConfigError(f"{where}: a schema-7 manifest is manifest_version "
                             f"{EVIDENCE_MANIFEST_VERSION} or later (its runs' ids and pinned "
                             f"hostnames switch on there: A25-06), got {doc['manifest_version']}")
    pinned = doc["pinned"]
    counted = sorted(n for n, e in pinned.items()
                     if n in COUNT_BASED_PINS or e["run_manifest_key"] in COUNT_BASED_PINS)
    if "effective_t_policy" in doc:
        counted.append("effective_t_policy")
    if counted:
        raise ArmConfigError(f"{where}: a schema-7 manifest is time-bounded and pins no "
                             f"count-based value (each is per level: t_levels, levels, "
                             f"timeline), got {counted}")
    per_level = sorted(n for n, e in pinned.items()
                       if n in PER_LEVEL_PINS or e["run_manifest_key"] in PER_LEVEL_PINS)
    if per_level:
        raise ArmConfigError(f"{where}: a schema-7 manifest gives the token epoch and the "
                             f"server's idle timeout per level (levels.<L>.epoch_duration_s, "
                             f"idle_timeout_s; stage 2), not as pins, got {per_level}")
    if (pinned.get("count_based") or {}).get("value") is not False:
        raise ArmConfigError(f"{where}: pinned.count_based must be false (a schema-7 run is "
                             f"time-bounded, W5), got {pinned.get('count_based')!r}")
    missing = [n for n in TIME_BOUNDED_PINS if n not in pinned]
    if missing:
        raise ArmConfigError(f"{where}: a schema-7 manifest pins {missing} (PLAN W10, "
                             f"A25-28 (b))")
    # X5 (the owner, 2026-10-28): a time-bounded render takes the default cohort's interval
    # from this pin (time_bounded_level), never from LEGIT_INTERVAL
    pin = pinned.get("legit_interval")
    if pin is None or pin["run_manifest_key"] != "legit_interval" or pin["scope"] != "run" \
            or not _number(pin["value"]) or not pin["value"] > 0:
        raise ArmConfigError(f"{where}: a schema-7 manifest pins legit_interval (scope run, a "
                             f"positive number of seconds): its runs' default cohort takes that "
                             f"interval (X5), got {pin!r}")
    record = doc["t_level_record"]
    if not isinstance(record, dict) or set(record) != {"path", "sha256"} \
            or not isinstance(record["path"], str) or not record["path"] \
            or os.path.isabs(record["path"]) or ".." in record["path"].split("/") \
            or not isinstance(record["sha256"], str) or not _HEX64_RE.match(record["sha256"]):
        raise ArmConfigError(f"{where}: t_level_record must be {{path: repository-relative, "
                             f"sha256: 64 lowercase hex}}, got {record!r}")
    t_levels = doc["t_levels"]
    values = [t_levels.get(n) for n in T_LEVELS] if isinstance(t_levels, dict) else []
    if not isinstance(t_levels, dict) or set(t_levels) != set(T_LEVELS) \
            or not all(_positive_int(t) for t in values) or values[0] != T_LEVEL_L0_T \
            or any(b <= a for a, b in zip(values, values[1:])) or values[-1] > MAX_BASE_T:
        raise ArmConfigError(f"{where}: t_levels must give {list(T_LEVELS)} increasing positive "
                             f"integers, L0 = {T_LEVEL_L0_T}, at most MAX_BASE_T {MAX_BASE_T}, got "
                             f"{t_levels!r}")
    levels = doc["levels"]
    if not isinstance(levels, dict) or set(levels) != set(T_LEVELS):
        raise ArmConfigError(f"{where}: levels must name exactly {list(T_LEVELS)}, got "
                             f"{sorted(levels) if isinstance(levels, dict) else levels!r}")
    for name in T_LEVELS:
        spec = levels[name]
        if not isinstance(spec, dict) or set(spec) != set(LEVEL_KEYS):
            raise ArmConfigError(f"{where}: levels.{name} must have exactly {list(LEVEL_KEYS)}, "
                                 f"got {spec!r}")
    try:
        check_level_k_sets({name: levels[name]["attacker_k_allowed"] for name in T_LEVELS})
    except ArmConfigError as exc:
        raise ArmConfigError(f"{where}: levels: {exc}") from exc
    allowed = doc["workers"]["attacker_k_allowed"]
    for name in T_LEVELS:
        spec, at = levels[name], f"{where}: levels.{name}"
        if not isinstance(allowed, list) or not set(spec["attacker_k_allowed"]) <= set(allowed):
            raise ArmConfigError(f"{at}.attacker_k_allowed {spec['attacker_k_allowed']} is not a "
                                 f"subset of workers.attacker_k_allowed {allowed!r}")
        for key in ("warmup_s", "attack_duration_s", "drift_block_s"):
            _check_seconds(spec[key], f"{at}.{key}")
        _check_blocks(spec["attack_duration_s"], spec["drift_block_s"], at)
        timeouts = spec["solve_timeout_s"]
        if not isinstance(timeouts, dict) or set(timeouts) != set(SOLVE_TIMEOUT_ROLES):
            raise ArmConfigError(f"{at}.solve_timeout_s must be {{legit, attacker}} (seconds, "
                                 f"C1 item 4: the legit one capped near the token life), got "
                                 f"{timeouts!r}")
        for role in SOLVE_TIMEOUT_ROLES:
            _check_seconds(timeouts[role], f"{at}.solve_timeout_s.{role}")
        for key in ("epoch_duration_s", "idle_timeout_s"):
            if not _positive_int(spec[key]):
                raise ArmConfigError(f"{at}.{key} must be a positive integer of seconds (the "
                                     f"server's --{'epoch-duration' if key[0] == 'e' else 'idle-timeout'} "
                                     f"takes whole seconds), got {spec[key]!r}")
        if type(spec["attacker_abandon_at_token_expiry"]) is not bool:
            raise ArmConfigError(f"{at}.attacker_abandon_at_token_expiry must be true or false "
                                 f"(D4), got {spec['attacker_abandon_at_token_expiry']!r}")
    timeline = doc["timeline"]
    if not isinstance(timeline, dict) or set(timeline) != set(TIMELINE_KEYS):
        raise ArmConfigError(f"{where}: timeline must have exactly {list(TIMELINE_KEYS)}, got "
                             f"{timeline!r}")
    for key in TIMELINE_KEYS:
        _check_seconds(timeline[key], f"{where}: timeline.{key}", strict=False)
    if timeline["attack_start_s"] < timeline["legit_start_s"]:
        raise ArmConfigError(f"{where}: timeline.attack_start_s {timeline['attack_start_s']} is "
                             f"before timeline.legit_start_s {timeline['legit_start_s']}: the "
                             f"legit traffic starts first")
    off = doc["defense_off"]
    if not isinstance(off, dict) or set(off) != set(DEFENSE_OFF_KEYS):
        raise ArmConfigError(f"{where}: defense_off must have exactly {list(DEFENSE_OFF_KEYS)}, "
                             f"got {off!r}")
    if off["level"] != T_LEVELS[0]:
        raise ArmConfigError(f"{where}: defense_off.level must be {T_LEVELS[0]} (D5: one "
                             f"baseline per attacker configuration at L0's T, reused across T; "
                             f"it challenges nothing), got {off['level']!r}")
    for key in ("warmup_s", "attack_duration_s"):
        _check_seconds(off[key], f"{where}: defense_off.{key}")
    _check_blocks(off["attack_duration_s"], levels[off["level"]]["drift_block_s"],
                  f"{where}: defense_off")
    if off["pow_attacker_k"] != 1 or type(off["pow_attacker_k"]) is not int:
        raise ArmConfigError(f"{where}: defense_off.pow_attacker_k must be 1 (D3 (a): a PoW "
                             f"attacker is one process; its k solver workers serve no puzzle "
                             f"with the defense off), got {off['pow_attacker_k']!r}")
    for section, keys in POLICY_KEYS.items():
        policy = doc[section]
        if not isinstance(policy, dict) or set(policy) != set(keys) \
                or not all(_number(policy[k]) and policy[k] > 0 for k in keys):
            raise ArmConfigError(f"{where}: {section} must be {{{', '.join(keys)}}}, positive "
                                 f"numbers, got {policy!r}")
    saturation = doc["saturation_policy"]
    if saturation["flag_above"] > saturation["void_above"]:
        raise ArmConfigError(f"{where}: saturation_policy flags above "
                             f"{saturation['flag_above']} and voids above "
                             f"{saturation['void_above']}: the flag must come first (override 1)")
    if doc["coverage_policy"]["minimum"] > 1:
        raise ArmConfigError(f"{where}: coverage_policy.minimum is a share of the attack window, "
                             f"at most 1, got {doc['coverage_policy']['minimum']!r}")
    # X4 (the owner, 2026-10-28): the drift limit is max(max_relative_change, t x SE), t of this
    # two-sided false-VOID probability per attacker host (validate_seed_run.drift_limit)
    if doc["drift_policy"]["false_void_per_host"] > 0.5:
        raise ArmConfigError(f"{where}: drift_policy.false_void_per_host is the two-sided "
                             f"false-VOID probability per attacker host, in (0, 0.5], got "
                             f"{doc['drift_policy']['false_void_per_host']!r}")
    # X8 (the owner, 2026-10-28): a block is VOID only beyond both max_block_sigma x sqrt(mean)
    # and this share of the mean (validate_seed_run.block_beyond)
    if doc["drift_policy"]["max_block_relative"] > 0.5:
        raise ArmConfigError(f"{where}: drift_policy.max_block_relative is a share of a block's "
                             f"mean, in (0, 0.5], got "
                             f"{doc['drift_policy']['max_block_relative']!r}")
    if doc["manifest_version"] >= V13_MANIFEST_VERSION:
        _check_v13(doc, where)


def manifest_value_at(doc, path):
    """The value at the dotted ``path`` of a manifest (pending_values' notation), or raises
    KeyError when a step does not exist."""
    node = doc
    for step in path.split("."):
        if not isinstance(node, dict) or step not in node:
            raise KeyError(path)
        node = node[step]
    return node


def _check_v13(doc, where):
    """F-06 (campaign fixes, stage 1): what manifest_version 13 adds to schema 7. Every V13_PINS
    entry, under its own name as run_manifest_key, at its scope; ``images`` (a tree_sha256 for
    every V13_IMAGE_ALIASES alias), ``environment`` (the seed-emulator commit) and
    ``pending_values`` (the dotted paths of every value not measured yet: each exists, and
    every null image digest is one of them)."""
    pinned = doc["pinned"]
    for name in V13_PINS:
        entry = pinned.get(name)
        scope = V13_PIN_SCOPES.get(name, "run")
        if entry is None or entry["run_manifest_key"] != name or entry["scope"] != scope:
            raise ArmConfigError(f"{where}: manifest_version {V13_MANIFEST_VERSION} pins {name} "
                                 f"(run_manifest_key {name}, scope {scope}), got {entry!r}")
    missing = [key for key in V13_SECTIONS if key not in doc]
    if missing:
        raise ArmConfigError(f"{where}: manifest_version {V13_MANIFEST_VERSION} needs the "
                             f"sections {missing}")
    pending = doc["pending_values"]
    if not isinstance(pending, list) or any(not isinstance(p, str) or not p for p in pending) \
            or len(set(pending)) != len(pending):
        raise ArmConfigError(f"{where}: pending_values must be a list of distinct dotted paths, "
                             f"got {pending!r}")
    for path in pending:
        try:
            manifest_value_at(doc, path)
        except KeyError:
            raise ArmConfigError(f"{where}: pending_values names {path!r}, which the manifest "
                                 f"does not have") from None
    images = doc["images"]
    if not isinstance(images, dict) or set(images) != set(V13_IMAGE_ALIASES):
        raise ArmConfigError(f"{where}: images must name exactly {list(V13_IMAGE_ALIASES)}, got "
                             f"{images!r}")
    for alias in V13_IMAGE_ALIASES:
        spec, path = images[alias], f"images.{alias}.tree_sha256"
        if not isinstance(spec, dict) or set(spec) != {"tree_sha256"}:
            raise ArmConfigError(f"{where}: images.{alias} must be {{tree_sha256}}, got {spec!r}")
        value = spec["tree_sha256"]
        if value is None and path not in pending:
            raise ArmConfigError(f"{where}: {path} is null but not in pending_values")
        if value is not None and (not isinstance(value, str) or not _HEX64_RE.match(value)):
            raise ArmConfigError(f"{where}: {path} must be 64 lowercase hex or null (pending), "
                                 f"got {value!r}")
    policy = doc["timing_policy"]
    if not isinstance(policy, dict) or set(policy) != set(TIMING_POLICY_KEYS) \
            or not all(_number(policy[k]) and policy[k] > 0 for k in TIMING_POLICY_KEYS) \
            or policy["margin"] < 1 or policy["pow_tail_factor"] < 1 \
            or not _positive_int(policy["min_challenged_legit"]):
        raise ArmConfigError(f"{where}: timing_policy must be {{{', '.join(TIMING_POLICY_KEYS)}}}: "
                             f"positive numbers, margin and pow_tail_factor at least 1, "
                             f"min_challenged_legit a positive integer; got {policy!r}")
    env = doc["environment"]
    if not isinstance(env, dict) or set(env) != set(V13_ENVIRONMENT_KEYS) \
            or not isinstance(env["seedemu_commit"], str) \
            or not _HEX40_RE.match(env["seedemu_commit"]):
        raise ArmConfigError(f"{where}: environment must be {{seedemu_commit: a full 40-hex "
                             f"commit}}, got {env!r}")


def pending_values_refusal(campaign) -> Optional[str]:
    """F-06 (stage 1): why a manifest with values still pending renders nothing (None when it
    has none). A draft (campaign_manifest_v13.draft.json) is never a campaign manifest."""
    pending = (campaign or {}).get("pending_values") or []
    if pending:
        return (f"the campaign manifest version {campaign['manifest_version']} still has "
                f"{len(pending)} pending value(s) ({', '.join(pending[:5])}"
                f"{', ...' if len(pending) > 5 else ''}): measure them and fill them in first")
    return None


def _check_profiles(doc, path):
    profiles = doc["profiles"]
    known = TIME_BOUNDED_PROFILES if time_bounded_campaign(doc) else CAMPAIGN_PROFILES
    if not isinstance(profiles, dict) or set(profiles) != set(known):
        raise ArmConfigError(f"the campaign manifest {path}: profiles must be exactly "
                             f"{sorted(known)}, got {profiles!r}")
    allowed = doc["workers"]["attacker_k_allowed"]
    for name, spec in profiles.items():
        where = f"the campaign manifest {path}: profiles.{name}"
        if not isinstance(spec, dict) or set(spec) != set(CAMPAIGN_PROFILE_KEYS):
            raise ArmConfigError(f"{where} must have exactly {list(CAMPAIGN_PROFILE_KEYS)} (a "
                                 f"profile never changes a pinned value), got {spec!r}")
        if spec["campaign_eligible"] is not known[name]:
            raise ArmConfigError(f"{where}.campaign_eligible must be "
                                 f"{known[name]}, got {spec['campaign_eligible']!r}")
        reps = spec["repetitions_per_cell"]
        if type(reps) is not int or reps < 1:
            raise ArmConfigError(f"{where}.repetitions_per_cell must be a positive integer, "
                                 f"got {reps!r}")
        ks = spec["attacker_k_allowed"]
        if not isinstance(ks, list) or not ks or any(type(k) is not int or k not in allowed
                                                     for k in ks):
            raise ArmConfigError(f"{where}.attacker_k_allowed must be a non-empty subset of "
                                 f"workers.attacker_k_allowed {allowed}, got {ks!r}")
        if spec["virtualized_host_policy"] not in VIRTUALIZED_HOST_POLICIES:
            raise ArmConfigError(f"{where}.virtualized_host_policy must be one of "
                                 f"{VIRTUALIZED_HOST_POLICIES}, got "
                                 f"{spec['virtualized_host_policy']!r}")


MEMORY_POLICY_KEYS = {"metric": str, "baseline_margin_s": float,
                      "min_baseline_samples": int, "max_baseline_spread_bytes": int,
                      "window_end_grace_s": float, "max_clock_step_s": float}


def _check_memory_policy(doc, path):
    """F-20: the closed, typed memory attribution policy (validate_seed_run.memory_attribution)."""
    policy = doc["memory_attribution_policy"]
    where = f"the campaign manifest {path}: memory_attribution_policy"
    if not isinstance(policy, dict) or set(policy) != set(MEMORY_POLICY_KEYS):
        raise ArmConfigError(f"{where} must have exactly {sorted(MEMORY_POLICY_KEYS)}, got "
                             f"{policy!r}")
    for key, kind in MEMORY_POLICY_KEYS.items():
        value = policy[key]
        if kind is float:
            ok = type(value) in (int, float) and math.isfinite(value) and value >= 0 and (
                key != "max_clock_step_s" or value > 0)
        elif kind is int:
            ok = type(value) is int and (value >= 1 if key == "min_baseline_samples"
                                         else value >= 0)
        else:
            ok = isinstance(value, str) and value
        if not ok:
            raise ArmConfigError(f"{where}.{key}: {value!r} is not a valid {kind.__name__}")
    if policy["metric"] != "anon_bytes":
        raise ArmConfigError(f"{where}.metric must be anon_bytes (F-20: page cache is never "
                             f"attributed to the load), got {policy['metric']!r}")


# --- the hosts and the per-host cpu map (OD-1, schema_version 6) ---------------------------
#
# hosts names every host of the topology: one SEED host with one interface and one source IP
# each, because the server keys its rate limit and its tokens on the source IP. cpu_map gives
# every role its cpus; roles share no cpu except the pairs of allowed_overlaps.
#
# docs/plan_multihost.md C2 (no manifest change; v10 uses none of it): a legit host may name
# a cohort of legit_cohorts, whose schedule it runs instead of the pinned one (OD-3 b); an
# attacker host may give start_offset_s, added to the nominal attack start (OD-9); a role
# with more than one host needs its seed stride in seed_policy.

SERVER_HOST_NAME = "vdf-server"
CLIENT_HOST_ROLES = ("legit", "attacker")
HOST_KEYS = ("name", "asn", "ip")
OPTIONAL_HOST_KEYS = {"server": (), "legit": ("cohort",), "attacker": ("start_offset_s",)}
HOST_COUNT_ENV = {"legit": "LEGIT_HOSTS", "attacker": "ATTACKER_HOSTS"}
IX_ASN = 100                    # the internet exchange of the topology (vdf_seed_attack.py)
# .100 .. .199 of an AS's first network: off seedemu's .71-.99 auto hosts, its .200-.254
# routers and the .1 gateway
CLIENT_HOST_PARTS = range(100, 200)
# a legit cohort is one of the pinned schedule's three values, all three given
COHORT_KEYS = ("legit_count", "legit_interval", "legit_jitter")
DEFAULT_COHORT = "default"      # the legit hosts that name no cohort: the pinned schedule
_COHORT_NAME_RE = re.compile(r"^[a-z][a-z0-9-]*$")
SEED_STRIDES = {"legit": "legit_host_stride", "attacker": "attacker_host_stride"}
_CPUSET_TEXT_RE = re.compile(r"^\d+(-\d+)?(,\d+(-\d+)?)*$")


def _number(value) -> bool:
    """A finite JSON number (int or float, never a bool)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(value)


def parse_cpuset_text(text, where) -> frozenset:
    """A cpuset string ("2", "2-5", "0,2-3") as a frozenset of cpu numbers (mirrors
    cpu_topology.parse_cpulist); anything else is refused."""
    if not isinstance(text, str) or not _CPUSET_TEXT_RE.match(text):
        raise ArmConfigError(f"{where} must be a cpuset string such as '2' or '2-5', "
                             f"got {text!r}")
    cpus = set()
    for part in text.split(","):
        lo, _, hi = part.partition("-")
        lo, hi = int(lo), int(hi or lo)
        if hi < lo:
            raise ArmConfigError(f"{where}: the range {part!r} runs backwards")
        cpus.update(range(lo, hi + 1))
    return frozenset(cpus)


def cpuset_text(cpus) -> str:
    """{0, 1, 2, 4} -> "0-2,4" (mirrors cpu_topology.cpulist)."""
    cpus, out, i = sorted(set(cpus)), [], 0
    while i < len(cpus):
        j = i
        while j + 1 < len(cpus) and cpus[j + 1] == cpus[j] + 1:
            j += 1
        out.append(str(cpus[i]) if i == j else f"{cpus[i]}-{cpus[j]}")
        i = j + 1
    return ",".join(out)


def _check_hosts(doc, path):
    """OD-1: hosts is {server, legit, attacker}: vdf-server, then legit-1..L and attacker-1..A
    in order, each {name, asn, ip}. An IP lies in its AS's first network 10.<asn>.0.0/24
    (seedemu's first auto network of the AS) at host .100 .. .199 and is unique; an AS is in
    2..254 and not the IX; no client is in the server's AS (it would reach the server without
    crossing a router). A legit host may name a cohort (_check_cohorts), an attacker host may
    give start_offset_s: seconds, at least 0 and below the pinned idle_timeout_sec (a later
    start could find the server stopped idle)."""
    where = f"the campaign manifest {path}: hosts"
    hosts = doc["hosts"]
    if not isinstance(hosts, dict) or set(hosts) != {"server", *CLIENT_HOST_ROLES}:
        raise ArmConfigError(f"{where} must be exactly {{server, legit, attacker}}, "
                             f"got {hosts!r}")
    entries = [("server", SERVER_HOST_NAME, hosts["server"])]
    for role in CLIENT_HOST_ROLES:
        group = hosts[role]
        if not isinstance(group, list) or not group:
            raise ArmConfigError(f"{where}.{role} must be a non-empty list of hosts, "
                                 f"got {group!r}")
        entries += [(role, f"{role}-{i}", h) for i, h in enumerate(group, 1)]
    names, ips, server_asn = set(), set(), None
    for role, want, h in entries:
        optional = OPTIONAL_HOST_KEYS[role]
        if not isinstance(h, dict) or not set(HOST_KEYS) <= set(h) \
                or not set(h) <= set(HOST_KEYS) | set(optional):
            may = {"legit": ", and may name a cohort",
                   "attacker": ", and may give start_offset_s"}.get(role, "")
            raise ArmConfigError(f"{where}.{role}: a host needs exactly name, asn and ip{may}, "
                                 f"got {h!r}")
        name, asn, ip = h["name"], h["asn"], h["ip"]
        if "start_offset_s" in h:
            offset = h["start_offset_s"]
            idle = (doc["pinned"].get("idle_timeout_sec") or {}).get("value")
            if not _number(offset) or offset < 0 or type(idle) is not int or offset >= idle:
                raise ArmConfigError(f"{where}: {name}: start_offset_s must be a number of "
                                     f"seconds, at least 0 and below the pinned "
                                     f"idle_timeout_sec ({idle!r}): a later start could find "
                                     f"the server stopped idle; got {offset!r}")
        if name != want:
            raise ArmConfigError(f"{where}.{role}: the host {name!r} should be {want!r} "
                                 f"(vdf-server, legit-1..L and attacker-1..A, in order)")
        if type(asn) is not int or not 2 <= asn <= 254 or asn == IX_ASN:
            raise ArmConfigError(f"{where}: {name}: asn {asn!r} must be an integer in 2..254 "
                                 f"other than the IX {IX_ASN}")
        try:
            addr = ipaddress.IPv4Address(ip) if isinstance(ip, str) else None
        except ipaddress.AddressValueError:
            addr = None
        if addr is None:
            raise ArmConfigError(f"{where}: {name}: ip {ip!r} is not an IPv4 address")
        network = ipaddress.IPv4Network(f"10.{asn}.0.0/24")
        if addr not in network or \
                int(addr) - int(network.network_address) not in CLIENT_HOST_PARTS:
            raise ArmConfigError(f"{where}: {name}: ip {ip} must lie in 10.{asn}.0.100 .. "
                                 f"10.{asn}.0.199 (the first network of AS {asn})")
        if name in names or ip in ips:
            raise ArmConfigError(f"{where}: {name} {ip}: host names and IPs must be unique")
        names.add(name)
        ips.add(ip)
        if role == "server":
            server_asn = asn
        elif asn == server_asn:
            raise ArmConfigError(f"{where}: {name} is in the server's AS {asn}: a client on "
                                 f"the server's network would reach it without crossing a "
                                 f"router")


def _check_cohorts(doc, path):
    """OD-3 (b): legit_cohorts (optional) names legit schedules other than the pinned one
    (legit_count, legit_interval, legit_jitter: the cohort 'default', D-A1), each with all three
    values. A legit host that names a cohort runs its schedule; no cohort is left unnamed. C2: a
    schema-7 cohort is time-bounded, {legit_interval, legit_jitter}, with no count."""
    where = f"the campaign manifest {path}"
    time_bounded = time_bounded_campaign(doc)
    cohorts = doc.get("legit_cohorts", {})
    if not isinstance(cohorts, dict) or ("legit_cohorts" in doc and not cohorts):
        raise ArmConfigError(f"{where}: legit_cohorts must be a non-empty object of cohorts, "
                             f"got {cohorts!r}")
    for name, spec in cohorts.items():
        if name == DEFAULT_COHORT:
            raise ArmConfigError(f"{where}: legit_cohorts: the cohort name {DEFAULT_COHORT!r} is "
                                 f"reserved for the legit hosts that name no cohort (the "
                                 f"pinned schedule)")
        if not _COHORT_NAME_RE.match(name):
            raise ArmConfigError(f"{where}: legit_cohorts: {name!r} is not a cohort name "
                                 f"(lower-case letters, digits and '-', from a letter)")
        if time_bounded:
            if not isinstance(spec, dict) or set(spec) != set(TIME_BOUNDED_COHORT_KEYS):
                raise ArmConfigError(f"{where}: legit_cohorts.{name} needs exactly "
                                     f"legit_interval and legit_jitter (a time-bounded cohort "
                                     f"has no count), got {spec!r}")
            interval, jitter = (spec[key] for key in TIME_BOUNDED_COHORT_KEYS)
        else:
            if not isinstance(spec, dict) or set(spec) != set(COHORT_KEYS):
                raise ArmConfigError(f"{where}: legit_cohorts.{name} needs exactly legit_count, "
                                     f"legit_interval and legit_jitter, got {spec!r}")
            count, interval, jitter = (spec[key] for key in COHORT_KEYS)
            if type(count) is not int or count < 1:
                raise ArmConfigError(f"{where}: legit_cohorts.{name}.legit_count must be a "
                                     f"positive integer, got {count!r}")
        if not _number(interval) or interval <= 0:
            raise ArmConfigError(f"{where}: legit_cohorts.{name}.legit_interval must be a number "
                                 f"of seconds > 0, got {interval!r}")
        if not _number(jitter) or not 0 <= jitter < 1:
            raise ArmConfigError(f"{where}: legit_cohorts.{name}.legit_jitter must be a number "
                                 f"in [0, 1), got {jitter!r}")
    named = set()
    for host in doc["hosts"]["legit"]:
        if "cohort" not in host:
            continue
        if not isinstance(host["cohort"], str) or host["cohort"] not in cohorts:
            raise ArmConfigError(f"{where}: hosts.legit: {host['name']} names the cohort "
                                 f"{host['cohort']!r}, which legit_cohorts does not define "
                                 f"({sorted(cohorts)})")
        named.add(host["cohort"])
    unnamed = sorted(set(cohorts) - named)
    if unnamed:
        raise ArmConfigError(f"{where}: legit_cohorts: no legit host names the cohort(s) "
                             f"{unnamed}")


def _check_seed_policy(doc, path):
    """seed_policy: integers seed_base (>= 1), legit_offset and attacker_offset (>= 0), and the
    stride of every role with more than one host (docs/plan_multihost.md C2). Legit host i gets
    seed_base x run_idx + legit_offset + (i-1) x legit_host_stride, process w of attacker host
    a gets seed_base x run_idx + attacker_offset + (a-1) x attacker_host_stride + w, w <= k. A
    run's seeds are distinct and stay inside its seed_base block: the last legit seed is not
    above attacker_offset, attacker_host_stride is at least the largest k, and the last
    attacker seed lies below seed_base."""
    where = f"the campaign manifest {path}: seed_policy"
    policy = doc["seed_policy"]
    for key, low in (("seed_base", 1), ("legit_offset", 0), ("attacker_offset", 0)):
        if type(policy[key]) is not int or policy[key] < low:
            raise ArmConfigError(f"{where}.{key} must be an integer >= {low}, "
                                 f"got {policy[key]!r}")
    hosts = {role: [h["name"] for h in doc["hosts"][role]] for role in CLIENT_HOST_ROLES}
    max_k = max(doc["workers"]["attacker_k_allowed"])
    strides = {}
    for role, key in SEED_STRIDES.items():
        if key not in policy:
            if len(hosts[role]) > 1:
                raise ArmConfigError(f"{where}.{key}: the {len(hosts[role])} {role} hosts "
                                     f"({', '.join(hosts[role])}) need a {key} (the seeds of "
                                     f"{role} host i are offset by (i-1) x {key})")
            strides[role] = 0
            continue
        low, why = (max_k, " (the largest k: no attacker host's processes reach the next "
                           "host's seeds)") if role == "attacker" else (1, "")
        if type(policy[key]) is not int or policy[key] < low:
            raise ArmConfigError(f"{where}.{key} must be an integer >= {low}{why}, "
                                 f"got {policy[key]!r}")
        strides[role] = policy[key]
    last_legit = policy["legit_offset"] + (len(hosts["legit"]) - 1) * strides["legit"]
    if last_legit > policy["attacker_offset"]:
        raise ArmConfigError(f"{where}: the last legit seed offset {last_legit} (legit_offset + "
                             f"(L-1) x legit_host_stride) is above attacker_offset "
                             f"{policy['attacker_offset']}: legit and attacker seeds overlap")
    last_attacker = (policy["attacker_offset"] + (len(hosts["attacker"]) - 1)
                     * strides["attacker"] + max_k)
    if last_attacker >= policy["seed_base"]:
        raise ArmConfigError(f"{where}: the last attacker seed offset {last_attacker} "
                             f"(attacker_offset + (A-1) x attacker_host_stride + the largest k) "
                             f"is not below seed_base {policy['seed_base']}: run r's seeds "
                             f"reach run r+1's")


def _check_cpu_map(doc, path):
    """OD-1: cpu_map is {server, infra, monitor, driver, legit, attacker, allowed_overlaps}.
    server, infra (the routers and the IX route server) and monitor (the host-side sampler,
    one cpu) are cpusets; driver (the driver and its host tools) is a cpuset or null (not
    pinned); legit maps every legit host of hosts, in order, to its cpuset; attacker maps
    every attacker host to {k: exactly k cpus} for every k of workers.attacker_k_allowed. Roles
    share no cpu at any k except the pairs of allowed_overlaps, which never name the server.
    The pinned server_core, shared_core and monitor_core are this map's server, infra and
    monitor. C2 (A2 condition 4, schema 7): every client process has a core beside its solver
    workers, so a legit host has workers.legit_solver_workers + 1 cpus and an attacker host
    k + 1 at k (the same map for every arm)."""
    where = f"the campaign manifest {path}: cpu_map"
    extra = 1 if time_bounded_campaign(doc) else 0      # the client process's own core
    cm = doc["cpu_map"]
    if not isinstance(cm, dict) or set(cm) != set(CPU_MAP_KEYS):
        raise ArmConfigError(f"{where} must have exactly {list(CPU_MAP_KEYS)}, got {cm!r}")
    fixed = {role: parse_cpuset_text(cm[role], f"{where}.{role}")
             for role in ("server", "infra", "monitor")}
    if len(fixed["monitor"]) != 1:
        raise ArmConfigError(f"{where}.monitor must be one cpu (the host monitor runs pinned "
                             f"to one core), got {cm['monitor']!r}")
    if cm["driver"] is not None:
        fixed["driver"] = parse_cpuset_text(cm["driver"], f"{where}.driver")
    names = {role: [h["name"] for h in doc["hosts"][role]] for role in CLIENT_HOST_ROLES}
    for role in CLIENT_HOST_ROLES:
        if not isinstance(cm[role], dict) or list(cm[role]) != names[role]:
            raise ArmConfigError(f"{where}.{role} must name every {role} host of "
                                 f"hosts.{role}, in order ({names[role]}), got {cm[role]!r}")
    legit = {name: parse_cpuset_text(cm["legit"][name], f"{where}.legit.{name}")
             for name in names["legit"]}
    if extra:
        workers = doc["workers"]["legit_solver_workers"]
        if type(workers) is not int or workers < 1:
            raise ArmConfigError(f"the campaign manifest {path}: workers.legit_solver_workers "
                                 f"must be a positive integer, got {workers!r}")
        for name, cpus in legit.items():
            if len(cpus) != workers + extra:
                raise ArmConfigError(f"{where}.legit.{name}: a legit host needs exactly "
                                     f"{workers + extra} cpus (its {workers} solver worker(s) "
                                     f"and its client process: A2 condition 4), got "
                                     f"{cm['legit'][name]!r}")
    why = " (k solver workers and the client process: A2 condition 4)" if extra else ""
    ks = doc["workers"]["attacker_k_allowed"]
    want = [str(k) for k in ks]
    attacker = {}
    for name in names["attacker"]:
        spec = cm["attacker"][name]
        if not isinstance(spec, dict) or set(spec) != set(want):
            raise ArmConfigError(f"{where}.attacker.{name} must give cpus for every k of "
                                 f"workers.attacker_k_allowed ({', '.join(want)}), "
                                 f"got {spec!r}")
        for k in ks:
            cpus = parse_cpuset_text(spec[str(k)], f"{where}.attacker.{name}.{k}")
            if len(cpus) != k + extra:
                raise ArmConfigError(f"{where}.attacker.{name}.{k}: k={k} needs exactly "
                                     f"{k + extra} cpus{why}, got {spec[str(k)]!r}")
            attacker[(name, k)] = cpus
    roles = set(fixed) | set(legit) | set(names["attacker"])
    pairs = cm["allowed_overlaps"]
    if not isinstance(pairs, list):
        raise ArmConfigError(f"{where}.allowed_overlaps must be a list of role pairs, "
                             f"got {pairs!r}")
    allowed = set()
    for pair in pairs:
        if not isinstance(pair, list) or len(pair) != 2 \
                or not all(isinstance(r, str) for r in pair) or pair[0] == pair[1]:
            raise ArmConfigError(f"{where}.allowed_overlaps: {pair!r} is not a pair of two "
                                 f"roles")
        unknown = [r for r in pair if r not in roles]
        if unknown:
            raise ArmConfigError(f"{where}.allowed_overlaps: {pair!r} names the unknown "
                                 f"role(s) {unknown} (roles: {sorted(roles)})")
        if "server" in pair:
            raise ArmConfigError(f"{where}.allowed_overlaps: {pair!r}: the server shares its "
                                 f"cpus with nothing")
        allowed.add(frozenset(pair))
    for k in ks:
        sets = {**fixed, **legit, **{name: attacker[(name, k)] for name in names["attacker"]}}
        ordered = sorted(sets)
        for i, a in enumerate(ordered):
            for b in ordered[i + 1:]:
                common = sets[a] & sets[b]
                if common and frozenset((a, b)) not in allowed:
                    raise ArmConfigError(f"{where}: {a} and {b} share cpus {sorted(common)} "
                                         f"at k={k}; only the pairs of allowed_overlaps may "
                                         f"share")
    for name, role in (("server_core", "server"), ("shared_core", "infra"),
                       ("monitor_core", "monitor")):
        entry = doc["pinned"].get(name)
        if entry is None:
            continue
        value = entry["value"]
        try:
            pinned = None if isinstance(value, bool) else parse_cpuset_text(
                str(value), f"pinned.{name}")
        except ArmConfigError:
            pinned = None
        if pinned != fixed[role]:
            raise ArmConfigError(f"the campaign manifest {path}: pinned.{name} ({value!r}) is "
                                 f"not cpu_map.{role} ({cm[role]!r})")


def campaign_profile(campaign, name) -> dict:
    """The profile ``name`` of the campaign manifest; refuses an unknown or empty name."""
    if name not in campaign["profiles"]:
        raise ArmConfigError(f"CAMPAIGN_PROFILE must be one of {sorted(campaign['profiles'])}, "
                             f"got {name!r}")
    return campaign["profiles"][name]


def load_campaign_manifest(repo_root) -> dict:
    return load_campaign_manifest_file(os.path.join(repo_root, CAMPAIGN_MANIFEST_REL))


def campaign_identity_items(campaign) -> list:
    """run_manifest.txt entries naming the campaign manifest a run was rendered under."""
    return [("campaign_manifest_schema", f"{campaign['schema']}/{campaign['schema_version']}"),
            ("campaign_manifest_version", campaign["manifest_version"]),
            ("campaign_id", campaign["campaign_id"]),
            ("campaign_manifest_path", CAMPAIGN_MANIFEST_REL),
            ("campaign_manifest_sha256", campaign["_sha256"])]


def campaign_worker_layout(campaign, arm, k) -> tuple:
    """(attacker processes, solver workers per process) of the campaign for k attacker
    cores; refuses a k the campaign does not allow."""
    workers = campaign["workers"]
    if k not in workers["attacker_k_allowed"]:
        raise ArmConfigError(f"workers.attacker_k_allowed: k={k!r} is not one of "
                             f"{workers['attacker_k_allowed']}")
    spec = workers[ARM_VDF if arm == ARM_VDF else "pow"]
    return tuple(k if v == "k" else v
                 for v in (spec["attacker_processes"], spec["attacker_solver_workers"]))


def campaign_hosts(campaign) -> dict:
    """{"server": host, "legit": [host, ...], "attacker": [host, ...]} of the campaign
    manifest, each host {name, asn, ip}, a legit host with its cohort and an attacker host
    with its start_offset_s when the manifest gives them (copies; OD-1, C2)."""
    hosts = campaign["hosts"]
    return {"server": dict(hosts["server"]),
            **{role: [dict(h) for h in hosts[role]] for role in CLIENT_HOST_ROLES}}


def host_counts_from_env(environ) -> tuple:
    """(legit hosts, attacker hosts) a render builds: LEGIT_HOSTS and ATTACKER_HOSTS, each a
    positive integer, default 1 (docs/plan_multihost.md C2)."""
    counts = []
    for role in CLIENT_HOST_ROLES:
        name = HOST_COUNT_ENV[role]
        raw = environ.get(name)
        if raw in (None, ""):
            counts.append(1)
        elif raw.isdigit() and int(raw) >= 1:
            counts.append(int(raw))
        else:
            raise ArmConfigError(f"{name} must be a positive integer, got {raw!r}")
    return tuple(counts)


def campaign_single_host(campaign, role) -> str:
    """The name of the one ``role`` host (legit or attacker) of the campaign manifest. More
    than one is refused: the CPU topology check, the cpuset override and the validator pin
    exactly one of each until they are per host (docs/plan_multihost.md C3 and C4)."""
    names = [h["name"] for h in campaign["hosts"][role]]
    if len(names) != 1:
        raise ArmConfigError(f"the campaign manifest names {len(names)} {role} hosts "
                             f"({', '.join(names)}); this code pins exactly one (the per-host "
                             f"override, driver and validator are docs/plan_multihost.md C3/C4)")
    return names[0]


def campaign_cpu_map(campaign, k=None) -> dict:
    """{role: frozenset of cpus} of the campaign manifest's cpu_map (OD-1): server, infra,
    monitor, driver (only when the map pins it), every legit host and, for k attacker cores,
    every attacker host. A k the map gives no cpus is refused."""
    cm = campaign["cpu_map"]
    out = {role: parse_cpuset_text(cm[role], f"cpu_map.{role}")
           for role in ("server", "infra", "monitor")}
    if cm["driver"] is not None:
        out["driver"] = parse_cpuset_text(cm["driver"], "cpu_map.driver")
    out.update({name: parse_cpuset_text(text, f"cpu_map.legit.{name}")
                for name, text in cm["legit"].items()})
    if k is not None:
        for name, spec in cm["attacker"].items():
            if str(k) not in spec:
                raise ArmConfigError(f"cpu_map.attacker.{name}: no cpus for k={k} (the map "
                                     f"gives k = {', '.join(spec)})")
            out[name] = parse_cpuset_text(spec[str(k)], f"cpu_map.attacker.{name}.{k}")
    return out


def campaign_attacker_cpus(campaign, k) -> str:
    """The cpuset string of the one attacker host for k attacker cores (cpu_map, OD-1)."""
    return cpuset_text(campaign_cpu_map(campaign, k)[campaign_single_host(campaign, "attacker")])


def campaign_all_attacker_cpus(campaign, k) -> str:
    """The cpuset string of every attacker host's cpus together for k attacker cores: a
    render's attacker_cores (C2). With one attacker host it is campaign_attacker_cpus."""
    cpu_map = campaign_cpu_map(campaign, k)
    return cpuset_text(frozenset().union(*(cpu_map[h["name"]]
                                           for h in campaign["hosts"]["attacker"])))


def campaign_core_budget(campaign) -> int:
    """C2 (A2 condition 4): how many cpus the campaign's map uses at its largest k, every role
    together, the client processes' own cores included; every time-bounded run records it."""
    k = max(campaign["workers"]["attacker_k_allowed"])
    return len(frozenset().union(*campaign_cpu_map(campaign, k).values()))


def campaign_cpu_map_sha256(campaign) -> str:
    """sha256 of the campaign manifest's cpu_map as canonical JSON (sorted keys, no
    whitespace): the map, every k included, that a run records (C2)."""
    return hashlib.sha256(json.dumps(campaign["cpu_map"], sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def campaign_pinned_cores(campaign) -> dict:
    """The D-2 core values a comparison render records and the campaign pins (server_core,
    shared_core): the cpu_map's server and infra cpus. In the D-2 layout legit-1 and the
    monitor share the core of the routers and the IX."""
    cpu_map = campaign_cpu_map(campaign)
    return {"server_core": cpuset_text(cpu_map["server"]),
            "shared_core": cpuset_text(cpu_map["infra"])}


def campaign_seeds(campaign, run_idx, attacker_processes) -> tuple:
    """(legit seed, [attacker seed of process 1..n]) of the campaign's seed policy."""
    policy = campaign["seed_policy"]
    base = policy["seed_base"] * run_idx
    return (base + policy["legit_offset"],
            [base + policy["attacker_offset"] + w for w in range(1, attacker_processes + 1)])


def campaign_host_seeds(campaign, run_idx, attacker_processes) -> dict:
    """{legit host: seed} and {attacker host: [seed of process 1..n]} of the campaign's seed
    policy for every host (C2; the strides of _check_seed_policy). The first host of each role
    gets campaign_seeds'."""
    policy = campaign["seed_policy"]
    base = policy["seed_base"] * run_idx
    seeds = {h["name"]: base + policy["legit_offset"] + i * policy.get("legit_host_stride", 0)
             for i, h in enumerate(campaign["hosts"]["legit"])}
    for a, h in enumerate(campaign["hosts"]["attacker"]):
        first = base + policy["attacker_offset"] + a * policy.get("attacker_host_stride", 0)
        seeds[h["name"]] = [first + w for w in range(1, attacker_processes + 1)]
    return seeds


def campaign_host_items(campaign, k, clients) -> list:
    """run_manifest.txt entries naming the hosts of a render and their clients (C2): the host
    counts; host.<name>.role/asn/ip and a legit host's cohort or an attacker host's
    start_offset_s; client.<proc>.host/seed of every (proc, host, seed) in ``clients``; the
    cpu_map resolved for k (cpu_map.<role>) and its sha256."""
    hosts = campaign["hosts"]
    items = [("legit_hosts", len(hosts["legit"])), ("attacker_hosts", len(hosts["attacker"]))]
    for role, host in [("server", hosts["server"])] + [(r, h) for r in CLIENT_HOST_ROLES
                                                       for h in hosts[r]]:
        name = host["name"]
        items += [(f"host.{name}.role", role), (f"host.{name}.asn", host["asn"]),
                  (f"host.{name}.ip", host["ip"])]
        if role == "legit":
            items.append((f"host.{name}.cohort", host.get("cohort", DEFAULT_COHORT)))
        elif role == "attacker":
            items.append((f"host.{name}.start_offset_s", host.get("start_offset_s", 0)))
    for proc, host, seed in clients:
        items += [(f"client.{proc}.host", host), (f"client.{proc}.seed", seed)]
    return items + campaign_cpu_map_items(campaign, k)


def campaign_cpu_map_items(campaign, k) -> list:
    """The cpu_map entries a render records and the CPU topology check prints (C2, C3): every
    role's cpus resolved for k (cpu_map.<role>) and the map's sha256. The driver checks that
    both are the same before it records the topology lines."""
    return [(f"cpu_map.{role}", cpuset_text(cpus))
            for role, cpus in campaign_cpu_map(campaign, k).items()] + [
        ("cpu_map_sha256", campaign_cpu_map_sha256(campaign))]


def campaign_problems(campaign, effective, *, scopes, arm, k, record, equix, attacker_workers,
                      solver_workers, attacker_cores, run_idx, legit_seed,
                      attacker_seeds, profile=DEFAULT_CAMPAIGN_PROFILE, topology=None) -> list:
    """Every difference between the effective values of a render and the campaign manifest,
    as "<field path>: expected X, got Y". A pinned value missing from ``effective`` is a
    difference (got None), never filled from a default. Values are compared as
    run_manifest.txt spells them (str). ``topology`` is what the render builds (C2): its
    ``server`` host, the ``asn`` of every legit and every attacker host, and the host counts
    ``legit_hosts`` and ``attacker_hosts`` (LEGIT_HOSTS, ATTACKER_HOSTS)."""
    problems = []
    for name, entry in campaign["pinned"].items():
        if entry["scope"] not in scopes:
            continue
        want, got = entry["value"], effective.get(name)
        if name not in effective or got is None or str(got) != str(want):
            problems.append(f"pinned.{name}: expected {want!r}, got {got!r}")
    spec = campaign["arms"].get(arm)
    if spec is None:
        problems.append(f"arms.{arm}: not an arm of the campaign ({sorted(campaign['arms'])})")
    elif arm != ARM_VDF:
        got = {"calibration_id": record and record["calibration_id"],
               "record_path": record and record["record_path"],
               "record_sha256": record and record["sha256"],
               "frozen_md": record and record["frozen_md"]}
        if arm == ARM_EQUIX:
            got.update(hashx_mode=equix and equix["hashx_mode"],
                       libequix_sha256=equix and equix["so_sha256"])
        for key, value in got.items():
            if spec.get(key) != value:
                problems.append(f"arms.{arm}.{key}: expected {spec.get(key)!r}, got {value!r}")
    elif record is not None:
        problems.append("arms.vdf: a VDF run loads no calibration record")
    try:
        layout = campaign_worker_layout(campaign, arm, k)
    except ArmConfigError as exc:
        problems.append(str(exc))
        layout = None
    try:
        prof = campaign_profile(campaign, profile)
    except ArmConfigError as exc:
        problems.append(str(exc))
        prof = None
    if prof is not None and k not in prof["attacker_k_allowed"]:
        problems.append(f"profiles.{profile}.attacker_k_allowed: k={k!r} is not one of "
                        f"{prof['attacker_k_allowed']}")
    if prof is not None and "run" in scopes and type(run_idx) is int \
            and not 1 <= run_idx <= prof["repetitions_per_cell"]:
        problems.append(f"profiles.{profile}.repetitions_per_cell: run_idx {run_idx} is not "
                        f"in 1 .. {prof['repetitions_per_cell']}")
    try:
        want_cores = campaign_all_attacker_cpus(campaign, k)
    except ArmConfigError as exc:
        problems.append(f"cpu_map: {exc}")
    else:
        if attacker_cores != want_cores:
            problems.append(f"cpu_map.attacker: expected {want_cores!r}, got "
                            f"{attacker_cores!r}")
    if topology is not None:
        hosts = campaign["hosts"]
        if hosts["server"] != topology["server"]:
            problems.append(f"hosts.server: the campaign manifest names {hosts['server']!r}; "
                            f"this render builds {topology['server']!r}")
        for role in CLIENT_HOST_ROLES:
            names = [h["name"] for h in hosts[role]]
            got = topology[f"{role}_hosts"]
            if got != len(names):
                problems.append(f"hosts.{role}: the campaign manifest names {len(names)} {role} "
                                f"host(s) ({', '.join(names)}); {HOST_COUNT_ENV[role]}={got}")
            asn = topology["asn"][role]
            for h in hosts[role]:
                if h["asn"] != asn:
                    problems.append(f"hosts.{role}: {h['name']} is in AS {h['asn']}; this render "
                                    f"builds every {role} host in AS {asn} (one stub AS per "
                                    f"host, OD-23, is deferred)")
    if "run" in scopes:
        if type(run_idx) is not int or run_idx < 1:
            problems.append(f"seed_policy: run_idx must be a positive integer, got {run_idx!r}")
        if layout is not None and (attacker_workers, solver_workers) != layout:
            problems.append(f"workers.{ARM_VDF if arm == ARM_VDF else 'pow'}: expected "
                            f"(attacker processes, solver workers) {layout}, got "
                            f"{(attacker_workers, solver_workers)}")
        want = campaign_seeds(campaign, run_idx, attacker_workers)
        if (legit_seed, list(attacker_seeds)) != want:
            problems.append(f"seed_policy: expected legit seed {want[0]} and attacker seeds "
                            f"{want[1]}, got {legit_seed} and {list(attacker_seeds)}")
    return problems


def check_campaign(campaign, effective, **kwargs):
    """Refuses a render whose effective values differ from the campaign manifest."""
    problems = campaign_problems(campaign, effective, **kwargs)
    if problems:
        raise ArmConfigError(f"campaign manifest mismatch ({CAMPAIGN_MANIFEST_REL} version "
                             f"{campaign['manifest_version']}): " + "; ".join(problems))


# --- the in-container calibration check (CALCHECK=1 with COMPARISON=1) -----------------

CALCHECK_SCRIPT = "experiments/seed/calibration/container_calibration_check.py"


def campaign_pow_arms(campaign) -> tuple:
    """B3 (owner, 2026-11-10): the PoW arms the campaign manifest has, in ARMS order (Equi-X
    only since Hashcash was dropped; a two-arm manifest still gives both)."""
    return tuple(arm for arm in ARMS if arm != ARM_VDF and arm in campaign["arms"])


def calcheck_config(environ, cfg, repo_root) -> dict:
    """The frozen record of every PoW arm the campaign manifest has (campaign_pow_arms) and,
    with Equi-X among them, the Equi-X library preflight: the check measures the VDF and those
    arms in one topology, rendered as the VDF arm with no server or client."""
    if cfg.arm != ARM_VDF:
        raise ArmConfigError("CALCHECK=1 renders the topology as ARM=vdf (it measures all "
                             "three quantities itself)")
    if cfg.defense != DEFENSE_ON:
        raise ArmConfigError("CALCHECK=1 runs no server or clients: DEFENSE=off does not "
                             "apply (D-A3)")
    campaign = load_campaign_manifest(repo_root)
    refusal = pending_values_refusal(campaign)
    if refusal is not None:
        raise ArmConfigError(refusal)
    arms = campaign_pow_arms(campaign)
    if not arms:
        raise ArmConfigError("CALCHECK=1: the campaign manifest has no PoW arm to check")
    records = {}
    for arm in arms:                                 # F-02: the records the manifest pins
        cid, _md, rel = campaign_record(campaign, arm)
        records[arm] = frozen_record(arm, rel, repo_root, campaign)
        record_made_elsewhere(os.path.join(repo_root, rel),
                              f"arms.{arm}: the calibration record {cid}")
    equix = (equix_preflight(records[ARM_EQUIX], home=environ.get("HOME"))
             if ARM_EQUIX in records else None)
    return {"records": records, "equix": equix}


def calcheck_agent_command(*, mount, results_dir, node) -> str:
    base = f"{results_dir}/calcheck"
    return (f"cd {mount} && PYTHONPATH={mount} python3 -u {mount}/{CALCHECK_SCRIPT} agent "
            f"--node {node} --ctrl {base}/ctrl --raw {base}/raw "
            f"> {base}/agent-{node}.log 2>&1")


def calcheck_manifest_items(info) -> list:
    items = [("calcheck", 1)]
    for arm, record in sorted(info["records"].items()):
        items += [(f"calcheck_{arm}_calibration_id", record["calibration_id"]),
                  (f"calcheck_{arm}_record_sha256", record["sha256"])]
    if info["equix"] is not None:                    # B3: only with Equi-X among the arms
        items += [("hashx_mode", info["equix"]["hashx_mode"]),
                  ("libequix_sha256", info["equix"]["so_sha256"]),
                  ("libequix_host_dir", info["equix"]["host_dir"]),
                  ("libequix_mount", info["equix"]["mount"])]
    return items
