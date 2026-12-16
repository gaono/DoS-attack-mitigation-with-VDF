#!/usr/bin/env python3
"""
SEED topology for the attack experiment.

    AS-150  vdf-server   10.150.0.100   core 0
    AS-151  legit-1      10.151.0.101   core 1
    AS-152  attacker-1   10.152.0.101   cores 2-3, TWO solver processes,
                                        ONE source address

A comparison render (COMPARISON=1) builds the hosts of the campaign manifest instead: every
legit host in AS-151 and every attacker host in AS-152, each with its own address, seeds and
start command (docs/plan_multihost.md C2); LEGIT_HOSTS and ATTACKER_HOSTS (default 1) must
be the manifest's host counts.

Two operating modes, chosen by the client count environment variables:

  Count-based (LEGIT_COUNT > 0, ATTACKER_COUNT > 0):
    Legit sends exactly LEGIT_COUNT requests. Each attacker worker sends
    ATTACKER_COUNT requests with --split-abandon (Phase A only). The
    server shuts down via --shutdown-after once it has seen enough
    connections, or via --idle-timeout as a fallback.

  Time-based (LEGIT_COUNT = 0, ATTACKER_COUNT = 0):
    Legit runs continuously for MEASURED seconds (windows A+B+C).
    Attacker runs for WINDOW_B_SEC seconds. The server shuts down via
    --idle-timeout after all clients finish.

The time-based mode preserves the original pilot's three-window timeline
(A: legit only, B: legit + attacker, C: recovery). Count-based mode
still staggers the attacker start by WINDOW_A_SEC, so window A exists
in both modes.

--------------------------------------------------------------------------
OUTPUT LAYOUT

  experiments/results/<class>/<experiment>/<selector-mode>/<timestamp>_r<idx>/
      run_manifest.txt     every parameter that shaped these numbers, the results
                           class and the host (scripts/lib/results_layout.py)
      server.log           stdout + TERMINATION line
      clients/*.jsonl      per-client JSONL record stream
      clients/*.err        stderr, kept separate so the JSONL parses
      metrics.csv          periodic server metrics
      logs/                the server's stream CSVs, rescued after shutdown
      docker-stats.csv     per-container resource usage
      VALID | VOID         verdict marker written by run_attack.sh

  <class> is RESULTS_CLASS when set, else misc for a calibration check or a smoke-profile
  comparison run, else exp-h100 on a host with an H100 GPU and exp-pc on any other
  (RESULTS_HOST_CLASS replaces that detection). It is resolved here, on the host.

  Comparison mode (COMPARISON=1, run_comparison.sh): a PoW arm's run directory is
  experiments/results/pow-<arm>/seed-comparison/<experiment>/<timestamp>_r<idx>/, under
  the PoW server's own results root (it writes nowhere else), in the batch's folder
  (OD-12); the batch's experiments/results/<class>/<experiment>/runs.json lists every run
  directory. A campaign-profile run names its batch with EXPERIMENT (OD-13).

--------------------------------------------------------------------------
RUNNING

    ./experiments/seed/run_attack.sh 1
    SELECTOR_MODE=stateless ./experiments/seed/run_attack.sh 1
    GROWTH_MODEL=logistic ./experiments/seed/run_attack.sh 1

Manual render (from the checkout; the project directory is --project-dir PATH, else
$PROJECT_DIR, else the checkout that holds this script):
    GROWTH_MODEL=constant RUN_IDX=1 \\
      "$SEED_PYTHON" experiments/seed/topologies/vdf_seed_attack.py
    cd output && docker compose build
    sudo iptables -P FORWARD ACCEPT
    docker compose up -d

./output/ is shared with vdf_seed_baseline.py and is wiped on every
render. The .scenario marker written at the end lets run_attack.sh turn
a stale build into a loud failure instead of a silent wrong-topology run.
"""

import os
import subprocess
import sys

from seedemu.compiler import Docker
from seedemu.core import Emulator
from seedemu.layers import Base, Routing, Ebgp

# ---------------------------------------------------------------- teardown
CLEAN_DOCKER = os.environ.get('SKIP_TEARDOWN') != '1'
COMPOSE_FILE = './output/docker-compose.yml'


def teardown():
    if not CLEAN_DOCKER:
        return
    if os.path.exists(COMPOSE_FILE):
        print(f'tearing down previous run from {COMPOSE_FILE} ...')
        subprocess.run(
            ['docker', 'compose', '-f', COMPOSE_FILE,
             'down', '--remove-orphans'],
            check=False,
        )
    else:
        print('no previous compose file; skipping teardown')
    subprocess.run(['docker', 'network', 'prune', '-f'], check=False)


teardown()

# ---------------------------------------------------------------- paths
SEED_LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'lib')
if os.path.isdir(SEED_LIB) and SEED_LIB not in sys.path:
    sys.path.insert(0, SEED_LIB)
# F-19: the host checkout bind-mounted into every node: --project-dir PATH, else
# $PROJECT_DIR, else the checkout that holds this script, else a clear failure.
import seed_arms  # noqa: E402  (experiments/seed/lib: SEED_LIB above)
try:
    HOST_PROJECT_DIR, HOST_PROJECT_DIR_SOURCE = seed_arms.resolve_host_project_dir(
        sys.argv[1:], os.environ, __file__)
except seed_arms.ArmConfigError as exc:
    sys.exit(f'FATAL: {exc}')
MOUNT = seed_arms.CONTAINER_PROJECT_DIR

SERVER_IP = '10.150.0.100'
LEGIT_IP = '10.151.0.101'
ATTACKER_IP = '10.152.0.101'
SERVER_HOST = {'name': 'vdf-server', 'asn': 150, 'ip': SERVER_IP}
LEGIT_ASN = 151
ATTACKER_ASN = 152
# The hosts of a render without COMPARISON=1: the pilot drivers keep one of each (D-MH-1). A
# comparison render builds the campaign manifest's hosts (docs/plan_multihost.md C2).
PILOT_HOSTS = {'server': SERVER_HOST,
               'legit': [{'name': 'legit-1', 'asn': LEGIT_ASN, 'ip': LEGIT_IP}],
               'attacker': [{'name': 'attacker-1', 'asn': ATTACKER_ASN, 'ip': ATTACKER_IP}]}
SERVER_PORT = 65432
PARAMS_FILE = 'data/vdf_params.txt'
MASTER_KEY = f'{MOUNT}/data/master.key'

# ---------------------------------------------------------------- config
SELECTOR_MODE = os.environ.get('SELECTOR_MODE', 'stateful')
if SELECTOR_MODE not in ('stateful', 'stateless'):
    sys.exit(f'FATAL: SELECTOR_MODE must be stateful or stateless, got {SELECTOR_MODE!r}')

GROWTH_MODEL = os.environ.get('GROWTH_MODEL', 'constant')
BASE_T = int(os.environ.get('BASE_T', '5000'))
EXPERIMENT = os.environ.get('RUN_LABEL', os.environ.get('EXPERIMENT', 'seed-attack'))

RUN_IDX = int(os.environ.get('RUN_IDX', '1'))
RUN_STAMP = os.environ.get('RUN_STAMP')
if RUN_STAMP is None:
    from datetime import datetime
    RUN_STAMP = datetime.now().strftime('%Y-%m-%d_%H%M%S')

RUN_NAME = f'{RUN_STAMP}_r{RUN_IDX}'
# The results class (scripts/lib/results_layout.py), resolved once, here on the host: a
# driver's RESULTS_CLASS, else misc for a calibration check or a smoke-profile comparison
# run, else the host's class. The nodes see only the resulting path.
try:
    LAYOUT = seed_arms.results_layout(HOST_PROJECT_DIR)
    RESOLUTION = LAYOUT.resolve(seed_arms.results_kind(os.environ))
    RUN_DIR_REL = LAYOUT.run_dir(RESOLUTION.results_class, EXPERIMENT, SELECTOR_MODE, RUN_NAME)
except ValueError as exc:      # ArmConfigError and ResultsLayoutError
    sys.exit(f'FATAL: {exc}')
RESULTS_DIR = f'{MOUNT}/{RUN_DIR_REL}'

# ---------------------------------------------------------------- policy
MAX_CONN = 1
WINDOW = 5
RANDOMNESS = 0.0
HOLD_TIME = 0

EPOCH_DURATION = int(os.environ.get('EPOCH_DURATION', '') or '5')
DECAY_INTERVAL = int(os.environ.get('DECAY_INTERVAL', '') or '3600')
CLIENT_BINDING = 'full-ip'
PENDING_TTL = 15
METRICS_INTERVAL = 5


def stateless_args(epoch_duration):
    return (f'--master-key-file {MASTER_KEY} '
            f'--epoch-duration {epoch_duration} '
            f'--client-binding-strategy {CLIENT_BINDING} '
            if SELECTOR_MODE == 'stateless' else '')


STATELESS_ARGS = stateless_args(EPOCH_DURATION)

# ---------------------------------------------------------------- timeline
BGP_WARMUP_SEC = 00
WINDOW_A_SEC = 10
WINDOW_B_SEC = 180
WINDOW_C_SEC = 10

MEASURED = WINDOW_A_SEC + WINDOW_B_SEC + WINDOW_C_SEC      # 200
ATTACK_START = BGP_WARMUP_SEC + WINDOW_A_SEC                # 10

# ---------------------------------------------------------------- clients
LEGIT_INTERVAL = float(os.environ.get('LEGIT_INTERVAL', '10'))
LEGIT_JITTER = 0.2
LEGIT_COUNT = int(os.environ.get('LEGIT_COUNT', '0'))

# Attacker processes on attacker-1 (default 2, the adversary model). 0 starts none:
# the container stays (the cpuset layout expects it) but runs no client and
# writes no attacker JSONL -- Experiment 1 measures the legitimate client alone.
ATTACKER_WORKERS = int(os.environ.get('ATTACKER_WORKERS', '2'))
if ATTACKER_WORKERS < 0:
    sys.exit(f'FATAL: ATTACKER_WORKERS must be >= 0, got {ATTACKER_WORKERS}')
ATTACKER_COUNT = int(os.environ.get('ATTACKER_COUNT', '0'))
ATTACKER_INTERVAL = float(os.environ.get('ATTACKER_INTERVAL', '0'))
ATTACKER_ABANDON = os.environ.get('ATTACKER_ABANDON', 'true').lower() in ('true', '1', 'yes')
PHASE_B_DELAY = float(os.environ.get('PHASE_B_DELAY', '0'))

COUNT_BASED = LEGIT_COUNT > 0 and ATTACKER_COUNT > 0

SHUTDOWN_AFTER = os.environ.get('SHUTDOWN_AFTER', '')

# ---------------------------------------------------------------- arm (F-04)
# Default: the frozen VDF server and src.dos.vdf_client. See seed_arms.py.
try:
    ARM_CFG = seed_arms.arm_config_from_env(
        os.environ, selector_mode=SELECTOR_MODE, attackers_abandon=ATTACKER_ABANDON,
        repo_root=HOST_PROJECT_DIR)
except seed_arms.ArmConfigError as exc:
    sys.exit(f'FATAL: {exc}')

# ---------------------------------------------------------------- hosts (C2)
try:
    LEGIT_HOSTS, ATTACKER_HOSTS = seed_arms.host_counts_from_env(os.environ)
except seed_arms.ArmConfigError as exc:
    sys.exit(f'FATAL: {exc}')
if not ARM_CFG.comparison and (LEGIT_HOSTS, ATTACKER_HOSTS) != (1, 1):
    sys.exit('FATAL: LEGIT_HOSTS and ATTACKER_HOSTS need COMPARISON=1: without it the '
             'topology builds legit-1 and attacker-1 only (D-MH-1)')
HOSTS = PILOT_HOSTS

# ---------------------------------------------------------------- comparison mode
# COMPARISON=1 only (seed_arms.py): k layout, frozen record, provenance, UTC stamp.
COMPARISON_CFG = None
# C2 (schema 7): a time-bounded run's level (seed_arms.time_bounded_level) and its clients'
# schedule (seed_arms.time_bounded_schedule); None for every other render
LEVEL = SCHEDULE = None
CALCHECK = os.environ.get('CALCHECK') == '1'   # the in-container calibration check
CALCHECK_INFO = None
if CALCHECK and not ARM_CFG.comparison:
    sys.exit('FATAL: CALCHECK=1 needs COMPARISON=1')
if ARM_CFG.comparison:
    # ./output is relative to the working directory: it must be the project directory, or
    # the compose file and the run directory would belong to different checkouts (F-19).
    if os.path.realpath(os.getcwd()) != HOST_PROJECT_DIR:
        sys.exit(f'FATAL: comparison mode renders from the project directory: the working '
                 f'directory {os.path.realpath(os.getcwd())} is not {HOST_PROJECT_DIR} '
                 f'(from {HOST_PROJECT_DIR_SOURCE})')
    # ...and the code that renders must come from that checkout, or the provenance would
    # name one checkout while another one's topology ran.
    _script = os.path.realpath(__file__)
    if os.path.commonpath([_script, HOST_PROJECT_DIR]) != HOST_PROJECT_DIR:
        sys.exit(f'FATAL: comparison mode renders the checkout\'s own topology script: '
                 f'{_script} is not in {HOST_PROJECT_DIR} (from {HOST_PROJECT_DIR_SOURCE})')
    try:
        COMPARISON_CFG = seed_arms.comparison_config_from_env(
            os.environ, ARM_CFG, base_t=BASE_T, attacker_abandon=ATTACKER_ABANDON,
            shutdown_after=SHUTDOWN_AFTER, repo_root=HOST_PROJECT_DIR)
    except seed_arms.ArmConfigError as exc:
        sys.exit(f'FATAL: {exc}')
    HOSTS = seed_arms.campaign_hosts(COMPARISON_CFG.campaign)
    LEVEL = COMPARISON_CFG.level
    if LEVEL is not None:
        # F-01, F-12 (campaign fixes, stage 2): the server's token epoch is the level's
        # (levels.<L>.epoch_duration_s); an EPOCH_DURATION, when given, must be that value
        given = os.environ.get('EPOCH_DURATION')
        if given and given != str(LEVEL['epoch_duration_s']):
            sys.exit(f"FATAL: EPOCH_DURATION={given} is not the epoch of {LEVEL['name']} "
                     f"({LEVEL['epoch_duration_s']}): a time-bounded run takes it from the "
                     f"campaign manifest's level; unset EPOCH_DURATION")
        EPOCH_DURATION = LEVEL['epoch_duration_s']
        STATELESS_ARGS = stateless_args(EPOCH_DURATION)
    if CALCHECK:
        try:
            CALCHECK_INFO = seed_arms.calcheck_config(os.environ, ARM_CFG, HOST_PROJECT_DIR)
        except seed_arms.ArmConfigError as exc:
            sys.exit(f'FATAL: {exc}')
    ARM_CFG = seed_arms.comparison_arm_config(ARM_CFG, COMPARISON_CFG)
    ATTACKER_WORKERS = COMPARISON_CFG.attacker_workers
    RUN_STAMP = COMPARISON_CFG.run_stamp
    if not os.environ.get('RUN_LABEL') and not os.environ.get('EXPERIMENT'):
        # OD-13: a run of a campaign-eligible profile names its batch (its runs index and a
        # PoW arm's run directory are the batch's); a smoke run or a calibration check takes
        # the default
        _profile = os.environ.get('CAMPAIGN_PROFILE', seed_arms.DEFAULT_CAMPAIGN_PROFILE)
        if not CALCHECK and seed_arms.CAMPAIGN_PROFILES.get(_profile):
            sys.exit(f'FATAL: EXPERIMENT must name the batch of a {_profile}-profile '
                     f'comparison run (OD-13)')
        EXPERIMENT = seed_arms.COMPARISON_EXPERIMENT
    RUN_NAME = f'{RUN_STAMP}_r{RUN_IDX}'
    # S-2: a PoW arm's run directory lies under its server's own results root.
    try:
        RUN_DIR_REL = seed_arms.comparison_run_dir_rel(
            ARM_CFG.arm, experiment=EXPERIMENT, selector_mode=SELECTOR_MODE, run_name=RUN_NAME,
            results_class=RESOLUTION.results_class, defense=ARM_CFG.defense, layout=LAYOUT,
            campaign=COMPARISON_CFG.campaign)
    except seed_arms.ArmConfigError as exc:
        sys.exit(f'FATAL: {exc}')
    # D-A3: the defense-off run of the VDF arm never challenges (max_conn far above the attack)
    if ARM_CFG.defense == seed_arms.DEFENSE_OFF:
        MAX_CONN = seed_arms.DEFENSE_OFF_MAX_CONN
    RESULTS_DIR = f'{MOUNT}/{RUN_DIR_REL}'
    BGP_WARMUP_SEC = seed_arms.COMPARISON_WARMUP_SEC
    ATTACK_START = BGP_WARMUP_SEC + WINDOW_A_SEC
    if LEVEL is not None:
        # C2: the level's T on the server, and the manifest's timeline for the clients
        BASE_T = LEVEL['t']
        SCHEDULE = seed_arms.time_bounded_schedule(COMPARISON_CFG.campaign, LEVEL)
        ATTACK_START = SCHEDULE['attack_start_s']
        # X5: the default cohort's interval is the manifest's pin (time_bounded_level checked a
        # given LEGIT_INTERVAL against it)
        LEGIT_INTERVAL = LEVEL['legit_interval']
CTRL_DIR = f'{RESULTS_DIR}/ctrl'
# Equi-X: hashx_mode from the frozen record (D-7); nothing for the other arms.
BACKEND_OPTIONS = () if COMPARISON_CFG is None else COMPARISON_CFG.backend_options

# Client seeds: legit-1 and one per attacker process (the campaign's seed policy, F-01).
LEGIT_SEED = 10_000 * RUN_IDX + 1
ATTACKER_SEEDS = [10_000 * RUN_IDX + 2000 + w for w in range(1, ATTACKER_WORKERS + 1)]
# Every host's seeds (C2): a comparison render takes them from the campaign's seed policy,
# whose first host's seeds must be LEGIT_SEED and ATTACKER_SEEDS (check_campaign below).
HOST_SEEDS = ({'legit-1': LEGIT_SEED, 'attacker-1': ATTACKER_SEEDS} if COMPARISON_CFG is None
              else seed_arms.campaign_host_seeds(COMPARISON_CFG.campaign, RUN_IDX,
                                                 ATTACKER_WORKERS))
# legit_cohorts of the campaign manifest (OD-3 b): a legit host that names one runs its
# schedule instead of LEGIT_COUNT, LEGIT_INTERVAL and LEGIT_JITTER.
LEGIT_COHORTS = ({} if COMPARISON_CFG is None
                 else COMPARISON_CFG.campaign.get('legit_cohorts', {}))

# ---------------------------------------------------------------- server shutdown
IDLE_TIMEOUT_SEC = 60 if COMPARISON_CFG is None else seed_arms.COMPARISON_IDLE_TIMEOUT_SEC
if LEVEL is not None:
    IDLE_TIMEOUT_SEC = LEVEL['idle_timeout_s']      # stage 2: the level's idle timeout
DRAIN_TIMEOUT_SEC = 10

SHUTDOWN_ARG = ''
if COMPARISON_CFG is not None:
    pass  # D-11: the driver stops the server once every client exited
elif SHUTDOWN_AFTER:
    SHUTDOWN_ARG = f'--shutdown-after {SHUTDOWN_AFTER} '
elif COUNT_BASED:
    computed = LEGIT_COUNT + ATTACKER_COUNT * ATTACKER_WORKERS + 10
    SHUTDOWN_ARG = f'--shutdown-after {computed} '

# ---------------------------------------------------------------- modulus gate
MIN_MODULUS_BITS = 2047
PARAMS_PATH = os.path.join(HOST_PROJECT_DIR, 'data', 'vdf_params.txt')


def read_modulus_bits(path):
    try:
        with open(path) as fh:
            return int(fh.readline().strip()).bit_length()
    except (OSError, ValueError):
        return None


MODULUS_BITS = read_modulus_bits(PARAMS_PATH)
if MODULUS_BITS is None:
    sys.exit(f'FATAL: cannot read modulus from {PARAMS_PATH}. '
             f'Run python src/vdf/gen.py first.')
if MODULUS_BITS < MIN_MODULUS_BITS and os.environ.get('ALLOW_SMALL_MODULUS') != '1':
    sys.exit(
        f'FATAL: modulus is {MODULUS_BITS} bits, below {MIN_MODULUS_BITS}.\n'
        f'  Timings against a small modulus are not reportable.\n'
        f'  Regenerate data/vdf_params.txt, or set ALLOW_SMALL_MODULUS=1.'
    )

# ---------------------------------------------------------------- campaign manifest (F-01)
# Comparison mode: every effective value must be the one experiments/seed/
# campaign_manifest.json pins; otherwise nothing is rendered or written. MONITOR_CORE and
# MONITOR_INTERVAL come from run_comparison.sh, which applies them after the render.
if COMPARISON_CFG is not None:
    # D-A1/D-A2: the profile the run belongs to (k and run_idx are checked against it);
    # unset = campaign, an explicit empty value is refused.
    CAMPAIGN_PROFILE = os.environ.get('CAMPAIGN_PROFILE', seed_arms.DEFAULT_CAMPAIGN_PROFILE)
    # Apptainer plan §2.1: the execution backend and its pinning method. Only the Apptainer
    # driver sets them; unset is Docker's pair. A manifest that pins them (v11) refuses every
    # other backend; v10 pins neither, so its renders are unchanged.
    EXECUTION_BACKEND = os.environ.get('SEED_BACKEND', 'docker')
    PINNING_METHOD = os.environ.get('SEED_PINNING_METHOD', 'cpuset')
    if (EXECUTION_BACKEND, PINNING_METHOD) not in (('docker', 'cpuset'), ('apptainer', 'affinity')):
        sys.exit(f'FATAL: SEED_BACKEND={EXECUTION_BACKEND!r} with SEED_PINNING_METHOD='
                 f'{PINNING_METHOD!r} is not a backend: docker with cpuset (unset) or '
                 f'apptainer with affinity')
    # F-06 (stage 1): the server flags v13 pins, passed explicitly (none before v13)
    V13_SERVER_ARGS = seed_arms.v13_server_args(COMPARISON_CFG.campaign, arm=ARM_CFG.arm)
    CAMPAIGN_EFFECTIVE = {
        'execution_backend': EXECUTION_BACKEND, 'pinning_method': PINNING_METHOD,
        'comparison': 1, 'base_t': BASE_T, 'modulus_bits': MODULUS_BITS,
        'params_sha256': COMPARISON_CFG.params_sha256,
        'pycryptodome_pin': seed_arms.COMPARISON_PYCRYPTODOME,
        **seed_arms.campaign_pinned_cores(COMPARISON_CFG.campaign),   # the cpu_map's (OD-1)
        'monitor_core': os.environ.get('MONITOR_CORE'),
        'monitor_interval_s': os.environ.get('MONITOR_INTERVAL'),
        'bgp_warmup_sec': BGP_WARMUP_SEC, 'scenario': 'attack',
        'selector_mode': SELECTOR_MODE, 'growth_model': GROWTH_MODEL,
        'randomness': RANDOMNESS, 'max_conn': MAX_CONN, 'window': WINDOW,
        'defense': ARM_CFG.defense, 'max_conn_defense_off': MAX_CONN,
        'defense_off': ARM_CFG.defense,
        'hold_time': HOLD_TIME, 'decay_interval': DECAY_INTERVAL,
        'epoch_duration': EPOCH_DURATION, 'client_binding': CLIENT_BINDING,
        'pending_ttl': PENDING_TTL, 'metrics_interval': METRICS_INTERVAL,
        'client_impl': ARM_CFG.client_impl, 'count_based': COUNT_BASED,
        'legit_count': LEGIT_COUNT, 'legit_interval': LEGIT_INTERVAL,
        'legit_jitter': LEGIT_JITTER, 'attacker_count': ATTACKER_COUNT,
        'attacker_interval': ATTACKER_INTERVAL, 'attacker_abandon': ATTACKER_ABANDON,
        'solve_timeout': ARM_CFG.solve_timeout, 'phase_b_delay': PHASE_B_DELAY,
        'idle_timeout_sec': IDLE_TIMEOUT_SEC, 'drain_timeout_sec': DRAIN_TIMEOUT_SEC,
        'shutdown_after': 'driver', 'window_a_sec': WINDOW_A_SEC,
        'window_b_sec': WINDOW_B_SEC, 'window_c_sec': WINDOW_C_SEC,
        # C2 (A25-28 (b), D2): the values a schema-7 manifest pins (unpinned under v10)
        'protocol_mode': 'split', 'record_lists': 'off',
        'split_read_timeout': seed_arms.SPLIT_READ_TIMEOUT,
        'escalation_ttl': seed_arms.ESCALATION_TTL,
        'accepted_epoch_count': seed_arms.ACCEPTED_EPOCH_COUNT,
        'socket_timeout': seed_arms.CLIENT_SOCKET_TIMEOUT,
        'attacker_initial_delay_max': seed_arms.ATTACKER_INITIAL_DELAY_MAX,
        'hashcash_batch_size': seed_arms.HASHCASH_BATCH_SIZE,
        'server_verifier': seed_arms.SERVER_VERIFIER, 'gmpy2_pin': seed_arms.GMPY2_PIN,
        # F-06 (stage 1): the values manifest v13 pins (unpinned before v13)
        **seed_arms.v13_effective_values(os.environ, V13_SERVER_ARGS),
    }
    # plan §9 (cluster-l40): the Apptainer driver's isolation mode, only when it sets one, so that a
    # manifest may pin it (v12: slurm-step); the default and the Docker renders are unchanged
    ISOLATION_MODE = os.environ.get('SEED_ISOLATION_MODE')
    if ISOLATION_MODE is not None:
        if (EXECUTION_BACKEND, ISOLATION_MODE) not in (('apptainer', 'systemd-scope'),
                                                       ('apptainer', 'slurm-step')):
            sys.exit(f'FATAL: SEED_ISOLATION_MODE={ISOLATION_MODE!r} is not an isolation mode of '
                     f'SEED_BACKEND={EXECUTION_BACKEND!r} (apptainer: systemd-scope or slurm-step)')
        CAMPAIGN_EFFECTIVE['isolation_mode'] = ISOLATION_MODE
    try:
        seed_arms.check_campaign(
            COMPARISON_CFG.campaign, CAMPAIGN_EFFECTIVE,
            scopes=seed_arms.campaign_scopes(arm=ARM_CFG.arm, calcheck=CALCHECK,
                                             defense=ARM_CFG.defense,
                                             campaign=COMPARISON_CFG.campaign),
            arm=ARM_CFG.arm,
            k=COMPARISON_CFG.k, record=COMPARISON_CFG.record, equix=COMPARISON_CFG.equix,
            attacker_workers=ATTACKER_WORKERS,
            solver_workers=ARM_CFG.attacker_solver_workers,
            attacker_cores=COMPARISON_CFG.attacker_cores, run_idx=RUN_IDX,
            legit_seed=LEGIT_SEED, attacker_seeds=ATTACKER_SEEDS, profile=CAMPAIGN_PROFILE,
            topology={'server': SERVER_HOST,
                      'asn': {'legit': LEGIT_ASN, 'attacker': ATTACKER_ASN},
                      'legit_hosts': LEGIT_HOSTS, 'attacker_hosts': ATTACKER_HOSTS})
    except seed_arms.ArmConfigError as exc:
        sys.exit(f'FATAL: {exc}')

# ---------------------------------------------------------------- build

emu = Emulator()
base = Base()
routing = Routing()
ebgp = Ebgp()

SCENARIO = 'attack'


def provision(node, *, client=False, server=False):
    node.addSoftware('python3-pip')
    if COMPARISON_CFG is None:
        node.addBuildCommand('pip3 install --break-system-packages pycryptodome')
    else:
        node.addBuildCommand('pip3 install --break-system-packages '
                             f'pycryptodome=={seed_arms.COMPARISON_PYCRYPTODOME}')
    if client or (server and LEVEL is not None and ARM_CFG.arm == seed_arms.ARM_VDF):
        # C2 (D2): the VDF server verifies with gmpy2 at its pin, from a wheel only (a build
        # without one fails loudly). Campaign fixes OPEN-5a (owner, 2026-11-08): every client
        # node installs the same wheel, since the clients' VDF eval and proof run on gmpy2
        # integers (D-8 revised); the client image is the campaign image + this wheel only
        node.addBuildCommand('pip3 install --break-system-packages --only-binary=:all: '
                             f'gmpy2=={seed_arms.GMPY2_PIN}')
    node.addSharedFolder(MOUNT, HOST_PROJECT_DIR)
    if client and COMPARISON_CFG is not None:
        # M6: a client sees an empty read-only file where the server's HMAC key is
        node.addSharedFolder(MASTER_KEY, '/dev/null', read_only=True)


def node_info(node, name, route_to=None):
    """Comparison mode: the node's facts, before its server or clients start; a client
    node also records its source address toward the server (C5)."""
    if COMPARISON_CFG is not None:
        node.appendStartCommand(
            seed_arms.node_info_command(mount=MOUNT, results_dir=RESULTS_DIR, name=name,
                                        route_to=route_to),
            fork=False, isPostConfigCommand=True)


def client_command(name, count, interval, jitter, seed, tag, delay,
                   split_abandon=False, initial_delay_max=None,
                   phase_b_delay=0.0, solver_workers=1, duration_s=None, solve_timeout=None,
                   token_epoch_s=None):
    """C2: ``duration_s`` (a time-bounded run) bounds the client's own schedule (--duration,
    with the level's ``solve_timeout`` of its role, the pinned socket timeout and, for an
    abandoning attacker, ``token_epoch_s``), so no timeout wrapper ends it."""
    out = f'{RESULTS_DIR}/clients/{name}'
    jitter_arg = f'--jitter {jitter} ' if jitter else ''
    abandon_arg = '--split-abandon ' if split_abandon else ''
    delay_arg = (f'--initial-delay-max {initial_delay_max} '
                 if initial_delay_max is not None else '')
    phase_b_delay_arg = (f'--phase-b-delay {phase_b_delay} '
                         if phase_b_delay > 0 else '')

    if count > 0 or duration_s is not None:
        timeout_prefix = ''
    else:
        duration = MEASURED if tag != 'control' and not split_abandon else WINDOW_B_SEC
        timeout_prefix = f'timeout {duration} '

    command = (
        f'sleep {delay} && cd {MOUNT} && '
        f'{timeout_prefix}'
        f'PYTHONPATH={MOUNT} python3 -u -m src.dos.vdf_client '
        f'-t {SERVER_IP} -p {SERVER_PORT} '
        f'--count {count} --interval {interval} {jitter_arg}'
        f'{abandon_arg}{delay_arg}{phase_b_delay_arg}'
        f'--seed {seed} --tag {tag} '
        f'--protocol-mode split '
        f'> {out}.jsonl 2> {out}.err'
    )
    if ARM_CFG.unified:
        # C5 (OD-10): the run id in every client row, from manifest v11 on
        run_id = RUN_NAME if COMPARISON_CFG is not None and seed_arms.evidence_v11(
            COMPARISON_CFG.campaign) else None
        command = seed_arms.unified_client_command(
            command, ARM_CFG, mount=MOUNT, solver_workers=solver_workers,
            backend_options=BACKEND_OPTIONS, run_id=run_id, duration_s=duration_s,
            solve_timeout=solve_timeout,
            socket_timeout=None if duration_s is None else seed_arms.CLIENT_SOCKET_TIMEOUT,
            token_epoch_s=token_epoch_s,
            split_read_timeout=(seed_arms.CLIENT_SPLIT_READ_TIMEOUT if COMPARISON_CFG is not None
                                and seed_arms.v13_campaign(COMPARISON_CFG.campaign) else None))
    if COMPARISON_CFG is not None:
        command = seed_arms.comparison_client_command(command, ctrl=CTRL_DIR, name=name)
    return command


# ---------------------------------------------------------------- fabric
base.createInternetExchange(100)

# ---------------------------------------------------------------- AS-150: server
as150 = base.createAutonomousSystem(150)
as150.createNetwork('net0')
as150.createRouter('router0').joinNetwork('net0').joinNetwork('ix100')

server = as150.createHost('vdf-server')
server.joinNetwork('net0', address=SERVER_IP)
provision(server, server=True)
node_info(server, 'vdf-server')

if COMPARISON_CFG is None:
    V13_SERVER_ARGS = ''
COMPARISON_SERVER_ARGS = '' if COMPARISON_CFG is None else \
    seed_arms.comparison_server_args(ARM_CFG, results_dir=RESULTS_DIR, run_name=RUN_NAME)
# C2 (A25-28 (b), D2): the pinned v11 server flags; the PoW server command keeps only the
# escalation TTL (the other two are VDF-only, seed_arms.VDF_ONLY_SERVER_FLAGS)
TIME_BOUNDED_SERVER_ARGS = '' if LEVEL is None else (
    f'--escalation-ttl {seed_arms.ESCALATION_TTL} '
    f'--split-read-timeout {seed_arms.SPLIT_READ_TIMEOUT} '
    f'--verifier {seed_arms.SERVER_VERIFIER} ')
SERVER_COMMAND = (
    f'cd {MOUNT} && '
    f'PYTHONPATH={MOUNT} VDF_PARAMS_FILE={MOUNT}/{PARAMS_FILE} '
    f'python3 -u -m src.dos.detection_server '
    f'--host 0.0.0.0 --port {SERVER_PORT} '
    f'--growth-model {GROWTH_MODEL} '
    f'--max-conn {MAX_CONN} --window {WINDOW} '
    f'--randomness {RANDOMNESS} '
    f'--hold-time {HOLD_TIME} '
    f'--decay-interval {DECAY_INTERVAL} '
    f'--selector-mode {SELECTOR_MODE} '
    f'{STATELESS_ARGS}'
    f'--pending-ttl {PENDING_TTL} '
    f'--base-t {BASE_T} '
    f'--protocol-mode split '
    f'--record-lists off '
    f'{TIME_BOUNDED_SERVER_ARGS}'
    f'{V13_SERVER_ARGS}'
    f'--metrics-csv-path {RESULTS_DIR}/metrics.csv '
    f'--verdicts-jsonl-path {RESULTS_DIR}/phase_b_verdicts.jsonl '
    f'--metrics-interval {METRICS_INTERVAL} '
    f'{SHUTDOWN_ARG}'
    f'--idle-timeout {IDLE_TIMEOUT_SEC} '
    f'--drain-timeout {DRAIN_TIMEOUT_SEC} '
    f'--strict-exit '
    f'{COMPARISON_SERVER_ARGS}'
    f'> {RESULTS_DIR}/server.log 2>&1'
)
if ARM_CFG.arm != seed_arms.ARM_VDF:
    SERVER_COMMAND = seed_arms.pow_server_command(SERVER_COMMAND, ARM_CFG, mount=MOUNT,
                                                  results_dir=RESULTS_DIR,
                                                  backend_options=BACKEND_OPTIONS)
if COMPARISON_CFG is not None:
    SERVER_COMMAND = seed_arms.stoppable_server_command(SERVER_COMMAND, mount=MOUNT,
                                                        ctrl=CTRL_DIR)
if CALCHECK:
    SERVER_COMMAND = seed_arms.calcheck_agent_command(mount=MOUNT, results_dir=RESULTS_DIR,
                                                      node='vdf-server')
    # The check measures the VDF on the server node too (its eval and proof run on gmpy2
    # integers, D-8 revised), and a check has no level, so provision() installed no gmpy2
    # here: the same wheel after the same pycryptodome pin as on every client node and on
    # the VDF server of a time-bounded run (one image). Calibration check only: no line of
    # this block runs in a render of a server or a client (cluster-l40 job 645, 2026-11-11)
    server.addBuildCommand('pip3 install --break-system-packages --only-binary=:all: '
                           f'gmpy2=={seed_arms.GMPY2_PIN}')
server.appendStartCommand(
    SERVER_COMMAND,
    fork=True,
    isPostConfigCommand=True,
)

# ---------------------------------------------------------------- AS-151: legit
as151 = base.createAutonomousSystem(LEGIT_ASN)
as151.createNetwork('net0')
as151.createRouter('router0').joinNetwork('net0').joinNetwork('ix100')

for host in HOSTS['legit']:
    name = host['name']
    legit = as151.createHost(name)
    legit.joinNetwork('net0', address=host['ip'])
    provision(legit, client=True)
    node_info(legit, name, route_to=SERVER_IP)

    if CALCHECK:
        legit.appendStartCommand(
            seed_arms.calcheck_agent_command(mount=MOUNT, results_dir=RESULTS_DIR,
                                             node=name),
            fork=True, isPostConfigCommand=True)
        continue
    cohort = LEGIT_COHORTS.get(host.get('cohort'))
    if LEVEL is None:
        timing = {'count': cohort['legit_count'] if cohort else LEGIT_COUNT,
                  'delay': BGP_WARMUP_SEC}
    else:
        # C2: a time-bounded legit host (its cohort has no count) runs from the timeline's
        # legit start until the tail after the attack, at its role's solve timeout of the level
        timing = {'count': 0, 'delay': SCHEDULE['legit_start_s'],
                  'duration_s': SCHEDULE['legit_duration_s'],
                  'solve_timeout': LEVEL['solve_timeout_s']['legit']}
    legit.appendStartCommand(
        client_command(
            name=name,
            interval=cohort['legit_interval'] if cohort else LEGIT_INTERVAL,
            jitter=cohort['legit_jitter'] if cohort else LEGIT_JITTER,
            seed=HOST_SEEDS[name],
            tag='legit',
            **timing,
        ),
        fork=True,
        isPostConfigCommand=True,
    )

# ---------------------------------------------------------------- AS-152: attacker
as152 = base.createAutonomousSystem(ATTACKER_ASN)
as152.createNetwork('net0')
as152.createRouter('router0').joinNetwork('net0').joinNetwork('ix100')

for host in HOSTS['attacker']:
    name = host['name']
    attacker = as152.createHost(name)
    attacker.joinNetwork('net0', address=host['ip'])
    provision(attacker, client=True)
    node_info(attacker, name, route_to=SERVER_IP)

    if CALCHECK:
        attacker.appendStartCommand(
            seed_arms.calcheck_agent_command(mount=MOUNT, results_dir=RESULTS_DIR,
                                             node=name),
            fork=True, isPostConfigCommand=True)
    # OD-9: the host's start offset, if any, after the nominal attack start
    offset = host.get('start_offset_s', 0)
    if LEVEL is None:
        timing = {'count': ATTACKER_COUNT}
    else:
        # C2: a time-bounded attacker process runs the level's warm-up + D at its role's solve
        # timeout, abandoning a solve at its token's expiry where the level says so (D4)
        timing = {'count': 0, 'duration_s': SCHEDULE['attacker_duration_s'],
                  'solve_timeout': LEVEL['solve_timeout_s']['attacker'],
                  'token_epoch_s': EPOCH_DURATION if LEVEL['abandon'] else None}
    for w in range(1, 0 if CALCHECK else ATTACKER_WORKERS + 1):
        attacker.appendStartCommand(
            client_command(
                name=f'{name}-w{w}',
                interval=ATTACKER_INTERVAL,
                jitter=None,
                seed=HOST_SEEDS[name][w - 1],
                tag=f'attacker-w{w}',
                delay=ATTACK_START + offset if offset else ATTACK_START,
                split_abandon=ATTACKER_ABANDON,
                initial_delay_max=seed_arms.ATTACKER_INITIAL_DELAY_MAX,
                phase_b_delay=PHASE_B_DELAY,
                solver_workers=ARM_CFG.attacker_solver_workers,
                **timing,
            ),
            fork=True,
            isPostConfigCommand=True,
        )

# ---------------------------------------------------------------- peering
ebgp.addRsPeers(100, [150, 151, 152])

emu.addLayer(base)
emu.addLayer(routing)
emu.addLayer(ebgp)

emu.render()
# D-F: comparison renders leave out SEED's internet-map container (it would share core 1).
emu.compile(Docker() if COMPARISON_CFG is None else Docker(internetMapEnabled=False),
            './output', override=True)

# ---------------------------------------------------------------- scenario marker
with open('./output/.scenario', 'w') as f:
    f.write(f'{SCENARIO}\n{GROWTH_MODEL}\n{SELECTOR_MODE}\n{RUN_DIR_REL}\n')

# ---------------------------------------------------------------- manifest
run_dir_abs = os.path.join(HOST_PROJECT_DIR, RUN_DIR_REL)
os.makedirs(os.path.join(run_dir_abs, 'clients'), exist_ok=True)
COMPARISON_ITEMS = []
if COMPARISON_CFG is not None:
    for sub in ('server_logs', 'ctrl', 'nodes') + (('calcheck/ctrl', 'calcheck/raw')
                                                   if CALCHECK else ()):
        os.makedirs(os.path.join(run_dir_abs, sub), exist_ok=True)
    stop_fifo = os.path.join(run_dir_abs, 'ctrl', 'server.stop')
    if not os.path.exists(stop_fifo):
        os.mkfifo(stop_fifo, 0o600)
    # (process, host, seed) of every client, legit hosts first, in the order of the manifest
    CLIENTS = [] if CALCHECK else [
        (h['name'], h['name'], HOST_SEEDS[h['name']]) for h in HOSTS['legit']] + [
        (f"{h['name']}-w{w}", h['name'], HOST_SEEDS[h['name']][w - 1])
        for h in HOSTS['attacker'] for w in range(1, ATTACKER_WORKERS + 1)]
    COMPARISON_ITEMS = seed_arms.comparison_manifest_items(
        ARM_CFG, COMPARISON_CFG, run_name=RUN_NAME, run_dir_rel=RUN_DIR_REL,
        expected_clients=[proc for proc, _host, _seed in CLIENTS], clients=CLIENTS)
    # Effective values the base manifest below does not record (F-01).
    # --pending-ttl is a VDF-only server flag (stripped for a PoW server): VDF runs only.
    COMPARISON_ITEMS += [('campaign_profile', CAMPAIGN_PROFILE)]
    # F-02: the host this run (or calibration check) ran on, as the records name theirs
    COMPARISON_ITEMS += [('host_fingerprint', seed_arms.host_fingerprint()),
                         ('host_fingerprint_source', seed_arms.HOST_FINGERPRINT_SOURCE)]
    COMPARISON_ITEMS += [('decay_interval', DECAY_INTERVAL)] + (
        [('pending_ttl', PENDING_TTL)] if ARM_CFG.arm == seed_arms.ARM_VDF else []) + [
                         ('metrics_interval', METRICS_INTERVAL),
                         ('client_binding', CLIENT_BINDING), ('legit_seed', LEGIT_SEED),
                         ('attacker_seeds', ','.join(map(str, ATTACKER_SEEDS)))]
    # F-19 provenance: where this run's code came from on the host and where the nodes see
    # it. Recorded, never required to be the same across machines.
    COMPARISON_ITEMS += [('host_project_dir', HOST_PROJECT_DIR),
                         ('host_project_dir_source', HOST_PROJECT_DIR_SOURCE),
                         ('container_project_dir', MOUNT)]
    if CALCHECK:
        COMPARISON_ITEMS += seed_arms.calcheck_manifest_items(CALCHECK_INFO)
    else:
        # C4: the server's flags as started; the validator's rate-limit replay needs
        # --record-lists off and --hold-time 0 among them
        COMPARISON_ITEMS += [('server_args', seed_arms.server_args(SERVER_COMMAND))]
    if LEVEL is not None:
        # C2: the level, its record and gate, the schedule, the per-role solve timeouts, the
        # abandon, the v11 contract values and the core budget
        COMPARISON_ITEMS += seed_arms.time_bounded_manifest_items(
            COMPARISON_CFG.campaign, LEVEL, arm=ARM_CFG.arm, epoch_s=EPOCH_DURATION)
    # F-06 (stage 1): the v13 pins' effective values (manifest_version 13 and later)
    COMPARISON_ITEMS += seed_arms.v13_manifest_items(COMPARISON_CFG.campaign, CAMPAIGN_EFFECTIVE,
                                                     arm=ARM_CFG.arm)

# C2: a time-bounded run has no count, count-based window or single solve timeout (its
# schedule and per-role timeouts are the level's, COMPARISON_ITEMS)
COUNT_BASED_ITEMS = ('legit_count', 'attacker_count', 'window_a_sec', 'window_b_sec',
                     'window_c_sec', 'solve_timeout')
with open(os.path.join(run_dir_abs, 'run_manifest.txt'), 'w') as f:
    for key, value in [item for item in [
        ('experiment', EXPERIMENT),
        ('scenario', SCENARIO),
        ('selector_mode', SELECTOR_MODE),
        ('growth_model', GROWTH_MODEL),
        ('base_t', BASE_T),
        ('run_idx', RUN_IDX),
        ('run_stamp', RUN_STAMP),
        ('run_dir', RUN_DIR_REL),
        ('max_conn', MAX_CONN),
        ('window', WINDOW),
        ('modulus_bits', MODULUS_BITS),
        ('randomness', RANDOMNESS),
        ('hold_time', HOLD_TIME),
        ('count_based', COUNT_BASED),
        ('legit_count', LEGIT_COUNT),
        ('legit_interval', LEGIT_INTERVAL),
        ('legit_jitter', LEGIT_JITTER),
        ('attacker_count', ATTACKER_COUNT),
        ('attacker_interval', ATTACKER_INTERVAL),
        ('attacker_workers', ATTACKER_WORKERS),
        ('attacker_abandon', ATTACKER_ABANDON),
        ('phase_b_delay', PHASE_B_DELAY),
        ('epoch_duration', EPOCH_DURATION),
        ('shutdown_after', 'driver' if COMPARISON_CFG is not None else SHUTDOWN_AFTER or (
            LEGIT_COUNT + ATTACKER_COUNT * ATTACKER_WORKERS + 10
            if COUNT_BASED else 'idle-timeout')),
        ('bgp_warmup_sec', BGP_WARMUP_SEC),
        ('window_a_sec', WINDOW_A_SEC),
        ('window_b_sec', WINDOW_B_SEC),
        ('window_c_sec', WINDOW_C_SEC),
        ('idle_timeout_sec', IDLE_TIMEOUT_SEC),
        ('drain_timeout_sec', DRAIN_TIMEOUT_SEC),
        ('legit_seed_base', 10_000 * RUN_IDX),
        ('attacker_seed_base', 10_000 * RUN_IDX + 2000),
    ] + LAYOUT.manifest_items(RESOLUTION)
            + seed_arms.manifest_items(ARM_CFG, repo_root=HOST_PROJECT_DIR)
            if LEVEL is None or item[0] not in COUNT_BASED_ITEMS] + COMPARISON_ITEMS:
        f.write(f'{key}={value}\n')

mode_label = 'count-based' if COUNT_BASED else 'time-bounded' if LEVEL else 'time-based'
print(f'[*] Rendered scenario={SCENARIO} growth={GROWTH_MODEL} '
      f'selector={SELECTOR_MODE} base_t={BASE_T} mode={mode_label} '
      f'run={RUN_NAME}')
print(f'[*] Modulus: {MODULUS_BITS} bits')
if not ARM_CFG.is_default:
    print(f'[*] Arm: {ARM_CFG.arm} client={ARM_CFG.client_impl}')
print(f'[*] Run directory: {RUN_DIR_REL}')
print(f'[*] Results class: {RESOLUTION.results_class} ({RESOLUTION.source}'
      f'{"; " + RESOLUTION.evidence if RESOLUTION.evidence else ""})')
if COUNT_BASED:
    # DRY-1: every host's requests (a legit host that names a cohort sends its count)
    legit_total = sum((LEGIT_COHORTS.get(h.get('cohort')) or {}).get('legit_count', LEGIT_COUNT)
                      for h in HOSTS['legit'])
    attacker_processes = ATTACKER_WORKERS * len(HOSTS['attacker'])
    total = legit_total + ATTACKER_COUNT * attacker_processes
    print(f'[*] Connections: {legit_total} legit + '
          f'{ATTACKER_COUNT}x{attacker_processes} attacker = {total}')
elif LEVEL is not None:
    print(f'[*] Time-bounded at {LEVEL["name"]} (T = {LEVEL["t"]}): legit from '
          f'{SCHEDULE["legit_start_s"]}s for {SCHEDULE["legit_duration_s"]}s, attack from '
          f'{ATTACK_START}s for {SCHEDULE["attacker_duration_s"]}s')
else:
    print(f'[*] Time-based: {MEASURED}s measured, '
          f'attack starts at {ATTACK_START}s')
