#!/usr/bin/env python3
"""
SEED topology for the legitimate-client cost experiment.

One topology, two conditions. The condition is chosen with the CONDITION
environment variable and changes exactly one server flag:

  CONDITION=no-challenge  --max-conn 5   no legitimate client is challenged
  CONDITION=min-challenge --max-conn 0   every connection is challenged

The delta between them is the result of the experiment: what a legitimate
user pays for the protection being switched on.

AS-150  vdf-server     10.150.0.100
AS-151  legit-1..4     10.151.0.{101..104}
        control-1      10.151.0.200
AS-152  present for topology parity, but empty

--------------------------------------------------------------------------
WHY ONE FILE AND NOT TWO

The delta is only meaningful if everything except the condition is held
fixed. Two separate topology files drift: a host added here, a sleep
changed there, and the difference between conditions stops being the
difference the experiment names. Sharing the file makes drift impossible
rather than merely unlikely.

This is also why control-1 keeps running in BOTH conditions even though
its verdict only matters in one. Removing it would change the container
count, the CPU contention, and the connection total between conditions --
turning a one-variable comparison into a two-variable one.

--------------------------------------------------------------------------
THRESHOLD ARITHMETIC

The server flags on  connection_count > max_conn_per_ip  (strict), where
connection_count is that IP's connections inside the 60s window. Rate
limiting is per source IP: ConnectionState keys _connection_tracker by
ip_address, so no client can push another over the line.

  --max-conn 5 : the SIXTH connection in the window is challenged, not the
                 fifth. Legit clients pace at --interval 20 --jitter 0.1,
                 worst case an 18s gap, so at most 4 land in any window --
                 two below the trip point.

  --max-conn 0 : 1 > 0 holds on the very first connection, so every
                 connection is challenged, including a client's first.
                 This is why the condition uses 0 and not 1: with 1, each
                 client's opening connection would slip through free and
                 quietly dilute the delta.

--------------------------------------------------------------------------
VERDICT LOGIC -- the check inverts between conditions

  no-challenge   control-1 MUST be challenged (it dials at --interval 2),
                 and no legit connection may be. The control exists
                 because "zero challenges" is also what a dead server, an
                 unconverged fabric, or a blocked FORWARD chain produces.
                 Without it the null result proves nothing.

  min-challenge  EVERY connection must be challenged. Here the condition
                 validates itself -- an unchallenged row means the flag
                 did not take effect -- so control-1 is along only for
                 topology parity.

--------------------------------------------------------------------------
ESCALATION -- read before interpreting min-challenge

In stateful mode the selector raises T for repeat offenders and resets it
only when an IP drops back below the threshold (_unflag_ip ->
reset_ip_difficulty). Under --max-conn 0 an IP is never below the
threshold, so T climbs across that client's 10 connections and never
resets.

The consequence: min-challenge does NOT produce ten samples at minimum T.
It produces, per client, one sample at minimum T (the first connection)
followed by nine at increasing T.

Do not average over them. The client JSONL records T per request, so
group by T:

  - the minimum-T rows are the answer to "what does a legitimate user pay"
  - the higher-T rows are a free difficulty sweep -- conditions 3 to 5 of
    the design, obtained without extra runs

Ten minimum-T samples per repetition is thin, which is the real reason
the protocol calls for eight repetitions: 80 samples, not 8.

If the selector gains a constant-difficulty growth model later, set
GROWTH_MODEL to it for this condition and the whole complication goes
away.

--------------------------------------------------------------------------
MODULUS SIZE

Timings taken against a small modulus mean nothing. This script reads
data/vdf_params.txt, records the bit length in the manifest, and REFUSES
to render min-challenge below MIN_MODULUS_BITS. Override with
ALLOW_SMALL_MODULUS=1 for a fast sanity run -- the manifest still records
the true size, so such a run can never be mistaken for a real one later.

no-challenge is not gated: no VDF is ever computed there.

--------------------------------------------------------------------------
OTHER THINGS THAT SILENTLY CHANGE RESULTS

  --hold-time 0   The server default is 30. Every granted connection would
                  otherwise be held open for 30s, which stretches the real
                  inter-arrival gap past --interval and inflates
                  active_connection_count -- which is fed to the selector
                  as instantaneous load and raises T. Both make the
                  measured configuration differ from the declared one.

  2> ...err       stderr merged into the JSONL stream corrupts it; the
                  parser then either dies or silently skips lines.

  staggered start Identical sleeps make all clients dial at the same
                  instant. --jitter only perturbs subsequent intervals,
                  not the first.

  env-driven seeds
                  Hardcoded seeds make repetition N a byte-identical
                  replay of repetition 1.

Still unfixable from here: the server writes connections_*.csv to a
hardcoded PROJECT_ROOT/logs with mode='w'. Every run overwrites the last.
run_baseline.sh rescues that directory into the run directory immediately
after shutdown.

--------------------------------------------------------------------------
OUTPUT LAYOUT

  experiments/results/<class>/<experiment>/<selector-mode>/<timestamp>_r<idx>/
      run_manifest.txt     every parameter that shaped these numbers, the results
                           class and the host (scripts/lib/results_layout.py)
      server.log           stdout + TERMINATION line
      clients/*.jsonl      record stream
      clients/*.err        stderr, kept separate so the JSONL parses
      logs/                the server's CSVs, rescued after shutdown
      VALID | VOID         verdict marker written by run_baseline.sh

<class> is RESULTS_CLASS when set (RESULTS_CLASS=misc for an ad-hoc smoke run), else
exp-h100 on a host with an H100 GPU and exp-pc on any other (RESULTS_HOST_CLASS replaces
that detection). <experiment> defaults to seed-<condition>, so the two conditions never
share a directory. Stateful and stateless are separate levels below that:
they are different systems and their samples are never pooled. Putting
the split in the path makes accidental pooling during analysis impossible
rather than merely discouraged.

--------------------------------------------------------------------------
RUNNING

    ./experiments/seed/run_baseline.sh 1
    CONDITION=min-challenge ./experiments/seed/run_baseline.sh 1

The design calls for interleaved order, not one condition run to
completion and then the other. If the host changes state over the hour,
running blocks makes that drift look like the delta:

    for i in $(seq 1 8); do
      ./experiments/seed/run_baseline.sh "$i" || break
      CONDITION=min-challenge ./experiments/seed/run_baseline.sh "$i" || break
    done

Manual equivalent of one render (from the checkout; the project directory is
--project-dir PATH, else $PROJECT_DIR, else the checkout that holds this script):
    CONDITION=min-challenge RUN_IDX=1 \
      "$SEED_PYTHON" experiments/seed/topologies/vdf_seed_baseline.py
    cd output && docker compose build
    sudo iptables -P FORWARD ACCEPT
    docker compose up -d

./output/ is shared with vdf_seed_topology.py and is wiped on every
render. The .scenario marker written at the end lets run_baseline.sh turn
a stale build into a loud failure instead of a silent wrong-topology run.
"""

import os
import sys

from seedemu.compiler import Docker
from seedemu.core import Emulator
from seedemu.layers import Base, Routing, Ebgp


# ---------------------------------------------------------------- config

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

# Server default port (65432) is used on both ends; --port is not passed.
# PARAMS_FILE is hardcoded in detection_server.py and is not configurable
# by flag or environment variable, so nothing is passed for it here.

# --- Condition --------------------------------------------------------

CONDITION_NO_CHALLENGE = 'no-challenge'
CONDITION_MIN_CHALLENGE = 'min-challenge'

CONDITION = os.environ.get('CONDITION', CONDITION_NO_CHALLENGE)
if CONDITION not in (CONDITION_NO_CHALLENGE, CONDITION_MIN_CHALLENGE):
    sys.exit(f'FATAL: CONDITION must be {CONDITION_NO_CHALLENGE} or '
             f'{CONDITION_MIN_CHALLENGE}, got {CONDITION!r}')

# The single flag that separates the two conditions. See the threshold
# arithmetic in the header for why min-challenge uses 0 rather than 1.
MAX_CONN = 5 if CONDITION == CONDITION_NO_CHALLENGE else 0

SELECTOR_MODE = os.environ.get('SELECTOR_MODE', 'stateful')

# Defaults to seed-<condition>, so the two conditions land in separate
# result trees without the caller having to remember to set it.
EXPERIMENT = os.environ.get('EXPERIMENT', f'seed-{CONDITION}')

# Repetition index. Drives every client seed, so repetition N is a
# genuinely independent sample rather than a byte-identical replay.
RUN_IDX = int(os.environ.get('RUN_IDX', '1'))

# --- Output layout ----------------------------------------------------
#
# Timestamp first inside the leaf name so a plain `ls` sorts runs
# chronologically. RUN_STAMP is supplied by run_baseline.sh so the shell
# and this script agree on one directory; the fallback exists only for
# manual invocation, and means a hand-run never silently lands on top of
# a scripted one.
RUN_STAMP = os.environ.get('RUN_STAMP')
if RUN_STAMP is None:
    from datetime import datetime
    RUN_STAMP = datetime.now().strftime('%Y-%m-%d_%H%M%S')

RUN_NAME = f'{RUN_STAMP}_r{RUN_IDX}'
# The results class (scripts/lib/results_layout.py), resolved once, here on the host.
try:
    LAYOUT = seed_arms.results_layout(HOST_PROJECT_DIR)
    RESOLUTION = LAYOUT.resolve(seed_arms.results_kind(os.environ))
    RUN_DIR_REL = LAYOUT.run_dir(RESOLUTION.results_class, EXPERIMENT, SELECTOR_MODE, RUN_NAME)
except ValueError as exc:      # ArmConfigError and ResultsLayoutError
    sys.exit(f'FATAL: {exc}')

# Container-side view of the same directory, via the bind mount.
RESULTS_DIR = f'{MOUNT}/{RUN_DIR_REL}'
RUN_TAG = RUN_NAME

# --- Clients ----------------------------------------------------------

N_LEGIT = 4
LEGIT_COUNT = 20
LEGIT_INTERVAL = 20
LEGIT_JITTER = 0.1

CONTROL_IP = '10.151.0.200'
CONTROL_COUNT = 20
CONTROL_INTERVAL = 2

# --- Selector ---------------------------------------------------------
# Stated explicitly rather than inherited from argparse defaults, so a run
# is reproducible from this file alone.
GROWTH_MODEL = 'logistic'
RANDOMNESS = 0.0
MASTER_KEY_ARG = (
    f'--master-key-file {MOUNT}/data/master.key '
    if SELECTOR_MODE == 'stateless' else ''
)

# --- Arm (F-04) ---------------------------------------------------------
# Default: the frozen VDF server and src.dos.vdf_client. See seed_arms.py.
try:
    ARM_CFG = seed_arms.arm_config_from_env(os.environ, selector_mode=SELECTOR_MODE,
                                            repo_root=HOST_PROJECT_DIR)
except seed_arms.ArmConfigError as exc:
    sys.exit(f'FATAL: {exc}')
# D-A3: the defense-off run belongs to the attack topology (run_comparison.sh) only
if ARM_CFG.defense != seed_arms.DEFENSE_ON:
    sys.exit('FATAL: DEFENSE=off is the attack topology\'s comparison-only defense-off run '
             '(D-A3); the baseline topology runs defended only')

# --- Timing -----------------------------------------------------------

BGP_WARMUP_SEC = 90
STAGGER_STEP_SEC = 2

EXPECTED_CONNECTIONS = N_LEGIT * LEGIT_COUNT + CONTROL_COUNT

# Must exceed the largest expected inter-arrival gap, and must NOT be
# derived from VDF computation time. Under min-challenge every connection
# blocks on a solve, so the observed gap grows with T; the ceiling is
# raised accordingly. The server only acts on it when zero handlers are
# alive, so it can never interrupt a solve in progress -- it is a liveness
# fallback for a client that died, not a timeout on work.
IDLE_TIMEOUT_SEC = 120 if CONDITION == CONDITION_NO_CHALLENGE else 600
DRAIN_TIMEOUT_SEC = 60 if CONDITION == CONDITION_NO_CHALLENGE else 300

SCENARIO = 'baseline'

# --- Modulus gate -----------------------------------------------------

MIN_MODULUS_BITS = 2047
PARAMS_PATH = os.path.join(HOST_PROJECT_DIR, 'data', 'vdf_params.txt')


def read_modulus_bits(path):
    """Bit length of N from data/vdf_params.txt (first line), or None."""
    try:
        with open(path) as fh:
            return int(fh.readline().strip()).bit_length()
    except (OSError, ValueError):
        return None


MODULUS_BITS = read_modulus_bits(PARAMS_PATH)

if CONDITION == CONDITION_MIN_CHALLENGE:
    if MODULUS_BITS is None:
        sys.exit(f'FATAL: cannot read modulus from {PARAMS_PATH}. '
                 f'Run python src/vdf/gen.py first.')
    if MODULUS_BITS < MIN_MODULUS_BITS and os.environ.get('ALLOW_SMALL_MODULUS') != '1':
        sys.exit(
            f'FATAL: modulus is {MODULUS_BITS} bits, below {MIN_MODULUS_BITS}.\n'
            f'  Timings against a small modulus are not reportable.\n'
            f'  Regenerate data/vdf_params.txt at {MIN_MODULUS_BITS} bits, or set\n'
            f'  ALLOW_SMALL_MODULUS=1 for a sanity run. The manifest records the\n'
            f'  true size either way, so such a run stays identifiable afterwards.'
        )

emu = Emulator()
base = Base()
routing = Routing()
ebgp = Ebgp()


def provision(node, packages=('python3-pip',)):
    """Common setup: Python dependencies and the project bind mount."""
    for package in packages:
        node.addSoftware(package)

    # Ubuntu 24.04 base image is PEP 668 externally-managed.
    node.addBuildCommand('pip3 install --break-system-packages pycryptodome')
    node.addSharedFolder(MOUNT, HOST_PROJECT_DIR)


def client_command(name, count, interval, jitter, seed, tag, delay):
    """
    Build a client start command.

    stdout carries the JSONL record stream and goes to .jsonl; stderr goes
    to a separate .err file. Merging them corrupts the JSONL.
    """
    out = f'{RESULTS_DIR}/clients/{name}'
    jitter_arg = f'--jitter {jitter} ' if jitter else ''
    command = (
        f'sleep {delay} && cd {MOUNT} && '
        f'PYTHONPATH={MOUNT} python3 -u -m src.dos.vdf_client '
        f'-t {SERVER_IP} '
        f'--count {count} --interval {interval} {jitter_arg}'
        f'--seed {seed} '
        f'--tag {tag} '
        f'--protocol-mode split '
        f'> {out}.jsonl 2> {out}.err'
    )
    if ARM_CFG.unified:
        return seed_arms.unified_client_command(command, ARM_CFG, mount=MOUNT)
    return command


# ---------------------------------------------------------------- fabric

base.createInternetExchange(100)


# ---------------------------------------------------------------- AS-150: server

as150 = base.createAutonomousSystem(150)
as150.createNetwork('net0')
as150.createRouter('router0').joinNetwork('net0').joinNetwork('ix100')

server = as150.createHost('vdf-server')
server.joinNetwork('net0', address=SERVER_IP)
provision(server)

# --hold-time 0 is the most consequential flag here: the 30s default
# silently changes both the client arrival pattern and the difficulty the
# selector chooses.
#
# --strict-exit sets the process exit status, but SEED forks this into the
# background, so nothing observes it. The authoritative record is the
# TERMINATION line at the end of server.log, which reports
# completed/expected, the drain result, and output completeness as
# separate fields. run_baseline.sh parses that line.
SERVER_COMMAND = (
    f'cd {MOUNT} && '
    f'PYTHONPATH={MOUNT} '
    f'python3 -u -m src.dos.detection_server '
    f'--host 0.0.0.0 --max-conn {MAX_CONN} '
    f'--selector-mode {SELECTOR_MODE} '
    f'{MASTER_KEY_ARG}'
    f'--growth-model {GROWTH_MODEL} '
    f'--randomness {RANDOMNESS} '
    f'--hold-time 0 '
    f'--base-t 5000 '
    f'--shutdown-after {EXPECTED_CONNECTIONS} '
    f'--idle-timeout {IDLE_TIMEOUT_SEC} '
    f'--drain-timeout {DRAIN_TIMEOUT_SEC} '
    f'--strict-exit '
    f'--protocol-mode split '
    f'> {RESULTS_DIR}/server.log 2>&1'
)
if ARM_CFG.arm != seed_arms.ARM_VDF:
    SERVER_COMMAND = seed_arms.pow_server_command(SERVER_COMMAND, ARM_CFG, mount=MOUNT,
                                                  results_dir=RESULTS_DIR)
server.appendStartCommand(
    SERVER_COMMAND,
    fork=True,
    isPostConfigCommand=True,
)


# ---------------------------------------------------------------- AS-151: clients

as151 = base.createAutonomousSystem(151)
as151.createNetwork('net0')
as151.createRouter('router0').joinNetwork('net0').joinNetwork('ix100')

for i in range(1, N_LEGIT + 1):
    host = as151.createHost(f'legit-{i}')
    host.joinNetwork('net0', address=f'10.151.0.{100 + i}')
    provision(host)

    host.appendStartCommand(
        client_command(
            name=f'legit-{i}',
            count=LEGIT_COUNT,
            interval=LEGIT_INTERVAL,
            jitter=LEGIT_JITTER,
            seed=10_000 * RUN_IDX + i,   # independent per client and repetition
            tag='legit',
            delay=BGP_WARMUP_SEC + i * STAGGER_STEP_SEC,
        ),
        fork=True,
        isPostConfigCommand=True,
    )

# --- control-1 --------------------------------------------------------
# Never part of the measured sample. Under no-challenge it proves the
# challenge path is alive, which is what makes the legit clients' zero a
# finding rather than a fault. Under min-challenge it proves nothing and
# is kept only so the two conditions have identical container counts and
# identical CPU contention. No jitter: the trip point should be crossed
# deterministically.
control = as151.createHost('control-1')
control.joinNetwork('net0', address=CONTROL_IP)
provision(control)

control.appendStartCommand(
    client_command(
        name='control-1',
        count=CONTROL_COUNT,
        interval=CONTROL_INTERVAL,
        jitter=None,
        seed=10_000 * RUN_IDX + 999,
        tag='control',
        delay=BGP_WARMUP_SEC,
    ),
    fork=True,
    isPostConfigCommand=True,
)


# ---------------------------------------------------------------- AS-152: empty

# Kept so the routing fabric matches the attack topology and the baseline
# is not also a topology change. No hosts are created.
as152 = base.createAutonomousSystem(152)
as152.createNetwork('net0')
as152.createRouter('router0').joinNetwork('net0').joinNetwork('ix100')


# ---------------------------------------------------------------- peering

ebgp.addRsPeers(100, [150, 151, 152])

emu.addLayer(base)
emu.addLayer(routing)
emu.addLayer(ebgp)

emu.render()
emu.compile(Docker(), './output', override=True)

# Scenario marker. ./output is shared with vdf_seed_topology.py and
# override=True wipes it on every render, so without this a stale build is
# indistinguishable from a fresh one until the results stop making sense.
# run_baseline.sh refuses to start if line 1 or line 4 does not match.
with open('./output/.scenario', 'w') as f:
    f.write(f'{SCENARIO}\n{CONDITION}\n{SELECTOR_MODE}\n{RUN_DIR_REL}\n')

# Manifest. Every parameter that shapes the numbers, written next to the
# numbers themselves. Without it, the only record of which --max-conn or
# which modulus produced a given directory is this file's git history --
# which does not track which commit produced which run.
run_dir_abs = os.path.join(HOST_PROJECT_DIR, RUN_DIR_REL)
os.makedirs(os.path.join(run_dir_abs, 'clients'), exist_ok=True)

with open(os.path.join(run_dir_abs, 'run_manifest.txt'), 'w') as f:
    for key, value in [
        ('experiment', EXPERIMENT),
        ('scenario', SCENARIO),
        ('condition', CONDITION),
        ('selector_mode', SELECTOR_MODE),
        ('run_idx', RUN_IDX),
        ('run_stamp', RUN_STAMP),
        ('run_dir', RUN_DIR_REL),
        ('max_conn', MAX_CONN),
        ('modulus_bits', MODULUS_BITS),
        ('allow_small_modulus', os.environ.get('ALLOW_SMALL_MODULUS', '0')),
        ('growth_model', GROWTH_MODEL),
        ('randomness', RANDOMNESS),
        ('hold_time', 0),
        ('n_legit', N_LEGIT),
        ('legit_count', LEGIT_COUNT),
        ('legit_interval', LEGIT_INTERVAL),
        ('legit_jitter', LEGIT_JITTER),
        ('control_ip', CONTROL_IP),
        ('control_count', CONTROL_COUNT),
        ('control_interval', CONTROL_INTERVAL),
        ('expected_connections', EXPECTED_CONNECTIONS),
        ('bgp_warmup_sec', BGP_WARMUP_SEC),
        ('stagger_step_sec', STAGGER_STEP_SEC),
        ('idle_timeout_sec', IDLE_TIMEOUT_SEC),
        ('drain_timeout_sec', DRAIN_TIMEOUT_SEC),
        ('legit_seed_base', 10_000 * RUN_IDX),
        ('control_seed', 10_000 * RUN_IDX + 999),
    ] + LAYOUT.manifest_items(RESOLUTION) \
            + seed_arms.manifest_items(ARM_CFG, repo_root=HOST_PROJECT_DIR):
        f.write(f'{key}={value}\n')

print(f'[*] Rendered condition={CONDITION} (--max-conn {MAX_CONN}) '
      f'selector={SELECTOR_MODE} run={RUN_NAME}')
print(f'[*] Modulus: {MODULUS_BITS} bits')
if not ARM_CFG.is_default:
    print(f'[*] Arm: {ARM_CFG.arm} client={ARM_CFG.client_impl}')
print(f'[*] Run directory: {RUN_DIR_REL}')
print(f'[*] Results class: {RESOLUTION.results_class} ({RESOLUTION.source}'
      f'{"; " + RESOLUTION.evidence if RESOLUTION.evidence else ""})')
print(f'[*] Expected connections: {EXPECTED_CONNECTIONS} '
      f'({N_LEGIT}x{LEGIT_COUNT} legit + {CONTROL_COUNT} control)')