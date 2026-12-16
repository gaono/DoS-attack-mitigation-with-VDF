#!/usr/bin/env bash
#
# run_comparison_apptainer.sh -- one SEED comparison run on the Apptainer backend
# (the internal design notes). Same environment
# and exit status as run_comparison.sh, which stays the Docker backend:
#
#   ARM=vdf ATTACKER_K=1 SEED_PYTHON=... APPTAINER_IMAGES=... CALCHECK_RUN=... \
#       ./experiments/seed/run_comparison_apptainer.sh 1
#
# The same preflight, binding, render (SKIP_TEARDOWN=1: the render calls no docker), cpuset
# override and archive as run_comparison.sh; then, instead of docker compose: the node plan
# (lib/apptainer_backend.py plan: the rendered compose file and override are the spec; every
# service's software key must name an image built beforehand under APPTAINER_IMAGES, which
# is verified and read under numactl --membind=0), the network fabric in a private user and
# network namespace (no sudo, no host netfilter: the D-8 FORWARD step does not apply), one
# user scope per node (systemd-run --user --scope; taskset -c <the node's cpus>, numactl
# --membind=0, setarch x86_64 -R inside the container), the host-side cgroup monitor on the
# node scopes (cgroup_monitor.py --cgroup), affinity snapshots of every thread of every node
# when all are up and before the server stops (tools/affinity_sampler.py), then the same
# client wait, server stop, node facts, git state and validator. The run records
# execution_backend=apptainer and pinning_method=affinity; the validator then checks the
# snapshots instead of cgroup cpusets. The campaign manifest must pin both keys for every run
# (v11, plan §2.1; lib/apptainer_backend.py check-pins), else nothing starts
# (BACKEND_NOT_PINNED); the render runs with SEED_BACKEND=apptainer
# SEED_PINNING_METHOD=affinity and compares them with the pins.
#
# Host records (host_env_before.json, host_env_after.json): boot_id, kernel, microcode, the
# cpufreq governor, driver and boost, the scaling_cur_freq of every measured and
# infrastructure cpu of the map, and the lsyncd check (owner APP-6, 2026-11-04): a sync process
# (lsyncd, rsync) owned by the campaign's uid or whose path operands, working directory or open
# files lie under (or above) a campaign path, or a mirror connection owned by the campaign's uid,
# stops the run before the render; seen after the run, or a boot_id, kernel, microcode,
# governor or boost change, it is VOID (the validator also compares them with the calibration
# check's: V-3, mandate 2026-10-30). Every other user's sync process or mirror connection is
# recorded node-wide (host_sync_node_wide, host_sync_foreign_*) and never blocks.
#
# Environment, beyond run_comparison.sh's: APPTAINER_IMAGES (required: the images directory,
# <dir>/<software key>/{image.json,sandbox}); APPTAINER_STATE_DIR (default
# ${TMPDIR:-/tmp}/seed-apptainer: per-run state outside the checkout, the nodes' /run);
# ALLOW_UNBOUND_PILOT=1 (smoke and pilot profiles only, refused for every other profile and
# with CALCHECK=1: a run that is not bound to a passing calibration check of this host still
# runs, recorded as binding_preflight=unbound-pilot; every run records allow_unbound_pilot; the
# validator still checks the binding, so the run is VOID for it, and VOIDs a recorded 1 under
# a campaign-eligible profile).
#
# FABRIC_METHOD (default unshare: today's fabric, one-uid map) or fakeroot (cluster-l40: the fabric
# runs in a dedicated fabric image under apptainer exec --fakeroot --net --network none, see
# lib/apptainer_backend.py), with FABRIC_IMAGE naming that image (a SIF file; fakeroot only). Any
# other value, or a missing image, refuses the run. The fakeroot fabric's user namespace must map
# exactly the user and the user's one /etc/subuid and /etc/subgid range (checked by up), and after
# the teardown no file under its bound plan and state paths may belong to a subordinate id (VOID).
# FABRIC_IMAGE is the fabric image directory (image.sif, the sandbox/ built once by the backend's
# fabric-sandbox, fabric-sandbox.json): the fabric runs from the sandbox with the run's own Apptainer
# tmp directory, removed by down; a stale /tmp/rootfs-* of the user, or a run state directory
# left under the state root by a cut run, refuses the run, and the run removes its own state
# directory when it exits (owner decision 1, 2026-11-03). On a host without the cpufreq sysfs
# interface the host records read "not exposed by host" with host_cpufreq_interface=absent
# (owner decision 2), and a slurm-step run samples /proc/cpuinfo MHz of its measured cpus every
# MHZ_SAMPLE_INTERVAL_S (1 s since campaign fixes stage 8; cpu-mhz.csv;
# cpu_mhz.start|middle|end.<cpu>; a v13 run's validator checks the samples, V-3).
#
# ISOLATION_MODE (default systemd-scope: today's user scopes) or slurm-step (cluster-l40,
# the internal design notes §7): every node and the fabric run as their own
# Slurm job step (srun --overlap) inside the allocation the driver runs in; down scancels them
# (SIGTERM, SIGKILL after Slurm's KillWait, which must be 30 s). Before the render the slurm-step
# driver checks the allocation (every map cpu a primary thread of an allocated core, its siblings
# allocated and no map cpu, not cpu 0, NUMA node 0; the siblings are measured by the runner's
# gate and watcher and by V-4, R1-2), the free space (free-space) and records the node's
# co-tenancy (report only, before and after); after up it records the isolation metadata
# (isolation-lines) and the monitor counts cgroup.threads for pids. Any other value refuses the run.
#
# CALCHECK=1: the in-container calibration check, as run_comparison.sh runs it (largest k,
# ARM=vdf, no binding, no server and no client, CALCHECK_PASS or CALCHECK_FAIL), with one
# difference (owner, 2026-10-30): the throttle evidence is each node scope's own nr_throttled
# and cpu.max of the scope and every ancestor, read on the host around every cell
# (orchestrate --node-scope, analyze --throttle-evidence host-scope), because a node's
# /sys/fs/cgroup is the host's root here.
#
# Campaign runner (run_campaign_apptainer.sh; owner mandate 2026-10-30, §9.4): with
# CAMPAIGN_ATTEMPT_DIR (and CAMPAIGN_ENTRY_ID, CAMPAIGN_ATTEMPT, CAMPAIGN_RETRY,
# CAMPAIGN_ORDER_SHA256) the driver writes the run directory to <dir>/run_dir after the render,
# touches <dir>/started before the first node starts, records the campaign keys, and stops
# waiting for the clients once <dir>/abort exists (the runner's V-4 watcher): it records
# campaign_abort=FOREIGN_LOAD, keeps the abort as campaign_abort.json, and goes on with the
# normal stop, teardown, records and validation (the validator VOIDs it FOREIGN_LOAD).
#
# Never: sudo, a docker command, entering a node's namespaces, removing or truncating
# <repo>/logs, a unit or namespace that is not this run's.
#
# Exit status: 0 VALID (CALCHECK=1: PASS), 1 VOID (FAIL) or failure before the run started.
#
set -uo pipefail

SEED_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_DIR_ORIGIN=env              # recorded as driver_project_dir_origin
[[ -n "${PROJECT_DIR:-}" ]] || PROJECT_DIR_ORIGIN=script
PROJECT_DIR="${PROJECT_DIR:-${SEED_DIR}/../..}"
if ! PROJECT_DIR="$(cd "${PROJECT_DIR}" 2>/dev/null && pwd -P)"; then
    printf '[comparison] FAIL: PROJECT_DIR is not a directory\n' >&2
    exit 1
fi
DRIVER_ROOT="$(cd "${SEED_DIR}/../.." && pwd -P)"
if [[ "${PROJECT_DIR}" != "${DRIVER_ROOT}" ]]; then
    printf "[comparison] FAIL: PROJECT_DIR %s is not this driver's checkout %s; run the driver of %s instead (nothing was started)\n" \
        "${PROJECT_DIR}" "${DRIVER_ROOT}" "${PROJECT_DIR}" >&2
    exit 1
fi
SEED_PYTHON="${SEED_PYTHON:-}"
HOST_PYTHON="${HOST_PYTHON:-python3}"
VALIDATOR="${VALIDATOR:-${SEED_DIR}/validation/validate_seed_run.py}"
BACKEND="${SEED_DIR}/lib/apptainer_backend.py"
CGROUP_ROOT="${CGROUP_ROOT:-/sys/fs/cgroup}"
MONITOR_CORE=""
MONITOR_INTERVAL="${MONITOR_INTERVAL:-1}"
MAX_WAIT_SEC="${MAX_WAIT_SEC:-1800}"
STOP_WAIT_SEC="${STOP_WAIT_SEC:-120}"
POLL_SEC="${POLL_SEC:-2}"
SERVER_LISTEN_WAIT_SEC=15           # well inside the clients' 20 s warm-up (seed_arms)
# stage 8 (F-26): the clock regime the run is in (cold: no spinners, the clients' own idle
# intervals) and the per-core MHz sampler's interval (seconds; v13 pins both)
CLOCK_REGIME=cold
MHZ_SAMPLE_INTERVAL_S=1
EQUIX_LIB_DIR="${HOME}/.local/opt/equix/lib"
APPTAINER_IMAGES="${APPTAINER_IMAGES:-}"
ALLOW_UNBOUND_PILOT="${ALLOW_UNBOUND_PILOT:-0}"
FABRIC_METHOD="${FABRIC_METHOD:-unshare}"
FABRIC_IMAGE="${FABRIC_IMAGE:-}"
ISOLATION_MODE="${ISOLATION_MODE:-systemd-scope}"
FREE_SPACE_FLOOR_MIB="${FREE_SPACE_FLOOR_MIB:-5120}"
TOPOLOGY="experiments/seed/topologies/vdf_seed_attack.py"
# shellcheck source=../../scripts/lib/results_layout.sh
source "${PROJECT_DIR}/scripts/lib/results_layout.sh"

RUN_IDX="${1:-1}"
# R1R-14: the run index names the run and its state directory (removed on exit): digits only
if ! [[ "${RUN_IDX}" =~ ^[1-9][0-9]*$ ]]; then
    printf '[comparison] FAIL: RUN_IDX %q is not a positive integer\n' "${RUN_IDX}" >&2
    exit 1
fi
CALCHECK="${CALCHECK:-0}"
CAMPAIGN_PROFILE="${CAMPAIGN_PROFILE:-campaign}"
ALLOW_VIRTUALIZED_HOST="${ALLOW_VIRTUALIZED_HOST:-0}"
ARM="${ARM:-vdf}"
DEFENSE="${DEFENSE-on}"      # unset = on; an explicit empty value is refused below
RUN_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
EXPERIMENT_GIVEN="${EXPERIMENT:-}"
ATTACKER_K="${ATTACKER_K:-}"
if [[ "${CALCHECK}" == "1" ]]; then
    EXPERIMENT="${EXPERIMENT:-seed-calcheck-${RUN_STAMP}}"
else
    EXPERIMENT="${EXPERIMENT:-seed-comparison}"
fi
LEGIT_HOSTS="${LEGIT_HOSTS:-1}"
ATTACKER_HOSTS="${ATTACKER_HOSTS:-1}"
POW_CALIBRATION_FILE="${POW_CALIBRATION_FILE:-}"

say()  { printf '[comparison] %s\n' "$*"; }
fail() { printf '[comparison] FAIL: %s\n' "$*" >&2; exit 1; }

if [[ "${CALCHECK}" == "1" ]]; then
    RESULTS_KIND=calcheck
elif [[ "${CAMPAIGN_PROFILE}" == "smoke" || "${CAMPAIGN_PROFILE}" == "pilot" ]]; then
    RESULTS_KIND="${CAMPAIGN_PROFILE}"
else
    RESULTS_KIND=experiment
fi
TIME_BOUNDED="$("${HOST_PYTHON}" -c 'import json, sys
print(int(json.load(open(sys.argv[1])).get("schema_version") == 7))' \
    "${PROJECT_DIR}/experiments/seed/campaign_manifest.json" 2>/dev/null)" || TIME_BOUNDED=0
if ! results_layout_resolve "${RESULTS_KIND}"; then
    printf '[comparison] FAIL: cannot resolve the results class (see above)\n' >&2
    exit 1
fi

RUN_NAME="${RUN_STAMP}_r${RUN_IDX}"
INDEX_ARM="${ARM}"
case "${ARM}:${DEFENSE}" in
    hashcash:off|equix:off)
                        RUN_DIR_REL="experiments/results/pow-${ARM}/seed-comparison/${EXPERIMENT}/defense-off/${RUN_NAME}"
                        INDEX_ARM="${ARM}-defense-off" ;;
    hashcash:*|equix:*) RUN_DIR_REL="experiments/results/pow-${ARM}/seed-comparison/${EXPERIMENT}/${RUN_NAME}" ;;
    vdf:off)            RUN_DIR_REL="$(results_layout_run_dir "${EXPERIMENT}" stateless-defense-off "${RUN_NAME}")"
                        INDEX_ARM="vdf-defense-off" ;;
    *)                  RUN_DIR_REL="$(results_layout_run_dir "${EXPERIMENT}" stateless "${RUN_NAME}")" ;;
esac
RUNS_INDEX_REL="$(results_layout_experiment_dir "${EXPERIMENT}")/runs.json"
if [[ -z "${RUN_DIR_REL}" || "${RUNS_INDEX_REL}" == "/runs.json" ]]; then
    printf '[comparison] FAIL: no run directory for EXPERIMENT=%s (see above)\n' "${EXPERIMENT}" >&2
    exit 1
fi
RUN_DIR="${PROJECT_DIR}/${RUN_DIR_REL}"
MANIFEST="${RUN_DIR}/run_manifest.txt"
CTRL="${RUN_DIR}/ctrl"
UNIT_PREFIX="seed-${RUN_NAME}-"
STATE_DIR="${APPTAINER_STATE_DIR:-${TMPDIR:-/tmp}/seed-apptainer}/${RUN_NAME}"
STATE_ROOT="$(dirname "${STATE_DIR}")"
MHZ_PID=""
PLAN="${RUN_DIR}/apptainer-plan.json"

UP=0
DOWN=0
DOWN_FAILED=0
BG_PID=""
MONITOR_PID=""
VOID_REASONS=""
mon_args=()
snap_args=()

void() { say "VOID: $*"; VOID_REASONS+="$*"$'\n'; }
backend() { "${HOST_PYTHON}" "${BACKEND}" "$@"; }
# R1R-13: a long backend command runs in the background and the driver waits for it, so a TERM
# reaches the driver's cleanup (which stops the command first) instead of orphaning it
run_bg() {
    "$@" &
    BG_PID=$!
    local code=0
    wait "${BG_PID}" || code=$?
    BG_PID=""
    return "${code}"
}
stop_bg() {
    if [[ -n "${BG_PID}" ]]; then
        kill -TERM "${BG_PID}" 2>/dev/null
        wait "${BG_PID}" 2>/dev/null
        BG_PID=""
    fi
}

stop_monitor() {
    if [[ -n "${MONITOR_PID}" ]]; then
        if kill -0 "${MONITOR_PID}" 2>/dev/null; then
            kill -TERM "${MONITOR_PID}" 2>/dev/null
        fi
        wait "${MONITOR_PID}"
        local code=$?
        MONITOR_PID=""
        return "${code}"
    fi
    return 0
}

teardown() {
    if (( UP == 1 && DOWN == 0 )); then
        say "stopping the node scopes and the fabric (this run's units only)"
        if ! backend down --plan "${PLAN}"; then
            # R1R-13: retried once; a second failure is the run's VOID (PLAN §7), never a pass
            say "warning: the backend's down reported an error; retrying once"
            backend down --plan "${PLAN}" || DOWN_FAILED=1
        fi
        DOWN=1
    fi
}

# R1R-14: the state directory removed on exit is a direct child of the state root named like a
# run, never anything else
state_dir_is_the_runs() {
    [[ "$(dirname -- "${STATE_DIR}")" == "${STATE_ROOT}" ]] \
        && [[ "$(basename -- "${STATE_DIR}")" =~ ^[0-9]{8}T[0-9]{6}Z_r[1-9][0-9]*$ ]]
}

TOPOLOGY_TMP=""

cleanup() {
    local code=$?
    stop_bg
    stop_monitor >/dev/null 2>&1
    [[ -n "${MHZ_PID}" ]] && kill -TERM "${MHZ_PID}" 2>/dev/null
    teardown
    if [[ "${FABRIC_METHOD}" == "fakeroot" && -d "${STATE_DIR}" ]] && ! state_dir_is_the_runs; then
        say "warning: ${STATE_DIR} is not a run state directory under ${STATE_ROOT}: not removed"
    elif [[ "${FABRIC_METHOD}" == "fakeroot" && -d "${STATE_DIR}" ]]; then
        # owner decision 1: a run leaves no state behind; one left by a cut run is the guard's
        if [[ -f "${PLAN}" ]]; then
            backend remove-run-state --plan "${PLAN}" \
                || say "warning: the run's state directory ${STATE_DIR} could not be removed"
        else
            rm -rf -- "${STATE_DIR}" || say "warning: cannot remove ${STATE_DIR}"
        fi
    fi
    [[ -n "${TOPOLOGY_TMP}" ]] && rm -f "${TOPOLOGY_TMP}/topology.json" "${TOPOLOGY_TMP}/topology.kv" \
        && rmdir "${TOPOLOGY_TMP}" 2>/dev/null
    exit "${code}"
}
trap cleanup EXIT

manifest_get() { sed -n "s/^$1=//p" "${MANIFEST}" | head -1; }

# ------------------------------------------------------------------ preflight
cd "${PROJECT_DIR}" || fail "no ${PROJECT_DIR}"
[[ -n "${SEED_PYTHON}" && -x "${SEED_PYTHON}" ]] \
    || fail "SEED_PYTHON must name the SEED emulator's python (got '${SEED_PYTHON}'); there is no default"
[[ -n "${APPTAINER_IMAGES}" && -d "${APPTAINER_IMAGES}" ]] \
    || fail "APPTAINER_IMAGES must name the directory of the built images (got '${APPTAINER_IMAGES}'); there is no default"
[[ "${CALCHECK}" =~ ^(0|1)$ ]] || fail "CALCHECK must be 0 or 1"
# F-CALK (CAL-K): the calibration check runs at the largest k the campaign manifest configures
if [[ "${CALCHECK}" == "1" ]]; then
    LARGEST_K="$("${HOST_PYTHON}" "${SEED_DIR}/lib/calibration_binding.py" largest-k \
        --campaign-manifest "${PROJECT_DIR}/experiments/seed/campaign_manifest.json")" \
        || fail "cannot read the largest k of the campaign manifest; nothing was started"
    ATTACKER_K="${ATTACKER_K:-${LARGEST_K}}"
fi
[[ "${ATTACKER_K}" =~ ^[1-9][0-9]*$ ]] \
    || fail "ATTACKER_K must be a positive integer, a k of the campaign manifest's attacker_k_allowed (checked with the topology), got '${ATTACKER_K}'"
if [[ "${CALCHECK}" != "1" && "${CAMPAIGN_PROFILE}" == "campaign" && -z "${EXPERIMENT_GIVEN}" ]]; then
    fail "EXPERIMENT must name the batch of a campaign-profile run (OD-13: its runs index and a PoW arm's run directory are the batch's); nothing was started"
fi
[[ "${MAX_WAIT_SEC}" =~ ^[1-9][0-9]*$ && "${STOP_WAIT_SEC}" =~ ^[1-9][0-9]*$ ]] \
    || fail "MAX_WAIT_SEC and STOP_WAIT_SEC must be positive integers (seconds), got '${MAX_WAIT_SEC}' and '${STOP_WAIT_SEC}'"
[[ "${ALLOW_VIRTUALIZED_HOST}" =~ ^(0|1)$ ]] \
    || fail "ALLOW_VIRTUALIZED_HOST must be 0 or 1, got '${ALLOW_VIRTUALIZED_HOST}'"
[[ "${ALLOW_UNBOUND_PILOT}" =~ ^(0|1)$ ]] \
    || fail "ALLOW_UNBOUND_PILOT must be 0 or 1, got '${ALLOW_UNBOUND_PILOT}'"
if [[ "${ALLOW_UNBOUND_PILOT}" == "1" && "${CAMPAIGN_PROFILE}" != "smoke" && "${CAMPAIGN_PROFILE}" != "pilot" ]]; then
    fail "ALLOW_UNBOUND_PILOT=1 is for the smoke and pilot profiles only, not ${CAMPAIGN_PROFILE}; nothing was started"
fi
if [[ "${ALLOW_UNBOUND_PILOT}" == "1" && "${CALCHECK}" == "1" ]]; then
    fail "ALLOW_UNBOUND_PILOT=1 does not apply to CALCHECK=1 (a calibration check binds to nothing); nothing was started"
fi
[[ "${ISOLATION_MODE}" =~ ^(systemd-scope|slurm-step)$ ]] \
    || fail "ISOLATION_MODE must be systemd-scope or slurm-step, got '${ISOLATION_MODE}'; nothing was started"
isolation_args=()
[[ "${ISOLATION_MODE}" == "slurm-step" ]] && isolation_args=(--isolation-mode slurm-step)
[[ "${FABRIC_METHOD}" =~ ^(unshare|fakeroot)$ ]] \
    || fail "FABRIC_METHOD must be unshare or fakeroot, got '${FABRIC_METHOD}'; nothing was started"
fabric_args=()
if [[ "${FABRIC_METHOD}" == "fakeroot" ]]; then
    [[ -n "${FABRIC_IMAGE}" && -d "${FABRIC_IMAGE}" ]] \
        || fail "FABRIC_METHOD=fakeroot needs FABRIC_IMAGE naming the fabric image directory (with its sandbox), got '${FABRIC_IMAGE}'; nothing was started"
    fabric_args=(--fabric-method fakeroot --fabric-image "${FABRIC_IMAGE}")
elif [[ -n "${FABRIC_IMAGE}" ]]; then
    fail "FABRIC_IMAGE applies to FABRIC_METHOD=fakeroot only; nothing was started"
fi
[[ "${DEFENSE}" =~ ^(on|off)$ ]] || fail "DEFENSE must be on or off, got '${DEFENSE}'"
if [[ "${DEFENSE}" == "off" && ( ( "${ARM}" != "vdf" && "${TIME_BOUNDED}" != "1" ) \
        || "${CALCHECK}" == "1" ) ]]; then
    fail "DEFENSE=off is the VDF arm's comparison-only defense-off run (D-A3): not with ARM=${ARM} CALCHECK=${CALCHECK}; nothing was started"
fi
if [[ "${ARM}" == "hashcash" || "${ARM}" == "equix" ]]; then
    MANIFEST_RECORD="$("${HOST_PYTHON}" "${SEED_DIR}/lib/calibration_binding.py" record-path \
        --campaign-manifest "${PROJECT_DIR}/experiments/seed/campaign_manifest.json" --arm "${ARM}")" \
        || fail "cannot read the ${ARM} record the campaign manifest pins"
    if [[ -z "${POW_CALIBRATION_FILE}" ]]; then
        POW_CALIBRATION_FILE="${MANIFEST_RECORD}"
    elif [[ "${POW_CALIBRATION_FILE}" != "${MANIFEST_RECORD}" ]]; then
        fail "POW_CALIBRATION_FILE=${POW_CALIBRATION_FILE} is not the ${ARM} record the campaign manifest pins (${MANIFEST_RECORD}); nothing was started"
    fi
fi
if [[ "${CALCHECK}" == "1" && "${ARM}" != "vdf" ]]; then
    fail "CALCHECK=1 renders the topology as ARM=vdf (it measures all three quantities)"
fi
if [[ "${CALCHECK}" == "1" && "${ATTACKER_K}" != "${LARGEST_K}" ]]; then
    fail "CALCHECK_K_NOT_LARGEST: CALCHECK=1 runs at the largest k the campaign manifest configures (${LARGEST_K}), not ATTACKER_K=${ATTACKER_K}: a check binds only the runs of its k and below, and the GO rule reads its loaded cells (CAL-K); nothing was started"
fi
# plan §2.1: the manifest pins this backend (v11), so the render refuses any other and no
# Apptainer run binds to a manifest written for Docker (v10 pins neither)
PIN_PROBLEMS="$(backend check-pins \
    --campaign-manifest "${PROJECT_DIR}/experiments/seed/campaign_manifest.json" 2>&1)" \
    || fail "BACKEND_NOT_PINNED: ${PIN_PROBLEMS#FATAL: }; nothing was started"
[[ -e "${RUN_DIR}" ]] && fail "${RUN_DIR_REL} already exists -- refusing to overwrite"
if [[ "${ISOLATION_MODE}" == "systemd-scope" ]]; then
for tool in apptainer systemd-run systemctl taskset numactl nsenter unshare setarch; do
    command -v "${tool}" > /dev/null || fail "${tool} is not on PATH; nothing was started"
done
systemctl --user show -p Version > /dev/null 2>&1 \
    || fail "the systemd user manager is not reachable (systemctl --user); nothing was started"
LEFTOVER="$(systemctl --user list-units --all --plain --no-legend 'seed-*' 2>/dev/null | awk '{print $1}' | tr '\n' ' ')"
[[ -z "${LEFTOVER// /}" ]] \
    || fail "user units of an earlier SEED run exist (${LEFTOVER}); stop them by name first (nothing was started)"
else
    for tool in apptainer srun squeue scancel scontrol taskset numactl nsenter unshare setarch; do
        command -v "${tool}" > /dev/null || fail "${tool} is not on PATH; nothing was started"
    done
    [[ "${SLURM_JOB_ID:-}" =~ ^[0-9]+$ ]] \
        || fail "ISOLATION_MODE=slurm-step runs inside a Slurm allocation (SLURM_JOB_ID is not set); nothing was started"
    JOB_NODE="$(scontrol show job "${SLURM_JOB_ID}" 2>/dev/null | grep -oE '(^| )NodeList=[^ ]+' | head -1 | cut -d= -f2)"
    [[ "${JOB_NODE}" == "$(hostname -s)" ]] \
        || fail "ISOLATION_MODE=slurm-step: job ${SLURM_JOB_ID} runs on '${JOB_NODE}', not on this host $(hostname -s); nothing was started"
    KILLWAIT="$(scontrol show config 2>/dev/null | sed -n 's/^KillWait *= *\([0-9]*\).*/\1/p')"
    [[ "${KILLWAIT}" == "30" ]] \
        || fail "ISOLATION_MODE=slurm-step needs Slurm's KillWait = 30 s (the systemd mode's TimeoutStopSec), got '${KILLWAIT}'; nothing was started"
    LEFTOVER="$(squeue --steps --noheader --jobs="${SLURM_JOB_ID}" --format='%j' 2>/dev/null | grep '^seed-' | tr '\n' ' ')"
    [[ -z "${LEFTOVER// /}" ]] \
        || fail "Slurm steps of an earlier SEED run exist in job ${SLURM_JOB_ID} (${LEFTOVER}); scancel them first (nothing was started)"
fi
if [[ "${FABRIC_METHOD}" == "fakeroot" ]]; then
    STALE="$(backend stale-rootfs --state-root "${STATE_ROOT}" 2>&1)" \
        || fail "${STALE#FATAL: }; nothing was started"
fi
# F-21: the CPU topology check of the core map, as run_comparison.sh does
CPU_TOPOLOGY_ROOT="${CPU_TOPOLOGY_ROOT:-/}"
TOPOLOGY_TMP="$(mktemp -d)" || fail "cannot create a temporary directory"
topology_args=(--manifest "${PROJECT_DIR}/experiments/seed/campaign_manifest.json"
               --attacker-k "${ATTACKER_K}" --root "${CPU_TOPOLOGY_ROOT}"
               --snapshot-out "${TOPOLOGY_TMP}/topology.json" --profile "${CAMPAIGN_PROFILE}")
[[ "${ALLOW_VIRTUALIZED_HOST}" == "1" ]] && topology_args+=(--allow-virtualized-host)
"${HOST_PYTHON}" "${SEED_DIR}/lib/cpu_topology.py" check-layout "${topology_args[@]}" \
    > "${TOPOLOGY_TMP}/topology.kv" \
    || fail "the CPU topology under ${CPU_TOPOLOGY_ROOT}, ATTACKER_K=${ATTACKER_K}, the campaign profile or the virtualized-host policy check failed (see above); nothing was started"
TOPOLOGY_SHA256="$(sed -n 's/^topology_sha256=//p' "${TOPOLOGY_TMP}/topology.kv")"
[[ "${TOPOLOGY_SHA256}" =~ ^[0-9a-f]{64}$ ]] || fail "the topology check recorded no sha256"
topology_get() { sed -n "s/^$1=//p" "${TOPOLOGY_TMP}/topology.kv" | head -1; }
MONITOR_CORE="$(topology_get 'cpu_map\.monitor')"
[[ "${MONITOR_CORE}" =~ ^[0-9]+$ ]] \
    || fail "the topology check gives no single monitor cpu (cpu_map.monitor='${MONITOR_CORE}')"
HOST_CPUS="$("${HOST_PYTHON}" -c 'import json, sys
print(1 + max(json.load(open(sys.argv[1]))["online"]))' "${TOPOLOGY_TMP}/topology.json")" \
    || fail "cannot read the online cpus of the topology snapshot"
# the allocation's affinity, before the driver pins itself (slurm-step: check-allocation)
ALLOC_AFFINITY="$(sed -n 's/^Cpus_allowed_list:[[:space:]]*//p' "/proc/$$/status")"
DRIVER_CPUS="$(topology_get 'cpu_map\.driver')"
if [[ "${ISOLATION_MODE}" == "slurm-step" ]]; then
    MAP_CPUS="$(grep -E '^cpu_map\.[^=]+=[0-9][0-9,-]*$' "${TOPOLOGY_TMP}/topology.kv" | cut -d= -f2 | paste -sd, -)"
    ALLOCATION_PROBLEMS="$(backend check-allocation --map-cpus "${MAP_CPUS}" --allowed "${ALLOC_AFFINITY}" 2>&1)" \
        || fail "${ALLOCATION_PROBLEMS#FATAL: } (map cpus ${MAP_CPUS}, allocation ${ALLOC_AFFINITY}); nothing was started"
fi
if [[ -n "${DRIVER_CPUS}" ]]; then
    taskset -pc "${DRIVER_CPUS}" $$ > /dev/null \
        || fail "cannot pin the driver to cpu_map.driver ${DRIVER_CPUS}; nothing was started"
fi
# the fabric holder, the launch steps and the sampler run on the driver's cpus
HARNESS_CPUS="$(sed -n 's/^Cpus_allowed_list:[[:space:]]*//p' "/proc/$$/status")"
if [[ "${CALCHECK}" == "1" ]]; then
    # C6: every host of the map (topology.kv, resolved for ATTACKER_K), as run_comparison.sh
    cpus_csv() {
        "${HOST_PYTHON}" -c 'import sys
cpus = set()
for part in sys.argv[1].split(","):
    lo, _, hi = part.partition("-")
    cpus.update(range(int(lo), int(hi or lo) + 1))
print(",".join(map(str, sorted(cpus))))' "$1" 2>/dev/null
    }
    CHECK_SERVER_CORE="$(topology_get 'cpu_map\.server')"
    CHECK_LAYOUT=(--server-core "${CHECK_SERVER_CORE}")
    check_legit=0
    check_attackers=0
    while IFS='=' read -r key value; do
        case "${key}" in
            cpu_map.legit-*)
                CHECK_LAYOUT+=(--legit-core "${key#cpu_map.}=$(cpus_csv "${value}")")
                check_legit=$((check_legit + 1)) ;;
            cpu_map.attacker-*)
                CHECK_LAYOUT+=(--attacker-cores "${key#cpu_map.}=$(cpus_csv "${value}")")
                check_attackers=$((check_attackers + 1)) ;;
        esac
    done < "${TOPOLOGY_TMP}/topology.kv"
    CHECK_MAP_SHA="$(topology_get 'cpu_map_sha256')"
    [[ "${CHECK_SERVER_CORE}" =~ ^[0-9]+$ && "${CHECK_MAP_SHA}" =~ ^[0-9a-f]{64}$ ]] \
        && (( check_legit > 0 && check_attackers > 0 )) \
        || fail "the calibration check measures the server, every legit host and every attacker host of the cpu_map; the topology check gives server '${CHECK_SERVER_CORE}', ${check_legit} legit and ${check_attackers} attacker host(s), map digest '${CHECK_MAP_SHA}'"
fi
# O-11/O-12: the binding to a passing calibration check, as run_comparison.sh checks it
BINDING_PREFLIGHT=bound
# owner decision A40 (2026-11-12): whether the run binds to a failed check under the scoped
# waiver of the Equi-X calibration criterion; the binding says it, the run records it
CALCHECK_WAIVER=none
if [[ "${CALCHECK}" == "1" ]]; then
    BINDING_PREFLIGHT=calcheck                  # the check binds to nothing
elif [[ -n "${CALCHECK_RUN:-}" ]]; then
    if ! "${HOST_PYTHON}" "${SEED_DIR}/lib/calibration_binding.py" check --repo-root "${PROJECT_DIR}" \
            --campaign-manifest "${PROJECT_DIR}/experiments/seed/campaign_manifest.json" \
            --calcheck-run "${CALCHECK_RUN}" --topology-kv "${TOPOLOGY_TMP}/topology.kv" \
            --arm "${ARM}" --attacker-k "${ATTACKER_K}" \
            --waiver-out "${TOPOLOGY_TMP}/calcheck_waiver"; then
        [[ "${ALLOW_UNBOUND_PILOT}" == "1" ]] \
            || fail "the run is not bound to a passing calibration of this host (see above); nothing was started"
        BINDING_PREFLIGHT=unbound-pilot
    fi
    CALCHECK_WAIVER="$(head -n 1 "${TOPOLOGY_TMP}/calcheck_waiver" 2>/dev/null)"
    [[ "${CALCHECK_WAIVER}" == "none" || "${CALCHECK_WAIVER}" =~ ^CALCHECK_WAIVER:[A-Za-z0-9]+$ ]] \
        || fail "the binding check did not say whether a calibration waiver is in use ('${CALCHECK_WAIVER}'); nothing was started"
    [[ "${CALCHECK_WAIVER}" == "none" ]] \
        || say "${CALCHECK_WAIVER}: the run binds to a FAILED calibration check under the owner's scoped waiver (see the NOTE above)"
elif [[ "${ALLOW_UNBOUND_PILOT}" == "1" ]]; then
    BINDING_PREFLIGHT=unbound-pilot
else
    fail "CALCHECK_RUN must name the passing calibration check this run relies on (its repository-relative run directory); nothing was started"
fi
[[ "${BINDING_PREFLIGHT}" != "unbound-pilot" ]] \
    || say "ALLOW_UNBOUND_PILOT=1: not bound to a passing calibration check; the run is a pilot and the validator will VOID it on the binding"
# the lsyncd check (host records, owner APP-6): nothing starts while our own sync, one touching
# the campaign paths, or our mirror connection is active; other users' are recorded only
mkdir -p "${STATE_DIR}" || fail "cannot create ${STATE_DIR}"
# the measured and infrastructure cpus of the map (not the harness: monitor, driver)
RECORD_CPUS="$(grep -E '^cpu_map\.' "${TOPOLOGY_TMP}/topology.kv" \
    | grep -Ev '^cpu_map\.(monitor|driver)=' | cut -d= -f2 | paste -sd, -)"
# APP-6 (owner, 2026-11-04): only our uid's sync processes and mirror connections, or a sync
# process touching the checkout or the state root, block; the others are recorded (node-wide)
SYNC_PATHS="${PROJECT_DIR},${STATE_ROOT}"
backend host-env --out "${STATE_DIR}/host_env_before.json" --gate --cpus "${RECORD_CPUS}" \
    --paths "${SYNC_PATHS}" \
    || fail "the host check failed: our lsyncd, rsync or connection to the mirror, a sync process touching the campaign paths, or /proc hides processes (see above); nothing was started"
STEP_RECORDS=""
if [[ "${ISOLATION_MODE}" == "slurm-step" ]]; then
    # the free-space guard (owner, 2026-11-03): the checkout (results), the state and /tmp
    STEP_RECORDS="$(backend free-space --paths "${PROJECT_DIR},${STATE_ROOT},/tmp" \
        --floor-mib "${FREE_SPACE_FLOOR_MIB}" \
        --experiment-dir "${PROJECT_DIR}/$(results_layout_experiment_dir "${EXPERIMENT}")" 2>&1)" \
        || fail "${STEP_RECORDS#*FATAL: }; nothing was started"
    # report only: the node's other jobs and users at the start
    STEP_RECORDS+=$'\n'"$(backend cotenancy --out "${STATE_DIR}/cotenancy_before.json" --label before)" \
        || say "warning: the co-tenancy record before the run failed"
fi
say "arm=${ARM} defense=${DEFENSE} k=${ATTACKER_K} run=${RUN_DIR_REL} backend=apptainer"
say "results class ${RESULTS_CLASS} (${RESULTS_CLASS_SOURCE}${RESULTS_CLASS_EVIDENCE:+; ${RESULTS_CLASS_EVIDENCE}})"
say "no sudo: the bridges live in the run's own network namespace (the D-8 FORWARD step does not apply)"

# ------------------------------------------------------------------ render
say "rendering (COMPARISON=1, SKIP_TEARDOWN=1)"
render_code=0
if [[ "${ISOLATION_MODE}" == "slurm-step" ]]; then
    export SEED_ISOLATION_MODE=slurm-step       # the render compares it with the manifest's pin
else
    unset SEED_ISOLATION_MODE
fi
SEED_BACKEND=apptainer SEED_PINNING_METHOD=affinity \
COMPARISON=1 CALCHECK="${CALCHECK}" CAMPAIGN_PROFILE="${CAMPAIGN_PROFILE}" DEFENSE="${DEFENSE}" SKIP_TEARDOWN=1 SELECTOR_MODE=stateless ATTACKER_ABANDON=false \
ARM="${ARM}" ATTACKER_K="${ATTACKER_K}" POW_CALIBRATION_FILE="${POW_CALIBRATION_FILE}" \
RUN_STAMP="${RUN_STAMP}" RUN_IDX="${RUN_IDX}" EXPERIMENT="${EXPERIMENT}" \
RESULTS_CLASS="${RESULTS_CLASS}" RESULTS_CLASS_SOURCE="${RESULTS_CLASS_SOURCE}" \
RESULTS_CLASS_EVIDENCE="${RESULTS_CLASS_EVIDENCE}" \
MONITOR_CORE="${MONITOR_CORE}" MONITOR_INTERVAL="${MONITOR_INTERVAL}" \
LEGIT_HOSTS="${LEGIT_HOSTS}" ATTACKER_HOSTS="${ATTACKER_HOSTS}" \
PROJECT_DIR="${PROJECT_DIR}" \
SEED_FABRIC_METHOD="${FABRIC_METHOD}" SEED_SERVER_LISTEN_WAIT_SEC="${SERVER_LISTEN_WAIT_SEC}" \
SEED_NODE_MEMORY_LIMIT=none SEED_CLOCK_REGIME="${CLOCK_REGIME}" \
SEED_MHZ_SAMPLE_INTERVAL_S="${MHZ_SAMPLE_INTERVAL_S}" \
    "${SEED_PYTHON}" "${TOPOLOGY}" || render_code=$?
if [[ "${CALCHECK}" != "1" && -d "${RUN_DIR}" ]]; then
    "${HOST_PYTHON}" "${SEED_DIR}/tools/runs_index.py" add --index "${PROJECT_DIR}/${RUNS_INDEX_REL}" \
        --repo-root "${PROJECT_DIR}" --experiment "${EXPERIMENT}" --arm "${INDEX_ARM}" \
        --k "${ATTACKER_K}" --run-idx "${RUN_IDX}" --run-dir "${RUN_DIR_REL}" \
        --profile "${CAMPAIGN_PROFILE}" --results-class "${RESULTS_CLASS}" \
        || fail "cannot add ${RUN_DIR_REL} to ${RUNS_INDEX_REL}"
fi
(( render_code == 0 )) || fail "render failed (see above)"
[[ "$(sed -n '1p' output/.scenario 2>/dev/null)" == "attack" ]] || fail "output/.scenario is not 'attack'"
[[ "$(sed -n '4p' output/.scenario 2>/dev/null)" == "${RUN_DIR_REL}" ]] \
    || fail "output/.scenario points at another run directory"
[[ -f "${MANIFEST}" && -p "${CTRL}/server.stop" ]] || fail "render wrote no manifest or stop FIFO"
[[ "$(manifest_get comparison)" == "1" ]] || fail "the manifest is not a comparison manifest"
[[ "$(manifest_get defense)" == "${DEFENSE}" ]] || fail "the manifest records defense=$(manifest_get defense), not ${DEFENSE}"
if [[ -n "${CAMPAIGN_ATTEMPT_DIR:-}" ]]; then
    [[ -d "${CAMPAIGN_ATTEMPT_DIR}" && -n "${CAMPAIGN_ENTRY_ID:-}" && "${CAMPAIGN_ATTEMPT:-}" =~ ^[1-9][0-9]*$ \
       && "${CAMPAIGN_RETRY:-}" =~ ^[0-9]+$ && "${CAMPAIGN_ORDER_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] \
        || fail "CAMPAIGN_ATTEMPT_DIR needs CAMPAIGN_ENTRY_ID, CAMPAIGN_ATTEMPT, CAMPAIGN_RETRY and CAMPAIGN_ORDER_SHA256 (the campaign runner sets them)"
    printf '%s\n' "${RUN_DIR_REL}" > "${CAMPAIGN_ATTEMPT_DIR}/run_dir" \
        && printf 'campaign_entry_id=%s\ncampaign_attempt=%s\ncampaign_retry=%s\ncampaign_order_sha256=%s\n' \
            "${CAMPAIGN_ENTRY_ID}" "${CAMPAIGN_ATTEMPT}" "${CAMPAIGN_RETRY}" "${CAMPAIGN_ORDER_SHA256}" >> "${MANIFEST}" \
        || fail "cannot record the campaign attempt in ${CAMPAIGN_ATTEMPT_DIR} and ${RUN_DIR_REL}"
    # owner, 2026-11-12 (host-clock guard): the runner's stable probe round before this start
    # is kept in the run (lib/host_clock_guard.py; the attempt's host-clock-start.json)
    if [[ -f "${CAMPAIGN_ATTEMPT_DIR}/host-clock-start.json" ]]; then
        cp "${CAMPAIGN_ATTEMPT_DIR}/host-clock-start.json" "${RUN_DIR}/host_clock_guard.json" \
            && printf 'host_clock_guard=host_clock_guard.json\n' >> "${MANIFEST}" \
            || fail "cannot keep the host-clock guard's record in ${RUN_DIR_REL}"
    fi
fi
map_lines() { grep -E '^cpu_map(\.|_sha256=)' "$1" | sort; }
[[ "$(map_lines "${TOPOLOGY_TMP}/topology.kv")" == "$(map_lines "${MANIFEST}")" ]] \
    || fail "the render and the CPU topology check resolved different cpu maps"
cp "${TOPOLOGY_TMP}/topology.json" "${RUN_DIR}/topology.json" \
    && grep -Ev '^cpu_map(\.|_sha256=)' "${TOPOLOGY_TMP}/topology.kv" >> "${MANIFEST}" \
    || fail "cannot record the CPU topology snapshot in ${RUN_DIR_REL}"
printf 'driver_project_dir_origin=%s\n' "${PROJECT_DIR_ORIGIN}" >> "${MANIFEST}" \
    || fail "cannot record the project directory origin in ${RUN_DIR_REL}"
# F-06 (campaign fixes, stage 1): the SEED emulator's commit and its venv's pip freeze (sha256),
# "unknown" when they cannot be read (the validator VOIDs a v13 run without them)
seedemu_root="$("${SEED_PYTHON}" -c 'import os, seedemu
print(os.path.dirname(os.path.dirname(os.path.abspath(seedemu.__file__))))' 2>/dev/null)"
seedemu_commit="$(GIT_OPTIONAL_LOCKS=0 git -C "${seedemu_root:-/nonexistent}" rev-parse HEAD 2>/dev/null)" \
    || seedemu_commit=unknown
seedemu_freeze="$("${SEED_PYTHON}" -m pip freeze --all 2>/dev/null)" \
    && seedemu_freeze_sha="$(printf '%s\n' "${seedemu_freeze}" | sha256sum | cut -d' ' -f1)" \
    || seedemu_freeze_sha=unknown
printf 'seedemu_commit=%s\nseedemu_pip_freeze_sha256=%s\n' "${seedemu_commit:-unknown}" \
    "${seedemu_freeze_sha:-unknown}" >> "${MANIFEST}" \
    || fail "cannot record the SEED emulator's commit in ${RUN_DIR_REL}"
# fix round 2 (R1R-3): the isolation mode right after the render, so a run VOID at up or
# refused before it records its mode (plan §9: no mode = systemd-scope); the signature is
# written only when it is read (isolation-lines, after up)
if [[ "${ISOLATION_MODE}" == "slurm-step" ]]; then
    printf 'isolation_mode=slurm-step\n' >> "${MANIFEST}" \
        || fail "cannot record the isolation mode in ${RUN_DIR_REL}"
fi
printf 'max_wait_sec=%s\nstop_wait_sec=%s\ndriver_affinity=%s\n' "${MAX_WAIT_SEC}" \
    "${STOP_WAIT_SEC}" "$(sed -n 's/^Cpus_allowed_list:[[:space:]]*//p' "/proc/$$/status")" \
    >> "${MANIFEST}" || fail "cannot record the waits and the driver's cpus in ${RUN_DIR_REL}"
if [[ -n "${CALCHECK_RUN:-}" ]]; then
    printf 'calcheck_run_dir=%s\n' "${CALCHECK_RUN}" >> "${MANIFEST}" \
        || fail "cannot record the calibration check in ${RUN_DIR_REL}"
fi
# every run records whether ALLOW_UNBOUND_PILOT was set (owner, 2026-10-30)
printf 'execution_backend=apptainer\npinning_method=affinity\nbinding_preflight=%s\nallow_unbound_pilot=%s\n' \
    "${BINDING_PREFLIGHT}" "${ALLOW_UNBOUND_PILOT}" >> "${MANIFEST}" \
    || fail "cannot record the backend in ${RUN_DIR_REL}"
# A40: every run records the calibration waiver it binds under (none, or CALCHECK_WAIVER:<id>)
printf 'calcheck_waiver=%s\n' "${CALCHECK_WAIVER}" >> "${MANIFEST}" \
    || fail "cannot record the calibration waiver in ${RUN_DIR_REL}"
if [[ "${ISOLATION_MODE}" == "slurm-step" ]]; then
    printf '%s\n' "${STEP_RECORDS}" | sed 's/^free_mib/free_space.before.free_mib/' >> "${MANIFEST}" \
        && cp "${STATE_DIR}/cotenancy_before.json" "${RUN_DIR}/" 2>/dev/null \
        || say "warning: cannot record the free space and co-tenancy before the run"
fi
mkdir -p "${RUN_DIR}/apptainer" && cp "${STATE_DIR}/host_env_before.json" "${RUN_DIR}/host_env_before.json" \
    || fail "cannot record the host check in ${RUN_DIR_REL}"
"${HOST_PYTHON}" - "${RUN_DIR}/host_env_before.json" >> "${MANIFEST}" <<'EOF' || fail "cannot record the host records in ${RUN_DIR_REL}"
import json, sys
doc = json.load(open(sys.argv[1]))
for key in ("boot_id", "kernel", "microcode", "lsyncd_ok", "linger", "governor", "boost",
            "cpufreq_driver"):
    print(f"host_{key}={doc[key]}")
if "cpufreq_interface" in doc:          # owner decision 2: only a host without cpufreq
    print(f"host_cpufreq_interface={doc['cpufreq_interface']}")
# APP-6: node-wide sync activity, recorded only (analysis can filter affected runs)
print(f"host_sync_node_wide={str(doc['sync_node_wide']).lower()}")
print(f"host_sync_foreign_processes={len(doc['sync_foreign_processes'])}")
print(f"host_sync_foreign_connections={len(doc['sync_foreign_connections'])}")
EOF

# ------------------------------------------------------------------ cpuset override (D-2, D-7)
override_args=(output "${HOST_CPUS}" --attacker-k "${ATTACKER_K}"
               --campaign-manifest "${PROJECT_DIR}/experiments/seed/campaign_manifest.json")
if [[ "${ARM}" == "equix" || "${CALCHECK}" == "1" ]]; then
    override_args+=(--equix-lib-dir "${EQUIX_LIB_DIR}")
fi
"${HOST_PYTHON}" "${SEED_DIR}/topologies/make_cpuset_override_attack.py" "${override_args[@]}" \
    || fail "cpuset override failed"
cp output/docker-compose.override.yml "${RUN_DIR}/docker-compose.override.yml"
cp output/docker-compose.yml "${RUN_DIR}/docker-compose.yml" \
    || fail "cannot archive output/docker-compose.yml in ${RUN_DIR_REL}"

# ------------------------------------------------------------------ node plan and images
for f in docker-compose docker-compose.override; do
    "${SEED_PYTHON}" -c 'import json, sys, yaml
json.dump(yaml.safe_load(open(sys.argv[1])), open(sys.argv[2], "w"), indent=1, sort_keys=True)' \
        "output/${f}.yml" "${RUN_DIR}/apptainer/${f}.json" \
        || fail "cannot read output/${f}.yml with the SEED emulator's yaml"
done
backend plan --compose-json "${RUN_DIR}/apptainer/docker-compose.json" \
    --override-json "${RUN_DIR}/apptainer/docker-compose.override.json" --output-dir output \
    --images-dir "${APPTAINER_IMAGES}" --project-dir "${PROJECT_DIR}" --run-dir "${RUN_DIR}" \
    --state-dir "${STATE_DIR}" --unit-prefix "${UNIT_PREFIX}" --harness-cpus "${HARNESS_CPUS}" \
    "${fabric_args[@]}" "${isolation_args[@]}" --out "${PLAN}" || fail "no node plan (an image not built, or the render is not a spec this backend runs)"
# §5.2 (b): every image's sandbox is the one built (tree digest), and its page cache is
# placed on node 0 (the read runs under numactl --membind=0 after dropping the old pages)
for key in $("${HOST_PYTHON}" -c 'import json, sys
print(" ".join(sorted({n["image"]["software_key"] for n in json.load(open(sys.argv[1]))["nodes"]})))' "${PLAN}"); do
    digest="$(numactl --membind=0 "${HOST_PYTHON}" "${BACKEND}" image-verify \
        --images-dir "${APPTAINER_IMAGES}" --key "${key}" --evict)" \
        || fail "the image of software key ${key} is not the one built (see above)"
    printf 'image_verified.%s=%s\n' "${key}" "${digest}" >> "${MANIFEST}"
done

# ------------------------------------------------------------------ up
say "starting the fabric and the nodes"
# fix round 2 (R1R-3): the mark of a run that started (before up); an Apptainer run without it
# never started its nodes and the aggregator counts it NOT_STARTED, not VOID (MANDATE §9.4 F)
printf 'up_started=1\n' >> "${MANIFEST}" || fail "cannot mark the run started in ${RUN_DIR_REL}"
if [[ -n "${CAMPAIGN_ATTEMPT_DIR:-}" ]]; then
    touch "${CAMPAIGN_ATTEMPT_DIR}/started" || fail "cannot mark the campaign attempt started"
fi
UP=1
if ! run_bg backend up --plan "${PLAN}" > "${RUN_DIR}/apptainer/cgroups.txt"; then
    void "the backend's up failed (see ${RUN_DIR_REL}/apptainer/)"
fi
mapfile -t CONTAINERS < <(cut -d= -f1 "${RUN_DIR}/apptainer/cgroups.txt" 2>/dev/null | sort)
(( ${#CONTAINERS[@]} > 0 )) || void "no node scopes after up"
# --recorded: the render already wrote fabric_method under manifest v13 (a pin); the plan's
# identical line is not appended again (a second line is VOID MANIFEST_DUPLICATE_KEY)
backend manifest-lines --plan "${PLAN}" --recorded "${MANIFEST}" >> "${MANIFEST}" \
    || void "cannot record the container ids"
if [[ "${ISOLATION_MODE}" == "slurm-step" && -z "${VOID_REASONS}" ]]; then
    backend isolation-lines --plan "${PLAN}" --allowed "${ALLOC_AFFINITY}" --map-cpus "${MAP_CPUS}" \
        --campaign-manifest "${PROJECT_DIR}/experiments/seed/campaign_manifest.json" \
        >> "${MANIFEST}" || void "cannot record the isolation metadata"
    # R1R-12: this run's actual sibling coverage (outside the signature): the campaign runner
    # gates and watches the siblings; a run started by hand has neither (V-4's is the validator's)
    if [[ -n "${CAMPAIGN_ATTEMPT_DIR:-}" ]]; then sib_cov=runner-gate-watcher; else sib_cov=none; fi
    printf 'isolation.sibling_coverage=%s\n' "${sib_cov}" >> "${MANIFEST}"
fi
monitor_extra=()
[[ "${ISOLATION_MODE}" == "slurm-step" ]] && monitor_extra=(--pids-source cgroup.threads)

# ------------------------------------------------------------------ monitor (D-3) and snapshots
# F-20: the server's memory baseline is its idle memory before the first connection. The nodes
# start within a second of up (docker compose up and inspect take longer), so the monitor waits
# until the server listens, and one second more: its first sample must not catch the server's
# imports (pilot 20261030T075625Z_r1: MEMORY_BASELINE_UNSETTLED from that one sample). A
# calibration check renders no server.
if [[ "${CALCHECK}" != "1" && -z "${VOID_REASONS}" ]]; then
    waited=0
    until grep -q 'Server listening' "${RUN_DIR}/server.log" 2>/dev/null; do
        if (( waited >= SERVER_LISTEN_WAIT_SEC )); then
            void "the server did not report listening within ${SERVER_LISTEN_WAIT_SEC}s"; break
        fi
        sleep 1; waited=$((waited + 1))
    done
    sleep 1
    printf 'server_listen_wait_s=%s\n' "${waited}" >> "${MANIFEST}"
fi
if [[ -z "${VOID_REASONS}" ]]; then
    while IFS='=' read -r name cg; do
        mon_args+=(--cgroup "${name}=${cg}")
        snap_args+=(--node "${name}=${cg}")
    done < "${RUN_DIR}/apptainer/cgroups.txt"
    taskset -c "${MONITOR_CORE}" "${HOST_PYTHON}" "${SEED_DIR}/tools/cgroup_monitor.py" \
        --output "${RUN_DIR}/docker-stats.csv" --interval "${MONITOR_INTERVAL}" \
        --core "${MONITOR_CORE}" --cgroup-root "${CGROUP_ROOT}" "${mon_args[@]}" \
        --cpu-stat-output "${RUN_DIR}/cpu-stats.csv" "${monitor_extra[@]}" \
        2> "${RUN_DIR}/monitor.err" &
    MONITOR_PID=$!
    sleep 1
    kill -0 "${MONITOR_PID}" 2>/dev/null \
        || void "the cgroup monitor did not start: $(tr '\n' ' ' < "${RUN_DIR}/monitor.err")"
    printf 'monitor_core=%s\nmonitor_interval_s=%s\n' "${MONITOR_CORE}" "${MONITOR_INTERVAL}" \
        >> "${MANIFEST}"
    if [[ "${ISOLATION_MODE}" == "slurm-step" ]]; then
        # owner decision 2: effective-frequency evidence on the measured cpus, report only
        taskset -c "${MONITOR_CORE}" "${HOST_PYTHON}" "${BACKEND}" cpu-mhz-sample \
            --cpus "${RECORD_CPUS}" --out "${RUN_DIR}/cpu-mhz.csv" \
            --interval "${MHZ_SAMPLE_INTERVAL_S}" &
        MHZ_PID=$!
    fi
    "${HOST_PYTHON}" "${SEED_DIR}/tools/affinity_sampler.py" --label start \
        --output "${RUN_DIR}/affinity-start.json" --cgroup-root "${CGROUP_ROOT}" "${snap_args[@]}" \
        || void "the start affinity snapshot failed"
fi

# ------------------------------------------------------------------ calibration check (CALCHECK=1)
# the throttle evidence: every node scope, read on the host around every cell (see the header)
if [[ "${CALCHECK}" == "1" && -z "${VOID_REASONS}" ]]; then
    scope_args=()
    while IFS='=' read -r host cg; do
        scope_args+=(--node-scope "${host}=${cg}")
    done < <(backend cgroups --plan "${PLAN}" --by-host)
    say "calibration check: idle, then loaded (${CHECK_LAYOUT[*]})"
    run_bg "${HOST_PYTHON}" "${SEED_DIR}/calibration/container_calibration_check.py" orchestrate \
        --ctrl "${RUN_DIR}/calcheck/ctrl" --log "${RUN_DIR}/calcheck/orchestration.json" \
        --loads "${RUN_DIR}/calcheck/loads.json" "${CHECK_LAYOUT[@]}" \
        --cgroup-root "${CGROUP_ROOT}" --throttle-log "${RUN_DIR}/calcheck/throttle.json" \
        "${scope_args[@]}" \
        || void "the calibration check orchestration failed"
    kill -0 "${MONITOR_PID}" 2>/dev/null || void "the cgroup monitor stopped during the check"
fi

# ------------------------------------------------------------------ wait for the clients (D-11)
EXPECTED=()
[[ "${CALCHECK}" == "1" ]] || IFS=',' read -r -a EXPECTED <<< "$(manifest_get expected_clients)"
if [[ "${CALCHECK}" != "1" ]] && (( ${#EXPECTED[@]} == 0 )); then
    void "the manifest names no expected clients"
fi
if [[ "${CALCHECK}" != "1" && -z "${VOID_REASONS}" ]]; then
    say "waiting for ${#EXPECTED[@]} client(s) to exit (ceiling ${MAX_WAIT_SEC}s)"
    elapsed=0
    while :; do
        missing=0
        for c in "${EXPECTED[@]}"; do [[ -f "${CTRL}/${c}.exit" ]] || missing=$((missing + 1)); done
        (( missing == 0 )) && break
        if [[ -n "${CAMPAIGN_ATTEMPT_DIR:-}" && -f "${CAMPAIGN_ATTEMPT_DIR}/abort" ]]; then
            # R1R-14: the hand-over is checked; the record says abort only if it was kept
            if cp "${CAMPAIGN_ATTEMPT_DIR}/abort" "${RUN_DIR}/campaign_abort.json"; then
                printf 'campaign_abort=FOREIGN_LOAD\n' >> "${MANIFEST}"
                void "FOREIGN_LOAD: the campaign runner's watcher found that V-4 can no longer pass (campaign_abort.json); the clients are not waited for"
            else
                void "the campaign runner asked to abort, but its request could not be kept as campaign_abort.json; the clients are not waited for"
            fi
            break
        fi
        if ! kill -0 "${MONITOR_PID}" 2>/dev/null; then
            void "the cgroup monitor stopped during the run"; break
        fi
        if (( elapsed >= MAX_WAIT_SEC )); then
            void "${missing} client(s) did not exit within ${MAX_WAIT_SEC}s"; break
        fi
        sleep "${POLL_SEC}"; elapsed=$((elapsed + POLL_SEC))
    done
    say "clients done after about ${elapsed}s"
fi

# ------------------------------------------------------------------ end snapshot, stop the server
if (( UP == 1 && ${#snap_args[@]} > 0 )); then
    "${HOST_PYTHON}" "${SEED_DIR}/tools/affinity_sampler.py" --label end \
        --output "${RUN_DIR}/affinity-end.json" --cgroup-root "${CGROUP_ROOT}" "${snap_args[@]}" \
        || void "the end affinity snapshot failed"
fi
if (( UP == 1 )) && [[ "${CALCHECK}" != "1" ]]; then
    if [[ -f "${CTRL}/server.exit" ]]; then
        void "the server had exited before the driver stopped it"
    elif ! timeout 10 bash -c "echo stop > '${CTRL}/server.stop'"; then
        void "nobody read the server stop FIFO within 10s"
    fi
    elapsed=0
    until [[ -f "${CTRL}/server.exit" ]] && grep -q 'TERMINATION' "${RUN_DIR}/server.log" 2>/dev/null; do
        if (( elapsed >= STOP_WAIT_SEC )); then
            void "no server TERMINATION line and exit status within ${STOP_WAIT_SEC}s"; break
        fi
        sleep 1; elapsed=$((elapsed + 1))
    done
    [[ -f "${CTRL}/server.exit" ]] && printf 'server_exit=%s\n' "$(cat "${CTRL}/server.exit")" >> "${MANIFEST}"
fi

stop_monitor
monitor_code=$?
(( monitor_code == 0 )) || void "the cgroup monitor exited with ${monitor_code}"
if [[ -n "${MHZ_PID}" ]]; then
    kill -TERM "${MHZ_PID}" 2>/dev/null; wait "${MHZ_PID}" 2>/dev/null; MHZ_PID=""
    backend cpu-mhz-summary --csv "${RUN_DIR}/cpu-mhz.csv" >> "${MANIFEST}" \
        || say "warning: no cpu MHz summary (report only)"
fi

# ------------------------------------------------------------------ node facts (D-6)
"${HOST_PYTHON}" - "${RUN_DIR}" >> "${MANIFEST}" <<'EOF' || void "cannot read the node facts"
import glob, json, os, sys
for path in sorted(glob.glob(os.path.join(sys.argv[1], "nodes", "*.json"))):
    with open(path) as fh:
        facts = json.load(fh)
    name = facts.get("node") or os.path.basename(path)[:-5]
    for key in ("pycryptodome", "python", "openssl", "cgroup_cpuset_cpus_effective",
                "cgroup_cpu_max"):
        print(f"node.{name}.{key}={facts.get(key)}")
    print(f"node.{name}.libequix_sha256={(facts.get('libequix') or {}).get('sha256')}")
EOF

teardown
(( DOWN_FAILED == 0 )) || void "the backend's down failed twice (see above): the teardown is not verified"
# R1R-13: a listing that fails verifies nothing: VOID, never "nothing is left"
if [[ "${ISOLATION_MODE}" == "systemd-scope" ]]; then
    if UNITS="$(systemctl --user list-units --all --plain --no-legend "${UNIT_PREFIX}*" 2>/dev/null)"; then
        LEFT="$(awk '{print $1}' <<< "${UNITS}" | tr '\n' ' ')"
        [[ -z "${LEFT// /}" ]] || void "units of this run remain after the stop: ${LEFT}"
    else
        void "cannot list this run's units after the stop (systemctl failed): the teardown is not verified"
    fi
else
    if STEPS="$(squeue --steps --noheader --jobs="${SLURM_JOB_ID}" --format='%j' 2>/dev/null)"; then
        LEFT="$(grep "^${UNIT_PREFIX}" <<< "${STEPS}" | tr '\n' ' ' || true)"
        [[ -z "${LEFT// /}" ]] || void "Slurm steps of this run remain after the stop: ${LEFT}"
    else
        void "cannot list this run's Slurm steps after the stop (squeue failed): the teardown is not verified"
    fi
    backend cotenancy --out "${RUN_DIR}/cotenancy_after.json" --label after >> "${MANIFEST}" \
        || say "warning: the co-tenancy record after the run failed"
    backend free-space --paths "${PROJECT_DIR},${STATE_ROOT},/tmp" --floor-mib 0 2>/dev/null \
        | grep -v '^free_mib_threshold' | sed 's/^free_mib/free_space.after.free_mib/' >> "${MANIFEST}"
fi
if [[ "${FABRIC_METHOD}" == "fakeroot" ]]; then
    backend fabric-ownership --plan "${PLAN}" \
        || void "files under the fakeroot fabric's bound plan and state paths belong to a subordinate id (see above)"
fi

# ------------------------------------------------------------------ host records after the run
if backend host-env --out "${RUN_DIR}/host_env_after.json" --cpus "${RECORD_CPUS}" \
        --paths "${SYNC_PATHS}"; then
    "${HOST_PYTHON}" - "${RUN_DIR}/host_env_after.json" >> "${MANIFEST}" <<'EOF' \
        || say "warning: cannot record the node-wide sync activity after the run"
import json, sys
doc = json.load(open(sys.argv[1]))
print(f"host_sync_node_wide_after={str(doc['sync_node_wide']).lower()}")
print(f"host_sync_foreign_processes_after={len(doc['sync_foreign_processes'])}")
print(f"host_sync_foreign_connections_after={len(doc['sync_foreign_connections'])}")
EOF
    "${HOST_PYTHON}" - "${RUN_DIR}/host_env_before.json" "${RUN_DIR}/host_env_after.json" <<'EOF' \
        || void "the host changed or lsyncd ran during the run (see host_env_after.json)"
import json, sys
before, after = (json.load(open(p)) for p in sys.argv[1:3])
problems = [f"{k}: {before[k]!r} -> {after[k]!r}"
            for k in ("boot_id", "kernel", "microcode", "governor", "boost", "cpufreq_driver")
            if before[k] != after[k]]
if before.get("cpufreq_interface") != after.get("cpufreq_interface"):
    problems.append(f"cpufreq_interface: {before.get('cpufreq_interface')!r} -> "
                    f"{after.get('cpufreq_interface')!r}")
if after["lsyncd_ok"] is not True:
    problems.append(f"lsyncd check after the run: {after['lsyncd_ok']!r} (blocking processes "
                    f"{[x for x in after['sync_processes'] if x['blocking']]}, blocking "
                    f"connections {sum(1 for x in after['mirror_connections'] if x['blocking'])})")
for p in problems:
    print(f"[comparison] host: {p}", file=sys.stderr)
sys.exit(1 if problems else 0)
EOF
else
    void "cannot record the host after the run"
fi

# ------------------------------------------------------------------ git state after teardown
"${HOST_PYTHON}" - "${SEED_DIR}/lib" "${PROJECT_DIR}" >> "${MANIFEST}" <<'EOF' \
    || void "cannot record the git state after teardown"
import sys
sys.path.insert(0, sys.argv[1])
import seed_arms
for key, value in seed_arms.git_state_items(seed_arms.git_provenance(sys.argv[2]),
                                            seed_arms.GIT_AFTER_TEARDOWN):
    print(f"{key}={value}")
EOF

# ------------------------------------------------------------------ calibration check verdict
# as run_comparison.sh, with the host-side throttle evidence (see the header)
if [[ "${CALCHECK}" == "1" ]]; then
    if [[ -z "${VOID_REASONS}" ]]; then
        "${HOST_PYTHON}" "${SEED_DIR}/calibration/container_calibration_check.py" analyze \
            --raw "${RUN_DIR}/calcheck/raw" --out "${RUN_DIR}/calcheck" "${CHECK_LAYOUT[@]}" \
            --loads "${RUN_DIR}/calcheck/loads.json" --cpu-map-sha256 "${CHECK_MAP_SHA}" \
            --throttle-evidence host-scope --throttle-log "${RUN_DIR}/calcheck/throttle.json"
        acode=$?
    else
        acode=2
    fi
    if (( acode == 0 )); then
        printf 'PASS\ntopology_sha256=%s\n' "${TOPOLOGY_SHA256}" > "${RUN_DIR}/CALCHECK_PASS"
        say "calibration check PASS -> ${RUN_DIR_REL}/calcheck"
        exit 0
    fi
    FAIL_REASON="analysis: FAIL (see calcheck/calcheck_summary.md)"
    if [[ -z "${VOID_REASONS}" ]]; then
        REASONS="$("${HOST_PYTHON}" -c 'import json, sys
print("; ".join(json.load(open(sys.argv[1])).get("fail_reasons") or []))' \
            "${RUN_DIR}/calcheck/calcheck_result.json" 2>/dev/null)" || REASONS=""
        [[ -n "${REASONS}" ]] \
            && FAIL_REASON="analysis: FAIL: ${REASONS}; see calcheck/calcheck_summary.md"
    fi
    printf '%s' "${VOID_REASONS:-${FAIL_REASON}}"$'\n' > "${RUN_DIR}/CALCHECK_FAIL"
    printf 'topology_sha256=%s\n' "${TOPOLOGY_SHA256}" >> "${RUN_DIR}/CALCHECK_FAIL"
    say "calibration check FAIL -> ${RUN_DIR_REL}"
    exit 1
fi

# ------------------------------------------------------------------ validate
if [[ -f "${VALIDATOR}" ]]; then
    "${HOST_PYTHON}" "${VALIDATOR}" "${RUN_DIR}" --scenario attack --profile "${CAMPAIGN_PROFILE}" \
        > "${RUN_DIR}/validation.json"
    vcode=$?
    (( vcode == 0 )) || void "validate_seed_run.py: VOID (exit ${vcode}; see validation.json)"
else
    void "validator ${VALIDATOR} not found"
fi

if [[ -z "${VOID_REASONS}" ]]; then
    printf 'arm=%s k=%s run=%s profile=%s virtualized_host_opt_in=%s defense=%s backend=apptainer\n' "${ARM}" "${ATTACKER_K}" \
        "${RUN_NAME}" "${CAMPAIGN_PROFILE}" "$(manifest_get virtualized_host_opt_in)" "${DEFENSE}" > "${RUN_DIR}/VALID"
    say "VALID -> ${RUN_DIR_REL}"
    exit 0
fi
printf '%s' "${VOID_REASONS}" > "${RUN_DIR}/VOID"
say "VOID -> ${RUN_DIR_REL}"
exit 1
