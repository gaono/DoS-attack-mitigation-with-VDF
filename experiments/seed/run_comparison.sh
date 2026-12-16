#!/usr/bin/env bash
#
# run_comparison.sh -- one SEED comparison run (COMPARISON=1 of vdf_seed_attack.py).
#
#   ARM=vdf      ATTACKER_K=1 LEGIT_COUNT=10 LEGIT_INTERVAL=2 ATTACKER_COUNT=400 ./experiments/seed/run_comparison.sh 1
#   ARM=hashcash ATTACKER_K=4 LEGIT_COUNT=10 LEGIT_INTERVAL=2 ATTACKER_COUNT=400 ./experiments/seed/run_comparison.sh 1
#   ARM=equix    ATTACKER_K=4 ...
#
# The campaign manifest experiments/seed/campaign_manifest.json pins every value that makes
# runs comparable (F-01): the render refuses to start when an effective value (including
# MONITOR_CORE / MONITOR_INTERVAL below and GROWTH_MODEL, counts, intervals, timeouts
# inherited from the environment) differs from it, and validate_seed_run.py checks the run
# against it.
#
# Owner decisions D-1..D-11 of
# docs/reference/seed-feasibility.md:
#
#   preflight -> sudo -n iptables FORWARD ACCEPT (D-8, the only sudo) -> render with
#   SKIP_TEARDOWN=1 (no network prune) and a UTC stamp -> D-2 cpuset override, one cpuset
#   per host from the campaign manifest's cpu_map (+ the D-7 read-only Equi-X mount) ->
#   archive the compose file -> build -> up -> record container and image ids -> host-side
#   cgroup monitor pinned to the cpu_map's monitor cpu (D-3), with per-CPU accounting ->
#   wait until every client wrote its exit status (D-11) -> stop the server through
#   <run>/ctrl/server.stop and wait for its TERMINATION line -> stop the monitor -> record
#   the node facts -> docker compose down -> record the git state again (CAL-5) ->
#   validate_seed_run.py -> VALID or VOID. When the cpu_map pins the driver, the driver runs
#   on those cpus (docs/plan_multihost.md C3).
#
# Never: removing or truncating <repo>/logs (the servers write <run>/server_logs),
# docker network prune, docker exec, docker stats, any other sudo command.
#
# Run directories (owner decision S-2): a VDF run in
# experiments/results/<class>/<EXPERIMENT>/stateless/<stamp>_r<idx>/; a PoW run under its
# server's own results root, in the batch's folder (OD-12),
# experiments/results/pow-<arm>/seed-comparison/<EXPERIMENT>/<stamp>_r<idx>/ (the PoW
# server writes nowhere else); a defense-off VDF run (DEFENSE=off, D-A3) under
# experiments/results/<class>/<EXPERIMENT>/stateless-defense-off/<stamp>_r<idx>/. Every run
# directory the render created is added to the batch index
# experiments/results/<class>/<EXPERIMENT>/runs.json (runs_index.py), VALID or VOID. <class>
# comes from scripts/lib/results_layout.sh: RESULTS_CLASS when set, else misc for a
# calibration check or a smoke-profile run, else exp-h100 on a host with an H100 GPU, else
# exp-pc. The render records the class and the host in run_manifest.txt (PoW runs too).
#
# Environment: ARM (vdf|hashcash|equix), ATTACKER_K (required: a k of the campaign
# manifest's attacker_k_allowed, with attacker cpus in its cpu_map), LEGIT_COUNT,
# LEGIT_INTERVAL, ATTACKER_COUNT, ATTACKER_INTERVAL, EXPERIMENT (the batch; required for a
# campaign-profile run, OD-13; default seed-comparison otherwise), LEGIT_HOSTS and
# ATTACKER_HOSTS (default 1; the render refuses counts other than the manifest's hosts),
# POW_CALIBRATION_FILE (default and only value: the record the campaign
# manifest pins for the arm, F-02),
# MAX_WAIT_SEC (default 1800), STOP_WAIT_SEC (default 120; both recorded in the run
# manifest), CAMPAIGN_PROFILE (campaign or
# smoke, default campaign; D-A1/D-A2), ALLOW_VIRTUALIZED_HOST (0 or 1, default 0; D-A5),
# CALCHECK_RUN (required unless CALCHECK=1: the passing calibration check's run directory,
# repository-relative; O-11/O-12), DEFENSE (on or off, default on; off: the VDF arm's
# comparison-only defense-off run of the Reduction Factor, D-A3; indexed as vdf-defense-off).
#
# C2 (schema 7 of the campaign manifest, v11): a run is time-bounded at the T level T_LEVEL
# (L0..L3, read by the render, which takes the counts, durations and solve timeouts from the
# manifest and refuses LEGIT_COUNT, ATTACKER_COUNT, SOLVE_TIMEOUT and a BASE_T of another
# level); DEFENSE=off also runs a PoW arm's baseline (D3 (a): one process at k = 1, at the
# manifest's defense_off level), in experiments/results/pow-<arm>/seed-comparison/
# <EXPERIMENT>/defense-off/<stamp>_r<idx>/, indexed as <arm>-defense-off; CAMPAIGN_PROFILE may
# be pilot (results class misc). MAX_WAIT_SEC's default covers the longest level.
#
# Exit status: 0 VALID, 1 VOID or failure before the run started.
#
# CALCHECK=1: the in-container calibration check (section E; D-9, D-12) instead of a run.
# The topology is rendered with no server and no client: an agent of
# container_calibration_check.py runs in vdf-server and in every legit and attacker host,
# the host orchestrates idle and loaded measurements on every host's cpu of the cpu_map
# (ATTACKER_K defaults to, and must be, the largest k the campaign manifest configures: F-CALK,
# CAL-K; an attacker host on its first cpu; docs/plan_multihost.md C6),
# the orchestration keeps every loaded cell's load evidence in <run>/calcheck/loads.json (F-LOAD;
# a planned load that did not run fails the check, CALCHECK_LOAD_FAILED in CALCHECK_FAIL),
# and the analysis writes <run>/calcheck/calcheck_result.json and calcheck_summary.md. No traffic
# crosses the routers, so the FORWARD policy is not touched (no sudo). The run directory
# is experiments/results/misc/seed-calcheck-<UTC>/... Exit status: 0 PASS, 1 FAIL or failure.
#
set -uo pipefail

SEED_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# F-19: the checkout is $PROJECT_DIR, else the one that holds this script; normalized to
# its physical path and passed to the render. SEED_PYTHON (the SEED emulator's python) has
# no default: no developer path is ever assumed.
PROJECT_DIR_ORIGIN=env              # recorded as driver_project_dir_origin
[[ -n "${PROJECT_DIR:-}" ]] || PROJECT_DIR_ORIGIN=script
PROJECT_DIR="${PROJECT_DIR:-${SEED_DIR}/../..}"
if ! PROJECT_DIR="$(cd "${PROJECT_DIR}" 2>/dev/null && pwd -P)"; then
    printf '[comparison] FAIL: PROJECT_DIR is not a directory\n' >&2
    exit 1
fi
# O-15: only the driver's own checkout. Its tools (validator, topology check, cpuset override,
# monitor, runs index) and its campaign manifest come from there; another checkout would mix
# two provenances and fail only after a full run.
DRIVER_ROOT="$(cd "${SEED_DIR}/../.." && pwd -P)"
if [[ "${PROJECT_DIR}" != "${DRIVER_ROOT}" ]]; then
    printf "[comparison] FAIL: PROJECT_DIR %s is not this driver's checkout %s; run the driver of %s instead (nothing was started)\n" \
        "${PROJECT_DIR}" "${DRIVER_ROOT}" "${PROJECT_DIR}" >&2
    exit 1
fi
SEED_PYTHON="${SEED_PYTHON:-}"
HOST_PYTHON="${HOST_PYTHON:-python3}"
VALIDATOR="${VALIDATOR:-${SEED_DIR}/validation/validate_seed_run.py}"
CGROUP_ROOT="${CGROUP_ROOT:-/sys/fs/cgroup}"
MONITOR_CORE=""                     # D-3: the cpu_map's monitor cpu, from the topology check
MONITOR_INTERVAL="${MONITOR_INTERVAL:-1}"
MAX_WAIT_SEC="${MAX_WAIT_SEC:-1800}"
STOP_WAIT_SEC="${STOP_WAIT_SEC:-120}"
POLL_SEC="${POLL_SEC:-2}"
IPTABLES=/usr/sbin/iptables
EQUIX_LIB_DIR="${HOME}/.local/opt/equix/lib"
TOPOLOGY="experiments/seed/topologies/vdf_seed_attack.py"
# shellcheck source=../../scripts/lib/results_layout.sh
source "${PROJECT_DIR}/scripts/lib/results_layout.sh"

RUN_IDX="${1:-1}"
CALCHECK="${CALCHECK:-0}"
# D-A1/D-A2: the campaign profile (campaign or smoke) the run is rendered and validated under.
CAMPAIGN_PROFILE="${CAMPAIGN_PROFILE:-campaign}"
# D-A5: 1 allows a run on a virtualized host (recorded; the run is never campaign data).
ALLOW_VIRTUALIZED_HOST="${ALLOW_VIRTUALIZED_HOST:-0}"
ARM="${ARM:-vdf}"
# D-A3: on (default) or off (the VDF arm's defense-off run; never challenges).
DEFENSE="${DEFENSE-on}"      # unset = on; an explicit empty value is refused below
RUN_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
EXPERIMENT_GIVEN="${EXPERIMENT:-}"      # OD-13: a campaign-profile run names its batch
if [[ "${CALCHECK}" == "1" ]]; then
    ATTACKER_K="${ATTACKER_K:-}"      # F-CALK: the campaign manifest's largest k (preflight)
    EXPERIMENT="${EXPERIMENT:-seed-calcheck-${RUN_STAMP}}"
else
    ATTACKER_K="${ATTACKER_K:-}"
    EXPERIMENT="${EXPERIMENT:-seed-comparison}"
fi
# C2/C3: the number of legit and attacker hosts the render builds (the manifest's)
LEGIT_HOSTS="${LEGIT_HOSTS:-1}"
ATTACKER_HOSTS="${ATTACKER_HOSTS:-1}"
# F-02: a PoW arm's record is the one the campaign manifest pins (set in the preflight).
POW_CALIBRATION_FILE="${POW_CALIBRATION_FILE:-}"

# The results class, resolved once (scripts/lib/results_layout.sh) and passed to the render:
# a calibration check and a smoke-profile run are misc, any other run takes the host's class.
if [[ "${CALCHECK}" == "1" ]]; then
    RESULTS_KIND=calcheck
elif [[ "${CAMPAIGN_PROFILE}" == "smoke" || "${CAMPAIGN_PROFILE}" == "pilot" ]]; then
    RESULTS_KIND="${CAMPAIGN_PROFILE}"
else
    RESULTS_KIND=experiment
fi
# C2: 1 when the campaign manifest is of schema 7 (time-bounded runs; PoW baselines). A
# manifest that does not read is 0 here: the tools below refuse it.
TIME_BOUNDED="$("${HOST_PYTHON}" -c 'import json, sys
print(int(json.load(open(sys.argv[1])).get("schema_version") == 7))' \
    "${PROJECT_DIR}/experiments/seed/campaign_manifest.json" 2>/dev/null)" || TIME_BOUNDED=0
if ! results_layout_resolve "${RESULTS_KIND}"; then
    printf '[comparison] FAIL: cannot resolve the results class (see above)\n' >&2
    exit 1
fi

RUN_NAME="${RUN_STAMP}_r${RUN_IDX}"
# seed_arms.comparison_run_dir_rel() is the same rule; output/.scenario is checked below.
INDEX_ARM="${ARM}"
case "${ARM}:${DEFENSE}" in
    hashcash:off|equix:off)       # C2: a PoW baseline (refused below unless TIME_BOUNDED)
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

UP=0
DOWN=0
MONITOR_PID=""
VOID_REASONS=""

say()  { printf '[comparison] %s\n' "$*"; }
fail() { printf '[comparison] FAIL: %s\n' "$*" >&2; exit 1; }
void() { say "VOID: $*"; VOID_REASONS+="$*"$'\n'; }
compose() { ( cd "${PROJECT_DIR}/output" && docker compose "$@" ); }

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
        say "docker compose down (this project only)"
        compose down -t 30 || say "warning: docker compose down reported an error"
        DOWN=1
    fi
}

TOPOLOGY_TMP=""

cleanup() {
    local code=$?
    stop_monitor >/dev/null 2>&1
    teardown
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
# F-CALK (CAL-K; owner, 2026-10-17): the calibration check runs at the largest k the campaign
# manifest configures (refused below otherwise). It binds the runs of its k and below
# (calibration_binding.py), and the GO rule reads its loaded cells, which must carry the
# heaviest attacker load.
if [[ "${CALCHECK}" == "1" ]]; then
    LARGEST_K="$("${HOST_PYTHON}" "${SEED_DIR}/lib/calibration_binding.py" largest-k \
        --campaign-manifest "${PROJECT_DIR}/experiments/seed/campaign_manifest.json")" \
        || fail "cannot read the largest k of the campaign manifest; nothing was started"
    ATTACKER_K="${ATTACKER_K:-${LARGEST_K}}"
fi
[[ "${ATTACKER_K}" =~ ^[1-9][0-9]*$ ]] \
    || fail "ATTACKER_K must be a positive integer, a k of the campaign manifest's attacker_k_allowed (checked with the topology), got '${ATTACKER_K}'"
[[ "${CALCHECK}" =~ ^(0|1)$ ]] || fail "CALCHECK must be 0 or 1"
if [[ "${CALCHECK}" != "1" && "${CAMPAIGN_PROFILE}" == "campaign" && -z "${EXPERIMENT_GIVEN}" ]]; then
    fail "EXPERIMENT must name the batch of a campaign-profile run (OD-13: its runs index and a PoW arm's run directory are the batch's); nothing was started"
fi
[[ "${MAX_WAIT_SEC}" =~ ^[1-9][0-9]*$ && "${STOP_WAIT_SEC}" =~ ^[1-9][0-9]*$ ]] \
    || fail "MAX_WAIT_SEC and STOP_WAIT_SEC must be positive integers (seconds), got '${MAX_WAIT_SEC}' and '${STOP_WAIT_SEC}'"
[[ "${ALLOW_VIRTUALIZED_HOST}" =~ ^(0|1)$ ]] \
    || fail "ALLOW_VIRTUALIZED_HOST must be 0 or 1, got '${ALLOW_VIRTUALIZED_HOST}'"
[[ "${DEFENSE}" =~ ^(on|off)$ ]] || fail "DEFENSE must be on or off, got '${DEFENSE}'"
if [[ "${DEFENSE}" == "off" && ( ( "${ARM}" != "vdf" && "${TIME_BOUNDED}" != "1" ) \
        || "${CALCHECK}" == "1" ) ]]; then
    fail "DEFENSE=off is the VDF arm's comparison-only defense-off run (D-A3): not with ARM=${ARM} CALCHECK=${CALCHECK}; nothing was started"
fi
# F-02: record identity comes from the campaign manifest only; another record is refused here.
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
[[ -e "${RUN_DIR}" ]] && fail "${RUN_DIR_REL} already exists -- refusing to overwrite"
if [[ -f output/docker-compose.yml ]] && [[ -n "$(compose ps -a -q 2>/dev/null)" ]]; then
    fail "containers of this project exist in ./output -- run 'docker compose down' there first"
fi
# F-21: the host's CPU topology must satisfy the campaign's cpu_topology_policy for this core
# map (distinct physical cores per role and per attacker cpu, one NUMA node) before anything
# starts, the calibration check included. CPU_TOPOLOGY_ROOT exists for tests only and is
# recorded (the validator accepts runs read from "/" only).
CPU_TOPOLOGY_ROOT="${CPU_TOPOLOGY_ROOT:-/}"
TOPOLOGY_TMP="$(mktemp -d)" || fail "cannot create a temporary directory"
# D-A1/D-A5: the profile's k and virtualized_host_policy are checked here as well.
topology_args=(--manifest "${PROJECT_DIR}/experiments/seed/campaign_manifest.json"
               --attacker-k "${ATTACKER_K}" --root "${CPU_TOPOLOGY_ROOT}"
               --snapshot-out "${TOPOLOGY_TMP}/topology.json" --profile "${CAMPAIGN_PROFILE}")
[[ "${ALLOW_VIRTUALIZED_HOST}" == "1" ]] && topology_args+=(--allow-virtualized-host)
"${HOST_PYTHON}" "${SEED_DIR}/lib/cpu_topology.py" check-layout "${topology_args[@]}" \
    > "${TOPOLOGY_TMP}/topology.kv" \
    || fail "the CPU topology under ${CPU_TOPOLOGY_ROOT}, ATTACKER_K=${ATTACKER_K}, the campaign profile or the virtualized-host policy check failed (see above); nothing was started"
TOPOLOGY_SHA256="$(sed -n 's/^topology_sha256=//p' "${TOPOLOGY_TMP}/topology.kv")"
[[ "${TOPOLOGY_SHA256}" =~ ^[0-9a-f]{64}$ ]] || fail "the topology check recorded no sha256"
# C3: the monitor, the driver and the calibration check take their cpus from the campaign
# manifest's cpu_map, as the topology check resolved it for k.
topology_get() { sed -n "s/^$1=//p" "${TOPOLOGY_TMP}/topology.kv" | head -1; }
# "2-5,7" -> "2,3,4,5,7" (the calibration check takes comma lists)
cpus_csv() {
    "${HOST_PYTHON}" -c 'import sys
cpus = set()
for part in sys.argv[1].split(","):
    lo, _, hi = part.partition("-")
    cpus.update(range(int(lo), int(hi or lo) + 1))
print(",".join(map(str, sorted(cpus))))' "$1" 2>/dev/null
}
MONITOR_CORE="$(topology_get 'cpu_map\.monitor')"
[[ "${MONITOR_CORE}" =~ ^[0-9]+$ ]] \
    || fail "the topology check gives no single monitor cpu (cpu_map.monitor='${MONITOR_CORE}')"
# the cpuset override's core count: 1 + the highest online cpu of the checked snapshot. The
# override compares it with 1 + the highest cpu the map uses, so a gap in the online list
# refuses no valid map; the topology check refuses a map cpu that is not online. (nproc
# would count this process's affinity, which cpu_map.driver narrows below.)
HOST_CPUS="$("${HOST_PYTHON}" -c 'import json, sys
print(1 + max(json.load(open(sys.argv[1]))["online"]))' "${TOPOLOGY_TMP}/topology.json")" \
    || fail "cannot read the online cpus of the topology snapshot"
DRIVER_CPUS="$(topology_get 'cpu_map\.driver')"
if [[ -n "${DRIVER_CPUS}" ]]; then
    taskset -pc "${DRIVER_CPUS}" $$ > /dev/null \
        || fail "cannot pin the driver to cpu_map.driver ${DRIVER_CPUS}; nothing was started"
fi
if [[ "${CALCHECK}" == "1" ]]; then
    # C6: every host of the map (topology.kv, resolved for ATTACKER_K): the server's cpu,
    # each legit host's and each attacker host's cpus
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
# O-11/O-12: a measurement run relies on a passing in-container calibration check of this
# host's topology, under this campaign manifest, whose records carry that topology
# (calibration_binding.py; the validator checks it again).
if [[ "${CALCHECK}" != "1" ]]; then
    [[ -n "${CALCHECK_RUN:-}" ]] \
        || fail "CALCHECK_RUN must name the passing calibration check this run relies on (its repository-relative run directory, CALCHECK=1); nothing was started"
    "${HOST_PYTHON}" "${SEED_DIR}/lib/calibration_binding.py" check --repo-root "${PROJECT_DIR}" \
        --campaign-manifest "${PROJECT_DIR}/experiments/seed/campaign_manifest.json" \
        --calcheck-run "${CALCHECK_RUN}" --topology-kv "${TOPOLOGY_TMP}/topology.kv" \
        --arm "${ARM}" --attacker-k "${ATTACKER_K}" \
        || fail "the run is not bound to a passing calibration of this host (see above); nothing was started"
fi
say "arm=${ARM} defense=${DEFENSE} k=${ATTACKER_K} run=${RUN_DIR_REL}"
say "results class ${RESULTS_CLASS} (${RESULTS_CLASS_SOURCE}${RESULTS_CLASS_EVIDENCE:+; ${RESULTS_CLASS_EVIDENCE}})"

# D-8: the only privileged command, never prompting.
if [[ "${CALCHECK}" == "1" ]]; then
    say "calibration check: no traffic crosses the routers, FORWARD policy not touched"
elif ! sudo -n "${IPTABLES}" -P FORWARD ACCEPT; then
    fail "'sudo -n ${IPTABLES} -P FORWARD ACCEPT' failed: the sudoers rule for exactly that command is missing (decision D-8); nothing was started"
fi

# ------------------------------------------------------------------ render
say "rendering (COMPARISON=1, SKIP_TEARDOWN=1)"
render_code=0
COMPARISON=1 CALCHECK="${CALCHECK}" CAMPAIGN_PROFILE="${CAMPAIGN_PROFILE}" DEFENSE="${DEFENSE}" SKIP_TEARDOWN=1 SELECTOR_MODE=stateless ATTACKER_ABANDON=false \
ARM="${ARM}" ATTACKER_K="${ATTACKER_K}" POW_CALIBRATION_FILE="${POW_CALIBRATION_FILE}" \
RUN_STAMP="${RUN_STAMP}" RUN_IDX="${RUN_IDX}" EXPERIMENT="${EXPERIMENT}" \
RESULTS_CLASS="${RESULTS_CLASS}" RESULTS_CLASS_SOURCE="${RESULTS_CLASS_SOURCE}" \
RESULTS_CLASS_EVIDENCE="${RESULTS_CLASS_EVIDENCE}" \
MONITOR_CORE="${MONITOR_CORE}" MONITOR_INTERVAL="${MONITOR_INTERVAL}" \
LEGIT_HOSTS="${LEGIT_HOSTS}" ATTACKER_HOSTS="${ATTACKER_HOSTS}" \
PROJECT_DIR="${PROJECT_DIR}" \
    "${SEED_PYTHON}" "${TOPOLOGY}" || render_code=$?
# S-2: the batch index lists every run directory, wherever its arm's server writes.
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
# F-21: the topology snapshot checked in the preflight, and its digest and policy. C3: the
# render recorded the cpu_map the topology check resolved; the two must be the same, and the
# manifest keeps one copy.
map_lines() { grep -E '^cpu_map(\.|_sha256=)' "$1" | sort; }
[[ "$(map_lines "${TOPOLOGY_TMP}/topology.kv")" == "$(map_lines "${MANIFEST}")" ]] \
    || fail "the render and the CPU topology check resolved different cpu maps"
cp "${TOPOLOGY_TMP}/topology.json" "${RUN_DIR}/topology.json" \
    && grep -Ev '^cpu_map(\.|_sha256=)' "${TOPOLOGY_TMP}/topology.kv" >> "${MANIFEST}" \
    || fail "cannot record the CPU topology snapshot in ${RUN_DIR_REL}"
# F-19: the render always sees PROJECT_DIR from this driver (host_project_dir_source=env);
# record whether the operator set it or the driver derived it from its own location.
printf 'driver_project_dir_origin=%s\n' "${PROJECT_DIR_ORIGIN}" >> "${MANIFEST}" \
    || fail "cannot record the project directory origin in ${RUN_DIR_REL}"
# C3: the run ceiling, the stop wait and the cpus the driver runs on (cpu_map.driver when
# the map pins it), recorded (plan 9.3: not pinned)
printf 'max_wait_sec=%s\nstop_wait_sec=%s\ndriver_affinity=%s\n' "${MAX_WAIT_SEC}" \
    "${STOP_WAIT_SEC}" "$(sed -n 's/^Cpus_allowed_list:[[:space:]]*//p' "/proc/$$/status")" \
    >> "${MANIFEST}" || fail "cannot record the waits and the driver's cpus in ${RUN_DIR_REL}"
# O-12: the calibration check this run relies on (checked before sudo, validated again)
if [[ "${CALCHECK}" != "1" ]]; then
    printf 'calcheck_run_dir=%s\n' "${CALCHECK_RUN}" >> "${MANIFEST}" \
        || fail "cannot record the calibration check in ${RUN_DIR_REL}"
fi

# ------------------------------------------------------------------ cpuset (D-2, D-7)
override_args=(output "${HOST_CPUS}" --attacker-k "${ATTACKER_K}"
               --campaign-manifest "${PROJECT_DIR}/experiments/seed/campaign_manifest.json")
if [[ "${ARM}" == "equix" || "${CALCHECK}" == "1" ]]; then
    override_args+=(--equix-lib-dir "${EQUIX_LIB_DIR}")
fi
"${HOST_PYTHON}" "${SEED_DIR}/topologies/make_cpuset_override_attack.py" "${override_args[@]}" \
    || fail "cpuset override failed"
cp output/docker-compose.override.yml "${RUN_DIR}/docker-compose.override.yml"
# MH-16: the compose topology of the run, next to its override
cp output/docker-compose.yml "${RUN_DIR}/docker-compose.yml" \
    || fail "cannot archive output/docker-compose.yml in ${RUN_DIR_REL}"

# ------------------------------------------------------------------ build and up
say "building images"
compose build || fail "docker compose build failed"
say "starting the topology"
UP=1
compose up -d || { void "docker compose up failed"; }

mapfile -t CONTAINERS < <(compose ps --format '{{.Name}}' 2>/dev/null | sort)
(( ${#CONTAINERS[@]} > 0 )) || void "no containers after up"
for c in "${CONTAINERS[@]}"; do
    info="$(docker inspect --format '{{.Id}}|{{.Image}}' "${c}" 2>/dev/null)" \
        || { void "docker inspect ${c} failed"; continue; }
    printf 'container.%s.id=%s\ncontainer.%s.image=%s\n' "${c}" "${info%%|*}" "${c}" "${info##*|}" \
        >> "${MANIFEST}"
done

# ------------------------------------------------------------------ monitor (D-3)
if [[ -z "${VOID_REASONS}" ]]; then
    mon_args=()
    for c in "${CONTAINERS[@]}"; do mon_args+=(--container "${c}"); done
    taskset -c "${MONITOR_CORE}" "${HOST_PYTHON}" "${SEED_DIR}/tools/cgroup_monitor.py" \
        --output "${RUN_DIR}/docker-stats.csv" --interval "${MONITOR_INTERVAL}" \
        --core "${MONITOR_CORE}" --cgroup-root "${CGROUP_ROOT}" "${mon_args[@]}" \
        --cpu-stat-output "${RUN_DIR}/cpu-stats.csv" \
        2> "${RUN_DIR}/monitor.err" &
    MONITOR_PID=$!
    sleep 1
    kill -0 "${MONITOR_PID}" 2>/dev/null \
        || void "the cgroup monitor did not start: $(tr '\n' ' ' < "${RUN_DIR}/monitor.err")"
    printf 'monitor_core=%s\nmonitor_interval_s=%s\n' "${MONITOR_CORE}" "${MONITOR_INTERVAL}" \
        >> "${MANIFEST}"
fi

# ------------------------------------------------------------------ calibration check (CALCHECK=1)
if [[ "${CALCHECK}" == "1" && -z "${VOID_REASONS}" ]]; then
    say "calibration check: idle, then loaded (${CHECK_LAYOUT[*]})"
    "${HOST_PYTHON}" "${SEED_DIR}/calibration/container_calibration_check.py" orchestrate \
        --ctrl "${RUN_DIR}/calcheck/ctrl" --log "${RUN_DIR}/calcheck/orchestration.json" \
        --loads "${RUN_DIR}/calcheck/loads.json" "${CHECK_LAYOUT[@]}" \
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

# ------------------------------------------------------------------ stop the server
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
if [[ -n "$(compose ps -a -q 2>/dev/null)" ]]; then
    void "containers of this project remain after docker compose down"
fi

# ------------------------------------------------------------------ git state after teardown
# CAL-5 (owner, 2026-10-19): HEAD and the porcelain again, recorded as the render recorded them
# at the start (seed_arms.git_state_items); the validator and the binding compare the two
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
if [[ "${CALCHECK}" == "1" ]]; then
    if [[ -z "${VOID_REASONS}" ]]; then
        "${HOST_PYTHON}" "${SEED_DIR}/calibration/container_calibration_check.py" analyze \
            --raw "${RUN_DIR}/calcheck/raw" --out "${RUN_DIR}/calcheck" "${CHECK_LAYOUT[@]}" \
            --loads "${RUN_DIR}/calcheck/loads.json" --cpu-map-sha256 "${CHECK_MAP_SHA}"
        acode=$?
    else
        acode=2
    fi
    # F-21: the verdict names the CPU topology it was measured on.
    if (( acode == 0 )); then
        printf 'PASS\ntopology_sha256=%s\n' "${TOPOLOGY_SHA256}" > "${RUN_DIR}/CALCHECK_PASS"
        say "calibration check PASS -> ${RUN_DIR_REL}/calcheck"
        exit 0
    fi
    # the analysis's explicit reasons (calcheck_result.json fail_reasons; owner, 2026-10-18):
    # CALCHECK_LOAD_FAILED when a planned load did not run (F-LOAD), CALCHECK_GATE_FAILED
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
    printf 'arm=%s k=%s run=%s profile=%s virtualized_host_opt_in=%s defense=%s\n' "${ARM}" "${ATTACKER_K}" \
        "${RUN_NAME}" "${CAMPAIGN_PROFILE}" "$(manifest_get virtualized_host_opt_in)" "${DEFENSE}" > "${RUN_DIR}/VALID"
    say "VALID -> ${RUN_DIR_REL}"
    exit 0
fi
printf '%s' "${VOID_REASONS}" > "${RUN_DIR}/VOID"
say "VOID -> ${RUN_DIR_REL}"
exit 1
