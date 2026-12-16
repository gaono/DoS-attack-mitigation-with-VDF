#!/usr/bin/env bash
#
# run_attack.sh -- one repetition of the attack experiment.
#
#   ./experiments/seed/run_attack.sh 1
#   SELECTOR_MODE=stateless ./experiments/seed/run_attack.sh 1
#   GROWTH_MODEL=logistic ./experiments/seed/run_attack.sh 1
#
# Configurable via environment variables:
#   SELECTOR_MODE   stateful (default) or stateless
#   GROWTH_MODEL    constant (default), logistic, linear, exponential, step, logarithmic
#   BASE_T          base difficulty parameter (default: 5000)
#   SHUTDOWN_AFTER  server connection cap (default: computed from counts)
#   LEGIT_COUNT     requests per legit client (default: 5; 0 = time-based)
#   ATTACKER_COUNT  requests per attacker worker (default: 5; 0 = time-based)
#   EXPERIMENT      result directory name (default: seed-attack), under
#                   experiments/results/<class>/ (scripts/lib/results_layout.sh)
#   RESULTS_CLASS   exp-pc, exp-h100 or misc (misc for an ad-hoc smoke run); unset: the
#                   host's class, exp-h100 with an H100 GPU, else exp-pc
#
# Interleaved stateful/stateless arms:
#   for i in $(seq 1 8); do
#     ./experiments/seed/run_attack.sh "$i" || break
#     SELECTOR_MODE=stateless ./experiments/seed/run_attack.sh "$i" || break
#   done
#
# Sequence: render -> build -> up -> docker-stats -> wait for TERMINATION
# -> teardown -> stop monitor -> rescue logs -> validate -> VALID or VOID.
#
# Exits non-zero on a void run and writes a VOID file.
#
set -uo pipefail

# F-19: the checkout is $PROJECT_DIR, else the one that holds this script (physical path);
# O-15: PROJECT_DIR may only confirm that checkout.
# SEED_PYTHON (the SEED emulator's python) must be set: no developer path is assumed.
PROJECT_DIR="${PROJECT_DIR:-$(dirname "${BASH_SOURCE[0]}")/../..}"
if ! PROJECT_DIR="$(cd "${PROJECT_DIR}" 2>/dev/null && pwd -P)"; then
    printf '[run] FAIL: PROJECT_DIR is not a directory\n' >&2
    exit 1
fi
# O-15: only this script's own checkout; another one would run this script's code with
# that checkout's files (mixed provenance).
DRIVER_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
if [[ "${PROJECT_DIR}" != "${DRIVER_ROOT}" ]]; then
    printf "[run] FAIL: PROJECT_DIR %s is not this script's checkout %s; run the copy of this script in %s\n" \
        "${PROJECT_DIR}" "${DRIVER_ROOT}" "${PROJECT_DIR}" >&2
    exit 1
fi
SEED_PYTHON="${SEED_PYTHON:-}"
if [[ -z "${SEED_PYTHON}" || ! -x "${SEED_PYTHON}" ]]; then
    printf "[run] FAIL: SEED_PYTHON must name the SEED emulator's python (got '%s')\n" \
        "${SEED_PYTHON}" >&2
    exit 1
fi
TOPOLOGY="experiments/seed/topologies/vdf_seed_attack.py"

RUN_IDX="${1:-1}"
SELECTOR_MODE="${SELECTOR_MODE:-stateful}"
GROWTH_MODEL="${GROWTH_MODEL:-constant}"
BASE_T="${BASE_T:-5000}"
SHUTDOWN_AFTER="${SHUTDOWN_AFTER:-}"
LEGIT_COUNT="${LEGIT_COUNT:-5}"
ATTACKER_COUNT="${ATTACKER_COUNT:-5}"
EXPERIMENT="${RUN_LABEL:-${EXPERIMENT:-seed-attack}}"

# The results class, resolved once (scripts/lib/results_layout.sh) and passed to the render.
source "${PROJECT_DIR}/scripts/lib/results_layout.sh"
if ! results_layout_resolve experiment; then
    printf '[run] FAIL: cannot resolve the results class (see above)\n' >&2
    exit 1
fi

RUN_STAMP="$(date +%Y-%m-%d_%H%M%S)"
RUN_NAME="${RUN_STAMP}_r${RUN_IDX}"
if ! RUN_DIR_REL="$(results_layout_run_dir "${EXPERIMENT}" "${SELECTOR_MODE}" "${RUN_NAME}")"; then
    printf '[run] FAIL: no run directory for EXPERIMENT=%s SELECTOR_MODE=%s\n' \
        "${EXPERIMENT}" "${SELECTOR_MODE}" >&2
    exit 1
fi
RUN_DIR="${PROJECT_DIR}/${RUN_DIR_REL}"
MODE_DIR="$(dirname "${RUN_DIR}")"
SERVER_LOG="${RUN_DIR}/server.log"

MAX_WAIT_SEC=1800
POLL_SEC=5

cd "${PROJECT_DIR}" || exit 1

say()  { printf '\n[run] %s\n' "$*"; }
fail() { printf '\n[run] FAIL: %s\n' "$*" >&2; exit 1; }
mark_void() { printf '%s\n' "$*" > "${RUN_DIR}/VOID" 2>/dev/null || true; }

# --------------------------------------------------------------- preflight

say "attack experiment: selector=${SELECTOR_MODE} growth=${GROWTH_MODEL} base_t=${BASE_T} repetition=${RUN_IDX}"
say "legit_count=${LEGIT_COUNT} attacker_count=${ATTACKER_COUNT}"
say "run directory: ${RUN_DIR_REL}"
say "results class: ${RESULTS_CLASS} (${RESULTS_CLASS_SOURCE}${RESULTS_CLASS_EVIDENCE:+; ${RESULTS_CLASS_EVIDENCE}})"

[[ -f "${PROJECT_DIR}/data/vdf_params.txt" ]] \
    || fail "data/vdf_params.txt missing -- run python src/vdf/gen.py first"
[[ -f "${PROJECT_DIR}/${TOPOLOGY}" ]] || fail "${TOPOLOGY} not found"

[[ -e "${RUN_DIR}" ]] && fail "${RUN_DIR_REL} already exists -- refusing to overwrite"

# Leftover containers from an interrupted run.
if [[ -f "${PROJECT_DIR}/output/docker-compose.yml" ]]; then
    if [[ -n "$(cd "${PROJECT_DIR}/output" && docker compose ps -q 2>/dev/null)" ]]; then
        say "leftover containers found -- tearing down before starting"
        ( cd "${PROJECT_DIR}/output" && docker compose down -t 30 ) \
            || say "warning: pre-run teardown reported an error"
    fi
fi

# Clear the server's hardcoded log directory so nothing from a previous
# run is mistaken for this one's output. Rescued back after shutdown.
rm -rf "${PROJECT_DIR}/logs"
mkdir -p "${PROJECT_DIR}/logs"

# --------------------------------------------------------------- render

say "rendering topology"
SKIP_TEARDOWN=1 \
SELECTOR_MODE="${SELECTOR_MODE}" \
GROWTH_MODEL="${GROWTH_MODEL}" \
BASE_T="${BASE_T}" \
SHUTDOWN_AFTER="${SHUTDOWN_AFTER}" \
LEGIT_COUNT="${LEGIT_COUNT}" \
LEGIT_INTERVAL="${LEGIT_INTERVAL:-}" \
ATTACKER_COUNT="${ATTACKER_COUNT}" \
ATTACKER_INTERVAL="${ATTACKER_INTERVAL:-}" \
ATTACKER_ABANDON="${ATTACKER_ABANDON:-true}" \
PHASE_B_DELAY="${PHASE_B_DELAY:-0}" \
EPOCH_DURATION="${EPOCH_DURATION:-}" \
RUN_LABEL="${EXPERIMENT}" \
EXPERIMENT="${EXPERIMENT}" \
RUN_IDX="${RUN_IDX}" \
RUN_STAMP="${RUN_STAMP}" \
RESULTS_CLASS="${RESULTS_CLASS}" \
RESULTS_CLASS_SOURCE="${RESULTS_CLASS_SOURCE}" \
RESULTS_CLASS_EVIDENCE="${RESULTS_CLASS_EVIDENCE}" \
PROJECT_DIR="${PROJECT_DIR}" \
    "${SEED_PYTHON}" "${TOPOLOGY}" \
    || { mark_void "render failed"; fail "render failed (see message above)"; }

[[ "$(sed -n '1p' output/.scenario 2>/dev/null)" == "attack" ]] \
    || { mark_void "wrong scenario in ./output"; fail "output/.scenario is not 'attack'"; }
[[ "$(sed -n '4p' output/.scenario 2>/dev/null)" == "${RUN_DIR_REL}" ]] \
    || { mark_void "stale ./output"; fail "output/.scenario points at a different run directory"; }

# --------------------------------------------------------------- build & up

say "pinning CPUs"
python3 experiments/seed/topologies/make_cpuset_override_attack.py output "$(nproc)" \
    || { mark_void "cpuset generation failed"; fail "cpuset generation failed"; }
cd output || fail "no ./output directory"

say "building images"
docker compose build || { cd "${PROJECT_DIR}"; mark_void "build failed"; fail "build failed"; }

say "opening FORWARD chain"
sudo iptables -P FORWARD ACCEPT \
    || { cd "${PROJECT_DIR}"; mark_void "iptables failed"; fail "iptables failed"; }

say "starting emulator"
docker compose up -d \
    || { cd "${PROJECT_DIR}"; mark_void "compose up failed"; fail "compose up failed"; }

# --------------------------------------------------------------- docker-stats

DOCKER_STATS_CSV="${RUN_DIR}/docker-stats.csv"
DOCKER_MONITOR_PID=""

say "starting docker-stats collection"
"${PROJECT_DIR}/experiments/seed/tools/docker_monitor.sh" \
    "${DOCKER_STATS_CSV}" 1 &
DOCKER_MONITOR_PID=$!

stop_docker_monitor() {
    if [[ -n "${DOCKER_MONITOR_PID}" ]] && kill -0 "${DOCKER_MONITOR_PID}" 2>/dev/null; then
        kill "${DOCKER_MONITOR_PID}" 2>/dev/null || true
        wait "${DOCKER_MONITOR_PID}" 2>/dev/null || true
        DOCKER_MONITOR_PID=""
        say "docker-stats collection stopped"
    fi
}

# --------------------------------------------------------------- wait

say "waiting for server TERMINATION (ceiling ${MAX_WAIT_SEC}s)"
elapsed=0
term_line=""
while (( elapsed < MAX_WAIT_SEC )); do
    if [[ -f "${SERVER_LOG}" ]]; then
        term_line="$(grep -m1 'TERMINATION' "${SERVER_LOG}" 2>/dev/null || true)"
        [[ -n "${term_line}" ]] && break
    fi
    sleep "${POLL_SEC}"
    elapsed=$(( elapsed + POLL_SEC ))
    (( elapsed % 60 == 0 )) && printf '[run]   %ss elapsed\n' "${elapsed}"
done

cd "${PROJECT_DIR}" || exit 1

if [[ -z "${term_line}" ]]; then
    say "no TERMINATION after ${MAX_WAIT_SEC}s -- forcing shutdown, rescuing what exists"
    ( cd output && docker compose down -t 30 )
    stop_docker_monitor
    [[ -d logs ]] && cp -r logs "${RUN_DIR}/logs"
    mark_void "server never reported TERMINATION within ${MAX_WAIT_SEC}s"
    fail "server never terminated; partial output in ${RUN_DIR_REL}"
fi

say "server reported: ${term_line}"

# --------------------------------------------------------------- teardown

say "tearing down"
( cd output && docker compose down -t 30 ) || say "warning: teardown reported an error"

stop_docker_monitor

# --------------------------------------------------------------- rescue

[[ -d "${PROJECT_DIR}/logs" ]] || { mark_void "no logs/ to rescue"; fail "no logs/ directory"; }
cp -r "${PROJECT_DIR}/logs" "${RUN_DIR}/logs" || { mark_void "rescue failed"; fail "log copy failed"; }
say "server logs rescued into ${RUN_DIR_REL}/logs/"

# --------------------------------------------------------------- validate

status=0
reasons=""

if ! grep -q 'output=complete' <<<"${term_line}"; then
    say "server reported incomplete output (drain timeout)"
    reasons+="incomplete server output (drain timeout)"$'\n'
    status=1
fi

# Check that structured output exists
STREAM_END_CSV="${RUN_DIR}/logs/connections_end_sorted.csv"
if [[ ! -f "${STREAM_END_CSV}" ]]; then
    say "warning: connections_end_sorted.csv not found in rescued logs"
    reasons+="connections_end_sorted.csv missing"$'\n'
    status=1
fi

# Count connections from stream CSV
if [[ -f "${STREAM_END_CSV}" ]]; then
    total_conns=$(( $(wc -l < "${STREAM_END_CSV}") - 1 ))
    say "connections in stream CSV: ${total_conns}"
fi

# Check client JSONL files
legit_jsonl="${RUN_DIR}/clients/legit-1.jsonl"
if [[ -f "${legit_jsonl}" ]]; then
    legit_lines=$(wc -l < "${legit_jsonl}")
    legit_redeemed=$(grep -c '"completed_redeemed"' "${legit_jsonl}" 2>/dev/null || echo 0)
    legit_granted=$(grep -c '"completed_granted"' "${legit_jsonl}" 2>/dev/null || echo 0)
    say "legit JSONL: ${legit_lines} records, ${legit_redeemed} redeemed, ${legit_granted} granted"
else
    say "warning: legit JSONL not found"
    reasons+="legit JSONL missing"$'\n'
    status=1
fi

# Count attacker records
attacker_total=0
attacker_abandoned=0
for f in "${RUN_DIR}"/clients/attacker-1-w*.jsonl; do
    [[ -f "$f" ]] || continue
    attacker_total=$(( attacker_total + $(wc -l < "$f") ))
    _ab=$(grep -c '"abandoned"' "$f" 2>/dev/null) || _ab=0
    attacker_abandoned=$(( attacker_abandoned + _ab ))
done
say "attacker JSONL: ${attacker_total} records, ${attacker_abandoned} abandoned"

# Check docker-stats.csv
if [[ -f "${DOCKER_STATS_CSV}" ]]; then
    stats_lines=$(( $(wc -l < "${DOCKER_STATS_CSV}") - 1 ))
    say "docker-stats.csv: ${stats_lines} samples"
else
    say "warning: docker-stats.csv not found"
    reasons+="docker-stats.csv missing"$'\n'
    status=1
fi

# Check metrics.csv
METRICS_CSV="${RUN_DIR}/metrics.csv"
if [[ -f "${METRICS_CSV}" ]]; then
    metrics_lines=$(( $(wc -l < "${METRICS_CSV}") - 1 ))
    say "metrics.csv: ${metrics_lines} intervals"
else
    say "warning: metrics.csv not found"
    reasons+="metrics.csv missing"$'\n'
    status=1
fi

# --------------------------------------------------------------- manifest append

{
    printf 'termination=%s\n' "${term_line}"
    printf 'legit_records=%s\n' "${legit_lines:-0}"
    printf 'legit_redeemed=%s\n' "${legit_redeemed:-0}"
    printf 'legit_granted=%s\n' "${legit_granted:-0}"
    printf 'attacker_records=%s\n' "${attacker_total}"
    printf 'attacker_abandoned=%s\n' "${attacker_abandoned}"
} >> "${RUN_DIR}/run_manifest.txt"

# --------------------------------------------------------------- verdict

if (( status == 0 )); then
    printf 'growth=%s selector=%s legit=%s/%s attacker_abandoned=%s/%s\n' \
        "${GROWTH_MODEL}" "${SELECTOR_MODE}" \
        "${legit_redeemed:-0}" "${legit_lines:-0}" \
        "${attacker_abandoned}" "${attacker_total}" \
        > "${RUN_DIR}/VALID"
    ln -sfn "${RUN_NAME}" "${MODE_DIR}/latest-valid"
    say "repetition ${RUN_IDX} VALID -> ${RUN_DIR_REL}"
else
    printf '%s' "${reasons}" > "${RUN_DIR}/VOID"
    say "repetition ${RUN_IDX} VOID -> ${RUN_DIR_REL} (excluded)"
fi

exit "${status}"
