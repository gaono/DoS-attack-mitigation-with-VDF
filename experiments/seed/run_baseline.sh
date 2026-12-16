#!/usr/bin/env bash
#
# run_baseline.sh -- one repetition of the legitimate-client cost experiment.
#
#   ./experiments/seed/run_baseline.sh 1
#   CONDITION=min-challenge ./experiments/seed/run_baseline.sh 1
#   SELECTOR_MODE=stateless ./experiments/seed/run_baseline.sh 1
#
# Interleaved, as the design requires -- not one condition to completion
# and then the other, which would let host drift masquerade as the delta:
#
#   for i in $(seq 1 8); do
#     ./experiments/seed/run_baseline.sh "$i" || break
#     CONDITION=min-challenge ./experiments/seed/run_baseline.sh "$i" || break
#   done
#
# Sequence: render -> build -> up -> wait for the server's own TERMINATION
# line -> teardown -> rescue the server CSVs -> validate -> VALID or VOID.
#
# Everything from one repetition lands in a single directory:
#   experiments/results/<class>/<experiment>/<selector-mode>/<timestamp>_r<idx>/
# <class> comes from scripts/lib/results_layout.sh: RESULTS_CLASS when set (misc for an
# ad-hoc smoke run), else exp-h100 on a host with an H100 GPU, else exp-pc.
#
# Exits non-zero on a void run and writes a VOID file. Do not analyse a
# run marked VOID: the whole point of the validation is that a broken run
# and a real result are indistinguishable in the data itself.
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
TOPOLOGY="experiments/seed/topologies/vdf_seed_baseline.py"

RUN_IDX="${1:-1}"
CONDITION="${CONDITION:-no-challenge}"
SELECTOR_MODE="${SELECTOR_MODE:-stateful}"
EXPERIMENT="${EXPERIMENT:-seed-${CONDITION}}"

case "${CONDITION}" in
    no-challenge|min-challenge) ;;
    *) printf '[run] FAIL: CONDITION must be no-challenge or min-challenge\n' >&2; exit 1 ;;
esac

# The results class, resolved once (scripts/lib/results_layout.sh) and passed to the render.
source "${PROJECT_DIR}/scripts/lib/results_layout.sh"
if ! results_layout_resolve experiment; then
    printf '[run] FAIL: cannot resolve the results class (see above)\n' >&2
    exit 1
fi

# Computed here and exported, so the shell and the topology agree on one
# directory instead of each generating its own timestamp.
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

CONTROL_IP="10.151.0.200"

# Ceiling only -- normal termination is driven by --shutdown-after, so
# this fires only when something is wrong. Solving raises the ceiling.
if [[ "${CONDITION}" == "min-challenge" ]]; then
    MAX_WAIT_SEC=3600
else
    MAX_WAIT_SEC=900
fi
POLL_SEC=5

cd "${PROJECT_DIR}" || exit 1

say()  { printf '\n[run] %s\n' "$*"; }
fail() { printf '\n[run] FAIL: %s\n' "$*" >&2; exit 1; }
mark_void() { printf '%s\n' "$*" > "${RUN_DIR}/VOID" 2>/dev/null || true; }

# --------------------------------------------------------------- preflight

say "condition=${CONDITION} selector=${SELECTOR_MODE} repetition=${RUN_IDX}"
say "run directory: ${RUN_DIR_REL}"
say "results class: ${RESULTS_CLASS} (${RESULTS_CLASS_SOURCE}${RESULTS_CLASS_EVIDENCE:+; ${RESULTS_CLASS_EVIDENCE}})"

[[ -f "${PROJECT_DIR}/data/vdf_params.txt" ]] \
    || fail "data/vdf_params.txt missing -- run python src/vdf/gen.py first"
[[ -f "${PROJECT_DIR}/${TOPOLOGY}" ]] || fail "${TOPOLOGY} not found"

# The timestamp makes a collision effectively impossible, which is exactly
# why one would mean something is badly wrong (clock reset, or two runs
# started inside the same second).
[[ -e "${RUN_DIR}" ]] && fail "${RUN_DIR_REL} already exists -- refusing to overwrite"

mkdir -p "${RUN_DIR}/clients" || fail "cannot create ${RUN_DIR_REL}"


# Leftover containers from an interrupted run keep the old topology's
# networks and the old server bound to :65432, so the fresh run either
# fails to start or -- worse -- measures against the previous render.
# down, not stop: rate-limit counters must not carry across runs.
if [[ -f "${PROJECT_DIR}/output/docker-compose.yml" ]]; then
    if [[ -n "$(cd "${PROJECT_DIR}/output" && docker compose ps -q 2>/dev/null)" ]]; then
        say "leftover containers found -- tearing down before starting"
        ( cd "${PROJECT_DIR}/output" && docker compose down -t 30 ) \
            || say "warning: pre-run teardown reported an error"
    fi
fi

# Clear the server's hardcoded log directory so nothing from a previous
# run can be mistaken for this one's output. Rescued back after shutdown.
rm -rf "${PROJECT_DIR}/logs"
mkdir -p "${PROJECT_DIR}/logs"

# --------------------------------------------------------------- render

say "rendering topology"
CONDITION="${CONDITION}" \
EXPERIMENT="${EXPERIMENT}" \
SELECTOR_MODE="${SELECTOR_MODE}" \
RUN_IDX="${RUN_IDX}" \
RUN_STAMP="${RUN_STAMP}" \
RESULTS_CLASS="${RESULTS_CLASS}" \
RESULTS_CLASS_SOURCE="${RESULTS_CLASS_SOURCE}" \
RESULTS_CLASS_EVIDENCE="${RESULTS_CLASS_EVIDENCE}" \
PROJECT_DIR="${PROJECT_DIR}" \
    "${SEED_PYTHON}" "${TOPOLOGY}" \
    || { mark_void "render failed"; fail "render failed (see message above)"; }

# ./output is shared with the attack topology and wiped on every render,
# so confirm what landed there belongs to THIS run.
[[ "$(sed -n '1p' output/.scenario 2>/dev/null)" == "baseline" ]] \
    || { mark_void "wrong scenario in ./output"; fail "output/.scenario is not 'baseline'"; }
[[ "$(sed -n '2p' output/.scenario 2>/dev/null)" == "${CONDITION}" ]] \
    || { mark_void "condition mismatch in ./output"; fail "output/.scenario has a different condition"; }
[[ "$(sed -n '4p' output/.scenario 2>/dev/null)" == "${RUN_DIR_REL}" ]] \
    || { mark_void "stale ./output"; fail "output/.scenario points at a different run directory"; }

# --------------------------------------------------------------- build & up
say "pinning CPUs"
python3 experiments/seed/tools/make_cpuset_override.py output "$(nproc)" \
    || { mark_void "cpuset generation failed"; fail "cpuset generation failed"; }
cd output || fail "no ./output directory"

say "building images"
docker compose build || { cd "${PROJECT_DIR}"; mark_void "build failed"; fail "build failed"; }

# Without this the SEED routers silently drop transit traffic and no client
# reaches the server -- which under no-challenge looks exactly like a
# successful zero-challenge baseline. Once per WSL session; safe to repeat.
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
# down, not stop: the protocol requires rate-limit counters reset between
# repetitions. Results live in the bind mount and survive. -t 30 leaves
# room for SIGTERM handling. Never -v.

say "tearing down"
( cd output && docker compose down -t 30 ) || say "warning: teardown reported an error"

stop_docker_monitor

# --------------------------------------------------------------- rescue
# Before the next repetition: the server reopens these with mode='w' at a
# hardcoded path it gives us no flag to change.

[[ -d "${PROJECT_DIR}/logs" ]] || { mark_void "no logs/ to rescue"; fail "no logs/ directory"; }
cp -r "${PROJECT_DIR}/logs" "${RUN_DIR}/logs" || { mark_void "rescue failed"; fail "log copy failed"; }
say "server logs rescued into ${RUN_DIR_REL}/logs/"

START_CSV="${RUN_DIR}/logs/connections_start.csv"
[[ -f "${START_CSV}" ]] \
    || { mark_void "connections_start.csv missing"; fail "server wrote no structured output"; }

# --------------------------------------------------------------- validate
# CSV columns: Timestamp,DateTime,IP,SeqNum,Suspicious,Challenge_T

status=0
reasons=""

if ! grep -q 'output=complete' <<<"${term_line}"; then
    say "server reported incomplete output (drain timeout)"
    reasons+="incomplete server output (drain timeout)"$'\n'
    status=1
fi

legit_total=$(awk -F, -v ip="${CONTROL_IP}" 'NR>1 && $3!=ip' "${START_CSV}" | wc -l)
legit_chal=$(awk -F, -v ip="${CONTROL_IP}" 'NR>1 && $3!=ip && $5=="True"' "${START_CSV}" | wc -l)
ctrl_chal=$(awk -F, -v ip="${CONTROL_IP}" 'NR>1 && $3==ip && $5=="True"' "${START_CSV}" | wc -l)
total_conns=$(( $(wc -l < "${START_CSV}") - 1 ))

say "legit connections  : ${legit_total}"
say "legit challenged   : ${legit_chal}"
say "control challenged : ${ctrl_chal}"
say "connections logged : ${total_conns}"

if [[ "${CONDITION}" == "no-challenge" ]]; then
    # The control is the whole basis for trusting a zero here.
    if (( ctrl_chal == 0 )); then
        cat >&2 <<'EOF'

[run] VOID: the positive control was never challenged.

The challenge path did not fire anywhere in this run, so "zero challenges
for legitimate clients" is not evidence of anything. Check, in order:
  - server reachable?     docker exec <legit node> ping -c3 10.150.0.100
  - FORWARD chain open?   sudo iptables -L FORWARD -n | head
  - server alive at all?  grep -c 'Connection Start' <run>/logs/connections_start.log
  - selector constructed? grep -iE 'fatal|critical' <run>/server.log
EOF
        reasons+="positive control never challenged"$'\n'
        status=1
    fi
    if (( legit_chal > 0 )); then
        cat >&2 <<EOF

[run] ANOMALY: ${legit_chal} legitimate connection(s) were challenged.

The pacing assumption did not hold -- a client crossed 5 connections in a
60s window. Raise LEGIT_INTERVAL before drawing any conclusion from this
repetition. Offending rows:
EOF
        awk -F, -v ip="${CONTROL_IP}" 'NR>1 && $3!=ip && $5=="True"' "${START_CSV}" | head >&2
        reasons+="${legit_chal} legitimate connection(s) challenged"$'\n'
        status=1
    fi
else
    # min-challenge validates itself: an unchallenged row means --max-conn 0
    # did not take effect, and every such row silently dilutes the delta.
    if (( legit_chal != legit_total )); then
        unchallenged=$(( legit_total - legit_chal ))
        cat >&2 <<EOF

[run] VOID: ${unchallenged} legitimate connection(s) went unchallenged.

Under --max-conn 0 every connection must be challenged. Unchallenged rows
would enter the min-challenge sample as zero-cost requests and understate
the delta. Rows:
EOF
        awk -F, -v ip="${CONTROL_IP}" 'NR>1 && $3!=ip && $5!="True"' "${START_CSV}" | head >&2
        reasons+="${unchallenged} legitimate connection(s) unchallenged"$'\n'
        status=1
    fi

    # Escalation report. T climbs per client because an IP under
    # --max-conn 0 is never unflagged and never reset. Only the minimum-T
    # rows answer "what does a legitimate user pay"; the rest are a
    # difficulty sweep. Averaging across them is the mistake this warns of.
    if (( legit_chal > 0 )); then
        t_min=$(awk -F, -v ip="${CONTROL_IP}" 'NR>1 && $3!=ip && $5=="True" {print $6}' \
                "${START_CSV}" | sort -n | head -1)
        t_max=$(awk -F, -v ip="${CONTROL_IP}" 'NR>1 && $3!=ip && $5=="True" {print $6}' \
                "${START_CSV}" | sort -n | tail -1)
        t_distinct=$(awk -F, -v ip="${CONTROL_IP}" 'NR>1 && $3!=ip && $5=="True" {print $6}' \
                "${START_CSV}" | sort -un | wc -l)
        n_at_min=$(awk -F, -v ip="${CONTROL_IP}" -v t="${t_min}" \
                'NR>1 && $3!=ip && $5=="True" && $6==t' "${START_CSV}" | wc -l)
        say "T range           : ${t_min} .. ${t_max}  (${t_distinct} distinct)"
        say "rows at minimum T : ${n_at_min}   <- the only minimum-T sample"
        {
            printf 't_min=%s\n' "${t_min}"
            printf 't_max=%s\n' "${t_max}"
            printf 't_distinct=%s\n' "${t_distinct}"
            printf 'rows_at_t_min=%s\n' "${n_at_min}"
        } >> "${RUN_DIR}/run_manifest.txt"
        if (( t_distinct > 1 )); then
            say "NOTE: T escalates within this run. Group by Challenge_T; do not average."
        fi
    fi
fi

# --------------------------------------------------------------- verdict

{
    printf 'termination=%s\n' "${term_line}"
    printf 'legit_connections=%s\n' "${legit_total}"
    printf 'legit_challenged=%s\n' "${legit_chal}"
    printf 'control_challenged=%s\n' "${ctrl_chal}"
    printf 'connections_logged=%s\n' "${total_conns}"
} >> "${RUN_DIR}/run_manifest.txt"

if (( status == 0 )); then
    printf 'condition=%s legit_challenged=%s/%s control_challenged=%s\n' \
        "${CONDITION}" "${legit_chal}" "${legit_total}" "${ctrl_chal}" \
        > "${RUN_DIR}/VALID"
    ln -sfn "${RUN_NAME}" "${MODE_DIR}/latest-valid"
    say "repetition ${RUN_IDX} [${CONDITION}] VALID -> ${RUN_DIR_REL}"
else
    printf '%s' "${reasons}" > "${RUN_DIR}/VOID"
    say "repetition ${RUN_IDX} [${CONDITION}] VOID -> ${RUN_DIR_REL} (excluded)"
fi

exit "${status}"