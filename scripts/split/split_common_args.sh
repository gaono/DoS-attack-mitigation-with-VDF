#!/usr/bin/env bash
# Shared, explicit argument block for the four split-protocol research
# wrappers. Sourced, not executed. Defines SPLIT_RUNNER, SPLIT_PYTHON,
# split_exec_runner and SPLIT_COMMON_ARGS.
#
# Every controlled variable (plan §40.4) is passed explicitly, except the VDF
# base T: it is deliberately not passed, so the runner uses the approved base_t,
# DEFAULT_INITIAL_BASE_T of src/vdf_selector/growth.py (5000), the same canonical
# value the servers use; --print-config and manifest.json record the resolved
# value. Calibration-backed values cite the bare-metal
# calibration record docs/calibration/vdf_timing_calibration.md. That record was
# removed from the tree in 9438e64 ("Docker cpuset is canonical"); the last
# commit that contains it is e318b9225a4cfc31ecfe4365854e64ec327223b8, which is
# what --calibration-commit records. Recover it with
#   git show e318b922:docs/calibration/vdf_timing_calibration.md
# (The commit af9fa449 cited before Phase 0 is not in this repository's
# history.) The record and samples files are no longer passed as paths because
# the runner refuses to start when a configured dependency file is missing:
#
#   --legit-socket-timeout 7    §12: 3 x p95 = 3 x 2.108310 = 6.325 s, rounded
#                               up to the client's integer-second argument
#   --grace-secs 5              §12: 2 x p95 = 4.217 s, rounded up
#   --pending-ttl 900           §14-B: exceeds worst-case timeline (642 s)
#
# These three were derived from timings at T=200000 (the value these wrappers
# passed before the approved base_t of 5000). At 5000 they are conservative
# upper bounds; they are kept unchanged, and re-deriving them is an owner decision.
#
#
# record_lists is fixed to "off": research runs require stream-mode logging
# (plan §39.4, §39.5); the validator voids any other mode for a research run.

SPLIT_REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SPLIT_RUNNER="${SPLIT_REPO_ROOT}/scripts/split/split_experiment_runner.py"
# The runner records which wrapper launched it (manifest provenance).
export SPLIT_LAUNCHER="$(basename "${BASH_SOURCE[1]:-$0}")"

# Interpreter (F-13). The runner, and through its sys.executable every server and
# client it launches, runs under this one interpreter: PYTHON_BIN, the path of an
# executable file, default <repo>/.venv/bin/python (the project venv, which holds the
# pinned requirements.txt, pycryptodome==3.22.0). A bare command name is refused (exec
# would look it up on PATH), and there is no fallback to python3 on PATH. manifest.json
# records the interpreter and the pycryptodome version (provenance.python and
# provenance.dependencies).
SPLIT_PYTHON="${PYTHON_BIN:-${SPLIT_REPO_ROOT}/.venv/bin/python}"

split_exec_runner() {
    if [[ "${SPLIT_PYTHON}" != */* || ! -f "${SPLIT_PYTHON}" || ! -x "${SPLIT_PYTHON}" ]]; then
        echo "$(basename "$0"): the interpreter is not an executable file: ${SPLIT_PYTHON}" >&2
        echo "  Set PYTHON_BIN to the interpreter's path, or create the project venv:" >&2
        echo "  python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
        exit 127
    fi
    exec "${SPLIT_PYTHON}" "${SPLIT_RUNNER}" "$@"
}

SPLIT_COMMON_ARGS=(
    --params-file data/vdf_params.txt
    --pending-ttl 900
    --legit-count 100
    --legit-interval 3
    --legit-jitter 0.1
    --legit-socket-timeout 7
    --attack-jitter 0.1
    --attacker-socket-timeout 30
    --warmup-secs 30
    --grace-secs 5
    --metrics-interval 5
    --max-conn 5
    --window 60
    --hold-time 0
    --seed 42
    --drain-timeout 30
    --readiness-timeout 30
    --record-lists off
    --port 65432
    --host 127.0.0.1
    --wall-clock-timeout 1800
    --monitor-interval 1
    --calibration-commit e318b9225a4cfc31ecfe4365854e64ec327223b8
    --calibration-measurement-mode unloaded
    --calibration-concurrency-level 1
)
