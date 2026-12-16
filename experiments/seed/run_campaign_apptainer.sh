#!/usr/bin/env bash
#
# run_campaign_apptainer.sh -- the campaign runner of the Apptainer backend (owner mandate of
# 2026-10-30, §9.4 and §12; lib/campaign_runner.py holds the rules and the subcommands):
#
#   [taskset -c <cpu_map.driver>] ./experiments/seed/run_campaign_apptainer.sh run \
#       --campaign-manifest experiments/seed/campaign_manifest.json \
#       --state-dir <outside the checkout> --calcheck-run <the passing check's run directory> \
#       --campaign-commit-file <outside the checkout> --seed-python <seedemu python> \
#       --apptainer-images <images directory>
#
# systemd-scope (workstation-h100): start it under taskset -c <cpu_map.driver> (the driver inherits
# the cpus). slurm-step (cluster-l40, APP-1): start it unpinned inside the allocation; the
# preflight refuses a pinned start, then the runner pins itself to cpu 0 (the gate and the
# watcher, Q13) and starts the driver on the allocation's cpus.
#
# It runs the manifest's seeded campaign order, one entry at a time, through
# run_comparison_apptainer.sh: only inside the measurement windows and outside the UTC
# blackout where the host's window policy applies them (campaign_runner.WINDOW_POLICIES: §6 on
# workstation-h100, none on cluster-l40, owner decision A), only after the five-minute pre-run gate, with the live foreign-load watcher, the
# V-4 abort, the FOREIGN_LOAD retry and the append-only attempt records. Other subcommands:
# order, check, windows, estimate. HOST_PYTHON (default: the checkout's .venv) runs it.
#
set -u
SEED_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_DIR="$(cd "${SEED_DIR}/../.." && pwd -P)"
if [[ -z "${HOST_PYTHON:-}" ]]; then
    HOST_PYTHON=python3
    [[ -x "${PROJECT_DIR}/.venv/bin/python" ]] && HOST_PYTHON="${PROJECT_DIR}/.venv/bin/python"
fi
cd "${PROJECT_DIR}" || exit 1
exec "${HOST_PYTHON}" "${SEED_DIR}/lib/campaign_runner.py" "$@"
