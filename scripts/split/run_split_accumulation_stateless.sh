#!/usr/bin/env bash
# Split accumulation experiment — stateless selector.
# Routes through the authoritative Python runner
# (scripts/split/split_experiment_runner.py). All controlled variables are
# explicit; see scripts/split/split_common_args.sh for the shared block and the
# calibration citations. Extra arguments are appended verbatim and are
# recorded by the runner in manifest.json and launched_commands.json
# (e.g. --server-container-image IMAGE, --run-id ID, --result-base DIR).
set -euo pipefail
# shellcheck source=split_common_args.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/split_common_args.sh"
split_exec_runner \
    --experiment-type accumulation \
    --selector-mode stateless \
    "${SPLIT_COMMON_ARGS[@]}" \
    --max-pending 10000 \
    --attack-count 500 \
    --attack-interval 0.5 \
    "$@"
