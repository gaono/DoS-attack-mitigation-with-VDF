# results_layout.sh -- the experiments/results layout for the bash drivers (sourced).
#
# No layout logic lives here: every function asks scripts/lib/results_layout.py, the single
# source of truth. Needs PROJECT_DIR; runs HOST_PYTHON when set, else python3.
#
#   results_layout_resolve KIND          resolve the class once (KIND: experiment, smoke,
#                                        pilot or calcheck) and export RESULTS_CLASS,
#                                        RESULTS_CLASS_SOURCE and RESULTS_CLASS_EVIDENCE;
#                                        a RESULTS_CLASS set by the caller wins
#   results_layout_experiment_dir EXP    print experiments/results/<class>/<EXP>
#   results_layout_run_dir EXP SUB NAME  print experiments/results/<class>/<EXP>/<SUB>/<NAME>

results_layout_py() {
    "${HOST_PYTHON:-python3}" "${PROJECT_DIR}/scripts/lib/results_layout.py" "$@"
}

results_layout_resolve() {
    local line
    line="$(results_layout_py resolve --kind "$1")" || return 1
    IFS=$'\t' read -r RESULTS_CLASS RESULTS_CLASS_SOURCE RESULTS_CLASS_EVIDENCE <<< "${line}"
    export RESULTS_CLASS RESULTS_CLASS_SOURCE RESULTS_CLASS_EVIDENCE
}

results_layout_experiment_dir() {
    results_layout_py experiment-dir --class "${RESULTS_CLASS:?results_layout_resolve first}" \
        --experiment "$1"
}

results_layout_run_dir() {
    results_layout_py run-dir --class "${RESULTS_CLASS:?results_layout_resolve first}" \
        --experiment "$1" --subdir "$2" --run-name "$3"
}
