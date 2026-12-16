# Experiment scripts

Host-side experiment runners. `scripts/split/` holds the split-protocol research wrappers, the
Python runner, the validator, the manifest helpers and the run comparison tool. The wrappers need
bash (Git Bash on Windows) and run from anywhere: they locate the repository root from their own
path.

`scripts/run_logged.sh <logpath> <cmd> [args...]` runs one command, tees its output to the log and
records the start and end time, working directory, command line and exit code.

> **Execution status (updated 2026-10-05).** `scripts/split/` has been executed end to
> end: the Phase 0.8 proof run (`0412e4b`), the readiness-review and P1 runs (now under
> `experiments/results/misc/audit-runs/`), and the test
> suite, which runs both accumulation wrappers end to end against a real server
> (`tests/scripts/test_base_t_propagation.py`, `tests/scripts/test_split_wrapper_interpreter.py`)
> and all four up to the runner (`--print-config`, preflight).

## Split-protocol research wrappers

The four `run_split_*.sh` wrappers are the only active research entry points
for the split-connection challenge protocol experiments. They route through
the Python runner `scripts/split/split_experiment_runner.py`, which is the
authoritative orchestrator (plan §25, §28, §39.5): it allocates one unique,
non-overwritable result directory per run, passes explicit run-local
lifecycle paths to the server (`--metrics-csv-path`, `--stream-start-csv-path`,
`--stream-end-csv-path`, `--run-id`, and `--logs-dir <run>/server_logs`, so the server
never writes `<repo>/logs`: F-02, `cc865c1`; for the VDF arm also
`--verdicts-jsonl-path <run>/phase_b_verdicts.jsonl --verdict-evidence run-local`, the
verdict rows published atomically at a clean shutdown: F-03, `6acdf7c`), records every
launched command, readiness-probe accounting, termination/drain evidence and monitor
outcome in `launched_commands.json` / `run_status.json`, writes `manifest.json` (schema 2,
with a `provenance` block: git HEAD and dirty state, interpreter, package versions,
host, invocation, effective configuration and VDF parameters; F-05, `f9c68e4`), and
runs the single-run validator with expectations taken from the launch configuration.

| Script | Type | Selector | max-pending | attackers |
|---|---|---|---|---|
| `run_split_accumulation_stateful.sh` | accumulation | stateful | 10000 | 500 @ 0.5 s |
| `run_split_accumulation_stateless.sh` | accumulation | stateless | 10000 | 500 @ 0.5 s |
| `run_split_saturation_stateful.sh` | saturation | stateful | 2000 | 3000 @ 0.1 s |
| `run_split_saturation_stateless.sh` | saturation | stateless | 2000 | 3000 @ 0.1 s |

All controlled variables are explicit in `scripts/split/split_common_args.sh`
(calibration citation included; the record itself lives only in git history, see
the comment there), except the VDF base T; there are no environment overrides of
controlled variables. The wrappers run the runner, and through it the server and every
client, with one interpreter: `PYTHON_BIN`, the path of an executable file, default
`<repo>/.venv/bin/python` (the venv with the pinned `requirements.txt`); a missing
interpreter or a bare command name is refused with exit 127, never replaced by `python3`
from `PATH` (F-13, `4e09616`). This holds in host mode; with `--server-container-image`
the server runs the image's `python`, and `provenance.python` records the host's.
`manifest.json` records the interpreter and the pycryptodome version
(`provenance.python`, `provenance.dependencies`). The runner passes its environment on to
a host-mode server, dropping only `VDF_TRACE_FILE`: an exported `VDF_PARAMS_FILE` that
names another file than `--params-file` makes the VDF server refuse to start (exit 2, the
reason in the server's stderr; F-20, `b0469d5`). The same holds for the c_vdf stage and
the Pilot's VDF cells. Extra arguments are appended verbatim and recorded, e.g.:

```bash
./scripts/split/run_split_accumulation_stateful.sh --run-id gateb_001 \
    --server-container-image IMAGE --monitor-script SCRIPT   # needs an image you build (no recipe in the tree since 7fd8d23) and a monitor (none in the tree; F-04)
./scripts/split/run_split_accumulation_stateful.sh --print-config   # resolve only, launch nothing
./scripts/split/run_split_accumulation_stateful.sh --record-lists full   # diagnostic only: never RUN_VALID
```

The VDF base T (`base_t`) is the approved value 5000, `DEFAULT_INITIAL_BASE_T` in
`src/vdf_selector/growth.py`; the wrappers do not set it. Precedence, lowest first:

| Source | Value |
|---|---|
| `src/vdf_selector/growth.py` `DEFAULT_INITIAL_BASE_T` | 5000 (the canonical, approved value) |
| `detection_server.py` / `src.pow.server` without `--base-t` | that constant |
| runner `--fixed-t` default (`RunConfig.DEFAULTS["fixed_t"]` is `None`) | that constant, read through the run's interpreter (`approved_base_t()`) |
| runner `--fixed-t N`, or `--fixed-t N` appended to a wrapper | N; the runner always passes `--base-t <fixed_t>` to the server |

The resolved value is in `--print-config` (`fixed_t`, `base_t`, `server_argv`),
`manifest.json` (`fixed_t`, `base_t`, `provenance.vdf_parameters`) and every challenge,
client record and verdict; `validate_split_run.py <run> --expect-base_t 5000`
voids any other value (`BASE_T_MISMATCH`). The SEED experiments set `BASE_T=5000`
themselves; the PoW tooling takes `--w`.

`--record-lists` defaults to `off` and research runs require it; `full` is a
deliberate diagnostic configuration that the validator refuses to mark
`RUN_VALID`. Container monitoring (`--monitor-script`, writing `docker-stats.csv`) needs the
server to run in a container: pass `--server-container-image`; the monitor
target then defaults to the server's own container. The runner's default
monitor script path (`experiments/abandon/monitor_container.sh`) no longer
exists in the tree, so a monitored run must pass `--monitor-script` explicitly. Until a
monitor is adopted (readiness finding F-04, an owner decision), every research run ends
`RUN_VOID / DOCKER_STATS_MISSING`; `validate_split_run.py <run> --non-research
--expect-…` is a diagnostic check only. Results go to
`experiments/results/<class>/split-<type>/<selector>/<run-id>/` (`scripts/lib/results_layout.py`:
`RESULTS_CLASS` when set, else `misc` for `--run-kind pilot` or `smoke`, else `exp-h100` on a
host with an H100 GPU and `exp-pc` on any other; `manifest.json` records the class, its source
and evidence); without `--run-id` the id is the
UTC start time and the runner's PID, `YYYYmmddTHHMMSSZ_<pid>` (F-18, `b79bbc3`; ids in the
earlier local-time form `YYYYmmdd_HHMMSS_<pid>` stay valid).

The validator (`scripts/split/validate_split_run.py`, also run by the runner) reports
the first failing check in `structured_status`, `reason_code`, `human_readable` and
`details`, and every failing check in `void_reasons` (the first entry is the top-level
reason); `checks_not_run` names the checks that did not run because an input came from a
failed check (`blocked`) or that raised after a VOID (`error`). Its last
check reconciles the raw client records with the server's final Phase B counters
(client redemptions = `phase_b_successes`, client Phase B connections =
`phase_b_attempts`, their difference = `phase_b_failures`:
`CLIENT_SERVER_COUNT_MISMATCH`) and, with run-local verdict evidence, the redeemed
requests with the valid verdict rows (`CLIENT_VERDICT_MISMATCH`); the report is in
`reconciliation`, and `run_status.json` lists `validator_void_reasons` (F-12, `cdccbfc`).

### Arms and attacker modes

The runner drives either arm with the same policy. With no arm flags it
launches exactly what it always did: the VDF server, `src.dos.vdf_client`, and
one abandon-only attacker. The following flags (all recorded in the
manifest) select the other paths:

| Flag | Meaning |
|---|---|
| `--arm {vdf,hashcash,equix}` | Server under test. PoW arms run `src.pow.server` with every shared policy flag of the VDF argv, with the same value, and need `--pow-calibration-file` (plus `--allow-test-calibration` for a synthetic record) and `--selector-mode stateless`. |
| `--client-impl {vdf_client,unified}` | `vdf_client` (default for `--arm vdf`, frozen) or `src.split_client.client` (required for PoW arms). With `unified`, both arms run the same client, so only the puzzle differs. |
| `--comparison` | Comparison mode for VDF-vs-PoW runs: every arm resolves to the unified client and `--client-impl vdf_client` is refused. Without it the defaults above are unchanged. Before comparing finished runs, `python3 scripts/split/check_comparison_set.py <run-dir>...` exits non-zero unless every run used the unified client (it reads the split `manifest.json` and the SEED `run_manifest.txt`). |
| `--solve-timeout SECS` | Solve deadline for the unified client, for both arms (default 180). |
| `--attacker-strategy {abandon,solve}` | `abandon` (default; the validator voids any attacker Phase B) or `solve`, a declared different threat model whose Phase B attempts are reported. |
| `--attacker-mode inter --attacker-processes P` | Inter-challenge: P attacker processes, each solving its own challenges with one worker. Output `attacker_client.jsonl`, `attacker_client_1.jsonl`, … |
| `--attacker-mode intra --attacker-solver-workers W` | Intra-challenge: one attacker process whose W workers cooperate on each challenge. PoW arms only: VDF squaring is sequential, so W > 1 is refused for `--arm vdf`. |

`arm` is not part of `configuration_id`, in the same way `selector_mode` is not:
a VDF run and a PoW run with the same controlled settings share an ID and can
be paired. The unified-client settings (`client_config`) are part of the ID. They
are recorded only when the run leaves the default path, so the IDs of
default runs are unchanged.
