"""F-06: the approved VDF base_t is exactly 5000 and every research path takes it from
the canonical source the servers use (src/vdf_selector/growth.py
DEFAULT_INITIAL_BASE_T), with no hard-coded literal in the wrappers or the runner.

The end-to-end tests run the real research wrappers (venv interpreter first on PATH,
64-bit modulus, small counts, fake container monitor) and check that 5000 reaches the
server argv, the issued challenges, the client records, the manifest and the verdicts.
"""

import csv
import glob
import json
import os
import re
import socket
import subprocess
import sys
import tempfile

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

import scripts.split.split_experiment_runner as runner  # noqa: E402
from scripts.split.validate_split_run import validate_run  # noqa: E402
from src.dos.detection_server import build_arg_parser  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402
from src.vdf_selector.growth import DEFAULT_INITIAL_BASE_T  # noqa: E402

APPROVED = DEFAULT_INITIAL_BASE_T
SCRIPTS = os.path.join(PROJECT_ROOT, "scripts", "split")
WRAPPERS = ("run_split_accumulation_stateful.sh", "run_split_accumulation_stateless.sh",
            "run_split_saturation_stateful.sh", "run_split_saturation_stateless.sh")
FAKE_MONITOR = """#!/usr/bin/env bash
# Synthetic monitor fixture: <target> <csv> <interval>. Not monitoring data.
set -u
echo "sample_index,monotonic_ns,timestamp_utc,cpu_percent,memory_used_bytes" > "$2"
i=0
trap 'exit 0' TERM
while true; do
  i=$((i+1))
  echo "$i,$(date +%s%N),$(date -u +%FT%TZ),0.0,1000" >> "$2"
  sleep "$3"
done
"""


def _print_config(wrapper, *extra):
    r = subprocess.run(["bash", os.path.join(SCRIPTS, wrapper), "--print-config", *extra],
                       cwd=tempfile.gettempdir(), capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def _flag(argv, name):
    return argv[argv.index(name) + 1]


def test_approved_base_t_is_5000():
    assert APPROVED == 5000


def test_runner_default_is_read_from_the_canonical_constant(tmp_path):
    params = tmp_path / "params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    assert runner.RunConfig.DEFAULTS["fixed_t"] is None  # resolved, never a literal
    assert runner.approved_base_t() == APPROVED
    cfg = runner.RunConfig({"params_file": str(params), "result_base": str(tmp_path),
                            "run_id": "base_t_default"}, repo_root=PROJECT_ROOT)
    assert cfg["fixed_t"] == cfg["base_t"] == APPROVED
    assert _flag(cfg.server_argv(), "--base-t") == str(APPROVED)
    assert cfg.validator_expectations()["base_t"] == APPROVED


def test_no_hard_coded_base_t_in_wrappers_or_runner():
    for path in glob.glob(os.path.join(SCRIPTS, "*.sh")):
        with open(path) as f:
            active = [line for line in f if not line.lstrip().startswith("#")]
        assert not [line for line in active if "--fixed-t" in line], path
    with open(os.path.join(SCRIPTS, "split_experiment_runner.py")) as f:
        assert not re.search(r'"fixed_t"\s*:\s*\d', f.read())


@pytest.mark.parametrize("wrapper", WRAPPERS)
def test_every_wrapper_resolves_the_approved_base_t(wrapper):
    cfg = _print_config(wrapper, "--result-base", tempfile.gettempdir())
    assert cfg["fixed_t"] == cfg["base_t"] == APPROVED
    assert cfg["validator_expectations"]["base_t"] == APPROVED
    argv = cfg["server_argv"]
    assert _flag(argv, "--base-t") == str(APPROVED)
    assert _flag(argv, "--growth-model") == "constant"
    assert build_arg_parser().parse_args(argv[3:]).base_t == APPROVED


def test_an_appended_fixed_t_still_wins_and_is_visible():
    """Precedence is unchanged: arguments appended to a wrapper override it."""
    cfg = _print_config(WRAPPERS[0], "--result-base", tempfile.gettempdir(),
                        "--fixed-t", str(APPROVED + 1000))
    assert cfg["fixed_t"] == cfg["base_t"] == APPROVED + 1000


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def _jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


@pytest.mark.parametrize("wrapper", WRAPPERS[:2], ids=["stateful", "stateless"])
def test_wrapper_run_carries_5000_end_to_end(wrapper, tmp_path):
    params = tmp_path / "params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    monitor = tmp_path / "fake_monitor.sh"
    monitor.write_text(FAKE_MONITOR)
    monitor.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = os.path.dirname(sys.executable) + os.pathsep + env.get("PATH", "")
    env.pop("SPLIT_LAUNCHER", None)
    mode = "stateful" if "stateful" in wrapper else "stateless"
    run_id = f"f06_{mode}"
    r = subprocess.run(
        ["bash", os.path.join(SCRIPTS, wrapper), "--result-base", str(tmp_path / "res"),
         "--run-id", run_id, "--port", str(_free_port()), "--params-file", str(params),
         "--legit-count", "2", "--legit-interval", "0", "--attack-count", "2",
         "--attack-interval", "0", "--warmup-secs", "0", "--grace-secs", "1",
         "--metrics-interval", "1", "--drain-timeout", "5", "--wall-clock-timeout", "120",
         "--max-conn", "0", "--monitor-target", "fake", "--monitor-script", str(monitor)],
        cwd=tempfile.gettempdir(), env=env, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    rd = os.path.join(str(tmp_path / "res"), "split-accumulation", mode, run_id)

    with open(os.path.join(rd, "launched_commands.json")) as f:
        server_argv = json.load(f)["server"]
    assert _flag(server_argv, "--base-t") == str(APPROVED)

    with open(os.path.join(rd, "manifest.json")) as f:
        manifest = json.load(f)
    assert manifest["fixed_t"] == manifest["base_t"] == APPROVED
    vdf = manifest["provenance"]["vdf_parameters"]
    assert vdf["requested"] == {"fixed_t": None, "base_t": None}  # the wrapper sets no T
    assert vdf["effective"]["server_base_t"] == vdf["effective"]["base_t"] == APPROVED
    assert manifest["provenance"]["invocation"]["launcher"] == wrapper

    with open(os.path.join(rd, "server_logs", "dos_detection.log")) as f:
        issued = re.findall(r"Phase A issued: handle_digest=\S+ T=(\d+)", f.read())
    assert issued and set(issued) == {str(APPROVED)} and len(issued) == 4
    phase_a = [row for row in _read_csv(os.path.join(rd, "connections_end_sorted.csv"))
               if row["connection_classification"] == "phase_a"]
    assert phase_a and {row["Challenge_T"] for row in phase_a} == {str(APPROVED)}
    records = _jsonl(os.path.join(rd, "legit_client.jsonl")) + \
        _jsonl(os.path.join(rd, "attacker_client.jsonl"))
    assert len(records) == 4 and {rec["T"] for rec in records} == {APPROVED}
    verdicts = _jsonl(os.path.join(rd, "phase_b_verdicts.jsonl"))
    assert len(verdicts) == 2 and {v["T"] for v in verdicts} == {APPROVED}
    assert {v["result"] for v in verdicts} == {"valid"}

    with open(os.path.join(rd, "run_status.json")) as f:
        assert json.load(f)["validator_status"] == "RUN_VALID"
    expectations = {"base_t": APPROVED, "growth_model": "constant", "selector_mode": mode}
    assert validate_run(rd, expectations)["structured_status"] == "RUN_VALID"
    mismatch = validate_run(rd, dict(expectations, base_t=APPROVED + 1))
    assert (mismatch["structured_status"], mismatch["reason_code"]) == (
        "RUN_VOID", "BASE_T_MISMATCH")
