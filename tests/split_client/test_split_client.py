"""Unified split client (src/split_client): one client path for both arms.

Every client runs as a subprocess against a real server subprocess (a stateless
VDF detection server with a 64-bit modulus, or a Hashcash PoW server with a
fast synthetic calibration), so no test forks solver workers from a threaded
process.
"""

import hashlib
import json
import os
import signal
import subprocess
import sys
import time

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.pow.calibration import canonical_json  # noqa: E402
from tests.pow.conftest import (  # noqa: E402
    launch_pow_server_subprocess,
    launch_vdf_stateless_server,
    make_hashcash_record_dict,
    stop_pow_server_subprocess,
    write_record,
)


def _fast_record(tmp_path):
    rec = make_hashcash_record_dict(calibration_id="split-client-cal", r_hash="1000000",
                                    c_vdf="0.0000000032")
    without = {k: v for k, v in rec.items() if k != "integrity_sha256"}
    rec["integrity_sha256"] = hashlib.sha256(canonical_json(without)).hexdigest()
    return write_record(tmp_path, rec, name="split_client.json")


def _env():
    env = {k: v for k, v in os.environ.items() if k != "VDF_TRACE_FILE"}
    env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _client(module, args, timeout=120):
    proc = subprocess.run([sys.executable, "-m", module] + [str(a) for a in args],
                          capture_output=True, text=True, cwd=PROJECT_ROOT, env=_env(),
                          timeout=timeout)
    rows = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
    return proc, rows


def _unified(args, **kw):
    return _client("src.split_client.client", args, **kw)


@pytest.fixture
def vdf_server(tmp_path):
    started = []

    def _start(extra=()):
        port, proc = launch_vdf_stateless_server(tmp_path, extra_args=list(extra))
        started.append(proc)
        return port
    yield _start
    for proc in started:
        proc.terminate()
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()


@pytest.fixture
def pow_server(tmp_path):
    path = _fast_record(tmp_path)
    port, proc = launch_pow_server_subprocess(tmp_path, path)
    try:
        yield port, path
    finally:
        stop_pow_server_subprocess(proc)


# --- the VDF arm --------------------------------------------------------------------

def test_vdf_arm_redeems_against_the_stateless_vdf_server(vdf_server):
    port = vdf_server()
    proc, rows = _unified(["--arm", "vdf", "-t", "127.0.0.1", "-p", port, "--count", 3,
                           "--run-id", "u1", "--warmup-count", 1, "--cell-id", "c"])
    assert proc.returncode == 0, proc.stderr
    assert [r["outcome"] for r in rows] == ["completed_redeemed"] * 3
    assert [r["measurement_phase"] for r in rows] == ["warmup", "measured", "measured"]
    for r in rows:
        assert r["schema_family"] == "split-client" and r["schema_version"] == 1
        assert r["arm"] == "vdf" and r["backend"] == "vdf-wesolowski"
        assert r["T"] == r["work_param"] and r["T"] > 0
        assert r["eval_duration_s"] > 0 and r["proof_duration_s"] > 0
        assert r["workers_requested"] == r["workers_effective"] == 1
        assert r["solve_cpu_s"] > 0 and r["solve_wall_s"] >= r["eval_duration_s"]
        assert r["attempts_total"] == r["T"] and r["attempt_unit"] == "squaring"
        assert r["calibration_id"] is None and r["censored"] is False
    assert "LIFECYCLE_START" in proc.stderr and "\nLIFECYCLE " in "\n" + proc.stderr


def test_vdf_arm_deadline_is_censored_and_the_worker_is_replaced(vdf_server):
    port = vdf_server(["--growth-model", "constant", "--base-t", "4000000"])
    proc, rows = _unified(["--arm", "vdf", "-t", "127.0.0.1", "-p", port, "--count", 2,
                           "--solve-timeout", "0.3"])
    assert proc.returncode == 0, proc.stderr
    for r in rows:
        assert r["outcome"] == "abandoned_deadline" and r["censored"] is True
        assert r["censoring_class"] == "deadline_censored" and r["T"] == 4000000
    (last,) = [l for l in proc.stderr.splitlines() if l.startswith("LIFECYCLE ")]
    summary = json.loads(last[len("LIFECYCLE "):])
    assert summary["worker_restarts"] == 2 and len(summary["worker_pids"]) == 3


def test_vdf_arm_sigterm_cancels_the_solve(vdf_server):
    port = vdf_server(["--growth-model", "constant", "--base-t", "4000000"])
    proc = subprocess.Popen(
        [sys.executable, "-m", "src.split_client.client", "--arm", "vdf", "-t", "127.0.0.1",
         "-p", str(port), "--count", "0"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=PROJECT_ROOT,
        env=_env())
    try:
        deadline = time.monotonic() + 10
        started = False
        while time.monotonic() < deadline and not started:
            line = proc.stderr.readline()
            started = line.startswith("LIFECYCLE_START")
        time.sleep(0.5)  # inside the first solve
        proc.send_signal(signal.SIGTERM)
        out, _err = proc.communicate(timeout=20)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    rows = [json.loads(l) for l in out.splitlines() if l.strip()]
    assert proc.returncode == 143
    assert rows[-1]["outcome"] == "abandoned" and rows[-1]["censoring_class"] == "cancelled"


# --- the PoW arm: same records as src.pow.client ------------------------------------

def test_pow_arm_matches_the_pow_client_record(pow_server):
    port, path = pow_server
    common = ["-t", "127.0.0.1", "-p", port, "--calibration-file", path,
              "--allow-test-calibration", "--count", 2, "--run-id", "u2"]
    uproc, urows = _unified(["--arm", "hashcash"] + common)
    pproc, prows = _client("src.pow.client", ["--backend", "hashcash"] + common)
    assert uproc.returncode == pproc.returncode == 0, uproc.stderr + pproc.stderr
    assert [r["outcome"] for r in urows] == [r["outcome"] for r in prows] \
        == ["completed_redeemed"] * 2
    for u, p in zip(urows, prows):
        assert set(u) - set(p) == {"arm", "token_ts_bucket", "deadline_kind", "token_expiry_ts_wall",
                                   "abandon_at_token_expiry", "schedule_end_ts_wall",
                                       # A44: additive, null for the Hashcash arm
                                       "solve_sched_cpu_start", "solve_sched_cpu_end"} \
            and set(p) <= set(u)
        assert u["arm"] == "pow" and u["schema_family"] == "split-client"
        # work_param is excluded: escalation rises between the two clients on one server
        assert isinstance(u["work_param"], int) and u["work_param"] >= 5000
        for key in ("backend", "calibration_id", "calibration_digest",
                    "workers_requested", "workers_effective", "attempt_unit",
                    "redeemed", "censored", "censoring_class", "T",
                    "eval_duration_s", "proof_duration_s"):
            assert u[key] == p[key], key


# --- shared behaviour ------------------------------------------------------------------

@pytest.mark.parametrize("arm", ["vdf", "hashcash"])
def test_split_abandon_receives_and_drops_the_challenge(arm, vdf_server, pow_server):
    if arm == "vdf":
        args = ["--arm", "vdf", "-p", vdf_server()]
    else:
        port, path = pow_server
        args = ["--arm", "hashcash", "-p", port, "--calibration-file", path,
                "--allow-test-calibration"]
    proc, rows = _unified(args + ["-t", "127.0.0.1", "--split-abandon", "--count", 2])
    assert proc.returncode == 0, proc.stderr
    assert all(r["outcome"] == "abandoned" and r["challenge_received"] for r in rows)
    assert all(r["solve_start_ts"] is None for r in rows)


def test_wrong_arm_for_the_server_is_malformed(vdf_server, pow_server):
    port, path = pow_server
    proc, rows = _unified(["--arm", "vdf", "-t", "127.0.0.1", "-p", port])
    assert rows[0]["outcome"] == "malformed" and proc.returncode == 1
    proc, rows = _unified(["--arm", "hashcash", "-t", "127.0.0.1", "-p", vdf_server(),
                           "--calibration-file", path, "--allow-test-calibration"])
    assert rows[0]["outcome"] == "malformed" and proc.returncode == 1


@pytest.mark.parametrize("args", [
    ["--arm", "vdf", "--solver-workers", "2"],
    ["--arm", "vdf", "--calibration-file", "x.json"],
    ["--arm", "hashcash"],
], ids=["vdf-workers", "vdf-calibration", "pow-no-calibration"])
def test_configuration_errors_exit_2(args):
    proc, rows = _unified(args + ["-t", "127.0.0.1", "-p", "1"])
    assert proc.returncode == 2 and rows == []


def test_importing_the_client_loads_no_vdf_primitive():
    code = ("import sys; sys.path.insert(0, %r); import src.split_client.client; "
            "print([m for m in sys.modules if 'wesolowski' in m])" % PROJECT_ROOT)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         check=True).stdout.strip()
    assert out == "[]"


# --- F-18: the CPUs the client and its solver workers may run on, observed ----------------

def _stderr_records(stderr, tag):
    return [json.loads(line[len(tag) + 1:]) for line in stderr.splitlines()
            if line.startswith(tag + " ")]


def _pinned_unified(args, cpu, timeout=120):
    proc = subprocess.run([sys.executable, "-m", "src.split_client.client"] + [str(a) for a in args],
                          capture_output=True, text=True, cwd=PROJECT_ROOT, env=_env(),
                          timeout=timeout, preexec_fn=lambda: os.sched_setaffinity(0, {cpu}))
    return proc, [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


@pytest.mark.parametrize("arm,workers", [("vdf", 1), ("hashcash", 2)])
def test_affinity_observed_names_the_client_and_every_worker(arm, workers, vdf_server,
                                                             pow_server):
    cpu = max(os.sched_getaffinity(0))
    if arm == "vdf":
        args = ["--arm", "vdf", "-p", vdf_server()]
    else:
        port, path = pow_server
        args = ["--arm", "hashcash", "-p", port, "--calibration-file", path,
                "--allow-test-calibration", "--solver-workers", workers]
    proc, rows = _pinned_unified(args + ["-t", "127.0.0.1", "--count", 2], cpu)
    assert proc.returncode == 0, proc.stderr
    assert rows and all(r["schema_family"] == "split-client" for r in rows)   # rows unchanged
    (start_summary,) = _stderr_records(proc.stderr, "LIFECYCLE_START")
    observed = _stderr_records(proc.stderr, "AFFINITY_OBSERVED")
    assert sorted(o["point"] for o in observed) == ["end", "start"]
    for o in observed:
        assert o["schema"] == "split-client-affinity/1"
        assert o["client"] == {"pid": rows[0]["process_id"], "cpus": [cpu]}
        assert all(w["cpus"] == [cpu] for w in o["workers"])
        assert rows[0]["process_id"] not in {w["pid"] for w in o["workers"]}
    (start,) = [o for o in observed if o["point"] == "start"]
    pids = [w["pid"] for w in start["workers"]]
    assert sorted(pids) == sorted(start_summary["worker_pids"]) and len(set(pids)) == workers
    assert start_summary["workers"] == workers
    assert start_summary["solver_lifecycle"] == "persistent"


def test_affinity_observed_marks_a_replaced_vdf_worker_gone(vdf_server):
    cpu = max(os.sched_getaffinity(0))
    port = vdf_server(["--growth-model", "constant", "--base-t", "4000000"])
    proc, _rows = _pinned_unified(["--arm", "vdf", "-t", "127.0.0.1", "-p", port, "--count", 2,
                                   "--solve-timeout", "0.3"], cpu)
    assert proc.returncode == 0, proc.stderr
    observed = {o["point"]: o for o in _stderr_records(proc.stderr, "AFFINITY_OBSERVED")}
    start_pids = [w["pid"] for w in observed["start"]["workers"]]
    live = [w for w in observed["end"]["workers"] if not w.get("gone")]
    gone = [w for w in observed["end"]["workers"] if w.get("gone")]
    assert len(start_pids) == 1 and len(live) == 1 and live[0]["cpus"] == [cpu]
    assert start_pids[0] in {w["pid"] for w in gone} and all(w["cpus"] is None for w in gone)


def test_the_unified_client_has_no_affinity_option():
    from src.split_client import client
    options = {s for a in client.build_arg_parser()._actions for s in a.option_strings}
    assert not any("affinity" in o or "cpuset" in o or "pin" in o for o in options)
