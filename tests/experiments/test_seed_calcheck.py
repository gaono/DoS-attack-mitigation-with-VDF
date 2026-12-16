"""The in-container calibration check (section E; owner decisions D-9, D-12):
experiments/seed/calibration/container_calibration_check.py, the topology's CALCHECK=1 render and the
driver's CALCHECK=1 branch. No Docker: the analysis runs on synthetic measurements, the
agent protocol runs on the host with one sample per quantity, and the driver runs
against the fakes of test_seed_run_comparison.py.
"""

import argparse
import json
import os
import pathlib
import select
import signal
import subprocess
import sys
import time

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
SCRIPT = SEED_DIR / "calibration" / "container_calibration_check.py"
sys.path[:0] = [str(HERE), str(SEED_DIR / "calibration")]

import container_calibration_check as cc  # noqa: E402
import seed_render  # noqa: E402
from seed_comparison_root import (  # noqa: E402
    CAMPAIGN_FIXTURE, EQ_FROZEN, EQ_REL, HOST_LIBEQUIX, LIBEQUIX_SHA, RUN_NAME, comparison_env,
    edit_campaign, make_home, make_root,
)

HAS_LIB = HOST_LIBEQUIX.is_file()
# the render's run directory as the nodes see it: a calibration check is misc (D-5)
RD = f"/vdf/experiments/results/misc/seed-comparison/stateless/{RUN_NAME}"

# Version-agnostic (owner, 2026-11-11): the tests of the analysis check it with the VDF and both
# PoW arms, so every call of the tool inside this process reads the pinned copy of manifest v10
# (CAMPAIGN_FIXTURE, D5), never the installed manifest. They hold whatever manifest is live:
# v12 pins the same three records, v13 is Equi-X only. The agents and the orchestration run as
# processes of their own and read the installed manifest: their tests expect its quantities
# (LIVE_QUANTITIES).
PINNED_CAMPAIGN_REL = str(CAMPAIGN_FIXTURE.relative_to(PROJECT_ROOT))
LIVE_QUANTITIES = cc.quantities(cc.campaign_references()["_pow_arms"])


def _pinned_references():
    live, cc.CAMPAIGN_MANIFEST_REL = cc.CAMPAIGN_MANIFEST_REL, PINNED_CAMPAIGN_REL
    try:
        return cc.references()
    finally:
        cc.CAMPAIGN_MANIFEST_REL = live


REFS = _pinned_references()


@pytest.fixture
def pinned_campaign(monkeypatch):
    """The tool, called inside this process, reads the pinned copy of manifest v10. Also for
    the tests of other modules that analyze synthetic() cells
    (test_seed_apptainer_backend.py)."""
    monkeypatch.setattr(cc, "CAMPAIGN_MANIFEST_REL", PINNED_CAMPAIGN_REL)


@pytest.fixture(autouse=True)
def _every_test_of_this_module_reads_the_pinned_campaign(pinned_campaign):
    """Autouse: no test of this module depends on the installed manifest's arms."""


def render(root, env):
    return seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", root, env)


def calcheck_env(tmp_path, **extra):
    env = comparison_env("vdf", "4", CALCHECK="1", HOME=str(make_home(tmp_path)))
    env.update(extra)
    return env


# --- the render ------------------------------------------------------------------------

@pytest.mark.skipif(not HAS_LIB, reason="needs the host libequix.so")
def test_calcheck_render_runs_agents_and_no_server_or_client(tmp_path):
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN))
    commands, manifest = render(root, calcheck_env(tmp_path))
    for node in ("vdf-server", "legit-1", "attacker-1"):     # D-A: the legit node too
        info, agent = commands[node]
        assert "node_info.py" in info
        assert f"container_calibration_check.py agent --node {node} " in agent
        assert f"--ctrl {RD}/calcheck/ctrl --raw {RD}/calcheck/raw" in agent
    every = "\n".join(c for cs in commands.values() for c in cs)
    assert "src.dos.detection_server" not in every and "src.split_client" not in every
    m = dict(l.split("=", 1) for l in manifest.splitlines() if "=" in l)
    assert m["calcheck"] == "1" and m["expected_clients"] == ""
    assert m["calcheck_hashcash_calibration_id"] == "hashcash-localdev-20261006-1"
    assert m["calcheck_equix_calibration_id"] == "equix-localdev-20261006-1"
    assert m["libequix_sha256"] == LIBEQUIX_SHA and m["attacker_cores"] == "2-5"


GMPY2_WHEEL = "pip3 install --break-system-packages --only-binary=:all: gmpy2==2.2.1"


@pytest.mark.skipif(not HAS_LIB, reason="needs the host libequix.so")
def test_every_node_the_check_measures_on_installs_the_gmpy2_wheel(tmp_path):
    """cluster-l40 job 645 (2026-11-11): the check's first measurement, the VDF on the server
    node, died on ``import gmpy2``: a check has no level, and the topology installed the wheel
    on the server of a time-bounded VDF run only. Every node that runs an agent measures the
    VDF (cmd_measure), so each one installs the wheel, once, after the pycryptodome pin: the
    server node's build is a client node's (one image)."""
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN))
    commands, _manifest = render(root, calcheck_env(tmp_path))
    agents = [node for node, cmds in commands.items()
              if any("container_calibration_check.py agent" in c for c in cmds)]
    assert sorted(agents) == ["attacker-1", "legit-1", "vdf-server"]
    for node in agents:
        assert seed_render.BUILD_COMMANDS[node] == [
            "pip3 install --break-system-packages pycryptodome==3.22.0", GMPY2_WHEEL], node
    assert GMPY2_WHEEL.endswith(f"gmpy2=={cc._seed_arms().GMPY2_PIN}")


def test_the_vdf_measurement_of_the_check_needs_gmpy2(monkeypatch):
    """Why the wheel is needed: without gmpy2 the measurement raises (it never falls back to
    another evaluator, which would be another quantity)."""
    import builtins
    real = builtins.__import__

    def no_gmpy2(name, *a, **k):
        if name == "gmpy2":
            raise ModuleNotFoundError("No module named 'gmpy2'")
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", no_gmpy2)
    with pytest.raises(ModuleNotFoundError, match="gmpy2"):
        cc.measure_vdf(1, 16)


def test_the_gmpy2_install_of_the_check_runs_in_no_other_render(tmp_path):
    """The server node of a render that is not a check is as before: on this (count-based)
    fixture it installs no gmpy2 (test_seed_comparison.py pins the full list)."""
    root = make_root(tmp_path)
    render(root, comparison_env("vdf", "1"))
    assert [c for c in seed_render.BUILD_COMMANDS["vdf-server"] if "gmpy2" in c] == []
    for node in ("legit-1", "attacker-1"):
        assert [c for c in seed_render.BUILD_COMMANDS[node] if "gmpy2" in c] == [GMPY2_WHEEL]


@pytest.mark.skipif(not HAS_LIB, reason="needs the host libequix.so")
def test_a_two_by_two_calcheck_render_runs_an_agent_on_every_host(tmp_path):
    """C6: CALCHECK=1 is no longer refused above one host per role (C2): every host of the
    manifest runs an agent, and no server or client runs."""
    from seed_comparison_root import multi_host_campaign
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN))
    edit_campaign(root, lambda d: multi_host_campaign(d, 2, 2))
    commands, manifest = render(root, calcheck_env(tmp_path, LEGIT_HOSTS="2",
                                                   ATTACKER_HOSTS="2"))
    for node in ("vdf-server", "legit-1", "legit-2", "attacker-1", "attacker-2"):
        info, agent = commands[node]
        assert "node_info.py" in info
        assert f"container_calibration_check.py agent --node {node} " in agent
    every = "\n".join(c for cs in commands.values() for c in cs)
    assert "src.dos.detection_server" not in every and "src.split_client" not in every
    m = dict(l.split("=", 1) for l in manifest.splitlines() if "=" in l)
    assert (m["calcheck"], m["legit_hosts"], m["attacker_hosts"]) == ("1", "2", "2")


@pytest.mark.parametrize("extra,text", [
    ({"COMPARISON": "0"}, "CALCHECK=1 needs COMPARISON=1"),
    ({"ARM": "hashcash"}, "ARM=vdf"),
])
def test_calcheck_render_refusals(tmp_path, extra, text):
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN))
    env = calcheck_env(tmp_path, **extra)
    if extra.get("ARM") == "hashcash":
        env["POW_CALIBRATION_FILE"] = (
            "docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261006-1.json")
    with pytest.raises(SystemExit) as info:
        render(root, env)
    assert text in str(info.value)


def test_calcheck_render_refuses_another_library(tmp_path):
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN))
    env = calcheck_env(tmp_path)
    env["HOME"] = str(make_home(tmp_path / "other", content=b"not the library"))
    with pytest.raises(SystemExit) as info:
        render(root, env)
    assert LIBEQUIX_SHA in str(info.value)


# --- the analysis ----------------------------------------------------------------------

def synthetic(vdf_factor=1.0, hashcash_factor=1.0, equix_factor=1.0, throttled=0, n=30):
    """One node's measurement file: every value at its reference times a factor (VDF:
    eval time; PoW: rate), with a small symmetric jitter."""
    jitter = [1 + 0.002 * ((i % 5) - 2) for i in range(n)]
    eval_s = REFS["vdf_eval_mean_s"] * vdf_factor
    wall = cc.HASHCASH_ATTEMPTS / (REFS["hashcash_r_hash_per_s"] * hashcash_factor)
    rate = REFS["equix_r_sol_probe_mean_per_s"] * equix_factor
    # the clock regime (owner, 2026-11-11): a cold cell, each quantity's samples in more time
    # than their 2-s gaps
    def edge():                                         # each quantity's own readings
        # owner, 2026-11-12: a stable probe of the host clock before and after the samples
        return {"before": {"nr_throttled": 0, "mhz": None, "t": 100.0},
                "after": {"nr_throttled": throttled, "mhz": None, "t": 100.0 + 2.5 * n},
                "host_clock": stable_clock(waited_s=0.0), "host_clock_after": stable_clock()}
    return {
        "core": 0, "affinity": [0], "pycryptodome": "3.22.0", "records": {},
        "clock_regime": {"regime": "cold", "gap_s": 2.0},
        "vdf": {"rows": [{"eval_s": eval_s * j, "verified": True} for j in jitter],
                "t": REFS["vdf_base_t"], **edge()},
        "hashcash": {"rows": [{"wall_s": wall * j, "validity": "valid"} for j in jitter],
                     **edge()},
        "equix": {"rows": [{"sol_per_s": rate * j, "mhz_after": 2100.0} for j in jitter],
                  "warmup_rows": [{"sol_per_s": rate, "mhz_after": 2100.0}] * 5,
                  "so_sha256": LIBEQUIX_SHA, **edge()},
    }


def stable_clock(state="stable", busy=2100.0, **more):
    """A raw cell's host-clock evidence: one probe (host_clock_wait's and host_clock_after's)."""
    return {"state": state, "probes": [{"state": state, "base_mhz": 2100.0, "busy_mhz": busy,
                                        "threshold_mhz": 1890.0, "samples": []}], **more}


NODES = ("vdf-server", "legit-1", "attacker-1")
CORE = {"vdf-server": 0, "legit-1": 1, "attacker-1": 2}       # the D-2 layout's (C6)


def layout_of(layout):
    """check_layout of the analyze or orchestrate arguments ``layout`` (C6; without map
    arguments, the 1+1 layout's defaults)."""
    p = argparse.ArgumentParser()
    p.add_argument("--server-core", type=int, default=0)
    p.add_argument("--legit-core", action="append", default=None)
    p.add_argument("--attacker-cores", action="append", default=None)
    return cc.check_layout(p.parse_known_args(list(layout))[0])


def loaded_as_planned(layout):
    """F-LOAD: the load evidence of a check whose every load ran as planned, per load_plan
    group, [(cells, evidence)]: every worker pinned to its cpu and run until the stop file,
    as the agents relay the loaders' reports."""
    groups = []
    for cells, busy in cc.load_plan(layout):
        evidence = []
        for node, cpus in busy.items():
            workers = [{"core": c, "pid": 1000 + c, "affinity": [c], "error": None,
                        "pinned": True} for c in cpus]
            evidence.append({
                "node": node, "cores": cpus, "loader_returncode": 0,
                "started": {"phase": "started", "cores": cpus, "workers": workers},
                "ended": {"phase": "ended", "cores": cpus, "ok": True,
                          "workers": [dict(w, exit=0, before_stop=False) for w in workers]}})
        groups.append((cells, evidence))
    return groups


def loads_of(groups):
    """The orchestration's loads file of ``groups``: every cell of a group has its load."""
    return {f"loaded/{node}": evidence for cells, evidence in groups for node, _core in cells}


NO_LOADS = object()


def analyze(tmp_path, cells, *layout, cores=CORE, loads=None):
    """Writes ``cells`` ({"<node>-<condition>": data}) as the agents name them (C6: node,
    condition and core) and analyzes them with the ``layout`` arguments. F-LOAD: with the
    load evidence ``loads`` (default: every load ran as planned; a str is written as it is;
    NO_LOADS: no loads file)."""
    raw = tmp_path / "raw"
    raw.mkdir(exist_ok=True)
    for key, data in cells.items():
        node, condition = key.rsplit("-", 1)
        (raw / cc.raw_name(node, condition, cores[node])).write_text(json.dumps(data))
    path = tmp_path / "loads.json"
    if loads is None:
        loads = loads_of(loaded_as_planned(layout_of(layout)))
    if loads is not NO_LOADS:
        path.write_text(loads if isinstance(loads, str) else json.dumps(loads))
    code = cc.main(["analyze", "--raw", str(raw), "--out", str(tmp_path / "out"),
                    "--loads", str(path), *layout])
    return code, json.loads((tmp_path / "out" / "calcheck_result.json").read_text())


# CAL-4: every cpu is measured idle, loaded and idle again (idle_after)
ALL = [f"{node}-{cond}" for node in NODES for cond in ("idle", "loaded", "idle_after")]
# D-A: the gate is the idle cells of the client nodes; every other cell is reported.
GATED = ("attacker-1-idle", "legit-1-idle")
# CAL-4: an idle_after cell is reported too, but its speed against the idle cell's is the drift
# criterion, which fails the check (the CAL-4 tests below): it is no merely reported cell
REPORTED = [k for k in ALL if k not in GATED and not k.endswith("-idle_after")]


def test_measurements_at_their_references_pass(tmp_path):
    code, result = analyze(tmp_path, {k: synthetic() for k in ALL})
    assert code == 0 and result["overall"] == "PASS" and result["gate"] == "PASS"
    assert sorted(result["gated_cells"]) == ["idle/attacker-1", "idle/legit-1"]
    assert len(result["reported_cells"]) == 7          # idle/vdf-server, 3 loaded, 3 idle_after
    cell = result["cells"]["idle/vdf-server"]
    for q in cc.QUANTITIES:
        assert cell[q]["ratio"] == pytest.approx(1.0, abs=1e-3) and cell[q]["n"] == 30
    assert cell["equal_time_hashcash"]["ratio"] == pytest.approx(1.0, abs=1e-3)
    assert (tmp_path / "out" / "calcheck_summary.md").read_text().startswith(
        "# In-container calibration check: gate PASS")


@pytest.mark.parametrize("gated", GATED)
@pytest.mark.parametrize("factors,failing", [
    ({"equix_factor": 0.90}, "equix"),                    # 10 % slower: ratio fails
    ({"vdf_factor": 1.06}, "vdf"),                        # 6 % slower eval
    ({"hashcash_factor": 1.06}, "hashcash"),
])
def test_an_idle_client_quantity_outside_five_percent_fails_the_gate(tmp_path, gated, factors,
                                                                     failing):
    cells = {k: synthetic() for k in ALL}
    cells[gated] = synthetic(**factors)
    code, result = analyze(tmp_path, cells)
    assert code == 1 and result["gate"] == "FAIL" and result["overall"] == "FAIL"
    node, cond = gated.rsplit("-", 1)
    cell = result["cells"][f"{cond}/{node}"]
    assert cell["gating"] and not cell[failing]["pass_ratio"] and not cell["pass"]


@pytest.mark.parametrize("reported", REPORTED)
def test_a_failing_reported_cell_does_not_fail_the_gate(tmp_path, reported):
    # the last run's failures: server core 0 VDF +6 %, PoW rates -8 % under load
    cells = {k: synthetic() for k in ALL}
    cells[reported] = synthetic(vdf_factor=1.06, hashcash_factor=0.92, equix_factor=0.91,
                                throttled=2)
    if reported.endswith("-idle"):     # CAL-4: the same cpu idle again, no drift
        cells[reported + "_after"] = cells[reported]
    code, result = analyze(tmp_path, cells)
    assert code == 0 and result["gate"] == "PASS"
    node, cond = reported.rsplit("-", 1)
    cell = result["cells"][f"{cond}/{node}"]
    assert not cell["gating"] and not cell["pass"]                 # still reported as failing
    assert f"{cond}/{node}" in result["reported_failures"]


def test_throttling_in_a_gated_cell_fails(tmp_path):
    cells = {k: synthetic() for k in ALL}
    cells["legit-1-idle"] = synthetic(throttled=3)
    code, result = analyze(tmp_path, cells)
    assert code == 1 and result["cells"]["idle/legit-1"]["vdf"]["pass_throttle"] is False


def test_equal_time_is_checked_within_one_cell(tmp_path):
    # each quantity within 5 %, but VDF 4 % slower and Hashcash 2 % faster: 1.02 / 0.96
    cells = {k: synthetic() for k in ALL}
    cells["attacker-1-idle"] = synthetic(vdf_factor=1.04, hashcash_factor=1.02)
    code, result = analyze(tmp_path, cells)
    cell = result["cells"]["idle/attacker-1"]
    assert cell["vdf"]["pass_ratio"] and cell["hashcash"]["pass_ratio"]
    assert not cell["equal_time_hashcash"]["pass"] and code == 1


def test_a_missing_gated_cell_fails(tmp_path):
    cells = {k: synthetic() for k in ALL if k != "legit-1-idle"}
    code, result = analyze(tmp_path, cells)
    assert code == 1 and "missing" in result["cells"]["idle/legit-1"]


def test_a_missing_reported_cell_is_reported_but_does_not_gate(tmp_path):
    cells = {k: synthetic() for k in ALL if k != "vdf-server-loaded"}
    code, result = analyze(tmp_path, cells)
    assert code == 0 and "missing" in result["cells"]["loaded/vdf-server"]


def test_short_samples_fail(tmp_path):
    cells = {k: synthetic() for k in ALL}
    cells["attacker-1-idle"] = synthetic(n=29)
    code, result = analyze(tmp_path, cells)
    assert code == 1 and not result["cells"]["idle/attacker-1"]["vdf"]["pass_n"]


# --- the agent protocol on the host ----------------------------------------------------

@pytest.mark.skipif(not HAS_LIB or len(os.sched_getaffinity(0)) < 4,
                    reason="needs the host libequix.so and four CPUs")
def test_agents_and_orchestration_measure_every_cell(tmp_path):
    ctrl, raw = tmp_path / "ctrl", tmp_path / "raw"
    ctrl.mkdir()
    cores = sorted(os.sched_getaffinity(0))
    agents = [subprocess.Popen([sys.executable, str(SCRIPT), "agent", "--node", node,
                                "--ctrl", str(ctrl), "--raw", str(raw),
                                "--samples", "1", "--warmup", "0"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
              for node in NODES]
    try:
        layout = ["--server-core", str(cores[0]), "--legit-core", str(cores[1]),
                  "--attacker-cores", ",".join(map(str, cores[2:4]))]
        r = subprocess.run([sys.executable, str(SCRIPT), "orchestrate", "--ctrl", str(ctrl),
                            "--log", str(tmp_path / "log.json"),
                            "--loads", str(tmp_path / "loads.json"), *layout,
                            "--settle", "0.1", "--ready-timeout", "30",
                            "--step-timeout", "300"],
                           capture_output=True, text=True, timeout=900)
        assert r.returncode == 0, r.stdout + r.stderr
        for a in agents:
            assert a.wait(timeout=30) == 0
    finally:
        for a in agents:
            if a.poll() is None:
                a.kill()
    measured = {"vdf-server": cores[0], "legit-1": cores[1], "attacker-1": cores[2]}
    assert sorted(p.name for p in raw.glob("*.json")) == sorted(
        cc.raw_name(*k.rsplit("-", 1), measured[k.rsplit("-", 1)[0]]) for k in ALL)
    data = json.loads((raw / cc.raw_name("attacker-1", "loaded", cores[2])).read_text())
    assert data["core"] == cores[2] and data["affinity"] == [cores[2]]
    legit = json.loads((raw / cc.raw_name("legit-1", "idle", cores[1])).read_text())
    assert legit["core"] == cores[1] and legit["affinity"] == [cores[1]]
    assert data["records"]["equix"]["loaded_without_test_flag"] is True
    # the agents read the installed manifest: one row per quantity of its own, and no other
    assert "vdf" in LIVE_QUANTITIES and "equix" in LIVE_QUANTITIES
    assert data["quantities"] == list(LIVE_QUANTITIES)
    for q in cc.QUANTITIES:
        assert (q in data) == (q in LIVE_QUANTITIES), q
    for q in LIVE_QUANTITIES:
        assert len(data[q]["rows"]) == 1
    # the clock regime (owner, 2026-11-11): every real cell is measured cold, the 2-s gap
    # before every timed sample, after a probe of the host clock; the analysis accepts it
    for path in raw.glob("*.json"):
        cell = json.loads(path.read_text())
        assert cell["clock_regime"] == {
            "regime": "cold", "gap_s": 2.0, "regime_env": None,
            "warmup_evidence": path.name + ".warmup.jsonl"}, path.name
        assert cell["vdf"]["rows"][0]["gap_s"] == 2.0
        for q in LIVE_QUANTITIES:
            assert cell[q]["host_clock"]["state"] in ("stable", "unavailable"), (path.name, q)
            assert cell[q]["host_clock"]["probes"][-1]["samples"]
            warm = cell[q]["regime_warmup"]
            assert warm["regime"] == "cold" and warm["passed"] and warm["cpus"] == [cell["core"]]
            assert cell[q]["after"]["t"] - cell[q]["before"]["t"] >= 2.0
        assert cc.cell_regime_problems(cell, LIVE_QUANTITIES, "cold", 2.0) == [], path.name
        evidence = [json.loads(line) for line in
                    (raw / cell["clock_regime"]["warmup_evidence"]).read_text().splitlines()]
        assert [e["regime"] for e in evidence] == ["cold"] * len(LIVE_QUANTITIES)
    ops = [(e["node"], e["cmd"]["op"]) for e in json.loads((tmp_path / "log.json").read_text())]
    # CAL-4: a load of its own for every loaded cell: the server's, legit-1's, attacker-1's
    assert ops.count(("attacker-1", "load_start")) == 3 and ops[-1][1] == "exit"
    assert not list(raw.glob("*.stop")) or all(p.read_text() == "stop\n"
                                                for p in raw.glob("*.stop"))
    # F-LOAD: the real loaders' evidence shows every planned cpu loaded, as analyze reads it
    plan = {f"loaded/{node}": busy for cells, busy in cc.load_plan(layout_of(layout))
            for node, _core in cells}
    loads = json.loads((tmp_path / "loads.json").read_text())
    assert sorted(loads) == sorted(plan)
    assert {key: cc.load_problems(plan[key], loads[key]) for key in plan} == {
        key: [] for key in plan}


# --- the handshake files are never read half written (seen 2026-10-15) ------------------
# A polling reader once read a command file between its creation and its write: the agent
# died on the empty JSON and the orchestration waited for its step timeout (1800 s).

def test_a_command_file_is_never_seen_half_written(tmp_path, monkeypatch):
    import threading
    ctrl = tmp_path / "ctrl"
    ctrl.mkdir()
    real = pathlib.Path.write_text

    def slow_write(self, data, *args, **kwargs):
        if ".cmd.json" not in self.name:
            return real(self, data, *args, **kwargs)
        with open(self, "w") as fh:             # a write the reader can overtake
            fh.write(data[:4])
            fh.flush()
            time.sleep(0.3)
            fh.write(data[4:])
        return len(data)

    monkeypatch.setattr(pathlib.Path, "write_text", slow_write)
    seen = []

    def agent():
        path = ctrl / "attacker-1.001.cmd.json"
        deadline = time.monotonic() + 10
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        seen.append(path.read_text())
        real(ctrl / "attacker-1.001.done.json", json.dumps({"returncode": 0}))

    thread = threading.Thread(target=agent)
    thread.start()
    cc.Orchestrator(ctrl, 20).send("attacker-1", op="exit")
    thread.join()
    assert seen == [json.dumps({"op": "exit"})]


def test_the_orchestrator_waits_for_a_done_file_being_written(tmp_path):
    import threading
    ctrl = tmp_path / "ctrl"
    ctrl.mkdir()

    def agent():                                # writes its reply like the test fakes do
        path = ctrl / "vdf-server.001.cmd.json"
        while not path.exists():
            time.sleep(0.01)
        with open(ctrl / "vdf-server.001.done.json", "w") as fh:
            fh.write('{"return')
            fh.flush()
            time.sleep(1.2)                     # longer than the orchestrator's 0.5 s poll
            fh.write('code": 0}')

    thread = threading.Thread(target=agent)
    thread.start()
    result = cc.Orchestrator(ctrl, 20).send("vdf-server", op="exit")
    thread.join()
    assert result == {"returncode": 0}


def test_the_agent_waits_for_a_command_file_being_written(tmp_path):
    ctrl, raw = tmp_path / "ctrl", tmp_path / "raw"
    ctrl.mkdir()
    agent = subprocess.Popen([sys.executable, str(SEED_DIR / "calibration" /
                                                  "container_calibration_check.py"),
                              "agent", "--node", "legit-1", "--ctrl", str(ctrl),
                              "--raw", str(raw)], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 30
        while not (ctrl / "legit-1.ready.json").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        with open(ctrl / "legit-1.001.cmd.json", "w") as fh:
            fh.write('{"op"')
            fh.flush()
            time.sleep(1.0)                     # longer than the agent's 0.2 s poll
            fh.write(': "exit"}')
        _out, err = agent.communicate(timeout=30)
    finally:
        if agent.poll() is None:
            agent.kill()
    assert agent.returncode == 0, err
    done = json.loads((ctrl / "legit-1.001.done.json").read_text())
    assert (done["op"], done["returncode"]) == ("exit", 0)
    assert json.loads((ctrl / "legit-1.ready.json").read_text())["node"] == "legit-1"


# --- the driver's CALCHECK=1 branch, against the fakes -----------------------------------

from test_seed_run_comparison import rig, drive, docker_calls, run_dir  # noqa: E402,F401

CALCHECK_SIMULATOR = """\
import json, os, pathlib, signal, sys, time
signal.alarm(120)  # never outlive a test
scenario = pathlib.Path(sys.argv[1]).read_text().splitlines()
run = pathlib.Path(sys.argv[1]).parent.parent / scenario[3]
cells = json.loads(pathlib.Path(sys.argv[2]).read_text())
# every host of the run manifest's map (C6), each measuring on the cpu it is told
manifest = dict(l.split("=", 1) for l in (run / "run_manifest.txt").read_text().splitlines()
                if "=" in l)
hosts = [k[len("host."):-len(".role")] for k in manifest
         if k.startswith("host.") and k.endswith(".role")]
for host in hosts:
    (run / "nodes" / f"{host}.json").write_text(json.dumps(
        {"node": host, "pycryptodome": "3.22.0", "python": "3.12.3"}))
ctrl, raw = run / "calcheck" / "ctrl", run / "calcheck" / "raw"
# F-LOAD: the agent relays the loader's reports; the worker on FAKE_LOAD_FAIL_CPU cannot
# pin, reported as the real loader reports it
fail_cpu = os.environ.get("FAKE_LOAD_FAIL_CPU")


def worker(cpu):
    if str(cpu) == fail_cpu:
        return {"core": cpu, "pid": 1000 + cpu, "affinity": None, "pinned": False,
                "error": "OSError: [Errno 22] Invalid argument"}
    return {"core": cpu, "pid": 1000 + cpu, "affinity": [cpu], "pinned": True, "error": None}


seq = {host: 1 for host in hosts}
loading = {}
for node in seq:
    (ctrl / f"{node}.ready.json").write_text("{}")
done = set()
while len(done) < len(seq):
    for node in seq:
        if node in done:
            continue
        cmd_path = ctrl / f"{node}.{seq[node]:03d}.cmd.json"
        if not cmd_path.exists():
            continue
        cmd = json.loads(cmd_path.read_text())
        reply = {"returncode": 0, "op": cmd["op"]}
        if cmd["op"] == "measure":
            (raw / f"{node}-{cmd['condition']}-core{cmd['core']}.json").write_text(
                json.dumps(dict(cells, core=cmd["core"], affinity=[cmd["core"]])))
        elif cmd["op"] == "load_start":
            loading[node] = [int(c) for c in cmd["cores"].split(",") if c]
            reply["load"] = {"phase": "started", "cores": loading[node],
                             "workers": [worker(c) for c in loading[node]]}
        elif cmd["op"] == "load_stop":
            cpus = loading.pop(node)
            workers = [dict(worker(c), exit=0 if worker(c)["pinned"] else 3, before_stop=False)
                       for c in cpus]
            ok = all(w["exit"] == 0 for w in workers)
            reply.update(loader_returncode=0 if ok else 1,
                         load={"phase": "ended", "cores": cpus, "workers": workers, "ok": ok})
        (ctrl / f"{node}.{seq[node]:03d}.done.json").write_text(json.dumps(reply))
        seq[node] += 1
        if cmd["op"] == "exit":
            done.add(node)
    time.sleep(0.05)
"""


@pytest.mark.skipif(not HAS_LIB, reason="needs the host libequix.so")
def test_the_driver_runs_the_calibration_check_without_sudo(rig):
    root, tmp_path, env = rig
    # the Equi-X record, its registry and the VDF reference come from the rig's calibration
    # set, committed by bind_calibration (O-11/O-12, F-02)
    home = make_home(tmp_path)
    (tmp_path / "cells.json").write_text(json.dumps(synthetic()))
    sim = tmp_path / "calcheck_simulator.py"
    sim.write_text(CALCHECK_SIMULATOR)
    # the fake docker passes the .scenario path; this wrapper adds the synthetic cells
    wrapper = tmp_path / "sim_wrapper.py"
    wrapper.write_text(f"import subprocess, sys\nsubprocess.run([sys.executable, {str(sim)!r}, "
                       f"sys.argv[1], {str(tmp_path / 'cells.json')!r}])\n")
    env.update(CALCHECK="1", ATTACKER_K="4", HOME=str(home), FAKE_SIMULATOR=str(wrapper))
    env.pop("LEGIT_COUNT")
    env.pop("ATTACKER_COUNT")
    env.pop("EXPERIMENT")           # the check's own default batch, seed-calcheck-<UTC>
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    # a calibration check is misc (D-5)
    (base,) = [p for p in (root / "experiments" / "results" / "misc").iterdir()
               if p.name.startswith("seed-calcheck-") and p.name != "seed-calcheck-fixture"]
    (rd,) = (base / "stateless").iterdir()
    assert (rd / "CALCHECK_PASS").exists()
    # F-21: the calibration check records the CPU topology it ran on and its verdict names it
    import hashlib
    snap = json.loads((rd / "topology.json").read_text())
    digest = hashlib.sha256(json.dumps(snap, sort_keys=True, separators=(",", ":"))
                            .encode()).hexdigest()
    lines = (rd / "run_manifest.txt").read_text().splitlines()
    topo = [line for line in lines if line.startswith("topology_")]
    assert len(topo) == 8 and f"topology_sha256={digest}" in topo
    assert (rd / "CALCHECK_PASS").read_text().splitlines() == ["PASS",
                                                               f"topology_sha256={digest}"]
    result = json.loads((rd / "calcheck" / "calcheck_result.json").read_text())
    assert result["overall"] == "PASS" and result["gate"] == "PASS"
    # F-LOAD: every loaded cell was measured under the load it was planned with
    assert result["load_failures"] == {} and (rd / "calcheck" / "loads.json").is_file()
    assert result["fail_reasons"] == []
    # F-02: the check names the records and the VDF reference it compared against, as the
    # campaign manifest pins them (never a path written in the code)
    campaign = json.loads((root / "experiments/seed/campaign_manifest.json").read_text())
    for arm in ("hashcash", "equix"):
        spec = campaign["arms"][arm]
        assert result["reference_records"][arm] == {
            "path": spec["record_path"], "sha256": spec["record_sha256"],
            "calibration_id": spec["calibration_id"]}
    vdf = campaign["arms"]["vdf"]
    assert result["reference_records"]["vdf_reference"] == {
        "path": vdf["reference_path"], "sha256": vdf["reference_sha256"],
        "reference_id": vdf["reference_id"]}
    m = dict(line.split("=", 1) for line in lines if "=" in line)
    assert m["host_fingerprint"] and m["git_dirty"] == "False"
    # P-B11: the check records the host kernel and CPU microcode (here the rig's fake host)
    assert (m["kernel_release"], m["cpu_microcode"]) == ("6.8.0-fake-seed", "0xfa4e")
    assert len(result["cells"]) == 9                 # CAL-4: idle, loaded, idle_after per node
    assert not (tmp_path / "sudo.log").exists()                       # no sudo at all
    override = (rd / "docker-compose.override.yml").read_text()
    assert f"{home}/.local/opt/equix/lib:/opt/equix/lib:ro" in override
    assert 'cpuset: "2-5"' in override
    flat = [" ".join(c) for c in docker_calls(tmp_path)]
    assert not any(w in c.split() for c in flat for w in ("exec", "stats", "prune"))
    assert "compose down -t 30" in flat
    # O-11/O-12: this check, made on the rig's topology with the rig's topology-bearing
    # records, is one a measurement run can be bound to
    kv = tmp_path / "topology.kv"
    kv.write_text("\n".join(line for line in lines if line.startswith(
        ("topology_", "virtualized_host_", "kernel_release=", "cpu_microcode=",
         "cpu_map"))) + "\n")
    bind = subprocess.run([sys.executable, str(SEED_DIR / "lib" / "calibration_binding.py"), "check",
                           "--repo-root", str(root), "--campaign-manifest",
                           str(root / "experiments/seed/campaign_manifest.json"),
                           "--calcheck-run", str(rd.relative_to(root)), "--topology-kv", str(kv),
                           "--arm", "equix", "--attacker-k", "4"],
                          capture_output=True, text=True, timeout=60)
    assert bind.returncode == 0, bind.stderr


def ks_one_and_two(data):
    """A campaign manifest whose largest k is 2 (k = {1, 2})."""
    data["workers"]["attacker_k_allowed"] = [1, 2]
    data["profiles"]["campaign"]["attacker_k_allowed"] = [1, 2]
    data["profiles"]["smoke"]["attacker_k_allowed"] = [2]
    for spec in data["cpu_map"]["attacker"].values():
        del spec["4"]


@pytest.mark.skipif(not HAS_LIB, reason="needs the host libequix.so")
def test_the_calibration_check_defaults_to_the_largest_k(rig):
    """F-CALK (CAL-K): without ATTACKER_K, CALCHECK=1 runs at the largest k the campaign
    manifest configures, here 2 (k = {1, 2}); before the fix it defaulted to 4."""
    root, tmp_path, env = rig
    bind_edited_calibration(root, env["CPU_TOPOLOGY_ROOT"], ks_one_and_two)
    (tmp_path / "cells.json").write_text(json.dumps(synthetic()))
    sim = tmp_path / "calcheck_simulator.py"
    sim.write_text(CALCHECK_SIMULATOR)
    wrapper = tmp_path / "sim_wrapper.py"
    wrapper.write_text(f"import subprocess, sys\nsubprocess.run([sys.executable, {str(sim)!r}, "
                       f"sys.argv[1], {str(tmp_path / 'cells.json')!r}])\n")
    env.update(CALCHECK="1", HOME=str(make_home(tmp_path)), FAKE_SIMULATOR=str(wrapper))
    for key in ("ATTACKER_K", "LEGIT_COUNT", "ATTACKER_COUNT", "EXPERIMENT"):
        env.pop(key)
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (base,) = [p for p in (root / "experiments" / "results" / "misc").iterdir()
               if p.name.startswith("seed-calcheck-") and p.name != "seed-calcheck-fixture"]
    (rd,) = (base / "stateless").iterdir()
    m = dict(line.split("=", 1) for line in (rd / "run_manifest.txt").read_text().splitlines()
             if "=" in line)
    assert (m["attacker_k"], m["cpu_map.attacker-1"]) == ("2", "2-3")


# --- GATE-1 (owner, 2026-10-15): legit equal time gates; R-1's exemption ended -----------

def test_a_legit_equal_time_ratio_outside_three_percent_fails_the_gate(tmp_path):
    # the laptop re-run's legit cell that R-1 let pass: each quantity within 5 %, equal time
    # 1.040 / 1.030
    cells = {k: synthetic() for k in ALL}
    cells["legit-1-idle"] = synthetic(vdf_factor=1.0267, hashcash_factor=1.0131,
                                      equix_factor=1.0036)
    code, result = analyze(tmp_path, cells)
    cell = result["cells"]["idle/legit-1"]
    assert not cell["equal_time_hashcash"]["pass"] and not cell["equal_time_equix"]["pass"]
    assert all(cell[q]["pass"] for q in cc.QUANTITIES)
    assert not cell["gate_pass"] and not cell["pass"]
    assert code == 1 and result["gate"] == "FAIL"
    assert result["gate_criteria"]["idle/legit-1"] == "quantities+equal_time"
    assert result["gate_criteria"]["idle/attacker-1"] == "quantities+equal_time"
    assert result["gated_cells_failing_reported_criteria"] == []


def test_an_attacker_equal_time_ratio_outside_three_percent_still_fails_the_gate(tmp_path):
    cells = {k: synthetic() for k in ALL}
    cells["attacker-1-idle"] = synthetic(vdf_factor=1.0267, hashcash_factor=1.0131)
    code, result = analyze(tmp_path, cells)
    assert code == 1 and result["gate"] == "FAIL"
    assert not result["cells"]["idle/attacker-1"]["gate_pass"]


def test_the_summary_marks_legit_equal_time_as_gating(tmp_path):
    analyze(tmp_path, {k: synthetic() for k in ALL})
    text = (tmp_path / "out" / "calcheck_summary.md").read_text()
    assert "| idle/legit-1 | GATE | equal time hashcash/vdf |" in text
    assert "| idle/attacker-1 | GATE | equal time hashcash/vdf |" in text
    assert "R-1" not in text


# --- C6 (docs/plan_multihost.md E8; OD-7, owner 2026-10-15): every host of the map ----------

LAYOUT_2X2 = ("--server-core", "0", "--legit-core", "legit-1=1", "--legit-core", "legit-2=10",
              "--attacker-cores", "attacker-1=2,3", "--attacker-cores", "attacker-2=6,7")
CORE_2X2 = {"vdf-server": 0, "legit-1": 1, "legit-2": 10, "attacker-1": 2, "attacker-2": 6}
ALL_2X2 = [f"{n}-{c}" for n in CORE_2X2 for c in ("idle", "loaded", "idle_after")]


def analyze_2x2(tmp_path, cells, loads=None):
    return analyze(tmp_path, cells, *LAYOUT_2X2, "--cpu-map-sha256", "c" * 64, cores=CORE_2X2,
                   loads=loads)


def test_every_idle_host_cell_gates_on_the_quantities_and_equal_time(tmp_path):
    """OD-7: the gate covers the idle cell of every legit and attacker host, each on the
    three quantities and both equal-time ratios (GATE-1); the server's cells and every
    loaded cell are reported. The result names the map it measured and every host's cpu
    (seed-calcheck/3)."""
    code, result = analyze_2x2(tmp_path, {k: synthetic() for k in ALL_2X2})
    assert code == 0 and result["gate"] == "PASS" and result["schema"] == "seed-calcheck/3"
    assert result["gate_criteria"] == {
        "idle/legit-1": "quantities+equal_time", "idle/legit-2": "quantities+equal_time",
        "idle/attacker-1": "quantities+equal_time", "idle/attacker-2": "quantities+equal_time"}
    assert sorted(result["reported_cells"]) == sorted(
        ["idle/vdf-server"] + [f"{c}/{n}" for n in CORE_2X2 for c in ("loaded", "idle_after")])
    assert result["cpu_map_sha256"] == "c" * 64
    assert {n["node"]: n["core"] for n in result["nodes"]} == CORE_2X2


@pytest.mark.parametrize("node", ["legit-2", "attacker-2"])
def test_a_second_host_failing_its_idle_cell_fails_the_gate(tmp_path, node):
    cells = {k: synthetic() for k in ALL_2X2}
    cells[f"{node}-idle"] = synthetic(vdf_factor=1.06)
    code, result = analyze_2x2(tmp_path, cells)
    assert code == 1 and result["gate"] == "FAIL"
    assert not result["cells"][f"idle/{node}"]["gate_pass"]


def test_the_confound_is_reported_and_never_gates(tmp_path, capsys):
    """O10 (OD-7): loaded/idle on every legit cpu and the server's. legit-2 about 4 % slower
    under load is outside +-3 %, reported, and the check's gate still passes. The owner's GO
    rule (2026-10-15) is stated in the result, the summary and the printed line: the
    campaign is GO only if every required legit cpu and the server cpu pass."""
    cells = {k: synthetic() for k in ALL_2X2}
    cells["legit-2-loaded"] = synthetic(vdf_factor=1.04, hashcash_factor=0.96,
                                        equix_factor=0.96)
    code, result = analyze_2x2(tmp_path, cells)
    assert code == 0 and result["gate"] == "PASS"
    con = result["confound"]
    assert con["gating"] is False and con["bound"] == cc.EQUAL_TIME_BOUND
    assert set(con["cores"]) == {"vdf-server", "legit-1", "legit-2"}
    legit2 = con["cores"]["legit-2"]
    assert legit2["vdf"]["loaded_over_idle"] == pytest.approx(1 / 1.04, rel=1e-3)
    assert legit2["hashcash"]["loaded_over_idle"] == pytest.approx(0.96, rel=1e-3)
    assert not legit2["pass"] and con["cores"]["legit-1"]["pass"]
    summary = (tmp_path / "out" / "calcheck_summary.md").read_text()
    assert "| legit-2 | 10 |" in summary
    rule = ("the campaign is GO only if every required legit cpu and the server cpu pass the "
            "loaded/idle criterion (within +-3%)")
    assert rule in con["decision"] and rule in summary
    printed = capsys.readouterr().out
    assert "confound outside +-3%: ['legit-2'] (the campaign is GO only if none" in printed
    assert "owner decides" not in con["decision"] + summary + printed


def test_the_orchestration_measures_every_host_and_loads_every_attacker(tmp_path,
                                                                        monkeypatch):
    """E8: one cell at a time; the server and legit cells with every attacker cpu busy;
    each attacker cell with every other attacker cpu busy. CAL-4 (owner, 2026-10-19): every
    cpu idle, then loaded under its own load, then idle again, one right after the other."""
    ctrl = tmp_path / "ctrl"
    ctrl.mkdir()
    for node in CORE_2X2:
        (ctrl / f"{node}.ready.json").write_text("{}")
    sent = []
    monkeypatch.setattr(cc.Orchestrator, "send",
                        lambda self, node, **cmd: sent.append((node, cmd)) or {"returncode": 0})
    monkeypatch.setattr(cc.time, "sleep", lambda _s: None)
    assert cc.main(["orchestrate", "--ctrl", str(ctrl), "--log", str(tmp_path / "log.json"),
                    "--loads", str(tmp_path / "loads.json"), *LAYOUT_2X2]) == 0

    def m(node, condition, core):
        return node, {"op": "measure", "condition": condition, "core": core}

    def start(node, cores):
        return node, {"op": "load_start", "cores": cores}

    stops = [("attacker-1", {"op": "load_stop"}), ("attacker-2", {"op": "load_stop"})]

    def bracket(node, core, *loads):
        return [m(node, "idle", core), *loads, m(node, "loaded", core), *stops,
                m(node, "idle_after", core)]
    every = (start("attacker-1", "2,3"), start("attacker-2", "6,7"))
    assert sent == [
        *bracket("vdf-server", 0, *every), *bracket("legit-1", 1, *every),
        *bracket("legit-2", 10, *every),
        *bracket("attacker-1", 2, start("attacker-1", "3"), start("attacker-2", "6,7")),
        *bracket("attacker-2", 6, start("attacker-1", "2,3"), start("attacker-2", "7"))] + [
        (node, {"op": "exit"}) for node in CORE_2X2]


# --- F-LOAD (the readiness audit of 2026-10-16, CAL-3; owner, 2026-10-17) -----------------
# A loaded cell counts only when its load ran as planned: on every planned cpu a worker
# pinned to exactly that cpu before the measurement, running until the stop file appeared.
# A failed or missing worker makes the cells measured under that load fail explicitly.

def load_command(cores, stop):
    return [sys.executable, str(SCRIPT), "load", "--cores", cores, "--stop-file", str(stop)]


def first_line(proc, timeout=15):
    """The loader's first line (its started report), never waiting longer than ``timeout``."""
    assert select.select([proc.stdout], [], [], timeout)[0], "the loader printed nothing"
    return proc.stdout.readline()


def test_the_loader_fails_when_a_worker_cannot_pin(tmp_path):
    """CAL-3: the worker on cpu 9999 (one no host has) died while the loader exited 0."""
    cpu = sorted(os.sched_getaffinity(0))[0]
    stop = tmp_path / "load.stop"
    stop.write_text("stop\n")                       # every worker that runs stops at once
    r = subprocess.run(load_command(f"{cpu},9999", stop), capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 1, r.stdout + r.stderr
    started, ended = (json.loads(line) for line in r.stdout.splitlines())
    assert (started["phase"], ended["phase"]) == ("started", "ended")
    assert started["cores"] == ended["cores"] == [cpu, 9999]
    good, bad = started["workers"]
    assert (good["core"], good["affinity"], good["pinned"]) == (cpu, [cpu], True)
    assert (bad["core"], bad["affinity"], bad["pinned"]) == (9999, None, False)
    assert "Invalid argument" in bad["error"]
    assert [(w["exit"], w["before_stop"]) for w in ended["workers"]] == [(0, False), (3, False)]
    assert ended["ok"] is False


def test_the_loader_fails_when_a_worker_dies_before_the_stop_file(tmp_path):
    cpu = sorted(os.sched_getaffinity(0))[0]
    stop = tmp_path / "load.stop"
    proc = subprocess.Popen(load_command(str(cpu), stop), stdout=subprocess.PIPE, text=True)
    try:
        (worker,) = json.loads(first_line(proc))["workers"]
        assert worker["pinned"] is True
        os.kill(worker["pid"], signal.SIGKILL)
        out, _err = proc.communicate(timeout=60)
    finally:
        stop.write_text("stop\n")
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert proc.returncode == 1
    ended = json.loads(out)
    assert ended["phase"] == "ended" and ended["ok"] is False
    assert [(w["exit"], w["before_stop"]) for w in ended["workers"]] == [(-signal.SIGKILL, True)]


def test_the_loader_reports_every_worker_pinned_until_the_stop_file(tmp_path):
    cpus = sorted(os.sched_getaffinity(0))[:2]
    stop = tmp_path / "load.stop"
    proc = subprocess.Popen(load_command(",".join(map(str, cpus)), stop),
                            stdout=subprocess.PIPE, text=True)
    try:
        started = json.loads(first_line(proc))
        stop.write_text("stop\n")
        out, _err = proc.communicate(timeout=60)
    finally:
        stop.write_text("stop\n")
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert proc.returncode == 0
    assert [(w["core"], w["affinity"], w["pinned"]) for w in started["workers"]] == [
        (c, [c], True) for c in cpus]
    ended = json.loads(out)
    assert ended["ok"] is True
    assert [(w["core"], w["exit"], w["before_stop"]) for w in ended["workers"]] == [
        (c, 0, False) for c in cpus]


def test_the_agent_replies_with_the_loaders_reports(tmp_path):
    """The agent's load_start reply carries the loader's started report, its load_stop reply
    the ended report and the loader's exit status. A failed worker does not fail the agent's
    command (that would end the whole check): the analysis fails the cells measured under
    that load."""
    ctrl, raw = tmp_path / "ctrl", tmp_path / "raw"
    ctrl.mkdir()
    cpu = sorted(os.sched_getaffinity(0))[0]
    agent = subprocess.Popen([sys.executable, str(SCRIPT), "agent", "--node", "attacker-1",
                              "--ctrl", str(ctrl), "--raw", str(raw)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        o = cc.Orchestrator(ctrl, 60)
        start = o.send("attacker-1", op="load_start", cores=f"{cpu},9999")
        stop = o.send("attacker-1", op="load_stop")
        o.send("attacker-1", op="exit")
        _out, err = agent.communicate(timeout=30)
    finally:
        if agent.poll() is None:
            agent.kill()
            agent.wait()
    assert start["load"]["phase"] == "started", start
    assert [(w["core"], w["pinned"]) for w in start["load"]["workers"]] == [(cpu, True),
                                                                            (9999, False)]
    assert (stop["returncode"], stop["loader_returncode"]) == (0, 1)
    assert stop["load"]["phase"] == "ended" and stop["load"]["ok"] is False
    assert agent.returncode == 0, err


def test_the_load_plan_is_the_orchestrations():
    """The server and legit cells with every attacker cpu busy, then each attacker cell with
    every other attacker cpu busy (E8), in the orchestration's order."""
    assert cc.load_plan(layout_of(LAYOUT_2X2)) == [
        ([("vdf-server", 0), ("legit-1", 1), ("legit-2", 10)],
         {"attacker-1": [2, 3], "attacker-2": [6, 7]}),
        ([("attacker-1", 2)], {"attacker-1": [3], "attacker-2": [6, 7]}),
        ([("attacker-2", 6)], {"attacker-1": [2, 3], "attacker-2": [7]})]


def test_the_orchestration_keeps_every_loaded_cells_load_evidence(tmp_path, monkeypatch):
    ctrl = tmp_path / "ctrl"
    ctrl.mkdir()
    for node in CORE_2X2:
        (ctrl / f"{node}.ready.json").write_text("{}")
    count = iter(range(1, 100))

    def send(self, node, **cmd):
        if cmd["op"] == "load_start":
            return {"returncode": 0, "load": {"phase": "started", "n": next(count)}}
        if cmd["op"] == "load_stop":
            return {"returncode": 0, "loader_returncode": 0,
                    "load": {"phase": "ended", "n": next(count)}}
        return {"returncode": 0}

    monkeypatch.setattr(cc.Orchestrator, "send", send)
    monkeypatch.setattr(cc.time, "sleep", lambda _s: None)
    assert cc.main(["orchestrate", "--ctrl", str(ctrl), "--log", str(tmp_path / "log.json"),
                    "--loads", str(tmp_path / "loads.json"), *LAYOUT_2X2]) == 0

    def load(node, cores, start, end):
        return {"node": node, "cores": cores, "loader_returncode": 0,
                "started": {"phase": "started", "n": start},
                "ended": {"phase": "ended", "n": end}}

    def every(n):           # CAL-4: each loaded cell has a load of its own
        return [load("attacker-1", [2, 3], n, n + 2), load("attacker-2", [6, 7], n + 1, n + 3)]
    assert json.loads((tmp_path / "loads.json").read_text()) == {
        "loaded/vdf-server": every(1), "loaded/legit-1": every(5), "loaded/legit-2": every(9),
        "loaded/attacker-1": [load("attacker-1", [3], 13, 15),
                              load("attacker-2", [6, 7], 14, 16)],
        "loaded/attacker-2": [load("attacker-1", [2, 3], 17, 19),
                              load("attacker-2", [7], 18, 20)]}


def _entry(evidence, node):
    (entry,) = [e for e in evidence if e["node"] == node]
    return entry


def _unpinned(evidence, node, cpu):
    entry = _entry(evidence, node)
    for phase in ("started", "ended"):
        for w in entry[phase]["workers"]:
            if w["core"] == cpu:
                w.update(affinity=None, pinned=False,
                         error="OSError: [Errno 22] Invalid argument")
                if phase == "ended":
                    w["exit"] = 3
    entry["ended"]["ok"], entry["loader_returncode"] = False, 1


def _died(evidence, node, cpu):
    entry = _entry(evidence, node)
    for w in entry["ended"]["workers"]:
        if w["core"] == cpu:
            w.update(exit=-9, before_stop=True)
    entry["ended"]["ok"], entry["loader_returncode"] = False, 1


def _unreported(evidence, node, cpu):
    entry = _entry(evidence, node)
    for phase in ("started", "ended"):
        entry[phase]["workers"] = [w for w in entry[phase]["workers"] if w["core"] != cpu]


def _no_start(evidence, node, cpu):
    _entry(evidence, node)["started"] = {"phase": "started", "error": "no started report"}


def _no_end(evidence, node, cpu):
    _entry(evidence, node)["ended"] = {"phase": "ended", "error": "no ended report"}


def _fewer_cpus(evidence, node, cpu):
    entry = _entry(evidence, node)
    for phase in ("started", "ended"):
        entry[phase]["cores"] = [c for c in entry[phase]["cores"] if c != cpu]
    _unreported(evidence, node, cpu)


def _loader_failed(evidence, node, cpu):
    _entry(evidence, node)["loader_returncode"] = 1


def _no_record(evidence, node, cpu):
    evidence.remove(_entry(evidence, node))


LOAD_FAILURES = {
    "a worker that could not pin": _unpinned,
    "a worker that died before the stop file": _died,
    "a worker the loader never reported": _unreported,
    "no started report": _no_start,
    "no ended report": _no_end,
    "a loader on fewer cpus than planned": _fewer_cpus,
    "a loader that exited 1": _loader_failed,
    "an attacker without a load record": _no_record,
}
FIRST_GROUP = ["loaded/legit-1", "loaded/legit-2", "loaded/vdf-server"]


LOAD_REASON = ("CALCHECK_LOAD_FAILED: cells not loaded as planned: loaded/legit-1, "
               "loaded/legit-2, loaded/vdf-server (calcheck_result.json load_failures)")


@pytest.mark.parametrize("how", sorted(LOAD_FAILURES))
def test_a_cell_measured_under_a_failed_load_fails_the_whole_check(tmp_path, how):
    """attacker-2's cpu 7 is not loaded as planned while the server and legit cells are
    measured: those three cells fail and carry no measurement, and their confound rows fail.
    The attacker cells, measured under loads that ran, are measured as before. The gate
    (the idle cells, GATE-1) passes, and the whole check fails all the same (owner,
    2026-10-18): overall FAIL, exit status 1, the reason CALCHECK_LOAD_FAILED."""
    groups = loaded_as_planned(layout_of(LAYOUT_2X2))
    LOAD_FAILURES[how](groups[0][1], "attacker-2", 7)
    code, result = analyze_2x2(tmp_path, {k: synthetic() for k in ALL_2X2},
                               loads=loads_of(groups))
    assert sorted(result["load_failures"]) == FIRST_GROUP
    for key in FIRST_GROUP:
        cell = result["cells"][key]
        assert cell["pass"] is False and cell["gating"] is False and "vdf" not in cell
        assert cell["load_failed"] == result["load_failures"][key]
        assert any("attacker-2" in problem for problem in cell["load_failed"]), cell
        assert key in result["reported_failures"]
    con = result["confound"]["cores"]
    for node in ("vdf-server", "legit-1", "legit-2"):
        assert con[node] == {"core": CORE_2X2[node], "load_failed": True, "pass": False}
    for node in ("attacker-1", "attacker-2"):
        assert result["cells"][f"loaded/{node}"]["pass"] is True
    assert result["gate"] == "PASS" and result["overall"] == "FAIL" and code == 1
    assert result["fail_reasons"] == [LOAD_REASON]


def test_a_failed_load_fails_only_the_cells_measured_under_it_and_the_check(tmp_path):
    """One loaded cell outside the confound (an attacker's) is enough to fail the check."""
    groups = loaded_as_planned(layout_of(LAYOUT_2X2))
    _died(groups[1][1], "attacker-1", 3)            # attacker-1's own load, its cell's
    code, result = analyze_2x2(tmp_path, {k: synthetic() for k in ALL_2X2},
                               loads=loads_of(groups))
    assert list(result["load_failures"]) == ["loaded/attacker-1"]
    assert any("attacker-1 cpu 3" in p for p in result["load_failures"]["loaded/attacker-1"])
    assert all(c["pass"] for c in result["confound"]["cores"].values())
    assert result["cells"]["loaded/attacker-2"]["pass"] is True
    assert (code, result["gate"], result["overall"]) == (1, "PASS", "FAIL")
    assert result["fail_reasons"] == [
        "CALCHECK_LOAD_FAILED: cells not loaded as planned: loaded/attacker-1 "
        "(calcheck_result.json load_failures)"]


@pytest.mark.parametrize("loads,failing", [
    ("no file", [f"loaded/{n}" for n in CORE_2X2]),
    ("not JSON", [f"loaded/{n}" for n in CORE_2X2]),
    ("no entry for legit-2", ["loaded/legit-2"]),
])
def test_a_loaded_cell_without_load_evidence_fails(tmp_path, loads, failing):
    evidence = loads_of(loaded_as_planned(layout_of(LAYOUT_2X2)))
    del evidence["loaded/legit-2"]
    given = {"no file": NO_LOADS, "not JSON": "{", "no entry for legit-2": evidence}[loads]
    code, result = analyze_2x2(tmp_path, {k: synthetic() for k in ALL_2X2}, loads=given)
    assert sorted(result["load_failures"]) == sorted(failing)
    assert all(not result["cells"][k]["pass"] and "vdf" not in result["cells"][k]
               for k in failing)
    assert (code, result["gate"], result["overall"]) == (1, "PASS", "FAIL")
    assert result["fail_reasons"] == [
        f"CALCHECK_LOAD_FAILED: cells not loaded as planned: {', '.join(sorted(failing))} "
        f"(calcheck_result.json load_failures)"]


def test_every_cell_loaded_as_planned_is_measured(tmp_path, capsys):
    code, result = analyze_2x2(tmp_path, {k: synthetic() for k in ALL_2X2})
    assert code == 0 and result["load_failures"] == {}
    assert result["overall"] == "PASS" and result["fail_reasons"] == []
    assert all(result["cells"][f"loaded/{n}"]["pass"] for n in CORE_2X2)
    assert all(c["pass"] for c in result["confound"]["cores"].values())
    printed = capsys.readouterr().out
    assert "[calcheck] load (F-LOAD): every loaded cell was loaded as planned" in printed
    assert "[calcheck] overall PASS\n" in printed
    assert "Load (F-LOAD): every loaded cell was loaded as planned." in \
        (tmp_path / "out" / "calcheck_summary.md").read_text()


def test_the_summary_and_the_printed_lines_name_the_cells_whose_load_failed(tmp_path, capsys):
    groups = loaded_as_planned(layout_of(LAYOUT_2X2))
    _unpinned(groups[0][1], "attacker-2", 7)
    analyze_2x2(tmp_path, {k: synthetic() for k in ALL_2X2}, loads=loads_of(groups))
    summary = (tmp_path / "out" / "calcheck_summary.md").read_text()
    assert summary.startswith("# In-container calibration check: gate PASS, overall FAIL\n")
    assert f"Overall: FAIL ({LOAD_REASON})." in summary
    assert "| legit-1 | 1 | load failed | load failed | load failed | NO |" in summary
    assert "| loaded/legit-1 | reported | — | load failed" in summary
    assert ("Load (F-LOAD): FAILED in loaded/legit-1, loaded/legit-2, loaded/vdf-server: not "
            "loaded as planned, so these cells carry no measurement and the check fails "
            "(CALCHECK_LOAD_FAILED") in summary
    printed = capsys.readouterr().out
    assert ("[calcheck] load (F-LOAD): FAILED in loaded/legit-1, loaded/legit-2, "
            "loaded/vdf-server") in printed
    assert f"[calcheck] overall FAIL: {LOAD_REASON}\n" in printed


def test_a_failed_gate_and_a_failed_load_give_both_reasons(tmp_path):
    """Every FAIL names its reasons (owner, 2026-10-18): the gate's failing idle cells, then
    the cells that were not loaded as planned."""
    groups = loaded_as_planned(layout_of(LAYOUT_2X2))
    _unpinned(groups[2][1], "attacker-1", 2)        # attacker-2's cell, attacker-1's cpu 2
    cells = {k: synthetic() for k in ALL_2X2}
    # legit-2's cpu 6 % slower, idle before and after its loaded cell (CAL-4: no drift)
    cells["legit-2-idle"] = cells["legit-2-idle_after"] = synthetic(vdf_factor=1.06)
    code, result = analyze_2x2(tmp_path, cells, loads=loads_of(groups))
    assert (code, result["gate"], result["overall"]) == (1, "FAIL", "FAIL")
    assert result["fail_reasons"] == [
        "CALCHECK_GATE_FAILED: idle cells failing the gate: idle/legit-2",
        "CALCHECK_LOAD_FAILED: cells not loaded as planned: loaded/attacker-2 "
        "(calcheck_result.json load_failures)"]
    assert (tmp_path / "out" / "calcheck_summary.md").read_text().startswith(
        "# In-container calibration check: gate FAIL\n")


from fake_sysfs import build_sysfs, one_thread_per_core  # noqa: E402
from seed_comparison_root import multi_host_campaign  # noqa: E402
from test_seed_run_comparison import add_scopes, bind_edited_calibration  # noqa: E402


@pytest.mark.skipif(not HAS_LIB, reason="needs the host libequix.so")
def test_the_driver_checks_every_host_of_a_two_by_two_map(rig):
    """C6: CALCHECK=1 is no longer refused above one host per role (C2). The driver hands the
    check every host's cpus from the map, and the result binds a run of that map."""
    root, tmp_path, env = rig
    topo = build_sysfs(tmp_path / "topo11", one_thread_per_core(11))
    bind_edited_calibration(root, topo, lambda d: multi_host_campaign(d, 2, 2))
    add_scopes(tmp_path / "cg", ["as151h-legit-2-10.151.0.102",
                                 "as152h-attacker-2-10.152.0.102"])
    (tmp_path / "cells.json").write_text(json.dumps(synthetic()))
    sim = tmp_path / "calcheck_simulator.py"
    sim.write_text(CALCHECK_SIMULATOR)
    wrapper = tmp_path / "sim_wrapper.py"
    wrapper.write_text(f"import subprocess, sys\nsubprocess.run([sys.executable, {str(sim)!r}, "
                       f"sys.argv[1], {str(tmp_path / 'cells.json')!r}])\n")
    env.update(CALCHECK="1", ATTACKER_K="4", HOME=str(make_home(tmp_path)),
               FAKE_SIMULATOR=str(wrapper), CPU_TOPOLOGY_ROOT=str(topo), LEGIT_HOSTS="2",
               ATTACKER_HOSTS="2")
    for key in ("LEGIT_COUNT", "ATTACKER_COUNT", "EXPERIMENT"):
        env.pop(key)
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (base,) = [p for p in (root / "experiments" / "results" / "misc").iterdir()
               if p.name.startswith("seed-calcheck-") and p.name != "seed-calcheck-fixture"]
    (rd,) = (base / "stateless").iterdir()
    result = json.loads((rd / "calcheck" / "calcheck_result.json").read_text())
    assert result["gate"] == "PASS" and len(result["cells"]) == 15     # 5 nodes x 3 (CAL-4)
    assert result["load_failures"] == {}                        # F-LOAD
    assert sorted(result["gated_cells"]) == ["idle/attacker-1", "idle/attacker-2",
                                             "idle/legit-1", "idle/legit-2"]
    assert {n["node"]: n["core"] for n in result["nodes"]} == {
        "vdf-server": 0, "legit-1": 1, "legit-2": 10, "attacker-1": 2, "attacker-2": 6}
    lines = (rd / "run_manifest.txt").read_text().splitlines()
    m = dict(line.split("=", 1) for line in lines if "=" in line)
    assert result["cpu_map_sha256"] == m["cpu_map_sha256"]
    kv = tmp_path / "topology.kv"
    kv.write_text("\n".join(line for line in lines if line.startswith(
        ("topology_", "virtualized_host_", "kernel_release=", "cpu_microcode=",
         "cpu_map"))) + "\n")
    bind = subprocess.run([sys.executable, str(SEED_DIR / "lib" / "calibration_binding.py"),
                           "check", "--repo-root", str(root), "--campaign-manifest",
                           str(root / "experiments/seed/campaign_manifest.json"),
                           "--calcheck-run", str(rd.relative_to(root)), "--topology-kv", str(kv),
                           "--arm", "vdf", "--attacker-k", "4"],
                          capture_output=True, text=True, timeout=60)
    assert bind.returncode == 0, bind.stderr


def drive_calcheck(rig, cells, **extra):
    """CALCHECK=1 at k = 4 through the driver, the simulator giving ``cells`` for every
    measurement; (the completed driver, the check's run directory, its result)."""
    root, tmp_path, env = rig
    (tmp_path / "cells.json").write_text(json.dumps(cells))
    sim = tmp_path / "calcheck_simulator.py"
    sim.write_text(CALCHECK_SIMULATOR)
    wrapper = tmp_path / "sim_wrapper.py"
    wrapper.write_text(f"import subprocess, sys\nsubprocess.run([sys.executable, {str(sim)!r}, "
                       f"sys.argv[1], {str(tmp_path / 'cells.json')!r}])\n")
    env.update(CALCHECK="1", ATTACKER_K="4", HOME=str(make_home(tmp_path)),
               FAKE_SIMULATOR=str(wrapper), **extra)
    for key in ("LEGIT_COUNT", "ATTACKER_COUNT", "EXPERIMENT"):
        env.pop(key)
    r = drive(env)
    (base,) = [p for p in (root / "experiments" / "results" / "misc").iterdir()
               if p.name.startswith("seed-calcheck-") and p.name != "seed-calcheck-fixture"]
    (rd,) = (base / "stateless").iterdir()
    return r, rd, json.loads((rd / "calcheck" / "calcheck_result.json").read_text())


def bind_to(root, tmp_path, rd):
    """The binding of a k = 4 Equi-X run of the check's own topology to the check ``rd``."""
    lines = (rd / "run_manifest.txt").read_text().splitlines()
    kv = tmp_path / "topology.kv"
    kv.write_text("\n".join(line for line in lines if line.startswith(
        ("topology_", "virtualized_host_", "kernel_release=", "cpu_microcode=",
         "cpu_map"))) + "\n")
    return subprocess.run([sys.executable, str(SEED_DIR / "lib" / "calibration_binding.py"),
                           "check", "--repo-root", str(root), "--campaign-manifest",
                           str(root / "experiments/seed/campaign_manifest.json"),
                           "--calcheck-run", str(rd.relative_to(root)), "--topology-kv", str(kv),
                           "--arm", "equix", "--attacker-k", "4"],
                          capture_output=True, text=True, timeout=60)


@pytest.mark.skipif(not HAS_LIB, reason="needs the host libequix.so")
def test_a_load_with_a_failed_worker_fails_the_check_and_binds_no_run(rig):
    """F-LOAD (owner, 2026-10-18): the worker on attacker-1's cpu 3 cannot pin (the simulator
    answers as the real agent and loader do). Every loaded cell of the 1+1 map runs with
    cpu 3 busy, so all three are load_failed, and the whole check fails although its gate
    (the idle cells) passes: CALCHECK_FAIL with the reason CALCHECK_LOAD_FAILED, no
    CALCHECK_PASS, and the binding refuses every run of it (CALIBRATION_NOT_PASSED)."""
    root, tmp_path, _env = rig
    r, rd, result = drive_calcheck(rig, synthetic(), FAKE_LOAD_FAIL_CPU="3")
    failing = ["loaded/attacker-1", "loaded/legit-1", "loaded/vdf-server"]
    assert sorted(result["load_failures"]) == failing, r.stdout + r.stderr
    assert all(any("attacker-1 cpu 3" in p for p in problems)
               for problems in result["load_failures"].values())
    bind = bind_to(root, tmp_path, rd)
    assert bind.returncode == 1 and "FATAL: CALIBRATION_NOT_PASSED" in bind.stderr, (
        bind.returncode, bind.stderr)
    assert r.returncode == 1 and not (rd / "CALCHECK_PASS").exists(), r.stdout + r.stderr
    reason = ("CALCHECK_LOAD_FAILED: cells not loaded as planned: " + ", ".join(failing)
              + " (calcheck_result.json load_failures)")
    assert (rd / "CALCHECK_FAIL").read_text().splitlines()[0] == (
        f"analysis: FAIL: {reason}; see calcheck/calcheck_summary.md")
    assert (result["gate"], result["overall"], result["fail_reasons"]) == (
        "PASS", "FAIL", [reason])
    con = result["confound"]["cores"]
    assert con["legit-1"] == {"core": 1, "load_failed": True, "pass": False}, con
    assert con["vdf-server"] == {"core": 0, "load_failed": True, "pass": False}
    assert "[calcheck] load (F-LOAD): FAILED in " + ", ".join(failing) in r.stdout
    assert (rd / "calcheck" / "loads.json").is_file()


@pytest.mark.skipif(not HAS_LIB, reason="needs the host libequix.so")
def test_a_check_that_fails_its_gate_names_the_failing_cells_in_its_fail_marker(rig):
    """Every FAIL names its reasons (owner, 2026-10-18): every cell 6 % slower in VDF fails
    the gate of legit-1 and attacker-1; the loads ran as planned."""
    root, tmp_path, _env = rig
    r, rd, result = drive_calcheck(rig, synthetic(vdf_factor=1.06))
    assert r.returncode == 1 and not (rd / "CALCHECK_PASS").exists(), r.stdout + r.stderr
    assert result["load_failures"] == {} and result["gate"] == "FAIL"
    assert (rd / "CALCHECK_FAIL").read_text().splitlines()[0] == (
        "analysis: FAIL: CALCHECK_GATE_FAILED: idle cells failing the gate: idle/legit-1, "
        "idle/attacker-1; see calcheck/calcheck_summary.md")


# --- F-02 (Part B): the references come from the campaign manifest and its records --------

def test_the_references_and_mean_solve_times_come_from_the_pinned_records():
    # D5: the pinned copy of manifest v10 (laptop records), not the live manifest
    # (pinned_campaign, autouse in this module)
    assert cc.CAMPAIGN_MANIFEST_REL == PINNED_CAMPAIGN_REL
    campaign = json.loads(CAMPAIGN_FIXTURE.read_text())
    refs = cc.references()
    hc = json.loads((PROJECT_ROOT / campaign["arms"]["hashcash"]["record_path"]).read_text())
    eq = json.loads((PROJECT_ROOT / campaign["arms"]["equix"]["record_path"]).read_text())
    assert refs["hashcash_mean_solve_ms"] == pytest.approx(
        1000 * hc["measurement"]["d1"]["validation"]["mean_solve_s"])
    assert refs["equix_mean_solve_ms"] == pytest.approx(
        1000 * eq["measurement"]["equal_time"]["validation"]["stats"]["mean"])
    assert refs["reference_records"]["vdf_reference"]["sha256"] == \
        campaign["arms"]["vdf"]["reference_sha256"]
    # the laptop values the constants used to hold
    assert round(refs["hashcash_mean_solve_ms"], 3) == 46.010
    assert round(refs["equix_mean_solve_ms"], 3) == 49.248



# --- CAL-4 (owner, 2026-10-19): idle, loaded, idle again per cpu; a drift fails the check ---
# A cpu's idle speed before and after its loaded measurement differ by host drift only; more
# than the existing 3 % bound (EQUAL_TIME_BOUND) fails the whole check (CALCHECK_DRIFT_FAILED),
# whichever cpu it is, as a failed load does. The gate stays the first idle cells.

@pytest.mark.parametrize("node", NODES)
@pytest.mark.parametrize("factors,quantity", [({"vdf_factor": 1.04}, "vdf"),
                                              ({"hashcash_factor": 0.96}, "hashcash"),
                                              ({"equix_factor": 1.04}, "equix")])
def test_an_idle_speed_that_drifts_more_than_three_percent_fails_the_check(tmp_path, node,
                                                                           factors, quantity):
    cells = {k: synthetic() for k in ALL}
    cells[f"{node}-idle_after"] = synthetic(**factors)
    code, result = analyze(tmp_path, cells)
    assert code == 1 and result["overall"] == "FAIL" and result["gate"] == "PASS"
    drift = result["drift"]
    assert (drift["bound"], drift["gating"]) == (cc.EQUAL_TIME_BOUND, True)
    row = drift["cores"][node]
    assert not row["pass"] and not row[quantity]["pass"]
    assert abs(row[quantity]["idle_after_over_idle"] - 1) == pytest.approx(
        0.04 if quantity != "vdf" else 1 - 1 / 1.04, rel=1e-6)
    assert all(drift["cores"][n]["pass"] for n in NODES if n != node)
    (reason,) = [r for r in result["fail_reasons"] if r.startswith("CALCHECK_DRIFT_FAILED")]
    assert node in reason
    assert not result["cells"][f"idle_after/{node}"]["gating"]


@pytest.mark.parametrize("factors", [{"vdf_factor": 1.02}, {"hashcash_factor": 0.98},
                                     {"equix_factor": 1.029}])
def test_an_idle_drift_within_three_percent_passes(tmp_path, factors):
    cells = {k: synthetic() for k in ALL}
    for node in NODES:
        cells[f"{node}-idle_after"] = synthetic(**factors)
    code, result = analyze(tmp_path, cells)
    assert code == 0 and result["overall"] == "PASS", result["fail_reasons"]
    assert all(row["pass"] for row in result["drift"]["cores"].values())


@pytest.mark.parametrize("node", NODES)
def test_a_missing_second_idle_cell_fails_the_check(tmp_path, node):
    cells = {k: synthetic() for k in ALL if k != f"{node}-idle_after"}
    code, result = analyze(tmp_path, cells)
    assert code == 1 and result["overall"] == "FAIL"
    assert result["drift"]["cores"][node] == {"core": CORE[node], "missing": True,
                                              "pass": False}
    assert any(r.startswith("CALCHECK_DRIFT_FAILED") for r in result["fail_reasons"])


def test_the_summary_and_the_printed_lines_report_the_drift(tmp_path, capsys):
    cells = {k: synthetic() for k in ALL}
    cells["legit-1-idle_after"] = synthetic(vdf_factor=1.05)
    analyze(tmp_path, cells)
    summary = (tmp_path / "out" / "calcheck_summary.md").read_text()
    assert "Drift (CAL-4, idle_after/idle speed ratio, bound +-3%)" in summary
    assert "| legit-1 | 1 |" in summary
    printed = capsys.readouterr().out
    assert "[calcheck] drift (CAL-4): outside +-3% in ['legit-1']" in printed


# --- STATS-05 (owner, 2026-10-19): one exact percentile rule for every bootstrap interval ---

def test_the_checks_bootstrap_bounds_are_the_ranks_250_and_9750_of_10000():
    """The replicate values are 0, 1, ..., 9 999 in order: the nearest-rank 2.5 % is rank 250,
    the value 249; 97.5 % rank 9 750, the value 9 749. The binary-float index int(0.025 B)
    took rank 251, the value 250."""
    import itertools
    import random
    counter = itertools.count()
    assert tuple(cc._bootstrap_ci([1.0] * 5, lambda _sample: next(counter),
                                  random.Random(0))) == (249, 9749)


def test_the_check_and_the_aggregator_share_one_percentile_rule():
    sys.path.insert(0, str(SEED_DIR / "lib"))
    sys.path.insert(0, str(SEED_DIR / "validation"))
    import aggregate_campaign as agg
    import bootstrap_bounds
    assert cc._bootstrap_bounds() is bootstrap_bounds
    assert agg.nearest_rank is bootstrap_bounds.nearest_rank
    assert (agg.TAIL, agg.CONFIDENCE) == (bootstrap_bounds.TAIL, bootstrap_bounds.CONFIDENCE)
    assert bootstrap_bounds.percentile_interval(list(range(10_000))) == [249, 9749]


# --- B3 (owner, 2026-11-10): the PoW arms come from the campaign manifest -------------------

def _equix_only(monkeypatch):
    """The pinned manifest without arms.hashcash: Equi-X is the only PoW arm."""
    campaign = cc._campaign()
    campaign["arms"].pop("hashcash")
    monkeypatch.setattr(cc, "_campaign", lambda: campaign)
    return campaign


def _without_hashcash(data):
    return {k: v for k, v in data.items() if k != "hashcash"}


def test_a_two_arm_manifest_still_checks_both_pow_arms(tmp_path):
    refs = cc.campaign_references()
    assert refs["_pow_arms"] == ("hashcash", "equix")
    assert cc.references()["pow_arms"] == ["hashcash", "equix"]
    code, result = analyze(tmp_path, {k: synthetic() for k in ALL})
    assert code == 0 and result["quantities"] == ["vdf", "hashcash", "equix"]
    cell = result["cells"]["idle/legit-1"]
    assert cell["equal_time_hashcash"]["pass"] and cell["equal_time_equix"]["pass"]


def test_an_equix_only_manifest_references_no_hashcash_record(monkeypatch):
    _equix_only(monkeypatch)
    refs = cc.campaign_references()
    assert refs["_pow_arms"] == ("equix",) and "hashcash" not in refs
    assert set(refs) == {"equix", "vdf_reference", "_pow_arms", "_equix_hashx_mode"}
    values = cc.references()
    assert values["pow_arms"] == ["equix"]
    assert not any(k.startswith("hashcash") for k in values)
    assert set(values["reference_records"]) == {"equix", "vdf_reference"}
    assert cc.quantities(refs["_pow_arms"]) == ("vdf", "equix")


def test_an_equix_only_check_judges_the_vdf_and_equix_only(tmp_path, monkeypatch):
    _equix_only(monkeypatch)
    cells = {k: _without_hashcash(synthetic()) for k in ALL}      # no Hashcash was measured
    code, result = analyze(tmp_path, cells)
    assert code == 0 and result["overall"] == "PASS" and result["gate"] == "PASS"
    assert result["quantities"] == ["vdf", "equix"]
    for key, cell in result["cells"].items():
        assert "hashcash" not in cell and "equal_time_hashcash" not in cell, key
        assert cell["equal_time_equix"]["pass"], key
    for row in result["confound"]["cores"].values():
        assert "hashcash" not in row
    for row in result["drift"]["cores"].values():
        assert "hashcash" not in row
    text = (tmp_path / "out" / "calcheck_summary.md").read_text()
    assert "equal time equix/vdf" in text and "hashcash" not in text


def test_an_equix_only_check_fails_on_the_equix_equal_time(tmp_path, monkeypatch):
    """:913-918 (B3): the pass needs the equal time of every manifest arm, here Equi-X alone."""
    _equix_only(monkeypatch)
    cells = {k: _without_hashcash(synthetic()) for k in ALL}
    cells["attacker-1-idle"] = _without_hashcash(synthetic(equix_factor=0.96))
    code, result = analyze(tmp_path, cells)
    cell = result["cells"]["idle/attacker-1"]
    assert cell["equix"]["pass_ratio"] and not cell["equal_time_equix"]["pass"]
    assert code == 1 and result["gate"] == "FAIL" and result["overall"] == "FAIL"


def test_calcheck_config_loads_the_manifests_pow_records_only(monkeypatch):
    """seed_arms.calcheck_config (B3, :2715): one frozen record per manifest PoW arm, the
    Equi-X preflight only with Equi-X, and the manifest items follow."""
    import types
    import seed_arms
    asked = []
    monkeypatch.setattr(seed_arms, "pending_values_refusal", lambda c: None)
    monkeypatch.setattr(seed_arms, "campaign_record",
                        lambda c, arm: (asked.append(arm) or f"{arm}-id", "F.md", f"{arm}.json"))
    monkeypatch.setattr(seed_arms, "frozen_record", lambda arm, rel, root, c: {
        "calibration_id": f"{arm}-id", "sha256": "a" * 64})
    monkeypatch.setattr(seed_arms, "record_made_elsewhere", lambda path, label: None)
    monkeypatch.setattr(seed_arms, "equix_preflight", lambda record, home=None: {
        "hashx_mode": "compiled", "so_sha256": "b" * 64, "host_dir": "/h", "mount": "/m"})
    cfg = types.SimpleNamespace(arm=seed_arms.ARM_VDF, defense=seed_arms.DEFENSE_ON)
    full = cc._campaign()
    for arms, want in ((("vdf", "hashcash", "equix"), ["hashcash", "equix"]),
                       (("vdf", "equix"), ["equix"])):
        campaign = dict(full, arms={a: full["arms"][a] for a in arms})
        monkeypatch.setattr(seed_arms, "load_campaign_manifest", lambda root, c=campaign: c)
        asked.clear()
        info = seed_arms.calcheck_config({}, cfg, "/repo")
        assert asked == want and list(info["records"]) == want
        assert seed_arms.campaign_pow_arms(campaign) == tuple(want)
        items = dict(seed_arms.calcheck_manifest_items(info))
        assert ("calcheck_hashcash_calibration_id" in items) == ("hashcash" in want)
        assert items["calcheck_equix_calibration_id"] == "equix-id"
        assert items["libequix_sha256"] == "b" * 64
    no_equix = dict(full, arms={a: full["arms"][a] for a in ("vdf", "hashcash")})
    monkeypatch.setattr(seed_arms, "load_campaign_manifest", lambda root: no_equix)
    info = seed_arms.calcheck_config({}, cfg, "/repo")
    assert info["equix"] is None
    assert "libequix_sha256" not in dict(seed_arms.calcheck_manifest_items(info))
    only_vdf = dict(full, arms={"vdf": full["arms"]["vdf"]})
    monkeypatch.setattr(seed_arms, "load_campaign_manifest", lambda root: only_vdf)
    with pytest.raises(seed_arms.ArmConfigError, match="no PoW arm"):
        seed_arms.calcheck_config({}, cfg, "/repo")


# --- C1 (2026-11-10): the VDF is measured at the pinned reference's base_t, not a constant ---

def _reference_at(monkeypatch, tmp_path, base_t):
    """The installed manifest with arms.vdf pointing at a copy of its reference whose base_t
    is ``base_t`` (a file under tmp_path; REPO_ROOT / an absolute path is that path)."""
    campaign = cc._campaign()
    ref = json.loads((PROJECT_ROOT / campaign["arms"]["vdf"]["reference_path"]).read_text())
    ref["base_t"] = base_t
    path = tmp_path / "vdf-reference.json"
    path.write_text(json.dumps(ref))
    campaign["arms"]["vdf"]["reference_path"] = str(path)
    monkeypatch.setattr(cc, "_campaign", lambda: campaign)
    return campaign


def _no_clock_waits(monkeypatch):
    """An in-process ``measure`` with stubbed sampling: no host-clock probe and no warm-up
    (their own tests are below); returns the calls, in order."""
    calls = []
    sw = cc._steady_warmup()
    monkeypatch.setattr(cc, "host_clock_wait", lambda core: calls.append(("host_clock", core))
                        or {"state": "stable", "waited_s": 0.0, "probes": []})
    monkeypatch.setattr(cc, "host_clock_after", lambda core, what="": calls.append(
        ("host_clock_after", core, what)) or {"state": "stable", "probes": []})
    monkeypatch.setattr(sw, "maybe_warm_up", lambda label, cpus: calls.append(
        ("warm_up", label, cpus, sw.regime(), os.environ.get(sw.ENV)))
        or {"regime": sw.regime(), "passed": True})
    return calls


def test_the_check_has_no_constant_vdf_t():
    assert not hasattr(cc, "VDF_T")
    assert cc.vdf_reference_base_t() == cc.references()["vdf_base_t"]


def test_a_t10000_reference_is_measured_at_t10000(tmp_path, monkeypatch):
    _reference_at(monkeypatch, tmp_path, 10000)
    assert cc.vdf_reference_base_t() == 10000 and cc.references()["vdf_base_t"] == 10000
    seen = []
    _no_clock_waits(monkeypatch)
    monkeypatch.setattr(cc, "_pin", lambda core: [core])
    monkeypatch.setattr(cc, "load_records", lambda: {"equix": {"calibration_id": "e"}})
    monkeypatch.setattr(cc, "measure_vdf", lambda n, t, core=None: seen.append((n, t)) or [
        {"index": i, "eval_s": 0.1, "proof_s": 0.05, "verified": True} for i in range(n)])
    monkeypatch.setattr(cc, "measure_equix", lambda n, core=None: (
        [{"index": i, "sol_per_s": 1.0} for i in range(n)], {}))
    out = tmp_path / "m.json"
    assert cc.main(["measure", "--node", "legit-1", "--condition", "idle", "--core", "3",
                    "--samples", "2", "--warmup", "1", "--out", str(out)]) == 0
    data = json.loads(out.read_text())
    assert seen == [(3, 10000)] and data["vdf"]["t"] == 10000
    assert data["quantities"] == ["vdf", "equix"]


def test_a_reference_without_a_base_t_is_refused(tmp_path, monkeypatch):
    _reference_at(monkeypatch, tmp_path, None)
    with pytest.raises(SystemExit, match="base_t"):
        cc.vdf_reference_base_t()


@pytest.mark.parametrize("factor", [2, 0.5, None])
def test_a_cell_measured_at_another_t_fails(tmp_path, factor):
    cells = {k: synthetic() for k in ALL}
    other = synthetic()
    other["vdf"]["t"] = None if factor is None else int(REFS["vdf_base_t"] * factor)
    cells["legit-1-idle"] = other
    code, result = analyze(tmp_path, cells)
    vdf = result["cells"]["idle/legit-1"]["vdf"]
    assert vdf["pass_ratio"] and not vdf["pass_t"] and not vdf["pass"]
    assert vdf["reference_t"] == REFS["vdf_base_t"]
    assert code == 1 and result["gate"] == "FAIL"
    assert result["cells"]["idle/attacker-1"]["vdf"]["pass_t"]


# --- the clock regime (campaign fixes stage 8, F-26; owner, 2026-11-11, after job 647) -------
# Job 647 measured back to back, on a hot clock, against references measured cold (a 2-s idle
# gap before every timed sample): the VDF at 0.29 of the reference's time, Equi-X at 1.66 of its
# rate. The check now measures in the campaign's regime, records it, and fails with a named
# reason on a mismatch. No criterion and no reference changes.

def _live_campaign(monkeypatch):
    """The installed manifest (v13: Equi-X only, clock_regime pinned), not the pinned copy."""
    monkeypatch.setattr(cc, "CAMPAIGN_MANIFEST_REL", "experiments/seed/campaign_manifest.json")


def test_the_gate_criteria_and_the_references_are_what_they_were(tmp_path, monkeypatch):
    """The owner's hard limit (2026-11-11): +-5 %, CI [0.93, 1.07], equal time +-3 %, drift
    +-3 %, and the pinned references' values."""
    assert (cc.RATIO_BOUND, cc.CI_BOUNDS, cc.EQUAL_TIME_BOUND, cc.DRIFT_BOUND) == (
        0.05, (0.93, 1.07), 0.03, 0.03)
    assert (cc.SAMPLES, cc.WARMUP, cc.EQUIX_SOLVES_PER_SAMPLE) == (30, 5, 200)
    code, result = analyze(tmp_path, {k: synthetic() for k in ALL})
    assert code == 0 and result["criteria"] == {
        "ratio_bound": 0.05, "ci95_bounds": [0.93, 1.07], "equal_time_bound": 0.03,
        "samples": 30, "warmup": 5, "bootstrap_b": 10000, "bootstrap_seed": 20261006}
    assert result["drift"]["bound"] == 0.03 and result["drift"]["gating"] is True
    _live_campaign(monkeypatch)
    refs = cc.references()
    assert (refs["vdf_eval_mean_s"], refs["vdf_base_t"]) == (0.115845188124, 10000)
    assert refs["equix_r_sol_probe_mean_per_s"] == 205.412569
    assert refs["equix_r_sol_fitted_per_s"] == 151.163186


def test_the_campaign_is_cold_and_both_references_name_their_in_node_record(monkeypatch):
    """The in-node records themselves are not in this repository, so their regimes are not
    checked here (test_an_in_node_records_regime covers the reader)."""
    _live_campaign(monkeypatch)
    regimes = cc.clock_regimes()
    assert regimes["campaign"] == "cold" and regimes["expected"] == "cold"
    assert regimes["gap_s"] == 2.0 == cc._steady_warmup().IDLE_GAP_S
    assert set(regimes["references"]) == {"vdf_reference", "equix"}
    for ref in regimes["references"].values():
        assert ref["in_node_record"]


def test_a_manifest_that_pins_no_regime_expects_the_default_regime():
    """The pinned copy of manifest v10 (before stage 8): no clock_regime, references without
    regime evidence; the check then expects the regime every run gets by default, cold."""
    regimes = cc.clock_regimes()
    assert regimes["campaign"] is None and regimes["expected"] == "cold"
    assert all(ref["regime"] is None for ref in regimes["references"].values())


def test_cold_cells_pass_and_the_result_records_the_regime(tmp_path, capsys):
    code, result = analyze(tmp_path, {k: synthetic() for k in ALL})
    assert code == 0 and result["overall"] == "PASS"
    regime = result["clock_regime"]
    assert regime["pass"] is True and regime["problems"] == {} and regime["expected"] == "cold"
    assert result["cells"]["idle/legit-1"]["clock_regime"] == {"regime": "cold", "gap_s": 2.0}
    line = "cold (the default; the campaign manifest pins none, an idle gap of 2 s before every"
    assert line in capsys.readouterr().out
    assert "Clock regime: " + line in (tmp_path / "out" / "calcheck_summary.md").read_text()


def _hot(data):
    """Job 647's cell: no recorded regime, the samples back to back."""
    data = dict(data)
    del data["clock_regime"]
    return data


@pytest.mark.parametrize("key", ["legit-1-idle", "vdf-server-loaded", "attacker-1-idle_after"])
def test_a_cell_without_a_recorded_regime_fails_the_check(tmp_path, key, capsys):
    """Every ratio at its reference, the gate PASS: the check still fails, by name."""
    cells = {k: synthetic() for k in ALL}
    cells[key] = _hot(cells[key])
    code, result = analyze(tmp_path, cells)
    name = "/".join(reversed(key.rsplit("-", 1)))
    assert code == 1 and result["overall"] == "FAIL" and result["gate"] == "PASS"
    assert result["fail_reasons"] == [
        f"CALCHECK_REGIME_MISMATCH: not measured in the campaign's clock regime (cold): {name} "
        f"(calcheck_result.json clock_regime.problems)"]
    assert result["clock_regime"]["pass"] is False
    assert result["clock_regime"]["problems"] == {
        name: ["no recorded clock regime, not 'cold'"]}
    printed = capsys.readouterr().out
    assert "MISMATCH, so the check fails (CALCHECK_REGIME_MISMATCH)" in printed
    assert "overall FAIL: CALCHECK_REGIME_MISMATCH" in printed
    text = (tmp_path / "out" / "calcheck_summary.md").read_text()
    assert "CALCHECK_REGIME_MISMATCH" in text and f"{name}: no recorded clock regime" in text


def test_a_cell_measured_in_the_steady_regime_fails_the_check(tmp_path):
    cells = {k: synthetic() for k in ALL}
    cells["attacker-1-idle"]["clock_regime"] = {"regime": "steady", "gap_s": 0.0}
    code, result = analyze(tmp_path, cells)
    assert code == 1 and result["clock_regime"]["problems"] == {
        "idle/attacker-1": ["measured in the regime 'steady', not 'cold'"]}
    assert result["fail_reasons"][0].startswith("CALCHECK_REGIME_MISMATCH: ")


def test_a_cold_cell_whose_samples_took_less_time_than_their_gaps_fails(tmp_path):
    """The label alone is no proof: 30 samples need at least 30 gaps of 2 s (job 647: 35 VDF
    samples in 2.7-7.3 s)."""
    cells = {k: synthetic() for k in ALL}
    cells["legit-1-idle"]["vdf"]["after"]["t"] = cells["legit-1-idle"]["vdf"]["before"]["t"] + 7.3
    del cells["legit-1-loaded"]["equix"]["before"]["t"]
    cells["legit-1-idle_after"]["clock_regime"]["gap_s"] = 1.0
    code, result = analyze(tmp_path, cells)
    assert code == 1 and result["clock_regime"]["problems"] == {
        "idle/legit-1": ["vdf: 30 samples in 7.3 s, less than their 30 gaps of 2 s"],
        "loaded/legit-1": ["equix: no times around its samples, so its gaps are not shown"],
        "idle_after/legit-1": ["a gap of 1.0 s, not 2 s"]}
    assert result["fail_reasons"] == [
        "CALCHECK_REGIME_MISMATCH: not measured in the campaign's clock regime (cold): "
        "idle/legit-1, loaded/legit-1, idle_after/legit-1 "
        "(calcheck_result.json clock_regime.problems)"]


def test_the_warmup_samples_count_among_the_gaps():
    data = synthetic(n=30)
    data["vdf"]["warmup_rows"] = [{"eval_s": 0.1, "verified": True}] * 5      # 35 gaps: 70 s
    data["vdf"]["after"]["t"] = data["vdf"]["before"]["t"] + 69.0
    assert cc.cell_regime_problems(data, ("vdf",), "cold", 2.0) == [
        "vdf: 35 samples in 69.0 s, less than their 35 gaps of 2 s"]
    data["vdf"]["after"]["t"] = data["vdf"]["before"]["t"] + 70.5
    assert cc.cell_regime_problems(data, ("vdf",), "cold", 2.0) == []


def test_the_expected_regime_is_the_campaign_manifests(tmp_path, monkeypatch):
    """A campaign pinned to another regime: the same cold cells are then the mismatch."""
    campaign = cc._campaign()
    campaign["pinned"]["clock_regime"] = {"value": "steady"}
    monkeypatch.setattr(cc, "_campaign", lambda: campaign)
    code, result = analyze(tmp_path, {k: synthetic() for k in ALL})
    assert code == 1 and result["clock_regime"]["expected"] == "steady"
    assert len(result["clock_regime"]["problems"]) == 9
    assert result["clock_regime"]["problems"]["idle/legit-1"] == [
        "measured in the regime 'cold', not 'steady'"]


def test_a_reference_measured_in_another_regime_fails_the_check(tmp_path, monkeypatch):
    _live_campaign(monkeypatch)
    monkeypatch.setattr(cc, "in_node_regime",
                        lambda path: "steady" if "e8probe" in str(path) else "cold")
    refs = cc.references()
    cells = {}
    for k in ALL:
        data = _without_hashcash(synthetic())
        for row, j in zip(data["vdf"]["rows"], [1 + 0.002 * ((i % 5) - 2) for i in range(30)]):
            row["eval_s"] = refs["vdf_eval_mean_s"] * j
        data["vdf"]["t"] = refs["vdf_base_t"]
        for row, j in zip(data["equix"]["rows"], [1 + 0.002 * ((i % 5) - 2) for i in range(30)]):
            row["sol_per_s"] = refs["equix_r_sol_probe_mean_per_s"] * j
        cells[k] = data
    code, result = analyze(tmp_path, cells)
    assert result["gate"] == "PASS" and code == 1
    assert list(result["clock_regime"]["problems"]) == ["reference/equix"]
    assert "shows 'steady', not 'cold'" in result["clock_regime"]["problems"]["reference/equix"][0]
    assert result["fail_reasons"][0].startswith("CALCHECK_REGIME_MISMATCH: ")
    monkeypatch.setattr(cc, "in_node_regime", lambda path: "cold")
    code, result = analyze(tmp_path, cells)
    assert code == 0 and result["overall"] == "PASS" and result["clock_regime"]["pass"]


def test_an_in_node_records_regime(tmp_path):
    def record(*entries):
        path = tmp_path / "in-node.json"
        path.write_text(json.dumps({"steady_warmup": {"entries": list(entries)}}))
        return path
    cold = {"schema": "seed-cold-gap/1", "regime": "cold"}
    steady = {"schema": "seed-steady-warmup/1"}                  # before stage 8: no regime key
    assert cc.in_node_regime(record(cold, cold)) == "cold"
    assert cc.in_node_regime(record(steady)) == "steady"
    assert cc.in_node_regime(record()) is None
    assert cc.in_node_regime(record(cold, steady)) == "mixed regimes (cold, steady)"
    assert cc.in_node_regime(tmp_path / "absent.json").startswith("unreadable in-node record")
    (tmp_path / "in-node.json").write_text("{}")
    assert cc.in_node_regime(tmp_path / "in-node.json") is None


def test_the_vdf_sample_follows_its_gap(monkeypatch):
    """The gap, then the fresh input and the timed evaluation, for every sample (warm-up
    samples included), as calibrate_pow_vs_vdf takes it; each row records the gap."""
    pytest.importorskip("gmpy2")
    from experiments.scripts.pow_equix import calibrate_pow_vs_vdf as cal
    events = []
    real = cal.vdf_sample
    monkeypatch.setattr(cc._steady_warmup(), "sample_gap", lambda: events.append("gap") or 2.0)
    monkeypatch.setattr(cal, "vdf_sample",
                        lambda *a: events.append("sample") or real(*a))
    rows = cc.measure_vdf(3, 16)
    assert events == ["gap", "sample"] * 3
    assert [r["gap_s"] for r in rows] == [2.0] * 3 and all(r["verified"] for r in rows)


def test_without_the_warmup_variable_a_direct_call_takes_no_gap(monkeypatch):
    """steady_warmup.sample_gap does nothing without SEED_STEADY_WARMUP: only ``measure``,
    which sets it, measures in a regime."""
    pytest.importorskip("gmpy2")
    sw = cc._steady_warmup()
    monkeypatch.delenv(sw.ENV, raising=False)
    assert cc.measure_vdf(1, 16)[0]["gap_s"] == 0.0


def _stub_measure(monkeypatch, calls):
    monkeypatch.setattr(cc, "_pin", lambda core: [core])
    monkeypatch.setattr(cc, "load_records", lambda: {"equix": {"calibration_id": "e"}})
    sw = cc._steady_warmup()

    def vdf(n, t, core=None):
        calls.append(("vdf", os.environ.get(sw.ENV), sw.sample_gap(sleep=lambda s: None)))
        return [{"index": i, "eval_s": 0.1, "proof_s": 0.05, "verified": True}
                for i in range(n)]

    def equix(n, core=None):
        calls.append(("equix", os.environ.get(sw.ENV), sw.sample_gap(sleep=lambda s: None)))
        return [{"index": i, "sol_per_s": 1.0} for i in range(n)], {}
    monkeypatch.setattr(cc, "measure_vdf", vdf)
    monkeypatch.setattr(cc, "measure_equix", equix)


def _measure(tmp_path):
    out = tmp_path / "legit-1-idle-core3.json"
    code = cc.main(["measure", "--node", "legit-1", "--condition", "idle", "--core", "3",
                    "--samples", "2", "--warmup", "1", "--out", str(out)])
    return code, out


@pytest.mark.parametrize("env,regime,gap", [(None, "cold", 2.0), ("cold", "cold", 2.0),
                                            ("steady", "steady", 0.0)])
def test_measure_runs_in_the_regime_and_records_it(tmp_path, monkeypatch, env, regime, gap):
    """SEED_CLOCK_REGIME, default cold. For each quantity: the host clock, then the regime's
    warm-up, then the samples, whose tools' sample_gap is live (SEED_STEADY_WARMUP names the
    cell's evidence file) and takes the gap in the cold regime only, then the host clock
    again (owner, 2026-11-12)."""
    _live_campaign(monkeypatch)
    sw = cc._steady_warmup()
    monkeypatch.delenv(sw.ENV, raising=False)
    if env is None:
        monkeypatch.delenv(sw.REGIME_ENV, raising=False)
    else:
        monkeypatch.setenv(sw.REGIME_ENV, env)
    calls = _no_clock_waits(monkeypatch)
    _stub_measure(monkeypatch, calls)
    code, out = _measure(tmp_path)
    evidence = f"{out}.warmup.jsonl"
    assert code == 0
    assert calls == [
        ("host_clock", 3), ("warm_up", "calcheck legit-1 idle vdf", [3], regime, evidence),
        ("vdf", evidence, gap), ("host_clock_after", 3, "legit-1 idle vdf"),
        ("host_clock", 3), ("warm_up", "calcheck legit-1 idle equix", [3], regime, evidence),
        ("equix", evidence, gap), ("host_clock_after", 3, "legit-1 idle equix")]
    data = json.loads(out.read_text())
    assert data["clock_regime"] == {"regime": regime, "gap_s": gap, "regime_env": env,
                                    "warmup_evidence": out.name + ".warmup.jsonl"}
    for q in ("vdf", "equix"):
        assert data[q]["host_clock"]["state"] == "stable"
        assert data[q]["host_clock_after"]["state"] == "stable"
        assert data[q]["regime_warmup"] == {"regime": regime, "passed": True}
    assert sw.ENV not in os.environ          # the variable was this cell's only


def test_measure_refuses_an_unknown_regime(tmp_path, monkeypatch):
    sw = cc._steady_warmup()
    monkeypatch.setenv(sw.REGIME_ENV, "warm")
    calls = _no_clock_waits(monkeypatch)
    _stub_measure(monkeypatch, calls)
    with pytest.raises(SystemExit, match="SEED_CLOCK_REGIME='warm'"):
        _measure(tmp_path)
    assert calls == [] and not list(tmp_path.iterdir())


# --- the host clock (owner, 2026-11-11) -----------------------------------------------------
# "Before the timed samples, check that the host clock is stable. If it is in the slow state,
# wait and re-check before you measure." The L40's slow state: busy cpus at about 1400-1600 MHz,
# under their 2100 MHz base (bogomips 4200), instead of 4000 MHz.

class _Clock:
    """A monotonic clock that moves ``step`` seconds per reading."""
    def __init__(self, step=0.01):
        self.t, self.step = 0.0, step

    def __call__(self):
        self.t += self.step
        return self.t


@pytest.mark.parametrize("busy,state", [(4000.0, "stable"), (2100.0, "stable"),
                                        (1890.0, "stable"), (1889.0, "slow"), (1600.0, "slow"),
                                        (1399.0, "slow")])
def test_the_probe_calls_a_busy_cpu_under_ninety_percent_of_its_base_slow(busy, state):
    p = cc.host_clock_probe(10, clock=_Clock(), mhz=lambda core: busy, base=lambda core: 2100.0)
    assert p["state"] == state and p["busy_mhz"] == busy and p["base_mhz"] == 2100.0
    assert p["threshold_mhz"] == pytest.approx(1890.0) and p["core"] == 10
    assert len(p["samples"]) == 21 and p["samples"][-1]["t"] >= cc.HOST_CLOCK_PROBE_S


def test_the_probe_judges_the_last_second_only():
    """A ramp (job 647: 2100 MHz, then 4000) is no slow state, and a clock that falls back in
    the last second is."""
    clock = _Clock()
    up = cc.host_clock_probe(10, clock=clock, base=lambda core: 2100.0,
                             mhz=lambda core: 800.0 if clock.t < 3.9 else 4000.0)
    assert up["state"] == "stable" and up["busy_mhz"] == 4000.0
    clock = _Clock()
    down = cc.host_clock_probe(10, clock=clock, base=lambda core: 2100.0,
                               mhz=lambda core: 4000.0 if clock.t < 3.9 else 1500.0)
    assert down["state"] == "slow" and down["busy_mhz"] == 1500.0


@pytest.mark.parametrize("mhz,base", [(None, 2100.0), (4000.0, None)])
def test_a_probe_without_a_reading_is_unavailable_never_stable(mhz, base):
    p = cc.host_clock_probe(10, clock=_Clock(), mhz=lambda core: mhz, base=lambda core: base)
    assert p["state"] == "unavailable" and p["busy_mhz"] is None


def test_the_base_frequency_is_half_the_bogomips(tmp_path, monkeypatch):
    text = ("processor\t: 0\ncpu MHz\t\t: 800.000\nbogomips\t: 4200.00\n\n"
            "processor\t: 1\ncpu MHz\t\t: 4000.000\nbogomips\t: 4201.00\n")
    path = tmp_path / "cpuinfo"
    path.write_text(text)
    real = open
    monkeypatch.setattr("builtins.open", lambda name, *a, **k: real(
        path if name == "/proc/cpuinfo" else name, *a, **k))
    assert cc._core_base_mhz(0) == 2100.0 and cc._core_base_mhz(1) == 2100.5
    assert cc._core_base_mhz(2) is None and cc._core_mhz(1) == 4000.0


def _probes(*states):
    left = list(states)

    def probe(core):
        state = left.pop(0)
        return {"core": core, "state": state, "base_mhz": 2100.0, "threshold_mhz": 1890.0,
                "busy_mhz": 1500.0 if state == "slow" else 4000.0, "samples": []}
    return probe, left


def test_a_stable_clock_is_measured_at_once():
    slept = []
    probe, left = _probes("stable")
    out = cc.host_clock_wait(10, probe=probe, sleep=slept.append, clock=_Clock())
    assert out["state"] == "stable" and len(out["probes"]) == 1 and slept == [] and left == []
    assert out["constants"] == {
        "probe_s": 5.0, "window_s": 1.0, "sample_s": 0.25, "slow_fraction": 0.9,
        "recheck_s": 60.0, "max_wait_s": 600.0,
        "source": "/proc/cpuinfo cpu MHz; base = bogomips / 2"}


def test_a_slow_clock_is_waited_for_and_probed_again(capsys):
    clock, slept = _Clock(), []

    def sleep(seconds):
        slept.append(seconds)
        clock.t += seconds
    probe, left = _probes("slow", "slow", "stable")
    out = cc.host_clock_wait(10, probe=probe, sleep=sleep, clock=clock)
    assert out["state"] == "stable" and slept == [60.0, 60.0] and left == []
    assert [p["state"] for p in out["probes"]] == ["slow", "slow", "stable"]
    assert out["waited_s"] >= 120.0 and all(p["utc"] for p in out["probes"])
    assert "host clock slow on cpu 10: busy at 1500 MHz, under 1890 MHz" in capsys.readouterr().err


def test_a_clock_that_stays_slow_ends_the_measurement_by_name():
    clock, slept = _Clock(), []

    def sleep(seconds):
        slept.append(seconds)
        clock.t += seconds
    probe, _left = _probes(*["slow"] * 50)
    with pytest.raises(SystemExit) as info:
        cc.host_clock_wait(10, probe=probe, sleep=sleep, clock=clock)
    text = str(info.value)
    assert text.startswith("CALCHECK_HOST_CLOCK_SLOW: cpu 10 busy at 1500 MHz, under 1890 MHz")
    assert "nothing was measured" in text
    assert sum(slept) <= cc.HOST_CLOCK_MAX_WAIT_S and len(slept) == 9


def test_an_unavailable_reading_is_recorded_and_does_not_wait():
    slept = []
    probe, _left = _probes("unavailable")
    out = cc.host_clock_wait(10, probe=probe, sleep=slept.append, clock=_Clock())
    assert out["state"] == "unavailable" and slept == []


def test_nothing_is_measured_while_the_host_clock_is_slow(tmp_path, monkeypatch):
    """``measure`` on a host that stays slow: no sample, no raw cell, exit by name (the agent
    relays it, the orchestration ends, the driver writes CALCHECK_FAIL)."""
    calls = _no_clock_waits(monkeypatch)
    _stub_measure(monkeypatch, calls)

    def slow(core):
        raise SystemExit("CALCHECK_HOST_CLOCK_SLOW: cpu 3 busy at 1500 MHz")
    monkeypatch.setattr(cc, "host_clock_wait", slow)
    with pytest.raises(SystemExit, match="CALCHECK_HOST_CLOCK_SLOW"):
        _measure(tmp_path)
    assert calls == [] and not (tmp_path / "legit-1-idle-core3.json").exists()
    assert cc._steady_warmup().ENV not in os.environ


def test_the_result_reports_each_cells_host_clock(tmp_path):
    cells = {k: synthetic() for k in ALL}
    for q in ("vdf", "hashcash", "equix"):
        cells["legit-1-idle"][q]["host_clock"] = {
            "state": "stable", "waited_s": 61.2, "probes": [
                {"state": "slow", "busy_mhz": 1500.0, "threshold_mhz": 1890.0},
                {"state": "stable", "busy_mhz": 2099.0, "threshold_mhz": 1890.0}]}
    cells["legit-1-idle"]["equix"]["rows"][7]["mhz_after"] = 4000.0
    cells["legit-1-idle"]["equix"]["rows"][8]["mhz_after"] = 2030.0
    code, result = analyze(tmp_path, cells)
    assert code == 0 and result["overall"] == "PASS"
    assert result["cells"]["idle/legit-1"]["host_clock"]["equix"] == {
        "state": "stable", "waited_s": 61.2, "probes": 2, "busy_mhz": 2099.0,
        "after_state": "stable", "after_busy_mhz": 2100.0, "sample_readings": 35,
        "sample_threshold_mhz": 1890.0, "sample_min_mhz": 2030.0,
        "sample_min_window_median_mhz": 2100.0}
    assert result["cells"]["idle/attacker-1"]["host_clock"]["vdf"] == {
        "state": "stable", "waited_s": 0.0, "probes": 1, "busy_mhz": 2100.0,
        "after_state": "stable", "after_busy_mhz": 2100.0}
    assert result["host_clock"] == {
        "pass": True, "problems": {}, "constants": cc.HOST_CLOCK_CONSTANTS,
        "sample_window": 5, "sample_judged": ["equix"]}
    summary = (tmp_path / "out" / "calcheck_summary.md").read_text()
    assert "Host clock: every quantity of every measured cell has a stable probe before and " \
           "after its samples" in summary


# --- owner, 2026-11-12: "Never accept values measured in the slow state" ---------------------

def _clock_failure(tmp_path, edit, capsys=None):
    """The analysis of cells at their references (a PASS) after ``edit(cells)``."""
    cells = {k: synthetic() for k in ALL}
    edit(cells)
    code, result = analyze(tmp_path, cells)
    return code, result


@pytest.mark.parametrize("state", ["unavailable", "slow", None])
@pytest.mark.parametrize("which,when", [("host_clock", "before"), ("host_clock_after", "after")])
def test_a_probe_that_is_not_stable_fails_the_check(tmp_path, state, which, when):
    """Every quantity needs a stable probe before and after its samples: "unavailable" is no
    evidence, and a cell without the probe (state None) has none either."""
    def edit(cells):
        cells["attacker-1-loaded"]["vdf"][which] = stable_clock(state=state)
        if state is None:
            del cells["attacker-1-loaded"]["vdf"][which]
    code, result = _clock_failure(tmp_path, edit)
    assert code == 1 and result["overall"] == "FAIL" and result["gate"] == "PASS"
    assert result["fail_reasons"] == [
        "CALCHECK_HOST_CLOCK_FAILED: the host clock is not shown stable before, during and "
        "after the samples of: loaded/attacker-1 (calcheck_result.json host_clock.problems)"]
    assert result["host_clock"]["pass"] is False
    assert result["host_clock"]["problems"] == {"loaded/attacker-1": [
        f"vdf: the probe {when} the samples says {state!r}, not 'stable'"]}
    # every measured value is still reported as measured
    assert result["cells"]["loaded/attacker-1"]["vdf"]["pass"] is True


def test_a_window_of_slow_equix_samples_fails_the_check(tmp_path, capsys):
    """The median of every 5 consecutive per-sample readings, warm-up samples included, is at
    least the probe's threshold: three slow samples in a row make one window's median slow."""
    def edit(cells):
        for i in (11, 12, 13):
            cells["legit-1-idle"]["equix"]["rows"][i]["mhz_after"] = 1520.0
    code, result = _clock_failure(tmp_path, edit)
    assert code == 1 and result["overall"] == "FAIL"
    assert result["host_clock"]["problems"] == {"idle/legit-1": [
        "equix: the median cpu MHz after samples 14..18 (warm-up included) is 1520, under "
        "1890: samples in the slow state"]}
    assert result["cells"]["idle/legit-1"]["host_clock"]["equix"][
        "sample_min_window_median_mhz"] == 1520.0
    assert "[calcheck] host clock: FAILED, so the check fails (CALCHECK_HOST_CLOCK_FAILED): " \
           "idle/legit-1: equix: the median cpu MHz after samples 14..18" in capsys.readouterr().out
    assert "Host clock: FAILED, so the check fails (CALCHECK_HOST_CLOCK_FAILED)" in (
        tmp_path / "out" / "calcheck_summary.md").read_text()


def test_slow_warmup_samples_fail_the_check_too(tmp_path):
    def edit(cells):
        cells["vdf-server-idle_after"]["equix"]["warmup_rows"] = [
            {"sol_per_s": 130.0, "mhz_after": 1500.0}] * 5
    code, result = _clock_failure(tmp_path, edit)
    assert code == 1 and list(result["host_clock"]["problems"]) == ["idle_after/vdf-server"]


def test_two_low_readings_in_a_window_are_not_a_slow_window(tmp_path):
    """The probe's own statistic: a median of 5 readings. One or two readings under the
    threshold (the cpu's wake-up, a reading across a tick) do not make it slow."""
    def edit(cells):
        for i in (4, 6):
            cells["legit-1-idle"]["equix"]["rows"][i]["mhz_after"] = 1700.0
    code, result = _clock_failure(tmp_path, edit)
    assert code == 0 and result["overall"] == "PASS" and result["host_clock"]["pass"] is True
    assert result["cells"]["idle/legit-1"]["host_clock"]["equix"]["sample_min_mhz"] == 1700.0


@pytest.mark.parametrize("value", [None, "2100", True])
def test_an_equix_sample_without_a_reading_fails_the_check(tmp_path, value):
    def edit(cells):
        cells["legit-1-loaded"]["equix"]["rows"][3]["mhz_after"] = value
        del cells["legit-1-loaded"]["equix"]["rows"][4]["mhz_after"]
    code, result = _clock_failure(tmp_path, edit)
    assert code == 1 and result["host_clock"]["problems"] == {"loaded/legit-1": [
        "equix: 2 of 35 samples have no cpu MHz reading after the sample"]}


def test_a_vdf_samples_reading_is_recorded_and_not_judged(tmp_path):
    """A VDF sample ends inside the cpu's wake-up ramp from the idle gap: its reading says
    nothing about the slow state, so only the two probes bracket the quantity."""
    assert cc.HOST_CLOCK_SAMPLE_JUDGED == ("equix",) and cc.HOST_CLOCK_SAMPLE_WINDOW == 5

    def edit(cells):
        for row in cells["legit-1-idle"]["vdf"]["rows"]:
            row["mhz_after"] = 1600.0
    code, result = _clock_failure(tmp_path, edit)
    assert code == 0 and result["host_clock"]["pass"] is True


def test_the_probe_after_the_samples_ends_a_slow_cell_by_name(tmp_path, monkeypatch):
    """``measure`` when the clock is slow right after a quantity's samples: exit by name, no
    raw cell (the agent relays it, the orchestration ends, the driver writes CALCHECK_FAIL)."""
    probe, _left = _probes("slow")
    with pytest.raises(SystemExit) as info:
        cc.host_clock_after(10, "legit-1 idle equix", probe=probe)
    text = str(info.value)
    assert text.startswith("CALCHECK_HOST_CLOCK_SLOW: cpu 10 busy at 1500 MHz, under 1890 MHz")
    assert "right after the samples of legit-1 idle equix" in text and "discarded" in text
    for state in ("stable", "unavailable"):
        probe, _left = _probes(state)
        out = cc.host_clock_after(10, probe=probe)
        assert out["state"] == state and len(out["probes"]) == 1 and out["probes"][0]["utc"]
        assert out["constants"] == cc.HOST_CLOCK_CONSTANTS
    calls = _no_clock_waits(monkeypatch)
    _stub_measure(monkeypatch, calls)

    def slow(core, what=""):
        raise SystemExit(f"CALCHECK_HOST_CLOCK_SLOW: cpu {core} busy at 1500 MHz")
    monkeypatch.setattr(cc, "host_clock_after", slow)
    with pytest.raises(SystemExit, match="CALCHECK_HOST_CLOCK_SLOW"):
        _measure(tmp_path)
    assert [c[0] for c in calls] == ["host_clock", "warm_up", "vdf"]
    assert not (tmp_path / "legit-1-idle-core3.json").exists()
    assert cc._steady_warmup().ENV not in os.environ


def test_every_sample_row_records_its_time_and_the_cpus_clock(monkeypatch):
    """After the sample, outside its timed region: the row's utc and the pinned cpu's "cpu
    MHz" (VDF: after the verification; Equi-X: where the record's sampling function hands the
    finished sample to its writer, with the sample's wall time)."""
    pytest.importorskip("gmpy2")
    monkeypatch.setattr(cc, "_core_mhz", lambda core: 2000.0 + core)
    rows = cc.measure_vdf(2, 16, core=7)
    assert [r["mhz_after"] for r in rows] == [2007.0, 2007.0] and all(r["utc"] for r in rows)
    assert cc.measure_vdf(1, 16)[0]["mhz_after"] is None
    try:
        rows, extra = cc.measure_equix(2, core=8)
    except Exception as exc:                 # no Equi-X library on this host
        pytest.skip(f"measure_equix cannot run here: {exc}")
    assert [r["mhz_after"] for r in rows] == [2008.0, 2008.0]
    assert all(r["utc"] and r["wall_s"] > 0 for r in rows)
    assert [r["index"] for r in rows] == [0, 1] and extra["native_solves"] == 400
