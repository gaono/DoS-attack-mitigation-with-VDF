"""experiments/seed/run_comparison.sh, run end to end against fakes: no Docker, no sudo.

- ``docker``: a fake on PATH that answers ``compose build/up/ps/down`` and ``inspect``;
  ``compose up -d`` starts a node simulator that writes the node facts and the client
  exit files, then waits on the server stop FIFO and writes TERMINATION and the exit.
- ``sudo``: a fake that records its arguments and exits $FAKE_SUDO_EXIT.
- SEED_PYTHON: renders the real topology with the stub seedemu (seed_render.py) into a
  scratch checkout and writes a SEED-shaped docker-compose.yml.
- the cgroup monitor reads a fake cgroup tree (CGROUP_ROOT); VALIDATOR is a stand-in.

Every call to the fakes is logged, so the tests can check the driver's privileged and
destructive operations: sudo only as decision D-8 states it, no docker exec, no
docker stats, no network prune, <repo>/logs untouched.
"""

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import textwrap

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
DRIVER = SEED_DIR / "run_comparison.sh"
sys.path.insert(0, str(HERE))

from seed_comparison_root import CAMPAIGN_REL, make_root  # noqa: E402
from fake_sysfs import build_sysfs, one_thread_per_core, smt_interleaved  # noqa: E402
import calibration_fixture  # noqa: E402

sys.path.insert(0, str(SEED_DIR / "lib"))
import cpu_topology  # noqa: E402


def run_manifests(root):
    """Every run_manifest.txt under the checkout's experiments/, except the scratch
    calibration check bind_calibration put there."""
    return [p for p in (root / "experiments").rglob("run_manifest.txt")
            if calibration_fixture.CALCHECK_REL not in str(p.relative_to(root))]


def bind_calibration(root, topo_root, **kw):
    """O-11/O-12, F-02: a scratch calibration set for the rig host's topology and this host
    in ``root`` (records carrying both, their frozen rows, the campaign manifest pinning
    them), committed so the render sees a clean tree; then a passing calibration check of
    that commit (its HEAD), unless a calcheck option says otherwise."""
    check_kw = {k: kw.pop(k) for k in list(kw) if k in calibration_fixture.CALCHECK_KEYS}
    cal = calibration_fixture.build(root, cpu_topology.read_topology(str(topo_root)),
                                    calcheck=False, **kw)
    for args in (["add", "-A"], ["commit", "-q", "--allow-empty", "-m", "calibration set"]):
        subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t",
                        "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()
    check_kw.setdefault("git_head", head)
    return calibration_fixture.write_calcheck(root, cal, **check_kw)

CONTAINERS = {
    "rs_ix_ix100": "as100rs-ix100-10.100.0.100",
    "hnode_150_vdf-server": "as150h-vdf-server-10.150.0.100",
    "brdnode_150_router0": "as150brd-router0-10.150.0.254",
    "hnode_151_legit-1": "as151h-legit-1-10.151.0.101",
    "brdnode_151_router0": "as151brd-router0-10.151.0.254",
    "hnode_152_attacker-1": "as152h-attacker-1-10.152.0.101",
    "brdnode_152_router0": "as152brd-router0-10.152.0.254",
}


def cid(name):
    return hashlib.sha256(name.encode()).hexdigest()


COMPOSE = "services:\n" + "".join(
    f"    {svc}:\n        build: ./{svc}\n        container_name: {name}\n"
    for svc, name in CONTAINERS.items())

FAKE_SEED_PYTHON = f"""\
#!{sys.executable}
import json, os, pathlib, sys
sys.path[:0] = [{str(HERE)!r}, {str(SEED_DIR / 'lib')!r}]
if os.environ.get("FAKE_RENDER_LOG"):
    with open(os.environ["FAKE_RENDER_LOG"], "a") as fh:
        fh.write(json.dumps({{"PROJECT_DIR": os.environ.get("PROJECT_DIR"),
                             "cwd": os.getcwd(), "argv": sys.argv[1:]}}) + "\\n")
import seed_render
root = pathlib.Path(os.getcwd())
env = {{k: v for k, v in os.environ.items() if k != "PATH"}}
seed_render.render(pathlib.Path({str(SEED_DIR)!r}) / "topologies" / "vdf_seed_attack.py", root, env,
                   project_dir=None)
(root / "output" / "docker-compose.yml").write_text(seed_render.compose_text())
"""

FAKE_DOCKER = f"""\
#!{sys.executable}
import json, os, pathlib, re, subprocess, sys
state = pathlib.Path(os.environ["FAKE_STATE"])
with open(os.environ["FAKE_LOG"], "a") as fh:
    fh.write(json.dumps(sys.argv[1:]) + "\\n")
# the containers of the rendered compose file: the driver runs compose in output/ and
# inspect (its own and the monitor's) in the checkout
composes = [p for p in (pathlib.Path.cwd() / "docker-compose.yml",
                        pathlib.Path.cwd() / "output" / "docker-compose.yml") if p.exists()]
names = sorted(re.findall(r"container_name: (\\S+)", composes[0].read_text())) \\
    if composes else []
up = state.exists() and state.read_text() == "up"
a = sys.argv[1:]
if a[:1] == ["compose"]:
    if "up" in a:
        state.write_text("up")
        subprocess.Popen([{sys.executable!r}, os.environ["FAKE_SIMULATOR"],
                          str(pathlib.Path.cwd() / ".scenario")], start_new_session=True)
    elif "down" in a:
        state.write_text("down")
    elif "ps" in a and up:
        import hashlib
        fmt = "--format" in a
        for n in names:
            print(n if fmt else hashlib.sha256(n.encode()).hexdigest()[:12])
    sys.exit(0)
if a[:1] == ["inspect"]:
    import hashlib
    n = a[-1]
    if n not in names:
        sys.exit(1)
    i = hashlib.sha256(n.encode()).hexdigest()
    print(i if a[2] == "{{{{.Id}}}}" else f"{{i}}|sha256:{{'e' * 64}}")
    sys.exit(0)
sys.exit(1)
"""

SIMULATOR = textwrap.dedent("""\
    import json, os, pathlib, signal, sys, time
    signal.alarm(120)  # never outlive a test, even when the driver never stops the server
    scenario = pathlib.Path(sys.argv[1]).read_text().splitlines()
    run = pathlib.Path(sys.argv[1]).parent.parent / scenario[3]
    manifest = dict(l.split("=", 1) for l in (run / "run_manifest.txt").read_text().splitlines()
                    if "=" in l)
    hosts = [k[len("host."):-len(".role")] for k in manifest
             if k.startswith("host.") and k.endswith(".role")]
    for host in hosts:
        (run / "nodes" / f"{host}.json").write_text(json.dumps(
            {"node": host, "pycryptodome": "3.22.0", "python": "3.12.3"}))
    time.sleep(0.5)
    edit = os.environ.get("FAKE_EDIT_TRACKED")       # CAL-5: a tracked file edited mid-run
    if edit:
        with open(pathlib.Path(sys.argv[1]).parent.parent / edit, "a") as fh:
            fh.write("# edited during the run\\n")
    hang = os.environ.get("FAKE_HANG_CLIENT")
    for c in manifest["expected_clients"].split(","):
        if c != hang:
            (run / "ctrl" / f"{c}.exit").write_text("0\\n")
    with open(run / "ctrl" / "server.stop") as fh:
        fh.read()
    (run / "server.log").write_text(
        "[*] TERMINATION reason=signal target_reached=False completed=9 expected=none "
        "drained=0/0 output=complete failure=none exit=0\\n")
    (run / "ctrl" / "server.exit").write_text("0\\n")
""")

FAKE_SUDO = """\
#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_SUDO_LOG"
exit "${FAKE_SUDO_EXIT:-0}"
"""

FAKE_VALIDATOR = f"""\
#!{sys.executable}
import json, os, sys
if os.environ.get("FAKE_VALIDATOR_LOG"):
    with open(os.environ["FAKE_VALIDATOR_LOG"], "a") as fh:
        fh.write(json.dumps(sys.argv[1:]) + "\\n")
print(json.dumps({{"structured_status": "RUN_VALID", "run_dir": sys.argv[1]}}))
"""


# The results layout helper the driver sources and the render loads, copied by path (a file
# not yet staged is invisible to git ls-files).
RESULTS_LAYOUT_FILES = ("scripts/lib/results_layout.py", "scripts/lib/results_layout.sh")
# D5: the calibration binding builds its foundation scope from src.pow.backends (the anchor
# rules' source), so a checkout that runs the driver carries that package as well
BINDING_FILES = ("src/pow/__init__.py", "src/pow/backends/__init__.py",
                 "src/pow/backends/base.py")


def tracked_seed_files():
    """The driver and its tools, copied into every scratch checkout: the driver refuses a
    PROJECT_DIR other than its own checkout (O-15), so each checkout runs its own copy."""
    out = subprocess.run(["git", "-C", str(PROJECT_ROOT), "ls-files", "experiments/seed"],
                         check=True, capture_output=True, text=True).stdout.split()
    return tuple(f for f in out if f.endswith((".py", ".sh", ".json")) and f != CAMPAIGN_REL) \
        + RESULTS_LAYOUT_FILES + BINDING_FILES


@pytest.fixture
def rig(tmp_path):
    root = make_root(tmp_path, extra=tracked_seed_files())
    assert (root / "experiments" / "seed" / "run_comparison.sh").is_file()
    (root / "logs").mkdir()
    (root / "logs" / "kept.log").write_text("untouched\n")
    os.utime(root / "logs" / "kept.log", (1_700_000_000, 1_700_000_000))
    os.utime(root / "logs", (1_700_000_000, 1_700_000_000))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, text in (("docker", FAKE_DOCKER), ("sudo", FAKE_SUDO),
                       ("seed-python", FAKE_SEED_PYTHON), ("validator", FAKE_VALIDATOR)):
        (bindir / name).write_text(text)
        (bindir / name).chmod(0o755)
    (tmp_path / "simulator.py").write_text(SIMULATOR)
    cg = tmp_path / "cg"
    for name in CONTAINERS.values():
        d = cg / "system.slice" / f"docker-{cid(name)}.scope"
        d.mkdir(parents=True)
        (d / "cpu.stat").write_text("usage_usec 10\nuser_usec 5\nsystem_usec 5\nnr_throttled 0\n")
        (d / "memory.current").write_text("4096\n")
        (d / "memory.peak").write_text("8192\n")
        (d / "memory.stat").write_text("anon 1\nfile 2\n")
        (d / "pids.current").write_text("1\n")
    # F-21: the driver checks the CPU topology before anything starts; a fake host with one
    # thread per core, so the test never depends on (or asserts about) the real /sys.
    topo = build_sysfs(tmp_path / "topo", one_thread_per_core(6))
    cal = bind_calibration(root, topo)
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", PROJECT_DIR=str(root),
               CPU_TOPOLOGY_ROOT=str(topo), CALCHECK_RUN=cal["calcheck_rel"],
               SEED_PYTHON=str(bindir / "seed-python"), HOST_PYTHON=sys.executable,
               VALIDATOR=str(bindir / "validator"), CGROUP_ROOT=str(cg),
               FAKE_STATE=str(tmp_path / "state"), FAKE_LOG=str(tmp_path / "docker.log"),
               FAKE_SUDO_LOG=str(tmp_path / "sudo.log"),
               FAKE_SIMULATOR=str(tmp_path / "simulator.py"),
               FAKE_RENDER_LOG=str(tmp_path / "render.log"),
               # the host class of every run here (determinism: never the test host's GPU)
               RESULTS_HOST_CLASS="exp-pc",
               # the campaign manifest's pinned counts and monitor interval (F-01)
               ARM="vdf", ATTACKER_K="2", LEGIT_COUNT="10", LEGIT_INTERVAL="2",
               ATTACKER_COUNT="400", POLL_SEC="1", MONITOR_INTERVAL="1", STOP_WAIT_SEC="20",
               # OD-13: a campaign-profile run names its batch (the former default label)
               EXPERIMENT="seed-comparison")
    for key in ("RESULTS_CLASS", "RESULTS_CLASS_SOURCE", "RESULTS_CLASS_EVIDENCE"):
        env.pop(key, None)                  # never the caller's class
    yield root, tmp_path, env
    # a simulator still waiting (a failed test) must not keep running on the host's cores
    subprocess.run(["pkill", "-f", str(tmp_path)], check=False)


def driver_of(env):
    """The copy of run_comparison.sh inside the checkout PROJECT_DIR names (never the
    repository's own driver: that would run against this checkout)."""
    driver = pathlib.Path(env["PROJECT_DIR"]) / "experiments" / "seed" / "run_comparison.sh"
    assert driver.is_file(), driver
    return driver


def drive(env, timeout=120):
    return subprocess.run(["bash", str(driver_of(env)), "1"], env=env, capture_output=True,
                          text=True, timeout=timeout)


def docker_calls(tmp_path):
    path = tmp_path / "docker.log"
    return [json.loads(l) for l in path.read_text().splitlines()] if path.exists() else []


def run_dir(root):
    (d,) = (root / "experiments/results/exp-pc/seed-comparison/stateless").iterdir()
    return d


def assert_never_forbidden(tmp_path, root):
    flat = [" ".join(c) for c in docker_calls(tmp_path)]
    assert not any(w in c.split() for c in flat for w in ("exec", "stats", "prune", "rm",
                                                            "kill"))
    assert (root / "logs" / "kept.log").read_text() == "untouched\n"
    assert os.stat(root / "logs").st_mtime == 1_700_000_000
    assert sorted(os.listdir(root / "logs")) == ["kept.log"]


def test_a_full_run_is_valid_and_uses_only_the_allowed_privileged_command(rig):
    root, tmp_path, env = rig
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    rd = run_dir(root)
    assert (rd / "VALID").exists() and not (rd / "VOID").exists()
    assert (tmp_path / "sudo.log").read_text().splitlines() == [
        "-n /usr/sbin/iptables -P FORWARD ACCEPT"]
    verbs = [c[1] for c in docker_calls(tmp_path) if c[0] == "compose" and len(c) > 1]
    assert verbs.index("build") < verbs.index("up") < verbs.index("down")
    assert_never_forbidden(tmp_path, root)
    manifest = (rd / "run_manifest.txt").read_text().splitlines()
    assert "server_exit=0" in manifest and "monitor_core=1" in manifest
    assert "node.vdf-server.pycryptodome=3.22.0" in manifest
    assert f"container.as150h-vdf-server-10.150.0.100.id={cid('as150h-vdf-server-10.150.0.100')}" \
        in manifest
    stats = (rd / "docker-stats.csv").read_text().splitlines()
    assert stats[0].startswith("sample_index,monotonic_ns,timestamp_utc,container,")
    assert {line.split(",")[3] for line in stats[1:]} == set(CONTAINERS.values())
    meta = json.loads((rd / "docker-stats.csv.meta.json").read_text())
    assert meta["affinity"] == [1] and meta["stop_reason"] == "sigterm"
    override = (rd / "docker-compose.override.yml").read_text()
    assert 'cpuset: "2-3"' in override and 'cpuset: "0"' in override
    assert json.loads((rd / "validation.json").read_text())["structured_status"] == "RUN_VALID"


def test_a_refused_sudo_stops_before_anything_starts(rig):
    root, tmp_path, env = rig
    env["FAKE_SUDO_EXIT"] = "1"
    r = drive(env)
    assert r.returncode == 1 and "D-8" in r.stderr
    assert not any(c[:2] in (["compose", "build"], ["compose", "up"])
                   for c in docker_calls(tmp_path))
    assert_never_forbidden(tmp_path, root)


def test_a_client_that_never_exits_voids_the_run_and_still_tears_down(rig):
    root, tmp_path, env = rig
    env.update(FAKE_HANG_CLIENT="attacker-1-w2", MAX_WAIT_SEC="3")
    r = drive(env)
    assert r.returncode == 1
    rd = run_dir(root)
    assert "did not exit within 3s" in (rd / "VOID").read_text()
    assert ["compose", "down", "-t", "30"] in docker_calls(tmp_path)
    assert (rd / "ctrl" / "server.exit").read_text().strip() == "0"   # stopped anyway
    assert_never_forbidden(tmp_path, root)


def read_index(root, experiment, results_class="exp-pc"):
    return json.loads((root / "experiments/results" / results_class / experiment
                       / "runs.json").read_text())


def test_a_pow_run_lives_under_its_server_results_root_and_is_indexed(rig):
    # S-2: the PoW server writes only under experiments/results/pow-<backend>/; OD-12: in
    # the batch's folder there.
    root, tmp_path, env = rig
    env.update(ARM="hashcash", EXPERIMENT="batch-a")
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (rd,) = (root / "experiments/results/pow-hashcash/seed-comparison/batch-a").iterdir()
    assert (rd / "VALID").exists() and (rd / "run_manifest.txt").is_file()
    assert "experiment=batch-a" in (rd / "run_manifest.txt").read_text().splitlines()
    assert not (root / "experiments/results/exp-pc/batch-a/stateless").exists()
    index = read_index(root, "batch-a")
    assert index["experiment"] == "batch-a"
    assert [(e["arm"], e["k"], e["run_idx"], e["run_dir"]) for e in index["runs"]] == [
        ("hashcash", 2, 1, str(rd.relative_to(root)))]
    assert_never_forbidden(tmp_path, root)


def test_every_run_of_a_batch_is_listed_in_the_batch_index(rig):
    root, tmp_path, env = rig
    env["EXPERIMENT"] = "batch-b"
    for idx, (arm, k) in enumerate((("vdf", "1"), ("hashcash", "2")), start=1):
        r = subprocess.run(["bash", str(driver_of(env)), str(idx)], env=dict(env, ARM=arm, ATTACKER_K=k),
                           capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, r.stdout + r.stderr
    runs = read_index(root, "batch-b")["runs"]
    assert [(e["arm"], e["k"], e["run_idx"]) for e in runs] == [("vdf", 1, 1), ("hashcash", 2, 2)]
    assert runs[0]["run_dir"].startswith("experiments/results/exp-pc/batch-b/stateless/")
    assert runs[1]["run_dir"].startswith("experiments/results/pow-hashcash/seed-comparison/")
    for e in runs:
        assert (root / e["run_dir"] / "VALID").exists()
        assert e["run_dir"].endswith(f"_r{e['run_idx']}") and e["run_name"] in e["run_dir"]
    assert_never_forbidden(tmp_path, root)


def test_the_batch_index_records_each_runs_profile_and_class(rig):
    """C7b (E12): the driver passes the run's campaign profile and results class to the batch
    index, for a VDF run and for a PoW run (which lies under its server's root)."""
    root, tmp_path, env = rig
    env["EXPERIMENT"] = "batch-p"
    for idx, arm in enumerate(("vdf", "hashcash"), start=1):
        r = subprocess.run(["bash", str(driver_of(env)), str(idx)], env=dict(env, ARM=arm),
                           capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, r.stdout + r.stderr
    runs = read_index(root, "batch-p")["runs"]
    assert [(e["arm"], e["profile"], e["results_class"]) for e in runs] == [
        ("vdf", "campaign", "exp-pc"), ("hashcash", "campaign", "exp-pc")]


@pytest.mark.parametrize("extra,field", [
    ({"MONITOR_INTERVAL": "0.5"}, "pinned.monitor_interval_s"),
    ({"GROWTH_MODEL": "logistic"}, "pinned.growth_model"),
])
def test_a_value_off_the_campaign_manifest_stops_the_driver_before_anything_starts(
        rig, extra, field):
    root, tmp_path, env = rig
    env.update(extra)
    r = drive(env)
    assert r.returncode == 1 and field in r.stdout + r.stderr
    assert not any(c[:2] in (["compose", "build"], ["compose", "up"])
                   for c in docker_calls(tmp_path))
    assert not (root / "experiments/results/exp-pc/seed-comparison/stateless").exists() \
        or not any((root / "experiments/results/exp-pc/seed-comparison/stateless").iterdir())
    assert_never_forbidden(tmp_path, root)


def assert_nothing_started(root, tmp_path):
    assert not (tmp_path / "sudo.log").exists() and not docker_calls(tmp_path)
    assert not run_manifests(root)
    assert_never_forbidden(tmp_path, root)


def test_an_smt_layout_is_refused_before_sudo(rig):
    root, tmp_path, env = rig
    env.update(ATTACKER_K="4", CPU_TOPOLOGY_ROOT=str(build_sysfs(tmp_path / "smt",
                                                                 smt_interleaved(4))))
    r = drive(env)
    out = r.stdout + r.stderr
    assert r.returncode == 1, out
    for part in ("TOPOLOGY_SHARED_PHYSICAL_CORE", "cpu 4", "package 0 core 0", "siblings 0,4"):
        assert part in out, out
    assert_nothing_started(root, tmp_path)


def test_an_smt_layout_is_refused_before_the_calibration_check(rig):
    root, tmp_path, env = rig
    env.update(CALCHECK="1", ATTACKER_K="4", EXPERIMENT="seed-calcheck-test",
               CPU_TOPOLOGY_ROOT=str(build_sysfs(tmp_path / "smt", smt_interleaved(4))))
    r = drive(env)
    assert r.returncode == 1 and "TOPOLOGY_SHARED_PHYSICAL_CORE" in r.stdout + r.stderr
    assert_nothing_started(root, tmp_path)
    # a calibration check is misc (D-5): not even its experiment directory exists there
    assert not (root / "experiments/results/misc/seed-calcheck-test").exists()


def test_an_unreadable_topology_is_refused_before_sudo(rig):
    root, tmp_path, env = rig
    env["CPU_TOPOLOGY_ROOT"] = str(tmp_path / "nothing")
    r = drive(env)
    assert r.returncode == 1 and "TOPOLOGY_UNREADABLE" in r.stdout + r.stderr
    assert_nothing_started(root, tmp_path)


def test_a_run_records_its_topology_snapshot_and_policy(rig):
    root, tmp_path, env = rig
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    rd = run_dir(root)
    snap = json.loads((rd / "topology.json").read_text())
    lines = (rd / "run_manifest.txt").read_text().splitlines()
    m = dict(line.split("=", 1) for line in lines if "=" in line)
    assert m["topology_sha256"] == hashlib.sha256(json.dumps(
        snap, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert m["topology_root"] == str(tmp_path / "topo")
    assert m["topology_policy"] == "distinct-physical-cores"
    assert m["topology_allow_smt_siblings"] == "False"
    keys = [line.split("=", 1)[0] for line in lines if line.startswith("topology_")]
    assert len(keys) == len(set(keys)) == 8


def test_a_small_k_on_an_smt_host_runs(rig):
    root, tmp_path, env = rig
    smt = build_sysfs(tmp_path / "smt", smt_interleaved(4))
    bind_calibration(root, smt)                 # the calibration of this host's topology
    env.update(ATTACKER_K="2", CPU_TOPOLOGY_ROOT=str(smt))
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr


# --- F-19: no developer path; the driver passes its checkout to the render ---------------

def render_calls(tmp_path):
    p = tmp_path / "render.log"
    return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []


@pytest.mark.parametrize("value", [None, "", "/nonexistent/seed-python"])
def test_seed_python_is_required_and_nothing_starts_without_it(rig, value):
    root, tmp_path, env = rig
    env.pop("SEED_PYTHON")
    if value is not None:
        env["SEED_PYTHON"] = value
    r = drive(env)
    assert r.returncode == 1 and "SEED_PYTHON" in r.stderr, r.stdout + r.stderr
    assert not (tmp_path / "sudo.log").exists() and docker_calls(tmp_path) == []
    assert render_calls(tmp_path) == []
    assert not run_manifests(root)
    assert_never_forbidden(tmp_path, root)


def test_the_project_dir_is_passed_to_the_render_normalised(rig):
    root, tmp_path, env = rig
    env["PROJECT_DIR"] = f"{root}/"
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (call,) = render_calls(tmp_path)
    assert call["PROJECT_DIR"] == os.path.realpath(root)
    assert os.path.realpath(call["cwd"]) == os.path.realpath(root)


def manifest_of(root):
    (path,) = run_manifests(root)
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)


@pytest.mark.parametrize("given", ["set", "unset", "empty"])
def test_the_driver_records_where_its_project_dir_came_from(rig, given):
    """The render always sees PROJECT_DIR from the driver (source "env"); the driver records
    whether the operator set it or the driver derived it from its own location."""
    root, tmp_path, env = rig
    if given == "set":
        r = drive(env)                       # the repository's driver, PROJECT_DIR = rig root
    else:
        root = make_root(tmp_path / "copy", extra=tuple(f for f in SEED_FILES
                                                         if f != CAMPAIGN_REL))
        bind_calibration(root, env["CPU_TOPOLOGY_ROOT"])
        env.pop("PROJECT_DIR")
        if given == "empty":
            env["PROJECT_DIR"] = ""
        try:
            r = subprocess.run(["bash", str(root / "experiments/seed/run_comparison.sh"), "1"],
                               env=env, capture_output=True, text=True, timeout=120)
        finally:
            subprocess.run(["pkill", "-f", str(root)], check=False)
    assert r.returncode == 0, r.stdout + r.stderr
    m = manifest_of(root)
    assert m["driver_project_dir_origin"] == ("env" if given == "set" else "script")
    assert m["host_project_dir"] == os.path.realpath(root)
    assert m["host_project_dir_source"] == "env"


def test_a_nonexistent_project_dir_stops_the_driver(rig):
    root, tmp_path, env = rig
    env["PROJECT_DIR"] = str(tmp_path / "missing")
    r = subprocess.run(["bash", str(root / "experiments/seed/run_comparison.sh"), "1"],
                       env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 1 and "PROJECT_DIR" in r.stderr
    assert not (tmp_path / "sudo.log").exists() and render_calls(tmp_path) == []


SEED_FILES = [f for f in subprocess.run(
    ["git", "-C", str(PROJECT_ROOT), "ls-files", "experiments/seed"],
    check=True, capture_output=True, text=True).stdout.split()
    if f.endswith((".py", ".sh", ".json"))] + list(RESULTS_LAYOUT_FILES) + list(BINDING_FILES)


def test_a_driver_copied_into_a_checkout_with_spaces_uses_that_checkout(rig, tmp_path_factory):
    """Without PROJECT_DIR the driver derives its checkout from its own location."""
    _, tmp_path, env = rig
    spaced = make_root(tmp_path_factory.mktemp("dir with space"),
                       extra=tuple(f for f in SEED_FILES if f != CAMPAIGN_REL))
    bind_calibration(spaced, env["CPU_TOPOLOGY_ROOT"])
    env.pop("PROJECT_DIR")
    try:
        r = subprocess.run(["bash", str(spaced / "experiments/seed/run_comparison.sh"), "1"],
                           env=env, capture_output=True, text=True, timeout=120)
        assert r.returncode == 0, r.stdout + r.stderr
        (call,) = render_calls(tmp_path)
        assert call["PROJECT_DIR"] == os.path.realpath(spaced)
        assert (spaced / "experiments/results/exp-pc/seed-comparison/stateless").is_dir()
    finally:
        subprocess.run(["pkill", "-f", str(spaced)], check=False)


LEGACY = [("run_attack.sh", "vdf_seed_attack.py"), ("run_baseline.sh", "vdf_seed_baseline.py")]
HOME_RE = re.compile(r"(?<![\w$])/(?:" + "home|Users" + r")/[A-Za-z0-9._-]+")


def safe_to_execute(script):
    # The legacy drivers run `rm -rf "${PROJECT_DIR}/logs"`: never execute one that still
    # names a developer checkout (it would empty that checkout's logs/).
    assert not HOME_RE.search(script.read_text()), \
        f"{script.name} still hard-codes a home path; refusing to execute it"


def legacy_checkout(base, driver, topology):
    root = make_root(base, extra=(f"experiments/seed/{driver}", f"experiments/seed/topologies/{topology}",
                                  *RESULTS_LAYOUT_FILES))
    (root / "logs").mkdir()
    (root / "logs" / "kept.log").write_text("untouched\n")
    return root


@pytest.mark.parametrize("driver,topology", LEGACY)
def test_legacy_drivers_require_seed_python_before_touching_logs(rig, driver, topology):
    _, tmp_path, env = rig
    root = legacy_checkout(tmp_path / "with space", driver, topology)
    script = root / "experiments" / "seed" / driver
    safe_to_execute(script)
    env.pop("SEED_PYTHON")
    env.pop("PROJECT_DIR")
    r = subprocess.run(["bash", str(script), "1"], env=env, capture_output=True, text=True,
                       timeout=60)
    assert r.returncode != 0 and "SEED_PYTHON" in r.stdout + r.stderr
    assert (root / "logs" / "kept.log").read_text() == "untouched\n"
    assert docker_calls(tmp_path) == [] and render_calls(tmp_path) == []


@pytest.mark.parametrize("driver,topology", LEGACY)
@pytest.mark.parametrize("given", ["unset", "same"])
def test_legacy_drivers_derive_or_confirm_their_own_checkout(rig, driver, topology, given):
    _, tmp_path, env = rig
    home = legacy_checkout(tmp_path / "home co", driver, topology)
    other = legacy_checkout(tmp_path / "other co", driver, topology)
    script = home / "experiments" / "seed" / driver
    safe_to_execute(script)
    env["SEED_PYTHON"] = str(stop_python(tmp_path))
    env.pop("PROJECT_DIR")
    if given == "same":
        env["PROJECT_DIR"] = f"{home}/"
    r = subprocess.run(["bash", str(script), "1"], env=env, capture_output=True, text=True,
                       timeout=60)
    assert r.returncode != 0 and "render failed" in r.stdout + r.stderr
    (call,) = render_calls(tmp_path)
    assert call["PROJECT_DIR"] == os.path.realpath(home)
    assert os.path.realpath(call["cwd"]) == os.path.realpath(home)
    assert (other / "logs" / "kept.log").read_text() == "untouched\n"


def stop_python(tmp_path):
    """A SEED_PYTHON that records the render's PROJECT_DIR and fails: no build, no up."""
    stop = tmp_path / "bin" / "seed-python-stop"
    stop.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                    "open(os.environ['FAKE_RENDER_LOG'], 'a').write(json.dumps({"
                    "'PROJECT_DIR': os.environ.get('PROJECT_DIR'), 'cwd': os.getcwd()}) + '\\n')\n"
                    "sys.exit(3)\n")
    stop.chmod(0o755)
    return stop


# --- O-15 (Part B): a driver refuses a PROJECT_DIR that is not its own checkout ----------

@pytest.mark.parametrize("driver,topology", LEGACY)
def test_legacy_drivers_refuse_another_checkout_before_touching_logs(rig, driver, topology):
    _, tmp_path, env = rig
    home = legacy_checkout(tmp_path / "home co", driver, topology)
    other = legacy_checkout(tmp_path / "other co", driver, topology)
    script = home / "experiments" / "seed" / driver
    safe_to_execute(script)
    env["SEED_PYTHON"] = str(stop_python(tmp_path))
    env["PROJECT_DIR"] = str(other)
    r = subprocess.run(["bash", str(script), "1"], env=env, capture_output=True, text=True,
                       timeout=60)
    out = r.stdout + r.stderr
    assert r.returncode != 0
    assert os.path.realpath(home) in out and os.path.realpath(other) in out
    assert render_calls(tmp_path) == [] and docker_calls(tmp_path) == []
    for co in (home, other):
        assert (co / "logs" / "kept.log").read_text() == "untouched\n"


def test_the_driver_refuses_another_checkout_before_sudo(rig, tmp_path_factory):
    root, tmp_path, env = rig
    other = make_root(tmp_path_factory.mktemp("other checkout"), extra=tracked_seed_files())
    env["PROJECT_DIR"] = str(other)
    r = subprocess.run(["bash", str(root / "experiments/seed/run_comparison.sh"), "1"],
                       env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 1, r.stdout + r.stderr
    assert os.path.realpath(root) in r.stderr and os.path.realpath(other) in r.stderr
    assert not (tmp_path / "sudo.log").exists() and docker_calls(tmp_path) == []
    assert render_calls(tmp_path) == []
    # the other checkout has no calibration set: nothing at all under its results tree
    assert not (other / "experiments" / "results").exists()
    # the driver's own checkout holds only the scratch calibration check bind_calibration made
    results = sorted(str(p.relative_to(root)) for p in (root / "experiments" / "results").rglob("*")
                     if p.is_file())
    assert results and all(p.startswith(calibration_fixture.CALCHECK_REL) for p in results)
    for co in (root, other):
        assert not (co / "output" / ".scenario").exists()


def test_the_driver_accepts_its_own_checkout_by_another_spelling(rig, tmp_path_factory):
    root, tmp_path, env = rig
    link = tmp_path_factory.mktemp("links") / "via-link"
    link.symlink_to(root)
    env["PROJECT_DIR"] = str(link)
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (call,) = render_calls(tmp_path)
    assert call["PROJECT_DIR"] == os.path.realpath(root)


@pytest.mark.parametrize("k", ["5", "3", ""])
def test_an_unsupported_k_is_refused_before_sudo(rig, k):
    root, tmp_path, env = rig
    env["ATTACKER_K"] = k
    r = drive(env)
    assert r.returncode == 1 and "ATTACKER_K" in r.stderr
    assert not (tmp_path / "sudo.log").exists() and not docker_calls(tmp_path)


# --- D-A1 / D-A5 (Part B): profile pass-through and the virtualized-host gate ------------

def validator_calls(tmp_path):
    p = tmp_path / "validator.log"
    return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []


def vm_rig(rig, hypervisor=True):
    root, tmp_path, env = rig
    topo = build_sysfs(tmp_path / "topo-vm", one_thread_per_core(6), hypervisor=hypervisor)
    bind_calibration(root, topo, opt_in="True" if hypervisor is not False else "False")
    env["CPU_TOPOLOGY_ROOT"] = str(topo)
    env["FAKE_VALIDATOR_LOG"] = str(tmp_path / "validator.log")
    return root, tmp_path, env


@pytest.mark.parametrize("hypervisor", [True, None])
def test_a_virtualized_host_is_refused_before_sudo(rig, hypervisor):
    root, tmp_path, env = vm_rig(rig, hypervisor)
    r = drive(env)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "VIRTUALIZED_HOST" in r.stderr and "ALLOW_VIRTUALIZED_HOST" in r.stderr
    assert not (tmp_path / "sudo.log").exists() and docker_calls(tmp_path) == []
    assert render_calls(tmp_path) == []


def test_an_opted_in_virtualized_host_runs_and_is_recorded(rig):
    root, tmp_path, env = vm_rig(rig)
    env.update(ALLOW_VIRTUALIZED_HOST="1", CAMPAIGN_PROFILE="smoke", ATTACKER_K="4")
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    m = manifest_of(root)
    assert m["virtualized_host_opt_in"] == "True" and m["virtualized_host_policy"] == "refuse"
    assert m["topology_hypervisor"] == "True" and m["campaign_profile"] == "smoke"
    # a smoke-profile run is misc, whatever the host
    assert (m["results_class"], m["results_class_source"]) == ("misc", "kind:smoke")
    assert m["run_dir"].startswith("experiments/results/misc/seed-comparison/stateless/")
    (call,) = validator_calls(tmp_path)
    assert call[call.index("--profile") + 1] == "smoke"
    (valid,) = list((root / "experiments").rglob("VALID"))
    assert "profile=smoke" in valid.read_text() and "virtualized_host_opt_in=True" in valid.read_text()


@pytest.mark.parametrize("value", ["yes", "2", "true"])
def test_a_malformed_opt_in_is_refused_before_sudo(rig, value):
    root, tmp_path, env = vm_rig(rig)
    env["ALLOW_VIRTUALIZED_HOST"] = value
    r = drive(env)
    assert r.returncode == 1 and "ALLOW_VIRTUALIZED_HOST" in r.stderr
    assert not (tmp_path / "sudo.log").exists() and render_calls(tmp_path) == []


def test_the_default_profile_is_passed_to_the_validator(rig):
    root, tmp_path, env = vm_rig(rig, hypervisor=False)
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (call,) = validator_calls(tmp_path)
    assert call[call.index("--profile") + 1] == "campaign"
    assert manifest_of(root)["virtualized_host_opt_in"] == "False"
    (valid,) = list((root / "experiments").rglob("VALID"))
    assert "profile=campaign" in valid.read_text()


@pytest.mark.parametrize("profile,k", [("smoke", "2"), ("bogus", "4")])
def test_a_k_or_profile_outside_the_manifest_is_refused_before_sudo(rig, profile, k):
    root, tmp_path, env = vm_rig(rig, hypervisor=False)
    env.update(CAMPAIGN_PROFILE=profile, ATTACKER_K=k)
    r = drive(env)
    assert r.returncode == 1 and "profile" in r.stderr, r.stdout + r.stderr
    assert not (tmp_path / "sudo.log").exists() and render_calls(tmp_path) == []


# --- O-11 / O-12 (Part B): a run is bound to a passing calibration before anything starts --

def test_a_run_that_names_no_calibration_check_is_refused_before_sudo(rig):
    root, tmp_path, env = rig
    env.pop("CALCHECK_RUN")
    r = drive(env)
    assert r.returncode == 1 and "CALCHECK_RUN" in r.stderr, r.stdout + r.stderr
    assert not (tmp_path / "sudo.log").exists() and render_calls(tmp_path) == []
    assert docker_calls(tmp_path) == []


def test_records_that_predate_topology_recording_are_refused_before_sudo(rig):
    root, tmp_path, env = rig
    bind_calibration(root, env["CPU_TOPOLOGY_ROOT"], with_topology=False)
    r = drive(env)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "CALIBRATION_PREDATES_TOPOLOGY" in r.stderr and "fresh calibration" in r.stderr
    assert not (tmp_path / "sudo.log").exists() and render_calls(tmp_path) == []


@pytest.mark.parametrize("kw,code", [({"overall": "FAIL"}, "CALIBRATION_NOT_PASSED"),
                                     ({"calcheck_campaign_sha": "0" * 64},
                                      "CALIBRATION_MANIFEST_MISMATCH")])
def test_a_failed_or_foreign_calibration_check_is_refused_before_sudo(rig, kw, code):
    root, tmp_path, env = rig
    bind_calibration(root, env["CPU_TOPOLOGY_ROOT"], **kw)
    r = drive(env)
    assert r.returncode == 1 and code in r.stderr, r.stdout + r.stderr
    assert not (tmp_path / "sudo.log").exists() and render_calls(tmp_path) == []


def test_a_run_above_its_checks_k_is_refused_before_sudo(rig):
    """F-CALK: the driver's binding check passes the run's k, so a k = 4 run is refused by a
    check made at k = 2 (the campaign manifest's largest k is 4)."""
    root, tmp_path, env = rig
    bind_calibration(root, env["CPU_TOPOLOGY_ROOT"], calcheck_k=2)
    env["ATTACKER_K"] = "4"
    r = drive(env)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "CALIBRATION_K_ABOVE_CHECK" in r.stderr and "CALIBRATION_K_NOT_LARGEST" in r.stderr
    assert not (tmp_path / "sudo.log").exists() and render_calls(tmp_path) == []


def test_a_calibration_check_below_the_largest_k_is_refused_before_anything_starts(rig):
    """F-CALK (CAL-K): CALCHECK=1 runs at the campaign manifest's largest k only (4 here): a
    check binds runs of its k and below, and the GO rule reads its loaded cells."""
    root, tmp_path, env = rig
    env.update(CALCHECK="1", ATTACKER_K="2", EXPERIMENT="seed-calcheck-test")
    r = drive(env)
    out = r.stdout + r.stderr
    assert r.returncode == 1 and "CALCHECK_K_NOT_LARGEST" in out and "largest k" in out, out
    assert_nothing_started(root, tmp_path)
    assert not (root / "experiments/results/misc/seed-calcheck-test").exists()


def test_the_run_records_the_calibration_check_it_relies_on(rig):
    root, tmp_path, env = rig
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert manifest_of(root)["calcheck_run_dir"] == calibration_fixture.CALCHECK_REL



# --- F-02 (Part B): the record comes from the manifest; host and commit must match -------

def test_the_pow_record_defaults_to_the_manifest(rig):
    root, tmp_path, env = rig
    env.update(ARM="hashcash", ATTACKER_K="2")
    env.pop("POW_CALIBRATION_FILE", None)
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    campaign = json.loads((root / CAMPAIGN_REL).read_text())
    assert manifest_of(root)["pow_calibration_file"] == campaign["arms"]["hashcash"]["record_path"]


def test_a_pow_record_other_than_the_manifests_is_refused_before_sudo(rig):
    root, tmp_path, env = rig
    env.update(ARM="hashcash", ATTACKER_K="2", POW_CALIBRATION_FILE="docs/elsewhere/other.json")
    r = drive(env)
    assert r.returncode == 1 and "POW_CALIBRATION_FILE" in r.stderr, r.stdout + r.stderr
    assert not (tmp_path / "sudo.log").exists() and render_calls(tmp_path) == []


@pytest.mark.parametrize("kw,code", [
    ({"git_head": "b" * 40}, "CALIBRATION_HEAD_MISMATCH"),
    ({"git_dirty": "True"}, "CALIBRATION_HEAD_MISMATCH"),
    ({"calcheck_host": "0" * 64}, "CALIBRATION_HOST_MISMATCH"),
])
def test_a_calcheck_of_another_commit_or_host_is_refused_before_sudo(rig, kw, code):
    root, tmp_path, env = rig
    bind_calibration(root, env["CPU_TOPOLOGY_ROOT"], **kw)
    r = drive(env)
    assert r.returncode == 1 and code in r.stderr, r.stdout + r.stderr
    assert not (tmp_path / "sudo.log").exists() and render_calls(tmp_path) == []


def test_records_made_on_another_host_are_refused_before_sudo(rig):
    import seed_arms
    root, tmp_path, env = rig
    bind_calibration(root, env["CPU_TOPOLOGY_ROOT"],
                     host=seed_arms.host_fingerprint("another-host"))
    r = drive(env)
    assert r.returncode == 1 and "CALIBRATION_HOST_MISMATCH" in r.stderr, r.stdout + r.stderr
    assert not (tmp_path / "sudo.log").exists() and render_calls(tmp_path) == []


# --- D-A3: the VDF arm's defense-off run -------------------------------------------------

def test_a_defense_off_run_lives_in_its_own_directory_and_index_label(rig):
    root, tmp_path, env = rig
    env.update(DEFENSE="off", EXPERIMENT="batch-d")
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (rd,) = (root / "experiments/results/exp-pc/batch-d/stateless-defense-off").iterdir()
    assert not (root / "experiments/results/exp-pc/batch-d/stateless").exists()
    manifest = (rd / "run_manifest.txt").read_text().splitlines()
    assert "defense=off" in manifest and "max_conn=1000000000" in manifest
    assert "defense=off" in (rd / "VALID").read_text()
    index = read_index(root, "batch-d")
    assert [(e["arm"], e["k"], e["run_dir"]) for e in index["runs"]] == [
        ("vdf-defense-off", 2, str(rd.relative_to(root)))]
    assert_never_forbidden(tmp_path, root)


def test_a_defended_run_records_its_defense(rig):
    root, _tmp_path, env = rig
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    rd = run_dir(root)
    manifest = (rd / "run_manifest.txt").read_text().splitlines()
    assert "defense=on" in manifest and "max_conn=1" in manifest
    assert "defense=on" in (rd / "VALID").read_text()


@pytest.mark.parametrize("extra,text", [
    ({"DEFENSE": "off", "ARM": "hashcash"}, "VDF arm"),
    ({"DEFENSE": "off", "ARM": "equix"}, "VDF arm"),
    ({"DEFENSE": "maybe"}, "DEFENSE must be on or off"),
    ({"DEFENSE": ""}, "DEFENSE must be on or off"),
    ({"DEFENSE": "off", "CALCHECK": "1"}, "VDF arm"),
])
def test_a_defense_off_run_outside_the_vdf_arm_is_refused_before_sudo(rig, extra, text):
    root, tmp_path, env = rig
    env.update(extra)
    r = drive(env)
    assert r.returncode == 1 and text in r.stderr, r.stdout + r.stderr
    assert not (tmp_path / "sudo.log").exists() or not (tmp_path / "sudo.log").read_text()
    assert not docker_calls(tmp_path)
    assert not (root / "experiments/results/exp-pc/seed-comparison").exists()


# --- docs/plan_multihost.md C3: the driver follows the manifest's hosts and cpu_map --------

from seed_comparison_root import multi_host_campaign  # noqa: E402


def bind_edited_calibration(root, topo_root, edit):
    """bind_calibration with the scratch campaign manifest edited by ``edit``: the calibration
    set is built, the manifest edited and committed, then a passing check of that commit and
    of the edited manifest's sha256 is written."""
    cal = calibration_fixture.build(root, cpu_topology.read_topology(str(topo_root)),
                                    calcheck=False)
    path = root / CAMPAIGN_REL
    data = json.loads(path.read_text())
    edit(data)
    path.write_text(json.dumps(data, indent=2) + "\n")
    cal["campaign"] = data          # C6: the check measured the edited map, every host
    for args in (["add", "-A"], ["commit", "-q", "--allow-empty", "-m", "edited campaign"]):
        subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t",
                        "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()
    cal["campaign_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return calibration_fixture.write_calcheck(root, cal, git_head=head)


def add_scopes(cg, names, cpusets=None):
    """Fake cgroup scopes for ``names`` (and cpuset.cpus.effective files from ``cpusets``)."""
    for name in names:
        d = cg / "system.slice" / f"docker-{cid(name)}.scope"
        d.mkdir(parents=True, exist_ok=True)
        (d / "cpu.stat").write_text("usage_usec 10\nuser_usec 5\nsystem_usec 5\nnr_throttled 0\n")
        (d / "memory.current").write_text("4096\n")
        (d / "memory.peak").write_text("8192\n")
        (d / "memory.stat").write_text("anon 1\nfile 2\n")
        (d / "pids.current").write_text("1\n")
        if cpusets and name in cpusets:
            (d / "cpuset.cpus.effective").write_text(cpusets[name] + "\n")


def test_the_rig_compose_is_the_one_seedemu_names_for_a_one_by_one_render(tmp_path):
    """The fake SEED python writes seed_render.compose_text() for the hosts it rendered; for
    one legit and one attacker host that is exactly the rig's COMPOSE."""
    import seed_render
    from seed_comparison_root import comparison_env
    seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", make_root(tmp_path),
                       comparison_env("vdf", "2"))
    assert seed_render.compose_text() == COMPOSE


def test_a_run_archives_its_compose_file_and_records_its_waits_and_driver(rig):
    root, tmp_path, env = rig
    env["EXPERIMENT"] = "batch-w"
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (rd,) = (root / "experiments/results/exp-pc/batch-w/stateless").iterdir()
    assert (rd / "docker-compose.yml").read_text() == \
        (root / "output" / "docker-compose.yml").read_text()               # MH-16
    m = manifest_of(root)
    assert (m["max_wait_sec"], m["stop_wait_sec"]) == ("1800", "20")
    assert m["driver_affinity"] == cpu_topology.cpulist(os.sched_getaffinity(0))
    assert m["server_on_cpu0"] == "True" and m["monitor_core"] == "1"
    keys = [line.split("=", 1)[0] for line in (rd / "run_manifest.txt").read_text().splitlines()]
    assert len(keys) == len(set(keys))                                     # no key twice


def test_a_run_samples_every_cpu_and_records_each_containers_cpuset(rig):
    root, tmp_path, env = rig
    env["EXPERIMENT"] = "batch-c"
    add_scopes(tmp_path / "cg", CONTAINERS.values(),
               {"as152h-attacker-1-10.152.0.101": "2-3", "as150h-vdf-server-10.150.0.100": "0"})
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (rd,) = (root / "experiments/results/exp-pc/batch-c/stateless").iterdir()
    meta = json.loads((rd / "docker-stats.csv.meta.json").read_text())
    assert meta["containers"]["as152h-attacker-1-10.152.0.101"]["cpuset_effective"] == "2-3"
    assert meta["containers"]["as151h-legit-1-10.151.0.101"]["cpuset_effective"] is None
    assert meta["cpu_stat"]["output"] == str(rd / "cpu-stats.csv")
    rows = (rd / "cpu-stats.csv").read_text().splitlines()
    assert rows[0].startswith("sample_index,monotonic_ns,timestamp_utc,cpu,user,") and rows[1:]


def test_a_campaign_run_without_an_experiment_is_refused_before_anything_starts(rig):
    root, tmp_path, env = rig
    env.pop("EXPERIMENT", None)
    r = drive(env)
    assert r.returncode == 1 and "EXPERIMENT" in r.stderr and "OD-13" in r.stderr, \
        r.stdout + r.stderr
    assert_nothing_started(root, tmp_path)


def test_a_smoke_run_without_an_experiment_takes_the_default_batch(rig):
    root, tmp_path, env = rig
    env.pop("EXPERIMENT", None)
    env.update(CAMPAIGN_PROFILE="smoke", ATTACKER_K="4")
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert manifest_of(root)["run_dir"].startswith(
        "experiments/results/misc/seed-comparison/stateless/")


def test_a_pow_run_lives_in_its_batch_folder_under_its_server_root(rig):
    root, tmp_path, env = rig
    env.update(ARM="hashcash", EXPERIMENT="batch-p")
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (rd,) = (root / "experiments/results/pow-hashcash/seed-comparison/batch-p").iterdir()
    assert (rd / "VALID").exists()
    assert read_index(root, "batch-p")["runs"][0]["run_dir"] == str(rd.relative_to(root))


@pytest.mark.skipif(not {4, 5} <= os.sched_getaffinity(0),
                    reason="the monitor and the driver are pinned to cpus 4 and 5 of this host")
def test_the_monitor_and_the_driver_take_their_cpus_from_the_map(rig):
    root, tmp_path, env = rig
    topo = build_sysfs(tmp_path / "topo10", one_thread_per_core(10))

    def edit(d):
        cm = d["cpu_map"]
        cm.update(monitor="4", driver="5", allowed_overlaps=[["legit-1", "infra"]])
        # off the monitor's and the driver's cpus, and nested across k (CAL-K, F-CALK)
        cm["attacker"]["attacker-1"]["4"] = "2-3,6-7"
        d["pinned"]["monitor_core"]["value"] = 4
    cal = bind_edited_calibration(root, topo, edit)
    env.update(CPU_TOPOLOGY_ROOT=str(topo), CALCHECK_RUN=cal["calcheck_rel"],
               EXPERIMENT="batch-m")
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    m = manifest_of(root)
    assert (m["monitor_core"], m["driver_affinity"]) == ("4", "5")
    (rd,) = (root / "experiments/results/exp-pc/batch-m/stateless").iterdir()
    assert json.loads((rd / "docker-stats.csv.meta.json").read_text())["affinity"] == [4]


def test_a_two_by_two_run_pins_every_host_and_monitors_every_container(rig):
    root, tmp_path, env = rig
    topo = build_sysfs(tmp_path / "topo11", one_thread_per_core(11))
    cal = bind_edited_calibration(root, topo, lambda d: multi_host_campaign(d, 2, 2))
    extra = ["as151h-legit-2-10.151.0.102", "as152h-attacker-2-10.152.0.102"]
    add_scopes(tmp_path / "cg", extra)
    env.update(CPU_TOPOLOGY_ROOT=str(topo), CALCHECK_RUN=cal["calcheck_rel"],
               EXPERIMENT="batch-2x2", LEGIT_HOSTS="2", ATTACKER_HOSTS="2")
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (rd,) = (root / "experiments/results/exp-pc/batch-2x2/stateless").iterdir()
    override = (rd / "docker-compose.override.yml").read_text()
    sets = dict(re.findall(r'^  (\S+):\n    cpuset: "([^"]+)"', override, re.M))
    assert sets == {"rs_ix_ix100": "1", "hnode_150_vdf-server": "0", "brdnode_150_router0": "1",
                    "hnode_151_legit-1": "1", "hnode_151_legit-2": "10",
                    "brdnode_151_router0": "1", "hnode_152_attacker-1": "2-3",
                    "hnode_152_attacker-2": "6-7", "brdnode_152_router0": "1"}
    m = manifest_of(root)
    assert (m["legit_hosts"], m["attacker_hosts"]) == ("2", "2")
    stats = (rd / "docker-stats.csv").read_text().splitlines()
    assert {line.split(",")[3] for line in stats[1:]} == set(CONTAINERS.values()) | set(extra)
    assert "hnode_152_attacker-2" in (rd / "docker-compose.yml").read_text()


def test_a_map_above_a_gap_in_the_online_cpus_runs(rig):
    """Overnight report item 14 (owner, 2026-10-15): the override is given 1 + the highest
    online cpu, not the number of online cpus. cpus 4-7 are offline here, so 8 cpus are
    online, and attacker-1 runs on 8-9 (k = 2): the layout needs 10 cores, and every cpu of
    the map is online. Its cpusets start at 8 for every k and are nested (CAL-K, F-CALK)."""
    root, tmp_path, env = rig
    topo = build_sysfs(tmp_path / "gap", [(0, c, [c]) for c in (0, 1, 2, 3, 8, 9, 10, 11)])
    cal = bind_edited_calibration(
        root, topo, lambda d: d["cpu_map"]["attacker"]["attacker-1"].update(
            {"1": "8", "2": "8-9", "4": "8-11"}))
    env.update(CPU_TOPOLOGY_ROOT=str(topo), CALCHECK_RUN=cal["calcheck_rel"],
               EXPERIMENT="batch-gap")
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (rd,) = (root / "experiments/results/exp-pc/batch-gap/stateless").iterdir()
    override = (rd / "docker-compose.override.yml").read_text()
    sets = dict(re.findall(r'^  (\S+):\n    cpuset: "([^"]+)"', override, re.M))
    assert sets["hnode_152_attacker-1"] == "8-9"



# --- CAL-5 (owner, 2026-10-19): the driver records the git state again after teardown -------

def manifest_values(rd):
    return dict(line.split("=", 1) for line in (rd / "run_manifest.txt").read_text()
                .splitlines() if "=" in line)


def test_the_driver_records_the_git_state_again_after_teardown(rig):
    import seed_arms
    root, tmp_path, env = rig
    r = drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    m = manifest_values(run_dir(root))
    for key in seed_arms.GIT_STATE_KEYS:
        assert m[key + seed_arms.GIT_AFTER_TEARDOWN] == m[key], key
    assert m["git_dirty_after_teardown"] == "False"
    assert seed_arms.git_state_problems(m) == []


def test_a_tree_edited_during_the_run_is_recorded_after_teardown(rig):
    import seed_arms
    root, tmp_path, env = rig
    env["FAKE_EDIT_TRACKED"] = "experiments/seed/validation/validate_seed_run.py"
    drive(env)
    m = manifest_values(run_dir(root))
    assert (m["git_dirty"], m["git_dirty_after_teardown"]) == ("False", "True")
    assert m["git_head_after_teardown"] == m["git_head"]
    assert m["git_status_sha256_after_teardown"] != m["git_status_sha256"]
    assert {p.split(" ", 1)[0] for p in seed_arms.git_state_problems(m)} == {
        "git_dirty", "git_status_sha256"}
