"""SEED comparison mode (COMPARISON=1) in the attack topology.

Owner decisions D-1, D-2, D-5, D-6, D-10 and D-11 of
docs/reference/seed-feasibility.md:

- every new behaviour is gated on COMPARISON=1 (the golden default renders in
  seed_default_commands.json stay byte-identical; test_seed_arms.py pins them);
- per-run --logs-dir/--run-id, run-local VDF verdict evidence, UTC run stamp, no
  --shutdown-after (the driver ends the run), pycryptodome pinned, provenance in the
  manifest, base_t 5000 only, frozen calibration records only, k in {1, 2, 4}.

Rendered with the stub seedemu of seed_render.py into a scratch git repository; no
Docker, no network.
"""

import hashlib
import json
import os
import pathlib
import shlex
import stat
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SEED_DIR / "lib"))

import seed_arms  # noqa: E402
import seed_render  # noqa: E402

from seed_comparison_root import (  # noqa: E402
    ANCHOR_REL, CAMPAIGN_REL, HC_FROZEN, HC_REL, PARAMS_SHA, POW_RUN_DIR_REL, RD,
    RUN_NAME, STAMP, comparison_env, edit_campaign, head, make_root, multi_host_campaign,
)


def render(root, env):
    return seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", root, env)


def manifest_dict(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def flags(command, module):
    """{flag: value or True} after ``-m <module>`` up to the output redirect."""
    words = shlex.split(command.split(f"-m {module} ", 1)[1].split(" >", 1)[0])
    out, i = {}, 0
    while i < len(words):
        if i + 1 < len(words) and not words[i + 1].startswith("--"):
            out[words[i]] = words[i + 1]
            i += 2
        else:
            out[words[i]] = True
            i += 1
    return out


# --- step 1: the VDF arm ----------------------------------------------------------------

def test_vdf_comparison_server_has_run_local_logs_and_no_connection_target(tmp_path):
    root = make_root(tmp_path)
    commands, manifest = render(root, comparison_env("vdf", "2"))
    (server,) = [c for c in commands["vdf-server"] if "-m src.dos.detection_server" in c]
    f = flags(server, "src.dos.detection_server")
    assert f["--logs-dir"] == f"{RD}/server_logs"
    assert f["--run-id"] == RUN_NAME
    assert f["--verdict-evidence"] == "run-local"
    assert f["--verdicts-jsonl-path"] == f"{RD}/phase_b_verdicts.jsonl"
    assert f["--base-t"] == "5000"
    assert "--shutdown-after" not in f                       # D-11: the driver ends the run
    assert f["--idle-timeout"] == str(seed_arms.COMPARISON_IDLE_TIMEOUT_SEC)
    # the driver stops the server through a FIFO and the wrapper records its exit status
    assert f"read _ < {RD}/ctrl/server.stop" in server
    assert "kill -TERM $SP" in server and f"> {RD}/ctrl/server.exit" in server
    fifo = root / "experiments/results/exp-pc/seed-comparison/stateless" / RUN_NAME \
        / "ctrl/server.stop"
    assert stat.S_ISFIFO(os.stat(fifo).st_mode)
    m = manifest_dict(manifest)
    assert m["run_id"] == RUN_NAME and m["comparison"] == "1"


def test_vdf_comparison_runs_k_single_worker_attacker_processes(tmp_path):
    root = make_root(tmp_path)
    commands, manifest = render(root, comparison_env("vdf", "4"))
    attackers = [c for c in commands["attacker-1"] if "-m src.split_client.client" in c]
    assert len(attackers) == 4                                # D-1: k processes
    assert all("--solver-workers" not in c and "--arm vdf " in c for c in attackers)
    assert all(f"> {RD}/ctrl/attacker-1-w{w}.exit" in c
               for w, c in enumerate(attackers, start=1))
    m = manifest_dict(manifest)
    assert (m["attacker_k"], m["attacker_workers"], m["attacker_solver_workers"]) \
        == ("4", "4", "1")
    assert m["attacker_cores"] == "2-5" and m["server_core"] == "0" and m["shared_core"] == "1"
    assert m["expected_clients"] == "legit-1,attacker-1-w1,attacker-1-w2,attacker-1-w3," \
                                    "attacker-1-w4"


def test_comparison_manifest_records_provenance(tmp_path):
    root = make_root(tmp_path)
    _commands, manifest = render(root, comparison_env("vdf", "1"))
    m = manifest_dict(manifest)
    assert m["params_sha256"] == PARAMS_SHA
    assert m["git_head"] == head(root)
    assert m["git_dirty"] == "False"
    assert m["pycryptodome_pin"] == "3.22.0"
    assert m["logs_dir"] == \
        f"experiments/results/exp-pc/seed-comparison/stateless/{RUN_NAME}/server_logs"
    assert m["run_stamp"] == STAMP


def test_comparison_manifest_records_a_dirty_tree(tmp_path):
    # An untracked file dirties the tree (git_provenance counts untracked files); the params
    # file itself is pinned by the campaign manifest (F-01), so editing it is refused.
    root = make_root(tmp_path)
    (root / "untracked-note.txt").write_text("not committed\n")
    _commands, manifest = render(root, comparison_env("vdf", "1"))
    assert manifest_dict(manifest)["git_dirty"] == "True"


def test_comparison_pins_pycryptodome_and_records_node_versions(tmp_path):
    root = make_root(tmp_path)
    commands, _ = render(root, comparison_env("vdf", "1"))
    for host in ("vdf-server", "legit-1", "attacker-1"):
        # OPEN-5a (owner, 2026-11-08): the client nodes also install the gmpy2 wheel (their
        # VDF eval and proof run on gmpy2 integers); the v10 server does not
        gmpy2 = [] if host == "vdf-server" else ["pip3 install --break-system-packages --only-binary=:all: gmpy2==2.2.1"]
        assert seed_render.BUILD_COMMANDS[host] == [
            "pip3 install --break-system-packages pycryptodome==3.22.0"] + gmpy2
        first = commands[host][0]          # node facts first, before any server or client
        assert "experiments/seed/tools/node_info.py" in first and f"{RD}/nodes/{host}.json" in first


def test_default_render_keeps_the_unpinned_install(tmp_path):
    root = make_root(tmp_path)
    render(root, {"RUN_STAMP": "X", "SELECTOR_MODE": "stateless"})
    assert seed_render.BUILD_COMMANDS["vdf-server"] == [
        "pip3 install --break-system-packages pycryptodome"]


def test_comparison_client_command_puts_the_environment_before_timeout():
    # A time-based client command (`timeout <s> PYTHONPATH=... python3 ...`): ``timeout``
    # cannot run an assignment, so the wrapper moves the environment in front of it.
    # Comparison renders are count-based (campaign manifest, F-01), so the wrapper is
    # exercised directly on the time-based command form.
    command = ("sleep 20 && cd /vdf && timeout 200 PYTHONPATH=/vdf python3 -u "
               "-m src.split_client.client --arm vdf -t 10.150.0.100 -p 65432 --count 0 "
               f"> {RD}/clients/legit-1.jsonl 2> {RD}/clients/legit-1.err")
    c = seed_arms.comparison_client_command(command, ctrl=f"{RD}/ctrl", name="legit-1")
    assert "timeout 200 PYTHONPATH=" not in c
    assert "PYTHONPATH=/vdf timeout 200 " in c
    assert c.endswith(f"; echo $? > {RD}/ctrl/legit-1.exit )")


def test_comparison_refuses_a_time_based_run(tmp_path):
    root = make_root(tmp_path)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", "1", LEGIT_COUNT="0", ATTACKER_COUNT="0"))
    assert "pinned.count_based" in str(info.value)


def test_comparison_count_based_has_no_shutdown_target(tmp_path):
    root = make_root(tmp_path)
    commands, manifest = render(root, comparison_env("vdf", "2"))
    (server,) = [c for c in commands["vdf-server"] if "detection_server" in c]
    assert "--shutdown-after" not in server
    assert manifest_dict(manifest)["shutdown_after"] == "driver"


@pytest.mark.parametrize("arm,module", [("vdf", "src.dos.detection_server"),
                                        ("hashcash", "src.pow.server")])
def test_comparison_manifest_records_the_server_args_the_replay_needs(tmp_path, arm, module):
    """C4 (owner, 2026-10-15): run_manifest server_args is the started server's flags, among
    them --record-lists off and --hold-time 0, which validate_seed_run.py checks."""
    root = make_root(tmp_path)
    commands, manifest = render(root, comparison_env(arm, "2"))
    (server,) = [c for c in commands["vdf-server"] if f"-m {module} " in c]
    recorded = manifest_dict(manifest)["server_args"]
    assert flags(f"-m {module} {recorded}", module) == flags(server, module)
    assert flags(server, module)["--record-lists"] == "off"
    assert flags(server, module)["--hold-time"] == "0"


def node_info_commands(commands):
    return {host: [c for c in cs if "node_info.py" in c] for host, cs in commands.items()}


def test_client_nodes_record_their_source_address_toward_the_server(tmp_path):
    """C5 (E11): a client node's facts carry the address it uses toward the server; the
    server's own facts have no route."""
    commands, _manifest = render(make_root(tmp_path), comparison_env("vdf", "2"))
    facts = node_info_commands(commands)
    assert all(" --route-to 10.150.0.100 " in c for host in ("legit-1", "attacker-1")
               for c in facts[host]) and facts["legit-1"] and facts["attacker-1"]
    (server,) = facts["vdf-server"]
    assert "--route-to" not in server


def test_the_comparison_manifest_records_the_master_key_digest(tmp_path):
    """C5 (MH-15): the digest of the key that mints the run's tokens."""
    root = make_root(tmp_path)
    _commands, manifest = render(root, comparison_env("vdf", "1"))
    assert manifest_dict(manifest)["master_key_sha256"] == hashlib.sha256(
        (root / "data" / "master.key").read_bytes()).hexdigest()


@pytest.mark.parametrize("version,carries", [(10, False), (11, True)])
def test_client_run_ids_start_with_manifest_v11(tmp_path, version, carries):
    """C5 (OD-10, owner 2026-10-15): v10 client commands stay byte-identical; from v11 every
    client writes the run id into its rows."""
    root = make_root(tmp_path)
    if version != 10:
        edit_campaign(root, lambda d: d.update(manifest_version=version))
    commands, _manifest = render(root, comparison_env("hashcash", "2"))
    clients = [c for host in ("legit-1", "attacker-1") for c in commands[host]
               if "-m src.split_client.client" in c]
    assert len(clients) == 2
    assert all((f"--run-id {RUN_NAME} " in c) is carries for c in clients)


def test_server_args_reads_a_wrapped_server_command_and_refuses_another():
    command = seed_arms.stoppable_server_command(
        "cd /vdf && PYTHONPATH=/vdf python3 -u -m src.pow.server --backend hashcash "
        "--hold-time 0 --record-lists off > /vdf/r/server.log 2>&1", mount="/vdf", ctrl="/c")
    assert seed_arms.server_args(command) == "--backend hashcash --hold-time 0 --record-lists off"
    with pytest.raises(seed_arms.ArmConfigError, match="not a server command"):
        seed_arms.server_args("cd /vdf && python3 -m src.split_client.client --arm vdf")


# --- step 1: the Hashcash arm and the frozen record -------------------------------------

def test_hashcash_comparison_runs_one_process_with_k_workers(tmp_path):
    root = make_root(tmp_path)
    commands, manifest = render(root, comparison_env("hashcash", "4"))
    (server,) = [c for c in commands["vdf-server"] if "-m src.pow.server" in c]
    f = flags(server, "src.pow.server")
    # S-2: under the PoW server's own results root (test_seed_pow_run_dir.py)
    assert f["--logs-dir"] == f"/vdf/{POW_RUN_DIR_REL['hashcash']}/server_logs"
    assert f["--run-id"] == RUN_NAME
    assert "--verdict-evidence" not in f and "--shutdown-after" not in f
    assert "--allow-test-calibration" not in server
    attackers = [c for c in commands["attacker-1"] if "src.split_client.client" in c]
    assert len(attackers) == 1                                # D-1: one process ...
    assert flags(attackers[0], "src.split_client.client")["--solver-workers"] == "4"  # ... k workers
    m = manifest_dict(manifest)
    assert m["pow_calibration_id"] == "hashcash-localdev-20261006-1"
    assert m["pow_calibration_sha256"] == hashlib.sha256((root / HC_REL).read_bytes()).hexdigest()
    assert m["pow_frozen_md"] == HC_FROZEN
    assert (m["attacker_workers"], m["attacker_solver_workers"]) == ("1", "4")


@pytest.mark.parametrize("extra,text", [
    ({"BASE_T": "10400"}, "base_t"),
    ({"ATTACKER_K": "5"}, "k=5 is not supported"),
    ({"ATTACKER_K": "3"}, "ATTACKER_K"),
    ({"ATTACKER_K": ""}, "ATTACKER_K"),
    ({"SHUTDOWN_AFTER": "100"}, "SHUTDOWN_AFTER"),
    ({"ATTACKER_ABANDON": "true"}, "ATTACKER_ABANDON"),
    ({"ATTACKER_WORKERS": "3"}, "ATTACKER_WORKERS"),
    ({"RUN_STAMP": "2026-10-06_170000"}, "RUN_STAMP"),
])
def test_comparison_refusals(tmp_path, extra, text):
    root = make_root(tmp_path)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", "2", **extra))
    assert text in str(info.value)


def test_pow_comparison_refuses_solver_workers_other_than_k(tmp_path):
    root = make_root(tmp_path)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("hashcash", "4", ATTACKER_SOLVER_WORKERS="2"))
    assert "ATTACKER_SOLVER_WORKERS" in str(info.value)


def test_comparison_refuses_a_record_that_is_not_frozen(tmp_path):
    root = make_root(tmp_path)
    other = HC_REL.replace("-20261006-1", "-20260101-1")     # a record no FROZEN.md lists
    record = json.loads((root / HC_REL).read_text())
    record["calibration_id"] = pathlib.PurePosixPath(other).stem
    (root / other).write_text(json.dumps(record))
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("hashcash", "2", POW_CALIBRATION_FILE=other))
    assert "frozen" in str(info.value)


def test_comparison_refuses_a_modified_frozen_record(tmp_path):
    root = make_root(tmp_path)
    (root / HC_REL).write_text((root / HC_REL).read_text() + " ")
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("hashcash", "2"))
    assert "sha256" in str(info.value)


def test_comparison_refuses_a_missing_master_key(tmp_path):
    root = make_root(tmp_path)
    (root / "data" / "master.key").unlink()
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", "2"))
    assert "master.key" in str(info.value)


def test_frozen_row_parser_takes_the_latest_row_of_an_id(tmp_path):
    text = (PROJECT_ROOT / HC_FROZEN).read_text()
    row = seed_arms.latest_frozen_row(text, "hashcash-localdev-20261006-1")
    assert row["status"] == "frozen" and row["record_path"] == HC_REL
    assert seed_arms.latest_frozen_row(text, "no-such-id") is None


def test_node_info_reports_the_interpreter_and_pycryptodome():
    import json
    import subprocess
    out = subprocess.run([sys.executable, str(SEED_DIR / "tools" / "node_info.py"), "legit-1"],
                         check=True, capture_output=True, text=True).stdout
    facts = json.loads(out)
    import Crypto
    assert facts["node"] == "legit-1"
    assert facts["pycryptodome"] == Crypto.__version__
    assert facts["python"] == sys.version.split()[0]
    assert isinstance(facts["sched_getaffinity"], list) and "unreadable" in facts


def test_node_info_records_the_hostname_addresses_and_route_to_the_server():
    """C5 (E11): the hostname, every interface's IPv4 address and, with --route-to, the
    source address toward that address; without it no route is recorded."""
    import json
    import socket
    import subprocess
    script = str(SEED_DIR / "tools" / "node_info.py")
    routed = json.loads(subprocess.run([sys.executable, script, "legit-1", "--route-to",
                                        "127.0.0.1"], check=True, capture_output=True,
                                       text=True).stdout)
    assert routed["hostname"] == socket.gethostname()
    assert "127.0.0.1" in routed["ipv4_addresses"].values()
    assert (routed["route_to"], routed["source_ip_to_server"]) == ("127.0.0.1", "127.0.0.1")
    plain = json.loads(subprocess.run([sys.executable, script, "vdf-server"], check=True,
                                      capture_output=True, text=True).stdout)
    assert "source_ip_to_server" not in plain and "route_to" not in plain


def test_the_stop_fifo_terminates_the_server_and_records_its_exit_status(tmp_path):
    """The wrapper of stoppable_server_command, run by bash as SEED's start.sh would
    (with ' &'), with a stand-in server that exits 0 on SIGTERM."""
    import subprocess
    import time
    ctrl = tmp_path / "ctrl"
    ctrl.mkdir()
    os.mkfifo(ctrl / "server.stop")
    fake = (f"{sys.executable} -c 'import signal,sys,time; "
            f"signal.signal(signal.SIGTERM, lambda *a: sys.exit(0)); time.sleep(60)' "
            f"> {tmp_path}/server.log 2>&1")
    command = seed_arms.stoppable_server_command(f"cd {tmp_path} && {fake}",
                                                 mount=str(tmp_path), ctrl=str(ctrl))
    proc = subprocess.Popen(["bash", "-c", command + " &\nwait"])
    deadline = time.monotonic() + 10
    while not (ctrl / "server.pid").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert (ctrl / "server.pid").exists()
    time.sleep(0.3)                       # the stand-in has installed its handler
    with open(ctrl / "server.stop", "w") as fh:
        fh.write("stop\n")
    assert proc.wait(timeout=10) == 0
    assert (ctrl / "server.exit").read_text().strip() == "0"


def test_the_server_wrapper_records_the_observed_server_affinity(tmp_path):
    """F-18: the wrapper reads the server process's Cpus_allowed_list into ctrl/."""
    import subprocess
    import time
    cpu = max(os.sched_getaffinity(0))
    ctrl = tmp_path / "ctrl"
    ctrl.mkdir()
    os.mkfifo(ctrl / "server.stop")
    fake = (f"{sys.executable} -c 'import signal,sys,time; "
            f"signal.signal(signal.SIGTERM, lambda *a: sys.exit(0)); time.sleep(60)' "
            f"> {tmp_path}/server.log 2>&1")
    command = seed_arms.stoppable_server_command(f"cd {tmp_path} && {fake}",
                                                 mount=str(tmp_path), ctrl=str(ctrl))
    assert "/proc/$SP/status" in command and f"{ctrl}/server.affinity" in command
    proc = subprocess.Popen(["bash", "-c", command + " &\nwait"],
                            preexec_fn=lambda: os.sched_setaffinity(0, {cpu}))
    path = ctrl / "server.affinity"
    deadline = time.monotonic() + 10
    while not (path.exists() and path.read_text().strip()) and time.monotonic() < deadline:
        time.sleep(0.05)
    time.sleep(0.3)
    with open(ctrl / "server.stop", "w") as fh:
        fh.write("stop\n")
    assert proc.wait(timeout=10) == 0
    key, _, value = path.read_text().strip().partition(":")
    assert key == "Cpus_allowed_list" and value.strip() == str(cpu)


# --- step 2: the Equi-X arm ----------------------------------------------------------

from seed_comparison_root import (  # noqa: E402
    EQ_FROZEN, EQ_REL, LIBEQUIX_SHA, equix_env, make_home,
)

EQ_FILES = (EQ_REL, EQ_FROZEN)


def test_equix_comparison_forwards_the_record_hashx_mode_to_server_and_clients(tmp_path):
    root = make_root(tmp_path, extra=EQ_FILES)
    home = make_home(tmp_path)
    commands, manifest = render(root, equix_env(tmp_path, "4", home=home))
    (server,) = [c for c in commands["vdf-server"] if "-m src.pow.server" in c]
    f = flags(server, "src.pow.server")
    assert (f["--backend"], f["--calibration-file"]) == ("equix", f"/vdf/{EQ_REL}")
    assert f["--backend-option"] == "hashx_mode=compiled"
    clients = [c for h in ("legit-1", "attacker-1") for c in commands[h]
               if "src.split_client.client" in c]
    assert len(clients) == 2                                   # legit + 1 attacker process
    for c in clients:
        cf = flags(c, "src.split_client.client")
        assert cf["--arm"] == "equix" and cf["--backend-option"] == "hashx_mode=compiled"
    assert flags(clients[1], "src.split_client.client")["--solver-workers"] == "4"
    every = "\n".join(c for cmds in commands.values() for c in cmds)
    assert "--allow-test-calibration" not in every
    assert "POW_EQUIX_LIBRARY" not in every
    m = manifest_dict(manifest)
    assert m["arm"] == "equix" and m["pow_calibration_id"] == "equix-localdev-20261006-1"
    assert m["pow_frozen_md"] == EQ_FROZEN
    assert m["hashx_mode"] == "compiled" and m["libequix_sha256"] == LIBEQUIX_SHA
    assert m["libequix_host_dir"] == str(home / ".local/opt/equix/lib")
    assert m["libequix_mount"] == "/opt/equix/lib"


def test_equix_needs_comparison_mode(tmp_path):
    root = make_root(tmp_path, extra=EQ_FILES)
    env = {"RUN_STAMP": "X", "SELECTOR_MODE": "stateless", "ARM": "equix",
           "POW_CALIBRATION_FILE": EQ_REL, "HOME": str(make_home(tmp_path))}
    with pytest.raises(SystemExit) as info:
        render(root, env)
    assert "COMPARISON=1" in str(info.value) and "libequix" in str(info.value)


def test_equix_refuses_a_host_library_with_another_sha256(tmp_path):
    root = make_root(tmp_path, extra=EQ_FILES)
    home = make_home(tmp_path, content=b"\x7fELF not the frozen library")
    with pytest.raises(SystemExit) as info:
        render(root, equix_env(tmp_path, home=home))
    assert "sha256" in str(info.value) and LIBEQUIX_SHA in str(info.value)


def test_equix_refuses_a_missing_host_library(tmp_path):
    root = make_root(tmp_path, extra=EQ_FILES)
    home = tmp_path / "empty-home"
    home.mkdir()
    with pytest.raises(SystemExit) as info:
        render(root, equix_env(tmp_path, home=home))
    assert "libequix.so" in str(info.value)


def test_equix_refuses_the_hashcash_record(tmp_path):
    root = make_root(tmp_path, extra=EQ_FILES)
    with pytest.raises(SystemExit) as info:
        render(root, equix_env(tmp_path, POW_CALIBRATION_FILE=HC_REL))
    assert "equix-localdev-20261006-1" in str(info.value)


def test_equix_refuses_a_modified_frozen_record(tmp_path):
    root = make_root(tmp_path, extra=EQ_FILES)
    (root / EQ_REL).write_text((root / EQ_REL).read_text() + " ")
    with pytest.raises(SystemExit) as info:
        render(root, equix_env(tmp_path))
    assert "sha256" in str(info.value)


@pytest.mark.skipif(not os.path.isfile(os.path.expanduser(
    "~/.local/opt/equix/lib/libequix.so")), reason="needs the host libequix.so")
def test_rendered_equix_flags_load_the_frozen_record_without_the_test_flag(tmp_path):
    """The rendered client and server Equi-X flags, parsed by the real client and
    server code against the real frozen record (from the repository) and library."""
    sys.path.insert(0, str(PROJECT_ROOT))
    from src.pow.backends import get_backend, parse_backend_options
    from src.pow.calibration import load_calibration
    from src.split_client import client
    from src.split_client.solvers import equix_solver

    root = make_root(tmp_path, extra=EQ_FILES)
    commands, _ = render(root, equix_env(tmp_path, "2", HOME=os.path.expanduser("~")))
    (attacker,) = [c for c in commands["attacker-1"] if "src.split_client.client" in c]
    argv = shlex.split(attacker.split("-m src.split_client.client ", 1)[1].split(" >", 1)[0])
    argv = [str(PROJECT_ROOT / EQ_REL) if a == f"/vdf/{EQ_REL}" else a for a in argv]
    args = client.build_arg_parser().parse_args(argv)
    arm, error = equix_solver.build(args)
    assert error is None, error
    assert arm.calibration.calibration_id == "equix-localdev-20261006-1"
    assert arm.workers == 2
    (server,) = [c for c in commands["vdf-server"] if "src.pow.server" in c]
    opts = parse_backend_options([flags(server, "src.pow.server")["--backend-option"]])
    backend = get_backend("equix", role="server", **opts)
    record = load_calibration(str(PROJECT_ROOT / EQ_REL), backend=backend)
    assert record.calibration_id == "equix-localdev-20261006-1"


def test_comparison_clients_wait_for_the_monitor_and_bgp(tmp_path):
    root = make_root(tmp_path)
    commands, manifest = render(root, comparison_env("vdf", "2"))
    warm = seed_arms.COMPARISON_WARMUP_SEC
    (legit,) = [c for c in commands["legit-1"] if "src.split_client" in c]
    assert legit.startswith(f"( sleep {warm} && ")
    attackers = [c for c in commands["attacker-1"] if "src.split_client" in c]
    assert all(c.startswith(f"( sleep {warm + 10} && ") for c in attackers)
    assert manifest_dict(manifest)["bgp_warmup_sec"] == str(warm)


# --- D-F: no internet map in comparison renders -------------------------------------------

# The SEED emulator's python: $SEED_PYTHON, else the conventional per-user venv (F-19: no
# developer path); the real-compile tests skip without it.
SEED_PYTHON = pathlib.Path(os.environ.get("SEED_PYTHON")
                           or pathlib.Path.home() / "seed-emulator" / ".venv" / "bin" / "python3")


def test_comparison_compiles_without_the_internet_map(tmp_path):
    root = make_root(tmp_path)
    render(root, comparison_env("vdf", "1"))
    assert seed_render.COMPILER_KWARGS == [{"internetMapEnabled": False}]


def test_default_compiles_with_the_compiler_defaults(tmp_path):
    root = make_root(tmp_path)
    render(root, {"RUN_STAMP": "X", "SELECTOR_MODE": "stateless"})
    assert seed_render.COMPILER_KWARGS == [{}]


def _real_compile(root, env):
    """The topology compiled by the real seedemu (files only: SKIP_TEARDOWN=1, no Docker).
    The script copy resolves the project directory from PROJECT_DIR (F-19). A script that
    still names a home directory would write there, so it is never executed."""
    source = (SEED_DIR / "topologies" / "vdf_seed_attack.py").read_text()
    assert not seed_render._HOME_PATH.search(source), \
        "vdf_seed_attack.py names a home directory (F-19); refusing to execute it"
    (root / "vdf_seed_attack.py").write_text(source)
    (root / "seed_arms.py").write_text((SEED_DIR / "lib" / "seed_arms.py").read_text())
    checker = PROJECT_ROOT / "scripts" / "split" / "check_comparison_set.py"
    (root / "scripts" / "split").mkdir(parents=True, exist_ok=True)
    (root / "scripts" / "split" / "check_comparison_set.py").write_text(checker.read_text())
    # the results layout helper, and the host class pinned as seed_render pins it
    layout = PROJECT_ROOT / seed_render.RESULTS_LAYOUT_REL
    (root / seed_render.RESULTS_LAYOUT_REL).parent.mkdir(parents=True, exist_ok=True)
    (root / seed_render.RESULTS_LAYOUT_REL).write_text(layout.read_text())
    import subprocess
    r = subprocess.run([str(SEED_PYTHON), "vdf_seed_attack.py"], cwd=root,
                       env={"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", ""),
                            "SKIP_TEARDOWN": "1", "PROJECT_DIR": str(root),
                            "RESULTS_HOST_CLASS": seed_render.HOST_CLASS_PIN, **env},
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr
    return (root / "output" / "docker-compose.yml").read_text()


@pytest.mark.skipif(not SEED_PYTHON.exists(), reason="needs the SEED emulator venv")
def test_real_compile_comparison_has_no_internet_map_and_default_keeps_it(tmp_path):
    comparison = _real_compile(make_root(tmp_path / "c"), comparison_env("vdf", "1"))
    default = _real_compile(make_root(tmp_path / "d"),
                            {"RUN_STAMP": "X", "SELECTOR_MODE": "stateless"})
    assert "internet_map" not in comparison and "internetmap" not in comparison
    assert "seedemu_internet_map" in default
    assert "hnode_150_vdf-server" in comparison and "hnode_150_vdf-server" in default


@pytest.mark.skipif(not SEED_PYTHON.exists(), reason="needs the SEED emulator venv")
def test_the_compiled_bind_source_is_the_resolved_checkout_even_with_spaces(tmp_path):
    """F-19: every host binds the resolved checkout (realpath) at /vdf in the compose file
    seedemu writes, also for a path with a space and a colon."""
    import json
    import subprocess
    root = make_root(tmp_path / "with space:colon")
    _real_compile(root, comparison_env("vdf", "1"))
    loaded = json.loads(subprocess.run(
        [str(SEED_PYTHON), "-c", "import json,sys,yaml;print(json.dumps(yaml.safe_load("
         "open(sys.argv[1]))))", str(root / "output" / "docker-compose.yml")],
        check=True, capture_output=True, text=True).stdout)
    hosts = {k: v for k, v in loaded["services"].items() if k.startswith("hnode_")}
    assert len(hosts) == 3
    for name, service in hosts.items():
        binds = [{k: v.get(k) for k in ("type", "source", "target")}
                 for v in service["volumes"] if isinstance(v, dict)]
        assert {"type": "bind", "source": os.path.realpath(root), "target": "/vdf"} in binds, \
            (name, service["volumes"])


# --- docs/plan_multihost.md C2: the hosts of the campaign manifest --------------------------

def multi_host_root(tmp_path, edit=None, legit=2, attackers=2):
    """A scratch checkout whose campaign manifest names ``legit`` + ``attackers`` hosts."""
    root = make_root(tmp_path)

    def apply(data):
        multi_host_campaign(data, legit, attackers)
        if edit is not None:
            edit(data)
    edit_campaign(root, apply)
    return root


def hosts_env(arm="vdf", k="2", legit=2, attackers=2, **extra):
    return comparison_env(arm, k, LEGIT_HOSTS=str(legit), ATTACKER_HOSTS=str(attackers), **extra)


def clients_of(commands, host):
    return [c for c in commands[host] if "-m src.split_client.client" in c]


def test_a_two_by_two_render_builds_every_host_of_the_manifest(tmp_path):
    root = multi_host_root(tmp_path)
    commands, manifest = render(root, hosts_env("vdf", "2"))
    assert set(commands) == {"vdf-server", "legit-1", "legit-2", "attacker-1", "attacker-2"}
    assert seed_render.NETWORKS == {
        "vdf-server": [(150, "net0", "10.150.0.100")],
        "legit-1": [(151, "net0", "10.151.0.101")], "legit-2": [(151, "net0", "10.151.0.102")],
        "attacker-1": [(152, "net0", "10.152.0.101")],
        "attacker-2": [(152, "net0", "10.152.0.102")]}
    for host in ("legit-1", "legit-2"):
        assert len(clients_of(commands, host)) == 1
    for host in ("attacker-1", "attacker-2"):
        clients = clients_of(commands, host)                  # D-1: k = 2 VDF processes each
        assert len(clients) == 2
        assert all(f"> {RD}/ctrl/{host}-w{w}.exit" in c for w, c in enumerate(clients, start=1))
    for host in commands:                                      # node facts first, on every host
        assert f"{RD}/nodes/{host}.json" in commands[host][0]
    m = manifest_dict(manifest)
    assert m["expected_clients"] == ("legit-1,legit-2,attacker-1-w1,attacker-1-w2,"
                                     "attacker-2-w1,attacker-2-w2")
    assert (m["legit_hosts"], m["attacker_hosts"]) == ("2", "2")


def test_every_host_gets_its_own_seeds_from_the_seed_policy(tmp_path):
    """legit-i: seed_base x run_idx + legit_offset + (i-1) x legit_host_stride; process w of
    attacker-a: seed_base x run_idx + attacker_offset + (a-1) x attacker_host_stride + w. The
    first host of each role keeps manifest v9's seeds."""
    root = multi_host_root(tmp_path)
    commands, manifest = render(root, hosts_env("vdf", "2", RUN_IDX="3"))
    seeds = {host: [flags(c, "src.split_client.client")["--seed"] for c in clients_of(commands, host)]
             for host in commands if host != "vdf-server"}
    assert seeds == {"legit-1": ["30001"], "legit-2": ["30002"],
                     "attacker-1": ["32001", "32002"], "attacker-2": ["32101", "32102"]}
    m = manifest_dict(manifest)
    assert (m["legit_seed"], m["attacker_seeds"]) == ("30001", "32001,32002")
    assert {k: v for k, v in m.items() if k.startswith("client.") and k.endswith(".seed")} == {
        "client.legit-1.seed": "30001", "client.legit-2.seed": "30002",
        "client.attacker-1-w1.seed": "32001", "client.attacker-1-w2.seed": "32002",
        "client.attacker-2-w1.seed": "32101", "client.attacker-2-w2.seed": "32102"}


def test_the_manifest_records_every_host_its_clients_and_the_cpu_map(tmp_path):
    root = multi_host_root(tmp_path)
    _commands, manifest = render(root, hosts_env("hashcash", "4"))
    m = manifest_dict(manifest)
    assert {k: v for k, v in m.items() if k.startswith("host.")} == {
        "host.vdf-server.role": "server", "host.vdf-server.asn": "150",
        "host.vdf-server.ip": "10.150.0.100",
        "host.legit-1.role": "legit", "host.legit-1.asn": "151", "host.legit-1.ip": "10.151.0.101",
        "host.legit-1.cohort": "default",
        "host.legit-2.role": "legit", "host.legit-2.asn": "151", "host.legit-2.ip": "10.151.0.102",
        "host.legit-2.cohort": "default",
        "host.attacker-1.role": "attacker", "host.attacker-1.asn": "152",
        "host.attacker-1.ip": "10.152.0.101", "host.attacker-1.start_offset_s": "0",
        "host.attacker-2.role": "attacker", "host.attacker-2.asn": "152",
        "host.attacker-2.ip": "10.152.0.102", "host.attacker-2.start_offset_s": "0"}
    # hashcash: one process with k workers per attacker host (D-1)
    assert {k: v for k, v in m.items() if k.startswith("client.") and k.endswith(".host")} == {
        "client.legit-1.host": "legit-1", "client.legit-2.host": "legit-2",
        "client.attacker-1-w1.host": "attacker-1", "client.attacker-2-w1.host": "attacker-2"}
    assert {k: v for k, v in m.items() if k.startswith("cpu_map.")} == {
        "cpu_map.server": "0", "cpu_map.infra": "1", "cpu_map.monitor": "1",
        "cpu_map.legit-1": "1", "cpu_map.legit-2": "10",
        "cpu_map.attacker-1": "2-5", "cpu_map.attacker-2": "6-9"}
    cpu_map = json.loads((root / CAMPAIGN_REL).read_text())["cpu_map"]
    assert m["cpu_map_sha256"] == hashlib.sha256(json.dumps(
        cpu_map, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert m["attacker_cores"] == "2-9"                # every attacker cpu of the run


def test_a_v10_render_records_its_one_legit_and_one_attacker_host(tmp_path):
    root = make_root(tmp_path)
    _commands, manifest = render(root, comparison_env("vdf", "2"))
    m = manifest_dict(manifest)
    assert (m["legit_hosts"], m["attacker_hosts"]) == ("1", "1")
    assert (m["host.legit-1.cohort"], m["host.attacker-1.start_offset_s"]) == ("default", "0")
    assert {k: v for k, v in m.items() if k.startswith("client.") and k.endswith(".host")} == {
        "client.legit-1.host": "legit-1", "client.attacker-1-w1.host": "attacker-1",
        "client.attacker-1-w2.host": "attacker-1"}
    assert (m["attacker_cores"], m["cpu_map.attacker-1"]) == ("2-3", "2-3")


@pytest.mark.parametrize("hosts,extra,texts", [
    ((1, 1), {"LEGIT_HOSTS": "2"}, ("hosts.legit", "LEGIT_HOSTS=2")),
    ((1, 1), {"ATTACKER_HOSTS": "3"}, ("hosts.attacker", "ATTACKER_HOSTS=3")),
    ((2, 2), {}, ("hosts.legit", "legit-2", "hosts.attacker", "attacker-2")),
    ((2, 2), {"LEGIT_HOSTS": "2"}, ("hosts.attacker", "attacker-2")),
    ((1, 1), {"LEGIT_HOSTS": "0"}, ("LEGIT_HOSTS", "positive integer")),
    ((1, 1), {"ATTACKER_HOSTS": "two"}, ("ATTACKER_HOSTS", "positive integer")),
])
def test_host_counts_other_than_the_manifest_are_refused(tmp_path, hosts, extra, texts):
    """LEGIT_HOSTS and ATTACKER_HOSTS (default 1) must be the number of hosts the manifest
    names: a manifest with more hosts is never rendered as fewer, silently."""
    root = make_root(tmp_path) if hosts == (1, 1) else multi_host_root(tmp_path, None, *hosts)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", "2", **extra))
    assert all(text in str(info.value) for text in texts), str(info.value)
    assert not list(root.glob("experiments/results/**/run_manifest.txt"))   # nothing written


def test_a_host_in_another_as_is_refused_while_stub_ases_are_deferred(tmp_path):
    """OD-23 (deferred): every legit host is built in AS 151, every attacker host in AS 152."""
    root = multi_host_root(tmp_path, lambda d: d["hosts"]["attacker"][1].update(
        asn=153, ip="10.153.0.101"))
    with pytest.raises(SystemExit) as info:
        render(root, hosts_env())
    text = str(info.value)
    assert "attacker-2" in text and "AS 153" in text and "OD-23" in text


def test_a_server_other_than_the_one_the_render_builds_is_refused(tmp_path):
    root = make_root(tmp_path)
    edit_campaign(root, lambda d: d["hosts"]["server"].update(ip="10.150.0.101"))
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", "1"))
    assert "hosts.server" in str(info.value) and "10.150.0.101" in str(info.value)


def quiet_cohort(data):
    data["legit_cohorts"] = {"quiet": {"legit_count": 10, "legit_interval": 7.0,
                                       "legit_jitter": 0.2}}
    data["hosts"]["legit"][1]["cohort"] = "quiet"


def test_a_quiet_cohort_host_runs_its_cohorts_schedule(tmp_path):
    """OD-3 (b): a legit host that names a cohort runs the cohort's schedule; every other legit
    host keeps the pinned one (D-A1: 10 requests at 2.0 s +- 20 %)."""
    root = multi_host_root(tmp_path, quiet_cohort)
    commands, manifest = render(root, hosts_env("vdf", "1"))

    def schedule(host):
        (client,) = clients_of(commands, host)
        f = flags(client, "src.split_client.client")
        return f["--count"], f["--interval"], f["--jitter"]
    assert schedule("legit-1") == ("10", "2.0", "0.2")
    assert schedule("legit-2") == ("10", "7.0", "0.2")
    m = manifest_dict(manifest)
    assert (m["host.legit-1.cohort"], m["host.legit-2.cohort"]) == ("default", "quiet")


def test_an_attacker_start_offset_delays_only_that_host(tmp_path):
    """OD-9: hosts.attacker[*].start_offset_s (default 0) is added to the nominal attack start
    (BGP warm-up + window A)."""
    root = multi_host_root(tmp_path, lambda d: d["hosts"]["attacker"][1].update(start_offset_s=15))
    commands, manifest = render(root, hosts_env("vdf", "2"))
    start = seed_arms.COMPARISON_WARMUP_SEC + 10
    for host, delay in (("attacker-1", start), ("attacker-2", start + 15)):
        clients = clients_of(commands, host)
        assert len(clients) == 2 and all(c.startswith(f"( sleep {delay} && ") for c in clients), \
            (host, clients)
    m = manifest_dict(manifest)
    assert (m["host.attacker-1.start_offset_s"], m["host.attacker-2.start_offset_s"]) == ("0", "15")


def quiet_pair(data):
    """The readiness audit's 4+2 pilot: legit-3 and legit-4 in the quiet cohort of 10."""
    data["legit_cohorts"] = {"quiet": {"legit_count": 10, "legit_interval": 7.0,
                                       "legit_jitter": 0.2}}
    for host in data["hosts"]["legit"][2:]:
        host["cohort"] = "quiet"


def counted_cohort(data):
    """legit-2 in a cohort of its own count, 15 requests."""
    data["legit_cohorts"] = {"slow": {"legit_count": 15, "legit_interval": 7.0,
                                      "legit_jitter": 0.2}}
    data["hosts"]["legit"][1]["cohort"] = "slow"


@pytest.mark.parametrize("hosts,edit,line", [
    ((1, 1), None, "10 legit + 400x2 attacker = 810"),            # v10's render: unchanged
    ((4, 2), quiet_pair, "40 legit + 400x4 attacker = 1640"),      # the audit's pilot shape
    ((2, 2), counted_cohort, "25 legit + 400x4 attacker = 1625"),  # a cohort's own count
])
def test_the_console_line_counts_every_hosts_requests(tmp_path, capsys, hosts, edit, line):
    """DRY-1: the render's "Connections" line sums every legit host's requests (a host that
    names a cohort sends the cohort's count) and every attacker host's processes. Before, it
    counted one host of each role: the audit's 4+2 pilot at k = 2 printed "10 legit + 400x2
    attacker = 810" for 1640 requests."""
    root = make_root(tmp_path) if hosts == (1, 1) else multi_host_root(tmp_path, edit, *hosts)
    render(root, comparison_env("vdf", "2") if hosts == (1, 1) else hosts_env("vdf", "2", *hosts))
    assert f"[*] Connections: {line}\n" in capsys.readouterr().out


def test_a_pilot_render_refuses_host_counts(tmp_path):
    """D-MH-1: the pilot drivers keep one legit and one attacker host."""
    root = make_root(tmp_path)
    with pytest.raises(SystemExit) as info:
        render(root, {"RUN_STAMP": "X", "SELECTOR_MODE": "stateless", "LEGIT_HOSTS": "2"})
    assert "LEGIT_HOSTS" in str(info.value) and "COMPARISON=1" in str(info.value)


def test_a_campaign_render_names_its_batch_and_a_smoke_render_may_not(tmp_path):
    """OD-13: a campaign-profile comparison render needs an explicit EXPERIMENT; a smoke run
    takes the default batch."""
    env = comparison_env("vdf", "2")
    env.pop("EXPERIMENT")
    with pytest.raises(SystemExit) as info:
        render(make_root(tmp_path / "c"), env)
    assert "EXPERIMENT" in str(info.value) and "OD-13" in str(info.value)
    smoke = comparison_env("vdf", "4", CAMPAIGN_PROFILE="smoke")
    smoke.pop("EXPERIMENT")
    _commands, manifest = render(make_root(tmp_path / "s"), smoke)
    assert manifest_dict(manifest)["experiment"] == "seed-comparison"


@pytest.mark.parametrize("experiment", ["../escape", "a/b", "pow-hashcash", "exp-pc"])
def test_a_pow_render_refuses_a_batch_name_that_is_not_one_directory(tmp_path, experiment):
    """OD-12: the batch is a folder of the PoW results root, so its name is one plain
    directory name (scripts/lib/results_layout.py check_name), as for a VDF run."""
    with pytest.raises(SystemExit) as info:
        render(make_root(tmp_path), comparison_env("hashcash", "2", EXPERIMENT=experiment))
    assert "is not a results directory name" in str(info.value)


@pytest.mark.skipif(not SEED_PYTHON.exists(), reason="needs the SEED emulator venv")
def test_real_compile_of_a_two_by_two_render_gives_every_host_its_address(tmp_path):
    """The real seedemu accepts the explicit address of every host (MH-26)."""
    import subprocess
    root = multi_host_root(tmp_path)
    _real_compile(root, hosts_env("vdf", "2"))
    loaded = json.loads(subprocess.run(
        [str(SEED_PYTHON), "-c", "import json,sys,yaml;print(json.dumps(yaml.safe_load("
         "open(sys.argv[1]))))", str(root / "output" / "docker-compose.yml")],
        check=True, capture_output=True, text=True).stdout)
    hosts = {k for k in loaded["services"] if k.startswith("hnode_")}
    assert hosts == {"hnode_150_vdf-server", "hnode_151_legit-1", "hnode_151_legit-2",
                     "hnode_152_attacker-1", "hnode_152_attacker-2"}
    addresses = {name: [n.get("ipv4_address") for n in service["networks"].values()]
                 for name, service in loaded["services"].items() if name in hosts}
    assert addresses == {"hnode_150_vdf-server": ["10.150.0.100"],
                         "hnode_151_legit-1": ["10.151.0.101"],
                         "hnode_151_legit-2": ["10.151.0.102"],
                         "hnode_152_attacker-1": ["10.152.0.101"],
                         "hnode_152_attacker-2": ["10.152.0.102"]}


def test_comparison_manifest_records_the_anchors_foundation_commit(tmp_path):
    """D5 part 3: the run (and a calibration check, the same render) records the foundation
    commit its checkout's anchor names."""
    root = make_root(tmp_path)
    foundation = json.loads((root / ANCHOR_REL).read_text())["foundation_commit"]
    _commands, manifest = render(root, comparison_env("vdf", "1"))
    m = manifest_dict(manifest)
    assert m["foundation_commit"] == foundation != m["git_head"]
    assert len(foundation) == 40
