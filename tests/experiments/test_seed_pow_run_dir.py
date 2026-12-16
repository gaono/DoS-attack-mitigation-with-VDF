"""S-2: a PoW comparison run lives under its server's own results root.

The PoW server writes only under experiments/results/pow-<backend>/ (the output-root
guard of src/pow/server.py, check_output_path), so a comparison run of a PoW arm lives in
experiments/results/pow-hashcash/seed-comparison/<experiment>/<stamp>_r<idx>/ or
experiments/results/pow-equix/seed-comparison/<experiment>/<stamp>_r<idx>/, in its batch's
folder (OD-12). A VDF run stays in
experiments/results/<class>/<experiment>/stateless/<stamp>_r<idx>/ (scripts/lib/
results_layout.py; the render harness pins the host class exp-pc).

The first smoke put the PoW runs in the VDF layout and every PoW server refused its run
directory (exit 2). The render tests only read the commands, so the real-server test here
runs them:

- the comparison topology is rendered (stub seedemu, seed_render.py) into a scratch
  checkout with the real frozen records, and src/ is copied into it, so the checkout is
  what /vdf is in a node (the server's repository root is the directory above its src/);
- the rendered server wrapper and the rendered legit client run with only these
  substitutions: /vdf -> the scratch checkout, python3 -> this interpreter, the node
  addresses -> 127.0.0.1 and a free port, and no warm-up sleep;
- Equi-X loads the real libequix.so from its default host path (POW_EQUIX_LIBRARY unset).

No Docker, no network.
"""

import csv
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SEED_DIR / "lib"))

import seed_arms  # noqa: E402
import seed_render  # noqa: E402

from seed_comparison_root import (  # noqa: E402
    CAMPAIGN_FIXTURE, CAMPAIGN_REL, EQ_FROZEN, EQ_REL, HC_REL, HOST_LIBEQUIX, LIBEQUIX_SHA,
    POW_RUN_DIR_REL, RUN_NAME, comparison_env, make_root,
)

RECORDS = {"hashcash": HC_REL, "equix": EQ_REL}
needs_libequix = pytest.mark.skipif(not HOST_LIBEQUIX.is_file(),
                                    reason="needs the host libequix.so")
POW_ARMS = ["hashcash", pytest.param("equix", marks=needs_libequix)]


def render(root, env):
    return seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", root, env)


def manifest_dict(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def pow_env(arm, k="1", **extra):
    env = comparison_env(arm, k, POW_CALIBRATION_FILE=RECORDS[arm], **extra)
    if arm == "equix":
        env["HOME"] = str(pathlib.Path.home())     # the real libequix.so (D-7 preflight)
    return env


def output_paths(server):
    """Every path the PoW server command writes: its output flags and its stdout."""
    words = server.split(" ")
    flagged = [words[i + 1] for i, w in enumerate(words)
               if w in ("--metrics-csv-path", "--verdicts-jsonl-path", "--logs-dir",
                        "--pow-selector-metrics-path")]
    return flagged + re.findall(r"> (\S+) 2>&1", server)


# --- the rendered layout --------------------------------------------------------------

@pytest.mark.parametrize("arm", POW_ARMS)
def test_a_pow_comparison_run_lives_under_its_server_results_root(tmp_path, arm):
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN))
    commands, manifest = render(root, pow_env(arm, "4"))
    rel = POW_RUN_DIR_REL[arm]
    m = manifest_dict(manifest)
    assert m["run_dir"] == rel and m["experiment"] == "seed-comparison"
    assert (m["logs_dir"], m["ctrl_dir"]) == (f"{rel}/server_logs", f"{rel}/ctrl")
    assert (root / "output" / ".scenario").read_text().splitlines()[3] == rel
    assert (root / rel / "run_manifest.txt").is_file()
    assert stat.S_ISFIFO(os.stat(root / rel / "ctrl" / "server.stop").st_mode)
    (server,) = [c for c in commands["vdf-server"] if "-m src.pow.server" in c]
    paths = output_paths(server)
    # 6 outputs since F-18 added ctrl/server.affinity (the observed server CPUs)
    assert len(paths) == 6 and all(p.startswith(f"/vdf/{rel}/") for p in paths), paths
    assert f"/vdf/{rel}/ctrl/server.affinity" in paths
    # every node writes into this run directory only
    every = " ".join(c for cmds in commands.values() for c in cmds)
    written = re.findall(r"/vdf/experiments/results/\S+", every)
    assert written and all(p.startswith(f"/vdf/{rel}/") for p in written)
    for results_class in ("exp-pc", "exp-h100", "misc"):     # no VDF run directory at all
        assert not (root / "experiments" / "results" / results_class).exists()


def test_a_pow_run_of_a_named_experiment_records_the_experiment(tmp_path):
    root = make_root(tmp_path)
    _commands, manifest = render(root, pow_env("hashcash", "1",
                                               EXPERIMENT="seed-smoke-20261007T000000Z"))
    m = manifest_dict(manifest)
    assert m["run_dir"] == ("experiments/results/pow-hashcash/seed-comparison/"
                            f"seed-smoke-20261007T000000Z/{RUN_NAME}")       # OD-12
    assert m["experiment"] == "seed-smoke-20261007T000000Z"


def test_a_vdf_run_stays_in_its_experiment_directory(tmp_path):
    root = make_root(tmp_path)
    _commands, manifest = render(root, comparison_env("vdf", "1",
                                                      EXPERIMENT="seed-smoke-20261007T000000Z"))
    assert manifest_dict(manifest)["run_dir"] == \
        f"experiments/results/exp-pc/seed-smoke-20261007T000000Z/stateless/{RUN_NAME}"


def test_the_seed_pow_roots_are_the_pow_server_roots():
    sys.path.insert(0, str(PROJECT_ROOT))
    from src.pow.backends import BACKEND_RESULTS_ROOTS
    for arm, rel in RECORDS.items():
        backend = json.loads((PROJECT_ROOT / rel).read_text())["backend"]
        assert seed_arms.POW_RESULTS_ROOTS[arm] == BACKEND_RESULTS_ROOTS[backend]
    assert set(seed_arms.POW_RESULTS_ROOTS) == {"hashcash", "equix"}


# --- the real PoW server in the rendered run directory -----------------------------------

def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _on_this_host(command, root, port):
    """A rendered node command, run on this host instead of in a node."""
    out = re.sub(r"/vdf(?=[/ ;]|$)", str(root), command)
    for old, new in ((" python3 -u -m ", f" {sys.executable} -u -m "),
                     ("--host 0.0.0.0 --port 65432 ", f"--host 127.0.0.1 --port {port} "),
                     ("-t 10.150.0.100 -p 65432 ", f"-t 127.0.0.1 -p {port} ")):
        out = out.replace(old, new)
    return re.sub(r"^\( sleep \d+ && ", "( ", out)


def _server_alive(ctrl):
    """False once the server process the wrapper started is gone or a zombie."""
    try:
        pid = int((ctrl / "server.pid").read_text())
        with open(f"/proc/{pid}/stat") as fh:
            return fh.read().rsplit(")", 1)[1].split()[0] != "Z"
    except ValueError:
        return True                 # the pid file is being written
    except OSError:
        return not (ctrl / "server.pid").exists()


def _kill_group(proc):
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=10)


def _release(fifo):
    """Writes the stop FIFO if the server wrapper is reading it (never blocks)."""
    try:
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
    except OSError:
        return False
    try:
        os.write(fd, b"stop\n")
    finally:
        os.close(fd)
    return True


def _read(path):
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


@pytest.mark.parametrize("arm", POW_ARMS)
def test_the_real_pow_server_runs_in_the_rendered_comparison_run_dir(tmp_path, arm):
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN))
    # the checkout's own campaign manifest (copied by make_root): read, never written (item D)
    campaign_before = ((root / CAMPAIGN_REL).read_bytes(), (root / CAMPAIGN_REL).stat().st_mtime_ns)
    # Rendered with the campaign's pinned counts (F-01); the host replay below shortens the
    # legit client to two requests, which is all this run-directory check needs.
    commands, manifest = render(root, pow_env(arm, "1"))
    rd = root / manifest_dict(manifest)["run_dir"]
    shutil.copytree(PROJECT_ROOT / "src", root / "src",
                    ignore=shutil.ignore_patterns("__pycache__"))
    port = _free_port()
    (server,) = [c for c in commands["vdf-server"] if "-m src.pow.server" in c]
    (legit,) = [c for c in commands["legit-1"] if "-m src.split_client.client" in c]
    assert "--count 10 --interval 2.0 " in legit
    legit = legit.replace("--count 10 --interval 2.0 ", "--count 2 --interval 0.5 ")
    server, legit = _on_this_host(server, root, port), _on_this_host(legit, root, port)
    assert "/vdf" not in server + legit and "10.150.0.100" not in legit
    assert f" {sys.executable} -u -m src.pow.server " in server
    assert f" {sys.executable} -u -m src.split_client.client " in legit
    assert f"--host 127.0.0.1 --port {port} " in server and f"-t 127.0.0.1 -p {port} " in legit
    assert "--allow-test-calibration" not in server + legit
    env = {k: v for k, v in os.environ.items()
           if k not in ("POW_EQUIX_LIBRARY", "VDF_TRACE_FILE", "PYTHONPATH")}
    log, ctrl = rd / "server.log", rd / "ctrl"
    # As SEED's start.sh runs it: in the background, then wait.
    wrapper = subprocess.Popen(["bash", "-c", server + " &\nwait"], env=env,
                               start_new_session=True)
    client = None
    try:
        deadline = time.monotonic() + 60
        while "Server listening on" not in _read(log) and _server_alive(ctrl) \
                and time.monotonic() < deadline:
            time.sleep(0.05)
        assert "Server listening on" in _read(log), f"the server did not start:\n{_read(log)}"
        client = subprocess.Popen(["bash", "-c", legit], env=env, start_new_session=True)
        assert client.wait(timeout=120) == 0
        assert _release(ctrl / "server.stop"), "the server wrapper is not reading its stop FIFO"
        assert wrapper.wait(timeout=60) == 0
    finally:
        if wrapper.poll() is None:
            _release(ctrl / "server.stop")
            try:
                wrapper.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
        _kill_group(wrapper)
        if client is not None:
            _kill_group(client)

    # it stopped cleanly
    assert (ctrl / "server.exit").read_text().strip() == "0"
    text = _read(log)
    terminations = [l for l in text.splitlines() if l.startswith("[*] TERMINATION ")]
    assert len(terminations) == 1, text
    assert " output=complete " in terminations[0] and terminations[0].endswith(" exit=0")
    assert not [l for l in text.splitlines() if "Traceback (most recent call last)" in l
                or (l.startswith("[!]") and "error" in l.lower())], text
    # it accepted the honest client: one request granted, one challenged and redeemed
    rows = [json.loads(l) for l in (rd / "clients" / "legit-1.jsonl").read_text().splitlines()]
    assert [r["outcome"] for r in rows] == ["completed_granted", "completed_redeemed"]
    cid = seed_arms.campaign_record(
        seed_arms.load_campaign_manifest_file(str(CAMPAIGN_FIXTURE)), arm)[0]   # D5: v10 copy
    backend = json.loads((PROJECT_ROOT / RECORDS[arm]).read_text())["backend"]
    assert (rows[1]["arm"], rows[1]["backend"], rows[1]["calibration_id"]) == ("pow", backend, cid)
    assert (ctrl / "legit-1.exit").read_text().strip() == "0"
    verdicts = [json.loads(l) for l in (rd / "phase_b_verdicts.jsonl").read_text().splitlines()]
    assert [(v["result"], v["calibration_id"]) for v in verdicts] == [("valid", cid)]
    with open(rd / "metrics.csv", newline="") as fh:
        final = list(csv.DictReader(fh))[-1]
    assert (final["phase_b_attempts"], final["phase_b_successes"]) == ("1", "1")
    assert json.loads((rd / "pow_selector_metrics.json").read_text())
    # ... and wrote every output in the rendered run directory, nothing elsewhere
    assert {p.name for p in (rd / "server_logs").iterdir()} >= {
        "dos_detection.log", "connections_start.log", "connections_end.log",
        "connections_start.csv", "connections_end_sorted.csv"}
    assert "Phase B verdict" in _read(rd / "server_logs" / "dos_detection.log")
    assert not (root / "logs").exists()
    # the checkout's own campaign manifest (copied by make_root) is not an output: it is left
    # out of the listing only because neither its bytes nor its mtime changed
    assert ((root / CAMPAIGN_REL).read_bytes(),
            (root / CAMPAIGN_REL).stat().st_mtime_ns) == campaign_before
    written = sorted(str(p.relative_to(root)) for p in (root / "experiments").rglob("*")
                     if (p.is_file() or p.is_fifo()) and str(p.relative_to(root)) != CAMPAIGN_REL)
    assert written and all(p.startswith(POW_RUN_DIR_REL[arm] + "/") for p in written), written
    if arm == "equix":
        assert hashlib.sha256(HOST_LIBEQUIX.read_bytes()).hexdigest() == LIBEQUIX_SHA
