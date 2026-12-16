"""F-20: the VDF server's parameter sources.

N and g come only from --params-file (default DEFAULT_PARAMS_FILE, data/vdf_params.txt
beside the package); the challenge T comes only from --base-t (default
DEFAULT_INITIAL_BASE_T). Two apparent sources are not sources:
- the VDF_PARAMS_FILE environment variable, set only by the SEED attack topology (to
  this server's own default file) and never read by any code. A value that names
  another file than the one the server reads is now refused at startup (exit 2, before
  anything is written), so it can no longer suggest a parameter set that is not in use;
  the SEED value names the same file and is accepted;
- line 3 of the parameter file (T=10000), read only by the standalone eval.py/vrfy.py.

In-process servers are built with setup_logging replaced (silent loggers) and logs_dir
in tmp_path, and never bind a socket. The CLI tests start the real server (127.0.0.1,
ephemeral port, --logs-dir in tmp_path) and stop it with SIGTERM. data/vdf_params.txt is
only read.
"""

import logging
import os
import signal
import subprocess
import sys
import threading
import time
from unittest.mock import patch

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import src.dos.detection_server as ds  # noqa: E402
from src.dos.constants import SELECTOR_MODE_STATEFUL, SELECTOR_MODE_STATELESS  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402
from src.vdf_selector.growth import DEFAULT_INITIAL_BASE_T  # noqa: E402

MODES = (SELECTOR_MODE_STATEFUL, SELECTOR_MODE_STATELESS)


def _modulus(exclude=None):
    while True:
        n = vdf_lib.generate_rsa_modulus_for_setup(32)  # 64-bit, fast
        if n != exclude:
            return n


def _params(path, n, *extra):
    path.write_text("".join(f"{v}\n" for v in (n, 2, *extra)))
    return str(path)


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.delenv("VDF_MASTER_KEY", raising=False)  # stateless: ephemeral key
    monkeypatch.delenv("VDF_TRACE_FILE", raising=False)
    built = []

    def silent_loggers(**_kwargs):
        loggers = []
        for name in ("attack", "conn_start", "conn_end"):
            logger = logging.getLogger(f"test_params_source.{name}")
            logger.propagate = False
            if not logger.handlers:
                logger.addHandler(logging.NullHandler())
            loggers.append(logger)
        return tuple(loggers)

    def build(mode, **kwargs):
        with patch.object(ds, "setup_logging", side_effect=silent_loggers):
            s = ds.Server("127.0.0.1", 0, 60, 5, "constant", 0.0, 0, selector_mode=mode,
                          logs_dir=str(tmp_path / f"logs-{mode}-{len(built)}"), **kwargs)
        built.append(s)
        return s

    yield build
    for s in built:
        for f in (s._stream_start_file, s._stream_end_file):
            if f is not None and not f.closed:
                f.close()
        s._close_verdict_writer()


# ------------------------------------------------------------------ the canonical source wins

def test_the_default_params_file_is_data_vdf_params_beside_the_package():
    assert os.path.relpath(ds.DEFAULT_PARAMS_FILE, ds.PROJECT_ROOT) == \
        os.path.join("data", "vdf_params.txt")


@pytest.mark.parametrize("mode", MODES)
def test_vdf_params_file_never_overrides_params_file(server, tmp_path, monkeypatch, mode):
    n = _modulus()
    monkeypatch.setenv("VDF_PARAMS_FILE", _params(tmp_path / "decoy.txt", _modulus(exclude=n)))
    assert server(mode, params_file=_params(tmp_path / "params.txt", n)).vdf_selector._n == n


def test_vdf_params_file_never_overrides_the_default(server, tmp_path, monkeypatch):
    with open(ds.DEFAULT_PARAMS_FILE) as f:
        canonical_n = int(f.readline())
    monkeypatch.setenv("VDF_PARAMS_FILE", _params(tmp_path / "decoy.txt", _modulus()))
    assert server(SELECTOR_MODE_STATEFUL).vdf_selector._n == canonical_n


@pytest.mark.parametrize("mode", MODES)
def test_line_3_of_the_params_file_is_not_the_challenge_t(server, tmp_path, mode):
    selector = server(mode, params_file=_params(tmp_path / "params.txt", _modulus(),
                                                10000)).vdf_selector
    issue = (selector.generate_challenge if mode == SELECTOR_MODE_STATEFUL
             else selector.issue_challenge)
    t, _ = issue("192.0.2.1", 1)
    assert t == DEFAULT_INITIAL_BASE_T != 10000


# ------------------------------------------------------------------ the deprecation error

def test_params_env_conflict(tmp_path, monkeypatch):
    params = tmp_path / "params.txt"
    params.write_text("15\n2\n")
    link = tmp_path / "link.txt"
    link.symlink_to(params)
    monkeypatch.chdir(tmp_path)
    assert ds.params_env_conflict(str(params), environ={}) is None
    assert ds.params_env_conflict(str(params), environ={"VDF_PARAMS_FILE": ""}) is None
    for same in (str(params), "params.txt", str(link)):
        assert ds.params_env_conflict(str(params), environ={"VDF_PARAMS_FILE": same}) is None
    message = ds.params_env_conflict(str(params),
                                     environ={"VDF_PARAMS_FILE": str(tmp_path / "other.txt")})
    assert "VDF_PARAMS_FILE" in message and "--params-file" in message
    assert str(params) in message and str(tmp_path / "other.txt") in message


def test_the_seed_value_names_the_container_default():
    """The SEED attack command runs the server from /vdf with no --params-file and
    VDF_PARAMS_FILE=/vdf/data/vdf_params.txt: the same file, so it is accepted."""
    rel = os.path.relpath(ds.DEFAULT_PARAMS_FILE, ds.PROJECT_ROOT)
    container_default = os.path.join("/vdf", rel)
    assert container_default == "/vdf/data/vdf_params.txt"
    assert ds.params_env_conflict(container_default,
                                  environ={"VDF_PARAMS_FILE": "/vdf/data/vdf_params.txt"}) is None


def _start_cli(tmp_path, params, env_value):
    env = {k: v for k, v in os.environ.items() if k not in ("VDF_TRACE_FILE", "VDF_PARAMS_FILE")}
    if env_value is not None:
        env["VDF_PARAMS_FILE"] = env_value
    env["PYTHONUNBUFFERED"] = "1"  # the listening line is read while the server runs
    logs = tmp_path / "logs"
    proc = subprocess.Popen(
        [sys.executable, "-m", "src.dos.detection_server", "--host", "127.0.0.1", "--port", "0",
         "--params-file", params, "--logs-dir", str(logs), "--metrics-interval", "0",
         "--drain-timeout", "5"],
        cwd=PROJECT_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return proc, logs


def test_the_cli_refuses_a_vdf_params_file_naming_another_file(tmp_path):
    params = _params(tmp_path / "params.txt", _modulus())
    proc, logs = _start_cli(tmp_path, params, _params(tmp_path / "decoy.txt", _modulus()))
    try:
        out, err = proc.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        proc.terminate()
        proc.communicate(timeout=20)
        pytest.fail("the server started despite a VDF_PARAMS_FILE naming another file")
    assert proc.returncode == 2, out[-2000:] + err[-2000:]
    assert "VDF_PARAMS_FILE" in err and "--params-file" in err
    assert not logs.exists()  # refused before the server writes anything


@pytest.mark.parametrize("env_value", [None, "same"], ids=["unset", "same_file"])
def test_the_cli_runs_as_before_without_a_conflicting_value(tmp_path, env_value):
    params = _params(tmp_path / "params.txt", _modulus())
    proc, logs = _start_cli(tmp_path, params, params if env_value == "same" else None)
    lines = []
    reader = threading.Thread(target=lambda: lines.extend(proc.stdout), daemon=True)
    reader.start()
    deadline = time.monotonic() + 30
    while not any("Server listening on" in line for line in lines):
        if proc.poll() is not None or time.monotonic() > deadline:
            proc.kill()
            proc.wait(timeout=20)
            pytest.fail("the server did not start: " + "".join(lines) + proc.stderr.read())
        time.sleep(0.05)
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=30) == 0
    reader.join(timeout=10)
    proc.stderr.close()
    assert any(line.startswith("[*] TERMINATION reason=signal") for line in lines), lines
    assert (logs / "dos_detection.log").is_file()
