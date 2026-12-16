"""
Phase 6H: Real subprocess E2E test for attack_simulator stateless challenge flow.

Spawns a stateless-mode detection_server, runs attack_simulator against it,
and verifies the full challenge-response cycle completes over real sockets.

Requires data/vdf_params.txt (run 'python src/vdf/gen.py' first).
"""

import os
import subprocess
import sys

import pytest

from tests.dos.server.test_detection_server_stateless import (
    _find_free_port,
    _wait_for_server_ready,
    _start_stateless_server,
    _terminate_server,
    _make_test_master_key_file,
)

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
_PARAMS_FILE = os.path.join(_PROJECT_ROOT, "data", "vdf_params.txt")
_SIMULATOR_SCRIPT = os.path.join(_PROJECT_ROOT, "src", "dos", "attack_simulator.py")

SIMULATOR_TIMEOUT_SECONDS = 120


def _run_attack_simulator(port, num_connections=2, delay_ms=500):
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        _PROJECT_ROOT + os.pathsep + existing if existing else _PROJECT_ROOT
    )

    cmd = [
        sys.executable,
        _SIMULATOR_SCRIPT,
        "-t", "127.0.0.1",
        "-p", str(port),
        "-n", str(num_connections),
        "-d", str(delay_ms),
    ]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=SIMULATOR_TIMEOUT_SECONDS,
        cwd=_PROJECT_ROOT,
        env=env,
    )


class TestStatelessAttackSimulatorE2E:

    def test_simulator_completes_stateless_challenge(self, tmp_path):
        if not os.path.isfile(_PARAMS_FILE):
            pytest.fail(
                "data/vdf_params.txt not found -- run 'python src/vdf/gen.py' first"
            )

        key_path = _make_test_master_key_file(tmp_path)
        port = _find_free_port()

        server_process = _start_stateless_server(
            port, key_path, extra_args=["--max-conn", "1", "--window", "60"]
        )
        try:
            ready, server_lines = _wait_for_server_ready(
                server_process, timeout=10.0
            )
            assert ready, (
                f"Stateless server did not become ready within 10s.\n"
                f"Server stdout:\n{''.join(server_lines)}"
            )

            result = _run_attack_simulator(port, num_connections=2, delay_ms=500)

            sim_stdout = result.stdout
            sim_stderr = result.stderr

            assert result.returncode == 0, (
                f"Attack simulator exited with code {result.returncode}.\n"
                f"stdout:\n{sim_stdout}\n"
                f"stderr:\n{sim_stderr}"
            )

            assert "Stateless challenge parsed" in sim_stdout, (
                f"Simulator did not detect a stateless challenge.\n"
                f"stdout:\n{sim_stdout}"
            )

            assert "Stateless VDF proof sent" in sim_stdout, (
                f"Simulator did not send a stateless proof.\n"
                f"stdout:\n{sim_stdout}"
            )

            assert "Final server response" in sim_stdout, (
                f"Simulator did not receive a final server response.\n"
                f"stdout:\n{sim_stdout}"
            )

            assert "FATAL" not in sim_stdout, (
                f"Simulator stdout contains FATAL error.\n"
                f"stdout:\n{sim_stdout}"
            )

        finally:
            _terminate_server(server_process)
