"""M11 gate: one unified default growth model, DEFAULT_GROWTH_MODEL = "logistic".

All three default-selection sites (StatefulVDFSelector.__init__,
StatelessVDFSelector.__init__, the --growth-model CLI default) reference the
single shared symbol; explicit values always override; no default-selection
site repeats the literal. This module also owns the two sanctioned flagless
tests (CLI unit + real-server integration) — every other integration test
pins its growth model explicitly.
"""

import inspect
import logging
import os
import socket
import subprocess
import sys
import time

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf_selector import growth  # noqa: E402
from src.vdf_selector.stateful_vdf_selector import StatefulVDFSelector  # noqa: E402
from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector  # noqa: E402
from src.dos.detection_server import build_arg_parser  # noqa: E402

N, G = 1000003, 2


def _make_logger():
    lg = logging.getLogger("test-default-model")
    lg.handlers[:] = [logging.NullHandler()]
    lg.propagate = False
    lg.setLevel(logging.CRITICAL)
    return lg


class TestSharedConstant:
    def test_value_type_and_membership(self):
        assert isinstance(growth.DEFAULT_GROWTH_MODEL, str)
        assert growth.DEFAULT_GROWTH_MODEL == "logistic"
        assert growth.DEFAULT_GROWTH_MODEL in growth.SUPPORTED_GROWTH_MODELS

    def test_no_duplicate_default_literal_at_selection_sites(self):
        # The default objects at all three sites must BE the shared constant
        # (same object), proving no site re-spells the literal.
        sf = inspect.signature(StatefulVDFSelector.__init__)
        sl = inspect.signature(StatelessVDFSelector.__init__)
        assert sf.parameters["growth_model"].default is growth.DEFAULT_GROWTH_MODEL
        assert sl.parameters["growth_model"].default is growth.DEFAULT_GROWTH_MODEL
        parser = build_arg_parser()
        action = parser._option_string_actions["--growth-model"]
        assert action.default is growth.DEFAULT_GROWTH_MODEL

    def test_no_second_default_constant_in_tracked_source(self):
        # The literal "logistic" may appear in src/ only inside growth.py
        # (constant definition, SUPPORTED_GROWTH_MODELS registration, model
        # dispatch); no other src module may define or repeat it.
        offenders = []
        for root, _dirs, files in os.walk(os.path.join(PROJECT_ROOT, "src")):
            if "__pycache__" in root:
                continue
            for fn in files:
                if not fn.endswith(".py"):
                    continue
                path = os.path.join(root, fn)
                if path.endswith(os.path.join("vdf_selector", "growth.py")):
                    continue
                with open(path) as fh:
                    if '"logistic"' in fh.read().replace("'", '"'):
                        offenders.append(os.path.relpath(path, PROJECT_ROOT))
        assert offenders == []


class TestConstructorDefaults:
    def test_stateful_defaults_to_shared_constant(self):
        sel = StatefulVDFSelector(n=N, g=G, logger=_make_logger())
        assert sel.growth_model == growth.DEFAULT_GROWTH_MODEL == "logistic"

    def test_stateless_defaults_to_shared_constant(self):
        sel = StatelessVDFSelector(n=N, g=G, master_key=b"\x00" * 32,
                                   logger=_make_logger(),
                                   min_difficulty_t=1000,
                                   max_difficulty_t=64_000_000)
        assert sel._growth_model == growth.DEFAULT_GROWTH_MODEL == "logistic"

    def test_explicit_stateful_argument_overrides(self):
        sel = StatefulVDFSelector(n=N, g=G, logger=_make_logger(),
                                  growth_model="linear")
        assert sel.growth_model == "linear"

    def test_explicit_stateless_argument_overrides(self):
        sel = StatelessVDFSelector(n=N, g=G, master_key=b"\x00" * 32,
                                   logger=_make_logger(),
                                   min_difficulty_t=1000,
                                   max_difficulty_t=64_000_000,
                                   growth_model="step")
        assert sel._growth_model == "step"


class TestCLIDefault:
    def test_flagless_parse_uses_shared_constant(self):
        args = build_arg_parser().parse_args([])
        assert args.growth_model == growth.DEFAULT_GROWTH_MODEL == "logistic"

    def test_explicit_cli_value_overrides(self):
        args = build_arg_parser().parse_args(["--growth-model", "logarithmic"])
        assert args.growth_model == "logarithmic"

    def test_choices_derive_from_supported_set(self):
        parser = build_arg_parser()
        action = parser._option_string_actions["--growth-model"]
        assert list(action.choices) == sorted(growth.SUPPORTED_GROWTH_MODELS)


class TestFlaglessServerIntegration:
    """The single sanctioned flagless integration test: a real server started
    WITHOUT --growth-model must run the logistic default (observed via the
    existing init log line — no new logging added)."""

    def test_flagless_server_uses_logistic_default(self, tmp_path):
        params = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
        if not os.path.isfile(params):
            pytest.fail("data/vdf_params.txt not found — run src/vdf/gen.py first")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        env = os.environ.copy()
        env["PYTHONPATH"] = PROJECT_ROOT + os.pathsep + env.get("PYTHONPATH", "")
        # The server's logs go to this test's own directory (--logs-dir; F-16),
        # which does not change the growth model under test.
        logs_dir = tmp_path / "server_logs"
        log_path = os.path.join(logs_dir, "dos_detection.log")
        proc = subprocess.Popen(
            [sys.executable,
             os.path.join(PROJECT_ROOT, "src", "dos", "detection_server.py"),
             "--host", "127.0.0.1", "--port", str(port), "--hold-time", "0",
             "--logs-dir", str(logs_dir)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            cwd=PROJECT_ROOT, env=env,
        )
        try:
            deadline = time.time() + 10
            content = ""
            while time.time() < deadline:
                if os.path.exists(log_path):
                    with open(log_path) as fh:
                        content = fh.read()
                    if "initialized with" in content:
                        break
                time.sleep(0.2)
            assert ("StatefulVDFSelector initialized with "
                    f"'{growth.DEFAULT_GROWTH_MODEL}' growth model.") in content
        finally:
            proc.terminate()
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
