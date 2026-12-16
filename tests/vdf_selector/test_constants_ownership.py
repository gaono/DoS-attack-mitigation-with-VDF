"""R15 gate: constants live with their semantic owner, with exactly one
authoritative definition each and compatibility imports preserved.

Ownership map:
  shared difficulty envelope  -> src/vdf_selector/growth.py
  stateful adaptive policy    -> src/vdf_selector/stateful_vdf_selector.py
  server runtime defaults     -> src/dos/constants.py
  token/protocol invariants   -> src/vdf_selector/constants.py (unchanged)
"""

import os
import re
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf_selector import growth  # noqa: E402
import src.vdf_selector.stateful_vdf_selector as stateful_mod  # noqa: E402
import src.dos.constants as dos_constants  # noqa: E402
import src.dos.detection_server as server_mod  # noqa: E402
from src.vdf_selector.constants import DEFAULT_PARAMETER_VERSION  # noqa: E402


class TestEnvelopeConstants:
    def test_values_and_derivation(self):
        assert growth.DEFAULT_INITIAL_BASE_T == 5000
        assert growth.MAX_TIME_PARAMETER == growth.DEFAULT_INITIAL_BASE_T * 1_000
        assert growth.MAX_TIME_PARAMETER == 5_000_000

    def test_compatibility_reexports_are_same_objects(self):
        assert stateful_mod.DEFAULT_INITIAL_BASE_T is growth.DEFAULT_INITIAL_BASE_T
        assert stateful_mod.MAX_TIME_PARAMETER is growth.MAX_TIME_PARAMETER
        assert server_mod.DEFAULT_INITIAL_BASE_T is growth.DEFAULT_INITIAL_BASE_T

    def test_single_authoritative_definition(self):
        # An assignment `DEFAULT_INITIAL_BASE_T = <literal>` may exist only
        # in growth.py; every other src occurrence must be an import.
        pattern = re.compile(r"^\s*DEFAULT_INITIAL_BASE_T\s*=\s*\d", re.M)
        offenders = []
        for root, _dirs, files in os.walk(os.path.join(PROJECT_ROOT, "src")):
            if "__pycache__" in root:
                continue
            for fn in files:
                if not fn.endswith(".py"):
                    continue
                path = os.path.join(root, fn)
                if pattern.search(open(path).read()) and not \
                        path.endswith(os.path.join("vdf_selector", "growth.py")):
                    offenders.append(os.path.relpath(path, PROJECT_ROOT))
        assert offenders == []


class TestAdaptivePolicyConstants:
    def test_stay_in_stateful_module(self):
        text = open(os.path.join(PROJECT_ROOT, "src", "vdf_selector",
                                 "stateful_vdf_selector.py")).read()
        assert "MAX_BASE_T_MULTIPLIER = 8" in text
        assert "LOAD_THRESHOLD_HIGH = 10" in text
        assert "LOAD_THRESHOLD_LOW = 3" in text
        assert not hasattr(growth, "MAX_BASE_T_MULTIPLIER")
        assert not hasattr(growth, "LOAD_THRESHOLD_HIGH")
        assert not hasattr(growth, "LOAD_THRESHOLD_LOW")


class TestServerRuntimeConstants:
    def test_authoritative_in_dos_constants(self):
        assert dos_constants.DEFAULT_HOST == '127.0.0.1'
        assert dos_constants.DEFAULT_PORT == 65432
        assert dos_constants.DEFAULT_TIME_WINDOW == 60
        assert dos_constants.DEFAULT_MAX_CONN_PER_IP == 5
        assert dos_constants.DEFAULT_CLIENT_TIMEOUT == 43200
        assert dos_constants.DEFAULT_HOLD_TIME == 30
        assert dos_constants.LOAD_ADJUST_INTERVAL == 30
        assert dos_constants.DEFAULT_DRAIN_TIMEOUT == 300
        assert dos_constants.DEFAULT_DECAY_INTERVAL == 30
        assert dos_constants.DEFAULT_ESCALATION_TTL == 300
        assert dos_constants.DEFAULT_MAX_TRACKED_SOURCES == 10000
        assert dos_constants.DEFAULT_POLICY_VERSION == 1

    def test_detection_server_aliases_preserved(self):
        # Tests and callers import/patch these on the server module.
        for name in ("DEFAULT_HOST", "DEFAULT_PORT", "DEFAULT_TIME_WINDOW",
                     "DEFAULT_MAX_CONN_PER_IP", "DEFAULT_HOLD_TIME",
                     "LOAD_ADJUST_INTERVAL", "DEFAULT_DRAIN_TIMEOUT",
                     "DEFAULT_DECAY_INTERVAL", "DEFAULT_ESCALATION_TTL",
                     "DEFAULT_MAX_TRACKED_SOURCES", "DEFAULT_POLICY_VERSION"):
            assert getattr(server_mod, name) == getattr(dos_constants, name), name
        # historical local name kept as an alias of the relocated constant
        assert server_mod.DEFAULT_TIMEOUT == dos_constants.DEFAULT_CLIENT_TIMEOUT

    def test_cli_and_ctor_defaults_use_named_constants(self):
        parser = server_mod.build_arg_parser()
        args = parser.parse_args([])
        assert args.hold_time == dos_constants.DEFAULT_HOLD_TIME
        assert args.policy_version == dos_constants.DEFAULT_POLICY_VERSION
        assert args.parameter_version == DEFAULT_PARAMETER_VERSION

    def test_stateless_scope_default_uses_named_constant(self):
        import inspect
        from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector
        sig = inspect.signature(StatelessVDFSelector.__init__)
        assert sig.parameters["scope_id"].default is dos_constants.DEFAULT_SCOPE_ID
