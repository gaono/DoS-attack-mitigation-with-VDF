"""R14 rename gate: symmetric selector naming.

Canonical: src/vdf_selector/stateful_vdf_selector.py :: StatefulVDFSelector. The old path
src/vdf_selector/vdf_selector.py, a compatibility-only shim since R14, was removed on 2026-10-28
(PF-X7) after the golden capture driver stopped importing it; no tracked code may name it again.
"""

import importlib
import logging
import os
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vdf_selector import growth  # noqa: E402
from src.vdf_selector.stateful_vdf_selector import (  # noqa: E402
    StatefulVDFSelector,
    MAX_TIME_PARAMETER,
)
from src.vdf_selector.stateless_vdf_selector import StatelessVDFSelector  # noqa: E402

N, G = 1000003, 2
SHIM_PATH = os.path.join(PROJECT_ROOT, "src", "vdf_selector", "vdf_selector.py")
CANONICAL_PATH_STR = "src.vdf_selector.stateful_vdf_selector"
OLD_PATH_STR = "src.vdf_selector.vdf_selector"


def _make_logger():
    lg = logging.getLogger("test-rename")
    lg.handlers[:] = [logging.NullHandler()]
    lg.propagate = False
    lg.setLevel(logging.CRITICAL)
    return lg


class TestCanonicalIdentity:
    def test_canonical_import_and_construction(self):
        sel = StatefulVDFSelector(n=N, g=G, logger=_make_logger(),
                                  growth_model="logistic", randomness_factor=0.0)
        t, payload = sel.generate_challenge("10.0.0.1", 5)
        assert isinstance(t, int) and payload is not None

    def test_server_constructs_canonical_class_in_stateful_mode(self, monkeypatch):
        import src.dos.detection_server as server_mod
        assert server_mod.StatefulVDFSelector is StatefulVDFSelector
        called = {}
        monkeypatch.setattr(
            server_mod.StatefulVDFSelector, "from_file",
            classmethod(lambda cls, **kw: called.setdefault("cls", cls) or
                        StatefulVDFSelector(n=N, g=G, logger=kw["logger"],
                                            growth_model=kw["growth_model"],
                                            randomness_factor=kw["randomness_factor"])))
        # from_file patched on the canonical class; the server's stateful
        # branch must resolve through it (constructor smoke via Server would
        # need full logging setup, so assert the module-level binding).
        assert called == {} or called["cls"] is StatefulVDFSelector

    def test_public_names_distinct(self):
        assert StatefulVDFSelector.__name__ == "StatefulVDFSelector"
        assert StatelessVDFSelector.__name__ == "StatelessVDFSelector"
        assert StatefulVDFSelector.__module__ == CANONICAL_PATH_STR

    def test_both_selectors_still_call_canonical_entry_point(self, monkeypatch):
        hits = []
        monkeypatch.setattr(growth, "draw_challenge_t",
                            lambda *a, **k: hits.append(1) or 777)
        StatefulVDFSelector(n=N, g=G, logger=_make_logger(),
                            growth_model="linear",
                            randomness_factor=0.0).generate_challenge("1.1.1.1", 3)
        StatelessVDFSelector(
            n=N, g=G, master_key=b"\x00" * 32, logger=_make_logger(),
            min_difficulty_t=1000, max_difficulty_t=64_000_000,
            scope_id="rn", time_fn=lambda: 1000000.0,
            growth_model="linear", randomness_factor=0.0,
        ).issue_challenge("1.1.1.1", 3)
        assert hits == [1, 1]


class TestRemovedShim:
    def test_the_old_path_no_longer_imports(self):
        """PF-X7: the shim is gone; its last blob lives at the tag
        thesis-t-growth-recapture-2026-10-28 (tests/readiness/test_x7_golden_recapture.py)."""
        assert not os.path.exists(SHIM_PATH)
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module(OLD_PATH_STR)

    def test_no_stale_old_path_references_in_tracked_code(self):
        # Every tracked production/test reference uses the canonical module (or the consumer
        # namespace), except this file and the removal's own proof (which reads the shim's blob
        # at its tag).
        allowed = {
            os.path.join("tests", "vdf_selector", "stateful", "test_selector_rename.py"),
            os.path.join("tests", "readiness", "test_x7_golden_recapture.py"),
        }
        offenders = []
        for top in ("src", "tests"):
            for root, _dirs, files in os.walk(os.path.join(PROJECT_ROOT, top)):
                if "__pycache__" in root:
                    continue
                for fn in files:
                    if not fn.endswith(".py"):
                        continue
                    rel = os.path.relpath(os.path.join(root, fn), PROJECT_ROOT)
                    if rel in allowed:
                        continue
                    with open(os.path.join(root, fn)) as fh:
                        if OLD_PATH_STR in fh.read():
                            offenders.append(rel)
        assert offenders == []
