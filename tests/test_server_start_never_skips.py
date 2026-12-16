"""TESTQ-03 (the readiness audit of 2026-10-18; owner, 2026-10-19): a server that fails to start
in a test helper FAILS the tests, never skips them.

About 25 integration tests skipped when their server did not start (or when the parameters it
needs, or a free port, could not be had). The server runbook's Step 5 runs the suite with -q,
so a broken test environment on the server passed as extra skips, the only real-server-vs-replay
test (I4) included. Every such helper now calls pytest.fail. The scan below keeps it so: no
test source skips with a server-start, parameter or port message.
"""

import pathlib
import re

import pytest

TESTS = pathlib.Path(__file__).resolve().parent
SKIP_CALL = re.compile(r"(?:SkipTest|pytest\.skip|skipTest)\(\s*(?:f?\"([^\"]*)\"|f?'([^']*)')",
                       re.S)
START_FAILURE = re.compile(r"did not start|failed to generate vdf param|no free port|"
                           r"vdf_params\.txt not found", re.I)


def test_no_test_skips_on_a_server_that_fails_to_start():
    found = []
    for path in sorted(TESTS.rglob("*.py")):
        text = path.read_text()
        for match in SKIP_CALL.finditer(text):
            message = match.group(1) or match.group(2) or ""
            if START_FAILURE.search(message):
                line = text.count("\n", 0, match.start()) + 1
                found.append(f"{path.relative_to(TESTS)}:{line}: {message}")
    assert found == []


def test_a_helper_whose_server_does_not_start_fails(monkeypatch, tmp_path):
    """The split integration helper with a server that never listens: pytest.fail, so the
    class's tests are errors in the suite, not skips."""
    import sys
    sys.path.insert(0, str(TESTS / "dos" / "split_protocol"))
    import test_split_integration as tsi

    class Dead:
        def kill(self):
            pass

    monkeypatch.setattr(tsi, "_TMP", str(tmp_path))         # setUpModule's scratch directory
    monkeypatch.setattr(tsi, "_generate_params", lambda: (3233, 5))
    monkeypatch.setattr(tsi, "_popen_server", lambda *a, **kw: Dead())
    monkeypatch.setattr(tsi, "_wait_for_server", lambda *a, **kw: False)
    with pytest.raises(BaseException) as info:
        tsi.TestSplitStateful.setUpClass()
    assert info.type is pytest.fail.Exception, info.type
    assert "did not start" in str(info.value)
