"""F-16: the session guard in tests/conftest.py fails a test session that changes
<repo>/logs or <repo>/data, and passes one that writes only tmp_path.

Each case runs an inner pytest session in a fake repository (a copy of the real
tests/conftest.py, a logs/ and a data/ directory, and one inner test) under tmp_path.
The real <repo>/logs and <repo>/data are never touched.
"""

import os
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))

INNER = {
    "append_log": "open(os.path.join(REPO, 'logs', 'dos_detection.log'), 'a').write('x')",
    "create_log": "open(os.path.join(REPO, 'logs', 'new.log'), 'w').close()",
    "delete_log": "os.remove(os.path.join(REPO, 'logs', 'dos_detection.log'))",
    "touch_log": "os.utime(os.path.join(REPO, 'logs', 'dos_detection.log'), ns=(1, 1))",
    "create_data": "open(os.path.join(REPO, 'data', 'y.txt'), 'w').close()",
    "tmp_path_only": "(tmp_path / 'x.txt').write_text('fine')",
}
EXPECTED = {"append_log": "logs/dos_detection.log: modified",
            "create_log": "logs/new.log: created",
            "delete_log": "logs/dos_detection.log: deleted",
            "touch_log": "logs/dos_detection.log: modified",
            "create_data": "data/y.txt: created"}


def _fake_repo(root, action):
    repo = root / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "logs").mkdir()
    (repo / "logs" / "dos_detection.log").write_text("pre-existing\n")
    (repo / "data").mkdir()
    (repo / "data" / "vdf_params.txt").write_text("15\n2\n")
    (repo / "pytest.ini").write_text("[pytest]\n")
    shutil.copy2(os.path.join(HERE, "conftest.py"), repo / "tests" / "conftest.py")
    (repo / "tests" / "test_inner.py").write_text(
        "import os\n"
        "REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))\n\n\n"
        "def test_inner(tmp_path):\n"
        f"    {INNER[action]}\n")
    return repo


def _inner_session(repo):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST_")}
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                           "--basetemp", str(repo.parent / "inner_basetemp"), "tests"],
                          cwd=str(repo), env=env, capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize("action", sorted(EXPECTED))
def test_the_guard_fails_a_session_that_changes_logs_or_data(tmp_path, action):
    r = _inner_session(_fake_repo(tmp_path, action))
    assert r.returncode == 1, r.stdout[-3000:]
    assert "1 passed, 1 error" in r.stdout, r.stdout[-3000:]
    assert EXPECTED[action] in r.stdout, r.stdout[-3000:]


def test_the_guard_passes_a_session_that_writes_only_tmp_path(tmp_path):
    r = _inner_session(_fake_repo(tmp_path, "tmp_path_only"))
    assert r.returncode == 0, r.stdout[-3000:]
    assert "1 passed" in r.stdout and "error" not in r.stdout, r.stdout[-3000:]
