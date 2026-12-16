"""Repository-state guard for the whole test suite (F-16).

Tests must not write <repo>/logs (every server they start gets --logs-dir / logs_dir=;
tests of the default paths run a temporary copy of src/) or <repo>/data. Both trees are
recorded when the session starts, and the session fails if they differ at its end. The
guard only reads: it never writes, restores or deletes, and it reports names, sizes and
mtimes, never contents or digests (data/master.key is a secret).

The flag-less calibration tools compat_check.main and run_vdf_cvdf.main, which some
tooling tests run, back up the three server logs and restore them byte- and
mtime-identically (F-11); they are within this guard as long as they restore.
"""

import hashlib
import os
import subprocess

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARDED = ("logs", "data")
_BEFORE = pytest.StashKey[dict]()


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_state(root):
    """{relative path: entry} for every directory and file under root; None if absent."""
    if not os.path.isdir(root):
        return None
    state = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in dirnames:
            state[os.path.relpath(os.path.join(dirpath, name), root) + "/"] = ("dir",)
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            try:
                st = os.lstat(path)
                digest = (_sha256(path) if os.path.isfile(path) and not os.path.islink(path)
                          else None)
            except OSError as exc:  # vanished or unreadable mid-walk
                state[rel] = ("error", type(exc).__name__)
                continue
            state[rel] = ("file", digest, st.st_size, st.st_mtime_ns)
    return state


def repo_state(repo_root=REPO_ROOT):
    return {d: tree_state(os.path.join(repo_root, d)) for d in GUARDED}


def describe_changes(before, after):
    problems = []
    for d in GUARDED:
        b, a = before.get(d), after.get(d)
        if b == a:
            continue
        if b is None or a is None:
            problems.append(f"{d}/ was {'created' if b is None else 'removed'}")
            continue
        for rel in sorted(set(b) | set(a)):
            if rel not in b:
                problems.append(f"{d}/{rel}: created")
            elif rel not in a:
                problems.append(f"{d}/{rel}: deleted")
            elif b[rel] != a[rel]:
                problems.append(f"{d}/{rel}: modified (size, mtime_ns) "
                                f"{b[rel][2:]} -> {a[rel][2:]}")
    return problems


def pytest_configure(config):
    # An exported VDF_TRACE_FILE would make every server and VDF tool the suite starts
    # trace into that file; tests that need tracing set it themselves (monkeypatch).
    os.environ.pop("VDF_TRACE_FILE", None)


# The public release starts from a single commit. These tests compare the tree with commits of the
# development history that precedes it, so they run only where that history is present.
HISTORY_COMMIT = "13fdae83fea57edc3d4f87e0056fc164605536c8"
HISTORY_TESTS = frozenset({
    "test_seed_aggregate_campaign.py::test_v10_and_docker_aggregates_are_byte_identical",
    "test_seed_calibration_binding.py::"
    "test_b3_the_two_job_592_files_pass_cal_1_at_this_checkouts_commit",
    "test_pow_calibration_tooling.py::test_ancestry_anchors_keep_separate_foundations_and_manifests",
    "test_pow_calibration_tooling.py::test_head_ancestry_on_real_repository_history",
    "test_b2_analysis.py::"
    "test_v10_aggregation_is_unchanged_but_for_the_schema_and_the_cross_arm_rf",
    "test_b3_time_bounded.py::test_v10_validation_is_unchanged",
    "test_b4_saturation.py::test_v10_validation_is_unchanged",
    "test_b5_validator_gaps.py::test_a_phase_b_connection_without_its_end_row_is_void",
    "test_b5_validator_gaps.py::test_v10_validation_is_unchanged",
    "test_c2_v11_tooling.py::test_the_v10_copy_loads_as_before",
    "test_c2_v11_tooling.py::test_v10_aggregation_is_unchanged",
    "test_c2_v11_tooling.py::test_v10_renders_are_byte_identical_to_the_render_before_c2",
    "test_c2_v11_tooling.py::test_v10_validation_is_unchanged",
    "test_r1_defense_off_saturation.py::test_v10_validation_is_unchanged",
    "test_r2_server_cpu_per_request.py::test_v10_aggregation_is_unchanged",
    "test_r2_server_cpu_per_request.py::test_v10_validation_is_unchanged",
    "test_r3_schema7_manifest_version.py::test_schema_6_manifests_load_as_before",
    "test_x1_client_sysctls.py::test_a_v10_override_is_byte_identical_to_the_anchors",
    "test_x4_drift_policy.py::test_v10_validation_is_the_anchors",
    "test_x5_runbook_dependencies.py::test_a_v10_render_is_byte_identical_to_the_anchors",
    "test_x8_block_floor.py::test_v10_validation_is_the_anchors",
})


def _history_present():
    try:
        return subprocess.run(["git", "-C", REPO_ROOT, "cat-file", "-e", HISTORY_COMMIT],
                              capture_output=True).returncode == 0
    except OSError:
        return False


def pytest_collection_modifyitems(items):
    marked = [i for i in items
              if f"{i.path.name}::{getattr(i, 'originalname', i.name)}" in HISTORY_TESTS]
    if marked and not _history_present():
        skip = pytest.mark.skip(reason="needs the development history that precedes the release")
        for item in marked:
            item.add_marker(skip)


def pytest_sessionstart(session):
    session.config.stash[_BEFORE] = repo_state()


@pytest.fixture(scope="session", autouse=True)
def _repo_state_unchanged(request):
    before = request.config.stash.get(_BEFORE, None) or repo_state()
    yield
    problems = describe_changes(before, repo_state())
    assert not problems, (
        "the test session changed <repo>/logs or <repo>/data (F-16): a test started a "
        "server without --logs-dir/logs_dir= or wrote data/, or another process wrote "
        "these paths during the session:\n  " + "\n  ".join(problems))
