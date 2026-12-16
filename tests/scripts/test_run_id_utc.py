"""F-18: the split runner's default run id is a UTC time stamp with an explicit Z marker.

The default was the local wall-clock time (time.strftime without gmtime), so ids from
hosts in different time zones, or from one host across a daylight-saving change, could
neither be ordered nor told apart. It is now <YYYYmmddTHHMMSSZ>_<pid> in UTC, the stamp
the pow tooling already uses. An id given with --run-id is used verbatim, so an id in
the old form (YYYYmmdd_HHMMSS_<pid>) is still accepted; nothing parses a run id, and the
validator compares it only for equality. In-process; no server is started.
"""

import calendar
import math
import os
import re
import sys
import time

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split import split_experiment_runner as runner  # noqa: E402
from scripts.split.validate_split_run import validate_run  # noqa: E402
from tests.scripts.test_validator import _make_manifest, _write_research_run  # noqa: E402

# 2026-10-25: Asia/Jerusalem falls back from 02:00 IDT to 01:00 IST, so 22:30 UTC and
# 23:30 UTC on 2026-10-24 are both 01:30 local time.
BEFORE_FALL_BACK, AFTER_FALL_BACK = 1792881000, 1792884600
NEW_FORM = re.compile(r"\d{8}T\d{6}Z_\d+")


@pytest.fixture
def local_zone(monkeypatch):
    def use(zone):
        monkeypatch.setenv("TZ", zone)
        time.tzset()
    yield use
    monkeypatch.undo()
    time.tzset()


def _config(tmp_path, **overrides):
    values = {"fixed_t": 5000, "params_file": os.path.join(PROJECT_ROOT, "data", "vdf_params.txt"),
              "result_base": str(tmp_path)}
    values.update(overrides)
    return runner.RunConfig(values, repo_root=PROJECT_ROOT)


def test_default_run_id_is_utc_with_a_z_marker():
    assert runner.default_run_id(now=BEFORE_FALL_BACK, pid=4242) == "20261024T223000Z_4242"


def test_default_run_id_does_not_depend_on_the_local_zone(local_zone):
    ids = []
    for zone in ("UTC", "Asia/Jerusalem", "America/New_York"):
        local_zone(zone)
        ids.append(runner.default_run_id(now=BEFORE_FALL_BACK, pid=7))
    assert ids == ["20261024T223000Z_7"] * 3


def test_the_repeated_local_hour_gets_distinct_ordered_ids(local_zone):
    local_zone("Asia/Jerusalem")
    first = runner.default_run_id(now=BEFORE_FALL_BACK, pid=7)
    second = runner.default_run_id(now=AFTER_FALL_BACK, pid=7)
    assert time.strftime("%Y%m%d_%H%M%S", time.localtime(BEFORE_FALL_BACK)) == \
        time.strftime("%Y%m%d_%H%M%S", time.localtime(AFTER_FALL_BACK))  # the old form collides
    assert first == "20261024T223000Z_7" and second == "20261024T233000Z_7" and first < second


def test_runconfig_default_run_id_is_the_utc_start(tmp_path, local_zone):
    local_zone("Asia/Jerusalem")
    before = math.floor(time.time())
    cfg = _config(tmp_path)
    after = time.time()
    run_id = cfg["run_id"]
    assert NEW_FORM.fullmatch(run_id), run_id
    stamp, pid = run_id.split("_")
    assert pid == str(os.getpid())
    assert before <= calendar.timegm(time.strptime(stamp, "%Y%m%dT%H%M%SZ")) <= after
    assert cfg.result_dir.endswith(os.sep + run_id)
    argv = cfg.server_argv()
    assert argv[argv.index("--run-id") + 1] == run_id
    # container mode names the server container after the id; Docker accepts the new form
    container = _config(tmp_path, server_container_image="img").server_container_name
    assert re.fullmatch(r"vdf-split-\d{8}T\d{6}Z_\d+", container), container


@pytest.mark.parametrize("run_id", ["20261004_195209_1234", "run id 1", "20261004T165209Z_1234"])
def test_an_explicit_run_id_is_used_verbatim(tmp_path, run_id):
    cfg = _config(tmp_path, run_id=run_id)
    assert cfg["run_id"] == run_id
    assert cfg.result_dir.endswith(os.sep + run_id)


@pytest.mark.parametrize("run_id", ["20261004_195209_1234", "20261004T165209Z_1234"])
def test_the_validator_accepts_old_and_new_run_ids(tmp_path, run_id):
    _write_research_run(str(tmp_path), manifest=_make_manifest(run_id=run_id))
    assert validate_run(str(tmp_path))["structured_status"] == "RUN_VALID"
