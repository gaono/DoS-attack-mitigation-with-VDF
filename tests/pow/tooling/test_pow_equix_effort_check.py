"""F-08 / owner decision on 31.35 (E8 follow-up): the Equi-X effort-check test.

Each Bernoulli trial uses a fresh random challenge id. The trial is the first solution, in
u16le-x8 order, of one native solve of that challenge, so no two trials share a challenge and
no two runs replay a stream. The budget is plan 23.2's ``ceil(400 / p_E)``, computed exactly.
The acceptance is 23.2's bound: the exact ``p_E`` lies inside the Wilson 95 % interval, and
the half-width is at most ``0.15 · p_E``.

The test covers the probe's ``measure_effort_check`` and the standalone runner
``experiments/scripts/pow_equix/effort_check.py``. Tier F: the fake native adapter, with every
output under ``tmp_path``.
"""

import csv
import importlib
import io
import json
import math
import signal
import subprocess
import sys
from fractions import Fraction

import pytest

from src.pow.backends.equix import mapping, native
from tests.pow.backends.equix_fake_native import FakeNativeConfig, build_fake

probe = importlib.import_module("experiments.scripts.pow_equix.pow_equix_probe")
runner = importlib.import_module("experiments.scripts.pow_equix.effort_check")

LINUX = sys.platform.startswith("linux")
pytestmark = pytest.mark.skipif(not LINUX, reason="the runner reads /proc")
PINNED_SO_SHA256 = "18623f29f722072501494f2e2515d8b7db5a6c1944f7672bf4f4ef0e009dc2ee"
FAKE_LIBRARY = "/opt/test-only/libequix.so"


@pytest.fixture(autouse=True)
def _sigalrm_watchdog():
    """Hard per-test bound by SIGALRM on the main thread: a trial loop that stops drawing
    fresh challenges (and so may never find a solution) fails instead of hanging."""
    def _expire(signum, frame):
        raise TimeoutError("effort-check test exceeded its 60 s watchdog")

    previous = signal.signal(signal.SIGALRM, _expire)
    signal.setitimer(signal.ITIMER_REAL, 60)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _measure(grid, max_trials=10 ** 9):
    adapter = build_fake(FakeNativeConfig())
    handle = probe.alloc(adapter, native.EQUIX_CTX_SOLVE)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(probe.EFFORT_CHECK_FIELDS)
    results = probe.measure_effort_check(adapter, handle, grid, writer, max_trials)
    rows = list(csv.DictReader(io.StringIO(out.getvalue())))
    return results, rows, adapter


def test_the_budget_is_the_exact_plan_budget():
    for effort in (1, 2, 4, 13, 16, 64, 256, 14165):
        p = mapping.p_effort(effort)
        assert probe.effort_budget(effort) == math.ceil(Fraction(probe.EXPECTED_PASSES) / p)
    assert probe.effort_budget(4) == 1600 and probe.effort_budget(256) == 102400
    assert probe.effort_budget(13) == 5200  # 400 / p_13 = 5199.999995..., computed exactly


def test_every_trial_has_its_own_fresh_challenge():
    results, rows, adapter = _measure([("E1", 1), ("E2", 2)])
    for label, effort in (("E1", 1), ("E2", 2)):
        trial_rows = [r for r in rows if r["grid"] == label]
        assert len(trial_rows) == results[label]["trials"] == probe.effort_budget(effort)
        assert len({r["challenge_id_hex"] for r in trial_rows}) == len(trial_rows)
        assert {r["solution_index"] for r in trial_rows} == {"0"}
        assert all(int(r["solutions_returned"]) >= 1 for r in trial_rows)
        assert results[label]["passes"] == sum(int(r["passed"]) for r in trial_rows)
        # solves without a solution are no trial and are counted
        assert results[label]["zero_solution_challenges"] >= 0
        assert results[label]["stream"].startswith("fresh challenge id per trial")
    assert results["E1"]["passes"] == results["E1"]["trials"]  # p_1 = 1
    # each trial is the FIRST solution of its challenge in u16le-x8 order
    from src.pow.backends.equix.backend import (challenge_prefix, effort_value, nonce_to_bytes,
                                                solution_bytes)
    from tests.pow.backends.equix_fake_native import fake_solutions
    for row in rows:
        c_native = (challenge_prefix(probe.HANDLE, bytes.fromhex(row["challenge_id_hex"]),
                                     int(row["effort"])) + nonce_to_bytes(0))
        first = sorted(fake_solutions(c_native), key=solution_bytes)[0]
        assert int(row["r_value"]) == effort_value(c_native, solution_bytes(first))
        assert int(row["solutions_returned"]) == len(fake_solutions(c_native))
    solves = adapter.counters()["solve_calls"]
    warmup = 2 * probe.WARMUP_SOLVES
    assert solves == warmup + sum(results[k]["trials"] + results[k]["zero_solution_challenges"]
                                  for k in ("E1", "E2"))


def test_two_runs_never_share_a_challenge():
    _, first, _ = _measure([("E2", 2)])
    _, second, _ = _measure([("E2", 2)])
    assert not {r["challenge_id_hex"] for r in first} & {r["challenge_id_hex"] for r in second}


def test_the_acceptance_is_the_plan_rule_applied_to_the_counts():
    results, _, _ = _measure([("E1", 1), ("E2", 2)])
    for result in results.values():
        p = float(Fraction(result["p_exact"]))
        low, high = probe.wilson(result["passes"], result["trials"])
        half = (high - low) / 2
        assert result["wilson95"] == [low, high]
        assert result["pass"] is bool(low <= p <= high and half <= probe.HALF_WIDTH_BOUND * p)
        assert result["budget_full"] is True


def _runner_argv(out, *extra):
    return ["--library", FAKE_LIBRARY, "--mode", "compiled", "--out-dir", str(out),
            "--run-id", "ec-test", "--effort-grid", "1,2", "--plateau-effort", "14165", *extra]


@pytest.fixture
def fake_library(monkeypatch):
    monkeypatch.delenv("POW_EQUIX_LIBRARY", raising=False)
    monkeypatch.setattr(native, "NativeAdapter",
                        lambda: build_fake(FakeNativeConfig(so_sha256=PINNED_SO_SHA256)))


def test_the_runner_writes_the_result_and_its_csv_once(tmp_path, fake_library, capsys):
    out = tmp_path / "ec"
    rc = runner.main(_runner_argv(out))
    result = json.loads((out / "ec-test_effort_check.json").read_text())
    assert rc == (0 if result["all_pass"] else 1)
    assert set(result["results"]) == {"E1", "E2", "Eplateau"}
    assert result["results"]["Eplateau"]["measured"] is False
    assert str(probe.effort_budget(14165)) in result["results"]["Eplateau"]["reason"]
    assert result["budget_rule"].startswith("trials = ceil(400 / p_E)")
    assert "Wilson" in result["acceptance"] and "0.15" in result["acceptance"]
    assert result["stream"].startswith("fresh challenge id per trial")
    assert result["library"]["so_sha256"] == PINNED_SO_SHA256
    assert result["hashx_mode"] == "compiled"
    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                          check=True).stdout.strip()
    assert result["git_commit"] == head and isinstance(result["dirty_tree"], bool)
    csv_path = out / "ec-test_effort_check.csv"
    assert result["csv"]["sha256"] == probe.sha256_file(csv_path)
    with pytest.raises(SystemExit) as exc:  # the output directory is never reused
        runner.main(_runner_argv(out))
    assert exc.value.code == 2
