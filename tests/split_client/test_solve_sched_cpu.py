"""A44 (owner decision 2 of 2026-11-12): every per-solve row of the split client names, for each
solver worker, the CPU the worker was on when the solve started and when it ended
(``solve_sched_cpu_start`` / ``solve_sched_cpu_end``, libc ``sched_getcpu``), in the Equi-X and
in the VDF solver path. Python 3.12 has no ``os.sched_getcpu``; ``src.pow.sched_cpu`` calls the
same libc function. The Equi-X job function ``_run_job`` (the nonce loop and its timers) is
not changed: the worker reads the CPU around it."""

import dataclasses
import hashlib
import inspect
import json
import os
import time

import pytest

from src.pow import sched_cpu
from src.pow.backends.base import SolveResult
from src.pow.backends.equix import backend as eb
from src.split_client import client as split_client
from src.split_client.solvers import pow_common, solve_cpu, vdf_solver
from tests.pow.backends import test_pow_equix as tpe
from tests.split_client.test_split_client import (  # noqa: F401  (fixtures)
    _pinned_unified, _unified, pow_server, vdf_server)

needs_fork = tpe.needs_fork
ALLOWED = sorted(os.sched_getaffinity(0))
# sha256 of inspect.getsource(_run_job): the function as it is at 9b81523 (the commit of job
# 592's records) and at d6ca250 (the foundation before A44)
RUN_JOB_SHA256 = "2790c06d6f4882e193041820860c020850d119537ae16d361de566d48caec55b"


@pytest.fixture
def pinned():
    """Pin this process (and so the workers it forks) to one CPU; restore afterwards."""
    before = os.sched_getaffinity(0)
    cpu = max(before)
    os.sched_setaffinity(0, {cpu})
    try:
        yield cpu
    finally:
        os.sched_setaffinity(0, before)


# --- the libc call -----------------------------------------------------------------------

def test_python_has_no_os_sched_getcpu_so_libc_is_called():
    """The reading of the owner's text: where the interpreter has the function it must agree
    with the libc call; on Python 3.12 it does not exist."""
    native = getattr(os, "sched_getcpu", None)
    cpu = sched_cpu.current_cpu()
    assert isinstance(cpu, int) and cpu in os.sched_getaffinity(0)
    if native is not None and len(os.sched_getaffinity(0)) == 1:
        assert native() == cpu


def test_current_cpu_is_the_cpu_the_thread_is_pinned_to():
    before = os.sched_getaffinity(0)
    try:
        for cpu in (ALLOWED[0], ALLOWED[len(ALLOWED) // 2], ALLOWED[-1]):
            os.sched_setaffinity(0, {cpu})
            assert sched_cpu.current_cpu() == cpu
    finally:
        os.sched_setaffinity(0, before)


@pytest.mark.parametrize("libc", [None, lambda: -1, lambda: 1 / 0])
def test_current_cpu_is_none_when_libc_cannot_say(monkeypatch, libc):
    monkeypatch.setattr(sched_cpu, "_SCHED_GETCPU", libc)
    assert sched_cpu.current_cpu() is None


# --- the Equi-X solver path ----------------------------------------------------------------

def test_the_equix_job_function_is_unchanged():
    """The nonce loop, its pre-check, its native call and its timers (call_ms, winner_at,
    cpu_s) are the function the frozen Equi-X record was measured with. The CPU is read by the
    worker around the job, never inside it."""
    source = inspect.getsource(eb._run_job)
    assert hashlib.sha256(source.encode()).hexdigest() == RUN_JOB_SHA256
    assert "current_cpu" not in source and "sched_cpu" not in source
    for worker in (eb._persistent_worker, eb._per_challenge_worker):
        text = inspect.getsource(worker)
        start, job, end = (text.index("cpu_at_start = current_cpu()"), text.index("_run_job("),
                           text.index('out["sched_cpu_end"] = cpu_at_start, current_cpu()'))
        assert start < job < end


@needs_fork
@pytest.mark.parametrize("lifecycle", ["persistent", "per-challenge"])
def test_every_equix_worker_reports_its_cpu_at_the_start_and_at_the_end(pinned, lifecycle):
    """Two workers pinned to one CPU: worker 0 wins at 0.2 s. Under the persistent pool worker
    1 is still in its native call at the return (null in the row at that moment) and its CPUs
    arrive with the drain; a per-challenge solve collects both before it returns."""
    b = tpe.started(workers="2", solver_lifecycle=lifecycle, fake_config={
        "solve_scripts_by_worker": ("sleep-then-one:200", "sleep-then-one:600")})
    try:
        r = b.solve(tpe.CTX, tpe.EquixWork(1, 1), workers=2,
                    deadline_monotonic=time.monotonic() + 10)
        m = r.backend_metrics
        assert r.outcome == "solved" and m["winner_worker"] == 0
        if lifecycle == "persistent":
            assert m["workers_pending_at_return"] == 1
            assert m["sched_cpu_start_per_worker"] == [pinned, None]
            assert m["sched_cpu_end_per_worker"] == [pinned, None]
            full = b.complete_counts(r)
            assert full is not r and full.backend_metrics["attempts_complete"] is True
            assert b._last_drain["sched_cpus_per_worker"] == {"1": [pinned, pinned]}
            assert b.complete_counts(full) is full
            m = full.backend_metrics
        assert m["sched_cpu_start_per_worker"] == [pinned, pinned]
        assert m["sched_cpu_end_per_worker"] == [pinned, pinned]
        row = solve_cpu.defaults()
        solve_cpu.annotate_row(row, m)
        assert row == {"solve_sched_cpu_start": [pinned, pinned],
                       "solve_sched_cpu_end": [pinned, pinned]}
    finally:
        b.close()


@needs_fork
def test_one_equix_worker_reports_in_the_row_at_the_return(pinned):
    """legit_solver_workers 1: no drain, complete_counts returns the same result, and both
    lists are already whole."""
    b = tpe.started(workers="1")
    try:
        r = b.solve(tpe.CTX, tpe.EquixWork(1, 1), workers=1,
                    deadline_monotonic=time.monotonic() + 10)
        assert r.outcome == "solved" and b.complete_counts(r) is r
        assert r.backend_metrics["sched_cpu_start_per_worker"] == [pinned]
        assert r.backend_metrics["sched_cpu_end_per_worker"] == [pinned]
    finally:
        b.close()


@needs_fork
def test_equix_workers_stopped_by_the_deadline_report_their_cpus(pinned):
    """A censored Equi-X solve: its workers stop at the deadline and report as usual."""
    b = tpe.started(workers="2", fake_config={"solve_script": "sleep-per-call:20"})
    try:
        r = b.solve(tpe.CTX, tpe.EquixWork(tpe.HUGE_EFFORT, tpe.HUGE_EFFORT), workers=2,
                    deadline_monotonic=time.monotonic() + 0.3)
        assert r.outcome == "deadline"
        assert r.backend_metrics["sched_cpu_start_per_worker"] == [pinned, pinned]
        assert r.backend_metrics["sched_cpu_end_per_worker"] == [pinned, pinned]
    finally:
        b.close()


@needs_fork
def test_unpinned_equix_workers_report_cpus_of_their_set():
    b = tpe.started(workers="2")
    try:
        r = b.solve(tpe.CTX, tpe.EquixWork(1, 1), workers=2,
                    deadline_monotonic=time.monotonic() + 10)
        m = b.complete_counts(r).backend_metrics
        for key in solve_cpu.METRIC_KEYS:
            assert len(m[key]) == 2 and all(cpu in ALLOWED for cpu in m[key]), (key, m[key])
    finally:
        b.close()


# --- the VDF solver path -------------------------------------------------------------------

def test_the_vdf_worker_reads_its_cpu_outside_its_timers():
    text = inspect.getsource(vdf_solver._worker_main)
    order = [text.index(mark) for mark in (
        "cpu_at_start = current_cpu()", "cpu0 = time.process_time()",
        "e0 = time.perf_counter()", "p1 = time.perf_counter()",
        "cpu_s = time.process_time() - cpu0", "cpu_at_start, current_cpu()))")]
    assert order == sorted(order)


@needs_fork
def test_the_vdf_solver_reports_its_workers_cpu(pinned):
    solver = vdf_solver.VdfSolver()
    solver.start()
    try:
        n = (2 ** 127 - 1) * (2 ** 89 - 1)
        r = solver.solve(n, 5, 200, deadline_monotonic=time.monotonic() + 30)
        assert r.outcome == "solved"
        assert r.backend_metrics["sched_cpu_start_per_worker"] == [pinned]
        assert r.backend_metrics["sched_cpu_end_per_worker"] == [pinned]
        row = solve_cpu.defaults()
        vdf_solver.VdfArm.annotate_solve(None, row, r.backend_metrics)
        assert (row["solve_sched_cpu_start"], row["solve_sched_cpu_end"]) == ([pinned], [pinned])
        # a solve ended by its deadline kills the worker: it reports nothing, the row is null
        late = solver.solve(n, 5, 2 ** 40, deadline_monotonic=time.monotonic() + 0.2)
        assert late.outcome == "deadline"
        assert not set(solve_cpu.METRIC_KEYS) & set(late.backend_metrics)
        vdf_solver.VdfArm.annotate_solve(None, row, late.backend_metrics)
        assert {f: row[f] for f in solve_cpu.ROW_FIELDS} == solve_cpu.defaults() == {
            "solve_sched_cpu_start": None,
            "solve_sched_cpu_end": None}
    finally:
        solver.close()


# --- the rows of the split client ----------------------------------------------------------

def test_every_vdf_row_of_the_client_process_names_its_cpu(vdf_server):
    cpu = max(os.sched_getaffinity(0))
    proc, rows = _pinned_unified(["--arm", "vdf", "-t", "127.0.0.1", "-p", vdf_server(),
                                  "--count", 3, "--warmup-count", 1, "--cell-id", "c"], cpu)
    assert proc.returncode == 0, proc.stderr
    assert [r["outcome"] for r in rows] == ["completed_redeemed"] * 3
    for r in rows:
        assert r["schema_family"] == "split-client" and r["schema_version"] == 1
        assert r["solve_sched_cpu_start"] == [cpu] and r["solve_sched_cpu_end"] == [cpu]
    proc, rows = _unified(["--arm", "vdf", "-t", "127.0.0.1", "-p", vdf_server(), "--count", 3])
    assert proc.returncode == 0, proc.stderr
    for r in rows:
        for field in solve_cpu.ROW_FIELDS:
            assert len(r[field]) == 1 and r[field][0] in ALLOWED, (field, r[field])


def test_a_censored_vdf_row_and_a_hashcash_row_carry_null_fields(vdf_server, pow_server):
    port = vdf_server(["--growth-model", "constant", "--base-t", "4000000"])
    proc, rows = _unified(["--arm", "vdf", "-t", "127.0.0.1", "-p", port, "--count", 1,
                           "--solve-timeout", "0.3"])
    assert proc.returncode == 0 and rows[0]["outcome"] == "abandoned_deadline"
    assert rows[0]["solve_sched_cpu_start"] is None and rows[0]["solve_sched_cpu_end"] is None
    port, path = pow_server
    proc, rows = _unified(["--arm", "hashcash", "-t", "127.0.0.1", "-p", port,
                           "--calibration-file", path, "--allow-test-calibration", "--count", 2,
                           "--solver-workers", 2])
    assert proc.returncode == 0 and rows, proc.stderr
    for r in rows:
        assert r["solve_sched_cpu_start"] is None and r["solve_sched_cpu_end"] is None
        assert "solve_sched_cpu_error" not in r


@needs_fork
def test_an_equix_row_gets_the_drained_workers_cpus_after_phase_b(pinned):
    """The client's own path with a real Equi-X pool (fake native library): the row is
    annotated at the solve's return (the drained worker null) and again by _complete_attempts
    after the Phase B, when every worker has reported."""
    b = tpe.started(workers="2", fake_config={
        "solve_scripts_by_worker": ("sleep-then-one:200", "sleep-then-one:600")})
    arm = pow_common.PowArm.__new__(pow_common.PowArm)
    arm.backend = b
    try:
        solve = b.solve(tpe.CTX, tpe.EquixWork(1, 1), workers=2,
                        deadline_monotonic=time.monotonic() + 10)
        row = {"backend_metrics": dict(solve.backend_metrics), **solve_cpu.defaults()}
        arm.annotate_solve(row, row["backend_metrics"])
        assert row["solve_sched_cpu_start"] == [pinned, None]
        assert row["solve_sched_cpu_end"] == [pinned, None]
        split_client._complete_attempts(arm, solve, row)
        assert row["solve_sched_cpu_start"] == [pinned, pinned]
        assert row["solve_sched_cpu_end"] == [pinned, pinned]
        assert row["backend_metrics"]["attempts_complete"] is True
        assert row["backend_metrics"]["sched_cpu_end_per_worker"] == [pinned, pinned]
        assert "attempts_complete_error" not in row and "solve_sched_cpu_error" not in row
        json.dumps(row)
    finally:
        b.close()


def test_a_failure_of_the_cpu_fields_never_discards_the_merged_counts():
    class Arm:
        def complete_solve(self, solve):
            return dataclasses.replace(solve, attempts_total=7, backend_metrics={
                "attempt_unit": "sha256-hash", "attempts_complete": True})

        def annotate_solve(self, result, metrics):
            raise RuntimeError("no cpu")
    solve = SolveResult(solution_payload=b"x", outcome="solved", solve_wall_s=0.1,
                        solve_cpu_s=None, workers=2, attempts_total=3,
                        backend_metrics={"attempt_unit": "sha256-hash"})
    row = {"attempts_total": 3, "backend_metrics": {"attempt_unit": "sha256-hash"}}
    split_client._complete_attempts(Arm(), solve, row)
    assert row["attempts_total"] == 7 and row["backend_metrics"]["attempts_complete"] is True
    assert row["solve_sched_cpu_error"] == "RuntimeError: no cpu"
    assert "attempts_complete_error" not in row


def test_every_row_of_the_client_has_the_two_fields():
    class Arm:
        arm, workers = "vdf", 1

        def annotate(self, record):
            pass
    record = split_client._base_record(Arm())
    assert record["solve_sched_cpu_start"] is None and record["solve_sched_cpu_end"] is None
    assert solve_cpu.ROW_FIELDS == ("solve_sched_cpu_start", "solve_sched_cpu_end")
