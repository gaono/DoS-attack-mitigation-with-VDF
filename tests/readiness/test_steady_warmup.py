"""The mandatory warm-up with a steady-frequency check (owner Q4; the internal design notes
item W; experiments/seed/calibration/steady_warmup.py): a fake clock, sleep, /proc/cpuinfo and
busy-worker starter, so nothing here loads a cpu or waits; plus the hooks of the measuring
tools (static) and the no-op without SEED_STEADY_WARMUP."""

import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
CALIBRATION = PROJECT_ROOT / "experiments" / "seed" / "calibration"
sys.path.insert(0, str(CALIBRATION))

import steady_warmup as sw  # noqa: E402


class Fake:
    """A fake monotonic clock with its sleep, a cpuinfo of ``mhz(t, cpu)`` and busy workers."""

    def __init__(self, mhz, cpus_in_cpuinfo=None, no_mhz=(), dead_at=None):
        self.now, self.mhz = 1000.0, mhz
        self.cpus_in_cpuinfo, self.no_mhz, self.dead_at = cpus_in_cpuinfo, set(no_mhz), dead_at
        self.started = self.stopped = None
        self.t0 = None

    def clock(self):
        return self.now

    def sleep(self, s):
        assert s >= 0
        self.now += s

    def read_cpuinfo(self):
        t = self.now - self.t0
        blocks = []
        for cpu in self.cpus_in_cpuinfo or self.started:
            lines = [f"processor\t: {cpu}", "model name\t: Fake CPU"]
            if cpu not in self.no_mhz:
                lines.append(f"cpu MHz\t\t: {self.mhz(t, cpu):.3f}")
            blocks.append("\n".join(lines))
        return "\n\n".join(blocks) + "\n"

    def start_workers(self, cpus):
        fake = self
        fake.started, fake.t0 = list(cpus), fake.now

        class Workers:
            def exited(self):
                if fake.dead_at is not None and fake.now - fake.t0 >= fake.dead_at:
                    return {cpus[0]: 1}
                return {}

            def stop(self):
                fake.stopped = True
        return Workers()

    def kw(self):
        return dict(clock=self.clock, sleep=self.sleep, read_cpuinfo=self.read_cpuinfo,
                    start_workers=self.start_workers, utcnow=lambda: "2026-11-04T00:00:00Z",
                    log=None)


def lines(path):
    return [json.loads(line) for line in pathlib.Path(path).read_text().splitlines()]


def test_the_constants_are_the_owners():
    assert (sw.MIN_S, sw.WINDOW_S, sw.TOLERANCE, sw.SAMPLE_S, sw.MAX_S) == (20, 3, 0.02, 0.25, 60)
    assert sw.ENV == "SEED_STEADY_WARMUP" and sw.CPUINFO == "/proc/cpuinfo"


def test_a_steady_cpu_passes_at_min_s_and_its_evidence_is_appended(tmp_path):
    fake = Fake(lambda t, cpu: 3700.0 + (cpu % 3))
    path = tmp_path / "warmup.jsonl"
    entry = sw.warm_up("t1", [9, 8], path=str(path), **fake.kw())
    assert entry["passed"] is True and entry["duration_s"] == 20.0
    assert fake.started == [8, 9] and fake.stopped is True
    assert len(entry["samples"]) == 81 and entry["samples"][0]["t"] == 0.0
    assert entry["steady_mhz"] == {"8": 3702.0, "9": 3700.0}
    assert entry["constants"] == sw.CONSTANTS and entry["utc_start"] and entry["utc_end"]
    sw.warm_up("t2", [8], path=str(path), **Fake(lambda t, cpu: 3000.0).kw())
    got = lines(path)
    assert [e["label"] for e in got] == ["t1", "t2"]           # appended, one line each
    assert got[0] == json.loads(json.dumps(entry, sort_keys=True))
    assert sw.evidence_problems(got[0], cpus=[8, 9]) == []


@pytest.mark.parametrize("jump_s, pass_s", [(11.8, 20.0), (18.6, 21.75)])
def test_a_ramp_passes_only_3_s_after_the_jump_and_never_before_min_s(tmp_path, jump_s, pass_s):
    """PILOT §5, job 526: 2100 MHz until 11.8 s, then 4000 MHz."""
    fake = Fake(lambda t, cpu: 2100.0 if t < jump_s else 4000.0)
    entry = sw.warm_up("ramp", [24], path=str(tmp_path / "w.jsonl"), **fake.kw())
    assert entry["passed"] is True and entry["duration_s"] == pass_s
    assert entry["duration_s"] >= sw.MIN_S and entry["duration_s"] >= jump_s + sw.WINDOW_S
    assert entry["steady_mhz"] == {"24": 4000.0}
    # no earlier prefix of the samples would have passed
    samples = entry["samples"]
    assert not any(sw.is_steady(samples[:i], [24]) for i in range(1, len(samples)))
    assert sw.evidence_problems(entry, cpus=[24]) == []


def test_one_unsteady_cpu_of_several_keeps_the_warm_up_going(tmp_path):
    fake = Fake(lambda t, cpu: 4000.0 if cpu == 8 or t >= 30 else 2100.0 + 200 * (int(t * 4) % 2))
    entry = sw.warm_up("two", [8, 9], path=str(tmp_path / "w.jsonl"), **fake.kw())
    assert entry["passed"] is True and entry["duration_s"] == 33.0


def test_a_cpu_that_is_never_steady_fails_at_max_s(tmp_path):
    fake = Fake(lambda t, cpu: 2000.0 if int(t * 4) % 2 else 3000.0)
    path = tmp_path / "w.jsonl"
    with pytest.raises(sw.SteadyWarmupError) as exc:
        sw.warm_up("never", [8], path=str(path), **fake.kw())
    assert "not steady within 60.0 s" in str(exc.value) and exc.value.code
    (entry,) = lines(path)                     # the failure's evidence is written too
    assert entry["passed"] is False and entry["duration_s"] == 60.0
    assert len(entry["samples"]) == 241 and fake.stopped is True
    assert any("did not pass" in p for p in sw.evidence_problems(entry))


def test_a_drift_just_inside_two_percent_is_steady_and_just_outside_is_not(tmp_path):
    inside = Fake(lambda t, cpu: 4000.0 * (1.0195 if int(t * 4) % 13 == 0 else 1.0))
    assert sw.warm_up("in", [8], path=str(tmp_path / "a"), **inside.kw())["duration_s"] == 20.0
    outside = Fake(lambda t, cpu: 4000.0 * (1.021 if int(t * 4) % 11 == 0 else 1.0))
    with pytest.raises(sw.SteadyWarmupError):
        sw.warm_up("out", [8], path=str(tmp_path / "b"), **outside.kw())


@pytest.mark.parametrize("fake_kw, text", [
    ({"no_mhz": [9]}, "the processor block of cpus [9] has no 'cpu MHz'"),
    ({"cpus_in_cpuinfo": [8]}, "has no processor block for cpus [9]"),
    ({"dead_at": 5.0}, "busy workers ended"),
])
def test_a_cpu_without_mhz_or_a_dead_worker_fails_with_its_reason(tmp_path, fake_kw, text):
    fake = Fake(lambda t, cpu: 4000.0, **fake_kw)
    path = tmp_path / "w.jsonl"
    with pytest.raises(sw.SteadyWarmupError, match=text.replace("[", r"\[").replace("]", r"\]")):
        sw.warm_up("bad", [8, 9], path=str(path), **fake.kw())
    (entry,) = lines(path)
    assert entry["passed"] is False and text in entry["reason"] and fake.stopped is True


def test_the_default_cpus_are_the_affinity(tmp_path, monkeypatch):
    monkeypatch.setattr(sw.os, "sched_getaffinity", lambda pid: {31, 30})
    fake = Fake(lambda t, cpu: 4000.0)
    assert sw.warm_up("aff", path=str(tmp_path / "w"), **fake.kw())["cpus"] == [30, 31]


def test_an_unwritable_evidence_file_fails(tmp_path):
    fake = Fake(lambda t, cpu: 4000.0)
    with pytest.raises(sw.SteadyWarmupError, match="cannot write the evidence"):
        sw.warm_up("w", [8], path=str(tmp_path / "missing" / "w.jsonl"), **fake.kw())


def test_without_the_variable_nothing_happens(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(sw.ENV, raising=False)

    def boom(*a, **k):
        raise AssertionError("started")
    assert sw.maybe_warm_up("x", [8], start_workers=boom, read_cpuinfo=boom) is None
    assert sw.active() is False
    assert capsys.readouterr() == ("", "") and list(tmp_path.iterdir()) == []
    monkeypatch.setenv(sw.ENV, "")
    assert sw.maybe_warm_up("x", [8], start_workers=boom) is None


def test_with_the_variable_the_warm_up_writes_there(tmp_path, monkeypatch):
    path = tmp_path / "warmup-l.jsonl"
    monkeypatch.setenv(sw.ENV, str(path))
    monkeypatch.setenv(sw.REGIME_ENV, "steady")     # stage 8: cold is the default regime
    fake = Fake(lambda t, cpu: 4000.0)
    entry = sw.maybe_warm_up("x", [8], **fake.kw())
    assert entry["passed"] and lines(path)[0]["label"] == "x" and sw.active()


@pytest.mark.parametrize("change, text", [
    (lambda e: e.update(passed=False), "did not pass"),
    (lambda e: e.update(constants=dict(e["constants"], min_s=5)), "constants"),
    (lambda e: e.update(schema="x"), "schema"),
    (lambda e: e.update(samples=e["samples"][:60]), "MIN_S"),
    (lambda e: e["samples"][-1]["mhz"].update({"8": 3000.0}), "not within 2%"),
    (lambda e: e.update(steady_mhz={"8": 1.0}), "steady_mhz"),
    (lambda e: e.update(cpus=[8, 99]), "not measured cpus"),
    (lambda e: e.update(samples=[]), "no samples"),
])
def test_the_evidence_is_rechecked_from_its_samples(tmp_path, change, text):
    entry = sw.warm_up("e", [8], path=str(tmp_path / "w"), **Fake(lambda t, c: 4000.0).kw())
    entry = json.loads(json.dumps(entry))
    assert sw.evidence_problems(entry, cpus=[8]) == []
    change(entry)
    problems = sw.evidence_problems(entry, cpus=[8])
    assert any(text in p for p in problems), problems


def test_read_evidence(tmp_path):
    assert "does not exist" in sw.read_evidence(str(tmp_path / "none"))[1]
    (tmp_path / "bad").write_text('{"a": 1}\nnot json\n')
    entries, error = sw.read_evidence(str(tmp_path / "bad"))
    assert entries == [{"a": 1}] and "line 2 is not JSON" in error


def test_the_busy_workers_load_their_cpus_and_stop():
    """The real starter: one pinned busy process per cpu, stopped cleanly (a fraction of a
    second on this process's first cpu)."""
    import os
    cpu = min(os.sched_getaffinity(0))
    workers = sw.BusyWorkers([cpu])
    try:
        (proc,) = workers.procs.values()
        assert workers.exited() == {} and proc.poll() is None
    finally:
        workers.stop()
    assert proc.poll() is not None and workers.exited()


# --- the hooks of the measuring tools (FIX-LIST W) ---------------------------------------------

TOOLS = PROJECT_ROOT / "experiments" / "scripts"


@pytest.mark.parametrize("path, calls", [
    (CALIBRATION / "idle_spread_check.py",
     ['steady_warmup.maybe_warm_up(f"idle_spread_check p{pass_no} cpu{cpu}", [cpu])']),
    (TOOLS / "pow_equix" / "calibrate_pow_vs_vdf.py",
     ['maybe_warm_up(f"{args.run_id} interleaved", [args.core])',
      'maybe_warm_up(f"{args.run_id} workers", warm_cpus(bench))',
      'maybe_warm_up(f"{args.run_id} {bench[\'benchmark\']}",',
      'maybe_warm_up(f"{args.run_id} vdf-instances", warm_cpus(bench))']),
    (TOOLS / "pow_equix" / "cores_vs_time.py",
     ['maybe_warm_up(f"{args.run_id} cores_vs_time", used)']),
    (TOOLS / "pow_calibration" / "run_hash_rate.py",
     ['maybe_warm_up(f"{args.run_id} run_hash_rate", sorted(cpuset))']),
    (TOOLS / "pow_calibration" / "run_d1_stage.py",
     ['maybe_warm_up(f"{args.run_id} run_d1_stage", [args.cpuset])']),
    (TOOLS / "pow_equix" / "pow_equix_probe.py", ['maybe_warm_up(f"{cid} pow_equix_probe")']),
])
def test_every_measuring_tool_warms_up_before_its_first_timed_sample(path, calls):
    text = path.read_text()
    for call in calls:
        assert call in text, call
    # each hook comes before the tool's first timed region of that path
    first_timer = {"idle_spread_check.py": "cal.vdf_sample(",
                   "run_hash_rate.py": "row = take_sample(index",
                   "run_d1_stage.py": "client.solve(",
                   "pow_equix_probe.py": "ctx_ms = measure_context_init(",
                   "cores_vs_time.py": "_execute(run, ctx, sampler, manifest[\"runs\"]) for run "
                                       "in plan_t"}
    if path.name in first_timer:
        assert text.index(calls[0]) < text.index(first_timer[path.name])


@pytest.mark.parametrize("name", ["effort_check.py", "compat_check.py"])
def test_the_untimed_checks_are_not_hooked(name):
    hits = list(TOOLS.rglob(name)) + list((PROJECT_ROOT / "experiments").rglob(name))
    for path in hits:
        assert "steady_warmup" not in path.read_text()


def test_the_benchmark_warm_up_includes_the_dispatcher():
    sys.path.insert(0, str(TOOLS / "pow_equix"))
    import calibrate_pow_vs_vdf as cal
    assert cal.warm_cpus({"cpus": [16, 17], "dispatcher_cpu": 15}) == [15, 16, 17]
    assert cal.warm_cpus({"cpus": [16]}) == [16]
