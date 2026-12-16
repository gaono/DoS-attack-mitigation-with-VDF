"""R2 (the final review's LOW-5; the owner's answer of 2026-10-27, "Add the metric"): D-2 says
"Server CPU per served request is derived from the existing cgroup monitor and reported". A
schema-7 run's server_load gains it: the server's CPU between its first and its last monitor tick
inside the steady window, the client requests (every role and outcome) that ended between those
ticks, and their ratio; the aggregate's cells give the largest. Additive: B4's block without rows
and v10 are unchanged.
"""

import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
for _path in (PROJECT_ROOT / "tests" / "experiments", HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import test_b4_saturation as tb4  # noqa: E402
import test_c2_v11_tooling as tc2  # noqa: E402
import test_seed_validator as tsv  # noqa: E402

vsr = tsv.vsr
agg = tc2.agg
tagg = tc2.tagg
# what C2's run builder needs: make_run's scratch calibration set restored, a quick bootstrap
_restore_validator_paths = tsv._restore_validator_paths
_quick = tc2._quick

# the head the final review read: the reference for "v10 unchanged"
BEFORE_REVIEW = "35aab975a86fcb58c0179128869e3c983940ce0e"
KEYS = ("server_cpu_ms", "requests_completed", "cpu_ms_per_request")


# --- the measure -----------------------------------------------------------------------------------

def ticks():
    """Monitor ticks at 0..10 s (wall and monotonic) whose CPU counter grows 0.3 s a second."""
    return [(float(t), t * 10 ** 9, 300_000 * t) for t in range(11)]


def ended(*times):
    return [{"terminal_ts_wall": t} for t in times]


def test_the_measure_is_the_cpu_between_the_ticks_over_the_requests_ended_between_them():
    """Window [3, 9]: the ticks at 3..9 s hold 1,800 ms of CPU; the 8 requests that ended at 3..9 s
    (both ends included) count, the ones at 2.9 s and 9.1 s and one without an end do not."""
    rows = ended(2.9, 3.0, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5, 9.0, 9.1, None)
    got = vsr.server_cpu_per_request(ticks(), (3.0, 9.0), rows)
    assert got == {"server_cpu_ms": pytest.approx(1800.0), "requests_completed": 8,
                   "cpu_ms_per_request": pytest.approx(225.0)}


def test_without_two_ticks_or_a_request_there_is_no_ratio():
    assert vsr.server_cpu_per_request(ticks(), (3.5, 3.9), ended(3.6)) == dict.fromkeys(KEYS)
    got = vsr.server_cpu_per_request(ticks(), (3.0, 9.0), ended(1.0, 9.5))
    assert got == {"server_cpu_ms": pytest.approx(1800.0), "requests_completed": 0,
                   "cpu_ms_per_request": None}


# --- the guard's block ------------------------------------------------------------------------------

def guard(tmp_path, busy, window=tb4.WINDOW, **kw):
    rel = tb4.tagg.build(tmp_path, f"b{round(busy * 100)}", samples=tb4.busy_samples(busy))
    run = tmp_path / rel
    m = vsr.read_manifest(str(run / "run_manifest.txt"))
    v = vsr.Validation(str(run), "attack")
    return v, vsr.check_server_saturation(v, m, window, policy=tb4.POLICY, **kw)


def test_the_guard_reports_the_measure_for_the_rows_it_is_given(tmp_path):
    """B4's series at 0.3 busy over its window [T0 + 3, T0 + 9]: 1,800 ms over 6 requests."""
    rows = ended(*(tsv.T0 + 3.5 + i for i in range(6)), tsv.T0 + 9.5)
    v, out = guard(tmp_path, 0.3, rows=rows)
    assert v.report["server_load"] == out and v.voids == []
    assert out["server_cpu_ms"] == pytest.approx(1800.0)
    assert (out["requests_completed"], out["cpu_ms_per_request"]) == (6, pytest.approx(300.0))


def test_an_unmeasured_window_has_no_measure_either(tmp_path):
    v, out = guard(tmp_path, 0.2, window=(tsv.T0 + 3.2, tsv.T0 + 3.8), rows=ended(tsv.T0 + 3.5))
    assert out["busy_steady"] is None
    assert [out[key] for key in KEYS] == [None, None, None]
    assert [x["reason_code"] for x in v.voids] == ["SERVER_LOAD_UNMEASURED"]


def test_without_rows_the_block_is_b4s(tmp_path):
    _v, out = guard(tmp_path, 0.3)
    assert set(out) == {"window", "busy_steady", "policy"}


# --- schema-7 runs and the aggregate -----------------------------------------------------------------

@pytest.mark.parametrize("defense,busy", [("on", 0.3), ("off", 0.95)])
def test_a_v11_runs_server_load_has_the_measure(tmp_path, monkeypatch, defense, busy):
    out = tc2.validate(tc2.v11_run(tmp_path, monkeypatch, defense=defense, busy=busy))
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    load = out["report"]["server_load"]
    assert load["requests_completed"] > 0 and load["server_cpu_ms"] > 0
    assert load["cpu_ms_per_request"] == pytest.approx(
        load["server_cpu_ms"] / load["requests_completed"])
    # the CPU spans the ticks the busy fraction spans (1-s ticks inside the window)
    span_s = load["server_cpu_ms"] / 1000 / load["busy_steady"]
    length = load["window"][1] - load["window"][0]
    assert length - 2 < span_s <= length + 1e-6


def entry(tmp_path, monkeypatch, name, *, busy, run_idx):
    base = tmp_path / name
    base.mkdir()
    rd = tc2.v11_run(base, monkeypatch, level="L2", k=2, run_idx=run_idx, busy=busy)
    return ("vdf", 2, run_idx, rd.relative_to(tmp_path).as_posix())


def test_the_aggregate_carries_the_measure_and_each_cells_largest(tmp_path, monkeypatch):
    entries = [entry(tmp_path, monkeypatch, f"v{i}", busy=busy, run_idx=i)
               for i, busy in ((1, 0.2), (2, 0.3))]
    cell = tagg.aggregate(tmp_path, entries)["cells"]["vdf/k=2/L2"]
    per_run = [r["values"]["server_load"]["cpu_ms_per_request"] for r in cell["runs"]["per_run"]]
    assert len(per_run) == 2 and per_run[0] < per_run[1]
    assert cell["runs"]["server_load"]["max_cpu_ms_per_request"] == pytest.approx(max(per_run))


def test_a_cell_without_the_measure_has_no_largest():
    """B4's runs (no rows given) and v10 runs (no server_load): the cell block is B4's."""
    runs = [{"values": {"server_load": {"busy_steady": 0.2, "policy": tb4.POLICY}}},
            {"values": {"server_load": None}}]
    assert agg.server_load(runs) == {"max_busy_steady": 0.2, "runs_measured": 1,
                                     "runs_busy_high": 0}


# --- v10 unchanged --------------------------------------------------------------------------------

def before_review(path, dest):
    blob = subprocess.run(["git", "-C", str(PROJECT_ROOT), "show", f"{BEFORE_REVIEW}:{path}"],
                          check=True, capture_output=True).stdout
    dest = pathlib.Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(blob)
    return dest


@pytest.mark.parametrize("arm,defense,k", [("vdf", "on", 2), ("vdf", "off", 1),
                                           ("hashcash", "on", 2), ("equix", "on", 4)])
def test_v10_validation_is_unchanged(tmp_path, arm, defense, k):
    old = tc2.module_of(before_review("experiments/seed/validation/validate_seed_run.py",
                                      tmp_path / "before" / "validate_seed_run.py"),
                        "validate_seed_run_before_review_r2")
    rd = tsv.make_run(tmp_path, arm, k=k, defense=defense)
    # make_run points the validator at its scratch repository: the old copy reads the same
    for name in ("HERE", "REPO_ROOT", "SEED_LIB", "CAMPAIGN_MANIFEST_PATH", "CALIBRATION_ROOT",
                 "RESULTS_CHECKOUT"):
        setattr(old, name, getattr(vsr, name))
    now = vsr.validate(str(rd), "attack")
    assert now["structured_status"] == "RUN_VALID", now["void_reasons"]
    assert now == old.validate(str(rd), "attack")


def test_v10_aggregation_is_unchanged(tmp_path, monkeypatch):
    """The aggregator and the RF tool of the reviewed head beside the current ones (as C2's guard
    does), over B2's v10 campaign."""
    import test_b2_analysis as tb2
    before = tmp_path / "before"
    for name in ("reduction_factor", "aggregate_campaign"):
        before_review(f"experiments/seed/validation/{name}.py", before / f"{name}.py")
    saved_rf = sys.modules["reduction_factor"]
    try:
        sys.modules["reduction_factor"] = tc2.module_of(before / "reduction_factor.py",
                                                        "reduction_factor_before_review")
        old = tc2.module_of(before / "aggregate_campaign.py", "aggregate_campaign_before_review")
    finally:
        sys.modules["reduction_factor"] = saved_rf
    for name, value in (("RUNS_INDEX", agg.RUNS_INDEX), ("REPO_ROOT", str(tmp_path)),
                        ("BOOTSTRAP_REPLICATES", 200)):
        monkeypatch.setattr(old, name, value)
    index = tagg.index(tmp_path, tb2.v10_campaign(tmp_path))
    (now, now_exp), (then, then_exp) = (agg.aggregate([index], "campaign"),
                                        old.aggregate([index], "campaign"))
    for out in (now, then):
        out.pop("created_utc")              # the call's own clock
    assert (now, now_exp) == (then, then_exp)


# --- the docs ---------------------------------------------------------------------------------------

def flat_section(rel, heading):
    level = heading.split(" ", 1)[0] + " "
    body = (PROJECT_ROOT / rel).read_text().split(heading + "\n", 1)[1]
    return " ".join(body.split("\n" + level, 1)[0].split())


def test_the_seed_readme_documents_the_measure():
    body = flat_section("experiments/seed/README.md", "## The saturation guard (schema 7)")
    for key in ("`server_load.cpu_ms_per_request`", "`server_cpu_ms`", "`requests_completed`",
                "`max_cpu_ms_per_request`"):
        assert key in body, key
