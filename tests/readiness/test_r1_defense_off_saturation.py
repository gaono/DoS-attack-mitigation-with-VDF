"""R1 (the final review's HIGH finding; the owner's answer of 2026-10-27, "Exempt from VOID"): a
time-bounded defense-off baseline is never VOID SERVER_SATURATED. It measures the undefended server,
which PLAN expects saturated (its A25-29 note: "no RF could be computed" otherwise), and has no
puzzle whose throughput a verification queue could distort. It keeps server_busy_steady and the
SERVER_BUSY_HIGH flag, as A25-29 keeps its Phase A lag; a defended run and v10 are unchanged.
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
# what C2's run builder needs: make_run's scratch calibration set restored, a quick bootstrap
_restore_validator_paths = tsv._restore_validator_paths
_quick = tc2._quick

# the head the final review read: the reference for "v10 unchanged"
BEFORE_REVIEW = "35aab975a86fcb58c0179128869e3c983940ce0e"


def flag_details(report):
    return {f["code"]: f["detail"] for f in report.get("flags", [])}


# --- the guard, synthetic monitor series (B4's) ---------------------------------------------------

def guard(tmp_path, busy, *, void, window=tb4.WINDOW):
    rel = tb4.tagg.build(tmp_path, f"b{round(busy * 100)}", samples=tb4.busy_samples(busy))
    run = tmp_path / rel
    m = vsr.read_manifest(str(run / "run_manifest.txt"))
    v = vsr.Validation(str(run), "attack")
    out = vsr.check_server_saturation(v, m, window, policy=tb4.POLICY, void=void)
    return v, out


@pytest.mark.parametrize("busy", [0.51, 0.95])
def test_an_exempt_run_above_the_void_threshold_is_flagged_not_void(tmp_path, busy):
    v, out = guard(tmp_path, busy, void=False)
    assert out["busy_steady"] == pytest.approx(busy) and v.report["server_load"] == out
    assert v.voids == []
    detail = flag_details(v.report)["SERVER_BUSY_HIGH"]
    assert "defense-off" in detail and str(tb4.POLICY["void_above"]) in detail


@pytest.mark.parametrize("busy,flagged", [(0.39, False), (0.45, True)])
def test_an_exempt_run_below_the_void_threshold_is_judged_as_before(tmp_path, busy, flagged):
    v, _out = guard(tmp_path, busy, void=False)
    assert v.voids == []
    assert ("SERVER_BUSY_HIGH" in flag_details(v.report)) == flagged
    if flagged:
        assert "defense-off" not in flag_details(v.report)["SERVER_BUSY_HIGH"]


def test_the_guard_voids_by_default(tmp_path):
    v, _out = guard(tmp_path, 0.51, void=True)
    assert [x["reason_code"] for x in v.voids] == ["SERVER_SATURATED"]
    v, _out = guard(tmp_path, 0.95, void=True)
    assert [x["reason_code"] for x in v.voids] == ["SERVER_SATURATED"]


def test_an_exempt_run_the_monitor_does_not_measure_is_still_void(tmp_path):
    v, out = guard(tmp_path, 0.2, void=False, window=(tsv.T0 + 3.2, tsv.T0 + 3.8))
    assert out["busy_steady"] is None
    assert [x["reason_code"] for x in v.voids] == ["SERVER_LOAD_UNMEASURED"]


# --- schema-7 runs (C2's builder: the render's run_manifest.txt values) --------------------------

@pytest.mark.parametrize("arm,k", [("vdf", 2), ("vdf", 8), ("hashcash", 1), ("equix", 1)])
def test_a_saturated_defense_off_baseline_is_valid_and_flagged(tmp_path, monkeypatch, arm, k):
    out = tc2.validate(tc2.v11_run(tmp_path, monkeypatch, arm=arm, k=k, defense="off",
                                   busy=0.95))
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["server_load"]["busy_steady"] == pytest.approx(0.95, abs=0.01)
    assert "SERVER_BUSY_HIGH" in flag_details(out["report"])


@pytest.mark.parametrize("arm,level,k", [("vdf", "L0", 2), ("hashcash", "L2", 2)])
def test_a_saturated_defended_run_is_still_void(tmp_path, monkeypatch, arm, level, k):
    out = tc2.validate(tc2.v11_run(tmp_path, monkeypatch, arm=arm, level=level, k=k, busy=0.95))
    assert "SERVER_SATURATED" in tc2.voids(out)


# --- v10 unchanged ---------------------------------------------------------------------------------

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
                        "validate_seed_run_before_review")
    rd = tsv.make_run(tmp_path, arm, k=k, defense=defense)
    # make_run points the validator at its scratch repository: the old copy reads the same
    for name in ("HERE", "REPO_ROOT", "SEED_LIB", "CAMPAIGN_MANIFEST_PATH", "CALIBRATION_ROOT",
                 "RESULTS_CHECKOUT"):
        setattr(old, name, getattr(vsr, name))
    now = vsr.validate(str(rd), "attack")
    assert now["structured_status"] == "RUN_VALID", now["void_reasons"]
    assert now == old.validate(str(rd), "attack")


# --- the docs ---------------------------------------------------------------------------------------

def flat_section(rel, heading):
    """The body of the section ``heading`` (to the next heading of its level), whitespace
    collapsed."""
    level = heading.split(" ", 1)[0] + " "
    body = (PROJECT_ROOT / rel).read_text().split(heading + "\n", 1)[1]
    return " ".join(body.split("\n" + level, 1)[0].split())


def test_the_seed_readme_states_the_exemption():
    body = flat_section("experiments/seed/README.md", "## The saturation guard (schema 7)")
    assert "A defense-off baseline is never VOID for its load" in body
    assert "as A25-29 keeps its Phase A lag" in body
