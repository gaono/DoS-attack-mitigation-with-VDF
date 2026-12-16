"""Campaign fixes, stage 3 (owner 2026-11-07, problem 1): attackers at k = 8 at L1-L3 only (D-11)
on cpus 10-18 (k + 1 cpus: A2 condition 4 kept), so the campaign's map is cpus 1-18 and the
allocation needs NUMA-0 primary threads 0-18 (19; cpu 0 for the system). The driver's per-run
check (apptainer_backend.check_allocation) and the runner's preflight
(campaign_runner.allocation_problems, now over the map at every k) enforce it."""

import copy
import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
for _path in (PROJECT_ROOT, SEED_DIR / "lib", PROJECT_ROOT / "tests" / "experiments", HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import apptainer_backend as ab  # noqa: E402
import campaign_runner as cr  # noqa: E402
import seed_arms  # noqa: E402
import test_c2_v11_tooling as v11t  # noqa: E402
import test_cf1_v13_draft as cf1  # noqa: E402
from test_seed_apptainer_backend import l40_sys  # noqa: E402

DRAFT = cf1.DRAFT
FULL = ab.parse_cpu_list("0-31,64-95")          # the R0 allocation shape (CPU_IDs 0-63)


def draft():
    return seed_arms.load_campaign_manifest_file(str(cf1.DRAFT_PATH))


def test_k_8_runs_at_l1_to_l3_only_on_cpus_10_to_18():
    assert DRAFT["workers"]["attacker_k_allowed"] == [1, 2, 4, 8]
    assert DRAFT["levels"]["L0"]["attacker_k_allowed"] == [1, 2, 4]
    for name in ("L1", "L2", "L3"):
        assert DRAFT["levels"][name]["attacker_k_allowed"] == [1, 2, 4, 8]
    assert DRAFT["cpu_map"]["attacker"]["attacker-1"]["8"] == "10-18"
    assert DRAFT["profiles"]["campaign"]["attacker_k_allowed"] == [1, 2, 4, 8]
    assert DRAFT["profiles"]["pilot"]["attacker_k_allowed"] == [1, 2, 4, 8]
    assert DRAFT["profiles"]["smoke"]["attacker_k_allowed"] == [4]


def test_the_map_needs_primary_threads_0_to_18():
    c = draft()
    assert cr.all_map_cpus(c) == set(range(1, 19))
    assert seed_arms.campaign_core_budget(c) == 18
    assert seed_arms.campaign_cpu_map(c, 8)["attacker-1"] == frozenset(range(10, 19))


def test_k_8_at_l0_is_refused_by_the_loader(tmp_path):
    doc = copy.deepcopy(DRAFT)
    doc["levels"]["L0"]["attacker_k_allowed"] = [1, 2, 4, 8]
    with pytest.raises(seed_arms.ArmConfigError) as info:
        cf1.load(doc, tmp_path)
    assert "k = 8 only at L1-L3" in str(info.value)


def test_the_order_runs_k_8_defended_only_above_l0():
    entries = DRAFT["campaign_order"]["entries"]
    k8 = [e for e in entries if e["k"] == 8]
    assert {e["level"] for e in k8 if e["defense"] == "on"} == {"L1", "L2", "L3"}
    assert {(e["level"], e["arm"]) for e in k8 if e["defense"] == "off"} == {("L0", "vdf")}
    assert len(k8) == 3 * 2 * 5 + 5          # 3 levels x 2 arms (C7) x 5 reps + VDF baseline


@pytest.mark.parametrize("allowed, says", [
    (FULL, None),
    (ab.parse_cpu_list("0-18,64-82"), None),                    # exactly 19 primary threads
    (ab.parse_cpu_list("0-17,64-81"), "cpu 18 is outside the allocation's affinity"),
    (ab.parse_cpu_list("0-18,64-81"), "cpu 18: siblings [82] are not allocated"),
])
def test_the_drivers_check_needs_19_primary_threads_at_k_8(tmp_path, allowed, says):
    c = draft()
    map_cpus = sorted(set().union(*seed_arms.campaign_cpu_map(c, 8).values()))
    problems = ab.check_allocation(map_cpus, allowed, l40_sys(tmp_path))
    assert (problems == []) if says is None else any(says in p for p in problems), problems


@pytest.mark.parametrize("allowed, says", [
    (FULL, None),
    (ab.parse_cpu_list("0-18,64-82"), None),
    (ab.parse_cpu_list("0-17,64-81"), "the cpu map at every k: cpu 18 is outside"),
    (ab.parse_cpu_list("0-14,64-78"), "the cpu map at every k: cpu 15 is outside"),
])
def test_the_runners_preflight_checks_the_map_at_every_k(tmp_path, allowed, says):
    c = draft()
    problems = cr.allocation_problems(c, allowed, sys_root=l40_sys(tmp_path))
    assert (problems == []) if says is None else any(says in p for p in problems), problems


def test_v12s_map_still_passes_the_runners_preflight(tmp_path):
    live = cr.load_manifest(str(SEED_DIR / "campaign_manifest.json"))
    assert cr.allocation_problems(live, FULL, slurm_cpus="64",
                                  sys_root=l40_sys(tmp_path)) == []


@pytest.mark.parametrize("arm, processes, workers", [("vdf", 8, None), ("equix", 1, "8")])
def test_a_k_8_render_at_l1(tmp_path, arm, processes, workers):
    commands, m = cf1.render(tmp_path, arm=arm, k=8, level="L1")
    assert m["cpu_map.attacker-1"] == "10-18" and m["attacker_k"] == "8"
    flags = v11t.client_flags(commands, "attacker-1")
    assert len(flags) == processes
    assert all(f.get("--solver-workers") == workers for f in flags)


def test_a_k_8_render_at_l0_is_refused(tmp_path):
    with pytest.raises(SystemExit) as info:
        cf1.render(tmp_path, k=8, level="L0")
    assert "k = 8 only at L1-L3" in str(info.value.code)
