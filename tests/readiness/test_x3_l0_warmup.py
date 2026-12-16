"""X3 (the 2026-10-28 pre-server fixes; the laptop rehearsal's RH-2): L0 warms up for 30 s, in every
arm and in every defense-off baseline; L1-L3 keep 60 s. The warm-up lives only in the v11 manifest
(levels.<L>.warmup_s, defense_off.warmup_s): the fixture carries the new value, and the documents C12
writes the manifest from state it. A render and a validated run follow the fixture.
"""

import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import test_c2_v11_tooling as c2  # noqa: E402

# make_run points the validator at its scratch calibration set: restore its defaults
_restore_validator_paths = c2.tsv._restore_validator_paths
FIXTURE = json.loads(c2.V11_PATH.read_text())
STEADY_S = 90
WARMUP_S = 30


def flat(rel):
    return " ".join((PROJECT_ROOT / rel).read_text().split())


def test_the_fixture_warms_up_30_s_at_l0_and_in_the_baselines_and_60_s_above():
    levels, off = FIXTURE["levels"], FIXTURE["defense_off"]
    assert (levels["L0"]["warmup_s"], off["warmup_s"]) == (WARMUP_S, WARMUP_S)
    assert [levels[lv]["warmup_s"] for lv in ("L1", "L2", "L3")] == [60, 60, 60]
    assert levels["L0"]["attack_duration_s"] == off["attack_duration_s"] == STEADY_S
    assert off["level"] == "L0"


CELLS = [("vdf", "on", 2), ("hashcash", "on", 2), ("equix", "on", 2),
         ("vdf", "off", 2), ("hashcash", "off", 1), ("equix", "off", 1)]


@pytest.mark.parametrize("arm,defense,k", CELLS)
def test_every_l0_attacker_process_warms_up_30_s_before_its_90_s(tmp_path, arm, defense, k):
    extra = {"DEFENSE": "off"} if defense == "off" else {}
    commands, m, _build = c2.render(tmp_path, arm=arm, k=k, level="L0", **extra)
    assert (m["warmup_s"], m["attack_duration_s"]) == (str(WARMUP_S), str(STEADY_S))
    assert float(m["attacker_duration_s"]) == WARMUP_S + STEADY_S
    procs = [f for host in ("attacker-1", "attacker-2") for f in c2.client_flags(commands, host)]
    assert len(procs) == 2 * (k if arm == "vdf" else 1)
    assert all(float(f["--duration"]) == WARMUP_S + STEADY_S for f in procs)
    tl = FIXTURE["timeline"]
    legit = tl["attack_start_s"] + WARMUP_S + STEADY_S + tl["legit_tail_s"] - tl["legit_start_s"]
    for host in ("legit-1", "legit-2", "legit-3", "legit-4"):
        (f,) = c2.client_flags(commands, host)
        assert float(f["--duration"]) == legit, host


@pytest.mark.parametrize("arm,defense,k", [("vdf", "on", 2), ("equix", "on", 1),
                                           ("hashcash", "off", 1)])
def test_a_validated_l0_run_counts_from_30_s_after_each_first_issue(tmp_path, monkeypatch, arm,
                                                                     defense, k):
    out = c2.validate(c2.v11_run(tmp_path, monkeypatch, arm=arm, level="L0", k=k,
                                 defense=defense))
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    steady = out["report"]["attacker_throughput_steady"]
    assert (steady["warmup_s"], steady["duration_s"]) == (WARMUP_S, STEADY_S)
    start = c2.tsv.T0 + FIXTURE["timeline"]["attack_start_s"] + WARMUP_S
    for proc in steady["processes"].values():
        assert proc["window"] == [start, start + STEADY_S]


def test_the_documents_c12_writes_from_state_30_plus_90_s_at_l0():
    readme = flat("experiments/seed/README.md")
    assert "warm-up + D: 30 + 90 s at L0, 60 + 600 s at L1–L3" in readme
    assert "10 + 90 s" not in readme
