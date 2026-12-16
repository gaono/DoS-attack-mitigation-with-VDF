"""Campaign fixes, stage 2 (F-01, F-12; owner 2026-11-07, a design change): the server's token
epoch and idle timeout are per level (LEVEL_KEYS epoch_duration_s, idle_timeout_s; a schema-7
manifest pins neither), fed to the server's --epoch-duration and --idle-timeout, the abandoning
attackers' --token-epoch-s and the run manifest; a manifest_version-13 manifest's timing_policy
is checked with the T-level record (token life against the legit VDF client and the PoW tail,
the attack window for 10 challenged legit requests, the socket timeout); the validator VOIDs a
run off its level's timing (T_LEVEL_TIMING) and flags one with fewer than 10 challenged legit
requests (LEGIT_CHALLENGED_FEW)."""

import copy
import json
import pathlib
import sys
from fractions import Fraction

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
for _path in (PROJECT_ROOT, SEED_DIR / "lib", SEED_DIR / "validation",
              PROJECT_ROOT / "tests" / "experiments", HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import seed_arms  # noqa: E402
import seed_render  # noqa: E402
import test_c2_v11_tooling as v11t  # noqa: E402
import test_cf1_v13_draft as cf1  # noqa: E402
from seed_comparison_root import edit_campaign  # noqa: E402

# make_run points the validator at its scratch calibration set and campaign manifest: restore
# the validator's defaults around every test (autouse, as test_c2_v11_tooling does)
_restore_validator_paths = v11t._restore_validator_paths
DRAFT = cf1.DRAFT
# the placeholder c_client the draft's timings were sized with: 8.63 x the audit's c_ref
PLACEHOLDER_RECORD = {"c_client_s_per_squaring": "0.0000077428"}


def refused(tmp_path, edit, doc=None):
    doc = copy.deepcopy(DRAFT if doc is None else doc)
    edit(doc)
    with pytest.raises(seed_arms.ArmConfigError) as info:
        cf1.load(doc, tmp_path)
    return str(info.value)


# --- the manifest ------------------------------------------------------------------------------

def test_the_level_keys_carry_the_epoch_and_the_idle_timeout():
    assert seed_arms.LEVEL_KEYS[-2:] == ("epoch_duration_s", "idle_timeout_s")
    for name in seed_arms.T_LEVELS:
        assert {"epoch_duration_s", "idle_timeout_s"} <= set(DRAFT["levels"][name])
        assert {"epoch_duration_s", "idle_timeout_s"} <= set(v11t.V11["levels"][name])
    assert DRAFT["levels"]["L0"]["epoch_duration_s"] == 5         # v12's value at L0


@pytest.mark.parametrize("doc", ("draft", "v11"))
@pytest.mark.parametrize("edit, text", [
    (lambda d: d["levels"]["L1"].pop("epoch_duration_s"), "levels.L1 must have exactly"),
    (lambda d: d["levels"]["L2"].update(epoch_duration_s=2.5), "positive integer of seconds"),
    (lambda d: d["levels"]["L3"].update(idle_timeout_s=0), "positive integer of seconds"),
    (lambda d: d["pinned"].update(epoch_duration={"value": 5, "run_manifest_key": "epoch_duration",
                                                  "scope": "run"}), "not as pins"),
    (lambda d: d["pinned"].update(idle_timeout_sec={"value": 600, "scope": "run",
                                                    "run_manifest_key": "idle_timeout_sec"}),
     "not as pins"),
])
def test_per_level_timing_is_required_and_never_pinned(tmp_path, doc, edit, text):
    assert text in refused(tmp_path, edit, DRAFT if doc == "draft" else v11t.V11)


@pytest.mark.parametrize("edit, text", [
    (lambda d: d.pop("timing_policy"), "timing_policy"),
    (lambda d: d["timing_policy"].update(margin=0.9), "timing_policy must be"),
    (lambda d: d["timing_policy"].update(pow_tail_factor=0.5), "timing_policy must be"),
    (lambda d: d["timing_policy"].update(min_challenged_legit=9.5), "timing_policy must be"),
    (lambda d: d["timing_policy"].update(extra=1), "timing_policy must be"),
])
def test_v13_needs_its_timing_policy(tmp_path, edit, text):
    assert text in refused(tmp_path, edit)


def test_the_policy_values_are_pending_but_the_owners_minimum_is_not():
    for key in ("margin", "proof_ratio", "pow_tail_factor"):
        assert f"timing_policy.{key}" in DRAFT["pending_values"]
    assert "timing_policy.min_challenged_legit" not in DRAFT["pending_values"]
    assert DRAFT["timing_policy"]["min_challenged_legit"] == seed_arms.MIN_CHALLENGED_LEGIT == 10
    for name in ("L1", "L2", "L3"):
        for key in ("epoch_duration_s", "idle_timeout_s", "attack_duration_s"):
            assert f"levels.{name}.{key}" in DRAFT["pending_values"]


# --- the token-life check ----------------------------------------------------------------------

def test_the_draft_placeholders_fit_their_placeholder_c_client():
    assert seed_arms.token_life_problems(DRAFT, PLACEHOLDER_RECORD, DRAFT["t_levels"]) == []


def test_the_needs_are_the_owners_formula():
    """token life >= c_client x T x (1 + proof ratio) x margin and the PoW tail; the window holds
    10 challenged legit requests when challenges alternate."""
    need = seed_arms.level_timing_needs(DRAFT, PLACEHOLDER_RECORD, DRAFT["t_levels"], "L1")
    p, c, t = DRAFT["timing_policy"], Fraction("0.0000077428"), DRAFT["t_levels"]["L1"]
    margin = Fraction(str(p["margin"]))
    assert need["eval_s"] == c * t
    assert need["vdf_s"] == c * t * (1 + Fraction(str(p["proof_ratio"]))) * margin
    assert need["pow_s"] == c * t * Fraction(str(p["pow_tail_factor"])) * margin
    assert need["token_life_s"] == 2 * DRAFT["levels"]["L1"]["epoch_duration_s"]
    assert need["window_s"] == 10 * (need["vdf_s"] + 2 * 2 * Fraction("1.2"))


@pytest.mark.parametrize("edit, text", [
    (lambda d: d["levels"]["L1"].update(epoch_duration_s=5), "L1: the token's guaranteed life"),
    (lambda d: d["levels"]["L3"].update(epoch_duration_s=590), "L3: the token's guaranteed life"),
    (lambda d: d["levels"]["L2"].update(attack_duration_s=600), "L2: warmup_s + attack_duration_s"),
    (lambda d: d["pinned"]["socket_timeout"].update(value=5), "socket_timeout 5 does not exceed"),
])
def test_a_level_that_does_not_fit_is_named(edit, text):
    doc = copy.deepcopy(DRAFT)
    edit(doc)
    problems = seed_arms.token_life_problems(doc, PLACEHOLDER_RECORD, doc["t_levels"])
    assert any(text in p for p in problems), problems


def test_a_render_whose_record_does_not_fit_is_refused(tmp_path):
    root = cf1.filled_root(tmp_path)
    edit_campaign(root, lambda d: d["levels"]["L1"].update(epoch_duration_s=5))
    with pytest.raises(SystemExit) as info:
        seed_render.render(cf1.TOPOLOGY, root, cf1.render_env(tmp_path, "vdf", 2, "L1"))
    assert "does not fit the T-level record" in str(info.value.code)
    assert "L1: the token's guaranteed life" in str(info.value.code)


# --- the render --------------------------------------------------------------------------------

@pytest.mark.parametrize("arm", ("vdf", "equix"))
@pytest.mark.parametrize("level", ("L0", "L1", "L3"))
def test_the_level_feeds_the_server_the_attackers_and_the_manifest(tmp_path, arm, level):
    root = cf1.filled_root(tmp_path)
    spec = json.loads((root / v11t.CAMPAIGN_REL).read_text())["levels"][level]
    commands, text = seed_render.render(cf1.TOPOLOGY, root,
                                        cf1.render_env(tmp_path, arm, 2, level))
    m = v11t.manifest_dict(text)
    sf = v11t.server_flags(commands, arm)
    epoch, idle = str(spec["epoch_duration_s"]), str(spec["idle_timeout_s"])
    assert (sf["--epoch-duration"], sf["--idle-timeout"]) == (epoch, idle)
    assert (m["epoch_duration"], m["idle_timeout_sec"]) == (epoch, idle)
    abandon = spec["attacker_abandon_at_token_expiry"]
    assert m["token_epoch_s"] == (epoch if abandon else "none")
    for flags in v11t.client_flags(commands, "attacker-1"):
        assert flags.get("--token-epoch-s") == (epoch if abandon else None)
    for flags in v11t.client_flags(commands, "legit-1"):
        assert "--token-epoch-s" not in flags


def test_an_epoch_duration_off_the_level_is_refused(tmp_path):
    with pytest.raises(SystemExit) as info:
        cf1.render(tmp_path, level="L1", EPOCH_DURATION="5")
    assert "EPOCH_DURATION=5 is not the epoch of L1" in str(info.value.code)


def test_v10_renders_keep_the_environments_epoch():
    """A count-based (schema 6) render is unchanged: EPOCH_DURATION or 5 (the v10/v12 pin)."""
    text = (SEED_DIR / "topologies" / "vdf_seed_attack.py").read_text()
    assert "EPOCH_DURATION = int(os.environ.get('EPOCH_DURATION', '') or '5')" in text


# --- the validator -----------------------------------------------------------------------------

@pytest.mark.parametrize("over", [{"epoch_duration": "6"}, {"idle_timeout_sec": "601"}])
def test_a_run_off_its_levels_timing_is_void(tmp_path, monkeypatch, over):
    out = v11t.validate(v11t.v11_run(tmp_path, monkeypatch, manifest=over))
    assert "T_LEVEL_TIMING" in v11t.voids(out), out["void_reasons"]


def test_a_server_off_its_levels_epoch_is_void(tmp_path, monkeypatch):
    rendered = v11t.render(tmp_path / "args", level="L0")[1]
    args = rendered["server_args"].replace("--epoch-duration 5 ", "--epoch-duration 7 ")
    assert args != rendered["server_args"]
    out = v11t.validate(v11t.v11_run(tmp_path, monkeypatch, manifest={"server_args": args}))
    assert "T_LEVEL_TIMING" in v11t.voids(out), out["void_reasons"]


def test_a_valid_run_reports_its_challenged_legit_requests(tmp_path, monkeypatch):
    out = v11t.validate(v11t.v11_run(tmp_path, monkeypatch))
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    assert out["report"]["challenged_legit_requests"] >= 10
    assert "LEGIT_CHALLENGED_FEW" not in {f["code"] for f in out["report"].get("flags", [])}


def test_a_run_below_the_minimum_challenged_legit_requests_is_flagged(tmp_path, monkeypatch):
    """The validator's threshold (10, the owner's; a v11 fixture has no timing_policy, so the
    code's MIN_CHALLENGED_LEGIT applies) raised just above a valid run's count: flagged, VALID."""
    valid = v11t.validate(v11t.v11_run(tmp_path / "a", monkeypatch))
    count = valid["report"]["challenged_legit_requests"]
    monkeypatch.setattr(v11t.vsr._seed_arms(), "MIN_CHALLENGED_LEGIT", count + 1)
    out = v11t.validate(v11t.v11_run(tmp_path / "b", monkeypatch))
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    flags = [f for f in out["report"].get("flags", []) if f["code"] == "LEGIT_CHALLENGED_FEW"]
    assert len(flags) == 1
    assert flags[0]["detail"].startswith(f"{count} challenged legit request(s) in this run, "
                                         f"fewer than {count + 1}")


def test_a_defense_off_run_is_not_flagged(tmp_path, monkeypatch):
    out = v11t.validate(v11t.v11_run(tmp_path, monkeypatch, defense="off"))
    assert "challenged_legit_requests" not in out["report"]
    assert "LEGIT_CHALLENGED_FEW" not in {f["code"] for f in out["report"].get("flags", [])}
