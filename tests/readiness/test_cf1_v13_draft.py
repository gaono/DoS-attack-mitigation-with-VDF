"""Campaign fixes, stage 1 (F-06; owner 2026-11-07): manifest v13, the cluster-l40 campaign
manifest, as experiments/seed/campaign_manifest_v13.draft.json (schema 7, manifest_version 13)
with pending_values; campaign_manifest.json stays v12 until R6/R7.

- the draft loads; its map keeps A2 condition 4 (legit-1 8-9, attacker-1 10..10+k); every
  pending path exists and every null image digest is pending;
- what v13 adds is required and checked: the V13_PINS run settings, images, environment and
  pending_values;
- the runner's order, estimate and check exit 0 on the draft, and its campaign_order is the
  order of seed 20261107;
- a manifest with pending values renders nothing (time_bounded_level);
- a fixture render of the draft (its pending values filled with fixture values: the v11
  T-level record with an in-node record, since v13 pins slurm-step) passes every v13 pin to the
  servers and clients and records it; the validator checks the server flags, the sticky flag,
  the images, the seed-emulator commit and the pip-freeze record.
"""

import copy
import hashlib
import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
for _path in (PROJECT_ROOT, SEED_DIR / "lib", SEED_DIR / "validation", SEED_DIR / "calibration",
              PROJECT_ROOT / "tests" / "experiments", HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import campaign_runner  # noqa: E402
import seed_arms  # noqa: E402
import seed_render  # noqa: E402
import test_c2_v11_tooling as v11t  # noqa: E402
from seed_comparison_root import (  # noqa: E402
    EQ_FROZEN, EQ_REL, HOST_LIBEQUIX, comparison_env, edit_campaign, equix_env, make_root)
from test_seed_in_node_provenance import in_node_record  # noqa: E402

DRAFT_REL = "experiments/seed/campaign_manifest_v13.draft.json"
DRAFT_PATH = PROJECT_ROOT / DRAFT_REL
DRAFT = json.loads(DRAFT_PATH.read_text())
TOPOLOGY = SEED_DIR / "topologies" / "vdf_seed_attack.py"
ORDER_SEED = 20261107
# stage 2: the driver's MAX_WAIT_SEC must cover the draft's longest level (L3's placeholders)
MAX_WAIT_SEC = 8000
DRIVER_ENV = {"SEED_BACKEND": "apptainer", "SEED_PINNING_METHOD": "affinity",
              "SEED_ISOLATION_MODE": "slurm-step", "SEED_FABRIC_METHOD": "fakeroot",
              "SEED_SERVER_LISTEN_WAIT_SEC": "15", "SEED_NODE_MEMORY_LIMIT": "none",
              # stage 8 (F-26)
              "SEED_CLOCK_REGIME": "cold", "SEED_MHZ_SAMPLE_INTERVAL_S": "1"}


def load(doc, tmp_path):
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(doc, indent=2))
    return seed_arms.load_campaign_manifest_file(str(path))


def refused(tmp_path, edit):
    doc = copy.deepcopy(DRAFT)
    edit(doc)
    with pytest.raises(seed_arms.ArmConfigError) as info:
        load(doc, tmp_path)
    return str(info.value)


# --- the draft ------------------------------------------------------------------------------

def test_the_draft_is_a_schema_7_v13_manifest_the_loader_reads():
    c = seed_arms.load_campaign_manifest_file(str(DRAFT_PATH))
    assert (c["schema_version"], c["manifest_version"]) == (7, 13)
    assert seed_arms.v13_campaign(c) and seed_arms.time_bounded_campaign(c)
    assert c["pending_values"] and seed_arms.pending_values_refusal(c) is not None


def test_the_live_manifest_is_v12_until_a_filled_v13_is_installed():
    """Version-agnostic (owner, 2026-11-11): the draft changes nothing live. The live manifest
    is v12 (schema 6) until a v13 is installed, and an installed v13 is a schema 7 manifest
    with no pending value (the draft itself, with its pending values, is never the live one)."""
    c = seed_arms.load_campaign_manifest_file(str(SEED_DIR / "campaign_manifest.json"))
    if c["manifest_version"] == 12:
        assert c["schema_version"] == 6 and not seed_arms.v13_campaign(c)
    else:
        assert (c["schema_version"], c["manifest_version"]) == (7, 13)
        assert seed_arms.v13_campaign(c) and seed_arms.time_bounded_campaign(c)
        assert not c.get("pending_values") and seed_arms.pending_values_refusal(c) is None


def test_the_map_keeps_a2_condition_4_on_v12s_hosts():
    """Owner, 2026-11-07, problem 1: legit 8-9, attackers 10-11, 10-12, 10-14 and (stage 3)
    10-18 at k = 8."""
    cm = DRAFT["cpu_map"]
    assert (cm["server"], cm["infra"], cm["monitor"], cm["driver"]) == ("7", "6", "1", "2-5")
    assert cm["legit"] == {"legit-1": "8-9"}
    assert cm["attacker"] == {"attacker-1": {"1": "10-11", "2": "10-12", "4": "10-14",
                                             "8": "10-18"}}
    assert [h["name"] for h in DRAFT["hosts"]["legit"]] == ["legit-1"]
    assert [h["name"] for h in DRAFT["hosts"]["attacker"]] == ["attacker-1"]
    c = seed_arms.load_campaign_manifest_file(str(DRAFT_PATH))
    assert seed_arms.campaign_core_budget(c) == 18            # cpus 1-18 (stage 3: k = 8)


def test_every_pending_path_exists_and_every_null_digest_is_pending():
    for path in DRAFT["pending_values"]:
        seed_arms.manifest_value_at(DRAFT, path)
    for alias in seed_arms.V13_IMAGE_ALIASES:
        assert DRAFT["images"][alias]["tree_sha256"] is None
        assert f"images.{alias}.tree_sha256" in DRAFT["pending_values"]
    for path in ("t_level_record.sha256", "t_levels.L1", "arms.equix.record_sha256",
                 "levels.L1.attack_duration_s", "levels.L3.solve_timeout_s"):
        assert path in DRAFT["pending_values"], path


def test_the_draft_pins_every_v13_value_at_the_codes_value():
    pinned = DRAFT["pinned"]
    for name in seed_arms.V13_PINS:
        assert pinned[name]["run_manifest_key"] == name
        assert pinned[name]["scope"] == seed_arms.V13_PIN_SCOPES.get(name, "run")
    assert {n: pinned[n]["value"] for n in seed_arms.V13_PINS} == {
        "max_tracked_sources": 10000, "sticky_flag": "off", "scope_id": "default",
        "policy_version": 1, "parameter_version": 1, "replay_cache_per_epoch": 100000,
        "max_time_parameter": 5000000, "max_base_t": 50000000,
        "client_split_read_timeout": 5.0, "server_listen_wait_sec": 15,
        "fabric_method": "fakeroot", "node_memory_limit": "none",
        "clock_regime": "cold", "mhz_sample_interval_s": 1}            # stage 8
    for name in seed_arms.TIME_BOUNDED_PINS:
        assert name in pinned, name
    assert DRAFT["environment"] == {"seedemu_commit": "61acdf4c9699b25b06843ec4aad747108b05924e"}


def test_the_mirrored_constants_are_the_codes():
    from src.dos import constants as dc
    from src.dos.detection_server import MAX_BASE_T
    from src.vdf_selector import constants as vc
    from src.vdf_selector.growth import MAX_TIME_PARAMETER
    from src.dos.split_framing import SPLIT_READ_TIMEOUT_DEFAULT
    assert seed_arms.MAX_TRACKED_SOURCES == dc.DEFAULT_MAX_TRACKED_SOURCES
    assert seed_arms.SCOPE_ID == dc.DEFAULT_SCOPE_ID
    assert seed_arms.POLICY_VERSION == dc.DEFAULT_POLICY_VERSION
    assert seed_arms.PARAMETER_VERSION == vc.DEFAULT_PARAMETER_VERSION
    assert seed_arms.REPLAY_CACHE_PER_EPOCH == dc.DEFAULT_REPLAY_CACHE_MAX_ENTRIES_PER_EPOCH
    assert seed_arms.MAX_TIME_PARAMETER == MAX_TIME_PARAMETER
    assert seed_arms.MAX_BASE_T == MAX_BASE_T
    assert seed_arms.CLIENT_SPLIT_READ_TIMEOUT == SPLIT_READ_TIMEOUT_DEFAULT
    driver = (SEED_DIR / "run_comparison_apptainer.sh").read_text()
    assert "SERVER_LISTEN_WAIT_SEC=15 " in driver


def test_the_driver_exports_the_values_and_records_the_environment():
    driver = (SEED_DIR / "run_comparison_apptainer.sh").read_text()
    for text in ('SEED_FABRIC_METHOD="${FABRIC_METHOD}"',
                 'SEED_SERVER_LISTEN_WAIT_SEC="${SERVER_LISTEN_WAIT_SEC}"',
                 "SEED_NODE_MEMORY_LIMIT=none", "seedemu_commit=%s",
                 "seedemu_pip_freeze_sha256=%s"):
        assert text in driver, text


# --- what v13 adds, refused when missing -----------------------------------------------------

@pytest.mark.parametrize("edit, text", [
    (lambda d: d["pinned"].pop("max_tracked_sources"), "pins max_tracked_sources"),
    (lambda d: d["pinned"]["parameter_version"].update(scope="run"), "pins parameter_version"),
    (lambda d: d.pop("images"), "needs the sections ['images']"),
    (lambda d: d["images"].update(extra={"tree_sha256": "0" * 64}), "images must name exactly"),
    (lambda d: d["pending_values"].remove("images.host.tree_sha256"),
     "images.host.tree_sha256 is null but not in pending_values"),
    (lambda d: d["images"]["host"].update(tree_sha256="xyz"), "64 lowercase hex or null"),
    (lambda d: d["environment"].update(seedemu_commit="61acdf4c"), "full 40-hex commit"),
    (lambda d: d["pending_values"].append("levels.L9.warmup_s"), "does not have"),
    (lambda d: d.update(pending_values="t_levels.L1"), "list of distinct dotted paths"),
])
def test_v13_sections_are_required_and_checked(tmp_path, edit, text):
    assert text in refused(tmp_path, edit)


def test_a_v11_fixture_needs_none_of_it():
    c = seed_arms.load_campaign_manifest_file(str(v11t.V11_PATH))
    assert not seed_arms.v13_campaign(c) and "images" not in c


# --- the runner -------------------------------------------------------------------------------

def test_order_estimate_and_check_exit_0_on_the_draft(tmp_path, capsys):
    out = tmp_path / "order.json"
    assert campaign_runner.main(["order", "--campaign-manifest", str(DRAFT_PATH), "--seed",
                                 str(ORDER_SEED), "--out", str(out)]) == 0
    assert json.loads(out.read_text()) == DRAFT["campaign_order"]
    assert campaign_runner.main(["estimate", "--campaign-manifest", str(DRAFT_PATH)]) == 0
    assert campaign_runner.main(["check", "--campaign-manifest", str(DRAFT_PATH),
                                 "--max-wait-sec", str(MAX_WAIT_SEC)]) == 0
    assert "OK: " in capsys.readouterr().out


def test_the_draft_is_equix_only_with_175_runs_and_the_r8_record_path():
    """C7 (owner decisions 1 and 7, 2026-11-10): Equi-X is the only PoW arm (no Hashcash arm,
    pending value or run), the regenerated order has the campaign's 175 runs, and the T-level
    record's placeholder is under RUNBOOK R8's destination (docs/calibration-2026-10/t-levels/,
    inside the recalibration anchor's scope)."""
    assert set(DRAFT["arms"]) == {"vdf", "equix"}
    assert not [p for p in DRAFT["pending_values"] if "hashcash" in p]
    order = DRAFT["campaign_order"]
    assert order["entry_count"] == len(order["entries"]) == 175
    assert {e["arm"] for e in order["entries"]} == {"vdf", "equix"}
    assert order == campaign_runner.order_document(DRAFT, ORDER_SEED)
    assert DRAFT["t_level_record"]["path"].startswith("docs/calibration-2026-10/t-levels/")


def test_the_order_has_the_time_bounded_defense_off_baselines():
    c = seed_arms.load_campaign_manifest_file(str(DRAFT_PATH))
    off = [e for e in c["campaign_order"]["entries"] if e["defense"] == "off"]
    assert {e["level"] for e in off} == {"L0"}
    assert {(e["arm"], e["k"]) for e in off} == {("vdf", 1), ("vdf", 2), ("vdf", 4), ("vdf", 8),
                                                 ("equix", 1)}
    assert c["defense_off"] == {"level": "L0", "warmup_s": 10, "attack_duration_s": 90,
                                "pow_attacker_k": 1}


# --- the render -------------------------------------------------------------------------------

def filled_root(tmp_path, *, keep_pending=False, regime="cold"):
    """A scratch checkout whose campaign manifest is the draft with its pending values filled
    by fixture values: the v11 T-level record made on this host, with an in-node record (v13
    pins slurm-step), the levels it derives, the scratch records' identities, fixture digests."""
    root = make_root(tmp_path / "render", extra=(EQ_REL, EQ_FROZEN))   # C7: the Equi-X arm
    raw, rec = v11t.host_record()
    record_rel = DRAFT["t_level_record"]["path"]
    record_dir = root / pathlib.Path(record_rel).parent
    run_id = rec["record_id"][len("t-level-"):]       # the tool run behind the record
    source = in_node_record(tmp_path / "l40", run_id, tool=seed_arms.T_LEVEL_TOOL, cpus=(9,))
    rec["in_node_record"] = {"file": source.name, "sha256": hashlib.sha256(
        source.read_bytes()).hexdigest(), "source_path": str(source),
        "tool": seed_arms.T_LEVEL_TOOL, "run_id": run_id, "cpus": [9]}
    if regime is not None:
        rec["clock_regime"] = regime                  # stage 8: measured in the pinned regime
    raw = (json.dumps(rec, indent=1) + "\n").encode()
    record_dir.mkdir(parents=True, exist_ok=True)
    (root / record_rel).write_bytes(raw)

    def install(data):
        doc = copy.deepcopy(DRAFT)
        doc["t_level_record"]["sha256"] = hashlib.sha256(raw).hexdigest()
        doc["t_levels"] = dict(v11t.LEVELS)
        for arm, spec in data.get("arms", {}).items():
            if arm in doc["arms"]:                    # C7: the draft has no Hashcash arm
                doc["arms"][arm].update({k: v for k, v in spec.items() if k in v11t.IDENTITY})
        for alias in seed_arms.V13_IMAGE_ALIASES:
            doc["images"][alias]["tree_sha256"] = hashlib.sha256(alias.encode()).hexdigest()
        if not keep_pending:
            doc["pending_values"] = []
        fit_timing(doc, rec)
        doc["campaign_order"] = campaign_runner.order_document(doc, ORDER_SEED)
        data.clear()
        data.update(doc)
    edit_campaign(root, install)
    return root


def fit_timing(doc, rec):
    """Stage 2: the fixture's levels with the smallest epoch and attack duration that the
    T-level record ``rec`` lets token_life_problems accept (the draft's placeholders are sized
    for the audit's c_client, not the fixture record's)."""
    import math
    for level in seed_arms.T_LEVELS:
        spec = doc["levels"][level]
        need = seed_arms.level_timing_needs(doc, rec, doc["t_levels"], level)
        life = max(need["vdf_s"], need["pow_s"])
        spec["epoch_duration_s"] = max(spec["epoch_duration_s"], math.ceil(
            life / (seed_arms.ACCEPTED_EPOCH_COUNT - 1)))
        block = spec["drift_block_s"]
        spec["attack_duration_s"] = max(spec["attack_duration_s"], block * math.ceil(
            (need["window_s"] - spec["warmup_s"]) / block))
    assert seed_arms.token_life_problems(doc, rec, doc["t_levels"]) == []


def render_env(tmp_path, arm, k, level, **extra):
    if arm == "equix":           # C7: the draft's PoW arm (its record and the host libequix)
        if not HOST_LIBEQUIX.is_file():
            pytest.skip(f"an Equi-X render needs {HOST_LIBEQUIX}")
        home = tmp_path / f"equix-home-{level}-k{k}"
        home.mkdir(parents=True, exist_ok=True)
        env = equix_env(home, str(k))
    else:
        env = comparison_env(arm, str(k))
    for key in ("LEGIT_COUNT", "ATTACKER_COUNT"):
        env.pop(key)
    env.update(T_LEVEL=level, **DRIVER_ENV)
    env.update(extra)
    return env


def render(tmp_path, arm="vdf", k=2, level="L1", *, keep_pending=False, **extra):
    root = filled_root(tmp_path, keep_pending=keep_pending)
    commands, text = seed_render.render(TOPOLOGY, root, render_env(tmp_path, arm, k, level,
                                                                   **extra))
    return commands, v11t.manifest_dict(text)


@pytest.mark.parametrize("arm", ("vdf", "equix"))
def test_a_render_passes_and_records_every_v13_pin(tmp_path, arm):
    commands, m = render(tmp_path, arm=arm)
    sf = v11t.server_flags(commands, arm)
    assert (sf["--max-tracked-sources"], sf["--scope-id"], sf["--policy-version"]) == (
        "10000", "default", "1")
    assert "--sticky-flag" not in sf
    if arm == "vdf":
        assert sf["--parameter-version"] == "1" and m["parameter_version"] == "1"
    else:
        assert "--parameter-version" not in sf and "parameter_version" not in m
    for host in ("legit-1", "attacker-1"):
        for flags in v11t.client_flags(commands, host):
            assert flags["--split-read-timeout"] == "5.0"
    want = {name: str(DRAFT["pinned"][name]["value"]) for name in seed_arms.V13_PINS
            if arm == "vdf" or name != "parameter_version"}
    assert {name: m[name] for name in want} == want
    assert (m["cpu_map.legit-1"], m["cpu_map.attacker-1"]) == ("8-9", "10-12")


def test_a_manifest_with_pending_values_renders_nothing(tmp_path):
    root = filled_root(tmp_path, keep_pending=True)
    with pytest.raises(SystemExit) as info:
        seed_render.render(TOPOLOGY, root, render_env(tmp_path, "vdf", 2, "L1"))
    assert "pending value(s)" in str(info.value.code)


def test_a_render_without_the_drivers_values_is_refused(tmp_path):
    with pytest.raises(SystemExit) as info:
        render(tmp_path, SEED_FABRIC_METHOD="unshare")
    assert "pinned.fabric_method: expected 'fakeroot', got 'unshare'" in str(info.value.code)


def test_the_pending_refusal_text():
    assert seed_arms.pending_values_refusal({"manifest_version": 13, "pending_values": []}) is None
    text = seed_arms.pending_values_refusal(DRAFT)
    assert text.startswith(f"the campaign manifest version 13 still has "
                           f"{len(DRAFT['pending_values'])} pending value(s)")


# --- the validator ----------------------------------------------------------------------------

import validate_seed_run as vsr  # noqa: E402


def filled_draft():
    doc = copy.deepcopy(DRAFT)
    doc["pending_values"] = []
    for alias in seed_arms.V13_IMAGE_ALIASES:
        doc["images"][alias]["tree_sha256"] = hashlib.sha256(alias.encode()).hexdigest()
    return doc


def env_codes(tmp_path, c, **over):
    trees = {a: c["images"][a]["tree_sha256"] for a in seed_arms.V13_IMAGE_ALIASES}
    m = {"fabric_tree_sha256": trees["fabric"],
         "image.as150h-vdf-server.tree_sha256": trees["vdf-server-tb"],
         "image.as151h-legit-1.tree_sha256": trees["host"],
         "image.as150brd-router0.tree_sha256": trees["router"],
         "seedemu_commit": c["environment"]["seedemu_commit"],
         "seedemu_pip_freeze_sha256": "a" * 64}
    m.update(over)
    m = {k: val for k, val in m.items() if val is not None}
    v = vsr.Validation(str(tmp_path), "attack")
    vsr.check_v13_environment(v, m, c)
    return [r["reason_code"] for r in v.voids]


def test_the_validator_accepts_the_pinned_environment(tmp_path):
    assert env_codes(tmp_path, filled_draft()) == []


@pytest.mark.parametrize("over, code", [
    ({"fabric_tree_sha256": "b" * 64}, "IMAGE_PIN"),
    ({"fabric_tree_sha256": None}, "IMAGE_PIN"),
    ({"image.as151h-legit-1.tree_sha256": "c" * 64}, "IMAGE_PIN"),
    ({"seedemu_commit": "unknown"}, "SEEDEMU_COMMIT"),
    ({"seedemu_pip_freeze_sha256": "unknown"}, "ENVIRONMENT_UNRECORDED"),
    ({"seedemu_pip_freeze_sha256": None}, "ENVIRONMENT_UNRECORDED"),
])
def test_the_validator_voids_an_environment_off_the_pins(tmp_path, over, code):
    assert env_codes(tmp_path, filled_draft(), **over) == [code]


def test_the_validator_voids_a_manifest_with_pending_values(tmp_path):
    c = filled_draft()
    c["pending_values"] = ["t_levels.L1"]
    assert env_codes(tmp_path, c) == ["MANIFEST_PENDING"]


@pytest.mark.parametrize("args, codes", [
    ("--max-tracked-sources 10000 --scope-id default --policy-version 1 "
     "--parameter-version 1", []),
    ("--max-tracked-sources 10000 --scope-id default --policy-version 1 "
     "--parameter-version 1 --sticky-flag", ["SERVER_ARGS_PINNED"]),
    ("--max-tracked-sources 99 --scope-id default --policy-version 1 --parameter-version 1",
     ["SERVER_ARGS_PINNED"]),
    ("--scope-id default --policy-version 1 --parameter-version 1", ["SERVER_ARGS_PINNED"]),
])
def test_the_validator_checks_the_v13_server_flags(tmp_path, monkeypatch, args, codes):
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(filled_draft()))
    monkeypatch.setattr(vsr, "CAMPAIGN_MANIFEST_PATH", str(path))
    v = vsr.Validation(str(tmp_path), "attack")
    vsr.check_pinned_server_flags(v, {"arm": "vdf", "defense": "on"}, args.split())
    # only the v13 flags are in these words: keep the v13 pins' reasons
    got = [r["reason_code"] for r in v.voids
           if any(f in r["detail"] for f in ("--max-tracked-sources", "--scope-id",
                                             "--policy-version", "--parameter-version",
                                             "--sticky-flag"))]
    assert got == codes
