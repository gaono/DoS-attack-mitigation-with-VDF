"""The campaign manifest (experiments/seed/campaign_manifest.json, finding F-01).

The manifest pins every value that makes a SEED comparison run comparable. A comparison
render refuses to start when an effective value differs from it, and records the manifest
identity (schema, version, campaign id, path, sha256) and the effective values in
run_manifest.txt. validate_seed_run.py checks runs against it (test_seed_validator.py).

Rendered with the stub seedemu of seed_render.py into a scratch git repository; no Docker,
no network. Never touches data/vdf_params.txt or docs/POW: scratch copies only.
"""

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SEED_DIR / "lib"))
sys.path.insert(0, str(SEED_DIR / "validation"))

import seed_arms  # noqa: E402
import seed_render  # noqa: E402
import validate_seed_run as vsr  # noqa: E402

from seed_comparison_root import (  # noqa: E402
    CAMPAIGN_FIXTURE, CAMPAIGN_REL, EQ_FROZEN, EQ_REL, HC_REL, RD, comparison_env, equix_env,
    make_root, multi_host_campaign,
)

# D5 (owner, 2026-10-15): the tests of the manifest's content and of the renders check the
# pinned copy of v10 (V10_SHA256); only the live manifest's own
# invariants read the live file (LIVE_PATH), so it can become v11 without a test change.
CAMPAIGN_PATH = CAMPAIGN_FIXTURE
CAMPAIGN = json.loads(CAMPAIGN_PATH.read_text())
LIVE_PATH = PROJECT_ROOT / CAMPAIGN_REL
LIVE = json.loads(LIVE_PATH.read_text())


def render(root, env):
    return seed_render.render(SEED_DIR / "topologies" / "vdf_seed_attack.py", root, env)


def manifest_dict(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def commit_all(root, message="scratch change"):
    for args in (["add", "-A"], ["commit", "-q", "-m", message]):
        subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t",
                        "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


def rewrite_campaign(root, edit):
    """Apply ``edit`` to the scratch checkout's campaign manifest and commit it."""
    path = root / CAMPAIGN_REL
    data = json.loads(path.read_text())
    edit(data)
    path.write_text(json.dumps(data, indent=2) + "\n")
    commit_all(root)


# --- the manifest itself -------------------------------------------------------------------

def test_the_manifest_is_versioned_and_names_its_campaign():
    assert CAMPAIGN["schema"] == "seed-campaign-manifest"
    assert CAMPAIGN["schema_version"] == 6     # Part B: 2 profiles (D-A1/D-A2/D-A5), 3 F-02, 4 F-20, 5 D-A3; 6 OD-1
    assert isinstance(CAMPAIGN["manifest_version"], int) and CAMPAIGN["manifest_version"] >= 1
    assert CAMPAIGN["campaign_id"]
    for name, entry in CAMPAIGN["pinned"].items():
        assert set(entry) == {"value", "run_manifest_key", "scope"}, name
        assert entry["scope"] in ("all", "run", "vdf", "defended", "defense_off"), name


# the sha256 of manifest v10, the pinned copy's content (OD-1: hosts, cpu_map). The live v13's
# sha256 is pinned in test_seed_calibration_binding.py (V13_SHA256).
V10_SHA256 = "affb655ed13aec7a49d0bbe05fc28a4969c2aa152985b1de8bf7872988c31182"


def test_the_v10_copy_is_v10():
    assert CAMPAIGN["manifest_version"] == 10
    assert hashlib.sha256(CAMPAIGN_FIXTURE.read_bytes()).hexdigest() == V10_SHA256


def test_the_live_manifest_loads():
    """D5: whatever its version, the live manifest passes the loader's checks."""
    campaign = seed_arms.load_campaign_manifest_file(str(LIVE_PATH))
    assert campaign["schema"] == "seed-campaign-manifest"
    # either schema the loader reads: 6 (up to v12) or 7, the time-bounded campaign's (v13)
    assert campaign["schema_version"] in seed_arms.CAMPAIGN_SCHEMA_VERSIONS == (6, 7)
    assert campaign["manifest_version"] >= 10


def test_the_manifest_requires_observed_persistent_workers():
    """F-18: manifest_version 2 pins the solver lifecycle and requires observed affinity."""
    assert CAMPAIGN["manifest_version"] >= 2
    assert CAMPAIGN["worker_policy"] == {"solver_lifecycle": "persistent",
                                         "observed_affinity_required": True}


@pytest.mark.parametrize("edit", [
    lambda d: d.pop("worker_policy"),
    lambda d: d["worker_policy"].update(observed_affinity_required=False),
    lambda d: d["worker_policy"].update(observed_affinity_required="true"),
    lambda d: d["worker_policy"].pop("solver_lifecycle"),
])
def test_a_manifest_that_does_not_require_observed_affinity_is_refused(tmp_path, edit):
    data = json.loads(CAMPAIGN_PATH.read_text())
    edit(data)
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(data))
    with pytest.raises(seed_arms.ArmConfigError) as info:
        seed_arms.load_campaign_manifest_file(str(path))
    assert "worker_policy" in str(info.value)


def test_the_manifest_pins_the_cpu_topology_policy():
    """F-21: manifest_version 3 adds the topology policy; SMT siblings only by opt-in."""
    assert CAMPAIGN["manifest_version"] >= 3
    assert CAMPAIGN["cpu_topology_policy"] == {"policy": "distinct-physical-cores",
                                               "allow_smt_siblings": False,
                                               "require_single_numa_node": True}


@pytest.mark.parametrize("edit", [
    lambda d: d.pop("cpu_topology_policy"),
    lambda d: d["cpu_topology_policy"].update(policy="any"),
    lambda d: d["cpu_topology_policy"].update(allow_smt_siblings="false"),
    lambda d: d["cpu_topology_policy"].update(require_single_numa_node=1),
    lambda d: d["cpu_topology_policy"].pop("allow_smt_siblings"),
    lambda d: d["cpu_topology_policy"].update(extra=True),
])
def test_a_malformed_topology_policy_is_refused(tmp_path, edit):
    data = json.loads(CAMPAIGN_PATH.read_text())
    edit(data)
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(data))
    with pytest.raises(seed_arms.ArmConfigError) as info:
        seed_arms.load_campaign_manifest_file(str(path))
    assert "cpu_topology_policy" in str(info.value)


def test_a_pow_render_does_not_record_the_vdf_only_pending_ttl(tmp_path):
    root = make_root(tmp_path)
    commands, manifest = render(root, comparison_env("hashcash", "1"))
    (server,) = [c for c in commands["vdf-server"] if "src.pow.server" in c]
    assert "--pending-ttl" not in server and "pending_ttl" not in manifest_dict(manifest)


@pytest.mark.parametrize("run_idx", ["0", "-1"])
def test_a_run_index_below_one_is_refused(tmp_path, run_idx):
    root = make_root(tmp_path)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", "1", RUN_IDX=run_idx))
    assert "run_idx" in str(info.value)


@pytest.mark.parametrize("edit,text", [
    (lambda d: d["workers"].pop("pow"), "workers lacks"),
    (lambda d: d["seed_policy"].pop("seed_base"), "seed_policy lacks"),
    (lambda d: d["effective_t_policy"].pop("vdf_t"), "effective_t_policy lacks"),
    (lambda d: d["arms"]["equix"].pop("effort"), "arms.equix"),
    (lambda d: d["arms"].update(scrypt={}), "arms.scrypt"),
])
def test_a_manifest_missing_a_section_key_is_refused(tmp_path, edit, text):
    data = json.loads(CAMPAIGN_PATH.read_text())
    edit(data)
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(data))
    with pytest.raises(seed_arms.ArmConfigError) as info:
        seed_arms.load_campaign_manifest_file(str(path))
    assert text in str(info.value)


def test_the_manifest_pins_what_the_code_and_the_records_use():
    """The pinned values equal the code constants and the frozen records, so a literal that
    drifts in either place is caught here (the render and validator compare against the
    manifest)."""
    p = {name: e["value"] for name, e in CAMPAIGN["pinned"].items()}
    assert p["base_t"] == seed_arms.COMPARISON_BASE_T == vsr.BASE_T == 5000
    assert CAMPAIGN["effective_t_policy"]["vdf_t"] == 5000
    assert CAMPAIGN["effective_t_policy"]["pow_work_param"] == 5000
    assert p["growth_model"] == "constant"
    assert p["pycryptodome_pin"] == seed_arms.COMPARISON_PYCRYPTODOME == vsr.PYCRYPTODOME
    assert p["params_sha256"] == vsr.PINNED_PARAMS_SHA256 == hashlib.sha256(
        (PROJECT_ROOT / "data" / "vdf_params.txt").read_bytes()).hexdigest()
    # OD-1: the core pins are the cpu_map's, and no core or k constant is left in the code
    cores = seed_arms.campaign_pinned_cores(CAMPAIGN)
    assert (p["server_core"], p["shared_core"]) == (cores["server_core"], cores["shared_core"])
    assert {p["monitor_core"]} == seed_arms.campaign_cpu_map(CAMPAIGN)["monitor"]
    assert p["idle_timeout_sec"] == seed_arms.COMPARISON_IDLE_TIMEOUT_SEC
    assert p["bgp_warmup_sec"] == seed_arms.COMPARISON_WARMUP_SEC
    assert CAMPAIGN["workers"]["attacker_k_allowed"] == [1, 2, 4]
    for name in ("COMPARISON_KS", "COMPARISON_SERVER_CORE", "COMPARISON_SHARED_CORE",
                 "COMPARISON_FIRST_ATTACKER_CORE"):
        assert not hasattr(seed_arms, name), name
    # F-02: the manifest is the only source of record identity; nothing in code names one
    for arm in ("hashcash", "equix"):
        spec = CAMPAIGN["arms"][arm]
        assert seed_arms.campaign_record(CAMPAIGN, arm) == (
            spec["calibration_id"], spec["frozen_md"], spec["record_path"])
        record = seed_arms.frozen_record(arm, spec["record_path"], str(PROJECT_ROOT),
                                         campaign=CAMPAIGN)
        assert record["sha256"] == spec["record_sha256"]
    hashcash = json.loads((PROJECT_ROOT / CAMPAIGN["arms"]["hashcash"]["record_path"]).read_text())
    assert hashcash["calibration_id"] == "hashcash-localdev-20261006-1"
    assert CAMPAIGN["arms"]["hashcash"]["intended_expected_hashes"] == 49588
    assert CAMPAIGN["arms"]["equix"]["effort"] == 13


# --- the render: identity and effective values recorded ----------------------------------

def test_a_conformant_vdf_render_records_the_manifest_identity_and_effective_values(tmp_path):
    root = make_root(tmp_path)
    commands, manifest = render(root, comparison_env("vdf", "2"))
    m = manifest_dict(manifest)
    assert m["campaign_manifest_schema"] == "seed-campaign-manifest/6"
    assert m["campaign_manifest_version"] == str(CAMPAIGN["manifest_version"])
    assert m["campaign_id"] == CAMPAIGN["campaign_id"]
    assert m["campaign_manifest_path"] == CAMPAIGN_REL
    assert m["campaign_manifest_sha256"] == hashlib.sha256(
        (root / CAMPAIGN_REL).read_bytes()).hexdigest()
    scopes = seed_arms.campaign_scopes(arm="vdf", calcheck=False)    # a defended VDF run
    for entry in CAMPAIGN["pinned"].values():
        if entry["run_manifest_key"] in ("monitor_core", "monitor_interval_s"):
            continue                              # appended by run_comparison.sh
        if entry["scope"] not in scopes:
            continue                              # D-A3: the defense-off values
        assert m[entry["run_manifest_key"]] == str(entry["value"]), entry
    assert (m["max_conn"], m["defense"]) == ("1", "on")
    assert m["legit_seed"] == "10001"
    assert m["attacker_seeds"] == "12001,12002"
    (server,) = [c for c in commands["vdf-server"] if "src.dos.detection_server" in c]
    assert "--growth-model constant " in server and "--base-t 5000 " in server
    assert "--decay-interval 3600 " in server and "--epoch-duration 5 " in server


def test_a_conformant_hashcash_render_passes(tmp_path):
    root = make_root(tmp_path)
    _commands, manifest = render(root, comparison_env("hashcash", "4"))
    m = manifest_dict(manifest)
    assert m["campaign_manifest_sha256"] == hashlib.sha256(
        (root / CAMPAIGN_REL).read_bytes()).hexdigest()
    assert m["attacker_seeds"] == "12001"


def test_a_conformant_equix_render_passes(tmp_path):
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN))
    _commands, manifest = render(root, equix_env(tmp_path, "4"))
    assert manifest_dict(manifest)["campaign_id"] == CAMPAIGN["campaign_id"]


# --- the render refuses a deviation --------------------------------------------------------

@pytest.mark.parametrize("extra,field", [
    ({"GROWTH_MODEL": "logistic"}, "pinned.growth_model"),
    ({"GROWTH_MODEL": "linear"}, "pinned.growth_model"),
    ({"EPOCH_DURATION": "6"}, "pinned.epoch_duration"),
    ({"DECAY_INTERVAL": "30"}, "pinned.decay_interval"),
    ({"PHASE_B_DELAY": "0.5"}, "pinned.phase_b_delay"),
    ({"SOLVE_TIMEOUT": "60"}, "pinned.solve_timeout"),
    ({"LEGIT_INTERVAL": "10"}, "pinned.legit_interval"),
    ({"LEGIT_COUNT": "5"}, "pinned.legit_count"),
    ({"ATTACKER_COUNT": "30"}, "pinned.attacker_count"),
    ({"ATTACKER_INTERVAL": "0.1"}, "pinned.attacker_interval"),
    ({"LEGIT_COUNT": "0", "ATTACKER_COUNT": "0"}, "pinned.count_based"),
    ({"MONITOR_INTERVAL": "0.2"}, "pinned.monitor_interval_s"),
    ({"MONITOR_INTERVAL": "1.0"}, "pinned.monitor_interval_s"),
    ({"MONITOR_CORE": "2"}, "pinned.monitor_core"),
    ({"MONITOR_INTERVAL": None}, "pinned.monitor_interval_s"),
    ({"MONITOR_CORE": None}, "pinned.monitor_core"),
    ({"LEGIT_COUNT": None}, "pinned.legit_count"),          # code default 0, pin 10
    ({"LEGIT_INTERVAL": None}, "pinned.legit_interval"),    # code default 10, pin 2.0
    ({"RUN_LABEL": "my-label"}, "RUN_LABEL"),
    ({"RUN_LABEL": "seed-comparison", "EXPERIMENT": "seed-comparison"}, "RUN_LABEL"),
])
def test_a_render_with_an_effective_value_other_than_the_manifest_is_refused(
        tmp_path, extra, field):
    root = make_root(tmp_path)
    env = comparison_env("vdf", "2")
    for key, value in extra.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    with pytest.raises(SystemExit) as info:
        render(root, env)
    assert field in str(info.value)
    assert not list(root.glob("experiments/results/**/run_manifest.txt"))   # nothing written


def test_the_refusal_names_the_field_and_both_values(tmp_path):
    root = make_root(tmp_path)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("hashcash", "1", GROWTH_MODEL="logistic"))
    text = str(info.value)
    assert "pinned.growth_model" in text and "'constant'" in text and "'logistic'" in text


def test_every_deviation_is_listed_not_only_the_first(tmp_path):
    root = make_root(tmp_path)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", "1", GROWTH_MODEL="logistic", EPOCH_DURATION="6"))
    assert "pinned.growth_model" in str(info.value) and "pinned.epoch_duration" in str(info.value)


def test_a_manifest_pin_the_code_does_not_meet_is_refused(tmp_path):
    """Both directions: a scratch manifest pinning logistic refuses the constant render."""
    root = make_root(tmp_path)
    rewrite_campaign(root, lambda d: d["pinned"]["growth_model"].update(value="logistic"))
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", "1"))
    assert "pinned.growth_model" in str(info.value)


def test_a_params_file_other_than_the_pinned_one_is_refused(tmp_path):
    root = make_root(tmp_path)
    params = root / "data" / "vdf_params.txt"
    lines = params.read_text().splitlines()
    params.write_text("\n".join(lines[:2] + ["77777"]) + "\n")
    commit_all(root)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", "1"))
    assert "pinned.params_sha256" in str(info.value)


def test_line_3_of_the_params_file_is_never_the_comparison_t(tmp_path):
    """Line 3 of data/vdf_params.txt (10000) is the standalone eval.py/vrfy.py T. With a
    scratch params file whose line 3 is 77777 -- and a scratch manifest that pins that file,
    so the render runs -- every comparison server still issues T = base_t = 5000."""
    root = make_root(tmp_path)
    params = root / "data" / "vdf_params.txt"
    lines = params.read_text().splitlines()
    assert lines[2] == "10000"
    params.write_text("\n".join(lines[:2] + ["77777"]) + "\n")
    digest = hashlib.sha256(params.read_bytes()).hexdigest()
    rewrite_campaign(root, lambda d: d["pinned"]["params_sha256"].update(value=digest))
    for arm in ("vdf", "hashcash"):
        commands, manifest = render(root, comparison_env(arm, "1"))
        every = "\n".join(c for cs in commands.values() for c in cs)
        assert "77777" not in every and "10000" not in every.replace("10000 * ", "")
        (server,) = [c for c in commands["vdf-server"] if " -m src." in c and "server" in c]
        assert "--base-t 5000 " in server and "--growth-model constant " in server
        m = manifest_dict(manifest)
        assert m["base_t"] == "5000" and m["params_sha256"] == digest
        for path in root.glob("experiments/results/**/run_manifest.txt"):
            shutil.rmtree(path.parent)


@pytest.mark.parametrize("edit,text", [
    (lambda d: d["arms"]["hashcash"].update(record_sha256="0" * 64), "arms.hashcash.record_sha256"),
    (lambda d: d["arms"]["hashcash"].update(calibration_id="other"), "arms.hashcash.calibration_id"),
    (lambda d: d["workers"].update(attacker_k_allowed=[1, 2]), "workers.attacker_k_allowed"),
    (lambda d: d["seed_policy"].update(attacker_offset=3000), "seed_policy"),
])
def test_a_render_whose_record_workers_or_seeds_differ_from_the_manifest_is_refused(
        tmp_path, edit, text):
    root = make_root(tmp_path)
    rewrite_campaign(root, edit)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("hashcash", "4"))
    assert text in str(info.value)


@pytest.mark.parametrize("breakage,text", [
    ("missing", "campaign manifest"),
    ("not-json", "campaign manifest"),
    ("duplicate-key", "duplicate key"),
    ("schema-version", "schema_version"),
    ("pinned-entry", "run_manifest_key"),
    ("no-version", "manifest_version"),
])
def test_a_missing_or_malformed_manifest_is_refused(tmp_path, breakage, text):
    root = make_root(tmp_path)
    path = root / CAMPAIGN_REL
    raw = path.read_text()
    if breakage == "missing":
        path.unlink()
    elif breakage == "not-json":
        path.write_text(raw[: len(raw) // 2])
    elif breakage == "duplicate-key":
        path.write_text(raw.replace('"campaign_id":', '"campaign_id": "x", "campaign_id":', 1))
    else:
        data = json.loads(raw)
        if breakage == "schema-version":
            data["schema_version"] = 8          # a schema this code does not read (C2: 6, 7)
        elif breakage == "pinned-entry":
            del data["pinned"]["growth_model"]["run_manifest_key"]
        else:
            del data["manifest_version"]
        path.write_text(json.dumps(data))
    commit_all(root)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", "1"))
    assert text in str(info.value)


def test_a_refrozen_record_is_refused_even_when_its_frozen_row_agrees(tmp_path):
    """A record edited together with its FROZEN.md row passes the frozen-row check but is
    not the record the campaign manifest pins."""
    root = make_root(tmp_path)
    old = hashlib.sha256((root / HC_REL).read_bytes()).hexdigest()
    (root / HC_REL).write_text((root / HC_REL).read_text() + " ")
    new = hashlib.sha256((root / HC_REL).read_bytes()).hexdigest()
    frozen = root / CAMPAIGN["arms"]["hashcash"]["frozen_md"]
    frozen.write_text(frozen.read_text().replace(old, new))
    commit_all(root)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("hashcash", "2"))
    assert "arms.hashcash.record_sha256" in str(info.value)


def test_a_checkout_whose_manifest_was_edited_renders_but_never_validates(tmp_path, monkeypatch):
    """A render follows its own checkout's manifest; the validator compares the run with the
    manifest of the validator's checkout and recomputes its sha256."""
    root = make_root(tmp_path)
    rewrite_campaign(root, lambda d: d["pinned"]["growth_model"].update(value="logistic"))
    _commands, manifest = render(root, comparison_env("vdf", "1", GROWTH_MODEL="logistic"))
    m = manifest_dict(manifest)
    assert m["growth_model"] == "logistic"
    assert m["campaign_manifest_sha256"] != hashlib.sha256(CAMPAIGN_PATH.read_bytes()).hexdigest()
    import test_seed_validator as tsv
    # make_run points the validator at its scratch calibration set: restored after the test
    monkeypatch.setattr(vsr, "CALIBRATION_ROOT", vsr.CALIBRATION_ROOT)
    monkeypatch.setattr(vsr, "CAMPAIGN_MANIFEST_PATH", vsr.CAMPAIGN_MANIFEST_PATH)
    rd = tsv.make_run(tmp_path / "v", manifest={
        "growth_model": m["growth_model"],
        "campaign_manifest_sha256": m["campaign_manifest_sha256"]})
    out = vsr.validate(str(rd), "attack")
    assert {"CAMPAIGN_MANIFEST_DIGEST", "CAMPAIGN_FIELD_MISMATCH"} <= tsv.codes(out)


def test_an_equivalent_spelling_renders_the_canonical_value(tmp_path):
    root = make_root(tmp_path)
    commands, manifest = render(root, comparison_env("vdf", "1", BASE_T="05000",
                                                     LEGIT_INTERVAL="2.0"))
    assert manifest_dict(manifest)["base_t"] == "5000"
    (server,) = [c for c in commands["vdf-server"] if "src.dos.detection_server" in c]
    assert "--base-t 5000 " in server


def test_the_experiment_label_is_free(tmp_path):
    root = make_root(tmp_path)
    _commands, manifest = render(root, comparison_env("vdf", "1", EXPERIMENT="batch-b"))
    assert manifest_dict(manifest)["experiment"] == "batch-b"


def test_the_default_render_never_reads_the_manifest(tmp_path):
    """Experiments 1-3 (no COMPARISON) are unchanged: no manifest needed, none recorded."""
    root = make_root(tmp_path)
    (root / CAMPAIGN_REL).unlink()
    _commands, manifest = render(root, {"RUN_STAMP": "X", "SELECTOR_MODE": "stateless",
                                        "GROWTH_MODEL": "logistic"})
    assert "campaign_" not in manifest and "growth_model=logistic" in manifest


# --- owner decisions D-A1, D-A2, D-A5 (manifest_version 4, schema_version 2) ---------------

CAMPAIGN_PROFILE = {"campaign_eligible": True, "repetitions_per_cell": 5,
                    "attacker_k_allowed": [1, 2, 4], "virtualized_host_policy": "refuse"}
SMOKE_PROFILE = {"campaign_eligible": False, "repetitions_per_cell": 1,
                 "attacker_k_allowed": [4], "virtualized_host_policy": "refuse"}


def test_the_manifest_pins_repetitions_the_smoke_profile_and_the_vm_policy():
    """D-A2: 5 repetitions per cell; D-A1: a smoke profile that is never campaign data (its
    k=4 / one-repetition values are the provisional reading P-B1); D-A5: a virtualized host
    is refused by both profiles."""
    assert CAMPAIGN["manifest_version"] >= 4
    assert CAMPAIGN["profiles"] == {"campaign": CAMPAIGN_PROFILE, "smoke": SMOKE_PROFILE}
    assert "repetition_policy" not in CAMPAIGN
    # D-A1: the campaign counts stay the audited pilot values
    pinned = {name: e["value"] for name, e in CAMPAIGN["pinned"].items()}
    assert (pinned["legit_count"], pinned["legit_interval"]) == (10, 2.0)
    assert (pinned["attacker_count"], pinned["attacker_interval"]) == (400, 0.0)


def write_campaign(tmp_path, edit):
    data = json.loads(CAMPAIGN_PATH.read_text())
    edit(data)
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(data))
    return str(path)


@pytest.mark.parametrize("edit", [
    # a smoke profile can differ from the campaign in nothing scientific: no pinned value,
    # no count, no other policy key can live in a profile
    lambda d: d["profiles"]["smoke"].update(attacker_count=100),
    lambda d: d["profiles"]["smoke"].update(pinned={"attacker_count": {
        "value": 100, "run_manifest_key": "attacker_count", "scope": "run"}}),
    lambda d: d["profiles"]["smoke"].update(base_t=1000),
    lambda d: d["profiles"]["smoke"].update(virtualized_host_policy="allow"),
    lambda d: d["profiles"]["campaign"].update(virtualized_host_policy="record"),
    lambda d: d["profiles"]["smoke"].update(campaign_eligible=True),
    lambda d: d["profiles"]["campaign"].update(campaign_eligible=False),
    lambda d: d["profiles"]["smoke"].update(campaign_eligible="false"),
    lambda d: d["profiles"]["smoke"].update(attacker_k_allowed=[8]),
    lambda d: d["profiles"]["smoke"].update(attacker_k_allowed=[]),
    lambda d: d["profiles"]["campaign"].update(repetitions_per_cell=0),
    lambda d: d["profiles"]["campaign"].update(repetitions_per_cell="5"),
    lambda d: d["profiles"]["campaign"].update(repetitions_per_cell=True),
    lambda d: d["profiles"]["campaign"].pop("repetitions_per_cell"),
    lambda d: d["profiles"].pop("smoke"),
    lambda d: d["profiles"].update(dev=dict(SMOKE_PROFILE)),
    lambda d: d.pop("profiles"),
])
def test_a_profile_that_differs_from_the_contract_is_refused(tmp_path, edit):
    with pytest.raises(seed_arms.ArmConfigError) as info:
        seed_arms.load_campaign_manifest_file(write_campaign(tmp_path, edit))
    assert "profiles" in str(info.value)


def test_a_manifest_of_the_previous_schema_is_refused_by_name(tmp_path):
    path = write_campaign(tmp_path, lambda d: d.update(schema_version=5))
    with pytest.raises(seed_arms.ArmConfigError) as info:
        seed_arms.load_campaign_manifest_file(path)
    assert "schema_version 5" in str(info.value) and "schema_version 6" in str(info.value)


def test_the_default_profile_is_the_campaign(tmp_path):
    root = make_root(tmp_path)
    _, manifest = render(root, comparison_env("vdf", "1"))
    assert manifest_dict(manifest)["campaign_profile"] == "campaign"


def test_a_smoke_render_records_its_profile(tmp_path):
    root = make_root(tmp_path)
    _, manifest = render(root, comparison_env("vdf", "4", CAMPAIGN_PROFILE="smoke"))
    assert manifest_dict(manifest)["campaign_profile"] == "smoke"


@pytest.mark.parametrize("profile,k,run_idx,needle", [
    ("smoke", "1", "1", "attacker_k_allowed"),
    ("smoke", "2", "1", "attacker_k_allowed"),
    ("smoke", "4", "2", "repetitions_per_cell"),
    ("campaign", "1", "6", "repetitions_per_cell"),
    ("bogus", "4", "1", "CAMPAIGN_PROFILE"),
    ("", "4", "1", "CAMPAIGN_PROFILE"),
])
def test_a_render_outside_its_profile_is_refused(tmp_path, profile, k, run_idx, needle):
    root = make_root(tmp_path)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", k, CAMPAIGN_PROFILE=profile, RUN_IDX=run_idx))
    assert needle in str(info.value)
    assert not (root / "experiments" / "results").exists()


def test_the_fifth_repetition_renders(tmp_path):
    root = make_root(tmp_path)
    _, manifest = render(root, comparison_env("vdf", "1", RUN_IDX="5"))
    m = manifest_dict(manifest)
    assert m["run_idx"] == "5" and m["campaign_profile"] == "campaign"



# --- F-02 (Part B): record identity is a parameter (the manifest), never a constant -------

# The anchor names the T = 10,000 reference since 2026-11-10 (job 592). The manifests up to v12
# were written before it and name the reference of the pinned v10 copy; v13 is the first
# manifest of the new reference, and no later version may name another one.
LAST_VERSION_BEFORE_THE_T10K_REFERENCE = 12


def test_the_manifest_names_the_vdf_reference_of_the_recalibration_anchor():
    """The live manifest and the live anchor name one VDF reference (D5: the live files).
    Version-agnostic (owner, 2026-11-11): a manifest up to v12 predates the anchor's reference
    and may still name the one before it, the pinned v10 copy's; nothing else passes."""
    anchor = json.loads((PROJECT_ROOT / "docs/POW/recalibration-anchor.json").read_text())
    ref = anchor["vdf_reference"]
    vdf = LIVE["arms"]["vdf"]
    named = (vdf["reference_id"], vdf["reference_path"], vdf["reference_sha256"])
    anchors = (ref["reference_id"], ref["path"], ref["sha256"])
    assert hashlib.sha256((PROJECT_ROOT / ref["path"]).read_bytes()).hexdigest() == ref["sha256"]
    assert hashlib.sha256((PROJECT_ROOT / vdf["reference_path"]).read_bytes()).hexdigest() == \
        vdf["reference_sha256"]
    if LIVE["manifest_version"] > LAST_VERSION_BEFORE_THE_T10K_REFERENCE:
        assert named == anchors
    else:
        before = CAMPAIGN["arms"]["vdf"]
        assert named in (anchors, (before["reference_id"], before["reference_path"],
                                   before["reference_sha256"]))


def test_the_equix_registry_is_the_one_the_loader_enforces():
    """src/pow loads an Equi-X record only from its fixed frozen registry: a manifest naming
    another one would be refused inside the containers, after sudo."""
    sys.path.insert(0, str(PROJECT_ROOT))
    from src.pow.backends import EQUIX_FROZEN_MD
    assert LIVE["arms"]["equix"]["frozen_md"] == EQUIX_FROZEN_MD          # D5: the live file
    assert CAMPAIGN["arms"]["equix"]["frozen_md"] == EQUIX_FROZEN_MD


@pytest.mark.parametrize("key", ["reference_id", "reference_path", "reference_sha256"])
def test_a_manifest_without_the_vdf_reference_is_refused(tmp_path, key):
    with pytest.raises(seed_arms.ArmConfigError) as info:
        seed_arms.load_campaign_manifest_file(
            write_campaign(tmp_path, lambda d: d["arms"]["vdf"].pop(key)))
    assert "arms.vdf" in str(info.value)


def test_no_record_or_reference_id_is_written_in_the_seed_code():
    files = ["experiments/seed/lib/seed_arms.py",
             "experiments/seed/calibration/container_calibration_check.py",
             "experiments/seed/run_comparison.sh",
             "experiments/seed/topologies/vdf_seed_attack.py",
             "experiments/seed/validation/validate_seed_run.py",
             "experiments/seed/lib/calibration_binding.py"]
    for rel in files:
        text = (PROJECT_ROOT / rel).read_text()
        for needle in ("localdev-2026", "calibration-2026-10/"):
            assert needle not in text, f"{rel} names {needle!r}: read it from the manifest"


def test_a_render_records_the_host_fingerprint(tmp_path):
    root = make_root(tmp_path)
    _, manifest = render(root, comparison_env("vdf", "1"))
    m = manifest_dict(manifest)
    assert m["host_fingerprint"] == seed_arms.host_fingerprint()
    assert m["host_fingerprint_source"] == "socket.gethostname"


def test_a_render_refuses_a_record_made_on_another_host(tmp_path):
    import calibration_fixture as cf
    root = make_root(tmp_path)
    cf.build(root, {"schema": "cpu-topology/2", "online": [0], "cpus": {"0": {
        "package": 0, "die": None, "core_id": 0, "siblings": [0], "scaling_driver": None,
        "scaling_governor": None, "cpuinfo_max_freq": None}}, "numa_nodes": {"0": [0]},
        "cpuset_effective": [0],
        "hypervisor": False, "turbo": {"intel_pstate_no_turbo": None, "cpufreq_boost": None}},
        host=seed_arms.host_fingerprint("another-host"), calcheck=False)
    commit_all(root)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("hashcash", "1"))
    text = str(info.value)
    assert "hashcash-localdev-20261006-1" in text and "another host" in text
    assert seed_arms.host_fingerprint() in text
    assert not (root / "experiments" / "results").exists()



# --- F-20 (Part B): the memory attribution policy ------------------------------------------

MEMORY_POLICY = {"metric": "anon_bytes", "baseline_margin_s": 1.0,
                 "min_baseline_samples": 5, "max_baseline_spread_bytes": 65536,
                 "window_end_grace_s": 1.0, "max_clock_step_s": 0.05}


def test_the_manifest_pins_the_memory_attribution_policy():
    assert CAMPAIGN["manifest_version"] >= 6
    assert CAMPAIGN["memory_attribution_policy"] == MEMORY_POLICY


@pytest.mark.parametrize("edit", [
    lambda d: d.pop("memory_attribution_policy"),
    lambda d: d["memory_attribution_policy"].update(metric="memory_current_bytes"),
    lambda d: d["memory_attribution_policy"].update(min_baseline_samples=True),
    lambda d: d["memory_attribution_policy"].update(min_baseline_samples=2.5),
    lambda d: d["memory_attribution_policy"].update(min_baseline_samples=0),
    lambda d: d["memory_attribution_policy"].update(max_baseline_spread_bytes="64K"),
    lambda d: d["memory_attribution_policy"].update(max_baseline_spread_bytes=-1),
    lambda d: d["memory_attribution_policy"].update(baseline_margin_s=-1.0),
    lambda d: d["memory_attribution_policy"].update(window_end_grace_s="1"),
    lambda d: d["memory_attribution_policy"].update(max_clock_step_s=0),
    lambda d: d["memory_attribution_policy"].update(extra=1),
    lambda d: d["memory_attribution_policy"].pop("metric"),
    lambda d: d["memory_attribution_policy"].update(container="vdf-server"),
    lambda d: d["memory_attribution_policy"].update(max_clock_step_s=float("inf")),
    lambda d: d["memory_attribution_policy"].update(window_end_grace_s=float("inf")),
])
def test_a_malformed_memory_policy_is_refused(tmp_path, edit):
    with pytest.raises(seed_arms.ArmConfigError) as info:
        seed_arms.load_campaign_manifest_file(write_campaign(tmp_path, edit))
    assert "memory_attribution_policy" in str(info.value)


# --- D-A3: the VDF arm's defense-off run (manifest_version 7, schema_version 5) ------------

def test_the_manifest_pins_the_defended_and_defense_off_values():
    pinned = CAMPAIGN["pinned"]
    assert pinned["max_conn"] == {"value": 1, "run_manifest_key": "max_conn",
                                  "scope": "defended"}
    assert pinned["defense"] == {"value": "on", "run_manifest_key": "defense",
                                 "scope": "defended"}
    assert pinned["max_conn_defense_off"] == {"value": 10 ** 9, "run_manifest_key": "max_conn",
                                              "scope": "defense_off"}
    assert pinned["defense_off"] == {"value": "off", "run_manifest_key": "defense",
                                     "scope": "defense_off"}
    assert seed_arms.DEFENSE_OFF_MAX_CONN == pinned["max_conn_defense_off"]["value"]
    # far above the 400 x k requests one attacker source sends (P-B20)
    biggest = pinned["attacker_count"]["value"] * max(CAMPAIGN["workers"]["attacker_k_allowed"])
    assert pinned["max_conn_defense_off"]["value"] > 1000 * biggest
    # the profiles are unchanged: a defense-off run belongs to the campaign or smoke profile
    assert CAMPAIGN["profiles"] == {"campaign": CAMPAIGN_PROFILE, "smoke": SMOKE_PROFILE}


def test_the_scopes_of_each_arm_and_defense():
    assert seed_arms.campaign_scopes(arm="vdf", calcheck=False) == (
        "all", "run", "vdf", "defended")
    assert seed_arms.campaign_scopes(arm="vdf", calcheck=False, defense="off") == (
        "all", "run", "vdf", "defense_off")
    assert seed_arms.campaign_scopes(arm="hashcash", calcheck=False) == ("all", "run", "defended")
    assert seed_arms.campaign_scopes(arm="vdf", calcheck=True) == ("all",)
    for arm, defense in (("hashcash", "off"), ("equix", "off"), ("vdf", ""), ("vdf", "none")):
        with pytest.raises(seed_arms.ArmConfigError):
            seed_arms.campaign_scopes(arm=arm, calcheck=False, defense=defense)


@pytest.mark.parametrize("edit,text", [
    (lambda d: d["pinned"]["max_conn_defense_off"].update(value=1600), "above 1600000"),
    (lambda d: d["pinned"]["max_conn_defense_off"].update(value=1600000), "above 1600000"),
    (lambda d: d["pinned"]["max_conn_defense_off"].update(value="1000000000"), "above"),
    (lambda d: d["pinned"]["max_conn_defense_off"].update(value=True), "above"),
    (lambda d: d["pinned"].pop("defense_off"), "defense_off pins"),
    (lambda d: d["pinned"].pop("max_conn_defense_off"), "defense_off pins"),
    (lambda d: d["pinned"].update(window_off={"value": 50, "run_manifest_key": "window",
                                              "scope": "defense_off"}), "share a"),
    (lambda d: d["pinned"].update(max_conn_2={"value": 2, "run_manifest_key": "max_conn",
                                              "scope": "run"}), "share a"),
    (lambda d: d["pinned"]["defense"].update(value="off"), "pinned defense"),
    (lambda d: d["pinned"]["max_conn"].update(scope="run"), "share a"),
    (lambda d: d["pinned"]["attacker_count"].update(value="400"), "must be integers"),
    (lambda d: d["workers"].update(attacker_k_allowed=[1, 2, 4, "8"]), "must be integers"),
])
def test_a_malformed_defense_scope_is_refused(tmp_path, edit, text):
    with pytest.raises(seed_arms.ArmConfigError) as info:
        seed_arms.load_campaign_manifest_file(write_campaign(tmp_path, edit))
    assert text in str(info.value)


def test_a_defense_off_render_never_challenges_and_records_it(tmp_path):
    root = make_root(tmp_path)
    commands, manifest = render(root, comparison_env("vdf", "2", DEFENSE="off"))
    m = manifest_dict(manifest)
    assert (m["defense"], m["max_conn"]) == ("off", "1000000000")
    (server,) = [c for c in commands["vdf-server"] if "src.dos.detection_server" in c]
    assert "--max-conn 1000000000 " in server
    rel = (root / "output" / ".scenario").read_text().splitlines()[3]
    assert rel == f"experiments/results/exp-pc/seed-comparison/stateless-defense-off/{m['run_id']}"
    # every other pinned value is the defended run's
    for entry in CAMPAIGN["pinned"].values():
        if entry["scope"] in ("all", "run", "vdf") and entry["run_manifest_key"] not in (
                "monitor_core", "monitor_interval_s"):
            assert m[entry["run_manifest_key"]] == str(entry["value"]), entry


def test_a_defended_render_records_defense_on_in_its_own_directory(tmp_path):
    root = make_root(tmp_path)
    _commands, manifest = render(root, comparison_env("vdf", "1"))
    m = manifest_dict(manifest)
    assert (m["defense"], m["max_conn"]) == ("on", "1")
    rel = (root / "output" / ".scenario").read_text().splitlines()[3]
    assert rel == f"experiments/results/exp-pc/seed-comparison/stateless/{m['run_id']}"


@pytest.mark.parametrize("env,text", [
    (lambda tp: comparison_env("hashcash", "1", DEFENSE="off"), "VDF arm"),
    (lambda tp: equix_env(tp, DEFENSE="off"), "VDF arm"),
    (lambda tp: comparison_env("vdf", "1", DEFENSE=""), "DEFENSE must be"),
    (lambda tp: comparison_env("vdf", "1", DEFENSE="false"), "DEFENSE must be"),
    (lambda tp: comparison_env("vdf", "4", DEFENSE="off", CALCHECK="1"), "CALCHECK=1"),
    (lambda tp: {"RUN_STAMP": "X", "SELECTOR_MODE": "stateless", "DEFENSE": "off"},
     "COMPARISON=1"),
])
def test_a_defense_off_render_outside_the_vdf_comparison_is_refused(tmp_path, env, text):
    root = make_root(tmp_path)
    with pytest.raises(SystemExit) as info:
        render(root, env(tmp_path))
    assert text in str(info.value)
    assert not (root / "output" / ".scenario").exists()


# --- OD-1 (schema_version 6): the hosts and the per-host cpu map ---------------------------

HOSTS_D2 = {"server": {"name": "vdf-server", "asn": 150, "ip": "10.150.0.100"},
            "legit": [{"name": "legit-1", "asn": 151, "ip": "10.151.0.101"}],
            "attacker": [{"name": "attacker-1", "asn": 152, "ip": "10.152.0.101"}]}
CPU_MAP_D2 = {"server": "0", "infra": "1", "monitor": "1", "driver": None,
              "legit": {"legit-1": "1"},
              "attacker": {"attacker-1": {"1": "2", "2": "2-3", "4": "2-5"}},
              "allowed_overlaps": [["legit-1", "infra"], ["legit-1", "monitor"],
                                   ["infra", "monitor"]]}


def test_the_manifest_names_the_hosts_and_the_d2_cpu_map():
    """OD-1: schema 6 states the topology's hosts and every role's cpus; manifest_version 10
    keeps v9's D-2 layout exactly (server 0; legit-1, routers, IX and monitor 1; attacker
    2..1+k), and the D-2 core pins are that map's."""
    assert CAMPAIGN["schema_version"] >= 6 and CAMPAIGN["manifest_version"] >= 10
    assert CAMPAIGN["hosts"] == HOSTS_D2
    assert CAMPAIGN["cpu_map"] == CPU_MAP_D2
    assert "cpu_affinity_policy" not in CAMPAIGN
    m = seed_arms.campaign_cpu_map(CAMPAIGN, 4)
    assert (m["server"], m["infra"], m["monitor"], m["legit-1"], m["attacker-1"]) == (
        {0}, {1}, {1}, {1}, {2, 3, 4, 5})
    assert "driver" not in m
    assert [seed_arms.campaign_attacker_cpus(CAMPAIGN, k) for k in (1, 2, 4)] == [
        "2", "2-3", "2-5"]
    assert seed_arms.campaign_pinned_cores(CAMPAIGN) == {"server_core": "0", "shared_core": "1"}


@pytest.mark.parametrize("edit,text", [
    (lambda d: d.pop("hosts"), "lacks ['hosts']"),
    (lambda d: d.pop("cpu_map"), "lacks ['cpu_map']"),
    (lambda d: d["hosts"]["server"].update(name="server"), "'vdf-server'"),
    (lambda d: d["hosts"]["legit"][0].update(name="legit-2"), "should be 'legit-1'"),
    (lambda d: d["hosts"]["attacker"].clear(), "non-empty"),
    (lambda d: d["hosts"]["legit"][0].update(extra=1), "exactly name, asn and ip"),
    (lambda d: d["hosts"]["legit"][0].update(ip="10.151.0.71"), "10.151.0.100 .. 10.151.0.199"),
    (lambda d: d["hosts"]["legit"][0].update(ip="10.152.0.101"), "10.151.0.100 .. 10.151.0.199"),
    (lambda d: d["hosts"]["legit"][0].update(ip=1), "IPv4 address"),
    (lambda d: d["hosts"]["attacker"][0].update(asn=151, ip="10.151.0.101"), "unique"),
    (lambda d: d["hosts"]["legit"][0].update(asn=150, ip="10.150.0.101"), "server's AS"),
    (lambda d: d["hosts"]["legit"][0].update(asn=100, ip="10.100.0.101"), "the IX"),
    (lambda d: d["cpu_map"].pop("infra"), "cpu_map lacks ['infra']"),
    (lambda d: d["cpu_map"].update(infra="1 "), "cpuset string"),
    (lambda d: d["cpu_map"].update(monitor="1-2"), "one cpu"),
    (lambda d: d["cpu_map"]["legit"].update({"legit-2": "6"}), "every legit host"),
    (lambda d: d["cpu_map"]["attacker"]["attacker-1"].pop("2"), "every k"),
    (lambda d: d["cpu_map"]["attacker"]["attacker-1"].update({"4": "2-4"}), "exactly 4 cpus"),
    (lambda d: d["cpu_map"].update(server="2"), "share cpus"),
    (lambda d: d["cpu_map"].update(allowed_overlaps=[]), "share cpus"),
    (lambda d: d["cpu_map"].update(allowed_overlaps=[["server", "infra"]]), "server shares"),
    (lambda d: d["cpu_map"].update(allowed_overlaps=[["legit-1", "router"]]), "unknown role"),
    (lambda d: d["cpu_map"].update(infra="7", monitor="7"), "pinned.shared_core"),
    (lambda d: d["pinned"]["monitor_core"].update(value=2), "pinned.monitor_core"),
])
def test_a_malformed_host_list_or_cpu_map_is_refused(tmp_path, edit, text):
    with pytest.raises(seed_arms.ArmConfigError) as info:
        seed_arms.load_campaign_manifest_file(write_campaign(tmp_path, edit))
    assert text in str(info.value)


def test_a_render_refuses_a_manifest_whose_hosts_it_does_not_build(tmp_path):
    """OD-1, C2: a manifest naming more hosts than LEGIT_HOSTS and ATTACKER_HOSTS say
    (default 1) is refused, never rendered as fewer hosts silently."""
    def edit(d):
        d["hosts"]["legit"].append({"name": "legit-2", "asn": 151, "ip": "10.151.0.102"})
        d["cpu_map"]["legit"]["legit-2"] = "6"
        d["seed_policy"]["legit_host_stride"] = 1
    root = make_root(tmp_path)
    rewrite_campaign(root, edit)
    with pytest.raises(SystemExit) as info:
        render(root, comparison_env("vdf", "1"))
    assert "hosts.legit" in str(info.value) and "legit-2" in str(info.value)
    assert not list(root.glob("experiments/results/**/run_manifest.txt"))


def test_the_render_takes_its_cores_from_the_cpu_map(tmp_path):
    root = make_root(tmp_path)
    rewrite_campaign(root, lambda d: d["cpu_map"]["attacker"]["attacker-1"].update({"2": "3-4"}))
    _commands, manifest = render(root, comparison_env("vdf", "2"))
    m = manifest_dict(manifest)
    assert (m["attacker_cores"], m["server_core"], m["shared_core"]) == ("3-4", "0", "1")


# --- docs/plan_multihost.md C2: seed strides, legit cohorts (OD-3), start offsets (OD-9) ----

QUIET = {"legit_count": 10, "legit_interval": 7.0, "legit_jitter": 0.2}


def multi(data):
    multi_host_campaign(data, 2, 2)


def quiet_with(data, **change):
    data["legit_cohorts"] = {"quiet": {**QUIET, **change}}
    data["hosts"]["legit"][0]["cohort"] = "quiet"


def quiet_without(data, key):
    quiet_with(data)
    del data["legit_cohorts"]["quiet"][key]


@pytest.mark.parametrize("edit,text", [
    # a stride is required exactly when a role has more than one host
    (lambda d: (multi(d), d["seed_policy"].pop("legit_host_stride")), "legit_host_stride"),
    (lambda d: (multi(d), d["seed_policy"].pop("attacker_host_stride")), "attacker_host_stride"),
    (lambda d: (multi(d), d["seed_policy"].update(legit_host_stride=0)), "legit_host_stride"),
    (lambda d: (multi(d), d["seed_policy"].update(legit_host_stride=True)), "legit_host_stride"),
    (lambda d: (multi(d), d["seed_policy"].update(attacker_host_stride=3)), "attacker_host_stride"),
    # the seeds of a run stay distinct and inside its seed_base block
    (lambda d: (multi(d), d["seed_policy"].update(legit_host_stride=2000)), "attacker_offset"),
    (lambda d: (multi(d), d["seed_policy"].update(attacker_host_stride=8000)), "seed_base"),
    (lambda d: d["seed_policy"].update(seed_base="10000"), "seed_base"),
    # legit cohorts
    (lambda d: d["hosts"]["legit"][0].update(cohort="quiet"), "legit_cohorts"),
    (lambda d: d.update(legit_cohorts={"quiet": dict(QUIET)}), "no legit host names"),
    (lambda d: (d.update(legit_cohorts={"default": dict(QUIET)}),
                d["hosts"]["legit"][0].update(cohort="default")), "is reserved"),
    (lambda d: (d.update(legit_cohorts={"Quiet": dict(QUIET)}),
                d["hosts"]["legit"][0].update(cohort="Quiet")), "cohort name"),
    (lambda d: quiet_with(d, legit_interval=0), "legit_interval"),
    (lambda d: quiet_with(d, legit_jitter=1.0), "legit_jitter"),
    (lambda d: quiet_with(d, legit_count=0), "legit_count"),
    (lambda d: quiet_with(d, legit_count=2.5), "legit_count"),
    (lambda d: quiet_without(d, "legit_interval"),
     "exactly legit_count, legit_interval and legit_jitter"),
    # a cohort is a legit host's, a start offset an attacker host's
    (lambda d: d["hosts"]["legit"][0].update(start_offset_s=5), "and may name a cohort"),
    (lambda d: d["hosts"]["attacker"][0].update(cohort="quiet"), "and may give start_offset_s"),
    (lambda d: d["hosts"]["attacker"][0].update(start_offset_s=-1),
     "start_offset_s must be a number"),
    (lambda d: d["hosts"]["attacker"][0].update(start_offset_s=True),
     "start_offset_s must be a number"),
    (lambda d: d["hosts"]["attacker"][0].update(start_offset_s="5"),
     "start_offset_s must be a number"),
    (lambda d: d["hosts"]["attacker"][0].update(start_offset_s=600), "idle_timeout_sec"),
])
def test_a_malformed_seed_stride_cohort_or_start_offset_is_refused(tmp_path, edit, text):
    with pytest.raises(seed_arms.ArmConfigError) as info:
        seed_arms.load_campaign_manifest_file(write_campaign(tmp_path, edit))
    assert text in str(info.value)


def test_a_multi_host_manifest_with_a_cohort_and_a_start_offset_loads(tmp_path):
    def edit(data):
        multi(data)
        data["legit_cohorts"] = {"quiet": dict(QUIET)}
        data["hosts"]["legit"][1]["cohort"] = "quiet"
        data["hosts"]["attacker"][1]["start_offset_s"] = 12.5
    campaign = seed_arms.load_campaign_manifest_file(write_campaign(tmp_path, edit))
    assert seed_arms.campaign_host_seeds(campaign, 3, 4) == {
        "legit-1": 30001, "legit-2": 30002,
        "attacker-1": [32001, 32002, 32003, 32004], "attacker-2": [32101, 32102, 32103, 32104]}
    hosts = seed_arms.campaign_hosts(campaign)
    assert hosts["legit"][1]["cohort"] == "quiet" and "cohort" not in hosts["legit"][0]
    assert hosts["attacker"][1]["start_offset_s"] == 12.5


def test_the_first_hosts_seeds_are_manifest_v9s():
    """With one host per role the per-host seeds are campaign_seeds', which the render's own
    seeds are checked against (F-01) and the validator compares runs with."""
    for run_idx, processes in ((1, 1), (2, 4), (5, 2)):
        legit, attackers = seed_arms.campaign_seeds(CAMPAIGN, run_idx, processes)
        assert seed_arms.campaign_host_seeds(CAMPAIGN, run_idx, processes) == {
            "legit-1": legit, "attacker-1": attackers}


# --- D5 (owner, 2026-10-15): the suite does not depend on the live manifest's content ------
# A v11-like manifest committed in a scratch checkout of this working tree keeps the suite
# green. The light test runs there this module (the live manifest's invariants and the pinned
# v10 copy), the binding tests and a default validator run. The heavy test runs the whole suite
# there (about 20 minutes) and is opt-in, SEED_V11_SCRATCH=full (owner, 2026-10-15: run in the
# D5 commit's full suite and in the full suite on main before C10, skipped in the others). The
# nested run sets SEED_V11_SCRATCH=nested, which skips both inside it.

NESTED = os.environ.get("SEED_V11_SCRATCH") == "nested"

SCRATCH_TARGETS = ("tests/experiments/test_seed_campaign_manifest.py",
                   "tests/experiments/test_seed_calibration_binding.py",
                   "tests/experiments/test_seed_validator.py::test_a_consistent_attack_run_is_valid")


def v11_like(data):
    """An edit shaped like manifest v11 (owner, 2026-10-15): four legit hosts, the last two
    in the quiet cohort; two attacker hosts; k = {1, 2, 4, 8}; every legit host on a cpu of
    its own and every attacker host's cpusets nested across k; manifest_version 11."""
    multi_host_campaign(data, 4, 2)
    data["legit_cohorts"] = {"quiet": dict(QUIET)}
    for h in data["hosts"]["legit"][2:]:
        h["cohort"] = "quiet"
    ks = [1, 2, 4, 8]
    data["workers"]["attacker_k_allowed"] = ks
    data["profiles"]["campaign"]["attacker_k_allowed"] = ks
    cm = data["cpu_map"]
    cm["legit"] = {f"legit-{i}": str(2 + i) for i in range(1, 5)}
    cm["attacker"] = {f"attacker-{a}": {str(k): str(c) if k == 1 else f"{c}-{c + k - 1}"
                                        for k in ks} for a, c in ((1, 8), (2, 16))}
    cm["allowed_overlaps"] = [["infra", "monitor"]]
    data["manifest_version"] = 11


def _git_out(*args):
    return subprocess.run(["git", "-C", str(PROJECT_ROOT), *args], check=True,
                          capture_output=True).stdout.decode()


def scratch_checkout(dest):
    """A clone of this repository at ``dest`` (objects shared, history kept: the anchor's
    ancestry tests need it) at HEAD, with this working tree's changes (modified, deleted and
    untracked files that are not ignored) committed on top, and the empty logs/ every
    checkout has."""
    head = _git_out("rev-parse", "HEAD").strip()
    subprocess.run(["git", "clone", "-q", "--shared", "--no-checkout", str(PROJECT_ROOT),
                    str(dest)], check=True, capture_output=True)
    # a branch, not a detached HEAD: the provenance tests read the checkout's branch
    subprocess.run(["git", "-C", str(dest), "checkout", "-q", "-b", "scratch", head],
                   check=True, capture_output=True)
    changed = _git_out("diff", "--name-only", "-z", "HEAD").split("\0") + \
        _git_out("ls-files", "-z", "--others", "--exclude-standard").split("\0")
    for rel in filter(None, changed):
        src = PROJECT_ROOT / rel
        if src.is_file() and not src.is_symlink():
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest / rel)
        elif not src.exists() and (dest / rel).is_file():
            (dest / rel).unlink()
    (dest / "logs").mkdir(exist_ok=True)
    if subprocess.run(["git", "-C", str(dest), "status", "--porcelain"], check=True,
                      capture_output=True).stdout.strip():
        commit_all(dest, "the working tree")
    return dest


def heavy_suite_python_bin(environ=os.environ, root=PROJECT_ROOT):
    """X5 (2026-10-28): the interpreter the heavy test's nested run gives the split wrappers
    (PYTHON_BIN, F-13): the caller's PYTHON_BIN, else this repository's .venv/bin/python. The
    scratch clone has no .venv of its own, so a missing interpreter is refused here, before the
    nested run, instead of failing its wrapper tests one by one."""
    value = environ.get("PYTHON_BIN") or str(pathlib.Path(root) / ".venv" / "bin" / "python")
    if not (os.path.isfile(value) and os.access(value, os.X_OK)):
        source = "PYTHON_BIN" if environ.get("PYTHON_BIN") else \
            "PYTHON_BIN is unset and the repository's .venv default"
        pytest.fail(f"SEED_V11_SCRATCH=full runs the whole suite in a fresh scratch clone, which "
                    f"has no .venv: its split wrappers need an interpreter, and {source} "
                    f"{value} is not an executable file. Create the project venv (.venv) or set "
                    f"PYTHON_BIN to an interpreter's path.", pytrace=False)
    return value


def v11_scratch_run(tmp_path, targets, timeout, python_bin=None):
    """Commit a v11-like manifest in a scratch checkout, then run pytest on
    ``targets`` there; the completed process. ``python_bin`` (X5) is the nested run's PYTHON_BIN."""
    root = scratch_checkout(tmp_path / "checkout")
    path = root / CAMPAIGN_REL
    # D5: the v11-like edit starts from the pinned copy of v10, never the live file (v12 since
    # 2026-11-03), so that the edit stays what it was written against
    data = json.loads(CAMPAIGN_FIXTURE.read_text())
    v11_like(data)
    path.write_text(json.dumps(data, indent=2) + "\n")
    assert seed_arms.load_campaign_manifest_file(str(path))["manifest_version"] == 11
    commit_all(root, "a v11-like campaign manifest")
    env = dict(os.environ, SEED_V11_SCRATCH="nested", PYTHONDONTWRITEBYTECODE="1")
    if python_bin is not None:
        env["PYTHON_BIN"] = python_bin
    return subprocess.run([sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                           "--tb=short", *targets], cwd=root, env=env, capture_output=True,
                          text=True, timeout=timeout)


@pytest.mark.skipif(NESTED, reason="the scratch run itself")
def test_a_v11_like_manifest_commit_keeps_the_suite_green(tmp_path):
    proc = v11_scratch_run(tmp_path, SCRATCH_TARGETS, 1200)
    assert proc.returncode == 0, proc.stdout[-6000:] + proc.stderr[-2000:]


@pytest.mark.skipif(os.environ.get("SEED_V11_SCRATCH") != "full",
                    reason="heavy and opt-in (SEED_V11_SCRATCH=full): the whole suite in a "
                           "scratch checkout with a v11-like manifest")
def test_a_v11_like_manifest_commit_keeps_the_whole_suite_green(tmp_path):
    proc = v11_scratch_run(tmp_path, ("tests",), 3600, python_bin=heavy_suite_python_bin())
    assert proc.returncode == 0, proc.stdout[-6000:] + proc.stderr[-2000:]


# --- v12 (owner, 2026-11-03): the cluster-l40 smoke manifest ---------------------------------------

def _l40_sys(root):
    """An cluster-l40-shaped sysfs: 128 cpus, siblings c and c+64, NUMA 0 = 0-31,64-95."""
    for c in range(128):
        core = c % 64
        d = root / "devices" / "system" / "cpu" / f"cpu{c}"
        (d / "topology").mkdir(parents=True)
        (d / "topology" / "thread_siblings_list").write_text(f"{core},{core + 64}\n")
        (d / f"node{0 if core < 32 else 1}").mkdir()
    return str(root)


def test_the_live_manifest_v12_pins_the_l40_backend_and_isolation():
    if LIVE["manifest_version"] != 12:
        pytest.skip("the live manifest is no longer v12")
    pins = {k: LIVE["pinned"][k]["value"] for k in ("execution_backend", "pinning_method",
                                                     "isolation_mode")}
    assert pins == {"execution_backend": "apptainer", "pinning_method": "affinity",
                    "isolation_mode": "slurm-step"}
    assert all(LIVE["pinned"][k]["scope"] == "all" for k in pins)
    assert LIVE["schema_version"] == 6 and LIVE["foreign_load_policy"]["void_above"] == 0.05
    assert LIVE["cpu_topology_policy"] == {"policy": "distinct-physical-cores",
                                           "allow_smt_siblings": False,
                                           "require_single_numa_node": True}


def test_the_v12_cpu_map_uses_primary_threads_of_numa_0_without_cpu_0(tmp_path):
    if LIVE["manifest_version"] != 12:
        pytest.skip("the live manifest is no longer v12")
    sys.path.insert(0, str(SEED_DIR / "lib"))
    import apptainer_backend as ab
    cm = LIVE["cpu_map"]
    for k in LIVE["profiles"]["campaign"]["attacker_k_allowed"]:
        cpus = set()
        for value in (cm["server"], cm["infra"], cm["monitor"], cm["driver"],
                      *cm["legit"].values(), *(a[str(k)] for a in cm["attacker"].values())):
            cpus.update(ab.parse_cpu_list(value))
        assert ab.check_allocation(cpus, ab.parse_cpu_list("0-31,64-95"), _l40_sys(tmp_path / str(k))) == []
    assert cm["allowed_overlaps"] == []
