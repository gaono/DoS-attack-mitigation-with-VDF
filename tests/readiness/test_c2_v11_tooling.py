"""C2 (W10, v11 tooling; overrides 1, 2 and 5; the owner's A2 condition 4, B1/C2 condition 3 and
C1 item 4): schema 7 of the SEED campaign manifest through the loader, the render, the driver,
the runs index, the validator, the aggregator and the RF, with a v11-shaped fixture manifest under
tests/readiness/fixtures/ (the real campaign manifest is never touched); and v10 unchanged.

WIRING maps each pending-wiring item of the batch checkpoint (1-27: the mechanics of B1-B5 and
the owner's C1 item 4) to the tests that exercise it; the report's table is this map, and
test_every_pending_item_names_its_wiring_tests keeps both whole.
"""

import copy
import csv
import hashlib
import importlib.util
import json
import pathlib
import shlex
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
FIXTURES = HERE / "fixtures"
for _path in (PROJECT_ROOT, SEED_DIR / "lib", SEED_DIR / "validation", SEED_DIR / "tools",
              PROJECT_ROOT / "tests" / "experiments", HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import aggregate_campaign as agg  # noqa: E402
import reduction_factor as rf  # noqa: E402
import runs_index  # noqa: E402
import seed_arms  # noqa: E402
import seed_render  # noqa: E402
import test_seed_aggregate_campaign as tagg  # noqa: E402
import test_seed_run_comparison as trc  # noqa: E402
import test_seed_validator as tsv  # noqa: E402
from seed_comparison_root import (  # noqa: E402
    CAMPAIGN_REL, EQ_FROZEN, EQ_REL, comparison_env, edit_campaign, equix_env, make_root,
)
from test_seed_run_comparison import rig  # noqa: E402,F401  (the driver's rig fixture)

vsr = tsv.vsr
# make_run points the validator at its scratch calibration set: restore its defaults
_restore_validator_paths = tsv._restore_validator_paths

TOPOLOGY = SEED_DIR / "topologies" / "vdf_seed_attack.py"
V11_PATH = FIXTURES / "campaign_manifest_v11.json"
RECORD_PATH = FIXTURES / "t_level_record_v11.json"
V11 = json.loads(V11_PATH.read_text())
LEVELS = V11["t_levels"]
# C1's commit: the code before C2, the reference for "v10 unchanged"
BEFORE_C2 = "352f474783ff9a1f04009623c2cc1cbf47092575"
CORES = 28                    # the fixture's map at k = 8: cpus 0-27
VERIFIER_LINE = "[*] VDF verifier: gmpy2 (gmpy2 2.2.1, GMP 6.3.0)"


@pytest.fixture(autouse=True)
def _quick(monkeypatch, tmp_path):
    monkeypatch.setattr(agg, "BOOTSTRAP_REPLICATES", 200)
    monkeypatch.setattr(agg, "REPO_ROOT", str(tmp_path))


# --- the fixture -----------------------------------------------------------------------------

def host_record(**equal_time):
    """(bytes, dict) of the fixture's T-level record made on this host (a render and a run
    refuse a record of another host: item 11), its equal-time point edited by ``equal_time``."""
    rec = json.loads(RECORD_PATH.read_text())
    rec["host_fingerprint"] = seed_arms.host_fingerprint()
    rec["equal_time"].update(equal_time)
    return (json.dumps(rec, indent=1) + "\n").encode(), rec


IDENTITY = ("calibration_id", "record_path", "record_sha256", "frozen_md", "reference_id",
            "reference_path", "reference_sha256", "libequix_sha256", "hashx_mode")


def install_v11(data, record_raw, edit=None):
    """A campaign_edit: the manifest ``data`` becomes the v11 fixture naming ``record_raw``'s
    sha256 and keeping ``data``'s record identities (a scratch calibration set's), then
    ``edit``."""
    doc = copy.deepcopy(V11)
    doc["t_level_record"]["sha256"] = hashlib.sha256(record_raw).hexdigest()
    for arm, spec in data.get("arms", {}).items():
        doc["arms"][arm].update({k: v for k, v in spec.items() if k in IDENTITY})
    data.clear()
    data.update(doc)
    if edit is not None:
        edit(data)


def put_record(root, raw):
    path = pathlib.Path(root) / V11["t_level_record"]["path"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)


def load(data, tmp_path):
    path = tmp_path / "campaign_manifest.json"
    path.write_text(json.dumps(data, indent=2))
    return seed_arms.load_campaign_manifest_file(str(path))


def refused_doc(tmp_path, edit):
    doc = copy.deepcopy(V11)
    edit(doc)
    with pytest.raises(seed_arms.ArmConfigError) as info:
        load(doc, tmp_path)
    return str(info.value)


# --- the loader (schema 7) ---------------------------------------------------------------------

def test_the_fixture_is_a_schema_7_manifest_the_loader_reads():
    c = seed_arms.load_campaign_manifest_file(str(V11_PATH))
    assert (c["schema_version"], c["manifest_version"]) == (7, 11)
    assert c["t_levels"] == {"L0": 10000, "L1": 5218662, "L2": 10437324, "L3": 20874648}
    assert seed_arms.CAMPAIGN_SCHEMA_VERSIONS == (6, 7)
    assert seed_arms.campaign_core_budget(c) == CORES


def test_the_v10_copy_still_loads_as_schema_6():
    c = seed_arms.load_campaign_manifest_file(str(tsv.CAMPAIGN_FIXTURE))
    assert (c["schema_version"], c["manifest_version"]) == (6, 10)


@pytest.mark.parametrize("version", (5, 8))
def test_a_schema_other_than_6_or_7_is_refused(tmp_path, version):
    doc = json.loads(tsv.CAMPAIGN_FIXTURE.read_text())
    doc["schema_version"] = version
    with pytest.raises(seed_arms.ArmConfigError) as info:
        load(doc, tmp_path)
    assert f"schema_version {version}; this code reads 'seed-campaign-manifest' " \
           f"schema_version 6 or 7" in str(info.value)


def test_k_8_is_refused_at_l0(tmp_path):
    """Item 4 (override 2): k = 8 only at L1-L3."""
    text = refused_doc(tmp_path, lambda d: d["levels"]["L0"]["attacker_k_allowed"].append(8))
    assert "k = 8 only at L1-L3" in text


def _drop(path):
    def edit(d):
        *head, last = path
        for key in head:
            d = d[key]
        del d[last]
    return edit


def _set(path, value):
    def edit(d):
        *head, last = path
        for key in head:
            d = d[key]
        d[last] = value
    return edit


@pytest.mark.parametrize("edit,text", [
    (_drop(("t_level_record",)), "t_level_record"),
    (_drop(("t_levels",)), "t_levels"),
    (_set(("t_levels", "L1"), 0), "t_levels"),
    (_drop(("levels", "L3")), "levels"),
    (_set(("levels", "L2", "warmup_s"), 0), "warmup_s"),
    (_set(("levels", "L2", "attack_duration_s"), 601), "drift_block_s"),
    (_drop(("levels", "L1", "solve_timeout_s", "legit")), "solve_timeout_s"),
    (_set(("levels", "L1", "attacker_abandon_at_token_expiry"), "yes"),
     "attacker_abandon_at_token_expiry"),
    (_drop(("timeline", "legit_tail_s")), "timeline"),
    (_set(("timeline", "attack_start_s"), 10), "attack_start_s"),
    (_set(("defense_off", "level"), "L2"), "defense_off"),
    (_set(("defense_off", "pow_attacker_k"), 2), "pow_attacker_k"),
    (_set(("saturation_policy", "flag_above"), 0.6), "saturation_policy"),
    (_drop(("drift_policy", "max_block_sigma")), "drift_policy"),
    (_set(("coverage_policy", "minimum"), 1.5), "coverage_policy"),
    (_drop(("monitor_stall_policy",)), "monitor_stall_policy"),
    (_set(("legit_cohorts", "quiet", "legit_count"), 5), "legit_cohorts"),
    (_drop(("profiles", "pilot")), "profiles"),
    (_drop(("arms", "hashcash", "intended_expected_hashes_by_level")), "arms.hashcash"),
    (_drop(("arms", "equix", "effort_by_level", "L3")), "arms.equix"),
])
def test_every_schema_7_section_is_required_and_checked(tmp_path, edit, text):
    assert text in refused_doc(tmp_path, edit)


@pytest.mark.parametrize("name,entry", [
    ("base_t", {"value": 5000, "run_manifest_key": "base_t", "scope": "all"}),
    ("legit_count", {"value": 10, "run_manifest_key": "legit_count", "scope": "run"}),
    ("window_b_sec", {"value": 180, "run_manifest_key": "window_b_sec", "scope": "run"}),
])
def test_a_schema_7_manifest_pins_no_count_based_value(tmp_path, name, entry):
    assert "count-based" in refused_doc(tmp_path, lambda d: d["pinned"].update({name: entry}))


def test_a_schema_7_run_is_time_bounded(tmp_path):
    assert "count_based" in refused_doc(
        tmp_path, _set(("pinned", "count_based", "value"), True))


@pytest.mark.parametrize("name", ("protocol_mode", "record_lists", "split_read_timeout",
                                  "escalation_ttl", "accepted_epoch_count", "socket_timeout",
                                  "attacker_initial_delay_max", "hashcash_batch_size",
                                  "server_verifier", "gmpy2_pin"))
def test_plans_pin_list_is_required(tmp_path, name):
    """PLAN W10 (A25-28 (b)) and D2: every new pin."""
    assert name in refused_doc(tmp_path, _drop(("pinned", name)))


def test_a2_condition_4_every_client_process_has_a_core_beside_its_workers(tmp_path):
    """A legit host needs 2 cpus and an attacker host k + 1 at k; the core budget counts
    them (owner's A2 condition 4)."""
    text = refused_doc(tmp_path, _set(("cpu_map", "legit", "legit-1"), "2"))
    assert "legit-1" in text and "2 cpus" in text
    text = refused_doc(tmp_path, _set(("cpu_map", "attacker", "attacker-1", "2"), "10-11"))
    assert "k=2 needs exactly 3 cpus" in text
    assert seed_arms.campaign_core_budget(V11) == 28


def test_the_defense_off_max_conn_is_bounded_without_a_count(tmp_path):
    """A time-bounded manifest has no attacker_count: the bound is 1000 requests a second per
    attacker core for the whole defense-off run."""
    bound = 1000 * 8 * (V11["defense_off"]["warmup_s"] + V11["defense_off"]["attack_duration_s"])
    text = refused_doc(tmp_path, _set(("pinned", "max_conn_defense_off", "value"), bound))
    assert f"above {bound}" in text


def test_the_t_level_record_gives_the_levels_and_the_gate(tmp_path):
    """Items 1 and 3: the record by path and sha256, the levels it derives, the gate."""
    raw, _rec = host_record()
    put_record(tmp_path, raw)
    doc = copy.deepcopy(V11)
    doc["t_level_record"]["sha256"] = hashlib.sha256(raw).hexdigest()
    got = seed_arms.campaign_t_levels(doc, str(tmp_path))
    assert got["levels"] == LEVELS and got["gate"]["passed"] is True
    assert got["record"]["_sha256"] == hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize("problem,text", [
    ("sha256", "sha256"), ("levels", "t_levels"), ("host", "host"), ("missing", "cannot read")])
def test_a_record_that_does_not_fit_is_refused(tmp_path, problem, text):
    """Items 1 and 11: the record of the manifest's sha256, whose levels are t_levels, made on
    this host."""
    raw, rec = host_record()
    doc = copy.deepcopy(V11)
    doc["t_level_record"]["sha256"] = hashlib.sha256(raw).hexdigest()
    if problem == "sha256":
        doc["t_level_record"]["sha256"] = "0" * 64
    elif problem == "levels":
        doc["t_levels"]["L3"] += 1
    elif problem == "host":
        rec["host_fingerprint"] = "f" * 64
        raw = (json.dumps(rec, indent=1) + "\n").encode()
        doc["t_level_record"]["sha256"] = hashlib.sha256(raw).hexdigest()
    if problem != "missing":
        put_record(tmp_path, raw)
    with pytest.raises(seed_arms.ArmConfigError) as info:
        seed_arms.campaign_t_levels(doc, str(tmp_path))
    assert text in str(info.value)


def test_the_per_level_work_pins_are_the_records_own_mappings():
    """Item 8: H and E per level, as the PoW server maps W = T through the frozen records."""
    from src.pow.backends.equix.backend import EquixBackend
    from src.pow.backends.equix.mapping import effort_for_work
    from src.pow.backends.hashcash.backend import HashcashBackend
    from src.pow.calibration import load_calibration
    hc_backend = HashcashBackend(role="server")
    hc = load_calibration(str(PROJECT_ROOT / V11["arms"]["hashcash"]["record_path"]),
                          backend=hc_backend)
    eq_backend = EquixBackend(hashx_mode="compiled", role="server")
    eq_backend.start()
    try:
        eq = load_calibration(str(PROJECT_ROOT / V11["arms"]["equix"]["record_path"]),
                              backend=eq_backend)
    finally:
        eq_backend.close()
    for level, t in LEVELS.items():
        assert seed_arms.level_work(V11, "hashcash", level) == {
            "t": t, "work_param": t,
            "intended_expected_hashes": hc_backend.work_params(
                t, hc.backend_obj).intended_expected_hashes}
        assert seed_arms.level_work(V11, "equix", level) == {
            "t": t, "work_param": t, "effort": effort_for_work(t, eq.backend_obj).effort}
        assert seed_arms.level_work(V11, "vdf", level) == {"t": t, "work_param": t}


def test_the_mirrored_constants_are_the_codes():
    """accepted_epoch_count and hashcash_batch_size are code constants the render records and
    the validator checks (A25-28 (b): checked through git_head)."""
    from src.split_client.solvers.hashcash_solver import BATCH_SIZE
    from src.vdf_selector.constants import DEFAULT_ACCEPTED_EPOCH_COUNT
    assert seed_arms.ACCEPTED_EPOCH_COUNT == vsr.TOKEN_ACCEPTED_EPOCHS \
        == DEFAULT_ACCEPTED_EPOCH_COUNT == V11["pinned"]["accepted_epoch_count"]["value"]
    assert seed_arms.HASHCASH_BATCH_SIZE == BATCH_SIZE \
        == V11["pinned"]["hashcash_batch_size"]["value"]


# --- the render (schema 7) ---------------------------------------------------------------------

def v11_root(tmp_path, *, edit=None, record=None, equix=False):
    """A scratch checkout (make_root) whose campaign manifest is the v11 fixture, with the
    T-level record it names, committed."""
    root = make_root(tmp_path, extra=(EQ_REL, EQ_FROZEN) if equix else ())
    raw = host_record()[0] if record is None else record
    put_record(root, raw)
    edit_campaign(root, lambda data: install_v11(data, raw, edit))
    return root


def v11_env(tmp_path, arm, k, level, **extra):
    """A v11 render's environment: comparison_env without the v10 counts (W5), with T_LEVEL and
    the fixture's host counts."""
    env = equix_env(tmp_path, str(k)) if arm == "equix" else comparison_env(arm, str(k))
    for key in ("LEGIT_COUNT", "ATTACKER_COUNT"):
        env.pop(key)
    env.update(T_LEVEL=level, LEGIT_HOSTS=str(len(V11["hosts"]["legit"])),
               ATTACKER_HOSTS=str(len(V11["hosts"]["attacker"])))
    env.update(extra)
    return env


def manifest_dict(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def render(tmp_path, arm="vdf", k=2, level="L2", *, edit=None, record=None, **extra):
    """(commands, run_manifest dict, build commands) of a v11 render."""
    root = v11_root(tmp_path / "render", edit=edit, record=record, equix=arm == "equix")
    commands, text = seed_render.render(TOPOLOGY, root, v11_env(tmp_path, arm, k, level, **extra))
    return commands, manifest_dict(text), dict(seed_render.BUILD_COMMANDS)


def render_refused(tmp_path, *a, **kw):
    with pytest.raises(SystemExit) as info:
        render(tmp_path, *a, **kw)
    return str(info.value.code)


def flags(command, module):
    """{flag: value or True} of the words after ``-m <module>`` up to the output redirect."""
    words = shlex.split(command.split(f"-m {module} ", 1)[1].split(" >", 1)[0])
    out, i = {}, 0
    while i < len(words):
        if i + 1 < len(words) and not words[i + 1].startswith("--"):
            out[words[i]], i = words[i + 1], i + 2
        else:
            out[words[i]], i = True, i + 1
    return out


def client_flags(commands, host):
    return [flags(c, "src.split_client.client") for c in commands[host]
            if "src.split_client.client" in c]


def server_flags(commands, arm):
    module = "src.dos.detection_server" if arm == "vdf" else "src.pow.server"
    (command,) = [c for c in commands["vdf-server"] if f"-m {module} " in c]
    return flags(command, module)


@pytest.mark.parametrize("level", ("L0", "L2"))
def test_a_render_runs_its_level_at_its_t_and_records_the_record(tmp_path, level):
    """Items 1, 2, 10 and 14: the level's T on the server, every level, the record and both
    per-squaring times in run_manifest.txt."""
    commands, m, _build = render(tmp_path, level=level)
    assert server_flags(commands, "vdf")["--base-t"] == str(LEVELS[level])
    raw, rec = host_record()
    assert (m["t_level"], m["t_level_t"], m["base_t"]) == (
        level, str(LEVELS[level]), str(LEVELS[level]))
    assert m["t_levels"] == ",".join(str(LEVELS[lv]) for lv in seed_arms.T_LEVELS)
    assert (m["t_level_record_id"], m["t_level_record_sha256"]) == (
        rec["record_id"], hashlib.sha256(raw).hexdigest())
    assert (m["c_ref_s_per_squaring"], m["c_client_s_per_squaring"]) == (
        rec["c_ref_s_per_squaring"], rec["c_client_s_per_squaring"])
    assert m["equal_time_gate"] == "pass" and m["count_based"] == "False"


BACKEND_PINS = {
    "execution_backend": {"value": "apptainer", "run_manifest_key": "execution_backend",
                          "scope": "all"},
    "pinning_method": {"value": "affinity", "run_manifest_key": "pinning_method",
                       "scope": "all"}}


def _pin_backend(data):
    data["pinned"].update(copy.deepcopy(BACKEND_PINS))


def test_a_manifest_that_pins_the_apptainer_backend_refuses_a_docker_render(tmp_path):
    # apptainer plan §2.1: unset SEED_BACKEND / SEED_PINNING_METHOD is Docker's pair
    text = render_refused(tmp_path, edit=_pin_backend)
    assert "pinned.execution_backend: expected 'apptainer', got 'docker'" in text
    assert "pinned.pinning_method: expected 'affinity', got 'cpuset'" in text


def test_a_manifest_that_pins_the_apptainer_backend_renders_its_driver(tmp_path):
    commands, m, _builds = render(tmp_path, edit=_pin_backend, SEED_BACKEND="apptainer",
                                  SEED_PINNING_METHOD="affinity")
    assert commands and m["comparison"] == "1"


@pytest.mark.parametrize("backend, method", [("apptainer", "cpuset"), ("docker", "affinity"),
                                             ("", "cpuset"), ("podman", "cpuset")])
def test_a_backend_pair_that_is_not_one_is_refused(tmp_path, backend, method):
    text = render_refused(tmp_path, SEED_BACKEND=backend, SEED_PINNING_METHOD=method)
    assert "is not a backend" in text


def test_a_manifest_without_the_pins_renders_either_backend(tmp_path):
    # v10 and the v11 fixture pin neither key: the keys are compared only where pinned
    plain, m_plain, _ = render(tmp_path / "plain")
    appt, m_appt, _ = render(tmp_path / "appt", SEED_BACKEND="apptainer",
                             SEED_PINNING_METHOD="affinity")
    drop = ("run_stamp", "run_dir", "host_project_dir", "git_head")
    assert {k: v for k, v in m_plain.items() if k not in drop} == \
        {k: v for k, v in m_appt.items() if k not in drop}


@pytest.mark.parametrize("level", seed_arms.T_LEVELS)
def test_a_failed_gate_is_recorded_and_refuses_no_level(tmp_path, level):
    """Item 3 after owner decision B2 (a) (2026-11-11): the L2 equal-time result is reported
    information; a failed gate refuses no level, and the run's manifest records it (pass/fail,
    the value and the tolerance)."""
    raw, rec = host_record(pow={"hashcash": {"mean_s": "150.0", "n": 30},
                                "equix": {"mean_s": "100.0", "n": 30}})
    gate = seed_arms.equal_time_gate(rec, LEVELS)
    assert gate["passed"] is False
    _commands, m, _build = render(tmp_path, level=level, record=raw)
    assert (m["t_level"], m["equal_time_gate"], m["equal_time_max_relative_error"],
            m["equal_time_tolerance"]) == (level, "fail", gate["max_relative_error"], "0.030000")


@pytest.mark.parametrize("level,k,ok", [("L0", 8, False), ("L0", 4, True), ("L1", 8, True)])
def test_the_levels_k_set_decides(tmp_path, level, k, ok):
    """Item 4 (override 2)."""
    if ok:
        assert render(tmp_path, k=k, level=level)[1]["attacker_k"] == str(k)
    else:
        assert "k = 8 only at L1-L3" in render_refused(tmp_path, k=k, level=level)


@pytest.mark.parametrize("env,text", [
    ({"T_LEVEL": ""}, "T_LEVEL"), ({"T_LEVEL": "L9"}, "T_LEVEL"),
    ({"BASE_T": "5000"}, "BASE_T"), ({"LEGIT_COUNT": "10"}, "time-bounded"),
    ({"SOLVE_TIMEOUT": "60"}, "SOLVE_TIMEOUT")])
def test_a_v11_render_takes_its_level_and_durations_from_the_manifest(tmp_path, env, text):
    assert text in render_refused(tmp_path, **env)


def test_a_record_of_another_host_is_refused(tmp_path):
    """Item 11 (decided in C2): the record describes the run's host (F-02's rule)."""
    _raw, rec = host_record()
    rec["host_fingerprint"] = "f" * 64
    raw = (json.dumps(rec, indent=1) + "\n").encode()
    assert "host_fingerprint" in render_refused(tmp_path, record=raw)


def v11_seconds(level, defense="on"):
    """(warm-up, D, legit start, attack start, tail) of the fixture at ``level``."""
    spec = V11["defense_off"] if defense == "off" else V11["levels"][level]
    tl = V11["timeline"]
    return (spec["warmup_s"], spec["attack_duration_s"], tl["legit_start_s"],
            tl["attack_start_s"], tl["legit_tail_s"])


@pytest.mark.parametrize("level", ("L0", "L2"))
def test_the_clients_are_time_bounded_with_their_levels_timeouts_and_abandon(tmp_path, level):
    """Items 5, 6, 17, 18, 22 and 27: --count 0 and --duration with no timeout wrapper; the
    level's per-role solve timeout (legit capped near the token life at L1-L3, C1 item 4);
    attackers abandon at the token's expiry at L1-L3 only; the quiet cohort's interval."""
    commands, m, _build = render(tmp_path, k=2, level=level)
    warmup, d, legit_start, attack_start, tail = v11_seconds(level)
    spec = V11["levels"][level]
    legit_duration = attack_start + warmup + d + tail - legit_start
    for host in ("legit-1", "legit-2", "legit-3", "legit-4", "attacker-1", "attacker-2"):
        for command in commands[host]:
            if "src.split_client.client" in command:
                assert " timeout " not in command.split("src.split_client")[0]
    for host, interval in (("legit-1", "2.0"), ("legit-3", "7.0")):
        (f,) = client_flags(commands, host)
        assert (f["--count"], f["--interval"]) == ("0", interval)
        assert float(f["--duration"]) == legit_duration
        assert float(f["--solve-timeout"]) == spec["solve_timeout_s"]["legit"]
        assert f["--socket-timeout"] == "300" and "--abandon-at-token-expiry" not in f
    workers = client_flags(commands, "attacker-1")
    assert len(workers) == 2
    for f in workers:
        assert f["--count"] == "0" and float(f["--duration"]) == warmup + d
        assert float(f["--solve-timeout"]) == spec["solve_timeout_s"]["attacker"]
        assert f["--initial-delay-max"] == "0.5"
        abandon = spec["attacker_abandon_at_token_expiry"]
        assert ("--abandon-at-token-expiry" in f) == abandon
        assert f.get("--token-epoch-s") == ("5" if abandon else None)
    assert (float(m["legit_duration_s"]), float(m["attacker_duration_s"])) == (
        legit_duration, warmup + d)
    assert (m["warmup_s"], m["attack_duration_s"]) == (str(warmup), str(d))
    assert m["attacker_abandon_at_token_expiry"] == str(spec["attacker_abandon_at_token_expiry"])
    assert (float(m["legit_solve_timeout"]), float(m["attacker_solve_timeout"])) == (
        spec["solve_timeout_s"]["legit"], spec["solve_timeout_s"]["attacker"])


@pytest.mark.parametrize("arm", ("vdf", "hashcash"))
def test_the_server_flags_and_the_gmpy2_install(tmp_path, arm):
    """Item 26 and D2: the pinned flags in the server command; the VDF server verifies with
    gmpy2, whose wheel the VDF server node installs and (OPEN-5a, owner 2026-11-08) every
    client node; a PoW server does not."""
    commands, m, build = render(tmp_path, arm=arm, level="L1")
    sf = server_flags(commands, arm)
    assert sf["--escalation-ttl"] == "300" and sf["--record-lists"] == "off"
    assert sf["--base-t"] == str(LEVELS["L1"])
    gmpy2 = [c for c in build.get("vdf-server", []) if "gmpy2" in c]
    if arm == "vdf":
        assert (sf["--verifier"], sf["--split-read-timeout"]) == ("gmpy2", "5.0")
        assert sf["--protocol-mode"] == "split"
        assert gmpy2 == ["pip3 install --break-system-packages --only-binary=:all: "
                         "gmpy2==2.2.1"]
        assert (m["server_verifier"], m["gmpy2_pin"]) == ("gmpy2", "2.2.1")
    else:
        assert not {"--verifier", "--split-read-timeout", "--protocol-mode"} & set(sf)
        assert gmpy2 == [] and "server_verifier" not in m
    for host, cmds in build.items():
        if host != "vdf-server":
            assert [c for c in cmds if "gmpy2" in c] == ["pip3 install --break-system-packages --only-binary=:all: gmpy2==2.2.1"], host
    for key, value in (("record_lists", "off"), ("escalation_ttl", "300"),
                       ("accepted_epoch_count", "3"), ("socket_timeout", "300"),
                       ("attacker_initial_delay_max", "0.5"), ("hashcash_batch_size", "512")):
        assert m[key] == value, key
    assert f"--verifier {m.get('server_verifier')}" in m["server_args"] or arm != "vdf"


def test_the_run_manifest_records_the_timeline_keys_the_rf_reads(tmp_path):
    """Item 21: every v11 run manifest has reduction_factor's time-bounded timeline keys."""
    _commands, m, _build = render(tmp_path, level="L0")
    assert set(rf.TIME_BOUNDED_TIMELINE_KEYS) <= set(m)
    assert m["count_based"] == "False" and m["core_budget"] == str(CORES)
    assert (m["legit_start_s"], m["attack_start_s"], m["legit_tail_s"]) == ("20", "30", "10")


def test_a2_condition_4_the_containers_get_the_extra_core(tmp_path):
    """Each client container's cpuset has one core beside its solver workers."""
    _commands, m, _build = render(tmp_path, k=4, level="L1")
    assert m["cpu_map.legit-1"] == "2-3" and m["cpu_map.attacker-1"] == "10-14"
    assert m["cpu_map.attacker-2"] == "19-23"


@pytest.mark.parametrize("arm", ("hashcash", "equix"))
def test_a_pow_defense_off_baseline_renders_one_process_in_its_own_directory(tmp_path, arm):
    """Items 12 and 20 (D3 (a)): one process at k = 1, at the defense-off level and duration,
    in a defense-off directory under the PoW root."""
    commands, m, _build = render(tmp_path, arm=arm, k=1, level="L0", DEFENSE="off")
    warmup, d, _ls, _as, _tail = v11_seconds("L0", "off")
    (f,) = client_flags(commands, "attacker-1")
    assert float(f["--duration"]) == warmup + d
    assert m["defense"] == "off" and m["max_conn"] == "1000000000" and m["t_level"] == "L0"
    assert "/defense-off/" in m["run_dir"]
    assert m["run_dir"].startswith(seed_arms.POW_RESULTS_ROOTS[arm])


@pytest.mark.parametrize("arm,k,level,text", [
    ("hashcash", 2, "L0", "k = 1"), ("hashcash", 1, "L2", "level"), ("vdf", 2, "L2", "level")])
def test_a_defense_off_run_is_the_manifests_baseline(tmp_path, arm, k, level, text):
    assert text in render_refused(tmp_path, arm=arm, k=k, level=level, DEFENSE="off")


# --- v10 unchanged: the loader, the render, the validator, the aggregator ----------------------

def git_show(path, dest):
    blob = subprocess.run(["git", "-C", str(PROJECT_ROOT), "show", f"{BEFORE_C2}:{path}"],
                          check=True, capture_output=True).stdout
    dest = pathlib.Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(blob)
    return dest


def module_of(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    saved = list(sys.path)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = saved
    return module


def test_the_v10_copy_loads_as_before(tmp_path):
    old = module_of(git_show("experiments/seed/lib/seed_arms.py", tmp_path / "seed_arms.py"),
                    "seed_arms_before_c2")
    path = str(tsv.CAMPAIGN_FIXTURE)
    assert seed_arms.load_campaign_manifest_file(path) == old.load_campaign_manifest_file(path)


# OPEN-5a (owner, 2026-11-08): the one intended change to a v10 render's build commands, shared by
# this module's and test_x5_runbook_dependencies' byte-identity tests. Written out here, never
# taken from the current render.
OPEN5A_GMPY2_LINE = "pip3 install --break-system-packages --only-binary=:all: gmpy2==2.2.1"
OPEN5A_CLIENT_HOSTS = ("legit-1", "attacker-1")


def build_after_open5a(before_build):
    """The anchor's build commands with exactly OPEN5A_GMPY2_LINE appended on legit-1 and
    attacker-1; every other host unchanged."""
    assert set(OPEN5A_CLIENT_HOSTS) <= set(before_build), sorted(before_build)
    return {host: list(cmds) + ([OPEN5A_GMPY2_LINE] if host in OPEN5A_CLIENT_HOSTS else [])
            for host, cmds in before_build.items()}


V10_RENDERS = [("vdf", {}), ("hashcash", {}), ("vdf", {"DEFENSE": "off"}),
               ("vdf", {"LEGIT_HOSTS": "1", "ATTACKER_HOSTS": "1"})]


@pytest.mark.parametrize("arm,extra", V10_RENDERS)
def test_v10_renders_are_byte_identical_to_the_render_before_c2(tmp_path, arm, extra):
    old = tmp_path / "old"
    for rel in ("experiments/seed/topologies/vdf_seed_attack.py",
                "experiments/seed/lib/seed_arms.py", "scripts/split/check_comparison_set.py",
                "scripts/lib/results_layout.py"):
        git_show(rel, old / rel)
    root = make_root(tmp_path)
    env = comparison_env(arm, "2", **extra)
    before = seed_render.render(old / "experiments/seed/topologies/vdf_seed_attack.py", root,
                                env)
    before_build = dict(seed_render.BUILD_COMMANDS)
    now = seed_render.render(TOPOLOGY, root, env)
    # OPEN-5a: the render is unchanged; the build commands change by exactly the gmpy2 line
    assert now == before
    assert dict(seed_render.BUILD_COMMANDS) == build_after_open5a(before_build)


@pytest.fixture
def validator_before_c2(tmp_path):
    module = module_of(git_show("experiments/seed/validation/validate_seed_run.py",
                                tmp_path / "before" / "validate_seed_run.py"),
                       "validate_seed_run_before_c2")

    def validate(run_dir):
        for name in ("HERE", "REPO_ROOT", "SEED_LIB", "CAMPAIGN_MANIFEST_PATH",
                     "CALIBRATION_ROOT", "RESULTS_CHECKOUT"):
            setattr(module, name, getattr(vsr, name))
        return module.validate(run_dir, "attack")
    return validate


@pytest.mark.parametrize("arm,defense,k", [("vdf", "on", 2), ("vdf", "off", 1),
                                           ("hashcash", "on", 2), ("equix", "on", 4)])
def test_v10_validation_is_unchanged(tmp_path, validator_before_c2, arm, defense, k):
    rd = tsv.make_run(tmp_path, arm, k=k, defense=defense)
    now = vsr.validate(str(rd), "attack")
    assert now["structured_status"] == "RUN_VALID", now["void_reasons"]
    assert now == validator_before_c2(str(rd))


def test_v10_aggregation_is_unchanged(tmp_path, monkeypatch):
    """The aggregator and the RF tool before C2, loaded beside the current ones (the old
    aggregator imports reduction_factor by name and finds runs_index.py next to its own file),
    over B2's v10 campaign: VDF pairs, a k = 2 run, a VOID run and a run of each PoW arm."""
    import test_b2_analysis as tb2
    before = tmp_path / "before"
    for name in ("reduction_factor", "aggregate_campaign"):
        git_show(f"experiments/seed/validation/{name}.py", before / f"{name}.py")
    saved_rf = sys.modules["reduction_factor"]
    try:
        sys.modules["reduction_factor"] = module_of(before / "reduction_factor.py",
                                                    "reduction_factor_before_c2")
        old = module_of(before / "aggregate_campaign.py", "aggregate_campaign_before_c2")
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


# --- the validator (schema 7): runs built from the render's own run_manifest.txt ---------------

# What a render writes that the synthetic run owns instead: its checkout, its calibration set,
# its git state, the driver's records (make_run builds them for its scratch repository) and its
# run id (make_run writes one into every row).
RUN_OWNED = ("run_id", "git_head", "git_dirty", "git_status_sha256", "git_branch",
             "foundation_commit",
             "campaign_manifest_sha256", "master_key_sha256", "pow_calibration_sha256",
             "pow_frozen_md_sha256", "libequix_host_dir", "host_project_dir",
             "host_project_dir_source", "container_project_dir", "run_dir", "logs_dir",
             "ctrl_dir", "results_class", "results_class_source", "results_class_evidence",
             "results_host_class", "hostname", "cpu_model", "gpu_model", "kernel",
             "host_fingerprint", "host_fingerprint_source")


def topology():
    return tsv.topo_snapshot([(0, c, [c]) for c in range(CORES)])


def samples(seconds):
    """The monitor's ticks every second from T0 - 6 to T0 + seconds (a server well below the
    saturation policy: 1 ms a second)."""
    return [(i + 1, tsv.T0 - 6 + i, 1000 * i, 4096) for i in range(seconds + 7)]


REQUEST_S = 0.1          # every synthetic request's wall-clock span


def tb_rows(arm, n, start, step, outcome, solver=1, **fields):
    """``n`` rows every ``step`` s from ``start``, each lasting REQUEST_S (its duration within
    T1-K1's tolerance of its span): ``outcome``, or (None) a first grant and then redeemed; a
    Hashcash solve's metrics carry the client's batch size, as the backend's do."""
    rows = []
    for i in range(n):
        got = "completed_granted" if outcome is None and i == 0 else outcome or \
            "completed_redeemed"
        extra = {}
        if arm == "hashcash" and got == "completed_redeemed":
            extra["backend_metrics"] = dict(
                tsv.challenged_fields(arm, solver)["backend_metrics"],
                batch_size=V11["pinned"]["hashcash_batch_size"]["value"])
        rows.append(tsv.row(arm, got, i=i, issue_ts_wall=start + i * step,
                            terminal_ts_wall=start + i * step + REQUEST_S,
                            total_duration_s=REQUEST_S - 0.001,
                            token_ts_bucket=int(start + i * step) // 5, **extra, **fields))
    return rows


def v11_clients(arm, level, k, defense):
    """{host: rows} and {process: rows} of a VALID time-bounded run (clock T0): legit hosts every
    2 s (quiet every 7 s) from the legit start to the attack's end + tail, attacker processes
    every 2 s over warm-up + D from the attack start; the level's solve timeouts and abandon
    flags; tokens of epoch 5 s."""
    warmup, d, legit_start, attack_start, tail = v11_seconds(level, defense)
    spec = V11["levels"][level]
    served = "completed_granted" if defense == "off" else None
    legit_end = attack_start + warmup + d + tail
    legit = {}
    for i, host in enumerate(V11["hosts"]["legit"], 1):
        step = 7.0 if host.get("cohort") == "quiet" else 2.0
        n = int((legit_end - legit_start) // step)
        legit[host["name"]] = tb_rows(
            arm, n, tsv.T0 + legit_start, step, served,
            solve_timeout_s=spec["solve_timeout_s"]["legit"], abandon_at_token_expiry=False,
            deadline_kind="solve_timeout")
    processes, solver = (k, 1) if arm == "vdf" else (1, k)
    abandon = spec["attacker_abandon_at_token_expiry"] and defense == "on"
    attackers = {f"{h['name']}-w{w}": tb_rows(
        arm, int((warmup + d) // 2.0), tsv.T0 + attack_start, 2.0,
        "completed_granted" if defense == "off" else "completed_redeemed", solver=solver,
        solve_timeout_s=spec["solve_timeout_s"]["attacker"], abandon_at_token_expiry=abandon,
        deadline_kind="token_expiry" if abandon else "solve_timeout")
        for h in V11["hosts"]["attacker"] for w in range(1, processes + 1)}
    return legit, attackers, int(legit_end) + 10


def v11_run(tmp_path, monkeypatch, *, arm="vdf", level="L0", k=2, defense="on", edit=None,
            record=None, manifest=None, rows_edit=None, run_idx=1, busy=None):
    """A v11 run of the render's run_manifest.txt values (the render at ``level``, ``k`` and
    ``defense``) and time-bounded client rows at the level's work, in tmp_path/run."""
    run_level = V11["defense_off"]["level"] if defense == "off" else level
    _commands, rendered, _build = render(
        tmp_path, arm=arm, k=k, level=run_level, edit=edit, record=record,
        RUN_IDX=str(run_idx), **({"DEFENSE": "off"} if defense == "off" else {}))
    work = seed_arms.level_work(V11, arm, run_level)
    monkeypatch.setattr(tsv, "T_PIN", work["t"])
    monkeypatch.setattr(tsv, "W_PIN", work["work_param"])
    monkeypatch.setattr(tsv, "H_PIN", V11["arms"]["hashcash"]["intended_expected_hashes_by_level"][
        run_level])
    monkeypatch.setattr(tsv, "E_PIN", V11["arms"]["equix"]["effort_by_level"][run_level])
    legit, attackers, end = v11_clients(arm, run_level, k, defense)
    if rows_edit is not None:
        rows_edit(legit, attackers)
    raw = host_record()[0] if record is None else record
    put_record(tmp_path / "repo", raw)
    items = {key: value for key, value in rendered.items() if key not in RUN_OWNED}
    items.update(manifest or {})
    ticks = samples(end)
    if busy is not None:
        ticks = [(i, t, round(busy * 1e6) * (i - 1), mem) for i, t, _cpu, mem in ticks]
    # make_run picks its v10 pins through campaign_scopes, which refuses a PoW defense-off run
    # without a schema-7 campaign (v10 unchanged): a PoW baseline is built defended, its rows
    # granted, and gets the counters a server that never challenged writes
    pow_off = defense == "off" and arm != "vdf"
    rd = tsv.make_run(tmp_path, arm, k=k, defense="on" if pow_off else defense, legit=legit,
                      attackers=attackers, topology=topology(), run_idx=run_idx, samples=ticks,
                      manifest=items, campaign_edit=lambda data: install_v11(data, raw, edit))
    if pow_off:
        baseline_counters(rd / "metrics.csv", sum(
            len(rows) for rows in list(legit.values()) + list(attackers.values())))
    if arm == "vdf":
        log = rd / "server.log"
        lines = log.read_text().splitlines()
        log.write_text("\n".join([lines[0], VERIFIER_LINE, *lines[1:]]) + "\n")
    return rd


def baseline_counters(path, served):
    """metrics.csv with the Phase A counters of a server that challenged none of the ``served``
    requests (make_run's defense-off rows: zero challenges, every attempt a grant)."""
    with open(path, newline="") as fh:
        reader = csv.DictReader(fh)
        header, rows = list(reader.fieldnames), list(reader)
    zero = dict.fromkeys(tsv.DEFENSE_OFF_ZERO_COUNTERS, 0)
    rows[0].update(zero, phase_a_attempts=0, phase_a_unchallenged_grants=0)
    rows[-1].update(zero, phase_a_attempts=served, phase_a_unchallenged_grants=served)
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, header + [c for c in rows[-1] if c not in header])
        w.writeheader()
        w.writerows(rows)


def validate(rd):
    return vsr.validate(str(rd), "attack")


def voids(out):
    return {x["reason_code"] for x in out["void_reasons"]}


@pytest.mark.parametrize("arm,level,k,defense", [
    ("vdf", "L0", 2, "on"), ("vdf", "L2", 2, "on"), ("hashcash", "L2", 2, "on"),
    ("equix", "L3", 8, "on"), ("vdf", "L0", 2, "off"), ("hashcash", "L0", 1, "off")])
def test_a_rendered_v11_run_is_valid(tmp_path, monkeypatch, arm, level, k, defense):
    """Items 1-10, 12, 17-19, 21, 23-26: a run carrying the render's run_manifest.txt values
    validates, with every schema-7 block in its report."""
    out = validate(v11_run(tmp_path, monkeypatch, arm=arm, level=level, k=k, defense=defense))
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    report = out["report"]
    run_level = "L0" if defense == "off" else level
    assert report["t_level"]["level"] == run_level
    assert report["t_level"]["t"] == LEVELS[run_level]
    for key in ("attacker_throughput_steady", "legit_coverage", "stationarity",
                "monitor_stall", "server_load"):
        assert report[key] is not None, key
    assert report["server_load"]["policy"] == V11["saturation_policy"]
    assert set(report["attacker_throughput_steady"]["process_throughputs"]) == {
        f"attacker-{a}-w{w}" for a in (1, 2) for w in range(1, (k if arm == "vdf" else 1) + 1)}
    for host in report["hosts"]:
        assert host["lockout"]["attempts"] >= 0, host["host"]


def test_the_lockout_block_attributes_the_tokens_lost_at_l2(tmp_path, monkeypatch):
    """Item 7: an attacker request abandoned at its token's expiry, eval-bound by the record's
    c_client (no measured eval: the worker was killed)."""
    def abandon(_legit, attackers):
        r = attackers["attacker-1-w1"][5]
        r.update(outcome="abandoned_deadline", deadline_kind="token_expiry",
                 eval_duration_s=None, phase_b_open_ts=None, handle_digest="ab" * 8)
    out = validate(v11_run(tmp_path, monkeypatch, level="L2", rows_edit=abandon))
    assert out["structured_status"] == "RUN_VALID", out["void_reasons"]
    (host,) = [h for h in out["report"]["hosts"] if h["host"] == "attacker-1"]
    assert host["lockout"]["lost_token"] == 1
    assert host["lockout"]["by_kind"] == {"eval_bound": 1}
    assert host["lockout"]["by_source"] == {"model": 1}


def keyed(text):
    return {"manifest": text}


@pytest.mark.parametrize("over,code", [
    ({"t_level_t": "5001"}, "T_LEVEL"),
    ({"base_t": "5001"}, "BASE_T"),
    ({"t_level_record_sha256": "0" * 64}, "T_LEVEL_RECORD"),
    ({"warmup_s": "11"}, "T_LEVEL_TIMELINE"),
    ({"attacker_duration_s": "99"}, "T_LEVEL_TIMELINE"),
    ({"legit_solve_timeout": "20.0"}, "T_LEVEL_SOLVE_TIMEOUT"),
    ({"attacker_abandon_at_token_expiry": "True"}, "T_LEVEL_ABANDON"),
    ({"token_epoch_s": "6"}, "T_LEVEL_ABANDON"),
    ({"core_budget": "27"}, "CORE_BUDGET"),
    ({"server_verifier": "library"}, "CAMPAIGN_FIELD_MISMATCH"),
    ({"accepted_epoch_count": "4"}, "CAMPAIGN_FIELD_MISMATCH"),
])
def test_a_v11_value_off_the_manifest_is_void(tmp_path, monkeypatch, over, code):
    """Items 1, 5, 6, 8, 17 and 26 at the validator."""
    out = validate(v11_run(tmp_path, monkeypatch, manifest=over))
    assert code in voids(out), out["void_reasons"]


def test_k_8_at_l0_is_void(tmp_path, monkeypatch):
    """Item 4 (override 2) at the validator: a run recorded at L0 with k = 8."""
    out = validate(v11_run(tmp_path, monkeypatch, level="L1", k=8,
                           manifest={"t_level": "L0", "t_level_t": "5000", "base_t": "5000"}))
    assert "T_LEVEL_K" in voids(out)


def test_a_server_at_another_t_is_void(tmp_path, monkeypatch):
    """Item 10: the server's --base-t is the level's T."""
    rd = v11_run(tmp_path, monkeypatch)
    m = vsr.read_manifest(str(rd / "run_manifest.txt"))
    l0 = seed_arms.T_LEVEL_L0_T
    tsv.edit_manifest(rd, {"server_args": m["server_args"].replace(f"--base-t {l0}",
                                                                    f"--base-t {l0 + 1}")})
    assert "SERVER_ARGS_BASE_T" in voids(validate(rd))


def test_rows_at_another_level_are_void(tmp_path, monkeypatch):
    """Item 8: VDF T and PoW W, H and E per level."""
    def wrong(legit, _attackers):
        legit["legit-1"][3]["T"] = LEVELS["L1"]
    out = validate(v11_run(tmp_path, monkeypatch, rows_edit=wrong))
    assert "EFFECTIVE_T" in voids(out)


def test_rows_off_their_solve_timeout_or_abandon_flag_are_void(tmp_path, monkeypatch):
    """Items 5, 6 and 27: every row carries its role's solve timeout and abandon flag."""
    def wrong(legit, attackers):
        legit["legit-2"][1]["solve_timeout_s"] = 180.0
        attackers["attacker-2-w1"][2]["abandon_at_token_expiry"] = False
    out = validate(v11_run(tmp_path, monkeypatch, level="L2", rows_edit=wrong))
    assert {"T_LEVEL_SOLVE_TIMEOUT", "T_LEVEL_ABANDON"} <= voids(out)


FAILED_GATE_POW = {"hashcash": {"mean_s": "150.0", "n": 30}, "equix": {"mean_s": "100.0", "n": 30}}


@pytest.mark.parametrize("level", ["L0", "L2"])
def test_a_failed_gate_is_reported_and_voids_no_run(tmp_path, monkeypatch, level):
    """Item 3 at the validator after owner decision B2 (a) (2026-11-11): the run's record,
    re-read, fails the L2 gate; the run is not VOID for it at any level; the report carries
    the result (value, tolerance, pass/fail) and a flag."""
    raw, rec = host_record(pow=FAILED_GATE_POW)
    out = validate(v11_run(tmp_path, monkeypatch, level=level, record=raw))
    assert voids(out) == set()
    gate = seed_arms.equal_time_gate(rec, LEVELS)
    assert out["report"]["equal_time_gate"] == seed_arms.equal_time_information(gate)
    assert (out["report"]["equal_time_gate"]["passed"],
            out["report"]["equal_time_gate"]["tolerance"]) == (False, "0.030000")
    (flag,) = [f for f in out["report"]["flags"]
               if f["code"] == "EQUAL_TIME_L2_OUTSIDE_TOLERANCE"]
    assert "no level is refused" in flag["detail"] and gate["problems"][0] in flag["detail"]


def test_a_passed_gate_is_reported_without_a_flag(tmp_path, monkeypatch):
    out = validate(v11_run(tmp_path, monkeypatch, level="L2"))
    assert voids(out) == set() and out["report"]["equal_time_gate"]["passed"] is True
    assert "EQUAL_TIME_L2_OUTSIDE_TOLERANCE" not in {
        f["code"] for f in out["report"].get("flags", [])}


@pytest.mark.parametrize("record_pow,claimed", [(FAILED_GATE_POW, "pass"), (None, "fail")])
def test_a_manifest_that_misstates_the_records_gate_is_void(tmp_path, monkeypatch, record_pow,
                                                            claimed):
    """What B2 (a) leaves in place: the manifest's equal_time_gate must say what the record's
    L2 gate says (T_LEVEL_GATE), so a failed result cannot be recorded as passed."""
    raw = host_record(**({} if record_pow is None else {"pow": record_pow}))[0]
    rd = v11_run(tmp_path, monkeypatch, level="L2", record=raw)
    tsv.edit_manifest(rd, {"equal_time_gate": claimed})
    assert "T_LEVEL_GATE" in voids(validate(rd))


def test_a_run_whose_record_names_another_host_is_void(tmp_path, monkeypatch):
    """Item 11 at the validator."""
    rd = v11_run(tmp_path, monkeypatch)
    tsv.edit_manifest(rd, {"host_fingerprint": "f" * 64})
    assert "T_LEVEL_RECORD_HOST" in voids(validate(rd))


# --- APP-2 and owner decision 2 at the validator (fix round 2, R1R-1): behavioural -----------

NOT_EXPOSED = vsr.CPUFREQ_NOT_EXPOSED
NO_CPUFREQ = {"governor": NOT_EXPOSED, "boost": NOT_EXPOSED, "interface": "absent"}
APPTAINER_NO_CPUFREQ = {"execution_backend": "apptainer", "host_governor": NOT_EXPOSED,
                        "host_boost": NOT_EXPOSED, "host_cpufreq_interface": "absent"}


def cpufreq_record(stored):
    """(bytes, dict) of host_record() with host_cpufreq ``stored`` (None: the key absent)."""
    _raw, rec = host_record()
    rec.pop("host_cpufreq", None)
    if stored is not None:
        rec["host_cpufreq"] = dict(stored)
    return (json.dumps(rec, indent=1) + "\n").encode(), rec


def cpufreq_voids(out):
    return [x["detail"] for x in out["void_reasons"]
            if x["reason_code"] == "T_LEVEL_RECORD_HOST"]


def test_a_docker_run_is_not_checked_against_the_records_host_cpufreq(tmp_path, monkeypatch):
    """APP-2: a Docker run (no execution_backend) records no cpufreq interface; a record that
    stores host_cpufreq does not make it VOID (removing the gate fails this test)."""
    raw, _rec = cpufreq_record(NO_CPUFREQ)
    rd = v11_run(tmp_path, monkeypatch, record=raw)
    assert "execution_backend" not in vsr.read_manifest(rd / "run_manifest.txt")
    assert cpufreq_voids(validate(rd)) == []


def test_an_apptainer_run_without_cpufreq_needs_the_records_host_cpufreq(tmp_path, monkeypatch):
    """Owner decision 2: an Apptainer run on a host without cpufreq against a record that stores
    no host_cpufreq is VOID T_LEVEL_RECORD_HOST (a gate that never applies fails this test)."""
    raw, _rec = cpufreq_record(None)
    rd = v11_run(tmp_path, monkeypatch, record=raw)
    tsv.edit_manifest(rd, APPTAINER_NO_CPUFREQ)
    why = cpufreq_voids(validate(rd))
    assert len(why) == 1 and "stores no host_cpufreq" in why[0], why


def test_an_apptainer_run_without_cpufreq_matches_a_record_made_on_that_host(tmp_path,
                                                                             monkeypatch):
    """The cluster-l40 case (fix round 2): the record stores the host's identity, so the run is
    not VOID T_LEVEL_RECORD_HOST."""
    raw, _rec = cpufreq_record(NO_CPUFREQ)
    rd = v11_run(tmp_path, monkeypatch, record=raw)
    tsv.edit_manifest(rd, APPTAINER_NO_CPUFREQ)
    assert cpufreq_voids(validate(rd)) == []


def test_the_server_must_have_verified_with_the_pinned_gmpy2(tmp_path, monkeypatch):
    """D2 and item 26: the server's own verifier line names gmpy2 at the pin."""
    rd = v11_run(tmp_path, monkeypatch)
    log = rd / "server.log"
    log.write_text(log.read_text().replace("gmpy2 2.2.1", "gmpy2 2.2.0"))
    assert "SERVER_VERIFIER" in voids(validate(rd))


def test_a_hashcash_batch_size_off_the_pin_is_void(tmp_path, monkeypatch):
    def wrong(legit, attackers):
        for rows in attackers.values():
            for r in rows:
                r.setdefault("backend_metrics", {})["batch_size"] = 256
    out = validate(v11_run(tmp_path, monkeypatch, arm="hashcash", rows_edit=wrong))
    assert "HASHCASH_BATCH_SIZE" in voids(out)


def test_a_client_killed_by_a_timeout_wrapper_is_void(tmp_path, monkeypatch):
    """Item 19: a --duration client exits 0 or 1; 124 is a timeout wrapper's."""
    rd = v11_run(tmp_path, monkeypatch)
    (rd / "ctrl" / "legit-1.exit").write_text("124\n")
    assert "CLIENT_EXIT" in voids(validate(rd))


def test_a_legit_host_that_misses_the_attack_is_void(tmp_path, monkeypatch):
    """Item 19: coverage >= the policy's minimum (D5: 0.9)."""
    def short(legit, _attackers):
        legit["legit-1"][:] = legit["legit-1"][:5]
    assert "LEGIT_COVERAGE" in voids(validate(v11_run(tmp_path, monkeypatch, rows_edit=short)))


def test_a_drifting_attack_is_void(tmp_path, monkeypatch):
    """Item 19: the drift policy, blocks of the level's drift_block_s: attacker-1 stops halfway
    (attacker-2 keeps the attack window whole)."""
    def drift(_legit, attackers):
        for proc in ("attacker-1-w1", "attacker-1-w2"):
            attackers[proc][:] = attackers[proc][:len(attackers[proc]) // 2]
    assert "ATTACK_DRIFT" in voids(validate(v11_run(tmp_path, monkeypatch, rows_edit=drift)))


def test_a_monitor_stall_in_the_steady_window_is_void(tmp_path, monkeypatch):
    """Item 19: the stall policy's max_gap_s."""
    rd = v11_run(tmp_path, monkeypatch)
    path = rd / "docker-stats.csv"
    lines = path.read_text().splitlines()
    gone = {f"{tsv.utc(tsv.T0 + s)}" for s in range(60, 66)}
    path.write_text("\n".join(l for l in lines if not any(g in l for g in gone)) + "\n")
    assert "MONITOR_STALL" in voids(validate(rd))


@pytest.mark.parametrize("busy,flagged,void", [(0.45, True, False), (0.51, False, True)])
def test_the_saturation_policy_of_the_manifest(tmp_path, monkeypatch, busy, flagged, void):
    """Items 23 and 24 (override 1)."""
    out = validate(v11_run(tmp_path, monkeypatch, busy=busy))
    assert ("SERVER_SATURATED" in voids(out)) == void
    assert ("SERVER_BUSY_HIGH" in {f["code"] for f in out["report"].get("flags", [])}) == flagged


def test_a_pow_defense_off_run_that_challenged_is_void(tmp_path, monkeypatch):
    """Item 12: the PoW server's counters prove the baseline never challenged."""
    rd = v11_run(tmp_path, monkeypatch, arm="hashcash", k=1, defense="off")
    tsv.edit_csv(rd / "metrics.csv", lambda rows: rows[-1].update(phase_a_challenge_issued="3"))
    assert "DEFENSE_ENGAGED" in voids(validate(rd))


def test_a_v11_row_without_its_run_id_is_void(tmp_path, monkeypatch):
    """CLIENT_RUN_ID (C2 contract: enforced from v11)."""
    def drop(legit, _attackers):
        legit["legit-1"][0]["run_id"] = ""
    assert "CLIENT_RUN_ID" in voids(validate(v11_run(tmp_path, monkeypatch, rows_edit=drop)))


# --- the aggregator and the RF (schema 7) ------------------------------------------------------

def v11_entry(tmp_path, monkeypatch, name, *, arm, level, k, defense="on", run_idx=1):
    base = tmp_path / name
    base.mkdir()
    rd = v11_run(base, monkeypatch, arm=arm, level=level, k=k, defense=defense,
                 run_idx=run_idx)
    return (f"{arm}-defense-off" if defense == "off" else arm, k, run_idx,
            rd.relative_to(tmp_path).as_posix())


def test_the_v11_aggregate_end_to_end(tmp_path, monkeypatch):
    """Items 9, 12, 13, 15, 16, 24 and 25: leveled cells, each arm's RF against its own
    baseline (the PoW one at k = 1 for every k), the record in the provenance, the attackers'
    lockout, the server load and every process's throughput, the quiet cohort."""
    entries = [v11_entry(tmp_path, monkeypatch, f"v{i}", arm="vdf", level="L2", k=2, run_idx=i)
               for i in (1, 2)]
    entries += [v11_entry(tmp_path, monkeypatch, f"vo{i}", arm="vdf", level="L0", k=2,
                          defense="off", run_idx=i) for i in (1, 2)]
    entries += [v11_entry(tmp_path, monkeypatch, f"h{i}", arm="hashcash", level="L2", k=2,
                          run_idx=i) for i in (1, 2)]
    entries += [v11_entry(tmp_path, monkeypatch, f"ho{i}", arm="hashcash", level="L0", k=1,
                          defense="off", run_idx=i) for i in (1, 2)]
    out = tagg.aggregate(tmp_path, entries)
    assert {"vdf/k=2/L2", "hashcash/k=2/L2", "vdf-defense-off/k=2",
            "hashcash-defense-off/k=1"} <= set(out["cells"])
    vdf_rf = out["reduction_factor"]["vdf"]
    hc_rf = out["reduction_factor"]["hashcash"]
    assert vdf_rf and hc_rf and "equix" not in out["reduction_factor"]
    cell = out["cells"]["hashcash/k=2/L2"]
    assert cell["attackers"]["lockout"]["attempts"] > 0
    assert cell["runs"]["server_load"]["runs_measured"] == 2
    # one process per attacker host on a PoW arm: 2 hosts x 2 runs
    assert cell["attackers"]["process_throughput"]["n"] == 4
    assert "quiet" in cell["legit"]["cohorts"]
    raw, rec = host_record()
    assert (out["provenance"]["t_level_record_id"],
            out["provenance"]["t_level_record_sha256"]) == (
        rec["record_id"], hashlib.sha256(raw).hexdigest())


def test_runs_index_takes_the_pow_defense_off_arms(tmp_path):
    """Item 12: a PoW defense-off run is indexed under its arm's label, in its own directory."""
    rel = "experiments/results/pow-hashcash/seed-comparison/b/defense-off/20261006T170000Z_r1"
    (tmp_path / rel).mkdir(parents=True)
    shutil_layout(tmp_path)
    index = runs_index.add(str(tmp_path / "runs.json"), repo_root=str(tmp_path), experiment="b",
                           arm="hashcash-defense-off", k=1, run_idx=1, run_dir=rel)
    assert index["runs"][0]["arm"] == "hashcash-defense-off"
    with pytest.raises(runs_index.RunsIndexError):
        runs_index.add(str(tmp_path / "runs2.json"), repo_root=str(tmp_path), experiment="b",
                       arm="hashcash", k=1, run_idx=1, run_dir=rel)


def shutil_layout(root):
    """The results layout helper the runs index loads from a checkout."""
    dest = pathlib.Path(root) / "scripts" / "lib" / "results_layout.py"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text((PROJECT_ROOT / "scripts" / "lib" / "results_layout.py").read_text())


# --- the driver (schema 7) ---------------------------------------------------------------------

def v11_rig(rig):
    """The driver's rig on the v11 fixture: 28 cores, every v11 container's cgroup scope, the
    record, a calibration check of the edited manifest; the v10 counts unset."""
    root, tmp_path, env = rig
    topo = trc.build_sysfs(tmp_path / "topo28", trc.one_thread_per_core(CORES))
    raw = host_record()[0]
    put_record(root, raw)
    cal = trc.bind_edited_calibration(root, topo, lambda d: install_v11(d, raw))
    trc.add_scopes(tmp_path / "cg", [f"as151h-legit-{i}-10.151.0.10{i}" for i in (2, 3, 4)]
                   + ["as152h-attacker-2-10.152.0.102"])
    for key in ("LEGIT_COUNT", "ATTACKER_COUNT"):
        env.pop(key)
    env.update(CPU_TOPOLOGY_ROOT=str(topo), CALCHECK_RUN=cal["calcheck_rel"], LEGIT_HOSTS="4",
               ATTACKER_HOSTS="2")
    return root, tmp_path, env


def test_the_driver_runs_a_pow_baseline_of_a_v11_manifest(rig):
    """Items 12 and 20 at the driver: DEFENSE=off on a PoW arm under schema 7, at the
    defense-off level, indexed as hashcash-defense-off."""
    root, _tmp_path, env = v11_rig(rig)
    env.update(ARM="hashcash", ATTACKER_K="1", DEFENSE="off", T_LEVEL="L0", EXPERIMENT="b11")
    r = trc.drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (rd,) = (root / "experiments/results/pow-hashcash/seed-comparison/b11/defense-off").iterdir()
    m = manifest_dict((rd / "run_manifest.txt").read_text())
    assert (m["defense"], m["t_level"], m["attacker_k"]) == ("off", "L0", "1")
    index = trc.read_index(root, "b11")
    assert [(e["arm"], e["k"]) for e in index["runs"]] == [("hashcash-defense-off", 1)]


def test_the_driver_passes_the_level_to_the_render(rig):
    """Item 1 at the driver: T_LEVEL reaches the render; the server runs the level's T."""
    root, _tmp_path, env = v11_rig(rig)
    env.update(T_LEVEL="L2", EXPERIMENT="b11")
    r = trc.drive(env)
    assert r.returncode == 0, r.stdout + r.stderr
    (rd,) = (root / "experiments/results/exp-pc/b11/stateless").iterdir()
    m = manifest_dict((rd / "run_manifest.txt").read_text())
    assert (m["t_level"], m["base_t"]) == ("L2", str(LEVELS["L2"]))


# --- the wiring table (owner's B1/C2 condition 3) ----------------------------------------------

WIRING = {
    1: ["test_the_t_level_record_gives_the_levels_and_the_gate",
        "test_a_render_runs_its_level_at_its_t_and_records_the_record",
        "test_a_rendered_v11_run_is_valid", "test_the_driver_passes_the_level_to_the_render"],
    2: ["test_a_render_runs_its_level_at_its_t_and_records_the_record",
        "test_a_v11_value_off_the_manifest_is_void"],
    3: ["test_a_failed_gate_is_recorded_and_refuses_no_level",       # owner decision B2 (a)
        "test_a_failed_gate_is_reported_and_voids_no_run",
        "test_a_manifest_that_misstates_the_records_gate_is_void"],
    4: ["test_k_8_is_refused_at_l0", "test_the_levels_k_set_decides", "test_k_8_at_l0_is_void"],
    5: ["test_the_clients_are_time_bounded_with_their_levels_timeouts_and_abandon",
        "test_rows_off_their_solve_timeout_or_abandon_flag_are_void"],
    6: ["test_the_clients_are_time_bounded_with_their_levels_timeouts_and_abandon",
        "test_rows_off_their_solve_timeout_or_abandon_flag_are_void",
        "test_a_v11_value_off_the_manifest_is_void"],
    7: ["test_the_lockout_block_attributes_the_tokens_lost_at_l2",
        "test_the_v11_aggregate_end_to_end"],
    8: ["test_the_per_level_work_pins_are_the_records_own_mappings",
        "test_rows_at_another_level_are_void", "test_a_rendered_v11_run_is_valid"],
    9: ["test_the_v11_aggregate_end_to_end"],
    10: ["test_a_render_runs_its_level_at_its_t_and_records_the_record",
          "test_a_server_at_another_t_is_void"],
    11: ["test_a_record_of_another_host_is_refused",
          "test_a_run_whose_record_names_another_host_is_void",
          "test_a_record_that_does_not_fit_is_refused"],
    12: ["test_a_pow_defense_off_baseline_renders_one_process_in_its_own_directory",
          "test_a_pow_defense_off_run_that_challenged_is_void",
          "test_runs_index_takes_the_pow_defense_off_arms",
          "test_the_driver_runs_a_pow_baseline_of_a_v11_manifest",
          "test_the_v11_aggregate_end_to_end"],
    13: ["test_the_v11_aggregate_end_to_end"],
    14: ["test_a_render_runs_its_level_at_its_t_and_records_the_record",
          "test_the_lockout_block_attributes_the_tokens_lost_at_l2"],
    15: ["test_the_v11_aggregate_end_to_end"],
    16: ["test_the_v11_aggregate_end_to_end"],
    17: ["test_the_clients_are_time_bounded_with_their_levels_timeouts_and_abandon",
          "test_a_v11_value_off_the_manifest_is_void"],
    18: ["test_the_clients_are_time_bounded_with_their_levels_timeouts_and_abandon"],
    19: ["test_a_rendered_v11_run_is_valid", "test_a_client_killed_by_a_timeout_wrapper_is_void",
          "test_a_legit_host_that_misses_the_attack_is_void", "test_a_drifting_attack_is_void",
          "test_a_monitor_stall_in_the_steady_window_is_void"],
    20: ["test_a_pow_defense_off_baseline_renders_one_process_in_its_own_directory",
         "test_a_defense_off_run_is_the_manifests_baseline",
         "test_the_driver_runs_a_pow_baseline_of_a_v11_manifest"],
    21: ["test_the_run_manifest_records_the_timeline_keys_the_rf_reads",
         "test_the_v11_aggregate_end_to_end"],
    22: ["test_the_clients_are_time_bounded_with_their_levels_timeouts_and_abandon"],
    23: ["test_every_schema_7_section_is_required_and_checked",
         "test_the_saturation_policy_of_the_manifest"],
    24: ["test_the_saturation_policy_of_the_manifest", "test_the_v11_aggregate_end_to_end"],
    25: ["test_a_rendered_v11_run_is_valid", "test_the_v11_aggregate_end_to_end"],
    26: ["test_the_server_flags_and_the_gmpy2_install", "test_a_v11_value_off_the_manifest_is_void",
         "test_the_server_must_have_verified_with_the_pinned_gmpy2"],
    27: ["test_the_clients_are_time_bounded_with_their_levels_timeouts_and_abandon",
         "test_rows_off_their_solve_timeout_or_abandon_flag_are_void"],
}


def test_every_pending_item_names_its_wiring_tests():
    assert sorted(WIRING) == list(range(1, 28))
    names = {name for name, value in globals().items()
             if name.startswith("test_") and callable(value)}
    missing = {item: [t for t in tests if t not in names] for item, tests in WIRING.items()}
    assert not any(missing.values()), missing
