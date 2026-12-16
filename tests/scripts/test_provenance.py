"""F-05: complete run provenance in new split manifests (schema_version 2).

Real short runner runs (64-bit modulus) record, under "provenance", the git state
(HEAD, branch, dirty flag, hash of `git diff HEAD`), the interpreter and dependency
versions, the host (OS, kernel, CPU, RAM, WSL/container), the invocation, the
effective configuration, the requested and effective VDF parameters, the seed,
sample counts, concurrency and timeouts, and the run-local log paths; and under
"run_lifecycle" the UTC start/end and the completion state, finalized atomically.
Old (schema_version 1) manifests validate exactly as before. No secret is recorded.
"""

import copy
import hashlib
import importlib.metadata
import json
import os
import platform
import shutil
import socket
import subprocess
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split import provenance  # noqa: E402
from scripts.split.manifest import (  # noqa: E402
    SCHEMA_VERSION, compute_configuration_id, generate_manifest, write_json_atomic)
from scripts.split.split_experiment_runner import RunConfig, run_experiment  # noqa: E402
from scripts.split.validate_split_run import validate_run  # noqa: E402
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402

MASTER_KEY_HEX = "f0" * 32
FROZEN_RUN = ("experiments/results/misc/audit-runs/readiness-review-20261004T163908Z/"
              "pilot_vdf_20261004T165209Z/split-accumulation/stateful/"
              "pilot_vdf_20261004T165209Z_stateful")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _cfg(td, params, mode, run_id, **kw):
    o = {"experiment_type": "accumulation", "selector_mode": mode, "fixed_t": 100,
         "max_pending": 100, "legit_count": 2, "legit_interval": 0, "legit_jitter": 0,
         "attack_count": 0, "warmup_secs": 0, "grace_secs": 1, "server_port": _free_port(),
         "pending_ttl": 900, "metrics_interval": 1, "drain_timeout": 5, "max_conn": 0,
         "wall_clock_timeout": 120, "params_file": str(params), "result_base": str(td),
         "run_id": run_id, "seed": 7}
    o.update(kw)
    return RunConfig(o, repo_root=PROJECT_ROOT)


def _git(*args):
    return subprocess.run(["git", "-C", PROJECT_ROOT, *args], capture_output=True,
                          check=True).stdout


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    td = tmp_path_factory.mktemp("f05_runs")
    params = td / "params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    porcelain_before = _git("status", "--porcelain")
    out = {"params": params, "td": td}
    cfg = _cfg(td, params, "stateful", "f05_stateful")
    out["stateful"] = (run_experiment(cfg, log_fn=lambda _m: None), cfg)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("VDF_MASTER_KEY", MASTER_KEY_HEX)
        cfg = _cfg(td, params, "stateless", "f05_stateless")
        invocation = {"launcher": "run_split_accumulation_stateless.sh",
                      "argv": ["split_experiment_runner.py", "--selector-mode", "stateless"],
                      "cwd": PROJECT_ROOT, "requested": {"selector_mode": "stateless"}}
        out["stateless"] = (run_experiment(cfg, log_fn=lambda _m: None,
                                           invocation=invocation), cfg)
    cfg = _cfg(td, params, "stateful", "f05_failed", server_port=1)
    out["failed"] = (run_experiment(cfg, log_fn=lambda _m: None), cfg)
    out["porcelain"] = porcelain_before
    return out


def _manifest(cfg):
    with open(cfg.lifecycle_paths()["manifest"]) as f:
        return json.load(f)


def test_new_manifest_is_schema_2_with_typed_provenance(runs):
    status, cfg = runs["stateful"]
    assert status["execution_outcome"] == "EXECUTION_SUCCEEDED", status
    m = _manifest(cfg)
    assert m["schema_version"] == SCHEMA_VERSION == 2
    assert provenance.validate_provenance(m) == []
    p = m["provenance"]
    assert p["schema_version"] == 1
    for block in ("git", "python", "dependencies", "environment", "platform", "invocation",
                  "configuration", "vdf_parameters", "run_parameters", "log_paths",
                  "server_runtime", "secrets"):
        assert isinstance(p[block], dict), block
    # git state of the repository the run used
    assert p["git"]["head"] == m["repo_revision"] == _git("rev-parse", "HEAD").decode().strip()
    assert p["git"]["branch"] == _git("symbolic-ref", "--short", "-q", "HEAD").decode().strip()
    assert p["git"]["dirty_tree"] is bool(runs["porcelain"].strip())
    # interpreter and dependencies
    assert p["python"]["executable"] == sys.executable
    assert p["python"]["version"] == platform.python_version()
    assert p["dependencies"]["packages"]["pycryptodome"]["installed"] == \
        importlib.metadata.version("pycryptodome")
    assert p["dependencies"]["packages"]["pycryptodome"]["required"] == "==3.22.0"
    # host
    env = p["environment"]
    assert env["kernel"] == platform.release() and env["machine"] == platform.machine()
    assert env["nproc"] == os.cpu_count()
    assert isinstance(p["platform"]["wsl"], bool) and isinstance(p["platform"]["container"], bool)
    # lifecycle
    lc = m["run_lifecycle"]
    assert lc["completion_state"] == "EXECUTION_SUCCEEDED"
    assert lc["started_utc"] == m["timestamp_utc"] <= lc["finished_utc"]
    assert lc["duration_s"] >= 0
    # host mode without a monitor: the provenance check passes and the run stops at the
    # (unchanged) research docker-stats requirement
    result = validate_run(cfg.result_dir, cfg.validator_expectations())
    assert (result["structured_status"], result["reason_code"]) == (
        "RUN_VOID", "DOCKER_STATS_MISSING"), result
    diagnostic = validate_run(cfg.result_dir,
                              dict(cfg.validator_expectations(), research_run=False))
    assert diagnostic["structured_status"] == "RUN_VALID", diagnostic
    [check] = [d for d in diagnostic["details"]
               if isinstance(d, dict) and d.get("check") == "provenance"]
    assert check["status"] == "passed" and check["completion_state"] == "EXECUTION_SUCCEEDED"


def test_effective_values_match_what_ran(runs):
    _status, cfg = runs["stateful"]
    m = _manifest(cfg)
    p = m["provenance"]
    lp = cfg.lifecycle_paths()
    with open(lp["launched_commands"]) as f:
        server_argv = json.load(f)["server"]
    ran_t = int(server_argv[server_argv.index("--base-t") + 1])
    assert p["vdf_parameters"]["effective"]["server_base_t"] == ran_t == m["fixed_t"]
    assert p["vdf_parameters"]["effective"]["base_t"] == m["base_t"]
    assert p["vdf_parameters"]["effective"]["params_sha256"] == m["params_sha256"]
    assert p["vdf_parameters"]["requested"] == {"fixed_t": 100, "base_t": None}
    with open(lp["legit_client_jsonl"]) as f:
        assert {json.loads(line)["T"] for line in f} == {ran_t}
    assert server_argv[0] == p["python"]["executable"]
    eff = p["configuration"]["effective"]
    assert p["configuration"]["effective_sha256"] == provenance.canonical_sha256(eff)
    assert eff["server_argv"] == server_argv
    rp = p["run_parameters"]
    assert (rp["seed"], rp["legit_count"], rp["attack_count"]) == (7, 2, 0)
    assert rp["drain_timeout"] == 5 and rp["wall_clock_timeout"] == 120
    assert p["log_paths"]["server_logs_dir"] == lp["server_logs_dir"]
    assert os.path.isfile(os.path.join(lp["server_logs_dir"], "dos_detection.log"))
    assert p["server_runtime"] == {"mode": "host", "image": None}


def test_invocation_and_no_secret_recorded(runs):
    _status, cfg = runs["stateless"]
    m = _manifest(cfg)
    inv = m["provenance"]["invocation"]
    assert inv["launcher"] == "run_split_accumulation_stateless.sh"
    assert inv["argv"][1:] == ["--selector-mode", "stateless"]
    assert m["provenance"]["secrets"] == {"master_key_source": "environment"}
    text = json.dumps(m)
    assert MASTER_KEY_HEX not in text and MASTER_KEY_HEX.upper() not in text
    assert socket.gethostname() not in text
    library = _manifest(runs["stateful"][1])["provenance"]["invocation"]
    assert library["launcher"] == "library" and library["argv"] is None
    assert _manifest(runs["stateful"][1])["provenance"]["secrets"] == {
        "master_key_source": "ephemeral"}


def test_failed_run_is_finalized_as_failed(runs):
    status, cfg = runs["failed"]
    assert status["execution_outcome"] == "EXECUTION_FAILED"
    lc = _manifest(cfg)["run_lifecycle"]
    assert lc["completion_state"] == "EXECUTION_FAILED" and lc["finished_utc"]


def test_manifest_writes_leave_no_temporary_files(runs):
    for key in ("stateful", "stateless", "failed"):
        rd = runs[key][1].result_dir
        assert not [n for n in os.listdir(rd) if ".tmp" in n], os.listdir(rd)


def test_write_json_atomic_keeps_the_old_file_on_failure(tmp_path, monkeypatch):
    path = tmp_path / "manifest.json"
    write_json_atomic(str(path), {"v": 1})

    def boom(src, dst):
        raise OSError("simulated rename failure")
    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        write_json_atomic(str(path), {"v": 2})
    assert json.loads(path.read_text()) == {"v": 1}
    assert sorted(os.listdir(tmp_path)) == ["manifest.json"]


def test_configuration_id_is_not_changed_by_provenance(runs):
    _status, cfg = runs["stateful"]
    m = _manifest(cfg)
    bare = {k: v for k, v in m.items() if k not in ("provenance", "run_lifecycle")}
    assert compute_configuration_id(bare) == compute_configuration_id(m) == m["configuration_id"]
    mc = cfg.manifest_config()
    plain = generate_manifest(mc, params_path=cfg.resolved_params_path)
    assert plain["configuration_id"] == m["configuration_id"]


V2_MUTATIONS = {
    "provenance_removed": (lambda m: m.pop("provenance"), "MISSING_REQUIRED_FIELD"),
    "lifecycle_removed": (lambda m: m.pop("run_lifecycle"), "MISSING_REQUIRED_FIELD"),
    "dirty_flag_not_bool": (lambda m: m["provenance"]["git"].update(dirty_tree="no"),
                            "INVALID_FIELD_FORMAT"),
    "head_differs": (lambda m: m["provenance"]["git"].update(head="0" * 40),
                     "INVALID_FIELD_FORMAT"),
    "effective_config_tampered": (
        lambda m: m["provenance"]["configuration"]["effective"].update(seed=999),
        "INVALID_FIELD_FORMAT"),
    "completion_state_unknown": (lambda m: m["run_lifecycle"].update(completion_state="DONE"),
                                 "INVALID_FIELD_FORMAT"),
    "pycryptodome_missing": (
        lambda m: m["provenance"]["dependencies"]["packages"].pop("pycryptodome"),
        "MISSING_REQUIRED_FIELD"),
}


@pytest.mark.parametrize("name", sorted(V2_MUTATIONS))
def test_incomplete_v2_provenance_is_void(runs, tmp_path, name):
    mutate, reason = V2_MUTATIONS[name]
    _status, cfg = runs["stateful"]
    rd = tmp_path / "copy"
    shutil.copytree(cfg.result_dir, rd)
    m = _manifest(cfg)
    mutate(m)
    (rd / "manifest.json").write_text(json.dumps(m, indent=2))
    result = validate_run(str(rd), cfg.validator_expectations())
    assert (result["structured_status"], result["reason_code"]) == ("RUN_VOID", reason), result


def test_old_v1_manifest_validates_as_before():
    rd = os.path.join(PROJECT_ROOT, FROZEN_RUN)
    if not os.path.isdir(rd):
        pytest.skip("frozen readiness-review run not present on this host")
    with open(os.path.join(rd, "manifest.json")) as f:
        assert json.load(f)["schema_version"] == 1
    with open(os.path.join(rd, "run_status.json")) as f:
        recorded = json.load(f)
    result = validate_run(rd)
    assert (result["structured_status"], result["reason_code"]) == (
        recorded["validator_status"], recorded["validator_reason"])
    assert not [d for d in result["details"]
                if isinstance(d, dict) and d.get("check") == "provenance"]


# ------------------------------------------------------------------ git helper

def _make_repo(path):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", HOME=str(path))

    def git(*args):
        return subprocess.run(["git", "-C", str(path), "-c", "user.name=t", "-c",
                               "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                               *args], capture_output=True, check=True, env=env).stdout
    path.mkdir()
    git("init", "-q", "-b", "main")
    (path / "tracked.txt").write_text("one\n")
    git("add", "tracked.txt")
    git("commit", "-q", "-m", "init")
    return git


def test_git_provenance_dirty_flag_and_diff_hash(tmp_path):
    repo = tmp_path / "repo"
    git = _make_repo(repo)
    clean = provenance.git_provenance(str(repo))
    assert clean["dirty_tree"] is False and clean["diff_head_sha256"] is None
    assert clean["branch"] == "main" and len(clean["head"]) == 40

    (repo / "tracked.txt").write_text("two\n")
    dirty = provenance.git_provenance(str(repo))
    diff = git("diff", "HEAD", "--binary", "--no-color", "--no-ext-diff")
    assert dirty["dirty_tree"] is True
    assert dirty["diff_head_sha256"] == hashlib.sha256(diff).hexdigest()
    assert dirty["head"] == clean["head"]

    git("checkout", "-q", "--", "tracked.txt")
    (repo / "new.txt").write_text("x\n")
    untracked = provenance.git_provenance(str(repo))
    assert untracked["dirty_tree"] is True and untracked["untracked_count"] == 1
    assert untracked["diff_head_sha256"] == hashlib.sha256(b"").hexdigest()

    git("checkout", "-q", "--detach")
    assert provenance.git_provenance(str(repo))["branch"] is None

    not_repo = provenance.git_provenance(str(tmp_path / "nowhere"))
    assert not_repo["head"] is None and "head" in not_repo["null_reasons"]


def test_wrappers_label_their_launcher(tmp_path):
    wrapper = tmp_path / "my_wrapper.sh"
    common = os.path.join(PROJECT_ROOT, "scripts", "split", "split_common_args.sh")
    wrapper.write_text(f'source "{common}"\necho "$SPLIT_LAUNCHER"\n')
    out = subprocess.run(["bash", str(wrapper)], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "my_wrapper.sh"


def test_library_call_with_path_values_still_runs(tmp_path):
    """Library callers could pass pathlib.Path values (e.g. result_base) before F-05; the
    recorded request must stay JSON-safe instead of failing the run."""
    params = tmp_path / "params.txt"
    params.write_text(f"{vdf_lib.generate_rsa_modulus_for_setup(32)}\n2\n")
    cfg = _cfg(tmp_path, params, "stateful", "f05_paths", result_base=tmp_path / "res")
    status = run_experiment(cfg, log_fn=lambda _m: None)
    assert status["execution_outcome"] == "EXECUTION_SUCCEEDED", status
    requested = _manifest(cfg)["provenance"]["invocation"]["requested"]
    assert requested["result_base"] == str(tmp_path / "res")
