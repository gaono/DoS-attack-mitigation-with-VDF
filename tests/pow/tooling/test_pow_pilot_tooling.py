"""Tests for the shared PoW run tooling (readiness plan 13.6-13.8, phase C1):
environment probe, run manifest writer and self-excluding artifact hasher."""

import hashlib
import json
import os
import re

import pytest

from experiments.scripts.pow_pilot import environment, hashes, manifest


# --- environment probe (13.7) ---------------------------------------------------

def test_environment_block_schema_and_hostname_never_raw():
    env = environment.probe_environment(hostname="secret-host-name")
    assert environment.validate_environment(env) == []
    assert set(environment.REQUIRED_FIELDS) <= set(env)
    dumped = json.dumps(env)
    assert "secret-host-name" not in dumped
    assert env["hostname_salted_sha256"] == hashlib.sha256(
        environment.HOSTNAME_SALT + b"secret-host-name").hexdigest()
    assert env["hostname_run_suffix"] == hashlib.sha256(b"secret-host-name").hexdigest()[:8]
    assert env["affinity"] == sorted(os.sched_getaffinity(0))
    assert set(env["tools"]) == set(environment.TOOLS)
    assert all(isinstance(v, bool) for v in env["tools"].values())


def test_environment_null_field_requires_a_reason():
    env = environment.probe_environment()
    env["virtualization"] = None
    env["null_reasons"].pop("virtualization", None)
    assert "virtualization is null without a reason" in environment.validate_environment(env)
    env["null_reasons"]["virtualization"] = "systemd-detect-virt absent"
    assert environment.validate_environment(env) == []
    env["null_reasons"]["kernel"] = "bogus"  # a reason for a field that HAS a value
    assert "kernel has a null reason but a value" in environment.validate_environment(env)
    del env["kernel"]
    assert "missing field kernel" in environment.validate_environment(env)


def test_environment_unavailable_tool_is_null_with_reason(monkeypatch):
    monkeypatch.setattr(environment, "_run_text", lambda argv: (None, f"{argv[0]}: missing"))
    env = environment.probe_environment()
    assert env["virtualization"] is None and env["lscpu"] is None
    assert env["null_reasons"]["lscpu"] == "lscpu: missing"
    assert environment.validate_environment(env) == []


def test_environment_write_never_overwrites(tmp_path):
    out = tmp_path / "environment.json"
    assert environment.main(["--out", str(out)]) == 0
    before = out.read_bytes()
    assert environment.main(["--out", str(out)]) == 3
    assert out.read_bytes() == before


def test_run_id_format():
    run_id = environment.make_run_id("local-development", now=0, hostname="h")
    assert run_id == "19700101T000000Z-local-development-" + hashlib.sha256(b"h").hexdigest()[:8]
    assert re.match(r"^\d{8}T\d{6}Z-target-[0-9a-f]{8}$", environment.make_run_id("target"))


# --- artifact hasher (13.8) -----------------------------------------------------------

def _run_dir(tmp_path):
    d = tmp_path / "run"
    (d / "sub").mkdir(parents=True)
    (d / "b.txt").write_text("bravo")
    (d / "a.json").write_text("{}")
    (d / "sub" / "c.csv").write_text("x,y\n")
    return d


def test_hasher_round_trip_sorted_self_excluding_external_hash(tmp_path):
    d = _run_dir(tmp_path)
    own = hashes.write_sums(d)
    doc = json.loads((d / hashes.SUMS_NAME).read_text())
    paths = [e["path"] for e in doc["files"]]
    assert paths == ["a.json", "b.txt", "sub/c.csv"]  # sorted, relative POSIX, no duplicate
    assert hashes.SUMS_NAME not in paths  # never lists itself
    assert doc["files"][1] == {"path": "b.txt", "bytes": 5,
                               "sha256": hashlib.sha256(b"bravo").hexdigest()}
    assert own == hashes.sha256_file(d / hashes.SUMS_NAME)  # recorded externally by the caller
    assert own not in (d / hashes.SUMS_NAME).read_text()
    assert hashes.verify_sums(d) == []
    with pytest.raises(FileExistsError):
        hashes.write_sums(d)  # written once, last


def test_hasher_rejection_classes(tmp_path):
    d = _run_dir(tmp_path)
    hashes.write_sums(d)
    (d / "b.txt").write_text("BRAVO")
    assert hashes.verify_sums(d) == [(hashes.HASH_CHANGED, "b.txt")]
    (d / "b.txt").unlink()
    assert hashes.verify_sums(d) == [(hashes.MISSING_FILE, "b.txt")]
    (d / "b.txt").write_text("bravo")
    (d / "late.log").write_text("appeared after hashing")
    assert hashes.verify_sums(d) == [(hashes.UNLISTED_ARTIFACT, "late.log")]
    (d / "late.log").unlink()
    assert hashes.verify_sums(d, required=["manifest.json"]) == [
        (hashes.UNLISTED_ARTIFACT, "manifest.json")]
    doc = json.loads((d / hashes.SUMS_NAME).read_text())
    doc["files"].append(dict(doc["files"][0]))
    (d / hashes.SUMS_NAME).write_text(json.dumps(doc))
    codes = [c for c, _ in hashes.verify_sums(d)]
    assert hashes.DUPLICATE_PATH in codes and hashes.NOT_SORTED in codes


def test_hasher_rejects_self_listing_and_malformed(tmp_path):
    d = _run_dir(tmp_path)
    hashes.write_sums(d)
    doc = json.loads((d / hashes.SUMS_NAME).read_text())
    doc["files"].append({"path": hashes.SUMS_NAME, "sha256": "0" * 64, "bytes": 1})
    (d / hashes.SUMS_NAME).write_text(json.dumps(doc))
    assert (hashes.SELF_LISTED, hashes.SUMS_NAME) in hashes.verify_sums(d)
    (d / hashes.SUMS_NAME).write_text("not json")
    assert hashes.verify_sums(d)[0][0] == hashes.MALFORMED


def test_hasher_cli(tmp_path, capsys):
    d = _run_dir(tmp_path)
    assert hashes.main(["write", str(d)]) == 0
    assert "sha256=" in capsys.readouterr().out
    assert hashes.main(["verify", str(d)]) == 0
    (d / "a.json").write_text("[]")
    assert hashes.main(["verify", str(d)]) == 1
    assert "HASH_CHANGED a.json" in capsys.readouterr().out


def test_promote_redacts_and_refuses(tmp_path):
    src = tmp_path / "20260101T000000Z-local-development-abcd1234"
    src.mkdir()
    home = "/home/someone"
    (src / "manifest.json").write_text(json.dumps({
        "run_id": "r", "worker_pids": [1, 2], "master_key_file": f"{home}/k/master.key",
        "nested": {"pid": 7, "keep": f"{home}/repo/x"}, "launched_commands": ["a"]}))
    report = hashes.promote(src, tmp_path / "out", ["manifest.json"], hostname="hostxyz",
                            home=home)
    promoted = json.loads((tmp_path / "out" / "manifest.json").read_text())
    assert promoted == {"run_id": "r", "nested": {"keep": "<HOME>/repo/x"}}
    entry = report["files"][0]
    assert entry["redacted_keys"] == ["launched_commands", "master_key_file", "pid", "worker_pids"]
    assert entry["source_sha256"] != entry["promoted_sha256"]
    assert (tmp_path / "out" / "PROMOTION.json").is_file()

    for name, text, rule in (
            ("host.json", '{"note": "ran on hostxyz"}', "hostname"),
            ("ip.json", '{"peer": "10.1.2.3"}', "ip_address"),
            ("key.json", '{"k": "AKIAABCDEFGHIJKLMNOP"}', "aws_access_key"),
            ("path.json", '{"p": "/root/secret/file"}', "absolute_personal_path")):
        (src / name).write_text(text)
        with pytest.raises(hashes.PromotionRefused) as err:
            hashes.promote(src, tmp_path / f"out-{name}", [name], hostname="hostxyz", home=home)
        assert [h[1] for h in err.value.hits] == [rule]
        assert not (tmp_path / f"out-{name}").exists()  # nothing written on refusal
    ok = hashes.scan_text('{"peer": "127.0.0.1"}', hostname="hostxyz", home=home)
    assert ok == []


def test_promote_refuses_dryrun_roots(tmp_path):
    src = tmp_path / "dryrun-20260101T000000Z-x"
    src.mkdir()
    (src / "a.json").write_text("{}")
    with pytest.raises(hashes.PromotionRefused, match="dry-run"):
        hashes.promote(src, tmp_path / "out", ["a.json"])


# --- manifest writer (13.6) ---------------------------------------------------------------

def _manifest_fields(**over):
    fields = dict(
        run_type="pilot", run_id="r1", cell_id="hc-persist-w2",
        environment_class="local-development", git_head_full="a" * 40, dirty_tree=False,
        calibration_id="hashcash-localdev-20260101-1", calibration_digest="b" * 32,
        calibration_record_sha256="c" * 64, backend="hashcash-sha256", lifecycle="persistent",
        workers_requested=2, batch_size=512, W=5000, H=70000, target_hex="ff",
        **manifest.overshoot_fields(2, 512, 70000),
        growth_model="constant", randomness=0.0, window=3600, max_conn=0, sticky_flag=True,
        epoch_duration=1200, warmup_count=5, measured_count=30, solve_timeout_s=10.0,
        timeout_policy={"multiplier": 20}, cpuset_server="0", cpuset_client_tree="1-5",
        affinity_model="process-tree-taskset", affinity_verification={},
        cpu_accounting={"solve_cpu_method": "worker_process_time"}, survival_analysis=None,
        seeds={"client": 1}, launched_commands={}, environment={"kernel": "k"},
        artifact_paths={})
    fields.update(over)
    return fields


def test_manifest_required_fields_and_configuration_id():
    m = manifest.build_manifest(**_manifest_fields())
    assert set(m) == set(manifest.REQUIRED_FIELDS)
    assert manifest.validate_manifest(m) == []
    assert m["configuration_id"] == manifest.configuration_id(m)  # recomputable
    same_condition = manifest.build_manifest(**_manifest_fields(run_id="r2", seeds={"client": 9}))
    assert same_condition["configuration_id"] == m["configuration_id"]
    for field, value in (("batch_size", 256), ("W", 6000), ("cpuset_client_tree", "1-4"),
                         ("workers_requested", 4), ("git_head_full", "d" * 40)):
        other = manifest.build_manifest(**_manifest_fields(**{field: value}))
        assert other["configuration_id"] != m["configuration_id"], field


def test_manifest_rejects_bad_input():
    fields = _manifest_fields()
    del fields["W"]
    with pytest.raises(ValueError, match="missing"):
        manifest.build_manifest(**fields)
    with pytest.raises(ValueError, match="unknown manifest fields"):
        manifest.build_manifest(**_manifest_fields(extra=1))
    for over, text in (({"run_type": "calibration"}, "run_type"),
                       ({"git_head_full": "abc1234"}, "40 lowercase hex"),
                       ({"cpuset_server": "zero"}, "cpuset_server"),
                       ({"dirty_tree": "no"}, "dirty_tree"),
                       ({"environment_class": "aws"}, "environment_class")):
        with pytest.raises(ValueError, match=text):
            manifest.build_manifest(**_manifest_fields(**over))
    m = manifest.build_manifest(**_manifest_fields())
    m["batch_size"] = 4096  # tampering a controlled field breaks the id
    assert "configuration_id does not match the controlled fields" in manifest.validate_manifest(m)


def test_manifest_never_records_key_bytes(tmp_path):
    key = bytes(range(32))
    ok = manifest.build_manifest(**_manifest_fields(
        launched_commands={"server": ["--master-key-file", "run/master.key"]}))
    manifest.write_manifest(tmp_path / "manifest.json", ok, secrets=[key])  # the PATH is fine
    for leaked in (key.hex(), __import__("base64").b64encode(key).decode()):
        bad = manifest.build_manifest(**_manifest_fields(artifact_paths={"oops": leaked}))
        with pytest.raises(ValueError, match="secret bytes"):
            manifest.write_manifest(tmp_path / "bad.json", bad, secrets=[key])
        assert not (tmp_path / "bad.json").exists()
    with pytest.raises(FileExistsError):
        manifest.write_manifest(tmp_path / "manifest.json", ok)


def test_cpuset_and_taskset_parsing():
    assert manifest.parse_cpuset("1-5") == frozenset({1, 2, 3, 4, 5})
    assert manifest.parse_cpuset("0,2-3") == frozenset({0, 2, 3})
    for bad in ("", "a", "5-1", "1,,2", "1-", None, 3):
        with pytest.raises(ValueError):
            manifest.parse_cpuset(bad)
    assert manifest.parse_taskset_output("pid 12's current affinity list: 1-5\n") == \
        manifest.parse_cpuset("1,2,3,4,5")  # parsed, never text-compared
    with pytest.raises(ValueError):
        manifest.parse_taskset_output("taskset: failed")


def test_overshoot_fields_zero_for_one_worker():
    one = manifest.overshoot_fields(1, 4096, 70000)
    assert one["post_win_overshoot_bound"] == 0 and one["post_win_overshoot_ratio"] == 0.0
    assert one["configuration_batch_budget"] == 4096
    four = manifest.overshoot_fields(4, 512, 70000)
    assert four["post_win_overshoot_bound"] == 1536
    assert four["post_win_overshoot_ratio"] == pytest.approx(1536 / 70000)
    assert four["configuration_batch_ratio"] == pytest.approx(2048 / 70000)
    with pytest.raises(ValueError):
        manifest.overshoot_fields(0, 512, 70000)


def test_run_references(tmp_path):
    (tmp_path / "calibration" / "local-development" / "r-1").mkdir(parents=True)
    assert manifest.resolve_run_dir("r-1", tmp_path).name == "r-1"
    assert manifest.resolve_run_dir("absent", tmp_path) is None  # offline, not an error
    (tmp_path / "pilot" / "local-development" / "r-1").mkdir(parents=True)
    with pytest.raises(ValueError, match="ambiguous"):
        manifest.resolve_run_dir("r-1", tmp_path)
    assert manifest.split_run_reference("run://r-1/raw_samples.csv") == ("r-1", "raw_samples.csv")
    for bad in ("run://r-1", "run://r-1/../x", "run://r-1/a\\b", "docs/x", "run://r-1//x"):
        with pytest.raises(ValueError):
            manifest.split_run_reference(bad)
    with pytest.raises(ValueError):
        manifest.resolve_run_dir("../etc", tmp_path)


def test_git_head_is_full_hash():
    head = manifest.git_head_full()
    assert re.match(r"^[0-9a-f]{40}$", head)
    assert manifest.FOUNDATION_COMMIT == "5ed3d3711c724d72ced63e313a5ab959a459aba2"  # pre-rewrite 843bbf1
