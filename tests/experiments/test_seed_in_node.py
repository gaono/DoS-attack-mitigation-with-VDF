"""The host-side provenance wrapper of in-container measurements (calibration/in_node.py;
owner mandate of 2026-10-30, §8 items 3-4): the git shim answers only the measurement tools'
queries, with the host's recorded values, and the launch chain is the campaign node's without
its network namespace. Nothing here starts a container."""

import datetime
import itertools
import json
import math
import os
import pathlib
import signal
import subprocess
import sys
import time

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SEED_DIR = PROJECT_ROOT / "experiments" / "seed"
sys.path.insert(0, str(SEED_DIR / "calibration"))
sys.path.insert(0, str(SEED_DIR / "lib"))

import apptainer_backend as ab  # noqa: E402
import campaign_runner as cr  # noqa: E402
import in_node  # noqa: E402
import steady_warmup  # noqa: E402

STATE = {"head": "a" * 40, "branch": "apptainer-backend", "porcelain": "",
         "porcelain_tracked": ""}


CLEAN_SQUEUE = {"node": "cluster-l40", "jobs": [], "error": None}


@pytest.fixture(autouse=True)
def _on_the_l40(monkeypatch):
    """OPEN-a/b (owner, 2026-11-05): in_node measures on cluster-l40 only, inside a Slurm job; the
    tests run as there (a test of another host or none overrides it)."""
    monkeypatch.setattr(cr.socket, "gethostname", lambda: "cluster-l40")
    monkeypatch.setenv("SLURM_JOB_ID", "507")


def shim(tmp_path, state=STATE):
    return in_node.write_shim(str(tmp_path / "shim"), state)


def write_steady(path, cpus, label="m", mhz=4000.0):
    """A warm-up entry made by steady_warmup itself, with a fake clock and cpuinfo (passing for
    a constant ``mhz``; None: the cpus' blocks have no "cpu MHz", so it fails)."""
    now = [0.0]
    text = "".join(f"processor\t: {c}\n" + (f"cpu MHz\t\t: {mhz:.3f}\n" if mhz else "") + "\n"
                   for c in cpus)

    class Workers:
        def exited(self):
            return {}

        def stop(self):
            pass
    return steady_warmup.warm_up(label, cpus, path=str(path), clock=lambda: now[0],
                                 sleep=lambda s: now.__setitem__(0, now[0] + s),
                                 read_cpuinfo=lambda: text, start_workers=lambda c: Workers(),
                                 log=None)


def warmup_path_of(argv):
    """The SEED_STEADY_WARMUP value a launch chain gives the measured command."""
    (value,) = [a.split("=", 1)[1] for a in argv if a.startswith(steady_warmup.ENV + "=")]
    return value


def steady_evidence(path, cpus):
    """The steady_warmup block of a valid in-node record, as in_node.warmup_evidence writes it."""
    write_steady(path, cpus)
    return in_node.warmup_evidence(str(path))


_DOCS = itertools.count()


def fake_pre_gate(cpus, siblings=(), sampler=0, host="cluster-l40"):
    """A passed pre_gate block (owner decision B), as in_node.pre_launch_gate stores it."""
    gated = sorted(set(cpus) | set(siblings))
    ref = {"path": "/r/gate-x/gate-samples.csv", "sha256": "a" * 64}
    return {"schema": in_node.PRE_GATE_SCHEMA, "host": host,
            "window_policy": cr.window_policy_for(host)["name"],
            "threshold": cr.GATE_THRESHOLD, "seconds": cr.GATE_SECONDS,
            "subwindow_s": cr.GATE_SUBWINDOW_S, "sample_interval_s": cr.SAMPLE_INTERVAL_S,
            "max_gap_s": cr.MAX_SAMPLE_GAP_S, "measured_cpus": sorted(cpus),
            "sibling_cpus": sorted(siblings), "sampler_cpu": sampler,
            "began_utc": "2026-11-05T00:00:00Z", "passed_utc": "2026-11-05T00:05:00Z",
            "waited_s": 300.0, "contiguous_s": cr.GATE_SECONDS,
            "shares": [{str(c): 0.002 for c in gated} for _ in range(5)], "max_share": 0.002,
            "samples_csv": dict(ref), "foreign_processes": dict(ref, path="/r/f.jsonl"),
            "gate_json": dict(ref, path="/r/gate.json"), "deadline_utc": None,
            "gate_to_launch_s": 0.05, "squeue_other_jobs": dict(CLEAN_SQUEUE),
            "squeue_at_launch": dict(CLEAN_SQUEUE)}


GATE_PIN = {"file": "gate-x.tar.gz", "sha256": "b" * 64, "bytes": 2048, "members": 4}


def patch_gate(monkeypatch, calls):
    """Owner decision B in the run() tests: the pre-launch gate, in_node's affinity and the run
    sampler replaced (the gate itself is tested on its own); ``calls`` records their use."""
    affinity = {"cpus": {64, 65}}
    calls.setdefault("order", [])
    monkeypatch.setattr(cr.socket, "gethostname", lambda: "cluster-l40")
    monkeypatch.setenv("SLURM_JOB_ID", "507")

    def guard(job, where):
        calls["order"].append(f"squeue {where}")
        if calls.get("busy_at") == where:
            raise in_node.GateNotPassed(f"{where}: other Slurm jobs are on cluster-l40: 601")
        return dict(CLEAN_SQUEUE)
    monkeypatch.setattr(in_node, "squeue_guard", guard)
    monkeypatch.setattr(in_node, "_get_affinity", lambda: set(affinity["cpus"]))

    def set_affinity(cpus):
        affinity["cpus"] = set(cpus)
        calls.setdefault("affinity", []).append(sorted(cpus))
    monkeypatch.setattr(in_node, "_set_affinity", set_affinity)

    def gate(gate_dir, *, measured, siblings, sampler_cpu, deadline, job):
        calls["order"].append("gate")
        calls["gate"] = {"dir": gate_dir, "measured": measured, "siblings": siblings,
                         "sampler_cpu": sampler_cpu, "deadline": deadline,
                         "affinity": sorted(affinity["cpus"])}
        if calls.get("gate_fails"):
            raise in_node.GateNotPassed("the pre-launch gate did not pass: test")
        doc = fake_pre_gate(measured, siblings, sampler_cpu)
        doc["gate_to_launch_s"] = None
        return doc, time.monotonic()
    monkeypatch.setattr(in_node, "pre_launch_gate", gate)

    class Sampler:
        def __init__(self, cpus, out_dir, **kw):
            calls["sampler"] = {"cpus": sorted(cpus), "out_dir": out_dir, **kw}
            self.own = kw.get("own")

        def start(self):
            calls["order"].append("sampler")

        def finish(self):
            calls["sampler"]["own_at_end"] = self.own
            return {"schema": in_node.RUN_SAMPLING_SCHEMA, "record_only": True}
    monkeypatch.setattr(in_node, "RunSampler", Sampler)
    monkeypatch.setattr(in_node, "sibling_cpus", lambda cpus: sorted(c + 64 for c in cpus))
    return calls


def valid_doc(tmp_path, cpus=(8,), **over):
    """A written in-node record (the default chain) that passes every refusal."""
    cpus = list(cpus)
    begin = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    host = {"governor": "performance", "boost": "1", "cpufreq_driver": "acpi-cpufreq",
            "boot_id": "b", "kernel": "6.8", "microcode": "0x1",
            "cpu_freq_khz": {str(c): 3700000 for c in cpus}}
    doc = {"schema": in_node.SCHEMA, "cpus": cpus, "exit_code": 0, "wrapper_exit_code": 0,
           "git_changed": [], "clean": True, "refusals": [],
           "image": {"software_key": "3e39", "tree_sha256": "t", "sif_sha256": "s",
                     "verified": True},
           "launch_chain": in_node.launch_argv(unit="in-node-t", cpus=",".join(map(str, cpus)),
                                               apptainer="/a", sandbox="/img",
                                               shim_dir="/tmp/s/shim", binds=[],
                                               argv=["python3", "t.py"]),
           "host_env_start": dict(host), "host_env_end": dict(host),
           "governor_or_boost_changed": False,
           "steady_warmup": steady_evidence(tmp_path / f"warmup-{next(_DOCS)}.jsonl", cpus),
           "pre_gate": fake_pre_gate(cpus), "gate_evidence": dict(GATE_PIN), "flags": []}
    end = datetime.datetime.now(datetime.timezone.utc)
    doc["start"] = {"utc": begin.strftime("%Y-%m-%dT%H:%M:%SZ")}
    doc["end"] = {"utc": end.strftime("%Y-%m-%dT%H:%M:%SZ")}
    doc.update(over)
    return doc


def git(path, *args):
    return subprocess.run(["sh", path, *args], capture_output=True, text=True)


@pytest.mark.parametrize("args, out", [
    (("rev-parse", "HEAD"), "a" * 40 + "\n"),
    (("-C", "/repo", "--no-optional-locks", "rev-parse", "HEAD"), "a" * 40 + "\n"),
    (("status", "--porcelain"), ""),
    (("status", "--porcelain=v1"), ""),
    (("status", "--porcelain", "--untracked-files=no"), ""),
    (("-C", "/repo", "--no-optional-locks", "symbolic-ref", "--short", "-q", "HEAD"),
     "apptainer-backend\n")])
def test_the_shim_answers_the_tools_queries_with_the_recorded_state(tmp_path, args, out):
    r = git(shim(tmp_path), *args)
    assert (r.returncode, r.stdout) == (0, out)


@pytest.mark.parametrize("args", [("diff", "--name-only", "a", "b"), ("cat-file", "-t", "x"),
                                  ("log",), ("rev-parse", "HEAD~1"), ("status",)])
def test_the_shim_refuses_every_other_query(tmp_path, args):
    r = git(shim(tmp_path), *args)
    assert r.returncode == 2 and "not answered" in r.stderr


def test_a_detached_head_has_no_branch(tmp_path):
    r = git(shim(tmp_path, dict(STATE, branch="")), "symbolic-ref", "--short", "-q", "HEAD")
    assert (r.returncode, r.stdout) == (1, "")


def test_a_dirty_porcelain_is_answered_as_recorded(tmp_path):
    state = dict(STATE, porcelain=" M a.py\n?? b\n", porcelain_tracked=" M a.py\n")
    path = shim(tmp_path, state)
    assert git(path, "status", "--porcelain").stdout == " M a.py\n?? b\n"
    assert git(path, "status", "--porcelain", "--untracked-files=no").stdout == " M a.py\n"


def test_the_shim_matches_the_tools_own_git_calls():
    """Every git call of the in-container measurement tools is one the shim answers."""
    calls = {
        "experiments/scripts/pow_pilot/manifest.py": ['"git", *args'],
        "experiments/scripts/pow_equix/pow_equix_probe.py": ['["git", "rev-parse", "HEAD"]'],
        "experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py":
            ['["git", "status", "--porcelain", "--untracked-files=no"]'],
        "experiments/scripts/pow_equix/cores_vs_time.py":
            ['["git", "status", "--porcelain", "--untracked-files=no"]'],
        "experiments/seed/lib/seed_arms.py": ['"git", "-C", repo_root, "--no-optional-locks"'],
    }
    for rel, needles in calls.items():
        text = (PROJECT_ROOT / rel).read_text()
        assert all(n in text for n in needles), rel
    manifest = (PROJECT_ROOT / "experiments/scripts/pow_pilot/manifest.py").read_text()
    assert '_git(["rev-parse", "HEAD"], cwd)' in manifest
    assert '_git(["status", "--porcelain"], cwd)' in manifest
    arms = (PROJECT_ROOT / "experiments/seed/lib/seed_arms.py").read_text()
    for query in ('"rev-parse", "HEAD"', '"status", "--porcelain=v1"',
                  '"symbolic-ref", "--short", "-q", "HEAD"'):
        assert query in arms


def test_the_launch_chain_is_the_nodes_without_a_network_namespace():
    argv = in_node.launch_argv(unit="in-node-x", cpus="24", apptainer="/usr/local/bin/apptainer",
                               sandbox="/img/sandbox", shim_dir="/tmp/s/shim",
                               binds=["/lib/equix"], argv=["python3", "tool.py", "--x"])
    text = " ".join(argv)
    assert argv[:3] == ["systemd-run", "--user", "--scope"]
    assert f"-p CPUWeight={ab.CPU_WEIGHT} -- taskset -c 24 numactl --membind=0 " \
           f"unshare --user --map-root-user -- env -i" in text
    assert "exec --contain --pid --ipc --cleanenv --no-home --pwd" in text
    assert f"--bind {in_node.REPO_ROOT}:{in_node.REPO_ROOT}:rw" in text
    assert "--bind /tmp/s/shim:/tmp/s/shim:ro --bind /lib/equix:/lib/equix:ro" in text
    assert f"--env PATH=/tmp/s/shim:{ab.NODE_PATH}" in text
    assert argv[-7:] == ["/img/sandbox", "setarch", "x86_64", "-R", "python3", "tool.py", "--x"]
    assert "nsenter" not in argv and "sudo" not in argv
    node = " ".join(ab.launch_argv({"apptainer": "/a"}, {
        "unit": "u", "cpus": "24", "env": {}, "hostname": "h", "binds": [], "files": [],
        "run_dir": "/r", "image": {"sandbox": "/img/sandbox"}}, 1))
    assert "--contain --pid --ipc --cleanenv --no-home" in node   # the same container flags


def test_the_wrapper_refuses_a_dirty_tree(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(in_node, "git_state", lambda: dict(STATE, porcelain=" M x\n"))
    assert in_node.main(["run", "--image-key", "host", "--cpus", "72", "--record-dir",
                         str(tmp_path), "--", "true"]) == 1
    assert "not clean" in capsys.readouterr().err


def test_the_wrapper_records_provenance_and_fails_on_a_changed_tree(monkeypatch, tmp_path):
    states = iter([dict(STATE), dict(STATE, head="b" * 40)])
    monkeypatch.setattr(in_node, "git_state", lambda: next(states))
    monkeypatch.setattr(ab, "load_image", lambda d, k: {"sandbox": "/img", "tree_sha256": "t",
                                                         "sif_sha256": "s", "versions": {}})
    monkeypatch.setattr(ab, "_apptainer", lambda: "/usr/local/bin/apptainer")
    monkeypatch.setattr(ab, "linger_state", lambda: "yes")
    patch_gate(monkeypatch, {})
    launched = []

    class Done:
        returncode = 0
    monkeypatch.setattr(in_node.subprocess, "run", lambda argv, **kw: launched.append(argv) or Done())
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    code = in_node.main(["run", "--image-key", "host", "--cpus", "72", "--record-dir",
                         str(tmp_path / "rec"), "--label", "t1", "--no-verify", "--", "true"])
    doc = json.loads((tmp_path / "rec" / "in-node-t1.json").read_text())
    assert code == 1 and doc["git_changed"] == ["head"]
    assert doc["launch_chain"] == launched[0] and doc["image"]["tree_sha256"] == "t"
    assert {"governor", "boost", "cpu_freq_khz"} <= set(doc["host_env_start"])
    assert doc["start"]["local"].endswith(("IST", "IDT"))


# --- owner decision B4: the opt-in slurm-step mode (cluster-l40) --------------------------------

IDMAP = {"uid": [[0, 1020, 1], [1, 1279648, 65536]], "gid": [[0, 1020, 1], [1, 1279648, 65536]]}
CHAIN_KW = dict(unit="in-node-x", cpus="24", apptainer="/usr/local/bin/apptainer",
                sandbox="/img/sandbox", shim_dir="/tmp/s/shim", binds=["/lib/equix"],
                argv=["python3", "tool.py", "--x"])


def test_the_default_chain_is_unchanged_by_the_isolation_option():
    argv = in_node.launch_argv(**CHAIN_KW)
    assert argv == in_node.launch_argv(**CHAIN_KW, isolation="systemd-scope")
    assert argv[:17] == ["systemd-run", "--user", "--scope", "--unit=in-node-x", "--collect",
                         "-p", "CPUWeight=100", "--", "taskset", "-c", "24", "numactl",
                         "--membind=0", "unshare", "--user", "--map-root-user", "--"]
    assert in_node.isolation_problems({"launch_chain": argv}) == []


def test_the_slurm_step_chain_is_the_l40_nodes_without_network_and_uts():
    default = in_node.launch_argv(**CHAIN_KW)
    app = default[default.index("--map-root-user") + 2:]
    argv = in_node.launch_argv(**CHAIN_KW, isolation="slurm-step", holder_pid=4242)
    node = ab.launch_argv({"apptainer": "/a", "isolation_mode": "slurm-step"}, {
        "unit": "in-node-x", "cpus": "24", "env": {}, "hostname": "h", "binds": [], "files": [],
        "run_dir": "/r", "image": {"sandbox": "/img/sandbox"}}, 4242)
    head = node[:node.index("nsenter")]           # srun <SLURM_STEP_FLAGS> ... numactl --membind=0
    assert argv[:len(head)] == head and head[:2] == ["srun", "--overlap"]
    assert argv[len(head):len(head) + 5] == ["nsenter", "--target=4242", "--user",
                                             "--preserve-credentials", "--"]
    assert argv[len(head) + 5:] == app            # the container part is the default's
    assert "systemd-run" not in argv and "unshare" not in argv and "--net" not in argv
    with pytest.raises(in_node.InNodeError):
        in_node.launch_argv(**CHAIN_KW, isolation="slurm-step")
    with pytest.raises(in_node.InNodeError):
        in_node.launch_argv(**CHAIN_KW, isolation="other", holder_pid=1)


def test_the_holder_uses_the_campaign_fabrics_fakeroot_flags():
    argv = in_node.holder_argv(unit="in-node-x", cpus="24", apptainer="/a",
                               fabric_sandbox="/f/sandbox", holder_dir="/tmp/h/holder")
    text = " ".join(argv)
    assert argv[:len(ab.SLURM_STEP_FLAGS) + 3] == ["srun", *ab.SLURM_STEP_FLAGS,
                                                   "--job-name=in-node-x-holder", "--"]
    assert "/a exec " + " ".join(ab.FAKEROOT_FABRIC_FLAGS) + " --bind /tmp/h/holder:/tmp/h/holder:rw /f/sandbox" in text
    assert "APPTAINER_TMPDIR=/tmp/h/holder/apptainer-tmp" in argv and "taskset -c 24" in text
    assert argv[-1] == "echo $$ > /tmp/h/holder/holder.pid; exec sleep infinity"


def valid_step_doc(**iso):
    doc = {"isolation_mode": "slurm-step",
           "launch_chain": in_node.launch_argv(**CHAIN_KW, isolation="slurm-step", holder_pid=7),
           "isolation": {"systemd_run_used": False, "measurement_step": "507.3",
                         "cgroup_path": [{"cgroup": "/j/step_3/user/task_0", "cpu.weight": "100",
                                          "cpu.max": "max 100000"},
                                         {"cgroup": "/j", "cpu.weight": "100", "cpu.max": "max 100000"},
                                         {"cgroup": "/", "cpu.weight": None, "cpu.max": None}],
                         "holder": {"uid_map": IDMAP["uid"], "gid_map": IDMAP["gid"],
                                    "idmap_expected": IDMAP}}}
    doc["isolation"].update(iso)
    return doc


@pytest.mark.parametrize("change, text", [
    ({"systemd_run_used": None}, "systemd_run_used is not false"),
    ({"measurement_step": None}, "step and cgroup were not recorded"),
    ({"cgroup_path": [{"cgroup": "/l", "cpu.weight": None, "cpu.max": "max 100000"}]},
     "cpu controller is off"),
    ({"cgroup_path": [{"cgroup": "/l", "cpu.weight": "100"}, {"cgroup": "/j", "cpu.weight": "50"}]},
     "cpu.weight is not 100 on [('/j', '50')]"),
    ({"cgroup_path": [{"cgroup": "/l", "cpu.weight": "100", "cpu.max": "200000 100000"}]},
     "a cpu.max quota"),
    ({"holder": {"uid_map": [[0, 1020, 1]], "gid_map": IDMAP["gid"], "idmap_expected": IDMAP}},
     "(P-3)"),
])
def test_slurm_step_evidence_is_checked(change, text):
    assert in_node.isolation_problems(valid_step_doc()) == []
    problems = in_node.isolation_problems(valid_step_doc(**change))
    assert any(text in p for p in problems), problems


def test_the_stated_isolation_must_be_the_chains():
    step = valid_step_doc()
    default = {"launch_chain": in_node.launch_argv(**CHAIN_KW)}
    assert in_node.isolation_problems({**default, "isolation_mode": "slurm-step",
                                       "isolation": step["isolation"]})
    assert in_node.isolation_problems({**step, "isolation_mode": "systemd-scope"})
    assert in_node.isolation_problems({**default, "isolation": {}})        # block on a default
    assert in_node.isolation_problems({**step, "isolation_mode": "x"})
    assert in_node.isolation_of(default) == "systemd-scope"


@pytest.mark.parametrize("extra, env, text", [
    (["--isolation", "slurm-step"], {"SLURM_JOB_ID": "507"}, "needs --fabric-image"),
    (["--fabric-image", "/f"], {}, "applies to --isolation slurm-step only"),
    (["--isolation", "slurm-step", "--fabric-image", "/f"], {"SLURM_JOB_ID": ""},
     "needs a Slurm job")])
def test_the_slurm_step_options_are_refused_out_of_place(monkeypatch, tmp_path, capsys, extra,
                                                         env, text):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert in_node.main(["run", "--image-key", "host", "--cpus", "24", "--record-dir",
                         str(tmp_path / "rec"), *extra, "--", "true"]) == 1
    assert text in capsys.readouterr().err and not (tmp_path / "rec").exists()


def fake_step_run(monkeypatch, tmp_path, evidence, measure_rc=0, popen_error=None, warm=True,
                  holder_problems=()):
    """run() under slurm-step with the holder, Slurm and the container replaced."""
    monkeypatch.setattr(in_node, "git_state", lambda: dict(STATE))
    monkeypatch.setattr(ab, "load_image", lambda d, k: {"sandbox": "/img", "tree_sha256": "t",
                                                         "sif_sha256": "s", "versions": {}})
    monkeypatch.setattr(ab, "_apptainer", lambda: "/a")
    monkeypatch.setattr(ab, "linger_state", lambda: None)
    monkeypatch.setattr(ab, "_slurm_job", lambda: "507")
    monkeypatch.setattr(ab, "job_cgroup", lambda: "/s/job_507")
    monkeypatch.setattr(ab, "remove_tree", lambda path, app, sb: [])
    calls = patch_gate(monkeypatch, {"stopped": 0})

    def launch(**kw):
        calls["holder_kw"] = kw
        return {"proc": None, "log": None, "argv": ["srun", "holder"], "sandbox": "/f/sandbox",
                "dir": kw["holder_dir"], "unit": kw["unit"] + "-holder", "pid": None,
                "fabric_image_dir": "/f", "fabric_sif_sha256": "fs", "fabric_tree_sha256": "ft"}

    def wait(holder):
        calls["order"].append("holder")
        holder.update(pid=4242, uid_map=IDMAP["uid"], gid_map=IDMAP["gid"],
                      idmap_expected=IDMAP, problems=list(holder_problems))
        return holder

    def stop(holder, job):
        calls["stopped"] += 1
        return []

    class Proc:
        def __init__(self, argv, **kw):
            if popen_error:
                raise popen_error
            calls["argv"] = argv
            calls["order"].append("launch")
            if warm:                     # the measured command's warm-up (owner Q4)
                write_steady(warmup_path_of(argv), [24])

        def poll(self):
            return None

        def terminate(self):
            calls["terminated"] = True

        def wait(self):
            return measure_rc
    monkeypatch.setattr(in_node, "launch_holder", launch)
    monkeypatch.setattr(in_node, "wait_holder", wait)
    monkeypatch.setattr(in_node, "stop_holder", stop)
    monkeypatch.setattr(in_node, "step_evidence", lambda unit, job, cg, proc: dict(evidence))
    monkeypatch.setattr(ab, "host_env", lambda linger, cpus: calls["order"].append("host_env")
                        or dict(HOST_ENV))
    monkeypatch.setattr(in_node.subprocess, "Popen", Proc)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    return calls


EVIDENCE = {"measurement_step": "507.3", "measurement_cgroup": "/s/job_507/step_3/user/task_0",
            "cpuset_cpus_effective": "0-127",
            "cgroup_path": [{"cgroup": "/s/job_507/step_3/user/task_0", "cpu.weight": "100",
                             "cpu.max": "max 100000", "memory.max": "max"}]}


def test_a_slurm_step_run_records_its_isolation(monkeypatch, tmp_path):
    calls = fake_step_run(monkeypatch, tmp_path, EVIDENCE)
    code = in_node.main(["run", "--image-key", "host", "--cpus", "24", "--record-dir",
                         str(tmp_path / "rec"), "--label", "s1", "--no-verify",
                         "--isolation", "slurm-step", "--fabric-image", "/f", "--", "true"])
    doc = json.loads((tmp_path / "rec" / "in-node-s1.json").read_text())
    assert code == 0 and calls["stopped"] == 1
    assert doc["isolation_mode"] == "slurm-step" and doc["isolation"]["problems"] == []
    assert doc["launch_chain"] == calls["argv"] and "--target=4242" in calls["argv"]
    assert doc["isolation"]["measurement_step"] == "507.3"
    assert doc["isolation"]["holder"]["fabric_tree_sha256"] == "ft"
    assert calls["holder_kw"]["cpus"] == "24"
    assert in_node.isolation_problems(doc) == []
    assert not list(tmp_path.glob("in-node-s1-*"))          # the shim and holder dir are gone
    # owner Q4: the measured command got the variable and wrote steady evidence
    assert warmup_path_of(calls["argv"]) == str(tmp_path / "rec" / "warmup-s1.jsonl")
    assert len(doc["steady_warmup"]["entries"]) == 1 and in_node.run_refusals(doc) == []
    # fix round 2 (R1R-1): and the host's cpufreq identity, which cores_vs_time checks
    sa = in_node.seed_arms
    assert (f"{sa.HOST_CPUFREQ_ENV}={sa.host_cpufreq_text(sa.host_cpufreq_identity())}"
            in calls["argv"])
    assert doc["wrapper_exit_code"] == 0 and doc["refusals"] == []


def test_a_slurm_step_run_without_valid_evidence_fails(monkeypatch, tmp_path, capsys):
    bad = dict(EVIDENCE, cgroup_path=[{"cgroup": "/l", "cpu.weight": "200", "cpu.max": "max"}])
    fake_step_run(monkeypatch, tmp_path, bad)
    code = in_node.main(["run", "--image-key", "host", "--cpus", "24", "--record-dir",
                         str(tmp_path / "rec"), "--label", "s2", "--no-verify",
                         "--isolation", "slurm-step", "--fabric-image", "/f", "--", "true"])
    doc = json.loads((tmp_path / "rec" / "in-node-s2.json").read_text())
    assert code == 1 and "isolation is not valid" in capsys.readouterr().err
    assert any("cpu.weight is not 100" in p for p in doc["isolation"]["problems"])


def test_the_holder_is_stopped_when_the_measurement_cannot_start(monkeypatch, tmp_path):
    calls = fake_step_run(monkeypatch, tmp_path, EVIDENCE, popen_error=OSError("no srun"))
    code = in_node.main(["run", "--image-key", "host", "--cpus", "24", "--record-dir",
                         str(tmp_path / "rec"), "--label", "s3", "--no-verify",
                         "--isolation", "slurm-step", "--fabric-image", "/f", "--", "true"])
    assert code == 1 and calls["stopped"] == 1


def test_wait_holder_reads_and_checks_the_id_maps(tmp_path):
    proc_root, hdir = tmp_path / "proc", tmp_path / "holder"
    (proc_root / "4242").mkdir(parents=True)
    hdir.mkdir()
    (hdir / "holder.pid").write_text("4242\n")
    for kind in ("uid", "gid"):
        (proc_root / "4242" / f"{kind}_map").write_text("0 1020 1\n1 1279648 65536\n")
    (proc_root / "4242" / "status").write_text("Uid:\t1020\t1020\t1020\t1020\nGid:\t1020\t1020\t1020\t1020\n")

    class Proc:
        def poll(self):
            return None
    holder = {"proc": Proc(), "dir": str(hdir), "pid": None}
    in_node.wait_holder(holder, proc_root=str(proc_root), idmap=IDMAP)
    assert holder["pid"] == 4242 and holder["problems"] == [] and holder["uid_map"] == IDMAP["uid"]
    (proc_root / "4242" / "uid_map").write_text("0 1020 1\n")
    holder = {"proc": Proc(), "dir": str(hdir), "pid": None}
    in_node.wait_holder(holder, proc_root=str(proc_root), idmap=IDMAP)
    assert any("uid_map" in p for p in holder["problems"])


def test_step_evidence_reads_the_measurement_steps_cgroup_path_not_the_holders(tmp_path):
    fs = tmp_path / "cg"
    leaf = fs / "s" / "job_507" / "step_3" / "user" / "task_0"
    leaf.mkdir(parents=True)
    (leaf / "cgroup.procs").write_text("11\n")
    (leaf / "cpuset.cpus.effective").write_text("0-127\n")
    for d, w in ((leaf, "100"), (fs / "s" / "job_507", "100"), (fs / "s", "100")):
        (d / "cpu.weight").write_text(w + "\n")
        (d / "cpu.max").write_text("max 100000\n")

    class Out:
        returncode, stderr = 0, ""
        stdout = "507.4|in-node-x-holder\n507.3|in-node-x\n"

    class Proc:
        def poll(self):
            return None
    ev = in_node.step_evidence("in-node-x", "507", "/s/job_507", Proc(),
                               runner=lambda *a, **k: Out(), cgroup_fs=str(fs))
    assert ev["measurement_step"] == "507.3"
    assert [e["cgroup"] for e in ev["cgroup_path"]] == [
        "/s/job_507/step_3/user/task_0", "/s/job_507/step_3/user", "/s/job_507/step_3",
        "/s/job_507", "/s", "/"]
    assert ev["cgroup_path"][0]["cpu.weight"] == "100" and ev["cgroup_path"][2]["cpu.weight"] is None


def test_stop_holder_scancels_the_holder_step_only():
    seen, state = [], {"left": True}

    class Out:
        returncode, stderr = 0, ""

        def __init__(self, text):
            self.stdout = text

    def runner(argv, **kw):
        seen.append(argv)
        if argv[0] == "scancel":
            state["left"] = False
            return Out("")
        return Out(("507.4|in-node-x-holder\n" if state["left"] else "") + "507.3|in-node-x\n")

    class Proc:
        def wait(self, timeout=None):
            return 0
    log = open(os.devnull, "w")
    left = in_node.stop_holder({"unit": "in-node-x-holder", "proc": Proc(), "log": log}, "507",
                               runner=runner)
    assert left == [] and ["scancel", "--quiet", "507.4"] in seen
    assert not any(a[0] == "scancel" and "507.3" in a for a in seen)


# --- owner Q4 (FIX-LIST W) and R1-8 / R1-9: the warm-up evidence, the refusals, the temp dir -----

def test_the_measured_command_gets_the_warm_up_variable():
    argv = in_node.launch_argv(**CHAIN_KW, env={"SEED_STEADY_WARMUP": "/r/warmup-x.jsonl"})
    default = in_node.launch_argv(**CHAIN_KW)
    at = argv.index("--env", argv.index("PYTHONDONTWRITEBYTECODE=1") - 1)
    assert argv[at:at + 4] == ["--env", "PYTHONDONTWRITEBYTECODE=1",
                               "--env", "SEED_STEADY_WARMUP=/r/warmup-x.jsonl"]
    assert [a for a in argv if a not in ("--env", "SEED_STEADY_WARMUP=/r/warmup-x.jsonl")] == \
        [a for a in default if a != "--env"]
    assert argv[-7:] == default[-7:] and in_node.isolation_problems({"launch_chain": argv}) == []
    step = in_node.launch_argv(**CHAIN_KW, isolation="slurm-step", holder_pid=7,
                               env={"SEED_STEADY_WARMUP": "/r/w"})
    assert "SEED_STEADY_WARMUP=/r/w" in step


HOST_ENV = {"governor": "performance", "boost": "1", "cpufreq_driver": "d", "boot_id": "b",
            "kernel": "k", "microcode": "m", "cpu_freq_khz": {}}


def fake_default_run(monkeypatch, tmp_path, warm=None, rc=0):
    """run() in the default mode with git, the image, the host records and the container
    replaced; ``warm(path)`` plays the measured command's warm-up."""
    monkeypatch.setattr(in_node, "git_state", lambda: dict(STATE))
    monkeypatch.setattr(ab, "load_image", lambda d, k: {"sandbox": "/img", "tree_sha256": "t",
                                                         "sif_sha256": "s", "versions": {}})
    monkeypatch.setattr(ab, "_apptainer", lambda: "/a")
    monkeypatch.setattr(ab, "linger_state", lambda: "yes")
    calls = patch_gate(monkeypatch, {})
    monkeypatch.setattr(ab, "host_env", lambda linger, cpus: calls["order"].append("host_env")
                        or dict(HOST_ENV))
    launched = Launched()

    class Done:
        returncode = rc

    def fake_run(argv, **kw):
        calls["order"].append("launch")
        launched.append(argv)
        if warm:
            warm(warmup_path_of(argv))
        return Done()
    monkeypatch.setattr(in_node.subprocess, "run", fake_run)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    launched.calls = calls
    return launched


class Launched(list):
    pass


def run_default(tmp_path, label="w1"):
    return in_node.main(["run", "--image-key", "host", "--cpus", "72", "--record-dir",
                         str(tmp_path / "rec"), "--label", label, "--no-verify", "--", "true"])


def test_a_measurement_with_steady_evidence_passes_and_records_it(monkeypatch, tmp_path):
    launched = fake_default_run(monkeypatch, tmp_path, warm=lambda p: write_steady(p, [72]))
    assert run_default(tmp_path) == 0
    doc = json.loads((tmp_path / "rec" / "in-node-w1.json").read_text())
    path = str(tmp_path / "rec" / "warmup-w1.jsonl")
    assert warmup_path_of(launched[0]) == path and doc["launch_chain"] == launched[0]
    assert doc["steady_warmup"]["path"] == path and doc["steady_warmup"]["sha256"]
    assert doc["steady_warmup"]["entries"][0]["passed"] is True
    assert doc["refusals"] == [] and doc["wrapper_exit_code"] == 0
    # --no-verify (tests only) is the one refusal a reader still applies
    assert in_node.refusal_problems(doc) == ["the image was not verified (in_node --no-verify)"]
    assert not list(tmp_path.glob("in-node-w1-*"))


@pytest.mark.parametrize("warm, text", [
    (None, "warmup-w1.jsonl does not exist"),
    (lambda p: write_steady(p, [72], mhz=None), "did not pass"),
    (lambda p: write_steady(p, [71]), "not measured cpus [72]"),
    (lambda p: pathlib.Path(p).write_text(""), "no steady warm-up evidence in"),
])
def test_a_measurement_without_steady_evidence_is_refused(monkeypatch, tmp_path, capsys, warm,
                                                           text):
    def tolerant(path):              # a failed warm-up raises in the tool; its line is written
        try:
            warm(path)
        except steady_warmup.SteadyWarmupError:
            pass
    fake_default_run(monkeypatch, tmp_path, warm=warm and tolerant)
    assert run_default(tmp_path) == 1
    err = capsys.readouterr().err
    doc = json.loads((tmp_path / "rec" / "in-node-w1.json").read_text())
    assert doc["exit_code"] == 0 and doc["wrapper_exit_code"] == 1
    assert any(text in r for r in doc["refusals"]), doc["refusals"]
    assert "[in-node] FAIL:" in err and "steady warm-up" in err
    assert any(text in p for p in in_node.refusal_problems(doc))
    assert not list(tmp_path.glob("in-node-w1-*"))           # R1-9: removed on refusal too


# --- fix round 2 (R1R-4): in_node --untimed, an allowlist of untimed commands ------------------

EFFORT = ["python3", "experiments/scripts/pow_equix/effort_check.py", "--library", "/l"]
CVT_DRY = ["python3", "experiments/scripts/pow_equix/cores_vs_time.py", "--out-dir", "/o",
           "--dry-run"]


def run_untimed(tmp_path, argv, label="u1"):
    return in_node.main(["run", "--image-key", "host", "--cpus", "72", "--record-dir",
                         str(tmp_path / "rec"), "--label", label, "--no-verify", "--untimed",
                         "--", *argv])


@pytest.mark.parametrize("argv", [
    EFFORT, CVT_DRY,
    ["python3", "experiments/scripts/pow_calibration/compat_check.py"],
    [".venv/bin/python", str(pathlib.Path(in_node.REPO_ROOT) /
                             "experiments/scripts/pow_equix/effort_check.py")],
])
def test_an_untimed_command_passes_without_warm_up_evidence(monkeypatch, tmp_path, argv):
    fake_default_run(monkeypatch, tmp_path)              # no warm-up evidence written
    assert run_untimed(tmp_path, argv) == 0
    doc = json.loads((tmp_path / "rec" / "in-node-u1.json").read_text())
    assert doc["untimed"] is True and doc["refusals"] == [] and doc["wrapper_exit_code"] == 0
    # a timed reader refuses it
    assert "an untimed record (in_node --untimed) backs no timed measurement" in \
        in_node.refusal_problems(doc)


@pytest.mark.parametrize("argv, text", [
    (["true"], "not python3 <tool>"),
    (["bash", "experiments/scripts/pow_equix/effort_check.py"], "not a python interpreter"),
    (["python3", "experiments/scripts/pow_equix/cores_vs_time.py", "--out-dir", "/o"],
     "runs untimed only with --dry-run"),
    (["python3", "experiments/scripts/pow_calibration/run_hash_rate.py"],
     "is not an untimed command"),
    (["python3", "experiments/seed/calibration/v1_reference.py"], "is not an untimed command"),
])
def test_untimed_refuses_any_other_command_before_the_launch(monkeypatch, tmp_path, capsys, argv,
                                                             text):
    launched = fake_default_run(monkeypatch, tmp_path)
    assert run_untimed(tmp_path, argv) == 1
    assert text in capsys.readouterr().err
    assert not (tmp_path / "rec" / "in-node-u1.json").exists()
    assert launched == []


def test_a_record_edited_to_untimed_is_still_refused(monkeypatch, tmp_path):
    """The reader re-checks the allowlist: a timed command's record set to untimed."""
    fake_default_run(monkeypatch, tmp_path, warm=lambda p: write_steady(p, [72]))
    assert run_default(tmp_path) == 0
    doc = json.loads((tmp_path / "rec" / "in-node-w1.json").read_text())
    assert doc["untimed"] is False and in_node.refusal_problems(doc) == [
        "the image was not verified (in_node --no-verify)"]
    doc["untimed"] = True
    assert any("not python3 <tool>" in r for r in in_node.run_refusals(doc))
    assert any("backs no timed measurement" in r for r in in_node.refusal_problems(doc))


def test_a_record_before_the_fix_reads_as_timed(monkeypatch, tmp_path):
    fake_default_run(monkeypatch, tmp_path)
    assert run_default(tmp_path) == 1                    # timed: no evidence, refused
    doc = json.loads((tmp_path / "rec" / "in-node-w1.json").read_text())
    del doc["untimed"]
    assert any("steady warm-up" in r for r in in_node.run_refusals(doc))
    assert not any("untimed" in r for r in in_node.refusal_problems(doc))


def test_an_existing_warm_up_file_is_refused_before_the_launch(monkeypatch, tmp_path, capsys):
    launched = fake_default_run(monkeypatch, tmp_path)
    (tmp_path / "rec").mkdir()
    (tmp_path / "rec" / "warmup-w1.jsonl").write_text("")
    assert run_default(tmp_path) == 1
    assert "one warm-up evidence file per label" in capsys.readouterr().err and not launched


def test_the_measurements_exit_status_is_kept(monkeypatch, tmp_path):
    fake_default_run(monkeypatch, tmp_path, warm=lambda p: write_steady(p, [72]), rc=3)
    assert run_default(tmp_path) == 3
    doc = json.loads((tmp_path / "rec" / "in-node-w1.json").read_text())
    assert doc["wrapper_exit_code"] == 3 and doc["refusals"] == []
    assert "the measurement exited 3" in in_node.refusal_problems(doc)


def test_the_temp_dir_is_removed_when_the_holder_is_refused(monkeypatch, tmp_path, capsys):
    calls = fake_step_run(monkeypatch, tmp_path, EVIDENCE, holder_problems=["uid_map differs"])
    code = in_node.main(["run", "--image-key", "host", "--cpus", "24", "--record-dir",
                         str(tmp_path / "rec"), "--label", "s4", "--no-verify",
                         "--isolation", "slurm-step", "--fabric-image", "/f", "--", "true"])
    assert code == 1 and calls["stopped"] == 1
    assert "uid_map differs" in capsys.readouterr().err
    assert not list(tmp_path.glob("in-node-s4-*"))           # R1-9


def test_the_temp_dir_is_removed_when_the_measurement_cannot_start(monkeypatch, tmp_path):
    fake_step_run(monkeypatch, tmp_path, EVIDENCE, popen_error=OSError("no srun"))
    assert in_node.main(["run", "--image-key", "host", "--cpus", "24", "--record-dir",
                         str(tmp_path / "rec"), "--label", "s5", "--no-verify",
                         "--isolation", "slurm-step", "--fabric-image", "/f", "--", "true"]) == 1
    assert not list(tmp_path.glob("in-node-s5-*"))


def test_a_slurm_step_run_without_warm_up_evidence_is_refused(monkeypatch, tmp_path, capsys):
    fake_step_run(monkeypatch, tmp_path, EVIDENCE, warm=False)
    assert in_node.main(["run", "--image-key", "host", "--cpus", "24", "--record-dir",
                         str(tmp_path / "rec"), "--label", "s6", "--no-verify",
                         "--isolation", "slurm-step", "--fabric-image", "/f", "--", "true"]) == 1
    doc = json.loads((tmp_path / "rec" / "in-node-s6.json").read_text())
    assert doc["isolation"]["problems"] == [] and doc["wrapper_exit_code"] == 1
    assert any("no steady warm-up evidence" in r for r in doc["refusals"])


def _host_change(doc):
    doc["host_env_end"] = dict(doc["host_env_end"], kernel="6.9")


@pytest.mark.parametrize("change, text", [
    (lambda d: d.update(git_changed=["head"]), "the git state changed"),
    (lambda d: d.pop("git_changed"), "git state after the measurement was not recorded"),
    (lambda d: d.update(governor_or_boost_changed=True), "governor, boost"),
    (lambda d: d.pop("governor_or_boost_changed"), "governor, boost"),
    (_host_change, "['kernel']"),
    (lambda d: d["image"].update(verified=False), "image was not verified"),
    (lambda d: d.update(exit_code=2), "the measurement exited 2"),
    (lambda d: d.update(wrapper_exit_code=1), "in_node exited 1"),
    (lambda d: d.pop("wrapper_exit_code"), "in_node exited None"),
    (lambda d: d.update(clean=False), "not clean"),
    (lambda d: d.pop("steady_warmup"), "no steady warm-up evidence"),
    (lambda d: d["steady_warmup"].update(entries=[]), "no steady warm-up evidence"),
    (lambda d: d["steady_warmup"]["entries"][0].update(passed=False), "did not pass"),
    (lambda d: d["steady_warmup"].update(read_error="gone"), "no steady warm-up evidence: gone"),
    (lambda d: d.update(launch_chain=["srun"]), "isolation is not valid"),
])
def test_refusal_problems_has_every_refusal_of_in_node(tmp_path, change, text):
    doc = valid_doc(tmp_path)
    assert in_node.refusal_problems(doc) == []
    change(doc)
    problems = in_node.refusal_problems(doc)
    assert any(text in p for p in problems), problems


# --- owner decision B (2026-11-05): the pre-launch CPU-idle gate --------------------------------

def test_a_default_run_gates_its_cpus_from_the_sampler_cpu_right_before_the_launch(monkeypatch,
                                                                                  tmp_path):
    launched = fake_default_run(monkeypatch, tmp_path, warm=lambda p: write_steady(p, [72]))
    calls = launched.calls
    assert run_default(tmp_path) == 0
    doc = json.loads((tmp_path / "rec" / "in-node-w1.json").read_text())
    assert calls["order"] == ["gate", "squeue at the launch", "host_env", "sampler", "launch",
                              "host_env"]
    assert calls["gate"]["measured"] == [72] and calls["gate"]["siblings"] == []   # no siblings
    assert calls["gate"]["affinity"] == [cr.WATCHER_CPU] == [calls["gate"]["sampler_cpu"]]
    assert calls["gate"]["dir"] == str(tmp_path / "rec" / "gate-w1")
    assert calls["affinity"][-1] == [64, 65]                 # restored afterwards
    assert doc["pre_gate"]["sampler_cpu"] == cr.WATCHER_CPU
    assert 0 <= doc["pre_gate"]["gate_to_launch_s"] < cr.MAX_SAMPLE_GAP_S
    assert doc["run_sampling"]["record_only"] is True
    assert calls["sampler"]["cpus"] == [72] and calls["sampler"]["own"].startswith("in-node-w1-")
    assert in_node.gate_problems(doc) == [] and doc["refusals"] == []


def test_a_slurm_step_run_gates_the_siblings_after_the_holder_and_before_the_launch(monkeypatch,
                                                                                   tmp_path):
    calls = fake_step_run(monkeypatch, tmp_path, EVIDENCE)
    code = in_node.main(["run", "--image-key", "host", "--cpus", "24", "--record-dir",
                         str(tmp_path / "rec"), "--label", "s1", "--no-verify",
                         "--isolation", "slurm-step", "--fabric-image", "/f", "--", "true"])
    doc = json.loads((tmp_path / "rec" / "in-node-s1.json").read_text())
    assert code == 0, doc["refusals"]
    assert calls["order"][:6] == ["holder", "gate", "squeue at the launch", "host_env",
                                  "sampler", "launch"]
    assert calls["gate"]["measured"] == [24] and calls["gate"]["siblings"] == [88]
    assert doc["pre_gate"]["sibling_cpus"] == [88]
    # B2: the sampler learns the measurement step's cgroup (its own threads)
    assert calls["sampler"]["own_at_end"] == "/s/job_507/step_3/"


@pytest.mark.parametrize("step", [False, True])
def test_a_gate_that_does_not_pass_exits_3_with_no_record_and_keeps_its_evidence(monkeypatch,
                                                                                tmp_path, capsys,
                                                                                step):
    if step:
        calls = fake_step_run(monkeypatch, tmp_path, EVIDENCE)
        extra = ["--isolation", "slurm-step", "--fabric-image", "/f"]
    else:
        calls = fake_default_run(monkeypatch, tmp_path).calls
        extra = []
    calls["gate_fails"] = True
    code = in_node.main(["run", "--image-key", "host", "--cpus", "24", "--record-dir",
                         str(tmp_path / "rec"), "--label", "g1", "--no-verify", *extra,
                         "--gate-deadline-utc", "2026-11-05T03:00:00Z", "--", "true"])
    assert code == in_node.EXIT_GATE == 3 and "did not pass" in capsys.readouterr().err
    assert "launch" not in calls["order"] and not (tmp_path / "rec" / "in-node-g1.json").exists()
    assert calls["gate"]["deadline"] == datetime.datetime(2026, 11, 5, 3, tzinfo=datetime.timezone.utc)
    assert not list(tmp_path.glob("in-node-g1-*"))           # the temp dir still goes
    if step:
        assert calls["stopped"] == 1                          # and the holder


def test_the_real_gate_failure_keeps_the_gate_directory(monkeypatch, tmp_path):
    t = [0.0]
    monkeypatch.setattr(cr, "read_proc_stat", lambda cpus, proc_root="/proc": {
        c: dict({f: 0 for f in cr.CPU_STAT_FIELDS}, user=int(t[0] * 50), idle=int(t[0] * 50))
        for c in cpus})                                          # 50 % busy: never passes
    real = cr.gate_until

    def fast(cpus, out_dir, **kw):
        def sleep(s):
            t[0] += max(s, 0.25)
        return real(cpus, out_dir, **dict(kw, clock=lambda: datetime.datetime(
            2026, 11, 5, tzinfo=datetime.timezone.utc) + datetime.timedelta(seconds=t[0]),
            sleep=sleep, monotonic=lambda: t[0], proc_root=str(tmp_path)))
    monkeypatch.setattr(cr, "gate_until", fast)
    monkeypatch.setattr(in_node, "squeue_other_jobs", lambda job: dict(CLEAN_SQUEUE))
    gate_dir = tmp_path / "gate-x"
    gate_dir.mkdir()
    with pytest.raises(in_node.GateNotPassed):
        in_node.pre_launch_gate(str(gate_dir), measured=[24], siblings=[88], sampler_cpu=0,
                                job="507",
                                deadline=datetime.datetime(2026, 11, 5, 0, 10,
                                                           tzinfo=datetime.timezone.utc))
    out = json.loads((gate_dir / "gate.json").read_text())
    assert out["passed"] is False and out["cpus"] == [24, 88]
    assert (gate_dir / "gate-samples.csv").stat().st_size > 0


def test_pre_launch_gate_stores_the_runners_result_and_this_hosts_policy(monkeypatch, tmp_path):
    monkeypatch.setattr(cr.socket, "gethostname", lambda: "cluster-l40")
    seen = {}
    samples, foreign = tmp_path / "gate-samples.csv", tmp_path / "gate-foreign-processes.jsonl"
    samples.write_text("utc,cpu\n")
    foreign.write_text("")

    def gate(cpus, out_dir, **kw):
        seen.update(kw, cpus=cpus)
        return {"passed": True, "reason": None, "window_policy": kw["window_policy"]["name"],
                "threshold": cr.GATE_THRESHOLD, "seconds": cr.GATE_SECONDS,
                "subwindow_s": cr.GATE_SUBWINDOW_S, "sample_interval_s": cr.SAMPLE_INTERVAL_S,
                "max_gap_s": cr.MAX_SAMPLE_GAP_S, "began_utc": "b", "passed_utc": "p",
                "waited_s": 301.0, "contiguous_s": 300, "deadline_utc": None,
                "shares": [{"24": 0.0, "88": 0.0}] * 5, "max_share": 0.0,
                "samples_csv": str(samples), "foreign_processes": str(foreign),
                "passed_monotonic": 12.5}
    monkeypatch.setattr(cr, "gate_until", gate)
    monkeypatch.setattr(in_node.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(
        argv, 0, stdout="507\n", stderr=""))
    doc, passed_at = in_node.pre_launch_gate(str(tmp_path), measured=[24], siblings=[88],
                                             sampler_cpu=0, deadline=None, job="507")
    assert seen["cpus"] == [24, 88] and seen["window_policy"]["name"] == cr.Q12_POLICY
    assert passed_at == 12.5 and doc["host"] == "cluster-l40" and doc["window_policy"] == cr.Q12_POLICY
    assert doc["samples_csv"]["sha256"] and doc["foreign_processes"]["sha256"]
    assert doc["squeue_other_jobs"] == {"node": "cluster-l40", "jobs": [], "error": None}
    doc.update(gate_to_launch_s=0.1, squeue_at_launch=dict(CLEAN_SQUEUE))
    assert in_node.gate_problems({"cpus": [24], "pre_gate": doc, "isolation_mode": "slurm-step",
                                  "gate_evidence": dict(GATE_PIN)}) == []


@pytest.mark.parametrize("cpus", ["0", "0,8", "8"])
def test_the_watcher_cpu_may_not_be_gated(monkeypatch, tmp_path, capsys, cpus):
    launched = fake_default_run(monkeypatch, tmp_path, warm=lambda p: write_steady(p, [8]))
    if cpus == "8":                       # a sibling of the measured cpu is the watcher cpu
        monkeypatch.setattr(in_node, "sibling_cpus", lambda c: [0])
        extra = ["--isolation", "slurm-step", "--fabric-image", "/f"]
        monkeypatch.setattr(ab, "_slurm_job", lambda: "507")
        monkeypatch.setattr(ab, "job_cgroup", lambda: "/s/job_507")
    else:
        extra = []
    code = in_node.main(["run", "--image-key", "host", "--cpus", cpus, "--record-dir",
                         str(tmp_path / "rec"), "--label", "wc", "--no-verify", *extra, "--",
                         "true"])
    assert code == 1 and "sampler cpu 0" in capsys.readouterr().err
    assert launched == [] and "gate" not in launched.calls["order"]


def test_an_untimed_command_is_not_gated(monkeypatch, tmp_path):
    calls = fake_default_run(monkeypatch, tmp_path).calls
    assert run_untimed(tmp_path, EFFORT) == 0
    doc = json.loads((tmp_path / "rec" / "in-node-u1.json").read_text())
    assert "gate" not in calls["order"] and "pre_gate" not in doc
    assert in_node.run_refusals(doc) == []


def _gate_doc(**over):
    return {"cpus": [24], "pre_gate": dict(fake_pre_gate([24], [88]), **over),
            "isolation_mode": "slurm-step", "gate_evidence": dict(GATE_PIN)}


@pytest.mark.parametrize("change, text", [
    (lambda d: d.pop("pre_gate"), "no pre-launch CPU gate"),
    (lambda d: d["pre_gate"].update(threshold=0.02), "threshold 0.02 is not the runner's"),
    (lambda d: d["pre_gate"].update(seconds=60), "seconds 60"),
    (lambda d: d["pre_gate"].update(max_gap_s=5.0), "max_gap_s"),
    (lambda d: d["pre_gate"].update(subwindow_s=30), "subwindow_s"),
    (lambda d: d["pre_gate"].update(sample_interval_s=2.0), "sample_interval_s"),
    (lambda d: d["pre_gate"].update(shares=d["pre_gate"]["shares"][:4]), "fewer than 5"),
    (lambda d: d["pre_gate"]["shares"][2].update({"88": 0.01}), "below 0.01"),
    (lambda d: d["pre_gate"]["shares"][0].update({"24": math.inf}), "not finite"),
    (lambda d: d["pre_gate"]["shares"][0].update({"24": math.nan}), "not finite"),
    (lambda d: d["pre_gate"]["shares"][1].pop("88"), "does not cover the gated cpus"),
    (lambda d: d["pre_gate"].update(max_share=math.nan), "max_share"),
    (lambda d: d.update(cpus=[24, 25]), "not among the gate's measured cpus"),
    (lambda d: d["pre_gate"].update(sibling_cpus=[],
                                    shares=[{"24": 0.0}] * 5), "no SMT sibling cpus"),
    (lambda d: d["pre_gate"].update(sampler_cpu=88), "sampler ran on gated cpu 88"),
    (lambda d: d["pre_gate"].update(sampler_cpu=None), "sampler_cpu None"),
    (lambda d: d["pre_gate"].update(gate_to_launch_s=2.5), "gate_to_launch_s 2.5"),
    (lambda d: d["pre_gate"].update(gate_to_launch_s=None), "gate_to_launch_s None"),
    (lambda d: d["pre_gate"].update(window_policy=cr.S6_POLICY), "window policy"),
    # owner decisions of 2026-11-05 on the batch's OPEN items
    (lambda d: d["pre_gate"].update(host="workstation-h100", window_policy=cr.S6_POLICY),
     "measures on cluster-l40 only"),                                         # OPEN-b
    (lambda d: d["pre_gate"].update(squeue_other_jobs=dict(CLEAN_SQUEUE, jobs=["601"])),
     "squeue_other_jobs"),                                                  # OPEN-a
    (lambda d: d["pre_gate"].update(squeue_at_launch=dict(CLEAN_SQUEUE, error="x")),
     "squeue_at_launch"),
    (lambda d: d["pre_gate"].pop("squeue_at_launch"), "squeue_at_launch"),
    (lambda d: d["pre_gate"].update(squeue_other_jobs=None), "squeue_other_jobs"),
    (lambda d: d.pop("gate_evidence"), "no pinned gate evidence archive"),  # OPEN-c
    (lambda d: d["gate_evidence"].update(bytes=21 * 2 ** 20), "above 20971520"),
    (lambda d: d["gate_evidence"].update(sha256="x"), "no pinned gate evidence archive"),
    (lambda d: d["pre_gate"].update(contiguous_s=200), "contiguous_s 200"),
    (lambda d: d["pre_gate"]["samples_csv"].update(sha256=None), "samples_csv"),
    (lambda d: d["pre_gate"].update(schema="x"), "schema"),
])
def test_gate_problems_refuses_every_invalid_gate(change, text):
    doc = _gate_doc()
    assert in_node.gate_problems(doc) == []
    change(doc)
    problems = in_node.gate_problems(doc)
    assert any(text in p for p in problems), problems


def test_a_timed_record_without_a_valid_gate_is_refused_and_an_untimed_one_is_not(tmp_path):
    doc = valid_doc(tmp_path)
    assert in_node.refusal_problems(doc) == []
    doc["pre_gate"]["gate_to_launch_s"] = 9.0
    assert any("pre-launch CPU gate is not valid" in p for p in in_node.refusal_problems(doc))
    untimed = dict(doc, untimed=True, argv=EFFORT)
    untimed.pop("pre_gate")
    assert not any("CPU gate" in p for p in in_node.run_refusals(untimed))


def test_the_run_sampler_records_the_gated_cpus_and_hashes_its_files(tmp_path):
    proc = tmp_path / "proc"
    proc.mkdir()
    ticks = [0]

    def write():
        n = ticks[0]
        (proc / "stat").write_text("cpu  0 0 0 0 0 0 0 0 0 0\n"
                                   f"cpu24 {100 * n} 0 0 0 0 0 0 0 0 0\n"
                                   f"cpu88 {n} 0 0 {99 * n} 0 0 0 0 0 0\n")
    write()
    clock = {"t": 0.0}

    class Halt:
        def __init__(self):
            self.n = 0

        def is_set(self):
            return self.n >= 4

        def set(self):
            self.n = 99

        def wait(self, s):
            self.n += 1
            ticks[0] += 1
            clock["t"] += 1.0
            write()
    sampler = in_node.RunSampler({24, 88}, str(tmp_path), measured=[24], siblings=[88],
                                 sampler_cpu=0, own="in-node-x", proc_root=str(proc),
                                 clock=lambda: clock["t"])
    sampler.halt = Halt()
    sampler.run()
    out = sampler.summary
    assert out["error"] is None and out["samples"] == 4 and out["max_gap_s"] == 1.0
    assert out["busy_share"] == {"24": 1.0, "88": 0.01}
    assert out["samples_csv"]["sha256"] == in_node._sha256(str(tmp_path / "run-samples.csv"))
    assert out["record_only"] is True and out["sibling_cpus"] == [88]


def test_the_busy_check_says_it_is_a_no_op_inside_a_container(monkeypatch, capsys):
    sys.path.insert(0, str(PROJECT_ROOT / "experiments" / "scripts" / "pow_equix"))
    import calibrate_pow_vs_vdf as cal
    monkeypatch.setattr(cal.subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(
        a, 0, stdout="1 /sbin/init\n", stderr=""))
    for name in cal.CONTAINER_MARKERS:
        monkeypatch.delenv(name, raising=False)
    assert cal.busy_processes() == [] and "[busy-check]" not in capsys.readouterr().err
    monkeypatch.setenv("APPTAINER_CONTAINER", "/img/sandbox")
    assert cal.busy_processes() == []
    err = capsys.readouterr().err
    assert "[busy-check] inside a container (APPTAINER_CONTAINER=/img/sandbox)" in err
    assert "no-op" in err


# --- R1R-9: an unrecorded governor or boost, and the warm-up evidence ---------------------------

@pytest.mark.parametrize("side", ["host_env_start", "host_env_end"])
@pytest.mark.parametrize("key", in_node.HOST_CHANGE_KEYS)
def test_an_unrecorded_host_value_on_either_side_is_refused(tmp_path, side, key):
    doc = valid_doc(tmp_path)
    doc["host_env_start"][key] = doc["host_env_end"][key] = None
    assert any("was not recorded" in p and key in p for p in in_node.refusal_problems(doc))
    doc = valid_doc(tmp_path)
    doc[side][key] = None
    assert in_node.refusal_problems(doc)


def test_not_exposed_by_host_needs_the_absent_interface_on_both_sides(tmp_path):
    doc = valid_doc(tmp_path)
    for side in ("host_env_start", "host_env_end"):
        doc[side].update(governor=ab.NOT_EXPOSED, boost=ab.NOT_EXPOSED,
                         cpufreq_driver=ab.NOT_EXPOSED, cpufreq_interface="absent")
    assert in_node.refusal_problems(doc) == []
    doc["host_env_end"].pop("cpufreq_interface")
    problems = in_node.refusal_problems(doc)
    assert any("without cpufreq_interface 'absent'" in p for p in problems)
    assert any("cpufreq_interface" in p and "changed" in p for p in problems)


def _entry(doc):
    return doc["steady_warmup"]["entries"][0]


@pytest.mark.parametrize("change, text", [
    (lambda e: [s.update(t=s["t"] + 17.0) for s in e["samples"]], "first sample is at 17"),
    (lambda e: e["samples"].__setitem__(slice(2, 70), []), "exceeds 1.0 s"),
    (lambda e: [s.update(t=20.0) for s in e["samples"]], "do not strictly increase"),
    (lambda e: e.update(utc_start="2020-01-01T00:00:00.000000Z"), "not inside the record's"),
    (lambda e: e.update(utc_end="2099-01-01T00:00:00.000000Z"), "not inside the record's"),
    (lambda e: e.pop("utc_end"), "unreadable"),
])
def test_weak_warm_up_evidence_is_refused(tmp_path, change, text):
    doc = valid_doc(tmp_path)
    assert in_node.refusal_problems(doc) == []
    change(_entry(doc))
    problems = in_node.refusal_problems(doc)
    assert any(text in p for p in problems), problems


def test_every_measured_cpu_must_have_been_warmed(tmp_path):
    doc = valid_doc(tmp_path, cpus=(8, 9))
    assert in_node.refusal_problems(doc) == []
    doc["steady_warmup"] = steady_evidence(tmp_path / "w8.jsonl", [8])          # 9 never warmed
    doc["start"] = {"utc": "2000-01-01T00:00:00Z"}
    doc["end"] = {"utc": "2999-01-01T00:00:00Z"}
    assert any("not the measured cpus [8, 9]" in p for p in in_node.refusal_problems(doc))
    doc["steady_warmup"] = steady_evidence(tmp_path / "w89.jsonl", [8])        # one per benchmark
    write_steady(tmp_path / "w89.jsonl", [9])
    doc["steady_warmup"] = in_node.warmup_evidence(str(tmp_path / "w89.jsonl"))
    assert in_node.refusal_problems(doc) == []


def test_a_record_without_its_utc_span_is_refused(tmp_path):
    doc = valid_doc(tmp_path)
    doc.pop("start")
    assert any("start or end UTC is unreadable" in p for p in in_node.refusal_problems(doc))


# --- R1R-10: the measurement step is never orphaned; SIGTERM runs the cleanup --------------------

def test_an_error_after_the_launch_scancels_the_measurement_step(monkeypatch, tmp_path):
    calls = fake_step_run(monkeypatch, tmp_path, EVIDENCE)

    def boom(unit, job, cg, proc):
        raise ab.BackendError("squeue --steps exited 1")
    monkeypatch.setattr(in_node, "step_evidence", boom)
    stopped = []
    monkeypatch.setattr(in_node, "stop_measurement",
                        lambda unit, job, proc: stopped.append((unit, job)) or [])
    code = in_node.main(["run", "--image-key", "host", "--cpus", "24", "--record-dir",
                         str(tmp_path / "rec"), "--label", "o1", "--no-verify",
                         "--isolation", "slurm-step", "--fabric-image", "/f", "--", "true"])
    assert code == 1 and stopped and stopped[0][0].startswith("in-node-o1-")
    assert calls["stopped"] == 1 and not list(tmp_path.glob("in-node-o1-*"))


def test_stop_measurement_scancels_by_name_through_a_failing_squeue():
    replies = iter([1, 0, 0])                 # squeue fails once, then lists the step, then none
    listed = iter(["7.3|in-node-x\n", ""])
    seen = []

    def runner(argv, **kw):
        seen.append(argv[0])
        if argv[0] == "squeue":
            rc = next(replies)
            return subprocess.CompletedProcess(argv, rc, stdout="" if rc else next(listed),
                                               stderr="boom")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    class Proc:
        def __init__(self):
            self.alive = True

        def poll(self):
            return None if self.alive else -15

        def terminate(self):
            self.alive = False

        def wait(self, timeout=None):
            return -15
    proc = Proc()
    assert in_node.stop_measurement("in-node-x", "7", proc, timeout=10, runner=runner) == []
    assert "scancel" in seen and proc.alive is False


def test_step_evidence_retries_a_failed_squeue(tmp_path):
    cg = tmp_path / "cg" / "s" / "job_7" / "step_3" / "user" / "task_0"
    cg.mkdir(parents=True)
    (cg / "cgroup.procs").write_text("1\n")
    (cg / "cpu.weight").write_text("100\n")
    replies = iter([1, 0])

    def runner(argv, **kw):
        rc = next(replies)
        return subprocess.CompletedProcess(argv, rc, stdout="" if rc else "7.3|in-node-x\n",
                                           stderr="transient")

    class Proc:
        def poll(self):
            return None
    out = in_node.step_evidence("in-node-x", "7", "/s/job_7", Proc(), timeout=10, runner=runner,
                                cgroup_fs=str(tmp_path / "cg"))
    assert out["measurement_step"] == "7.3"


def test_sigterm_during_the_measurement_runs_the_cleanup(monkeypatch, tmp_path, capsys):
    fake_default_run(monkeypatch, tmp_path)

    def killed(argv, **kw):
        os.kill(os.getpid(), signal.SIGTERM)
        raise AssertionError("not reached")
    monkeypatch.setattr(in_node.subprocess, "run", killed)
    assert run_default(tmp_path, label="t9") == 143
    assert "SIGTERM" in capsys.readouterr().err
    assert not list(tmp_path.glob("in-node-t9-*"))                    # the temp dir is removed
    assert signal.getsignal(signal.SIGTERM) is not in_node._on_sigterm   # the handler restored


# --- R1R-6 (R1-9): the default mode removes the temp dir when _measure raises -----------------

def test_the_temp_dir_is_removed_when_the_default_measurement_raises(monkeypatch, tmp_path):
    fake_default_run(monkeypatch, tmp_path)

    def broken(linger, cpus):
        raise OSError("the host records cannot be read")
    monkeypatch.setattr(ab, "host_env", broken)
    assert run_default(tmp_path, label="r9") == 1
    assert not list(tmp_path.glob("in-node-r9-*"))



# --- owner decisions of 2026-11-05 on the batch's OPEN items (a, b, c) --------------------------

@pytest.mark.parametrize("host", ["workstation-h100", "some-laptop"])
def test_open_b_in_node_refuses_a_host_with_the_s6_windows(monkeypatch, tmp_path, capsys, host):
    launched = fake_default_run(monkeypatch, tmp_path, warm=lambda p: write_steady(p, [72]))
    monkeypatch.setattr(cr.socket, "gethostname", lambda: host)
    assert run_default(tmp_path) == 1
    assert "applies the MANDATE §6 windows" in capsys.readouterr().err
    assert launched == [] and "gate" not in launched.calls["order"]
    assert run_untimed(tmp_path, EFFORT) == 1            # untimed too: in_node is L40-only


def test_open_a_outside_a_slurm_job_the_guard_cannot_run(monkeypatch, tmp_path, capsys):
    launched = fake_default_run(monkeypatch, tmp_path, warm=lambda p: write_steady(p, [72]))
    monkeypatch.delenv("SLURM_JOB_ID")
    assert run_default(tmp_path) == 1 and "needs a Slurm job" in capsys.readouterr().err
    assert launched == []


@pytest.mark.parametrize("step", [False, True])
def test_open_a_another_job_at_the_launch_exits_3_with_no_record(monkeypatch, tmp_path, capsys,
                                                                 step):
    if step:
        calls = fake_step_run(monkeypatch, tmp_path, EVIDENCE)
        extra = ["--isolation", "slurm-step", "--fabric-image", "/f"]
    else:
        calls = fake_default_run(monkeypatch, tmp_path).calls
        extra = []
    calls["busy_at"] = "at the launch"
    code = in_node.main(["run", "--image-key", "host", "--cpus", "24", "--record-dir",
                         str(tmp_path / "rec"), "--label", "q1", "--no-verify", *extra, "--",
                         "true"])
    assert code == 3 and "other Slurm jobs" in capsys.readouterr().err
    assert "launch" not in calls["order"] and not (tmp_path / "rec" / "in-node-q1.json").exists()
    assert (tmp_path / "rec" / "gate-q1").is_dir()            # the evidence is kept
    if step:
        assert calls["stopped"] == 1


def _squeue_runner(stdout, rc=0):
    return lambda argv, **kw: subprocess.CompletedProcess(argv, rc, stdout=stdout, stderr="err")


@pytest.mark.parametrize("stdout, rc, exc, text", [
    ("507\n601\n", 0, in_node.GateNotPassed, "other Slurm jobs are on cluster-l40: 601"),
    ("", 1, in_node.GateNotPassed, "squeue of the node failed"),
])
def test_open_a_another_job_before_the_gate_refuses_without_gating(monkeypatch, tmp_path, stdout,
                                                                   rc, exc, text):
    gated = []
    monkeypatch.setattr(cr, "gate_until", lambda *a, **k: gated.append(1))
    monkeypatch.setattr(in_node.subprocess, "run", _squeue_runner(stdout, rc))
    with pytest.raises(exc, match=text):
        in_node.pre_launch_gate(str(tmp_path), measured=[24], siblings=[88], sampler_cpu=0,
                                deadline=None, job="507")
    assert gated == []                                    # no five-minute gate first
    monkeypatch.setattr(in_node.subprocess, "run", _squeue_runner("507\n"))
    assert in_node.squeue_guard("507", "x") == {"node": "cluster-l40", "jobs": [], "error": None}
    with pytest.raises(in_node.InNodeError, match="needs a Slurm job"):
        in_node.squeue_guard(None, "x")


def test_open_a_a_job_that_appears_during_the_run_flags_the_record(monkeypatch, tmp_path):
    fake_default_run(monkeypatch, tmp_path, warm=lambda p: write_steady(p, [72]))

    class Sampler:
        def __init__(self, cpus, out_dir, **kw):
            self.own = kw.get("own")

        def start(self):
            pass

        def finish(self):
            return {"schema": in_node.RUN_SAMPLING_SCHEMA, "record_only": True,
                    "other_slurm_jobs": {"jobs": {"601": "2026-11-05T07:00:00Z"}, "polls": 3}}
    monkeypatch.setattr(in_node, "RunSampler", Sampler)
    assert run_default(tmp_path) == 0                     # no abort, no refusal
    doc = json.loads((tmp_path / "rec" / "in-node-w1.json").read_text())
    assert doc["flags"] == [in_node.OTHER_JOBS_FLAG] and doc["refusals"] == []


def test_open_a_the_run_sampling_polls_the_node_and_records_new_jobs(tmp_path):
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "stat").write_text("cpu  0 0 0 0 0 0 0 0 0 0\ncpu24 0 0 0 0 0 0 0 0 0 0\n")
    answers = iter([{"jobs": [], "error": None}, {"jobs": ["601"], "error": None},
                    {"jobs": None, "error": "squeue exited 1"}, {"jobs": ["601", "602"],
                                                                 "error": None}])
    clock = {"t": 0.0}

    class Halt:
        def __init__(self):
            self.n = 0

        def is_set(self):
            return self.n >= 4

        def set(self):
            self.n = 99

        def wait(self, s):
            self.n += 1
            clock["t"] += in_node.SQUEUE_POLL_S
    sampler = in_node.RunSampler({24}, str(tmp_path), measured=[24], siblings=[], sampler_cpu=0,
                                 proc_root=str(proc), clock=lambda: clock["t"], job="507",
                                 squeue=lambda job: next(answers))
    sampler.halt = Halt()
    sampler.run()
    jobs = sampler.summary["other_slurm_jobs"]
    # every SQUEUE_POLL_S, and once more when the run ends (the 5th answer: none left, an error)
    assert set(jobs["jobs"]) == {"601", "602"} and jobs["polls"] == 5
    assert jobs["errors"][0]["error"] == "squeue exited 1"


def test_open_c_the_gate_archive_is_deterministic_and_pinned(tmp_path):
    import gzip
    import tarfile
    gate = tmp_path / "gate-x"
    (gate / "sub").mkdir(parents=True)
    (gate / "b.csv").write_text("b\n")
    (gate / "a.json").write_text("{}\n")
    (gate / "sub" / "c").write_text("c\n")
    one = in_node.write_gate_archive(str(gate), str(tmp_path / "one.tar.gz"))
    for p in gate.rglob("*"):
        os.utime(p, (12345, 12345))                      # other mtimes: the same bytes
    two = in_node.write_gate_archive(str(gate), str(tmp_path / "two.tar.gz"))
    assert one["sha256"] == two["sha256"] and one["members"] == 5
    raw = (tmp_path / "one.tar.gz").read_bytes()
    assert raw[3] & 0x08 == 0 and raw[4:8] == b"\0\0\0\0"   # gzip: no name, mtime 0 (-n)
    with tarfile.open(tmp_path / "one.tar.gz") as tar:
        members = tar.getmembers()
    assert [m.name for m in members] == ["gate-x", "gate-x/a.json", "gate-x/b.csv",
                                         "gate-x/sub", "gate-x/sub/c"]
    assert all(m.mtime == 0 and m.uid == m.gid == 0 and not m.uname for m in members)
    with pytest.raises(in_node.InNodeError, match="exists"):
        in_node.write_gate_archive(str(gate), str(tmp_path / "one.tar.gz"))
    assert gzip.decompress(raw)                           # a valid gzip stream


def test_open_c_a_timed_run_archives_its_gate_directory_beside_the_record(monkeypatch, tmp_path):
    fake_default_run(monkeypatch, tmp_path, warm=lambda p: write_steady(p, [72]))
    assert run_default(tmp_path) == 0
    doc = json.loads((tmp_path / "rec" / "in-node-w1.json").read_text())
    pin = doc["gate_evidence"]
    archive = tmp_path / "rec" / "gate-w1.tar.gz"
    assert pin["file"] == "gate-w1.tar.gz" and pin["sha256"] == in_node._sha256(str(archive))
    assert in_node.gate_archive_problems(doc, tmp_path / "rec") == []
    archive.write_bytes(b"other")
    assert any("not the pinned one" in p
               for p in in_node.gate_archive_problems(doc, tmp_path / "rec"))
    archive.unlink()
    assert any("not beside" in p for p in in_node.gate_archive_problems(doc, tmp_path / "rec"))
