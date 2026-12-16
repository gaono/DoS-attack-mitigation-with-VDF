"""scripts/lib/results_layout.py: the class of a run and where its directory goes.

The class rule (module docstring): RESULTS_CLASS, else misc for a smoke run, a pilot or a
calibration check, else RESULTS_HOST_CLASS, else exp-h100 on a host with an H100 GPU, else
exp-pc. GPU detection is exercised against a fake /proc/driver/nvidia tree and a fake
nvidia-smi; no test depends on the GPU of the host it runs on.
"""

import ast
import os
import stat
import subprocess
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.lib import results_layout as rl  # noqa: E402

SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "lib", "results_layout.py")
H100 = "NVIDIA H100 80GB HBM3"
GTX = "NVIDIA GeForce GTX 1650"
NO_GPU = ("none", (), "")


def detection(*models):
    return ("nvidia-smi", tuple(models), "")


def fake_proc(tmp_path, *models):
    """A /proc with one driver information file per GPU (the format of the NVIDIA driver)."""
    root = tmp_path / "proc"
    for i, model in enumerate(models):
        gpu = root / "driver" / "nvidia" / "gpus" / f"0000:0{i}:00.0"
        gpu.mkdir(parents=True)
        (gpu / "information").write_text(f"Model: \t\t {model}\nIRQ:   \t\t 42\n"
                                         f"GPU UUID: \t GPU-{i}\n")
    root.mkdir(exist_ok=True)
    return str(root)


def fake_nvidia_smi(tmp_path, body):
    """An executable nvidia-smi in its own directory; ``body`` is its shell script."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    tool = bindir / "nvidia-smi"
    tool.write_text("#!/bin/sh\n" + body + "\n")
    tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    return str(bindir), str(tool)


# --- the class: precedence ---------------------------------------------------------------

@pytest.mark.parametrize("value", ["exp-pc", "exp-h100", "misc"])
@pytest.mark.parametrize("kind", rl.KINDS)
def test_a_valid_results_class_wins_over_the_kind_and_the_host(value, kind):
    env = {"RESULTS_CLASS": value, "RESULTS_HOST_CLASS": "exp-h100"}
    assert rl.resolve(kind, env) == rl.Resolution(value, "env:RESULTS_CLASS", "")


@pytest.mark.parametrize("value", ["", "bogus", "EXP-PC", "pow-equix", "exp-pc/"])
def test_an_invalid_results_class_is_refused(value):
    with pytest.raises(rl.ResultsLayoutError, match="RESULTS_CLASS"):
        rl.resolve("experiment", {"RESULTS_CLASS": value})


@pytest.mark.parametrize("kind", ["smoke", "pilot", "calcheck"])
@pytest.mark.parametrize("host", ["exp-pc", "exp-h100"])
def test_a_smoke_run_a_pilot_and_a_calibration_check_are_misc_on_every_host(kind, host):
    assert rl.resolve(kind, {"RESULTS_HOST_CLASS": host}) == rl.Resolution(
        "misc", f"kind:{kind}", "")


def test_an_unknown_kind_is_refused():
    with pytest.raises(rl.ResultsLayoutError, match="kind"):
        rl.resolve("campaign", {})


@pytest.mark.parametrize("host", ["exp-pc", "exp-h100"])
def test_results_host_class_beats_gpu_detection(host):
    for det in (detection(H100), detection(GTX), NO_GPU):
        assert rl.host_class({"RESULTS_HOST_CLASS": host}, det) == (
            host, f"RESULTS_HOST_CLASS={host}")
    assert rl.resolve("experiment", {"RESULTS_HOST_CLASS": host}) == rl.Resolution(
        host, "env:RESULTS_HOST_CLASS", f"RESULTS_HOST_CLASS={host}")


@pytest.mark.parametrize("value", ["misc", "", "h100"])
def test_an_invalid_results_host_class_is_refused(value):
    with pytest.raises(rl.ResultsLayoutError, match="RESULTS_HOST_CLASS"):
        rl.host_class({"RESULTS_HOST_CLASS": value}, NO_GPU)


def test_a_driver_resolution_is_passed_on_unchanged():
    """A child process records the resolution of the driver that started it (env_items)."""
    for res in (rl.Resolution("exp-h100", "gpu-detect", f"nvidia-smi: {H100}"),
                rl.Resolution("misc", "kind:smoke", ""),
                rl.Resolution("exp-pc", "env:RESULTS_HOST_CLASS", "RESULTS_HOST_CLASS=exp-pc")):
        env = rl.env_items(res)
        assert set(env) == {"RESULTS_CLASS", "RESULTS_CLASS_SOURCE", "RESULTS_CLASS_EVIDENCE"}
        assert rl.resolve("experiment", env) == res
        assert rl.resolve("smoke", env) == res          # the driver's class, not the kind's


# --- GPU detection -----------------------------------------------------------------------

def test_an_h100_in_the_driver_proc_tree_is_exp_h100(tmp_path):
    det = rl.detect_gpus(proc_root=fake_proc(tmp_path, H100), nvidia_smi="/nonexistent")
    assert det == ("proc", (H100,), "")
    assert rl.host_class({}, det) == ("exp-h100", f"proc: {H100}")


def test_eight_h100s_are_exp_h100(tmp_path):
    det = rl.detect_gpus(proc_root=fake_proc(tmp_path, *[H100] * 8), nvidia_smi="/nonexistent")
    assert det[1] == (H100,) * 8 and rl.host_class({}, det)[0] == "exp-h100"


def test_an_h100_from_nvidia_smi_on_path_is_exp_h100(tmp_path, monkeypatch):
    bindir, _tool = fake_nvidia_smi(tmp_path, f"echo '{H100}'")
    monkeypatch.setenv("PATH", bindir)
    det = rl.detect_gpus(proc_root=str(tmp_path / "no-proc"))
    assert det == ("nvidia-smi", (H100,), "")
    assert rl.host_class({}, det) == ("exp-h100", f"nvidia-smi: {H100}")


@pytest.mark.parametrize("output,cls", [
    (GTX, "exp-pc"),
    ("NVIDIA A100-SXM4-80GB", "exp-pc"),
    ("NVIDIA H100 PCIe", "exp-h100"),
    ("NVIDIA H100 NVL", "exp-h100"),
    (f"{GTX}\\n{H100}", "exp-h100"),                  # any H100 among several GPUs
])
def test_the_gpu_model_decides_the_host_class(tmp_path, output, cls):
    _bindir, tool = fake_nvidia_smi(tmp_path, f"printf '{output}\\n'")
    det = rl.detect_gpus(proc_root=str(tmp_path / "no-proc"), nvidia_smi=tool)
    assert det[0] == "nvidia-smi" and det[2] == ""
    assert rl.host_class({}, det)[0] == cls


def test_a_host_without_a_gpu_is_exp_pc(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
    det = rl.detect_gpus(proc_root=str(tmp_path / "no-proc"))
    assert det == NO_GPU
    assert rl.host_class({}, det) == ("exp-pc", "no NVIDIA GPU found")


def test_a_failing_nvidia_smi_is_exp_pc_with_evidence(tmp_path):
    _bindir, tool = fake_nvidia_smi(tmp_path, "echo 'NVIDIA-SMI has failed' >&2; exit 9")
    det = rl.detect_gpus(proc_root=str(tmp_path / "no-proc"), nvidia_smi=tool)
    assert det == ("nvidia-smi", (), "nvidia-smi exited 9")
    assert rl.host_class({}, det) == ("exp-pc", "nvidia-smi exited 9")


def test_a_timed_out_nvidia_smi_is_exp_pc_with_evidence(tmp_path):
    _bindir, tool = fake_nvidia_smi(tmp_path, "exec sleep 30")
    det = rl.detect_gpus(proc_root=str(tmp_path / "no-proc"), nvidia_smi=tool, timeout_s=0.3)
    assert det == ("nvidia-smi", (), "nvidia-smi timed out after 0.3 s")
    assert rl.host_class({}, det) == ("exp-pc", "nvidia-smi timed out after 0.3 s")


def test_an_unrunnable_nvidia_smi_is_exp_pc_with_evidence(tmp_path):
    det = rl.detect_gpus(proc_root=str(tmp_path / "no-proc"),
                         nvidia_smi=str(tmp_path / "missing-nvidia-smi"))
    assert det[0] == "nvidia-smi" and det[1] == () and det[2].startswith("nvidia-smi failed")
    assert rl.host_class({}, det)[0] == "exp-pc"


def test_the_proc_tree_is_read_before_nvidia_smi(tmp_path):
    _bindir, tool = fake_nvidia_smi(tmp_path, f"echo '{GTX}'")
    det = rl.detect_gpus(proc_root=fake_proc(tmp_path, H100), nvidia_smi=tool)
    assert det == ("proc", (H100,), "")


# --- the host fields of a run manifest ------------------------------------------------------

def test_manifest_items_are_the_class_and_the_host_in_order():
    res = rl.Resolution("exp-h100", "gpu-detect", f"nvidia-smi: {H100}")
    items = rl.manifest_items(res, {}, detection(H100))
    assert tuple(k for k, _v in items) == rl.MANIFEST_KEYS
    m = dict(items)
    assert (m["results_class"], m["results_class_source"], m["results_class_evidence"]) == (
        "exp-h100", "gpu-detect", f"nvidia-smi: {H100}")
    assert m["results_host_class"] == "exp-h100" and m["gpu_model"] == H100
    for key in ("hostname", "cpu_model", "kernel"):
        assert m[key] and m[key] == " ".join(m[key].split()), key
    assert m["kernel"] == " ".join(os.uname().release.split())


def test_the_host_class_is_recorded_even_when_the_run_is_misc():
    items = dict(rl.manifest_items(rl.Resolution("misc", "kind:pilot", ""),
                                   {"RESULTS_HOST_CLASS": "exp-h100"}, NO_GPU))
    assert (items["results_class"], items["results_host_class"]) == ("misc", "exp-h100")


@pytest.mark.parametrize("det,gpu", [
    (NO_GPU, "none"),
    (("nvidia-smi", (), "nvidia-smi exited 9"), "unknown (nvidia-smi exited 9)"),
    (detection(GTX, H100), f"{GTX}; {H100}"),
])
def test_the_gpu_model_field(det, gpu):
    assert dict(rl.host_facts({}, det))["gpu_model"] == gpu


def test_the_cpu_model_comes_from_cpuinfo(tmp_path):
    (tmp_path / "cpuinfo").write_text("processor\t: 0\nvendor_id\t: GenuineIntel\n"
                                      "model name\t: Intel(R) Core(TM)  i5-9400F CPU @ 2.90GHz\n")
    assert rl.cpu_model(str(tmp_path)) == "Intel(R) Core(TM) i5-9400F CPU @ 2.90GHz"


def test_every_manifest_value_is_one_line():
    res = rl.Resolution("exp-pc", "env:RESULTS_CLASS", "")
    for _key, value in rl.manifest_items(res, {}, detection("NVIDIA\tH100\nx")):
        assert "\n" not in value and "\t" not in value


# --- paths -------------------------------------------------------------------------------

def test_the_path_builders():
    assert rl.class_root("exp-pc") == "experiments/results/exp-pc"
    assert rl.experiment_dir("exp-h100", "seed-attack") == "experiments/results/exp-h100/seed-attack"
    assert rl.run_dir("misc", "split-accumulation", "stateful", "run id 1") == (
        "experiments/results/misc/split-accumulation/stateful/run id 1")
    assert rl.run_dir("exp-pc", "seed-comparison", "stateless-defense-off",
                      "20261014T000000Z_r1") == ("experiments/results/exp-pc/seed-comparison/"
                                                 "stateless-defense-off/20261014T000000Z_r1")


@pytest.mark.parametrize("name", ["pow-equix", "pow-x", "..", ".", "a/b", "/abs", "", ".hidden",
                                  "exp-pc", "exp-h100", "misc", "README.md", "a b", "x/../y",
                                  None])
def test_a_name_that_is_not_one_results_directory_is_refused(name):
    with pytest.raises(rl.ResultsLayoutError):
        rl.experiment_dir("exp-pc", name)
    with pytest.raises(rl.ResultsLayoutError):
        rl.run_dir("exp-pc", "exp", name, "r1")


@pytest.mark.parametrize("name", ["", ".", "..", "a/b", "a\x00b", None])
def test_a_run_name_that_is_not_one_path_component_is_refused(name):
    with pytest.raises(rl.ResultsLayoutError):
        rl.run_dir("exp-pc", "exp", "stateful", name)


@pytest.mark.parametrize("cls", ["", "bogus", "pow-equix", None])
def test_a_path_in_an_unknown_class_is_refused(cls):
    with pytest.raises(rl.ResultsLayoutError):
        rl.run_dir(cls, "exp", "stateful", "r1")


@pytest.mark.parametrize("rel,cls", [
    ("experiments/results/exp-pc/seed-attack/stateful/r1", "exp-pc"),
    ("experiments/results/exp-h100/x", "exp-h100"),
    ("experiments/results/misc", "misc"),
    ("experiments/results/pow-equix/e8", "pow"),
    ("experiments/results/pow-hashcash", "pow"),
    ("experiments/results/seed-attack/stateful/r1", None),      # the flat layout before
    ("experiments/results/README.md", None),
    ("experiments/results", None),
    ("experiments/resultsx/exp-pc/x", None),
    ("docs/exp-pc/x", None),
    ("../experiments/results/exp-pc/x", None),
    ("experiments/results/../results/misc/x", "misc"),          # normalized first
])
def test_classify(rel, cls):
    assert rl.classify(rel) == cls


def test_find_runs_finds_an_experiment_on_every_host(tmp_path):
    for cls in ("misc", "exp-pc"):
        (tmp_path / "experiments" / "results" / cls / "exp3").mkdir(parents=True)
    (tmp_path / "experiments" / "results" / "exp3").mkdir()          # flat: never read
    found = rl.find_runs(str(tmp_path), "exp3")
    assert found == [os.path.join(str(tmp_path), "experiments/results", c, "exp3")
                     for c in ("exp-pc", "misc")]                  # in CLASSES order
    assert rl.find_runs(str(tmp_path), "exp3", rl.EXPERIMENT_CLASSES) == found[:1]
    assert rl.find_runs(str(tmp_path / "nowhere"), "exp3") == []
    with pytest.raises(rl.ResultsLayoutError):
        rl.find_runs(str(tmp_path), "../exp3")


# --- the command line ----------------------------------------------------------------------

def cli(*args, env=None):
    base = {k: v for k, v in os.environ.items() if not k.startswith("RESULTS_")}
    return subprocess.run([sys.executable, SCRIPT, *args], env={**base, **(env or {})},
                          capture_output=True, text=True, timeout=60)


def test_the_cli_resolves_and_builds_paths():
    r = cli("resolve", "--kind", "experiment", env={"RESULTS_HOST_CLASS": "exp-h100"})
    assert (r.returncode, r.stdout) == (0, "exp-h100\tenv:RESULTS_HOST_CLASS\t"
                                           "RESULTS_HOST_CLASS=exp-h100\n")
    r = cli("resolve", "--kind", "pilot", env={"RESULTS_HOST_CLASS": "exp-h100"})
    assert r.stdout == "misc\tkind:pilot\t\n"
    r = cli("run-dir", "--class", "misc", "--experiment", "e", "--subdir", "s", "--run-name", "n")
    assert r.stdout == "experiments/results/misc/e/s/n\n"
    r = cli("experiment-dir", "--class", "exp-pc", "--experiment", "e")
    assert r.stdout == "experiments/results/exp-pc/e\n"


@pytest.mark.parametrize("args,env", [
    (("resolve",), {"RESULTS_CLASS": "bogus"}),
    (("resolve",), {"RESULTS_HOST_CLASS": "misc"}),
    (("experiment-dir", "--class", "exp-pc", "--experiment", "pow-equix"), {}),
    (("run-dir", "--class", "nope", "--experiment", "e", "--subdir", "s", "--run-name", "n"), {}),
])
def test_the_cli_refuses_with_exit_2_and_one_line(args, env):
    r = cli(*args, env=env)
    assert r.returncode == 2 and r.stdout == ""
    assert r.stderr.startswith("results_layout: ") and r.stderr.count("\n") == 1


def test_the_cli_host_facts():
    r = cli("host-facts", env={"RESULTS_HOST_CLASS": "exp-pc"})
    assert r.returncode == 0
    keys = [line.split("=", 1)[0] for line in r.stdout.splitlines()]
    assert tuple(keys) == rl.HOST_FACT_KEYS
    assert "results_host_class=exp-pc" in r.stdout.splitlines()


def test_the_module_imports_only_the_standard_library():
    """The SEED topologies load the file by path (seed_arms.results_layout), also with the
    SEED emulator's python: nothing from the repository, nothing installed."""
    with open(SCRIPT, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    names = {alias.name.split(".")[0] for node in ast.walk(tree)
             if isinstance(node, ast.Import) for alias in node.names}
    names |= {node.module.split(".")[0] for node in ast.walk(tree)
              if isinstance(node, ast.ImportFrom) and node.module}
    assert names and names <= set(sys.stdlib_module_names), names
    assert not any(isinstance(node, ast.ImportFrom) and node.level for node in ast.walk(tree))
