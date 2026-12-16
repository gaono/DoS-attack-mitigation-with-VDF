"""The split runner's results class (scripts/lib/results_layout.py, owner decision D-6).

Without --result-base a run lies in
experiments/results/<class>/split-<type>/<selector>/<run_id>/: an experiment run in the
host's class, a --run-kind pilot or smoke run in misc, RESULTS_CLASS over both.
manifest.json records the class, its source and its evidence as provenance, outside
configuration_id (the same configuration keeps one id on every host). --result-base names
the directory itself and records no class. The validator refuses a manifest whose
result_dir is not under the class it records (RESULTS_LOCATION). No run is launched.
"""

import json
import os
import subprocess
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from scripts.split import validate_split_run as vsr  # noqa: E402
from scripts.split.manifest import (  # noqa: E402
    CONFIGURATION_ID_FIELDS, OPTIONAL_PROVENANCE_FIELDS, compute_configuration_id,
    generate_manifest,
)
from scripts.split.split_experiment_runner import RunConfig  # noqa: E402

RUNNER = os.path.join(PROJECT_ROOT, "scripts", "split", "split_experiment_runner.py")
CANONICAL_PARAMS = os.path.join(PROJECT_ROOT, "data", "vdf_params.txt")
CLASS_FIELDS = ("results_class", "results_class_source", "results_class_evidence")
RESULTS = os.path.join(PROJECT_ROOT, "experiments", "results")


@pytest.fixture(autouse=True)
def host_pin(monkeypatch):
    """Never the caller's class, never the test host's GPU."""
    for key in ("RESULTS_CLASS", "RESULTS_CLASS_SOURCE", "RESULTS_CLASS_EVIDENCE"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("RESULTS_HOST_CLASS", "exp-pc")


def overrides(**extra):
    values = {"experiment_type": "accumulation", "selector_mode": "stateful", "fixed_t": 100,
              "max_pending": 100, "legit_count": 2, "attack_count": 0,
              "params_file": CANONICAL_PARAMS, "run_id": "rk_1"}
    values.update(extra)
    return values


def config(**extra):
    return RunConfig(overrides(**extra), repo_root=PROJECT_ROOT)


@pytest.mark.parametrize("host", ["exp-pc", "exp-h100"])
def test_an_experiment_run_lies_in_the_host_class(monkeypatch, host):
    monkeypatch.setenv("RESULTS_HOST_CLASS", host)
    cfg = config()
    assert cfg.result_dir == os.path.join(RESULTS, host, "split-accumulation", "stateful",
                                          "rk_1")
    res = cfg.results_resolution
    assert (res.results_class, res.source, res.evidence) == (
        host, "env:RESULTS_HOST_CLASS", f"RESULTS_HOST_CLASS={host}")


@pytest.mark.parametrize("kind", ["pilot", "smoke"])
def test_a_pilot_or_a_smoke_run_lies_in_misc(monkeypatch, kind):
    monkeypatch.setenv("RESULTS_HOST_CLASS", "exp-h100")
    cfg = config(run_kind=kind, experiment_type="saturation", selector_mode="stateless")
    assert cfg.result_dir == os.path.join(RESULTS, "misc", "split-saturation", "stateless",
                                          "rk_1")
    assert cfg.results_resolution.source == f"kind:{kind}"


def test_results_class_wins_over_the_kind_and_the_host(monkeypatch):
    monkeypatch.setenv("RESULTS_CLASS", "exp-h100")
    cfg = config(run_kind="pilot")
    assert cfg.result_dir.startswith(os.path.join(RESULTS, "exp-h100") + os.sep)
    assert cfg.results_resolution.source == "env:RESULTS_CLASS"


def test_a_free_form_run_id_is_one_directory():
    assert config(run_id="run id 1").result_dir.endswith(os.sep + "run id 1")
    with pytest.raises(ValueError):
        config(run_id="a/b").result_dir


@pytest.mark.parametrize("kind", ["campaign", "", "misc"])
def test_an_unknown_run_kind_is_refused(kind):
    with pytest.raises(ValueError, match="run_kind"):
        config(run_kind=kind)


@pytest.mark.parametrize("env", [{"RESULTS_CLASS": "bogus"}, {"RESULTS_HOST_CLASS": "misc"}])
def test_a_refused_class_is_a_configuration_error(monkeypatch, tmp_path, env):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(ValueError, match="RESULTS_"):
        config()
    config(result_base=str(tmp_path))          # --result-base needs no class


def test_result_base_names_the_directory_and_records_no_class(monkeypatch, tmp_path):
    monkeypatch.setenv("RESULTS_CLASS", "misc")
    cfg = config(result_base=str(tmp_path), run_kind="pilot")
    assert cfg.result_dir == os.path.join(str(tmp_path), "split-accumulation", "stateful",
                                          "rk_1")
    assert cfg.results_resolution is None
    assert not set(CLASS_FIELDS) & set(cfg.manifest_config())
    assert cfg.to_dict()["results_resolution"] is None


def test_the_manifest_records_the_class_outside_the_configuration_id():
    cfg = config()
    want = {"results_class": "exp-pc", "results_class_source": "env:RESULTS_HOST_CLASS",
            "results_class_evidence": "RESULTS_HOST_CLASS=exp-pc"}
    mc = cfg.manifest_config()
    assert {k: mc[k] for k in CLASS_FIELDS} == want
    manifest = generate_manifest(dict(mc, timestamp_utc="2026-10-14T00:00:00Z"),
                                 params_path=cfg.resolved_params_path)
    assert {k: manifest[k] for k in CLASS_FIELDS} == want
    assert set(CLASS_FIELDS) <= set(OPTIONAL_PROVENANCE_FIELDS)
    assert not set(CLASS_FIELDS) & set(CONFIGURATION_ID_FIELDS)
    without = {k: v for k, v in manifest.items() if k not in CLASS_FIELDS}
    elsewhere = dict(manifest, results_class="exp-h100", results_class_source="gpu-detect",
                     results_class_evidence="nvidia-smi: NVIDIA H100 80GB HBM3")
    assert compute_configuration_id(without) == compute_configuration_id(elsewhere) \
        == manifest["configuration_id"]
    assert cfg.to_dict()["results_resolution"] == {
        "results_class": "exp-pc", "source": "env:RESULTS_HOST_CLASS",
        "evidence": "RESULTS_HOST_CLASS=exp-pc"}


# --- the validator -------------------------------------------------------------------------

class _Run:
    def __init__(self, manifest):
        self.manifest = manifest


def location(cls, result_dir, repo_root=PROJECT_ROOT):
    manifest = {"result_dir": result_dir, "repo_root": repo_root}
    if cls is not None:
        manifest["results_class"] = cls
    return vsr._check_results_location(_Run(manifest))


def test_a_run_under_its_class_passes_the_validator():
    for cls in ("exp-pc", "exp-h100", "misc"):
        assert location(cls, os.path.join(RESULTS, cls, "split-accumulation", "stateful",
                                          "r")) is None


def test_a_run_that_records_no_class_passes_the_validator(tmp_path):
    assert location(None, str(tmp_path / "split-accumulation" / "stateful" / "r")) is None


@pytest.mark.parametrize("cls,result_dir", [
    ("misc", os.path.join(RESULTS, "exp-pc", "split-accumulation", "stateful", "r")),
    ("exp-pc", os.path.join(RESULTS, "split-accumulation", "stateful", "r")),
    ("exp-pc", os.path.join(RESULTS, "pow-hashcash", "split-accumulation", "stateful", "r")),
    ("exp-pc", "/elsewhere/split-accumulation/stateful/r"),
    ("bogus", os.path.join(RESULTS, "exp-pc", "split-accumulation", "stateful", "r")),
    ("exp-pc", None),
])
def test_a_run_outside_its_class_is_void(cls, result_dir):
    void = location(cls, result_dir)
    assert void is not None and void["reason_code"] == "RESULTS_LOCATION"


def test_the_location_check_is_registered():
    assert "results_location" in [name for name, *_rest in vsr._CHECKS]


# --- the command line ----------------------------------------------------------------------

def runner(*args, **env):
    base = {k: v for k, v in os.environ.items() if not k.startswith("RESULTS_")}
    base.update(RESULTS_HOST_CLASS="exp-pc", **env)
    return subprocess.run([sys.executable, RUNNER, "--experiment-type", "accumulation",
                           "--selector-mode", "stateful", "--params-file", CANONICAL_PARAMS,
                           "--run-id", "cli_1", "--print-config", *args],
                          env=base, capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize("args,cls", [((), "exp-pc"), (("--run-kind", "experiment"), "exp-pc"),
                                      (("--run-kind", "pilot"), "misc"),
                                      (("--run-kind", "smoke"), "misc")])
def test_the_cli_run_kind(args, cls):
    r = runner(*args)
    assert r.returncode == 0, r.stderr
    cfg = json.loads(r.stdout)
    assert cfg["result_dir"] == os.path.join(RESULTS, cls, "split-accumulation", "stateful",
                                             "cli_1")
    assert cfg["results_resolution"]["results_class"] == cls


def test_the_cli_refuses_an_unknown_run_kind_and_a_bad_class():
    r = runner("--run-kind", "campaign")
    assert r.returncode == 2 and "--run-kind" in r.stderr
    r = runner(RESULTS_CLASS="bogus")
    assert r.returncode == 2 and "RESULTS_CLASS must be one of" in r.stderr
