"""experiments/seed/tools/runs_index.py: the run index of a SEED comparison batch (S-2).

A PoW run lives under its server's results root and a VDF run under the batch directory,
so the batch's runs.json is the one place that lists every run directory, by arm and k.
"""

import importlib.util
import json
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
SCRIPT = PROJECT_ROOT / "experiments" / "seed" / "tools" / "runs_index.py"

VDF_RUN = "experiments/results/misc/batch-x/stateless/20261007T000000Z_r1"
POW_RUN = "experiments/results/pow-hashcash/seed-comparison/20261007T000100Z_r2"


@pytest.fixture
def ri():
    spec = importlib.util.spec_from_file_location("runs_index", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def repo(tmp_path):
    for rel in (VDF_RUN, POW_RUN):
        (tmp_path / rel).mkdir(parents=True)
    return tmp_path


def index_path(repo):
    return repo / "experiments" / "results" / "misc" / "batch-x" / "runs.json"


def add(ri, repo, arm, k, idx, run_dir, experiment="batch-x"):
    return ri.add(str(index_path(repo)), repo_root=str(repo), experiment=experiment,
                  arm=arm, k=k, run_idx=idx, run_dir=run_dir)


def test_the_first_run_creates_the_index(ri, repo):
    add(ri, repo, "vdf", 1, 1, VDF_RUN)
    index = json.loads(index_path(repo).read_text())
    assert index["schema"] == ri.SCHEMA and index["experiment"] == "batch-x"
    (entry,) = index["runs"]
    assert (entry["arm"], entry["k"], entry["run_idx"], entry["run_dir"]) == ("vdf", 1, 1, VDF_RUN)
    assert entry["run_name"] == "20261007T000000Z_r1"


def test_runs_are_listed_in_run_order_wherever_they_live(ri, repo):
    add(ri, repo, "vdf", 1, 1, VDF_RUN)
    add(ri, repo, "hashcash", 4, 2, POW_RUN)
    runs = ri.load(str(index_path(repo)))["runs"]
    assert [(e["arm"], e["k"], e["run_dir"]) for e in runs] == [
        ("vdf", 1, VDF_RUN), ("hashcash", 4, POW_RUN)]
    # no temporary file is left; the lock file of C7b (MH-18) stays
    assert sorted(p.name for p in index_path(repo).parent.iterdir() if p.is_file()) == [
        "runs.json", "runs.json.lock"]


@pytest.mark.parametrize("change, text", [
    ({"run_dir": VDF_RUN}, "already lists"),
    ({"experiment": "batch-y"}, "batch-x"),
    ({"run_dir": "experiments/results/misc/batch-x/stateless/missing_r9"}, "no run directory"),
    ({"run_dir": "/abs/run_r1"}, "repository-relative"),
    ({"run_dir": "experiments/results/../../run_r1"}, "repository-relative"),
    ({"arm": "pow"}, "arm"),
])
def test_a_wrong_entry_is_refused_and_the_index_is_unchanged(ri, repo, change, text):
    add(ri, repo, "vdf", 1, 1, VDF_RUN)
    before = index_path(repo).read_bytes()
    args = dict(arm="hashcash", k=4, idx=2, run_dir=POW_RUN)
    args.update({k: v for k, v in change.items() if k != "experiment"})
    with pytest.raises(ri.RunsIndexError) as info:
        add(ri, repo, args["arm"], args["k"], args["idx"], args["run_dir"],
            experiment=change.get("experiment", "batch-x"))
    assert text in str(info.value)
    assert index_path(repo).read_bytes() == before


def test_a_malformed_index_is_refused(ri, repo):
    index_path(repo).parent.mkdir(parents=True, exist_ok=True)
    index_path(repo).write_text('{"runs": "no"}')
    with pytest.raises(ri.RunsIndexError):
        add(ri, repo, "vdf", 1, 1, VDF_RUN)


def test_the_cli_adds_and_refuses(repo):
    def cli(*extra):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "add", "--index", str(index_path(repo)),
             "--repo-root", str(repo), "--experiment", "batch-x", *extra],
            capture_output=True, text=True)
    # POW_RUN lies under pow-hashcash/: the arm that lives there (a PoW arm's own root)
    ok = cli("--arm", "hashcash", "--k", "4", "--run-idx", "6", "--run-dir", POW_RUN)
    assert ok.returncode == 0, ok.stderr
    again = cli("--arm", "hashcash", "--k", "4", "--run-idx", "6", "--run-dir", POW_RUN)
    assert again.returncode == 2 and "already lists" in again.stderr
    (entry,) = json.loads(index_path(repo).read_text())["runs"]
    assert (entry["arm"], entry["k"], entry["run_idx"]) == ("hashcash", 4, 6)


# --- D-A3: the defense-off run's own arm label (schema seed-comparison-runs/2) ------------

OFF_RUN = "experiments/results/misc/batch-x/stateless-defense-off/20261007T000200Z_r1"


def test_the_defense_off_label_is_accepted_with_its_directory(ri, repo):
    (repo / OFF_RUN).mkdir(parents=True)
    add(ri, repo, "vdf-defense-off", 2, 1, OFF_RUN)
    add(ri, repo, "vdf", 2, 1, VDF_RUN)
    index = ri.load(str(index_path(repo)))
    assert index["schema"] == "seed-comparison-runs/2"
    assert [(e["arm"], e["run_dir"]) for e in index["runs"]] == [
        ("vdf-defense-off", OFF_RUN), ("vdf", VDF_RUN)]


@pytest.mark.parametrize("arm,run_dir", [("vdf-defense-off", VDF_RUN), ("vdf", OFF_RUN),
                                         ("hashcash", OFF_RUN)])
def test_a_label_and_directory_that_disagree_are_refused(ri, repo, arm, run_dir):
    (repo / OFF_RUN).mkdir(parents=True)
    with pytest.raises(ri.RunsIndexError) as info:
        add(ri, repo, arm, 2, 1, run_dir)
    assert "disagree" in str(info.value)
    assert not index_path(repo).exists()


def test_an_index_of_the_previous_schema_is_refused(ri, repo):
    index_path(repo).parent.mkdir(parents=True, exist_ok=True)
    index_path(repo).write_text(json.dumps({"schema": "seed-comparison-runs/1",
                                            "experiment": "batch-x", "runs": []}))
    with pytest.raises(ri.RunsIndexError) as info:
        add(ri, repo, "vdf", 1, 1, VDF_RUN)
    assert "seed-comparison-runs/2" in str(info.value)


def test_the_cli_accepts_the_defense_off_label(repo):
    (repo / OFF_RUN).mkdir(parents=True)
    proc = subprocess.run([sys.executable, str(SCRIPT), "add", "--index", str(index_path(repo)),
                           "--repo-root", str(repo), "--experiment", "batch-x",
                           "--arm", "vdf-defense-off", "--k", "4", "--run-idx", "1",
                           "--run-dir", OFF_RUN], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr


# --- the results layout (scripts/lib/results_layout.py): where each arm's run may lie -----

@pytest.mark.parametrize("results_class", ["exp-pc", "exp-h100", "misc"])
def test_a_vdf_run_under_any_class_is_accepted(ri, repo, results_class):
    rel = f"experiments/results/{results_class}/batch-x/stateless/20261007T000500Z_r1"
    (repo / rel).mkdir(parents=True)
    add(ri, repo, "vdf", 1, 1, rel)
    assert [e["run_dir"] for e in ri.load(str(index_path(repo)))["runs"]] == [rel]


@pytest.mark.parametrize("arm,run_dir,text", [
    # the flat layout before the classes
    ("vdf", "experiments/results/batch-x/stateless/20261007T000300Z_r1", "<class>"),
    ("vdf-defense-off", "experiments/results/batch-x/stateless-defense-off/20261007T000300Z_r1",
     "<class>"),
    ("vdf", POW_RUN, "<class>"),
    ("hashcash", "experiments/results/pow-equix/seed-comparison/20261007T000400Z_r3",
     "pow-hashcash/"),
    ("equix", VDF_RUN, "pow-equix/"),
])
def test_a_run_outside_its_results_root_is_refused(ri, repo, arm, run_dir, text):
    (repo / run_dir).mkdir(parents=True, exist_ok=True)
    with pytest.raises(ri.RunsIndexError) as info:
        add(ri, repo, arm, 1, 1, run_dir)
    assert text in str(info.value)
    assert not index_path(repo).exists()


# --- C7b (docs/plan_multihost.md E12): optional profile and class; a lock (MH-18) ---------

THIRD_RUN = "experiments/results/misc/batch-x/stateless/20261007T000600Z_r3"


def test_an_entry_records_its_profile_and_class_when_given(ri, repo):
    (repo / THIRD_RUN).mkdir(parents=True)
    for arm, k, idx, run_dir, profile, cls in (("vdf", 1, 1, VDF_RUN, "smoke", "misc"),
                                               ("hashcash", 4, 2, POW_RUN, "smoke", "exp-pc"),
                                               ("vdf", 2, 3, THIRD_RUN, None, None)):
        ri.add(str(index_path(repo)), repo_root=str(repo), experiment="batch-x", arm=arm, k=k,
               run_idx=idx, run_dir=run_dir, profile=profile, results_class=cls)
    runs = ri.load(str(index_path(repo)))["runs"]
    assert [(e.get("profile"), e.get("results_class")) for e in runs] == [
        ("smoke", "misc"), ("smoke", "exp-pc"), (None, None)]
    assert "profile" not in runs[2] and "results_class" not in runs[2]


@pytest.mark.parametrize("profile,results_class,text", [
    ("campaign", "exp-pc", "lies under class 'misc'"),
    ("campaign", "bogus", "results class must be one of"),
    ("two words", "misc", "not a profile name"),
    ("", "misc", "not a profile name"),
])
def test_a_wrong_profile_or_class_is_refused(ri, repo, profile, results_class, text):
    with pytest.raises(ri.RunsIndexError) as info:
        ri.add(str(index_path(repo)), repo_root=str(repo), experiment="batch-x", arm="vdf", k=1,
               run_idx=1, run_dir=VDF_RUN, profile=profile, results_class=results_class)
    assert text in str(info.value)
    assert not index_path(repo).exists()


def test_the_cli_records_the_profile_and_class(repo):
    proc = subprocess.run([sys.executable, str(SCRIPT), "add", "--index", str(index_path(repo)),
                           "--repo-root", str(repo), "--experiment", "batch-x",
                           "--arm", "hashcash", "--k", "4", "--run-idx", "6", "--run-dir",
                           POW_RUN, "--profile", "campaign", "--results-class", "exp-h100"],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    (entry,) = json.loads(index_path(repo).read_text())["runs"]
    assert (entry["profile"], entry["results_class"]) == ("campaign", "exp-h100")


def test_an_add_waits_for_the_index_lock(ri, repo):
    """MH-18: a second writer waits for the lock instead of losing an update."""
    import fcntl
    import time
    index_path(repo).parent.mkdir(parents=True, exist_ok=True)
    with open(str(index_path(repo)) + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        proc = subprocess.Popen([sys.executable, str(SCRIPT), "add", "--index",
                                 str(index_path(repo)), "--repo-root", str(repo),
                                 "--experiment", "batch-x", "--arm", "vdf", "--k", "1",
                                 "--run-idx", "1", "--run-dir", VDF_RUN],
                                stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(1.0)
            assert proc.poll() is None and not index_path(repo).exists()
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
    _out, err = proc.communicate(timeout=30)
    assert proc.returncode == 0, err
    assert [e["run_dir"] for e in ri.load(str(index_path(repo)))["runs"]] == [VDF_RUN]
