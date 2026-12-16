"""scripts/lib/results_layout.sh: the bash drivers' view of the results layout.

The functions hold no layout logic: for every case they print exactly what the Python CLI
(scripts/lib/results_layout.py) prints. results_layout_resolve exports the class once, and
a RESULTS_CLASS set by the caller wins.
"""

import os
import subprocess
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
HELPER_SH = os.path.join(PROJECT_ROOT, "scripts", "lib", "results_layout.sh")
HELPER_PY = os.path.join(PROJECT_ROOT, "scripts", "lib", "results_layout.py")


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith("RESULTS_")}
    env.update(PROJECT_DIR=PROJECT_ROOT, HOST_PYTHON=sys.executable, **extra)
    return env


def bash(script, **extra):
    return subprocess.run(["bash", "-c", f'set -u\nsource "{HELPER_SH}"\n{script}'],
                          env=clean_env(**extra), capture_output=True, text=True, timeout=60)


def python_cli(*args, **extra):
    return subprocess.run([sys.executable, HELPER_PY, *args], env=clean_env(**extra),
                          capture_output=True, text=True, timeout=60)


RESOLVE_CASES = [
    ("experiment", {"RESULTS_HOST_CLASS": "exp-pc"}),
    ("experiment", {"RESULTS_HOST_CLASS": "exp-h100"}),
    ("smoke", {"RESULTS_HOST_CLASS": "exp-h100"}),
    ("pilot", {}),
    ("calcheck", {"RESULTS_HOST_CLASS": "exp-pc"}),
    ("experiment", {"RESULTS_CLASS": "misc"}),
    ("calcheck", {"RESULTS_CLASS": "exp-h100"}),
    ("experiment", {"RESULTS_CLASS": "exp-pc", "RESULTS_CLASS_SOURCE": "gpu-detect",
                    "RESULTS_CLASS_EVIDENCE": "nvidia-smi: NVIDIA H100 80GB HBM3"}),
]


@pytest.mark.parametrize("kind,env", RESOLVE_CASES)
def test_resolve_exports_what_the_python_cli_prints(kind, env):
    want = python_cli("resolve", "--kind", kind, **env)
    assert want.returncode == 0, want.stderr
    got = bash(f'results_layout_resolve {kind}\n'
               'printf "%s\\t%s\\t%s\\n" "$RESULTS_CLASS" "$RESULTS_CLASS_SOURCE" '
               '"$RESULTS_CLASS_EVIDENCE"', **env)
    assert got.returncode == 0, got.stderr
    assert got.stdout == want.stdout


@pytest.mark.parametrize("kind,env", RESOLVE_CASES)
def test_the_path_functions_print_what_the_python_cli_prints(kind, env):
    cls = python_cli("resolve", "--kind", kind, **env).stdout.split("\t")[0]
    want = (python_cli("experiment-dir", "--class", cls, "--experiment", "seed-attack").stdout
            + python_cli("run-dir", "--class", cls, "--experiment", "seed-attack",
                         "--subdir", "stateful", "--run-name", "X_r1").stdout)
    got = bash(f"results_layout_resolve {kind}\n"
               "results_layout_experiment_dir seed-attack\n"
               "results_layout_run_dir seed-attack stateful X_r1", **env)
    assert got.returncode == 0, got.stderr
    assert got.stdout == want
    assert want.startswith(f"experiments/results/{cls}/seed-attack\n")


def test_the_class_is_exported_once_to_every_child():
    """A child process sees the driver's resolution (and records it unchanged)."""
    got = bash("results_layout_resolve experiment\n"
               f'"{sys.executable}" -c "import os; print(os.environ[\'RESULTS_CLASS\'], '
               "os.environ['RESULTS_CLASS_SOURCE'])\"\n"
               f'"{sys.executable}" "{HELPER_PY}" resolve --kind smoke',
               RESULTS_HOST_CLASS="exp-h100")
    assert got.returncode == 0, got.stderr
    first, second = got.stdout.splitlines()
    assert first == "exp-h100 env:RESULTS_HOST_CLASS"
    # the exported resolution wins over the child's own kind
    assert second == "exp-h100\tenv:RESULTS_HOST_CLASS\tRESULTS_HOST_CLASS=exp-h100"


def test_a_results_class_set_by_the_caller_wins():
    got = bash('results_layout_resolve calcheck && echo "$RESULTS_CLASS $RESULTS_CLASS_SOURCE"',
               RESULTS_CLASS="exp-pc", RESULTS_HOST_CLASS="exp-h100")
    assert got.stdout == "exp-pc env:RESULTS_CLASS\n"


@pytest.mark.parametrize("env", [{"RESULTS_CLASS": "bogus"}, {"RESULTS_HOST_CLASS": "misc"}])
def test_a_refused_value_fails_the_function_with_the_python_message(env):
    want = python_cli("resolve", "--kind", "experiment", **env)
    got = bash("results_layout_resolve experiment || echo refused", **env)
    assert want.returncode == 2
    assert got.stdout == "refused\n" and got.stderr == want.stderr


def test_a_path_function_before_resolve_fails():
    """As the drivers call it, in a command substitution: that subshell fails, and no path."""
    got = bash('d="$(results_layout_run_dir seed-attack stateful X_r1)" || echo "refused [$d]"')
    assert got.stdout == "refused []\n" and "results_layout_resolve first" in got.stderr


@pytest.mark.parametrize("args", [("pow-equix", "stateful", "r1"), ("../x", "stateful", "r1"),
                                  ("e", "misc", "r1"), ("e", "stateful", "a/b")])
def test_a_refused_name_fails_the_path_function(args):
    got = bash(f"results_layout_resolve experiment\n"
               f"results_layout_run_dir {' '.join(args)} || echo refused",
               RESULTS_HOST_CLASS="exp-pc")
    assert got.stdout == "refused\n" and got.stderr.startswith("results_layout: ")
