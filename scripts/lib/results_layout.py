#!/usr/bin/env python3
"""Where run output goes under experiments/results/: the single source of truth.

experiments/results/ (git-ignored) holds only:

- exp-pc/ and exp-h100/: experiment runs, by the host they ran on (the personal computer
  or the H100 server);
- misc/: everything else (smoke runs, pilots, calibration checks, audit runs, obsolete
  calibrations);
- pow-hashcash/ and pow-equix/: the PoW output roots, fixed by the output-root guard of
  src/pow/server.py (the PoW writers do not use this module);
- README.md.

The class of a run, in this order:

1. RESULTS_CLASS when set (exp-pc, exp-h100 or misc; any other value is refused);
2. misc for a smoke run, a pilot or a calibration check (the caller's kind);
3. RESULTS_HOST_CLASS when set (exp-pc or exp-h100): it replaces GPU detection, for tests
   and for a host whose GPU cannot be detected;
4. exp-h100 on a host with an H100 GPU, exp-pc on any other host.

Resolve once per run, on the host that starts it: never at import time and never inside a
container (a SEED node sees no GPU; the render writes the resolved run directory into
every node's command line). A driver passes its resolution on with env_items(), so the
processes it starts record that resolution unchanged. Every run manifest written from now
on records manifest_items(): the class, where it came from, and the host (results host
class, hostname, CPU model, GPU model or none, kernel).

Standard library only and no import of the repository: the SEED topologies load this file
by path (seed_arms.results_layout); everything else imports scripts.lib.results_layout.

    python3 scripts/lib/results_layout.py resolve --kind {experiment,smoke,pilot,calcheck}
    python3 scripts/lib/results_layout.py experiment-dir --class C --experiment E
    python3 scripts/lib/results_layout.py run-dir --class C --experiment E --subdir S --run-name N
    python3 scripts/lib/results_layout.py find --repo-root R --experiment E
    python3 scripts/lib/results_layout.py host-facts

`resolve` prints "<class> TAB <source> TAB <evidence>". A refused value exits 2 with one
line on stderr.
"""

import argparse
import dataclasses
import glob
import os
import platform
import re
import shutil
import socket
import subprocess
import sys

RESULTS_ROOT = "experiments/results"
CLASS_PC, CLASS_H100, CLASS_MISC = "exp-pc", "exp-h100", "misc"
CLASSES = (CLASS_PC, CLASS_H100, CLASS_MISC)
EXPERIMENT_CLASSES = (CLASS_PC, CLASS_H100)
KINDS = ("experiment", "smoke", "pilot", "calcheck")
MISC_KINDS = ("smoke", "pilot", "calcheck")
README = "README.md"
POW_PREFIX = "pow-"

ENV_CLASS = "RESULTS_CLASS"               # the owner's override: wins over everything
ENV_HOST_CLASS = "RESULTS_HOST_CLASS"     # replaces GPU detection only
ENV_SOURCE, ENV_EVIDENCE = "RESULTS_CLASS_SOURCE", "RESULTS_CLASS_EVIDENCE"
SOURCE_GPU = "gpu-detect"

NVIDIA_SMI_ARGS = ("--query-gpu=name", "--format=csv,noheader")
NVIDIA_SMI_TIMEOUT_S = 10.0
_H100_RE = re.compile(r"\bH100\b", re.IGNORECASE)
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

# The keys manifest_items() writes, in order. The host fields (owner, 2026-10-14): no run
# may again leave its host unrecorded.
HOST_FACT_KEYS = ("results_host_class", "hostname", "cpu_model", "gpu_model", "kernel")
MANIFEST_KEYS = ("results_class", "results_class_source", "results_class_evidence") \
    + HOST_FACT_KEYS


class ResultsLayoutError(ValueError):
    """A refused class, kind or directory name."""


@dataclasses.dataclass(frozen=True)
class Resolution:
    results_class: str
    source: str       # env:RESULTS_CLASS | kind:<kind> | env:RESULTS_HOST_CLASS | gpu-detect
    evidence: str     # what the host class rests on ("" when the class did not need it)


def _clean(value) -> str:
    """One manifest-safe line: no line breaks or tabs, single spaces."""
    return " ".join(str(value).split())


# --- the host ----------------------------------------------------------------------------

def _proc_gpu_models(proc_root):
    models = []
    pattern = os.path.join(proc_root, "driver", "nvidia", "gpus", "*", "information")
    for path in sorted(glob.glob(pattern)):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    key, sep, value = line.partition(":")
                    if sep and key.strip() == "Model" and value.strip():
                        models.append(_clean(value))
        except OSError:
            continue
    return models


_DEFAULT_DETECTION = None


def detect_gpus(proc_root="/proc", nvidia_smi=None, timeout_s=NVIDIA_SMI_TIMEOUT_S):
    """``(source, models, problem)`` for this host's NVIDIA GPUs.

    The models come from the driver's /proc/driver/nvidia/gpus/*/information files (bare
    metal, no subprocess), else from ``nvidia-smi`` (the first on PATH unless one is given;
    on WSL that is /usr/lib/wsl/lib/nvidia-smi), else there are none. ``problem`` names an
    nvidia-smi that failed or timed out. With the default arguments the result is computed
    once per process: a run asks twice (its class and its manifest).
    """
    global _DEFAULT_DETECTION
    default = (proc_root, nvidia_smi, timeout_s) == ("/proc", None, NVIDIA_SMI_TIMEOUT_S)
    if default and _DEFAULT_DETECTION is not None:
        return _DEFAULT_DETECTION
    models = _proc_gpu_models(proc_root)
    if models:
        result = ("proc", tuple(models), "")
    else:
        tool = nvidia_smi if nvidia_smi is not None else shutil.which("nvidia-smi")
        if not tool:
            result = ("none", (), "")
        else:
            try:
                done = subprocess.run([tool, *NVIDIA_SMI_ARGS], stdin=subprocess.DEVNULL,
                                      capture_output=True, text=True, timeout=timeout_s,
                                      check=False)
            except subprocess.TimeoutExpired:
                result = ("nvidia-smi", (), f"nvidia-smi timed out after {timeout_s:g} s")
            except OSError as exc:
                result = ("nvidia-smi", (), f"nvidia-smi failed: {exc.strerror or exc}")
            else:
                if done.returncode != 0:
                    result = ("nvidia-smi", (), f"nvidia-smi exited {done.returncode}")
                else:
                    result = ("nvidia-smi", tuple(_clean(line) for line in done.stdout.splitlines()
                                                  if line.strip()), "")
    if default:
        _DEFAULT_DETECTION = result
    return result


def gpu_models(proc_root="/proc", nvidia_smi=None, timeout_s=NVIDIA_SMI_TIMEOUT_S) -> tuple:
    """The NVIDIA GPU model names of this host (empty when there is none or none is seen)."""
    return detect_gpus(proc_root, nvidia_smi, timeout_s)[1]


def host_class(environ=None, detection=None) -> tuple:
    """``(class, evidence)`` of this host: RESULTS_HOST_CLASS when set, else exp-h100 when a
    GPU model names an H100, else exp-pc (any other GPU, none, or a failed nvidia-smi)."""
    env = os.environ if environ is None else environ
    value = env.get(ENV_HOST_CLASS)
    if value is not None:
        if value not in EXPERIMENT_CLASSES:
            raise ResultsLayoutError(f"{ENV_HOST_CLASS} must be one of "
                                     f"{', '.join(EXPERIMENT_CLASSES)}, got {value!r}")
        return value, f"{ENV_HOST_CLASS}={value}"
    source, models, problem = detection if detection is not None else detect_gpus()
    models = tuple(_clean(m) for m in models)
    cls = CLASS_H100 if any(_H100_RE.search(m) for m in models) else CLASS_PC
    if problem:
        return cls, problem
    if models:
        return cls, f"{source}: {'; '.join(models)}"
    return cls, "no NVIDIA GPU found"


def cpu_model(proc_root="/proc") -> str:
    """The CPU model name from /proc/cpuinfo, else platform.processor(), else unknown."""
    try:
        with open(os.path.join(proc_root, "cpuinfo"), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                key, sep, value = line.partition(":")
                if sep and key.strip() in ("model name", "Model", "Hardware", "cpu model") \
                        and value.strip():
                    return _clean(value)
    except OSError:
        pass
    return _clean(platform.processor()) or "unknown"


def host_facts(environ=None, detection=None) -> list:
    """``(key, value)`` pairs that name the host this process runs on: results_host_class,
    hostname, cpu_model, gpu_model (the models, or none) and kernel (``uname -r``)."""
    detection = detection if detection is not None else detect_gpus()
    cls, _evidence = host_class(environ, detection)
    _source, models, problem = detection
    if models:
        gpu = "; ".join(_clean(m) for m in models)
    else:
        gpu = f"unknown ({problem})" if problem else "none"
    return [("results_host_class", cls),
            ("hostname", _clean(socket.gethostname()) or "unknown"),
            ("cpu_model", cpu_model()),
            ("gpu_model", gpu),
            ("kernel", _clean(platform.release()) or "unknown")]


# --- the class ---------------------------------------------------------------------------

def check_class(value, what="results class") -> str:
    if value not in CLASSES:
        raise ResultsLayoutError(f"{what} must be one of {', '.join(CLASSES)}, got {value!r}")
    return value


def resolve(kind="experiment", environ=None) -> Resolution:
    """The class of a run of this ``kind``, by the rule in the module docstring."""
    env = os.environ if environ is None else environ
    if kind not in KINDS:
        raise ResultsLayoutError(f"kind must be one of {', '.join(KINDS)}, got {kind!r}")
    value = env.get(ENV_CLASS)
    if value is not None:
        check_class(value, ENV_CLASS)
        source = env.get(ENV_SOURCE)
        if source:   # the resolution of the driver that started this process
            return Resolution(value, _clean(source), _clean(env.get(ENV_EVIDENCE, "")))
        return Resolution(value, f"env:{ENV_CLASS}", "")
    if kind in MISC_KINDS:
        return Resolution(CLASS_MISC, f"kind:{kind}", "")
    cls, evidence = host_class(env)
    source = f"env:{ENV_HOST_CLASS}" if env.get(ENV_HOST_CLASS) is not None else SOURCE_GPU
    return Resolution(cls, source, evidence)


def env_items(resolution) -> dict:
    """The environment a driver passes on, so a child process records its resolution."""
    return {ENV_CLASS: resolution.results_class, ENV_SOURCE: resolution.source,
            ENV_EVIDENCE: resolution.evidence}


def manifest_items(resolution, environ=None, detection=None) -> list:
    """``(key, value)`` pairs for a run manifest, in MANIFEST_KEYS order; every value is one
    line (a key=value manifest has no quoting)."""
    items = [("results_class", resolution.results_class),
             ("results_class_source", resolution.source),
             ("results_class_evidence", resolution.evidence)] + host_facts(environ, detection)
    return [(key, _clean(value)) for key, value in items]


# --- paths -------------------------------------------------------------------------------

def check_name(value, what) -> str:
    """An experiment or subdirectory name: one plain path component, never a PoW root, a
    class or the README."""
    if not isinstance(value, str) or not _NAME_RE.match(value) or ".." in value \
            or value.startswith(POW_PREFIX) or value in CLASSES or value == README:
        raise ResultsLayoutError(f"{what} {value!r} is not a results directory name (letters, "
                                 f"digits, '.', '_' and '-'; not pow-*, a class or {README})")
    return value


def check_run_name(value) -> str:
    """A run name: one path component (run ids are free-form, e.g. the split runner's)."""
    if not isinstance(value, str) or value in ("", ".", "..") or "/" in value \
            or "\x00" in value:
        raise ResultsLayoutError(f"run name {value!r} must be one path component")
    return value


def class_root(results_class) -> str:
    return f"{RESULTS_ROOT}/{check_class(results_class)}"


def experiment_dir(results_class, experiment) -> str:
    """experiments/results/<class>/<experiment>, repository-relative."""
    return f"{class_root(results_class)}/{check_name(experiment, 'experiment')}"


def run_dir(results_class, experiment, subdir, run_name) -> str:
    """experiments/results/<class>/<experiment>/<subdir>/<run_name>, repository-relative."""
    return (f"{experiment_dir(results_class, experiment)}/{check_name(subdir, 'subdirectory')}"
            f"/{check_run_name(run_name)}")


def find_runs(repo_root, experiment, classes=CLASSES) -> list:
    """The existing experiments/results/<class>/<experiment> directories under ``repo_root``
    (absolute), in ``classes`` order: a reader finds an experiment on every host."""
    check_name(experiment, "experiment")
    found = []
    for cls in classes:
        path = os.path.join(repo_root, experiment_dir(cls, experiment))
        if os.path.isdir(path):
            found.append(path)
    return found


def classify(rel_path):
    """The class of a repository-relative path under experiments/results, "pow" for one
    under a PoW root, None for anything else."""
    parts = os.path.normpath(rel_path).split(os.sep)
    root = RESULTS_ROOT.split("/")
    if len(parts) <= len(root) or parts[:len(root)] != root:
        return None
    top = parts[len(root)]
    if top in CLASSES:
        return top
    if top.startswith(POW_PREFIX):
        return "pow"
    return None


# --- command line --------------------------------------------------------------------------

def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="The experiments/results layout (class and paths).")
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("resolve", help="print <class> TAB <source> TAB <evidence>")
    r.add_argument("--kind", default="experiment", choices=KINDS)
    for name in ("experiment-dir", "run-dir"):
        c = sub.add_parser(name)
        c.add_argument("--class", dest="results_class", required=True)
        c.add_argument("--experiment", required=True)
        if name == "run-dir":
            c.add_argument("--subdir", required=True)
            c.add_argument("--run-name", required=True)
    f = sub.add_parser("find", help="the existing <class>/<experiment> directories")
    f.add_argument("--repo-root", required=True)
    f.add_argument("--experiment", required=True)
    sub.add_parser("host-facts", help="the host fields of a run manifest, key=value")
    args = p.parse_args(argv)
    try:
        if args.command == "resolve":
            res = resolve(args.kind)
            print(f"{res.results_class}\t{res.source}\t{res.evidence}")
        elif args.command == "experiment-dir":
            print(experiment_dir(args.results_class, args.experiment))
        elif args.command == "run-dir":
            print(run_dir(args.results_class, args.experiment, args.subdir, args.run_name))
        elif args.command == "find":
            for path in find_runs(args.repo_root, args.experiment):
                print(path)
        else:
            for key, value in host_facts():
                print(f"{key}={value}")
    except ResultsLayoutError as exc:
        print(f"results_layout: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
