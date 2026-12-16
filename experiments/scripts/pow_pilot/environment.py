"""Environment probe for PoW calibration and Pilot runs (plan section 13.7).

Captures the environment block recorded in every run: OS, kernel,
virtualization, ``lscpu`` fields, affinity, cgroup, memory, Python and OpenSSL
builds, multiprocessing start method and tool availability. The hostname is
never recorded raw: only a salted SHA-256 and the 8-hex run-id suffix of
section 23 are kept. Every field is present; a field that cannot be measured
is ``null`` and its reason is listed under ``null_reasons``.
"""

import argparse
import hashlib
import json
import multiprocessing
import os
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import time

ENVIRONMENT_SCHEMA_FAMILY = "pow-environment"
ENVIRONMENT_SCHEMA_VERSION = 1
HOSTNAME_SALT = b"pow-environment/v1|"
LSCPU_FIELDS = ("Architecture", "Model name", "CPU(s)", "Thread(s) per core",
                "Core(s) per socket", "Socket(s)")
TOOLS = ("taskset", "pidstat", "perf", "lscpu")
REQUIRED_FIELDS = (
    "schema_family", "schema_version", "captured_utc", "os", "kernel", "machine",
    "virtualization", "lscpu", "nproc", "affinity", "proc_self_cpuset",
    "cgroup_version", "memory_total_kib", "python_version", "python_build",
    "python_implementation", "openssl_version", "sha256_implementation",
    "multiprocessing_start_method", "tools", "hostname_salted_sha256",
    "hostname_run_suffix", "null_reasons",
)


def _run_text(argv):
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"{argv[0]}: {type(exc).__name__}: {exc}"
    return proc.stdout, None


def _os_release():
    try:
        with open("/etc/os-release", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"'), None
    except OSError as exc:
        return None, f"/etc/os-release: {exc}"
    return None, "/etc/os-release has no PRETTY_NAME"


def _virtualization():
    out, err = _run_text(["systemd-detect-virt"])
    if out is None:
        return None, err
    value = out.strip()
    return (value, None) if value else (None, "systemd-detect-virt printed nothing")


def _lscpu():
    out, err = _run_text(["lscpu"])
    if out is None:
        return None, err
    fields = {}
    for line in out.splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip() in LSCPU_FIELDS:
            fields[key.strip()] = value.strip()
    missing = [k for k in LSCPU_FIELDS if k not in fields]
    if missing:
        return None, f"lscpu output lacks {missing}"
    return fields, None


def _read_first_line(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.readline().strip(), None
    except OSError as exc:
        return None, f"{path}: {exc}"


def _memory_total_kib():
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]), None
    except (OSError, ValueError, IndexError) as exc:
        return None, f"/proc/meminfo: {exc}"
    return None, "/proc/meminfo has no MemTotal"


def _cgroup_version():
    if os.path.exists("/sys/fs/cgroup/cgroup.controllers"):
        return 2, None
    if os.path.isdir("/sys/fs/cgroup"):
        return 1, None
    return None, "/sys/fs/cgroup is absent"


def hostname_run_suffix(hostname=None) -> str:
    """The 8-hex run-id suffix of plan section 23: ``sha256(hostname)[:8]``."""
    name = socket.gethostname() if hostname is None else hostname
    return hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]


def make_run_id(environment_class: str, *, now=None, hostname=None) -> str:
    """``<YYYYMMDDTHHMMSSZ>-<environment_class>-<8 hex of sha256(hostname)>`` (UTC)."""
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))
    return f"{stamp}-{environment_class}-{hostname_run_suffix(hostname)}"


def probe_environment(*, hostname=None) -> dict:
    """Return the environment block. Never raises for an unavailable field."""
    reasons = {}

    def keep(name, pair):
        value, reason = pair
        if value is None:
            reasons[name] = reason or "unavailable"
        return value

    name = socket.gethostname() if hostname is None else hostname
    try:
        affinity = sorted(os.sched_getaffinity(0))
    except (AttributeError, OSError) as exc:
        affinity = None
        reasons["affinity"] = f"sched_getaffinity: {exc}"
    env = {
        "schema_family": ENVIRONMENT_SCHEMA_FAMILY,
        "schema_version": ENVIRONMENT_SCHEMA_VERSION,
        "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "os": keep("os", _os_release()),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "virtualization": keep("virtualization", _virtualization()),
        "lscpu": keep("lscpu", _lscpu()),
        "nproc": os.cpu_count(),
        "affinity": affinity,
        "proc_self_cpuset": keep("proc_self_cpuset", _read_first_line("/proc/self/cpuset")),
        "cgroup_version": keep("cgroup_version", _cgroup_version()),
        "memory_total_kib": keep("memory_total_kib", _memory_total_kib()),
        "python_version": platform.python_version(),
        "python_build": " ".join(platform.python_build()),
        "python_implementation": platform.python_implementation(),
        "openssl_version": ssl.OPENSSL_VERSION,
        "sha256_implementation": f"hashlib.sha256 ({type(hashlib.sha256()).__module__})",
        "multiprocessing_start_method": multiprocessing.get_start_method(allow_none=False),
        "tools": {tool: shutil.which(tool) is not None for tool in TOOLS},
        "hostname_salted_sha256": hashlib.sha256(HOSTNAME_SALT + name.encode("utf-8")).hexdigest(),
        "hostname_run_suffix": hostname_run_suffix(name),
    }
    env["null_reasons"] = reasons
    return env


def validate_environment(env) -> list:
    """Return a list of problems (empty when the block is schema-valid)."""
    problems = []
    if not isinstance(env, dict):
        return ["environment block is not an object"]
    for field in REQUIRED_FIELDS:
        if field not in env:
            problems.append(f"missing field {field}")
    if env.get("schema_family") != ENVIRONMENT_SCHEMA_FAMILY:
        problems.append("unknown schema_family")
    if env.get("schema_version") != ENVIRONMENT_SCHEMA_VERSION:
        problems.append("unknown schema_version")
    reasons = env.get("null_reasons")
    if not isinstance(reasons, dict):
        problems.append("null_reasons is not an object")
        reasons = {}
    for field in REQUIRED_FIELDS:
        if field in env and env[field] is None and field not in reasons:
            problems.append(f"{field} is null without a reason")
    for field in reasons:
        if env.get(field) is not None:
            problems.append(f"{field} has a null reason but a value")
    return problems


def write_environment(path, env=None) -> dict:
    """Write the environment block to ``path`` without overwriting."""
    env = probe_environment() if env is None else env
    problems = validate_environment(env)
    if problems:
        raise ValueError(f"environment block invalid: {problems}")
    with open(path, "x", encoding="utf-8") as fh:
        json.dump(env, fh, indent=2, sort_keys=True, allow_nan=False)
        fh.write("\n")
    return env


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Capture the PoW run environment block.")
    parser.add_argument("--out", required=True, help="output JSON path (never overwritten)")
    args = parser.parse_args(argv)
    try:
        write_environment(args.out)
    except FileExistsError:
        print(f"[!] refusing to overwrite {args.out}", file=sys.stderr)
        return 3
    except (OSError, ValueError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
