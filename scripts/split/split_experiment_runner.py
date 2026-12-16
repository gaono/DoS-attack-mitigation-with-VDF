#!/usr/bin/env python3
"""Deterministic experiment runner for split-protocol experiments.

Orchestrates: config validation → parameter check → result directory →
manifest → server launch → readiness → monitor → legitimate clients →
warm-up → attacker clients → await clients → grace → SIGTERM → drain →
artifact collection → single-run validation → structured outcome.

All client counts are finite; termination is deterministic.
"""
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import time

def _find_repo_root(start):
    """Walk up from ``start`` to the directory that holds both ``src/`` and ``.git``."""
    here = os.path.abspath(start)
    while True:
        if os.path.isdir(os.path.join(here, "src")) and os.path.exists(os.path.join(here, ".git")):
            return here
        parent = os.path.dirname(here)
        if parent == here:
            raise RuntimeError(f"repository root (src/ and .git) not found above {start}")
        here = parent


sys.path.insert(0, _find_repo_root(__file__))
from scripts.lib import results_layout
from scripts.split.check_comparison_set import ComparisonSetError, check_comparison_set
from scripts.split.manifest import (
    fingerprint_params, generate_manifest, get_repo_revision, write_json_atomic)
from scripts.split.provenance import (
    LAUNCHER_ENV_VAR, assert_no_secret, collect_provenance)


RUN_STATUS_SCHEMA_VERSION = 1
READINESS_TIMEOUT = 30
WALL_CLOCK_TIMEOUT_DEFAULT = 1800
MONITOR_SCRIPT = "experiments/abandon/monitor_container.sh"

# Connection-record storage modes accepted by the server (--record-lists).
# Research runs (accumulation, saturation) require "off" — plan §39.4/§39.5.
RECORD_LISTS_RESEARCH = "off"
RECORD_LISTS_DIAGNOSTIC = "full"
RECORD_LISTS_MODES = {RECORD_LISTS_RESEARCH, RECORD_LISTS_DIAGNOSTIC}

# Arms and client paths (F-04). The VDF arm with the frozen client
# (src.dos.vdf_client, abandon-only attackers) is the default and launches
# exactly what this runner launched before. Every other arm/client setting
# goes through the unified client (src.split_client.client), so the arms
# differ only in the puzzle.
ARM_VDF = "vdf"
POW_ARMS = ("hashcash", "equix")
ARMS = (ARM_VDF,) + POW_ARMS
CLIENT_IMPL_FROZEN = "vdf_client"
CLIENT_IMPL_UNIFIED = "unified"
CLIENT_IMPLS = (CLIENT_IMPL_FROZEN, CLIENT_IMPL_UNIFIED)
ATTACKER_STRATEGIES = ("abandon", "solve")
# inter: P attacker processes, one challenge each at a time (one solver worker);
# intra: one attacker process whose W solver workers cooperate on one challenge.
ATTACKER_MODES = ("inter", "intra")
# Server flags only the VDF server takes; every other flag in the server argv
# is shared policy and is passed with the same value to both servers.
VDF_ONLY_SERVER_FLAGS = ("--selector-mode", "--protocol-mode", "--max-pending",
                         "--pending-ttl", "--params-file", "--vdf-trace-file",
                         "--verdict-evidence")
# Run-local VDF verdict evidence (F-03): the VDF server writes its verdict rows into
# the run directory and the manifest declares them, so the validator requires them.
VERDICT_EVIDENCE_DECLARATION = {"schema_family": "vdf-verdict", "schema_version": 1,
                                "artifact": "phase_b_verdicts.jsonl"}

_APPROVED_BASE_T = None


def approved_base_t():
    """The approved VDF base_t: DEFAULT_INITIAL_BASE_T of src/vdf_selector/growth.py,
    the value both servers use without --base-t. Read through this interpreter in a
    subprocess (runners never import src in-process), once per process."""
    global _APPROVED_BASE_T
    if _APPROVED_BASE_T is None:
        root = _find_repo_root(__file__)
        r = subprocess.run(
            [sys.executable, "-c", "from src.vdf_selector.growth import "
             "DEFAULT_INITIAL_BASE_T as t; print(t)"],
            cwd=root, env=dict(os.environ, PYTHONPATH=root),
            capture_output=True, text=True, timeout=60)
        if r.returncode != 0 or not r.stdout.strip().isdigit():
            raise RuntimeError("cannot read DEFAULT_INITIAL_BASE_T from "
                               f"src/vdf_selector/growth.py: {r.stderr.strip()[-500:]}")
        _APPROVED_BASE_T = int(r.stdout.strip())
    return _APPROVED_BASE_T


def default_run_id(now=None, pid=None):
    """The run id used when none is given: the UTC start time with an explicit Z marker
    and the runner's PID, e.g. 20261005T060945Z_12345 (F-18; the stamp the pow tooling
    uses). An id given with --run-id is used verbatim, so ids in the earlier local-time
    form (YYYYmmdd_HHMMSS_<pid>) stay valid: nothing parses a run id."""
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() if now is None else now))
    return f"{stamp}_{os.getpid() if pid is None else pid}"


class DependencyError(Exception):
    """A configured run dependency (calibration file, monitor script) is
    missing or unusable."""


def check_dependency_file(path, dependency_type, require_executable=False):
    """Return None if `path` is a usable dependency file, else a deterministic
    error message naming the dependency type and the path.

    No alternative is searched for or substituted: the configured path is the
    only path considered.
    """
    if not os.path.exists(path):
        return f"{dependency_type} not found: {path}"
    if not os.path.isfile(path):
        return f"{dependency_type} is not a regular file: {path}"
    if not os.access(path, os.R_OK):
        return f"{dependency_type} is not readable: {path}"
    if require_executable and not os.access(path, os.X_OK):
        return f"{dependency_type} is not executable: {path}"
    return None


class RunConfig:
    """Single authoritative source for all run configuration.

    Every controlled variable (plan §40.4) has an explicit value here. The
    same object feeds the server argv, client argv, manifest, launched-command
    record, run status, and validator expectations.
    """

    DEFAULTS = {
        "experiment_type": "accumulation",
        "selector_mode": "stateful",
        "protocol_mode": "split",
        # None: the approved base_t, resolved from the canonical constant
        # (approved_base_t()); an explicit value still takes precedence.
        "fixed_t": None,
        "max_pending": 10000,
        "legit_count": 100,
        "legit_interval": 3,
        "legit_jitter": 0.1,
        "attack_count": 500,
        "attack_interval": 0.5,
        "attack_jitter": 0.1,
        "warmup_secs": 30,
        "grace_secs": 10,
        "server_port": 65432,
        "server_host": "127.0.0.1",
        "pending_ttl": 900,
        "metrics_interval": 5,
        "hold_time": 0,
        "growth_model": "constant",
        "max_conn": 5,
        "window": 60,
        "seed": 42,
        # Research runs require "off" (plan §39.4/§39.5). "full" is a
        # deliberate diagnostic configuration only.
        "record_lists": RECORD_LISTS_RESEARCH,
        "enable_trace": False,
        "drain_timeout": 30,
        "params_file": "data/vdf_params.txt",
        "wall_clock_timeout": WALL_CLOCK_TIMEOUT_DEFAULT,
        "legit_socket_timeout": 300,
        "attacker_socket_timeout": 30,
        # Monitoring (plan §25.1 step 2, §38.4). monitor_target is the docker
        # container whose stats are sampled; None means no monitor.
        "monitor_target": None,
        "monitor_script": MONITOR_SCRIPT,
        "monitor_interval": 1,
        # Optional containerised server launch: when set, the server runs in
        # `docker run --network host` with the repository bind-mounted, so the
        # monitor target is the server's own container.
        "server_container_image": None,
        # Calibration provenance (plan §26, §3.16.1). Hashed at launch.
        "calibration_commit": None,
        "calibration_record_path": None,
        "calibration_samples_path": None,
        "calibration_measurement_mode": None,
        "calibration_concurrency_level": None,
        "readiness_timeout": READINESS_TIMEOUT,
        "arm": ARM_VDF,
        # None resolves to the frozen client for the VDF arm, else unified.
        "client_impl": None,
        # Comparison mode: every arm resolves to the unified client and any
        # other client is refused (check_comparison_set).
        "comparison": False,
        "pow_calibration_file": None,
        "allow_test_calibration": False,
        "solve_timeout": 180.0,
        "attacker_strategy": "abandon",
        "attacker_mode": "inter",
        "attacker_processes": 1,
        "attacker_solver_workers": 1,
    }

    # Unified-client settings recorded in the manifest (and its configuration
    # ID) whenever the run is not the historical default.
    CLIENT_CONFIG_KEYS = ("client_impl", "solve_timeout", "attacker_strategy",
                          "attacker_mode", "attacker_processes", "attacker_solver_workers")

    EXTRA_KEYS = ("run_id", "result_base", "base_t", "run_kind")
    # --run-kind: a pilot or smoke run goes to misc; an experiment run takes the host's class
    RUN_KINDS = ("experiment", "pilot", "smoke")

    def __init__(self, overrides=None, repo_root=None):
        # what the caller asked for, before defaults (manifest provenance)
        self.requested_overrides = dict(overrides or {})
        self._values = dict(self.DEFAULTS)
        if overrides:
            for k, v in overrides.items():
                if k in self.DEFAULTS or k in self.EXTRA_KEYS:
                    self._values[k] = v
                else:
                    raise ValueError(f"unknown RunConfig key: {k!r}")

        if "run_id" not in self._values:
            self._values["run_id"] = default_run_id()

        if self._values["fixed_t"] is None:
            self._values["fixed_t"] = approved_base_t()
        self._values["base_t"] = self._values.get("base_t", self._values["fixed_t"])

        if self._values["record_lists"] not in RECORD_LISTS_MODES:
            raise ValueError(
                f"record_lists must be one of {sorted(RECORD_LISTS_MODES)}, "
                f"got {self._values['record_lists']!r}")
        if self._values["experiment_type"] not in ("accumulation", "saturation"):
            raise ValueError(
                f"unsupported experiment_type {self._values['experiment_type']!r}")
        if self._values["selector_mode"] not in ("stateful", "stateless"):
            raise ValueError(
                f"unsupported selector_mode {self._values['selector_mode']!r}")
        for key in ("legit_count", "attack_count"):
            if not isinstance(self._values[key], int) or self._values[key] < 0:
                raise ValueError(f"{key} must be a non-negative integer")
        if self._values["legit_count"] == 0 and self._values["attack_count"] == 0:
            raise ValueError("workload is empty: legit_count and attack_count are both 0")
        if self.run_kind not in self.RUN_KINDS:
            raise ValueError(f"run_kind must be one of {self.RUN_KINDS}, got {self.run_kind!r}")
        self._validate_arm()

        self.repo_root = os.path.abspath(repo_root or os.getcwd())
        self._resolution = None
        self.results_resolution      # a refused RESULTS_CLASS is a configuration error, now

    def _validate_arm(self):
        v = self._values
        if v["arm"] not in ARMS:
            raise ValueError(f"arm must be one of {ARMS}, got {v['arm']!r}")
        if not isinstance(v["comparison"], bool):
            raise ValueError("comparison must be a boolean")
        if v["client_impl"] is None:
            v["client_impl"] = (CLIENT_IMPL_FROZEN if v["arm"] == ARM_VDF and not v["comparison"]
                                else CLIENT_IMPL_UNIFIED)
        if v["client_impl"] not in CLIENT_IMPLS:
            raise ValueError(f"client_impl must be one of {CLIENT_IMPLS}")
        if v["comparison"]:
            try:
                check_comparison_set([(f"--arm {v['arm']}", v["arm"], v["client_impl"])])
            except ComparisonSetError as exc:
                raise ValueError(f"--comparison: {exc}") from exc
        if v["attacker_strategy"] not in ATTACKER_STRATEGIES:
            raise ValueError(f"attacker_strategy must be one of {ATTACKER_STRATEGIES}")
        if v["attacker_mode"] not in ATTACKER_MODES:
            raise ValueError(f"attacker_mode must be one of {ATTACKER_MODES}")
        for key in ("attacker_processes", "attacker_solver_workers"):
            if not isinstance(v[key], int) or v[key] < 1:
                raise ValueError(f"{key} must be a positive integer")
        if v["arm"] in POW_ARMS:
            if v["client_impl"] != CLIENT_IMPL_UNIFIED:
                raise ValueError("PoW arms run the unified client only")
            if v["selector_mode"] != "stateless":
                raise ValueError("PoW arms are stateless: selector_mode must be stateless")
            if not v["pow_calibration_file"]:
                raise ValueError("PoW arms need pow_calibration_file")
            if v["enable_trace"]:
                raise ValueError("enable_trace is a VDF-server option")
        if v["client_impl"] == CLIENT_IMPL_UNIFIED and v["selector_mode"] != "stateless":
            raise ValueError("the unified client drives stateless servers only")
        non_default = [k for k in ("solve_timeout", "attacker_strategy", "attacker_mode",
                                   "attacker_processes", "attacker_solver_workers")
                       if v[k] != self.DEFAULTS[k]]
        if non_default and v["client_impl"] != CLIENT_IMPL_UNIFIED:
            raise ValueError(f"{', '.join(non_default)} need the unified client")
        if v["attacker_mode"] == "inter" and v["attacker_solver_workers"] != 1:
            raise ValueError("inter-challenge attackers use one solver worker each")
        if v["attacker_mode"] == "intra":
            if v["attacker_processes"] != 1:
                raise ValueError("intra-challenge attackers are one process")
            if v["arm"] == ARM_VDF and v["attacker_solver_workers"] != 1:
                raise ValueError("VDF squaring is sequential: intra-challenge workers "
                                 "are not applicable to the VDF arm")
        if v["attacker_strategy"] == "abandon" and v["attacker_solver_workers"] != 1:
            raise ValueError("abandoning attackers never solve: attacker_solver_workers "
                             "must be 1")

    @property
    def is_default_client_path(self):
        """The historical path: frozen VDF client, one abandon-only attacker."""
        return (self["client_impl"] == CLIENT_IMPL_FROZEN
                and all(self[k] == self.DEFAULTS[k] for k in self.CLIENT_CONFIG_KEYS
                        if k != "client_impl"))

    def client_config(self):
        return {k: self[k] for k in self.CLIENT_CONFIG_KEYS}

    @property
    def resolved_pow_calibration_path(self):
        p = self._values.get("pow_calibration_file")
        return self._resolve_repo_path(p) if p else None

    def __getitem__(self, key):
        return self._values[key]

    def get(self, key, default=None):
        return self._values.get(key, default)

    @property
    def is_research_run(self):
        """A research run is any run whose record_lists mode is the
        research-required mode. A "full" run is diagnostic only."""
        return self._values["record_lists"] == RECORD_LISTS_RESEARCH

    @property
    def resolved_params_path(self):
        p = self._values["params_file"]
        if os.path.isabs(p):
            return p
        return os.path.abspath(os.path.join(self.repo_root, p))

    @property
    def run_kind(self):
        return self._values.get("run_kind", "experiment")

    @property
    def results_resolution(self):
        """The results class of this run (scripts/lib/results_layout.py), resolved once on
        first use; None with --result-base, which names the directory itself."""
        if self._values.get("result_base"):
            return None
        if self._resolution is None:
            self._resolution = results_layout.resolve(self.run_kind)
        return self._resolution

    @property
    def result_dir(self):
        base = self._values.get("result_base")
        if base:
            base = os.path.abspath(base)
            return os.path.join(
                base,
                f"split-{self['experiment_type']}",
                self["selector_mode"],
                self["run_id"],
            )
        return os.path.join(self.repo_root, results_layout.run_dir(
            self.results_resolution.results_class, f"split-{self['experiment_type']}",
            self["selector_mode"], self["run_id"]))

    @property
    def server_container_name(self):
        if not self._values.get("server_container_image"):
            return None
        safe = "".join(c if (c.isalnum() or c in "_.-") else "_"
                       for c in self["run_id"])
        return f"vdf-split-{safe}"

    def lifecycle_paths(self):
        """Absolute, run-local paths of every artifact written by the server,
        clients, monitor, and runner. One documented base: result_dir."""
        rd = self.result_dir
        return {
            "result_dir": rd,
            "manifest": os.path.join(rd, "manifest.json"),
            "launched_commands": os.path.join(rd, "launched_commands.json"),
            "run_status": os.path.join(rd, "run_status.json"),
            "monitor_marker": os.path.join(rd, "monitor_marker.json"),
            "server_metrics_csv": os.path.join(rd, "server_metrics.csv"),
            "stream_start_csv": os.path.join(rd, "connections_start.csv"),
            "stream_end_csv": os.path.join(rd, "connections_end_sorted.csv"),
            "server_stdout": os.path.join(rd, "server.stdout"),
            "server_stderr": os.path.join(rd, "server.stderr"),
            "server_logs_dir": os.path.join(rd, "server_logs"),
            "legit_client_jsonl": os.path.join(rd, "legit_client.jsonl"),
            "legit_client_stderr": os.path.join(rd, "legit_client.stderr"),
            "attacker_client_jsonl": os.path.join(rd, "attacker_client.jsonl"),
            "attacker_client_stderr": os.path.join(rd, "attacker_client.stderr"),
            "docker_stats_csv": os.path.join(rd, "docker-stats.csv"),
            "monitor_stdout": os.path.join(rd, "monitor.stdout"),
            "monitor_stderr": os.path.join(rd, "monitor.stderr"),
            "vdf_trace_log": os.path.join(rd, "vdf_trace.log"),
            "verdicts_jsonl": os.path.join(rd, "phase_b_verdicts.jsonl"),
            "pow_selector_metrics": os.path.join(rd, "pow_selector_metrics.json"),
        }

    def attacker_output_paths(self):
        """(jsonl, stderr) per attacker process; process 0 keeps the historical names."""
        lp = self.lifecycle_paths()
        out = [(lp["attacker_client_jsonl"], lp["attacker_client_stderr"])]
        for i in range(1, self["attacker_processes"]):
            out.append((os.path.join(lp["result_dir"], f"attacker_client_{i}.jsonl"),
                        os.path.join(lp["result_dir"], f"attacker_client_{i}.stderr")))
        return out

    def server_argv(self):
        """Server command line. In container mode the same python argv is
        wrapped in `docker run`; the server-side flags are identical."""
        lp = self.lifecycle_paths()
        argv = [
            "-m", "src.dos.detection_server",
            "--host", self["server_host"],
            "--port", str(self["server_port"]),
            "--selector-mode", self["selector_mode"],
            "--protocol-mode", "split",
            "--growth-model", "constant",
            "--base-t", str(self["fixed_t"]),
            "--max-pending", str(self["max_pending"]),
            "--pending-ttl", str(self["pending_ttl"]),
            "--metrics-interval", str(self["metrics_interval"]),
            "--record-lists", self["record_lists"],
            "--hold-time", str(self["hold_time"]),
            "--max-conn", str(self["max_conn"]),
            "--window", str(self["window"]),
            "--randomness", "0.0",
            "--drain-timeout", str(self["drain_timeout"]),
            "--strict-exit",
            "--params-file", self.resolved_params_path,
            "--metrics-csv-path", lp["server_metrics_csv"],
            "--stream-start-csv-path", lp["stream_start_csv"],
            "--stream-end-csv-path", lp["stream_end_csv"],
            "--run-id", self["run_id"],
            # The server writes its logs into this run's directory, never <repo>/logs.
            "--logs-dir", lp["server_logs_dir"],
        ]
        if self["enable_trace"]:
            argv += ["--vdf-trace-file", lp["vdf_trace_log"]]
        if self["arm"] in POW_ARMS:
            argv = self._pow_server_python_argv(argv)
        else:
            # Verdict evidence stays in this run, published atomically, never overwritten.
            argv += ["--verdicts-jsonl-path", lp["verdicts_jsonl"],
                     "--verdict-evidence", "run-local"]

        image = self._values.get("server_container_image")
        if not image:
            return [sys.executable] + argv

        rd = self.result_dir
        docker_argv = [
            "docker", "run", "--rm",
            "--name", self.server_container_name,
            "--network", "host",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-e", "PYTHONPATH=/app",
            "-w", "/app",
            "-v", f"{self.repo_root}:/app:ro",
            "-v", f"{lp['server_logs_dir']}:/app/logs",
            "-v", f"{rd}:{rd}",
            "-v", f"{self.resolved_params_path}:{self.resolved_params_path}:ro",
        ]
        cal = self.resolved_pow_calibration_path
        if self["arm"] in POW_ARMS:
            docker_argv += ["-v", f"{cal}:{cal}:ro"]
        docker_argv += [image, "python"]
        return docker_argv + argv

    def _pow_server_python_argv(self, vdf_argv):
        """The PoW server argv: every shared policy flag of the VDF argv, with the
        same value, plus the PoW-only backend, calibration and artifact flags."""
        lp = self.lifecycle_paths()
        shared = []
        rest = vdf_argv[2:]  # drop "-m src.dos.detection_server"
        i = 0
        while i < len(rest):
            flag = rest[i]
            takes_value = i + 1 < len(rest) and not rest[i + 1].startswith("--")
            if flag not in VDF_ONLY_SERVER_FLAGS:
                shared += rest[i:i + 2] if takes_value else [flag]
            i += 2 if takes_value else 1
        argv = ["-m", "src.pow.server", "--backend", self["arm"],
                "--calibration-file", self.resolved_pow_calibration_path]
        if self["allow_test_calibration"]:
            argv.append("--allow-test-calibration")
        return argv + shared + [
            "--verdicts-jsonl-path", lp["verdicts_jsonl"],
            "--pow-selector-metrics-path", lp["pow_selector_metrics"]]

    def _unified_client_argv(self, *, count, interval, jitter, seed, tag, socket_timeout):
        argv = [sys.executable, "-m", "src.split_client.client",
                "--arm", self["arm"],
                "-t", self["server_host"],
                "-p", str(self["server_port"]),
                "--count", str(count),
                "--interval", str(interval),
                "--jitter", str(jitter),
                "--seed", str(seed),
                "--tag", tag,
                "--socket-timeout", str(socket_timeout),
                "--solve-timeout", str(self["solve_timeout"]),
                "--run-id", self["run_id"]]
        if self["arm"] in POW_ARMS:
            argv += ["--calibration-file", self.resolved_pow_calibration_path]
            if self["allow_test_calibration"]:
                argv.append("--allow-test-calibration")
        return argv

    def legit_client_argv(self):
        if self["client_impl"] == CLIENT_IMPL_UNIFIED:
            return self._unified_client_argv(
                count=self["legit_count"], interval=self["legit_interval"],
                jitter=self["legit_jitter"], seed=self["seed"], tag="legit",
                socket_timeout=self["legit_socket_timeout"])
        return [
            sys.executable, "-m", "src.dos.vdf_client",
            "-t", self["server_host"],
            "-p", str(self["server_port"]),
            "--protocol-mode", "split",
            "--count", str(self["legit_count"]),
            "--interval", str(self["legit_interval"]),
            "--jitter", str(self["legit_jitter"]),
            "--seed", str(self["seed"]),
            "--tag", "legit",
            "--socket-timeout", str(self["legit_socket_timeout"]),
            "--run-id", self["run_id"],
        ]

    def attacker_client_argvs(self):
        """One argv per attacker process (attacker_processes of them)."""
        if self["client_impl"] != CLIENT_IMPL_UNIFIED:
            return [self.attacker_client_argv()]
        out = []
        for i in range(self["attacker_processes"]):
            argv = self._unified_client_argv(
                count=self["attack_count"], interval=self["attack_interval"],
                jitter=self["attack_jitter"], seed=self["seed"] + 1 + i, tag="attacker",
                socket_timeout=self["attacker_socket_timeout"])
            if self["attacker_strategy"] == "abandon":
                argv.append("--split-abandon")
            elif self["attacker_solver_workers"] > 1:
                argv += ["--solver-workers", str(self["attacker_solver_workers"])]
            out.append(argv)
        return out

    def attacker_client_argv(self):
        if self["client_impl"] == CLIENT_IMPL_UNIFIED:
            return self.attacker_client_argvs()[0]
        return [
            sys.executable, "-m", "src.dos.vdf_client",
            "-t", self["server_host"],
            "-p", str(self["server_port"]),
            "--protocol-mode", "split",
            "--split-abandon",
            "--count", str(self["attack_count"]),
            "--interval", str(self["attack_interval"]),
            "--jitter", str(self["attack_jitter"]),
            "--seed", str(self["seed"] + 1),
            "--tag", "attacker",
            "--socket-timeout", str(self["attacker_socket_timeout"]),
            "--run-id", self["run_id"],
        ]

    def monitor_argv(self):
        """Monitor command line, or None when no monitor target is set."""
        target = self._values.get("monitor_target")
        if not target:
            return None
        script = self["monitor_script"]
        if not os.path.isabs(script):
            script = os.path.join(self.repo_root, script)
        return ["bash", script, target,
                self.lifecycle_paths()["docker_stats_csv"],
                str(self["monitor_interval"])]

    _CALIBRATION_FILES = (
        ("calibration_record_path", "calibration_record_sha256", "calibration record"),
        ("calibration_samples_path", "calibration_samples_sha256", "calibration samples"),
    )

    def _resolve_repo_path(self, p):
        return p if os.path.isabs(p) else os.path.join(self.repo_root, p)

    def dependency_errors(self):
        """Check every configured file dependency without launching anything.

        Returns a list of error messages (empty when all are usable). Only
        configured paths are checked; nothing is substituted.
        """
        errors = []
        for key, _sha_key, dep_type in self._CALIBRATION_FILES:
            p = self._values.get(key)
            if not p:
                continue
            err = check_dependency_file(self._resolve_repo_path(p), dep_type)
            if err:
                errors.append(err)
        cal = self.resolved_pow_calibration_path
        if cal:
            err = check_dependency_file(cal, "PoW calibration record")
            if err:
                errors.append(err)
        if self["comparison"] and self["arm"] in POW_ARMS:
            errors += self._comparison_calibration_errors(cal)
        monitor_argv = self.monitor_argv()
        if monitor_argv is not None:
            # The monitor is run as `bash <script> ...`, so the script must be
            # a readable regular file; the executable bit is not required.
            err = check_dependency_file(monitor_argv[1], "monitor script")
            if err:
                errors.append(err)
        return errors

    def _comparison_calibration_errors(self, cal):
        """N-03: a comparison never runs a PoW arm with the test calibration flag, which would
        admit synthetic test records (and, for Equi-X, skip the registry in the server and
        client loaders). Owner decision D4: an Equi-X comparison also accepts only a record
        listed frozen in docs/POW/equix/calibration-2026-10/FROZEN.md."""
        from src.pow.backends import EQUIX_FROZEN_MD
        from src.pow.calibration import CalibrationError, require_frozen_record
        errors = []
        if self["allow_test_calibration"]:
            why = (f"an Equi-X comparison loads only a record listed frozen in {EQUIX_FROZEN_MD}"
                   if self["arm"] == "equix" else
                   "a comparison loads only experimental records, never a synthetic test record")
            errors.append(f"--comparison with --arm {self['arm']} refuses "
                          f"--allow-test-calibration: {why}")
        if (self["arm"] == "equix" and cal
                and check_dependency_file(cal, "PoW calibration record") is None):
            try:
                require_frozen_record(cal, "equix-hashx")
            except CalibrationError as exc:
                errors.append(f"PoW calibration record refused for an Equi-X comparison: {exc}")
        return errors

    def calibration_config(self):
        """Calibration provenance fields for the manifest. Record and sample
        files are hashed at launch; paths are resolved against repo_root."""
        out = {}
        for key in ("calibration_commit", "calibration_measurement_mode",
                    "calibration_concurrency_level"):
            if self._values.get(key) is not None:
                out[key] = self._values[key]
        for key, sha_key, dep_type in self._CALIBRATION_FILES:
            p = self._values.get(key)
            if not p:
                continue
            resolved = self._resolve_repo_path(p)
            err = check_dependency_file(resolved, dep_type)
            if err:
                raise DependencyError(err)
            with open(resolved, "rb") as f:
                out[sha_key] = hashlib.sha256(f.read()).hexdigest()
            out[key] = p
        return out

    def manifest_config(self):
        lp = self.lifecycle_paths()
        cfg = {
            "experiment_type": self["experiment_type"],
            "selector_mode": self["selector_mode"],
            "protocol_mode": "split",
            "run_id": self["run_id"],
            "fixed_t": self["fixed_t"],
            "base_t": self._values.get("base_t", self["fixed_t"]),
            "max_pending": self["max_pending"],
            "pending_ttl": self["pending_ttl"],
            "growth_model": self["growth_model"],
            "max_conn": self["max_conn"],
            "window": self["window"],
            "hold_time": self["hold_time"],
            "metrics_interval": self["metrics_interval"],
            "legit_count": self["legit_count"],
            "legit_interval": self["legit_interval"],
            "legit_jitter": self["legit_jitter"],
            "attack_count": self["attack_count"],
            "attack_interval": self["attack_interval"],
            "attack_jitter": self["attack_jitter"],
            "warmup_secs": self["warmup_secs"],
            "grace_secs": self["grace_secs"],
            "seed": self["seed"],
            "record_lists": self["record_lists"],
            "legit_socket_timeout": self["legit_socket_timeout"],
            "attacker_socket_timeout": self["attacker_socket_timeout"],
            "monitor_target": self._values.get("monitor_target"),
            "monitor_interval": self["monitor_interval"],
            "server_container_image": self._values.get("server_container_image"),
            "server_container_name": self.server_container_name,
            "params_file": self.resolved_params_path,
            "arm": self["arm"],
            "repo_root": self.repo_root,
            "repo_revision": get_repo_revision(self.repo_root),
            "result_dir": lp["result_dir"],
            "artifact_paths": {
                k: v for k, v in lp.items()
                if k in ("server_metrics_csv", "stream_start_csv", "stream_end_csv",
                         "docker_stats_csv", "legit_client_jsonl",
                         "attacker_client_jsonl", "server_stdout", "server_stderr")
            },
        }
        if not self.is_default_client_path:
            cfg["client_config"] = self.client_config()
        if self.results_resolution is not None:
            res = self.results_resolution
            cfg.update(results_class=res.results_class, results_class_source=res.source,
                       results_class_evidence=res.evidence)
        if self["arm"] == ARM_VDF:
            cfg["verdict_evidence"] = dict(VERDICT_EVIDENCE_DECLARATION)
        cal = self.resolved_pow_calibration_path
        if cal:
            err = check_dependency_file(cal, "PoW calibration record")
            if err:
                raise DependencyError(err)
            with open(cal, "rb") as f:
                cfg["pow_calibration_sha256"] = hashlib.sha256(f.read()).hexdigest()
            cfg["pow_calibration_file"] = self["pow_calibration_file"]
        cfg.update(self.calibration_config())
        return cfg

    def validator_expectations(self):
        """Expectations handed to the validator. They come from the launch
        configuration, never from the artifacts being validated."""
        return {
            "growth_model": self["growth_model"],
            "base_t": self._values.get("base_t", self["fixed_t"]),
            "selector_mode": self["selector_mode"],
            "protocol_mode": "split",
            "experiment_type": self["experiment_type"],
            "record_lists": self["record_lists"],
            "research_run": self.is_research_run,
            "legit_count": self["legit_count"],
            "attack_count": self["attack_count"],
            "max_pending": self["max_pending"],
            "attacker_strategy": self["attacker_strategy"],
            "attacker_processes": self["attacker_processes"],
            "verdict_evidence": self["arm"] == ARM_VDF,
        }

    def to_dict(self):
        d = dict(self._values)
        d["resolved_params_path"] = self.resolved_params_path
        d["result_dir"] = self.result_dir
        res = self.results_resolution
        d["results_resolution"] = None if res is None else {
            "results_class": res.results_class, "source": res.source, "evidence": res.evidence}
        d["repo_root"] = self.repo_root
        d["is_research_run"] = self.is_research_run
        d["server_container_name"] = self.server_container_name
        d["lifecycle_paths"] = self.lifecycle_paths()
        d["server_argv"] = self.server_argv()
        d["legit_client_argv"] = self.legit_client_argv()
        d["attacker_client_argv"] = (self.attacker_client_argv()
                                     if self["attack_count"] > 0 else None)
        if not self.is_default_client_path:
            d["attacker_client_argvs"] = (self.attacker_client_argvs()
                                          if self["attack_count"] > 0 else None)
        d["monitor_argv"] = self.monitor_argv()
        d["validator_expectations"] = self.validator_expectations()
        return d


def _check_port_open(host, port, timeout=1):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.close()
        return True
    except (ConnectionRefusedError, OSError):
        return False


def _wait_ready_accounted(host, port, timeout=READINESS_TIMEOUT, server_proc=None,
                          poll_interval=0.2):
    """Poll the server port until one TCP connect succeeds.

    Returns a readiness-accounting dict. Every successful probe is one
    accepted physical connection on the server (the accept loop accepts
    every queued connection); it carries no frame, so the split handler
    classifies it as `eof_before_frame`, emits one start and one end
    lifecycle record, and increments no Phase A counter.
    """
    deadline = time.monotonic() + timeout
    attempts = 0
    successes = 0
    ready = False
    server_exited = False
    while time.monotonic() < deadline:
        if server_proc is not None and server_proc.poll() is not None:
            server_exited = True
            break
        attempts += 1
        if _check_port_open(host, port):
            successes += 1
            ready = True
            break
        time.sleep(poll_interval)
    return {
        "readiness_probe_used": True,
        "readiness_probe_ready": ready,
        "readiness_probe_attempts": attempts,
        "readiness_probe_successes": successes,
        "readiness_probe_failures": attempts - successes,
        "readiness_probe_timeout_secs": timeout,
        "readiness_probe_server_exited": server_exited,
        # The server does not report accepted probe sockets separately; the
        # count is reconciled offline against physical_connections and the
        # eof_before_frame lifecycle records by the validator.
        "readiness_probe_accepted_connections": None,
        "readiness_probe_emits_lifecycle_records": True,
        "readiness_probe_emits_phase_a": False,
        "readiness_probe_accounting_note": (
            "each successful probe is one accepted physical connection with "
            "no frame: one start record (classification pending) and one end "
            "record (classification eof_before_frame); no phase_a_attempts, "
            "no pending entry, no rate-limiter effect. Failed probes were "
            "refused before accept and reach no server counter. Accepted "
            "count is not directly observable from the server; reconciled by "
            "the validator against physical_connections."),
    }


def _wait_ready(host, port, timeout=READINESS_TIMEOUT, server_proc=None):
    return _wait_ready_accounted(host, port, timeout=timeout,
                                 server_proc=server_proc)["readiness_probe_ready"]


def _kill_process(proc, sig=signal.SIGTERM, wait_timeout=30):
    """Signal a process and wait. Returns (returncode, forced_kill)."""
    if proc is None:
        return None, False
    if proc.poll() is not None:
        return proc.returncode, False
    try:
        proc.send_signal(sig)
    except OSError:
        pass
    forced = False
    try:
        proc.wait(timeout=wait_timeout)
    except subprocess.TimeoutExpired:
        forced = True
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    return proc.returncode, forced


TERMINATION_PREFIX = "[*] TERMINATION "


def parse_termination_line(stdout_path):
    """Parse the server's machine-detectable TERMINATION line.

    Returns a dict with `present` and, when present, the key=value fields
    (reason, target_reached, completed, expected, drained, output, failure,
    exit) plus derived booleans. Never guesses: absent fields stay None.
    """
    out = {"present": False, "line": None, "fields": {},
           "drained_joined": None, "drained_total": None,
           "output_complete": None, "exit_status": None, "reason": None}
    if not stdout_path or not os.path.isfile(stdout_path):
        return out
    line = None
    with open(stdout_path, "r", errors="replace") as f:
        for raw in f:
            if raw.startswith(TERMINATION_PREFIX):
                line = raw.rstrip("\n")
    if line is None:
        return out
    out["present"] = True
    out["line"] = line
    body = line[len(TERMINATION_PREFIX):]
    fields = {}
    # reason may contain spaces; every other field is key=value without spaces.
    tokens = body.split(" ")
    current_key = None
    for tok in tokens:
        if "=" in tok and tok.split("=", 1)[0] in (
                "reason", "target_reached", "completed", "expected",
                "drained", "output", "failure", "exit"):
            current_key, val = tok.split("=", 1)
            fields[current_key] = val
        elif current_key is not None:
            fields[current_key] += " " + tok
    out["fields"] = fields
    out["reason"] = fields.get("reason")
    d = fields.get("drained")
    if d and "/" in d:
        a, b = d.split("/", 1)
        try:
            out["drained_joined"] = int(a)
            out["drained_total"] = int(b)
        except ValueError:
            pass
    if "output" in fields:
        out["output_complete"] = fields["output"] == "complete"
    if "exit" in fields:
        try:
            out["exit_status"] = int(fields["exit"])
        except ValueError:
            pass
    return out


def _last_metrics_row(metrics_path):
    """Return (row_count, last_row_dict, error) for server_metrics.csv."""
    import csv
    if not os.path.isfile(metrics_path):
        return 0, None, "missing"
    try:
        with open(metrics_path, "r", newline="") as f:
            rows = list(csv.DictReader(f))
    except Exception as e:
        return 0, None, f"malformed: {e}"
    if not rows:
        return 0, None, None
    return len(rows), rows[-1], None



def derive_termination_evidence(stdout_path, metrics_path, stream_start_path,
                                stream_end_path, termination):
    """Derive drain/flush facts from artifacts. Pure: reads files only.

    `termination` must already carry sigterm_sent, sigterm_ts_monotonic,
    sigkill_used and server_exit_code. Unobservable facts stay "unknown".
    """
    out = {}
    tl = parse_termination_line(stdout_path)
    out["termination_line_present"] = tl["present"]
    out["termination_reason"] = tl["reason"]
    out["drained_joined"] = tl["drained_joined"]
    out["drained_total"] = tl["drained_total"]
    out["server_reported_exit"] = tl["exit_status"]
    out["drain_complete"] = "unknown"
    out["output_complete"] = "unknown"
    if tl["present"]:
        if tl["drained_joined"] is not None:
            out["drain_complete"] = tl["drained_joined"] == tl["drained_total"]
        if tl["output_complete"] is not None:
            out["output_complete"] = tl["output_complete"]

    rows, last, err = _last_metrics_row(metrics_path)
    out["metrics_rows_written"] = rows
    out["metrics_file_state"] = err or "ok"
    after = "unknown"
    sig_ts = termination.get("sigterm_ts_monotonic")
    if last is not None and sig_ts is not None:
        try:
            after = float(last.get("ts_monotonic", "nan")) > sig_ts
        except (TypeError, ValueError):
            after = "unknown"
    elif rows == 0:
        after = False
    out["metrics_row_after_sigterm"] = after
    # The server writes the final snapshot after draining and before the
    # TERMINATION line (Server._cleanup 2b → 8). A metrics row timestamped
    # after SIGTERM together with the TERMINATION line is the observable
    # evidence; anything less is not treated as a final snapshot.
    if tl["present"] and after is True:
        out["final_snapshot_evidence"] = True
    elif after is False or not tl["present"]:
        out["final_snapshot_evidence"] = False
    else:
        out["final_snapshot_evidence"] = "unknown"
    out["sampler_failure_observed"] = (
        True if (rows == 0 or err) else "unknown")
    out["stream_files_present"] = (
        os.path.isfile(stream_start_path) and os.path.isfile(stream_end_path))
    out["stream_close_observed"] = "unknown"
    out["graceful"] = bool(
        termination.get("sigterm_sent")
        and not termination.get("sigkill_used")
        and termination.get("server_exit_code") == 0
        and tl["present"]
        and out["drain_complete"] is True
        and out["output_complete"] is True)
    return out


def _make_run_status(run_id, execution_outcome, validator_status=None,
                     validator_reason=None, server_exit_code=None,
                     legit_exit_code=None, attacker_exit_code=None,
                     monitor_outcome=None, artifacts=None, details=None,
                     experiment_type=None, selector_mode=None,
                     record_lists=None, result_dir=None,
                     readiness=None, termination=None, monitor=None,
                     validator_execution_outcome=None,
                     validator_details=None, lifecycle_paths=None,
                     validator_void_reasons=None):
    """Run status: execution outcome, validator outcome, and observed
    lifecycle facts are separate fields. None/"unknown" is never promoted
    to success. validator_void_reasons lists every VOID reason of the
    validator (the first is validator_reason; F-12)."""
    return {
        "schema_version": RUN_STATUS_SCHEMA_VERSION,
        "run_id": run_id,
        "experiment_type": experiment_type,
        "selector_mode": selector_mode,
        "record_lists": record_lists,
        "result_dir": result_dir,
        "execution_outcome": execution_outcome,
        "validator_execution_outcome": validator_execution_outcome,
        "validator_status": validator_status,
        "validator_reason": validator_reason,
        "validator_details": validator_details or [],
        "validator_void_reasons": validator_void_reasons or [],
        "server_exit_code": server_exit_code,
        "legit_exit_code": legit_exit_code,
        "attacker_exit_code": attacker_exit_code,
        "monitor_outcome": monitor_outcome,
        "monitor": monitor or {},
        "readiness": readiness or {},
        "termination": termination or {},
        "lifecycle_paths": lifecycle_paths or {},
        "artifacts": artifacts or [],
        "details": details or [],
        "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def _make_monitor_marker(available, reason_code, attempted=False, command=None,
                         target=None, pid=None, target_is_server_container=None):
    """Diagnostic marker describing whether container monitoring ran.

    The marker is evidence about the monitor process only. It is never
    monitoring data: research validity requires docker-stats.csv itself.
    """
    return {
        "schema_version": 1,
        "requested": True,
        "available": available,
        "attempted": attempted,
        "reason_code": reason_code,
        "command": command or MONITOR_SCRIPT,
        "target": target,
        "pid": pid,
        "target_is_server_container": target_is_server_container,
        "is_monitoring_data": False,
        "ts_wall": time.time(),
    }


def _docker_container_exists(name, timeout=5):
    try:
        r = subprocess.run(["docker", "inspect", "--format", "{{.Id}}", name],
                           capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _collect_artifacts(result_dir):
    artifacts = []
    for root, _dirs, files in os.walk(result_dir):
        for name in sorted(files):
            p = os.path.join(root, name)
            rel = os.path.relpath(p, result_dir)
            try:
                artifacts.append({"name": rel, "size": os.path.getsize(p)})
            except OSError:
                artifacts.append({"name": rel, "size": None})
    return sorted(artifacts, key=lambda a: a["name"])


def run_experiment(config, log_fn=None, invocation=None):
    """Execute a single deterministic experiment run.

    Returns a run_status dict. The run_status file is written twice: once
    after execution (validator_execution_outcome NOT_RUN) so the validator
    can consume the observed termination facts, and once more with the
    validator outcome.

    invocation: how the run was launched (launcher, argv, cwd, the explicitly
    requested options), recorded in the manifest provenance; None for a library
    call, which records the RunConfig overrides as the request.
    """
    if log_fn is None:
        log_fn = lambda msg: print(f"[runner] {msg}", file=sys.stderr)
    if invocation is None:
        invocation = {"launcher": "library", "argv": None, "cwd": os.getcwd(),
                      "requested": dict(config.requested_overrides)}

    procs = {}
    open_files = []
    result_dir = config.result_dir
    lp = config.lifecycle_paths()
    container_name = config.server_container_name

    readiness = {}
    termination = {
        "sigterm_sent": False,
        "sigterm_ts_monotonic": None,
        "sigterm_ts_wall": None,
        "server_exit_code": None,
        "server_exited": False,
        "sigkill_used": False,
        "exit_within_timeout": None,
        "drain_timeout_secs": config["drain_timeout"],
        "termination_line_present": None,
        "termination_reason": None,
        "drained_joined": None,
        "drained_total": None,
        "drain_complete": "unknown",
        "output_complete": "unknown",
        "server_reported_exit": None,
        "metrics_rows_written": None,
        "metrics_row_after_sigterm": "unknown",
        "final_snapshot_evidence": "unknown",
        "sampler_failure_observed": "unknown",
        "sampler_failure_note": (
            "the server does not emit sampler failure state; only the "
            "absence of a post-SIGTERM metrics row or a missing metrics "
            "file is observable"),
        "stream_files_present": None,
        "stream_close_observed": "unknown",
        "stream_close_note": (
            "the server emits no stream-close marker; records are flushed "
            "per write and the files are present/absent only"),
        "graceful": False,
    }
    monitor_info = {
        "requested": bool(config.get("monitor_target")),
        "target": config.get("monitor_target"),
        "target_is_server_container": (
            bool(container_name) and config.get("monitor_target") == container_name),
        "command": None,
        "pid": None,
        "launched": False,
        "exit_code": None,
        "forced_kill": None,
        "docker_stats_present": None,
        "docker_stats_rows": None,
        "stdout": lp["monitor_stdout"],
        "stderr": lp["monitor_stderr"],
    }

    def _status(execution_outcome, **kw):
        base = dict(
            experiment_type=config["experiment_type"],
            selector_mode=config["selector_mode"],
            record_lists=config["record_lists"],
            result_dir=result_dir,
            readiness=readiness,
            termination=termination,
            monitor=monitor_info,
            lifecycle_paths=lp,
        )
        base.update(kw)
        return _make_run_status(config["run_id"], execution_outcome, **base)

    def _write_status(status):
        try:
            with open(lp["run_status"], "w") as f:
                json.dump(status, f, indent=2)
        except OSError as e:
            log_fn(f"could not write run_status: {e}")

    def _close_files():
        for fh in open_files:
            try:
                fh.close()
            except OSError:
                pass

    def cleanup(reason="cleanup"):
        for name, proc in list(procs.items()):
            if proc and proc.poll() is None:
                log_fn(f"{reason}: stopping {name} (PID {proc.pid})")
                _kill_process(proc, signal.SIGTERM, wait_timeout=10)
        # A containerised server is a child resource created by this runner
        # under a run-unique name; remove it if `docker run` was killed.
        if container_name and _docker_container_exists(container_name):
            log_fn(f"{reason}: removing container {container_name}")
            subprocess.run(["docker", "rm", "-f", container_name],
                           capture_output=True, timeout=30)

    manifest_state = {}

    def _finalize_manifest(state):
        """Record the end of the run (UTC end, completion state) in the manifest:
        once, as an atomic rewrite. A runner killed before this leaves RUNNING."""
        m = manifest_state.get("manifest")
        if m is None or manifest_state.get("finalized"):
            return
        manifest_state["finalized"] = True
        m["run_lifecycle"].update(
            finished_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            completion_state=state,
            duration_s=round(time.monotonic() - manifest_state["t0"], 3))
        try:
            write_json_atomic(lp["manifest"], m)
        except OSError as e:
            log_fn(f"could not finalize manifest: {e}")

    def _fail(details, **kw):
        cleanup("execution failure")
        _close_files()
        _finalize_manifest("EXECUTION_FAILED")
        st = _status("EXECUTION_FAILED", details=details, **kw)
        if os.path.isdir(result_dir):
            st["artifacts"] = _collect_artifacts(result_dir)
            _write_status(st)
        return st

    try:
        # --- 1. Validate parameter file ---
        params_path = config.resolved_params_path
        if not os.path.isfile(params_path):
            return _status("EXECUTION_FAILED",
                           details=[f"parameter file not found: {params_path}"])

        fingerprint_params(params_path)

        # --- 1b. Validate configured dependencies (calibration files,
        #         monitor script) before the result directory or any launch ---
        dependency_errors = config.dependency_errors()
        if dependency_errors:
            return _status("EXECUTION_FAILED", details=dependency_errors)
        monitor_argv = config.monitor_argv()

        # --- 2. Allocate result directory (refuse nonempty) ---
        if os.path.isdir(result_dir) and os.listdir(result_dir):
            return _status("EXECUTION_FAILED",
                           details=[f"result directory exists and is nonempty: {result_dir}"])

        os.makedirs(result_dir, exist_ok=True)
        if container_name:
            os.makedirs(lp["server_logs_dir"], exist_ok=True)

        # --- 3. Write manifest before workload (schema 2: provenance and
        #         run lifecycle; finalized when the run ends) ---
        started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        manifest_cfg = config.manifest_config()
        manifest_cfg["timestamp_utc"] = started
        manifest_cfg["provenance"] = collect_provenance(config, invocation=invocation)
        manifest_cfg["run_lifecycle"] = {"started_utc": started, "finished_utc": None,
                                         "completion_state": "RUNNING", "duration_s": None}
        manifest = generate_manifest(
            manifest_cfg,
            params_path=params_path,
            include_calibration=True,
        )
        assert_no_secret(manifest)
        write_json_atomic(lp["manifest"], manifest)
        manifest_state.update(manifest=manifest, t0=time.monotonic())
        log_fn("manifest written")

        # --- 4. Record argv ---
        server_argv = config.server_argv()
        argv_record = {
            "schema_version": 1,
            "run_id": config["run_id"],
            "result_dir": result_dir,
            "cwd": config.repo_root,
            "record_lists": config["record_lists"],
            "params_file": params_path,
            "server_container_name": container_name,
            "server": server_argv,
            "legit_client": config.legit_client_argv(),
            "lifecycle_paths": lp,
        }
        if config["attack_count"] > 0:
            argv_record["attacker_client"] = config.attacker_client_argv()
            if not config.is_default_client_path:
                argv_record["attacker_clients"] = config.attacker_client_argvs()
        if monitor_argv is not None:
            argv_record["monitor"] = monitor_argv
        with open(lp["launched_commands"], "w") as f:
            json.dump(argv_record, f, indent=2)

        # --- 5. Launch server ---
        env = os.environ.copy()
        env["PYTHONPATH"] = config.repo_root + os.pathsep + env.get("PYTHONPATH", "")
        # An inherited VDF_TRACE_FILE would make the server and clients trace into a
        # file outside this run (and perturb timing); --enable-trace gives a run-local one.
        if env.pop("VDF_TRACE_FILE", None) is not None:
            log_fn("VDF_TRACE_FILE is not passed to the run; use --enable-trace")

        server_stdout = open(lp["server_stdout"], "w")
        server_stderr = open(lp["server_stderr"], "w")
        open_files += [server_stdout, server_stderr]
        server_proc = subprocess.Popen(
            server_argv,
            cwd=config.repo_root,
            env=env,
            stdout=server_stdout,
            stderr=server_stderr,
        )
        procs["server"] = server_proc
        log_fn(f"server started (PID {server_proc.pid})")

        # --- 6. Monitor (plan §25.1 step 2: before clients) ---
        monitor_marker = None
        if monitor_argv is not None:
            target = config["monitor_target"]
            target_is_server = monitor_info["target_is_server_container"]
            if container_name:
                # Wait for the server container to exist so the monitor loop
                # does not exit immediately on `docker inspect`.
                deadline = time.monotonic() + config["readiness_timeout"]
                while (time.monotonic() < deadline
                       and server_proc.poll() is None
                       and not _docker_container_exists(container_name)):
                    time.sleep(0.2)
            try:
                m_out = open(lp["monitor_stdout"], "w")
                m_err = open(lp["monitor_stderr"], "w")
                open_files += [m_out, m_err]
                monitor_proc = subprocess.Popen(
                    monitor_argv, cwd=config.repo_root, stdout=m_out, stderr=m_err)
                procs["monitor"] = monitor_proc
                monitor_info.update(command=monitor_argv, pid=monitor_proc.pid,
                                    launched=True)
                monitor_marker = _make_monitor_marker(
                    True, "LAUNCHED", attempted=True, command=monitor_argv,
                    target=target, pid=monitor_proc.pid,
                    target_is_server_container=target_is_server)
                log_fn(f"monitor started (PID {monitor_proc.pid}) target={target}")
            except Exception as e:
                monitor_info.update(command=monitor_argv, launched=False)
                monitor_marker = _make_monitor_marker(
                    False, "LAUNCH_FAILED", attempted=True, command=monitor_argv,
                    target=target, target_is_server_container=target_is_server)
                log_fn(f"monitor launch failed: {e}")
        else:
            monitor_marker = _make_monitor_marker(False, "MONITOR_TARGET_MISSING")
            log_fn("monitor not requested: no monitor target")

        with open(lp["monitor_marker"], "w") as f:
            json.dump(monitor_marker, f, indent=2)

        # --- 7. Wait for readiness ---
        readiness.update(_wait_ready_accounted(
            config["server_host"], config["server_port"],
            timeout=config["readiness_timeout"], server_proc=server_proc))
        if not readiness["readiness_probe_ready"]:
            if server_proc.poll() is not None:
                termination["server_exited"] = True
                termination["server_exit_code"] = server_proc.returncode
                return _fail(["server exited before becoming ready"],
                             server_exit_code=server_proc.returncode)
            return _fail(["server readiness timeout"])
        log_fn(f"server ready after {readiness['readiness_probe_attempts']} probe(s)")

        # --- 8. Launch legitimate clients ---
        legit_proc = None
        legit_exit_code = None
        if config["legit_count"] > 0:
            legit_stdout = open(lp["legit_client_jsonl"], "w")
            legit_stderr = open(lp["legit_client_stderr"], "w")
            open_files += [legit_stdout, legit_stderr]
            legit_proc = subprocess.Popen(
                config.legit_client_argv(), cwd=config.repo_root, env=env,
                stdout=legit_stdout, stderr=legit_stderr)
            procs["legit"] = legit_proc
            log_fn(f"legit client started (PID {legit_proc.pid})")

        # --- 9. Warm-up ---
        warmup = config["warmup_secs"]
        if warmup > 0 and config["attack_count"] > 0:
            log_fn(f"warm-up {warmup}s")
            time.sleep(warmup)

        # --- 10. Launch attacker clients ---
        attacker_procs = []
        attacker_exit_code = None
        attacker_exit_codes = []
        if config["attack_count"] > 0:
            for i, (argv, (out_path, err_path)) in enumerate(zip(
                    config.attacker_client_argvs(), config.attacker_output_paths())):
                attacker_stdout = open(out_path, "w")
                attacker_stderr = open(err_path, "w")
                open_files += [attacker_stdout, attacker_stderr]
                proc = subprocess.Popen(argv, cwd=config.repo_root, env=env,
                                        stdout=attacker_stdout, stderr=attacker_stderr)
                procs["attacker" if i == 0 else f"attacker_{i}"] = proc
                attacker_procs.append(proc)
                log_fn(f"attacker client {i} started (PID {proc.pid})")

        # --- 11. Wait for clients with wall-clock bound ---
        wall_deadline = time.monotonic() + config["wall_clock_timeout"]

        def _remaining():
            return max(0, wall_deadline - time.monotonic())

        if legit_proc is not None:
            try:
                legit_proc.wait(timeout=_remaining())
            except subprocess.TimeoutExpired:
                return _fail(["wall-clock timeout waiting for legit client"])
            legit_exit_code = legit_proc.returncode
            log_fn(f"legit client exited ({legit_exit_code})")

        for i, proc in enumerate(attacker_procs):
            try:
                proc.wait(timeout=_remaining())
            except subprocess.TimeoutExpired:
                return _fail(["wall-clock timeout waiting for attacker client"],
                             legit_exit_code=legit_exit_code)
            attacker_exit_codes.append(proc.returncode)
            log_fn(f"attacker client {i} exited ({proc.returncode})")
        if attacker_exit_codes:
            # the first nonzero exit code, else 0 (one process: its own code)
            attacker_exit_code = next((c for c in attacker_exit_codes if c != 0), 0)

        # --- 12. Grace period (after every client has exited) ---
        grace = config["grace_secs"]
        if grace > 0:
            log_fn(f"grace period {grace}s")
            time.sleep(min(grace, _remaining()))

        # --- 13. SIGTERM server, wait for drain ---
        log_fn("sending SIGTERM to server")
        termination["sigterm_ts_monotonic"] = time.monotonic()
        termination["sigterm_ts_wall"] = time.time()
        termination["sigterm_sent"] = True
        server_exit, forced = _kill_process(
            server_proc, signal.SIGTERM, wait_timeout=config["drain_timeout"] + 10)
        termination["sigkill_used"] = forced
        termination["exit_within_timeout"] = not forced
        termination["server_exited"] = server_proc.poll() is not None
        termination["server_exit_code"] = server_exit
        log_fn(f"server exited ({server_exit}) forced_kill={forced}")
        server_stdout.close()
        server_stderr.close()
        # The server wrote its attack log straight into server_logs/ (--logs-dir);
        # the validator reads server_logs/dos_detection.log for handle_digest
        # correlation (plan §29.4, Gate B item 6). Nothing is copied from <repo>/logs.

        # --- 14. Stop monitor ---
        monitor_outcome = monitor_marker.get("reason_code") if monitor_marker else None
        if "monitor" in procs:
            mproc = procs["monitor"]
            # The monitor loop ends by itself once the container is gone;
            # give it a moment, then signal deterministically.
            try:
                mproc.wait(timeout=config["monitor_interval"] + 5)
                m_forced = False
            except subprocess.TimeoutExpired:
                _, m_forced = _kill_process(mproc, signal.SIGTERM, wait_timeout=10)
            monitor_info["exit_code"] = mproc.returncode
            monitor_info["forced_kill"] = m_forced
            monitor_outcome = ("STOPPED" if mproc.returncode in (0, -15, 143)
                               else "MONITOR_EXECUTION_FAILED")
            log_fn(f"monitor stopped (exit {mproc.returncode})")
        ds = lp["docker_stats_csv"]
        monitor_info["docker_stats_present"] = os.path.isfile(ds)
        if monitor_info["docker_stats_present"]:
            try:
                with open(ds, "r") as f:
                    monitor_info["docker_stats_rows"] = max(0, sum(1 for _ in f) - 1)
            except OSError:
                monitor_info["docker_stats_rows"] = None

        # --- 15. Termination / drain / flush evidence ---
        termination.update(derive_termination_evidence(
            lp["server_stdout"], lp["server_metrics_csv"],
            lp["stream_start_csv"], lp["stream_end_csv"], termination))

        execution_outcome = ("EXECUTION_SUCCEEDED"
                             if termination["server_exited"] and not forced
                             else "EXECUTION_FAILED")

        _close_files()
        _finalize_manifest(execution_outcome)

        # --- 16. Preliminary run status (consumed by the validator) ---
        prelim = _status(
            execution_outcome,
            server_exit_code=server_exit,
            legit_exit_code=legit_exit_code,
            attacker_exit_code=attacker_exit_code,
            monitor_outcome=monitor_outcome,
            validator_execution_outcome="NOT_RUN",
        )
        if len(attacker_exit_codes) > 1:
            prelim["attacker_exit_codes"] = attacker_exit_codes
        prelim["artifacts"] = _collect_artifacts(result_dir)
        _write_status(prelim)

        # --- 17. Validate ---
        validator_status = None
        validator_reason = None
        validator_details = []
        validator_void_reasons = []
        validator_execution_outcome = "VALIDATOR_RAN"
        try:
            from scripts.split.validate_split_run import validate_run

            vresult = validate_run(result_dir,
                                   expectations=config.validator_expectations())
            validator_status = vresult.get("structured_status")
            validator_reason = vresult.get("reason_code")
            validator_details = vresult.get("details", [])
            validator_void_reasons = vresult.get("void_reasons", [])
            log_fn(f"validator: {validator_status}"
                   + (f" ({validator_reason})" if validator_reason else ""))
            if len(validator_void_reasons) > 1:
                log_fn("validator: every VOID reason: "
                       + ", ".join(r["reason_code"] for r in validator_void_reasons))
        except Exception as e:
            validator_execution_outcome = "VALIDATOR_EXECUTION_FAILED"
            validator_status = "VALIDATION_ERROR"
            validator_reason = "VALIDATOR_EXECUTION_FAILED"
            validator_details = [str(e)]
            log_fn(f"validator error: {e}")

        # --- 18. Final run status ---
        run_status = _status(
            execution_outcome,
            validator_status=validator_status,
            validator_reason=validator_reason,
            validator_details=validator_details,
            validator_void_reasons=validator_void_reasons,
            validator_execution_outcome=validator_execution_outcome,
            server_exit_code=server_exit,
            legit_exit_code=legit_exit_code,
            attacker_exit_code=attacker_exit_code,
            monitor_outcome=monitor_outcome,
            details=validator_details,
        )
        if len(attacker_exit_codes) > 1:
            run_status["attacker_exit_codes"] = attacker_exit_codes
        run_status["artifacts"] = _collect_artifacts(result_dir)
        _write_status(run_status)
        return run_status

    except Exception as e:
        cleanup("exception")
        _close_files()
        _finalize_manifest("EXECUTION_FAILED")
        st = _status("EXECUTION_FAILED", details=[f"unhandled exception: {e}"])
        if os.path.isdir(result_dir):
            st["artifacts"] = _collect_artifacts(result_dir)
            _write_status(st)
        return st
    finally:
        cleanup("final")
        _close_files()
        _finalize_manifest("INTERRUPTED")  # no-op unless the run was interrupted


def build_arg_parser():
    import argparse

    d = RunConfig.DEFAULTS
    parser = argparse.ArgumentParser(
        description="Split-protocol experiment runner (authoritative orchestration)")
    parser.add_argument("--experiment-type", required=True,
                        choices=["accumulation", "saturation"])
    parser.add_argument("--selector-mode", required=True,
                        choices=["stateful", "stateless"])
    parser.add_argument("--params-file", required=True,
                        help="VDF parameter file (N, g). Relative paths resolve "
                             "against the repository root.")
    parser.add_argument("--fixed-t", type=int, default=d["fixed_t"],
                        help="VDF T (base_t) of every challenge. Default: the approved "
                             "base_t, DEFAULT_INITIAL_BASE_T of src/vdf_selector/growth.py.")
    parser.add_argument("--max-pending", type=int, default=d["max_pending"])
    parser.add_argument("--pending-ttl", type=int, default=d["pending_ttl"])
    parser.add_argument("--legit-count", type=int, default=d["legit_count"])
    parser.add_argument("--legit-interval", type=float, default=d["legit_interval"])
    parser.add_argument("--legit-jitter", type=float, default=d["legit_jitter"])
    parser.add_argument("--legit-socket-timeout", type=int,
                        default=d["legit_socket_timeout"])
    parser.add_argument("--attack-count", type=int, default=d["attack_count"])
    parser.add_argument("--attack-interval", type=float, default=d["attack_interval"])
    parser.add_argument("--attack-jitter", type=float, default=d["attack_jitter"])
    parser.add_argument("--attacker-socket-timeout", type=int,
                        default=d["attacker_socket_timeout"])
    parser.add_argument("--warmup-secs", type=int, default=d["warmup_secs"])
    parser.add_argument("--grace-secs", type=int, default=d["grace_secs"])
    parser.add_argument("--metrics-interval", type=float, default=d["metrics_interval"])
    parser.add_argument("--max-conn", type=int, default=d["max_conn"])
    parser.add_argument("--window", type=int, default=d["window"])
    parser.add_argument("--hold-time", type=int, default=d["hold_time"])
    parser.add_argument("--seed", type=int, default=d["seed"])
    parser.add_argument("--drain-timeout", type=int, default=d["drain_timeout"])
    parser.add_argument("--readiness-timeout", type=int, default=d["readiness_timeout"])
    parser.add_argument("--record-lists", choices=sorted(RECORD_LISTS_MODES),
                        default=RECORD_LISTS_RESEARCH,
                        help="Connection-record storage mode. Research runs "
                             "require 'off' (default). 'full' is a deliberate "
                             "diagnostic configuration and cannot be RUN_VALID.")
    parser.add_argument("--enable-trace", action="store_true", default=False)
    parser.add_argument("--port", type=int, default=d["server_port"])
    parser.add_argument("--host", default=d["server_host"])
    parser.add_argument("--run-id", default=None,
                        help="default: the UTC start time and the PID, YYYYmmddTHHMMSSZ_<pid>")
    parser.add_argument("--result-base", default=None)
    parser.add_argument("--run-kind", choices=RunConfig.RUN_KINDS, default="experiment",
                        help="the results class of a run without --result-base "
                             "(scripts/lib/results_layout.py): a pilot or smoke run goes to "
                             f"{results_layout.class_root(results_layout.CLASS_MISC)}/, an "
                             "experiment run to the host's class (exp-h100 on an H100 host, "
                             "else exp-pc); RESULTS_CLASS overrides both")
    parser.add_argument("--wall-clock-timeout", type=int,
                        default=d["wall_clock_timeout"])
    parser.add_argument("--monitor-target", default=None,
                        help="Docker container to sample with monitor_container.sh. "
                             "With --server-container-image this defaults to the "
                             "server's own container.")
    parser.add_argument("--monitor-script", default=MONITOR_SCRIPT)
    parser.add_argument("--monitor-interval", type=int, default=d["monitor_interval"])
    parser.add_argument("--server-container-image", default=None,
                        help="Run the server inside this docker image "
                             "(--network host, repository bind-mounted read-only).")
    parser.add_argument("--calibration-commit", default=None)
    parser.add_argument("--calibration-record", default=None)
    parser.add_argument("--calibration-samples", default=None)
    parser.add_argument("--calibration-measurement-mode", default=None)
    parser.add_argument("--calibration-concurrency-level", type=int, default=None)
    parser.add_argument("--arm", choices=list(ARMS), default=d["arm"])
    parser.add_argument("--client-impl", choices=list(CLIENT_IMPLS), default=None,
                        help="default: vdf_client for --arm vdf, unified otherwise")
    parser.add_argument("--comparison", action="store_true", default=False,
                        help="comparison mode: every arm runs the unified client; "
                             "any other client is refused")
    parser.add_argument("--pow-calibration-file", default=None)
    parser.add_argument("--allow-test-calibration", action="store_true", default=False)
    parser.add_argument("--solve-timeout", type=float, default=d["solve_timeout"])
    parser.add_argument("--attacker-strategy", choices=list(ATTACKER_STRATEGIES),
                        default=d["attacker_strategy"])
    parser.add_argument("--attacker-mode", choices=list(ATTACKER_MODES),
                        default=d["attacker_mode"])
    parser.add_argument("--attacker-processes", type=int, default=d["attacker_processes"])
    parser.add_argument("--attacker-solver-workers", type=int,
                        default=d["attacker_solver_workers"])
    parser.add_argument("--print-config", action="store_true", default=False,
                        help="Print the resolved configuration as JSON and exit "
                             "without launching anything.")
    return parser


def config_from_args(args, repo_root=None):
    overrides = {
        "experiment_type": args.experiment_type,
        "selector_mode": args.selector_mode,
        "params_file": args.params_file,
        "fixed_t": args.fixed_t,
        "max_pending": args.max_pending,
        "pending_ttl": args.pending_ttl,
        "legit_count": args.legit_count,
        "legit_interval": args.legit_interval,
        "legit_jitter": args.legit_jitter,
        "legit_socket_timeout": args.legit_socket_timeout,
        "attack_count": args.attack_count,
        "attack_interval": args.attack_interval,
        "attack_jitter": args.attack_jitter,
        "attacker_socket_timeout": args.attacker_socket_timeout,
        "warmup_secs": args.warmup_secs,
        "grace_secs": args.grace_secs,
        "metrics_interval": args.metrics_interval,
        "max_conn": args.max_conn,
        "window": args.window,
        "hold_time": args.hold_time,
        "seed": args.seed,
        "drain_timeout": args.drain_timeout,
        "readiness_timeout": args.readiness_timeout,
        "record_lists": args.record_lists,
        "enable_trace": args.enable_trace,
        "server_port": args.port,
        "server_host": args.host,
        "wall_clock_timeout": args.wall_clock_timeout,
        "monitor_script": args.monitor_script,
        "monitor_interval": args.monitor_interval,
        "server_container_image": args.server_container_image,
        "calibration_commit": args.calibration_commit,
        "calibration_record_path": args.calibration_record,
        "calibration_samples_path": args.calibration_samples,
        "calibration_measurement_mode": args.calibration_measurement_mode,
        "calibration_concurrency_level": args.calibration_concurrency_level,
        "arm": args.arm,
        "client_impl": args.client_impl,
        "comparison": args.comparison,
        "pow_calibration_file": args.pow_calibration_file,
        "allow_test_calibration": args.allow_test_calibration,
        "solve_timeout": args.solve_timeout,
        "attacker_strategy": args.attacker_strategy,
        "attacker_mode": args.attacker_mode,
        "attacker_processes": args.attacker_processes,
        "attacker_solver_workers": args.attacker_solver_workers,
    }
    if args.run_id:
        overrides["run_id"] = args.run_id
    if args.result_base:
        overrides["result_base"] = args.result_base
    if args.run_kind != "experiment":
        overrides["run_kind"] = args.run_kind
    config = RunConfig(overrides, repo_root=repo_root)
    if args.monitor_target:
        config._values["monitor_target"] = args.monitor_target
    elif config.server_container_name:
        config._values["monitor_target"] = config.server_container_name
    return config


def _explicit_cli_options(argv):
    """The options given on the command line, without argparse defaults."""
    import argparse
    parser = build_arg_parser()
    for action in parser._actions:
        action.default = argparse.SUPPRESS
    return vars(parser.parse_args(argv))


def main():
    """CLI entry point for the experiment runner."""
    repo_root = _find_repo_root(__file__)
    parser = build_arg_parser()
    args = parser.parse_args()
    try:
        config = config_from_args(args, repo_root=repo_root)
    except ValueError as e:
        parser.error(str(e))

    if args.print_config:
        print(json.dumps(config.to_dict(), indent=2, sort_keys=True))
        sys.exit(0)

    print("=== Split Experiment Runner ===", file=sys.stderr)
    print(f"  Arm:          {config['arm']} (client {config['client_impl']})", file=sys.stderr)
    print(f"  Type:         {config['experiment_type']}", file=sys.stderr)
    print(f"  Selector:     {config['selector_mode']}", file=sys.stderr)
    print(f"  Fixed T:      {config['fixed_t']}", file=sys.stderr)
    print(f"  Max pending:  {config['max_pending']}", file=sys.stderr)
    print(f"  record_lists: {config['record_lists']}", file=sys.stderr)
    print(f"  Params:       {config.resolved_params_path}", file=sys.stderr)
    print(f"  Monitor:      {config.get('monitor_target')}", file=sys.stderr)
    print(f"  Result dir:   {config.result_dir}", file=sys.stderr)
    res = config.results_resolution
    if res is not None:
        print(f"  Results class: {res.results_class} ({res.source}"
              f"{'; ' + res.evidence if res.evidence else ''})", file=sys.stderr)

    invocation = {"launcher": os.environ.get(LAUNCHER_ENV_VAR) or "direct",
                  "argv": list(sys.argv), "cwd": os.getcwd(),
                  "requested": _explicit_cli_options(sys.argv[1:])}
    status = run_experiment(config, invocation=invocation)
    print(json.dumps(status, indent=2))

    if status["execution_outcome"] != "EXECUTION_SUCCEEDED":
        sys.exit(1)
    if status.get("validator_status") != "RUN_VALID":
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()
