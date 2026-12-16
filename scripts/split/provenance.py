"""Run provenance for split-runner manifests (manifest schema_version 2).

Recorded once at launch under manifest["provenance"]:
  git             HEAD, branch, dirty flag, hash of `git diff HEAD` when dirty
  python          interpreter executable and version
  dependencies    requirements.txt packages (required and installed version), the
                  installed distribution list and its hash
  environment     the pow_pilot environment block (OS, kernel, architecture, CPU model
                  and count, RAM, Python/OpenSSL builds; hostname only as a salted hash)
  platform        WSL and container detection, with the evidence used
  invocation      launcher, argv, cwd, the explicitly requested options
  configuration   the effective run configuration and its canonical SHA-256
  vdf_parameters  requested and effective base_t and the other VDF parameters
  run_parameters  seed, sample counts, concurrency and timeouts
  log_paths       the run-local server log directory and verdict file
  server_runtime  host or container, and the image
  secrets         where the master key comes from (never its value)
and under manifest["run_lifecycle"] the UTC start and end and the completion state,
finalized atomically when the run ends.

Never recorded: the process environment, the raw hostname, any key material.
"""

import hashlib
import importlib.metadata
import importlib.util
import json
import os
import platform
import re
import site
import subprocess
import sys

PROVENANCE_SCHEMA_VERSION = 1
COMPLETION_STATES = ("RUNNING", "EXECUTION_SUCCEEDED", "EXECUTION_FAILED", "INTERRUPTED")
REQUIRED_PACKAGES = ("pycryptodome",)
MASTER_KEY_ENV_VAR = "VDF_MASTER_KEY"
LAUNCHER_ENV_VAR = "SPLIT_LAUNCHER"
RUN_PARAMETER_KEYS = (
    "seed", "legit_count", "attack_count", "legit_interval", "attack_interval",
    "legit_jitter", "attack_jitter", "attacker_strategy", "attacker_mode",
    "attacker_processes", "attacker_solver_workers", "max_conn", "max_pending",
    "window", "hold_time", "warmup_secs", "grace_secs", "metrics_interval",
    "monitor_interval", "legit_socket_timeout", "attacker_socket_timeout",
    "readiness_timeout", "wall_clock_timeout", "drain_timeout", "pending_ttl",
    "solve_timeout",
)
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def canonical_sha256(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode("utf-8")).hexdigest()


def _git(repo_root, *args):
    try:
        r = subprocess.run(["git", "-C", repo_root, "--no-optional-locks", *args],
                           capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"git {args[0]}: {type(e).__name__}"
    if r.returncode != 0:
        return None, f"git {args[0]}: exit {r.returncode}"
    return r.stdout, None


def git_provenance(repo_root) -> dict:
    """HEAD, branch (None when detached), dirty flag (untracked files count) and,
    when dirty, the SHA-256 of `git diff HEAD --binary`. Paths are never recorded."""
    reasons = {}
    head, why = _git(repo_root, "rev-parse", "HEAD")
    if head is None:
        reasons["head"] = why
    branch, _why = _git(repo_root, "symbolic-ref", "--short", "-q", "HEAD")
    status, why = _git(repo_root, "status", "--porcelain=v1")
    if status is None:
        reasons["dirty_tree"] = why
    dirty = None if status is None else bool(status.strip())
    diff_sha = None
    if dirty:
        diff, why = _git(repo_root, "diff", "HEAD", "--binary", "--no-color", "--no-ext-diff")
        if diff is None:
            reasons["diff_head_sha256"] = why
        else:
            diff_sha = hashlib.sha256(diff).hexdigest()
    return {
        "head": head.decode().strip() if head is not None else None,
        "branch": branch.decode().strip() or None if branch is not None else None,
        "dirty_tree": dirty,
        "status_porcelain_sha256": hashlib.sha256(status).hexdigest()
        if status is not None else None,
        "untracked_count": None if status is None else sum(
            1 for line in status.splitlines() if line.startswith(b"??")),
        "diff_head_sha256": diff_sha,
        "null_reasons": reasons,
    }


def python_provenance() -> dict:
    return {
        "executable": sys.executable,
        "executable_realpath": os.path.realpath(sys.executable),
        "version": platform.python_version(),
        "implementation": platform.python_implementation(),
        "prefix": sys.prefix,
        "base_prefix": sys.base_prefix,
        "in_venv": sys.prefix != sys.base_prefix,
        "user_site_enabled": bool(site.ENABLE_USER_SITE),
    }


def dependency_provenance(repo_root) -> dict:
    """The packages pinned in requirements.txt (required spec and installed version)
    plus every installed distribution of this interpreter."""
    req_path = os.path.join(repo_root, "requirements.txt")
    packages, req_sha = {}, None
    try:
        with open(req_path, "rb") as f:
            raw = f.read()
        req_sha = hashlib.sha256(raw).hexdigest()
        for line in raw.decode("utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", line)
            if not m:
                continue
            try:
                installed = importlib.metadata.version(m.group(1))
            except importlib.metadata.PackageNotFoundError:
                installed = None
            packages[m.group(1).lower()] = {"required": m.group(2) or None,
                                            "installed": installed}
    except OSError:
        pass
    spec = importlib.util.find_spec("Crypto")
    dists = sorted({f"{d.metadata['Name']}=={d.version}"
                    for d in importlib.metadata.distributions() if d.metadata["Name"]})
    return {
        "requirements_sha256": req_sha,
        "packages": packages,
        # which install provides the Crypto package (venv vs user or system site)
        "pycryptodome_module_origin": spec.origin if spec is not None else None,
        "installed_distributions": dists,
        "installed_distributions_sha256": canonical_sha256(dists),
    }


def platform_provenance() -> dict:
    wsl, container = [], []
    if "microsoft" in platform.release().lower():
        wsl.append("kernel_release")
    if os.path.exists("/proc/sys/fs/binfmt_misc/WSLInterop"):
        wsl.append("WSLInterop")
    if os.path.exists("/.dockerenv"):
        container.append("/.dockerenv")
    if os.path.exists("/run/.containerenv"):
        container.append("/run/.containerenv")
    try:
        with open("/proc/1/cgroup") as f:
            if any(k in f.read() for k in ("docker", "containerd", "kubepods", "libpod")):
                container.append("/proc/1/cgroup")
    except OSError:
        pass
    return {"wsl": bool(wsl), "wsl_evidence": wsl,
            "container": bool(container), "container_evidence": container}


def _server_flags(argv):
    """flag -> value of a server argv (module form or docker-wrapped)."""
    rest = argv[argv.index("-m") + 2:] if "-m" in argv else list(argv)
    flags, i = {}, 0
    while i < len(rest):
        if rest[i].startswith("--"):
            takes = i + 1 < len(rest) and not rest[i + 1].startswith("--")
            flags[rest[i]] = rest[i + 1] if takes else True
            i += 2 if takes else 1
        else:
            i += 1
    return flags


def collect_provenance(config, *, invocation) -> dict:
    """The provenance block of one run (RunConfig ``config``)."""
    from experiments.scripts.pow_pilot.environment import probe_environment
    from scripts.split.manifest import fingerprint_params
    params_fingerprint = fingerprint_params(config.resolved_params_path)
    with open(config.resolved_params_path) as f:
        g = int(f.read().split()[1])
    effective = json.loads(json.dumps(config.to_dict(), default=str))
    server_argv = config.server_argv()
    flags = _server_flags(server_argv)
    # JSON-safe: library callers may pass e.g. pathlib.Path values
    requested = json.loads(json.dumps(invocation.get("requested") or {}, default=str))
    lp = config.lifecycle_paths()
    image = config.get("server_container_image")
    return {
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "git": git_provenance(config.repo_root),
        "python": python_provenance(),
        "dependencies": dependency_provenance(config.repo_root),
        "environment": probe_environment(),
        "platform": platform_provenance(),
        "invocation": {"launcher": invocation["launcher"], "argv": invocation.get("argv"),
                       "cwd": invocation.get("cwd"), "requested": requested},
        "configuration": {"effective": effective,
                          "effective_sha256": canonical_sha256(effective)},
        "vdf_parameters": {
            "requested": {"fixed_t": requested.get("fixed_t"),
                          "base_t": requested.get("base_t")},
            "effective": {"base_t": config.get("base_t"), "fixed_t": config["fixed_t"],
                          "server_base_t": int(flags["--base-t"]),
                          "growth_model": flags.get("--growth-model"),
                          "params_file": config.resolved_params_path,
                          "params_sha256": params_fingerprint["sha256"],
                          "modulus_bits": params_fingerprint["modulus_bits"],
                          "decimal_digits": params_fingerprint["decimal_digits"],
                          "g": g},
        },
        "run_parameters": {k: config.get(k) for k in RUN_PARAMETER_KEYS},
        "log_paths": {"server_logs_dir": lp["server_logs_dir"],
                      "verdicts_jsonl": lp["verdicts_jsonl"]},
        "server_runtime": {"mode": "container" if image else "host", "image": image or None},
        # The runner passes no key file. A host-mode server inherits the environment
        # (key from VDF_MASTER_KEY if set); a containerised one gets none (ephemeral).
        "secrets": {"master_key_source": "environment"
                    if not image and MASTER_KEY_ENV_VAR in os.environ else "ephemeral"},
    }


def assert_no_secret(manifest) -> None:
    """Refuse a manifest that contains the master key in any common encoding."""
    value = os.environ.get(MASTER_KEY_ENV_VAR)
    if not value:
        return
    text = json.dumps(manifest)
    forms = {value, value.lower(), value.upper()}
    if any(form and form in text for form in forms):
        raise ValueError("refusing to record the master key in the manifest")


def _issue(problems, field, issue):
    problems.append((field, issue))


def validate_provenance(manifest) -> list:
    """(field, issue) pairs for a schema_version 2 manifest; issue "missing" marks an
    absent required field, any other issue a malformed value. Empty when valid."""
    problems = []
    prov, life = manifest.get("provenance"), manifest.get("run_lifecycle")
    for name, block in (("provenance", prov), ("run_lifecycle", life)):
        if block is None:
            _issue(problems, name, "missing")
        elif not isinstance(block, dict):
            _issue(problems, name, "not an object")
    if problems:
        return problems
    for key in ("git", "python", "dependencies", "environment", "platform", "invocation",
                "configuration", "vdf_parameters", "run_parameters", "log_paths",
                "server_runtime", "secrets"):
        if not isinstance(prov.get(key), dict):
            _issue(problems, f"provenance.{key}", "missing" if key not in prov else "not an object")
    if prov.get("schema_version") != PROVENANCE_SCHEMA_VERSION:
        _issue(problems, "provenance.schema_version", f"must be {PROVENANCE_SCHEMA_VERSION}")
    if problems:
        return problems
    g = prov["git"]
    if not (isinstance(g.get("head"), str) and _HEX40.match(g["head"])):
        _issue(problems, "provenance.git.head", "not a 40-hex commit")
    elif g["head"] != manifest.get("repo_revision"):
        _issue(problems, "provenance.git.head", "differs from repo_revision")
    if not isinstance(g.get("dirty_tree"), bool):
        _issue(problems, "provenance.git.dirty_tree", "not a boolean")
    elif g["dirty_tree"] != (g.get("diff_head_sha256") is not None) \
            or (g["dirty_tree"] and not _HEX64.match(str(g["diff_head_sha256"]))):
        _issue(problems, "provenance.git.diff_head_sha256",
               "must be a SHA-256 exactly when the tree is dirty")
    if g.get("branch") is not None and not isinstance(g["branch"], str):
        _issue(problems, "provenance.git.branch", "not a string or null")
    py = prov["python"]
    if not (isinstance(py.get("executable"), str) and py["executable"]
            and isinstance(py.get("version"), str) and py["version"]):
        _issue(problems, "provenance.python", "executable and version must be strings")
    packages = prov["dependencies"].get("packages")
    for name in REQUIRED_PACKAGES:
        entry = packages.get(name) if isinstance(packages, dict) else None
        if entry is None:
            _issue(problems, f"provenance.dependencies.packages.{name}", "missing")
        elif not (isinstance(entry, dict) and isinstance(entry.get("installed"), str)
                  and entry["installed"]):
            _issue(problems, f"provenance.dependencies.packages.{name}",
                   "installed version must be a string")
    from experiments.scripts.pow_pilot.environment import validate_environment
    for issue in validate_environment(prov["environment"]):
        _issue(problems, "provenance.environment", issue)
    plat = prov["platform"]
    if not (isinstance(plat.get("wsl"), bool) and isinstance(plat.get("container"), bool)):
        _issue(problems, "provenance.platform", "wsl and container must be booleans")
    inv = prov["invocation"]
    if not (isinstance(inv.get("launcher"), str) and inv["launcher"]):
        _issue(problems, "provenance.invocation.launcher", "must be a non-empty string")
    if inv.get("argv") is not None and not (
            isinstance(inv["argv"], list) and all(isinstance(a, str) for a in inv["argv"])):
        _issue(problems, "provenance.invocation.argv", "must be a list of strings or null")
    conf = prov["configuration"]
    if not isinstance(conf.get("effective"), dict) \
            or conf.get("effective_sha256") != canonical_sha256(conf["effective"]):
        _issue(problems, "provenance.configuration", "effective_sha256 does not match")
    vp = prov["vdf_parameters"]
    eff = vp.get("effective") if isinstance(vp.get("effective"), dict) else {}
    if not isinstance(vp.get("requested"), dict) or not eff:
        _issue(problems, "provenance.vdf_parameters", "requested and effective required")
    elif (eff.get("base_t") != manifest.get("base_t")
          or eff.get("server_base_t") != manifest.get("fixed_t")
          or eff.get("params_sha256") != manifest.get("params_sha256")):
        _issue(problems, "provenance.vdf_parameters.effective",
               "base_t, server_base_t or params_sha256 differs from the manifest")
    if not isinstance(prov["log_paths"].get("server_logs_dir"), str):
        _issue(problems, "provenance.log_paths.server_logs_dir", "must be a string")
    state = life.get("completion_state")
    if state not in COMPLETION_STATES:
        _issue(problems, "run_lifecycle.completion_state", f"not in {COMPLETION_STATES}")
    if not (isinstance(life.get("started_utc"), str) and _UTC.match(life["started_utc"])):
        _issue(problems, "run_lifecycle.started_utc", "not a UTC timestamp")
    finished = life.get("finished_utc")
    if state == "RUNNING":
        if finished is not None:
            _issue(problems, "run_lifecycle.finished_utc", "must be null while RUNNING")
    elif not (isinstance(finished, str) and _UTC.match(finished)):
        _issue(problems, "run_lifecycle.finished_utc", "not a UTC timestamp")
    return problems
