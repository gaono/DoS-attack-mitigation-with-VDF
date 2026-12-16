#!/usr/bin/env python3
"""The host-side provenance wrapper of measurements inside the campaign's images (owner mandate
of 2026-10-30, §8 items 3-4 and §13: C11 is measured inside the containers, D-9, with the image
and launch chain of the campaign; Git provenance comes from the host, the images get no git).

    in_node.py run --image-key KEY --cpus LIST --record-dir DIR [--label L] [--bind SRC]...
                   [--images-dir I] [--no-verify] -- ARGV...

Before the launch, on the host:
- the checkout's HEAD, branch and ``git status --porcelain`` (with and without untracked
  files): the tree must be clean;
- the image: its software key, SIF sha256 and sandbox tree digest, re-verified as the driver
  verifies every run's images (apptainer_backend image-verify --evict, under numactl
  --membind=0, so its pages start on node 0);
- the host records of apptainer_backend.host_env: boot_id, kernel, microcode, the cpufreq
  governor, driver and boost, each measured cpu's scaling_cur_freq;
- the launch chain, the campaign node's (apptainer_backend.launch_argv) without the node's
  network and UTS namespaces, which a measurement does not use:

    systemd-run --user --scope --unit=in-node-<stamp> --collect -p CPUWeight=100
      -- taskset -c <cpus> numactl --membind=0 unshare --user --map-root-user --
         env -i PATH=... LANG=C.UTF-8
           apptainer exec --contain --pid --ipc --cleanenv --no-home --pwd <repo>
             --bind <repo> --bind <shim>:ro [--bind <SRC>:ro]... --env PATH=<shim>:...
             --env PYTHONDONTWRITEBYTECODE=1 <sandbox> setarch x86_64 -R ARGV...

Owner decision B4 (2026-11-03), opt-in ``--isolation slurm-step --fabric-image DIR`` (cluster-l40,
which has no systemd user manager and blocks a plain ``unshare --user``): the chain of the L40
campaign nodes (apptainer_backend.launch_argv under ISOLATION_MODE=slurm-step) without the
network and UTS namespaces. A holder step first,

    srun --overlap --mpi=none --nodes=1 --ntasks=1 --cpus-per-task=1 --cpu-bind=none --input=none
      --job-name=in-node-<label>-<pid>-holder -- taskset -c <cpus> env APPTAINER_TMPDIR=...
      apptainer exec --fakeroot --net --network none --contain --no-home --cleanenv
        --bind <holder dir> <fabric sandbox> sh -c 'echo $$ > <holder dir>/holder.pid; exec sleep infinity'

whose user namespace must have exactly the campaign fabric's id maps (P-3); then the measurement

    srun <the same flags> --job-name=in-node-<label>-<pid> --
      taskset -c <cpus> numactl --membind=0
      nsenter --target=<holder> --user --preserve-credentials --
        env -i PATH=... LANG=C.UTF-8 apptainer exec <as above>

and the holder step is scancelled afterwards. The record then states ``isolation_mode:
slurm-step`` and carries the evidence (``isolation``): the Slurm job and step, the measurement
step's cgroup path with cpu.weight, cpu.max and memory.max of every level, the holder's id maps
and the fabric image's digests. isolation_problems() is the check that every reader applies: a
slurm-step record is valid only with that evidence, cpu.weight 100 on every level that has one
(the cpu controller on at the leaf), no cpu.max quota and the P-3 maps, and its launch chain
must be the one it states. The default writes neither key and is unchanged (a record without
isolation_mode is a systemd-scope record, its chain must start with systemd-run). The
equivalence of the two (CPUWeight=100 scope vs Slurm step) was checked on the L40 before this
code: the internal design notes.

Inside, ``git`` is a shim that answers exactly the queries the measurement tools make
(``rev-parse HEAD``, ``status --porcelain``, ``status --porcelain --untracked-files=no``,
``status --porcelain=v1``, ``symbolic-ref --short -q HEAD``, each also after ``-C <dir>`` and
``--no-optional-locks``) with the values the host recorded before the launch; any other git
command exits 2, so a tool that needs more fails loudly instead of recording a guess. After the
measurement the host records the git state again (any change fails the run: exit 1), the host
records (the end frequencies) and the exit status. The record is DIR/in-node-<label>.json.

Owner Q4 (FIX-LIST item W): the measured command always gets
``SEED_STEADY_WARMUP=<DIR>/warmup-<label>.jsonl`` (``--env`` of the container), and the tools'
warm-up (steady_warmup.py) appends its steady-frequency evidence there before their first timed
sample. The record carries that evidence (``steady_warmup``); a measurement without steady
evidence is refused. The container writes only inside the checkout, so DIR must lie there.

Owner decision B (2026-11-05): a pre-launch CPU-idle gate. Immediately before the host records
and the launch (in both modes; slurm-step: after the holder is up), in_node pins itself to
campaign_runner.WATCHER_CPU (refused when that cpu is gated) and runs the runner's own gate
(campaign_runner.gate_until, the runner's constants and this host's window policy,
WINDOW_POLICIES: §6 on workstation-h100, none on cluster-l40) on the measured cpus, plus their SMT
siblings under slurm-step (apptainer_backend._cpu_topology). The samples, the foreign-thread
evidence and gate.json go to <record dir>/gate-<label>/. A gate that does not pass (its window
or --gate-deadline-utc ends first) exits 3 with no in-node record and keeps that directory. A
passed gate is stored as ``pre_gate`` (constants, cpus, the sampler's cpu, times, shares, the
evidence files with their sha256, gate_to_launch_s and the node's other Slurm jobs); every
timed record must carry it (gate_problems). B2: while the measurement runs, in_node samples the
gated cpus each second, record-only (no abort), into the same directory (``run_sampling``, with
the files' sha256). Untimed commands (--untimed) are not gated.

Owner decisions of 2026-11-05 on the batch's OPEN items:
- OPEN-a (the Q12 guard): before the gate and again at the launch, ``squeue -w <node>`` must show
  no Slurm job but in_node's own (squeue_guard); another job, or a squeue that fails, is
  GateNotPassed (exit 3, no record); outside a Slurm job the guard cannot run and in_node
  refuses (exit 1). A job that appears while the measurement runs is recorded by the run
  sampling (polled every SQUEUE_POLL_S) and flags the record (``flags``:
  OTHER_SLURM_JOBS_DURING_RUN); it never aborts the run or refuses the record.
- OPEN-b: in_node refuses (exit 1) on any host whose window policy applies MANDATE §6
  (campaign_runner.WINDOW_POLICIES): the campaign is cluster-l40 only.
- OPEN-c: after the run the gate directory (the gate's and the run's samples and foreign-thread
  evidence, gate.json) is packed into ``<DIR>/gate-<label>.tar.gz``, deterministically
  (write_gate_archive: sorted entries, mtime 0, uid/gid 0, no names, gzip without name or time),
  and the record pins it (``gate_evidence``: file, sha256, bytes); a record whose archive is
  above GATE_ARCHIVE_MAX_BYTES (the pull's 20 MiB file cap) is refused. Readers find it beside
  the in-node record (provenance_problems), and the record writers copy and pin it.

Decision C: the measuring tools' own busy-process check (calibrate_pow_vs_vdf.busy_processes,
``ps``) sees only this container's pid namespace (``--pid``), so inside in_node it cannot see
the host's processes; the tools log that instead of passing silently. The host-side evidence is
this gate and the run sampling.

Owner decision D (2026-11-05, IN_NODE_PROVENANCE): the measured command also gets
``SEED_IN_NODE_RECORD=<DIR>/in-node-<label>.json`` (in_node_env.ENV). The measuring tools store
that path in their output; make_record, e8_record and cores_vs_time_report check it, copy or
pin it (file name, sha256, source path, tool, run id, cpus); validate_record, e8_record and
seed_arms.read_t_level_record re-check the pin (block_problems, provenance_problems: every
refusal below, and the record's label, command and cpus are the run's).

refusal_problems(doc) is every refusal of this wrapper for a written record (a git change, an
isolation problem, a governor, boost, driver, boot, kernel or microcode change or an unrecorded
one, no steady warm-up evidence, no valid pre-launch gate, an unverified image, a nonzero
exit): the readers (idle_spread_check, v1_reference) apply it to every record, so the writer
and the readers cannot drift.

Exit status: the measurement's, 1 when the wrapper refused (``refusals`` in the record) or the
git state changed, 3 when the pre-launch gate did not pass (no record), 143 on SIGTERM (the
cleanup runs: the measurement step and the holder are scancelled, the temporary directory is
removed). The record states both (``exit_code``, ``wrapper_exit_code``).
"""

import argparse
import datetime
import hashlib
import json
import os
import math
import shutil
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SEED_LIB = os.path.join(os.path.dirname(HERE), 'lib')
for _path in (SEED_LIB, HERE):
    if os.path.isdir(_path) and _path not in sys.path:
        sys.path.insert(0, _path)
import apptainer_backend as ab  # noqa: E402
import campaign_runner as cr  # noqa: E402  (owner decision B: the runner's gate and constants)
import seed_arms  # noqa: E402  (fix round 2: the host's cpufreq identity)
import steady_warmup  # noqa: E402  (owner Q4, FIX-LIST W: the measured command's warm-up)
import in_node_env  # noqa: E402  (owner decision D: the record path the command stores)

SCHEMA = "seed-in-node-provenance/1"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(SEED_LIB)))
DEFAULT_IMAGES = os.path.expanduser("~/apptainer-images")
LOCAL_TZ = "Asia/Jerusalem"
SHIM = """#!/bin/sh
# git provenance shim (experiments/seed/calibration/in_node.py): the state the host recorded
# before the launch; every other git command fails
d=$(dirname "$0")
while [ $# -gt 0 ]; do
    case "$1" in
        -C) shift 2 ;;
        --no-optional-locks) shift ;;
        *) break ;;
    esac
done
case "$*" in
    "rev-parse HEAD") cat "$d/head" ;;
    "status --porcelain"|"status --porcelain=v1") cat "$d/porcelain" ;;
    "status --porcelain --untracked-files=no") cat "$d/porcelain_tracked" ;;
    "symbolic-ref --short -q HEAD") [ -s "$d/branch" ] || exit 1; cat "$d/branch" ;;
    *) echo "git provenance shim: not answered: git $*" >&2; exit 2 ;;
esac
"""


ISOLATION_DEFAULT = "systemd-scope"
HOLDER_TIMEOUT_S = 60       # the fakeroot holder writes its pid
STEP_TIMEOUT_S = 60         # the measurement's Slurm step shows its cgroup
STOP_TIMEOUT_S = 60         # scancel of the holder step: KillWait (30 s on cluster-l40) + margin
PRE_GATE_SCHEMA = "seed-in-node-pre-gate/1"
RUN_SAMPLING_SCHEMA = "seed-in-node-run-sampling/1"
EXIT_GATE = 3               # the pre-launch gate did not pass: no record
SQUEUE_POLL_S = 60.0        # OPEN-a: the run sampling's squeue of the node, record-only
GATE_ARCHIVE_MAX_BYTES = 20 * 2 ** 20   # OPEN-c: the size cap of a committed record file
OTHER_JOBS_FLAG = "OTHER_SLURM_JOBS_DURING_RUN"


class InNodeError(Exception):
    pass


class GateNotPassed(InNodeError):
    """The pre-launch gate did not pass in time (exit 3, no in-node record)."""


class Terminated(BaseException):
    """SIGTERM (R1R-10): raised in the main thread so every cleanup runs."""


def _on_sigterm(signum, _frame):
    raise Terminated(signum)


def _get_affinity():
    return set(os.sched_getaffinity(0))


def _set_affinity(cpus):
    os.sched_setaffinity(0, set(cpus))


def _git(*args):
    r = subprocess.run(["git", "-C", REPO_ROOT, *args], capture_output=True, text=True,
                       timeout=60, check=False)
    if r.returncode != 0 and args[:1] != ("symbolic-ref",):
        raise InNodeError(f"git {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout


def git_state():
    """The checkout's state as the measurement tools read it (the shim's answers)."""
    return {"head": _git("rev-parse", "HEAD").strip(),
            "branch": _git("symbolic-ref", "--short", "-q", "HEAD").strip(),
            "porcelain": _git("status", "--porcelain"),
            "porcelain_tracked": _git("status", "--porcelain", "--untracked-files=no")}


def write_shim(directory, state):
    os.makedirs(directory, exist_ok=False)
    for name in ("head", "branch", "porcelain", "porcelain_tracked"):
        text = state[name] + ("\n" if name in ("head", "branch") and state[name] else "")
        with open(os.path.join(directory, name), "w") as fh:
            fh.write(text)
    path = os.path.join(directory, "git")
    with open(path, "w") as fh:
        fh.write(SHIM)
    os.chmod(path, 0o755)
    return path


def launch_argv(*, unit, cpus, apptainer, sandbox, shim_dir, binds, argv,
                isolation=ISOLATION_DEFAULT, holder_pid=None, env=None):
    """The launch chain (module docstring); the default is unchanged by ``isolation``. ``env``:
    more variables of the measured command (``--env K=V``, sorted; run() passes
    SEED_STEADY_WARMUP)."""
    path = f"{shim_dir}:{ab.NODE_PATH}"
    app = ["env", "-i", f"PATH={ab.NODE_PATH}", "LANG=C.UTF-8", apptainer, "exec",
           "--contain", "--pid", "--ipc", "--cleanenv", "--no-home", "--pwd", REPO_ROOT,
           "--bind", f"{REPO_ROOT}:{REPO_ROOT}:rw", "--bind", f"{shim_dir}:{shim_dir}:ro"]
    for source in binds:
        app += ["--bind", f"{source}:{source}:ro"]
    app += ["--env", f"PATH={path}", "--env", "PYTHONDONTWRITEBYTECODE=1"]
    for key, value in sorted((env or {}).items()):
        app += ["--env", f"{key}={value}"]
    app += [sandbox, "setarch", "x86_64", "-R", *argv]
    if isolation == "slurm-step":
        if not holder_pid:
            raise InNodeError("slurm-step: no holder pid to enter")
        return ["srun", *ab.SLURM_STEP_FLAGS, f"--job-name={unit}", "--",
                "taskset", "-c", cpus, "numactl", "--membind=0",
                "nsenter", f"--target={holder_pid}", "--user", "--preserve-credentials", "--",
                *app]
    if isolation != ISOLATION_DEFAULT:
        raise InNodeError(f"isolation {isolation!r} is not one of {', '.join(ab.ISOLATION_MODES)}")
    return ["systemd-run", "--user", "--scope", f"--unit={unit}", "--collect",
            "-p", f"CPUWeight={ab.CPU_WEIGHT}", "--",
            "taskset", "-c", cpus, "numactl", "--membind=0",
            "unshare", "--user", "--map-root-user", "--", *app]


def holder_argv(*, unit, cpus, apptainer, fabric_sandbox, holder_dir):
    """slurm-step: the fakeroot holder step (module docstring), with the campaign fabric's flags
    (apptainer_backend.FAKEROOT_FABRIC_FLAGS) and its own Apptainer tmp directory."""
    tmp = os.path.join(holder_dir, "apptainer-tmp")
    return ["srun", *ab.SLURM_STEP_FLAGS, f"--job-name={unit}-holder", "--",
            "taskset", "-c", cpus, "env", f"APPTAINER_TMPDIR={tmp}", f"SINGULARITY_TMPDIR={tmp}",
            apptainer, "exec", *ab.FAKEROOT_FABRIC_FLAGS,
            "--bind", f"{holder_dir}:{holder_dir}:rw", fabric_sandbox,
            "sh", "-c", f"echo $$ > {holder_dir}/holder.pid; exec sleep infinity"]


def isolation_of(doc):
    """The isolation mechanism a provenance record states (none stated: systemd-scope)."""
    return doc.get("isolation_mode", ISOLATION_DEFAULT)


def isolation_problems(doc):
    """Owner decision B4: why a provenance record's isolation is not valid (empty when it is).
    The stated mechanism must be the launch chain's; slurm-step needs its evidence: the
    measurement's step and cgroup path, cpu.weight 100 on every level that has the file (and at
    the leaf: the cpu controller on), no cpu.max quota, the holder's P-3 id maps."""
    mode, chain = isolation_of(doc), doc.get("launch_chain") or []
    if mode not in ab.ISOLATION_MODES:
        return [f"isolation_mode {mode!r} is not one of {', '.join(ab.ISOLATION_MODES)}"]
    weight = f"CPUWeight={ab.CPU_WEIGHT}"
    if mode == ISOLATION_DEFAULT:
        out = []
        if chain[:3] != ["systemd-run", "--user", "--scope"] or weight not in chain:
            out.append("the record states systemd-scope but its launch chain is not the systemd "
                       f"scope's ({' '.join(chain[:3]) or 'none'})")
        if "isolation" in doc:
            out.append("an isolation block belongs to a slurm-step record only")
        return out
    out = []
    if chain[:2] != ["srun", "--overlap"] or "nsenter" not in chain or "systemd-run" in chain:
        out.append("the record states slurm-step but its launch chain is not srun --overlap with "
                   "nsenter into the holder")
    iso = doc.get("isolation")
    if not isinstance(iso, dict):
        return out + ["slurm-step without its isolation evidence"]
    if iso.get("systemd_run_used") is not False:
        out.append("isolation.systemd_run_used is not false")
    path = iso.get("cgroup_path") or []
    if not iso.get("measurement_step") or not path:
        out.append("the measurement's Slurm step and cgroup were not recorded")
    else:
        if path[0].get("cpu.weight") is None:
            out.append(f"{path[0].get('cgroup')}: no cpu.weight (the cpu controller is off at "
                       "the measurement's cgroup)")
        bad = [(e.get("cgroup"), e.get("cpu.weight")) for e in path
               if e.get("cpu.weight") not in (None, str(ab.CPU_WEIGHT))]
        if bad:
            out.append(f"cpu.weight is not {ab.CPU_WEIGHT} on {bad}")
        quota = [(e.get("cgroup"), e.get("cpu.max")) for e in path
                 if e.get("cpu.max") is not None and not str(e["cpu.max"]).startswith("max")]
        if quota:
            out.append(f"a cpu.max quota on {quota}")
    holder = iso.get("holder") or {}
    want = holder.get("idmap_expected") or {}
    if not want or holder.get("uid_map") != want.get("uid") \
            or holder.get("gid_map") != want.get("gid"):
        out.append(f"the holder's id maps {holder.get('uid_map')!r} / {holder.get('gid_map')!r} "
                   f"are not the expected {want.get('uid')!r} / {want.get('gid')!r} (P-3)")
    return out


HOST_CHANGE_KEYS = ("governor", "boost", "cpufreq_driver", "boot_id", "kernel", "microcode")


def host_changes(env_start, env_end):
    """The host records that differ between the start and the end of a measurement (and the
    cpufreq interface, owner decision 2)."""
    return [k for k in HOST_CHANGE_KEYS + ("cpufreq_interface",)
            if (env_start or {}).get(k) != (env_end or {}).get(k)]


def host_record_problems(env, side):
    """R1R-9: why a host record does not state every HOST_CHANGE_KEYS value (empty when it
    does): each must be recorded (not None or empty), and "not exposed by host" only with
    cpufreq_interface "absent" (owner decision 2: a missing governor or boost still refuses)."""
    if not isinstance(env, dict):
        return [f"no host record at the {side}"]
    out = []
    for key in HOST_CHANGE_KEYS:
        value = env.get(key)
        if value is None or value == "":
            out.append(f"{key} is not recorded at the {side}")
        elif value == ab.NOT_EXPOSED and env.get("cpufreq_interface") != "absent":
            out.append(f"{key} reads {ab.NOT_EXPOSED!r} at the {side} without "
                       f"cpufreq_interface 'absent'")
    return out


def warmup_evidence(path):
    """The steady warm-up evidence of a measurement, as the record stores it."""
    entries, error = steady_warmup.read_evidence(path)
    if error and not os.path.realpath(path).startswith(os.path.realpath(REPO_ROOT) + os.sep):
        error += (f"; the record directory is outside the checkout {REPO_ROOT}, the container's "
                  "one writable bind")
    return {"path": path, "env": steady_warmup.ENV, "entries": entries, "read_error": error,
            "sha256": _sha256(path) if os.path.isfile(path) else None}


# Fix round 2 (R1R-4, owner 2026-11-04): the untimed commands (no warm-up evidence demanded):
# repository path of the tool -> a flag it must have (None: none). FIX-LIST W leaves the first
# two unhooked; the cores_vs_time dry run only lists its cells (RUNBOOK R7 step 1).
UNTIMED_TOOLS = {"experiments/scripts/pow_equix/effort_check.py": None,
                 "experiments/scripts/pow_calibration/compat_check.py": None,
                 "experiments/scripts/pow_equix/cores_vs_time.py": "--dry-run"}


def untimed_problem(argv):
    """Why ``argv`` may not run as --untimed (None when it may): ``python3 <tool> [flags]`` with
    <tool> a key of UNTIMED_TOOLS (relative to the checkout, or absolute inside it) and that
    tool's flag among the flags."""
    if not isinstance(argv, list) or len(argv) < 2 or not all(isinstance(a, str) for a in argv):
        return "--untimed: the command is not python3 <tool> [flags]"
    if not os.path.basename(argv[0]).startswith("python"):
        return f"--untimed: {argv[0]!r} is not a python interpreter"
    tool = os.path.normpath(argv[1])
    if os.path.isabs(tool):
        tool = os.path.relpath(tool, REPO_ROOT)
    if tool not in UNTIMED_TOOLS:
        return (f"--untimed: {argv[1]!r} is not an untimed command ("
                + ", ".join(sorted(UNTIMED_TOOLS)) + ")")
    flag = UNTIMED_TOOLS[tool]
    if flag is not None and flag not in argv[2:]:
        return f"--untimed: {tool} runs untimed only with {flag}"
    return None


def warmup_problems(doc):
    """Why a record has no steady warm-up evidence (empty when it has): at least one entry, and
    every entry passes steady_warmup.evidence_problems on the record's own cpus."""
    ev = doc.get("steady_warmup")
    if not isinstance(ev, dict):
        return ["no steady warm-up evidence (the record has no steady_warmup)"]
    if ev.get("read_error"):
        return [f"no steady warm-up evidence: {ev['read_error']}"]
    entries = ev.get("entries")
    if not isinstance(entries, list) or not entries:
        return [f"no steady warm-up evidence in {ev.get('path')}"]
    cpus = doc.get("cpus") if isinstance(doc.get("cpus"), list) else None
    span = (_parse_utc((doc.get("start") or {}).get("utc")),
            _parse_utc((doc.get("end") or {}).get("utc")))
    out, warmed = [], set()
    for i, entry in enumerate(entries):
        label = entry.get("label") if isinstance(entry, dict) else None
        out += [f"steady warm-up entry {i} ({label}): {p}"
                for p in steady_warmup.evidence_problems(entry, cpus=cpus, span=span)]
        if isinstance(entry, dict) and isinstance(entry.get("cpus"), list):
            warmed |= {c for c in entry["cpus"] if type(c) is int}
    # R1R-9: every measured cpu was warmed (each entry warms a subset: a tool may warm per
    # benchmark, cores_vs_time's children per run)
    if cpus is not None and warmed and warmed != set(cpus):
        out.append(f"the warmed cpus {sorted(warmed)} are not the measured cpus {sorted(cpus)}")
    return out


def _parse_utc(text):
    """A record's or an entry's UTC text as an aware datetime; None when unreadable."""
    if not isinstance(text, str):
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.datetime.strptime(text, fmt).replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
    return None


def _sha256_or_none(path):
    return _sha256(path) if isinstance(path, str) and os.path.isfile(path) else None


def _file_ref(path):
    return {"path": path, "sha256": _sha256_or_none(path)}


def _hex64(value):
    return isinstance(value, str) and len(value) == 64 and all(
        c in "0123456789abcdef" for c in value)


def gate_problems(doc):
    """Owner decision B: why a timed record's pre-launch gate is not valid (empty when it is).
    The gate must be stored with the runner's own constants (campaign_runner: no local copy),
    hold a full gate's sub-windows on every gated cpu, each finite and strictly below the
    threshold, gate a superset of the record's cpus, under slurm-step their SMT siblings too, have
    its sampler on an ungated cpu, and the launch must follow it within the gate's maximum
    sample gap. Its window policy must be the table's for the host it names."""
    g = doc.get("pre_gate")
    if not isinstance(g, dict):
        return ["no pre-launch CPU gate (pre_gate) in the record"]
    out = []
    if g.get("schema") != PRE_GATE_SCHEMA:
        out.append(f"pre_gate schema {g.get('schema')!r} is not {PRE_GATE_SCHEMA!r}")
    for key, want in (("threshold", cr.GATE_THRESHOLD), ("seconds", cr.GATE_SECONDS),
                      ("subwindow_s", cr.GATE_SUBWINDOW_S),
                      ("sample_interval_s", cr.SAMPLE_INTERVAL_S),
                      ("max_gap_s", cr.MAX_SAMPLE_GAP_S)):
        if g.get(key) != want:
            out.append(f"pre_gate {key} {g.get(key)!r} is not the runner's {want!r}")
    host = g.get("host")
    if not isinstance(host, str) or not host:
        out.append("pre_gate names no host")
    elif g.get("window_policy") != cr.window_policy_for(host)["name"]:
        out.append(f"pre_gate window policy {g.get('window_policy')!r} is not "
                   f"{host}'s {cr.window_policy_for(host)['name']!r}")
    measured, siblings = g.get("measured_cpus"), g.get("sibling_cpus")
    if not isinstance(measured, list) or not measured or not all(type(c) is int for c in measured):
        return out + [f"pre_gate measured_cpus {measured!r} is not a cpu list"]
    if not isinstance(siblings, list) or not all(type(c) is int for c in siblings):
        return out + [f"pre_gate sibling_cpus {siblings!r} is not a cpu list"]
    gated = set(measured) | set(siblings)
    cpus = doc.get("cpus")
    if not isinstance(cpus, list) or not set(cpus) <= set(measured):
        out.append(f"the record's cpus {cpus!r} are not among the gate's measured cpus "
                   f"{sorted(measured)}")
    if isolation_of(doc) == "slurm-step" and not siblings:
        out.append("a slurm-step record whose gate has no SMT sibling cpus")
    sampler = g.get("sampler_cpu")
    if type(sampler) is not int:
        out.append(f"pre_gate sampler_cpu {sampler!r} is not one cpu")
    elif sampler in gated:
        out.append(f"the gate's sampler ran on gated cpu {sampler}")
    shares = g.get("shares")
    need = cr.GATE_SECONDS // cr.GATE_SUBWINDOW_S
    if not isinstance(shares, list) or len(shares) < need:
        out.append(f"pre_gate has {len(shares) if isinstance(shares, list) else 0} sub-windows, "
                   f"fewer than {need}")
    else:
        for i, window in enumerate(shares):
            if not isinstance(window, dict) or set(window) != {str(c) for c in gated}:
                out.append(f"pre_gate sub-window {i} does not cover the gated cpus "
                           f"{sorted(gated)}")
                continue
            bad = {c: v for c, v in window.items()
                   if not isinstance(v, (int, float)) or isinstance(v, bool)
                   or not math.isfinite(v) or v >= cr.GATE_THRESHOLD}
            if bad:
                out.append(f"pre_gate sub-window {i}: shares {bad} are not finite and below "
                           f"{cr.GATE_THRESHOLD}")
    top = g.get("max_share")
    if not isinstance(top, (int, float)) or isinstance(top, bool) or not math.isfinite(top) \
            or top >= cr.GATE_THRESHOLD:
        out.append(f"pre_gate max_share {top!r} is not finite and below {cr.GATE_THRESHOLD}")
    if not isinstance(g.get("contiguous_s"), int) or g["contiguous_s"] < cr.GATE_SECONDS:
        out.append(f"pre_gate contiguous_s {g.get('contiguous_s')!r} is below "
                   f"{cr.GATE_SECONDS}")
    if not g.get("passed_utc"):
        out.append("pre_gate has no passed_utc")
    for name in ("samples_csv", "foreign_processes"):
        ref = g.get(name)
        if not isinstance(ref, dict) or not ref.get("path") or not _hex64(ref.get("sha256")):
            out.append(f"pre_gate {name} is not a {{path, sha256}} of a written file")
    lag = g.get("gate_to_launch_s")
    if not isinstance(lag, (int, float)) or isinstance(lag, bool) or not math.isfinite(lag) \
            or lag < 0 or lag > cr.MAX_SAMPLE_GAP_S:
        out.append(f"gate_to_launch_s {lag!r} is not between 0 and the gate's max gap "
                   f"{cr.MAX_SAMPLE_GAP_S} s")
    # OPEN-b (owner, 2026-11-05): only a host without the §6 windows
    if isinstance(host, str) and host and cr.window_policy_for(host)["windows"] is not False:
        out.append(f"{host} applies the §6 windows: in_node measures on cluster-l40 only")
    # OPEN-a: no other Slurm job on the node before the gate and at the launch
    for key in ("squeue_other_jobs", "squeue_at_launch"):
        sq = g.get(key)
        if not isinstance(sq, dict) or sq.get("error") is not None \
                or not isinstance(sq.get("jobs"), list) or sq["jobs"]:
            out.append(f"pre_gate {key} {sq!r} does not show the node free of other Slurm jobs")
    out += gate_archive_problems(doc, None)                       # OPEN-c: the pin
    return out


def run_refusals(doc):
    """The refusals of run() after the measurement (each makes it exit 1): a git change, an
    isolation problem, a host change, no steady warm-up evidence."""
    out = []
    changed = doc.get("git_changed")
    if not isinstance(changed, list):
        out.append("the git state after the measurement was not recorded")
    elif changed:
        out.append(f"the git state changed during the measurement: {changed}")
    problems = isolation_problems(doc)
    if problems:
        out.append(f"the {isolation_of(doc)} isolation is not valid: " + "; ".join(problems))
    flag = doc.get("governor_or_boost_changed")
    keys = host_changes(doc.get("host_env_start"), doc.get("host_env_end"))
    if flag is not False or keys:
        out.append("the host's governor, boost, driver, boot, kernel or microcode changed "
                   f"during the measurement (or was not recorded): {keys or flag!r}")
    unrecorded = (host_record_problems(doc.get("host_env_start"), "start")
                  + host_record_problems(doc.get("host_env_end"), "end"))
    if unrecorded:                       # R1R-9: an unrecorded value never passes
        out.append("the host's governor, boost, driver, boot, kernel or microcode was not "
                   "recorded: " + "; ".join(unrecorded))
    if doc.get("untimed") is True:       # fix round 2 (R1R-4): re-checked, never warmed or gated
        problem = untimed_problem(doc.get("argv"))
        if problem is not None:
            out.append(problem)
    else:
        out += warmup_problems(doc)
        problems = gate_problems(doc)    # owner decision B
        if problems:
            out.append("the pre-launch CPU gate is not valid: " + "; ".join(problems))
    return out


def refusal_problems(doc, *, untimed_ok=False):
    """Every refusal of this wrapper for a written record (empty when there is none): run()'s
    (run_refusals), a dirty tree, an unverified image (--no-verify, tests only), a nonzero exit
    of the measurement or of the wrapper. The readers apply it to every record (R1-8).
    ``untimed_ok``: the reader of an untimed command's record (effort_check, owner decision D)
    accepts an untimed record; every timed reader refuses one."""
    if not isinstance(doc, dict):
        return ["the in-node record is not a JSON object"]
    out = run_refusals(doc)
    if doc.get("clean") is not True:
        out.append("the checkout was not clean before the measurement")
    image = doc.get("image") if isinstance(doc.get("image"), dict) else {}
    if image.get("verified") is not True:
        out.append("the image was not verified (in_node --no-verify)")
    if doc.get("exit_code") != 0:
        out.append(f"the measurement exited {doc.get('exit_code')!r}")
    if doc.get("wrapper_exit_code") != 0:
        out.append(f"in_node exited {doc.get('wrapper_exit_code')!r}")
    # fix round 2 (R1R-4): a timed reader's record only (no key: a record before the fix, timed)
    if untimed_ok:
        if doc.get("untimed") is not True:
            out.append("the record of an untimed command does not say untimed")
    elif doc.get("untimed") not in (None, False):
        out.append("an untimed record (in_node --untimed) backs no timed measurement")
    return out


def host_identity(doc):
    """R1R-8: the host state a record was measured in (its start host record: hostname, boot,
    kernel, microcode, cpufreq governor, driver, boost and interface), as one comparable
    tuple; records of one measurement set must share it."""
    env = doc.get("host_env_start") if isinstance(doc.get("host_env_start"), dict) else {}
    return tuple((k, env.get(k)) for k in ("hostname",) + HOST_CHANGE_KEYS
                 + ("cpufreq_interface",))


def _tool_of(argv):
    """The repository-relative tool of ``python3 <tool> ...`` (None when it is not one)."""
    if not isinstance(argv, list) or len(argv) < 2 or not all(isinstance(a, str) for a in argv):
        return None
    tool = os.path.normpath(argv[1])
    return os.path.relpath(tool, REPO_ROOT) if os.path.isabs(tool) else tool


def provenance_problems(path, *, tool, run_id, cpus=None, sha256=None, untimed=False,
                        id_flag="--run-id"):
    """Owner decision D: why the in-node record at ``path`` does not back the measurement
    ``run_id`` of ``tool`` on ``cpus`` (empty when it does): it must be readable (with
    ``sha256`` when given), pass every refusal of in_node (refusal_problems; an untimed
    command's as untimed), be labelled with the run id, have run ``python3 <tool>`` with
    ``id_flag`` ``run_id``, and have measured exactly ``cpus``."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        doc = json.loads(raw)
    except (OSError, ValueError, TypeError) as exc:
        return [f"cannot read the in-node record {path}: {exc}"]
    out = []
    if sha256 is not None and hashlib.sha256(raw).hexdigest() != sha256:
        out.append(f"the in-node record {path} is not the pinned one (sha256)")
    if not isinstance(doc, dict):
        return out + ["the in-node record is not a JSON object"]
    out += refusal_problems(doc, untimed_ok=untimed)
    if doc.get("untimed") is not True:   # OPEN-c: the gate archive travels with the record
        out += [p for p in gate_archive_problems(doc, os.path.dirname(os.path.abspath(path)))
                if "beside" in p or "pinned one" in p]
    if not run_id or doc.get("label") != run_id:
        out.append(f"its label {doc.get('label')!r} is not the run id {run_id!r}")
    argv = doc.get("argv")
    if _tool_of(argv) != tool:
        out.append(f"it ran {_tool_of(argv)!r}, not {tool}")
    elif not any(a == id_flag and b == run_id for a, b in zip(argv, argv[1:])):
        out.append(f"its command has no {id_flag} {run_id!r}")
    if cpus is not None and sorted(doc.get("cpus") or []) != sorted(cpus):
        out.append(f"it measured cpus {doc.get('cpus')!r}, not the run's {sorted(cpus)}")
    return out


def resolve_block(block, base_dir):
    """The file of a pin (``file`` beside ``base_dir``, else ``source_path``); None if absent."""
    for candidate in (os.path.join(str(base_dir), os.path.basename(str(block.get("file") or ""))),
                      block.get("source_path")):
        if candidate and os.path.isfile(candidate) and block.get("file"):
            return candidate
    return None


def block_problems(block, base_dir, *, tool, run_id, untimed=False, id_flag="--run-id"):
    """Owner decision D: why a record's pin of an in-node record (file, sha256, source_path,
    tool, run_id, cpus) does not back that record's run (empty when it does)."""
    if not isinstance(block, dict):
        return [f"the in-node pin {block!r} is not an object"]
    out = []
    if block.get("tool") != tool or block.get("run_id") != run_id:
        out.append(f"the pin names {block.get('tool')!r} run {block.get('run_id')!r}, not "
                   f"{tool} run {run_id!r}")
    if not isinstance(block.get("sha256"), str) or not _hex64(block["sha256"]):
        return out + [f"the pin's sha256 {block.get('sha256')!r} is not 64 hex"]
    path = resolve_block(block, base_dir)
    if path is None:
        return out + [f"the in-node record {block.get('file')!r} is neither beside the record "
                      f"({base_dir}) nor at {block.get('source_path')!r}"]
    return out + provenance_problems(path, tool=tool, run_id=run_id, cpus=block.get("cpus"),
                                     sha256=block["sha256"],
                                     untimed=untimed or block.get("untimed") is True,
                                     id_flag=id_flag)


REFERENCE_TOOL = "experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py"


def reference_in_node_problems(path, *, required=True):
    """Owner decision D: why the D1 VDF reference at ``path`` (e8_record vdf-reference) is not
    backed by its run's in-node record (``source.in_node_record``; empty when it is)."""
    try:
        with open(path) as fh:
            ref = json.load(fh)
        source = ref["source"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [f"cannot read the reference {path}: {exc}"]
    block = source.get("in_node_record") if isinstance(source, dict) else None
    if block is None:
        return ["the reference pins no in-node record"] if required else []
    return block_problems(block, os.path.dirname(os.path.abspath(path)), tool=REFERENCE_TOOL,
                          run_id=source.get("run_id"))


def _cgroup_path(cg, cgroup_fs=ab.CGROUP_FS):
    """cpu.weight, cpu.max and memory.max of ``cg`` (relative to the cgroup2 mount) and of every
    ancestor up to the root; None where a level has no such file."""
    out, d = [], cg
    while True:
        base = cgroup_fs + d if d != "/" else cgroup_fs
        out.append({"cgroup": d, **{f: (ab._read(os.path.join(base, f)) or "").strip() or None
                                    for f in ("cpu.weight", "cpu.max", "memory.max")}})
        if d in ("/", ""):
            return out
        d = os.path.dirname(d)


def launch_holder(*, unit, cpus, apptainer, fabric_dir, holder_dir, popen=subprocess.Popen):
    """slurm-step: start the holder step (holder_argv) from the verified fabric sandbox
    (load_fabric_sandbox); the holder dict for wait_holder, stop_holder and the record."""
    sandbox, record = ab.load_fabric_sandbox(fabric_dir)
    for path in (holder_dir, sandbox):
        ab._check_bind_path(path)
    os.makedirs(os.path.join(holder_dir, "apptainer-tmp"))
    argv = holder_argv(unit=unit, cpus=cpus, apptainer=apptainer, fabric_sandbox=sandbox,
                       holder_dir=holder_dir)
    log = open(os.path.join(holder_dir, "holder.log"), "w")
    proc = popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                 start_new_session=True)
    return {"proc": proc, "log": log, "argv": argv, "sandbox": sandbox, "dir": holder_dir,
            "unit": f"{unit}-holder", "fabric_image_dir": os.path.abspath(fabric_dir),
            "fabric_sif_sha256": record.get("sif_sha256"),
            "fabric_tree_sha256": record.get("tree_sha256"), "pid": None}


def wait_holder(holder, timeout=HOLDER_TIMEOUT_S, proc_root="/proc", idmap=None):
    """Wait for the holder's pid, then read its id maps and compare them with the campaign
    fabric's (fakeroot_idmap, P-3): holder["problems"] lists every difference."""
    pid_file, deadline = os.path.join(holder["dir"], "holder.pid"), time.monotonic() + timeout
    proc = holder["proc"]
    while holder["pid"] is None:
        text = (ab._read(pid_file) or "").strip()
        if text.isdigit():
            holder["pid"] = int(text)
        elif proc.poll() is not None:
            raise InNodeError(f"the holder step exited {proc.returncode} before its pid "
                              f"(see {holder['dir']}/holder.log)")
        elif time.monotonic() > deadline:
            raise InNodeError(f"the holder wrote no pid within {timeout}s")
        else:
            time.sleep(0.1)
    holder["idmap_expected"] = idmap or ab.fakeroot_idmap()
    for kind in ("uid", "gid"):
        text = ab._read(os.path.join(proc_root, str(holder["pid"]), f"{kind}_map"))
        holder[f"{kind}_map"] = ab._id_lines(text) if text else None
    holder["problems"] = ab.fabric_namespace_problems(
        {"fabric": {"idmap": holder["idmap_expected"]}}, holder["pid"], proc_root)
    return holder


def _named_steps(name, job, runner=subprocess.run):
    return [sid for sid, n in ab.run_steps(name, job, runner) if n == name]


def stop_holder(holder, job, timeout=STOP_TIMEOUT_S, runner=subprocess.run):
    """scancel the holder step and wait for it; the holder's steps still there (none expected)."""
    for sid in _named_steps(holder["unit"], job, runner):
        runner(["scancel", "--quiet", sid], capture_output=True, text=True)
    deadline = time.monotonic() + timeout
    while (left := _named_steps(holder["unit"], job, runner)) and time.monotonic() < deadline:
        time.sleep(0.5)
    try:
        holder["proc"].wait(timeout=max(1.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        holder["proc"].kill()
    holder["log"].close()
    return left


def step_evidence(unit, job, job_cg, proc, timeout=STEP_TIMEOUT_S, runner=subprocess.run,
                  cgroup_fs=ab.CGROUP_FS):
    """slurm-step, while the measurement runs: its step id, its task cgroup and that cgroup's
    path (_cgroup_path); None values when the step ended or showed no cgroup in time."""
    deadline, error = time.monotonic() + timeout, None
    while time.monotonic() < deadline and proc.poll() is None:
        try:                             # R1R-10: a failed squeue is retried until the deadline
            sids = _named_steps(unit, job, runner)
        except ab.BackendError as exc:
            error, sids = str(exc), []
        for sid in sids:
            cg = ab.step_cgroup(job_cg, sid, cgroup_fs)
            if cg:
                base = cgroup_fs + cg
                return {"measurement_step": sid, "measurement_cgroup": cg,
                        "cgroup_path": _cgroup_path(cg, cgroup_fs),
                        "cpuset_cpus_effective": (ab._read(os.path.join(base,
                                                  "cpuset.cpus.effective")) or "").strip() or None}
        time.sleep(0.2)
    out = {"measurement_step": None, "measurement_cgroup": None, "cgroup_path": [],
           "cpuset_cpus_effective": None}
    if error is not None:
        out["squeue_error"] = error
    return out


def stop_measurement(unit, job, proc, timeout=STOP_TIMEOUT_S, runner=subprocess.run):
    """R1R-10: the measurement step after an exception between its launch and its end: scancel
    it by name (squeue retried until the deadline), terminate and reap its srun; the steps of
    that name still listed (none expected)."""
    deadline, left = time.monotonic() + timeout, None
    while time.monotonic() < deadline:
        try:
            left = _named_steps(unit, job, runner)
        except ab.BackendError:
            time.sleep(0.5)
            continue
        if not left:
            break
        for sid in left:
            runner(["scancel", "--quiet", sid], capture_output=True, text=True)
        time.sleep(0.5)
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=max(1.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return left


def sibling_cpus(cpus, sys_root="/sys"):
    """The SMT siblings of ``cpus`` that are not among them (apptainer_backend._cpu_topology)."""
    out = set()
    for cpu in cpus:
        out |= set(ab._cpu_topology(cpu, sys_root)["siblings"])
    return sorted(out - set(cpus))


def squeue_other_jobs(job, runner=None):
    """The Q12 guard's record: the node's Slurm jobs other than ``job`` (None outside Slurm)."""
    if not job:
        return None
    runner = runner or subprocess.run
    node = os.environ.get("SLURMD_NODENAME") or cr.current_host()
    try:
        r = runner(["squeue", "-h", "-w", node, "-o", "%i"], capture_output=True, text=True,
                   timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"node": node, "jobs": None, "error": f"{type(exc).__name__}: {exc}"}
    if r.returncode != 0:
        return {"node": node, "jobs": None,
                "error": f"squeue exited {r.returncode}: {(r.stderr or '').strip()}"}
    jobs = sorted({line.strip() for line in r.stdout.splitlines() if line.strip()} - {str(job)})
    return {"node": node, "jobs": jobs, "error": None}


def squeue_guard(job, where):
    """OPEN-a (owner, 2026-11-05): the Q12 guard. The node's other Slurm jobs (squeue_other_jobs)
    must be none: another job, or a squeue that fails, raises GateNotPassed (exit 3, no record,
    retry later). Returns the squeue record."""
    others = squeue_other_jobs(job)
    if others is None:
        raise InNodeError("the Q12 guard (squeue -w <node>) needs a Slurm job: run in_node "
                          "inside the allocation (SLURM_JOB_ID)")
    if others["error"] is not None:
        raise GateNotPassed(f"{where}: squeue of the node failed ({others['error']}): the Q12 "
                            "guard cannot be verified; retry later")
    if others["jobs"]:
        raise GateNotPassed(f"{where}: other Slurm jobs are on {others['node']}: "
                            f"{', '.join(others['jobs'])} (Q12 guard); retry later")
    return others


def pre_launch_gate(gate_dir, *, measured, siblings, sampler_cpu, deadline, job,
                    log=lambda text: print(text, file=sys.stderr, flush=True)):
    """Owner decision B: the runner's gate (campaign_runner.gate_until) on ``measured`` plus
    ``siblings``, under this host's window policy, into ``gate_dir`` (its gate.json too). The
    pre_gate document (gate_to_launch_s still None) and the gate's passing monotonic time;
    GateNotPassed when it did not pass."""
    policy = cr.window_policy_for()
    others = squeue_guard(job, "before the gate")          # OPEN-a: no 5-min gate first
    result = cr.gate_until(sorted(set(measured) | set(siblings)), gate_dir,
                           window_policy=policy, deadline=deadline, log=log)
    stored = {k: v for k, v in result.items() if k != "passed_monotonic"}
    stored["squeue_other_jobs"] = others
    with open(os.path.join(gate_dir, "gate.json"), "w") as fh:
        json.dump(stored, fh, indent=1, sort_keys=True)
        fh.write("\n")
    if not result["passed"]:
        raise GateNotPassed(f"the pre-launch gate did not pass: {result['reason']} (evidence in "
                            f"{gate_dir})")
    doc = {"schema": PRE_GATE_SCHEMA, "host": policy["host"],
           "window_policy": result["window_policy"],
           **{k: result[k] for k in ("threshold", "seconds", "subwindow_s", "sample_interval_s",
                                     "max_gap_s", "began_utc", "passed_utc", "waited_s",
                                     "contiguous_s", "shares", "max_share", "deadline_utc")},
           "measured_cpus": sorted(measured), "sibling_cpus": sorted(siblings),
           "sampler_cpu": sampler_cpu,
           "samples_csv": _file_ref(result["samples_csv"]),
           "foreign_processes": _file_ref(result["foreign_processes"]),
           "gate_json": _file_ref(os.path.join(gate_dir, "gate.json")),
           "gate_to_launch_s": None, "squeue_other_jobs": others}
    return doc, result["passed_monotonic"]


def write_gate_archive(gate_dir, out_path, level=9):
    """OPEN-c: ``gate_dir`` packed into ``out_path`` deterministically (entries sorted, each with
    mtime 0, uid/gid 0, no user or group names, mode 0644 or 0755; the gzip header without a
    file name or time, as gzip -n writes it), never over an existing file. Returns its pin
    {file, sha256, bytes, members}."""
    import gzip
    import tarfile
    if os.path.lexists(out_path):
        raise InNodeError(f"{out_path} exists: one gate archive per label")
    base = os.path.dirname(os.path.abspath(gate_dir))
    paths = [gate_dir]
    for dirpath, dirnames, filenames in os.walk(gate_dir):
        dirnames.sort()
        paths += [os.path.join(dirpath, n) for n in dirnames + filenames]
    paths = sorted(set(paths), key=lambda p: os.path.relpath(p, base))
    tmp = out_path + ".tmp"
    with open(tmp, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0,
                           compresslevel=level) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for path in paths:
                    info = tar.gettarinfo(path, arcname=os.path.relpath(path, base))
                    if not (info.isfile() or info.isdir()):
                        raise InNodeError(f"{path}: not a regular file or directory")
                    info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, "", ""
                    info.mode = 0o755 if info.isdir() else 0o644
                    info.pax_headers = {}
                    if info.isfile():
                        with open(path, "rb") as fh:
                            tar.addfile(info, fh)
                    else:
                        tar.addfile(info)
    os.replace(tmp, out_path)
    return {"file": os.path.basename(out_path), "sha256": _sha256(out_path),
            "bytes": os.path.getsize(out_path), "members": len(paths)}


def gate_archive_problems(doc, record_dir):
    """OPEN-c: why a timed record's gate archive does not back it (empty when it does): pinned
    (file, 64-hex sha256, bytes within GATE_ARCHIVE_MAX_BYTES) and, when ``record_dir`` is given,
    present there with that sha256 (beside the in-node record)."""
    pin = doc.get("gate_evidence")
    if not isinstance(pin, dict) or not pin.get("file") or not _hex64(pin.get("sha256")):
        return ["no pinned gate evidence archive (gate_evidence)"]
    out = []
    size = pin.get("bytes")
    if not isinstance(size, int) or size > GATE_ARCHIVE_MAX_BYTES:
        out.append(f"the gate evidence archive is {size!r} bytes, above "
                   f"{GATE_ARCHIVE_MAX_BYTES} (the pull's file cap)")
    if record_dir is not None:
        path = os.path.join(str(record_dir), os.path.basename(pin["file"]))
        if not os.path.isfile(path):
            out.append(f"the gate evidence archive {pin['file']} is not beside the in-node "
                       f"record ({record_dir})")
        elif _sha256(path) != pin["sha256"]:
            out.append(f"the gate evidence archive {path} is not the pinned one (sha256)")
    return out


class RunSampler(threading.Thread):
    """B2 (owner decision B): one-second /proc/stat samples of the gated cpus and the foreign
    threads on them while the measurement runs, record-only (never an abort), from in_node's own
    cpu. ``own`` (the measurement's cgroup marker) may be set while it runs (slurm-step: the
    step's cgroup, once known)."""

    def __init__(self, cpus, out_dir, *, measured, siblings, sampler_cpu, own=None,
                 proc_root="/proc", clock=time.monotonic, sleep=time.sleep, job=None,
                 squeue=None):
        super().__init__(daemon=True)
        self.cpus, self.out_dir, self.proc_root = sorted(cpus), out_dir, proc_root
        self.measured, self.siblings, self.sampler_cpu = sorted(measured), sorted(siblings), \
            sampler_cpu
        self.own, self.clock, self.pause = own, clock, sleep
        self.halt = threading.Event()
        self.samples_path = os.path.join(out_dir, "run-samples.csv")
        self.foreign_path = os.path.join(out_dir, "run-foreign-processes.jsonl")
        self.summary = None
        # OPEN-a: the node's other Slurm jobs while the measurement runs (record-only)
        self.job, self.squeue = job, squeue or squeue_other_jobs
        self.other_jobs, self.squeue_polls, self.squeue_errors = {}, 0, []

    def run(self):
        busy, wall, attributed = {}, {}, {}
        n, max_gap, error, prev, t_prev = 0, 0.0, None, None, None
        t0 = self.clock()
        next_poll = t0
        try:
            evidence = cr.Evidence(self.cpus, self.proc_root, self.own)
            with open(self.samples_path, "w") as fh, open(self.foreign_path, "w") as ev:
                fh.write("t_s,utc,cpu,busy_minus_interrupt_jiffies,wall_jiffies\n")
                while True:
                    t = self.clock()
                    stamp = cr.utc_text(datetime.datetime.now(datetime.timezone.utc))
                    rows = cr.read_proc_stat(self.cpus, self.proc_root)
                    if prev is not None:
                        max_gap = max(max_gap, t - t_prev)
                        for c in self.cpus:
                            d = cr.foreign_delta(prev[c], rows[c])
                            if d is not None:
                                busy[c] = busy.get(c, 0) + d[0]
                                wall[c] = wall.get(c, 0) + d[1]
                            fh.write(f"{t - t0:.3f},{stamp},{c},"
                                     + (f"{d[0]},{d[1]}" if d else ",") + "\n")
                        n += 1
                    prev, t_prev = rows, t
                    evidence.own_marker = self.own
                    for row in evidence.scan(stamp):
                        attributed[row["cpu"]] = attributed.get(row["cpu"], 0) + row["jiffies"]
                        ev.write(json.dumps(row, sort_keys=True) + "\n")
                    fh.flush()
                    ev.flush()
                    if self.job and (t >= next_poll or self.halt.is_set()):
                        self._poll(stamp)
                        next_poll = t + SQUEUE_POLL_S
                    if self.halt.is_set():
                        break
                    self.halt.wait(max(0.0, cr.SAMPLE_INTERVAL_S - (self.clock() - t)))
        except Exception as exc:          # record-only: the measurement is never affected
            error = f"{type(exc).__name__}: {exc}"
        self.summary = {
            "schema": RUN_SAMPLING_SCHEMA, "record_only": True, "cpus": self.cpus,
            "measured_cpus": self.measured, "sibling_cpus": self.siblings,
            "sampler_cpu": self.sampler_cpu, "sample_interval_s": cr.SAMPLE_INTERVAL_S,
            "samples": n, "max_gap_s": round(max_gap, 3), "own_marker": self.own,
            "busy_share": {str(c): (busy[c] / wall[c] if wall.get(c) else None)
                           for c in self.cpus},
            "attributed_foreign_jiffies": {str(c): v for c, v in sorted(attributed.items())},
            "samples_csv": _file_ref(self.samples_path),
            "foreign_processes": _file_ref(self.foreign_path), "error": error,
            "other_slurm_jobs": {"poll_interval_s": SQUEUE_POLL_S, "polls": self.squeue_polls,
                                 "jobs": dict(sorted(self.other_jobs.items())),
                                 "errors": self.squeue_errors[:20],
                                 "checked": bool(self.job)}}

    def _poll(self, stamp):
        """OPEN-a: one squeue of the node; every other job seen, with the first time seen."""
        try:
            got = self.squeue(self.job)
        except Exception as exc:          # record-only
            got = {"jobs": None, "error": f"{type(exc).__name__}: {exc}"}
        self.squeue_polls += 1
        if not got or got.get("error"):
            self.squeue_errors.append({"utc": stamp, "error": (got or {}).get("error")})
            return
        for jid in got.get("jobs") or []:
            self.other_jobs.setdefault(jid, stamp)

    def finish(self):
        self.halt.set()
        self.join()
        return self.summary


def _stamp(now):
    return now.strftime("%Y%m%dT%H%M%SZ")


def _times(now):
    from zoneinfo import ZoneInfo
    return {"utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "local": now.astimezone(ZoneInfo(LOCAL_TZ)).strftime("%Y-%m-%d %H:%M:%S %Z")}


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def run(args):
    if not args.argv:
        raise InNodeError("no measurement command after --")
    if args.untimed and untimed_problem(args.argv) is not None:
        raise InNodeError(untimed_problem(args.argv))
    cpus = ab.parse_cpu_list(args.cpus)
    if not cpus:
        raise InNodeError("--cpus names no cpu")
    policy = cr.window_policy_for()      # OPEN-b (owner, 2026-11-05): cluster-l40 only
    if policy["windows"]:
        raise InNodeError(f"{policy['host']} applies the MANDATE §6 windows "
                          f"({policy['name']}): in_node runs only on a host without them "
                          "(the campaign is cluster-l40 only)")
    if args.gate_deadline_utc:
        try:
            datetime.datetime.strptime(args.gate_deadline_utc, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            raise InNodeError(f"--gate-deadline-utc {args.gate_deadline_utc!r} is not "
                              "YYYY-MM-DDTHH:MM:SSZ")
        if args.untimed:
            raise InNodeError("--gate-deadline-utc: an untimed command is not gated")
    step_mode = args.isolation == "slurm-step"
    job = job_cg = None
    if not args.untimed and not (os.environ.get("SLURM_JOB_ID") or "").isdigit():
        raise InNodeError("the Q12 guard (squeue -w <node>) needs a Slurm job: run in_node "
                          "inside the allocation (SLURM_JOB_ID)")
    if step_mode:
        if not args.fabric_image:
            raise InNodeError("--isolation slurm-step needs --fabric-image (the fabric image "
                              "directory of the fakeroot holder)")
        job, job_cg = ab._slurm_job(), ab.job_cgroup()
    elif args.fabric_image:
        raise InNodeError("--fabric-image applies to --isolation slurm-step only")
    os.makedirs(args.record_dir, exist_ok=True)
    start = datetime.datetime.now(datetime.timezone.utc)
    label = args.label or _stamp(start)
    record_path = os.path.join(args.record_dir, f"in-node-{label}.json")
    if os.path.exists(record_path):
        raise InNodeError(f"{record_path} exists: one record per label")
    # owner Q4 (FIX-LIST W): the measured command's warm-up evidence, one file per label
    warmup_path = os.path.join(os.path.abspath(args.record_dir), f"warmup-{label}.jsonl")
    if os.path.lexists(warmup_path):
        raise InNodeError(f"{warmup_path} exists: one warm-up evidence file per label")
    # owner decision B: the pre-launch gate's cpus and directory (timed commands only)
    siblings, gate_dir = [], None
    if not args.untimed:
        if step_mode:                    # slurm-step: the SMT siblings are gated too
            siblings = sibling_cpus(cpus)
            if not siblings:
                raise InNodeError(f"slurm-step: no SMT sibling of cpus {cpus} could be read "
                                  "(the gate covers the siblings)")
        if cr.WATCHER_CPU in set(cpus) | set(siblings):
            raise InNodeError(f"the gate's sampler cpu {cr.WATCHER_CPU} "
                              f"(campaign_runner.WATCHER_CPU) is a gated cpu: choose other cpus")
        gate_dir = os.path.join(os.path.abspath(args.record_dir), f"gate-{label}")
        if os.path.lexists(gate_dir):
            raise InNodeError(f"{gate_dir} exists: one gate directory per label")
    before = git_state()
    if before["porcelain"].strip():
        raise InNodeError(f"the checkout is not clean:\n{before['porcelain']}")
    # an alias (host, vdf-server-tb) is a symlink to its software key's directory
    key = os.path.basename(os.path.realpath(os.path.join(args.images_dir, args.image_key)))
    image = ab.load_image(args.images_dir, key)
    if not args.no_verify:
        verified = subprocess.run(["numactl", "--membind=0", sys.executable,
                                   os.path.join(SEED_LIB, "apptainer_backend.py"),
                                   "image-verify", "--images-dir", args.images_dir, "--key",
                                   key, "--evict"], capture_output=True, text=True)
        if verified.returncode != 0 or verified.stdout.strip() != image["tree_sha256"]:
            raise InNodeError(f"the image of key {key} is not the one built: "
                              f"{verified.stdout.strip()} {verified.stderr.strip()}")
    for source in args.bind:
        if not os.path.isabs(source) or not os.path.exists(source):
            raise InNodeError(f"--bind {source}: not an existing absolute path")
    tmp = os.environ.get("TMPDIR") or "/tmp"
    shim_dir = os.path.join(tmp, f"in-node-{label}-{os.getpid()}", "shim")
    write_shim(shim_dir, before)
    affinity = _get_affinity()
    try:                                 # R1-9: the temporary directory goes on every path
        return _measure(args, cpus=cpus, step_mode=step_mode, job=job, job_cg=job_cg,
                        start=start, label=label, record_path=record_path,
                        warmup_path=warmup_path, before=before, key=key, image=image,
                        shim_dir=shim_dir, siblings=siblings, gate_dir=gate_dir)
    finally:
        shutil.rmtree(os.path.dirname(shim_dir), ignore_errors=True)
        try:
            _set_affinity(affinity)      # owner decision B: in_node ran on WATCHER_CPU
        except OSError:
            pass


def _slurm_job_id(job):
    return job or os.environ.get("SLURM_JOB_ID") or None


def _gate(args, gate_dir, *, cpus, siblings, job):
    """Owner decision B: pin in_node to WATCHER_CPU, then the pre-launch gate (pre_launch_gate);
    (pre_gate, passing monotonic time), or (None, None) for an untimed command."""
    if gate_dir is None:
        return None, None
    job = _slurm_job_id(job)
    try:
        _set_affinity({cr.WATCHER_CPU})
    except OSError as exc:
        raise InNodeError(f"cannot pin in_node to the sampler cpu {cr.WATCHER_CPU}: {exc}")
    own = sorted(_get_affinity())
    sampler = own[0] if len(own) == 1 else None
    if sampler != cr.WATCHER_CPU:
        raise InNodeError(f"in_node runs on {own}, not the sampler cpu {cr.WATCHER_CPU}")
    os.makedirs(gate_dir)
    deadline = None
    if args.gate_deadline_utc:
        deadline = datetime.datetime.strptime(args.gate_deadline_utc, "%Y-%m-%dT%H:%M:%SZ") \
            .replace(tzinfo=datetime.timezone.utc)
    return pre_launch_gate(gate_dir, measured=cpus, siblings=siblings, sampler_cpu=sampler,
                           deadline=deadline, job=job)


def _launch_guard(pre_gate, job):
    """OPEN-a: the Q12 guard again at the launch (stored as pre_gate.squeue_at_launch)."""
    if pre_gate is not None:
        pre_gate["squeue_at_launch"] = squeue_guard(_slurm_job_id(job), "at the launch")


def _start_sampler(pre_gate, gate_dir, own, job=None):
    """B2: the record-only run sampling of the gated cpus (None for an untimed command)."""
    if pre_gate is None:
        return None
    sampler = RunSampler(set(pre_gate["measured_cpus"]) | set(pre_gate["sibling_cpus"]),
                         gate_dir, measured=pre_gate["measured_cpus"],
                         siblings=pre_gate["sibling_cpus"], sampler_cpu=pre_gate["sampler_cpu"],
                         own=own, job=_slurm_job_id(job))
    sampler.start()
    return sampler


def _measure(args, *, cpus, step_mode, job, job_cg, start, label, record_path, warmup_path,
             before, key, image, shim_dir, siblings=(), gate_dir=None):
    """run() once the shim exists: the gate, the measurement, the record and the refusals."""
    unit = f"in-node-{label}-{os.getpid()}"
    apptainer, cpu_text = ab._apptainer(), ",".join(map(str, cpus))
    # fix round 2 (R1R-1): the host's cpufreq identity, which cores_vs_time checks inside
    env = {steady_warmup.ENV: warmup_path,
           in_node_env.ENV: os.path.abspath(record_path),     # owner decision D
           seed_arms.HOST_CPUFREQ_ENV: seed_arms.host_cpufreq_text(
               seed_arms.host_cpufreq_identity())}
    if not step_mode:                    # the default chain, with the warm-up's variable
        argv = launch_argv(unit=unit, cpus=cpu_text, apptainer=apptainer,
                           sandbox=image["sandbox"], shim_dir=shim_dir, binds=args.bind,
                           argv=args.argv, env=env)
        pre_gate, passed_at = _gate(args, gate_dir, cpus=cpus, siblings=siblings, job=job)
        _launch_guard(pre_gate, job)
        env_start = ab.host_env(linger=ab.linger_state(), cpus=cpus)
        sampler = _start_sampler(pre_gate, gate_dir, unit, job)
        try:
            t0 = time.monotonic()
            if pre_gate is not None:
                pre_gate["gate_to_launch_s"] = t0 - passed_at
            code = subprocess.run(argv).returncode
            elapsed = time.monotonic() - t0
        finally:
            run_sampling = sampler.finish() if sampler is not None else None
        env_end = ab.host_env(linger=ab.linger_state(), cpus=cpus)
        isolation = None
    else:
        holder_dir = os.path.join(os.path.dirname(shim_dir), "holder")
        holder, left, sampler, run_sampling = None, [], None, None
        try:
            holder = launch_holder(unit=unit, cpus=cpu_text, apptainer=apptainer,
                                   fabric_dir=args.fabric_image, holder_dir=holder_dir)
            wait_holder(holder)
            if holder["problems"]:
                raise InNodeError("the holder's user namespace: " + "; ".join(holder["problems"]))
            argv = launch_argv(unit=unit, cpus=cpu_text, apptainer=apptainer,
                               sandbox=image["sandbox"], shim_dir=shim_dir, binds=args.bind,
                               argv=args.argv, isolation="slurm-step", holder_pid=holder["pid"],
                               env=env)
            pre_gate, passed_at = _gate(args, gate_dir, cpus=cpus, siblings=siblings, job=job)
            _launch_guard(pre_gate, job)
            env_start = ab.host_env(linger=ab.linger_state(), cpus=cpus)
            sampler = _start_sampler(pre_gate, gate_dir, None, job)
            t0 = time.monotonic()
            if pre_gate is not None:
                pre_gate["gate_to_launch_s"] = t0 - passed_at
            proc = subprocess.Popen(argv)
            try:
                evidence = step_evidence(unit, job, job_cg, proc)
                if sampler is not None and evidence.get("measurement_cgroup"):
                    sampler.own = evidence["measurement_cgroup"].rsplit("/user/", 1)[0] + "/"
                code = proc.wait()
            except BaseException:
                # R1R-10: never leave the measurement step running unrecorded
                stop_measurement(unit, job, proc)
                raise
            elapsed = time.monotonic() - t0
            run_sampling = sampler.finish() if sampler is not None else None
            sampler = None
            env_end = ab.host_env(linger=ab.linger_state(), cpus=cpus)
        finally:
            if sampler is not None:
                sampler.finish()
            if holder is not None:
                left = stop_holder(holder, job)
            leftovers = ab.remove_tree(holder_dir, apptainer, holder and holder["sandbox"])
        if left or leftovers:
            raise InNodeError(f"the holder was not cleaned up: steps {left}, {leftovers}")
        isolation = {"systemd_run_used": False, "slurm_job_id": job, "job_cgroup": job_cg,
                     **evidence,
                     "holder": {k: holder[k] for k in (
                         "unit", "pid", "argv", "uid_map", "gid_map", "idmap_expected",
                         "problems", "fabric_image_dir", "fabric_sif_sha256",
                         "fabric_tree_sha256")}}
    after = git_state()
    end = datetime.datetime.now(datetime.timezone.utc)
    changed = [k for k in before if before[k] != after[k]]
    doc = {"schema": SCHEMA, "label": label, "start": _times(start), "end": _times(end),
           "elapsed_s": elapsed, "exit_code": code, "cpus": cpus, "argv": args.argv,
           "launch_chain": argv, "git_before": before, "git_after": after,
           "git_changed": changed, "clean": not before["porcelain"].strip(),
           "image": {"alias": args.image_key, "software_key": key, "sandbox": image["sandbox"],
                     "sif_sha256": image.get("sif_sha256"),
                     "tree_sha256": image["tree_sha256"],
                     "verified": not args.no_verify, "versions": image.get("versions")},
           "binds": [{"path": b, "sha256": _sha256(b) if os.path.isfile(b) else None}
                     for b in args.bind],
           "host_env_start": env_start, "host_env_end": env_end,
           "governor_or_boost_changed": bool(host_changes(env_start, env_end)),
           "steady_warmup": warmup_evidence(warmup_path), "untimed": bool(args.untimed)}
    if pre_gate is not None:             # owner decision B, B2
        doc["pre_gate"] = pre_gate
        doc["run_sampling"] = run_sampling
        jobs = ((run_sampling or {}).get("other_slurm_jobs") or {}).get("jobs")
        doc["flags"] = [OTHER_JOBS_FLAG] if jobs else []          # OPEN-a: flag, no abort
        doc["gate_evidence"] = write_gate_archive(               # OPEN-c
            gate_dir, os.path.join(os.path.dirname(gate_dir), f"gate-{label}.tar.gz"))
    if isolation is not None:            # owner decision B4: stated, with its evidence
        doc["isolation_mode"] = "slurm-step"
        doc["isolation"] = isolation
        isolation["problems"] = isolation_problems(doc)
    refusals = run_refusals(doc)
    doc["refusals"] = refusals
    doc["wrapper_exit_code"] = wrapper = 1 if refusals else code
    tmp_path = record_path + ".tmp"
    with open(tmp_path, "w") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp_path, record_path)
    print(f"[in-node] {label}: exit {code} in {elapsed:.1f} s; record {record_path}",
          file=sys.stderr)
    for refusal in refusals:
        print(f"[in-node] FAIL: {refusal}", file=sys.stderr)
    return wrapper


def main(argv=None):
    p = argparse.ArgumentParser(description="Run a measurement inside a campaign image with "
                                            "host-side provenance.")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("run")
    s.add_argument("--image-key", required=True, help="a software key or alias of the images "
                                                      "directory (host, vdf-server-tb)")
    s.add_argument("--cpus", required=True)
    s.add_argument("--record-dir", required=True)
    s.add_argument("--label")
    s.add_argument("--untimed", action="store_true",
                   help="an untimed command of UNTIMED_TOOLS (fix round 2): no steady warm-up "
                        "evidence demanded; the record says untimed and no timed reader "
                        "accepts it")
    s.add_argument("--bind", action="append", default=[],
                   help="an absolute host path bound read-only at the same path")
    s.add_argument("--images-dir", default=os.environ.get("APPTAINER_IMAGES", DEFAULT_IMAGES))
    s.add_argument("--isolation", choices=ab.ISOLATION_MODES, default=ISOLATION_DEFAULT,
                   help="systemd-scope (the default chain) or slurm-step (owner decision B4: "
                        "inside a Slurm allocation, with --fabric-image)")
    s.add_argument("--fabric-image", help="slurm-step: the fabric image directory (sandbox/ and "
                                          "fabric-sandbox.json) whose fakeroot holder gives the "
                                          "user namespace")
    s.add_argument("--no-verify", action="store_true",
                   help="skip the image's tree digest (tests only)")
    s.add_argument("--gate-deadline-utc",
                   help="YYYY-MM-DDTHH:MM:SSZ: the pre-launch gate fails (exit 3, no record) "
                        "when it cannot pass by then")
    s.add_argument("argv", nargs=argparse.REMAINDER)
    args = p.parse_args(argv)
    if args.argv[:1] == ["--"]:
        args.argv = args.argv[1:]
    previous = signal.signal(signal.SIGTERM, _on_sigterm)   # R1R-10: the cleanup runs
    try:
        return run(args)
    except GateNotPassed as exc:
        print(f"FATAL: in_node: {exc}", file=sys.stderr)
        return EXIT_GATE
    except (InNodeError, ab.BackendError, OSError, ValueError, cr.RunnerError) as exc:
        print(f"FATAL: in_node: {exc}", file=sys.stderr)
        return 1
    except Terminated:
        print("FATAL: in_node: SIGTERM: the measurement and the holder were stopped and the "
              "temporary directory removed", file=sys.stderr)
        return 128 + signal.SIGTERM
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    sys.exit(main())
