#!/usr/bin/env python3
"""C1 (W6, A25-19): per-challenge time to solution against pinned cores, at every T level, on the
real solver paths. The driver over cores_vs_time_cells.json.

The grid (PLAN W6 and D10; the owner's decision of 2026-10-27, which replaces override 8):

* The VDF T-series of every evaluator (vdf_evaluators.py) on the first worker cpu. Its slopes give
  c_ref (the fastest c_ref candidate's: one gmpy2.powmod by default) and c_client (the
  library's, the clients' evaluator). c_ref gives the levels L1-L3
  (experiments/seed/lib/seed_arms.derive_t_levels; override 5).
* L0 (T = 5000). VDF: every evaluator, one --vdf-cpuset run per k > 1 against the one-core cell,
  n = 20. PoW: both arms, real solves at every k, n = 1,500.
* L1-L3. VDF: the library and one powmod, k in {1, max k}, n = 5. PoW: both arms, rate windows at
  every k (each a real solve at W = T, ended by its deadline: at least 30 s per k), and real
  solves at L1 only (n = 30, k in {1, 4, 16}) to check the rate-derived mean.
* The L2 equal-time point (PLAN W4; B1's gate): the library eval at T_L2 on the first worker cpu,
  n = 20, beside the PoW k = 1 rate windows at W = T_L2, whose worker runs on that same cpu.

Every PoW run has its dispatcher on --dispatcher-cpu, a core of its own (A2 condition 5).

Each cell group is one run of calibrate_pow_vs_vdf.py in a subprocess, under <out-dir>/runs/.
The tool refuses to fork from a threaded process, and this process runs the sampler thread.
A 1-s sampler, pinned to the dispatcher cpu, writes every used cpu's scaling_cur_freq and
/proc/cpuinfo MHz to <run-id>_frequency.csv. <run-id>_manifest.json records the commands, their
exit codes, the c values, the levels, the projected time and the host.
cores_vs_time_report.py then writes the report, the figure inputs and the T-level record.
Nothing is ever overwritten.

A laptop smoke (C1 contract) is a cells file with k <= 4, small n, L0 and one small T (a
``t_override``), run with --label "laptop estimate". An overridden level is not derived, so its
record fails B1's gate by construction.

Owner Q4 (FIX-LIST W): with SEED_STEADY_WARMUP set (in_node.py sets it), every used cpu (the
grid's and the dispatcher's) is warmed to a steady frequency before the first run, and each
calibrate_pow_vs_vdf.py run (it inherits the variable) warms its own cpus again before its
first timed sample; without it, nothing.

This is measurement tooling only: it never writes under docs/, never touches
data/vdf_params.txt and never changes src/.
"""

import argparse
import csv
import dataclasses
import hashlib
import json
import math
import os
import pathlib
import subprocess
import sys
import threading
import time


def _find_repo_root(start):
    """Walk up from ``start`` to the directory that holds both ``src/`` and ``.git``."""
    here = pathlib.Path(start).resolve()
    for candidate in (here, *here.parents):
        if (candidate / "src").is_dir() and (candidate / ".git").exists():
            return candidate
    raise RuntimeError(f"repository root (src/ and .git) not found above {start}")


_REPO_ROOT = _find_repo_root(__file__)
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
_HERE = pathlib.Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import calibrate_pow_vs_vdf as cal  # noqa: E402  (the sibling tool every cell runs)
import cores_vs_time_report as report  # noqa: E402  (the sibling report)
import vdf_evaluators  # noqa: E402
from src.pow.backends import ArchiveWriteRefused, refuse_archive_write  # noqa: E402
if str(_REPO_ROOT / "experiments" / "seed" / "lib") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "experiments" / "seed" / "lib"))
import cpu_topology  # noqa: E402
import seed_arms  # noqa: E402
if str(_REPO_ROOT / "experiments" / "seed" / "calibration") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "experiments" / "seed" / "calibration"))
import steady_warmup  # noqa: E402  (owner Q4: the warm-up before the first timed sample)
import in_node_env  # noqa: E402  (owner decision D: the in-node record path)

TOOL = _HERE / "calibrate_pow_vs_vdf.py"
CELLS_FILE = _HERE / "cores_vs_time_cells.json"
CELLS_SCHEMA, CELLS_SCHEMA_VERSION = "cores-vs-time-cells", 1
MANIFEST_SCHEMA, MANIFEST_SCHEMA_VERSION = "cores-vs-time-manifest", 1
POW_ARMS = ("hashcash", "equix")
STAGES = ("t-series", "vdf-L0", "pow-L0", "vdf-high", "pow-rate", "equal-time", "pow-validation")
FREQ_FIELDS = ("tick", "utc", "monotonic_s", "stage", "cpu", "scaling_cur_freq_khz",
               "cpuinfo_mhz")
DEFAULT_SOLVE_DEADLINE_S = 120.0    # the tool's default --solve-deadline-s

# The time model of estimate_seconds, laptop values (PLAN 3.4 and 3.8): the l derivation of a
# proof (hash-to-prime, library 24.6 ms), the library's verification of each sample (30.8 ms),
# one tool run's start (imports, pinning, record, pools), the L0 PoW time to solution
# a + w / k (45.7 / 25.4 / 16.8 ms at k = 1 / 2 / 4) and the high-T work-rate ratio 0.97 k.
PROOF_FIXED_S = {"library": 0.032, "gmpy2": 0.025}
VERIFY_S = 0.031
TOOL_START_S = 2.0
POW_L0_S = {"overhead": 0.005, "work": 0.043}
POW_HIGH_EFFICIENCY = 0.97


class CellsError(ValueError):
    """A cells file, a level or a host the driver refuses."""


# --- the cells file ----------------------------------------------------------------------------

def _no_duplicate_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise CellsError(f"duplicate key {key!r}")
        seen[key] = value
    return seen


def _ints(value, what, *, with_one=False):
    if not isinstance(value, list) or not value or any(type(v) is not int or v < 1 for v in value) \
            or len(set(value)) != len(value):
        raise CellsError(f"{what} must be distinct positive integers, got {value!r}")
    if with_one and 1 not in value:
        raise CellsError(f"{what} must include k = 1 (every ratio is against it), got {value!r}")
    return value


def _count(block, key, where, low=0):
    value = block.get(key)
    if type(value) is not int or value < low:
        raise CellsError(f"{where}.{key} must be an integer >= {low}, got {value!r}")


def _positive(block, key, where):
    value = block.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0 \
            or not math.isfinite(value):
        raise CellsError(f"{where}.{key} must be a positive number, got {value!r}")


def _evaluators(value, where):
    if not isinstance(value, list) or not value \
            or any(e not in vdf_evaluators.EVALUATOR_NAMES for e in value) \
            or len(set(value)) != len(value):
        raise CellsError(f"{where} must be distinct names of {vdf_evaluators.EVALUATOR_NAMES}, "
                         f"got {value!r}")
    return value


def load_cells(path):
    """The cells file at ``path``, checked; CellsError names the first problem."""
    try:
        cells = json.loads(pathlib.Path(path).read_text(), object_pairs_hook=_no_duplicate_keys)
    except (OSError, ValueError) as exc:
        raise CellsError(f"cannot read the cells file {path}: {exc}") from None
    if not isinstance(cells, dict) or (cells.get("schema"), cells.get("schema_version")) != (
            CELLS_SCHEMA, CELLS_SCHEMA_VERSION):
        raise CellsError(f"{path} is not {CELLS_SCHEMA} schema_version {CELLS_SCHEMA_VERSION}")
    if type(cells.get("seed")) is not int:
        raise CellsError("seed must be an integer")
    _ints(cells.get("k_grid"), "k_grid", with_one=True)
    levels = cells.get("levels")
    if not isinstance(levels, list) or not levels or levels[0] != "L0" \
            or levels != [lv for lv in seed_arms.T_LEVELS if lv in levels]:
        raise CellsError(f"levels must be L0 and then some of L1-L3 in order, got {levels!r}")
    high = levels[1:]
    if not isinstance(cells.get("t_override") or {}, dict):
        raise CellsError("t_override must map levels to T")
    candidates = _evaluators(cells.get("c_ref_candidates"), "c_ref_candidates")
    if cells.get("c_client_evaluator") != "library":
        raise CellsError("c_client_evaluator must be library, the clients' evaluator")
    series = cells.get("t_series") or {}
    used = set(_evaluators(series.get("evaluators"), "t_series.evaluators"))
    t_values = series.get("t_values")
    _ints(t_values, "t_series.t_values")
    if len(t_values) < 2:
        raise CellsError("t_series.t_values needs two T at least (the slope is c)")
    _count(series, "n", "t_series", 1)
    _count(series, "warmup", "t_series")
    vdf = cells.get("vdf") or {}
    for key in ("L0", "high"):
        block = vdf.get(key) or {}
        needed = set(_evaluators(block.get("evaluators"), f"vdf.{key}.evaluators"))
        _ints(block.get("k"), f"vdf.{key}.k", with_one=True)
        _count(block, "n", f"vdf.{key}", 1)
        _count(block, "warmup", f"vdf.{key}")
        if not needed <= used:
            raise CellsError(f"vdf.{key} evaluators {sorted(needed - used)} lack a T-series")
    if not set(candidates) | {"library"} <= used:
        raise CellsError("the T-series must measure every c_ref candidate and the library")
    eq = cells.get("equal_time") or {}
    if (eq.get("level"), eq.get("evaluator"), eq.get("pow_k")) != (
            seed_arms.EQUAL_TIME_LEVEL, "library", 1):
        raise CellsError(f"equal_time must be the {seed_arms.EQUAL_TIME_LEVEL} library eval "
                         "against the PoW k = 1 cell (PLAN W4, B1's gate)")
    _count(eq, "n", "equal_time", 1)
    _count(eq, "warmup", "equal_time")
    pow_cells = cells.get("pow") or {}
    arms = pow_cells.get("arms")
    if not isinstance(arms, list) or not arms or any(a not in POW_ARMS for a in arms) \
            or len(set(arms)) != len(arms):
        raise CellsError(f"pow.arms must be distinct arms of {POW_ARMS}, got {arms!r}")
    block = pow_cells.get("L0") or {}
    _ints(block.get("k"), "pow.L0.k", with_one=True)
    _count(block, "n", "pow.L0", 1)
    _count(block, "warmup", "pow.L0")
    for key in ("rate", "validation"):
        block = pow_cells.get(key) or {}
        if not isinstance(block.get("levels"), list) or not set(block["levels"]) <= set(high):
            raise CellsError(f"pow.{key}.levels must be some of the cells' levels above L0")
        _ints(block.get("k"), f"pow.{key}.k", with_one=True)
        _count(block, "warmup", f"pow.{key}")
    rate, val = pow_cells["rate"], pow_cells["validation"]
    _positive(rate, "window_s", "pow.rate")
    _count(rate, "windows", "pow.rate", 1)
    _positive(rate, "min_total_s", "pow.rate")
    _count(val, "n", "pow.validation", 2)
    _positive(val, "deadline_factor", "pow.validation")
    if eq["level"] in levels and eq["level"] not in rate["levels"]:
        raise CellsError("the equal-time level needs PoW rate windows at it")
    if not set(val["levels"]) <= set(rate["levels"]):
        raise CellsError("every validation level needs rate windows (the consistency check)")
    if cells.get("time_estimate") is not None and not isinstance(cells["time_estimate"], dict):
        raise CellsError("time_estimate must be an object")
    return cells


def restrict_ks(ks, k_max):
    """A k list on a host of k_max cores: the k <= k_max, and k_max itself when a larger k was
    dropped (so "k in {1, max k}" stays one and the largest)."""
    if k_max is None:
        return sorted(ks)
    kept = {k for k in ks if k <= k_max}
    if any(k > k_max for k in ks):
        kept.add(k_max)
    return sorted(kept)


def c_decimal(value):
    """A per-squaring time as the plain decimal string the record and derive_t_levels read."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not value > 0 \
            or not math.isfinite(value):
        raise CellsError(f"a per-squaring time must be a positive number, got {value!r}")
    return report.decimal_string(value)


def derive_levels(c_ref_decimal, t_override=None):
    """({level: T}, [overridden levels]): seed_arms.derive_t_levels of c_ref, then the cells'
    t_override (a smoke's small T) in place of a derived level above L0."""
    try:
        levels = seed_arms.derive_t_levels({"c_ref_s_per_squaring": c_ref_decimal})
    except seed_arms.ArmConfigError as exc:
        raise CellsError(str(exc)) from None
    overridden = []
    for name, t in sorted((t_override or {}).items()):
        if name not in seed_arms.T_LEVELS[1:]:
            raise CellsError(f"t_override: {name!r} is not one of {seed_arms.T_LEVELS[1:]}")
        if type(t) is not int or not 1 <= t <= seed_arms.MAX_BASE_T:
            raise CellsError(f"t_override: {name} = {t!r} is not a T in "
                             f"[1, {seed_arms.MAX_BASE_T}]")
        levels[name] = t
        overridden.append(name)
    return levels, overridden


# --- the plan ----------------------------------------------------------------------------------

@dataclasses.dataclass
class RunContext:
    cpus: list               # the worker and VDF cpus, lowest first: k runs on the k lowest
    dispatcher_cpu: int      # every PoW dispatcher's, this process's sampler's
    k_max: object            # None, or the largest k this host gives
    out_dir: str             # the tool runs' directory
    run_id: str
    params_file: str
    topology_root: str
    records: dict            # arm -> its calibration record
    library: object          # libequix, or None for the resolution policy of src.pow
    allow_busy: bool
    allow_test_calibration: bool


@dataclasses.dataclass
class Run:
    stage: str
    name: str                # the tool's run id
    argv: list               # the tool's arguments
    meta: dict


def _grid_cpus(cells, ctx):
    k_top = max(restrict_ks(cells["k_grid"], ctx.k_max))
    if len(ctx.cpus) < k_top:
        raise CellsError(f"--cpus {cpu_topology.cpulist(ctx.cpus)} has {len(ctx.cpus)} cpus; "
                         f"k = {k_top} needs {k_top}")
    return ctx.cpus[:k_top]


def _common(cells, ctx, name):
    return (["--out-dir", ctx.out_dir, "--run-id", name, "--params-file", ctx.params_file,
             "--topology-root", ctx.topology_root, "--seed", str(cells["seed"]), "--fresh-inputs"]
            + (["--allow-busy"] if ctx.allow_busy else []))


def _vdf_run(cells, ctx, stage, name, evaluator, cell_args, n, warmup, meta):
    argv = [*cell_args, "--core", str(ctx.cpus[0]), "--n", str(n), "--warmup", str(warmup),
            "--vdf-evaluator", evaluator, *_common(cells, ctx, name)]
    return Run(stage, name, argv, {"evaluator": evaluator, **meta})


def _pow_run(cells, ctx, stage, name, arm, ks, levels_of_w, n, warmup, deadline_s=None):
    argv = ["--arm", arm, "--calibration-file", ctx.records[arm], "--workers",
            ",".join(map(str, ks)), "--work-params", ",".join(str(w) for w, _ in levels_of_w),
            "--cpus", cpu_topology.cpulist(_grid_cpus(cells, ctx)),
            "--dispatcher-cpu", str(ctx.dispatcher_cpu), "--n", str(n), "--warmup", str(warmup),
            *_common(cells, ctx, name)]
    if deadline_s is not None:
        argv += ["--solve-deadline-s", str(deadline_s)]
    if arm == "equix" and ctx.library is not None:
        argv += ["--library", ctx.library]
    if ctx.allow_test_calibration:
        argv.append("--allow-test-calibration")
    return Run(stage, name, argv, {"arm": arm, "k": ks, "n": n,
                                   "work_params": [w for w, _ in levels_of_w],
                                   "levels": [lv for _, lv in levels_of_w]})


def plan_t_series(cells, ctx):
    """Stage 1: one --vdf-t-series run per evaluator on the first worker cpu."""
    series = cells["t_series"]
    return [_vdf_run(cells, ctx, "t-series", f"{ctx.run_id}-t-series-{e}", e,
                     ["--vdf-t-series", ",".join(map(str, series["t_values"]))],
                     series["n"], series["warmup"], {"t_values": series["t_values"]})
            for e in series["evaluators"]]


def plan_runs(cells, levels, c, ctx):
    """Every run after the T-series, in order: L0 VDF, L0 PoW, L1-L3 VDF, the PoW rate windows,
    the equal-time VDF (beside the rate windows) and the L1 validation solves. ``c`` holds the
    T-series slopes (seconds per squaring); the validation deadline needs the library's."""
    runs, rid, high = [], ctx.run_id, cells["levels"][1:]
    arms = cells["pow"]["arms"]
    t0 = levels["L0"]
    block = cells["vdf"]["L0"]
    for e in block["evaluators"]:
        for k in restrict_ks(block["k"], ctx.k_max):
            if k > 1:
                runs.append(_vdf_run(cells, ctx, "vdf-L0", f"{rid}-vdf-L0-{e}-k{k}", e,
                                     ["--vdf-cpuset", cpu_topology.cpulist(ctx.cpus[:k]),
                                      "--base-t", str(t0)], block["n"], block["warmup"],
                                     {"level": "L0", "t": t0, "k": k}))
    block = cells["pow"]["L0"]
    for arm in arms:
        runs.append(_pow_run(cells, ctx, "pow-L0", f"{rid}-pow-L0-{arm}", arm,
                             restrict_ks(block["k"], ctx.k_max), [(t0, "L0")], block["n"],
                             block["warmup"]))
    block = cells["vdf"]["high"]
    k_top = max(restrict_ks(block["k"], ctx.k_max))
    if k_top > 1:            # one cpu has nothing to compare the one-core cell with
        for e in block["evaluators"]:
            for lv in high:
                runs.append(_vdf_run(cells, ctx, "vdf-high", f"{rid}-vdf-{lv}-{e}", e,
                                     ["--vdf-cpuset", cpu_topology.cpulist(ctx.cpus[:k_top]),
                                      "--base-t", str(levels[lv])], block["n"], block["warmup"],
                                     {"level": lv, "t": levels[lv], "k": k_top}))
    rate = cells["pow"]["rate"]
    for arm in arms:
        runs.append(_pow_run(cells, ctx, "pow-rate", f"{rid}-pow-rate-{arm}", arm,
                             restrict_ks(rate["k"], ctx.k_max),
                             [(levels[lv], lv) for lv in rate["levels"]], rate["windows"],
                             rate["warmup"], deadline_s=rate["window_s"]))
    eq = cells["equal_time"]
    if eq["level"] in high:
        t = levels[eq["level"]]
        runs.append(_vdf_run(cells, ctx, "equal-time", f"{rid}-equal-time-{eq['evaluator']}",
                             eq["evaluator"], ["--vdf-t-series", str(t)], eq["n"], eq["warmup"],
                             {"level": eq["level"], "t": t}))
    val = cells["pow"]["validation"]
    if val["levels"]:
        # long enough that a k = 1 solve is almost never cut (P = exp(-factor)); a cut one is
        # flagged by the report
        longest = max(levels[lv] for lv in val["levels"])
        deadline = max(DEFAULT_SOLVE_DEADLINE_S, val["deadline_factor"] * c["library"] * longest)
        for arm in arms:
            runs.append(_pow_run(cells, ctx, "pow-validation", f"{rid}-pow-validation-{arm}",
                                 arm, restrict_ks(val["k"], ctx.k_max),
                                 [(levels[lv], lv) for lv in val["levels"]], val["n"],
                                 val["warmup"], deadline_s=math.ceil(deadline * 1000) / 1000))
    return runs


# --- the time estimate -------------------------------------------------------------------------

def _vdf_sample_s(evaluator, t, c):
    """The model's seconds of one VDF sample: eval, proof and the library's verification."""
    if evaluator == "library":
        proof = c["library"] * t + PROOF_FIXED_S["library"]
    else:
        proof = c.get("gmpy2-powmod", c[evaluator]) * t + PROOF_FIXED_S["gmpy2"]
    return c[evaluator] * t + proof + VERIFY_S


def estimate_seconds(cells, levels, c, k_max=None):
    """The grid's time from per-squaring times ``c`` (laptop-equivalent with the laptop's): the
    PoW at k = 1 takes the client's eval time at W = T (D-1), and a rate window its full
    length."""
    stages = dict.fromkeys(STAGES + ("tool-starts",), 0.0)
    runs = 0
    series = cells["t_series"]
    for e in series["evaluators"]:
        stages["t-series"] += sum((series["n"] + series["warmup"]) * _vdf_sample_s(e, t, c)
                                  for t in series["t_values"])
        runs += 1
    block = cells["vdf"]["L0"]
    for e in block["evaluators"]:
        for k in restrict_ks(block["k"], k_max):
            if k > 1:
                stages["vdf-L0"] += 2 * (block["n"] + block["warmup"]) * _vdf_sample_s(
                    e, levels["L0"], c)
                runs += 1
    block = cells["pow"]["L0"]
    for _arm in cells["pow"]["arms"]:
        stages["pow-L0"] += sum((block["n"] + block["warmup"])
                                * (POW_L0_S["overhead"] + POW_L0_S["work"] / k)
                                for k in restrict_ks(block["k"], k_max))
        runs += 1
    block = cells["vdf"]["high"]
    if max(restrict_ks(block["k"], k_max)) > 1:
        for e in block["evaluators"]:
            for lv in cells["levels"][1:]:
                stages["vdf-high"] += 2 * (block["n"] + block["warmup"]) * _vdf_sample_s(
                    e, levels[lv], c)
                runs += 1
    rate = cells["pow"]["rate"]
    for _arm in cells["pow"]["arms"]:
        stages["pow-rate"] += (len(rate["levels"]) * len(restrict_ks(rate["k"], k_max))
                               * (rate["windows"] + rate["warmup"]) * rate["window_s"])
        runs += 1
    eq = cells["equal_time"]
    if eq["level"] in cells["levels"][1:]:
        stages["equal-time"] += (eq["n"] + eq["warmup"]) * _vdf_sample_s(
            eq["evaluator"], levels[eq["level"]], c)
        runs += 1
    val = cells["pow"]["validation"]
    for _arm in cells["pow"]["arms"]:
        for lv in val["levels"]:
            one = c["library"] * levels[lv]
            stages["pow-validation"] += sum(
                (val["n"] + val["warmup"]) * (one if k == 1 else one / (POW_HIGH_EFFICIENCY * k))
                for k in restrict_ks(val["k"], k_max))
        runs += 1 if val["levels"] else 0
    stages["tool-starts"] = runs * TOOL_START_S
    total = sum(stages.values())
    return {"stages_s": {key: round(v, 1) for key, v in stages.items()},
            "total_s": round(total, 1), "total_h": round(total / 3600, 2)}


# --- the frequency sampler ---------------------------------------------------------------------

def parse_cpuinfo_mhz(text):
    """{cpu: its "cpu MHz" text} from /proc/cpuinfo."""
    out, cpu = {}, None
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if key == "processor":
            cpu = int(value) if value.isdigit() else None
        elif key == "cpu MHz" and cpu is not None:
            out[cpu] = value
    return out


class FrequencySampler:
    """Every ``interval_s``, each cpu's scaling_cur_freq (kHz; blank without cpufreq, e.g. WSL)
    and /proc/cpuinfo MHz under ``root``, one CSV row per cpu, with the running stage. The thread
    pins itself to ``pin_cpu`` (an affinity is per thread on Linux)."""

    def __init__(self, root, cpus, path, interval_s=1.0, pin_cpu=None):
        self.root, self.cpus, self.path = pathlib.Path(root), list(cpus), path
        self.interval_s, self.pin_cpu = interval_s, pin_cpu
        self.error = None
        self._stage, self._tick = "", 0
        self._stop = threading.Event()
        self._thread = self._fh = None

    def set_stage(self, stage):
        self._stage = stage

    def _khz(self, cpu):
        path = self.root / "sys" / "devices" / "system" / "cpu" / f"cpu{cpu}" / "cpufreq" \
            / "scaling_cur_freq"
        try:
            return path.read_text().strip()
        except OSError:
            return ""

    def sample_once(self, stage=None):
        try:
            mhz = parse_cpuinfo_mhz((self.root / "proc" / "cpuinfo").read_text())
        except OSError:
            mhz = {}
        utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        mono = f"{time.monotonic():.3f}"
        rows = [{"tick": self._tick, "utc": utc, "monotonic_s": mono,
                 "stage": self._stage if stage is None else stage, "cpu": cpu,
                 "scaling_cur_freq_khz": self._khz(cpu), "cpuinfo_mhz": mhz.get(cpu, "")}
                for cpu in self.cpus]
        self._tick += 1
        return rows

    def start(self):
        self._fh = open(self.path, "x", newline="")
        self._writer = csv.DictWriter(self._fh, fieldnames=FREQ_FIELDS)
        self._writer.writeheader()
        self._thread = threading.Thread(target=self._loop, name="frequency-sampler", daemon=True)
        self._thread.start()

    def _loop(self):
        try:
            if self.pin_cpu is not None:
                os.sched_setaffinity(0, {self.pin_cpu})      # this thread only
            while True:
                self._writer.writerows(self.sample_once())
                self._fh.flush()
                if self._stop.wait(self.interval_s):
                    break
        except Exception as exc:   # recorded in the manifest; the run goes on
            self.error = f"{type(exc).__name__}: {exc}"

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        if self._fh is not None:
            self._fh.close()


# --- the run -----------------------------------------------------------------------------------

def output_paths(out, run_id):
    """The driver's and the report's files; none is ever overwritten."""
    names = {"manifest": "manifest.json", "frequency": "frequency.csv", "report": "report.json",
             "report_text": "report.txt", "figure": "figure.csv", "record": "t_level_record.json"}
    return {key: pathlib.Path(out) / f"{run_id}_{name}" for key, name in names.items()}


def _sha256(path):
    return cal.sha256_file(path) if os.path.exists(path) else None


def _execute(run, ctx, sampler, done):
    """One tool run in a subprocess, recorded in ``done``; True when it exited 0."""
    sampler.set_stage(run.stage)
    cmd = [sys.executable, str(TOOL), *run.argv]
    started, t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.monotonic()
    print(f"[cores_vs_time] {run.stage}: {run.name}", file=sys.stderr, flush=True)
    proc = subprocess.run(cmd, cwd=_REPO_ROOT, check=False)
    summary = pathlib.Path(ctx.out_dir) / f"{run.name}_summary.json"
    raw = pathlib.Path(ctx.out_dir) / f"{run.name}_raw.csv"
    done.append({"stage": run.stage, "name": run.name, "meta": run.meta, "argv": cmd,
                 "exit_code": proc.returncode, "started_utc": started,
                 "elapsed_s": round(time.monotonic() - t0, 3), "summary": str(summary),
                 "summary_sha256": _sha256(summary), "raw_csv": str(raw),
                 "raw_sha256": _sha256(raw)})
    return proc.returncode == 0


def _t_series_slopes(done):
    """{evaluator: seconds per squaring}: each T-series run's least-squares slope over its
    samples (the tool's fit)."""
    slopes = {}
    for entry in done:
        if entry["stage"] != "t-series":
            continue
        fit = json.loads(pathlib.Path(entry["summary"]).read_text())["fit"]["vdf_eval_s"]
        slope = (fit.get("samples") or {}).get("slope")
        if slope is None or not slope > 0:
            raise CellsError(f"{entry['name']}: no positive T-series slope ({fit!r})")
        slopes[entry["meta"]["evaluator"]] = slope
    return slopes


def _host(cells):
    facts = cal.host_facts()
    dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                           cwd=_REPO_ROOT, capture_output=True, text=True).stdout.strip()
    host = {"hostname_fingerprint": seed_arms.host_fingerprint(),
            "cpu_model": facts["hardware"]["cpu_model"],
            "logical_cpus": facts["hardware"]["logical_cpus"],
            "kernel": os.uname().release, "python": sys.version.split()[0],
            "git_commit": cal.git_head(), "git_dirty": bool(dirty),
            "evaluators": {e: vdf_evaluators.identity(e)
                           for e in cells["t_series"]["evaluators"]}}
    # owner decision 2 (2026-11-03): the host_cpufreq of a host without a cpufreq sysfs
    # interface (checked now), which the T-level record stores; APP-2: written only then, so
    # a host with cpufreq has no "cpufreq" key
    cpufreq = seed_arms.host_cpufreq_identity()
    if cpufreq is not None:
        host["cpufreq"] = cpufreq
    return host


def cpufreq_refusal(environ=os.environ):
    """Fix round 2 (R1R-1, owner 2026-11-04): why this run must not write a record, or None.
    Under in_node, HOST_CPUFREQ_ENV is the host's cpufreq identity; a different identity here
    (this /sys, the container's) would make the record's host_cpufreq bind every run to a host
    state it does not have (owner decision 2). Without the variable: None (as before)."""
    host = environ.get(seed_arms.HOST_CPUFREQ_ENV)
    if host is None:
        return None
    own = seed_arms.host_cpufreq_text(seed_arms.host_cpufreq_identity())
    if own == host:
        return None
    return (f"the cpufreq identity here is {own!r}, the host's ({seed_arms.HOST_CPUFREQ_ENV}) "
            f"{host!r}; nothing is measured or written (owner decision 2)")


def build_parser():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog=__doc__)
    p.add_argument("--cells", default=str(CELLS_FILE), help="the grid (default the committed one)")
    p.add_argument("--out-dir", required=True, help="the run's directory (results layout: the "
                                                    "operator's; nothing in it is overwritten)")
    p.add_argument("--run-id", default=time.strftime("cvt-%Y%m%dT%H%M%SZ", time.gmtime()))
    p.add_argument("--label", required=True,
                   help='what the run is, carried by the report: e.g. "laptop estimate"')
    p.add_argument("--cpus", required=True,
                   help="the worker and VDF cpus (a cpulist): k runs on the k lowest")
    p.add_argument("--dispatcher-cpu", type=int, required=True,
                   help="the PoW dispatchers' and the sampler's cpu, outside --cpus")
    p.add_argument("--hashcash-record", default=None, help="the frozen Hashcash record")
    p.add_argument("--equix-record", default=None, help="the frozen Equi-X record")
    p.add_argument("--library", default=None, help="libequix.so (default: src.pow's policy)")
    p.add_argument("--params-file", default=str(_REPO_ROOT / "data" / "vdf_params.txt"))
    p.add_argument("--topology-root", default="/",
                   help="the root of the cpu topology and of the frequency files (default /)")
    p.add_argument("--k-max", type=int, default=None, help="a smaller host's largest k")
    p.add_argument("--allow-busy", action="store_true",
                   help="start even if other test or experiment processes run (not for records)")
    p.add_argument("--allow-test-calibration", action="store_true",
                   help="accept non-experimental (test) PoW records; never for records")
    p.add_argument("--dry-run", action="store_true",
                   help="print the T-series runs and the cells' time estimate; run nothing")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    refusal = cpufreq_refusal()
    if refusal is not None:              # before any work, the dry run included
        raise SystemExit(f"cores_vs_time: {refusal}")
    out = pathlib.Path(args.out_dir)
    try:
        refuse_archive_write(str(out))
    except ArchiveWriteRefused as exc:
        parser.error(str(exc))
    paths = output_paths(out, args.run_id)
    existing = [str(p) for p in paths.values() if os.path.lexists(p)]
    if (out / "runs").is_dir():
        existing += [str(p) for p in sorted((out / "runs").glob(f"{args.run_id}-*"))]
    if existing:             # before any work: nothing is pinned, started or written
        parser.error("output exists and is never overwritten: " + ", ".join(existing)
                     + " (choose another --run-id or --out-dir)")
    try:
        cells = load_cells(args.cells)
        cpus = cal.parse_cpus(args.cpus, "--cpus")
    except ValueError as exc:
        parser.error(str(exc))
    if args.dispatcher_cpu in cpus:
        parser.error(f"--dispatcher-cpu {args.dispatcher_cpu} is one of the worker cpus "
                     f"{cpu_topology.cpulist(cpus)}; the dispatcher needs a core of its own "
                     "(A2 condition 5)")
    records = {}
    for arm in cells["pow"]["arms"]:
        records[arm] = getattr(args, f"{arm}_record")
        if records[arm] is None:
            parser.error(f"--{arm}-record: the cells' arm {arm} needs its calibration record")
    ctx = RunContext(cpus=cpus, dispatcher_cpu=args.dispatcher_cpu, k_max=args.k_max,
                     out_dir=str(out / "runs"), run_id=args.run_id, params_file=args.params_file,
                     topology_root=args.topology_root, records=records, library=args.library,
                     allow_busy=args.allow_busy,
                     allow_test_calibration=args.allow_test_calibration)
    try:
        grid_cpus = _grid_cpus(cells, ctx)
    except CellsError as exc:
        parser.error(str(exc))
    if args.dry_run:
        for run in plan_t_series(cells, ctx):
            print(" ".join([sys.executable, str(TOOL), *run.argv]))
        print("then the levels from c_ref, and the cells' estimate: "
              + json.dumps(cells.get("time_estimate"), indent=1))
        return 0
    refused = cal.refuse_if_busy(args)
    if refused is not None:
        return refused
    used = sorted(set(grid_cpus) | {args.dispatcher_cpu})
    topology = cal.check_benchmark_cpus(used, args.topology_root)   # SystemExit on a problem
    (out / "runs").mkdir(parents=True, exist_ok=True)
    started = time.gmtime()
    manifest = {
        "schema": MANIFEST_SCHEMA, "schema_version": MANIFEST_SCHEMA_VERSION,
        "run_id": args.run_id, "label": args.label,
        "measured_utc": time.strftime("%Y%m%dT%H%M%SZ", started),
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", started),
        "cells_file": str(args.cells), "cells_sha256": cal.sha256_file(args.cells),
        "cells": cells, "params_file": args.params_file,
        "params_sha256": cal.sha256_file(args.params_file),
        "records": {arm: {"path": p, "sha256": _sha256(p)} for arm, p in records.items()},
        "cpus": grid_cpus, "dispatcher_cpu": args.dispatcher_cpu, "k_max": args.k_max,
        "topology": topology, "host": _host(cells), "frequency_csv": str(paths["frequency"]),
        "out_dir": str(out), "runs_dir": ctx.out_dir, "runs": [],
        # owner decision D: this run's in-node record (None outside in_node)
        "in_node_record": in_node_env.recorded(),
        # stage 8 (F-26): the warm-up's clock regime (None when no warm-up is active)
        "clock_regime": steady_warmup.regime() if steady_warmup.active() else None}
    sampler = FrequencySampler(args.topology_root, used, str(paths["frequency"]),
                               pin_cpu=args.dispatcher_cpu)
    sampler.start()
    status = "failed"
    try:
        if steady_warmup.active():           # owner Q4 (FIX-LIST W); nothing without it
            sampler.set_stage("steady-warmup")
            steady_warmup.maybe_warm_up(f"{args.run_id} cores_vs_time", used)
        if all(_execute(run, ctx, sampler, manifest["runs"]) for run in plan_t_series(cells, ctx)):
            slopes = _t_series_slopes(manifest["runs"])
            c = report.c_values(slopes, cells["c_ref_candidates"], cells["c_client_evaluator"])
            levels, overridden = derive_levels(c["c_ref"]["decimal"], cells.get("t_override"))
            projected = estimate_seconds(cells, levels, slopes, args.k_max)
            manifest.update(c=c, levels=levels, levels_overridden=overridden,
                            projected_s=projected,
                            evaluator_labels={e: vdf_evaluators.label(e) for e in slopes})
            print(f"[cores_vs_time] c_ref {c['c_ref']['decimal']} s ({c['c_ref']['evaluator']}),"
                  f" levels {levels}, projected {projected['total_h']} h", file=sys.stderr)
            if all(_execute(run, ctx, sampler, manifest["runs"])
                   for run in plan_runs(cells, levels, slopes, ctx)):
                status = "complete"
    except ValueError as exc:      # no slope, or levels the servers would refuse: recorded
        manifest["error"] = str(exc)
        print(f"[cores_vs_time] stopped: {exc}", file=sys.stderr)
    finally:
        sampler.stop()
        manifest.update(status=status, sampler_error=sampler.error,
                        finished_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        with open(paths["manifest"], "x") as fh:
            fh.write(json.dumps(manifest, indent=1, default=str) + "\n")
    print(f"[cores_vs_time] {status}: {paths['manifest']}", file=sys.stderr)
    if status != "complete":
        return 1
    if manifest["in_node_record"] is not None:
        # owner decision D: the T-level record pins the in-node record, which in_node writes
        # only after this command exits (R7 job 594): the report is RUNBOOK R7.3's
        print(f"[cores_vs_time] inside in_node: no report here; once in_node's record exists: "
              f"cores_vs_time_report.py --manifest {paths['manifest']}", file=sys.stderr)
        return 0
    for key, path in report.write_report(paths["manifest"]).items():
        print(f"{key}: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
