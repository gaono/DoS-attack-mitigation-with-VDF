#!/usr/bin/env python3
"""Same-core, interleaved PoW(Equi-X)-vs-VDF client-cost calibration, and micro-benchmarks.

Measures both arms in one session on one pinned core:

* VDF at ``--base-t`` (default 5000, the frozen DEFAULT_INITIAL_BASE_T): per sample the
  evaluation time, the proof time and the total client cost (eval + proof), using the
  canonical ``data/vdf_params.txt`` (read only) and ``src.vdf.wesolowski_library``.
* Equi-X: per effort level ``E`` of ``--efforts`` the solve wall time of
  ``EquixBackend.solve`` with one worker (the backend's own ``solve_wall_s`` and
  ``solve_cpu_s`` are recorded as well).

All (arm, point) samples are scheduled in one seeded random permutation, so clock drift
and thermal state affect both arms alike. Per point: n, mean, median, p10, p90, p99,
min, max, stddev; raw per-sample values go to ``<out>/<run_id>_raw.csv``. Two candidate
matches are printed side by side without choosing: the effort whose MEAN solve time is
closest to the VDF eval MEAN, and the effort closest to the VDF total client-cost MEAN
(median-matched efforts are shown for reference). The environment block records CPU
model, governor, pinned core, git commit, library provenance (path, sha256, ABI
revision, resolution source) and timestamps.

Every timed sample is verified immediately after its timed region, never inside it: each
VDF proof with ``wesolowski_library.verify_wesolowski_proof`` and each solved Equi-X
sample with a server-role ``EquixBackend.verify`` on the same library (same so_sha256).
The raw CSV records ``verified`` and ``verify_reason`` per row (empty for an unsolved
Equi-X sample). A sample that fails verification keeps its raw row, is excluded from the
statistics exactly like an unsolved sample, is listed under ``verification_failures`` in
the summary (``status: verification_failed``) and makes the exit status 1.

Outputs are never overwritten: an existing ``<run_id>_raw.csv`` or
``<run_id>_summary.json`` is refused (exit 2) before any work, and both files are created
exclusively. The ``--out-dir`` itself may be shared by several run ids.

Equal-time calibration (owner decision D1, E8) adds three opt-in options; their defaults
keep the runs above unchanged:

* ``--fresh-inputs``: every VDF sample evaluates a fresh input ``x`` (the stateless
  protocol's ``derive_vdf_input_x`` with a random nonce id) and every Equi-X sample gets a
  fresh random ``challenge_id``, both from ``secrets`` (unique across runs, whatever the
  seed); the raw CSV's ``input_id`` names each input.
* ``--warmup K``: K warm-up samples per point run first; their rows carry
  ``phase=warmup`` and they never enter a statistic or a match.
* ``--vdf-n M``: M measured VDF samples (default ``--n``); ``--vdf-n 0`` gives an
  Equi-X-only run and ``--efforts ""`` a VDF-only run.

Timed regions (one monotonic clock, ``time.perf_counter``): a VDF sample times
``evaluate_vdf`` alone (``vdf_eval_s``; deriving the input, the proof and the verification
are outside it); an Equi-X sample times ``EquixBackend.solve`` with one worker from the
built challenge to the returned solution (``value_s``; the verification is outside). Every
point's statistics include the mean's standard error and its 95 % Student-t interval.

Micro-benchmarks (docs/plan_multihost.md E14, T8; configuration 2). A run is one of them when
its options are given, otherwise the interleaved run above, unchanged:

* Worker sweep: ``--workers K,...`` and ``--work-params W,...`` (default 5000), with
  ``--arm equix`` or ``--arm hashcash`` and ``--calibration-file``. The frozen record maps
  each W to the arm's work (``backend.work_params``: Equi-X effort E; Hashcash expected
  hashes H and target). Each k has a persistent pool of k workers in a solver process of its
  own, pinned to the k lowest cpus of ``--cpus`` (default ``--core``) before the pool starts,
  so the workers inherit that k-core cpuset. The solver process times ``solve()``; this
  process verifies each solution afterwards, with a server-role backend. Hashcash solves with
  the split client's batch size (the D1 calibration's).
* ``--vdf-t-series T,...``: one instance on ``--core``, at every T.
* ``--vdf-cpuset CPUS``: one instance on ``--core`` against one on the cpuset CPUS, at
  ``--base-t``.
* ``--vdf-instances K,...``: k concurrent instances, one process each, on the k lowest cpus
  of ``--cpus``, at ``--base-t``; a barrier starts the k evaluations of a batch together.
* C1 (W6) options: ``--vdf-evaluator NAME`` makes ``--vdf-t-series`` and ``--vdf-cpuset`` time
  another evaluator of vdf_evaluators.py (``gmpy2-loop``, ``gmpy2-powmod``) and its prover in
  place of the library's; the library verifier still checks every sample. ``--dispatcher-cpu C``
  (worker sweeps; the owner's A2 condition 5) moves each solver process, the dispatcher, to cpu C
  once its pool's workers have inherited the k cpus, and keeps this process on C too; C must be a
  distinct physical core outside the worker cpus.

The samples of every cell are interleaved by one seeded permutation, warm-up samples first
(``--n``, ``--warmup`` and ``--fresh-inputs`` as above; ``--n`` counts batches for
``--vdf-instances``). The cpus are checked first with experiments/seed/lib/cpu_topology.py:
distinct physical cores on one NUMA node, online, inside the effective cpuset and inside this
process's affinity. The summary records the topology snapshot (the governor and turbo state
included) and every cpu's thread siblings.

Owner Q4 (FIX-LIST W): with SEED_STEADY_WARMUP set (in_node.py sets it), every run warms its
cpus to a steady frequency right before its first timed sample (steady_warmup.py; the
interleaved run its core, a benchmark its cpus and its dispatcher cpu); without it, nothing.

Every benchmark writes one raw CSV row per sample (per instance for ``--vdf-instances``), so
intervals can be computed later from the stored data alone. A sweep row keeps
time_to_first_solution_s (the primary time), solve_wall_s, post_winner_drain_s (their
difference), solver_dispatch_overhead_s and the per-worker attempts; for Equi-X also the
per-worker nonces, examined solutions and longest native call and result_collection_wait_s;
and the backend's whole metrics object as JSON. The summary holds point values only:

* per cell, the statistics above;
* sweep, per W: S(k) = median T(1)/median T(k), the mean ratio and E(k) = S(k)/k, on both
  times. For Equi-X also the round model's predictions of S(k) (§10.2: ceil(N/k) rounds of the
  indivisible per-nonce solve, N geometric), at the median N and from the mean rounds, with q
  and the per-nonce time taken from this run's k = 1 cell; beside them (RM-1 (c)) the
  prediction with the record's q = 1 - (1 - p_E)^s, s the record's solutions per call and
  p_E = p_effort(E) (about 1/E), and the same per-nonce time;
* T-series: the least-squares fits eval = a + c*T over every sample and over the per-T means,
  each with R^2;
* cpuset: the ratios of the cpuset cell over the one-core cell;
* instances: R(k) = median eval(k)/median eval(1) and the mean ratio, and as a separate field
  the throughput ratio X(k)/X(1), with X(k) = k / median batch span.

The summary has no interval. ``--intervals SUMMARY`` (CI-1, RM-2; read-only: it measures,
pins and starts nothing) computes them afterwards from the run's raw CSV and writes
``<run_id>_intervals.json`` beside the summary, never over an existing file. The method is
C7a's (experiments/seed/validation/aggregate_campaign.py): the percentile bootstrap, B =
10 000, seed 0, every sample resampled and the cells of a ratio independently. It is over the
summary's samples (measured and verified; their count is checked against the summary), with
k = 1 the baseline: per cell the median; per W and k > 1 S(k) and E(k), median and mean ratio,
on both times; for Equi-X the round model's S(k) at the median N and from the mean rounds,
from the k = 1 cell's (nonces, time) pairs resampled together, q and the fit redone in every
replicate (RM-2); the T-series slope; the cpuset ratios; R(k) and the throughput ratio.

Without ``--out-dir`` the files go to experiments/results/<class>/client-cost/<benchmark>/
<run id>/ (scripts/lib/results_layout.py). The class comes from ``--kind``: pilot gives misc,
experiment gives the host class, and the summary then records the class and the host. An
explicit ``--out-dir`` wins, and an archived folder is refused before any work.

This is measurement tooling only: it never writes under docs/, never touches
data/vdf_params.txt and never changes src/.
"""
import argparse
import csv
import fractions
import hashlib
import json
import math
import multiprocessing
import os
import pathlib
import platform
import random
import secrets
import statistics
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
_HERE = str(pathlib.Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from pow_equix_probe import git_head, host_facts  # noqa: E402  (sibling probe helpers)
import vdf_evaluators  # noqa: E402  (C1, W6: the evaluators of the VDF cells; gmpy2 lazily)
from scripts.lib import results_layout  # noqa: E402  (E14: the default --out-dir)
from src.pow.backends import ArchiveWriteRefused, refuse_archive_write  # noqa: E402
from src.pow.backends.base import CalibrationError, ChallengeContext  # noqa: E402
from src.pow.backends.equix.backend import EquixBackend, resolve_library_path  # noqa: E402
from src.pow.backends.equix.mapping import EquixWork, p_effort  # noqa: E402
from src.pow.backends.hashcash.backend import HashcashBackend  # noqa: E402
from src.pow.calibration import calibration_digest, load_calibration  # noqa: E402
from src.split_client.solvers.hashcash_solver import (  # noqa: E402
    BATCH_SIZE as HASHCASH_BATCH_SIZE)
from src.vdf import wesolowski_library as vdf_lib  # noqa: E402
from src.vdf_selector.constants import (  # noqa: E402
    CLIENT_BINDING_SIZE, NONCE_ID_SIZE, PARAMS_ID_SIZE, SCOPE_HASH_SIZE)
from src.vdf_selector.crypto_utils import derive_vdf_input_x  # noqa: E402
from experiments.scripts.pow_pilot.environment import probe_environment  # noqa: E402
if str(_REPO_ROOT / "experiments" / "seed" / "lib") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "experiments" / "seed" / "lib"))
import cpu_topology  # noqa: E402  (E14: the benchmark cpus are checked as a SEED map's are)
if str(_REPO_ROOT / "experiments" / "seed" / "calibration") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "experiments" / "seed" / "calibration"))
import steady_warmup  # noqa: E402  (owner Q4: the warm-up before the first timed sample)
import in_node_env  # noqa: E402  (owner decision D: the in-node record path)

DEFAULT_EFFORTS = "8,12,14,16,20,24,28,32,40,48,64"
DEFAULT_BASE_T = 5000          # frozen DEFAULT_INITIAL_BASE_T; the VDF arm's base difficulty
DEFAULT_N = 300
DEFAULT_CORE = 5
BUSY_MARKERS = ("pytest", "src.dos.detection_server", "detection_server.py", "src.dos.vdf_client",
                "vdf_client.py", "src.dos.attack_simulator", "attack_simulator.py", "src.pow.server",
                "src.pow.client", "experiments/scripts/", "scripts/split/", "scripts/flat/")
RAW_FIELDS = ("order", "arm", "point", "sample", "ts_monotonic", "value_s", "vdf_eval_s",
              "vdf_proof_s", "vdf_total_s", "equix_solve_wall_s", "equix_solve_cpu_s",
              "equix_attempts", "equix_outcome", "verified", "verify_reason", "phase",
              "input_id")
TIMED_REGIONS = {
    "clock": "time.perf_counter (monotonic)",
    "vdf_eval_s": "evaluate_vdf(N, x, T) only; deriving x, the proof and the verification "
                  "are outside it",
    "equix_value_s": "EquixBackend.solve(ctx, work, workers=1), from the built challenge to "
                     "the returned solution; the verification is outside it",
}

# --- the micro-benchmarks (E14) ---
BENCHMARK_SCHEMA = "pow-vs-vdf-benchmark/v1"
DEFAULT_WORK_PARAMS = str(DEFAULT_BASE_T)   # the campaign's base W (D-10)
LAYOUT_BASE = _REPO_ROOT    # where the results layout's repository-relative paths start
LAYOUT_EXPERIMENT = "client-cost"           # experiments/results/<class>/client-cost/...
LAYOUT_INTERLEAVED = "interleaved"          # ... the subdirectory of the run above
TOPOLOGY_POLICY = {"policy": cpu_topology.POLICY_NAME, "allow_smt_siblings": False,
                   "require_single_numa_node": True}
CHILD_TIMEOUT_S = 120.0     # a solver or instance process starts, answers and stops within it
INSTANCE_ANSWER_TIMEOUT_S = 600.0           # one VDF evaluation and proof at --base-t
WORKER_RAW_FIELDS = ("order", "phase", "arm", "cell", "work_param", "effort",
                     "intended_expected_hashes", "k", "cpus", "sample", "ts_monotonic",
                     "input_id", "outcome", "verified", "verify_reason", "value_s",
                     "solve_wall_s", "time_to_first_solution_s", "post_winner_drain_s",
                     "solver_dispatch_overhead_s", "result_collection_wait_s", "solve_cpu_s",
                     "attempts_total", "hashes_attempted_per_worker", "nonces_tried_per_worker",
                     "solutions_examined_per_worker", "native_call_ms_max_per_worker",
                     "winner_worker", "backend_metrics")
VDF_RAW_FIELDS = ("order", "phase", "cell", "t", "k", "instance", "pid", "cpus", "sample",
                  "ts_monotonic", "input_id", "eval_start_s", "eval_end_s", "vdf_eval_s",
                  "vdf_proof_s", "vdf_total_s", "verified", "verify_reason")
# a sweep cell's series, every one a statistic of the summary (the last two Equi-X only)
CELL_SERIES = ("time_to_first_solution_s", "solve_wall_s", "post_winner_drain_s",
               "solver_dispatch_overhead_s", "value_s", "attempts_total",
               "result_collection_wait_s", "nonces_total")
EQUIX_ONLY_SERIES = ("result_collection_wait_s", "nonces_total")
WORKER_TIMED_REGIONS = {
    "clock": "time.perf_counter (monotonic), in the solver process of the sample's k",
    "value_s": "backend.solve(ctx, work, workers=k) in that process, from the built challenge "
               "to the returned result; the pipe to this process and the verification are "
               "outside it",
    "time_to_first_solution_s": "the backend's: from the solve's start to the winning "
                                "worker's own stamp (the primary time)",
    "solve_wall_s": "the backend's: until every worker reported, the drain included",
    "post_winner_drain_s": "solve_wall_s - time_to_first_solution_s",
}
VDF_TIMED_REGIONS = {
    "clock": "time.perf_counter (CLOCK_MONOTONIC on Linux: one clock for this process and the "
             "instance processes)",
    "vdf_eval_s": "evaluate_vdf(N, x, T) only; deriving x, the proof and the verification are "
                  "outside it (--vdf-instances: after the batch's start barrier)",
    "vdf_proof_s": "generate_wesolowski_proof(N, x, T, y) only",
    "eval_start_s": "--vdf-instances: the start of the eval region, from the run's start",
    "eval_end_s": "--vdf-instances: the end of the eval region, from the run's start",
}
INTERVALS_NOTE = ("point values only: no interval in this summary; --intervals <this summary> "
                  "writes them to <run_id>_intervals.json (CI-1, RM-2: C7a's percentile "
                  "bootstrap) from raw_csv, which holds every sample")
# CI-1, RM-2 (owner, 2026-10-15): configuration 2's intervals by C7a's method, the percentile
# bootstrap: B = 10 000 replicates, seed 0, a fresh random.Random(seed) per statistic, every
# sample sorted and then resampled with Random.choices, the cells of a ratio resampled
# independently, and the nearest-rank 2.5 % and 97.5 % percentiles of the replicate values.
# Mirrored from experiments/seed/validation/aggregate_campaign.py (nearest_rank,
# bootstrap_ci, median_ratio): tests/pow/tooling/test_pow_equix_cost_tool.py checks that both
# give the same intervals.
INTERVALS_SCHEMA = "pow-vs-vdf-intervals/v1"
SCALING_TIMES = ("time_to_first_solution_s", "solve_wall_s")    # scaling_block's two times
BOOTSTRAP_REPLICATES = 10_000
BOOTSTRAP_SEED = 0
CONFIDENCE = 0.95
# AGG-5 (mirrored; owner, 2026-10-18): each tail in exact arithmetic, so the bounds are the documented
# nearest-rank 2.5 % and 97.5 %: ranks 250 and 9 750 of 10 000. In binary floating point
# 1.0 - 0.95 is 0.050000000000000044, and half of it put the lower bound at rank 251.
TAIL = (1 - fractions.Fraction(str(CONFIDENCE))) / 2


# --- guards and environment ------------------------------------------------------------

# Owner decision C (2026-11-05): inside a container with its own pid namespace (in_node.py runs
# every C11 measurement under ``apptainer exec --contain --pid``), ``ps`` lists only that
# namespace's processes, so this check cannot see the host's and is a no-op there. It says so
# on stderr instead of passing silently; the host-side evidence is in_node's pre-launch CPU gate
# (pre_gate) and its run sampling (run_sampling). These variables mark such a container: the
# first two are Apptainer's own, the third in_node's (owner decision D).
CONTAINER_MARKERS = ("APPTAINER_CONTAINER", "SINGULARITY_CONTAINER", "SEED_IN_NODE_RECORD")


def container_marker(environ=None):
    """The first CONTAINER_MARKERS variable set (name, value), or None on a host."""
    environ = os.environ if environ is None else environ
    for name in CONTAINER_MARKERS:
        if environ.get(name):
            return name, environ[name]
    return None


def busy_processes():
    """Other experiment or test processes on this host (never this process or its parents).
    Inside a container's pid namespace it sees that namespace only (decision C) and logs it."""
    marker = container_marker()
    if marker is not None:
        print(f"[busy-check] inside a container ({marker[0]}={marker[1]}): ps sees only this "
              "container's pid namespace, so the check for other test or experiment processes "
              "on the host is a no-op here; the host-side evidence is in_node's pre-launch CPU "
              "gate (pre_gate) and its run sampling (run_sampling)", file=sys.stderr, flush=True)
    me = os.getpid()
    ancestors = set()
    pid = os.getppid()
    while pid > 1 and pid not in ancestors:
        ancestors.add(pid)
        try:
            with open(f"/proc/{pid}/stat") as fh:
                pid = int(fh.read().split(")")[-1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    try:
        out = subprocess.run(["ps", "-eo", "pid=,args="], capture_output=True, text=True,
                             check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        return [f"(ps unavailable: {exc}; cannot verify the host is idle)"]
    found = []
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        pid, cmd = int(parts[0]), parts[1]
        if pid == me or pid in ancestors or "calibrate_pow_vs_vdf" in cmd:
            continue
        if any(marker in cmd for marker in BUSY_MARKERS):
            found.append(f"pid {pid}: {cmd[:160]}")
    return found


def pin_to_core(core):
    os.sched_setaffinity(0, {core})
    return sorted(os.sched_getaffinity(0))


def cpu_governor(core):
    path = pathlib.Path(f"/sys/devices/system/cpu/cpu{core}/cpufreq/scaling_governor")
    try:
        return path.read_text().strip()
    except OSError as exc:
        return None if isinstance(exc, FileNotFoundError) else f"unreadable: {exc}"


def environment_block(core, affinity, library_summary, args):
    facts = host_facts()
    return {
        "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "git_commit": git_head(),
        "git_dirty": bool(subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                                         cwd=_REPO_ROOT, capture_output=True, text=True).stdout.strip()),
        "cpu_model": facts["hardware"]["cpu_model"],
        "logical_cpus": facts["hardware"]["logical_cpus"],
        "pinned_core": core,
        "affinity_after_pin": affinity,
        "cpu_governor": cpu_governor(core),
        "cgroup_cpuset_cpus_effective": facts["cpu_affinity"]["cgroup_cpuset_cpus_effective"],
        "kernel": platform.release(),
        "python": platform.python_version(),
        "library": library_summary,
        "vdf_params_file": str(args.params_file),
        "vdf_params_sha256": sha256_file(args.params_file),
        "host_environment": probe_environment(),
        # owner decision D: this run's in-node record (None outside in_node)
        "in_node_record": in_node_env.recorded(),
    }


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --- measurement -----------------------------------------------------------------------

def read_params(path):
    lines = pathlib.Path(path).read_text().split()
    if len(lines) < 2:
        raise SystemExit(f"{path}: expected at least two integers (N, g)")
    return int(lines[0]), int(lines[1])


def vdf_input(N, g, fresh):
    """``(x, input_id)`` of one VDF sample, outside every timed region: ``g`` itself, or a
    fresh ``x`` from the stateless hash-to-Z_N* mapping with a random 16-byte nonce id."""
    x = g
    if fresh:
        x = derive_vdf_input_x(0, secrets.token_bytes(NONCE_ID_SIZE), bytes(CLIENT_BINDING_SIZE),
                               bytes(SCOPE_HASH_SIZE), bytes(PARAMS_ID_SIZE), 1, N)
    width = (N.bit_length() + 7) // 8
    return x, hashlib.sha256(x.to_bytes(width, "big")).hexdigest()[:32]


def new_challenge_id(rng, fresh):
    """A 16-byte Equi-X challenge id: ``secrets`` when fresh, else the seeded RNG."""
    return secrets.token_bytes(16) if fresh else rng.getrandbits(128).to_bytes(16, "big")


def vdf_sample(N, g, T, evaluator=None):
    """Timed eval and proof; ``y`` and ``pi`` are returned for verification after t2. C1 (W6):
    ``evaluator`` names a vdf_evaluators evaluator, timed with its prover; None is the library's
    (every caller before C1)."""
    evaluate = vdf_lib.evaluate_vdf if evaluator is None else vdf_evaluators.EVALUATORS[evaluator]
    t0 = time.perf_counter()
    y = evaluate(N, g, T)
    t1 = time.perf_counter()
    proof = (vdf_lib.generate_wesolowski_proof(N, g, T, y) if evaluator is None
             else vdf_evaluators.PROVERS[evaluator](N, g, T, y))
    t2 = time.perf_counter()
    return t1 - t0, t2 - t1, t2 - t0, y, proof[0]


def equix_sample(client, effort, rng, deadline_s, fresh=False):
    """Timed solve; ``ctx`` and ``work`` are returned for verification after the timing."""
    ctx = ChallengeContext(handle=f"cal-{effort}", challenge_id=new_challenge_id(rng, fresh),
                           work_param=1, challenge_payload=b"")
    work = EquixWork(effort=effort, intended_expected_solutions=effort)
    t0 = time.perf_counter()
    result = client.solve(ctx, work, workers=1, deadline_monotonic=time.monotonic() + deadline_s)
    wall = time.perf_counter() - t0
    return wall, result, ctx, work


def _betacf(a, b, x):
    """Continued fraction of the regularized incomplete beta function (modified Lentz)."""
    tiny = 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 1000):
        m2 = 2 * m
        for aa in (m * (b - m) * x / ((qam + m2) * (a + m2)),
                   -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))):
            d = 1.0 + aa * d
            d = 1.0 / (d if abs(d) > tiny else tiny)
            c = 1.0 + aa / c
            c = c if abs(c) > tiny else tiny
            h *= d * c
        if abs(d * c - 1.0) < 1e-15:
            return h
    raise ArithmeticError("incomplete beta continued fraction did not converge")


def t_cdf(t, df):
    """Student-t distribution function with ``df`` degrees of freedom."""
    x = df / (df + t * t)
    a, b = df / 2.0, 0.5
    front = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
                     + a * math.log(x) + b * math.log1p(-x)) if 0.0 < x < 1.0 else 0.0
    if x >= 1.0:
        ibeta = 1.0
    elif x < (a + 1.0) / (a + b + 2.0):
        ibeta = front * _betacf(a, b, x) / a
    else:
        ibeta = 1.0 - front * _betacf(b, a, 1.0 - x) / b
    tail = 0.5 * ibeta
    return 1.0 - tail if t > 0 else tail


def t_quantile(p, df):
    """The ``p`` quantile (p > 0.5) of Student's t, by bisection on ``t_cdf``."""
    lo, hi = 0.0, 1.0
    while t_cdf(hi, df) < p:
        hi *= 2.0
    for _ in range(200):
        mid = (lo + hi) / 2.0
        lo, hi = (mid, hi) if t_cdf(mid, df) < p else (lo, mid)
    return (lo + hi) / 2.0


def describe(values):
    values = sorted(values)
    n = len(values)

    def pct(p):
        if n == 0:
            return None
        k = max(0, min(n - 1, int(round(p / 100.0 * (n - 1)))))
        return values[k]

    mean = statistics.fmean(values) if n else None
    stddev = statistics.stdev(values) if n > 1 else 0.0
    sem = stddev / math.sqrt(n) if n > 1 else None
    half = t_quantile(0.975, n - 1) * sem if n > 1 else None
    return {
        "n": n,
        "mean": mean,
        "median": statistics.median(values) if n else None,
        "p10": pct(10), "p90": pct(90), "p99": pct(99),
        "min": values[0] if n else None, "max": values[-1] if n else None,
        "stddev": stddev,
        "sem": sem,
        "ci95_mean": [mean - half, mean + half] if half is not None else None,
    }


def nearest_effort(target, per_effort, key):
    """Effort whose statistic ``key`` is closest to ``target`` plus a log-linear interpolation."""
    pairs = sorted((e, s[key]) for e, s in per_effort.items() if s[key] is not None)
    if not pairs or target is None:  # a VDF-only or an Equi-X-only run
        return {"effort": None, "effort_value_s": None, "target_s": target,
                "interpolated_effort": None}
    best = min(pairs, key=lambda p: abs(p[1] - target))
    interp = None
    for (e0, v0), (e1, v1) in zip(pairs, pairs[1:]):
        if min(v0, v1) <= target <= max(v0, v1) and v0 != v1:
            frac = (target - v0) / (v1 - v0)
            interp = e0 + frac * (e1 - e0)
            break
    return {"effort": best[0], "effort_value_s": best[1], "target_s": target,
            "interpolated_effort": interp}


def fmt_ms(x):
    return "   n/a " if x is None else f"{x * 1000:7.2f}"


def run(args):
    busy = busy_processes()
    if busy and not args.allow_busy:
        print("Refusing to start: other test/experiment processes are running on this host:",
              file=sys.stderr)
        for line in busy:
            print("  " + line, file=sys.stderr)
        return 3
    efforts = [int(x) for x in args.efforts.split(",") if x]
    if any(e < 1 for e in efforts) or len(set(efforts)) != len(efforts):
        raise SystemExit("--efforts must be distinct positive integers")
    vdf_n = args.n if args.vdf_n is None else args.vdf_n
    if vdf_n < 0 or args.warmup < 0:
        raise SystemExit("--vdf-n and --warmup must be non-negative")
    loadavg_start = os.getloadavg()
    affinity = pin_to_core(args.core)
    out = pathlib.Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    N, g = read_params(args.params_file)

    library, source, _tried = resolve_library_path(args.library)
    client = EquixBackend(hashx_mode=args.mode, library_path=library, workers=1, role="client")
    verifier = None
    try:
        client.start()
        # The verifier: a server-role backend on the same resolved library. It forks no
        # process and starts no thread; it only allocates verify contexts.
        verifier = EquixBackend(hashx_mode=args.mode, library_path=library, role="server")
        verifier.start()
        summary = client.lifecycle_summary()
        verifier_so_sha256 = verifier.lifecycle_summary()["library_so_sha256"]
        if verifier_so_sha256 != summary["library_so_sha256"]:
            raise SystemExit(f"the Equi-X verifier loaded so_sha256 {verifier_so_sha256}, the solver "
                             f"so_sha256 {summary['library_so_sha256']}; refusing to measure")
        library_summary = {
            "library_path": summary["library_path"], "library_path_source": source,
            "library_so_sha256": summary["library_so_sha256"], "abi_revision": summary["abi_revision"],
            "hashx_mode": args.mode,
        }
        env = environment_block(args.core, affinity, library_summary, args)

        schedule = [("vdf", args.base_t, i) for i in range(vdf_n)]
        for e in efforts:
            schedule += [("equix", e, i) for i in range(args.n)]
        rng.shuffle(schedule)
        # warm-up samples run first and are shuffled after the measured schedule, so a run
        # without them draws exactly the schedule and challenge ids it always drew
        warmup = [("vdf", args.base_t, i) for i in range(args.warmup if vdf_n else 0)]
        for e in efforts:
            warmup += [("equix", e, i) for i in range(args.warmup)]
        rng.shuffle(warmup)
        plan = [("warmup", *item) for item in warmup] + [("measured", *item) for item in schedule]

        raw_path, report_path = output_paths(args)
        values = {("vdf", "eval"): [], ("vdf", "proof"): [], ("vdf", "total"): []}
        values.update({("equix", e): [] for e in efforts})
        failures = []
        verification_failures = []
        warmup_verification_failures = []
        verified = {"vdf": 0, "equix": 0}
        steady_warmup.maybe_warm_up(f"{args.run_id} interleaved", [args.core])   # owner Q4
        t_begin = time.monotonic()
        input_ids = {}
        print(f"[calibrate] {len(plan)} samples ({len(warmup)} warm-up) on core {args.core}; "
              f"arms interleaved (seed {args.seed})", file=sys.stderr)
        with open(raw_path, "x", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=RAW_FIELDS)
            w.writeheader()
            for order, (phase, arm, point, sample) in enumerate(plan):
                steady_warmup.sample_gap()   # stage 8 (F-26): the in-run idle gap, cold regime
                measured = phase == "measured"
                row = {"order": order, "arm": arm, "point": point, "sample": sample,
                       "ts_monotonic": f"{time.monotonic() - t_begin:.6f}", "phase": phase}
                ok = reason = None  # stays None for an unsolved Equi-X sample (nothing to verify)
                if arm == "vdf":
                    x, input_id = vdf_input(N, g, args.fresh_inputs)
                    ev, pr, tot, y, pi = vdf_sample(N, x, point)
                    # verified after the timed region; the seeded RNG is not consumed
                    ok = vdf_lib.verify_wesolowski_proof(N, x, point, y, pi) is True
                    reason = "ok" if ok else "proof_invalid"
                    if ok and measured:
                        values[("vdf", "eval")].append(ev)
                        values[("vdf", "proof")].append(pr)
                        values[("vdf", "total")].append(tot)
                    row.update(value_s=f"{tot:.9f}", vdf_eval_s=f"{ev:.9f}", vdf_proof_s=f"{pr:.9f}",
                               vdf_total_s=f"{tot:.9f}")
                else:
                    wall, result, ctx, work = equix_sample(client, point, rng, args.solve_deadline_s,
                                                           fresh=args.fresh_inputs)
                    input_id = ctx.challenge_id.hex()
                    row.update(value_s=f"{wall:.9f}", equix_solve_wall_s=f"{result.solve_wall_s:.9f}",
                               equix_solve_cpu_s=(f"{result.solve_cpu_s:.9f}" if result.solve_cpu_s is not None else ""),
                               equix_attempts=result.attempts_total, equix_outcome=result.outcome)
                    if result.outcome == "solved":
                        # verified after the timed region; the seeded RNG is not consumed
                        check = verifier.verify(ctx, work, result.solution_payload)
                        ok, reason = check.valid is True, check.reason
                        if ok and measured:
                            values[("equix", point)].append(wall)
                    else:
                        failures.append({"effort": point, "sample": sample, "outcome": result.outcome,
                                         "phase": phase})
                row["input_id"] = input_id
                input_ids.setdefault((arm, point), []).append(input_id)
                if ok is not None:
                    row.update(verified="true" if ok else "false", verify_reason=reason)
                    if ok:
                        verified[arm] += 1
                    elif measured:
                        verification_failures.append({"arm": arm, "point": point, "sample": sample,
                                                      "order": order, "reason": reason})
                    else:
                        warmup_verification_failures.append({
                            "arm": arm, "point": point, "sample": sample, "order": order,
                            "reason": reason})
                w.writerow(row)
                if args.progress and order % args.progress == 0:
                    print(f"[calibrate] {order}/{len(plan)}", file=sys.stderr)
        client.close()
        elapsed = time.monotonic() - t_begin
    finally:
        client.close()  # idempotent; reached early only when a step above failed
        if verifier is not None:
            verifier.close()

    vdf_stats = {k[1]: describe(v) for k, v in values.items() if k[0] == "vdf"}
    equix_stats = {k[1]: describe(v) for k, v in values.items() if k[0] == "equix"}
    matches = {
        "E_for_vdf_eval_mean": nearest_effort(vdf_stats["eval"]["mean"], equix_stats, "mean"),
        "E_for_vdf_total_mean": nearest_effort(vdf_stats["total"]["mean"], equix_stats, "mean"),
        "E_for_vdf_eval_median": nearest_effort(vdf_stats["eval"]["median"], equix_stats, "median"),
        "E_for_vdf_total_median": nearest_effort(vdf_stats["total"]["median"], equix_stats, "median"),
    }
    every_failure = verification_failures + warmup_verification_failures
    report = {
        "schema": "pow-vs-vdf-calibration/v1",
        "run_id": args.run_id,
        "config": {"n": args.n, "efforts": efforts, "base_t": args.base_t, "seed": args.seed,
                   "core": args.core, "mode": args.mode, "solve_deadline_s": args.solve_deadline_s,
                   "interleaved": True},
        "sampling": {
            "vdf_n": vdf_n, "equix_n_per_effort": args.n if efforts else 0,
            "warmup_per_point": args.warmup, "warmup_rows": len(warmup),
            "measured_rows": len(schedule), "fresh_inputs": args.fresh_inputs,
            "vdf_input": ("derive_vdf_input_x with a random 16-byte nonce id per sample"
                          if args.fresh_inputs else "g of --params-file for every sample"),
            "equix_challenge_id": ("secrets.token_bytes(16) per sample" if args.fresh_inputs
                                   else "the seeded RNG"),
            "distinct_inputs": {f"{arm}:{point}": {"rows": len(ids), "distinct": len(set(ids))}
                                for (arm, point), ids in sorted(input_ids.items(),
                                                                key=lambda kv: (kv[0][0], kv[0][1]))},
            "statistics_over": "measured rows that passed verification",
        },
        "timed_regions": TIMED_REGIONS,
        "loadavg": {"start": list(loadavg_start), "end": list(os.getloadavg())},
        "environment": env,
        "elapsed_s": elapsed,
        "vdf": vdf_stats,
        "equix": {str(e): s for e, s in equix_stats.items()},
        "equix_failures": failures,
        "matches": matches,
        "raw_csv": str(raw_path),
        "verification": {
            "vdf_verifier": "src.vdf.wesolowski_library.verify_wesolowski_proof",
            "equix_verifier": "EquixBackend(role=server).verify",
            "verifier_library_so_sha256": verifier_so_sha256,
            "inside_timed_region": False,
            "verified": verified,
            "failed": len(every_failure),
        },
        "verification_failures": verification_failures,
        "warmup_verification_failures": warmup_verification_failures,
        "status": "verification_failed" if every_failure else "complete",
    }
    if getattr(args, "layout_resolution", None) is not None:  # E14: the default --out-dir
        report["results_layout"] = layout_block(args)
    with open(report_path, "x") as fh:
        fh.write(json.dumps(report, indent=1, default=str) + "\n")
    print_table(report)
    print(f"\nraw samples: {raw_path}\nsummary:     {report_path}")
    return 1 if every_failure else 0


def print_table(report):
    env = report["environment"]
    print(f"\n== PoW(Equi-X) vs VDF client cost  run {report['run_id']}  "
          f"core {env['pinned_core']}  governor {env['cpu_governor']}  commit {env['git_commit'][:12]}")
    print(f"   cpu: {env['cpu_model']}   library: {env['library']['library_path']} "
          f"(sha256 {env['library']['library_so_sha256'][:12]}…, {env['library']['library_path_source']})")
    print(f"   n={report['config']['n']} per point, {report['elapsed_s']:.1f}s total\n")
    hdr = f"{'point':>18} {'n':>4} {'mean':>8} {'median':>8} {'p10':>8} {'p90':>8} {'p99':>8} {'min':>8} {'max':>8} {'stdev':>8}   [ms]"
    print(hdr)
    for name in ("eval", "proof", "total"):
        s = report["vdf"][name]
        print(f"{'VDF T=' + str(report['config']['base_t']) + ' ' + name:>18} {s['n']:>4} "
              + " ".join(fmt_ms(s[k]) for k in ("mean", "median", "p10", "p90", "p99", "min", "max", "stddev")))
    for e, s in sorted(report["equix"].items(), key=lambda kv: int(kv[0])):
        print(f"{'Equi-X E=' + e:>18} {s['n']:>4} "
              + " ".join(fmt_ms(s[k]) for k in ("mean", "median", "p10", "p90", "p99", "min", "max", "stddev")))
    m = report["matches"]
    print("\n== candidate matches (no choice made)")
    print(f"   E matched to VDF eval  MEAN  {fmt_ms(m['E_for_vdf_eval_mean']['target_s'])} ms -> "
          f"E={m['E_for_vdf_eval_mean']['effort']} (mean {fmt_ms(m['E_for_vdf_eval_mean'].get('effort_value_s'))} ms; "
          f"interpolated E≈{_fmt_e(m['E_for_vdf_eval_mean']['interpolated_effort'])})")
    print(f"   E matched to VDF total MEAN  {fmt_ms(m['E_for_vdf_total_mean']['target_s'])} ms -> "
          f"E={m['E_for_vdf_total_mean']['effort']} (mean {fmt_ms(m['E_for_vdf_total_mean'].get('effort_value_s'))} ms; "
          f"interpolated E≈{_fmt_e(m['E_for_vdf_total_mean']['interpolated_effort'])})")
    print(f"   reference, median-matched: eval -> E={m['E_for_vdf_eval_median']['effort']}, "
          f"total -> E={m['E_for_vdf_total_median']['effort']}")
    if report["equix_failures"]:
        print(f"   WARNING: {len(report['equix_failures'])} Equi-X samples did not solve (excluded)")
    if report["verification_failures"]:
        print(f"   WARNING: {len(report['verification_failures'])} samples failed verification (excluded)")
    if report["warmup_verification_failures"]:
        print(f"   WARNING: {len(report['warmup_verification_failures'])} warm-up samples failed "
              "verification")
    print("\n== 95 % Student-t intervals of the mean [ms]")
    for name in ("eval", "total"):
        s = report["vdf"][name]
        if s["ci95_mean"]:
            print(f"   VDF {name:>5}: {fmt_ms(s['mean'])} [{fmt_ms(s['ci95_mean'][0])}, "
                  f"{fmt_ms(s['ci95_mean'][1])}]  n={s['n']}")
    for e, s in sorted(report["equix"].items(), key=lambda kv: int(kv[0])):
        if s["ci95_mean"]:
            print(f"   Equi-X E={e}: {fmt_ms(s['mean'])} [{fmt_ms(s['ci95_mean'][0])}, "
                  f"{fmt_ms(s['ci95_mean'][1])}]  n={s['n']}")


def _fmt_e(x):
    return "n/a" if x is None else f"{x:.1f}"


# --- micro-benchmarks (E14, T8) --------------------------------------------------------

BENCHMARKS = ("workers", "vdf-t-series", "vdf-cpuset", "vdf-instances")


def int_list(text, what):
    """A comma list of distinct positive integers."""
    try:
        values = [int(x) for x in text.split(",") if x.strip()]
    except ValueError:
        raise ValueError(f"{what} must be a comma list of integers, got {text!r}") from None
    if not values or min(values) < 1 or len(set(values)) != len(values):
        raise ValueError(f"{what} must be distinct positive integers, got {text!r}")
    return values


def parse_cpus(text, what):
    """A cpulist option (the kernel's spelling, e.g. 2-5,8) as a sorted list of cpus."""
    try:
        return cpu_topology.parse_cpulist(text, what)
    except cpu_topology.TopologyError as exc:
        raise ValueError(exc.detail) from None


def _first_cpus(cpus, n, by):
    if len(cpus) < n:
        raise ValueError(f"--cpus {cpu_topology.cpulist(cpus)} has {len(cpus)} cpus; {by} "
                         f"needs {n}")
    return cpus[:n]


def benchmark_of(args):
    """The micro-benchmark the options select, as a dict, or None for the interleaved run.
    Two benchmarks, an option of another one or a bad list raise ValueError."""
    chosen = [name for name, given in (
        ("workers", args.workers is not None or args.work_params is not None
         or args.arm != "equix"),
        ("vdf-t-series", args.vdf_t_series is not None),
        ("vdf-cpuset", args.vdf_cpuset is not None),
        ("vdf-instances", args.vdf_instances is not None)) if given]
    if len(chosen) > 1:
        raise ValueError("one benchmark per run, got " + " and ".join(chosen))
    name = chosen[0] if chosen else None
    owners = (("--calibration-file", args.calibration_file is not None, ("workers",)),
              ("--allow-test-calibration", args.allow_test_calibration, ("workers",)),
              ("--cpus", args.cpus is not None, ("workers", "vdf-instances")),
              ("--topology-root", args.topology_root is not None, BENCHMARKS),
              ("--efforts", args.efforts is not None, (None,)),
              ("--vdf-n", args.vdf_n is not None, (None,)),
              ("--base-t", args.base_t is not None, (None, "vdf-cpuset", "vdf-instances")),
              ("--library", args.library is not None, (None, "workers")),
              ("--vdf-evaluator", args.vdf_evaluator is not None, ("vdf-t-series", "vdf-cpuset")),
              ("--dispatcher-cpu", args.dispatcher_cpu is not None, ("workers",)))
    misplaced = [opt for opt, given, benchmarks in owners if given and name not in benchmarks]
    if name == "workers" and args.arm == "hashcash" and args.library is not None:
        misplaced.append("--library")
    if misplaced:
        raise ValueError(f"{', '.join(misplaced)}: not an option of "
                         f"{name or 'the interleaved run'}")
    if name is None:
        return None
    t = DEFAULT_BASE_T if args.base_t is None else args.base_t
    cpus = [args.core] if args.cpus is None else parse_cpus(args.cpus, "--cpus")
    if name == "workers":
        if args.calibration_file is None:
            raise ValueError("a worker sweep needs --calibration-file: its record maps each W "
                             "to the work")
        ks = int_list(args.workers or "1", "--workers")
        worker_cpus = _first_cpus(cpus, max(ks), "--workers")
        if args.dispatcher_cpu is not None and args.dispatcher_cpu in worker_cpus:
            # A2 condition 5 (owner): the dispatcher's core is disjoint from the k worker cores
            raise ValueError(f"--dispatcher-cpu {args.dispatcher_cpu} is one of the worker cpus "
                             f"{cpu_topology.cpulist(worker_cpus)}; the dispatcher needs a core "
                             "of its own")
        return {"benchmark": name, "workers": ks,
                "work_params": int_list(args.work_params or DEFAULT_WORK_PARAMS, "--work-params"),
                "cpus": worker_cpus, "dispatcher_cpu": args.dispatcher_cpu}
    if name == "vdf-instances":
        ks = int_list(args.vdf_instances, "--vdf-instances")
        return {"benchmark": name, "instances": ks, "t": t,
                "cpus": _first_cpus(cpus, max(ks), "--vdf-instances")}
    if name == "vdf-t-series":
        ts = int_list(args.vdf_t_series, "--vdf-t-series")
        return {"benchmark": name, "t_values": ts, "cpus": [args.core],
                "cells": [(f"T={v}", v, [args.core]) for v in ts]}
    cpuset = parse_cpus(args.vdf_cpuset, "--vdf-cpuset")
    if len(cpuset) < 2:
        raise ValueError(f"--vdf-cpuset {args.vdf_cpuset} has one cpu; it is compared with the "
                         "one-core cell on --core")
    return {"benchmark": name, "t": t, "vdf_cpuset": cpuset, "cpus": sorted({args.core, *cpuset}),
            "cells": [("core", t, [args.core]), ("cpuset", t, cpuset)]}


def output_subdir(args, bench):
    """The run's subdirectory in the results layout: its benchmark (a sweep's by arm)."""
    if bench is None:
        return LAYOUT_INTERLEAVED
    return f"workers-{args.arm}" if bench["benchmark"] == "workers" else bench["benchmark"]


def layout_block(args):
    """The class of a run whose --out-dir came from the results layout, where the class came
    from, and the host facts every run manifest records."""
    return {"kind": args.kind, **dict(results_layout.manifest_items(args.layout_resolution))}


def check_benchmark_cpus(cpus, root):
    """The benchmark's cpus must be distinct physical cores on one NUMA node, online, inside
    the effective cpuset (cpu_topology.check_layout, one role per cpu) and inside this
    process's affinity. Returns the summary's topology entry; SystemExit names every problem."""
    cpus = sorted(set(cpus))
    allowed = os.sched_getaffinity(0)
    outside = [c for c in cpus if c not in allowed]
    if outside:
        raise SystemExit(f"cpus {cpu_topology.cpulist(outside)} are outside this process's "
                         f"affinity {cpu_topology.cpulist(allowed)}")
    try:
        snap = cpu_topology.read_topology(root)
    except cpu_topology.TopologyError as exc:
        raise SystemExit(f"cannot read the cpu topology under {root}: {exc}") from None
    roles = {f"slot{i}": {cpu} for i, cpu in enumerate(cpus)}
    problems = cpu_topology.check_layout(snap, roles, TOPOLOGY_POLICY)
    if problems:
        raise SystemExit(f"refusing cpus {cpu_topology.cpulist(cpus)}: they must be distinct "
                         "physical cores on one NUMA node: "
                         + "; ".join(f"{p['code']}: {p['detail']}" for p in problems))
    return {"schema": snap["schema"], "sha256": cpu_topology.snapshot_sha256(snap),
            "policy": TOPOLOGY_POLICY, "cpus": cpus,
            "siblings": {str(c): snap["cpus"][str(c)]["siblings"] for c in cpus},
            "snapshot": snap}


def require_one_thread(what):
    """The solver and instance processes fork from this process, which must then have one
    thread: a fork from a threaded process may deadlock (and a backend queue starts one)."""
    if threading.active_count() != 1:
        raise SystemExit(f"refusing to fork {what}: this process runs "
                         f"{threading.active_count()} threads")


def ratio(num, den):
    return None if num is None or not den else num / den


def ols(xs, ys):
    """Least squares y = a + c*x: n, intercept, slope and R^2; None without two distinct x."""
    if len(xs) < 2 or len(set(xs)) < 2:
        return None
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    intercept = my - slope * mx
    ss_tot = sum((y - my) ** 2 for y in ys)
    ss_res = sum((y - intercept - slope * x) ** 2 for x, y in zip(xs, ys))
    return {"n": len(xs), "intercept": intercept, "slope": slope,
            "r_squared": 1.0 - ss_res / ss_tot if ss_tot > 0 else None}


def geometric_median(q):
    """The median number of nonces to a first success, geometric on 1, 2, ... with
    per-nonce success probability q."""
    n = 1
    while 1.0 - (1.0 - q) ** n < 0.5:
        n += 1
    return n


def round_model(q, a, c, k):
    """§10.2's round model: k workers need ceil(N/k) rounds of the indivisible per-nonce
    solve, N geometric(q), and a challenge takes a + c * rounds. S(k) at the median N (the
    median of a monotone function of N) and from the mean rounds,
    E[ceil(N/k)] = 1 / (1 - (1 - q)^k)."""
    n_median = geometric_median(q)
    rounds_mean = 1.0 / (1.0 - (1.0 - q) ** k)
    return {"rounds_median": math.ceil(n_median / k), "rounds_mean": rounds_mean,
            "S_median": ratio(a + c * n_median, a + c * math.ceil(n_median / k)),
            "S_mean": ratio(a + c / q, a + c * rounds_mean)}


def record_q(effort, solutions_per_call):
    """RM-1 (c), owner 2026-10-15: the record's per-nonce success probability (§10.2),
    q = 1 - (1 - p_E)^s, s solutions per call each passing the effort test with p_E =
    p_effort(E), the construction's exact probability (about 1/E)."""
    return 1.0 - (1.0 - float(p_effort(effort))) ** solutions_per_call


def record_solutions_per_call(record):
    """The record's mean solutions per equix_solve call (``solutions_per_solve_mean``, a
    decimal string), or None when the record has none; read before any sample."""
    value = record.backend_payload.get("solutions_per_solve_mean")
    if value is None:
        return None
    try:
        s = float(value)
    except (TypeError, ValueError):
        s = math.nan
    if not math.isfinite(s) or s <= 0:
        raise SystemExit(f"--calibration-file {record.calibration_id}: solutions_per_solve_mean "
                         f"{value!r} is not a positive number")
    return s


def nearest_rank(values, p):
    """The nearest-rank p-quantile of sorted ``values`` (mirrored, aggregate_campaign)."""
    return values[max(1, math.ceil(p * len(values))) - 1]


def bootstrap_ci(statistic, samples, *, replicates=None, seed=None, allow_infinite=False):
    """The percentile bootstrap interval of ``statistic(*samples)`` (mirrored,
    aggregate_campaign.bootstrap_ci): each replicate resamples every sample, sorted, with
    replacement (random.Random(seed).choices, the samples in order), and the interval is the
    nearest-rank 2.5 % and 97.5 % percentiles of the replicate values (ranks 250 and 9 750
    of 10 000: TAIL). None when a sample is empty or a replicate has no value; with
    ``allow_infinite`` a replicate value may be +inf, never NaN."""
    replicates = BOOTSTRAP_REPLICATES if replicates is None else replicates
    rng = random.Random(BOOTSTRAP_SEED if seed is None else seed)
    samples = [sorted(s) for s in samples]
    if not replicates or any(not s for s in samples):
        return None
    choices, values = rng.choices, []
    for _ in range(replicates):
        value = statistic(*(choices(s, k=len(s)) for s in samples))
        if value is None or math.isnan(value) or (math.isinf(value) and not allow_infinite):
            return None
        values.append(value)
    values.sort()
    return [nearest_rank(values, TAIL), nearest_rank(values, 1 - TAIL)]


def median_ratio(a, b):
    """median(a) / median(b), None when the denominator is 0 (mirrored)."""
    denominator = statistics.median(b)
    return statistics.median(a) / denominator if denominator else None


def mean_ratio(a, b):
    """mean(a) / mean(b), None when the denominator is 0."""
    denominator = statistics.fmean(b)
    return statistics.fmean(a) / denominator if denominator else None


def interleaved_plan(rng, cells, n, warmup):
    """Every cell's warm-up samples, then its measured ones, each set in one permutation of
    the seeded RNG (the measured set drawn first, as in the run above)."""
    schedule = [(cell, i) for cell in cells for i in range(n)]
    rng.shuffle(schedule)
    warm = [(cell, i) for cell in cells for i in range(warmup)]
    rng.shuffle(warm)
    return [("warmup", c, i) for c, i in warm] + [("measured", c, i) for c, i in schedule]


def _f9(x):
    return "" if x is None else f"{x:.9f}"


def _json_or_blank(x):
    return "" if x is None else json.dumps(x)


class _Child:
    """A forked helper process and this process's end of its pipe: the solver process of one
    k, or one VDF instance. A pipe starts no thread, so the next fork stays safe."""

    def __init__(self, mp, name, target, args):
        self.name, self.info, self.final = name, None, None
        self.conn, child_end = mp.Pipe()
        self.proc = mp.Process(target=target, args=(child_end, *args), name=name)
        self.proc.start()
        child_end.close()

    def receive(self, timeout_s):
        """The process's next message; SystemExit when it fails, exits or stays silent."""
        if not self.conn.poll(timeout_s):
            raise SystemExit(f"{self.name}: no answer within {timeout_s:.0f} s")
        try:
            msg = self.conn.recv()
        except EOFError:
            self.proc.join(timeout=CHILD_TIMEOUT_S)
            raise SystemExit(f"{self.name} exited (exit code {self.proc.exitcode})") from None
        if msg[0] == "failed":
            raise SystemExit(f"{self.name} failed: {msg[1]}")
        return msg

    def stop(self):
        """Ask the process to stop, keep its last message, then reap it. Never raises."""
        if self.conn.closed:
            return
        try:
            self.conn.send(("stop",))
            while self.conn.poll(CHILD_TIMEOUT_S):
                self.final = self.conn.recv()
        except (EOFError, OSError):
            pass
        self.proc.join(timeout=CHILD_TIMEOUT_S)
        if self.proc.is_alive():
            self.proc.terminate()
            self.proc.join(timeout=CHILD_TIMEOUT_S)
        self.conn.close()


def _client_backend(arm, k, mode, library):
    """A client backend with a persistent pool of k workers, with the split client's options."""
    if arm == "equix":
        return EquixBackend(hashx_mode=mode, library_path=library, workers=k, role="client")
    return HashcashBackend(batch_size=HASHCASH_BATCH_SIZE, workers=k, role="client")


def move_dispatcher(backend, cpu):
    """C1 (A2 condition 5): every thread of this solver process, the dispatcher, to ``cpu`` once
    its pool's workers have inherited the k cpus. An affinity is per thread on Linux, and a
    backend queue may already run a feeder thread. Returns where the threads and workers run."""
    if backend.lifecycle_summary().get("solver_lifecycle") != "persistent":
        # per-challenge workers fork from the dispatcher at every solve: they would share its cpu
        raise RuntimeError("--dispatcher-cpu needs a persistent worker pool")
    for tid in os.listdir("/proc/self/task"):
        try:
            os.sched_setaffinity(int(tid), {cpu})
        except ProcessLookupError:    # a thread that has just exited
            pass
    threads = {}
    for tid in sorted(os.listdir("/proc/self/task"), key=int):
        try:
            threads[tid] = sorted(os.sched_getaffinity(int(tid)))
        except ProcessLookupError:
            pass
    return {"dispatcher_cpu": cpu, "dispatcher_threads": threads,
            "workers": {str(pid): sorted(os.sched_getaffinity(pid))
                        for pid in backend.lifecycle_summary()["worker_pids"]}}


def _solver_process(conn, arm, k, cpus, mode, library, dispatcher_cpu=None):
    """The solver of one k, a forked child: pinned to the k cpus before its persistent pool
    starts, so the k workers inherit that cpuset. It times each solve() and answers. C1: with
    ``dispatcher_cpu`` it then moves itself to that cpu (move_dispatcher)."""
    backend = None
    try:
        os.sched_setaffinity(0, set(cpus))
        backend = _client_backend(arm, k, mode, library)
        backend.start()
        affinity = sorted(os.sched_getaffinity(0))
        placement = None if dispatcher_cpu is None else move_dispatcher(backend, dispatcher_cpu)
        conn.send(("ready", backend.lifecycle_summary(), affinity, placement))
        while True:
            msg = conn.recv()
            if msg[0] != "solve":
                break
            _, ctx, work, deadline_s = msg
            t0 = time.perf_counter()
            result = backend.solve(ctx, work, workers=k,
                                   deadline_monotonic=time.monotonic() + deadline_s)
            elapsed = time.perf_counter() - t0
            # OPEN-7b (owner 2026-11-08, workaround): after the timed region, merge the attempts
            # of the workers drained after the first solution (F-03); the timings are unchanged
            result = backend.complete_counts(result)
            conn.send(("result", elapsed, result))
        backend.close()
        conn.send(("closed", backend.lifecycle_summary()))
    except Exception as exc:  # reported; the parent stops the run
        try:
            conn.send(("failed", f"{type(exc).__name__}: {exc}"))
        except OSError:
            pass
    finally:
        if backend is not None:
            backend.close()
        conn.close()


def _vdf_instance(conn, barrier, cpus, N):
    """One VDF instance of a --vdf-instances pool, a forked child pinned to the pool's cpuset:
    per batch it waits at the pool's barrier, then times the evaluation and the proof."""
    try:
        os.sched_setaffinity(0, set(cpus))
        conn.send(("ready", os.getpid(), sorted(os.sched_getaffinity(0))))
        while True:
            msg = conn.recv()
            if msg[0] != "eval":
                break
            _, x, T = msg
            barrier.wait(timeout=CHILD_TIMEOUT_S)
            t0 = time.perf_counter()
            y = vdf_lib.evaluate_vdf(N, x, T)
            t1 = time.perf_counter()
            pi = vdf_lib.generate_wesolowski_proof(N, x, T, y)[0]
            t2 = time.perf_counter()
            conn.send(("done", t0, t1, t2, y, pi))
    except Exception as exc:  # reported; the parent stops the run
        try:
            conn.send(("failed", f"{type(exc).__name__}: {exc}"))
        except OSError:
            pass
    finally:
        conn.close()


def refuse_if_busy(args):
    """3, with the processes on stderr, when other experiment or test processes run."""
    busy = busy_processes()
    if busy and not args.allow_busy:
        print("Refusing to start: other test/experiment processes are running on this host:",
              file=sys.stderr)
        for line in busy:
            print("  " + line, file=sys.stderr)
        return 3
    return None


def warm_cpus(bench):
    """Owner Q4: the cpus a benchmark's warm-up loads: its cpus and its dispatcher's."""
    dispatcher = bench.get("dispatcher_cpu")
    return sorted(set(bench["cpus"]) | ({dispatcher} if dispatcher is not None else set()))


def run_benchmark(args, bench):
    refused = refuse_if_busy(args)
    if refused is not None:
        return refused
    if args.n < 1 or args.warmup < 0:
        raise SystemExit("--n must be positive and --warmup non-negative")
    loadavg_start = os.getloadavg()
    dispatcher = bench.get("dispatcher_cpu")
    # C1 (A2 condition 5): the dispatcher's cpu is checked with the workers' as a distinct
    # physical core, and this process (it verifies between solves) waits on it, off their cores
    checked = bench["cpus"] if dispatcher is None else bench["cpus"] + [dispatcher]
    topology = check_benchmark_cpus(checked, args.topology_root or "/")
    if dispatcher is None:
        os.sched_setaffinity(0, set(bench["cpus"]))  # this process stays on the checked cpus
    else:
        os.sched_setaffinity(0, {dispatcher})
    pathlib.Path(args.out_dir).mkdir(parents=True, exist_ok=True)
    runner = {"workers": run_workers, "vdf-instances": run_vdf_instances}.get(
        bench["benchmark"], run_vdf_cells)
    return runner(args, bench, topology, loadavg_start)


def benchmark_report(args, bench, *, config, sampling, timed_regions, loadavg_start, env,
                     topology, elapsed, raw_path, verifier):
    """The summary fields every benchmark has."""
    return {"schema": BENCHMARK_SCHEMA, "benchmark": bench["benchmark"], "run_id": args.run_id,
            "config": config, "sampling": sampling, "timed_regions": timed_regions,
            "loadavg": {"start": list(loadavg_start), "end": list(os.getloadavg())},
            "environment": env, "topology": topology, "elapsed_s": elapsed,
            "raw_csv": str(raw_path), "verification": {"verifier": verifier}}


def sampling_block(args, cells, plan, unit):
    return {"per_cell": args.n, "unit": unit, "warmup_per_cell": args.warmup,
            "warmup_rows": sum(1 for p in plan if p[0] == "warmup"),
            "measured_rows": sum(1 for p in plan if p[0] == "measured"), "cells": cells,
            "fresh_inputs": args.fresh_inputs, "seed": args.seed,
            "order": "one seeded permutation of every cell's measured samples, after one of "
                     "their warm-up samples",
            "statistics_over": "measured samples that passed verification"}


def finish_benchmark(args, report, verified, failed, warmup_failed):
    """Completes, writes (exclusively) and prints the summary: 1 when a sample failed
    verification, else 0."""
    every = failed + warmup_failed
    report["verification"].update(inside_timed_region=False, verified=verified,
                                  failed=len(every))
    report.update(verification_failures=failed, warmup_verification_failures=warmup_failed,
                  intervals=INTERVALS_NOTE,
                  results_layout=layout_block(args) if args.layout_resolution else None,
                  status="verification_failed" if every else "complete")
    _raw_path, report_path = output_paths(args)
    with open(report_path, "x") as fh:
        fh.write(json.dumps(report, indent=1, default=str) + "\n")
    print_benchmark(report)
    print(f"\nraw samples: {report['raw_csv']}\nsummary:     {report_path}")
    return 1 if every else 0


def load_record(args, backend):
    """The sweep's calibration record, loaded as the PoW client loads it: a frozen record,
    unless --allow-test-calibration."""
    try:
        return load_calibration(args.calibration_file, backend=backend,
                                allow_non_experimental=args.allow_test_calibration)
    except CalibrationError as exc:
        raise SystemExit(f"--calibration-file {args.calibration_file}: {exc}") from None


def record_block(args, record):
    return {"path": str(args.calibration_file), "sha256": sha256_file(args.calibration_file),
            "calibration_id": record.calibration_id, "backend": record.backend,
            "calibration_digest": calibration_digest(record).hex(),
            "test_record_allowed": args.allow_test_calibration}


def cell_label(w, k):
    return f"W={w},k={k}"


def work_fields(work):
    """The work of one W, as the summary records it."""
    if isinstance(work, EquixWork):
        return {"effort": work.effort,
                "intended_expected_solutions": work.intended_expected_solutions}
    return {"intended_expected_hashes": work.intended_expected_hashes,
            "target_hex": format(work.target, "x")}


def solver_library(arm, verifier, solvers, source):
    """What the sweep measures. Equi-X: every solver process loaded the verifier's library
    (one so_sha256), else the run stops before its first sample."""
    if arm == "hashcash":
        return {"backend": verifier.name, "hash_fn": "sha256", "batch_size": HASHCASH_BATCH_SIZE}
    summary = verifier.lifecycle_summary()
    for solver in solvers.values():
        got = solver.info["lifecycle_at_start"]["library_so_sha256"]
        if got != summary["library_so_sha256"]:
            raise SystemExit(f"{solver.name} loaded so_sha256 {got}, the verifier so_sha256 "
                             f"{summary['library_so_sha256']}; refusing to measure")
    return {"library_path": summary["library_path"], "library_path_source": source,
            "library_so_sha256": summary["library_so_sha256"],
            "abi_revision": summary["abi_revision"], "hashx_mode": summary.get("hashx_mode")}


def sweep_columns(wall, result, metrics, ttf, drain):
    """A sweep row's measured columns: the times, the per-worker lists and the backend's whole
    metrics object (as JSON)."""
    return {"outcome": result.outcome, "value_s": _f9(wall),
            "solve_wall_s": _f9(result.solve_wall_s), "time_to_first_solution_s": _f9(ttf),
            "post_winner_drain_s": _f9(drain),
            "solver_dispatch_overhead_s": _f9(metrics.get("solver_dispatch_overhead_s")),
            "result_collection_wait_s": _f9(metrics.get("result_collection_wait_s")),
            "solve_cpu_s": _f9(result.solve_cpu_s),
            "attempts_total": "" if result.attempts_total is None else result.attempts_total,
            **{key: _json_or_blank(metrics.get(key)) for key in (
                "hashes_attempted_per_worker", "nonces_tried_per_worker",
                "solutions_examined_per_worker", "native_call_ms_max_per_worker")},
            "winner_worker": "" if metrics.get("winner_worker") is None
            else metrics["winner_worker"],
            "backend_metrics": json.dumps(metrics, sort_keys=True, default=str)}


def add_to_cell(series, wall, result, metrics, ttf, drain):
    """A verified measured challenge's values, into its cell's series."""
    nonces = metrics.get("nonces_tried_per_worker")
    for key, value in (("time_to_first_solution_s", ttf), ("solve_wall_s", result.solve_wall_s),
                       ("post_winner_drain_s", drain),
                       ("solver_dispatch_overhead_s", metrics.get("solver_dispatch_overhead_s")),
                       ("value_s", wall), ("attempts_total", result.attempts_total),
                       ("result_collection_wait_s", metrics.get("result_collection_wait_s")),
                       ("nonces_total", None if nonces is None else sum(nonces))):
        if value is not None:
            series[key].append(value)


def scaling_block(cells, ws, ks):
    """Per W and k: S(k) = median T(1)/median T(k), the mean ratio and E(k) = S(k)/k, on the
    primary time and on solve_wall_s; None without a k = 1 cell."""
    out = {}
    for w in ws:
        base = cells.get(cell_label(w, 1))
        out[str(w)] = {}
        for k in ks:
            entry = {}
            for metric in ("time_to_first_solution_s", "solve_wall_s"):
                b, s = (base or {}).get(metric), cells[cell_label(w, k)][metric]
                s_median = ratio(b["median"], s["median"]) if b else None
                s_mean = ratio(b["mean"], s["mean"]) if b else None
                entry[metric] = {"S_median": s_median, "S_mean": s_mean,
                                 "E_median": None if s_median is None else s_median / k,
                                 "E_mean": None if s_mean is None else s_mean / k}
            out[str(w)][str(k)] = entry
    return out


def equix_model_block(k1, ks, works, solutions_per_call=None):
    """The round model's point predictions per W, from this run's k = 1 cell: q =
    challenges / nonces (the geometric maximum likelihood) and a, c from the least-squares
    fit time_to_first_solution_s = a + c * nonces. RM-1 (c), owner 2026-10-15: the
    measured-q model is primary; the prediction with the record's q (record_q) and the same
    fit is reported beside it."""
    out = {}
    for w, pairs in k1.items():
        nonces, times = [n for n, _ in pairs], [t for _, t in pairs]
        fit = ols(nonces, times)
        if fit is None:
            out[str(w)] = {"unavailable": "the k = 1 cell has fewer than two distinct nonce "
                                          "counts" if 1 in ks else "no k = 1 cell"}
            continue
        q = len(nonces) / sum(nonces)
        out[str(w)] = {
            "inputs": {"challenges": len(nonces), "nonces": sum(nonces), "q": q,
                       "p_effort": float(p_effort(works[w].effort)),
                       "a_s": fit["intercept"], "c_s_per_nonce": fit["slope"],
                       "fit_r_squared": fit["r_squared"],
                       "nonces_median": geometric_median(q), "nonces_mean": 1.0 / q},
            "by_k": {str(k): round_model(q, fit["intercept"], fit["slope"], k) for k in ks},
            "record_prediction": None if solutions_per_call is None else {
                "basis": "q = 1 - (1 - p_effort(E))^s, s the record's solutions_per_solve_mean, "
                         "with this run's a and c (RM-1 (c): beside the measured q)",
                "effort": works[w].effort, "solutions_per_call": solutions_per_call,
                "q": record_q(works[w].effort, solutions_per_call),
                "by_k": {str(k): round_model(record_q(works[w].effort, solutions_per_call),
                                             fit["intercept"], fit["slope"], k) for k in ks}}}
    return out


def run_workers(args, bench, topology, loadavg_start):
    """The worker sweep: every (W, k) cell interleaved; one solver process per k."""
    arm, ks, ws = args.arm, bench["workers"], bench["work_params"]
    pool_cpus = {k: bench["cpus"][:k] for k in ks}
    rng = random.Random(args.seed)
    library = source = None
    verifier, solvers = None, {}
    try:
        if arm == "equix":
            library, source, _tried = resolve_library_path(args.library)
            verifier = EquixBackend(hashx_mode=args.mode, library_path=library, role="server")
        else:
            verifier = HashcashBackend(role="server")
        # a server-role backend forks no process and starts no thread; an Equi-X record is
        # validated against its library identity
        verifier.start()
        record = load_record(args, verifier)
        works = {w: verifier.work_params(w, record.backend_obj) for w in ws}
        solutions_per_call = record_solutions_per_call(record) if arm == "equix" else None
        require_one_thread("the solver processes")
        mp = multiprocessing.get_context("fork")
        for k in ks:
            solvers[k] = _Child(mp, f"the k = {k} solver", _solver_process,
                                (arm, k, pool_cpus[k], args.mode, library,
                                 bench["dispatcher_cpu"]))
        for solver in solvers.values():
            _, lifecycle, affinity, placement = solver.receive(CHILD_TIMEOUT_S)
            solver.info = {"lifecycle_at_start": lifecycle, "affinity": affinity,
                           "placement": placement}
        library_summary = solver_library(arm, verifier, solvers, source)
        env = environment_block(bench["cpus"][0], sorted(os.sched_getaffinity(0)),
                                library_summary, args)
        cells = [(w, k) for w in ws for k in ks]
        plan = interleaved_plan(rng, cells, args.n, args.warmup)
        raw_path, _report_path = output_paths(args)
        series = {cell: {key: [] for key in CELL_SERIES} for cell in cells}
        k1 = {w: [] for w in ws}   # Equi-X: (nonces, time to the first solution) at k = 1
        failures, failed, warmup_failed, verified = [], [], [], 0
        steady_warmup.maybe_warm_up(f"{args.run_id} workers", warm_cpus(bench))   # owner Q4
        t_begin = time.monotonic()
        print(f"[calibrate] worker sweep ({arm}): {len(plan)} challenges, k "
              f"{','.join(map(str, ks))}, W {','.join(map(str, ws))}, cpus "
              f"{cpu_topology.cpulist(bench['cpus'])} (seed {args.seed})", file=sys.stderr)
        with open(raw_path, "x", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=WORKER_RAW_FIELDS)
            writer.writeheader()
            for order, (phase, (w, k), sample) in enumerate(plan):
                steady_warmup.sample_gap()   # stage 8 (F-26): the in-run idle gap, cold regime
                work = works[w]
                ctx = ChallengeContext(handle=f"cal-{arm}-{w}",
                                       challenge_id=new_challenge_id(rng, args.fresh_inputs),
                                       work_param=w, challenge_payload=b"")
                row = {"order": order, "phase": phase, "arm": arm, "cell": cell_label(w, k),
                       "work_param": w, "effort": getattr(work, "effort", ""),
                       "intended_expected_hashes": getattr(work, "intended_expected_hashes", ""),
                       "k": k, "cpus": cpu_topology.cpulist(pool_cpus[k]), "sample": sample,
                       "ts_monotonic": f"{time.monotonic() - t_begin:.6f}",
                       "input_id": ctx.challenge_id.hex()}
                solvers[k].conn.send(("solve", ctx, work, args.solve_deadline_s))
                _, wall, result = solvers[k].receive(args.solve_deadline_s + CHILD_TIMEOUT_S)
                metrics = result.backend_metrics or {}
                ttf = metrics.get("time_to_first_solution_s")
                solved = result.outcome == "solved"
                drain = result.solve_wall_s - ttf if solved and ttf is not None else None
                row.update(sweep_columns(wall, result, metrics, ttf, drain))
                if solved:
                    # verified after the timed region, in this process; the seeded RNG is
                    # not consumed
                    check = verifier.verify(ctx, work, result.solution_payload)
                    ok = check.valid is True
                    row.update(verified="true" if ok else "false", verify_reason=check.reason)
                    if ok:
                        verified += 1
                        if phase == "measured":
                            add_to_cell(series[(w, k)], wall, result, metrics, ttf, drain)
                            if arm == "equix" and k == 1 and ttf is not None:
                                k1[w].append((sum(metrics["nonces_tried_per_worker"]), ttf))
                    else:
                        (failed if phase == "measured" else warmup_failed).append(
                            {"work_param": w, "k": k, "sample": sample, "order": order,
                             "reason": check.reason})
                else:
                    failures.append({"work_param": w, "k": k, "sample": sample, "order": order,
                                     "phase": phase, "outcome": result.outcome,
                                     "error_class": metrics.get("error_class")})
                writer.writerow(row)
                if args.progress and order % args.progress == 0:
                    print(f"[calibrate] {order}/{len(plan)}", file=sys.stderr)
        elapsed = time.monotonic() - t_begin
    finally:
        for solver in solvers.values():
            solver.stop()
        if verifier is not None:
            verifier.close()

    cells_out = {cell_label(w, k): {
        "work_param": w, "k": k, "cpus": pool_cpus[k], **work_fields(works[w]),
        **{key: describe(v) for key, v in series[(w, k)].items()
           if arm == "equix" or key not in EQUIX_ONLY_SERIES}} for w, k in cells}
    report = benchmark_report(
        args, bench, config={
            "arm": arm, "workers": ks, "work_params": ws, "cpus": bench["cpus"],
            "dispatcher_cpu": bench["dispatcher_cpu"],
            "pool_cpus": {str(k): pool_cpus[k] for k in ks}, "n": args.n, "seed": args.seed,
            "solve_deadline_s": args.solve_deadline_s, "solver_lifecycle": "persistent",
            "batch_size": HASHCASH_BATCH_SIZE if arm == "hashcash" else None,
            "mode": args.mode if arm == "equix" else None, "interleaved": True},
        sampling=sampling_block(args, [cell_label(w, k) for w, k in cells], plan, "challenge"),
        timed_regions=WORKER_TIMED_REGIONS, loadavg_start=loadavg_start, env=env,
        topology=topology, elapsed=elapsed, raw_path=raw_path,
        verifier=f"{type(verifier).__name__}(role=server).verify")
    report.update(
        record=record_block(args, record), work={str(w): work_fields(works[w]) for w in ws},
        solver_processes={str(k): {"cpus": pool_cpus[k], **solver.info,
                                   "lifecycle_at_close": (solver.final[1] if solver.final
                                                          and solver.final[0] == "closed"
                                                          else None)}
                          for k, solver in solvers.items()},
        cells=cells_out, scaling=scaling_block(cells_out, ws, ks),
        model=equix_model_block(k1, ks, works, solutions_per_call) if arm == "equix" else None,
        failures=failures)
    return finish_benchmark(args, report, verified, failed, warmup_failed)


def vdf_row(order, phase, label, t, k, instance, pid, cpus, sample, ts, input_id, times, ok):
    """One VDF raw row; ``times`` = (eval start, eval end, eval, proof, total), the starts and
    ends from the run's start (None outside --vdf-instances)."""
    start, end, ev, pr, tot = times
    return {"order": order, "phase": phase, "cell": label, "t": t, "k": k, "instance": instance,
            "pid": pid, "cpus": cpu_topology.cpulist(cpus), "sample": sample,
            "ts_monotonic": ts, "input_id": input_id, "eval_start_s": _f9(start),
            "eval_end_s": _f9(end), "vdf_eval_s": _f9(ev), "vdf_proof_s": _f9(pr),
            "vdf_total_s": _f9(tot), "verified": "true" if ok else "false",
            "verify_reason": "ok" if ok else "proof_invalid"}


def run_vdf_cells(args, bench, topology, loadavg_start):
    """--vdf-t-series and --vdf-cpuset: one instance in this process, pinned to the sample's
    cell before its timed region."""
    N, g = read_params(args.params_file)
    cells = bench["cells"]
    rng = random.Random(args.seed)
    env = environment_block(args.core, sorted(os.sched_getaffinity(0)), None, args)
    plan = interleaved_plan(rng, list(range(len(cells))), args.n, args.warmup)
    raw_path, _report_path = output_paths(args)
    values = {label: {"eval": [], "proof": [], "total": []} for label, _t, _cpus in cells}
    pairs = []   # the T-series fit: (T, eval) of every measured, verified sample
    failed, warmup_failed, verified = [], [], 0
    steady_warmup.maybe_warm_up(f"{args.run_id} {bench['benchmark']}",
                                warm_cpus(bench))                          # owner Q4
    t_begin = time.monotonic()
    print(f"[calibrate] {bench['benchmark']}: {len(plan)} samples, cells "
          f"{', '.join(c[0] for c in cells)} (seed {args.seed})", file=sys.stderr)
    with open(raw_path, "x", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=VDF_RAW_FIELDS)
        writer.writeheader()
        for order, (phase, c, sample) in enumerate(plan):
            steady_warmup.sample_gap()   # stage 8 (F-26): the in-run idle gap, cold regime
            label, t, cpus = cells[c]
            os.sched_setaffinity(0, set(cpus))  # before, never inside, the timed region
            ts = f"{time.monotonic() - t_begin:.6f}"
            x, input_id = vdf_input(N, g, args.fresh_inputs)
            # C1: without --vdf-evaluator the call is the one before C1
            ev, pr, tot, y, pi = (vdf_sample(N, x, t) if args.vdf_evaluator is None
                                  else vdf_sample(N, x, t, evaluator=args.vdf_evaluator))
            # verified after the timed region; the seeded RNG is not consumed
            ok = vdf_lib.verify_wesolowski_proof(N, x, t, y, pi) is True
            writer.writerow(vdf_row(order, phase, label, t, 1, 0, os.getpid(), cpus, sample, ts,
                                    input_id, (None, None, ev, pr, tot), ok))
            if ok:
                verified += 1
                if phase == "measured":
                    for name, value in (("eval", ev), ("proof", pr), ("total", tot)):
                        values[label][name].append(value)
                    pairs.append((t, ev))
            else:
                (failed if phase == "measured" else warmup_failed).append(
                    {"cell": label, "sample": sample, "order": order, "reason": "proof_invalid"})
            if args.progress and order % args.progress == 0:
                print(f"[calibrate] {order}/{len(plan)}", file=sys.stderr)
    elapsed = time.monotonic() - t_begin
    os.sched_setaffinity(0, set(bench["cpus"]))
    cells_out = {label: {"t": t, "cpus": cpus,
                         **{name: describe(v) for name, v in values[label].items()}}
                 for label, t, cpus in cells}
    config = {"t_values": bench["t_values"]} if bench["benchmark"] == "vdf-t-series" \
        else {"t": bench["t"], "vdf_cpuset": bench["vdf_cpuset"]}
    evaluator = args.vdf_evaluator or "library"
    report = benchmark_report(
        args, bench, config={**config, "core": args.core, "n": args.n, "seed": args.seed,
                             "interleaved": True, "vdf_evaluator": evaluator},
        sampling=sampling_block(args, [c[0] for c in cells], plan, "sample"),
        timed_regions=VDF_TIMED_REGIONS, loadavg_start=loadavg_start, env=env,
        topology=topology, elapsed=elapsed, raw_path=raw_path,
        verifier="src.vdf.wesolowski_library.verify_wesolowski_proof")
    report["vdf_evaluator"] = vdf_evaluators.identity(evaluator)   # what vdf_eval_s timed
    report["cells"] = cells_out
    if bench["benchmark"] == "vdf-t-series":
        means = [(t, cells_out[label]["eval"]["mean"]) for label, t, _cpus in cells
                 if cells_out[label]["eval"]["mean"] is not None]
        report["fit"] = {"vdf_eval_s": {
            "samples": ols([t for t, _ in pairs], [e for _, e in pairs]),
            "point_means": ols([t for t, _ in means], [m for _, m in means])}}
    else:
        core, cpuset = cells_out["core"], cells_out["cpuset"]
        report["ratio"] = {f"{name}_{stat}": ratio(cpuset[name][stat], core[name][stat])
                           for name in ("eval", "total") for stat in ("median", "mean")}
    return finish_benchmark(args, report, verified, failed, warmup_failed)


def run_vdf_instances(args, bench, topology, loadavg_start):
    """--vdf-instances: per batch, k concurrent instances, one process each, started together."""
    N, g = read_params(args.params_file)
    ks, t = bench["instances"], bench["t"]
    pool_cpus = {k: bench["cpus"][:k] for k in ks}
    rng = random.Random(args.seed)
    pools = {}
    try:
        require_one_thread("the VDF instance processes")
        mp = multiprocessing.get_context("fork")
        for k in ks:
            barrier = mp.Barrier(k)
            pools[k] = [_Child(mp, f"VDF instance {j} of k = {k}", _vdf_instance,
                               (barrier, pool_cpus[k], N)) for j in range(k)]
        for pool in pools.values():
            for inst in pool:
                _, pid, affinity = inst.receive(CHILD_TIMEOUT_S)
                inst.info = {"pid": pid, "affinity": affinity}
        env = environment_block(bench["cpus"][0], sorted(os.sched_getaffinity(0)), None, args)
        plan = interleaved_plan(rng, ks, args.n, args.warmup)
        raw_path, _report_path = output_paths(args)
        values = {k: {"eval": [], "proof": [], "total": [], "span": []} for k in ks}
        batches = {k: {"measured": 0, "overlapping": 0} for k in ks}
        failed, warmup_failed, verified = [], [], 0
        steady_warmup.maybe_warm_up(f"{args.run_id} vdf-instances", warm_cpus(bench))  # Q4
        t_begin, p_begin = time.monotonic(), time.perf_counter()
        print(f"[calibrate] vdf-instances: {len(plan)} batches, k {','.join(map(str, ks))}, "
              f"T {t}, cpus {cpu_topology.cpulist(bench['cpus'])} (seed {args.seed})",
              file=sys.stderr)
        with open(raw_path, "x", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=VDF_RAW_FIELDS)
            writer.writeheader()
            for order, (phase, k, batch) in enumerate(plan):
                steady_warmup.sample_gap()   # stage 8 (F-26): the in-run idle gap, cold regime
                inputs = [vdf_input(N, g, args.fresh_inputs) for _ in range(k)]
                ts = f"{time.monotonic() - t_begin:.6f}"
                for inst, (x, _input_id) in zip(pools[k], inputs):
                    inst.conn.send(("eval", x, t))
                answers = [inst.receive(INSTANCE_ANSWER_TIMEOUT_S) for inst in pools[k]]
                all_ok = True
                for j, (inst, (x, input_id), (_, t0, t1, t2, y, pi)) in enumerate(
                        zip(pools[k], inputs, answers)):
                    # verified after every instance's timed region, in this process
                    ok = vdf_lib.verify_wesolowski_proof(N, x, t, y, pi) is True
                    all_ok = all_ok and ok
                    writer.writerow(vdf_row(
                        order, phase, f"k={k}", t, k, j, inst.info["pid"], pool_cpus[k], batch,
                        ts, input_id, (t0 - p_begin, t1 - p_begin, t1 - t0, t2 - t1, t2 - t0),
                        ok))
                    if ok:
                        verified += 1
                        if phase == "measured":
                            for name, value in (("eval", t1 - t0), ("proof", t2 - t1),
                                                ("total", t2 - t0)):
                                values[k][name].append(value)
                    else:
                        (failed if phase == "measured" else warmup_failed).append(
                            {"cell": f"k={k}", "instance": j, "sample": batch, "order": order,
                             "reason": "proof_invalid"})
                if phase == "measured":
                    starts, ends = [a[1] for a in answers], [a[2] for a in answers]
                    batches[k]["measured"] += 1
                    batches[k]["overlapping"] += min(ends) > max(starts)
                    if all_ok:
                        values[k]["span"].append(max(ends) - min(starts))
                if args.progress and order % args.progress == 0:
                    print(f"[calibrate] {order}/{len(plan)}", file=sys.stderr)
        elapsed = time.monotonic() - t_begin
    finally:
        for pool in pools.values():
            for inst in pool:
                inst.stop()

    cells_out = {f"k={k}": {"k": k, "t": t, "cpus": pool_cpus[k],
                            "batches": batches[k]["measured"],
                            "batches_overlapping": batches[k]["overlapping"],
                            **{name: describe(v) for name, v in values[k].items()}} for k in ks}
    base = cells_out.get("k=1")
    by_k = {}
    for k in ks:
        cell = cells_out[f"k={k}"]
        x_1 = ratio(1, base["span"]["median"]) if base else None
        by_k[str(k)] = {
            "R_median": ratio(cell["eval"]["median"], base["eval"]["median"]) if base else None,
            "R_mean": ratio(cell["eval"]["mean"], base["eval"]["mean"]) if base else None,
            "throughput_ratio": ratio(ratio(k, cell["span"]["median"]), x_1)}
    report = benchmark_report(
        args, bench, config={"instances": ks, "t": t, "cpus": bench["cpus"],
                             "pool_cpus": {str(k): pool_cpus[k] for k in ks}, "n": args.n,
                             "seed": args.seed, "interleaved": True},
        sampling=sampling_block(args, list(cells_out), plan, "batch"),
        timed_regions=VDF_TIMED_REGIONS, loadavg_start=loadavg_start, env=env,
        topology=topology, elapsed=elapsed, raw_path=raw_path,
        verifier="src.vdf.wesolowski_library.verify_wesolowski_proof")
    report.update(instance_processes={f"k={k}": [inst.info for inst in pool]
                                      for k, pool in pools.items()},
                  cells=cells_out, by_k=by_k)
    return finish_benchmark(args, report, verified, failed, warmup_failed)


PRINTED_SERIES = {"workers": ("time_to_first_solution_s", "solve_wall_s"),
                  "vdf-t-series": ("eval",), "vdf-cpuset": ("eval", "total"),
                  "vdf-instances": ("eval", "span")}
SHORT_NAMES = {"time_to_first_solution_s": "ttf", "solve_wall_s": "wall"}
STAT_KEYS = ("mean", "median", "p10", "p90", "p99", "min", "max", "stddev")


def _fmt(x):
    return "n/a" if x is None else f"{x:.3f}"


def print_benchmark(report):
    env, name = report["environment"], report["benchmark"]
    print(f"\n== {name}  run {report['run_id']}  cpus "
          f"{cpu_topology.cpulist(report['topology']['cpus'])}  commit {env['git_commit'][:12]}")
    print(f"   cpu: {env['cpu_model']}   n={report['config']['n']} per cell, "
          f"{report['elapsed_s']:.1f}s total\n")
    print(f"{'cell':>30} {'n':>4} " + " ".join(f"{k:>8}" for k in (
        "mean", "median", "p10", "p90", "p99", "min", "max", "stdev")) + "   [ms]")
    for label, cell in report["cells"].items():
        for key in PRINTED_SERIES[name]:
            s = cell[key]
            print(f"{label + ' ' + SHORT_NAMES.get(key, key):>30} {s['n']:>4} "
                  + " ".join(fmt_ms(s[k]) for k in STAT_KEYS))
    print("\n== point values (their intervals: --intervals <this summary>)")
    if name == "workers":
        for w, by_k in report["scaling"].items():
            for k, entry in by_k.items():
                ttf, wall = entry["time_to_first_solution_s"], entry["solve_wall_s"]
                print(f"   W={w} k={k}: S(k) {_fmt(ttf['S_median'])} (mean ratio "
                      f"{_fmt(ttf['S_mean'])}), E(k) {_fmt(ttf['E_median'])}; on solve_wall_s "
                      f"{_fmt(wall['S_median'])} (mean ratio {_fmt(wall['S_mean'])})")
        for w, model in (report["model"] or {}).items():
            if "unavailable" in model:
                print(f"   W={w}: no round model ({model['unavailable']})")
                continue
            for k, pred in model["by_k"].items():
                print(f"   W={w} k={k}: round model S(k) {_fmt(pred['S_median'])} at the median "
                      f"N, {_fmt(pred['S_mean'])} from the mean rounds")
    elif name == "vdf-t-series":
        for basis, fit in report["fit"]["vdf_eval_s"].items():
            if fit is None:
                print(f"   eval = a + c*T over the {basis}: n/a")
            else:
                print(f"   eval = a + c*T over the {basis}: a {fit['intercept'] * 1000:.3f} ms, "
                      f"c {fit['slope'] * 1e6:.4f} us per squaring, R^2 {_fmt(fit['r_squared'])}")
    elif name == "vdf-cpuset":
        r = report["ratio"]
        print(f"   cpuset / core: eval median {_fmt(r['eval_median'])}, mean "
              f"{_fmt(r['eval_mean'])}; total median {_fmt(r['total_median'])}, mean "
              f"{_fmt(r['total_mean'])}")
    else:
        for k, entry in report["by_k"].items():
            cell = report["cells"][f"k={k}"]
            print(f"   k={k}: R(k) {_fmt(entry['R_median'])} (mean ratio {_fmt(entry['R_mean'])}),"
                  f" X(k)/X(1) {_fmt(entry['throughput_ratio'])}; "
                  f"{cell['batches_overlapping']}/{cell['batches']} batches overlapping")
    if report.get("failures"):
        print(f"   WARNING: {len(report['failures'])} challenges did not solve (excluded)")
    if report["verification_failures"]:
        print(f"   WARNING: {len(report['verification_failures'])} samples failed verification "
              "(excluded)")
    if report["warmup_verification_failures"]:
        print(f"   WARNING: {len(report['warmup_verification_failures'])} warm-up samples failed "
              "verification")


# --- CI-1 and RM-2: the intervals of a finished run (read-only) ---------------------------

class IntervalsError(ValueError):
    """--intervals refused: nothing is written."""


def _verified(rows):
    """The raw rows of the summary's statistics: measured samples that passed verification."""
    return [r for r in rows if r.get("phase") == "measured" and r.get("verified") == "true"]


def _floats(rows, key):
    return [float(r[key]) for r in rows if r.get(key) not in (None, "")]


def _by(rows, key):
    out = {}
    for r in rows:
        out.setdefault(r[key], []).append(r)
    return out


def _n(stats):
    return (stats or {}).get("n")


def _check_n(where, count, want):
    """The intervals are over the summary's samples: the same count, or nothing is written."""
    if want is not None and count != want:
        raise IntervalsError(f"{where}: {count} measured, verified samples in raw_csv; the "
                             f"summary counted {want}")


def _median_ci(values):
    return {"n": len(values), "median": statistics.median(values) if values else None,
            "median_ci95": bootstrap_ci(statistics.median, [values]) if values else None}


def _ratio_ci(statistic, a, b):
    """{point, ci95} of a two-cell statistic, the two cells resampled independently."""
    point = statistic(a, b) if a and b else None
    return {"point": point,
            "ci95": bootstrap_ci(statistic, [a, b]) if point is not None else None}


def _over_k(ci, k):
    return None if ci is None else [x / k for x in ci]


def _model_stat(pairs, k, key):
    """RM-2: the round model's ``key`` (S_median or S_mean) at k from a k = 1 cell's
    (nonces, time) pairs, q and the fit redone as equix_model_block does; None without two
    distinct nonce counts."""
    fit = ols([n for n, _ in pairs], [t for _, t in pairs])
    if fit is None:
        return None
    q = len(pairs) / sum(n for n, _ in pairs)
    return round_model(q, fit["intercept"], fit["slope"], k)[key]


def _model_ci(pairs, k, key):
    point = _model_stat(pairs, k, key)
    return {"point": point, "ci95": None if point is None else bootstrap_ci(
        lambda p: _model_stat(p, k, key), [pairs])}


def workers_intervals(summary, rows):
    """The worker sweep: each cell's median; per W and k > 1, S(k) and E(k), the median and
    mean ratios against k = 1, on both times; for Equi-X the round model's S(k) (RM-2)."""
    ks, ws = summary["config"]["workers"], summary["config"]["work_params"]
    by_cell = _by(_verified(rows), "cell")
    cells, scaling, model = {}, {}, {}
    for w in ws:
        base_rows = by_cell.get(cell_label(w, 1), [])
        scaling[str(w)] = {}
        for k in ks:
            label = cell_label(w, k)
            cells[label] = {}
            for metric in SCALING_TIMES:
                xs = _floats(by_cell.get(label, []), metric)
                _check_n(f"{label} {metric}", len(xs), _n(summary["cells"][label].get(metric)))
                cells[label][metric] = _median_ci(xs)
            if k == 1:
                continue
            scaling[str(w)][str(k)] = {}
            for metric in SCALING_TIMES:
                base, xs = _floats(base_rows, metric), _floats(by_cell.get(label, []), metric)
                s, m = _ratio_ci(median_ratio, base, xs), _ratio_ci(mean_ratio, base, xs)
                scaling[str(w)][str(k)][metric] = {
                    "S_median": s, "S_mean": m, "E_median_ci95": _over_k(s["ci95"], k),
                    "E_mean_ci95": _over_k(m["ci95"], k)}
        if summary["config"]["arm"] != "equix":
            continue
        pairs = [(sum(json.loads(r["nonces_tried_per_worker"])),
                  float(r["time_to_first_solution_s"])) for r in base_rows
                 if r.get("nonces_tried_per_worker") and r.get("time_to_first_solution_s")]
        inputs = ((summary.get("model") or {}).get(str(w)) or {}).get("inputs")
        if inputs is not None:
            _check_n(f"W={w} model", len(pairs), inputs["challenges"])
        model[str(w)] = {"challenges": len(pairs), "by_k": {
            str(k): {key: _model_ci(pairs, k, key) for key in ("S_median", "S_mean")}
            for k in ks if k != 1}}
    return {"cells": cells, "scaling": scaling, "model": model or None}


def t_series_intervals(summary, rows):
    """The VDF T-series: each T's median eval, and the slope of eval on T over every sample,
    the T cells resampled independently."""
    by_cell = _by(_verified(rows), "cell")
    cells, ts, samples = {}, [], []
    for label, cell in summary["cells"].items():
        xs = _floats(by_cell.get(label, []), "vdf_eval_s")
        _check_n(f"{label} vdf_eval_s", len(xs), _n(cell.get("eval")))
        cells[label] = _median_ci(xs)
        ts.append(cell["t"])
        samples.append(xs)

    def slope(*cell_samples):
        fit = ols([t for t, xs in zip(ts, cell_samples) for _ in xs],
                  [x for xs in cell_samples for x in xs])
        return None if fit is None else fit["slope"]
    point = slope(*samples) if samples and all(samples) else None
    return {"cells": cells, "fit": {"vdf_eval_s": {"samples": {
        "slope": point,
        "slope_ci95": bootstrap_ci(slope, samples) if point is not None else None}}}}


def cpuset_intervals(summary, rows):
    """The core-count control: the cpuset cell over the one-core cell, eval and total."""
    by_cell = _by(_verified(rows), "cell")
    values = {}
    for label in ("core", "cpuset"):
        for name in ("eval", "total"):
            xs = _floats(by_cell.get(label, []), f"vdf_{name}_s")
            _check_n(f"{label} vdf_{name}_s", len(xs), _n(summary["cells"][label].get(name)))
            values[(label, name)] = xs
    return {"ratio": {f"{name}_{stat}": _ratio_ci(
        median_ratio if stat == "median" else mean_ratio, values[("cpuset", name)],
        values[("core", name)]) for name in ("eval", "total") for stat in ("median", "mean")}}


def instances_intervals(summary, rows):
    """k concurrent VDF instances against k = 1: R(k), the median and mean eval ratios over
    the instance samples, and the throughput ratio k x median span(1) / median span(k) over
    the batch spans (a batch whose every instance verified, as the summary)."""
    ks = summary["config"]["instances"]
    measured = [r for r in rows if r.get("phase") == "measured"]
    evals, spans = {}, {}
    for k in ks:
        mine = [r for r in measured if r.get("k") == str(k)]
        evals[k] = _floats(_verified(mine), "vdf_eval_s")
        spans[k] = [max(float(r["eval_end_s"]) for r in batch)
                    - min(float(r["eval_start_s"]) for r in batch)
                    for batch in _by(mine, "order").values()
                    if all(r.get("verified") == "true" for r in batch)]
        cell = summary["cells"][f"k={k}"]
        _check_n(f"k={k} vdf_eval_s", len(evals[k]), _n(cell.get("eval")))
        _check_n(f"k={k} span", len(spans[k]), _n(cell.get("span")))

    def throughput(s1, sk, k):
        denominator = statistics.median(sk)
        return k * statistics.median(s1) / denominator if denominator else None
    return {"by_k": {str(k): {
        "R_median": _ratio_ci(median_ratio, evals[k], evals.get(1, [])),
        "R_mean": _ratio_ci(mean_ratio, evals[k], evals.get(1, [])),
        "throughput_ratio": _ratio_ci(lambda s1, sk, k=k: throughput(s1, sk, k),
                                      spans.get(1, []), spans[k])}
        for k in ks if k != 1}}


INTERVAL_BLOCKS = {"workers": workers_intervals, "vdf-t-series": t_series_intervals,
                   "vdf-cpuset": cpuset_intervals, "vdf-instances": instances_intervals}


def intervals_method():
    """An intervals file's method record (C7a's, with this tool's statistics)."""
    return {"interval": "percentile", "replicates": BOOTSTRAP_REPLICATES,
            "seed": BOOTSTRAP_SEED, "level": CONFIDENCE,
            "resampling": "per statistic a fresh random.Random(seed); every sample sorted, "
                          "then resampled with replacement (Random.choices), the samples in "
                          "order",
            "percentiles": "nearest rank of the replicate values, 2.5 % and 97.5 % (ranks "
                           "250 and 9 750 of 10 000, in exact arithmetic: AGG-5)",
            "ratio": "the two cells resampled independently (S(k): k = 1 then k; R(k): k then "
                     "k = 1; the cpuset ratios: cpuset then core)",
            "t_series_slope": "every T cell resampled independently",
            "round_model": "the k = 1 cell's (nonces, time) pairs resampled together; q = "
                           "challenges / nonces and the least-squares fit redone in every "
                           "replicate (RM-2 (a))",
            "baseline": "k = 1: no ratio interval (as C7a)",
            "point_values": "from raw_csv (9 decimals): they can differ from the summary's in "
                            "the last digits",
            "source": "C7a's (experiments/seed/validation/aggregate_campaign.py, mirrored "
                      "here); owner, 2026-10-15: CI-1 (a), RM-2 (a)",
            "implementation": "Python standard library"}


def write_intervals(path):
    """CI-1, RM-2 (read-only): the intervals of the finished run whose summary is ``path``
    (or the one *_summary.json in the directory ``path``), from the raw CSV beside it,
    written to <run_id>_intervals.json beside it and never over an existing file. It
    measures nothing: no pinning, no process, no backend, no library."""
    path = pathlib.Path(path)
    if path.is_dir():
        found = sorted(path.glob("*_summary.json"))
        if len(found) != 1:
            raise IntervalsError(f"{path} holds {len(found)} *_summary.json files; name one")
        path = found[0]
    try:
        summary = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise IntervalsError(f"{path}: {exc}") from None
    if not isinstance(summary, dict) or summary.get("schema") != BENCHMARK_SCHEMA \
            or summary.get("benchmark") not in INTERVAL_BLOCKS:
        raise IntervalsError(f"{path} is not a {BENCHMARK_SCHEMA} benchmark summary (the "
                             f"interleaved run has no intervals)")
    out_path = path.with_name(f"{summary['run_id']}_intervals.json")
    try:
        refuse_archive_write(out_path)
    except ArchiveWriteRefused as exc:
        raise IntervalsError(str(exc)) from None
    if os.path.lexists(out_path):
        raise IntervalsError(f"{out_path} exists and is never overwritten")
    raw = path.parent / pathlib.PurePath(summary["raw_csv"]).name   # written beside it
    if not raw.is_file():
        raise IntervalsError(f"{raw}, the summary's raw_csv beside it, is missing")
    with open(raw, newline="") as fh:
        rows = list(csv.DictReader(fh))
    try:
        blocks = INTERVAL_BLOCKS[summary["benchmark"]](summary, rows)
    except IntervalsError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise IntervalsError(f"{path} and {raw}: not a complete {summary['benchmark']} run "
                             f"({exc!r})") from None
    report = {"schema": INTERVALS_SCHEMA, "run_id": summary["run_id"],
              "benchmark": summary["benchmark"], "summary": str(path),
              "summary_sha256": sha256_file(path), "summary_status": summary.get("status"),
              "raw_csv": str(raw), "raw_csv_sha256": sha256_file(raw),
              "statistics_over": "measured samples that passed verification, as the summary",
              "bootstrap": intervals_method(), **blocks}
    with open(out_path, "x") as fh:
        fh.write(json.dumps(report, indent=1, default=str) + "\n")
    print(f"intervals: {out_path}")
    return 0


def build_parser():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    p.add_argument("--n", type=int, default=DEFAULT_N, help=f"samples per point (default {DEFAULT_N})")
    p.add_argument("--efforts", default=None, help=f"comma list (default {DEFAULT_EFFORTS})")
    p.add_argument("--base-t", type=int, default=None,
                   help=f"VDF time parameter (default {DEFAULT_BASE_T}, the frozen base)")
    p.add_argument("--core", type=int, default=DEFAULT_CORE, help=f"CPU to pin to (default {DEFAULT_CORE})")
    p.add_argument("--mode", choices=("compiled", "interpreted"), default="compiled")
    p.add_argument("--library", default=None, help="libequix.so (default: resolution policy of src.pow)")
    p.add_argument("--params-file", default=str(_REPO_ROOT / "data" / "vdf_params.txt"))
    p.add_argument("--out-dir", default=None,
                   help="output directory (default: the results layout's, from --kind)")
    p.add_argument("--kind", choices=("pilot", "experiment"), default=None,
                   help="without --out-dir: experiments/results/<class>/client-cost/<benchmark>/"
                        "<run id>, the class misc for a pilot and the host class for an experiment")
    p.add_argument("--run-id", default=time.strftime("cal-%Y%m%dT%H%M%SZ", time.gmtime()))
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--solve-deadline-s", type=float, default=120.0)
    p.add_argument("--progress", type=int, default=0, help="print progress every K samples (0 = off)")
    p.add_argument("--allow-busy", action="store_true",
                   help="start even if other test/experiment processes are running (not for records)")
    p.add_argument("--vdf-n", type=int, default=None,
                   help="measured VDF samples (default --n; 0 = an Equi-X-only run)")
    p.add_argument("--warmup", type=int, default=0,
                   help="warm-up samples per point, run first, labelled and never in a statistic")
    p.add_argument("--fresh-inputs", action="store_true",
                   help="a fresh VDF input and Equi-X challenge id per sample, from secrets")
    # E14 (T8): the micro-benchmarks, one per run
    p.add_argument("--arm", choices=("equix", "hashcash"), default="equix",
                   help="the PoW arm of a worker sweep (default equix; hashcash is a sweep)")
    p.add_argument("--workers", default=None,
                   help="worker sweep: comma list of k, one persistent pool of k workers each")
    p.add_argument("--work-params", default=None,
                   help=f"worker sweep: comma list of W (default {DEFAULT_WORK_PARAMS}), mapped to "
                        "the work by --calibration-file")
    p.add_argument("--calibration-file", default=None,
                   help="worker sweep: the frozen PoW calibration record of --arm")
    p.add_argument("--allow-test-calibration", action="store_true",
                   help="worker sweep: accept a non-experimental (test) record; never for records")
    p.add_argument("--cpus", default=None,
                   help="worker sweep and --vdf-instances: a cpulist; k runs on its k lowest "
                        "cpus (default --core)")
    p.add_argument("--vdf-t-series", default=None,
                   help="comma list of T: one VDF instance on --core at every T")
    p.add_argument("--vdf-cpuset", default=None,
                   help="a cpulist: one VDF instance on it against one on --core, at --base-t")
    p.add_argument("--vdf-instances", default=None,
                   help="comma list of k: k concurrent VDF instances, one process each, on the k "
                        "lowest --cpus, at --base-t; --n counts batches")
    p.add_argument("--topology-root", default=None,
                   help="filesystem root of the cpu topology a benchmark checks (default /)")
    # C1 (W6)
    p.add_argument("--vdf-evaluator", default=None, choices=vdf_evaluators.EVALUATOR_NAMES,
                   help="--vdf-t-series and --vdf-cpuset: the evaluator (and its prover) the VDF "
                        "cells time (default library, the clients' own)")
    p.add_argument("--dispatcher-cpu", type=int, default=None,
                   help="worker sweep: the cpu of each solver process (the dispatcher) and of this "
                        "process, a physical core outside the worker cpus (A2 condition 5)")
    # CI-1, RM-2: read-only, nothing is measured
    p.add_argument("--intervals", default=None, metavar="SUMMARY",
                   help="read-only: write the intervals of a finished benchmark run (its "
                        "*_summary.json, or its directory) to <run_id>_intervals.json beside "
                        "it; takes no other option")
    return p


def output_paths(args):
    """The run's two output files; neither is ever overwritten."""
    out = pathlib.Path(args.out_dir)
    return out / f"{args.run_id}_raw.csv", out / f"{args.run_id}_summary.json"


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.intervals is not None:              # CI-1, RM-2: read-only, before anything else
        defaults = vars(parser.parse_args([]))
        others = sorted("--" + key.replace("_", "-") for key, value in vars(args).items()
                        if key != "intervals" and value != defaults[key])
        if others:
            parser.error(f"{', '.join(others)}: not an option of --intervals")
        try:
            return write_intervals(args.intervals)
        except IntervalsError as exc:
            parser.error(f"--intervals: {exc}")
    if args.out_dir is not None:
        try:
            refuse_archive_write(args.out_dir)
        except ArchiveWriteRefused as exc:
            parser.error(str(exc))
    try:
        bench = benchmark_of(args)
    except ValueError as exc:
        parser.error(str(exc))
    args.layout_resolution = None
    if args.out_dir is None:  # E14: the results layout's directory of this run
        if args.kind is None:
            parser.error("give --out-dir, or --kind for the results layout's directory")
        try:
            args.layout_resolution = results_layout.resolve(args.kind)
            args.out_dir = str(LAYOUT_BASE / results_layout.run_dir(
                args.layout_resolution.results_class, LAYOUT_EXPERIMENT,
                output_subdir(args, bench), args.run_id))
            refuse_archive_write(args.out_dir)
        except (results_layout.ResultsLayoutError, ArchiveWriteRefused) as exc:
            parser.error(str(exc))
    existing = [str(p) for p in output_paths(args) if os.path.lexists(p)]
    if existing:  # before any work: nothing is pinned, started or written
        parser.error("output exists and is never overwritten: " + ", ".join(existing)
                     + " (choose another --run-id or --out-dir)")
    if bench is not None:
        return run_benchmark(args, bench)
    if args.efforts is None:
        args.efforts = DEFAULT_EFFORTS
    if args.base_t is None:
        args.base_t = DEFAULT_BASE_T
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
