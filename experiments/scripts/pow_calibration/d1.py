"""Owner decision D1 in the Hashcash calibration pipeline (E8 follow-up, item 1, 2026-10-06).

- **r_hash estimator.** `attempts_per_sample / mean(wall_s)` over the valid measured samples.
  Equal mean time: `1 / r_hash` is the mean time per attempt. A Student-t 95 % interval of
  the mean wall time goes with it.
- **c_vdf.** It comes from the shared host VDF reference (`pow-equix-vdf-reference/1`,
  built by `experiments/scripts/pow_equix/e8_record.py vdf-reference`). It is recomputed here
  from the reference's raw CSV with the same row filter and arithmetic.
- **Provenance.** The `c_vdf` provenance object (policy `d1-shared-reference`) is built from
  that reference.

The Student-t helpers and the reference row filter are mirrored from
`experiments/scripts/pow_equix/calibrate_pow_vs_vdf.py` and `e8_record.py`, so that the Hashcash
pipeline imports no Equi-X tooling.
"""

import csv
import decimal
import hashlib
import json
import math
import os
import pathlib
import statistics

R_HASH_ESTIMATOR = "attempts-per-mean-wall"
R_HASH_RATIONALE = ("owner decision D1 (equal mean time): r_hash = attempts_per_sample / "
                    "mean(wall_s), so 1 / r_hash is the mean time per attempt")
C_VDF_POLICY = "d1-shared-reference"
REFERENCE_SCHEMA = {"schema_family": "pow-equix-vdf-reference", "schema_version": 1}
REFERENCE_SOURCE_SCHEMA = "pow-equix-vdf-reference/1"
EXTRACTION_METHOD = ("the reference's raw CSV: rows with arm == vdf, point == base_t, phase == "
                     "measured and verified == true; c_vdf = mean(vdf_eval_s) / base_t "
                     "(Decimal, mirrored from e8_record.py vdf-reference)")
SELECTOR_MODE = "n/a: in-process evaluate_vdf, client evaluation only (D1)"
Z_PROB = 0.975


# --- Student t (mirrored from calibrate_pow_vs_vdf.py) -------------------------------------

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


def mean_interval(values):
    """``n, mean, sd, sem, t975`` and the Student-t 95 % interval of the mean."""
    n = len(values)
    if n < 2:
        raise ValueError("a mean interval needs at least two values")
    mean = statistics.fmean(values)
    sd = statistics.stdev(values)
    sem = sd / math.sqrt(n)
    t975 = t_quantile(Z_PROB, n - 1)
    return {"n": n, "mean": mean, "sd": sd, "sem": sem, "t975": t975,
            "ci95": [mean - t975 * sem, mean + t975 * sem],
            "ci95_half_width_rel": t975 * sem / mean}


# --- the r_hash estimator ----------------------------------------------------------------

def r_hash_statistics(valid_measured_rows):
    """The D1 estimate over valid measured samples, which must all have one attempt count."""
    attempts = {r["attempts"] for r in valid_measured_rows}
    if len(attempts) != 1:
        raise ValueError(f"the samples have several attempt counts: {sorted(attempts)}")
    attempts = attempts.pop()
    rows = sorted(valid_measured_rows, key=lambda r: r["sample_index"])
    walls = mean_interval([r["wall_s"] for r in rows])
    low, high = walls["ci95"]
    return {"n": walls["n"], "attempts_per_sample": attempts,
            "mean_wall_s": walls["mean"], "sd_wall_s": walls["sd"], "sem_wall_s": walls["sem"],
            "t975": walls["t975"], "ci95_wall_s": [low, high],
            "ci95_half_width_rel": walls["ci95_half_width_rel"],
            "r_hash_per_s": repr(attempts / walls["mean"]),
            "r_hash_ci95_per_s": [attempts / high, attempts / low]}


# --- the shared host reference -------------------------------------------------------------

def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def load_reference(path):
    with open(path, "r", encoding="utf-8") as fh:
        ref = json.load(fh)
    if not isinstance(ref, dict) or any(ref.get(k) != v for k, v in REFERENCE_SCHEMA.items()):
        raise ValueError(f"{path}: not a {REFERENCE_SOURCE_SCHEMA} document")
    for key in ("reference_id", "base_t", "target_mean_s", "c_vdf_s_per_squaring", "source"):
        if key not in ref:
            raise ValueError(f"{path}: the reference has no {key}")
    return ref


def reference_raw_csv(ref, reference_path):
    """The reference's raw CSV: the copy next to the reference (as the frozen Equi-X record
    keeps it), else the path the reference names. Its sha256 must be the cited one."""
    cited = ref["source"]["raw_csv"]
    candidates = [pathlib.Path(reference_path).resolve().parent / pathlib.Path(cited["path"]).name,
                  pathlib.Path(cited["path"])]
    for path in candidates:
        if path.is_file():
            if sha256_file(path) != cited["sha256"]:
                raise ValueError(f"{path}: not the raw CSV the reference cites (sha256)")
            return path
    raise ValueError(f"the reference's raw CSV {cited['path']} is not present")


def recompute_reference(ref, reference_path):
    """Mean, c_vdf and 95 % interval of the reference, from its raw CSV (e8_record.py rules)."""
    raw = reference_raw_csv(ref, reference_path)
    base_t = ref["base_t"]
    with open(raw, newline="", encoding="utf-8") as fh:
        values = [float(r["vdf_eval_s"]) for r in csv.DictReader(fh)
                  if r["arm"] == "vdf" and int(r["point"]) == base_t
                  and r.get("phase", "measured") == "measured" and r["verified"] == "true"]
    stats = mean_interval(values)
    c_vdf = format(decimal.Decimal(repr(stats["mean"])) / decimal.Decimal(base_t), "f")
    return {"n": stats["n"], "mean": stats["mean"], "ci95": stats["ci95"],
            "ci95_half_width_rel": stats["ci95_half_width_rel"],
            "c_vdf_s_per_squaring": c_vdf, "raw_csv": str(raw),
            "raw_csv_sha256": ref["source"]["raw_csv"]["sha256"]}


def provenance(ref, *, source_path, source_sha256, approval):
    """The ``c_vdf`` provenance object (``run_vdf_cvdf.PROVENANCE_KEYS``) of a D1 record."""
    source = ref["source"]
    return {
        "policy": C_VDF_POLICY, "source_kind": "calibration-run",
        "source_run_type": "calibration", "source_path": source_path,
        "source_sha256": source_sha256, "source_run_id": source["run_id"],
        "source_git_commit": source["git_commit"], "source_schema": REFERENCE_SOURCE_SCHEMA,
        "extraction_method": EXTRACTION_METHOD,
        "samples_used": ref["statistics"]["n"], "selector_mode": SELECTOR_MODE,
        "environment": {"reference_id": ref["reference_id"],
                        "pinned_core": source.get("pinned_core"),
                        "vdf_params_sha256": source.get("vdf_params_sha256"),
                        "raw_csv": source["raw_csv"]},
        "recomputed_value": ref["c_vdf_s_per_squaring"],
        "recomputation_command": ("experiments/scripts/pow_calibration/d1.py "
                                  "recompute_reference(<the reference>)"),
        "approval": approval,
    }


def repo_relative(path, repo_root):
    """``path`` relative to ``repo_root`` (a committed reference), else ``None``."""
    real = pathlib.Path(os.path.realpath(path))
    try:
        return real.relative_to(pathlib.Path(repo_root).resolve()).as_posix()
    except ValueError:
        return None
