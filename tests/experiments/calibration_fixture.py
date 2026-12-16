"""A scratch calibration set for tests of the run-to-calibration binding (O-11, O-12, F-02).

``build(root, snapshot)`` writes into the scratch checkout ``root`` (never the repository):

- copies of the frozen Hashcash and Equi-X records that carry ``measurement.cpu_topology``
  for ``snapshot`` and ``measurement.host_fingerprint`` of ``host`` (re-sealed:
  integrity_sha256, record sha256 and calibration digest recomputed), with a ``frozen`` row
  appended to copies of their FROZEN.md registries;
- a copy of the VDF reference with ``cpu_topology`` and ``host_fingerprint``;
- a copy of the campaign manifest whose ``arms`` pin those records and that reference (the
  pinned copy of v10, seed_comparison_root.CAMPAIGN_FIXTURE, never the live file: D5);
- unless ``calcheck=False``: a passing in-container calibration check directory under
  experiments/results/misc/ (``write_calcheck``; a calibration check is misc, D-5) for the
  same topology, host, git state, campaign manifest and records, made at the campaign
  manifest's largest k unless ``calcheck_k`` says otherwise (F-CALK);
- D5: a fresh ``root`` becomes a git repository whose foundation commit the anchor
  (docs/POW/recalibration-anchor.json) names, as on the target host; ``foundation`` and
  ``git_head`` (its HEAD, the check's and a run's commit) are returned;
- CAL-1 + OBS-1: every record and the reference were made at ``made_at``, the commit that
  last set the anchor, on a clean tree (their git_commit and dirty flag), and every record
  cites the reference it is pinned with, as C11 makes them after an anchor: a fresh ``root``
  gets three commits, the foundation, the anchor and the calibration set; in a checkout of its
  own the set is left for the caller to commit. Building twice in one root gives the same
  set.

Options make one part wrong (a record without topology, a failed check, ...). Returns the
paths and digests a test needs. The real records, registries and manifest are only read.
"""

import hashlib
import json
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "experiments" / "seed" / "lib"))
sys.path.insert(0, str(HERE))

import seed_arms  # noqa: E402
from src.pow.calibration import _compute_digest, canonical_json  # noqa: E402

CAMPAIGN_REL = "experiments/seed/campaign_manifest.json"
RECORDS = {
    "hashcash": ("docs/POW/hashcash/calibration-2026-10/hashcash-localdev-20261006-1.json",
                 "docs/POW/hashcash/calibration-2026-10/FROZEN.md"),
    "equix": ("docs/POW/equix/calibration-2026-10/equix-localdev-20261006-1/"
              "equix-localdev-20261006-1.json",
              "docs/POW/equix/calibration-2026-10/FROZEN.md"),
}
VDF_REFERENCE_REL = ("docs/POW/equix/calibration-2026-10/equix-localdev-20261006-1/"
                     "vdf-d1-localdev-20261005-1.json")
CALCHECK_REL = "experiments/results/misc/seed-calcheck-fixture/stateless/20261006T160000Z_r1"
# D5: the scratch checkout is a git repository whose anchor names its foundation commit. Its
# commits use a fixed identity and fixed dates, so two scratch checkouts with the same files
# have the same commits (the runs of one aggregate share their git_head).
ANCHOR_REL = "docs/POW/recalibration-anchor.json"
GITIGNORE = "/experiments/results/\n/topology.kv\n"
GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t", "GIT_AUTHOR_DATE": "2026-10-15T00:00:00+0000",
           "GIT_COMMITTER_DATE": "2026-10-15T00:00:00+0000"}
DEFAULT = object()
CALCHECK_KEYS = ("marker", "overall", "fail_marker", "opt_in", "calcheck_topology",
                 "calcheck_campaign_sha", "calcheck_records", "calcheck_host", "git_head",
                 "git_dirty", "reference_records", "calcheck_kernel", "calcheck_microcode",
                 "calcheck_cpu_map_sha", "calcheck_cells", "calcheck_k", "git_after_teardown")
# seed_arms.git_provenance's status_sha256 of a clean tree (an empty git status --porcelain)
CLEAN_STATUS_SHA256 = hashlib.sha256(b"").hexdigest()
# CAL-5: the keys of the git state a check records at the render and, with the suffix, after
# teardown (seed_arms.GIT_STATE_KEYS and GIT_AFTER_TEARDOWN, as run_comparison.sh writes them)
GIT_STATE_KEYS = ("git_head", "git_dirty", "git_status_sha256")
GIT_AFTER_TEARDOWN = "_after_teardown"
# P-B11: the kernel release and CPU microcode the scratch calibration check recorded (the fake
# host of fake_sysfs.py); a test run records the same unless it says otherwise
from fake_sysfs import CPU_MICROCODE, KERNEL_RELEASE  # noqa: E402
# D5: the scratch campaign manifest starts from the pinned copy of v10, not the live file
from seed_comparison_root import CAMPAIGN_FIXTURE  # noqa: E402


def git(root, *args):
    """git in ``root`` with GIT_ENV's identity and dates."""
    return subprocess.run(["git", "-C", str(root), "-c", "commit.gpgsign=false", *args],
                          check=True, capture_output=True, text=True,
                          env={**os.environ, **GIT_ENV}).stdout.strip()


def set_anchor(root, foundation):
    """Commit ``root``'s anchor (ANCHOR_REL, the repository's own with its foundation_commit
    replaced) naming ``foundation``, as on the target host (docs/POW/README.md). Returns the
    new HEAD."""
    doc = json.loads((PROJECT_ROOT / ANCHOR_REL).read_text())
    doc["foundation_commit"] = foundation
    path = root / ANCHOR_REL
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n")
    git(root, "add", ANCHOR_REL)
    git(root, "commit", "-q", "-m", "set the recalibration anchor")
    return git(root, "rev-parse", "HEAD")


def anchor_repository(root):
    """D5: ``root`` as a git repository of two commits, the foundation (every file written so
    far) and the commit that sets the anchor to it. Returns (foundation, HEAD)."""
    git(root, "init", "-q")
    (root / ".gitignore").write_text(GITIGNORE)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "foundation")
    foundation = git(root, "rev-parse", "HEAD")
    return foundation, set_anchor(root, foundation)


def snapshot_sha256(snap):
    return hashlib.sha256(json.dumps(snap, sort_keys=True, separators=(",", ":"))
                          .encode()).hexdigest()


def this_host():
    return seed_arms.host_fingerprint()


def _reseal(record):
    record.pop("integrity_sha256", None)
    integrity = hashlib.sha256(canonical_json(record)).digest()
    record["integrity_sha256"] = integrity.hex()
    raw = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
    digest = _compute_digest(record["backend"], record["calibration_id"], integrity).hex()
    return raw, digest


def _append_frozen_row(text, cid, sha, digest):
    """Copy the last frozen row of ``cid`` with the new sha256 and digest, appended right
    after it (the table's own columns are kept)."""
    lines = text.splitlines()
    header, last = None, None
    for i, line in enumerate(lines):
        cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
        if cells and cells[0] == "calibration_id":
            header = cells
        elif header and line.startswith("|") and dict(zip(header, cells)).get(
                "calibration_id") == cid and dict(zip(header, cells)).get("status") == "frozen":
            last = (i, header, cells)
    i, header, cells = last
    row = dict(zip(header, cells))
    row.update(record_sha256=sha, calibration_digest=digest)
    lines.insert(i + 1, "| " + " | ".join(f"`{row[h]}`" for h in header) + " |")
    return "\n".join(lines) + "\n"


def _topology_entry(snap):
    return {"schema": "cpu-topology/2", "sha256": snapshot_sha256(snap), "snapshot": snap}


# CAL-1 + OBS-1: where a record and the reference keep the commit they were made at, and where
# a record cites the VDF reference (calibration_binding's RECORD_PROVENANCE and
# RECORD_CITED_REFERENCE)
def _set(doc, path, value):
    for key in path[:-1]:
        doc = doc[key]
    doc[path[-1]] = value


def build(root, snapshot, *, with_topology=True, record_snapshot=None, host=None,
          with_host=True, calcheck=True, campaign_edit=None, record_edit=None, **calcheck_kw):
    """``campaign_edit``: a function that edits the campaign manifest (a dict) in place
    before it is written, e.g. seed_comparison_root.multi_host_campaign (C4).
    ``record_edit(name, doc)``: edits a record ("hashcash", "equix") or the reference
    ("vdf_reference") in place before it is sealed (CAL-1, OBS-1)."""
    import calibration_binding as cb
    unknown = set(calcheck_kw) - set(CALCHECK_KEYS)
    if unknown:
        raise TypeError(f"unknown build options {sorted(unknown)}")
    root = pathlib.Path(root)
    host = this_host() if host is None else host
    record_snapshot = snapshot if record_snapshot is None else record_snapshot
    campaign = json.loads(CAMPAIGN_FIXTURE.read_text())
    if campaign_edit is not None:
        campaign_edit(campaign)
    out = {"records": {}, "host_fingerprint": host}
    # D5, CAL-1: the set is made at the commit that last set the anchor: a fresh root's
    # anchor commit, or that of a checkout of its own (seed_comparison_root.make_root)
    fresh = not (root / ".git").exists()
    if fresh:
        root.mkdir(parents=True, exist_ok=True)
        out["foundation"], _anchor = anchor_repository(root)
    else:
        out["foundation"] = json.loads((root / ANCHOR_REL).read_text())["foundation_commit"]
    made_at = out["made_at"] = git(root, "log", "-1", "--format=%H", "--", ANCHOR_REL)
    reference = json.loads((PROJECT_ROOT / VDF_REFERENCE_REL).read_text())
    if with_topology:
        reference["cpu_topology"] = _topology_entry(record_snapshot)
    if with_host:
        reference["host_fingerprint"] = host
    commit_path, dirty_path = cb.RECORD_PROVENANCE["reference"]
    _set(reference, commit_path, made_at)
    _set(reference, dirty_path, False)
    if record_edit is not None:
        record_edit("vdf_reference", reference)
    ref_raw = (json.dumps(reference, indent=2, sort_keys=True) + "\n").encode()
    ref_sha = hashlib.sha256(ref_raw).hexdigest()
    for arm, (rel, frozen_md) in RECORDS.items():
        record = json.loads((PROJECT_ROOT / rel).read_text())
        if with_topology:
            record["measurement"]["cpu_topology"] = _topology_entry(record_snapshot)
        if with_host:
            record["measurement"]["host_fingerprint"] = host
            if "hostname_salted_sha256" in record["hardware"]:
                record["hardware"]["hostname_salted_sha256"] = host
        commit_path, dirty_path = cb.RECORD_PROVENANCE["record"]
        _set(record, commit_path, made_at)
        _set(record, dirty_path, False)
        for path in cb.RECORD_CITED_REFERENCE[arm]:
            _set(record, path, ref_sha)
        if record_edit is not None:
            record_edit(arm, record)
        raw, digest = _reseal(record)
        sha = hashlib.sha256(raw).hexdigest()
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(raw)
        md = root / frozen_md
        md.parent.mkdir(parents=True, exist_ok=True)
        md.write_text(_append_frozen_row((PROJECT_ROOT / frozen_md).read_text(),
                                         record["calibration_id"], sha, digest))
        campaign["arms"][arm]["record_sha256"] = sha
        out["records"][arm] = {"rel": rel, "sha256": sha, "digest": digest,
                               "calibration_id": record["calibration_id"]}
    (root / VDF_REFERENCE_REL).parent.mkdir(parents=True, exist_ok=True)
    (root / VDF_REFERENCE_REL).write_bytes(ref_raw)
    vdf = campaign["arms"]["vdf"]
    if "reference_sha256" in vdf:
        vdf["reference_sha256"] = ref_sha
    out["vdf_reference"] = {"rel": VDF_REFERENCE_REL, "sha256": ref_sha,
                            "reference_id": reference["reference_id"]}
    path = root / CAMPAIGN_REL
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(campaign, indent=2) + "\n")
    out["campaign_path"] = path
    out["campaign_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    out["topology_sha256"] = snapshot_sha256(snapshot)
    out["snapshot"] = snapshot
    out["kernel_release"], out["cpu_microcode"] = KERNEL_RELEASE, CPU_MICROCODE
    out["campaign"] = campaign
    # a fresh root commits the calibration set after its anchor; a checkout of its own leaves
    # it to the caller (its HEAD is the set's made_at)
    if fresh:
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "the calibration set, made at the anchor")
    out["git_head"] = git(root, "rev-parse", "HEAD")
    if calcheck:
        write_calcheck(root, out, **calcheck_kw)
    return out


def pinned_references(cal):
    """The reference identities a calibration check records (calcheck_result.json)."""
    refs = {arm: {"path": rec["rel"], "sha256": rec["sha256"],
                  "calibration_id": rec["calibration_id"]}
            for arm, rec in cal["records"].items()}
    ref = cal["vdf_reference"]
    refs["vdf_reference"] = {"path": ref["rel"], "sha256": ref["sha256"],
                             "reference_id": ref["reference_id"]}
    return refs


def measured_cells(campaign, k=2):
    """C6: the idle cells a passing check of ``campaign``'s map at k attacker cpus records,
    every host on the cpu the map gives it (an attacker host on its first cpu for k; a run of
    another k binds when that k starts at the same cpu, as on the D-2 and server maps)."""
    cpu_map = seed_arms.campaign_cpu_map(campaign, k)
    hosts = campaign["hosts"]
    cells = {f"idle/{hosts['server']['name']}": {"core": min(cpu_map["server"]),
                                                  "gating": False, "pass": True}}
    for role in ("legit", "attacker"):
        for h in hosts[role]:
            cells[f"idle/{h['name']}"] = {"core": min(cpu_map[h["name"]]), "gating": True,
                                          "pass": True, "gate_pass": True}
    return cells


def write_calcheck(root, cal, *, marker="PASS", overall="PASS", fail_marker=False,
                   opt_in="False", calcheck_topology=None, calcheck_campaign_sha=None,
                   calcheck_records=None, calcheck_host=None, git_head=DEFAULT,
                   git_dirty="False", reference_records=None, calcheck_kernel=KERNEL_RELEASE,
                   calcheck_microcode=CPU_MICROCODE, calcheck_cpu_map_sha=None,
                   calcheck_cells=None, calcheck_k=DEFAULT, foundation_commit=DEFAULT,
                   git_after_teardown=DEFAULT):
    """``git_after_teardown`` (CAL-5): the driver's record of the git state after teardown,
    by default the render's; a dict replaces some of its values, None records none."""
    root = pathlib.Path(root)
    if git_head is DEFAULT:             # D5: the check ran at the scratch checkout's HEAD
        git_head = cal["git_head"]
    if foundation_commit is DEFAULT:    # D5: and recorded its anchor's foundation commit
        foundation_commit = cal["foundation"]
    if calcheck_k is DEFAULT:           # F-CALK: at the largest k the campaign manifest configures
        calcheck_k = max(cal["campaign"]["workers"]["attacker_k_allowed"])
    cd = root / CALCHECK_REL
    (cd / "calcheck").mkdir(parents=True, exist_ok=True)
    topo = cal["snapshot"] if calcheck_topology is None else calcheck_topology
    (cd / "topology.json").write_text(json.dumps(topo, indent=1, sort_keys=True) + "\n")
    topo_sha = snapshot_sha256(topo)
    items = {"calcheck": "1", "topology_sha256": topo_sha,
             "campaign_manifest_sha256": calcheck_campaign_sha or cal["campaign_sha256"],
             "virtualized_host_opt_in": opt_in,
             "host_fingerprint": cal["host_fingerprint"] if calcheck_host is None
             else calcheck_host,
             "git_head": git_head, "git_dirty": git_dirty,
             "git_status_sha256": CLEAN_STATUS_SHA256,
             "foundation_commit": foundation_commit,
             "kernel_release": calcheck_kernel, "cpu_microcode": calcheck_microcode,
             "attacker_k": calcheck_k}      # F-CALK: the k the check ran at, as a render records it
    if git_after_teardown is not None:          # CAL-5: as the render recorded it, by default
        after = {key: items[key] for key in GIT_STATE_KEYS}
        after.update({} if git_after_teardown is DEFAULT else git_after_teardown)
        items.update((key + GIT_AFTER_TEARDOWN, value) for key, value in after.items())
    for arm, rec in cal["records"].items():
        cid, sha = (calcheck_records or {}).get(arm, (rec["calibration_id"], rec["sha256"]))
        items[f"calcheck_{arm}_calibration_id"] = cid
        items[f"calcheck_{arm}_record_sha256"] = sha
    items = {k: v for k, v in items.items() if v is not None}
    (cd / "run_manifest.txt").write_text("".join(f"{k}={v}\n" for k, v in items.items()))
    if marker is not None:
        (cd / "CALCHECK_PASS").write_text(f"{marker}\ntopology_sha256={topo_sha}\n")
    if fail_marker:
        (cd / "CALCHECK_FAIL").write_text(f"analysis: FAIL\ntopology_sha256={topo_sha}\n")
    refs = pinned_references(cal) if reference_records is None else reference_records
    # C6: the map the check measured and every host's idle cell
    map_sha = seed_arms.campaign_cpu_map_sha256(cal["campaign"]) \
        if calcheck_cpu_map_sha is None else calcheck_cpu_map_sha
    cells = measured_cells(cal["campaign"], calcheck_k) if calcheck_cells is None \
        else calcheck_cells
    (cd / "calcheck" / "calcheck_result.json").write_text(
        json.dumps({"schema": "seed-calcheck/3", "overall": overall, "gate": overall,
                    "reference_records": refs, "cpu_map_sha256": map_sha, "cells": cells}))
    cal["calcheck_rel"] = CALCHECK_REL
    return cal


# --- owner decision A40 (2026-11-12): a check that failed as job 649 did -----------------

WAIVER_A40 = {"decision": "A40", "manifest_version": 13, "quantities": ("vdf", "equix"),
       "waived": ("equix", "equal_time_equix")}


def waiver_quantity(ok=True):
    return {"n": 30, "ratio": 0.995 if ok else 0.86, "pass_ratio": ok, "pass_ci": ok,
            "pass_n": True, "pass_throttle": True, "pass": ok}


def fail_as_job_649(root, edit=None):
    """Rewrite the fixture's check result as job 649 ended: verdict FAIL by its gate, every
    cell measured, the VDF passing in every cell, Equi-X and the equal-time ratio failing,
    drift, confound and the clock regime passing. ``edit(result)`` then changes it."""
    path = pathlib.Path(root) / CALCHECK_REL / "calcheck" / "calcheck_result.json"
    result = json.loads(path.read_text())
    idle = result["cells"]
    nodes = [key.split("/", 1)[1] for key in idle]
    cells = {}
    for condition in ("idle", "loaded", "idle_after"):
        for node in nodes:
            gating = idle[f"idle/{node}"]["gating"] and condition == "idle"
            cells[f"{condition}/{node}"] = {
                "core": idle[f"idle/{node}"]["core"], "gating": gating, "vdf": waiver_quantity(),
                "equix": waiver_quantity(False), "equal_time_equix": {"ratio": 0.86, "pass": False},
                "pass": False, **({"gate_pass": False} if gating else {})}

    def rows(key, names):
        return {node: {"core": idle[f"idle/{node}"]["core"], "vdf": {key: 0.999, "pass": True},
                       "equix": {key: 1.004, "pass": True}, "pass": True} for node in names}
    result.update(
        overall="FAIL", gate="FAIL", quantities=["vdf", "equix"], cells=cells, load_failures={},
        fail_reasons=["CALCHECK_GATE_FAILED: idle cells failing the gate: "
                      + ", ".join(k for k, c in cells.items() if c["gating"])],
        drift={"bound": 0.03, "gating": True, "cores": rows("idle_after_over_idle", nodes)},
        confound={"bound": 0.03, "gating": False, "cores": rows("loaded_over_idle", nodes[:2])},
        clock_regime={"campaign": "cold", "expected": "cold", "problems": {}, "pass": True})
    if edit is not None:
        edit(result)
    path.write_text(json.dumps(result))
    return result
