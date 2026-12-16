#!/usr/bin/env python3
"""O-11 / O-12: bind a SEED comparison run to the calibration it relies on.

A comparison run names the in-container calibration check it relies on
(``calcheck_run_dir`` in run_manifest.txt, from CALCHECK_RUN). The binding holds only when

- the check exists and passed: CALCHECK_PASS (first line PASS), no CALCHECK_FAIL, and
  calcheck/calcheck_result.json ``overall`` PASS; or (owner decision A40, 2026-11-12) it
  failed in the two waived Equi-X criteria only (and, owner decision A45, 2026-11-12, in the
  Equi-X part of a drift or confound row), under the one campaign manifest
  CALCHECK_WAIVERS names (check_waiver; the binding then reports a CALCHECK_WAIVER note);
- it ran on the same CPU topology: its topology.json, its marker and its manifest name the
  run's topology sha256;
- it ran under the same campaign manifest (sha256) and the same virtualized-host opt-in;
- it checked the records the campaign pins (calibration id and record sha256 per PoW arm),
  and a PoW run used exactly that record;
- every record the campaign pins carries the topology of the host it was made on
  (``measurement.cpu_topology`` = {schema, sha256, snapshot}, read by the calibration tools
  when they make the record, from Part B on; records must be made on the measuring host)
  and that topology is the run's. A record without it predates topology recording: a fresh
  calibration on this host is required;
- (C6, docs/plan_multihost.md E7) the check measured the run's CPU map: its
  calcheck_result.json names the run's cpu_map_sha256 (CALIBRATION_CPU_MAP_MISMATCH), and
  an idle cell of every host on the cpu the run's map gives it, the server's, every legit
  host's and every attacker host's first (CALIBRATION_ROLE_UNMEASURED);
- (F-CALK, CAL-K; owner 2026-10-17) the check was made at the largest k the campaign
  manifest configures (CALIBRATION_K_NOT_LARGEST: the GO rule reads its loaded cells), the
  run's k is not above the check's (CALIBRATION_K_ABOVE_CHECK), every attacker cpu of the
  run's k is one the check measured or loaded at its k (CALIBRATION_K_CPUS_UNCOVERED), and
  both record their k (CALIBRATION_K_UNKNOWN);
- (D5, owner 2026-10-15) the run's commit, which is the check's, descends from the
  foundation commit the anchor names (docs/POW/recalibration-anchor.json), and every
  first-parent commit after it touches only what the anchor allows after it (records,
  docs/*.md, the anchor file) or the campaign manifest; a merge is refused unless the merge
  allowlist names it (CALIBRATION_FOUNDATION_SCOPE). The run and the check record the
  foundation commit (``foundation_commit``), which must be the anchor's
  (CALIBRATION_FOUNDATION_MISMATCH);
- (CAL-5, owner 2026-10-19) the check ended on the commit and tree it started with: its
  run_manifest.txt git state after teardown is its render's (CALIBRATION_GIT_STATE_CHANGED);
- (CAL-1, owner 2026-10-19) every pinned record and the VDF reference were made on a clean
  tree at a commit of that scope, an ancestor of the run's commit
  (CALIBRATION_RECORD_PROVENANCE: a record made under another foundation, at an unknown
  commit or on a dirty tree needs a fresh calibration); (OBS-1) every PoW record cites the
  VDF reference the campaign pins (CALIBRATION_RECORD_REFERENCE).

Nothing here reads a default for a missing value. Used by validate_seed_run.py (every
comparison run) and by run_comparison.sh before sudo (``check``; ``largest-k`` gives the k of
its calibration check):

    python3 calibration_binding.py check --repo-root R --campaign-manifest M \\
        --calcheck-run <repo-relative calcheck run dir> --topology-kv <topology.kv> --arm A \\
        --attacker-k K

Exit status: 0 bound, 1 not bound (one FATAL line per problem), 2 usage error.
"""

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PASS_MARKER = "CALCHECK_PASS"
FAIL_MARKER = "CALCHECK_FAIL"
RESULT_REL = os.path.join("calcheck", "calcheck_result.json")
RECORD_TOPOLOGY_KEY = "cpu_topology"
RECORD_TOPOLOGY_KEYS = ("schema", "sha256", "snapshot")
POW_ARMS = ("hashcash", "equix")
# CAL-1 (owner, 2026-10-19): where a PoW record and the VDF reference keep the commit they were
# made at and whether its tree was clean ((commit path, dirty-flag path); make_record.py and
# e8_record.py write a record's, e8_record.vdf_reference the reference's source)
RECORD_PROVENANCE = {"record": (("git_commit",), ("measurement", "dirty_tree")),
                     "reference": (("source", "git_commit"), ("source", "git_dirty"))}
# OBS-1 (owner, 2026-10-19): where a PoW record cites the sha256 of the VDF reference its
# equal-time pin rests on (Hashcash: the D1 reference and the c_vdf provenance's source;
# Equi-X: its backend payload's reference)
RECORD_CITED_REFERENCE = {
    "hashcash": (("measurement", "d1", "vdf_reference", "sha256"),
                 ("measurement", "vdf_reference", "content", "source_sha256")),
    "equix": (("backend_payload", "vdf_reference", "reference_sha256"),)}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
# Owner decision B3 (2026-11-11): a one-time CAL-1 exception, scoped to the two record files of
# job 592 and to nothing else. After job 592 the anchor's foundation had to move (the R7 report
# fix, the L0 promote change and B2: code), and CAL-1 then refuses the two records, which were
# made at a commit of the previous foundation's scope. The owner ruled that they stand: no code
# that decides what job 592 measured changed (e8_record.MEASURING_CODE differs in no file; the
# function-level ruling in the internal design notes).
# That sentence is true of the foundations up to 2151242 (the campaign commit d6ca250). Since
# decision A44 (2026-11-12, the owner's per-solve CPU record) one MEASURING_CODE file differs
# from job 592's commit: src/pow/backends/equix/backend.py, whose two worker loops now read
# sched_getcpu() immediately before and after each call of _run_job and carry the two numbers
# in the job's result. _run_job itself, the function that searches and takes every timing, is
# unchanged (its source hash is pinned by tests/split_client/test_solve_sched_cpu.py). The
# exception below still rests on the owner's ruling for job 592's records; A44 in REPORT.md
# records this difference openly.
# An entry is keyed by the sha256 of the record FILE, so it holds for those bytes only, and it
# pins the commit the record names (made_at) and the foundation that commit was made under.
# For such a record CAL-1 checks the commit against that previous foundation instead of the
# anchor's. Everything else is required as for every record: a clean tree, a commit of the
# repository inside the (previous) foundation's scope, and an ancestor of the run's commit.
# Any other record made outside the anchor's foundation scope is refused as before; a new
# entry is an owner decision, never a fix.
CAL1_EXCEPTIONS = {
    # the Equi-X record equix-target-20261110-1 (job 592's measurement)
    "b6879cc2e0f4cf5e869e87e58e2d2a0aefe7a25783e0835a6391ab4fc4b83d1f": {
        "made_at": "9b81523e2e5ffabfe6701592a13485abb5370182",
        "foundation": "7312bfb6ded2b8e1f2e7659116dc0b917d4d7bc1"},
    # the VDF reference vdf-d1-target-20261110-1 (job 592's measurement)
    "73edb80a2aedada5b9372fd190e5102c8ef1dc17cd06e19be8925da7b7b95cea": {
        "made_at": "9b81523e2e5ffabfe6701592a13485abb5370182",
        "foundation": "7312bfb6ded2b8e1f2e7659116dc0b917d4d7bc1"},
}


def cal1_exception(sha256, commit):
    """Owner decision B3: the CAL1_EXCEPTIONS entry of the record file whose sha256 is
    ``sha256``, when the commit the record names is the entry's; else None."""
    entry = CAL1_EXCEPTIONS.get(sha256) if isinstance(sha256, str) else None
    return entry if entry is not None and commit == entry["made_at"] else None


# Owner decision A40 (2026-11-12; the internal design notes,
# Session 7): for campaign v13 the Equi-X criterion of the calibration check is waived, in two
# quantities of a cell: the Equi-X throughput ratio to its reference ("equix": its ratio bound
# and its 95 % CI bound) and the equal-time ratio equix/vdf ("equal_time_equix"). The grounds
# are the owner's: the frozen Equi-X reference rate was recorded under firmware clock boost in
# 27 of 30 samples and does not reproduce on the host, and the campaign's Equi-X effort does
# not depend on it. Nothing of the check changes: its criteria, its references, its code and
# its verdict are as they were, and a waived check still says FAIL (check_verdict,
# CALCHECK_FAIL, calcheck_result.json). Only the binding reads the waiver (check_waiver), and
# every run it binds records it (the note CALCHECK_WAIVER; calcheck_waiver in run_manifest.txt
# and validation.json).
# An entry is keyed by the sha256 of the campaign manifest, so it holds for that campaign only.
# The waiver is a rule, not a pin of one result file, because a check must be made at the
# run's commit (CALIBRATION_HEAD_MISMATCH) and so is made again whenever the commit moves.
# The rule: a FAIL is covered only when the VDF passes in every cell, the Equi-X measurement
# of every cell is whole (sample count and no throttling), drift, confound and the clock
# regime pass, every planned load ran, and the check names no failure but its gate. Any other
# failed check is refused as before; a new entry is an owner decision, never a fix.
# Owner decision A45 (2026-11-12: "Run the check once. No repetitions. If only Equi-X fails and
# VDF passes, log it as a known limitation (turbo noise) and continue."): for campaign v13 a
# drift row or a confound row that fails in its Equi-X part only is covered too
# ("waived_rows"), and with it the check's CALCHECK_DRIFT_FAILED reason. Job 657 (2026-11-12
# 13:19 UTC) showed the cause: the firmware's turbo boost starts inside some of the 1.1-s
# Equi-X samples and not others, and that changes over minutes, so the Equi-X idle, loaded
# and idle_after rates of one cpu differ by more than 3 % while its VDF rates agree within
# 2 %. The VDF part of every drift and confound row, the VDF in every cell, the clock regime,
# the host clock (CALCHECK_HOST_CLOCK_FAILED) and the loads are required as before.
WAIVER_NOTE = "CALCHECK_WAIVER"
WAIVER_NONE = "none"
CALCHECK_RESULT_SCHEMA = "seed-calcheck/3"
CALCHECK_WAIVERS = {
    # campaign manifest v13
    "bba9c2ee1b29ca59c538239932390cd3ec6543a2dc5e7fbb46b3db6a55057579": {
        "decision": "A40", "manifest_version": 13,
        "quantities": ("vdf", "equix"),
        "waived": ("equix", "equal_time_equix"),
        # A45 (owner, 2026-11-12: "If only Equi-X fails and VDF passes, log it as a known
        # limitation (turbo noise) and continue."): a drift or confound row that fails in
        # these quantities only is covered too; the VDF part of every row is required
        "waived_rows": ("equix",), "rows_decision": "A45"},
}
# the parts of a measured quantity that say the measurement itself is whole; they are required
# of the waived "equix" too (its ratio and CI bounds are what the waiver covers)
WAIVER_MEASUREMENT_KEYS = ("pass_n", "pass_throttle")
WAIVER_GATE_REASON = "CALCHECK_GATE_FAILED:"
WAIVER_DRIFT_REASON = "CALCHECK_DRIFT_FAILED:"


def waiver_label(waiver):
    """What a run records for a waiver in use (run_manifest.txt calcheck_waiver)."""
    return f"{WAIVER_NOTE}:{waiver['decision']}"


def _rows_pass(block, what, refusals, waived=()):
    """Whether ``block`` (the result's drift or confound) passes on every cpu it names. A row
    that fails in ``waived`` quantities only (its own verdict False, every other part True)
    is not a refusal; the cpus of those rows are returned."""
    cores = block.get("cores") if isinstance(block, dict) else None
    if not isinstance(cores, dict) or not cores:
        refusals.append(f"{what} names no cpu")
        return []
    bad, lifted = [], []
    for node in sorted(cores):
        row = cores[node]
        parts = {q: p for q, p in row.items() if isinstance(p, dict)} \
            if isinstance(row, dict) else {}
        failing = sorted(q for q, p in parts.items() if p.get("pass") is not True)
        if isinstance(row, dict) and row.get("pass") is True and not failing:
            continue
        if isinstance(row, dict) and row.get("pass") is False and failing \
                and all(q in waived for q in failing) \
                and any(q not in waived for q in parts):
            lifted.append(node)
        else:
            bad.append(node)
    if bad:
        refusals.append(f"{what} does not pass on {', '.join(bad)}")
    return lifted


def waived_rows(result, waiver):
    """{"drift": cpus, "confound": cpus}: the rows of the failed check ``result`` that fail
    in the waiver's ``waived_rows`` quantities only (A45)."""
    rows = tuple(waiver.get("waived_rows", ()))
    return {what: _rows_pass(result.get(what), what, [], rows) for what in ("drift", "confound")}


def waiver_refusals(result, waiver):
    """Every reason the failed check ``result`` (its calcheck_result.json) is not covered by
    ``waiver`` (a CALCHECK_WAIVERS entry), as texts; [] when it failed in the waived
    quantities only. Reads the result's own verdicts, never a ratio or a bound."""
    refusals = []
    if result.get("schema") != CALCHECK_RESULT_SCHEMA:
        refusals.append(f"result schema {result.get('schema')!r}, not {CALCHECK_RESULT_SCHEMA!r}")
    if result.get("overall") != "FAIL":
        refusals.append(f"overall={result.get('overall')!r}: a waiver covers a FAIL verdict only")
    if result.get("quantities") != list(waiver["quantities"]):
        refusals.append(f"the check measured {result.get('quantities')!r}, not "
                        f"{list(waiver['quantities'])!r}")
    rows = tuple(waiver.get("waived_rows", ()))
    drift_lifted = _rows_pass(result.get("drift"), "drift", [], rows)
    # the drift reason is covered only when a drift row fails in the waived quantities alone
    # (a row failing in anything else is refused below, by the drift block itself)
    covered = (WAIVER_GATE_REASON,) + ((WAIVER_DRIFT_REASON,) if drift_lifted else ())
    reasons = result.get("fail_reasons")
    if not isinstance(reasons, list) or not reasons:
        refusals.append("the check names no fail reason")
    else:
        refusals += [f"fail reason outside the waiver: {reason}" for reason in reasons
                     if not (isinstance(reason, str) and reason.startswith(covered))]
    if result.get("load_failures") != {}:
        refusals.append(f"load_failures={result.get('load_failures')!r}: not every planned load ran")
    cells = result.get("cells")
    if not isinstance(cells, dict) or not cells:
        refusals.append("the check has no cells")
        cells = {}
    waived_failures = 0
    for key in sorted(cells):
        cell = cells[key]
        if not isinstance(cell, dict) or "missing" in cell or "load_failed" in cell:
            refusals.append(f"{key}: not measured")
            continue
        vdf = cell.get("vdf")
        if not isinstance(vdf, dict) or vdf.get("pass") is not True:
            refusals.append(f"{key}: vdf does not pass")
        for name in waiver["waived"]:
            part = cell.get(name)
            if not isinstance(part, dict) or not isinstance(part.get("pass"), bool):
                refusals.append(f"{key}: {name} has no verdict")
                continue
            waived_failures += part["pass"] is False
            if name in waiver["quantities"]:
                refusals += [f"{key}: {name} {check} is not true"
                             for check in WAIVER_MEASUREMENT_KEYS if part.get(check) is not True]
        known = set(waiver["quantities"]) | set(waiver["waived"])
        other = sorted(name for name, part in cell.items()
                       if name not in known and isinstance(part, dict)
                       and part.get("pass") is False)
        refusals += [f"{key}: {name} fails and is not waived" for name in other]
    if cells and not waived_failures and not drift_lifted:
        refusals.append("no waived quantity fails in any cell: the waiver explains no failure")
    _rows_pass(result.get("drift"), "drift", refusals, rows)
    _rows_pass(result.get("confound"), "confound", refusals, rows)
    regime = result.get("clock_regime")
    if not isinstance(regime, dict) or regime.get("pass") is not True:
        refusals.append("clock_regime does not pass")
    return refusals


def check_waiver(path, rel, result, campaign_sha256):
    """Owner decision A40: whether the failed calibration check at ``path`` (``rel``) binds
    runs of the campaign manifest ``campaign_sha256`` under a CALCHECK_WAIVERS entry.
    Returns (waiver entry or None, the fields of its CALCHECK_FAIL marker, a text): with an
    entry, the text is the CALCHECK_WAIVER note's detail; without one, why no waiver covers
    the check (None when the campaign has no waiver at all)."""
    waiver = CALCHECK_WAIVERS.get(campaign_sha256) if isinstance(campaign_sha256, str) else None
    if waiver is None:
        return None, {}, None
    refusals = waiver_refusals(result, waiver)
    marker = {}
    if os.path.exists(os.path.join(path, PASS_MARKER)):
        refusals.append(f"{rel} has {PASS_MARKER} next to a FAIL verdict")
    try:
        with open(os.path.join(path, FAIL_MARKER)) as fh:
            marker = dict(line.split("=", 1) for line in fh.read().splitlines()[1:] if "=" in line)
    except (OSError, ValueError):
        refusals.append(f"{rel} has no readable {FAIL_MARKER}")
    if refusals:
        return None, {}, (f"waiver {waiver['decision']} does not cover {rel}: "
                          + "; ".join(refusals))
    cells = result["cells"]
    failing = {name: sorted(k for k, c in cells.items() if c[name]["pass"] is False)
               for name in waiver["waived"]}
    counts = "; ".join(f"{name} fails in {len(keys)} of {len(cells)} cells"
                       + (f" ({', '.join(keys)})" if keys else "")
                       for name, keys in failing.items())
    lifted = waived_rows(result, waiver)
    rows = "drift, confound and clock_regime pass"
    if lifted["drift"] or lifted["confound"]:
        only = "/".join(waiver["waived_rows"])
        rows = ("; ".join(f"{what} fails in {only} only on {', '.join(lifted[what])}"
                          if lifted[what] else f"{what} passes" for what in ("drift", "confound"))
                + f" ({waiver['rows_decision']}: the vdf part of every row passes); "
                  f"clock_regime passes")
    detail = (f"{waiver['decision']} (owner, 2026-11-12): {rel} has verdict FAIL and binds "
              f"under the waiver of the Equi-X calibration criterion for campaign manifest "
              f"v{waiver['manifest_version']} ({campaign_sha256}): {counts}; vdf passes in "
              f"{len(cells)} of {len(cells)} cells; {rows}")
    return waiver, marker, detail


def waiver_used(notes):
    """What a run records as calcheck_waiver for the notes of its binding: the label of the
    waiver in use (CALCHECK_WAIVER:<decision>), else ``none``."""
    labels = [note["label"] for note in notes or [] if note.get("code") == WAIVER_NOTE]
    return labels[0] if labels else WAIVER_NONE


def _problem(code, detail):
    return {"code": code, "detail": detail}


def _cpu_topology():
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import cpu_topology
    return cpu_topology


# D5 (owner, 2026-10-15): the foundation commit and the campaign commit. The anchor
# (seed_arms.ANCHOR_FILE, foundation_commit) names the reviewed code base; the commit a check
# and its runs are made at may differ from it only by what the recalibration anchor allows
# after it (its records, docs/*.md, the anchor file) and by the campaign manifest. Those are
# the rules of experiments/scripts/pow_calibration/validate_record.py (RECALIBRATION_PATTERNS,
# the recalibration anchor's forbidden roots, check_head_ancestry), built here as it builds
# them from their source, src.pow.backends, imported on the host only (campaign_scope): no
# record directory is written here (F-02). The anchor file is read by seed_arms.read_foundation
# (the standard library alone, validate_record.read_recalibration_anchor's checks), because the
# render records its foundation commit under the SEED python.
# tests/experiments/test_seed_calibration_binding.py checks both against validate_record.
MERGE_ALLOWLIST_REL = "experiments/scripts/pow_calibration/merge_allowlist.txt"
_HEX40 = re.compile(r"^[0-9a-f]{40}$")


def _seed_arms():
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import seed_arms
    return seed_arms


def campaign_scope():
    """(patterns, forbidden roots): a commit after the foundation may touch a path that a
    pattern matches (validate_record's recalibration patterns and the campaign manifest), never
    one under a forbidden root. From src.pow.backends of this file's checkout, imported on
    first use (the host only)."""
    root = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
    if root not in sys.path:
        sys.path.insert(0, root)
    from src.pow.backends import (ARCHIVED_ARTIFACT_DIRS, FROZEN_VDF_DOCS_ROOTS,
                                  LEGACY_DOCS_ROOTS, NEW_RUN_DIRS, RECALIBRATION_ANCHOR_FILE,
                                  VDF_RECALIBRATION_DIRS)
    patterns = (("docs/*.md", RECALIBRATION_ANCHOR_FILE)
                + tuple(f"{d}/*" for d in NEW_RUN_DIRS + VDF_RECALIBRATION_DIRS)
                + (_seed_arms().CAMPAIGN_MANIFEST_REL,))
    return patterns, ARCHIVED_ARTIFACT_DIRS + tuple(LEGACY_DOCS_ROOTS) + FROZEN_VDF_DOCS_ROOTS


def merge_allowlist(repo_root):
    """The merges admitted after the foundation: the full hashes of the checkout's merge
    allowlist (``<40 hex> <justification>`` lines, as validate_record.load_merge_allowlist
    reads them); none without the file."""
    try:
        with open(os.path.join(repo_root, MERGE_ALLOWLIST_REL), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return frozenset()
    allowed = set()
    for line in lines:
        sha, _, why = line.strip().partition(" ")
        if _HEX40.match(sha) and why.strip():
            allowed.add(sha)
    return frozenset(allowed)


def _git(repo_root, *args):
    return subprocess.run(["git", "-C", str(repo_root), *args], capture_output=True, text=True,
                          timeout=60, check=False)


def foundation_problems(repo_root, git_head, subject="the run's commit", foundation=None):
    """D5: the run's commit must descend from the anchor's foundation commit, and every
    first-parent commit after it may touch only what the recalibration anchor allows after it
    or the campaign manifest, never one of the anchor's forbidden roots (campaign_scope); a
    merge is refused unless the merge allowlist names it (validate_record.check_head_ancestry's
    rules; CALIBRATION_FOUNDATION_SCOPE). CAL-1 applies the same rule to the commit a record
    was made at (``subject`` names the commit in the details). ``foundation`` replaces the
    anchor's for a record of CAL1_EXCEPTIONS only (owner decision B3; provenance_problems)."""
    if foundation is None:
        foundation, reason = _seed_arms().read_foundation(repo_root)
        if foundation is None:
            return [_problem("CALIBRATION_FOUNDATION_SCOPE", reason)]
    if not isinstance(git_head, str) or not _HEX40.match(git_head):
        return [_problem("CALIBRATION_FOUNDATION_SCOPE",
                         f"{subject} {git_head!r} is not 40 lowercase hex")]
    for name, value in (("the foundation", foundation), (subject, git_head)):
        if not _is_commit(repo_root, value):
            return [_problem("CALIBRATION_FOUNDATION_SCOPE",
                             f"{name} {value} is not a commit of {repo_root}")]
    if not _is_ancestor(repo_root, foundation, git_head):
        return [_problem("CALIBRATION_FOUNDATION_SCOPE",
                         f"the foundation commit {foundation} is not an ancestor of {subject} "
                         f"{git_head}")]
    patterns, forbidden = campaign_scope()
    problems, allowed_merges = [], merge_allowlist(repo_root)
    log = _git(repo_root, "log", "--first-parent", "--format=%H %P", f"{foundation}..{git_head}")
    for line in log.stdout.splitlines():
        sha, *parents = line.split()
        if len(parents) != 1:
            if len(parents) > 1 and sha in allowed_merges:
                continue
            problems.append(_problem("CALIBRATION_FOUNDATION_SCOPE",
                                     f"{sha} is a merge commit after the foundation"))
            continue
        changed = _git(repo_root, "diff-tree", "--no-commit-id", "--name-only", "-r", sha)
        for path in changed.stdout.splitlines():
            if any(path == root or path.startswith(root + "/") for root in forbidden):
                problems.append(_problem("CALIBRATION_FOUNDATION_SCOPE",
                                         f"{sha} touches {path}, an archived or frozen record"))
            elif not any(fnmatch.fnmatchcase(path, p) for p in patterns):
                problems.append(_problem("CALIBRATION_FOUNDATION_SCOPE",
                                         f"{sha} touches {path}, which may not change after the "
                                         f"foundation commit {foundation}"))
    return problems


def _is_commit(repo_root, value):
    return _git(repo_root, "cat-file", "-t", value).stdout.strip() == "commit"


def _is_ancestor(repo_root, older, newer):
    return _git(repo_root, "merge-base", "--is-ancestor", older, newer).returncode == 0


_MISSING = object()


def _field(doc, path):
    """The value at ``path`` (a tuple of keys) of a record or reference, or _MISSING."""
    for key in path:
        if not isinstance(doc, dict) or key not in doc:
            return _MISSING
        doc = doc[key]
    return doc


def _shown(value):
    return "missing" if value is _MISSING else repr(value)


def provenance_problems(repo_root, doc, label, kind, git_head, sha256=None, notes=None):
    """CAL-1 (owner, 2026-10-19): a pinned record (``kind`` "record") or the VDF reference
    ("reference") binds a run only when it was made on a clean tree, at a repository commit
    of the run's foundation scope (foundation_problems, the rule of the run's own commit) that
    is an ancestor of the run's commit (CALIBRATION_RECORD_PROVENANCE). Without the anchor's
    foundation the run is refused by its own scope, and the commit is not compared.
    Owner decision B3 (2026-11-11): for a record file of CAL1_EXCEPTIONS (``sha256``, the
    sha256 of the file's bytes, with the commit the entry pins) the scope is the entry's
    previous foundation; each use is appended to ``notes``. Nothing else differs."""
    commit_path, dirty_path = RECORD_PROVENANCE[kind]
    commit, dirty = _field(doc, commit_path), _field(doc, dirty_path)
    found = []
    if dirty is not False:
        found.append(_problem("CALIBRATION_RECORD_PROVENANCE",
                              f"{label} was made on a tree that was not clean "
                              f"({'.'.join(dirty_path)}={_shown(dirty)})"))
    if not isinstance(commit, str) or not _HEX40.match(commit):
        found.append(_problem("CALIBRATION_RECORD_PROVENANCE",
                              f"{label} names no commit it was made at "
                              f"({'.'.join(commit_path)}={_shown(commit)})"))
        return found
    if _seed_arms().read_foundation(repo_root)[0] is None:
        return found
    exception = cal1_exception(sha256, commit)
    scope = foundation_problems(repo_root, commit, subject="the commit it was made at",
                                foundation=None if exception is None else exception["foundation"])
    if exception is not None and notes is not None:
        notes.append({"code": "CAL1_EXCEPTION",
                      "detail": f"{label}: checked against the previous foundation "
                                f"{exception['foundation']} (owner decision B3, 2026-11-11: a "
                                f"one-time CAL-1 exception for the record file with sha256 "
                                f"{sha256}, made at {commit})"})
    found += [_problem("CALIBRATION_RECORD_PROVENANCE", f"{label}: {p['detail']}")
              for p in scope]
    if not scope and isinstance(git_head, str) and _HEX40.match(git_head) \
            and _is_commit(repo_root, git_head) and not _is_ancestor(repo_root, commit, git_head):
        found.append(_problem("CALIBRATION_RECORD_PROVENANCE",
                              f"{label} was made at {commit}, which is not an ancestor of the "
                              f"run's commit {git_head}"))
    return found


def cited_reference_problems(record, arm, label, pinned):
    """OBS-1 (owner, 2026-10-19): every place a PoW record cites the VDF reference its
    equal-time pin rests on names the reference the campaign pins (its sha256 ``pinned``;
    CALIBRATION_RECORD_REFERENCE)."""
    found = []
    for path in RECORD_CITED_REFERENCE[arm]:
        cited = _field(record, path)
        if cited != pinned:
            found.append(_problem("CALIBRATION_RECORD_REFERENCE",
                                  f"{label} cites the VDF reference {_shown(cited)} at "
                                  f"{'.'.join(path)}; the campaign pins {pinned!r}"))
    return found


def read_kv(path):
    """key=value lines; the first value of a key wins (as validate_seed_run.read_manifest)."""
    out = {}
    with open(path) as fh:
        for line in fh.read().splitlines():
            key, sep, value = line.partition("=")
            if sep and key not in out:
                out[key] = value
    return out


def _made_with(doc, key):
    """A record keeps ``key`` under measurement; the VDF reference keeps it at top level."""
    if not isinstance(doc, dict):
        return None
    measurement = doc.get("measurement")
    if isinstance(measurement, dict) and key in measurement:
        return measurement[key]
    return doc.get(key)


def record_host(doc, *, label):
    """F-02: (problems, host fingerprint) of a record or reference. A Hashcash record also
    carries hardware.hostname_salted_sha256 from its measurement run: both must agree."""
    host = _made_with(doc, "host_fingerprint")
    if host is None:
        return [_problem("CALIBRATION_HOST_UNKNOWN",
                         f"{label} names no host_fingerprint: a fresh calibration on this host "
                         f"is required")], None
    if not isinstance(host, str) or not _HEX64.match(host):
        return [_problem("CALIBRATION_HOST_UNKNOWN",
                         f"{label}: host_fingerprint {host!r} is not 64 lowercase hex")], None
    hardware = doc.get("hardware") if isinstance(doc, dict) else None
    other = hardware.get("hostname_salted_sha256") if isinstance(hardware, dict) else None
    if other is not None and other != host:
        return [_problem("CALIBRATION_HOST_MISMATCH",
                         f"{label}: measurement host {host} and hardware host {other} "
                         f"differ")], None
    return [], host


def record_topology(record, *, label):
    """(problems, sha256) of a calibration record's measurement.cpu_topology (the VDF
    reference's top-level cpu_topology)."""
    topo = _cpu_topology()
    entry = _made_with(record, RECORD_TOPOLOGY_KEY)
    if entry is None:
        return [_problem("CALIBRATION_PREDATES_TOPOLOGY",
                         f"{label} predates topology recording (no measurement."
                         f"{RECORD_TOPOLOGY_KEY}): a fresh calibration on this host is "
                         f"required")], None
    if not isinstance(entry, dict) or set(entry) != set(RECORD_TOPOLOGY_KEYS) \
            or entry["schema"] != topo.SCHEMA:
        return [_problem("CALIBRATION_TOPOLOGY_MALFORMED",
                         f"{label}: measurement.{RECORD_TOPOLOGY_KEY} must be "
                         f"{{schema: {topo.SCHEMA!r}, sha256, snapshot}}")], None
    bad = topo.validate_snapshot(entry["snapshot"])
    if bad:
        return [_problem("CALIBRATION_TOPOLOGY_MALFORMED",
                         f"{label}: snapshot: {bad[0]['detail']}")], None
    digest = topo.snapshot_sha256(entry["snapshot"])
    if entry["sha256"] != digest:
        return [_problem("CALIBRATION_TOPOLOGY_MALFORMED",
                         f"{label}: recorded sha256 {entry['sha256']} is not the sha256 of its "
                         f"snapshot ({digest})")], None
    return [], digest


def calcheck_results_prefix(repo_root=None):
    """experiments/results/misc/: a calibration check lives in the misc class (D-5;
    scripts/lib/results_layout.py, loaded by file path through seed_arms)."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import seed_arms
    layout = seed_arms.results_layout(repo_root)
    return layout.class_root(layout.CLASS_MISC) + "/"


def _calcheck_dir(repo_root, rel):
    prefix = calcheck_results_prefix(repo_root)
    if not isinstance(rel, str) or not rel or os.path.isabs(rel) \
            or ".." in rel.split("/") or not rel.startswith(prefix):
        return None, [_problem("CALIBRATION_CALCHECK_PATH",
                               f"calcheck_run_dir={rel!r} must be a repository-relative "
                               f"directory under {prefix}")]
    path = os.path.join(repo_root, rel)
    if not os.path.isdir(path):
        return None, [_problem("CALIBRATION_CALCHECK_MISSING",
                               f"no calibration check directory {rel}")]
    return path, []


def check_verdict(path, rel):
    """Whether the calibration check at ``path`` (``rel``, repository-relative) passed:
    CALCHECK_PASS (first line PASS), no CALCHECK_FAIL, and calcheck/calcheck_result.json
    ``overall`` PASS. The one reading of a check's verdict (CAL-3, owner 2026-10-19), for the
    binding and for the listing of every check (the analysis repository's
    calcheck_evidence.py, CE-06). Returns (its CALCHECK_PASS fields, its result ({} when
    unreadable), its CALIBRATION_NOT_PASSED problems: none when it passed)."""
    problems = []
    if os.path.exists(os.path.join(path, FAIL_MARKER)):
        problems.append(_problem("CALIBRATION_NOT_PASSED", f"{rel} has {FAIL_MARKER}"))
    marker = {}
    try:
        with open(os.path.join(path, PASS_MARKER)) as fh:
            lines = fh.read().splitlines()
        if not lines or lines[0] != "PASS":
            problems.append(_problem("CALIBRATION_NOT_PASSED",
                                     f"{rel}/{PASS_MARKER} does not start with PASS"))
        marker = dict(line.split("=", 1) for line in lines[1:] if "=" in line)
    except (OSError, ValueError):       # unreadable or not UTF-8: not a pass
        problems.append(_problem("CALIBRATION_NOT_PASSED", f"{rel} has no {PASS_MARKER}"))
    try:
        with open(os.path.join(path, RESULT_REL)) as fh:
            result = json.load(fh)
    except (OSError, ValueError):
        result = None
    if not isinstance(result, dict):
        result = {}
    overall = result.get("overall")
    if overall != "PASS":
        problems.append(_problem("CALIBRATION_NOT_PASSED",
                                 f"{rel}/{RESULT_REL}: overall={overall!r}"))
    return marker, result, problems


def calibration_checks(repo_root):
    """CAL-3 (owner, 2026-10-19): every calibration check of the checkout ``repo_root``, as
    (the repository-relative run directories whose run_manifest.txt says calcheck=1, those
    whose run_manifest.txt cannot be read), each sorted. A check lives under the misc class
    (calcheck_results_prefix); a run directory's own subdirectories are not searched."""
    top = os.path.join(repo_root, calcheck_results_prefix(repo_root))
    checks, unreadable = [], []
    for here, dirs, files in os.walk(top):
        if "run_manifest.txt" not in files:
            continue
        dirs[:] = []
        rel = os.path.relpath(here, repo_root)
        try:
            if read_kv(os.path.join(here, "run_manifest.txt")).get("calcheck") == "1":
                checks.append(rel)
        except (OSError, ValueError):   # unreadable or not UTF-8: it may be a check
            unreadable.append(rel)
    return sorted(checks), sorted(unreadable)


def measuring_cpus(run, campaign):
    """{node: the cpu its idle cell must be measured on} of the run's resolved map (its
    cpu_map.<role> values: the run manifest's, or the driver's topology.kv): the server's
    cpu, every legit host's and every attacker host's first; None where the run records no
    valid cpus."""
    topo, hosts = _cpu_topology(), campaign["hosts"]
    out = {}
    for node, key in [(hosts["server"]["name"], "server")] + [
            (h["name"], h["name"]) for role in ("legit", "attacker") for h in hosts[role]]:
        try:
            cpus = topo.parse_cpulist(run.get(f"cpu_map.{key}"), key)
        except topo.TopologyError:          # missing or malformed
            cpus = []
        out[node] = cpus[0] if cpus else None
    return out


def map_problems(rel, result, run, campaign):
    """C6 (E7): the check measured the run's map, on every host's cpu."""
    found = []
    measured_map = result.get("cpu_map_sha256")
    if measured_map is None or measured_map != run.get("cpu_map_sha256"):
        found.append(_problem("CALIBRATION_CPU_MAP_MISMATCH",
                              f"{rel}/{RESULT_REL} measured cpu map {measured_map!r}; the "
                              f"run's is {run.get('cpu_map_sha256')!r}"))
    cells = result.get("cells") if isinstance(result.get("cells"), dict) else {}
    for node, cpu in measuring_cpus(run, campaign).items():
        cell = cells.get(f"idle/{node}")
        core = cell.get("core") if isinstance(cell, dict) and "missing" not in cell else None
        if cpu is None or core != cpu:
            found.append(_problem("CALIBRATION_ROLE_UNMEASURED",
                                  f"{rel}: the run's map gives {node} cpu {cpu!r}; the check "
                                  f"measured {node} idle on {core!r}"))
    return found


def largest_k(campaign):
    """F-CALK (CAL-K): the largest attacker k the campaign manifest configures, the k of the
    one calibration check that binds the runs of every k."""
    return max(campaign["workers"]["attacker_k_allowed"])


def _k(value):
    """An attacker k as a manifest records it (a canonical positive integer), or None."""
    return int(value) if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]*", value) else None


def k_problems(rel, cm, run, campaign):
    """F-CALK (CAL-K; owner, 2026-10-17): one check at the largest k the campaign manifest
    configures binds the runs of every k up to its own. A check made at a smaller k binds no
    run (CALIBRATION_K_NOT_LARGEST: the GO rule reads its loaded cells, which must carry the
    heaviest attacker load), and a run above the check's k is refused
    (CALIBRATION_K_ABOVE_CHECK). So is a run with an attacker cpu at its k that its host does
    not have at the check's k (CALIBRATION_K_CPUS_UNCOVERED: the check neither measured nor
    loaded that cpu; a map nested across k, as CAL-K has it, never trips this). A check or a
    run that records no k does not bind (CALIBRATION_K_UNKNOWN)."""
    found = []
    check_k, run_k = _k(cm.get("attacker_k")), _k(run.get("attacker_k"))
    if check_k is None:
        found.append(_problem("CALIBRATION_K_UNKNOWN", f"{rel} records no valid attacker_k "
                                                       f"({cm.get('attacker_k')!r})"))
    if run_k is None:
        found.append(_problem("CALIBRATION_K_UNKNOWN", f"the run records no valid attacker_k "
                                                       f"({run.get('attacker_k')!r})"))
    if check_k is None:
        return found
    largest = largest_k(campaign)
    if check_k != largest:
        found.append(_problem("CALIBRATION_K_NOT_LARGEST",
                              f"{rel} was made at k={check_k}; the campaign manifest's largest "
                              f"k is {largest}: one check at the largest k binds every k (CAL-K), "
                              f"and the GO rule reads its loaded cells"))
    if run_k is None:
        return found
    if run_k > check_k:
        found.append(_problem("CALIBRATION_K_ABOVE_CHECK",
                              f"the run's k={run_k} is above the k={check_k} {rel} was made at"))
        return found
    seed_arms = _seed_arms()
    try:
        run_map, check_map = (seed_arms.campaign_cpu_map(campaign, k) for k in (run_k, check_k))
    except seed_arms.ArmConfigError:
        return found        # a k without cpus: the topology check and CPU_MAP_MISMATCH refuse it
    for host in campaign["hosts"]["attacker"]:
        name = host["name"]
        outside = sorted(run_map[name] - check_map[name])
        if outside:
            found.append(_problem("CALIBRATION_K_CPUS_UNCOVERED",
                                  f"{rel}: at the run's k={run_k} {name} has cpus "
                                  f"{sorted(run_map[name])}, at the check's k={check_k} "
                                  f"{sorted(check_map[name])}: the check never measured or "
                                  f"loaded {outside}"))
    return found


def binding_problems(repo_root, campaign, run, notes=None):
    """Every reason the run (a dict of run_manifest values: calcheck_run_dir,
    topology_sha256, campaign_manifest_sha256, virtualized_host_opt_in, arm,
    pow_calibration_id, pow_calibration_sha256, host_fingerprint, git_head, foundation_commit,
    kernel_release, cpu_microcode, attacker_k, cpu_map_sha256 and cpu_map.<role>) is not bound
    to a passing calibration of this host, as [{"code", "detail"}]. ``campaign`` is the loaded
    campaign manifest.
    F-02: the run (host_fingerprint, git_head), its check and every pinned record and
    reference must name the same host, and the check the run's commit on a clean tree.
    P-B11: the check and the run record the same kernel_release and cpu_microcode.
    C6: the check measured the run's map, every host on its cpu.
    F-CALK: the check was made at the campaign manifest's largest k and covers the run's k.
    ``notes`` (a list, optional) receives one {"code": "CAL1_EXCEPTION", "detail"} for every
    pinned record or reference whose CAL-1 check used the owner's scoped exception (B3), and
    one {"code": "CALCHECK_WAIVER", "detail", "decision", "label"} when the check failed and
    binds under the owner's scoped waiver (A40, check_waiver)."""
    topo = _cpu_topology()
    run_topology = run.get("topology_sha256")
    run_host = run.get("host_fingerprint")
    path, problems = _calcheck_dir(repo_root, run.get("calcheck_run_dir"))
    if not isinstance(run_host, str) or not _HEX64.match(run_host):
        problems.append(_problem("CALIBRATION_HOST_UNKNOWN",
                                 f"the run records no valid host_fingerprint ({run_host!r})"))
        run_host = None
    if path is None:
        return problems
    rel = run["calcheck_run_dir"]
    marker, result, not_passed = check_verdict(path, rel)
    marker_name = PASS_MARKER
    if not_passed:
        # owner decision A40: a check that failed in the waived Equi-X criteria only, under
        # the one campaign manifest the waiver names (the run's, the loaded one's and, below,
        # the check's). Its verdict stays FAIL; the topology it names is its CALCHECK_FAIL's
        run_campaign = run.get("campaign_manifest_sha256")
        waiver, fail_marker, text = (check_waiver(path, rel, result, run_campaign)
                                     if campaign.get("_sha256") == run_campaign
                                     else (None, {}, None))
        if waiver is not None:
            marker, marker_name, not_passed = fail_marker, FAIL_MARKER, []
            if notes is not None:
                notes.append({"code": WAIVER_NOTE, "detail": text,
                              "decision": waiver["decision"], "label": waiver_label(waiver)})
        elif text is not None:
            not_passed = not_passed + [_problem("CALIBRATION_WAIVER_REFUSED", text)]
    problems += not_passed
    problems += map_problems(rel, result, run, campaign)
    try:
        cm = read_kv(os.path.join(path, "run_manifest.txt"))
    except (OSError, ValueError):       # unreadable or not UTF-8
        cm = {}
        problems.append(_problem("CALIBRATION_CALCHECK_MISSING",
                                 f"{rel} has no run_manifest.txt"))
    if cm and cm.get("calcheck") != "1":
        problems.append(_problem("CALIBRATION_CALCHECK_MISSING",
                                 f"{rel} is not a calibration check (calcheck="
                                 f"{cm.get('calcheck')!r})"))
    problems += k_problems(rel, cm, run, campaign)
    # the topology: snapshot, marker, check manifest and run must all name one digest
    try:
        with open(os.path.join(path, "topology.json")) as fh:
            snap = json.load(fh)
        snap_digest = None if topo.validate_snapshot(snap) else topo.snapshot_sha256(snap)
    except (OSError, ValueError):
        snap_digest = None
    named = {"topology.json": snap_digest, marker_name: marker.get("topology_sha256"),
             "run_manifest.txt": cm.get("topology_sha256")}
    for where, digest in named.items():
        if digest != run_topology:
            problems.append(_problem("CALIBRATION_TOPOLOGY_MISMATCH",
                                     f"{rel}/{where} names topology {digest!r}; the run's "
                                     f"topology is {run_topology!r}"))
    if cm.get("campaign_manifest_sha256") != run.get("campaign_manifest_sha256"):
        problems.append(_problem("CALIBRATION_MANIFEST_MISMATCH",
                                 f"{rel} ran under campaign manifest "
                                 f"{cm.get('campaign_manifest_sha256')!r}; the run under "
                                 f"{run.get('campaign_manifest_sha256')!r}"))
    check_host = cm.get("host_fingerprint")
    if check_host is None:
        problems.append(_problem("CALIBRATION_HOST_UNKNOWN",
                                 f"{rel} names no host_fingerprint"))
    elif run_host is not None and check_host != run_host:
        problems.append(_problem("CALIBRATION_HOST_MISMATCH",
                                 f"{rel} ran on host {check_host}; the run on {run_host}"))
    if cm.get("git_head") is None or cm.get("git_head") != run.get("git_head") \
            or cm.get("git_dirty") != "False":
        problems.append(_problem("CALIBRATION_HEAD_MISMATCH",
                                 f"{rel} ran at commit {cm.get('git_head')!r} (git_dirty="
                                 f"{cm.get('git_dirty')!r}); the run at "
                                 f"{run.get('git_head')!r}: a calibration check must run on "
                                 f"the run's commit on a clean tree"))
    # CAL-5 (owner, 2026-10-19): the check ended on the commit and tree it started with
    if cm:
        problems += [_problem("CALIBRATION_GIT_STATE_CHANGED", f"{rel}: {change}")
                     for change in _seed_arms().git_state_problems(cm)]
    # D5: the run's commit (the check's, above) lies in the foundation commit's scope, and
    # the run and the check record the anchor's foundation commit (an anchor without one is
    # refused by foundation_problems)
    problems += foundation_problems(repo_root, run.get("git_head"))
    foundation = _seed_arms().read_foundation(repo_root)[0]
    if foundation is not None:
        for who, value in (("the run", run.get("foundation_commit")),
                           (rel, cm.get("foundation_commit"))):
            if value != foundation:
                problems.append(_problem("CALIBRATION_FOUNDATION_MISMATCH",
                                         f"{who} records foundation_commit {value!r}; the "
                                         f"anchor names {foundation}"))
    # P-B11 (owner round 2): the same kernel release and CPU microcode revision; a check or a
    # run that does not record them does not bind
    for key, what, unknown, mismatch in (
            ("kernel_release", "kernel release", "CALIBRATION_KERNEL_UNKNOWN",
             "CALIBRATION_KERNEL_MISMATCH"),
            ("cpu_microcode", "CPU microcode revision", "CALIBRATION_MICROCODE_UNKNOWN",
             "CALIBRATION_MICROCODE_MISMATCH")):
        check_value, run_value = cm.get(key), run.get(key)
        missing = False
        if check_value in (None, "", "unknown"):
            problems.append(_problem(unknown, f"{rel} records no {what} ({key}="
                                              f"{check_value!r})"))
            missing = True
        if run_value in (None, "", "unknown"):
            problems.append(_problem(unknown, f"the run records no {what} ({key}="
                                              f"{run_value!r})"))
            missing = True
        if not missing and check_value != run_value:
            problems.append(_problem(mismatch, f"{rel} ran with {what} {check_value!r}; the "
                                               f"run with {run_value!r}"))
    if cm.get("virtualized_host_opt_in") != run.get("virtualized_host_opt_in"):
        problems.append(_problem("CALIBRATION_HOST_MISMATCH",
                                 f"{rel}: virtualized_host_opt_in="
                                 f"{cm.get('virtualized_host_opt_in')!r}; the run has "
                                 f"{run.get('virtualized_host_opt_in')!r}"))
    expected_refs = {}
    for arm in POW_ARMS:
        spec = campaign["arms"].get(arm)
        if spec is None:
            continue
        expected_refs[arm] = {"path": spec["record_path"], "sha256": spec["record_sha256"],
                              "calibration_id": spec["calibration_id"]}
        want = (spec["calibration_id"], spec["record_sha256"])
        got = (cm.get(f"calcheck_{arm}_calibration_id"), cm.get(f"calcheck_{arm}_record_sha256"))
        if got != want:
            problems.append(_problem("CALIBRATION_RECORD_MISMATCH",
                                     f"{rel} checked {arm} record {got}; the campaign pins "
                                     f"{want}"))
        if run.get("arm") == arm and (run.get("pow_calibration_id"),
                                      run.get("pow_calibration_sha256")) != want:
            problems.append(_problem("CALIBRATION_RECORD_MISMATCH",
                                     f"the run used {arm} record "
                                     f"{(run.get('pow_calibration_id'), run.get('pow_calibration_sha256'))};"
                                     f" the campaign and its calibration check pin {want}"))
        label = f"calibration record {spec['calibration_id']} ({spec['record_path']})"
        try:
            with open(os.path.join(repo_root, spec["record_path"]), "rb") as fh:
                raw = fh.read()
            record = json.loads(raw)
        except (OSError, ValueError) as exc:
            problems.append(_problem("CALIBRATION_RECORD_MISMATCH", f"{label}: {exc}"))
            continue
        if hashlib.sha256(raw).hexdigest() != spec["record_sha256"]:
            problems.append(_problem("CALIBRATION_RECORD_MISMATCH",
                                     f"{label}: sha256 is not the pinned "
                                     f"{spec['record_sha256']}"))
        problems += _made_here(record, label, run_topology, run_host)
        # CAL-1 and OBS-1: the commit and tree it was made at, and the reference it cites
        problems += provenance_problems(repo_root, record, label, "record", run.get("git_head"),
                                        sha256=hashlib.sha256(raw).hexdigest(), notes=notes)
        problems += cited_reference_problems(
            record, arm, label, (campaign["arms"].get("vdf") or {}).get("reference_sha256"))
    vdf = campaign["arms"].get("vdf") or {}
    if "reference_path" in vdf:
        expected_refs["vdf_reference"] = {"path": vdf["reference_path"],
                                          "sha256": vdf["reference_sha256"],
                                          "reference_id": vdf["reference_id"]}
        label = f"VDF reference {vdf['reference_id']} ({vdf['reference_path']})"
        try:
            with open(os.path.join(repo_root, vdf["reference_path"]), "rb") as fh:
                raw = fh.read()
            reference = json.loads(raw)
        except (OSError, ValueError) as exc:
            problems.append(_problem("CALIBRATION_RECORD_MISMATCH", f"{label}: {exc}"))
        else:
            if hashlib.sha256(raw).hexdigest() != vdf["reference_sha256"]:
                problems.append(_problem("CALIBRATION_RECORD_MISMATCH",
                                         f"{label}: sha256 is not the pinned "
                                         f"{vdf['reference_sha256']}"))
            problems += _made_here(reference, label, run_topology, run_host)
            problems += provenance_problems(repo_root, reference, label, "reference",
                                            run.get("git_head"),
                                            sha256=hashlib.sha256(raw).hexdigest(), notes=notes)
    # F-02: the check compared against exactly the records and reference the manifest pins
    recorded = result.get("reference_records")
    if recorded != expected_refs:
        problems.append(_problem("CALIBRATION_RECORD_MISMATCH",
                                 f"{rel}/{RESULT_REL}: reference_records {recorded!r} are not "
                                 f"the campaign's {expected_refs!r}"))
    return problems


def _made_here(doc, label, run_topology, run_host):
    """Topology and host of one record or reference against the run's."""
    found, digest = record_topology(doc, label=label)
    if digest is not None and digest != run_topology:
        found.append(_problem("CALIBRATION_TOPOLOGY_MISMATCH",
                              f"{label} was made on topology {digest}; the run's topology is "
                              f"{run_topology!r}"))
    host_problems, host = record_host(doc, label=label)
    found += host_problems
    if host is not None and run_host is not None and host != run_host:
        found.append(_problem("CALIBRATION_HOST_MISMATCH",
                              f"{label} was made on host {host}; the run is on {run_host}"))
    return found


def main(argv=None):
    p = argparse.ArgumentParser(description="Bind a comparison run to a passing calibration "
                                            "check and topology-bearing records (O-11, O-12).")
    sub = p.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check")
    c.add_argument("--repo-root", required=True)
    c.add_argument("--campaign-manifest", required=True)
    c.add_argument("--calcheck-run", required=True)
    c.add_argument("--topology-kv", required=True,
                   help="the topology lines of the driver's preflight (cpu_topology.py)")
    c.add_argument("--arm", required=True)
    c.add_argument("--attacker-k", type=int, required=True,
                   help="F-CALK: the run's k (ATTACKER_K); a check binds runs of its k and below")
    c.add_argument("--waiver-out", default=None,
                   help="A40: a file that receives one line, what the run records as "
                        "calcheck_waiver: 'CALCHECK_WAIVER:<decision>' when the check binds "
                        "under the owner's waiver, else 'none'")
    rp = sub.add_parser("record-path", help="F-02: the record path the manifest pins for a "
                                            "PoW arm")
    rp.add_argument("--campaign-manifest", required=True)
    rp.add_argument("--arm", required=True)
    lk = sub.add_parser("largest-k", help="F-CALK (CAL-K): the largest k the campaign manifest "
                                          "configures, the k of its calibration check")
    lk.add_argument("--campaign-manifest", required=True)
    args = p.parse_args(argv)
    sys.path.insert(0, HERE)
    import seed_arms
    if args.command in ("record-path", "largest-k"):
        try:
            campaign = seed_arms.load_campaign_manifest_file(args.campaign_manifest)
            print(seed_arms.campaign_record(campaign, args.arm)[2]
                  if args.command == "record-path" else largest_k(campaign))
        except seed_arms.ArmConfigError as exc:
            print(f"FATAL: {exc}", file=sys.stderr)
            return 2
        return 0
    try:
        campaign = seed_arms.load_campaign_manifest_file(args.campaign_manifest)
        kv = read_kv(args.topology_kv)
        git = seed_arms.git_provenance(args.repo_root)
    except (seed_arms.ArmConfigError, OSError) as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        return 1
    # the run's host and commit, computed as the render computes them (F-02)
    run = {"calcheck_run_dir": args.calcheck_run, "arm": args.arm,
           "attacker_k": str(args.attacker_k),
           "topology_sha256": kv.get("topology_sha256"),
           "virtualized_host_opt_in": kv.get("virtualized_host_opt_in"),
           "kernel_release": kv.get("kernel_release"), "cpu_microcode": kv.get("cpu_microcode"),
           "campaign_manifest_sha256": campaign["_sha256"],
           "host_fingerprint": seed_arms.host_fingerprint(), "git_head": git["head"],
           "foundation_commit": git["foundation"]}
    # C6: the map the driver's topology check resolved (cpu_map.<role>, cpu_map_sha256)
    run.update((key, value) for key, value in kv.items() if key.startswith("cpu_map"))
    if args.arm in POW_ARMS and args.arm in campaign["arms"]:
        spec = campaign["arms"][args.arm]
        run.update(pow_calibration_id=spec["calibration_id"],
                   pow_calibration_sha256=spec["record_sha256"])
    notes = []
    problems = binding_problems(args.repo_root, campaign, run, notes=notes)
    for note in notes:
        print(f"NOTE: {note['code']}: {note['detail']}", file=sys.stderr)
    for prob in problems:
        print(f"FATAL: {prob['code']}: {prob['detail']}", file=sys.stderr)
    if args.waiver_out is not None:
        try:
            with open(args.waiver_out, "w") as fh:
                fh.write(waiver_used(notes) + "\n")
        except OSError as exc:
            print(f"FATAL: cannot write {args.waiver_out}: {exc}", file=sys.stderr)
            return 1
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
