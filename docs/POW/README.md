# Proof-of-Work documentation index

Records of the stateless Proof-of-Work arm (Hashcash and Equi-X), with the layout rules and the
ancestry check that the tooling enforces. Only the files that tools, tests or the SEED campaign
manifest read are included; raw samples, gate reports and phase reports are not, although some
records and comments still cite them.

## Index

| Path | Purpose |
|---|---|
| [`recalibration-anchor.json`](recalibration-anchor.json) | Ancestry anchor and shared VDF reference of the 2026-10 records |
| [`hashcash/calibration-2026-10/`](hashcash/calibration-2026-10/) | Current Hashcash record and policy; [`FROZEN.md`](hashcash/calibration-2026-10/FROZEN.md) lists what tools may consume |
| [`equix/calibration-2026-10/`](equix/calibration-2026-10/) | Current Equi-X records and VDF references; [`FROZEN.md`](equix/calibration-2026-10/FROZEN.md) lists what tools may consume |
| [`equix/calibration/`](equix/calibration/) | Pinned build log of the Equi-X library |

The development policies are in
[`experiments/scripts/pow_calibration/config/`](../../experiments/scripts/pow_calibration/config/),
and the Pilot's cells, timeout policy and profile in
[`experiments/scripts/pow_pilot/config/`](../../experiments/scripts/pow_pilot/config/). To run the
Pilot with the local profile:

```bash
.venv/bin/python experiments/scripts/pow_pilot/run_pilot.py \
    --profile experiments/scripts/pow_pilot/config/profile-local-readiness.json [--run-id ID]
```

## Layout rules

- `docs/POW/` holds this index, the recalibration anchor and the two backend folders.
- `docs/POW/hashcash/` and `docs/POW/equix/` are the backend artifact roots, defined once in
  `src/pow/backends/__init__.py` and enforced by `src/pow/server.py` and the calibration/Pilot
  tooling. Do not move or rename them. The guard refuses the older `docs/pow-hashcash/` and
  `docs/pow-equix/` paths.
- Inside each root, `calibration/`, `memory/`, `pilot/` and `readiness/` are the archive: every
  write into them is refused. Of the archive, only the Equi-X build log is in this release. New
  runs write to `calibration-2026-10/` and `pilot-2026-10/`; a new calibration keeps its own
  `FROZEN.md` in `calibration-2026-10/`.
- Records whose SHA-256 is cited elsewhere, frozen records and gate records are not edited.

### Ancestry anchors

The HEAD criterion of `validate_record.py` checks every first-parent commit between an anchor
commit and a record's `git_commit` against an allowed file list, and the record's location picks
the anchor. A record in an archived folder (or cited by a legacy `docs/pow-*` path) keeps the
original anchor, `manifest.FOUNDATION_COMMIT` (`5ed3d37`; `843bbf1` before the 2026-10-11
history rewrite), and the per-stage lists
`STAGE_PATTERNS`, so its verdict is unchanged. Every other record is a recalibration record: its
anchor is `foundation_commit` in [`recalibration-anchor.json`](recalibration-anchor.json), and
after that commit only `docs/*.md`, that anchor file, the four PoW `*-2026-10/` folders and the
VDF recalibration folder `docs/calibration-2026-10/` may change, while a commit that touches an
archived folder or the frozen VDF data (`docs/calibration/`, `docs/asr-fpr*/`, `docs/mserver/`) is
refused outright. The anchor is a data file, not
code, because the commit that sets it necessarily comes after the commit it names. Its value
is the one in [`recalibration-anchor.json`](recalibration-anchor.json): `null` is the
placeholder, and while the file holds `null` every new record fails `HEAD_CRITERION`.

Setting the anchor before recalibrating:

1. Merge or commit every code and tooling change the recalibration needs, on the branch you will
   calibrate from. Nothing outside `docs/*.md`, the anchor file and the `*-2026-10/` folders may
   change after step 2 (that includes all VDF code: `src/vdf*/`, `src/dos/`,
   `experiments/scripts/vdf/`, `experiments/seed/`, `data/vdf_params.txt`), and a merge commit
   after it is refused unless it is in
   `experiments/scripts/pow_calibration/merge_allowlist.txt`.
2. Freeze: with a clean tree (`git status --short` prints nothing), record the full hash with
   `git rev-parse HEAD`. This commit is the anchor.
3. Write that 40-hex hash into `foundation_commit` in `docs/POW/recalibration-anchor.json`
   (replacing `null`; keep the other keys). For a recalibration under owner decision D1, also
   write `vdf_reference`, the shared host VDF reference (below). Commit **only that file**:
   `git add docs/POW/recalibration-anchor.json && git commit -m "chore(pow): set recalibration anchor"`.
4. Verify from the repository root; it must print `OK`:

   ```bash
   .venv/bin/python -c "
   from experiments.scripts.pow_calibration import validate_record as v
   import subprocess
   head = subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
   print(v.check_head_ancestry(head, 'C1-C9', anchor=v.ANCHOR_RECALIBRATION) or 'OK')"
   ```

5. Run the recalibration from that commit or a later one, with a clean tree. Commit PoW records
   only under `docs/POW/<backend>/calibration-2026-10/` and `pilot-2026-10/`, and VDF results only
   under `docs/calibration-2026-10/`; VDF result commits may sit between the PoW runs. Experiment 1
   requires `--output-dir` (run it with `--output-dir docs/calibration-2026-10`) and refuses the
   frozen VDF folders; its raw run trees go to
   `experiments/results/exp1-lclient-calibration-2026-10/`, are git-ignored and are not committed.

If code has to change after step 2, every record measured after that change fails. Fix the code,
then repeat steps 2-4 with the new commit and re-measure: records measured before the new anchor
also fail, because the new anchor is not their ancestor.

**`vdf_reference` (owner decision of 2026-10-06).** The anchor file also names the
recalibration's shared host VDF reference: `{"reference_id", "path", "sha256"}` of the
committed `pow-equix-vdf-reference/1` document. On the local host that is
`vdf-d1-localdev-20261005-1`, the frozen Equi-X record's reference. That reference is the
measurement anchor (Equi-X plan 11.6); `foundation_commit` is the git one. Under the D1 policy
(`hashcash/calibration-2026-10/policy-d1-development.json`), `validate_record.py` requires a
record's `c_vdf` provenance to cite exactly that file and recomputes the value from its raw CSV.
It fails a D1 record with `D1_VDF_REFERENCE` while the anchor names no reference. The raw CSV of the
target-host reference that the anchor names now is not included in this release; the one of
`vdf-d1-localdev-20261005-1` is.

## Historical notes

- The calibration IDs `hashcash-localdev-20260918-1` and `hashcash-localdev-20260918-2` are
  **retired and must never be reused**. Their files are not in this release, so the tools cannot
  detect a reuse.
- Records are never edited, so some cite plans, reports and gate records that are not in this
  release, and tags or commits of the earlier development history.
