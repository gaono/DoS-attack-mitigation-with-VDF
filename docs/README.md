# Documentation

| Path | Contents |
|---|---|
| [`architecture/stateless-selector.md`](architecture/stateless-selector.md) | Stateless VDF-Selector: token layout, epochs, replay cache, CLI flags, client binding |
| [`asr-fpr/`](asr-fpr/exp2_asr_fpr_2026-08-27_044817_summary.txt) | Representative results (Experiment 2): attack success and false-positive rates (summary, table, figures) |
| [`POW/README.md`](POW/README.md) | Proof-of-Work comparison arm: calibration records and layout rules |

See also the [project README](../README.md), the [experiment index](../experiments/README.md), the
[SEED Emulator procedure](../experiments/seed/README.md) and the
[host-side runners](../scripts/README.md).

## About this release

- **Records.** The files under `POW/` are inputs that the code and the tests read by path, many of them
  pinned by sha256. Do not edit, move or rename them.
- **Campaign manifest.** `experiments/seed/campaign_manifest.json` is kept as the reference
  configuration of the SEED campaign. The T-level record it names
  (`docs/calibration-2026-10/t-levels/`) is not included, so that campaign cannot be rendered or
  validated from this release. A new campaign needs its own records.
- **Left out.** Raw measurement data, internal plans, reports and decision notes are not included.
  Records and code comments still cite some of them.
- **History.** The development history is not included, so commit hashes quoted in documents and
  records do not resolve here. Tests that compare against it are skipped, and the ancestry checks of
  the calibration records fail. A new SEED campaign needs its own calibration records and its own
  anchor commit.
- **Host names.** `cluster-l40` (a Slurm compute node) and `workstation-h100` are aliases. The
  records keep the original host names and paths, because their sha256 is pinned.
