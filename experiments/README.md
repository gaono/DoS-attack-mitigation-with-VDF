# Experiments

Self-contained research experiment tracks. Each directory holds one research question, with its
own README, code, and configuration.

| Track | Question | Mechanism | Results |
|---|---|---|---|
| [`seed/`](seed/README.md) | How does the mitigation behave across a real routed BGP network under attack? | seedemu → Docker | `results/<class>/<experiment>/` (PoW comparison runs: `results/pow-<arm>/`) |

## Related, but not an experiment track

[`scripts/`](../scripts/README.md) at the repository root holds the host-side runners for the
split-protocol runs (`scripts/split/`). It stays at the root and is not part of `experiments/`: it
sweeps parameters across many runs rather than answering a single research question, and it
drives host processes rather than containers.

## Experiment drivers and probes

- `scripts/vdf/` — the SEED experiment drivers (Experiments 1–3) and the Experiment 3
  artifact checkers. They render the `seed/` topology and drive `docker compose` in `output/`.
- `scripts/pow_calibration/`, `scripts/pow_pilot/` — Hashcash calibration and Pilot pipelines.
- `scripts/pow_equix/` — Equi-X calibration and lifecycle probes (E6, E7).

## Generated output

Experiment directories contain definitions only. All run output lands under `results/`, and the
seedemu build tree is generated at the repository root in `output/`. Neither is part of an
experiment directory. `results/` is git-ignored and holds only the classes `exp-pc/` and
`exp-h100/` (experiment runs, by host), `misc/` (everything else), the PoW output roots
`pow-hashcash/` and `pow-equix/`. It is created by the first run. A run's class comes from
`scripts/lib/results_layout.py`.
