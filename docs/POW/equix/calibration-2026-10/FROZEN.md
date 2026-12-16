# Equi-X frozen calibration records

Append-only. One line per status change; a record file is never edited.

Owner decision D4 (E8): the same mechanism as Hashcash's `FROZEN.md`. Without the explicit test
flag (`allow_non_experimental=True`, `--allow-test-calibration`), `load_calibration` loads an
`equix-hashx` record only when all three hold:

- the latest row of its `calibration_id` here has status `frozen`;
- `record_sha256` equals the sha256 of the record file;
- `host_class` equals the record's `measurement.host_class`. A record measured on this
  development host states `local`; a target-host (H100) record states its own class.

A `--comparison` run of the split runner with `--arm equix` refuses the test flag. The pre-migration
pilot records under `calibration/` are not listed.

| calibration_id | record_path | record_sha256 | calibration_digest | host_class | raw_samples_availability | git_head_full | utc | status |
|---|---|---|---|---|---|---|---|---|
| `equix-localdev-20261006-1` | `docs/POW/equix/calibration-2026-10/equix-localdev-20261006-1/equix-localdev-20261006-1.json` | `45d41ba823f00e736b2a5c41c602a477737264369d53b22a0cfebd928ace7acc` | `d607e1b443a2f2fd3818d790d7335d25` | `local` | `committed` | `4adc3b9bd793af44221971cd9201dff886fafc9d` | `2026-10-06T07:22:51Z` | `candidate` |
| `equix-localdev-20261006-1` | `docs/POW/equix/calibration-2026-10/equix-localdev-20261006-1/equix-localdev-20261006-1.json` | `45d41ba823f00e736b2a5c41c602a477737264369d53b22a0cfebd928ace7acc` | `d607e1b443a2f2fd3818d790d7335d25` | `local` | `committed` | `4adc3b9bd793af44221971cd9201dff886fafc9d` | `2026-10-06T07:22:51Z` | `frozen` |
| `equix-target-20261110-1` | `docs/POW/equix/calibration-2026-10/equix-target-20261110-1/equix-target-20261110-1.json` | `b6879cc2e0f4cf5e869e87e58e2d2a0aefe7a25783e0835a6391ab4fc4b83d1f` | `8ac8204b340ed24a4a4bea09a5929dbe` | `target` | `committed` | `9ca18b05f518cdf2c1fa5efd2a794d2b292448c5` | `2026-11-10T17:08:15Z` | `candidate` |
| `equix-target-20261110-1` | `docs/POW/equix/calibration-2026-10/equix-target-20261110-1/equix-target-20261110-1.json` | `b6879cc2e0f4cf5e869e87e58e2d2a0aefe7a25783e0835a6391ab4fc4b83d1f` | `8ac8204b340ed24a4a4bea09a5929dbe` | `target` | `committed` | `9ca18b05f518cdf2c1fa5efd2a794d2b292448c5` | `2026-11-10T17:08:15Z` | `frozen` |
