#!/usr/bin/env python3
"""The one nearest-rank percentile rule of the campaign's bootstrap intervals (AGG-5,
owner 2026-10-18; STATS-05, owner 2026-10-19).

A percentile bootstrap interval takes the nearest-rank TAIL and 1 - TAIL percentiles of its
sorted replicate values: rank ceil(p n), 1-based. TAIL is exact: in binary floating point
1.0 - 0.95 is 0.050000000000000044, and the index int(0.025 B) is rank 251 of 10 000, not the
documented 250. With TAIL = 1/40 the bounds are ranks 250 and 9 750 of 10 000.

Used by the campaign aggregator (validation/aggregate_campaign.py), the in-container
calibration check (calibration/container_calibration_check.py) and, from the DoS-VDF checkout
that holds a calibration check, the analysis repository's calcheck_equal_time_ci.py.
Standard library only.
"""

import fractions
import math

# the interval's level (owner, 2026-10-15: C7a item 1, the percentile bootstrap)
CONFIDENCE = 0.95
TAIL = (1 - fractions.Fraction(str(CONFIDENCE))) / 2


def nearest_rank(values, p):
    """The nearest-rank p-quantile of sorted ``values``: rank ceil(p n), 1-based, at least 1.
    ``p`` is used as given: TAIL is exact; a float such as 0.5 or 0.95 rounds as a float."""
    return values[max(1, math.ceil(p * len(values))) - 1]


def percentile_interval(values):
    """[lower, upper] of the percentile interval of sorted replicate ``values``: their
    nearest-rank TAIL and 1 - TAIL percentiles (ranks 250 and 9 750 of 10 000)."""
    return [nearest_rank(values, TAIL), nearest_rank(values, 1 - TAIL)]
