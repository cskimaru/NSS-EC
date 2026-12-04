"""Descriptive statistics used by every test (PROTOCOL.md section 2)."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Iterable

# Two-sided 95% Student-t critical values by degrees of freedom.
_T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306,
        9: 2.262, 10: 2.228, 11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
        16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086, 21: 2.080, 22: 2.074,
        23: 2.069, 24: 2.064, 25: 2.060, 26: 2.056, 27: 2.052, 28: 2.048, 29: 2.045,
        30: 2.042, 40: 2.021, 60: 2.000, 120: 1.980}


def t95(df: int) -> float:
    if df <= 0:
        return float("nan")
    if df in _T95:
        return _T95[df]
    for k in sorted(_T95):
        if k > df:
            return _T95[k]
    return 1.960


def _quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return float("nan")
    pos = (len(sorted_vals) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


def describe(values: Iterable[float]) -> dict:
    """n, mean, sample SD, median, min, max, 95% CI of the mean, IQR, outlier count."""
    v = sorted(float(x) for x in values if x is not None)
    n = len(v)
    if n == 0:
        return {"n": 0}
    mean = sum(v) / n
    sd = math.sqrt(sum((x - mean) ** 2 for x in v) / (n - 1)) if n > 1 else 0.0
    half = t95(n - 1) * sd / math.sqrt(n) if n > 1 else float("nan")
    q1, q3 = _quantile(v, 0.25), _quantile(v, 0.75)
    iqr = q3 - q1
    lo_f, hi_f = q1 - 1.5 * iqr, q3 + 1.5 * iqr
    r = lambda x: round(x, 6)
    return {"n": n, "mean": r(mean), "sd": r(sd), "median": r(_quantile(v, 0.5)),
            "min": r(v[0]), "max": r(v[-1]), "ci95_low": r(mean - half) if n > 1 else None,
            "ci95_high": r(mean + half) if n > 1 else None, "q1": r(q1), "q3": r(q3),
            "iqr": r(iqr), "outliers_1_5iqr": sum(1 for x in v if x < lo_f or x > hi_f)}


def rate(flags: Iterable[bool]) -> dict:
    f = list(flags)
    k = sum(1 for x in f if x)
    return {"n": len(f), "true": k, "pct": round(100.0 * k / len(f), 4) if f else None}


def group(trials: list[dict], by: list[str], fields: list[str]) -> list[dict]:
    """Describe each field per group. Returns rows sorted by the group key."""
    buckets: dict[tuple, list[dict]] = defaultdict(list)
    for t in trials:
        buckets[tuple(t.get(k) for k in by)].append(t)
    rows = []
    for key in sorted(buckets, key=lambda k: tuple((x is None, str(type(x)), x) for x in k)):
        row = dict(zip(by, key))
        for f in fields:
            row[f] = describe(t[f] for t in buckets[key] if isinstance(t.get(f), (int, float)))
        rows.append(row)
    return rows
