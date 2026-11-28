"""Descriptive statistics for every reported number (docs/METHODOLOGY.md, "Common rules").

mean, sd (n-1), median, p5, p95, min, max, bootstrap 95 % CI of the mean (10 000 resamples,
percentile method, fixed seed recorded in the result), run-to-run CV (sd / mean of the per-run
means).
Percentiles use numpy's default (linear interpolation).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any

import numpy as np

BOOT_RESAMPLES = 10_000
BOOT_SEED = 20261120


def bootstrap_ci_mean(
    x: np.ndarray, resamples: int = BOOT_RESAMPLES, seed: int = BOOT_SEED, level: float = 0.95
) -> tuple[float, float]:
    """Percentile bootstrap CI of the mean. Resampled in chunks to bound memory."""
    n = len(x)
    if n == 0:
        return (math.nan, math.nan)
    if n == 1:
        return (float(x[0]), float(x[0]))
    rng = np.random.default_rng(seed)
    means = np.empty(resamples)
    chunk = max(1, min(resamples, 4_000_000 // n))
    done = 0
    while done < resamples:
        k = min(chunk, resamples - done)
        idx = rng.integers(0, n, size=(k, n))
        means[done : done + k] = x[idx].mean(axis=1)
        done += k
    a = (1 - level) / 2
    lo, hi = np.quantile(means, [a, 1 - a])
    return (float(lo), float(hi))


def run_cv(values: np.ndarray, run_ids: np.ndarray) -> float:
    """Coefficient of variation of the per-run means (NaN with fewer than 2 runs)."""
    runs = np.unique(run_ids)
    if len(runs) < 2:
        return math.nan
    means = np.array([values[run_ids == r].mean() for r in runs])
    m = means.mean()
    return float(means.std(ddof=1) / m) if m != 0 else math.nan


def summarize(
    values: Sequence[float] | np.ndarray,
    run_ids: Sequence[Any] | np.ndarray | None = None,
    seed: int = BOOT_SEED,
    resamples: int = BOOT_RESAMPLES,
) -> dict[str, float]:
    """All statistics of one sample. Empty input gives n = 0 and NaN elsewhere."""
    x = np.asarray(values, dtype=float)
    x = x[~np.isnan(x)] if len(x) else x
    n = len(x)
    out: dict[str, float] = {
        "n": float(n),
        "boot_seed": float(seed),
        "boot_resamples": float(resamples),
    }
    if n == 0:
        for k in ("mean", "sd", "median", "p5", "p95", "min", "max", "ci_lo", "ci_hi", "cv_runs"):
            out[k] = math.nan
        return out
    out["mean"] = float(x.mean())
    out["sd"] = float(x.std(ddof=1)) if n > 1 else math.nan
    out["median"] = float(np.median(x))
    out["p5"], out["p95"] = (float(v) for v in np.percentile(x, [5, 95]))
    out["min"], out["max"] = float(x.min()), float(x.max())
    out["ci_lo"], out["ci_hi"] = bootstrap_ci_mean(x, resamples, seed)
    if run_ids is not None:
        r = np.asarray(run_ids)
        vals = np.asarray(values, dtype=float)
        keep = ~np.isnan(vals)
        out["cv_runs"] = run_cv(vals[keep], r[keep])
    else:
        out["cv_runs"] = math.nan
    return out


def sig4(x: float | None, digits: int = 4) -> str:
    """Format to ``digits`` significant digits, no exponent for 1e-3 <= |x| < 1e7; NaN -> '—'."""
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "—"
    if x == 0:
        return "0"
    r = float(f"{x:.{digits - 1}e}")  # rounded to `digits` significant digits (handles 9999.6)
    mag = math.floor(math.log10(abs(r)))
    if mag >= 7 or mag < -3:
        return f"{r:.{digits - 1}e}"
    decimals = digits - 1 - mag
    return f"{r:.{decimals}f}" if decimals > 0 else f"{int(r)}"
