"""Small statistics helpers for timing sign-off."""
from __future__ import annotations

import math


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile (conservative and easy to explain)."""
    if not values:
        raise ValueError("no values")
    ordered = sorted(values)
    rank = max(1, math.ceil(pct / 100.0 * len(ordered)))
    return ordered[rank - 1]


def summarize(values: list[float]) -> dict:
    return {
        "runs": len(values),
        "min": min(values),
        "mean": sum(values) / len(values),
        "p50": percentile(values, 50),
        "p95": percentile(values, 95),
        "p99": percentile(values, 99),
        "max": max(values),
    }


def rule_of_three(clean_runs: int) -> float:
    """With zero failures in n runs, the true failure rate is below about 3/n (95% confidence)."""
    return 3.0 / clean_runs


def runs_needed(target_failure_rate: float) -> int:
    """Clean runs needed to claim a failure rate below the target (rule of three)."""
    return math.ceil(3.0 / target_failure_rate)
