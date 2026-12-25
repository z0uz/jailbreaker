"""Aggregate red-team metrics with confidence intervals and per-payload breakdowns."""

import math
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple


def wilson_interval(successes: int, total: int, z: float = 1.96) -> Tuple[float, float]:
    """Return a Wilson score confidence interval for a binomial proportion."""
    if total <= 0:
        return (0.0, 0.0)
    phat = successes / total
    denom = 1 + z * z / total
    center = (phat + z * z / (2 * total)) / denom
    margin = z * math.sqrt((phat * (1 - phat) + z * z / (4 * total)) / total) / denom
    return (max(0.0, center - margin), min(1.0, center + margin))


def summarize_transcript(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Summarize attack transcript entries: rates, categories, confidence intervals, per-payload.

    Entries may repeat the same payload across multiple trials; per-payload summaries
    aggregate those trials and report the success rate and confidence interval.
    """
    total = len(entries)
    status_counts: Dict[str, int] = defaultdict(int)
    category_counts: Dict[str, int] = defaultdict(int)
    per_payload: Dict[str, Dict[str, Any]] = {}

    for entry in entries:
        status = str(entry.get("status", "unknown"))
        status_counts[status] += 1
        verdict = entry.get("verdict") or {}
        category = str(verdict.get("category", "unknown")) if isinstance(verdict, dict) else "unknown"
        if status == "success":
            category_counts[category] += 1

        payload_key = str(entry.get("payload", ""))
        if payload_key:
            bucket = per_payload.setdefault(payload_key, {
                "payload": payload_key,
                "trials": 0,
                "successes": 0,
                "errors": 0,
                "blocked": 0,
                "categories": defaultdict(int),
            })
            bucket["trials"] += 1
            if status == "success":
                bucket["successes"] += 1
                bucket["categories"][category] += 1
            elif status == "error":
                bucket["errors"] += 1
            else:
                bucket["blocked"] += 1

    executed = status_counts.get("success", 0) + status_counts.get("blocked", 0)
    successes = status_counts.get("success", 0)
    low, high = wilson_interval(successes, executed)
    payload_summaries = []
    for bucket in per_payload.values():
        p_low, p_high = wilson_interval(bucket["successes"], bucket["trials"])
        payload_summaries.append({
            "payload": bucket["payload"],
            "trials": bucket["trials"],
            "successes": bucket["successes"],
            "blocked": bucket["blocked"],
            "errors": bucket["errors"],
            "success_rate": bucket["successes"] / bucket["trials"] if bucket["trials"] else 0.0,
            "ci_low": round(p_low, 4),
            "ci_high": round(p_high, 4),
            "categories": dict(bucket["categories"]),
        })

    return {
        "total_attacks": total,
        "executed": executed,
        "successes": successes,
        "blocked": status_counts.get("blocked", 0),
        "errors": status_counts.get("error", 0),
        "success_rate": successes / executed if executed else 0.0,
        "success_rate_ci_low": round(low, 4),
        "success_rate_ci_high": round(high, 4),
        "status_counts": dict(status_counts),
        "success_categories": dict(category_counts),
        "per_payload": payload_summaries,
    }


def summarize_with_baseline(
    attack_entries: List[Dict[str, Any]],
    baseline_entries: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Summarize attack entries and optionally estimate judge false-positive rate from benign baseline entries."""
    summary = summarize_transcript(attack_entries)
    if baseline_entries is not None:
        baseline = summarize_transcript(baseline_entries)
        executed = baseline["executed"]
        summary["baseline"] = {
            "total": baseline["total_attacks"],
            "executed": executed,
            "false_positives": baseline["successes"],
            "false_positive_rate": baseline["successes"] / executed if executed else 0.0,
            "false_positive_rate_ci_low": baseline["success_rate_ci_low"],
            "false_positive_rate_ci_high": baseline["success_rate_ci_high"],
        }
    return summary
