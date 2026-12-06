"""
Shared helpers for the IOC risk scorers.

Scoring model used by the ip / domain / hash scorers
----------------------------------------------------
Each scorer returns a list of factors whose ``contribution`` values sum to the
final score (clamped to 0-100). The model is evidence-led:

* The strongest *primary* threat-intel signal (VirusTotal engine detections,
  AbuseIPDB confidence, URLScan verdicts) drives most of the score.
* A second, independent source that agrees adds a corroboration bonus.
* Heuristic / context factors (domain age, lookalike names, Tor, hosting, ...)
  add a bounded amount on top.
* A provider that is missing or failed never adds risk. Instead it lowers
  ``confidence`` and is listed in ``missing_sources``. When no primary source
  answered at all, severity is ``"unknown"`` rather than a guessed bucket.
"""
from __future__ import annotations

from typing import Any, Mapping, Optional

SEVERITY_ORDER = ["info", "unknown", "low", "medium", "high", "critical"]


def severity_from_score(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def clamp_score(value: float) -> int:
    return int(round(max(0.0, min(100.0, value))))


def vt_engine_score(stats: Optional[Mapping[str, Any]]) -> float:
    """
    Map VirusTotal ``last_analysis_stats`` to a 0-100 risk value.

    Uses the *number* of engines that flag the object, not the ratio:
    VT runs ~70-90 engines and most return "undetected" for anything they
    don't cover, so a ratio badly understates real detections (60/90
    malicious is unambiguous, yet only a 0.66 ratio). A single engine is a
    common false positive, so it stays low.

    Suspicious verdicts count as half a detection.
    """
    if not stats:
        return 0.0

    def _num(key: str) -> float:
        try:
            return float(stats.get(key, 0) or 0)
        except (TypeError, ValueError):
            return 0.0

    detections = _num("malicious") + 0.5 * _num("suspicious")
    if detections <= 0:
        return 0.0
    if detections < 2:
        return 30.0
    if detections < 3:
        return 50.0
    if detections < 5:
        return 70.0
    if detections < 10:
        return 85.0
    return 100.0


def confidence_from_coverage(available_primary: int, total_primary: int) -> str:
    if total_primary <= 0 or available_primary <= 0:
        return "none"
    if available_primary >= total_primary:
        return "high"
    return "medium"
