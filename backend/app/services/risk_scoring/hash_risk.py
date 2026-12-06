"""
File-hash risk scoring (VirusTotal).

See ``risk_utils`` for the overall model. Factors and their maximum
contribution to the 0-100 score:

  av_detections          0.75 x VT engine score (count-based, see vt_engine_score)
  threat_classification  0.10 x 80 when VT assigns a threat label to a detected file
  vt_reputation          0.10 x |reputation| when community reputation is negative
  sandbox_and_rules      0.05 x crowdsourced YARA / Sigma hits

File *names* are not used for family detection: VT ``names`` are submitted
filenames ("invoice.pdf.exe", "pirate_game.zip"), so substring checks on them
produced false positives ("rat" in "pirate").

A hash VirusTotal has never seen (or a failed lookup) scores 0 with severity
``"unknown"`` and confidence ``"none"`` - not a guessed medium.
"""
from __future__ import annotations

from typing import List, Optional

from app.schemas.enrich.hash_enrich import HashRiskFactor, HashRiskScore, VTData
from app.services.risk_scoring.risk_utils import (
    clamp_score,
    severity_from_score,
    vt_engine_score,
)


def _factor(name: str, weight: float, value: float, detail: Optional[str] = None) -> HashRiskFactor:
    return HashRiskFactor(
        name=name,
        weight=weight,
        value=round(value, 2),
        contribution=round(value * weight, 2),
        detail=detail,
    )


def _reputation_score(rep: Optional[int]) -> float:
    if rep is None or rep >= 0:
        return 0.0
    return float(min(100, abs(rep)))


def _rules_score(vt: VTData) -> tuple[float, Optional[str]]:
    sigma = vt.sigma_analysis_stats or {}
    sigma_crit = int(sigma.get("critical", 0) or 0)
    sigma_high = int(sigma.get("high", 0) or 0)
    yara = vt.crowdsourced_yara_count or 0

    score = 0.0
    if sigma_crit:
        score = max(score, 100.0)
    if sigma_high:
        score = max(score, 70.0)
    if yara:
        score = max(score, min(100.0, 40.0 + 15.0 * yara))

    if score <= 0:
        return 0.0, None
    return score, f"YARA hits={yara}, Sigma critical={sigma_crit} high={sigma_high}"


def compute_hash_risk(vt: VTData) -> HashRiskScore:
    if not vt or not vt.enabled or not vt.last_analysis_stats:
        return HashRiskScore(
            score=0,
            severity="unknown",
            factors=[HashRiskFactor(
                name="no_threat_intel",
                weight=0.0,
                value=0.0,
                contribution=0.0,
                detail="Hash not found on VirusTotal or lookup failed",
            )],
            confidence="none",
            missing_sources=["virustotal"],
        )

    stats = vt.last_analysis_stats
    det_score = vt_engine_score({"malicious": stats.malicious, "suspicious": stats.suspicious})

    factors: List[HashRiskFactor] = [
        _factor("av_detections", 0.75, det_score,
                f"{stats.malicious} malicious / {stats.suspicious} suspicious engines"),
    ]

    if vt.threat_label and det_score > 0:
        factors.append(_factor("threat_classification", 0.10, 80.0, vt.threat_label))

    rep_score = _reputation_score(vt.reputation)
    if rep_score:
        factors.append(_factor("vt_reputation", 0.10, rep_score, f"reputation={vt.reputation}"))

    rules_score, rules_detail = _rules_score(vt)
    if rules_score:
        factors.append(_factor("sandbox_and_rules", 0.05, rules_score, rules_detail))

    score = clamp_score(sum(f.contribution for f in factors))
    return HashRiskScore(
        score=score,
        severity=severity_from_score(score),
        factors=factors,
        confidence="high",
        missing_sources=[],
    )
