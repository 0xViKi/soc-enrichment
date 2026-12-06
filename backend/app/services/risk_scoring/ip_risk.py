"""
IP risk scoring.

See ``risk_utils`` for the overall model. Factors and their maximum
contribution to the 0-100 score:

  strongest_threat_signal   0.70 x max(AbuseIPDB confidence, VT engine score)
  threat_intel_corroboration 0.15 x min(...)  - only when both sources answered
  abuse_report_categories   0.10 x category severity (AbuseIPDB category IDs)
  recent_abuse_reports      0.05 x report volume / recency
  infrastructure_context    0.10 x Tor exit / hosting provider
  abuseipdb_whitelisted     halves the score if AbuseIPDB whitelists the IP

Country of origin is deliberately *not* scored: it says little about whether a
specific address is malicious and produced systematic false positives.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from app.schemas.enrich.ip_enrich import (
    AbuseIPDBData,
    DNSData,
    IPInfoData,
    IPRiskFactor,
    IPRiskScore,
    VirusTotalIPData,
)
from app.services.risk_scoring.risk_utils import (
    clamp_score,
    confidence_from_coverage,
    severity_from_score,
    vt_engine_score,
)

# AbuseIPDB category IDs - https://www.abuseipdb.com/categories
# Active attack / compromise behaviour.
HIGH_SEVERITY_ABUSE_CATEGORIES = {
    4: "DDoS Attack",
    5: "FTP Brute-Force",
    7: "Phishing",
    15: "Hacking",
    16: "SQL Injection",
    18: "Brute-Force",
    20: "Exploited Host",
    21: "Web App Attack",
    22: "SSH",
    23: "IoT Targeted",
}
# Nuisance / ambiguous behaviour (spam, scanning, proxies, VPNs, bots).
LOW_SEVERITY_ABUSE_CATEGORIES = {
    3: "Fraud Orders",
    6: "Ping of Death",
    8: "Fraud VoIP",
    9: "Open Proxy",
    10: "Web Spam",
    11: "Email Spam",
    12: "Blog Spam",
    13: "VPN IP",
    14: "Port Scan",
    17: "Spoofing",
    19: "Bad Web Bot",
}

HOSTING_USAGE_TYPES = ("data center", "web hosting", "transit")


def _abuse_category_score(abuse: AbuseIPDBData) -> tuple[float, Optional[str]]:
    cats = set(abuse.categories or [])
    if not cats:
        return 0.0, None

    high = sorted(c for c in cats if c in HIGH_SEVERITY_ABUSE_CATEGORIES)
    if high:
        score = min(100.0, 70.0 + 10.0 * (len(high) - 1))
        names = ", ".join(HIGH_SEVERITY_ABUSE_CATEGORIES[c] for c in high)
        return score, names

    low = sorted(c for c in cats if c in LOW_SEVERITY_ABUSE_CATEGORIES)
    if low:
        names = ", ".join(LOW_SEVERITY_ABUSE_CATEGORIES[c] for c in low)
        return 30.0, names

    return 0.0, None


def _parse_ts(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _recent_report_score(abuse: AbuseIPDBData, now: Optional[datetime] = None) -> float:
    total = abuse.total_reports or 0
    if total <= 0:
        return 0.0

    score = min(60.0, total / 50.0 * 60.0)

    last = _parse_ts(abuse.last_reported_at)
    if last:
        now = now or datetime.now(timezone.utc)
        days = (now - last).days
        if days <= 1:
            score += 40.0
        elif days <= 7:
            score += 20.0

    return min(score, 100.0)


def _infrastructure_score(abuse: AbuseIPDBData) -> tuple[float, Optional[str]]:
    if abuse.is_tor:
        return 70.0, "Tor exit node"
    usage = (abuse.usage_type or "").lower()
    if any(u in usage for u in HOSTING_USAGE_TYPES):
        return 30.0, f"Hosting / data center ({abuse.usage_type})"
    return 0.0, None


def _factor(name: str, weight: float, value: float, detail: Optional[str] = None) -> IPRiskFactor:
    return IPRiskFactor(
        name=name,
        weight=weight,
        value=round(value, 2),
        contribution=round(value * weight, 2),
        detail=detail,
    )


def not_scored_ip_risk(reason: str) -> IPRiskScore:
    """Risk result for IPs that are not looked up (private, loopback, ...)."""
    return IPRiskScore(
        score=0,
        severity="info",
        factors=[
            IPRiskFactor(name="not_scored", weight=0.0, value=0.0, contribution=0.0, detail=reason)
        ],
        confidence="none",
        missing_sources=[],
    )


def compute_ip_risk(
    abuse: AbuseIPDBData,
    ipinfo: IPInfoData,
    dns: DNSData,
    vt: VirusTotalIPData | None = None,
    now: Optional[datetime] = None,
) -> IPRiskScore:
    abuse = abuse or AbuseIPDBData()
    ipinfo = ipinfo or IPInfoData()
    dns = dns or DNSData()
    vt = vt or VirusTotalIPData()

    missing: List[str] = []
    if not abuse.enabled:
        missing.append("abuseipdb")
    if not vt.enabled:
        missing.append("virustotal")
    if not ipinfo.enabled:
        missing.append("ipinfo")
    if not dns.enabled or dns.error:
        missing.append("dns")

    primary: List[tuple[str, float]] = []
    if abuse.enabled:
        primary.append(("AbuseIPDB confidence", float(abuse.score or 0)))
    if vt.enabled:
        primary.append(("VirusTotal detections", vt_engine_score(vt.last_analysis_stats)))

    factors: List[IPRiskFactor] = []

    if primary:
        best_name, best = max(primary, key=lambda p: p[1])
        factors.append(_factor("strongest_threat_signal", 0.70, best, best_name))
        if len(primary) > 1:
            second = min(v for _, v in primary)
            factors.append(_factor("threat_intel_corroboration", 0.15, second,
                                   "Second threat-intel source agrees"))

    if abuse.enabled:
        cat_score, cat_names = _abuse_category_score(abuse)
        factors.append(_factor("abuse_report_categories", 0.10, cat_score, cat_names))
        factors.append(_factor("recent_abuse_reports", 0.05, _recent_report_score(abuse, now),
                               f"{abuse.total_reports or 0} reports"))
        infra_score, infra_detail = _infrastructure_score(abuse)
        factors.append(_factor("infrastructure_context", 0.10, infra_score, infra_detail))

    subtotal = sum(f.contribution for f in factors)

    if abuse.is_whitelisted and subtotal > 0:
        reduction = round(subtotal * 0.5, 2)
        factors.append(IPRiskFactor(
            name="abuseipdb_whitelisted",
            weight=-0.5,
            value=100.0,
            contribution=-reduction,
            detail="AbuseIPDB marks this IP as whitelisted",
        ))

    score = clamp_score(sum(f.contribution for f in factors))
    confidence = confidence_from_coverage(len(primary), 2)
    severity = severity_from_score(score) if primary else "unknown"

    return IPRiskScore(
        score=score,
        severity=severity,
        factors=factors,
        confidence=confidence,
        missing_sources=missing,
    )
