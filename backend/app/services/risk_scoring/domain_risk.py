"""
Domain risk scoring.

See ``risk_utils`` for the overall model. Factors and their maximum
contribution to the 0-100 score:

Threat intel (primary):
  strongest_threat_signal     0.70 x max(VT engine score, URLScan verdict score)
  threat_intel_corroboration  0.15 x min(...) - only when both sources answered

Heuristics (bounded to 0.70 in total, so a brand-new lookalike domain can
reach "high" before any vendor has flagged it):
  domain_age                  0.30
  domain_name_appearance      0.25  brand lookalike / impersonation / DGA-like
  tld_abuse_profile           0.07
  dns_configuration           0.05
  whois_privacy               0.03

Removed on purpose: a registrar "blacklist" (it contained GoDaddy and
Namecheap, which host a large share of legitimate domains), "seen on URLScan"
(popular sites are scanned constantly) and WHOIS completeness (relied on
fields that were never collected).
"""
from __future__ import annotations

from difflib import SequenceMatcher
from typing import List, Optional

import tldextract

from app.schemas.enrich.domain_enrich import (
    DNSRecordData,
    DomainRiskFactor,
    DomainRiskScore,
    URLScanData,
    VirusTotalDomainData,
    WHOISData,
)
from app.services.risk_scoring.risk_utils import (
    clamp_score,
    confidence_from_coverage,
    severity_from_score,
    vt_engine_score,
)

# Offline extractor: uses the public-suffix snapshot bundled with tldextract
# instead of downloading it at runtime.
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

HIGH_RISK_TLDS = {
    "xyz", "top", "click", "link", "club", "online", "work", "loan", "men",
    "date", "download", "bid", "review", "win", "shop", "icu", "zip", "mov",
}
MEDIUM_RISK_TLDS = {
    "info", "biz", "space", "site", "live", "today", "support", "center",
}

BRAND_KEYWORDS = [
    "paypal", "microsoft", "office365", "outlook", "google", "gmail",
    "amazon", "apple", "netflix", "github", "cloudflare", "facebook",
]

# Registrable labels that the brands themselves own and that would otherwise
# look like "brand embedded in domain". Extend as false positives show up.
BRAND_OWNED_LABELS = {
    "googleapis", "googleusercontent", "googlemail", "googlevideo",
    "googletagmanager", "googlesyndication", "amazonaws", "amazontrust",
    "amazonses", "microsoftonline", "githubusercontent", "githubassets",
    "facebookmail", "cloudflare-dns", "cloudflareinsights", "outlookmobile",
}

MALICIOUS_URLSCAN_TAGS = {"phishing", "malware", "scam", "crypto-scam"}

_LOOKALIKE_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


# --------------------------------------------------------------------
# Domain parsing
# --------------------------------------------------------------------

def _resolve_domain(domain: Optional[str], whois: Optional[WHOISData]) -> Optional[str]:
    if domain and domain.strip():
        return domain.strip().lower().rstrip(".")
    if whois and whois.domain_name:
        return whois.domain_name.strip().lower().rstrip(".")
    return None


def _split(domain: Optional[str]) -> tuple[str, str, str]:
    """Return (subdomain, registrable label, suffix)."""
    if not domain:
        return "", "", ""
    ext = _TLD_EXTRACT(domain)
    return ext.subdomain.lower(), ext.domain.lower(), ext.suffix.lower()


# --------------------------------------------------------------------
# Heuristic factors (each returns 0-100)
# --------------------------------------------------------------------

def _age_score(age_days: Optional[int]) -> float:
    if age_days is None:
        return 0.0  # unknown age is reported via missing_sources, not scored
    if age_days <= 3:
        return 100.0
    if age_days <= 14:
        return 90.0
    if age_days <= 30:
        return 75.0
    if age_days <= 90:
        return 45.0
    if age_days <= 365:
        return 15.0
    return 0.0


def _brand_impersonation_score(domain: Optional[str]) -> tuple[float, Optional[str]]:
    sub, label, suffix = _split(domain)
    if not label or label in BRAND_OWNED_LABELS:
        return 0.0, None

    normalized = label.translate(_LOOKALIKE_MAP).replace("-", "")
    tokens = label.split("-")
    norm_tokens = [t.translate(_LOOKALIKE_MAP) for t in tokens]
    best: tuple[float, Optional[str]] = (0.0, None)

    def consider(score: float, detail: str) -> None:
        nonlocal best
        if score > best[0]:
            best = (score, detail)

    for brand in BRAND_KEYWORDS:
        if label == brand:
            # The brand's own registrable name. Only odd on an abused TLD.
            if suffix in HIGH_RISK_TLDS:
                consider(60.0, f"Brand name '{brand}' on high-risk TLD .{suffix}")
            continue

        if normalized == brand:
            consider(95.0, f"Character-substitution lookalike of '{brand}'")
            continue

        embeds_raw = brand in tokens or (len(brand) >= 6 and brand in label)
        embeds_lookalike = brand in norm_tokens or (len(brand) >= 6 and brand in normalized)
        if embeds_lookalike and not embeds_raw:
            consider(90.0, f"Registrable domain embeds a lookalike of '{brand}'")
            continue

        # Short brands ("apple", "gmail") must be a whole hyphen token to
        # avoid matching ordinary words ("pineapple", "applesauce").
        if embeds_raw:
            consider(85.0, f"Registrable domain embeds brand '{brand}'")
            continue

        if abs(len(label) - len(brand)) <= 2 and SequenceMatcher(None, label, brand).ratio() >= 0.85:
            consider(80.0, f"Typosquat of '{brand}'")
            continue

        if brand in sub.replace("-", ".").split("."):
            consider(75.0, f"Brand '{brand}' used in subdomain of unrelated domain")

    return best


def _dga_like_score(domain: Optional[str]) -> float:
    _, label, _ = _split(domain)
    if len(label) < 12:
        return 0.0
    vowels = sum(1 for c in label if c in "aeiou")
    ratio = vowels / len(label)
    if len(label) >= 15 and ratio < 0.3:
        return 80.0
    if ratio < 0.25:
        return 60.0
    return 0.0


def _domain_name_score(domain: Optional[str]) -> tuple[float, Optional[str]]:
    brand_score, brand_detail = _brand_impersonation_score(domain)
    dga = _dga_like_score(domain)
    if dga > brand_score:
        return dga, "Random-looking (DGA-like) domain name"
    return brand_score, brand_detail


def _tld_score(domain: Optional[str]) -> tuple[float, Optional[str]]:
    _, _, suffix = _split(domain)
    tld = suffix.rsplit(".", 1)[-1] if suffix else ""
    if tld in HIGH_RISK_TLDS:
        return 80.0, f".{tld}"
    if tld in MEDIUM_RISK_TLDS:
        return 50.0, f".{tld}"
    return 0.0, None


def _dns_score(dns: DNSRecordData) -> tuple[float, Optional[str]]:
    if not dns or not dns.enabled:
        return 0.0, None

    joined_txt = " ".join(dns.txt_records).lower()
    if "v=spf1" in joined_txt and ("+all" in joined_txt or "?all" in joined_txt):
        return 70.0, "Overly permissive SPF record"
    if not (dns.a_records or dns.mx_records or dns.txt_records):
        return 60.0, "No A/MX/TXT records"
    if not dns.mx_records:
        return 20.0, "No MX record"
    return 0.0, None


def _urlscan_score(urlscan: URLScanData) -> tuple[float, Optional[str]]:
    count = urlscan.malicious_count or 0
    if count <= 0:
        score = 0.0
    elif count == 1:
        score = 50.0
    elif count == 2:
        score = 70.0
    elif count <= 4:
        score = 85.0
    else:
        score = 100.0

    tags = {t.lower() for r in urlscan.results for t in (r.tags or [])}
    bad_tags = sorted(tags & MALICIOUS_URLSCAN_TAGS)
    if bad_tags:
        score = max(score, 80.0)

    detail = f"{count} malicious scans"
    if bad_tags:
        detail += f", tags: {', '.join(bad_tags)}"
    return score, detail


def _factor(name: str, weight: float, value: float, detail: Optional[str] = None) -> DomainRiskFactor:
    return DomainRiskFactor(
        name=name,
        weight=weight,
        value=round(value, 2),
        contribution=round(value * weight, 2),
        detail=detail,
    )


# --------------------------------------------------------------------
# Main API
# --------------------------------------------------------------------

def compute_domain_risk(
    whois: WHOISData,
    dns: DNSRecordData,
    urlscan: URLScanData,
    vt: VirusTotalDomainData | None = None,
    domain: Optional[str] = None,
) -> DomainRiskScore:
    whois = whois or WHOISData()
    dns = dns or DNSRecordData()
    urlscan = urlscan or URLScanData()
    vt = vt or VirusTotalDomainData()
    domain = _resolve_domain(domain, whois)

    missing: List[str] = []
    if not whois.enabled or whois.domain_age_days is None:
        missing.append("whois")
    if not dns.enabled:
        # Per-record errors (e.g. no MX / no TXT answer) are normal and are
        # handled by _dns_score; only a disabled lookup counts as missing.
        missing.append("dns")
    if not urlscan.enabled:
        missing.append("urlscan")
    if not vt.enabled:
        missing.append("virustotal")

    primary: List[tuple[str, float, Optional[str]]] = []
    if vt.enabled:
        primary.append(("VirusTotal detections", vt_engine_score(vt.last_analysis_stats), None))
    if urlscan.enabled:
        us_score, us_detail = _urlscan_score(urlscan)
        primary.append(("URLScan verdicts", us_score, us_detail))

    factors: List[DomainRiskFactor] = []

    if primary:
        name, best, detail = max(primary, key=lambda p: p[1])
        factors.append(_factor("strongest_threat_signal", 0.70, best,
                               f"{name}" + (f" ({detail})" if detail else "")))
        if len(primary) > 1:
            factors.append(_factor("threat_intel_corroboration", 0.15,
                                   min(p[1] for p in primary),
                                   "Second threat-intel source agrees"))

    age_days = whois.domain_age_days if whois.enabled else None
    factors.append(_factor("domain_age", 0.30, _age_score(age_days),
                           f"{age_days} days" if age_days is not None else "unknown"))

    name_score, name_detail = _domain_name_score(domain)
    factors.append(_factor("domain_name_appearance", 0.25, name_score, name_detail))

    tld_score, tld_detail = _tld_score(domain)
    factors.append(_factor("tld_abuse_profile", 0.07, tld_score, tld_detail))

    dns_score, dns_detail = _dns_score(dns)
    factors.append(_factor("dns_configuration", 0.05, dns_score, dns_detail))

    privacy = 50.0 if whois.enabled and whois.privacy_protected else 0.0
    factors.append(_factor("whois_privacy", 0.03, privacy,
                           "Registrant details privacy-protected" if privacy else None))

    score = clamp_score(sum(f.contribution for f in factors))
    confidence = confidence_from_coverage(len(primary), 2)
    if confidence == "none":
        # Heuristics alone still say something about a domain.
        confidence = "low"

    return DomainRiskScore(
        score=score,
        severity=severity_from_score(score),
        factors=factors,
        confidence=confidence,
        missing_sources=missing,
    )
