import pytest

from app.schemas.enrich.domain_enrich import (
    DNSRecordData,
    URLScanData,
    URLScanFinding,
    VirusTotalDomainData,
    WHOISData,
)
from app.services.risk_scoring.domain_risk import (
    _brand_impersonation_score,
    compute_domain_risk,
)


def whois(age_days=7000, privacy=False):
    return WHOISData(enabled=True, domain_age_days=age_days, privacy_protected=privacy, registrar="GoDaddy.com, LLC")


def dns(mx=True):
    return DNSRecordData(
        enabled=True,
        a_records=["93.184.216.34"],
        mx_records=["mx.example.net"] if mx else [],
        txt_records=["v=spf1 include:_spf.example.net -all"],
    )


def vt(malicious=0):
    return VirusTotalDomainData(
        enabled=True,
        last_analysis_stats={"malicious": malicious, "harmless": 60, "undetected": 25},
        categories=["search engines and portals"],
    )


def urlscan(malicious=0, tags=()):
    results = [URLScanFinding(malicious=True, tags=list(tags)) for _ in range(malicious)]
    results += [URLScanFinding(malicious=False) for _ in range(20)]
    return URLScanData(enabled=True, results=results, malicious_count=malicious)


def score(domain, w=None, d=None, u=None, v=None):
    return compute_domain_risk(
        whois=w or whois(), dns=d or dns(), urlscan=u or urlscan(), vt=v or vt(), domain=domain
    )


def test_established_brand_domain_is_low():
    # Previously google.com matched its own brand as "impersonation" and being
    # heavily scanned on URLScan added risk.
    r = score("google.com")
    assert r.score == 0
    assert r.severity == "low"
    assert r.confidence == "high"


def test_registrar_does_not_affect_score():
    a = score("example.com", w=WHOISData(enabled=True, domain_age_days=7000, registrar="GoDaddy.com, LLC"))
    b = score("example.com", w=WHOISData(enabled=True, domain_age_days=7000, registrar="MarkMonitor Inc."))
    assert a.score == b.score


def test_new_lookalike_domain_is_high_without_threat_intel_hits():
    r = score("paypa1-secure.xyz", w=whois(age_days=2, privacy=True), d=dns(mx=False))
    assert r.severity in ("high", "critical")


def test_vt_detections_drive_score():
    r = score("example.com", v=vt(malicious=12))
    assert r.severity in ("high", "critical")


def test_urlscan_malicious_verdicts_drive_score():
    r = score("example.com", u=urlscan(malicious=3, tags=["phishing"]))
    assert r.severity in ("high", "critical")


def test_newly_registered_plain_domain_is_medium():
    r = score("acme-widgets.com", w=whois(age_days=10))
    assert r.severity == "medium"


def test_missing_whois_does_not_add_risk():
    # Previously unknown age scored 60 and missing providers added a penalty.
    r = compute_domain_risk(
        whois=WHOISData(enabled=False), dns=dns(), urlscan=URLScanData(enabled=False),
        vt=VirusTotalDomainData(enabled=False), domain="example.com",
    )
    assert r.score == 0
    assert r.confidence == "low"
    assert set(r.missing_sources) == {"whois", "urlscan", "virustotal"}


def test_domain_taken_from_whois_when_not_passed():
    r = compute_domain_risk(
        whois=WHOISData(enabled=True, domain_age_days=5000, domain_name="PAYPA1.COM"),
        dns=dns(), urlscan=urlscan(), vt=vt(),
    )
    appearance = next(f for f in r.factors if f.name == "domain_name_appearance")
    assert appearance.value == 95.0


def test_factor_contributions_sum_to_score():
    r = score("acme-login.top", w=whois(age_days=60, privacy=True), v=vt(malicious=1))
    assert round(sum(f.contribution for f in r.factors)) == r.score


def test_score_is_capped_at_100():
    r = score("micros0ft-login.top", w=whois(age_days=2, privacy=True), v=vt(malicious=20), u=urlscan(5))
    assert r.score == 100
    assert r.severity == "critical"


@pytest.mark.parametrize("domain,expected", [
    ("google.com", 0.0),
    ("google.co.uk", 0.0),
    ("googleapis.com", 0.0),
    ("pineapple.com", 0.0),
    ("applesauce.com", 0.0),
    ("example.com", 0.0),
    ("paypa1.com", 95.0),
    ("micros0ft.com", 95.0),
    ("paypal-secure.xyz", 85.0),
    ("paypa1-secure.xyz", 90.0),
    ("secure-micros0ft-login.com", 90.0),
    ("apple-id-verify.com", 85.0),
    ("gooogle.com", 80.0),
    ("login.paypal.com.evil.xyz", 75.0),
    ("paypal.xyz", 60.0),
])
def test_brand_impersonation(domain, expected):
    assert _brand_impersonation_score(domain)[0] == expected
