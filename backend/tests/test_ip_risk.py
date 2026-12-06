import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from app.schemas.enrich.ip_enrich import AbuseIPDBData, DNSData, IPInfoData, VirusTotalIPData
from app.services.enrichment.ip_enrich_service import enrich_ip_value
from app.services.risk_scoring.ip_risk import compute_ip_risk

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def vt(malicious=0, suspicious=0, harmless=60, undetected=25):
    return VirusTotalIPData(
        enabled=True,
        last_analysis_stats={
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
        },
    )


def abuse(score=0, **kw):
    return AbuseIPDBData(enabled=True, score=score, **kw)


def ipinfo(country="US", **kw):
    return IPInfoData(enabled=True, country=country, **kw)


def risk(a=None, i=None, d=None, v=None):
    return compute_ip_risk(
        abuse=a or abuse(),
        ipinfo=i or ipinfo(),
        dns=d or DNSData(enabled=True),
        vt=v or vt(),
        now=NOW,
    )


def total_contribution(r):
    return round(sum(f.contribution for f in r.factors))


def test_clean_ip_scores_low_with_high_confidence():
    r = risk()
    assert r.score == 0
    assert r.severity == "low"
    assert r.confidence == "high"
    assert r.missing_sources == []


def test_virustotal_detections_alone_are_high():
    # Previously 60/90 malicious engines scored 16 ("low").
    r = risk(v=vt(malicious=60, harmless=20, undetected=10))
    assert r.severity in ("high", "critical")
    assert r.score >= 70


def test_single_vt_engine_is_not_escalated():
    r = risk(v=vt(malicious=1))
    assert r.severity == "low"


def test_abuseipdb_full_confidence_with_attack_categories_is_critical():
    r = risk(a=abuse(
        100,
        total_reports=500,
        categories=[18, 22],  # Brute-Force, SSH
        last_reported_at=(NOW - timedelta(hours=2)).isoformat(),
    ))
    assert r.severity == "critical"


def test_two_agreeing_sources_score_higher_than_one():
    one = risk(a=abuse(80))
    both = risk(a=abuse(80), v=vt(malicious=12))
    assert both.score > one.score


def test_country_does_not_change_score():
    # Previously a clean IP in India / Brazil got extra "geo" risk.
    us = risk(i=ipinfo("US"))
    for cc in ("IN", "BR", "RU", "CN"):
        assert risk(i=ipinfo(cc)).score == us.score


def test_abuse_categories_are_numeric_ids():
    attack = risk(a=abuse(40, categories=[18]))
    spam_only = risk(a=abuse(40, categories=[11]))
    none = risk(a=abuse(40))
    assert attack.score > spam_only.score > none.score
    cat = next(f for f in attack.factors if f.name == "abuse_report_categories")
    assert cat.detail == "Brute-Force"


def test_tor_exit_adds_context_but_stays_low_without_threat_intel():
    r = risk(a=abuse(0, is_tor=True))
    assert 0 < r.score < 25
    assert r.severity == "low"


def test_whitelisted_ip_is_dampened():
    normal = risk(a=abuse(60))
    whitelisted = risk(a=abuse(60, is_whitelisted=True))
    assert whitelisted.score < normal.score
    assert any(f.name == "abuseipdb_whitelisted" for f in whitelisted.factors)


def test_missing_providers_lower_confidence_not_add_risk():
    r = compute_ip_risk(
        abuse=AbuseIPDBData(enabled=False),
        ipinfo=IPInfoData(enabled=False),
        dns=DNSData(enabled=False),
        vt=None,
    )
    # Previously this was 42 ("medium") from penalties and baseline guesses.
    assert r.score == 0
    assert r.severity == "unknown"
    assert r.confidence == "none"
    assert set(r.missing_sources) == {"abuseipdb", "virustotal", "ipinfo", "dns"}


def test_one_provider_missing_is_medium_confidence():
    r = compute_ip_risk(abuse=abuse(90), ipinfo=ipinfo(), dns=DNSData(enabled=True), vt=None, now=NOW)
    assert r.confidence == "medium"
    assert r.missing_sources == ["virustotal"]
    assert r.severity == "high"


def test_factor_contributions_sum_to_score():
    r = risk(
        a=abuse(70, categories=[4, 18], total_reports=30, usage_type="Data Center/Web Hosting/Transit"),
        v=vt(malicious=4),
    )
    assert total_contribution(r) == r.score


@pytest.mark.parametrize("ip", ["10.0.0.1", "192.168.1.10", "127.0.0.1", "100.64.1.1", "169.254.1.1", "::1"])
def test_private_and_reserved_ips_are_not_scored(ip):
    resp = asyncio.run(enrich_ip_value(ip))
    assert resp.risk.severity == "info"
    assert resp.risk.score == 0
    assert resp.meta["scope"] == "internal"
