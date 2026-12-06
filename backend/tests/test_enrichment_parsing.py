"""Provider-response parsing: makes sure the fields the scorers rely on are populated."""
from datetime import datetime

from app.services.enrichment.core_service import whois_service
from app.services.enrichment.core_service.vt_service import vt_categories
from app.services.enrichment.domain_enrich_service import parse_urlscan, parse_vt_domain
from app.services.enrichment.hash_enrich_service import parse_vt_file
from app.services.enrichment.ip_enrich_service import parse_abuseipdb, parse_ipinfo, parse_vt_ip

ABUSEIPDB_CHECK = {
    "ipAddress": "203.0.113.7",
    "abuseConfidenceScore": 100,
    "countryCode": "NL",
    "usageType": "Data Center/Web Hosting/Transit",
    "isp": "Example Hosting",
    "isTor": False,
    "isWhitelisted": False,
    "totalReports": 312,
    "numDistinctUsers": 87,
    "lastReportedAt": "2026-11-30T10:00:00+00:00",
    "reports": [
        {"categories": [18, 22], "comment": "ssh brute force"},
        {"categories": [14], "comment": "port scan"},
        {"categories": [22]},
    ],
}


def test_parse_abuseipdb_collects_categories_and_context():
    a = parse_abuseipdb(ABUSEIPDB_CHECK)
    assert a.enabled and a.score == 100
    assert a.categories == [14, 18, 22]
    assert a.usage_type == "Data Center/Web Hosting/Transit"
    assert a.is_tor is False
    assert a.num_distinct_users == 87


def test_parse_abuseipdb_none_is_disabled():
    assert parse_abuseipdb(None).enabled is False


def test_parse_ipinfo_free_tier_org_string():
    i = parse_ipinfo({"ip": "8.8.8.8", "country": "US", "org": "AS15169 Google LLC"})
    assert i.asn == "AS15169"
    assert i.asn_name == "Google LLC"


def test_parse_ipinfo_paid_tier_asn_object():
    # Previously str(dict) was stored as the ASN.
    i = parse_ipinfo({"ip": "1.1.1.1", "asn": {"asn": "AS13335", "name": "Cloudflare, Inc."}})
    assert i.asn == "AS13335"
    assert i.asn_name == "Cloudflare, Inc."


def test_vt_categories_are_values_not_vendor_names():
    attr = {"categories": {
        "Forcepoint ThreatSeeker": "search engines and portals",
        "Sophos": "search engines",
        "BitDefender": "search engines and portals",
    }}
    assert vt_categories(attr) == ["search engines and portals", "search engines"]


def test_parse_vt_ip_and_domain_use_category_values():
    raw = {"attributes": {"categories": {"Webroot": "Phishing and Other Frauds"},
                          "last_analysis_stats": {"malicious": 3}}}
    assert parse_vt_ip(raw).categories == ["phishing and other frauds"]
    assert parse_vt_domain(raw, "evil.example").categories == ["phishing and other frauds"]


def test_parse_urlscan_counts_only_malicious_verdicts():
    raw = {"results": [
        {"task": {"url": "https://a"}, "page": {"url": "https://a", "status": 200},
         "verdicts": {"overall": {"malicious": True, "score": 100}}, "tags": ["phishing"]},
        # A non-zero score without a malicious verdict used to count as malicious.
        {"task": {"url": "https://b"}, "page": {"url": "https://b"},
         "verdicts": {"overall": {"malicious": False, "score": 5}}},
        {"task": {"url": "https://c"}, "page": {}},
    ]}
    u = parse_urlscan(raw)
    assert u.enabled
    assert u.malicious_count == 1
    assert [r.malicious for r in u.results] == [True, False, False]


def test_parse_vt_file_extracts_scoring_fields():
    raw = {"attributes": {
        "sha256": "ab" * 32,
        "last_analysis_stats": {"malicious": 60, "suspicious": 1, "undetected": 10, "harmless": 0},
        "popular_threat_classification": {"suggested_threat_label": "trojan.wannacry/wanna"},
        "crowdsourced_yara_results": [{"rule_name": "a"}, {"rule_name": "b"}],
        "sigma_analysis_stats": {"critical": 1, "high": 2, "medium": 0, "low": 0},
        "type_tag": "peexe",
        "reputation": -90,
        "first_submission_date": 1494547200,
    }}
    v = parse_vt_file(raw)
    assert v.threat_label == "trojan.wannacry/wanna"
    assert v.crowdsourced_yara_count == 2
    assert v.sigma_analysis_stats["critical"] == 1
    assert v.type_tag == "peexe"
    assert v.last_analysis_stats.malicious == 60
    assert v.first_submission_date == "1494547200"


def test_normalize_whois_handles_list_domain_name(monkeypatch):
    # python-whois commonly returns lists; a list domain_name used to fail
    # WHOISData validation and crash domain enrichment.
    monkeypatch.setattr(whois_service, "fetch_whois", lambda d: {
        "domain_name": ["GOOGLE.COM", "google.com"],
        "registrar": ["MarkMonitor, Inc."],
        "creation_date": [datetime(1997, 9, 15), datetime(1997, 9, 15, 4)],
    })
    from app.schemas.enrich.domain_enrich import WHOISData

    w = WHOISData(**whois_service.normalize_whois("google.com"))
    assert w.domain_name == "google.com"
    assert w.registrar == "MarkMonitor, Inc."
    assert w.domain_age_days > 10000
