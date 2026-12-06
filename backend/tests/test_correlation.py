from datetime import datetime, timedelta

import pytest

from app.schemas.correlation import CorrelationInput
from app.services.correlation import correlation_engine as ce_module
from app.services.correlation.correlation_engine import correlation_engine, is_malicious_category


@pytest.fixture
def store(monkeypatch):
    """In-memory replacement for the DB-backed event store."""
    events: dict[str, dict] = {}

    def get_event(event_id):
        return events[event_id]

    def list_events(limit=50):
        return sorted(events.values(), key=lambda e: e["created_at"], reverse=True)[:limit]

    def count_events_with_src_ip(ip, since, event_type=None):
        return sum(
            1 for e in events.values()
            if e["occurred_at"] >= since
            and ip in (e["iocs"].get("src_ips") or [])
            and (event_type is None or e["event_type"] == event_type)
        )

    monkeypatch.setattr(ce_module.event_store_service, "get_event", get_event)
    monkeypatch.setattr(ce_module.event_store_service, "list_events", list_events)
    monkeypatch.setattr(ce_module.event_store_service, "count_events_with_src_ip", count_events_with_src_ip)
    return events


def add_event(store, event_id, *, severity="low", event_type=None, src_ips=(), domains=(), source="wazuh",
              raw_event=None, enrichment=None, minutes_ago=0):
    ts = datetime.utcnow() - timedelta(minutes=minutes_ago)
    store[event_id] = {
        "id": event_id,
        "source": source,
        "severity": severity,
        "event_type": event_type,
        "occurred_at": ts,
        "created_at": ts,
        "iocs": {"src_ips": list(src_ips), "dst_ips": [], "domains": list(domains), "hashes": []},
        "raw_event": raw_event or {},
        "enrichment": enrichment or {},
    }
    return store[event_id]


def correlate(event):
    return correlation_engine.correlate_event(CorrelationInput(
        event_id=event["id"], extracted_iocs=event["iocs"], raw_event=event["raw_event"],
        enrichment=event["enrichment"],
    ))


def types(verdict):
    return {f.type for f in verdict.findings}


@pytest.mark.parametrize("category,expected", [
    ("search engines and portals", False),
    ("information technology", False),
    ("Forcepoint ThreatSeeker", False),
    ("phishing and other frauds", True),
    ("malicious web sites", True),
    ("command and control", True),
    (None, False),
])
def test_is_malicious_category(category, expected):
    assert is_malicious_category(category) is expected


def test_neutral_domain_category_does_not_raise_finding(store):
    # Previously any VT category (even a vendor name) produced a medium finding.
    ev = add_event(store, "e1", domains=["google.com"], enrichment={
        "ti": {"domains": {"google.com": {"category": "search engines and portals"}}}
    })
    v = correlate(ev)
    assert "domain_threat_intel" not in types(v)


def test_malicious_domain_category_raises_medium_finding(store):
    ev = add_event(store, "e1", domains=["evil.example"], enrichment={
        "ti": {"domains": {"evil.example": {"category": "phishing and other frauds"}}}
    })
    finding = next(f for f in correlate(ev).findings if f.type == "domain_threat_intel")
    assert finding.severity == "medium"


@pytest.mark.parametrize("abuse_score,expected", [(90, "high"), (60, "medium"), (20, None)])
def test_abuseipdb_score_thresholds(store, abuse_score, expected):
    ev = add_event(store, "e1", src_ips=["203.0.113.7"], enrichment={
        "ti": {"ips": {"203.0.113.7": {"abuseipdb_score": abuse_score}}}
    })
    found = [f for f in correlate(ev).findings if f.type == "ip_threat_intel"]
    assert (found[0].severity if found else None) == expected


def test_repeated_ip_activity_counts_events_in_window(store):
    for i in range(6):
        add_event(store, f"old{i}", src_ips=["198.51.100.9"], minutes_ago=5)
    add_event(store, "outside", src_ips=["198.51.100.9"], minutes_ago=60)
    ev = add_event(store, "now", src_ips=["198.51.100.9"])
    finding = next(f for f in correlate(ev).findings if f.type == "repeated_ip_activity")
    assert finding.metadata["count"] == 7
    assert finding.severity == "medium"


def test_ssh_bruteforce_escalates(store):
    for i in range(11):
        add_event(store, f"f{i}", event_type="ssh_fail", src_ips=["198.51.100.20"], minutes_ago=2)
    ev = add_event(store, "now", event_type="ssh_fail", src_ips=["198.51.100.20"], severity="medium")
    v = correlate(ev)
    brute = next(f for f in v.findings if f.type == "ssh_bruteforce")
    assert brute.severity == "high"
    assert v.risk_level in ("high", "critical")


def test_new_domain_age_from_domain_context(store):
    ev = add_event(store, "e1", domains=["fresh.example"], enrichment={
        "domain_context": {"fresh.example": {"age_days": 2}}
    })
    finding = next(f for f in correlate(ev).findings if f.type == "new_domain")
    assert finding.severity == "critical"


def test_quiet_event_stays_low(store):
    ev = add_event(store, "e1", src_ips=["203.0.113.50"])
    v = correlate(ev)
    assert v.findings == []
    assert v.risk_level == "low"


def test_vt_flag_on_ip_is_high_and_names_engine_count(store):
    ev = add_event(store, "e1", src_ips=["203.0.113.7"], enrichment={
        "ti": {"ips": {"203.0.113.7": {"vt_flagged": True, "vt_malicious_engines": 14}}}
    })
    finding = next(f for f in correlate(ev).findings if f.type == "ip_threat_intel")
    assert finding.severity == "high"
    assert "14 engines" in finding.description


def test_high_enrichment_risk_is_not_reported_as_virustotal(store):
    # Previously a high overall risk was stored as vt_malicious=True and the
    # finding claimed "VirusTotal flags IP as malicious".
    ev = add_event(store, "e1", src_ips=["203.0.113.7"], enrichment={
        "ti": {"ips": {"203.0.113.7": {"vt_flagged": False, "risk_score": 72, "risk_severity": "high"}}}
    })
    finding = next(f for f in correlate(ev).findings if f.type == "ip_threat_intel")
    assert finding.severity == "high"
    assert "VirusTotal" not in finding.description
    assert "Enrichment risk score 72" in finding.description


def test_hash_finding_uses_threat_label(store):
    h = "c" * 64
    ev = add_event(store, "e1", enrichment={
        "ti": {"hashes": {h: {"vt_flagged": True, "vt_malicious_engines": 60,
                              "threat_label": "trojan.wannacry/wanna"}}}
    })
    ev["iocs"]["hashes"] = [h]
    finding = next(f for f in correlate(ev).findings if f.type == "hash_threat_intel")
    assert "label=trojan.wannacry/wanna" in finding.description


def test_ioc_lookup_is_case_insensitive(store):
    ev = add_event(store, "e1", domains=["Evil.Example."], enrichment={
        "ti": {"domains": {"evil.example": {"vt_flagged": True, "vt_malicious_engines": 5}}},
        "domain_context": {"evil.example": {"age_days": 1}},
    })
    assert {"domain_threat_intel", "new_domain"} <= types(correlate(ev))


def test_client_supplied_ti_in_raw_event_is_ignored(store):
    # A client could previously plant verdicts in raw_event["ti"] /
    # raw_event["domain_context"]; correlation now reads only our enrichment.
    ev = add_event(store, "e1", src_ips=["203.0.113.7"], domains=["evil.example"], raw_event={
        "ti": {
            "ips": {"203.0.113.7": {"vt_flagged": True, "vt_malicious": True, "abuseipdb_score": 100}},
            "domains": {"evil.example": {"vt_flagged": True, "category": "phishing"}},
        },
        "domain_context": {"evil.example": {"age_days": 1}},
    })
    assert correlate(ev).findings == []


def test_sender_domain_age_prefers_enrichment(store):
    # The client claims the sender domain is 5 years old; WHOIS says 2 days.
    ev = add_event(store, "e1", source="email_gateway",
                   raw_event={"sender_domain": "fresh.example", "sender_domain_age_days": 1800},
                   enrichment={"domain_context": {"fresh.example": {"age_days": 2}}})
    v = correlate(ev)
    assert "new_sender_domain" in types(v)


def test_sender_domain_age_falls_back_to_raw_event(store):
    ev = add_event(store, "e1", source="email_gateway",
                   raw_event={"sender_domain": "fresh.example", "sender_domain_age_days": 2})
    assert "new_sender_domain" in types(correlate(ev))
