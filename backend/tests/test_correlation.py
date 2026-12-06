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

    monkeypatch.setattr(ce_module.event_store_service, "get_event", get_event)
    monkeypatch.setattr(ce_module.event_store_service, "list_events", list_events)
    return events


def add_event(store, event_id, *, severity="low", event_type=None, src_ips=(), domains=(), source="wazuh",
              raw_event=None, minutes_ago=0):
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
    }
    return store[event_id]


def correlate(event):
    return correlation_engine.correlate_event(CorrelationInput(
        event_id=event["id"], extracted_iocs=event["iocs"], raw_event=event["raw_event"],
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
    ev = add_event(store, "e1", domains=["google.com"], raw_event={
        "ti": {"domains": {"google.com": {"vt_malicious": False, "category": "search engines and portals"}}}
    })
    v = correlate(ev)
    assert "domain_threat_intel" not in types(v)


def test_malicious_domain_category_raises_medium_finding(store):
    ev = add_event(store, "e1", domains=["evil.example"], raw_event={
        "ti": {"domains": {"evil.example": {"vt_malicious": False, "category": "phishing and other frauds"}}}
    })
    finding = next(f for f in correlate(ev).findings if f.type == "domain_threat_intel")
    assert finding.severity == "medium"


@pytest.mark.parametrize("abuse_score,expected", [(90, "high"), (60, "medium"), (20, None)])
def test_abuseipdb_score_thresholds(store, abuse_score, expected):
    ev = add_event(store, "e1", src_ips=["203.0.113.7"], raw_event={
        "ti": {"ips": {"203.0.113.7": {"vt_malicious": False, "abuseipdb_score": abuse_score}}}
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
    ev = add_event(store, "e1", domains=["fresh.example"], raw_event={
        "domain_context": {"fresh.example": {"age_days": 2}}
    })
    finding = next(f for f in correlate(ev).findings if f.type == "new_domain")
    assert finding.severity == "critical"


def test_quiet_event_stays_low(store):
    ev = add_event(store, "e1", src_ips=["203.0.113.50"])
    v = correlate(ev)
    assert v.findings == []
    assert v.risk_level == "low"
