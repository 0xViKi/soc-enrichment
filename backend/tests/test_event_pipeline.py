import asyncio
import copy
from datetime import datetime

import pytest

from app.schemas.enrich.domain_enrich import (
    DNSRecordData,
    DomainEnrichResponse,
    URLScanData,
    VirusTotalDomainData,
    WHOISData,
)
from app.schemas.enrich.hash_enrich import HashEnrichResponse, VTData, VTRawStats
from app.schemas.enrich.ip_enrich import (
    AbuseIPDBData,
    DNSData,
    IPEnrichResponse,
    IPInfoData,
    VirusTotalIPData,
)
from app.schemas.events import EventIngestRequest
from app.services.correlation import correlation_engine as ce_module
from app.services.events import event_pipeline_service as pipeline_module
from app.services.events.event_pipeline_service import build_enrichment_context
from app.services.risk_scoring.domain_risk import compute_domain_risk
from app.services.risk_scoring.hash_risk import compute_hash_risk
from app.services.risk_scoring.ip_risk import compute_ip_risk

HASH = "c" * 64


def ip_result(ip="203.0.113.7", vt_malicious=12, abuse_score=95):
    abuse = AbuseIPDBData(enabled=True, score=abuse_score, categories=[18, 22])
    vt = VirusTotalIPData(enabled=True, last_analysis_stats={"malicious": vt_malicious, "harmless": 70})
    ipinfo = IPInfoData(enabled=True)
    dns = DNSData(enabled=True)
    return IPEnrichResponse(value=ip, abuseipdb=abuse, ipinfo=ipinfo, dns=dns, vt=vt,
                            risk=compute_ip_risk(abuse, ipinfo, dns, vt), meta={})


def domain_result(domain="evil.example", age_days=2, categories=("search engines", "phishing and other frauds")):
    whois = WHOISData(enabled=True, domain_age_days=age_days, registrar="Some Registrar")
    dns = DNSRecordData(enabled=True, a_records=["203.0.113.8"])
    urlscan = URLScanData(enabled=True)
    vt = VirusTotalDomainData(enabled=True, last_analysis_stats={"malicious": 2}, categories=list(categories))
    return DomainEnrichResponse(value=domain, whois=whois, dns=dns, urlscan=urlscan, vt=vt,
                                risk=compute_domain_risk(whois, dns, urlscan, vt, domain=domain), meta={})


def hash_result(h=HASH):
    vt = VTData(enabled=True, last_analysis_stats=VTRawStats(malicious=60, undetected=10),
                threat_label="trojan.wannacry/wanna", names=["invoice.pdf.exe"])
    return HashEnrichResponse(value=h, vt=vt, risk=compute_hash_risk(vt), meta={})


def test_build_enrichment_context_shapes():
    ctx = build_enrichment_context([ip_result()], [domain_result()], [hash_result()])

    ip = ctx["ti"]["ips"]["203.0.113.7"]
    assert ip["vt_flagged"] is True and ip["vt_malicious_engines"] == 12
    assert ip["abuseipdb_score"] == 95 and ip["abuseipdb_categories"] == [18, 22]
    assert ip["risk_severity"] in ("high", "critical")
    assert "vt_malicious" not in ip

    dom = ctx["ti"]["domains"]["evil.example"]
    # 2 engines is below the VT flag threshold even though overall risk is high.
    assert dom["vt_flagged"] is False and dom["vt_malicious_engines"] == 2
    # First *threat* category, not first category.
    assert dom["category"] == "phishing and other frauds"
    assert ctx["domain_context"]["evil.example"] == {
        "age_days": 2, "registrar": "Some Registrar", "privacy_protected": None,
    }

    h = ctx["ti"]["hashes"][HASH]
    # Threat label from VT classification, not the first submitted filename.
    assert h["threat_label"] == "trojan.wannacry/wanna"
    assert h["vt_flagged"] is True


def test_disabled_vt_is_not_flagged_and_has_no_engine_count():
    r = ip_result()
    r.vt = VirusTotalIPData(enabled=False)
    ip = build_enrichment_context([r], [], [])["ti"]["ips"]["203.0.113.7"]
    assert ip["vt_flagged"] is False and ip["vt_malicious_engines"] is None


def test_neutral_categories_give_no_category():
    ctx = build_enrichment_context([], [domain_result(categories=["search engines and portals"])], [])
    assert ctx["ti"]["domains"]["evil.example"]["category"] is None


@pytest.fixture
def fake_store(monkeypatch):
    events = {}

    class Store:
        def store_event(self, payload):
            eid = f"ev{len(events) + 1}"
            now = datetime.utcnow()
            events[eid] = {
                "id": eid, "source": payload.source.value, "severity": payload.severity.value,
                "event_type": payload.event_type, "description": payload.description,
                "occurred_at": payload.occurred_at or now, "created_at": now,
                "iocs": payload.iocs.model_dump(),
                "raw_event": copy.deepcopy(payload.raw_event), "enrichment": None,
            }
            return eid

        def get_event(self, eid):
            return dict(events[eid])

        def list_events(self, limit=50):
            return list(events.values())[:limit]

        def update_event_enrichment(self, eid, enrichment):
            events[eid]["enrichment"] = enrichment

        def count_events_with_src_ip(self, ip, since, event_type=None):
            return sum(
                1 for e in events.values()
                if e["occurred_at"] >= since
                and ip in (e["iocs"].get("src_ips") or [])
                and (event_type is None or e["event_type"] == event_type)
            )

    store = Store()
    monkeypatch.setattr(pipeline_module, "event_store_service", store)
    monkeypatch.setattr(ce_module, "event_store_service", store)
    return events


@pytest.fixture
def fake_enrichment(monkeypatch):
    calls = {}

    async def enrich_ips(ips):
        calls["ips"] = ips
        return [ip_result(ip) for ip in ips]

    async def enrich_domains(domains):
        calls["domains"] = domains
        return [domain_result(d) for d in domains]

    async def enrich_hashes(hashes):
        calls["hashes"] = hashes
        return [hash_result(h) for h in hashes]

    monkeypatch.setattr(pipeline_module, "enrich_ips", enrich_ips)
    monkeypatch.setattr(pipeline_module, "enrich_domains", enrich_domains)
    monkeypatch.setattr(pipeline_module, "enrich_hashes", enrich_hashes)
    return calls


@pytest.fixture
def alerts(monkeypatch):
    sent = []
    async def fake_dispatch(verdict, event):
        sent.append((verdict, event))

    monkeypatch.setattr(pipeline_module, "dispatch_alerts", fake_dispatch)
    return sent


def test_ingest_keeps_raw_event_and_stores_enrichment_separately(fake_store, fake_enrichment, alerts):
    raw = {
        "rule": {"id": 5710},
        # Planted verdict that must neither be trusted nor overwritten.
        "ti": {"ips": {"203.0.113.7": {"vt_flagged": False, "abuseipdb_score": 0}}},
    }
    payload = EventIngestRequest(
        source="wazuh", severity="medium", event_type="ssh_fail",
        iocs={"src_ips": ["203.0.113.7", " 203.0.113.7"], "domains": ["Evil.Example"], "hashes": [HASH.upper()]},
        raw_event=raw,
    )

    resp = asyncio.run(pipeline_module.event_pipeline_service.process_ingested_event(payload))
    stored = fake_store[resp.event_id]

    assert stored["raw_event"] == raw
    assert set(stored["enrichment"]) == {"ti", "domain_context"}
    assert stored["enrichment"]["ti"]["ips"]["203.0.113.7"]["vt_flagged"] is True

    # IOCs normalized and de-duplicated before enrichment.
    assert fake_enrichment == {"ips": ["203.0.113.7"], "domains": ["evil.example"], "hashes": [HASH]}

    found = {f.type for f in resp.correlation.findings}
    assert {"ip_threat_intel", "domain_threat_intel", "hash_threat_intel", "new_domain"} <= found
    assert resp.correlation.risk_level == "critical"

    # The alert payload carries the enrichment, too.
    assert alerts and alerts[0][1]["enrichment"] == stored["enrichment"]


def test_email_sender_domain_is_enriched(fake_store, fake_enrichment, alerts):
    payload = EventIngestRequest(
        source="email_gateway", event_type="email",
        raw_event={"sender_domain": "Fresh.Example", "sender_domain_age_days": 2000},
    )
    resp = asyncio.run(pipeline_module.event_pipeline_service.process_ingested_event(payload))
    assert fake_enrichment["domains"] == ["fresh.example"]
    # WHOIS (2 days) wins over the client's claim (2000 days).
    assert "new_sender_domain" in {f.type for f in resp.correlation.findings}
