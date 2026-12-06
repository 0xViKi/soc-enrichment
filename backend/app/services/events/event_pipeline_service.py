# backend/app/services/events/event_pipeline_service.py

import asyncio
from typing import Any, Dict, List, Optional

from app.schemas.correlation import CorrelationInput, CorrelationVerdict
from app.schemas.enrich.domain_enrich import DomainEnrichResponse
from app.schemas.enrich.hash_enrich import HashEnrichResponse
from app.schemas.enrich.ip_enrich import IPEnrichResponse
from app.schemas.events import EventIngestRequest, EventIngestResponse, IOCBundle
from app.services.alerting.alert_dispatcher import dispatch_alerts
from app.services.correlation.correlation_engine import correlation_engine, is_malicious_category
from app.services.enrichment.domain_enrich_service import enrich_domains
from app.services.enrichment.hash_enrich_service import enrich_hashes
from app.services.enrichment.ip_enrich_service import enrich_ips
from app.services.events.event_store_service import event_store_service

# A VirusTotal verdict counts as "flagged" from this many malicious engines.
# One or two engines are a common false positive (see risk_utils.vt_engine_score).
VT_FLAG_MIN_ENGINES = 3


def _vt_malicious_engines(stats: Any) -> Optional[int]:
    """Malicious-engine count from VT last_analysis_stats (dict or VTRawStats)."""
    if stats is None:
        return None
    if isinstance(stats, dict):
        value = stats.get("malicious")
    else:
        value = getattr(stats, "malicious", None)
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return None


def _vt_fields(vt: Any) -> Dict[str, Any]:
    engines = _vt_malicious_engines(vt.last_analysis_stats) if vt and vt.enabled else None
    return {
        "vt_malicious_engines": engines,
        "vt_flagged": engines is not None and engines >= VT_FLAG_MIN_ENGINES,
    }


def _risk_fields(risk: Any) -> Dict[str, Any]:
    return {
        "risk_score": risk.score,
        "risk_severity": risk.severity,
        "risk_confidence": risk.confidence,
    }


def build_enrichment_context(
    ip_results: List[IPEnrichResponse],
    domain_results: List[DomainEnrichResponse],
    hash_results: List[HashEnrichResponse],
) -> Dict[str, Any]:
    """
    Turn enrichment results into the block the correlation engine reads.

    {
      "ti": {
        "ips":     {ip:   {risk_*, vt_malicious_engines, vt_flagged,
                           abuseipdb_score, abuseipdb_categories}},
        "domains": {name: {risk_*, vt_malicious_engines, vt_flagged, category}},
        "hashes":  {hash: {risk_*, vt_malicious_engines, vt_flagged, threat_label}},
      },
      "domain_context": {name: {age_days, registrar, privacy_protected}},
    }

    `vt_flagged` is a real VirusTotal verdict (>= VT_FLAG_MIN_ENGINES engines).
    The overall enrichment verdict is carried separately in risk_severity.
    """
    ips: Dict[str, Any] = {}
    for r in ip_results:
        ips[r.value] = {
            **_risk_fields(r.risk),
            **_vt_fields(r.vt),
            "abuseipdb_score": r.abuseipdb.score if r.abuseipdb.enabled else None,
            "abuseipdb_categories": r.abuseipdb.categories if r.abuseipdb.enabled else [],
        }

    domains: Dict[str, Any] = {}
    domain_context: Dict[str, Any] = {}
    for r in domain_results:
        # Only a threat-related category is passed on; neutral categories
        # ("search engines and portals", ...) must not raise a finding.
        category = next(
            (c for c in (r.vt.categories or []) if is_malicious_category(c)),
            None,
        )
        domains[r.value] = {
            **_risk_fields(r.risk),
            **_vt_fields(r.vt),
            "category": category,
        }
        domain_context[r.value] = {
            "age_days": r.whois.domain_age_days if r.whois.enabled else None,
            "registrar": r.whois.registrar,
            "privacy_protected": r.whois.privacy_protected,
        }

    hashes: Dict[str, Any] = {}
    for r in hash_results:
        hashes[r.value] = {
            **_risk_fields(r.risk),
            **_vt_fields(r.vt),
            "threat_label": r.vt.threat_label if r.vt.enabled else None,
        }

    return {
        "ti": {"ips": ips, "domains": domains, "hashes": hashes},
        "domain_context": domain_context,
    }


def _norm_set(values: List[str]) -> List[str]:
    return sorted({v.strip().lower() for v in values if v and v.strip()})


class EventPipelineService:
    """
    End-to-end pipeline for a single ingested event:

      1. Store event (DB) - raw_event is stored as received and never modified
      2. Extract IOCs (IPs / domains / hashes, plus an email sender domain)
      3. Run IOC enrichment
      4. Build the enrichment block and persist it in its own column
      5. Run correlation_engine
      6. Dispatch alerts
      7. Return EventIngestResponse
    """

    async def process_ingested_event(
        self, payload: EventIngestRequest
    ) -> EventIngestResponse:
        # Database work and correlation (which queries the database) are
        # synchronous SQLAlchemy calls; run them in worker threads so they
        # never block the event loop.

        # 1) Store the event
        event_id = await asyncio.to_thread(event_store_service.store_event, payload)
        event_dict = await asyncio.to_thread(event_store_service.get_event, event_id)

        # 2) Extract IOCs
        iocs: IOCBundle = payload.iocs
        all_ips = sorted({ip.strip() for ip in iocs.src_ips + iocs.dst_ips if ip and ip.strip()})

        domains_to_enrich = list(iocs.domains)
        sender_domain = (payload.raw_event or {}).get("sender_domain")
        if isinstance(sender_domain, str):
            domains_to_enrich.append(sender_domain)
        domains = _norm_set(domains_to_enrich)
        hashes = _norm_set(iocs.hashes)

        # 3) Enrichment - all IOC types concurrently (each batch is bounded)
        async def _none() -> list:
            return []

        ip_results, domain_results, hash_results = await asyncio.gather(
            enrich_ips(all_ips) if all_ips else _none(),
            enrich_domains(domains) if domains else _none(),
            enrich_hashes(hashes) if hashes else _none(),
        )

        # 4) Enrichment block, stored separately from raw_event
        enrichment = build_enrichment_context(ip_results, domain_results, hash_results)
        await asyncio.to_thread(event_store_service.update_event_enrichment, event_id, enrichment)
        event_dict["enrichment"] = enrichment

        # 5) Correlation
        ci = CorrelationInput(
            event_id=event_id,
            extracted_iocs=iocs.model_dump(),
            raw_event=payload.raw_event or {},
            enrichment=enrichment,
        )
        verdict: CorrelationVerdict = await asyncio.to_thread(correlation_engine.correlate_event, ci)

        # 6) Alerts
        await dispatch_alerts(verdict, event_dict)

        # 7) Response
        return EventIngestResponse(
            event_id=event_id,
            status="accepted",
            message="Event ingested, enriched, correlated, and alerting evaluated.",
            correlation=verdict,
        )


event_pipeline_service = EventPipelineService()
