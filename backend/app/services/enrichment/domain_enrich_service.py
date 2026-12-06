# backend/app/services/enrichment/domain_enrich_service.py
import asyncio
import logging
from typing import Any, List, Optional

from app.schemas.enrich.domain_enrich import (
    WHOISData,
    DNSRecordData,
    URLScanData,
    URLScanFinding,
    VirusTotalDomainData,
    DomainEnrichResponse,
)
from app.services.enrichment.core_service.dns_service import resolve_dns_records
from app.services.enrichment.core_service.whois_service import normalize_whois_async
from app.services.enrichment.core_service.urlscan_service import search_urlscan_domain
from app.services.enrichment.core_service.vt_service import fetch_vt_domain, vt_categories
from app.services.risk_scoring.domain_risk import compute_domain_risk
from app.services.enrichment.core_service.retry import guarded_call
from app.services.enrichment.cache import enrichment_cache, gather_limited

logger = logging.getLogger(__name__)


# --------------------------------------------------------
# Provider response parsing (pure functions, unit-tested)
# --------------------------------------------------------

def parse_urlscan(raw: Optional[dict]) -> URLScanData:
    """
    Normalize a urlscan.io search response. A result only counts as malicious
    when urlscan's overall verdict says so (a non-zero `score` alone is not a
    malicious verdict).
    """
    if not raw:
        return URLScanData(enabled=False)

    findings: List[URLScanFinding] = []
    malicious_count = 0
    for item in raw.get("results") or []:
        task = item.get("task", {}) or {}
        page = item.get("page", {}) or {}
        overall = (item.get("verdicts", {}) or {}).get("overall", {}) or {}
        malicious = bool(overall.get("malicious"))
        if malicious:
            malicious_count += 1
        findings.append(
            URLScanFinding(
                task_url=task.get("url"),
                page_url=page.get("url"),
                status=str(page.get("status")) if page.get("status") is not None else None,
                tags=item.get("tags", []) or [],
                malicious=malicious,
                raw=item,
            )
        )

    return URLScanData(enabled=True, results=findings, malicious_count=malicious_count)


def parse_vt_domain(raw: Optional[dict], domain: str) -> VirusTotalDomainData:
    if not raw:
        return VirusTotalDomainData(enabled=False)
    attr = raw.get("attributes", {}) or {}
    parts = domain.split(".")
    return VirusTotalDomainData(
        enabled=True,
        reputation=attr.get("reputation"),
        last_analysis_stats=attr.get("last_analysis_stats"),
        last_analysis_date=attr.get("last_analysis_date"),
        categories=vt_categories(attr),
        registrar=attr.get("registrar"),
        tld=parts[-1] if len(parts) >= 2 else None,
        whois=attr.get("whois"),
        raw=raw,
    )


async def _enrich_domain_uncached(domain: str) -> DomainEnrichResponse:
    meta: dict[str, Any] = {"errors": {}}

    # All providers concurrently. WHOIS (blocking library) runs in a thread.
    whois_norm, dns_raw, urlscan_raw, vt_raw = await asyncio.gather(
        guarded_call(meta, "whois", lambda: normalize_whois_async(domain), attempts=1),
        guarded_call(meta, "dns", lambda: resolve_dns_records(domain), attempts=2, base_delay=0.6),
        guarded_call(meta, "urlscan", lambda: search_urlscan_domain(domain), base_delay=0.8),
        guarded_call(meta, "virustotal", lambda: fetch_vt_domain(domain), base_delay=0.8),
    )

    whois = WHOISData(**whois_norm) if whois_norm else WHOISData(enabled=False)

    dns_raw = dns_raw or {}
    dns = DNSRecordData(
        enabled=bool(dns_raw),
        a_records=dns_raw.get("a_records", []),
        mx_records=dns_raw.get("mx_records", []),
        txt_records=dns_raw.get("txt_records", []),
        errors=dns_raw.get("errors", {}),
    )

    urlscan = parse_urlscan(urlscan_raw)
    vt = parse_vt_domain(vt_raw, domain)

    risk = compute_domain_risk(whois=whois, dns=dns, urlscan=urlscan, vt=vt, domain=domain)

    return DomainEnrichResponse(
        ioc_type="domain",
        value=domain,
        whois=whois,
        dns=dns,
        urlscan=urlscan,
        vt=vt,
        risk=risk,
        meta=meta,
    )


def normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


async def enrich_domain_value(domain: str) -> DomainEnrichResponse:
    """
    Enrich a single domain (cached) and return full enrichment + risk.
    Reused by the /enrich/domain route, the event pipeline and email analysis.
    """
    value = normalize_domain(domain)
    return await enrichment_cache.get_or_fetch("domain", value, lambda: _enrich_domain_uncached(value))


async def enrich_domains(domains: list[str]) -> list[DomainEnrichResponse]:
    """Batch enrichment for pipeline use (concurrent, bounded, de-duplicated)."""
    unique = list(dict.fromkeys(normalize_domain(d) for d in domains if d and d.strip()))
    return list(await gather_limited(unique, enrich_domain_value))
