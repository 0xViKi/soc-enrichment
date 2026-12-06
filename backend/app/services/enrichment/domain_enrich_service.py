# backend/app/services/enrichment/domain_enrich_service.py
from typing import Any, List, Optional
import logging

from app.schemas.enrich.domain_enrich import (
    WHOISData,
    DNSRecordData,
    URLScanData,
    URLScanFinding,
    VirusTotalDomainData,
    DomainEnrichResponse,
)
from app.services.enrichment.core_service.dns_service import resolve_dns_records
from app.services.enrichment.core_service.whois_service import normalize_whois
from app.services.enrichment.core_service.urlscan_service import search_urlscan_domain
from app.services.enrichment.core_service.vt_service import fetch_vt_domain, vt_categories
from app.services.risk_scoring.domain_risk import compute_domain_risk
from app.services.enrichment.core_service.retry import async_retry

logger = logging.getLogger(__name__)


def _safe_normalize_whois(domain: str) -> dict:
    try:
        return normalize_whois(domain)
    except Exception as e:
        logger.warning("WHOIS lookup failed for %s: %s", domain, e)
        return {}


async def _safe_resolve_dns(domain: str) -> dict:
    try:
        return await resolve_dns_records(domain)
    except Exception as e:
        logger.warning("DNS record resolution failed for %s: %s", domain, e)
        return {
            "a_records": [],
            "mx_records": [],
            "txt_records": [],
            "errors": {"exception": str(e)},
        }


async def _safe_urlscan(domain: str) -> Optional[dict]:
    try:
        return await search_urlscan_domain(domain)
    except Exception as e:
        logger.warning("URLScan lookup failed for %s: %s", domain, e)
        return None


async def _safe_vt_domain(domain: str) -> Optional[dict]:
    try:
        return await fetch_vt_domain(domain)
    except Exception as e:
        logger.warning("VirusTotal domain lookup failed for %s: %s", domain, e)
        return None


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


async def enrich_domain_value(domain: str) -> DomainEnrichResponse:
    """
    Enrich a single domain and return full enrichment + risk.
    This is the core logic reused by both:
      - /enrich/domain API route
      - internal event pipeline
    """
    domain: str = domain.strip().lower()
    meta: dict[str, Any] = {"errors": {}}

    # ---- WHOIS ----
    whois_norm = _safe_normalize_whois(domain)
    whois = WHOISData(**whois_norm)

    # ---- DNS ----
    dns_raw = await async_retry(lambda: resolve_dns_records(domain), attempts=2, base_delay=0.6)
    dns = DNSRecordData(
        enabled=True,
        a_records=dns_raw.get("a_records", []),
        mx_records=dns_raw.get("mx_records", []),
        txt_records=dns_raw.get("txt_records", []),
        errors=dns_raw.get("errors", {}),
    )

    # ---- URLScan ----
    urlscan_raw = await async_retry(lambda: search_urlscan_domain(domain), attempts=3, base_delay=0.8)
    urlscan = parse_urlscan(urlscan_raw)

    # ---- VirusTotal (Domain) ----
    vt_raw =  await async_retry(lambda: fetch_vt_domain(domain), attempts=3, base_delay=0.8)
    vt = parse_vt_domain(vt_raw, domain)

    # ---- Risk ----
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


async def enrich_domains(domains: list[str]) -> list[DomainEnrichResponse]:
    """
    Simple batch wrapper for internal event pipeline.
    (Can be optimized with asyncio.gather later if needed.)
    """
    results: list[DomainEnrichResponse] = []
    seen = set()
    for d in domains:
        d_norm = d.strip().lower()
        if not d_norm or d_norm in seen:
            continue
        seen.add(d_norm)
        res = await enrich_domain_value(d_norm)
        results.append(res)
    return results
