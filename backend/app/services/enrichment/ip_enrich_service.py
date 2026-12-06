# backend/app/services/enrichment/ip_enrich_service.py
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Optional, Any

from app.schemas.enrich.ip_enrich import (
    AbuseIPDBData, IPInfoData, DNSData, VirusTotalIPData,
    IPEnrichResponse
)
from app.services.enrichment.core_service.abuseipdb_service import fetch_abuseipdb
from app.services.enrichment.core_service.ipinfo_service import fetch_ipinfo
from app.services.enrichment.core_service.dns_service import resolve_ptr
from app.services.enrichment.core_service.vt_service import fetch_vt_ip, vt_categories
from app.services.risk_scoring.ip_risk import compute_ip_risk, not_scored_ip_risk
from app.services.enrichment.core_service.retry import guarded_call
from app.services.enrichment.cache import enrichment_cache, gather_limited
import asyncio
import logging

logger = logging.getLogger(__name__)


# --------------------------------------------------------
# Provider response parsing (pure functions, unit-tested)
# --------------------------------------------------------

def parse_abuseipdb(raw: Optional[dict[str, Any]]) -> AbuseIPDBData:
    """Normalize the AbuseIPDB /check `data` object (requested with verbose=true)."""
    if not raw:
        return AbuseIPDBData(enabled=False)

    categories: set[int] = set()
    for report in raw.get("reports") or []:
        for cat in report.get("categories") or []:
            try:
                categories.add(int(cat))
            except (TypeError, ValueError):
                continue

    return AbuseIPDBData(
        enabled=True,
        score=raw.get("abuseConfidenceScore"),
        total_reports=raw.get("totalReports"),
        num_distinct_users=raw.get("numDistinctUsers"),
        last_reported_at=raw.get("lastReportedAt"),
        categories=sorted(categories),
        usage_type=raw.get("usageType"),
        isp=raw.get("isp"),
        is_tor=raw.get("isTor"),
        is_whitelisted=raw.get("isWhitelisted"),
        raw=raw,
    )


def parse_ipinfo(raw: Optional[dict[str, Any]]) -> IPInfoData:
    """
    Normalize an ipinfo.io response. The free tier only exposes the ASN inside
    `org` ("AS15169 Google LLC"); paid tiers add an `asn` object.
    """
    if not raw:
        return IPInfoData(enabled=False)

    asn: Optional[str] = None
    asn_name: Optional[str] = None

    asn_obj = raw.get("asn")
    if isinstance(asn_obj, dict):
        asn = asn_obj.get("asn")
        asn_name = asn_obj.get("name")
    elif isinstance(asn_obj, str) and asn_obj:
        asn = asn_obj

    org = raw.get("org") or ""
    if org.startswith("AS"):
        head, _, tail = org.partition(" ")
        asn = asn or head
        asn_name = asn_name or (tail or None)
    elif org:
        asn_name = asn_name or org

    return IPInfoData(
        enabled=True,
        ip=raw.get("ip"),
        city=raw.get("city"),
        region=raw.get("region"),
        country=raw.get("country"),
        org=raw.get("org"),
        asn=asn,
        asn_name=asn_name,
        raw=raw,
    )


def parse_vt_ip(raw: Optional[dict[str, Any]]) -> VirusTotalIPData:
    if not raw:
        return VirusTotalIPData(enabled=False)
    attr = raw.get("attributes", {}) or {}
    return VirusTotalIPData(
        enabled=True,
        reputation=attr.get("reputation"),
        last_analysis_stats=attr.get("last_analysis_stats"),
        last_analysis_date=attr.get("last_analysis_date"),
        categories=vt_categories(attr),
        country=attr.get("country"),
        as_owner=attr.get("as_owner"),
        raw=raw,
    )


async def _enrich_ip_uncached(ip_str: str) -> IPEnrichResponse:
    """Enrich a single IP and return the full enrichment + risk model."""

    ip_str: str = str(ip_str)
    ip_obj = ip_address(ip_str)
    meta: dict[str, Any] = {"errors": {}}

    # is_global is False for private, loopback, link-local, reserved,
    # unspecified, CGNAT (100.64/10) and documentation ranges.
    if not ip_obj.is_global or ip_obj.is_multicast:
        return IPEnrichResponse(
            ioc_type="ip",
            value=str(ip_obj),
            abuseipdb=AbuseIPDBData(enabled=False),
            ipinfo=IPInfoData(enabled=False),
            dns=DNSData(enabled=False),
            vt=VirusTotalIPData(enabled=False),
            risk=not_scored_ip_risk("Private / reserved address - not looked up in threat intel"),
            meta={
                "scope": "internal",
                "reason": "private_or_reserved_ip",
            },
        )

    # ---- public IP: all providers concurrently ----
    abuse_raw, ipinfo_raw, ptr_result, vt_raw = await asyncio.gather(
        guarded_call(meta, "abuseipdb", lambda: fetch_abuseipdb(ip_str), base_delay=0.5),
        guarded_call(meta, "ipinfo", lambda: fetch_ipinfo(ip_str), base_delay=0.5),
        guarded_call(meta, "dns", lambda: resolve_ptr(ip_str), attempts=2, base_delay=0.5),
        guarded_call(meta, "virustotal", lambda: fetch_vt_ip(ip_str), base_delay=0.8),
    )

    abuse = parse_abuseipdb(abuse_raw)
    ipinfo = parse_ipinfo(ipinfo_raw)
    vt = parse_vt_ip(vt_raw)

    ptr, dns_error = ptr_result if ptr_result else (None, meta["errors"].get("dns"))
    dns = DNSData(enabled=True, reverse_dns=ptr, error=dns_error)

    risk = compute_ip_risk(abuse=abuse, ipinfo=ipinfo, dns=dns, vt=vt)

    return IPEnrichResponse(
        ioc_type="ip",
        value=ip_str,
        abuseipdb=abuse,
        ipinfo=ipinfo,
        dns=dns,
        vt=vt,
        risk=risk,
        meta=meta,
    )


async def enrich_ip_value(ip_str: str | IPv4Address | IPv6Address) -> IPEnrichResponse:
    """Enrich a single IP (cached). Raises ValueError for an invalid IP."""
    value = str(ip_address(str(ip_str).strip()))
    return await enrichment_cache.get_or_fetch("ip", value, lambda: _enrich_ip_uncached(value))


async def enrich_ips(ip_list: list[str]) -> list[IPEnrichResponse]:
    """Batch enrichment for pipeline use (concurrent, bounded)."""
    unique = list(dict.fromkeys(ip.strip() for ip in ip_list if ip and ip.strip()))
    return list(await gather_limited(unique, enrich_ip_value))
