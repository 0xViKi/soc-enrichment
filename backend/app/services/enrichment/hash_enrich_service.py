# backend/app/services/enrichment/hash_enrich_service.py
from typing import Optional, Any
import logging

from app.schemas.enrich.hash_enrich import (
    HashEnrichResponse,
    VTData,
    VTRawStats,
)
from app.services.enrichment.core_service.vt_service import fetch_vt_file
from app.services.risk_scoring.hash_risk import compute_hash_risk
from app.services.enrichment.core_service.retry import guarded_call
from app.services.enrichment.cache import enrichment_cache, gather_limited

logger = logging.getLogger(__name__)


def parse_vt_file(raw: Optional[dict]) -> VTData:
    """Normalize a VT v3 /files/{hash} `data` object."""
    if not raw:
        return VTData(enabled=False)

    attr = raw.get("attributes", {}) or {}
    stats = attr.get("last_analysis_stats", {}) or {}
    vt_stats = VTRawStats(
        harmless=stats.get("harmless", 0),
        malicious=stats.get("malicious", 0),
        suspicious=stats.get("suspicious", 0),
        undetected=stats.get("undetected", 0),
        timeout=stats.get("timeout", 0),
    )
    total = (
        vt_stats.harmless + vt_stats.malicious + vt_stats.suspicious
        + vt_stats.undetected + vt_stats.timeout
    )
    det_ratio = (vt_stats.malicious + vt_stats.suspicious) / total if total else 0.0

    ptc = attr.get("popular_threat_classification") or {}
    sigma = attr.get("sigma_analysis_stats")

    return VTData(
        enabled=True,
        sha256=attr.get("sha256"),
        md5=attr.get("md5"),
        sha1=attr.get("sha1"),
        type_description=attr.get("type_description"),
        type_tag=attr.get("type_tag"),
        tags=attr.get("tags", []) or [],
        size=attr.get("size"),
        names=attr.get("names", []) or [],
        last_analysis_stats=vt_stats,
        last_analysis_date=(
            str(attr["last_analysis_date"]) if attr.get("last_analysis_date") else None
        ),
        first_submission_date=(
            str(attr["first_submission_date"]) if attr.get("first_submission_date") else None
        ),
        reputation=attr.get("reputation"),
        threat_label=ptc.get("suggested_threat_label"),
        crowdsourced_yara_count=len(attr.get("crowdsourced_yara_results") or []),
        sigma_analysis_stats=sigma if isinstance(sigma, dict) else None,
        raw=raw,
        detection_ratio=det_ratio,
        detection_percentage=det_ratio * 100.0,
    )


async def _enrich_hash_uncached(hash_value: str) -> HashEnrichResponse:
    meta: dict[str, Any] = {"errors": {}}
    vt_raw = await guarded_call(meta, "virustotal", lambda: fetch_vt_file(hash_value), base_delay=0.8)
    vt_data = parse_vt_file(vt_raw)

    return HashEnrichResponse(
        ioc_type="hash",
        value=hash_value,
        vt=vt_data,
        risk=compute_hash_risk(vt=vt_data),
        meta=meta,
    )


async def enrich_hash_value(hash_value: str) -> HashEnrichResponse:
    """Enrich a single file hash (cached) and return VT data + risk."""
    value = hash_value.strip().lower()
    return await enrichment_cache.get_or_fetch("hash", value, lambda: _enrich_hash_uncached(value))


async def enrich_hashes(hashes: list[str]) -> list[HashEnrichResponse]:
    """Batch enrichment for pipeline use (concurrent, bounded, de-duplicated)."""
    unique = list(dict.fromkeys(h.strip().lower() for h in hashes if h and h.strip()))
    return list(await gather_limited(unique, enrich_hash_value))
