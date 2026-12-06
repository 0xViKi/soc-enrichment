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
from app.services.enrichment.core_service.retry import async_retry

logger = logging.getLogger(__name__)


async def _safe_fetch_vt(hash_value: str) -> tuple[Optional[dict], Optional[str]]:
    try:
        vt = await async_retry(lambda: fetch_vt_file(hash_value), attempts=3, base_delay=0.8)
        return vt, None
    except Exception as e:
        msg = f"{type(e).__name__}: {e}"
        logger.warning("VT file lookup failed for %s: %s", hash_value, msg)
        return None, msg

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


async def enrich_hash_value(hash_value: str) -> HashEnrichResponse:
    """
    Enrich a single hash (file) and return VT + risk.
    """
    hash_value = hash_value.strip().lower()

    vt_raw, vt_err = await _safe_fetch_vt(hash_value)
    vt_data = parse_vt_file(vt_raw)

    risk = compute_hash_risk(vt=vt_data)

    meta: dict[str, Any] = {
        "errors": {}
    }

    if vt_err:
        meta["errors"]["virustotal"] = vt_err

    return HashEnrichResponse(
        ioc_type="hash",
        value=hash_value,
        vt=vt_data,
        risk=risk,
        meta=meta,
    )


async def enrich_hashes(hashes: list[str]) -> list[HashEnrichResponse]:
    """
    Batch wrapper for pipeline.
    """
    results: list[HashEnrichResponse] = []
    seen = set()
    for h in hashes:
        h_norm = h.strip().lower()
        if not h_norm or h_norm in seen:
            continue
        seen.add(h_norm)
        res = await enrich_hash_value(h_norm)
        results.append(res)
    return results
