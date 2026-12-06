"""
Enrich the IOCs extracted from an email (attachment hashes, sender /
received domains, received IPs).

Calls the enrichment services in-process. Previously this POSTed to this
same API over HTTP (INTERNAL_API_BASE_URL), which added a network hop and
JSON round-trip and could time out while the server waited on itself.
"""
from __future__ import annotations

import logging
from ipaddress import ip_address
from typing import Any, Awaitable, Callable, Dict, List

from app.schemas.enrich.email_enrich import (
    AttachmentHashSet,
    EmailEnrichmentBundle,
    EmailIOCBundle,
    EnrichedAttachment,
    EnrichedDomain,
    EnrichedIP,
)
from app.services.enrichment.cache import gather_limited
from app.services.enrichment.domain_enrich_service import enrich_domain_value, normalize_domain
from app.services.enrichment.hash_enrich_service import enrich_hash_value
from app.services.enrichment.ip_enrich_service import enrich_ip_value

logger = logging.getLogger(__name__)


def is_valid_ip(value: str) -> bool:
    if not value:
        return False
    try:
        ip_address(value.strip())
        return True
    except ValueError:
        return False


def _choose_hash(h: AttachmentHashSet) -> str | None:
    """Best hash for enrichment: sha256, then sha1, then md5."""
    return h.sha256 or h.sha1 or h.md5 or None


async def _enrich_as_dict(
    kind: str, value: str, fn: Callable[[str], Awaitable[Any]]
) -> Dict[str, Any]:
    """
    Run one enrichment and return it as a JSON-shaped dict (the shape the
    report template and email risk scoring read). Failures become a
    {"failed": True, ...} dict so one bad IOC never fails the whole email.
    """
    try:
        result = await fn(value)
        return result.model_dump(mode="json")
    except Exception as e:
        logger.warning("Email IOC enrichment failed for %s %s: %s", kind, value, e)
        return {
            "failed": True,
            "stage": "enrich",
            "ioc_type": kind,
            "value": value,
            "error_type": type(e).__name__,
            "error": str(e),
        }


async def enrich_email_iocs(iocs: EmailIOCBundle) -> EmailEnrichmentBundle:
    """Enrich hash / domain / IP IOCs from an email, concurrently and de-duplicated."""

    domain_set: set[str] = set()
    for d in [iocs.sender_domain, *iocs.received_domains]:
        if d and d.strip():
            domain_set.add(normalize_domain(d))

    ip_set = {ip.strip() for ip in iocs.received_ips if ip and is_valid_ip(ip.strip())}

    hash_set: set[str] = set()
    for h in iocs.attachment_hashes:
        chosen = _choose_hash(h)
        if chosen:
            hash_set.add(chosen.strip().lower())

    jobs: List[tuple[str, str, Callable[[str], Awaitable[Any]]]] = (
        [("hash", h, enrich_hash_value) for h in sorted(hash_set)]
        + [("domain", d, enrich_domain_value) for d in sorted(domain_set)]
        + [("ip", ip, enrich_ip_value) for ip in sorted(ip_set)]
    )

    outputs = await gather_limited(jobs, lambda job: _enrich_as_dict(*job))
    results: Dict[str, Dict[str, Any]] = {
        f"{kind}:{value}": out for (kind, value, _), out in zip(jobs, outputs)
    }

    attachments: List[EnrichedAttachment] = []
    for h in iocs.attachment_hashes:
        chosen = _choose_hash(h)
        if not chosen:
            attachments.append(EnrichedAttachment(hash_value="", hashes=h, enrichment=None))
            continue
        attachments.append(EnrichedAttachment(
            hash_value=chosen,
            hashes=h,
            enrichment=results.get(f"hash:{chosen.strip().lower()}"),
        ))

    return EmailEnrichmentBundle(
        attachments=attachments,
        domains=[EnrichedDomain(domain=d, enrichment=results.get(f"domain:{d}")) for d in sorted(domain_set)],
        ips=[EnrichedIP(ip=ip, enrichment=results.get(f"ip:{ip}")) for ip in sorted(ip_set)],
    )
