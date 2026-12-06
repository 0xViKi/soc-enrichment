from typing import Any, Optional

from app.core.config import settings
from app.services.enrichment.core_service.http_client import get_http_client

BASE_URL = "https://www.virustotal.com/api/v3"


async def _vt_get(path: str) -> Optional[dict[str, Any]]:
    """
    GET a VT v3 object and return its `data` object.

    Returns None when no API key is configured or VT has no record (404).
    Raises on network / other HTTP errors (incl. 429 quota) so the caller can
    retry and record them, instead of treating them as "not found".
    """
    api_key = settings.VIRUSTOTAL_API_KEY
    if not api_key:
        return None

    resp = await get_http_client().get(
        f"{BASE_URL}/{path}",
        headers={"x-apikey": api_key, "Accept": "application/json"},
    )
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    return resp.json().get("data")


async def fetch_vt_file(hash_value: str) -> Optional[dict[str, Any]]:
    """Look up a file by hash (md5/sha1/sha256)."""
    return await _vt_get(f"files/{hash_value}")


async def fetch_vt_ip(ip: str) -> Optional[dict[str, Any]]:
    """Look up an IP address."""
    return await _vt_get(f"ip_addresses/{ip}")


async def fetch_vt_domain(domain: str) -> Optional[dict[str, Any]]:
    """Look up a domain (bare domain, no scheme)."""
    return await _vt_get(f"domains/{domain.strip().lower()}")


def vt_categories(attr: dict[str, Any]) -> list[str]:
    """
    VT returns `categories` as {vendor_name: category}. The *values* are the
    categories; the keys are only the vendors that supplied them.
    """
    cats = attr.get("categories")
    if isinstance(cats, dict):
        values = [str(v).strip().lower() for v in cats.values() if v]
    elif isinstance(cats, list):
        values = [str(v).strip().lower() for v in cats if v]
    else:
        values = []
    return list(dict.fromkeys(values))  # dedupe, keep order
