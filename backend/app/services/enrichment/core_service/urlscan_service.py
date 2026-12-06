from typing import Any, Optional

from app.core.config import settings
from app.services.enrichment.core_service.http_client import get_http_client

SEARCH_URL = "https://urlscan.io/api/v1/search/"


async def search_urlscan_domain(domain: str) -> Optional[dict[str, Any]]:
    """
    Search urlscan.io for scans of a domain (works without a key, with lower limits).

    Returns the JSON response, or None on 404.
    Raises on network / other HTTP errors so the caller can retry and record them.
    """
    headers = {"Accept": "application/json"}
    if settings.URLSCAN_API_KEY:
        headers["API-Key"] = settings.URLSCAN_API_KEY

    resp = await get_http_client().get(SEARCH_URL, headers=headers, params={"q": f"domain:{domain}"})
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    return resp.json()
