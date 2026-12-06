from typing import Any, Optional

from app.core.config import settings
from app.services.enrichment.core_service.http_client import get_http_client

BASE_URL = "https://api.abuseipdb.com/api/v2/check"


async def fetch_abuseipdb(ip: str) -> Optional[dict[str, Any]]:
    """
    Call the AbuseIPDB check endpoint.

    Returns the `data` object, or None when no API key is configured.
    Raises on network / HTTP errors so the caller can retry and record them.
    """
    api_key = settings.ABUSEIPDB_API_KEY
    if not api_key:
        return None

    resp = await get_http_client().get(
        BASE_URL,
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": "true"},
        timeout=10.0,
    )
    resp.raise_for_status()
    data = resp.json()
    return data.get("data") or data
