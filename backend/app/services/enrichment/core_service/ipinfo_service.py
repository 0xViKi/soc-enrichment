from typing import Any, Optional

from app.core.config import settings
from app.services.enrichment.core_service.http_client import get_http_client

BASE_URL = "https://ipinfo.io"


async def fetch_ipinfo(ip: str) -> Optional[dict[str, Any]]:
    """
    Call ipinfo.io /{ip}.

    Returns the JSON object, or None when no token is configured.
    Raises on network / HTTP errors so the caller can retry and record them.
    """
    token = settings.IPINFO_TOKEN
    if not token:
        return None

    resp = await get_http_client().get(f"{BASE_URL}/{ip}", params={"token": token}, timeout=10.0)
    resp.raise_for_status()
    return resp.json()
