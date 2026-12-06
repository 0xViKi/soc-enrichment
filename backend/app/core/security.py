# backend/app/core/security.py
"""
API key authentication.

Every /api/v1 route except /health requires an X-API-Key header matching
one of settings.API_KEYS. Keys are compared in constant time.

If no keys are configured, requests are refused (fail closed) unless
AUTH_DISABLED=true is set explicitly for local development.
"""
import hmac
import logging

from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader

from app.core.config import settings

logger = logging.getLogger(__name__)

API_KEY_HEADER = "X-API-Key"
_api_key_header = APIKeyHeader(name=API_KEY_HEADER, auto_error=False)


def _matches_any(candidate: str, keys: list[str]) -> bool:
    # Check every key (no early exit) so timing does not reveal which matched.
    matched = False
    for key in keys:
        if hmac.compare_digest(candidate.encode(), key.encode()):
            matched = True
    return matched


async def require_api_key(api_key: str | None = Security(_api_key_header)) -> None:
    if settings.AUTH_DISABLED:
        return

    keys = settings.api_keys
    if not keys:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured (set API_KEYS).",
        )

    if not api_key or not _matches_any(api_key, keys):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid API key.",
            headers={"WWW-Authenticate": API_KEY_HEADER},
        )


def log_auth_configuration() -> None:
    if settings.AUTH_DISABLED:
        logger.warning("AUTH_DISABLED=true: API endpoints accept unauthenticated requests. Local development only.")
    elif not settings.api_keys:
        logger.error("No API_KEYS configured: all protected endpoints will return 503 until one is set.")
    else:
        weak = [k for k in settings.api_keys if len(k) < 24]
        if weak:
            logger.warning("%d API key(s) are shorter than 24 characters.", len(weak))
