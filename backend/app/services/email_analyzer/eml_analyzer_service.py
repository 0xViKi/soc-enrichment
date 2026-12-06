"""
Client for the EML analyzer (https://github.com/ninoseki/eml_analyzer).

By default this talks to the self-hosted analyzer container. An analyzer on
the public internet is refused unless EML_ANALYZER_ALLOW_EXTERNAL=true,
because uploaded emails routinely contain internal and personal data.
"""
import ipaddress
import logging
from typing import Any, Dict
from urllib.parse import urlparse

from fastapi import UploadFile

from app.core.config import settings
from app.services.enrichment.core_service.http_client import get_http_client

logger = logging.getLogger(__name__)

_READ_CHUNK = 64 * 1024


class EmlUploadTooLarge(Exception):
    pass


class EmlAnalyzerNotAllowed(Exception):
    pass


def is_internal_url(url: str) -> bool:
    """
    True for analyzers on this machine or private network: localhost,
    single-label hosts (docker service names such as "eml-analyzer"),
    *.internal / *.local / *.lan names and private / loopback IPs.
    """
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return False
    if host == "localhost" or "." not in host:
        return True
    if host.endswith((".internal", ".local", ".lan", ".localhost")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback


def check_analyzer_url(url: str) -> None:
    if not is_internal_url(url) and not settings.EML_ANALYZER_ALLOW_EXTERNAL:
        raise EmlAnalyzerNotAllowed(
            "EML_ANALYZER_URL points to an external host; uploaded emails would leave "
            "your network. Use the self-hosted analyzer or set EML_ANALYZER_ALLOW_EXTERNAL=true."
        )


def log_analyzer_configuration() -> None:
    url = settings.EML_ANALYZER_URL
    if is_internal_url(url):
        return
    if settings.EML_ANALYZER_ALLOW_EXTERNAL:
        logger.warning("EML analyzer is external (%s): uploaded emails are sent to a third party.", url)
    else:
        logger.error("EML_ANALYZER_URL is external (%s) and will be refused; email analysis is disabled.", url)


async def read_upload_limited(file: UploadFile, max_bytes: int) -> bytes:
    """Read an upload in chunks, stopping as soon as it exceeds max_bytes."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(_READ_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise EmlUploadTooLarge(f"Upload exceeds {max_bytes // (1024 * 1024)} MB limit")
        chunks.append(chunk)
    return b"".join(chunks)


async def analyze_eml_file(file: UploadFile) -> Dict[str, Any]:
    """Send the uploaded EML file to the analyzer and return its raw JSON."""
    url = settings.EML_ANALYZER_URL
    check_analyzer_url(url)

    content = await read_upload_limited(file, settings.MAX_EML_UPLOAD_MB * 1024 * 1024)
    files = {
        "file": (
            file.filename or "email.eml",
            content,
            file.content_type or "message/rfc822",
        )
    }
    resp = await get_http_client().post(url, files=files, timeout=settings.EML_ANALYZER_TIMEOUT_SECONDS)
    resp.raise_for_status()
    return resp.json()
