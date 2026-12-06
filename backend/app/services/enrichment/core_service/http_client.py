# backend/app/services/enrichment/core_service/http_client.py
"""
One shared httpx.AsyncClient for all outbound provider calls (connection
pooling, keep-alive), instead of a new client per lookup.

The client is bound to the event loop it was created on; if called from a
different loop (tests, scripts using asyncio.run) a fresh one is created.
Closed on application shutdown via close_http_client().
"""
from __future__ import annotations

import asyncio
from typing import Optional

import httpx

_client: Optional[httpx.AsyncClient] = None
_client_loop: Optional[asyncio.AbstractEventLoop] = None

DEFAULT_TIMEOUT = httpx.Timeout(15.0, connect=5.0)
DEFAULT_LIMITS = httpx.Limits(max_connections=50, max_keepalive_connections=20)


def get_http_client() -> httpx.AsyncClient:
    global _client, _client_loop
    loop = asyncio.get_running_loop()
    if _client is None or _client.is_closed or _client_loop is not loop:
        _client = httpx.AsyncClient(timeout=DEFAULT_TIMEOUT, limits=DEFAULT_LIMITS)
        _client_loop = loop
    return _client


async def close_http_client() -> None:
    global _client, _client_loop
    if _client is not None and not _client.is_closed:
        await _client.aclose()
    _client = None
    _client_loop = None
