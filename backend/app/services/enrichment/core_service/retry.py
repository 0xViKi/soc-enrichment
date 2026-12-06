# backend/app/services/enrichment/core_service/retry.py
from __future__ import annotations

import asyncio
import random
from typing import Awaitable, Callable, Optional, TypeVar

import dns.exception
import dns.resolver
import httpx

T = TypeVar("T")

RETRYABLE_STATUS = {429, 500, 502, 503, 504}


def is_retryable_exception(e: BaseException) -> bool:
    """
    Retry transient failures only: network errors, timeouts, HTTP 429/5xx and
    DNS timeouts. Client errors (401 bad key, 400 bad input) are not retried.
    """
    if isinstance(e, httpx.HTTPStatusError):
        return e.response.status_code in RETRYABLE_STATUS
    if isinstance(e, (httpx.TransportError, asyncio.TimeoutError, dns.exception.Timeout,
                      dns.resolver.NoNameservers)):
        return True
    return False


async def async_retry(
    fn: Callable[[], Awaitable[T]],
    *,
    attempts: int = 3,
    base_delay: float = 0.6,
    max_delay: float = 4.0,
    jitter: float = 0.25,
    retry_if: Callable[[BaseException], bool] = is_retryable_exception,
) -> T:
    last_exc: Optional[BaseException] = None

    for i in range(attempts):
        try:
            return await fn()
        except Exception as e:
            last_exc = e
            if i == attempts - 1 or not retry_if(e):
                raise

            # Honour Retry-After on 429 when the provider sends it.
            delay = min(max_delay, base_delay * (2 ** i))
            if isinstance(e, httpx.HTTPStatusError):
                retry_after = e.response.headers.get("Retry-After")
                if retry_after and retry_after.isdigit():
                    delay = min(max_delay, float(retry_after))
            delay = delay * (1.0 + random.uniform(-jitter, jitter))
            await asyncio.sleep(max(0.0, delay))

    raise last_exc or RuntimeError("async_retry failed without exception")


async def guarded_call(
    meta: dict,
    source: str,
    fn: Callable[[], Awaitable[T]],
    *,
    attempts: int = 3,
    base_delay: float = 0.6,
) -> Optional[T]:
    """
    Run a provider call with retry. On final failure, record the error in
    meta["errors"][source] and return None, so one failing provider never
    fails the whole enrichment (and the result is not cached).
    """
    try:
        return await async_retry(fn, attempts=attempts, base_delay=base_delay)
    except Exception as e:
        meta.setdefault("errors", {})[source] = f"{type(e).__name__}: {e}"
        return None
