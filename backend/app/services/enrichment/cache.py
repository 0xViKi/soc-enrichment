# backend/app/services/enrichment/cache.py
"""
In-process TTL cache for IOC enrichment results.

- Keyed by (ioc_type, normalized value).
- Only results without provider errors are cached, so a transient failure
  (timeout, 429 quota) is retried on the next request instead of being
  remembered for an hour.
- Concurrent requests for the same IOC share one in-flight lookup.
- Callers always get a deep copy, so mutating a response (e.g. setting
  meta["case_id"]) never changes the cached value.

The cache is per process. With several uvicorn workers each has its own;
a shared store (Redis / Postgres) can replace this behind the same API.
"""
from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Awaitable, Callable, Dict, Optional, Tuple, TypeVar

from pydantic import BaseModel

from app.core.config import settings

T = TypeVar("T", bound=BaseModel)
Key = Tuple[str, str]


def _has_errors(result: BaseModel) -> bool:
    meta = getattr(result, "meta", None) or {}
    return bool(meta.get("errors"))


class EnrichmentCache:
    def __init__(self, ttl_seconds: float, max_entries: int) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._entries: "OrderedDict[Key, Tuple[float, BaseModel]]" = OrderedDict()
        self._inflight: Dict[Key, asyncio.Future] = {}
        self.hits = 0
        self.misses = 0

    @property
    def enabled(self) -> bool:
        return self.ttl_seconds > 0 and self.max_entries > 0

    def clear(self) -> None:
        self._entries.clear()
        self._inflight.clear()
        self.hits = 0
        self.misses = 0

    def _get(self, key: Key) -> Optional[BaseModel]:
        item = self._entries.get(key)
        if item is None:
            return None
        expires_at, value = item
        if expires_at < time.monotonic():
            del self._entries[key]
            return None
        self._entries.move_to_end(key)
        return value

    def _put(self, key: Key, value: BaseModel) -> None:
        self._entries[key] = (time.monotonic() + self.ttl_seconds, value)
        self._entries.move_to_end(key)
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)

    @staticmethod
    def _copy(value: T, cached: bool) -> T:
        out = value.model_copy(deep=True)
        meta = getattr(out, "meta", None)
        if isinstance(meta, dict):
            meta["cached"] = cached
        return out

    async def get_or_fetch(self, ioc_type: str, value: str, fetch: Callable[[], Awaitable[T]]) -> T:
        if not self.enabled:
            return await fetch()

        key = (ioc_type, value)
        hit = self._get(key)
        if hit is not None:
            self.hits += 1
            return self._copy(hit, cached=True)

        pending = self._inflight.get(key)
        if pending is not None:
            result = await asyncio.shield(pending)
            return self._copy(result, cached=True)

        self.misses += 1
        future: asyncio.Future = asyncio.get_running_loop().create_future()
        self._inflight[key] = future
        try:
            result = await fetch()
        except BaseException as e:
            future.set_exception(e)
            # Mark retrieved so an unawaited failure does not log a warning.
            future.exception()
            raise
        else:
            meta = getattr(result, "meta", None)
            if isinstance(meta, dict):
                meta.setdefault("enriched_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
            if not _has_errors(result):
                self._put(key, result.model_copy(deep=True))
            future.set_result(result)
            return self._copy(result, cached=False)
        finally:
            self._inflight.pop(key, None)


enrichment_cache = EnrichmentCache(
    ttl_seconds=settings.ENRICHMENT_CACHE_TTL_SECONDS,
    max_entries=settings.ENRICHMENT_CACHE_MAX_ENTRIES,
)


async def gather_limited(items, worker, limit: Optional[int] = None):
    """Run `worker(item)` for every item concurrently, at most `limit` at a time."""
    sem = asyncio.Semaphore(limit or settings.ENRICHMENT_CONCURRENCY)

    async def run(item):
        async with sem:
            return await worker(item)

    return await asyncio.gather(*(run(i) for i in items))
