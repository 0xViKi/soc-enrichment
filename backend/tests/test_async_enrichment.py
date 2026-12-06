"""Step 3: retry semantics, provider error handling, cache, concurrency."""
import asyncio
import time

import httpx
import pytest

from app.core.config import settings
from app.schemas.enrich.email_enrich import AttachmentHashSet, EmailIOCBundle
from app.services.enrichment import cache as cache_module
from app.services.enrichment import domain_enrich_service as domain_svc
from app.services.enrichment import email_enrichment_service as email_svc
from app.services.enrichment import hash_enrich_service as hash_svc
from app.services.enrichment import ip_enrich_service as ip_svc
from app.services.enrichment.cache import EnrichmentCache, enrichment_cache, gather_limited
from app.services.enrichment.core_service import vt_service
from app.services.enrichment.core_service.retry import async_retry, guarded_call, is_retryable_exception


def http_error(status: int) -> httpx.HTTPStatusError:
    req = httpx.Request("GET", "https://example.test")
    return httpx.HTTPStatusError("err", request=req, response=httpx.Response(status, request=req))


# ---------------------------------------------------------------- retry

@pytest.mark.parametrize("exc,expected", [
    (http_error(429), True),
    (http_error(503), True),
    (http_error(401), False),
    (http_error(404), False),
    (httpx.ConnectTimeout("t"), True),
    (httpx.ConnectError("c"), True),
    (ValueError("bad"), False),
])
def test_retryable_classification(exc, expected):
    assert is_retryable_exception(exc) is expected


def test_async_retry_retries_transient_then_succeeds():
    calls = []

    async def fn():
        calls.append(1)
        if len(calls) < 3:
            raise http_error(503)
        return "ok"

    assert asyncio.run(async_retry(fn, attempts=3, base_delay=0.001)) == "ok"
    assert len(calls) == 3


def test_async_retry_does_not_retry_client_errors():
    calls = []

    async def fn():
        calls.append(1)
        raise http_error(401)

    with pytest.raises(httpx.HTTPStatusError):
        asyncio.run(async_retry(fn, attempts=3, base_delay=0.001))
    assert len(calls) == 1


def test_guarded_call_records_error_and_returns_none():
    meta = {"errors": {}}

    async def fn():
        raise http_error(401)

    assert asyncio.run(guarded_call(meta, "virustotal", fn, attempts=1)) is None
    assert meta["errors"]["virustotal"].startswith("HTTPStatusError")


# ---------------------------------------------------------------- providers

@pytest.fixture
def vt_transport(monkeypatch):
    """Route VT calls to an httpx.MockTransport with a configurable status."""
    state = {"status": 200, "calls": 0}

    def handler(request):
        state["calls"] += 1
        if state["status"] == 200:
            return httpx.Response(200, json={"data": {"id": "x", "attributes": {}}})
        return httpx.Response(state["status"], json={"error": {}})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(vt_service, "get_http_client", lambda: client)
    monkeypatch.setattr(settings, "VIRUSTOTAL_API_KEY", "dummy")
    return state


def test_vt_not_found_is_none(vt_transport):
    vt_transport["status"] = 404
    assert asyncio.run(vt_service.fetch_vt_file("a" * 64)) is None


def test_vt_quota_error_raises_instead_of_looking_like_not_found(vt_transport):
    # Previously every error returned None, so a 429 looked like "unknown hash"
    # and retry never ran.
    vt_transport["status"] = 429
    with pytest.raises(httpx.HTTPStatusError):
        asyncio.run(vt_service.fetch_vt_file("a" * 64))


def test_hash_enrichment_records_provider_error_and_skips_cache(vt_transport, monkeypatch):
    monkeypatch.setattr("app.services.enrichment.core_service.retry.random.uniform", lambda a, b: 0)
    monkeypatch.setattr("app.services.enrichment.core_service.retry.asyncio.sleep", _no_sleep)
    vt_transport["status"] = 503

    first = asyncio.run(hash_svc.enrich_hash_value("A" * 64))
    assert "virustotal" in first.meta["errors"]
    assert vt_transport["calls"] == 3  # retried

    vt_transport["status"] = 200
    second = asyncio.run(hash_svc.enrich_hash_value("a" * 64))
    assert second.meta["errors"] == {}
    assert second.meta["cached"] is False  # failure was not cached


def test_vt_without_key_returns_none(monkeypatch):
    monkeypatch.setattr(settings, "VIRUSTOTAL_API_KEY", "")
    assert asyncio.run(vt_service.fetch_vt_ip("8.8.8.8")) is None


async def _no_sleep(_):
    return None


# ---------------------------------------------------------------- cache

def _fake_ip_fetchers(monkeypatch, delay=0.0, counter=None):
    async def slow(result):
        if counter is not None:
            counter.append(1)
        await asyncio.sleep(delay)
        return result

    monkeypatch.setattr(ip_svc, "fetch_abuseipdb", lambda ip: slow({"abuseConfidenceScore": 0}))
    monkeypatch.setattr(ip_svc, "fetch_ipinfo", lambda ip: slow({"ip": ip, "org": "AS64500 Example"}))
    monkeypatch.setattr(ip_svc, "resolve_ptr", lambda ip: slow(("host.example", None)))
    monkeypatch.setattr(ip_svc, "fetch_vt_ip", lambda ip: slow({"attributes": {"last_analysis_stats": {"malicious": 0}}}))


def test_ip_providers_run_concurrently(monkeypatch):
    _fake_ip_fetchers(monkeypatch, delay=0.2)
    start = time.perf_counter()
    resp = asyncio.run(ip_svc.enrich_ip_value("8.8.8.8"))
    elapsed = time.perf_counter() - start
    assert resp.ipinfo.asn == "AS64500" and resp.dns.reverse_dns == "host.example"
    assert elapsed < 0.5  # four 0.2s providers; sequential would take 0.8s


def test_cache_hit_skips_providers_and_returns_copy(monkeypatch):
    calls = []
    _fake_ip_fetchers(monkeypatch, counter=calls)

    async def run():
        first = await ip_svc.enrich_ip_value("8.8.8.8")
        first.meta["case_id"] = "CASE-1"  # what the route does
        second = await ip_svc.enrich_ip_value(" 8.8.8.8 ")
        return first, second

    first, second = asyncio.run(run())
    assert len(calls) == 4  # providers called once
    assert first.meta["cached"] is False and second.meta["cached"] is True
    assert "case_id" not in second.meta  # mutation did not leak into the cache
    assert "enriched_at" in second.meta


def test_concurrent_requests_share_one_lookup(monkeypatch):
    calls = []
    _fake_ip_fetchers(monkeypatch, delay=0.05, counter=calls)

    async def run():
        return await asyncio.gather(*(ip_svc.enrich_ip_value("8.8.8.8") for _ in range(10)))

    results = asyncio.run(run())
    assert len(results) == 10
    assert len(calls) == 4


def test_cache_expiry_and_disable():
    c = EnrichmentCache(ttl_seconds=0.05, max_entries=10)
    calls = []

    async def fetch():
        calls.append(1)
        return ip_svc.IPEnrichResponse.model_validate(_minimal_ip("8.8.8.8"))

    async def run():
        await c.get_or_fetch("ip", "8.8.8.8", fetch)
        await c.get_or_fetch("ip", "8.8.8.8", fetch)
        await asyncio.sleep(0.08)
        await c.get_or_fetch("ip", "8.8.8.8", fetch)

    asyncio.run(run())
    assert len(calls) == 2

    disabled = EnrichmentCache(ttl_seconds=0, max_entries=10)
    calls.clear()
    asyncio.run(disabled.get_or_fetch("ip", "x", fetch))
    asyncio.run(disabled.get_or_fetch("ip", "x", fetch))
    assert len(calls) == 2


def test_cache_evicts_oldest_entry():
    c = EnrichmentCache(ttl_seconds=60, max_entries=2)

    async def run():
        for ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
            await c.get_or_fetch("ip", ip, _fetch_for(ip))

    asyncio.run(run())
    assert set(k[1] for k in c._entries) == {"8.8.8.8", "9.9.9.9"}


def _fetch_for(ip):
    async def fetch():
        return ip_svc.IPEnrichResponse.model_validate(_minimal_ip(ip))
    return fetch


def _minimal_ip(ip):
    return {
        "value": ip, "abuseipdb": {}, "ipinfo": {}, "dns": {}, "vt": {},
        "risk": {"score": 0, "severity": "low", "factors": []}, "meta": {"errors": {}},
    }


def test_gather_limited_respects_limit():
    running = 0
    peak = 0

    async def worker(_):
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0.01)
        running -= 1
        return _

    out = asyncio.run(gather_limited(range(20), worker, limit=3))
    assert out == list(range(20))
    assert peak == 3


# ---------------------------------------------------------------- email IOCs

def test_email_enrichment_calls_services_in_process(monkeypatch):
    seen = []

    async def fake_hash(h):
        seen.append(("hash", h))
        return hash_svc.HashEnrichResponse.model_validate({
            "value": h, "vt": {}, "risk": {"score": 91, "severity": "critical", "factors": []}, "meta": {},
        })

    async def fake_domain(d):
        seen.append(("domain", d))
        raise RuntimeError("whois exploded")

    async def fake_ip(ip):
        seen.append(("ip", ip))
        return ip_svc.IPEnrichResponse.model_validate(_minimal_ip(ip))

    monkeypatch.setattr(email_svc, "enrich_hash_value", fake_hash)
    monkeypatch.setattr(email_svc, "enrich_domain_value", fake_domain)
    monkeypatch.setattr(email_svc, "enrich_ip_value", fake_ip)

    iocs = EmailIOCBundle(
        attachment_hashes=[AttachmentHashSet(sha256="AB" * 32), AttachmentHashSet(sha256="ab" * 32), AttachmentHashSet()],
        sender_domain="Evil.Example",
        received_domains=["evil.example.", "mx.example"],
        received_ips=["203.0.113.7", "not-an-ip", "203.0.113.7"],
    )
    bundle = asyncio.run(email_svc.enrich_email_iocs(iocs))

    assert sorted(seen) == [
        ("domain", "evil.example"), ("domain", "mx.example"),
        ("hash", "ab" * 32), ("ip", "203.0.113.7"),
    ]
    assert bundle.attachments[0].enrichment["risk"]["score"] == 91
    assert bundle.attachments[1].enrichment["risk"]["score"] == 91
    assert bundle.attachments[2].enrichment is None
    assert all(d.enrichment["failed"] is True for d in bundle.domains)
    assert bundle.ips[0].enrichment["value"] == "203.0.113.7"


def test_domain_enrichment_survives_provider_failures(monkeypatch):
    async def boom(*_):
        raise httpx.ConnectError("down")

    async def whois(_):
        raise RuntimeError("whois down")

    async def dns(_):
        return {"a_records": ["203.0.113.8"], "mx_records": [], "txt_records": [], "errors": {}}

    monkeypatch.setattr("app.services.enrichment.core_service.retry.asyncio.sleep", _no_sleep)
    monkeypatch.setattr(domain_svc, "normalize_whois_async", whois)
    monkeypatch.setattr(domain_svc, "resolve_dns_records", dns)
    monkeypatch.setattr(domain_svc, "search_urlscan_domain", boom)
    monkeypatch.setattr(domain_svc, "fetch_vt_domain", boom)

    resp = asyncio.run(domain_svc.enrich_domain_value("Example.COM."))
    assert resp.value == "example.com"
    assert set(resp.meta["errors"]) == {"whois", "urlscan", "virustotal"}
    assert resp.whois.enabled is False and resp.dns.a_records == ["203.0.113.8"]
    assert resp.risk.confidence == "low"
    assert enrichment_cache._entries == {}  # errors -> not cached


def test_cache_module_reads_settings():
    assert cache_module.enrichment_cache.ttl_seconds == settings.ENRICHMENT_CACHE_TTL_SECONDS
