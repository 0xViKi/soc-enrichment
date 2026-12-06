"""
DNS lookups using dnspython's asyncio resolver, so lookups never block the
event loop.
"""
import asyncio
from typing import Any, Optional

import dns.asyncresolver
import dns.resolver
import dns.reversename

DNS_LIFETIME_SECONDS = 5.0


def _resolver() -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = DNS_LIFETIME_SECONDS
    return resolver


async def resolve_ptr(ip: str) -> tuple[Optional[str], Optional[str]]:
    """
    Reverse (PTR) lookup for an IP address.
    Returns (hostname or None, None). No PTR record (NXDOMAIN / no answer) is
    not an error; timeouts and resolver failures raise, so the caller can
    retry, record the error and skip caching.
    """
    try:
        answers = await _resolver().resolve(dns.reversename.from_address(ip), "PTR")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None, None
    for rdata in answers:
        return str(rdata.target).rstrip("."), None
    return None, None


async def _resolve(resolver: dns.asyncresolver.Resolver, domain: str, rtype: str) -> list[Any]:
    return list(await resolver.resolve(domain, rtype))


async def resolve_dns_records(domain: str) -> dict:
    """
    Resolve A, MX and TXT records for a domain concurrently.
    Returns a dict with lists + per-record-type error strings.
    """
    resolver = _resolver()
    result: dict = {
        "a_records": [],
        "mx_records": [],
        "txt_records": [],
        "errors": {},
    }

    a, mx, txt = await asyncio.gather(
        _resolve(resolver, domain, "A"),
        _resolve(resolver, domain, "MX"),
        _resolve(resolver, domain, "TXT"),
        return_exceptions=True,
    )

    if isinstance(a, BaseException):
        result["errors"]["A"] = str(a)
    else:
        result["a_records"] = [str(r.address) for r in a]

    if isinstance(mx, BaseException):
        result["errors"]["MX"] = str(mx)
    else:
        result["mx_records"] = [str(r.exchange).rstrip(".") for r in mx]

    if isinstance(txt, BaseException):
        result["errors"]["TXT"] = str(txt)
    else:
        # r.strings is a tuple of bytes
        result["txt_records"] = [
            "".join(p.decode("utf-8", errors="ignore") for p in r.strings) for r in txt
        ]

    return result
