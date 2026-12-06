import asyncio
import json
from datetime import datetime

import httpx

from app.core.config import settings
from app.schemas.correlation import CorrelationFinding, CorrelationVerdict
from app.services.alerting import alert_dispatcher, slack_alert_service, webhook_alert_service


def verdict(level="high"):
    return CorrelationVerdict(
        event_id="ev1", risk_score=70, risk_level=level, timestamp=datetime(2026, 12, 1),
        findings=[CorrelationFinding(type="ip_threat_intel", description="x", severity="high")],
    )


EVENT = {"source": "wazuh", "severity": "high", "occurred_at": datetime(2026, 12, 1),
         "iocs": {"src_ips": ["203.0.113.7"]}, "enrichment": {"ti": {"ips": {}}}}


def setup(monkeypatch, slack_status=200, webhook_status=200):
    posted = []

    def handler(request):
        posted.append((str(request.url), json.loads(request.content)))
        status = slack_status if "slack" in str(request.url) else webhook_status
        return httpx.Response(status)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(slack_alert_service, "get_http_client", lambda: client)
    monkeypatch.setattr(webhook_alert_service, "get_http_client", lambda: client)
    monkeypatch.setattr(settings, "SLACK_ALERT_WEBHOOK_URL", "https://hooks.slack.test/x")
    monkeypatch.setattr(settings, "GENERIC_ALERT_WEBHOOK_URL", "https://n8n.test/hook")
    return posted


def test_high_verdict_sends_both_channels_with_enrichment(monkeypatch):
    posted = setup(monkeypatch)
    asyncio.run(alert_dispatcher.dispatch_alerts(verdict(), EVENT))
    urls = sorted(u for u, _ in posted)
    assert urls == ["https://hooks.slack.test/x", "https://n8n.test/hook"]
    generic = next(body for u, body in posted if "n8n" in u)
    assert generic["enrichment"] == {"ti": {"ips": {}}}
    assert generic["event"]["occurred_at"] == "2026-12-01T00:00:00"


def test_failing_channel_does_not_block_other(monkeypatch):
    posted = setup(monkeypatch, slack_status=500)
    asyncio.run(alert_dispatcher.dispatch_alerts(verdict("critical"), EVENT))
    assert len(posted) == 2


def test_low_verdict_sends_nothing(monkeypatch):
    posted = setup(monkeypatch)
    asyncio.run(alert_dispatcher.dispatch_alerts(verdict("medium"), EVENT))
    assert posted == []
