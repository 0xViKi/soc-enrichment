# backend/app/services/alerting/alert_dispatcher.py
import asyncio
import logging

from app.schemas.correlation import CorrelationVerdict
from app.services.alerting.slack_alert_service import send_slack_alert
from app.services.alerting.webhook_alert_service import send_generic_webhook_alert

logger = logging.getLogger(__name__)


async def dispatch_alerts(verdict: CorrelationVerdict, event: dict) -> None:
    """
    Central place to decide *when* to alert and which channels to use.
    For now:
      - Only HIGH / CRITICAL trigger alerts.
      - Channels are sent concurrently; a failing channel never breaks the
        pipeline or the other channels.
    """
    if verdict.risk_level not in ("high", "critical"):
        logger.info(
            "Risk level %s below alert threshold; no alerts sent.", verdict.risk_level
        )
        return

    logger.info(
        "Dispatching alerts for event %s (risk_level=%s)",
        verdict.event_id,
        verdict.risk_level,
    )

    channels = {
        "slack": send_slack_alert(verdict, event),
        "generic_webhook": send_generic_webhook_alert(verdict, event),
    }
    results = await asyncio.gather(*channels.values(), return_exceptions=True)
    for name, result in zip(channels, results):
        if isinstance(result, Exception):
            logger.error("%s alert failed: %r", name, result)
