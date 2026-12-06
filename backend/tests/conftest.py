import os

# Settings are read at import time; keep tests independent of a local .env
# and make sure no real provider is ever called.
for key in (
    "ABUSEIPDB_API_KEY",
    "IPINFO_TOKEN",
    "VIRUSTOTAL_API_KEY",
    "URLSCAN_API_KEY",
    "SLACK_ALERT_WEBHOOK_URL",
    "GENERIC_ALERT_WEBHOOK_URL",
):
    os.environ[key] = ""

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _clear_enrichment_cache():
    from app.services.enrichment.cache import enrichment_cache

    enrichment_cache.clear()
    yield
    enrichment_cache.clear()
