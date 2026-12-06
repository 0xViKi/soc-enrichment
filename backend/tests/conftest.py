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
