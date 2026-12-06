from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    APP_NAME: str = "soc-enrichment-backend"
    ENVIRONMENT: str = "local"
    # debug | info | warning | error
    LOG_LEVEL: str = "info"

    # API authentication
    # Comma-separated API keys accepted in the X-API-Key header, e.g.
    #   API_KEYS=key-for-n8n,key-for-analyst-ui
    # Generate one with:  python -c "import secrets; print(secrets.token_urlsafe(32))"
    API_KEYS: str = ""
    # Local development only: accept requests without an API key.
    AUTH_DISABLED: bool = False

    # Database
    POSTGRES_HOST: str = "db"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "soc_enrich"
    POSTGRES_USER: str = "soc_user"
    POSTGRES_PASSWORD: str = "soc_password"
    # Apply migrations at API startup (development convenience). In Docker
    # the image runs `python -m app.db.migrate` before starting the API.
    DB_AUTO_MIGRATE: bool = False

    # External APIs
    ABUSEIPDB_API_KEY: str | None = None
    IPINFO_TOKEN: str | None = None
    URLSCAN_API_KEY: str | None = None
    VIRUSTOTAL_API_KEY: str | None = None

    # EML analyzer (https://github.com/ninoseki/eml_analyzer).
    # Defaults to the self-hosted container from docker-compose.yml, so
    # uploaded emails never leave your infrastructure.
    EML_ANALYZER_URL: str = "http://eml-analyzer:8000/api/analyze/file"
    # Uploaded emails often contain internal and personal data. Sending them
    # to an analyzer on the public internet must be an explicit decision.
    EML_ANALYZER_ALLOW_EXTERNAL: bool = False
    EML_ANALYZER_TIMEOUT_SECONDS: float = 60.0
    # Maximum accepted .eml upload size.
    MAX_EML_UPLOAD_MB: int = 10

    # Enrichment
    # Cache TTL for IOC enrichment results (seconds); 0 disables the cache.
    ENRICHMENT_CACHE_TTL_SECONDS: int = 3600
    ENRICHMENT_CACHE_MAX_ENTRIES: int = 10000
    # Max IOCs enriched at the same time within one batch (event / email).
    ENRICHMENT_CONCURRENCY: int = 5

    # Alerting / Webhooks
    SLACK_ALERT_WEBHOOK_URL: str | None = None
    GENERIC_ALERT_WEBHOOK_URL: str | None = None

    @property
    def api_keys(self) -> list[str]:
        # Placeholder values copied from .env.example are never accepted.
        return [
            k.strip() for k in self.API_KEYS.split(",")
            if k.strip() and not k.strip().upper().startswith("CHANGE_ME")
        ]

    # Construct SQLAlchemy URL
    @property
    def DATABASE_URL(self) -> str:
        return (
            f"postgresql+psycopg2://{self.POSTGRES_USER}:"
            f"{self.POSTGRES_PASSWORD}@{self.POSTGRES_HOST}:"
            f"{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )


settings = Settings()
