import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI

from app.api.v1.routes_health import router as health_router
from app.api.v1.routes_enrich_ip import router as ip_router
from app.api.v1.routes_enrich_domain import router as domain_router
from app.api.v1.routes_enrich_hash import router as hash_router
from app.api.v1.routes_email_analyze import router as email_router
from app.api.v1.routes_email_report import router as email_report_router
from app.api.v1.routes_events import router as events_router

from app.core.config import settings
from app.core.security import log_auth_configuration, require_api_key
from app.db.init_db import init_db
from app.services.email_analyzer.eml_analyzer_service import log_analyzer_configuration
from app.services.enrichment.core_service.http_client import close_http_client

logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    log_auth_configuration()
    log_analyzer_configuration()
    # Create DB tables if they don't exist (dev only)
    init_db()
    yield
    # Close the shared outbound HTTP client (provider APIs, webhooks).
    await close_http_client()


app = FastAPI(
    title="SoC Enrichment Platform",
    version="0.1.0",
    description="Backend API for IOC enrichment, phishing analysis, and SOC automation.",
    lifespan=lifespan,
)


@app.get("/", tags=["root"])
async def root() -> dict:
    return {"status": "ok", "service": settings.APP_NAME}


# API v1. Health stays public (container / load-balancer checks);
# everything else requires an X-API-Key header.
app.include_router(health_router, prefix="/api/v1")

protected = [Depends(require_api_key)]
for router in (ip_router, domain_router, hash_router, email_router, email_report_router, events_router):
    app.include_router(router, prefix="/api/v1", dependencies=protected)
