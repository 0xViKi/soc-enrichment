from fastapi import APIRouter

from app.core.config import settings

router = APIRouter()


@router.get("/health", tags=["health"])
async def health_check() -> dict:
    """
    Simple liveness check. Public, so it deliberately returns no
    configuration details.
    """
    return {"status": "ok", "service": settings.APP_NAME}
