"""Map email-analysis failures to HTTP errors without leaking internals."""
import logging

import httpx
from fastapi import HTTPException, status

from app.services.email_analyzer.eml_analyzer_service import EmlAnalyzerNotAllowed, EmlUploadTooLarge

logger = logging.getLogger(__name__)


def email_http_error(e: Exception) -> HTTPException:
    if isinstance(e, EmlUploadTooLarge):
        return HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail=str(e))
    if isinstance(e, EmlAnalyzerNotAllowed):
        logger.error("Email analysis refused: %s", e)
        return HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                             detail="Email analyzer is not configured for local analysis.")
    if isinstance(e, httpx.HTTPError):
        logger.warning("EML analyzer request failed: %r", e)
        return HTTPException(status.HTTP_502_BAD_GATEWAY, detail="EML analyzer is unavailable or failed.")
    logger.exception("Email analysis failed")
    return HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Email analysis failed.")
