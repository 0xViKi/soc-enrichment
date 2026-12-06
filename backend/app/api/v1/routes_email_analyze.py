from fastapi import APIRouter, File, UploadFile

from app.api.v1.email_errors import email_http_error
from app.schemas.enrich.email_enrich import EmailAnalysisResponse
from app.services.email_analyzer.email_analysis_service import analyze_email_pipeline

router = APIRouter(prefix="/email", tags=["email"])


@router.post("/analyze", response_model=EmailAnalysisResponse)
async def analyze_email(file: UploadFile = File(...)) -> EmailAnalysisResponse:
    """
    Accept an .eml file, send it to the analyzer, normalize + enrich + risk-score.
    (Thin wrapper; logic lives in analyze_email_pipeline.)
    """
    try:
        data = await analyze_email_pipeline(file)
    except Exception as e:
        raise email_http_error(e) from e

    return EmailAnalysisResponse(
        header=data.header,
        bodies=data.bodies,
        attachments=data.attachments,
        verdicts=data.verdicts,
        risk=data.risk,
        iocs=data.iocs,
        enrichment=data.enrichment,
        raw=data.raw,
    )
