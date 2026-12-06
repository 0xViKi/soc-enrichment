from fastapi import APIRouter, File, Request, UploadFile
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.api.v1.email_errors import email_http_error
from app.services.email_analyzer.email_report_service import build_email_report

router = APIRouter(prefix="/email", tags=["email-report"])
templates = Jinja2Templates(directory="app/reports/templates")


@router.post("/report", response_class=HTMLResponse)
async def email_report(request: Request, file: UploadFile = File(...)) -> HTMLResponse:
    """
    Thin wrapper: pipeline + context building is in build_email_report().
    """
    try:
        report = await build_email_report(file)
    except Exception as e:
        raise email_http_error(e) from e

    return templates.TemplateResponse(request, report.template_name, report.context)
