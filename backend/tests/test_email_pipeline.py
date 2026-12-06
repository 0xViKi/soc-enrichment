import asyncio

from app.schemas.enrich.email_enrich import EmailEnrichmentBundle, EnrichedAttachment, AttachmentHashSet
from app.services.email_analyzer import email_analysis_service as svc

ANALYZER_RESPONSE = {
    "eml": {
        "header": {"subject": "Invoice", "from": "billing@example.com"},
        "bodies": [],
        "attachments": [{
            "filename": "invoice.pdf.exe",
            "extension": "exe",
            "hash": {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64},
        }],
    },
    "verdicts": [],
}


def test_ioc_enrichment_feeds_email_risk(monkeypatch):
    async def fake_analyzer(_file):
        return ANALYZER_RESPONSE

    async def fake_enrich(iocs):
        return EmailEnrichmentBundle(
            attachments=[EnrichedAttachment(
                hash_value="c" * 64,
                hashes=AttachmentHashSet(sha256="c" * 64),
                enrichment={"risk": {"score": 95, "severity": "critical"}},
            )],
            domains=[],
            ips=[],
        )

    monkeypatch.setattr(svc, "analyze_eml_file", fake_analyzer)
    monkeypatch.setattr(svc, "enrich_email_iocs", fake_enrich)

    data = asyncio.run(svc.analyze_email_pipeline(file=None))

    # Previously enrichment was never passed to compute_email_risk, so a
    # known-malicious attachment hash did not affect the email score at all.
    assert any("Attachment hash risk 95/100" in r for r in data.risk.reasons)
    assert data.risk.score >= 80
