"""Step 4: API key auth, email upload limits, analyzer locality, removed debug route."""
import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, settings
from app.core.security import API_KEY_HEADER
from app.main import app
from app.services.email_analyzer import email_analysis_service, eml_analyzer_service
from app.services.email_analyzer.eml_analyzer_service import is_internal_url

KEY = "k3y-for-tests-0123456789abcdef"

# TestClient without a `with` block does not run the lifespan, so no DB is needed.
client = TestClient(app)


@pytest.fixture(autouse=True)
def auth_settings(monkeypatch):
    monkeypatch.setattr(settings, "API_KEYS", f"other-key-xxxxxxxxxxxxxxxxxxxx, {KEY}")
    monkeypatch.setattr(settings, "AUTH_DISABLED", False)


def enrich_hash(headers=None):
    return client.post("/api/v1/enrich/hash", json={"hash_value": "a" * 64}, headers=headers or {})


# ---------------------------------------------------------------- auth

def test_health_is_public_and_reveals_no_config():
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert "environment" not in r.json()


def test_missing_key_is_401():
    r = enrich_hash()
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"] == API_KEY_HEADER


def test_wrong_key_is_401():
    assert enrich_hash({API_KEY_HEADER: "nope"}).status_code == 401


def test_valid_key_is_accepted():
    r = enrich_hash({API_KEY_HEADER: KEY})
    assert r.status_code == 200
    assert r.json()["risk"]["severity"] == "unknown"  # no VT key in tests


@pytest.mark.parametrize("path,method", [
    ("/api/v1/enrich/ip", "post"),
    ("/api/v1/enrich/domain", "post"),
    ("/api/v1/enrich/hash", "post"),
    ("/api/v1/email/analyze", "post"),
    ("/api/v1/email/report", "post"),
    ("/api/v1/events/ingest", "post"),
    ("/api/v1/events/latest", "get"),
    ("/api/v1/events/some-id", "get"),
])
def test_every_api_route_requires_a_key(path, method):
    assert getattr(client, method)(path).status_code == 401


def test_openapi_documents_every_route_except_health_as_secured():
    for path, ops in app.openapi()["paths"].items():
        secured = all("security" in op for op in ops.values())
        assert secured == (path not in ("/", "/api/v1/health")), path


def test_no_keys_configured_fails_closed(monkeypatch):
    monkeypatch.setattr(settings, "API_KEYS", "")
    assert enrich_hash({API_KEY_HEADER: "anything"}).status_code == 503


def test_placeholder_key_from_env_example_is_never_accepted(monkeypatch):
    monkeypatch.setattr(settings, "API_KEYS", "CHANGE_ME_GENERATE_A_KEY")
    assert settings.api_keys == []
    assert enrich_hash({API_KEY_HEADER: "CHANGE_ME_GENERATE_A_KEY"}).status_code == 503


def test_auth_disabled_allows_requests(monkeypatch):
    monkeypatch.setattr(settings, "AUTH_DISABLED", True)
    assert enrich_hash().status_code == 200


def test_debug_route_removed():
    assert client.post("/api/v1/email/report/debug", headers={API_KEY_HEADER: KEY}).status_code in (404, 405)


def test_events_latest_limit_is_bounded():
    r = client.get("/api/v1/events/latest?limit=100000", headers={API_KEY_HEADER: KEY})
    assert r.status_code == 422


def test_settings_reads_eml_analyzer_url_from_env(monkeypatch):
    # The old code read a lowercase attribute and always used the default.
    monkeypatch.setenv("EML_ANALYZER_URL", "http://analyzer.internal:9000/api/analyze/file")
    assert Settings().EML_ANALYZER_URL == "http://analyzer.internal:9000/api/analyze/file"


# ---------------------------------------------------------------- email upload

@pytest.mark.parametrize("url,internal", [
    ("http://eml-analyzer:8000/api/analyze/file", True),
    ("http://localhost:8000/api/analyze/file", True),
    ("http://10.1.2.3/api", True),
    ("http://analyzer.corp.internal/api", True),
    ("https://eml-analyzer.herokuapp.com/api/analyze/file", False),
    ("https://8.8.8.8/api", False),
])
def test_is_internal_url(url, internal):
    assert is_internal_url(url) is internal


@pytest.fixture
def analyzer(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json={"eml": {"header": {"subject": "hi"}, "bodies": [], "attachments": []},
                                         "verdicts": [], "id": "x"})

    mock = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(eml_analyzer_service, "get_http_client", lambda: mock)

    async def no_enrichment(iocs):
        from app.schemas.enrich.email_enrich import EmailEnrichmentBundle
        return EmailEnrichmentBundle()

    monkeypatch.setattr(email_analysis_service, "enrich_email_iocs", no_enrichment)
    return calls


def upload(size: int, path="/api/v1/email/analyze"):
    return client.post(path, headers={API_KEY_HEADER: KEY},
                       files={"file": ("mail.eml", b"x" * size, "message/rfc822")})


def test_email_upload_goes_to_self_hosted_analyzer(analyzer):
    r = upload(1000)
    assert r.status_code == 200
    assert str(analyzer[0].url) == settings.EML_ANALYZER_URL
    assert r.json()["header"]["subject"] == "hi"


def test_email_upload_too_large_is_413(analyzer, monkeypatch):
    monkeypatch.setattr(settings, "MAX_EML_UPLOAD_MB", 1)
    r = upload(1024 * 1024 + 1)
    assert r.status_code == 413
    assert analyzer == []  # never sent


def test_external_analyzer_refused_by_default(analyzer, monkeypatch):
    monkeypatch.setattr(settings, "EML_ANALYZER_URL", "https://eml-analyzer.herokuapp.com/api/analyze/file")
    for path in ("/api/v1/email/analyze", "/api/v1/email/report"):
        r = upload(100, path)
        assert r.status_code == 503
        assert "herokuapp" not in r.text  # no internals in the error
    assert analyzer == []


def test_external_analyzer_allowed_when_opted_in(analyzer, monkeypatch):
    monkeypatch.setattr(settings, "EML_ANALYZER_URL", "https://analyzer.example.com/api/analyze/file")
    monkeypatch.setattr(settings, "EML_ANALYZER_ALLOW_EXTERNAL", True)
    assert upload(100).status_code == 200
    assert len(analyzer) == 1


def test_analyzer_failure_is_502_without_details(monkeypatch):
    def handler(request):
        return httpx.Response(500, text="Traceback: secret internal stuff")

    mock = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(eml_analyzer_service, "get_http_client", lambda: mock)
    r = upload(100)
    assert r.status_code == 502
    assert "secret" not in r.text


def test_email_report_renders(analyzer):
    r = upload(100, "/api/v1/email/report")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
