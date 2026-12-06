# SOC Enrichment & Automation Engine

A lightweight, modular SOC enrichment platform that automates IOC triage, phishing email analysis, and event-driven alerting. Built as a fast, extensible backend layer between SIEM alerts and analyst decision-making.

---

## Vision
Create a **minimal, intelligent SOC automation engine** that enriches IOCs at scale, prioritizes alerts with risk scoring, and accelerates phishing analysis—without becoming a full SIEM or SOAR.

---

## What’s Implemented

### ✅ IOC Enrichment Engine (core)
- IP, domain, and hash enrichment pipelines
- Multi-source intelligence (e.g., AbuseIPDB, IPInfo, DNS, VirusTotal)
- Normalized response models + unified risk scoring
- Batch enrichment support for event pipelines

### ✅ Phishing Email Analysis
- EML parsing and normalization
- Header/body/attachment extraction
- IOC extraction + enrichment
- Risk scoring and HTML report generation

### ✅ Event Ingestion & Correlation
- Ingest normalized events
- IOC enrichment + threat-intel context injection
- Correlation engine (rule-based)
- Alert dispatch hooks

---

## End Product (Planned)

### 🚧 UI + Analyst Workflow
A minimal web UI designed for rapid analyst workflows:
- **Upload EML** to generate a risk confidence report + enriched IOCs
- **IOC textbox enrichment** for quick manual triage
- **Local IOC lookup** from our internal database
- **Report generation** with risk scoring and decision context

### 🚧 Alerting & Automation
- Severity-based routing to **Slack, Discord, n8n, email**
- Structured summaries + full report attachments

### 🚧 Final polish
- Expanded TI sources (URL enrichment, URLScan, etc.)
- Refined scoring models + better error handling
- Production-ready configs

---

## Example Screenshots and HTML reports available in assets directory
<img src="assets/Report_1-BadRabbit.png" />
<img src="assets/Report_2-IP_IoC.png" />
<img src="assets/Report_3-Generic_mail.png" />
--

## Scope Boundaries
**This is not** a SIEM, SOAR, or incident management platform. The goal is a focused enrichment + triage layer that complements existing tooling.

---

## Setup & Security

1. Copy `.env.example` to `.env` and replace every `CHANGE_ME_...` value:
   - `API_KEYS`: one or more comma-separated keys (`python -c "import secrets; print(secrets.token_urlsafe(32))"`).
     Placeholder values are never accepted; with no valid key every API call returns 503.
   - `POSTGRES_PASSWORD` and `N8N_ENCRYPTION_KEY` (docker-compose refuses to start without them).
2. `docker compose up -d --build`
3. Open n8n at http://localhost:5678 and create the owner account straight away.
4. Import `n8n-workflow/SOC Ingest.json` and create two **Header Auth** credentials:
   - *SOC Backend API Key*: name `X-API-Key`, value = one of your `API_KEYS`
   - *SOC Ingest Webhook Key*: the header/key your SIEM sends to the n8n webhook

Calling the API:

```bash
curl -H "X-API-Key: $API_KEY" -H "Content-Type: application/json" \
     -d '{"ip": "8.8.8.8"}' http://localhost:8000/api/v1/enrich/ip
```

Security defaults:
- Every `/api/v1` route except `/health` requires `X-API-Key`.
- Postgres and the EML analyzer are not published on the host; n8n listens on localhost only.
- Emails are parsed by a self-hosted [eml_analyzer](https://github.com/ninoseki/eml_analyzer) container.
  An analyzer on the public internet is refused unless `EML_ANALYZER_ALLOW_EXTERNAL=true`.
- `.eml` uploads are limited to `MAX_EML_UPLOAD_MB` (default 10).
- The backend container runs as a non-root user.

Database migrations (Alembic):

```bash
cd backend
python -m app.db.migrate                                    # upgrade to latest (Docker runs this on start)
python -m app.db.migrate --check                            # exit 1 if the schema is behind
alembic revision --autogenerate -m "describe the change"    # after changing a model
```

Databases created before migrations existed are detected and adopted
automatically. For local development without Docker, `DB_AUTO_MIGRATE=true`
applies migrations when uvicorn starts.

Running tests:

```bash
cd backend && poetry install && poetry run pytest
```

Postgres integration tests run when `TEST_DATABASE_URL` is set.

---

## Tech Stack
- **FastAPI** (backend API)
- **SQLAlchemy + Alembic** (persistence, migrations)
- **Pydantic** (validation)
- **Jinja2** (email report rendering)

---

## Status
- **IOC Enrichment Engine:** ~85%
- **Phishing Email Analysis:** ~75–80%
- **Alerting & Routing Layer:** In progress

---

## License
MIT
