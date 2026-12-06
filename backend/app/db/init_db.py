# backend/app/db/init_db.py

from sqlalchemy import text

from app.db.session import engine
from app.db.base_class import Base

# Import models so they are registered with Base.metadata
from app import models  # noqa: F401


# Columns / indexes added after the first release. create_all() only creates missing
# tables, never missing columns, so existing databases need these explicitly.
# TODO: replace with Alembic migrations.
_SCHEMA_UPDATES = [
    "ALTER TABLE events ADD COLUMN IF NOT EXISTS enrichment JSONB",
    "CREATE INDEX IF NOT EXISTS ix_events_iocs_gin ON events USING gin (iocs)",
]


def init_db() -> None:
    """
    Create all tables (development only).
    In production, replace this with Alembic migrations.
    """
    Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        for stmt in _SCHEMA_UPDATES:
            conn.execute(text(stmt))
