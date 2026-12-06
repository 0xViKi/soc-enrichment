# backend/app/db/init_db.py

from sqlalchemy import text

from app.db.session import engine
from app.db.base_class import Base

# Import models so they are registered with Base.metadata
from app import models  # noqa: F401


# Columns added after the first release. create_all() only creates missing
# tables, never missing columns, so existing databases need these explicitly.
# TODO: replace with Alembic migrations.
_ADDED_COLUMNS = [
    "ALTER TABLE events ADD COLUMN IF NOT EXISTS enrichment JSONB",
]


def init_db() -> None:
    """
    Create all tables (development only).
    In production, replace this with Alembic migrations.
    """
    Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        for stmt in _ADDED_COLUMNS:
            conn.execute(text(stmt))
