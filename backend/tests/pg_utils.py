"""Helpers for tests that need a real Postgres (TEST_DATABASE_URL)."""
import os

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

DB_URL = os.environ.get("TEST_DATABASE_URL")


def fresh_engine() -> Engine:
    """Engine on an empty public schema (drops everything, incl. alembic_version)."""
    engine = create_engine(DB_URL)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    return engine
