# backend/app/db/migrate.py
"""
Database migrations (Alembic).

    python -m app.db.migrate            # upgrade to the latest revision
    python -m app.db.migrate --check    # exit 1 if the database is behind

Run this before starting the API (the Docker image does). It:

1. Takes a Postgres advisory lock, so several containers / workers starting
   at once never migrate concurrently.
2. Adopts databases created before migrations existed: if the `events`
   table exists but Alembic has never run, it is stamped at revision 0001
   (the first-release schema) and later revisions are applied on top.
3. Upgrades to head.
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import Optional

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection, Engine

logger = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).parent / "migrations"
BASELINE_REVISION = "0001"
# Arbitrary constant identifying this app's migration lock.
_ADVISORY_LOCK_ID = 7_301_448_215


def alembic_config(connection: Optional[Connection] = None) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.attributes["configure_logger"] = False
    if connection is not None:
        cfg.attributes["connection"] = connection
    return cfg


def head_revision() -> str:
    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def current_revision(connection: Connection) -> Optional[str]:
    return MigrationContext.configure(connection).get_current_revision()


def _get_engine(engine: Optional[Engine]) -> Engine:
    if engine is not None:
        return engine
    from app.db.session import engine as app_engine
    return app_engine


def run_migrations(engine: Optional[Engine] = None) -> str:
    """Adopt a pre-migration database if needed, upgrade to head; return the revision."""
    engine = _get_engine(engine)
    with engine.connect() as conn:
        conn.execute(text("SELECT pg_advisory_lock(:id)"), {"id": _ADVISORY_LOCK_ID})
        conn.commit()
        try:
            cfg = alembic_config(conn)
            tables = set(inspect(conn).get_table_names())
            if "events" in tables and "alembic_version" not in tables:
                logger.warning(
                    "Found an events table created before migrations existed; "
                    "stamping it at revision %s before upgrading.", BASELINE_REVISION,
                )
                command.stamp(cfg, BASELINE_REVISION)
                conn.commit()

            command.upgrade(cfg, "head")
            conn.commit()
            revision = current_revision(conn)
        finally:
            conn.execute(text("SELECT pg_advisory_unlock(:id)"), {"id": _ADVISORY_LOCK_ID})
            conn.commit()

    logger.info("Database schema is at revision %s", revision)
    return revision


def schema_is_current(engine: Optional[Engine] = None) -> bool:
    engine = _get_engine(engine)
    with engine.connect() as conn:
        return current_revision(conn) == head_revision()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="only check; exit 1 if not at head")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    if args.check:
        ok = schema_is_current()
        print("up to date" if ok else f"behind (head is {head_revision()})")
        return 0 if ok else 1

    run_migrations()
    return 0


if __name__ == "__main__":
    sys.exit(main())
