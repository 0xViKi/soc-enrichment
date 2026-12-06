"""
Alembic migrations against a real Postgres. Skipped unless TEST_DATABASE_URL is set.
"""
import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import Column, DateTime, MetaData, String, Table, inspect, text
from sqlalchemy.dialects.postgresql import JSONB

from app import models  # noqa: F401
from app.db.base_class import Base
from app.db.migrate import alembic_config, head_revision, main, run_migrations, schema_is_current
from tests.pg_utils import DB_URL, fresh_engine

pytestmark = pytest.mark.skipif(not DB_URL, reason="TEST_DATABASE_URL not set")


@pytest.fixture
def engine():
    eng = fresh_engine()
    yield eng
    eng.dispose()


def columns(engine):
    return {c["name"] for c in inspect(engine).get_columns("events")}


def indexes(engine):
    return {i["name"] for i in inspect(engine).get_indexes("events")}


def revision(engine):
    with engine.connect() as conn:
        return MigrationContext.configure(conn).get_current_revision()


def first_release_table(metadata: MetaData) -> Table:
    """The events table exactly as the first release's model defined it."""
    return Table(
        "events", metadata,
        Column("id", String, primary_key=True, index=True),
        Column("source", String, index=True),
        Column("severity", String, index=True),
        Column("vendor", String, nullable=True),
        Column("product", String, nullable=True),
        Column("event_type", String, nullable=True),
        Column("occurred_at", DateTime, index=True),
        Column("description", String, nullable=True),
        Column("iocs", JSONB),
        Column("raw_event", JSONB),
        Column("created_at", DateTime, index=True),
    )


def test_head_is_latest_revision():
    assert head_revision() == "0002"


def test_fresh_database_upgrades_to_head(engine):
    assert run_migrations(engine) == "0002"
    assert "enrichment" in columns(engine)
    assert "ix_events_iocs_gin" in indexes(engine)
    assert schema_is_current(engine)


def test_migrations_match_models(engine):
    # Fails if a model changes without a migration (or vice versa).
    run_migrations(engine)
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
    assert diff == []


def test_run_migrations_is_idempotent(engine):
    run_migrations(engine)
    run_migrations(engine)
    assert revision(engine) == "0002"


def test_adopts_first_release_database_and_keeps_data(engine):
    # Database created by the original create_all(): no enrichment column,
    # no GIN index, no alembic_version table.
    md = MetaData()
    first_release_table(md)
    md.create_all(engine)
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO events (id, source, iocs, raw_event) "
            "VALUES ('old-1', 'wazuh', '{\"src_ips\": [\"203.0.113.7\"]}', '{\"a\": 1}')"
        ))

    assert run_migrations(engine) == "0002"
    assert "enrichment" in columns(engine)
    assert "ix_events_iocs_gin" in indexes(engine)
    with engine.connect() as conn:
        row = conn.execute(text("SELECT source, raw_event, enrichment FROM events WHERE id='old-1'")).one()
    assert row == ("wazuh", {"a": 1}, None)


def test_adopts_database_patched_by_pre_migration_startup_code(engine):
    # Between releases, startup code added the column and index itself.
    md = MetaData()
    first_release_table(md)
    md.create_all(engine)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE events ADD COLUMN enrichment JSONB"))
        conn.execute(text("CREATE INDEX ix_events_iocs_gin ON events USING gin (iocs)"))

    assert run_migrations(engine) == "0002"
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []


def test_downgrade_and_upgrade_again(engine):
    run_migrations(engine)
    with engine.connect() as conn:
        cfg = alembic_config(conn)
        command.downgrade(cfg, "0001")
        conn.commit()
        assert "enrichment" not in columns(engine)
        command.downgrade(cfg, "base")
        conn.commit()
    assert "events" not in inspect(engine).get_table_names()
    assert run_migrations(engine) == "0002"


def test_check_command(engine, monkeypatch, capsys):
    from app.db import migrate as migrate_module
    monkeypatch.setattr(migrate_module, "_get_engine", lambda e=None: engine)

    assert main(["--check"]) == 1
    assert main([]) == 0
    assert main(["--check"]) == 0
    assert "up to date" in capsys.readouterr().out
