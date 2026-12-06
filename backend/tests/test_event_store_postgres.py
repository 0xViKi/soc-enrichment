"""
Integration tests against a real Postgres (JSONB queries, schema updates).

Skipped unless TEST_DATABASE_URL is set, e.g.
  TEST_DATABASE_URL=postgresql+psycopg2://soc_user:soc_password@localhost:5432/soc_test
"""
import os
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from app.db import init_db as init_db_module
from app.db.base_class import Base
from app.schemas.events import EventIngestRequest
from app.services.events import event_store_service as store_module

DB_URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="TEST_DATABASE_URL not set")


@pytest.fixture
def store(monkeypatch):
    engine = create_engine(DB_URL)
    Base.metadata.drop_all(engine)
    monkeypatch.setattr(init_db_module, "engine", engine)
    monkeypatch.setattr(store_module, "SessionLocal", sessionmaker(bind=engine))
    init_db_module.init_db()
    yield store_module.EventStoreService()
    Base.metadata.drop_all(engine)
    engine.dispose()


def ingest(store, ips, event_type=None, occurred_at=None):
    return store.store_event(EventIngestRequest(
        source="wazuh", event_type=event_type, occurred_at=occurred_at,
        iocs={"src_ips": ips}, raw_event={"original": True},
    ))


def test_init_db_is_idempotent_and_upgrades_old_schema(store):
    engine = init_db_module.engine
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE events DROP COLUMN enrichment"))
        conn.execute(text("DROP INDEX ix_events_iocs_gin"))
    init_db_module.init_db()
    init_db_module.init_db()
    insp = inspect(engine)
    assert "enrichment" in {c["name"] for c in insp.get_columns("events")}
    assert "ix_events_iocs_gin" in {i["name"] for i in insp.get_indexes("events")}


def test_count_events_with_src_ip_uses_window_and_type(store):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    for _ in range(3):
        ingest(store, ["203.0.113.7", "198.51.100.1"], "ssh_fail")
    ingest(store, ["203.0.113.7"], "auth_ok")
    ingest(store, ["203.0.113.7"], "ssh_fail", occurred_at=now - timedelta(hours=2))
    ingest(store, ["203.0.113.70"], "ssh_fail")  # must not match by substring

    since = now - timedelta(minutes=15)
    assert store.count_events_with_src_ip("203.0.113.7", since) == 4
    assert store.count_events_with_src_ip("203.0.113.7", since, event_type="ssh_fail") == 3
    assert store.count_events_with_src_ip("10.9.9.9", since) == 0


def test_timezone_aware_occurred_at_is_stored_as_utc(store):
    aware = datetime(2026, 12, 1, 21, 0, tzinfo=timezone(timedelta(hours=11)))
    eid = ingest(store, ["203.0.113.7"], occurred_at=aware)
    assert store.get_event(eid)["occurred_at"] == datetime(2026, 12, 1, 10, 0)


def test_enrichment_stored_separately_and_missing_event_is_keyerror(store):
    eid = ingest(store, ["203.0.113.7"])
    store.update_event_enrichment(eid, {"ti": {"ips": {"203.0.113.7": {"vt_flagged": True}}}})
    ev = store.get_event(eid)
    assert ev["raw_event"] == {"original": True}
    assert ev["enrichment"]["ti"]["ips"]["203.0.113.7"]["vt_flagged"] is True
    with pytest.raises(KeyError):
        store.get_event("does-not-exist")
