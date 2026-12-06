# backend/app/services/events/event_store_service.py

from typing import Dict, List, Optional
from datetime import datetime, timezone
import uuid

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.schemas.events import EventIngestRequest
from app.models.event_record import EventRecord
from app.db.session import SessionLocal   # your DB session factory


def _to_naive_utc(value: Optional[datetime]) -> Optional[datetime]:
    """
    The events table stores naive UTC timestamps. Convert timezone-aware
    input (e.g. "2026-12-01T10:00:00+11:00") to UTC first; otherwise the
    offset is lost and time-window correlation is off by hours.
    """
    if value is None or value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


class EventStoreService:
    """
    DB-backed event store (Postgres via SQLAlchemy).

    Interface is the same as the old in-memory version so that
    correlation_engine and routes don't have to change.
    """

    def __init__(self) -> None:
        pass

    def _get_db(self) -> Session:
        return SessionLocal()

    # --------------------------------------------------------
    # Create / store
    # --------------------------------------------------------
    def store_event(self, payload: EventIngestRequest) -> str:
        """
        Persist a new event and return its generated event_id.
        """
        db = self._get_db()
        try:
            event_id = str(uuid.uuid4())
            occurred_at = _to_naive_utc(payload.occurred_at) or datetime.utcnow()

            record = EventRecord(
                id=event_id,
                source=payload.source.value,        # Enum -> str
                severity=payload.severity.value,    # Enum -> str
                vendor=payload.vendor,
                product=payload.product,
                event_type=payload.event_type,
                occurred_at=occurred_at,
                description=payload.description,
                iocs=payload.iocs.model_dump(),
                raw_event=payload.raw_event,
                created_at=datetime.utcnow(),
            )
            db.add(record)
            db.commit()
            return event_id
        finally:
            db.close()

    # --------------------------------------------------------
    # Read single
    # --------------------------------------------------------
    def get_event(self, event_id: str) -> Dict:
        """
        Fetch a single event as a plain dict (for correlation & alerting).
        Raises KeyError if not found (the route maps this to 404).
        """
        db = self._get_db()
        try:
            record = (
                db.query(EventRecord)
                .filter(EventRecord.id == event_id)
                .one_or_none()
            )
            if record is None:
                raise KeyError(event_id)
            return {
                "id": record.id,
                "source": record.source,
                "severity": record.severity,
                "vendor": record.vendor,
                "product": record.product,
                "event_type": record.event_type,
                "occurred_at": record.occurred_at,
                "description": record.description,
                "iocs": record.iocs,
                "raw_event": record.raw_event,
                "enrichment": record.enrichment,
                "created_at": record.created_at,
            }
        finally:
            db.close()

    # --------------------------------------------------------
    # Read list
    # --------------------------------------------------------
    def list_events(self, limit: int = 50) -> List[Dict]:
        """
        Return latest `limit` events ordered by created_at desc.
        """
        db = self._get_db()
        try:
            q = (
                db.query(EventRecord)
                .order_by(EventRecord.created_at.desc())
                .limit(limit)
            )
            out: List[Dict] = []
            for r in q:
                out.append(
                    {
                        "id": r.id,
                        "source": r.source,
                        "severity": r.severity,
                        "vendor": r.vendor,
                        "product": r.product,
                        "event_type": r.event_type,
                        "occurred_at": r.occurred_at,
                        "description": r.description,
                        "iocs": r.iocs,
                        "raw_event": r.raw_event,
                        "enrichment": r.enrichment,
                        "created_at": r.created_at,
                    }
                )
            return out
        finally:
            db.close()

    # --------------------------------------------------------
    # Correlation queries
    # --------------------------------------------------------
    def count_events_with_src_ip(
        self,
        ip: str,
        since: datetime,
        event_type: Optional[str] = None,
    ) -> int:
        """
        Count events since `since` (naive UTC, by occurred_at) whose
        iocs.src_ips contains `ip`. Runs in the database (JSONB containment,
        GIN-indexed) instead of scanning recent events in Python.
        """
        db = self._get_db()
        try:
            q = db.query(func.count(EventRecord.id)).filter(
                EventRecord.occurred_at >= since,
                EventRecord.iocs["src_ips"].contains([ip]),
            )
            if event_type is not None:
                q = q.filter(EventRecord.event_type == event_type)
            return int(q.scalar() or 0)
        finally:
            db.close()

    # --------------------------------------------------------
    # Partial update (enrichment results)
    # --------------------------------------------------------
    def update_event_enrichment(self, event_id: str, enrichment: Dict) -> None:
        """
        Store the pipeline's enrichment block for an existing event.
        raw_event is never modified after ingest.
        """
        db = self._get_db()
        try:
            record = (
                db.query(EventRecord)
                .filter(EventRecord.id == event_id)
                .one()
            )
            record.enrichment = enrichment
            db.commit()
        finally:
            db.close()


event_store_service = EventStoreService()
