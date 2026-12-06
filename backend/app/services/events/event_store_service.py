# backend/app/services/events/event_store_service.py

from typing import Dict, List
from datetime import datetime
import uuid

from sqlalchemy.orm import Session

from app.schemas.events import EventIngestRequest
from app.models.event_record import EventRecord
from app.db.session import SessionLocal   # your DB session factory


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
            occurred_at = payload.occurred_at or datetime.utcnow()

            record = EventRecord(
                id=event_id,
                source=payload.source.value,        # Enum -> str
                severity=payload.severity.value,    # Enum -> str
                vendor=payload.vendor,
                product=payload.product,
                event_type=payload.event_type,
                occurred_at=occurred_at,
                description=payload.description,
                iocs=payload.iocs.dict(),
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
