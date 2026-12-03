"""Persist VIGIL events/incidents and enqueue an AiBoO-ready Redis Stream outbox."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Callable

from redis import Redis
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from vigil.api.models import Incident, SecurityEvent

log = logging.getLogger("vigil.event_sink")
STREAM_NAME = "vigil:security_events"


def _parse_utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("event time must be timezone-aware")
    return parsed.astimezone(timezone.utc)


class SqlRedisEventSink:
    """Durable DB write first; Redis outbox delivery is idempotent by event_id.

    Redis entries are a local VIGIL stream, not yet a direct AiBoO webhook. A
    downstream consumer will deliver them to AiBoO with retries in M5.
    """
    def __init__(self, session_factory: Callable[[], Session], redis_client: Redis,
                 *, grouping_window_seconds: int = 300):
        self.session_factory = session_factory
        self.redis = redis_client
        self.grouping_window = timedelta(seconds=grouping_window_seconds)

    def publish(self, envelope: dict) -> None:
        required = ("event_id", "tenant_id", "site_id", "camera_id", "zone_id", "event_type", "occurred_at")
        if any(not envelope.get(key) for key in required):
            raise ValueError("security event envelope is missing required identifiers")
        occurred = _parse_utc(envelope["occurred_at"])
        session = self.session_factory()
        event_id = str(envelope["event_id"])
        try:
            existing = session.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id))
            if existing:
                return
            event = SecurityEvent(
                event_id=event_id, tenant_id=str(envelope["tenant_id"]),
                site_id=str(envelope["site_id"]), camera_id=str(envelope["camera_id"]),
                zone_id=str(envelope["zone_id"]), event_type=str(envelope["event_type"]),
                severity=str(envelope.get("severity") or "medium"), occurred_at=occurred,
                payload=envelope, delivery_state="pending",
            )
            session.add(event)
            incident = session.scalar(select(Incident).where(
                Incident.tenant_id == event.tenant_id,
                Incident.site_id == event.site_id,
                Incident.status != "closed",
                Incident.last_event_at >= occurred - self.grouping_window,
                or_(Incident.zone_id == event.zone_id, Incident.camera_id == event.camera_id),
            ).order_by(Incident.last_event_at.desc()).limit(1))
            if incident:
                previous = incident.last_event_at
                if previous.tzinfo is None:
                    previous = previous.replace(tzinfo=timezone.utc)
                incident.last_event_at = max(previous, occurred)
            else:
                session.add(Incident(
                    tenant_id=event.tenant_id, site_id=event.site_id,
                    camera_id=event.camera_id, zone_id=event.zone_id,
                    status="open", first_event_at=occurred, last_event_at=occurred,
                ))
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                # A concurrent duplicate event has already been committed.
                if session.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id)):
                    return
                raise
            self._enqueue_one(session, event_id)
        except Exception:
            session.rollback()
            # Avoid logging event payloads or camera metadata that may be sensitive.
            log.exception("VIGIL event persistence failed event_id=%s", event_id)
            raise
        finally:
            session.close()

    def _enqueue_one(self, session: Session, event_id: str) -> bool:
        row = session.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id))
        if not row or row.delivery_state == "queued":
            return True
        try:
            self.redis.xadd(STREAM_NAME, {
                "event_id": row.event_id,
                "tenant_id": row.tenant_id,
                "payload": json.dumps(row.payload, separators=(",", ":"), ensure_ascii=True),
            })
            row.delivery_state = "queued"
            row.delivery_attempts += 1
            row.next_delivery_at = datetime.now(timezone.utc)
            row.last_delivery_error = None
            session.commit()
            return True
        except Exception as exc:
            session.rollback()
            row = session.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id))
            if row:
                row.delivery_state = "pending"
                row.delivery_attempts += 1
                # Store only an exception class; never persist URLs, credentials or response bodies.
                row.last_delivery_error = type(exc).__name__
                session.commit()
            log.warning("VIGIL outbox enqueue failed event_id=%s error_type=%s", event_id, type(exc).__name__)
            return False

    def flush_pending(self, limit: int = 100) -> int:
        """Retry persisted outbox records; invoke from a supervised worker loop."""
        bounded = min(max(int(limit), 1), 1000)
        session = self.session_factory()
        try:
            ids = session.scalars(select(SecurityEvent.event_id).where(
                SecurityEvent.delivery_state == "pending"
            ).order_by(SecurityEvent.created_at).limit(bounded)).all()
            sent = sum(1 for event_id in ids if self._enqueue_one(session, event_id))
            return sent
        finally:
            session.close()
