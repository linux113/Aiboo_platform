"""Durable VIGIL-to-AiBoO HTTP outbox delivery with bounded retry backoff."""
from __future__ import annotations

import logging
import threading
import time
from urllib.parse import quote
from datetime import datetime, timedelta, timezone
from typing import Callable

import httpx
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from vigil.api.config import settings
from vigil.api.models import SecurityEvent
from vigil.engine.evidence import EvidenceStore, purge_expired_evidence

log = logging.getLogger("vigil.aiboo_delivery")


class AibooEntitlementClient:
    """Callable fail-closed entitlement adapter for CameraWorker."""
    def __init__(self, *, endpoint_base: str, api_key: str, client=None, timeout_seconds: float = 3.0):
        if not endpoint_base or not api_key:
            raise ValueError("AiBoO internal endpoint and API key must be configured")
        self.endpoint_base = endpoint_base.rstrip("/")
        self.api_key = api_key
        self.client = client or httpx.Client(timeout=timeout_seconds)
        self._owns_client = client is None

    def __call__(self, tenant_id: str) -> bool:
        try:
            response = self.client.get(
                f"{self.endpoint_base}/organizations/{quote(str(tenant_id), safe='')}/access",
                headers={"x-api-key": self.api_key},
            )
            if response.status_code != 200:
                return False
            data = response.json()
            return data.get("monitoringEnabled") is True and data.get("access") is True
        except Exception as exc:
            log.warning("AiBoO entitlement check failed error_type=%s", type(exc).__name__)
            return False

    def close(self) -> None:
        if self._owns_client:
            self.client.close()


class AibooEventDispatcher:
    def __init__(self, session_factory: Callable[[], Session], *, endpoint: str,
                 api_key: str, client=None, timeout_seconds: float = 5.0,
                 max_delivery_attempts: int = 12):
        if not endpoint or not api_key:
            raise ValueError("AiBoO internal endpoint and API key must be configured")
        self.session_factory = session_factory
        self.endpoint = endpoint.rstrip("/")
        self.api_key = api_key
        self.max_delivery_attempts = min(max(int(max_delivery_attempts), 1), 100)
        self.client = client or httpx.Client(timeout=timeout_seconds)
        self._owns_client = client is None

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def deliver_batch(self, limit: int = 100) -> int:
        """POST due events; return successful posts (including idempotent duplicates)."""
        bounded = min(max(int(limit), 1), 500)
        now = datetime.now(timezone.utc)
        session = self.session_factory()
        try:
            rows = session.scalars(select(SecurityEvent).where(
                SecurityEvent.delivery_state.in_(("pending", "queued")),
                or_(SecurityEvent.next_delivery_at.is_(None), SecurityEvent.next_delivery_at <= now),
            ).order_by(SecurityEvent.created_at).limit(bounded)).all()
            delivered = 0
            for row in rows:
                # Concurrent dispatcher instances may send duplicates; AiBoO's event ID
                # index makes those posts idempotent. Do not log payloads or response bodies.
                event_id = row.event_id
                try:
                    response = self.client.post(
                        self.endpoint,
                        json=row.payload,
                        headers={"x-api-key": self.api_key, "Idempotency-Key": event_id},
                    )
                    if response.status_code not in (200, 201):
                        raise RuntimeError(f"http_{response.status_code}")
                    row.delivery_state = "delivered"
                    row.next_delivery_at = None
                    row.last_delivery_error = None
                    delivered += 1
                except Exception as exc:
                    row.delivery_attempts += 1
                    error_type = type(exc).__name__
                    row.last_delivery_error = error_type[:64]
                    if row.delivery_attempts >= self.max_delivery_attempts:
                        row.delivery_state = "dead_letter"
                        row.next_delivery_at = None
                        log.error("AiBoO event moved to dead letter event_id=%s error_type=%s", event_id, error_type)
                    else:
                        row.delivery_state = "queued"
                        delay = min(3600, 5 * (2 ** min(max(row.delivery_attempts - 1, 0), 9)))
                        row.next_delivery_at = now + timedelta(seconds=delay)
                        log.warning("AiBoO event delivery deferred event_id=%s error_type=%s", event_id, error_type)
            session.commit()
            return delivered
        except Exception:
            session.rollback()
            log.exception("AiBoO outbox batch failed")
            raise
        finally:
            session.close()

    def run_forever(self, stop: threading.Event, *, poll_seconds: float = 2.0) -> None:
        next_retention_run = 0.0
        store = None
        if settings.evidence_encryption_key:
            try:
                store = EvidenceStore(settings.evidence_dir, settings.evidence_encryption_key)
            except Exception as exc:
                log.error("Evidence retention unavailable error_type=%s", type(exc).__name__)
        while not stop.is_set():
            try:
                self.deliver_batch()
            except Exception:
                # Keep the dispatcher alive; database/client recovery is retried next poll.
                pass
            now = time.monotonic()
            if store and now >= next_retention_run:
                try:
                    purged = purge_expired_evidence(
                        self.session_factory, store, retention_days=settings.evidence_retention_days,
                    )
                    if purged:
                        log.info("Expired VIGIL evidence artifacts purged count=%s", purged)
                except Exception:
                    pass
                next_retention_run = now + 3600
            stop.wait(max(0.25, poll_seconds))


def main() -> None:
    import signal
    from sqlalchemy.orm import sessionmaker
    from vigil.api.db import configure_database, get_engine

    if not settings.database_url:
        raise RuntimeError("VIGIL_DATABASE_URL is required")
    configure_database()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    dispatcher = AibooEventDispatcher(
        sessionmaker(bind=get_engine(), autoflush=False, expire_on_commit=False),
        endpoint=f"{settings.aiboo_internal_api_url.rstrip('/')}/events",
        api_key=settings.aiboo_internal_api_key,
    )
    log.info("VIGIL AiBoO outbox dispatcher started")
    try:
        dispatcher.run_forever(stop)
    finally:
        dispatcher.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    main()
