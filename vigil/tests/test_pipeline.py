from __future__ import annotations

from datetime import datetime, timedelta, timezone
from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from vigil.api.db import Base
from vigil.api.models import Incident, SecurityEvent
from vigil.core.rules import ZoneRule
from vigil.engine.event_sink import STREAM_NAME, SqlRedisEventSink
from vigil.engine.interfaces import Frame
from vigil.engine.tracker import Detection
from vigil.engine.worker import CameraRuntime, CameraWorker

UTC = timezone.utc
POLYGON = ((.1, .1), (.9, .1), (.9, .9), (.1, .9))


class FakeSource:
    def __init__(self, frames=()):
        self.frames = list(frames)
        self.open_calls = 0
        self.closed = False
    def open(self, stream_url, transport="tcp"):
        self.open_calls += 1
        return True
    def read(self):
        return self.frames.pop(0) if self.frames else None
    def close(self):
        self.closed = True


class FakeDetector:
    def detect(self, _frame):
        return [Detection("person", .91, (.4, .2, .6, .8))]


class CollectSink:
    def __init__(self):
        self.events = []
    def publish(self, event):
        self.events.append(event)


class FakeRedis:
    def __init__(self, fail=False):
        self.entries = []
        self.fail = fail
    def xadd(self, stream, values):
        if self.fail:
            raise RuntimeError("private details deliberately not included in logs")
        self.entries.append((stream, values))
        return b"1-0"


def test_camera_worker_emits_zone_event_for_test_detections():
    rule = ZoneRule("tenant-1", "site-1", "camera-1", "zone-1", "rule-1",
                    POLYGON, dwell_seconds=0, cooldown_seconds=60,
                    minimum_track_observations=3)
    config = CameraRuntime("tenant-1", "site-1", "camera-1", "rtsp://private-camera/live",
                           "tcp", 5, (rule,))
    assert "private-camera" not in repr(config)
    source = FakeSource()
    sink = CollectSink()
    worker = CameraWorker(config, source, FakeDetector(), sink,
                          entitlement_active=lambda _tenant: True)
    start = datetime(2026, 11, 30, 12, tzinfo=UTC)
    for step in range(3):
        frame = Frame(object(), start + timedelta(seconds=step * .6), 1920, 1080)
        worker.process_frame(frame)
    assert len(sink.events) == 1
    event = sink.events[0]
    assert event["event_type"] == "restricted_zone_entry"
    assert event["tenant_id"] == "tenant-1"
    assert event["object"]["class"] == "person"
    assert event["privacy"]["identity_features_used"] is False
    assert event["object"]["temporary_track_id"].startswith("trk-")


def test_worker_fails_closed_before_opening_stream_without_entitlement():
    config = CameraRuntime("tenant-1", "site-1", "camera-1", "rtsp://private-camera/live",
                           "tcp", 5, ())
    source = FakeSource()
    worker = CameraWorker(config, source, FakeDetector(), CollectSink(),
                          entitlement_active=lambda _tenant: False)
    assert worker.run_once() == "entitlement_inactive"
    assert source.open_calls == 0


def test_event_sink_persists_incident_and_enqueues_redis_stream():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    redis_client = FakeRedis()
    sink = SqlRedisEventSink(session_factory, redis_client)
    start = datetime(2026, 11, 30, 12, tzinfo=UTC)
    def envelope(event_id, event_time):
        return {"event_id": event_id, "tenant_id": "tenant-1", "site_id": "site-1",
                "camera_id": "camera-1", "zone_id": "zone-1",
                "event_type": "restricted_zone_entry", "severity": "high",
                "occurred_at": event_time.isoformat().replace("+00:00", "Z"),
                "payload": {"event_id": event_id}}
    sink.publish(envelope("event-1", start))
    sink.publish(envelope("event-2", start + timedelta(minutes=2)))
    # Duplicate delivery is idempotent at persistence/outbox level.
    sink.publish(envelope("event-2", start + timedelta(minutes=2)))
    with session_factory() as db:
        assert db.scalar(select(func.count()).select_from(SecurityEvent)) == 2
        assert db.scalar(select(func.count()).select_from(Incident)) == 1
        incident = db.scalar(select(Incident))
        assert incident.last_event_at.replace(tzinfo=UTC) == start + timedelta(minutes=2)
        assert all(row.stream_state == "queued" for row in db.scalars(select(SecurityEvent)).all())
        assert all(row.delivery_state == "pending" for row in db.scalars(select(SecurityEvent)).all())
    assert len(redis_client.entries) == 2
    assert all(stream == STREAM_NAME for stream, _ in redis_client.entries)
    engine.dispose()


def test_redis_outage_keeps_database_event_pending_for_retry():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    sink = SqlRedisEventSink(session_factory, FakeRedis(fail=True))
    now = datetime.now(UTC)
    sink.publish({"event_id": "event-pending", "tenant_id": "tenant-1", "site_id": "site-1",
                  "camera_id": "camera-1", "zone_id": "zone-1", "event_type": "restricted_zone_entry",
                  "severity": "high", "occurred_at": now.isoformat(), "payload": {"event_id": "event-pending"}})
    with session_factory() as db:
        row = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == "event-pending"))
        assert row is not None
        assert row.delivery_state == "pending"
        assert row.delivery_attempts == 0
        assert row.stream_state == "pending"
        assert row.stream_delivery_attempts == 1
        assert row.stream_last_delivery_error == "RuntimeError"
    engine.dispose()
