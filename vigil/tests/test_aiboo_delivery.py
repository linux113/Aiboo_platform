from datetime import datetime, timedelta, timezone
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from vigil.api.db import Base
from vigil.api.models import SecurityEvent
from vigil.engine.aiboo_delivery import AibooEntitlementClient, AibooEventDispatcher


class FakeResponse:
    def __init__(self, status_code):
        self.status_code = status_code


class FakeClient:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self.payload = payload or {}
        self.calls = []

    def post(self, url, *, json, headers):
        self.calls.append((url, json, headers))
        return FakeResponse(self.status_code)

    def get(self, url, *, headers):
        self.calls.append((url, headers))
        return SimpleResponse(self.status_code, self.payload)


class SimpleResponse(FakeResponse):
    def __init__(self, status_code, payload):
        super().__init__(status_code)
        self.payload = payload

    def json(self):
        return self.payload


def setup_session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    session.add(SecurityEvent(
        event_id="550e8400-e29b-41d4-a716-446655440000", tenant_id="tenant",
        site_id="site", camera_id="camera", zone_id="zone",
        event_type="restricted_zone_entry", severity="high",
        occurred_at=datetime.now(timezone.utc), payload={"event_id": "550e8400-e29b-41d4-a716-446655440000"},
        delivery_state="queued", next_delivery_at=datetime.now(timezone.utc) - timedelta(seconds=1),
    ))
    session.commit()
    session.close()
    return factory


def test_delivery_posts_idempotency_key_and_marks_event_delivered():
    factory = setup_session()
    client = FakeClient(201)
    dispatcher = AibooEventDispatcher(factory, endpoint="https://backend.example/api/internal/vigil/events/",
                                      api_key="secret-for-test", client=client)

    assert dispatcher.deliver_batch() == 1
    assert client.calls[0][0] == "https://backend.example/api/internal/vigil/events"
    assert client.calls[0][2] == {
        "x-api-key": "secret-for-test",
        "Idempotency-Key": "550e8400-e29b-41d4-a716-446655440000",
    }
    session = factory()
    row = session.query(SecurityEvent).one()
    assert row.delivery_state == "delivered"
    assert row.next_delivery_at is None
    assert row.last_delivery_error is None
    session.close()


def test_http_dispatcher_drains_events_even_when_redis_stream_enqueue_is_pending():
    factory = setup_session()
    session = factory()
    row = session.query(SecurityEvent).one()
    row.delivery_state = "pending"
    row.stream_state = "pending"
    session.commit()
    session.close()
    dispatcher = AibooEventDispatcher(factory, endpoint="http://backend.test/events",
                                      api_key="secret", client=FakeClient(201))

    assert dispatcher.deliver_batch() == 1
    session = factory()
    row = session.query(SecurityEvent).one()
    assert row.delivery_state == "delivered"
    assert row.stream_state == "pending", "HTTP delivery has its own state; Redis retry remains eligible"
    session.close()


def test_failed_delivery_is_retained_with_scheduled_backoff_and_safe_error():
    factory = setup_session()
    client = FakeClient(503)
    dispatcher = AibooEventDispatcher(factory, endpoint="http://backend.test/events", api_key="secret", client=client)

    before = datetime.now(timezone.utc)
    assert dispatcher.deliver_batch() == 0
    session = factory()
    row = session.query(SecurityEvent).one()
    assert row.delivery_state == "queued"
    assert row.delivery_attempts == 1
    assert row.last_delivery_error == "RuntimeError"
    assert row.next_delivery_at.replace(tzinfo=timezone.utc) >= before + timedelta(seconds=4)
    session.close()


def test_entitlement_adapter_fails_closed_and_only_accepts_explicit_monitoring_permission():
    allowed_client = FakeClient(200, {"access": True, "monitoringEnabled": True})
    adapter = AibooEntitlementClient(endpoint_base="https://backend.example/api/internal/vigil",
                                    api_key="test-key", client=allowed_client)
    assert adapter("tenant/id") is True
    assert allowed_client.calls[0][0].endswith("/organizations/tenant%2Fid/access")
    assert adapter.client.calls[0][1] == {"x-api-key": "test-key"}

    denied = AibooEntitlementClient(endpoint_base="https://backend.example/api/internal/vigil",
                                    api_key="test-key", client=FakeClient(200, {"access": True}))
    assert denied("tenant") is False
    unavailable = AibooEntitlementClient(endpoint_base="https://backend.example/api/internal/vigil",
                                         api_key="test-key", client=FakeClient(503))
    assert unavailable("tenant") is False


def test_delivery_moves_repeated_failures_to_dead_letter():
    factory = setup_session()
    client = FakeClient(503)
    dispatcher = AibooEventDispatcher(factory, endpoint="http://backend.test/events", api_key="secret",
                                      client=client, max_delivery_attempts=1)

    assert dispatcher.deliver_batch() == 0
    session = factory()
    row = session.query(SecurityEvent).one()
    assert row.delivery_state == "dead_letter"
    assert row.delivery_attempts == 1
    assert row.next_delivery_at is None
    assert row.last_delivery_error == "RuntimeError"
    session.close()


def test_missing_delivery_credentials_fail_closed():
    try:
        AibooEventDispatcher(setup_session(), endpoint="", api_key="")
    except ValueError as exc:
        assert "must be configured" in str(exc)
    else:
        raise AssertionError("dispatcher must reject missing credentials")
