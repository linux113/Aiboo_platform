import asyncio
import base64
import hashlib
import hmac
import json
import time

import pytest

from core.event_bus import EventBus
from core.alert_queue import OfflineQueueManager
from response.real_response_engine import RealResponseEngine
from core.command_channel import CommandChannel
from core.license_lease import verify_license_lease
from core.backend_bridge import DashboardBridge


class _Event:
    pass


def _signed_lease(secret, endpoint="test-agent", state="grace", exp=None):
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "iss": "aiboo-platform", "aud": "aiboo-tenant-agent", "sub": "credential-id",
        "organization": "organization-id", "endpoint": endpoint, "state": state,
        "features": {"responseActions": False}, "exp": exp or int(time.time()) + 60,
    }
    encode = lambda value: base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).rstrip(b"=").decode()
    first, second = encode(header), encode(payload)
    signature = hmac.new(secret.encode(), f"{first}.{second}".encode(), hashlib.sha256).digest()
    return f"{first}.{second}.{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"


def test_signed_agent_lease_is_bound_to_key_endpoint_and_expiry():
    credential = "aiboo1_test-key.secret-value"
    valid = _signed_lease(credential)
    assert verify_license_lease(valid, credential, "test-agent")["state"] == "grace"
    with pytest.raises(ValueError):
        verify_license_lease(valid, "another-key", "test-agent")
    with pytest.raises(ValueError):
        verify_license_lease(valid, credential, "another-agent")
    expired = _signed_lease(credential, exp=int(time.time()) - 1)
    with pytest.raises(ValueError):
        verify_license_lease(expired, credential, "test-agent")


def test_real_backend_bridge_accepts_grace_lease_and_fails_closed_on_tampering(monkeypatch):
    credential = "aiboo1_test-key.secret-value"
    bridge = object.__new__(DashboardBridge)
    bridge._endpoint_id = "test-agent"
    bridge._backend_url = "http://test-backend"
    bridge._api_key = credential

    class Response:
        def __init__(self, body): self.body = body
        def __enter__(self): return self
        def __exit__(self, *_args): return False
        def read(self): return json.dumps(self.body).encode()

    grace_lease = _signed_lease(credential, state="grace")
    monkeypatch.setattr("core.backend_bridge.urllib.request.urlopen", lambda *_args, **_kwargs: Response({
        "active": True, "access": "grace", "expiresAt": "2026-01-01T00:00:00Z",
        "features": {"responseActions": False}, "licenseLease": grace_lease,
    }))
    active, _paid_through, features, lease, lease_until, state = bridge._check_tenant_license()
    assert active is True and state == "grace"
    assert features["responseActions"] is False
    assert lease == grace_lease and lease_until

    tampered = grace_lease[:-1] + ("A" if grace_lease[-1] != "A" else "B")
    monkeypatch.setattr("core.backend_bridge.urllib.request.urlopen", lambda *_args, **_kwargs: Response({
        "active": True, "access": "grace", "features": {"responseActions": False}, "licenseLease": tampered,
    }))
    inactive, *_rest = bridge._check_tenant_license()
    assert inactive is False


@pytest.mark.asyncio
async def test_suspended_event_bus_delivers_nothing_until_renewed():
    bus = EventBus()
    seen = []

    async def handler(event):
        seen.append(event)

    bus.subscribe(_Event, handler)
    bus.suspended = True
    await bus.publish(_Event())
    assert seen == []

    bus.suspended = False
    event = _Event()
    await bus.publish(event)
    assert seen == [event]


def test_offline_queue_can_pause_delivery_without_losing_queue_state():
    queue = object.__new__(OfflineQueueManager)
    queue._wake = asyncio.Event()
    queue.send_enabled = True

    queue.set_send_enabled(False)
    assert queue.send_enabled is False
    queue.set_send_enabled(True)
    assert queue.send_enabled is True


def test_response_engine_fails_closed_when_company_license_is_inactive(monkeypatch):
    monkeypatch.setenv("AIBOO_AUTO_TERMINATE", "1")
    engine = RealResponseEngine(EventBus(), auto_response=True)
    assert engine._auto_terminate_enabled is True

    engine.set_license_active(False)
    assert engine.license_active is False
    assert engine._auto_terminate_enabled is False

    engine.set_license_active(True, response_actions_enabled=False)
    assert engine.license_active is True
    assert engine.response_actions_enabled is False
    assert engine._auto_terminate_enabled is False

    engine.set_license_active(True, response_actions_enabled=True)
    assert engine.response_actions_enabled is True
    assert engine._auto_terminate_enabled is True


@pytest.mark.asyncio
async def test_tenant_rest_commands_fail_closed_then_execute_and_ack(monkeypatch):
    calls = []

    class Engine:
        async def execute_remote_action(self, action, target, params):
            calls.append((action, target, params))
            return {"message": "completed"}

    channel = CommandChannel(
        Engine(), "http://backend:4000", "aiboo1_key.secret",
        endpoint_id="endpoint-01", allowed_actions={"terminate_process"},
    )
    sent = []
    channel._tenant_request = lambda path, method="GET", payload=None: sent.append((path, method, payload)) or {}
    command = {"cmd_id": "cmd-1", "action": "terminate_process", "target": "123", "params": {}}

    await channel._handle_command(command)
    assert calls == []
    assert sent == []

    channel.set_license_active(True, response_actions_enabled=False)
    await channel._handle_command(command)
    assert calls == []
    assert sent == []

    channel.set_license_active(True, response_actions_enabled=True)
    await channel._handle_command(command)
    assert calls and calls[0][0:2] == ("terminate_process", "123")
    assert len(sent) == 1
    assert sent[0][0] == "/api/agent/commands/cmd-1/ack"
    assert sent[0][2]["status"] == "executed"
    assert sent[0][2]["endpoint_id"] == "endpoint-01"
