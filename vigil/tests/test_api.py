from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.requests import Request
import pytest
import vigil.api.security as security
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from vigil.api import main, models
from vigil.api.db import Base, get_db
from vigil.api.security import Principal, read_access_dependency, write_access_dependency
from vigil.engine.evidence import EvidenceStore, purge_expired_evidence


class TestVigilManagementAPI:
    def setup_method(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, autoflush=False, expire_on_commit=False)
        self.tenant = Principal("u-1", "tenant-A", "admin", "a@example.invalid")
        self.encrypt_patch = patch.object(main, "encrypt_stream_url", side_effect=lambda raw: "ciphertext:" + raw[::-1])
        self.encrypt_patch.start()

        def db_override():
            db = self.Session()
            try:
                yield db
            finally:
                db.close()

        main.app.dependency_overrides[get_db] = db_override
        main.app.dependency_overrides[read_access_dependency] = lambda: self.tenant
        main.app.dependency_overrides[write_access_dependency] = lambda: self.tenant
        self.client = TestClient(main.app)

    def teardown_method(self):
        self.client.close()
        self.encrypt_patch.stop()
        main.app.dependency_overrides.clear()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def test_tenant_scoped_sites_and_encrypted_camera_streams(self):
        site_res = self.client.post("/api/v1/sites", json={"name": "Test site", "timezone_name": "Asia/Kolkata"})
        assert site_res.status_code == 201, site_res.text
        site_id = site_res.json()["id"]
        camera_res = self.client.post("/api/v1/cameras", json={
            "site_id": site_id, "name": "Front gate",
            "main_stream_url": "rtsp://camera.local:554/main?user=x&password=secret",
            "sub_stream_url": "rtsp://camera.local:554/sub", "inference_fps": 5,
        })
        assert camera_res.status_code == 201, camera_res.text
        body = camera_res.json()
        assert body["main_stream_configured"] is True
        assert body["sub_stream_configured"] is True
        assert "password" not in camera_res.text
        assert "camera.local" not in camera_res.text
        with self.Session() as db:
            camera = db.query(models.Camera).filter_by(id=body["id"]).one()
            assert camera.main_stream_ciphertext.startswith("ciphertext:")
            assert "camera.local" not in camera.main_stream_ciphertext
            db.add(models.Site(tenant_id="tenant-B", name="Other tenant site", timezone_name="UTC"))
            db.commit()
        sites = self.client.get("/api/v1/sites").json()
        assert [item["name"] for item in sites] == ["Test site"]
        cameras = self.client.get("/api/v1/cameras").json()
        assert [item["name"] for item in cameras] == ["Front gate"]

    def test_invalid_stream_url_validation_never_echoes_credentials(self):
        response = self.client.post("/api/v1/cameras", json={
            "site_id": "site-does-not-matter", "name": "Camera secret",
            "main_stream_url": "http://user:super-secret@camera.local/stream",
        })
        assert response.status_code == 422
        assert "super-secret" not in response.text
        assert "camera.local" not in response.text

    def test_zone_geometry_and_ten_zone_limit(self):
        site = self.client.post("/api/v1/sites", json={"name": "Site one", "timezone_name": "UTC"}).json()
        camera = self.client.post("/api/v1/cameras", json={
            "site_id": site["id"], "name": "Camera one", "main_stream_url": "rtsp://cam.local/main"
        }).json()
        for idx in range(10):
            res = self.client.post("/api/v1/zones", json={
                "camera_id": camera["id"], "name": f"Zone {idx}",
                "polygon": [[.1, .1], [.9, .1], [.9, .9], [.1, .9]],
            })
            assert res.status_code == 201, res.text
        over_limit = self.client.post("/api/v1/zones", json={
            "camera_id": camera["id"], "name": "Zone 11",
            "polygon": [[.2, .2], [.8, .2], [.8, .8]],
        })
        assert over_limit.status_code == 409
        malformed = self.client.post("/api/v1/zones", json={
            "camera_id": camera["id"], "name": "Bad zone",
            "polygon": [[0, 0], [1, 1], [0, 1], [1, 0]],
        })
        assert malformed.status_code == 422
        edited = self.client.patch(f"/api/v1/zones/{res.json()['id']}", json={"sensitivity": "high"})
        assert edited.status_code == 200 and edited.json()["sensitivity"] == "high"

    def test_schedule_and_outside_hours_rule_validate_relationships(self):
        site = self.client.post("/api/v1/sites", json={"name": "Site one", "timezone_name": "Asia/Kolkata"}).json()
        camera = self.client.post("/api/v1/cameras", json={
            "site_id": site["id"], "name": "Camera one", "main_stream_url": "rtsp://cam.local/main"
        }).json()
        zone = self.client.post("/api/v1/zones", json={
            "camera_id": camera["id"], "name": "Loading bay",
            "polygon": [[.1, .1], [.9, .1], [.9, .9], [.1, .9]],
        }).json()
        schedule_res = self.client.post("/api/v1/schedules", json={
            "site_id": site["id"], "name": "Office hours", "timezone_name": "Asia/Kolkata",
            "windows": [{"day": "mon", "start": "09:00", "end": "17:00"}],
        })
        assert schedule_res.status_code == 201, schedule_res.text
        schedule = schedule_res.json()
        rule_res = self.client.post("/api/v1/rules", json={
            "zone_id": zone["id"], "schedule_id": schedule["id"], "name": "After hours",
            "mode": "restricted_outside_hours", "classes": ["person", "car"],
        })
        assert rule_res.status_code == 201, rule_res.text
        edited_rule = self.client.patch(f"/api/v1/rules/{rule_res.json()['id']}", json={"dwell_seconds": 2.5})
        assert edited_rule.status_code == 200 and edited_rule.json()["dwell_seconds"] == 2.5
        bad_schedule = self.client.post("/api/v1/schedules", json={
            "site_id": site["id"], "name": "Bad hours", "timezone_name": "UTC", "windows": [],
        })
        assert bad_schedule.status_code == 422

    def test_configuration_updates_and_deletes_are_dependency_safe(self):
        site = self.client.post("/api/v1/sites", json={"name": "Site one", "timezone_name": "UTC"}).json()
        renamed = self.client.patch(f"/api/v1/sites/{site['id']}", json={"name": "Updated site"})
        assert renamed.status_code == 200 and renamed.json()["name"] == "Updated site"
        camera = self.client.post("/api/v1/cameras", json={
            "site_id": site["id"], "name": "Camera one", "main_stream_url": "rtsp://cam.local/main"
        }).json()
        zone = self.client.post("/api/v1/zones", json={
            "camera_id": camera["id"], "name": "Entry", "polygon": [[.1, .1], [.9, .1], [.9, .9], [.1, .9]],
        }).json()
        schedule = self.client.post("/api/v1/schedules", json={
            "site_id": site["id"], "name": "Office hours", "timezone_name": "UTC", "windows": [],
        }).json()
        rule = self.client.post("/api/v1/rules", json={
            "zone_id": zone["id"], "schedule_id": schedule["id"], "name": "After hours",
            "mode": "restricted_outside_hours", "classes": ["person"],
        }).json()

        assert self.client.patch(f"/api/v1/sites/{site['id']}", json={"timezone_name": "Asia/Kolkata"}).status_code == 409
        assert self.client.delete(f"/api/v1/sites/{site['id']}").status_code == 409
        assert self.client.delete(f"/api/v1/cameras/{camera['id']}").status_code == 409
        assert self.client.delete(f"/api/v1/zones/{zone['id']}").status_code == 409
        assert self.client.delete(f"/api/v1/schedules/{schedule['id']}").status_code == 409

        edited_rule = self.client.patch(f"/api/v1/rules/{rule['id']}", json={"enabled": False})
        assert edited_rule.status_code == 200 and edited_rule.json()["enabled"] is False
        assert self.client.delete(f"/api/v1/rules/{rule['id']}").status_code == 204
        assert self.client.delete(f"/api/v1/schedules/{schedule['id']}").status_code == 204
        assert self.client.delete(f"/api/v1/zones/{zone['id']}").status_code == 204
        assert self.client.delete(f"/api/v1/cameras/{camera['id']}").status_code == 204
        assert self.client.patch(f"/api/v1/sites/{site['id']}", json={"timezone_name": "Asia/Kolkata"}).status_code == 200
        assert self.client.delete(f"/api/v1/sites/{site['id']}").status_code == 204
        actions = {item["action"] for item in self.client.get("/api/v1/audit").json()}
        assert {"site.updated", "site.deleted", "camera.deleted", "zone.deleted", "schedule.deleted", "rule.deleted"} <= actions

    def test_live_view_session_and_playlist_proxy_are_scoped_and_secret_free(self, monkeypatch):
        from vigil.api import live

        live_settings = replace(
            main.settings, live_enabled=True, live_token_secret="g" * 48,
            live_token_ttl_seconds=180, mediamtx_hls_url="http://mediamtx:8888",
        )
        monkeypatch.setattr(main, "settings", live_settings)
        monkeypatch.setattr(live, "settings", live_settings)

        async def register_source(**_kwargs):
            return None
        monkeypatch.setattr(main, "register_media_source", register_source)
        monkeypatch.setattr(main, "decrypt_stream_url", lambda _ciphertext: "rtsp://viewer:camera-password@cam.local:554/main")

        site = self.client.post("/api/v1/sites", json={"name": "Live site", "timezone_name": "UTC"}).json()
        secret_url = "rtsp://viewer:camera-password@cam.local:554/main"
        camera = self.client.post("/api/v1/cameras", json={
            "site_id": site["id"], "name": "Gate", "main_stream_url": secret_url,
        }).json()
        session = self.client.post(f"/api/v1/cameras/{camera['id']}/live-session")
        assert session.status_code == 201, session.text
        session_body = session.json()
        assert session_body["manifest_url"].endswith("/index.m3u8")
        assert session_body["expires_in"] == 180
        assert "camera-password" not in session.text and "cam.local" not in session.text

        class FakeUpstream:
            status_code = 200
            headers = {"content-type": "application/vnd.apple.mpegurl"}
            async def aiter_bytes(self):
                yield b"#EXTM3U\n#EXTINF:4.0,\nchunk.ts\n"
            async def aclose(self):
                return None

        class FakeClient:
            requests = []
            def __init__(self, **_kwargs):
                pass
            def build_request(self, method, url, **kwargs):
                self.requests.append((method, url, kwargs))
                return object()
            async def send(self, *_args, **_kwargs):
                return FakeUpstream()
            async def aclose(self):
                return None

        monkeypatch.setattr(main.httpx, "AsyncClient", FakeClient)
        proxied = self.client.get(
            f"/api/v1/live/{camera['id']}/index.m3u8?_HLS_msn=42&_HLS_part=1&token=must-not-forward",
            headers={"Authorization": f"Bearer {session_body['token']}"},
        )
        assert proxied.status_code == 200, proxied.text
        assert "chunk.ts" in proxied.text
        assert "camera-password" not in proxied.text and "cam.local" not in proxied.text
        assert proxied.headers["cache-control"] == "private, no-store"
        assert FakeClient.requests[-1][2]["params"] == [
            ("_HLS_msn", "42"), ("_HLS_part", "1"),
        ]
        invalid = self.client.get(
            f"/api/v1/live/{camera['id']}/index.m3u8",
            headers={"Authorization": "Bearer invalid"},
        )
        assert invalid.status_code == 401
        audit = self.client.get("/api/v1/audit").json()
        entry = next(item for item in audit if item["action"] == "camera.live_session_issued")
        assert entry["resource_id"] == camera["id"]
        assert "camera-password" not in str(entry["details"])

    def test_event_disposition_and_audit_are_tenant_scoped(self):
        with self.Session() as db:
            db.add(models.SecurityEvent(
                tenant_id="tenant-A", event_id="evt-A", site_id="site-A", camera_id="camera-A",
                zone_id="zone-A", event_type="restricted_zone_entry", severity="high",
                occurred_at=datetime.now(timezone.utc), payload={"event_id": "evt-A", "test": True},
            ))
            db.add(models.SecurityEvent(
                tenant_id="tenant-B", event_id="evt-B", site_id="site-B", camera_id="camera-B",
                zone_id="zone-B", event_type="restricted_zone_entry", severity="high",
                occurred_at=datetime.now(timezone.utc), payload={"event_id": "evt-B"},
            ))
            db.commit()
        response = self.client.patch("/api/v1/events/evt-A", json={
            "acknowledged": True, "classification": "genuine", "note": "Reviewed in test",
        })
        assert response.status_code == 200, response.text
        assert response.json()["acknowledged"] is True
        assert self.client.patch("/api/v1/events/evt-B", json={"acknowledged": True}).status_code == 404
        listing = self.client.get("/api/v1/events").json()
        assert [item["event_id"] for item in listing] == ["evt-A"]
        audit = self.client.get("/api/v1/audit").json()
        assert any(item["action"] == "event.disposition_updated" for item in audit)

    def test_evidence_download_is_tenant_scoped_encrypted_and_audited(self, tmp_path, monkeypatch):
        from cryptography.fernet import Fernet
        event_id = "550e8400-e29b-41d4-a716-446655440000"
        key = Fernet.generate_key().decode("ascii")
        store = EvidenceStore(tmp_path, key)
        evidence_key = store.evidence_key("tenant-A", event_id, "snapshot")
        store.write(evidence_key, b"fake-jpeg-bytes")
        monkeypatch.setattr(main, "settings", replace(
            main.settings, evidence_encryption_key=key, evidence_dir=str(tmp_path),
        ))
        with self.Session() as db:
            db.add(models.SecurityEvent(
                tenant_id="tenant-A", event_id=event_id, site_id="site-A", camera_id="camera-A",
                zone_id="zone-A", event_type="restricted_zone_entry", severity="high",
                occurred_at=datetime.now(timezone.utc), payload={"event_id": event_id,
                    "evidence": {"snapshot_key": evidence_key}},
            ))
            db.commit()

        response = self.client.get(f"/api/v1/events/{event_id}/evidence/snapshot")
        assert response.status_code == 200
        assert response.content == b"fake-jpeg-bytes"
        assert response.headers["content-type"] == "image/jpeg"
        assert response.headers["cache-control"] == "private, no-store"
        assert b"fake-jpeg-bytes" not in (tmp_path / evidence_key).read_bytes()
        assert self.client.get(f"/api/v1/events/{event_id}/evidence/clip").status_code == 404
        audit = self.client.get("/api/v1/audit").json()
        assert any(item["action"] == "evidence.downloaded" and item["details"]["kind"] == "snapshot"
                   for item in audit)
        # A different workspace cannot infer or retrieve another tenant's artifact.
        monkeypatch.setitem(main.app.dependency_overrides, read_access_dependency,
                            lambda: Principal("u-B", "tenant-B", "admin"))
        assert self.client.get(f"/api/v1/events/{event_id}/evidence/snapshot").status_code == 404

    def test_dead_letter_replay_is_tenant_scoped_and_audited(self):
        with self.Session() as db:
            db.add(models.SecurityEvent(
                tenant_id="tenant-A", event_id="evt-dead-A", site_id="site-A", camera_id="camera-A",
                zone_id="zone-A", event_type="restricted_zone_entry", severity="high",
                occurred_at=datetime.now(timezone.utc), payload={"event_id": "evt-dead-A"},
                delivery_state="dead_letter", delivery_attempts=12, last_delivery_error="RuntimeError",
            ))
            db.add(models.SecurityEvent(
                tenant_id="tenant-B", event_id="evt-dead-B", site_id="site-B", camera_id="camera-B",
                zone_id="zone-B", event_type="restricted_zone_entry", severity="high",
                occurred_at=datetime.now(timezone.utc), payload={"event_id": "evt-dead-B"},
                delivery_state="dead_letter", delivery_attempts=12,
            ))
            db.commit()
        listed = self.client.get("/api/v1/deliveries/dead-letter").json()
        assert [item["event_id"] for item in listed] == ["evt-dead-A"]
        assert listed[0]["delivery_attempts"] == 12
        assert self.client.post("/api/v1/deliveries/evt-dead-B/replay").status_code == 404
        replayed = self.client.post("/api/v1/deliveries/evt-dead-A/replay")
        assert replayed.status_code == 200, replayed.text
        assert replayed.json()["delivery_state"] == "queued"
        with self.Session() as db:
            event = db.query(models.SecurityEvent).filter_by(event_id="evt-dead-A").one()
            assert event.delivery_attempts == 0
            assert event.last_delivery_error is None
            assert event.next_delivery_at is not None
        audit = self.client.get("/api/v1/audit").json()
        assert any(item["action"] == "delivery.replayed" for item in audit)

    def test_expired_evidence_is_purged_without_deleting_event(self, tmp_path):
        from cryptography.fernet import Fernet
        event_id = "550e8400-e29b-41d4-a716-446655440001"
        store = EvidenceStore(tmp_path, Fernet.generate_key().decode("ascii"))
        snap = store.evidence_key("tenant-A", event_id, "snapshot")
        clip = store.evidence_key("tenant-A", event_id, "clip")
        store.write(snap, b"snapshot")
        store.write(clip, b"clip")
        with self.Session() as db:
            db.add(models.SecurityEvent(
                tenant_id="tenant-A", event_id=event_id, site_id="site-A", camera_id="camera-A",
                zone_id="zone-A", event_type="restricted_zone_entry", severity="high",
                occurred_at=datetime.now(timezone.utc) - timedelta(days=40),
                created_at=datetime.now(timezone.utc) - timedelta(days=40),
                payload={"event_id": event_id, "evidence": {"snapshot_key": snap, "clip_key": clip}},
            ))
            db.commit()
        assert purge_expired_evidence(self.Session, store, retention_days=30) == 2
        with self.Session() as db:
            row = db.query(models.SecurityEvent).filter_by(event_id=event_id).one()
            assert row.payload["evidence"] == {}
            assert row.evidence_purged_at is not None
            assert row.tenant_id == "tenant-A"
        assert not (tmp_path / snap).exists()
        assert not (tmp_path / clip).exists()

    def test_viewer_cannot_write(self, monkeypatch):
        viewer = Principal("u-view", "tenant-A", "viewer")
        monkeypatch.setattr(security, "_decode_token", lambda _authorization: viewer)
        async def entitlement_must_not_be_reached(_principal, write):
            raise AssertionError("viewer must be rejected before billing lookup")
        monkeypatch.setattr(security, "verify_entitlement", entitlement_must_not_be_reached)
        dependency = security.require_access(write=True)
        request = Request({"type": "http", "headers": [], "method": "POST", "path": "/"})
        with pytest.raises(HTTPException) as error:
            asyncio.run(dependency(request=request, authorization="Bearer test"))
        assert error.value.status_code == 403

    def test_grace_allows_reads_but_denies_writes(self, monkeypatch):
        monkeypatch.setattr(security, "settings", replace(security.settings, aiboo_api_url="http://aiboo/api"))

        class Reply:
            def raise_for_status(self):
                return None
            def json(self):
                return {"organization": {"id": "tenant-A"}, "access": True,
                        "accessState": "grace", "readOnly": True}

        class Client:
            async def __aenter__(self):
                return self
            async def __aexit__(self, *_args):
                return None
            async def get(self, url, headers):
                assert url == "http://aiboo/api/billing"
                assert headers["Authorization"] == "Bearer local-test-token"
                return Reply()

        monkeypatch.setattr(security.httpx, "AsyncClient", lambda **_kwargs: Client())
        principal = Principal("u-1", "tenant-A", "admin", token="local-test-token")
        asyncio.run(security.verify_entitlement(principal, write=False))
        with pytest.raises(HTTPException) as error:
            asyncio.run(security.verify_entitlement(principal, write=True))
        assert error.value.status_code == 403
