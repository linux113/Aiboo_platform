from dataclasses import replace

import pytest
from fastapi import HTTPException

from vigil.api import live


def configure_live(monkeypatch):
    monkeypatch.setattr(live, "settings", replace(
        live.settings, live_enabled=True, live_token_secret="s" * 48,
        live_token_ttl_seconds=300,
    ))


def test_live_grant_is_scoped_to_camera_tenant_and_encrypted_source(monkeypatch):
    configure_live(monkeypatch)
    token, path, ttl = live.issue_live_grant(
        user_id="user-1", tenant_id="tenant-1", camera_id="camera-1",
        ciphertext="encrypted-source-version-1",
    )
    claims = live.validate_live_grant(
        token, camera_id="camera-1", ciphertext="encrypted-source-version-1",
    )
    assert claims["tenant"] == "tenant-1"
    assert claims["sub"] == "user-1"
    assert path == live.media_path_name("camera-1")
    assert ttl == 300
    assert "encrypted-source" not in token
    with pytest.raises(HTTPException) as wrong_camera:
        live.validate_live_grant(token, camera_id="camera-2", ciphertext="encrypted-source-version-1")
    assert wrong_camera.value.status_code == 401
    with pytest.raises(HTTPException) as rotated_source:
        live.validate_live_grant(token, camera_id="camera-1", ciphertext="encrypted-source-version-2")
    assert rotated_source.value.status_code == 401


def test_live_grant_fails_closed_when_live_is_disabled_or_unkeyed(monkeypatch):
    monkeypatch.setattr(live, "settings", replace(
        live.settings, live_enabled=False, live_token_secret="s" * 48,
    ))
    with pytest.raises(HTTPException) as disabled:
        live.issue_live_grant(user_id="u", tenant_id="t", camera_id="c", ciphertext="cipher")
    assert disabled.value.status_code == 503
    monkeypatch.setattr(live, "settings", replace(
        live.settings, live_enabled=True, live_token_secret="short",
    ))
    with pytest.raises(HTTPException) as no_secret:
        live.issue_live_grant(user_id="u", tenant_id="t", camera_id="c", ciphertext="cipher")
    assert no_secret.value.status_code == 503


def test_media_source_setup_is_idempotent_and_replaces_rotated_credentials(monkeypatch):
    monkeypatch.setattr(live, "settings", replace(
        live.settings, live_enabled=True, live_token_secret="s" * 48,
        mediamtx_api_url="http://media.internal:9997",
        mediamtx_api_password="private-secret",
    ))
    camera_path = live.media_path_name("camera-1")

    class Response:
        def __init__(self, status_code, value=None):
            self.status_code = status_code
            self.value = value or {}
        def json(self):
            return self.value

    class FakeClient:
        calls = []
        instances = []
        next_get = Response(404)
        next_post = Response(200)
        def __init__(self, **kwargs):
            self.calls = []
            self.auth = kwargs.get("auth")
            FakeClient.calls.append(self.calls)
            FakeClient.instances.append(self)
        async def __aenter__(self):
            return self
        async def __aexit__(self, *_args):
            return None
        async def get(self, url):
            self.calls.append(("GET", url, None))
            return FakeClient.next_get
        async def post(self, url, json):
            self.calls.append(("POST", url, json))
            return FakeClient.next_post

    monkeypatch.setattr(live.httpx, "AsyncClient", FakeClient)
    FakeClient.next_get = Response(404)
    FakeClient.next_post = Response(200)
    import asyncio
    asyncio.run(live.register_media_source(
        path=camera_path, source_url="rtsp://user:secret@camera.local/main", transport="tcp",
    ))
    assert FakeClient.calls[-1][1][1].endswith(f"/paths/add/{camera_path}")
    assert FakeClient.calls[-1][1][2]["sourceOnDemand"] is True
    assert FakeClient.calls[-1][1][2]["rtspTransport"] == "tcp"
    assert FakeClient.instances[-1].auth == ("vigil-api", "private-secret")

    FakeClient.next_get = Response(200, {"source": "rtsp://old.local/main", "sourceOnDemand": True})
    FakeClient.next_post = Response(200)
    asyncio.run(live.register_media_source(
        path=camera_path, source_url="rtsp://new.local/main", transport="udp",
    ))
    assert FakeClient.calls[-1][1][1].endswith(f"/paths/replace/{camera_path}")
    assert FakeClient.calls[-1][1][2]["rtspTransport"] == "udp"


def test_hls_playlist_links_are_routed_back_through_vigil_without_grant_in_url():
    manifest = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-KEY:METHOD=AES-128,URI=\"keys/key.bin\"
#EXTINF:4.0,
segment-0001.ts
http://mediamtx:8888/camera-path/segment-0002.ts?_HLS_part=1
"""
    rewritten = live.rewrite_hls_playlist(
        manifest, media_path="camera-path",
    )
    assert "keys/key.bin" in rewritten
    assert "segment-0001.ts" in rewritten
    assert "segment-0002.ts?_HLS_part=1" in rewritten
    assert "mediamtx:8888" not in rewritten
    assert "token=" not in rewritten


def test_asset_path_rejects_traversal_and_absolute_paths():
    for value in ("../secret", "a/../../secret", "/etc/passwd", "\\\\host\\share", "a\\b"):
        with pytest.raises(HTTPException) as error:
            live.validate_asset_path(value)
        assert error.value.status_code == 404
