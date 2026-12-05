from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import re
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
import jwt
from fastapi import HTTPException

from .config import settings


_LIVE_SCOPE = "vigil:live"
_MEDIA_PATH_RE = re.compile(r"^[A-Za-z0-9_-]{1,96}$")


def source_fingerprint(ciphertext: str) -> str:
    return hashlib.sha256(ciphertext.encode("ascii", errors="ignore")).hexdigest()[:32]


def media_path_name(camera_id: str) -> str:
    # Never use caller-controlled IDs as MediaMTX path syntax; IDs are hashed.
    # The source URL itself is excluded from this path and VIGIL audit records.
    camera_key = hashlib.sha256(camera_id.encode("utf-8")).hexdigest()[:20]
    return f"vigil-{camera_key}"


def media_api_auth() -> tuple[str, str]:
    password = settings.mediamtx_api_password
    if not password or "REPLACE_WITH" in password:
        raise HTTPException(status_code=503, detail="Media gateway API credentials are not configured")
    return settings.mediamtx_api_user, password


def _live_secret() -> str:
    secret = settings.live_token_secret
    if not settings.live_enabled:
        raise HTTPException(status_code=503, detail="VIGIL live viewing is disabled")
    if len(secret) < 32 or "REPLACE_WITH" in secret:
        raise HTTPException(status_code=503, detail="Live viewing signing key is not configured")
    return secret


def issue_live_grant(*, user_id: str, tenant_id: str, camera_id: str,
                     ciphertext: str) -> tuple[str, str, int]:
    secret = _live_secret()
    ttl = max(60, min(settings.live_token_ttl_seconds, 900))
    path = media_path_name(camera_id)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl)
    token = jwt.encode({
        "sub": user_id,
        "tenant": tenant_id,
        "camera": camera_id,
        "source": source_fingerprint(ciphertext),
        "path": path,
        "scope": _LIVE_SCOPE,
        "iat": datetime.now(timezone.utc),
        "exp": expires_at,
    }, secret, algorithm="HS256")
    return token, path, ttl


def validate_live_grant(token: str, *, camera_id: str,
                        ciphertext: str) -> dict[str, Any]:
    secret = _live_secret()
    try:
        claims = jwt.decode(token, secret, algorithms=["HS256"])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="Live viewing session is invalid or expired") from exc
    expected_path = media_path_name(camera_id)
    if (claims.get("scope") != _LIVE_SCOPE
            or claims.get("camera") != camera_id
            or claims.get("source") != source_fingerprint(ciphertext)
            or claims.get("path") != expected_path
            or not claims.get("tenant") or not claims.get("sub")):
        raise HTTPException(status_code=401, detail="Live viewing session is invalid or expired")
    return claims


async def register_media_source(*, path: str, source_url: str, transport: str) -> None:
    """Register an encrypted-at-rest camera source in the private MediaMTX API.

    Each camera has one stable, hashed media path. The API replaces its source only
    when the encrypted-at-rest camera source changes; signed grants are separately
    bound to the current ciphertext fingerprint and become invalid after rotation.
    """
    if not _MEDIA_PATH_RE.fullmatch(path):
        raise HTTPException(status_code=500, detail="Could not configure live viewing")
    try:
        parsed = urlsplit(source_url)
        valid_source = parsed.scheme.lower() in {"rtsp", "rtsps"} and bool(parsed.hostname)
        _ = parsed.port
    except ValueError:
        valid_source = False
    if not valid_source:
        raise HTTPException(status_code=503, detail="Stored camera source is not a valid RTSP URL")
    payload = {
        "source": source_url,
        "sourceOnDemand": True,
        "sourceOnDemandStartTimeout": "10s",
        "sourceOnDemandCloseAfter": "30s",
        "maxReaders": 4,
        "rtspTransport": "tcp" if transport == "tcp" else "udp",
    }
    api_url = settings.mediamtx_api_url.rstrip("/")
    encoded_path = quote(path, safe="")
    get_url = f"{api_url}/v3/config/paths/get/{encoded_path}"
    try:
        async with httpx.AsyncClient(timeout=5.0, auth=media_api_auth()) as client:
            current = await client.get(get_url)
            if current.status_code == 200:
                try:
                    current_config = current.json()
                except ValueError:
                    current_config = {}
                if all(current_config.get(key) == value for key, value in payload.items()):
                    return
                response = await client.post(
                    f"{api_url}/v3/config/paths/replace/{encoded_path}", json=payload,
                )
            elif current.status_code == 404:
                response = await client.post(
                    f"{api_url}/v3/config/paths/add/{encoded_path}", json=payload,
                )
                if response.status_code == 400:
                    # Handle a concurrent request which created the same path.
                    current = await client.get(get_url)
                    try:
                        current_config = current.json()
                    except ValueError:
                        current_config = {}
                    if (current.status_code == 200
                            and all(current_config.get(key) == value for key, value in payload.items())):
                        return
            else:
                raise HTTPException(status_code=503, detail="Live media gateway rejected camera setup")
            if response.status_code not in {200, 201, 204}:
                raise HTTPException(status_code=503, detail="Live media gateway rejected camera setup")
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail="Live media gateway is unavailable") from exc


async def remove_media_source(camera_id: str) -> None:
    path = quote(media_path_name(camera_id), safe="")
    target = f"{settings.mediamtx_api_url.rstrip('/')}/v3/config/paths/delete/{path}"
    try:
        async with httpx.AsyncClient(timeout=5.0, auth=media_api_auth()) as client:
            response = await client.delete(target)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail="Live media gateway is unavailable") from exc
    if response.status_code not in {200, 404}:
        raise HTTPException(status_code=503, detail="Live media gateway could not remove camera setup")


def validate_asset_path(asset_path: str) -> str:
    if (not asset_path or asset_path.startswith(("/", "\\"))
            or "\\" in asset_path or "\x00" in asset_path
            or any(part in {".", ".."} for part in asset_path.split("/"))):
        raise HTTPException(status_code=404, detail="Live media asset not found")
    return asset_path


def rewrite_hls_playlist(content: str, *, media_path: str,
                         manifest_asset: str = "index.m3u8") -> str:
    """Keep playlist URIs relative so HLS stays behind any API proxy prefix.

    MediaMTX normally emits relative segment URIs, which already resolve through
    the proxied manifest. Absolute internal MediaMTX URIs are converted back to
    a safe relative path under the camera's HLS namespace.
    """
    import posixpath
    from urllib.parse import parse_qsl, unquote, urlencode, urlsplit as split_url

    def safe_query(query: str) -> str:
        values = [(key, value) for key, value in parse_qsl(query, keep_blank_values=True)
                  if key in {"_HLS_msn", "_HLS_part", "_HLS_skip"}]
        return urlencode(values)

    def public_uri(value: str) -> str:
        parsed = split_url(value.strip())
        raw_path = unquote(parsed.path)
        query = safe_query(parsed.query)
        marker = f"/{media_path}/"
        if marker in raw_path:
            suffix = raw_path.split(marker, 1)[1]
            current_dir = posixpath.dirname(manifest_asset)
            relative = posixpath.relpath(suffix, current_dir or ".")
            resolved = posixpath.normpath(posixpath.join(current_dir, relative))
            validate_asset_path(resolved)
            rewritten = quote(relative, safe="/._-~")
            return f"{rewritten}?{query}" if query else rewritten
        if not parsed.scheme and not raw_path.startswith("/") and not parsed.netloc:
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(manifest_asset), raw_path))
            validate_asset_path(resolved)
            rewritten = quote(raw_path, safe="/._-~")
            return f"{rewritten}?{query}" if query else rewritten
        if parsed.scheme.lower() == "data":
            return value
        raise HTTPException(status_code=502, detail="Live playlist contains an unsupported media URI")

    output: list[str] = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped:
            output.append(line)
        elif stripped.startswith("#"):
            # URI attributes occur in EXT-X-KEY, EXT-X-MAP and rendition tags.
            output.append(re.sub(
                r'URI="([^"]+)"',
                lambda match: f'URI="{public_uri(match.group(1))}"',
                line,
            ))
        else:
            output.append(public_uri(stripped))
    return "\n".join(output) + ("\n" if content.endswith("\n") else "")
