from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import redis
from urllib.parse import quote
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
import httpx
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import models
from .audit import record_audit
from .config import settings
from .crypto import decrypt_stream_url, encrypt_stream_url
from .db import Base, get_db, get_engine
from .live import (issue_live_grant, media_api_auth, media_path_name,
                  register_media_source, remove_media_source,
                  rewrite_hls_playlist, validate_asset_path, validate_live_grant)
from .schemas import (CameraCreate, CameraOut, CameraUpdate, EventDisposition,
                      IncidentUpdate, RuleCreate, RuleOut, RuleUpdate,
                      ScheduleCreate, ScheduleOut, ScheduleUpdate, SiteCreate, SiteOut,
                      SiteUpdate, ZoneCreate, ZoneOut, ZoneUpdate)
from .security import Principal, ReadAccess, WriteAccess
from vigil.engine.evidence import EvidenceStore


def _commit(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="A record with those identifiers already exists") from exc


def _site(db: Session, tenant_id: str, site_id: str) -> models.Site:
    row = db.scalar(select(models.Site).where(models.Site.id == site_id, models.Site.tenant_id == tenant_id))
    if not row:
        raise HTTPException(status_code=404, detail="Site not found in this workspace")
    return row


def _camera(db: Session, tenant_id: str, camera_id: str) -> models.Camera:
    row = db.scalar(select(models.Camera).where(models.Camera.id == camera_id, models.Camera.tenant_id == tenant_id))
    if not row:
        raise HTTPException(status_code=404, detail="Camera not found in this workspace")
    return row


def _zone(db: Session, tenant_id: str, zone_id: str) -> models.RestrictedZone:
    row = db.scalar(select(models.RestrictedZone).where(models.RestrictedZone.id == zone_id, models.RestrictedZone.tenant_id == tenant_id))
    if not row:
        raise HTTPException(status_code=404, detail="Zone not found in this workspace")
    return row


def _camera_json(camera: models.Camera) -> dict:
    return {
        "id": camera.id, "tenant_id": camera.tenant_id, "site_id": camera.site_id,
        "name": camera.name, "transport": camera.transport,
        "inference_fps": camera.inference_fps, "enabled": camera.enabled,
        "status": camera.status, "last_frame_at": camera.last_frame_at,
        "stream_width": camera.stream_width, "stream_height": camera.stream_height,
        "effective_fps": camera.effective_fps, "decode_errors": camera.decode_errors,
        "reconnect_count": camera.reconnect_count,
        "main_stream_configured": bool(camera.main_stream_ciphertext),
        "sub_stream_configured": bool(camera.sub_stream_ciphertext),
    }


def _schedule_json(row: models.Schedule) -> dict:
    return {"id": row.id, "tenant_id": row.tenant_id, "site_id": row.site_id,
            "name": row.name, "timezone_name": row.timezone_name, "windows": row.windows}


def _zone_json(row: models.RestrictedZone) -> dict:
    return {"id": row.id, "tenant_id": row.tenant_id, "camera_id": row.camera_id,
            "name": row.name, "polygon": row.polygon, "enabled": row.enabled,
            "sensitivity": row.sensitivity}


def _rule_json(row: models.ZoneRule) -> dict:
    return {"id": row.id, "tenant_id": row.tenant_id, "zone_id": row.zone_id,
            "schedule_id": row.schedule_id, "name": row.name, "classes": row.classes,
            "mode": row.mode, "dwell_seconds": row.dwell_seconds,
            "cooldown_seconds": row.cooldown_seconds,
            "minimum_confidence": row.minimum_confidence, "enabled": row.enabled}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # DB schema is managed only by Alembic; the API never auto-creates production tables.
    yield


app = FastAPI(title="VIGIL Management API", version="0.2.0", lifespan=lifespan)
if settings.cors_origins:
    app.add_middleware(CORSMiddleware, allow_origins=list(settings.cors_origins),
                       allow_credentials=False, allow_methods=["GET", "POST", "PATCH", "DELETE"],
                       allow_headers=["Authorization", "Content-Type"])


@app.exception_handler(RequestValidationError)
async def sanitized_validation_error(_request: Request, exc: RequestValidationError):
    # Pydantic errors normally echo rejected input. Camera stream URLs may carry
    # credentials, so never return submitted values or validator context.
    details = [{"loc": error.get("loc", ()), "msg": error.get("msg", "Invalid value"),
                "type": error.get("type", "value_error")} for error in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": details})


@app.get("/health/live")
def live():
    return {"status": "ok", "service": "vigil"}


@app.get("/health/ready")
def ready():
    try:
        get_engine().connect().close()
        if not settings.redis_url:
            raise RuntimeError("VIGIL_REDIS_URL is not configured")
        redis.Redis.from_url(settings.redis_url, socket_connect_timeout=2).ping()
        if settings.live_enabled:
            response = httpx.get(
                f"{settings.mediamtx_api_url.rstrip('/')}/v3/config/global/get",
                timeout=2.0, auth=media_api_auth(),
            )
            response.raise_for_status()
    except Exception as exc:
        raise HTTPException(status_code=503, detail="VIGIL database, Redis, or live-media dependency is not ready") from exc
    return {"status": "ready", "service": "vigil"}


@app.get("/api/v1/sites", response_model=list[SiteOut])
def list_sites(principal: Principal = ReadAccess, db: Session = Depends(get_db)):
    return db.scalars(select(models.Site).where(models.Site.tenant_id == principal.tenant_id).order_by(models.Site.name)).all()


@app.post("/api/v1/sites", response_model=SiteOut, status_code=status.HTTP_201_CREATED)
def create_site(body: SiteCreate, request: Request, principal: Principal = WriteAccess, db: Session = Depends(get_db)):
    row = models.Site(tenant_id=principal.tenant_id, name=body.name, timezone_name=body.timezone_name)
    db.add(row)
    db.flush()
    record_audit(db, principal, request, "site.created", "site", row.id,
                 {"name": row.name, "timezone_name": row.timezone_name})
    _commit(db)
    db.refresh(row)
    return row


@app.patch("/api/v1/sites/{site_id}", response_model=SiteOut)
def update_site(site_id: str, body: SiteUpdate, request: Request,
                principal: Principal = WriteAccess, db: Session = Depends(get_db)):
    row = _site(db, principal.tenant_id, site_id)
    changes = body.model_dump(exclude_unset=True)
    if changes.get("timezone_name") and changes["timezone_name"] != row.timezone_name:
        scheduled = db.scalar(select(models.Schedule.id).where(
            models.Schedule.site_id == row.id,
            models.Schedule.tenant_id == principal.tenant_id,
        ).limit(1))
        if scheduled:
            raise HTTPException(status_code=409, detail="Update or remove the site's schedules before changing its timezone")
        row.timezone_name = changes["timezone_name"]
    if changes.get("name") is not None:
        row.name = changes["name"]
    record_audit(db, principal, request, "site.updated", "site", row.id,
                 {"fields": sorted(changes)})
    _commit(db)
    db.refresh(row)
    return row


@app.delete("/api/v1/sites/{site_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_site(site_id: str, request: Request, principal: Principal = WriteAccess,
                db: Session = Depends(get_db)):
    row = _site(db, principal.tenant_id, site_id)
    has_camera = db.scalar(select(models.Camera.id).where(
        models.Camera.site_id == row.id,
        models.Camera.tenant_id == principal.tenant_id,
    ).limit(1))
    has_schedule = db.scalar(select(models.Schedule.id).where(
        models.Schedule.site_id == row.id,
        models.Schedule.tenant_id == principal.tenant_id,
    ).limit(1))
    if has_camera or has_schedule:
        raise HTTPException(status_code=409, detail="Remove the site's cameras and schedules before deleting the site")
    record_audit(db, principal, request, "site.deleted", "site", row.id, {"name": row.name})
    db.delete(row)
    _commit(db)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.post("/api/v1/cameras/{camera_id}/live-session")
async def create_live_session(camera_id: str, request: Request,
                              principal: Principal = ReadAccess,
                              db: Session = Depends(get_db)):
    camera = _camera(db, principal.tenant_id, camera_id)
    if not settings.live_enabled:
        raise HTTPException(status_code=503, detail="VIGIL live viewing is disabled")
    if not camera.enabled:
        raise HTTPException(status_code=409, detail="Enable the camera before starting live viewing")
    if not camera.main_stream_ciphertext:
        raise HTTPException(status_code=409, detail="Camera has no configured main stream")
    try:
        source_url = decrypt_stream_url(camera.main_stream_ciphertext)
    except ValueError as exc:
        raise HTTPException(status_code=503, detail="Stored camera credentials could not be accessed") from exc
    token, path_name, ttl = issue_live_grant(
        user_id=principal.user_id, tenant_id=principal.tenant_id,
        camera_id=camera.id, ciphertext=camera.main_stream_ciphertext,
    )
    await register_media_source(path=path_name, source_url=source_url,
                                transport=camera.transport)
    record_audit(db, principal, request, "camera.live_session_issued", "camera", camera.id,
                 {"expires_in_seconds": ttl})
    _commit(db)
    return JSONResponse(
        status_code=201,
        content={"token": token, "manifest_url": f"/live/{camera.id}/index.m3u8",
                 "expires_in": ttl},
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@app.get("/api/v1/live/{camera_id}/{asset_path:path}")
async def proxy_live_asset(camera_id: str, asset_path: str, request: Request,
                           authorization: str | None = Header(default=None),
                           db: Session = Depends(get_db)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Live viewing session required")
    camera = db.scalar(select(models.Camera).where(
        models.Camera.id == camera_id,
        models.Camera.enabled.is_(True),
    ))
    if not camera or not settings.live_enabled:
        raise HTTPException(status_code=404, detail="Live media asset not found")
    claims = validate_live_grant(
        authorization[7:].strip(), camera_id=camera.id,
        ciphertext=camera.main_stream_ciphertext,
    )
    if claims.get("tenant") != camera.tenant_id:
        raise HTTPException(status_code=404, detail="Live media asset not found")
    safe_asset = validate_asset_path(asset_path)
    media_path = media_path_name(camera.id)
    encoded_asset = quote(safe_asset, safe="/._-~")
    upstream_url = (f"{settings.mediamtx_hls_url.rstrip('/')}/{media_path}/"
                    f"{encoded_asset}")
    allowed_query = [(key, value) for key, value in request.query_params.multi_items()
                     if key in {"_HLS_msn", "_HLS_part", "_HLS_skip"}]
    client = httpx.AsyncClient(timeout=httpx.Timeout(25.0, connect=5.0))
    try:
        upstream_request = client.build_request(
            "GET", upstream_url, params=allowed_query,
            headers={"Range": request.headers["range"]} if request.headers.get("range") else {},
        )
        upstream = await client.send(upstream_request, stream=True)
    except httpx.HTTPError as exc:
        await client.aclose()
        raise HTTPException(status_code=503, detail="Live media gateway is unavailable") from exc
    if upstream.status_code != 200 and upstream.status_code != 206:
        await upstream.aclose(); await client.aclose()
        raise HTTPException(status_code=503, detail="Live stream is not currently available")

    content_type = upstream.headers.get("content-type", "application/octet-stream")
    headers = {"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"}
    if upstream.status_code == 206 and upstream.headers.get("content-range"):
        headers["Content-Range"] = upstream.headers["content-range"]
    if asset_path.lower().endswith(".m3u8") or "mpegurl" in content_type.lower():
        try:
            payload = bytearray()
            async for chunk in upstream.aiter_bytes():
                payload.extend(chunk)
                if len(payload) > 1_000_000:
                    raise HTTPException(status_code=502, detail="Live playlist exceeded the allowed size")
            rewritten = rewrite_hls_playlist(
                bytes(payload).decode("utf-8"), media_path=media_path, manifest_asset=safe_asset,
            )
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=502, detail="Live playlist could not be read") from exc
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=503, detail="Live playlist could not be read") from exc
        finally:
            await upstream.aclose()
            await client.aclose()
        return Response(content=rewritten, media_type="application/vnd.apple.mpegurl",
                        headers=headers)

    async def relay():
        try:
            async for chunk in upstream.aiter_raw():
                yield chunk
        finally:
            await upstream.aclose()
            await client.aclose()

    if content_type:
        headers["Content-Type"] = content_type
    return StreamingResponse(relay(), status_code=upstream.status_code, headers=headers)


@app.get("/api/v1/cameras", response_model=list[CameraOut])
def list_cameras(principal: Principal = ReadAccess, db: Session = Depends(get_db)):
    rows = db.scalars(select(models.Camera).where(models.Camera.tenant_id == principal.tenant_id).order_by(models.Camera.name)).all()
    return [_camera_json(row) for row in rows]


@app.post("/api/v1/cameras", response_model=CameraOut, status_code=status.HTTP_201_CREATED)
def create_camera(body: CameraCreate, request: Request, principal: Principal = WriteAccess, db: Session = Depends(get_db)):
    _site(db, principal.tenant_id, body.site_id)
    row = models.Camera(
        tenant_id=principal.tenant_id, site_id=body.site_id, name=body.name.strip(),
        main_stream_ciphertext=encrypt_stream_url(body.main_stream_url),
        sub_stream_ciphertext=encrypt_stream_url(body.sub_stream_url) if body.sub_stream_url else None,
        transport=body.transport, inference_fps=body.inference_fps, enabled=body.enabled,
    )
    db.add(row)
    db.flush()
    record_audit(db, principal, request, "camera.created", "camera", row.id,
                 {"site_id": row.site_id, "name": row.name, "transport": row.transport})
    _commit(db)
    db.refresh(row)
    return _camera_json(row)


@app.patch("/api/v1/cameras/{camera_id}", response_model=CameraOut)
def update_camera(camera_id: str, body: CameraUpdate, request: Request,
                  principal: Principal = WriteAccess, db: Session = Depends(get_db)):
    row = _camera(db, principal.tenant_id, camera_id)
    changes = body.model_dump(exclude_unset=True)
    if changes.get("name") is not None:
        row.name = changes["name"].strip()
    if changes.get("main_stream_url") is not None:
        row.main_stream_ciphertext = encrypt_stream_url(changes["main_stream_url"])
    if "sub_stream_url" in changes:
        row.sub_stream_ciphertext = encrypt_stream_url(changes["sub_stream_url"]) if changes["sub_stream_url"] else None
    for key in ("transport", "inference_fps", "enabled"):
        if changes.get(key) is not None:
            setattr(row, key, changes[key])
    record_audit(db, principal, request, "camera.updated", "camera", row.id,
                 {"fields": sorted(key for key in changes if "stream" not in key)})
    _commit(db)
    db.refresh(row)
    return _camera_json(row)


@app.delete("/api/v1/cameras/{camera_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_camera(camera_id: str, request: Request, principal: Principal = WriteAccess,
                        db: Session = Depends(get_db)):
    row = _camera(db, principal.tenant_id, camera_id)
    has_zone = db.scalar(select(models.RestrictedZone.id).where(
        models.RestrictedZone.camera_id == row.id,
        models.RestrictedZone.tenant_id == principal.tenant_id,
    ).limit(1))
    if has_zone:
        raise HTTPException(status_code=409, detail="Remove the camera's zones and rules before deleting the camera")
    if settings.live_enabled:
        await remove_media_source(row.id)
    record_audit(db, principal, request, "camera.deleted", "camera", row.id, {"name": row.name})
    db.delete(row)
    _commit(db)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get("/api/v1/schedules", response_model=list[ScheduleOut])
def list_schedules(principal: Principal = ReadAccess, db: Session = Depends(get_db)):
    rows = db.scalars(select(models.Schedule).where(models.Schedule.tenant_id == principal.tenant_id).order_by(models.Schedule.name)).all()
    return [_schedule_json(row) for row in rows]


@app.post("/api/v1/schedules", response_model=ScheduleOut, status_code=status.HTTP_201_CREATED)
def create_schedule(body: ScheduleCreate, request: Request, principal: Principal = WriteAccess,
                    db: Session = Depends(get_db)):
    site = _site(db, principal.tenant_id, body.site_id)
    # A schedule follows the site's timezone to avoid ambiguous operating-hours rules.
    if body.timezone_name != site.timezone_name:
        raise HTTPException(status_code=422, detail="Schedule timezone must match the selected site's timezone")
    row = models.Schedule(tenant_id=principal.tenant_id, site_id=body.site_id,
                          name=body.name.strip(), timezone_name=body.timezone_name,
                          windows=[window.model_dump() for window in body.windows])
    db.add(row)
    db.flush()
    record_audit(db, principal, request, "schedule.created", "schedule", row.id,
                 {"site_id": row.site_id, "name": row.name, "window_count": len(row.windows)})
    _commit(db)
    db.refresh(row)
    return _schedule_json(row)


@app.patch("/api/v1/schedules/{schedule_id}", response_model=ScheduleOut)
def update_schedule(schedule_id: str, body: ScheduleUpdate, request: Request,
                    principal: Principal = WriteAccess, db: Session = Depends(get_db)):
    row = db.scalar(select(models.Schedule).where(models.Schedule.id == schedule_id,
                                                  models.Schedule.tenant_id == principal.tenant_id))
    if not row:
        raise HTTPException(status_code=404, detail="Schedule not found in this workspace")
    changes = body.model_dump(exclude_unset=True)
    if changes.get("name") is not None:
        row.name = changes["name"].strip()
    if changes.get("windows") is not None:
        row.windows = [window.model_dump() for window in body.windows or []]
    record_audit(db, principal, request, "schedule.updated", "schedule", row.id,
                 {"fields": sorted(changes)})
    _commit(db)
    db.refresh(row)
    return _schedule_json(row)


@app.delete("/api/v1/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(schedule_id: str, request: Request,
                    principal: Principal = WriteAccess, db: Session = Depends(get_db)):
    row = db.scalar(select(models.Schedule).where(models.Schedule.id == schedule_id,
                                                  models.Schedule.tenant_id == principal.tenant_id))
    if not row:
        raise HTTPException(status_code=404, detail="Schedule not found in this workspace")
    used = db.scalar(select(models.ZoneRule.id).where(
        models.ZoneRule.schedule_id == row.id,
        models.ZoneRule.tenant_id == principal.tenant_id,
    ).limit(1))
    if used:
        raise HTTPException(status_code=409, detail="Update or remove rules using this schedule before deleting it")
    record_audit(db, principal, request, "schedule.deleted", "schedule", row.id,
                 {"site_id": row.site_id, "name": row.name})
    db.delete(row)
    _commit(db)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get("/api/v1/zones", response_model=list[ZoneOut])
def list_zones(principal: Principal = ReadAccess, db: Session = Depends(get_db)):
    rows = db.scalars(select(models.RestrictedZone).where(models.RestrictedZone.tenant_id == principal.tenant_id).order_by(models.RestrictedZone.name)).all()
    return [_zone_json(row) for row in rows]


@app.post("/api/v1/zones", response_model=ZoneOut, status_code=status.HTTP_201_CREATED)
def create_zone(body: ZoneCreate, request: Request, principal: Principal = WriteAccess,
                db: Session = Depends(get_db)):
    camera = _camera(db, principal.tenant_id, body.camera_id)
    enabled_count = len(db.scalars(select(models.RestrictedZone.id).where(
        models.RestrictedZone.tenant_id == principal.tenant_id,
        models.RestrictedZone.camera_id == camera.id,
        models.RestrictedZone.enabled.is_(True),
    )).all())
    if body.enabled and enabled_count >= 10:
        raise HTTPException(status_code=409, detail="A camera can have at most 10 enabled restricted zones")
    row = models.RestrictedZone(tenant_id=principal.tenant_id, camera_id=camera.id,
                                name=body.name.strip(), polygon=[list(point) for point in body.polygon],
                                sensitivity=body.sensitivity, enabled=body.enabled)
    db.add(row)
    db.flush()
    record_audit(db, principal, request, "zone.created", "zone", row.id,
                 {"camera_id": camera.id, "name": row.name, "sensitivity": row.sensitivity})
    _commit(db)
    db.refresh(row)
    return _zone_json(row)


@app.patch("/api/v1/zones/{zone_id}", response_model=ZoneOut)
def update_zone(zone_id: str, body: ZoneUpdate, request: Request,
                principal: Principal = WriteAccess, db: Session = Depends(get_db)):
    row = _zone(db, principal.tenant_id, zone_id)
    changes = body.model_dump(exclude_unset=True)
    if changes.get("enabled") is True and not row.enabled:
        enabled_count = len(db.scalars(select(models.RestrictedZone.id).where(
            models.RestrictedZone.tenant_id == principal.tenant_id,
            models.RestrictedZone.camera_id == row.camera_id,
            models.RestrictedZone.enabled.is_(True),
        )).all())
        if enabled_count >= 10:
            raise HTTPException(status_code=409, detail="A camera can have at most 10 enabled restricted zones")
    if changes.get("name") is not None:
        row.name = changes["name"].strip()
    if changes.get("polygon") is not None:
        row.polygon = [list(point) for point in changes["polygon"]]
    for key in ("enabled", "sensitivity"):
        if changes.get(key) is not None:
            setattr(row, key, changes[key])
    record_audit(db, principal, request, "zone.updated", "zone", row.id,
                 {"fields": sorted(changes)})
    _commit(db)
    db.refresh(row)
    return _zone_json(row)


@app.delete("/api/v1/zones/{zone_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_zone(zone_id: str, request: Request, principal: Principal = WriteAccess,
                db: Session = Depends(get_db)):
    row = _zone(db, principal.tenant_id, zone_id)
    has_rule = db.scalar(select(models.ZoneRule.id).where(
        models.ZoneRule.zone_id == row.id,
        models.ZoneRule.tenant_id == principal.tenant_id,
    ).limit(1))
    if has_rule:
        raise HTTPException(status_code=409, detail="Remove the zone's rules before deleting the zone")
    record_audit(db, principal, request, "zone.deleted", "zone", row.id, {"name": row.name})
    db.delete(row)
    _commit(db)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get("/api/v1/rules", response_model=list[RuleOut])
def list_rules(principal: Principal = ReadAccess, db: Session = Depends(get_db)):
    rows = db.scalars(select(models.ZoneRule).where(models.ZoneRule.tenant_id == principal.tenant_id).order_by(models.ZoneRule.name)).all()
    return [_rule_json(row) for row in rows]


@app.post("/api/v1/rules", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
def create_rule(body: RuleCreate, request: Request, principal: Principal = WriteAccess,
                db: Session = Depends(get_db)):
    zone = _zone(db, principal.tenant_id, body.zone_id)
    schedule_id = body.schedule_id
    if schedule_id:
        schedule = db.scalar(select(models.Schedule).where(
            models.Schedule.id == schedule_id, models.Schedule.tenant_id == principal.tenant_id))
        if not schedule:
            raise HTTPException(status_code=404, detail="Schedule not found in this workspace")
        camera = _camera(db, principal.tenant_id, zone.camera_id)
        if camera.site_id != schedule.site_id:
            raise HTTPException(status_code=422, detail="Rule schedule must belong to the zone's camera site")
    row = models.ZoneRule(
        tenant_id=principal.tenant_id, zone_id=zone.id, schedule_id=schedule_id,
        name=body.name.strip(), classes=list(dict.fromkeys(body.classes)), mode=body.mode,
        dwell_seconds=body.dwell_seconds, cooldown_seconds=body.cooldown_seconds,
        minimum_confidence=body.minimum_confidence, enabled=body.enabled,
    )
    db.add(row)
    db.flush()
    record_audit(db, principal, request, "rule.created", "rule", row.id,
                 {"zone_id": zone.id, "mode": row.mode, "classes": row.classes})
    _commit(db)
    db.refresh(row)
    return _rule_json(row)


@app.patch("/api/v1/rules/{rule_id}", response_model=RuleOut)
def update_rule(rule_id: str, body: RuleUpdate, request: Request,
                principal: Principal = WriteAccess, db: Session = Depends(get_db)):
    row = db.scalar(select(models.ZoneRule).where(models.ZoneRule.id == rule_id,
                                                  models.ZoneRule.tenant_id == principal.tenant_id))
    if not row:
        raise HTTPException(status_code=404, detail="Rule not found in this workspace")
    changes = body.model_dump(exclude_unset=True)
    effective_mode = changes.get("mode", row.mode)
    effective_schedule_id = changes.get("schedule_id", row.schedule_id)
    if effective_mode == "restricted_outside_hours" and not effective_schedule_id:
        raise HTTPException(status_code=422, detail="restricted_outside_hours requires a site schedule")
    if effective_schedule_id:
        schedule = db.scalar(select(models.Schedule).where(
            models.Schedule.id == effective_schedule_id, models.Schedule.tenant_id == principal.tenant_id))
        if not schedule:
            raise HTTPException(status_code=404, detail="Schedule not found in this workspace")
        zone = _zone(db, principal.tenant_id, row.zone_id)
        camera = _camera(db, principal.tenant_id, zone.camera_id)
        if camera.site_id != schedule.site_id:
            raise HTTPException(status_code=422, detail="Rule schedule must belong to the zone's camera site")
    for key, value in changes.items():
        if key == "name" and value is not None:
            value = value.strip()
        if key == "classes" and value is not None:
            value = list(dict.fromkeys(value))
        setattr(row, key, value)
    record_audit(db, principal, request, "rule.updated", "rule", row.id,
                 {"fields": sorted(changes)})
    _commit(db)
    db.refresh(row)
    return _rule_json(row)


@app.delete("/api/v1/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(rule_id: str, request: Request, principal: Principal = WriteAccess,
                db: Session = Depends(get_db)):
    row = db.scalar(select(models.ZoneRule).where(models.ZoneRule.id == rule_id,
                                                  models.ZoneRule.tenant_id == principal.tenant_id))
    if not row:
        raise HTTPException(status_code=404, detail="Rule not found in this workspace")
    record_audit(db, principal, request, "rule.deleted", "rule", row.id, {"name": row.name})
    db.delete(row)
    _commit(db)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get("/api/v1/events")
def list_events(limit: int = 100, principal: Principal = ReadAccess, db: Session = Depends(get_db)):
    bounded = min(max(limit, 1), 500)
    rows = db.scalars(select(models.SecurityEvent).where(
        models.SecurityEvent.tenant_id == principal.tenant_id
    ).order_by(models.SecurityEvent.occurred_at.desc()).limit(bounded)).all()
    return [{"event_id": row.event_id, "event_type": row.event_type,
             "severity": row.severity, "occurred_at": row.occurred_at,
             "site_id": row.site_id, "camera_id": row.camera_id,
             "zone_id": row.zone_id, "payload": row.payload,
             "evidence": {"snapshot": bool((row.payload or {}).get("evidence", {}).get("snapshot_key")),
                          "clip": bool((row.payload or {}).get("evidence", {}).get("clip_key"))},
             "acknowledged": row.acknowledged, "classification": row.classification,
             "operator_note": row.operator_note,
             "delivery_state": row.delivery_state} for row in rows]


@app.get("/api/v1/deliveries/dead-letter")
def list_dead_letter_deliveries(limit: int = 100, principal: Principal = ReadAccess,
                               db: Session = Depends(get_db)):
    bounded = min(max(limit, 1), 500)
    rows = db.scalars(select(models.SecurityEvent).where(
        models.SecurityEvent.tenant_id == principal.tenant_id,
        models.SecurityEvent.delivery_state == "dead_letter",
    ).order_by(models.SecurityEvent.updated_at.desc()).limit(bounded)).all()
    return [{"event_id": row.event_id, "site_id": row.site_id, "camera_id": row.camera_id,
             "zone_id": row.zone_id, "occurred_at": row.occurred_at,
             "delivery_attempts": row.delivery_attempts,
             "last_delivery_error": row.last_delivery_error} for row in rows]


@app.post("/api/v1/deliveries/{event_id}/replay")
def replay_dead_letter_delivery(event_id: str, request: Request,
                                principal: Principal = WriteAccess, db: Session = Depends(get_db)):
    row = db.scalar(select(models.SecurityEvent).where(
        models.SecurityEvent.event_id == event_id,
        models.SecurityEvent.tenant_id == principal.tenant_id,
        models.SecurityEvent.delivery_state == "dead_letter",
    ))
    if not row:
        raise HTTPException(status_code=404, detail="Dead-letter event not found in this workspace")
    previous_attempts = row.delivery_attempts
    row.delivery_state = "queued"
    row.delivery_attempts = 0
    row.next_delivery_at = datetime.now(timezone.utc)
    row.last_delivery_error = None
    record_audit(db, principal, request, "delivery.replayed", "event", row.event_id,
                 {"previous_attempts": previous_attempts})
    _commit(db)
    return {"event_id": row.event_id, "delivery_state": row.delivery_state, "replayed": True}


@app.get("/api/v1/events/{event_id}/evidence/{kind}")
def get_event_evidence(event_id: str, kind: str, request: Request,
                       principal: Principal = ReadAccess, db: Session = Depends(get_db)):
    if kind not in {"snapshot", "clip"}:
        raise HTTPException(status_code=404, detail="Evidence artifact not found")
    row = db.scalar(select(models.SecurityEvent).where(
        models.SecurityEvent.event_id == event_id,
        models.SecurityEvent.tenant_id == principal.tenant_id,
    ))
    if not row:
        raise HTTPException(status_code=404, detail="Evidence artifact not found")
    evidence = (row.payload or {}).get("evidence") or {}
    evidence_key = evidence.get(f"{kind}_key")
    if not isinstance(evidence_key, str):
        raise HTTPException(status_code=404, detail="Evidence artifact not found")
    try:
        expected_key = EvidenceStore.evidence_key(principal.tenant_id, event_id, kind)
    except (ValueError, TypeError):
        raise HTTPException(status_code=404, detail="Evidence artifact not found")
    if evidence_key != expected_key:
        raise HTTPException(status_code=404, detail="Evidence artifact not found")
    if not settings.evidence_encryption_key:
        raise HTTPException(status_code=503, detail="Evidence access is not configured")
    try:
        artifact = EvidenceStore(settings.evidence_dir, settings.evidence_encryption_key).read(evidence_key)
    except (FileNotFoundError, ValueError, OSError):
        raise HTTPException(status_code=404, detail="Evidence artifact not found")
    record_audit(db, principal, request, "evidence.downloaded", "event", row.id, {"kind": kind})
    _commit(db)
    content_type = "image/jpeg" if kind == "snapshot" else "video/mp4"
    extension = "jpg" if kind == "snapshot" else "mp4"
    return Response(
        content=artifact,
        media_type=content_type,
        headers={
            "Content-Disposition": f'inline; filename="vigil_event_{kind}.{extension}"',
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.patch("/api/v1/events/{event_id}")
def update_event(event_id: str, body: EventDisposition, request: Request,
                 principal: Principal = WriteAccess, db: Session = Depends(get_db)):
    row = db.scalar(select(models.SecurityEvent).where(
        models.SecurityEvent.event_id == event_id,
        models.SecurityEvent.tenant_id == principal.tenant_id,
    ))
    if not row:
        raise HTTPException(status_code=404, detail="Event not found in this workspace")
    changes = body.model_dump(exclude_unset=True)
    if changes.get("acknowledged") is True and not row.acknowledged:
        row.acknowledged = True
        row.acknowledged_by = principal.user_id
        row.acknowledged_at = datetime.now(timezone.utc)
    elif changes.get("acknowledged") is False:
        row.acknowledged = False
        row.acknowledged_by = None
        row.acknowledged_at = None
    if "classification" in changes:
        row.classification = changes["classification"]
    if "note" in changes:
        row.operator_note = changes["note"]
    record_audit(db, principal, request, "event.disposition_updated", "event", row.event_id,
                 {"fields": sorted(changes)})
    _commit(db)
    db.refresh(row)
    return {"event_id": row.event_id, "acknowledged": row.acknowledged,
            "classification": row.classification, "operator_note": row.operator_note}


@app.get("/api/v1/incidents")
def list_incidents(limit: int = 100, principal: Principal = ReadAccess, db: Session = Depends(get_db)):
    bounded = min(max(limit, 1), 500)
    rows = db.scalars(select(models.Incident).where(
        models.Incident.tenant_id == principal.tenant_id
    ).order_by(models.Incident.last_event_at.desc()).limit(bounded)).all()
    return [{"id": row.id, "site_id": row.site_id, "camera_id": row.camera_id,
             "zone_id": row.zone_id, "status": row.status,
             "classification": row.classification, "first_event_at": row.first_event_at,
             "last_event_at": row.last_event_at, "closed_at": row.closed_at,
             "note": row.note} for row in rows]


@app.patch("/api/v1/incidents/{incident_id}")
def update_incident(incident_id: str, body: IncidentUpdate, request: Request,
                    principal: Principal = WriteAccess, db: Session = Depends(get_db)):
    row = db.scalar(select(models.Incident).where(
        models.Incident.id == incident_id, models.Incident.tenant_id == principal.tenant_id))
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found in this workspace")
    changes = body.model_dump(exclude_unset=True)
    if changes.get("status") is not None:
        row.status = changes["status"]
        row.closed_at = datetime.now(timezone.utc) if row.status == "closed" else None
    if "classification" in changes:
        row.classification = changes["classification"]
    if "note" in changes:
        row.note = changes["note"]
    record_audit(db, principal, request, "incident.updated", "incident", row.id,
                 {"fields": sorted(changes)})
    _commit(db)
    db.refresh(row)
    return {"id": row.id, "status": row.status, "classification": row.classification,
            "closed_at": row.closed_at, "note": row.note}


@app.get("/api/v1/audit")
def list_audit(limit: int = 100, principal: Principal = ReadAccess, db: Session = Depends(get_db)):
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required to view audit entries")
    bounded = min(max(limit, 1), 500)
    rows = db.scalars(select(models.AuditEntry).where(
        models.AuditEntry.tenant_id == principal.tenant_id
    ).order_by(models.AuditEntry.created_at.desc()).limit(bounded)).all()
    return [{"id": row.id, "actor_id": row.actor_id, "action": row.action,
             "resource_type": row.resource_type, "resource_id": row.resource_id,
             "details": row.details, "created_at": row.created_at,
             "remote_address": row.remote_address} for row in rows]
