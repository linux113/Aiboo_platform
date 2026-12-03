"""Tenant-scoped, credential-safe camera worker configuration loader."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import logging
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from vigil.api.crypto import decrypt_stream_url
from vigil.api.models import Camera, RestrictedZone, Schedule, Site, ZoneRule as DbZoneRule
from vigil.core.rules import ScheduleWindow, WeeklySchedule, ZoneRule
from .worker import CameraRuntime

log = logging.getLogger("vigil.config_loader")


@dataclass(frozen=True)
class LoadedCamera:
    runtime: CameraRuntime
    fingerprint: str


def _fingerprint(camera: Camera, zones: list[RestrictedZone], rules: list[DbZoneRule],
                 schedules: dict[str, Schedule]) -> str:
    """Hash config values without placing plaintext stream URLs in diagnostics."""
    source_hash = hashlib.sha256(camera.main_stream_ciphertext.encode("utf-8")).hexdigest()
    data = {
        "camera": [camera.id, camera.tenant_id, camera.site_id, camera.transport,
                   camera.inference_fps, camera.enabled, source_hash],
        "zones": sorted((zone.id, zone.enabled, zone.polygon) for zone in zones),
        "rules": sorted((rule.id, rule.zone_id, rule.schedule_id, rule.name, rule.classes,
                         rule.mode, rule.dwell_seconds, rule.cooldown_seconds,
                         rule.minimum_confidence, rule.enabled) for rule in rules),
        "schedules": sorted((sid, schedule.timezone_name, schedule.windows) for sid, schedule in schedules.items()),
    }
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def load_camera_configs(session: Session, *, camera_id: str | None = None,
                        include_stream_url: bool = True,
                        decrypt: Callable[[str], str] = decrypt_stream_url) -> list[LoadedCamera]:
    """Load only enabled cameras with enabled rules, scoped by each tenant.

    A bad camera config is skipped independently; diagnostics contain only the
    camera's opaque ID and exception type, never the encrypted or decrypted URL.
    """
    loaded: list[LoadedCamera] = []
    camera_query = select(Camera).where(Camera.enabled.is_(True))
    if camera_id is not None:
        camera_query = camera_query.where(Camera.id == camera_id)
    cameras = session.scalars(camera_query.order_by(Camera.id)).all()
    for camera in cameras:
        try:
            tenant_id = str(camera.tenant_id)
            site = session.scalar(select(Site).where(
                Site.id == camera.site_id, Site.tenant_id == tenant_id, Site.enabled.is_(True),
            ))
            if not site:
                continue
            zones = session.scalars(select(RestrictedZone).where(
                RestrictedZone.camera_id == camera.id,
                RestrictedZone.tenant_id == tenant_id,
                RestrictedZone.enabled.is_(True),
            ).order_by(RestrictedZone.id)).all()
            zone_by_id = {str(zone.id): zone for zone in zones}
            if not zone_by_id:
                continue
            rules = session.scalars(select(DbZoneRule).where(
                DbZoneRule.tenant_id == tenant_id,
                DbZoneRule.zone_id.in_(list(zone_by_id)),
                DbZoneRule.enabled.is_(True),
            ).order_by(DbZoneRule.id)).all()
            rules = [rule for rule in rules if str(rule.zone_id) in zone_by_id]
            if not rules:
                continue

            schedules: dict[str, Schedule] = {}
            runtime_rules: list[ZoneRule] = []
            for rule in rules:
                zone = zone_by_id[str(rule.zone_id)]
                schedule = None
                if rule.schedule_id:
                    schedule_row = session.scalar(select(Schedule).where(
                        Schedule.id == rule.schedule_id,
                        Schedule.tenant_id == tenant_id,
                        Schedule.site_id == site.id,
                    ))
                    if not schedule_row:
                        raise ValueError("rule schedule is missing or outside the tenant site")
                    schedules[str(schedule_row.id)] = schedule_row
                    schedule = WeeklySchedule(
                        schedule_row.timezone_name,
                        tuple(ScheduleWindow(**window) for window in (schedule_row.windows or [])),
                    )
                runtime_rules.append(ZoneRule(
                    tenant_id=tenant_id, site_id=str(site.id), camera_id=str(camera.id),
                    zone_id=str(zone.id), rule_id=str(rule.id), polygon=tuple(tuple(point) for point in zone.polygon),
                    classes=frozenset(rule.classes), dwell_seconds=rule.dwell_seconds,
                    cooldown_seconds=rule.cooldown_seconds, mode=rule.mode, schedule=schedule,
                    minimum_confidence=rule.minimum_confidence, enabled=rule.enabled,
                ))

            runtime = CameraRuntime(
                tenant_id=tenant_id, site_id=str(site.id), camera_id=str(camera.id),
                stream_url=(decrypt(camera.main_stream_ciphertext) if include_stream_url
                            else "rtsp://redacted.invalid/config"), transport=camera.transport,
                inference_fps=camera.inference_fps, rules=tuple(runtime_rules),
            )
            loaded.append(LoadedCamera(runtime, _fingerprint(camera, zones, rules, schedules)))
        except Exception as exc:
            log.warning("Camera worker config skipped camera_id=%s error_type=%s", camera.id, type(exc).__name__)
    return loaded
