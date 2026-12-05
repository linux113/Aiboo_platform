from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.types import JSON
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base

JSON_VALUE = JSON().with_variant(JSONB, "postgresql")


def new_id() -> str:
    return str(uuid4())


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class TenantRow(Base):
    __abstract__ = True
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class Site(TenantRow):
    __tablename__ = "sites"
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    timezone_name: Mapped[str] = mapped_column(String(80), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_site_tenant_name"),)


class Camera(TenantRow):
    __tablename__ = "cameras"
    site_id: Mapped[str] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    main_stream_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    sub_stream_ciphertext: Mapped[str | None] = mapped_column(Text, nullable=True)
    transport: Mapped[str] = mapped_column(String(8), default="tcp", nullable=False)
    inference_fps: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="offline", nullable=False)
    last_frame_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    stream_width: Mapped[int | None] = mapped_column(Integer, nullable=True)
    stream_height: Mapped[int | None] = mapped_column(Integer, nullable=True)
    effective_fps: Mapped[float | None] = mapped_column(Float, nullable=True)
    decode_errors: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    reconnect_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    __table_args__ = (UniqueConstraint("tenant_id", "site_id", "name", name="uq_camera_site_name"),)


class Schedule(TenantRow):
    __tablename__ = "schedules"
    site_id: Mapped[str] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    timezone_name: Mapped[str] = mapped_column(String(80), nullable=False)
    windows: Mapped[list] = mapped_column(JSON_VALUE, nullable=False, default=list)
    __table_args__ = (UniqueConstraint("tenant_id", "site_id", "name", name="uq_schedule_site_name"),)


class RestrictedZone(TenantRow):
    __tablename__ = "restricted_zones"
    camera_id: Mapped[str] = mapped_column(ForeignKey("cameras.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    polygon: Mapped[list] = mapped_column(JSON_VALUE, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    sensitivity: Mapped[str] = mapped_column(String(8), default="medium", nullable=False)
    __table_args__ = (UniqueConstraint("tenant_id", "camera_id", "name", name="uq_zone_camera_name"),)


class ZoneRule(TenantRow):
    __tablename__ = "zone_rules"
    zone_id: Mapped[str] = mapped_column(ForeignKey("restricted_zones.id", ondelete="CASCADE"), nullable=False, index=True)
    schedule_id: Mapped[str | None] = mapped_column(ForeignKey("schedules.id", ondelete="SET NULL"), nullable=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    classes: Mapped[list] = mapped_column(JSON_VALUE, nullable=False, default=lambda: ["person"])
    mode: Mapped[str] = mapped_column(String(32), nullable=False, default="always_restricted")
    dwell_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=1.5)
    cooldown_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=60)
    minimum_confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class SecurityEvent(TenantRow):
    __tablename__ = "security_events"
    event_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    acknowledged_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    classification: Mapped[str | None] = mapped_column(String(32), nullable=True)
    operator_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    site_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    camera_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    zone_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    payload: Mapped[dict] = mapped_column(JSON_VALUE, nullable=False)
    delivery_state: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    delivery_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_delivery_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    evidence_purged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    last_delivery_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    stream_state: Mapped[str] = mapped_column(String(16), default="pending", nullable=False)
    stream_delivery_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    stream_last_delivery_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class Incident(TenantRow):
    __tablename__ = "incidents"
    site_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    camera_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    zone_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    classification: Mapped[str | None] = mapped_column(String(32), nullable=True)
    first_event_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_event_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)


class AuditEntry(TenantRow):
    __tablename__ = "audit_entries"
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    details: Mapped[dict] = mapped_column(JSON_VALUE, nullable=False, default=dict)
    remote_address: Mapped[str | None] = mapped_column(String(64), nullable=True)


Index("ix_event_tenant_created", SecurityEvent.tenant_id, SecurityEvent.occurred_at)
