from __future__ import annotations

import re
from datetime import time
from typing import Literal
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from vigil.core.zones import validate_polygon


class SiteCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    timezone_name: str = Field(min_length=1, max_length=80)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value):
        value = value.strip()
        if len(value) < 2:
            raise ValueError("site name must contain at least 2 non-space characters")
        return value

    @field_validator("timezone_name")
    @classmethod
    def valid_timezone(cls, value):
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, TypeError) as exc:
            raise ValueError("timezone_name must be a valid IANA timezone") from exc
        return value


class SiteUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    timezone_name: str | None = Field(default=None, min_length=1, max_length=80)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value):
        if value is None:
            return value
        value = value.strip()
        if len(value) < 2:
            raise ValueError("site name must contain at least 2 non-space characters")
        return value

    @field_validator("timezone_name")
    @classmethod
    def valid_timezone(cls, value):
        if value is None:
            return value
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, TypeError) as exc:
            raise ValueError("timezone_name must be a valid IANA timezone") from exc
        return value


class CameraCreate(BaseModel):
    site_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=2, max_length=160)
    main_stream_url: str = Field(min_length=8, max_length=2048, repr=False)
    sub_stream_url: str | None = Field(default=None, max_length=2048, repr=False)
    transport: Literal["tcp", "udp"] = "tcp"
    inference_fps: int = Field(default=5, ge=1, le=10)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def clean_name(cls, value):
        return value.strip()

    @field_validator("main_stream_url", "sub_stream_url")
    @classmethod
    def validate_rtsp(cls, value):
        if value is None:
            return value
        if not re.match(r"^rtsps?://[^\s]+$", value, re.IGNORECASE):
            raise ValueError("camera stream must be an RTSP or RTSPS URL")
        try:
            parsed = urlsplit(value)
            host = parsed.hostname
            _ = parsed.port
        except ValueError as exc:
            raise ValueError("camera stream must be a valid RTSP or RTSPS URL") from exc
        if parsed.scheme.lower() not in {"rtsp", "rtsps"} or not host:
            raise ValueError("camera stream must include a valid RTSP server")
        return value


class CameraUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    main_stream_url: str | None = Field(default=None, min_length=8, max_length=2048, repr=False)
    sub_stream_url: str | None = Field(default=None, max_length=2048, repr=False)
    transport: Literal["tcp", "udp"] | None = None
    inference_fps: int | None = Field(default=None, ge=1, le=10)
    enabled: bool | None = None

    @field_validator("main_stream_url", "sub_stream_url")
    @classmethod
    def validate_rtsp(cls, value):
        if value is not None and not re.match(r"^rtsps?://[^\s]+$", value, re.IGNORECASE):
            raise ValueError("camera stream must be an RTSP or RTSPS URL")
        return value


class ScheduleWindowIn(BaseModel):
    day: Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
    start: str
    end: str

    @field_validator("start", "end")
    @classmethod
    def valid_time(cls, value):
        try:
            time.fromisoformat(value)
        except ValueError as exc:
            raise ValueError("time must use HH:MM format") from exc
        if len(value) != 5:
            raise ValueError("time must use HH:MM format")
        return value

    @model_validator(mode="after")
    def different_times(self):
        if self.start == self.end:
            raise ValueError("window start and end must differ")
        return self


class ScheduleCreate(BaseModel):
    site_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=2, max_length=160)
    timezone_name: str = Field(min_length=1, max_length=80)
    windows: list[ScheduleWindowIn] = Field(default_factory=list, max_length=70)

    @field_validator("timezone_name")
    @classmethod
    def valid_timezone(cls, value):
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, TypeError) as exc:
            raise ValueError("timezone_name must be a valid IANA timezone") from exc
        return value


class ScheduleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    windows: list[ScheduleWindowIn] | None = Field(default=None, max_length=70)


class ZoneCreate(BaseModel):
    camera_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=2, max_length=160)
    polygon: list[tuple[float, float]] = Field(min_length=3, max_length=64)
    sensitivity: Literal["low", "medium", "high"] = "medium"
    enabled: bool = True

    @field_validator("polygon")
    @classmethod
    def valid_polygon(cls, value):
        return list(validate_polygon(value))


class ZoneUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    polygon: list[tuple[float, float]] | None = Field(default=None, min_length=3, max_length=64)
    sensitivity: Literal["low", "medium", "high"] | None = None
    enabled: bool | None = None

    @field_validator("polygon")
    @classmethod
    def valid_polygon(cls, value):
        return list(validate_polygon(value)) if value is not None else value


class RuleCreate(BaseModel):
    zone_id: str = Field(min_length=1, max_length=128)
    schedule_id: str | None = Field(default=None, max_length=128)
    name: str = Field(min_length=2, max_length=160)
    classes: list[Literal["person", "car", "motorcycle", "truck", "bus"]] = Field(default_factory=lambda: ["person"], min_length=1, max_length=5)
    mode: Literal["always_restricted", "restricted_outside_hours"] = "always_restricted"
    dwell_seconds: float = Field(default=1.5, ge=0, le=3600)
    cooldown_seconds: float = Field(default=60, ge=0, le=86400)
    minimum_confidence: float = Field(default=0.5, ge=0, le=1)
    enabled: bool = True

    @model_validator(mode="after")
    def valid_schedule_mode(self):
        if self.mode == "restricted_outside_hours" and not self.schedule_id:
            raise ValueError("restricted_outside_hours requires schedule_id")
        if len(set(self.classes)) != len(self.classes):
            raise ValueError("classes must not contain duplicates")
        return self


class RuleUpdate(BaseModel):
    schedule_id: str | None = Field(default=None, max_length=128)
    name: str | None = Field(default=None, min_length=2, max_length=160)
    classes: list[Literal["person", "car", "motorcycle", "truck", "bus"]] | None = Field(default=None, min_length=1, max_length=5)
    mode: Literal["always_restricted", "restricted_outside_hours"] | None = None
    dwell_seconds: float | None = Field(default=None, ge=0, le=3600)
    cooldown_seconds: float | None = Field(default=None, ge=0, le=86400)
    minimum_confidence: float | None = Field(default=None, ge=0, le=1)
    enabled: bool | None = None

    @field_validator("classes")
    @classmethod
    def unique_classes(cls, value):
        if value is not None and len(set(value)) != len(value):
            raise ValueError("classes must not contain duplicates")
        return value


class EventDisposition(BaseModel):
    classification: Literal["genuine", "false_positive", "needs_investigation"] | None = None
    note: str | None = Field(default=None, max_length=1000)
    acknowledged: bool | None = None


class IncidentUpdate(BaseModel):
    status: Literal["open", "investigating", "closed"] | None = None
    classification: Literal["genuine", "false_positive", "needs_investigation"] | None = None
    note: str | None = Field(default=None, max_length=1000)


class OutputModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class SiteOut(OutputModel):
    id: str
    tenant_id: str
    name: str
    timezone_name: str
    enabled: bool


class CameraOut(OutputModel):
    id: str
    tenant_id: str
    site_id: str
    name: str
    transport: str
    inference_fps: int
    enabled: bool
    status: str
    last_frame_at: object | None
    stream_width: int | None
    stream_height: int | None
    effective_fps: float | None
    decode_errors: int
    reconnect_count: int
    main_stream_configured: bool = True
    sub_stream_configured: bool


class ScheduleOut(OutputModel):
    id: str
    tenant_id: str
    site_id: str
    name: str
    timezone_name: str
    windows: list[dict]


class ZoneOut(OutputModel):
    id: str
    tenant_id: str
    camera_id: str
    name: str
    polygon: list[list[float]]
    enabled: bool
    sensitivity: str


class RuleOut(OutputModel):
    id: str
    tenant_id: str
    zone_id: str
    schedule_id: str | None
    name: str
    classes: list[str]
    mode: str
    dwell_seconds: float
    cooldown_seconds: float
    minimum_confidence: float
    enabled: bool
