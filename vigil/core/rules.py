"""Explainable restricted-zone schedules, dwell and per-track cooldown rules."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from typing import Iterable, Mapping, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .events import ALLOWED_CLASSES, build_zone_entry_event
from .zones import Polygon, point_in_polygon, validate_polygon

DAYS = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}


def _parse_time(value: str) -> time:
    try:
        return time.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("schedule times must use HH:MM 24-hour format") from exc


@dataclass(frozen=True)
class ScheduleWindow:
    day: str
    start: str
    end: str

    def __post_init__(self):
        if self.day.lower() not in DAYS:
            raise ValueError("schedule day must be mon, tue, wed, thu, fri, sat, or sun")
        if _parse_time(self.start) == _parse_time(self.end):
            raise ValueError("schedule window start and end must differ")


@dataclass(frozen=True)
class WeeklySchedule:
    timezone_name: str
    windows: tuple[ScheduleWindow, ...] = ()

    def __post_init__(self):
        try:
            ZoneInfo(self.timezone_name)
        except (ZoneInfoNotFoundError, TypeError) as exc:
            raise ValueError("schedule must specify a valid IANA site timezone") from exc

    def is_permitted(self, instant: datetime) -> bool:
        """Whether local time falls in any permitted weekly window (end exclusive)."""
        if instant.tzinfo is None:
            raise ValueError("schedule evaluation requires a timezone-aware timestamp")
        local = instant.astimezone(ZoneInfo(self.timezone_name))
        minute = local.hour * 60 + local.minute + local.second / 60
        today = local.weekday()
        for window in self.windows:
            start = _parse_time(window.start)
            end = _parse_time(window.end)
            start_min = start.hour * 60 + start.minute
            end_min = end.hour * 60 + end.minute
            day = DAYS[window.day.lower()]
            if end_min > start_min:
                if today == day and start_min <= minute < end_min:
                    return True
            else:
                # Overnight interval belongs to the configured start day.
                previous = (today - 1) % 7
                if today == day and minute >= start_min:
                    return True
                if previous == day and minute < end_min:
                    return True
        return False


@dataclass(frozen=True)
class ZoneRule:
    tenant_id: str
    site_id: str
    camera_id: str
    zone_id: str
    rule_id: str
    polygon: Polygon
    classes: frozenset[str] = frozenset({"person"})
    dwell_seconds: float = 1.5
    cooldown_seconds: float = 60.0
    mode: str = "always_restricted"
    schedule: WeeklySchedule | None = None
    minimum_confidence: float = 0.5
    minimum_track_observations: int = 3
    enabled: bool = True

    def __post_init__(self):
        object.__setattr__(self, "polygon", validate_polygon(self.polygon))
        if not self.tenant_id or not self.site_id or not self.camera_id or not self.zone_id or not self.rule_id:
            raise ValueError("tenant, site, camera, zone and rule IDs are required")
        if not self.classes or not self.classes.issubset(ALLOWED_CLASSES):
            raise ValueError("classes must contain person and/or supported vehicle classes")
        if self.mode not in {"always_restricted", "restricted_outside_hours"}:
            raise ValueError("mode must be always_restricted or restricted_outside_hours")
        if self.mode == "restricted_outside_hours" and self.schedule is None:
            raise ValueError("outside-hours rule requires a site schedule")
        if self.dwell_seconds < 0 or self.cooldown_seconds < 0:
            raise ValueError("dwell and cooldown must be non-negative")
        if not 0 <= self.minimum_confidence <= 1:
            raise ValueError("minimum confidence must be between 0 and 1")
        if self.minimum_track_observations < 1:
            raise ValueError("minimum track observations must be positive")


@dataclass(frozen=True)
class TrackObservation:
    track_id: str
    object_class: str
    confidence: float
    footpoint: tuple[float, float]
    observed_at: datetime
    camera_time: datetime | None = None
    evidence: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self):
        if not self.track_id:
            raise ValueError("track_id is required")
        if self.observed_at.tzinfo is None:
            raise ValueError("observed_at must be timezone-aware server time")
        if self.camera_time is not None and self.camera_time.tzinfo is None:
            raise ValueError("camera_time must be timezone-aware when supplied")
        if self.object_class not in ALLOWED_CLASSES:
            raise ValueError("unsupported object class")
        if not 0 <= self.confidence <= 1:
            raise ValueError("confidence must be between 0 and 1")


@dataclass
class _TrackState:
    first_inside: datetime
    last_seen: datetime
    observations: int = 1
    emitted: bool = False


class ZoneRuleEngine:
    """In-memory evaluator; production persistence/replay is a later milestone."""
    def __init__(self, *, maximum_observation_gap_seconds: float = 3.0):
        self.maximum_observation_gap_seconds = maximum_observation_gap_seconds
        self._tracks: dict[tuple[str, str, str], _TrackState] = {}
        self._cooldowns: dict[tuple[str, str, str], datetime] = {}

    @staticmethod
    def _rule_active(rule: ZoneRule, instant: datetime) -> bool:
        if not rule.enabled:
            return False
        if rule.mode == "always_restricted":
            return True
        assert rule.schedule is not None
        return not rule.schedule.is_permitted(instant)

    def evaluate(self, rule: ZoneRule, observation: TrackObservation) -> dict | None:
        """Return one event after a qualifying continuous dwell, otherwise None."""
        if observation.object_class not in rule.classes or observation.confidence < rule.minimum_confidence:
            return None
        if not point_in_polygon(observation.footpoint, rule.polygon):
            self._tracks.pop((rule.camera_id, rule.zone_id, observation.track_id), None)
            return None
        key = (rule.camera_id, rule.zone_id, observation.track_id)
        state = self._tracks.get(key)
        if state is None or (observation.observed_at - state.last_seen).total_seconds() > self.maximum_observation_gap_seconds:
            state = _TrackState(observation.observed_at, observation.observed_at)
            self._tracks[key] = state
        else:
            if observation.observed_at < state.last_seen:
                return None
            state.last_seen = observation.observed_at
            state.observations += 1
        if state.emitted or not self._rule_active(rule, observation.observed_at):
            return None
        elapsed = (observation.observed_at - state.first_inside).total_seconds()
        cooldown_key = (rule.camera_id, rule.zone_id, observation.track_id)
        last_event = self._cooldowns.get(cooldown_key)
        if last_event and (observation.observed_at - last_event).total_seconds() < rule.cooldown_seconds:
            return None
        if elapsed < rule.dwell_seconds or state.observations < rule.minimum_track_observations:
            return None
        local_reason = "restricted zone entry"
        if rule.mode == "restricted_outside_hours":
            local_reason = "outside permitted operating hours"
        reason = (f"{observation.object_class.title()} entered zone {rule.zone_id}; "
                  f"{local_reason}; dwell {elapsed:.1f}s; confidence {observation.confidence:.2f}")
        event = build_zone_entry_event(
            tenant_id=rule.tenant_id, site_id=rule.site_id, camera_id=rule.camera_id,
            zone_id=rule.zone_id, rule_id=rule.rule_id, object_class=observation.object_class,
            track_id=observation.track_id, confidence=observation.confidence, reason=reason,
            server_time=observation.observed_at, camera_time=observation.camera_time,
            evidence=observation.evidence,
        )
        state.emitted = True
        self._cooldowns[cooldown_key] = observation.observed_at
        return event

    def expire(self, now: datetime, stale_after_seconds: float = 60.0) -> None:
        """Bound in-memory state; invoke periodically from the future worker."""
        if now.tzinfo is None:
            raise ValueError("expiry requires timezone-aware time")
        self._tracks = {key: state for key, state in self._tracks.items()
                        if (now - state.last_seen).total_seconds() <= stale_after_seconds}
        self._cooldowns = {key: at for key, at in self._cooldowns.items()
                           if (now - at).total_seconds() <= max(stale_after_seconds, 3600)}
