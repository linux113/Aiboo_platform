"""Versioned shared event contract for VIGIL -> AiBoO integration."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping
from uuid import uuid4

ENVELOPE_VERSION = "1.0"
ALLOWED_CLASSES = {"person", "car", "motorcycle", "truck", "bus"}


def utc_iso(value: datetime | None = None) -> str:
    value = value or datetime.now(timezone.utc)
    if value.tzinfo is None:
        raise ValueError("event timestamps must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def build_zone_entry_event(*, tenant_id: str, site_id: str, camera_id: str,
                           zone_id: str, rule_id: str, object_class: str,
                           track_id: str, confidence: float, reason: str,
                           server_time: datetime | None = None,
                           camera_time: datetime | None = None,
                           evidence: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Create an idempotency-friendly, identity-free VIGIL event envelope."""
    required = {"tenant_id": tenant_id, "site_id": site_id, "camera_id": camera_id,
                "zone_id": zone_id, "rule_id": rule_id, "track_id": track_id}
    if any(not isinstance(value, str) or not value.strip() for value in required.values()):
        raise ValueError("tenant, site, camera, zone, rule and temporary track IDs are required")
    if object_class not in ALLOWED_CLASSES:
        raise ValueError("event class must be person or a supported vehicle class")
    if not 0 <= float(confidence) <= 1:
        raise ValueError("confidence must be between 0 and 1")
    if not str(reason).strip():
        raise ValueError("event reason is required")
    # Evidence references are identifiers/relative keys only, never arbitrary URLs.
    safe_evidence = {}
    for key in ("snapshot_key", "clip_key"):
        value = (evidence or {}).get(key)
        if value is not None:
            if (not isinstance(value, str) or len(value) > 512
                    or value.startswith(("http://", "https://", "/", "\\\\"))
                    or "\\" in value or ".." in value.split("/")
                    or any(ord(char) < 32 for char in value)):
                raise ValueError("evidence references must be safe relative storage keys")
            safe_evidence[key] = value
    now = server_time or datetime.now(timezone.utc)
    return {
        "schema": "xenthives.security_event",
        "schema_version": ENVELOPE_VERSION,
        "event_id": str(uuid4()),
        "event_type": "restricted_zone_entry",
        "producer": "vigil",
        "occurred_at": utc_iso(now),
        "camera_time": utc_iso(camera_time) if camera_time else None,
        "tenant_id": tenant_id,
        "site_id": site_id,
        "camera_id": camera_id,
        "zone_id": zone_id,
        "rule_id": rule_id,
        "object": {"class": object_class, "temporary_track_id": track_id,
                   "confidence": round(float(confidence), 4)},
        "severity": "high",
        "reason": str(reason).strip()[:500],
        "evidence": safe_evidence,
        "privacy": {"identity_features_used": False, "cross_camera_tracking": False},
    }
