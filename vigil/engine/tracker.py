"""Short-lived, per-camera object tracking; no identity or cross-camera linkage."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from math import isfinite
from uuid import uuid4


@dataclass(frozen=True)
class Detection:
    object_class: str
    confidence: float
    # normalized x1, y1, x2, y2 coordinates in [0, 1]
    bbox: tuple[float, float, float, float]

    def __post_init__(self):
        if not self.object_class:
            raise ValueError("detector class is required")
        if not isfinite(self.confidence) or not 0 <= self.confidence <= 1:
            raise ValueError("confidence must be in [0, 1]")
        x1, y1, x2, y2 = self.bbox
        if not all(isfinite(v) and 0 <= v <= 1 for v in self.bbox):
            raise ValueError("bounding boxes must use normalized finite coordinates")
        if x2 <= x1 or y2 <= y1:
            raise ValueError("bounding box must have positive area")


@dataclass(frozen=True)
class TrackedObject:
    temporary_id: str
    detection: Detection
    observations: int
    first_seen: datetime
    last_seen: datetime

    @property
    def footpoint(self) -> tuple[float, float]:
        x1, _y1, x2, y2 = self.detection.bbox
        return ((x1 + x2) / 2, y2)


@dataclass
class _Track:
    temporary_id: str
    detection: Detection
    observations: int
    first_seen: datetime
    last_seen: datetime



def _iou(a: tuple[float, ...], b: tuple[float, ...]) -> float:
    ax1, ay1, ax2, ay2 = a
    bx1, by1, bx2, by2 = b
    width = max(0.0, min(ax2, bx2) - max(ax1, bx1))
    height = max(0.0, min(ay2, by2) - max(ay1, by1))
    intersection = width * height
    if not intersection:
        return 0.0
    area_a = (ax2 - ax1) * (ay2 - ay1)
    area_b = (bx2 - bx1) * (by2 - by1)
    return intersection / max(area_a + area_b - intersection, 1e-12)


class ObjectTracker:
    """Greedy IoU tracker scoped to one camera worker instance."""
    def __init__(self, *, match_iou: float = 0.25, stale_seconds: float = 2.0):
        if not 0 <= match_iou <= 1 or stale_seconds <= 0:
            raise ValueError("tracker thresholds are out of range")
        self.match_iou = match_iou
        self.stale_seconds = stale_seconds
        self._tracks: dict[str, _Track] = {}

    def update(self, detections: list[Detection], now: datetime) -> list[TrackedObject]:
        if now.tzinfo is None:
            raise ValueError("tracker timestamps must be timezone-aware")
        self._tracks = {
            key: track for key, track in self._tracks.items()
            if 0 <= (now - track.last_seen).total_seconds() <= self.stale_seconds
        }
        candidates = []
        for detection_index, detection in enumerate(detections):
            for track_id, track in self._tracks.items():
                if track.detection.object_class != detection.object_class:
                    continue
                score = _iou(track.detection.bbox, detection.bbox)
                if score >= self.match_iou:
                    candidates.append((score, detection_index, track_id))
        candidates.sort(reverse=True)
        assigned_detections: set[int] = set()
        assigned_tracks: set[str] = set()
        output_by_detection: dict[int, TrackedObject] = {}
        for _score, index, track_id in candidates:
            if index in assigned_detections or track_id in assigned_tracks:
                continue
            detection = detections[index]
            track = self._tracks[track_id]
            track.detection = detection
            track.last_seen = now
            track.observations += 1
            assigned_detections.add(index)
            assigned_tracks.add(track_id)
            output_by_detection[index] = TrackedObject(track_id, detection, track.observations,
                                                       track.first_seen, now)
        for index, detection in enumerate(detections):
            if index in assigned_detections:
                continue
            track_id = f"trk-{uuid4().hex}"
            track = _Track(track_id, detection, 1, now, now)
            self._tracks[track_id] = track
            output_by_detection[index] = TrackedObject(track_id, detection, 1, now, now)
        return [output_by_detection[index] for index in range(len(detections))]

    def clear(self) -> None:
        self._tracks.clear()
