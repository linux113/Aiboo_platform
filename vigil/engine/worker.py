"""One camera's detection, temporary tracking and restricted-zone evaluation."""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from vigil.core.rules import TrackObservation, ZoneRule, ZoneRuleEngine
from .interfaces import Detector, EventSink, Frame, FrameSource
from .tracker import ObjectTracker
from .evidence import EvidenceRecorder

log = logging.getLogger("vigil.camera_worker")


@dataclass(frozen=True)
class CameraRuntime:
    tenant_id: str
    site_id: str
    camera_id: str
    stream_url: str = field(repr=False)
    transport: str
    inference_fps: int
    rules: tuple[ZoneRule, ...]

    def __post_init__(self):
        if not self.tenant_id or not self.site_id or not self.camera_id:
            raise ValueError("tenant, site and camera IDs are required")
        if not 1 <= self.inference_fps <= 10:
            raise ValueError("inference_fps must be between 1 and 10")
        if self.transport not in {"tcp", "udp"}:
            raise ValueError("RTSP transport must be tcp or udp")
        if not self.stream_url.lower().startswith(("rtsp://", "rtsps://")):
            raise ValueError("camera worker requires an RTSP(S) stream")
        if any(rule.tenant_id != self.tenant_id or rule.site_id != self.site_id
               or rule.camera_id != self.camera_id for rule in self.rules):
            raise ValueError("all camera rules must belong to the worker's tenant, site and camera")


class CameraWorker:
    """Run one camera source. Entitlement is injected and must fail closed.

    The worker does not decide how configs are loaded or how billing is checked;
    production supervisors must provide a tenant-bound entitlement callback.
    """
    def __init__(self, config: CameraRuntime, source: FrameSource, detector: Detector,
                 sink: EventSink, *, entitlement_active: Callable[[str], bool],
                 on_frame: Callable[[datetime, float], None] | None = None,
                 on_health_frame: Callable[[Frame], None] | None = None,
                 on_status: Callable[[str], None] | None = None,
                 evidence_recorder: EvidenceRecorder | None = None,
                 tracker: ObjectTracker | None = None,
                 rule_engine: ZoneRuleEngine | None = None):
        if entitlement_active is None:
            raise ValueError("an entitlement callback is required; processing must fail closed")
        self.config = config
        self.source = source
        self.detector = detector
        self.sink = sink
        self.entitlement_active = entitlement_active
        self.on_frame = on_frame
        self.on_health_frame = on_health_frame
        self.on_status = on_status
        self.evidence_recorder = evidence_recorder
        self.tracker = tracker or ObjectTracker()
        self.rule_engine = rule_engine or ZoneRuleEngine()
        self._stop = threading.Event()
        self.entitlement_check_interval = 10.0
        self._entitlement_checked_at = 0.0
        self._entitlement_allowed = False

    def _check_entitlement(self, *, force: bool = False) -> bool:
        now = time.monotonic()
        if force or now - self._entitlement_checked_at >= self.entitlement_check_interval:
            try:
                self._entitlement_allowed = self.entitlement_active(self.config.tenant_id) is True
            except Exception:
                self._entitlement_allowed = False
            self._entitlement_checked_at = now
        return self._entitlement_allowed

    def stop(self):
        self._stop.set()

    def process_frame(self, frame) -> list[dict]:
        emitted = []
        if self.evidence_recorder:
            for completed in self.evidence_recorder.observe_frame(frame):
                self.sink.publish(completed)
                emitted.append(completed)
        detections = self.detector.detect(frame)
        tracked = self.tracker.update(detections, frame.captured_at)
        for item in tracked:
            for rule in self.config.rules:
                observation = TrackObservation(
                    track_id=item.temporary_id,
                    object_class=item.detection.object_class,
                    confidence=item.detection.confidence,
                    footpoint=item.footpoint,
                    observed_at=frame.captured_at,
                )
                event = self.rule_engine.evaluate(rule, observation)
                if event:
                    if self.evidence_recorder:
                        _snapshot_key, ready = self.evidence_recorder.begin_event(
                            event, fps=self.config.inference_fps,
                        )
                        if ready is not None:
                            self.sink.publish(ready)
                            emitted.append(ready)
                    else:
                        self.sink.publish(event)
                        emitted.append(event)
        if self.on_frame:
            self.on_frame(frame.captured_at, float(len(detections)))
        if self.on_health_frame:
            self.on_health_frame(frame)
        if self.on_status:
            self.on_status("online")
        return emitted

    def run_once(self) -> str:
        """Read/process until stop, entitlement loss, or stream failure.

        Return values are intentionally low-detail so no RTSP URL/error payload
        can accidentally leak through a supervisor log.
        """
        if not self._check_entitlement(force=True):
            if self.on_status:
                self.on_status("paused")
            return "entitlement_inactive"
        if self.on_status:
            self.on_status("connecting")
        try:
            opened = self.source.open(self.config.stream_url, self.config.transport)
        except Exception:
            log.warning("Camera source initialization failed camera_id=%s", self.config.camera_id)
            if self.on_status:
                self.on_status("error")
            return "source_error"
        if not opened:
            self.source.close()
            if self.on_status:
                self.on_status("offline")
            return "stream_unavailable"
        interval = 1.0 / self.config.inference_fps
        last_processed = 0.0
        try:
            while not self._stop.is_set():
                # Check access continuously; grace remains entitled to monitoring.
                if not self._check_entitlement():
                    if self.on_status:
                        self.on_status("paused")
                    return "entitlement_inactive"
                frame = self.source.read()
                if frame is None:
                    if self.on_status:
                        self.on_status("offline")
                    return "stream_lost"
                now = time.monotonic()
                if now - last_processed < interval:
                    continue
                last_processed = now
                try:
                    self.process_frame(frame)
                except Exception:
                    log.exception("Camera frame processing failed camera_id=%s", self.config.camera_id)
        finally:
            self.source.close()
            if self.evidence_recorder:
                for completed in self.evidence_recorder.flush():
                    try:
                        self.sink.publish(completed)
                    except Exception:
                        log.exception("Pending evidence event persistence failed camera_id=%s", self.config.camera_id)
        if self.on_status:
            self.on_status("offline")
        return "stopped"

    def run_forever(self, *, base_delay: float = 1.0, max_delay: float = 30.0) -> None:
        """Reconnect one stream with bounded exponential backoff."""
        delay = base_delay
        while not self._stop.is_set():
            result = self.run_once()
            if result == "stopped":
                return
            if result == "entitlement_inactive":
                log.info("Camera worker paused: license not active camera_id=%s", self.config.camera_id)
                return
            if self._stop.wait(delay):
                return
            delay = min(max_delay, max(base_delay, delay * 2))


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
