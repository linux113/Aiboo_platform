"""One isolated camera worker process; never logs stream credentials."""
from __future__ import annotations

import json
import logging
import signal
import threading
import time

from sqlalchemy import update
from sqlalchemy.orm import sessionmaker

from vigil.api.config import settings
from vigil.api.db import configure_database, get_engine
from vigil.api.models import Camera
from vigil.engine.aiboo_delivery import AibooEntitlementClient
from vigil.engine.config_loader import load_camera_configs
from vigil.engine.event_sink import SqlRedisEventSink
from vigil.engine.evidence import EvidenceRecorder, EvidenceStore
from vigil.engine.onnx_detector import OnnxConfig, OnnxDetector
from vigil.engine.opencv_source import OpenCVFrameSource
from vigil.engine.worker import CameraWorker

log = logging.getLogger("vigil.camera_process")


def _detector() -> OnnxDetector:
    if not settings.onnx_model_path or not settings.onnx_class_names_json:
        raise RuntimeError("reviewed ONNX model path and class mapping are required")
    mapping = json.loads(settings.onnx_class_names_json)
    if not isinstance(mapping, dict):
        raise ValueError("ONNX class mapping must be a JSON object")
    class_names = {int(key): str(value) for key, value in mapping.items()}
    return OnnxDetector(OnnxConfig(settings.onnx_model_path, class_names))


def run_camera_process(camera_id: str) -> None:
    """Load the camera config inside the child so no stream URL is a process arg."""
    import redis

    if not settings.database_url or not settings.redis_url:
        raise RuntimeError("VIGIL database and Redis configuration are required")
    configure_database()
    factory = sessionmaker(bind=get_engine(), autoflush=False, expire_on_commit=False)
    session = factory()
    try:
        cameras = load_camera_configs(session, camera_id=camera_id)
        loaded = next((entry for entry in cameras if entry.runtime.camera_id == camera_id), None)
    finally:
        session.close()
    if not loaded:
        log.warning("Camera worker config unavailable camera_id=%s", camera_id)
        return

    redis_client = redis.Redis.from_url(settings.redis_url, socket_connect_timeout=3, socket_timeout=5)
    sink = SqlRedisEventSink(factory, redis_client)
    entitlement = AibooEntitlementClient(
        endpoint_base=settings.aiboo_internal_api_url,
        api_key=settings.aiboo_internal_api_key,
    )
    stop = threading.Event()
    active_worker: list[CameraWorker] = []

    def request_stop(*_):
        stop.set()
        if active_worker:
            active_worker[0].stop()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    health_lock = threading.Lock()
    health_started = time.monotonic()
    health_frames = 0
    last_health_write = 0.0

    def persist_status(value: str) -> None:
        try:
            with factory() as db:
                db.execute(update(Camera).where(
                    Camera.id == camera_id,
                    Camera.tenant_id == loaded.runtime.tenant_id,
                ).values(status=value))
                db.commit()
        except Exception as exc:
            log.warning("Camera status update failed camera_id=%s error_type=%s", camera_id, type(exc).__name__)

    def persist_frame(frame) -> None:
        nonlocal health_frames, last_health_write
        with health_lock:
            health_frames += 1
            elapsed = max(time.monotonic() - health_started, 0.001)
            now = time.monotonic()
            if now - last_health_write < 10:
                return
            last_health_write = now
            fps = min(60.0, health_frames / elapsed)
        try:
            with factory() as db:
                db.execute(update(Camera).where(
                    Camera.id == camera_id,
                    Camera.tenant_id == loaded.runtime.tenant_id,
                ).values(
                    status="online", last_frame_at=frame.captured_at,
                    stream_width=frame.width, stream_height=frame.height,
                    effective_fps=fps,
                ))
                db.commit()
        except Exception as exc:
            log.warning("Camera health update failed camera_id=%s error_type=%s", camera_id, type(exc).__name__)

    failed = False
    try:
        detector = _detector()
        evidence_recorder = EvidenceRecorder(
            EvidenceStore(settings.evidence_dir, settings.evidence_encryption_key),
            tenant_id=loaded.runtime.tenant_id,
            camera_id=loaded.runtime.camera_id,
            pre_roll_seconds=settings.evidence_pre_roll_seconds,
            post_roll_seconds=settings.evidence_post_roll_seconds,
        )
        worker = CameraWorker(
            loaded.runtime, OpenCVFrameSource(), detector, sink,
            entitlement_active=entitlement,
            on_health_frame=persist_frame,
            on_status=persist_status,
            evidence_recorder=evidence_recorder,
        )
        active_worker.append(worker)
        persist_status("connecting")
        # A separate process per camera keeps OpenCV's FFmpeg transport options isolated.
        while not stop.is_set():
            # run_forever applies bounded exponential backoff to transient stream failures.
            worker.run_forever(base_delay=1.0, max_delay=30.0)
            if not stop.is_set():
                # Entitlement loss pauses this worker; periodically re-check access.
                stop.wait(30)
    except Exception as exc:
        failed = True
        log.error("Camera worker stopped camera_id=%s error_type=%s", camera_id, type(exc).__name__)
        persist_status("error")
    finally:
        if not failed:
            persist_status("offline")
        entitlement.close()
        redis_client.close()
