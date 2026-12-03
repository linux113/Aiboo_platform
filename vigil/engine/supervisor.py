"""Opt-in process-per-camera supervisor with config reload and bounded restart."""
from __future__ import annotations

import logging
import multiprocessing as mp
import os
import signal
import threading
import time
from dataclasses import dataclass

from sqlalchemy.orm import sessionmaker

from vigil.api.config import settings
from vigil.api.db import configure_database, get_engine
from vigil.engine.camera_process import run_camera_process
from vigil.engine.config_loader import load_camera_configs

log = logging.getLogger("vigil.supervisor")


@dataclass
class WorkerSlot:
    process: mp.Process
    fingerprint: str
    restart_at: float = 0.0
    failures: int = 0


class CameraSupervisor:
    def __init__(self, session_factory, *, context=None, poll_seconds: float = 10.0,
                 max_workers: int = 16):
        self.session_factory = session_factory
        self.context = context or mp.get_context("spawn")
        self.poll_seconds = max(1.0, poll_seconds)
        self.max_workers = max(1, min(int(max_workers), 128))
        self.slots: dict[str, WorkerSlot] = {}
        self.stop_event = threading.Event()

    def stop(self) -> None:
        self.stop_event.set()

    @staticmethod
    def _stop_process(process: mp.Process) -> None:
        if not process.is_alive():
            process.join(timeout=0)
            return
        process.terminate()  # child handles SIGTERM and releases FFmpeg/Redis resources
        process.join(timeout=10)
        if process.is_alive():
            process.kill()
            process.join(timeout=5)

    def _configs(self) -> dict:
        session = self.session_factory()
        try:
            # Parent needs fingerprints only; placeholder URLs are never passed to child.
            return {
                item.runtime.camera_id: item
                for item in load_camera_configs(session, include_stream_url=False)
            }
        finally:
            session.close()

    def reconcile(self) -> None:
        desired = self._configs()
        now = time.monotonic()
        for camera_id, slot in list(self.slots.items()):
            current = desired.get(camera_id)
            if current is None or current.fingerprint != slot.fingerprint:
                self._stop_process(slot.process)
                del self.slots[camera_id]
            elif not slot.process.is_alive():
                if slot.restart_at and slot.restart_at <= now:
                    self._start(camera_id, current.fingerprint, failures=slot.failures)
                elif not slot.restart_at:
                    slot.failures += 1
                    slot.restart_at = now + min(300, 2 ** min(slot.failures, 8))

        active_ids = set(self.slots)
        for camera_id, config in desired.items():
            if len(active_ids) >= self.max_workers:
                break
            if camera_id in active_ids:
                continue
            self._start(camera_id, config.fingerprint)
            active_ids.add(camera_id)

    def _start(self, camera_id: str, fingerprint: str, *, failures: int = 0) -> None:
        process = self.context.Process(
            target=run_camera_process,
            args=(camera_id,),
            name=f"vigil-camera-{camera_id[:12]}",
            daemon=False,
        )
        process.start()
        self.slots[camera_id] = WorkerSlot(process=process, fingerprint=fingerprint, failures=failures)
        log.info("Camera worker started camera_id=%s", camera_id)

    def run_forever(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.reconcile()
            except Exception as exc:
                log.error("Camera supervisor reconcile failed error_type=%s", type(exc).__name__)
            self.stop_event.wait(self.poll_seconds)
        for camera_id, slot in list(self.slots.items()):
            self._stop_process(slot.process)
            log.info("Camera worker stopped camera_id=%s", camera_id)
        self.slots.clear()


def main() -> None:
    if not settings.worker_enabled:
        raise RuntimeError("VIGIL_WORKER_ENABLED must be true to start camera workers")
    if not settings.database_url:
        raise RuntimeError("VIGIL_DATABASE_URL is required")
    configure_database()
    factory = sessionmaker(bind=get_engine(), autoflush=False, expire_on_commit=False)
    supervisor = CameraSupervisor(factory, max_workers=int(os.getenv("VIGIL_MAX_CAMERA_WORKERS", "16")))
    signal.signal(signal.SIGTERM, lambda *_: supervisor.stop())
    signal.signal(signal.SIGINT, lambda *_: supervisor.stop())
    log.info("VIGIL camera supervisor started (camera workers are opt-in)")
    supervisor.run_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    main()
