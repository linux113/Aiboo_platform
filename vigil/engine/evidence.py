"""Encrypted local evidence storage and bounded pre/post-roll frame recorder."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Callable
from uuid import UUID

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.orm import Session

from vigil.api.models import SecurityEvent

log = logging.getLogger("vigil.evidence")
_KEY_RE = re.compile(r"^[a-f0-9]{64}/[a-f0-9-]{36}/(?:snapshot|clip)\.enc$")


class EvidenceStore:
    """Tenant/event-namespaced Fernet-encrypted artifacts in a private volume."""
    def __init__(self, root: str | Path, encryption_key: str, *, max_artifact_bytes: int = 64 * 1024 * 1024):
        if not encryption_key:
            raise ValueError("VIGIL_EVIDENCE_KEY is required for evidence storage")
        self.root = Path(root).resolve()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        try:
            self.fernet = Fernet(encryption_key.encode("ascii"))
        except (ValueError, UnicodeEncodeError) as exc:
            raise ValueError("VIGIL_EVIDENCE_KEY must be a Fernet key") from exc
        self.max_artifact_bytes = max_artifact_bytes
        self._lock = threading.Lock()

    @staticmethod
    def evidence_key(tenant_id: str, event_id: str, kind: str) -> str:
        tenant_hash = hashlib.sha256(str(tenant_id).encode("utf-8")).hexdigest()
        event_uuid = str(UUID(str(event_id)))
        if kind not in {"snapshot", "clip"}:
            raise ValueError("unsupported evidence kind")
        return f"{tenant_hash}/{event_uuid}/{kind}.enc"

    def _path(self, key: str, *, create: bool = False) -> Path:
        if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
            raise ValueError("invalid evidence key")
        parts = key.split("/")
        cursor = self.root
        for component in parts[:-1]:
            cursor = cursor / component
            if cursor.is_symlink():
                raise ValueError("unsafe evidence path")
            if create:
                cursor.mkdir(mode=0o700, exist_ok=True)
            if cursor.exists() and (not cursor.is_dir() or not cursor.resolve().is_relative_to(self.root)):
                raise ValueError("unsafe evidence path")
            if not cursor.exists() and not create:
                return self.root.joinpath(*parts)
        path = self.root.joinpath(*parts)
        if path.is_symlink() or not path.parent.resolve().is_relative_to(self.root):
            raise ValueError("unsafe evidence path")
        if create:
            os.chmod(path.parent, 0o700)
        return path

    def write(self, key: str, plaintext: bytes) -> None:
        if not isinstance(plaintext, bytes) or len(plaintext) > self.max_artifact_bytes:
            raise ValueError("evidence artifact exceeds configured storage limit")
        path = self._path(key, create=True)
        ciphertext = self.fernet.encrypt(plaintext)
        with self._lock:
            fd, temporary = tempfile.mkstemp(prefix=".evidence-", dir=path.parent)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as output:
                    output.write(ciphertext)
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(temporary, path)
                os.chmod(path, 0o600)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)

    def read(self, key: str) -> bytes:
        path = self._path(key)
        if not path.is_file() or path.stat().st_size > self.max_artifact_bytes * 2:
            raise FileNotFoundError("evidence artifact not found")
        try:
            return self.fernet.decrypt(path.read_bytes())
        except InvalidToken as exc:
            raise ValueError("evidence artifact integrity check failed") from exc

    def delete(self, key: str) -> None:
        try:
            path = self._path(key)
            path.unlink(missing_ok=True)
            try:
                path.parent.rmdir()
            except OSError:
                pass
        except (ValueError, OSError):
            # Purge is best-effort for already-missing/corrupt references.
            return


@dataclass
class _PendingClip:
    event: dict
    frames: list[bytes]
    finalize_at: float
    frame_bytes: int = 0


class EvidenceRecorder:
    """Bounded JPEG ring buffer with asynchronous (frame-driven) post-roll.

    It records only sampled worker frames and creates a short MP4 after the
    configured post-roll elapses. If encoding is unavailable, the event remains
    valid and retains its encrypted snapshot without a clip reference.
    """
    def __init__(self, store: EvidenceStore, *, tenant_id: str, camera_id: str,
                 pre_roll_seconds: float = 5, post_roll_seconds: float = 3,
                 max_buffer_bytes: int = 16 * 1024 * 1024, max_clip_bytes: int = 8 * 1024 * 1024,
                 max_pending: int = 2, jpeg_quality: int = 70,
                 jpeg_encoder: Callable[[object, int], bytes] | None = None,
                 clip_encoder: Callable[[list[bytes], float], bytes] | None = None):
        self.store = store
        self.tenant_id = tenant_id
        self.camera_id = camera_id
        self.pre_roll_seconds = max(0.0, min(float(pre_roll_seconds), 30.0))
        self.post_roll_seconds = max(0.0, min(float(post_roll_seconds), 30.0))
        self.max_buffer_bytes = max(1024 * 1024, int(max_buffer_bytes))
        self.max_clip_bytes = max(512 * 1024, min(int(max_clip_bytes), self.max_buffer_bytes))
        self.max_pending = max(1, min(int(max_pending), 4))
        self.jpeg_quality = min(max(int(jpeg_quality), 30), 95)
        self.jpeg_encoder = jpeg_encoder or self._jpeg
        self.clip_encoder = clip_encoder or self._mp4
        self._ring: deque[tuple[float, bytes]] = deque()
        self._ring_bytes = 0
        self._pending: list[_PendingClip] = []
        self._fps = 5.0

    @staticmethod
    def _jpeg(image: object, quality: int) -> bytes:
        import cv2
        ok, data = cv2.imencode(".jpg", image, [cv2.IMWRITE_JPEG_QUALITY, quality])
        if not ok:
            raise RuntimeError("JPEG encoding failed")
        return data.tobytes()

    @staticmethod
    def _mp4(frames: list[bytes], fps: float) -> bytes:
        import cv2
        import numpy as np
        frames = frames[-60:]
        if len(frames) < 2:
            raise RuntimeError("not enough frames to encode a video clip")
        first = cv2.imdecode(np.frombuffer(frames[0], dtype=np.uint8), cv2.IMREAD_COLOR)
        if first is None:
            raise RuntimeError("video frame decoding failed")
        source_height, source_width = first.shape[:2]
        scale = min(1.0, 1280 / max(source_width, 1), 720 / max(source_height, 1))
        width = max(2, int(source_width * scale) // 2 * 2)
        height = max(2, int(source_height * scale) // 2 * 2)
        volatile_tmp = "/dev/shm"
        if not Path(volatile_tmp).is_dir() or not os.access(volatile_tmp, os.W_OK):
            raise RuntimeError("volatile temporary storage is unavailable; MP4 clip encoding is disabled")
        fd, path = tempfile.mkstemp(suffix=".mp4", dir=volatile_tmp)
        os.close(fd)
        try:
            writer = cv2.VideoWriter(path, cv2.VideoWriter_fourcc(*"mp4v"), max(1.0, fps), (width, height))
            if not writer.isOpened():
                raise RuntimeError("MP4 video encoder is unavailable")
            try:
                for encoded in frames:
                    frame = cv2.imdecode(np.frombuffer(encoded, dtype=np.uint8), cv2.IMREAD_COLOR)
                    if frame is None:
                        continue
                    if frame.shape[1] != width or frame.shape[0] != height:
                        frame = cv2.resize(frame, (width, height))
                    writer.write(frame)
            finally:
                writer.release()
            data = Path(path).read_bytes()
            if not data:
                raise RuntimeError("MP4 video encoding produced no data")
            return data
        finally:
            Path(path).unlink(missing_ok=True)

    def _finish(self, pending: _PendingClip) -> dict:
        event = pending.event
        try:
            clip = self.clip_encoder(pending.frames, self._fps)
            key = self.store.evidence_key(self.tenant_id, event["event_id"], "clip")
            self.store.write(key, clip)
            event.setdefault("evidence", {})["clip_key"] = key
        except Exception as exc:
            log.warning("Evidence clip unavailable camera_id=%s error_type=%s", self.camera_id, type(exc).__name__)
        return event

    def observe_frame(self, frame) -> list[dict]:
        now = time.monotonic()
        try:
            encoded = self.jpeg_encoder(frame.image, self.jpeg_quality)
            if not isinstance(encoded, bytes) or not encoded:
                raise ValueError("frame encoder returned invalid data")
        except Exception as exc:
            log.warning("Evidence frame encoding failed camera_id=%s error_type=%s", self.camera_id, type(exc).__name__)
            encoded = b""
        if encoded:
            self._ring.append((now, encoded))
            self._ring_bytes += len(encoded)
            cutoff = now - self.pre_roll_seconds
            while self._ring and (self._ring[0][0] < cutoff or self._ring_bytes > self.max_buffer_bytes):
                _, old = self._ring.popleft()
                self._ring_bytes -= len(old)
        ready: list[dict] = []
        remaining: list[_PendingClip] = []
        for pending in self._pending:
            if (encoded and now <= pending.finalize_at
                    and pending.frame_bytes + len(encoded) <= self.max_clip_bytes):
                pending.frames.append(encoded)
                pending.frame_bytes += len(encoded)
            if now >= pending.finalize_at:
                ready.append(self._finish(pending))
            else:
                remaining.append(pending)
        self._pending = remaining
        return ready

    def begin_event(self, event: dict, *, fps: float) -> tuple[str | None, dict | None]:
        event_id = str(event.get("event_id") or "")
        try:
            snapshot_key = self.store.evidence_key(self.tenant_id, event_id, "snapshot")
            if not self._ring:
                return None, event
            self.store.write(snapshot_key, self._ring[-1][1])
            event.setdefault("evidence", {})["snapshot_key"] = snapshot_key
        except Exception as exc:
            log.warning("Evidence snapshot unavailable camera_id=%s error_type=%s", self.camera_id, type(exc).__name__)
            return None, event
        if len(self._pending) >= self.max_pending:
            log.warning("Evidence post-roll capacity reached camera_id=%s", self.camera_id)
            return snapshot_key, event
        self._fps = max(1.0, min(float(fps), 10.0))
        pre_cutoff = time.monotonic() - self.pre_roll_seconds
        frames = [data for timestamp, data in self._ring if timestamp >= pre_cutoff]
        frame_bytes = sum(len(data) for data in frames)
        while frames and frame_bytes > self.max_clip_bytes:
            frame_bytes -= len(frames.pop(0))
        self._pending.append(_PendingClip(event=event, frames=frames,
                                          finalize_at=time.monotonic() + self.post_roll_seconds,
                                          frame_bytes=frame_bytes))
        if self.post_roll_seconds == 0:
            pending = self._pending.pop()
            return snapshot_key, self._finish(pending)
        return snapshot_key, None

    def flush(self) -> list[dict]:
        pending, self._pending = self._pending, []
        return [self._finish(clip) for clip in pending]


def purge_expired_evidence(session_factory: Callable[[], Session], store: EvidenceStore,
                           *, retention_days: int = 30, limit: int = 500) -> int:
    """Remove expired encrypted artifacts and clear their event references."""
    days = min(max(int(retention_days), 1), 3650)
    bounded = min(max(int(limit), 1), 5000)
    before = datetime.now(timezone.utc) - timedelta(days=days)
    session = session_factory()
    try:
        rows = session.scalars(select(SecurityEvent).where(
            SecurityEvent.created_at < before,
            SecurityEvent.evidence_purged_at.is_(None),
        ).order_by(SecurityEvent.created_at).limit(bounded)).all()
        purged = 0
        for row in rows:
            payload = dict(row.payload or {})
            evidence = dict(payload.get("evidence") or {})
            for key, kind in (("snapshot_key", "snapshot"), ("clip_key", "clip")):
                value = evidence.get(key)
                if isinstance(value, str):
                    try:
                        expected = store.evidence_key(row.tenant_id, row.event_id, kind)
                    except (ValueError, TypeError):
                        expected = None
                    if value == expected:
                        store.delete(value)
                        purged += 1
                    evidence.pop(key, None)
            payload["evidence"] = evidence
            row.payload = payload
            row.evidence_purged_at = datetime.now(timezone.utc)
        session.commit()
        return purged
    except Exception:
        session.rollback()
        log.exception("VIGIL evidence retention purge failed")
        raise
    finally:
        session.close()
