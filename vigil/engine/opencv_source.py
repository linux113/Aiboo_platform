"""Optional FFmpeg-backed RTSP capture adapter. It never logs a stream URL."""
from __future__ import annotations

from datetime import datetime, timezone
import os
import threading

from .interfaces import Frame


class OpenCVFrameSource:
    _transport_lock = threading.Lock()
    _process_transport: str | None = None

    def __init__(self, *, open_timeout_ms: int = 5000, read_timeout_ms: int = 5000):
        self.open_timeout_ms = open_timeout_ms
        self.read_timeout_ms = read_timeout_ms
        self._capture = None
        self._cv2 = None

    def open(self, stream_url: str, transport: str = "tcp") -> bool:
        if transport not in {"tcp", "udp"}:
            raise ValueError("RTSP transport must be tcp or udp")
        try:
            import cv2
        except ImportError as exc:
            raise RuntimeError("Install vigil/requirements-camera.txt to enable RTSP capture") from exc
        self._cv2 = cv2
        # FFmpeg reads transport from a process-wide environment variable. A
        # deployment mixing UDP and TCP cameras must run distinct worker
        # processes; refusing a mixed setting is safer than silently misrouting.
        with self._transport_lock:
            if self._process_transport and self._process_transport != transport:
                raise RuntimeError("OpenCV process already initialized for a different RTSP transport")
            current = os.environ.get("OPENCV_FFMPEG_CAPTURE_OPTIONS")
            if current and f"rtsp_transport;{transport}" not in current:
                raise RuntimeError("OpenCV FFmpeg transport conflicts with process configuration")
            if not current:
                os.environ["OPENCV_FFMPEG_CAPTURE_OPTIONS"] = f"rtsp_transport;{transport}"
            self.__class__._process_transport = transport
        params = []
        if hasattr(cv2, "CAP_PROP_OPEN_TIMEOUT_MSEC"):
            params.extend([cv2.CAP_PROP_OPEN_TIMEOUT_MSEC, self.open_timeout_ms])
        if hasattr(cv2, "CAP_PROP_READ_TIMEOUT_MSEC"):
            params.extend([cv2.CAP_PROP_READ_TIMEOUT_MSEC, self.read_timeout_ms])
        try:
            self._capture = cv2.VideoCapture(stream_url, cv2.CAP_FFMPEG, params)
            return bool(self._capture.isOpened())
        except Exception:
            self.close()
            return False

    def read(self) -> Frame | None:
        if self._capture is None or not self._capture.isOpened():
            return None
        try:
            ok, image = self._capture.read()
            if not ok or image is None:
                return None
            height, width = image.shape[:2]
            return Frame(image=image, captured_at=datetime.now(timezone.utc), width=width, height=height)
        except Exception:
            return None

    def close(self) -> None:
        capture, self._capture = self._capture, None
        if capture is not None:
            try:
                capture.release()
            except Exception:
                pass
