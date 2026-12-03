"""Small interfaces that let the pipeline be tested without camera hardware."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from .tracker import Detection


@dataclass(frozen=True)
class Frame:
    image: object
    captured_at: datetime
    width: int
    height: int


class FrameSource(Protocol):
    def open(self, stream_url: str, transport: str = "tcp") -> bool: ...
    def read(self) -> Frame | None: ...
    def close(self) -> None: ...


class Detector(Protocol):
    def detect(self, frame: Frame) -> list[Detection]: ...


class EventSink(Protocol):
    def publish(self, event: dict) -> None: ...
