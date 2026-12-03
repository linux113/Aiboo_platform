"""Optional ONNX Runtime detector adapter using VIGIL's documented output contract.

Accepted model output: N x 6 rows `[x1, y1, x2, y2, confidence, class_id]` in
model-input pixel coordinates. Model weights are external and are never bundled.
"""
from __future__ import annotations

from dataclasses import dataclass
from math import isfinite
from pathlib import Path

from .interfaces import Frame
from .tracker import Detection, _iou

SUPPORTED_CLASSES = {"person", "car", "motorcycle", "truck", "bus"}


@dataclass(frozen=True)
class OnnxConfig:
    model_path: str
    class_names: dict[int, str]
    confidence_threshold: float = 0.5
    nms_iou_threshold: float = 0.45
    input_size: tuple[int, int] = (640, 640)  # height, width
    providers: tuple[str, ...] = ("CPUExecutionProvider",)

    def __post_init__(self):
        if not Path(self.model_path).is_file():
            raise ValueError("configured ONNX model file does not exist")
        if not 0 <= self.confidence_threshold <= 1 or not 0 <= self.nms_iou_threshold <= 1:
            raise ValueError("detector thresholds must be in [0, 1]")
        if len(self.input_size) != 2 or min(self.input_size) <= 0:
            raise ValueError("input_size must be positive (height, width)")
        if not self.class_names:
            raise ValueError("a reviewed class ID-to-name mapping is required")
        if any(name not in SUPPORTED_CLASSES for name in self.class_names.values()):
            raise ValueError("VIGIL Phase 1 model classes are person/car/motorcycle/truck/bus only")


class OnnxDetector:
    """ONNX adapter; preprocessing resizes RGB image to the declared input size."""
    def __init__(self, config: OnnxConfig, session=None):
        self.config = config
        if session is None:
            try:
                import onnxruntime as ort
            except ImportError as exc:
                raise RuntimeError("Install vigil/requirements-camera.txt to enable ONNX detection") from exc
            session = ort.InferenceSession(config.model_path, providers=list(config.providers))
        self._session = session
        inputs = session.get_inputs()
        if not inputs:
            raise ValueError("ONNX model has no input tensor")
        self._input_name = inputs[0].name

    def detect(self, frame: Frame) -> list[Detection]:
        try:
            import cv2
            import numpy as np
        except ImportError as exc:
            raise RuntimeError("Install vigil/requirements-camera.txt to preprocess model frames") from exc
        height, width = self.config.input_size
        resized = cv2.resize(frame.image, (width, height), interpolation=cv2.INTER_LINEAR)
        rgb = cv2.cvtColor(resized, cv2.COLOR_BGR2RGB)
        tensor = np.asarray(rgb, dtype=np.float32) / 255.0
        tensor = np.transpose(tensor, (2, 0, 1))[None, ...]
        raw_outputs = self._session.run(None, {self._input_name: tensor})
        if not raw_outputs:
            return []
        rows = np.asarray(raw_outputs[0]).squeeze()
        if rows.size == 0:
            return []
        if rows.ndim == 1:
            rows = rows.reshape(1, -1)
        if rows.ndim != 2 or rows.shape[1] != 6:
            raise ValueError("ONNX output must be an N x 6 tensor: x1,y1,x2,y2,confidence,class_id")
        candidates: list[tuple[Detection, int]] = []
        for row in rows:
            x1, y1, x2, y2, confidence, class_value = (float(v) for v in row)
            if not all(isfinite(value) for value in (x1, y1, x2, y2, confidence, class_value)):
                continue
            class_id = int(class_value)
            object_class = self.config.class_names.get(class_id)
            if object_class not in SUPPORTED_CLASSES:
                continue
            if confidence < self.config.confidence_threshold:
                continue
            # Convert model-input pixel coordinates to normalized frame coordinates.
            box = tuple(max(0.0, min(1.0, value)) for value in
                        (x1 / width, y1 / height, x2 / width, y2 / height))
            try:
                detection = Detection(object_class, confidence, box)
            except ValueError:
                continue
            candidates.append((detection, class_id))
        return self._nms(candidates)

    def _nms(self, candidates: list[tuple[Detection, int]]) -> list[Detection]:
        kept: list[Detection] = []
        for class_id in self.config.class_names:
            same_class = sorted((det for det, cid in candidates if cid == class_id),
                                key=lambda det: det.confidence, reverse=True)
            selected: list[Detection] = []
            while same_class:
                best = same_class.pop(0)
                selected.append(best)
                same_class = [candidate for candidate in same_class
                              if _iou(best.bbox, candidate.bbox) <= self.config.nms_iou_threshold]
            kept.extend(selected)
        return kept
