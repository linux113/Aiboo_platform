from pathlib import Path
from tempfile import TemporaryDirectory

from vigil.engine.onnx_detector import OnnxConfig, OnnxDetector
from vigil.engine.tracker import Detection


class FakeSession:
    def get_inputs(self):
        return [type("Input", (), {"name": "images"})()]


def test_onnx_adapter_configuration_requires_explicit_model_and_reviewed_classes():
    try:
        OnnxConfig("/missing/model.onnx", {0: "person"})
    except ValueError as exc:
        assert "does not exist" in str(exc)
    else:
        raise AssertionError("missing model path should be rejected")
    with TemporaryDirectory() as temp:
        path = Path(temp) / "test.onnx"
        path.write_bytes(b"test-only-placeholder")
        try:
            OnnxConfig(str(path), {0: "face"})
        except ValueError as exc:
            assert "Phase 1 model classes" in str(exc)
        else:
            raise AssertionError("out-of-scope identity detector class should be rejected")


def test_class_aware_nms_keeps_vehicle_separate_from_overlapping_person():
    with TemporaryDirectory() as temp:
        path = Path(temp) / "test.onnx"
        path.write_bytes(b"test-only-placeholder")
        detector = OnnxDetector(OnnxConfig(str(path), {0: "person", 1: "car"}), session=FakeSession())
        candidates = [
            (Detection("person", .91, (.1, .1, .5, .8)), 0),
            (Detection("person", .81, (.11, .1, .49, .8)), 0),
            (Detection("car", .88, (.1, .1, .5, .8)), 1),
        ]
        selected = detector._nms(candidates)
        assert [(item.object_class, item.confidence) for item in selected] == [
            ("person", .91), ("car", .88),
        ]
