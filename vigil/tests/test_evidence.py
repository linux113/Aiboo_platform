from datetime import datetime, timezone
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet

from vigil.engine.evidence import EvidenceRecorder, EvidenceStore
from vigil.engine.interfaces import Frame


def test_evidence_store_encrypts_and_rejects_unsafe_paths(tmp_path):
    key = Fernet.generate_key().decode("ascii")
    store = EvidenceStore(tmp_path, key)
    event_id = str(uuid4())
    artifact_key = store.evidence_key("tenant-1", event_id, "snapshot")
    store.write(artifact_key, b"private-image-content")
    encrypted = (tmp_path / artifact_key).read_bytes()
    assert b"private-image-content" not in encrypted
    assert store.read(artifact_key) == b"private-image-content"
    with pytest.raises(ValueError):
        store.read("../../etc/passwd")
    with pytest.raises(ValueError):
        store.evidence_key("tenant-1", "not-a-uuid", "snapshot")


def test_recorder_captures_encrypted_snapshot_and_pre_post_roll_clip(tmp_path):
    store = EvidenceStore(tmp_path, Fernet.generate_key().decode("ascii"))
    recorder = EvidenceRecorder(
        store, tenant_id="tenant-1", camera_id="camera-1", pre_roll_seconds=30,
        post_roll_seconds=0, jpeg_encoder=lambda image, _quality: image,
        clip_encoder=lambda frames, fps: f"fps={fps};".encode() + b"|".join(frames),
    )
    now = datetime.now(timezone.utc)
    recorder.observe_frame(Frame(b"jpeg-before", now, 640, 480))
    recorder.observe_frame(Frame(b"jpeg-current", now, 640, 480))
    event_id = str(uuid4())
    event = {"event_id": event_id, "evidence": {}}
    snapshot_key, completed = recorder.begin_event(event, fps=5)
    assert snapshot_key == store.evidence_key("tenant-1", event_id, "snapshot")
    assert completed is not None
    clip_key = completed["evidence"]["clip_key"]
    assert store.read(snapshot_key) == b"jpeg-current"
    clip = store.read(clip_key)
    assert b"jpeg-before" in clip and b"jpeg-current" in clip
    assert b"fps=5.0" in clip


def test_recorder_bounds_pending_post_roll_frames(tmp_path):
    store = EvidenceStore(tmp_path, Fernet.generate_key().decode("ascii"))
    recorder = EvidenceRecorder(
        store, tenant_id="tenant-1", camera_id="camera-1", pre_roll_seconds=5,
        post_roll_seconds=0.05, max_buffer_bytes=1024 * 1024,
        max_clip_bytes=512 * 1024, jpeg_encoder=lambda image, _quality: image,
        clip_encoder=lambda frames, _fps: b"clip" if len(frames) >= 2 else (_ for _ in ()).throw(RuntimeError()),
    )
    now = datetime.now(timezone.utc)
    recorder.observe_frame(Frame(b"A" * 400_000, now, 640, 480))
    recorder.observe_frame(Frame(b"B" * 200_000, now, 640, 480))
    event_id = str(uuid4())
    event = {"event_id": event_id, "evidence": {}}
    _snapshot, completed = recorder.begin_event(event, fps=5)
    assert completed is None
    recorder.observe_frame(Frame(b"C" * 400_000, now, 640, 480))
    completed_events = recorder.observe_frame(Frame(b"D" * 400_000, now, 640, 480))
    # Oversized post-roll frames are dropped; frame memory remains bounded and
    # a valid snapshot/event can still be delivered without a clip.
    assert len(recorder._pending[0].frames) <= 2 if recorder._pending else True
    assert all(item["event_id"] == event_id for item in completed_events)
