from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from vigil.api.db import Base
from vigil.api.models import Camera, RestrictedZone, Site, ZoneRule
from vigil.engine.config_loader import load_camera_configs


def test_loader_scopes_rules_by_tenant_and_does_not_decrypt_in_supervisor_mode():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    site = Site(id="site-a", tenant_id="tenant-a", name="HQ", timezone_name="Asia/Kolkata")
    camera = Camera(id="camera-a", tenant_id="tenant-a", site_id="site-a", name="Front",
                    main_stream_ciphertext="ciphertext-not-a-url", transport="tcp", inference_fps=5)
    zone = RestrictedZone(id="zone-a", tenant_id="tenant-a", camera_id="camera-a", name="Door",
                          polygon=[[0, 0], [1, 0], [1, 1], [0, 1]])
    rule = ZoneRule(id="rule-a", tenant_id="tenant-a", zone_id="zone-a", name="Entry",
                    classes=["person"], mode="always_restricted", enabled=True)
    disabled_camera = Camera(id="camera-disabled", tenant_id="tenant-a", site_id="site-a", name="Disabled",
                             main_stream_ciphertext="ciphertext", enabled=False)
    session.add_all([site, camera, zone, rule, disabled_camera])
    session.commit()

    def should_not_decrypt(_ciphertext):
        raise AssertionError("supervisor fingerprinting must not decrypt RTSP URLs")

    loaded = load_camera_configs(session, include_stream_url=False, decrypt=should_not_decrypt)
    assert len(loaded) == 1
    assert loaded[0].runtime.camera_id == "camera-a"
    assert loaded[0].runtime.rules[0].zone_id == "zone-a"
    assert loaded[0].runtime.stream_url == "rtsp://redacted.invalid/config"
    assert "ciphertext-not-a-url" not in loaded[0].fingerprint
    assert "ciphertext-not-a-url" not in repr(loaded[0])
    session.close()


def test_worker_config_decrypts_only_the_selected_camera():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    session = factory()
    session.add_all([
        Site(id="site-a", tenant_id="tenant-a", name="HQ", timezone_name="Asia/Kolkata"),
        Camera(id="camera-a", tenant_id="tenant-a", site_id="site-a", name="Front", main_stream_ciphertext="encrypted-a"),
        Camera(id="camera-b", tenant_id="tenant-b", site_id="site-a", name="Other", main_stream_ciphertext="encrypted-b"),
        RestrictedZone(id="zone-a", tenant_id="tenant-a", camera_id="camera-a", name="Door",
                       polygon=[[0, 0], [1, 0], [1, 1], [0, 1]]),
        ZoneRule(id="rule-a", tenant_id="tenant-a", zone_id="zone-a", name="Entry", classes=["person"]),
    ])
    session.commit()
    seen = []

    def decrypt(ciphertext):
        seen.append(ciphertext)
        return "rtsps://user:private-password@example.invalid/stream"

    loaded = load_camera_configs(session, camera_id="camera-a", decrypt=decrypt)
    assert len(loaded) == 1
    assert seen == ["encrypted-a"]
    assert "private-password" not in repr(loaded[0])
    session.close()
