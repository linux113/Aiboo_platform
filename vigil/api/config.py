from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str = os.getenv("VIGIL_DATABASE_URL", "")
    redis_url: str = os.getenv("VIGIL_REDIS_URL", "")
    jwt_secret: str = os.getenv("AIBOO_JWT_SECRET", "")
    jwt_algorithm: str = os.getenv("AIBOO_JWT_ALGORITHM", "HS256")
    aiboo_api_url: str = os.getenv("AIBOO_API_URL", "")
    credential_encryption_key: str = os.getenv("VIGIL_CREDENTIAL_KEY", "")
    aiboo_internal_api_url: str = os.getenv("VIGIL_AIBOO_INTERNAL_API_URL", "")
    aiboo_internal_api_key: str = os.getenv("VIGIL_AIBOO_INTERNAL_API_KEY", "")
    onnx_model_path: str = os.getenv("VIGIL_ONNX_MODEL_PATH", "")
    onnx_class_names_json: str = os.getenv("VIGIL_ONNX_CLASS_NAMES", "")
    worker_enabled: bool = os.getenv("VIGIL_WORKER_ENABLED", "false").lower() == "true"
    evidence_dir: str = os.getenv("VIGIL_EVIDENCE_DIR", "/var/lib/vigil/evidence")
    evidence_encryption_key: str = os.getenv("VIGIL_EVIDENCE_KEY", "")
    evidence_retention_days: int = int(os.getenv("VIGIL_EVIDENCE_RETENTION_DAYS", "30"))
    evidence_pre_roll_seconds: float = float(os.getenv("VIGIL_EVIDENCE_PRE_ROLL_SECONDS", "5"))
    evidence_post_roll_seconds: float = float(os.getenv("VIGIL_EVIDENCE_POST_ROLL_SECONDS", "3"))
    live_enabled: bool = os.getenv("VIGIL_LIVE_ENABLED", "false").lower() == "true"
    live_token_secret: str = os.getenv("VIGIL_LIVE_TOKEN_SECRET", "")
    live_token_ttl_seconds: int = int(os.getenv("VIGIL_LIVE_TOKEN_TTL_SECONDS", "300"))
    mediamtx_api_url: str = os.getenv("VIGIL_MEDIAMTX_API_URL", "http://vigil-mediamtx:9997")
    mediamtx_api_user: str = os.getenv("VIGIL_MEDIAMTX_API_USER", "vigil-api")
    mediamtx_api_password: str = os.getenv("VIGIL_MEDIAMTX_API_PASSWORD", "")
    mediamtx_hls_url: str = os.getenv("VIGIL_MEDIAMTX_HLS_URL", "http://vigil-mediamtx:8888")
    environment: str = os.getenv("VIGIL_ENV", "development")
    cors_origins: tuple[str, ...] = tuple(
        value.strip() for value in os.getenv("VIGIL_CORS_ORIGINS", "").split(",") if value.strip()
    )


settings = Settings()
