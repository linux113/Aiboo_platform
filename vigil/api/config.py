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
    environment: str = os.getenv("VIGIL_ENV", "development")
    cors_origins: tuple[str, ...] = tuple(
        value.strip() for value in os.getenv("VIGIL_CORS_ORIGINS", "").split(",") if value.strip()
    )


settings = Settings()
