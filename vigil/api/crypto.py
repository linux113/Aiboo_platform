from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException

from .config import settings


def _fernet() -> Fernet:
    if not settings.credential_encryption_key:
        raise HTTPException(status_code=503, detail="Camera credential encryption is not configured")
    try:
        return Fernet(settings.credential_encryption_key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise HTTPException(status_code=503, detail="VIGIL_CREDENTIAL_KEY must be a Fernet key") from exc


def encrypt_stream_url(value: str) -> str:
    return _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_stream_url(value: str) -> str:
    try:
        return _fernet().decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeEncodeError) as exc:
        raise ValueError("stored camera stream credential could not be decrypted") from exc
