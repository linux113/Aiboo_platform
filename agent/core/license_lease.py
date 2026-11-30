"""Local verification for short-lived signed tenant-agent license leases."""
import base64
import hashlib
import hmac
import json
import time


def verify_license_lease(token: str, credential: str, endpoint_id: str) -> dict:
    """Verify HS256; the high-entropy tenant credential is the per-agent key."""
    try:
        header_part, payload_part, signature_part = str(token).split(".")
        decode = lambda part: base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        header = json.loads(decode(header_part))
        payload = json.loads(decode(payload_part))
        expected = hmac.new(credential.encode("utf-8"), f"{header_part}.{payload_part}".encode("ascii"), hashlib.sha256).digest()
        if header.get("alg") != "HS256" or not hmac.compare_digest(expected, decode(signature_part)):
            raise ValueError("invalid lease signature")
        if payload.get("iss") != "aiboo-platform" or payload.get("aud") != "aiboo-tenant-agent":
            raise ValueError("invalid lease issuer or audience")
        if payload.get("endpoint") != endpoint_id or float(payload.get("exp", 0)) <= time.time():
            raise ValueError("lease is expired or belongs to another endpoint")
        if payload.get("state") not in ("active", "grace", "expired", "suspended"):
            raise ValueError("unknown lease state")
        if not payload.get("sub") or not payload.get("organization"):
            raise ValueError("lease is missing tenant binding")
        return payload
    except Exception as exc:
        raise ValueError(f"invalid company license lease: {exc}") from exc
