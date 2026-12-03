from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import httpx
import jwt
from fastapi import Depends, Header, HTTPException, Request

from .config import settings


@dataclass(frozen=True)
class Principal:
    user_id: str
    tenant_id: str
    role: str
    email: str = ""
    token: str = ""


def _decode_token(authorization: str | None) -> Principal:
    if not settings.jwt_secret:
        raise HTTPException(status_code=503, detail="VIGIL authentication is not configured")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Bearer authentication required")
    token = authorization[7:].strip()
    try:
        claims = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired session") from exc
    user_id = str(claims.get("id") or claims.get("sub") or "")
    tenant_id = str(claims.get("organization") or "")
    role = str(claims.get("role") or "").lower()
    if not user_id or not tenant_id or role not in {"admin", "analyst", "viewer"}:
        raise HTTPException(status_code=403, detail="A company workspace session is required")
    return Principal(user_id=user_id, tenant_id=tenant_id, role=role,
                     email=str(claims.get("email") or ""), token=token)


async def verify_entitlement(principal: Principal, write: bool) -> None:
    """Delegate billing truth to AiBoO. Fail closed if it cannot be verified."""
    if not settings.aiboo_api_url:
        raise HTTPException(status_code=503, detail="AiBoO billing verification is not configured")
    url = settings.aiboo_api_url.rstrip("/") + "/billing"
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(url, headers={"Authorization": f"Bearer {principal.token}"})
        response.raise_for_status()
        billing = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="AiBoO could not verify workspace access") from exc
    organization = billing.get("organization") or {}
    if str(organization.get("id") or "") != principal.tenant_id:
        raise HTTPException(status_code=403, detail="Billing workspace does not match this session")
    if billing.get("access") is not True:
        raise HTTPException(status_code=402, detail="Workspace subscription is expired or suspended")
    if write and billing.get("readOnly") is True:
        raise HTTPException(status_code=403, detail="Workspace is read-only during subscription grace")


def require_access(*, write: bool = False) -> Callable:
    async def dependency(request: Request, authorization: str | None = Header(default=None)) -> Principal:
        principal = _decode_token(authorization)
        if write and principal.role not in {"admin", "analyst"}:
            raise HTTPException(status_code=403, detail="Admin or analyst role required")
        await verify_entitlement(principal, write=write)
        return principal
    return dependency


read_access_dependency = require_access(write=False)
write_access_dependency = require_access(write=True)
ReadAccess = Depends(read_access_dependency)
WriteAccess = Depends(write_access_dependency)
