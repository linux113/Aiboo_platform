from __future__ import annotations

from fastapi import Request
from sqlalchemy.orm import Session

from .models import AuditEntry
from .security import Principal


def record_audit(db: Session, principal: Principal, request: Request, action: str,
                 resource_type: str, resource_id: str, details: dict | None = None) -> None:
    forwarded = request.headers.get("x-forwarded-for", "").split(",", 1)[0].strip()
    remote = forwarded or (request.client.host if request.client else None)
    # Keep a bounded address only; callers must never pass stream URLs/passwords in details.
    db.add(AuditEntry(tenant_id=principal.tenant_id, actor_id=principal.user_id,
                      action=action, resource_type=resource_type, resource_id=resource_id,
                      details=details or {}, remote_address=(remote or "")[:64] or None))
