"""Admin-only endpoints."""

import uuid
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import select

from app.audit import record_audit
from app.db.models import AuditLog, Role, User
from app.deps import AdminUser, DbSession
from app.schemas import AuditLogOut, RoleUpdate, UserOut

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])

Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=100_000)]


@router.get("/users", response_model=list[UserOut])
def list_users(
    admin: AdminUser, db: DbSession, limit: Limit = 20, offset: Offset = 0
) -> list[User]:
    users = list(
        db.scalars(select(User).order_by(User.created_at, User.id).limit(limit).offset(offset))
    )
    record_audit(db, user_id=admin.id, action="admin.users.list", status_code=200, commit=True)
    return users


@router.patch("/users/{user_id}/role", response_model=UserOut)
def update_role(user_id: uuid.UUID, payload: RoleUpdate, admin: AdminUser, db: DbSession) -> User:
    target = db.scalar(select(User).where(User.id == user_id))
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="User not found")
    if target.id == admin.id and payload.role != Role.admin:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, detail="Admins cannot remove their own admin role"
        )
    target.role = payload.role
    record_audit(
        db, user_id=admin.id, action="admin.role_update", status_code=200, resource_id=target.id
    )
    db.commit()
    return target


@router.get("/audit-logs", response_model=list[AuditLogOut])
def list_audit_logs(
    admin: AdminUser, db: DbSession, limit: Limit = 20, offset: Offset = 0
) -> list[AuditLog]:
    logs = list(
        db.scalars(
            select(AuditLog)
            .order_by(AuditLog.created_at.desc(), AuditLog.id)
            .limit(limit)
            .offset(offset)
        )
    )
    record_audit(db, user_id=admin.id, action="admin.audit_logs.list", status_code=200, commit=True)
    return logs
