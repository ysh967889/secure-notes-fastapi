"""Audit-log helper. Never stores request bodies, e-mails, tokens or note content."""

import uuid

from sqlalchemy.orm import Session

from app.db.models import AuditLog


def record_audit(
    db: Session,
    *,
    user_id: uuid.UUID | None,
    action: str,
    status_code: int,
    resource_id: str | uuid.UUID | None = None,
    commit: bool = False,
) -> None:
    db.add(
        AuditLog(
            user_id=user_id,
            action=action,
            resource_id=str(resource_id) if resource_id is not None else None,
            status_code=status_code,
        )
    )
    if commit:
        db.commit()
