"""Shared FastAPI dependencies: DB session, current user, RBAC."""

import uuid
from collections.abc import Callable
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.core.metrics import AUTH_FAILURES
from app.core.security import decode_access_token
from app.db.models import Role, User
from app.db.session import get_db

# auto_error=False so that missing/malformed headers are counted in metrics before we raise.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)

DbSession = Annotated[Session, Depends(get_db)]


def _unauthorized(reason: str) -> HTTPException:
    AUTH_FAILURES.labels(reason=reason).inc()
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(token: Annotated[str | None, Depends(oauth2_scheme)], db: DbSession) -> User:
    if not token:
        raise _unauthorized("missing_token")
    try:
        payload = decode_access_token(token)
    except jwt.ExpiredSignatureError:
        raise _unauthorized("expired_token") from None
    except jwt.InvalidTokenError:
        raise _unauthorized("invalid_token") from None
    try:
        user_id = uuid.UUID(payload["sub"])
    except (ValueError, TypeError):
        raise _unauthorized("invalid_token") from None

    # Authorization always uses the CURRENT role/active flag from the DB, not the token claim,
    # so demotions and deactivations take effect immediately.
    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        raise _unauthorized("unknown_or_inactive_user")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_role(*allowed: Role) -> Callable[..., User]:
    def checker(user: CurrentUser, db: DbSession) -> User:
        if user.role not in allowed:
            record_audit(db, user_id=user.id, action="authz.denied", status_code=403, commit=True)
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
        return user

    return checker


AdminUser = Annotated[User, Depends(require_role(Role.admin))]
