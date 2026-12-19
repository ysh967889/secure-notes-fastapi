"""Authentication endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.audit import record_audit
from app.core import security
from app.core.metrics import AUTH_FAILURES
from app.db.models import Role, User
from app.deps import CurrentUser, DbSession
from app.schemas import TokenOut, UserOut, UserRegister

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

INVALID_CREDENTIALS = "Incorrect email or password"


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(payload: UserRegister, db: DbSession) -> User:
    if db.scalar(select(User.id).where(User.email == payload.email)) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="Email already registered")
    user = User(
        email=payload.email,
        hashed_password=security.hash_password(payload.password),
        role=Role.viewer,  # ALWAYS viewer; any client-supplied role is ignored by the schema
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError:  # concurrent duplicate registration
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, detail="Email already registered") from None
    record_audit(db, user_id=user.id, action="auth.register", status_code=201, resource_id=user.id)
    db.commit()
    return user


@router.post("/login", response_model=TokenOut)
def login(
    request: Request,
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    db: DbSession,
) -> TokenOut:
    client_ip = request.client.host if request.client else "unknown"
    if not request.app.state.login_limiter.allow(client_ip):
        AUTH_FAILURES.labels(reason="rate_limited").inc()
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again later.",
            headers={"Retry-After": "60"},
        )

    def fail(user: User | None) -> HTTPException:
        AUTH_FAILURES.labels(reason="bad_credentials").inc()
        record_audit(
            db,
            user_id=user.id if user else None,
            action="auth.login_failed",
            status_code=401,
            commit=True,
        )
        return HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            detail=INVALID_CREDENTIALS,
            headers={"WWW-Authenticate": "Bearer"},
        )

    email = form.username.strip().lower()
    password = form.password
    if len(password) > 128 or len(email) > 254:
        raise fail(None)

    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        security.verify_against_dummy(password)  # equalise timing with the real-user path
        raise fail(None)
    if not security.verify_password(password, user.hashed_password) or not user.is_active:
        raise fail(user)

    issued = security.create_access_token(user.id, user.role.value)
    record_audit(db, user_id=user.id, action="auth.login", status_code=200, commit=True)
    return TokenOut(access_token=issued.token, expires_in=issued.expires_in)


@router.get("/me", response_model=UserOut)
def me(current_user: CurrentUser) -> User:
    return current_user
