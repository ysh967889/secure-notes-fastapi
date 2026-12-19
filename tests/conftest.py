"""Test fixtures: isolated in-memory SQLite (StaticPool) + FastAPI TestClient."""

import base64
import json
import os
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass

# Environment MUST be set before the app is imported (settings are read at import time).
TEST_JWT_SECRET = "test-only-jwt-secret-0123456789abcdef-synthetic"
os.environ["ENVIRONMENT"] = "test"
os.environ["JWT_SECRET"] = TEST_JWT_SECRET
os.environ["DATABASE_URL"] = "sqlite+pysqlite://"
os.environ["LOGIN_RATE_LIMIT_PER_MINUTE"] = "1000"
os.environ["ENABLE_DOCS"] = "true"
os.environ["ENABLE_METRICS"] = "true"

import jwt  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.security import hash_password  # noqa: E402
from app.db.models import Base, Role, User  # noqa: E402
from app.db.session import SessionLocal, engine  # noqa: E402
from app.main import create_app  # noqa: E402

PASSWORD = "correct-horse-battery-staple"


@dataclass(frozen=True)
class UserCtx:
    id: uuid.UUID
    email: str
    role: Role
    password: str = PASSWORD


@pytest.fixture(autouse=True)
def _schema() -> Iterator[None]:
    Base.metadata.create_all(engine)
    yield
    Base.metadata.drop_all(engine)


@pytest.fixture
def client() -> Iterator[TestClient]:
    with_app = create_app()
    yield TestClient(with_app)


@pytest.fixture
def db_session() -> Iterator:
    with SessionLocal() as session:
        yield session


def make_user(
    email: str, role: Role = Role.viewer, *, is_active: bool = True, password: str = PASSWORD
) -> UserCtx:
    with SessionLocal() as db:
        user = User(
            email=email.lower(),
            hashed_password=hash_password(password),
            role=role,
            is_active=is_active,
        )
        db.add(user)
        db.commit()
        return UserCtx(id=user.id, email=user.email, role=role, password=password)


@pytest.fixture
def admin_user() -> UserCtx:
    return make_user("admin@vault-test.com", Role.admin)


@pytest.fixture
def viewer_a() -> UserCtx:
    return make_user("viewer.a@vault-test.com")


@pytest.fixture
def viewer_b() -> UserCtx:
    return make_user("viewer.b@vault-test.com")


def build_token(
    user_id: uuid.UUID | str,
    role: str = "viewer",
    *,
    secret: str = TEST_JWT_SECRET,
    issuer: str = "secure-note-vault",
    expires_in: int = 600,
    algorithm: str = "HS256",
) -> str:
    now = int(time.time())
    payload = {
        "sub": str(user_id),
        "role": role,
        "iat": now,
        "exp": now + expires_in,
        "jti": uuid.uuid4().hex,
        "iss": issuer,
    }
    return jwt.encode(payload, secret, algorithm=algorithm)


def forge_alg_none(user_id: uuid.UUID, role: str = "admin") -> str:
    def b64(data: dict) -> str:
        raw = json.dumps(data, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    now = int(time.time())
    header = b64({"alg": "none", "typ": "JWT"})
    body = b64(
        {
            "sub": str(user_id),
            "role": role,
            "iat": now,
            "exp": now + 600,
            "jti": uuid.uuid4().hex,
            "iss": "secure-note-vault",
        }
    )
    return f"{header}.{body}."


@pytest.fixture
def auth_header():
    def _build(user: UserCtx) -> dict[str, str]:
        return {"Authorization": f"Bearer {build_token(user.id, user.role.value)}"}

    return _build


@pytest.fixture
def token_factory():
    return build_token


@pytest.fixture
def create_note(client: TestClient, auth_header):
    def _create(user: UserCtx, title: str = "A note", **extra) -> dict:
        resp = client.post(
            "/api/v1/notes",
            json={"title": title, "content": "body", **extra},
            headers=auth_header(user),
        )
        assert resp.status_code == 201, resp.text
        return resp.json()

    return _create
