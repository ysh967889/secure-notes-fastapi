"""Password hashing (Argon2id) and JWT helpers."""

import time
import uuid
from dataclasses import dataclass

import jwt
from pwdlib import PasswordHash

from app.core.config import get_settings

ALGORITHM = "HS256"
REQUIRED_CLAIMS = ["sub", "role", "iat", "exp", "jti", "iss"]

_password_hash = PasswordHash.recommended()  # Argon2id

# Pre-computed hash verified when the e-mail is unknown, so that "unknown user" and
# "wrong password" take comparable time (mitigates user enumeration via timing).
DUMMY_HASH = _password_hash.hash("dummy-password-used-only-for-timing-equalisation")


def hash_password(password: str) -> str:
    return _password_hash.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    return _password_hash.verify(password, hashed_password)


def verify_against_dummy(password: str) -> None:
    """Burn the same Argon2 cost as a real verification; the result is discarded."""
    _password_hash.verify(password, DUMMY_HASH)


@dataclass(frozen=True)
class IssuedToken:
    token: str
    expires_in: int


def create_access_token(user_id: uuid.UUID, role: str) -> IssuedToken:
    settings = get_settings()
    now = int(time.time())
    ttl = settings.jwt_expire_minutes * 60
    payload = {
        "sub": str(user_id),
        "role": role,
        "iat": now,
        "exp": now + ttl,
        "jti": uuid.uuid4().hex,
        "iss": settings.jwt_issuer,
    }
    return IssuedToken(jwt.encode(payload, settings.jwt_secret, algorithm=ALGORITHM), ttl)


def decode_access_token(token: str) -> dict:
    """Decode and validate. Raises jwt.InvalidTokenError (incl. ExpiredSignatureError).

    The algorithm allowlist is explicit, so `alg=none` and algorithm-confusion tokens fail.
    """
    settings = get_settings()
    return jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[ALGORITHM],
        issuer=settings.jwt_issuer,
        options={"require": REQUIRED_CLAIMS},
    )
