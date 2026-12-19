"""Idempotently seed the first admin from ADMIN_EMAIL / ADMIN_PASSWORD (env only).

Usage:
    ADMIN_EMAIL=you@example.com ADMIN_PASSWORD='a-long-passphrase' python scripts/bootstrap_admin.py
"""

import os
import sys
from pathlib import Path

# Allow `python scripts/bootstrap_admin.py` from the repo root or /app in the container.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pydantic import EmailStr, TypeAdapter, ValidationError  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.core.security import hash_password  # noqa: E402
from app.db.models import Role, User  # noqa: E402
from app.db.session import SessionLocal  # noqa: E402

MIN_PASSWORD_LENGTH = 12


def main() -> int:
    raw_email = os.environ.get("ADMIN_EMAIL", "").strip()
    password = os.environ.get("ADMIN_PASSWORD", "")
    if not raw_email or not password:
        print(
            "ERROR: ADMIN_EMAIL and ADMIN_PASSWORD must be set in the environment.", file=sys.stderr
        )
        return 1
    if len(password) < MIN_PASSWORD_LENGTH:
        print(
            f"ERROR: ADMIN_PASSWORD must be at least {MIN_PASSWORD_LENGTH} characters.",
            file=sys.stderr,
        )
        return 1
    try:
        email = TypeAdapter(EmailStr).validate_python(raw_email).lower()
    except ValidationError:
        print("ERROR: ADMIN_EMAIL is not a valid e-mail address.", file=sys.stderr)
        return 1

    with SessionLocal() as db:
        existing = db.scalar(select(User).where(User.email == email))
        if existing is not None:
            if existing.role == Role.admin and existing.is_active:
                print("Admin already exists; nothing to do.")
                return 0
            existing.role = Role.admin
            existing.is_active = True
            db.commit()
            print("Existing user promoted to active admin (password unchanged).")
            return 0
        db.add(User(email=email, hashed_password=hash_password(password), role=Role.admin))
        db.commit()
        print("Admin user created.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
