"""SQLAlchemy 2.0 engine/session setup tuned for free-tier hosting."""

from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import get_settings


def build_engine(url: str, pool_size: int = 3, max_overflow: int = 2) -> Engine:
    if url.startswith("sqlite"):
        # Used by the test-suite only (in-memory DB shared through a single connection).
        return create_engine(url, connect_args={"check_same_thread": False}, poolclass=StaticPool)
    return create_engine(
        url,
        pool_pre_ping=True,  # survive idle-dropped connections (Render spin-down, pooler timeouts)
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_recycle=1800,
        pool_timeout=30,
    )


_settings = get_settings()
engine = build_engine(_settings.database_url, _settings.db_pool_size, _settings.db_max_overflow)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db() -> Iterator[Session]:
    with SessionLocal() as session:
        yield session
