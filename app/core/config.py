"""Application settings with fail-fast validation."""

from functools import lru_cache
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_JWT_SECRET_LENGTH = 32
_PLACEHOLDER_PREFIXES = ("replace-with", "change-me", "changeme")


def normalize_database_url(url: str) -> str:
    """Force the psycopg 3 driver for any plain PostgreSQL URL (Supabase/Render style)."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", case_sensitive=False
    )

    environment: Literal["development", "test", "production"] = "development"
    database_url: str = "postgresql+psycopg://notevault:notevault@localhost:5432/notevault"

    jwt_secret: str = ""
    jwt_issuer: str = "secure-note-vault"
    jwt_expire_minutes: int = 30

    # Comma-separated list, e.g. "https://app.example.com,http://localhost:3000"
    cors_origins: str = ""
    enable_docs: bool = True
    enable_metrics: bool = True
    login_rate_limit_per_minute: int = 10

    # Small pools: Render free tier = 512 MB RAM; Supabase Session pooler has limited clients.
    db_pool_size: int = 3
    db_max_overflow: int = 2

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalize_url(cls, value: str) -> str:
        return normalize_database_url(value) if isinstance(value, str) else value

    @model_validator(mode="after")
    def _validate_secrets(self) -> "Settings":
        if self.environment != "test":
            if len(self.jwt_secret) < MIN_JWT_SECRET_LENGTH:
                raise ValueError(
                    f"JWT_SECRET must be set and at least {MIN_JWT_SECRET_LENGTH} characters long"
                )
            if self.jwt_secret.lower().startswith(_PLACEHOLDER_PREFIXES):
                raise ValueError("JWT_SECRET is still a placeholder value; generate a real one")
        return self

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip() and o.strip() != "*"]

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
