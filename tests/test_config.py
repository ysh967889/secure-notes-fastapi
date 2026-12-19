import pytest
from pydantic import ValidationError

from app.core.config import Settings, normalize_database_url

GOOD_SECRET = "x" * 40


def test_production_rejects_missing_secret(monkeypatch):
    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, environment="production")


def test_production_rejects_short_secret():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, environment="production", jwt_secret="y" * 31)


def test_development_also_rejects_short_secret():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, environment="development", jwt_secret="short")


def test_production_rejects_placeholder_secret():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, environment="production", jwt_secret="replace-with-" + "a" * 30)


def test_production_accepts_32_char_secret():
    s = Settings(_env_file=None, environment="production", jwt_secret="z" * 32)
    assert s.is_production


def test_test_environment_allows_short_secret():
    assert Settings(_env_file=None, environment="test", jwt_secret="").environment == "test"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("postgres://u:p@h:5432/db", "postgresql+psycopg://u:p@h:5432/db"),
        (
            "postgresql://u:p@h:5432/db?sslmode=require",
            "postgresql+psycopg://u:p@h:5432/db?sslmode=require",
        ),
        ("postgresql+psycopg://u:p@h/db", "postgresql+psycopg://u:p@h/db"),
        ("sqlite+pysqlite://", "sqlite+pysqlite://"),
    ],
)
def test_normalize_database_url(raw, expected):
    assert normalize_database_url(raw) == expected


def test_settings_normalizes_url_field():
    s = Settings(
        _env_file=None,
        environment="production",
        jwt_secret=GOOD_SECRET,
        database_url="postgres://postgres.abc:pw@aws-0.pooler.supabase.com:5432/postgres?sslmode=require",
    )
    assert s.database_url.startswith("postgresql+psycopg://postgres.abc:pw@")


def test_cors_origins_parsing_drops_wildcard():
    s = Settings(_env_file=None, environment="test", cors_origins="https://a.com, *, ,http://b.com")
    assert s.cors_origins_list == ["https://a.com", "http://b.com"]
