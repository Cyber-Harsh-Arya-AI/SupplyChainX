import pytest
from pydantic import ValidationError
import secrets

from app.core.config import Settings


def test_database_and_redis_urls_are_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))

    with pytest.raises(ValidationError) as error:
        Settings(_env_file=None)

    missing_fields = {item["loc"][0] for item in error.value.errors()}
    assert {"database_url", "redis_url"} <= missing_fields


def test_settings_load_environment_and_parse_cors_origins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://user:password@localhost:5432/supplychainx",
    )
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("CORS_ORIGINS", " http://localhost:5173, ,http://127.0.0.1:5173 ")

    settings = Settings(_env_file=None)

    assert settings.database_url.get_secret_value().startswith("postgresql+psycopg://")
    assert settings.redis_url.get_secret_value() == "redis://localhost:6379/0"
    assert settings.parsed_cors_origins == [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]


def test_jwt_secret_must_be_long_and_production_cookie_secure() -> None:
    base = {
        "_env_file": None,
        "database_url": "postgresql+psycopg://user:password@localhost:5432/supplychainx_test",
        "redis_url": "redis://localhost:6379/0",
    }
    with pytest.raises(ValidationError):
        Settings(**base, jwt_secret_key="too-short")

    with pytest.raises(ValidationError):
        Settings(
            **base,
            jwt_secret_key=secrets.token_urlsafe(48),
            jwt_algorithm="HS384",
        )

    with pytest.raises(ValidationError, match="COOKIE_SECURE"):
        Settings(
            **base,
            environment="production",
            jwt_secret_key=secrets.token_urlsafe(48),
            cookie_secure=False,
        )
