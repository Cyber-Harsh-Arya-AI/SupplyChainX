from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=("../.env", ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SupplyChainX API"
    environment: str = "development"
    database_url: SecretStr = Field(min_length=1)
    redis_url: SecretStr = Field(min_length=1)
    jwt_secret_key: SecretStr = Field(min_length=32)
    jwt_algorithm: Literal["HS256"] = "HS256"
    access_token_minutes: int = Field(default=30, ge=5, le=120)
    jwt_issuer: str = "supplychainx-api"
    jwt_audience: str = "supplychainx-client"
    cookie_secure: bool | None = None
    cors_origins: str = "http://localhost:5173"
    log_level: str = "INFO"
    ingestion_storage_dir: str = "/var/lib/supplychainx"
    max_upload_bytes: int = Field(default=50 * 1024 * 1024, ge=1024, le=500 * 1024 * 1024)
    max_archive_files: int = Field(default=5000, ge=1, le=50000)
    max_archive_file_bytes: int = Field(default=64 * 1024 * 1024, ge=1024)
    max_archive_expanded_bytes: int = Field(default=512 * 1024 * 1024, ge=1024)
    max_archive_compression_ratio: int = Field(default=100, ge=1, le=1000)
    max_user_storage_bytes: int = Field(default=1024 * 1024 * 1024, ge=1024)
    max_user_expanded_bytes: int = Field(default=2 * 1024 * 1024 * 1024, ge=1024)
    max_active_jobs_per_user: int = Field(default=3, ge=1, le=100)
    max_ingestion_attempts: int = Field(default=3, ge=1, le=10)
    stale_job_timeout_seconds: int = Field(default=300, ge=240, le=86400)
    reconciliation_interval_seconds: int = Field(default=10, ge=2, le=300)
    failed_upload_retention_days: int = Field(default=7, ge=1, le=3650)
    completed_archive_retention_days: int = Field(default=30, ge=1, le=3650)
    completed_workspace_retention_days: int = Field(default=30, ge=1, le=3650)
    orphan_file_retention_hours: int = Field(default=24, ge=1, le=8760)
    syft_path: str = "/usr/local/bin/syft"
    osv_scanner_path: str = "/usr/local/bin/osv-scanner"
    gitleaks_path: str = "/usr/local/bin/gitleaks"
    semgrep_path: str = "/usr/local/bin/semgrep"
    trivy_path: str = "/usr/local/bin/trivy"
    semgrep_rules_path: str = "/opt/supplychainx/semgrep-rules.yml"
    scanner_timeout_seconds: int = Field(default=120, ge=5, le=180)
    max_scanner_output_bytes: int = Field(default=16 * 1024 * 1024, ge=1024, le=64 * 1024 * 1024)
    max_scan_attempts: int = Field(default=3, ge=1, le=10)
    stale_scan_timeout_seconds: int = Field(default=420, ge=360, le=86400)

    @model_validator(mode="after")
    def validate_security_settings(self) -> "Settings":
        if not self.database_url.get_secret_value().startswith("postgresql+psycopg://"):
            raise ValueError("DATABASE_URL must use the PostgreSQL psycopg driver")
        if "*" in self.parsed_cors_origins:
            raise ValueError("CORS_ORIGINS must list explicit origins")
        if self.environment.lower() == "production":
            secret = self.jwt_secret_key.get_secret_value().lower()
            if secret.startswith("replace-") or secret in {"changeme", "secret"}:
                raise ValueError("JWT_SECRET_KEY must be replaced in production")
            if self.cookie_secure is False:
                raise ValueError("COOKIE_SECURE cannot be disabled in production")
        return self

    @property
    def parsed_cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def secure_cookies(self) -> bool:
        if self.cookie_secure is not None:
            return self.cookie_secure
        return self.environment.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
