"""Application configuration loaded from environment variables and .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[4]

Environment = Literal["development", "test", "staging", "production"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]

DEFAULT_CORS_ORIGINS = ("http://localhost:3000", "http://127.0.0.1:3000")


class Settings(BaseSettings):
    """Runtime settings.

    Environment variable names mirror the keys in the repository `.env.example`.
    Secrets use SecretStr so they never reach logs or error responses.
    """

    model_config = SettingsConfigDict(
        env_file=REPO_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = Field(default="TECXE-Defender", min_length=1, max_length=100)
    app_env: Environment = "development"
    api_host: str = Field(default="127.0.0.1", min_length=1, max_length=255)
    api_port: int = Field(default=8000, ge=1, le=65535)
    log_level: LogLevel = "INFO"

    # Secret used to sign administrator access tokens (Phase 06+).
    app_secret_key: SecretStr | None = None

    # SQLAlchemy URL, e.g. postgresql+psycopg://user:pass@host/db?sslmode=require
    database_url: SecretStr | None = None

    # Phase 06 authentication settings.
    access_token_expire_minutes: int = Field(default=30, ge=1, le=1440)
    login_rate_limit_attempts: int = Field(default=10, ge=1, le=1000)
    login_rate_limit_window_seconds: int = Field(default=300, ge=1, le=86400)

    # Phase 09/10 endpoint enrollment and liveness settings.
    enrollment_token_ttl_seconds: int = Field(default=600, ge=60, le=86400)
    endpoint_offline_after_seconds: int = Field(default=90, ge=10, le=3600)
    agent_event_rate_limit_per_minute: int = Field(default=120, ge=1, le=10000)

    # Phase 19-20 OpenRouter integration. AI is optional; detection never depends on it.
    openrouter_api_key: SecretStr | None = None
    openrouter_base_url: str = Field(default="https://openrouter.ai/api/v1", max_length=500)
    openrouter_primary_model: str = Field(
        default="nvidia/nemotron-3.5-super-vl:free", max_length=200
    )
    openrouter_fallback_model: str = Field(
        default="nvidia/nemotron-3.5-lightning:free", max_length=200
    )
    # Chat assistant widget (floating help panel). Env: CHAT_PRIMARY_MODEL / CHAT_FALLBACK_MODEL.
    chat_primary_model: str = Field(default="google/gemma-3-4b-it", max_length=200)
    chat_fallback_model: str = Field(default="meta-llama/llama-3.1-8b-instruct", max_length=200)
    openrouter_timeout_seconds: float = Field(default=45.0, ge=5.0, le=180.0)
    openrouter_max_tokens: int = Field(default=1400, ge=128, le=8192)
    openrouter_app_title: str = Field(default="TECXE-Defender", max_length=100)
    openrouter_app_url: str = Field(default="https://tecxe-defender.local", max_length=300)

    # Phase 24-25 response policy defaults.
    response_approval_ttl_seconds: int = Field(default=1800, ge=60, le=86400)

    # Phase 34-36 operations. Defaults keep RAM use minimal on small hosts.
    metrics_token: SecretStr | None = None  # /metrics is disabled unless set
    rate_limit_backend: Literal["memory", "database"] = "memory"
    job_worker_enabled: bool = False
    job_worker_poll_seconds: float = Field(default=2.0, ge=0.2, le=60.0)

    # Phases 37-58. External calls are all off by default.
    heartbeat_gap_alert_minutes: int = Field(default=15, ge=2, le=10080)
    agent_update_dir: str | None = None  # directory holding signed agent wheels
    rule_self_approval: bool = False  # allow an admin to activate their own rule
    vuln_scan_enabled: bool = False  # calls api.osv.dev
    intel_feeds_enabled: bool = True  # only fetches feeds an admin configured
    virustotal_api_key: SecretStr | None = None
    nvd_api_key: SecretStr | None = None
    geoip_db_path: str | None = None

    # Phases 59-80. Local data directory for archives, forensic artifacts and PDFs.
    data_dir: str = "data"
    console_command_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    forensics_approval_ttl_seconds: int = Field(default=1800, ge=60, le=86400)
    forensics_max_bytes: int = Field(default=100 * 1024 * 1024, ge=1024, le=2 * 1024 * 1024 * 1024)
    notification_max_attempts: int = Field(default=3, ge=1, le=10)
    siem_timeout_seconds: float = Field(default=15.0, ge=1.0, le=120.0)
    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = None
    smtp_password: SecretStr | None = Field(default=None, repr=False)
    smtp_from: str = "tecxe-defender@localhost"
    smtp_use_tls: bool = True
    ticketing_timeout_seconds: float = Field(default=15.0, ge=1.0, le=120.0)
    sso_redirect_base_url: str = "http://127.0.0.1:3000"
    artifact_write_dir: str | None = None
    scim_bearer_token: SecretStr | None = None
    scim_tenant_id: str = "default"
    compliance_report_interval_days: int = Field(default=30, ge=1, le=366)

    cors_origins: str = Field(default=",".join(DEFAULT_CORS_ORIGINS))

    @field_validator("app_env", mode="before")
    @classmethod
    def _normalize_env(cls, value: object) -> object:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> object:
        return value.strip().upper() if isinstance(value, str) else value

    @field_validator("openrouter_api_key", mode="before")
    @classmethod
    def _normalize_openrouter_key(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip() or None
        return value

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalize_database_url(cls, value: object) -> object:
        if isinstance(value, str):
            value = value.strip()
            if value.startswith("postgresql://"):
                # Default to the psycopg driver when a bare URL is supplied.
                value = "postgresql+psycopg://" + value[len("postgresql://") :]
            return value or None
        return value

    @model_validator(mode="after")
    def _require_production_secret(self) -> "Settings":
        if self.app_env in ("production", "staging") and self.app_secret_key is None:
            raise ValueError("APP_SECRET_KEY is required outside development/test")
        return self

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def docs_enabled(self) -> bool:
        # Interactive API docs are disabled in production to avoid exposing the surface map.
        return self.app_env != "production"

    @property
    def secret_key(self) -> str:
        return (
            self.app_secret_key.get_secret_value()
            if self.app_secret_key is not None
            else "insecure-development-only-key"
        )

    @property
    def openrouter_enabled(self) -> bool:
        return bool(self.openrouter_key)

    @property
    def openrouter_key(self) -> str | None:
        key = self.openrouter_api_key
        if key is None:
            return None
        value = key.get_secret_value() if hasattr(key, "get_secret_value") else str(key)
        return value.strip() or None

    @property
    def sqlalchemy_database_url(self) -> str | None:
        if self.database_url is None:
            return None
        return self.database_url.get_secret_value()

    @property
    def cors_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
