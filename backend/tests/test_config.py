from __future__ import annotations

import pytest
from pydantic import ValidationError

from tecxe_api.core.config import Settings

_TEST_SECRET = "unit-test-secret"


def test_defaults() -> None:
    settings = Settings(_env_file=None)

    assert settings.app_name == "TECXE-Defender"
    assert settings.app_env == "development"
    assert settings.api_host == "127.0.0.1"
    assert settings.api_port == 8000
    assert settings.log_level == "INFO"
    assert settings.app_secret_key is None
    assert settings.database_url is None
    assert settings.docs_enabled is True
    assert settings.access_token_expire_minutes == 30


def test_env_normalization() -> None:
    settings = Settings(
        _env_file=None,
        app_env="  PRODUCTION ",
        log_level=" debug ",
        app_secret_key=_TEST_SECRET,
    )

    assert settings.app_env == "production"
    assert settings.log_level == "DEBUG"
    assert settings.is_production is True
    assert settings.docs_enabled is False


def test_production_requires_secret() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env="production")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env="staging")


def test_database_url_normalization() -> None:
    settings = Settings(
        _env_file=None,
        database_url="postgresql://user:pass@host/db?sslmode=require",
    )

    assert settings.sqlalchemy_database_url == (
        "postgresql+psycopg://user:pass@host/db?sslmode=require"
    )
    assert "pass" not in repr(settings)


def test_secret_is_masked() -> None:
    settings = Settings(_env_file=None, app_secret_key="do-not-print-this")

    assert settings.app_secret_key is not None
    assert settings.app_secret_key.get_secret_value() == "do-not-print-this"
    assert "do-not-print-this" not in repr(settings)


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_invalid_port_rejected(port: int) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, api_port=port)


def test_invalid_environment_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env="prod")


def test_invalid_log_level_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, log_level="TRACE")


def test_cors_origins_list() -> None:
    settings = Settings(_env_file=None, cors_origins="http://a.test, http://b.test ,")

    assert settings.cors_origins_list == ["http://a.test", "http://b.test"]


def test_reads_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_NAME", "TECXE-Test")
    monkeypatch.setenv("API_PORT", "9001")

    settings = Settings(_env_file=None)

    assert settings.app_name == "TECXE-Test"
    assert settings.api_port == 9001
