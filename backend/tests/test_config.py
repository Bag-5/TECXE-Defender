from __future__ import annotations

import pytest
from pydantic import ValidationError

from tecxe_api.core.config import Settings


def test_defaults() -> None:
    settings = Settings(_env_file=None)

    assert settings.app_name == "TECXE-Defender"
    assert settings.app_env == "development"
    assert settings.api_host == "127.0.0.1"
    assert settings.api_port == 8000
    assert settings.log_level == "INFO"
    assert settings.app_secret_key is None
    assert settings.docs_enabled is True


def test_env_normalization() -> None:
    settings = Settings(_env_file=None, app_env="  PRODUCTION ", log_level=" debug ")

    assert settings.app_env == "production"
    assert settings.log_level == "DEBUG"
    assert settings.is_production is True
    assert settings.docs_enabled is False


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


def test_reads_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_NAME", "TECXE-Test")
    monkeypatch.setenv("API_PORT", "9001")

    settings = Settings(_env_file=None)

    assert settings.app_name == "TECXE-Test"
    assert settings.api_port == 9001
