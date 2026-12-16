from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from tecxe_api.core.config import Settings
from tecxe_api.main import create_app


@pytest.fixture()
def settings() -> Settings:
    # _env_file=None keeps tests isolated from any developer .env on disk.
    return Settings(_env_file=None, app_env="test")


@pytest.fixture()
def client(settings: Settings) -> Iterator[TestClient]:
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client
