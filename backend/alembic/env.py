"""Alembic environment. Reads the database URL from APP settings/environment only."""

from __future__ import annotations

import os
import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import engine_from_config, pool

BACKEND_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = BACKEND_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from tecxe_api.core.config import Settings  # noqa: E402
from tecxe_api.db.base import Base  # noqa: E402
import tecxe_api.models  # noqa: E402,F401  (registers all tables)

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _read_dotenv_database_url() -> str | None:
    for candidate in (BACKEND_DIR.parent / ".env", BACKEND_DIR / ".env"):
        if not candidate.is_file():
            continue
        for line in candidate.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("DATABASE_URL="):
                return stripped.split("=", 1)[1].strip()
    return None


def _database_url() -> str:
    # Settings reads DATABASE_URL from the process environment first, then repository .env.
    if not os.environ.get("DATABASE_URL"):
        env_url = _read_dotenv_database_url()
        if env_url:
            os.environ["DATABASE_URL"] = env_url
    settings = Settings()
    url = settings.sqlalchemy_database_url
    if not url:
        raise RuntimeError(
            "DATABASE_URL is not configured. Set it in the environment or repository .env"
        )
    return url


def run_migrations_offline() -> None:
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = _database_url()
    connectable = engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        future=True,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
