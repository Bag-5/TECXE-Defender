"""Engine and session factory management."""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from tecxe_api.core.config import Settings


def build_engine(settings: Settings) -> Engine | None:
    url = settings.sqlalchemy_database_url
    if not url:
        return None

    kwargs: dict[str, object] = {"pool_pre_ping": True, "future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url or url in ("sqlite://", "sqlite:///:memory:"):
            kwargs["poolclass"] = StaticPool
    else:
        # Bound connection acquisition so a suspended Neon compute cannot hang a request forever.
        kwargs["connect_args"] = {"connect_timeout": 10}
    return create_engine(url, **kwargs)


def build_session_factory(engine: Engine | None) -> sessionmaker[Session] | None:
    if engine is None:
        return None
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)


def ping_database(engine: Engine | None) -> tuple[bool, str | None]:
    if engine is None:
        return False, "DATABASE_URL is not configured"
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True, None
    except Exception as exc:  # pragma: no cover - depends on external database state
        return False, f"database ping failed: {type(exc).__name__}"


def session_scope(session_factory: sessionmaker[Session]) -> Iterator[Session]:  # pragma: no cover
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
