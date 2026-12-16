"""FastAPI application entry point for TECXE-Defender backend."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from tecxe_api import __version__
from tecxe_api.api.router import api_router
from tecxe_api.core.config import Settings, get_settings
from tecxe_api.core.errors import register_exception_handlers
from tecxe_api.core.logging import configure_logging, get_logger
from tecxe_api.core.middleware import RequestContextMiddleware
from tecxe_api.core.rate_limit import SlidingWindowLimiter
from tecxe_api.db.session import build_engine, build_session_factory

logger = get_logger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings)

    engine = build_engine(settings)
    session_factory = build_session_factory(engine)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "application startup",
            extra={"event": "app_startup"},
        )
        try:
            yield
        finally:
            if engine is not None:
                engine.dispose()
            logger.info(
                "application shutdown",
                extra={"event": "app_shutdown"},
            )

    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url="/redoc" if settings.docs_enabled else None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.login_limiter = SlidingWindowLimiter(
        settings.login_rate_limit_attempts, settings.login_rate_limit_window_seconds
    )
    app.state.enroll_limiter = SlidingWindowLimiter(20, 60, max_keys=5_000)
    app.state.agent_event_limiter = SlidingWindowLimiter(
        settings.agent_event_rate_limit_per_minute, 60, max_keys=5_000
    )

    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
    )
    register_exception_handlers(app)
    app.include_router(api_router)

    return app


app = create_app()
