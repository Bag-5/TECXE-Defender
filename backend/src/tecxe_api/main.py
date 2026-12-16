"""FastAPI application entry point for TECXE-Defender backend."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from tecxe_api import __version__
from tecxe_api.api.router import api_router
from tecxe_api.core.config import Settings, get_settings
from tecxe_api.core.errors import register_exception_handlers
from tecxe_api.core.logging import configure_logging, get_logger
from tecxe_api.core.middleware import RequestContextMiddleware

logger = get_logger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "application startup",
            extra={"event": "app_startup"},
        )
        yield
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

    app.add_middleware(RequestContextMiddleware)
    register_exception_handlers(app)
    app.include_router(api_router)

    return app


app = create_app()
