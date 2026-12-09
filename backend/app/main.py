"""FastAPI application factory, lifecycle hooks, middleware, and router registration."""

from __future__ import annotations

import logging
import traceback
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.router import api_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.middleware import create_request_context_middleware
from app.core.redis_client import close_redis, init_redis
from app.db.session import dispose_db_engines, init_db_engines

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("app.main")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    active_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        init_db_engines(active_settings)
        await init_redis(active_settings.redis_url)
        try:
            yield
        finally:
            await close_redis()
            await dispose_db_engines()

    app = FastAPI(
        title=active_settings.app_name,
        version="0.1.0",
        docs_url="/docs" if active_settings.app_env != "production" else None,
        redoc_url="/redoc" if active_settings.app_env != "production" else None,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=active_settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID", "X-Response-Time-Ms"],
    )
    app.add_middleware(create_request_context_middleware())

    register_exception_handlers(app)

    # DEBUG ONLY: log the real traceback and show it outside production.
    # Registered after register_exception_handlers so it replaces the generic 500 handler.
    if active_settings.app_env != "production":

        @app.exception_handler(Exception)
        async def debug_unhandled_exception(request: Request, exc: Exception) -> JSONResponse:
            request_id = getattr(request.state, "request_id", None)
            logger.error(
                "Unhandled error request_id=%s %s %s\n%s",
                request_id,
                request.method,
                request.url.path,
                traceback.format_exc(),
            )
            return JSONResponse(
                status_code=500,
                content={
                    "error": {
                        "code": "internal_error",
                        "message": f"{type(exc).__name__}: {exc}",
                        "request_id": request_id,
                    }
                },
            )

    app.include_router(api_router)
    return app


app = create_app()