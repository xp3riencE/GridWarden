"""FastAPI application factory for the JyuneslyMer security gateway.

Run with ``uvicorn jyuneslymer.api.app:create_app --factory`` (or ``jyuneslymer serve``).
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from .. import __version__
from ..config import Settings
from . import admin, v1
from .errors import install_error_handlers
from .schemas import HealthResponse
from .security import SecurityHeadersMiddleware
from .services import Services, build_services

__all__ = ["STATIC_DIR", "create_app"]

logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the gateway app. Services are created in the lifespan handler."""
    settings = settings if settings is not None else Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        services: Services = await run_in_threadpool(build_services, settings)
        await run_in_threadpool(services.start_model_bootstrap)
        app.state.services = services
        if settings.admin_token is None:
            logger.warning("JYM_ADMIN_TOKEN is not set: the admin API and dashboard are disabled")
        logger.info(
            "JyuneslyMer gateway ready (storage=%s, models_ready=%s, trust_proxy_headers=%s)",
            services.storage.name,
            services.engine.models_ready,
            settings.trust_proxy_headers,
        )
        try:
            yield
        finally:
            app.state.services = None
            await run_in_threadpool(services.close)

    app = FastAPI(
        title="JyuneslyMer security gateway",
        version=__version__,
        description="AI-powered protection layer for cloud object storage.",
        lifespan=lifespan,
        docs_url=None,  # the Swagger/ReDoc pages load assets from a CDN; CSP forbids that
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.services = None
    install_error_handlers(app)

    if settings.allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.allowed_origins),
            allow_methods=["GET", "PUT", "POST", "DELETE"],
            allow_headers=["Authorization", "X-API-Key", "X-Admin-Token", "Content-Type"],
            allow_credentials=False,
        )
    app.add_middleware(SecurityHeadersMiddleware)

    app.include_router(v1.router)
    app.include_router(admin.router)

    @app.get("/healthz", response_model=HealthResponse, tags=["meta"])
    def healthz(request: Request) -> Any:
        services: Services | None = request.app.state.services
        if services is None:
            return JSONResponse(
                {"status": "starting", "models_ready": False, "storage": ""}, status_code=503
            )
        return HealthResponse(
            status="ok", models_ready=services.engine.models_ready, storage=services.storage.name
        )

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html")

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app


def __getattr__(name: str) -> Any:
    """Lazily create a module-level ``app`` (``uvicorn jyuneslymer.api.app:app``)."""
    if name == "app":
        instance = create_app()
        globals()["app"] = instance
        return instance
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
