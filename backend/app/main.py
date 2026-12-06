"""FastAPI application entry point for GitHub Exposure Intelligence (GHEI)."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api import auth, bounties, findings, health, reports, rules, scans, settings as settings_api, targets
from app.core.config import Settings, get_settings
from app.core.logging_config import configure_logging
from app.core.redaction import RedactionEngine
from app.core.security import RateLimitMiddleware, SecurityHeadersMiddleware
from app.database.session import init_db

logger = logging.getLogger(__name__)


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    cfg = custom_settings or get_settings()
    configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        from app.database.session import get_session_factory
        from app.services.scan_service import ScanOrchestrator, shutdown_background_tasks

        init_db(cfg)
        orchestrator = ScanOrchestrator(
            session_factory=get_session_factory(cfg),
            settings=cfg,
            github_transport=getattr(_app.state, "github_transport", None),
            notification_transport=getattr(_app.state, "notification_transport", None),
        )
        resumed = orchestrator.resume_pending_rate_limit_scans()
        logger.info(
            "GHEI initialized (env=%s, db=%s, pending_rate_limit_resumes=%s)",
            cfg.app_env,
            cfg.sanitized_database_url,
            resumed,
        )
        try:
            yield
        finally:
            await shutdown_background_tasks()

    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Self-hosted defensive security intelligence platform for identifying potentially "
            "exposed secrets in GitHub repositories using deterministic rules, entropy analysis, "
            "and mandatory redaction. Contains no LLM or AI runtime dependencies."
        ),
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    app.state.github_transport = None
    app.state.notification_transport = None
    app.state.bounty_transport = None

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
    )

    @app.exception_handler(HTTPException)
    async def sanitized_http_exception(_request: Request, exc: HTTPException) -> JSONResponse:
        safe_detail = RedactionEngine.redact_text(str(exc.detail))
        return JSONResponse(status_code=exc.status_code, content={"detail": safe_detail}, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        cleaned_errors = []
        for err in exc.errors():
            cleaned_errors.append(
                {
                    "loc": err.get("loc"),
                    "msg": RedactionEngine.redact_text(str(err.get("msg"))),
                    "type": err.get("type"),
                }
            )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": cleaned_errors},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled exception: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An internal server error occurred."},
        )

    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(scans.router)
    app.include_router(findings.router)
    app.include_router(targets.router)
    app.include_router(bounties.router)
    app.include_router(rules.router)
    app.include_router(settings_api.router)
    app.include_router(reports.router)

    frontend_dir = Path(cfg.frontend_dir)
    if frontend_dir.is_dir():
        css_dir = frontend_dir / "css"
        js_dir = frontend_dir / "js"
        if css_dir.is_dir():
            app.mount("/css", StaticFiles(directory=str(css_dir)), name="css")
        if js_dir.is_dir():
            app.mount("/js", StaticFiles(directory=str(js_dir)), name="js")

        @app.get("/", include_in_schema=False)
        async def serve_dashboard() -> FileResponse:
            return FileResponse(str(frontend_dir / "index.html"))

    return app


app = create_app()
