"""Health check endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.session import check_database_health, get_db
from app.detection.gitleaks import GitleaksScanner

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health", summary="Service health check")
def health_check(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    db_ok = check_database_health(db)
    gitleaks_ok = GitleaksScanner(settings.gitleaks_path, settings.gitleaks_config_path).is_available()
    return {
        "status": "ok" if db_ok else "degraded",
        "version": settings.app_version,
        "database": "ok" if db_ok else "unavailable",
        "gitleaks_available": gitleaks_ok,
    }
