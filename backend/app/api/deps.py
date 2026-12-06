"""Shared API dependencies."""

from __future__ import annotations

from fastapi import Depends, Request

from app.core.config import Settings, get_settings
from app.database.session import get_session_factory
from app.services.bounty_service import BugBountyService
from app.services.scan_service import ScanOrchestrator


def get_scan_orchestrator(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> ScanOrchestrator:
    """Build a ScanOrchestrator wired with optional test HTTP transports."""
    return ScanOrchestrator(
        session_factory=get_session_factory(settings),
        settings=settings,
        github_transport=getattr(request.app.state, "github_transport", None),
        notification_transport=getattr(request.app.state, "notification_transport", None),
    )


def get_bounty_service(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> BugBountyService:
    """Build a BugBountyService wired with optional test HTTP transport."""
    return BugBountyService(
        session_factory=get_session_factory(settings),
        settings=settings,
        transport=getattr(request.app.state, "bounty_transport", None),
    )
