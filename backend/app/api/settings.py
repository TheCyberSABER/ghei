"""Masked configuration and integration verification endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.collectors.github_client import GitHubAPIError, GitHubClient
from app.core.config import Settings, get_settings
from app.core.redaction import RedactionEngine
from app.core.security import AuthenticatedPrincipal, get_current_principal, require_admin
from app.database.session import get_db
from app.notifications.notifier import NotificationDispatcher
from app.schemas.settings import SettingsRead, SettingsUpdate
from app.services.settings_service import SettingsService

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("", response_model=SettingsRead, summary="Read masked application configuration")
def read_settings(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> SettingsRead:
    return SettingsService.get_masked_view(db, settings)


@router.put("", response_model=SettingsRead, summary="Update encrypted tokens and detection settings")
def update_settings(
    payload: SettingsUpdate,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    principal: AuthenticatedPrincipal = Depends(require_admin),
) -> SettingsRead:
    ip = request.client.host if request.client else None
    return SettingsService.update_settings(db, settings, payload, actor=principal.username, ip_address=ip)


@router.post("/github/test", summary="Test GitHub API connectivity and rate-limit status")
async def test_github_connection(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> dict:
    cfg = SettingsService.resolve_runtime_config(db, settings)
    transport = getattr(request.app.state, "github_transport", None)
    try:
        async with GitHubClient(
            token=cfg.github_token,
            base_url=cfg.github_api_url,
            max_retries=1,
            rate_limit_max_wait_seconds=2,
            transport=transport,
        ) as client:
            result = await client.test_connection()
        return {"ok": True, **result}
    except GitHubAPIError as exc:
        return {"ok": False, "error": RedactionEngine.redact_text(str(exc))}


@router.post("/notifications/test", summary="Send synthetic test notification to Telegram/Discord")
async def test_notifications(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> dict:
    cfg = SettingsService.resolve_runtime_config(db, settings)
    transport = getattr(request.app.state, "notification_transport", None)
    dispatcher = NotificationDispatcher(
        telegram_bot_token=cfg.telegram_bot_token,
        telegram_chat_id=cfg.telegram_chat_id,
        discord_webhook_url=cfg.discord_webhook_url,
        min_severity=cfg.notify_min_severity,
        transport=transport,
    )
    return await dispatcher.send_test_alert()
