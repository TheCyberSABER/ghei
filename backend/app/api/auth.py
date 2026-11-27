"""Authentication endpoints (login, logout, current operator)."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.crypto import create_session_token, verify_password
from app.core.security import (
    SESSION_COOKIE_NAME,
    AuthenticatedPrincipal,
    get_current_principal,
)
from app.database.session import get_db
from app.models.entities import AuditLog, User
from app.schemas.auth import LoginRequest, LoginResponse, UserProfile

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login", response_model=LoginResponse, summary="Authenticate operator")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LoginResponse:
    user = db.scalar(select(User).where(User.username == payload.username.strip()))
    ip = request.client.host if request.client else None

    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        db.add(
            AuditLog(
                actor=payload.username.strip()[:64] or "anonymous",
                action="auth.login.failed",
                resource_type="user",
                resource_id=None,
                details={"reason": "invalid_credentials"},
                ip_address=ip,
            )
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")

    token, csrf_token = create_session_token(
        subject=user.username,
        role=user.role,
        session_secret=settings.session_secret,
        ttl_minutes=settings.session_ttl_minutes,
    )
    user.last_login_at = datetime.now(timezone.utc)
    db.add(
        AuditLog(
            actor=user.username,
            action="auth.login.success",
            resource_type="user",
            resource_id=user.id,
            details={"role": user.role},
            ip_address=ip,
        )
    )
    db.commit()

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        max_age=settings.session_ttl_minutes * 60,
        path="/",
    )
    return LoginResponse(
        access_token=token,
        csrf_token=csrf_token,
        username=user.username,
        role=user.role,
    )


@router.post("/logout", summary="Terminate current session")
def logout(
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> dict[str, str]:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"status": "logged_out", "username": principal.username}


@router.get("/me", response_model=UserProfile, summary="Get authenticated user profile")
def me(principal: AuthenticatedPrincipal = Depends(get_current_principal)) -> UserProfile:
    return UserProfile(
        username=principal.username,
        role=principal.role,
        auth_method=principal.auth_method,
        csrf_token=principal.csrf_token,
    )
