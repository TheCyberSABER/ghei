"""Security middleware, authentication dependencies, CSRF protection, and rate limiting."""

from __future__ import annotations

import hmac
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

from app.core.config import Settings, get_settings
from app.core.crypto import verify_session_token

SESSION_COOKIE_NAME = "ghei_session"
CSRF_HEADER_NAME = "X-CSRF-Token"
SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    username: str
    role: str
    auth_method: str
    csrf_token: str | None = None


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply defensive HTTP security headers on every response."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none';",
        )
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window request rate limiter."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(bucket[0] + window_seconds - now) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Enforce request rate limits across API endpoints."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path
        if not path.startswith("/api/") or path == "/api/health":
            return await call_next(request)

        settings = get_settings()
        client_ip = request.client.host if request.client else "unknown"
        if path == "/api/auth/login":
            limit = settings.auth_rate_limit_per_minute
            bucket_key = f"auth:{client_ip}"
        else:
            limit = settings.rate_limit_requests_per_minute
            bucket_key = f"api:{client_ip}"

        allowed, retry_after = rate_limiter.allow(bucket_key, limit=limit, window_seconds=60)
        if not allowed:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Retry later."},
                headers={"Retry-After": str(retry_after)},
            )
        return await call_next(request)


def get_current_principal(
    request: Request,
    bearer: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedPrincipal:
    """Authenticate caller via Bearer JWT or HttpOnly cookie + CSRF header."""
    if bearer and bearer.credentials:
        payload = verify_session_token(bearer.credentials, settings.session_secret)
        if not payload:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token.")
        return AuthenticatedPrincipal(
            username=str(payload["sub"]),
            role=str(payload.get("role", "analyst")),
            auth_method="bearer",
            csrf_token=payload.get("csrf"),
        )

    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        payload = verify_session_token(cookie_token, settings.session_secret)
        if not payload:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired or invalid.")
        expected_csrf = str(payload.get("csrf", ""))
        if request.method.upper() not in SAFE_HTTP_METHODS:
            provided_csrf = request.headers.get(CSRF_HEADER_NAME, "")
            if not expected_csrf or not hmac.compare_digest(expected_csrf, provided_csrf):
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF token validation failed.")
        return AuthenticatedPrincipal(
            username=str(payload["sub"]),
            role=str(payload.get("role", "analyst")),
            auth_method="cookie",
            csrf_token=expected_csrf,
        )

    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")


def require_admin(principal: AuthenticatedPrincipal = Depends(get_current_principal)) -> AuthenticatedPrincipal:
    """Ensure the authenticated user has admin role."""
    if principal.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required.")
    return principal
