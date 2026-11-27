"""Shared pytest fixtures for isolated GHEI unit and integration tests."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Generator

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, reset_settings_cache
from app.core.security import rate_limiter
from app.database.session import clear_db_caches, init_db
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Create isolated test settings with temporary SQLite DB and synthetic test keys."""
    db_path = tmp_path / "test_ghei.db"
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    hmac_key = "test-hmac-" + secrets.token_hex(28)
    session_key = "test-sess-" + secrets.token_hex(28)
    enc_key = "test-enc-" + secrets.token_urlsafe(24)

    monkeypatch.setenv("GHEI_APP_ENV", "test")
    monkeypatch.setenv("GHEI_DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("GHEI_HMAC_SECRET", hmac_key)
    monkeypatch.setenv("GHEI_SESSION_SECRET", session_key)
    monkeypatch.setenv("GHEI_ENCRYPTION_KEY", enc_key)
    monkeypatch.setenv("GHEI_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("GHEI_ADMIN_PASSWORD", "TestAdminPass!2026")
    monkeypatch.setenv("GHEI_ENABLE_GITLEAKS", "false")
    monkeypatch.setenv("GHEI_RATE_LIMIT_REQUESTS_PER_MINUTE", "1000")
    monkeypatch.setenv("GHEI_AUTH_RATE_LIMIT_PER_MINUTE", "50")

    reset_settings_cache()
    clear_db_caches()
    rate_limiter.reset()

    cfg = Settings(
        app_env="test",
        database_url=f"sqlite:///{db_path.as_posix()}",
        hmac_secret=hmac_key,
        session_secret=session_key,
        encryption_key=enc_key,
        admin_username="admin",
        admin_password="TestAdminPass!2026",
        enable_gitleaks=False,
        rate_limit_requests_per_minute=1000,
        auth_rate_limit_per_minute=50,
        data_dir=data_dir,
    )
    init_db(cfg)
    return cfg


@pytest.fixture()
def client(test_settings: Settings) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to the isolated test database."""
    app = create_app(test_settings)
    with TestClient(app) as tc:
        yield tc
    clear_db_caches()
    reset_settings_cache()
    rate_limiter.reset()


@pytest.fixture()
def auth_headers(client: TestClient) -> dict[str, str]:
    """Log in as the test admin and return Bearer Authorization headers."""
    resp = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "TestAdminPass!2026"},
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
