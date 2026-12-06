"""Application configuration loaded from environment variables."""

from __future__ import annotations

import json
import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _resolve_project_root() -> Path:
    """Resolve the repository root containing config/ and backend/."""
    env_root = os.getenv("GHEI_ROOT_DIR")
    if env_root:
        return Path(env_root).resolve()
    # backend/app/core/config.py -> parents[3] is project root
    candidate = Path(__file__).resolve().parents[3]
    if (candidate / "backend").exists():
        return candidate
    return Path.cwd().resolve()


PROJECT_ROOT = _resolve_project_root()
PLACEHOLDER_PREFIXES = ("REPLACE_WITH_", "CHANGE_ME", "YOUR_")


def _is_placeholder(val: str | None) -> bool:
    if not val:
        return True
    upper = val.strip().upper()
    return any(upper.startswith(p) for p in PLACEHOLDER_PREFIXES)


def _load_or_create_dev_keys(data_dir: Path) -> dict[str, str]:
    """Persist randomly generated local dev secrets outside source code.

    Production deployments MUST supply GHEI_HMAC_SECRET, GHEI_SESSION_SECRET,
    and GHEI_ENCRYPTION_KEY via environment variables or .env.
    """
    key_file = data_dir / ".local_keys.json"
    if key_file.exists():
        try:
            loaded = json.loads(key_file.read_text(encoding="utf-8"))
            if all(k in loaded and len(loaded[k]) >= 32 for k in ("hmac_secret", "session_secret", "encryption_key")):
                return loaded
        except (OSError, ValueError):
            pass

    data_dir.mkdir(parents=True, exist_ok=True)
    generated = {
        "hmac_secret": secrets.token_hex(32),
        "session_secret": secrets.token_hex(32),
        "encryption_key": secrets.token_urlsafe(32),
    }
    key_file.write_text(json.dumps(generated, indent=2), encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return generated


class Settings(BaseSettings):
    """Typed application settings backed by environment variables and .env."""

    model_config = SettingsConfigDict(
        env_prefix="GHEI_",
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "GitHub Exposure Intelligence (GHEI)"
    app_version: str = "1.0.0"
    app_env: Literal["development", "test", "production"] = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "INFO"

    # Security keys (never hardcoded; required via env in production)
    hmac_secret: str = ""
    session_secret: str = ""
    encryption_key: str = ""
    session_ttl_minutes: int = 480

    # Admin bootstrap credentials
    admin_username: str = "admin"
    admin_password: str = ""
    admin_password_hash: str = ""

    # CORS & Cookies
    cors_origins: str = "http://127.0.0.1:8000,http://localhost:8000"
    cookie_secure: bool = False

    # Database (SQLite default; PostgreSQL supported via postgresql+psycopg://...)
    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'data' / 'ghei.db').as_posix()}"

    # GitHub Collector
    github_token: str = ""
    github_api_url: str = "https://api.github.com"
    github_max_retries: int = 3
    github_rate_limit_max_wait_seconds: int = 15
    github_request_timeout_seconds: float = 20.0
    rate_limit_resume_buffer_seconds: int = 2
    bounty_request_timeout_seconds: float = 25.0

    # Detection Engine
    enable_gitleaks: bool = True
    gitleaks_path: str = "gitleaks"
    rules_path: str = str(PROJECT_ROOT / "config" / "rules" / "default_rules.yaml")
    gitleaks_config_path: str = str(PROJECT_ROOT / "config" / "rules" / "gitleaks.toml")
    entropy_threshold: float = 4.2
    max_file_size_bytes: int = 262_144

    # Notifications
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    discord_webhook_url: str = ""
    notify_min_severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"] = "HIGH"

    # API Rate Limiting
    rate_limit_requests_per_minute: int = 240
    auth_rate_limit_per_minute: int = 20

    # Paths
    data_dir: Path = Field(default_factory=lambda: PROJECT_ROOT / "data")
    frontend_dir: Path = Field(default_factory=lambda: PROJECT_ROOT / "frontend")

    @field_validator("github_api_url")
    @classmethod
    def _strip_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/")

    def model_post_init(self, __context: object) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        missing_hmac = _is_placeholder(self.hmac_secret)
        missing_session = _is_placeholder(self.session_secret)
        missing_enc = _is_placeholder(self.encryption_key)

        if self.app_env == "production" and (missing_hmac or missing_session or missing_enc):
            raise RuntimeError(
                "In production mode, GHEI_HMAC_SECRET, GHEI_SESSION_SECRET, and "
                "GHEI_ENCRYPTION_KEY must be explicitly configured via environment variables."
            )

        if missing_hmac or missing_session or missing_enc:
            dev_keys = _load_or_create_dev_keys(self.data_dir)
            if missing_hmac:
                self.hmac_secret = dev_keys["hmac_secret"]
            if missing_session:
                self.session_secret = dev_keys["session_secret"]
            if missing_enc:
                self.encryption_key = dev_keys["encryption_key"]

        if _is_placeholder(self.admin_password):
            self.admin_password = ""
        if _is_placeholder(self.github_token):
            self.github_token = ""
        if _is_placeholder(self.telegram_bot_token):
            self.telegram_bot_token = ""
        if _is_placeholder(self.discord_webhook_url):
            self.discord_webhook_url = ""

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def sanitized_database_url(self) -> str:
        """Return database URL with any embedded password masked."""
        from urllib.parse import urlsplit, urlunsplit

        parsed = urlsplit(self.database_url)
        if parsed.password:
            netloc = parsed.hostname or ""
            if parsed.port:
                netloc = f"{netloc}:{parsed.port}"
            if parsed.username:
                netloc = f"{parsed.username}:****@{netloc}"
            return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
        return self.database_url


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()


def reset_settings_cache() -> None:
    """Clear settings cache (used in tests when env vars change)."""
    get_settings.cache_clear()
