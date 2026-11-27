"""Encrypted runtime settings service ensuring credentials are never exposed."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.crypto import decrypt_secret_value, encrypt_secret_value
from app.core.redaction import RedactionEngine
from app.detection.gitleaks import GitleaksScanner
from app.models.entities import AppSetting, AuditLog
from app.schemas.settings import SettingsRead, SettingsUpdate


@dataclass(frozen=True)
class RuntimeConfig:
    github_token: str
    github_api_url: str
    telegram_bot_token: str
    telegram_chat_id: str
    discord_webhook_url: str
    notify_min_severity: str
    enable_gitleaks: bool
    entropy_threshold: float
    max_file_size_bytes: int


class SettingsService:
    """Manages env-backed defaults and encrypted DB overrides for runtime config."""

    SECRET_KEYS = ("github_token", "telegram_bot_token", "discord_webhook_url")
    PLAIN_KEYS = (
        "telegram_chat_id",
        "notify_min_severity",
        "enable_gitleaks",
        "entropy_threshold",
        "max_file_size_bytes",
    )

    @classmethod
    def resolve_runtime_config(cls, db: Session, settings: Settings) -> RuntimeConfig:
        rows = {row.key: row for row in db.scalars(select(AppSetting)).all()}

        def _get_secret(key: str, fallback: str) -> str:
            row = rows.get(key)
            if row is None:
                return fallback
            if row.encrypted_value == "":
                return ""
            if row.encrypted_value:
                decrypted = decrypt_secret_value(row.encrypted_value, settings.encryption_key)
                if decrypted is not None:
                    return decrypted
            return fallback

        def _get_plain(key: str, fallback: object) -> object:
            row = rows.get(key)
            if row is None or row.value_json is None:
                return fallback
            return row.value_json

        return RuntimeConfig(
            github_token=_get_secret("github_token", settings.github_token),
            github_api_url=settings.github_api_url,
            telegram_bot_token=_get_secret("telegram_bot_token", settings.telegram_bot_token),
            telegram_chat_id=str(_get_plain("telegram_chat_id", settings.telegram_chat_id)),
            discord_webhook_url=_get_secret("discord_webhook_url", settings.discord_webhook_url),
            notify_min_severity=str(_get_plain("notify_min_severity", settings.notify_min_severity)),
            enable_gitleaks=bool(_get_plain("enable_gitleaks", settings.enable_gitleaks)),
            entropy_threshold=float(_get_plain("entropy_threshold", settings.entropy_threshold)),
            max_file_size_bytes=int(_get_plain("max_file_size_bytes", settings.max_file_size_bytes)),
        )

    @classmethod
    def get_masked_view(cls, db: Session, settings: Settings) -> SettingsRead:
        cfg = cls.resolve_runtime_config(db, settings)
        gitleaks_ok = GitleaksScanner(settings.gitleaks_path, settings.gitleaks_config_path).is_available()
        dialect = "postgresql" if settings.database_url.startswith("postgresql") else "sqlite"

        return SettingsRead(
            app_env=settings.app_env,
            database_dialect=dialect,
            database_url_masked=settings.sanitized_database_url,
            github_api_url=cfg.github_api_url,
            github_token_configured=bool(cfg.github_token),
            github_token_masked=RedactionEngine.mask_setting_value(cfg.github_token),
            telegram_configured=bool(cfg.telegram_bot_token and cfg.telegram_chat_id),
            telegram_bot_token_masked=RedactionEngine.mask_setting_value(cfg.telegram_bot_token),
            telegram_chat_id=cfg.telegram_chat_id or None,
            discord_configured=bool(cfg.discord_webhook_url),
            discord_webhook_masked=RedactionEngine.mask_setting_value(cfg.discord_webhook_url),
            notify_min_severity=cfg.notify_min_severity,
            enable_gitleaks=cfg.enable_gitleaks,
            gitleaks_available=gitleaks_ok,
            entropy_threshold=cfg.entropy_threshold,
            max_file_size_bytes=cfg.max_file_size_bytes,
        )

    @classmethod
    def update_settings(
        cls,
        db: Session,
        settings: Settings,
        payload: SettingsUpdate,
        *,
        actor: str,
        ip_address: str | None = None,
    ) -> SettingsRead:
        changed_fields: list[str] = []

        def _upsert_secret(key: str, plaintext: str | None, clear_flag: bool) -> None:
            row = db.get(AppSetting, key)
            if clear_flag:
                if row is None:
                    db.add(AppSetting(key=key, encrypted_value="", is_secret=True))
                else:
                    row.encrypted_value = ""
                changed_fields.append(f"{key}:cleared")
                return
            if plaintext is not None and plaintext.strip() != "":
                enc = encrypt_secret_value(plaintext.strip(), settings.encryption_key)
                if row is None:
                    db.add(AppSetting(key=key, encrypted_value=enc, is_secret=True))
                else:
                    row.encrypted_value = enc
                changed_fields.append(f"{key}:updated")

        def _upsert_plain(key: str, value: object) -> None:
            row = db.get(AppSetting, key)
            if row is None:
                db.add(AppSetting(key=key, value_json=value, is_secret=False))
            else:
                row.value_json = value
            changed_fields.append(key)

        _upsert_secret("github_token", payload.github_token, payload.clear_github_token)
        _upsert_secret("telegram_bot_token", payload.telegram_bot_token, payload.clear_telegram)
        _upsert_secret("discord_webhook_url", payload.discord_webhook_url, payload.clear_discord)

        if payload.clear_telegram:
            _upsert_plain("telegram_chat_id", "")
        elif payload.telegram_chat_id is not None:
            _upsert_plain("telegram_chat_id", payload.telegram_chat_id.strip())

        if payload.notify_min_severity is not None:
            _upsert_plain("notify_min_severity", payload.notify_min_severity)
        if payload.enable_gitleaks is not None:
            _upsert_plain("enable_gitleaks", payload.enable_gitleaks)
        if payload.entropy_threshold is not None:
            _upsert_plain("entropy_threshold", payload.entropy_threshold)
        if payload.max_file_size_bytes is not None:
            _upsert_plain("max_file_size_bytes", payload.max_file_size_bytes)

        db.add(
            AuditLog(
                actor=actor,
                action="settings.update",
                resource_type="settings",
                resource_id="runtime",
                details={"updated_keys": changed_fields},
                ip_address=ip_address,
            )
        )
        db.commit()
        return cls.get_masked_view(db, settings)
