"""Detection rules, runtime settings, and reporting schemas."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class RuleCreate(BaseModel):
    rule_id: str = Field(..., min_length=2, max_length=128, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    name: str = Field(..., min_length=2, max_length=255)
    category: str = Field(..., min_length=2, max_length=64)
    pattern: str = Field(..., min_length=2, max_length=2000)
    capture_group: int = Field(default=1, ge=0, le=9)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"] = "MEDIUM"
    keywords: list[str] = Field(default_factory=list, max_length=30)
    min_entropy: float = Field(default=3.2, ge=0.0, le=8.0)
    enabled: bool = True
    description: str = Field(default="", max_length=1000)

    @field_validator("pattern")
    @classmethod
    def validate_regex_compiles(cls, value: str) -> str:
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"Invalid regular expression: {exc}") from exc
        return value


class RuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=255)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"] | None = None
    min_entropy: float | None = Field(default=None, ge=0.0, le=8.0)
    enabled: bool | None = None
    description: str | None = Field(default=None, max_length=1000)


class RuleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    rule_id: str
    name: str
    category: str
    pattern: str
    capture_group: int
    severity: str
    keywords: list
    min_entropy: float
    enabled: bool
    is_builtin: bool
    description: str
    created_at: datetime
    updated_at: datetime


class SettingsRead(BaseModel):
    """Non-sensitive view of configuration. Credentials are never exposed."""

    app_env: str
    database_dialect: str
    database_url_masked: str
    github_api_url: str
    github_token_configured: bool
    github_token_masked: str | None
    telegram_configured: bool
    telegram_bot_token_masked: str | None
    telegram_chat_id: str | None
    discord_configured: bool
    discord_webhook_masked: str | None
    notify_min_severity: str
    enable_gitleaks: bool
    gitleaks_available: bool
    entropy_threshold: float
    max_file_size_bytes: int


class SettingsUpdate(BaseModel):
    github_token: str | None = Field(default=None, max_length=512)
    clear_github_token: bool = False
    telegram_bot_token: str | None = Field(default=None, max_length=512)
    telegram_chat_id: str | None = Field(default=None, max_length=128)
    clear_telegram: bool = False
    discord_webhook_url: str | None = Field(default=None, max_length=1024)
    clear_discord: bool = False
    notify_min_severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"] | None = None
    enable_gitleaks: bool | None = None
    entropy_threshold: float | None = Field(default=None, ge=1.0, le=7.5)
    max_file_size_bytes: int | None = Field(default=None, ge=1024, le=2_097_152)

    @field_validator("discord_webhook_url")
    @classmethod
    def validate_discord_url(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return value
        if not (
            value.startswith("https://discord.com/api/webhooks/")
            or value.startswith("https://discordapp.com/api/webhooks/")
        ):
            raise ValueError("Discord webhook URL must begin with https://discord.com/api/webhooks/.")
        return value


class ReportSummary(BaseModel):
    total_scans: int
    active_scans: int
    total_targets: int
    total_findings: int
    critical_findings: int
    high_findings: int
    new_findings: int
    previously_observed_findings: int
    duplicate_findings: int
    acknowledged_findings: int
    resolved_findings: int
    false_positive_findings: int
    severity_breakdown: dict[str, int]
    category_breakdown: dict[str, int]
    status_breakdown: dict[str, int]
    top_repositories: list[dict]
    recent_scans: list[dict]
    recent_alerts: list[dict]
    github_limitations: list[str]
