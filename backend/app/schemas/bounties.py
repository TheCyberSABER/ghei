"""Bug bounty scope synchronization, import, and scanning schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

BuiltInPlatform = Literal["hackerone", "bugcrowd", "intigriti", "yeswehack"]


class BountySyncRequest(BaseModel):
    platforms: list[BuiltInPlatform] = Field(
        default_factory=lambda: ["hackerone", "bugcrowd", "intigriti", "yeswehack"]
    )
    custom_feed_url: str | None = Field(default=None, max_length=1000)
    custom_platform: str = Field(default="custom", min_length=1, max_length=32)
    custom_program_name: str | None = Field(default=None, max_length=255)

    @field_validator("custom_platform")
    @classmethod
    def _clean_platform(cls, value: str) -> str:
        return value.strip().lower().replace(" ", "_")

    @field_validator("custom_feed_url")
    @classmethod
    def _strip_url(cls, value: str | None) -> str | None:
        cleaned = value.strip() if value else None
        return cleaned or None


class BountyCustomImportRequest(BaseModel):
    platform: str = Field(default="custom", min_length=1, max_length=32)
    program_name: str = Field(..., min_length=1, max_length=255)
    program_url: str | None = Field(default=None, max_length=512)
    offers_bounties: bool = True
    max_bounty: str | None = Field(default=None, max_length=64)
    submission_state: str = Field(default="open", min_length=1, max_length=32)
    scope_text: str = Field(..., min_length=1, max_length=100_000)

    @field_validator("platform")
    @classmethod
    def _clean_platform(cls, value: str) -> str:
        return value.strip().lower().replace(" ", "_")


class BountyPlatformStatsRead(BaseModel):
    platform: str
    display_name: str
    is_builtin: bool
    feed_url: str | None = None
    programs_count: int
    assets_count: int
    last_synced_at: datetime | None = None


class BountyProgramRead(BaseModel):
    id: str
    platform: str
    program_handle: str
    name: str
    program_url: str
    offers_bounties: bool
    min_bounty: str | None
    max_bounty: str | None
    submission_state: str
    managed: bool
    github_asset_count: int
    last_synced_at: datetime


class BountyAssetRead(BaseModel):
    id: str
    program_id: str
    platform: str
    program_name: str
    program_handle: str
    program_url: str
    offers_bounties: bool
    max_bounty: str | None
    submission_state: str
    raw_identifier: str
    target_type: str
    identifier: str
    asset_type: str
    eligible_for_bounty: bool
    max_severity: str | None
    instruction: str | None
    target_id: str | None
    last_seen_at: datetime


class BountyAssetListResponse(BaseModel):
    total: int
    items: list[BountyAssetRead]


class BountyProgramListResponse(BaseModel):
    total: int
    items: list[BountyProgramRead]


class BountySyncResponse(BaseModel):
    platforms_synced: list[str]
    programs_scanned: int
    programs_with_github: int
    assets_upserted: int
    errors: list[str] = Field(default_factory=list)


class BountyCustomImportResponse(BaseModel):
    program: BountyProgramRead
    assets: list[BountyAssetRead]
    assets_extracted: int


class BountyImportTargetsRequest(BaseModel):
    asset_ids: list[str] = Field(default_factory=list, max_length=200)
    platform: str | None = None
    program_id: str | None = None
    bounty_only: bool = False
    open_only: bool = True
    limit: int = Field(default=25, ge=1, le=200)
    scan_commits: bool = True
    max_commits: int = Field(default=15, ge=0, le=100)


class BountyImportTargetsResponse(BaseModel):
    targets_created: int
    targets_existing: int
    target_ids: list[str]


class BountyScanRequest(BaseModel):
    asset_ids: list[str] = Field(default_factory=list, max_length=50)
    platform: str | None = None
    program_id: str | None = None
    bounty_only: bool = False
    open_only: bool = True
    limit: int = Field(default=10, ge=1, le=50)
    scan_commits: bool = True
    max_commits_per_repo: int = Field(default=10, ge=0, le=100)
    max_files_per_repo: int = Field(default=40, ge=1, le=300)
    rule_ids: list[str] | None = None
    use_gitleaks: bool = True
    use_entropy: bool = True
    notify_on_findings: bool = True
    auto_resume_on_rate_limit: bool = True
    max_resume_attempts: int = Field(default=3, ge=1, le=10)
