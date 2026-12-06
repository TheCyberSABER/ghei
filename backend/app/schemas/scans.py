"""Scan request and progress schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.targets import TargetCreate


class GlobalScanRequest(BaseModel):
    queries: list[str] = Field(
        default_factory=lambda: [
            'filename:.env "SECRET"',
            '"AKIA" "AWS_SECRET_ACCESS_KEY"',
            '"BEGIN RSA PRIVATE KEY"',
            '"ghp_" OR "github_pat_"',
            '"sk_live_"',
        ],
        min_length=1,
        max_length=15,
    )
    max_results_per_query: int = Field(default=20, ge=1, le=100)
    max_files_to_fetch: int = Field(default=40, ge=1, le=200)
    rule_ids: list[str] | None = None
    use_gitleaks: bool = True
    use_entropy: bool = True
    notify_on_findings: bool = True
    auto_resume_on_rate_limit: bool = False
    max_resume_attempts: int = Field(default=3, ge=1, le=10)


class TargetedScanRequest(BaseModel):
    target_ids: list[str] = Field(default_factory=list, max_length=50)
    ad_hoc_targets: list[TargetCreate] = Field(default_factory=list, max_length=20)
    scan_commits: bool = True
    max_commits_per_repo: int = Field(default=15, ge=0, le=100)
    max_files_per_repo: int = Field(default=60, ge=1, le=300)
    rule_ids: list[str] | None = None
    use_gitleaks: bool = True
    use_entropy: bool = True
    notify_on_findings: bool = True
    auto_resume_on_rate_limit: bool = False
    max_resume_attempts: int = Field(default=3, ge=1, le=10)


class ScanRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_mode: str
    status: str
    cancel_requested: bool
    config_snapshot: dict
    target_ids: list
    progress_message: str
    items_discovered: int
    files_scanned: int
    commits_scanned: int
    findings_new: int
    findings_deduplicated: int
    error_message: str | None
    auto_resume_on_rate_limit: bool = False
    rate_limit_reset_at: datetime | None = None
    next_resume_at: datetime | None = None
    resume_attempts: int = 0
    max_resume_attempts: int = 3
    created_by: str
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None


class ScanLiveEventRead(BaseModel):
    timestamp: datetime
    level: str = "info"
    message: str


class GitHubRateLimitRead(BaseModel):
    remaining: int | None = None
    limit: int | None = None
    reset_at: datetime | None = None
    updated_at: datetime | None = None


class LiveScanItemRead(BaseModel):
    id: str
    scan_mode: str
    status: str
    progress_message: str
    items_discovered: int
    files_scanned: int
    commits_scanned: int
    findings_new: int
    findings_deduplicated: int
    error_message: str | None = None
    auto_resume_on_rate_limit: bool = False
    rate_limit_reset_at: datetime | None = None
    next_resume_at: datetime | None = None
    seconds_until_resume: int | None = None
    resume_attempts: int = 0
    max_resume_attempts: int = 3
    elapsed_seconds: float = 0.0
    files_per_minute: float = 0.0
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    events: list[ScanLiveEventRead] = Field(default_factory=list)


class LiveFindingItemRead(BaseModel):
    id: str
    severity: str
    risk_score: int
    secret_category: str
    repository_full_name: str
    repository_url: str = ""
    file_path: str
    line_number: int | None = None
    commit_sha: str | None = None
    redacted_preview: str
    source_url: str = ""
    commit_url: str | None = None
    status: str
    last_seen_at: datetime


class LiveMonitorSummaryRead(BaseModel):
    active_count: int
    running_count: int
    queued_count: int
    waiting_rate_limit_count: int
    active_items_discovered: int
    active_files_scanned: int
    active_commits_scanned: int
    active_findings_new: int


class LiveMonitorResponse(BaseModel):
    server_time: datetime
    summary: LiveMonitorSummaryRead
    github_rate_limit: GitHubRateLimitRead
    active_scans: list[LiveScanItemRead]
    recent_scans: list[LiveScanItemRead]
    recent_findings: list[LiveFindingItemRead]
    feed_events: list[dict[str, Any]] = Field(default_factory=list)
