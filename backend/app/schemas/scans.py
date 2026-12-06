"""Scan request and progress schemas."""

from __future__ import annotations

from datetime import datetime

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
