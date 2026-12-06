"""Finding management schemas (strictly redacted; raw secrets never modeled)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

from app.findings.service import build_finding_source_urls

FindingStatusLiteral = Literal[
    "new",
    "previously_observed",
    "duplicate",
    "acknowledged",
    "resolved",
    "false_positive",
]


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    fingerprint: str
    secret_category: str
    rule_id: str
    rule_name: str
    detection_engine: str
    redacted_preview: str
    redacted_context: str
    repository_full_name: str
    organization: str
    repository_url: str
    is_private_repo: bool
    file_path: str
    line_number: int | None
    commit_sha: str | None
    commit_author: str | None
    severity: str
    risk_score: int
    confidence: float
    entropy_score: float
    is_placeholder_suspected: bool
    risk_factors: list
    status: str
    duplicate_of_id: str | None
    occurrence_count: int
    first_scan_id: str | None
    last_scan_id: str | None
    detected_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None
    resolution_note: str | None
    disclosure_channel: dict
    notified_at: datetime | None

    @computed_field
    @property
    def source_url(self) -> str:
        file_url, _ = build_finding_source_urls(
            repository_url=self.repository_url,
            repository_full_name=self.repository_full_name,
            file_path=self.file_path,
            line_number=self.line_number,
            commit_sha=self.commit_sha,
        )
        return file_url

    @computed_field
    @property
    def commit_url(self) -> str | None:
        _, commit_link = build_finding_source_urls(
            repository_url=self.repository_url,
            repository_full_name=self.repository_full_name,
            file_path=self.file_path,
            line_number=self.line_number,
            commit_sha=self.commit_sha,
        )
        return commit_link


class FindingListResponse(BaseModel):
    items: list[FindingRead]
    total: int
    limit: int
    offset: int


class FindingUpdate(BaseModel):
    status: FindingStatusLiteral | None = None
    resolution_note: str | None = Field(default=None, max_length=2000)
    duplicate_of_id: str | None = Field(default=None, max_length=36)
