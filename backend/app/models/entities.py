"""SQLAlchemy ORM models."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    """Generate a string UUID4 identifier."""
    return str(uuid.uuid4())


class TargetType(str, Enum):
    USER = "user"
    ORG = "org"
    REPO = "repo"


class ScanMode(str, Enum):
    GLOBAL = "global"
    TARGETED = "targeted"


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    WAITING_RATE_LIMIT = "waiting_rate_limit"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"
    RATE_LIMITED = "rate_limited"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class FindingStatus(str, Enum):
    NEW = "new"
    PREVIOUSLY_OBSERVED = "previously_observed"
    DUPLICATE = "duplicate"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class Base(DeclarativeBase):
    """Declarative base class for all ORM entities."""


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="admin")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Target(Base):
    __tablename__ = "targets"
    __table_args__ = (UniqueConstraint("target_type", "identifier", name="uq_target_type_identifier"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    target_type: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    identifier: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    allow_private: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    authorization_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    scan_commits: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    max_commits: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_mode: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default=ScanStatus.QUEUED.value, index=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    config_snapshot: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    target_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    progress_message: Mapped[str] = mapped_column(String(512), nullable=False, default="Queued")
    items_discovered: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    files_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    commits_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_new: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_deduplicated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    auto_resume_on_rate_limit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    rate_limit_reset_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_resume_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resume_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_resume_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    resume_state: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ScanCheckpoint(Base):
    __tablename__ = "scan_checkpoints"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    checkpoint_key: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    last_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_cursor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_page: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    metadata_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class Finding(Base):
    """Redacted exposure finding. Plaintext secret values are NEVER persisted."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("repository_full_name", "file_path", "fingerprint", name="uq_finding_repo_path_fp"),
        Index("ix_findings_severity_status", "severity", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    secret_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(255), nullable=False)
    detection_engine: Mapped[str] = mapped_column(String(32), nullable=False, default="custom")

    redacted_preview: Mapped[str] = mapped_column(String(255), nullable=False)
    redacted_context: Mapped[str] = mapped_column(Text, nullable=False, default="")

    repository_full_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    organization: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    repository_url: Mapped[str] = mapped_column(String(512), nullable=False)
    is_private_repo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    line_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    commit_author: Mapped[str | None] = mapped_column(String(255), nullable=True)

    severity: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    entropy_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    is_placeholder_suspected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    risk_factors: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    status: Mapped[str] = mapped_column(String(32), nullable=False, default=FindingStatus.NEW.value, index=True)
    duplicate_of_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("findings.id"), nullable=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    first_scan_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("scans.id"), nullable=True)
    last_scan_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("scans.id"), nullable=True)

    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)

    disclosure_channel: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    duplicate_parent: Mapped["Finding | None"] = relationship("Finding", remote_side=[id], uselist=False)


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    rule_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    pattern: Mapped[str] = mapped_column(Text, nullable=False)
    capture_group: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default=Severity.MEDIUM.value)
    keywords: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    min_entropy: Mapped[float] = mapped_column(Float, nullable=False, default=3.2)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_builtin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value_json: Mapped[dict | list | str | int | float | bool | None] = mapped_column(JSON, nullable=True)
    encrypted_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_secret: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)


class BugBountyProgram(Base):
    """Public bug bounty or VDP program synchronized from platform scope feeds."""

    __tablename__ = "bug_bounty_programs"
    __table_args__ = (UniqueConstraint("platform", "program_handle", name="uq_bounty_platform_handle"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    platform: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    program_handle: Mapped[str] = mapped_column(String(191), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    program_url: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    offers_bounties: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    min_bounty: Mapped[str | None] = mapped_column(String(64), nullable=True)
    max_bounty: Mapped[str | None] = mapped_column(String(64), nullable=True)
    submission_state: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    managed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    source_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    last_synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    assets: Mapped[list["BugBountyAsset"]] = relationship(
        "BugBountyAsset",
        back_populates="program",
        cascade="all, delete-orphan",
    )


class BugBountyAsset(Base):
    """Normalized in-scope GitHub repository or organization extracted from a bug bounty program."""

    __tablename__ = "bug_bounty_assets"
    __table_args__ = (UniqueConstraint("program_id", "target_type", "identifier", name="uq_bounty_program_target"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    program_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("bug_bounty_programs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    platform: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    raw_identifier: Mapped[str] = mapped_column(String(512), nullable=False)
    target_type: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    identifier: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    asset_type: Mapped[str] = mapped_column(String(64), nullable=False, default="SOURCE_CODE")
    eligible_for_bounty: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    max_severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    instruction: Mapped[str | None] = mapped_column(Text, nullable=True)
    in_scope: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    target_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("targets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    program: Mapped["BugBountyProgram"] = relationship("BugBountyProgram", back_populates="assets")
