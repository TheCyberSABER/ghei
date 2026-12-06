"""Finding management, deduplication, filtering, and responsible disclosure service."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.analysis.risk_engine import RiskAssessmentEngine
from app.core.redaction import RedactionEngine
from app.detection.engine import DetectedSecretCandidate
from app.models.entities import AuditLog, Finding, FindingStatus


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def build_finding_source_urls(
    *,
    repository_url: str | None,
    repository_full_name: str,
    file_path: str,
    line_number: int | None = None,
    commit_sha: str | None = None,
) -> tuple[str, str | None]:
    """Construct direct GitHub web URLs to the original source file (with line anchor) and optional commit diff."""
    base_repo = (repository_url or "").strip().rstrip("/")
    if not (base_repo.startswith("https://") or base_repo.startswith("http://")):
        base_repo = f"https://github.com/{repository_full_name.strip('/')}"

    clean_path = quote((file_path or "").lstrip("/"), safe="/")
    ref = commit_sha.strip() if commit_sha and commit_sha.strip() else "HEAD"
    file_url = f"{base_repo}/blob/{ref}/{clean_path}" if clean_path else base_repo
    if clean_path and line_number and line_number > 0 and not (commit_sha and commit_sha.strip()):
        file_url = f"{file_url}#L{int(line_number)}"
    commit_url = f"{base_repo}/commit/{commit_sha.strip()}" if commit_sha and commit_sha.strip() else None
    return file_url, commit_url


def build_disclosure_guidance(
    *,
    repo_full_name: str,
    repo_url: str,
    security_policy_url: str | None = None,
    owner_url: str | None = None,
    is_private: bool = False,
) -> dict[str, Any]:
    """Build responsible disclosure guidance without automating external contact."""
    owner = repo_full_name.split("/", 1)[0] if "/" in repo_full_name else repo_full_name
    return {
        "repository": repo_full_name,
        "repository_url": repo_url,
        "owner_profile_url": owner_url or f"https://github.com/{owner}",
        "security_policy_url": security_policy_url or f"https://github.com/{repo_full_name}/security/policy",
        "is_private_repo": is_private,
        "guidance": [
            "Do NOT attempt to authenticate with, test, or validate the candidate credential.",
            "Manually review the redacted context and repository file to rule out synthetic test fixtures.",
            "Contact the repository maintainer via their documented SECURITY.md or security contact channel.",
            "Recommend credential rotation/revocation and git history cleanup before closing the finding.",
        ],
    }


class FindingService:
    """Persists, deduplicates, filters, and updates redacted findings."""

    @staticmethod
    def record_candidate(
        db: Session,
        *,
        candidate: DetectedSecretCandidate,
        scan_id: str,
        repo_full_name: str,
        repo_url: str,
        is_private_repo: bool,
        commit_sha: str | None = None,
        commit_author: str | None = None,
        security_policy_url: str | None = None,
        owner_url: str | None = None,
    ) -> tuple[Finding, bool, bool]:
        """Record a redacted detection candidate with deterministic deduplication.

        Returns (finding, is_newly_created, should_notify).
        """
        now = _utcnow()
        organization = repo_full_name.split("/", 1)[0] if "/" in repo_full_name else repo_full_name

        # 1. Exact deduplication key: (repo, file_path, HMAC fingerprint)
        existing = db.scalar(
            select(Finding).where(
                Finding.repository_full_name == repo_full_name,
                Finding.file_path == candidate.file_path,
                Finding.fingerprint == candidate.fingerprint,
            )
        )
        if existing is not None:
            existing.last_seen_at = now
            existing.last_scan_id = scan_id
            existing.occurrence_count += 1
            if commit_sha:
                existing.commit_sha = commit_sha
            if commit_author:
                existing.commit_author = commit_author

            should_notify = False
            if existing.status == FindingStatus.RESOLVED.value:
                existing.status = FindingStatus.NEW.value
                existing.resolved_at = None
                should_notify = True
            elif existing.status == FindingStatus.NEW.value and existing.first_scan_id != scan_id:
                existing.status = FindingStatus.PREVIOUSLY_OBSERVED.value

            db.flush()
            return existing, False, should_notify

        # 2. Cross-location / cross-repo fingerprint correlation
        prior_same_fp = db.scalar(
            select(Finding)
            .where(Finding.fingerprint == candidate.fingerprint)
            .order_by(Finding.detected_at.asc())
        )
        same_repo_duplicate = bool(
            prior_same_fp is not None and prior_same_fp.repository_full_name == repo_full_name
        )

        assessment = RiskAssessmentEngine.assess(
            candidate,
            is_duplicate_across_scans=prior_same_fp is not None,
        )

        initial_status = (
            FindingStatus.DUPLICATE.value if same_repo_duplicate else FindingStatus.NEW.value
        )
        should_notify = not same_repo_duplicate and not candidate.is_placeholder_suspected

        disclosure = build_disclosure_guidance(
            repo_full_name=repo_full_name,
            repo_url=repo_url,
            security_policy_url=security_policy_url,
            owner_url=owner_url,
            is_private=is_private_repo,
        )

        # Defense-in-depth scrub before DB insert
        safe_preview = RedactionEngine.redact_text(candidate.redacted_preview)
        safe_context = RedactionEngine.redact_text(candidate.redacted_context)

        finding = Finding(
            fingerprint=candidate.fingerprint,
            secret_category=candidate.secret_category,
            rule_id=candidate.rule_id,
            rule_name=candidate.rule_name,
            detection_engine=candidate.detection_engine,
            redacted_preview=safe_preview[:255],
            redacted_context=safe_context,
            repository_full_name=repo_full_name,
            organization=organization,
            repository_url=repo_url,
            is_private_repo=is_private_repo,
            file_path=candidate.file_path[:512],
            line_number=candidate.line_number,
            commit_sha=commit_sha,
            commit_author=commit_author,
            severity=assessment.severity,
            risk_score=assessment.risk_score,
            confidence=assessment.confidence,
            entropy_score=candidate.entropy_score,
            is_placeholder_suspected=candidate.is_placeholder_suspected,
            risk_factors=assessment.risk_factors,
            status=initial_status,
            duplicate_of_id=prior_same_fp.id if prior_same_fp is not None else None,
            occurrence_count=1,
            first_scan_id=scan_id,
            last_scan_id=scan_id,
            detected_at=now,
            last_seen_at=now,
            disclosure_channel=disclosure,
        )
        db.add(finding)
        db.flush()
        return finding, True, should_notify

    @staticmethod
    def list_findings(
        db: Session,
        *,
        repository: str | None = None,
        organization: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        status: str | None = None,
        scan_id: str | None = None,
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Finding], int]:
        stmt = select(Finding)
        count_stmt = select(func.count()).select_from(Finding)

        filters = []
        if repository:
            filters.append(Finding.repository_full_name.ilike(f"%{repository.strip()}%"))
        if organization:
            filters.append(Finding.organization.ilike(f"%{organization.strip()}%"))
        if severity:
            filters.append(Finding.severity == severity.strip().upper())
        if category:
            filters.append(Finding.secret_category == category.strip().lower())
        if status:
            filters.append(Finding.status == status.strip().lower())
        if scan_id:
            filters.append(or_(Finding.first_scan_id == scan_id, Finding.last_scan_id == scan_id))
        if date_from:
            filters.append(Finding.detected_at >= date_from)
        if date_to:
            filters.append(Finding.detected_at <= date_to)
        if search:
            q = f"%{search.strip()}%"
            filters.append(
                or_(
                    Finding.repository_full_name.ilike(q),
                    Finding.file_path.ilike(q),
                    Finding.rule_name.ilike(q),
                    Finding.secret_category.ilike(q),
                    Finding.redacted_preview.ilike(q),
                )
            )

        for cond in filters:
            stmt = stmt.where(cond)
            count_stmt = count_stmt.where(cond)

        total = int(db.scalar(count_stmt) or 0)
        items = list(
            db.scalars(
                stmt.order_by(Finding.risk_score.desc(), Finding.detected_at.desc())
                .limit(limit)
                .offset(offset)
            ).all()
        )
        return items, total

    @staticmethod
    def update_finding(
        db: Session,
        *,
        finding: Finding,
        status_value: str | None,
        resolution_note: str | None,
        duplicate_of_id: str | None,
        actor: str,
        ip_address: str | None = None,
    ) -> Finding:
        previous_status = finding.status
        if status_value is not None:
            finding.status = status_value
            if status_value == FindingStatus.RESOLVED.value:
                finding.resolved_at = _utcnow()
            elif previous_status == FindingStatus.RESOLVED.value:
                finding.resolved_at = None

        if resolution_note is not None:
            finding.resolution_note = RedactionEngine.redact_text(resolution_note)

        if duplicate_of_id is not None:
            if duplicate_of_id == finding.id:
                raise ValueError("A finding cannot reference itself as duplicate parent.")
            parent = db.get(Finding, duplicate_of_id)
            if parent is None:
                raise ValueError("Referenced duplicate_of_id finding does not exist.")
            finding.duplicate_of_id = duplicate_of_id

        db.add(
            AuditLog(
                actor=actor,
                action="finding.update",
                resource_type="finding",
                resource_id=finding.id,
                details={
                    "previous_status": previous_status,
                    "new_status": finding.status,
                    "has_resolution_note": bool(finding.resolution_note),
                },
                ip_address=ip_address,
            )
        )
        db.commit()
        db.refresh(finding)
        return finding
