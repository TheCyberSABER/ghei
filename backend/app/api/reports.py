"""Reporting, summary analytics, sanitized JSON/CSV exports, and audit log endpoints."""

from __future__ import annotations

import csv
import io
import json
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.database.session import get_db
from app.findings.service import FindingService, build_finding_source_urls
from app.models.entities import AuditLog, Finding, FindingStatus, Scan, ScanStatus, Target
from app.schemas.findings import FindingRead
from app.schemas.settings import ReportSummary

router = APIRouter(prefix="/api", tags=["reports"])

GITHUB_LIMITATIONS_SUMMARY = [
    "GitHub Code Search (/search/code) requires a configured personal access token; anonymous code search returns HTTP 401.",
    "Code Search is strictly limited to 10 requests/minute and at most 1,000 results per query.",
    "REST Code Search evaluates literal keywords and qualifiers rather than arbitrary regular expressions.",
    "GitHub Code Search indexes default branches only, skips files larger than 384 KB, and excludes forks by default.",
    "Static detection assesses structural patterns and entropy; active credential validity is never tested.",
]


def _csv_safe(value: object) -> str:
    """Neutralize CSV formula injection (=, +, -, @, tab, CR) on export."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


@router.get("/reports/summary", response_model=ReportSummary, summary="Dashboard summary and finding statistics")
def get_report_summary(
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> ReportSummary:
    total_scans = int(db.scalar(select(func.count()).select_from(Scan)) or 0)
    active_scans = int(
        db.scalar(
            select(func.count())
            .select_from(Scan)
            .where(Scan.status.in_([ScanStatus.QUEUED.value, ScanStatus.RUNNING.value]))
        )
        or 0
    )
    total_targets = int(db.scalar(select(func.count()).select_from(Target)) or 0)
    total_findings = int(db.scalar(select(func.count()).select_from(Finding)) or 0)

    sev_rows = db.execute(select(Finding.severity, func.count()).group_by(Finding.severity)).all()
    severity_breakdown = {str(sev): int(cnt) for sev, cnt in sev_rows}

    cat_rows = db.execute(select(Finding.secret_category, func.count()).group_by(Finding.secret_category)).all()
    category_breakdown = {str(cat): int(cnt) for cat, cnt in cat_rows}

    status_rows = db.execute(select(Finding.status, func.count()).group_by(Finding.status)).all()
    status_breakdown = {str(st): int(cnt) for st, cnt in status_rows}

    top_repo_rows = db.execute(
        select(Finding.repository_full_name, func.count().label("cnt"))
        .group_by(Finding.repository_full_name)
        .order_by(func.count().desc())
        .limit(10)
    ).all()
    top_repositories = [{"repository": r[0], "count": int(r[1])} for r in top_repo_rows]

    recent_scan_rows = db.scalars(select(Scan).order_by(Scan.created_at.desc()).limit(8)).all()
    recent_scans = [
        {
            "id": s.id,
            "scan_mode": s.scan_mode,
            "status": s.status,
            "files_scanned": s.files_scanned,
            "findings_new": s.findings_new,
            "findings_deduplicated": s.findings_deduplicated,
            "created_at": s.created_at.isoformat(),
        }
        for s in recent_scan_rows
    ]

    recent_alert_rows = db.scalars(
        select(Finding)
        .where(
            Finding.severity.in_(["CRITICAL", "HIGH"]),
            Finding.status.notin_([FindingStatus.FALSE_POSITIVE.value, FindingStatus.RESOLVED.value]),
        )
        .order_by(Finding.detected_at.desc())
        .limit(8)
    ).all()
    recent_alerts = []
    for f in recent_alert_rows:
        source_url, commit_url = build_finding_source_urls(
            repository_url=f.repository_url,
            repository_full_name=f.repository_full_name,
            file_path=f.file_path,
            line_number=f.line_number,
            commit_sha=f.commit_sha,
        )
        recent_alerts.append(
            {
                "id": f.id,
                "severity": f.severity,
                "repository": f.repository_full_name,
                "repository_url": f.repository_url,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "secret_category": f.secret_category,
                "redacted_preview": f.redacted_preview,
                "source_url": source_url,
                "commit_url": commit_url,
                "detected_at": f.detected_at.isoformat(),
            }
        )

    return ReportSummary(
        total_scans=total_scans,
        active_scans=active_scans,
        total_targets=total_targets,
        total_findings=total_findings,
        critical_findings=severity_breakdown.get("CRITICAL", 0),
        high_findings=severity_breakdown.get("HIGH", 0),
        new_findings=status_breakdown.get(FindingStatus.NEW.value, 0),
        previously_observed_findings=status_breakdown.get(FindingStatus.PREVIOUSLY_OBSERVED.value, 0),
        duplicate_findings=status_breakdown.get(FindingStatus.DUPLICATE.value, 0),
        acknowledged_findings=status_breakdown.get(FindingStatus.ACKNOWLEDGED.value, 0),
        resolved_findings=status_breakdown.get(FindingStatus.RESOLVED.value, 0),
        false_positive_findings=status_breakdown.get(FindingStatus.FALSE_POSITIVE.value, 0),
        severity_breakdown=severity_breakdown,
        category_breakdown=category_breakdown,
        status_breakdown=status_breakdown,
        top_repositories=top_repositories,
        recent_scans=recent_scans,
        recent_alerts=recent_alerts,
        github_limitations=GITHUB_LIMITATIONS_SUMMARY,
    )


@router.get("/reports/export", summary="Export redacted findings as JSON or CSV")
def export_findings(
    fmt: Literal["json", "csv"] = Query(default="json", alias="format"),
    severity: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    repository: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> Response:
    items, _ = FindingService.list_findings(
        db,
        severity=severity,
        status=finding_status,
        repository=repository,
        limit=5000,
        offset=0,
    )
    serialized = [FindingRead.model_validate(item).model_dump(mode="json") for item in items]

    if fmt == "json":
        payload = json.dumps(
            {
                "disclaimer": "All secret values are redacted; raw credentials are never stored or exported.",
                "count": len(serialized),
                "findings": serialized,
            },
            indent=2,
        )
        return Response(
            content=payload,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="ghei-findings-report.json"'},
        )

    buf = io.StringIO()
    fieldnames = [
        "id",
        "severity",
        "risk_score",
        "confidence",
        "status",
        "secret_category",
        "rule_id",
        "detection_engine",
        "repository_full_name",
        "organization",
        "file_path",
        "line_number",
        "commit_sha",
        "source_url",
        "commit_url",
        "redacted_preview",
        "fingerprint",
        "occurrence_count",
        "detected_at",
        "last_seen_at",
        "resolved_at",
        "resolution_note",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in serialized:
        writer.writerow({key: _csv_safe(row.get(key)) for key in fieldnames})

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="ghei-findings-report.csv"'},
    )


@router.get("/audit-logs", summary="View recent security audit logs")
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> list[dict]:
    rows = db.scalars(select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit)).all()
    return [
        {
            "id": r.id,
            "timestamp": r.timestamp.isoformat(),
            "actor": r.actor,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "details": r.details,
            "ip_address": r.ip_address,
        }
        for r in rows
    ]
