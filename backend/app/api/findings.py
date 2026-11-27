"""Findings listing, detail inspection, and triage endpoints."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.database.session import get_db
from app.findings.service import FindingService
from app.models.entities import Finding
from app.schemas.findings import FindingListResponse, FindingRead, FindingUpdate

router = APIRouter(prefix="/api/findings", tags=["findings"])


@router.get("", response_model=FindingListResponse, summary="Search and filter findings")
def list_findings(
    repository: str | None = Query(default=None),
    organization: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    category: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    scan_id: str | None = Query(default=None),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> FindingListResponse:
    items, total = FindingService.list_findings(
        db,
        repository=repository,
        organization=organization,
        severity=severity,
        category=category,
        status=finding_status,
        scan_id=scan_id,
        date_from=date_from,
        date_to=date_to,
        search=search,
        limit=limit,
        offset=offset,
    )
    return FindingListResponse(
        items=[FindingRead.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{finding_id}", response_model=FindingRead, summary="Get redacted finding details")
def get_finding(
    finding_id: str,
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> FindingRead:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    return FindingRead.model_validate(finding)


@router.patch("/{finding_id}", response_model=FindingRead, summary="Update finding triage status or notes")
def update_finding(
    finding_id: str,
    payload: FindingUpdate,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> FindingRead:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    ip = request.client.host if request.client else None
    try:
        updated = FindingService.update_finding(
            db,
            finding=finding,
            status_value=payload.status,
            resolution_note=payload.resolution_note,
            duplicate_of_id=payload.duplicate_of_id,
            actor=principal.username,
            ip_address=ip,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return FindingRead.model_validate(updated)
