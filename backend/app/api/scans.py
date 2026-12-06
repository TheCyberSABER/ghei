"""On-demand scan execution and lifecycle endpoints."""

from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_scan_orchestrator
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.database.session import get_db
from app.models.entities import Scan, ScanStatus
from app.schemas.scans import GlobalScanRequest, LiveMonitorResponse, ScanRead, TargetedScanRequest
from app.services.scan_service import ScanOrchestrator

router = APIRouter(prefix="/api/scans", tags=["scans"])


@router.post(
    "/global",
    response_model=ScanRead,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Start an on-demand Global Discovery scan",
)
def start_global_scan(
    payload: GlobalScanRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    orchestrator: ScanOrchestrator = Depends(get_scan_orchestrator),
) -> ScanRead:
    ip = request.client.host if request.client else None
    scan = orchestrator.create_global_scan(db, payload, actor=principal.username, ip_address=ip)
    background_tasks.add_task(orchestrator.execute_scan, scan.id)
    return ScanRead.model_validate(scan)


@router.post(
    "/targeted",
    response_model=ScanRead,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Start an on-demand Targeted Monitoring scan",
)
def start_targeted_scan(
    payload: TargetedScanRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    orchestrator: ScanOrchestrator = Depends(get_scan_orchestrator),
) -> ScanRead:
    ip = request.client.host if request.client else None
    scan = orchestrator.create_targeted_scan(db, payload, actor=principal.username, ip_address=ip)
    background_tasks.add_task(orchestrator.execute_scan, scan.id)
    return ScanRead.model_validate(scan)


@router.get("", response_model=list[ScanRead], summary="List recent scans")
def list_scans(
    scan_mode: str | None = Query(default=None),
    scan_status: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> list[ScanRead]:
    stmt = select(Scan)
    if scan_mode:
        stmt = stmt.where(Scan.scan_mode == scan_mode.strip().lower())
    if scan_status:
        stmt = stmt.where(Scan.status == scan_status.strip().lower())
    rows = db.scalars(stmt.order_by(Scan.created_at.desc()).limit(limit).offset(offset)).all()
    return [ScanRead.model_validate(row) for row in rows]


@router.get("/live", response_model=LiveMonitorResponse, summary="Get real-time live scan telemetry, event feed, and rate-limit quota")
def get_live_scans(
    recent_limit: int = Query(default=8, ge=1, le=30),
    findings_limit: int = Query(default=12, ge=1, le=50),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> LiveMonitorResponse:
    return ScanOrchestrator.get_live_monitor_snapshot(
        db,
        recent_limit=recent_limit,
        findings_limit=findings_limit,
    )


@router.get("/{scan_id}", response_model=ScanRead, summary="Get scan status and progress")
def get_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> ScanRead:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return ScanRead.model_validate(scan)


@router.post("/{scan_id}/cancel", response_model=ScanRead, summary="Safely cancel a queued, running, or waiting scan")
def cancel_scan(
    scan_id: str,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> ScanRead:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    if scan.status in (ScanStatus.COMPLETED.value, ScanStatus.CANCELLED.value, ScanStatus.FAILED.value):
        return ScanRead.model_validate(scan)
    ip = request.client.host if request.client else None
    updated = ScanOrchestrator.request_cancel(db, scan, actor=principal.username, ip_address=ip)
    return ScanRead.model_validate(updated)


@router.post(
    "/{scan_id}/resume",
    response_model=ScanRead,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Manually resume a rate-limited scan from its checkpoint",
)
def resume_scan(
    scan_id: str,
    background_tasks: BackgroundTasks,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    orchestrator: ScanOrchestrator = Depends(get_scan_orchestrator),
) -> ScanRead:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    if scan.status not in (ScanStatus.RATE_LIMITED.value, ScanStatus.WAITING_RATE_LIMIT.value):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Only rate-limited scans can be resumed (current status: {scan.status}).",
        )
    ip = request.client.host if request.client else None
    updated = orchestrator.manual_resume(db, scan, actor=principal.username, ip_address=ip)
    background_tasks.add_task(orchestrator.execute_scan, updated.id)
    return ScanRead.model_validate(updated)
