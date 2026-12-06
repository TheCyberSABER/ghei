"""Bug bounty platform scope discovery, custom program import, and scan launch endpoints."""

from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_bounty_service, get_scan_orchestrator
from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.database.session import get_db
from app.schemas.bounties import (
    BountyAssetListResponse,
    BountyCustomImportRequest,
    BountyCustomImportResponse,
    BountyImportTargetsRequest,
    BountyImportTargetsResponse,
    BountyPlatformStatsRead,
    BountyProgramListResponse,
    BountyScanRequest,
    BountySyncRequest,
    BountySyncResponse,
)
from app.schemas.scans import ScanRead, TargetedScanRequest
from app.services.bounty_service import BugBountyService
from app.services.scan_service import ScanOrchestrator

router = APIRouter(prefix="/api/bounties", tags=["bug-bounties"])


@router.get("/platforms", response_model=list[BountyPlatformStatsRead], summary="List supported bug bounty platforms and stats")
def list_bounty_platforms(
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: BugBountyService = Depends(get_bounty_service),
) -> list[BountyPlatformStatsRead]:
    return service.get_platform_stats(db)


@router.get("/programs", response_model=BountyProgramListResponse, summary="List synced bug bounty programs with GitHub scopes")
def list_bounty_programs(
    platform: str | None = Query(default=None),
    search: str | None = Query(default=None),
    bounty_only: bool = Query(default=False),
    open_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: BugBountyService = Depends(get_bounty_service),
) -> BountyProgramListResponse:
    return service.list_programs(
        db,
        platform=platform,
        search=search,
        bounty_only=bounty_only,
        open_only=open_only,
        limit=limit,
        offset=offset,
    )


@router.get("/assets", response_model=BountyAssetListResponse, summary="List in-scope GitHub repositories and organizations from bug bounty programs")
def list_bounty_assets(
    platform: str | None = Query(default=None),
    program_id: str | None = Query(default=None),
    target_type: str | None = Query(default=None),
    search: str | None = Query(default=None),
    bounty_only: bool = Query(default=False),
    open_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: BugBountyService = Depends(get_bounty_service),
) -> BountyAssetListResponse:
    return service.list_assets(
        db,
        platform=platform,
        program_id=program_id,
        target_type=target_type,
        search=search,
        bounty_only=bounty_only,
        open_only=open_only,
        limit=limit,
        offset=offset,
    )


@router.post("/sync", response_model=BountySyncResponse, summary="Synchronize bug bounty scope feeds (HackerOne, Bugcrowd, Intigriti, YesWeHack, or custom URL)")
async def sync_bounty_scopes(
    payload: BountySyncRequest,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: BugBountyService = Depends(get_bounty_service),
) -> BountySyncResponse:
    ip = request.client.host if request.client else None
    try:
        return await service.sync_feeds(db, payload, actor=principal.username, ip_address=ip)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/import-custom", response_model=BountyCustomImportResponse, status_code=status.HTTP_201_CREATED, summary="Import any custom bug bounty program scope text or GitHub URLs")
def import_custom_bounty_program(
    payload: BountyCustomImportRequest,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: BugBountyService = Depends(get_bounty_service),
) -> BountyCustomImportResponse:
    ip = request.client.host if request.client else None
    try:
        return service.import_custom_scope(db, payload, actor=principal.username, ip_address=ip)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc


@router.post("/import-targets", response_model=BountyImportTargetsResponse, summary="Import selected in-scope bug bounty GitHub assets into monitored targets")
def import_bounty_targets(
    payload: BountyImportTargetsRequest,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: BugBountyService = Depends(get_bounty_service),
) -> BountyImportTargetsResponse:
    ip = request.client.host if request.client else None
    try:
        return service.resolve_and_import_targets(db, payload, actor=principal.username, ip_address=ip)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post(
    "/scan",
    response_model=ScanRead,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Import selected bug bounty scope assets as authorized public targets and start a Targeted Scan",
)
def scan_bounty_assets(
    payload: BountyScanRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: BugBountyService = Depends(get_bounty_service),
    orchestrator: ScanOrchestrator = Depends(get_scan_orchestrator),
) -> ScanRead:
    ip = request.client.host if request.client else None
    try:
        imported = service.resolve_and_import_targets(
            db,
            BountyImportTargetsRequest(
                asset_ids=payload.asset_ids,
                platform=payload.platform,
                program_id=payload.program_id,
                bounty_only=payload.bounty_only,
                open_only=payload.open_only,
                limit=payload.limit,
                scan_commits=payload.scan_commits,
                max_commits=payload.max_commits_per_repo,
            ),
            actor=principal.username,
            ip_address=ip,
            action_name="bounty.scan.import_targets",
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    scan_req = TargetedScanRequest(
        target_ids=imported.target_ids[:50],
        ad_hoc_targets=[],
        scan_commits=payload.scan_commits,
        max_commits_per_repo=payload.max_commits_per_repo,
        max_files_per_repo=payload.max_files_per_repo,
        rule_ids=payload.rule_ids,
        use_gitleaks=payload.use_gitleaks,
        use_entropy=payload.use_entropy,
        notify_on_findings=payload.notify_on_findings,
        auto_resume_on_rate_limit=payload.auto_resume_on_rate_limit,
        max_resume_attempts=payload.max_resume_attempts,
    )
    scan = orchestrator.create_targeted_scan(db, scan_req, actor=principal.username, ip_address=ip)
    background_tasks.add_task(orchestrator.execute_scan, scan.id)
    return ScanRead.model_validate(scan)


@router.delete("/programs/{program_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Remove a bug bounty program entry")
def delete_bounty_program(
    program_id: str,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: BugBountyService = Depends(get_bounty_service),
) -> None:
    ip = request.client.host if request.client else None
    if not service.delete_program(db, program_id, actor=principal.username, ip_address=ip):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Bug bounty program not found.")
