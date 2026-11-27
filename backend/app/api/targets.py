"""Monitored target management endpoints (users, organizations, repositories)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.database.session import get_db
from app.models.entities import AuditLog, Target
from app.schemas.targets import TargetCreate, TargetRead, TargetUpdate

router = APIRouter(prefix="/api/targets", tags=["targets"])


@router.get("", response_model=list[TargetRead], summary="List monitored GitHub targets")
def list_targets(
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> list[TargetRead]:
    rows = db.scalars(select(Target).order_by(Target.created_at.desc())).all()
    return [TargetRead.model_validate(r) for r in rows]


@router.post("", response_model=TargetRead, status_code=status.HTTP_201_CREATED, summary="Add a monitoring target")
def create_target(
    payload: TargetCreate,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> TargetRead:
    existing = db.scalar(
        select(Target).where(
            Target.target_type == payload.target_type,
            Target.identifier == payload.identifier,
        )
    )
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Target already exists.")

    target = Target(
        target_type=payload.target_type,
        identifier=payload.identifier,
        display_name=payload.display_name or payload.identifier,
        enabled=payload.enabled,
        allow_private=payload.allow_private,
        authorization_note=payload.authorization_note,
        scan_commits=payload.scan_commits,
        max_commits=payload.max_commits,
    )
    db.add(target)
    db.flush()
    db.add(
        AuditLog(
            actor=principal.username,
            action="target.create",
            resource_type="target",
            resource_id=target.id,
            details={
                "target_type": target.target_type,
                "identifier": target.identifier,
                "allow_private": target.allow_private,
            },
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()
    db.refresh(target)
    return TargetRead.model_validate(target)


@router.patch("/{target_id}", response_model=TargetRead, summary="Update target access or scan configuration")
def update_target(
    target_id: str,
    payload: TargetUpdate,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> TargetRead:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")

    for field_name in ("display_name", "enabled", "allow_private", "authorization_note", "scan_commits", "max_commits"):
        val = getattr(payload, field_name)
        if val is not None:
            setattr(target, field_name, val)

    db.add(
        AuditLog(
            actor=principal.username,
            action="target.update",
            resource_type="target",
            resource_id=target.id,
            details={"allow_private": target.allow_private, "enabled": target.enabled},
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()
    db.refresh(target)
    return TargetRead.model_validate(target)


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete a target (retains findings)")
def delete_target(
    target_id: str,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> None:
    target = db.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    ident = target.identifier
    db.delete(target)
    db.add(
        AuditLog(
            actor=principal.username,
            action="target.delete",
            resource_type="target",
            resource_id=target_id,
            details={"identifier": ident},
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()
