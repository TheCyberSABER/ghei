"""Detection rule management endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import AuthenticatedPrincipal, get_current_principal
from app.database.session import get_db
from app.models.entities import AuditLog, DetectionRule
from app.schemas.settings import RuleCreate, RuleRead, RuleUpdate

router = APIRouter(prefix="/api/rules", tags=["rules"])


@router.get("", response_model=list[RuleRead], summary="List built-in and custom detection rules")
def list_rules(
    db: Session = Depends(get_db),
    _principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> list[RuleRead]:
    rows = db.scalars(select(DetectionRule).order_by(DetectionRule.is_builtin.desc(), DetectionRule.rule_id.asc())).all()
    return [RuleRead.model_validate(r) for r in rows]


@router.post("", response_model=RuleRead, status_code=status.HTTP_201_CREATED, summary="Create custom detection rule")
def create_rule(
    payload: RuleCreate,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> RuleRead:
    existing = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == payload.rule_id))
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Rule ID already exists.")

    rule = DetectionRule(
        rule_id=payload.rule_id,
        name=payload.name,
        category=payload.category,
        pattern=payload.pattern,
        capture_group=payload.capture_group,
        severity=payload.severity,
        keywords=payload.keywords,
        min_entropy=payload.min_entropy,
        enabled=payload.enabled,
        is_builtin=False,
        description=payload.description,
    )
    db.add(rule)
    db.add(
        AuditLog(
            actor=principal.username,
            action="rule.create",
            resource_type="detection_rule",
            resource_id=payload.rule_id,
            details={"category": payload.category, "severity": payload.severity},
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()
    db.refresh(rule)
    return RuleRead.model_validate(rule)


@router.patch("/{rule_id}", response_model=RuleRead, summary="Enable, disable, or tune a detection rule")
def update_rule(
    rule_id: str,
    payload: RuleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> RuleRead:
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == rule_id))
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection rule not found.")

    for field_name in ("name", "severity", "min_entropy", "enabled", "description"):
        val = getattr(payload, field_name)
        if val is not None:
            setattr(rule, field_name, val)

    db.add(
        AuditLog(
            actor=principal.username,
            action="rule.update",
            resource_type="detection_rule",
            resource_id=rule.rule_id,
            details={"enabled": rule.enabled, "severity": rule.severity},
            ip_address=request.client.host if request.client else None,
        )
    )
    db.commit()
    db.refresh(rule)
    return RuleRead.model_validate(rule)
