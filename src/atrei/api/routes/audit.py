"""Audit log browsing and hash-chain verification."""

from __future__ import annotations

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from atrei.api.deps import CurrentAuth, DbSession
from atrei.api.schemas import AuditEntryOut, AuditList, AuditVerifyOut
from atrei.audit import verify_chain
from atrei.db.models import AuditLog

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=AuditList)
def list_audit(
    db: DbSession,
    _auth: CurrentAuth,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> AuditList:
    total = int(db.scalar(select(func.count()).select_from(AuditLog)) or 0)
    rows = db.scalars(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(limit).offset(offset)
    ).all()
    return AuditList(items=[AuditEntryOut.model_validate(row) for row in rows], total=total)


@router.get("/verify", response_model=AuditVerifyOut)
def verify_audit(db: DbSession, _auth: CurrentAuth) -> AuditVerifyOut:
    result = verify_chain(db)
    return AuditVerifyOut.model_validate(result.model_dump())
