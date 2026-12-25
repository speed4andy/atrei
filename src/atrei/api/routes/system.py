"""Health and dashboard summary endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Request
from sqlalchemy import func, select

from atrei import __version__
from atrei.api.deps import CurrentAuth, DbSession
from atrei.api.schemas import DashboardSummary, HealthOut
from atrei.audit import verify_chain
from atrei.db.models import AuditLog, Engagement, User

router = APIRouter(tags=["system"])


@router.get("/health", response_model=HealthOut)
def health(request: Request, db: DbSession) -> HealthOut:
    settings = request.app.state.settings
    initialized = bool(db.scalar(select(func.count()).select_from(User)))
    return HealthOut(
        status="ok",
        version=__version__,
        database_backend=settings.database_backend,
        initialized=initialized,
    )


@router.get("/dashboard/summary", response_model=DashboardSummary)
def dashboard_summary(request: Request, db: DbSession, _auth: CurrentAuth) -> DashboardSummary:
    rows = db.execute(select(Engagement.status, func.count()).group_by(Engagement.status)).all()
    by_status: dict[str, int] = {str(status): int(count) for status, count in rows}
    audit_entries = int(db.scalar(select(func.count()).select_from(AuditLog)) or 0)
    verification = verify_chain(db)
    return DashboardSummary(
        engagements_total=sum(by_status.values()),
        engagements_by_status=by_status,
        audit_entries=audit_entries,
        audit_chain_valid=verification.valid,
        policy_rules=len(request.app.state.policy_engine.rules),
        version=__version__,
    )
