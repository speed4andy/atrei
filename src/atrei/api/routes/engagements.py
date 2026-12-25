"""Engagement CRUD with authorization records, scope and status transitions."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import func, select

from atrei.api.deps import AuditDep, CurrentAuth, DbSession
from atrei.api.schemas import (
    EngagementCreate,
    EngagementList,
    EngagementOut,
    EngagementUpdate,
)
from atrei.db.models import Engagement
from atrei.services.engagements import (
    EDITABLE_STATUSES,
    ENGAGEMENT_STATUSES,
    transition_status,
    validate_engagement_fields,
)

router = APIRouter(prefix="/engagements", tags=["engagements"])

_SCOPE_FIELDS = (
    "in_scope_domains",
    "in_scope_ips",
    "allowed_ports",
    "excluded_domains",
    "excluded_ips",
    "allowed_tools",
)
_VALIDATED_FIELDS = (
    *_SCOPE_FIELDS,
    "valid_from",
    "valid_until",
    "authorization_ref",
    "authorized_by",
)


def _get_or_404(db: DbSession, engagement_id: str) -> Engagement:
    engagement = db.get(Engagement, engagement_id)
    if engagement is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Engagement not found")
    return engagement


@router.get("", response_model=EngagementList)
def list_engagements(
    db: DbSession,
    _auth: CurrentAuth,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> EngagementList:
    query = select(Engagement)
    count_query = select(func.count()).select_from(Engagement)
    if status_filter is not None:
        if status_filter not in ENGAGEMENT_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unknown status '{status_filter}'",
            )
        query = query.where(Engagement.status == status_filter)
        count_query = count_query.where(Engagement.status == status_filter)
    total = int(db.scalar(count_query) or 0)
    rows = db.scalars(
        query.order_by(Engagement.created_at.desc(), Engagement.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return EngagementList(items=[EngagementOut.model_validate(row) for row in rows], total=total)


@router.post("", response_model=EngagementOut, status_code=status.HTTP_201_CREATED)
def create_engagement(
    payload: EngagementCreate,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> EngagementOut:
    try:
        normalized = validate_engagement_fields(
            in_scope_domains=payload.in_scope_domains,
            in_scope_ips=payload.in_scope_ips,
            allowed_ports=payload.allowed_ports,
            excluded_domains=payload.excluded_domains,
            excluded_ips=payload.excluded_ips,
            valid_from=payload.valid_from,
            valid_until=payload.valid_until,
            authorization_ref=payload.authorization_ref,
            authorized_by=payload.authorized_by,
            allowed_tools=payload.allowed_tools,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc

    engagement = Engagement(
        name=payload.name,
        client=payload.client,
        description=payload.description,
        allow_active_checks=payload.allow_active_checks,
        rate_limit_rps=payload.rate_limit_rps,
        status="draft",
        **normalized,
    )
    db.add(engagement)
    db.commit()
    db.refresh(engagement)
    audit.record(
        auth.user.username,
        "engagement.created",
        subject=engagement.id,
        details={
            "name": engagement.name,
            "status": engagement.status,
            "authorization_ref": engagement.authorization_ref,
        },
    )
    return EngagementOut.model_validate(engagement)


@router.get("/{engagement_id}", response_model=EngagementOut)
def get_engagement(engagement_id: str, db: DbSession, _auth: CurrentAuth) -> EngagementOut:
    return EngagementOut.model_validate(_get_or_404(db, engagement_id))


@router.patch("/{engagement_id}", response_model=EngagementOut)
def update_engagement(
    engagement_id: str,
    payload: EngagementUpdate,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> EngagementOut:
    engagement = _get_or_404(db, engagement_id)
    if engagement.status == "archived":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Archived engagements are read-only",
        )
    data: dict[str, Any] = payload.model_dump(exclude_unset=True)
    if not data:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="No fields to update",
        )
    null_fields = sorted(key for key, value in data.items() if value is None)
    if null_fields:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Fields cannot be null: {', '.join(null_fields)}",
        )

    old_status = engagement.status
    new_status = data.pop("status", None)
    if data and engagement.status not in EDITABLE_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Engagement in status '{engagement.status}' cannot be edited",
        )

    for key in ("name", "client", "description", "authorization_ref", "authorized_by"):
        if key in data and isinstance(data[key], str):
            data[key] = data[key].strip()

    merged: dict[str, Any] = {
        **{field: getattr(engagement, field) for field in _VALIDATED_FIELDS},
        **{key: value for key, value in data.items() if key in _VALIDATED_FIELDS},
    }
    try:
        normalized = validate_engagement_fields(
            in_scope_domains=merged["in_scope_domains"],
            in_scope_ips=merged["in_scope_ips"],
            allowed_ports=merged["allowed_ports"],
            excluded_domains=merged["excluded_domains"],
            excluded_ips=merged["excluded_ips"],
            valid_from=merged["valid_from"],
            valid_until=merged["valid_until"],
            authorization_ref=merged["authorization_ref"],
            authorized_by=merged["authorized_by"],
            allowed_tools=merged["allowed_tools"],
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc

    for field in _VALIDATED_FIELDS:
        setattr(engagement, field, normalized[field])
    for key in ("name", "client", "description", "allow_active_checks", "rate_limit_rps"):
        if key in data:
            setattr(engagement, key, data[key])
    if new_status is not None:
        try:
            transition_status(engagement, str(new_status))
        except ValueError as exc:
            db.rollback()
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    db.commit()
    db.refresh(engagement)

    audit.record(
        auth.user.username,
        "engagement.updated" if old_status == engagement.status else "engagement.status_changed",
        subject=engagement.id,
        details={
            "fields": sorted(set(data) | ({"status"} if new_status is not None else set())),
            "old_status": old_status,
            "new_status": engagement.status,
        },
    )
    return EngagementOut.model_validate(engagement)


@router.delete("/{engagement_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_engagement(
    engagement_id: str,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> Response:
    engagement = _get_or_404(db, engagement_id)
    if engagement.status not in {"draft", "archived"}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only draft or archived engagements can be deleted; archive it instead",
        )
    name = engagement.name
    db.delete(engagement)
    db.commit()
    audit.record(
        auth.user.username,
        "engagement.deleted",
        subject=engagement_id,
        details={"name": name},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
