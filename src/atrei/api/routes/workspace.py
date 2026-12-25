"""M5 workspace API: skills catalog, engagement memory, notification channels and exports."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import func, select

from atrei.api.deps import AuditDep, CurrentAuth, DbSession
from atrei.api.schemas import (
    MemoryCreate,
    MemoryList,
    MemoryOut,
    NotificationChannelCreate,
    NotificationChannelList,
    NotificationChannelOut,
    NotificationChannelUpdate,
    SkillList,
    SkillOut,
)
from atrei.db.models import Finding
from atrei.services.exports import (
    EXPORT_FORMATS,
    ExportError,
    ExportNotFound,
    build_export,
)
from atrei.services.memory import (
    MemoryError,
    MemoryNotFound,
    create_memory,
    delete_memory,
    list_memories,
)
from atrei.services.notifications import (
    NotificationError,
    NotificationNotFound,
    create_channel,
    delete_channel,
    get_channel,
    list_channels,
    update_channel,
)
from atrei.skills import list_skills

skills_router = APIRouter(prefix="/skills", tags=["skills"])
workspace_router = APIRouter(tags=["workspace"])


@skills_router.get("", response_model=SkillList)
def list_skills_endpoint(_auth: CurrentAuth) -> SkillList:
    skills = list_skills()
    items = [
        SkillOut(name=skill.name, title=skill.title, description=skill.description)
        for skill in skills
    ]
    return SkillList(items=items, total=len(items))


# --------------------------------------------------------------------------- engagement memory


@workspace_router.get("/engagements/{engagement_id}/memories", response_model=MemoryList)
def list_memories_endpoint(engagement_id: str, db: DbSession, _auth: CurrentAuth) -> MemoryList:
    try:
        rows = list_memories(db, engagement_id)
    except MemoryNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return MemoryList(items=[MemoryOut.model_validate(row) for row in rows], total=len(rows))


@workspace_router.post(
    "/engagements/{engagement_id}/memories",
    response_model=MemoryOut,
    status_code=status.HTTP_201_CREATED,
)
def create_memory_endpoint(
    engagement_id: str,
    payload: MemoryCreate,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> MemoryOut:
    try:
        row = create_memory(
            db,
            engagement_id=engagement_id,
            title=payload.title,
            content=payload.content,
            pinned=payload.pinned,
            created_by=auth.user.username,
        )
    except MemoryNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except MemoryError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    audit.record(
        auth.user.username,
        "memory.created",
        subject=row.id,
        details={"engagement_id": engagement_id, "title": row.title, "pinned": row.pinned},
    )
    return MemoryOut.model_validate(row)


@workspace_router.delete("/memories/{memory_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_memory_endpoint(
    memory_id: str, db: DbSession, auth: CurrentAuth, audit: AuditDep
) -> Response:
    try:
        engagement_id = delete_memory(db, memory_id)
    except MemoryNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    audit.record(
        auth.user.username,
        "memory.deleted",
        subject=memory_id,
        details={"engagement_id": engagement_id},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- notifications


@workspace_router.get("/notifications/channels", response_model=NotificationChannelList)
def list_channels_endpoint(db: DbSession, _auth: CurrentAuth) -> NotificationChannelList:
    rows = list_channels(db)
    return NotificationChannelList(
        items=[NotificationChannelOut.model_validate(row) for row in rows], total=len(rows)
    )


@workspace_router.post(
    "/notifications/channels",
    response_model=NotificationChannelOut,
    status_code=status.HTTP_201_CREATED,
)
def create_channel_endpoint(
    payload: NotificationChannelCreate,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> NotificationChannelOut:
    try:
        row = create_channel(
            db,
            name=payload.name,
            url=payload.url,
            events=payload.events,
            enabled=payload.enabled,
            created_by=auth.user.username,
        )
    except NotificationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    audit.record(
        auth.user.username,
        "notification_channel.created",
        subject=row.id,
        details={"name": row.name, "events": list(row.events or []), "enabled": row.enabled},
    )
    return NotificationChannelOut.model_validate(row)


@workspace_router.patch(
    "/notifications/channels/{channel_id}", response_model=NotificationChannelOut
)
def update_channel_endpoint(
    channel_id: str,
    payload: NotificationChannelUpdate,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> NotificationChannelOut:
    try:
        row = get_channel(db, channel_id)
    except NotificationNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    changes = payload.model_dump(exclude_unset=True)
    changes = {key: value for key, value in changes.items() if value is not None}
    try:
        row = update_channel(db, row, changes=changes)
    except NotificationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    audit.record(
        auth.user.username,
        "notification_channel.updated",
        subject=row.id,
        details={"fields": sorted(changes), "enabled": row.enabled},
    )
    return NotificationChannelOut.model_validate(row)


@workspace_router.delete(
    "/notifications/channels/{channel_id}", status_code=status.HTTP_204_NO_CONTENT
)
def delete_channel_endpoint(
    channel_id: str, db: DbSession, auth: CurrentAuth, audit: AuditDep
) -> Response:
    try:
        row = get_channel(db, channel_id)
    except NotificationNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    name = row.name
    delete_channel(db, row)
    audit.record(
        auth.user.username,
        "notification_channel.deleted",
        subject=channel_id,
        details={"name": name},
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- exports


@workspace_router.get("/engagements/{engagement_id}/export")
def export_findings_endpoint(
    engagement_id: str,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
    format: str = Query(default="sarif"),
) -> Response:
    if format not in EXPORT_FORMATS:
        choices = ", ".join(EXPORT_FORMATS)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unsupported export format '{format}' (choose from: {choices})",
        )
    try:
        data, media_type, extension = build_export(db, engagement_id, format)
    except ExportNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ExportError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    count = int(
        db.scalar(
            select(func.count()).select_from(Finding).where(Finding.engagement_id == engagement_id)
        )
        or 0
    )
    audit.record(
        auth.user.username,
        "findings.exported",
        subject=engagement_id,
        details={"format": format, "findings": count, "bytes": len(data)},
    )
    return Response(
        content=data,
        media_type=media_type,
        headers={
            "Content-Disposition": (
                f'attachment; filename="atrei-export-{engagement_id[:8]}.{extension}"'
            ),
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
