"""Operator-reviewed engagement memory (safe notes injected into planner prompts as data)."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from atrei.db.models import Engagement, EngagementMemory, utcnow

MAX_MEMORY_PROMPT_CHARS = 3000
MAX_MEMORIES_IN_PROMPT = 10


class MemoryError(ValueError):
    """Raised for invalid memory input."""


class MemoryNotFound(LookupError):
    """Raised when a memory or engagement does not exist."""


def list_memories(db: Session, engagement_id: str) -> list[EngagementMemory]:
    if db.get(Engagement, engagement_id) is None:
        raise MemoryNotFound("Engagement not found")
    return list(
        db.scalars(
            select(EngagementMemory)
            .where(EngagementMemory.engagement_id == engagement_id)
            .order_by(EngagementMemory.pinned.desc(), EngagementMemory.created_at.desc())
        ).all()
    )


def create_memory(
    db: Session,
    *,
    engagement_id: str,
    title: str,
    content: str,
    pinned: bool = False,
    created_by: str = "",
) -> EngagementMemory:
    if db.get(Engagement, engagement_id) is None:
        raise MemoryNotFound("Engagement not found")
    clean_title = title.strip()
    clean_content = content.strip()
    if not clean_title:
        raise MemoryError("memory title must not be empty")
    if len(clean_title) > 200:
        raise MemoryError("memory title is too long (maximum 200 characters)")
    if not clean_content:
        raise MemoryError("memory content must not be empty")
    if len(clean_content) > 4000:
        raise MemoryError("memory content is too long (maximum 4000 characters)")
    existing = len(
        list(
            db.scalars(
                select(EngagementMemory.id).where(EngagementMemory.engagement_id == engagement_id)
            ).all()
        )
    )
    if existing >= 200:
        raise MemoryError("too many memory notes for this engagement (maximum 200)")
    now = utcnow()
    row = EngagementMemory(
        engagement_id=engagement_id,
        title=clean_title,
        content=clean_content,
        pinned=bool(pinned),
        created_by=created_by[:128],
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def delete_memory(db: Session, memory_id: str) -> str:
    row = db.get(EngagementMemory, memory_id)
    if row is None:
        raise MemoryNotFound("Memory note not found")
    engagement_id = row.engagement_id
    db.delete(row)
    db.commit()
    return engagement_id


def memory_prompt_text(
    db: Session,
    engagement_id: str,
    *,
    limit: int = MAX_MEMORIES_IN_PROMPT,
    max_chars: int = MAX_MEMORY_PROMPT_CHARS,
) -> str:
    """Render pinned/recent memory notes as trusted-operator-context data for the planner."""
    rows = db.scalars(
        select(EngagementMemory)
        .where(EngagementMemory.engagement_id == engagement_id)
        .order_by(EngagementMemory.pinned.desc(), EngagementMemory.created_at.desc())
        .limit(limit)
    ).all()
    lines: list[str] = []
    for row in rows:
        text = " ".join(row.content.split())
        if len(text) > 500:
            text = text[:500].rstrip() + "…"
        lines.append(f"- [{row.title}] {text}")
    rendered = "\n".join(lines)
    if len(rendered) > max_chars:
        rendered = rendered[:max_chars].rstrip() + "\n… (memory truncated)"
    return rendered
