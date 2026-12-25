"""Tamper-evident, hash-chained audit log.

Every security-relevant event is appended as a new entry whose hash covers the previous
entry's hash. Appends are serialized inside the process; verification recomputes the whole
chain and reports the first invalid entry.
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Callable
from datetime import datetime
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from atrei.db.models import AuditLog, utcnow

GENESIS_HASH = "0" * 64


def compute_entry_hash(
    *,
    prev_hash: str,
    ts: datetime,
    actor: str,
    event: str,
    subject: str | None,
    details: dict[str, Any],
) -> str:
    payload = {
        "prev_hash": prev_hash,
        "ts": ts.isoformat(),
        "actor": actor,
        "event": event,
        "subject": subject,
        "details": details,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditVerification(BaseModel):
    valid: bool
    entries: int
    first_invalid_id: int | None = None
    message: str = ""


def verify_chain(session: Session) -> AuditVerification:
    """Recompute the full audit hash chain in insertion order."""
    expected_prev = GENESIS_HASH
    count = 0
    for entry in session.scalars(select(AuditLog).order_by(AuditLog.id.asc())):
        count += 1
        expected_hash = compute_entry_hash(
            prev_hash=entry.prev_hash,
            ts=entry.ts,
            actor=entry.actor,
            event=entry.event,
            subject=entry.subject,
            details=entry.details,
        )
        if entry.prev_hash != expected_prev:
            return AuditVerification(
                valid=False,
                entries=count,
                first_invalid_id=entry.id,
                message="prev_hash does not match the previous entry",
            )
        if entry.entry_hash != expected_hash:
            return AuditVerification(
                valid=False,
                entries=count,
                first_invalid_id=entry.id,
                message="entry_hash does not match the entry contents",
            )
        expected_prev = entry.entry_hash
    return AuditVerification(valid=True, entries=count, message="audit chain is intact")


class AuditService:
    """Serialized audit writer bound to the application's session factory."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory
        self._lock = threading.Lock()

    def record(
        self,
        actor: str,
        event: str,
        *,
        subject: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditLog:
        clean_details = details or {}
        with self._lock, self._session_factory() as session:
            previous = session.scalars(
                select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
            ).first()
            prev_hash = previous.entry_hash if previous is not None else GENESIS_HASH
            ts = utcnow()
            entry = AuditLog(
                ts=ts,
                actor=actor,
                event=event,
                subject=subject,
                details=clean_details,
                prev_hash=prev_hash,
                entry_hash=compute_entry_hash(
                    prev_hash=prev_hash,
                    ts=ts,
                    actor=actor,
                    event=event,
                    subject=subject,
                    details=clean_details,
                ),
            )
            session.add(entry)
            session.commit()
            session.refresh(entry)
            return entry


AuditHook = Callable[..., AuditLog]
