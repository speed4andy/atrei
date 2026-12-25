"""Safe OAST (out-of-band interaction) token registry and callback correlation.

ATREI issues opaque per-engagement tokens that operators plant in payloads (for example a
hostname label or URL path). When a target makes an out-of-band DNS/HTTP request, the operator's
callback relay forwards it to ``/api/v1/oast/callback/<token>`` (or the token is used as a hostname
label that resolves to the relay). The callback is stored as redacted ``oast_callback`` evidence
that can be linked as proof to a finding (``proof_requirement='oast_callback'``). Nothing in
ATREI ever sends callbacks itself and no target content is trusted: only the first 32 KB of the
body and a fixed header subset are recorded, and everything passes through secret redaction.
"""

from __future__ import annotations

import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from atrei.config import Settings
from atrei.db.models import Engagement, Evidence, OastToken, utcnow
from atrei.redaction import redact_text
from atrei.services.evidence import store_evidence

TOKEN_PREFIX = "atrei"
MAX_CALLBACKS_STORED = 25
MAX_BODY_BYTES = 32_768
MAX_HEADER_VALUE = 1024
RECORDED_HEADERS: tuple[str, ...] = (
    "user-agent",
    "referer",
    "content-type",
    "host",
    "x-forwarded-for",
    "x-real-ip",
    "cf-connecting-ip",
)
MIN_TTL_HOURS = 1
MAX_TTL_HOURS = 168


class OastError(ValueError):
    """Raised for invalid OAST token input."""


class OastNotFound(LookupError):
    """Raised when a token does not exist."""


class OastExpired(RuntimeError):
    """Raised when a callback arrives for an expired token."""


def create_oast_token(
    db: Session,
    *,
    engagement_id: str,
    description: str = "",
    created_by: str = "",
    ttl_hours: int = 24,
) -> OastToken:
    engagement = db.get(Engagement, engagement_id)
    if engagement is None:
        raise OastNotFound("Engagement not found")
    if not (MIN_TTL_HOURS <= ttl_hours <= MAX_TTL_HOURS):
        raise OastError(f"ttl_hours must be between {MIN_TTL_HOURS} and {MAX_TTL_HOURS}")
    clean_description = description.strip()[:300]
    if len(description.strip()) > 300:
        raise OastError("description is too long (maximum 300 characters)")
    now = utcnow()
    expires_at = now + timedelta(hours=ttl_hours)
    if engagement.valid_until is not None and now < engagement.valid_until < expires_at:
        expires_at = engagement.valid_until
    token = TOKEN_PREFIX + secrets.token_hex(10)
    row = OastToken(
        engagement_id=engagement_id,
        token=token,
        description=clean_description,
        created_by=created_by[:128],
        created_at=now,
        expires_at=expires_at,
        callback_count=0,
        callbacks=[],
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def list_oast_tokens(db: Session, engagement_id: str | None = None) -> list[OastToken]:
    query = select(OastToken).order_by(OastToken.created_at.desc(), OastToken.id.desc())
    if engagement_id:
        query = query.where(OastToken.engagement_id == engagement_id)
    return list(db.scalars(query).all())


def get_oast_token(db: Session, token_id: str) -> OastToken:
    row = db.get(OastToken, token_id)
    if row is None:
        raise OastNotFound("OAST token not found")
    return row


def _filtered_headers(headers: dict[str, str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in headers.items():
        key = name.lower().strip()
        if key in RECORDED_HEADERS:
            result[key] = str(value)[:MAX_HEADER_VALUE]
    return result


def record_oast_callback(
    db: Session,
    settings: Settings,
    token: str,
    *,
    remote_ip: str,
    method: str,
    path: str,
    query: str = "",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[OastToken, Evidence]:
    """Correlate one callback with a token, redact it and store it as ``oast_callback`` evidence."""
    clean_token = token.strip()
    row = db.scalar(select(OastToken).where(OastToken.token == clean_token))
    if row is None:
        raise OastNotFound("Unknown OAST token")
    now = utcnow()
    if now > row.expires_at:
        raise OastExpired("OAST token has expired")
    safe_headers = _filtered_headers(headers or {})
    body_text = body[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
    safe_query = redact_text(query[:2048]).text
    safe_path = redact_text(path[:2048]).text
    raw_text = "\n".join(
        [
            "OAST callback",
            f"token: {row.token}",
            f"method: {method.upper()[:16]}",
            f"path: {safe_path}",
            f"query: {safe_query}",
            f"remote_ip: {remote_ip[:64]}",
            f"received_at: {now.isoformat()}Z",
            "--- headers ---",
            "\n".join(f"{name}: {value}" for name, value in safe_headers.items()),
            "--- body ---",
            body_text,
        ]
    )
    evidence = store_evidence(
        db,
        evidence_dir=Path(settings.evidence_dir),
        engagement_id=row.engagement_id,
        kind="oast_callback",
        title=f"OAST callback for {row.token[:16]}…"[:200],
        summary=f"{method.upper()[:16]} {safe_path}"[:200],
        content=raw_text,
        content_type="text/plain; charset=utf-8",
        source="oast",
        created_by="oast",
        details={
            "oast_token_id": row.id,
            "token": row.token,
            "remote_ip": remote_ip[:64],
            "method": method.upper()[:16],
            "path": safe_path,
            "query": safe_query,
            "user_agent": safe_headers.get("user-agent", "")[:300],
            "body_bytes": len(body),
        },
        max_bytes=settings.max_evidence_bytes,
    )
    callbacks = list(row.callbacks or [])
    callbacks.append(
        {
            "ts": now.isoformat() + "Z",
            "method": method.upper()[:16],
            "path": safe_path,
            "remote_ip": remote_ip[:64],
            "evidence_id": evidence.id,
        }
    )
    row.callbacks = callbacks[-MAX_CALLBACKS_STORED:]
    row.callback_count = int(row.callback_count or 0) + 1
    row.first_callback_at = row.first_callback_at or now
    row.last_callback_at = now
    db.commit()
    db.refresh(row)
    db.refresh(evidence)
    return row, evidence


def token_within_ttl(token: OastToken, now: Any | None = None) -> bool:
    current = now or utcnow()
    return current <= token.expires_at


__all__ = [
    "MAX_BODY_BYTES",
    "MAX_CALLBACKS_STORED",
    "OastError",
    "OastExpired",
    "OastNotFound",
    "create_oast_token",
    "get_oast_token",
    "list_oast_tokens",
    "record_oast_callback",
]
