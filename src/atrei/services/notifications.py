"""Webhook notifications for safe agent lifecycle events.

Payloads contain identifiers, statuses and counters only - never target output, prompts, API keys or
secrets. Delivery is best effort with a short timeout; notification failures never affect a run.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from atrei.db.models import NotificationChannel, utcnow

NOTIFICATION_EVENTS: tuple[str, ...] = ("approval.requested", "agent_run.finished")


class NotificationError(ValueError):
    """Raised for invalid channel input."""


class NotificationNotFound(LookupError):
    """Raised when a notification channel does not exist."""


def _validate_url(value: str) -> str:
    url = value.strip()
    if not url or len(url) > 1024:
        raise NotificationError("webhook URL must be 1-1024 characters")
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise NotificationError("webhook URL must be an http:// or https:// URL")
    if parts.username is not None or parts.password is not None:
        raise NotificationError("webhook URL must not contain credentials")
    return url


def _validate_events(values: list[str]) -> list[str]:
    events: list[str] = []
    for raw in values:
        name = str(raw).strip()
        if name not in NOTIFICATION_EVENTS:
            raise NotificationError(
                f"unsupported notification event '{name}' "
                f"(choose from: {', '.join(NOTIFICATION_EVENTS)})"
            )
        if name not in events:
            events.append(name)
    if not events:
        raise NotificationError("select at least one notification event")
    return events


def list_channels(db: Session) -> list[NotificationChannel]:
    return list(
        db.scalars(
            select(NotificationChannel).order_by(
                NotificationChannel.created_at.asc(), NotificationChannel.id.asc()
            )
        ).all()
    )


def get_channel(db: Session, channel_id: str) -> NotificationChannel:
    row = db.get(NotificationChannel, channel_id)
    if row is None:
        raise NotificationNotFound("Notification channel not found")
    return row


def create_channel(
    db: Session,
    *,
    name: str,
    url: str,
    events: list[str] | None = None,
    enabled: bool = True,
    created_by: str = "",
) -> NotificationChannel:
    clean_name = name.strip()
    if not clean_name or len(clean_name) > 80:
        raise NotificationError("channel name must be 1-80 characters")
    now = utcnow()
    row = NotificationChannel(
        name=clean_name,
        url=_validate_url(url),
        events=_validate_events(events if events is not None else list(NOTIFICATION_EVENTS)),
        enabled=bool(enabled),
        created_by=created_by[:128],
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def update_channel(
    db: Session, channel: NotificationChannel, *, changes: dict[str, Any]
) -> NotificationChannel:
    allowed = {"name", "url", "events", "enabled"}
    unknown = set(changes) - allowed
    if unknown:
        raise NotificationError(f"unsupported channel fields: {', '.join(sorted(unknown))}")
    if "name" in changes:
        name = str(changes["name"]).strip()
        if not name or len(name) > 80:
            raise NotificationError("channel name must be 1-80 characters")
        channel.name = name
    if "url" in changes:
        channel.url = _validate_url(str(changes["url"]))
    if "events" in changes:
        channel.events = _validate_events(list(changes["events"] or []))
    if "enabled" in changes:
        channel.enabled = bool(changes["enabled"])
    keep_events = list(channel.events or [])
    keep_enabled = channel.enabled
    channel.updated_at = utcnow()
    db.commit()
    db.refresh(channel)
    del keep_events, keep_enabled
    return channel


def delete_channel(db: Session, channel: NotificationChannel) -> None:
    db.delete(channel)
    db.commit()


def send_notifications(
    session_factory: sessionmaker[Session], event: str, payload: dict[str, Any]
) -> int:
    """POST a safe payload to every enabled channel subscribed to ``event``. Best effort."""
    if event not in NOTIFICATION_EVENTS:
        return 0
    with session_factory() as session:
        channels = [
            (row.url, row.name)
            for row in session.scalars(
                select(NotificationChannel).where(NotificationChannel.enabled.is_(True))
            ).all()
            if event in (row.events or [])
        ]
    body = {
        "source": "atrei",
        "event": event,
        "ts": utcnow().isoformat() + "Z",
        "data": payload,
    }
    delivered = 0
    for url, name in channels:
        try:
            response = httpx.post(
                url,
                json=body,
                timeout=5.0,
                headers={
                    "User-Agent": "atrei-notifier/1",
                    "X-Atrei-Event": event,
                    "X-Atrei-Channel": name,
                },
            )
            if 200 <= response.status_code < 300:
                delivered += 1
        except Exception:
            continue
    return delivered
