"""Failover/rotation router across enabled LLM profiles."""

from __future__ import annotations

import threading
from dataclasses import dataclass, replace
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from atrei.db.models import LLMProfile
from atrei.llm.crypto import SecretBox
from atrei.llm.providers import build_provider
from atrei.llm.types import LLMError, LLMRequest, LLMResponse


class LLMUnavailable(LLMError):
    """Raised when every candidate profile failed (or none is enabled)."""

    def __init__(self, message: str, *, attempts: list[dict[str, Any]] | None = None):
        super().__init__(message, retryable=False)
        self.attempts = attempts or []


@dataclass(frozen=True)
class RouteResult:
    response: LLMResponse
    profile: str
    attempts: list[dict[str, Any]]


class LLMRouter:
    """Loads enabled profiles from the database and tries them in order with failover.

    - With ``profile_name`` the named profile is tried first, then the remaining enabled profiles
      ordered by priority (so a broken primary still fails over).
    - Without a name the start profile rotates round-robin between calls.
    """

    def __init__(self, session_factory: sessionmaker[Session], secret_box: SecretBox) -> None:
        self.session_factory = session_factory
        self.secret_box = secret_box
        self._cursor = 0
        self._lock = threading.Lock()

    def _enabled(self) -> list[LLMProfile]:
        with self.session_factory() as session:
            rows = session.scalars(
                select(LLMProfile)
                .where(LLMProfile.enabled.is_(True))
                .order_by(LLMProfile.priority.asc(), LLMProfile.name.asc())
            ).all()
            session.expunge_all()
            return list(rows)

    def _order_candidates(
        self, profiles: list[LLMProfile], profile_name: str | None
    ) -> list[LLMProfile]:
        if not profiles:
            return []
        if profile_name:
            named = next((row for row in profiles if row.name == profile_name), None)
            if named is None:
                raise LLMUnavailable(
                    f"LLM profile '{profile_name}' does not exist or is disabled", attempts=[]
                )
            others = [row for row in profiles if row.name != profile_name]
            return [named, *others]
        with self._lock:
            start = self._cursor % len(profiles)
            self._cursor += 1
        return profiles[start:] + profiles[:start]

    def complete(self, request: LLMRequest, *, profile_name: str | None = None) -> RouteResult:
        profiles = self._enabled()
        candidates = self._order_candidates(profiles, profile_name)
        if not candidates:
            raise LLMUnavailable(
                "No enabled LLM profile is configured. Add one via /api/v1/llm/profiles "
                "(the 'mock' provider works offline).",
                attempts=[],
            )
        attempts: list[dict[str, Any]] = []
        for profile in candidates:
            try:
                provider = build_provider(profile, self.secret_box)
                response = provider.complete(request)
            except LLMError as exc:
                attempts.append(
                    {
                        "profile": profile.name,
                        "ok": False,
                        "error": str(exc)[:200],
                        "retryable": exc.retryable,
                    }
                )
                continue
            response = replace(response, profile=profile.name)
            attempts.append({"profile": profile.name, "ok": True})
            return RouteResult(response=response, profile=profile.name, attempts=attempts)
        summary = "; ".join(f"{item['profile']}: {item['error']}" for item in attempts)
        raise LLMUnavailable(f"All LLM profiles failed ({summary[:400]})", attempts=attempts)
