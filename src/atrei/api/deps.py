"""Shared FastAPI dependencies."""

from __future__ import annotations

from collections.abc import Generator
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from atrei.audit import AuditService
from atrei.db.models import User, UserSession, utcnow
from atrei.security import hash_token

SESSION_COOKIE = "atrei_session"
CSRF_COOKIE = "atrei_csrf"
CSRF_HEADER = "X-CSRF-Token"


@dataclass(frozen=True)
class AuthContext:
    user: User
    session_id: int
    token_hash: str


def get_db(request: Request) -> Generator[Session, None, None]:
    session: Session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()


def get_audit(request: Request) -> AuditService:
    audit: AuditService = request.app.state.audit
    return audit


def get_client_ip(request: Request) -> str:
    return request.client.host if request.client is not None else "unknown"


def find_session_user(db: Session, raw_token: str) -> tuple[User, UserSession] | None:
    token_hash = hash_token(raw_token)
    user_session = db.scalar(select(UserSession).where(UserSession.token_hash == token_hash))
    if user_session is None:
        return None
    if user_session.expires_at <= utcnow():
        db.delete(user_session)
        db.commit()
        return None
    user = db.get(User, user_session.user_id)
    if user is None:
        return None
    return user, user_session


def require_auth(request: Request, db: Annotated[Session, Depends(get_db)]) -> AuthContext:
    raw_token = request.cookies.get(SESSION_COOKIE)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )
    found = find_session_user(db, raw_token)
    if found is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or invalid",
        )
    user, user_session = found
    return AuthContext(
        user=user,
        session_id=user_session.id,
        token_hash=user_session.token_hash,
    )


DbSession = Annotated[Session, Depends(get_db)]
CurrentAuth = Annotated[AuthContext, Depends(require_auth)]
AuditDep = Annotated[AuditService, Depends(get_audit)]
