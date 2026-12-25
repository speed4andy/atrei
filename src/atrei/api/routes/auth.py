"""Local authentication: first-run setup token, login, sessions, logout."""

from __future__ import annotations

import hmac
import threading
from datetime import timedelta

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import func, select

from atrei.api.deps import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    DbSession,
    find_session_user,
    get_audit,
    get_client_ip,
)
from atrei.api.schemas import (
    AuthResponse,
    AuthStatus,
    LoginRequest,
    SetupRequest,
    UserOut,
)
from atrei.db.models import User, UserSession, utcnow
from atrei.security import (
    LoginThrottle,
    hash_password,
    hash_token,
    new_token,
    verify_password,
)
from atrei.setup_token import clear_setup_token

router = APIRouter(prefix="/auth", tags=["auth"])

# Used to keep timing roughly constant when a login names an unknown user.
_DUMMY_PASSWORD_HASH = hash_password("atrei-dummy-password-for-timing")


def _user_count(db: DbSession) -> int:
    return int(db.scalar(select(func.count()).select_from(User)) or 0)


def _throttle_request(request: Request, throttle: LoginThrottle, key: str) -> None:
    retry_after = throttle.retry_after(key)
    if retry_after > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )


def _client_ip(request: Request) -> str:
    return get_client_ip(request)


def _set_auth_cookies(
    response: Response, *, request: Request, token: str, csrf_token: str, max_age: int
) -> None:
    secure = request.url.scheme == "https"
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf_token,
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite="strict",
        path="/",
    )


def _clear_auth_cookies(response: Response, *, request: Request) -> None:
    secure = request.url.scheme == "https"
    response.delete_cookie(
        SESSION_COOKIE, path="/", secure=secure, httponly=True, samesite="strict"
    )
    response.delete_cookie(CSRF_COOKIE, path="/", secure=secure, httponly=False, samesite="strict")


def _issue_session(request: Request, db: DbSession, user: User, response: Response) -> AuthResponse:
    settings = request.app.state.settings
    token = new_token(32)
    csrf_token = new_token(24)
    now = utcnow()
    ttl = timedelta(hours=settings.session_ttl_hours)
    db.add(
        UserSession(
            user_id=user.id,
            token_hash=hash_token(token),
            created_at=now,
            expires_at=now + ttl,
        )
    )
    user.last_login_at = now
    db.commit()
    db.refresh(user)
    _set_auth_cookies(
        response,
        request=request,
        token=token,
        csrf_token=csrf_token,
        max_age=int(ttl.total_seconds()),
    )
    return AuthResponse(user=UserOut.model_validate(user), csrf_token=csrf_token)


@router.get("/status", response_model=AuthStatus)
def auth_status(request: Request, db: DbSession) -> AuthStatus:
    initialized = _user_count(db) > 0
    raw_token = request.cookies.get(SESSION_COOKIE)
    if raw_token:
        found = find_session_user(db, raw_token)
        if found is not None:
            user, _ = found
            return AuthStatus(
                initialized=initialized,
                authenticated=True,
                user=UserOut.model_validate(user),
            )
    return AuthStatus(initialized=initialized, authenticated=False)


@router.post("/setup", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def auth_setup(
    payload: SetupRequest, request: Request, response: Response, db: DbSession
) -> AuthResponse:
    app = request.app
    audit = get_audit(request)
    ip = _client_ip(request)
    throttle: LoginThrottle = app.state.setup_throttle
    key = f"setup:{ip}"
    _throttle_request(request, throttle, key)

    lock: threading.Lock = app.state.setup_lock
    with lock:
        if _user_count(db) > 0 or app.state.setup_token_hash is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="ATREI is already initialized. Sign in instead.",
            )
        candidate_hash = hash_token(payload.setup_token.strip())
        if not hmac.compare_digest(candidate_hash, app.state.setup_token_hash):
            throttle.record_failure(key)
            audit.record(
                "anonymous",
                "auth.setup_failed",
                subject=payload.username,
                details={"reason": "invalid_setup_token", "ip": ip},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid setup token. Use the token printed by the server.",
            )
        now = utcnow()
        user = User(
            username=payload.username,
            password_hash=hash_password(payload.password),
            created_at=now,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        app.state.setup_token_hash = None
        app.state.setup_token = None
        clear_setup_token(app.state.settings)
        throttle.reset(key)

    auth = _issue_session(request, db, user, response)
    audit.record(
        "system",
        "auth.setup_completed",
        subject=user.username,
        details={"user_id": user.id, "ip": ip},
    )
    audit.record(
        user.username,
        "auth.login",
        subject=user.username,
        details={"user_id": user.id, "ip": ip, "via": "setup"},
    )
    return auth


@router.post("/login", response_model=AuthResponse)
def auth_login(
    payload: LoginRequest, request: Request, response: Response, db: DbSession
) -> AuthResponse:
    app = request.app
    audit = get_audit(request)
    throttle: LoginThrottle = app.state.login_throttle
    ip = _client_ip(request)
    username = payload.username.strip()
    account_key = f"login:{ip}:{username.lower()}"
    ip_key = f"login-ip:{ip}"
    _throttle_request(request, throttle, account_key)
    _throttle_request(request, throttle, ip_key)

    user = db.scalar(select(User).where(User.username == username))
    stored_hash = user.password_hash if user is not None else _DUMMY_PASSWORD_HASH
    password_ok = verify_password(payload.password, stored_hash)
    if user is None or not password_ok:
        throttle.record_failure(account_key)
        throttle.record_failure(ip_key)
        audit.record(
            "anonymous",
            "auth.login_failed",
            subject=username[:64] or None,
            details={"ip": ip},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    throttle.reset(account_key)
    throttle.reset(ip_key)
    auth = _issue_session(request, db, user, response)
    audit.record(
        user.username,
        "auth.login",
        subject=user.username,
        details={"user_id": user.id, "ip": ip},
    )
    return auth


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def auth_logout(request: Request, response: Response, db: DbSession) -> Response:
    raw_token = request.cookies.get(SESSION_COOKIE)
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    found = find_session_user(db, raw_token)
    if found is None:
        _clear_auth_cookies(response, request=request)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")
    user, user_session = found
    username = user.username
    user_id = user.id
    db.delete(user_session)
    db.commit()
    _clear_auth_cookies(response, request=request)
    get_audit(request).record(
        username,
        "auth.logout",
        subject=username,
        details={"user_id": user_id, "ip": _client_ip(request)},
    )
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=AuthStatus)
def auth_me(request: Request, db: DbSession) -> AuthStatus:
    raw_token = request.cookies.get(SESSION_COOKIE)
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    found = find_session_user(db, raw_token)
    if found is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    user, _ = found
    return AuthStatus(initialized=True, authenticated=True, user=UserOut.model_validate(user))
