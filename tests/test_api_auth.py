"""Authentication, session, CSRF and setup-token tests."""

from __future__ import annotations

import stat
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from atrei.api.app import create_app
from atrei.api.deps import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from atrei.config import Settings
from atrei.db.models import AuditLog, User, UserSession, utcnow
from atrei.setup_token import setup_token_path

from .conftest import ADMIN_PASSWORD, ADMIN_USER


def _login(client: TestClient, username: str = ADMIN_USER, password: str = ADMIN_PASSWORD) -> Any:
    return client.post("/api/v1/auth/login", json={"username": username, "password": password})


def test_health_and_root_are_public_with_security_headers(client: TestClient) -> None:
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert body["database_backend"] == "sqlite"
    assert body["initialized"] is False
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["cache-control"] == "no-store"
    csp = health.headers["content-security-policy"]
    assert "script-src 'self';" in csp
    assert "unsafe-eval" not in csp
    assert "unsafe-inline" not in csp.split("style-src")[0]

    root = client.get("/")
    assert root.status_code == 200
    assert root.json()["name"] == "ATREI"
    assert root.json()["web_ui_built"] is False


def test_openapi_and_docs_available(client: TestClient) -> None:
    schema = client.get("/api/openapi.json")
    assert schema.status_code == 200
    paths = schema.json()["paths"]
    assert "/api/v1/auth/setup" in paths
    assert "/api/v1/engagements" in paths
    assert "/api/v1/policy/check" in paths
    docs = client.get("/api/docs")
    assert docs.status_code == 200
    assert "cdn.jsdelivr.net" in docs.headers["content-security-policy"]


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/auth/me",
        "/api/v1/engagements",
        "/api/v1/policy/rules",
        "/api/v1/audit",
        "/api/v1/audit/verify",
        "/api/v1/dashboard/summary",
    ],
)
def test_protected_endpoints_require_auth(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 401


def test_unauthenticated_write_gets_401_not_csrf_error(client: TestClient) -> None:
    response = client.post("/api/v1/engagements", json={})
    assert response.status_code == 401


def test_auth_status_before_setup(client: TestClient) -> None:
    response = client.get("/api/v1/auth/status")
    assert response.status_code == 200
    assert response.json() == {"initialized": False, "authenticated": False, "user": None}


def test_setup_token_file_is_private(settings: Settings) -> None:
    create_app(settings, setup_token="token-from-file-check-0123456789")
    path = setup_token_path(settings)
    assert path.is_file()
    assert path.read_text(encoding="utf-8").strip() == "token-from-file-check-0123456789"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(settings.data_dir.stat().st_mode) == 0o700


def test_setup_flow_sets_cookies_and_removes_token_file(
    client: TestClient, settings: Settings, setup_admin: Callable[..., Any]
) -> None:
    wrong = setup_admin(setup_token="wrong-token-0123456789")
    assert wrong.status_code == 403
    assert "Invalid setup token" in wrong.json()["detail"]

    response = setup_admin()
    assert response.status_code == 201
    body = response.json()
    assert body["user"]["username"] == ADMIN_USER
    assert body["csrf_token"]
    assert "password" not in body["user"]

    set_cookies = response.headers.get_list("set-cookie")
    session_cookie = next(c for c in set_cookies if c.startswith(f"{SESSION_COOKIE}="))
    csrf_cookie = next(c for c in set_cookies if c.startswith(f"{CSRF_COOKIE}="))
    assert "HttpOnly" in session_cookie
    assert "SameSite=strict" in session_cookie
    assert "HttpOnly" not in csrf_cookie
    assert "SameSite=strict" in csrf_cookie
    assert not setup_token_path(settings).exists()

    status = client.get("/api/v1/auth/status").json()
    assert status["initialized"] is True
    assert status["authenticated"] is True
    assert status["user"]["username"] == ADMIN_USER

    again = setup_admin(setup_token="another-token-0123456789")
    assert again.status_code == 409


def test_setup_rejects_weak_input(client: TestClient, setup_admin: Callable[..., Any]) -> None:
    assert setup_admin(password="short").status_code == 422
    assert setup_admin(password="aaaaaaaaaaaaaaaa").status_code == 422
    assert setup_admin(username="a").status_code == 422
    assert setup_admin(username="bad user!").status_code == 422
    assert client.get("/api/v1/auth/status").json()["initialized"] is False
    # A valid setup still works afterwards.
    assert setup_admin().status_code == 201


def test_setup_token_locks_out_after_repeated_failures(
    client: TestClient, setup_admin: Callable[..., Any]
) -> None:
    for _ in range(5):
        response = setup_admin(setup_token="wrong-token-0123456789")
        assert response.status_code == 403
    locked = setup_admin(setup_token="wrong-token-0123456789")
    assert locked.status_code == 429
    assert int(locked.headers["Retry-After"]) >= 1
    # Even the correct token is rejected while the throttle is active.
    assert setup_admin().status_code == 429


def test_password_is_stored_as_scrypt_hash(authed_client: TestClient, app: Any) -> None:
    with app.state.session_factory() as session:
        user = session.scalar(select(User).where(User.username == ADMIN_USER))
        assert user is not None
        assert user.password_hash.startswith("scrypt$")
        assert ADMIN_PASSWORD not in user.password_hash
        assert len(user.password_hash) < 256


def test_csrf_required_for_cookie_authenticated_writes(authed_client: TestClient) -> None:
    payload = {
        "name": "CSRF test",
        "authorization_ref": "AUTH-1",
        "authorized_by": "CISO",
        "in_scope_domains": ["example.com"],
        "valid_until": "2030-01-01T00:00:00Z",
    }
    valid_csrf = authed_client.headers[CSRF_HEADER]

    wrong = authed_client.post(
        "/api/v1/engagements", json=payload, headers={CSRF_HEADER: "not-the-token"}
    )
    assert wrong.status_code == 403
    assert wrong.json()["detail"] == "CSRF token missing or invalid"

    authed_client.headers.pop(CSRF_HEADER)
    missing = authed_client.post("/api/v1/engagements", json=payload)
    assert missing.status_code == 403
    assert authed_client.get("/api/v1/engagements").status_code == 200
    assert (
        authed_client.post("/api/v1/auth/logout", headers={CSRF_HEADER: valid_csrf}).status_code
        == 204
    )
    # Logged out: protected endpoints reject the stale cookie/session.
    assert authed_client.get("/api/v1/engagements").status_code == 401


def test_logout_and_login_flow(client: TestClient, setup_admin: Callable[..., Any]) -> None:
    setup = setup_admin()
    assert setup.status_code == 201
    csrf = setup.json()["csrf_token"]

    # Logout requires CSRF while authenticated.
    denied = client.post("/api/v1/auth/logout", headers={CSRF_HEADER: "wrong"})
    assert denied.status_code == 403
    assert client.get("/api/v1/auth/me").status_code == 200

    logged_out = client.post("/api/v1/auth/logout", headers={CSRF_HEADER: csrf})
    assert logged_out.status_code == 204
    assert client.get("/api/v1/auth/me").status_code == 401
    status = client.get("/api/v1/auth/status").json()
    assert status == {"initialized": True, "authenticated": False, "user": None}

    bad = _login(client, password="wrong-password-12345")
    assert bad.status_code == 401
    assert bad.json()["detail"] == "Invalid username or password"
    unknown = _login(client, username="nobody", password="wrong-password-12345")
    assert unknown.status_code == 401
    assert unknown.json()["detail"] == "Invalid username or password"

    good = _login(client)
    assert good.status_code == 200
    good_body = good.json()
    assert good_body["user"]["username"] == ADMIN_USER
    assert good_body["csrf_token"]
    assert good_body["user"]["last_login_at"] is not None
    assert client.get("/api/v1/auth/me").json()["authenticated"] is True
    assert client.get("/api/v1/engagements").status_code == 200
    # The new session's CSRF token works for writes.
    created = client.post(
        "/api/v1/engagements",
        headers={CSRF_HEADER: good_body["csrf_token"]},
        json={
            "name": "After login",
            "authorization_ref": "AUTH-2",
            "authorized_by": "CISO",
            "in_scope_domains": ["example.com"],
            "valid_until": "2030-01-01T00:00:00Z",
        },
    )
    assert created.status_code == 201


def test_login_throttle_locks_out_after_failures(
    client: TestClient, app: Any, setup_admin: Callable[..., Any]
) -> None:
    setup = setup_admin()
    csrf = setup.json()["csrf_token"]
    assert client.post("/api/v1/auth/logout", headers={CSRF_HEADER: csrf}).status_code == 204
    for _ in range(5):
        assert _login(client, password="wrong-password-12345").status_code == 401
    locked = _login(client)
    assert locked.status_code == 429
    assert int(locked.headers["Retry-After"]) >= 1
    with app.state.session_factory() as session:
        failed = session.scalars(
            select(AuditLog).where(AuditLog.event == "auth.login_failed")
        ).all()
        assert len(failed) == 5


def test_expired_session_is_rejected_and_deleted(
    client: TestClient, app: Any, setup_admin: Callable[..., Any]
) -> None:
    assert setup_admin().status_code == 201
    with app.state.session_factory() as session:
        user_session = session.scalar(select(UserSession))
        assert user_session is not None
        user_session.expires_at = utcnow() - timedelta(seconds=1)
        session.commit()
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401
    with app.state.session_factory() as session:
        assert session.scalar(select(UserSession)) is None


def test_restart_keeps_account_and_does_not_issue_setup_token(
    client: TestClient, settings: Settings, setup_admin: Callable[..., Any]
) -> None:
    assert setup_admin().status_code == 201
    restarted = create_app(settings)
    assert restarted.state.setup_token is None
    assert restarted.state.setup_token_hash is None
    assert not setup_token_path(settings).exists()
    with TestClient(restarted) as second:
        assert (
            second.post(
                "/api/v1/auth/setup",
                json={
                    "setup_token": "anything-long-enough",
                    "username": "other",
                    "password": ADMIN_PASSWORD,
                },
            ).status_code
            == 409
        )
        login = _login(second)
        assert login.status_code == 200


def test_audit_chain_intact_after_auth_flow(
    client: TestClient, setup_admin: Callable[..., Any]
) -> None:
    assert setup_admin(setup_token="wrong-token-0123456789").status_code == 403
    setup = setup_admin()
    csrf = setup.json()["csrf_token"]
    assert client.get("/api/v1/auth/me").status_code == 200
    verify = client.get("/api/v1/audit/verify")
    assert verify.status_code == 200
    body = verify.json()
    assert body["valid"] is True
    assert body["entries"] == 3
    assert body["first_invalid_id"] is None
    assert client.post("/api/v1/auth/logout", headers={CSRF_HEADER: csrf}).status_code == 204
    assert _login(client).status_code == 200
    verify = client.get("/api/v1/audit/verify").json()
    assert verify["valid"] is True
    assert verify["entries"] == 5


def test_non_loopback_bind_refused_without_opt_in(tmp_path: Path) -> None:
    unsafe = Settings(data_dir=tmp_path / "data", host="0.0.0.0", web_dir=tmp_path / "web")
    with pytest.raises(RuntimeError, match="Refusing to bind"):
        create_app(unsafe)
    allowed = Settings(
        data_dir=tmp_path / "data2",
        host="0.0.0.0",
        allow_non_local=True,
        web_dir=tmp_path / "web",
    )
    app = create_app(allowed)
    assert app.state.settings.allow_non_local is True


def test_cookie_names_are_stable() -> None:
    assert SESSION_COOKIE == "atrei_session"
    assert CSRF_COOKIE == "atrei_csrf"
