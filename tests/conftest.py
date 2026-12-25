"""Shared pytest fixtures for ATREI backend tests."""

from __future__ import annotations

from collections.abc import Callable, Generator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from atrei.api.app import create_app
from atrei.api.deps import CSRF_HEADER
from atrei.config import Settings
from atrei.db.migrate import run_migrations
from atrei.db.session import create_db_engine, make_session_factory

SETUP_TOKEN = "test-setup-token-0123456789abcdef"
ADMIN_USER = "operator"
ADMIN_PASSWORD = "correct-horse-battery-staple"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        web_dir=tmp_path / "web-not-built",
        host="127.0.0.1",
        port=8787,
        login_max_failures=5,
        login_lockout_seconds=300,
        session_ttl_hours=24,
    )


@pytest.fixture
def app(settings: Settings) -> Any:
    return create_app(settings, setup_token=SETUP_TOKEN)


@pytest.fixture
def client(app: Any) -> Generator[TestClient, None, None]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def setup_admin(client: TestClient, app: Any) -> Callable[..., Any]:
    def _run(
        *,
        username: str = ADMIN_USER,
        password: str = ADMIN_PASSWORD,
        setup_token: str | None = None,
    ) -> Any:
        return client.post(
            "/api/v1/auth/setup",
            json={
                "setup_token": setup_token or app.state.setup_token,
                "username": username,
                "password": password,
            },
        )

    return _run


@pytest.fixture
def authed_client(client: TestClient, setup_admin: Callable[..., Any]) -> TestClient:
    response = setup_admin()
    assert response.status_code == 201, response.text
    client.headers.update({CSRF_HEADER: response.json()["csrf_token"]})
    return client


@pytest.fixture
def make_engagement(authed_client: TestClient) -> Callable[..., dict[str, Any]]:
    """Create an engagement with sensible defaults; activate it unless ``activate=False``."""

    def _make(*, activate: bool = True, **overrides: Any) -> dict[str, Any]:
        now = datetime.now(UTC)
        payload: dict[str, Any] = {
            "name": "Example assessment",
            "client": "Example s.r.o.",
            "description": "Authorized test engagement",
            "authorization_ref": "AUTH-2026-001",
            "authorized_by": "CTO Example s.r.o.",
            "valid_from": (now - timedelta(hours=1)).isoformat(),
            "valid_until": (now + timedelta(days=7)).isoformat(),
            "allow_active_checks": True,
            "rate_limit_rps": 5.0,
            "in_scope_domains": ["example.com", "*.lab.test"],
            "in_scope_ips": ["10.20.0.0/24"],
            "allowed_ports": [80, 443, 8080],
            "allowed_tools": ["nmap", "httpx", "curl"],
        }
        payload.update(overrides)
        response = authed_client.post("/api/v1/engagements", json=payload)
        assert response.status_code == 201, response.text
        engagement = response.json()
        if activate:
            response = authed_client.patch(
                f"/api/v1/engagements/{engagement['id']}", json={"status": "active"}
            )
            assert response.status_code == 200, response.text
            engagement = response.json()
        return engagement

    return _make


@pytest.fixture
def db_env(tmp_path: Path) -> Iterator[tuple[Settings, sessionmaker[Session]]]:
    """Isolated data directory + migrated database for service-level tests."""
    settings = Settings(
        data_dir=tmp_path / "data",
        web_dir=tmp_path / "web-not-built",
        host="127.0.0.1",
        port=8787,
    )
    settings.ensure_dirs()
    run_migrations(settings.resolved_database_url)
    engine = create_db_engine(settings.resolved_database_url)
    factory = make_session_factory(engine)
    try:
        yield settings, factory
    finally:
        engine.dispose()
