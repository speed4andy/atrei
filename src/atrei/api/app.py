"""FastAPI application factory for ATREI."""

from __future__ import annotations

import hmac
import ipaddress
import threading
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker
from starlette.middleware.base import BaseHTTPMiddleware

from atrei import __version__
from atrei.agent import AgentManager
from atrei.api.deps import CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE
from atrei.api.routes import (
    agents,
    audit,
    auth,
    coverage,
    engagements,
    findings,
    policy,
    runs,
    system,
    workspace,
)
from atrei.audit import AuditService
from atrei.config import Settings, get_settings
from atrei.db.migrate import run_migrations
from atrei.db.models import User
from atrei.db.session import create_db_engine, make_session_factory
from atrei.llm import LLMRouter, SecretBox
from atrei.policy.engine import PolicyEngine
from atrei.runtime import RunManager
from atrei.security import LoginThrottle, hash_token
from atrei.setup_token import (
    clear_setup_token,
    load_or_create_setup_token,
    write_setup_token,
)

API_PREFIX = "/api/v1"
_CSRF_EXEMPT_PATHS = frozenset(
    {
        f"{API_PREFIX}/auth/login",
        f"{API_PREFIX}/auth/setup",
    }
)
_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)
# Swagger UI / ReDoc are served for local development and load their assets from a CDN with an
# inline bootstrap script, so only those documentation pages get the relaxed policy.
_DOCS_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://fastapi.tiangolo.com https://cdn.jsdelivr.net; "
    "font-src 'self' data: https://cdn.jsdelivr.net; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)
_DOCS_PATHS = frozenset({"/api/docs", "/api/redoc"})


def is_loopback_host(host: str) -> bool:
    value = host.strip().strip("[]").lower()
    if value == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def ensure_safe_bind(settings: Settings) -> None:
    """ATREI refuses to bind to a non-loopback interface unless explicitly overridden."""
    if settings.allow_non_local or is_loopback_host(settings.host):
        return
    raise RuntimeError(
        f"Refusing to bind ATREI to non-loopback host '{settings.host}'. "
        "Use a loopback address (127.0.0.1 / ::1) with a local reverse proxy, or explicitly set "
        "ATREI_ALLOW_NON_LOCAL=true after reviewing docs/SECURITY.md."
    )


class SecurityMiddleware(BaseHTTPMiddleware):
    """CSRF enforcement for cookie-authenticated writes and baseline security headers."""

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        path = request.url.path
        if (
            request.method in _UNSAFE_METHODS
            and path.startswith(API_PREFIX + "/")
            and path not in _CSRF_EXEMPT_PATHS
            and not path.startswith(f"{API_PREFIX}/oast/callback/")
            and SESSION_COOKIE in request.cookies
        ):
            cookie_token = request.cookies.get(CSRF_COOKIE, "")
            header_token = request.headers.get(CSRF_HEADER, "")
            if (
                not cookie_token
                or not header_token
                or not hmac.compare_digest(
                    cookie_token.encode("utf-8"), header_token.encode("utf-8")
                )
            ):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "CSRF token missing or invalid"},
                )

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy", _DOCS_CSP if path in _DOCS_PATHS else _STRICT_CSP
        )
        if path.startswith(API_PREFIX + "/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


def create_app(
    settings: Settings | None = None,
    *,
    setup_token: str | None = None,
    run_db_migrations: bool = True,
) -> FastAPI:
    """Build the FastAPI app.

    ``setup_token`` is intended for tests and programmatic launchers; normally the token is
    read from / created in ``<data_dir>/setup_token`` with mode 0600 on first run.
    """
    resolved = settings or get_settings()
    ensure_safe_bind(resolved)
    resolved.ensure_dirs()
    if run_db_migrations:
        run_migrations(resolved.resolved_database_url)

    engine = create_db_engine(resolved.resolved_database_url)
    session_factory: sessionmaker[Session] = make_session_factory(engine)
    audit_service = AuditService(session_factory)

    app = FastAPI(
        title="ATREI API",
        description="Safe-by-default autonomous security assessment platform.",
        version=__version__,
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
    )
    app.state.settings = resolved
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.audit = audit_service
    app.state.login_throttle = LoginThrottle(
        max_failures=resolved.login_max_failures,
        lockout_seconds=resolved.login_lockout_seconds,
    )
    app.state.setup_throttle = LoginThrottle(
        max_failures=resolved.login_max_failures,
        lockout_seconds=resolved.login_lockout_seconds,
    )
    app.state.setup_lock = threading.Lock()
    app.state.policy_engine = PolicyEngine()
    run_manager = RunManager(
        resolved, session_factory, audit_service, policy_engine=app.state.policy_engine
    )
    run_manager.recover_stale()
    app.state.runs = run_manager

    secret_box = SecretBox.from_key_file(resolved.data_dir / "llm.key")
    llm_router = LLMRouter(session_factory, secret_box)
    app.state.secret_box = secret_box
    app.state.llm_router = llm_router
    app.state.agents = AgentManager(
        resolved,
        session_factory,
        audit_service,
        app.state.policy_engine,
        run_manager,
        llm_router,
    )

    with session_factory() as session:
        initialized = bool(session.scalar(select(func.count()).select_from(User)))
    if initialized:
        app.state.setup_token = None
        app.state.setup_token_hash = None
        clear_setup_token(resolved)
    else:
        token = setup_token or load_or_create_setup_token(resolved)
        if setup_token:
            write_setup_token(resolved, setup_token)
        app.state.setup_token = token
        app.state.setup_token_hash = hash_token(token)

    app.add_middleware(SecurityMiddleware)

    for router in (
        system.router,
        auth.router,
        engagements.router,
        policy.router,
        audit.router,
        runs.tools_router,
        runs.router,
        findings.evidence_router,
        findings.findings_router,
        findings.reports_router,
        agents.llm_router,
        agents.agent_router,
        agents.approvals_router,
        coverage.coverage_router,
        workspace.skills_router,
        workspace.workspace_router,
    ):
        app.include_router(router, prefix=API_PREFIX)

    web_dir = resolved.find_web_dir()
    if web_dir is not None:
        app.mount("/", StaticFiles(directory=str(web_dir), html=True), name="web")
    else:

        @app.get("/", include_in_schema=False)
        def root() -> JSONResponse:
            return JSONResponse(
                {
                    "name": "ATREI",
                    "version": __version__,
                    "description": "Safe-by-default autonomous security assessment platform",
                    "web_ui_built": False,
                    "api": API_PREFIX,
                    "docs": "/api/docs",
                    "hint": (
                        "Build the web console (cd web && npm install && npm run build) "
                        "or use the CLI."
                    ),
                }
            )

    return app
