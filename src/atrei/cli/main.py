"""Typer CLI entry point: ``atrei serve``, ``doctor``, ``policy`` and ``db``."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from typing import Annotated

import typer
import uvicorn
from sqlalchemy import func, select

from atrei import __version__
from atrei.api.app import create_app, is_loopback_host
from atrei.config import Settings, get_settings
from atrei.db.migrate import run_migrations
from atrei.db.models import User
from atrei.db.session import create_db_engine, make_session_factory
from atrei.policy.classify import classify_shell
from atrei.policy.engine import PolicyEngine
from atrei.policy.models import Action, ActionClass, PolicyContext, ScopeSpec, Verdict
from atrei.policy.scope import ScopeMatcher

app = typer.Typer(
    name="atrei",
    help=(
        "ATREI — safe-by-default autonomous security assessment platform.\n\n"
        "Use only against systems you own or are explicitly authorized to test."
    ),
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)
policy_app = typer.Typer(help="Evaluate proposed actions against the deterministic policy engine.")
db_app = typer.Typer(help="Database migrations and diagnostics.")
app.add_typer(policy_app, name="policy")
app.add_typer(db_app, name="db")


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"ATREI {__version__}")
        raise typer.Exit()


@app.callback()
def main_callback(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """ATREI command line interface."""


def _display_url(host: str, port: int) -> str:
    formatted = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"http://{formatted}:{port}"


@app.command()
def serve(
    host: Annotated[str | None, typer.Option(help="Bind host (loopback only by default).")] = None,
    port: Annotated[int | None, typer.Option(help="Bind port.")] = None,
    access_log: Annotated[bool, typer.Option(help="Enable uvicorn access logging.")] = False,
) -> None:
    """Start the local API and web console."""
    settings = get_settings()
    updates: dict[str, object] = {}
    if host is not None:
        updates["host"] = host
    if port is not None:
        updates["port"] = port
    if updates:
        settings = settings.model_copy(update=updates)
    if not is_loopback_host(settings.host) and not settings.allow_non_local:
        typer.secho(
            f"Refusing to bind to non-loopback host '{settings.host}'. "
            "Set ATREI_ALLOW_NON_LOCAL=true only behind an authenticated TLS reverse proxy.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)
    try:
        fastapi_app = create_app(settings)
    except RuntimeError as exc:
        typer.secho(str(exc), fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc

    url = _display_url(settings.host, settings.port)
    typer.echo("")
    typer.secho(f"  ATREI {__version__}", fg=typer.colors.CYAN, bold=True)
    typer.echo(f"  Console : {url}")
    typer.echo(f"  API docs: {url}/api/docs")
    typer.echo(f"  Data dir: {settings.data_dir}")
    if fastapi_app.state.setup_token:
        typer.echo("")
        typer.secho("  FIRST-RUN SETUP TOKEN (one-time):", fg=typer.colors.YELLOW, bold=True)
        typer.secho(f"  {fastapi_app.state.setup_token}", fg=typer.colors.YELLOW, bold=True)
        typer.echo("  Enter it in the console to create the local admin account.")
        typer.echo("  The token is also stored in <data_dir>/setup_token (mode 0600).")
    typer.echo("")
    uvicorn.run(
        fastapi_app,
        host=settings.host,
        port=settings.port,
        log_level="info",
        access_log=access_log,
    )


@app.command()
def doctor() -> None:
    """Check the local environment, database and build."""
    settings: Settings = get_settings()
    failures = 0
    typer.secho(f"ATREI {__version__} doctor", bold=True)
    typer.echo(f"Python {sys.version.split()[0]} (requires >= 3.12) · data dir {settings.data_dir}")

    try:
        settings.ensure_dirs()
        probe = settings.data_dir / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        mode = oct(os.stat(settings.data_dir).st_mode & 0o777)
        typer.secho(f"[OK  ] Data directory writable (mode {mode})", fg=typer.colors.GREEN)
    except OSError as exc:
        typer.secho(f"[FAIL] Data directory not writable: {exc}", fg=typer.colors.RED)
        failures += 1

    try:
        run_migrations(settings.resolved_database_url)
        engine = create_db_engine(settings.resolved_database_url)
        session_factory = make_session_factory(engine)
        with session_factory() as session:
            users = int(session.scalar(select(func.count()).select_from(User)) or 0)
            engine.dispose()
        initialized = users > 0
        typer.secho(
            f"[OK  ] Database reachable ({settings.database_backend}, migrations at head)",
            fg=typer.colors.GREEN,
        )
        typer.echo(f"       Accounts: {users} · initialized: {'yes' if initialized else 'no'}")
    except Exception as exc:  # pragma: no cover - defensive diagnostics
        typer.secho(f"[FAIL] Database check failed: {exc}", fg=typer.colors.RED)
        failures += 1

    web_dir = settings.find_web_dir()
    if web_dir is not None:
        typer.secho(f"[OK  ] Web console build found: {web_dir}", fg=typer.colors.GREEN)
    else:
        typer.secho(
            "[WARN] Web console build not found (cd web && npm install && npm run build)",
            fg=typer.colors.YELLOW,
        )

    docker_bin = shutil.which("docker")
    if docker_bin is None:
        typer.secho(
            "[WARN] Docker CLI not found — sandboxed scanning (M1+) will be unavailable",
            fg=typer.colors.YELLOW,
        )
    else:
        try:
            completed = subprocess.run(
                [docker_bin, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            completed = None
        if completed is not None and completed.returncode == 0:
            version = completed.stdout.strip() or "unknown"
            typer.secho(f"[OK  ] Docker daemon reachable (server {version})", fg=typer.colors.GREEN)
        else:
            typer.secho(
                "[WARN] Docker daemon not reachable (start Docker/Colima before M1 sandbox scans)",
                fg=typer.colors.YELLOW,
            )

    if failures:
        typer.secho(f"{failures} critical check(s) failed.", fg=typer.colors.RED, bold=True)
        raise typer.Exit(code=1)
    typer.secho("Environment looks good.", fg=typer.colors.GREEN, bold=True)


@policy_app.command("check")
def policy_check(
    tool: Annotated[str | None, typer.Option("--tool", "-t", help="Tool that would run.")] = None,
    shell: Annotated[
        str | None, typer.Option("--shell", help="Classify this shell command instead of --tool.")
    ] = None,
    action_class: Annotated[
        str,
        typer.Option(
            "--class", help="passive|read_only_probe|active_check|state_changing|prohibited"
        ),
    ] = "read_only_probe",
    target: Annotated[
        str | None, typer.Option("--target", help="Target URL or host[:port].")
    ] = None,
    method: Annotated[str | None, typer.Option("--method", help="HTTP method.")] = None,
    domain: Annotated[
        list[str] | None, typer.Option("--domain", help="In-scope domain (repeatable).")
    ] = None,
    ip: Annotated[
        list[str] | None, typer.Option("--ip", help="In-scope IP/CIDR (repeatable).")
    ] = None,
    port: Annotated[
        list[int] | None, typer.Option("--port", help="Allowed port (repeatable).")
    ] = None,
    tag: Annotated[list[str] | None, typer.Option("--tag", help="Risk tag (repeatable).")] = None,
    active_checks: Annotated[
        bool,
        typer.Option("--active-checks/--no-active-checks", help="Engagement allows active checks."),
    ] = False,
    engagement_status: Annotated[
        str, typer.Option("--status", help="Engagement status (active, draft, paused...).")
    ] = "active",
    emit_json: Annotated[bool, typer.Option("--json", help="Print the decision as JSON.")] = False,
) -> None:
    """Evaluate a proposed action and exit 0 (allow), 2 (ask) or 1 (deny)."""
    if shell is None and tool is None:
        typer.secho("Provide --tool or --shell.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    if action_class not in {member.value for member in ActionClass}:
        typer.secho(f"Unknown action class '{action_class}'.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    tags: set[str] = {value.strip().lower() for value in (tag or []) if value.strip()}
    resolved_class = ActionClass(action_class)
    resolved_tool = tool or "shell"
    if shell is not None:
        classification = classify_shell(shell)
        resolved_class = classification.action_class
        tags.update(classification.risk_tags)
        parts = shell.strip().split()
        resolved_tool = tool or (parts[0].rsplit("/", 1)[-1] if parts else "shell")

    scope_spec = ScopeSpec(
        domains=list(domain or []),
        ips=list(ip or []),
        ports=list(port or []),
        allow_active_checks=active_checks,
    )
    try:
        ScopeMatcher(scope_spec)
    except ValueError as exc:
        typer.secho(f"Invalid scope: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc

    action = Action(
        tool=resolved_tool,
        action_class=resolved_class,
        target=target,
        method=method,
        risk_tags=tags,
        description=shell,
    )
    context = PolicyContext(
        scope=scope_spec,
        engagement_status=engagement_status,
        now=datetime.now(UTC),
    )
    decision = PolicyEngine().evaluate(action, context)

    if emit_json:
        typer.echo(decision.model_dump_json(indent=2))
    else:
        color = {
            Verdict.ALLOW: typer.colors.GREEN,
            Verdict.ASK: typer.colors.YELLOW,
            Verdict.DENY: typer.colors.RED,
        }[decision.verdict]
        typer.secho(f"{decision.verdict.value.upper()}  ({decision.rule_id})", fg=color, bold=True)
        typer.echo(f"reason : {decision.reason}")
        typer.echo(f"class  : {decision.action_class.value}")
        if decision.requires_approval:
            typer.echo("action : explicit operator approval is required before execution")
    exit_codes = {Verdict.ALLOW: 0, Verdict.DENY: 1, Verdict.ASK: 2}
    raise typer.Exit(code=exit_codes[decision.verdict])


@policy_app.command("rules")
def policy_rules() -> None:
    """List the deterministic policy rule catalog."""
    engine = PolicyEngine()
    for rule in engine.rules:
        typer.secho(f"{rule['id']:<32} {rule['verdict'].upper():<5} {rule['title']}", bold=False)
        typer.echo(f"{'':<32} {rule['description']}")


@db_app.command("upgrade")
def db_upgrade() -> None:
    """Apply all pending database migrations."""
    settings = get_settings()
    settings.ensure_dirs()
    run_migrations(settings.resolved_database_url)
    typer.secho(f"Database schema is at head ({settings.database_backend}).", fg=typer.colors.GREEN)


@db_app.command("info")
def db_info() -> None:
    """Show the active database configuration (without credentials)."""
    settings = get_settings()
    typer.echo(
        json.dumps(
            {
                "backend": settings.database_backend,
                "data_dir": str(settings.data_dir),
                "is_sqlite": settings.is_sqlite,
            },
            indent=2,
        )
    )


if __name__ == "__main__":  # pragma: no cover
    app()
