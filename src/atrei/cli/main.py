"""Typer CLI entry point: ``atrei serve``, ``doctor``, ``policy`` and ``db``."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from typing import Annotated, Any

import typer
import uvicorn
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from atrei import __version__
from atrei.api.app import create_app, is_loopback_host
from atrei.audit import AuditService
from atrei.config import Settings, get_settings
from atrei.db.migrate import run_migrations
from atrei.db.models import Run, User
from atrei.db.session import create_db_engine, make_session_factory
from atrei.policy.classify import classify_shell
from atrei.policy.engine import PolicyEngine
from atrei.policy.models import Action, ActionClass, PolicyContext, ScopeSpec, Verdict
from atrei.policy.scope import ScopeMatcher
from atrei.runtime import (
    DockerError,
    RunManager,
    build_images,
    ensure_egress_network,
    remove_containers_for_run,
    runtime_status,
)
from atrei.services.runs import (
    RUN_STATUSES,
    TERMINAL_RUN_STATUSES,
    RunConflict,
    RunNotFound,
    create_run,
)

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
runtime_app = typer.Typer(help="Sandbox runtime images, networks and health.")
runs_app = typer.Typer(help="Scoped recon runs executed in sandboxed workers.")
app.add_typer(policy_app, name="policy")
app.add_typer(db_app, name="db")
app.add_typer(runtime_app, name="runtime")
app.add_typer(runs_app, name="runs")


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


# --------------------------------------------------------------------------- runtime / runs


def _runs_context() -> tuple[Settings, sessionmaker[Session], RunManager]:
    settings = get_settings()
    settings.ensure_dirs()
    run_migrations(settings.resolved_database_url)
    engine = create_db_engine(settings.resolved_database_url)
    session_factory = make_session_factory(engine)
    audit = AuditService(session_factory)
    manager = RunManager(settings, session_factory, audit, policy_engine=PolicyEngine())
    return settings, session_factory, manager


def _run_dict(run: Run, *, include_tasks: bool = False) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": run.id,
        "engagement_id": run.engagement_id,
        "kind": run.kind,
        "status": run.status,
        "tools": list(run.tools or []),
        "targets": list(run.targets or []),
        "cancel_requested": run.cancel_requested,
        "summary": dict(run.summary or {}),
        "error": run.error,
        "created_by": run.created_by,
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
    }
    if include_tasks:
        payload["tasks"] = [
            {
                "id": task.id,
                "position": task.position,
                "tool": task.tool,
                "target": task.target,
                "action_class": task.action_class,
                "status": task.status,
                "exit_code": task.exit_code,
                "timed_out": task.timed_out,
                "error": task.error,
                "summary": dict(task.summary or {}),
            }
            for task in run.tasks
        ]
    return payload


@runtime_app.command("status")
def runtime_status_cmd(
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Check Docker, runtime images and the egress network."""
    settings = get_settings()
    status = runtime_status(settings)
    if emit_json:
        typer.echo(json.dumps(status.as_dict(), indent=2))
        if not status.ready:
            raise typer.Exit(code=1)
        return
    typer.secho(f"ATREI runtime status ({settings.data_dir})", bold=True)
    if status.docker_available:
        typer.secho(f"[OK  ] Docker daemon reachable (server {status.docker_detail})", fg="green")
    else:
        typer.secho(f"[FAIL] {status.docker_detail}", fg="red")
    for label, image, present in (
        ("worker image ", status.worker_image, status.worker_present),
        ("gateway image", status.gateway_image, status.gateway_present),
    ):
        if present:
            typer.secho(f"[OK  ] {label}: {image}", fg="green")
        else:
            typer.secho(f"[MISS] {label}: {image}", fg="yellow")
    if status.egress_network_present:
        typer.secho(f"[OK  ] egress network: {status.egress_network}", fg="green")
    else:
        typer.secho(
            f"[INFO] egress network '{status.egress_network}' not created yet "
            "(automatic on first run)",
            fg="yellow",
        )
    for note in status.notes:
        typer.echo(f"       {note}")
    if not status.ready:
        raise typer.Exit(code=1)


@runtime_app.command("build")
def runtime_build(
    worker_only: Annotated[
        bool, typer.Option("--worker-only", help="Build only the worker.")
    ] = False,
    gateway_only: Annotated[
        bool, typer.Option("--gateway-only", help="Build only the gateway.")
    ] = False,
) -> None:
    """Build the sandbox worker and egress gateway images (docker build)."""
    if worker_only and gateway_only:
        typer.secho("Choose at most one of --worker-only / --gateway-only.", fg="red", err=True)
        raise typer.Exit(code=2)
    settings = get_settings()
    typer.echo("Building ATREI runtime images (the first build can take a few minutes)…")
    try:
        results = build_images(settings, worker=not gateway_only, gateway=not worker_only)
    except DockerError as exc:
        typer.secho(f"Build failed: {exc}", fg="red", err=True)
        raise typer.Exit(code=1) from exc
    for image, state in results.items():
        typer.secho(f"[OK  ] {image} {state}", fg="green")
    typer.echo("Next: check with `atrei runtime status`.")


@runtime_app.command("prepare")
def runtime_prepare() -> None:
    """Create the shared egress network if it does not exist."""
    settings = get_settings()
    try:
        name = ensure_egress_network(settings)
    except DockerError as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(code=1) from exc
    typer.secho(f"[OK  ] egress network ready: {name}", fg="green")


@runs_app.command("list")
def runs_list(
    engagement_id: Annotated[
        str | None, typer.Option("--engagement", "-e", help="Filter by engagement id.")
    ] = None,
    status_filter: Annotated[
        str | None, typer.Option("--status", help="Filter by run status.")
    ] = None,
    limit: Annotated[int, typer.Option("--limit", "-n", min=1, max=200)] = 20,
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """List recent runs."""
    if status_filter is not None and status_filter not in RUN_STATUSES:
        typer.secho(
            f"Unknown status '{status_filter}' (choose from: {', '.join(RUN_STATUSES)}).",
            fg="red",
            err=True,
        )
        raise typer.Exit(code=2)
    _settings, session_factory, _manager = _runs_context()
    with session_factory() as session:
        query = select(Run).order_by(Run.created_at.desc(), Run.id.desc()).limit(limit)
        if engagement_id:
            query = query.where(Run.engagement_id == engagement_id)
        if status_filter:
            query = query.where(Run.status == status_filter)
        items = [_run_dict(run) for run in session.scalars(query).all()]
    if emit_json:
        typer.echo(json.dumps(items, indent=2))
        return
    if not items:
        typer.echo("No runs found.")
        return
    for item in items:
        counts = item["summary"]
        tasks = f"{counts.get('tasks_done', 0)}/{counts.get('tasks_total', '?')} tasks done"
        typer.echo(
            f"{item['id']}  {item['status']:<9}  {item['engagement_id'][:8]}  "
            f"{tasks}  tools={','.join(item['tools'])}  targets={','.join(item['targets'])[:60]}"
        )


@runs_app.command("show")
def runs_show(
    run_id: Annotated[str, typer.Argument(help="Run id.")],
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Show one run with its tasks and summary."""
    _settings, session_factory, _manager = _runs_context()
    with session_factory() as session:
        run = session.get(Run, run_id)
        if run is None:
            typer.secho(f"Run '{run_id}' not found.", fg="red", err=True)
            raise typer.Exit(code=1)
        payload = _run_dict(run, include_tasks=True)
    if emit_json:
        typer.echo(json.dumps(payload, indent=2))
        return
    typer.secho(f"Run {payload['id']}  [{payload['status']}]", bold=True)
    typer.echo(f"  engagement : {payload['engagement_id']}")
    typer.echo(f"  tools      : {', '.join(payload['tools'])}")
    typer.echo(f"  targets    : {', '.join(payload['targets'])}")
    if payload["error"]:
        typer.secho(f"  error      : {payload['error']}", fg="red")
    summary = payload["summary"]
    if summary:
        typer.echo(
            "  summary    : " + ", ".join(f"{key}={value}" for key, value in summary.items())
        )
    for task in payload["tasks"]:
        line = f"  [{task['position']:>2}] {task['status']:<8} {task['tool']:<9} {task['target']}"
        if task["exit_code"] is not None:
            line += f"  (exit {task['exit_code']})"
        typer.echo(line)
        if task["error"]:
            typer.secho(f"       ! {task['error']}", fg="yellow")


@runs_app.command("start")
def runs_start(
    engagement_id: Annotated[str, typer.Argument(help="Active engagement id.")],
    tool: Annotated[list[str], typer.Option("--tool", "-t", help="Tool adapter (repeatable).")],
    target: Annotated[
        list[str], typer.Option("--target", "-g", help="Target URL or host (repeatable).")
    ],
    wait: Annotated[
        bool, typer.Option("--wait/--no-wait", help="Wait for the run to finish.")
    ] = True,
    emit_json: Annotated[bool, typer.Option("--json", help="Print the run as JSON.")] = False,
) -> None:
    """Start a scoped recon run via the sandbox runtime."""
    settings, session_factory, manager = _runs_context()
    preflight_error = manager.preflight()
    if preflight_error:
        typer.secho(preflight_error, fg="red", err=True)
        raise typer.Exit(code=2)
    try:
        with session_factory() as session:
            run = create_run(
                session,
                engagement_id=engagement_id,
                tools=list(tool),
                targets=list(target),
                created_by="cli",
                policy_engine=PolicyEngine(),
                max_tasks=settings.run_max_tasks,
            )
            run_id = run.id
            initial = _run_dict(run, include_tasks=True)
    except RunNotFound as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(code=2) from exc
    except RunConflict as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(code=2) from exc
    except ValueError as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(code=2) from exc
    manager.audit.record(
        "cli",
        "run.created",
        subject=run_id,
        details={
            "engagement_id": engagement_id,
            "tools": list(initial["tools"]),
            "targets": list(initial["targets"]),
            "tasks": len(initial["tasks"]),
        },
    )
    manager.submit(run_id)
    if not wait:
        if emit_json:
            typer.echo(json.dumps(initial, indent=2))
        else:
            typer.echo(f"Run {run_id} queued ({len(initial['tasks'])} tasks).")
            typer.echo(f"Follow with: atrei runs show {run_id}")
        return
    manager.wait(run_id)
    with session_factory() as session:
        final = session.get(Run, run_id)
        payload = _run_dict(final, include_tasks=True) if final is not None else initial
    if emit_json:
        typer.echo(json.dumps(payload, indent=2))
    else:
        typer.secho(f"Run {run_id} finished with status: {payload['status']}", bold=True)
        if payload["error"]:
            typer.secho(f"  error: {payload['error']}", fg="red")
        for key, value in (payload["summary"] or {}).items():
            typer.echo(f"  {key}: {value}")
    if payload["status"] != "succeeded":
        raise typer.Exit(code=1)


@runs_app.command("cancel")
def runs_cancel(run_id: Annotated[str, typer.Argument(help="Run id.")]) -> None:
    """Request cancellation of a queued or running run."""
    settings, session_factory, _manager = _runs_context()
    with session_factory() as session:
        run = session.get(Run, run_id)
        if run is None:
            typer.secho(f"Run '{run_id}' not found.", fg="red", err=True)
            raise typer.Exit(code=1)
        if run.status in TERMINAL_RUN_STATUSES:
            typer.secho(f"Run {run_id} has already finished ({run.status}).", fg="yellow")
            raise typer.Exit(code=1)
        run.cancel_requested = True
        session.commit()
    with contextlib.suppress(DockerError):
        remove_containers_for_run(settings, run_id)
    typer.secho(f"Cancellation requested for run {run_id}.", fg="yellow")


if __name__ == "__main__":  # pragma: no cover
    app()
