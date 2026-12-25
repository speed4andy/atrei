"""Typer CLI entry point: ``atrei serve``, ``doctor``, ``policy`` and ``db``."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import typer
import uvicorn
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload, sessionmaker

from atrei import __version__
from atrei.agent import AgentManager
from atrei.api.app import create_app, is_loopback_host
from atrei.audit import AuditService
from atrei.config import Settings, get_settings
from atrei.db.migrate import run_migrations
from atrei.db.models import (
    AgentApproval,
    AgentRun,
    Engagement,
    Evidence,
    Finding,
    Report,
    Run,
    User,
)
from atrei.db.session import create_db_engine, make_session_factory
from atrei.findings.rules import FINDING_SEVERITIES, FINDING_STATUSES
from atrei.llm import LLMRouter, SecretBox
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
from atrei.services.agents import (
    AGENT_STATUSES,
    TERMINAL_AGENT_STATUSES,
    AgentConflict,
    AgentNotFound,
    AgentValidationError,
    ApprovalConflict,
    ApprovalNotFound,
    create_agent_run,
)
from atrei.services.coverage import (
    CoverageError,
    CoverageNotFound,
    build_coverage,
    import_openapi_spec,
)
from atrei.services.evidence import (
    EvidenceNotFound,
    list_evidence,
    read_evidence_content,
    verify_evidence_blob,
)
from atrei.services.exports import EXPORT_FORMATS, ExportError, ExportNotFound, build_export
from atrei.services.findings import (
    FindingConflict,
    FindingValidationError,
    cwe_label,
    set_finding_status,
)
from atrei.services.llm import (
    LLMProfileError,
    create_profile,
    delete_profile,
    get_profile_by_name,
    list_profiles,
    profile_out,
)
from atrei.services.oast import (
    OastError,
    OastNotFound,
    create_oast_token,
    list_oast_tokens,
)
from atrei.services.reports import (
    REPORT_FORMATS,
    REPORT_LANGUAGES,
    ReportError,
    ReportNotFound,
    generate_report,
    list_reports,
    read_report_file,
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
findings_app = typer.Typer(help="Evidence-backed findings: list, inspect and triage.")
evidence_app = typer.Typer(help="Content-addressed evidence store.")
report_app = typer.Typer(help="Czech/English HTML + JSON reports.")
llm_app = typer.Typer(help="LLM provider profiles (keys encrypted at rest).")
agent_app = typer.Typer(help="Goal-driven agent runs: plan, approve, execute, report.")
approvals_app = typer.Typer(help="Operator approval queue for ASK-level agent steps.")
coverage_app = typer.Typer(help="Coverage ledger: OpenAPI import, tested endpoints, gaps.")
oast_app = typer.Typer(help="Out-of-band interaction tokens and callback correlation.")
app.add_typer(policy_app, name="policy")
app.add_typer(db_app, name="db")
app.add_typer(runtime_app, name="runtime")
app.add_typer(runs_app, name="runs")
app.add_typer(findings_app, name="findings")
app.add_typer(evidence_app, name="evidence")
app.add_typer(report_app, name="report")
app.add_typer(llm_app, name="llm")
app.add_typer(agent_app, name="agent")
app.add_typer(approvals_app, name="approvals")
app.add_typer(coverage_app, name="coverage")
app.add_typer(oast_app, name="oast")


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


# --------------------------------------------------------------------------- findings + reports


def _storage_context() -> tuple[Settings, sessionmaker[Session], AuditService]:
    settings = get_settings()
    settings.ensure_dirs()
    run_migrations(settings.resolved_database_url)
    engine = create_db_engine(settings.resolved_database_url)
    session_factory = make_session_factory(engine)
    audit = AuditService(session_factory)
    return settings, session_factory, audit


def _finding_dict(finding: Finding, *, detail: bool = False) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": finding.id,
        "engagement_id": finding.engagement_id,
        "title": finding.title,
        "severity": finding.severity,
        "status": finding.status,
        "category": finding.category,
        "asset": finding.asset,
        "parameter": finding.parameter,
        "cwe": cwe_label(finding.cwe_id),
        "cvss_score": finding.cvss_score,
        "cvss_vector": finding.cvss_vector,
        "confidence": finding.confidence,
        "proof_requirement": finding.proof_requirement,
        "verified_at": finding.verified_at.isoformat() if finding.verified_at else None,
        "verified_by": finding.verified_by,
        "verification_reason": finding.verification_reason,
        "first_seen_at": finding.first_seen_at.isoformat() if finding.first_seen_at else None,
        "last_seen_at": finding.last_seen_at.isoformat() if finding.last_seen_at else None,
    }
    if detail:
        payload["description"] = finding.description
        payload["remediation"] = finding.remediation
        payload["evidence"] = [
            {
                "evidence_id": link.evidence.id if link.evidence else link.evidence_id,
                "title": link.evidence.title if link.evidence else "",
                "kind": link.evidence.kind if link.evidence else "",
                "relation": link.relation,
                "sha256": link.evidence.sha256 if link.evidence else "",
            }
            for link in finding.evidence_links
        ]
        payload["events"] = [
            {
                "ts": event.ts.isoformat() if event.ts else None,
                "event": event.event,
                "actor": event.actor,
                "from_status": event.from_status,
                "to_status": event.to_status,
                "note": event.note,
            }
            for event in finding.events
        ]
    return payload


@findings_app.command("list")
def findings_list(
    engagement_id: Annotated[
        str | None, typer.Option("--engagement", "-e", help="Filter by engagement id.")
    ] = None,
    status_filter: Annotated[str | None, typer.Option("--status", help="Filter by status.")] = None,
    severity: Annotated[str | None, typer.Option("--severity", help="Filter by severity.")] = None,
    limit: Annotated[int, typer.Option("--limit", "-n", min=1, max=500)] = 100,
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """List evidence-backed findings."""
    if status_filter is not None and status_filter not in FINDING_STATUSES:
        typer.secho(f"Unknown status '{status_filter}'.", fg="red", err=True)
        raise typer.Exit(code=2)
    if severity is not None and severity not in FINDING_SEVERITIES:
        typer.secho(f"Unknown severity '{severity}'.", fg="red", err=True)
        raise typer.Exit(code=2)
    _settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        query = (
            select(Finding).order_by(Finding.last_seen_at.desc(), Finding.id.desc()).limit(limit)
        )
        if engagement_id:
            query = query.where(Finding.engagement_id == engagement_id)
        if status_filter:
            query = query.where(Finding.status == status_filter)
        if severity:
            query = query.where(Finding.severity == severity)
        items = [_finding_dict(finding) for finding in session.scalars(query).all()]
    if emit_json:
        typer.echo(json.dumps(items, indent=2))
        return
    if not items:
        typer.echo("No findings found.")
        return
    for item in items:
        cwe = item["cwe"] or "-"
        cvss = item["cvss_score"] if item["cvss_score"] is not None else "-"
        typer.echo(
            f"{item['id']}  {item['severity']:<8} {item['status']:<26} {cwe:<8} cvss={cvss}  "
            f"{item['title'][:70]}"
        )


@findings_app.command("show")
def findings_show(
    finding_id: Annotated[str, typer.Argument(help="Finding id.")],
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Show a finding with evidence links and history."""
    _settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        finding = session.get(Finding, finding_id)
        if finding is None:
            typer.secho(f"Finding '{finding_id}' not found.", fg="red", err=True)
            raise typer.Exit(code=1)
        payload = _finding_dict(finding, detail=True)
    if emit_json:
        typer.echo(json.dumps(payload, indent=2))
        return
    typer.secho(f"{payload['title']}  [{payload['severity']} / {payload['status']}]", bold=True)
    typer.echo(f"  id          : {payload['id']}")
    typer.echo(f"  engagement  : {payload['engagement_id']}")
    typer.echo(
        f"  asset       : {payload['asset']}"
        + (f" ({payload['parameter']})" if payload["parameter"] else "")
    )
    score = payload["cvss_score"] if payload["cvss_score"] is not None else "-"
    vector = f"  {payload['cvss_vector']}" if payload["cvss_vector"] else ""
    typer.echo(f"  cwe / cvss  : {payload['cwe'] or '-'} / {score}{vector}")
    typer.echo(f"  verification: {payload['verification_reason'] or '-'}")
    if payload["verified_at"]:
        typer.echo(f"  verified    : {payload['verified_at']} by {payload['verified_by']}")
    if payload["description"]:
        typer.echo(f"  description : {payload['description']}")
    typer.echo("  evidence:")
    for item in payload["evidence"]:
        digest = item["sha256"][:12]
        typer.echo(f"    - {item['kind']} [{item['relation']}] {item['title']}  sha256={digest}…")
    typer.echo("  history:")
    for event in payload["events"]:
        change = f"{event['from_status'] or '-'} -> {event['to_status'] or '-'}"
        note = event["note"][:60]
        typer.echo(f"    {event['ts']}  {event['event']:<14} {event['actor']:<10} {change}  {note}")


@findings_app.command("status")
def findings_status(
    finding_id: Annotated[str, typer.Argument(help="Finding id.")],
    status: Annotated[str, typer.Option("--status", "-s", help="New status.")],
    note: Annotated[str, typer.Option("--note", help="Operator note for the history.")] = "",
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Triage a finding (false_positive, accepted_risk, fixed, open, verified, ...)."""
    _settings, session_factory, audit = _storage_context()
    with session_factory() as session:
        finding = session.get(Finding, finding_id)
        if finding is None:
            typer.secho(f"Finding '{finding_id}' not found.", fg="red", err=True)
            raise typer.Exit(code=1)
        previous = finding.status
        try:
            updated = set_finding_status(session, finding, status, note=note, actor="cli")
        except FindingConflict as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=2) from exc
        except FindingValidationError as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=2) from exc
        payload = _finding_dict(updated, detail=True)
    if updated.status != previous:
        audit.record(
            "cli",
            "finding.verified" if status == "verified" else "finding.status_changed",
            subject=updated.id,
            details={"from_status": previous, "to_status": updated.status, "note": note},
        )
    if emit_json:
        typer.echo(json.dumps(payload, indent=2))
    else:
        typer.secho(f"Finding {updated.id}: {previous} -> {updated.status}", bold=True)
        typer.echo(f"  verification: {payload['verification_reason']}")


@evidence_app.command("list")
def evidence_list(
    engagement_id: Annotated[
        str | None, typer.Option("--engagement", "-e", help="Filter by engagement id.")
    ] = None,
    finding_id: Annotated[
        str | None, typer.Option("--finding", help="Only evidence linked to this finding.")
    ] = None,
    kind: Annotated[str | None, typer.Option("--kind", help="Filter by evidence kind.")] = None,
    limit: Annotated[int, typer.Option("--limit", "-n", min=1, max=500)] = 50,
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """List stored evidence metadata."""
    _settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        rows, total = list_evidence(
            session,
            engagement_id=engagement_id,
            finding_id=finding_id,
            kind=kind,
            limit=limit,
        )
        items: list[dict[str, Any]] = [
            {
                "id": row.id,
                "engagement_id": row.engagement_id,
                "run_id": row.run_id,
                "kind": row.kind,
                "title": row.title,
                "sha256": row.sha256,
                "size_bytes": row.size_bytes,
                "redacted": row.redacted,
                "redactions": list(row.redactions or []),
                "source": row.source,
                "created_at": row.created_at.isoformat() if row.created_at else None,
            }
            for row in rows
        ]
    if emit_json:
        typer.echo(json.dumps({"total": total, "items": items}, indent=2))
        return
    if not items:
        typer.echo("No evidence found.")
        return
    for item in items:
        typer.echo(
            f"{item['id']}  {item['kind']:<14} {item['size_bytes']:>8} B  "
            f"sha256={item['sha256'][:12]}…  {item['title'][:60]}"
        )


@evidence_app.command("verify")
def evidence_verify(
    evidence_id: Annotated[str, typer.Argument(help="Evidence id.")],
) -> None:
    """Recompute the stored blob hash and compare it with the database."""
    settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        evidence = session.get(Evidence, evidence_id)
        if evidence is None:
            typer.secho(f"Evidence '{evidence_id}' not found.", fg="red", err=True)
            raise typer.Exit(code=1)
        result = verify_evidence_blob(settings.evidence_dir, evidence)
        title = evidence.title
    if result.valid:
        typer.secho(f"[OK  ] {title}: sha256 and size match the stored blob.", fg="green")
        return
    if not result.exists:
        typer.secho(f"[FAIL] {title}: evidence blob is missing from the store.", fg="red")
    else:
        expected = result.expected_sha256[:16]
        actual = (result.actual_sha256 or "")[:16]
        typer.secho(
            f"[FAIL] {title}: blob content does not match (expected {expected}, actual {actual}).",
            fg="red",
        )
    raise typer.Exit(code=1)


@evidence_app.command("show")
def evidence_show(
    evidence_id: Annotated[str, typer.Argument(help="Evidence id.")],
) -> None:
    """Print the stored, redacted evidence content."""
    settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        evidence = session.get(Evidence, evidence_id)
        if evidence is None:
            typer.secho(f"Evidence '{evidence_id}' not found.", fg="red", err=True)
            raise typer.Exit(code=1)
        try:
            content = read_evidence_content(settings.evidence_dir, evidence)
        except EvidenceNotFound as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=1) from exc
    typer.echo(content)


@report_app.command("generate")
def report_generate(
    engagement_id: Annotated[str, typer.Argument(help="Engagement id.")],
    language: Annotated[
        str, typer.Option("--language", "-l", help="Report language: cs or en.")
    ] = "cs",
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Render and store an HTML + JSON report snapshot."""
    if language not in REPORT_LANGUAGES:
        typer.secho(f"Unsupported language '{language}' (choose from: cs, en).", fg="red", err=True)
        raise typer.Exit(code=2)
    settings, session_factory, audit = _storage_context()
    with session_factory() as session:
        try:
            report = generate_report(
                session,
                settings,
                engagement_id=engagement_id,
                language=language,
                generated_by="cli",
            )
        except ReportNotFound as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=1) from exc
        except ReportError as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=2) from exc
        payload = {
            "id": report.id,
            "engagement_id": report.engagement_id,
            "language": report.language,
            "title": report.title,
            "finding_count": report.finding_count,
            "verified_count": report.verified_count,
            "html_sha256": report.html_sha256,
            "json_sha256": report.json_sha256,
        }
    audit.record(
        "cli",
        "report.generated",
        subject=report.id,
        details={
            "engagement_id": report.engagement_id,
            "language": report.language,
            "finding_count": report.finding_count,
            "verified_count": report.verified_count,
            "html_sha256": report.html_sha256,
            "json_sha256": report.json_sha256,
        },
    )
    if emit_json:
        typer.echo(json.dumps(payload, indent=2))
        return
    typer.secho(f"Report {report.id} generated ({report.language}).", bold=True)
    typer.echo(f"  findings: {report.finding_count} (verified {report.verified_count})")
    typer.echo(f"  html sha256: {report.html_sha256}")
    typer.echo(f"  json sha256: {report.json_sha256}")
    typer.echo(
        f"  download with: atrei report download {report.id} --format html --output report.html"
    )


@report_app.command("list")
def report_list(
    engagement_id: Annotated[
        str | None, typer.Option("--engagement", "-e", help="Filter by engagement id.")
    ] = None,
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """List generated report snapshots."""
    _settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        rows, total = list_reports(session, engagement_id=engagement_id)
        items: list[dict[str, Any]] = [
            {
                "id": row.id,
                "engagement_id": row.engagement_id,
                "language": row.language,
                "title": row.title,
                "finding_count": row.finding_count,
                "verified_count": row.verified_count,
                "expected_sha256": row.html_sha256,
                "generated_by": row.generated_by,
                "created_at": row.created_at.isoformat() if row.created_at else None,
            }
            for row in rows
        ]
    if emit_json:
        typer.echo(json.dumps({"total": total, "items": items}, indent=2))
        return
    if not items:
        typer.echo("No reports found.")
        return
    for item in items:
        typer.echo(
            f"{item['id']}  {item['language']}  findings={item['finding_count']} "
            f"(verified={item['verified_count']})  {item['created_at']}  {item['title'][:60]}"
        )


@report_app.command("export")
def report_export(
    engagement_id: Annotated[str, typer.Argument(help="Engagement id.")],
    format: Annotated[
        str, typer.Option("--format", "-f", help="sarif, markdown or json.")
    ] = "sarif",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write to this file instead of stdout.")
    ] = None,
) -> None:
    """Export findings as SARIF 2.1.0, Markdown or structured JSON."""
    if format not in EXPORT_FORMATS:
        typer.secho(
            f"Unsupported format '{format}' (choose from: {', '.join(EXPORT_FORMATS)}).",
            fg="red",
            err=True,
        )
        raise typer.Exit(code=2)
    _settings, session_factory, audit = _storage_context()
    with session_factory() as session:
        try:
            data, _media_type, extension = build_export(session, engagement_id, format)
        except ExportNotFound as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=1) from exc
        except ExportError as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=2) from exc
    audit.record(
        "cli",
        "findings.exported",
        subject=engagement_id,
        details={"format": format, "bytes": len(data)},
    )
    if output is not None:
        output.write_bytes(data)
        typer.secho(f"Saved {format} export ({len(data)} B) to {output}", fg="green")
    else:
        typer.echo(data.decode("utf-8", errors="replace"), nl=False)
    del extension


@report_app.command("download")
def report_download(
    report_id: Annotated[str, typer.Argument(help="Report id.")],
    format: Annotated[str, typer.Option("--format", "-f", help="html or json.")] = "html",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write to this file instead of stdout.")
    ] = None,
) -> None:
    """Print or save a stored report file."""
    if format not in REPORT_FORMATS:
        typer.secho(f"Unsupported format '{format}' (choose from: html, json).", fg="red", err=True)
        raise typer.Exit(code=2)
    settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        report = session.get(Report, report_id)
        if report is None:
            typer.secho(f"Report '{report_id}' not found.", fg="red", err=True)
            raise typer.Exit(code=1)
        try:
            data = read_report_file(settings, report, format)
        except (ReportNotFound, ReportError) as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=1) from exc
    if output is not None:
        output.write_bytes(data)
        typer.secho(f"Saved {format} report to {output}", fg="green")
    else:
        typer.echo(data.decode("utf-8", errors="replace"), nl=False)


# --------------------------------------------------------------------------- llm + agent


def _build_agent_manager(
    settings: Settings,
    session_factory: sessionmaker[Session],
    audit: AuditService,
    run_manager: RunManager,
) -> AgentManager:
    secret_box = SecretBox.from_key_file(settings.data_dir / "llm.key")
    router = LLMRouter(session_factory, secret_box)
    return AgentManager(
        settings,
        session_factory,
        audit,
        PolicyEngine(),
        run_manager,
        router,
    )


def _agent_context() -> tuple[Settings, sessionmaker[Session], AuditService, AgentManager]:
    settings, session_factory, audit = _storage_context()
    run_manager = RunManager(settings, session_factory, audit, policy_engine=PolicyEngine())
    manager = _build_agent_manager(settings, session_factory, audit, run_manager)
    return settings, session_factory, audit, manager


def _agent_dict(run: AgentRun, *, detail: bool = False) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": run.id,
        "engagement_id": run.engagement_id,
        "goal": run.goal,
        "status": run.status,
        "planner_profile": run.planner_profile,
        "reporter_profile": run.reporter_profile,
        "budget": dict(run.budget or {}),
        "usage": dict(run.usage or {}),
        "result": dict(run.result) if run.result else None,
        "error": run.error,
        "cancel_requested": run.cancel_requested,
        "created_by": run.created_by,
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
    }
    if detail:
        payload["plan"] = dict(run.plan) if run.plan else None
        payload["steps"] = [
            {
                "id": step.id,
                "position": step.position,
                "tool": step.tool,
                "target": step.target,
                "status": step.status,
                "decision_verdict": step.decision_verdict,
                "decision_rule": step.decision_rule,
                "decision_reason": step.decision_reason,
                "approval_required": step.approval_required,
                "run_id": step.run_id,
                "summary": dict(step.summary or {}),
                "error": step.error,
            }
            for step in run.steps
        ]
        payload["approvals"] = [
            {
                "id": approval.id,
                "step_id": approval.step_id,
                "status": approval.status,
                "action": dict(approval.action or {}),
                "decided_by": approval.decided_by,
                "note": approval.note,
            }
            for approval in run.approvals
        ]
        payload["events"] = [
            {
                "ts": event.ts.isoformat() if event.ts else None,
                "kind": event.kind,
                "message": event.message,
            }
            for event in run.events
        ]
    return payload


def _load_agent_run_detail(session: Session, run_id: str) -> AgentRun | None:
    return session.scalar(
        select(AgentRun)
        .where(AgentRun.id == run_id)
        .options(
            selectinload(AgentRun.steps),
            selectinload(AgentRun.approvals),
            selectinload(AgentRun.events),
        )
    )


def _wait_agent_outcome(
    manager: AgentManager, session_factory: sessionmaker[Session], run_id: str
) -> AgentRun:
    """Wait until the run is awaiting approval or terminal, then return the fresh row."""
    deadline = time.monotonic() + 900
    while time.monotonic() < deadline:
        manager.wait(run_id, timeout=0.5)
        with session_factory() as session:
            run = _load_agent_run_detail(session, run_id)
            if run is None:
                raise AgentNotFound("Agent run not found")
            if run.status in TERMINAL_AGENT_STATUSES or run.status == "awaiting_approval":
                session.expunge_all()
                return run
        if not manager._is_thread_alive(run_id):
            with session_factory() as session:
                run = _load_agent_run_detail(session, run_id)
                if run is not None:
                    session.expunge_all()
                    return run
            break
    raise AgentConflict(f"agent run {run_id} did not reach a waiting/final state in time")


@llm_app.command("list")
def llm_list(
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """List configured LLM profiles (API keys are never printed)."""
    _settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        items = [profile_out(row) for row in list_profiles(session)]
    if emit_json:
        typer.echo(json.dumps(items, indent=2, default=str))
        return
    if not items:
        typer.echo(
            "No LLM profiles configured. Add one with: "
            "atrei llm add --name mock --provider mock --model mock-planner"
        )
        return
    for item in items:
        key = item["api_key_hint"] if item["has_api_key"] else "-"
        state = "enabled" if item["enabled"] else "disabled"
        typer.echo(
            f"{item['name']:<16} {item['provider']:<18} {item['model']:<20} "
            f"priority={item['priority']:<4} {state:<8} key={key}"
        )


@llm_app.command("add")
def llm_add(
    name: Annotated[str, typer.Option("--name", "-n", help="Unique profile name.")],
    provider: Annotated[
        str,
        typer.Option(
            "--provider", "-p", help="mock, openai, anthropic, openai_compatible, ollama."
        ),
    ] = "mock",
    model: Annotated[str | None, typer.Option("--model", "-m", help="Model name.")] = None,
    base_url: Annotated[
        str | None, typer.Option("--base-url", help="API base URL override.")
    ] = None,
    api_key_env: Annotated[
        str | None,
        typer.Option("--api-key-env", help="Read the API key from this environment variable."),
    ] = None,
    priority: Annotated[int, typer.Option("--priority", min=0, max=10000)] = 100,
    input_cost: Annotated[
        float, typer.Option("--input-cost", help="USD per 1k input tokens.")
    ] = 0.0,
    output_cost: Annotated[
        float, typer.Option("--output-cost", help="USD per 1k output tokens.")
    ] = 0.0,
    timeout: Annotated[float, typer.Option("--timeout", help="Request timeout in seconds.")] = 30.0,
    disabled: Annotated[
        bool, typer.Option("--disabled", help="Create the profile disabled.")
    ] = False,
) -> None:
    """Create an LLM profile. API keys are read from an environment variable and encrypted."""
    settings, session_factory, audit = _storage_context()
    secret_box = SecretBox.from_key_file(settings.data_dir / "llm.key")
    api_key: str | None = None
    if api_key_env:
        api_key = os.environ.get(api_key_env)
        if not api_key:
            typer.secho(f"Environment variable {api_key_env} is not set.", fg="red", err=True)
            raise typer.Exit(code=2)
    with session_factory() as session:
        try:
            profile = create_profile(
                session,
                secret_box=secret_box,
                name=name,
                provider=provider,
                model=model or ("mock-planner" if provider == "mock" else ""),
                base_url=base_url,
                api_key=api_key,
                input_cost_per_1k=input_cost,
                output_cost_per_1k=output_cost,
                timeout_seconds=timeout,
                priority=priority,
                enabled=not disabled,
            )
        except LLMProfileError as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=2) from exc
        profile_id, summary = profile.id, profile_out(profile)
    audit.record(
        "cli",
        "llm_profile.created",
        subject=profile_id,
        details={
            "name": summary["name"],
            "provider": summary["provider"],
            "model": summary["model"],
            "has_api_key": summary["has_api_key"],
            "priority": summary["priority"],
            "enabled": summary["enabled"],
        },
    )
    typer.secho(
        f"[OK  ] LLM profile '{summary['name']}' created "
        f"({summary['provider']} / {summary['model']}, priority {summary['priority']}).",
        fg="green",
    )


@llm_app.command("remove")
def llm_remove(name: Annotated[str, typer.Argument(help="Profile name.")]) -> None:
    """Delete an LLM profile by name."""
    _settings, session_factory, audit = _storage_context()
    with session_factory() as session:
        profile = get_profile_by_name(session, name)
        if profile is None:
            typer.secho(f"LLM profile '{name}' not found.", fg="red", err=True)
            raise typer.Exit(code=1)
        profile_id = profile.id
        details = {"name": profile.name, "provider": profile.provider, "model": profile.model}
        delete_profile(session, profile)
    audit.record("cli", "llm_profile.deleted", subject=profile_id, details=details)
    typer.secho(f"[OK  ] LLM profile '{name}' deleted.", fg="green")


@agent_app.command("start")
def agent_start(
    engagement_id: Annotated[str, typer.Argument(help="Active engagement id.")],
    goal: Annotated[str, typer.Option("--goal", "-g", help="What the agent should achieve.")],
    planner: Annotated[
        str | None, typer.Option("--planner", help="Planner LLM profile name.")
    ] = None,
    reporter: Annotated[
        str | None, typer.Option("--reporter", help="Reporter LLM profile name.")
    ] = None,
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Create and run a goal-driven agent run until it needs approval or finishes."""
    _settings, session_factory, audit, manager = _agent_context()
    preflight_error = manager.run_manager.preflight()
    if preflight_error:
        typer.secho(preflight_error, fg="red", err=True)
        raise typer.Exit(code=2)
    try:
        with session_factory() as session:
            run = create_agent_run(
                session,
                engagement_id=engagement_id,
                goal=goal,
                planner_profile=planner,
                reporter_profile=reporter,
                created_by="cli",
            )
            run_id = run.id
            initial = _agent_dict(run, detail=True)
    except (AgentNotFound, AgentConflict, AgentValidationError) as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(code=2) from exc
    audit.record(
        "cli",
        "agent_run.created",
        subject=run_id,
        details={
            "engagement_id": engagement_id,
            "goal": goal[:300],
            "planner_profile": initial["planner_profile"],
            "budget": initial["budget"],
        },
    )
    manager.submit(run_id)
    final = _wait_agent_outcome(manager, session_factory, run_id)
    payload = _agent_dict(final, detail=True)
    if emit_json:
        typer.echo(json.dumps(payload, indent=2, default=str))
    else:
        typer.secho(f"Agent run {run_id}: {payload['status']}", bold=True)
        if payload["error"]:
            typer.secho(f"  error: {payload['error']}", fg="red")
        for approval in payload["approvals"]:
            if approval["status"] == "pending":
                action = approval["action"]
                typer.secho(
                    f"  APPROVAL NEEDED {approval['id']}: "
                    f"{action.get('tool')} -> {action.get('target')}",
                    fg="yellow",
                )
                typer.echo(f"    approve: atrei approvals approve {approval['id']}")
                typer.echo(f"    deny   : atrei approvals deny {approval['id']}")
        if payload["result"] and payload["result"].get("summary"):
            typer.echo(f"  summary: {payload['result']['summary']}")
    if payload["status"] == "failed" or payload["status"] == "budget_exhausted":
        raise typer.Exit(code=1)


@agent_app.command("list")
def agent_list(
    engagement_id: Annotated[
        str | None, typer.Option("--engagement", "-e", help="Filter by engagement id.")
    ] = None,
    status_filter: Annotated[str | None, typer.Option("--status", help="Filter by status.")] = None,
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """List agent runs."""
    if status_filter is not None and status_filter not in AGENT_STATUSES:
        typer.secho(f"Unknown status '{status_filter}'.", fg="red", err=True)
        raise typer.Exit(code=2)
    _settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        query = select(AgentRun).order_by(AgentRun.created_at.desc(), AgentRun.id.desc()).limit(50)
        if engagement_id:
            query = query.where(AgentRun.engagement_id == engagement_id)
        if status_filter:
            query = query.where(AgentRun.status == status_filter)
        items = [_agent_dict(run) for run in session.scalars(query).all()]
    if emit_json:
        typer.echo(json.dumps(items, indent=2, default=str))
        return
    if not items:
        typer.echo("No agent runs found.")
        return
    for item in items:
        usage = item["usage"]
        typer.echo(
            f"{item['id']}  {item['status']:<17} {item['engagement_id'][:8]}  "
            f"steps={usage.get('steps_executed', 0)}/{usage.get('steps_total', 0)} "
            f"tokens={usage.get('total_tokens', 0)}  {item['goal'][:60]}"
        )


@agent_app.command("show")
def agent_show(
    agent_run_id: Annotated[str, typer.Argument(help="Agent run id.")],
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Show an agent run with plan steps, approvals, usage and timeline."""
    _settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        run = session.get(AgentRun, agent_run_id)
        if run is None:
            typer.secho(f"Agent run '{agent_run_id}' not found.", fg="red", err=True)
            raise typer.Exit(code=1)
        payload = _agent_dict(run, detail=True)
    if emit_json:
        typer.echo(json.dumps(payload, indent=2, default=str))
        return
    typer.secho(f"Agent run {payload['id']}  [{payload['status']}]", bold=True)
    typer.echo(f"  goal       : {payload['goal']}")
    typer.echo(f"  engagement : {payload['engagement_id']}")
    typer.echo(
        "  profiles   : "
        f"planner={payload['planner_profile']} reporter={payload['reporter_profile']}"
    )
    typer.echo(
        "  budget     : " + ", ".join(f"{key}={value}" for key, value in payload["budget"].items())
    )
    usage = payload["usage"]
    typer.echo(
        "  usage      : "
        f"tokens={usage.get('total_tokens', 0)} cost=${usage.get('cost_usd', 0.0):.4f} "
        f"llm_calls={usage.get('llm_calls', 0)} tool_calls={usage.get('tool_calls', 0)} "
        f"steps={usage.get('steps_executed', 0)} done / {usage.get('steps_failed', 0)} failed / "
        f"{usage.get('steps_denied', 0)} denied / {usage.get('steps_skipped', 0)} skipped"
    )
    if payload["error"]:
        typer.secho(f"  error      : {payload['error']}", fg="red")
    typer.echo("  steps:")
    for step in payload["steps"]:
        approved = " [approved]" if step["approval_required"] else ""
        typer.echo(
            f"    [{step['position']:>2}] {step['status']:<17} {step['decision_verdict']:<5} "
            f"{step['tool']:<8} {step['target']}{approved}"
        )
        if step["error"]:
            typer.secho(f"         ! {step['error']}", fg="yellow")
    pending = [approval for approval in payload["approvals"] if approval["status"] == "pending"]
    if pending:
        typer.echo("  pending approvals:")
        for approval in pending:
            action = approval["action"]
            typer.echo(
                f"    {approval['id']}  {action.get('tool')} -> {action.get('target')}  "
                f"({approval.get('rationale') or 'no rationale'})"
            )
            typer.echo(
                f"      atrei approvals approve {approval['id']}  |  "
                f"atrei approvals deny {approval['id']}"
            )
    if payload["result"] and payload["result"].get("summary"):
        typer.echo("  result:")
        for line in str(payload["result"]["summary"]).splitlines():
            typer.echo(f"    {line}")
    typer.echo("  timeline:")
    for event in payload["events"][-12:]:
        typer.echo(f"    {event['ts']}  {event['kind']:<20} {event['message'][:90]}")


@agent_app.command("cancel")
def agent_cancel(agent_run_id: Annotated[str, typer.Argument(help="Agent run id.")]) -> None:
    """Cancel a queued/running/waiting agent run."""
    _settings, session_factory, audit, manager = _agent_context()
    try:
        requested = manager.cancel(agent_run_id)
    except AgentNotFound as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(code=1) from exc
    if not requested:
        typer.secho(f"Agent run '{agent_run_id}' has already finished.", fg="yellow")
        raise typer.Exit(code=1)
    audit.record("cli", "agent_run.cancel_requested", subject=agent_run_id, details={})
    try:
        run = _wait_agent_outcome(manager, session_factory, agent_run_id)
    except AgentConflict as exc:
        typer.secho(str(exc), fg="yellow", err=True)
        raise typer.Exit(code=1) from exc
    typer.secho(f"Agent run {agent_run_id}: {run.status}", fg="yellow")


@approvals_app.command("list")
def approvals_list(
    pending_only: Annotated[
        bool, typer.Option("--pending", help="Only pending approvals.")
    ] = False,
    engagement_id: Annotated[
        str | None, typer.Option("--engagement", "-e", help="Filter by engagement id.")
    ] = None,
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """List approvals in the operator queue."""
    _settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        query = select(AgentApproval).order_by(AgentApproval.requested_at.asc()).limit(100)
        if pending_only:
            query = query.where(AgentApproval.status == "pending")
        if engagement_id:
            query = query.where(AgentApproval.engagement_id == engagement_id)
        rows = session.scalars(query).all()
        items: list[dict[str, Any]] = [
            {
                "id": row.id,
                "agent_run_id": row.agent_run_id,
                "engagement_id": row.engagement_id,
                "status": row.status,
                "action": dict(row.action or {}),
                "rationale": row.rationale,
                "requested_at": row.requested_at.isoformat() if row.requested_at else None,
                "expires_at": row.expires_at.isoformat() if row.expires_at else None,
                "decided_by": row.decided_by,
                "note": row.note,
            }
            for row in rows
        ]
    if emit_json:
        typer.echo(json.dumps(items, indent=2, default=str))
        return
    if not items:
        typer.echo("No approvals found.")
        return
    for item in items:
        action = item["action"]
        typer.echo(
            f"{item['id']}  {item['status']:<8} run={item['agent_run_id'][:8]}  "
            f"{action.get('tool')} -> {action.get('target')}  expires={item['expires_at']}"
        )


def _decide_approval_cli(approval_id: str, decision: str, note: str, emit_json: bool) -> None:
    _settings, session_factory, audit, manager = _agent_context()
    try:
        approval = manager.decide(approval_id, decision, actor="cli", note=note)
    except ApprovalNotFound as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(code=1) from exc
    except ApprovalConflict as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(code=2) from exc
    audit.record(
        "cli",
        "approval.approved" if decision == "approve" else "approval.denied",
        subject=approval.id,
        details={
            "agent_run_id": approval.agent_run_id,
            "step_id": approval.step_id,
            "decision": decision,
            "note": note,
        },
    )
    run_id = approval.agent_run_id
    try:
        run = _wait_agent_outcome(manager, session_factory, run_id)
        run_status, run_error = run.status, run.error
    except AgentConflict as exc:
        run_status, run_error = "running", str(exc)
    if emit_json:
        typer.echo(
            json.dumps(
                {
                    "approval": {
                        "id": approval.id,
                        "status": approval.status,
                        "decided_by": approval.decided_by,
                        "note": approval.note,
                    },
                    "agent_run": {"id": run_id, "status": run_status, "error": run_error},
                },
                indent=2,
            )
        )
        return
    typer.secho(f"Approval {approval.id}: {approval.status}", bold=True)
    typer.echo(f"Agent run {run_id}: {run_status}")
    if run_error:
        typer.secho(f"  error: {run_error}", fg="red")
    if run_status == "awaiting_approval":
        typer.echo("  more approvals pending: atrei approvals list --pending --json")
        typer.echo(f"  inspect: atrei agent show {run_id}")


@approvals_app.command("approve")
def approvals_approve(
    approval_id: Annotated[str, typer.Argument(help="Approval id.")],
    note: Annotated[str, typer.Option("--note", help="Operator note.")] = "",
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Approve a pending ASK-level step; the run resumes automatically."""
    _decide_approval_cli(approval_id, "approve", note, emit_json)


@approvals_app.command("deny")
def approvals_deny(
    approval_id: Annotated[str, typer.Argument(help="Approval id.")],
    note: Annotated[str, typer.Option("--note", help="Operator note.")] = "",
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Deny a pending ASK-level step; the run resumes without executing it."""
    _decide_approval_cli(approval_id, "deny", note, emit_json)


# --------------------------------------------------------------------------- coverage / oast


@coverage_app.command("show")
def coverage_show(
    engagement_id: Annotated[str, typer.Argument(help="Engagement id.")],
    gaps_only: Annotated[
        bool, typer.Option("--gaps", help="Only show untested endpoints.")
    ] = False,
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Show the coverage ledger (endpoints, tested status, linked findings and gaps)."""
    _settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        try:
            report = build_coverage(session, engagement_id)
        except CoverageNotFound as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=1) from exc
    entries = report["entries"]
    if gaps_only:
        entries = [entry for entry in entries if entry["status"] == "gap"]
    if emit_json:
        typer.echo(json.dumps({**report, "entries": entries}, indent=2, default=str))
        return
    totals = report["totals"]
    typer.secho(
        f"Coverage {engagement_id}: {totals['tested']}/{totals['endpoints_total']} endpoints "
        f"tested ({totals['coverage_percent']}%), {totals['gaps']} gap(s), "
        f"{totals['verified_total']} verified finding(s)",
        bold=True,
    )
    if not entries:
        typer.echo("No endpoints recorded.")
        return
    for entry in entries:
        marker = "OK  " if entry["status"] == "tested" else "GAP "
        typer.echo(
            f"[{marker}] {entry['method']:<6} {entry['path']:<40} source={entry['source']:<8} "
            f"evidence={entry['evidence_count']} findings={entry['finding_count']} "
            f"severity={entry['max_severity'] or '-'}"
        )


@coverage_app.command("import")
def coverage_import(
    engagement_id: Annotated[str, typer.Argument(help="Engagement id.")],
    file: Annotated[Path, typer.Option("--file", "-f", help="OpenAPI JSON/YAML document.")],
) -> None:
    """Import endpoints from an OpenAPI 3.x document into the coverage ledger."""
    try:
        content = file.read_text(encoding="utf-8")
    except OSError as exc:
        typer.secho(f"Cannot read '{file}': {exc}", fg="red", err=True)
        raise typer.Exit(code=2) from exc
    _settings, session_factory, audit = _storage_context()
    with session_factory() as session:
        try:
            result = import_openapi_spec(session, engagement_id, content, actor="cli")
        except CoverageNotFound as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=1) from exc
        except CoverageError as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=2) from exc
    audit.record(
        "cli",
        "coverage.spec_imported",
        subject=engagement_id,
        details={
            "imported": result["imported"],
            "endpoints_total": result["endpoints_total"],
            "spec_version": result["spec_version"],
        },
    )
    typer.secho(
        f"[OK  ] Imported {result['imported']} new endpoint(s); total {result['endpoints_total']} "
        f"(spec {result['spec_version'] or 'unknown'}).",
        fg="green",
    )


@oast_app.command("create")
def oast_create(
    engagement_id: Annotated[str, typer.Argument(help="Engagement id.")],
    description: Annotated[
        str, typer.Option("--description", "-d", help="What the token is for.")
    ] = "",
    ttl_hours: Annotated[int, typer.Option("--ttl-hours", min=1, max=168)] = 24,
) -> None:
    """Create an out-of-band interaction token; callbacks become redacted evidence."""
    _settings, session_factory, audit = _storage_context()
    with session_factory() as session:
        try:
            row = create_oast_token(
                session,
                engagement_id=engagement_id,
                description=description,
                created_by="cli",
                ttl_hours=ttl_hours,
            )
        except OastNotFound as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=1) from exc
        except OastError as exc:
            typer.secho(str(exc), fg="red", err=True)
            raise typer.Exit(code=2) from exc
        token_id, token, expires = row.id, row.token, row.expires_at.isoformat() + "Z"
    audit.record(
        "cli",
        "oast_token.created",
        subject=token_id,
        details={"engagement_id": engagement_id, "description": description, "expires_at": expires},
    )
    typer.secho(f"[OK  ] OAST token created: {token}", fg="green", bold=True)
    typer.echo(f"  id        : {token_id}")
    typer.echo(f"  expires   : {expires}")
    typer.echo(f"  callback  : /api/v1/oast/callback/{token}")
    typer.echo(
        "  (Plant the token in a payload; callbacks are correlated and stored as "
        "redacted evidence.)"
    )


@oast_app.command("list")
def oast_list(
    engagement_id: Annotated[str, typer.Argument(help="Engagement id.")],
    emit_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """List OAST tokens and their callback counts."""
    _settings, session_factory, _audit = _storage_context()
    with session_factory() as session:
        engagement = session.get(Engagement, engagement_id)
        if engagement is None:
            typer.secho("Engagement not found.", fg="red", err=True)
            raise typer.Exit(code=1)
        rows = list_oast_tokens(session, engagement_id=engagement_id)
        now = datetime.now(UTC).replace(tzinfo=None)
        items: list[dict[str, Any]] = [
            {
                "id": row.id,
                "token": row.token,
                "description": row.description,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "expires_at": row.expires_at.isoformat() if row.expires_at else None,
                "expired": bool(row.expires_at and now > row.expires_at),
                "callback_count": int(row.callback_count or 0),
                "last_callback_at": row.last_callback_at.isoformat()
                if row.last_callback_at
                else None,
                "callbacks": list(row.callbacks or []),
            }
            for row in rows
        ]
    if emit_json:
        typer.echo(json.dumps(items, indent=2, default=str))
        return
    if not items:
        typer.echo("No OAST tokens found.")
        return
    for item in items:
        state = "expired" if item["expired"] else "active"
        typer.echo(
            f"{item['id']}  {item['token']}  callbacks={item['callback_count']}  {state}  "
            f"expires={item['expires_at']}  {item['description'][:50]}"
        )


if __name__ == "__main__":  # pragma: no cover
    app()
