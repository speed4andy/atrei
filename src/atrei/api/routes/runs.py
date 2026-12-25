"""Run API: scoped recon execution in sandboxed workers + gateway egress decisions."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from atrei.api.deps import AuditDep, CurrentAuth, DbSession
from atrei.api.schemas import (
    EgressDecisionOut,
    EgressList,
    RunCreate,
    RunDetailOut,
    RunList,
    RunOut,
    TaskOutputOut,
    ToolCatalogOut,
    ToolOut,
)
from atrei.db.models import EgressDecision, Run, RunTask
from atrei.runtime import DockerError, RunManager
from atrei.services.runs import (
    RUN_STATUSES,
    TERMINAL_RUN_STATUSES,
    RunConflict,
    RunNotFound,
    create_run,
    egress_counts,
    read_text_capped,
    task_output_paths,
)
from atrei.tools.catalog import TOOL_SPECS

router = APIRouter(prefix="/runs", tags=["runs"])
tools_router = APIRouter(prefix="/tools", tags=["runtime"])


def _manager(request: Request) -> RunManager:
    manager: RunManager = request.app.state.runs
    return manager


def _get_run(db: Session, run_id: str) -> Run:
    run = db.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    return run


@tools_router.get("", response_model=ToolCatalogOut)
def list_tools(_auth: CurrentAuth) -> ToolCatalogOut:
    items = [
        ToolOut(
            name=spec.name,
            title=spec.title,
            description=spec.description,
            action_class=spec.action_class.value,
            requires_url=spec.requires_url,
            passive_sources=spec.passive_sources,
            timeout_seconds=spec.timeout_seconds,
        )
        for spec in TOOL_SPECS.values()
    ]
    return ToolCatalogOut(items=items, total=len(items))


@router.get("", response_model=RunList)
def list_runs(
    db: DbSession,
    _auth: CurrentAuth,
    engagement_id: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> RunList:
    query = select(Run)
    count_query = select(func.count()).select_from(Run)
    if engagement_id:
        query = query.where(Run.engagement_id == engagement_id)
        count_query = count_query.where(Run.engagement_id == engagement_id)
    if status_filter is not None:
        if status_filter not in RUN_STATUSES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unknown run status '{status_filter}'",
            )
        query = query.where(Run.status == status_filter)
        count_query = count_query.where(Run.status == status_filter)
    total = int(db.scalar(count_query) or 0)
    rows = db.scalars(
        query.order_by(Run.created_at.desc(), Run.id.desc()).limit(limit).offset(offset)
    ).all()
    return RunList(items=[RunOut.model_validate(row) for row in rows], total=total)


@router.post("", response_model=RunDetailOut, status_code=status.HTTP_201_CREATED)
def create_run_endpoint(
    payload: RunCreate,
    request: Request,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> RunDetailOut:
    manager = _manager(request)
    try:
        preflight_error = manager.preflight()
    except DockerError as exc:
        preflight_error = str(exc)
    if preflight_error:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=preflight_error)

    try:
        run = create_run(
            db,
            engagement_id=payload.engagement_id,
            tools=payload.tools,
            targets=payload.targets,
            created_by=auth.user.username,
            policy_engine=request.app.state.policy_engine,
            max_tasks=request.app.state.settings.run_max_tasks,
        )
    except RunNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RunConflict as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc

    run_id = run.id
    audit.record(
        auth.user.username,
        "run.created",
        subject=run_id,
        details={
            "engagement_id": run.engagement_id,
            "tools": list(run.tools or []),
            "targets": list(run.targets or []),
            "tasks": len(run.tasks),
        },
    )
    try:
        manager.submit(run_id)
    except Exception as exc:  # pragma: no cover - defensive
        run.status = "failed"
        run.error = f"could not start run: {exc}"
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not start the runtime worker for this run",
        ) from exc
    db.expire_all()
    return RunDetailOut.model_validate(_get_run(db, run_id))


@router.get("/{run_id}", response_model=RunDetailOut)
def get_run(run_id: str, db: DbSession, _auth: CurrentAuth) -> RunDetailOut:
    return RunDetailOut.model_validate(_get_run(db, run_id))


@router.post("/{run_id}/cancel", response_model=RunDetailOut)
def cancel_run(
    run_id: str,
    request: Request,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> RunDetailOut:
    run = _get_run(db, run_id)
    if run.status in TERMINAL_RUN_STATUSES:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Run has already finished")
    manager = _manager(request)
    try:
        requested = manager.cancel(run_id)
    except RunNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    db.expire_all()
    refreshed = _get_run(db, run_id)
    audit.record(
        auth.user.username,
        "run.cancel_requested",
        subject=run_id,
        details={"status": refreshed.status, "requested": requested},
    )
    return RunDetailOut.model_validate(refreshed)


@router.get("/{run_id}/tasks/{task_id}/output", response_model=TaskOutputOut)
def get_task_output(
    run_id: str,
    task_id: str,
    request: Request,
    db: DbSession,
    _auth: CurrentAuth,
) -> TaskOutputOut:
    run = _get_run(db, run_id)
    task = db.get(RunTask, task_id)
    if task is None or task.run_id != run.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Task not found")
    paths = task_output_paths(request.app.state.settings.runs_dir, run.id, task_id)
    stdout = ""
    stderr = ""
    if paths is not None:
        stdout = read_text_capped(paths[0])
        stderr = read_text_capped(paths[1])
    return TaskOutputOut(
        run_id=run.id,
        task_id=task.id,
        tool=task.tool,
        target=task.target,
        status=task.status,
        exit_code=task.exit_code,
        timed_out=task.timed_out,
        summary=dict(task.summary or {}),
        output_path=task.output_path,
        stdout=stdout,
        stderr=stderr,
    )


@router.get("/{run_id}/egress", response_model=EgressList)
def list_run_egress(
    run_id: str,
    db: DbSession,
    _auth: CurrentAuth,
    decision: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> EgressList:
    run = _get_run(db, run_id)
    query = select(EgressDecision).where(EgressDecision.run_id == run.id)
    count_query = (
        select(func.count()).select_from(EgressDecision).where(EgressDecision.run_id == run.id)
    )
    if decision is not None:
        if decision not in {"allow", "deny"}:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="decision filter must be 'allow' or 'deny'",
            )
        query = query.where(EgressDecision.decision == decision)
        count_query = count_query.where(EgressDecision.decision == decision)
    total = int(db.scalar(count_query) or 0)
    rows = db.scalars(query.order_by(EgressDecision.id.asc()).limit(limit).offset(offset)).all()
    allowed, denied = egress_counts(db, run.id)
    return EgressList(
        items=[EgressDecisionOut.model_validate(row) for row in rows],
        total=total,
        allowed=allowed,
        denied=denied,
    )
