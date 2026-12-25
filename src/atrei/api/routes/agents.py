"""LLM profiles, agent runs and the approval queue API."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select

from atrei.api.deps import AuditDep, CurrentAuth, DbSession
from atrei.api.schemas import (
    AgentApprovalList,
    AgentApprovalOut,
    AgentRunCreate,
    AgentRunDetailOut,
    AgentRunList,
    AgentRunOut,
    ApprovalDecision,
    LLMProfileCreate,
    LLMProfileList,
    LLMProfileOut,
    LLMProfileUpdate,
)
from atrei.db.models import AgentApproval, AgentRun
from atrei.services.agents import (
    AGENT_STATUSES,
    AgentConflict,
    AgentNotFound,
    AgentValidationError,
    ApprovalConflict,
    ApprovalNotFound,
    create_agent_run,
)
from atrei.services.llm import (
    LLMProfileError,
    LLMProfileNotFound,
    create_profile,
    delete_profile,
    get_profile,
    list_profiles,
    profile_out,
    update_profile,
)

llm_router = APIRouter(prefix="/llm/profiles", tags=["llm"])
agent_router = APIRouter(prefix="/agent-runs", tags=["agent"])
approvals_router = APIRouter(prefix="/approvals", tags=["agent"])


def _get_agent_run(db: DbSession, agent_run_id: str) -> AgentRun:
    run = db.get(AgentRun, agent_run_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent run not found")
    return run


def _agent_detail(db: DbSession, agent_run_id: str) -> AgentRunDetailOut:
    db.expire_all()
    run = _get_agent_run(db, agent_run_id)
    return AgentRunDetailOut.model_validate(run)


# --------------------------------------------------------------------------- LLM profiles


@llm_router.get("", response_model=LLMProfileList)
def list_llm_profiles(db: DbSession, _auth: CurrentAuth) -> LLMProfileList:
    rows = list_profiles(db)
    items = [LLMProfileOut.model_validate(profile_out(row)) for row in rows]
    return LLMProfileList(items=items, total=len(items))


@llm_router.post("", response_model=LLMProfileOut, status_code=status.HTTP_201_CREATED)
def create_llm_profile(
    payload: LLMProfileCreate,
    request: Request,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> LLMProfileOut:
    secret_box = request.app.state.secret_box
    try:
        profile = create_profile(
            db,
            secret_box=secret_box,
            name=payload.name,
            provider=payload.provider,
            model=payload.model,
            base_url=payload.base_url,
            api_key=payload.api_key,
            input_cost_per_1k=payload.input_cost_per_1k,
            output_cost_per_1k=payload.output_cost_per_1k,
            max_output_tokens=payload.max_output_tokens,
            temperature=payload.temperature,
            timeout_seconds=payload.timeout_seconds,
            priority=payload.priority,
            enabled=payload.enabled,
        )
    except LLMProfileError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    audit.record(
        auth.user.username,
        "llm_profile.created",
        subject=profile.id,
        details={
            "name": profile.name,
            "provider": profile.provider,
            "model": profile.model,
            "has_api_key": bool(profile.api_key_encrypted),
            "priority": profile.priority,
            "enabled": profile.enabled,
        },
    )
    return LLMProfileOut.model_validate(profile_out(profile))


@llm_router.get("/{profile_id}", response_model=LLMProfileOut)
def get_llm_profile(profile_id: str, db: DbSession, _auth: CurrentAuth) -> LLMProfileOut:
    try:
        profile = get_profile(db, profile_id)
    except LLMProfileNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return LLMProfileOut.model_validate(profile_out(profile))


@llm_router.patch("/{profile_id}", response_model=LLMProfileOut)
def update_llm_profile(
    profile_id: str,
    payload: LLMProfileUpdate,
    request: Request,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> LLMProfileOut:
    try:
        profile = get_profile(db, profile_id)
    except LLMProfileNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    data = payload.model_dump(exclude_unset=True)
    api_key = data.pop("api_key", None)
    clear_api_key = bool(data.pop("clear_api_key", False))
    changes = {key: value for key, value in data.items() if value is not None}
    try:
        profile = update_profile(
            db,
            profile,
            secret_box=request.app.state.secret_box,
            changes=changes,
            api_key=api_key,
            clear_api_key=clear_api_key,
        )
    except LLMProfileError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    audit.record(
        auth.user.username,
        "llm_profile.updated",
        subject=profile.id,
        details={
            "name": profile.name,
            "fields": sorted(changes),
            "api_key_rotated": bool(api_key),
            "api_key_cleared": clear_api_key,
            "enabled": profile.enabled,
        },
    )
    return LLMProfileOut.model_validate(profile_out(profile))


@llm_router.delete("/{profile_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_llm_profile(
    profile_id: str, db: DbSession, auth: CurrentAuth, audit: AuditDep
) -> Response:
    try:
        profile = get_profile(db, profile_id)
    except LLMProfileNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    details = {"name": profile.name, "provider": profile.provider, "model": profile.model}
    delete_profile(db, profile)
    audit.record(auth.user.username, "llm_profile.deleted", subject=profile_id, details=details)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- agent runs


@agent_router.get("", response_model=AgentRunList)
def list_agent_runs(
    db: DbSession,
    _auth: CurrentAuth,
    engagement_id: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> AgentRunList:
    if status_filter is not None and status_filter not in AGENT_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown agent run status '{status_filter}'",
        )
    query = select(AgentRun)
    count_query = select(func.count()).select_from(AgentRun)
    if engagement_id:
        query = query.where(AgentRun.engagement_id == engagement_id)
        count_query = count_query.where(AgentRun.engagement_id == engagement_id)
    if status_filter is not None:
        query = query.where(AgentRun.status == status_filter)
        count_query = count_query.where(AgentRun.status == status_filter)
    total = int(db.scalar(count_query) or 0)
    rows = db.scalars(
        query.order_by(AgentRun.created_at.desc(), AgentRun.id.desc()).limit(limit).offset(offset)
    ).all()
    return AgentRunList(items=[AgentRunOut.model_validate(row) for row in rows], total=total)


@agent_router.post("", response_model=AgentRunDetailOut, status_code=status.HTTP_201_CREATED)
def create_agent_run_endpoint(
    payload: AgentRunCreate,
    request: Request,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> AgentRunDetailOut:
    try:
        run = create_agent_run(
            db,
            engagement_id=payload.engagement_id,
            goal=payload.goal,
            planner_profile=payload.planner_profile,
            worker_profile=payload.worker_profile,
            reporter_profile=payload.reporter_profile,
            skills=payload.skills,
            budget=payload.budget.model_dump(exclude_none=True),
            created_by=auth.user.username,
        )
    except AgentNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except AgentConflict as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except AgentValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    run_id = run.id
    audit.record(
        auth.user.username,
        "agent_run.created",
        subject=run_id,
        details={
            "engagement_id": run.engagement_id,
            "goal": run.goal[:300],
            "planner_profile": run.planner_profile,
            "budget": run.budget,
        },
    )
    request.app.state.agents.submit(run_id)
    return _agent_detail(db, run_id)


@agent_router.get("/{agent_run_id}", response_model=AgentRunDetailOut)
def get_agent_run_endpoint(
    agent_run_id: str, db: DbSession, _auth: CurrentAuth
) -> AgentRunDetailOut:
    return _agent_detail(db, agent_run_id)


@agent_router.post("/{agent_run_id}/cancel", response_model=AgentRunDetailOut)
def cancel_agent_run_endpoint(
    agent_run_id: str,
    request: Request,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> AgentRunDetailOut:
    _get_agent_run(db, agent_run_id)
    try:
        requested = request.app.state.agents.cancel(agent_run_id)
    except AgentNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    if not requested:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Agent run has already finished"
        )
    audit.record(
        auth.user.username,
        "agent_run.cancel_requested",
        subject=agent_run_id,
        details={},
    )
    return _agent_detail(db, agent_run_id)


# --------------------------------------------------------------------------- approvals


@approvals_router.get("", response_model=AgentApprovalList)
def list_approvals(
    db: DbSession,
    _auth: CurrentAuth,
    status_filter: str | None = Query(default=None, alias="status"),
    engagement_id: str | None = Query(default=None),
    agent_run_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> AgentApprovalList:
    if status_filter is not None and status_filter not in {
        "pending",
        "approved",
        "denied",
        "expired",
    }:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown approval status '{status_filter}'",
        )
    query = select(AgentApproval)
    count_query = select(func.count()).select_from(AgentApproval)
    if status_filter is not None:
        query = query.where(AgentApproval.status == status_filter)
        count_query = count_query.where(AgentApproval.status == status_filter)
    if engagement_id:
        query = query.where(AgentApproval.engagement_id == engagement_id)
        count_query = count_query.where(AgentApproval.engagement_id == engagement_id)
    if agent_run_id:
        query = query.where(AgentApproval.agent_run_id == agent_run_id)
        count_query = count_query.where(AgentApproval.agent_run_id == agent_run_id)
    total = int(db.scalar(count_query) or 0)
    rows = db.scalars(
        query.order_by(AgentApproval.requested_at.asc(), AgentApproval.id.asc())
        .limit(limit)
        .offset(offset)
    ).all()
    return AgentApprovalList(
        items=[AgentApprovalOut.model_validate(row) for row in rows], total=total
    )


@approvals_router.get("/{approval_id}", response_model=AgentApprovalOut)
def get_approval(approval_id: str, db: DbSession, _auth: CurrentAuth) -> AgentApprovalOut:
    approval = db.get(AgentApproval, approval_id)
    if approval is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found")
    return AgentApprovalOut.model_validate(approval)


@approvals_router.post("/{approval_id}/decision", response_model=AgentApprovalOut)
def decide_approval_endpoint(
    approval_id: str,
    payload: ApprovalDecision,
    request: Request,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> AgentApprovalOut:
    try:
        approval = request.app.state.agents.decide(
            approval_id,
            payload.decision,
            actor=auth.user.username,
            note=payload.note,
        )
    except ApprovalNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ApprovalConflict as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    audit.record(
        auth.user.username,
        "approval.approved" if payload.decision == "approve" else "approval.denied",
        subject=approval.id,
        details={
            "agent_run_id": approval.agent_run_id,
            "step_id": approval.step_id,
            "decision": payload.decision,
            "note": payload.note,
        },
    )
    db.expire_all()
    refreshed = db.get(AgentApproval, approval_id)
    if refreshed is None:  # pragma: no cover - defensive
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found")
    return AgentApprovalOut.model_validate(refreshed)
