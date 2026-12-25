"""Agent run service helpers: budgets, status constants and validated run creation."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from atrei.db.models import AgentRun, Engagement, LLMProfile, new_uuid, utcnow
from atrei.skills import SkillError, validate_skill_names

AGENT_STATUSES: tuple[str, ...] = (
    "queued",
    "planning",
    "awaiting_approval",
    "running",
    "succeeded",
    "failed",
    "cancelled",
    "budget_exhausted",
)
ACTIVE_AGENT_STATUSES: frozenset[str] = frozenset(
    {"queued", "planning", "awaiting_approval", "running"}
)
TERMINAL_AGENT_STATUSES: frozenset[str] = frozenset(
    {"succeeded", "failed", "cancelled", "budget_exhausted"}
)
STEP_STATUSES: tuple[str, ...] = (
    "pending",
    "awaiting_approval",
    "approved",
    "denied",
    "running",
    "done",
    "failed",
    "skipped",
)
APPROVAL_STATUSES: tuple[str, ...] = ("pending", "approved", "denied", "expired")

DEFAULT_BUDGET: dict[str, Any] = {
    "max_tokens": 12_000,
    "max_cost_usd": 1.0,
    "max_wall_seconds": 600,
    "max_tool_calls": 8,
    "max_steps": 8,
}
BUDGET_LIMITS: dict[str, tuple[int | float, int | float]] = {
    "max_tokens": (100, 1_000_000),
    "max_cost_usd": (0.0, 1000.0),
    "max_wall_seconds": (5, 7200),
    "max_tool_calls": (1, 50),
    "max_steps": (1, 20),
}


class AgentNotFound(LookupError):
    """Raised when an agent run, engagement or approval does not exist."""


class AgentConflict(RuntimeError):
    """Raised when an engagement/run/approval state does not allow the operation."""


class AgentValidationError(ValueError):
    """Raised for invalid agent run input."""


class ApprovalNotFound(LookupError):
    """Raised when an approval does not exist."""


class ApprovalConflict(RuntimeError):
    """Raised when an approval was already decided, expired, or its run has ended."""


def empty_usage() -> dict[str, Any]:
    return {
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
        "cost_usd": 0.0,
        "llm_calls": 0,
        "tool_calls": 0,
        "steps_total": 0,
        "steps_executed": 0,
        "steps_failed": 0,
        "steps_denied": 0,
        "elapsed_ms": 0,
    }


def merge_budget(data: dict[str, Any] | None) -> dict[str, Any]:
    """Merge user-supplied budget limits with safe defaults, validating each value."""
    budget = dict(DEFAULT_BUDGET)
    for key, value in (data or {}).items():
        if key not in BUDGET_LIMITS:
            raise AgentValidationError(
                f"unknown budget field '{key}' (allowed: {', '.join(BUDGET_LIMITS)})"
            )
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise AgentValidationError(f"budget.{key} must be a number")
        low, high = BUDGET_LIMITS[key]
        if not (low <= value <= high):
            raise AgentValidationError(f"budget.{key} must be between {low} and {high}")
        if key == "max_cost_usd":
            budget[key] = round(float(value), 4)
        else:
            if int(value) != value:
                raise AgentValidationError(f"budget.{key} must be an integer")
            budget[key] = int(value)
    return budget


def _enabled_profiles(db: Session) -> list[LLMProfile]:
    return list(
        db.scalars(
            select(LLMProfile)
            .where(LLMProfile.enabled.is_(True))
            .order_by(LLMProfile.priority.asc(), LLMProfile.name.asc())
        ).all()
    )


def _resolve_profile(db: Session, name: str, *, enabled: list[LLMProfile], label: str) -> str:
    profile = db.scalar(select(LLMProfile).where(LLMProfile.name == name))
    if profile is None:
        raise AgentValidationError(f"{label} profile '{name}' does not exist")
    if not profile.enabled:
        raise AgentValidationError(f"{label} profile '{name}' is disabled")
    return profile.name


def create_agent_run(
    db: Session,
    *,
    engagement_id: str,
    goal: str,
    planner_profile: str | None = None,
    worker_profile: str | None = None,
    reporter_profile: str | None = None,
    skills: list[str] | None = None,
    budget: dict[str, Any] | None = None,
    created_by: str = "",
) -> AgentRun:
    engagement = db.get(Engagement, engagement_id)
    if engagement is None:
        raise AgentNotFound("Engagement not found")
    if engagement.status != "active":
        raise AgentConflict(
            "engagement must be active to start an agent run "
            f"(current status: '{engagement.status}')"
        )
    clean_goal = goal.strip()
    if not clean_goal:
        raise AgentValidationError("goal must not be empty")
    if len(clean_goal) > 2000:
        raise AgentValidationError("goal is too long (maximum 2000 characters)")
    try:
        selected_skills = validate_skill_names(skills or [])
    except SkillError as exc:
        raise AgentValidationError(str(exc)) from exc
    merged_budget = merge_budget(budget)
    enabled = _enabled_profiles(db)
    if not enabled:
        raise AgentValidationError(
            "No enabled LLM profile is configured. Add one via /api/v1/llm/profiles "
            "(the 'mock' provider works offline)."
        )
    if planner_profile:
        planner = _resolve_profile(db, planner_profile, enabled=enabled, label="planner")
    else:
        planner = enabled[0].name
    worker = (
        _resolve_profile(db, worker_profile, enabled=enabled, label="worker")
        if worker_profile
        else planner
    )
    if reporter_profile:
        reporter = _resolve_profile(db, reporter_profile, enabled=enabled, label="reporter")
    else:
        reporter = planner

    run = AgentRun(
        id=new_uuid(),
        engagement_id=engagement.id,
        goal=clean_goal,
        status="queued",
        planner_profile=planner,
        worker_profile=worker,
        reporter_profile=reporter,
        skills=selected_skills,
        budget=merged_budget,
        usage=empty_usage(),
        cancel_requested=False,
        created_by=created_by[:128],
        created_at=utcnow(),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run
