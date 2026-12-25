"""Agent runtime orchestration: planning, policy verdicts, approvals, sandboxed steps, reporting.

Flow of one agent run (all state transitions are persisted and appended to the run timeline):

``queued -> planning -> [awaiting_approval] -> running -> reporter -> terminal status``

- The planner LLM only proposes steps. Every step is validated against the sandbox catalog, its
  target is normalized by the same builders the runner uses, and the deterministic policy engine
  decides ``ALLOW`` / ``ASK`` / ``DENY``.
- ``DENY`` steps are recorded and never executed. ``ASK`` steps create pending approvals; the run
  pauses in ``awaiting_approval`` until an operator approves or denies every pending approval.
- Approved ``ASK`` steps and ``ALLOW`` steps are executed sequentially in the sandbox through the
  existing ``RunManager`` (one short internal run per step), so network isolation, egress gateway,
  evidence and findings work exactly as for recon runs.
- Budgets (tokens, cost, wall clock, tool calls, steps) are enforced before and after every LLM
  call and before every step; exhaustion fails closed with ``budget_exhausted``.
- The reporter LLM turns the collected statistics and truncated step output into a short summary.
  Target/tool output is passed as untrusted data; a deterministic fallback summary is used when
  the reporter call fails.
"""

from __future__ import annotations

import contextlib
import json
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Protocol

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from atrei.agent.prompts import build_planner_messages, build_reporter_messages
from atrei.audit import AuditService
from atrei.config import Settings
from atrei.db.models import (
    AgentApproval,
    AgentEvent,
    AgentRun,
    AgentStep,
    Engagement,
    Run,
    RunTask,
    utcnow,
)
from atrei.llm.router import LLMUnavailable, RouteResult
from atrei.llm.types import LLMRequest, LLMResponse
from atrei.policy.engine import PolicyEngine
from atrei.policy.models import Action, Verdict
from atrei.runtime import RunManager
from atrei.services.agents import (
    TERMINAL_AGENT_STATUSES,
    AgentNotFound,
    ApprovalConflict,
    ApprovalNotFound,
    empty_usage,
)
from atrei.services.engagements import policy_context_from_engagement
from atrei.services.memory import memory_prompt_text
from atrei.services.notifications import send_notifications
from atrei.services.runs import (
    RunConflict,
    RunNotFound,
    create_run,
    read_text_capped,
    task_output_paths,
)
from atrei.skills import render_skills
from atrei.tools.catalog import TOOL_SPECS, build_invocation

APPROVAL_TTL = timedelta(hours=24)
_STEP_OUTPUT_LIMIT = 1200
_MAX_SUMMARY_CHARS = 8000


class AgentRouter(Protocol):
    def complete(self, request: LLMRequest, *, profile_name: str | None = None) -> RouteResult: ...


@dataclass
class StepExecution:
    status: str  # "done" | "failed"
    run_id: str | None = None
    task_id: str | None = None
    summary: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


StepExecutor = Callable[..., StepExecution]


class PlanParseError(ValueError):
    """Raised when the planner LLM response is not a valid plan object."""


def _parse_plan(text: str, max_steps: int) -> dict[str, Any]:
    candidate = text.strip()
    if candidate.startswith("```"):
        candidate = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", candidate)
        candidate = re.sub(r"\s*```$", "", candidate)
    data: Any = None
    try:
        data = json.loads(candidate)
    except json.JSONDecodeError:
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start != -1 and end > start:
            try:
                data = json.loads(candidate[start : end + 1])
            except json.JSONDecodeError:
                data = None
    if not isinstance(data, dict):
        raise PlanParseError("response is not a JSON object")
    raw_steps = data.get("steps")
    if not isinstance(raw_steps, list):
        raise PlanParseError("'steps' must be a JSON array")
    steps: list[dict[str, Any]] = []
    for item in raw_steps[:max_steps]:
        if not isinstance(item, dict):
            steps.append({"tool": "", "target": "", "rationale": ""})
            continue
        steps.append(
            {
                "tool": str(item.get("tool") or ""),
                "target": str(item.get("target") or ""),
                "rationale": str(item.get("rationale") or ""),
            }
        )
    return {
        "summary": str(data.get("summary") or "").strip()[:500],
        "steps": steps,
        "proposed": len(raw_steps),
    }


def _fallback_summary(goal: str, steps: list[dict[str, Any]], statistics: dict[str, Any]) -> str:
    lines = [
        "Deterministic summary (reporter LLM unavailable):",
        f"- Goal: {goal.strip()[:300]}",
        (
            f"- Steps: {statistics.get('steps_total', len(steps))} planned, "
            f"{statistics.get('done', 0)} done, {statistics.get('failed', 0)} failed, "
            f"{statistics.get('denied', 0)} denied, {statistics.get('skipped', 0)} skipped."
        ),
    ]
    for step in steps:
        if step.get("status") in {"done", "failed", "denied"}:
            detail = f" ({step['error']})" if step.get("error") else ""
            lines.append(
                f"- [{step.get('status')}] {step.get('tool')} {step.get('target')}{detail}"
            )
    lines.append(
        "Findings and evidence are tracked separately; verify findings against their linked "
        "evidence before acting on them."
    )
    return "\n".join(lines)[:_MAX_SUMMARY_CHARS]


class AgentManager:
    """Owns background execution of agent runs for one application instance."""

    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session],
        audit: AuditService,
        policy_engine: PolicyEngine,
        run_manager: RunManager,
        router: Any,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.audit = audit
        self.policy_engine = policy_engine
        self.run_manager = run_manager
        self.router: AgentRouter = router
        # Test hook: replace sandbox execution with a deterministic fake.
        self.step_executor: StepExecutor = self._default_step_executor
        self._threads: dict[str, threading.Thread] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ public API

    def submit(self, agent_run_id: str) -> None:
        with self._lock:
            existing = self._threads.get(agent_run_id)
            if existing is not None and existing.is_alive():
                return
            thread = threading.Thread(
                target=self._thread_entry,
                args=(agent_run_id,),
                name=f"atrei-agent-{agent_run_id[:8]}",
                daemon=True,
            )
            self._threads[agent_run_id] = thread
            thread.start()

    def continue_run(self, agent_run_id: str) -> None:
        self.submit(agent_run_id)

    def wait(self, agent_run_id: str, timeout: float | None = None) -> bool:
        with self._lock:
            thread = self._threads.get(agent_run_id)
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for thread in self._threads.values() if thread.is_alive())

    def cancel(self, agent_run_id: str) -> bool:
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None:
                raise AgentNotFound("Agent run not found")
            if run.status in TERMINAL_AGENT_STATUSES:
                return False
            run.cancel_requested = True
            active_runs = [
                step.run_id
                for step in run.steps
                if step.status == "running" and step.run_id is not None
            ]
            session.commit()
            snapshot_status = run.status
        for internal_run_id in active_runs:
            with contextlib.suppress(Exception):
                self.run_manager.cancel(internal_run_id)
        if snapshot_status == "awaiting_approval":
            # Resume the thread so it finalizes the run as cancelled (and expires approvals).
            self.submit(agent_run_id)
        else:
            self.submit(agent_run_id)
        return True

    def decide(
        self, approval_id: str, decision: str, *, actor: str, note: str = ""
    ) -> AgentApproval:
        """Approve or deny a pending approval; resume the run when nothing is pending."""
        if decision not in {"approve", "deny"}:
            raise ValueError("decision must be 'approve' or 'deny'")
        clean_note = note.strip()[:2000]
        resume_run_id: str | None = None
        expired = False
        with self.session_factory() as session:
            approval = session.get(AgentApproval, approval_id)
            if approval is None:
                raise ApprovalNotFound("Approval not found")
            if approval.status != "pending":
                raise ApprovalConflict(f"Approval has already been {approval.status}")
            run = session.get(AgentRun, approval.agent_run_id)
            if run is None:
                raise ApprovalNotFound("Agent run not found")
            if run.status in TERMINAL_AGENT_STATUSES:
                raise ApprovalConflict("Agent run has already finished")
            if run.cancel_requested:
                raise ApprovalConflict("Agent run is being cancelled")
            now = utcnow()
            step = session.get(AgentStep, approval.step_id)
            if now > approval.expires_at:
                expired = True
                approval.status = "expired"
                approval.note = "approval expired before a decision"
                if step is not None and step.status == "awaiting_approval":
                    step.status = "skipped"
                    step.error = "approval expired before a decision"
                    step.finished_at = now
                run.events.append(
                    AgentEvent(
                        kind="approval.expired",
                        message="An approval expired before an operator decided.",
                        details={"approval_id": approval.id, "step_id": approval.step_id},
                    )
                )
                session.commit()
                remaining = int(
                    session.scalar(
                        select(func.count())
                        .select_from(AgentApproval)
                        .where(
                            AgentApproval.agent_run_id == run.id,
                            AgentApproval.status == "pending",
                        )
                    )
                    or 0
                )
                if remaining == 0 and run.status == "awaiting_approval":
                    resume_run_id = run.id
            else:
                approval.status = "approved" if decision == "approve" else "denied"
                approval.decided_at = now
                approval.decided_by = actor[:128]
                approval.note = clean_note
                if step is not None:
                    if decision == "approve":
                        step.status = "approved"
                    else:
                        step.status = "denied"
                        step.error = "Denied by operator" + (
                            f": {clean_note[:200]}" if clean_note else ""
                        )
                        step.finished_at = now
                    run.events.append(
                        AgentEvent(
                            kind="approval.approved"
                            if decision == "approve"
                            else "approval.denied",
                            message=(
                                f"Operator {actor} {approval.status} step {step.position}: "
                                f"{step.tool} -> {step.target}"
                            ),
                            details={
                                "approval_id": approval.id,
                                "step_id": step.id,
                                "actor": actor,
                                "note": clean_note,
                            },
                        )
                    )
                session.commit()
                remaining = int(
                    session.scalar(
                        select(func.count())
                        .select_from(AgentApproval)
                        .where(
                            AgentApproval.agent_run_id == run.id,
                            AgentApproval.status == "pending",
                        )
                    )
                    or 0
                )
                if remaining == 0 and run.status == "awaiting_approval":
                    resume_run_id = run.id
            approval_id_out = approval.id

        if resume_run_id is not None:
            self.submit(resume_run_id)
        if expired:
            raise ApprovalConflict("Approval has expired before a decision was made")
        with self.session_factory() as session:
            refreshed = session.get(AgentApproval, approval_id_out)
            if refreshed is None:  # pragma: no cover - defensive
                raise ApprovalNotFound("Approval not found")
            session.expunge(refreshed)
            return refreshed

    # ------------------------------------------------------------------ thread plumbing

    def _thread_entry(self, agent_run_id: str) -> None:
        try:
            self._run_flow(agent_run_id)
        except Exception as exc:  # pragma: no cover - defensive: never leave a run stuck
            with contextlib.suppress(Exception):
                self._abort(
                    agent_run_id,
                    "failed",
                    f"agent runtime error: {type(exc).__name__}: {exc}"[:500],
                    kind="run.failed",
                )
        finally:
            with self._lock:
                self._threads.pop(agent_run_id, None)

    def _run_flow(self, agent_run_id: str) -> None:
        prepared = self._prepare_run(agent_run_id)
        if prepared is None:
            return
        started_at, _budget = prepared
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None or run.status in TERMINAL_AGENT_STATUSES:
                return
            plan_missing = run.plan is None
        if plan_missing:
            outcome = self._plan_phase(agent_run_id, started_at)
            if outcome in {"stop", "paused"}:
                return
        if self._has_pending_approvals(agent_run_id):
            with self.session_factory() as session:
                run = session.get(AgentRun, agent_run_id)
                if run is not None and run.status not in TERMINAL_AGENT_STATUSES:
                    run.status = "awaiting_approval"
                    session.commit()
            return
        outcome = self._execute_phase(agent_run_id, started_at)
        if outcome == "stop":
            return
        self._report_phase(agent_run_id, started_at)

    def _has_pending_approvals(self, agent_run_id: str) -> bool:
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None:
                return False
            return any(approval.status == "pending" for approval in run.approvals) or any(
                step.status == "awaiting_approval" for step in run.steps
            )

    def _prepare_run(self, agent_run_id: str) -> tuple[datetime, dict[str, Any]] | None:
        first_start = False
        engagement_id = ""
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None or run.status in TERMINAL_AGENT_STATUSES:
                return None
            if run.cancel_requested:
                cancel = True
                started_at = None
                budget: dict[str, Any] = {}
                engagement_id = run.engagement_id
            else:
                cancel = False
                if run.started_at is None:
                    run.started_at = utcnow()
                    first_start = True
                    run.events.append(
                        AgentEvent(
                            kind="run.started",
                            message="Agent run started.",
                            details={
                                "goal": run.goal[:300],
                                "planner_profile": run.planner_profile,
                            },
                        )
                    )
                run.status = "planning" if run.plan is None else "running"
                started_at = run.started_at
                budget = dict(run.budget or {})
                engagement_id = run.engagement_id
                session.commit()
        if cancel:
            self._finalize(agent_run_id, "cancelled", None)
            return None
        if first_start:
            self.audit.record(
                "runtime",
                "agent_run.started",
                subject=agent_run_id,
                details={"engagement_id": engagement_id},
            )
        assert started_at is not None
        return started_at, budget

    # ------------------------------------------------------------------ budget helpers

    @staticmethod
    def _remaining_wall(started_at: datetime, budget: dict[str, Any]) -> float:
        limit = int(budget.get("max_wall_seconds", 600))
        deadline = started_at + timedelta(seconds=limit)
        return (deadline - utcnow()).total_seconds()

    @staticmethod
    def _budget_error(usage: dict[str, Any], budget: dict[str, Any]) -> str | None:
        tokens = int(usage.get("total_tokens", 0))
        if tokens > int(budget.get("max_tokens", 12_000)):
            return f"token budget exhausted ({tokens} > {budget.get('max_tokens')})"
        cost = float(usage.get("cost_usd", 0.0))
        if cost > float(budget.get("max_cost_usd", 1.0)) + 1e-9:
            return f"cost budget exhausted (${cost:.4f} > ${budget.get('max_cost_usd')})"
        return None

    def _record_llm_usage(
        self,
        agent_run_id: str,
        response: LLMResponse,
        profile: str,
        purpose: str,
        attempts: list[dict[str, Any]] | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]] | None:
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None:
                return None
            usage = dict(run.usage or empty_usage())
            usage["input_tokens"] = int(usage.get("input_tokens", 0)) + response.input_tokens
            usage["output_tokens"] = int(usage.get("output_tokens", 0)) + response.output_tokens
            usage["total_tokens"] = usage["input_tokens"] + usage["output_tokens"]
            usage["cost_usd"] = round(float(usage.get("cost_usd", 0.0)) + response.cost_usd, 6)
            usage["llm_calls"] = int(usage.get("llm_calls", 0)) + 1
            run.usage = usage
            run.events.append(
                AgentEvent(
                    kind="llm.called",
                    message=f"LLM call ({purpose}) via profile '{profile}' ({response.model})",
                    details={
                        "purpose": purpose,
                        "profile": profile,
                        "model": response.model,
                        "input_tokens": response.input_tokens,
                        "output_tokens": response.output_tokens,
                        "cost_usd": response.cost_usd,
                        "attempts": attempts or [],
                    },
                )
            )
            session.commit()
            return usage, dict(run.budget or {})

    def _record_llm_failure(self, agent_run_id: str, purpose: str, exc: Exception) -> None:
        attempts = getattr(exc, "attempts", [])
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None:
                return
            run.events.append(
                AgentEvent(
                    kind="llm.failed",
                    message=f"LLM call ({purpose}) failed: {str(exc)[:300]}",
                    details={"purpose": purpose, "attempts": attempts},
                )
            )
            session.commit()

    def _record_llm_crash(self, agent_run_id: str, purpose: str, exc: Exception) -> None:
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None:
                return
            run.events.append(
                AgentEvent(
                    kind="llm.failed",
                    message=f"LLM call ({purpose}) crashed: {type(exc).__name__}: {str(exc)[:200]}",
                    details={"purpose": purpose, "attempts": []},
                )
            )
            session.commit()

    # ------------------------------------------------------------------ planning phase

    def _plan_phase(self, agent_run_id: str, started_at: datetime) -> str:
        finished = False
        cancel_now = False
        engagement_obj: Engagement | None = None
        goal_text = ""
        planner_name: str | None = None
        budget: dict[str, Any] = {}
        usage: dict[str, Any] = {}
        allowed_tools: set[str] = set()
        skills_text = ""
        memory_text = ""
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None or run.status in TERMINAL_AGENT_STATUSES:
                finished = True
            elif run.cancel_requested:
                cancel_now = True
            else:
                engagement_obj = session.get(Engagement, run.engagement_id)
                goal_text = run.goal
                planner_name = run.planner_profile
                budget = dict(run.budget or {})
                usage = dict(run.usage or empty_usage())
                if engagement_obj is not None:
                    allowed_tools = {
                        str(name).strip().lower() for name in (engagement_obj.allowed_tools or [])
                    }
                    try:
                        skills_text = render_skills(list(run.skills or []))
                    except Exception:
                        skills_text = ""
                    try:
                        memory_text = memory_prompt_text(session, run.engagement_id)
                    except Exception:
                        memory_text = ""
        if finished:
            return "stop"
        if cancel_now:
            self._finalize(agent_run_id, "cancelled", None)
            return "stop"
        if engagement_obj is None:
            self._abort(
                agent_run_id,
                "failed",
                "Engagement no longer exists",
                kind="run.failed",
            )
            return "stop"

        engagement = engagement_obj
        tools = [name for name in TOOL_SPECS if name in allowed_tools]
        if not tools:
            self._abort(
                agent_run_id,
                "failed",
                "The engagement does not enable any tool from the sandbox catalog.",
                kind="plan.no_tools",
            )
            return "stop"
        if self._remaining_wall(started_at, budget) <= 0:
            self._budget_exhausted(agent_run_id, "wall-clock budget exhausted before planning")
            return "stop"
        remaining_tokens = int(budget.get("max_tokens", 12_000)) - int(usage.get("total_tokens", 0))
        if remaining_tokens <= 16:
            self._budget_exhausted(agent_run_id, "token budget exhausted before planning")
            return "stop"
        max_steps = max(1, min(int(budget.get("max_steps", 8)), 12))
        request = LLMRequest(
            messages=build_planner_messages(
                engagement=engagement,
                goal=goal_text,
                max_steps=max_steps,
                tools=tools,
                skills_text=skills_text,
                memory_text=memory_text,
            ),
            max_output_tokens=max(64, min(1024, remaining_tokens)),
            temperature=0.1,
            purpose="planner",
        )
        try:
            result: RouteResult = self.router.complete(request, profile_name=planner_name)
        except LLMUnavailable as exc:
            self._record_llm_failure(agent_run_id, "planner", exc)
            self._abort(
                agent_run_id,
                "failed",
                f"Planner LLM call failed: {str(exc)[:400]}",
                kind="run.failed",
            )
            return "stop"
        except Exception as exc:
            self._record_llm_crash(agent_run_id, "planner", exc)
            self._abort(
                agent_run_id,
                "failed",
                f"Planner LLM call failed: {type(exc).__name__}: {str(exc)[:300]}",
                kind="run.failed",
            )
            return "stop"

        response = result.response
        recorded = self._record_llm_usage(
            agent_run_id, response, result.profile, "planner", result.attempts
        )
        if recorded is None:
            return "stop"
        new_usage, budget_now = recorded
        limit_error = self._budget_error(new_usage, budget_now)
        if limit_error is not None:
            self._budget_exhausted(agent_run_id, f"Budget exceeded after planning: {limit_error}")
            return "stop"

        try:
            parsed = _parse_plan(response.text, max_steps)
        except PlanParseError as exc:
            with self.session_factory() as session:
                run = session.get(AgentRun, agent_run_id)
                if run is not None:
                    run.events.append(
                        AgentEvent(
                            kind="plan.invalid",
                            message=f"Planner returned an invalid plan: {exc}",
                            details={"raw_excerpt": response.text[:500]},
                        )
                    )
                    session.commit()
            self._abort(
                agent_run_id,
                "failed",
                f"Planner returned an invalid plan: {exc}",
                kind="run.failed",
            )
            return "stop"

        context = policy_context_from_engagement(engagement)
        now = utcnow()
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None or run.status in TERMINAL_AGENT_STATUSES:
                return "stop"
            if run.cancel_requested:
                cancel_now = True
                pending_count = 0
                step_count = 0
            else:
                cancel_now = False
                run.plan = {
                    "summary": parsed["summary"],
                    "steps": parsed["steps"],
                    "proposed": parsed["proposed"],
                    "planner_profile": result.profile,
                    "model": response.model,
                    "received_at": now.isoformat() + "Z",
                }
                seen: set[tuple[str, str]] = set()
                allowed_tool_set = set(tools)
                for index, raw in enumerate(parsed["steps"][:max_steps]):
                    tool = str(raw.get("tool") or "").strip().lower()
                    target_raw = str(raw.get("target") or "").strip()
                    rationale = str(raw.get("rationale") or "").strip()[:500]
                    spec = TOOL_SPECS.get(tool)
                    verdict: Verdict = Verdict.DENY
                    rule = "plan.invalid_step"
                    reason = ""
                    normalized = target_raw[:2048]
                    status = "denied"
                    error: str | None = None
                    approval_required = False
                    if spec is None or tool not in allowed_tool_set:
                        rule = "plan.unsupported_tool"
                        reason = (
                            f"Tool '{tool or '?'}' is not available in this engagement's "
                            "sandbox catalog."
                        )
                    else:
                        try:
                            invocation = build_invocation(
                                tool,
                                target_raw,
                                gateway_ip="127.0.0.1",
                                rate_limit_rps=engagement.rate_limit_rps,
                                allowed_ports=engagement.allowed_ports,
                            )
                        except ValueError as exc:
                            invocation = None
                            rule = "plan.invalid_target"
                            reason = f"Invalid target for {tool}: {exc}"
                        if invocation is not None:
                            normalized = invocation.target
                            key = (tool, normalized)
                            if key in seen:
                                rule = "plan.duplicate_step"
                                reason = "Duplicate of an earlier planned step."
                            else:
                                seen.add(key)
                                action = Action(
                                    tool=tool,
                                    action_class=spec.action_class,
                                    target=normalized,
                                )
                                decision = self.policy_engine.evaluate(action, context)
                                verdict = decision.verdict
                                rule = decision.rule_id
                                reason = decision.reason
                                if verdict == Verdict.ALLOW:
                                    status = "pending"
                                elif verdict == Verdict.ASK:
                                    status = "awaiting_approval"
                                    approval_required = True
                                else:
                                    status = "denied"
                                    error = decision.reason
                    step = AgentStep(
                        agent_run_id=run.id,
                        position=index,
                        tool=tool[:64],
                        target=str(normalized)[:2048],
                        action_class=spec.action_class.value if spec is not None else "unknown",
                        rationale=rationale,
                        status=status,
                        decision_verdict=verdict.value,
                        decision_rule=rule[:64],
                        decision_reason=reason[:1000],
                        approval_required=approval_required,
                        error=error,
                        summary={},
                    )
                    run.steps.append(step)
                session.flush()
                pending_count = 0
                for step in run.steps:
                    if step.approval_required and step.status == "awaiting_approval":
                        expires = now + APPROVAL_TTL
                        if engagement.valid_until is not None:
                            expires = min(expires, engagement.valid_until)
                        if expires <= now:
                            expires = now + APPROVAL_TTL
                        approval = AgentApproval(
                            agent_run_id=run.id,
                            step_id=step.id,
                            engagement_id=engagement.id,
                            status="pending",
                            action={
                                "tool": step.tool,
                                "target": step.target,
                                "action_class": step.action_class,
                                "step_position": step.position,
                            },
                            rationale=step.rationale,
                            requested_at=now,
                            expires_at=expires,
                            note="",
                        )
                        run.approvals.append(approval)
                        pending_count += 1
                        run.events.append(
                            AgentEvent(
                                kind="approval.requested",
                                message=(
                                    f"Approval requested for step {step.position}: "
                                    f"{step.tool} -> {step.target}"
                                ),
                                details={
                                    "step_id": step.id,
                                    "rule": step.decision_rule,
                                    "reason": step.decision_reason,
                                },
                            )
                        )
                    elif step.status == "denied":
                        run.events.append(
                            AgentEvent(
                                kind="step.denied",
                                message=(
                                    f"Step {step.position} denied: {step.tool} -> {step.target} "
                                    f"({step.decision_rule})"
                                ),
                                details={
                                    "step_id": step.id,
                                    "rule": step.decision_rule,
                                    "reason": step.decision_reason,
                                },
                            )
                        )
                    else:
                        run.events.append(
                            AgentEvent(
                                kind="step.planned",
                                message=(
                                    f"Step {step.position} planned: {step.tool} -> {step.target}"
                                ),
                                details={"step_id": step.id, "rule": step.decision_rule},
                            )
                        )
                usage_now = dict(run.usage or empty_usage())
                usage_now["steps_total"] = len(run.steps)
                run.usage = usage_now
                run.events.append(
                    AgentEvent(
                        kind="plan.created",
                        message=(
                            f"Planner proposed {len(run.steps)} step(s): "
                            f"{parsed['summary'][:200] or 'no summary'}"
                        ),
                        details={
                            "steps": len(run.steps),
                            "profile": result.profile,
                            "pending_approvals": pending_count,
                            "denied": sum(1 for s in run.steps if s.status == "denied"),
                        },
                    )
                )
                step_count = len(run.steps)
                run.status = "awaiting_approval" if pending_count else "running"
                session.commit()
        if cancel_now:
            self._finalize(agent_run_id, "cancelled", None)
            return "stop"
        if step_count == 0:
            self._abort(
                agent_run_id,
                "failed",
                "The planner did not propose any steps for this engagement.",
                kind="plan.empty",
            )
            return "stop"
        if pending_count > 0:
            self._notify(
                "approval.requested",
                {
                    "agent_run_id": agent_run_id,
                    "engagement_id": engagement.id,
                    "goal": goal_text[:200],
                    "pending_approvals": pending_count,
                },
            )
            return "paused"
        return "continue"

    # ------------------------------------------------------------------ execution phase

    def _execute_phase(self, agent_run_id: str, started_at: datetime) -> str:
        while True:
            budget: dict[str, Any] = {}
            usage: dict[str, Any] = {}
            step_id: str | None = None
            with self.session_factory() as session:
                run = session.get(AgentRun, agent_run_id)
                if run is None or run.status in TERMINAL_AGENT_STATUSES:
                    return "stop"
                if run.cancel_requested:
                    cancel_now = True
                    step_id = None
                else:
                    cancel_now = False
                    if any(approval.status == "pending" for approval in run.approvals):
                        if run.status != "awaiting_approval":
                            run.status = "awaiting_approval"
                            session.commit()
                        return "paused"
                    next_step = next(
                        (step for step in run.steps if step.status in {"pending", "approved"}),
                        None,
                    )
                    step_id = next_step.id if next_step is not None else None
                    budget = dict(run.budget or {})
                    usage = dict(run.usage or empty_usage())
            if cancel_now:
                self._finalize(agent_run_id, "cancelled", None)
                return "stop"
            if step_id is None:
                return "continue"
            remaining_wall = self._remaining_wall(started_at, budget)
            if remaining_wall <= 0:
                self._budget_exhausted(
                    agent_run_id, "wall-clock budget exhausted before the next step"
                )
                return "stop"
            if int(usage.get("tool_calls", 0)) >= int(budget.get("max_tool_calls", 8)):
                self._budget_exhausted(
                    agent_run_id,
                    (
                        f"tool-call budget exhausted ({usage.get('tool_calls')} of "
                        f"{budget.get('max_tool_calls')} steps executed)"
                    ),
                )
                return "stop"

            with self.session_factory() as session:
                run = session.get(AgentRun, agent_run_id)
                step = session.get(AgentStep, step_id)
                if run is None or step is None:
                    return "stop"
                if run.cancel_requested:
                    session.rollback()
                    continue
                run.status = "running"
                step.status = "running"
                step.started_at = utcnow()
                approved = bool(step.approval_required)
                run.events.append(
                    AgentEvent(
                        kind="step.started",
                        message=(
                            f"Step {step.position} started: {step.tool} -> {step.target}"
                            + (" (operator-approved)" if approved else "")
                        ),
                        details={
                            "step_id": step.id,
                            "approved": approved,
                            "rule": step.decision_rule,
                        },
                    )
                )
                session.commit()
                tool, target = step.tool, step.target
                engagement_id = run.engagement_id
                actor = run.created_by or "agent"

            try:
                execution = self.step_executor(
                    agent_run_id=agent_run_id,
                    engagement_id=engagement_id,
                    step_id=step_id,
                    tool=tool,
                    target=target,
                    approved=approved,
                    actor=actor,
                    wall_timeout=remaining_wall,
                )
            except Exception as exc:  # pragma: no cover - defensive
                execution = StepExecution(
                    status="failed", error=f"step executor error: {type(exc).__name__}: {exc}"[:400]
                )

            with self.session_factory() as session:
                run = session.get(AgentRun, agent_run_id)
                step = session.get(AgentStep, step_id)
                if run is None or step is None:
                    return "stop"
                now = utcnow()
                step.status = "done" if execution.status == "done" else "failed"
                step.run_id = execution.run_id
                step.task_id = execution.task_id
                step.summary = dict(execution.summary or {})
                step.error = execution.error if step.status == "failed" else None
                step.finished_at = now
                usage_now = dict(run.usage or empty_usage())
                usage_now["tool_calls"] = int(usage_now.get("tool_calls", 0)) + 1
                usage_now["steps_executed"] = int(usage_now.get("steps_executed", 0)) + (
                    1 if step.status == "done" else 0
                )
                usage_now["steps_failed"] = int(usage_now.get("steps_failed", 0)) + (
                    1 if step.status == "failed" else 0
                )
                run.usage = usage_now
                finished_details = {
                    "step_id": step.id,
                    "status": step.status,
                    "run_id": execution.run_id,
                    "exit_code": step.summary.get("exit_code"),
                    "findings_new": step.summary.get("findings_new"),
                    "evidence_count": step.summary.get("evidence_count"),
                }
                if step.status == "done":
                    run.events.append(
                        AgentEvent(
                            kind="step.finished",
                            message=f"Step {step.position} finished: {step.tool} -> {step.target}",
                            details=finished_details,
                        )
                    )
                else:
                    run.events.append(
                        AgentEvent(
                            kind="step.failed",
                            message=(
                                f"Step {step.position} failed: {step.error or 'unknown error'}"
                            ),
                            details=finished_details,
                        )
                    )
                session.commit()

    # ------------------------------------------------------------------ reporting + finalization

    def _report_phase(self, agent_run_id: str, started_at: datetime) -> None:
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None or run.status in TERMINAL_AGENT_STATUSES:
                return
            if run.cancel_requested:
                cancel_now = True
                snapshot: dict[str, Any] = {}
            else:
                cancel_now = False
                engagement = session.get(Engagement, run.engagement_id)
                if engagement is None:
                    snapshot = {}
                else:
                    steps_payload: list[dict[str, Any]] = []
                    for step in run.steps:
                        output_text = ""
                        if step.status == "done" and step.run_id and step.task_id:
                            paths = task_output_paths(
                                self.settings.runs_dir, step.run_id, step.task_id
                            )
                            if paths is not None:
                                output_text = read_text_capped(paths[0], _STEP_OUTPUT_LIMIT)
                        steps_payload.append(
                            {
                                "position": step.position,
                                "tool": step.tool,
                                "target": step.target,
                                "decision_verdict": step.decision_verdict,
                                "status": step.status,
                                "error": step.error,
                                "output": output_text,
                            }
                        )
                    statistics = {
                        "steps_total": len(run.steps),
                        "done": sum(1 for step in run.steps if step.status == "done"),
                        "failed": sum(1 for step in run.steps if step.status == "failed"),
                        "denied": sum(1 for step in run.steps if step.status == "denied"),
                        "skipped": sum(1 for step in run.steps if step.status == "skipped"),
                        "findings_new": sum(
                            int((step.summary or {}).get("findings_new") or 0) for step in run.steps
                        ),
                        "evidence_count": sum(
                            int((step.summary or {}).get("evidence_count") or 0)
                            for step in run.steps
                        ),
                    }
                    snapshot = {
                        "engagement": engagement,
                        "goal": run.goal,
                        "steps": steps_payload,
                        "statistics": statistics,
                        "budget": dict(run.budget or {}),
                        "usage": dict(run.usage or empty_usage()),
                        "reporter": run.reporter_profile or run.planner_profile,
                    }
        if cancel_now:
            self._finalize(agent_run_id, "cancelled", None)
            return
        if not snapshot:
            self._abort(agent_run_id, "failed", "Engagement no longer exists", kind="run.failed")
            return

        budget = snapshot["budget"]
        usage = snapshot["usage"]
        statistics = snapshot["statistics"]
        steps_payload = snapshot["steps"]
        if self._remaining_wall(started_at, budget) <= 0:
            self._budget_exhausted(agent_run_id, "wall-clock budget exhausted before reporting")
            return
        remaining_tokens = int(budget.get("max_tokens", 12_000)) - int(usage.get("total_tokens", 0))
        reporter_profile = "fallback"
        reporter_model = "deterministic"
        if remaining_tokens <= 16:
            self._budget_exhausted(agent_run_id, "token budget exhausted before reporting")
            return
        request = LLMRequest(
            messages=build_reporter_messages(
                engagement=snapshot["engagement"],
                goal=str(snapshot["goal"]),
                steps=steps_payload,
                statistics=statistics,
            ),
            max_output_tokens=max(64, min(512, remaining_tokens)),
            temperature=0.2,
            purpose="reporter",
        )
        try:
            result = self.router.complete(request, profile_name=snapshot["reporter"])
            reporter_profile = result.profile
            reporter_model = result.response.model
            summary_text = (result.response.text or "").strip()[:_MAX_SUMMARY_CHARS]
            self._record_llm_usage(
                agent_run_id, result.response, result.profile, "reporter", result.attempts
            )
        except LLMUnavailable as exc:
            self._record_llm_failure(agent_run_id, "reporter", exc)
            summary_text = ""
        except Exception as exc:
            self._record_llm_crash(agent_run_id, "reporter", exc)
            summary_text = ""
        if not summary_text:
            summary_text = _fallback_summary(str(snapshot["goal"]), steps_payload, statistics)
            reporter_profile = "fallback"
            reporter_model = "deterministic"

        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None or run.status in TERMINAL_AGENT_STATUSES:
                return
            run.result = {
                "summary": summary_text,
                "reporter_profile": reporter_profile,
                "reporter_model": reporter_model,
                "statistics": statistics,
                "generated_at": utcnow().isoformat() + "Z",
            }
            session.commit()
            usage_now = dict(run.usage or empty_usage())
            budget_now = dict(run.budget or {})

        limit_error = self._budget_error(usage_now, budget_now)
        if limit_error is not None:
            self._budget_exhausted(agent_run_id, f"Budget exceeded after reporting: {limit_error}")
            return
        failed_count = int(statistics.get("failed", 0))
        if failed_count:
            self._finalize(
                agent_run_id,
                "failed",
                f"{failed_count} step(s) failed; inspect the step errors for details",
            )
        else:
            self._finalize(agent_run_id, "succeeded", None)

    def _abort(self, agent_run_id: str, status: str, message: str, *, kind: str) -> None:
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None or run.status in TERMINAL_AGENT_STATUSES:
                return
            run.events.append(AgentEvent(kind=kind, message=message[:1000], details={}))
            session.commit()
        self._finalize(agent_run_id, status, message)

    def _budget_exhausted(self, agent_run_id: str, message: str) -> None:
        self._abort(agent_run_id, "budget_exhausted", message, kind="budget.exhausted")

    def _finalize(self, agent_run_id: str, status: str, error: str | None) -> None:
        now = utcnow()
        details: dict[str, Any] = {}
        with self.session_factory() as session:
            run = session.get(AgentRun, agent_run_id)
            if run is None or run.status in TERMINAL_AGENT_STATUSES:
                return
            for approval in run.approvals:
                if approval.status == "pending":
                    approval.status = "expired"
                    approval.note = f"run ended with status '{status}' before a decision"
            for step in run.steps:
                if step.status == "awaiting_approval":
                    step.status = "skipped"
                    step.error = (
                        step.error or f"approval not granted before the run ended ({status})"
                    )
                    step.finished_at = now
                elif step.status in {"pending", "approved"}:
                    step.status = "skipped"
                    step.error = step.error or f"not executed ({status})"
                    step.finished_at = now
                elif step.status == "running":
                    step.status = "failed"
                    step.error = step.error or f"step interrupted ({status})"
                    step.finished_at = now
            usage = dict(run.usage or empty_usage())
            usage["steps_total"] = len(run.steps)
            usage["steps_executed"] = sum(1 for step in run.steps if step.status == "done")
            usage["steps_failed"] = sum(1 for step in run.steps if step.status == "failed")
            usage["steps_denied"] = sum(1 for step in run.steps if step.status == "denied")
            usage["steps_skipped"] = sum(1 for step in run.steps if step.status == "skipped")
            started = run.started_at or run.created_at
            if started is not None:
                usage["elapsed_ms"] = max(0, int((now - started).total_seconds() * 1000))
            run.usage = usage
            run.status = status
            run.error = error[:1000] if error else None
            run.finished_at = now
            run.events.append(
                AgentEvent(
                    kind="run.finished",
                    message=(
                        f"Agent run finished with status '{status}'"
                        + (f": {error}" if error else "")
                    ),
                    details={
                        "status": status,
                        "steps_done": usage["steps_executed"],
                        "steps_failed": usage["steps_failed"],
                        "steps_denied": usage["steps_denied"],
                        "steps_skipped": usage["steps_skipped"],
                        "total_tokens": usage["total_tokens"],
                        "cost_usd": usage["cost_usd"],
                        "tool_calls": usage["tool_calls"],
                    },
                )
            )
            session.commit()
            details = {
                "status": status,
                "error": error,
                "steps_total": usage["steps_total"],
                "steps_done": usage["steps_executed"],
                "steps_failed": usage["steps_failed"],
                "steps_denied": usage["steps_denied"],
                "steps_skipped": usage["steps_skipped"],
                "total_tokens": usage["total_tokens"],
                "cost_usd": usage["cost_usd"],
                "tool_calls": usage["tool_calls"],
            }
        with contextlib.suppress(Exception):
            self.audit.record(
                "runtime", "agent_run.finished", subject=agent_run_id, details=details
            )
        self._notify(
            "agent_run.finished",
            {
                "agent_run_id": agent_run_id,
                "status": status,
                "error": error[:200] if error else None,
                "steps_total": details.get("steps_total", 0),
                "steps_done": details.get("steps_done", 0),
                "steps_failed": details.get("steps_failed", 0),
                "steps_denied": details.get("steps_denied", 0),
                "total_tokens": details.get("total_tokens", 0),
                "cost_usd": details.get("cost_usd", 0.0),
                "tool_calls": details.get("tool_calls", 0),
            },
        )

    def _notify(self, event: str, payload: dict[str, Any]) -> None:
        with contextlib.suppress(Exception):
            send_notifications(self.session_factory, event, payload)

    # ------------------------------------------------------------------ default step executor

    def _default_step_executor(
        self,
        *,
        agent_run_id: str,
        engagement_id: str,
        step_id: str,
        tool: str,
        target: str,
        approved: bool,
        actor: str,
        wall_timeout: float,
    ) -> StepExecution:
        del step_id
        try:
            with self.session_factory() as session:
                run = create_run(
                    session,
                    engagement_id=engagement_id,
                    tools=[tool],
                    targets=[target],
                    created_by=f"agent:{agent_run_id[:8]}",
                    policy_engine=self.policy_engine,
                    max_tasks=1,
                    allow_ask=approved,
                    approved=approved,
                )
                internal_id = run.id
                task_id = run.tasks[0].id
        except (RunConflict, RunNotFound, ValueError) as exc:
            return StepExecution(status="failed", error=f"could not schedule step: {exc}"[:400])
        self.run_manager.submit(internal_id)
        wait_seconds = max(10.0, wall_timeout)
        finished = self.run_manager.wait(internal_id, timeout=wait_seconds)
        if not finished:
            with contextlib.suppress(Exception):
                self.run_manager.cancel(internal_id)
            return StepExecution(
                status="failed",
                run_id=internal_id,
                task_id=task_id,
                error="step exceeded the remaining wall-clock budget",
            )
        with self.session_factory() as session:
            run_row = session.get(Run, internal_id)
            task_row = session.get(RunTask, task_id)
            if run_row is None or task_row is None:
                return StepExecution(
                    status="failed",
                    run_id=internal_id,
                    task_id=task_id,
                    error="internal run vanished",
                )
            run_summary = dict(run_row.summary or {})
            summary = dict(task_row.summary or {})
            summary["findings_new"] = int(run_summary.get("findings_new") or 0)
            summary["evidence_count"] = int(run_summary.get("evidence_count") or 0)
            summary["run_status"] = run_row.status
            summary["egress_allowed"] = int(run_summary.get("egress_allowed") or 0)
            summary["egress_denied"] = int(run_summary.get("egress_denied") or 0)
            done = run_row.status == "succeeded" and task_row.status == "done"
            error = None if done else (task_row.error or run_row.error or "step failed")
            return StepExecution(
                status="done" if done else "failed",
                run_id=internal_id,
                task_id=task_id,
                summary=summary,
                error=error,
            )

    # Small helper used by tests to inspect threads.
    def _is_thread_alive(self, agent_run_id: str) -> bool:
        with self._lock:
            thread = self._threads.get(agent_run_id)
            return bool(thread is not None and thread.is_alive())
