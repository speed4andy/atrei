"""Agent runtime tests (no Docker, no network): planning, policy, approvals, budgets, cancel."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload, sessionmaker

from atrei.agent.manager import AgentManager, PlanParseError, StepExecution, _parse_plan
from atrei.audit import AuditService
from atrei.config import Settings
from atrei.db.models import AgentEvent, AgentRun, AgentStep, AuditLog, LLMProfile
from atrei.llm.crypto import SecretBox
from atrei.llm.router import RouteResult
from atrei.llm.types import LLMRequest, LLMResponse
from atrei.policy.engine import PolicyEngine
from atrei.runtime import RunManager
from atrei.services.agents import (
    AgentConflict,
    AgentNotFound,
    ApprovalConflict,
    ApprovalNotFound,
    create_agent_run,
    empty_usage,
    merge_budget,
)
from tests.factories import engagement_row


class ScriptedRouter:
    """Deterministic stand-in for LLMRouter recording every call."""

    def __init__(
        self,
        *,
        planner_text: str = '{"summary": "plan", "steps": []}',
        reporter_text: str = "Reporter summary.",
        fail_planner: bool = False,
        fail_reporter: bool = False,
        planner_tokens: tuple[int, int, float] = (100, 50, 0.01),
        reporter_tokens: tuple[int, int, float] = (80, 40, 0.005),
    ) -> None:
        self.planner_text = planner_text
        self.reporter_text = reporter_text
        self.fail_planner = fail_planner
        self.fail_reporter = fail_reporter
        self.planner_tokens = planner_tokens
        self.reporter_tokens = reporter_tokens
        self.calls: list[tuple[str, str | None]] = []

    def complete(self, request: LLMRequest, *, profile_name: str | None = None) -> RouteResult:
        self.calls.append((request.purpose, profile_name))
        from atrei.llm.router import LLMUnavailable

        if request.purpose == "planner":
            if self.fail_planner:
                raise LLMUnavailable(
                    "All LLM profiles failed (mock: down)",
                    attempts=[{"profile": "mock", "ok": False, "error": "down"}],
                )
            text = self.planner_text
            tokens = self.planner_tokens
        else:
            if self.fail_reporter:
                raise LLMUnavailable(
                    "All LLM profiles failed (mock: down)",
                    attempts=[{"profile": "mock", "ok": False, "error": "down"}],
                )
            text = self.reporter_text
            tokens = self.reporter_tokens
        profile = profile_name or "mock"
        response = LLMResponse(
            text=text,
            provider="mock",
            model="mock-model",
            input_tokens=tokens[0],
            output_tokens=tokens[1],
            cost_usd=tokens[2],
            profile=profile,
        )
        return RouteResult(
            response=response,
            profile=profile,
            attempts=[{"profile": profile, "ok": True}],
        )


class FakeExecutor:
    def __init__(self, *, fail_tools: set[str] | None = None) -> None:
        self.fail_tools = fail_tools or set()
        self.calls: list[dict[str, Any]] = []

    def __call__(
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
        self.calls.append(
            {
                "agent_run_id": agent_run_id,
                "engagement_id": engagement_id,
                "step_id": step_id,
                "tool": tool,
                "target": target,
                "approved": approved,
                "actor": actor,
                "wall_timeout": wall_timeout,
            }
        )
        if tool in self.fail_tools:
            return StepExecution(
                status="failed",
                run_id=f"run-{tool}",
                task_id=f"task-{tool}",
                summary={"exit_code": 1, "findings_new": 0, "evidence_count": 0},
                error=f"{tool} failed",
            )
        return StepExecution(
            status="done",
            run_id=f"run-{tool}",
            task_id=f"task-{tool}",
            summary={
                "exit_code": 0,
                "findings_new": 2,
                "evidence_count": 1,
                "result": {"status_code": 200},
            },
        )


def _plan(*steps: tuple[str, str], summary: str = "Test plan") -> str:
    return json.dumps(
        {
            "summary": summary,
            "steps": [
                {"tool": tool, "target": target, "rationale": f"because {tool}"}
                for tool, target in steps
            ],
        }
    )


@pytest.fixture
def agent_env(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> tuple[Settings, sessionmaker[Session], AuditService, PolicyEngine, RunManager]:
    settings, factory = db_env
    audit = AuditService(factory)
    policy = PolicyEngine()
    run_manager = RunManager(settings, factory, audit, policy_engine=policy)
    return settings, factory, audit, policy, run_manager


def _make_manager(
    env: tuple[Settings, sessionmaker[Session], AuditService, PolicyEngine, RunManager],
    router: ScriptedRouter,
    executor: FakeExecutor | None = None,
) -> AgentManager:
    settings, factory, audit, policy, run_manager = env
    manager = AgentManager(settings, factory, audit, policy, run_manager, router)
    if executor is not None:
        manager.step_executor = executor
    return manager


def _create_run(
    factory: sessionmaker[Session],
    engagement_id: str,
    *,
    goal: str = "Map the web surface of the engagement",
    planner: str = "mock",
    budget: dict[str, Any] | None = None,
) -> str:
    with factory() as db:
        if db.scalar(select(LLMProfile).where(LLMProfile.name == planner)) is None:
            db.add(LLMProfile(name=planner, provider="mock", model="mock-1"))
            db.commit()
        run = create_agent_run(
            db,
            engagement_id=engagement_id,
            goal=goal,
            planner_profile=planner,
            reporter_profile=planner,
            budget=budget,
            created_by="operator",
        )
        return run.id


def _reload(factory: sessionmaker[Session], run_id: str) -> AgentRun:
    with factory() as db:
        run = db.scalar(
            select(AgentRun)
            .where(AgentRun.id == run_id)
            .options(
                selectinload(AgentRun.steps),
                selectinload(AgentRun.approvals),
                selectinload(AgentRun.events),
            )
        )
        assert run is not None
        db.expunge_all()
        return run


def _events(run: AgentRun) -> list[str]:
    return [event.kind for event in run.events]


# --------------------------------------------------------------------------- plan parsing / budget


def test_parse_plan_variants() -> None:
    parsed = _parse_plan(
        '```json\n{"summary": " s ", "steps": [{"tool": "curl", "target": "x"}]}\n```', 5
    )
    assert parsed["summary"] == "s" and parsed["proposed"] == 1
    assert parsed["steps"][0]["rationale"] == ""
    embedded = _parse_plan(
        'Here you go: {"steps": [{"tool":"curl","target":"x"}, "bad"]} thanks', 5
    )
    assert len(embedded["steps"]) == 2 and embedded["steps"][1]["tool"] == ""
    truncated = _parse_plan(
        json.dumps({"steps": [{"tool": "curl", "target": str(i)} for i in range(5)]}), 2
    )
    assert len(truncated["steps"]) == 2 and truncated["proposed"] == 5
    for bad in ("not json", "[]", '{"steps": "nope"}', '{"summary": "x"}'):
        with pytest.raises(PlanParseError):
            _parse_plan(bad, 5)


def test_merge_budget_defaults_and_validation() -> None:
    assert merge_budget(None) == {
        "max_tokens": 12_000,
        "max_cost_usd": 1.0,
        "max_wall_seconds": 600,
        "max_tool_calls": 8,
        "max_steps": 8,
    }
    merged = merge_budget({"max_steps": 3, "max_cost_usd": 0.25, "max_tokens": None})
    assert (
        merged["max_steps"] == 3
        and merged["max_cost_usd"] == 0.25
        and merged["max_tokens"] == 12_000
    )
    for bad in (
        {"unknown": 1},
        {"max_steps": 0},
        {"max_steps": 21},
        {"max_steps": 1.5},
        {"max_steps": "3"},
        {"max_steps": True},
        {"max_cost_usd": 5000},
        {"max_tokens": 50},
        {"max_tool_calls": 0},
        {"max_wall_seconds": 1},
    ):
        with pytest.raises(ValueError):
            merge_budget(bad)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- happy path


def test_agent_run_plans_denies_bad_steps_executes_allowed_and_reports(
    agent_env: tuple[Settings, sessionmaker[Session], AuditService, PolicyEngine, RunManager],
) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl", "httpx", "nmap"])
        engagement_id = engagement.id
    router = ScriptedRouter(
        planner_text=_plan(
            ("curl", "http://example.com/"),
            ("httpx", "example.com"),
            ("sqlmap", "example.com"),
            ("curl", "http://evil.test/"),
            ("curl", "http://169.254.169.254/latest/"),
            ("nmap", "10.20.0.5"),
        ),
        reporter_text="Executed curl and httpx in scope.",
    )
    executor = FakeExecutor()
    manager = _make_manager(agent_env, router, executor)
    run_id = _create_run(factory, engagement_id)
    manager.submit(run_id)
    assert manager.wait(run_id, timeout=10) is True

    run = _reload(factory, run_id)
    assert run.status == "succeeded" and run.error is None
    assert run.started_at is not None and run.finished_at is not None
    assert run.plan is not None and run.plan["summary"] == "Test plan"
    assert run.plan["proposed"] == 6 and len(run.plan["steps"]) == 6
    assert len(run.steps) == 6

    by_pos = {step.position: step for step in run.steps}
    # curl and httpx are ALLOW (active checks allowed) and executed.
    assert by_pos[0].tool == "curl" and by_pos[0].target == "http://example.com/"
    assert by_pos[0].status == "done" and by_pos[0].decision_verdict == "allow"
    assert by_pos[0].decision_rule == "action.read_only"
    assert by_pos[0].run_id == "run-curl" and by_pos[0].summary["result"] == {"status_code": 200}
    assert by_pos[1].tool == "httpx" and by_pos[1].target == "http://example.com/"
    assert by_pos[1].status == "done"
    assert by_pos[5].tool == "nmap" and by_pos[5].target == "10.20.0.5"
    assert by_pos[5].status == "done" and by_pos[5].decision_rule == "action.active_check"

    # Invalid / out-of-scope / metadata steps are recorded as denied and never executed.
    assert by_pos[2].status == "denied" and by_pos[2].decision_rule == "plan.unsupported_tool"
    assert by_pos[3].status == "denied" and by_pos[3].decision_rule == "scope.out_of_scope"
    assert by_pos[4].status == "denied" and by_pos[4].decision_verdict == "deny"
    assert (by_pos[3].error and "not in scope" in by_pos[3].error.lower()) or by_pos[3].error
    assert [call["tool"] for call in executor.calls] == ["curl", "httpx", "nmap"]
    assert all(call["approved"] is False for call in executor.calls)
    assert all(call["actor"] == "operator" for call in executor.calls)
    assert all(call["wall_timeout"] > 0 for call in executor.calls)
    assert all(call["step_id"] in {step.id for step in run.steps} for call in executor.calls)

    # Usage, result and timeline.
    usage = run.usage
    assert usage["llm_calls"] == 2
    assert usage["tool_calls"] == 3
    assert usage["total_tokens"] == 150 + 120
    assert usage["input_tokens"] == 180 and usage["output_tokens"] == 90
    assert usage["cost_usd"] == pytest.approx(0.015)
    assert usage["steps_total"] == 6 and usage["steps_executed"] == 3
    assert usage["steps_failed"] == 0 and usage["steps_denied"] == 3
    assert run.approvals == []
    assert run.result is not None
    assert run.result["summary"] == "Executed curl and httpx in scope."
    assert run.result["reporter_profile"] == "mock"
    assert run.result["statistics"] == {
        "steps_total": 6,
        "done": 3,
        "failed": 0,
        "denied": 3,
        "skipped": 0,
        "findings_new": 6,
        "evidence_count": 3,
    }
    kinds = _events(run)
    assert kinds[0] == "run.started" and kinds[1] == "llm.called"
    assert kinds.count("step.planned") == 3 and kinds.count("step.denied") == 3
    assert kinds.count("step.started") == 3 and kinds.count("step.finished") == 3
    assert kinds.count("llm.called") == 2 and kinds[-1] == "run.finished"
    assert "approval.requested" not in kinds
    assert [call[0] for call in router.calls] == ["planner", "reporter"]

    with factory() as db:
        audit_events = [row.event for row in db.scalars(select(AuditLog)).all()]
    assert "agent_run.started" in audit_events and "agent_run.finished" in audit_events


def test_llm_failover_is_recorded_in_timeline(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl"])
        engagement_id = engagement.id

    class FailoverRouter(ScriptedRouter):
        def complete(self, request: LLMRequest, *, profile_name: str | None = None) -> RouteResult:
            result = super().complete(request, profile_name=profile_name)
            if request.purpose == "planner":
                result = RouteResult(
                    response=result.response,
                    profile="backup",
                    attempts=[
                        {"profile": "primary", "ok": False, "error": "HTTP 500"},
                        {"profile": "backup", "ok": True},
                    ],
                )
            return result

    router = FailoverRouter(planner_text=_plan(("curl", "http://example.com/")))
    manager = _make_manager(agent_env, router, FakeExecutor())
    run_id = _create_run(factory, engagement_id)
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    run = _reload(factory, run_id)
    assert run.status == "succeeded"
    assert run.plan is not None and run.plan["planner_profile"] == "backup"
    called = next(
        event
        for event in run.events
        if event.kind == "llm.called" and event.details["purpose"] == "planner"
    )
    assert called.details["profile"] == "backup"
    assert called.details["attempts"][0]["profile"] == "primary"
    assert called.details["attempts"][0]["ok"] is False


# --------------------------------------------------------------------------- approvals


def test_ask_step_pauses_for_approval_and_runs_only_after_operator_approves(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl", "nmap"], allow_active_checks=False)
        engagement_id = engagement.id
    router = ScriptedRouter(
        planner_text=_plan(("nmap", "10.20.0.5"), ("curl", "http://example.com/")),
        reporter_text="Approved scan done.",
    )
    executor = FakeExecutor()
    manager = _make_manager(agent_env, router, executor)
    run_id = _create_run(factory, engagement_id, budget={"max_tool_calls": 5})
    manager.submit(run_id)
    assert manager.wait(run_id, timeout=10) is True

    paused = _reload(factory, run_id)
    assert paused.status == "awaiting_approval"
    assert [step.status for step in paused.steps] == ["awaiting_approval", "pending"]
    assert paused.steps[0].decision_verdict == "ask"
    assert paused.steps[0].decision_rule == "action.active_check_approval"
    assert paused.steps[0].approval_required is True
    assert (
        paused.steps[1].decision_verdict == "allow" and paused.steps[1].approval_required is False
    )
    assert len(paused.approvals) == 1
    approval = paused.approvals[0]
    assert approval.status == "pending"
    assert approval.step_id == paused.steps[0].id
    assert approval.engagement_id == engagement_id
    assert approval.action == {
        "tool": "nmap",
        "target": "10.20.0.5",
        "action_class": "active_check",
        "step_position": 0,
    }
    assert approval.rationale == "because nmap"
    assert approval.expires_at > approval.requested_at
    # Nothing has been executed while an approval is pending.
    assert executor.calls == []
    assert _events(paused).count("approval.requested") == 1
    assert "run.finished" not in _events(paused)
    planner_calls = [call for call in router.calls if call[0] == "planner"]
    assert len(planner_calls) == 1 and len(router.calls) == 1

    decided = manager.decide(approval.id, "approve", actor="operator", note="ok for this window")
    assert decided.status == "approved" and decided.decided_by == "operator"
    assert decided.note == "ok for this window"
    assert decided.decided_at is not None
    assert manager.wait(run_id, timeout=10) is True

    final = _reload(factory, run_id)
    assert final.status == "succeeded", final.error
    assert [step.status for step in final.steps] == ["done", "done"]
    assert [call["tool"] for call in executor.calls] == ["nmap", "curl"]
    assert executor.calls[0]["approved"] is True
    assert executor.calls[1]["approved"] is False
    assert final.approvals[0].status == "approved"
    assert final.usage["tool_calls"] == 2 and final.usage["llm_calls"] == 2
    kinds = _events(final)
    assert kinds.count("approval.approved") == 1
    assert kinds.count("step.started") == 2 and kinds.count("step.finished") == 2
    assert kinds[-1] == "run.finished"
    assert final.result is not None and final.result["summary"] == "Approved scan done."

    # A decided approval cannot be decided again.
    with pytest.raises(ApprovalConflict, match="already been approved"):
        manager.decide(approval.id, "deny", actor="operator")
    with pytest.raises(ApprovalNotFound):
        manager.decide("missing-approval", "approve", actor="operator")


def test_denied_approval_skips_step_and_executes_the_rest(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl", "nmap"], allow_active_checks=False)
        engagement_id = engagement.id
    router = ScriptedRouter(
        planner_text=_plan(("nmap", "10.20.0.5"), ("curl", "http://example.com/"))
    )
    executor = FakeExecutor()
    manager = _make_manager(agent_env, router, executor)
    run_id = _create_run(factory, engagement_id)
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    paused = _reload(factory, run_id)
    approval_id = paused.approvals[0].id

    denied = manager.decide(approval_id, "deny", actor="operator", note="not now")
    assert denied.status == "denied" and denied.note == "not now"
    assert manager.wait(run_id, timeout=10) is True
    final = _reload(factory, run_id)
    assert final.status == "succeeded"
    assert [step.status for step in final.steps] == ["denied", "done"]
    assert (
        final.steps[0].error is not None and "Denied by operator: not now" in final.steps[0].error
    )
    assert [call["tool"] for call in executor.calls] == ["curl"]
    assert executor.calls[0]["approved"] is False
    assert final.usage["steps_denied"] == 1 and final.usage["steps_executed"] == 1
    assert "approval.denied" in _events(final)


def test_decide_rejects_finished_run_and_expired_approval(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["nmap"], allow_active_checks=False)
        engagement_id = engagement.id
    router = ScriptedRouter(planner_text=_plan(("nmap", "10.20.0.5")))
    manager = _make_manager(agent_env, router, FakeExecutor())
    run_id = _create_run(factory, engagement_id)
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    paused = _reload(factory, run_id)
    approval_id = paused.approvals[0].id

    # Force expiry and try to decide -> conflict, approval expired, run resumes/ends.
    with factory() as db:
        from atrei.db.models import AgentApproval

        approval = db.get(AgentApproval, approval_id)
        assert approval is not None
        approval.expires_at = approval.requested_at - timedelta(seconds=1)
        db.commit()
    with pytest.raises(ApprovalConflict, match="expired"):
        manager.decide(approval_id, "approve", actor="operator")
    assert manager.wait(run_id, timeout=10) is True
    final = _reload(factory, run_id)
    assert final.status == "succeeded"
    assert final.steps[0].status == "skipped" and "expired" in (final.steps[0].error or "")
    assert final.approvals[0].status == "expired"
    assert final.usage["steps_skipped"] == 1

    # Deciding an approval of a finished run is a conflict.
    with factory() as db:
        from atrei.db.models import AgentApproval

        approval = db.get(AgentApproval, approval_id)
        assert approval is not None
        approval.status = "pending"
        db.commit()
    with pytest.raises(ApprovalConflict, match="already finished"):
        manager.decide(approval_id, "approve", actor="operator")


# --------------------------------------------------------------------------- budgets & failures


def test_tool_call_budget_fails_closed_between_steps(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl", "httpx"])
        engagement_id = engagement.id
    router = ScriptedRouter(
        planner_text=_plan(("curl", "http://example.com/"), ("httpx", "example.com"))
    )
    executor = FakeExecutor()
    manager = _make_manager(agent_env, router, executor)
    run_id = _create_run(factory, engagement_id, budget={"max_tool_calls": 1})
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    run = _reload(factory, run_id)
    assert run.status == "budget_exhausted"
    assert run.error is not None and "tool-call budget exhausted" in run.error
    assert [call["tool"] for call in executor.calls] == ["curl"]
    assert [step.status for step in run.steps] == ["done", "skipped"]
    assert "not executed (budget_exhausted)" in (run.steps[1].error or "")
    assert run.usage["tool_calls"] == 1 and run.usage["steps_executed"] == 1
    assert run.usage["llm_calls"] == 1 and run.result is None
    kinds = _events(run)
    assert "budget.exhausted" in kinds and kinds[-1] == "run.finished"


def test_token_and_cost_budgets_fail_closed_after_planner_call(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl"])
        engagement_id = engagement.id

    # Token budget: planner usage 150 tokens exceeds max_tokens=100.
    router = ScriptedRouter(planner_text=_plan(("curl", "http://example.com/")))
    executor = FakeExecutor()
    manager = _make_manager(agent_env, router, executor)
    run_id = _create_run(factory, engagement_id, budget={"max_tokens": 100})
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    run = _reload(factory, run_id)
    assert run.status == "budget_exhausted"
    assert run.error is not None and "token budget" in run.error
    assert executor.calls == [] and run.steps == []
    assert run.usage["total_tokens"] == 150 and run.usage["llm_calls"] == 1
    assert "budget.exhausted" in _events(run)

    # Cost budget: planner cost 0.5 USD exceeds max_cost_usd=0.1.
    router = ScriptedRouter(
        planner_text=_plan(("curl", "http://example.com/")),
        planner_tokens=(10, 10, 0.5),
    )
    executor = FakeExecutor()
    manager = _make_manager(agent_env, router, executor)
    run_id = _create_run(factory, engagement_id, budget={"max_cost_usd": 0.1})
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    run = _reload(factory, run_id)
    assert run.status == "budget_exhausted"
    assert run.error is not None and "cost budget" in run.error
    assert executor.calls == []
    assert run.usage["cost_usd"] == 0.5


def test_wall_clock_budget_already_exhausted(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl"])
        engagement_id = engagement.id
    router = ScriptedRouter(planner_text=_plan(("curl", "http://example.com/")))
    manager = _make_manager(agent_env, router, FakeExecutor())
    run_id = _create_run(factory, engagement_id)
    from atrei.db.models import utcnow

    with factory() as db:
        run = db.get(AgentRun, run_id)
        assert run is not None
        run.started_at = utcnow() - timedelta(seconds=1200)
        db.commit()
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    run = _reload(factory, run_id)
    assert run.status == "budget_exhausted"
    assert run.error is not None and "wall-clock budget exhausted" in run.error
    assert router.calls == []


def test_failed_step_marks_run_failed_but_still_reports(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl", "httpx"])
        engagement_id = engagement.id
    router = ScriptedRouter(
        planner_text=_plan(("curl", "http://example.com/"), ("httpx", "example.com")),
        reporter_text="One step failed.",
    )
    executor = FakeExecutor(fail_tools={"curl"})
    manager = _make_manager(agent_env, router, executor)
    run_id = _create_run(factory, engagement_id)
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    run = _reload(factory, run_id)
    assert run.status == "failed"
    assert run.error is not None and "1 step(s) failed" in run.error
    assert [(step.status, step.error) for step in run.steps] == [
        ("failed", "curl failed"),
        ("done", None),
    ]
    assert run.result is not None and run.result["summary"] == "One step failed."
    assert run.result["statistics"]["failed"] == 1 and run.result["statistics"]["done"] == 1
    assert run.usage["steps_failed"] == 1 and run.usage["steps_executed"] == 1
    assert "step.failed" in _events(run) and "step.finished" in _events(run)
    assert len(executor.calls) == 2


def test_planner_failure_invalid_plan_and_empty_plan(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl"])
        engagement_id = engagement.id

    # All LLM profiles fail.
    router = ScriptedRouter(fail_planner=True)
    executor = FakeExecutor()
    manager = _make_manager(agent_env, router, executor)
    run_id = _create_run(factory, engagement_id)
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    run = _reload(factory, run_id)
    assert run.status == "failed"
    assert run.error is not None and "Planner LLM call failed" in run.error
    assert "All LLM profiles failed" in run.error
    assert executor.calls == [] and run.steps == []
    kinds = _events(run)
    assert "llm.failed" in kinds and kinds[-1] == "run.finished"
    failed_event = next(event for event in run.events if event.kind == "llm.failed")
    assert failed_event.details["attempts"][0]["profile"] == "mock"

    # Invalid JSON from the planner.
    router = ScriptedRouter(planner_text="I think we should scan everything!")
    manager = _make_manager(agent_env, router, executor)
    run_id = _create_run(factory, engagement_id)
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    run = _reload(factory, run_id)
    assert run.status == "failed"
    assert run.error is not None and "invalid plan" in run.error
    assert "plan.invalid" in _events(run)

    # Empty plan.
    router = ScriptedRouter(planner_text='{"summary": "nothing", "steps": []}')
    manager = _make_manager(agent_env, router, executor)
    run_id = _create_run(factory, engagement_id)
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    run = _reload(factory, run_id)
    assert run.status == "failed"
    assert run.error is not None and "did not propose any steps" in run.error
    assert "plan.empty" in _events(run)

    # Engagement with no catalog tools never calls the planner.
    with factory() as db:
        bare = engagement_row(db, allowed_tools=["sqlmap"])
        bare_id = bare.id
    router = ScriptedRouter()
    manager = _make_manager(agent_env, router, executor)
    with factory() as db:
        run_row = create_agent_run(db, engagement_id=bare_id, goal="goal", planner_profile="mock")
        bare_run_id = run_row.id
    manager.submit(bare_run_id)
    manager.wait(bare_run_id, timeout=10)
    run = _reload(factory, bare_run_id)
    assert run.status == "failed" and run.error is not None and "sandbox catalog" in run.error
    assert router.calls == []


def test_reporter_failure_uses_deterministic_fallback(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl", "httpx"])
        engagement_id = engagement.id
    router = ScriptedRouter(
        planner_text=_plan(("curl", "http://example.com/"), ("httpx", "example.com")),
        fail_reporter=True,
    )
    manager = _make_manager(agent_env, router, FakeExecutor())
    run_id = _create_run(factory, engagement_id)
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    run = _reload(factory, run_id)
    assert run.status == "succeeded"
    assert run.result is not None
    summary = run.result["summary"]
    assert summary.startswith("Deterministic summary")
    assert "curl http://example.com/" in summary and "httpx http://example.com/" in summary
    assert run.result["reporter_profile"] == "fallback"
    assert run.result["reporter_model"] == "deterministic"
    kinds = _events(run)
    assert kinds.count("llm.called") == 1 and "llm.failed" in kinds


def test_max_steps_truncates_planner_output(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl"])
        engagement_id = engagement.id
    router = ScriptedRouter(
        planner_text=_plan(
            ("curl", "http://example.com/a"),
            ("curl", "http://example.com/b"),
            ("curl", "http://example.com/c"),
        )
    )
    manager = _make_manager(agent_env, router, FakeExecutor())
    run_id = _create_run(factory, engagement_id, budget={"max_steps": 2, "max_tool_calls": 2})
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    run = _reload(factory, run_id)
    assert run.status == "succeeded"
    assert len(run.steps) == 2
    assert run.plan is not None and run.plan["proposed"] == 3
    assert [step.target for step in run.steps] == ["http://example.com/a", "http://example.com/b"]


# --------------------------------------------------------------------------- cancellation


def test_cancel_awaiting_approval_run_and_queued_run(agent_env: Any) -> None:
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl", "nmap"], allow_active_checks=False)
        engagement_id = engagement.id
    router = ScriptedRouter(
        planner_text=_plan(("nmap", "10.20.0.5"), ("curl", "http://example.com/"))
    )
    executor = FakeExecutor()
    manager = _make_manager(agent_env, router, executor)
    run_id = _create_run(factory, engagement_id)
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    assert _reload(factory, run_id).status == "awaiting_approval"

    assert manager.cancel(run_id) is True
    assert manager.wait(run_id, timeout=10) is True
    run = _reload(factory, run_id)
    assert run.status == "cancelled" and run.error is None
    assert run.cancel_requested is True
    assert [step.status for step in run.steps] == ["skipped", "skipped"]
    assert "approval not granted" in (run.steps[0].error or "")
    assert run.approvals[0].status == "expired"
    assert executor.calls == []
    assert manager.cancel(run_id) is False
    with pytest.raises(AgentNotFound):
        manager.cancel("missing-run")

    # A run cancelled before it starts never calls the LLM.
    router2 = ScriptedRouter(planner_text=_plan(("curl", "http://example.com/")))
    manager2 = _make_manager(agent_env, router2, FakeExecutor())
    with factory() as db:
        row = create_agent_run(db, engagement_id=engagement_id, goal="g", planner_profile="mock")
        row.cancel_requested = True
        db.commit()
        queued_id = row.id
    manager2.submit(queued_id)
    manager2.wait(queued_id, timeout=10)
    cancelled = _reload(factory, queued_id)
    assert cancelled.status == "cancelled"
    assert router2.calls == []
    assert executor.calls == []
    assert _events(cancelled) == ["run.finished"]


def test_create_agent_run_validation_and_profile_resolution(
    agent_env: Any,
) -> None:
    settings, factory, _audit, _policy, _run_manager = agent_env
    box = SecretBox.from_key_file(settings.data_dir / "llm.key")
    from atrei.services.llm import create_profile, update_profile

    with factory() as db:
        active = engagement_row(db)
        draft = engagement_row(db, status="draft")
        # No profiles yet.
        with pytest.raises(ValueError, match="No enabled LLM profile"):
            create_agent_run(db, engagement_id=active.id, goal="g", planner_profile=None)

        disabled = create_profile(
            db, secret_box=box, name="disabled", provider="mock", model="m", enabled=False
        )
        update_profile(db, disabled, secret_box=box, changes={"enabled": False})
        with pytest.raises(ValueError, match="No enabled LLM profile"):
            create_agent_run(db, engagement_id=active.id, goal="g", planner_profile=None)

        backup = create_profile(
            db, secret_box=box, name="backup", provider="mock", model="m", priority=20
        )
        primary = create_profile(
            db, secret_box=box, name="primary", provider="mock", model="m", priority=5
        )
        run = create_agent_run(
            db,
            engagement_id=active.id,
            goal="  Do recon  ",
            reporter_profile="backup",
            created_by="op",
        )
        assert run.goal == "Do recon" and run.status == "queued"
        assert run.planner_profile == "primary" and run.worker_profile == "primary"
        assert run.reporter_profile == "backup"
        assert run.usage == empty_usage()
        assert run.budget["max_tokens"] == 12_000

        with pytest.raises(Exception) as excinfo:
            create_agent_run(db, engagement_id="missing", goal="g", planner_profile="primary")
        assert "not found" in str(excinfo.value).lower()
        with pytest.raises(AgentConflict, match="active"):
            create_agent_run(db, engagement_id=draft.id, goal="g", planner_profile="primary")
        with pytest.raises(ValueError, match="goal"):
            create_agent_run(db, engagement_id=active.id, goal="   ", planner_profile="primary")
        with pytest.raises(ValueError, match="too long"):
            create_agent_run(
                db, engagement_id=active.id, goal="x" * 2001, planner_profile="primary"
            )
        with pytest.raises(ValueError, match="does not exist"):
            create_agent_run(db, engagement_id=active.id, goal="g", planner_profile="ghost")
        with pytest.raises(ValueError, match="disabled"):
            create_agent_run(db, engagement_id=active.id, goal="g", planner_profile="disabled")
        with pytest.raises(ValueError, match="budget"):
            create_agent_run(
                db,
                engagement_id=active.id,
                goal="g",
                planner_profile="primary",
                budget={"max_steps": 99},
            )
        assert run.planner_profile == primary.name and backup.name == "backup"


def test_helper_event_and_step_lookup_consistency(agent_env: Any) -> None:
    """Sanity check: AgentEvent rows are ordered and expose details as dicts."""
    _settings, factory, _audit, _policy, _run_manager = agent_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl"])
        engagement_id = engagement.id
    manager = _make_manager(
        agent_env,
        ScriptedRouter(planner_text=_plan(("curl", "http://example.com/"))),
        FakeExecutor(),
    )
    run_id = _create_run(factory, engagement_id)
    manager.submit(run_id)
    manager.wait(run_id, timeout=10)
    with factory() as db:
        events = db.scalars(
            select(AgentEvent).where(AgentEvent.agent_run_id == run_id).order_by(AgentEvent.id)
        ).all()
        steps = db.scalars(select(AgentStep).where(AgentStep.agent_run_id == run_id)).all()
    assert len(events) >= 6 and len(steps) == 1
    assert all(isinstance(event.details, dict) for event in events)
    assert events[0].kind == "run.started" and events[-1].kind == "run.finished"


def test_llm_profiles_table_independent(agent_env: Any) -> None:
    """The router reads profiles dynamically, so newly added profiles work without restart."""
    settings, factory, _audit, _policy, _run_manager = agent_env
    box = SecretBox.from_key_file(settings.data_dir / "llm.key")
    from atrei.services.llm import create_profile

    with factory() as db:
        assert db.scalars(select(LLMProfile)).all() == []
        create_profile(db, secret_box=box, name="mock", provider="mock", model="mock-1")
    with factory() as db:
        assert [row.name for row in db.scalars(select(LLMProfile)).all()] == ["mock"]
