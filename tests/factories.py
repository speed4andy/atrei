"""Shared ORM factories for service-level tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from atrei.db.models import Engagement, Run, RunTask

ALL_TOOLS = ["curl", "dig", "nmap", "httpx", "katana", "nuclei", "subfinder"]


def engagement_row(
    session: Session,
    *,
    status: str = "active",
    allowed_tools: list[str] | None = None,
    allow_active_checks: bool = True,
    rate_limit_rps: float = 10.0,
) -> Engagement:
    now = datetime.now(UTC).replace(tzinfo=None)
    engagement = Engagement(
        name="M2 test engagement",
        client="Acme s.r.o.",
        description="Authorized M2 test engagement",
        authorization_ref="AUTH-M2-001",
        authorized_by="CTO Acme",
        valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(days=1),
        status=status,
        allow_active_checks=allow_active_checks,
        rate_limit_rps=rate_limit_rps,
        in_scope_domains=["example.com", "*.lab.test"],
        in_scope_ips=["10.20.0.0/24"],
        allowed_ports=[80, 443, 8080],
        excluded_domains=[],
        excluded_ips=[],
        allowed_tools=allowed_tools if allowed_tools is not None else list(ALL_TOOLS),
    )
    session.add(engagement)
    session.commit()
    session.refresh(engagement)
    return engagement


def run_with_task(
    session: Session,
    engagement: Engagement,
    *,
    tool: str,
    target: str,
    status: str = "done",
    result: dict[str, Any] | None = None,
    error: str | None = None,
) -> tuple[Run, RunTask]:
    run = Run(
        engagement_id=engagement.id,
        kind="recon",
        status="running",
        tools=[tool],
        targets=[target],
        cancel_requested=False,
        summary={"tasks_total": 1},
        created_by="tester",
    )
    task = RunTask(
        position=0,
        tool=tool,
        target=target,
        action_class="read_only_probe",
        status=status,
        summary={"result": result or {}},
        error=error,
    )
    run.tasks = [task]
    session.add(run)
    session.commit()
    session.refresh(run)
    session.refresh(task)
    return run, task
