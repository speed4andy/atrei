"""Run planning, validation and egress-log import for sandboxed recon runs."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from atrei.db.models import EgressDecision, Engagement, Run, RunTask
from atrei.policy.engine import PolicyEngine
from atrei.policy.models import Action, Verdict
from atrei.services.engagements import policy_context_from_engagement
from atrei.tools.catalog import TOOL_SPECS, build_invocation

RUN_STATUSES: tuple[str, ...] = ("queued", "running", "succeeded", "failed", "cancelled")
TERMINAL_RUN_STATUSES: frozenset[str] = frozenset({"succeeded", "failed", "cancelled"})
TASK_STATUSES: tuple[str, ...] = ("pending", "running", "done", "failed", "skipped")
TERMINAL_TASK_STATUSES: frozenset[str] = frozenset({"done", "failed", "skipped"})
MAX_TARGETS = 50
MAX_EGRESS_ROWS_PER_RUN = 5000
_SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class RunNotFound(LookupError):
    """Raised when a run, task or engagement does not exist."""


class RunConflict(RuntimeError):
    """Raised when the engagement or run state does not allow the operation."""


@dataclass(frozen=True)
class PlannedTask:
    tool: str
    target: str
    action_class: str
    timeout_seconds: int


@dataclass(frozen=True)
class RunPlan:
    tools: list[str]
    targets: list[str]
    tasks: list[PlannedTask]


def normalize_tools(tools: list[str]) -> list[str]:
    normalized: list[str] = []
    for raw in tools:
        name = raw.strip().lower()
        if not name:
            continue
        if name not in normalized:
            normalized.append(name)
    if not normalized:
        raise ValueError("select at least one tool")
    available = ", ".join(sorted(TOOL_SPECS))
    for name in normalized:
        if name not in TOOL_SPECS:
            raise ValueError(
                f"tool '{name}' is not available in the sandbox runtime (available: {available})"
            )
    return normalized


def normalize_targets(targets: list[str]) -> list[str]:
    normalized: list[str] = []
    for raw in targets:
        value = raw.strip()
        if not value:
            continue
        if len(value) > 2048:
            raise ValueError("target is too long (maximum 2048 characters)")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("target contains control characters")
        if value not in normalized:
            normalized.append(value)
    if not normalized:
        raise ValueError("provide at least one target")
    if len(normalized) > MAX_TARGETS:
        raise ValueError(f"too many targets (maximum {MAX_TARGETS})")
    return normalized


def plan_run(
    engagement: Engagement,
    *,
    tools: list[str],
    targets: list[str],
    policy_engine: PolicyEngine,
    max_tasks: int = 25,
    allow_ask: bool = False,
) -> RunPlan:
    """Validate a run request against the engagement and the deterministic policy engine.

    ``allow_ask`` is only used by the agent runtime for steps explicitly approved by an operator:
    an ``ASK`` verdict is then accepted (never a ``DENY``). Nothing in the HTTP API exposes it.
    """
    if engagement.status != "active":
        raise RunConflict(
            f"engagement must be active to start a run (current status: '{engagement.status}')"
        )
    normalized_tools = normalize_tools(tools)
    normalized_targets = normalize_targets(targets)

    allowed_tools = {str(tool).strip().lower() for tool in (engagement.allowed_tools or [])}
    for name in normalized_tools:
        if name not in allowed_tools:
            raise ValueError(
                f"tool '{name}' is not enabled for this engagement (add it to allowed_tools first)"
            )

    total = len(normalized_tools) * len(normalized_targets)
    if total > max_tasks:
        raise ValueError(
            f"run would create {total} tasks, which exceeds the limit of {max_tasks}; "
            "split it into smaller runs"
        )

    context = policy_context_from_engagement(engagement)
    planned: list[PlannedTask] = []
    seen: set[tuple[str, str]] = set()
    for tool in normalized_tools:
        spec = TOOL_SPECS[tool]
        for raw_target in normalized_targets:
            try:
                invocation = build_invocation(
                    tool,
                    raw_target,
                    gateway_ip="127.0.0.1",
                    rate_limit_rps=engagement.rate_limit_rps,
                    allowed_ports=engagement.allowed_ports,
                )
            except ValueError as exc:
                raise ValueError(f"{tool} cannot target '{raw_target}': {exc}") from exc
            key = (tool, invocation.target)
            if key in seen:
                continue
            seen.add(key)
            action = Action(
                tool=tool,
                action_class=spec.action_class,
                target=invocation.target,
            )
            decision = policy_engine.evaluate(action, context)
            if decision.verdict == Verdict.ALLOW or (allow_ask and decision.verdict == Verdict.ASK):
                pass
            else:
                raise ValueError(
                    f"policy does not allow {tool} on '{invocation.target}' automatically: "
                    f"{decision.reason} ({decision.rule_id})"
                )
            planned.append(
                PlannedTask(
                    tool=tool,
                    target=invocation.target,
                    action_class=spec.action_class.value,
                    timeout_seconds=invocation.timeout_seconds,
                )
            )
    return RunPlan(tools=normalized_tools, targets=normalized_targets, tasks=planned)


def create_run(
    db: Session,
    *,
    engagement_id: str,
    tools: list[str],
    targets: list[str],
    created_by: str,
    policy_engine: PolicyEngine,
    max_tasks: int = 25,
    allow_ask: bool = False,
    approved: bool = False,
) -> Run:
    engagement = db.get(Engagement, engagement_id)
    if engagement is None:
        raise RunNotFound("Engagement not found")
    plan = plan_run(
        engagement,
        tools=tools,
        targets=targets,
        policy_engine=policy_engine,
        max_tasks=max_tasks,
        allow_ask=allow_ask,
    )
    run = Run(
        engagement_id=engagement.id,
        kind="recon",
        status="queued",
        tools=plan.tools,
        targets=plan.targets,
        cancel_requested=False,
        summary={"tasks_total": len(plan.tasks)},
        created_by=created_by,
    )
    run.tasks = [
        RunTask(
            position=index,
            tool=task.tool,
            target=task.target,
            action_class=task.action_class,
            status="pending",
            summary={},
            approval_granted=approved,
        )
        for index, task in enumerate(plan.tasks)
    ]
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def _naive_utc(value: datetime) -> datetime:
    if value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


def _parse_ts(value: object) -> datetime:
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return _naive_utc(parsed)
        except ValueError:
            pass
    return datetime.now(UTC).replace(tzinfo=None)


def _str_or_none(value: object, limit: int) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text[:limit]


def _int_or_none(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class EgressImport:
    offset: int
    imported: int


def import_egress_log(
    db: Session,
    run_id: str,
    log_path: Path,
    *,
    start_offset: int = 0,
    max_rows: int = MAX_EGRESS_ROWS_PER_RUN,
) -> EgressImport:
    """Import new JSONL decisions written by the run's gateway into the database.

    Only complete (newline-terminated) lines are consumed so a line being written concurrently
    is picked up on the next call. Malformed lines are skipped.
    """
    try:
        handle = log_path.open("rb")
    except OSError:
        return EgressImport(offset=start_offset, imported=0)
    rows: list[EgressDecision] = []
    offset = start_offset
    with handle:
        try:
            handle.seek(start_offset)
        except OSError:
            return EgressImport(offset=start_offset, imported=0)
        for raw_line in handle:
            if not raw_line.endswith(b"\n"):
                break
            offset += len(raw_line)
            if len(rows) >= max_rows:
                continue
            text = raw_line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                entry = json.loads(text)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue
            resolved_raw = entry.get("resolved_ips")
            resolved = (
                [str(value)[:64] for value in resolved_raw[:16]]
                if isinstance(resolved_raw, list)
                else []
            )
            rows.append(
                EgressDecision(
                    run_id=run_id,
                    ts=_parse_ts(entry.get("ts")),
                    kind=(str(entry.get("kind") or "http"))[:16],
                    decision=(str(entry.get("decision") or "deny"))[:16],
                    rule_id=(str(entry.get("rule_id") or ""))[:64],
                    reason=str(entry.get("reason") or "")[:2000],
                    host=_str_or_none(entry.get("host"), 256),
                    port=_int_or_none(entry.get("port")),
                    method=_str_or_none(entry.get("method"), 16),
                    path=_str_or_none(entry.get("path"), 4096),
                    resolved_ips=resolved,
                    status_code=_int_or_none(entry.get("status_code")),
                    bytes_in=max(0, _int_or_none(entry.get("bytes_in")) or 0),
                    bytes_out=max(0, _int_or_none(entry.get("bytes_out")) or 0),
                    client=_str_or_none(entry.get("client"), 64),
                )
            )
    if rows:
        db.add_all(rows)
        db.commit()
    return EgressImport(offset=offset, imported=len(rows))


def egress_counts(db: Session, run_id: str) -> tuple[int, int]:
    rows = db.execute(
        select(EgressDecision.decision, func.count())
        .where(EgressDecision.run_id == run_id)
        .group_by(EgressDecision.decision)
    ).all()
    allowed = 0
    denied = 0
    for decision, count in rows:
        if decision == "allow":
            allowed += int(count)
        else:
            denied += int(count)
    return allowed, denied


def task_output_paths(data_dir_runs: Path, run_id: str, task_id: str) -> tuple[Path, Path] | None:
    if not _SAFE_ID.match(run_id) or not _SAFE_ID.match(task_id):
        return None
    base = data_dir_runs / run_id / "tasks"
    return base / f"{task_id}.stdout.txt", base / f"{task_id}.stderr.txt"


def read_text_capped(path: Path, limit: int = 512 * 1024) -> str:
    try:
        data = path.read_bytes()[: limit + 1]
    except OSError:
        return ""
    text = data[:limit].decode("utf-8", errors="replace")
    if len(data) > limit:
        text += "\n… (truncated for display)"
    return text


def serialize_run_summary(run: Run) -> dict[str, Any]:
    return dict(run.summary or {})
