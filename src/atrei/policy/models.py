"""Policy data models."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ActionClass(StrEnum):
    PASSIVE = "passive"
    READ_ONLY_PROBE = "read_only_probe"
    ACTIVE_CHECK = "active_check"
    STATE_CHANGING = "state_changing"
    PROHIBITED = "prohibited"


CLASS_SEVERITY: dict[ActionClass, int] = {
    ActionClass.PASSIVE: 0,
    ActionClass.READ_ONLY_PROBE: 1,
    ActionClass.ACTIVE_CHECK: 2,
    ActionClass.STATE_CHANGING: 3,
    ActionClass.PROHIBITED: 4,
}


def worst_class(classes: list[ActionClass]) -> ActionClass:
    if not classes:
        return ActionClass.STATE_CHANGING
    return max(classes, key=lambda c: CLASS_SEVERITY[c])


class Verdict(StrEnum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class Action(BaseModel):
    """A normalized, proposed action that must pass through the policy engine."""

    tool: str = Field(min_length=1, max_length=128)
    action_class: ActionClass = ActionClass.STATE_CHANGING
    target: str | None = None
    method: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    risk_tags: set[str] = Field(default_factory=set)
    description: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScopeSpec(BaseModel):
    """Normalized engagement scope used for evaluation."""

    domains: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    excluded_domains: list[str] = Field(default_factory=list)
    excluded_ips: list[str] = Field(default_factory=list)
    allow_active_checks: bool = False


class PolicyContext(BaseModel):
    scope: ScopeSpec
    engagement_status: str = "active"
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    now: datetime = Field(default_factory=lambda: datetime.now(UTC))
    engagement_id: str | None = None


class PolicyDecision(BaseModel):
    verdict: Verdict
    rule_id: str
    reason: str
    action_class: ActionClass
    requires_approval: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)
