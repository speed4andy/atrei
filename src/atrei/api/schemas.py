"""Pydantic request/response schemas for the HTTP API."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

from atrei.policy.constants import DEFAULT_RULES
from atrei.policy.models import Action, ActionClass, PolicyDecision, ScopeSpec, Verdict

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")


def _iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    aware = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return aware.isoformat().replace("+00:00", "Z")


# --------------------------------------------------------------------------- auth


class SetupRequest(BaseModel):
    setup_token: str = Field(min_length=8, max_length=256)
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=12, max_length=256)

    @field_validator("username")
    @classmethod
    def _validate_username(cls, value: str) -> str:
        if not USERNAME_PATTERN.match(value):
            raise ValueError(
                "username must be 3-32 characters: letters, digits, '_', '.', '-' "
                "and start with a letter or digit"
            )
        return value

    @field_validator("password")
    @classmethod
    def _validate_password(cls, value: str) -> str:
        if len(value) > 256:
            raise ValueError("password is too long")
        if len(set(value)) < 5:
            raise ValueError("password is too repetitive; use at least 5 distinct characters")
        return value


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    created_at: datetime
    last_login_at: datetime | None = None

    @field_serializer("created_at", "last_login_at")
    def _serialize_dt(self, value: datetime | None) -> str | None:
        return _iso_utc(value)


class AuthResponse(BaseModel):
    user: UserOut
    csrf_token: str


class AuthStatus(BaseModel):
    initialized: bool
    authenticated: bool
    user: UserOut | None = None


# --------------------------------------------------------------------------- engagements


class EngagementCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    client: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=4000)
    authorization_ref: str = Field(min_length=1, max_length=200)
    authorized_by: str = Field(min_length=1, max_length=160)
    valid_from: datetime = Field(default_factory=lambda: datetime.now(UTC))
    valid_until: datetime = Field(default_factory=lambda: datetime.now(UTC) + timedelta(days=7))
    allow_active_checks: bool = False
    rate_limit_rps: float = Field(default=2.0, ge=0.1, le=50.0)
    in_scope_domains: list[str] = Field(default_factory=list, max_length=500)
    in_scope_ips: list[str] = Field(default_factory=list, max_length=500)
    allowed_ports: list[int] = Field(default_factory=list, max_length=1024)
    excluded_domains: list[str] = Field(default_factory=list, max_length=500)
    excluded_ips: list[str] = Field(default_factory=list, max_length=500)
    allowed_tools: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("name", "authorization_ref", "authorized_by")
    @classmethod
    def _strip_required(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("must not be blank")
        return stripped

    @field_validator("client", "description")
    @classmethod
    def _strip_optional(cls, value: str) -> str:
        return value.strip()


class EngagementUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    client: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=4000)
    authorization_ref: str | None = Field(default=None, min_length=1, max_length=200)
    authorized_by: str | None = Field(default=None, min_length=1, max_length=160)
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    status: str | None = None
    allow_active_checks: bool | None = None
    rate_limit_rps: float | None = Field(default=None, ge=0.1, le=50.0)
    in_scope_domains: list[str] | None = Field(default=None, max_length=500)
    in_scope_ips: list[str] | None = Field(default=None, max_length=500)
    allowed_ports: list[int] | None = Field(default=None, max_length=1024)
    excluded_domains: list[str] | None = Field(default=None, max_length=500)
    excluded_ips: list[str] | None = Field(default=None, max_length=500)
    allowed_tools: list[str] | None = Field(default=None, max_length=100)

    @field_validator("name", "authorization_ref", "authorized_by")
    @classmethod
    def _strip_required(cls, value: str | None) -> str | None:
        if value is None:
            return value
        stripped = value.strip()
        if not stripped:
            raise ValueError("must not be blank")
        return stripped


class EngagementOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    client: str
    description: str
    authorization_ref: str
    authorized_by: str
    valid_from: datetime
    valid_until: datetime
    status: str
    allow_active_checks: bool
    rate_limit_rps: float
    in_scope_domains: list[str]
    in_scope_ips: list[str]
    allowed_ports: list[int]
    excluded_domains: list[str]
    excluded_ips: list[str]
    allowed_tools: list[str]
    created_at: datetime
    updated_at: datetime

    @field_serializer("valid_from", "valid_until", "created_at", "updated_at")
    def _serialize_dt(self, value: datetime) -> str:
        return _iso_utc(value) or ""


class EngagementList(BaseModel):
    items: list[EngagementOut]
    total: int


# --------------------------------------------------------------------------- policy


class PolicyCheckRequest(BaseModel):
    action: Action
    engagement_id: str | None = None
    scope: ScopeSpec | None = None
    engagement_status: str = "active"
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    now: datetime | None = None


class PolicyRuleOut(BaseModel):
    id: str
    verdict: Verdict
    title: str
    description: str


class PolicyRulesResponse(BaseModel):
    rules: list[PolicyRuleOut]
    prohibited_tags: list[str]
    prohibited_tools: list[str]
    action_classes: list[str] = Field(default_factory=lambda: [c.value for c in ActionClass])


class PolicyDecisionOut(PolicyDecision):
    pass


# --------------------------------------------------------------------------- audit / system


class AuditEntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ts: datetime
    actor: str
    event: str
    subject: str | None
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str

    @field_serializer("ts")
    def _serialize_dt(self, value: datetime) -> str:
        return _iso_utc(value) or ""


class AuditList(BaseModel):
    items: list[AuditEntryOut]
    total: int


class AuditVerifyOut(BaseModel):
    valid: bool
    entries: int
    first_invalid_id: int | None = None
    message: str


class HealthOut(BaseModel):
    status: str
    version: str
    database_backend: str
    initialized: bool


class DashboardSummary(BaseModel):
    engagements_total: int
    engagements_by_status: dict[str, int]
    audit_entries: int
    audit_chain_valid: bool
    policy_rules: int
    version: str


# --------------------------------------------------------------------------- runs / runtime


class ToolOut(BaseModel):
    name: str
    title: str
    description: str
    action_class: str
    requires_url: bool
    passive_sources: bool
    timeout_seconds: int


class ToolCatalogOut(BaseModel):
    items: list[ToolOut]
    total: int


class RunCreate(BaseModel):
    engagement_id: str = Field(min_length=1, max_length=64)
    tools: list[str] = Field(min_length=1, max_length=20)
    targets: list[str] = Field(min_length=1, max_length=100)


class RunTaskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    position: int
    tool: str
    target: str
    action_class: str
    status: str
    exit_code: int | None = None
    timed_out: bool = False
    summary: dict[str, Any] = Field(default_factory=dict)
    output_path: str | None = None
    error: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None

    @field_serializer("created_at")
    def _serialize_created(self, value: datetime) -> str:
        return _iso_utc(value) or ""

    @field_serializer("started_at", "finished_at")
    def _serialize_optional(self, value: datetime | None) -> str | None:
        return _iso_utc(value)


class RunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    engagement_id: str
    kind: str
    status: str
    tools: list[str]
    targets: list[str]
    cancel_requested: bool
    summary: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    created_by: str = ""
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None

    @field_serializer("created_at")
    def _serialize_created(self, value: datetime) -> str:
        return _iso_utc(value) or ""

    @field_serializer("started_at", "finished_at")
    def _serialize_optional(self, value: datetime | None) -> str | None:
        return _iso_utc(value)


class RunDetailOut(RunOut):
    tasks: list[RunTaskOut] = Field(default_factory=list)


class RunList(BaseModel):
    items: list[RunOut]
    total: int


class TaskOutputOut(BaseModel):
    run_id: str
    task_id: str
    tool: str
    target: str
    status: str
    exit_code: int | None = None
    timed_out: bool = False
    summary: dict[str, Any] = Field(default_factory=dict)
    output_path: str | None = None
    stdout: str = ""
    stderr: str = ""


class EgressDecisionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    run_id: str
    ts: datetime
    kind: str
    decision: str
    rule_id: str
    reason: str
    host: str | None = None
    port: int | None = None
    method: str | None = None
    path: str | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    status_code: int | None = None
    bytes_in: int = 0
    bytes_out: int = 0
    client: str | None = None

    @field_serializer("ts")
    def _serialize_ts(self, value: datetime) -> str:
        return _iso_utc(value) or ""


class EgressList(BaseModel):
    items: list[EgressDecisionOut]
    total: int
    allowed: int
    denied: int


def default_rules_payload() -> list[PolicyRuleOut]:
    return [
        PolicyRuleOut(
            id=rule["id"],
            verdict=Verdict(rule["verdict"]),
            title=rule["title"],
            description=rule["description"],
        )
        for rule in DEFAULT_RULES
    ]
