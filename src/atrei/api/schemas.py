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


# --------------------------------------------------------------------------- evidence / findings


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    engagement_id: str
    run_id: str | None = None
    run_task_id: str | None = None
    kind: str
    title: str
    summary: str = ""
    sha256: str
    size_bytes: int
    content_type: str
    redacted: bool = True
    redactions: list[str] = Field(default_factory=list)
    source: str = ""
    created_by: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    @field_serializer("created_at")
    def _serialize_created(self, value: datetime) -> str:
        return _iso_utc(value) or ""


class EvidenceContentOut(EvidenceOut):
    content: str = ""


class EvidenceList(BaseModel):
    items: list[EvidenceOut]
    total: int


class EvidenceCreate(BaseModel):
    engagement_id: str = Field(min_length=1, max_length=64)
    kind: str = Field(min_length=1, max_length=32)
    title: str = Field(min_length=1, max_length=200)
    content: str = Field(min_length=1, max_length=1_000_000)
    summary: str = Field(default="", max_length=2000)
    run_id: str | None = Field(default=None, max_length=64)
    details: dict[str, Any] = Field(default_factory=dict)


class EvidenceVerificationOut(BaseModel):
    evidence_id: str
    valid: bool
    exists: bool
    expected_sha256: str
    actual_sha256: str | None = None
    expected_size: int
    actual_size: int | None = None


class FindingEvidenceLinkOut(BaseModel):
    evidence_id: str
    title: str
    kind: str
    relation: str
    sha256: str
    size_bytes: int
    redacted: bool = True
    redactions: list[str] = Field(default_factory=list)
    summary: str = ""
    created_at: str | None = None


class FindingEventOut(BaseModel):
    id: int
    ts: str
    event: str
    actor: str
    from_status: str | None = None
    to_status: str | None = None
    note: str = ""


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    engagement_id: str
    title: str
    description: str = ""
    remediation: str = ""
    severity: str
    status: str
    category: str = "general"
    asset: str = ""
    parameter: str | None = None
    cwe_id: int | None = None
    cwe: str | None = None
    cvss_vector: str | None = None
    cvss_score: float | None = None
    cvss_v4_vector: str | None = None
    confidence: str = "medium"
    proof_requirement: str = "http_exchange"
    source_tool: str | None = None
    verification_reason: str | None = None
    verified_at: datetime | None = None
    verified_by: str | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime

    @field_serializer("verified_at")
    def _serialize_verified(self, value: datetime | None) -> str | None:
        return _iso_utc(value)

    @field_serializer("first_seen_at", "last_seen_at", "created_at", "updated_at")
    def _serialize_stamps(self, value: datetime) -> str:
        return _iso_utc(value) or ""


class FindingDetailOut(FindingOut):
    details: dict[str, Any] = Field(default_factory=dict)
    evidence: list[FindingEvidenceLinkOut] = Field(default_factory=list)
    events: list[FindingEventOut] = Field(default_factory=list)


class FindingList(BaseModel):
    items: list[FindingOut]
    total: int
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_status: dict[str, int] = Field(default_factory=dict)


class FindingCreate(BaseModel):
    engagement_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=300)
    severity: str = Field(min_length=1, max_length=16)
    description: str = Field(default="", max_length=20_000)
    remediation: str = Field(default="", max_length=20_000)
    category: str = Field(default="general", max_length=64)
    asset: str = Field(default="", max_length=512)
    parameter: str | None = Field(default=None, max_length=256)
    cwe_id: int | None = Field(default=None, ge=1, le=1999)
    cvss_vector: str | None = Field(default=None, max_length=128)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_v4_vector: str | None = Field(default=None, max_length=256)
    confidence: str = Field(default="medium", max_length=16)
    proof_requirement: str = Field(default="http_exchange", max_length=32)
    evidence_ids: list[str] = Field(default_factory=list, max_length=20)
    details: dict[str, Any] = Field(default_factory=dict)


class FindingEvidenceAttach(BaseModel):
    evidence_id: str = Field(min_length=1, max_length=64)
    relation: str = Field(default="supporting", pattern="^(proof|supporting)$")


class FindingStatusUpdate(BaseModel):
    status: str = Field(min_length=1, max_length=32)
    note: str = Field(default="", max_length=4000)


# --------------------------------------------------------------------------- reports


class ReportCreate(BaseModel):
    engagement_id: str = Field(min_length=1, max_length=64)
    language: str = Field(default="cs", pattern="^(cs|en)$")


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    engagement_id: str
    language: str
    title: str
    finding_count: int
    verified_count: int
    severity_counts: dict[str, int] = Field(default_factory=dict)
    status_counts: dict[str, int] = Field(default_factory=dict)
    html_sha256: str
    json_sha256: str
    generated_by: str = ""
    created_at: datetime

    @field_serializer("created_at")
    def _serialize_created(self, value: datetime) -> str:
        return _iso_utc(value) or ""


class ReportList(BaseModel):
    items: list[ReportOut]
    total: int


# --------------------------------------------------------------------------- LLM profiles / agent


class LLMProfileCreate(BaseModel):
    name: str = Field(min_length=2, max_length=64)
    provider: str = Field(default="mock", max_length=32)
    model: str = Field(min_length=1, max_length=128)
    base_url: str | None = Field(default=None, max_length=512)
    api_key: str | None = Field(default=None, max_length=4096)
    input_cost_per_1k: float = Field(default=0.0, ge=0.0, le=1000.0)
    output_cost_per_1k: float = Field(default=0.0, ge=0.0, le=1000.0)
    max_output_tokens: int = Field(default=1024, ge=16, le=32_000)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    timeout_seconds: float = Field(default=30.0, ge=1.0, le=300.0)
    priority: int = Field(default=100, ge=0, le=10_000)
    enabled: bool = True


class LLMProfileUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=64)
    provider: str | None = Field(default=None, max_length=32)
    model: str | None = Field(default=None, min_length=1, max_length=128)
    base_url: str | None = Field(default=None, max_length=512)
    api_key: str | None = Field(default=None, max_length=4096)
    clear_api_key: bool = False
    input_cost_per_1k: float | None = Field(default=None, ge=0.0, le=1000.0)
    output_cost_per_1k: float | None = Field(default=None, ge=0.0, le=1000.0)
    max_output_tokens: int | None = Field(default=None, ge=16, le=32_000)
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    timeout_seconds: float | None = Field(default=None, ge=1.0, le=300.0)
    priority: int | None = Field(default=None, ge=0, le=10_000)
    enabled: bool | None = None


class LLMProfileOut(BaseModel):
    id: str
    name: str
    provider: str
    model: str
    base_url: str | None = None
    has_api_key: bool = False
    api_key_hint: str | None = None
    input_cost_per_1k: float = 0.0
    output_cost_per_1k: float = 0.0
    max_output_tokens: int = 1024
    temperature: float = 0.2
    timeout_seconds: float = 30.0
    priority: int = 100
    enabled: bool = True
    created_at: datetime
    updated_at: datetime

    @field_serializer("created_at", "updated_at")
    def _serialize_stamps(self, value: datetime) -> str:
        return _iso_utc(value) or ""


class LLMProfileList(BaseModel):
    items: list[LLMProfileOut]
    total: int


class AgentBudgetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_tokens: int | None = Field(default=None, ge=100, le=1_000_000)
    max_cost_usd: float | None = Field(default=None, ge=0.0, le=1000.0)
    max_wall_seconds: int | None = Field(default=None, ge=5, le=7200)
    max_tool_calls: int | None = Field(default=None, ge=1, le=50)
    max_steps: int | None = Field(default=None, ge=1, le=20)


class AgentRunCreate(BaseModel):
    engagement_id: str = Field(min_length=1, max_length=64)
    goal: str = Field(min_length=1, max_length=2000)
    planner_profile: str | None = Field(default=None, max_length=64)
    worker_profile: str | None = Field(default=None, max_length=64)
    reporter_profile: str | None = Field(default=None, max_length=64)
    skills: list[str] = Field(default_factory=list, max_length=5)
    budget: AgentBudgetIn = Field(default_factory=AgentBudgetIn)


class AgentStepOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    position: int
    tool: str
    target: str
    action_class: str
    rationale: str = ""
    status: str
    decision_verdict: str
    decision_rule: str = ""
    decision_reason: str = ""
    approval_required: bool = False
    run_id: str | None = None
    task_id: str | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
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


class AgentApprovalOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    agent_run_id: str
    step_id: str
    engagement_id: str
    status: str
    action: dict[str, Any] = Field(default_factory=dict)
    rationale: str = ""
    requested_at: datetime
    expires_at: datetime
    decided_at: datetime | None = None
    decided_by: str | None = None
    note: str = ""

    @field_serializer("requested_at", "expires_at")
    def _serialize_required(self, value: datetime) -> str:
        return _iso_utc(value) or ""

    @field_serializer("decided_at")
    def _serialize_decided(self, value: datetime | None) -> str | None:
        return _iso_utc(value)


class AgentEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ts: datetime
    kind: str
    message: str = ""
    details: dict[str, Any] = Field(default_factory=dict)

    @field_serializer("ts")
    def _serialize_ts(self, value: datetime) -> str:
        return _iso_utc(value) or ""


class AgentRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    engagement_id: str
    goal: str
    status: str
    planner_profile: str | None = None
    worker_profile: str | None = None
    reporter_profile: str | None = None
    skills: list[str] = Field(default_factory=list)
    budget: dict[str, Any] = Field(default_factory=dict)
    usage: dict[str, Any] = Field(default_factory=dict)
    plan: dict[str, Any] | None = None
    result: dict[str, Any] | None = None
    error: str | None = None
    cancel_requested: bool = False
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


class AgentRunDetailOut(AgentRunOut):
    steps: list[AgentStepOut] = Field(default_factory=list)
    approvals: list[AgentApprovalOut] = Field(default_factory=list)
    events: list[AgentEventOut] = Field(default_factory=list)


class AgentRunList(BaseModel):
    items: list[AgentRunOut]
    total: int


class AgentApprovalList(BaseModel):
    items: list[AgentApprovalOut]
    total: int


class ApprovalDecision(BaseModel):
    decision: str = Field(pattern="^(approve|deny)$")
    note: str = Field(default="", max_length=2000)


# --------------------------------------------------------------------------- coverage / OAST


class OpenApiImport(BaseModel):
    content: str = Field(min_length=1, max_length=2_000_000)


class CoverageImportOut(BaseModel):
    imported: int
    endpoints_total: int
    spec_version: str = ""


class CoverageEntryOut(BaseModel):
    method: str
    path: str
    source: str
    discovered: bool = False
    auth_required: bool | None = None
    operation_id: str | None = None
    summary: str = ""
    evidence_count: int = 0
    finding_count: int = 0
    verified_findings: int = 0
    max_severity: str | None = None
    status: str


class CoverageOut(BaseModel):
    engagement_id: str
    entries: list[CoverageEntryOut] = Field(default_factory=list)
    totals: dict[str, Any] = Field(default_factory=dict)


class OastTokenCreate(BaseModel):
    description: str = Field(default="", max_length=300)
    ttl_hours: int = Field(default=24, ge=1, le=168)


class OastCallbackOut(BaseModel):
    ts: str
    method: str
    path: str
    remote_ip: str
    evidence_id: str


class OastTokenOut(BaseModel):
    id: str
    engagement_id: str
    token: str
    description: str = ""
    created_by: str = ""
    created_at: str
    expires_at: str
    expired: bool
    callback_count: int = 0
    first_callback_at: str | None = None
    last_callback_at: str | None = None
    callbacks: list[OastCallbackOut] = Field(default_factory=list)
    callback_url: str


class OastTokenList(BaseModel):
    items: list[OastTokenOut]
    total: int


class OastCallbackAck(BaseModel):
    status: str = "ok"


# --------------------------------------------------------------------------- M5 workspace


class SkillOut(BaseModel):
    name: str
    title: str
    description: str = ""


class SkillList(BaseModel):
    items: list[SkillOut]
    total: int


class MemoryCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    content: str = Field(min_length=1, max_length=4000)
    pinned: bool = False


class MemoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    engagement_id: str
    title: str
    content: str
    pinned: bool = False
    created_by: str = ""
    created_at: datetime
    updated_at: datetime

    @field_serializer("created_at", "updated_at")
    def _serialize_stamps(self, value: datetime) -> str:
        return _iso_utc(value) or ""


class MemoryList(BaseModel):
    items: list[MemoryOut]
    total: int


class NotificationChannelCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    url: str = Field(min_length=8, max_length=1024)
    events: list[str] | None = None
    enabled: bool = True


class NotificationChannelUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    url: str | None = Field(default=None, min_length=8, max_length=1024)
    events: list[str] | None = None
    enabled: bool | None = None


class NotificationChannelOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    url: str
    events: list[str] = Field(default_factory=list)
    enabled: bool = True
    created_by: str = ""
    created_at: datetime
    updated_at: datetime

    @field_serializer("created_at", "updated_at")
    def _serialize_stamps(self, value: datetime) -> str:
        return _iso_utc(value) or ""


class NotificationChannelList(BaseModel):
    items: list[NotificationChannelOut]
    total: int
