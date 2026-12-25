"""Policy evaluation endpoint and the rule catalog."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request, status

from atrei.api.deps import AuditDep, CurrentAuth, DbSession
from atrei.api.schemas import (
    PolicyCheckRequest,
    PolicyDecisionOut,
    PolicyRulesResponse,
    default_rules_payload,
)
from atrei.db.models import Engagement
from atrei.policy.constants import PROHIBITED_TAGS, PROHIBITED_TOOLS
from atrei.policy.models import PolicyContext, ScopeSpec
from atrei.policy.scope import ScopeMatcher
from atrei.services.engagements import policy_context_from_engagement

router = APIRouter(prefix="/policy", tags=["policy"])


@router.get("/rules", response_model=PolicyRulesResponse)
def get_policy_rules(_auth: CurrentAuth) -> PolicyRulesResponse:
    return PolicyRulesResponse(
        rules=default_rules_payload(),
        prohibited_tags=sorted(PROHIBITED_TAGS),
        prohibited_tools=sorted(PROHIBITED_TOOLS),
    )


@router.post("/check", response_model=PolicyDecisionOut)
def check_policy(
    payload: PolicyCheckRequest,
    request: Request,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> PolicyDecisionOut:
    if payload.engagement_id is not None:
        engagement = db.get(Engagement, payload.engagement_id)
        if engagement is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Engagement not found"
            )
        context = policy_context_from_engagement(engagement, now=payload.now)
    else:
        raw_scope = payload.scope or ScopeSpec()
        try:
            # Validate before evaluation so malformed scope input is rejected consistently.
            ScopeMatcher(raw_scope)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Invalid scope: {exc}",
            ) from exc
        context = PolicyContext(
            scope=raw_scope,
            engagement_status=payload.engagement_status,
            valid_from=payload.valid_from,
            valid_until=payload.valid_until,
            now=payload.now or datetime.now(UTC),
        )

    engine = request.app.state.policy_engine
    decision = engine.evaluate(payload.action, context)
    audit.record(
        auth.user.username,
        "policy.checked",
        subject=payload.engagement_id,
        details={
            "tool": payload.action.tool,
            "target": payload.action.target,
            "action_class": decision.action_class.value,
            "verdict": decision.verdict.value,
            "rule_id": decision.rule_id,
        },
    )
    return PolicyDecisionOut.model_validate(decision.model_dump())
