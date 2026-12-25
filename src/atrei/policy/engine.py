"""The policy engine: deterministic ALLOW / ASK / DENY decisions.

The engine is the single authority on whether a proposed action may run. Language models only
propose actions; they can never approve them. The evaluation order is:

1. prohibited risk tags / tools / action class (hard deny, no override)
2. engagement status and validity window
3. HTTP method escalation
4. scope matching (deny-by-default, exclusions, always-blocked ranges)
5. per-class verdicts
"""

from __future__ import annotations

from datetime import UTC, datetime

from atrei.policy.constants import (
    DEFAULT_RULES,
    PROHIBITED_TAGS,
    PROHIBITED_TOOLS,
    STATE_CHANGING_METHODS,
)
from atrei.policy.models import (
    Action,
    ActionClass,
    PolicyContext,
    PolicyDecision,
    Verdict,
)
from atrei.policy.scope import ScopeMatcher


def _naive_utc(value: datetime) -> datetime:
    if value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


def _decision(
    verdict: Verdict,
    rule_id: str,
    reason: str,
    action_class: ActionClass,
    **metadata: object,
) -> PolicyDecision:
    return PolicyDecision(
        verdict=verdict,
        rule_id=rule_id,
        reason=reason,
        action_class=action_class,
        requires_approval=verdict == Verdict.ASK,
        metadata={k: v for k, v in metadata.items() if v is not None},
    )


class PolicyEngine:
    """Evaluates proposed actions against a scope and engagement context."""

    def __init__(self) -> None:
        self.rules = list(DEFAULT_RULES)

    def evaluate(self, action: Action, ctx: PolicyContext) -> PolicyDecision:
        tags = {tag.strip().lower() for tag in action.risk_tags if tag and tag.strip()}
        tool = action.tool.strip().lower() or "unknown"
        declared_class = action.action_class

        # 1. Hard prohibitions (never overridable).
        bad_tags = sorted(tags & PROHIBITED_TAGS)
        if bad_tags:
            return _decision(
                Verdict.DENY,
                "safety.prohibited_tag",
                f"Prohibited risk tag(s): {', '.join(bad_tags)}.",
                declared_class,
                tool=tool,
                tags=bad_tags,
            )
        if tool in PROHIBITED_TOOLS:
            return _decision(
                Verdict.DENY,
                "safety.prohibited_tool",
                f"Tool '{tool}' is prohibited.",
                declared_class,
                tool=tool,
            )
        if declared_class == ActionClass.PROHIBITED:
            return _decision(
                Verdict.DENY,
                "safety.prohibited_action",
                "The action is classified as prohibited.",
                declared_class,
                tool=tool,
            )

        # 2. Engagement status and validity window.
        if ctx.engagement_status != "active":
            return _decision(
                Verdict.DENY,
                "engagement.not_active",
                f"Engagement status is '{ctx.engagement_status}'; actions require 'active'.",
                declared_class,
                tool=tool,
            )
        now = _naive_utc(ctx.now)
        if ctx.valid_from is not None and now < _naive_utc(ctx.valid_from):
            return _decision(
                Verdict.DENY,
                "engagement.not_yet_valid",
                "The engagement authorization window has not started yet.",
                declared_class,
                tool=tool,
            )
        if ctx.valid_until is not None and now > _naive_utc(ctx.valid_until):
            return _decision(
                Verdict.DENY,
                "engagement.expired",
                "The engagement authorization window has expired.",
                declared_class,
                tool=tool,
            )

        # 3. Method escalation: state-changing HTTP verbs can never run as passive/read-only.
        effective_class = declared_class
        method = (action.method or "").strip().upper() or None
        escalated = False
        if method in STATE_CHANGING_METHODS and effective_class not in {
            ActionClass.STATE_CHANGING,
            ActionClass.PROHIBITED,
        }:
            effective_class = ActionClass.STATE_CHANGING
            escalated = True

        # 4. Scope matching.
        try:
            matcher = ScopeMatcher(ctx.scope)
        except ValueError as exc:
            return _decision(
                Verdict.DENY,
                "scope.invalid_scope",
                f"Engagement scope is invalid: {exc}",
                effective_class,
                tool=tool,
            )

        target = action.target.strip() if action.target else None
        if target:
            check = matcher.check_target(target, port=action.port)
            if not check.allowed:
                return _decision(
                    Verdict.DENY,
                    "scope.out_of_scope",
                    check.reason,
                    effective_class,
                    tool=tool,
                    target=target,
                )
        elif effective_class != ActionClass.PASSIVE:
            return _decision(
                Verdict.DENY,
                "scope.missing_target",
                "Action requires a target inside the engagement scope.",
                effective_class,
                tool=tool,
            )

        # 5. Class verdicts.
        if effective_class == ActionClass.PASSIVE:
            return _decision(
                Verdict.ALLOW,
                "action.passive",
                "Passive action.",
                effective_class,
                tool=tool,
                target=target,
            )
        if effective_class == ActionClass.READ_ONLY_PROBE:
            return _decision(
                Verdict.ALLOW,
                "action.read_only",
                "Read-only probe against an in-scope target.",
                effective_class,
                tool=tool,
                target=target,
            )
        if effective_class == ActionClass.ACTIVE_CHECK:
            if escalated:
                return _decision(
                    Verdict.ASK,
                    "action.state_changing",
                    f"HTTP {method} can change state; explicit operator approval is required.",
                    effective_class,
                    tool=tool,
                    target=target,
                )
            if ctx.scope.allow_active_checks:
                return _decision(
                    Verdict.ALLOW,
                    "action.active_check",
                    "Active non-destructive check allowed by the engagement profile.",
                    effective_class,
                    tool=tool,
                    target=target,
                )
            return _decision(
                Verdict.ASK,
                "action.active_check_approval",
                "Active checks are not enabled for this engagement; operator approval required.",
                effective_class,
                tool=tool,
                target=target,
            )
        if effective_class == ActionClass.STATE_CHANGING:
            return _decision(
                Verdict.ASK,
                "action.state_changing",
                "Action can change state; explicit operator approval is required for every call.",
                effective_class,
                tool=tool,
                target=target,
            )
        return _decision(
            Verdict.DENY,
            "policy.fail_closed",
            "Unclassified action; failing closed.",
            effective_class,
            tool=tool,
            target=target,
        )
