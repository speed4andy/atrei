"""Policy engine: deterministic, code-enforced decisions for every agent action."""

from atrei.policy.classify import ShellClassification, classify_http, classify_shell
from atrei.policy.constants import DEFAULT_RULES, PROHIBITED_TAGS, PROHIBITED_TOOLS
from atrei.policy.engine import PolicyEngine
from atrei.policy.models import (
    Action,
    ActionClass,
    PolicyContext,
    PolicyDecision,
    ScopeSpec,
    Verdict,
)
from atrei.policy.scope import ScopeMatcher, normalize_domain_rule

__all__ = [
    "DEFAULT_RULES",
    "PROHIBITED_TAGS",
    "PROHIBITED_TOOLS",
    "Action",
    "ActionClass",
    "PolicyContext",
    "PolicyDecision",
    "PolicyEngine",
    "ScopeMatcher",
    "ScopeSpec",
    "ShellClassification",
    "Verdict",
    "classify_http",
    "classify_shell",
    "normalize_domain_rule",
]
