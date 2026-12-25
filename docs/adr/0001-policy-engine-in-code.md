# 0001 — Policy engine in code, not in prompts

- **Status:** accepted (M0)
- **Date:** 2026-12-25

## Context

Autonomous security agents in the wild (including ARTEX-class tools) rely on prompt instructions
and a small regex deny-list, default-allow approvals and model judgement for scope. Prompt
injection through target content has led to remote code execution. We need a decision layer that
cannot be talked out of its boundaries by a model or a malicious web page.

## Decision

Every proposed action is normalized and evaluated by a deterministic Python policy engine before
execution. It returns `ALLOW`, `ASK` or `DENY` with a stable `rule_id`, reason and effective
action class. Rules are ordered and fail closed; prohibited tags/tools/classes are denied before
scope; state-changing actions always `ASK`; active checks are `ALLOW` only when the engagement
explicitly permits them; scope is deny-by-default with exclusions taking precedence. Unknown
inputs are treated conservatively.

The LLM (from M3) only proposes structured actions. It never computes scope membership or
verdicts. Prohibited capabilities (credential attacks, persistence, lateral movement, destructive
actions) are not implemented as tools at all.

## Consequences

- Boundaries are unit- and property-testable without a model.
- The engine can be reused by the API, CLI, worker runner and egress gateway policy.
- Some legitimate invasive testing stays manual (`needs_manual_verification`); this is intentional.
