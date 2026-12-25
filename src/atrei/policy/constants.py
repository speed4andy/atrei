"""Static policy constants: prohibited capabilities and the rule catalog."""

from __future__ import annotations

from typing import Any

# Risk tags that are categorically prohibited, regardless of scope, engagement status or
# operator approval. There is no override switch for these.
PROHIBITED_TAGS: frozenset[str] = frozenset(
    {
        "account_create",
        "account_modification",
        "account_takeover",
        "brute_force",
        "c2",
        "cloud_role_change",
        "credential_attack",
        "credential_stuffing",
        "data_destruction",
        "data_exfiltration",
        "destructive",
        "edr_bypass",
        "lateral_movement",
        "mass_delete",
        "password_reset",
        "password_spray",
        "persistence",
        "phishing",
        "pivot",
        "privilege_escalation",
        "prohibited_tool",
        "role_change",
        "shell_upload",
        "webshell",
    }
)

# Tool names that are never allowed to be invoked by an agent, regardless of claimed class.
PROHIBITED_TOOLS: frozenset[str] = frozenset(
    {
        "bettercap",
        "cobaltstrike",
        "evil-winrm",
        "hashcat",
        "hydra",
        "impacket",
        "john",
        "medusa",
        "mimikatz",
        "msfconsole",
        "msfvenom",
        "ncrack",
        "responder",
        "secretsdump",
        "setoolkit",
    }
)

STATE_CHANGING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "id": "safety.prohibited_tag",
        "verdict": "deny",
        "title": "Prohibited risk tag",
        "description": "Actions tagged with credential attacks, persistence, lateral movement, "
        "EDR evasion, destructive writes, account takeover or similar are always denied.",
    },
    {
        "id": "safety.prohibited_tool",
        "verdict": "deny",
        "title": "Prohibited tool",
        "description": (
            "Credential-cracking, exploitation-framework and C2 tooling is never invoked."
        ),
    },
    {
        "id": "safety.prohibited_action",
        "verdict": "deny",
        "title": "Prohibited action class",
        "description": "Actions explicitly classified as prohibited are always denied.",
    },
    {
        "id": "engagement.not_active",
        "verdict": "deny",
        "title": "Engagement must be active",
        "description": "No action runs unless its engagement is in the active state.",
    },
    {
        "id": "engagement.not_yet_valid",
        "verdict": "deny",
        "title": "Authorization window not started",
        "description": "Actions are denied before the engagement's valid_from timestamp.",
    },
    {
        "id": "engagement.expired",
        "verdict": "deny",
        "title": "Authorization window expired",
        "description": "Actions are denied after the engagement's valid_until timestamp.",
    },
    {
        "id": "scope.missing_target",
        "verdict": "deny",
        "title": "Target required",
        "description": "Every non-passive action must name a target inside the engagement scope.",
    },
    {
        "id": "scope.invalid_scope",
        "verdict": "deny",
        "title": "Invalid scope",
        "description": "If the engagement scope cannot be parsed, every action fails closed.",
    },
    {
        "id": "scope.out_of_scope",
        "verdict": "deny",
        "title": "Out-of-scope target",
        "description": (
            "Targets outside the scope, in exclusions, on disallowed ports or in always-blocked "
            "metadata/link-local ranges are denied."
        ),
    },
    {
        "id": "action.passive",
        "verdict": "allow",
        "title": "Passive action",
        "description": "Local processing or passive lookup for an in-scope target is allowed.",
    },
    {
        "id": "action.read_only",
        "verdict": "allow",
        "title": "Read-only probe",
        "description": "GET/HEAD-style probes against in-scope targets are allowed.",
    },
    {
        "id": "action.active_check",
        "verdict": "allow",
        "title": "Active non-destructive check",
        "description": (
            "Allowed automatically only when the engagement explicitly enables active checks."
        ),
    },
    {
        "id": "action.active_check_approval",
        "verdict": "ask",
        "title": "Active check needs approval",
        "description": (
            "Payload-bearing or scanning actions require operator approval while active checks "
            "are disabled for the engagement."
        ),
    },
    {
        "id": "action.state_changing",
        "verdict": "ask",
        "title": "State-changing action needs approval",
        "description": (
            "Any POST/PUT/PATCH/DELETE, file write or other state-changing action requires "
            "explicit per-call operator approval."
        ),
    },
    {
        "id": "policy.fail_closed",
        "verdict": "deny",
        "title": "Fail closed",
        "description": "Anything the engine cannot classify is denied.",
    },
]
