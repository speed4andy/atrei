"""Engagement validation, scope normalization and status transitions."""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

from atrei.db.models import Engagement
from atrei.policy.constants import PROHIBITED_TOOLS
from atrei.policy.models import PolicyContext, ScopeSpec
from atrei.policy.scope import (
    ALWAYS_BLOCKED_IPS,
    ALWAYS_BLOCKED_NETWORKS,
    normalize_domain_rule,
)

ENGAGEMENT_STATUSES: tuple[str, ...] = ("draft", "active", "paused", "completed", "archived")

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "draft": frozenset({"active", "archived"}),
    "active": frozenset({"paused", "completed"}),
    "paused": frozenset({"active", "completed", "archived"}),
    "completed": frozenset({"archived"}),
    "archived": frozenset(),
}

EDITABLE_STATUSES: frozenset[str] = frozenset({"draft", "active", "paused"})

# Tools an engagement may permit for active checks. Anything else (e.g. credential crackers or
# C2 frameworks) is rejected at configuration time as well as at policy evaluation time.
SUPPORTED_SCANNERS: frozenset[str] = frozenset(
    {
        "amass",
        "bbot",
        "curl",
        "dalfox",
        "dig",
        "dnsx",
        "ffuf",
        "gobuster",
        "httpx",
        "http",
        "jwt_tool",
        "katana",
        "naabu",
        "nikto",
        "nmap",
        "nuclei",
        "sqlmap",
        "subfinder",
        "tlscheck",
        "wafw00f",
        "whatweb",
        "wget",
        "wpscan",
    }
)


def ensure_iso_window(valid_from: datetime, valid_until: datetime) -> tuple[datetime, datetime]:
    """Normalize timestamps to naive UTC datetimes and require a non-empty window."""

    def _naive(value: datetime) -> datetime:
        if value.tzinfo is not None:
            return value.astimezone(UTC).replace(tzinfo=None)
        return value

    start, end = _naive(valid_from), _naive(valid_until)
    if end <= start:
        raise ValueError("valid_until must be after valid_from")
    return start, end


def normalize_domains(values: list[str]) -> list[str]:
    normalized: list[str] = []
    for value in values:
        rule = normalize_domain_rule(value)
        if rule not in normalized:
            normalized.append(rule)
    return normalized


def normalize_ip_networks(values: list[str]) -> list[str]:
    normalized: list[str] = []
    for value in values:
        try:
            network = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid IP/CIDR '{value}': {exc}") from exc
        if isinstance(network.network_address, ipaddress.IPv6Address) and (
            network.network_address.ipv4_mapped is not None
        ):
            raise ValueError(f"IPv4-mapped IPv6 entry '{value}' is not allowed; use the IPv4 CIDR")
        for blocked in ALWAYS_BLOCKED_NETWORKS:
            if network.version == blocked.version and network.overlaps(blocked):
                raise ValueError(
                    f"'{value}' overlaps the always-blocked metadata/link-local range {blocked}"
                )
        for blocked_ip in ALWAYS_BLOCKED_IPS:
            if network.version == blocked_ip.version and blocked_ip in network:
                raise ValueError(f"'{value}' contains the always-blocked address {blocked_ip}")
        rendered = str(network)
        if rendered not in normalized:
            normalized.append(rendered)
    return normalized


def normalize_ports(values: list[int]) -> list[int]:
    ports: set[int] = set()
    for port in values:
        if not 1 <= port <= 65535:
            raise ValueError(f"port {port} is out of range (1-65535)")
        ports.add(port)
    return sorted(ports)


def validate_engagement_fields(
    *,
    in_scope_domains: list[str],
    in_scope_ips: list[str],
    allowed_ports: list[int],
    excluded_domains: list[str],
    excluded_ips: list[str],
    valid_from: datetime,
    valid_until: datetime,
    authorization_ref: str,
    authorized_by: str,
    allowed_tools: list[str] | None = None,
) -> dict[str, Any]:
    """Validate and normalize all engagement fields. Raises ``ValueError`` with a clear reason."""
    start, end = ensure_iso_window(valid_from, valid_until)
    reference = authorization_ref.strip()
    signer = authorized_by.strip()
    if not reference:
        raise ValueError("authorization_ref (written authorization reference) is required")
    if not signer:
        raise ValueError("authorized_by (who authorized the engagement) is required")

    tools: list[str] = []
    for tool in allowed_tools or []:
        name = tool.strip().lower()
        if not name:
            continue
        if name in PROHIBITED_TOOLS:
            raise ValueError(f"tool '{name}' is categorically prohibited")
        if name not in SUPPORTED_SCANNERS:
            raise ValueError(f"tool '{name}' is not a supported assessment tool")
        if name not in tools:
            tools.append(name)

    return {
        "in_scope_domains": normalize_domains(in_scope_domains),
        "in_scope_ips": normalize_ip_networks(in_scope_ips),
        "allowed_ports": normalize_ports(allowed_ports),
        "excluded_domains": normalize_domains(excluded_domains),
        "excluded_ips": normalize_ip_networks(excluded_ips),
        "allowed_tools": tools,
        "valid_from": start,
        "valid_until": end,
        "authorization_ref": reference,
        "authorized_by": signer,
    }


def validate_for_activation(engagement: Engagement, *, now: datetime | None = None) -> None:
    if not engagement.authorization_ref.strip() or not engagement.authorized_by.strip():
        raise ValueError("an authorization record (reference and authorizer) is required")
    if not engagement.in_scope_domains and not engagement.in_scope_ips:
        raise ValueError("at least one in-scope domain or IP/CIDR is required before activation")
    current = now or datetime.now(UTC).replace(tzinfo=None)
    if engagement.valid_until <= current:
        raise ValueError("the authorization window has already expired")


def transition_status(
    engagement: Engagement, new_status: str, *, now: datetime | None = None
) -> None:
    current = engagement.status
    if new_status == current:
        return
    if new_status not in ENGAGEMENT_STATUSES:
        raise ValueError(f"unknown engagement status '{new_status}'")
    if new_status not in ALLOWED_TRANSITIONS.get(current, frozenset()):
        allowed = ", ".join(sorted(ALLOWED_TRANSITIONS.get(current, frozenset()))) or "none"
        raise ValueError(
            f"cannot transition engagement from '{current}' to '{new_status}' (allowed: {allowed})"
        )
    if new_status == "active":
        validate_for_activation(engagement, now=now)
    engagement.status = new_status


def scope_spec_from_engagement(engagement: Engagement) -> ScopeSpec:
    return ScopeSpec(
        domains=list(engagement.in_scope_domains or []),
        ips=list(engagement.in_scope_ips or []),
        ports=list(engagement.allowed_ports or []),
        excluded_domains=list(engagement.excluded_domains or []),
        excluded_ips=list(engagement.excluded_ips or []),
        allow_active_checks=bool(engagement.allow_active_checks),
    )


def policy_context_from_engagement(
    engagement: Engagement, *, now: datetime | None = None
) -> PolicyContext:
    return PolicyContext(
        scope=scope_spec_from_engagement(engagement),
        engagement_status=engagement.status,
        valid_from=engagement.valid_from,
        valid_until=engagement.valid_until,
        now=now or datetime.now(UTC),
        engagement_id=engagement.id,
    )
