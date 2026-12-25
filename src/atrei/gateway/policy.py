"""Gateway policy: scope, validity window, metadata blocking and resolved-IP validation.

The gateway does not trust the runner, the worker or the model: every destination is re-checked
against the engagement scope in code, after DNS resolution, and the connection is pinned to a
validated address.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Network, IPv6Network

from atrei.gateway.config import GatewayConfig
from atrei.policy.scope import (
    ALWAYS_BLOCKED_NETWORKS,
    ScopeMatcher,
    always_blocked_reason,
    normalize_host,
    try_parse_ip,
)

IPNetwork = IPv4Network | IPv6Network

# Loopback is reachable from inside the gateway container itself, so it is never a valid egress
# destination - even when an engagement lists 127.0.0.0/8 or ::1 in scope.
GATEWAY_ALWAYS_BLOCKED_NETWORKS: tuple[IPNetwork, ...] = (
    *ALWAYS_BLOCKED_NETWORKS,
    IPv4Network("127.0.0.0/8"),
    IPv6Network("::1/128"),
)


@dataclass(frozen=True)
class GatewayDecision:
    allowed: bool
    rule_id: str
    reason: str
    host: str | None = None
    port: int | None = None
    resolved_ips: tuple[str, ...] = ()
    passive: bool = False


def _naive_utc(value: datetime) -> datetime:
    if value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


class GatewayPolicy:
    """Deterministic egress rules derived from an engagement scope and validity window."""

    def __init__(self, config: GatewayConfig) -> None:
        self.config = config
        self.matcher = ScopeMatcher(config.scope)
        self.passive_hosts: tuple[str, ...] = tuple(
            dict.fromkeys(h for h in (normalize_host(v) for v in config.passive_source_hosts) if h)
        )

    # ------------------------------------------------------------------ helpers

    def _base_denial(
        self, host: str | None, port: int | None, now: datetime | None
    ) -> GatewayDecision | None:
        config = self.config
        if config.engagement_status != "active":
            return GatewayDecision(
                False,
                "gateway.not_active",
                f"Engagement status is '{config.engagement_status}'; egress requires 'active'.",
                host,
                port,
            )
        current = _naive_utc(now or datetime.now(UTC))
        if config.valid_from is not None and current < _naive_utc(config.valid_from):
            return GatewayDecision(
                False,
                "gateway.not_yet_valid",
                "The engagement authorization window has not started yet.",
                host,
                port,
            )
        if config.valid_until is not None and current > _naive_utc(config.valid_until):
            return GatewayDecision(
                False,
                "gateway.expired",
                "The engagement authorization window has expired.",
                host,
                port,
            )
        return None

    def is_passive_host(self, host: str) -> bool:
        normalized = normalize_host(host)
        return any(
            normalized == allowed or normalized.endswith("." + allowed)
            for allowed in self.passive_hosts
        )

    # ------------------------------------------------------------------ decisions

    def check_dns(self, host: str, *, now: datetime | None = None) -> GatewayDecision:
        normalized = normalize_host(host)
        denial = self._base_denial(normalized or None, None, now)
        if denial is not None:
            return denial
        if not normalized:
            return GatewayDecision(False, "gateway.invalid_target", "Empty DNS name.", None)
        if try_parse_ip(normalized) is not None:
            return GatewayDecision(
                False,
                "gateway.dns_literal",
                "The gateway DNS resolver does not answer queries for IP literals.",
                normalized,
            )
        if self.is_passive_host(normalized):
            return GatewayDecision(
                True,
                "gateway.passive_source",
                f"{normalized} is a configured passive-recon source.",
                normalized,
                passive=True,
            )
        check = self.matcher.match_host(normalized, None)
        if not check.allowed:
            return GatewayDecision(False, "gateway.scope_denied", check.reason, normalized)
        return GatewayDecision(
            True, "gateway.allowed", f"{normalized} is inside the engagement scope.", normalized
        )

    def check_host(
        self,
        host: str,
        port: int,
        *,
        method: str | None = None,
        now: datetime | None = None,
    ) -> GatewayDecision:
        normalized = normalize_host(host)
        denial = self._base_denial(normalized or None, port, now)
        if denial is not None:
            return denial
        if not normalized:
            return GatewayDecision(
                False, "gateway.invalid_target", "Empty target host.", None, port
            )
        if self.is_passive_host(normalized):
            if port not in (80, 443):
                return GatewayDecision(
                    False,
                    "gateway.scope_denied",
                    f"passive-recon sources may only be reached on ports 80/443 (requested {port})",
                    normalized,
                    port,
                )
            return GatewayDecision(
                True,
                "gateway.passive_source",
                f"{normalized} is a configured passive-recon source (public port {port}).",
                normalized,
                port,
                passive=True,
            )
        check = self.matcher.match_host(normalized, port)
        if not check.allowed:
            return GatewayDecision(False, "gateway.scope_denied", check.reason, normalized, port)
        return GatewayDecision(
            True,
            "gateway.allowed",
            f"{normalized}:{port} is inside the engagement scope.",
            normalized,
            port,
        )

    def check_resolved(
        self,
        host: str,
        port: int | None,
        ips: list[str],
        *,
        passive: bool = False,
        now: datetime | None = None,
    ) -> GatewayDecision:
        normalized = normalize_host(host) or host
        denial = self._base_denial(normalized or None, port, now)
        if denial is not None:
            return denial
        if not ips:
            return GatewayDecision(
                False,
                "gateway.dns_no_records",
                f"No addresses were resolved for {normalized}.",
                normalized,
                port,
                passive=passive,
            )

        validated: list[str] = []
        for raw in ips:
            try:
                ip = try_parse_ip(raw)
            except (ValueError, TypeError):
                ip = None
            if ip is None:
                return GatewayDecision(
                    False,
                    "gateway.dns_invalid",
                    f"Resolver returned an invalid address for {normalized}.",
                    normalized,
                    port,
                    passive=passive,
                )
            ip_text = str(ip)
            blocked = always_blocked_reason(ip)
            if blocked is None and ip.is_loopback:
                blocked = f"{ip} is a loopback address and can never be reached via the gateway"
            if blocked is None:
                for network in GATEWAY_ALWAYS_BLOCKED_NETWORKS:
                    if ip.version == network.version and ip in network:
                        blocked = f"{ip} is inside the always-blocked range {network}"
                        break
            if blocked is not None:
                return GatewayDecision(
                    False,
                    "gateway.always_blocked",
                    f"Resolved address for {normalized} is blocked: {blocked}.",
                    normalized,
                    port,
                    (ip_text,),
                    passive,
                )

            if passive:
                if not ip.is_global:
                    return GatewayDecision(
                        False,
                        "gateway.resolved_ip_denied",
                        f"Passive-recon source {normalized} resolved to non-public address {ip}.",
                        normalized,
                        port,
                        (ip_text,),
                        passive,
                    )
                validated.append(ip_text)
                continue

            if any(
                ip.version == net.version and ip in net for net in self.matcher.excluded_networks
            ):
                return GatewayDecision(
                    False,
                    "gateway.resolved_ip_denied",
                    f"Resolved address {ip} for {normalized} is excluded by the engagement scope.",
                    normalized,
                    port,
                    (ip_text,),
                    passive,
                )
            in_scope_ip = any(
                ip.version == net.version and ip in net for net in self.matcher.included_networks
            )
            if not in_scope_ip and not ip.is_global:
                return GatewayDecision(
                    False,
                    "gateway.resolved_ip_denied",
                    (
                        f"Resolved address {ip} for {normalized} is private/non-global and is not "
                        "covered by the engagement's in-scope IP ranges."
                    ),
                    normalized,
                    port,
                    (ip_text,),
                    passive,
                )
            validated.append(ip_text)

        return GatewayDecision(
            True,
            "gateway.allowed",
            f"Resolved addresses for {normalized} are permitted by the engagement scope.",
            normalized,
            port,
            tuple(validated),
            passive,
        )


def pick_ip(resolved_ips: tuple[str, ...] | list[str]) -> str:
    """Prefer an IPv4 address (better compatibility with legacy scanners), else the first."""
    for value in resolved_ips:
        ip = try_parse_ip(value)
        if ip is not None and ip.version == 4:
            return str(ip)
    return str(try_parse_ip(resolved_ips[0]))
