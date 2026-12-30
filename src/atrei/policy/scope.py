"""Scope matching: domains, wildcards, IPs/CIDRs, ports and exclusions.

Always-blocked destinations (cloud metadata endpoints, link-local, unspecified, multicast and
broadcast ranges) can never be part of a scope.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from urllib.parse import urlsplit

from atrei.policy.models import ScopeSpec

IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network

DEFAULT_PORTS: tuple[int, ...] = (80, 443)

ALWAYS_BLOCKED_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
)

ALWAYS_BLOCKED_IPS: frozenset[IPAddress] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)

ALWAYS_BLOCKED_HOSTS: frozenset[str] = frozenset(
    {
        "instance-data",
        "metadata.azure.com",
        "metadata.azure.internal",
        "metadata.google.internal",
        "metadata.goog",
    }
)


@dataclass(frozen=True)
class ScopeCheck:
    allowed: bool
    reason: str
    host: str | None = None
    port: int | None = None
    ip: IPAddress | None = None


def try_parse_ip(value: str) -> IPAddress | None:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    # Treat IPv4-mapped IPv6 addresses (::ffff:169.254.169.254) as their IPv4 equivalent so
    # always-blocked ranges cannot be bypassed through the mapped representation.
    if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def normalize_domain_rule(rule: str) -> str:
    """Normalize a domain scope rule. Supports exact hosts and leading ``*.`` wildcards."""
    value = rule.strip().lower().rstrip(".")
    if not value:
        raise ValueError("domain rule must not be empty")
    if "://" in value or "/" in value or "@" in value or ":" in value:
        raise ValueError(f"domain rule '{rule}' must be a bare hostname or wildcard")
    wildcard = value.startswith("*.")
    body = value[2:] if wildcard else value
    if not body:
        raise ValueError(f"domain rule '{rule}' is missing a hostname")
    if "*" in body:
        raise ValueError(f"wildcards are only supported as a leading '*.' in '{rule}'")
    if any(ch.isspace() for ch in body):
        raise ValueError(f"domain rule '{rule}' must not contain whitespace")
    labels = body.split(".")
    if any(not label for label in labels):
        raise ValueError(f"domain rule '{rule}' has an empty label")
    for label in labels:
        if label.startswith("-") or label.endswith("-"):
            raise ValueError(f"domain rule '{rule}' has a label starting or ending with '-'")
        if len(label) > 63:
            raise ValueError(f"domain rule '{rule}' has a label longer than 63 characters")
    try:
        ascii_body = body.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"domain rule '{rule}' is not a valid IDN") from exc
    if try_parse_ip(ascii_body) is not None:
        raise ValueError(f"'{rule}' is an IP address; use the IP/CIDR scope instead")
    return ("*." if wildcard else "") + ascii_body


def normalize_host(host: str) -> str:
    value = host.strip().lower().rstrip(".")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if not value:
        return ""
    if try_parse_ip(value) is not None:
        return str(try_parse_ip(value))
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError:
        return value


def host_port(host: str, port: int | str) -> str:
    """Render ``host:port``, bracketing IPv6 literals."""
    rendered = f"[{host}]" if ":" in host else host
    return f"{rendered}:{port}"


def always_blocked_reason(ip: IPAddress) -> str | None:
    if ip in ALWAYS_BLOCKED_IPS:
        return f"{ip} is a cloud metadata address and is always blocked"
    for network in ALWAYS_BLOCKED_NETWORKS:
        if ip.version == network.version and ip in network:
            return f"{ip} is inside the always-blocked range {network}"
    return None


def _domain_matches(rule: str, host: str) -> bool:
    if rule.startswith("*."):
        base = rule[2:]
        return host.endswith("." + base) and len(host) > len(base) + 1
    return host == rule


def _parse_port(value: str) -> int:
    if not value.isdigit():
        raise ValueError(f"invalid port '{value}'")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError(f"port {port} out of range")
    return port


def parse_target(target: str, port_hint: int | None = None) -> tuple[str, int | None]:
    """Extract ``(host, port)`` from a URL or bare ``host[:port]`` target.

    Raises ``ValueError`` for malformed targets and for URLs with embedded userinfo.
    """
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in target):
        raise ValueError("target must not contain control characters")
    raw = target.strip()
    if not raw:
        raise ValueError("empty target")
    if any(ch.isspace() for ch in raw):
        raise ValueError("target must not contain whitespace")

    if "://" in raw:
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError("only http and https URLs are supported")
        if parts.username is not None or parts.password is not None:
            raise ValueError("userinfo in URLs is not allowed")
        host = parts.hostname
        if not host:
            raise ValueError("URL has no hostname")
        try:
            url_port = parts.port
        except ValueError as exc:
            raise ValueError("invalid port in URL") from exc
        if url_port is not None and not 1 <= url_port <= 65535:
            raise ValueError("invalid port in URL")
        default_port = 443 if scheme == "https" else 80
        url_effective_port = url_port if url_port is not None else default_port
        # The action port may confirm the URL's port but must never override it: otherwise a
        # scope allowing :8080 could be bypassed by labelling an https:// (443) URL as 8080.
        if port_hint is not None and port_hint != url_effective_port:
            raise ValueError("port conflicts with the URL port")
        return normalize_host(host), url_effective_port

    target_port: int | None = None
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            raise ValueError("unterminated IPv6 literal")
        host = raw[1:end]
        rest = raw[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError("invalid target")
            target_port = _parse_port(rest[1:])
    elif raw.count(":") == 1:
        host, port_text = raw.rsplit(":", 1)
        if not host:
            raise ValueError("missing host")
        target_port = _parse_port(port_text)
    else:
        host = raw

    if port_hint is not None and target_port is not None and port_hint != target_port:
        raise ValueError("port conflicts with the target port")
    effective_port = port_hint if port_hint is not None else target_port
    normalized = normalize_host(host)
    if not normalized:
        raise ValueError("missing host")
    return normalized, effective_port


class ScopeMatcher:
    """Deny-by-default matcher over a :class:`ScopeSpec`."""

    def __init__(self, spec: ScopeSpec) -> None:
        self.spec = spec
        self.included_domains = [normalize_domain_rule(d) for d in spec.domains]
        self.excluded_domains = [normalize_domain_rule(d) for d in spec.excluded_domains]
        self.included_networks: list[IPNetwork] = [
            ipaddress.ip_network(entry, strict=False) for entry in spec.ips
        ]
        self.excluded_networks: list[IPNetwork] = [
            ipaddress.ip_network(entry, strict=False) for entry in spec.excluded_ips
        ]
        self.allowed_ports: frozenset[int] = frozenset(spec.ports or DEFAULT_PORTS)
        if any(not 1 <= p <= 65535 for p in self.allowed_ports):
            raise ValueError("allowed ports must be between 1 and 65535")

    def match_host(self, host: str, port: int | None = None) -> ScopeCheck:
        normalized = normalize_host(host)
        if not normalized:
            return ScopeCheck(False, "empty host")
        ip = try_parse_ip(normalized)
        if ip is not None:
            blocked = always_blocked_reason(ip)
            if blocked:
                return ScopeCheck(False, blocked, normalized, port, ip)
            if any(ip.version == net.version and ip in net for net in self.excluded_networks):
                return ScopeCheck(False, f"IP {ip} is excluded by scope", normalized, port, ip)
            if not any(ip.version == net.version and ip in net for net in self.included_networks):
                return ScopeCheck(False, f"IP {ip} is not in scope", normalized, port, ip)
        else:
            if any(
                normalized == blocked or normalized.endswith("." + blocked)
                for blocked in ALWAYS_BLOCKED_HOSTS
            ):
                return ScopeCheck(
                    False,
                    f"{normalized} is a cloud metadata host and is always blocked",
                    normalized,
                    port,
                )
            if any(_domain_matches(rule, normalized) for rule in self.excluded_domains):
                return ScopeCheck(
                    False, f"domain {normalized} is excluded by scope", normalized, port
                )
            if not any(_domain_matches(rule, normalized) for rule in self.included_domains):
                return ScopeCheck(False, f"domain {normalized} is not in scope", normalized, port)

        if port is not None:
            if not 1 <= port <= 65535:
                return ScopeCheck(False, f"invalid port {port}", normalized, port, ip)
            if port not in self.allowed_ports:
                allowed = ", ".join(str(p) for p in sorted(self.allowed_ports))
                return ScopeCheck(
                    False, f"port {port} is not allowed (allowed: {allowed})", normalized, port, ip
                )
        return ScopeCheck(True, f"{normalized} is in scope", normalized, port, ip)

    def check_target(self, target: str, port: int | None = None) -> ScopeCheck:
        try:
            host, effective_port = parse_target(target, port_hint=port)
        except ValueError as exc:
            return ScopeCheck(False, f"invalid target: {exc}")
        return self.match_host(host, effective_port)
