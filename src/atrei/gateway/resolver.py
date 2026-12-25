"""DNS resolution used by the gateway for pinned, validated outbound connections."""

from __future__ import annotations

import asyncio
import ipaddress

import dns.asyncresolver
import dns.exception
import dns.resolver

from atrei.gateway.config import GatewayConfig
from atrei.policy.scope import normalize_host, try_parse_ip


class ResolverError(RuntimeError):
    """Raised when DNS resolution fails (as opposed to returning no records)."""


def _system_nameservers() -> list[str]:
    try:
        resolver = dns.resolver.Resolver(configure=True)
        servers = [str(ipaddress.ip_address(str(server))) for server in resolver.nameservers]
    except Exception:
        servers = []
    return servers


class GatewayResolver:
    """Resolve names through configured upstream DNS servers, with optional static mappings.

    The proxy resolves names itself and connects only to an address that was validated by the
    policy after resolution; this prevents DNS rebinding between a check and a connection.
    """

    def __init__(self, config: GatewayConfig) -> None:
        self.timeout = config.dns_timeout_seconds
        self.static_hosts: dict[str, str] = {}
        for name, value in config.static_hosts.items():
            host = normalize_host(name)
            try:
                ip = ipaddress.ip_address(value.strip())
            except ValueError as exc:
                raise ValueError(
                    f"static host '{name}' must map to an IP address, got '{value}'"
                ) from exc
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if host:
                self.static_hosts[host] = str(ip)
        self.upstream: list[str] = list(config.upstream_dns) or _system_nameservers()
        if not self.static_hosts and not self.upstream:
            raise ValueError("gateway has no upstream DNS servers configured")

    async def resolve_raw(self, host: str) -> list[str]:
        """Return all resolved addresses for ``host`` (IPv4 and IPv6), without policy checks."""
        normalized = normalize_host(host)
        literal = try_parse_ip(normalized)
        if literal is not None:
            return [str(literal)]
        if normalized in self.static_hosts:
            return [self.static_hosts[normalized]]
        if not self.upstream:
            raise ResolverError("no upstream DNS servers available")

        addresses: list[str] = []
        errors: list[str] = []
        for rdtype in ("A", "AAAA"):
            found, error = await self._query(normalized, rdtype)
            for address in found:
                if address not in addresses:
                    addresses.append(address)
            if error:
                errors.append(f"{rdtype}: {error}")
        if not addresses and errors:
            raise ResolverError("; ".join(errors))
        return addresses

    async def _query(self, host: str, rdtype: str) -> tuple[list[str], str | None]:
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = self.upstream
        resolver.port = 53
        resolver.timeout = self.timeout
        resolver.lifetime = self.timeout
        try:
            answer = await asyncio.wait_for(
                resolver.resolve(host, rdtype, raise_on_no_answer=False, lifetime=self.timeout),
                timeout=self.timeout + 1.0,
            )
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return [], None
        except (dns.exception.DNSException, TimeoutError, OSError) as exc:
            return [], f"{type(exc).__name__}: {exc}"

        if answer.rrset is None:
            return [], None
        addresses: list[str] = []
        for rdata in answer:
            text = rdata.to_text()
            parsed = try_parse_ip(text)
            if parsed is None:
                continue
            rendered = str(parsed)
            if rendered not in addresses:
                addresses.append(rendered)
        return addresses, None
