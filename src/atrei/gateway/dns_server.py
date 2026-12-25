"""Scope-enforcing DNS resolver for sandboxed workers (UDP and TCP).

The gateway is the only DNS server configured for worker containers. It answers only A/AAAA
queries for names permitted by the engagement scope (or explicitly configured passive-recon
sources), validates every resolved address against the always-blocked metadata/loopback ranges
and scope exclusions, and never answers with a blocked address. Denied names return NXDOMAIN so
the sandbox cannot use DNS for exfiltration or internal discovery.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket

import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from atrei.gateway.config import GatewayConfig
from atrei.gateway.decision_log import DecisionLog
from atrei.gateway.limiter import RateLimiter, RateLimitExceeded
from atrei.gateway.policy import GatewayPolicy
from atrei.gateway.resolver import GatewayResolver, ResolverError
from atrei.policy.scope import normalize_host


class GatewayDnsServer:
    def __init__(
        self,
        config: GatewayConfig,
        policy: GatewayPolicy,
        resolver: GatewayResolver,
        limiter: RateLimiter,
        log: DecisionLog,
    ) -> None:
        self.config = config
        self.policy = policy
        self.resolver = resolver
        self.limiter = limiter
        self.log = log
        self.port: int | None = None
        self._udp_transport: asyncio.DatagramTransport | None = None
        self._tcp_server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UdpEndpoint(self),
            local_addr=(self.config.bind_host, self.config.dns_port),
        )
        self._udp_transport = transport
        self.port = transport.get_extra_info("sockname")[1]
        self._tcp_server = await asyncio.start_server(
            self._handle_tcp, self.config.bind_host, self.port
        )

    async def close(self) -> None:
        if self._tcp_server is not None:
            self._tcp_server.close()
            with contextlib.suppress(Exception):
                await self._tcp_server.wait_closed()
            self._tcp_server = None
        if self._udp_transport is not None:
            self._udp_transport.close()
            self._udp_transport = None
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)

    # ------------------------------------------------------------------ transport

    async def _answer_udp(self, data: bytes, addr: tuple[str, int]) -> None:
        response = await self.handle_query(data, client=addr[0])
        if response is not None and self._udp_transport is not None:
            self._udp_transport.sendto(response, addr)

    async def _handle_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        client = str(peer[0]) if peer else None
        try:
            while True:
                header = await asyncio.wait_for(reader.readexactly(2), timeout=10)
                length = int.from_bytes(header, "big")
                if length == 0:
                    break
                data = await asyncio.wait_for(reader.readexactly(length), timeout=10)
                response = await self.handle_query(data, client=client)
                if response is None:
                    break
                writer.write(len(response).to_bytes(2, "big") + response)
                await writer.drain()
        except (TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    # ------------------------------------------------------------------ query handling

    def _log(
        self,
        *,
        decision: str,
        rule_id: str,
        reason: str,
        host: str | None = None,
        resolved_ips: list[str] | None = None,
        status_code: int | None = None,
        client: str | None = None,
    ) -> None:
        self.log.write(
            kind="dns",
            decision=decision,
            rule_id=rule_id,
            reason=reason,
            host=host,
            port=53,
            method="DNS",
            resolved_ips=resolved_ips,
            status_code=status_code,
            client=client,
        )

    async def handle_query(self, wire: bytes, *, client: str | None = None) -> bytes | None:
        try:
            query = dns.message.from_wire(wire, ignore_trailing=True)
        except Exception:
            return None
        if len(query.question) != 1:
            return _error_response(query, dns.rcode.REFUSED)

        question = query.question[0]
        host = normalize_host(str(question.name).rstrip("."))
        qtype = dns.rdatatype.to_text(question.rdtype)
        if question.rdclass != dns.rdataclass.IN or question.rdtype not in (
            dns.rdatatype.A,
            dns.rdatatype.AAAA,
        ):
            self._log(
                decision="deny",
                rule_id="gateway.dns_unsupported",
                reason=f"DNS query type {qtype} is not permitted by the gateway resolver",
                host=host or None,
                status_code=dns.rcode.NOTIMP,
                client=client,
            )
            return _error_response(query, dns.rcode.NOTIMP)

        try:
            await self.limiter.acquire()
        except RateLimitExceeded as exc:
            self._log(
                decision="deny",
                rule_id="gateway.rate_limited",
                reason=str(exc),
                host=host or None,
                status_code=dns.rcode.REFUSED,
                client=client,
            )
            return _error_response(query, dns.rcode.REFUSED)

        verdict = self.policy.check_dns(host)
        if not verdict.allowed:
            self._log(
                decision="deny",
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                host=host or None,
                status_code=dns.rcode.NXDOMAIN,
                client=client,
            )
            return _error_response(query, dns.rcode.NXDOMAIN)

        try:
            raw_ips = await self.resolver.resolve_raw(host)
        except ResolverError as exc:
            self._log(
                decision="deny",
                rule_id="gateway.dns_failed",
                reason=f"Upstream DNS resolution failed for {host}: {exc}",
                host=host,
                status_code=dns.rcode.SERVFAIL,
                client=client,
            )
            return _error_response(query, dns.rcode.SERVFAIL)

        resolved = self.policy.check_resolved(host, None, raw_ips, passive=verdict.passive)
        if not resolved.allowed:
            self._log(
                decision="deny",
                rule_id=resolved.rule_id,
                reason=resolved.reason,
                host=host,
                resolved_ips=list(resolved.resolved_ips),
                status_code=dns.rcode.NXDOMAIN,
                client=client,
            )
            return _error_response(query, dns.rcode.NXDOMAIN)

        wanted = dns.rdatatype.A if question.rdtype == dns.rdatatype.A else dns.rdatatype.AAAA
        records: list[str] = []
        for address in resolved.resolved_ips:
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if (wanted == dns.rdatatype.A and parsed.version == 4) or (
                wanted == dns.rdatatype.AAAA and parsed.version == 6
            ):
                records.append(str(parsed))

        response = dns.message.make_response(query)
        response.set_rcode(dns.rcode.NOERROR)
        if records:
            response.answer.append(
                dns.rrset.from_text(
                    question.name,
                    30,
                    dns.rdataclass.IN,
                    dns.rdatatype.to_text(wanted),
                    *records,
                )
            )
        self._log(
            decision="allow",
            rule_id=resolved.rule_id,
            reason=resolved.reason,
            host=host,
            resolved_ips=records,
            status_code=dns.rcode.NOERROR,
            client=client,
        )
        return response.to_wire()


def _error_response(query: dns.message.Message, rcode: dns.rcode.Rcode) -> bytes:
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    return response.to_wire()


class _UdpEndpoint(asyncio.DatagramProtocol):
    def __init__(self, server: GatewayDnsServer) -> None:
        self.server = server
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        task = asyncio.create_task(self.server._answer_udp(data, addr))
        self.server._tasks.add(task)
        task.add_done_callback(self.server._tasks.discard)

    def error_received(self, exc: Exception) -> None:
        return None


def resolve_socket_family(host: str) -> int:
    """Best-effort address family hint (used by tests and diagnostics)."""
    try:
        return socket.getaddrinfo(host, None, type=socket.SOCK_DGRAM)[0][0]
    except OSError:
        return socket.AF_INET
