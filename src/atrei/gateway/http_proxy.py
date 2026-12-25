"""Scope-enforcing HTTP proxy and CONNECT tunnel.

Workers use the gateway as their HTTP(S) proxy. Read-only HTTP requests (GET/HEAD/OPTIONS) are
forwarded after scope, port, DNS-pinning and resolved-IP validation. HTTPS and raw TCP scans
tunnel through CONNECT with the same checks. Everything else is denied. DNS is never resolved
by the worker for proxied requests: the gateway resolves, validates every address and connects
to the pinned validated IP.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
from urllib.parse import urlsplit

from atrei.gateway.config import GatewayConfig
from atrei.gateway.decision_log import DecisionLog
from atrei.gateway.limiter import RateLimiter, RateLimitExceeded
from atrei.gateway.policy import GatewayPolicy, pick_ip
from atrei.gateway.resolver import GatewayResolver, ResolverError
from atrei.policy.scope import normalize_host, try_parse_ip

ALLOWED_PLAIN_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MAX_HEADER_BYTES = 64 * 1024
MAX_HEADERS = 100

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_FORBIDDEN_FORWARD_HEADERS = _HOP_BY_HOP | {"host", "content-length"}
_STATUS_LINE = re.compile(rb"^HTTP/\d(?:\.\d)? (\d{3})")


class ProxyBadRequest(Exception):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def parse_authority(value: str, *, default_port: int | None = None) -> tuple[str, int]:
    """Parse ``host:port`` / ``[v6]:port`` from a CONNECT request target."""
    if not value or any(ord(ch) <= 32 or ord(ch) == 127 for ch in value):
        raise ValueError("invalid authority")
    if any(ch in value for ch in "/\\?#@"):
        raise ValueError("authority must not contain path, query or userinfo")
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            raise ValueError("unterminated IPv6 literal")
        host = value[1:end]
        rest = value[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError("invalid authority")
            port = _parse_port(rest[1:])
        elif default_port is not None:
            port = default_port
        else:
            raise ValueError("CONNECT requires an explicit port")
    elif value.count(":") == 1:
        host, port_text = value.rsplit(":", 1)
        port = _parse_port(port_text)
    elif ":" in value:
        raise ValueError("IPv6 literals must be bracketed")
    else:
        if default_port is None:
            raise ValueError("CONNECT requires an explicit port")
        host, port = value, default_port
    normalized = normalize_host(host)
    if not normalized:
        raise ValueError("missing host")
    return normalized, port


def _parse_port(value: str) -> int:
    if not value.isdigit():
        raise ValueError("invalid port")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError("port out of range")
    return port


def _authority_header(host: str, port: int) -> str:
    rendered = f"[{host}]" if ":" in host else host
    return rendered if port == 80 else f"{rendered}:{port}"


class HttpProxyServer:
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
        self._server: asyncio.Server | None = None
        self._semaphore = asyncio.Semaphore(config.max_concurrent)

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            self.config.bind_host,
            self.config.proxy_port,
            limit=MAX_HEADER_BYTES,
        )
        if self._server.sockets:
            self.port = self._server.sockets[0].getsockname()[1]

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
            self._server = None

    # ------------------------------------------------------------------ logging helpers

    def _log(
        self,
        *,
        kind: str,
        decision: str,
        rule_id: str,
        reason: str,
        host: str | None = None,
        port: int | None = None,
        method: str | None = None,
        request_path: str | None = None,
        resolved_ips: list[str] | None = None,
        status_code: int | None = None,
        bytes_in: int = 0,
        bytes_out: int = 0,
        client: str | None = None,
    ) -> None:
        self.log.write(
            kind=kind,
            decision=decision,
            rule_id=rule_id,
            reason=reason,
            host=host,
            port=port,
            method=method,
            request_path=request_path,
            resolved_ips=resolved_ips,
            status_code=status_code,
            bytes_in=bytes_in,
            bytes_out=bytes_out,
            client=client,
        )

    # ------------------------------------------------------------------ connection handling

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        acquired = False
        try:
            try:
                await asyncio.wait_for(self._semaphore.acquire(), timeout=1.0)
                acquired = True
            except TimeoutError:
                await self._send_json(
                    writer, 429, {"error": "atrei_gateway_busy", "reason": "too many connections"}
                )
                return
            await self._serve(reader, writer)
        except (ConnectionError, TimeoutError, asyncio.IncompleteReadError, OSError):
            pass
        except Exception:
            with contextlib.suppress(Exception):
                await self._send_json(
                    writer, 400, {"error": "bad_request", "reason": "malformed proxy request"}
                )
        finally:
            if acquired:
                self._semaphore.release()
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        client = str(peer[0]) if peer else None
        method, target, _version, headers = await self._read_head(reader)
        upper = method.upper()

        if upper == "CONNECT":
            await self._serve_connect(reader, writer, target, headers, client)
            return
        if upper not in ALLOWED_PLAIN_METHODS:
            host, port, path = _safe_parse_http_target(target)
            await self._deny(
                writer,
                kind="http",
                rule_id="gateway.method_denied",
                reason=(
                    f"HTTP method {upper} is not allowed by the recon gateway "
                    "(read-only methods only; state-changing calls require explicit approval)"
                ),
                host=host,
                port=port,
                method=upper,
                request_path=path,
                client=client,
                http_status=403,
            )
            return
        await self._serve_http(reader, writer, upper, target, headers, client)

    async def _read_head(
        self, reader: asyncio.StreamReader
    ) -> tuple[str, str, str, list[tuple[str, str]]]:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
        except asyncio.IncompleteReadError as exc:
            raise ProxyBadRequest("incomplete request", 400) from exc
        except asyncio.LimitOverrunError as exc:
            raise ProxyBadRequest("request headers too large", 400) from exc
        except TimeoutError as exc:
            raise ProxyBadRequest("timed out reading request headers", 400) from exc
        if len(raw) > MAX_HEADER_BYTES:
            raise ProxyBadRequest("request headers too large", 400)
        text = raw.decode("latin-1")
        lines = text.split("\r\n")
        while lines and lines[-1] == "":
            lines.pop()
        if not lines:
            raise ProxyBadRequest("empty request", 400)
        request_line = lines[0].split(" ")
        if len(request_line) != 3:
            raise ProxyBadRequest("malformed request line", 400)
        method, target, version = request_line
        if version not in ("HTTP/1.1", "HTTP/1.0"):
            raise ProxyBadRequest("unsupported HTTP version", 400)
        if not method.isalpha():
            raise ProxyBadRequest("invalid method", 400)
        if len(lines) - 1 > MAX_HEADERS:
            raise ProxyBadRequest("too many request headers", 400)
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if ":" not in line:
                raise ProxyBadRequest("malformed header", 400)
            name, value = line.split(":", 1)
            name = name.strip()
            value = value.strip()
            if not name or any(ch.isspace() for ch in name) or ":" in name:
                raise ProxyBadRequest("malformed header name", 400)
            headers.append((name, value))
        return method, target, version, headers

    @staticmethod
    def _has_body(headers: list[tuple[str, str]]) -> bool:
        for name, value in headers:
            lower = name.lower()
            if lower == "transfer-encoding":
                return True
            if lower == "content-length":
                try:
                    length = int(value.split(",")[0].strip())
                except ValueError:
                    return True
                if length > 0:
                    return True
            if lower == "expect":
                return True
        return False

    # ------------------------------------------------------------------ plain HTTP

    async def _serve_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        target: str,
        headers: list[tuple[str, str]],
        client: str | None,
    ) -> None:
        del reader
        try:
            host, port, path = _parse_http_target(target)
        except ProxyBadRequest as exc:
            await self._send_json(
                writer, exc.status_code, {"error": "bad_request", "reason": str(exc)}
            )
            return
        if self._has_body(headers):
            await self._deny(
                writer,
                kind="http",
                rule_id="gateway.request_body",
                reason="Request bodies are not forwarded by the recon gateway.",
                host=host,
                port=port,
                method=method,
                request_path=path,
                client=client,
                http_status=400,
                error="request_body_denied",
            )
            return

        verdict = self.policy.check_host(host, port, method=method)
        if not verdict.allowed:
            await self._deny(
                writer,
                kind="http",
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                host=host,
                port=port,
                method=method,
                request_path=path,
                client=client,
            )
            return

        try:
            await self.limiter.acquire()
        except RateLimitExceeded as exc:
            await self._deny(
                writer,
                kind="http",
                rule_id="gateway.rate_limited",
                reason=str(exc),
                host=host,
                port=port,
                method=method,
                request_path=path,
                client=client,
                http_status=429,
                error="rate_limited",
            )
            return

        try:
            raw_ips = await asyncio.wait_for(
                self.resolver.resolve_raw(host), timeout=self.config.dns_timeout_seconds + 1.0
            )
        except (ResolverError, TimeoutError) as exc:
            self._log(
                kind="http",
                decision="deny",
                rule_id="gateway.dns_failed",
                reason=f"DNS resolution failed for {host}: {exc}",
                host=host,
                port=port,
                method=method,
                request_path=path,
                status_code=502,
                client=client,
            )
            await self._send_json(
                writer,
                502,
                {
                    "error": "dns_resolution_failed",
                    "reason": "could not resolve target",
                    "gateway": "ATREI",
                },
            )
            return

        resolved = self.policy.check_resolved(host, port, raw_ips, passive=verdict.passive)
        if not resolved.allowed:
            await self._deny(
                writer,
                kind="http",
                rule_id=resolved.rule_id,
                reason=resolved.reason,
                host=host,
                port=port,
                method=method,
                request_path=path,
                resolved_ips=list(resolved.resolved_ips),
                client=client,
            )
            return

        pinned = pick_ip(resolved.resolved_ips)
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(pinned, port),
                timeout=self.config.connect_timeout_seconds,
            )
        except (OSError, TimeoutError) as exc:
            self._log(
                kind="http",
                decision="allow",
                rule_id="gateway.upstream_unreachable",
                reason=f"Upstream connection to {pinned}:{port} failed: {type(exc).__name__}",
                host=host,
                port=port,
                method=method,
                request_path=path,
                resolved_ips=list(resolved.resolved_ips),
                status_code=502,
                client=client,
            )
            await self._send_json(
                writer,
                502,
                {
                    "error": "upstream_unreachable",
                    "reason": "connection failed",
                    "gateway": "ATREI",
                },
            )
            return

        payload = b""
        try:
            payload_lines = [f"{method} {path} HTTP/1.1", f"Host: {_authority_header(host, port)}"]
            for name, value in headers:
                if name.lower() in _FORBIDDEN_FORWARD_HEADERS:
                    continue
                if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
                    continue
                payload_lines.append(f"{name}: {value}")
            payload_lines.append("Connection: close")
            payload = ("\r\n".join(payload_lines) + "\r\n\r\n").encode("latin-1")
            up_writer.write(payload)
            await up_writer.drain()

            total = 0
            status_code: int | None = None
            head_sample = b""
            deadline = asyncio.get_running_loop().time() + self.config.request_timeout_seconds
            while True:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    break
                try:
                    chunk = await asyncio.wait_for(up_reader.read(65536), timeout=remaining)
                except TimeoutError:
                    break
                if not chunk:
                    break
                if status_code is None and len(head_sample) < 64:
                    head_sample += chunk[:64]
                    match = _STATUS_LINE.match(head_sample)
                    if match:
                        status_code = int(match.group(1))
                remaining_bytes = self.config.max_response_bytes - total
                if remaining_bytes <= 0:
                    break
                if len(chunk) > remaining_bytes:
                    chunk = chunk[:remaining_bytes]
                writer.write(chunk)
                await writer.drain()
                total += len(chunk)
        finally:
            up_writer.close()
            with contextlib.suppress(Exception):
                await up_writer.wait_closed()

        if total == 0:
            self._log(
                kind="http",
                decision="allow",
                rule_id="gateway.upstream_empty",
                reason="Upstream closed the connection without a response.",
                host=host,
                port=port,
                method=method,
                request_path=path,
                resolved_ips=list(resolved.resolved_ips),
                status_code=502,
                bytes_in=len(payload),
                client=client,
            )
            await self._send_json(
                writer,
                502,
                {
                    "error": "upstream_empty",
                    "reason": "empty upstream response",
                    "gateway": "ATREI",
                },
            )
            return

        self._log(
            kind="http",
            decision="allow",
            rule_id=resolved.rule_id,
            reason=resolved.reason,
            host=host,
            port=port,
            method=method,
            request_path=path,
            resolved_ips=list(resolved.resolved_ips),
            status_code=status_code or 0,
            bytes_in=len(payload),
            bytes_out=total,
            client=client,
        )

    # ------------------------------------------------------------------ CONNECT tunnel

    async def _serve_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: str,
        headers: list[tuple[str, str]],
        client: str | None,
    ) -> None:
        try:
            host, port = parse_authority(target)
        except ValueError as exc:
            await self._send_json(
                writer, 400, {"error": "bad_request", "reason": f"invalid CONNECT target: {exc}"}
            )
            return
        if self._has_body(headers):
            await self._deny(
                writer,
                kind="connect",
                rule_id="gateway.request_body",
                reason="Request bodies are not forwarded by the recon gateway.",
                host=host,
                port=port,
                method="CONNECT",
                client=client,
                http_status=400,
                error="request_body_denied",
            )
            return

        verdict = self.policy.check_host(host, port, method="CONNECT")
        if not verdict.allowed:
            await self._deny(
                writer,
                kind="connect",
                rule_id=verdict.rule_id,
                reason=verdict.reason,
                host=host,
                port=port,
                method="CONNECT",
                client=client,
            )
            return

        try:
            await self.limiter.acquire()
        except RateLimitExceeded as exc:
            await self._deny(
                writer,
                kind="connect",
                rule_id="gateway.rate_limited",
                reason=str(exc),
                host=host,
                port=port,
                method="CONNECT",
                client=client,
                http_status=429,
                error="rate_limited",
            )
            return

        try:
            raw_ips = await asyncio.wait_for(
                self.resolver.resolve_raw(host), timeout=self.config.dns_timeout_seconds + 1.0
            )
        except (ResolverError, TimeoutError) as exc:
            self._log(
                kind="connect",
                decision="deny",
                rule_id="gateway.dns_failed",
                reason=f"DNS resolution failed for {host}: {exc}",
                host=host,
                port=port,
                method="CONNECT",
                status_code=502,
                client=client,
            )
            await self._send_json(
                writer,
                502,
                {
                    "error": "dns_resolution_failed",
                    "reason": "could not resolve target",
                    "gateway": "ATREI",
                },
            )
            return

        resolved = self.policy.check_resolved(host, port, raw_ips, passive=verdict.passive)
        if not resolved.allowed:
            await self._deny(
                writer,
                kind="connect",
                rule_id=resolved.rule_id,
                reason=resolved.reason,
                host=host,
                port=port,
                method="CONNECT",
                resolved_ips=list(resolved.resolved_ips),
                client=client,
            )
            return

        pinned = pick_ip(resolved.resolved_ips)
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(pinned, port),
                timeout=self.config.connect_timeout_seconds,
            )
        except (OSError, TimeoutError) as exc:
            self._log(
                kind="connect",
                decision="allow",
                rule_id="gateway.upstream_unreachable",
                reason=f"Upstream connection to {pinned}:{port} failed: {type(exc).__name__}",
                host=host,
                port=port,
                method="CONNECT",
                resolved_ips=list(resolved.resolved_ips),
                status_code=502,
                client=client,
            )
            await self._send_json(
                writer,
                502,
                {
                    "error": "upstream_unreachable",
                    "reason": "connection failed",
                    "gateway": "ATREI",
                },
            )
            return

        try:
            writer.write(
                b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: ATREI-Gateway\r\n\r\n"
            )
            await writer.drain()
            bytes_in, bytes_out = await self._relay(reader, writer, up_reader, up_writer)
        finally:
            up_writer.close()
            with contextlib.suppress(Exception):
                await up_writer.wait_closed()

        self._log(
            kind="connect",
            decision="allow",
            rule_id=resolved.rule_id,
            reason=resolved.reason,
            host=host,
            port=port,
            method="CONNECT",
            resolved_ips=list(resolved.resolved_ips),
            status_code=200,
            bytes_in=bytes_in,
            bytes_out=bytes_out,
            client=client,
        )

    async def _relay(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        up_reader: asyncio.StreamReader,
        up_writer: asyncio.StreamWriter,
    ) -> tuple[int, int]:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.config.tunnel_max_seconds
        counters = {"in": 0, "out": 0}

        async def pipe(source: asyncio.StreamReader, sink: asyncio.StreamWriter, key: str) -> None:
            try:
                while True:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        break
                    timeout = min(self.config.tunnel_idle_timeout_seconds, remaining)
                    try:
                        data = await asyncio.wait_for(source.read(65536), timeout=timeout)
                    except TimeoutError:
                        break
                    if not data:
                        break
                    if counters["in"] + counters["out"] + len(data) > self.config.tunnel_max_bytes:
                        break
                    counters[key] += len(data)
                    sink.write(data)
                    await sink.drain()
            except (ConnectionError, OSError, asyncio.CancelledError):
                pass
            finally:
                with contextlib.suppress(Exception):
                    sink.close()

        upstream_pipe = asyncio.create_task(pipe(client_reader, up_writer, "in"))
        downstream_pipe = asyncio.create_task(pipe(up_reader, client_writer, "out"))
        await asyncio.gather(upstream_pipe, downstream_pipe, return_exceptions=True)
        return counters["in"], counters["out"]

    # ------------------------------------------------------------------ responses

    async def _deny(
        self,
        writer: asyncio.StreamWriter,
        *,
        kind: str,
        rule_id: str,
        reason: str,
        host: str | None,
        port: int | None,
        method: str | None,
        request_path: str | None = None,
        resolved_ips: list[str] | None = None,
        client: str | None = None,
        http_status: int = 403,
        error: str = "blocked_by_atrei_gateway",
    ) -> None:
        self._log(
            kind=kind,
            decision="deny",
            rule_id=rule_id,
            reason=reason,
            host=host,
            port=port,
            method=method,
            request_path=request_path,
            resolved_ips=resolved_ips,
            status_code=http_status,
            client=client,
        )
        await self._send_json(
            writer,
            http_status,
            {"error": error, "reason": reason, "rule": rule_id, "gateway": "ATREI"},
        )

    async def _send_json(
        self, writer: asyncio.StreamWriter, status_code: int, payload: dict[str, object]
    ) -> None:
        reasons = {
            400: "Bad Request",
            403: "Forbidden",
            404: "Not Found",
            413: "Payload Too Large",
            429: "Too Many Requests",
            502: "Bad Gateway",
            504: "Gateway Timeout",
        }
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        head = (
            f"HTTP/1.1 {status_code} {reasons.get(status_code, 'Error')}\r\n"
            "Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n"
            "Cache-Control: no-store\r\n"
            "\r\n"
        ).encode("latin-1")
        writer.write(head + body)
        with contextlib.suppress(Exception):
            await writer.drain()


def _safe_parse_http_target(target: str) -> tuple[str | None, int | None, str | None]:
    try:
        host, port, path = _parse_http_target(target)
        return host, port, path
    except ProxyBadRequest:
        return None, None, None


def _parse_http_target(target: str) -> tuple[str, int, str]:
    if not target or any(ord(ch) <= 32 or ord(ch) == 127 for ch in target):
        raise ProxyBadRequest("invalid request target")
    if not target.lower().startswith("http://") and not target.lower().startswith("https://"):
        raise ProxyBadRequest("proxy requests must use an absolute http:// URL")
    if target.lower().startswith("https://"):
        raise ProxyBadRequest("use CONNECT for HTTPS targets; plain forwarding is http:// only")
    parts = urlsplit(target)
    if parts.scheme.lower() != "http":
        raise ProxyBadRequest("only http:// absolute URLs can be forwarded")
    if parts.username is not None or parts.password is not None:
        raise ProxyBadRequest("userinfo in proxy request URLs is not allowed")
    host = normalize_host(parts.hostname or "")
    if not host:
        raise ProxyBadRequest("absolute URL has no host")
    try:
        port = parts.port if parts.port is not None else 80
    except ValueError as exc:
        raise ProxyBadRequest("invalid port in URL") from exc
    if not 1 <= port <= 65535:
        raise ProxyBadRequest("port out of range")
    if try_parse_ip(host) is None and any(ch in host for ch in " \t"):
        raise ProxyBadRequest("invalid host")
    path = parts.path or "/"
    if not path.startswith("/"):
        raise ProxyBadRequest("invalid path")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise ProxyBadRequest("invalid characters in path")
    if parts.query:
        path = f"{path}?{parts.query}"
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in parts.query):
            raise ProxyBadRequest("invalid characters in query")
    return host, port, path
