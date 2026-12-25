"""Unit tests for the scope-enforcing egress gateway (no Docker daemon required)."""

from __future__ import annotations

import asyncio
import contextlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import pytest

from atrei.gateway.config import GatewayConfig
from atrei.gateway.decision_log import DecisionLog
from atrei.gateway.dns_server import GatewayDnsServer
from atrei.gateway.http_proxy import (
    HttpProxyServer,
    ProxyBadRequest,
    _parse_http_target,
    parse_authority,
)
from atrei.gateway.limiter import RateLimiter, RateLimitExceeded
from atrei.gateway.policy import GatewayPolicy, pick_ip
from atrei.gateway.resolver import GatewayResolver
from atrei.policy.models import ScopeSpec


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _config(tmp_path: Path, **overrides: Any) -> GatewayConfig:
    data: dict[str, Any] = {
        "engagement_id": "eng-test",
        "scope": ScopeSpec(
            domains=["example.com", "*.lab.test"],
            ips=["10.20.0.0/24", "192.0.2.0/24"],
            ports=[80, 443, 8080],
            excluded_domains=["bad.lab.test"],
            excluded_ips=["10.20.0.99/32"],
            allow_active_checks=True,
        ),
        "engagement_status": "active",
        "valid_from": _now() - timedelta(hours=1),
        "valid_until": _now() + timedelta(days=1),
        "static_hosts": {
            "in-scope.lab.test": "10.20.0.5",
            "out.example": "10.20.0.5",
            "metadata.lab.test": "169.254.169.254",
            "public.example.com": "93.184.216.34",
        },
        "passive_source_hosts": ["crt.sh"],
        "upstream_dns": ["192.0.2.1"],
        "rate_limit_rps": 1000,
        "connect_timeout_seconds": 0.05,
        "request_timeout_seconds": 1.0,
        "dns_timeout_seconds": 0.3,
        "log_path": str(tmp_path / "egress.jsonl"),
    }
    data.update(overrides)
    return GatewayConfig.model_validate(data)


# --------------------------------------------------------------------------- policy


def test_gateway_policy_dns_and_host_decisions(tmp_path: Path) -> None:
    policy = GatewayPolicy(_config(tmp_path))

    assert policy.check_dns("example.com").allowed
    assert policy.check_dns("Sub.Lab.Test.").allowed
    assert not policy.check_dns("out.example").allowed
    assert not policy.check_dns("bad.lab.test").allowed
    literal = policy.check_dns("10.20.0.5")
    assert not literal.allowed and literal.rule_id == "gateway.dns_literal"
    assert policy.check_dns("").rule_id == "gateway.invalid_target"
    passive = policy.check_dns("crt.sh")
    assert passive.allowed and passive.passive and passive.rule_id == "gateway.passive_source"
    assert policy.check_dns("api.crt.sh").passive

    assert policy.check_host("example.com", 80).allowed
    assert policy.check_host("example.com", 443).allowed
    assert not policy.check_host("example.com", 22).allowed
    assert not policy.check_host("bad.lab.test", 80).allowed
    assert policy.check_host("10.20.0.5", 8080).allowed
    assert not policy.check_host("10.20.0.99", 80).allowed
    assert not policy.check_host("127.0.0.1", 80).allowed
    passive_http = policy.check_host("crt.sh", 443)
    assert passive_http.allowed and passive_http.passive
    assert not policy.check_host("crt.sh", 8080).allowed


def test_gateway_policy_engagement_validity(tmp_path: Path) -> None:
    paused = GatewayPolicy(_config(tmp_path, engagement_status="paused"))
    decision = paused.check_host("example.com", 80)
    assert not decision.allowed and decision.rule_id == "gateway.not_active"

    expired = GatewayPolicy(
        _config(
            tmp_path,
            valid_from=_now() - timedelta(days=2),
            valid_until=_now() - timedelta(hours=1),
        )
    )
    decision = expired.check_host("example.com", 80)
    assert not decision.allowed and decision.rule_id == "gateway.expired"

    future = GatewayPolicy(
        _config(
            tmp_path,
            valid_from=_now() + timedelta(hours=1),
            valid_until=_now() + timedelta(days=1),
        )
    )
    assert future.check_dns("example.com").rule_id == "gateway.not_yet_valid"


def test_gateway_policy_resolved_ip_validation(tmp_path: Path) -> None:
    policy = GatewayPolicy(_config(tmp_path))

    public = policy.check_resolved("example.com", 443, ["93.184.216.34"])
    assert public.allowed and public.resolved_ips == ("93.184.216.34",)

    private_in_scope = policy.check_resolved("example.com", 80, ["10.20.0.5"])
    assert private_in_scope.allowed

    private_outside_scope = policy.check_resolved("example.com", 80, ["10.21.0.5"])
    assert not private_outside_scope.allowed
    assert private_outside_scope.rule_id == "gateway.resolved_ip_denied"

    excluded = policy.check_resolved("example.com", 80, ["10.20.0.99"])
    assert not excluded.allowed and excluded.rule_id == "gateway.resolved_ip_denied"

    metadata = policy.check_resolved("metadata.lab.test", 80, ["169.254.169.254"])
    assert not metadata.allowed and metadata.rule_id == "gateway.always_blocked"

    mapped = policy.check_resolved("metadata.lab.test", 80, ["::ffff:169.254.169.254"])
    assert not mapped.allowed and mapped.rule_id == "gateway.always_blocked"

    loopback = policy.check_resolved("example.com", 80, ["127.0.0.1"])
    assert not loopback.allowed and loopback.rule_id == "gateway.always_blocked"
    loopback6 = policy.check_resolved("example.com", 80, ["::1"])
    assert not loopback6.allowed and loopback6.rule_id == "gateway.always_blocked"

    mixed = policy.check_resolved("example.com", 80, ["93.184.216.34", "169.254.169.254"])
    assert not mixed.allowed

    assert policy.check_resolved("example.com", 80, []).rule_id == "gateway.dns_no_records"
    assert policy.check_resolved("example.com", 80, ["not-an-ip"]).rule_id == "gateway.dns_invalid"

    passive_public = policy.check_resolved("crt.sh", 443, ["93.184.216.34"], passive=True)
    assert passive_public.allowed and passive_public.passive
    passive_private = policy.check_resolved("crt.sh", 443, ["10.20.0.5"], passive=True)
    assert not passive_private.allowed


def test_loopback_is_blocked_even_when_scope_lists_it(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        scope=ScopeSpec(domains=["localhost.example"], ips=["127.0.0.0/8", "::1/128"], ports=[80]),
    )
    policy = GatewayPolicy(config)
    assert not policy.check_resolved("localhost.example", 80, ["127.0.0.1"]).allowed
    assert not policy.check_resolved("localhost.example", 80, ["::1"]).allowed


def test_pick_ip_prefers_ipv4() -> None:
    assert pick_ip(["2001:db8::1", "93.184.216.34"]) == "93.184.216.34"
    assert pick_ip(["2001:db8::1"]) == "2001:db8::1"
    assert pick_ip(["::ffff:10.20.0.7"]) == "10.20.0.7"


def test_rate_limiter_paces_and_rejects_long_waits() -> None:
    async def scenario() -> None:
        limiter = RateLimiter(2.0, max_wait_seconds=0.05)
        await limiter.acquire()
        with pytest.raises(RateLimitExceeded):
            await limiter.acquire()

        slow = RateLimiter(50.0, max_wait_seconds=1.0)
        started = asyncio.get_running_loop().time()
        for _ in range(4):
            await slow.acquire()
        elapsed = asyncio.get_running_loop().time() - started
        assert elapsed >= 0.04

    asyncio.run(scenario())
    with pytest.raises(ValueError):
        RateLimiter(0)


def test_decision_log_writes_jsonl(tmp_path: Path) -> None:
    log_path = tmp_path / "nested" / "egress.jsonl"
    log = DecisionLog(log_path)
    log.write(
        kind="http",
        decision="deny",
        rule_id="gateway.scope_denied",
        reason="nope",
        host="evil.test",
        port=80,
        resolved_ips=["10.0.0.1"],
    )
    log.write(
        kind="dns", decision="allow", rule_id="gateway.allowed", reason="ok", host="example.com"
    )
    lines = [json.loads(line) for line in log_path.read_text().splitlines()]
    assert len(lines) == 2
    assert lines[0]["ts"].endswith("Z")
    assert lines[0]["decision"] == "deny" and lines[0]["host"] == "evil.test"
    assert lines[0]["resolved_ips"] == ["10.0.0.1"]
    assert lines[1]["kind"] == "dns" and lines[1]["port"] is None


# --------------------------------------------------------------------------- resolver + DNS


def test_resolver_static_hosts_and_validation(tmp_path: Path) -> None:
    config = _config(tmp_path)
    resolver = GatewayResolver(config)

    async def scenario() -> None:
        assert await resolver.resolve_raw("IN-SCOPE.lab.test.") == ["10.20.0.5"]
        assert await resolver.resolve_raw("10.20.0.7") == ["10.20.0.7"]
        assert await resolver.resolve_raw("::ffff:10.20.0.7") == ["10.20.0.7"]

    asyncio.run(scenario())
    with pytest.raises(ValueError):
        GatewayResolver(_config(tmp_path, static_hosts={"bad.test": "not-an-ip"}))


def test_dns_server_allows_in_scope_and_denies_escape_attempts(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        bind_host="127.0.0.1",
        dns_port=0,
        static_hosts={
            "in-scope.lab.test": "10.20.0.5",
            "metadata.lab.test": "169.254.169.254",
            "out.example": "10.20.0.5",
            "crt.sh": "93.184.216.34",
        },
    )

    async def scenario() -> tuple[list[Any], dict[str, Any]]:
        policy = GatewayPolicy(config)
        resolver = GatewayResolver(config)
        log = DecisionLog(Path(config.log_path))
        limiter = RateLimiter(config.rate_limit_rps)
        server = GatewayDnsServer(config, policy, resolver, limiter, log)
        await server.start()
        try:
            assert server.port is not None

            async def ask(name: str, rdtype: str = "A", *, tcp: bool = False) -> Any:
                query = dns.message.make_query(name, rdtype)
                if tcp:
                    return await asyncio.to_thread(
                        dns.query.tcp, query, "127.0.0.1", timeout=3, port=server.port
                    )
                return await asyncio.to_thread(
                    dns.query.udp, query, "127.0.0.1", timeout=3, port=server.port
                )

            responses = [
                await ask("in-scope.lab.test"),
                await ask("in-scope.lab.test", tcp=True),
                await ask("in-scope.lab.test", "AAAA"),
                await ask("crt.sh"),
                await ask("metadata.lab.test"),
                await ask("out.example"),
                await ask("in-scope.lab.test", "MX"),
            ]
            await asyncio.sleep(0.05)
            return responses, {}
        finally:
            await server.close()

    responses, _ = asyncio.run(scenario())
    allowed_udp, allowed_tcp, aaaa, passive, metadata, denied, unsupported = responses

    assert allowed_udp.rcode() == dns.rcode.NOERROR
    assert [rdata.address for rdata in allowed_udp.answer[0]] == ["10.20.0.5"]
    assert allowed_tcp.rcode() == dns.rcode.NOERROR
    assert [rdata.address for rdata in allowed_tcp.answer[0]] == ["10.20.0.5"]
    assert aaaa.rcode() == dns.rcode.NOERROR and not aaaa.answer
    assert passive.rcode() == dns.rcode.NOERROR
    assert [rdata.address for rdata in passive.answer[0]] == ["93.184.216.34"]
    assert metadata.rcode() == dns.rcode.NXDOMAIN
    assert denied.rcode() == dns.rcode.NXDOMAIN
    assert unsupported.rcode() == dns.rcode.NOTIMP

    entries = [json.loads(line) for line in Path(config.log_path).read_text().splitlines()]
    assert any(
        entry["decision"] == "allow" and entry["host"] == "in-scope.lab.test" for entry in entries
    )
    metadata_entries = [e for e in entries if e["host"] == "metadata.lab.test"]
    assert metadata_entries and metadata_entries[0]["rule_id"] == "gateway.always_blocked"
    denied_entries = [e for e in entries if e["host"] == "out.example"]
    assert denied_entries and denied_entries[0]["rule_id"] == "gateway.scope_denied"
    assert any(entry["rule_id"] == "gateway.dns_unsupported" for entry in entries)
    assert any(
        entry["host"] == "crt.sh"
        and entry["rule_id"] == "gateway.allowed"
        and entry["decision"] == "allow"
        for entry in entries
    )


def test_dns_server_refuses_malformed_wire(tmp_path: Path) -> None:
    config = _config(tmp_path, bind_host="127.0.0.1", dns_port=0)
    policy = GatewayPolicy(config)
    server = GatewayDnsServer(
        config,
        policy,
        GatewayResolver(config),
        RateLimiter(10),
        DecisionLog(Path(config.log_path)),
    )
    assert asyncio.run(server.handle_query(b"not-a-dns-packet")) is None


# --------------------------------------------------------------------------- HTTP proxy


def test_parse_authority_and_http_target() -> None:
    assert parse_authority("example.com:8080") == ("example.com", 8080)
    assert parse_authority("EXAMPLE.com:443") == ("example.com", 443)
    assert parse_authority("[2001:db8::1]:8080") == ("2001:db8::1", 8080)
    for bad in (
        "example.com",
        "example.com:0",
        "example.com:70000",
        "user@example.com:80",
        "example.com:80/path",
        "2001:db8::1:443",
    ):
        with pytest.raises(ValueError):
            parse_authority(bad)

    assert _parse_http_target("http://EXAMPLE.com:8080/a/b?x=1") == (
        "example.com",
        8080,
        "/a/b?x=1",
    )
    assert _parse_http_target("http://example.com") == ("example.com", 80, "/")
    for bad in (
        "https://example.com/",
        "ftp://example.com/",
        "http://user:pw@example.com/",
        "http://example.com:0/",
        "/relative",
        "http://example.com/a b",
    ):
        with pytest.raises(ProxyBadRequest):
            _parse_http_target(bad)


def _run_proxy_requests(
    config: GatewayConfig, requests: list[bytes]
) -> tuple[list[bytes], list[dict[str, Any]]]:
    async def scenario() -> list[bytes]:
        policy = GatewayPolicy(config)
        resolver = GatewayResolver(config)
        log = DecisionLog(Path(config.log_path))
        limiter = RateLimiter(config.rate_limit_rps, max_wait_seconds=config.max_wait_seconds)
        server = HttpProxyServer(config, policy, resolver, limiter, log)
        await server.start()
        try:
            assert server.port is not None
            responses: list[bytes] = []
            for payload in requests:
                reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
                writer.write(payload)
                await writer.drain()
                data = await asyncio.wait_for(reader.read(), timeout=8)
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()
                responses.append(data)
            return responses
        finally:
            await server.close()

    responses = asyncio.run(scenario())
    entries: list[dict[str, Any]] = []
    if Path(config.log_path).exists():
        entries = [
            json.loads(line)
            for line in Path(config.log_path).read_text().splitlines()
            if line.strip()
        ]
    return responses, entries


def _json_body(response: bytes) -> dict[str, Any]:
    head, _, body = response.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 "), head
    return json.loads(body.decode("utf-8"))


def _status(response: bytes) -> int:
    return int(response.split(b" ", 2)[1])


def test_http_proxy_denies_non_readonly_out_of_scope_and_metadata(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        bind_host="127.0.0.1",
        proxy_port=0,
        static_hosts={
            "example.com": "10.20.0.5",
            "metadata.lab.test": "169.254.169.254",
            "out.example": "10.20.0.5",
        },
    )
    requests = [
        b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
        b"PUT http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
        b"DELETE http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nabcd",
        (
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ),
        b"GET http://out.example/ HTTP/1.1\r\nHost: out.example\r\n\r\n",
        b"GET http://example.com:22/ HTTP/1.1\r\nHost: example.com:22\r\n\r\n",
        (
            b"GET http://metadata.lab.test/latest/meta-data/ HTTP/1.1\r\n"
            b"Host: metadata.lab.test\r\n\r\n"
        ),
        b"GET http://169.254.169.254/latest/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
        b"CONNECT out.example:443 HTTP/1.1\r\nHost: out.example:443\r\n\r\n",
        b"CONNECT metadata.lab.test:443 HTTP/1.1\r\nHost: metadata.lab.test:443\r\n\r\n",
        b"CONNECT 127.0.0.1:8080 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
        b"CONNECT 10.20.0.99:80 HTTP/1.1\r\nHost: 10.20.0.99:80\r\n\r\n",
        b"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET http://user:pass@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    ]
    responses, entries = _run_proxy_requests(config, requests)
    (
        method_post,
        method_put,
        method_delete,
        body_cl,
        body_te,
        scope_http,
        port_http,
        meta_http,
        meta_ip,
        connect_out,
        connect_meta,
        connect_loop,
        connect_excl,
        https_plain,
        userinfo,
    ) = responses

    for response in (method_post, method_put, method_delete):
        assert _status(response) == 403
        body = _json_body(response)
        assert body["error"] == "blocked_by_atrei_gateway"
        assert body["rule"] == "gateway.method_denied"
    for response in (body_cl, body_te):
        assert _status(response) == 400
        assert _json_body(response)["error"] == "request_body_denied"
    assert _status(scope_http) == 403 and _json_body(scope_http)["rule"] == "gateway.scope_denied"
    assert _status(port_http) == 403 and _json_body(port_http)["rule"] == "gateway.scope_denied"
    assert _status(meta_http) == 403 and _json_body(meta_http)["rule"] == "gateway.always_blocked"
    assert _status(meta_ip) == 403
    assert _status(connect_out) == 403 and _json_body(connect_out)["rule"] == "gateway.scope_denied"
    assert (
        _status(connect_meta) == 403
        and _json_body(connect_meta)["rule"] == "gateway.always_blocked"
    )
    assert _status(connect_loop) == 403
    assert _status(connect_excl) == 403
    assert _status(https_plain) == 400 and _json_body(https_plain)["error"] == "bad_request"
    assert _status(userinfo) == 400

    denied_entries = [entry for entry in entries if entry["decision"] == "deny"]
    # Malformed targets are rejected before any policy evaluation and are not logged as decisions.
    assert len(denied_entries) == len(requests) - 2
    assert all(entry["rule_id"].startswith("gateway.") for entry in denied_entries)
    rules = {entry["rule_id"] for entry in denied_entries}
    assert {
        "gateway.method_denied",
        "gateway.request_body",
        "gateway.scope_denied",
        "gateway.always_blocked",
    } <= rules


def test_http_proxy_allowed_request_before_upstream_failure_is_logged(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        bind_host="127.0.0.1",
        proxy_port=0,
        static_hosts={"example.com": "10.20.0.5"},
    )
    connect_request = b"CONNECT 10.20.0.5:8080 HTTP/1.1\r\nHost: 10.20.0.5:8080\r\n\r\n"
    http_request = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
    responses, entries = _run_proxy_requests(config, [connect_request, http_request])
    for response in responses:
        assert _status(response) == 502
        assert _json_body(response)["error"] == "upstream_unreachable"
    assert len(entries) == 2
    assert all(entry["decision"] == "allow" for entry in entries)
    assert all(entry["rule_id"] == "gateway.upstream_unreachable" for entry in entries)
    assert entries[0]["kind"] == "connect" and entries[0]["port"] == 8080
    assert entries[1]["kind"] == "http" and entries[1]["host"] == "example.com"
    assert entries[1]["resolved_ips"] == ["10.20.0.5"]


def test_http_proxy_rate_limits_bursts(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        bind_host="127.0.0.1",
        proxy_port=0,
        rate_limit_rps=0.1,
        max_wait_seconds=0.01,
    )
    request = b"GET http://metadata.lab.test/ HTTP/1.1\r\nHost: metadata.lab.test\r\n\r\n"
    responses, entries = _run_proxy_requests(config, [request, request])
    assert _status(responses[0]) == 403
    assert _status(responses[1]) == 429
    assert _json_body(responses[1])["error"] == "rate_limited"
    assert entries[-1]["rule_id"] == "gateway.rate_limited"


def test_http_proxy_rejects_malformed_requests(tmp_path: Path) -> None:
    config = _config(tmp_path, bind_host="127.0.0.1", proxy_port=0)
    responses, _entries = _run_proxy_requests(
        config,
        [
            b"NOT-HTTP\r\n\r\n",
            b"GET /relative HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ],
    )
    assert all(_status(response) in {400, 403} for response in responses)
    assert _status(responses[1]) == 400
    assert _status(responses[2]) == 400
