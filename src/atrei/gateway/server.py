"""Gateway service entry point: starts the HTTP proxy, CONNECT relay and DNS resolver."""

from __future__ import annotations

import asyncio
import contextlib
import signal

from atrei.gateway.config import GatewayConfig
from atrei.gateway.decision_log import DecisionLog
from atrei.gateway.dns_server import GatewayDnsServer
from atrei.gateway.http_proxy import HttpProxyServer
from atrei.gateway.limiter import RateLimiter
from atrei.gateway.policy import GatewayPolicy
from atrei.gateway.resolver import GatewayResolver


async def serve_gateway(config: GatewayConfig) -> None:
    """Run the gateway until SIGINT/SIGTERM."""
    policy = GatewayPolicy(config)
    log = DecisionLog(config.log_path)
    resolver = GatewayResolver(config)
    limiter = RateLimiter(config.rate_limit_rps, max_wait_seconds=config.max_wait_seconds)
    proxy = HttpProxyServer(config, policy, resolver, limiter, log)
    dns_server = GatewayDnsServer(config, policy, resolver, limiter, log)

    await proxy.start()
    await dns_server.start()
    print(
        f"[atrei-gateway] engagement={config.engagement_id or 'unknown'} "
        f"proxy={config.bind_host}:{proxy.port} dns={config.bind_host}:{dns_server.port}",
        flush=True,
    )

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    try:
        await stop.wait()
    finally:
        await proxy.close()
        await dns_server.close()
