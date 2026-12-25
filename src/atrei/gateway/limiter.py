"""Shared request-rate limiter for proxy and DNS traffic."""

from __future__ import annotations

import asyncio


class RateLimitExceeded(Exception):
    """Raised when a request would have to wait longer than the allowed burst window."""


class RateLimiter:
    """Simple pacing limiter: at most ``rate`` operations per second, FIFO, bounded wait."""

    def __init__(self, rate: float, *, max_wait_seconds: float = 5.0) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self.rate = float(rate)
        self.interval = 1.0 / self.rate
        self.max_wait_seconds = max_wait_seconds
        self._next_slot = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            loop = asyncio.get_running_loop()
            now = loop.time()
            scheduled = max(now, self._next_slot)
            wait = scheduled - now
            if wait > self.max_wait_seconds:
                raise RateLimitExceeded(f"rate limit of {self.rate:g} requests/second exceeded")
            self._next_slot = scheduled + self.interval
            if wait > 0:
                await asyncio.sleep(wait)
