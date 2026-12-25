"""Configuration for a per-run egress gateway instance.

The runner writes one JSON document per run and mounts it read-only into the gateway container.
"""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field, field_validator

from atrei.policy.models import ScopeSpec
from atrei.policy.scope import normalize_host


def _as_naive_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


class GatewayConfig(BaseModel):
    engagement_id: str = ""
    scope: ScopeSpec
    engagement_status: str = "active"
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    bind_host: str = "0.0.0.0"
    proxy_port: int = Field(default=3128, ge=0, le=65535)
    dns_port: int = Field(default=53, ge=0, le=65535)
    log_path: str = "/var/log/atrei/egress.jsonl"
    # Deterministic name -> IP mappings (used by the local lab and tests). Values are IPs only.
    static_hosts: dict[str, str] = Field(default_factory=dict)
    upstream_dns: list[str] = Field(default_factory=list)
    # Public passive-recon data services (e.g. crt.sh) that read-only requests may reach for
    # subfinder. Empty by default: without it, every destination must be inside the engagement.
    passive_source_hosts: list[str] = Field(default_factory=list)
    rate_limit_rps: float = Field(default=5.0, gt=0, le=1000)
    max_response_bytes: int = Field(default=4 * 1024 * 1024, ge=1024, le=64 * 1024 * 1024)
    connect_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    request_timeout_seconds: float = Field(default=30.0, gt=0, le=600)
    dns_timeout_seconds: float = Field(default=4.0, gt=0, le=30)
    tunnel_idle_timeout_seconds: float = Field(default=30.0, gt=0, le=600)
    tunnel_max_seconds: float = Field(default=120.0, gt=0, le=1800)
    tunnel_max_bytes: int = Field(default=16 * 1024 * 1024, ge=1024)
    max_concurrent: int = Field(default=64, ge=1, le=1024)
    max_wait_seconds: float = Field(default=5.0, gt=0, le=60)

    @field_validator("valid_from", "valid_until", mode="after")
    @classmethod
    def _normalize_dt(cls, value: datetime | None) -> datetime | None:
        return _as_naive_utc(value)

    @field_validator("passive_source_hosts")
    @classmethod
    def _normalize_passive_hosts(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for value in values:
            host = normalize_host(value)
            if not host:
                continue
            if host not in cleaned:
                cleaned.append(host)
        return cleaned
