"""CLI entry point for the containerized egress gateway: ``python -m atrei.gateway``."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import sys
from collections.abc import Sequence
from pathlib import Path

from atrei.gateway.config import GatewayConfig
from atrei.gateway.server import serve_gateway


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="atrei-gateway", description="ATREI egress gateway")
    parser.add_argument("--config", required=True, help="Path to the per-run gateway JSON config")
    args = parser.parse_args(argv)
    try:
        raw = Path(args.config).read_text(encoding="utf-8")
        config = GatewayConfig.model_validate_json(raw)
    except (OSError, ValueError) as exc:
        print(f"[atrei-gateway] invalid configuration: {exc}", file=sys.stderr)
        return 2
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(serve_gateway(config))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
