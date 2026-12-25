"""Append-only JSONL log of gateway decisions, consumed by the runner."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class DecisionLog:
    """Thread-safe JSON-lines writer. One line per proxy / CONNECT / DNS decision."""

    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(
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
        resolved_ips: list[str] | tuple[str, ...] | None = None,
        status_code: int | None = None,
        bytes_in: int = 0,
        bytes_out: int = 0,
        client: str | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "kind": kind,
            "decision": decision,
            "rule_id": rule_id,
            "reason": reason,
            "host": host,
            "port": port,
            "method": method,
            "path": request_path,
            "resolved_ips": list(resolved_ips or []),
            "status_code": status_code,
            "bytes_in": int(bytes_in),
            "bytes_out": int(bytes_out),
            "client": client,
        }
        line = json.dumps(entry, separators=(",", ":"), ensure_ascii=False)
        with self._lock, self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
        return entry
