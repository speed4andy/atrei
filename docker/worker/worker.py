#!/usr/bin/env python3
"""ATREI sandbox worker.

Runs exactly one pre-approved tool invocation received as JSON on stdin. The runner has already
built a fixed argv list; this script never uses a shell, maps the logical tool name to a fixed
binary path, sanitizes the environment and captures bounded stdout/stderr as JSON on stdout.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time

TOOLS = {
    "curl": "/usr/bin/curl",
    "dig": "/usr/bin/dig",
    # Wrapper that routes nmap's connect() calls through the HTTP CONNECT egress gateway.
    "nmap": "/opt/atrei/nmap-proxied",
    "httpx": "/usr/local/bin/httpx",
    "katana": "/usr/local/bin/katana",
    "nuclei": "/usr/local/bin/nuclei",
    "subfinder": "/usr/local/bin/subfinder",
    "tlscheck": "/opt/atrei/tlscheck",
}
MAX_INPUT = 1_000_000
MAX_OUTPUT = 2_000_000
MAX_TIMEOUT = 180.0
ENV_PASSTHROUGH = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
)


def _cap(raw: bytes) -> tuple[str, bool]:
    truncated = len(raw) > MAX_OUTPUT
    data = raw[:MAX_OUTPUT]
    return data.decode("utf-8", errors="replace"), truncated


def _emit(payload: dict[str, object]) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":")))
    sys.stdout.write("\n")
    sys.stdout.flush()


def main() -> int:
    try:
        raw = sys.stdin.read(MAX_INPUT)
        task = json.loads(raw)
    except Exception:
        _emit({"error": "invalid task payload"})
        return 2
    if not isinstance(task, dict):
        _emit({"error": "invalid task payload"})
        return 2

    tool = task.get("tool")
    argv = task.get("argv")
    try:
        timeout = float(task.get("timeout_seconds", 30))
    except (TypeError, ValueError):
        timeout = 0.0

    if (
        not isinstance(tool, str)
        or tool not in TOOLS
        or not isinstance(argv, list)
        or not argv
        or argv[0] != tool
        or not all(isinstance(arg, str) and "\x00" not in arg and len(arg) <= 4096 for arg in argv)
        or not 1.0 <= timeout <= MAX_TIMEOUT
    ):
        _emit({"error": "invalid task payload"})
        return 2

    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    for key in ENV_PASSTHROUGH:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value

    command = [TOOLS[tool], *argv[1:]]
    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
    except OSError as exc:
        _emit({"tool": tool, "error": f"cannot execute tool: {exc}"})
        return 3

    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, err = proc.communicate()

    stdout_text, stdout_truncated = _cap(out or b"")
    stderr_text, stderr_truncated = _cap(err or b"")
    _emit(
        {
            "tool": tool,
            "exit_code": proc.returncode,
            "timed_out": timed_out,
            "stdout": stdout_text,
            "stderr": stderr_text,
            "stdout_truncated": stdout_truncated,
            "stderr_truncated": stderr_truncated,
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
