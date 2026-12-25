"""Tool adapters: safe argument builders and output parsers for runtime scanners."""

from atrei.tools.catalog import (
    TOOL_SPECS,
    ToolInvocation,
    ToolSpec,
    build_invocation,
    parse_output,
    target_host,
    target_url,
)

__all__ = [
    "TOOL_SPECS",
    "ToolInvocation",
    "ToolSpec",
    "build_invocation",
    "parse_output",
    "target_host",
    "target_url",
]
