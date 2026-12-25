"""Report rendering helpers (Jinja2 templates with auto-escaping)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
_ENV = Environment(
    loader=FileSystemLoader(str(_TEMPLATE_DIR)),
    autoescape=True,
    trim_blocks=True,
    lstrip_blocks=True,
)


def render_report_html(context: dict[str, Any]) -> str:
    """Render the self-contained printable HTML report."""
    template = _ENV.get_template("report.html.j2")
    return template.render(**context)
