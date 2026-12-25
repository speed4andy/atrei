"""Minimal CVSS v3.1 base score calculator and CVSS v4.0 vector validator.

Only the base metrics of CVSS v3.1 are required for scoring; a provided vector must contain all
eight base metrics (``AV/AC/PR/UI/S/C/I/A``). Optional temporal/environmental metrics are accepted
and ignored for the base score. CVSS v4.0 vectors are structurally validated but scored only when
the caller supplies the score explicitly (the full v4.0 scoring algorithm is out of scope here).
"""

from __future__ import annotations

import math
import re

CVSS_V31_PREFIX = "CVSS:3.1/"
CVSS_V4_PREFIX = "CVSS:4.0/"

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_REQUIRED_V31 = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_V4_BASE_METRICS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
_V4_METRIC_RE = re.compile(r"^[A-Z]{1,3}:[A-Za-z0-9]+$")


class CvssError(ValueError):
    """Raised when a CVSS vector is malformed or uses unsupported metrics."""


def _roundup(value: float) -> float:
    """CVSS v3.1 Roundup: smallest number, to one decimal, that is >= value."""
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000
    return math.floor(scaled / 10_000 + 1) / 10


def _parse_metrics(vector: str) -> dict[str, str]:
    metrics: dict[str, str] = {}
    for part in vector.split("/"):
        if ":" not in part:
            raise CvssError(f"malformed CVSS metric '{part}'")
        key, value = part.split(":", 1)
        key = key.strip().upper()
        value = value.strip().upper()
        if not key or not value:
            raise CvssError(f"malformed CVSS metric '{part}'")
        if key in metrics:
            raise CvssError(f"duplicate CVSS metric '{key}'")
        metrics[key] = value
    return metrics


def cvss_v31_score(vector: str) -> float:
    """Compute the CVSS v3.1 base score for ``vector`` (e.g. ``CVSS:3.1/AV:N/...``)."""
    text = vector.strip().upper()
    if text.startswith("CVSS:"):
        prefix, sep, rest = text.partition("/")
        if not sep or prefix not in {"CVSS:3.1", "CVSS:3.0"}:
            raise CvssError(f"unsupported CVSS version prefix '{prefix}'")
        metrics = _parse_metrics(rest)
    else:
        metrics = _parse_metrics(text)
    missing = [name for name in _REQUIRED_V31 if name not in metrics]
    if missing:
        raise CvssError("missing CVSS base metrics: " + ", ".join(missing))

    av = _AV.get(metrics["AV"])
    ac = _AC.get(metrics["AC"])
    ui = _UI.get(metrics["UI"])
    scope = metrics["S"]
    if scope not in {"U", "C"}:
        raise CvssError(f"invalid scope metric '{scope}'")
    pr_table = _PR_CHANGED if scope == "C" else _PR_UNCHANGED
    pr = pr_table.get(metrics["PR"])
    if av is None or ac is None or pr is None or ui is None:
        raise CvssError("invalid CVSS base metric value")
    c = _CIA.get(metrics["C"])
    i = _CIA.get(metrics["I"])
    a = _CIA.get(metrics["A"])
    if c is None or i is None or a is None:
        raise CvssError("invalid CVSS impact metric value")

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    if scope == "U":
        return _roundup(min(impact + exploitability, 10.0))
    return _roundup(min(1.08 * (impact + exploitability), 10.0))


def validate_cvss_v4_vector(vector: str) -> bool:
    """Return True when ``vector`` looks like a complete, structurally valid CVSS v4.0 vector."""
    text = vector.strip()
    if not text.upper().startswith(CVSS_V4_PREFIX):
        return False
    parts = text.split("/")[1:]
    metrics: dict[str, str] = {}
    for part in parts:
        if not _V4_METRIC_RE.match(part):
            return False
        key, value = part.split(":", 1)
        metrics[key.upper()] = value.upper()
    return all(name in metrics for name in _V4_BASE_METRICS)


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 0.1:
        return "low"
    return "info"


def validate_cvss(
    vector: str | None, score: float | None, v4_vector: str | None = None
) -> tuple[float | None, str | None]:
    """Validate optional CVSS inputs and return ``(cvss_score, cvss_v4_vector)``.

    - A CVSS v3.x vector determines the score (a conflicting explicit score is rejected).
    - A CVSS v4.0 vector is structurally validated; its score must be supplied explicitly.
    - An explicit score without a vector must be between 0.0 and 10.0.
    """
    resolved: float | None = None
    if vector:
        try:
            computed = cvss_v31_score(vector)
        except CvssError:
            raise
        if score is not None and abs(float(score) - computed) > 0.05:
            raise CvssError(
                f"cvss_score {score} does not match the base score {computed} of the vector"
            )
        resolved = computed
    elif score is not None:
        resolved = float(score)
    if resolved is not None and not (0.0 <= resolved <= 10.0):
        raise CvssError("cvss_score must be between 0.0 and 10.0")

    v4: str | None = None
    if v4_vector:
        if not validate_cvss_v4_vector(v4_vector):
            raise CvssError(
                "invalid CVSS v4.0 vector: expected 'CVSS:4.0/' followed by all base metrics"
            )
        v4 = v4_vector.strip()
    return resolved, v4
