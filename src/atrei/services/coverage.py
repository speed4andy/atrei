"""Coverage ledger: OpenAPI endpoint import and mapping of tested/gap endpoints.

The ledger merges endpoints imported from an operator-supplied OpenAPI document with endpoints
observed in captured evidence (``http_exchange``, ``crawl_result``, ``nuclei_match``). An endpoint
is ``tested`` when at least one captured HTTP exchange / nuclei match or linked finding points at
its path; otherwise it is a ``gap``.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from atrei.db.models import ApiEndpoint, Engagement, Evidence, Finding
from atrei.findings.rules import SEVERITY_ORDER

HTTP_METHODS: tuple[str, ...] = ("get", "put", "post", "delete", "options", "head", "patch")
MAX_ENDPOINTS = 500
MAX_SPEC_BYTES = 2_000_000
MAX_PARAMETERS = 50
_TEMPLATE_PARAM = re.compile(r"\{[^/}]+\}")
_PLACEHOLDER = "__ATREI_PATH_PARAM__"
_SCHEMELESS_HOST = re.compile(r"localhost|[^/]+:\d+|(\d{1,3}\.){3}\d{1,3}|([\w-]+\.)+[A-Za-z]{2,}")


class CoverageError(ValueError):
    """Raised for invalid OpenAPI input."""


class CoverageNotFound(LookupError):
    """Raised when the engagement does not exist."""


def _normalise_path(path: str) -> str:
    value = (path or "/").strip()
    if not value.startswith("/"):
        value = "/" + value
    value = re.sub(r"/+", "/", value)
    if len(value) > 1 and value.endswith("/"):
        value = value[:-1]
    return value[:512]


def _template_regex(path: str) -> re.Pattern[str]:
    masked = _TEMPLATE_PARAM.sub(_PLACEHOLDER, _normalise_path(path))
    escaped = re.escape(masked).replace(re.escape(_PLACEHOLDER), "[^/]+")
    return re.compile("^" + escaped + "/?$")


def _matching_entries(
    ledger: dict[tuple[str, str], dict[str, Any]], path: str, method: str | None = None
) -> list[dict[str, Any]]:
    """Ledger entries an observed ``path`` counts towards.

    As in OpenAPI, a literal spec path (``/users/me``) takes precedence over a templated one
    (``/users/{id}``) of the same method, so a request for the former does not mark the latter
    as tested.
    """
    matches = [
        entry
        for entry in ledger.values()
        if (method is None or entry["method"] == method) and entry["_matcher"].match(path)
    ]
    literal_methods = {
        entry["method"]
        for entry in matches
        if entry["source"] == "openapi" and not _TEMPLATE_PARAM.search(entry["path"])
    }
    return [
        entry
        for entry in matches
        if not (
            entry["source"] == "openapi"
            and entry["method"] in literal_methods
            and _TEMPLATE_PARAM.search(entry["path"])
        )
    ]


def _path_from_url(url: str) -> str | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    return _normalise_path(parts.path or "/")


def _server_base_path(servers: Any) -> str:
    """Path prefix of the first OpenAPI Server Object, with variables set to their defaults.

    Operation paths are relative to the server URL (``https://host/v1`` + ``/users``), while
    captured evidence carries the full request path.
    """
    if not isinstance(servers, list) or not servers or not isinstance(servers[0], dict):
        return ""
    url = str(servers[0].get("url") or "")
    variables = servers[0].get("variables")
    if isinstance(variables, dict):
        for name, variable in variables.items():
            if isinstance(variable, dict) and "default" in variable:
                url = url.replace(f"{{{name}}}", str(variable["default"]))
    if _SCHEMELESS_HOST.fullmatch(url.split("/", 1)[0]):
        url = "//" + url
    try:
        path = urlsplit(url).path
    except ValueError:
        return ""
    # A relative URL such as "v1" or "./v1" is still a path prefix.
    segments = [segment for segment in path.split("/") if segment not in {"", "."}]
    return "/" + "/".join(segments) if segments else ""


def import_openapi_spec(
    db: Session, engagement_id: str, content: str, *, actor: str = ""
) -> dict[str, Any]:
    """Parse an OpenAPI 3.x document (JSON or YAML) and upsert its HTTP operations."""
    del actor
    if db.get(Engagement, engagement_id) is None:
        raise CoverageNotFound("Engagement not found")
    text = content.strip()
    if not text:
        raise CoverageError("OpenAPI document is empty")
    if len(text.encode("utf-8", errors="replace")) > MAX_SPEC_BYTES:
        raise CoverageError("OpenAPI document is too large (maximum 2 MB)")
    document: Any = None
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        try:
            document = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise CoverageError("document is neither valid JSON nor valid YAML") from exc
    if not isinstance(document, dict):
        raise CoverageError("OpenAPI document must be a mapping/object")
    paths = document.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise CoverageError("document has no 'paths' object (OpenAPI 3.x is expected)")
    root_security = bool(document.get("security"))
    parsed: list[dict[str, Any]] = []
    for raw_path, item in paths.items():
        if not isinstance(item, dict) or not isinstance(raw_path, str):
            continue
        raw_common = item.get("parameters")
        common_parameters: list[Any] = raw_common if isinstance(raw_common, list) else []
        for method in HTTP_METHODS:
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            # The most specific "servers" wins: operation, then path item, then document.
            servers = operation.get("servers") or item.get("servers") or document.get("servers")
            path = _normalise_path(_server_base_path(servers) + _normalise_path(raw_path))
            parameters: list[str] = []
            raw_op = operation.get("parameters")
            op_parameters: list[Any] = raw_op if isinstance(raw_op, list) else []
            for parameter in [*common_parameters, *op_parameters]:
                if not isinstance(parameter, dict):
                    continue
                name = str(parameter.get("name") or "").strip()
                location = str(parameter.get("in") or "").strip()
                if name:
                    parameters.append(f"{location}:{name}" if location else name)
            security = operation.get("security")
            if isinstance(security, list):
                auth_required = bool(security)
            elif security is None:
                auth_required = root_security
            else:
                auth_required = False
            parsed.append(
                {
                    "method": method.upper(),
                    "path": path,
                    "operation_id": str(operation.get("operationId") or "")[:200] or None,
                    "summary": str(operation.get("summary") or "")[:512],
                    "auth_required": auth_required,
                    "parameters": sorted(set(parameters))[:MAX_PARAMETERS],
                }
            )
            if len(parsed) >= MAX_ENDPOINTS:
                break
        if len(parsed) >= MAX_ENDPOINTS:
            break
    if not parsed:
        raise CoverageError("document does not describe any HTTP operations")

    existing = {
        (row.method, row.path): row
        for row in db.scalars(
            select(ApiEndpoint).where(ApiEndpoint.engagement_id == engagement_id)
        ).all()
    }
    imported = 0
    for entry in parsed:
        key = (entry["method"], entry["path"])
        row = existing.get(key)
        if row is None:
            row = ApiEndpoint(
                engagement_id=engagement_id, method=entry["method"], path=entry["path"]
            )
            db.add(row)
            existing[key] = row
            imported += 1
        row.operation_id = entry["operation_id"]
        row.summary = entry["summary"]
        row.auth_required = entry["auth_required"]
        row.parameters = entry["parameters"]
        row.source = "openapi"
    db.commit()
    return {
        "imported": imported,
        "endpoints_total": len(existing),
        "spec_version": str(document.get("openapi") or document.get("swagger") or ""),
    }


def _observation_sources(
    evidence_rows: list[Evidence],
) -> tuple[dict[tuple[str, str], None], list[tuple[str, str]]]:
    """Return (discovered paths, tested method/path pairs) derived from evidence."""
    discovered: dict[tuple[str, str], None] = {}
    tested: list[tuple[str, str]] = []
    for item in evidence_rows:
        details = item.details or {}
        if item.kind == "http_exchange":
            url = details.get("url")
            if isinstance(url, str):
                path = _path_from_url(url)
                if path is not None:
                    method = str(details.get("method") or "GET").upper()
                    discovered.setdefault((method, path), None)
                    tested.append((method, path))
        elif item.kind == "crawl_result":
            urls = details.get("urls")
            if isinstance(urls, list):
                for raw in urls[:100]:
                    if isinstance(raw, str):
                        path = _path_from_url(raw)
                        if path is not None:
                            discovered.setdefault(("GET", path), None)
        elif item.kind == "nuclei_match":
            matched = details.get("matched_at")
            if isinstance(matched, str):
                path = _path_from_url(matched)
                if path is not None:
                    discovered.setdefault(("GET", path), None)
                    tested.append(("GET", path))
    return discovered, tested


def build_coverage(db: Session, engagement_id: str) -> dict[str, Any]:
    """Compute the coverage ledger for one engagement (spec endpoints + observed paths)."""
    if db.get(Engagement, engagement_id) is None:
        raise CoverageNotFound("Engagement not found")
    endpoint_rows = list(
        db.scalars(
            select(ApiEndpoint)
            .where(ApiEndpoint.engagement_id == engagement_id)
            .order_by(ApiEndpoint.path.asc(), ApiEndpoint.method.asc())
        ).all()
    )
    evidence_rows = list(
        db.scalars(select(Evidence).where(Evidence.engagement_id == engagement_id)).all()
    )
    finding_rows = list(
        db.scalars(select(Finding).where(Finding.engagement_id == engagement_id)).all()
    )
    discovered, tested = _observation_sources(evidence_rows)

    ledger: dict[tuple[str, str], dict[str, Any]] = {}
    for row in endpoint_rows:
        ledger[(row.method, row.path)] = {
            "method": row.method,
            "path": row.path,
            "source": "openapi",
            "discovered": False,
            "auth_required": row.auth_required,
            "operation_id": row.operation_id,
            "summary": row.summary,
            "_matcher": _template_regex(row.path),
            "evidence_count": 0,
            "finding_count": 0,
            "verified_findings": 0,
            "max_severity": None,
        }
    for method, path in discovered:
        matched = _matching_entries(ledger, path, method)
        for entry in matched:
            entry["discovered"] = True
        if not matched:
            ledger[(method, path)] = {
                "method": method,
                "path": path,
                "source": "observed",
                "discovered": True,
                "auth_required": None,
                "operation_id": None,
                "summary": "",
                "_matcher": re.compile("^" + re.escape(path) + "/?$"),
                "evidence_count": 0,
                "finding_count": 0,
                "verified_findings": 0,
                "max_severity": None,
            }

    finding_paths: list[tuple[Finding, str]] = []
    for finding in finding_rows:
        asset = finding.asset or ""
        asset_path = _path_from_url(asset) if "://" in asset else _normalise_path(asset)
        if asset_path is not None:
            finding_paths.append((finding, asset_path))

    for method, path in tested:
        for entry in _matching_entries(ledger, path, method):
            entry["evidence_count"] += 1
    for finding, path in finding_paths:
        for entry in _matching_entries(ledger, path):
            entry["finding_count"] += 1
            if finding.status == "verified":
                entry["verified_findings"] += 1
            severity = finding.severity
            current = entry["max_severity"]
            if current is None or SEVERITY_ORDER.get(severity, 99) < SEVERITY_ORDER.get(
                current, 99
            ):
                entry["max_severity"] = severity
    for entry in ledger.values():
        entry["status"] = (
            "tested" if entry["evidence_count"] > 0 or entry["finding_count"] > 0 else "gap"
        )

    entries = []
    for entry in sorted(ledger.values(), key=lambda item: (item["path"], item["method"])):
        entry = dict(entry)
        entry.pop("_matcher", None)
        entries.append(entry)
    tested_count = sum(1 for entry in entries if entry["status"] == "tested")
    gap_count = len(entries) - tested_count
    totals: dict[str, Any] = {
        "endpoints_total": len(entries),
        "spec_endpoints": len(endpoint_rows),
        "observed_endpoints": sum(1 for entry in entries if entry["source"] == "observed"),
        "tested": tested_count,
        "gaps": gap_count,
        "with_findings": sum(1 for entry in entries if entry["finding_count"] > 0),
        "coverage_percent": round(100.0 * tested_count / len(entries), 1) if entries else 0.0,
        "evidence_total": len(evidence_rows),
        "findings_total": len(finding_rows),
        "verified_total": sum(1 for finding in finding_rows if finding.status == "verified"),
    }
    return {"engagement_id": engagement_id, "entries": entries, "totals": totals}
