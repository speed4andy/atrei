"""Finding exports: SARIF 2.1.0, Markdown and structured JSON."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from atrei import __version__
from atrei.db.models import Engagement, Finding, utcnow
from atrei.findings.rules import FINDING_SEVERITIES, FINDING_STATUSES, SEVERITY_ORDER
from atrei.services.findings import cwe_label

EXPORT_FORMATS: tuple[str, ...] = ("sarif", "markdown", "json")
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


class ExportError(ValueError):
    """Raised for unsupported export formats."""


class ExportNotFound(LookupError):
    """Raised when the engagement does not exist."""


def _load_findings(db: Session, engagement_id: str) -> list[Finding]:
    rows = list(db.scalars(select(Finding).where(Finding.engagement_id == engagement_id)).all())
    rows.sort(key=lambda item: (SEVERITY_ORDER.get(item.severity, 99), item.title.lower(), item.id))
    return rows


def _iso(value: Any) -> str | None:
    return value.isoformat() + "Z" if value is not None else None


def _finding_core(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "title": finding.title,
        "description": finding.description,
        "remediation": finding.remediation,
        "severity": finding.severity,
        "status": finding.status,
        "category": finding.category,
        "asset": finding.asset,
        "parameter": finding.parameter,
        "cwe_id": finding.cwe_id,
        "cwe": cwe_label(finding.cwe_id),
        "cvss_vector": finding.cvss_vector,
        "cvss_score": finding.cvss_score,
        "cvss_v4_vector": finding.cvss_v4_vector,
        "confidence": finding.confidence,
        "proof_requirement": finding.proof_requirement,
        "source_tool": finding.source_tool,
        "verification_reason": finding.verification_reason,
        "verified_at": _iso(finding.verified_at),
        "verified_by": finding.verified_by,
        "first_seen_at": _iso(finding.first_seen_at),
        "last_seen_at": _iso(finding.last_seen_at),
    }


def _evidence_meta(finding: Finding) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for link in sorted(finding.evidence_links, key=lambda item: item.id or 0):
        evidence = link.evidence
        if evidence is None:
            continue
        items.append(
            {
                "id": evidence.id,
                "title": evidence.title,
                "kind": evidence.kind,
                "relation": link.relation,
                "sha256": evidence.sha256,
                "size_bytes": evidence.size_bytes,
                "redacted": evidence.redacted,
            }
        )
    return items


def export_sarif(db: Session, engagement_id: str) -> dict[str, Any]:
    engagement = db.get(Engagement, engagement_id)
    if engagement is None:
        raise ExportNotFound("Engagement not found")
    findings = _load_findings(db, engagement_id)
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in findings:
        rule_id = (
            f"CWE-{finding.cwe_id}" if finding.cwe_id is not None else f"atrei-{finding.category}"
        )
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": cwe_label(finding.cwe_id) or finding.category.title(),
                "shortDescription": {"text": finding.category},
                "properties": {
                    "tags": ["security", *([cwe_label(finding.cwe_id)] if finding.cwe_id else [])]
                },
            }
        text = finding.title
        if finding.description:
            text += f"\n\n{finding.description}"
        text += (
            f"\n\nATREI status: {finding.status}; proof requirement: {finding.proof_requirement}; "
            f"asset: {finding.asset or 'n/a'}."
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVELS.get(finding.severity, "note"),
                "message": {"text": text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.asset or "unknown"},
                        }
                    }
                ],
                "partialFingerprints": {"atreiFindingId": finding.id},
                "properties": {
                    "severity": finding.severity,
                    "status": finding.status,
                    "cwe": cwe_label(finding.cwe_id),
                    "cvss_score": finding.cvss_score,
                    "cvss_vector": finding.cvss_vector,
                    "parameter": finding.parameter,
                    "category": finding.category,
                    "source_tool": finding.source_tool,
                    "verified": finding.status == "verified",
                    "evidence_count": len(finding.evidence_links),
                },
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ATREI",
                        "version": __version__,
                        "informationUri": "https://github.com/speed4andy/atrei",
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": f"atrei/{engagement_id}"},
                "properties": {
                    "engagement": engagement.name,
                    "authorization_ref": engagement.authorization_ref,
                },
                "results": results,
            }
        ],
    }


def export_markdown(db: Session, engagement_id: str) -> str:
    engagement = db.get(Engagement, engagement_id)
    if engagement is None:
        raise ExportNotFound("Engagement not found")
    findings = _load_findings(db, engagement_id)
    by_severity = {name: 0 for name in FINDING_SEVERITIES}
    by_status = {name: 0 for name in FINDING_STATUSES}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_status[finding.status] = by_status.get(finding.status, 0) + 1
    lines = [
        f"# ATREI findings export — {engagement.name}",
        "",
        f"- Client: {engagement.client or 'n/a'}",
        "- Authorization: "
        f"{engagement.authorization_ref or 'n/a'} ({engagement.authorized_by or 'n/a'})",
        f"- Validity: {_iso(engagement.valid_from)} – {_iso(engagement.valid_until)}",
        f"- Generated: {utcnow().isoformat()}Z by ATREI {__version__}",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "| --- | --- |",
        *[f"| {name} | {count} |" for name, count in by_severity.items()],
        "",
        "| Status | Count |",
        "| --- | --- |",
        *[f"| {name} | {count} |" for name, count in by_status.items()],
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("No findings recorded for this engagement.")
    for index, finding in enumerate(findings, start=1):
        lines.extend(
            [
                f"### {index}. {finding.title}",
                "",
                f"- Severity: **{finding.severity}** · Status: **{finding.status}**",
                f"- Asset: `{finding.asset or 'n/a'}`"
                + (f" (parameter `{finding.parameter}`)" if finding.parameter else ""),
                f"- CWE: {cwe_label(finding.cwe_id) or 'n/a'} · CVSS: "
                f"{finding.cvss_score if finding.cvss_score is not None else 'n/a'}"
                + (f" `{finding.cvss_vector}`" if finding.cvss_vector else ""),
                f"- Source tool: {finding.source_tool or 'n/a'} · Confidence: {finding.confidence}",
                f"- Verification: {finding.verification_reason or 'not verified'}",
                "",
            ]
        )
        if finding.description:
            lines.extend([finding.description, ""])
        if finding.remediation:
            lines.extend([f"**Remediation:** {finding.remediation}", ""])
        evidence = _evidence_meta(finding)
        if evidence:
            lines.append("**Evidence:**")
            for item in evidence:
                lines.append(
                    f"- [{item['kind']} / {item['relation']}] {item['title']} "
                    f"(sha256 `{str(item['sha256'])[:16]}…`, {item['size_bytes']} B)"
                )
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def export_json(db: Session, engagement_id: str) -> dict[str, Any]:
    engagement = db.get(Engagement, engagement_id)
    if engagement is None:
        raise ExportNotFound("Engagement not found")
    findings = _load_findings(db, engagement_id)
    return {
        "schema": "atrei.export.v1",
        "exported_at": utcnow().isoformat() + "Z",
        "generator": {"name": "ATREI", "version": __version__},
        "engagement": {
            "id": engagement.id,
            "name": engagement.name,
            "client": engagement.client,
            "authorization_ref": engagement.authorization_ref,
            "authorized_by": engagement.authorized_by,
            "status": engagement.status,
            "valid_from": _iso(engagement.valid_from),
            "valid_until": _iso(engagement.valid_until),
            "in_scope_domains": list(engagement.in_scope_domains or []),
            "in_scope_ips": list(engagement.in_scope_ips or []),
            "allowed_ports": list(engagement.allowed_ports or []),
            "allowed_tools": list(engagement.allowed_tools or []),
        },
        "summary": {
            "total": len(findings),
            "by_severity": {
                name: sum(1 for finding in findings if finding.severity == name)
                for name in FINDING_SEVERITIES
            },
            "by_status": {
                name: sum(1 for finding in findings if finding.status == name)
                for name in FINDING_STATUSES
            },
        },
        "findings": [
            {
                **_finding_core(finding),
                "evidence": _evidence_meta(finding),
                "history": [
                    {
                        "ts": _iso(event.ts),
                        "event": event.event,
                        "actor": event.actor,
                        "from_status": event.from_status,
                        "to_status": event.to_status,
                        "note": event.note,
                    }
                    for event in sorted(finding.events, key=lambda item: item.id or 0)
                ],
            }
            for finding in findings
        ],
    }


def build_export(db: Session, engagement_id: str, fmt: str) -> tuple[bytes, str, str]:
    """Return ``(data, media_type, file_extension)`` for the requested export format."""
    if fmt == "sarif":
        payload = export_sarif(db, engagement_id)
        return (
            (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            "application/sarif+json",
            "sarif",
        )
    if fmt == "markdown":
        return (
            export_markdown(db, engagement_id).encode("utf-8"),
            "text/markdown; charset=utf-8",
            "md",
        )
    if fmt == "json":
        payload = export_json(db, engagement_id)
        return (
            (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            "application/json",
            "json",
        )
    raise ExportError(
        f"unsupported export format '{fmt}' (choose from: {', '.join(EXPORT_FORMATS)})"
    )
