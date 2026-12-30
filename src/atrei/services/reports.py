"""Report generation (Czech/English HTML + JSON) for one engagement."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from atrei import __version__
from atrei.config import Settings
from atrei.db.models import (
    Engagement,
    Evidence,
    Finding,
    FindingEvidence,
    Report,
    new_uuid,
    utcnow,
)
from atrei.findings.rules import FINDING_SEVERITIES, FINDING_STATUSES, SEVERITY_ORDER
from atrei.reports import render_report_html
from atrei.services.evidence import read_evidence_content
from atrei.services.findings import cwe_label

REPORT_LANGUAGES: tuple[str, ...] = ("cs", "en")
REPORT_FORMATS: tuple[str, ...] = ("html", "json")
REPORT_SCHEMA = "atrei.report.v1"
_EXCERPT_LIMIT = 1800

_CS: dict[str, Any] = {
    "document_title": "Bezpečnostní report",
    "title": "Bezpečnostní report",
    "reportId": "ID reportu",
    "generatedAt": "Vygenerováno (UTC)",
    "generatedBy": "Vygeneroval",
    "summaryTitle": "Manažerské shrnutí",
    "summaryIntro": (
        "Report shrnuje nálezy zjištěné v rámci autorizovaného engagementu. Nález je označen "
        "jako „Ověřeno“ pouze tehdy, je-li doložen uloženým důkazem požadovaného typu."
    ),
    "totalFindings": "Nálezů celkem",
    "verificationNote": (
        "Stavy „Vyžaduje ruční ověření“ a „Otevřeno“ nejsou potvrzená zranitelnost – vyžadují "
        "lidské posouzení."
    ),
    "scopeTitle": "Rozsah a autorizace",
    "authorizationRef": "Reference autorizace",
    "authorizedBy": "Autorizoval",
    "validity": "Platnost (UTC)",
    "engagementStatus": "Stav engagementu",
    "domains": "Domény",
    "ips": "IP adresy / CIDR",
    "ports": "Povolené porty",
    "excludedDomains": "Vyloučené domény",
    "excludedIps": "Vyloučené IP / CIDR",
    "allowedTools": "Povolené nástroje",
    "rateLimit": "Rate limit",
    "none": "—",
    "findingsTitle": "Nálezy",
    "findingColumn": "Nález",
    "severityColumn": "Závažnost",
    "statusColumn": "Stav",
    "countColumn": "Počet",
    "assetColumn": "Asset",
    "asset": "Asset",
    "parameter": "Parametr",
    "cwe": "CWE",
    "confidence": "Spolehlivost",
    "category": "Kategorie",
    "sourceTool": "Zdrojový nástroj",
    "firstSeen": "První výskyt (UTC)",
    "lastSeen": "Poslední výskyt (UTC)",
    "descriptionLabel": "Popis",
    "remediation": "Doporučená náprava",
    "verification": "Ověření",
    "verifiedAt": "Ověřeno",
    "verifiedBy": "Ověřil",
    "notVerified": "Zatím neověřeno.",
    "evidence": "Důkazy",
    "evidenceSha": "SHA-256",
    "evidenceSize": "Velikost",
    "redactions": "Redakce",
    "noEvidence": "K tomuto nálezu nejsou připojené žádné důkazy.",
    "history": "Historie",
    "historyTime": "Čas (UTC)",
    "historyEvent": "Událost",
    "historyActor": "Aktér",
    "historyChange": "Změna stavu",
    "historyNote": "Poznámka",
    "noFindings": "Zatím nejsou k dispozici žádné nálezy.",
    "noFindingsText": (
        "Spusťte v sandboxu recon nebo bezpečné aktivní kontroly; nálezy se vytvoří automaticky "
        "z uložených důkazů."
    ),
    "limitationsTitle": "Metodika a omezení",
    "limitations": [
        (
            "ATREI provádí pouze read-only a bezpečné aktivní kontroly v rámci schváleného "
            "rozsahu engagementu. Neprovádí brute-force, credential útoky, zakládání účtů, "
            "persistenci ani destruktivní operace."
        ),
        (
            "Automaticky ověřené nálezy vycházejí z uloženého, redigovaného důkazu konkrétního "
            "typu. Nálezy ve stavu „Vyžaduje ruční ověření“ je nutné potvrdit člověkem."
        ),
        (
            "Redakce tajemství je nejlepší snaha; obsah důkazů i tento report považujte za "
            "citlivá data."
        ),
        (
            "Report je výstupem stavu dat k okamžiku vygenerování a nenahrazuje lidské posouzení "
            "rizik."
        ),
    ],
    "footer": "Vygenerováno nástrojem ATREI – safe-by-default autonomous security assessment",
    "disclaimer": (
        "Pouze pro autorizované bezpečnostní testování. Důkazy jsou uloženy v redigované podobě "
        "a jsou ověřitelné pomocí SHA-256."
    ),
    "severity_labels": {
        "critical": "Kritická",
        "high": "Vysoká",
        "medium": "Střední",
        "low": "Nízká",
        "info": "Informační",
    },
    "status_labels": {
        "open": "Otevřeno",
        "verified": "Ověřeno",
        "needs_manual_verification": "Vyžaduje ruční ověření",
        "false_positive": "Falešný pozitiv",
        "accepted_risk": "Akceptované riziko",
        "fixed": "Opraveno",
    },
    "engagement_status_labels": {
        "draft": "Koncept",
        "active": "Aktivní",
        "paused": "Pozastaven",
        "completed": "Dokončen",
        "archived": "Archivován",
    },
    "confidence_labels": {"low": "Nízká", "medium": "Střední", "high": "Vysoká"},
    "kind_labels": {
        "http_exchange": "HTTP výměna",
        "nuclei_match": "Nuclei shoda",
        "port_scan": "Sken portů",
        "tls_certificate": "TLS certifikát",
        "crawl_result": "Výsledek crawlu",
        "tool_output": "Výstup nástroje",
        "manual_note": "Ruční poznámka",
        "oast_callback": "OAST callback",
    },
    "relation_labels": {"proof": "Přímý důkaz", "supporting": "Podpůrný důkaz"},
    "event_labels": {
        "created": "Vytvořeno",
        "evidence_linked": "Připojen důkaz",
        "verified": "Ověřeno",
        "status_changed": "Změna stavu",
        "reobserved": "Znovu pozorováno",
        "retest_requested": "Vyžádán retest",
    },
}

_EN: dict[str, Any] = {
    "document_title": "Security report",
    "title": "Security report",
    "reportId": "Report ID",
    "generatedAt": "Generated (UTC)",
    "generatedBy": "Generated by",
    "summaryTitle": "Executive summary",
    "summaryIntro": (
        "This report summarizes findings observed during the authorized engagement. A finding is "
        "marked as Verified only when it is backed by stored evidence of the required kind."
    ),
    "totalFindings": "Findings total",
    "verificationNote": (
        "Needs manual verification and Open are not confirmed vulnerabilities - they require "
        "human review."
    ),
    "scopeTitle": "Scope and authorization",
    "authorizationRef": "Authorization reference",
    "authorizedBy": "Authorized by",
    "validity": "Validity (UTC)",
    "engagementStatus": "Engagement status",
    "domains": "Domains",
    "ips": "IP addresses / CIDR",
    "ports": "Allowed ports",
    "excludedDomains": "Excluded domains",
    "excludedIps": "Excluded IPs / CIDR",
    "allowedTools": "Allowed tools",
    "rateLimit": "Rate limit",
    "none": "—",
    "findingsTitle": "Findings",
    "findingColumn": "Finding",
    "severityColumn": "Severity",
    "statusColumn": "Status",
    "countColumn": "Count",
    "assetColumn": "Asset",
    "asset": "Asset",
    "parameter": "Parameter",
    "cwe": "CWE",
    "confidence": "Confidence",
    "category": "Category",
    "sourceTool": "Source tool",
    "firstSeen": "First seen (UTC)",
    "lastSeen": "Last seen (UTC)",
    "descriptionLabel": "Description",
    "remediation": "Recommended remediation",
    "verification": "Verification",
    "verifiedAt": "Verified at",
    "verifiedBy": "Verified by",
    "notVerified": "Not verified yet.",
    "evidence": "Evidence",
    "evidenceSha": "SHA-256",
    "evidenceSize": "Size",
    "redactions": "Redactions",
    "noEvidence": "No evidence is linked to this finding.",
    "history": "History",
    "historyTime": "Time (UTC)",
    "historyEvent": "Event",
    "historyActor": "Actor",
    "historyChange": "Status change",
    "historyNote": "Note",
    "noFindings": "No findings are available yet.",
    "noFindingsText": (
        "Run recon or safe-active checks in the sandbox; findings are created automatically from "
        "stored evidence."
    ),
    "limitationsTitle": "Methodology and limitations",
    "limitations": [
        (
            "ATREI performs only read-only and safe-active checks inside the approved engagement "
            "scope. It does not perform brute force, credential attacks, account creation, "
            "persistence or destructive operations."
        ),
        (
            "Automatically verified findings are backed by stored, redacted evidence of a specific "
            "kind. Findings marked Needs manual verification must be confirmed by a human."
        ),
        (
            "Secret redaction is best effort; treat evidence content and this report as "
            "sensitive data."
        ),
        (
            "This report reflects the data at generation time and does not replace human risk "
            "assessment."
        ),
    ],
    "footer": "Generated by ATREI - safe-by-default autonomous security assessment",
    "disclaimer": (
        "For authorized security testing only. Evidence is stored in redacted form and can be "
        "verified with its SHA-256 digest."
    ),
    "severity_labels": {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Info",
    },
    "status_labels": {
        "open": "Open",
        "verified": "Verified",
        "needs_manual_verification": "Needs manual verification",
        "false_positive": "False positive",
        "accepted_risk": "Accepted risk",
        "fixed": "Fixed",
    },
    "engagement_status_labels": {
        "draft": "Draft",
        "active": "Active",
        "paused": "Paused",
        "completed": "Completed",
        "archived": "Archived",
    },
    "confidence_labels": {"low": "Low", "medium": "Medium", "high": "High"},
    "kind_labels": {
        "http_exchange": "HTTP exchange",
        "nuclei_match": "Nuclei match",
        "port_scan": "Port scan",
        "tls_certificate": "TLS certificate",
        "crawl_result": "Crawl result",
        "tool_output": "Tool output",
        "manual_note": "Manual note",
        "oast_callback": "OAST callback",
    },
    "relation_labels": {"proof": "Proof", "supporting": "Supporting"},
    "event_labels": {
        "created": "Created",
        "evidence_linked": "Evidence linked",
        "verified": "Verified",
        "status_changed": "Status changed",
        "reobserved": "Re-observed",
        "retest_requested": "Retest requested",
    },
}

STRINGS: dict[str, dict[str, Any]] = {"cs": _CS, "en": _EN}


class ReportNotFound(LookupError):
    """Raised when a report, engagement or stored report file does not exist."""


class ReportError(ValueError):
    """Raised for invalid report parameters."""


def _fmt_dt(value: datetime | None) -> str:
    if value is None:
        return "—"
    if value.tzinfo is not None:
        value = value.astimezone(UTC).replace(tzinfo=None)
    return value.strftime("%Y-%m-%d %H:%M UTC")


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is not None:
        value = value.astimezone(UTC).replace(tzinfo=None)
    return value.isoformat(timespec="seconds") + "Z"


def _safe_excerpt(settings: Settings, evidence: Evidence) -> str:
    try:
        content = read_evidence_content(settings.evidence_dir, evidence)
    except Exception:
        return "(evidence blob is unavailable)"
    if len(content) > _EXCERPT_LIMIT:
        return content[:_EXCERPT_LIMIT] + "\n… (excerpt truncated)"
    return content


def _load_findings(db: Session, engagement_id: str) -> list[Finding]:
    rows = list(
        db.scalars(
            select(Finding)
            .where(Finding.engagement_id == engagement_id)
            .order_by(Finding.created_at.asc(), Finding.id.asc())
        ).all()
    )
    rows.sort(key=lambda item: (SEVERITY_ORDER.get(item.severity, 99), item.title.lower(), item.id))
    return rows


def _links_for(finding: Finding) -> list[FindingEvidence]:
    return sorted(finding.evidence_links, key=lambda link: link.id or 0)


def _build_payload(
    *,
    settings: Settings,
    s: dict[str, Any],
    language: str,
    report_id: str,
    generated_at: datetime,
    generated_by: str,
    engagement: Engagement,
    findings: list[Finding],
) -> tuple[dict[str, Any], dict[str, Any]]:
    by_severity = {name: 0 for name in FINDING_SEVERITIES}
    by_status = {name: 0 for name in FINDING_STATUSES}
    for finding in findings:
        if finding.severity in by_severity:
            by_severity[finding.severity] += 1
        if finding.status in by_status:
            by_status[finding.status] += 1

    engagement_json = {
        "id": engagement.id,
        "name": engagement.name,
        "client": engagement.client,
        "description": engagement.description,
        "authorization_ref": engagement.authorization_ref,
        "authorized_by": engagement.authorized_by,
        "valid_from": _iso(engagement.valid_from),
        "valid_until": _iso(engagement.valid_until),
        "status": engagement.status,
        "allow_active_checks": engagement.allow_active_checks,
        "rate_limit_rps": engagement.rate_limit_rps,
        "in_scope_domains": list(engagement.in_scope_domains or []),
        "in_scope_ips": list(engagement.in_scope_ips or []),
        "allowed_ports": list(engagement.allowed_ports or []),
        "excluded_domains": list(engagement.excluded_domains or []),
        "excluded_ips": list(engagement.excluded_ips or []),
        "allowed_tools": list(engagement.allowed_tools or []),
    }
    summary_json = {
        "total": len(findings),
        "verified": by_status["verified"],
        "needs_manual_verification": by_status["needs_manual_verification"],
        "open": by_status["open"],
        "by_severity": by_severity,
        "by_status": by_status,
    }

    payload_findings: list[dict[str, Any]] = []
    html_findings: list[dict[str, Any]] = []
    for finding in findings:
        evidence_json: list[dict[str, Any]] = []
        evidence_html: list[dict[str, Any]] = []
        for link in _links_for(finding):
            item = link.evidence
            if item is None:
                continue
            evidence_json.append(
                {
                    "id": item.id,
                    "title": item.title,
                    "kind": item.kind,
                    "relation": link.relation,
                    "sha256": item.sha256,
                    "size_bytes": item.size_bytes,
                    "redacted": item.redacted,
                    "redactions": list(item.redactions or []),
                    "created_at": _iso(item.created_at),
                }
            )
            evidence_html.append(
                {
                    "title": item.title,
                    "kind": item.kind,
                    "kind_label": s["kind_labels"].get(item.kind, item.kind),
                    "relation_label": s["relation_labels"].get(link.relation, link.relation),
                    "sha256": item.sha256,
                    "size_bytes": item.size_bytes,
                    "redactions": list(item.redactions or []),
                    "excerpt": _safe_excerpt(settings, item),
                }
            )
        events_json = [
            {
                "ts": _iso(event.ts),
                "event": event.event,
                "actor": event.actor,
                "from_status": event.from_status,
                "to_status": event.to_status,
                "note": event.note,
            }
            for event in sorted(finding.events, key=lambda e: e.id or 0)
        ]
        events_html = [
            {
                "ts": _fmt_dt(event.ts),
                "event_label": s["event_labels"].get(event.event, event.event),
                "actor": event.actor,
                "from_status_label": (
                    s["status_labels"].get(event.from_status, event.from_status)
                    if event.from_status
                    else None
                ),
                "to_status_label": (
                    s["status_labels"].get(event.to_status, event.to_status)
                    if event.to_status
                    else None
                ),
                "note": event.note,
            }
            for event in sorted(finding.events, key=lambda e: e.id or 0)
        ]
        common = {
            "id": finding.id,
            "title": finding.title,
            "description": finding.description,
            "remediation": finding.remediation,
            "severity": finding.severity,
            "status": finding.status,
            "category": finding.category,
            "asset": finding.asset,
            "parameter": finding.parameter,
            "cwe": cwe_label(finding.cwe_id),
            "cwe_id": finding.cwe_id,
            "cvss_vector": finding.cvss_vector,
            "cvss_score": finding.cvss_score,
            "cvss_v4_vector": finding.cvss_v4_vector,
            "confidence": finding.confidence,
            "proof_requirement": finding.proof_requirement,
            "source_tool": finding.source_tool,
            "verified_at": _iso(finding.verified_at),
            "verified_by": finding.verified_by,
            "verification_reason": finding.verification_reason,
            "first_seen_at": _iso(finding.first_seen_at),
            "last_seen_at": _iso(finding.last_seen_at),
        }
        payload_findings.append(
            {
                **common,
                "details": dict(finding.details or {}),
                "evidence": evidence_json,
                "history": events_json,
            }
        )
        html_findings.append(
            {
                **common,
                "first_seen_at": _fmt_dt(finding.first_seen_at),
                "last_seen_at": _fmt_dt(finding.last_seen_at),
                "verified_at": _fmt_dt(finding.verified_at) if finding.verified_at else None,
                "evidence": evidence_html,
                "events": events_html,
            }
        )

    payload = {
        "schema": REPORT_SCHEMA,
        "report_id": report_id,
        "generated_at": _iso(generated_at),
        "generated_by": generated_by,
        "language": language,
        "generator": {"name": "ATREI", "version": __version__},
        "engagement": engagement_json,
        "summary": summary_json,
        "findings": payload_findings,
    }
    html_context = {
        "s": s,
        "language": language,
        "version": __version__,
        "report_id": report_id,
        "generated_at": _fmt_dt(generated_at),
        "generated_by": generated_by,
        "engagement": {
            **engagement_json,
            "valid_from": _fmt_dt(engagement.valid_from),
            "valid_until": _fmt_dt(engagement.valid_until),
        },
        "summary": summary_json,
        "findings": html_findings,
        "severity_order": list(FINDING_SEVERITIES),
        "status_order": list(FINDING_STATUSES),
    }
    return payload, html_context


def _write_report_file(directory: Path, name: str, data: bytes) -> None:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = directory / name
    fd, temp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(directory))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp_name)
        raise


def generate_report(
    db: Session,
    settings: Settings,
    *,
    engagement_id: str,
    language: str,
    generated_by: str,
) -> Report:
    """Render and store an HTML + JSON report snapshot for the current finding state."""
    if language not in REPORT_LANGUAGES:
        raise ReportError(f"unsupported report language '{language}' (choose from: cs, en)")
    engagement = db.get(Engagement, engagement_id)
    if engagement is None:
        raise ReportNotFound("Engagement not found")

    findings = _load_findings(db, engagement_id)
    strings = STRINGS[language]
    report_id = new_uuid()
    generated_at = utcnow()
    payload, html_context = _build_payload(
        settings=settings,
        s=strings,
        language=language,
        report_id=report_id,
        generated_at=generated_at,
        generated_by=generated_by,
        engagement=engagement,
        findings=findings,
    )
    json_bytes = (json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode(
        "utf-8"
    )
    html_text = render_report_html(html_context)
    html_bytes = html_text.encode("utf-8")

    relative_html = f"{engagement_id}/{report_id}.html"
    relative_json = f"{engagement_id}/{report_id}.json"
    directory = settings.reports_dir / engagement_id
    _write_report_file(directory, f"{report_id}.html", html_bytes)
    _write_report_file(directory, f"{report_id}.json", json_bytes)

    by_severity = {name: payload["summary"]["by_severity"][name] for name in FINDING_SEVERITIES}
    by_status = {name: payload["summary"]["by_status"][name] for name in FINDING_STATUSES}
    report = Report(
        id=report_id,
        engagement_id=engagement_id,
        language=language,
        title=f"{strings['title']} - {engagement.name}"[:300],
        finding_count=len(findings),
        verified_count=by_status["verified"],
        severity_counts=by_severity,
        status_counts=by_status,
        html_sha256=hashlib.sha256(html_bytes).hexdigest(),
        json_sha256=hashlib.sha256(json_bytes).hexdigest(),
        html_path=relative_html,
        json_path=relative_json,
        generated_by=generated_by[:128],
        created_at=generated_at,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report


def _report_file(settings: Settings, report: Report, fmt: str) -> Path:
    relative = report.html_path if fmt == "html" else report.json_path
    if not relative:
        raise ReportNotFound("Report file is not available")
    root = settings.reports_dir.resolve()
    candidate = (settings.reports_dir / relative).resolve()
    if root not in candidate.parents:
        raise ReportNotFound("Report file is outside the reports directory")
    if not candidate.is_file():
        raise ReportNotFound("Report file is missing from disk")
    return candidate


def read_report_file(settings: Settings, report: Report, fmt: str) -> bytes:
    if fmt not in REPORT_FORMATS:
        raise ReportError(f"unsupported report format '{fmt}' (choose from: html, json)")
    try:
        return _report_file(settings, report, fmt).read_bytes()
    except ReportNotFound:
        raise
    except OSError as exc:
        raise ReportNotFound("Report file could not be read") from exc


def list_reports(
    db: Session, *, engagement_id: str | None = None, limit: int = 50, offset: int = 0
) -> tuple[list[Report], int]:
    from sqlalchemy import func

    query = select(Report)
    count_query = select(func.count()).select_from(Report)
    if engagement_id:
        query = query.where(Report.engagement_id == engagement_id)
        count_query = count_query.where(Report.engagement_id == engagement_id)
    total = int(db.scalar(count_query) or 0)
    rows = db.scalars(
        query.order_by(Report.created_at.desc(), Report.id.desc()).limit(limit).offset(offset)
    ).all()
    return list(rows), total
