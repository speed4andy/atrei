"""Evidence, findings and report API routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from atrei.api.deps import AuditDep, CurrentAuth, DbSession
from atrei.api.schemas import (
    EvidenceContentOut,
    EvidenceCreate,
    EvidenceList,
    EvidenceOut,
    EvidenceVerificationOut,
    FindingCreate,
    FindingDetailOut,
    FindingEventOut,
    FindingEvidenceAttach,
    FindingEvidenceLinkOut,
    FindingList,
    FindingOut,
    FindingStatusUpdate,
    ReportCreate,
    ReportList,
    ReportOut,
    RunDetailOut,
    _iso_utc,
)
from atrei.db.models import Evidence, Finding, Report, Run
from atrei.findings.rules import (
    EVIDENCE_KINDS,
    FINDING_SEVERITIES,
    FINDING_STATUSES,
    PROOF_REQUIREMENTS,
)
from atrei.services.evidence import (
    EvidenceError,
    EvidenceNotFound,
    list_evidence,
    read_evidence_content,
    store_evidence,
    verify_evidence_blob,
)
from atrei.services.findings import (
    FindingConflict,
    FindingNotFound,
    FindingValidationError,
    attach_evidence,
    counts_for_engagement,
    create_or_update_finding,
    cwe_label,
    request_retest,
    set_finding_status,
)
from atrei.services.reports import (
    REPORT_FORMATS,
    ReportError,
    ReportNotFound,
    generate_report,
    list_reports,
    read_report_file,
)

evidence_router = APIRouter(prefix="/evidence", tags=["evidence"])
findings_router = APIRouter(prefix="/findings", tags=["findings"])
reports_router = APIRouter(prefix="/reports", tags=["reports"])

_HTML_REPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)


# --------------------------------------------------------------------------- converters


def _finding_out(finding: Finding) -> FindingOut:
    out = FindingOut.model_validate(finding)
    out.cwe = cwe_label(finding.cwe_id)
    return out


def _finding_detail(finding: Finding) -> FindingDetailOut:
    links: list[FindingEvidenceLinkOut] = []
    for link in finding.evidence_links:
        item = link.evidence
        if item is None:
            continue
        links.append(
            FindingEvidenceLinkOut(
                evidence_id=item.id,
                title=item.title,
                kind=item.kind,
                relation=link.relation,
                sha256=item.sha256,
                size_bytes=item.size_bytes,
                redacted=item.redacted,
                redactions=list(item.redactions or []),
                summary=item.summary,
                created_at=_iso_utc(item.created_at),
            )
        )
    events = [
        FindingEventOut(
            id=event.id,
            ts=_iso_utc(event.ts) or "",
            event=event.event,
            actor=event.actor,
            from_status=event.from_status,
            to_status=event.to_status,
            note=event.note,
        )
        for event in sorted(finding.events, key=lambda item: item.id or 0)
    ]
    return FindingDetailOut(
        **_finding_out(finding).model_dump(),
        details=dict(finding.details or {}),
        evidence=links,
        events=events,
    )


def _get_evidence(db: Session, evidence_id: str) -> Evidence:
    evidence = db.get(Evidence, evidence_id)
    if evidence is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found")
    return evidence


def _get_finding(db: Session, finding_id: str) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return finding


def _get_report(db: Session, report_id: str) -> Report:
    report = db.get(Report, report_id)
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    return report


def _evidence_dir(request: Request) -> Any:
    return request.app.state.settings.evidence_dir


def _list_counts(db: Session, engagement_id: str | None) -> tuple[dict[str, int], dict[str, int]]:
    if engagement_id:
        return counts_for_engagement(db, engagement_id)
    by_severity = {name: 0 for name in FINDING_SEVERITIES}
    by_status = {name: 0 for name in FINDING_STATUSES}
    rows = db.execute(
        select(Finding.severity, Finding.status, func.count()).group_by(
            Finding.severity, Finding.status
        )
    ).all()
    for severity, finding_status, count in rows:
        if severity in by_severity:
            by_severity[severity] += int(count)
        if finding_status in by_status:
            by_status[finding_status] += int(count)
    return by_severity, by_status


# --------------------------------------------------------------------------- evidence


@evidence_router.get("", response_model=EvidenceList)
def list_evidence_endpoint(
    db: DbSession,
    _auth: CurrentAuth,
    engagement_id: str | None = Query(default=None),
    run_id: str | None = Query(default=None),
    finding_id: str | None = Query(default=None),
    kind: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> EvidenceList:
    if kind is not None and kind not in EVIDENCE_KINDS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown evidence kind '{kind}'",
        )
    rows, total = list_evidence(
        db,
        engagement_id=engagement_id,
        run_id=run_id,
        finding_id=finding_id,
        kind=kind,
        limit=limit,
        offset=offset,
    )
    return EvidenceList(items=[EvidenceOut.model_validate(row) for row in rows], total=total)


@evidence_router.post("", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED)
def create_evidence_endpoint(
    payload: EvidenceCreate,
    request: Request,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> EvidenceOut:
    settings = request.app.state.settings
    try:
        evidence = store_evidence(
            db,
            evidence_dir=settings.evidence_dir,
            engagement_id=payload.engagement_id,
            kind=payload.kind,
            title=payload.title,
            content=payload.content,
            summary=payload.summary,
            source="manual",
            created_by=auth.user.username,
            run_id=payload.run_id,
            details=payload.details,
            max_bytes=settings.max_evidence_bytes,
        )
    except EvidenceNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except EvidenceError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    audit.record(
        auth.user.username,
        "evidence.created",
        subject=evidence.id,
        details={
            "engagement_id": evidence.engagement_id,
            "kind": evidence.kind,
            "sha256": evidence.sha256,
            "size_bytes": evidence.size_bytes,
            "redactions": list(evidence.redactions or []),
        },
    )
    return EvidenceOut.model_validate(evidence)


@evidence_router.get("/{evidence_id}", response_model=EvidenceOut)
def get_evidence_endpoint(evidence_id: str, db: DbSession, _auth: CurrentAuth) -> EvidenceOut:
    return EvidenceOut.model_validate(_get_evidence(db, evidence_id))


@evidence_router.get("/{evidence_id}/content", response_model=EvidenceContentOut)
def get_evidence_content_endpoint(
    evidence_id: str, request: Request, db: DbSession, _auth: CurrentAuth
) -> EvidenceContentOut:
    evidence = _get_evidence(db, evidence_id)
    try:
        content = read_evidence_content(_evidence_dir(request), evidence)
    except EvidenceNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    base = EvidenceOut.model_validate(evidence)
    return EvidenceContentOut(**base.model_dump(), content=content)


@evidence_router.get("/{evidence_id}/verify", response_model=EvidenceVerificationOut)
def verify_evidence_endpoint(
    evidence_id: str, request: Request, db: DbSession, _auth: CurrentAuth
) -> EvidenceVerificationOut:
    evidence = _get_evidence(db, evidence_id)
    result = verify_evidence_blob(_evidence_dir(request), evidence)
    return EvidenceVerificationOut(
        evidence_id=evidence.id,
        valid=result.valid,
        exists=result.exists,
        expected_sha256=result.expected_sha256,
        actual_sha256=result.actual_sha256,
        expected_size=result.expected_size,
        actual_size=result.actual_size,
    )


# --------------------------------------------------------------------------- findings


@findings_router.get("", response_model=FindingList)
def list_findings_endpoint(
    db: DbSession,
    _auth: CurrentAuth,
    engagement_id: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> FindingList:
    if status_filter is not None and status_filter not in FINDING_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown finding status '{status_filter}'",
        )
    if severity is not None and severity not in FINDING_SEVERITIES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown severity '{severity}'",
        )
    query = select(Finding)
    count_query = select(func.count()).select_from(Finding)
    if engagement_id:
        query = query.where(Finding.engagement_id == engagement_id)
        count_query = count_query.where(Finding.engagement_id == engagement_id)
    if status_filter is not None:
        query = query.where(Finding.status == status_filter)
        count_query = count_query.where(Finding.status == status_filter)
    if severity is not None:
        query = query.where(Finding.severity == severity)
        count_query = count_query.where(Finding.severity == severity)
    total = int(db.scalar(count_query) or 0)
    rows = db.scalars(
        query.order_by(Finding.last_seen_at.desc(), Finding.id.desc()).limit(limit).offset(offset)
    ).all()
    by_severity, by_status = _list_counts(db, engagement_id)
    return FindingList(
        items=[_finding_out(row) for row in rows],
        total=total,
        by_severity=by_severity,
        by_status=by_status,
    )


@findings_router.post("", response_model=FindingDetailOut, status_code=status.HTTP_201_CREATED)
def create_finding_endpoint(
    payload: FindingCreate,
    response: Response,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> FindingDetailOut:
    if payload.proof_requirement not in PROOF_REQUIREMENTS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown proof requirement '{payload.proof_requirement}'",
        )
    evidence_items: list[tuple[Evidence, str]] = []
    for evidence_id in payload.evidence_ids:
        evidence = db.get(Evidence, evidence_id)
        if evidence is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=f"Evidence '{evidence_id}' not found"
            )
        if evidence.engagement_id != payload.engagement_id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Evidence belongs to a different engagement",
            )
        relation = "proof" if evidence.kind == payload.proof_requirement else "supporting"
        evidence_items.append((evidence, relation))
    try:
        finding, created = create_or_update_finding(
            db,
            engagement_id=payload.engagement_id,
            title=payload.title,
            description=payload.description,
            remediation=payload.remediation,
            severity=payload.severity,
            category=payload.category,
            asset=payload.asset,
            parameter=payload.parameter,
            cwe_id=payload.cwe_id,
            cvss_vector=payload.cvss_vector,
            cvss_score=payload.cvss_score,
            cvss_v4_vector=payload.cvss_v4_vector,
            confidence=payload.confidence,
            proof_requirement=payload.proof_requirement,
            source_tool="manual",
            details=payload.details,
            evidence=evidence_items,
            actor=auth.user.username,
        )
    except FindingNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except FindingValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    if not created:
        response.status_code = status.HTTP_200_OK
    audit.record(
        auth.user.username,
        "finding.created" if created else "finding.reobserved",
        subject=finding.id,
        details={
            "engagement_id": finding.engagement_id,
            "severity": finding.severity,
            "status": finding.status,
            "category": finding.category,
            "merged": not created,
        },
    )
    return _finding_detail(finding)


@findings_router.get("/{finding_id}", response_model=FindingDetailOut)
def get_finding_endpoint(finding_id: str, db: DbSession, _auth: CurrentAuth) -> FindingDetailOut:
    return _finding_detail(_get_finding(db, finding_id))


@findings_router.post("/{finding_id}/evidence", response_model=FindingDetailOut)
def attach_finding_evidence_endpoint(
    finding_id: str,
    payload: FindingEvidenceAttach,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> FindingDetailOut:
    finding = _get_finding(db, finding_id)
    evidence = _get_evidence(db, payload.evidence_id)
    previous = finding.status
    try:
        finding = attach_evidence(
            db, finding, evidence, relation=payload.relation, actor=auth.user.username
        )
    except FindingValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    audit.record(
        auth.user.username,
        "finding.evidence_linked",
        subject=finding.id,
        details={
            "evidence_id": evidence.id,
            "relation": payload.relation,
            "from_status": previous,
            "to_status": finding.status,
        },
    )
    db.expire_all()
    return _finding_detail(_get_finding(db, finding.id))


@findings_router.post("/{finding_id}/status", response_model=FindingDetailOut)
def update_finding_status_endpoint(
    finding_id: str,
    payload: FindingStatusUpdate,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> FindingDetailOut:
    finding = _get_finding(db, finding_id)
    previous = finding.status
    try:
        finding = set_finding_status(
            db, finding, payload.status, note=payload.note, actor=auth.user.username
        )
    except FindingConflict as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except FindingValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    if finding.status != previous:
        audit.record(
            auth.user.username,
            "finding.verified" if payload.status == "verified" else "finding.status_changed",
            subject=finding.id,
            details={
                "from_status": previous,
                "to_status": finding.status,
                "note": payload.note,
            },
        )
    db.expire_all()
    return _finding_detail(_get_finding(db, finding.id))


@findings_router.post(
    "/{finding_id}/retest", response_model=RunDetailOut, status_code=status.HTTP_201_CREATED
)
def retest_finding_endpoint(
    finding_id: str,
    request: Request,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> RunDetailOut:
    """Schedule a scoped sandbox run re-executing the finding's source tool on its asset."""
    finding = _get_finding(db, finding_id)
    manager = request.app.state.runs
    try:
        preflight_error = manager.preflight()
    except Exception as exc:
        preflight_error = str(exc)
    if preflight_error:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=preflight_error)
    try:
        run = request_retest(
            db,
            finding,
            policy_engine=request.app.state.policy_engine,
            actor=auth.user.username,
            max_tasks=request.app.state.settings.run_max_tasks,
        )
    except FindingConflict as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except FindingValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    run_id = run.id
    audit.record(
        auth.user.username,
        "finding.retest_requested",
        subject=finding_id,
        details={
            "run_id": run_id,
            "tool": finding.source_tool,
            "asset": finding.asset,
        },
    )
    manager.submit(run_id)
    db.expire_all()
    refreshed = db.get(Run, run_id)
    if refreshed is None:  # pragma: no cover - defensive
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    return RunDetailOut.model_validate(refreshed)


# --------------------------------------------------------------------------- reports


@reports_router.post("", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def create_report_endpoint(
    payload: ReportCreate,
    request: Request,
    db: DbSession,
    auth: CurrentAuth,
    audit: AuditDep,
) -> ReportOut:
    settings = request.app.state.settings
    try:
        report = generate_report(
            db,
            settings,
            engagement_id=payload.engagement_id,
            language=payload.language,
            generated_by=auth.user.username,
        )
    except ReportNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ReportError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    audit.record(
        auth.user.username,
        "report.generated",
        subject=report.id,
        details={
            "engagement_id": report.engagement_id,
            "language": report.language,
            "finding_count": report.finding_count,
            "verified_count": report.verified_count,
            "html_sha256": report.html_sha256,
            "json_sha256": report.json_sha256,
        },
    )
    return ReportOut.model_validate(report)


@reports_router.get("", response_model=ReportList)
def list_reports_endpoint(
    db: DbSession,
    _auth: CurrentAuth,
    engagement_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> ReportList:
    rows, total = list_reports(db, engagement_id=engagement_id, limit=limit, offset=offset)
    return ReportList(items=[ReportOut.model_validate(row) for row in rows], total=total)


@reports_router.get("/{report_id}", response_model=ReportOut)
def get_report_endpoint(report_id: str, db: DbSession, _auth: CurrentAuth) -> ReportOut:
    return ReportOut.model_validate(_get_report(db, report_id))


@reports_router.get("/{report_id}/download")
def download_report_endpoint(
    report_id: str,
    request: Request,
    db: DbSession,
    _auth: CurrentAuth,
    format: str = Query(default="html"),
    download: bool = Query(default=False),
) -> Response:
    report = _get_report(db, report_id)
    if format not in REPORT_FORMATS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unsupported report format '{format}' (choose from: html, json)",
        )
    try:
        data = read_report_file(request.app.state.settings, report, format)
    except ReportNotFound as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ReportError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    disposition = "attachment" if download else "inline"
    filename = f"atrei-report-{report.id[:8]}.{format}"
    headers = {
        "Content-Disposition": f'{disposition}; filename="{filename}"',
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }
    if format == "html":
        headers["Content-Security-Policy"] = _HTML_REPORT_CSP
        media_type = "text/html; charset=utf-8"
    else:
        media_type = "application/json"
    return Response(content=data, media_type=media_type, headers=headers)
