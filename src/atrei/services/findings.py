"""Findings service: deduplicated creation, evidence linking, verification and triage."""

from __future__ import annotations

import hashlib
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from atrei.db.models import (
    Engagement,
    Evidence,
    Finding,
    FindingEvent,
    FindingEvidence,
    Run,
    utcnow,
)
from atrei.findings.cvss import CvssError, validate_cvss
from atrei.findings.rules import (
    CONFIDENCE_LEVELS,
    FINDING_SEVERITIES,
    FINDING_STATUSES,
    PROOF_REQUIREMENTS,
    TRIAGE_STATUSES,
    finding_status_for_evidence,
    satisfied_proof_evidence,
)
from atrei.services.runs import RunConflict, RunNotFound, create_run
from atrei.tools.catalog import TOOL_SPECS


class FindingNotFound(LookupError):
    """Raised when a finding, engagement or evidence record does not exist."""


class FindingConflict(RuntimeError):
    """Raised when a status change is not allowed by the verification rules."""


class FindingValidationError(ValueError):
    """Raised when finding input is invalid."""


def make_dedupe_key(
    engagement_id: str, category: str, asset: str, parameter: str | None, key: str
) -> str:
    material = "|".join(
        [
            engagement_id.strip(),
            category.strip().lower(),
            asset.strip().lower(),
            (parameter or "").strip().lower(),
            key.strip().lower(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:40]


def cwe_label(cwe_id: int | None) -> str | None:
    return f"CWE-{cwe_id}" if cwe_id is not None else None


def _add_event(
    finding: Finding,
    *,
    event: str,
    actor: str,
    from_status: str | None = None,
    to_status: str | None = None,
    note: str = "",
    details: dict[str, Any] | None = None,
) -> FindingEvent:
    entry = FindingEvent(
        event=event,
        actor=actor[:128],
        from_status=from_status,
        to_status=to_status,
        note=note[:4000],
        details=dict(details or {}),
    )
    finding.events.append(entry)
    return entry


def link_evidence(
    finding: Finding, evidence: Evidence, relation: str = "supporting"
) -> tuple[FindingEvidence, bool]:
    """Attach evidence to a finding. Returns ``(link, created)``."""
    if relation not in {"proof", "supporting"}:
        raise FindingValidationError("relation must be 'proof' or 'supporting'")
    for link in finding.evidence_links:
        if link.evidence_id == evidence.id:
            if relation == "proof" and link.relation != "proof":
                link.relation = "proof"
            return link, False
    link = FindingEvidence(evidence=evidence, relation=relation)
    finding.evidence_links.append(link)
    return link, True


def evaluate_verification(finding: Finding, *, actor: str = "system") -> bool:
    """Re-derive evidence-backed status for non-triaged findings. Returns True if it changed."""
    if finding.status in TRIAGE_STATUSES:
        return False
    links = list(finding.evidence_links)
    new_status, reason = finding_status_for_evidence(links, finding.proof_requirement)
    previous = finding.status
    finding.verification_reason = reason
    if new_status == "verified":
        if previous != "verified" or finding.verified_at is None:
            finding.verified_at = utcnow()
            finding.verified_by = actor[:128]
        if previous != "verified":
            finding.status = "verified"
            _add_event(
                finding,
                event="verified",
                actor=actor,
                from_status=previous,
                to_status="verified",
                note=reason,
            )
            return True
        return False
    if new_status != previous:
        finding.status = new_status
        if previous == "verified":
            finding.verified_at = None
            finding.verified_by = None
        _add_event(
            finding,
            event="status_changed",
            actor=actor,
            from_status=previous,
            to_status=new_status,
            note=reason,
        )
        return True
    return False


def _validate_inputs(
    *,
    title: str,
    severity: str,
    confidence: str,
    proof_requirement: str,
    cwe_id: int | None,
    cvss_vector: str | None,
    cvss_score: float | None,
    cvss_v4_vector: str | None,
) -> tuple[float | None, str | None]:
    if not title.strip():
        raise FindingValidationError("finding title must not be empty")
    if len(title.strip()) > 300:
        raise FindingValidationError("finding title is too long (maximum 300 characters)")
    if severity not in FINDING_SEVERITIES:
        raise FindingValidationError(
            f"invalid severity '{severity}' (choose from: {', '.join(FINDING_SEVERITIES)})"
        )
    if confidence not in CONFIDENCE_LEVELS:
        raise FindingValidationError(
            f"invalid confidence '{confidence}' (choose from: {', '.join(CONFIDENCE_LEVELS)})"
        )
    if proof_requirement not in PROOF_REQUIREMENTS:
        choices = ", ".join(PROOF_REQUIREMENTS)
        raise FindingValidationError(
            f"invalid proof requirement '{proof_requirement}' (choose from: {choices})"
        )
    if cwe_id is not None and not (1 <= int(cwe_id) <= 1999):
        raise FindingValidationError("cwe_id must be a CWE number between 1 and 1999")
    try:
        return validate_cvss(cvss_vector, cvss_score, cvss_v4_vector)
    except CvssError as exc:
        raise FindingValidationError(str(exc)) from exc


def create_or_update_finding(
    db: Session,
    *,
    engagement_id: str,
    title: str,
    severity: str,
    description: str = "",
    remediation: str = "",
    category: str = "general",
    asset: str = "",
    parameter: str | None = None,
    cwe_id: int | None = None,
    cvss_vector: str | None = None,
    cvss_score: float | None = None,
    cvss_v4_vector: str | None = None,
    confidence: str = "medium",
    proof_requirement: str = "http_exchange",
    dedupe_key: str | None = None,
    source_tool: str | None = None,
    details: dict[str, Any] | None = None,
    evidence: list[tuple[Evidence, str]] | None = None,
    actor: str = "system",
    commit: bool = True,
) -> tuple[Finding, bool]:
    """Create a finding or merge into the existing one with the same dedupe key.

    Returns ``(finding, created)``. New findings get ``open`` / ``needs_manual_verification`` /
    ``verified`` depending on the linked evidence; existing findings are re-observed and their
    verification is re-evaluated (triage statuses such as ``false_positive`` are never overridden).
    """
    resolved_score, resolved_v4 = _validate_inputs(
        title=title,
        severity=severity,
        confidence=confidence,
        proof_requirement=proof_requirement,
        cwe_id=cwe_id,
        cvss_vector=cvss_vector,
        cvss_score=cvss_score,
        cvss_v4_vector=cvss_v4_vector,
    )
    engagement = db.get(Engagement, engagement_id)
    if engagement is None:
        raise FindingNotFound("Engagement not found")
    clean_title = title.strip()
    clean_category = (category or "general").strip().lower()[:64] or "general"
    clean_asset = (asset or "").strip()[:512]
    clean_parameter = parameter.strip()[:256] if parameter and parameter.strip() else None
    key = dedupe_key or make_dedupe_key(
        engagement_id, clean_category, clean_asset, clean_parameter, clean_title
    )
    key = key[:64]

    existing = db.scalar(
        select(Finding).where(Finding.engagement_id == engagement_id, Finding.dedupe_key == key)
    )
    now = utcnow()
    if existing is not None:
        previous_status = existing.status
        existing.last_seen_at = now
        if description and not existing.description:
            existing.description = description
        if remediation and not existing.remediation:
            existing.remediation = remediation
        # A finding previously marked "fixed" that is observed again is reopened so the
        # evidence-backed status can be re-derived (false_positive / accepted_risk stay protected).
        reopened_from_fixed = previous_status == "fixed"
        if reopened_from_fixed:
            existing.status = "open"
            existing.verification_reason = "Finding re-appeared after being marked fixed."
        for evidence_item, relation in evidence or []:
            _link_with_event(existing, evidence_item, relation, actor)
        _add_event(
            existing,
            event="reobserved",
            actor=actor,
            from_status=previous_status,
            to_status=existing.status,
            note=(
                "The finding was observed again and reopened after being marked fixed."
                if reopened_from_fixed
                else "The finding was observed again by a new run."
            ),
            details={
                "source_tool": source_tool,
                "dedupe_key": key,
                "reopened_from_fixed": reopened_from_fixed,
            },
        )
        evaluate_verification(existing, actor=actor)
        existing.updated_at = now
        if commit:
            db.commit()
            db.refresh(existing)
        else:
            db.flush()
        return existing, False

    finding = Finding(
        engagement_id=engagement_id,
        title=clean_title,
        description=description.strip(),
        remediation=remediation.strip(),
        severity=severity,
        status="open",
        category=clean_category,
        asset=clean_asset,
        parameter=clean_parameter,
        cwe_id=int(cwe_id) if cwe_id is not None else None,
        cvss_vector=cvss_vector.strip() if cvss_vector else None,
        cvss_score=resolved_score,
        cvss_v4_vector=resolved_v4,
        confidence=confidence,
        proof_requirement=proof_requirement,
        dedupe_key=key,
        source_tool=source_tool[:64] if source_tool else None,
        details=dict(details or {}),
        verification_reason="No evidence has been linked to this finding yet.",
        first_seen_at=now,
        last_seen_at=now,
    )
    finding.evidence_links = []
    finding.events = []
    db.add(finding)
    db.flush()
    _add_event(
        finding,
        event="created",
        actor=actor,
        to_status="open",
        details={"severity": severity, "category": clean_category, "dedupe_key": key},
    )
    for evidence_item, relation in evidence or []:
        _link_with_event(finding, evidence_item, relation, actor)
    evaluate_verification(finding, actor=actor)
    if commit:
        db.commit()
        db.refresh(finding)
    else:
        db.flush()
    return finding, True


def _link_with_event(finding: Finding, evidence: Evidence, relation: str, actor: str) -> None:
    link, created = link_evidence(finding, evidence, relation)
    if created:
        _add_event(
            finding,
            event="evidence_linked",
            actor=actor,
            note=f"Linked {evidence.kind} evidence ({relation}).",
            details={"evidence_id": evidence.id, "kind": evidence.kind, "relation": link.relation},
        )


def attach_evidence(
    db: Session,
    finding: Finding,
    evidence: Evidence,
    *,
    relation: str = "supporting",
    actor: str = "operator",
) -> Finding:
    if evidence.engagement_id != finding.engagement_id:
        raise FindingValidationError("evidence belongs to a different engagement")
    _link_with_event(finding, evidence, relation, actor)
    evaluate_verification(finding, actor=actor)
    finding.updated_at = utcnow()
    db.commit()
    db.refresh(finding)
    return finding


def set_finding_status(
    db: Session,
    finding: Finding,
    status: str,
    *,
    note: str = "",
    actor: str = "operator",
) -> Finding:
    """Apply an operator status change, enforcing that ``verified`` needs proof evidence."""
    if status not in FINDING_STATUSES:
        raise FindingValidationError(
            f"invalid status '{status}' (choose from: {', '.join(FINDING_STATUSES)})"
        )
    previous = finding.status
    if status == previous:
        return finding
    now = utcnow()
    note_clean = note.strip()[:4000]

    if status == "verified":
        proofs = satisfied_proof_evidence(finding.evidence_links, finding.proof_requirement)
        if not proofs:
            raise FindingConflict(
                "A finding can only be verified with linked proof evidence of kind "
                f"'{finding.proof_requirement}'. Attach the required evidence first."
            )
        finding.status = "verified"
        finding.verified_at = now
        finding.verified_by = actor[:128]
        finding.verification_reason = (
            "Verified by operator against linked proof evidence: "
            + ", ".join(sorted({link.evidence.id for link in proofs if link.evidence}))
        )
        _add_event(
            finding,
            event="verified",
            actor=actor,
            from_status=previous,
            to_status="verified",
            note=note_clean or finding.verification_reason,
        )
    elif status in TRIAGE_STATUSES:
        finding.status = status
        _add_event(
            finding,
            event="status_changed",
            actor=actor,
            from_status=previous,
            to_status=status,
            note=note_clean,
        )
    elif status == "open":
        if previous not in TRIAGE_STATUSES:
            raise FindingConflict(
                f"Cannot move a finding from '{previous}' back to 'open'; "
                "status is derived from linked evidence unless the finding was triaged."
            )
        derived, reason = finding_status_for_evidence(
            finding.evidence_links, finding.proof_requirement
        )
        finding.status = derived
        finding.verification_reason = reason
        if derived == "verified" and finding.verified_at is None:
            finding.verified_at = now
            finding.verified_by = actor[:128]
        _add_event(
            finding,
            event="status_changed",
            actor=actor,
            from_status=previous,
            to_status=derived,
            note=note_clean or "Finding reopened; status re-derived from linked evidence.",
        )
    elif status == "needs_manual_verification":
        if previous != "open":
            raise FindingConflict(
                f"Cannot move a finding from '{previous}' to 'needs_manual_verification'"
            )
        finding.status = status
        _add_event(
            finding,
            event="status_changed",
            actor=actor,
            from_status=previous,
            to_status=status,
            note=note_clean or "Marked for manual verification by the operator.",
        )
    else:  # pragma: no cover - all statuses handled above
        raise FindingValidationError(f"unsupported status '{status}'")
    finding.updated_at = now
    db.commit()
    db.refresh(finding)
    return finding


def counts_for_engagement(db: Session, engagement_id: str) -> tuple[dict[str, int], dict[str, int]]:
    """Return ``(by_severity, by_status)`` count dicts with every known key present."""
    by_severity = {name: 0 for name in FINDING_SEVERITIES}
    by_status = {name: 0 for name in FINDING_STATUSES}
    rows = db.execute(
        select(Finding.severity, Finding.status, func.count())
        .where(Finding.engagement_id == engagement_id)
        .group_by(Finding.severity, Finding.status)
    ).all()
    for severity, status, count in rows:
        if severity in by_severity:
            by_severity[severity] += int(count)
        if status in by_status:
            by_status[status] += int(count)
    return by_severity, by_status


def request_retest(
    db: Session,
    finding: Finding,
    *,
    policy_engine: Any,
    actor: str = "operator",
    max_tasks: int = 25,
) -> Run:
    """Schedule a scoped recon run re-executing the finding's source tool on its asset.

    The run goes through the normal planning/policy path (active engagement, allowed tool set,
    scope); its analyzer output is deduplicated into the existing finding as a re-observation. A
    finding marked ``fixed`` that is observed again by the retest run is reopened and re-derived
    from evidence. Findings without a sandbox source tool must be retested manually.
    """
    tool = (finding.source_tool or "").strip().lower()
    if tool not in TOOL_SPECS:
        raise FindingConflict(
            "This finding has no automatic retest adapter "
            f"(source tool: '{finding.source_tool or 'manual'}'). "
            "Re-run the tool manually and attach new evidence."
        )
    target = (finding.asset or "").strip()
    if not target:
        raise FindingConflict("Finding has no asset that could be retested.")
    try:
        run = create_run(
            db,
            engagement_id=finding.engagement_id,
            tools=[tool],
            targets=[target],
            created_by=f"retest:{actor}"[:128],
            policy_engine=policy_engine,
            max_tasks=max_tasks,
        )
    except (RunConflict, RunNotFound) as exc:
        raise FindingConflict(str(exc)) from exc
    except ValueError as exc:
        raise FindingValidationError(f"cannot retest automatically: {exc}") from exc
    _add_event(
        finding,
        event="retest_requested",
        actor=actor,
        from_status=finding.status,
        to_status=finding.status,
        note=f"Retest run {run.id} scheduled with {tool} on {target}.",
        details={"run_id": run.id, "tool": tool, "target": target},
    )
    finding.updated_at = utcnow()
    db.commit()
    db.refresh(finding)
    return run
