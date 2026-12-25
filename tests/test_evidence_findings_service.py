"""Evidence store and findings service tests (no HTTP, no Docker)."""

from __future__ import annotations

import stat

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from atrei.config import Settings
from atrei.db.models import Evidence, Finding
from atrei.services.evidence import (
    EvidenceError,
    EvidenceNotFound,
    blob_path,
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
    set_finding_status,
)
from tests.factories import engagement_row


def _evidence(
    db: Session,
    settings: Settings,
    engagement_id: str,
    *,
    kind: str = "http_exchange",
    title: str = "Captured HTTP exchange",
    content: str = "HTTP/1.1 200 OK\r\n\r\nhello",
    **kwargs: object,
) -> Evidence:
    return store_evidence(
        db,
        evidence_dir=settings.evidence_dir,
        engagement_id=engagement_id,
        kind=kind,
        title=title,
        content=content,
        **kwargs,  # type: ignore[arg-type]
    )


def _finding(
    db: Session,
    engagement_id: str,
    *,
    evidence: list[tuple[Evidence, str]] | None = None,
    **overrides: object,
) -> tuple[Finding, bool]:
    payload: dict[str, object] = {
        "engagement_id": engagement_id,
        "title": "Missing Content-Security-Policy header",
        "severity": "low",
        "category": "headers",
        "asset": "https://example.com",
        "parameter": "content-security-policy",
        "cwe_id": 693,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "proof_requirement": "http_exchange",
        "evidence": evidence or [],
    }
    payload.update(overrides)
    return create_or_update_finding(db, **payload)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- evidence store


def test_store_evidence_is_content_addressed_redacted_and_private(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        raw = (
            "HTTP/1.1 200 OK\r\n"
            "Set-Cookie: session=supersecret; HttpOnly\r\n"
            "Authorization: Bearer tok-123456789\r\n\r\n"
            "body with token=abc123"
        )
        evidence = _evidence(db, settings, engagement.id, content=raw, created_by="tester")

        assert evidence.kind == "http_exchange"
        assert evidence.redacted is True
        assert evidence.engagement_id == engagement.id
        assert "authorization_header" in evidence.redactions
        assert "cookie_header" in evidence.redactions
        assert "secret_parameter" in evidence.redactions
        assert evidence.storage_path == f"sha256/{evidence.sha256[:2]}/{evidence.sha256}"

        path = blob_path(settings.evidence_dir, evidence.sha256)
        assert path.is_file()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        stored = path.read_bytes().decode("utf-8")
        assert "supersecret" not in stored and "tok-123456789" not in stored
        assert "token=[REDACTED]" in stored
        assert evidence.size_bytes == len(stored.encode("utf-8"))
        assert read_evidence_content(settings.evidence_dir, evidence) == stored

        verification = verify_evidence_blob(settings.evidence_dir, evidence)
        assert verification.valid is True and verification.exists is True

        # Identical (redacted) content reuses the same blob.
        other = _evidence(
            db, settings, engagement.id, content=raw, title="Second capture", commit=True
        )
        assert other.id != evidence.id and other.sha256 == evidence.sha256
        files = [p for p in settings.evidence_dir.rglob("*") if p.is_file()]
        assert len(files) == 1


def test_store_evidence_truncates_large_content(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        evidence = _evidence(db, settings, engagement.id, content="A" * 5000, max_bytes=1000)
        content = read_evidence_content(settings.evidence_dir, evidence)
        assert content.startswith("A" * 1000)
        assert "evidence truncated by ATREI" in content
        assert evidence.size_bytes < 1200


def test_store_evidence_validation(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        with pytest.raises(EvidenceError, match="unknown evidence kind"):
            _evidence(db, settings, engagement.id, kind="screenshot")
        with pytest.raises(EvidenceError, match="title must not be empty"):
            _evidence(db, settings, engagement.id, title="   ")
        with pytest.raises(EvidenceError, match="title is too long"):
            _evidence(db, settings, engagement.id, title="x" * 201)
        with pytest.raises(EvidenceNotFound, match="Engagement not found"):
            _evidence(db, settings, "missing-engagement")
        with pytest.raises(EvidenceError, match="run does not exist"):
            _evidence(db, settings, engagement.id, run_id="missing-run")


def test_evidence_integrity_detects_tampering_and_missing_blobs(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        evidence = _evidence(db, settings, engagement.id, content="original content")
        path = blob_path(settings.evidence_dir, evidence.sha256)
        assert verify_evidence_blob(settings.evidence_dir, evidence).valid is True

        # Tampered content with the same file name.
        path.chmod(0o600)
        path.write_text("tampered content", encoding="utf-8")
        result = verify_evidence_blob(settings.evidence_dir, evidence)
        assert result.valid is False and result.exists is True
        assert result.actual_sha256 != result.expected_sha256
        assert result.actual_size == len(b"tampered content")

        path.unlink()
        missing = verify_evidence_blob(settings.evidence_dir, evidence)
        assert missing.valid is False and missing.exists is False
        with pytest.raises(EvidenceNotFound):
            read_evidence_content(settings.evidence_dir, evidence)

        # A storage path pointing outside the evidence store is rejected.
        evidence.storage_path = "../outside.txt"
        with pytest.raises(EvidenceNotFound, match="outside the evidence store"):
            read_evidence_content(settings.evidence_dir, evidence)


def test_list_evidence_filters_and_pagination(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        first_engagement = engagement_row(db)
        second_engagement = engagement_row(db)
        first = _evidence(db, settings, first_engagement.id, kind="http_exchange")
        second = _evidence(
            db, settings, first_engagement.id, kind="tool_output", content="dig output"
        )
        _evidence(db, settings, second_engagement.id, kind="manual_note", content="note")
        proof_finding, _ = _finding(db, first_engagement.id, evidence=[(first, "proof")])

        rows, total = list_evidence(db, engagement_id=first_engagement.id)
        assert total == 2 and {row.id for row in rows} == {first.id, second.id}

        rows, total = list_evidence(db, engagement_id=first_engagement.id, kind="tool_output")
        assert total == 1 and rows[0].id == second.id

        rows, total = list_evidence(db, finding_id=proof_finding.id)
        assert total == 1 and rows[0].id == first.id

        rows, total = list_evidence(db, engagement_id=first_engagement.id, limit=1, offset=1)
        assert total == 2 and len(rows) == 1


# --------------------------------------------------------------------------- findings


def test_create_finding_without_evidence_is_open(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    _settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        finding, created = _finding(db, engagement.id)

        assert created is True
        assert finding.status == "open"
        assert finding.verified_at is None and finding.verified_by is None
        assert finding.cvss_score == 3.1
        assert finding.cvss_vector == "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
        assert cwe_label(finding.cwe_id) == "CWE-693"
        assert (
            finding.verification_reason is not None and "No evidence" in finding.verification_reason
        )
        assert [event.event for event in finding.events] == ["created"]
        assert finding.details == {}


def test_verification_requires_matching_proof_evidence(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        exchange = _evidence(db, settings, engagement.id, kind="http_exchange")
        tool_output = _evidence(
            db, settings, engagement.id, kind="tool_output", content="raw output"
        )
        nuclei_match = _evidence(db, settings, engagement.id, kind="nuclei_match", content="match")

        # Correct proof kind -> verified automatically.
        verified, _ = _finding(db, engagement.id, evidence=[(exchange, "proof")], parameter="a")
        assert verified.status == "verified"
        assert verified.verified_at is not None and verified.verified_by == "system"
        assert "http_exchange" in (verified.verification_reason or "")
        assert [event.event for event in verified.events] == [
            "created",
            "evidence_linked",
            "verified",
        ]

        # Supporting evidence only -> needs manual verification.
        supporting, _ = _finding(
            db, engagement.id, evidence=[(exchange, "supporting")], parameter="b"
        )
        assert supporting.status == "needs_manual_verification"
        assert "requires linked 'http_exchange' proof" in (supporting.verification_reason or "")
        assert supporting.verified_at is None

        # Proof link of the wrong kind -> still needs manual verification.
        wrong_kind, _ = _finding(
            db, engagement.id, evidence=[(tool_output, "proof")], parameter="c"
        )
        assert wrong_kind.status == "needs_manual_verification"

        # Proof relation never satisfies a different requirement.
        other_requirement, _ = _finding(
            db,
            engagement.id,
            proof_requirement="nuclei_match",
            evidence=[(exchange, "proof")],
            parameter="d",
        )
        assert other_requirement.status == "needs_manual_verification"
        satisfied, _ = _finding(
            db,
            engagement.id,
            proof_requirement="nuclei_match",
            evidence=[(nuclei_match, "proof")],
            parameter="e",
        )
        assert satisfied.status == "verified"


def test_finding_dedupe_merges_observations_and_reevaluates_evidence(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        crawl = _evidence(db, settings, engagement.id, kind="crawl_result", content="crawl")
        exchange = _evidence(db, settings, engagement.id, kind="http_exchange", content="exchange")

        first, created = _finding(
            db,
            engagement.id,
            title="Exposed environment file",
            category="exposure",
            dedupe_key="fixed-key",
            proof_requirement="http_exchange",
            evidence=[(crawl, "supporting")],
        )
        assert created is True and first.status == "needs_manual_verification"
        first_seen = first.first_seen_at

        second, created_again = _finding(
            db,
            engagement.id,
            title="Exposed environment file",
            category="exposure",
            dedupe_key="fixed-key",
            proof_requirement="http_exchange",
            evidence=[(exchange, "proof")],
            source_tool="nuclei",
        )
        assert created_again is False
        assert second.id == first.id
        assert second.status == "verified"
        assert second.first_seen_at == first_seen
        assert second.last_seen_at is not None
        assert len(second.evidence_links) == 2
        events = [event.event for event in second.events]
        assert events == [
            "created",
            "evidence_linked",
            "status_changed",
            "evidence_linked",
            "reobserved",
            "verified",
        ]

        # Same dedupe key in another engagement is a separate finding.
        other_engagement = engagement_row(db)
        other, created_other = _finding(db, other_engagement.id, dedupe_key="fixed-key")
        assert created_other is True and other.id != first.id

        # Default dedupe key is derived from engagement/category/asset/parameter/title.
        a, _ = _finding(
            db, engagement.id, title="Same title", category="exposure", asset="https://a.test"
        )
        b, created_b = _finding(
            db, engagement.id, title="  same TITLE ", category="exposure", asset="https://A.test"
        )
        assert created_b is False and a.id == b.id


def test_finding_validation_errors(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    _settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        cases = [
            {"title": "   "},
            {"title": "x" * 301},
            {"severity": "catastrophic"},
            {"confidence": "certain"},
            {"proof_requirement": "screenshot"},
            {"cwe_id": 0},
            {"cwe_id": 5000},
            {"cvss_vector": "CVSS:3.1/AV:N"},
            {"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cvss_score": 1.0},
            {"cvss_v4_vector": "CVSS:4.0/AV:N"},
        ]
        for overrides in cases:
            with pytest.raises(FindingValidationError):
                _finding(db, engagement.id, **overrides)

        with pytest.raises(FindingNotFound, match="Engagement not found"):
            _finding(db, "missing-engagement")

        # Explicit score without a vector and a valid v4.0 vector are accepted.
        finding, _ = _finding(
            db,
            engagement.id,
            parameter="score-only",
            cvss_vector=None,
            cvss_score=5.5,
            cvss_v4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        )
        assert finding.cvss_score == 5.5 and finding.cvss_vector is None
        assert finding.cvss_v4_vector is not None and finding.cvss_v4_vector.startswith("CVSS:4.0/")


def test_attach_evidence_moves_finding_to_verified(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        other_engagement = engagement_row(db)
        evidence = _evidence(db, settings, engagement.id, kind="http_exchange")
        foreign = _evidence(db, settings, other_engagement.id, kind="http_exchange")
        finding, _ = _finding(db, engagement.id, evidence=[])

        attach_evidence(db, finding, evidence, relation="supporting", actor="operator")
        assert finding.status == "needs_manual_verification"
        assert [event.event for event in finding.events][-2:] == [
            "evidence_linked",
            "status_changed",
        ]

        # Attaching the same evidence again as proof upgrades the relation and verifies.
        attach_evidence(db, finding, evidence, relation="proof", actor="operator")
        assert finding.status == "verified"
        assert finding.verified_by == "operator"
        assert [event.event for event in finding.events].count("evidence_linked") == 1
        assert [event.event for event in finding.events][-1] == "verified"

        with pytest.raises(FindingValidationError, match="different engagement"):
            attach_evidence(db, finding, foreign)
        with pytest.raises(FindingValidationError, match="relation"):
            attach_evidence(db, finding, evidence, relation="maybe")


def test_status_transitions_and_verification_guard(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        exchange = _evidence(db, settings, engagement.id, kind="http_exchange")
        finding, _ = _finding(db, engagement.id, evidence=[])

        # Cannot be verified without proof evidence.
        with pytest.raises(FindingConflict, match="only be verified with linked proof evidence"):
            set_finding_status(db, finding, "verified", actor="operator")
        assert finding.status == "open"

        with pytest.raises(FindingValidationError):
            set_finding_status(db, finding, "exploded")

        # open -> needs_manual_verification is allowed; -> open is not (derived status).
        set_finding_status(db, finding, "needs_manual_verification", note="look manually")
        assert finding.status == "needs_manual_verification"
        with pytest.raises(FindingConflict):
            set_finding_status(db, finding, "open")
        events_before_noop = len(finding.events)
        assert set_finding_status(db, finding, "needs_manual_verification").status == (
            "needs_manual_verification"
        )
        assert len(finding.events) == events_before_noop

        # Triage statuses can be set and reopened; verification stays guarded.
        triaged = set_finding_status(
            db, finding, "false_positive", note="by design", actor="operator"
        )
        assert triaged.status == "false_positive"
        assert [event.event for event in triaged.events][-1] == "status_changed"
        assert triaged.events[-1].note == "by design"
        assert triaged.events[-1].from_status == "needs_manual_verification"
        assert triaged.events[-1].to_status == "false_positive"

        # Re-observing a triaged finding never overrides the operator's decision.
        _, created = _finding(db, engagement.id, evidence=[(exchange, "proof")])
        assert created is False
        assert finding.status == "false_positive"

        # Reopen re-derives status from evidence -> verified.
        reopened = set_finding_status(db, finding, "open", actor="operator")
        assert reopened.status == "verified"
        assert reopened.verified_at is not None

        # verified -> accepted_risk -> verified (with proof) works; verified_by changes.
        set_finding_status(db, finding, "accepted_risk")
        reverified = set_finding_status(db, finding, "verified", actor="operator")
        assert reverified.status == "verified" and reverified.verified_by == "operator"

        # Same status is a no-op with no extra event.
        events_before = len(reverified.events)
        same = set_finding_status(db, finding, "verified")
        assert same.status == "verified" and len(same.events) == events_before


def test_status_verified_from_triage_without_proof_is_rejected(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        crawl = _evidence(db, settings, engagement.id, kind="crawl_result", content="crawl")
        finding, _ = _finding(
            db,
            engagement.id,
            proof_requirement="http_exchange",
            evidence=[(crawl, "supporting")],
        )
        assert finding.status == "needs_manual_verification"
        set_finding_status(db, finding, "accepted_risk")
        with pytest.raises(FindingConflict):
            set_finding_status(db, finding, "verified")


def test_counts_for_engagement(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        other = engagement_row(db)
        exchange = _evidence(db, settings, engagement.id, kind="http_exchange")
        _finding(db, engagement.id, evidence=[(exchange, "proof")], parameter="a", severity="high")
        _finding(db, engagement.id, parameter="b", severity="low")
        _finding(db, other.id, parameter="c", severity="critical")

        by_severity, by_status = counts_for_engagement(db, engagement.id)
        assert by_severity == {"critical": 0, "high": 1, "medium": 0, "low": 1, "info": 0}
        assert by_status["verified"] == 1 and by_status["open"] == 1
        assert set(by_status) == {
            "open",
            "verified",
            "needs_manual_verification",
            "false_positive",
            "accepted_risk",
            "fixed",
        }
        rows = db.scalars(select(Finding)).all()
        assert len(rows) == 3
