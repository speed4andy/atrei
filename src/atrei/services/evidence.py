"""Content-addressed evidence store and evidence service.

Blobs live under ``<data_dir>/evidence/sha256/<aa>/<sha256>`` and are written atomically with mode
``0600``. Every piece of evidence is redacted before hashing and storing; the SHA-256 in the
database therefore identifies the *stored, redacted* content and can be re-verified at any time.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from atrei.db.models import Engagement, Evidence, FindingEvidence, Run
from atrei.findings.rules import EVIDENCE_KINDS
from atrei.redaction import redact_text

DEFAULT_CONTENT_TYPE = "text/plain; charset=utf-8"
_TRUNCATION_MARKER = "\n… (evidence truncated by ATREI)"


class EvidenceNotFound(LookupError):
    """Raised when evidence or its engagement does not exist."""


class EvidenceError(ValueError):
    """Raised when evidence input is invalid."""


@dataclass(frozen=True)
class EvidenceVerification:
    valid: bool
    exists: bool
    expected_sha256: str
    actual_sha256: str | None
    expected_size: int
    actual_size: int | None


def blob_path(evidence_dir: Path, sha256: str) -> Path:
    return evidence_dir / "sha256" / sha256[:2] / sha256


def _write_blob(evidence_dir: Path, data: bytes) -> tuple[str, str]:
    """Write ``data`` atomically to the content-addressed store; return (sha256, relative path)."""
    digest = hashlib.sha256(data).hexdigest()
    relative = f"sha256/{digest[:2]}/{digest}"
    target = evidence_dir / relative
    if not target.is_file():
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(target.parent))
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
    return digest, relative


def _resolve_blob(evidence_dir: Path, storage_path: str) -> Path:
    candidate = (evidence_dir / storage_path).resolve()
    root = evidence_dir.resolve()
    if root not in candidate.parents:
        raise EvidenceNotFound("Evidence blob path is outside the evidence store")
    return candidate


def read_evidence_content(evidence_dir: Path, evidence: Evidence) -> str:
    """Read the stored (redacted) content of an evidence record."""
    path = _resolve_blob(evidence_dir, evidence.storage_path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise EvidenceNotFound("Evidence blob is missing from the store") from exc
    return data.decode("utf-8", errors="replace")


def verify_evidence_blob(evidence_dir: Path, evidence: Evidence) -> EvidenceVerification:
    """Recompute the SHA-256 and size of the stored blob and compare with the database row."""
    try:
        path = _resolve_blob(evidence_dir, evidence.storage_path)
        data = path.read_bytes()
    except (OSError, EvidenceNotFound):
        return EvidenceVerification(
            valid=False,
            exists=False,
            expected_sha256=evidence.sha256,
            actual_sha256=None,
            expected_size=evidence.size_bytes,
            actual_size=None,
        )
    actual = hashlib.sha256(data).hexdigest()
    return EvidenceVerification(
        valid=actual == evidence.sha256 and len(data) == evidence.size_bytes,
        exists=True,
        expected_sha256=evidence.sha256,
        actual_sha256=actual,
        expected_size=evidence.size_bytes,
        actual_size=len(data),
    )


def store_evidence(
    db: Session,
    *,
    evidence_dir: Path,
    engagement_id: str,
    kind: str,
    title: str,
    content: str,
    content_type: str = DEFAULT_CONTENT_TYPE,
    summary: str = "",
    source: str = "manual",
    created_by: str = "",
    run_id: str | None = None,
    run_task_id: str | None = None,
    details: dict[str, object] | None = None,
    max_bytes: int = 1_000_000,
    commit: bool = True,
) -> Evidence:
    """Redact, hash, store and register one piece of evidence."""
    if kind not in EVIDENCE_KINDS:
        raise EvidenceError(
            f"unknown evidence kind '{kind}' (choose from: {', '.join(EVIDENCE_KINDS)})"
        )
    clean_title = title.strip()
    if not clean_title:
        raise EvidenceError("evidence title must not be empty")
    if len(clean_title) > 200:
        raise EvidenceError("evidence title is too long (maximum 200 characters)")
    engagement = db.get(Engagement, engagement_id)
    if engagement is None:
        raise EvidenceNotFound("Engagement not found")
    if run_id is not None and db.get(Run, run_id) is None:
        raise EvidenceError("run does not exist")

    text = content if isinstance(content, str) else str(content)
    raw_bytes = text.encode("utf-8", errors="replace")
    if len(raw_bytes) > max_bytes:
        text = raw_bytes[:max_bytes].decode("utf-8", errors="replace") + _TRUNCATION_MARKER
    result = redact_text(text)
    stored_bytes = result.text.encode("utf-8", errors="replace")
    digest, relative = _write_blob(evidence_dir, stored_bytes)

    evidence = Evidence(
        engagement_id=engagement_id,
        run_id=run_id,
        run_task_id=run_task_id,
        kind=kind,
        title=clean_title,
        summary=summary.strip()[:2000],
        sha256=digest,
        size_bytes=len(stored_bytes),
        content_type=content_type[:64],
        storage_path=relative,
        redacted=True,
        redactions=list(result.labels),
        source=source[:64],
        created_by=created_by[:128],
        details=dict(details or {}),
    )
    db.add(evidence)
    if commit:
        db.commit()
        db.refresh(evidence)
    else:
        db.flush()
    return evidence


def list_evidence(
    db: Session,
    *,
    engagement_id: str | None = None,
    run_id: str | None = None,
    finding_id: str | None = None,
    kind: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[Evidence], int]:
    from sqlalchemy import func

    query = select(Evidence)
    count_query = select(func.count()).select_from(Evidence)
    if engagement_id:
        query = query.where(Evidence.engagement_id == engagement_id)
        count_query = count_query.where(Evidence.engagement_id == engagement_id)
    if run_id:
        query = query.where(Evidence.run_id == run_id)
        count_query = count_query.where(Evidence.run_id == run_id)
    if kind:
        query = query.where(Evidence.kind == kind)
        count_query = count_query.where(Evidence.kind == kind)
    if finding_id:
        link_query = select(FindingEvidence.evidence_id).where(
            FindingEvidence.finding_id == finding_id
        )
        query = query.where(Evidence.id.in_(link_query))
        count_query = count_query.where(Evidence.id.in_(link_query))
    total = int(db.scalar(count_query) or 0)
    rows = db.scalars(
        query.order_by(Evidence.created_at.desc(), Evidence.id.desc()).limit(limit).offset(offset)
    ).all()
    return list(rows), total
