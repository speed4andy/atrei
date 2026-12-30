"""Finding enums, evidence kinds and the verification rule that guards ``verified`` status."""

from __future__ import annotations

from collections.abc import Iterable

from atrei.db.models import Evidence, FindingEvidence

FINDING_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
SEVERITY_ORDER: dict[str, int] = {name: index for index, name in enumerate(FINDING_SEVERITIES)}

FINDING_STATUSES: tuple[str, ...] = (
    "open",
    "verified",
    "needs_manual_verification",
    "false_positive",
    "accepted_risk",
    "fixed",
)
TRIAGE_STATUSES: frozenset[str] = frozenset({"false_positive", "accepted_risk", "fixed"})
CONFIDENCE_LEVELS: tuple[str, ...] = ("low", "medium", "high")

# Evidence kinds. A finding's ``proof_requirement`` names the evidence kind that is required
# before the finding may become ``verified``.
EVIDENCE_KINDS: tuple[str, ...] = (
    "http_exchange",
    "nuclei_match",
    "port_scan",
    "tls_certificate",
    "crawl_result",
    "tool_output",
    "manual_note",
    "oast_callback",
)
PROOF_REQUIREMENTS: tuple[str, ...] = EVIDENCE_KINDS


def evidence_satisfies_proof(evidence: Evidence, proof_requirement: str) -> bool:
    """Return True when ``evidence`` can act as proof for the given requirement."""
    if proof_requirement not in EVIDENCE_KINDS:
        return False
    return evidence.kind == proof_requirement


def satisfied_proof_evidence(
    links: Iterable[FindingEvidence], proof_requirement: str
) -> list[FindingEvidence]:
    """Proof evidence links whose evidence kind satisfies the requirement."""
    return [
        link
        for link in links
        if link.relation == "proof"
        and link.evidence is not None
        and evidence_satisfies_proof(link.evidence, proof_requirement)
    ]


def finding_status_for_evidence(
    links: Iterable[FindingEvidence], proof_requirement: str
) -> tuple[str, str]:
    """Derive the evidence-backed status for a finding that has not been triaged.

    Returns ``(status, reason)``:
    - ``verified`` when at least one linked ``proof`` evidence has the required kind;
    - ``needs_manual_verification`` when evidence exists but none satisfies the requirement
      (for example only supporting crawl output, or a proof link of the wrong kind);
    - ``open`` when there is no evidence at all.
    """
    link_list = list(links)
    proofs = satisfied_proof_evidence(link_list, proof_requirement)
    if proofs:
        kinds = ", ".join(sorted({link.evidence.kind for link in proofs}))
        return (
            "verified",
            f"Backed by linked proof evidence ({kinds}) captured by the sandbox runtime.",
        )
    if not link_list:
        return "open", "No evidence has been linked to this finding yet."
    linked_kinds = ", ".join(sorted({link.evidence.kind for link in link_list if link.evidence}))
    return (
        "needs_manual_verification",
        (
            f"Automatic verification requires linked '{proof_requirement}' proof evidence; "
            f"only {linked_kinds} evidence is linked. Verify this finding manually against "
            "the evidence."
        ),
    )
