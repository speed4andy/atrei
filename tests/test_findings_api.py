"""API tests for the evidence store, findings workflow and reports."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from fastapi.testclient import TestClient

from atrei.api.deps import CSRF_HEADER
from atrei.services.evidence import blob_path

XSS_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
XSS_V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"


def _create_evidence(client: TestClient, engagement_id: str, **overrides: Any) -> Any:
    payload: dict[str, Any] = {
        "engagement_id": engagement_id,
        "kind": "manual_note",
        "title": "Operator note",
        "content": "Observed manually during review.",
    }
    payload.update(overrides)
    return client.post("/api/v1/evidence", json=payload)


def _create_finding(client: TestClient, engagement_id: str, **overrides: Any) -> Any:
    payload: dict[str, Any] = {
        "engagement_id": engagement_id,
        "title": "Reflected XSS in search",
        "severity": "medium",
        "category": "xss",
        "asset": "https://example.com/search",
        "parameter": "q",
        "cwe_id": 79,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "proof_requirement": "http_exchange",
        "description": "Reflected input.",
    }
    payload.update(overrides)
    return client.post("/api/v1/findings", json=payload)


# --------------------------------------------------------------------------- auth & CSRF


def test_m2_endpoints_require_authentication(client: TestClient) -> None:
    for path in (
        "/api/v1/evidence",
        "/api/v1/findings",
        "/api/v1/reports",
        "/api/v1/evidence/missing/content",
        "/api/v1/findings/missing",
        "/api/v1/reports/missing/download?format=html",
    ):
        assert client.get(path).status_code == 401, path
    assert client.post("/api/v1/evidence", json={}).status_code == 401
    assert client.post("/api/v1/findings", json={}).status_code == 401
    assert client.post("/api/v1/reports", json={}).status_code == 401


def test_m2_writes_require_csrf_header(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    engagement = make_engagement()
    bad = {CSRF_HEADER: "invalid-token"}
    for path, payload in (
        (
            "/api/v1/evidence",
            {
                "engagement_id": engagement["id"],
                "kind": "manual_note",
                "title": "x",
                "content": "y",
            },
        ),
        ("/api/v1/findings", {"engagement_id": engagement["id"], "title": "x", "severity": "low"}),
        ("/api/v1/reports", {"engagement_id": engagement["id"], "language": "cs"}),
    ):
        response = authed_client.post(path, json=payload, headers=bad)
        assert response.status_code == 403, (path, response.text)
    assert authed_client.get("/api/v1/evidence").json()["total"] == 0


# --------------------------------------------------------------------------- evidence API


def test_evidence_create_content_verify_and_tamper(
    authed_client: TestClient,
    make_engagement: Callable[..., dict[str, Any]],
    settings: Any,
) -> None:
    engagement = make_engagement()
    content = (
        "HTTP/1.1 200 OK\r\n"
        "Authorization: Bearer super-secret-token\r\n"
        "Set-Cookie: session=abc123; HttpOnly\r\n\r\n"
        "password=hunter2&page=2"
    )
    created = _create_evidence(
        authed_client,
        engagement["id"],
        kind="http_exchange",
        title="Manual capture",
        content=content,
        summary="Captured by hand",
        details={"source": "operator"},
    )
    assert created.status_code == 201, created.text
    evidence = created.json()
    evidence_id = evidence["id"]
    assert evidence["kind"] == "http_exchange"
    assert evidence["redacted"] is True
    assert set(evidence["redactions"]) >= {
        "authorization_header",
        "cookie_header",
        "secret_parameter",
    }
    assert evidence["details"] == {"source": "operator"}
    assert len(evidence["sha256"]) == 64
    assert evidence["created_at"].endswith("Z")
    assert "content" not in evidence

    fetched = authed_client.get(f"/api/v1/evidence/{evidence_id}/content")
    assert fetched.status_code == 200
    body = fetched.json()
    assert "super-secret-token" not in body["content"]
    assert "hunter2" not in body["content"]
    assert "Authorization: [REDACTED]" in body["content"]
    assert "Set-Cookie: [REDACTED]" in body["content"]
    blob = blob_path(settings.evidence_dir, evidence["sha256"])
    assert body["content"].replace("\r\n", "\n") == blob.read_text()

    verified = authed_client.get(f"/api/v1/evidence/{evidence_id}/verify").json()
    assert verified == {
        "evidence_id": evidence_id,
        "valid": True,
        "exists": True,
        "expected_sha256": evidence["sha256"],
        "actual_sha256": evidence["sha256"],
        "expected_size": evidence["size_bytes"],
        "actual_size": evidence["size_bytes"],
    }

    # Tampering with the stored blob is detected.
    blob.write_text("tampered", encoding="utf-8")
    tampered = authed_client.get(f"/api/v1/evidence/{evidence_id}/verify").json()
    assert tampered["valid"] is False and tampered["exists"] is True
    assert tampered["actual_sha256"] != evidence["sha256"]

    # Missing blob -> content 404, verify reports it.
    blob.unlink()
    assert authed_client.get(f"/api/v1/evidence/{evidence_id}/content").status_code == 404
    missing = authed_client.get(f"/api/v1/evidence/{evidence_id}/verify").json()
    assert missing["valid"] is False and missing["exists"] is False

    audit = authed_client.get("/api/v1/audit?limit=20").json()["items"]
    created_events = [entry for entry in audit if entry["event"] == "evidence.created"]
    assert len(created_events) == 1
    assert created_events[0]["subject"] == evidence_id
    assert created_events[0]["details"]["kind"] == "http_exchange"


def test_evidence_validation_and_listing(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    engagement = make_engagement()
    other = make_engagement(name="Other engagement")
    first = _create_evidence(authed_client, engagement["id"], title="First note").json()
    second = _create_evidence(
        authed_client,
        engagement["id"],
        kind="tool_output",
        title="Tool output",
        content="dig output",
    ).json()
    third = _create_evidence(authed_client, other["id"], title="Other note").json()

    assert _create_evidence(authed_client, engagement["id"], kind="screenshot").status_code == 422
    assert _create_evidence(authed_client, engagement["id"], title="").status_code == 422
    assert _create_evidence(authed_client, engagement["id"], content="").status_code == 422
    assert _create_evidence(authed_client, "missing-engagement").status_code == 404
    assert (
        _create_evidence(authed_client, engagement["id"], run_id="missing-run").status_code == 422
    )

    listed = authed_client.get(f"/api/v1/evidence?engagement_id={engagement['id']}").json()
    assert listed["total"] == 2
    assert {item["id"] for item in listed["items"]} == {first["id"], second["id"]}
    by_kind = authed_client.get(
        f"/api/v1/evidence?engagement_id={engagement['id']}&kind=tool_output"
    ).json()
    assert by_kind["total"] == 1 and by_kind["items"][0]["id"] == second["id"]
    paged = authed_client.get(
        f"/api/v1/evidence?engagement_id={engagement['id']}&limit=1&offset=1"
    ).json()
    assert paged["total"] == 2 and len(paged["items"]) == 1
    everything = authed_client.get("/api/v1/evidence").json()
    assert everything["total"] == 3
    assert authed_client.get("/api/v1/evidence?kind=bogus").status_code == 422
    assert authed_client.get(f"/api/v1/evidence/{first['id']}").json()["id"] == first["id"]
    assert authed_client.get("/api/v1/evidence/missing").status_code == 404
    assert third["id"] not in {item["id"] for item in listed["items"]}


# --------------------------------------------------------------------------- findings API


def test_create_and_deduplicate_manual_finding(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    engagement = make_engagement()
    response = _create_finding(
        authed_client,
        engagement["id"],
        cvss_v4_vector=XSS_V4,
        confidence="high",
        remediation="Encode output.",
        details={"source": "manual review"},
    )
    assert response.status_code == 201, response.text
    finding = response.json()
    assert finding["status"] == "open"
    assert finding["cwe"] == "CWE-79" and finding["cwe_id"] == 79
    assert finding["cvss_score"] == 6.1
    assert finding["cvss_vector"] == XSS_VECTOR
    assert finding["cvss_v4_vector"] == XSS_V4
    assert finding["source_tool"] == "manual"
    assert finding["verified_at"] is None
    assert finding["details"] == {"source": "manual review"}
    assert finding["evidence"] == []
    assert [event["event"] for event in finding["events"]] == ["created"]

    # Same content -> merged into the existing finding, HTTP 200.
    duplicate = _create_finding(authed_client, engagement["id"], cvss_v4_vector=XSS_V4)
    assert duplicate.status_code == 200, duplicate.text
    assert duplicate.json()["id"] == finding["id"]
    assert [event["event"] for event in duplicate.json()["events"]] == ["created", "reobserved"]

    audit = authed_client.get("/api/v1/audit?limit=20").json()["items"]
    events = [(entry["event"], entry["subject"]) for entry in audit]
    assert ("finding.created", finding["id"]) in events
    assert ("finding.reobserved", finding["id"]) in events
    assert authed_client.get("/api/v1/audit/verify").json()["valid"] is True


def test_create_finding_validation_and_evidence_linking(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    engagement = make_engagement()
    other = make_engagement(name="Other")
    exchange = _create_evidence(
        authed_client,
        engagement["id"],
        kind="http_exchange",
        title="Captured exchange",
        content="HTTP/1.1 200 OK\r\n\r\nbody",
    ).json()
    note = _create_evidence(authed_client, engagement["id"], title="Note").json()
    foreign = _create_evidence(authed_client, other["id"], kind="http_exchange").json()

    invalid_cases = [
        {"severity": "catastrophic"},
        {"title": ""},
        {"cwe_id": 0},
        {"cwe_id": 5000},
        {"cvss_vector": "CVSS:3.1/AV:N"},
        {"cvss_vector": XSS_VECTOR, "cvss_score": 1.0},
        {"cvss_v4_vector": "CVSS:4.0/invalid"},
        {"confidence": "certain"},
        {"proof_requirement": "screenshot"},
        {"cvss_score": 12.0},
    ]
    for overrides in invalid_cases:
        response = _create_finding(authed_client, engagement["id"], **overrides)
        assert response.status_code == 422, (overrides, response.text)

    assert _create_finding(authed_client, "missing-engagement").status_code == 404
    assert (
        _create_finding(authed_client, engagement["id"], evidence_ids=["missing"]).status_code
        == 404
    )
    assert (
        _create_finding(authed_client, engagement["id"], evidence_ids=[foreign["id"]]).status_code
        == 422
    )

    # Proof evidence of the required kind -> verified automatically.
    verified = _create_finding(
        authed_client,
        engagement["id"],
        title="Verified finding",
        evidence_ids=[exchange["id"], note["id"]],
    )
    assert verified.status_code == 201, verified.text
    body = verified.json()
    assert body["status"] == "verified"
    assert body["verified_by"] == "operator" or body["verified_by"] == "system"
    assert [event["event"] for event in body["events"]] == [
        "created",
        "evidence_linked",
        "evidence_linked",
        "verified",
    ]
    links = {item["evidence_id"]: item for item in body["evidence"]}
    assert links[exchange["id"]]["relation"] == "proof"
    assert links[note["id"]]["relation"] == "supporting"
    assert links[exchange["id"]]["redacted"] is True

    # Only supporting evidence -> needs manual verification.
    needs_manual = _create_finding(
        authed_client,
        engagement["id"],
        title="Needs manual verification",
        proof_requirement="nuclei_match",
        evidence_ids=[exchange["id"]],
    ).json()
    assert needs_manual["status"] == "needs_manual_verification"
    assert needs_manual["evidence"][0]["relation"] == "supporting"
    assert "nuclei_match" in needs_manual["verification_reason"]


def test_finding_attach_evidence_and_status_workflow(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    engagement = make_engagement()
    exchange = _create_evidence(
        authed_client,
        engagement["id"],
        kind="http_exchange",
        title="Captured exchange",
        content="HTTP/1.1 200 OK",
    ).json()
    note = _create_evidence(authed_client, engagement["id"], title="Note").json()
    finding = _create_finding(authed_client, engagement["id"], title="Workflow finding").json()
    finding_id = finding["id"]

    # Cannot verify without evidence.
    early = authed_client.post(f"/api/v1/findings/{finding_id}/status", json={"status": "verified"})
    assert early.status_code == 409
    assert "proof evidence" in early.json()["detail"]

    # Attach supporting evidence -> needs manual verification.
    attached = authed_client.post(
        f"/api/v1/findings/{finding_id}/evidence",
        json={"evidence_id": note["id"], "relation": "supporting"},
    )
    assert attached.status_code == 200, attached.text
    assert attached.json()["status"] == "needs_manual_verification"

    # Attach proof evidence of the right kind -> verified automatically.
    verified = authed_client.post(
        f"/api/v1/findings/{finding_id}/evidence",
        json={"evidence_id": exchange["id"], "relation": "proof"},
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["status"] == "verified"
    assert len(verified.json()["evidence"]) == 2

    # Triage: accept risk with a note, then reopen -> re-derived to verified.
    accepted = authed_client.post(
        f"/api/v1/findings/{finding_id}/status",
        json={"status": "accepted_risk", "note": "Compensating control in place"},
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["status"] == "accepted_risk"
    assert accepted.json()["events"][-1]["note"] == "Compensating control in place"

    reopened = authed_client.post(f"/api/v1/findings/{finding_id}/status", json={"status": "open"})
    assert reopened.status_code == 200
    assert reopened.json()["status"] == "verified"
    assert reopened.json()["verified_by"] == "operator"

    # Invalid transitions / payloads.
    assert (
        authed_client.post(
            f"/api/v1/findings/{finding_id}/status", json={"status": "open"}
        ).status_code
        == 409
    )
    assert (
        authed_client.post(
            f"/api/v1/findings/{finding_id}/status", json={"status": "exploded"}
        ).status_code
        == 422
    )
    assert (
        authed_client.post(
            f"/api/v1/findings/{finding_id}/status", json={"status": "verified"}
        ).json()["status"]
        == "verified"
    )
    assert (
        authed_client.post("/api/v1/findings/missing/status", json={"status": "open"}).status_code
        == 404
    )
    assert (
        authed_client.post(
            f"/api/v1/findings/{finding_id}/evidence",
            json={"evidence_id": "missing", "relation": "proof"},
        ).status_code
        == 404
    )
    assert (
        authed_client.post(
            f"/api/v1/findings/{finding_id}/evidence",
            json={"evidence_id": exchange["id"], "relation": "maybe"},
        ).status_code
        == 422
    )

    # The triage/verification history is captured as events and in the audit log.
    detail = authed_client.get(f"/api/v1/findings/{finding_id}").json()
    events = [event["event"] for event in detail["events"]]
    assert events.count("evidence_linked") == 2
    assert events.count("verified") >= 1
    assert events.count("status_changed") >= 3

    audit = authed_client.get("/api/v1/audit?limit=50").json()["items"]
    audit_events = {entry["event"] for entry in audit}
    assert {"finding.created", "finding.evidence_linked", "finding.status_changed"} <= audit_events
    assert authed_client.get("/api/v1/audit/verify").json()["valid"] is True


def test_list_findings_filters_counts_and_detail(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    engagement = make_engagement()
    other = make_engagement(name="Other")
    exchange = _create_evidence(
        authed_client, engagement["id"], kind="http_exchange", title="Captured exchange"
    ).json()
    high = _create_finding(
        authed_client,
        engagement["id"],
        title="High finding",
        severity="high",
        parameter="a",
        evidence_ids=[exchange["id"]],
    ).json()
    low = _create_finding(
        authed_client, engagement["id"], title="Low finding", severity="low", parameter="b"
    ).json()
    other_finding = _create_finding(
        authed_client, engagement["id"], title="Other finding", severity="low", parameter="c"
    ).json()
    authed_client.post(
        f"/api/v1/findings/{other_finding['id']}/status", json={"status": "false_positive"}
    )
    foreign = _create_finding(
        authed_client, other["id"], title="Foreign", severity="critical"
    ).json()

    listed = authed_client.get(f"/api/v1/findings?engagement_id={engagement['id']}").json()
    assert listed["total"] == 3
    assert {item["id"] for item in listed["items"]} == {high["id"], low["id"], other_finding["id"]}
    assert "evidence" not in listed["items"][0]
    assert listed["by_severity"] == {"critical": 0, "high": 1, "medium": 0, "low": 2, "info": 0}
    assert listed["by_status"]["verified"] == 1
    assert listed["by_status"]["open"] == 1
    assert listed["by_status"]["false_positive"] == 1

    verified_only = authed_client.get(
        f"/api/v1/findings?engagement_id={engagement['id']}&status=verified"
    ).json()
    assert verified_only["total"] == 1 and verified_only["items"][0]["id"] == high["id"]
    high_only = authed_client.get(
        f"/api/v1/findings?engagement_id={engagement['id']}&severity=high"
    ).json()
    assert high_only["total"] == 1 and high_only["items"][0]["id"] == high["id"]
    assert (
        authed_client.get(
            f"/api/v1/findings?engagement_id={engagement['id']}&severity=info"
        ).json()["total"]
        == 0
    )
    paged = authed_client.get(
        f"/api/v1/findings?engagement_id={engagement['id']}&limit=1&offset=2"
    ).json()
    assert paged["total"] == 3 and len(paged["items"]) == 1

    all_findings = authed_client.get("/api/v1/findings").json()
    assert all_findings["total"] == 4
    assert all_findings["by_severity"]["critical"] == 1

    assert authed_client.get("/api/v1/findings?status=bogus").status_code == 422
    assert authed_client.get("/api/v1/findings?severity=bogus").status_code == 422

    detail = authed_client.get(f"/api/v1/findings/{high['id']}").json()
    assert detail["id"] == high["id"]
    assert detail["evidence"][0]["evidence_id"] == exchange["id"]
    assert detail["evidence"][0]["relation"] == "proof"
    assert detail["evidence"][0]["kind"] == "http_exchange"
    assert detail["evidence"][0]["created_at"].endswith("Z")
    assert detail["events"][0]["ts"].endswith("Z")
    assert authed_client.get("/api/v1/findings/missing").status_code == 404
    assert foreign["id"] != high["id"]


# --------------------------------------------------------------------------- reports API


def test_reports_api_generate_list_and_download(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    engagement = make_engagement(name="Report engagement")
    exchange = _create_evidence(
        authed_client,
        engagement["id"],
        kind="http_exchange",
        title="Captured exchange",
        content="HTTP/1.1 200 OK\r\nSet-Cookie: session=topsecret\r\n\r\nhello",
    ).json()
    _create_finding(
        authed_client,
        engagement["id"],
        title="Finding for report <b>bold</b>",
        severity="high",
        cwe_id=79,
        evidence_ids=[exchange["id"]],
    )
    _create_finding(authed_client, engagement["id"], title="Manual finding", parameter="z")

    czech = authed_client.post(
        "/api/v1/reports", json={"engagement_id": engagement["id"], "language": "cs"}
    )
    assert czech.status_code == 201, czech.text
    report = czech.json()
    report_id = report["id"]
    assert report["engagement_id"] == engagement["id"]
    assert report["language"] == "cs"
    assert report["finding_count"] == 2 and report["verified_count"] == 1
    assert report["severity_counts"]["high"] == 1 and report["severity_counts"]["medium"] == 1
    assert report["status_counts"]["open"] == 1
    assert report["generated_by"] == "operator"
    assert len(report["html_sha256"]) == 64 and len(report["json_sha256"]) == 64
    assert "html_path" not in report and "json_path" not in report

    english = authed_client.post(
        "/api/v1/reports", json={"engagement_id": engagement["id"], "language": "en"}
    )
    assert english.status_code == 201
    english_id = english.json()["id"]
    assert english.json()["language"] == "en"

    assert (
        authed_client.post(
            "/api/v1/reports", json={"engagement_id": engagement["id"], "language": "de"}
        ).status_code
        == 422
    )
    assert (
        authed_client.post(
            "/api/v1/reports", json={"engagement_id": "missing", "language": "cs"}
        ).status_code
        == 404
    )

    listing = authed_client.get(f"/api/v1/reports?engagement_id={engagement['id']}").json()
    assert listing["total"] == 2
    assert {item["id"] for item in listing["items"]} == {report_id, english_id}
    assert authed_client.get(f"/api/v1/reports/{report_id}").json()["id"] == report_id
    assert authed_client.get("/api/v1/reports/missing").status_code == 404

    html = authed_client.get(f"/api/v1/reports/{report_id}/download?format=html")
    assert html.status_code == 200
    assert html.headers["content-type"].startswith("text/html")
    assert "default-src 'none'" in html.headers["content-security-policy"]
    assert (
        html.headers["content-disposition"]
        == f'inline; filename="atrei-report-{report_id[:8]}.html"'
    )
    assert html.headers["x-content-type-options"] == "nosniff"
    text = html.text
    assert '<html lang="cs">' in text
    assert "Bezpečnostní report" in text
    assert "Finding for report &lt;b&gt;bold&lt;/b&gt;" in text
    assert "<b>bold</b>" not in text
    assert "topsecret" not in text and "[REDACTED]" in text

    attachment = authed_client.get(
        f"/api/v1/reports/{report_id}/download?format=html&download=true"
    )
    assert attachment.headers["content-disposition"].startswith("attachment;")

    json_download = authed_client.get(
        f"/api/v1/reports/{report_id}/download?format=json&download=true"
    )
    assert json_download.status_code == 200
    assert json_download.headers["content-type"].startswith("application/json")
    assert json_download.headers["content-disposition"].startswith("attachment;")
    payload = json.loads(json_download.content)
    assert payload["schema"] == "atrei.report.v1"
    assert payload["report_id"] == report_id
    assert payload["summary"]["total"] == 2
    assert payload["language"] == "cs"

    english_html = authed_client.get(f"/api/v1/reports/{english_id}/download?format=html").text
    assert '<html lang="en">' in english_html and "Executive summary" in english_html

    assert authed_client.get(f"/api/v1/reports/{report_id}/download?format=pdf").status_code == 422
    assert authed_client.get("/api/v1/reports/missing/download?format=html").status_code == 404

    audit = authed_client.get("/api/v1/audit?limit=50").json()["items"]
    generated = [entry for entry in audit if entry["event"] == "report.generated"]
    assert len(generated) == 2
    assert {entry["subject"] for entry in generated} == {report_id, english_id}
    assert generated[0]["details"]["language"] in {"cs", "en"}
    assert authed_client.get("/api/v1/audit/verify").json()["valid"] is True
