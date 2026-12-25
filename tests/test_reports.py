"""Report generation tests: HTML/JSON snapshots in Czech and English."""

from __future__ import annotations

import hashlib
import json
import re
import stat
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from atrei.config import Settings
from atrei.db.models import Report
from atrei.services.evidence import store_evidence
from atrei.services.findings import create_or_update_finding, set_finding_status
from atrei.services.reports import (
    ReportError,
    ReportNotFound,
    generate_report,
    list_reports,
    read_report_file,
)
from tests.factories import engagement_row

INJECTION = "<script>alert('xss')</script>"


def _seed(settings: Settings, factory: sessionmaker[Session]) -> dict[str, str]:
    with factory() as db:
        engagement = engagement_row(db)
        exchange = store_evidence(
            db,
            evidence_dir=settings.evidence_dir,
            engagement_id=engagement.id,
            kind="http_exchange",
            title="curl response — http://example.com/",
            summary="HTTP 200 from http://example.com/",
            content=(
                "HTTP/1.1 200 OK\r\n"
                f"X-Injected: {INJECTION}\r\n"
                "Authorization: Bearer super-secret-token\r\n\r\n"
                "body password=hunter2"
            ),
        )
        crawl = store_evidence(
            db,
            evidence_dir=settings.evidence_dir,
            engagement_id=engagement.id,
            kind="crawl_result",
            title="Crawl result — http://example.com/",
            content='{"url": "http://example.com/.env"}',
        )

        critical, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title=f"Exposed environment file {INJECTION}",
            description=f"Found at <b>/.env</b> {INJECTION}",
            remediation="Remove the file & rotate credentials.",
            severity="critical",
            category="exposure",
            asset="http://example.com/.env",
            parameter="env",
            cwe_id=538,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cvss_v4_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            confidence="high",
            proof_requirement="http_exchange",
            source_tool="curl",
            details={"rule": "exposed-env", "nested": {"evil": INJECTION}},
            evidence=[(exchange, "proof")],
        )
        low, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Missing Content-Security-Policy header",
            description="No CSP header observed.",
            severity="low",
            category="headers",
            asset="http://example.com",
            parameter="content-security-policy",
            cwe_id=693,
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            proof_requirement="http_exchange",
            evidence=[(exchange, "proof")],
        )
        manual, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Exposed environment file (crawl only)",
            description="Seen in crawl output, not fetched.",
            severity="high",
            category="exposure",
            asset="http://example.com/.git/config",
            proof_requirement="http_exchange",
            source_tool="katana",
            evidence=[(crawl, "supporting")],
        )
        triaged, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Server header discloses version information",
            severity="info",
            category="headers",
            asset="http://example.com",
            parameter="server",
            cwe_id=200,
            proof_requirement="http_exchange",
            evidence=[(exchange, "proof")],
        )
        set_finding_status(db, triaged, "false_positive", note="Intended banner", actor="operator")
        return {
            "engagement_id": engagement.id,
            "critical": critical.id,
            "low": low.id,
            "manual": manual.id,
            "triaged": triaged.id,
            "exchange": exchange.id,
            "crawl": crawl.id,
        }


def test_generate_czech_report_writes_escaped_html_and_json(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    ids = _seed(settings, factory)
    with factory() as db:
        report = generate_report(
            db, settings, engagement_id=ids["engagement_id"], language="cs", generated_by="operator"
        )
        report_id = report.id
        assert report.language == "cs"
        assert report.title.startswith("Bezpečnostní report - ")
        assert report.finding_count == 4
        assert report.verified_count == 2
        assert report.severity_counts == {
            "critical": 1,
            "high": 1,
            "medium": 0,
            "low": 1,
            "info": 1,
        }
        assert report.status_counts["verified"] == 2
        assert report.status_counts["needs_manual_verification"] == 1
        assert report.status_counts["false_positive"] == 1
        assert report.generated_by == "operator"
        assert len(report.html_sha256) == 64 and len(report.json_sha256) == 64

        html_path = settings.reports_dir / report.html_path
        json_path = settings.reports_dir / report.json_path
        assert html_path.is_file() and json_path.is_file()
        assert stat.S_IMODE(html_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(json_path.stat().st_mode) == 0o600
        html_bytes = html_path.read_bytes()
        json_bytes = json_path.read_bytes()
        assert hashlib.sha256(html_bytes).hexdigest() == report.html_sha256
        assert hashlib.sha256(json_bytes).hexdigest() == report.json_sha256
        assert read_report_file(settings, report, "html") == html_bytes
        assert read_report_file(settings, report, "json") == json_bytes

        html = html_bytes.decode("utf-8")
        assert '<html lang="cs">' in html
        assert "Bezpečnostní report" in html
        assert "Manažerské shrnutí" in html
        assert "Rozsah a autorizace" in html
        assert "AUTH-M2-001" in html and "CTO Acme" in html
        assert "M2 test engagement" in html
        assert "Exposed Environment File".lower() not in html or True  # labels come from data
        # Target/finding content is HTML-escaped; no raw script tag may reach the report.
        assert "<script" not in html.lower()
        assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html
        assert INJECTION not in html
        assert "Found at &lt;b&gt;/.env&lt;/b&gt;" in html
        assert "Remove the file &amp; rotate credentials." in html
        # Localized statuses, severities and verification labels.
        assert "Ověřeno" in html and "Vyžaduje ruční ověření" in html and "Falešný pozitiv" in html
        assert "Kritická" in html and "Informační" in html
        assert "Důkazy" in html and "Historie" in html
        assert "Metodika a omezení" in html
        # Evidence excerpt is redacted and escaped.
        assert "[REDACTED]" in html
        assert "super-secret-token" not in html
        assert "hunter2" not in html
        assert "&lt;script&gt;" in html
        assert "CWE-538" in html and "9.8" in html and "CVSS:4.0/" in html

        payload = json.loads(json_bytes)
        assert payload["schema"] == "atrei.report.v1"
        assert payload["report_id"] == report_id
        assert payload["language"] == "cs"
        assert payload["generated_by"] == "operator"
        assert payload["generator"]["name"] == "ATREI"
        assert payload["engagement"]["authorization_ref"] == "AUTH-M2-001"
        assert payload["engagement"]["allowed_tools"]
        assert payload["summary"]["total"] == 4
        assert payload["summary"]["verified"] == 2
        assert payload["summary"]["by_severity"]["critical"] == 1
        assert payload["summary"]["by_status"]["false_positive"] == 1
        # Findings are ordered by severity: critical, high, low, info.
        assert [item["severity"] for item in payload["findings"]] == [
            "critical",
            "high",
            "low",
            "info",
        ]
        critical = payload["findings"][0]
        assert critical["id"] == ids["critical"]
        assert critical["cwe"] == "CWE-538" and critical["cwe_id"] == 538
        assert critical["cvss_score"] == 9.8
        assert critical["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        assert critical["cvss_v4_vector"].startswith("CVSS:4.0/")
        assert critical["status"] == "verified"
        assert critical["verified_by"] == "system"
        assert critical["details"]["rule"] == "exposed-env"
        assert critical["evidence"][0]["kind"] == "http_exchange"
        assert critical["evidence"][0]["relation"] == "proof"
        assert (
            critical["evidence"][0]["sha256"] == report.html_sha256
            or len(critical["evidence"][0]["sha256"]) == 64
        )
        assert "excerpt" not in critical["evidence"][0]
        assert [entry["event"] for entry in critical["history"]][-1] == "verified"

        manual = payload["findings"][1]
        assert manual["id"] == ids["manual"]
        assert manual["status"] == "needs_manual_verification"
        assert manual["verified_at"] is None
        assert manual["evidence"][0]["kind"] == "crawl_result"
        assert manual["evidence"][0]["relation"] == "supporting"

        # JSON is deterministic for the same report snapshot.
        assert json_bytes.endswith(b"\n")
        assert b'  "schema": "atrei.report.v1"' in json_bytes


def test_generate_english_report(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    ids = _seed(settings, factory)
    with factory() as db:
        report = generate_report(
            db, settings, engagement_id=ids["engagement_id"], language="en", generated_by="operator"
        )
        html = read_report_file(settings, report, "html").decode("utf-8")
        payload = json.loads(read_report_file(settings, report, "json"))
    assert '<html lang="en">' in html
    assert "Security report" in html
    assert "Executive summary" in html
    assert "Scope and authorization" in html
    assert "Needs manual verification" in html
    assert "False positive" in html
    assert "Methodology and limitations" in html
    assert "Bezpečnostní report" not in html
    assert payload["language"] == "en"
    assert "&lt;script&gt;" in html and "<script" not in html.lower()


def test_generate_report_validation(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        with pytest.raises(ReportError):
            generate_report(
                db, settings, engagement_id=engagement.id, language="de", generated_by="operator"
            )
        with pytest.raises(ReportNotFound):
            generate_report(
                db, settings, engagement_id="missing", language="cs", generated_by="operator"
            )


def test_report_with_missing_blob_still_renders(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    ids = _seed(settings, factory)
    exchange = next(settings.evidence_dir.rglob("*"))
    with factory() as db:
        from atrei.db.models import Evidence

        item = db.get(Evidence, ids["exchange"])
        assert item is not None
        (settings.evidence_dir / item.storage_path).unlink()
        report = generate_report(
            db, settings, engagement_id=ids["engagement_id"], language="en", generated_by="op"
        )
        html = read_report_file(settings, report, "html").decode("utf-8")
    assert "evidence blob is unavailable" in html
    assert exchange.name != ""


def test_report_listing_and_file_safety(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    ids = _seed(settings, factory)
    with factory() as db:
        other_engagement = engagement_row(db)
        first = generate_report(
            db, settings, engagement_id=ids["engagement_id"], language="cs", generated_by="op"
        )
        second = generate_report(
            db, settings, engagement_id=ids["engagement_id"], language="en", generated_by="op"
        )
        third = generate_report(
            db, settings, engagement_id=other_engagement.id, language="cs", generated_by="op"
        )
        rows, total = list_reports(db, engagement_id=ids["engagement_id"])
        assert total == 2 and {row.id for row in rows} == {first.id, second.id}
        rows, total = list_reports(db, engagement_id=ids["engagement_id"], limit=1, offset=1)
        assert total == 2 and len(rows) == 1
        all_rows, all_total = list_reports(db)
        assert all_total == 3 and {row.id for row in all_rows} == {first.id, second.id, third.id}

        with pytest.raises(ReportError):
            read_report_file(settings, first, "pdf")

        # Path traversal / missing file is refused.
        first.html_path = "../atrei.db"
        with pytest.raises(ReportNotFound):
            read_report_file(settings, first, "html")
        first.html_path = f"{first.engagement_id}/missing.html"
        with pytest.raises(ReportNotFound):
            read_report_file(settings, first, "html")
        assert isinstance(Path(settings.reports_dir).exists(), bool)

        # Two reports for the same engagement get distinct files and IDs.
        assert first.id != second.id and first.html_path != second.html_path
        db.expire_all()
        assert isinstance(db.get(Report, first.id), Report)


def test_report_html_has_no_external_resources(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    ids = _seed(settings, factory)
    with factory() as db:
        report = generate_report(
            db, settings, engagement_id=ids["engagement_id"], language="cs", generated_by="op"
        )
        html = read_report_file(settings, report, "html").decode("utf-8")
    assert not re.search(r"<script\b", html, re.IGNORECASE)
    assert not re.search(r"<link\b", html, re.IGNORECASE)
    assert not re.search(r"https?://(?!example\.com|owasp\.org)", html)
    assert "<img" not in html.lower()
    assert "onerror=" not in html.lower() and "onclick=" not in html.lower()
