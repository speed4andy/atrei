"""Analyzer tests: captured tool output -> redacted evidence and evidence-backed findings."""

from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from atrei.audit import AuditService
from atrei.config import Settings
from atrei.db.models import AuditLog, Evidence, Finding, Run, RunTask
from atrei.runtime import RunManager
from atrei.runtime import docker as dk
from atrei.runtime import runner as runner_module
from atrei.services.analyzers import analyze_run, split_http_responses
from atrei.services.evidence import store_evidence
from atrei.services.runs import task_output_paths
from tests.factories import engagement_row, run_with_task

CURL_PLAIN_HTTP = (
    "HTTP/1.1 200 OK\r\n"
    "Server: nginx/1.25.3\r\n"
    "Content-Type: text/html\r\n"
    "Set-Cookie: session=abc123; Path=/\r\n"
    "Content-Length: 2\r\n\r\n"
    "hi"
)

CURL_HARDENED_HTTPS = (
    "HTTP/1.1 200 OK\r\n"
    "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
    "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n"
    "X-Content-Type-Options: nosniff\r\n"
    "X-Frame-Options: DENY\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "Permissions-Policy: camera=()\r\n"
    "Server: cloudflare\r\n"
    "Set-Cookie: sid=xyz; Secure; HttpOnly; SameSite=Lax\r\n"
    "Content-Length: 2\r\n\r\n"
    "ok"
)


def _write_stdout(settings: Settings, run_id: str, task_id: str, stdout: str) -> None:
    paths = task_output_paths(settings.runs_dir, run_id, task_id)
    assert paths is not None
    paths[0].parent.mkdir(parents=True, exist_ok=True)
    paths[0].write_text(stdout, encoding="utf-8")
    paths[1].write_text("", encoding="utf-8")


def _analyze(
    settings: Settings, factory: sessionmaker[Session], run_id: str, stdout: str = ""
) -> dict[str, Any]:
    run_id_value = run_id
    if stdout:
        with factory() as db:
            run = db.get(Run, run_id_value)
            assert run is not None
            _write_stdout(settings, run_id_value, run.tasks[0].id, stdout)
    summary = analyze_run(factory, settings, run_id_value)
    return {
        "evidence_created": summary.evidence_created,
        "findings_created": summary.findings_created,
        "findings_updated": summary.findings_updated,
        "findings_verified": summary.findings_verified,
    }


# --------------------------------------------------------------------------- HTTP parsing


def test_split_http_responses_handles_redirect_chain_and_duplicate_headers() -> None:
    raw = (
        "HTTP/1.1 301 Moved Permanently\r\nLocation: /next\r\nSet-Cookie: a=1\r\n\r\n"
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: b=2\r\nSet-Cookie: c=3\r\n\r\n"
        "<html>body</html>"
    )
    responses = split_http_responses(raw)
    assert [status for status, _headers, _body in responses] == [301, 200]
    first_status, first_headers, first_body = responses[0]
    assert first_status == 301
    assert first_headers["location"] == ["/next"]
    assert first_body == ""
    _second_status, second_headers, second_body = responses[1]
    assert second_headers["set-cookie"] == ["b=2", "c=3"]
    assert second_body == "<html>body</html>"
    assert split_http_responses("no response here") == []


# --------------------------------------------------------------------------- curl analyzer


def test_curl_http_response_produces_verified_header_and_cookie_findings(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        run, task = run_with_task(db, engagement, tool="curl", target="http://example.com/")
        run_id, task_id = run.id, task.id

    summary = _analyze(settings, factory, run_id, CURL_PLAIN_HTTP)
    assert summary == {
        "evidence_created": 1,
        "findings_created": 8,
        "findings_updated": 0,
        "findings_verified": 8,
    }

    with factory() as db:
        evidence = db.scalars(select(Evidence)).all()
        assert len(evidence) == 1
        item = evidence[0]
        assert item.kind == "http_exchange"
        assert item.run_id == run_id and item.run_task_id == task_id
        assert item.source == "run:curl"
        assert item.details["url"] == "http://example.com/"
        assert item.details["status_code"] == 200
        assert "cookie_header" in item.redactions
        stored = (settings.evidence_dir / item.storage_path).read_text(encoding="utf-8")
        assert "abc123" not in stored and "Set-Cookie: [REDACTED]" in stored

        findings = db.scalars(select(Finding)).all()
        assert len(findings) == 8
        by_title = {finding.title: finding for finding in findings}
        assert set(by_title) == {
            "Missing Content-Security-Policy header",
            "Missing X-Content-Type-Options: nosniff header",
            "Clickjacking protection missing (X-Frame-Options / frame-ancestors)",
            "Missing Referrer-Policy header",
            "Missing Permissions-Policy header",
            "Server header discloses version information",
            "Cookie 'session' is missing the HttpOnly flag",
            "Cookie 'session' is missing the SameSite attribute",
        }
        assert all(finding.status == "verified" for finding in findings)
        assert all(finding.verified_by == "runtime" for finding in findings)
        assert all(finding.source_tool == "curl" for finding in findings)
        assert all(finding.category == "headers" for finding in findings)
        assert all(finding.asset == "http://example.com" for finding in findings)
        assert all(finding.proof_requirement == "http_exchange" for finding in findings)

        csp = by_title["Missing Content-Security-Policy header"]
        assert csp.cwe_id == 693 and csp.severity == "low" and csp.cvss_score == 3.1
        assert csp.parameter == "content-security-policy"
        assert [link.evidence_id for link in csp.evidence_links] == [item.id]
        assert csp.evidence_links[0].relation == "proof"

        clickjacking = by_title[
            "Clickjacking protection missing (X-Frame-Options / frame-ancestors)"
        ]
        assert clickjacking.severity == "medium" and clickjacking.cvss_score == 4.2
        assert clickjacking.cwe_id == 1021

        httponly = by_title["Cookie 'session' is missing the HttpOnly flag"]
        assert httponly.severity == "medium" and httponly.cvss_score == 4.3
        assert httponly.cwe_id == 1004 and httponly.parameter == "session"

        banner = by_title["Server header discloses version information"]
        assert banner.severity == "info" and banner.cvss_score is None
        assert banner.cwe_id == 200 and banner.parameter == "server"

        # No HSTS check on plain HTTP, no Secure-cookie check on plain HTTP.
        assert not any("Strict-Transport-Security" in title for title in by_title)
        assert not any("Secure" in title for title in by_title)


def test_curl_hardened_https_response_has_no_findings(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        run, _task = run_with_task(db, engagement, tool="curl", target="https://example.com/")
        run_id = run.id

    summary = _analyze(settings, factory, run_id, CURL_HARDENED_HTTPS)
    assert summary["evidence_created"] == 1
    assert summary["findings_created"] == 0
    with factory() as db:
        assert db.scalars(select(Finding)).all() == []


def test_curl_https_cookie_flags_are_checked(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    stdout = (
        "HTTP/1.1 200 OK\r\n"
        "Strict-Transport-Security: max-age=31536000\r\n"
        "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Permissions-Policy: camera=()\r\n"
        "Server: cloudflare\r\n"
        "Set-Cookie: sid=xyz; Path=/\r\n"
        "Content-Length: 2\r\n\r\nok"
    )
    with factory() as db:
        engagement = engagement_row(db)
        run, _task = run_with_task(db, engagement, tool="curl", target="https://example.com/")
        run_id = run.id

    summary = _analyze(settings, factory, run_id, stdout)
    assert summary["findings_created"] == 3
    with factory() as db:
        titles = {finding.title: finding for finding in db.scalars(select(Finding)).all()}
    assert set(titles) == {
        "Cookie 'sid' is missing the HttpOnly flag",
        "Cookie 'sid' is missing the Secure flag",
        "Cookie 'sid' is missing the SameSite attribute",
    }
    assert titles["Cookie 'sid' is missing the Secure flag"].cwe_id == 614
    assert titles["Cookie 'sid' is missing the Secure flag"].severity == "medium"


def test_curl_gateway_blocked_redirect_is_not_analyzed_as_target_response(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    stdout = (
        "HTTP/1.1 302 Found\r\nLocation: http://metadata.lab.test/latest/\r\n"
        "Content-Length: 0\r\n\r\n"
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n"
        'Content-Length: 95\r\n\r\n{"error":"blocked_by_atrei_gateway",'
        '"rule":"gateway.scope_denied","gateway":"ATREI"}'
    )
    with factory() as db:
        engagement = engagement_row(db)
        run, _task = run_with_task(
            db, engagement, tool="curl", target="http://in-scope.lab.test:8080/redirect"
        )
        run_id = run.id

    summary = _analyze(settings, factory, run_id, stdout)
    assert summary["evidence_created"] == 0
    assert summary["findings_created"] == 0
    with factory() as db:
        assert db.scalars(select(Evidence)).all() == []
        assert db.scalars(select(Finding)).all() == []


# --------------------------------------------------------------------------- nuclei analyzer


def test_nuclei_match_creates_verified_finding_with_cwe_and_cvss(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    first_match = {
        "template-id": "atrei-exposed-env",
        "info": {
            "name": "Exposed Environment File",
            "severity": "high",
            "description": "A publicly readable .env file was found.",
            "remediation": "Remove the file and rotate secrets.",
            "classification": {
                "cwe-id": ["CWE-538"],
                "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "cvss-score": 7.5,
            },
            "tags": ["atrei", "exposure"],
            "reference": ["https://owasp.org/"],
        },
        "matched-at": "http://example.com:8080/.env",
        "matcher-name": "env-file",
        "request": (
            "GET /.env HTTP/1.1\r\nHost: example.com\r\n"
            "Authorization: Bearer secret-token-123\r\n\r\n"
        ),
        "response": "HTTP/1.1 200 OK\r\n\r\nAPP_NAME=lab\r\nDB_PASSWORD=hunter2\r\n",
        "extracted-results": ["DB_PASSWORD=hunter2"],
    }
    second_match = {
        "template-id": "atrei-directory-listing",
        "info": {
            "name": "Directory Listing Enabled",
            "severity": "unknown",
            "classification": {"cwe-id": "CWE-548", "cvss-score": 5.0},
        },
        "matched-at": "http://example.com:8080/uploads/",
    }
    stdout = "\n".join(
        [
            "[INF] startup noise",
            json.dumps(first_match),
            "not json",
            json.dumps(second_match),
            json.dumps({"unrelated": True}),
        ]
    )
    with factory() as db:
        engagement = engagement_row(db)
        run, _task = run_with_task(db, engagement, tool="nuclei", target="http://example.com:8080/")
        run_id = run.id

    summary = _analyze(settings, factory, run_id, stdout)
    assert summary == {
        "evidence_created": 2,
        "findings_created": 2,
        "findings_updated": 0,
        "findings_verified": 2,
    }

    with factory() as db:
        evidence = {
            item.details["template_id"]: item for item in db.scalars(select(Evidence)).all()
        }
        assert set(evidence) == {"atrei-exposed-env", "atrei-directory-listing"}
        env_evidence = evidence["atrei-exposed-env"]
        assert env_evidence.kind == "nuclei_match"
        assert env_evidence.source == "run:nuclei"
        assert env_evidence.details["matched_at"] == "http://example.com:8080/.env"
        assert env_evidence.details["matcher_name"] == "env-file"
        stored = (settings.evidence_dir / env_evidence.storage_path).read_text(encoding="utf-8")
        assert "secret-token-123" not in stored
        assert "hunter2" not in stored
        assert "Authorization: [REDACTED]" in stored
        assert "DB_PASSWORD=[REDACTED]" in stored
        assert "template: atrei-exposed-env" in stored

        findings = {finding.title: finding for finding in db.scalars(select(Finding)).all()}
        assert set(findings) == {"Exposed Environment File", "Directory Listing Enabled"}
        env = findings["Exposed Environment File"]
        assert env.severity == "high"
        assert env.status == "verified" and env.verified_by == "runtime"
        assert env.cwe_id == 538
        assert env.cvss_score == 7.5 and env.cvss_vector is not None
        assert env.category == "nuclei" and env.source_tool == "nuclei"
        assert env.asset == "http://example.com:8080/.env"
        assert env.parameter == "env-file"
        assert env.description.startswith("A publicly readable")
        assert env.remediation.startswith("Remove the file")
        assert env.details["template_id"] == "atrei-exposed-env"
        assert env.details["tags"] == ["atrei", "exposure"]
        assert env.details["extracted_results"] == ["DB_PASSWORD=[REDACTED]"]
        assert "hunter2" not in json.dumps(env.details)
        assert env.proof_requirement == "nuclei_match"
        assert [link.relation for link in env.evidence_links] == ["proof"]
        assert env.evidence_links[0].evidence_id == env_evidence.id

        listing = findings["Directory Listing Enabled"]
        assert listing.severity == "info"
        assert listing.cwe_id == 548
        assert listing.cvss_score == 5.0 and listing.cvss_vector is None
        assert listing.status == "verified"


def test_nuclei_without_matches_creates_nothing(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        run, _task = run_with_task(db, engagement, tool="nuclei", target="http://example.com/")
        run_id = run.id
    summary = _analyze(settings, factory, run_id, "[INF] no results\n")
    assert summary["evidence_created"] == 0 and summary["findings_created"] == 0


# --------------------------------------------------------------------------- katana analyzer


def test_katana_sensitive_paths_need_http_proof_unless_curl_captured_same_url(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    stdout = "\n".join(
        [
            "http://example.com/",
            "http://example.com/.env",
            "http://example.com/.git/config",
            "http://example.com/about",
        ]
    )
    result = {"urls": stdout.splitlines(), "count": 4}
    with factory() as db:
        engagement = engagement_row(db)
        run, _task = run_with_task(
            db, engagement, tool="katana", target="http://example.com/", result=result
        )
        run_id = run.id

    summary = _analyze(settings, factory, run_id, stdout)
    assert summary["evidence_created"] == 1
    assert summary["findings_created"] == 2
    assert summary["findings_verified"] == 0

    with factory() as db:
        crawl = db.scalars(select(Evidence)).one()
        assert crawl.kind == "crawl_result"
        assert crawl.details["urls_count"] == 4
        findings = {finding.title: finding for finding in db.scalars(select(Finding)).all()}
        assert set(findings) == {
            "Exposed environment file",
            "Version-control metadata exposed",
        }
        env = findings["Exposed environment file"]
        assert env.status == "needs_manual_verification"
        assert env.severity == "high" and env.cwe_id == 538 and env.cvss_score == 7.5
        assert env.asset == "http://example.com/.env"
        assert env.proof_requirement == "http_exchange"
        assert [(link.relation, link.evidence_id) for link in env.evidence_links] == [
            ("supporting", crawl.id)
        ]
        assert "Automatic verification requires linked 'http_exchange' proof" in (
            env.verification_reason or ""
        )
        vcs = findings["Version-control metadata exposed"]
        assert vcs.status == "needs_manual_verification"
        assert vcs.severity == "medium" and vcs.cwe_id == 527 and vcs.cvss_score == 5.3

    # Same run with a captured curl exchange for the .env URL: that finding becomes verified.
    with factory() as db:
        engagement = engagement_row(db)
        run, _task = run_with_task(
            db, engagement, tool="katana", target="http://example.com/", result=result
        )
        run_id = run.id
        exchange = store_evidence(
            db,
            evidence_dir=settings.evidence_dir,
            engagement_id=engagement.id,
            kind="http_exchange",
            title="curl response — http://example.com/.env",
            content="HTTP/1.1 200 OK\r\n\r\nAPP_NAME=lab",
            run_id=run.id,
            details={"url": "http://example.com/.env", "status_code": 200},
        )
        exchange_id = exchange.id

    summary = _analyze(settings, factory, run_id, stdout)
    assert summary["findings_created"] == 2
    assert summary["findings_verified"] == 1
    with factory() as db:
        findings = {
            finding.title: finding
            for finding in db.scalars(
                select(Finding).where(Finding.engagement_id == engagement.id)
            ).all()
        }
        env = findings["Exposed environment file"]
        assert env.status == "verified"
        assert {link.relation for link in env.evidence_links} == {"proof", "supporting"}
        assert any(
            link.relation == "proof" and link.evidence_id == exchange_id
            for link in env.evidence_links
        )
        assert findings["Version-control metadata exposed"].status == "needs_manual_verification"


# --------------------------------------------------------------------------- nmap analyzer


def test_nmap_open_ports_become_verified_info_findings_and_dedupe(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    stdout = (
        '<?xml version="1.0"?><nmaprun><host><ports>'
        '<port protocol="tcp" portid="8080"><state state="open"/>'
        '<service name="http-proxy"/></port>'
        '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>'
        "</ports></host></nmaprun>"
    )
    result = {
        "open_ports": [
            {"port": 8080, "protocol": "tcp", "service": "http-proxy"},
            {"port": 22, "protocol": "tcp", "service": "ssh"},
            {"port": "bad", "protocol": "tcp", "service": None},
        ],
        "hosts": 1,
    }
    with factory() as db:
        engagement = engagement_row(db)
        run, _task = run_with_task(db, engagement, tool="nmap", target="10.20.0.5", result=result)
        run_id = run.id

    first = _analyze(settings, factory, run_id, stdout)
    assert first == {
        "evidence_created": 1,
        "findings_created": 2,
        "findings_updated": 0,
        "findings_verified": 2,
    }
    with factory() as db:
        scan = db.scalars(select(Evidence)).one()
        assert scan.kind == "port_scan"
        assert scan.summary == "2 open port(s) on 10.20.0.5"
        findings = {finding.title: finding for finding in db.scalars(select(Finding)).all()}
        assert set(findings) == {"Open TCP port 8080 (http-proxy)", "Open TCP port 22 (ssh)"}
        web = findings["Open TCP port 8080 (http-proxy)"]
        assert web.severity == "info" and web.status == "verified"
        assert web.cwe_id is None and web.cvss_score is None
        assert web.asset == "10.20.0.5" and web.parameter == "tcp/8080"
        assert web.category == "exposure" and web.source_tool == "nmap"
        assert web.proof_requirement == "port_scan"
        assert web.details["port"] == 8080 and web.details["service"] == "http-proxy"
        assert [link.relation for link in web.evidence_links] == ["proof"]

    # Re-analysis is idempotent for findings (dedupe) and counts as an update.
    second = _analyze(settings, factory, run_id, stdout)
    assert second["findings_created"] == 0
    assert second["findings_updated"] == 2
    assert second["findings_verified"] == 2
    with factory() as db:
        findings = db.scalars(select(Finding)).all()
        assert len(findings) == 2
        # Each observation links its own (content-addressed) evidence record as proof.
        assert all(len(finding.evidence_links) == 2 for finding in findings)
        assert all(
            link.relation == "proof" for finding in findings for link in finding.evidence_links
        )


# --------------------------------------------------------------------------- other tools


def test_other_tool_outputs_are_archived_as_evidence_without_findings(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        httpx_run, _ = run_with_task(
            db,
            engagement,
            tool="httpx",
            target="http://example.com/",
            result={"results": [{"url": "http://example.com/", "status_code": 200}], "count": 1},
        )
        dig_run, _ = run_with_task(
            db,
            engagement,
            tool="dig",
            target="example.com",
            result={"addresses": ["93.184.216.34"], "count": 1},
        )
        subfinder_run, _ = run_with_task(
            db,
            engagement,
            tool="subfinder",
            target="example.com",
            result={"subdomains": ["api.example.com"], "count": 1},
        )
        failed_run, _ = run_with_task(
            db, engagement, tool="curl", target="http://example.com/", status="failed"
        )
        empty_run, _ = run_with_task(
            db, engagement, tool="curl", target="http://example.com/", status="done"
        )
        running_run, _ = run_with_task(
            db, engagement, tool="curl", target="http://example.com/", status="running"
        )
        ids = {
            "httpx": httpx_run.id,
            "dig": dig_run.id,
            "subfinder": subfinder_run.id,
            "failed": failed_run.id,
            "empty": empty_run.id,
            "running": running_run.id,
        }

    outputs = {
        "httpx": '{"url": "http://example.com/", "status_code": 200}\n',
        "dig": "93.184.216.34\n",
        "subfinder": "api.example.com\n",
        "failed": "should not be analyzed",
        "empty": "",
        "running": "not done yet",
    }
    created: dict[str, int] = {}
    for name, run_id in ids.items():
        created[name] = _analyze(settings, factory, run_id, outputs[name])["evidence_created"]

    assert created == {"httpx": 1, "dig": 1, "subfinder": 1, "failed": 0, "empty": 0, "running": 0}
    with factory() as db:
        rows = db.scalars(select(Evidence)).all()
        assert len(rows) == 3
        assert {row.kind for row in rows} == {"tool_output"}
        assert {row.source for row in rows} == {"run:httpx", "run:dig", "run:subfinder"}
        by_title = {row.title: row for row in rows}
        assert "HTTP fingerprint" in next(t for t in by_title if "example.com" in t)
        assert db.scalars(select(Finding)).all() == []
    assert _analyze(settings, factory, "missing-run")["evidence_created"] == 0


# --------------------------------------------------------------------------- runner integration


def _manager(settings: Settings, factory: sessionmaker[Session]) -> RunManager:
    return RunManager(settings, factory, AuditService(factory))


def test_finalize_run_analyzes_results_and_records_summary(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    manager = _manager(settings, factory)
    with factory() as db:
        engagement = engagement_row(db)
        run, task = run_with_task(
            db, engagement, tool="curl", target="http://example.com/", status="done"
        )
        run_id, task_id = run.id, task.id
        _write_stdout(settings, run_id, task_id, CURL_PLAIN_HTTP)

    manager._finalize_run(run_id, "succeeded", None, 0.0)

    with factory() as db:
        run = db.get(Run, run_id)
        assert run is not None and run.status == "succeeded"
        assert run.summary["tasks_done"] == 1
        assert run.summary["evidence_count"] == 1
        assert run.summary["findings_new"] == 8
        assert "analysis_error" not in run.summary
        findings = db.scalars(select(Finding)).all()
        assert len(findings) == 8 and all(f.status == "verified" for f in findings)
        evidence = db.scalars(select(Evidence)).all()
        assert len(evidence) == 1 and evidence[0].run_id == run_id
        finished = db.scalars(select(AuditLog).where(AuditLog.event == "run.finished")).one()
        assert finished.details["findings_new"] == 8
        assert finished.details["evidence_count"] == 1
        assert db.get(RunTask, task_id).status == "done"  # type: ignore[union-attr]

    # Finalizing again is a no-op: no duplicate evidence or findings.
    manager._finalize_run(run_id, "failed", "late failure", 0.0)
    with factory() as db:
        run = db.get(Run, run_id)
        assert run is not None and run.status == "succeeded" and run.error is None
        assert len(db.scalars(select(Evidence)).all()) == 1
        assert len(db.scalars(select(Finding)).all()) == 8


def test_finalize_run_survives_analyzer_failure(
    db_env: tuple[Settings, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings, factory = db_env
    manager = _manager(settings, factory)
    with factory() as db:
        engagement = engagement_row(db)
        run, _task = run_with_task(db, engagement, tool="curl", target="http://example.com/")
        run_id = run.id

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("analyzer exploded")

    monkeypatch.setattr(runner_module, "analyze_run", boom)
    manager._finalize_run(run_id, "succeeded", None, 0.0)
    with factory() as db:
        run = db.get(Run, run_id)
        assert run is not None and run.status == "succeeded"
        assert run.summary["findings_new"] == 0
        assert "analyzer exploded" in run.summary["analysis_error"]
        events = db.scalars(select(AuditLog).where(AuditLog.event == "run.finished")).all()
        assert len(events) == 1


def test_recover_stale_analyzes_completed_tasks_of_interrupted_run(
    db_env: tuple[Settings, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings, factory = db_env
    manager = _manager(settings, factory)
    monkeypatch.setattr(dk, "docker_available", lambda settings: (False, "down"))
    with factory() as db:
        engagement = engagement_row(db)
        run, task = run_with_task(
            db, engagement, tool="curl", target="http://example.com/", status="done"
        )
        run.status = "running"
        db.commit()
        run_id, task_id = run.id, task.id
        _write_stdout(settings, run_id, task_id, CURL_PLAIN_HTTP)

    assert manager.recover_stale() == 1
    with factory() as db:
        run = db.get(Run, run_id)
        assert run is not None and run.status == "failed"
        assert run.summary["interrupted"] is True
        assert run.summary["evidence_count"] == 1
        assert len(db.scalars(select(Finding)).all()) == 8
        assert len(db.scalars(select(Evidence)).all()) == 1
