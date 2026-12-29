"""M4 tests: coverage ledger, OpenAPI import, OAST correlation and retest workflow."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from atrei.api.deps import CSRF_HEADER
from atrei.config import Settings
from atrei.db.models import Evidence, Finding, OastToken, utcnow
from atrei.services.coverage import (
    CoverageError,
    CoverageNotFound,
    build_coverage,
    import_openapi_spec,
)
from atrei.services.evidence import store_evidence
from atrei.services.findings import (
    FindingConflict,
    FindingValidationError,
    create_or_update_finding,
    request_retest,
    set_finding_status,
)
from atrei.services.oast import (
    OastError,
    OastExpired,
    OastNotFound,
    create_oast_token,
    list_oast_tokens,
    record_oast_callback,
)
from tests.factories import engagement_row

OPENAPI_YAML = """
openapi: 3.0.3
info:
  title: Example API
  version: 1.0.0
paths:
  /:
    get:
      summary: Home
  /admin:
    post:
      summary: Admin action
      security:
        - bearer: []
  /users/{id}:
    get:
      operationId: getUser
      summary: User detail
      parameters:
        - name: id
          in: path
          required: true
          schema: {type: string}
        - name: verbose
          in: query
          schema: {type: boolean}
  /items:
    get:
      summary: List items
    post:
      summary: Create item
  /health:
    get:
      summary: Health check
"""


# --------------------------------------------------------------------------- coverage service


def test_import_openapi_json_and_yaml_upsert(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    _settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        first = import_openapi_spec(db, engagement.id, OPENAPI_YAML)
        assert first == {"imported": 6, "endpoints_total": 6, "spec_version": "3.0.3"}
        rows = db.scalars(select(Finding)).all()
        assert rows == []
        from atrei.db.models import ApiEndpoint

        endpoints = {(row.method, row.path): row for row in db.scalars(select(ApiEndpoint)).all()}
        assert set(endpoints) == {
            ("GET", "/"),
            ("POST", "/admin"),
            ("GET", "/users/{id}"),
            ("GET", "/items"),
            ("POST", "/items"),
            ("GET", "/health"),
        }
        admin = endpoints[("POST", "/admin")]
        assert admin.auth_required is True and admin.summary == "Admin action"
        assert admin.source == "openapi" and admin.operation_id is None
        user = endpoints[("GET", "/users/{id}")]
        assert user.operation_id == "getUser"
        assert user.parameters == ["path:id", "query:verbose"]
        assert user.auth_required is False

        # Re-import updates existing rows instead of duplicating them.
        document = json.loads(
            json.dumps(
                {
                    "openapi": "3.0.3",
                    "security": [{"apiKey": []}],
                    "paths": {
                        "/": {"get": {"summary": "Updated home"}},
                        "/open": {
                            "get": {"summary": "Public", "security": []},
                        },
                    },
                }
            )
        )
        second = import_openapi_spec(db, engagement.id, json.dumps(document))
        assert second["imported"] == 1 and second["endpoints_total"] == 7
        updated = db.scalar(select(ApiEndpoint).where(ApiEndpoint.path == "/"))
        assert updated is not None and updated.summary == "Updated home"
        assert updated.auth_required is True  # inherited from root security
        open_ep = db.scalar(select(ApiEndpoint).where(ApiEndpoint.path == "/open"))
        assert open_ep is not None and open_ep.auth_required is False  # explicit override


def test_import_openapi_validation_errors(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    _settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        with pytest.raises(CoverageNotFound):
            import_openapi_spec(db, "missing", OPENAPI_YAML)
        for bad in (
            "   ",
            "just a string",
            "- a\n- list\n",
            json.dumps({"openapi": "3.0.3"}),
            json.dumps({"paths": {}}),
            json.dumps({"paths": {"/empty": {}}}),
        ):
            with pytest.raises(CoverageError):
                import_openapi_spec(db, engagement.id, bad)


def test_coverage_ledger_merges_spec_evidence_and_findings(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        import_openapi_spec(db, engagement.id, OPENAPI_YAML)

        def evidence(kind: str, details: dict[str, Any], content: str = "x") -> Evidence:
            return store_evidence(
                db,
                evidence_dir=settings.evidence_dir,
                engagement_id=engagement.id,
                kind=kind,
                title=f"{kind} evidence",
                content=content,
                details=details,
            )

        exchange_home = evidence(
            "http_exchange", {"url": "http://example.com/", "method": "GET", "status_code": 200}
        )
        evidence(
            "http_exchange",
            {"url": "http://example.com/users/42", "method": "GET", "status_code": 200},
        )
        evidence(
            "crawl_result",
            {"urls": ["http://example.com/blog", "http://example.com/users/7"]},
        )
        nuclei = evidence(
            "nuclei_match", {"matched_at": "http://example.com/admin", "template_id": "t"}
        )
        finding, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="User detail leaks data",
            severity="medium",
            category="exposure",
            asset="http://example.com/users/42",
            proof_requirement="http_exchange",
            evidence=[(exchange_home, "proof")],
        )
        # A finding on a spec path without evidence still counts as tested.
        create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Health endpoint missing headers",
            severity="low",
            category="headers",
            asset="http://example.com/health",
            proof_requirement="http_exchange",
        )

        report = build_coverage(db, engagement.id)
        entries = {(entry["method"], entry["path"]): entry for entry in report["entries"]}
        # Spec endpoints + observed-only GET /admin and GET /blog.
        assert set(entries) == {
            ("GET", "/"),
            ("POST", "/admin"),
            ("GET", "/admin"),
            ("GET", "/users/{id}"),
            ("GET", "/items"),
            ("POST", "/items"),
            ("GET", "/health"),
            ("GET", "/blog"),
        }
        home = entries[("GET", "/")]
        assert home["status"] == "tested" and home["evidence_count"] == 1
        assert home["discovered"] is True and home["source"] == "openapi"
        user = entries[("GET", "/users/{id}")]
        assert (
            user["status"] == "tested" and user["evidence_count"] == 1
        )  # /users/42 matches template
        assert user["finding_count"] == 1 and user["verified_findings"] == 1
        assert user["max_severity"] == "medium" and user["discovered"] is True
        observed_admin = entries[("GET", "/admin")]
        assert observed_admin["source"] == "observed" and observed_admin["status"] == "tested"
        assert observed_admin["evidence_count"] == 1
        spec_admin = entries[("POST", "/admin")]
        assert spec_admin["status"] == "gap" and spec_admin["evidence_count"] == 0
        blog = entries[("GET", "/blog")]
        assert blog["source"] == "observed" and blog["status"] == "gap" and blog["discovered"]
        health = entries[("GET", "/health")]
        assert health["status"] == "tested" and health["finding_count"] == 1
        assert health["evidence_count"] == 0
        assert entries[("GET", "/items")]["status"] == "gap"
        totals = report["totals"]
        assert totals["endpoints_total"] == 8
        assert totals["spec_endpoints"] == 6 and totals["observed_endpoints"] == 2
        assert totals["tested"] == 4 and totals["gaps"] == 4
        assert totals["coverage_percent"] == 50.0
        assert totals["with_findings"] == 2
        assert totals["evidence_total"] == 4
        assert totals["findings_total"] == 2 and totals["verified_total"] == 1
        assert finding.id
        assert nuclei.id
        with pytest.raises(CoverageNotFound):
            build_coverage(db, "missing")


@pytest.mark.parametrize(
    ("servers", "expected"),
    [
        ([{"url": "https://api.example.com/v1"}], "/v1/users"),
        ([{"url": "/api/v3/"}], "/api/v3/users"),
        ([{"url": "./v1"}], "/v1/users"),
        ([{"url": "https://api.example.com"}], "/users"),
        ([{"url": "/"}], "/users"),
        ([], "/users"),
        (
            [
                {
                    "url": "{scheme}://api.example.com/{base}",
                    "variables": {"scheme": {"default": "https"}, "base": {"default": "v2"}},
                }
            ],
            "/v2/users",
        ),
        ([{"url": "/v1"}, {"url": "/v2"}], "/v1/users"),
        ([{"url": "api.example.com"}], "/users"),
        ([{"url": "api.example.com/v1"}], "/v1/users"),
        ([{"url": "localhost/api"}], "/api/users"),
        ([{"url": "localhost:8000/api"}], "/api/users"),
        ([{"url": "backend:8080"}], "/users"),
        ([{"url": "127.0.0.1/api"}], "/api/users"),
        ([{"url": "v1"}], "/v1/users"),
        ([{"url": "v1.0"}], "/v1.0/users"),
    ],
)
def test_import_openapi_prefixes_server_base_path(
    db_env: tuple[Settings, sessionmaker[Session]], servers: list[Any], expected: str
) -> None:
    _settings, factory = db_env
    document = {"openapi": "3.0.3", "servers": servers, "paths": {"/users": {"get": {}}}}
    with factory() as db:
        engagement = engagement_row(db)
        import_openapi_spec(db, engagement.id, json.dumps(document))
        assert [e["path"] for e in build_coverage(db, engagement.id)["entries"]] == [expected]


def test_import_openapi_most_specific_servers_wins(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    _settings, factory = db_env
    document = {
        "openapi": "3.0.3",
        "servers": [{"url": "/v1"}],
        "paths": {
            "/a": {"get": {}},
            "/b": {"servers": [{"url": "/files"}], "get": {}, "put": {"servers": [{"url": "/up"}]}},
        },
    }
    with factory() as db:
        engagement = engagement_row(db)
        import_openapi_spec(db, engagement.id, json.dumps(document))
        entries = build_coverage(db, engagement.id)["entries"]
        assert {(e["method"], e["path"]) for e in entries} == {
            ("GET", "/v1/a"),
            ("GET", "/files/b"),
            ("PUT", "/up/b"),
        }


def test_import_of_second_spec_keeps_the_first_specs_endpoint(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    _settings, factory = db_env
    first = {"openapi": "3.0.3", "paths": {"/health": {"get": {"summary": "Core"}}}}
    second = {
        "openapi": "3.0.3",
        "servers": [{"url": "/billing"}],
        "paths": {"/health": {"get": {"summary": "Billing"}}},
    }
    with factory() as db:
        engagement = engagement_row(db)
        import_openapi_spec(db, engagement.id, json.dumps(first))
        import_openapi_spec(db, engagement.id, json.dumps(second))
        entries = build_coverage(db, engagement.id)["entries"]
        assert {e["path"]: e["summary"] for e in entries} == {
            "/health": "Core",
            "/billing/health": "Billing",
        }


def test_coverage_prefers_literal_path_over_template(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    paths = {"/users/me": {"get": {}}, "/users/{id}": {"get": {}, "delete": {}}}
    with factory() as db:
        engagement = engagement_row(db)
        import_openapi_spec(db, engagement.id, json.dumps({"openapi": "3.0.3", "paths": paths}))
        for method in ("GET", "DELETE", "POST"):
            store_evidence(
                db,
                evidence_dir=settings.evidence_dir,
                engagement_id=engagement.id,
                kind="http_exchange",
                title=f"{method} me",
                content="x",
                details={"url": "http://example.com/users/me", "method": method},
            )
        create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Own profile leaks data",
            severity="low",
            category="exposure",
            asset="http://example.com/users/me",
            proof_requirement="http_exchange",
        )
        entries = build_coverage(db, engagement.id)["entries"]
        assert {(e["method"], e["path"]): (e["status"], e["finding_count"]) for e in entries} == {
            ("GET", "/users/me"): ("tested", 1),
            ("GET", "/users/{id}"): ("gap", 0),
            # No literal DELETE operation exists, so the template still matches.
            ("DELETE", "/users/{id}"): ("tested", 1),
            # A method the spec lacks keeps its own observed entry.
            ("POST", "/users/me"): ("tested", 1),
        }


# --------------------------------------------------------------------------- coverage API


def test_coverage_api_import_and_report(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    engagement = make_engagement()
    created = authed_client.post(
        f"/api/v1/engagements/{engagement['id']}/api-spec", json={"content": OPENAPI_YAML}
    )
    assert created.status_code == 201, created.text
    assert created.json() == {"imported": 6, "endpoints_total": 6, "spec_version": "3.0.3"}
    assert (
        authed_client.post(
            f"/api/v1/engagements/{engagement['id']}/api-spec", json={"content": "nope"}
        ).status_code
        == 422
    )
    assert (
        authed_client.post(
            "/api/v1/engagements/missing/api-spec", json={"content": OPENAPI_YAML}
        ).status_code
        == 404
    )
    assert (
        authed_client.post(
            f"/api/v1/engagements/{engagement['id']}/api-spec",
            json={"content": OPENAPI_YAML},
            headers={CSRF_HEADER: "bad"},
        ).status_code
        == 403
    )

    # A captured exchange tests /health; everything else from the spec is a gap.
    evidence = authed_client.post(
        "/api/v1/evidence",
        json={
            "engagement_id": engagement["id"],
            "kind": "http_exchange",
            "title": "Health probe",
            "content": "HTTP/1.1 200 OK\r\n\r\nok",
            "details": {"url": "http://example.com/health", "method": "GET"},
        },
    )
    assert evidence.status_code == 201, evidence.text

    coverage = authed_client.get(f"/api/v1/engagements/{engagement['id']}/coverage")
    assert coverage.status_code == 200, coverage.text
    report = coverage.json()
    assert report["engagement_id"] == engagement["id"]
    entries = {(entry["method"], entry["path"]): entry for entry in report["entries"]}
    assert ("GET", "/health") in entries and entries[("GET", "/health")]["status"] == "tested"
    assert entries[("POST", "/admin")]["status"] == "gap"
    assert entries[("GET", "/items")]["source"] == "openapi"
    assert report["totals"]["endpoints_total"] == 6
    assert report["totals"]["tested"] == 1 and report["totals"]["gaps"] == 5
    assert authed_client.get("/api/v1/engagements/missing/coverage").status_code == 404
    assert authed_client.get("/api/v1/engagements/missing/coverage").status_code == 404

    audit = authed_client.get("/api/v1/audit?limit=20").json()["items"]
    imported = [entry for entry in audit if entry["event"] == "coverage.spec_imported"]
    assert len(imported) == 1 and imported[0]["details"]["imported"] == 6


def test_coverage_endpoints_require_auth(client: TestClient) -> None:
    assert client.get("/api/v1/engagements/any/coverage").status_code == 401
    assert client.post("/api/v1/engagements/any/api-spec", json={"content": "x"}).status_code == 401
    assert client.post("/api/v1/engagements/any/oast-tokens", json={}).status_code == 401
    assert client.get("/api/v1/engagements/any/oast-tokens").status_code == 401


# --------------------------------------------------------------------------- OAST service + API


def test_oast_token_service_and_callback_redaction(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        token = create_oast_token(
            db,
            engagement_id=engagement.id,
            description="Blind SSRF",
            created_by="tester",
            ttl_hours=12,
        )
        assert token.token.startswith("atrei") and len(token.token) == 25
        assert token.callback_count == 0 and token.callbacks == []
        assert [row.id for row in list_oast_tokens(db, engagement.id)] == [token.id]
        with pytest.raises(OastNotFound):
            create_oast_token(db, engagement_id="missing", description="x")
        with pytest.raises(OastError):
            create_oast_token(db, engagement_id=engagement.id, ttl_hours=0)
        with pytest.raises(OastError):
            create_oast_token(db, engagement_id=engagement.id, description="x" * 301)

        _row, evidence = record_oast_callback(
            db,
            settings,
            token.token,
            remote_ip="203.0.113.10",
            method="POST",
            path=f"/api/v1/oast/callback/{token.token}",
            query="token=supersecret&next=/",
            headers={
                "User-Agent": "curl/8.14",
                "Cookie": "session=topsecretcookie",
                "Authorization": "Bearer topsecretbearer",
                "X-Forwarded-For": "203.0.113.10",
                "X-Other": "not-recorded",
            },
            body=b"password=hunter2&x=1",
        )
        assert evidence.kind == "oast_callback" and evidence.source == "oast"
        assert evidence.details["remote_ip"] == "203.0.113.10"
        assert evidence.details["method"] == "POST"
        assert evidence.details["oast_token_id"] == token.id
        stored = (settings.evidence_dir / evidence.storage_path).read_bytes().decode("utf-8")
        for leaked in ("supersecret", "topsecretcookie", "topsecretbearer", "hunter2"):
            assert leaked not in stored
        assert "token=[REDACTED]" in stored and "password=[REDACTED]" in stored
        assert "user-agent: curl/8.14" in stored
        assert "x-other" not in stored.lower()
        assert "secret_parameter" in evidence.redactions
        row_refreshed = db.get(OastToken, token.id)
        assert row_refreshed is not None
        assert row_refreshed.callback_count == 1
        assert (
            row_refreshed.first_callback_at is not None
            and row_refreshed.last_callback_at is not None
        )
        assert row_refreshed.callbacks[0]["evidence_id"] == evidence.id

        with pytest.raises(OastNotFound):
            record_oast_callback(
                db, settings, "atrei-unknown", remote_ip="1.1.1.1", method="GET", path="/x"
            )
        row_refreshed.expires_at = utcnow() - timedelta(minutes=1)
        db.commit()
        with pytest.raises(OastExpired):
            record_oast_callback(
                db, settings, token.token, remote_ip="1.1.1.1", method="GET", path="/x"
            )


def test_oast_api_tokens_callbacks_and_verification(
    authed_client: TestClient,
    client: TestClient,
    make_engagement: Callable[..., dict[str, Any]],
    app: Any,
) -> None:
    # `client` and `authed_client` are independent cookie jars over the same app.
    engagement = make_engagement()
    created = authed_client.post(
        f"/api/v1/engagements/{engagement['id']}/oast-tokens",
        json={"description": "Blind SSRF probe", "ttl_hours": 12},
    )
    assert created.status_code == 201, created.text
    token_body = created.json()
    token = token_body["token"]
    assert token.startswith("atrei") and len(token) == 25
    assert token_body["expired"] is False and token_body["callback_count"] == 0
    assert token_body["callback_url"] == f"/api/v1/oast/callback/{token}"
    assert (
        authed_client.post(
            f"/api/v1/engagements/{engagement['id']}/oast-tokens", json={"ttl_hours": 0}
        ).status_code
        == 422
    )
    assert authed_client.post("/api/v1/engagements/missing/oast-tokens", json={}).status_code == 404
    listed = authed_client.get(f"/api/v1/engagements/{engagement['id']}/oast-tokens").json()
    assert listed["total"] == 1 and listed["items"][0]["id"] == token_body["id"]
    assert authed_client.get(f"/api/v1/oast-tokens/{token_body['id']}").json()["token"] == token
    assert authed_client.get("/api/v1/oast-tokens/missing").status_code == 404
    assert authed_client.get("/api/v1/engagements/missing/oast-tokens").status_code == 404

    # Unknown token -> 404 without authentication (and no evidence).
    assert client.get("/api/v1/oast/callback/atrei-unknown").status_code == 404
    assert client.post("/api/v1/oast/callback/atrei-unknown", content=b"x").status_code == 404

    # Public callback (unauthenticated GET): stored as redacted evidence.
    callback = client.get(
        f"/api/v1/oast/callback/{token}?token=supersecret&page=1",
        headers={
            "User-Agent": "curl/8.14",
            "Cookie": "session=topsecretcookie",
            "X-Forwarded-For": "198.51.100.7",
        },
    )
    assert callback.status_code == 200 and callback.json() == {"status": "ok"}

    # POST callback with the operator's session cookie and no CSRF header is still accepted.
    posted = authed_client.post(
        f"/api/v1/oast/callback/{token}",
        content=b"password=hunter2",
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "oast-relay/1"},
    )
    assert posted.status_code == 200 and posted.json() == {"status": "ok"}

    evidence_list = authed_client.get(
        f"/api/v1/evidence?engagement_id={engagement['id']}&kind=oast_callback"
    ).json()
    assert evidence_list["total"] == 2
    evidence_id = evidence_list["items"][0]["id"]
    content = authed_client.get(f"/api/v1/evidence/{evidence_id}/content").json()
    assert content["kind"] == "oast_callback"
    for leaked in ("supersecret", "topsecretcookie", "hunter2"):
        assert leaked not in content["content"]
    assert "method: GET" in content["content"] or "method: POST" in content["content"]
    assert authed_client.get(f"/api/v1/evidence/{evidence_id}/verify").json()["valid"] is True

    refreshed = authed_client.get(f"/api/v1/oast-tokens/{token_body['id']}").json()
    assert refreshed["callback_count"] == 2
    assert len(refreshed["callbacks"]) == 2
    assert refreshed["first_callback_at"] and refreshed["last_callback_at"]
    assert refreshed["callbacks"][0]["evidence_id"] in {
        item["id"] for item in evidence_list["items"]
    }

    # OAST evidence satisfies the `oast_callback` proof requirement and verifies a finding.
    finding = authed_client.post(
        "/api/v1/findings",
        json={
            "engagement_id": engagement["id"],
            "title": "Blind SSRF confirmed by out-of-band callback",
            "severity": "high",
            "category": "ssrf",
            "asset": "http://example.com/fetch",
            "parameter": "url",
            "cwe_id": 918,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
            "proof_requirement": "oast_callback",
            "evidence_ids": [evidence_id],
        },
    )
    assert finding.status_code == 201, finding.text
    body = finding.json()
    assert body["status"] == "verified"
    assert body["evidence"][0]["kind"] == "oast_callback"
    assert body["evidence"][0]["relation"] == "proof"

    # Expired token -> 410 and no new evidence.
    with app.state.session_factory() as session:
        row = session.get(OastToken, token_body["id"])
        assert row is not None
        row.expires_at = utcnow() - timedelta(minutes=1)
        session.commit()
    expired = client.get(f"/api/v1/oast/callback/{token}")
    assert expired.status_code == 410 and expired.json() == {"status": "expired"}
    after = authed_client.get(
        f"/api/v1/evidence?engagement_id={engagement['id']}&kind=oast_callback"
    ).json()
    assert after["total"] == 2

    audit = authed_client.get("/api/v1/audit?limit=30").json()["items"]
    assert any(entry["event"] == "oast_token.created" for entry in audit)
    assert authed_client.get("/api/v1/audit/verify").json()["valid"] is True


# --------------------------------------------------------------------------- retest workflow


def test_fixed_finding_is_reopened_when_reobserved_but_other_triage_is_protected(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        proof = store_evidence(
            db,
            evidence_dir=settings.evidence_dir,
            engagement_id=engagement.id,
            kind="http_exchange",
            title="Capture",
            content="HTTP/1.1 200 OK",
        )
        supporting = store_evidence(
            db,
            evidence_dir=settings.evidence_dir,
            engagement_id=engagement.id,
            kind="crawl_result",
            title="Crawl",
            content="crawl output",
        )
        finding, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Missing header",
            severity="low",
            category="headers",
            asset="http://example.com",
            proof_requirement="http_exchange",
            evidence=[(proof, "proof")],
            dedupe_key="k-fixed",
        )
        set_finding_status(db, finding, "fixed", note="patched")
        assert finding.status == "fixed"

        # Re-observed with new evidence: reopened and re-derived as verified.
        updated, created = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Missing header",
            severity="low",
            category="headers",
            asset="http://example.com",
            proof_requirement="http_exchange",
            evidence=[(proof, "proof")],
            dedupe_key="k-fixed",
        )
        assert created is False and updated.id == finding.id
        assert updated.status == "verified"
        events = updated.events
        reobserved = [event for event in events if event.event == "reobserved"]
        assert reobserved and reobserved[-1].from_status == "fixed"
        assert "reopened" in reobserved[-1].note.lower()
        assert any(event.to_status == "verified" and event.event == "verified" for event in events)

        # false_positive and accepted_risk remain protected from automation.
        for triage in ("false_positive", "accepted_risk"):
            other, _ = create_or_update_finding(
                db,
                engagement_id=engagement.id,
                title=f"Protected {triage}",
                severity="low",
                category="headers",
                asset="http://example.com",
                proof_requirement="http_exchange",
                evidence=[(proof, "proof")],
                dedupe_key=f"k-{triage}",
            )
            set_finding_status(db, other, triage)
            again, _ = create_or_update_finding(
                db,
                engagement_id=engagement.id,
                title=f"Protected {triage}",
                severity="low",
                category="headers",
                asset="http://example.com",
                proof_requirement="http_exchange",
                evidence=[(supporting, "supporting")],
                dedupe_key=f"k-{triage}",
            )
            assert again.status == triage


def test_request_retest_service(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["curl", "httpx"])
        proof = store_evidence(
            db,
            evidence_dir=settings.evidence_dir,
            engagement_id=engagement.id,
            kind="http_exchange",
            title="Capture",
            content="HTTP/1.1 200 OK",
        )
        curl_finding, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Missing CSP header",
            severity="low",
            category="headers",
            asset="http://example.com",
            proof_requirement="http_exchange",
            source_tool="curl",
            evidence=[(proof, "proof")],
        )
        manual_finding, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Manual finding",
            severity="low",
            category="general",
            asset="http://example.com",
            source_tool="manual",
        )
        out_of_scope_finding, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Out of scope origin",
            severity="low",
            category="headers",
            asset="http://out.example/path",
            proof_requirement="http_exchange",
            source_tool="curl",
        )
        http_finding, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Route missing",
            severity="medium",
            category="exposure",
            asset="http://example.com/.env",
            proof_requirement="http_exchange",
            source_tool="nuclei",
        )
        from atrei.policy.engine import PolicyEngine

        run = request_retest(
            db, curl_finding, policy_engine=PolicyEngine(), actor="operator", max_tasks=5
        )
        assert run.tools == ["curl"] and run.targets == ["http://example.com"]
        assert run.created_by == "retest:operator"
        assert [task.tool for task in run.tasks] == ["curl"]
        assert [task.target for task in run.tasks] == ["http://example.com/"]
        refreshed = db.get(Finding, curl_finding.id)
        assert refreshed is not None
        retest_events = [event for event in refreshed.events if event.event == "retest_requested"]
        assert len(retest_events) == 1
        assert retest_events[0].details["run_id"] == run.id
        assert retest_events[0].details["tool"] == "curl"

        with pytest.raises(FindingConflict, match="no automatic retest adapter"):
            request_retest(db, manual_finding, policy_engine=PolicyEngine())
        # The finding's source tool must be available in the sandbox catalog and enabled.
        with pytest.raises(FindingValidationError, match="cannot retest automatically"):
            request_retest(db, http_finding, policy_engine=PolicyEngine())
        with pytest.raises(FindingConflict):
            engagement.status = "paused"
            db.commit()
            request_retest(db, out_of_scope_finding, policy_engine=PolicyEngine())


def test_retest_endpoint_api(
    authed_client: TestClient,
    app: Any,
    make_engagement: Callable[..., dict[str, Any]],
) -> None:
    from tests.test_runs_api import FakeRunManager

    engagement = make_engagement(allowed_tools=["curl", "httpx"], allow_active_checks=True)
    manager = FakeRunManager()
    manager._session_factory = app.state.session_factory
    app.state.runs = manager
    try:
        with app.state.session_factory() as session:
            finding = Finding(
                engagement_id=engagement["id"],
                title="Missing CSP header",
                severity="low",
                category="headers",
                asset="http://example.com",
                source_tool="curl",
                proof_requirement="http_exchange",
                dedupe_key="retest-key-1",
                status="verified",
                verified_at=utcnow(),
                verified_by="runtime",
            )
            manual = Finding(
                engagement_id=engagement["id"],
                title="Manual finding",
                severity="low",
                category="general",
                asset="http://example.com",
                source_tool="manual",
                proof_requirement="http_exchange",
                dedupe_key="retest-key-2",
                status="open",
            )
            session.add_all([finding, manual])
            session.commit()
            finding_id, manual_id = finding.id, manual.id

        response = authed_client.post(f"/api/v1/findings/{finding_id}/retest")
        assert response.status_code == 201, response.text
        run = response.json()
        assert run["status"] == "queued"
        assert run["tools"] == ["curl"] and run["targets"] == ["http://example.com"]
        assert run["created_by"] == "retest:operator"
        assert [task["tool"] for task in run["tasks"]] == ["curl"]
        assert manager.submitted == [run["id"]]
        with app.state.session_factory() as session:
            refreshed = session.get(Finding, finding_id)
            assert refreshed is not None
            assert any(event.event == "retest_requested" for event in refreshed.events)

        conflict = authed_client.post(f"/api/v1/findings/{manual_id}/retest")
        assert conflict.status_code == 409
        assert "no automatic retest adapter" in conflict.json()["detail"]
        assert authed_client.post("/api/v1/findings/missing/retest").status_code == 404

        manager.preflight_error = "Docker daemon is not reachable"
        unavailable = authed_client.post(f"/api/v1/findings/{finding_id}/retest")
        assert unavailable.status_code == 503
        manager.preflight_error = None

        forbidden = authed_client.post(
            f"/api/v1/findings/{finding_id}/retest", headers={CSRF_HEADER: "bad"}
        )
        assert forbidden.status_code == 403

        audit = authed_client.get("/api/v1/audit?limit=20").json()["items"]
        events = [entry for entry in audit if entry["event"] == "finding.retest_requested"]
        assert len(events) == 1
        assert events[0]["subject"] == finding_id
        assert events[0]["details"]["run_id"] == run["id"]
        assert authed_client.get("/api/v1/audit/verify").json()["valid"] is True
    finally:
        app.state.runs = app.state.runs
