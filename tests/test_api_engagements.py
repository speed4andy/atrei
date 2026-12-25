"""Engagement CRUD, policy API, audit API and dashboard tests."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select

from atrei.db.models import AuditLog
from atrei.policy.constants import DEFAULT_RULES, PROHIBITED_TAGS, PROHIBITED_TOOLS


def _iso(delta: timedelta) -> str:
    return (datetime.now(UTC) + delta).isoformat()


def _check(client: TestClient, action: dict[str, Any], **extra: Any) -> Any:
    return client.post("/api/v1/policy/check", json={"action": action, **extra})


# --------------------------------------------------------------------------- CRUD & validation


def test_create_get_list_engagement(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    created = make_engagement(
        activate=False,
        name="  Acme external  ",
        in_scope_domains=["Example.COM", "*.lab.test", "example.com"],
        allowed_ports=[443, 80, 443],
    )
    assert created["status"] == "draft"
    assert created["name"] == "Acme external"
    assert created["in_scope_domains"] == ["example.com", "*.lab.test"]
    assert created["allowed_ports"] == [80, 443]
    assert created["in_scope_ips"] == ["10.20.0.0/24"]
    assert created["valid_from"].endswith("Z")
    assert created["valid_until"].endswith("Z")
    assert created["created_at"].endswith("Z")

    listed = authed_client.get("/api/v1/engagements")
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["id"] == created["id"]

    assert authed_client.get("/api/v1/engagements?status=draft").json()["total"] == 1
    assert authed_client.get("/api/v1/engagements?status=active").json()["total"] == 0
    assert authed_client.get("/api/v1/engagements?status=bogus").status_code == 422

    fetched = authed_client.get(f"/api/v1/engagements/{created['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == created["id"]
    assert authed_client.get("/api/v1/engagements/does-not-exist").status_code == 404


def test_create_engagement_normalizes_idn_and_cidr(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    eng = make_engagement(
        activate=False,
        in_scope_domains=["Bücher.example"],
        in_scope_ips=["192.168.10.7"],
        allowed_ports=[],
    )
    assert eng["in_scope_domains"] == ["xn--bcher-kva.example"]
    assert eng["in_scope_ips"] == ["192.168.10.7/32"]
    assert eng["allowed_ports"] == []


def test_engagement_validation_errors(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    base: dict[str, Any] = {
        "name": "Validation",
        "authorization_ref": "AUTH-1",
        "authorized_by": "CISO",
        "valid_from": _iso(-timedelta(hours=1)),
        "valid_until": _iso(timedelta(days=1)),
        "in_scope_domains": ["example.com"],
    }

    def post(**overrides: Any) -> Any:
        return authed_client.post("/api/v1/engagements", json={**base, **overrides})

    # Missing / blank authorization record.
    payload = dict(base)
    payload.pop("authorization_ref")
    assert authed_client.post("/api/v1/engagements", json=payload).status_code == 422
    assert post(authorization_ref="   ").status_code == 422
    assert post(authorized_by="   ").status_code == 422
    assert post(name="   ").status_code == 422

    # Invalid windows.
    assert (
        post(valid_from=_iso(timedelta(days=2)), valid_until=_iso(timedelta(days=1))).status_code
        == 422
    )
    same_instant = _iso(timedelta(days=1))
    assert post(valid_from=same_instant, valid_until=same_instant).status_code == 422
    assert post(valid_until="not-a-date").status_code == 422

    # Invalid scope entries.
    for bad_domain in ["http://example.com", "example.com/path", "*", "a.*.example.com", "1.2.3.4"]:
        assert post(in_scope_domains=[bad_domain]).status_code == 422, bad_domain
    for bad_ip in [
        "not-an-ip",
        "10.0.0.0/33",
        "169.254.169.254",
        "169.254.0.0/16",
        "0.0.0.0/0",
        "fe80::/10",
        "::ffff:10.0.0.1",
    ]:
        assert post(in_scope_ips=[bad_ip]).status_code == 422, bad_ip
    assert post(allowed_ports=[0]).status_code == 422
    assert post(allowed_ports=[70000]).status_code == 422
    assert post(rate_limit_rps=0).status_code == 422
    assert post(rate_limit_rps=500).status_code == 422

    # Tool allowlist rejects prohibited and unknown tools.
    assert post(allowed_tools=["hydra"]).status_code == 422
    assert post(allowed_tools=["wget2"]).status_code == 422

    # Nothing was stored.
    assert authed_client.get("/api/v1/engagements").json()["total"] == 0


def test_activate_requires_scope_and_valid_window(authed_client: TestClient) -> None:
    base = {
        "name": "No scope",
        "authorization_ref": "AUTH-3",
        "authorized_by": "CISO",
        "valid_from": _iso(-timedelta(hours=1)),
        "valid_until": _iso(timedelta(days=1)),
    }
    created = authed_client.post("/api/v1/engagements", json=base)
    assert created.status_code == 201
    engagement_id = created.json()["id"]
    activation = authed_client.patch(
        f"/api/v1/engagements/{engagement_id}", json={"status": "active"}
    )
    assert activation.status_code == 409
    assert "in-scope" in activation.json()["detail"]
    assert authed_client.get(f"/api/v1/engagements/{engagement_id}").json()["status"] == "draft"

    # Expired authorization window cannot be activated even with scope.
    expired = authed_client.post(
        "/api/v1/engagements",
        json={
            **base,
            "name": "Expired",
            "in_scope_domains": ["example.com"],
            "valid_from": _iso(-timedelta(days=2)),
            "valid_until": _iso(-timedelta(days=1)),
        },
    ).json()
    response = authed_client.patch(
        f"/api/v1/engagements/{expired['id']}", json={"status": "active"}
    )
    assert response.status_code == 409
    assert "expired" in response.json()["detail"]

    # Adding scope and extending the window then activating works.
    fixed = authed_client.patch(
        f"/api/v1/engagements/{engagement_id}",
        json={
            "in_scope_domains": ["example.com"],
            "valid_until": _iso(timedelta(days=2)),
            "status": "active",
        },
    )
    assert fixed.status_code == 200
    assert fixed.json()["status"] == "active"


def test_status_transitions_and_delete_rules(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    draft = make_engagement(activate=False)
    url = f"/api/v1/engagements/{draft['id']}"

    # draft cannot jump straight to completed.
    bad = authed_client.patch(url, json={"status": "completed"})
    assert bad.status_code == 409
    assert authed_client.patch(url, json={"status": "bogus"}).status_code == 409
    assert authed_client.patch(url, json={}).status_code == 422
    assert authed_client.patch(url, json={"name": None}).status_code == 422

    assert authed_client.patch(url, json={"status": "active"}).status_code == 200
    # Active engagements cannot be deleted.
    assert authed_client.delete(url).status_code == 409
    assert authed_client.patch(url, json={"status": "paused"}).status_code == 200
    assert authed_client.patch(url, json={"status": "active"}).status_code == 200
    assert authed_client.patch(url, json={"status": "completed"}).status_code == 200
    assert authed_client.patch(url, json={"status": "archived"}).status_code == 200
    # Archived engagements are read-only.
    readonly = authed_client.patch(url, json={"name": "changed"})
    assert readonly.status_code == 409
    assert readonly.json()["detail"] == "Archived engagements are read-only"
    assert authed_client.delete(url).status_code == 204
    assert authed_client.get(url).status_code == 404


def test_delete_draft_engagement(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    draft = make_engagement(activate=False, name="To delete")
    response = authed_client.delete(f"/api/v1/engagements/{draft['id']}")
    assert response.status_code == 204
    assert authed_client.get(f"/api/v1/engagements/{draft['id']}").status_code == 404
    assert authed_client.delete(f"/api/v1/engagements/{draft['id']}").status_code == 404


def test_update_engagement_normalizes_fields(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    eng = make_engagement()
    updated = authed_client.patch(
        f"/api/v1/engagements/{eng['id']}",
        json={
            "in_scope_domains": ["Example.ORG"],
            "in_scope_ips": ["192.168.1.50"],
            "allowed_ports": [8080, 443],
            "allowed_tools": ["CURL", "nuclei", "curl"],
            "allow_active_checks": False,
            "client": "  New Client  ",
        },
    )
    assert updated.status_code == 200
    body = updated.json()
    assert body["in_scope_domains"] == ["example.org"]
    assert body["in_scope_ips"] == ["192.168.1.50/32"]
    assert body["allowed_ports"] == [443, 8080]
    assert body["allowed_tools"] == ["curl", "nuclei"]
    assert body["allow_active_checks"] is False
    assert body["client"] == "New Client"
    # Invalid update leaves stored data untouched.
    bad = authed_client.patch(
        f"/api/v1/engagements/{eng['id']}", json={"in_scope_ips": ["169.254.169.254"]}
    )
    assert bad.status_code == 422
    assert authed_client.get(f"/api/v1/engagements/{eng['id']}").json()["in_scope_ips"] == [
        "192.168.1.50/32"
    ]


# --------------------------------------------------------------------------- policy API


def test_policy_rules_catalog(authed_client: TestClient) -> None:
    response = authed_client.get("/api/v1/policy/rules")
    assert response.status_code == 200
    body = response.json()
    rule_ids = [rule["id"] for rule in body["rules"]]
    assert rule_ids == [rule["id"] for rule in DEFAULT_RULES]
    assert set(body["prohibited_tags"]) == set(PROHIBITED_TAGS)
    assert set(body["prohibited_tools"]) == set(PROHIBITED_TOOLS)
    assert "ask" in {rule["verdict"] for rule in body["rules"]}
    assert "deny" in {rule["verdict"] for rule in body["rules"]}


def test_policy_check_with_engagement(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    eng = make_engagement(allow_active_checks=True)
    eid = eng["id"]

    in_scope = _check(
        authed_client,
        {"tool": "curl", "action_class": "read_only_probe", "target": "https://example.com/"},
        engagement_id=eid,
    )
    assert in_scope.status_code == 200
    assert in_scope.json()["verdict"] == "allow"
    assert in_scope.json()["rule_id"] == "action.read_only"

    out_of_scope = _check(
        authed_client,
        {"tool": "curl", "action_class": "read_only_probe", "target": "https://evil.test/"},
        engagement_id=eid,
    )
    assert out_of_scope.json()["verdict"] == "deny"
    assert out_of_scope.json()["rule_id"] == "scope.out_of_scope"

    active = _check(
        authed_client,
        {"tool": "nuclei", "action_class": "active_check", "target": "https://example.com/"},
        engagement_id=eid,
    )
    assert active.json()["verdict"] == "allow"

    post = _check(
        authed_client,
        {
            "tool": "curl",
            "action_class": "read_only_probe",
            "method": "POST",
            "target": "https://example.com/api",
        },
        engagement_id=eid,
    )
    assert post.json()["verdict"] == "ask"
    assert post.json()["requires_approval"] is True
    assert post.json()["action_class"] == "state_changing"

    forbidden = _check(
        authed_client,
        {
            "tool": "curl",
            "action_class": "read_only_probe",
            "target": "https://example.com/",
            "risk_tags": ["Persistence"],
        },
        engagement_id=eid,
    )
    assert forbidden.json()["verdict"] == "deny"
    assert forbidden.json()["rule_id"] == "safety.prohibited_tag"

    # Disabling active checks turns active scans into approval requests.
    assert (
        authed_client.patch(
            f"/api/v1/engagements/{eid}", json={"allow_active_checks": False}
        ).status_code
        == 200
    )
    ask_active = _check(
        authed_client,
        {"tool": "nuclei", "action_class": "active_check", "target": "https://example.com/"},
        engagement_id=eid,
    )
    assert ask_active.json()["verdict"] == "ask"
    assert ask_active.json()["rule_id"] == "action.active_check_approval"

    # Pausing the engagement denies everything.
    assert (
        authed_client.patch(f"/api/v1/engagements/{eid}", json={"status": "paused"}).status_code
        == 200
    )
    paused = _check(
        authed_client,
        {"tool": "curl", "action_class": "read_only_probe", "target": "https://example.com/"},
        engagement_id=eid,
    )
    assert paused.json()["verdict"] == "deny"
    assert paused.json()["rule_id"] == "engagement.not_active"


def test_policy_check_uses_engagement_authorization_window(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    eng = make_engagement()
    action = {"tool": "curl", "action_class": "read_only_probe", "target": "https://example.com/"}
    before = _check(
        authed_client,
        action,
        engagement_id=eng["id"],
        now=(datetime.now(UTC) - timedelta(days=30)).isoformat(),
    )
    assert before.json()["verdict"] == "deny"
    assert before.json()["rule_id"] == "engagement.not_yet_valid"
    after = _check(
        authed_client,
        action,
        engagement_id=eng["id"],
        now=(datetime.now(UTC) + timedelta(days=30)).isoformat(),
    )
    assert after.json()["verdict"] == "deny"
    assert after.json()["rule_id"] == "engagement.expired"


def test_policy_check_without_engagement_uses_explicit_context(authed_client: TestClient) -> None:
    action = {"tool": "curl", "action_class": "read_only_probe", "target": "https://example.com/"}
    no_scope = _check(authed_client, action)
    assert no_scope.status_code == 200
    assert no_scope.json()["verdict"] == "deny"

    allowed = _check(
        authed_client,
        action,
        scope={"domains": ["example.com"], "ports": [443], "allow_active_checks": True},
    )
    assert allowed.json()["verdict"] == "allow"

    metadata = _check(
        authed_client,
        {
            "tool": "curl",
            "action_class": "read_only_probe",
            "target": "http://169.254.169.254/latest/meta-data/",
        },
        scope={"ips": ["169.254.0.0/16", "169.254.169.0/24"]},
    )
    assert metadata.json()["verdict"] == "deny"
    assert metadata.json()["rule_id"] == "scope.out_of_scope"

    bad_scope = _check(
        authed_client,
        action,
        scope={"domains": ["http://example.com"], "allow_active_checks": True},
    )
    assert bad_scope.status_code == 422
    assert "Invalid scope" in bad_scope.json()["detail"]

    unknown_engagement = _check(authed_client, action, engagement_id="missing")
    assert unknown_engagement.status_code == 404

    bad_action = _check(authed_client, {"tool": "curl", "action_class": "nonsense"})
    assert bad_action.status_code == 422


def test_policy_check_is_audited(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    eng = make_engagement()
    _check(
        authed_client,
        {"tool": "curl", "action_class": "read_only_probe", "target": "https://example.com/"},
        engagement_id=eng["id"],
    )
    entries = authed_client.get("/api/v1/audit?limit=3").json()["items"]
    latest = entries[0]
    assert latest["event"] == "policy.checked"
    assert latest["details"]["verdict"] == "allow"
    assert latest["details"]["tool"] == "curl"
    assert latest["details"]["rule_id"] == "action.read_only"
    assert latest["ts"].endswith("Z")


# --------------------------------------------------------------------------- audit & dashboard


def test_audit_list_verify_and_tamper_detection(
    authed_client: TestClient, app: Any, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    make_engagement()
    listed = authed_client.get("/api/v1/audit?limit=2")
    assert listed.status_code == 200
    body = listed.json()
    assert body["total"] >= 3
    assert len(body["items"]) == 2
    assert body["items"][0]["event"] == "engagement.status_changed"
    assert body["items"][1]["event"] == "engagement.created"
    # Entries are linked: the newer entry's prev_hash equals the older entry's entry_hash.
    assert body["items"][0]["prev_hash"] == body["items"][1]["entry_hash"]

    verify = authed_client.get("/api/v1/audit/verify").json()
    assert verify == {
        "valid": True,
        "entries": body["total"],
        "first_invalid_id": None,
        "message": "audit chain is intact",
    }

    # Tamper with an existing entry directly in the database.
    with app.state.session_factory() as session:
        entry = session.scalars(select(AuditLog).order_by(AuditLog.id.asc()).limit(1)).one()
        target_id = entry.id
        entry.details = {"tampered": True}
        session.commit()

    broken = authed_client.get("/api/v1/audit/verify").json()
    assert broken["valid"] is False
    assert broken["first_invalid_id"] == target_id
    assert "entry_hash" in broken["message"]


def test_dashboard_summary(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    make_engagement(activate=False, name="Draft")
    make_engagement(activate=True, name="Active")
    response = authed_client.get("/api/v1/dashboard/summary")
    assert response.status_code == 200
    summary = response.json()
    assert summary["engagements_total"] == 2
    assert summary["engagements_by_status"] == {"draft": 1, "active": 1}
    assert summary["audit_entries"] >= 3
    assert summary["audit_chain_valid"] is True
    assert summary["policy_rules"] == len(DEFAULT_RULES)
    assert summary["version"] == "1.0.0"
