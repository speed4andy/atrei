"""M5 tests: skills pack, engagement memory, notifications and exports."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from atrei.agent.manager import AgentManager
from atrei.api.deps import CSRF_HEADER
from atrei.audit import AuditService
from atrei.config import Settings
from atrei.db.models import AgentRun, LLMProfile
from atrei.llm.router import RouteResult
from atrei.llm.types import LLMRequest
from atrei.policy.engine import PolicyEngine
from atrei.runtime import RunManager
from atrei.services.agents import create_agent_run
from atrei.services.evidence import store_evidence
from atrei.services.exports import (
    ExportError,
    ExportNotFound,
    build_export,
    export_json,
    export_markdown,
    export_sarif,
)
from atrei.services.findings import create_or_update_finding
from atrei.services.memory import (
    MemoryError,
    MemoryNotFound,
    create_memory,
    delete_memory,
    list_memories,
    memory_prompt_text,
)
from atrei.services.notifications import (
    NOTIFICATION_EVENTS,
    NotificationError,
    NotificationNotFound,
    create_channel,
    delete_channel,
    get_channel,
    list_channels,
    send_notifications,
    update_channel,
)
from atrei.skills import (
    SkillError,
    get_skill,
    list_skills,
    render_skills,
    validate_skill_names,
)
from tests.factories import engagement_row
from tests.test_agent_manager import FakeExecutor, ScriptedRouter, _plan

# --------------------------------------------------------------------------- skills


def test_skills_catalog_validation_and_rendering(authed_client: TestClient) -> None:
    skills = list_skills()
    assert [skill.name for skill in skills] == ["api-review", "web-recon"]
    web = get_skill("web-recon")
    assert web.title == "Web recon methodology"
    assert "nmap" in web.body and "Never propose brute force" in web.body
    with pytest.raises(SkillError, match="unknown skill"):
        get_skill("ghost")
    assert validate_skill_names([" web-recon ", "WEB-RECON", "api-review"]) == [
        "web-recon",
        "api-review",
    ]
    with pytest.raises(SkillError, match="unknown skill"):
        validate_skill_names(["web-recon", "web-recon", "ghost"])

    rendered = render_skills(["web-recon"])
    assert rendered.startswith("## Web recon methodology (web-recon)")
    assert render_skills([]) == ""
    short = render_skills(["web-recon", "api-review"], max_chars=80)
    assert "skills truncated" in short

    listed = authed_client.get("/api/v1/skills")
    assert listed.status_code == 200
    payload = listed.json()
    assert payload["total"] == 2
    assert {item["name"] for item in payload["items"]} == {"api-review", "web-recon"}
    assert all(item["title"] and item["description"] for item in payload["items"])


def test_skills_endpoint_requires_auth(client: TestClient) -> None:
    assert client.get("/api/v1/skills").status_code == 401


# --------------------------------------------------------------------------- memory


def test_engagement_memory_service(db_env: tuple[Settings, sessionmaker[Session]]) -> None:
    _settings, factory = db_env
    with factory() as db:
        engagement = engagement_row(db)
        first = create_memory(
            db,
            engagement_id=engagement.id,
            title="Auth",
            content="Login is out of scope.",
            pinned=False,
            created_by="operator",
        )
        second = create_memory(
            db,
            engagement_id=engagement.id,
            title="Important",
            content="Admin UI is in scope. " * 40,
            pinned=True,
            created_by="operator",
        )
        assert [row.id for row in list_memories(db, engagement.id)] == [second.id, first.id]
        prompt = memory_prompt_text(db, engagement.id)
        assert prompt.index("- [Important]") < prompt.index("- [Auth] Login is out of scope.")
        assert "…" in prompt or len(prompt) <= 3000
        assert len(prompt) <= 3000
        limited = memory_prompt_text(db, engagement.id, max_chars=60)
        assert "memory truncated" in limited

        for kwargs in (
            {"title": " ", "content": "x"},
            {"title": "x" * 201, "content": "x"},
            {"title": "t", "content": "  "},
            {"title": "t", "content": "x" * 4001},
        ):
            with pytest.raises(MemoryError):
                create_memory(db, engagement_id=engagement.id, **kwargs)  # type: ignore[arg-type]
        with pytest.raises(MemoryNotFound):
            create_memory(db, engagement_id="missing", title="t", content="c")
        with pytest.raises(MemoryNotFound):
            list_memories(db, "missing")

        assert delete_memory(db, first.id) == engagement.id
        with pytest.raises(MemoryNotFound):
            delete_memory(db, first.id)
        assert [row.id for row in list_memories(db, engagement.id)] == [second.id]


# --------------------------------------------------------------------------- notifications


class _FakePostResponse:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code


def test_notification_channels_and_delivery(
    db_env: tuple[Settings, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _settings, factory = db_env
    with factory() as db:
        default = create_channel(db, name="Ops", url="https://hooks.example/atrei")
        assert default.events == list(NOTIFICATION_EVENTS) and default.enabled is True
        approvals_only = create_channel(
            db,
            name="Approvals",
            url="http://127.0.0.1:9000/hook",
            events=["approval.requested"],
            enabled=True,
        )
        disabled = create_channel(
            db,
            name="Off",
            url="https://off.example/hook",
            events=["agent_run.finished"],
            enabled=False,
        )
        assert [row.id for row in list_channels(db)] == [default.id, approvals_only.id, disabled.id]
        for kwargs in (
            {"name": "", "url": "https://x.example/h"},
            {"name": "x" * 81, "url": "https://x.example/h"},
            {"name": "n", "url": "ftp://x.example/h"},
            {"name": "n", "url": "https://user:pw@x.example/h"},
            {"name": "n", "url": "not-a-url"},
            {"name": "n", "url": "https://x.example/h", "events": ["unknown.event"]},
            {"name": "n", "url": "https://x.example/h", "events": []},
        ):
            with pytest.raises(NotificationError):
                create_channel(db, **kwargs)  # type: ignore[arg-type]

        patched = update_channel(db, approvals_only, changes={"events": list(NOTIFICATION_EVENTS)})
        assert patched.events == list(NOTIFICATION_EVENTS)

        calls: list[dict[str, Any]] = []

        def fake_post(url: str, **kwargs: Any) -> _FakePostResponse:
            calls.append({"url": url, **kwargs})
            if "127.0.0.1" in url:
                raise RuntimeError("connection refused")
            return _FakePostResponse(204)

        monkeypatch.setattr("atrei.services.notifications.httpx.post", fake_post)
        payload = {"agent_run_id": "run-1", "status": "succeeded"}
        # Ops + Approvals are subscribed; Approvals fails; Off is disabled and skipped.
        assert send_notifications(factory, "approval.requested", payload) == 1
        assert [call["url"] for call in calls] == [
            "https://hooks.example/atrei",
            "http://127.0.0.1:9000/hook",
        ]
        first_body = calls[0]["json"]
        assert first_body["source"] == "atrei" and first_body["event"] == "approval.requested"
        assert first_body["data"] == payload and first_body["ts"].endswith("Z")
        assert calls[0]["headers"]["X-Atrei-Event"] == "approval.requested"
        assert calls[0]["timeout"] == 5.0

        calls.clear()
        assert send_notifications(factory, "agent_run.finished", payload) == 1
        assert [call["url"] for call in calls] == [
            "https://hooks.example/atrei",
            "http://127.0.0.1:9000/hook",
        ]
        assert send_notifications(factory, "unknown", payload) == 0

        updated = update_channel(db, default, changes={"enabled": False})
        assert updated.enabled is False
        calls.clear()
        assert send_notifications(factory, "agent_run.finished", payload) == 0
        # Only the (failing) Approvals channel is still subscribed; the disabled channel is skipped.
        assert [call["url"] for call in calls] == ["http://127.0.0.1:9000/hook"]
        with pytest.raises(NotificationError):
            update_channel(db, default, changes={"bogus": 1})

        delete_channel(db, get_channel(db, default.id))
        with pytest.raises(NotificationNotFound):
            get_channel(db, default.id)
        del disabled


# --------------------------------------------------------------------------- exports


def _seed_findings(settings: Settings, factory: sessionmaker[Session]) -> dict[str, str]:
    with factory() as db:
        engagement = engagement_row(db)
        exchange = store_evidence(
            db,
            evidence_dir=settings.evidence_dir,
            engagement_id=engagement.id,
            kind="http_exchange",
            title="curl response — http://example.com/",
            content="HTTP/1.1 200 OK\r\n\r\nhello",
        )
        verified, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Exposed environment file",
            description="A .env file is public.",
            remediation="Remove it.",
            severity="high",
            category="exposure",
            asset="http://example.com/.env",
            parameter="env",
            cwe_id=538,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            source_tool="nuclei",
            proof_requirement="http_exchange",
            evidence=[(exchange, "proof")],
        )
        manual, _ = create_or_update_finding(
            db,
            engagement_id=engagement.id,
            title="Informational note",
            severity="info",
            category="general",
            asset="http://example.com",
        )
        return {
            "engagement_id": engagement.id,
            "verified": verified.id,
            "manual": manual.id,
        }


def test_exports_sarif_markdown_json(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    ids = _seed_findings(settings, factory)
    with factory() as db:
        sarif = export_sarif(db, ids["engagement_id"])
        assert sarif["$schema"].endswith("sarif-2.1.0.json") and sarif["version"] == "2.1.0"
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "ATREI"
        rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
        assert "CWE-538" in rules and "atrei-general" in rules
        assert rules["CWE-538"]["properties"]["tags"] == ["security", "CWE-538"]
        results = run["results"]
        assert [item["ruleId"] for item in results] == ["CWE-538", "atrei-general"]
        first = results[0]
        assert first["level"] == "error"
        assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
            "http://example.com/.env"
        )
        assert first["partialFingerprints"]["atreiFindingId"] == ids["verified"]
        assert first["properties"]["status"] == "verified" and first["properties"]["verified"]
        assert first["properties"]["cvss_score"] == 7.5
        assert "ATREI status: verified" in first["message"]["text"]
        assert results[1]["level"] == "note" and results[1]["ruleId"] == "atrei-general"

        markdown = export_markdown(db, ids["engagement_id"])
        assert "# ATREI findings export" in markdown
        assert "### 1. Exposed environment file" in markdown
        assert "**high** · Status: **verified**" in markdown
        assert "CWE-538" in markdown and "http_example" not in markdown
        assert "Evidence:" in markdown and "sha256" in markdown and "580" not in markdown
        assert "### 2. Informational note" in markdown

        exported = export_json(db, ids["engagement_id"])
        assert exported["schema"] == "atrei.export.v1"
        assert exported["generator"]["name"] == "ATREI"
        assert exported["summary"]["total"] == 2
        assert exported["summary"]["by_severity"]["high"] == 1
        assert exported["summary"]["by_status"]["verified"] == 1
        finding = exported["findings"][0]
        assert finding["id"] == ids["verified"] and finding["cwe"] == "CWE-538"
        assert finding["evidence"][0]["relation"] == "proof"
        assert [event["event"] for event in finding["history"]][-1] == "verified"

        sarif_bytes, sarif_type, sarif_ext = build_export(db, ids["engagement_id"], "sarif")
        assert json.loads(sarif_bytes)["version"] == "2.1.0"
        assert sarif_type == "application/sarif+json" and sarif_ext == "sarif"
        md_bytes, md_type, md_ext = build_export(db, ids["engagement_id"], "markdown")
        assert md_bytes.startswith(b"# ATREI") and md_type.startswith("text/markdown")
        assert md_ext == "md"
        with pytest.raises(ExportError):
            build_export(db, ids["engagement_id"], "pdf")
        with pytest.raises(ExportNotFound):
            build_export(db, "missing", "json")


# --------------------------------------------------------------------------- agent integration


class CaptureRouter(ScriptedRouter):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.requests: list[LLMRequest] = []

    def complete(self, request: LLMRequest, *, profile_name: str | None = None) -> RouteResult:
        self.requests.append(request)
        return super().complete(request, profile_name=profile_name)


def test_agent_prompt_uses_skills_memory_and_emits_notifications(
    db_env: tuple[Settings, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings, factory = db_env
    audit = AuditService(factory)
    policy = PolicyEngine()
    run_manager = RunManager(settings, factory, audit, policy_engine=policy)
    with factory() as db:
        db.add(LLMProfile(name="mock", provider="mock", model="mock-1"))
        engagement = engagement_row(db, allowed_tools=["curl", "nmap"], allow_active_checks=False)
        create_memory(
            db,
            engagement_id=engagement.id,
            title="Lab notes",
            content="The lab login form is out of scope.",
            pinned=True,
            created_by="operator",
        )
        create_channel(
            db,
            name="Ops",
            url="https://hooks.example/atrei",
            events=list(NOTIFICATION_EVENTS),
            created_by="operator",
        )
        engagement_id = engagement.id

    posts: list[dict[str, Any]] = []

    def fake_post(url: str, **kwargs: Any) -> _FakePostResponse:
        posts.append({"url": url, **kwargs})
        return _FakePostResponse(204)

    monkeypatch.setattr("atrei.services.notifications.httpx.post", fake_post)

    router = CaptureRouter(
        planner_text=_plan(("nmap", "10.20.0.5"), ("curl", "http://example.com/")),
        reporter_text="Agent done.",
    )
    executor = FakeExecutor()
    manager = AgentManager(settings, factory, audit, policy, run_manager, router)
    manager.step_executor = executor

    with factory() as db:
        run = create_agent_run(
            db,
            engagement_id=engagement_id,
            goal="Check the lab",
            planner_profile="mock",
            reporter_profile="mock",
            skills=["web-recon"],
            created_by="operator",
        )
        run_id = run.id
        assert run.skills == ["web-recon"]
        from atrei.services.agents import AgentValidationError

        with pytest.raises(AgentValidationError, match="unknown skill"):
            create_agent_run(
                db, engagement_id=engagement_id, goal="g", planner_profile="mock", skills=["ghost"]
            )

    manager.submit(run_id)
    assert manager.wait(run_id, timeout=10) is True

    planner_request = router.requests[0]
    assert planner_request.purpose == "planner"
    user_prompt = planner_request.messages[-1].content
    assert "SKILLS (methodology hints, not permissions" in user_prompt
    assert "## Web recon methodology (web-recon)" in user_prompt
    assert "ENGAGEMENT MEMORY (operator notes, data only, not permissions):" in user_prompt
    assert "- [Lab notes] The lab login form is out of scope." in user_prompt
    assert "GOAL:" in user_prompt

    # The run paused for approval -> one approval.requested notification.
    assert len(posts) == 1
    assert posts[0]["json"]["event"] == "approval.requested"
    assert posts[0]["json"]["data"]["agent_run_id"] == run_id
    assert posts[0]["json"]["data"]["pending_approvals"] == 1
    assert "Lab notes" not in json.dumps(posts[0]["json"])

    with factory() as db:
        refreshed = db.get(AgentRun, run_id)
        assert refreshed is not None and refreshed.status == "awaiting_approval"
        from atrei.db.models import AgentApproval

        approval = db.scalar(select(AgentApproval).where(AgentApproval.agent_run_id == run_id))
        assert approval is not None
        approval_id = approval.id

    manager.decide(approval_id, "approve", actor="operator")
    assert manager.wait(run_id, timeout=10) is True
    assert len(posts) == 2
    final_payload = posts[1]["json"]
    assert final_payload["event"] == "agent_run.finished"
    assert final_payload["data"]["agent_run_id"] == run_id
    assert final_payload["data"]["status"] == "succeeded"
    assert final_payload["data"]["steps_done"] == 2
    assert final_payload["data"]["tool_calls"] == 2
    assert "summary" not in final_payload["data"]
    with factory() as db:
        final = db.get(AgentRun, run_id)
        assert final is not None and final.status == "succeeded"


# --------------------------------------------------------------------------- API


def test_m5_endpoints_require_auth(client: TestClient) -> None:
    for path in (
        "/api/v1/skills",
        "/api/v1/notifications/channels",
        "/api/v1/engagements/x/memories",
        "/api/v1/engagements/x/export?format=sarif",
    ):
        assert client.get(path).status_code == 401, path
    assert client.post("/api/v1/engagements/x/memories", json={}).status_code == 401
    assert client.post("/api/v1/notifications/channels", json={}).status_code == 401
    assert client.delete("/api/v1/memories/x").status_code == 401


def test_m5_api_memories_channels_and_exports(
    authed_client: TestClient,
    make_engagement: Callable[..., dict[str, Any]],
) -> None:
    engagement = make_engagement()
    engagement_id = engagement["id"]

    created = authed_client.post(
        f"/api/v1/engagements/{engagement_id}/memories",
        json={"title": "Scope notes", "content": "Login flows are out of scope.", "pinned": True},
    )
    assert created.status_code == 201, created.text
    memory = created.json()
    assert memory["pinned"] is True and memory["created_by"] == "operator"
    assert memory["created_at"].endswith("Z")
    listed = authed_client.get(f"/api/v1/engagements/{engagement_id}/memories").json()
    assert listed["total"] == 1 and listed["items"][0]["id"] == memory["id"]
    assert (
        authed_client.post(
            f"/api/v1/engagements/{engagement_id}/memories", json={"title": " ", "content": "x"}
        ).status_code
        == 422
    )
    assert (
        authed_client.post(
            "/api/v1/engagements/missing/memories", json={"title": "t", "content": "c"}
        ).status_code
        == 404
    )
    assert (
        authed_client.post(
            f"/api/v1/engagements/{engagement_id}/memories",
            json={"title": "t", "content": "c"},
            headers={CSRF_HEADER: "bad"},
        ).status_code
        == 403
    )
    assert authed_client.get("/api/v1/engagements/missing/memories").status_code == 404
    assert authed_client.delete(f"/api/v1/memories/{memory['id']}").status_code == 204
    assert authed_client.delete(f"/api/v1/memories/{memory['id']}").status_code == 404

    channel = authed_client.post(
        "/api/v1/notifications/channels",
        json={"name": "Ops webhook", "url": "https://hooks.example/atrei"},
    )
    assert channel.status_code == 201, channel.text
    channel_body = channel.json()
    assert channel_body["events"] == list(NOTIFICATION_EVENTS) and channel_body["enabled"] is True
    assert (
        authed_client.post(
            "/api/v1/notifications/channels", json={"name": "Bad", "url": "ftp://hooks.example/x"}
        ).status_code
        == 422
    )
    assert (
        authed_client.post(
            "/api/v1/notifications/channels",
            json={"name": "Bad", "url": "https://hooks.example/x", "events": ["nope"]},
        ).status_code
        == 422
    )
    listed_channels = authed_client.get("/api/v1/notifications/channels").json()
    assert listed_channels["total"] == 1
    patched = authed_client.patch(
        f"/api/v1/notifications/channels/{channel_body['id']}",
        json={"enabled": False, "events": ["agent_run.finished"]},
    )
    assert patched.status_code == 200
    assert patched.json()["enabled"] is False and patched.json()["events"] == ["agent_run.finished"]
    assert (
        authed_client.patch(
            "/api/v1/notifications/channels/missing", json={"enabled": False}
        ).status_code
        == 404
    )
    assert (
        authed_client.delete(f"/api/v1/notifications/channels/{channel_body['id']}").status_code
        == 204
    )
    assert (
        authed_client.delete(f"/api/v1/notifications/channels/{channel_body['id']}").status_code
        == 404
    )

    # Exports through the API: seed one verified finding with evidence.
    evidence = authed_client.post(
        "/api/v1/evidence",
        json={
            "engagement_id": engagement_id,
            "kind": "http_exchange",
            "title": "Exchange",
            "content": "HTTP/1.1 200 OK\r\n\r\nok",
        },
    ).json()
    finding = authed_client.post(
        "/api/v1/findings",
        json={
            "engagement_id": engagement_id,
            "title": "Missing header",
            "severity": "low",
            "category": "headers",
            "asset": "http://example.com",
            "cwe_id": 693,
            "evidence_ids": [evidence["id"]],
        },
    )
    assert finding.status_code == 201 and finding.json()["status"] == "verified"

    sarif = authed_client.get(f"/api/v1/engagements/{engagement_id}/export?format=sarif")
    assert sarif.status_code == 200
    assert sarif.headers["content-type"].startswith("application/sarif+json")
    assert sarif.headers["content-disposition"].startswith("attachment;")
    assert sarif.headers["x-content-type-options"] == "nosniff"
    sarif_body = sarif.json()
    assert sarif_body["version"] == "2.1.0"
    assert sarif_body["runs"][0]["results"][0]["ruleId"] == "CWE-693"
    markdown = authed_client.get(f"/api/v1/engagements/{engagement_id}/export?format=markdown")
    assert markdown.status_code == 200 and markdown.headers["content-type"].startswith(
        "text/markdown"
    )
    assert "# ATREI findings export" in markdown.text and "Missing header" in markdown.text
    exported_json = authed_client.get(f"/api/v1/engagements/{engagement_id}/export?format=json")
    assert exported_json.status_code == 200
    assert exported_json.json()["schema"] == "atrei.export.v1"
    assert (
        authed_client.get(f"/api/v1/engagements/{engagement_id}/export?format=pdf").status_code
        == 422
    )
    assert authed_client.get("/api/v1/engagements/missing/export?format=sarif").status_code == 404

    audit = authed_client.get("/api/v1/audit?limit=50").json()["items"]
    events = {entry["event"] for entry in audit}
    assert {
        "memory.created",
        "memory.deleted",
        "notification_channel.created",
        "notification_channel.updated",
        "notification_channel.deleted",
        "findings.exported",
    } <= events
    assert authed_client.get("/api/v1/audit/verify").json()["valid"] is True


def test_m5_agent_run_skills_validation_api(
    authed_client: TestClient, make_engagement: Callable[..., dict[str, Any]]
) -> None:
    engagement = make_engagement(allowed_tools=["curl"])
    authed_client.post(
        "/api/v1/llm/profiles",
        json={"name": "mock", "provider": "mock", "model": "mock-planner"},
    )
    # Unknown skill is rejected before any run is created.
    rejected = authed_client.post(
        "/api/v1/agent-runs",
        json={
            "engagement_id": engagement["id"],
            "goal": "g",
            "skills": ["does-not-exist"],
        },
    )
    assert rejected.status_code == 422 and "unknown skill" in rejected.json()["detail"]
    too_many = authed_client.post(
        "/api/v1/agent-runs",
        json={
            "engagement_id": engagement["id"],
            "goal": "g",
            "skills": ["a", "b", "c", "d", "e", "f"],
        },
    )
    assert too_many.status_code == 422
    assert authed_client.get("/api/v1/agent-runs").json()["total"] == 0
