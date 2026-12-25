"""API tests for LLM profiles, agent runs and the approval queue."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from fastapi.testclient import TestClient

from atrei.api.deps import CSRF_HEADER
from tests.test_agent_manager import FakeExecutor, ScriptedRouter


def _plan(*steps: tuple[str, str]) -> str:
    return json.dumps(
        {
            "summary": "API test plan",
            "steps": [
                {"tool": tool, "target": target, "rationale": f"because {tool}"}
                for tool, target in steps
            ],
        }
    )


def _create_profile(client: TestClient, **overrides: Any) -> Any:
    payload: dict[str, Any] = {
        "name": "mock",
        "provider": "mock",
        "model": "mock-planner",
        "priority": 10,
    }
    payload.update(overrides)
    return client.post("/api/v1/llm/profiles", json=payload)


def _wait_agent(client: TestClient, run_id: str, statuses: set[str], timeout: float = 10.0) -> Any:
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/agent-runs/{run_id}")
        assert response.status_code == 200, response.text
        last = response.json()
        if last["status"] in statuses:
            return last
        time.sleep(0.05)
    raise AssertionError(f"agent run {run_id} did not reach {statuses} in time: {last}")


# --------------------------------------------------------------------------- auth & CSRF


def test_m3_endpoints_require_authentication(client: TestClient) -> None:
    for path in (
        "/api/v1/llm/profiles",
        "/api/v1/agent-runs",
        "/api/v1/agent-runs/missing",
        "/api/v1/approvals",
        "/api/v1/approvals/missing",
    ):
        assert client.get(path).status_code == 401, path
    assert client.post("/api/v1/llm/profiles", json={}).status_code == 401
    assert client.post("/api/v1/agent-runs", json={}).status_code == 401
    assert client.post("/api/v1/approvals/x/decision", json={}).status_code == 401


def test_m3_writes_require_csrf_header(authed_client: TestClient) -> None:
    bad = {CSRF_HEADER: "invalid-token"}
    assert (
        authed_client.post(
            "/api/v1/llm/profiles",
            json={"name": "mock", "provider": "mock", "model": "m"},
            headers=bad,
        ).status_code
        == 403
    )
    assert (
        authed_client.post(
            "/api/v1/agent-runs", json={"engagement_id": "x", "goal": "g"}, headers=bad
        ).status_code
        == 403
    )
    assert (
        authed_client.post(
            "/api/v1/approvals/x/decision", json={"decision": "approve"}, headers=bad
        ).status_code
        == 403
    )
    assert authed_client.get("/api/v1/llm/profiles").json()["total"] == 0


# --------------------------------------------------------------------------- LLM profiles API


def test_llm_profile_crud_hides_and_encrypts_keys(authed_client: TestClient) -> None:
    assert authed_client.get("/api/v1/llm/profiles").json() == {"items": [], "total": 0}

    created = _create_profile(authed_client)
    assert created.status_code == 201, created.text
    mock = created.json()
    assert mock["name"] == "mock" and mock["provider"] == "mock"
    assert mock["has_api_key"] is False and mock["api_key_hint"] is None
    assert "api_key" not in mock and "api_key_encrypted" not in mock
    assert mock["priority"] == 10 and mock["enabled"] is True
    assert mock["created_at"].endswith("Z")

    missing_key = _create_profile(authed_client, name="openai", provider="openai", model="gpt-test")
    assert missing_key.status_code == 422
    assert "requires an API key" in missing_key.json()["detail"]

    secret = "sk-super-secret-1234"
    with_key = _create_profile(
        authed_client,
        name="openai",
        provider="openai",
        model="gpt-test",
        api_key=secret,
        input_cost_per_1k=0.5,
        output_cost_per_1k=1.5,
        priority=5,
    )
    assert with_key.status_code == 201, with_key.text
    keyed = with_key.json()
    assert keyed["has_api_key"] is True and keyed["api_key_hint"] == "…1234"
    assert secret not in json.dumps(keyed)
    assert "api_key_encrypted" not in keyed

    duplicate = _create_profile(authed_client, name="MOCK", provider="mock", model="m")
    assert duplicate.status_code == 422 and "already exists" in duplicate.json()["detail"]
    assert _create_profile(authed_client, name="x", provider="mock", model="m").status_code == 422
    assert (
        _create_profile(authed_client, name="magic", provider="magic", model="m").status_code == 422
    )
    assert (
        _create_profile(
            authed_client, name="temp", provider="mock", model="m", temperature=5
        ).status_code
        == 422
    )
    assert (
        _create_profile(
            authed_client,
            name="url",
            provider="openai_compatible",
            model="m",
            api_key="k",
            base_url="ftp://x",
        ).status_code
        == 422
    )

    listed = authed_client.get("/api/v1/llm/profiles").json()
    assert listed["total"] == 2
    assert [item["name"] for item in listed["items"]] == ["openai", "mock"]
    assert secret not in json.dumps(listed)
    fetched = authed_client.get(f"/api/v1/llm/profiles/{keyed['id']}").json()
    assert fetched["name"] == "openai" and fetched["has_api_key"] is True
    assert authed_client.get("/api/v1/llm/profiles/missing").status_code == 404

    updated = authed_client.patch(
        f"/api/v1/llm/profiles/{keyed['id']}",
        json={"priority": 50, "enabled": False, "timeout_seconds": 45},
    )
    assert updated.status_code == 200, updated.text
    body = updated.json()
    assert body["priority"] == 50 and body["enabled"] is False and body["timeout_seconds"] == 45
    assert body["has_api_key"] is True and body["api_key_hint"] == "…1234"

    rotated = authed_client.patch(
        f"/api/v1/llm/profiles/{keyed['id']}", json={"api_key": "sk-new-secret-9876"}
    )
    assert rotated.status_code == 200
    assert rotated.json()["api_key_hint"] == "…9876"
    assert "sk-new-secret-9876" not in json.dumps(rotated.json())

    cleared = authed_client.patch(
        f"/api/v1/llm/profiles/{keyed['id']}", json={"clear_api_key": True}
    )
    assert cleared.status_code == 422 and "requires an API key" in cleared.json()["detail"]

    switched = authed_client.patch(
        f"/api/v1/llm/profiles/{keyed['id']}", json={"provider": "mock", "model": "mock-1"}
    )
    assert switched.status_code == 200
    assert switched.json()["has_api_key"] is False and switched.json()["api_key_hint"] is None

    to_keyed_without_key = authed_client.patch(
        f"/api/v1/llm/profiles/{keyed['id']}", json={"provider": "openai"}
    )
    assert to_keyed_without_key.status_code == 422

    assert (
        authed_client.patch("/api/v1/llm/profiles/missing", json={"priority": 1}).status_code == 404
    )
    assert authed_client.delete(f"/api/v1/llm/profiles/{keyed['id']}").status_code == 204
    assert authed_client.get(f"/api/v1/llm/profiles/{keyed['id']}").status_code == 404
    assert authed_client.delete("/api/v1/llm/profiles/missing").status_code == 404

    audit = authed_client.get("/api/v1/audit?limit=50").json()["items"]
    events = {entry["event"] for entry in audit}
    assert {"llm_profile.created", "llm_profile.updated", "llm_profile.deleted"} <= events
    created_events = [entry for entry in audit if entry["event"] == "llm_profile.created"]
    for entry in created_events:
        assert "api_key" not in entry["details"]
        assert "api_key_encrypted" not in entry["details"]
        assert secret not in json.dumps(entry["details"])
    assert secret not in json.dumps(audit)
    assert authed_client.get("/api/v1/audit/verify").json()["valid"] is True


# --------------------------------------------------------------------------- agent runs + approvals


def test_agent_run_validation_and_profile_requirement(
    authed_client: TestClient,
    app: Any,
    make_engagement: Callable[..., dict[str, Any]],
) -> None:
    # No real LLM or sandbox execution may happen in this validation-focused test.
    app.state.agents.router = ScriptedRouter(fail_planner=True)
    app.state.agents.step_executor = FakeExecutor(fail_tools={"curl"})
    active = make_engagement(allowed_tools=["curl"])
    draft = make_engagement(activate=False, allowed_tools=["curl"])

    # No LLM profiles yet.
    no_profile = authed_client.post(
        "/api/v1/agent-runs", json={"engagement_id": active["id"], "goal": "Recon"}
    )
    assert no_profile.status_code == 422
    assert "No enabled LLM profile" in no_profile.json()["detail"]

    _create_profile(authed_client)

    assert (
        authed_client.post(
            "/api/v1/agent-runs", json={"engagement_id": "missing", "goal": "Recon"}
        ).status_code
        == 404
    )
    conflict = authed_client.post(
        "/api/v1/agent-runs", json={"engagement_id": draft["id"], "goal": "Recon"}
    )
    assert conflict.status_code == 409 and "active" in conflict.json()["detail"]
    assert (
        authed_client.post(
            "/api/v1/agent-runs", json={"engagement_id": active["id"], "goal": "   "}
        ).status_code
        == 422
    )
    assert (
        authed_client.post(
            "/api/v1/agent-runs", json={"engagement_id": active["id"], "goal": ""}
        ).status_code
        == 422
    )
    assert (
        authed_client.post(
            "/api/v1/agent-runs",
            json={"engagement_id": active["id"], "goal": "Recon", "planner_profile": "missing"},
        ).status_code
        == 422
    )
    assert (
        authed_client.post(
            "/api/v1/agent-runs",
            json={"engagement_id": active["id"], "goal": "Recon", "budget": {"max_steps": 99}},
        ).status_code
        == 422
    )
    assert (
        authed_client.post(
            "/api/v1/agent-runs",
            json={"engagement_id": active["id"], "goal": "Recon", "budget": {"unknown": 1}},
        ).status_code
        == 422
    )

    # Disabled profile is refused.
    profile = authed_client.get("/api/v1/llm/profiles").json()["items"][0]
    authed_client.patch(f"/api/v1/llm/profiles/{profile['id']}", json={"enabled": False})
    disabled = authed_client.post(
        "/api/v1/agent-runs", json={"engagement_id": active["id"], "goal": "Recon"}
    )
    assert disabled.status_code == 422 and "No enabled LLM profile" in disabled.json()["detail"]

    assert authed_client.get("/api/v1/agent-runs").json() == {"items": [], "total": 0}
    assert authed_client.get("/api/v1/agent-runs/missing").status_code == 404


def test_agent_run_approval_triage_flow_over_http(
    authed_client: TestClient,
    app: Any,
    make_engagement: Callable[..., dict[str, Any]],
) -> None:
    engagement = make_engagement(allowed_tools=["curl", "nmap"], allow_active_checks=False)
    _create_profile(authed_client)

    router = ScriptedRouter(
        planner_text=_plan(("nmap", "10.20.0.5"), ("curl", "http://example.com/")),
        reporter_text="HTTP flow summary.",
    )
    executor = FakeExecutor()
    app.state.agents.router = router
    app.state.agents.step_executor = executor

    created = authed_client.post(
        "/api/v1/agent-runs",
        json={
            "engagement_id": engagement["id"],
            "goal": "Map the web surface and check allowed ports",
            "planner_profile": "mock",
            "reporter_profile": "mock",
            "budget": {"max_wall_seconds": 120, "max_tool_calls": 5},
        },
    )
    assert created.status_code == 201, created.text
    run = created.json()
    run_id = run["id"]
    assert run["status"] in {"queued", "planning", "awaiting_approval"}
    assert run["goal"].startswith("Map the web surface")
    assert run["planner_profile"] == "mock" and run["reporter_profile"] == "mock"
    assert run["budget"]["max_wall_seconds"] == 120 and run["budget"]["max_tool_calls"] == 5
    assert run["budget"]["max_tokens"] == 12_000
    assert run["created_by"] == "operator"

    paused = _wait_agent(authed_client, run_id, {"awaiting_approval"})
    assert paused["error"] is None
    assert [step["status"] for step in paused["steps"]] == ["awaiting_approval", "pending"]
    assert [step["tool"] for step in paused["steps"]] == ["nmap", "curl"]
    assert paused["steps"][0]["decision_verdict"] == "ask"
    assert paused["steps"][0]["approval_required"] is True
    assert paused["steps"][1]["decision_verdict"] == "allow"
    assert len(paused["approvals"]) == 1
    approval = paused["approvals"][0]
    assert approval["status"] == "pending"
    assert approval["action"]["tool"] == "nmap" and approval["action"]["target"] == "10.20.0.5"
    assert approval["engagement_id"] == engagement["id"]
    assert approval["requested_at"].endswith("Z") and approval["expires_at"].endswith("Z")
    events = paused["events"]
    kinds = [event["kind"] for event in events]
    assert "run.started" in kinds and "plan.created" in kinds and "approval.requested" in kinds
    assert "run.finished" not in kinds
    assert paused["result"] is None
    assert executor.calls == []

    approvals = authed_client.get(
        f"/api/v1/approvals?status=pending&engagement_id={engagement['id']}"
    ).json()
    assert approvals["total"] == 1 and approvals["items"][0]["id"] == approval["id"]
    assert authed_client.get(f"/api/v1/approvals/{approval['id']}").status_code == 200
    assert authed_client.get("/api/v1/approvals?status=bogus").status_code == 422
    assert authed_client.get("/api/v1/approvals/missing").status_code == 404

    # Only the approval queue can release the pending step.
    early = authed_client.post(
        f"/api/v1/approvals/{approval['id']}/decision", json={"decision": "maybe"}
    )
    assert early.status_code == 422
    decided = authed_client.post(
        f"/api/v1/approvals/{approval['id']}/decision",
        json={"decision": "approve", "note": "approved for this engagement"},
    )
    assert decided.status_code == 200, decided.text
    decided_body = decided.json()
    assert decided_body["status"] == "approved"
    assert decided_body["decided_by"] == "operator"
    assert decided_body["note"] == "approved for this engagement"
    assert decided_body["decided_at"].endswith("Z")

    final = _wait_agent(authed_client, run_id, {"succeeded", "failed"})
    assert final["status"] == "succeeded", final
    assert [step["status"] for step in final["steps"]] == ["done", "done"]
    assert [step["tool"] for step in final["steps"]] == ["nmap", "curl"]
    assert final["result"]["summary"] == "HTTP flow summary."
    assert final["result"]["statistics"]["done"] == 2
    assert final["result"]["statistics"]["findings_new"] == 4
    assert final["usage"]["tool_calls"] == 2 and final["usage"]["llm_calls"] == 2
    assert final["usage"]["total_tokens"] == 270
    assert final["usage"]["steps_executed"] == 2 and final["usage"]["steps_denied"] == 0
    assert final["finished_at"].endswith("Z")
    assert [call["tool"] for call in executor.calls] == ["nmap", "curl"]
    assert executor.calls[0]["approved"] is True and executor.calls[1]["approved"] is False
    assert final["approvals"][0]["status"] == "approved"
    final_kinds = [event["kind"] for event in final["events"]]
    assert "approval.approved" in final_kinds and "step.finished" in final_kinds
    assert final_kinds.count("llm.called") == 2 and final_kinds[-1] == "run.finished"

    # Deciding again is a conflict; unknown approval is 404.
    again = authed_client.post(
        f"/api/v1/approvals/{approval['id']}/decision", json={"decision": "deny"}
    )
    assert again.status_code == 409
    assert (
        authed_client.post(
            "/api/v1/approvals/missing/decision", json={"decision": "approve"}
        ).status_code
        == 404
    )

    # List / filter agent runs.
    listed = authed_client.get(f"/api/v1/agent-runs?engagement_id={engagement['id']}").json()
    assert listed["total"] == 1 and listed["items"][0]["id"] == run_id
    assert "steps" not in listed["items"][0]
    assert authed_client.get("/api/v1/agent-runs?status=succeeded").json()["total"] == 1
    assert authed_client.get("/api/v1/agent-runs?status=bogus").status_code == 422

    audit = authed_client.get("/api/v1/audit?limit=100").json()["items"]
    audit_events = {entry["event"] for entry in audit}
    assert {
        "agent_run.created",
        "agent_run.started",
        "approval.approved",
        "agent_run.finished",
    } <= audit_events
    finished = next(entry for entry in audit if entry["event"] == "agent_run.finished")
    assert finished["details"]["status"] == "succeeded"
    assert finished["details"]["steps_done"] == 2
    assert authed_client.get("/api/v1/audit/verify").json()["valid"] is True


def test_agent_run_denial_and_cancel_over_http(
    authed_client: TestClient,
    app: Any,
    make_engagement: Callable[..., dict[str, Any]],
) -> None:
    engagement = make_engagement(
        name="Approval test", allowed_tools=["curl", "nmap"], allow_active_checks=False
    )
    _create_profile(authed_client)
    router = ScriptedRouter(
        planner_text=_plan(("nmap", "10.20.0.5"), ("curl", "http://example.com/"))
    )
    executor = FakeExecutor()
    app.state.agents.router = router
    app.state.agents.step_executor = executor

    # 1) Deny the ASK step: curl still runs, run succeeds with a denied step.
    created = authed_client.post(
        "/api/v1/agent-runs",
        json={"engagement_id": engagement["id"], "goal": "Denied scan", "planner_profile": "mock"},
    )
    assert created.status_code == 201, created.text
    run_id = created.json()["id"]
    paused = _wait_agent(authed_client, run_id, {"awaiting_approval"})
    approval_id = paused["approvals"][0]["id"]
    denied = authed_client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={"decision": "deny", "note": "not in this window"},
    )
    assert denied.status_code == 200 and denied.json()["status"] == "denied"
    final = _wait_agent(authed_client, run_id, {"succeeded", "failed"})
    assert final["status"] == "succeeded"
    assert [step["status"] for step in final["steps"]] == ["denied", "done"]
    assert "Denied by operator" in final["steps"][0]["error"]
    assert [call["tool"] for call in executor.calls] == ["curl"]
    assert final["usage"]["steps_denied"] == 1 and final["usage"]["steps_executed"] == 1
    # The run itself is finished: further decisions on its approval are conflicts.
    late = authed_client.post(
        f"/api/v1/approvals/{approval_id}/decision", json={"decision": "approve"}
    )
    assert late.status_code == 409

    # 2) Cancel an awaiting run through the API.
    executor.calls.clear()
    second = authed_client.post(
        "/api/v1/agent-runs",
        json={
            "engagement_id": engagement["id"],
            "goal": "Cancelled run",
            "planner_profile": "mock",
        },
    )
    assert second.status_code == 201
    second_id = second.json()["id"]
    _wait_agent(authed_client, second_id, {"awaiting_approval"})
    cancelled = authed_client.post(f"/api/v1/agent-runs/{second_id}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    body = cancelled.json()
    assert body["cancel_requested"] is True
    assert body["status"] in {"awaiting_approval", "cancelled", "running"}
    final = _wait_agent(authed_client, second_id, {"cancelled"})
    assert final["error"] is None
    assert final["approvals"][0]["status"] == "expired"
    assert all(step["status"] == "skipped" for step in final["steps"])
    assert executor.calls == []
    again = authed_client.post(f"/api/v1/agent-runs/{second_id}/cancel")
    assert again.status_code == 409
    assert authed_client.post("/api/v1/agent-runs/missing/cancel").status_code == 404

    audit = authed_client.get("/api/v1/audit?limit=100").json()["items"]
    audit_events = {entry["event"] for entry in audit}
    assert {"approval.denied", "agent_run.cancel_requested"} <= audit_events
    assert authed_client.get("/api/v1/audit/verify").json()["valid"] is True


def test_agent_run_planner_failure_over_http(
    authed_client: TestClient,
    app: Any,
    make_engagement: Callable[..., dict[str, Any]],
) -> None:
    engagement = make_engagement(allowed_tools=["curl"])
    _create_profile(authed_client)
    app.state.agents.router = ScriptedRouter(fail_planner=True)
    app.state.agents.step_executor = FakeExecutor()
    created = authed_client.post(
        "/api/v1/agent-runs",
        json={"engagement_id": engagement["id"], "goal": "Will fail", "planner_profile": "mock"},
    )
    assert created.status_code == 201, created.text
    final = _wait_agent(
        authed_client, created.json()["id"], {"failed", "succeeded", "budget_exhausted"}
    )
    assert final["status"] == "failed"
    assert "Planner LLM call failed" in final["error"]
    assert any(event["kind"] == "llm.failed" for event in final["events"])
    assert any(event["kind"] == "run.finished" for event in final["events"])
