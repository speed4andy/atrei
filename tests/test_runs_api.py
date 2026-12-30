"""Run API tests: tool catalog, run creation/planning, cancellation, outputs and egress."""

from __future__ import annotations

from collections.abc import Callable, Generator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from atrei.api.deps import CSRF_HEADER
from atrei.db.models import AuditLog, EgressDecision, Run, RunTask
from atrei.runtime import DockerError
from atrei.services.runs import RunNotFound, import_egress_log

ALL_TOOLS = ["curl", "dig", "nmap", "httpx", "katana", "nuclei", "subfinder", "tlscheck"]


class FakeRunManager:
    """Test double for the Docker-backed RunManager (no containers are ever started)."""

    def __init__(self) -> None:
        self.preflight_error: str | None = None
        self.preflight_exc: Exception | None = None
        self.submit_error: Exception | None = None
        self.cancel_error: Exception | None = None
        self.cancel_result = True
        self.submitted: list[str] = []
        self.cancelled: list[str] = []
        self._session_factory: Any = None

    def preflight(self) -> str | None:
        if self.preflight_exc is not None:
            raise self.preflight_exc
        return self.preflight_error

    def submit(self, run_id: str) -> None:
        if self.submit_error is not None:
            raise self.submit_error
        self.submitted.append(run_id)

    def cancel(self, run_id: str) -> bool:
        if self.cancel_error is not None:
            raise self.cancel_error
        self.cancelled.append(run_id)
        if self._session_factory is not None:
            with self._session_factory() as session:
                run = session.get(Run, run_id)
                if run is None:
                    raise RunNotFound("Run not found")
                run.cancel_requested = True
                session.commit()
        return self.cancel_result


@pytest.fixture
def fake_manager(app: Any) -> Generator[FakeRunManager, None, None]:
    manager = FakeRunManager()
    manager._session_factory = app.state.session_factory
    original = app.state.runs
    app.state.runs = manager
    try:
        yield manager
    finally:
        app.state.runs = original


@pytest.fixture
def recon_engagement(make_engagement: Callable[..., dict[str, Any]]) -> dict[str, Any]:
    return make_engagement(allowed_tools=ALL_TOOLS)


def _create(client: TestClient, engagement_id: str, tools: list[str], targets: list[str]) -> Any:
    return client.post(
        "/api/v1/runs",
        json={"engagement_id": engagement_id, "tools": tools, "targets": targets},
    )


# --------------------------------------------------------------------------- tool catalog


def test_tool_catalog_requires_auth_and_lists_runtime_tools(client: TestClient) -> None:
    assert client.get("/api/v1/tools").status_code == 401


def test_tool_catalog_lists_runtime_tools(authed_client: TestClient) -> None:
    response = authed_client.get("/api/v1/tools")
    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] == 8
    by_name = {item["name"]: item for item in payload["items"]}
    assert set(by_name) == set(ALL_TOOLS)
    assert by_name["curl"]["requires_url"] is True
    assert by_name["nmap"]["requires_url"] is False
    assert by_name["nmap"]["action_class"] == "active_check"
    assert by_name["nuclei"]["requires_url"] is True
    assert by_name["nuclei"]["action_class"] == "active_check"
    assert by_name["subfinder"]["passive_sources"] is True
    assert by_name["curl"]["passive_sources"] is False
    for item in payload["items"]:
        assert item["title"] and item["description"]
        assert item["timeout_seconds"] >= 10


# --------------------------------------------------------------------------- create run


def test_create_run_plans_tasks_and_submits(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    recon_engagement: dict[str, Any],
) -> None:
    response = _create(
        authed_client,
        recon_engagement["id"],
        ["curl", "dig", "curl"],
        ["example.com", "http://example.com/", "api.lab.test"],
    )
    assert response.status_code == 201, response.text
    run = response.json()
    assert run["status"] == "queued"
    assert run["engagement_id"] == recon_engagement["id"]
    assert run["kind"] == "recon"
    assert run["tools"] == ["curl", "dig"]
    assert run["targets"] == ["example.com", "http://example.com/", "api.lab.test"]
    assert run["cancel_requested"] is False
    assert run["created_by"] == "operator"
    assert run["summary"] == {"tasks_total": 4}
    # curl example.com and curl http://example.com/ normalize to the same invocation target,
    # so they are deduplicated; dig accepts URLs too and normalizes them to their hostname.
    tasks = run["tasks"]
    assert [(task["position"], task["tool"], task["target"]) for task in tasks] == [
        (0, "curl", "http://example.com/"),
        (1, "curl", "http://api.lab.test/"),
        (2, "dig", "example.com"),
        (3, "dig", "api.lab.test"),
    ]
    assert all(task["status"] == "pending" for task in tasks)
    assert tasks[0]["action_class"] == "read_only_probe"
    assert fake_manager.submitted == [run["id"]]

    audit = authed_client.get("/api/v1/audit?limit=10").json()["items"]
    created = [entry for entry in audit if entry["event"] == "run.created"]
    assert len(created) == 1
    assert created[0]["subject"] == run["id"]
    assert created[0]["actor"] == "operator"
    assert created[0]["details"]["engagement_id"] == recon_engagement["id"]
    assert created[0]["details"]["tasks"] == 4
    assert authed_client.get("/api/v1/audit/verify").json()["valid"] is True


def test_create_run_requires_csrf_header(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    recon_engagement: dict[str, Any],
) -> None:
    response = authed_client.post(
        "/api/v1/runs",
        json={
            "engagement_id": recon_engagement["id"],
            "tools": ["curl"],
            "targets": ["example.com"],
        },
        headers={CSRF_HEADER: "wrong-token"},
    )
    assert response.status_code == 403
    assert fake_manager.submitted == []


def test_create_run_returns_503_when_runtime_is_not_ready(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    recon_engagement: dict[str, Any],
) -> None:
    fake_manager.preflight_error = "Docker daemon is not reachable"
    response = _create(authed_client, recon_engagement["id"], ["curl"], ["example.com"])
    assert response.status_code == 503
    assert "Docker daemon" in response.json()["detail"]
    assert fake_manager.submitted == []

    fake_manager.preflight_error = None
    fake_manager.preflight_exc = DockerError("docker exploded")
    response = _create(authed_client, recon_engagement["id"], ["curl"], ["example.com"])
    assert response.status_code == 503
    assert "docker exploded" in response.json()["detail"]


def test_create_run_maps_errors(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    make_engagement: Callable[..., dict[str, Any]],
    recon_engagement: dict[str, Any],
) -> None:
    assert _create(authed_client, "missing", ["curl"], ["example.com"]).status_code == 404

    draft = make_engagement(activate=False, allowed_tools=ALL_TOOLS)
    conflict = _create(authed_client, draft["id"], ["curl"], ["example.com"])
    assert conflict.status_code == 409
    assert "active" in conflict.json()["detail"]

    limited = make_engagement(allowed_tools=["curl", "httpx"])
    not_allowed = _create(authed_client, limited["id"], ["nmap"], ["10.20.0.5"])
    assert not_allowed.status_code == 422
    assert "not enabled" in not_allowed.json()["detail"]
    # nmap is enabled; invalid target type for nmap (hostname) is a 422
    response = _create(authed_client, recon_engagement["id"], ["nmap"], ["example.com"])
    assert response.status_code == 422

    restricted = make_engagement(allowed_tools=["curl"], excluded_ips=["10.20.0.99/32"])

    assert (
        _create(authed_client, recon_engagement["id"], ["sqlmap"], ["example.com"]).status_code
        == 422
    )
    assert (
        _create(
            authed_client, recon_engagement["id"], ["curl"], ["http://example.org/"]
        ).status_code
        == 422
    )
    assert (
        _create(
            authed_client, recon_engagement["id"], ["curl"], ["http://169.254.169.254/latest/"]
        ).status_code
        == 422
    )
    assert (
        _create(authed_client, restricted["id"], ["curl"], ["http://10.20.0.99/"]).status_code
        == 422
    )
    assert fake_manager.submitted == []


def test_create_run_enforces_task_budget(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    make_engagement: Callable[..., dict[str, Any]],
) -> None:
    engagement = make_engagement(allowed_tools=ALL_TOOLS)
    # 6 tools x 5 targets = 30 > default run_max_tasks (25)
    response = _create(
        authed_client,
        engagement["id"],
        ALL_TOOLS,
        ["example.com", "a.lab.test", "b.lab.test", "c.lab.test", "d.lab.test"],
    )
    assert response.status_code == 422
    assert "exceeds the limit" in response.json()["detail"]
    assert fake_manager.submitted == []


def test_create_run_supports_all_tool_kinds(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    recon_engagement: dict[str, Any],
) -> None:
    # IP-targeted tools: curl and nmap
    ip_run = _create(authed_client, recon_engagement["id"], ["curl", "nmap"], ["10.20.0.5"])
    assert ip_run.status_code == 201, ip_run.text
    ip_pairs = [(task["tool"], task["target"]) for task in ip_run.json()["tasks"]]
    assert ip_pairs == [("curl", "http://10.20.0.5/"), ("nmap", "10.20.0.5")]

    # Hostname-targeted tools (nmap rejects hostnames, so it stays in the IP run)
    host_run = _create(
        authed_client,
        recon_engagement["id"],
        ["curl", "dig", "httpx", "katana", "nuclei", "subfinder"],
        ["example.com"],
    )
    assert host_run.status_code == 201, host_run.text
    host_pairs = [(task["tool"], task["target"]) for task in host_run.json()["tasks"]]
    assert host_pairs == [
        ("curl", "http://example.com/"),
        ("dig", "example.com"),
        ("httpx", "http://example.com/"),
        ("katana", "http://example.com/"),
        ("nuclei", "http://example.com/"),
        ("subfinder", "example.com"),
    ]
    assert fake_manager.submitted == [ip_run.json()["id"], host_run.json()["id"]]

    # Mixing an IP target with a hostname-only tool fails the whole plan (nothing is half-planned).
    mixed = _create(authed_client, recon_engagement["id"], ["dig"], ["10.20.0.5"])
    assert mixed.status_code == 422
    assert "requires a hostname" in mixed.json()["detail"]


def test_create_run_marks_run_failed_when_submit_crashes(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    recon_engagement: dict[str, Any],
) -> None:
    fake_manager.submit_error = RuntimeError("thread pool exhausted")
    response = _create(authed_client, recon_engagement["id"], ["curl"], ["example.com"])
    assert response.status_code == 503
    assert "Could not start" in response.json()["detail"]
    listed = authed_client.get(f"/api/v1/runs?engagement_id={recon_engagement['id']}").json()
    assert listed["total"] == 1
    assert listed["items"][0]["status"] == "failed"
    assert "thread pool exhausted" in listed["items"][0]["error"]


# --------------------------------------------------------------------------- list & detail


def test_list_and_get_runs(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    recon_engagement: dict[str, Any],
    make_engagement: Callable[..., dict[str, Any]],
) -> None:
    other = make_engagement(name="Other", allowed_tools=["curl"])
    first = _create(authed_client, recon_engagement["id"], ["curl"], ["example.com"]).json()
    second = _create(authed_client, recon_engagement["id"], ["dig"], ["example.com"]).json()
    third = _create(authed_client, other["id"], ["curl"], ["example.com"]).json()

    listed = authed_client.get("/api/v1/runs").json()
    assert listed["total"] == 3
    assert {item["id"] for item in listed["items"]} == {first["id"], second["id"], third["id"]}
    assert "tasks" not in listed["items"][0]

    filtered = authed_client.get(f"/api/v1/runs?engagement_id={recon_engagement['id']}").json()
    assert filtered["total"] == 2
    assert {item["id"] for item in filtered["items"]} == {first["id"], second["id"]}

    queued = authed_client.get("/api/v1/runs?status=queued").json()
    assert queued["total"] == 3
    assert authed_client.get("/api/v1/runs?status=failed").json()["total"] == 0
    assert authed_client.get("/api/v1/runs?status=bogus").status_code == 422

    paged = authed_client.get("/api/v1/runs?limit=1&offset=1").json()
    assert paged["total"] == 3 and len(paged["items"]) == 1

    detail = authed_client.get(f"/api/v1/runs/{second['id']}")
    assert detail.status_code == 200
    body = detail.json()
    assert body["id"] == second["id"] and len(body["tasks"]) == 1
    assert body["tasks"][0]["tool"] == "dig"
    assert authed_client.get("/api/v1/runs/does-not-exist").status_code == 404


# --------------------------------------------------------------------------- cancel


def test_cancel_run_and_terminal_conflict(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    recon_engagement: dict[str, Any],
    app: Any,
) -> None:
    run = _create(authed_client, recon_engagement["id"], ["curl"], ["example.com"]).json()
    response = authed_client.post(f"/api/v1/runs/{run['id']}/cancel")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["cancel_requested"] is True
    assert fake_manager.cancelled == [run["id"]]

    audit = authed_client.get("/api/v1/audit?limit=5").json()["items"]
    cancel_events = [entry for entry in audit if entry["event"] == "run.cancel_requested"]
    assert len(cancel_events) == 1
    assert cancel_events[0]["subject"] == run["id"]
    assert cancel_events[0]["details"]["requested"] is True

    with app.state.session_factory() as session:
        row = session.get(Run, run["id"])
        assert row is not None
        row.status = "succeeded"
        session.commit()
    again = authed_client.post(f"/api/v1/runs/{run['id']}/cancel")
    assert again.status_code == 409
    assert fake_manager.cancelled == [run["id"]]
    assert authed_client.post("/api/v1/runs/nope/cancel").status_code == 404


def test_cancel_maps_manager_not_found(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    recon_engagement: dict[str, Any],
) -> None:
    run = _create(authed_client, recon_engagement["id"], ["curl"], ["example.com"]).json()
    fake_manager.cancel_error = RunNotFound("Run not found")
    response = authed_client.post(f"/api/v1/runs/{run['id']}/cancel")
    assert response.status_code == 404


# --------------------------------------------------------------------------- outputs


def test_task_output_reads_stored_files_and_caps_size(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    recon_engagement: dict[str, Any],
    app: Any,
) -> None:
    del fake_manager
    run = _create(authed_client, recon_engagement["id"], ["curl"], ["example.com"]).json()
    task = run["tasks"][0]
    with app.state.session_factory() as session:
        row = session.get(RunTask, task["id"])
        assert row is not None
        row.status = "done"
        row.exit_code = 0
        row.summary = {"exit_code": 0, "result": {"status_code": 200}}
        row.output_path = f"tasks/{task['id']}.stdout.txt"
        session.commit()
    tasks_dir = app.state.settings.runs_dir / run["id"] / "tasks"
    tasks_dir.mkdir(parents=True, exist_ok=True)
    (tasks_dir / f"{task['id']}.stdout.txt").write_text(
        "HTTP/1.1 200 OK\r\n\r\nhello", encoding="utf-8"
    )
    (tasks_dir / f"{task['id']}.stderr.txt").write_text("warning line", encoding="utf-8")

    response = authed_client.get(f"/api/v1/runs/{run['id']}/tasks/{task['id']}/output")
    assert response.status_code == 200
    output = response.json()
    assert output["stdout"].startswith("HTTP/1.1 200 OK")
    assert output["stderr"] == "warning line"
    assert output["status"] == "done" and output["exit_code"] == 0
    assert output["summary"]["result"] == {"status_code": 200}
    assert output["output_path"] == f"tasks/{task['id']}.stdout.txt"

    # Missing files simply return empty strings (e.g. failed worker never wrote output).
    other_run = _create(authed_client, recon_engagement["id"], ["dig"], ["example.com"]).json()
    other_task = other_run["tasks"][0]
    empty = authed_client.get(
        f"/api/v1/runs/{other_run['id']}/tasks/{other_task['id']}/output"
    ).json()
    assert empty["stdout"] == "" and empty["stderr"] == ""

    assert (
        authed_client.get(f"/api/v1/runs/{run['id']}/tasks/{other_task['id']}/output").status_code
        == 404
    )
    assert authed_client.get(f"/api/v1/runs/{run['id']}/tasks/nope/output").status_code == 404
    assert authed_client.get(f"/api/v1/runs/missing/tasks/{task['id']}/output").status_code == 404

    # Oversized files are truncated for display.
    (tasks_dir / f"{task['id']}.stdout.txt").write_text("x" * (512 * 1024 + 10), encoding="utf-8")
    capped = authed_client.get(f"/api/v1/runs/{run['id']}/tasks/{task['id']}/output").json()
    assert capped["stdout"].endswith("… (truncated for display)")
    assert len(capped["stdout"]) < 512 * 1024 + 100


# --------------------------------------------------------------------------- egress


def test_egress_list_filters_and_counts(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    recon_engagement: dict[str, Any],
    app: Any,
) -> None:
    del fake_manager
    run = _create(authed_client, recon_engagement["id"], ["curl"], ["example.com"]).json()
    other = _create(authed_client, recon_engagement["id"], ["dig"], ["example.com"]).json()
    with app.state.session_factory() as session:
        session.add_all(
            [
                EgressDecision(
                    run_id=run["id"],
                    kind="http",
                    decision="allow",
                    rule_id="gateway.allowed",
                    reason="ok",
                    host="example.com",
                    port=80,
                    method="GET",
                    path="/",
                    resolved_ips=["93.184.216.34"],
                    status_code=200,
                ),
                EgressDecision(
                    run_id=run["id"],
                    kind="http",
                    decision="deny",
                    rule_id="gateway.scope_denied",
                    reason="out of scope",
                    host="out.example",
                    port=80,
                    method="GET",
                    path="/",
                ),
                EgressDecision(
                    run_id=run["id"],
                    kind="dns",
                    decision="deny",
                    rule_id="gateway.always_blocked",
                    reason="metadata",
                    host="metadata.lab.test",
                    port=53,
                    method="DNS",
                ),
                EgressDecision(
                    run_id=other["id"],
                    kind="dns",
                    decision="allow",
                    rule_id="gateway.allowed",
                    reason="ok",
                    host="example.com",
                    port=53,
                    method="DNS",
                ),
            ]
        )
        session.commit()

    listing = authed_client.get(f"/api/v1/runs/{run['id']}/egress").json()
    assert listing["total"] == 3
    assert listing["allowed"] == 1 and listing["denied"] == 2
    assert [row["rule_id"] for row in listing["items"]] == [
        "gateway.allowed",
        "gateway.scope_denied",
        "gateway.always_blocked",
    ]
    assert listing["items"][0]["resolved_ips"] == ["93.184.216.34"]
    assert listing["items"][0]["ts"].endswith("Z")

    denied = authed_client.get(f"/api/v1/runs/{run['id']}/egress?decision=deny").json()
    assert denied["total"] == 2 and denied["allowed"] == 1 and denied["denied"] == 2
    assert {row["host"] for row in denied["items"]} == {"out.example", "metadata.lab.test"}
    allowed = authed_client.get(f"/api/v1/runs/{run['id']}/egress?decision=allow").json()
    assert allowed["total"] == 1 and allowed["items"][0]["host"] == "example.com"

    paged = authed_client.get(f"/api/v1/runs/{run['id']}/egress?limit=1&offset=2").json()
    assert paged["total"] == 3 and len(paged["items"]) == 1
    assert paged["items"][0]["rule_id"] == "gateway.always_blocked"

    assert authed_client.get(f"/api/v1/runs/{run['id']}/egress?decision=maybe").status_code == 422
    assert authed_client.get("/api/v1/runs/missing/egress").status_code == 404

    empty = authed_client.get(f"/api/v1/runs/{other['id']}/egress?decision=deny").json()
    assert empty == {"items": [], "total": 0, "allowed": 1, "denied": 0}


def test_egress_log_import_roundtrip_through_api(
    authed_client: TestClient,
    fake_manager: FakeRunManager,
    recon_engagement: dict[str, Any],
    app: Any,
    tmp_path: Path,
) -> None:
    del fake_manager
    run = _create(authed_client, recon_engagement["id"], ["curl"], ["example.com"]).json()
    log_path = tmp_path / "egress.jsonl"
    lines = [
        '{"ts":"2026-01-02T03:04:05.123Z","kind":"http","decision":"allow","rule_id":"gateway.allowed",'
        '"reason":"ok","host":"example.com","port":80,"method":"GET","path":"/","resolved_ips":["93.184.216.34"],'
        '"status_code":200,"bytes_in":10,"bytes_out":20,"client":"172.30.0.3"}',
        "not-json",
        '{"ts":"bad-ts","kind":"dns","decision":"deny","rule_id":"gateway.scope_denied","reason":"no",'
        '"host":"evil.example","port":53,"method":"DNS","client":"172.30.0.3"}',
        '{"kind":"http","decision":"allow","rule_id":"gateway.allowed","host":"partial.example"',
    ]
    log_path.write_text("\n".join(lines), encoding="utf-8")

    with app.state.session_factory() as session:
        first = import_egress_log(session, run["id"], log_path)
    assert first.imported == 2
    # Re-import from the returned offset is idempotent and skips the partial trailing line.
    with app.state.session_factory() as session:
        second = import_egress_log(session, run["id"], log_path, start_offset=first.offset)
    assert second.imported == 0 and second.offset == first.offset

    # Complete the partial line and import again from the stored offset.
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(',"port":80}\n')
    with app.state.session_factory() as session:
        third = import_egress_log(session, run["id"], log_path, start_offset=second.offset)
        rows = session.scalars(
            select(EgressDecision)
            .where(EgressDecision.run_id == run["id"])
            .order_by(EgressDecision.id)
        ).all()
    assert third.imported == 1
    assert [row.host for row in rows] == ["example.com", "evil.example", "partial.example"]

    api = authed_client.get(f"/api/v1/runs/{run['id']}/egress").json()
    assert api["total"] == 3 and api["allowed"] == 2 and api["denied"] == 1
    first_row = api["items"][0]
    assert first_row["ts"] == "2026-01-02T03:04:05.123000Z"
    assert first_row["client"] == "172.30.0.3"
    assert first_row["bytes_out"] == 20

    with app.state.session_factory() as session:
        events = session.scalars(select(AuditLog).order_by(AuditLog.id)).all()
    assert any(event.event == "run.created" for event in events)
