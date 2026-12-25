"""CLI tests using Typer's CliRunner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from atrei.cli.main import app as cli_app
from atrei.config import get_settings

runner = CliRunner()


@pytest.fixture(autouse=True)
def _clear_settings_cache() -> Any:
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def cli_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    data_dir = tmp_path / "atrei-data"
    monkeypatch.setenv("ATREI_DATA_DIR", str(data_dir))
    monkeypatch.setenv("ATREI_WEB_DIR", str(tmp_path / "no-web"))
    monkeypatch.delenv("ATREI_DATABASE_URL", raising=False)
    monkeypatch.delenv("ATREI_HOST", raising=False)
    get_settings.cache_clear()
    return data_dir


def invoke(*args: str) -> Any:
    return runner.invoke(cli_app, list(args))


def test_version_and_help() -> None:
    version = invoke("--version")
    assert version.exit_code == 0
    assert "ATREI 0.1.0" in version.output
    help_result = invoke("--help")
    assert help_result.exit_code == 0
    for command in ("serve", "doctor", "policy", "db"):
        assert command in help_result.output


def test_policy_check_allow() -> None:
    result = invoke(
        "policy",
        "check",
        "--tool",
        "curl",
        "--class",
        "active_check",
        "--target",
        "https://example.com/",
        "--domain",
        "example.com",
        "--active-checks",
    )
    assert result.exit_code == 0, result.output
    assert "ALLOW" in result.output
    assert "action.active_check" in result.output


def test_policy_check_ask_and_json() -> None:
    result = invoke(
        "policy",
        "check",
        "--tool",
        "nmap",
        "--class",
        "active_check",
        "--target",
        "https://example.com/",
        "--domain",
        "example.com",
    )
    assert result.exit_code == 2
    assert "ASK" in result.output
    assert "action.active_check_approval" in result.output

    as_json = invoke(
        "policy",
        "check",
        "--tool",
        "curl",
        "--class",
        "read_only_probe",
        "--target",
        "https://example.com/",
        "--domain",
        "example.com",
        "--json",
    )
    assert as_json.exit_code == 0
    payload = json.loads(as_json.output)
    assert payload["verdict"] == "allow"
    assert payload["rule_id"] == "action.read_only"
    assert payload["action_class"] == "read_only_probe"


def test_policy_check_denials() -> None:
    out_of_scope = invoke(
        "policy",
        "check",
        "--tool",
        "curl",
        "--class",
        "read_only_probe",
        "--target",
        "https://evil.test/",
        "--domain",
        "example.com",
    )
    assert out_of_scope.exit_code == 1
    assert "DENY" in out_of_scope.output
    assert "scope.out_of_scope" in out_of_scope.output

    prohibited_tool = invoke(
        "policy",
        "check",
        "--tool",
        "hydra",
        "--class",
        "read_only_probe",
        "--target",
        "https://example.com/",
        "--domain",
        "example.com",
    )
    assert prohibited_tool.exit_code == 1
    assert "safety.prohibited_tool" in prohibited_tool.output

    prohibited_tag = invoke(
        "policy",
        "check",
        "--tool",
        "anything",
        "--class",
        "passive",
        "--tag",
        "persistence",
    )
    assert prohibited_tag.exit_code == 1
    assert "safety.prohibited_tag" in prohibited_tag.output

    metadata = invoke(
        "policy",
        "check",
        "--tool",
        "curl",
        "--class",
        "read_only_probe",
        "--target",
        "http://169.254.169.254/latest/meta-data/",
        "--ip",
        "169.254.0.0/16",
    )
    assert metadata.exit_code == 1
    assert "DENY" in metadata.output


def test_policy_check_shell_classification() -> None:
    passive = invoke("policy", "check", "--shell", "ls -la /tmp", "--json")
    assert passive.exit_code == 0
    payload = json.loads(passive.output)
    assert payload["verdict"] == "allow"
    assert payload["action_class"] == "passive"

    destructive = invoke("policy", "check", "--shell", "rm -rf /", "--json")
    assert destructive.exit_code == 1
    payload = json.loads(destructive.output)
    assert payload["verdict"] == "deny"
    assert payload["rule_id"] == "safety.prohibited_tag"

    state_changing = invoke(
        "policy",
        "check",
        "--shell",
        "echo hi > /tmp/out.txt",
        "--target",
        "https://example.com/",
        "--domain",
        "example.com",
        "--json",
    )
    assert state_changing.exit_code == 2
    assert json.loads(state_changing.output)["verdict"] == "ask"


def test_policy_check_validation_errors() -> None:
    no_tool = invoke("policy", "check")
    assert no_tool.exit_code == 2
    assert "Provide --tool or --shell" in no_tool.output

    bad_class = invoke("policy", "check", "--tool", "curl", "--class", "nonsense")
    assert bad_class.exit_code == 2
    assert "Unknown action class" in bad_class.output

    bad_scope = invoke(
        "policy",
        "check",
        "--tool",
        "curl",
        "--target",
        "https://example.com/",
        "--domain",
        "http://example.com",
    )
    assert bad_scope.exit_code == 2
    assert "Invalid scope" in bad_scope.output


def test_policy_rules_lists_catalog() -> None:
    result = invoke("policy", "rules")
    assert result.exit_code == 0
    assert "safety.prohibited_tag" in result.output
    assert "action.state_changing" in result.output
    assert "scope.out_of_scope" in result.output


def test_db_upgrade_and_info(cli_env: Path) -> None:
    upgrade = invoke("db", "upgrade")
    assert upgrade.exit_code == 0, upgrade.output
    assert "at head" in upgrade.output
    assert (cli_env / "atrei.db").is_file()

    info = invoke("db", "info")
    assert info.exit_code == 0
    payload = json.loads(info.output)
    assert payload["backend"] == "sqlite"
    assert payload["is_sqlite"] is True
    assert payload["data_dir"] == str(cli_env)


def test_doctor(cli_env: Path) -> None:
    result = invoke("doctor")
    assert result.exit_code == 0, result.output
    assert "Data directory writable" in result.output
    assert "Database reachable" in result.output
    assert "Environment looks good" in result.output


def test_serve_refuses_non_loopback_bind(cli_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATREI_HOST", "0.0.0.0")
    get_settings.cache_clear()
    result = invoke("serve")
    assert result.exit_code == 2
    assert "Refusing to bind" in result.output


# --------------------------------------------------------------------------- runtime & runs


def _seed_engagement(cli_env: Path) -> str:
    from datetime import UTC, datetime, timedelta

    from atrei.db.migrate import run_migrations
    from atrei.db.models import Engagement
    from atrei.db.session import create_db_engine, make_session_factory

    upgrade = invoke("db", "upgrade")
    assert upgrade.exit_code == 0, upgrade.output
    url = f"sqlite:///{cli_env / 'atrei.db'}"
    run_migrations(url)
    engine = create_db_engine(url)
    factory = make_session_factory(engine)
    now = datetime.now(UTC).replace(tzinfo=None)
    with factory() as session:
        engagement = Engagement(
            name="CLI engagement",
            client="Internal",
            authorization_ref="CLI-1",
            authorized_by="Tester",
            valid_from=now - timedelta(hours=1),
            valid_until=now + timedelta(days=1),
            status="active",
            allow_active_checks=True,
            rate_limit_rps=5.0,
            in_scope_domains=["example.com"],
            in_scope_ips=["10.20.0.0/24"],
            allowed_ports=[80, 443],
            allowed_tools=["curl", "dig"],
        )
        session.add(engagement)
        session.commit()
        engagement_id = engagement.id
    engine.dispose()
    return engagement_id


def test_runtime_status_build_and_prepare(cli_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from atrei.cli import main as cli_main
    from atrei.runtime import RuntimeStatus

    def fake_status(settings: Any, *, ready: bool = True) -> RuntimeStatus:
        return RuntimeStatus(
            docker_available=ready,
            docker_detail="29.5.2" if ready else "daemon down",
            worker_image="atrei-worker:local",
            worker_present=ready,
            gateway_image="atrei-gateway:local",
            gateway_present=ready,
            egress_network="atrei-egress",
            egress_network_present=ready,
            notes=[] if ready else ["Runtime images are missing."],
        )

    monkeypatch.setattr(cli_main, "runtime_status", lambda settings: fake_status(settings))
    ok = invoke("runtime", "status", "--json")
    assert ok.exit_code == 0, ok.output
    payload = json.loads(ok.output)
    assert payload["ready"] is True and payload["docker"]["detail"] == "29.5.2"
    assert payload["images"]["gateway"]["name"] == "atrei-gateway:local"

    human = invoke("runtime", "status")
    assert human.exit_code == 0
    assert "Docker daemon reachable" in human.output
    assert "egress network: atrei-egress" in human.output

    monkeypatch.setattr(
        cli_main, "runtime_status", lambda settings: fake_status(settings, ready=False)
    )
    failed = invoke("runtime", "status")
    assert failed.exit_code == 1
    assert "daemon down" in failed.output
    assert "not created yet" in failed.output

    calls: list[dict[str, bool]] = []

    def fake_build(settings: Any, *, worker: bool = True, gateway: bool = True) -> dict[str, str]:
        calls.append({"worker": worker, "gateway": gateway})
        return {"atrei-worker:local": "built"}

    monkeypatch.setattr(cli_main, "build_images", fake_build)
    built = invoke("runtime", "build", "--worker-only")
    assert built.exit_code == 0, built.output
    assert calls == [{"worker": True, "gateway": False}]
    assert "atrei-worker:local built" in built.output
    assert invoke("runtime", "build", "--worker-only", "--gateway-only").exit_code == 2

    def failing_build(
        settings: Any, *, worker: bool = True, gateway: bool = True
    ) -> dict[str, str]:
        from atrei.runtime import DockerError

        raise DockerError("worker image build failed: boom")

    monkeypatch.setattr(cli_main, "build_images", failing_build)
    failed_build = invoke("runtime", "build")
    assert failed_build.exit_code == 1
    assert "worker image build failed" in failed_build.output

    monkeypatch.setattr(cli_main, "ensure_egress_network", lambda settings: "atrei-egress")
    prepared = invoke("runtime", "prepare")
    assert prepared.exit_code == 0
    assert "atrei-egress" in prepared.output


class _FakeCliManager:
    def __init__(self, settings: Any, session_factory: Any, audit: Any, **kwargs: Any) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.audit = audit
        self.preflight_error: str | None = None
        self.submitted: list[str] = []
        self.waited: list[str] = []
        self.final_status = "succeeded"

    def preflight(self) -> str | None:
        return self.preflight_error

    def submit(self, run_id: str) -> None:
        self.submitted.append(run_id)

    def wait(self, run_id: str, timeout: float | None = None) -> bool:
        from atrei.db.models import Run

        self.waited.append(run_id)
        with self.session_factory() as session:
            run = session.get(Run, run_id)
            if run is not None:
                run.status = self.final_status
                run.summary = {**(run.summary or {}), "tasks_done": 1, "egress_allowed": 2}
                session.commit()
        return True


def test_runs_cli_start_list_show_cancel(cli_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from atrei.cli import main as cli_main
    from atrei.db.models import Run
    from atrei.db.session import create_db_engine, make_session_factory

    engagement_id = _seed_engagement(cli_env)
    created: list[_FakeCliManager] = []

    def factory(*args: Any, **kwargs: Any) -> _FakeCliManager:
        manager = _FakeCliManager(*args, **kwargs)
        created.append(manager)
        return manager

    monkeypatch.setattr(cli_main, "RunManager", factory)

    # Missing runtime -> exit code 2 before any run is created.
    original_factory = factory

    def not_ready(*args: Any, **kwargs: Any) -> _FakeCliManager:
        manager = original_factory(*args, **kwargs)
        manager.preflight_error = "Docker daemon is not reachable."
        return manager

    monkeypatch.setattr(cli_main, "RunManager", not_ready)
    blocked = invoke("runs", "start", engagement_id, "--tool", "curl", "--target", "example.com")
    assert blocked.exit_code == 2
    assert "Docker daemon" in blocked.output

    monkeypatch.setattr(cli_main, "RunManager", factory)
    started = invoke(
        "runs", "start", engagement_id, "--tool", "curl", "--target", "example.com", "--json"
    )
    assert started.exit_code == 0, started.output
    payload = json.loads(started.output)
    run_id = payload["id"]
    assert payload["status"] == "succeeded"
    assert payload["tasks"][0]["tool"] == "curl"
    assert payload["tasks"][0]["target"] == "http://example.com/"
    assert created[-1].submitted == [run_id] and created[-1].waited == [run_id]
    from sqlalchemy import select

    from atrei.db.models import AuditLog

    engine = create_db_engine(f"sqlite:///{cli_env / 'atrei.db'}")
    factory_ = make_session_factory(engine)
    with factory_() as session:
        events = [event.event for event in session.scalars(select(AuditLog)).all()]
    engine.dispose()
    assert "run.created" in events

    # Validation errors are exit code 2.
    bad_target = invoke(
        "runs", "start", engagement_id, "--tool", "curl", "--target", "http://evil.test/"
    )
    assert bad_target.exit_code == 2
    missing = invoke("runs", "start", "missing", "--tool", "curl", "--target", "example.com")
    assert missing.exit_code == 2

    # --no-wait only queues and prints follow-up instructions.
    queued = invoke(
        "runs",
        "start",
        engagement_id,
        "--tool",
        "dig",
        "--target",
        "example.com",
        "--no-wait",
    )
    assert queued.exit_code == 0, queued.output
    assert "queued" in queued.output and "atrei runs show" in queued.output

    listed = invoke("runs", "list", "--json")
    assert listed.exit_code == 0
    items = json.loads(listed.output)
    assert len(items) == 2 and {item["id"] for item in items} >= {run_id}
    human_list = invoke("runs", "list", "--engagement", engagement_id)
    assert human_list.exit_code == 0 and run_id in human_list.output
    assert invoke("runs", "list", "--status", "bogus").exit_code == 2

    shown = invoke("runs", "show", run_id, "--json")
    assert shown.exit_code == 0
    detail = json.loads(shown.output)
    assert detail["id"] == run_id and len(detail["tasks"]) == 1
    human_show = invoke("runs", "show", run_id)
    assert human_show.exit_code == 0 and "Run " in human_show.output and "curl" in human_show.output
    assert invoke("runs", "show", "missing").exit_code == 1

    # Cancel: active run succeeds, terminal one reports it already finished.
    queued_id = next(item["id"] for item in items if item["id"] != run_id)
    cancelled = invoke("runs", "cancel", queued_id)
    assert cancelled.exit_code == 0, cancelled.output
    assert "Cancellation requested" in cancelled.output
    assert invoke("runs", "cancel", run_id).exit_code == 1
    assert invoke("runs", "cancel", "missing").exit_code == 1

    engine = create_db_engine(f"sqlite:///{cli_env / 'atrei.db'}")
    factory_ = make_session_factory(engine)
    with factory_() as session:
        row = session.get(Run, queued_id)
        assert row is not None and row.cancel_requested is True
    engine.dispose()

    # A failed run exits non-zero in wait mode.
    created.clear()
    monkeypatch.setattr(cli_main, "RunManager", factory)

    def failing_factory(*args: Any, **kwargs: Any) -> _FakeCliManager:
        manager = factory(*args, **kwargs)
        manager.final_status = "failed"
        return manager

    monkeypatch.setattr(cli_main, "RunManager", failing_factory)
    failed_run = invoke("runs", "start", engagement_id, "--tool", "curl", "--target", "example.com")
    assert failed_run.exit_code == 1
    assert "finished with status: failed" in failed_run.output
