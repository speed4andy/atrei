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


def test_findings_evidence_and_report_cli(cli_env: Path) -> None:
    from sqlalchemy import select

    from atrei.config import get_settings
    from atrei.db.models import AuditLog
    from atrei.db.session import create_db_engine, make_session_factory
    from atrei.services.evidence import blob_path, store_evidence
    from atrei.services.findings import create_or_update_finding

    engagement_id = _seed_engagement(cli_env)
    get_settings.cache_clear()
    settings = get_settings()
    url = f"sqlite:///{cli_env / 'atrei.db'}"
    engine = create_db_engine(url)
    factory = make_session_factory(engine)
    with factory() as session:
        exchange = store_evidence(
            session,
            evidence_dir=settings.evidence_dir,
            engagement_id=engagement_id,
            kind="http_exchange",
            title="curl response — http://example.com/",
            content="HTTP/1.1 200 OK\r\nAuthorization: Bearer secret-token\r\n\r\nhello",
            source="run:curl",
            created_by="tester",
        )
        verified, _ = create_or_update_finding(
            session,
            engagement_id=engagement_id,
            title="Missing Content-Security-Policy header",
            severity="low",
            category="headers",
            asset="http://example.com",
            parameter="content-security-policy",
            cwe_id=693,
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            evidence=[(exchange, "proof")],
        )
        open_finding, _ = create_or_update_finding(
            session,
            engagement_id=engagement_id,
            title="Manual open finding",
            severity="high",
            category="manual",
            asset="http://example.com",
            parameter="manual",
            proof_requirement="http_exchange",
        )
        exchange_id, verified_id, open_id = exchange.id, verified.id, open_finding.id
    engine.dispose()

    listed = invoke("findings", "list", "--engagement", engagement_id, "--json")
    assert listed.exit_code == 0, listed.output
    items = json.loads(listed.output)
    assert {item["id"] for item in items} == {verified_id, open_id}
    by_id = {item["id"]: item for item in items}
    assert by_id[verified_id]["status"] == "verified" and by_id[verified_id]["cwe"] == "CWE-693"
    assert by_id[verified_id]["cvss_score"] == 3.1
    human = invoke("findings", "list", "--engagement", engagement_id)
    assert human.exit_code == 0 and "Missing Content-Security-Policy header" in human.output
    assert invoke("findings", "list", "--status", "bogus").exit_code == 2
    assert invoke("findings", "list", "--severity", "bogus").exit_code == 2
    filtered = invoke(
        "findings", "list", "--engagement", engagement_id, "--status", "verified", "--json"
    )
    assert [item["id"] for item in json.loads(filtered.output)] == [verified_id]

    detail = invoke("findings", "show", verified_id, "--json")
    assert detail.exit_code == 0, detail.output
    payload = json.loads(detail.output)
    assert payload["evidence"][0]["evidence_id"] == exchange_id
    assert payload["evidence"][0]["relation"] == "proof"
    assert [event["event"] for event in payload["events"]][-1] == "verified"
    human_show = invoke("findings", "show", verified_id)
    assert human_show.exit_code == 0
    assert "Missing Content-Security-Policy header" in human_show.output
    assert "CWE-693" in human_show.output and "evidence:" in human_show.output
    assert invoke("findings", "show", "missing").exit_code == 1

    # Triage: cannot verify the open finding without proof evidence.
    refused = invoke("findings", "status", open_id, "--status", "verified")
    assert refused.exit_code == 2
    assert "proof evidence" in refused.output
    assert invoke("findings", "status", open_id, "--status", "exploded").exit_code == 2
    assert invoke("findings", "status", "missing", "--status", "fixed").exit_code == 1

    triaged = invoke(
        "findings",
        "status",
        verified_id,
        "--status",
        "accepted_risk",
        "--note",
        "known risk",
        "--json",
    )
    assert triaged.exit_code == 0, triaged.output
    assert json.loads(triaged.output)["status"] == "accepted_risk"
    reopened = invoke("findings", "status", verified_id, "--status", "open")
    assert reopened.exit_code == 0, reopened.output
    assert "verified" in reopened.output
    assert invoke("findings", "status", open_id, "--status", "fixed").exit_code == 0

    engine = create_db_engine(url)
    factory = make_session_factory(engine)
    with factory() as session:
        events = [event.event for event in session.scalars(select(AuditLog)).all()]
    engine.dispose()
    assert "finding.status_changed" in events

    # Evidence commands.
    evidence_list = invoke("evidence", "list", "--engagement", engagement_id, "--json")
    assert evidence_list.exit_code == 0, evidence_list.output
    evidence_payload = json.loads(evidence_list.output)
    assert evidence_payload["total"] == 1
    assert evidence_payload["items"][0]["id"] == exchange_id
    assert evidence_payload["items"][0]["redacted"] is True
    human_evidence = invoke("evidence", "list", "--finding", verified_id)
    assert human_evidence.exit_code == 0 and "http_exchange" in human_evidence.output
    assert invoke("evidence", "list", "--kind", "bogus").output is not None
    shown = invoke("evidence", "show", exchange_id)
    assert shown.exit_code == 0, shown.output
    assert "secret-token" not in shown.output and "Authorization: [REDACTED]" in shown.output
    assert invoke("evidence", "show", "missing").exit_code == 1
    verified_blob = invoke("evidence", "verify", exchange_id)
    assert verified_blob.exit_code == 0
    assert "[OK" in verified_blob.output
    blob_path(settings.evidence_dir, evidence_payload["items"][0]["sha256"]).write_text(
        "tampered", encoding="utf-8"
    )
    tampered = invoke("evidence", "verify", exchange_id)
    assert tampered.exit_code == 1
    assert "[FAIL" in tampered.output
    assert invoke("evidence", "verify", "missing").exit_code == 1

    # Report commands.
    assert invoke("report", "generate", engagement_id, "--language", "de").exit_code == 2
    assert invoke("report", "generate", "missing", "--language", "cs").exit_code == 1
    generated = invoke("report", "generate", engagement_id, "--language", "cs", "--json")
    assert generated.exit_code == 0, generated.output
    report = json.loads(generated.output)
    report_id = report["id"]
    assert report["finding_count"] == 2 and report["verified_count"] == 1
    assert len(report["html_sha256"]) == 64

    english = invoke("report", "generate", engagement_id, "--language", "en")
    assert english.exit_code == 0 and "Report " in english.output

    reports_listed = invoke("report", "list", "--engagement", engagement_id, "--json")
    assert reports_listed.exit_code == 0
    reports_payload = json.loads(reports_listed.output)
    assert reports_payload["total"] == 2
    assert {item["id"] for item in reports_payload["items"]} >= {report_id}
    human_reports = invoke("report", "list")
    assert human_reports.exit_code == 0 and "findings=2" in human_reports.output

    target = cli_env / "report.html"
    downloaded = invoke(
        "report", "download", report_id, "--format", "html", "--output", str(target)
    )
    assert downloaded.exit_code == 0, downloaded.output
    html = target.read_text(encoding="utf-8")
    assert "Bezpečnostní report" in html and "Missing Content-Security-Policy header" in html
    assert "secret-token" not in html

    stdout_json = invoke("report", "download", report_id, "--format", "json")
    assert stdout_json.exit_code == 0
    assert json.loads(stdout_json.output)["report_id"] == report_id
    assert invoke("report", "download", report_id, "--format", "pdf").exit_code == 2
    assert invoke("report", "download", "missing", "--format", "html").exit_code == 1

    engine = create_db_engine(url)
    factory = make_session_factory(engine)
    with factory() as session:
        events = [event.event for event in session.scalars(select(AuditLog)).all()]
    engine.dispose()
    assert "report.generated" in events


def test_llm_profiles_cli(cli_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from sqlalchemy import select

    from atrei.db.models import AuditLog
    from atrei.db.session import create_db_engine, make_session_factory

    assert invoke("llm", "list").exit_code == 0
    added = invoke("llm", "add", "--name", "mock", "--provider", "mock", "--model", "mock-planner")
    assert added.exit_code == 0, added.output
    items = json.loads(invoke("llm", "list", "--json").output)
    assert len(items) == 1
    assert items[0]["name"] == "mock" and items[0]["provider"] == "mock"
    assert items[0]["has_api_key"] is False and items[0]["api_key_hint"] is None
    human = invoke("llm", "list")
    assert human.exit_code == 0 and "mock" in human.output and "enabled" in human.output

    missing_key = invoke(
        "llm", "add", "--name", "openai", "--provider", "openai", "--model", "gpt-test"
    )
    assert missing_key.exit_code == 2
    assert "requires an API key" in missing_key.output

    monkeypatch.setenv("ATREI_TEST_API_KEY", "sk-cli-secret-9999")
    keyed = invoke(
        "llm",
        "add",
        "--name",
        "openai",
        "--provider",
        "openai",
        "--model",
        "gpt-test",
        "--api-key-env",
        "ATREI_TEST_API_KEY",
        "--priority",
        "5",
    )
    assert keyed.exit_code == 0, keyed.output
    listing = invoke("llm", "list", "--json")
    assert "sk-cli-secret-9999" not in listing.output
    by_name = {item["name"]: item for item in json.loads(listing.output)}
    assert by_name["openai"]["has_api_key"] is True and by_name["openai"]["api_key_hint"] == "…9999"
    assert by_name["openai"]["priority"] == 5

    missing_env = invoke(
        "llm",
        "add",
        "--name",
        "other",
        "--provider",
        "openai",
        "--model",
        "m",
        "--api-key-env",
        "ATREI_TEST_KEY_NOT_SET",
    )
    assert missing_env.exit_code == 2 and "not set" in missing_env.output
    assert (
        invoke("llm", "add", "--name", "mock", "--provider", "mock", "--model", "m").exit_code == 2
    )
    assert (
        invoke("llm", "add", "--name", "bad", "--provider", "magic", "--model", "m").exit_code == 2
    )
    assert invoke("llm", "remove", "ghost").exit_code == 1
    removed = invoke("llm", "remove", "openai")
    assert removed.exit_code == 0, removed.output
    assert [item["name"] for item in json.loads(invoke("llm", "list", "--json").output)] == ["mock"]

    engine = create_db_engine(f"sqlite:///{cli_env / 'atrei.db'}")
    factory = make_session_factory(engine)
    with factory() as session:
        events = [event.event for event in session.scalars(select(AuditLog)).all()]
    engine.dispose()
    assert "llm_profile.created" in events and "llm_profile.deleted" in events


class _FakeRunManager:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        pass

    def preflight(self) -> None:
        return None

    def submit(self, run_id: str) -> None:
        return None

    def wait(self, run_id: str, timeout: float | None = None) -> bool:
        return True

    def cancel(self, run_id: str) -> bool:
        return True


def test_agent_and_approvals_cli(cli_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import select

    from atrei.agent import AgentManager
    from atrei.cli import main as cli_main
    from atrei.db.migrate import run_migrations
    from atrei.db.models import AgentApproval, AuditLog, Engagement
    from atrei.db.session import create_db_engine, make_session_factory
    from atrei.policy.engine import PolicyEngine
    from tests.test_agent_manager import FakeExecutor, ScriptedRouter

    engagement_id = _seed_engagement(cli_env)
    url = f"sqlite:///{cli_env / 'atrei.db'}"
    run_migrations(url)
    factory = make_session_factory(create_db_engine(url))
    now = datetime.now(UTC).replace(tzinfo=None)
    with factory() as session:
        approval_engagement = Engagement(
            name="Approval CLI engagement",
            client="Internal",
            authorization_ref="CLI-M3",
            authorized_by="Tester",
            valid_from=now - timedelta(hours=1),
            valid_until=now + timedelta(days=1),
            status="active",
            allow_active_checks=False,
            rate_limit_rps=5.0,
            in_scope_domains=["example.com"],
            in_scope_ips=["10.20.0.0/24"],
            allowed_ports=[80, 443],
            allowed_tools=["nmap"],
        )
        session.add(approval_engagement)
        session.commit()
        approval_engagement_id = approval_engagement.id

    assert (
        invoke(
            "llm", "add", "--name", "mock", "--provider", "mock", "--model", "mock-planner"
        ).exit_code
        == 0
    )

    router = ScriptedRouter(
        planner_text=json.dumps(
            {
                "summary": "CLI plan",
                "steps": [
                    {"tool": "curl", "target": "http://example.com/", "rationale": "probe"},
                    {"tool": "dig", "target": "example.com", "rationale": "resolve"},
                ],
            }
        ),
        reporter_text="CLI agent summary.",
    )
    executor = FakeExecutor()

    def fake_build(
        settings: Any, session_factory: Any, audit: Any, run_manager: Any
    ) -> AgentManager:
        manager = AgentManager(
            settings, session_factory, audit, PolicyEngine(), run_manager, router
        )
        manager.step_executor = executor
        return manager

    monkeypatch.setattr(cli_main, "_build_agent_manager", fake_build)
    monkeypatch.setattr(cli_main, "RunManager", _FakeRunManager)

    # 1) Happy path with two ALLOW steps.
    started = invoke(
        "agent",
        "start",
        engagement_id,
        "--goal",
        "Map the web surface",
        "--planner",
        "mock",
        "--json",
    )
    assert started.exit_code == 0, started.output
    payload = json.loads(started.output)
    run_id = payload["id"]
    assert payload["status"] == "succeeded" and payload["error"] is None
    assert payload["result"]["summary"] == "CLI agent summary."
    assert [step["status"] for step in payload["steps"]] == ["done", "done"]
    assert payload["usage"]["tool_calls"] == 2 and payload["usage"]["llm_calls"] == 2
    assert [call["tool"] for call in executor.calls] == ["curl", "dig"]
    assert payload["plan"]["summary"] == "CLI plan"

    listed = json.loads(invoke("agent", "list", "--json").output)
    assert len(listed) == 1 and listed[0]["id"] == run_id
    assert run_id in invoke("agent", "list").output
    assert invoke("agent", "list", "--status", "bogus").exit_code == 2
    shown = json.loads(invoke("agent", "show", run_id, "--json").output)
    assert shown["steps"] and shown["events"] and shown["plan"]
    human_show = invoke("agent", "show", run_id)
    assert human_show.exit_code == 0, human_show.output
    assert "CLI agent summary." in human_show.output and "steps:" in human_show.output
    assert invoke("agent", "show", "missing").exit_code == 1
    failed_start = invoke(
        "agent", "start", "missing-engagement", "--goal", "x", "--planner", "mock"
    )
    assert failed_start.exit_code == 2

    # 2) ASK step pauses for an operator approval; approving resumes and executes it.
    router.planner_text = json.dumps(
        {
            "summary": "Port check",
            "steps": [{"tool": "nmap", "target": "10.20.0.5", "rationale": "check allowed ports"}],
        }
    )
    paused = invoke(
        "agent",
        "start",
        approval_engagement_id,
        "--goal",
        "Check ports",
        "--planner",
        "mock",
        "--json",
    )
    assert paused.exit_code == 0, paused.output
    paused_payload = json.loads(paused.output)
    approval_run_id = paused_payload["id"]
    assert paused_payload["status"] == "awaiting_approval"
    approval = paused_payload["approvals"][0]
    assert approval["status"] == "pending" and approval["action"]["tool"] == "nmap"
    assert executor.calls[-1]["approved"] is False  # nothing new executed yet

    # A second paused run to test the human output and denial path.
    human_start = invoke(
        "agent", "start", approval_engagement_id, "--goal", "Check ports again", "--planner", "mock"
    )
    assert human_start.exit_code == 0, human_start.output
    assert "APPROVAL NEEDED" in human_start.output and "Check ports again" not in human_start.output
    pending = json.loads(invoke("approvals", "list", "--pending", "--json").output)
    pending_ids = [item["id"] for item in pending]
    assert len(pending_ids) == 2 and approval["id"] in pending_ids
    assert "pending" in invoke("approvals", "list").output

    decided = invoke("approvals", "approve", approval["id"], "--note", "ok", "--json")
    assert decided.exit_code == 0, decided.output
    decided_payload = json.loads(decided.output)
    assert decided_payload["approval"]["status"] == "approved"
    assert decided_payload["approval"]["decided_by"] == "cli"
    assert decided_payload["agent_run"]["status"] == "succeeded"
    assert executor.calls[-1]["tool"] == "nmap" and executor.calls[-1]["approved"] is True
    assert invoke("approvals", "approve", approval["id"]).exit_code == 2
    assert invoke("approvals", "approve", "missing-approval").exit_code == 1

    other_approval_id = next(item_id for item_id in pending_ids if item_id != approval["id"])
    denied = invoke("approvals", "deny", other_approval_id, "--note", "not now", "--json")
    assert denied.exit_code == 0, denied.output
    denied_payload = json.loads(denied.output)
    assert denied_payload["approval"]["status"] == "denied"
    assert denied_payload["agent_run"]["status"] == "succeeded"
    assert len(json.loads(invoke("approvals", "list", "--pending", "--json").output)) == 0
    with factory() as session:
        denied_row = session.get(AgentApproval, other_approval_id)
        assert denied_row is not None and denied_row.status == "denied"
        assert denied_row.note == "not now"

    # 3) Cancel an awaiting run from the CLI.
    router.planner_text = json.dumps(
        {
            "summary": "Port check",
            "steps": [{"tool": "nmap", "target": "10.20.0.5", "rationale": "check allowed ports"}],
        }
    )
    third = invoke(
        "agent",
        "start",
        approval_engagement_id,
        "--goal",
        "Cancel me",
        "--planner",
        "mock",
        "--json",
    )
    assert third.exit_code == 0, third.output
    third_id = json.loads(third.output)["id"]
    cancelled = invoke("agent", "cancel", third_id)
    assert cancelled.exit_code == 0, cancelled.output
    assert "cancelled" in cancelled.output
    assert invoke("agent", "cancel", third_id).exit_code == 1
    assert invoke("agent", "cancel", "missing-agent-run").exit_code == 1

    engine = create_db_engine(url)
    factory = make_session_factory(engine)
    with factory() as session:
        events = [event.event for event in session.scalars(select(AuditLog)).all()]
        finished = [
            event
            for event in session.scalars(select(AuditLog)).all()
            if event.event == "agent_run.finished"
        ]
    engine.dispose()
    assert {
        "agent_run.created",
        "agent_run.finished",
        "agent_run.cancel_requested",
        "approval.approved",
        "approval.denied",
    } <= set(events)
    assert finished and finished[-1].details["status"] == "cancelled"
    assert approval_run_id and run_id


def test_coverage_and_oast_cli(cli_env: Path) -> None:
    from sqlalchemy import select

    from atrei.db.models import AuditLog
    from atrei.db.session import create_db_engine, make_session_factory

    engagement_id = _seed_engagement(cli_env)
    spec = cli_env.parent / "openapi.yaml"
    spec.write_text(
        "openapi: 3.0.3\n"
        "paths:\n"
        "  /:\n"
        "    get:\n"
        "      summary: Home\n"
        "  /admin:\n"
        "    post:\n"
        "      summary: Admin\n",
        encoding="utf-8",
    )
    imported = invoke("coverage", "import", engagement_id, "--file", str(spec))
    assert imported.exit_code == 0, imported.output
    assert "Imported 2 new endpoint" in imported.output
    again = invoke("coverage", "import", engagement_id, "--file", str(spec))
    assert again.exit_code == 0 and "Imported 0 new" in again.output
    assert (
        invoke(
            "coverage", "import", engagement_id, "--file", str(cli_env.parent / "missing.yaml")
        ).exit_code
        == 2
    )
    bad = cli_env.parent / "bad.yaml"
    bad.write_text("not: [valid", encoding="utf-8")
    assert invoke("coverage", "import", engagement_id, "--file", str(bad)).exit_code == 2
    assert invoke("coverage", "import", "missing-engagement", "--file", str(spec)).exit_code == 1

    shown = invoke("coverage", "show", engagement_id, "--json")
    assert shown.exit_code == 0, shown.output
    payload = json.loads(shown.output)
    assert payload["totals"]["endpoints_total"] == 2
    assert payload["totals"]["tested"] == 0 and payload["totals"]["gaps"] == 2
    assert {(entry["method"], entry["path"]) for entry in payload["entries"]} == {
        ("GET", "/"),
        ("POST", "/admin"),
    }
    gaps = invoke("coverage", "show", engagement_id, "--gaps")
    assert gaps.exit_code == 0 and "GAP" in gaps.output and "/admin" in gaps.output
    human = invoke("coverage", "show", engagement_id)
    assert (
        human.exit_code == 0
        and "Coverage" in human.output
        and "0/2 endpoints tested" in human.output
    )
    assert invoke("coverage", "show", "missing-engagement").exit_code == 1

    created = invoke(
        "oast", "create", engagement_id, "--description", "SSRF probe", "--ttl-hours", "12"
    )
    assert created.exit_code == 0, created.output
    token_line = next(line for line in created.output.splitlines() if "OAST token created:" in line)
    token = token_line.split("OAST token created:")[1].strip()
    assert token.startswith("atrei") and len(token) == 25
    assert "callback" in created.output
    assert invoke("oast", "create", "missing-engagement").exit_code == 1

    listed = invoke("oast", "list", engagement_id, "--json")
    assert listed.exit_code == 0, listed.output
    items = json.loads(listed.output)
    assert len(items) == 1
    assert items[0]["token"] == token and items[0]["callback_count"] == 0
    assert items[0]["expired"] is False and items[0]["description"] == "SSRF probe"
    human_list = invoke("oast", "list", engagement_id)
    assert human_list.exit_code == 0 and token in human_list.output
    assert invoke("oast", "list", "missing-engagement").exit_code == 1

    engine = create_db_engine(f"sqlite:///{cli_env / 'atrei.db'}")
    factory = make_session_factory(engine)
    with factory() as session:
        events = [event.event for event in session.scalars(select(AuditLog)).all()]
    engine.dispose()
    assert "coverage.spec_imported" in events and "oast_token.created" in events


def test_report_export_cli(cli_env: Path) -> None:
    from sqlalchemy import select

    from atrei.config import get_settings
    from atrei.db.models import AuditLog
    from atrei.db.session import create_db_engine, make_session_factory
    from atrei.services.evidence import store_evidence
    from atrei.services.findings import create_or_update_finding

    engagement_id = _seed_engagement(cli_env)
    get_settings.cache_clear()
    settings = get_settings()
    factory = make_session_factory(create_db_engine(f"sqlite:///{cli_env / 'atrei.db'}"))
    with factory() as session:
        evidence = store_evidence(
            session,
            evidence_dir=settings.evidence_dir,
            engagement_id=engagement_id,
            kind="http_exchange",
            title="Capture",
            content="HTTP/1.1 200 OK\r\n\r\nok",
        )
        create_or_update_finding(
            session,
            engagement_id=engagement_id,
            title="Missing header",
            severity="medium",
            category="headers",
            asset="http://example.com",
            cwe_id=693,
            proof_requirement="http_exchange",
            evidence=[(evidence, "proof")],
        )

    md_path = cli_env.parent / "export.md"
    markdown = invoke(
        "report", "export", engagement_id, "--format", "markdown", "--output", str(md_path)
    )
    assert markdown.exit_code == 0, markdown.output
    text = md_path.read_text(encoding="utf-8")
    assert "# ATREI findings export" in text and "Missing header" in text and "CWE-693" in text

    sarif = invoke("report", "export", engagement_id, "--format", "sarif")
    assert sarif.exit_code == 0, sarif.output
    payload = json.loads(sarif.output)
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"][0]["ruleId"] == "CWE-693"
    assert payload["runs"][0]["results"][0]["properties"]["verified"] is True

    exported_json = invoke("report", "export", engagement_id, "--format", "json")
    assert exported_json.exit_code == 0
    assert json.loads(exported_json.output)["schema"] == "atrei.export.v1"

    assert invoke("report", "export", engagement_id, "--format", "pdf").exit_code == 2
    assert invoke("report", "export", "missing", "--format", "sarif").exit_code == 1

    with factory() as session:
        events = [event.event for event in session.scalars(select(AuditLog)).all()]
    assert "findings.exported" in events
