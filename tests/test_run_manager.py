"""RunManager tests without Docker: state transitions, recovery, finalization and worker I/O."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from atrei.audit import AuditService
from atrei.config import Settings
from atrei.db.migrate import run_migrations
from atrei.db.models import AuditLog, EgressDecision, Engagement, Run, RunTask
from atrei.db.session import create_db_engine, make_session_factory
from atrei.policy.engine import PolicyEngine
from atrei.runtime import RunManager
from atrei.runtime import docker as dk
from atrei.runtime import runner as runner_module
from atrei.runtime.runner import WorkerResult, _parse_worker_output
from atrei.services.runs import RunNotFound, create_run

ALL_TOOLS = ["curl", "dig", "nmap", "httpx", "katana", "subfinder"]


def _engagement(
    session: Session,
    *,
    status: str = "active",
    allowed_tools: list[str] | None = None,
    passive: bool = True,
    rate_limit_rps: float = 5.0,
    targets: list[str] | None = None,
) -> Engagement:
    now = datetime.now(UTC).replace(tzinfo=None)
    engagement = Engagement(
        name="Runtime test engagement",
        client="Internal",
        authorization_ref="AUTH-1",
        authorized_by="Tester",
        valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(days=1),
        status=status,
        allow_active_checks=passive,
        rate_limit_rps=rate_limit_rps,
        in_scope_domains=["example.com", "*.lab.test"],
        in_scope_ips=["10.20.0.0/24"],
        allowed_ports=[80, 443, 8080],
        excluded_domains=[],
        excluded_ips=[],
        allowed_tools=allowed_tools or ALL_TOOLS,
    )
    session.add(engagement)
    session.commit()
    session.refresh(engagement)
    del targets
    return engagement


@pytest.fixture
def runtime(
    tmp_path: Path,
) -> Iterator[tuple[RunManager, sessionmaker[Session], Settings, AuditService]]:
    settings = Settings(
        data_dir=tmp_path / "data",
        web_dir=tmp_path / "web",
        host="127.0.0.1",
        port=8787,
    )
    settings.ensure_dirs()
    run_migrations(settings.resolved_database_url)
    engine = create_db_engine(settings.resolved_database_url)
    session_factory = make_session_factory(engine)
    audit = AuditService(session_factory)
    manager = RunManager(settings, session_factory, audit, policy_engine=PolicyEngine())
    yield manager, session_factory, settings, audit
    engine.dispose()


def _new_run(
    manager: RunManager,
    session_factory: sessionmaker[Session],
    **engagement_kwargs: Any,
) -> tuple[str, list[str]]:
    with session_factory() as session:
        engagement = _engagement(session, **engagement_kwargs)
        run = create_run(
            session,
            engagement_id=engagement.id,
            tools=["curl", "dig"],
            targets=["example.com"],
            created_by="tester",
            policy_engine=manager.policy_engine,
        )
        return run.id, [task.id for task in run.tasks]


def _write_egress_log(settings: Settings, run_id: str, entries: list[dict[str, Any]]) -> Path:
    log_path = settings.runs_dir / run_id / "gateway" / "egress.jsonl"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("".join(json.dumps(entry) + "\n" for entry in entries), encoding="utf-8")
    return log_path


def _no_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Docker must not be contacted in this test")

    monkeypatch.setattr(dk, "docker_available", fail)
    monkeypatch.setattr(dk, "cleanup_orphaned_runtime", fail)
    monkeypatch.setattr(dk, "run_docker", fail)


# --------------------------------------------------------------------------- recovery


def test_recover_stale_noop_without_stale_runs(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, _, _, _ = runtime
    _no_docker(monkeypatch)
    assert manager.recover_stale() == 0


def test_recover_stale_marks_runs_failed_and_imports_egress(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, session_factory, settings, _ = runtime
    run_id, task_ids = _new_run(manager, session_factory)
    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None
        run.status = "running"
        running_task = session.get(RunTask, task_ids[0])
        assert running_task is not None
        running_task.status = "running"
        session.commit()
    _write_egress_log(
        settings,
        run_id,
        [
            {
                "ts": "2026-01-01T00:00:00Z",
                "kind": "http",
                "decision": "allow",
                "rule_id": "gateway.allowed",
                "reason": "ok",
                "host": "example.com",
                "port": 80,
            },
            {
                "ts": "2026-01-01T00:00:01Z",
                "kind": "http",
                "decision": "deny",
                "rule_id": "gateway.always_blocked",
                "reason": "metadata",
                "host": "metadata.lab.test",
                "port": 80,
            },
        ],
    )
    cleaned: list[Any] = []
    monkeypatch.setattr(dk, "docker_available", lambda settings: (True, "29.5.2"))
    monkeypatch.setattr(dk, "cleanup_orphaned_runtime", lambda settings: cleaned.append(settings))

    assert manager.recover_stale() == 1
    assert len(cleaned) == 1

    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None
        assert run.status == "failed"
        assert run.error is not None and "interrupted" in run.error
        assert run.finished_at is not None
        assert run.summary["interrupted"] is True
        assert run.summary["egress_allowed"] == 1
        assert run.summary["egress_denied"] == 1
        tasks = {task.id: task for task in run.tasks}
        assert tasks[task_ids[0]].status == "failed"
        assert "interrupted" in (tasks[task_ids[0]].error or "")
        assert tasks[task_ids[1]].status == "skipped"
        egress = session.scalars(
            select(EgressDecision).where(EgressDecision.run_id == run_id)
        ).all()
        assert len(egress) == 2

    # A second call is a no-op and does not touch Docker again.
    assert manager.recover_stale() == 0
    assert len(cleaned) == 1


def test_recover_stale_does_not_cleanup_when_docker_is_down(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, session_factory, _, _ = runtime
    _new_run(manager, session_factory)

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("cleanup must not run when Docker is unavailable")

    monkeypatch.setattr(dk, "docker_available", lambda settings: (False, "down"))
    monkeypatch.setattr(dk, "cleanup_orphaned_runtime", fail)
    assert manager.recover_stale() == 1


# --------------------------------------------------------------------------- cancel / wait / submit


def test_cancel_and_wait_edge_cases(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, session_factory, _, _ = runtime
    removed: list[str] = []
    monkeypatch.setattr(
        dk, "remove_containers_for_run", lambda settings, run_id: removed.append(run_id)
    )
    with pytest.raises(RunNotFound):
        manager.cancel("missing")
    assert manager.wait("missing") is True
    assert manager.active_count() == 0

    run_id, _task_ids = _new_run(manager, session_factory)
    assert manager.cancel(run_id) is True
    assert removed == [run_id]
    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None and run.cancel_requested is True
    assert manager._is_cancelled(run_id) is True

    # Cancelling again is still allowed while non-terminal, terminal runs return False.
    assert manager.cancel(run_id) is True
    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None
        run.status = "cancelled"
        session.commit()
    assert manager.cancel(run_id) is False
    assert len(removed) == 2

    # A Docker failure during cancel is suppressed (cancellation is still recorded).
    run2_id, _ = _new_run(manager, session_factory)

    def docker_down(settings: Settings, run_id: str) -> None:
        raise dk.DockerError("docker down")

    monkeypatch.setattr(dk, "remove_containers_for_run", docker_down)
    assert manager.cancel(run2_id) is True


def test_submit_runs_in_background_and_wait(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, _, _, _ = runtime
    started: list[str] = []

    def fake_execute(run_id: str) -> None:
        started.append(run_id)

    monkeypatch.setattr(manager, "_execute_run", fake_execute)
    manager.submit("run-1")
    assert manager.wait("run-1", timeout=5) is True
    assert started == ["run-1"]
    assert manager.wait("run-1", timeout=5) is True
    assert manager.active_count() == 0


# --------------------------------------------------------------------------- gateway config


def test_gateway_config_comes_from_engagement_and_ignores_overrides(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
) -> None:
    manager, session_factory, settings, _ = runtime
    manager.gateway_overrides = {
        "static_hosts": {"in-scope.lab.test": "10.20.0.5"},
        "rate_limit_rps": 999.0,
        "scope": {"domains": ["evil.test"], "ips": [], "ports": [22]},
        "engagement_status": "active",
        "valid_until": None,
        "log_path": "/tmp/attacker.jsonl",
    }
    with session_factory() as session:
        engagement = _engagement(session, rate_limit_rps=3.0, status="active")
        config = manager._make_gateway_config(engagement, "run-1")
    assert config.engagement_id == engagement.id
    assert config.scope.domains == ["example.com", "*.lab.test"]
    assert config.scope.ports == [80, 443, 8080]
    assert config.engagement_status == "active"
    assert config.valid_from == engagement.valid_from
    assert config.valid_until == engagement.valid_until
    assert config.log_path == "/var/log/atrei/egress.jsonl"
    assert config.static_hosts == {"in-scope.lab.test": "10.20.0.5"}
    assert config.rate_limit_rps == 999.0
    assert config.passive_source_hosts == list(settings.parsed_passive_source_hosts)

    manager.gateway_overrides = {"rate_limit_rps": 800.0}
    with session_factory() as session:
        engagement = _engagement(session, rate_limit_rps=0.01)
        config = manager._make_gateway_config(engagement, "run-1")
    assert config.rate_limit_rps == 800.0

    manager.gateway_overrides = {}
    with session_factory() as session:
        engagement = _engagement(session, rate_limit_rps=0.01)
        config = manager._make_gateway_config(engagement, "run-1")
    assert config.rate_limit_rps == 0.1


def test_task_policy_denial_checks_engagement_and_policy(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
) -> None:
    manager, session_factory, _, _ = runtime
    with session_factory() as session:
        engagement = _engagement(session)
        session.expunge(engagement)
    assert manager._task_policy_denial(engagement, "curl", "http://example.com/") is None
    assert manager._task_policy_denial(engagement, None, "x") is not None  # type: ignore[arg-type]
    out_of_scope = manager._task_policy_denial(engagement, "curl", "http://out.example/")
    assert out_of_scope is not None and "policy blocked" in out_of_scope
    always_blocked = manager._task_policy_denial(
        engagement, "curl", "http://169.254.169.254/latest/meta-data/"
    )
    assert always_blocked is not None and "policy blocked" in always_blocked

    engagement.allowed_tools = ["curl"]
    assert "no longer allowed" in (
        manager._task_policy_denial(engagement, "dig", "example.com") or ""
    )
    engagement.allowed_tools = ALL_TOOLS
    engagement.status = "paused"
    assert "policy blocked" in (
        manager._task_policy_denial(engagement, "curl", "http://example.com/") or ""
    )
    assert (
        manager._task_policy_denial(None, "curl", "http://example.com/")
        == "engagement no longer exists"
    )


# --------------------------------------------------------------------------- worker I/O


class FakePopen:
    instances: ClassVar[list[FakePopen]] = []

    def __init__(
        self,
        command: list[str],
        *,
        stdout_value: str = "",
        stderr_value: str = "",
        returncode: int = 0,
        timeout_first: bool = False,
        **kwargs: Any,
    ) -> None:
        self.command = command
        self.kwargs = kwargs
        self.stdout_value = stdout_value
        self.stderr_value = stderr_value
        self.returncode = returncode
        self.timeout_first = timeout_first
        self.payload: str | None = None
        self.communicate_calls = 0
        FakePopen.instances.append(self)

    def communicate(
        self, input: str | None = None, timeout: float | None = None
    ) -> tuple[str, str]:
        self.communicate_calls += 1
        if input is not None:
            self.payload = input
        if self.timeout_first and self.communicate_calls == 1:
            raise subprocess.TimeoutExpired(self.command, timeout or 0)
        return self.stdout_value, self.stderr_value

    def kill(self) -> None:  # pragma: no cover - only on double timeout
        self.returncode = -9


def _worker_kwargs(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "worker_name": "atrei-run-abc-w00",
        "run_id": "run-1",
        "internal_net": "atrei-run-abc-int",
        "gateway_ip": "172.30.0.2",
        "proxy_url": "http://172.30.0.2:3128",
        "tool": "curl",
        "argv": ["curl", "--", "http://example.com/"],
        "timeout_seconds": 30,
    }
    base.update(overrides)
    return base


def test_run_worker_builds_hardened_container_and_parses_result(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, _, settings, _ = runtime
    FakePopen.instances.clear()
    worker_result = {
        "tool": "curl",
        "exit_code": 0,
        "timed_out": False,
        "stdout": "HTTP/1.1 200 OK\r\n\r\nbody",
        "stderr": "",
        "stdout_truncated": False,
        "stderr_truncated": False,
        "duration_ms": 42,
    }

    def fake_popen(command: list[str], **kwargs: Any) -> FakePopen:
        return FakePopen(command, stdout_value=json.dumps(worker_result), **kwargs)

    monkeypatch.setattr(runner_module.subprocess, "Popen", fake_popen)
    result = manager._run_worker(**_worker_kwargs())
    assert result == WorkerResult(
        exit_code=0,
        timed_out=False,
        stdout="HTTP/1.1 200 OK\r\n\r\nbody",
        stderr="",
        error=None,
        duration_ms=42,
    )
    fake = FakePopen.instances[0]
    command = fake.command
    assert command[0] == settings.docker_bin and command[1:3] == ["run", "--rm"]
    assert settings.worker_image == command[-1]
    assert fake.kwargs["text"] is True
    payload = json.loads(fake.payload or "{}")
    assert payload == {
        "tool": "curl",
        "argv": ["curl", "--", "http://example.com/"],
        "timeout_seconds": 30,
    }
    joined = " ".join(command)
    for expected in (
        "--network atrei-run-abc-int",
        "--dns 172.30.0.2",
        "--read-only",
        "--cap-drop ALL",
        "--user 10001:10001",
        "--pids-limit 128",
        "--memory 512m",
        "HTTP_PROXY=http://172.30.0.2:3128",
        "HTTPS_PROXY=http://172.30.0.2:3128",
        "ALL_PROXY=",
        "NO_PROXY=",
    ):
        assert expected in joined, expected
    assert "--privileged" not in command
    assert "/var/run/docker.sock" not in joined


def test_run_worker_error_paths(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, _, _, _ = runtime

    def install(
        stdout_value: str = "",
        stderr_value: str = "",
        returncode: int = 0,
        timeout_first: bool = False,
    ) -> None:
        def fake_popen(command: list[str], **kwargs: Any) -> FakePopen:
            return FakePopen(
                command,
                stdout_value=stdout_value,
                stderr_value=stderr_value,
                returncode=returncode,
                timeout_first=timeout_first,
                **kwargs,
            )

        monkeypatch.setattr(runner_module.subprocess, "Popen", fake_popen)

    # Worker emitted a tool error
    install(json.dumps({"tool": "curl", "error": "invalid task payload"}))
    result = manager._run_worker(**_worker_kwargs())
    assert result.exit_code is None and result.error == "invalid task payload"

    # Worker died without JSON output
    install(stdout_value="", stderr_value="OCI runtime error", returncode=125)
    result = manager._run_worker(**_worker_kwargs())
    assert result.exit_code == 125
    assert (
        result.error is not None
        and "no valid result" in result.error
        and "OCI runtime" in result.error
    )

    # Tool exited non-zero: still a valid worker result (task status is decided later)
    install(
        json.dumps(
            {"exit_code": 7, "timed_out": False, "stdout": "", "stderr": "boom", "duration_ms": 5}
        )
    )
    result = manager._run_worker(**_worker_kwargs())
    assert result.exit_code == 7 and result.error is None and result.duration_ms == 5

    # Worker timeout reported by the worker itself
    install(
        json.dumps(
            {
                "exit_code": -9,
                "timed_out": True,
                "stdout": "partial",
                "stderr": "",
                "duration_ms": 9,
            }
        )
    )
    result = manager._run_worker(**_worker_kwargs())
    assert result.timed_out is True and result.exit_code == -9 and result.stdout == "partial"

    # Hard timeout: kill the container, re-read output
    killed: list[list[str]] = []
    monkeypatch.setattr(
        dk,
        "run_docker",
        lambda settings, args, timeout=60: (
            killed.append(args) or subprocess.CompletedProcess(args, 0, "", "")
        ),
    )
    install(stdout_value="", stderr_value="hung", timeout_first=True)
    result = manager._run_worker(**_worker_kwargs(timeout_seconds=10))
    assert result.timed_out is True and result.exit_code is None
    assert result.error is not None and "hard timeout" in result.error
    assert killed and killed[0][:3] == ["rm", "-f", "atrei-run-abc-w00"]

    # Last JSON object line wins when the worker emitted extra output.
    assert _parse_worker_output('noise\n{"exit_code": 0}\n') == {"exit_code": 0}
    assert _parse_worker_output("") is None
    assert _parse_worker_output("[1, 2]\nnot json") is None


def test_store_task_result_writes_files_and_classifies_errors(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
    tmp_path: Path,
) -> None:
    manager, session_factory, _, _ = runtime
    _run_id, task_ids = _new_run(manager, session_factory)
    tasks_dir = tmp_path / "tasks"
    tasks_dir.mkdir()

    manager._store_task_result(
        task_id=task_ids[0],
        tasks_dir=tasks_dir,
        tool="curl",
        timeout_seconds=30,
        result=WorkerResult(
            exit_code=0,
            timed_out=False,
            stdout="HTTP/1.1 200 OK\r\n\r\nhello",
            stderr="",
            duration_ms=12,
        ),
    )
    stdout = (tasks_dir / f"{task_ids[0]}.stdout.txt").read_text()
    assert stdout.startswith("HTTP/1.1 200 OK")
    with session_factory() as session:
        task = session.get(RunTask, task_ids[0])
        assert task is not None
        assert task.status == "done" and task.exit_code == 0 and task.error is None
        assert task.output_path == f"tasks/{task_ids[0]}.stdout.txt"
        assert task.summary["result"]["status_code"] == 200
        assert task.summary["result"]["status_codes"] == [200]
        assert task.summary["result"]["headers_chains"] == 1
        assert task.summary["result"]["bytes"] == len("HTTP/1.1 200 OK\r\n\r\nhello")
        assert task.summary["exit_code"] == 0 and task.summary["duration_ms"] == 12
        assert task.finished_at is not None

        # Timeout reported by worker
        task = session.get(RunTask, task_ids[1])
        assert task is not None
    manager._store_task_result(
        task_id=task_ids[1],
        tasks_dir=tasks_dir,
        tool="dig",
        timeout_seconds=20,
        result=WorkerResult(exit_code=None, timed_out=True, stdout="", stderr="", duration_ms=5),
    )
    with session_factory() as session:
        task = session.get(RunTask, task_ids[1])
        assert task is not None and task.status == "failed"
        assert task.error == "timed out after 20s"
        assert task.timed_out is True

    # Non-zero exit code becomes a failed task with the first stderr line
    run2_id, task2_ids = _new_run(manager, session_factory)
    del run2_id
    manager._store_task_result(
        task_id=task2_ids[0],
        tasks_dir=tasks_dir,
        tool="curl",
        timeout_seconds=30,
        result=WorkerResult(
            exit_code=22,
            timed_out=False,
            stdout="",
            stderr="curl: (22) The requested URL returned error: 403\nmore",
            duration_ms=3,
        ),
    )
    with session_factory() as session:
        task = session.get(RunTask, task2_ids[0])
        assert task is not None and task.status == "failed"
        assert task.error is not None and task.error.startswith("tool exited with code 22")
        assert "403" in task.error

    # Missing task id is silently ignored.
    manager._store_task_result(
        task_id="missing",
        tasks_dir=tasks_dir,
        tool="curl",
        timeout_seconds=30,
        result=WorkerResult(exit_code=0, timed_out=False, stdout="", stderr="", duration_ms=1),
    )


# --------------------------------------------------------------------------- finalization


def test_finalize_run_computes_counts_and_is_idempotent(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
) -> None:
    manager, session_factory, settings, _ = runtime
    run_id, task_ids = _new_run(manager, session_factory)
    _write_egress_log(
        settings,
        run_id,
        [
            {
                "kind": "http",
                "decision": "allow",
                "rule_id": "gateway.allowed",
                "host": "example.com",
            },
            {
                "kind": "dns",
                "decision": "deny",
                "rule_id": "gateway.scope_denied",
                "host": "evil.test",
            },
            {
                "kind": "http",
                "decision": "deny",
                "rule_id": "gateway.always_blocked",
                "host": "169.254.169.254",
            },
        ],
    )
    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None
        run.status = "running"
        first = session.get(RunTask, task_ids[0])
        second = session.get(RunTask, task_ids[1])
        assert first is not None and second is not None
        first.status = "done"
        second.status = "running"
        session.commit()

    manager._finalize_run(run_id, "succeeded", None, 0.0)
    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None
        assert run.status == "succeeded" and run.error is None and run.finished_at is not None
        summary = run.summary
        assert summary["tasks_total"] == 2
        assert summary["tasks_done"] == 1
        assert summary["tasks_failed"] == 1
        assert summary["tasks_skipped"] == 0
        assert summary["egress_allowed"] == 1 and summary["egress_denied"] == 2
        assert isinstance(summary["duration_ms"], int)
        tasks = {task.id: task for task in run.tasks}
        assert tasks[task_ids[1]].status == "failed"
        assert tasks[task_ids[1]].error == "task interrupted"
        assert tasks[task_ids[1]].finished_at is not None
        events = session.scalars(select(AuditLog).where(AuditLog.event == "run.finished")).all()
        assert len(events) == 1
        assert events[0].details["egress_denied"] == 2

    # Second finalize call is a no-op (already terminal).
    manager._finalize_run(run_id, "failed", "should not overwrite", 0.0)
    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None and run.status == "succeeded"
        assert session.scalars(select(EgressDecision).where(EgressDecision.run_id == run_id)).all()
        assert (
            len(
                session.scalars(select(EgressDecision).where(EgressDecision.run_id == run_id)).all()
            )
            == 3
        )


def test_finalize_run_cancel_and_failure_paths(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
) -> None:
    manager, session_factory, _, _ = runtime
    run_id, task_ids = _new_run(manager, session_factory)
    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None
        run.status = "running"
        run.cancel_requested = True
        first = session.get(RunTask, task_ids[0])
        assert first is not None
        first.status = "running"
        session.commit()
    manager._finalize_run(run_id, "succeeded", None, 0.0)
    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None and run.status == "cancelled"
        tasks = {task.id: task for task in run.tasks}
        assert tasks[task_ids[0]].status == "failed"
        assert tasks[task_ids[0]].error == "run cancelled"
        assert tasks[task_ids[1]].status == "skipped"
        assert tasks[task_ids[1]].error == "run cancelled"
        assert run.summary["tasks_done"] == 0

    run2_id, _ = _new_run(manager, session_factory)
    manager._finalize_run(run2_id, "failed", "gateway failed", 0.0)
    with session_factory() as session:
        run = session.get(Run, run2_id)
        assert run is not None and run.status == "failed" and run.error == "gateway failed"

    manager._finalize_run("missing-run", "failed", "x", 0.0)


def test_execute_run_short_circuits_for_missing_or_cancelled_runs(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, session_factory, _, _ = runtime
    _no_docker(monkeypatch)
    manager._execute_run("missing")  # returns silently, no Docker, no exception

    run_id, _ = _new_run(manager, session_factory)
    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None
        run.cancel_requested = True
        session.commit()
    manager._execute_run(run_id)
    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None and run.status == "cancelled"
        assert run.summary["tasks_skipped"] == 2

    # Already terminal run is ignored completely.
    manager._execute_run(run_id)


def test_execute_run_docker_error_marks_run_failed(
    runtime: tuple[RunManager, sessionmaker[Session], Settings, AuditService],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, session_factory, _, _ = runtime
    run_id, _ = _new_run(manager, session_factory)
    calls: list[str] = []

    def boom(settings: Settings) -> str:
        calls.append("ensure")
        raise dk.DockerError("daemon vanished")

    monkeypatch.setattr(dk, "ensure_egress_network", boom)
    # Prevent any cleanup attempt from touching real Docker.
    monkeypatch.setattr(dk, "remove_containers_for_run", lambda settings, run_id: None)
    monkeypatch.setattr(dk, "remove_network", lambda settings, name: None)
    manager._execute_run(run_id)
    assert calls == ["ensure"]
    with session_factory() as session:
        run = session.get(Run, run_id)
        assert run is not None and run.status == "failed"
        assert run.error is not None and "Docker runtime error" in run.error
        assert run.summary["tasks_failed"] == 0 and run.summary["tasks_skipped"] == 2
        events = [event.event for event in session.scalars(select(AuditLog)).all()]
    assert "run.started" in events and "run.finished" in events


def test_cleanup_helpers_are_called_on_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    settings = Settings(data_dir=tmp_path / "data", web_dir=tmp_path / "web")
    settings.ensure_dirs()
    run_migrations(settings.resolved_database_url)
    engine = create_db_engine(settings.resolved_database_url)
    factory = make_session_factory(engine)
    audit = AuditService(factory)
    manager = RunManager(settings, factory, audit, policy_engine=PolicyEngine())
    run_id, _ = _new_run(manager, factory)

    order: list[tuple[str, Any]] = []

    def ensure(settings: Settings) -> str:
        order.append(("ensure_network", None))
        return settings.egress_network

    monkeypatch.setattr(dk, "ensure_egress_network", ensure)
    monkeypatch.setattr(
        dk, "remove_network", lambda settings, name: order.append(("remove_network", name))
    )
    monkeypatch.setattr(
        dk,
        "create_internal_network",
        lambda settings, name, rid: order.append(("create_internal", name)),
    )

    def start_gateway(gateway_name: str, *args: Any, **kwargs: Any) -> None:
        order.append(("start_gateway", gateway_name))
        raise runner_module._RunFailure("egress gateway failed to become ready")

    monkeypatch.setattr(manager, "_start_gateway", start_gateway)
    manager._execute_run(run_id)
    assert [item[0] for item in order] == [
        "ensure_network",
        "remove_network",
        "create_internal",
        "start_gateway",
        "remove_network",
    ]
    with factory() as session:
        run = session.get(Run, run_id)
        assert run is not None and run.status == "failed"
        assert run.error == "egress gateway failed to become ready"
    engine.dispose()
