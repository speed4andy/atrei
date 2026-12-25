"""Run orchestration: gateway lifecycle, sandboxed workers, task loop and finalization.

Each run gets its own internal Docker network, its own egress gateway attached to the shared
outbound network and a sequence of single-use worker containers. Workers have no route except to
the gateway; the gateway re-validates every DNS answer, HTTP request and CONNECT tunnel against
the engagement scope after resolution and pins connections to validated addresses.
"""

from __future__ import annotations

import contextlib
import json
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from atrei.audit import AuditService
from atrei.config import Settings
from atrei.db.models import Engagement, Evidence, Run, RunTask, utcnow
from atrei.gateway.config import GatewayConfig
from atrei.policy.engine import PolicyEngine
from atrei.policy.models import Action, Verdict
from atrei.runtime import docker as dk
from atrei.services.analyzers import AnalysisSummary, analyze_run
from atrei.services.engagements import policy_context_from_engagement, scope_spec_from_engagement
from atrei.services.runs import (
    TERMINAL_RUN_STATUSES,
    RunNotFound,
    egress_counts,
    import_egress_log,
)
from atrei.tools.catalog import TOOL_SPECS, build_invocation, parse_output

GATEWAY_PROXY_PORT = 3128
_GATEWAY_START_TIMEOUT = 25.0
_WORKER_HARD_TIMEOUT_EXTRA = 25.0
_MAX_STORED_OUTPUT = 2_000_000


class _RunFailure(RuntimeError):
    """A run-level setup failure with a user-facing message."""


@dataclass(frozen=True)
class WorkerResult:
    exit_code: int | None
    timed_out: bool
    stdout: str
    stderr: str
    error: str | None = None
    duration_ms: int = 0


def _tail(completed: subprocess.CompletedProcess[str], lines: int = 3) -> str:
    text = (completed.stderr or completed.stdout or "").strip()
    parts = [line for line in text.splitlines() if line.strip()]
    return " | ".join(parts[-lines:]) if parts else f"exit code {completed.returncode}"


class RunManager:
    """Owns the background execution of runs for one application instance."""

    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session],
        audit: AuditService,
        policy_engine: PolicyEngine | None = None,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.audit = audit
        self.policy_engine = policy_engine or PolicyEngine()
        # Test/E2E hook: extra GatewayConfig fields (static_hosts, upstream_dns, rate_limit_rps).
        # Scope, status, validity window and log path are always taken from the engagement.
        self.gateway_overrides: dict[str, Any] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._cancelled: set[str] = set()
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ public API

    def preflight(self) -> str | None:
        """Return ``None`` if Docker + images are ready, else a user-facing reason."""
        return dk.preflight(self.settings)

    def submit(self, run_id: str) -> None:
        with self._lock:
            existing = self._threads.get(run_id)
            if existing is not None and existing.is_alive():
                return
            thread = threading.Thread(
                target=self._thread_entry,
                args=(run_id,),
                name=f"atrei-run-{run_id[:8]}",
                daemon=True,
            )
            self._threads[run_id] = thread
            thread.start()

    def wait(self, run_id: str, timeout: float | None = None) -> bool:
        """Wait for the run's background thread (tests/CLI). Returns True when it finished."""
        with self._lock:
            thread = self._threads.get(run_id)
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for thread in self._threads.values() if thread.is_alive())

    def cancel(self, run_id: str) -> bool:
        """Mark a queued/running run for cancellation and kill its containers."""
        with self.session_factory() as session:
            run = session.get(Run, run_id)
            if run is None:
                raise RunNotFound("Run not found")
            if run.status in TERMINAL_RUN_STATUSES:
                return False
            run.cancel_requested = True
            session.commit()
        with self._lock:
            self._cancelled.add(run_id)
        with contextlib.suppress(dk.DockerError):
            dk.remove_containers_for_run(self.settings, run_id)
        return True

    def recover_stale(self) -> int:
        """Fail runs left queued/running by a previous server process and clean orphans."""
        now = utcnow()
        with self.session_factory() as session:
            runs = session.scalars(select(Run).where(Run.status.in_(("queued", "running")))).all()
            stale_ids = [run.id for run in runs]
            for run in runs:
                run.status = "failed"
                run.error = "Run was interrupted by a server restart before it finished"
                run.finished_at = now
                run.summary = {**(run.summary or {}), "interrupted": True}
                for task in run.tasks:
                    if task.status == "running":
                        task.status = "failed"
                        task.error = "interrupted by server restart"
                        task.finished_at = now
                    elif task.status == "pending":
                        task.status = "skipped"
                        task.error = "interrupted by server restart"
            session.commit()
        if not stale_ids:
            return 0
        for run_id in stale_ids:
            log_path = self.settings.runs_dir / run_id / "gateway" / "egress.jsonl"
            with contextlib.suppress(Exception), self.session_factory() as session:
                import_egress_log(session, run_id, log_path)
            with contextlib.suppress(Exception):
                analyze_run(self.session_factory, self.settings, run_id, actor="recovery")
            with contextlib.suppress(Exception), self.session_factory() as session:
                allowed, denied = egress_counts(session, run_id)
                evidence_count = int(
                    session.scalar(
                        select(func.count()).select_from(Evidence).where(Evidence.run_id == run_id)
                    )
                    or 0
                )
                stale_run = session.get(Run, run_id)
                if stale_run is not None:
                    stale_run.summary = {
                        **(stale_run.summary or {}),
                        "egress_allowed": allowed,
                        "egress_denied": denied,
                        "evidence_count": evidence_count,
                    }
                    session.commit()
        with contextlib.suppress(dk.DockerError):
            if dk.docker_available(self.settings)[0]:
                dk.cleanup_orphaned_runtime(self.settings)
        return len(stale_ids)

    # ------------------------------------------------------------------ thread

    def _thread_entry(self, run_id: str) -> None:
        try:
            self._execute_run(run_id)
        finally:
            with self._lock:
                self._threads.pop(run_id, None)
                self._cancelled.discard(run_id)

    def _is_cancelled(self, run_id: str) -> bool:
        with self._lock:
            if run_id in self._cancelled:
                return True
        with self.session_factory() as session:
            run = session.get(Run, run_id)
            return bool(run is not None and run.cancel_requested)

    def _execute_run(self, run_id: str) -> None:
        settings = self.settings
        started = time.monotonic()
        short = run_id.replace("-", "")[:10]
        internal_net = f"atrei-run-{short}-int"
        gateway_name = f"atrei-run-{short}-gw"
        run_dir = settings.runs_dir / run_id
        gateway_dir = run_dir / "gateway"
        tasks_dir = run_dir / "tasks"
        setup_started = False
        try:
            with self.session_factory() as session:
                run = session.get(Run, run_id)
                if run is None or run.status in TERMINAL_RUN_STATUSES:
                    return
                if run.cancel_requested:
                    self._finalize_run(run_id, "cancelled", None, started)
                    return
                engagement = session.get(Engagement, run.engagement_id)
                if engagement is None:
                    raise _RunFailure("Engagement no longer exists")
                run.status = "running"
                run.started_at = run.started_at or utcnow()
                session.commit()
                task_ids = [task.id for task in run.tasks]
                gateway_config = self._make_gateway_config(engagement, run_id)
                allowed_ports = list(engagement.allowed_ports or [])
                rate_limit = float(engagement.rate_limit_rps)
                actor = run.created_by or "system"
            self.audit.record(
                "runtime",
                "run.started",
                subject=run_id,
                details={"tasks": len(task_ids), "actor": actor},
            )

            # Run directory layout (host side):
            #   <run_dir>/gateway.json          -> /opt/atrei/gateway.json (ro)
            #   <run_dir>/gateway/egress.jsonl  -> /var/log/atrei/egress.jsonl (rw)
            #   <run_dir>/tasks/<task>.stdout.txt / .stderr.txt
            run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            tasks_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            gateway_dir.mkdir(parents=True, exist_ok=True)
            gateway_dir.chmod(0o755)
            log_path = gateway_dir / "egress.jsonl"
            log_path.touch(exist_ok=True)
            log_path.chmod(0o666)
            config_path = run_dir / "gateway.json"
            config_path.write_text(
                json.dumps(gateway_config.model_dump(mode="json"), indent=2), encoding="utf-8"
            )
            config_path.chmod(0o644)

            dk.ensure_egress_network(settings)
            with contextlib.suppress(dk.DockerError):
                dk.remove_network(settings, internal_net)
            dk.create_internal_network(settings, internal_net, run_id)
            setup_started = True
            self._start_gateway(gateway_name, internal_net, config_path, gateway_dir, run_id)
            gateway_ip = dk.inspect_network_ip(settings, gateway_name, internal_net)
            connected = dk.run_docker(
                settings,
                ["network", "connect", settings.egress_network, gateway_name],
                timeout=30,
            )
            if connected.returncode != 0:
                raise _RunFailure(
                    f"could not attach egress gateway to the outbound network: {_tail(connected)}"
                )

            for index, task_id in enumerate(task_ids):
                if self._is_cancelled(run_id):
                    break
                with self.session_factory() as session:
                    task = session.get(RunTask, task_id)
                    if task is None or task.status != "pending":
                        continue
                    tool = task.tool
                    target = task.target
                    engagement = session.get(Engagement, run.engagement_id)
                    denial = self._task_policy_denial(
                        engagement, tool, target, approved=bool(task.approval_granted)
                    )
                    if denial is not None:
                        task.status = "failed"
                        task.error = denial
                        task.finished_at = utcnow()
                        session.commit()
                        continue
                    spec = TOOL_SPECS.get(tool)
                    if spec is None:
                        task.status = "failed"
                        task.error = f"tool '{tool}' has no sandbox adapter"
                        task.finished_at = utcnow()
                        session.commit()
                        continue
                    try:
                        invocation = build_invocation(
                            tool,
                            target,
                            gateway_ip=gateway_ip,
                            rate_limit_rps=rate_limit,
                            allowed_ports=allowed_ports,
                            gateway_port=GATEWAY_PROXY_PORT,
                        )
                    except ValueError as exc:
                        task.status = "failed"
                        task.error = f"invalid task invocation: {exc}"
                        task.finished_at = utcnow()
                        session.commit()
                        continue
                    task.status = "running"
                    task.started_at = utcnow()
                    session.commit()

                if self._is_cancelled(run_id):
                    break
                worker_name = f"atrei-run-{short}-w{index:02d}"
                proxy_url = f"http://{gateway_ip}:{GATEWAY_PROXY_PORT}"
                result = self._run_worker(
                    worker_name=worker_name,
                    run_id=run_id,
                    internal_net=internal_net,
                    gateway_ip=gateway_ip,
                    proxy_url=proxy_url,
                    tool=invocation.tool,
                    argv=invocation.argv,
                    timeout_seconds=invocation.timeout_seconds,
                )
                self._store_task_result(
                    task_id=task_id,
                    tasks_dir=tasks_dir,
                    tool=tool,
                    timeout_seconds=invocation.timeout_seconds,
                    result=result,
                )

            cancelled = self._is_cancelled(run_id)
            if cancelled:
                self._finalize_run(run_id, "cancelled", None, started)
            else:
                with self.session_factory() as session:
                    failed_count = int(
                        session.scalar(
                            select(func.count())
                            .select_from(RunTask)
                            .where(RunTask.run_id == run_id, RunTask.status == "failed")
                        )
                        or 0
                    )
                if failed_count:
                    self._finalize_run(
                        run_id,
                        "failed",
                        f"{failed_count} task(s) failed; inspect the task errors for details",
                        started,
                    )
                else:
                    self._finalize_run(run_id, "succeeded", None, started)
        except _RunFailure as exc:
            self._finalize_run(run_id, "failed", str(exc), started)
        except dk.DockerError as exc:
            self._finalize_run(run_id, "failed", f"Docker runtime error: {exc}", started)
        except Exception as exc:  # pragma: no cover - defensive: never leave a run stuck
            self._finalize_run(
                run_id, "failed", f"runtime error: {type(exc).__name__}: {exc}", started
            )
        finally:
            if setup_started:
                with contextlib.suppress(dk.DockerError):
                    dk.remove_containers_for_run(settings, run_id)
                with contextlib.suppress(dk.DockerError):
                    dk.remove_network(settings, internal_net)
            # Safety net: if anything above prevented finalization, mark the run failed.
            with contextlib.suppress(Exception):
                self._finalize_run(run_id, "failed", "run ended without a result", started)

    # ------------------------------------------------------------------ gateway

    def _make_gateway_config(self, engagement: Engagement, run_id: str) -> GatewayConfig:
        scope = scope_spec_from_engagement(engagement)
        base: dict[str, Any] = {
            "rate_limit_rps": max(0.1, min(1000.0, float(engagement.rate_limit_rps))),
            "passive_source_hosts": self.settings.parsed_passive_source_hosts,
        }
        base.update(self.gateway_overrides)
        # These fields are authoritative from the engagement and can never be overridden.
        base.update(
            {
                "engagement_id": engagement.id,
                "scope": scope,
                "engagement_status": engagement.status,
                "valid_from": engagement.valid_from,
                "valid_until": engagement.valid_until,
                "log_path": "/var/log/atrei/egress.jsonl",
            }
        )
        del run_id
        return GatewayConfig.model_validate(base)

    def _start_gateway(
        self,
        gateway_name: str,
        internal_net: str,
        config_path: Path,
        gateway_dir: Path,
        run_id: str,
    ) -> None:
        settings = self.settings
        completed = dk.run_docker(
            settings,
            [
                "run",
                "-d",
                "--name",
                gateway_name,
                "--label",
                "atrei.managed=true",
                "--label",
                f"atrei.run={run_id}",
                "--label",
                "atrei.role=gateway",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=16m",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--memory",
                "256m",
                "--cpus",
                "0.5",
                "--pids-limit",
                "64",
                "--user",
                "10001:10001",
                "-v",
                f"{config_path}:/opt/atrei/gateway.json:ro",
                "-v",
                f"{gateway_dir}:/var/log/atrei:rw",
                "--network",
                internal_net,
                settings.gateway_image,
                "--config",
                "/opt/atrei/gateway.json",
            ],
            timeout=60,
        )
        if completed.returncode != 0:
            raise _RunFailure(f"failed to start egress gateway: {_tail(completed)}")

        deadline = time.monotonic() + _GATEWAY_START_TIMEOUT
        while time.monotonic() < deadline:
            health = dk.container_health(settings, gateway_name)
            if health == "healthy":
                return
            if health in {"exited", "dead", "unhealthy", "missing"}:
                logs = dk.container_logs(settings, gateway_name)
                raise _RunFailure(
                    f"egress gateway failed to become ready ({health}): {logs or 'no logs'}"
                )
            time.sleep(0.2)
        logs = dk.container_logs(settings, gateway_name)
        raise _RunFailure(
            f"egress gateway did not become healthy within {_GATEWAY_START_TIMEOUT:.0f}s: "
            f"{logs or 'no logs'}"
        )

    # ------------------------------------------------------------------ workers

    def _run_worker(
        self,
        *,
        worker_name: str,
        run_id: str,
        internal_net: str,
        gateway_ip: str,
        proxy_url: str,
        tool: str,
        argv: list[str],
        timeout_seconds: int,
    ) -> WorkerResult:
        settings = self.settings
        payload = json.dumps(
            {"tool": tool, "argv": argv, "timeout_seconds": timeout_seconds},
            separators=(",", ":"),
        )
        command = [
            settings.docker_bin,
            "run",
            "--rm",
            "--name",
            worker_name,
            "--label",
            "atrei.managed=true",
            "--label",
            f"atrei.run={run_id}",
            "--label",
            "atrei.role=worker",
            "--network",
            internal_net,
            "--dns",
            gateway_ip,
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--memory",
            "512m",
            "--cpus",
            "1",
            "--pids-limit",
            "128",
            "--user",
            "10001:10001",
            "-e",
            f"HTTP_PROXY={proxy_url}",
            "-e",
            f"HTTPS_PROXY={proxy_url}",
            "-e",
            f"http_proxy={proxy_url}",
            "-e",
            f"https_proxy={proxy_url}",
            "-e",
            "ALL_PROXY=",
            "-e",
            "NO_PROXY=",
            "-i",
            settings.worker_image,
        ]
        started = time.monotonic()
        try:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        except FileNotFoundError as exc:
            raise _RunFailure("Docker CLI not found while starting a worker") from exc
        hard_timeout = timeout_seconds + _WORKER_HARD_TIMEOUT_EXTRA
        timed_out = False
        try:
            out, err = proc.communicate(input=payload, timeout=hard_timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            with contextlib.suppress(dk.DockerError):
                dk.run_docker(settings, ["rm", "-f", worker_name], timeout=20)
            try:
                out, err = proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
        duration_ms = int((time.monotonic() - started) * 1000)
        if timed_out:
            return WorkerResult(
                exit_code=None,
                timed_out=True,
                stdout=out or "",
                stderr=err or "",
                error=f"worker exceeded hard timeout of {hard_timeout}s",
                duration_ms=duration_ms,
            )
        parsed = _parse_worker_output(out or "")
        if parsed is None:
            detail = (err or "").strip()[-300:] or f"exit code {proc.returncode}"
            return WorkerResult(
                exit_code=proc.returncode,
                timed_out=False,
                stdout="",
                stderr=err or "",
                error=f"worker returned no valid result ({detail})",
                duration_ms=duration_ms,
            )
        if parsed.get("error"):
            return WorkerResult(
                exit_code=None,
                timed_out=False,
                stdout="",
                stderr=err or "",
                error=str(parsed["error"]),
                duration_ms=duration_ms,
            )
        exit_code = parsed.get("exit_code")
        return WorkerResult(
            exit_code=exit_code if isinstance(exit_code, int) else None,
            timed_out=bool(parsed.get("timed_out")),
            stdout=str(parsed.get("stdout") or ""),
            stderr=str(parsed.get("stderr") or ""),
            duration_ms=int(parsed.get("duration_ms") or duration_ms),
        )

    def _task_policy_denial(
        self, engagement: Engagement | None, tool: str, target: str, *, approved: bool = False
    ) -> str | None:
        if engagement is None:
            return "engagement no longer exists"
        allowed = {str(value).strip().lower() for value in (engagement.allowed_tools or [])}
        if tool not in allowed:
            return f"tool '{tool}' is no longer allowed by the engagement"
        spec = TOOL_SPECS.get(tool)
        if spec is None:
            return f"tool '{tool}' is not available in the sandbox runtime"
        action = Action(tool=tool, action_class=spec.action_class, target=target)
        decision = self.policy_engine.evaluate(action, policy_context_from_engagement(engagement))
        if decision.verdict == Verdict.ALLOW:
            return None
        if approved and decision.verdict == Verdict.ASK:
            # The operator explicitly approved this ASK-level action in the approval queue.
            return None
        return f"policy blocked task at runtime: {decision.reason} ({decision.rule_id})"

    def _store_task_result(
        self,
        *,
        task_id: str,
        tasks_dir: Path,
        tool: str,
        timeout_seconds: int,
        result: WorkerResult,
    ) -> None:
        stdout_path = tasks_dir / f"{task_id}.stdout.txt"
        stderr_path = tasks_dir / f"{task_id}.stderr.txt"
        with contextlib.suppress(OSError):
            stdout_path.write_text(result.stdout[:_MAX_STORED_OUTPUT], encoding="utf-8")
            stderr_path.write_text(result.stderr[:_MAX_STORED_OUTPUT], encoding="utf-8")

        error = result.error
        if error is None and result.timed_out:
            error = f"timed out after {timeout_seconds}s"
        if error is None and result.exit_code not in (0, None):
            detail = next((line for line in result.stderr.splitlines() if line.strip()), "")
            error = f"tool exited with code {result.exit_code}" + (
                f": {detail[:200]}" if detail else ""
            )
        status = "done" if error is None else "failed"
        parsed = parse_output(tool, result.stdout)
        summary: dict[str, Any] = {
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "duration_ms": result.duration_ms,
            "result": parsed,
        }
        with self.session_factory() as session:
            task = session.get(RunTask, task_id)
            if task is None:
                return
            task.status = status
            task.exit_code = result.exit_code
            task.timed_out = result.timed_out
            task.summary = summary
            task.output_path = f"tasks/{task_id}.stdout.txt"
            task.error = error
            task.finished_at = utcnow()
            session.commit()

    # ------------------------------------------------------------------ finalization

    def _finalize_run(
        self, run_id: str, status: str, error: str | None, started_monotonic: float
    ) -> None:
        now = utcnow()
        run_dir = self.settings.runs_dir / run_id
        log_path = run_dir / "gateway" / "egress.jsonl"
        with self.session_factory() as session:
            existing = session.get(Run, run_id)
            if existing is None or existing.status in TERMINAL_RUN_STATUSES:
                return

        # Turn captured tool output into redacted evidence and findings before the run becomes
        # terminal. Analysis problems must never prevent finalization.
        analysis: AnalysisSummary | None = None
        analysis_error: str | None = None
        try:
            analysis = analyze_run(self.session_factory, self.settings, run_id, actor="runtime")
        except Exception as exc:  # pragma: no cover - defensive
            analysis_error = f"{type(exc).__name__}: {exc}"[:300]

        final_status = status
        final_error = error
        counts: dict[str, Any] = {}
        with self.session_factory() as session:
            run = session.get(Run, run_id)
            if run is None or run.status in TERMINAL_RUN_STATUSES:
                return
            if run.cancel_requested and final_status == "succeeded":
                final_status = "cancelled"
            try:
                import_egress_log(session, run_id, log_path)
            except Exception:
                session.rollback()
            allowed, denied = egress_counts(session, run_id)
            evidence_count = int(
                session.scalar(
                    select(func.count()).select_from(Evidence).where(Evidence.run_id == run_id)
                )
                or 0
            )
            for task in run.tasks:
                if task.status == "running":
                    task.status = "failed"
                    task.error = task.error or (
                        "run cancelled" if final_status == "cancelled" else "task interrupted"
                    )
                    task.finished_at = now
                elif task.status == "pending":
                    task.status = "skipped"
                    task.error = "run cancelled" if final_status == "cancelled" else "not executed"
            tasks = list(run.tasks)
            done = sum(1 for task in tasks if task.status == "done")
            failed = sum(1 for task in tasks if task.status == "failed")
            skipped = sum(1 for task in tasks if task.status == "skipped")
            counts = {
                "tasks_total": len(tasks),
                "tasks_done": done,
                "tasks_failed": failed,
                "tasks_skipped": skipped,
                "egress_allowed": allowed,
                "egress_denied": denied,
                "evidence_count": evidence_count,
                "findings_new": analysis.findings_created if analysis is not None else 0,
                "duration_ms": int((time.monotonic() - started_monotonic) * 1000),
            }
            if analysis_error:
                counts["analysis_error"] = analysis_error
            run.status = final_status
            run.error = final_error
            run.finished_at = now
            run.summary = {**(run.summary or {}), **counts}
            session.commit()
        with contextlib.suppress(Exception):
            self.audit.record(
                "runtime",
                "run.finished",
                subject=run_id,
                details={
                    "status": final_status,
                    "error": final_error,
                    **counts,
                },
            )


def _parse_worker_output(stdout: str) -> dict[str, Any] | None:
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if not lines:
        return None
    for line in reversed(lines):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return None
