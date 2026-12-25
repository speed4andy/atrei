"""Docker CLI wrapper tests (no Docker daemon: subprocess is simulated)."""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from atrei.config import Settings
from atrei.runtime import docker as dk


class FakeDocker:
    """Records docker CLI calls and answers them from a handler."""

    def __init__(self, handler: Callable[[list[str]], Any]) -> None:
        self.handler = handler
        self.calls: list[list[str]] = []

    def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert isinstance(command, list)
        self.calls.append(command)
        args = command[1:]
        answer = self.handler(args)
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, subprocess.CompletedProcess):
            return answer
        return subprocess.CompletedProcess(command, 0, stdout=str(answer), stderr="")


def _completed(args: list[str], code: int = 0, out: str = "", err: str = "") -> Any:
    return subprocess.CompletedProcess(args, code, stdout=out, stderr=err)


@pytest.fixture
def docker(monkeypatch: pytest.MonkeyPatch) -> Callable[[Callable[[list[str]], Any]], FakeDocker]:
    monkeypatch.setattr(dk.shutil, "which", lambda name: f"/usr/bin/{name}")

    def _install(handler: Callable[[list[str]], Any]) -> FakeDocker:
        fake = FakeDocker(handler)
        monkeypatch.setattr(dk.subprocess, "run", fake)
        return fake

    return _install


def test_run_docker_wraps_os_errors(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    def raise_missing(*args: Any, **kwargs: Any) -> Any:
        raise FileNotFoundError("docker")

    monkeypatch.setattr(dk.subprocess, "run", raise_missing)
    with pytest.raises(dk.DockerError, match="Docker CLI not found"):
        dk.run_docker(settings, ["ps"])

    def raise_timeout(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(["docker", "ps"], 1)

    monkeypatch.setattr(dk.subprocess, "run", raise_timeout)
    with pytest.raises(dk.DockerError, match="docker ps timed out"):
        dk.run_docker(settings, ["ps"], timeout=1.0)

    def raise_os(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError("denied")

    monkeypatch.setattr(dk.subprocess, "run", raise_os)
    with pytest.raises(dk.DockerError, match="could not run Docker CLI"):
        dk.run_docker(settings, ["ps"])


def test_docker_available_reports_missing_cli_and_daemon(
    monkeypatch: pytest.MonkeyPatch, settings: Settings
) -> None:
    monkeypatch.setattr(dk.shutil, "which", lambda name: None)
    available, detail = dk.docker_available(settings)
    assert available is False and "not found on PATH" in detail

    monkeypatch.setattr(dk.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(
        dk.subprocess,
        "run",
        lambda *a, **k: _completed(["version"], 1, err="Cannot connect to the Docker daemon"),
    )
    available, detail = dk.docker_available(settings)
    assert available is False and "not reachable" in detail and "Cannot connect" in detail

    monkeypatch.setattr(
        dk.subprocess, "run", lambda *a, **k: _completed(["version"], 0, out="29.5.2\n")
    )
    assert dk.docker_available(settings) == (True, "29.5.2")


def test_ensure_egress_network_creates_only_when_missing(docker: Any, settings: Settings) -> None:
    fake = docker(lambda args: _completed(args, 0) if args[:2] == ["network", "inspect"] else "")
    assert dk.ensure_egress_network(settings) == settings.egress_network
    assert [call[1:] for call in fake.calls] == [["network", "inspect", "atrei-egress"]]

    def handler(args: list[str]) -> Any:
        if args[:2] == ["network", "inspect"]:
            return _completed(args, 1, err="Error: No such network: atrei-egress")
        return _completed(args, 0)

    fake = docker(handler)
    assert dk.ensure_egress_network(settings) == "atrei-egress"
    create = fake.calls[1]
    assert create[1:4] == ["network", "create", "--driver"]
    assert "bridge" in create and "atrei.managed=true" in create
    assert "atrei.role=egress" in create and create[-1] == "atrei-egress"


def test_ensure_egress_network_tolerates_race_and_reports_failure(
    docker: Any, settings: Settings
) -> None:
    def race(args: list[str]) -> Any:
        if args[:2] == ["network", "inspect"]:
            return _completed(args, 1)
        return _completed(args, 1, err="network with name atrei-egress already exists")

    docker(race)
    assert dk.ensure_egress_network(settings) == "atrei-egress"

    def broken(args: list[str]) -> Any:
        if args[:2] == ["network", "inspect"]:
            return _completed(args, 1)
        return _completed(args, 1, err="permission denied")

    docker(broken)
    with pytest.raises(dk.DockerError, match="could not create egress network"):
        dk.ensure_egress_network(settings)


def test_internal_network_and_removal(
    docker: Any, monkeypatch: pytest.MonkeyPatch, settings: Settings
) -> None:
    fake = docker(lambda args: _completed(args, 0))
    dk.create_internal_network(settings, "atrei-run-abc-int", "run-1")
    args = fake.calls[0][1:]
    assert args[:2] == ["network", "create"] and "--internal" in args
    assert "atrei.run=run-1" in args and "atrei.role=run-network" in args
    assert args[-1] == "atrei-run-abc-int"

    docker(lambda args: _completed(args, 1, err="boom"))
    with pytest.raises(dk.DockerError, match="could not create per-run network"):
        dk.create_internal_network(settings, "atrei-run-abc-int", "run-1")

    sleeps: list[float] = []
    monkeypatch.setattr(dk.time, "sleep", sleeps.append)
    attempts: list[list[str]] = []

    def removals(args: list[str]) -> Any:
        attempts.append(args)
        return _completed(args, 1, err="network is in use")

    fake = docker(removals)
    dk.remove_network(settings, "atrei-run-abc-int")
    assert len(fake.calls) == 3 and len(sleeps) == 2

    fake = docker(lambda args: _completed(args, 1, err="no such network"))
    dk.remove_network(settings, "missing")
    assert len(fake.calls) == 1


def test_container_cleanup_and_removal(docker: Any, settings: Settings) -> None:
    def handler(args: list[str]) -> Any:
        if args[0] == "ps" and any("atrei.run=run-1" in part for part in args):
            return "id-1\nid-2\n"
        if args[0] == "ps":
            return "managed-1\n"
        if args[0] == "network" and args[1] == "ls":
            return "net-1\n"
        return ""

    fake = docker(handler)
    dk.remove_containers_for_run(settings, "run-1")
    assert fake.calls[0][1:] == ["ps", "-aq", "--filter", "label=atrei.run=run-1"]
    assert fake.calls[1][1:] == ["rm", "-f", "id-1", "id-2"]

    fake = docker(handler)
    dk.cleanup_orphaned_runtime(settings)
    commands = [call[1:] for call in fake.calls]
    assert ["ps", "-aq", "--filter", "label=atrei.managed=true"] in commands
    assert ["rm", "-f", "managed-1"] in commands
    assert any("network" in cmd and "ls" in cmd for cmd in commands)
    assert ["network", "rm", "net-1"] in commands

    # Nothing to remove -> no rm commands.
    fake = docker(lambda args: "")
    dk.remove_containers_for_run(settings, "run-1")
    dk.cleanup_orphaned_runtime(settings)
    assert all("rm" not in call[1:] for call in fake.calls)


def test_inspect_network_ip_and_health(docker: Any, settings: Settings) -> None:
    docker(lambda args: "172.30.0.2\n")
    assert dk.inspect_network_ip(settings, "gw", "net") == "172.30.0.2"

    docker(lambda args: "not-an-ip\n")
    with pytest.raises(dk.DockerError, match="has no IP address"):
        dk.inspect_network_ip(settings, "gw", "net")

    docker(lambda args: "fd00::2\n")
    with pytest.raises(dk.DockerError, match="non-IPv4"):
        dk.inspect_network_ip(settings, "gw", "net")

    docker(lambda args: _completed(args, 1, err="No such object"))
    with pytest.raises(dk.DockerError, match="could not inspect container"):
        dk.inspect_network_ip(settings, "gw", "net")

    docker(
        lambda args: (
            _completed(args, 0, out="healthy\n")
            if args[0] == "inspect"
            else _completed(args, 0, out="out-line\n", err="err-line\n")
        )
    )
    assert dk.container_health(settings, "gw") == "healthy"
    logs = dk.container_logs(settings, "gw")
    assert "out-line" in logs and "err-line" in logs
    docker(lambda args: _completed(args, 1))
    assert dk.container_health(settings, "gw") == "missing"


def test_build_images_and_failures(docker: Any, settings: Settings) -> None:
    fake = docker(lambda args: _completed(args, 0))
    assert dk.build_images(settings) == {
        settings.worker_image: "built",
        settings.gateway_image: "built",
    }
    assert len(fake.calls) == 2
    assert any(str(arg).endswith("docker/worker/Dockerfile") for arg in fake.calls[0])
    assert any(str(arg).endswith("docker/gateway/Dockerfile") for arg in fake.calls[1])
    assert settings.worker_image in fake.calls[0]
    assert str(dk.repo_root()) in fake.calls[0]

    fake = docker(lambda args: _completed(args, 0))
    assert dk.build_images(settings, gateway=False) == {settings.worker_image: "built"}
    assert len(fake.calls) == 1

    docker(lambda args: _completed(args, 1, err="step 1\nstep 2 failed\n"))
    with pytest.raises(dk.DockerError, match="worker image build failed"):
        dk.build_images(settings, worker=True, gateway=False)

    def gateway_fails(args: list[str]) -> Any:
        if any(str(arg).endswith("docker/gateway/Dockerfile") for arg in args):
            return _completed(args, 1, err="gateway boom")
        return _completed(args, 0)

    docker(gateway_fails)
    with pytest.raises(dk.DockerError, match="gateway image build failed"):
        dk.build_images(settings)


def test_build_images_from_installed_package_layout(
    docker: Any,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """An installed wheel has no repository checkout; bundled assets form the build context."""
    monkeypatch.setattr(dk, "repo_root", lambda: tmp_path / "missing-checkout")
    assets = tmp_path / "assets"
    (assets / "docker" / "worker").mkdir(parents=True)
    (assets / "docker" / "gateway").mkdir(parents=True)
    (assets / "docker" / "worker" / "Dockerfile").write_text("FROM scratch\n")
    (assets / "docker" / "gateway" / "Dockerfile").write_text("FROM scratch\n")
    (assets / "pyproject.toml").write_text("[project]\nname = 'atrei'\n")
    (assets / "README.md").write_text("readme\n")
    (assets / "LICENSE").write_text("MIT\n")
    monkeypatch.setattr(dk, "RUNTIME_ASSETS_DIR", assets)
    seen: list[Path] = []

    def handler(args: list[str]) -> Any:
        context = Path(args[-1])
        assert (context / "src" / "atrei" / "__init__.py").is_file()
        assert (context / "pyproject.toml").is_file()
        assert (context / "docker" / "worker" / "Dockerfile").is_file()
        seen.append(context)
        return _completed(args, 0)

    docker(handler)
    assert dk.build_images(settings) == {
        settings.worker_image: "built",
        settings.gateway_image: "built",
    }
    assert len(seen) == 2 and seen[0] == seen[1]
    assert not seen[0].exists(), "temporary build context should be cleaned up"

    monkeypatch.setattr(dk, "RUNTIME_ASSETS_DIR", tmp_path / "no-assets")
    with pytest.raises(dk.DockerError, match="Docker build files were not found"):
        dk.build_images(settings)


def test_runtime_status_and_preflight(docker: Any, settings: Settings) -> None:
    def ready(args: list[str]) -> Any:
        if args[0] == "version":
            return _completed(args, 0, out="29.5.2")
        return _completed(args, 0)

    docker(ready)
    status = dk.runtime_status(settings)
    assert status.ready is True and status.notes == []
    payload = status.as_dict()
    assert payload["images"]["worker"]["present"] is True  # type: ignore[index]
    assert payload["egress_network"]["present"] is True  # type: ignore[index]
    assert dk.preflight(settings) is None

    def missing(args: list[str]) -> Any:
        if args[0] == "version":
            return _completed(args, 0, out="29.5.2")
        return _completed(args, 1, err="not found")

    docker(missing)
    status = dk.runtime_status(settings)
    assert status.ready is False
    assert status.worker_present is False and status.gateway_present is False
    assert any("runtime build" in note for note in status.notes)
    message = dk.preflight(settings)
    assert message is not None and "runtime build" in message and settings.worker_image in message

    docker(lambda args: _completed(args, 1, err="Cannot connect to the Docker daemon"))
    status = dk.runtime_status(settings)
    assert status.docker_available is False and status.ready is False
    assert status.as_dict()["ready"] is False
