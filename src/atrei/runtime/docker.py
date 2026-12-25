"""Thin, shell-free wrappers around the Docker CLI.

ATREI deliberately does not depend on the Docker Python SDK: every container, network and image
operation goes through ``docker`` with an explicit argument list, which keeps the runtime easy
to audit and to run on Docker Desktop / Colima / Podman-compatible CLIs.
"""

from __future__ import annotations

import contextlib
import ipaddress
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from atrei.config import Settings

EGRESS_NETWORK_LABEL = "atrei.role=egress"
RUN_LABEL_PREFIX = "atrei.run"

PACKAGE_DIR = Path(__file__).resolve().parents[1]
RUNTIME_ASSETS_DIR = PACKAGE_DIR / "runtime_assets"


class DockerError(RuntimeError):
    """Raised when a Docker CLI operation fails or the daemon is unavailable."""


def repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _has_dockerfiles(root: Path) -> bool:
    return (root / "docker" / "worker" / "Dockerfile").is_file() and (
        root / "docker" / "gateway" / "Dockerfile"
    ).is_file()


@contextlib.contextmanager
def build_context() -> Iterator[Path]:
    """Yield the Docker build context root used by :func:`build_images`.

    Source checkouts (including editable installs and the test suite) build from the repository
    root. Installed wheels and sdists carry a self-contained copy of the Dockerfiles, worker
    files, project metadata and built console under ``atrei/runtime_assets``; for those, a
    temporary context is assembled with the installed package source, which the gateway image's
    ``pip install .`` needs.
    """
    root = repo_root()
    if _has_dockerfiles(root):
        yield root
        return
    if not _has_dockerfiles(RUNTIME_ASSETS_DIR):
        raise DockerError(
            "Docker build files were not found; run ATREI from a source checkout or install the "
            "release package that bundles the runtime assets"
        )
    temp = Path(tempfile.mkdtemp(prefix="atrei-build-"))
    try:
        shutil.copytree(RUNTIME_ASSETS_DIR, temp, dirs_exist_ok=True)
        shutil.copytree(
            PACKAGE_DIR,
            temp / "src" / "atrei",
            ignore=shutil.ignore_patterns(
                "__pycache__", "*.pyc", "*.pyo", ".DS_Store", "webui", "runtime_assets"
            ),
            dirs_exist_ok=True,
        )
        yield temp
    finally:
        shutil.rmtree(temp, ignore_errors=True)


def run_docker(
    settings: Settings,
    args: list[str],
    *,
    input_text: str | None = None,
    timeout: float = 60.0,
) -> subprocess.CompletedProcess[str]:
    command = [settings.docker_bin, *args]
    try:
        return subprocess.run(
            command,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise DockerError(
            "Docker CLI not found. Install Docker (or Colima) and make sure 'docker' is on PATH."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        verb = args[0] if args else "command"
        raise DockerError(f"docker {verb} timed out after {timeout:.0f}s") from exc
    except OSError as exc:
        raise DockerError(f"could not run Docker CLI: {exc}") from exc


def _run_checked(
    settings: Settings,
    args: list[str],
    *,
    timeout: float = 60.0,
    what: str,
) -> str:
    completed = run_docker(settings, args, timeout=timeout)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip().splitlines()
        tail = detail[-1] if detail else f"exit code {completed.returncode}"
        raise DockerError(f"{what} failed: {tail}")
    return completed.stdout.strip()


def _error_tail(completed: subprocess.CompletedProcess[str], limit: int = 3) -> str:
    text = (completed.stderr or completed.stdout or "").strip()
    lines = [line for line in text.splitlines() if line.strip()]
    return " | ".join(lines[-limit:]) if lines else f"exit code {completed.returncode}"


def docker_available(settings: Settings) -> tuple[bool, str]:
    """Return ``(available, detail)`` where detail is the server version or an error."""
    if shutil.which(settings.docker_bin) is None:
        return False, (
            f"Docker CLI '{settings.docker_bin}' not found on PATH. Install Docker or Colima "
            "to run sandboxed scans."
        )
    completed = run_docker(settings, ["version", "--format", "{{.Server.Version}}"], timeout=10)
    if completed.returncode != 0:
        return False, (
            "Docker daemon is not reachable. Start Docker Desktop or Colima "
            f"({_error_tail(completed)})."
        )
    version = completed.stdout.strip() or "unknown"
    return True, version


def image_present(settings: Settings, image: str) -> bool:
    completed = run_docker(settings, ["image", "inspect", image], timeout=15)
    return completed.returncode == 0


def ensure_egress_network(settings: Settings) -> str:
    """Create the shared outbound bridge network if it does not exist yet."""
    name = settings.egress_network
    inspect = run_docker(settings, ["network", "inspect", name], timeout=15)
    if inspect.returncode == 0:
        return name
    create = run_docker(
        settings,
        [
            "network",
            "create",
            "--driver",
            "bridge",
            "--label",
            "atrei.managed=true",
            "--label",
            EGRESS_NETWORK_LABEL,
            name,
        ],
        timeout=30,
    )
    if create.returncode != 0 and "already exists" not in (create.stderr or "").lower():
        raise DockerError(f"could not create egress network '{name}': {_error_tail(create)}")
    return name


def create_internal_network(settings: Settings, name: str, run_id: str) -> None:
    create = run_docker(
        settings,
        [
            "network",
            "create",
            "--internal",
            "--label",
            "atrei.managed=true",
            "--label",
            f"{RUN_LABEL_PREFIX}={run_id}",
            "--label",
            "atrei.role=run-network",
            name,
        ],
        timeout=30,
    )
    if create.returncode != 0:
        raise DockerError(f"could not create per-run network '{name}': {_error_tail(create)}")


def remove_network(settings: Settings, name: str) -> None:
    for attempt in range(3):
        completed = run_docker(settings, ["network", "rm", name], timeout=20)
        if completed.returncode == 0 or "no such network" in (completed.stderr or "").lower():
            return
        if attempt < 2:
            time.sleep(0.4 * (attempt + 1))


def _container_ids(
    settings: Settings, *, run_id: str | None = None, managed: bool = False
) -> list[str]:
    args = ["ps", "-aq"]
    if managed:
        args += ["--filter", "label=atrei.managed=true"]
    if run_id:
        args += ["--filter", f"label={RUN_LABEL_PREFIX}={run_id}"]
    completed = run_docker(settings, args, timeout=20)
    if completed.returncode != 0:
        return []
    return [line.strip() for line in completed.stdout.splitlines() if line.strip()]


def remove_containers_for_run(settings: Settings, run_id: str) -> None:
    """Force-remove every gateway/worker container belonging to a run (best effort)."""
    ids = _container_ids(settings, run_id=run_id)
    if not ids:
        return
    run_docker(settings, ["rm", "-f", *ids], timeout=45)


def cleanup_orphaned_runtime(settings: Settings) -> None:
    """Remove containers and per-run networks left behind by a crashed server process."""
    ids = _container_ids(settings, managed=True)
    # Only gateway/worker containers are labelled atrei.managed=true; networks are not listed
    # by `docker ps`.
    if ids:
        run_docker(settings, ["rm", "-f", *ids], timeout=45)
    listed = run_docker(
        settings,
        [
            "network",
            "ls",
            "-q",
            "--filter",
            "label=atrei.managed=true",
            "--filter",
            "label=atrei.role=run-network",
        ],
        timeout=20,
    )
    if listed.returncode == 0:
        networks = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
        if networks:
            run_docker(settings, ["network", "rm", *networks], timeout=30)


def inspect_network_ip(settings: Settings, container: str, network: str) -> str:
    """Return the IPv4 address of ``container`` on ``network`` (validated as an IP)."""
    template = f'{{{{(index .NetworkSettings.Networks "{network}").IPAddress}}}}'
    completed = run_docker(settings, ["inspect", "-f", template, container], timeout=15)
    if completed.returncode != 0:
        raise DockerError(f"could not inspect container '{container}': {_error_tail(completed)}")
    value = completed.stdout.strip()
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise DockerError(
            f"container '{container}' has no IP address on network '{network}'"
        ) from exc
    if ip.version != 4:
        raise DockerError(f"container '{container}' received a non-IPv4 address on '{network}'")
    return str(ip)


def container_health(settings: Settings, container: str) -> str:
    template = "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}"
    completed = run_docker(settings, ["inspect", "-f", template, container], timeout=10)
    if completed.returncode != 0:
        return "missing"
    return completed.stdout.strip() or "unknown"


def container_logs(settings: Settings, container: str, *, tail: int = 20) -> str:
    completed = run_docker(settings, ["logs", "--tail", str(tail), container], timeout=15)
    text = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
    return text.strip()[-2000:]


def build_images(
    settings: Settings,
    *,
    worker: bool = True,
    gateway: bool = True,
    timeout: float = 1800.0,
) -> dict[str, str]:
    """Build the worker and/or gateway images from the repository (or bundled) Dockerfiles."""
    results: dict[str, str] = {}
    with build_context() as root:
        if worker:
            completed = run_docker(
                settings,
                [
                    "build",
                    "-f",
                    str(root / "docker" / "worker" / "Dockerfile"),
                    "-t",
                    settings.worker_image,
                    str(root),
                ],
                timeout=timeout,
            )
            if completed.returncode != 0:
                raise DockerError(f"worker image build failed: {_error_tail(completed, 5)}")
            results[settings.worker_image] = "built"
        if gateway:
            completed = run_docker(
                settings,
                [
                    "build",
                    "-f",
                    str(root / "docker" / "gateway" / "Dockerfile"),
                    "-t",
                    settings.gateway_image,
                    str(root),
                ],
                timeout=timeout,
            )
            if completed.returncode != 0:
                raise DockerError(f"gateway image build failed: {_error_tail(completed, 5)}")
            results[settings.gateway_image] = "built"
    return results


@dataclass
class RuntimeStatus:
    docker_available: bool
    docker_detail: str
    worker_image: str
    worker_present: bool
    gateway_image: str
    gateway_present: bool
    egress_network: str
    egress_network_present: bool
    notes: list[str] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return (
            self.docker_available
            and self.worker_present
            and self.gateway_present
            and self.egress_network_present
        )

    def as_dict(self) -> dict[str, object]:
        return {
            "ready": self.ready,
            "docker": {"available": self.docker_available, "detail": self.docker_detail},
            "images": {
                "worker": {"name": self.worker_image, "present": self.worker_present},
                "gateway": {"name": self.gateway_image, "present": self.gateway_present},
            },
            "egress_network": {
                "name": self.egress_network,
                "present": self.egress_network_present,
            },
            "notes": self.notes,
        }


def runtime_status(settings: Settings) -> RuntimeStatus:
    available, detail = docker_available(settings)
    status = RuntimeStatus(
        docker_available=available,
        docker_detail=detail,
        worker_image=settings.worker_image,
        worker_present=False,
        gateway_image=settings.gateway_image,
        gateway_present=False,
        egress_network=settings.egress_network,
        egress_network_present=False,
    )
    if not available:
        return status
    status.worker_present = image_present(settings, settings.worker_image)
    status.gateway_present = image_present(settings, settings.gateway_image)
    network = run_docker(settings, ["network", "inspect", settings.egress_network], timeout=15)
    status.egress_network_present = network.returncode == 0
    if not status.worker_present or not status.gateway_present:
        status.notes.append("Runtime images are missing. Build them with: atrei runtime build")
    if not status.egress_network_present:
        status.notes.append(
            "The egress network is created automatically on the first run "
            "(or with: atrei runtime prepare)."
        )
    return status


def preflight(settings: Settings) -> str | None:
    """Return ``None`` when the runtime is ready, otherwise a user-facing explanation."""
    available, detail = docker_available(settings)
    if not available:
        return detail
    missing: list[str] = []
    if not image_present(settings, settings.worker_image):
        missing.append(settings.worker_image)
    if not image_present(settings, settings.gateway_image):
        missing.append(settings.gateway_image)
    if missing:
        return (
            "Sandbox runtime images are not built ("
            + ", ".join(missing)
            + "). Run: atrei runtime build"
        )
    return None
