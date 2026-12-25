"""Docker-backed sandbox runtime for ATREI (egress gateway + worker containers)."""

from atrei.runtime.docker import (
    DockerError,
    RuntimeStatus,
    build_images,
    cleanup_orphaned_runtime,
    container_health,
    container_logs,
    create_internal_network,
    docker_available,
    ensure_egress_network,
    image_present,
    inspect_network_ip,
    preflight,
    remove_containers_for_run,
    remove_network,
    run_docker,
    runtime_status,
)
from atrei.runtime.runner import RunManager

__all__ = [
    "DockerError",
    "RunManager",
    "RuntimeStatus",
    "build_images",
    "cleanup_orphaned_runtime",
    "container_health",
    "container_logs",
    "create_internal_network",
    "docker_available",
    "ensure_egress_network",
    "image_present",
    "inspect_network_ip",
    "preflight",
    "remove_containers_for_run",
    "remove_network",
    "run_docker",
    "runtime_status",
]
