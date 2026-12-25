"""Application configuration.

All settings can be overridden with ``ATREI_*`` environment variables or a local ``.env`` file.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="ATREI_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    data_dir: Path = Field(default_factory=lambda: Path.home() / ".atrei")
    host: str = "127.0.0.1"
    port: int = 8787
    database_url: str | None = None
    web_dir: Path | None = None
    debug: bool = False
    allow_non_local: bool = False
    session_ttl_hours: int = Field(default=24 * 7, ge=1, le=24 * 90)
    login_max_failures: int = Field(default=5, ge=1, le=100)
    login_lockout_seconds: int = Field(default=300, ge=10, le=86400)
    worker_image: str = "atrei-worker:local"
    gateway_image: str = "atrei-gateway:local"
    docker_bin: str = "docker"
    egress_network: str = "atrei-egress"
    # Comma-separated public passive-recon data services (e.g. "crt.sh") that subfinder may
    # reach. Empty by default: all egress must be inside the engagement scope.
    passive_source_hosts: str = ""
    run_max_tasks: int = Field(default=25, ge=1, le=200)
    max_evidence_bytes: int = Field(default=1_000_000, ge=1024, le=16 * 1024 * 1024)

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{self.data_dir / 'atrei.db'}"

    @property
    def database_backend(self) -> str:
        url = self.resolved_database_url
        if url.startswith("sqlite"):
            return "sqlite"
        if url.startswith("postgresql"):
            return "postgresql"
        return "other"

    @property
    def is_sqlite(self) -> bool:
        return self.resolved_database_url.startswith("sqlite")

    @property
    def runs_dir(self) -> Path:
        return self.data_dir / "runs"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def parsed_passive_source_hosts(self) -> list[str]:
        hosts: list[str] = []
        for raw in self.passive_source_hosts.split(","):
            host = raw.strip().lower().rstrip(".")
            if host and host not in hosts:
                hosts.append(host)
        return hosts

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        (self.data_dir / "logs").mkdir(parents=True, exist_ok=True, mode=0o700)
        self.reports_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.runs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    def find_web_dir(self) -> Path | None:
        """Locate the built web console (``index.html``).

        An explicit ``web_dir`` setting is authoritative: if it has no ``index.html``, no web
        console is served (the API still runs and the root route returns API metadata).
        """
        if self.web_dir is not None:
            return self.web_dir if (self.web_dir / "index.html").is_file() else None
        candidates: list[Path] = [
            Path(__file__).resolve().parent / "webui",
            Path(__file__).resolve().parents[2] / "web" / "dist",
            Path.cwd() / "web" / "dist",
        ]
        for candidate in candidates:
            if (candidate / "index.html").is_file():
                return candidate
        return None

    def safe_summary(self) -> dict[str, object]:
        return {
            "data_dir": str(self.data_dir),
            "database_backend": self.database_backend,
            "host": self.host,
            "port": self.port,
            "debug": self.debug,
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
