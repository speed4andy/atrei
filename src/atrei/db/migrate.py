"""Programmatic Alembic migration runner."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def build_alembic_config(database_url: str) -> Config:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    config.set_main_option("sqlalchemy.url", "driver://")
    config.attributes["sqlalchemy_url"] = database_url
    return config


def run_migrations(database_url: str) -> None:
    """Upgrade the database schema to the latest revision (idempotent)."""
    command.upgrade(build_alembic_config(database_url), "head")
