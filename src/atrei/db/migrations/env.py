"""Alembic migration environment for ATREI."""

from __future__ import annotations

import os
from pathlib import Path

from alembic import context
from sqlalchemy import create_engine, pool

from atrei.db.models import Base

config = context.config
target_metadata = Base.metadata


def get_database_url() -> str:
    url = config.attributes.get("sqlalchemy_url")
    if url:
        return str(url)
    env_url = os.environ.get("ATREI_DATABASE_URL")
    if env_url:
        return env_url
    data_dir = os.environ.get("ATREI_DATA_DIR")
    base = Path(data_dir) if data_dir else Path.home() / ".atrei"
    return f"sqlite:///{base / 'atrei.db'}"


def run_migrations_offline() -> None:
    context.configure(
        url=get_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        render_as_batch=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    url = get_database_url()
    connectable = create_engine(url, poolclass=pool.NullPool, future=True)
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=url.startswith("sqlite"),
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
