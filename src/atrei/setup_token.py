"""First-run setup token storage (0600 file inside the 0700 data directory)."""

from __future__ import annotations

import contextlib
import os
from pathlib import Path

from atrei.config import Settings
from atrei.security import new_token

SETUP_TOKEN_FILENAME = "setup_token"


def setup_token_path(settings: Settings) -> Path:
    return settings.data_dir / SETUP_TOKEN_FILENAME


def write_setup_token(settings: Settings, token: str) -> None:
    path = setup_token_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (token + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def load_setup_token(settings: Settings) -> str | None:
    path = setup_token_path(settings)
    if not path.is_file():
        return None
    try:
        token = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if len(token) < 8:
        return None
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
    return token


def load_or_create_setup_token(settings: Settings) -> str:
    existing = load_setup_token(settings)
    if existing is not None:
        return existing
    token = new_token(32)
    write_setup_token(settings, token)
    return token


def clear_setup_token(settings: Settings) -> None:
    with contextlib.suppress(FileNotFoundError):
        setup_token_path(settings).unlink()
