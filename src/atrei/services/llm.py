"""LLM profile CRUD: validation, encrypted API-key storage and secret-free views."""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from atrei.db.models import LLMProfile, utcnow
from atrei.llm.crypto import SecretBox, SecretBoxError
from atrei.llm.providers import PROVIDER_TYPES

NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$")
_KEYS_REQUIRED = frozenset({"openai", "anthropic", "openai_compatible"})


class LLMProfileNotFound(LookupError):
    """Raised when an LLM profile does not exist."""


class LLMProfileError(ValueError):
    """Raised for invalid profile input or duplicate names."""


def api_key_hint(api_key: str) -> str:
    tail = api_key[-4:] if len(api_key) >= 8 else ""
    return f"…{tail}" if tail else "set"


def _validate_url(value: str | None, *, required: bool, field: str) -> str | None:
    if value is None or not value.strip():
        if required:
            raise LLMProfileError(f"{field} is required for this provider")
        return None
    url = value.strip()
    if not (url.startswith("http://") or url.startswith("https://")) or len(url) > 512:
        raise LLMProfileError(f"{field} must be an http:// or https:// URL")
    return url.rstrip("/")


def _validate_common(
    *,
    provider: str,
    model: str,
    base_url: str | None,
    input_cost_per_1k: float,
    output_cost_per_1k: float,
    max_output_tokens: int,
    temperature: float,
    timeout_seconds: float,
    priority: int,
) -> tuple[str, str | None]:
    if provider not in PROVIDER_TYPES:
        raise LLMProfileError(
            f"unsupported provider '{provider}' (choose from: {', '.join(PROVIDER_TYPES)})"
        )
    clean_model = model.strip()
    if not clean_model:
        raise LLMProfileError("model must not be empty")
    if len(clean_model) > 128:
        raise LLMProfileError("model is too long (maximum 128 characters)")
    if input_cost_per_1k < 0 or output_cost_per_1k < 0:
        raise LLMProfileError("token prices must not be negative")
    if not (16 <= max_output_tokens <= 32_000):
        raise LLMProfileError("max_output_tokens must be between 16 and 32000")
    if not (0.0 <= temperature <= 2.0):
        raise LLMProfileError("temperature must be between 0 and 2")
    if not (1.0 <= timeout_seconds <= 300.0):
        raise LLMProfileError("timeout_seconds must be between 1 and 300")
    if not (0 <= priority <= 10_000):
        raise LLMProfileError("priority must be between 0 and 10000")
    if provider == "openai_compatible":
        url = _validate_url(base_url, required=True, field="base_url")
    elif provider in {"openai", "anthropic", "ollama"}:
        url = _validate_url(base_url, required=False, field="base_url")
    else:
        url = None
    return clean_model, url


def _check_name_free(db: Session, name: str, *, exclude_id: str | None = None) -> None:
    query = select(LLMProfile).where(func.lower(LLMProfile.name) == name.lower())
    existing = db.scalar(query)
    if existing is not None and existing.id != exclude_id:
        raise LLMProfileError(f"an LLM profile named '{name}' already exists")


def list_profiles(db: Session) -> list[LLMProfile]:
    return list(
        db.scalars(
            select(LLMProfile).order_by(LLMProfile.priority.asc(), LLMProfile.name.asc())
        ).all()
    )


def get_profile(db: Session, profile_id: str) -> LLMProfile:
    profile = db.get(LLMProfile, profile_id)
    if profile is None:
        raise LLMProfileNotFound("LLM profile not found")
    return profile


def get_profile_by_name(db: Session, name: str) -> LLMProfile | None:
    return db.scalar(select(LLMProfile).where(LLMProfile.name == name))


def create_profile(
    db: Session,
    *,
    secret_box: SecretBox,
    name: str,
    provider: str,
    model: str,
    base_url: str | None = None,
    api_key: str | None = None,
    input_cost_per_1k: float = 0.0,
    output_cost_per_1k: float = 0.0,
    max_output_tokens: int = 1024,
    temperature: float = 0.2,
    timeout_seconds: float = 30.0,
    priority: int = 100,
    enabled: bool = True,
) -> LLMProfile:
    clean_name = name.strip()
    if not NAME_PATTERN.match(clean_name):
        raise LLMProfileError(
            "profile name must be 2-64 characters: letters, digits, '_', '.', '-' and start "
            "with a letter or digit"
        )
    _check_name_free(db, clean_name)
    clean_model, url = _validate_common(
        provider=provider,
        model=model,
        base_url=base_url,
        input_cost_per_1k=input_cost_per_1k,
        output_cost_per_1k=output_cost_per_1k,
        max_output_tokens=max_output_tokens,
        temperature=temperature,
        timeout_seconds=timeout_seconds,
        priority=priority,
    )
    key = (api_key or "").strip()
    encrypted: str | None = None
    hint: str | None = None
    if key:
        if len(key) > 4096:
            raise LLMProfileError("api_key is too long")
        encrypted = secret_box.encrypt(key)
        hint = api_key_hint(key)
    elif provider in _KEYS_REQUIRED:
        raise LLMProfileError(f"provider '{provider}' requires an API key")
    profile = LLMProfile(
        name=clean_name,
        provider=provider,
        model=clean_model,
        base_url=url,
        api_key_encrypted=encrypted,
        api_key_hint=hint,
        input_cost_per_1k=input_cost_per_1k,
        output_cost_per_1k=output_cost_per_1k,
        max_output_tokens=max_output_tokens,
        temperature=temperature,
        timeout_seconds=timeout_seconds,
        priority=priority,
        enabled=enabled,
    )
    db.add(profile)
    db.commit()
    db.refresh(profile)
    return profile


def update_profile(
    db: Session,
    profile: LLMProfile,
    *,
    secret_box: SecretBox,
    changes: dict[str, Any],
    api_key: str | None = None,
    clear_api_key: bool = False,
) -> LLMProfile:
    """Apply a partial update. ``api_key`` must be supplied when switching to a keyed provider."""
    allowed = {
        "name",
        "provider",
        "model",
        "base_url",
        "input_cost_per_1k",
        "output_cost_per_1k",
        "max_output_tokens",
        "temperature",
        "timeout_seconds",
        "priority",
        "enabled",
    }
    unknown = set(changes) - allowed
    if unknown:
        raise LLMProfileError(f"unsupported profile fields: {', '.join(sorted(unknown))}")
    merged: dict[str, Any] = {
        "name": changes.get("name", profile.name),
        "provider": changes.get("provider", profile.provider),
        "model": changes.get("model", profile.model),
        "base_url": changes.get("base_url", profile.base_url),
        "input_cost_per_1k": changes.get("input_cost_per_1k", profile.input_cost_per_1k),
        "output_cost_per_1k": changes.get("output_cost_per_1k", profile.output_cost_per_1k),
        "max_output_tokens": changes.get("max_output_tokens", profile.max_output_tokens),
        "temperature": changes.get("temperature", profile.temperature),
        "timeout_seconds": changes.get("timeout_seconds", profile.timeout_seconds),
        "priority": changes.get("priority", profile.priority),
        "enabled": changes.get("enabled", profile.enabled),
    }
    clean_name = str(merged["name"]).strip()
    if not NAME_PATTERN.match(clean_name):
        raise LLMProfileError("invalid profile name")
    _check_name_free(db, clean_name, exclude_id=profile.id)
    clean_model, url = _validate_common(
        provider=str(merged["provider"]),
        model=str(merged["model"]),
        base_url=merged["base_url"],
        input_cost_per_1k=float(merged["input_cost_per_1k"]),
        output_cost_per_1k=float(merged["output_cost_per_1k"]),
        max_output_tokens=int(merged["max_output_tokens"]),
        temperature=float(merged["temperature"]),
        timeout_seconds=float(merged["timeout_seconds"]),
        priority=int(merged["priority"]),
    )
    provider = str(merged["provider"])
    encrypted = profile.api_key_encrypted
    hint = profile.api_key_hint
    if clear_api_key:
        encrypted = None
        hint = None
    if api_key is not None and api_key.strip():
        key = api_key.strip()
        if len(key) > 4096:
            raise LLMProfileError("api_key is too long")
        encrypted = secret_box.encrypt(key)
        hint = api_key_hint(key)
    if provider in _KEYS_REQUIRED and not encrypted:
        raise LLMProfileError(f"provider '{provider}' requires an API key")
    if provider in {"mock", "ollama"}:
        encrypted = None
        hint = None

    profile.name = clean_name
    profile.provider = provider
    profile.model = clean_model
    profile.base_url = url
    profile.api_key_encrypted = encrypted
    profile.api_key_hint = hint
    profile.input_cost_per_1k = float(merged["input_cost_per_1k"])
    profile.output_cost_per_1k = float(merged["output_cost_per_1k"])
    profile.max_output_tokens = int(merged["max_output_tokens"])
    profile.temperature = float(merged["temperature"])
    profile.timeout_seconds = float(merged["timeout_seconds"])
    profile.priority = int(merged["priority"])
    profile.enabled = bool(merged["enabled"])
    profile.updated_at = utcnow()
    db.commit()
    db.refresh(profile)
    return profile


def delete_profile(db: Session, profile: LLMProfile) -> None:
    db.delete(profile)
    db.commit()


def profile_out(profile: LLMProfile) -> dict[str, Any]:
    """Secret-free representation of a profile (never contains the API key or ciphertext)."""
    return {
        "id": profile.id,
        "name": profile.name,
        "provider": profile.provider,
        "model": profile.model,
        "base_url": profile.base_url,
        "has_api_key": bool(profile.api_key_encrypted),
        "api_key_hint": profile.api_key_hint,
        "input_cost_per_1k": profile.input_cost_per_1k,
        "output_cost_per_1k": profile.output_cost_per_1k,
        "max_output_tokens": profile.max_output_tokens,
        "temperature": profile.temperature,
        "timeout_seconds": profile.timeout_seconds,
        "priority": profile.priority,
        "enabled": profile.enabled,
        "created_at": profile.created_at,
        "updated_at": profile.updated_at,
    }


__all__ = [
    "LLMProfileError",
    "LLMProfileNotFound",
    "SecretBoxError",
    "api_key_hint",
    "create_profile",
    "delete_profile",
    "get_profile",
    "get_profile_by_name",
    "list_profiles",
    "profile_out",
    "update_profile",
]
