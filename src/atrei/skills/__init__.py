"""Versioned methodology skills shipped with ATREI (read-only Markdown for planner prompts).

Skills are methodology hints, never permissions: the tool catalog, policy engine, approval queue,
sandbox and egress gateway remain authoritative regardless of what a skill says.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

_SKILLS_DIR = Path(__file__).resolve().parent
_FRONT_MATTER_KEYS = ("name", "title", "description")
MAX_SKILLS_SELECTED = 5
MAX_SKILL_PROMPT_CHARS = 3000


class SkillError(ValueError):
    """Raised when an unknown skill name is requested."""


@dataclass(frozen=True)
class Skill:
    name: str
    title: str
    description: str
    body: str


def _parse_skill(text: str, fallback_name: str) -> Skill:
    meta: dict[str, str] = {}
    body = text.strip()
    if body.startswith("---"):
        parts = body.split("---", 2)
        if len(parts) == 3:
            for line in parts[1].strip().splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    meta[key.strip().lower()] = value.strip()
            body = parts[2].strip()
    name = meta.get("name") or fallback_name
    return Skill(
        name=name,
        title=meta.get("title") or name.replace("-", " ").title(),
        description=meta.get("description") or "",
        body=body,
    )


@lru_cache(maxsize=1)
def _load() -> dict[str, Skill]:
    skills: dict[str, Skill] = {}
    for path in sorted(_SKILLS_DIR.glob("*.md")):
        skill = _parse_skill(path.read_text(encoding="utf-8"), path.stem)
        skills[skill.name] = skill
    return skills


def list_skills() -> list[Skill]:
    return sorted(_load().values(), key=lambda item: item.name)


def get_skill(name: str) -> Skill:
    skill = _load().get(name.strip())
    if skill is None:
        available = ", ".join(sorted(_load()))
        raise SkillError(f"unknown skill '{name}' (available: {available})")
    return skill


def validate_skill_names(names: list[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in names:
        name = str(raw).strip().lower()
        if not name or name in cleaned:
            continue
        get_skill(name)
        cleaned.append(name)
    if len(cleaned) > MAX_SKILLS_SELECTED:
        raise SkillError(f"select at most {MAX_SKILLS_SELECTED} skills")
    return cleaned


def render_skills(names: list[str], *, max_chars: int = MAX_SKILL_PROMPT_CHARS) -> str:
    """Render selected skills as prompt text (validated, truncated, empty string for none)."""
    parts: list[str] = []
    for name in validate_skill_names(names):
        skill = get_skill(name)
        parts.append(f"## {skill.title} ({skill.name})\n{skill.body}")
    text = "\n\n".join(parts)
    if len(text) > max_chars:
        text = text[:max_chars].rstrip() + "\n… (skills truncated)"
    return text


__all__ = [
    "MAX_SKILLS_SELECTED",
    "MAX_SKILL_PROMPT_CHARS",
    "Skill",
    "SkillError",
    "get_skill",
    "list_skills",
    "render_skills",
    "validate_skill_names",
]
