"""LLM layer tests: SecretBox, providers, profile service and the failover router."""

from __future__ import annotations

import json
import stat
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from sqlalchemy.orm import Session, sessionmaker

from atrei.config import Settings
from atrei.db.models import LLMProfile
from atrei.llm import (
    AnthropicProvider,
    ChatMessage,
    LLMError,
    LLMRequest,
    LLMResponse,
    LLMRouter,
    LLMUnavailable,
    MockProvider,
    OllamaProvider,
    OpenAIProvider,
    SecretBox,
    SecretBoxError,
)
from atrei.llm import providers as providers_module
from atrei.llm import router as router_module
from atrei.services.llm import (
    LLMProfileError,
    LLMProfileNotFound,
    create_profile,
    delete_profile,
    get_profile,
    list_profiles,
    profile_out,
    update_profile,
)


class FakeResponse:
    def __init__(self, status_code: int = 200, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text or (json.dumps(payload) if payload is not None else "")

    def json(self) -> Any:
        if self._payload is None:
            raise ValueError("no json body")
        return self._payload


def _box(tmp_path: Any) -> SecretBox:
    return SecretBox.from_key_file(tmp_path / "llm.key")


def _request(text: str = "Hello", *, purpose: str = "generic") -> LLMRequest:
    return LLMRequest(
        messages=(ChatMessage("system", "You are a test."), ChatMessage("user", text)),
        max_output_tokens=256,
        temperature=0.1,
        purpose=purpose,
    )


# --------------------------------------------------------------------------- SecretBox


def test_secret_box_roundtrip_and_key_file_permissions(tmp_path: Any) -> None:
    key_path = tmp_path / "llm.key"
    box = SecretBox.from_key_file(key_path)
    assert key_path.is_file()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert len(key_path.read_bytes()) == 32

    token = box.encrypt("sk-super-secret-value")
    assert "sk-super-secret-value" not in token
    assert box.decrypt(token) == "sk-super-secret-value"

    # Reloading the same key file decrypts existing tokens.
    again = SecretBox.from_key_file(key_path)
    assert again.decrypt(token) == "sk-super-secret-value"

    # A different key cannot decrypt the token.
    other = SecretBox.from_key_file(tmp_path / "other.key")
    with pytest.raises(SecretBoxError):
        other.decrypt(token)
    with pytest.raises(ValueError):
        SecretBox(b"short")


# --------------------------------------------------------------------------- MockProvider


def test_mock_provider_default_plan_and_reporter() -> None:
    provider = MockProvider(name="mock")
    prompt = (
        "ENGAGEMENT: Test\nALLOWED_TOOLS: curl, nmap, dig\n"
        "ALLOWED_URLS: http://example.com/, https://example.com/\n"
        "ALLOWED_IPS: 10.20.0.5\nMAX_STEPS: 5\nGOAL: Map the attack surface."
    )
    planned = provider.complete(_request(prompt, purpose="planner"))
    assert planned.provider == "mock" and planned.cost_usd == 0.0
    assert planned.input_tokens > 0 and planned.output_tokens > 0
    plan = json.loads(planned.text)
    assert [step["tool"] for step in plan["steps"]] == ["curl", "nmap"]
    assert plan["steps"][0]["target"] == "http://example.com/"
    assert plan["steps"][1]["target"] == "10.20.0.5"
    assert all(step["rationale"] for step in plan["steps"])

    # Missing tools or scope entries simply reduce the plan.
    empty = json.loads(
        provider.complete(_request("ALLOWED_TOOLS: dig\nMAX_STEPS: 3", purpose="planner")).text
    )
    assert empty["steps"] == []
    only_curl = json.loads(
        provider.complete(
            _request(
                "ALLOWED_TOOLS: curl\nALLOWED_URLS: http://a.test/\nMAX_STEPS: 1",
                purpose="planner",
            )
        ).text
    )
    assert [step["tool"] for step in only_curl["steps"]] == ["curl"]

    reported = provider.complete(_request("summarize", purpose="reporter"))
    assert "Mock provider summary" in reported.text

    scripted = MockProvider(responder=lambda request: f"echo:{request.purpose}")
    assert scripted.complete(_request(purpose="planner")).text == "echo:planner"


# --------------------------------------------------------------------------- HTTP providers


def test_openai_provider_request_and_usage(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def fake_post(url: str, **kwargs: Any) -> FakeResponse:
        captured["url"] = url
        captured.update(kwargs)
        return FakeResponse(
            200,
            {
                "model": "gpt-test-2026",
                "choices": [{"message": {"content": "plan text"}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50},
            },
        )

    monkeypatch.setattr(providers_module.httpx, "post", fake_post)
    provider = OpenAIProvider(
        name="primary",
        model="gpt-test",
        api_key="sk-test-key",
        input_cost_per_1k=0.01,
        output_cost_per_1k=0.03,
    )
    response = provider.complete(_request())
    assert captured["url"] == "https://api.openai.com/v1/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer sk-test-key"
    assert captured["json"]["model"] == "gpt-test"
    assert captured["json"]["max_tokens"] == 256
    assert captured["json"]["temperature"] == 0.1
    assert captured["json"]["messages"][0] == {"role": "system", "content": "You are a test."}
    assert captured["timeout"] == 30.0
    assert response.text == "plan text"
    assert response.model == "gpt-test-2026"
    assert (response.input_tokens, response.output_tokens) == (100, 50)
    assert response.cost_usd == round(100 / 1000 * 0.01 + 50 / 1000 * 0.03, 6)
    assert response.profile == "primary"


def test_openai_provider_error_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = OpenAIProvider(name="p", model="m", api_key="k")

    def raise_timeout(url: str, **kwargs: Any) -> Any:
        raise httpx.TimeoutException("timeout")

    monkeypatch.setattr(providers_module.httpx, "post", raise_timeout)
    with pytest.raises(LLMError) as excinfo:
        provider.complete(_request())
    assert excinfo.value.retryable is True and "Timeout" in str(excinfo.value)

    monkeypatch.setattr(
        providers_module.httpx,
        "post",
        lambda url, **kwargs: FakeResponse(429, {"error": {"message": "rate limited"}}),
    )
    with pytest.raises(LLMError) as excinfo:
        provider.complete(_request())
    assert excinfo.value.retryable is True and "HTTP 429" in str(excinfo.value)
    assert excinfo.value.status_code == 429

    monkeypatch.setattr(
        providers_module.httpx,
        "post",
        lambda url, **kwargs: FakeResponse(401, {"error": {"message": "invalid api key"}}),
    )
    with pytest.raises(LLMError) as excinfo:
        provider.complete(_request())
    assert excinfo.value.retryable is False and "invalid api key" in str(excinfo.value)

    monkeypatch.setattr(
        providers_module.httpx, "post", lambda url, **kwargs: FakeResponse(200, {"unexpected": 1})
    )
    with pytest.raises(LLMError) as excinfo:
        provider.complete(_request())
    assert excinfo.value.retryable is False

    # The API key never appears in error messages.
    assert "k" not in str(excinfo.value).replace("key", "")


def test_anthropic_provider_request_and_usage(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def fake_post(url: str, **kwargs: Any) -> FakeResponse:
        captured["url"] = url
        captured.update(kwargs)
        return FakeResponse(
            200,
            {
                "model": "claude-test",
                "content": [
                    {"type": "text", "text": "part one "},
                    {"type": "text", "text": "part two"},
                ],
                "usage": {"input_tokens": 120, "output_tokens": 30},
            },
        )

    monkeypatch.setattr(providers_module.httpx, "post", fake_post)
    provider = AnthropicProvider(
        name="claude",
        model="claude-test",
        api_key="ak-test",
        input_cost_per_1k=0.003,
        output_cost_per_1k=0.015,
    )
    response = provider.complete(_request())
    assert captured["url"] == "https://api.anthropic.com/v1/messages"
    assert captured["headers"]["x-api-key"] == "ak-test"
    assert captured["headers"]["anthropic-version"] == "2023-06-01"
    assert captured["json"]["system"] == "You are a test."
    assert captured["json"]["messages"] == [{"role": "user", "content": "Hello"}]
    assert captured["json"]["max_tokens"] == 256
    assert captured["json"]["temperature"] == 0.1
    assert response.text == "part one part two"
    assert response.input_tokens == 120 and response.output_tokens == 30
    assert response.cost_usd == round(120 / 1000 * 0.003 + 30 / 1000 * 0.015, 6)

    monkeypatch.setattr(
        providers_module.httpx,
        "post",
        lambda url, **kwargs: FakeResponse(529, {"error": "overloaded"}),
    )
    with pytest.raises(LLMError) as excinfo:
        provider.complete(_request())
    assert excinfo.value.retryable is True


def test_ollama_provider_request_and_usage(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def fake_post(url: str, **kwargs: Any) -> FakeResponse:
        captured["url"] = url
        captured.update(kwargs)
        return FakeResponse(
            200,
            {
                "model": "llama-test",
                "message": {"role": "assistant", "content": "local answer"},
                "prompt_eval_count": 44,
                "eval_count": 9,
            },
        )

    monkeypatch.setattr(providers_module.httpx, "post", fake_post)
    provider = OllamaProvider(model="llama-test")
    response = provider.complete(_request())
    assert captured["url"] == "http://127.0.0.1:11434/api/chat"
    assert captured["json"]["model"] == "llama-test"
    assert captured["json"]["stream"] is False
    assert captured["json"]["options"]["num_predict"] == 256
    assert response.text == "local answer"
    assert (response.input_tokens, response.output_tokens) == (44, 9)
    assert response.cost_usd == 0.0


def test_build_provider_variants(tmp_path: Any) -> None:
    box = _box(tmp_path)
    mock_profile = SimpleNamespace(
        name="mock",
        provider="mock",
        model="mock-1",
        api_key_encrypted=None,
        base_url=None,
        timeout_seconds=30,
        input_cost_per_1k=0,
        output_cost_per_1k=0,
    )
    assert isinstance(providers_module.build_provider(mock_profile, box), MockProvider)

    enc = box.encrypt("sk-abc")
    openai_profile = SimpleNamespace(
        name="o",
        provider="openai",
        model="gpt",
        api_key_encrypted=enc,
        base_url=None,
        timeout_seconds=30,
        input_cost_per_1k=0,
        output_cost_per_1k=0,
    )
    assert isinstance(providers_module.build_provider(openai_profile, box), OpenAIProvider)

    compat_missing_url = SimpleNamespace(
        name="c",
        provider="openai_compatible",
        model="m",
        api_key_encrypted=enc,
        base_url=None,
        timeout_seconds=30,
        input_cost_per_1k=0,
        output_cost_per_1k=0,
    )
    with pytest.raises(LLMError, match="requires a base URL"):
        providers_module.build_provider(compat_missing_url, box)

    no_key = SimpleNamespace(
        name="nokey",
        provider="openai",
        model="m",
        api_key_encrypted=None,
        base_url=None,
        timeout_seconds=30,
        input_cost_per_1k=0,
        output_cost_per_1k=0,
    )
    with pytest.raises(LLMError, match="has no API key"):
        providers_module.build_provider(no_key, box)

    ollama_profile = SimpleNamespace(
        name="ol",
        provider="ollama",
        model="llama",
        api_key_encrypted=None,
        base_url=None,
        timeout_seconds=30,
        input_cost_per_1k=0,
        output_cost_per_1k=0,
    )
    assert isinstance(providers_module.build_provider(ollama_profile, box), OllamaProvider)

    unknown = SimpleNamespace(**{**vars(ollama_profile), "provider": "magic"})
    with pytest.raises(LLMError, match="unsupported provider"):
        providers_module.build_provider(unknown, box)


# --------------------------------------------------------------------------- profile service


def test_profile_service_crud_and_secret_hygiene(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    box = _box(settings.data_dir)
    with factory() as db:
        assert list_profiles(db) == []

        with pytest.raises(LLMProfileError, match="requires an API key"):
            create_profile(db, secret_box=box, name="openai", provider="openai", model="gpt")
        for kwargs in (
            {"name": "x", "provider": "mock", "model": "m"},
            {"name": "bad name", "provider": "mock", "model": "m"},
            {"name": "good", "provider": "magic", "model": "m"},
            {"name": "good", "provider": "mock", "model": "   "},
            {"name": "good", "provider": "mock", "model": "m", "temperature": 5},
            {"name": "good", "provider": "mock", "model": "m", "priority": -1},
            {"name": "good", "provider": "openai_compatible", "model": "m", "api_key": "k"},
            {
                "name": "good",
                "provider": "openai_compatible",
                "model": "m",
                "api_key": "k",
                "base_url": "ftp://x",
            },
            {"name": "good", "provider": "mock", "model": "m", "input_cost_per_1k": -0.1},
        ):
            with pytest.raises(LLMProfileError):
                create_profile(db, secret_box=box, **kwargs)  # type: ignore[arg-type]

        openai = create_profile(
            db,
            secret_box=box,
            name="Primary",
            provider="openai",
            model="gpt-test",
            api_key="sk-super-secret-1234",
            priority=10,
            input_cost_per_1k=0.5,
            output_cost_per_1k=1.5,
        )
        assert openai.api_key_encrypted is not None
        assert "sk-super-secret-1234" not in openai.api_key_encrypted
        assert box.decrypt(openai.api_key_encrypted) == "sk-super-secret-1234"
        assert openai.api_key_hint == "…1234"
        view = profile_out(openai)
        assert "api_key" not in view and "api_key_encrypted" not in view
        assert view["has_api_key"] is True and view["api_key_hint"] == "…1234"
        assert "sk-super-secret" not in json.dumps(view, default=str)

        with pytest.raises(LLMProfileError, match="already exists"):
            create_profile(db, secret_box=box, name="primary", provider="mock", model="m")

        mock = create_profile(
            db, secret_box=box, name="backup", provider="mock", model="mock-1", priority=20
        )
        assert mock.api_key_encrypted is None and mock.api_key_hint is None
        assert [row.name for row in list_profiles(db)] == ["Primary", "backup"]

        # Rotate the key and toggle fields.
        updated = update_profile(
            db,
            openai,
            secret_box=box,
            changes={"priority": 5, "enabled": False, "timeout_seconds": 45.0},
            api_key="sk-rotated-secret-9876",
        )
        assert (
            updated.priority == 5 and updated.enabled is False and updated.timeout_seconds == 45.0
        )
        assert box.decrypt(updated.api_key_encrypted or "") == "sk-rotated-secret-9876"
        assert updated.api_key_hint == "…9876"

        with pytest.raises(LLMProfileError, match="already exists"):
            update_profile(db, mock, secret_box=box, changes={"name": "PRIMARY"})
        with pytest.raises(LLMProfileError, match="unsupported profile fields"):
            update_profile(db, mock, secret_box=box, changes={"api_key_encrypted": "x"})

        # Switching a keyed profile to mock drops the stored key.
        switched = update_profile(db, updated, secret_box=box, changes={"provider": "mock"})
        assert switched.api_key_encrypted is None
        assert profile_out(switched)["has_api_key"] is False

        # Clearing a key on a keyed provider is rejected.
        keyed = update_profile(
            db, switched, secret_box=box, changes={"provider": "openai"}, api_key="sk-new-key-0000"
        )
        assert profile_out(keyed)["has_api_key"] is True
        with pytest.raises(LLMProfileError, match="requires an API key"):
            update_profile(db, keyed, secret_box=box, changes={}, clear_api_key=True)

        fetched = get_profile(db, mock.id)
        assert fetched.name == "backup"
        with pytest.raises(LLMProfileNotFound):
            get_profile(db, "missing")
        delete_profile(db, fetched)
        assert len(list_profiles(db)) == 1
        with pytest.raises(LLMProfileNotFound):
            get_profile(db, mock.id)


# --------------------------------------------------------------------------- router


class _FakeProvider:
    def __init__(self, name: str, fail: bool = False) -> None:
        self.name = name
        self.model = f"{name}-model"
        self.fail = fail

    def complete(self, request: LLMRequest) -> LLMResponse:
        del request
        if self.fail:
            raise LLMError(f"{self.name} is down", retryable=True)
        return LLMResponse(
            text=f"ok from {self.name}",
            provider=self.name,
            model=self.model,
            input_tokens=10,
            output_tokens=5,
            cost_usd=0.001,
        )


def test_router_failover_rotation_and_disabled_profiles(
    db_env: tuple[Settings, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings, factory = db_env
    box = _box(settings.data_dir)
    with factory() as db:
        create_profile(
            db,
            secret_box=box,
            name="broken",
            provider="openai",
            model="m",
            api_key="k1",
            priority=1,
        )
        create_profile(db, secret_box=box, name="backup", provider="mock", model="mock", priority=2)
        create_profile(db, secret_box=box, name="third", provider="mock", model="mock", priority=3)
        disabled = create_profile(
            db, secret_box=box, name="disabled", provider="mock", model="mock", priority=0
        )
        update_profile(db, disabled, secret_box=box, changes={"enabled": False})

    failing: set[str] = {"broken"}

    def fake_build(profile: LLMProfile, secret_box: SecretBox) -> _FakeProvider:
        del secret_box
        return _FakeProvider(profile.name, fail=profile.name in failing)

    monkeypatch.setattr(router_module, "build_provider", fake_build)
    router = LLMRouter(factory, box)

    # Explicit profile first, failover to other enabled profiles by priority.
    result = router.complete(_request(), profile_name="broken")
    assert result.profile == "backup"
    assert result.response.text == "ok from backup"
    assert [item["profile"] for item in result.attempts] == ["broken", "backup"]
    assert result.attempts[0]["ok"] is False and result.attempts[1]["ok"] is True
    assert "is down" in result.attempts[0]["error"]

    # No explicit profile: rotation across enabled profiles (disabled one is skipped).
    first = router.complete(_request())
    assert [item["profile"] for item in first.attempts] == ["broken", "backup"]
    second = router.complete(_request())
    assert second.profile == "backup"
    assert [item["profile"] for item in second.attempts] == ["backup"]
    third = router.complete(_request())
    assert third.profile == "third" and third.response.model == "third-model"
    fourth = router.complete(_request())
    assert fourth.profile == "backup"  # cursor wrapped to "broken" and failed over again

    # Explicit disabled or unknown profile is refused.
    with pytest.raises(LLMUnavailable, match="disabled"):
        router.complete(_request(), profile_name="disabled")
    with pytest.raises(LLMUnavailable, match="does not exist"):
        router.complete(_request(), profile_name="missing")

    # When every candidate fails the router raises with the attempt log.
    failing.add("backup")
    failing.add("third")
    with pytest.raises(LLMUnavailable) as excinfo:
        router.complete(_request(), profile_name="backup")
    assert [item["profile"] for item in excinfo.value.attempts] == ["backup", "broken", "third"]
    assert all(item["ok"] is False for item in excinfo.value.attempts)


def test_router_without_enabled_profiles(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    box = _box(settings.data_dir)
    router = LLMRouter(factory, box)
    with pytest.raises(LLMUnavailable, match="No enabled LLM profile"):
        router.complete(_request())
