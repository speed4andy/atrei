"""HTTP providers (OpenAI, Anthropic, Ollama, OpenAI-compatible) and a deterministic mock provider.

Providers are intentionally thin: they translate a list of chat messages into one HTTP request,
parse the text and token usage, and map failures to ``LLMError`` with a retryable flag. Nothing
here evaluates security policy or touches tools.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any, Protocol

import httpx

from atrei.llm.crypto import SecretBox
from atrei.llm.types import LLMError, LLMRequest, LLMResponse

PROVIDER_TYPES: tuple[str, ...] = (
    "mock",
    "openai",
    "anthropic",
    "openai_compatible",
    "ollama",
)
_KEYS_REQUIRED = frozenset({"openai", "anthropic", "openai_compatible"})


class LLMProvider(Protocol):
    name: str
    model: str

    def complete(self, request: LLMRequest) -> LLMResponse: ...


def _estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def _extract_json_object(text: str) -> dict[str, Any] | None:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        value = json.loads(cleaned)
        if isinstance(value, dict):
            return value
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        value = json.loads(cleaned[start : end + 1])
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def _prompt_hint(content: str, label: str) -> str:
    match = re.search(rf"(?m)^{re.escape(label)}:\s*(.+)$", content)
    return match.group(1).strip() if match else ""


def _split_list(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


class MockProvider:
    """Deterministic offline provider used for tests and local demos.

    It can be scripted with a ``responder`` callback. Without one it produces a conservative plan
    from the ``ALLOWED_TOOLS`` / ``ALLOWED_URLS`` / ``ALLOWED_IPS`` / ``MAX_STEPS`` lines that the
    agent runtime includes in planner prompts: one read-only ``curl`` probe of the first URL and,
    when available, one safe ``nmap`` step against the first in-scope IP. Reporter prompts receive
    a fixed mock summary. No network access is performed.
    """

    def __init__(
        self,
        *,
        name: str = "mock",
        model: str = "mock-planner",
        responder: Callable[[LLMRequest], str] | None = None,
    ) -> None:
        self.name = name
        self.model = model
        self.responder = responder

    def _default_plan(self, content: str) -> str:
        tools = [tool.lower() for tool in _split_list(_prompt_hint(content, "ALLOWED_TOOLS"))]
        urls = _split_list(_prompt_hint(content, "ALLOWED_URLS"))
        ips = _split_list(_prompt_hint(content, "ALLOWED_IPS"))
        max_steps_raw = _prompt_hint(content, "MAX_STEPS")
        try:
            max_steps = max(1, int(max_steps_raw)) if max_steps_raw else 5
        except ValueError:
            max_steps = 5
        steps: list[dict[str, str]] = []
        if "curl" in tools and urls and len(steps) < max_steps:
            steps.append(
                {
                    "tool": "curl",
                    "target": urls[0],
                    "rationale": "Probe the primary in-scope URL with a read-only GET request.",
                }
            )
        if "nmap" in tools and ips and len(steps) < max_steps:
            steps.append(
                {
                    "tool": "nmap",
                    "target": ips[0],
                    "rationale": (
                        "Check the engagement's allowed ports with the safe TCP connect scan."
                    ),
                }
            )
        return json.dumps(
            {
                "summary": "Mock plan: read-only HTTP probe and a safe port check in scope.",
                "steps": steps,
            }
        )

    def complete(self, request: LLMRequest) -> LLMResponse:
        last_user = ""
        for message in reversed(request.messages):
            if message.role == "user":
                last_user = message.content
                break
        if self.responder is not None:
            text = self.responder(request)
        elif request.purpose == "reporter":
            text = (
                "Mock provider summary: the agent plan was processed and the approved sandbox "
                "steps were executed. Review the step results, evidence and findings for details."
            )
        else:
            text = self._default_plan(last_user)
        input_text = "\n".join(message.content for message in request.messages)
        return LLMResponse(
            text=text,
            provider="mock",
            model=self.model,
            input_tokens=_estimate_tokens(input_text),
            output_tokens=_estimate_tokens(text),
            cost_usd=0.0,
            profile=self.name,
        )


def _http_error(exc: Exception, provider: str) -> LLMError:
    return LLMError(f"{provider} request failed: {type(exc).__name__}", retryable=True)


def _status_error(response: httpx.Response, provider: str) -> LLMError:
    retryable = response.status_code in {408, 409, 425, 429} or response.status_code >= 500
    detail = ""
    try:
        payload = response.json()
        if isinstance(payload, dict):
            error = payload.get("error")
            if isinstance(error, dict):
                detail = str(error.get("message") or "")
            elif isinstance(error, str):
                detail = error
            elif "message" in payload:
                detail = str(payload.get("message") or "")
    except Exception:
        detail = ""
    if not detail:
        detail = response.text[:180] if response.text else "no response body"
    return LLMError(
        f"{provider} returned HTTP {response.status_code}: {detail[:200]}",
        retryable=retryable,
        status_code=response.status_code,
    )


class OpenAIProvider:
    def __init__(
        self,
        *,
        name: str = "openai",
        model: str,
        api_key: str,
        base_url: str = "https://api.openai.com/v1",
        timeout: float = 30.0,
        input_cost_per_1k: float = 0.0,
        output_cost_per_1k: float = 0.0,
    ) -> None:
        self.name = name
        self.model = model
        self._api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.input_cost_per_1k = input_cost_per_1k
        self.output_cost_per_1k = output_cost_per_1k

    def _cost(self, input_tokens: int, output_tokens: int) -> float:
        return round(
            input_tokens / 1000 * self.input_cost_per_1k
            + output_tokens / 1000 * self.output_cost_per_1k,
            6,
        )

    def complete(self, request: LLMRequest) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": message.role, "content": message.content} for message in request.messages
            ],
            "max_tokens": request.max_output_tokens,
            "temperature": request.temperature,
        }
        try:
            response = httpx.post(
                f"{self.base_url}/chat/completions",
                headers={
                    "Authorization": f"Bearer {self._api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
                timeout=self.timeout,
            )
        except (httpx.TimeoutException, httpx.TransportError, OSError) as exc:
            raise _http_error(exc, self.name) from exc
        if response.status_code >= 400:
            raise _status_error(response, self.name)
        try:
            data = response.json()
            text = str(data["choices"][0]["message"]["content"] or "")
            usage = data.get("usage") or {}
            input_tokens = int(usage.get("prompt_tokens") or 0)
            output_tokens = int(usage.get("completion_tokens") or 0)
            model = str(data.get("model") or self.model)
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise LLMError(
                f"{self.name} returned an unexpected response shape", retryable=False
            ) from exc
        return LLMResponse(
            text=text,
            provider=self.name,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=self._cost(input_tokens, output_tokens),
            profile=self.name,
        )


class AnthropicProvider:
    ANTHROPIC_VERSION = "2023-06-01"

    def __init__(
        self,
        *,
        name: str = "anthropic",
        model: str,
        api_key: str,
        base_url: str = "https://api.anthropic.com",
        timeout: float = 30.0,
        input_cost_per_1k: float = 0.0,
        output_cost_per_1k: float = 0.0,
    ) -> None:
        self.name = name
        self.model = model
        self._api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.input_cost_per_1k = input_cost_per_1k
        self.output_cost_per_1k = output_cost_per_1k

    def _cost(self, input_tokens: int, output_tokens: int) -> float:
        return round(
            input_tokens / 1000 * self.input_cost_per_1k
            + output_tokens / 1000 * self.output_cost_per_1k,
            6,
        )

    def complete(self, request: LLMRequest) -> LLMResponse:
        system = "\n\n".join(m.content for m in request.messages if m.role == "system")
        messages = [
            {"role": m.role if m.role in {"user", "assistant"} else "user", "content": m.content}
            for m in request.messages
            if m.role != "system"
        ]
        if not messages:
            messages = [{"role": "user", "content": "Follow the system instructions."}]
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": request.max_output_tokens,
            "temperature": min(max(request.temperature, 0.0), 1.0),
            "messages": messages,
        }
        if system:
            payload["system"] = system
        try:
            response = httpx.post(
                f"{self.base_url}/v1/messages",
                headers={
                    "x-api-key": self._api_key,
                    "anthropic-version": self.ANTHROPIC_VERSION,
                    "Content-Type": "application/json",
                },
                json=payload,
                timeout=self.timeout,
            )
        except (httpx.TimeoutException, httpx.TransportError, OSError) as exc:
            raise _http_error(exc, self.name) from exc
        if response.status_code >= 400:
            raise _status_error(response, self.name)
        try:
            data = response.json()
            blocks = data.get("content") or []
            text = "".join(
                str(block.get("text") or "") for block in blocks if isinstance(block, dict)
            )
            usage = data.get("usage") or {}
            input_tokens = int(usage.get("input_tokens") or 0)
            output_tokens = int(usage.get("output_tokens") or 0)
            model = str(data.get("model") or self.model)
        except (TypeError, ValueError, AttributeError) as exc:
            raise LLMError(
                f"{self.name} returned an unexpected response shape", retryable=False
            ) from exc
        return LLMResponse(
            text=text,
            provider=self.name,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=self._cost(input_tokens, output_tokens),
            profile=self.name,
        )


class OllamaProvider:
    def __init__(
        self,
        *,
        name: str = "ollama",
        model: str,
        base_url: str = "http://127.0.0.1:11434",
        timeout: float = 60.0,
    ) -> None:
        self.name = name
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def complete(self, request: LLMRequest) -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": message.role, "content": message.content} for message in request.messages
            ],
            "stream": False,
            "options": {
                "temperature": request.temperature,
                "num_predict": request.max_output_tokens,
            },
        }
        try:
            response = httpx.post(
                f"{self.base_url}/api/chat",
                json=payload,
                timeout=self.timeout,
            )
        except (httpx.TimeoutException, httpx.TransportError, OSError) as exc:
            raise _http_error(exc, self.name) from exc
        if response.status_code >= 400:
            raise _status_error(response, self.name)
        try:
            data = response.json()
            text = str((data.get("message") or {}).get("content") or "")
            input_tokens = int(data.get("prompt_eval_count") or 0)
            output_tokens = int(data.get("eval_count") or 0)
            model = str(data.get("model") or self.model)
        except (TypeError, ValueError, AttributeError) as exc:
            raise LLMError(
                f"{self.name} returned an unexpected response shape", retryable=False
            ) from exc
        return LLMResponse(
            text=text,
            provider=self.name,
            model=model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=0.0,
            profile=self.name,
        )


def build_provider(profile: Any, secret_box: SecretBox) -> LLMProvider:
    """Instantiate the provider described by an ``LLMProfile`` row (API key decrypted locally)."""
    provider = str(profile.provider)
    name = str(profile.name)
    if provider == "mock":
        return MockProvider(name=name, model=str(profile.model or "mock-planner"))
    api_key = ""
    if profile.api_key_encrypted:
        api_key = secret_box.decrypt(str(profile.api_key_encrypted))
    if provider in _KEYS_REQUIRED and not api_key:
        raise LLMError(f"profile '{name}' has no API key configured", retryable=False)
    if provider == "openai":
        return OpenAIProvider(
            name=name,
            model=str(profile.model),
            api_key=api_key,
            base_url=str(profile.base_url or "https://api.openai.com/v1"),
            timeout=float(profile.timeout_seconds),
            input_cost_per_1k=float(profile.input_cost_per_1k),
            output_cost_per_1k=float(profile.output_cost_per_1k),
        )
    if provider == "openai_compatible":
        if not profile.base_url:
            raise LLMError(f"profile '{name}' requires a base URL", retryable=False)
        return OpenAIProvider(
            name=name,
            model=str(profile.model),
            api_key=api_key,
            base_url=str(profile.base_url),
            timeout=float(profile.timeout_seconds),
            input_cost_per_1k=float(profile.input_cost_per_1k),
            output_cost_per_1k=float(profile.output_cost_per_1k),
        )
    if provider == "anthropic":
        return AnthropicProvider(
            name=name,
            model=str(profile.model),
            api_key=api_key,
            base_url=str(profile.base_url or "https://api.anthropic.com"),
            timeout=float(profile.timeout_seconds),
            input_cost_per_1k=float(profile.input_cost_per_1k),
            output_cost_per_1k=float(profile.output_cost_per_1k),
        )
    if provider == "ollama":
        return OllamaProvider(
            name=name,
            model=str(profile.model),
            base_url=str(profile.base_url or "http://127.0.0.1:11434"),
            timeout=float(profile.timeout_seconds),
        )
    raise LLMError(f"profile '{name}' uses unsupported provider '{provider}'", retryable=False)
