"""LLM provider abstraction: request/response types, encrypted key storage and failover router."""

from atrei.llm.crypto import SecretBox, SecretBoxError
from atrei.llm.providers import (
    PROVIDER_TYPES,
    AnthropicProvider,
    LLMProvider,
    MockProvider,
    OllamaProvider,
    OpenAIProvider,
    build_provider,
)
from atrei.llm.router import LLMRouter, LLMUnavailable, RouteResult
from atrei.llm.types import ChatMessage, LLMError, LLMRequest, LLMResponse

__all__ = [
    "PROVIDER_TYPES",
    "AnthropicProvider",
    "ChatMessage",
    "LLMError",
    "LLMProvider",
    "LLMRequest",
    "LLMResponse",
    "LLMRouter",
    "LLMUnavailable",
    "MockProvider",
    "OllamaProvider",
    "OpenAIProvider",
    "RouteResult",
    "SecretBox",
    "SecretBoxError",
    "build_provider",
]
