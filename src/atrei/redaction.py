"""Best-effort secret redaction applied before any evidence is persisted.

Evidence may contain cookies, authorization headers, tokens in URLs or JSON bodies. ATREI
redacts these patterns deterministically before hashing and storing content, records which
redaction rules fired, and marks the evidence record as redacted. Redaction reduces exposure; it
is not a guarantee - treat the evidence directory as sensitive data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

REDACTED = "[REDACTED]"

_HEADER_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    # Authorization / Proxy-Authorization header values (scheme and credentials).
    (
        "authorization_header",
        re.compile(r"(?im)^([ \t]*(?:proxy-)?authorization[ \t]*:[ \t]*)[^\r\n]*"),
        r"\1" + REDACTED,
    ),
    # Cookie / Set-Cookie header values.
    (
        "cookie_header",
        re.compile(r"(?im)^([ \t]*(?:set-)?cookie[ \t]*:[ \t]*)[^\r\n]*"),
        r"\1" + REDACTED,
    ),
    # API keys and session tokens carried in custom headers.
    (
        "api_key_header",
        re.compile(
            r"(?im)^([ \t]*(?:x-api-key|x-auth-token|x-access-token|x-session-token|"
            r"x-csrf-token|x-xsrf-token|api-key|ocp-apim-subscription-key|"
            r"proxy-authenticate)[ \t]*:[ \t]*)[^\r\n]*"
        ),
        r"\1" + REDACTED,
    ),
]

_BODY_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    # PEM private key blocks.
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED PRIVATE KEY]",
    ),
    # JSON Web Tokens (three base64url segments, header starts with {"alg"...} -> "eyJ").
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        REDACTED,
    ),
    # userinfo in URLs: scheme://user:password@host
    (
        "url_userinfo",
        re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"),
        r"\1" + REDACTED + "@",
    ),
    # Inline "Bearer <token>" / "Basic <base64>" values.
    (
        "auth_scheme_token",
        re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
        r"\1 " + REDACTED,
    ),
    # Secret-named query / form parameters.
    (
        "secret_parameter",
        re.compile(
            r"(?i)([?&;\s\"']|\b)((?:access_token|refresh_token|id_token|api[_-]?key|apikey|"
            r"client_secret|secret|password|passwd|pwd|sessionid|session_id|session|token|"
            r"signature|sig|auth|key))=([^&\s\"'<>#]+)"
        ),
        r"\1\2=" + REDACTED,
    ),
    # .env / shell style assignments with secret-looking names: DB_PASSWORD=hunter2
    (
        "secret_env_assignment",
        re.compile(
            r"(?im)^([ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|"
            r"API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY)[A-Z0-9_]*[ \t]*=[ \t]*)(\S+)"
        ),
        r"\1" + REDACTED,
    ),
    # Secret-named JSON string fields: "password": "hunter2"
    (
        "secret_json_field",
        re.compile(
            r"(?i)(\"(?:access_token|refresh_token|id_token|api[_-]?key|apikey|client_secret|"
            r"secret|password|passwd|pwd|session_id|session|token|authorization|cookie|"
            r"private_key)\"\s*:\s*)\"(?:[^\"\\]|\\.)*\""
        ),
        r'\1"' + REDACTED + '"',
    ),
    # Secret-named JSON numeric fields (e.g. "pin": 1234 is not covered; numeric tokens are rare).
]


@dataclass(frozen=True)
class RedactionResult:
    text: str
    labels: list[str]
    changed: bool


def redact_text(text: str) -> RedactionResult:
    """Redact likely secrets from ``text`` and report which rule categories fired."""
    labels: list[str] = []
    current = text
    for label, pattern, replacement in (*_HEADER_PATTERNS, *_BODY_PATTERNS):
        updated = pattern.sub(replacement, current)
        if updated != current:
            labels.append(label)
            current = updated
    return RedactionResult(text=current, labels=labels, changed=bool(labels))
