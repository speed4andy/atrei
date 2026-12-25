"""Secret redaction and CVSS scoring/validation tests."""

from __future__ import annotations

import pytest

from atrei.findings.cvss import (
    CvssError,
    cvss_v31_score,
    severity_from_score,
    validate_cvss,
    validate_cvss_v4_vector,
)
from atrei.redaction import REDACTED, redact_text

# --------------------------------------------------------------------------- redaction


def test_redact_authorization_cookie_and_api_key_headers() -> None:
    raw = (
        "HTTP/1.1 200 OK\r\n"
        "Authorization: Bearer super-secret-token\r\n"
        "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"
        "Set-Cookie: session=abc123; Path=/; HttpOnly\r\n"
        "Cookie: other=def456\r\n"
        "X-Api-Key: key-123456\r\n"
        "X-Auth-Token: tok-abcdef\r\n"
        "Content-Type: text/html\r\n"
        "\r\n"
        "<h1>hi</h1>"
    )
    result = redact_text(raw)
    assert result.changed is True
    assert "super-secret-token" not in result.text
    assert "dXNlcjpwYXNz" not in result.text
    assert "abc123" not in result.text
    assert "def456" not in result.text
    assert "key-123456" not in result.text
    assert "tok-abcdef" not in result.text
    assert f"Authorization: {REDACTED}" in result.text
    assert f"Set-Cookie: {REDACTED}" in result.text
    assert "Content-Type: text/html" in result.text
    assert "<h1>hi</h1>" in result.text
    assert set(result.labels) >= {
        "authorization_header",
        "cookie_header",
        "api_key_header",
    }


def test_redact_tokens_in_urls_json_and_jwt() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123"
    raw = (
        '{"user": "alice", "password": "hunter2", "api_key": "sk-live-123", '
        f'"access_token": "tok-xyz", "jwt": "{jwt}"}}\n'
        "GET /cb?token=abc123&next=1&api_key=zzz HTTP/1.1\n"
        "url=https://example.com/?signature=sig123&safe=yes\n"
    )
    result = redact_text(raw)
    for leaked in ("hunter2", "sk-live-123", "tok-xyz", "abc123", "zzz", "sig123", jwt):
        assert leaked not in result.text
    assert '"user": "alice"' in result.text
    assert '"password": "[REDACTED]"' in result.text
    assert "next=1" in result.text and "safe=yes" in result.text
    assert "token=[REDACTED]" in result.text
    assert set(result.labels) >= {"secret_json_field", "secret_parameter", "jwt"}


def test_redact_bearer_basic_userinfo_and_private_key() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    raw = (
        f"{pem}\n"
        "header value Bearer abcdefghijklmnop and Basic dXNlcjpwYXNz\n"
        "https://admin:s3cr3t@example.com/path\n"
        "Authorization: Digest username=alice, response=deadbeef\n"
    )
    result = redact_text(raw)
    assert "MIIEowIBAAKCAQEA" not in result.text
    assert "[REDACTED PRIVATE KEY]" in result.text
    assert "abcdefghijklmnop" not in result.text
    assert "dXNlcjpwYXNz" not in result.text
    assert "admin:s3cr3t@" not in result.text
    assert f"https://{REDACTED}@example.com/path" in result.text
    assert "deadbeef" not in result.text
    assert {"private_key", "auth_scheme_token", "url_userinfo"} <= set(result.labels)


def test_redact_env_style_assignments() -> None:
    raw = "APP_NAME=lab\nDB_PASSWORD=hunter2\nexport API_KEY=sk-live-123\nNORMAL_SETTING=enabled\n"
    result = redact_text(raw)
    assert "hunter2" not in result.text and "sk-live-123" not in result.text
    assert "DB_PASSWORD=[REDACTED]" in result.text
    assert "export API_KEY=[REDACTED]" in result.text
    assert "APP_NAME=lab" in result.text and "NORMAL_SETTING=enabled" in result.text
    assert "secret_env_assignment" in result.labels


def test_redaction_leaves_clean_content_untouched() -> None:
    clean = (
        "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/plain\r\n\r\n"
        "monkey=banana is not a secret; normal=text&page=2"
    )
    result = redact_text(clean)
    assert result.changed is False
    assert result.labels == []
    assert result.text == clean


# --------------------------------------------------------------------------- CVSS


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", 4.3),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ],
)
def test_cvss_v31_base_scores(vector: str, expected: float) -> None:
    assert cvss_v31_score(vector) == expected


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # missing metric
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # duplicate
        "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H",  # wrong version
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # bad AV
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Z/C:H/I:H/A:H",  # bad scope
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:Q/A:H",  # bad CIA
        "not a vector",
    ],
)
def test_cvss_v31_rejects_malformed_vectors(vector: str) -> None:
    with pytest.raises(CvssError):
        cvss_v31_score(vector)


def test_severity_from_score_boundaries() -> None:
    assert severity_from_score(None) == "info"
    assert severity_from_score(0.0) == "info"
    assert severity_from_score(0.1) == "low"
    assert severity_from_score(3.9) == "low"
    assert severity_from_score(4.0) == "medium"
    assert severity_from_score(6.9) == "medium"
    assert severity_from_score(7.0) == "high"
    assert severity_from_score(8.9) == "high"
    assert severity_from_score(9.0) == "critical"
    assert severity_from_score(10.0) == "critical"


def test_validate_cvss_combinations() -> None:
    score, v4 = validate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", None)
    assert score == 7.5 and v4 is None

    assert validate_cvss(None, None) == (None, None)
    assert validate_cvss(None, 6.5) == (6.5, None)
    with pytest.raises(CvssError):
        validate_cvss(None, 11.0)
    with pytest.raises(CvssError):
        validate_cvss(None, -1.0)
    with pytest.raises(CvssError, match="does not match"):
        validate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 9.8)
    assert validate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5)[0] == 7.5


def test_validate_cvss_v4_vector() -> None:
    valid = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert validate_cvss_v4_vector(valid) is True
    assert validate_cvss_v4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H") is False
    assert validate_cvss_v4_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") is False
    assert (
        validate_cvss_v4_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:?")
        is False
    )
    assert validate_cvss(None, None, valid)[1] == valid
    with pytest.raises(CvssError, match=r"CVSS v4\.0"):
        validate_cvss(None, None, "CVSS:4.0/AV:N")
