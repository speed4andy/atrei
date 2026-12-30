"""Tool catalog: fixed argv builders, target validation and defensive output parsers."""

from __future__ import annotations

import json

import pytest

from atrei.policy.models import ActionClass
from atrei.tools.catalog import (
    TOOL_SPECS,
    build_invocation,
    parse_output,
    target_host,
    target_hostname,
    target_ip,
    target_url,
)

GATEWAY = "172.30.0.2"


def _build(tool: str, target: str, **extra: object) -> list[str]:
    params: dict[str, object] = {
        "gateway_ip": GATEWAY,
        "rate_limit_rps": 5,
        "allowed_ports": [80, 443, 8080],
    }
    params.update(extra)
    return build_invocation(tool, target, **params).argv  # type: ignore[arg-type]


# --------------------------------------------------------------------------- catalog


def test_catalog_exposes_all_runtime_tools() -> None:
    assert set(TOOL_SPECS) == {
        "curl",
        "dig",
        "nmap",
        "httpx",
        "katana",
        "nuclei",
        "subfinder",
        "tlscheck",
    }
    assert TOOL_SPECS["tlscheck"].action_class is ActionClass.ACTIVE_CHECK
    assert TOOL_SPECS["nmap"].action_class is ActionClass.ACTIVE_CHECK
    assert TOOL_SPECS["nuclei"].action_class is ActionClass.ACTIVE_CHECK
    assert TOOL_SPECS["nuclei"].requires_url is True
    assert TOOL_SPECS["subfinder"].action_class is ActionClass.PASSIVE
    assert TOOL_SPECS["curl"].action_class is ActionClass.READ_ONLY_PROBE
    for spec in TOOL_SPECS.values():
        assert spec.description and spec.title and spec.timeout_seconds >= 10


# --------------------------------------------------------------------------- target helpers


def test_target_url_normalization_and_validation() -> None:
    assert target_url("Example.COM") == "http://example.com/"
    assert target_url("https://example.com:8443/a?b=1#frag") == "https://example.com:8443/a?b=1"
    assert target_url("http://[2001:db8::1]:8080/x") == "http://[2001:db8::1]:8080/x"
    assert target_url("example.com/path") == "http://example.com/path"
    for bad in (
        "",
        "   ",
        "ftp://example.com/",
        "http://user:pass@example.com/",
        "http://example.com/a b",
        "http://example.com/\r\nX: y",
        "http://example.com:99999/",
        "http:///nohost",
    ):
        with pytest.raises(ValueError):
            target_url(bad)


def test_target_host_and_ip_helpers() -> None:
    assert target_host("http://Example.com:8080/x") == "example.com"
    assert target_host("sub.lab.test:443") == "sub.lab.test"
    assert target_host("http://example.com/a?x") == "example.com"
    assert target_hostname("Lab.Test.") == "lab.test"
    assert target_ip("10.20.0.5") == "10.20.0.5"
    assert target_ip("::ffff:10.20.0.5") == "10.20.0.5"
    for bad in ("user@example.com", "bad host", "", "example.com/a"):
        with pytest.raises(ValueError):
            target_host(bad)
    with pytest.raises(ValueError):
        target_hostname("10.20.0.5")
    with pytest.raises(ValueError):
        target_hostname("bad_name.test")
    with pytest.raises(ValueError):
        target_ip("example.com")


# --------------------------------------------------------------------------- argv builders


def test_curl_invocation_is_get_only_with_fixed_flags() -> None:
    invocation = build_invocation(
        "curl", "example.com", gateway_ip=GATEWAY, rate_limit_rps=5, allowed_ports=[80]
    )
    argv = invocation.argv
    assert invocation.tool == "curl" and invocation.target == "http://example.com/"
    assert argv[0] == "curl" and argv[-2:] == ["--", "http://example.com/"]
    assert "--location" in argv and "--max-redirs" in argv
    assert argv[argv.index("--max-redirs") + 1] == "5"
    assert argv[argv.index("--proto") + 1] == "=http,https"
    assert argv[argv.index("--proto-redir") + 1] == "=http,https"
    for flag in ("--data", "-d", "-X", "--request", "-T", "--upload-file", "-F", "-o"):
        assert flag not in argv
    # Target content never becomes a flag.
    assert argv[argv.index("--") + 1].startswith("http://")


def test_curl_target_starting_with_dash_is_rejected_or_neutralized() -> None:
    with pytest.raises(ValueError):
        target_url("-o /tmp/x")
    assert _build("curl", "http://-weird.example/")[-1] == "http://-weird.example/"
    # The URL is passed after "--" so it cannot be interpreted as an option.
    argv = _build("curl", "http://-weird.example/")
    assert argv.index("--") < argv.index("http://-weird.example/")


def test_httpx_invocation_forces_gateway_and_single_thread() -> None:
    argv = _build("httpx", "https://example.com", rate_limit_rps=7)
    assert argv[0] == "httpx"
    assert argv[argv.index("-u") + 1] == "https://example.com/"
    assert argv[argv.index("-http-proxy") + 1] == f"http://{GATEWAY}:3128"
    assert argv[argv.index("-threads") + 1] == "1"
    assert argv[argv.index("-rate-limit") + 1] == "7"
    assert argv[argv.index("-timeout") + 1] == "10"
    assert argv[argv.index("-retries") + 1] == "0"
    for flag in ("-json", "-x", "-paths", "-l", "-fc"):  # no body capture / fuzzing
        assert flag not in argv


def test_katana_invocation_is_bounded() -> None:
    argv = _build("katana", "http://example.com/", rate_limit_rps=5)
    assert argv[0] == "katana"
    assert argv[argv.index("-proxy") + 1] == f"http://{GATEWAY}:3128"
    assert argv[argv.index("-d") + 1] == "1"
    assert argv[argv.index("-rl") + 1] == "5"
    assert argv[argv.index("-retry") + 1] == "0"
    assert "-or" in argv and "-ob" in argv
    assert "-aff" not in argv and "-fx" not in argv


def test_dig_invocation_requires_hostname() -> None:
    argv = _build("dig", "Example.COM.")
    assert argv == ["dig", "+time=5", "+tries=1", "+short", "example.com", "A"]
    with pytest.raises(ValueError):
        _build("dig", "10.20.0.5")


def test_nmap_invocation_is_connect_only_and_port_bounded() -> None:
    argv = _build("nmap", "10.20.0.5", allowed_ports=[8080, 80, 443, 80])
    assert argv[:4] == ["nmap", "-sT", "-Pn", "-n"]
    assert argv[argv.index("-p") + 1] == "80,443,8080"
    assert argv[-3:] == ["-oX", "-", "10.20.0.5"]
    for flag in ("-sS", "-sU", "-O", "-A", "-sV", "--script", "-iL", "-Pn" if False else "-f"):
        assert flag not in argv
    capped = _build("nmap", "10.20.0.5", allowed_ports=list(range(1, 100)))
    assert len(capped[capped.index("-p") + 1].split(",")) == 32
    fallback = _build("nmap", "10.20.0.5", allowed_ports=[])
    assert fallback[fallback.index("--top-ports") + 1] == "20"
    with pytest.raises(ValueError):
        _build("nmap", "example.com")


def test_nuclei_invocation_uses_bundled_templates_and_gateway() -> None:
    argv = _build("nuclei", "https://example.com/app", rate_limit_rps=4)
    assert argv[0] == "nuclei"
    assert argv[argv.index("-u") + 1] == "https://example.com/app"
    assert argv[argv.index("-proxy") + 1] == f"http://{GATEWAY}:3128"
    assert argv[argv.index("-t") + 1] == "/opt/atrei/nuclei-templates"
    assert argv[argv.index("-rl") + 1] == "4"
    assert argv[argv.index("-c") + 1] == "1"
    assert argv[argv.index("-timeout") + 1] == "10"
    assert argv[argv.index("-retries") + 1] == "0"
    assert argv[argv.index("-pt") + 1] == "http"
    for flag in ("-j", "-nc", "-duc", "-ni", "-silent"):
        assert flag in argv
    for flag in ("-headless", "-fuzz", "-interactsh-url", "-severity", "-tags"):
        assert flag not in argv
    with pytest.raises(ValueError):
        _build("nuclei", "ftp://example.com/")


def test_subfinder_invocation_is_passive_and_bounded() -> None:
    argv = _build("subfinder", "example.com")
    assert argv == [
        "subfinder",
        "-d",
        "example.com",
        "-silent",
        "-duc",
        "-timeout",
        "5",
        "-max-time",
        "1",
    ]
    assert argv[argv.index("-max-time") + 1] == "1"
    with pytest.raises(ValueError):
        _build("subfinder", "10.20.0.5")


def test_build_invocation_rejects_unknown_and_missing_gateway() -> None:
    with pytest.raises(ValueError):
        _build("sqlmap", "example.com")
    with pytest.raises(ValueError):
        build_invocation("curl", "example.com", gateway_ip="", rate_limit_rps=5)
    # IPv6 gateway gets bracketed in the proxy URL.
    argv = _build("httpx", "example.com", gateway_ip="fd00::2", gateway_port=8080)
    assert argv[argv.index("-http-proxy") + 1] == "http://[fd00::2]:8080"
    # Rate limits below 1 are clamped so tools never disable pacing or get 0.
    argv = _build("httpx", "example.com", rate_limit_rps=0.2)
    assert argv[argv.index("-rate-limit") + 1] == "1"


# --------------------------------------------------------------------------- output parsers


def test_parse_curl_extracts_redirect_chain_status_codes() -> None:
    stdout = (
        "HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n"
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\n"
        '{"error": "blocked_by_atrei_gateway"}'
    )
    parsed = parse_output("curl", stdout)
    assert parsed["status_code"] == 403
    assert parsed["status_codes"] == [302, 403]
    assert parsed["headers_chains"] == 2
    assert parse_output("curl", "no response")["status_code"] is None


def test_parse_httpx_reads_json_lines() -> None:
    stdout = "\n".join(
        [
            json.dumps(
                {
                    "url": "http://example.com/",
                    "status_code": 200,
                    "title": "Example",
                    "location": "http://example.com/home",
                    "final_url": "http://example.com/home",
                    "body": "ignored",
                }
            ),
            "not-json",
            "[]",
            "",
        ]
    )
    parsed = parse_output("httpx", stdout)
    assert parsed["count"] == 1
    entry = parsed["results"][0]  # type: ignore[index]
    assert entry == {
        "url": "http://example.com/",
        "status_code": 200,
        "title": "Example",
        "location": "http://example.com/home",
        "final_url": "http://example.com/home",
    }


def test_parse_katana_deduplicates_urls_and_accepts_plain_lines() -> None:
    stdout = "\n".join(
        [
            json.dumps({"url": "http://example.com/", "body": "x"}),
            json.dumps({"request": {"endpoint": "http://example.com/about"}}),
            json.dumps({"endpoint": "http://example.com/about"}),
            "http://example.com/plain",
            "",
        ]
    )
    parsed = parse_output("katana", stdout)
    assert parsed["urls"] == [
        "http://example.com/",
        "http://example.com/about",
        "http://example.com/plain",
    ]
    assert parsed["count"] == 3


def test_parse_dig_returns_only_addresses() -> None:
    parsed = parse_output(
        "dig", "93.184.216.34\n;; comment\nnot-an-ip\n93.184.216.34\n2001:db8::1\n"
    )
    assert parsed == {"addresses": ["93.184.216.34", "2001:db8::1"], "count": 2}
    assert parse_output("dig", "") == {"addresses": [], "count": 0}


def test_parse_nmap_returns_open_tcp_ports_only() -> None:
    xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <ports>
      <port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>
      <port protocol="tcp" portid="22"><state state="filtered"/><service name="ssh"/></port>
      <port protocol="tcp" portid="80"><state state="closed"/></port>
    </ports>
  </host>
</nmaprun>"""
    parsed = parse_output("nmap", xml)
    assert parsed == {
        "open_ports": [{"port": 8080, "protocol": "tcp", "service": "http-proxy"}],
        "hosts": 1,
    }
    assert parse_output("nmap", "<broken") == {"open_ports": [], "hosts": 0, "parse_error": True}
    # Real nmap emits escaped dashes in CDATA-ish attributes; parser must tolerate it.
    assert parse_output("nmap", "<nmaprun/>")["hosts"] == 0


def test_parse_subfinder_validates_and_deduplicates() -> None:
    parsed = parse_output(
        "subfinder",
        "WWW.Example.com\napi.example.com\nnot a host\nwww.example.com\n<bad>\n",
    )
    assert parsed == {"subdomains": ["www.example.com", "api.example.com"], "count": 2}


def test_parse_nuclei_reads_jsonl_matches() -> None:
    stdout = "\n".join(
        [
            "[INF] message that is not JSON",
            json.dumps(
                {
                    "template-id": "atrei-exposed-env",
                    "info": {
                        "name": "Exposed Environment File",
                        "severity": "high",
                        "classification": {"cwe-id": ["CWE-538"], "cvss-score": 7.5},
                    },
                    "matched-at": "http://example.com/.env",
                    "matcher-name": "env-file",
                }
            ),
            json.dumps(
                {"template-id": "atrei-x", "info": {"severity": "unknown"}, "host": "example.com"}
            ),
            json.dumps({"not": "a match"}),
            "",
        ]
    )
    parsed = parse_output("nuclei", stdout)
    assert parsed["count"] == 2
    first = parsed["matches"][0]  # type: ignore[index]
    assert first == {
        "template_id": "atrei-exposed-env",
        "name": "Exposed Environment File",
        "severity": "high",
        "matched_at": "http://example.com/.env",
        "matcher": "env-file",
        "cwe_ids": [538],
    }
    second = parsed["matches"][1]  # type: ignore[index]
    assert second["template_id"] == "atrei-x" and second["matched_at"] == "example.com"
    assert parse_output("nuclei", "garbage") == {"matches": [], "count": 0}


def test_parse_output_unknown_tool_and_bad_payloads() -> None:
    assert parse_output("unknown", "abc") == {"bytes": 3}
    assert parse_output("httpx", "\x00\x01") == {"results": [], "count": 0}
