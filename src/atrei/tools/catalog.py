"""Baseline recon tool catalog: strict argv builders and defensive output parsers.

Every adapter builds a fixed argv list (never a shell string) from a validated target. Target
data is passed as a distinct argv element; no flag is ever constructed from target content.
The worker image maps the logical executable names to their absolute binary paths.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from atrei.policy.models import ActionClass
from atrei.policy.scope import host_port, normalize_host, parse_target, try_parse_ip
from atrei.tools.tls import parse_probe_output

_HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$"
)
_HTTP_STATUS_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b", re.MULTILINE)
MAX_PORTS = 32


@dataclass(frozen=True)
class ToolSpec:
    name: str
    title: str
    description: str
    action_class: ActionClass
    requires_url: bool
    timeout_seconds: int
    passive_sources: bool = False


@dataclass(frozen=True)
class ToolInvocation:
    tool: str
    argv: list[str]
    timeout_seconds: int
    target: str


TOOL_SPECS: dict[str, ToolSpec] = {
    "curl": ToolSpec(
        name="curl",
        title="HTTP probe (curl)",
        description=(
            "Fetch one URL with a read-only GET and follow up to 5 redirects. Every hop is "
            "re-checked by the gateway; out-of-scope and metadata redirects are blocked."
        ),
        action_class=ActionClass.READ_ONLY_PROBE,
        requires_url=True,
        timeout_seconds=30,
    ),
    "dig": ToolSpec(
        name="dig",
        title="DNS lookup (dig)",
        description=(
            "Resolve A records for one in-scope hostname through the gateway's "
            "scope-enforcing DNS resolver."
        ),
        action_class=ActionClass.READ_ONLY_PROBE,
        requires_url=False,
        timeout_seconds=20,
    ),
    "nmap": ToolSpec(
        name="nmap",
        title="Safe port check (nmap)",
        description=(
            "TCP connect scan of the engagement's allowed ports, routed through the gateway's "
            "CONNECT proxy (proxychains-ng). Targets must be IP addresses inside the "
            "engagement's in-scope IP ranges; no SYN scans, OS detection or scripts."
        ),
        action_class=ActionClass.ACTIVE_CHECK,
        requires_url=False,
        timeout_seconds=75,
    ),
    "httpx": ToolSpec(
        name="httpx",
        title="HTTP fingerprint (httpx)",
        description=(
            "Read-only HTTP probe that reports status code, page title and redirect location "
            "as JSON lines. No brute forcing or path fuzzing."
        ),
        action_class=ActionClass.READ_ONLY_PROBE,
        requires_url=True,
        timeout_seconds=30,
    ),
    "katana": ToolSpec(
        name="katana",
        title="Bounded crawl (katana)",
        description=(
            "Crawl one starting URL to depth 1 with a small URL cap to discover links and "
            "endpoints. Every request goes through the gateway; raw bodies are omitted."
        ),
        action_class=ActionClass.ACTIVE_CHECK,
        requires_url=True,
        timeout_seconds=70,
    ),
    "nuclei": ToolSpec(
        name="nuclei",
        title="Safe template checks (nuclei)",
        description=(
            "Runs ATREI's bundled non-destructive nuclei templates (exposed environment file, "
            "VCS metadata, directory listing) through the gateway proxy. Fixed read-only "
            "GET probes only; no fuzzing, no brute force, no OAST/interactsh."
        ),
        action_class=ActionClass.ACTIVE_CHECK,
        requires_url=True,
        timeout_seconds=110,
    ),
    "subfinder": ToolSpec(
        name="subfinder",
        title="Passive subdomain lookup (subfinder)",
        description=(
            "Passive subdomain enumeration using configured public passive sources "
            "(ATREI_PASSIVE_SOURCE_HOSTS). No packets are sent to the target; without "
            "configured passive sources the gateway blocks all egress and the result is empty."
        ),
        action_class=ActionClass.PASSIVE,
        requires_url=False,
        timeout_seconds=90,
        passive_sources=True,
    ),
    "tlscheck": ToolSpec(
        name="tlscheck",
        title="TLS certificate check (tlscheck)",
        description=(
            "Inspect the TLS certificate and accepted protocol versions of one host, host:port "
            "or https:// URL (port 443 by default) with plain handshakes through the gateway's "
            "CONNECT proxy. No HTTP request or other application data is sent."
        ),
        action_class=ActionClass.ACTIVE_CHECK,
        requires_url=False,
        timeout_seconds=60,
    ),
}


def target_url(target: str) -> str:
    """Validate and normalize a URL target (bare hosts default to ``http://host/``)."""
    raw = target.strip()
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("empty or invalid target")
    if any(ch.isspace() for ch in raw):
        raise ValueError("target must not contain whitespace")
    value = raw if "://" in raw else f"http://{raw}"
    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("only http:// and https:// targets are supported")
    if parts.username is not None or parts.password is not None:
        raise ValueError("userinfo in URLs is not allowed")
    try:
        host_raw = parts.hostname
        parts.port  # noqa: B018 - access validates the port
    except ValueError as exc:
        raise ValueError(f"invalid target URL: {exc}") from exc
    if not host_raw:
        raise ValueError("target URL has no host")
    # Reuse the policy parser to reject control characters, whitespace and bad ports.
    parse_target(value)
    host = normalize_host(host_raw)
    netloc = (
        host_port(host, parts.port)
        if parts.port is not None
        else (f"[{host}]" if ":" in host else host)
    )
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def target_host(target: str) -> str:
    """Extract a normalized hostname from a URL or bare ``host[:port]`` target."""
    raw = target.strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("empty or invalid target")
    if "://" in raw:
        host, _port = parse_target(raw)
        return host
    if "/" in raw or "?" in raw or "#" in raw or "@" in raw:
        raise ValueError("expected a hostname, not a path or URL with userinfo")
    host, _port = parse_target(raw)
    return host


def target_hostname(target: str) -> str:
    host = target_host(target)
    if try_parse_ip(host) is not None:
        raise ValueError("this tool requires a hostname, not an IP address")
    if not _HOSTNAME_PATTERN.match(host):
        raise ValueError(f"invalid hostname '{host}'")
    return host


def target_ip(target: str) -> str:
    host = target_host(target)
    ip = try_parse_ip(host)
    if ip is None:
        raise ValueError("this tool requires an IP address target (not a hostname)")
    return str(ip)


def target_tls(target: str) -> tuple[str, int]:
    """Extract ``(host, port)`` for a TLS check from ``host[:port]`` or an ``https://`` URL."""
    raw = target.strip()
    if "://" in raw:
        url = urlsplit(target_url(raw))
        if url.scheme != "https":
            raise ValueError("TLS checks need an https:// URL or a host[:port] target")
    else:
        target_host(raw)  # rejects paths, userinfo and control characters
    host, port = parse_target(raw)
    # The host ends up in the CONNECT request line, so only clean names and addresses pass.
    ip = try_parse_ip(host)
    if ip is None and not _HOSTNAME_PATTERN.match(host):
        raise ValueError(f"invalid hostname '{host}'")
    return host if ip is None else str(ip), port if port is not None else 443


def build_invocation(
    tool: str,
    target: str,
    *,
    gateway_ip: str,
    rate_limit_rps: float,
    allowed_ports: list[int] | tuple[int, ...] = (),
    gateway_port: int = 3128,
) -> ToolInvocation:
    """Build a fixed, shell-free argv invocation for a tool and validated target."""
    spec = TOOL_SPECS.get(tool)
    if spec is None:
        raise ValueError(f"unknown tool '{tool}'")
    if not gateway_ip:
        raise ValueError("gateway address is required")
    proxy_url = f"http://{host_port(gateway_ip, gateway_port)}"
    rate = max(1, int(rate_limit_rps))

    if tool == "curl":
        url = target_url(target)
        argv = [
            "curl",
            "--silent",
            "--show-error",
            "--include",
            "--location",
            "--max-redirs",
            "5",
            "--max-time",
            "20",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
            "--user-agent",
            "atrei-recon/0.1",
            "--",
            url,
        ]
        return ToolInvocation("curl", argv, spec.timeout_seconds, url)
    if tool == "httpx":
        url = target_url(target)
        argv = [
            "httpx",
            "-u",
            url,
            "-silent",
            "-nc",
            "-j",
            "-duc",
            "-sc",
            "-title",
            "-location",
            "-timeout",
            "10",
            "-retries",
            "0",
            "-threads",
            "1",
            "-rate-limit",
            str(rate),
            "-http-proxy",
            proxy_url,
        ]
        return ToolInvocation("httpx", argv, spec.timeout_seconds, url)
    if tool == "katana":
        url = target_url(target)
        argv = [
            "katana",
            "-u",
            url,
            "-silent",
            "-nc",
            "-j",
            "-duc",
            "-or",
            "-ob",
            "-d",
            "1",
            "-rl",
            str(rate),
            "-retry",
            "0",
            "-timeout",
            "10",
            "-proxy",
            proxy_url,
        ]
        return ToolInvocation("katana", argv, spec.timeout_seconds, url)
    if tool == "dig":
        host = target_hostname(target)
        argv = ["dig", "+time=5", "+tries=1", "+short", host, "A"]
        return ToolInvocation("dig", argv, spec.timeout_seconds, host)
    if tool == "nmap":
        host = target_ip(target)
        ports = sorted({int(port) for port in allowed_ports})[:MAX_PORTS]
        # The worker routes nmap's connect() calls through the gateway with proxychains-ng
        # (HTTP CONNECT); every connection is re-validated by the gateway in code.
        argv = [
            "nmap",
            "-sT",
            "-Pn",
            "-n",
            "--max-retries",
            "1",
            "--host-timeout",
            "45s",
            "--max-rate",
            str(rate),
        ]
        if ports:
            argv.extend(["-p", ",".join(str(port) for port in ports)])
        else:
            argv.extend(["--top-ports", "20"])
        argv.extend(["-oX", "-", host])
        return ToolInvocation("nmap", argv, spec.timeout_seconds, host)
    if tool == "nuclei":
        url = target_url(target)
        argv = [
            "nuclei",
            "-u",
            url,
            "-silent",
            "-nc",
            "-j",
            "-duc",
            "-ni",
            "-pt",
            "http",
            "-t",
            "/opt/atrei/nuclei-templates",
            "-proxy",
            proxy_url,
            "-rl",
            str(rate),
            "-c",
            "1",
            "-timeout",
            "10",
            "-retries",
            "0",
        ]
        return ToolInvocation("nuclei", argv, spec.timeout_seconds, url)
    if tool == "subfinder":
        host = target_hostname(target)
        argv = [
            "subfinder",
            "-d",
            host,
            "-silent",
            "-duc",
            "-timeout",
            "5",
            "-max-time",
            "1",
        ]
        return ToolInvocation("subfinder", argv, spec.timeout_seconds, host)
    if tool == "tlscheck":
        host, port = target_tls(target)
        argv = [
            "tlscheck",
            "--proxy",
            host_port(gateway_ip, gateway_port),
            "--host",
            host,
            "--port",
            str(port),
        ]
        # The port is always explicit so that the policy engine checks it against the scope.
        return ToolInvocation("tlscheck", argv, spec.timeout_seconds, host_port(host, port))
    raise ValueError(f"tool '{tool}' has no adapter")


# --------------------------------------------------------------------------- output parsers


def _parse_curl(stdout: str) -> dict[str, object]:
    status_codes = [int(code) for code in _HTTP_STATUS_LINE.findall(stdout)]
    return {
        "status_code": status_codes[-1] if status_codes else None,
        "status_codes": status_codes,
        "headers_chains": len(status_codes),
        "bytes": len(stdout.encode("utf-8", errors="replace")),
    }


def _parse_httpx(stdout: str) -> dict[str, object]:
    results: list[dict[str, object]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict):
            continue
        entry: dict[str, object] = {
            "url": str(row.get("url") or ""),
            "status_code": row.get("status_code"),
        }
        if row.get("title"):
            entry["title"] = str(row["title"])
        if row.get("location"):
            entry["location"] = str(row["location"])
        if row.get("final_url"):
            entry["final_url"] = str(row["final_url"])
        results.append(entry)
        if len(results) >= 50:
            break
    return {"results": results, "count": len(results)}


def _parse_katana(stdout: str) -> dict[str, object]:
    urls: list[str] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        candidate: str | None = None
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            row = None
        if isinstance(row, dict):
            for key in ("url", "endpoint"):
                if isinstance(row.get(key), str):
                    candidate = row[key]
                    break
            if candidate is None and isinstance(row.get("request"), dict):
                endpoint = row["request"].get("endpoint")
                if isinstance(endpoint, str):
                    candidate = endpoint
        else:
            # Plain-line fallback (non-JSON output).
            candidate = line
        if candidate and candidate not in urls:
            urls.append(candidate)
        if len(urls) >= 200:
            break
    return {"urls": urls, "count": len(urls)}


def _parse_dig(stdout: str) -> dict[str, object]:
    addresses: list[str] = []
    for line in stdout.splitlines():
        value = line.strip()
        ip = try_parse_ip(value) if value else None
        if ip is not None and str(ip) not in addresses:
            addresses.append(str(ip))
    return {"addresses": addresses, "count": len(addresses)}


def _parse_nmap(stdout: str) -> dict[str, object]:
    open_ports: list[dict[str, object]] = []
    try:
        root = ET.fromstring(stdout.strip() or "<nmaprun/>")
    except ET.ParseError:
        return {"open_ports": [], "hosts": 0, "parse_error": True}
    hosts = root.findall("host")
    for host in hosts:
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            open_ports.append(
                {
                    "port": int(port.get("portid") or 0),
                    "protocol": port.get("protocol") or "tcp",
                    "service": service.get("name") if service is not None else None,
                }
            )
            if len(open_ports) >= 100:
                break
    return {"open_ports": open_ports, "hosts": len(hosts)}


def _parse_subfinder(stdout: str) -> dict[str, object]:
    subdomains: list[str] = []
    for line in stdout.splitlines():
        host = normalize_host(line.strip())
        if host and _HOSTNAME_PATTERN.match(host) and host not in subdomains:
            subdomains.append(host)
        if len(subdomains) >= 500:
            break
    return {"subdomains": subdomains, "count": len(subdomains)}


def _parse_nuclei(stdout: str) -> dict[str, object]:
    matches: list[dict[str, object]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict) or not row.get("template-id"):
            continue
        raw_info = row.get("info")
        info: dict[str, object] = raw_info if isinstance(raw_info, dict) else {}
        raw_classification = info.get("classification")
        classification: dict[str, object] = (
            raw_classification if isinstance(raw_classification, dict) else {}
        )
        cwe_raw = classification.get("cwe-id")
        cwe_values = cwe_raw if isinstance(cwe_raw, list) else [cwe_raw] if cwe_raw else []
        cwe_ids = [
            int(value)
            for value in re.findall(
                r"CWE-(\d+)", " ".join(str(item) for item in cwe_values), flags=re.IGNORECASE
            )
        ]
        matches.append(
            {
                "template_id": str(row.get("template-id")),
                "name": str(info.get("name") or ""),
                "severity": str(info.get("severity") or "info").lower(),
                "matched_at": str(row.get("matched-at") or row.get("host") or ""),
                "matcher": str(row["matcher-name"]) if row.get("matcher-name") else None,
                "cwe_ids": cwe_ids,
            }
        )
        if len(matches) >= 100:
            break
    return {"matches": matches, "count": len(matches)}


_PARSERS = {
    "curl": _parse_curl,
    "nuclei": _parse_nuclei,
    "httpx": _parse_httpx,
    "katana": _parse_katana,
    "dig": _parse_dig,
    "nmap": _parse_nmap,
    "subfinder": _parse_subfinder,
    "tlscheck": parse_probe_output,
}


def parse_output(tool: str, stdout: str) -> dict[str, object]:
    """Extract structured summary data from a tool's stdout. Never raises on malformed output."""
    parser = _PARSERS.get(tool)
    if parser is None:
        return {"bytes": len(stdout.encode("utf-8", errors="replace"))}
    try:
        return parser(stdout)
    except Exception:
        return {"parse_error": True}
