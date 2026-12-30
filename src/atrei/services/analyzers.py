"""Baseline analyzers: turn sandboxed run results into redacted evidence and findings.

Everything here works on captured tool output only - no additional network traffic. Evidence is
stored (redacted, content-addressed) and linked to findings:

- ``curl`` responses become ``http_exchange`` evidence; HTTP security-header and cookie issues are
  derived from the captured response and are therefore ``verified`` automatically.
- ``nmap`` results become ``port_scan`` evidence; open ports become informational findings backed
  by that evidence.
- ``katana`` crawls become ``crawl_result`` evidence; discovered sensitive paths create findings
  whose proof requirement is an ``http_exchange``. They stay ``needs_manual_verification`` unless
  a ``curl`` response for the same URL was captured in the same run.
- ``nuclei`` matches become ``nuclei_match`` evidence (request/response excerpt) and findings with
  the template's CWE/CVSS metadata, ``verified`` by the captured match.
- ``tlscheck`` results become ``tls_certificate`` evidence; certificate, trust and protocol
  problems become findings ``verified`` by that captured handshake data.
- ``httpx``, ``dig`` and ``subfinder`` outputs are archived as ``tool_output`` evidence.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from atrei.config import Settings
from atrei.db.models import Evidence, Run
from atrei.findings.cvss import CvssError, severity_from_score, validate_cvss
from atrei.findings.rules import FINDING_SEVERITIES
from atrei.redaction import redact_text
from atrei.services.evidence import store_evidence
from atrei.services.findings import create_or_update_finding, make_dedupe_key
from atrei.services.runs import read_text_capped, task_output_paths
from atrei.tools.tls import assess, unchecked

_STATUS_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})([^\r\n]*)$", re.MULTILINE)
_GATEWAY_BLOCK_MARKER = "blocked_by_atrei_gateway"

_SENSITIVE_PATHS: list[tuple[str, re.Pattern[str], str, int, str, str]] = [
    (
        "exposed-env",
        re.compile(r"(^|/)\.env(\.|$)", re.IGNORECASE),
        "Exposed environment file",
        538,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "A `.env` environment file was discovered on the target. Such files commonly contain "
        "secrets, credentials and internal configuration.",
    ),
    (
        "vcs-metadata",
        re.compile(r"/\.(?:git|svn|hg)(?:/|$)", re.IGNORECASE),
        "Version-control metadata exposed",
        527,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Version-control metadata (for example `.git/`) was discovered on the target. It can "
        "reveal source code, history and sometimes credentials.",
    ),
    (
        "ds-store",
        re.compile(r"(^|/)\.ds_store$", re.IGNORECASE),
        "macOS .DS_Store file exposed",
        538,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "A `.DS_Store` metadata file was discovered on the target. It can reveal directory "
        "listings and file names.",
    ),
    (
        "phpinfo",
        re.compile(r"(^|/)phpinfo\.php$", re.IGNORECASE),
        "phpinfo() page exposed",
        200,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "A `phpinfo()` page was discovered on the target. It exposes PHP configuration, paths, "
        "modules and environment details.",
    ),
]

_CSP_FRAME_ANCESTORS = re.compile(r"frame-ancestors", re.IGNORECASE)


@dataclass
class AnalysisSummary:
    evidence_created: int = 0
    findings_created: int = 0
    findings_updated: int = 0
    findings_verified: int = 0


# --------------------------------------------------------------------------- parsers


def split_http_responses(stdout: str) -> list[tuple[int, dict[str, list[str]], str]]:
    """Split ``curl --include`` output into ``(status, headers, body)`` response tuples."""
    text = stdout.replace("\r\n", "\n").replace("\r", "\n")
    matches = list(_STATUS_LINE.finditer(text))
    responses: list[tuple[int, dict[str, list[str]], str]] = []
    for index, match in enumerate(matches):
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        chunk = text[start:end]
        if chunk.startswith("\n"):
            chunk = chunk[1:]
        head, separator, body = chunk.partition("\n\n")
        headers: dict[str, list[str]] = {}
        if separator:
            for line in head.split("\n"):
                if ":" not in line:
                    continue
                name, _, value = line.partition(":")
                key = name.strip().lower()
                if not key or any(ch.isspace() for ch in key):
                    continue
                headers.setdefault(key, []).append(value.strip())
        else:
            body = ""
        responses.append((int(match.group(1)), headers, body))
    return responses


def _origin(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme and parts.netloc:
        return f"{parts.scheme.lower()}://{parts.netloc.lower()}"
    return url[:512]


def _normalize_url(url: str) -> str:
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return url.strip()
    scheme = parts.scheme.lower() or "http"
    netloc = parts.netloc.lower()
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def _first_header(headers: dict[str, list[str]], name: str) -> str | None:
    values = headers.get(name.lower())
    return values[0] if values else None


# --------------------------------------------------------------------------- curl


def _header_checks(url: str, status: int, headers: dict[str, list[str]]) -> list[dict[str, Any]]:
    """Deterministic HTTP response hardening checks (only for responses with a status)."""
    if not (100 <= status <= 599):
        return []
    parts = urlsplit(url)
    https = parts.scheme.lower() == "https"
    csp = " ".join(headers.get("content-security-policy", []))
    checks: list[dict[str, Any]] = []

    def add(
        rule: str,
        title: str,
        description: str,
        remediation: str,
        cwe: int | None,
        vector: str | None,
        parameter: str,
    ) -> None:
        checks.append(
            {
                "rule": rule,
                "title": title,
                "description": description,
                "remediation": remediation,
                "cwe_id": cwe,
                "cvss_vector": vector,
                "parameter": parameter,
            }
        )

    if https and _first_header(headers, "strict-transport-security") is None:
        add(
            "missing-hsts",
            "Missing HTTP Strict-Transport-Security header",
            "The HTTPS response does not set a Strict-Transport-Security header, so browsers "
            "may still attempt plaintext HTTP requests that an attacker on the network could "
            "intercept.",
            "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS "
            "responses.",
            319,
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            "strict-transport-security",
        )
    if not csp.strip():
        add(
            "missing-csp",
            "Missing Content-Security-Policy header",
            "The response does not define a Content-Security-Policy header. Without one, "
            "browsers apply no restrictions that limit the impact of cross-site scripting or "
            "content injection.",
            "Define a restrictive Content-Security-Policy appropriate for the application "
            "(`default-src 'self'` is a common baseline).",
            693,
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            "content-security-policy",
        )
    x_frame = _first_header(headers, "x-frame-options")
    if x_frame is None and not _CSP_FRAME_ANCESTORS.search(csp):
        add(
            "missing-x-frame-options",
            "Clickjacking protection missing (X-Frame-Options / frame-ancestors)",
            "The response can be embedded in a third-party frame: neither X-Frame-Options nor a "
            "Content-Security-Policy frame-ancestors directive was observed.",
            "Send `X-Frame-Options: DENY` (or `SAMEORIGIN`) and/or a CSP `frame-ancestors` "
            "directive.",
            1021,
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
            "x-frame-options",
        )
    x_content_type = _first_header(headers, "x-content-type-options")
    if x_content_type is None or "nosniff" not in x_content_type.lower():
        add(
            "missing-x-content-type-options",
            "Missing X-Content-Type-Options: nosniff header",
            "The response does not send `X-Content-Type-Options: nosniff`, so browsers may "
            "sniff content types and execute content that was not intended to be executable.",
            "Send `X-Content-Type-Options: nosniff` on all responses.",
            693,
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
            "x-content-type-options",
        )
    if _first_header(headers, "referrer-policy") is None:
        add(
            "missing-referrer-policy",
            "Missing Referrer-Policy header",
            "No Referrer-Policy header was observed, so full URLs (which can contain sensitive "
            "tokens or identifiers) may be sent to third-party sites in the Referer header.",
            "Send `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`).",
            200,
            None,
            "referrer-policy",
        )
    if _first_header(headers, "permissions-policy") is None:
        add(
            "missing-permissions-policy",
            "Missing Permissions-Policy header",
            "No Permissions-Policy header was observed. Browser features (camera, microphone, "
            "geolocation, …) are not explicitly restricted for the origin.",
            "Define a Permissions-Policy that disables browser features the application does not "
            "need.",
            693,
            None,
            "permissions-policy",
        )
    server = _first_header(headers, "server")
    if server and any(ch.isdigit() for ch in server):
        add(
            "server-banner",
            "Server header discloses version information",
            f"The `Server` header reveals banner information ({server!r}). Detailed version "
            "information helps attackers match known vulnerabilities to the service.",
            "Remove or generalize the Server header at the reverse proxy or application server.",
            200,
            None,
            "server",
        )
    for cookie in headers.get("set-cookie", []):
        name = cookie.split("=", 1)[0].strip()
        if not name:
            continue
        attributes = cookie.lower()
        if "httponly" not in attributes:
            add(
                f"cookie-no-httponly:{name.lower()}",
                f"Cookie '{name}' is missing the HttpOnly flag",
                "A cookie was set without the HttpOnly attribute. Client-side scripts can read it, "
                "which makes session theft easier if the site has a cross-site scripting flaw.",
                "Add the `HttpOnly` attribute to the cookie.",
                1004,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                name,
            )
        if https and "secure" not in attributes:
            add(
                f"cookie-no-secure:{name.lower()}",
                f"Cookie '{name}' is missing the Secure flag",
                "An HTTPS cookie was set without the Secure attribute and could be sent over a "
                "plaintext HTTP connection.",
                "Add the `Secure` attribute to the cookie.",
                614,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                name,
            )
        if "samesite" not in attributes:
            add(
                f"cookie-no-samesite:{name.lower()}",
                f"Cookie '{name}' is missing the SameSite attribute",
                "A cookie was set without a SameSite attribute, so browsers may attach it to "
                "cross-site requests.",
                "Add `SameSite=Lax` or `SameSite=Strict` (plus `Secure`) to the cookie.",
                1275,
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                name,
            )
    return checks


def _analyze_curl(
    db: Session,
    settings: Settings,
    *,
    engagement_id: str,
    run_id: str,
    task_id: str,
    target: str,
    stdout: str,
    parsed: dict[str, Any],
    summary: AnalysisSummary,
    actor: str,
) -> None:
    responses = split_http_responses(stdout)
    if not responses:
        return
    status, headers, body = responses[-1]
    if _GATEWAY_BLOCK_MARKER in body:
        # The gateway blocked a redirect hop; this is not a response from the target.
        return
    origin = _origin(target)
    evidence = store_evidence(
        db,
        evidence_dir=settings.evidence_dir,
        engagement_id=engagement_id,
        kind="http_exchange",
        title=f"curl response — {target}"[:200],
        summary=f"HTTP {status} from {target}",
        content=stdout,
        source="run:curl",
        created_by=actor,
        run_id=run_id,
        run_task_id=task_id,
        details={
            "tool": "curl",
            "url": target,
            "origin": origin,
            "status_code": status,
            "status_codes": [code for code, _h, _b in responses],
            "task_id": task_id,
        },
        max_bytes=settings.max_evidence_bytes,
    )
    summary.evidence_created += 1

    for check in _header_checks(target, status, headers):
        vector = check["cvss_vector"]
        score: float | None = None
        severity = "info"
        if vector:
            try:
                score = validate_cvss(vector, None)[0]
                severity = severity_from_score(score)
            except CvssError:
                vector = None
        if check["rule"] == "missing-hsts":
            severity = "low"
        finding, created = create_or_update_finding(
            db,
            engagement_id=engagement_id,
            title=check["title"],
            description=check["description"],
            remediation=check["remediation"],
            severity=severity,
            category="headers",
            asset=origin,
            parameter=check["parameter"],
            cwe_id=check["cwe_id"],
            cvss_vector=vector,
            cvss_score=None,
            confidence="high",
            proof_requirement="http_exchange",
            dedupe_key=make_dedupe_key(
                engagement_id, "headers", origin, check["parameter"], check["rule"]
            ),
            source_tool="curl",
            details={
                "rule": check["rule"],
                "url": target,
                "status_code": status,
                "observed_header": check["parameter"],
            },
            evidence=[(evidence, "proof")],
            actor=actor,
        )
        _count_finding(finding, created, summary)


# --------------------------------------------------------------------------- nuclei


def _parse_nuclei_matches(stdout: str) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict) or "template-id" not in row:
            continue
        matches.append(row)
        if len(matches) >= 100:
            break
    return matches


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value)]


def _analyze_nuclei(
    db: Session,
    settings: Settings,
    *,
    engagement_id: str,
    run_id: str,
    task_id: str,
    target: str,
    stdout: str,
    summary: AnalysisSummary,
    actor: str,
) -> None:
    matches = _parse_nuclei_matches(stdout)
    for row in matches:
        template_id = str(row.get("template-id") or "").strip()[:128]
        if not template_id:
            continue
        raw_info = row.get("info")
        info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
        name = str(info.get("name") or template_id).strip()
        severity_raw = str(info.get("severity") or "info").strip().lower()
        severity = severity_raw if severity_raw in FINDING_SEVERITIES else "info"
        matched_at = str(row.get("matched-at") or row.get("host") or target).strip()[:512]
        matcher_name = row.get("matcher-name")
        matcher = str(matcher_name).strip() if matcher_name else None
        raw_classification = info.get("classification")
        classification: dict[str, Any] = (
            raw_classification if isinstance(raw_classification, dict) else {}
        )
        cwe_ids = [
            int(value)
            for value in re.findall(
                r"CWE-(\d+)",
                " ".join(_as_list(classification.get("cwe-id"))),
                flags=re.IGNORECASE,
            )
        ]
        cwe_id = cwe_ids[0] if cwe_ids else None
        tags = _as_list(info.get("tags"))
        references = _as_list(info.get("reference"))[:10]
        extracted = [redact_text(value).text for value in _as_list(row.get("extracted-results"))][
            :20
        ]

        cvss_vector: str | None = None
        cvss_score: float | None = None
        raw_vector = classification.get("cvss-metrics")
        if isinstance(raw_vector, str) and raw_vector.strip().upper().startswith("CVSS:3"):
            try:
                cvss_score = validate_cvss(raw_vector.strip(), None)[0]
                cvss_vector = raw_vector.strip()
            except CvssError:
                cvss_vector = None
        if cvss_score is None:
            raw_score = classification.get("cvss-score")
            if isinstance(raw_score, (int, float)) and 0.0 <= float(raw_score) <= 10.0:
                cvss_score = round(float(raw_score), 1)

        request_text = str(row.get("request") or "")
        response_text = str(row.get("response") or "")
        evidence_text = "\n".join(
            [
                f"template: {template_id}",
                f"name: {name}",
                f"matched-at: {matched_at}",
                f"matcher: {matcher or '-'}",
                f"severity: {severity}",
                "",
                "--- request ---",
                request_text[:20_000],
                "",
                "--- response ---",
                response_text[:20_000],
            ]
        )
        if not request_text and not response_text:
            evidence_text += "\n\n" + json.dumps(row, ensure_ascii=False)[:20_000]
        evidence = store_evidence(
            db,
            evidence_dir=settings.evidence_dir,
            engagement_id=engagement_id,
            kind="nuclei_match",
            title=f"{name} @ {matched_at}"[:200],
            summary=f"{severity} · {template_id}"[:200],
            content=evidence_text,
            source="run:nuclei",
            created_by=actor,
            run_id=run_id,
            run_task_id=task_id,
            details={
                "tool": "nuclei",
                "template_id": template_id,
                "matched_at": matched_at,
                "matcher_name": matcher,
                "severity": severity,
                "cwe_ids": cwe_ids,
                "tags": tags,
                "task_id": task_id,
            },
            max_bytes=settings.max_evidence_bytes,
        )
        summary.evidence_created += 1

        description = str(info.get("description") or "").strip() or (
            f"The nuclei template '{template_id}' matched at {matched_at}."
        )
        remediation = str(info.get("remediation") or "").strip()
        finding, created = create_or_update_finding(
            db,
            engagement_id=engagement_id,
            title=name[:300],
            description=description,
            remediation=remediation,
            severity=severity,
            category="nuclei",
            asset=matched_at,
            parameter=matcher,
            cwe_id=cwe_id,
            cvss_vector=cvss_vector,
            cvss_score=cvss_score if cvss_vector is None else None,
            confidence="high",
            proof_requirement="nuclei_match",
            dedupe_key=make_dedupe_key(
                engagement_id, "nuclei", matched_at, template_id, matcher or ""
            ),
            source_tool="nuclei",
            details={
                "template_id": template_id,
                "tags": tags,
                "references": references,
                "extracted_results": extracted,
                "matcher_name": matcher,
                "url": target,
            },
            evidence=[(evidence, "proof")],
            actor=actor,
        )
        _count_finding(finding, created, summary)


# --------------------------------------------------------------------------- katana


def _analyze_katana(
    db: Session,
    settings: Settings,
    *,
    engagement_id: str,
    run_id: str,
    task_id: str,
    target: str,
    stdout: str,
    parsed: dict[str, Any],
    summary: AnalysisSummary,
    actor: str,
) -> None:
    urls_raw = parsed.get("urls")
    urls = [str(url) for url in urls_raw][:200] if isinstance(urls_raw, list) else []
    evidence = store_evidence(
        db,
        evidence_dir=settings.evidence_dir,
        engagement_id=engagement_id,
        kind="crawl_result",
        title=f"Crawl result — {target}"[:200],
        summary=f"{len(urls)} URL(s) discovered by katana",
        content=stdout or json.dumps(parsed, ensure_ascii=False),
        source="run:katana",
        created_by=actor,
        run_id=run_id,
        run_task_id=task_id,
        details={
            "tool": "katana",
            "target": target,
            "urls_count": len(urls),
            "urls": urls[:100],
            "task_id": task_id,
        },
        max_bytes=settings.max_evidence_bytes,
    )
    summary.evidence_created += 1
    if not urls:
        return

    http_evidence = list(
        db.scalars(
            select(Evidence).where(Evidence.run_id == run_id, Evidence.kind == "http_exchange")
        ).all()
    )
    by_url: dict[str, Evidence] = {}
    for item in http_evidence:
        raw_url = (item.details or {}).get("url")
        if isinstance(raw_url, str):
            by_url.setdefault(_normalize_url(raw_url), item)

    for raw_url in urls:
        try:
            parts = urlsplit(raw_url)
        except ValueError:
            continue
        path = parts.path or "/"
        for rule, pattern, title, cwe_id, vector, description in _SENSITIVE_PATHS:
            if not pattern.search(path):
                continue
            normalized = _normalize_url(raw_url)
            proof_candidates: list[tuple[Evidence, str]] = [(evidence, "supporting")]
            matched_http = by_url.get(normalized)
            if matched_http is None:
                # Compare without query string as a fallback (same resource, different params).
                base = normalized.split("?", 1)[0]
                for url_key, candidate in by_url.items():
                    if url_key.split("?", 1)[0] == base:
                        matched_http = candidate
                        break
            if matched_http is not None:
                proof_candidates.insert(0, (matched_http, "proof"))
            katana_severity = "info"
            katana_vector: str | None = vector
            if katana_vector:
                try:
                    katana_score = validate_cvss(katana_vector, None)[0]
                    katana_severity = severity_from_score(katana_score or 0.0)
                except CvssError:
                    katana_vector = None
            finding, created = create_or_update_finding(
                db,
                engagement_id=engagement_id,
                title=title,
                description=description,
                remediation=(
                    "Remove the file from the web root or deny access to it at the web server "
                    "and rotate any credentials it may contain."
                ),
                severity=katana_severity,
                category="exposure",
                asset=raw_url[:512],
                parameter=None,
                cwe_id=cwe_id,
                cvss_vector=katana_vector,
                cvss_score=None,
                confidence="medium",
                proof_requirement="http_exchange",
                dedupe_key=make_dedupe_key(engagement_id, "exposure", raw_url, rule, "crawl"),
                source_tool="katana",
                details={
                    "rule": rule,
                    "url": raw_url,
                    "discovered_by": "katana",
                    "task_id": task_id,
                },
                evidence=proof_candidates,
                actor=actor,
            )
            _count_finding(finding, created, summary)


# --------------------------------------------------------------------------- nmap


def _analyze_nmap(
    db: Session,
    settings: Settings,
    *,
    engagement_id: str,
    run_id: str,
    task_id: str,
    target: str,
    stdout: str,
    parsed: dict[str, Any],
    summary: AnalysisSummary,
    actor: str,
) -> None:
    raw_ports = parsed.get("open_ports")
    open_ports: list[dict[str, Any]] = []
    if isinstance(raw_ports, list):
        for entry in raw_ports[:100]:
            if not isinstance(entry, dict):
                continue
            try:
                port = int(entry.get("port") or 0)
            except (TypeError, ValueError):
                continue
            if not 1 <= port <= 65535:
                continue
            open_ports.append(
                {
                    "port": port,
                    "protocol": str(entry.get("protocol") or "tcp")[:8],
                    "service": str(entry["service"])[:64] if entry.get("service") else None,
                }
            )
    evidence = store_evidence(
        db,
        evidence_dir=settings.evidence_dir,
        engagement_id=engagement_id,
        kind="port_scan",
        title=f"Port scan — {target}"[:200],
        summary=f"{len(open_ports)} open port(s) on {target}",
        content=stdout
        or json.dumps({"host": target, "open_ports": open_ports}, ensure_ascii=False),
        source="run:nmap",
        created_by=actor,
        run_id=run_id,
        run_task_id=task_id,
        details={
            "tool": "nmap",
            "host": target,
            "open_ports": open_ports,
            "task_id": task_id,
        },
        max_bytes=settings.max_evidence_bytes,
    )
    summary.evidence_created += 1
    for entry in open_ports:
        port = entry["port"]
        service = entry["service"]
        suffix = f" ({service})" if service else ""
        finding, created = create_or_update_finding(
            db,
            engagement_id=engagement_id,
            title=f"Open TCP port {port}{suffix}",
            description=(
                f"The safe TCP connect scan found TCP port {port} open on {target}. Confirm "
                "whether this service is expected, patched and required to be reachable."
            ),
            remediation=(
                "Restrict the port to trusted networks or disable the service if it is not "
                "needed; keep the exposed service patched."
            ),
            severity="info",
            category="exposure",
            asset=target[:512],
            parameter=f"tcp/{port}",
            cwe_id=None,
            confidence="high",
            proof_requirement="port_scan",
            dedupe_key=make_dedupe_key(
                engagement_id, "exposure", target, f"tcp/{port}", "open-port"
            ),
            source_tool="nmap",
            details={
                "port": port,
                "protocol": entry["protocol"],
                "service": service,
                "host": target,
                "task_id": task_id,
            },
            evidence=[(evidence, "proof")],
            actor=actor,
        )
        _count_finding(finding, created, summary)


# --------------------------------------------------------------------------- tlscheck


def _analyze_tlscheck(
    db: Session,
    settings: Settings,
    *,
    engagement_id: str,
    run_id: str,
    task_id: str,
    target: str,
    stdout: str,
    parsed: dict[str, Any],
    summary: AnalysisSummary,
    actor: str,
) -> None:
    if not parsed.get("host"):
        return
    issues = assess(parsed)
    certificate = parsed.get("certificate")
    subject = certificate.get("subject") if isinstance(certificate, dict) else None
    evidence_summary = f"{len(issues)} TLS issue(s) on {target}"
    missing = unchecked(parsed)
    if missing:
        evidence_summary += f"; not checked: {', '.join(missing)}"
    evidence = store_evidence(
        db,
        evidence_dir=settings.evidence_dir,
        engagement_id=engagement_id,
        kind="tls_certificate",
        title=f"TLS check — {target}"[:200],
        summary=evidence_summary,
        # The decoded description is what an operator reads; the raw probe output is DER.
        content=json.dumps({"not_checked": missing, **parsed}, ensure_ascii=False, indent=2),
        source="run:tlscheck",
        created_by=actor,
        run_id=run_id,
        run_task_id=task_id,
        details={
            "tool": "tlscheck",
            "target": target,
            "subject": subject,
            "issues": [issue.key for issue in issues],
            "task_id": task_id,
        },
        max_bytes=settings.max_evidence_bytes,
    )
    summary.evidence_created += 1
    for issue in issues:
        score = validate_cvss(issue.cvss_vector, None)[0]
        finding, created = create_or_update_finding(
            db,
            engagement_id=engagement_id,
            title=issue.title,
            description=issue.description,
            remediation=issue.remediation,
            severity=severity_from_score(score or 0.0),
            category="tls",
            asset=target[:512],
            cwe_id=issue.cwe_id,
            cvss_vector=issue.cvss_vector,
            confidence="high",
            proof_requirement="tls_certificate",
            dedupe_key=make_dedupe_key(engagement_id, "tls", target, None, issue.key),
            source_tool="tlscheck",
            details={"check": issue.key, "task_id": task_id},
            evidence=[(evidence, "proof")],
            actor=actor,
        )
        _count_finding(finding, created, summary)


# --------------------------------------------------------------------------- other tools


def _archive_tool_output(
    db: Session,
    settings: Settings,
    *,
    engagement_id: str,
    run_id: str,
    task_id: str,
    tool: str,
    target: str,
    stdout: str,
    parsed: dict[str, Any],
    summary: AnalysisSummary,
    actor: str,
) -> None:
    if not stdout.strip():
        return
    titles = {
        "httpx": f"HTTP fingerprint — {target}",
        "dig": f"DNS lookup — {target}",
        "subfinder": f"Passive subdomain lookup — {target}",
    }
    title = titles.get(tool, f"{tool} output — {target}")
    if tool == "httpx":
        detail_summary = f"{parsed.get('count', 0)} HTTP fingerprint(s)"
    elif tool == "dig":
        detail_summary = f"{parsed.get('count', 0)} address(es)"
    elif tool == "subfinder":
        detail_summary = f"{parsed.get('count', 0)} subdomain(s)"
    else:
        detail_summary = ""
    store_evidence(
        db,
        evidence_dir=settings.evidence_dir,
        engagement_id=engagement_id,
        kind="tool_output",
        title=title[:200],
        summary=detail_summary,
        content=stdout,
        source=f"run:{tool}",
        created_by=actor,
        run_id=run_id,
        run_task_id=task_id,
        details={"tool": tool, "target": target, "task_id": task_id},
        max_bytes=settings.max_evidence_bytes,
    )
    summary.evidence_created += 1


# --------------------------------------------------------------------------- orchestration


def _count_finding(finding: Any, created: bool, summary: AnalysisSummary) -> None:
    if created:
        summary.findings_created += 1
    else:
        summary.findings_updated += 1
    if finding.status == "verified":
        summary.findings_verified += 1


def analyze_run(
    session_factory: sessionmaker[Session],
    settings: Settings,
    run_id: str,
    *,
    actor: str = "runtime",
) -> AnalysisSummary:
    """Analyze all completed tasks of a run into evidence and findings."""
    result = AnalysisSummary()
    with session_factory() as db:
        run = db.get(Run, run_id)
        if run is None:
            return result
        engagement_id = run.engagement_id
        task_rows: list[tuple[str, str, str, str, dict[str, Any]]] = []
        for task in sorted(run.tasks, key=lambda item: item.position):
            if task.status != "done":
                continue
            task_rows.append(
                (task.id, task.tool, task.target, task.status, dict(task.summary or {}))
            )

        for task_id, tool, target, _status, task_summary in task_rows:
            paths = task_output_paths(settings.runs_dir, run_id, task_id)
            stdout = ""
            if paths is not None:
                stdout = read_text_capped(
                    paths[0], max(settings.max_evidence_bytes * 2, 512 * 1024)
                )
            parsed = task_summary.get("result")
            parsed_dict: dict[str, Any] = parsed if isinstance(parsed, dict) else {}
            call_args: dict[str, Any] = {
                "engagement_id": engagement_id,
                "run_id": run_id,
                "task_id": task_id,
                "target": target,
                "stdout": stdout,
                "summary": result,
                "actor": actor,
            }
            if tool == "curl":
                if stdout.strip():
                    _analyze_curl(db, settings, parsed=parsed_dict, **call_args)
            elif tool == "nuclei":
                _analyze_nuclei(db, settings, **call_args)
            elif tool == "katana":
                _analyze_katana(db, settings, parsed=parsed_dict, **call_args)
            elif tool == "nmap":
                _analyze_nmap(db, settings, parsed=parsed_dict, **call_args)
            elif tool == "tlscheck":
                _analyze_tlscheck(db, settings, parsed=parsed_dict, **call_args)
            elif tool in {"httpx", "dig", "subfinder"}:
                _archive_tool_output(db, settings, tool=tool, parsed=parsed_dict, **call_args)
        return result


def evidence_count_for_run(session_factory: sessionmaker[Session], run_id: str) -> int:
    with session_factory() as session:
        return int(
            session.scalar(
                select(func.count()).select_from(Evidence).where(Evidence.run_id == run_id)
            )
            or 0
        )
