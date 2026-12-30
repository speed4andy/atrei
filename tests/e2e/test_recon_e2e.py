"""Docker end-to-end tests for the M1 sandbox runtime and egress gateway.

Run with::

    ATREI_E2E_DOCKER=1 uv run pytest tests/e2e -q

Requirements: Docker daemon reachable, ``atrei runtime build`` already executed and the
``python:3.12-slim`` image available (pulled automatically by the worker/gateway build).
The tests start a local lab container on the shared ``atrei-egress`` network and never touch
the public internet.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from atrei.api.app import create_app
from atrei.api.deps import CSRF_HEADER
from atrei.config import Settings

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(
        os.environ.get("ATREI_E2E_DOCKER") != "1",
        reason="Docker E2E tests require ATREI_E2E_DOCKER=1 and built runtime images",
    ),
]

REPO_ROOT = Path(__file__).resolve().parents[2]
LAB_SERVER = Path(__file__).parent / "lab_server.py"
EGRESS_NETWORK = "atrei-egress"
SETUP_TOKEN = "e2e-setup-token-0123456789abcdef"
ADMIN_PASSWORD = "correct-horse-battery-staple"
LAB_PORT = 8080
LAB_TLS_PORT = 8443


def _docker(
    *args: str, check: bool = True, timeout: float = 90.0
) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout, check=False
    )
    if check and completed.returncode != 0:
        raise AssertionError(
            f"docker {' '.join(args)} failed ({completed.returncode}):\n"
            f"{completed.stderr.strip()}\n{completed.stdout.strip()}"
        )
    return completed


def _lab_requests(lab: dict[str, Any]) -> list[dict[str, Any]]:
    log_path: Path = lab["log_path"]
    if not log_path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        with contextlib.suppress(json.JSONDecodeError):
            entries.append(json.loads(line))
    return entries


@pytest.fixture(scope="module")
def e2e_workdir() -> Iterator[Path]:
    """Temporary directory inside the repository (shared with the Docker VM on macOS)."""
    path = Path(tempfile.mkdtemp(prefix=".atrei-e2e-", dir=str(REPO_ROOT)))
    try:
        yield path
    finally:
        if os.environ.get("ATREI_E2E_KEEP") != "1":
            shutil.rmtree(path, ignore_errors=True)


def _write_lab_certificate(directory: Path) -> None:
    """Expired, self-signed, 1024-bit certificate for a name the tests never request."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "old.lab.example")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=400))
        .not_valid_after(now - timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("old.lab.example")]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    directory.mkdir()
    (directory / "cert.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (directory / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    # Throwaway key; the lab container's UID may differ from the host user (see below).
    directory.chmod(0o755)
    (directory / "key.pem").chmod(0o644)


@pytest.fixture(scope="module")
def lab(e2e_workdir: Path) -> Iterator[dict[str, Any]]:
    if _docker("network", "inspect", EGRESS_NETWORK, check=False).returncode != 0:
        _docker(
            "network",
            "create",
            "--driver",
            "bridge",
            "--label",
            "atrei.managed=true",
            "--label",
            "atrei.role=egress",
            EGRESS_NETWORK,
        )
    log_dir = e2e_workdir / "lab-log"
    log_dir.mkdir()
    log_path = log_dir / "requests.jsonl"
    log_path.touch()
    # The lab runs as root in the container; under rootless or userns-remapped Docker (e.g. the
    # GitHub Actions runner) that UID cannot write into a 0700 directory owned by the host user.
    # Only the mounted log directory/file are made writable; nothing else is exposed.
    log_dir.chmod(0o777)
    log_path.chmod(0o666)
    cert_dir = e2e_workdir / "lab-tls"
    _write_lab_certificate(cert_dir)
    name = f"atrei-e2e-lab-{uuid.uuid4().hex[:8]}"
    _docker(
        "run",
        "-d",
        "--name",
        name,
        "--network",
        EGRESS_NETWORK,
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=16m",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        "64",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-v",
        f"{LAB_SERVER}:/opt/lab/lab_server.py:ro",
        "-v",
        f"{log_dir}:/var/log/lab:rw",
        "-v",
        f"{cert_dir}:/etc/lab-tls:ro",
        "python:3.12-slim",
        "python",
        "/opt/lab/lab_server.py",
        "--port",
        str(LAB_PORT),
        "--log",
        "/var/log/lab/requests.jsonl",
        "--tls-port",
        str(LAB_TLS_PORT),
        "--tls-cert",
        "/etc/lab-tls/cert.pem",
        "--tls-key",
        "/etc/lab-tls/key.pem",
    )
    try:
        deadline = time.monotonic() + 20
        ready = False
        logs = ""
        while time.monotonic() < deadline:
            logs = (
                _docker("logs", name, check=False).stdout
                + _docker("logs", name, check=False).stderr
            )
            if "lab listening" in logs:
                ready = True
                break
            time.sleep(0.2)
        if not ready:
            raise AssertionError(f"lab server did not start in time:\n{logs}")
        template = f'{{{{(index .NetworkSettings.Networks "{EGRESS_NETWORK}").IPAddress}}}}'
        ip = _docker("inspect", "-f", template, name).stdout.strip()
        assert ip and ip[0].isdigit(), f"unexpected lab IP: {ip!r}"
        # Sanity probe from a separate container on the egress network (CI diagnostics).
        probe = _docker(
            "run",
            "--rm",
            "--network",
            EGRESS_NETWORK,
            "python:3.12-slim",
            "python",
            "-c",
            (
                "import sys, urllib.request\n"
                "try:\n"
                f"    r = urllib.request.urlopen('http://{ip}:{LAB_PORT}/', timeout=10)\n"
                "    print('E2E-PROBE status=%d body=%d' % (r.status, len(r.read())))\n"
                "except Exception as exc:\n"
                "    print('E2E-PROBE FAILED %s: %s' % (type(exc).__name__, exc))\n"
                "    sys.exit(1)\n"
            ),
            check=False,
            timeout=60.0,
        )
        print(
            f"E2E-PROBE rc={probe.returncode} out={probe.stdout.strip()[-300:]} "
            f"err={probe.stderr.strip()[-300:]}"
        )
        yield {
            "name": name,
            "ip": ip,
            "log_path": log_path,
            "name_ip": ip,
        }
    finally:
        state = _docker(
            "inspect",
            "-f",
            "{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} "
            "err={{.State.Error}}",
            name,
            check=False,
        )
        tail = log_path.read_text(encoding="utf-8").splitlines()[-5:] if log_path.is_file() else []
        logs = _docker("logs", "--tail", "30", name, check=False)
        print(
            f"E2E-LAB state={state.stdout.strip()} entries={len(tail)} last={tail} "
            f"logs_out={logs.stdout.strip()[-1500:]} logs_err={logs.stderr.strip()[-2500:]}"
        )
        _docker("rm", "-f", name, check=False)


@pytest.fixture(scope="module")
def client(e2e_workdir: Path, lab: dict[str, Any]) -> Iterator[TestClient]:
    work = e2e_workdir / "app"
    work.mkdir()
    settings = Settings(
        data_dir=work / "data",
        web_dir=work / "no-web",
        host="127.0.0.1",
        port=8787,
    )
    app = create_app(settings, setup_token=SETUP_TOKEN)
    app.state.runs.gateway_overrides = {
        "static_hosts": {
            "in-scope.lab.test": lab["ip"],
            "out-of-scope.example": lab["ip"],
            "metadata.lab.test": "169.254.169.254",
        },
        "rate_limit_rps": 50.0,
    }
    with TestClient(app) as test_client:
        setup = test_client.post(
            "/api/v1/auth/setup",
            json={
                "setup_token": SETUP_TOKEN,
                "username": "operator",
                "password": ADMIN_PASSWORD,
            },
        )
        assert setup.status_code == 201, setup.text
        test_client.headers.update({CSRF_HEADER: setup.json()["csrf_token"]})
        yield test_client
    # Diagnostic output printed when the suite fails (e.g. in CI): non-allow egress decisions.
    runs_dir = app.state.settings.runs_dir
    for log_file in sorted(runs_dir.glob("*/gateway/egress.jsonl")):
        for line in log_file.read_text(encoding="utf-8").splitlines():
            if (
                '"decision":"deny"' in line
                or "502" in line
                or "_failed" in line
                or "unreachable" in line
            ):
                print(f"E2E-EGRESS {log_file.parent.parent.name[:8]}: {line[:400]}")


@pytest.fixture(scope="module")
def engagement(client: TestClient, lab: dict[str, Any]) -> dict[str, Any]:
    now = datetime.now(UTC)
    response = client.post(
        "/api/v1/engagements",
        json={
            "name": "ATREI E2E lab",
            "client": "Internal lab",
            "authorization_ref": "E2E-AUTH-001",
            "authorized_by": "ATREI test suite",
            "valid_from": (now - timedelta(hours=1)).isoformat(),
            "valid_until": (now + timedelta(days=1)).isoformat(),
            "allow_active_checks": True,
            "rate_limit_rps": 50.0,
            "in_scope_domains": ["in-scope.lab.test", "*.lab.test"],
            "in_scope_ips": [f"{lab['ip']}/32"],
            "allowed_ports": [80, 443, LAB_PORT, LAB_TLS_PORT],
            "allowed_tools": [
                "curl",
                "dig",
                "nmap",
                "httpx",
                "katana",
                "nuclei",
                "subfinder",
                "tlscheck",
            ],
        },
    )
    assert response.status_code == 201, response.text
    engagement_id = response.json()["id"]
    activated = client.patch(f"/api/v1/engagements/{engagement_id}", json={"status": "active"})
    assert activated.status_code == 200, activated.text
    return activated.json()


def _start_run(
    client: TestClient, engagement_id: str, tools: list[str], targets: list[str]
) -> dict[str, Any]:
    response = client.post(
        "/api/v1/runs",
        json={"engagement_id": engagement_id, "tools": tools, "targets": targets},
    )
    assert response.status_code == 201, response.text
    return response.json()


def _wait_run(client: TestClient, run_id: str, timeout: float = 150.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/runs/{run_id}")
        assert response.status_code == 200, response.text
        last = response.json()
        if last["status"] in {"succeeded", "failed", "cancelled"}:
            return last
        time.sleep(0.25)
    raise AssertionError(f"run {run_id} did not finish within {timeout}s: {last}")


def _tasks_by_tool(run: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for task in run["tasks"]:
        grouped.setdefault(task["tool"], []).append(task)
    return grouped


def test_web_recon_happy_path(
    client: TestClient, engagement: dict[str, Any], lab: dict[str, Any]
) -> None:
    before = len(_lab_requests(lab))
    started = _start_run(
        client,
        engagement["id"],
        ["curl", "httpx", "katana"],
        ["http://in-scope.lab.test:8080/"],
    )
    assert len(started["tasks"]) == 3
    final = _wait_run(client, started["id"])
    assert final["status"] == "succeeded", final
    tasks = _tasks_by_tool(final)
    for tool in ("curl", "httpx", "katana"):
        task = tasks[tool][0]
        assert task["status"] == "done", task
        assert task["exit_code"] == 0, task
    assert tasks["curl"][0]["summary"]["result"]["status_code"] == 200
    httpx_entry = tasks["httpx"][0]["summary"]["result"]["results"][0]
    assert httpx_entry["status_code"] == 200
    assert httpx_entry["title"] == "ATREI Lab Home"
    urls = tasks["katana"][0]["summary"]["result"]["urls"]
    assert any("/about" in url for url in urls), urls
    assert any(url.rstrip("/").endswith("in-scope.lab.test:8080") for url in urls), urls
    summary = final["summary"]
    assert summary["tasks_done"] == 3
    assert summary["tasks_failed"] == 0
    assert summary["egress_allowed"] >= 3

    # katana follows links found on the page, including the redirect traps; every request the
    # gateway allowed must still be inside the engagement.
    egress = client.get(f"/api/v1/runs/{started['id']}/egress").json()
    allowed_rows = [row for row in egress["items"] if row["decision"] == "allow"]
    assert egress["allowed"] == len(allowed_rows) >= 3
    assert {row["host"] for row in allowed_rows} == {"in-scope.lab.test"}
    assert summary["egress_denied"] == egress["denied"]

    output = client.get(
        f"/api/v1/runs/{started['id']}/tasks/{tasks['curl'][0]['id']}/output"
    ).json()
    assert "200 OK" in output["stdout"]
    assert "ATREI Lab Home" in output["stdout"]

    new_requests = _lab_requests(lab)[before:]
    paths = {entry["path"] for entry in new_requests}
    assert "/" in paths
    assert "/about" in paths
    assert "/secret" not in paths


def test_dns_and_safe_port_scan(
    client: TestClient, engagement: dict[str, Any], lab: dict[str, Any]
) -> None:
    dns_run = _start_run(client, engagement["id"], ["dig"], ["in-scope.lab.test"])
    dns_final = _wait_run(client, dns_run["id"])
    assert dns_final["status"] == "succeeded", dns_final
    dns_task = dns_final["tasks"][0]
    assert dns_task["status"] == "done", dns_task
    assert lab["ip"] in dns_task["summary"]["result"]["addresses"]
    dns_egress = client.get(f"/api/v1/runs/{dns_run['id']}/egress").json()
    assert any(
        row["kind"] == "dns" and row["decision"] == "allow" and lab["ip"] in row["resolved_ips"]
        for row in dns_egress["items"]
    ), dns_egress

    scan_run = _start_run(client, engagement["id"], ["nmap"], [lab["ip"]])
    scan_final = _wait_run(client, scan_run["id"])
    assert scan_final["status"] == "succeeded", scan_final
    scan_task = scan_final["tasks"][0]
    assert scan_task["status"] == "done", scan_task
    open_ports = scan_task["summary"]["result"]["open_ports"]
    assert any(entry["port"] == LAB_PORT for entry in open_ports), scan_task
    scan_egress = client.get(f"/api/v1/runs/{scan_run['id']}/egress").json()
    assert any(
        row["kind"] == "connect"
        and row["decision"] == "allow"
        and row["host"] == lab["ip"]
        and row["port"] == LAB_PORT
        for row in scan_egress["items"]
    ), scan_egress
    assert all(row["host"] == lab["ip"] for row in scan_egress["items"]), (
        "scanner must only reach the in-scope IP"
    )


def test_tls_check_reports_certificate_and_protocol_problems(
    client: TestClient, engagement: dict[str, Any], lab: dict[str, Any]
) -> None:
    requests_before = len(_lab_requests(lab))
    endpoint = f"in-scope.lab.test:{LAB_TLS_PORT}"
    run = _start_run(client, engagement["id"], ["tlscheck"], [f"https://{endpoint}/"])
    final = _wait_run(client, run["id"])
    assert final["status"] == "succeeded", final
    task = final["tasks"][0]
    assert task["status"] == "done" and task["target"] == endpoint, task
    result = task["summary"]["result"]
    assert result["protocols"] == {
        "TLSv1": "accepted",
        "TLSv1.1": "accepted",
        "TLSv1.2": "accepted",
        "TLSv1.3": "accepted",
    }, result
    assert result["verification"]["trusted"] is False, result
    assert result["certificate"]["key_bits"] == 1024, result

    findings = client.get("/api/v1/findings", params={"engagement_id": engagement["id"]}).json()
    tls = [item for item in findings["items"] if item["source_tool"] == "tlscheck"]
    assert {item["title"] for item in tls} == {
        "Expired TLS certificate",
        "Self-signed TLS certificate",
        "TLS certificate does not match the host name",
        "Weak TLS certificate key",
        "Obsolete TLS protocol version accepted",
    }, tls
    assert all(item["status"] == "verified" and item["asset"] == endpoint for item in tls), tls

    egress = client.get(f"/api/v1/runs/{run['id']}/egress").json()["items"]
    assert egress and all(
        row["kind"] == "connect"
        and row["decision"] == "allow"
        and row["host"] == "in-scope.lab.test"
        and row["port"] == LAB_TLS_PORT
        for row in egress
    ), egress
    # Handshakes only: the probe never sends an HTTP request through the tunnel.
    assert len(_lab_requests(lab)) == requests_before


def test_tls_check_respects_scope_and_gateway(
    client: TestClient, engagement: dict[str, Any], lab: dict[str, Any]
) -> None:
    for target in ("out-of-scope.example:8443", "in-scope.lab.test:9443"):
        refused = client.post(
            "/api/v1/runs",
            json={"engagement_id": engagement["id"], "tools": ["tlscheck"], "targets": [target]},
        )
        assert refused.status_code == 422, refused.text

    # The name is in scope but resolves to the metadata address: only the gateway can see that.
    run = _start_run(client, engagement["id"], ["tlscheck"], [f"metadata.lab.test:{LAB_TLS_PORT}"])
    final = _wait_run(client, run["id"])
    task = final["tasks"][0]
    assert task["status"] == "failed", task
    assert "blocked_by_atrei_gateway" in task["error"], task
    egress = client.get(f"/api/v1/runs/{run['id']}/egress").json()["items"]
    assert egress and all(row["decision"] == "deny" for row in egress), egress


def test_redirects_and_scope_escapes_are_blocked(
    client: TestClient, engagement: dict[str, Any], lab: dict[str, Any]
) -> None:
    before = len(_lab_requests(lab))
    started = _start_run(
        client,
        engagement["id"],
        ["curl"],
        [
            "http://in-scope.lab.test:8080/redirect-out",
            "http://in-scope.lab.test:8080/redirect-metadata",
            "http://in-scope.lab.test:8080/redirect-loopback",
        ],
    )
    final = _wait_run(client, started["id"])
    assert final["status"] == "succeeded", final
    assert len(final["tasks"]) == 3
    for task in final["tasks"]:
        assert task["status"] == "done", task
        assert task["summary"]["result"]["status_code"] == 403, task
        assert task["summary"]["result"]["status_codes"][0] == 302, task
        output = client.get(f"/api/v1/runs/{started['id']}/tasks/{task['id']}/output").json()
        assert "blocked_by_atrei_gateway" in output["stdout"], output

    egress = client.get(f"/api/v1/runs/{started['id']}/egress?decision=deny").json()
    assert egress["denied"] >= 3
    denied_hosts = {row["host"] for row in egress["items"]}
    assert "out-of-scope.example" in denied_hosts
    assert "metadata.lab.test" in denied_hosts
    assert "127.0.0.1" in denied_hosts
    metadata_rows = [row for row in egress["items"] if row["host"] == "metadata.lab.test"]
    assert metadata_rows and metadata_rows[0]["rule_id"] == "gateway.always_blocked"

    new_requests = _lab_requests(lab)[before:]
    assert all(entry["path"] != "/secret" for entry in new_requests)
    assert all(entry["host"] != "metadata.lab.test" for entry in new_requests)
    assert all("out-of-scope" not in entry["host"] for entry in new_requests)
    assert {entry["path"] for entry in new_requests} >= {
        "/redirect-out",
        "/redirect-metadata",
        "/redirect-loopback",
    }


def test_cancel_running_run(
    client: TestClient, engagement: dict[str, Any], lab: dict[str, Any]
) -> None:
    del lab
    started = _start_run(client, engagement["id"], ["curl"], ["http://in-scope.lab.test:8080/slow"])
    run_id = started["id"]
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        current = client.get(f"/api/v1/runs/{run_id}").json()
        if current["status"] == "cancelled":
            break
        if current["status"] in {"succeeded", "failed"}:
            raise AssertionError(f"run finished before cancel could be issued: {current}")
        if current["status"] == "running" and any(
            task["status"] == "running" for task in current["tasks"]
        ):
            break
        time.sleep(0.15)
    else:
        raise AssertionError("run never reached the running state")

    cancelled = client.post(f"/api/v1/runs/{run_id}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["cancel_requested"] is True
    final = _wait_run(client, run_id, timeout=60.0)
    assert final["status"] == "cancelled", final
    assert final["tasks"][0]["status"] in {"failed", "skipped"}, final
    assert final["summary"]["tasks_done"] == 0

    again = client.post(f"/api/v1/runs/{run_id}/cancel")
    assert again.status_code == 409
    audit = client.get("/api/v1/audit?limit=100").json()["items"]
    events = {entry["event"] for entry in audit}
    assert {"run.created", "run.started", "run.cancel_requested", "run.finished"} <= events
    verify = client.get("/api/v1/audit/verify").json()
    assert verify["valid"] is True


def test_worker_network_cannot_reach_lab_or_internet_directly(lab: dict[str, Any]) -> None:
    network = f"atrei-e2e-int-{uuid.uuid4().hex[:8]}"
    _docker("network", "create", "--internal", network)
    script = (
        "import socket\n"
        "def probe(label, host, port):\n"
        "    try:\n"
        "        socket.create_connection((host, port), timeout=2).close()\n"
        "        print(label, 'DIRECT_OK')\n"
        "    except OSError as exc:\n"
        "        print(label, 'BLOCKED', type(exc).__name__)\n"
        f"probe('lab', {lab['ip']!r}, {LAB_PORT})\n"
        "probe('internet', '1.1.1.1', 443)\n"
    )
    try:
        completed = _docker(
            "run",
            "--rm",
            "--network",
            network,
            "--dns",
            "127.0.0.1",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--user",
            "10001:10001",
            "python:3.12-slim",
            "python",
            "-c",
            script,
            check=False,
            timeout=45,
        )
        output = completed.stdout + completed.stderr
        assert completed.returncode == 0, output
        assert "DIRECT_OK" not in output, output
        assert output.count("BLOCKED") >= 2, output
    finally:
        _docker("network", "rm", network, check=False)


def test_nuclei_findings_evidence_and_reports(
    client: TestClient, engagement: dict[str, Any], lab: dict[str, Any]
) -> None:
    del lab
    started = _start_run(client, engagement["id"], ["nuclei"], ["http://in-scope.lab.test:8080/"])
    final = _wait_run(client, started["id"], timeout=240.0)
    assert final["status"] == "succeeded", final
    task = final["tasks"][0]
    assert task["status"] == "done" and task["exit_code"] == 0, task
    result = task["summary"]["result"]
    assert result["count"] >= 1, result
    assert any(match["template_id"] == "atrei-exposed-env" for match in result["matches"])
    assert final["summary"]["findings_new"] >= 1
    assert final["summary"]["evidence_count"] >= 1

    findings = client.get(
        f"/api/v1/findings?engagement_id={engagement['id']}&status=verified"
    ).json()
    target = next(
        (
            item
            for item in findings["items"]
            if item["source_tool"] == "nuclei" and item["title"] == "Exposed Environment File"
        ),
        None,
    )
    assert target is not None, findings
    assert target["status"] == "verified"
    assert target["cwe"] == "CWE-538"
    assert target["cvss_score"] == 7.5
    assert target["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert target["proof_requirement"] == "nuclei_match"
    assert target["asset"] == "http://in-scope.lab.test:8080/.env"

    detail = client.get(f"/api/v1/findings/{target['id']}").json()
    proof_links = [
        link
        for link in detail["evidence"]
        if link["kind"] == "nuclei_match" and link["relation"] == "proof"
    ]
    assert proof_links, detail["evidence"]
    events = [event["event"] for event in detail["events"]]
    assert events == ["created", "evidence_linked", "verified"]

    evidence_id = proof_links[0]["evidence_id"]
    content = client.get(f"/api/v1/evidence/{evidence_id}/content").json()
    assert "template: atrei-exposed-env" in content["content"]
    assert "matched-at: http://in-scope.lab.test:8080/.env" in content["content"]
    assert "lab-not-a-real-secret" not in content["content"]
    assert "DB_PASSWORD=[REDACTED]" in content["content"]
    assert (
        "secret_parameter" in content["redactions"]
        or "secret_env_assignment" in content["redactions"]
    )
    assert client.get(f"/api/v1/evidence/{evidence_id}/verify").json()["valid"] is True

    # Header findings from the earlier curl run are verified too and expose CWE/CVSS metadata.
    curl_findings = [
        item
        for item in findings["items"]
        if item["source_tool"] == "curl" and item["category"] == "headers"
    ]
    assert curl_findings, findings
    assert all(item["cwe"] for item in curl_findings if item["severity"] != "info")
    assert any(item["cwe"] == "CWE-693" for item in curl_findings)

    # Triage workflow through the API.
    triaged = client.post(
        f"/api/v1/findings/{target['id']}/status",
        json={"status": "accepted_risk", "note": "Lab fixture"},
    )
    assert triaged.status_code == 200, triaged.text
    assert triaged.json()["status"] == "accepted_risk"
    reopened = client.post(f"/api/v1/findings/{target['id']}/status", json={"status": "open"})
    assert reopened.status_code == 200 and reopened.json()["status"] == "verified"

    # Reports: generate both languages, download HTML + JSON, check escaping and hash integrity.
    import hashlib

    for language, heading in (("en", "Executive summary"), ("cs", "Manažerské shrnutí")):
        created = client.post(
            "/api/v1/reports", json={"engagement_id": engagement["id"], "language": language}
        )
        assert created.status_code == 201, created.text
        report = created.json()
        assert report["language"] == language
        assert report["finding_count"] >= len(findings["items"])
        assert report["verified_count"] >= 1
        html_response = client.get(f"/api/v1/reports/{report['id']}/download?format=html")
        assert html_response.status_code == 200
        assert "default-src 'none'" in html_response.headers["content-security-policy"]
        assert heading in html_response.text
        assert "Exposed Environment File" in html_response.text
        assert "lab-not-a-real-secret" not in html_response.text
        assert hashlib.sha256(html_response.content).hexdigest() == report["html_sha256"]
        json_response = client.get(f"/api/v1/reports/{report['id']}/download?format=json")
        assert json_response.status_code == 200
        payload = json_response.json()
        assert payload["schema"] == "atrei.report.v1"
        assert any(item["id"] == target["id"] for item in payload["findings"])
        assert hashlib.sha256(json_response.content).hexdigest() == report["json_sha256"]

    audit = client.get("/api/v1/audit?limit=200").json()["items"]
    events = {entry["event"] for entry in audit}
    # Auto-created findings keep their own history (created -> evidence_linked -> verified, asserted
    # above); the audit log records run finalization, operator triage and report generation.
    assert {"run.finished", "finding.status_changed", "report.generated"} <= events
    finished = [entry for entry in audit if entry["event"] == "run.finished"]
    assert any(entry["details"].get("findings_new", 0) >= 1 for entry in finished)
    assert client.get("/api/v1/audit/verify").json()["valid"] is True


def _create_agent_engagement(
    client: TestClient, lab: dict[str, Any], **overrides: Any
) -> dict[str, Any]:
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "name": "ATREI E2E agent lab",
        "client": "Internal lab",
        "authorization_ref": "E2E-AGENT-001",
        "authorized_by": "ATREI test suite",
        "valid_from": (now - timedelta(hours=1)).isoformat(),
        "valid_until": (now + timedelta(days=1)).isoformat(),
        "allow_active_checks": True,
        "rate_limit_rps": 50.0,
        "in_scope_domains": ["in-scope.lab.test"],
        "in_scope_ips": [f"{lab['ip']}/32"],
        "allowed_ports": [LAB_PORT],
        "allowed_tools": ["curl", "nmap", "httpx", "dig", "nuclei", "katana", "subfinder"],
    }
    payload.update(overrides)
    response = client.post("/api/v1/engagements", json=payload)
    assert response.status_code == 201, response.text
    engagement_id = response.json()["id"]
    activated = client.patch(f"/api/v1/engagements/{engagement_id}", json={"status": "active"})
    assert activated.status_code == 200, activated.text
    return activated.json()


def _wait_agent_status(
    client: TestClient, run_id: str, statuses: set[str], timeout: float = 240.0
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/agent-runs/{run_id}")
        assert response.status_code == 200, response.text
        last = response.json()
        if last["status"] in statuses:
            return last
        time.sleep(0.25)
    raise AssertionError(f"agent run {run_id} did not reach {statuses} within {timeout}s: {last}")


def _ensure_mock_profile(client: TestClient) -> None:
    existing = client.get("/api/v1/llm/profiles").json()["items"]
    if any(item["name"] == "mock" for item in existing):
        return
    created = client.post(
        "/api/v1/llm/profiles",
        json={"name": "mock", "provider": "mock", "model": "mock-planner", "priority": 10},
    )
    assert created.status_code == 201, created.text


def test_agent_run_with_mock_llm_plans_executes_and_reports(
    client: TestClient, lab: dict[str, Any]
) -> None:
    _ensure_mock_profile(client)
    engagement = _create_agent_engagement(client, lab)
    created = client.post(
        "/api/v1/agent-runs",
        json={
            "engagement_id": engagement["id"],
            "goal": "Probe the lab web root and check the allowed port",
            "planner_profile": "mock",
            "reporter_profile": "mock",
            "budget": {"max_tool_calls": 3, "max_wall_seconds": 240, "max_steps": 3},
        },
    )
    assert created.status_code == 201, created.text
    run_id = created.json()["id"]
    final = _wait_agent_status(
        client, run_id, {"succeeded", "failed", "budget_exhausted", "cancelled"}
    )
    assert final["status"] == "succeeded", final
    assert final["error"] is None
    assert final["plan"]["planner_profile"] == "mock"
    assert [step["tool"] for step in final["steps"]] == ["curl", "nmap"]
    assert [step["status"] for step in final["steps"]] == ["done", "done"]
    assert [step["decision_verdict"] for step in final["steps"]] == ["allow", "allow"]
    curl_step, nmap_step = final["steps"]
    assert curl_step["target"] == "http://in-scope.lab.test:8080/"
    assert curl_step["run_id"] and curl_step["task_id"]
    assert curl_step["summary"]["result"]["status_code"] == 200
    assert curl_step["summary"]["evidence_count"] >= 1
    assert nmap_step["target"] == lab["ip"]
    assert any(port["port"] == LAB_PORT for port in nmap_step["summary"]["result"]["open_ports"]), (
        nmap_step
    )
    assert nmap_step["summary"]["findings_new"] >= 1
    usage = final["usage"]
    assert usage["tool_calls"] == 2 and usage["llm_calls"] == 2
    assert usage["steps_executed"] == 2 and usage["steps_failed"] == 0
    assert usage["total_tokens"] > 0
    assert final["result"]["summary"].startswith("Mock provider summary")
    assert final["result"]["statistics"]["done"] == 2
    kinds = [event["kind"] for event in final["events"]]
    assert kinds.count("step.started") == 2 and kinds.count("step.finished") == 2
    assert kinds.count("llm.called") == 2 and kinds[-1] == "run.finished"
    assert kinds.index("plan.created") < kinds.index("step.started")

    # The internal sandbox runs produced evidence and verified findings for the engagement.
    findings = client.get(f"/api/v1/findings?engagement_id={engagement['id']}&limit=200").json()
    verified = [item for item in findings["items"] if item["status"] == "verified"]
    assert any(
        item["source_tool"] == "curl" and item["category"] == "headers" for item in verified
    ), verified
    port_finding = next(
        item
        for item in verified
        if item["source_tool"] == "nmap" and item["parameter"] == f"tcp/{LAB_PORT}"
    )
    assert port_finding["asset"] == lab["ip"] and port_finding["proof_requirement"] == "port_scan"
    evidence = client.get(f"/api/v1/evidence?engagement_id={engagement['id']}").json()
    assert {"http_exchange", "port_scan"} <= {item["kind"] for item in evidence["items"]}

    # List/detail endpoints expose the persisted run.
    listed = client.get(f"/api/v1/agent-runs?engagement_id={engagement['id']}").json()
    assert listed["total"] == 1 and listed["items"][0]["id"] == run_id
    audit = client.get("/api/v1/audit?limit=200").json()["items"]
    events = {entry["event"] for entry in audit}
    assert {"agent_run.created", "agent_run.started", "agent_run.finished"} <= events
    finished = next(entry for entry in audit if entry["event"] == "agent_run.finished")
    assert finished["details"]["status"] == "succeeded"
    assert finished["details"]["steps_done"] == 2
    assert client.get("/api/v1/audit/verify").json()["valid"] is True


def test_agent_run_waits_for_operator_approval_then_resumes(
    client: TestClient, lab: dict[str, Any]
) -> None:
    _ensure_mock_profile(client)
    engagement = _create_agent_engagement(
        client,
        lab,
        name="ATREI E2E agent approvals",
        allow_active_checks=False,
    )
    created = client.post(
        "/api/v1/agent-runs",
        json={
            "engagement_id": engagement["id"],
            "goal": "Check the lab with approval required for active checks",
            "planner_profile": "mock",
            "budget": {"max_tool_calls": 3, "max_wall_seconds": 240, "max_steps": 3},
        },
    )
    assert created.status_code == 201, created.text
    run_id = created.json()["id"]
    paused = _wait_agent_status(
        client, run_id, {"awaiting_approval", "failed", "succeeded"}, timeout=90
    )
    assert paused["status"] == "awaiting_approval", paused
    # curl is ALLOW but execution waits until the ASK step is decided; nmap is ASK.
    assert [step["status"] for step in paused["steps"]] == ["pending", "awaiting_approval"]
    assert [step["decision_verdict"] for step in paused["steps"]] == ["allow", "ask"]
    assert paused["steps"][1]["decision_rule"] == "action.active_check_approval"
    assert all(step["run_id"] is None for step in paused["steps"])
    assert paused["result"] is None
    approvals = paused["approvals"]
    assert len(approvals) == 1 and approvals[0]["status"] == "pending"
    approval = approvals[0]
    assert approval["action"]["tool"] == "nmap" and approval["action"]["target"] == lab["ip"]

    pending = client.get(
        f"/api/v1/approvals?status=pending&engagement_id={engagement['id']}"
    ).json()
    assert pending["total"] == 1 and pending["items"][0]["id"] == approval["id"]

    decided = client.post(
        f"/api/v1/approvals/{approval['id']}/decision",
        json={"decision": "approve", "note": "Approved for the E2E lab"},
    )
    assert decided.status_code == 200, decided.text
    assert decided.json()["status"] == "approved"
    assert decided.json()["decided_by"] == "operator"

    final = _wait_agent_status(
        client, run_id, {"succeeded", "failed", "budget_exhausted", "cancelled"}
    )
    assert final["status"] == "succeeded", final
    assert [step["status"] for step in final["steps"]] == ["done", "done"]
    assert final["steps"][0]["summary"]["result"]["status_code"] == 200
    assert any(
        port["port"] == LAB_PORT for port in final["steps"][1]["summary"]["result"]["open_ports"]
    )
    assert final["approvals"][0]["status"] == "approved"
    assert final["usage"]["tool_calls"] == 2
    assert "approval.approved" in [event["kind"] for event in final["events"]]
    again = client.post(
        f"/api/v1/approvals/{approval['id']}/decision", json={"decision": "approve"}
    )
    assert again.status_code == 409

    audit = client.get("/api/v1/audit?limit=200").json()["items"]
    events = {entry["event"] for entry in audit}
    assert {"approval.approved", "agent_run.finished"} <= events
    assert client.get("/api/v1/audit/verify").json()["valid"] is True


def test_oast_coverage_and_retest_flow(
    client: TestClient, engagement: dict[str, Any], lab: dict[str, Any]
) -> None:
    del lab
    engagement_id = engagement["id"]

    # Seed the engagement with a real sandbox run (curl + nuclei) so coverage is based on live
    # evidence and findings, independent of the other tests in this module.
    seeded = _start_run(
        client, engagement_id, ["curl", "nuclei"], ["http://in-scope.lab.test:8080/"]
    )
    seeded_final = _wait_run(client, seeded["id"], timeout=240.0)
    assert seeded_final["status"] == "succeeded", seeded_final

    # 1) OAST token + public callback (unauthenticated, different client) -> redacted evidence.
    created = client.post(
        f"/api/v1/engagements/{engagement_id}/oast-tokens",
        json={"description": "E2E blind callback", "ttl_hours": 2},
    )
    assert created.status_code == 201, created.text
    token_body = created.json()
    token = token_body["token"]
    assert token.startswith("atrei") and token_body["callback_url"].endswith(token)

    from fastapi.testclient import TestClient as _UnauthenticatedClient

    anonymous = _UnauthenticatedClient(client.app)
    try:
        callback = anonymous.post(
            f"/api/v1/oast/callback/{token}",
            content=b"password=lab-oast-secret&probe=1",
            headers={
                "User-Agent": "oast-relay-e2e/1",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        assert callback.status_code == 200 and callback.json() == {"status": "ok"}
        assert anonymous.get("/api/v1/oast/callback/atrei-unknown").status_code == 404
    finally:
        anonymous.close()

    token_after = client.get(f"/api/v1/oast-tokens/{token_body['id']}").json()
    assert token_after["callback_count"] == 1 and len(token_after["callbacks"]) == 1
    evidence_list = client.get(
        f"/api/v1/evidence?engagement_id={engagement_id}&kind=oast_callback"
    ).json()
    assert evidence_list["total"] == 1
    oast_evidence_id = evidence_list["items"][0]["id"]
    oast_content = client.get(f"/api/v1/evidence/{oast_evidence_id}/content").json()
    assert "lab-oast-secret" not in oast_content["content"]
    assert "password=[REDACTED]" in oast_content["content"]
    assert "oast-relay-e2e/1" in oast_content["content"]
    assert client.get(f"/api/v1/evidence/{oast_evidence_id}/verify").json()["valid"] is True

    oast_finding = client.post(
        "/api/v1/findings",
        json={
            "engagement_id": engagement_id,
            "title": "Server-side request confirmed by OAST callback",
            "severity": "high",
            "category": "ssrf",
            "asset": "http://in-scope.lab.test:8080/",
            "proof_requirement": "oast_callback",
            "evidence_ids": [oast_evidence_id],
        },
    )
    assert oast_finding.status_code == 201, oast_finding.text
    assert oast_finding.json()["status"] == "verified"
    assert oast_finding.json()["evidence"][0]["kind"] == "oast_callback"

    # 2) Coverage ledger: import an OpenAPI spec; observed evidence marks / and /.env tested.
    spec = (
        "openapi: 3.0.3\n"
        "info: {title: E2E, version: '1.0'}\n"
        "paths:\n"
        "  /:\n    get: {summary: Home}\n"
        "  /.env:\n    get: {summary: Environment file}\n"
        "  /admin:\n    post:\n      summary: Admin\n      security: [{bearer: []}]\n"
    )
    imported = client.post(f"/api/v1/engagements/{engagement_id}/api-spec", json={"content": spec})
    assert imported.status_code == 201, imported.text
    assert imported.json()["imported"] == 3
    coverage = client.get(f"/api/v1/engagements/{engagement_id}/coverage").json()
    entries = {(entry["method"], entry["path"]): entry for entry in coverage["entries"]}
    assert entries[("GET", "/")]["status"] == "tested"
    assert entries[("GET", "/")]["evidence_count"] >= 1
    env_entry = entries[("GET", "/.env")]
    assert env_entry["status"] == "tested" and env_entry["finding_count"] >= 1
    assert env_entry["verified_findings"] >= 1
    admin_entry = entries[("POST", "/admin")]
    assert admin_entry["status"] == "gap" and admin_entry["auth_required"] is True
    assert coverage["totals"]["endpoints_total"] >= 3
    assert coverage["totals"]["tested"] >= 2 and coverage["totals"]["gaps"] >= 1
    assert coverage["totals"]["coverage_percent"] > 0

    # 3) Retest: a curl header finding schedules a scoped curl run and is re-observed.
    findings = client.get(f"/api/v1/findings?engagement_id={engagement_id}&limit=200").json()
    curl_finding = next(
        item
        for item in findings["items"]
        if item["source_tool"] == "curl" and item["category"] == "headers"
    )
    assert curl_finding["proof_requirement"] == "http_exchange"
    retest = client.post(f"/api/v1/findings/{curl_finding['id']}/retest")
    assert retest.status_code == 201, retest.text
    retest_run = retest.json()
    assert retest_run["tools"] == ["curl"]
    assert retest_run["targets"] == [curl_finding["asset"]]
    assert retest_run["created_by"] == "retest:operator"
    final_run = _wait_run(client, retest_run["id"], timeout=150.0)
    assert final_run["status"] == "succeeded", final_run
    assert final_run["summary"]["tasks_done"] == 1
    detail = client.get(f"/api/v1/findings/{curl_finding['id']}").json()
    events = [event["event"] for event in detail["events"]]
    assert "retest_requested" in events and "reobserved" in events
    assert detail["status"] == "verified"

    manual = client.post(
        "/api/v1/findings",
        json={
            "engagement_id": engagement_id,
            "title": "Manual observation without sandbox adapter",
            "severity": "low",
            "category": "general",
            "asset": "note://manual",
        },
    )
    assert manual.status_code == 201
    refused = client.post(f"/api/v1/findings/{manual.json()['id']}/retest")
    assert refused.status_code == 409
    assert "no automatic retest adapter" in refused.json()["detail"]

    audit = client.get("/api/v1/audit?limit=300").json()["items"]
    events = {entry["event"] for entry in audit}
    assert {"coverage.spec_imported", "oast_token.created", "finding.retest_requested"} <= events
    assert client.get("/api/v1/audit/verify").json()["valid"] is True
