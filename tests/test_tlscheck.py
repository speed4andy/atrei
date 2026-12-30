"""TLS certificate check: target validation, policy gates, sandbox probe and findings."""

from __future__ import annotations

import base64
import contextlib
import importlib.util
import ipaddress
import itertools
import json
import socket
import ssl
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from atrei.config import Settings
from atrei.db.models import Evidence, Finding
from atrei.policy.engine import PolicyEngine
from atrei.services.analyzers import analyze_run
from atrei.services.evidence import read_evidence_content
from atrei.services.runs import RunConflict, plan_run, task_output_paths
from atrei.tools.catalog import build_invocation, parse_output
from atrei.tools.tls import assess, parse_probe_output
from tests.factories import engagement_row, run_with_task

PROBE_PATH = Path(__file__).resolve().parents[1] / "docker" / "worker" / "tlscheck.py"


def _certificate(
    *,
    common_name: str = "example.com",
    dns_names: tuple[str, ...] = ("example.com",),
    key: Any = None,
    days_before: int = 10,
    days_after: int = 365,
    ip_addresses: tuple[str, ...] = (),
) -> tuple[bytes, Any]:
    key = key or ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=days_before))
        .not_valid_after(now + timedelta(days=days_after))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(value) for value in dns_names]
                + [x509.IPAddress(ipaddress.ip_address(value)) for value in ip_addresses]
            ),
            critical=False,
        )
    )
    certificate = builder.sign(key, hashes.SHA256())
    return certificate.public_bytes(serialization.Encoding.DER), key


def _probe_output(
    der: bytes,
    *,
    host: str = "example.com",
    trusted: bool | None = True,
    code: int | None = 0,
    protocols: dict[str, str] | None = None,
) -> str:
    return json.dumps(
        {
            "host": host,
            "port": 443,
            "certificate": base64.b64encode(der).decode("ascii"),
            "negotiated": {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"},
            "verification": {"trusted": trusted, "code": code, "message": "reason"},
            "protocols": protocols or {"TLSv1": "rejected", "TLSv1.2": "accepted"},
        }
    )


def _issues(stdout: str) -> list[str]:
    return [issue.key for issue in assess(parse_probe_output(stdout))]


# --------------------------------------------------------------------------- invocation


@pytest.mark.parametrize(
    ("target", "host", "port"),
    [
        ("Example.COM", "example.com", "443"),
        ("example.com:8443", "example.com", "8443"),
        ("https://example.com/path?q=1", "example.com", "443"),
        ("https://example.com:8443/", "example.com", "8443"),
        ("10.20.0.5", "10.20.0.5", "443"),
        ("[2001:db8::1]:8443", "2001:db8::1", "8443"),
    ],
)
def test_invocation_is_fixed_and_target_always_carries_the_port(
    target: str, host: str, port: str
) -> None:
    invocation = build_invocation("tlscheck", target, gateway_ip="172.30.0.2", rate_limit_rps=5)
    assert invocation.argv == [
        "tlscheck",
        "--proxy",
        "172.30.0.2:3128",
        "--host",
        host,
        "--port",
        port,
    ]
    rendered = f"[{host}]" if ":" in host else host
    assert invocation.target == f"{rendered}:{port}"
    # The canonical target is what gets stored as the finding asset and re-used by retest.
    again = build_invocation(
        "tlscheck", invocation.target, gateway_ip="172.30.0.2", rate_limit_rps=5
    )
    assert again.argv == invocation.argv


@pytest.mark.parametrize(
    "target",
    [
        "",
        "http://example.com/",
        "ftp://example.com/",
        "example.com/path",
        "user@example.com",
        "https://user:pw@example.com/",
        "example.com:0",
        "example.com:443\r\nX-Injected: 1",
        "--proxy",
        "exa_mple!.com",
    ],
)
def test_invocation_rejects_unsuitable_targets(target: str) -> None:
    with pytest.raises(ValueError):
        build_invocation("tlscheck", target, gateway_ip="172.30.0.2", rate_limit_rps=5)


# --------------------------------------------------------------------------- policy and scope


def _plan(engagement: Any, target: str) -> Any:
    return plan_run(engagement, tools=["tlscheck"], targets=[target], policy_engine=PolicyEngine())


def test_in_scope_check_is_planned(db_env: tuple[Settings, sessionmaker[Session]]) -> None:
    _, factory = db_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["tlscheck"])
        for target in ("example.com", "api.lab.test:8080", "10.20.0.7"):
            assert [task.tool for task in _plan(engagement, target).tasks] == ["tlscheck"]


@pytest.mark.parametrize(
    "target",
    [
        "other.example.org",  # out of scope
        "example.com:8443",  # port not allowed by the engagement
        "169.254.169.254",  # cloud metadata
        "192.168.1.1",  # IP outside the in-scope ranges
    ],
)
def test_out_of_scope_check_is_denied(
    db_env: tuple[Settings, sessionmaker[Session]], target: str
) -> None:
    _, factory = db_env
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["tlscheck"])
        with pytest.raises(ValueError, match="policy does not allow"):
            _plan(engagement, target)


def test_check_needs_tool_permission_active_checks_and_active_engagement(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    _, factory = db_env
    with factory() as db:
        with pytest.raises(ValueError, match="not enabled"):
            _plan(engagement_row(db, allowed_tools=["curl"]), "example.com")
        passive_only = engagement_row(db, allowed_tools=["tlscheck"], allow_active_checks=False)
        with pytest.raises(ValueError, match="policy does not allow"):
            _plan(passive_only, "example.com")
        with pytest.raises(RunConflict):
            _plan(engagement_row(db, status="paused", allowed_tools=["tlscheck"]), "example.com")


# --------------------------------------------------------------------------- assessment


def test_healthy_certificate_has_no_issues() -> None:
    der, _ = _certificate()
    assert _issues(_probe_output(der)) == []


def test_date_and_trust_problems() -> None:
    expiring, _ = _certificate(days_after=10)
    assert _issues(_probe_output(expiring)) == ["expiring"]
    future, _ = _certificate(days_before=-5)
    assert _issues(_probe_output(future, trusted=False, code=9)) == [
        "not-yet-valid",
        "self-signed",
    ]

    expired, _ = _certificate(days_before=100, days_after=-1)
    result = parse_probe_output(_probe_output(expired, trusted=False, code=10))
    result["certificate"]["self_signed"] = False
    # The leaf's own expiry explains the failed verification: no second finding.
    assert [issue.key for issue in assess(result)] == ["expired"]
    result["verification"]["code"] = 20
    assert [issue.key for issue in assess(result)] == ["expired", "untrusted-chain"]

    current = parse_probe_output(_probe_output(_certificate()[0], trusted=False, code=10))
    current["certificate"]["self_signed"] = False
    # An expired intermediate is a chain problem even though the leaf is fine.
    assert [issue.key for issue in assess(current)] == ["untrusted-chain"]
    current["verification"]["trusted"] = None
    assert assess(current) == []


def test_key_signature_and_protocol_problems() -> None:
    weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    der, _ = _certificate(key=weak_key)
    result = parse_probe_output(
        _probe_output(
            der,
            protocols={"TLSv1": "accepted", "TLSv1.1": "accepted", "TLSv1.2": "accepted"},
        )
    )
    result["certificate"]["signature_hash"] = "sha1"
    issues = assess(result)
    assert [issue.key for issue in issues] == ["weak-key", "weak-signature", "obsolete-protocol"]
    assert "TLS 1.0 and TLS 1.1" in issues[-1].description


@pytest.mark.parametrize(
    ("host", "names", "matches"),
    [
        ("example.com", ("example.com",), True),
        ("api.example.com", ("*.example.com",), True),
        ("example.com", ("*.example.com",), False),
        ("a.b.example.com", ("*.example.com",), False),
        ("example.com", ("*.com",), False),
        ("example.com", ("other.test",), False),
    ],
)
def test_hostname_matching(host: str, names: tuple[str, ...], matches: bool) -> None:
    der, _ = _certificate(dns_names=names)
    result = parse_probe_output(_probe_output(der, host=host))
    assert result["certificate"]["hostname_match"] is matches
    assert ("hostname-mismatch" in [issue.key for issue in assess(result)]) is not matches


@pytest.mark.parametrize(
    ("ip_sans", "issues", "name_not_checked"),
    [
        (("10.20.0.5",), [], False),
        (("10.20.0.6",), ["hostname-mismatch"], False),
        ((), [], True),  # a DNS SAN spelling the address does not count either
    ],
)
def test_ip_target_name_check_needs_an_ip_san(
    db_env: tuple[Settings, sessionmaker[Session]],
    ip_sans: tuple[str, ...],
    issues: list[str],
    name_not_checked: bool,
) -> None:
    settings, factory = db_env
    der, _ = _certificate(dns_names=("10.20.0.5",), ip_addresses=ip_sans)
    stdout = _probe_output(
        der,
        host="10.20.0.5",
        protocols=dict.fromkeys(("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"), "rejected"),
    )
    assert _issues(stdout) == issues
    with factory() as db:
        run, _ = run_with_task(
            db,
            engagement_row(db, allowed_tools=["tlscheck"]),
            tool="tlscheck",
            target="10.20.0.5:443",
            result=parse_output("tlscheck", stdout),
        )
        run_id = run.id
    analyze_run(factory, settings, run_id)
    reason = "host name (IP target and the certificate has no IP SAN)"
    with factory() as db:
        evidence = db.scalars(select(Evidence)).one()
        assert evidence.summary.endswith(f"; not checked: {reason}") is name_not_checked
        content = json.loads(read_evidence_content(settings.evidence_dir, evidence))
        assert content["not_checked"] == ([reason] if name_not_checked else [])


def test_ipv6_endpoint_is_bracketed_in_finding_text() -> None:
    der, _ = _certificate(days_before=100, days_after=-1, ip_addresses=("2001:db8::2",))
    stdout = _probe_output(der, host="2001:db8::1", protocols={"TLSv1": "accepted"})
    issues = assess(parse_probe_output(stdout))
    assert [issue.key for issue in issues] == ["expired", "hostname-mismatch", "obsolete-protocol"]
    assert all("[2001:db8::1]:443" in issue.description for issue in issues)


def test_hostname_matching_covers_names_beyond_the_stored_list() -> None:
    names = tuple(f"host{index}.example.com" for index in range(150))
    der, _ = _certificate(dns_names=names)
    result = parse_probe_output(_probe_output(der, host="host120.example.com"))
    assert result["certificate"]["hostname_match"] is True
    assert len(result["certificate"]["dns_names"]) == 100
    assert assess(result) == []


def test_probe_output_is_parsed_defensively() -> None:
    for garbage in ("", "not json", "[]", '{"host": "x"}', '{"host":"x","port":1,"certificate":1}'):
        assert parse_output("tlscheck", garbage) == {}
    broken = parse_probe_output(_probe_output(b"not a certificate"))
    assert broken["certificate_error"] and "certificate" not in broken
    assert assess(broken) == []

    der, _ = _certificate(common_name="evil\x1b[31m\nname")
    subject = parse_probe_output(_probe_output(der))["certificate"]["subject"]
    assert "\x1b" not in subject and "\n" not in subject


@pytest.mark.parametrize(
    ("trusted", "code", "issues"),
    [
        (False, 18, ["self-signed"]),
        (False, 10, ["untrusted-chain"]),  # no decoded dates to explain an expiry
        (False, 20, ["untrusted-chain"]),
        (True, 0, []),
        (None, None, []),
    ],
)
def test_trust_verdict_survives_an_undecodable_certificate(
    trusted: bool | None, code: int | None, issues: list[str]
) -> None:
    der, _ = _certificate(dns_names=("san-name.test",))
    der = der.replace(b"san-name.test", b"san-nam\xff.test")
    result = parse_probe_output(_probe_output(der, trusted=trusted, code=code))
    assert "certificate_error" in result and "certificate" not in result
    assert [issue.key for issue in assess(result)] == issues


# --------------------------------------------------------------------------- findings


def test_run_analysis_creates_verified_deduplicated_findings(
    db_env: tuple[Settings, sessionmaker[Session]],
) -> None:
    settings, factory = db_env
    der, _ = _certificate(dns_names=("other.test",), days_before=100, days_after=-1)
    stdout = _probe_output(der, trusted=False, code=18, protocols={"TLSv1": "accepted"})
    with factory() as db:
        engagement = engagement_row(db, allowed_tools=["tlscheck"])
        run, task = run_with_task(
            db,
            engagement,
            tool="tlscheck",
            target="example.com:443",
            result=parse_output("tlscheck", stdout),
        )
        run_id, task_id = run.id, task.id
    paths = task_output_paths(settings.runs_dir, run_id, task_id)
    assert paths is not None
    paths[0].parent.mkdir(parents=True, exist_ok=True)
    paths[0].write_text(stdout, encoding="utf-8")

    first = analyze_run(factory, settings, run_id)
    second = analyze_run(factory, settings, run_id)
    assert (first.findings_created, first.findings_verified) == (4, 4)
    assert (second.findings_created, second.findings_updated) == (0, 4)
    with factory() as db:
        assert {row.kind for row in db.scalars(select(Evidence))} == {"tls_certificate"}
        assert {row.summary for row in db.scalars(select(Evidence))} == {
            "4 TLS issue(s) on example.com:443; not checked: TLSv1.1, TLSv1.2, TLSv1.3"
        }
        findings = {row.title: row for row in db.scalars(select(Finding))}
        expired = findings["Expired TLS certificate"]
        assert expired.status == "verified" and expired.severity == "medium"
        assert expired.asset == "example.com:443" and expired.source_tool == "tlscheck"
        assert findings["Obsolete TLS protocol version accepted"].severity == "low"
        assert set(findings) == {
            "Expired TLS certificate",
            "Self-signed TLS certificate",
            "TLS certificate does not match the host name",
            "Obsolete TLS protocol version accepted",
        }


# --------------------------------------------------------------------------- sandbox probe


@pytest.fixture(scope="module")
def probe() -> ModuleType:
    spec = importlib.util.spec_from_file_location("atrei_tlscheck_probe", PROBE_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _pipe(source: socket.socket, sink: socket.socket) -> None:
    with contextlib.suppress(OSError):
        while data := source.recv(65536):
            sink.sendall(data)
    with contextlib.suppress(OSError):
        sink.shutdown(socket.SHUT_WR)


@contextlib.contextmanager
def _serve(handler: Any) -> Iterator[int]:
    listener = socket.create_server(("127.0.0.1", 0))

    def accept() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(connection,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()


def _server_context(directory: Path, der: bytes, key: Any) -> ssl.SSLContext:
    pem = x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)
    (directory / "server.pem").write_bytes(
        pem
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "server.pem")
    return context


def _strip_renegotiation_info(source: socket.socket, sink: socket.socket) -> None:
    """Make the server's first record look like one from before RFC 5746."""
    header = source.recv(5, socket.MSG_WAITALL)
    body = source.recv(int.from_bytes(header[3:], "big"), socket.MSG_WAITALL)
    if header[0] == 22 and body[0] == 2:  # ServerHello
        # Message header, version and random; then session id, cipher and compression.
        start = 39 + body[38] + 3
        rest, kept = body[start + 2 :], b""
        while rest:
            size = 4 + int.from_bytes(rest[2:4], "big")
            if rest[:2] != b"\xff\x01":
                kept += rest[:size]
            rest = rest[size:]
        hello = body[4:start] + len(kept).to_bytes(2, "big") + kept
        body = b"\x02" + len(hello).to_bytes(3, "big") + hello
    sink.sendall(header[:3] + len(body).to_bytes(2, "big") + body)


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
@pytest.mark.parametrize(
    ("client_certificate", "secure_renegotiation", "minimum", "maximum", "accepted"),
    [
        (False, True, "TLSv1_2", "TLSv1_3", {"TLSv1.2", "TLSv1.3"}),
        # Every handshake fails on the missing client certificate, after the server's flight.
        (True, True, "TLSv1", "TLSv1_2", {"TLSv1", "TLSv1.1", "TLSv1.2"}),
        # An RFC 5746-less server. Rewriting its hello also breaks the end of the handshake.
        (False, False, "TLSv1", "TLSv1_2", {"TLSv1", "TLSv1.1", "TLSv1.2"}),
    ],
)
def test_probe_reports_certificate_trust_and_protocols_through_connect(
    probe: ModuleType,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    client_certificate: bool,
    secure_renegotiation: bool,
    minimum: str,
    maximum: str,
    accepted: set[str],
) -> None:
    monkeypatch.setattr(probe, "RATE_LIMIT_PAUSE", 0.01)
    attempts = itertools.count(1)
    der, key = _certificate()
    context = _server_context(tmp_path, der, key)
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    context.minimum_version = ssl.TLSVersion[minimum]
    context.maximum_version = ssl.TLSVersion[maximum]
    if client_certificate:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(tmp_path / "server.pem")
        # Makes the probe's system trust store accept the lab certificate.
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "server.pem"))
    requests: list[bytes] = []

    def tls_server(connection: socket.socket) -> None:
        with (
            contextlib.suppress(OSError),
            context.wrap_socket(connection, server_side=True) as tls,
        ):
            requests.append(tls.recv(1024))

    with _serve(tls_server) as server_port:

        def proxy(connection: socket.socket) -> None:
            with connection:
                head = b""
                while b"\r\n\r\n" not in head:
                    head += connection.recv(1024)
                assert head.startswith(b"CONNECT example.com:443 HTTP/1.1\r\n")
                # Every tunnel is rate limited twice before it is let through.
                if next(attempts) % 3:
                    connection.sendall(b"HTTP/1.1 429 Too Many Requests\r\n\r\n")
                    return
                with socket.create_connection(("127.0.0.1", server_port)) as upstream:
                    connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

                    def relay_back() -> None:
                        if not secure_renegotiation:
                            _strip_renegotiation_info(upstream, connection)
                        _pipe(upstream, connection)

                    back = threading.Thread(target=relay_back, daemon=True)
                    back.start()
                    _pipe(connection, upstream)
                    back.join(timeout=5)

        with _serve(proxy) as proxy_port:
            argv = ["--proxy", f"127.0.0.1:{proxy_port}", "--host", "example.com", "--port", "443"]
            assert probe.main(argv) == 0

    output = capsys.readouterr().out
    # Readers of a truncated head (the agent's reporter) must not get only base64.
    assert list(json.loads(output))[-1] == "certificate"
    result = parse_probe_output(output)
    assert result["certificate"]["dns_names"] == ["example.com"]
    assert result["verification"]["trusted"] is client_certificate
    assert result["protocols"] == {
        name: "accepted" if name in accepted else "rejected"
        for name in ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
    }
    # Handshakes only: nothing was ever written through an established connection.
    assert all(request == b"" for request in requests)


def test_probe_fails_the_task_when_tls13_breaks_off_after_the_certificate(
    probe: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    context = _server_context(tmp_path, *_certificate())

    def tls_server(connection: socket.socket) -> None:
        with contextlib.suppress(OSError):
            context.wrap_socket(connection, server_side=True).close()

    with _serve(tls_server) as server_port:

        def proxy(connection: socket.socket) -> None:
            with (
                connection,
                socket.create_connection(("127.0.0.1", server_port)) as upstream,
                upstream.makefile("rb") as records,
            ):
                head = b""
                while b"\r\n\r\n" not in head:
                    head += connection.recv(1024)
                connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                upstream.sendall(connection.recv(65536))
                # ServerHello, ChangeCipherSpec, EncryptedExtensions, Certificate: then cut.
                for _ in range(4):
                    header = records.read(5)
                    connection.sendall(header + records.read(int.from_bytes(header[3:], "big")))
                connection.shutdown(socket.SHUT_WR)
                while connection.recv(65536):
                    pass

        with _serve(proxy) as proxy_port:
            argv = ["--proxy", f"127.0.0.1:{proxy_port}", "--host", "example.com", "--port", "443"]
            assert probe.main(argv) == 1
    assert capsys.readouterr().out == ""


def test_probe_does_not_read_an_unreachable_gateway_as_a_rejected_version(
    probe: ModuleType,
) -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        closed_port = listener.getsockname()[1]
    assert probe.Probe(("127.0.0.1", closed_port), "example.com", 443).protocol("TLSv1") == (
        "untested"
    )


def test_probe_fails_the_task_when_the_gateway_denies_the_tunnel(
    probe: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    def deny(connection: socket.socket) -> None:
        with connection:
            connection.recv(1024)
            connection.sendall(
                b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n"
                b'{"error":"blocked_by_atrei_gateway"}'
            )

    with _serve(deny) as proxy_port:
        argv = ["--proxy", f"127.0.0.1:{proxy_port}", "--host", "example.com", "--port", "443"]
        assert probe.main(argv) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "blocked_by_atrei_gateway" in captured.err
