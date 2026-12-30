#!/usr/bin/env python3
"""ATREI read-only TLS certificate and protocol probe (stdlib only).

Every connection is a plain TLS handshake inside an HTTP ``CONNECT`` tunnel through the egress
gateway, so scope, port, exclusion and rate-limit rules apply to each one. No application data is
ever sent. The probe captures the server's leaf certificate, asks the system trust store whether
the chain verifies and records which TLS protocol versions the server accepts. Judging the
certificate is left to the server side.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import socket
import ssl
import sys
import time
import warnings

PROTOCOLS = ("TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3")
CONNECT_TIMEOUT = 8.0
# Overall budget, kept below the tool timeout: versions not reached in time are "untested".
DEADLINE_SECONDS = 45.0
RATE_LIMIT_PAUSE = 2.0
MAX_HEADER = 16_384
MAX_CERTIFICATE = 65_536
# TLS handshake message types.
SERVER_HELLO = 2
CERTIFICATE = 11
SERVER_HELLO_DONE = 14


class TunnelError(Exception):
    """The gateway refused or could not open the ``CONNECT`` tunnel."""

    def __init__(self, message: str, *, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


def _authority(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _server_name(host: str) -> str | None:
    """SNI is only defined for hostnames, never for IP literals."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    return None


def _open_tunnel(proxy: tuple[str, int], host: str, port: int, timeout: float) -> socket.socket:
    authority = _authority(host, port)
    sock = None
    try:
        sock = socket.create_connection(proxy, timeout=timeout)
        sock.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
        head = b""
        # One byte at a time so that nothing belonging to the tunnel is consumed here.
        while not head.endswith(b"\r\n\r\n"):
            byte = sock.recv(1)
            if not byte or len(head) >= MAX_HEADER:
                raise TunnelError("the gateway closed the connection without a response")
            head += byte
        status_line = head.split(b"\r\n", 1)[0].split()
        status = int(status_line[1]) if len(status_line) > 1 and status_line[1].isdigit() else 0
        if status != 200:
            body = b""
            while len(body) < 2048:
                chunk = sock.recv(2048)
                if not chunk:
                    break
                body += chunk
            detail = " ".join(body.decode("utf-8", errors="replace").split())
            raise TunnelError(f"CONNECT {authority} returned {status}: {detail}", status=status)
    except BaseException as exc:
        if sock is not None:
            sock.close()
        # A failure to reach or talk to the gateway says nothing about the server.
        if isinstance(exc, OSError):
            raise TunnelError(f"CONNECT {authority} failed: {exc}") from exc
        raise
    return sock


def _context(*, verify: bool, version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Hostname matching is judged from the captured certificate, not by the handshake.
    context.check_hostname = False
    if verify:
        context.load_default_certs()
    else:
        context.verify_mode = ssl.CERT_NONE
    # Security level 0 lets the probe talk to servers with legacy protocols or weak keys, which
    # is what it has to report. Nothing but the handshake crosses these connections.
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    context.options |= ssl.OP_LEGACY_SERVER_CONNECT
    context.minimum_version = version or ssl.TLSVersion.TLSv1
    if version is not None:
        context.maximum_version = version
    return context


class Probe:
    def __init__(self, proxy: tuple[str, int], host: str, port: int) -> None:
        self.proxy = proxy
        self.host = host
        self.port = port
        self.deadline = time.monotonic() + DEADLINE_SECONDS

    def tunnel(self) -> socket.socket:
        while True:
            remaining = self.deadline - time.monotonic()
            if remaining <= 1.0:
                raise TunnelError("probe deadline reached")
            timeout = min(CONNECT_TIMEOUT, remaining)
            try:
                return _open_tunnel(self.proxy, self.host, self.port, timeout)
            except TunnelError as exc:
                if exc.status != 429:
                    raise
            time.sleep(RATE_LIMIT_PAUSE)

    def handshake(self, context: ssl.SSLContext, received: dict[int, bytes]) -> ssl.SSLSocket:
        """Handshake, keeping the server's handshake messages in ``received`` even on failure.

        A TLS 1.0-1.2 server that demands a client certificate aborts only after it has agreed
        the version and presented its own certificate.
        """

        def observe(_conn, direction, _version, content_type, message_type, data) -> None:
            if direction == "read" and content_type == 22:  # handshake record
                received[message_type] = bytes(data)

        # The only standard-library view of a handshake that does not complete.
        context._msg_callback = observe
        tunnel = self.tunnel()
        try:
            return context.wrap_socket(tunnel, server_hostname=_server_name(self.host))
        except BaseException:
            tunnel.close()
            raise

    def certificate(self) -> dict[str, object]:
        received: dict[int, bytes] = {}
        cipher = version = None
        try:
            with self.handshake(_context(verify=False), received) as tls:
                der = tls.getpeercert(binary_form=True)
                cipher = tls.cipher()
                version = tls.version()
        except OSError:
            message = received.get(CERTIFICATE)
            # TLS 1.3 has no ServerHelloDone and lays out its Certificate message differently.
            if message is None or SERVER_HELLO_DONE not in received:
                raise
            # Header (4), list length (3), then the leaf's length (3) and DER.
            der = message[10 : 10 + int.from_bytes(message[7:10], "big")]
        if not der or len(der) > MAX_CERTIFICATE:
            raise ssl.SSLError("the server presented no usable certificate")
        return {
            "certificate": base64.b64encode(der).decode("ascii"),
            "negotiated": {"version": version, "cipher": cipher[0] if cipher else None},
        }

    def verification(self) -> dict[str, object]:
        received: dict[int, bytes] = {}
        try:
            with self.handshake(_context(verify=True), received):
                pass
        except ssl.SSLCertVerificationError as exc:
            return {"trusted": False, "code": exc.verify_code, "message": exc.verify_message}
        except (OSError, TunnelError) as exc:
            # The library reads past the server's certificate only once the chain has verified.
            if SERVER_HELLO_DONE not in received:
                return {"trusted": None, "code": None, "message": str(exc)[:200]}
        return {"trusted": True, "code": 0, "message": "ok"}

    def protocol(self, name: str) -> str:
        received: dict[int, bytes] = {}
        try:
            version = ssl.TLSVersion[name]
            with self.handshake(_context(verify=False, version=version), received):
                return "accepted"
        except (TunnelError, ValueError):
            return "untested"
        except OSError as exc:
            # Below TLS 1.3 the ServerHello names the agreed version after its 4-byte header.
            if int.from_bytes(received.get(SERVER_HELLO, b"")[4:6], "big") == version:
                return "accepted"
            if isinstance(exc, ssl.SSLError):
                # The local library being unable to offer a version says nothing about the server.
                return "untested" if exc.reason == "NO_PROTOCOLS_AVAILABLE" else "rejected"
            return "rejected" if isinstance(exc, ConnectionError) else "untested"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tlscheck")
    parser.add_argument("--proxy", required=True, help="gateway CONNECT proxy as host:port")
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", required=True, type=int)
    args = parser.parse_args(argv)
    proxy_host, _, proxy_port = args.proxy.rpartition(":")
    probe = Probe((proxy_host.strip("[]"), int(proxy_port)), args.host, args.port)

    # Offering TLS 1.0/1.1 is deprecated on purpose here.
    warnings.simplefilter("ignore", DeprecationWarning)
    try:
        result = probe.certificate()
    except TunnelError as exc:
        print(f"tlscheck: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(
            f"tlscheck: TLS handshake with {_authority(args.host, args.port)} failed: {exc}",
            file=sys.stderr,
        )
        return 1
    report = {
        "host": args.host,
        "port": args.port,
        "negotiated": result["negotiated"],
        "verification": probe.verification(),
        "protocols": {name.replace("_", "."): probe.protocol(name) for name in PROTOCOLS},
        # Last: the agent's reporter reads only the head of a step's output.
        "certificate": result["certificate"],
    }
    print(json.dumps(report, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
