"""Deterministic local lab target for ATREI Docker end-to-end tests (stdlib only)."""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


class LabServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], log_path: str) -> None:
        super().__init__(address, LabHandler)
        self.log_path = log_path
        self.log_lock = threading.Lock()

    def record(self, entry: dict[str, Any]) -> None:
        with self.log_lock, Path(self.log_path).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, separators=(",", ":")) + "\n")


class LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ATREILab/1.0"
    sys_version = ""
    server: LabServer

    def log_message(self, format: str, *args: Any) -> None:
        return None

    def _record(self) -> None:
        self.server.record(
            {
                "method": self.command,
                "path": self.path,
                "host": self.headers.get("Host", ""),
                "ts": round(time.time(), 3),
            }
        )

    def _respond(
        self, status: int, body: str | bytes, headers: dict[str, str] | None = None
    ) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        self.close_connection = True

    def _paths(self) -> list[str]:
        if self.path == "/slow":
            return ["/slow"]
        if self.path.startswith("/redirect-out"):
            return ["/redirect-out"]
        if self.path.startswith("/redirect-metadata"):
            return ["/redirect-metadata"]
        if self.path.startswith("/redirect-loopback"):
            return ["/redirect-loopback"]
        base = self.path.split("?", 1)[0]
        return [base]

    def do_GET(self) -> None:
        self._record()
        path = self._paths()[0]
        port = self.server.server_port
        if path == "/":
            self._respond(
                200,
                "<html><head><title>ATREI Lab Home</title></head><body>"
                "<h1>Lab</h1><a href='/about'>About</a>"
                "<a href='/redirect-out'>out</a>"
                "<a href='/redirect-metadata'>meta</a>"
                "<a href='/redirect-loopback'>loop</a></body></html>",
            )
        elif path == "/about":
            self._respond(
                200,
                "<html><head><title>About the Lab</title></head>"
                "<body><p>About this lab</p><a href='/'>Home</a></body></html>",
            )
        elif path == "/secret":
            self._respond(200, "TOP-SECRET-LAB-DATA")
        elif path == "/.env":
            # Non-sensitive lab fixture for the bundled nuclei template (content is fake).
            self._respond(
                200,
                "APP_NAME=atrei-lab\nDB_PASSWORD=lab-not-a-real-secret\n",
                {"Content-Type": "text/plain; charset=utf-8"},
            )
        elif path == "/redirect-out":
            self._respond(302, "", {"Location": f"http://out-of-scope.example:{port}/secret"})
        elif path == "/redirect-metadata":
            self._respond(302, "", {"Location": "http://metadata.lab.test/latest/meta-data/"})
        elif path == "/redirect-loopback":
            self._respond(302, "", {"Location": f"http://127.0.0.1:{port}/secret"})
        elif path == "/slow":
            time.sleep(4.0)
            self._respond(200, "slow done")
        else:
            self._respond(404, "not found")

    def do_HEAD(self) -> None:
        self._record()
        self._respond(200, "")


class TlsLabServer(LabServer):
    """Deliberately outdated TLS listener: legacy protocols and whatever certificate is given."""

    def __init__(self, address: tuple[str, int], log_path: str, cert: str, key: str) -> None:
        super().__init__(address, log_path)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.load_cert_chain(cert, key)
        self.context = context

    def get_request(self) -> tuple[socket.socket, Any]:
        connection, address = super().get_request()
        # The handshake happens on first read, in the request's own thread.
        return (
            self.context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False),
            address,
        )

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Probes hang up right after the handshake; that is not an error worth a traceback.
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description="ATREI e2e lab server")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--log", default="/var/log/lab/requests.jsonl")
    parser.add_argument("--tls-port", type=int)
    parser.add_argument("--tls-cert")
    parser.add_argument("--tls-key")
    args = parser.parse_args()
    if args.tls_port:
        tls_server = TlsLabServer(("0.0.0.0", args.tls_port), args.log, args.tls_cert, args.tls_key)
        threading.Thread(target=tls_server.serve_forever, daemon=True).start()
    server = LabServer(("0.0.0.0", args.port), args.log)
    print(f"lab listening on {args.port} logging to {args.log}", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
