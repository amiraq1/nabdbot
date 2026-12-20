from __future__ import annotations

import gzip
import ipaddress
import socket
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
import unittest
from unittest.mock import Mock

from app.egress.client import SafeEgressClient, _PinnedHTTPConnection
from app.egress.policy import (
    BlockedAddressError,
    DNSResolutionResult,
    EgressPolicy,
    RedirectValidationError,
    ResponseValidationError,
    validate_url,
)


class _LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    routes: dict[str, object]


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        callback = self.server.routes[self.path]  # type: ignore[attr-defined,index]
        callback(self)  # type: ignore[operator]

    def do_HEAD(self) -> None:
        callback = self.server.routes[self.path]  # type: ignore[attr-defined,index]
        callback(self)  # type: ignore[operator]

    def log_message(self, *_: object) -> None:
        pass


def _respond(handler: BaseHTTPRequestHandler, body: bytes, *, content_type: str = "text/plain",
             status: int = 200, encoding: str | None = None, chunked: bool = False) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    if encoding:
        handler.send_header("Content-Encoding", encoding)
    if chunked:
        handler.send_header("Transfer-Encoding", "chunked")
        handler.end_headers()
        for offset in range(0, len(body), 8192):
            chunk = body[offset : offset + 8192]
            handler.wfile.write(f"{len(chunk):X}\r\n".encode("ascii") + chunk + b"\r\n")
        handler.wfile.write(b"0\r\n\r\n")
    else:
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)


class TestSafeEgressClient(unittest.TestCase):
    def setUp(self) -> None:
        self.server = _LocalServer(("127.0.0.1", 0), _Handler)
        self.server.routes = {}
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.connect_attempts: list[tuple[str, int]] = []
        self.resolver_calls: list[str] = []

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _policy(self, *, max_redirects: int = 3) -> EgressPolicy:
        return EgressPolicy(
            request_timeout_seconds=3,
            max_redirects=max_redirects,
            max_response_bytes=65536,
            max_decompression_ratio=10,
            allowed_ports=frozenset({80, 443}),
        )

    def _client(self, *, max_redirects: int = 3, read_timeout: float = 1.0,
                resolver=None) -> SafeEgressClient:
        def resolve(host: str, port: int):
            self.resolver_calls.append(host)
            if resolver is not None:
                return resolver(host, port)
            return ["93.184.216.34"]

        def connect(ip: str, port: int, timeout: float) -> socket.socket:
            self.connect_attempts.append((ip, port))
            return socket.create_connection(("127.0.0.1", self.server.server_port), timeout)

        return SafeEgressClient(
            policy=self._policy(max_redirects=max_redirects),
            resolver=resolve,
            connector=connect,
            read_timeout_seconds=read_timeout,
        )

    def test_rejects_private_and_metadata_addresses_before_connect(self) -> None:
        client = self._client(
            resolver=lambda host, _port: (
                ["10.20.30.40"] if host == "private.example" else ["169.254.169.254"]
            )
        )
        with client:
            with self.assertRaises(BlockedAddressError):
                client.fetch("http://private.example/")
            with self.assertRaises(BlockedAddressError):
                client.fetch("http://metadata.example/")
            with self.assertRaises(BlockedAddressError):
                client.fetch("http://169.254.169.254/")
        self.assertEqual(self.connect_attempts, [])

    def test_redirect_to_private_ip_is_rejected_before_second_connection(self) -> None:
        def redirect(handler: BaseHTTPRequestHandler) -> None:
            handler.send_response(302)
            handler.send_header("Location", "http://private.example/secret")
            handler.send_header("Content-Length", "0")
            handler.end_headers()

        self.server.routes["/"] = redirect
        client = self._client(
            resolver=lambda host, _port: [
                "10.0.0.9" if host == "private.example" else "93.184.216.34"
            ]
        )
        with client:
            with self.assertRaises(BlockedAddressError):
                client.fetch("http://public.example/")
        self.assertEqual(len(self.connect_attempts), 1)
        self.assertIn("private.example", self.resolver_calls)

    def test_redirect_chain_stops_at_configured_cap(self) -> None:
        def redirect(handler: BaseHTTPRequestHandler) -> None:
            handler.send_response(302)
            handler.send_header("Location", "/loop")
            handler.send_header("Content-Length", "0")
            handler.end_headers()

        self.server.routes["/loop"] = redirect
        client = self._client(max_redirects=2)
        with client:
            with self.assertRaises(RedirectValidationError) as raised:
                client.fetch("http://public.example/loop")
        self.assertEqual(raised.exception.code, "SSRF_REDIRECT_LIMIT_EXCEEDED")
        self.assertEqual(len(self.connect_attempts), 3)

    def test_oversized_content_length_is_rejected_before_body_read(self) -> None:
        body = b"x" * 70000
        self.server.routes["/large"] = lambda handler: _respond(handler, body)
        client = self._client()
        with client:
            with self.assertRaises(ResponseValidationError) as raised:
                client.fetch("http://public.example/large")
        self.assertEqual(raised.exception.code, "EGRESS_CONTENT_LENGTH_EXCEEDED")

    def test_chunked_oversize_and_gzip_bomb_are_cut_off(self) -> None:
        body = b"x" * 70000
        self.server.routes["/chunked"] = lambda handler: _respond(handler, body, chunked=True)
        client = self._client()
        with client:
            with self.assertRaises(ResponseValidationError):
                client.fetch("http://public.example/chunked")

        self.server.routes["/compressed"] = lambda handler: _respond(
            handler, gzip.compress(b"z" * 120000), encoding="gzip"
        )
        client = self._client()
        with client:
            with self.assertRaises(ResponseValidationError):
                client.fetch("http://public.example/compressed")

    def test_read_timeout_cuts_off_slow_response(self) -> None:
        def slow(handler: BaseHTTPRequestHandler) -> None:
            time.sleep(0.4)
            _respond(handler, b"late")

        self.server.routes["/slow"] = slow
        client = self._client(read_timeout=0.1)
        started = time.monotonic()
        with client:
            with self.assertRaises(ResponseValidationError) as raised:
                client.fetch("http://public.example/slow")
        self.assertEqual(raised.exception.code, "EGRESS_TIMEOUT_EXCEEDED")
        self.assertLess(time.monotonic() - started, 1.5)

    def test_socket_uses_validated_ip_and_original_tls_server_name(self) -> None:
        target = validate_url("https://public.example/")
        pinned = DNSResolutionResult(
            host="public.example",
            port=443,
            pinned_ips=(ipaddress.ip_address("93.184.216.34"),),
            sni_host="public.example",
        )

        class FakeSocket:
            def __init__(self) -> None:
                self.timeouts: list[float] = []

            def settimeout(self, value: float) -> None:
                self.timeouts.append(value)

            def close(self) -> None:
                pass

        class FakeTLSContext:
            verify_mode = ssl.CERT_REQUIRED
            check_hostname = True

            def __init__(self) -> None:
                self.wrap_socket = Mock(side_effect=lambda raw, **_kwargs: raw)

        raw = FakeSocket()
        tls = FakeTLSContext()
        used_peer: list[tuple[str, int]] = []
        connection = _PinnedHTTPConnection(
            target,
            str(pinned.pinned_ips[0]),
            pinned.sni_host,
            connector=lambda ip, port, _timeout: (used_peer.append((ip, port)) or raw),
            ssl_context=tls,  # type: ignore[arg-type]
            deadline=time.monotonic() + 2,
            connect_timeout=1,
            read_timeout=1,
            remaining=lambda deadline: deadline - time.monotonic(),
        )
        connection.connect()
        self.assertEqual(used_peer, [("93.184.216.34", 443)])
        tls.wrap_socket.assert_called_once_with(raw, server_hostname="public.example")
        self.assertEqual(tls.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(tls.check_hostname)
        connection.close()

    def test_response_body_is_returned_with_final_url_and_redirect_count(self) -> None:
        self.server.routes["/start"] = lambda handler: (
            handler.send_response(302),
            handler.send_header("Location", "/done"),
            handler.send_header("Content-Length", "0"),
            handler.end_headers(),
        )
        self.server.routes["/done"] = lambda handler: _respond(handler, b"safe")
        client = self._client()
        with client:
            response = client.fetch("http://public.example/start")
        self.assertEqual(response.body, b"safe")
        self.assertEqual(response.redirects, 1)
        self.assertEqual(response.url, "http://public.example/done")
        self.assertEqual(len(self.connect_attempts), 2)
        self.assertTrue(all(ip == "93.184.216.34" for ip, _ in self.connect_attempts))

    def test_head_returns_headers_without_reading_a_body(self) -> None:
        def head(handler: BaseHTTPRequestHandler) -> None:
            self.assertEqual(handler.command, "HEAD")
            handler.send_response(200)
            handler.send_header("Content-Type", "text/plain")
            handler.send_header("Content-Length", "12")
            handler.end_headers()

        self.server.routes["/head"] = head
        client = self._client()
        with client:
            response = client.fetch("http://public.example/head", method="HEAD")
            with self.assertRaises(ValueError):
                client.fetch("http://public.example/head", method="POST")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.body, b"")
        self.assertEqual(len(self.connect_attempts), 1)


if __name__ == "__main__":
    unittest.main()
