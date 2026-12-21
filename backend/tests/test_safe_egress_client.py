from __future__ import annotations

from datetime import datetime, timedelta, timezone
import gzip
import ipaddress
import os
import socket
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.egress.client import SafeEgressClient, SafeEgressError, _PinnedHTTPConnection
from app.egress.policy import (
    BlockedAddressError,
    DNSResolutionResult,
    EgressPolicy,
    RedirectValidationError,
    ResponseValidationError,
    validate_url,
)
from app.egress.proxy_server import WORKER_POLICY, create_proxy_server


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


def _respond(
    handler: BaseHTTPRequestHandler,
    body: bytes,
    *,
    content_type: str = "text/plain",
    status: int = 200,
    encoding: str | None = None,
    chunked: bool = False,
) -> None:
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
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.certificate, self.server_tls_context, self.client_tls_context = self._make_tls_contexts()
        self.server = _LocalServer(("127.0.0.1", 0), _Handler)
        self.server.routes = {}
        self.server.socket = self.server_tls_context.wrap_socket(self.server.socket, server_side=True)
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        self.connect_attempts: list[tuple[str, int]] = []
        self.resolver_calls: list[str] = []
        self.proxy_server = create_proxy_server(
            "127.0.0.1", 0, WORKER_POLICY, resolver=self._resolve_target, connector=self._connect_target
        )
        self.proxy_thread = threading.Thread(target=self.proxy_server.serve_forever, daemon=True)
        self.proxy_thread.start()
        self.proxy_url = f"http://127.0.0.1:{self.proxy_server.server_address[1]}"

    def tearDown(self) -> None:
        self.proxy_server.shutdown()
        self.proxy_server.server_close()
        self.proxy_thread.join(timeout=2)
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=2)
        self.temporary_directory.cleanup()

    def _make_tls_contexts(self) -> tuple[x509.Certificate, ssl.SSLContext, ssl.SSLContext]:
        now = datetime.now(timezone.utc)
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "public.example")])
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=10))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("public.example")]), critical=False
            )
            .sign(private_key, hashes.SHA256())
        )
        certificate_path = os.path.join(self.temporary_directory.name, "server.crt")
        private_key_path = os.path.join(self.temporary_directory.name, "server.key")
        with open(certificate_path, "wb") as certificate_file:
            certificate_file.write(certificate.public_bytes(serialization.Encoding.PEM))
        with open(private_key_path, "wb") as key_file:
            key_file.write(
                private_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                )
            )
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(certificate_path, private_key_path)
        client_context = ssl.create_default_context(
            cadata=certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
        )
        return certificate, server_context, client_context

    def _resolve_target(self, host: str, _port: int) -> list[str]:
        self.resolver_calls.append(host)
        if host == "private.example":
            return ["10.0.0.9"]
        if host == "metadata.example":
            return ["169.254.169.254"]
        return ["93.184.216.34"]

    def _connect_target(self, ip: str, port: int, timeout: float) -> socket.socket:
        self.connect_attempts.append((ip, port))
        return socket.create_connection(("127.0.0.1", self.server.server_port), timeout=timeout)

    def _policy(self, *, max_redirects: int = 3) -> EgressPolicy:
        return EgressPolicy(
            request_timeout_seconds=3,
            max_redirects=max_redirects,
            max_response_bytes=65536,
            max_decompression_ratio=10,
            allowed_ports=frozenset({443}),
            allowed_schemes=frozenset({"https"}),
        )

    def _client(self, *, max_redirects: int = 3, read_timeout: float = 1.0) -> SafeEgressClient:
        return SafeEgressClient(
            policy=self._policy(max_redirects=max_redirects),
            proxy_url=self.proxy_url,
            ssl_context=self.client_tls_context,
            read_timeout_seconds=read_timeout,
        )

    def test_requires_explicit_proxy_and_does_not_accept_direct_connector(self) -> None:
        with self.assertRaisesRegex(ValueError, "egress_proxy_url is required"):
            SafeEgressClient()
        with self.assertRaises(TypeError):
            SafeEgressClient(proxy_url=self.proxy_url, connector=self._connect_target)  # type: ignore[call-arg]

    def test_rejects_private_and_metadata_addresses_before_upstream_connect(self) -> None:
        client = self._client()
        with client:
            for url in (
                "https://private.example/",
                "https://metadata.example/",
                "https://169.254.169.254/",
            ):
                with self.subTest(url=url):
                    with self.assertRaises((BlockedAddressError, SafeEgressError)):
                        client.fetch(url)
        self.assertEqual(self.connect_attempts, [])
        self.assertIn("private.example", self.resolver_calls)
        self.assertIn("metadata.example", self.resolver_calls)

    def test_redirect_to_private_ip_is_rejected_before_second_upstream_connect(self) -> None:
        def redirect(handler: BaseHTTPRequestHandler) -> None:
            handler.send_response(302)
            handler.send_header("Location", "https://private.example/secret")
            handler.send_header("Content-Length", "0")
            handler.end_headers()

        self.server.routes["/"] = redirect
        client = self._client()
        with client:
            with self.assertRaises(SafeEgressError) as raised:
                client.fetch("https://public.example/")
        self.assertEqual(raised.exception.code, "EGRESS_PROXY_DENIED")
        self.assertEqual(self.connect_attempts, [("93.184.216.34", 443)])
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
                client.fetch("https://public.example/loop")
        self.assertEqual(raised.exception.code, "SSRF_REDIRECT_LIMIT_EXCEEDED")
        self.assertEqual(len(self.connect_attempts), 3)

    def test_oversized_content_length_is_rejected_before_body_read(self) -> None:
        body = b"x" * 70000
        self.server.routes["/large"] = lambda handler: _respond(handler, body)
        client = self._client()
        with client:
            with self.assertRaises(ResponseValidationError) as raised:
                client.fetch("https://public.example/large")
        self.assertEqual(raised.exception.code, "EGRESS_CONTENT_LENGTH_EXCEEDED")

    def test_chunked_oversize_and_gzip_bomb_are_cut_off(self) -> None:
        body = b"x" * 70000
        self.server.routes["/chunked"] = lambda handler: _respond(handler, body, chunked=True)
        client = self._client()
        with client:
            with self.assertRaises(ResponseValidationError):
                client.fetch("https://public.example/chunked")

        self.server.routes["/compressed"] = lambda handler: _respond(
            handler, gzip.compress(b"z" * 120000), encoding="gzip"
        )
        client = self._client()
        with client:
            with self.assertRaises(ResponseValidationError):
                client.fetch("https://public.example/compressed")

    def test_read_timeout_cuts_off_slow_response(self) -> None:
        def slow(handler: BaseHTTPRequestHandler) -> None:
            time.sleep(0.4)
            _respond(handler, b"late")

        self.server.routes["/slow"] = slow
        client = self._client(read_timeout=0.1)
        started = time.monotonic()
        with client:
            with self.assertRaises(ResponseValidationError) as raised:
                client.fetch("https://public.example/slow")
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
            response = client.fetch("https://public.example/start")
        self.assertEqual(response.body, b"safe")
        self.assertEqual(response.redirects, 1)
        self.assertEqual(response.url, "https://public.example/done")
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
            response = client.fetch("https://public.example/head", method="HEAD")
            with self.assertRaises(ValueError):
                client.fetch("https://public.example/head", method="POST")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.body, b"")
        self.assertEqual(len(self.connect_attempts), 1)


if __name__ == "__main__":
    unittest.main()
