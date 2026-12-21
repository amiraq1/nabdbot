"""Strict stdlib tests for the isolated CONNECT proxy's policy boundary."""

from __future__ import annotations

import socket
import threading
import time
import unittest
from contextlib import contextmanager
from typing import Iterator

from app.egress.proxy_server import (
    BACKEND_POLICY,
    EgressProxyHandler,
    WORKER_POLICY,
    create_proxy_server,
)


@contextmanager
def _running_proxy(service_policy, *, resolver, connector) -> Iterator[tuple[str, int]]:
    server = create_proxy_server(
        "127.0.0.1",
        0,
        service_policy,
        resolver=resolver,
        connector=connector,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield host, port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _connect_status(address: tuple[str, int], authority: str) -> tuple[int, bytes]:
    with socket.create_connection(address, timeout=2) as connection:
        connection.settimeout(2)
        connection.sendall(
            f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii")
        )
        response = bytearray()
        while b"\r\n\r\n" not in response and len(response) < 16 * 1024:
            chunk = connection.recv(1)
            if not chunk:
                break
            response.extend(chunk)
        first_line = bytes(response).split(b"\r\n", 1)[0].split()
        if len(first_line) < 2 or not first_line[1].isdigit():
            raise AssertionError(f"invalid proxy reply: {bytes(response)!r}")
        return int(first_line[1]), bytes(response)


class TestEgressProxyServer(unittest.TestCase):
    def setUp(self) -> None:
        self.connected_ips: list[str] = []
        self.remote_sockets: list[socket.socket] = []

    def tearDown(self) -> None:
        for remote in self.remote_sockets:
            remote.close()

    def _connector(self, ip: str, _port: int, _timeout: float) -> socket.socket:
        self.connected_ips.append(ip)
        upstream, remote = socket.socketpair()
        self.remote_sockets.append(remote)
        return upstream

    @staticmethod
    def _public_resolver(_host: str, port: int) -> list[tuple]:
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port))]

    def test_backend_allows_only_its_approved_host_set(self) -> None:
        calls: list[str] = []

        def resolver(host: str, port: int) -> list[tuple]:
            calls.append(host)
            return self._public_resolver(host, port)

        with _running_proxy(BACKEND_POLICY, resolver=resolver, connector=self._connector) as address:
            google_allowed, _ = _connect_status(address, "accounts.google.com:443")
            cloudflare_allowed, _ = _connect_status(address, "api.cloudflare.com:443")
            denied, _ = _connect_status(address, "example.com:443")
            wrong_port, _ = _connect_status(address, "api.cloudflare.com:80")

        self.assertEqual(google_allowed, 200)
        self.assertEqual(cloudflare_allowed, 200)
        self.assertEqual(denied, 403)
        self.assertEqual(wrong_port, 403)
        self.assertEqual(calls, ["accounts.google.com", "api.cloudflare.com"])
        self.assertEqual(self.connected_ips, ["93.184.216.34", "93.184.216.34"])

    def test_backend_cloudflare_allowlist_is_not_the_worker_policy(self) -> None:
        self.assertIn("api.cloudflare.com", BACKEND_POLICY.allowed_hosts or set())
        self.assertIsNone(WORKER_POLICY.allowed_hosts)

    def test_worker_policy_allows_public_https_but_rejects_non_443(self) -> None:
        with _running_proxy(WORKER_POLICY, resolver=self._public_resolver, connector=self._connector) as address:
            allowed, _ = _connect_status(address, "example.com:443")
            denied, _ = _connect_status(address, "example.com:80")

        self.assertEqual(allowed, 200)
        self.assertEqual(denied, 403)
        self.assertEqual(self.connected_ips, ["93.184.216.34"])

    def test_mixed_public_and_private_dns_answers_are_denied_before_connect(self) -> None:
        def mixed_resolver(_host: str, port: int) -> list[tuple]:
            return [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.7", port)),
            ]

        with _running_proxy(WORKER_POLICY, resolver=mixed_resolver, connector=self._connector) as address:
            status, _ = _connect_status(address, "example.com:443")

        self.assertEqual(status, 403)
        self.assertEqual(self.connected_ips, [])

    def test_rebinding_answer_is_resolved_once_and_numeric_ip_is_pinned(self) -> None:
        calls = 0

        def rebinding_resolver(_host: str, port: int) -> list[tuple]:
            nonlocal calls
            calls += 1
            ip = "93.184.216.34" if calls == 1 else "127.0.0.1"
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))]

        with _running_proxy(WORKER_POLICY, resolver=rebinding_resolver, connector=self._connector) as address:
            status, _ = _connect_status(address, "rebind.example:443")

        self.assertEqual(status, 200)
        self.assertEqual(calls, 1)
        self.assertEqual(self.connected_ips, ["93.184.216.34"])

    def test_private_dns_result_and_non_connect_methods_never_reach_upstream(self) -> None:
        def private_resolver(_host: str, port: int) -> list[tuple]:
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))]

        with _running_proxy(WORKER_POLICY, resolver=private_resolver, connector=self._connector) as address:
            private_status, _ = _connect_status(address, "private.example:443")
            with socket.create_connection(address, timeout=2) as connection:
                connection.settimeout(2)
                connection.sendall(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
                method_response = connection.recv(1024)

        self.assertEqual(private_status, 403)
        self.assertIn(b"405 Method Not Allowed", method_response)
        self.assertEqual(self.connected_ips, [])

    def test_relay_enforces_an_absolute_tunnel_duration(self) -> None:
        client, peer = socket.socketpair()
        upstream, upstream_peer = socket.socketpair()
        started = time.monotonic()
        try:
            EgressProxyHandler._relay(client, upstream, max_duration_seconds=0.02)
        finally:
            client.close()
            peer.close()
            upstream.close()
            upstream_peer.close()
        self.assertLess(time.monotonic() - started, 0.5)

    def test_relay_write_to_nonreading_peer_is_bounded_by_tunnel_deadline(self) -> None:
        client, writer = socket.socketpair()
        upstream, nonreader = socket.socketpair()
        upstream.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024)
        writer.sendall(b"x" * (64 * 1024))
        started = time.monotonic()
        try:
            EgressProxyHandler._relay(client, upstream, max_duration_seconds=0.1)
        finally:
            client.close()
            writer.close()
            upstream.close()
            nonreader.close()
        elapsed = time.monotonic() - started
        self.assertGreater(elapsed, 0.06)
        self.assertLess(elapsed, 1.0)


if __name__ == "__main__":
    unittest.main()
