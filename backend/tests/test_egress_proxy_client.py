"""Strict stdlib tests for client-side proxy-only request routing."""

from __future__ import annotations

import unittest

from app.egress.client import SafeEgressClient, SafeEgressError
from app.egress.policy import BlockedAddressError, EgressPolicy


class _RedirectResponse:
    status = 302

    def getheaders(self) -> list[tuple[str, str]]:
        return [("Location", "https://127.0.0.1/private")]


class _ClosedConnection:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class TestEgressProxyClient(unittest.TestCase):
    def test_direct_networking_is_disabled_without_an_explicit_connector(self) -> None:
        with self.assertRaisesRegex(ValueError, "egress_proxy_url is required"):
            SafeEgressClient()

    def test_proxy_outage_fails_closed_without_direct_fallback(self) -> None:
        client = SafeEgressClient(proxy_url="http://127.0.0.1:1")
        try:
            with self.assertRaises(SafeEgressError) as raised:
                client.fetch("https://example.com/")
            self.assertEqual(raised.exception.code, "EGRESS_CONNECTION_FAILED")
        finally:
            client.close()

    def test_proxy_mode_redirect_to_private_address_is_rejected_before_second_connect(self) -> None:
        client = SafeEgressClient(
            proxy_url="http://127.0.0.1:1",
            policy=EgressPolicy(
                request_timeout_seconds=3,
                max_redirects=3,
                max_response_bytes=65536,
                max_decompression_ratio=10,
                allowed_ports=frozenset({443}),
            ),
        )
        opened: list[tuple[object, _ClosedConnection]] = []

        def fake_open_response(target, _deadline, _method):
            connection = _ClosedConnection()
            opened.append((target, connection))
            return _RedirectResponse(), connection

        client._open_response = fake_open_response  # type: ignore[method-assign]
        try:
            with self.assertRaises(BlockedAddressError):
                client.fetch("https://public.example/start")
        finally:
            client.close()

        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0][1].closed)


if __name__ == "__main__":
    unittest.main()
