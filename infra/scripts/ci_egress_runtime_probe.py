"""Runtime egress assertions executed inside backend and worker containers."""

from __future__ import annotations

import os
import socket
import ssl
import sys
from urllib.parse import urlsplit

try:
    from backend.app.egress import EgressPolicyError, SafeEgressClient, SafeEgressError
except ModuleNotFoundError:
    from app.egress import EgressPolicyError, SafeEgressClient, SafeEgressError


def _read_connect_reply(connection: socket.socket) -> tuple[int, bytes]:
    response = bytearray()
    while b"\r\n\r\n" not in response and len(response) < 16 * 1024:
        chunk = connection.recv(1)
        if not chunk:
            break
        response.extend(chunk)
    if not response:
        raise AssertionError("egress proxy returned no CONNECT response")
    first_line = bytes(response).split(b"\r\n", 1)[0].split()
    if len(first_line) < 2 or not first_line[1].isdigit():
        raise AssertionError("egress proxy returned an invalid CONNECT status line")
    return int(first_line[1]), bytes(response)


def _connect_status(proxy_url: str, authority: str) -> int:
    parsed = urlsplit(proxy_url)
    assert parsed.hostname and parsed.port
    with socket.create_connection((parsed.hostname, parsed.port), timeout=3) as connection:
        connection.settimeout(3)
        connection.sendall(
            f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii")
        )
        status, _response = _read_connect_reply(connection)
        return status


def _assert_no_direct_route() -> None:
    try:
        with socket.create_connection(("1.1.1.1", 443), timeout=1.0):
            raise AssertionError("direct public TCP egress unexpectedly succeeded")
    except (OSError, TimeoutError):
        print("OBSERVED direct_tcp=blocked")


def _assert_direct_probe_control(proxy_url: str, allowed_url: str) -> None:
    parsed = urlsplit(allowed_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise AssertionError("positive egress control requires an HTTPS hostname")
    authority = f"{parsed.hostname}:{parsed.port or 443}"
    status = _connect_status(proxy_url, authority)
    if status != 200:
        raise AssertionError(f"positive egress control CONNECT returned status {status}")
    print(f"OBSERVED direct_egress_probe_control=tool_active proxy_CONNECT_status={status}")


def _assert_embedded_dns() -> None:
    try:
        answers = socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)
    except OSError as error:
        print(f"OBSERVED internal_external_dns=not_resolved error={type(error).__name__}")
        return
    if not answers:
        print("OBSERVED internal_external_dns=not_resolved answers=0")
        return
    print(
        "OBSERVED OPEN_RISK docker_embedded_dns_external_resolution=resolved "
        f"potential_dns_exfiltration_channel=true answers={len(answers)}"
    )


def _assert_wrong_listener_unreachable(host: str, port: int) -> None:
    try:
        status = _connect_status(f"http://{host}:{port}", "example.com:443")
    except OSError:
        print("OBSERVED cross_service_listener=unreachable")
        return
    if status == 200:
        raise AssertionError("cross-service egress listener was reachable")
    print(f"OBSERVED cross_service_listener=denied status={status}")


def _assert_tls_connect(proxy_url: str) -> None:
    parsed = urlsplit(proxy_url)
    assert parsed.hostname and parsed.port
    context = ssl.create_default_context()
    with socket.create_connection((parsed.hostname, parsed.port), timeout=3) as tunnel:
        tunnel.settimeout(3)
        authority = "accounts.google.com:443"
        tunnel.sendall(
            f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii")
        )
        status, _response = _read_connect_reply(tunnel)
        if status != 200:
            raise AssertionError("backend OIDC CONNECT was not allowed")
        with context.wrap_socket(tunnel, server_hostname="accounts.google.com") as tls:
            if not tls.getpeercert():
                raise AssertionError("upstream TLS certificate was not presented")
    print("OBSERVED backend_tls_sni_certificate=verified")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: ci_egress_runtime_probe.py ALLOWED_HTTPS_URL FORBIDDEN_TARGET")
    allowed_url, forbidden_target = sys.argv[1:]
    service = os.environ.get("NABDBOT_EGRESS_SERVICE", "")
    if service == "backend":
        proxy_url = os.environ["NABDBOT_EGRESS_PROXY_URL"]
        wrong_host, wrong_port = "egress-proxy-worker", 3129
        forbidden_url = f"https://{forbidden_target}/"
    elif service == "worker":
        proxy_url = os.environ["NABDBOT_WORKER_EGRESS_PROXY_URL"]
        wrong_host, wrong_port = "egress-proxy-backend", 3128
        forbidden_url = f"https://{forbidden_target}/"
    else:
        raise SystemExit("NABDBOT_EGRESS_SERVICE must be backend or worker")

    _assert_direct_probe_control(proxy_url, allowed_url)
    _assert_no_direct_route()
    _assert_embedded_dns()
    _assert_wrong_listener_unreachable(wrong_host, wrong_port)

    with SafeEgressClient(proxy_url=proxy_url) as client:
        response = client.fetch(allowed_url, method="HEAD")
        if response.status_code < 200 or response.status_code >= 400:
            raise AssertionError(f"allowed proxied HTTPS returned HTTP {response.status_code}")
        print(f"OBSERVED allowed_proxy_https=success method=HEAD status={response.status_code}")

        try:
            client.fetch(forbidden_url)
        except (EgressPolicyError, SafeEgressError) as error:
            if isinstance(error, SafeEgressError) and error.code != "EGRESS_PROXY_DENIED":
                raise AssertionError(f"forbidden destination failed with {error.code}") from error
            print("OBSERVED forbidden_destination=denied")
        else:
            raise AssertionError("forbidden destination unexpectedly succeeded")

    if _connect_status(proxy_url, "example.com:80") == 200:
        raise AssertionError("CONNECT to port 80 unexpectedly succeeded")
    print("OBSERVED connect_port_80=denied")

    if service == "backend":
        _assert_tls_connect(proxy_url)


if __name__ == "__main__":
    main()
