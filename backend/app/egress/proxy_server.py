"""Fail-closed CONNECT-only egress proxy for the isolated Compose network.

The proxy owns public DNS resolution. It validates every A/AAAA answer with the
same SEC-03 policy used by the application, then opens the socket to a validated
numeric address. CONNECT carries TLS end-to-end: this process never terminates or
intercepts destination TLS.
"""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass, replace
import os
import selectors
import socket
import socketserver
import threading
import time
from typing import Callable, Iterable

from .policy import (
    DEFAULT_POLICY,
    DNSResolutionResult,
    EgressPolicy,
    EgressPolicyError,
    resolve_and_validate,
    validate_url,
)

BACKEND_ALLOWED_HOSTS = frozenset(
    {
        "accounts.google.com",
        "api.cloudflare.com",
        "api.nomask.ai",
        "oauth2.googleapis.com",
        "www.googleapis.com",
    }
)
MAX_REQUEST_LINE_BYTES = 8192
MAX_HEADER_BYTES = 16 * 1024
MAX_HEADER_LINES = 64
CONNECT_TIMEOUT_SECONDS = 5.0
TUNNEL_IDLE_TIMEOUT_SECONDS = 60.0
TUNNEL_MAX_DURATION_SECONDS = 300.0
MAX_TUNNEL_WORKERS = 16
MAX_DNS_WORKERS = 4
DNS_RESOLUTION_TIMEOUT_SECONDS = 3.0

PROXY_POLICY = replace(
    DEFAULT_POLICY,
    allowed_schemes=frozenset({"https"}),
    allowed_ports=frozenset({443}),
)

Resolver = Callable[..., Iterable[object]]
Connector = Callable[[str, int, float], socket.socket]


@dataclass(frozen=True, slots=True)
class ServicePolicy:
    name: str
    allowed_hosts: frozenset[str] | None


BACKEND_POLICY = ServicePolicy("backend", BACKEND_ALLOWED_HOSTS)
WORKER_POLICY = ServicePolicy("worker", None)


def _reply(connection: socket.socket, status: int, reason: str) -> None:
    try:
        connection.sendall(
            f"HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".encode(
                "ascii"
            )
        )
    except OSError:
        pass


def _read_line(connection: socket.socket, limit: int) -> bytes:
    """Read one bounded CRLF line without buffering tunnel bytes past CONNECT."""
    data = bytearray()
    while len(data) < limit:
        chunk = connection.recv(1)
        if not chunk:
            raise ValueError("connection ended before line terminator")
        data.extend(chunk)
        if data.endswith(b"\r\n"):
            return bytes(data)
    raise ValueError("line exceeds limit")


def _parse_connect_authority(authority: str, policy: EgressPolicy) -> tuple[str, int]:
    if (
        not authority
        or any(char in authority for char in "/\\?#@%\r\n\t ")
        or authority.startswith(":")
    ):
        raise ValueError("invalid CONNECT authority")
    validated = validate_url(f"https://{authority}/", policy=policy)
    if validated.scheme != "https" or validated.port != 443:
        raise ValueError("CONNECT is restricted to port 443")
    return validated.host, validated.port


def _connect_numeric(ip: str, port: int, timeout: float) -> socket.socket:
    """Open a socket to a validated numeric address; never resolve a hostname here."""
    address = (ip, port, 0, 0) if ":" in ip else (ip, port)
    sock = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(address)
        return sock
    except BaseException:
        sock.close()
        raise


def _connect_validated(
    dns: DNSResolutionResult, connector: Connector, timeout: float
) -> socket.socket:
    last_error: OSError | None = None
    for address in dns.pinned_ips:
        try:
            # All DNS answers have already been validated. Retries use only this
            # frozen answer set and never trigger a second DNS lookup.
            return connector(str(address), dns.port, timeout)
        except OSError as error:
            last_error = error
    if last_error is not None:
        raise last_error
    raise OSError("validated DNS answer set was empty")


class _BoundedThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def __init__(self, *args: object, **kwargs: object) -> None:
        self._thread_slots = threading.BoundedSemaphore(MAX_TUNNEL_WORKERS)
        super().__init__(*args, **kwargs)
        self._dns_slots = threading.BoundedSemaphore(MAX_DNS_WORKERS)
        self._dns_pool = ThreadPoolExecutor(
            max_workers=MAX_DNS_WORKERS, thread_name_prefix="nabdbot-proxy-dns"
        )

    def server_close(self) -> None:
        super().server_close()
        self._dns_pool.shutdown(wait=False, cancel_futures=True)

    def resolve_bounded(
        self,
        host: str,
        port: int,
        *,
        resolver: Resolver | None,
        policy: EgressPolicy,
    ) -> DNSResolutionResult:
        if not self._dns_slots.acquire(blocking=False):
            raise TimeoutError("proxy DNS resolver capacity is exhausted")
        try:
            future: Future[DNSResolutionResult] = self._dns_pool.submit(
                resolve_and_validate,
                host,
                port,
                resolver=resolver,
                policy=policy,
            )
        except BaseException:
            self._dns_slots.release()
            raise
        future.add_done_callback(lambda _completed: self._dns_slots.release())
        try:
            return future.result(timeout=DNS_RESOLUTION_TIMEOUT_SECONDS)
        except FutureTimeoutError as exc:
            future.cancel()
            raise TimeoutError("proxy DNS resolution exceeded its deadline") from exc

    def process_request(self, request: socket.socket, client_address: object) -> None:
        if not self._thread_slots.acquire(blocking=False):
            _reply(request, 503, "Service Unavailable")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._thread_slots.release()
            raise

    def process_request_thread(self, request: socket.socket, client_address: object) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._thread_slots.release()

    def handle_error(self, request: socket.socket, client_address: object) -> None:
        # Deliberately suppress request/address/header exceptions: CONNECT metadata
        # and credentials must never be emitted to stdout/stderr or container logs.
        return


class EgressProxyHandler(socketserver.BaseRequestHandler):
    """Handle a single CONNECT, then relay opaque TLS bytes without inspection."""

    def handle(self) -> None:
        client: socket.socket = self.request
        client.settimeout(CONNECT_TIMEOUT_SECONDS)
        try:
            first_line = _read_line(client, MAX_REQUEST_LINE_BYTES)
            fields = first_line[:-2].split(b" ")
            if len(fields) != 3 or fields[2] not in (b"HTTP/1.0", b"HTTP/1.1"):
                _reply(client, 400, "Bad Request")
                return
            method, raw_authority, _version = fields
            if method != b"CONNECT":
                _reply(client, 405, "Method Not Allowed")
                return
            try:
                authority = raw_authority.decode("ascii")
            except UnicodeDecodeError:
                _reply(client, 400, "Bad Request")
                return

            header_bytes = 0
            header_lines = 0
            host_header: str | None = None
            credential_header_seen = False
            while True:
                line = _read_line(client, MAX_HEADER_BYTES)
                header_bytes += len(line)
                header_lines += 1
                if header_bytes > MAX_HEADER_BYTES or header_lines > MAX_HEADER_LINES:
                    _reply(client, 431, "Request Header Fields Too Large")
                    return
                if line == b"\r\n":
                    break
                if b":" not in line:
                    _reply(client, 400, "Bad Request")
                    return
                name, value = line[:-2].split(b":", 1)
                if not name or any(byte <= 0x20 or byte >= 0x7f for byte in name):
                    _reply(client, 400, "Bad Request")
                    return
                lowered = name.lower()
                if lowered == b"host":
                    if host_header is not None:
                        _reply(client, 400, "Bad Request")
                        return
                    try:
                        host_header = value.strip().decode("ascii")
                    except UnicodeDecodeError:
                        _reply(client, 400, "Bad Request")
                        return
                if lowered in {b"authorization", b"proxy-authorization", b"cookie"}:
                    credential_header_seen = True
            if credential_header_seen or (host_header is not None and host_header != authority):
                _reply(client, 400, "Bad Request")
                return

            service: ServicePolicy = self.server.service_policy  # type: ignore[attr-defined]
            resolver: Resolver | None = self.server.resolver  # type: ignore[attr-defined]
            connector: Connector = self.server.connector  # type: ignore[attr-defined]
            egress_policy: EgressPolicy = self.server.egress_policy  # type: ignore[attr-defined]
            try:
                host, port = _parse_connect_authority(authority, egress_policy)
                if service.allowed_hosts is not None and host not in service.allowed_hosts:
                    _reply(client, 403, "Forbidden")
                    return
                dns = self.server.resolve_bounded(  # type: ignore[attr-defined]
                    host,
                    port,
                    resolver=resolver,
                    policy=egress_policy,
                )
            except EgressPolicyError:
                _reply(client, 403, "Forbidden")
                return
            except (ValueError, TypeError):
                _reply(client, 403, "Forbidden")
                return
            except Exception:
                _reply(client, 503, "Service Unavailable")
                return

            try:
                upstream = _connect_validated(dns, connector, CONNECT_TIMEOUT_SECONDS)
            except OSError:
                _reply(client, 502, "Bad Gateway")
                return

            try:
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                client.settimeout(None)
                upstream.settimeout(None)
                self._relay(client, upstream)
            except OSError:
                return
            finally:
                upstream.close()
        except (OSError, ValueError):
            _reply(client, 400, "Bad Request")

    @staticmethod
    def _relay(
        client: socket.socket,
        upstream: socket.socket,
        *,
        max_duration_seconds: float = TUNNEL_MAX_DURATION_SECONDS,
    ) -> None:
        deadline = time.monotonic() + max_duration_seconds
        with selectors.DefaultSelector() as selector:
            selector.register(client, selectors.EVENT_READ, upstream)
            selector.register(upstream, selectors.EVENT_READ, client)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                events = selector.select(min(TUNNEL_IDLE_TIMEOUT_SECONDS, remaining))
                if not events:
                    return
                for key, _ in events:
                    source: socket.socket = key.fileobj
                    destination: socket.socket = key.data
                    try:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return
                        source.settimeout(remaining)
                        payload = source.recv(64 * 1024)
                    except OSError:
                        return
                    if not payload:
                        return
                    try:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return
                        destination.settimeout(remaining)
                        destination.sendall(payload)
                    except OSError:
                        return


def create_proxy_server(
    bind_host: str,
    port: int,
    service_policy: ServicePolicy,
    *,
    resolver: Resolver | None = None,
    connector: Connector = _connect_numeric,
    egress_policy: EgressPolicy = PROXY_POLICY,
) -> _BoundedThreadingTCPServer:
    """Build a listener with an immutable per-service policy for tests or runtime."""
    server = _BoundedThreadingTCPServer((bind_host, port), EgressProxyHandler)
    server.service_policy = service_policy  # type: ignore[attr-defined]
    server.resolver = resolver  # type: ignore[attr-defined]
    server.connector = connector  # type: ignore[attr-defined]
    server.egress_policy = egress_policy  # type: ignore[attr-defined]
    return server


def _healthcheck() -> None:
    targets = (
        (os.environ["EGRESS_BACKEND_BIND_HOST"], 3128),
        (os.environ["EGRESS_WORKER_BIND_HOST"], 3129),
    )
    for host, port in targets:
        with socket.create_connection((host, port), timeout=1.0):
            pass


def main() -> None:
    import sys

    if sys.argv[1:] == ["--healthcheck"]:
        _healthcheck()
        return

    backend = create_proxy_server(
        os.environ["EGRESS_BACKEND_BIND_HOST"], 3128, BACKEND_POLICY
    )
    worker = create_proxy_server(
        os.environ["EGRESS_WORKER_BIND_HOST"], 3129, WORKER_POLICY
    )
    threads = [
        threading.Thread(target=server.serve_forever, daemon=True)
        for server in (backend, worker)
    ]
    for thread in threads:
        thread.start()
    try:
        for thread in threads:
            thread.join()
    except KeyboardInterrupt:
        pass
    finally:
        backend.shutdown()
        worker.shutdown()
        backend.server_close()
        worker.server_close()


if __name__ == "__main__":
    main()
