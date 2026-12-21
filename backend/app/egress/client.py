"""Bounded outbound HTTP client that always routes through an explicit CONNECT proxy.

The proxy resolves and validates destination addresses for every CONNECT; this
client keeps the URL hostname for TLS SNI/certificate checks and revalidates each
redirect before opening the next proxy tunnel.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from dataclasses import dataclass
import http.client
import math
import socket
import ssl
from threading import BoundedSemaphore
import time
from typing import Callable, Iterable
from urllib.parse import urlsplit

from .policy import (
    EgressPolicy,
    RedirectValidationError,
    ResponseValidationError,
    ValidatedURL,
    decompress_with_limit,
    load_egress_policy,
    validate_redirect_target,
    validate_response_headers,
    validate_url,
)


class SafeEgressError(RuntimeError):
    """A bounded outbound request failed for a non-policy network reason."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class SafeEgressResponse:
    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    url: str
    redirects: int


Connector = Callable[[str, int, float], socket.socket]


def _make_proxy_connector(
    proxy_url: str,
    resolver: Callable[[str, int, float], Iterable[tuple]],
) -> Connector:
    parsed = urlsplit(proxy_url)
    try:
        proxy_port = parsed.port
    except ValueError as exc:
        raise ValueError("egress_proxy_url is malformed") from exc
    if (
        parsed.scheme != "http"
        or not parsed.hostname
        or proxy_port is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("egress_proxy_url must be an HTTP proxy URL without credentials or path")

    def connect(target_host: str, target_port: int, timeout: float) -> socket.socket:
        if target_port != 443:
            raise SafeEgressError(
                "EGRESS_PROXY_DENIED", "The egress proxy permits CONNECT to port 443 only."
            )
        deadline = time.monotonic() + timeout

        def remaining() -> float:
            value = deadline - time.monotonic()
            if value <= 0:
                raise socket.timeout("proxy connection exceeded its deadline")
            return value

        addresses = list(resolver(parsed.hostname, proxy_port, remaining()))
        if not addresses:
            raise OSError("egress proxy hostname resolved to no addresses")
        last_error: OSError | None = None
        host = f"[{target_host}]" if ":" in target_host else target_host
        authority = f"{host}:{target_port}"
        for family, socktype, proto, _canonname, sockaddr in addresses:
            proxy_socket = socket.socket(family, socktype, proto)
            try:
                proxy_socket.settimeout(remaining())
                proxy_socket.connect(sockaddr)
                proxy_socket.settimeout(remaining())
                proxy_socket.sendall(
                    (
                        f"CONNECT {authority} HTTP/1.1\r\n"
                        f"Host: {authority}\r\n"
                        "Proxy-Connection: keep-alive\r\n\r\n"
                    ).encode("ascii")
                )
                status_line = _read_socket_line(proxy_socket, 8192, deadline=deadline)
                parts = status_line[:-2].split(b" ", 2)
                if (
                    len(parts) != 3
                    or parts[0] not in {b"HTTP/1.0", b"HTTP/1.1"}
                    or not parts[1].isdigit()
                ):
                    raise SafeEgressError(
                        "EGRESS_PROXY_INVALID_RESPONSE", "The egress proxy returned an invalid response."
                    )
                status = int(parts[1])
                header_bytes = 0
                header_count = 0
                while True:
                    line = _read_socket_line(proxy_socket, 8192, deadline=deadline)
                    header_bytes += len(line)
                    header_count += 1
                    if header_bytes > 16 * 1024 or header_count > 64:
                        raise SafeEgressError(
                            "EGRESS_PROXY_INVALID_RESPONSE", "The egress proxy response exceeded limits."
                        )
                    if line == b"\r\n":
                        break
                    if b":" not in line:
                        raise SafeEgressError(
                            "EGRESS_PROXY_INVALID_RESPONSE", "The egress proxy returned invalid headers."
                        )
                if status != 200:
                    raise SafeEgressError(
                        "EGRESS_PROXY_DENIED", "The egress proxy rejected the CONNECT request."
                    )
                return proxy_socket
            except OSError as exc:
                last_error = exc
                proxy_socket.close()
            except BaseException:
                proxy_socket.close()
                raise
        if last_error is not None:
            raise last_error
        raise OSError("no usable egress proxy address")

    return connect


def _read_socket_line(sock: socket.socket, limit: int, *, deadline: float | None = None) -> bytes:
    data = bytearray()
    while len(data) < limit:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("proxy CONNECT response exceeded its deadline")
            sock.settimeout(remaining)
        chunk = sock.recv(1)
        if not chunk:
            raise SafeEgressError(
                "EGRESS_PROXY_CONNECTION_CLOSED", "The egress proxy closed the CONNECT request."
            )
        data.extend(chunk)
        if data.endswith(b"\r\n"):
            return bytes(data)
    raise SafeEgressError(
        "EGRESS_PROXY_INVALID_RESPONSE", "The egress proxy response line exceeded limits."
    )


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 connection whose TCP peer is pinned independently of Host/SNI."""

    def __init__(
        self,
        target: ValidatedURL,
        pinned_ip: str,
        sni_host: str,
        *,
        connector: Connector,
        ssl_context: ssl.SSLContext,
        deadline: float,
        connect_timeout: float,
        read_timeout: float,
        remaining: Callable[[float], float],
    ) -> None:
        super().__init__(target.host, target.port, timeout=connect_timeout)
        self._target = target
        self._pinned_ip = pinned_ip
        self._sni_host = sni_host
        self._connector = connector
        self._ssl_context = ssl_context
        self._deadline = deadline
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout
        self._remaining = remaining

    def connect(self) -> None:
        timeout = min(self._connect_timeout, self._remaining(self._deadline))
        raw_socket: socket.socket | None = None
        try:
            raw_socket = self._connector(self._pinned_ip, self.port, timeout)
            raw_socket.settimeout(min(self._read_timeout, self._remaining(self._deadline)))
            if self._target.scheme == "https":
                # Keep the URL hostname for SNI and default SSLContext hostname checks;
                # only the underlying TCP destination is the validated numeric IP.
                self.sock = self._ssl_context.wrap_socket(
                    raw_socket, server_hostname=self._sni_host
                )
                raw_socket = None
            else:
                self.sock = raw_socket
                raw_socket = None
            self.sock.settimeout(min(self._read_timeout, self._remaining(self._deadline)))
        except (socket.timeout, TimeoutError) as exc:
            if raw_socket is not None:
                raw_socket.close()
            raise ResponseValidationError(
                "EGRESS_TIMEOUT_EXCEEDED", "Outbound connect exceeded its deadline."
            ) from exc
        except ssl.SSLError as exc:
            if raw_socket is not None:
                raw_socket.close()
            raise SafeEgressError("EGRESS_TLS_FAILED", "Outbound TLS verification failed.") from exc
        except OSError as exc:
            if raw_socket is not None:
                raw_socket.close()
            raise SafeEgressError(
                "EGRESS_CONNECTION_FAILED", f"Outbound connection failed ({type(exc).__name__})."
            ) from exc


class SafeEgressClient:
    """Fetch an HTTP(S) URL through the validated, pinned, bounded egress path.

    DNS lookup runs in a small bounded pool so the caller can enforce the same
    total deadline over name resolution as over connect/read operations. A
    timed-out resolver thread may finish in the background, but the pool bounds
    that work and no request proceeds with its late answer.
    """

    _REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
    _READ_CHUNK_BYTES = 16 * 1024

    def __init__(
        self,
        *,
        policy: EgressPolicy | None = None,
        proxy_url: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        connect_timeout_seconds: float = 5.0,
        read_timeout_seconds: float = 5.0,
    ) -> None:
        self.policy = policy or load_egress_policy()
        if proxy_url is None:
            raise ValueError("egress_proxy_url is required; direct egress is disabled")
        self._resolver_capacity = BoundedSemaphore(4)
        self._resolver_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="nabdbot-egress-dns")
        self._connector = _make_proxy_connector(proxy_url, self._resolve_proxy_addresses)
        self._ssl_context = ssl_context or ssl.create_default_context()
        if (
            self._ssl_context.verify_mode != ssl.CERT_REQUIRED
            or not self._ssl_context.check_hostname
        ):
            raise ValueError("TLS context must require certificates and hostname verification")
        for name, value in (
            ("connect_timeout_seconds", connect_timeout_seconds),
            ("read_timeout_seconds", read_timeout_seconds),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} must be a positive finite number")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be a positive finite number")
        self._connect_timeout = float(connect_timeout_seconds)
        self._read_timeout = float(read_timeout_seconds)
        self._closed = False

    def __enter__(self) -> "SafeEgressClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._resolver_pool.shutdown(wait=False, cancel_futures=True)

    @staticmethod
    def _remaining(deadline: float) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ResponseValidationError(
                "EGRESS_TIMEOUT_EXCEEDED", "Outbound request exceeded its total deadline."
            )
        return remaining

    def _resolve_proxy_addresses(
        self, host: str, port: int, timeout: float
    ) -> Iterable[tuple]:
        if self._closed:
            raise RuntimeError("SafeEgressClient is closed")
        if not self._resolver_capacity.acquire(timeout=timeout):
            raise socket.timeout("proxy DNS resolver capacity is exhausted")
        try:
            future = self._resolver_pool.submit(
                socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM
            )
        except BaseException:
            self._resolver_capacity.release()
            raise
        future.add_done_callback(lambda _completed: self._resolver_capacity.release())
        try:
            return future.result(timeout=timeout)
        except FutureTimeoutError as exc:
            future.cancel()
            raise socket.timeout("proxy DNS resolution exceeded its deadline") from exc

    @staticmethod
    def _host_header(target: ValidatedURL) -> str:
        host = f"[{target.host}]" if ":" in target.host else target.host
        default_port = 443 if target.scheme == "https" else 80
        return host if target.port == default_port else f"{host}:{target.port}"

    def _open_response(
        self,
        target: ValidatedURL,
        deadline: float,
        method: str,
    ) -> tuple[http.client.HTTPResponse, _PinnedHTTPConnection]:
        remaining = self._remaining(deadline)
        connection = _PinnedHTTPConnection(
            target,
            target.host,
            target.host,
            connector=self._connector,
            ssl_context=self._ssl_context,
            deadline=deadline,
            connect_timeout=min(self._connect_timeout, remaining),
            read_timeout=self._read_timeout,
            remaining=self._remaining,
        )
        parsed = urlsplit(target.normalized_url)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        try:
            connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", self._host_header(target))
            connection.putheader("Accept", "*/*")
            connection.putheader("Accept-Encoding", "gzip, deflate")
            connection.putheader("Connection", "close")
            connection.putheader("User-Agent", "Nabdbot-SafeEgress/1.0")
            connection.endheaders()
            assert connection.sock is not None
            connection.sock.settimeout(min(self._read_timeout, self._remaining(deadline)))
            response = connection.getresponse()
            return response, connection
        except (socket.timeout, TimeoutError) as exc:
            connection.close()
            raise ResponseValidationError(
                "EGRESS_TIMEOUT_EXCEEDED", "Outbound response headers exceeded the deadline."
            ) from exc
        except (ResponseValidationError, SafeEgressError):
            connection.close()
            raise
        except ssl.SSLError as exc:
            connection.close()
            raise SafeEgressError("EGRESS_TLS_FAILED", "Outbound TLS verification failed.") from exc
        except OSError as exc:
            connection.close()
            raise SafeEgressError(
                "EGRESS_CONNECTION_FAILED", f"Outbound request failed ({type(exc).__name__})."
            ) from exc

    def _body_chunks(
        self,
        response: http.client.HTTPResponse,
        connection: _PinnedHTTPConnection,
        deadline: float,
    ):
        while True:
            remaining = self._remaining(deadline)
            if connection.sock is None:
                raise SafeEgressError("EGRESS_CONNECTION_CLOSED", "Outbound connection closed early.")
            connection.sock.settimeout(min(self._read_timeout, remaining))
            try:
                chunk = response.read(self._READ_CHUNK_BYTES)
            except (socket.timeout, TimeoutError) as exc:
                raise ResponseValidationError(
                    "EGRESS_TIMEOUT_EXCEEDED", "Outbound response body exceeded its deadline."
                ) from exc
            except (http.client.IncompleteRead, OSError) as exc:
                raise SafeEgressError(
                    "EGRESS_RESPONSE_INCOMPLETE", "Outbound response body was incomplete."
                ) from exc
            if not chunk:
                return
            yield chunk
            self._remaining(deadline)

    def fetch(self, url: str, *, method: str = "GET") -> SafeEgressResponse:
        """Fetch one URL using GET or HEAD through the pinned, policy-limited path."""
        if type(method) is not str or method not in {"GET", "HEAD"}:
            raise ValueError("Outbound method must be GET or HEAD")
        deadline = time.monotonic() + self.policy.request_timeout_seconds
        current = validate_url(url, policy=self.policy)
        redirects = 0

        while True:
            response, connection = self._open_response(current, deadline, method)
            raw_headers = tuple(response.getheaders())
            locations = [value for name, value in raw_headers if name.lower() == "location"]
            if response.status in self._REDIRECT_STATUSES and locations:
                connection.close()
                if len(locations) != 1:
                    raise RedirectValidationError(
                        "SSRF_AMBIGUOUS_REDIRECT", "Multiple Location headers are forbidden."
                    )
                hop = validate_redirect_target(
                    current,
                    locations[0],
                    hop_number=redirects + 1,
                    policy=self.policy,
                )
                current = hop.validated_url
                redirects += 1
                continue

            try:
                validate_response_headers(raw_headers, policy=self.policy)
                content_type = next(
                    value for name, value in raw_headers if name.lower() == "content-type"
                )
                content_encoding = next(
                    (value for name, value in raw_headers if name.lower() == "content-encoding"),
                    "identity",
                )
                content_length = next(
                    (value for name, value in raw_headers if name.lower() == "content-length"),
                    None,
                )
                if method == "HEAD":
                    # HEAD exposes representation headers but has no response body;
                    # Content-Length remains validated as an advertised size bound.
                    body = b""
                else:
                    body = decompress_with_limit(
                        self._body_chunks(response, connection, deadline),
                        content_type=content_type,
                        content_encoding=content_encoding,
                        content_length=content_length,
                        policy=self.policy,
                    )
                self._remaining(deadline)
                return SafeEgressResponse(
                    status_code=response.status,
                    headers=raw_headers,
                    body=body,
                    url=current.normalized_url,
                    redirects=redirects,
                )
            finally:
                connection.close()

    async def fetch_async(self, url: str, *, method: str = "GET") -> SafeEgressResponse:
        """Async convenience wrapper; blocking sockets run outside the event loop."""
        import asyncio

        return await asyncio.to_thread(self.fetch, url, method=method)
