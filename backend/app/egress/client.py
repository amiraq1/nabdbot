"""Concrete bounded outbound HTTP client using the SEC-03 policy helpers.

Connections are made to a validated numeric IP, never the original hostname.
For HTTPS the original DNS hostname remains the TLS SNI and certificate name.
Redirects are handled explicitly and every new hop is independently resolved
and validated before another socket is opened.
"""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeoutError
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
    DNSResolutionResult,
    EgressPolicy,
    RedirectValidationError,
    ResponseValidationError,
    ValidatedURL,
    decompress_with_limit,
    load_egress_policy,
    resolve_and_validate,
    validate_redirect_hop,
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
Resolver = Callable[..., Iterable[object]]


def _connect_numeric_ip(ip: str, port: int, timeout: float) -> socket.socket:
    """Connect only to a numeric address supplied by the validated policy result."""
    return socket.create_connection((ip, port), timeout=timeout)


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
        resolver: Resolver | None = None,
        connector: Connector = _connect_numeric_ip,
        ssl_context: ssl.SSLContext | None = None,
        connect_timeout_seconds: float = 5.0,
        read_timeout_seconds: float = 5.0,
    ) -> None:
        self.policy = policy or load_egress_policy()
        self._resolver = resolver
        self._connector = connector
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
        self._resolver_capacity = BoundedSemaphore(4)
        self._resolver_pool = ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="nabdbot-egress-dns"
        )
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

    def _bounded_policy_call(self, function: Callable[..., object], *args: object,
                             deadline: float, **kwargs: object) -> object:
        if self._closed:
            raise RuntimeError("SafeEgressClient is closed")
        remaining = self._remaining(deadline)
        if not self._resolver_capacity.acquire(timeout=remaining):
            raise ResponseValidationError(
                "EGRESS_TIMEOUT_EXCEEDED", "Outbound DNS validation exceeded its total deadline."
            )
        try:
            future: Future[object] = self._resolver_pool.submit(function, *args, **kwargs)
        except BaseException:
            self._resolver_capacity.release()
            raise
        future.add_done_callback(lambda _completed: self._resolver_capacity.release())
        try:
            return future.result(timeout=self._remaining(deadline))
        except FutureTimeoutError as exc:
            future.cancel()
            raise ResponseValidationError(
                "EGRESS_TIMEOUT_EXCEEDED", "Outbound DNS validation exceeded its total deadline."
            ) from exc

    def _resolve_initial(self, target: ValidatedURL, deadline: float) -> DNSResolutionResult:
        result = self._bounded_policy_call(
            resolve_and_validate,
            target.host,
            target.port,
            deadline=deadline,
            resolver=self._resolver,
            policy=self.policy,
        )
        assert isinstance(result, DNSResolutionResult)
        return result

    def _resolve_redirect(
        self, current: ValidatedURL, location: str, hop_number: int, deadline: float
    ):
        result = self._bounded_policy_call(
            validate_redirect_hop,
            current,
            location,
            deadline=deadline,
            hop_number=hop_number,
            resolver=self._resolver,
            policy=self.policy,
        )
        return result

    @staticmethod
    def _host_header(target: ValidatedURL) -> str:
        host = f"[{target.host}]" if ":" in target.host else target.host
        default_port = 443 if target.scheme == "https" else 80
        return host if target.port == default_port else f"{host}:{target.port}"

    def _open_response(
        self,
        target: ValidatedURL,
        dns: DNSResolutionResult,
        deadline: float,
        method: str,
    ) -> tuple[http.client.HTTPResponse, _PinnedHTTPConnection]:
        remaining = self._remaining(deadline)
        connection = _PinnedHTTPConnection(
            target,
            str(dns.pinned_ips[0]),
            dns.sni_host,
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
        dns = self._resolve_initial(current, deadline)
        redirects = 0

        while True:
            response, connection = self._open_response(current, dns, deadline, method)
            raw_headers = tuple(response.getheaders())
            locations = [value for name, value in raw_headers if name.lower() == "location"]
            if response.status in self._REDIRECT_STATUSES and locations:
                connection.close()
                if len(locations) != 1:
                    raise RedirectValidationError(
                        "SSRF_AMBIGUOUS_REDIRECT", "Multiple Location headers are forbidden."
                    )
                hop = self._resolve_redirect(
                    current, locations[0], redirects + 1, deadline
                )
                current = hop.validated_url
                assert hop.dns_result is not None
                dns = hop.dns_result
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
