from __future__ import annotations

import asyncio

import pytest

from backend.app.egress import (
    BlockedAddressError,
    DNSValidationError,
    SafeEgressError,
    SafeEgressResponse,
)
from worker.__main__ import build_tool_registry
from worker.config import WorkerSettings
from worker.runtime import ToolExecutionFailure
from worker.web_fetch import (
    MAX_FETCH_ATTEMPTS,
    WebFetchHandler,
    classify_egress_error,
    sanitize_response_body,
)


class _Client:
    def __init__(self, response: SafeEgressResponse | None = None, error: Exception | None = None) -> None:
        self.response = response
        self.error = error
        self.calls: list[tuple[str, str]] = []

    def __enter__(self) -> _Client:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def fetch(self, url: str, *, method: str = "GET") -> SafeEgressResponse:
        self.calls.append((url, method))
        if self.error is not None:
            raise self.error
        assert self.response is not None
        return self.response


def _response(body: bytes = b"safe body") -> SafeEgressResponse:
    return SafeEgressResponse(
        status_code=200,
        headers=(("Content-Type", "text/plain; charset=utf-8"),),
        body=body,
        url="https://public.example/resource",
        redirects=1,
    )


def _execute(handler: WebFetchHandler, arguments: dict[str, object]):
    return asyncio.run(
        handler.execute(
            arguments=arguments,  # type: ignore[arg-type]
            idempotency_key="idem-test",
            destination="https://must-not-be-forwarded.example/",
            connector_account_id="secret-account",
        )
    )


def test_production_tool_registry_registers_web_fetch_only() -> None:
    settings = WorkerSettings(
        database_url="postgresql://worker@localhost/nabdbot?sslmode=verify-full",
        worker_id="unit-test",
        app_env="test",
        egress_proxy_url="http://egress-proxy-worker:3129",
    )
    registry = build_tool_registry(settings)
    registration = registry.resolve("web_fetch", 1)

    assert registry.registered_count == 1
    assert registration is not None
    assert isinstance(registration.handler, WebFetchHandler)
    assert registry.resolve("web_fetch", 2) is None


@pytest.mark.parametrize(
    "arguments",
    [
        {"url": "https://public.example/", "headers": {"Authorization": "Bearer x"}},
        {"url": "https://user:password@public.example/"},
        {"url": "https://public.example/", "method": "POST"},
        {"url": "http://public.example/"},
        {"url": "https://public.example:80/"},
        {"url": "http://10.0.0.4/"},
        {"url": 42},
        {"method": "GET"},
    ],
)
def test_rejects_invalid_arguments_and_policy_urls_without_egress(arguments: dict[str, object]) -> None:
    factory_calls = 0

    def factory() -> _Client:
        nonlocal factory_calls
        factory_calls += 1
        return _Client(_response())

    with pytest.raises(ToolExecutionFailure) as raised:
        _execute(WebFetchHandler(client_factory=factory), arguments)
    assert raised.value.outcome == "denied"
    assert raised.value.error_code
    assert factory_calls == 0


def test_handler_delegates_only_approved_url_and_get_method() -> None:
    client = _Client(_response(b"api_key=super-secret"))
    handler = WebFetchHandler(client_factory=lambda: client)  # type: ignore[arg-type]

    result = _execute(handler, {"url": "https://public.example/resource", "method": "GET"})

    assert client.calls == [("https://public.example/resource", "GET")]
    assert result.audit_metadata == {
        "method": "GET",
        "status_code": 200,
        "content_type": "text/plain",
        "bytes_received": len(b"api_key=super-secret"),
        "redirects": 1,
        "body_preview": "api_key=[REDACTED]",
        "preview_truncated": False,
    }


def test_handler_keeps_head_result_metadata_only() -> None:
    client = _Client(_response(b""))
    handler = WebFetchHandler(client_factory=lambda: client)  # type: ignore[arg-type]

    result = _execute(handler, {"url": "https://public.example/resource", "method": "HEAD"})

    assert client.calls == [("https://public.example/resource", "HEAD")]
    assert result.audit_metadata["bytes_received"] == 0
    assert result.audit_metadata["body_preview"] == ""
    assert result.audit_metadata["preview_truncated"] is False


def test_permanent_policy_error_is_denied_without_retry() -> None:
    clients: list[_Client] = []

    def factory() -> _Client:
        client = _Client(error=BlockedAddressError("SSRF_BLOCKED_IP", "private address"))
        clients.append(client)
        return client

    with pytest.raises(ToolExecutionFailure) as raised:
        _execute(WebFetchHandler(client_factory=factory), {"url": "https://public.example/"})

    assert raised.value.outcome == "denied"
    assert raised.value.error_code == "SSRF_BLOCKED_IP"
    assert raised.value.audit_metadata["attempts"] == 1
    assert len(clients) == 1


def test_transient_network_error_gets_only_one_bounded_retry() -> None:
    clients: list[_Client] = []

    def factory() -> _Client:
        client = (
            _Client(error=SafeEgressError("EGRESS_CONNECTION_FAILED", "unavailable"))
            if not clients
            else _Client(_response())
        )
        clients.append(client)
        return client

    result = _execute(WebFetchHandler(client_factory=factory), {"url": "https://public.example/"})

    assert len(clients) == MAX_FETCH_ATTEMPTS == 2
    assert [client.calls for client in clients] == [
        [("https://public.example/", "GET")],
        [("https://public.example/", "GET")],
    ]
    assert result.completed is True


def test_transient_dns_failure_is_recorded_as_error_after_bounded_retry() -> None:
    clients: list[_Client] = []

    def factory() -> _Client:
        client = _Client(error=DNSValidationError("SSRF_DNS_EMPTY", "no DNS answer"))
        clients.append(client)
        return client

    with pytest.raises(ToolExecutionFailure) as raised:
        _execute(WebFetchHandler(client_factory=factory), {"url": "https://public.example/"})

    assert raised.value.outcome == "error"
    assert raised.value.error_code == "SSRF_DNS_EMPTY"
    assert raised.value.audit_metadata["classification"] == "transient_network_error"
    assert raised.value.audit_metadata["attempts"] == MAX_FETCH_ATTEMPTS
    assert len(clients) == MAX_FETCH_ATTEMPTS


def test_classifies_network_timeouts_as_transient_and_private_addresses_as_permanent() -> None:
    assert classify_egress_error(TimeoutError()) == "transient"
    assert classify_egress_error(BlockedAddressError("SSRF_BLOCKED_IP", "private")) == "permanent"


def test_sanitization_redacts_credentials_removes_controls_and_truncates_on_utf8_boundary() -> None:
    body = b'{"api_key":"secret-value","authorization":"Bearer token-value"}\x00\r\n'
    sanitized, _ = sanitize_response_body(body)
    assert "secret-value" not in sanitized
    assert "token-value" not in sanitized
    assert "[REDACTED]" in sanitized
    assert "\x00" not in sanitized

    preview, truncated = sanitize_response_body("a€z".encode("utf-8"), max_bytes=4)
    assert preview == "a€"
    assert truncated is True
