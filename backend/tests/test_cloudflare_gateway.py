"""Offline unit tests for the Cloudflare Workers AI gateway adapter."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sys
from typing import Any

import httpx
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import app.modules.gateway.cloudflare as cloudflare_module  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.core.timings import load_timings  # noqa: E402
from app.modules.gateway import GatewayError, GatewayResult, GatewayStreamDelta, ModelGateway  # noqa: E402


CF_TOKEN = "cloudflare-offline-test-token"
CF_MODEL_ID = "@cf/openai/gpt-oss-120b"
CF_ACCOUNT_ID = "a" * 32
CF_ENDPOINT = (
    "https://api.cloudflare.com/client/v4/accounts/"
    f"{CF_ACCOUNT_ID}/ai/v1/chat/completions"
)


def _settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "app_env": "test",
        "active_model_provider": "cloudflare",
        "cloudflare_account_id": CF_ACCOUNT_ID,
        "cloudflare_api_token": CF_TOKEN,
        "cloudflare_model_id": CF_MODEL_ID,
        "egress_proxy_url": "http://egress-proxy-backend:3128",
    }
    values.update(overrides)
    return Settings(**values)


def _timings(**gateway_updates: Any):
    path = REPO_ROOT / "config" / "timings.json"
    timings = load_timings(path)
    gateway_timings = timings.model_gateway.model_copy(update=gateway_updates)
    return timings.model_copy(update={"model_gateway": gateway_timings})


def _openai_json(content: str = "Hello from Workers AI") -> dict[str, object]:
    return {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "model": CF_MODEL_ID,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}}],
        "usage": {"prompt_tokens": 4, "completion_tokens": 5, "total_tokens": 9},
    }


def test_non_stream_request_format_and_response_normalization() -> None:
    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=_openai_json())

    gateway = ModelGateway(
        _settings(), _timings(max_retries=0, retry_delays_seconds=[]),
        transport=httpx.MockTransport(handler),
    )
    messages = [{"role": "user", "content": "مرحبا"}]

    result = asyncio.run(
        gateway.generate_chat_reply(messages=messages, mode="discussion", request_id="req-test")
    )

    assert isinstance(result, GatewayResult)
    assert result.content == "Hello from Workers AI"
    assert result.provider == "cloudflare"
    assert result.model == CF_MODEL_ID
    assert result.usage == {"prompt_tokens": 4, "completion_tokens": 5, "total_tokens": 9}
    request = requests[0]
    assert request.method == "POST"
    assert str(request.url) == CF_ENDPOINT
    assert request.headers["Authorization"] == f"Bearer {CF_TOKEN}"
    assert request.headers["X-Request-ID"] == "req-test"
    assert json.loads(request.content) == {"model": CF_MODEL_ID, "messages": messages}
    assert CF_TOKEN not in result.content


def test_streaming_request_formats_sse_and_normalizes_deltas() -> None:
    requests: list[httpx.Request] = []
    body = (
        'data: {"model":"@cf/openai/gpt-oss-120b",'
        '"choices":[{"delta":{"content":"مرحبا"}}]}\n\n'
        'data: {"choices":[{"delta":{"content":" بك"}}]}\n\n'
        'data: {"choices":[],"usage":{"prompt_tokens":2,"completion_tokens":2,"total_tokens":4}}\n\n'
        "data: [DONE]\n\n"
    )

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})

    gateway = ModelGateway(
        _settings(), _timings(max_retries=0, retry_delays_seconds=[]),
        transport=httpx.MockTransport(handler),
    )

    async def collect() -> list[object]:
        return [
            item
            async for item in gateway.stream_chat_reply(
                messages=[{"role": "user", "content": "مرحبا"}],
                mode="discussion",
                request_id="req-stream",
            )
        ]

    items = asyncio.run(collect())
    assert len(requests) == 1
    assert str(requests[0].url) == CF_ENDPOINT
    assert requests[0].headers["Accept"] == "text/event-stream"
    assert requests[0].headers["X-Request-ID"] == "req-stream"
    assert json.loads(requests[0].content) == {
        "model": CF_MODEL_ID,
        "messages": [{"role": "user", "content": "مرحبا"}],
        "stream": True,
    }
    assert [item.text for item in items if isinstance(item, GatewayStreamDelta)] == ["مرحبا", " بك"]
    result = items[-1]
    assert isinstance(result, GatewayResult)
    assert result.content == "مرحبا بك"
    assert result.usage == {"prompt_tokens": 2, "completion_tokens": 2, "total_tokens": 4}


def test_client_uses_configured_backend_proxy_and_never_falls_back_direct(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}
    real_client = httpx.AsyncClient

    class RecordingClient:
        def __init__(self, **kwargs: Any) -> None:
            captured.update(kwargs)
            kwargs.pop("proxy")
            kwargs.pop("transport", None)
            self._client = real_client(
                **kwargs,
                transport=httpx.MockTransport(
                    lambda _request: httpx.Response(200, json=_openai_json())
                ),
            )

        async def __aenter__(self):
            await self._client.__aenter__()
            return self._client

        async def __aexit__(self, *args: Any):
            return await self._client.__aexit__(*args)

    monkeypatch.setattr(cloudflare_module.httpx, "AsyncClient", RecordingClient)
    adapter = cloudflare_module.CloudflareWorkersAIAdapter(
        _settings(), _timings(max_retries=0, retry_delays_seconds=[])
    )
    result = asyncio.run(
        adapter.generate_chat_reply(messages=[{"role": "user", "content": "hi"}])
    )
    assert result.provider == "cloudflare"
    assert captured["proxy"] == "http://egress-proxy-backend:3128"
    assert captured["trust_env"] is False

    no_proxy = cloudflare_module.CloudflareWorkersAIAdapter(
        _settings(egress_proxy_url=None),
        _timings(max_retries=0, retry_delays_seconds=[]),
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json=_openai_json())),
    )
    with pytest.raises(GatewayError) as caught:
        asyncio.run(no_proxy.generate_chat_reply(messages=[]))
    assert caught.value.code == "GATEWAY_EGRESS_PROXY_MISSING"


def test_cloudflare_adapter_refuses_paid_fallback_enabled_timings() -> None:
    timings = _timings()
    gateway_timings = timings.model_gateway.model_copy(
        update={"allow_paid_fallback": True}
    )
    invalid_timings = timings.model_copy(update={"model_gateway": gateway_timings})
    with pytest.raises(ValueError, match="allow_paid_fallback=False"):
        cloudflare_module.CloudflareWorkersAIAdapter(_settings(), invalid_timings)


class _SlowStream(httpx.AsyncByteStream):
    def __init__(self, first: bytes) -> None:
        self.first = first

    async def __aiter__(self):
        yield self.first
        await asyncio.sleep(0.08)
        yield b"tail"

    async def aclose(self) -> None:
        return None


def test_non_stream_total_deadline_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    real_timeout = asyncio.timeout
    monkeypatch.setattr(
        cloudflare_module.asyncio,
        "timeout",
        lambda _seconds: real_timeout(0.02),
    )

    async def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_SlowStream(b"{"))

    gateway = ModelGateway(
        _settings(), _timings(max_retries=0, retry_delays_seconds=[]),
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(GatewayError) as caught:
        asyncio.run(gateway.generate_chat_reply(messages=[], mode="test"))
    assert caught.value.code == "GATEWAY_REQUEST_TIMEOUT"
    assert caught.value.status_code == 504


def test_stream_total_deadline_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    real_timeout = asyncio.timeout
    monkeypatch.setattr(
        cloudflare_module.asyncio,
        "timeout",
        lambda _seconds: real_timeout(0.02),
    )

    async def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_SlowStream(b"data: {\"choices\":[] }\n\n"))

    gateway = ModelGateway(
        _settings(), _timings(max_retries=0, retry_delays_seconds=[]),
        transport=httpx.MockTransport(handler),
    )

    async def collect() -> None:
        async for _ in gateway.stream_chat_reply(messages=[], mode="test"):
            pass

    with pytest.raises(GatewayError) as caught:
        asyncio.run(collect())
    assert caught.value.code == "GATEWAY_STREAM_TIMEOUT"
    assert caught.value.status_code == 504


def test_non_stream_and_stream_response_byte_limits_are_enforced() -> None:
    timings = _timings(
        max_retries=0,
        retry_delays_seconds=[],
        max_output_bytes=65536,
    )

    async def oversized_json(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=httpx.ByteStream(b"x" * 65537))

    gateway = ModelGateway(
        _settings(), timings, transport=httpx.MockTransport(oversized_json)
    )
    with pytest.raises(GatewayError) as nonstream:
        asyncio.run(gateway.generate_chat_reply(messages=[], mode="test"))
    assert nonstream.value.code == "GATEWAY_RESPONSE_TOO_LARGE"

    async def oversized_sse(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=httpx.ByteStream(b"data: " + b"x" * 65537))

    stream_gateway = ModelGateway(
        _settings(), timings, transport=httpx.MockTransport(oversized_sse)
    )

    async def collect() -> None:
        async for _ in stream_gateway.stream_chat_reply(messages=[], mode="test"):
            pass

    with pytest.raises(GatewayError) as stream:
        asyncio.run(collect())
    assert stream.value.code == "GATEWAY_STREAM_TOO_LARGE"


def test_rate_limit_is_not_retried_or_routed_to_nomask_and_error_body_is_hidden() -> None:
    calls = 0
    response_body = {"error": f"provider rejected {CF_TOKEN}"}

    async def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(429, json=response_body)

    gateway = ModelGateway(
        _settings(nomask_api_key="must-not-be-used"),
        _timings(max_retries=2, retry_delays_seconds=[1, 3]),
        transport=httpx.MockTransport(handler),
        sleep_fn=lambda _delay: asyncio.sleep(0),
    )
    with pytest.raises(GatewayError) as caught:
        asyncio.run(gateway.generate_chat_reply(messages=[], mode="test"))
    assert calls == 1
    assert caught.value.code == "GATEWAY_UPSTREAM_RATE_LIMITED"
    assert caught.value.status_code == 429
    assert CF_TOKEN not in str(caught.value)
    assert CF_TOKEN not in caught.value.message


def test_upstream_client_error_is_sanitized_and_not_retried() -> None:
    calls = 0

    async def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(401, json={"error": f"bad token {CF_TOKEN}"})

    gateway = ModelGateway(
        _settings(), _timings(max_retries=2, retry_delays_seconds=[1, 3]),
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(GatewayError) as caught:
        asyncio.run(gateway.generate_chat_reply(messages=[], mode="test"))
    assert calls == 1
    assert caught.value.code == "GATEWAY_UPSTREAM_REJECTED"
    assert CF_TOKEN not in caught.value.message
