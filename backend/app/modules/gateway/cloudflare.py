"""Cloudflare Workers AI OpenAI-compatible adapter with bounded proxy-only I/O."""

from __future__ import annotations

import asyncio
import json
from typing import AsyncIterator

import httpx

from app.core.config import Settings
from app.core.timings import TimingsConfig
from .client import (
    GatewayError,
    GatewayResult,
    GatewayStreamDelta,
    GatewayStreamItem,
    _iter_bounded_sse_lines,
)

CLOUDFLARE_PROVIDER = "cloudflare"
CLOUDFLARE_API_ORIGIN = "https://api.cloudflare.com/client/v4/accounts"


def _usage(data: dict[str, object]) -> dict[str, int]:
    raw = data.get("usage")
    if not isinstance(raw, dict):
        return {}
    return {
        key: value
        for key, value in raw.items()
        if isinstance(key, str)
        and isinstance(value, int)
        and not isinstance(value, bool)
    }


def _message_content(data: dict[str, object]) -> tuple[str, str | None]:
    try:
        choices = data["choices"]
        choice = choices[0]  # type: ignore[index]
        message = choice["message"]  # type: ignore[index]
        content = message["content"]  # type: ignore[index]
    except (KeyError, IndexError, TypeError):
        raise GatewayError(
            "GATEWAY_INVALID_RESPONSE",
            "Cloudflare Workers AI returned an unexpected response shape.",
            status_code=502,
            retryable=False,
        ) from None
    if not isinstance(content, str):
        raise GatewayError(
            "GATEWAY_INVALID_RESPONSE",
            "Cloudflare Workers AI message content must be a string.",
            status_code=502,
            retryable=False,
        )
    model = data.get("model")
    return content, model if isinstance(model, str) and model else None


class CloudflareWorkersAIAdapter:
    """Direct adapter for the account-scoped Cloudflare Workers AI endpoint."""

    def __init__(
        self,
        settings: Settings,
        timings: TimingsConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep_fn=asyncio.sleep,
    ) -> None:
        if timings.model_gateway.allow_paid_fallback is not False:
            raise ValueError("CloudflareWorkersAIAdapter requires allow_paid_fallback=False")
        if transport is not None and not isinstance(transport, httpx.MockTransport):
            raise ValueError("CloudflareWorkersAIAdapter accepts only MockTransport for tests")
        self._settings = settings
        self._timings = timings
        self._transport = transport
        self._sleep = sleep_fn

    def _endpoint(self) -> str:
        account_id = self._settings.cloudflare_account_id
        model_id = self._settings.cloudflare_model_id
        if not account_id or not model_id or not self._settings.cloudflare_api_token:
            raise GatewayError(
                "GATEWAY_PROVIDER_CONFIG_MISSING",
                "Cloudflare Workers AI configuration is incomplete.",
                status_code=503,
                retryable=False,
            )
        return (
            f"{CLOUDFLARE_API_ORIGIN}/{account_id}/ai/v1/chat/completions"
        )

    def _proxy_options(self) -> dict[str, str]:
        proxy_url = self._settings.egress_proxy_url
        if proxy_url is None:
            raise GatewayError(
                "GATEWAY_EGRESS_PROXY_MISSING",
                "The backend egress proxy is not configured.",
                status_code=503,
                retryable=False,
            )
        return {"proxy": proxy_url}

    def _headers(self, request_id: str | None, *, streaming: bool) -> dict[str, str]:
        token = self._settings.cloudflare_api_token
        if not token:
            raise GatewayError(
                "GATEWAY_PROVIDER_CONFIG_MISSING",
                "Cloudflare Workers AI configuration is incomplete.",
                status_code=503,
                retryable=False,
            )
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "text/event-stream" if streaming else "application/json",
        }
        if request_id:
            headers["X-Request-ID"] = request_id
        return headers

    def _payload(self, messages: list[dict[str, str]], *, streaming: bool) -> dict[str, object]:
        model = self._settings.cloudflare_model_id
        if not model:
            raise GatewayError(
                "GATEWAY_PROVIDER_CONFIG_MISSING",
                "Cloudflare Workers AI configuration is incomplete.",
                status_code=503,
                retryable=False,
            )
        payload: dict[str, object] = {"model": model, "messages": messages}
        if streaming:
            payload["stream"] = True
        return payload

    def _client(self) -> httpx.AsyncClient:
        proxy_options = self._proxy_options()
        options: dict[str, object] = {
            "timeout": httpx.Timeout(
                float(self._timings.model_gateway.request_timeout_seconds)
            ),
            "trust_env": False,
        }
        if self._transport is not None:
            # MockTransport cannot create a network connection. Production clients
            # have no injected transport and always receive the backend proxy.
            options["transport"] = self._transport
        else:
            options.update(proxy_options)
        return httpx.AsyncClient(**options)  # type: ignore[arg-type]

    async def generate_chat_reply(
        self,
        *,
        messages: list[dict[str, str]],
        request_id: str | None = None,
    ) -> GatewayResult:
        try:
            async with asyncio.timeout(
                float(self._timings.model_gateway.total_deadline_seconds)
            ):
                return await self._generate_chat_reply(messages=messages, request_id=request_id)
        except TimeoutError:
            raise GatewayError(
                "GATEWAY_REQUEST_TIMEOUT",
                "Cloudflare Workers AI exceeded the configured total deadline.",
                status_code=504,
                retryable=False,
            ) from None

    async def _generate_chat_reply(
        self, *, messages: list[dict[str, str]], request_id: str | None
    ) -> GatewayResult:
        gateway_cfg = self._timings.model_gateway
        max_retries = min(gateway_cfg.max_retries, 2)
        retry_delays = list(gateway_cfg.retry_delays_seconds)
        endpoint = self._endpoint()
        headers = self._headers(request_id, streaming=False)
        payload = self._payload(messages, streaming=False)
        last_error: GatewayError | None = None

        async with self._client() as client:
            for attempt in range(max_retries + 1):
                try:
                    async with client.stream(
                        "POST", endpoint, headers=headers, json=payload
                    ) as response:
                        if response.status_code == 429:
                            raise GatewayError(
                                "GATEWAY_UPSTREAM_RATE_LIMITED",
                                "Cloudflare Workers AI rate limit was reached.",
                                status_code=429,
                                retryable=True,
                            )
                        if 500 <= response.status_code < 600:
                            last_error = GatewayError(
                                "GATEWAY_UPSTREAM_5XX",
                                f"Cloudflare Workers AI returned HTTP {response.status_code}.",
                                status_code=502,
                                retryable=True,
                            )
                        elif response.status_code >= 400:
                            raise GatewayError(
                                "GATEWAY_UPSTREAM_REJECTED",
                                f"Cloudflare Workers AI rejected request with HTTP {response.status_code}.",
                                status_code=502,
                                retryable=False,
                            )
                        else:
                            max_bytes = gateway_cfg.max_output_bytes
                            declared = response.headers.get("content-length")
                            if declared and declared.isdecimal() and int(declared) > max_bytes:
                                raise GatewayError(
                                    "GATEWAY_RESPONSE_TOO_LARGE",
                                    "Cloudflare Workers AI response exceeded the configured output byte limit.",
                                    status_code=502,
                                    retryable=False,
                                )
                            chunks: list[bytes] = []
                            size = 0
                            async for chunk in response.aiter_bytes():
                                size += len(chunk)
                                if size > max_bytes:
                                    raise GatewayError(
                                        "GATEWAY_RESPONSE_TOO_LARGE",
                                        "Cloudflare Workers AI response exceeded the configured output byte limit.",
                                        status_code=502,
                                        retryable=False,
                                    )
                                chunks.append(chunk)
                            try:
                                data = json.loads(b"".join(chunks))
                            except (json.JSONDecodeError, UnicodeDecodeError):
                                raise GatewayError(
                                    "GATEWAY_INVALID_RESPONSE",
                                    "Cloudflare Workers AI returned invalid JSON.",
                                    status_code=502,
                                    retryable=False,
                                ) from None
                            if not isinstance(data, dict):
                                raise GatewayError(
                                    "GATEWAY_INVALID_RESPONSE",
                                    "Cloudflare Workers AI returned an unexpected response shape.",
                                    status_code=502,
                                    retryable=False,
                                )
                            content, model = _message_content(data)
                            return GatewayResult(
                                content=content,
                                provider=CLOUDFLARE_PROVIDER,
                                model=model or self._settings.cloudflare_model_id or "",
                                usage=_usage(data),
                            )
                except httpx.RequestError as exc:
                    last_error = GatewayError(
                        "GATEWAY_NETWORK_ERROR",
                        f"Network error contacting Cloudflare Workers AI ({type(exc).__name__}).",
                        status_code=503,
                        retryable=True,
                    )
                    if attempt >= max_retries:
                        raise last_error from None
                if last_error is not None:
                    if attempt < max_retries:
                        await self._sleep(float(retry_delays[attempt]))
                        continue
                    raise last_error

        assert last_error is not None
        raise last_error

    async def stream_chat_reply(
        self,
        *,
        messages: list[dict[str, str]],
        request_id: str | None = None,
    ) -> AsyncIterator[GatewayStreamItem]:
        try:
            async with asyncio.timeout(
                float(self._timings.model_gateway.total_deadline_seconds)
            ):
                async for item in self._stream_chat_reply(
                    messages=messages, request_id=request_id
                ):
                    yield item
        except TimeoutError:
            raise GatewayError(
                "GATEWAY_STREAM_TIMEOUT",
                "Cloudflare Workers AI stream exceeded the configured total deadline.",
                status_code=504,
                retryable=False,
            ) from None

    async def _stream_chat_reply(
        self, *, messages: list[dict[str, str]], request_id: str | None
    ) -> AsyncIterator[GatewayStreamItem]:
        gateway_cfg = self._timings.model_gateway
        max_retries = min(gateway_cfg.max_retries, 2)
        retry_delays = list(gateway_cfg.retry_delays_seconds)
        endpoint = self._endpoint()
        headers = self._headers(request_id, streaming=True)
        payload = self._payload(messages, streaming=True)
        last_error: GatewayError | None = None
        byte_counter = [0]

        async with self._client() as client:
            for attempt in range(max_retries + 1):
                emitted = False
                try:
                    async with client.stream(
                        "POST", endpoint, headers=headers, json=payload
                    ) as response:
                        if response.status_code == 429:
                            raise GatewayError(
                                "GATEWAY_UPSTREAM_RATE_LIMITED",
                                "Cloudflare Workers AI rate limit was reached.",
                                status_code=429,
                                retryable=True,
                            )
                        if 500 <= response.status_code < 600:
                            last_error = GatewayError(
                                "GATEWAY_UPSTREAM_5XX",
                                f"Cloudflare Workers AI returned HTTP {response.status_code}.",
                                status_code=502,
                                retryable=True,
                            )
                        elif response.status_code >= 400:
                            raise GatewayError(
                                "GATEWAY_UPSTREAM_REJECTED",
                                f"Cloudflare Workers AI rejected request with HTTP {response.status_code}.",
                                status_code=502,
                                retryable=False,
                            )
                        else:
                            content_parts: list[str] = []
                            usage: dict[str, int] = {}
                            model_name: str | None = None
                            saw_done = False
                            async for line in _iter_bounded_sse_lines(
                                response,
                                byte_counter=byte_counter,
                                max_bytes=gateway_cfg.max_output_bytes,
                            ):
                                if not line or not line.startswith("data:"):
                                    continue
                                raw = line[5:].strip()
                                if not raw:
                                    continue
                                if raw == "[DONE]":
                                    saw_done = True
                                    break
                                try:
                                    data = json.loads(raw)
                                except json.JSONDecodeError:
                                    raise GatewayError(
                                        "GATEWAY_INVALID_RESPONSE",
                                        "Cloudflare Workers AI returned an invalid stream chunk.",
                                        status_code=502,
                                        retryable=False,
                                    ) from None
                                if not isinstance(data, dict):
                                    raise GatewayError(
                                        "GATEWAY_INVALID_RESPONSE",
                                        "Cloudflare Workers AI returned an invalid stream chunk.",
                                        status_code=502,
                                        retryable=False,
                                    )
                                candidate_model = data.get("model")
                                if isinstance(candidate_model, str) and candidate_model:
                                    model_name = candidate_model
                                usage.update(_usage(data))
                                choices = data.get("choices")
                                if not isinstance(choices, list) or not choices:
                                    continue
                                choice = choices[0]
                                if not isinstance(choice, dict):
                                    continue
                                delta = choice.get("delta")
                                if not isinstance(delta, dict):
                                    continue
                                text = delta.get("content")
                                if isinstance(text, str) and text:
                                    emitted = True
                                    content_parts.append(text)
                                    yield GatewayStreamDelta(text=text)
                            if not saw_done:
                                raise GatewayError(
                                    "GATEWAY_INVALID_RESPONSE",
                                    "Cloudflare Workers AI stream ended before [DONE].",
                                    status_code=502,
                                    retryable=False,
                                )
                            yield GatewayResult(
                                content="".join(content_parts),
                                provider=CLOUDFLARE_PROVIDER,
                                model=model_name or self._settings.cloudflare_model_id or "",
                                usage=usage,
                            )
                            return
                except httpx.RequestError as exc:
                    if emitted:
                        raise GatewayError(
                            "GATEWAY_NETWORK_ERROR",
                            f"Network error while streaming Cloudflare Workers AI ({type(exc).__name__}).",
                            status_code=503,
                            retryable=True,
                        ) from None
                    last_error = GatewayError(
                        "GATEWAY_NETWORK_ERROR",
                        f"Network error contacting Cloudflare Workers AI ({type(exc).__name__}).",
                        status_code=503,
                        retryable=True,
                    )
                if last_error is not None:
                    if attempt < max_retries:
                        await self._sleep(float(retry_delays[attempt]))
                        continue
                    raise last_error

        assert last_error is not None
        raise last_error
