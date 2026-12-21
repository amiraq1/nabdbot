"""OpenAI-compatible Model Gateway with free-first NoMask primary and dev-echo mode."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import json
import re
from typing import AsyncIterator, Awaitable, Callable, Protocol

import httpx

from app.core.config import Settings
from app.core.timings import TimingsConfig

NOMASK_PROVIDER = "nomask"
CLOUDFLARE_PROVIDER = "cloudflare"
DEV_ECHO_PROVIDER = "dev-echo"
DEV_ECHO_MODEL = "dev-echo"
PROVIDER_ORDER = (NOMASK_PROVIDER,)
_DEV_ECHO_STREAM_DELAY_SECONDS = 0.02


class GatewayError(RuntimeError):
    """Raised when the upstream model provider fails or rejects the request."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status_code: int = 502,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.retryable = retryable


@dataclass(frozen=True, slots=True)
class GatewayResult:
    """Normalized model reply metadata."""

    content: str
    provider: str
    model: str
    is_dev_fallback: bool = False
    usage: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class GatewayStreamDelta:
    """One incremental text chunk from a streaming model reply."""

    text: str


GatewayStreamItem = GatewayStreamDelta | GatewayResult


async def _iter_bounded_sse_lines(
    response: httpx.Response, *, byte_counter: list[int], max_bytes: int
) -> AsyncIterator[str]:
    """Yield SSE lines while bounding decoded response bytes across retry attempts."""
    pending = bytearray()
    async for chunk in response.aiter_bytes():
        byte_counter[0] += len(chunk)
        if byte_counter[0] > max_bytes:
            raise GatewayError(
                "GATEWAY_STREAM_TOO_LARGE",
                "Upstream stream exceeded the configured output byte limit.",
                status_code=502,
                retryable=False,
            )
        pending.extend(chunk)
        while True:
            newline = pending.find(b"\n")
            if newline < 0:
                break
            raw_line = bytes(pending[:newline])
            del pending[: newline + 1]
            try:
                yield raw_line.rstrip(b"\r").decode("utf-8")
            except UnicodeDecodeError as exc:
                raise GatewayError(
                    "GATEWAY_INVALID_RESPONSE",
                    "Upstream stream contained invalid UTF-8.",
                    status_code=502,
                    retryable=False,
                ) from exc
    if pending:
        try:
            yield bytes(pending).rstrip(b"\r").decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GatewayError(
                "GATEWAY_INVALID_RESPONSE",
                "Upstream stream contained invalid UTF-8.",
                status_code=502,
                retryable=False,
            ) from exc


class ModelGatewayProtocol(Protocol):
    async def generate_chat_reply(
        self,
        *,
        messages: list[dict[str, str]],
        mode: str,
        request_id: str | None = None,
        provider_key: str | None = None,
    ) -> GatewayResult: ...

    def stream_chat_reply(
        self,
        *,
        messages: list[dict[str, str]],
        mode: str,
        request_id: str | None = None,
        provider_key: str | None = None,
    ) -> AsyncIterator[GatewayStreamItem]: ...


class ModelGateway:
    """OpenAI-compatible chat gateway honoring timings bounds and no-paid-fallback."""

    def __init__(
        self,
        settings: Settings,
        timings: TimingsConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if timings.model_gateway.allow_paid_fallback is not False:
            raise ValueError("ModelGateway requires allow_paid_fallback=False")
        self._settings = settings
        self._timings = timings
        self._transport = transport
        self._sleep = sleep_fn
        self.provider_order = (
            (settings.active_model_provider,)
            if settings.active_model_provider is not None
            else PROVIDER_ORDER
        )
        self._cloudflare_adapter = None
        if settings.effective_model_provider == CLOUDFLARE_PROVIDER:
            from .cloudflare import CloudflareWorkersAIAdapter

            self._cloudflare_adapter = CloudflareWorkersAIAdapter(
                settings,
                timings,
                transport=transport,
                sleep_fn=sleep_fn,
            )

    def _proxy_options(self) -> dict[str, str]:
        if self._settings.egress_proxy_url:
            return {"proxy": self._settings.egress_proxy_url}
        if self._transport is None:
            raise GatewayError(
                "GATEWAY_EGRESS_PROXY_MISSING",
                "The backend egress proxy is not configured.",
                status_code=503,
                retryable=False,
            )
        return {}

    async def generate_chat_reply(
        self,
        *,
        messages: list[dict[str, str]],
        mode: str,
        request_id: str | None = None,
        provider_key: str | None = None,
    ) -> GatewayResult:
        if self._cloudflare_adapter is not None:
            return await self._cloudflare_adapter.generate_chat_reply(
                messages=messages,
                request_id=request_id,
            )
        effective_key = (
            provider_key
            if provider_key is not None
            else self._settings.nomask_api_key
        )
        if effective_key is None:
            return self._dev_echo_reply(messages=messages, mode=mode)
        return await self._call_nomask(
            messages=messages,
            request_id=request_id,
            api_key=effective_key,
        )

    async def stream_chat_reply(
        self,
        *,
        messages: list[dict[str, str]],
        mode: str,
        request_id: str | None = None,
        provider_key: str | None = None,
    ) -> AsyncIterator[GatewayStreamItem]:
        if self._cloudflare_adapter is not None:
            async for item in self._cloudflare_adapter.stream_chat_reply(
                messages=messages,
                request_id=request_id,
            ):
                yield item
            return
        effective_key = (
            provider_key
            if provider_key is not None
            else self._settings.nomask_api_key
        )
        if effective_key is None:
            async for item in self._dev_echo_stream(messages=messages, mode=mode):
                yield item
            return
        try:
            async with asyncio.timeout(
                float(self._timings.model_gateway.total_stream_timeout_seconds)
            ):
                async for item in self._stream_nomask(
                    messages=messages,
                    request_id=request_id,
                    api_key=effective_key,
                ):
                    yield item
        except TimeoutError as exc:
            raise GatewayError(
                "GATEWAY_STREAM_TIMEOUT",
                "Upstream stream exceeded the configured total deadline.",
                status_code=504,
                retryable=False,
            ) from exc

    async def _dev_echo_stream(
        self, *, messages: list[dict[str, str]], mode: str
    ) -> AsyncIterator[GatewayStreamItem]:
        result = self._dev_echo_reply(messages=messages, mode=mode)
        chunks = re.findall(r"\S+\s*", result.content)
        if not chunks:
            chunks = [result.content]
        for chunk in chunks:
            yield GatewayStreamDelta(text=chunk)
            await self._sleep(_DEV_ECHO_STREAM_DELAY_SECONDS)
        yield result

    def _dev_echo_reply(
        self, *, messages: list[dict[str, str]], mode: str
    ) -> GatewayResult:
        last_user = ""
        for msg in reversed(messages):
            if msg.get("role") == "user":
                last_user = msg.get("content", "")
                break
        return GatewayResult(
            content=f"[dev-echo | provider=dev-echo | mode={mode}] {last_user}",
            provider=DEV_ECHO_PROVIDER,
            model=DEV_ECHO_MODEL,
            is_dev_fallback=True,
            usage={"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        )

    async def _call_nomask(
        self,
        *,
        messages: list[dict[str, str]],
        request_id: str | None,
        api_key: str,
    ) -> GatewayResult:
        gateway_cfg = self._timings.model_gateway
        max_retries = min(gateway_cfg.max_retries, 2)
        retry_delays = list(gateway_cfg.retry_delays_seconds)
        timeout = httpx.Timeout(float(gateway_cfg.request_timeout_seconds))
        endpoint = f"{self._settings.nomask_base_url.rstrip('/')}/chat/completions"

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        if request_id:
            headers["X-Request-ID"] = request_id

        payload = {
            "model": self._settings.nomask_model,
            "messages": messages,
        }

        last_exc: GatewayError | None = None
        async with httpx.AsyncClient(
            timeout=timeout,
            transport=self._transport,
            trust_env=False,
            **self._proxy_options(),
        ) as client:
            for attempt in range(max_retries + 1):
                try:
                    response = await client.post(
                        endpoint, headers=headers, json=payload
                    )
                except httpx.RequestError as exc:
                    last_exc = GatewayError(
                        "GATEWAY_NETWORK_ERROR",
                        f"Upstream network error contacting NoMask ({type(exc).__name__}).",
                        status_code=503,
                        retryable=True,
                    )
                    if attempt < max_retries:
                        await self._sleep(float(retry_delays[attempt]))
                        continue
                    raise last_exc from exc

                if 500 <= response.status_code < 600:
                    last_exc = GatewayError(
                        "GATEWAY_UPSTREAM_5XX",
                        f"Upstream NoMask returned HTTP {response.status_code}.",
                        status_code=502,
                        retryable=True,
                    )
                    if attempt < max_retries:
                        await self._sleep(float(retry_delays[attempt]))
                        continue
                    raise last_exc

                if response.status_code >= 400:
                    # Never retry 4xx errors and never fall back to a paid provider.
                    raise GatewayError(
                        "GATEWAY_UPSTREAM_REJECTED",
                        f"Upstream NoMask rejected request with HTTP {response.status_code}.",
                        status_code=502,
                        retryable=False,
                    )

                try:
                    data = response.json()
                    choices = data["choices"]
                    content = choices[0]["message"]["content"]
                except (ValueError, KeyError, IndexError, TypeError) as exc:
                    raise GatewayError(
                        "GATEWAY_INVALID_RESPONSE",
                        "Upstream NoMask returned an unexpected response shape.",
                        status_code=502,
                        retryable=False,
                    ) from exc

                if not isinstance(content, str):
                    raise GatewayError(
                        "GATEWAY_INVALID_RESPONSE",
                        "Upstream NoMask message content must be a string.",
                        status_code=502,
                        retryable=False,
                    )

                usage_raw = data.get("usage")
                usage = (
                    {
                        k: int(v)
                        for k, v in usage_raw.items()
                        if isinstance(k, str)
                        and isinstance(v, int)
                        and not isinstance(v, bool)
                    }
                    if isinstance(usage_raw, dict)
                    else {}
                )
                model_name = data.get("model")
                return GatewayResult(
                    content=content,
                    provider=NOMASK_PROVIDER,
                    model=model_name
                    if isinstance(model_name, str) and model_name
                    else self._settings.nomask_model,
                    is_dev_fallback=False,
                    usage=usage,
                )

        assert last_exc is not None
        raise last_exc

    async def _stream_nomask(
        self,
        *,
        messages: list[dict[str, str]],
        request_id: str | None,
        api_key: str,
    ) -> AsyncIterator[GatewayStreamItem]:
        gateway_cfg = self._timings.model_gateway
        max_retries = min(gateway_cfg.max_retries, 2)
        retry_delays = list(gateway_cfg.retry_delays_seconds)
        timeout = httpx.Timeout(float(gateway_cfg.request_timeout_seconds))
        endpoint = f"{self._settings.nomask_base_url.rstrip('/')}/chat/completions"

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "text/event-stream",
        }
        if request_id:
            headers["X-Request-ID"] = request_id

        payload = {
            "model": self._settings.nomask_model,
            "messages": messages,
            "stream": True,
        }

        last_exc: GatewayError | None = None
        byte_counter = [0]
        async with httpx.AsyncClient(
            timeout=timeout,
            transport=self._transport,
            trust_env=False,
            **self._proxy_options(),
        ) as client:
            for attempt in range(max_retries + 1):
                emitted = False
                try:
                    async with client.stream(
                        "POST", endpoint, headers=headers, json=payload
                    ) as response:
                        if 500 <= response.status_code < 600:
                            last_exc = GatewayError(
                                "GATEWAY_UPSTREAM_5XX",
                                f"Upstream NoMask returned HTTP {response.status_code}.",
                                status_code=502,
                                retryable=True,
                            )
                        elif response.status_code >= 400:
                            # Never retry 4xx errors and never fall back to a paid provider.
                            raise GatewayError(
                                "GATEWAY_UPSTREAM_REJECTED",
                                f"Upstream NoMask rejected request with HTTP {response.status_code}.",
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
                                max_bytes=gateway_cfg.max_stream_output_bytes,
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
                                except json.JSONDecodeError as exc:
                                    raise GatewayError(
                                        "GATEWAY_INVALID_RESPONSE",
                                        "Upstream NoMask returned an unexpected stream chunk.",
                                        status_code=502,
                                        retryable=False,
                                    ) from exc
                                if not isinstance(data, dict):
                                    raise GatewayError(
                                        "GATEWAY_INVALID_RESPONSE",
                                        "Upstream NoMask returned an unexpected stream chunk.",
                                        status_code=502,
                                        retryable=False,
                                    )
                                candidate_model = data.get("model")
                                if isinstance(candidate_model, str) and candidate_model:
                                    model_name = candidate_model
                                usage_raw = data.get("usage")
                                if isinstance(usage_raw, dict):
                                    usage = {
                                        k: int(v)
                                        for k, v in usage_raw.items()
                                        if isinstance(k, str)
                                        and isinstance(v, int)
                                        and not isinstance(v, bool)
                                    }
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
                                    "Upstream NoMask stream ended before [DONE].",
                                    status_code=502,
                                    retryable=False,
                                )
                            yield GatewayResult(
                                content="".join(content_parts),
                                provider=NOMASK_PROVIDER,
                                model=model_name or self._settings.nomask_model,
                                is_dev_fallback=False,
                                usage=usage,
                            )
                            return
                except httpx.RequestError as exc:
                    if emitted:
                        raise GatewayError(
                            "GATEWAY_NETWORK_ERROR",
                            f"Upstream network error while streaming NoMask ({type(exc).__name__}).",
                            status_code=503,
                            retryable=True,
                        ) from exc
                    last_exc = GatewayError(
                        "GATEWAY_NETWORK_ERROR",
                        f"Upstream network error contacting NoMask ({type(exc).__name__}).",
                        status_code=503,
                        retryable=True,
                    )

                if last_exc is not None and attempt < max_retries:
                    await self._sleep(float(retry_delays[attempt]))
                    continue
                if last_exc is not None:
                    raise last_exc

        assert last_exc is not None
        raise last_exc
