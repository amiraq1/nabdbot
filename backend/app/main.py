"""FastAPI application with production PostgreSQL/RLS and explicit dev/test modes."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time
from typing import Any, AsyncIterator
import secrets
import uuid

from fastapi import Depends, FastAPI, Query, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.background import BackgroundTask

from app.core.auth import AuthContext, authenticate_request, require_auth
from app.core.config import Settings
from app.core.errors import APIError, error_response
from app.core.runtime_limits import RateClass, RuntimeLimits
from app.core.oidc import (
    GoogleOIDCClient,
    OIDCProvider,
    OIDCValidationError,
    pkce_s256,
)
from app.core.timings import TimingsConfig, load_timings
from app.core.tokens import issue_access_token
from app.core.security_floor import InMemorySecurityFloorStore, load_signer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from app.modules.gateway import (
    GatewayError,
    GatewayResult,
    GatewayStreamDelta,
    ModelGateway,
    ModelGatewayProtocol,
)
from app.modules.policy import DEFAULT_POLICY_ENGINE, PolicyEngine, PolicyViolationError
from app.modules.store import (
    DeletedOIDCIdentityError,
    InMemoryStore,
    OIDCChallengeError,
    PostgresConfigurationError,
    PostgresStore,
    SSETicketError,
    SessionLimitError,
)

_TERMINAL_RUN_STATUSES = frozenset(
    {"completed", "failed", "cancelled", "timed_out", "unresolved_audit_state"}
)
_FORBIDDEN_TICKET_QUERY_KEYS = frozenset(
    {"ticket", "sse_ticket", "sse-ticket", "x-sse-ticket", "token"}
)
_PROVIDER_KEY_HEADER = "x-provider-key"
_MAX_PROVIDER_KEY_LENGTH = 512
_SSE_POLL_INTERVAL_SECONDS = 0.5


def _extract_provider_key(request: Request) -> str | None:
    values = request.headers.getlist(_PROVIDER_KEY_HEADER)
    if not values:
        return None
    if len(values) != 1:
        raise APIError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="PROVIDER_KEY_INVALID",
            message="X-Provider-Key header is invalid.",
        )
    value = values[0]
    if (
        not value
        or len(value) > _MAX_PROVIDER_KEY_LENGTH
        or any(not (0x21 <= ord(ch) <= 0x7E) for ch in value)
    ):
        raise APIError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="PROVIDER_KEY_INVALID",
            message="X-Provider-Key header is invalid.",
        )
    return value


class CreateConversationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(default="New Conversation", min_length=1, max_length=200)
    default_mode: str = Field(default="discussion")


class CreateMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str = Field(min_length=1, max_length=4000)
    mode: str | None = None
    tools: list[str] | None = None
    stream: bool = False


class OIDCStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    redirect_uri: str = Field(min_length=1, max_length=2048)
    code_challenge: str = Field(min_length=43, max_length=43, pattern=r"^[A-Za-z0-9_-]{43}$")
    code_challenge_method: str = Field(default="S256", pattern="^S256$")


class OIDCExchangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=4096)
    state: str = Field(min_length=20, max_length=256)
    code_verifier: str = Field(min_length=43, max_length=128)
    redirect_uri: str = Field(min_length=1, max_length=2048)
    device_id: str | None = Field(default=None, max_length=128)


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    refresh_token: str = Field(min_length=32, max_length=512)


class LogoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    refresh_token: str = Field(min_length=32, max_length=512)
    all_sessions: bool = False


class CancelRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="user_requested", min_length=1, max_length=64)


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: str = Field(pattern=r"^(approve|reject)$")
    action_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class AccountDeletionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirmation: str = Field(min_length=1, max_length=64)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat()


def _serialize_conversation(conv: Any) -> dict[str, Any]:
    return {
        "id": conv.id,
        "title": conv.title,
        "default_mode": conv.default_mode,
        "created_at": _iso(conv.created_at),
        "updated_at": _iso(conv.updated_at),
    }


def _serialize_message(msg: Any) -> dict[str, Any]:
    return {
        "id": msg.id,
        "conversation_id": msg.conversation_id,
        "role": msg.role,
        "mode": msg.mode,
        "content": msg.content,
        "run_id": msg.run_id,
        "provider": msg.provider,
        "model": msg.model,
        "created_at": _iso(msg.created_at),
    }


def _serialize_run(run: Any) -> dict[str, Any]:
    return {
        "id": run.id,
        "conversation_id": run.conversation_id,
        "mode": run.mode,
        "status": run.status,
        "provider": run.provider,
        "model": run.model,
        "error_code": run.error_code,
        "created_at": _iso(run.created_at),
        "finished_at": _iso(run.finished_at),
    }


def _format_sse(event_id: int | None, event_type: str, data: dict[str, Any]) -> str:
    lines: list[str] = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event_type}")
    lines.append(f"data: {json.dumps(data, separators=(',', ':'))}")
    return "\n".join(lines) + "\n\n"


def _sanitize_provider_secret(message: str, provider_key: str | None) -> str:
    if provider_key:
        return message.replace(provider_key, "[redacted]")
    return message


async def _store_call(store: Any, method_name: str, /, *args: Any, **kwargs: Any) -> Any:
    """Run synchronous repository operations away from the ASGI event loop."""
    return await asyncio.to_thread(getattr(store, method_name), *args, **kwargs)


def _client_ip_for_rate_limit(
    request: Request,
    trusted_proxy_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> str:
    """Trust forwarding headers only when the immediate peer is a configured proxy."""
    peer = request.client.host if request.client else "unknown"
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if not any(peer_ip in network for network in trusted_proxy_networks):
        return str(peer_ip)
    forwarded_values = request.headers.getlist("x-forwarded-for")
    if not forwarded_values:
        return str(peer_ip)
    forwarded: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        for value in forwarded_values:
            for item in value.split(","):
                forwarded.append(ipaddress.ip_address(item.strip()))
    except ValueError:
        return str(peer_ip)
    for address in reversed(forwarded):
        if not any(address in network for network in trusted_proxy_networks):
            return str(address)
    return str(peer_ip)


def _estimate_tokens(messages: list[dict[str, str]]) -> int:
    input_tokens = sum((len(item.get("content", "")) + 3) // 4 for item in messages)
    return max(1, input_tokens + 512)


def _security_floor_ttl_seconds(settings: Settings, timings: TimingsConfig) -> int:
    return (
        settings.security_floor_manifest_ttl_seconds
        if settings.security_floor_manifest_ttl_seconds is not None
        else timings.security_floor.manifest_ttl_seconds
    )


def _security_floor_expiry(ttl_seconds: int) -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0) + timedelta(seconds=ttl_seconds)


async def _reserve_quota(
    store: Any,
    *,
    user_id: str,
    provider: str,
    model: str,
    messages: list[dict[str, str]],
) -> dict[str, Any] | None:
    reserve = getattr(store, "reserve_model_quota", None)
    if reserve is None:
        return None
    estimated_tokens = _estimate_tokens(messages)
    result = await asyncio.to_thread(
        reserve,
        user_id=user_id,
        provider=provider,
        model=model,
        estimated_tokens=estimated_tokens,
        allow_paid_fallback=False,
    )
    if not result.get("allowed"):
        raise APIError(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            code="MODEL_QUOTA_EXCEEDED",
            message="The model quota limit has been reached.",
            retryable=True,
            details={"reason": result.get("reason"), "status": result.get("status")},
        )
    return {
        "provider": provider,
        "model": model,
        "estimated_tokens": estimated_tokens,
        "minute_window_start": result["minute_window_start"],
        "day_window_start": result["day_window_start"],
    }


def _settle_quota(
    store: Any,
    *,
    user_id: str,
    reservation: dict[str, Any] | None,
    actual_tokens: int,
) -> None:
    settle = getattr(store, "settle_model_quota", None)
    if reservation is None or settle is None:
        return
    settle(
        user_id=user_id,
        provider=reservation["provider"],
        model=reservation["model"],
        estimated_tokens=reservation["estimated_tokens"],
        actual_tokens=max(0, actual_tokens),
        minute_window_start=reservation["minute_window_start"],
        day_window_start=reservation["day_window_start"],
    )


async def _settle_run_quota_once(
    store: Any,
    *,
    user_id: str,
    reservation: dict[str, Any] | None,
    actual_tokens: int,
    settlement_state: dict[str, bool],
) -> None:
    if reservation is None or settlement_state.get("attempted", False):
        return
    settlement_state["attempted"] = True
    await asyncio.to_thread(
        _settle_quota,
        store,
        user_id=user_id,
        reservation=reservation,
        actual_tokens=actual_tokens,
    )


async def _generate_stream_reply(
    *,
    store: Any,
    gateway: ModelGatewayProtocol,
    user_id: str,
    conversation_id: str,
    run_id: str,
    mode: str,
    gateway_messages: list[dict[str, str]],
    request_id: str | None,
    provider_key: str | None,
    quota_reservation: dict[str, Any] | None = None,
    quota_settlement_state: dict[str, bool] | None = None,
) -> None:
    settlement_state = quota_settlement_state or {"attempted": False}

    try:
        result: GatewayResult | None = None
        stream_method = getattr(gateway, "stream_chat_reply", None)
        if stream_method is None:
            result = await gateway.generate_chat_reply(
                messages=gateway_messages,
                mode=mode,
                request_id=request_id,
                provider_key=provider_key,
            )
            if result.content:
                await _store_call(
                    store,
                    "append_run_event",
                    user_id=user_id,
                    run_id=run_id,
                    event_type="message.delta",
                    payload={"text": result.content},
                )
        else:
            async for item in stream_method(
                messages=gateway_messages,
                mode=mode,
                request_id=request_id,
                provider_key=provider_key,
            ):
                if isinstance(item, GatewayStreamDelta) and item.text:
                    await _store_call(
                        store,
                        "append_run_event",
                        user_id=user_id,
                        run_id=run_id,
                        event_type="message.delta",
                        payload={"text": item.text},
                    )
                elif isinstance(item, GatewayResult):
                    result = item
        if result is None:
            raise GatewayError(
                "GATEWAY_INVALID_RESPONSE",
                "Upstream stream ended without a completion result.",
                status_code=502,
                retryable=False,
            )
        if quota_reservation is not None:
            actual_tokens = result.usage.get("total_tokens", 0)
            if isinstance(actual_tokens, bool) or not isinstance(actual_tokens, int):
                actual_tokens = max(1, (len(result.content) + 3) // 4)
            await _settle_run_quota_once(
                store,
                user_id=user_id,
                reservation=quota_reservation,
                actual_tokens=actual_tokens,
                settlement_state=settlement_state,
            )
        await _store_call(
            store,
            "add_message",
            user_id=user_id,
            conversation_id=conversation_id,
            role="assistant",
            mode=mode,
            content=result.content,
            run_id=run_id,
            provider=result.provider,
            model=result.model,
        )
        await _store_call(
            store,
            "finish_run",
            user_id=user_id,
            run_id=run_id,
            status="completed",
            provider=result.provider,
            model=result.model,
            event_type="run.completed",
            payload={
                "run_id": run_id,
                "status": "completed",
                "provider": result.provider,
                "model": result.model,
            },
        )
    except asyncio.CancelledError:
        raise
    except GatewayError as exc:
        try:
            await _settle_run_quota_once(
                store,
                user_id=user_id,
                reservation=quota_reservation,
                actual_tokens=0,
                settlement_state=settlement_state,
            )
        except Exception:
            logging.getLogger(__name__).exception("Failed to settle quota for run %s", run_id)
        await _finalize_run(
            store,
            user_id=user_id,
            run_id=run_id,
            status="failed",
            error_code=exc.code,
            event_type="run.failed",
            message=_sanitize_provider_secret(exc.message, provider_key),
        )


async def _finalize_run(
    store: Any,
    *,
    user_id: str,
    run_id: str,
    status: str,
    error_code: str,
    event_type: str,
    message: str,
) -> None:
    """Best-effort terminal transition so execution errors cannot strand a run."""
    try:
        await _store_call(
            store,
            "finish_run",
            user_id=user_id,
            run_id=run_id,
            status=status,
            event_type=event_type,
            error_code=error_code,
            payload={"run_id": run_id, "status": status, "code": error_code, "message": message},
        )
    except Exception:
        logging.getLogger(__name__).exception("Could not finalize run %s", run_id)


class _BodyTooLargeError(Exception):
    """Internal signal raised when a streaming request body exceeds max_json_body_bytes."""


class _RequestContextMiddleware:
    """Pure ASGI middleware for request IDs, bounded bodies, and API rate limits.

    Pure ASGI avoids BaseHTTPMiddleware buffering on SSE StreamingResponse.
    """

    def __init__(
        self,
        app: Any,
        *,
        max_body_bytes: int,
        settings: Settings,
        runtime_limits: RuntimeLimits,
        security_floor_store: Any,
    ) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.settings = settings
        self.runtime_limits = runtime_limits
        self.security_floor_store = security_floor_store
        self.trusted_proxy_networks = tuple(
            ipaddress.ip_network(cidr) for cidr in settings.trusted_proxy_cidrs
        )

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers_raw: list[tuple[bytes, bytes]] = scope.get("headers", [])
        incoming_id = ""
        content_length_raw: str | None = None
        for key, value in headers_raw:
            lower_key = key.lower()
            if lower_key == b"x-request-id":
                incoming_id = value.decode("latin-1").strip()
            elif lower_key == b"content-length":
                content_length_raw = value.decode("latin-1").strip()

        if incoming_id and len(incoming_id) <= 64 and incoming_id.isascii():
            request_id = incoming_id
        else:
            request_id = f"req_{uuid.uuid4().hex[:16]}"

        scope.setdefault("state", {})["request_id"] = request_id

        if content_length_raw is not None:
            try:
                if int(content_length_raw) > self.max_body_bytes:
                    await self._send_too_large(scope, receive, send, request_id)
                    return
            except ValueError:
                pass

        received_bytes = 0

        async def guarded_receive() -> dict[str, Any]:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > self.max_body_bytes:
                    raise _BodyTooLargeError()
            return message

        async def send_with_request_id(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        path = scope.get("path", "")
        method = scope.get("method", "GET").upper()
        is_internal = path.startswith(("/internal/", "/worker/", "/v1/internal/", "/v1/worker/"))
        exempt = (
            method == "GET" and path in {"/health", "/healthz", "/readyz", "/v1/security-floor"}
        ) or (method == "POST" and path == "/v1/auth/logout")
        if (path.startswith("/v1/") and not exempt and not is_internal
                and self.settings.app_env == "production"):
            version_headers = [value.decode("latin-1").strip() for key, value in headers_raw
                               if key.lower() == b"x-app-version-code"]
            raw_version = version_headers[0] if version_headers else None
            version_code: int | None = None
            malformed_version = len(version_headers) > 1
            if raw_version is not None:
                malformed_version = malformed_version or (
                    not raw_version.isascii() or not raw_version.isdecimal()
                    or len(raw_version) > 10
                )
                if not malformed_version:
                    version_code = int(raw_version)
                    malformed_version = not 1 <= version_code <= 2_147_483_647
            if malformed_version:
                response = JSONResponse(status_code=400, content={"error": {"code": "APP_VERSION_INVALID", "message": "X-App-Version-Code must be a positive integer."}})
                await response(scope, receive, send)
                return
            minimum = self.settings.security_floor_min_version_code or 1
            if isinstance(self.security_floor_store, PostgresStore):
                floor_state = await _store_call(
                    self.security_floor_store, "get_security_floor_state"
                )
                minimum = floor_state["min_version_code"]
            if version_code is None or version_code < minimum:
                response = JSONResponse(status_code=426, content={"error": {"code": "APP_VERSION_UPGRADE_REQUIRED", "message": "A newer app version is required."}, "min_version_code": minimum})
                await response(scope, receive, send)
                return
        rate_class: RateClass | None = None
        if path.startswith("/v1/auth/") or path.endswith(
            ("/sse-ticket", "/stream-ticket", "/events")
        ):
            rate_class = "auth_and_ticket"
        elif path.startswith("/v1/"):
            rate_class = "general"

        if rate_class is not None:
            request = Request(scope, guarded_receive)
            auth_path = path.startswith("/v1/auth/")
            identity: str | None = None
            if not auth_path:
                try:
                    identity = authenticate_request(request, self.settings).user_id
                except APIError:
                    pass
            if identity is None:
                client_host = _client_ip_for_rate_limit(
                    request, self.trusted_proxy_networks
                )
                identity = f"ip:{client_host}"
            else:
                identity = f"user:{identity}"
            subject = hashlib.sha256(identity.encode("utf-8")).hexdigest()
            decision = await self.runtime_limits.check_request_rate(rate_class, subject)
            if not decision.allowed:
                response = error_response(
                    request=request,
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    code="REQUEST_RATE_LIMITED",
                    message="The request rate limit has been reached.",
                    retryable=True,
                    headers={"Retry-After": str(decision.retry_after)},
                )
                await response(scope, guarded_receive, send_with_request_id)
                return

        try:
            await self.app(scope, guarded_receive, send_with_request_id)
        except _BodyTooLargeError:
            await self._send_too_large(scope, receive, send, request_id)

    async def _send_too_large(
        self, scope: dict[str, Any], receive: Any, send: Any, request_id: str
    ) -> None:
        resp = JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content={
                "error": {
                    "code": "REQUEST_BODY_TOO_LARGE",
                    "message": f"Request body exceeds {self.max_body_bytes} bytes limit.",
                    "retryable": False,
                    "request_id": request_id,
                    "details": {},
                }
            },
            headers={"X-Request-ID": request_id},
        )
        await resp(scope, receive, send)


def create_app(
    *,
    settings: Settings | None = None,
    timings_path: Path | str | None = None,
    store: Any | None = None,
    gateway: ModelGatewayProtocol | None = None,
    policy_engine: PolicyEngine | None = None,
    oidc_provider: OIDCProvider | None = None,
) -> FastAPI:
    """Create an application with production PostgreSQL or explicit dev/test memory mode."""
    effective_settings = settings or Settings.from_env()
    effective_timings_path = (
        Path(timings_path)
        if timings_path is not None
        else effective_settings.timings_path
    )
    # Fail closed on startup if timings.json is missing, invalid, or breaks invariants.
    validated_timings: TimingsConfig = load_timings(effective_timings_path)

    effective_store = store or (
        PostgresStore.from_settings(effective_settings)
        if effective_settings.app_env == "production"
        else InMemoryStore()
    )
    effective_policy = policy_engine or DEFAULT_POLICY_ENGINE
    effective_oidc_provider = oidc_provider or GoogleOIDCClient(effective_settings)
    effective_gateway: ModelGatewayProtocol = gateway or ModelGateway(
        effective_settings, validated_timings
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        # Re-validate timings contract on ASGI lifespan startup as well.
        app_instance.state.timings = load_timings(effective_timings_path)
        app_instance.state.runtime_limits.update_timings(app_instance.state.timings)
        app_instance.state.security_floor_ttl_seconds = _security_floor_ttl_seconds(
            app_instance.state.settings, app_instance.state.timings
        )
        admin_store: PostgresStore | None = None
        try:
            if app_instance.state.settings.app_env == "production":
                app_instance.state.settings.validate_production()
                app_instance.state.security_floor_signer = load_signer(
                    app_instance.state.settings.security_floor_private_key,
                    app_instance.state.settings.security_floor_key_id,
                    app_instance.state.settings.security_floor_min_version_code,
                    production=True,
                )
                if not isinstance(app_instance.state.store, PostgresStore):
                    raise PostgresConfigurationError(
                        "Production mode requires PostgresStore; in-memory fallback is forbidden"
                    )
                app_instance.state.store.enforce_production_tls()
                await asyncio.to_thread(app_instance.state.store.open)
                await _store_call(app_instance.state.store, "verify_runtime_role")
                admin_store = PostgresStore.admin_from_settings(app_instance.state.settings)
                admin_store.enforce_production_tls()
                await asyncio.to_thread(admin_store.open)
                valid_until_dt = _security_floor_expiry(
                    app_instance.state.security_floor_ttl_seconds
                )
                envelope = await asyncio.to_thread(
                    admin_store.publish_security_floor,
                    signer=app_instance.state.security_floor_signer,
                    key_id=app_instance.state.settings.security_floor_key_id,
                    min_version_code=app_instance.state.settings.security_floor_min_version_code,
                    valid_until=valid_until_dt,
                )
                app_instance.state.security_floor_envelope = envelope
                await _store_call(app_instance.state.store, "get_security_floor_state")
            else:
                envelope = app_instance.state.security_floor_memory_store.publish(
                    signer=app_instance.state.security_floor_signer,
                    key_id=app_instance.state.security_floor_key_id,
                    min_version_code=app_instance.state.security_floor_min_version_code,
                    valid_until=_security_floor_expiry(
                        app_instance.state.security_floor_ttl_seconds
                    ),
                )
                app_instance.state.security_floor_envelope = envelope
        except BaseException:
            if admin_store is not None:
                await asyncio.to_thread(admin_store.close)
            if isinstance(app_instance.state.store, PostgresStore):
                await asyncio.to_thread(app_instance.state.store.close)
            raise

        async def renew_security_floor() -> None:
            interval_seconds = app_instance.state.timings.security_floor.check_interval_hours * 3600
            while True:
                await asyncio.sleep(interval_seconds)
                try:
                    valid_until = _security_floor_expiry(
                        app_instance.state.security_floor_ttl_seconds
                    )
                    if admin_store is None:
                        envelope = app_instance.state.security_floor_memory_store.publish(
                            signer=app_instance.state.security_floor_signer,
                            key_id=app_instance.state.security_floor_key_id,
                            min_version_code=app_instance.state.security_floor_min_version_code,
                            valid_until=valid_until,
                        )
                    else:
                        envelope = await asyncio.to_thread(
                            admin_store.publish_security_floor,
                            signer=app_instance.state.security_floor_signer,
                            key_id=app_instance.state.settings.security_floor_key_id,
                            min_version_code=app_instance.state.settings.security_floor_min_version_code,
                            valid_until=valid_until,
                        )
                    app_instance.state.security_floor_envelope = envelope
                except Exception:
                    logging.getLogger(__name__).error(
                        "Security Floor renewal failed; the last committed floor remains active"
                    )

        renewal_task = asyncio.create_task(renew_security_floor(), name="security-floor-renewal")
        try:
            yield
        finally:
            try:
                renewal_task.cancel()
                await asyncio.gather(renewal_task, return_exceptions=True)
                pending = list(app_instance.state.stream_tasks)
                pending_runs = [
                    (
                        run_id,
                        app_instance.state.run_task_users.get(run_id),
                        app_instance.state.run_quota_reservations.get(run_id),
                        app_instance.state.run_quota_settlement_states.get(
                            run_id, {"attempted": False}
                        ),
                    )
                    for run_id, task in app_instance.state.run_tasks.items()
                    if task in pending
                ]
                for task in pending:
                    task.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
                for run_id, user_id, reservation, settlement_state in pending_runs:
                    if user_id is None:
                        continue
                    try:
                        await _settle_run_quota_once(
                            app_instance.state.store,
                            user_id=user_id,
                            reservation=reservation,
                            actual_tokens=0,
                            settlement_state=settlement_state,
                        )
                    except Exception:
                        logging.getLogger(__name__).exception(
                            "Quota settlement failed during shutdown for run %s", run_id
                        )
                    run = await _store_call(
                        app_instance.state.store,
                        "get_run",
                        user_id=user_id,
                        run_id=run_id,
                    )
                    if run is not None and run.status == "running":
                        await _store_call(
                            app_instance.state.store,
                            "cancel_run",
                            user_id=user_id,
                            run_id=run_id,
                        )
            finally:
                if admin_store is not None:
                    await asyncio.to_thread(admin_store.close)
                if isinstance(app_instance.state.store, PostgresStore):
                    await asyncio.to_thread(app_instance.state.store.close)

    app = FastAPI(
        title="Nabdbot Backend API",
        version="0.2.0",
        lifespan=lifespan,
    )
    app.state.settings = effective_settings
    app.state.timings = validated_timings
    app.state.runtime_limits = RuntimeLimits(validated_timings)
    app.state.store = effective_store
    app.state.gateway = effective_gateway
    app.state.oidc_provider = effective_oidc_provider
    app.state.policy_engine = effective_policy
    app.state.stream_tasks = set()
    app.state.run_tasks = {}
    app.state.run_task_users = {}
    app.state.run_quota_reservations = {}
    app.state.run_quota_settlement_states = {}
    app.state.security_floor_signer = (
        None if effective_settings.app_env == "production" else Ed25519PrivateKey.generate()
    )
    app.state.security_floor_key_id = effective_settings.security_floor_key_id or "development-memory"
    app.state.security_floor_min_version_code = effective_settings.security_floor_min_version_code or 1
    app.state.security_floor_ttl_seconds = _security_floor_ttl_seconds(
        effective_settings, validated_timings
    )
    app.state.security_floor_memory_store = (
        InMemorySecurityFloorStore()
        if app.state.security_floor_signer is not None
        else None
    )
    app.state.security_floor_envelope = (
        app.state.security_floor_memory_store.publish(
            signer=app.state.security_floor_signer,
            key_id=app.state.security_floor_key_id,
            min_version_code=app.state.security_floor_min_version_code,
            valid_until=_security_floor_expiry(app.state.security_floor_ttl_seconds),
        )
        if app.state.security_floor_memory_store is not None
        else None
    )

    app.add_middleware(
        _RequestContextMiddleware,
        max_body_bytes=validated_timings.api_limits.max_json_body_bytes,
        settings=effective_settings,
        runtime_limits=app.state.runtime_limits,
        security_floor_store=effective_store,
    )

    @app.exception_handler(RequestValidationError)
    async def handle_request_validation_error(request: Request, exc: RequestValidationError):
        sanitized_errors = [
            {
                "type": error.get("type", "value_error"),
                "loc": list(error.get("loc", ())),
                "msg": "Request validation failed.",
            }
            for error in exc.errors()
        ]
        return error_response(
            request=request,
            status_code=422,
            code="REQUEST_VALIDATION_ERROR",
            message="Request validation failed.",
            retryable=False,
            details={"errors": sanitized_errors},
        )

    @app.exception_handler(APIError)
    async def handle_api_error(request: Request, exc: APIError):
        return error_response(
            request=request,
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            retryable=exc.retryable,
            details=exc.details,
            headers=exc.headers,
        )

    @app.exception_handler(PolicyViolationError)
    async def handle_policy_error(request: Request, exc: PolicyViolationError):
        return error_response(
            request=request,
            status_code=status.HTTP_403_FORBIDDEN,
            code=exc.code,
            message=exc.message,
            retryable=False,
            details=exc.details,
        )

    @app.exception_handler(GatewayError)
    async def handle_gateway_error(request: Request, exc: GatewayError):
        return error_response(
            request=request,
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            retryable=exc.retryable,
        )

    @app.post("/v1/auth/oidc/start", status_code=status.HTTP_201_CREATED)
    async def oidc_start(payload: OIDCStartRequest) -> dict[str, Any]:
        settings: Settings = app.state.settings
        if payload.redirect_uri not in settings.oidc_redirect_uris:
            raise APIError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="OIDC_REDIRECT_URI_REJECTED",
                message="The redirect URI is not allowlisted.",
            )
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        state_hash = hashlib.sha256(state.encode("utf-8")).hexdigest()
        nonce_hash = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        ttl = app.state.timings.auth_and_sessions.oidc_challenge_ttl_seconds
        try:
            authorization_url = app.state.oidc_provider.authorization_url(
                state=state,
                nonce=nonce,
                redirect_uri=payload.redirect_uri,
                code_challenge=payload.code_challenge,
            )
            expires_at = await _store_call(app.state.store, "create_oidc_challenge",
                state_hash=state_hash,
                nonce_hash=nonce_hash,
                code_challenge=payload.code_challenge,
                redirect_uri=payload.redirect_uri,
                ttl_seconds=ttl,
            )
        except (OIDCValidationError, OIDCChallengeError) as exc:
            raise APIError(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                code="OIDC_UNAVAILABLE",
                message="Sign-in is temporarily unavailable.",
                retryable=True,
            ) from exc
        return {
            "authorization_url": authorization_url,
            "state": state,
            "expires_in": ttl,
            "expires_at": _iso(expires_at),
        }

    @app.post("/v1/auth/oidc/exchange")
    async def oidc_exchange(payload: OIDCExchangeRequest) -> dict[str, Any]:
        settings: Settings = app.state.settings
        if payload.redirect_uri not in settings.oidc_redirect_uris:
            raise APIError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="OIDC_REDIRECT_URI_REJECTED",
                message="The redirect URI is not allowlisted.",
            )
        state_hash = hashlib.sha256(payload.state.encode("utf-8")).hexdigest()
        try:
            challenge = await _store_call(app.state.store, "consume_oidc_challenge", state_hash=state_hash)
        except OIDCChallengeError as exc:
            raise APIError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="OIDC_STATE_INVALID",
                message="The sign-in state is invalid, expired, or already used.",
            ) from exc
        if challenge["redirect_uri"] != payload.redirect_uri:
            raise APIError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="OIDC_REDIRECT_MISMATCH",
                message="The redirect URI does not match the sign-in request.",
            )
        try:
            verifier_challenge = pkce_s256(payload.code_verifier)
        except OIDCValidationError as exc:
            raise APIError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="OIDC_PKCE_INVALID",
                message="The PKCE verifier is invalid.",
            ) from exc
        if not hmac.compare_digest(verifier_challenge, challenge["code_challenge"]):
            raise APIError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="OIDC_PKCE_MISMATCH",
                message="The PKCE verifier does not match the sign-in request.",
            )
        try:
            claims = await app.state.oidc_provider.exchange_code(
                code=payload.code,
                redirect_uri=payload.redirect_uri,
                code_verifier=payload.code_verifier,
                nonce_hash=challenge["nonce_hash"],
            )
        except OIDCValidationError as exc:
            raise APIError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="OIDC_ID_TOKEN_INVALID",
                message="Google identity verification failed.",
            ) from exc
        if claims.get("email_verified") is not True:
            raise APIError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="OIDC_EMAIL_UNVERIFIED",
                message="The Google account must have a verified email address.",
            )
        try:
            session = await _store_call(app.state.store, "create_oidc_session",
                provider_subject=claims["sub"],
                email=claims["email"],
                display_name=claims.get("name"),
                device_id=payload.device_id,
                max_sessions=app.state.timings.auth_and_sessions.max_concurrent_sessions_per_user,
                refresh_token_ttl_days=app.state.timings.auth_and_sessions.refresh_token_ttl_days,
            )
        except SessionLimitError as exc:
            raise APIError(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                code="SESSION_LIMIT_REACHED",
                message="The account has reached its active session limit.",
                retryable=False,
            ) from exc
        except DeletedOIDCIdentityError as exc:
            raise APIError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="ACCOUNT_DELETED",
                message="This account has been deleted and cannot sign in with this identity.",
            ) from exc
        access_ttl = app.state.timings.auth_and_sessions.access_token_ttl_seconds
        access_token = issue_access_token(
            settings,
            user_id=session["user_id"],
            session_id=session["session_id"],
            ttl_seconds=access_ttl,
        )
        return {
            "token_type": "Bearer",
            "access_token": access_token,
            "expires_in": access_ttl,
            "refresh_token": session["refresh_token"],
            "refresh_expires_at": _iso(session["refresh_expires_at"]),
        }

    @app.post("/v1/auth/refresh")
    async def refresh_auth(payload: RefreshRequest) -> dict[str, Any]:
        ttl_days = app.state.timings.auth_and_sessions.refresh_token_ttl_days
        rotated = await _store_call(app.state.store, "rotate_refresh_token",
            raw_refresh_token=payload.refresh_token,
            ttl_days=ttl_days,
        )
        if rotated["status"] != "rotated":
            code = (
                "REFRESH_TOKEN_REUSE"
                if rotated["status"] == "token_reuse_detected"
                else "REFRESH_TOKEN_INVALID"
            )
            raise APIError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code=code,
                message="The refresh token is invalid or no longer active.",
            )
        access_ttl = app.state.timings.auth_and_sessions.access_token_ttl_seconds
        access_token = issue_access_token(
            app.state.settings,
            user_id=rotated["user_id"],
            session_id=rotated["session_id"],
            ttl_seconds=access_ttl,
        )
        return {
            "token_type": "Bearer",
            "access_token": access_token,
            "expires_in": access_ttl,
            "refresh_token": rotated["refresh_token"],
            "refresh_expires_at": _iso(rotated["refresh_expires_at"]),
        }

    @app.post("/v1/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
    async def logout(payload: LogoutRequest) -> Response:
        revoke = getattr(app.state.store, "revoke_refresh_token_session", None)
        if revoke is None or not await asyncio.to_thread(revoke,
            raw_refresh_token=payload.refresh_token,
            all_sessions=payload.all_sessions,
        ):
            raise APIError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="REFRESH_TOKEN_INVALID",
                message="The refresh token is invalid or no longer active.",
            )
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "slice": "production-postgres" if isinstance(app.state.store, PostgresStore) else "dev-memory",
            "spec_version": app.state.timings.spec_version,
            "provider_mode": app.state.settings.effective_model_provider,
            "auth_mode": (
                "jwt"
                if app.state.settings.app_env == "production"
                else "dev-bearer"
                if app.state.settings.dev_bearer_token is not None
                else (
                    "dev-localhost"
                    if app.state.settings.allow_localhost_dev_no_auth
                    else "fail-closed"
                )
            ),
        }

    @app.get("/v1/security-floor")
    async def security_floor() -> dict[str, Any]:
        if isinstance(app.state.store, PostgresStore):
            state = await _store_call(app.state.store, "get_security_floor_state", )
            return {key: state[key] for key in (
                "seq", "min_version_code", "valid_until", "key_id", "payload", "signature"
            )}
        return app.state.security_floor_memory_store.get_security_floor_state()

    @app.post("/v1/conversations", status_code=status.HTTP_201_CREATED)
    async def create_conversation(
        payload: CreateConversationRequest,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        mode = app.state.policy_engine.validate_mode(payload.default_mode)
        conv = await _store_call(app.state.store, "create_conversation",
            user_id=auth.user_id,
            title=payload.title.strip() or "New Conversation",
            default_mode=mode,
        )
        return _serialize_conversation(conv)

    @app.get("/v1/conversations")
    async def list_conversations(
        limit: int | None = Query(default=None, ge=1),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        limits = app.state.timings.api_limits
        effective_limit = (
            limits.default_pagination_limit
            if limit is None
            else min(limit, limits.max_pagination_limit)
        )
        items = await _store_call(app.state.store, "list_conversations",
            user_id=auth.user_id, limit=effective_limit
        )
        return {
            "items": [_serialize_conversation(c) for c in items],
            "next_cursor": None,
        }

    @app.delete(
        "/v1/conversations/{conversation_id}",
        status_code=status.HTTP_204_NO_CONTENT,
    )
    async def delete_conversation(
        conversation_id: str,
        auth: AuthContext = Depends(require_auth),
    ) -> Response:
        deleted = await _store_call(app.state.store, "delete_conversation",
            user_id=auth.user_id, conversation_id=conversation_id
        )
        if not deleted:
            raise APIError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="CONVERSATION_NOT_FOUND",
                message="Conversation not found.",
            )
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/v1/conversations/{conversation_id}/messages")
    async def list_messages(
        conversation_id: str,
        limit: int | None = Query(default=None, ge=1),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        limits = app.state.timings.api_limits
        effective_limit = (
            limits.max_pagination_limit
            if limit is None
            else min(limit, limits.max_pagination_limit)
        )
        msgs = await _store_call(app.state.store, "list_messages",
            user_id=auth.user_id,
            conversation_id=conversation_id,
            limit=effective_limit,
        )
        if msgs is None:
            raise APIError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="CONVERSATION_NOT_FOUND",
                message="Conversation not found.",
            )
        return {
            "items": [_serialize_message(m) for m in msgs],
            "next_cursor": None,
        }

    @app.post(
        "/v1/conversations/{conversation_id}/messages",
        status_code=status.HTTP_201_CREATED,
    )
    async def create_message(
        conversation_id: str,
        payload: CreateMessageRequest,
        request: Request,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        conv = await _store_call(app.state.store, "get_conversation",
            user_id=auth.user_id, conversation_id=conversation_id
        )
        if conv is None:
            raise APIError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="CONVERSATION_NOT_FOUND",
                message="Conversation not found.",
            )

        provider_key = _extract_provider_key(request)

        content = payload.content.strip()
        if not content:
            raise APIError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="EMPTY_MESSAGE",
                message="Message content must not be empty.",
            )

        max_chars = app.state.timings.api_limits.max_message_chars
        if len(content) > max_chars:
            raise APIError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="MESSAGE_TOO_LONG",
                message=f"Message content exceeds {max_chars} characters.",
            )

        effective_mode = payload.mode if payload.mode is not None else conv.default_mode
        requested_tools = payload.tools if payload.tools is not None else ["model"]
        # Enforce mode and requested tools on the server BEFORE touching the gateway.
        app.state.policy_engine.enforce_tools(effective_mode, requested_tools)

        history = await _store_call(app.state.store, "list_messages",
            user_id=auth.user_id, conversation_id=conversation_id, limit=19
        ) or []
        gateway_messages = [
            {"role": message.role, "content": message.content} for message in history
        ] + [{"role": "user", "content": content}]
        run_slot = await app.state.runtime_limits.acquire_run_slot(auth.user_id)
        if run_slot is None:
            raise APIError(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                code="RUN_CONCURRENCY_LIMITED",
                message="The account has reached its active run limit.",
                retryable=True,
                headers={"Retry-After": "1"},
            )

        try:
            quota_reservation = await _reserve_quota(
                app.state.store,
                user_id=auth.user_id,
                provider=app.state.settings.model_quota_provider,
                model=app.state.settings.model_quota_id,
                messages=gateway_messages,
            )

            run = await _store_call(app.state.store, "create_run",
                user_id=auth.user_id, conversation_id=conversation_id, mode=effective_mode
            )
            assert run is not None

            user_msg = await _store_call(app.state.store, "add_message",
                user_id=auth.user_id,
                conversation_id=conversation_id,
                role="user",
                mode=effective_mode,
                content=content,
                run_id=run.id,
            )
            assert user_msg is not None

            running_run = await _store_call(app.state.store, "update_run",
                user_id=auth.user_id, run_id=run.id, status="running"
            )
            assert running_run is not None
            await _store_call(app.state.store, "append_run_event",
                user_id=auth.user_id,
                run_id=run.id,
                event_type="run.started",
                payload={"run_id": run.id, "mode": effective_mode, "status": "running"},
            )
            await _store_call(app.state.store, "append_run_event",
                user_id=auth.user_id,
                run_id=run.id,
                event_type="message.created",
                payload={"message_id": user_msg.id, "role": "user"},
            )
        except BaseException:
            await app.state.runtime_limits.release_run_slot(auth.user_id, run_slot)
            raise

        request_id = getattr(request.state, "request_id", None)
        quota_settlement_state = {"attempted": False}

        async def settle_run_quota(actual_tokens: int, log_message: str) -> None:
            try:
                await _settle_run_quota_once(
                    app.state.store,
                    user_id=auth.user_id,
                    reservation=quota_reservation,
                    actual_tokens=actual_tokens,
                    settlement_state=quota_settlement_state,
                )
            except Exception:
                logging.getLogger(__name__).exception(log_message, run.id)

        if payload.stream:
            async def run_stream_reply() -> None:
                timeout_seconds = app.state.timings.agent_run.execution_timeout_seconds
                try:
                    async with asyncio.timeout(timeout_seconds):
                        await _generate_stream_reply(
                            store=app.state.store,
                            gateway=app.state.gateway,
                            user_id=auth.user_id,
                            conversation_id=conversation_id,
                            run_id=run.id,
                            mode=effective_mode,
                            gateway_messages=gateway_messages,
                            request_id=request_id,
                            provider_key=provider_key,
                            quota_reservation=quota_reservation,
                            quota_settlement_state=quota_settlement_state,
                        )
                except TimeoutError:
                    await settle_run_quota(
                        0, "Quota settlement failed for timed-out run %s"
                    )
                    await _finalize_run(
                        app.state.store,
                        user_id=auth.user_id,
                        run_id=run.id,
                        status="timed_out",
                        error_code="RUN_EXECUTION_TIMEOUT",
                        event_type="run.timed_out",
                        message="Run execution exceeded its configured timeout.",
                    )
                except asyncio.CancelledError:
                    await settle_run_quota(
                        0, "Quota settlement failed for cancelled run %s"
                    )
                    await _finalize_run(
                        app.state.store,
                        user_id=auth.user_id,
                        run_id=run.id,
                        status="cancelled",
                        error_code="RUN_CANCELLED",
                        event_type="run.cancelled",
                        message="Run execution was cancelled.",
                    )
                    raise
                except Exception:
                    logging.getLogger(__name__).exception("Streaming run %s failed", run.id)
                    await settle_run_quota(
                        0, "Quota settlement failed for failed run %s"
                    )
                    await _finalize_run(
                        app.state.store,
                        user_id=auth.user_id,
                        run_id=run.id,
                        status="failed",
                        error_code="RUN_EXECUTION_ERROR",
                        event_type="run.failed",
                        message="Streaming reply generation failed.",
                    )
                finally:
                    await app.state.runtime_limits.release_run_slot(auth.user_id, run_slot)

            task = asyncio.create_task(run_stream_reply())
            app.state.stream_tasks.add(task)
            app.state.run_tasks[run.id] = task
            app.state.run_task_users[run.id] = auth.user_id
            if quota_reservation is not None:
                app.state.run_quota_reservations[run.id] = quota_reservation
                app.state.run_quota_settlement_states[run.id] = quota_settlement_state
            task.add_done_callback(app.state.stream_tasks.discard)

            def forget_run_task(
                completed: asyncio.Task[None], run_key: str = run.id
            ) -> None:
                if app.state.run_tasks.get(run_key) is completed:
                    app.state.run_tasks.pop(run_key, None)
                    app.state.run_task_users.pop(run_key, None)
                    app.state.run_quota_reservations.pop(run_key, None)
                    app.state.run_quota_settlement_states.pop(run_key, None)

            task.add_done_callback(forget_run_task)
            return {
                "run": _serialize_run(running_run),
                "user_message": _serialize_message(user_msg),
                "assistant_message": None,
            }

        timeout_seconds = app.state.timings.agent_run.execution_timeout_seconds
        try:
            async with asyncio.timeout(timeout_seconds):
                result = await app.state.gateway.generate_chat_reply(
                    messages=gateway_messages,
                    mode=effective_mode,
                    request_id=request_id,
                    provider_key=provider_key,
                )
                if quota_reservation is not None:
                    actual_tokens = result.usage.get("total_tokens", 0)
                    if isinstance(actual_tokens, bool) or not isinstance(actual_tokens, int):
                        actual_tokens = max(1, (len(result.content) + 3) // 4)
                    await settle_run_quota(
                        actual_tokens, "Quota settlement failed for run %s"
                    )
                assistant_msg = await _store_call(
                    app.state.store,
                    "add_message",
                    user_id=auth.user_id,
                    conversation_id=conversation_id,
                    role="assistant",
                    mode=effective_mode,
                    content=result.content,
                    run_id=run.id,
                    provider=result.provider,
                    model=result.model,
                )
                assert assistant_msg is not None
                await _store_call(
                    app.state.store,
                    "append_run_event",
                    user_id=auth.user_id,
                    run_id=run.id,
                    event_type="message.created",
                    payload={
                        "message_id": assistant_msg.id,
                        "role": "assistant",
                        "provider": result.provider,
                        "model": result.model,
                    },
                )
                completed_run = await _store_call(
                    app.state.store,
                    "finish_run",
                    user_id=auth.user_id,
                    run_id=run.id,
                    status="completed",
                    provider=result.provider,
                    model=result.model,
                    event_type="run.completed",
                    payload={
                        "run_id": run.id,
                        "status": "completed",
                        "provider": result.provider,
                        "model": result.model,
                    },
                )
                assert completed_run is not None
        except GatewayError as exc:
            await settle_run_quota(0, "Quota settlement failed for failed run %s")
            await _finalize_run(
                app.state.store,
                user_id=auth.user_id,
                run_id=run.id,
                status="failed",
                error_code=exc.code,
                event_type="run.failed",
                message=_sanitize_provider_secret(exc.message, provider_key),
            )
            raise
        except TimeoutError as exc:
            await settle_run_quota(
                0, "Quota settlement failed for timed-out run %s"
            )
            await _finalize_run(
                app.state.store,
                user_id=auth.user_id,
                run_id=run.id,
                status="timed_out",
                error_code="RUN_EXECUTION_TIMEOUT",
                event_type="run.timed_out",
                message="Run execution exceeded its configured timeout.",
            )
            raise APIError(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                code="RUN_EXECUTION_TIMEOUT",
                message="Run execution exceeded its configured timeout.",
                retryable=True,
            ) from exc
        except asyncio.CancelledError:
            await settle_run_quota(0, "Quota settlement failed for cancelled run %s")
            await _finalize_run(
                app.state.store,
                user_id=auth.user_id,
                run_id=run.id,
                status="cancelled",
                error_code="RUN_CANCELLED",
                event_type="run.cancelled",
                message="Run execution was cancelled.",
            )
            raise
        except Exception as exc:
            logging.getLogger(__name__).exception("Non-stream run %s failed", run.id)
            await settle_run_quota(0, "Quota settlement failed for failed run %s")
            await _finalize_run(
                app.state.store,
                user_id=auth.user_id,
                run_id=run.id,
                status="failed",
                error_code="RUN_EXECUTION_ERROR",
                event_type="run.failed",
                message="Run execution failed while persisting its result.",
            )
            raise APIError(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                code="RUN_EXECUTION_ERROR",
                message="Run execution failed.",
                retryable=True,
            ) from exc
        finally:
            await app.state.runtime_limits.release_run_slot(auth.user_id, run_slot)

        return {
            "run": _serialize_run(completed_run),
            "user_message": _serialize_message(user_msg),
            "assistant_message": _serialize_message(assistant_msg),
        }

    @app.post("/v1/runs/{run_id}/cancel")
    async def cancel_run(
        run_id: str,
        payload: CancelRunRequest | None = None,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        _ = payload
        current = await _store_call(app.state.store, "get_run", user_id=auth.user_id, run_id=run_id)
        if current is None:
            raise APIError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="RUN_NOT_FOUND",
                message="Run not found.",
        )
        task = app.state.run_tasks.get(run_id)
        reservation = app.state.run_quota_reservations.get(run_id)
        settlement_state = app.state.run_quota_settlement_states.get(
            run_id, {"attempted": False}
        )
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        try:
            await _settle_run_quota_once(
                app.state.store,
                user_id=auth.user_id,
                reservation=reservation,
                actual_tokens=0,
                settlement_state=settlement_state,
            )
        except Exception:
            logging.getLogger(__name__).exception(
                "Quota settlement failed for cancelled run %s", run_id
            )
        cancelled = await _store_call(app.state.store, "cancel_run", user_id=auth.user_id, run_id=run_id)
        if cancelled is None:
            raise APIError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="RUN_NOT_FOUND",
                message="Run not found.",
            )
        return {"run_id": cancelled.id, "status": cancelled.status}

    @app.post("/v1/runs/{run_id}/sse-ticket", status_code=status.HTTP_201_CREATED)
    @app.post("/v1/runs/{run_id}/stream-ticket", status_code=status.HTTP_201_CREATED)
    async def issue_stream_ticket(
        run_id: str,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        ttl = app.state.timings.sse.ticket_ttl_seconds
        issued = await _store_call(app.state.store, "issue_sse_ticket",
            user_id=auth.user_id, run_id=run_id, ttl_seconds=ttl,
            session_id=auth.session_id,
        )
        if issued is None:
            raise APIError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="RUN_NOT_FOUND",
                message="Run not found.",
            )
        raw_ticket, expires_at = issued
        return {
            "ticket": raw_ticket,
            "expires_in": ttl,
            "expires_at": _iso(expires_at),
            "single_use": True,
            "header_name": "X-SSE-Ticket",
        }

    @app.get("/v1/runs/{run_id}")
    async def get_run(
        run_id: str,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        run = await _store_call(app.state.store, "get_run", user_id=auth.user_id, run_id=run_id)
        if run is None:
            raise APIError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="RUN_NOT_FOUND",
                message="Run not found.",
            )
        return _serialize_run(run)

    @app.get("/v1/runs/{run_id}/events")
    async def stream_run_events(run_id: str, request: Request) -> StreamingResponse:
        # Enforce ADR-001: tickets MUST NEVER be passed in URL query parameters.
        for key in request.query_params.keys():
            if key.lower() in _FORBIDDEN_TICKET_QUERY_KEYS:
                raise APIError(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="SSE_TICKET_QUERY_FORBIDDEN",
                    message="SSE tickets must be passed in the X-SSE-Ticket header only, never in query parameters.",
                )

        raw_ticket = request.headers.get("x-sse-ticket")
        if not raw_ticket or not raw_ticket.strip():
            raise APIError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="SSE_TICKET_MISSING",
                message="X-SSE-Ticket header is required.",
            )

        optional_auth: AuthContext | None = None
        if request.headers.get("authorization"):
            optional_auth = authenticate_request(request, app.state.settings)
            if optional_auth.session_id is not None and not await _store_call(app.state.store, "is_session_active",
                user_id=optional_auth.user_id, session_id=optional_auth.session_id
            ):
                raise APIError(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    code="AUTH_SESSION_REVOKED",
                    message="Authenticated session is no longer active.",
                )

        last_event_id: int | None = None
        raw_last_id = request.headers.get("last-event-id")
        if raw_last_id is not None and raw_last_id.strip():
            try:
                last_event_id = int(raw_last_id.strip())
            except ValueError as exc:
                raise APIError(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="INVALID_LAST_EVENT_ID",
                    message="Last-Event-ID header must be an integer.",
                ) from exc

        try:
            ticket = await _store_call(app.state.store, "consume_sse_ticket",
                raw_ticket=raw_ticket.strip(), run_id=run_id
            )
        except SSETicketError as exc:
            raise APIError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code=exc.code,
                message=exc.message,
            ) from exc

        if optional_auth is not None and optional_auth.user_id != ticket.user_id:
            raise APIError(
                status_code=status.HTTP_403_FORBIDDEN,
                code="SSE_TICKET_OWNER_MISMATCH",
                message="SSE ticket does not belong to authenticated caller.",
            )

        sse_slot = await app.state.runtime_limits.acquire_sse_slot(ticket.user_id)
        if sse_slot is None:
            raise APIError(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                code="SSE_CONCURRENCY_LIMITED",
                message="The account has reached its active event-stream limit.",
                retryable=True,
                headers={"Retry-After": "1"},
            )

        sse_cfg = app.state.timings.sse
        heartbeat_interval = float(sse_cfg.heartbeat_interval_seconds)
        max_stream_seconds = float(sse_cfg.max_stream_duration_seconds)

        async def event_stream_body() -> AsyncIterator[str]:
            nonlocal last_event_id
            started = time.monotonic()
            last_heartbeat = started

            while True:
                if ticket.session_id is not None and not await _store_call(app.state.store, "is_session_active",
                    user_id=ticket.user_id, session_id=ticket.session_id
                ):
                    break
                events = await _store_call(app.state.store, "list_run_events",
                    user_id=ticket.user_id,
                    run_id=run_id,
                    after_event_id=last_event_id,
                )
                if events is None:
                    break

                for evt in events:
                    last_event_id = evt.id
                    yield _format_sse(
                        evt.id,
                        evt.event_type,
                        {
                            **evt.payload,
                            "created_at": _iso(evt.created_at),
                        },
                    )

                if events:
                    last_heartbeat = time.monotonic()

                run = await _store_call(app.state.store, "get_run",
                    user_id=ticket.user_id, run_id=run_id
                )
                if run is None or run.status in _TERMINAL_RUN_STATUSES:
                    while True:
                        remaining = await _store_call(app.state.store, "list_run_events",
                            user_id=ticket.user_id,
                            run_id=run_id,
                            after_event_id=last_event_id,
                        )
                        if not remaining:
                            break
                        for evt in remaining:
                            last_event_id = evt.id
                            yield _format_sse(
                                evt.id,
                                evt.event_type,
                                {
                                    **evt.payload,
                                    "created_at": _iso(evt.created_at),
                                },
                            )
                    yield _format_sse(
                        None,
                        "heartbeat",
                        {"run_id": run_id, "ts": _iso(datetime.now(timezone.utc))},
                    )
                    break

                now = time.monotonic()
                if now - last_heartbeat >= heartbeat_interval:
                    yield _format_sse(
                        None,
                        "heartbeat",
                        {"run_id": run_id, "ts": _iso(datetime.now(timezone.utc))},
                    )
                    last_heartbeat = now
                    now = time.monotonic()

                if now - started >= max_stream_seconds:
                    break

                if await request.is_disconnected():
                    break

                await asyncio.sleep(_SSE_POLL_INTERVAL_SECONDS)

        async def release_sse_slot() -> None:
            await app.state.runtime_limits.release_sse_slot(ticket.user_id, sse_slot)

        async def event_stream() -> AsyncIterator[str]:
            try:
                async for item in event_stream_body():
                    yield item
            finally:
                await release_sse_slot()

        try:
            return StreamingResponse(
                event_stream(),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "Connection": "keep-alive",
                    "X-Accel-Buffering": "no",
                },
                background=BackgroundTask(release_sse_slot),
            )
        except BaseException:
            await release_sse_slot()
            raise

    @app.get("/v1/approvals")
    async def list_approvals(
        status_filter: str = Query(default="pending", alias="status", pattern="^(pending|recent)$"),
        limit: int = Query(default=50, ge=1, le=100),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        items = await _store_call(app.state.store, "list_approvals",
            user_id=auth.user_id, status=status_filter, limit=limit
        )
        return {"items": items}

    @app.post("/v1/approvals/{approval_id}/decision")
    async def decide_approval(
        approval_id: uuid.UUID,
        payload: ApprovalDecisionRequest,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        decide = getattr(app.state.store, "decide_approval_and_enqueue", None)
        if decide is None:
            raise APIError(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                code="APPROVAL_EXECUTION_UNAVAILABLE",
                message="Approval execution is unavailable in this runtime.",
                retryable=True,
            )
        result = await asyncio.to_thread(decide,
            user_id=auth.user_id,
            approval_id=str(approval_id),
            decision=payload.decision,
            action_hash=payload.action_hash,
        )
        outcome = result["outcome"]
        if outcome == "not_found":
            raise APIError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="APPROVAL_NOT_FOUND",
                message="Approval not found.",
            )
        if outcome != "decided":
            code = {
                "expired": "APPROVAL_EXPIRED",
                "action_hash_mismatch": "APPROVAL_ACTION_HASH_MISMATCH",
                "already_decided": "APPROVAL_ALREADY_DECIDED",
                "already_consumed": "APPROVAL_ALREADY_CONSUMED",
            }.get(outcome, "APPROVAL_DECISION_REJECTED")
            raise APIError(
                status_code=(
                    status.HTTP_410_GONE if outcome == "expired" else status.HTTP_409_CONFLICT
                ),
                code=code,
                message="Approval decision could not be applied.",
            )
        return {
            "approval_id": result["approval_id"],
            "status": result["status"],
            "decided_at": _iso(result["decided_at"]),
            "outcome": outcome,
            "queued": result["outbox_id"] is not None,
        }

    @app.get("/v1/memories")
    async def list_memories(
        limit: int = Query(default=100, ge=1, le=100),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        items = await _store_call(app.state.store, "list_memories", user_id=auth.user_id, limit=limit)
        return {
            "items": [
                {
                    "id": item.id,
                    "fact_text": item.fact_text,
                    "category": item.category,
                    "source": item.source,
                    "status": item.status,
                    "created_at": _iso(item.created_at),
                    "updated_at": _iso(item.updated_at),
                }
                for item in items
            ]
        }

    @app.delete("/v1/memories/{memory_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def delete_memory(
        memory_id: uuid.UUID,
        auth: AuthContext = Depends(require_auth),
    ) -> Response:
        if not await _store_call(app.state.store, "delete_memory", user_id=auth.user_id, memory_id=str(memory_id)):
            raise APIError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="MEMORY_NOT_FOUND",
                message="Memory not found.",
            )
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.delete("/v1/account")
    async def delete_account(
        payload: AccountDeletionRequest,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        if payload.confirmation != "DELETE MY ACCOUNT":
            raise APIError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="ACCOUNT_DELETION_CONFIRMATION_REQUIRED",
                message="Enter the exact account-deletion confirmation phrase.",
            )
        delete_account_fn = getattr(app.state.store, "delete_user_account", None)
        if delete_account_fn is None:
            raise APIError(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                code="ACCOUNT_DELETION_UNAVAILABLE",
                message="Account deletion is unavailable in this runtime.",
                retryable=True,
            )
        result = await asyncio.to_thread(delete_account_fn, user_id=auth.user_id)
        return {"status": result["status"], "deleted_at": _iso(result["deleted_at"])}

    return app


app = create_app()
