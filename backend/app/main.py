"""FastAPI Slice 1 application factory and REST/SSE endpoints for Nabdbot.

NOTE: Slice 1 uses an explicit in-memory dev store and dev bearer/localhost auth.
PostgreSQL + FORCE RLS (`SET LOCAL app.current_user_id`), Google OIDC + PKCE,
and async Worker execution are wired in the next slices.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any, AsyncIterator
import uuid

from fastapi import Depends, FastAPI, Query, Request, Response, status
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from app.core.auth import AuthContext, authenticate_request, require_auth
from app.core.config import Settings
from app.core.errors import APIError, error_response
from app.core.timings import TimingsConfig, load_timings
from app.modules.gateway import (
    GatewayError,
    GatewayResult,
    GatewayStreamDelta,
    ModelGateway,
    ModelGatewayProtocol,
)
from app.modules.policy import DEFAULT_POLICY_ENGINE, PolicyEngine, PolicyViolationError
from app.modules.store import InMemoryStore, SSETicketError

_TERMINAL_RUN_STATUSES = frozenset({"completed", "failed", "cancelled", "timed_out"})
_FORBIDDEN_TICKET_QUERY_KEYS = frozenset(
    {"ticket", "sse_ticket", "sse-ticket", "x-sse-ticket", "token"}
)
_PROVIDER_KEY_HEADER = "x-provider-key"
_MAX_PROVIDER_KEY_LENGTH = 512
_SSE_POLL_INTERVAL_SECONDS = 0.05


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


async def _generate_stream_reply(
    *,
    store: InMemoryStore,
    gateway: ModelGatewayProtocol,
    user_id: str,
    conversation_id: str,
    run_id: str,
    mode: str,
    gateway_messages: list[dict[str, str]],
    request_id: str | None,
    provider_key: str | None,
) -> None:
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
                store.append_run_event(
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
                if isinstance(item, GatewayStreamDelta):
                    if item.text:
                        store.append_run_event(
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

        store.add_message(
            user_id=user_id,
            conversation_id=conversation_id,
            role="assistant",
            mode=mode,
            content=result.content,
            run_id=run_id,
            provider=result.provider,
            model=result.model,
        )
        store.update_run(
            user_id=user_id,
            run_id=run_id,
            status="completed",
            provider=result.provider,
            model=result.model,
            finished=True,
        )
        store.append_run_event(
            user_id=user_id,
            run_id=run_id,
            event_type="run.completed",
            payload={
                "run_id": run_id,
                "status": "completed",
                "provider": result.provider,
                "model": result.model,
            },
        )
    except GatewayError as exc:
        message = _sanitize_provider_secret(exc.message, provider_key)
        store.update_run(
            user_id=user_id,
            run_id=run_id,
            status="failed",
            error_code=exc.code,
            finished=True,
        )
        store.append_run_event(
            user_id=user_id,
            run_id=run_id,
            event_type="run.failed",
            payload={"run_id": run_id, "code": exc.code, "message": message},
        )
    except Exception:
        store.update_run(
            user_id=user_id,
            run_id=run_id,
            status="failed",
            error_code="GATEWAY_INTERNAL_ERROR",
            finished=True,
        )
        store.append_run_event(
            user_id=user_id,
            run_id=run_id,
            event_type="run.failed",
            payload={
                "run_id": run_id,
                "code": "GATEWAY_INTERNAL_ERROR",
                "message": "Streaming reply generation failed.",
            },
        )


class _BodyTooLargeError(Exception):
    """Internal signal raised when a streaming request body exceeds max_json_body_bytes."""


class _RequestContextMiddleware:
    """Pure ASGI middleware for X-Request-ID and max JSON body enforcement.

    Pure ASGI avoids BaseHTTPMiddleware buffering on SSE StreamingResponse.
    """

    def __init__(self, app: Any, *, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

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
    store: InMemoryStore | None = None,
    gateway: ModelGatewayProtocol | None = None,
    policy_engine: PolicyEngine | None = None,
) -> FastAPI:
    """Create and configure the Nabdbot Slice 1 FastAPI application (fail-closed)."""
    effective_settings = settings or Settings.from_env()
    effective_timings_path = (
        Path(timings_path)
        if timings_path is not None
        else effective_settings.timings_path
    )
    # Fail closed on startup if timings.json is missing, invalid, or breaks invariants.
    validated_timings: TimingsConfig = load_timings(effective_timings_path)

    effective_store = store or InMemoryStore()
    effective_policy = policy_engine or DEFAULT_POLICY_ENGINE
    effective_gateway: ModelGatewayProtocol = gateway or ModelGateway(
        effective_settings, validated_timings
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        # Re-validate timings contract on ASGI lifespan startup as well.
        app_instance.state.timings = load_timings(effective_timings_path)
        try:
            yield
        finally:
            pending = list(app_instance.state.stream_tasks)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    app = FastAPI(
        title="Nabdbot Backend API (Slice 1 Dev)",
        version="0.1.0-slice1",
        lifespan=lifespan,
    )
    app.state.settings = effective_settings
    app.state.timings = validated_timings
    app.state.store = effective_store
    app.state.gateway = effective_gateway
    app.state.policy_engine = effective_policy
    app.state.stream_tasks = set()

    app.add_middleware(
        _RequestContextMiddleware,
        max_body_bytes=validated_timings.api_limits.max_json_body_bytes,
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

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "slice": "dev-in-memory",
            "spec_version": app.state.timings.spec_version,
            "provider_mode": (
                "nomask" if app.state.settings.nomask_api_key else "dev-echo"
            ),
            "auth_mode": (
                "dev-bearer"
                if app.state.settings.dev_bearer_token is not None
                else (
                    "dev-localhost"
                    if app.state.settings.allow_localhost_dev_no_auth
                    else "fail-closed"
                )
            ),
        }

    @app.post("/v1/conversations", status_code=status.HTTP_201_CREATED)
    async def create_conversation(
        payload: CreateConversationRequest,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        mode = app.state.policy_engine.validate_mode(payload.default_mode)
        conv = app.state.store.create_conversation(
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
        items = app.state.store.list_conversations(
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
        deleted = app.state.store.delete_conversation(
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
        msgs = app.state.store.list_messages(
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
        conv = app.state.store.get_conversation(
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

        run = app.state.store.create_run(
            user_id=auth.user_id, conversation_id=conversation_id, mode=effective_mode
        )
        assert run is not None

        user_msg = app.state.store.add_message(
            user_id=auth.user_id,
            conversation_id=conversation_id,
            role="user",
            mode=effective_mode,
            content=content,
            run_id=run.id,
        )
        assert user_msg is not None

        running_run = app.state.store.update_run(
            user_id=auth.user_id, run_id=run.id, status="running"
        )
        assert running_run is not None
        app.state.store.append_run_event(
            user_id=auth.user_id,
            run_id=run.id,
            event_type="run.started",
            payload={"run_id": run.id, "mode": effective_mode, "status": "running"},
        )
        app.state.store.append_run_event(
            user_id=auth.user_id,
            run_id=run.id,
            event_type="message.created",
            payload={"message_id": user_msg.id, "role": "user"},
        )

        history = (
            app.state.store.list_messages(
                user_id=auth.user_id, conversation_id=conversation_id, limit=20
            )
            or []
        )
        gateway_messages = [
            {"role": m.role, "content": m.content} for m in history
        ]
        request_id = getattr(request.state, "request_id", None)

        if payload.stream:
            task = asyncio.create_task(
                _generate_stream_reply(
                    store=app.state.store,
                    gateway=app.state.gateway,
                    user_id=auth.user_id,
                    conversation_id=conversation_id,
                    run_id=run.id,
                    mode=effective_mode,
                    gateway_messages=gateway_messages,
                    request_id=request_id,
                    provider_key=provider_key,
                )
            )
            app.state.stream_tasks.add(task)
            task.add_done_callback(app.state.stream_tasks.discard)
            return {
                "run": _serialize_run(running_run),
                "user_message": _serialize_message(user_msg),
                "assistant_message": None,
            }

        try:
            result = await app.state.gateway.generate_chat_reply(
                messages=gateway_messages,
                mode=effective_mode,
                request_id=request_id,
                provider_key=provider_key,
            )
        except GatewayError as exc:
            app.state.store.update_run(
                user_id=auth.user_id,
                run_id=run.id,
                status="failed",
                error_code=exc.code,
                finished=True,
            )
            app.state.store.append_run_event(
                user_id=auth.user_id,
                run_id=run.id,
                event_type="run.failed",
                payload={"run_id": run.id, "error_code": exc.code},
            )
            raise

        assistant_msg = app.state.store.add_message(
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

        completed_run = app.state.store.update_run(
            user_id=auth.user_id,
            run_id=run.id,
            status="completed",
            provider=result.provider,
            model=result.model,
            finished=True,
        )
        assert completed_run is not None

        app.state.store.append_run_event(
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
        app.state.store.append_run_event(
            user_id=auth.user_id,
            run_id=run.id,
            event_type="run.completed",
            payload={
                "run_id": run.id,
                "status": "completed",
                "provider": result.provider,
                "model": result.model,
            },
        )

        return {
            "run": _serialize_run(completed_run),
            "user_message": _serialize_message(user_msg),
            "assistant_message": _serialize_message(assistant_msg),
        }

    @app.post(
        "/v1/runs/{run_id}/stream-ticket",
        status_code=status.HTTP_201_CREATED,
    )
    async def issue_stream_ticket(
        run_id: str,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        ttl = app.state.timings.sse.ticket_ttl_seconds
        issued = app.state.store.issue_sse_ticket(
            user_id=auth.user_id, run_id=run_id, ttl_seconds=ttl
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
        run = app.state.store.get_run(user_id=auth.user_id, run_id=run_id)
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

        try:
            ticket = app.state.store.consume_sse_ticket(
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

        sse_cfg = app.state.timings.sse
        heartbeat_interval = float(sse_cfg.heartbeat_interval_seconds)
        max_stream_seconds = float(sse_cfg.max_stream_duration_seconds)

        async def event_stream() -> AsyncIterator[str]:
            nonlocal last_event_id
            started = time.monotonic()
            last_heartbeat = started

            while True:
                events = app.state.store.list_run_events(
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

                run = app.state.store.get_run(
                    user_id=ticket.user_id, run_id=run_id
                )
                if run is None or run.status in _TERMINAL_RUN_STATUSES:
                    while True:
                        remaining = app.state.store.list_run_events(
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

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/v1/approvals")
    async def list_approvals(
        status_filter: str = Query(default="pending", alias="status"),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        items = app.state.store.list_approvals(
            user_id=auth.user_id, status=status_filter
        )
        return {"items": items}

    return app


app = create_app()
