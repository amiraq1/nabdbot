"""Bounded, approval-gated GET/HEAD web fetch handler."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import re
from typing import Any, Callable

from backend.app.egress import (
    DNSValidationError,
    EgressPolicyError,
    SafeEgressClient,
    SafeEgressError,
    SafeEgressResponse,
    ResponseValidationError,
    validate_url,
)

from .runtime import ToolExecutionFailure, ToolExecutionResult

MAX_FETCH_ATTEMPTS = 2
MAX_AUDIT_PREVIEW_BYTES = 8 * 1024
MAX_AUDIT_METADATA_BYTES = 16 * 1024
_ALLOWED_ARGUMENTS = frozenset({"url", "method"})
_ALLOWED_METHODS = frozenset({"GET", "HEAD"})
_ERROR_CODE_RE = re.compile(r"^[A-Z0-9_]{1,64}$")
_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)([\"']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"authorization|proxy-authorization|cookie|set-cookie|password|passwd|secret|token)"
    r"[\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;&<>]+)"
)
_URI_SECRET_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"password|passwd|secret|token)=)[^&#\s\"'<>]+"
)
_AUTH_SCHEME_RE = re.compile(
    r"(?i)(\b(?:authorization|proxy-authorization)\s*[:=]\s*(?:bearer|basic)\s+)"
    r"[^\s,;<>\"']+"
)


@dataclass(frozen=True, slots=True)
class WebFetchRequest:
    method: str
    url: str


def classify_egress_error(error: BaseException) -> str:
    """Classify errors as transient transport failures or permanent denials."""
    if isinstance(error, ResponseValidationError) and error.code == "EGRESS_TIMEOUT_EXCEEDED":
        return "transient"
    if isinstance(error, DNSValidationError) and error.code in {
        "SSRF_DNS_RESOLUTION_FAILED",
        "SSRF_DNS_EMPTY",
    }:
        return "transient"
    if isinstance(error, SafeEgressError) and error.code in {
        "EGRESS_CONNECTION_FAILED",
        "EGRESS_CONNECTION_CLOSED",
        "EGRESS_RESPONSE_INCOMPLETE",
    }:
        return "transient"
    if isinstance(error, (TimeoutError, ConnectionError, OSError)):
        return "transient"
    if isinstance(error, EgressPolicyError) or isinstance(error, SafeEgressError):
        return "permanent"
    return "permanent"


def sanitize_response_body(body: bytes, *, max_bytes: int = MAX_AUDIT_PREVIEW_BYTES) -> tuple[str, bool]:
    """Decode, redact common credential forms, remove controls, and truncate by UTF-8 bytes."""
    if not isinstance(body, bytes):
        raise TypeError("response body must be bytes")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")

    text = body.decode("utf-8", errors="replace")
    text = _AUTH_SCHEME_RE.sub(r"\1[REDACTED]", text)
    text = _SECRET_ASSIGNMENT_RE.sub(r"\1[REDACTED]", text)
    text = _URI_SECRET_RE.sub(r"\1[REDACTED]", text)
    sanitized = "".join(
        "\n" if char in "\r\n" else "\t" if char == "\t" else
        char if ord(char) >= 0x20 and ord(char) != 0x7F else " "
        for char in text
    )

    preview: list[str] = []
    used_bytes = 0
    truncated = False
    for char in sanitized:
        char_bytes = len(char.encode("utf-8"))
        if used_bytes + char_bytes > max_bytes:
            truncated = True
            break
        preview.append(char)
        used_bytes += char_bytes
    return "".join(preview), truncated


def _request_from_arguments(arguments: dict[str, Any]) -> WebFetchRequest:
    if type(arguments) is not dict or any(not isinstance(key, str) for key in arguments):
        raise ToolExecutionFailure(
            outcome="denied",
            error_code="WEB_FETCH_INVALID_ARGUMENTS",
            audit_metadata={"classification": "permanent_policy_denial"},
        )
    if set(arguments) - _ALLOWED_ARGUMENTS:
        raise ToolExecutionFailure(
            outcome="denied",
            error_code="WEB_FETCH_INVALID_ARGUMENTS",
            audit_metadata={"classification": "permanent_policy_denial"},
        )

    url = arguments.get("url")
    method = arguments.get("method", "GET")
    if not isinstance(url, str) or not url or type(method) is not str or method not in _ALLOWED_METHODS:
        raise ToolExecutionFailure(
            outcome="denied",
            error_code="WEB_FETCH_INVALID_ARGUMENTS",
            audit_metadata={"classification": "permanent_policy_denial"},
        )
    try:
        validated = validate_url(url)
        if validated.scheme != "https" or validated.port != 443:
            raise EgressPolicyError(
                "SSRF_SCHEME_NOT_ALLOWED",
                "Worker web_fetch permits HTTPS on port 443 only.",
            )
    except EgressPolicyError as error:
        code = error.code if _ERROR_CODE_RE.fullmatch(error.code) else "WEB_FETCH_POLICY_DENIED"
        raise ToolExecutionFailure(
            outcome="denied",
            error_code=code,
            audit_metadata={
                "classification": "permanent_policy_denial",
                "method": method,
            },
        ) from None
    return WebFetchRequest(method=method, url=url)


def _content_type(response: SafeEgressResponse) -> str:
    for name, value in response.headers:
        if name.lower() == "content-type":
            return value.split(";", 1)[0].strip().lower()[:128]
    return "unknown"


def _success_metadata(request: WebFetchRequest, response: SafeEgressResponse) -> dict[str, Any]:
    preview, truncated = sanitize_response_body(response.body)
    return {
        "method": request.method,
        "status_code": response.status_code,
        "content_type": _content_type(response),
        "bytes_received": len(response.body),
        "redirects": response.redirects,
        "body_preview": preview,
        "preview_truncated": truncated,
    }


class WebFetchHandler:
    """GET/HEAD-only handler that sends requests only through SafeEgressClient."""

    def __init__(
        self,
        *,
        client_factory: Callable[[], SafeEgressClient] = SafeEgressClient,
    ) -> None:
        self._client_factory = client_factory

    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        idempotency_key: str,
        destination: str | None,
        connector_account_id: str | None,
    ) -> ToolExecutionResult:
        # The approval executor has already verified the immutable action_hash. The
        # destination/account fields are deliberately never used as request headers
        # or credentials; only the approved payload's validated URL reaches egress.
        del idempotency_key, destination, connector_account_id
        request = _request_from_arguments(arguments)
        return await asyncio.to_thread(self._fetch, request)

    def _fetch(self, request: WebFetchRequest) -> ToolExecutionResult:
        for attempt in range(1, MAX_FETCH_ATTEMPTS + 1):
            try:
                with self._client_factory() as client:
                    response = client.fetch(request.url, method=request.method)
            except Exception as error:
                classification = classify_egress_error(error)
                if classification == "transient" and attempt < MAX_FETCH_ATTEMPTS:
                    continue
                raw_code = getattr(error, "code", "WEB_FETCH_FAILED")
                error_code = raw_code if isinstance(raw_code, str) and _ERROR_CODE_RE.fullmatch(raw_code) else "WEB_FETCH_FAILED"
                outcome = "error" if classification == "transient" else "denied"
                raise ToolExecutionFailure(
                    outcome=outcome,
                    error_code=error_code,
                    audit_metadata={
                        "classification": (
                            "transient_network_error"
                            if classification == "transient"
                            else "permanent_policy_denial"
                        ),
                        "method": request.method,
                        "attempts": attempt,
                    },
                ) from None

            metadata = _success_metadata(request, response)
            if len(str(metadata).encode("utf-8")) > MAX_AUDIT_METADATA_BYTES:
                # This should be unreachable with the preview cap; fail closed if the
                # metadata shape changes in a future handler edit.
                raise ToolExecutionFailure(
                    outcome="denied",
                    error_code="WEB_FETCH_OUTPUT_TOO_LARGE",
                    audit_metadata={
                        "classification": "permanent_policy_denial",
                        "method": request.method,
                    },
                )
            return ToolExecutionResult(audit_metadata=metadata)

        raise AssertionError("bounded web_fetch attempt loop exited without a result")
