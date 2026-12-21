"""Fail-closed timings.json contract loader and cross-field invariant validator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    ValidationError,
    model_validator,
)


class TimingsValidationError(ValueError):
    """Raised when config/timings.json fails schema or cross-field invariants."""


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class AgentRunTimings(_StrictModel):
    execution_timeout_seconds: StrictInt = Field(ge=60, le=600)
    max_concurrent_runs_per_user: StrictInt = Field(ge=1, le=5)


class ApprovalsTimings(_StrictModel):
    ttl_seconds: StrictInt = Field(ge=60, le=300)


class SSETimings(_StrictModel):
    ticket_ttl_seconds: StrictInt = Field(ge=5, le=60)
    max_concurrent_connections_per_user: StrictInt = Field(ge=1, le=5)
    max_stream_duration_seconds: StrictInt = Field(ge=60, le=900)
    heartbeat_interval_seconds: StrictInt = Field(ge=5, le=30)
    heartbeat_miss_reconnect_seconds: StrictInt = Field(ge=15, le=60)
    reconnect_backoff_min_seconds: StrictInt = Field(ge=1, le=10)
    reconnect_backoff_max_seconds: StrictInt = Field(ge=5, le=60)
    reconnect_max_attempts: StrictInt = Field(ge=1, le=10)

    @model_validator(mode="after")
    def _validate_sse_invariants(self) -> SSETimings:
        if self.reconnect_backoff_min_seconds > self.reconnect_backoff_max_seconds:
            raise ValueError(
                "sse.reconnect_backoff_min_seconds must be <= sse.reconnect_backoff_max_seconds"
            )
        if self.heartbeat_miss_reconnect_seconds <= self.heartbeat_interval_seconds:
            raise ValueError(
                "sse.heartbeat_miss_reconnect_seconds must be > sse.heartbeat_interval_seconds"
            )
        return self


class ModelGatewayTimings(_StrictModel):
    request_timeout_seconds: StrictInt = Field(ge=10, le=60)
    total_deadline_seconds: StrictInt = Field(ge=10, le=600)
    max_output_bytes: StrictInt = Field(ge=65536, le=4194304)
    total_stream_timeout_seconds: StrictInt = Field(ge=10, le=600)
    max_stream_output_bytes: StrictInt = Field(65536, ge=65536, le=4194304)
    max_retries: StrictInt = Field(ge=0, le=3)
    retry_delays_seconds: list[StrictInt] = Field(min_length=0, max_length=3)
    allow_paid_fallback: StrictBool

    @model_validator(mode="after")
    def _validate_gateway_invariants(self) -> ModelGatewayTimings:
        if self.total_deadline_seconds < self.request_timeout_seconds:
            raise ValueError(
                "model_gateway.total_deadline_seconds must be >= request_timeout_seconds"
            )
        if self.total_stream_timeout_seconds < self.request_timeout_seconds:
            raise ValueError(
                "model_gateway.total_stream_timeout_seconds must be >= request_timeout_seconds"
            )
        for delay in self.retry_delays_seconds:
            if delay < 1 or delay > 10:
                raise ValueError(
                    "model_gateway.retry_delays_seconds items must be between 1 and 10"
                )
        if len(self.retry_delays_seconds) != self.max_retries:
            raise ValueError(
                "model_gateway.retry_delays_seconds length must equal model_gateway.max_retries"
            )
        if self.allow_paid_fallback is not False:
            raise ValueError("model_gateway.allow_paid_fallback must be false")
        return self


class EgressProxyTimings(_StrictModel):
    request_timeout_seconds: StrictInt = Field(ge=3, le=30)
    max_redirects: StrictInt = Field(ge=0, le=3)
    max_response_bytes: StrictInt = Field(ge=65536, le=2097152)
    max_decompression_ratio: StrictInt = Field(ge=1, le=10)
    allowed_ports: list[StrictInt] = Field(min_length=1, max_length=2)

    @model_validator(mode="after")
    def _validate_ports(self) -> EgressProxyTimings:
        if len(set(self.allowed_ports)) != len(self.allowed_ports):
            raise ValueError("egress_proxy.allowed_ports must contain unique items")
        if any(port not in (80, 443) for port in self.allowed_ports):
            raise ValueError("egress_proxy.allowed_ports items must be 80 or 443")
        return self


class AttachmentsP1Timings(_StrictModel):
    max_file_bytes: StrictInt = Field(ge=1048576, le=10485760)
    max_decompression_ratio: StrictInt = Field(ge=1, le=10)


class PlaywrightSandboxP1Timings(_StrictModel):
    timeout_seconds: StrictInt = Field(ge=15, le=60)
    memory_limit_mb: StrictInt = Field(ge=256, le=512)
    cpu_limit_vcpu: StrictFloat | StrictInt = Field(ge=0.25, le=1.0)


class APILimitsTimings(_StrictModel):
    max_json_body_bytes: StrictInt = Field(ge=4096, le=65536)
    max_message_chars: StrictInt = Field(ge=500, le=4000)
    default_pagination_limit: StrictInt = Field(ge=10, le=50)
    max_pagination_limit: StrictInt = Field(ge=20, le=50)
    general_rate_limit_per_minute: StrictInt = Field(ge=10, le=120)
    auth_and_ticket_rate_limit_per_minute: StrictInt = Field(ge=3, le=30)

    @model_validator(mode="after")
    def _validate_pagination(self) -> APILimitsTimings:
        if self.default_pagination_limit > self.max_pagination_limit:
            raise ValueError(
                "api_limits.default_pagination_limit must be <= api_limits.max_pagination_limit"
            )
        return self


class AuthAndSessionsTimings(_StrictModel):
    oidc_challenge_ttl_seconds: StrictInt = Field(ge=60, le=300)
    access_token_ttl_seconds: StrictInt = Field(ge=300, le=900)
    refresh_token_ttl_days: StrictInt = Field(ge=7, le=30)
    max_concurrent_sessions_per_user: StrictInt = Field(ge=1, le=5)


class SecurityFloorTimings(_StrictModel):
    check_interval_hours: StrictInt = Field(ge=1, le=24)
    offline_grace_hours: StrictInt = Field(ge=1, le=24)
    manifest_ttl_seconds: StrictInt = Field(ge=1, le=86_400)


class RetentionTimings(_StrictModel):
    run_events_days: StrictInt = Field(ge=1, le=30)
    audit_log_days: StrictInt = Field(ge=90, le=365)
    account_physical_purge_days: StrictInt = Field(ge=7, le=30)


class MemoryTimings(_StrictModel):
    max_proposals_per_run: StrictInt = Field(ge=1, le=5)


class TimingsConfig(_StrictModel):
    """Strict timings contract enforced at application startup."""

    schema_version: Literal[1]
    spec_version: StrictStr
    agent_run: AgentRunTimings
    approvals: ApprovalsTimings
    sse: SSETimings
    model_gateway: ModelGatewayTimings
    egress_proxy: EgressProxyTimings
    attachments_p1: AttachmentsP1Timings
    playwright_sandbox_p1: PlaywrightSandboxP1Timings
    api_limits: APILimitsTimings
    auth_and_sessions: AuthAndSessionsTimings
    security_floor: SecurityFloorTimings
    retention: RetentionTimings
    memory: MemoryTimings

    @model_validator(mode="after")
    def _validate_cross_field_invariants(self) -> TimingsConfig:
        if self.spec_version != "Candidate v1.3":
            raise ValueError("spec_version must be 'Candidate v1.3'")
        if (
            self.sse.max_stream_duration_seconds
            < self.agent_run.execution_timeout_seconds
        ):
            raise ValueError(
                "sse.max_stream_duration_seconds must be >= agent_run.execution_timeout_seconds"
            )
        return self


def load_timings(timings_path: Path | str) -> TimingsConfig:
    """Load and strictly validate config/timings.json (fail-closed)."""
    path = Path(timings_path)
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TimingsValidationError(
            f"Unable to read timings contract at {path}: {exc}"
        ) from exc

    try:
        raw_data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise TimingsValidationError(
            f"Invalid JSON in timings contract {path}: {exc}"
        ) from exc

    if not isinstance(raw_data, dict):
        raise TimingsValidationError(
            f"Timings contract {path} must be a JSON object"
        )

    try:
        return TimingsConfig.model_validate(raw_data)
    except ValidationError as exc:
        raise TimingsValidationError(
            f"Timings contract validation failed for {path}: {exc}"
        ) from exc
