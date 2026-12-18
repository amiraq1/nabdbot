"""Model Gateway module (NoMask primary, free-first, deterministic dev-echo fallback)."""

from __future__ import annotations

from .client import (
    DEV_ECHO_MODEL,
    DEV_ECHO_PROVIDER,
    NOMASK_PROVIDER,
    GatewayError,
    GatewayResult,
    GatewayStreamDelta,
    GatewayStreamItem,
    ModelGateway,
    ModelGatewayProtocol,
)

__all__ = [
    "DEV_ECHO_MODEL",
    "DEV_ECHO_PROVIDER",
    "NOMASK_PROVIDER",
    "GatewayError",
    "GatewayResult",
    "GatewayStreamDelta",
    "GatewayStreamItem",
    "ModelGateway",
    "ModelGatewayProtocol",
]
