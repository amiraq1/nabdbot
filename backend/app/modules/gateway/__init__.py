"""Model Gateway module with explicit provider selection and no paid fallback."""

from __future__ import annotations

from .client import (
    CLOUDFLARE_PROVIDER,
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
from .cloudflare import CloudflareWorkersAIAdapter

__all__ = [
    "DEV_ECHO_MODEL",
    "DEV_ECHO_PROVIDER",
    "CLOUDFLARE_PROVIDER",
    "CloudflareWorkersAIAdapter",
    "NOMASK_PROVIDER",
    "GatewayError",
    "GatewayResult",
    "GatewayStreamDelta",
    "GatewayStreamItem",
    "ModelGateway",
    "ModelGatewayProtocol",
]
