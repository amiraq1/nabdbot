"""Development authentication dependency for FastAPI Slice 1.

WARNING: This is NOT production authentication. It provides a dev bearer token
(`NABDBOT_DEV_TOKEN`) or an explicit localhost-only dev bypass
(`NABDBOT_ALLOW_LOCALHOST_DEV=true`) for Slice 1 local/CI testing.
Production authentication (Google OIDC + PKCE, JWKS/nonce validation, and
DB-backed session/refresh rotation) will replace this module next.
"""

from __future__ import annotations

from dataclasses import dataclass
import hmac

from fastapi import Depends, Request

from .config import Settings
from .errors import APIError

_LOCALHOST_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Authenticated caller identity for the current request."""

    user_id: str
    auth_mode: str


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def authenticate_request(request: Request, settings: Settings) -> AuthContext:
    """Authenticate an HTTP request using dev bearer token or explicit localhost mode."""
    if settings.dev_bearer_token is not None:
        auth_header = request.headers.get("authorization")
        if not auth_header:
            raise APIError(
                status_code=401,
                code="AUTH_MISSING_TOKEN",
                message="Authorization Bearer token is required.",
            )
        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise APIError(
                status_code=401,
                code="AUTH_INVALID_SCHEME",
                message="Authorization header must use the Bearer scheme.",
            )
        if not hmac.compare_digest(token.strip(), settings.dev_bearer_token):
            raise APIError(
                status_code=401,
                code="AUTH_INVALID_TOKEN",
                message="Invalid bearer token.",
            )
        return AuthContext(user_id=settings.dev_user_id, auth_mode="dev-bearer")

    if settings.allow_localhost_dev_no_auth:
        if request.headers.get("x-forwarded-for"):
            raise APIError(
                status_code=401,
                code="AUTH_PROXY_REJECTED_IN_DEV_MODE",
                message="Localhost dev mode rejects proxied requests without a bearer token.",
            )
        client_host = request.client.host if request.client else None
        if client_host not in _LOCALHOST_HOSTS:
            raise APIError(
                status_code=401,
                code="AUTH_LOCALHOST_ONLY",
                message="Unauthenticated dev mode is restricted to explicit localhost clients.",
            )
        return AuthContext(user_id=settings.dev_user_id, auth_mode="dev-localhost")

    raise APIError(
        status_code=401,
        code="AUTH_NOT_CONFIGURED",
        message="Authentication failed: NABDBOT_DEV_TOKEN is unset and localhost dev mode is disabled.",
    )


def require_auth(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    """FastAPI dependency enforcing Slice 1 dev authentication."""
    return authenticate_request(request, settings)
