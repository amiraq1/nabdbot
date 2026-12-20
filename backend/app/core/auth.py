"""Fail-closed request authentication for production JWT and explicit dev/test modes."""

from __future__ import annotations

from dataclasses import dataclass
import hmac

from fastapi import Depends, Request

from .config import Settings
from .errors import APIError
from .tokens import TokenValidationError, verify_access_token

_LOCALHOST_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Authenticated caller identity for the current request."""

    user_id: str
    auth_mode: str
    session_id: str | None = None


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def authenticate_request(request: Request, settings: Settings) -> AuthContext:
    """Authenticate without ever falling back from production JWT to dev auth."""
    auth_header = request.headers.get("authorization")
    jwt_mode = settings.app_env == "production" or (
        settings.app_env == "test" and bool(settings.jwt_secret)
    )
    if jwt_mode:
        if not auth_header:
            raise APIError(
                status_code=401,
                code="AUTH_MISSING_TOKEN",
                message="Authorization Bearer token is required.",
            )
        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise APIError(
                status_code=401,
                code="AUTH_INVALID_SCHEME",
                message="Authorization header must use the Bearer scheme.",
            )
        try:
            claims = verify_access_token(settings, token.strip())
        except TokenValidationError as exc:
            raise APIError(
                status_code=401,
                code="AUTH_INVALID_TOKEN",
                message="Invalid or expired access token.",
            ) from exc
        return AuthContext(
            user_id=str(claims["sub"]),
            session_id=str(claims["sid"]),
            auth_mode="jwt" if settings.app_env == "production" else "test-jwt",
        )

    if settings.dev_bearer_token is not None:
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
        message="Authentication is not configured.",
    )


def require_auth(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    """FastAPI dependency and session-revocation gate."""
    auth = authenticate_request(request, settings)
    if auth.session_id is not None:
        store = request.app.state.store
        if not store.is_session_active(user_id=auth.user_id, session_id=auth.session_id):
            raise APIError(
                status_code=401,
                code="AUTH_SESSION_REVOKED",
                message="Authenticated session is no longer active.",
            )
    return auth
