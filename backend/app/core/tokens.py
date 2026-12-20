"""Short-lived signed access JWT helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
import uuid

from .config import Settings


class TokenValidationError(ValueError):
    """An access or identity token failed validation."""


def issue_access_token(
    settings: Settings,
    *,
    user_id: str,
    session_id: str,
    ttl_seconds: int,
    now: datetime | None = None,
) -> str:
    if not settings.jwt_secret:
        raise TokenValidationError("JWT signing key is not configured")
    import jwt

    issued = int((now or datetime.now(timezone.utc)).timestamp())
    return jwt.encode(
        {
            "sub": str(user_id),
            "sid": str(session_id),
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": issued,
            "exp": issued + ttl_seconds,
            "jti": str(uuid.uuid4()),
        },
        settings.jwt_secret,
        algorithm="HS256",
    )


def verify_access_token(
    settings: Settings,
    token: str,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    if not settings.jwt_secret:
        raise TokenValidationError("JWT signing key is not configured")
    import jwt

    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=["HS256"],
            audience=settings.jwt_audience,
            issuer=settings.jwt_issuer,
            options={"require": ["sub", "sid", "iat", "exp", "iss", "aud"]},
            leeway=0,
        )
        uuid.UUID(str(claims["sub"]))
        uuid.UUID(str(claims["sid"]))
        issued_at = claims["iat"]
        expires_at = claims["exp"]
        current = int((now or datetime.now(timezone.utc)).timestamp())
        if isinstance(issued_at, bool) or not isinstance(issued_at, int):
            raise TokenValidationError("Invalid iat claim")
        if isinstance(expires_at, bool) or not isinstance(expires_at, int):
            raise TokenValidationError("Invalid exp claim")
        if issued_at > current or expires_at <= current:
            raise TokenValidationError("Access token is expired or not yet valid")
        return claims
    except TokenValidationError:
        raise
    except Exception as exc:
        raise TokenValidationError("Access token validation failed") from exc
