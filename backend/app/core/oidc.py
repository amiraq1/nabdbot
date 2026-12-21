"""Google ID-token verification with injectable HTTP/JWKS boundaries for offline tests."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
from typing import Any, Awaitable, Callable, Protocol

import httpx

from .config import Settings


_GOOGLE_ISSUERS = frozenset({"https://accounts.google.com", "accounts.google.com"})
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_MAX_ID_TOKEN_LENGTH = 8192


class OIDCValidationError(ValueError):
    """Google ID token or its claims failed validation."""


class OIDCProvider(Protocol):
    async def verify_id_token(self, token: str, *, nonce_hash: str) -> dict[str, Any]: ...


class GoogleOIDCClient:
    """Verifies Google-issued ID tokens; network access is limited to Google JWKS."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        jwks_loader: Callable[[], Awaitable[dict[str, Any]]] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.settings = settings
        self.transport = transport
        self.jwks_loader = jwks_loader or self._load_jwks
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._jwks_cache: dict[str, Any] | None = None

    def _proxy_options(self) -> dict[str, str]:
        if self.settings.egress_proxy_url:
            return {"proxy": self.settings.egress_proxy_url}
        if self.transport is None:
            raise OIDCValidationError("OIDC egress proxy is not configured")
        return {}

    async def verify_id_token(self, token: str, *, nonce_hash: str) -> dict[str, Any]:
        client_id = self.settings.google_web_client_id
        if not client_id:
            raise OIDCValidationError("Google Web client is not configured")
        if not isinstance(token, str) or not 1 <= len(token) <= _MAX_ID_TOKEN_LENGTH:
            raise OIDCValidationError("Google ID token is invalid")
        if not isinstance(nonce_hash, str) or not _SHA256_HEX.fullmatch(nonce_hash):
            raise OIDCValidationError("Google nonce challenge is invalid")

        try:
            import jwt

            header = jwt.get_unverified_header(token)
            kid = header.get("kid")
            if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid:
                raise OIDCValidationError("Unsupported Google signing algorithm or key id")
            jwks = await self.jwks_loader()
            keys = jwks.get("keys") if isinstance(jwks, dict) else None
            jwk = next(
                (
                    candidate
                    for candidate in keys or []
                    if isinstance(candidate, dict)
                    and candidate.get("kid") == kid
                    and candidate.get("kty") == "RSA"
                    and candidate.get("use", "sig") == "sig"
                    and candidate.get("alg", "RS256") == "RS256"
                ),
                None,
            )
            if jwk is None:
                raise OIDCValidationError("No trusted Google signing key matched the token")
            key = jwt.algorithms.get_default_algorithms()["RS256"].from_jwk(json.dumps(jwk))
            claims = jwt.decode(
                token,
                key=key,
                algorithms=["RS256"],
                issuer=sorted(_GOOGLE_ISSUERS),
                options={
                    "require": ["iss", "sub", "aud", "exp", "iat", "nonce", "email", "email_verified"],
                    "verify_aud": False,
                    "verify_exp": False,
                    "verify_iat": False,
                },
            )
        except OIDCValidationError:
            raise
        except Exception as exc:
            raise OIDCValidationError("Google ID token signature or claims are invalid") from exc

        if claims.get("iss") not in _GOOGLE_ISSUERS:
            raise OIDCValidationError("Google ID token issuer is invalid")
        audience = claims.get("aud")
        if not isinstance(audience, str) or not hmac.compare_digest(audience, client_id):
            raise OIDCValidationError("Google ID token audience is invalid")

        now = int(self.clock().timestamp())
        exp = claims.get("exp")
        iat = claims.get("iat")
        if isinstance(exp, bool) or not isinstance(exp, int) or exp <= now:
            raise OIDCValidationError("Google ID token is expired")
        if (
            isinstance(iat, bool)
            or not isinstance(iat, int)
            or iat > now + 60
            or iat < now - 86_400
        ):
            raise OIDCValidationError("Google ID token issued-at time is invalid")
        if exp - iat > 3600:
            raise OIDCValidationError("Google ID token lifetime is invalid")

        claim_nonce = claims.get("nonce")
        if not isinstance(claim_nonce, str) or not claim_nonce or not hmac.compare_digest(
            hashlib.sha256(claim_nonce.encode("utf-8")).hexdigest(), nonce_hash
        ):
            raise OIDCValidationError("Google ID token nonce does not match the challenge")
        if claims.get("email_verified") is not True:
            raise OIDCValidationError("Google account email is not verified")
        for field in ("sub", "email"):
            value = claims.get(field)
            if not isinstance(value, str) or not value.strip():
                raise OIDCValidationError(f"Google ID token {field} claim is invalid")
        return claims

    async def _load_jwks(self) -> dict[str, Any]:
        if self._jwks_cache is not None:
            return self._jwks_cache
        try:
            async with httpx.AsyncClient(
                transport=self.transport,
                timeout=httpx.Timeout(10.0),
                trust_env=False,
                follow_redirects=False,
                **self._proxy_options(),
            ) as client:
                response = await client.get(self.settings.oidc_jwks_uri)
                response.raise_for_status()
                body = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OIDCValidationError("Google JWKS fetch failed") from exc
        if not isinstance(body, dict) or not isinstance(body.get("keys"), list):
            raise OIDCValidationError("Google JWKS document is invalid")
        self._jwks_cache = body
        return body
