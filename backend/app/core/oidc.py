"""Google OIDC + PKCE client with injectable HTTP/JWKS boundaries for offline tests."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any, Awaitable, Callable, Protocol
from urllib.parse import urlencode

import httpx

from .config import Settings


class OIDCValidationError(ValueError):
    """OIDC authorization response or ID token failed validation."""


class OIDCProvider(Protocol):
    def authorization_url(
        self, *, state: str, nonce: str, redirect_uri: str, code_challenge: str
    ) -> str: ...

    async def exchange_code(
        self, *, code: str, redirect_uri: str, code_verifier: str, nonce_hash: str
    ) -> dict[str, Any]: ...


def pkce_s256(verifier: str) -> str:
    """Return RFC 7636 S256 code challenge for a validated verifier."""
    if not 43 <= len(verifier) <= 128 or any(
        ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
        for ch in verifier
    ):
        raise OIDCValidationError("PKCE verifier must be 43-128 unreserved characters")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class GoogleOIDCClient:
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

    def authorization_url(
        self, *, state: str, nonce: str, redirect_uri: str, code_challenge: str
    ) -> str:
        if not self.settings.oidc_client_id:
            raise OIDCValidationError("OIDC client is not configured")
        params = {
            "client_id": self.settings.oidc_client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
        return f"{self.settings.oidc_authorization_uri}?{urlencode(params)}"

    async def exchange_code(
        self, *, code: str, redirect_uri: str, code_verifier: str, nonce_hash: str
    ) -> dict[str, Any]:
        if not self.settings.oidc_client_id:
            raise OIDCValidationError("OIDC client is not configured")
        form = {
            "client_id": self.settings.oidc_client_id,
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }
        if self.settings.oidc_client_secret:
            form["client_secret"] = self.settings.oidc_client_secret
        try:
            async with httpx.AsyncClient(
                transport=self.transport,
                timeout=httpx.Timeout(10.0),
                trust_env=False,
                follow_redirects=False,
                **self._proxy_options(),
            ) as client:
                response = await client.post(self.settings.oidc_token_uri, data=form)
                response.raise_for_status()
                token_body = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OIDCValidationError("Google token exchange failed") from exc
        if not isinstance(token_body, dict) or not isinstance(token_body.get("id_token"), str):
            raise OIDCValidationError("Google token response did not include an ID token")
        claims = await self.verify_id_token(token_body["id_token"], nonce_hash=nonce_hash)
        return claims

    async def verify_id_token(self, token: str, *, nonce_hash: str) -> dict[str, Any]:
        try:
            import jwt

            header = jwt.get_unverified_header(token)
            alg = header.get("alg")
            kid = header.get("kid")
            if alg not in {"RS256", "ES256"} or not isinstance(kid, str):
                raise OIDCValidationError("Unsupported OIDC signing algorithm or key id")
            jwks = await self.jwks_loader()
            keys = jwks.get("keys") if isinstance(jwks, dict) else None
            jwk = next(
                (
                    candidate
                    for candidate in keys or []
                    if isinstance(candidate, dict)
                    and candidate.get("kid") == kid
                    and candidate.get("use", "sig") == "sig"
                    and candidate.get("alg", alg) == alg
                ),
                None,
            )
            if jwk is None:
                raise OIDCValidationError("No trusted OIDC signing key matched the token")
            algorithms = jwt.algorithms.get_default_algorithms()
            key = algorithms[alg].from_jwk(json.dumps(jwk))
            claims = jwt.decode(
                token,
                key=key,
                algorithms=[alg],
                audience=self.settings.oidc_client_id,
                issuer=["https://accounts.google.com", "accounts.google.com"],
                options={
                    "require": ["iss", "sub", "aud", "exp", "iat", "nonce", "email", "email_verified"],
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                },
            )
        except OIDCValidationError:
            raise
        except Exception as exc:
            raise OIDCValidationError("Google ID token signature or claims are invalid") from exc

        now = int(self.clock().timestamp())
        exp = claims.get("exp")
        iat = claims.get("iat")
        if isinstance(exp, bool) or not isinstance(exp, int) or exp <= now:
            raise OIDCValidationError("Google ID token is expired")
        if isinstance(iat, bool) or not isinstance(iat, int) or iat > now + 60 or iat < now - 86400:
            raise OIDCValidationError("Google ID token issued-at time is invalid")
        if exp - iat > 3600:
            raise OIDCValidationError("Google ID token lifetime is invalid")
        if isinstance(claims.get("aud"), list) and claims.get("azp") != self.settings.oidc_client_id:
            raise OIDCValidationError("Google ID token authorized party is invalid")
        claim_nonce = claims.get("nonce")
        if not isinstance(claim_nonce, str) or not hmac.compare_digest(
            hashlib.sha256(claim_nonce.encode("utf-8")).hexdigest(), nonce_hash
        ):
            raise OIDCValidationError("Google ID token nonce does not match the challenge")
        if claims.get("email_verified") is not True:
            raise OIDCValidationError("Google account email is not verified")
        for field in ("sub", "email"):
            if not isinstance(claims.get(field), str) or not claims[field].strip():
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
