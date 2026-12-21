"""Offline foundation tests for Google OIDC verification and gateway streams."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import sys
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import Settings  # noqa: E402
from app.core.oidc import (  # noqa: E402
    GoogleOIDCClient,
    OIDCValidationError,
    pkce_s256,
)
from app.core.timings import load_timings  # noqa: E402
from app.modules.gateway.client import GatewayError, ModelGateway  # noqa: E402

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
CLIENT_ID = "offline-test-client"
NONCE = "nonce-for-offline-verification"


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _key_and_jwk(algorithm: str) -> tuple[Any, dict[str, Any]]:
    if algorithm == "RS256":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = private_key.public_key().public_numbers()
        jwk = {
            "kty": "RSA", "kid": "test-key", "use": "sig", "alg": algorithm,
            "n": _b64url_uint(public.n), "e": _b64url_uint(public.e),
        }
    else:
        private_key = ec.generate_private_key(ec.SECP256R1())
        public = private_key.public_key().public_numbers()
        jwk = {
            "kty": "EC", "crv": "P-256", "kid": "test-key", "use": "sig",
            "alg": algorithm, "x": _b64url_uint(public.x), "y": _b64url_uint(public.y),
        }
    return private_key, jwk


def _claims(**overrides: Any) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "iss": "https://accounts.google.com",
        "sub": "google-subject-123",
        "aud": CLIENT_ID,
        "exp": int(NOW.timestamp()) + 300,
        "iat": int(NOW.timestamp()),
        "nonce": NONCE,
        "email": "offline@example.test",
        "email_verified": True,
    }
    claims.update(overrides)
    return claims


def _client(jwk: dict[str, Any]) -> GoogleOIDCClient:
    async def load() -> dict[str, Any]:
        return {"keys": [jwk]}

    return GoogleOIDCClient(
        Settings(app_env="test", oidc_client_id=CLIENT_ID),
        jwks_loader=load,
        clock=lambda: NOW,
    )


def _signed_token(algorithm: str, private_key: Any, claims: dict[str, Any]) -> str:
    return jwt.encode(claims, private_key, algorithm=algorithm, headers={"kid": "test-key"})


@pytest.mark.parametrize("algorithm", ["RS256", "ES256"])
def test_verifies_google_id_tokens_offline_for_supported_algorithms(algorithm: str) -> None:
    private_key, jwk = _key_and_jwk(algorithm)
    client = _client(jwk)
    claims = _claims()
    async def verify() -> dict[str, Any]:
        return await client.verify_id_token(
            _signed_token(algorithm, private_key, claims),
            nonce_hash=hashlib.sha256(NONCE.encode()).hexdigest(),
        )

    verified = asyncio.run(verify())
    assert verified["sub"] == claims["sub"]
    assert verified["email"] == claims["email"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"nonce": "incorrect-nonce"},
        {"aud": "different-client"},
        {"iss": "https://accounts.example.invalid"},
        {"exp": int(NOW.timestamp())},
        {"email_verified": False},
    ],
    ids=["nonce", "audience", "issuer", "expired-exp", "unverified-email"],
)
def test_rejects_invalid_google_id_token_claims(overrides: dict[str, Any]) -> None:
    private_key, jwk = _key_and_jwk("RS256")
    client = _client(jwk)
    token = _signed_token("RS256", private_key, _claims(**overrides))
    async def verify() -> None:
        with pytest.raises(OIDCValidationError):
            await client.verify_id_token(
                token, nonce_hash=hashlib.sha256(NONCE.encode()).hexdigest()
            )

    asyncio.run(verify())


def test_pkce_s256_rfc7636_vector_and_validation() -> None:
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert pkce_s256(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    for invalid in ("short", "x" * 129, "a" * 42, "a" * 43 + "+"):
        with pytest.raises(OIDCValidationError):
            pkce_s256(invalid)


class _SlowByteStream(httpx.AsyncByteStream):
    async def __aiter__(self):
        yield b"data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n"
        await asyncio.sleep(0.08)
        yield b"data: [DONE]\n\n"

    async def aclose(self) -> None:
        return None


async def _gateway(stream: httpx.AsyncByteStream) -> ModelGateway:
    timings = load_timings(REPO_ROOT / "config" / "timings.json")
    gateway_timings = timings.model_gateway.model_copy(
        update={"max_retries": 0, "retry_delays_seconds": []}
    )
    timings = timings.model_copy(update={"model_gateway": gateway_timings})

    async def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=stream)

    return ModelGateway(
        Settings(app_env="test", nomask_api_key="offline-key"),
        timings,
        transport=httpx.MockTransport(handler),
    )


def test_slow_drip_stream_hits_total_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    # Keep the production total-deadline context semantics but shorten its duration
    # so this test is deterministic and fast; request timeout is separately longer.
    real_timeout = asyncio.timeout
    monkeypatch.setattr(
        "app.modules.gateway.client.asyncio.timeout",
        lambda _seconds: real_timeout(0.02),
    )
    async def run() -> None:
        gateway = await _gateway(_SlowByteStream())
        with pytest.raises(GatewayError) as caught:
            async for _ in gateway.stream_chat_reply(messages=[], mode="test"):
                pass
        assert caught.value.code == "GATEWAY_STREAM_TIMEOUT"

    asyncio.run(run())


def test_stream_byte_limit_cuts_off_cumulative_response() -> None:
    max_bytes = load_timings(REPO_ROOT / "config" / "timings.json").model_gateway.max_stream_output_bytes
    payload = b"data: " + b"x" * (max_bytes + 1) + b"\n\n"
    async def run() -> None:
        gateway = await _gateway(httpx.ByteStream(payload))
        with pytest.raises(GatewayError) as caught:
            async for _ in gateway.stream_chat_reply(messages=[], mode="test"):
                pass
        assert caught.value.code == "GATEWAY_STREAM_TOO_LARGE"

    asyncio.run(run())



def test_oidc_and_gateway_require_the_backend_proxy_for_real_networks() -> None:
    settings = Settings(app_env="test", oidc_client_id=CLIENT_ID, nomask_api_key="offline-key")
    oidc = GoogleOIDCClient(settings)
    timings = load_timings(REPO_ROOT / "config" / "timings.json")
    gateway = ModelGateway(settings, timings)

    with pytest.raises(OIDCValidationError, match="proxy is not configured"):
        oidc._proxy_options()
    with pytest.raises(GatewayError) as caught:
        gateway._proxy_options()
    assert caught.value.code == "GATEWAY_EGRESS_PROXY_MISSING"

    proxied = Settings(
        app_env="test",
        oidc_client_id=CLIENT_ID,
        nomask_api_key="offline-key",
        egress_proxy_url="http://egress-proxy-backend:3128",
    )
    assert GoogleOIDCClient(proxied)._proxy_options() == {
        "proxy": "http://egress-proxy-backend:3128"
    }
    assert ModelGateway(proxied, timings)._proxy_options() == {
        "proxy": "http://egress-proxy-backend:3128"
    }
