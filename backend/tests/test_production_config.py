"""Fail-closed production mode and authentication regression tests."""

from __future__ import annotations

import secrets
import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fastapi import Request
from fastapi.testclient import TestClient
import pytest

from app.core.auth import authenticate_request
from app.core.config import Settings
from app.core.errors import APIError
from app.main import create_app
from app.modules.store import InMemoryStore, PostgresConfigurationError, PostgresStore


def _production_settings(**overrides: object) -> Settings:
    ephemeral_key = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    values: dict[str, object] = {
        "app_env": "production",
        "database_url": "postgresql://nabdbot_test_app:placeholder@127.0.0.1/nabdbot_test?sslmode=verify-full",
        "security_floor_admin_database_url": "postgresql://nabdbot_test_admin:placeholder@127.0.0.1/nabdbot_test?sslmode=verify-full",
        "google_web_client_id": "production-test-web-client",
        "jwt_secret": secrets.token_urlsafe(48),
        "nomask_api_key": "test-only-provider-key",
        "egress_proxy_url": "http://egress-proxy-backend:3128",
        "security_floor_private_key": base64.urlsafe_b64encode(ephemeral_key).decode().rstrip("="),
        "security_floor_key_id": "config-validation",
        "security_floor_min_version_code": 1,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def _request(authorization: str | None) -> Request:
    headers = [] if authorization is None else [(b"authorization", authorization.encode())]
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/v1/conversations",
            "headers": headers,
            "client": ("127.0.0.1", 54321),
            "scheme": "http",
        }
    )


def test_environment_defaults_to_production_and_missing_config_fails_startup() -> None:
    settings = Settings.from_env({})
    assert settings.app_env == "production"

    with pytest.raises(ValueError, match="Missing required production configuration"):
        with TestClient(create_app(settings=settings)):
            pass


def test_production_requires_google_web_client_id() -> None:
    settings = _production_settings(google_web_client_id=None)
    with pytest.raises(ValueError, match="GOOGLE_WEB_CLIENT_ID"):
        settings.validate_production()


@pytest.mark.parametrize(
    "missing_field",
    ["cloudflare_account_id", "cloudflare_api_token", "cloudflare_model_id"],
)
def test_cloudflare_selection_requires_all_explicit_provider_fields(missing_field: str) -> None:
    values: dict[str, object] = {
        "active_model_provider": "cloudflare",
        "cloudflare_account_id": "a" * 32,
        "cloudflare_api_token": "cloudflare-test-token",
        "cloudflare_model_id": "@cf/openai/gpt-oss-120b",
    }
    values[missing_field] = None
    env_names = {
        "cloudflare_account_id": "CLOUDFLARE_ACCOUNT_ID",
        "cloudflare_api_token": "CLOUDFLARE_API_TOKEN",
        "cloudflare_model_id": "CLOUDFLARE_MODEL_ID",
    }
    with pytest.raises(ValueError, match=env_names[missing_field]):
        Settings(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("cloudflare_account_id", "not-an-account-id", "CLOUDFLARE_ACCOUNT_ID"),
        ("cloudflare_model_id", "https://example.com", "CLOUDFLARE_MODEL_ID"),
        ("cloudflare_model_id", "@cf/openai/../secret", "CLOUDFLARE_MODEL_ID"),
    ],
)
def test_cloudflare_identifiers_fail_closed(
    field: str, value: str, message: str
) -> None:
    values: dict[str, object] = {
        "active_model_provider": "cloudflare",
        "cloudflare_account_id": "a" * 32,
        "cloudflare_api_token": "cloudflare-test-token",
        "cloudflare_model_id": "@cf/openai/gpt-oss-120b",
    }
    values[field] = value
    with pytest.raises(ValueError, match=message):
        Settings(**values)  # type: ignore[arg-type]


def test_cloudflare_environment_mapping_production_requirements_and_hidden_token() -> None:
    token = "cloudflare-production-test-token"
    settings = Settings.from_env(
        {
            "NABDBOT_ENV": "test",
            "NABDBOT_MODEL_PROVIDER": "cloudflare",
            "CLOUDFLARE_ACCOUNT_ID": "a" * 32,
            "CLOUDFLARE_API_TOKEN": token,
            "CLOUDFLARE_MODEL_ID": "@cf/openai/gpt-oss-120b",
        }
    )
    assert settings.effective_model_provider == "cloudflare"
    assert settings.model_quota_provider == "cloudflare"
    assert settings.model_quota_id == "gpt-oss-120b"
    assert token not in repr(settings)

    production = _production_settings(
        active_model_provider="cloudflare",
        nomask_api_key=None,
        cloudflare_account_id="a" * 32,
        cloudflare_api_token=token,
        cloudflare_model_id="@cf/openai/gpt-oss-120b",
    )
    production.validate_production()


def test_http_422_and_logs_do_not_reflect_cloudflare_api_token(caplog: pytest.LogCaptureFixture) -> None:
    token = "never-reflect-cloudflare-token"
    settings = Settings(
        app_env="test",
        active_model_provider="cloudflare",
        cloudflare_account_id="a" * 32,
        cloudflare_api_token=token,
        cloudflare_model_id="@cf/openai/gpt-oss-120b",
        egress_proxy_url="http://egress-proxy-backend:3128",
    )
    with TestClient(create_app(settings=settings, store=InMemoryStore())) as client:
        response = client.post(
            "/v1/auth/oidc/start",
            json={"CLOUDFLARE_API_TOKEN": token},
        )
    assert response.status_code == 422
    assert token not in response.text
    assert token not in caplog.text


@pytest.mark.parametrize(
    "value",
    [
        "http://egress-proxy-worker:3129",
        "http://egress-proxy-backend:3129",
        "https://egress-proxy-backend:3128",
        "http://user:secret@egress-proxy-backend:3128",
        "http://egress-proxy-backend:3128/extra",
    ],
)
def test_backend_proxy_url_must_select_its_dedicated_listener(value: str) -> None:
    with pytest.raises(ValueError, match="NABDBOT_EGRESS_PROXY_URL"):
        Settings(egress_proxy_url=value)


def test_production_requires_the_backend_egress_proxy() -> None:
    settings = _production_settings(egress_proxy_url=None)
    with pytest.raises(ValueError, match="NABDBOT_EGRESS_PROXY_URL"):
        settings.validate_production()


def test_production_rejects_development_authentication_configuration() -> None:
    for overrides in (
        {"dev_bearer_token": "legacy-dev-token"},
        {"allow_localhost_dev_no_auth": True},
    ):
        settings = _production_settings(**overrides)
        with pytest.raises(ValueError, match="Development authentication settings are forbidden"):
            with TestClient(create_app(settings=settings)):
                pass


def test_production_never_accepts_dev_token_or_localhost_bypass() -> None:
    settings = _production_settings(
        dev_bearer_token="legacy-dev-token",
        allow_localhost_dev_no_auth=True,
    )
    with pytest.raises(APIError) as missing:
        authenticate_request(_request(None), settings)
    assert missing.value.status_code == 401
    assert missing.value.code == "AUTH_MISSING_TOKEN"

    with pytest.raises(APIError) as rejected:
        authenticate_request(_request("Bearer legacy-dev-token"), settings)
    assert rejected.value.status_code == 401
    assert rejected.value.code == "AUTH_INVALID_TOKEN"


def test_production_rejects_in_memory_store_at_startup() -> None:
    settings = _production_settings()
    with pytest.raises(PostgresConfigurationError, match="Production mode requires PostgresStore"):
        with TestClient(create_app(settings=settings, store=InMemoryStore())):
            pass


@pytest.mark.parametrize("sslmode", ["disable", "allow", "prefer", None])
def test_production_rejects_postgres_dsn_without_strict_tls(sslmode: str | None) -> None:
    suffix = f"?sslmode={sslmode}" if sslmode is not None else ""
    settings = _production_settings(
        database_url=f"postgresql://nabdbot_test_app:placeholder@127.0.0.1/nabdbot_test{suffix}"
    )
    with pytest.raises(ValueError, match="sslmode"):
        settings.validate_production()


@pytest.mark.parametrize("sslmode", ["require", "verify-ca", "verify-full"])
def test_production_accepts_strict_postgres_tls_modes(sslmode: str) -> None:
    settings = _production_settings(
        database_url=(
            "postgresql://nabdbot_test_app:placeholder@127.0.0.1/"
            f"nabdbot_test?sslmode={sslmode}"
        )
    )
    settings.validate_production()


def test_postgres_store_enforces_production_tls_for_its_actual_dsn() -> None:
    insecure_store = PostgresStore(
        "postgresql://nabdbot_test_app:placeholder@127.0.0.1/nabdbot_test?sslmode=disable"
    )
    with pytest.raises(PostgresConfigurationError, match="sslmode"):
        insecure_store.enforce_production_tls()

    secure_store = PostgresStore(
        "postgresql://nabdbot_test_app:placeholder@127.0.0.1/nabdbot_test?sslmode=verify-full"
    )
    secure_store.enforce_production_tls()
    assert secure_store._require_tls is True


@pytest.mark.parametrize(
    "secret",
    ["a" * 32, "01234567890123456789012345678901", "abcd" * 8],
)
def test_production_rejects_low_entropy_jwt_secrets(secret: str) -> None:
    settings = _production_settings(jwt_secret=secret)
    with pytest.raises(ValueError, match="high-entropy"):
        settings.validate_production()


@pytest.mark.parametrize(
    "placeholder",
    ["changeme", "secret", "password", "example", "default", "dev-token"],
)
def test_production_rejects_placeholder_jwt_secrets(placeholder: str) -> None:
    settings = _production_settings(
        jwt_secret=f"{secrets.token_urlsafe(48)}-{placeholder}-not-for-production"
    )
    with pytest.raises(ValueError, match="high-entropy"):
        settings.validate_production()


def test_production_accepts_high_entropy_random_jwt_secret() -> None:
    settings = _production_settings(jwt_secret=secrets.token_urlsafe(48))
    settings.validate_production()


def test_security_floor_manifest_ttl_env_override_is_bounded_and_fail_closed() -> None:
    assert Settings.from_env({}).security_floor_manifest_ttl_seconds is None
    for value in ("1", "86400"):
        assert Settings.from_env({"NABDBOT_SECURITY_FLOOR_TTL_SECONDS": value}).security_floor_manifest_ttl_seconds == int(value)
    for value in ("", "0", "-1", "+1", "86401", "one", "١"):
        with pytest.raises(ValueError, match="TTL"):
            Settings.from_env({"NABDBOT_SECURITY_FLOOR_TTL_SECONDS": value})


@pytest.mark.parametrize("value", [0, -1, 86401, True])
def test_security_floor_manifest_ttl_direct_config_fails_closed(value: object) -> None:
    with pytest.raises(ValueError, match="TTL"):
        Settings(security_floor_manifest_ttl_seconds=value)  # type: ignore[arg-type]


def test_trusted_proxy_cidrs_default_empty_and_parse_from_environment() -> None:
    assert Settings.from_env({}).trusted_proxy_cidrs == ()
    settings = Settings.from_env(
        {"NABDBOT_TRUSTED_PROXY_CIDRS": "10.0.0.7/24, 2001:db8::1/64,10.0.0.0/24"}
    )
    assert settings.trusted_proxy_cidrs == ("10.0.0.0/24", "2001:db8::/64")


def test_trusted_proxy_cidrs_reject_invalid_networks() -> None:
    with pytest.raises(ValueError, match="TRUSTED_PROXY_CIDRS"):
        Settings.from_env({"NABDBOT_TRUSTED_PROXY_CIDRS": "10.0.0.0/24,not-an-ip"})
