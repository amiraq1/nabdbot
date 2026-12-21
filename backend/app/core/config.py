"""Validated runtime configuration for Nabdbot backend."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import math
import os
from pathlib import Path
import re
from typing import Mapping
from urllib.parse import parse_qsl, urlparse

DEFAULT_NOMASK_MODEL = "solar-mini-4-5"
DEFAULT_NOMASK_BASE_URL = "https://api.nomask.ai/v1"
DEFAULT_DEV_USER_ID = "00000000-0000-4000-8000-000000000001"
DEFAULT_GOOGLE_ISSUER = "https://accounts.google.com"
DEFAULT_GOOGLE_JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs"
DEFAULT_GOOGLE_AUTHORIZATION_URI = "https://accounts.google.com/o/oauth2/v2/auth"
DEFAULT_GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"
DEFAULT_EGRESS_PROXY_URL = "http://egress-proxy-backend:3128"
_CLOUDFLARE_ACCOUNT_ID_RE = re.compile(r"[0-9a-fA-F]{32}\Z")
_CLOUDFLARE_MODEL_ID_RE = re.compile(r"@cf/[A-Za-z0-9._/-]{1,190}\Z")
BACKEND_EGRESS_HOSTS = frozenset(
    {
        "accounts.google.com",
        "api.cloudflare.com",
        "api.nomask.ai",
        "oauth2.googleapis.com",
        "www.googleapis.com",
    }
)

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_ALLOWED_ENVS = frozenset({"production", "development", "test"})


def _repo_root() -> Path:
    # backend/app/core/config.py -> parents[3] is repo root
    return Path(__file__).resolve().parents[3]


def _clean_optional(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _parse_security_floor_ttl(value: str | None) -> int | None:
    if value is None:
        return None
    raw = value.strip()
    if not raw or not raw.isascii() or not raw.isdecimal():
        raise ValueError("NABDBOT_SECURITY_FLOOR_TTL_SECONDS must be a bounded positive integer")
    parsed = int(raw)
    if not 1 <= parsed <= 86_400:
        raise ValueError("NABDBOT_SECURITY_FLOOR_TTL_SECONDS must be between 1 and 86400")
    return parsed


def _parse_bool_flag(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in _TRUE_VALUES


def _parse_redirect_uris(value: str | None) -> tuple[str, ...]:
    if value is None:
        return ()
    return tuple(dict.fromkeys(item.strip() for item in value.split(",") if item.strip()))


def _parse_trusted_proxy_cidrs(value: str | None) -> tuple[str, ...]:
    if value is None or not value.strip():
        return ()
    networks: list[str] = []
    for item in value.split(","):
        raw = item.strip()
        if not raw:
            continue
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ValueError("NABDBOT_TRUSTED_PROXY_CIDRS must contain valid IP networks") from exc
        normalized = str(network)
        if normalized not in networks:
            networks.append(normalized)
    return tuple(networks)


def _validate_egress_proxy_url(value: str) -> None:
    """Require the dedicated in-network backend CONNECT listener, never an env proxy."""
    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("NABDBOT_EGRESS_PROXY_URL is malformed") from exc
    if (
        parsed.scheme != "http"
        or parsed.hostname != "egress-proxy-backend"
        or port != 3128
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "NABDBOT_EGRESS_PROXY_URL must be http://egress-proxy-backend:3128 with no credentials or path"
        )


def _require_approved_https_endpoint(name: str, value: str) -> None:
    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{name} must be an approved HTTPS endpoint on port 443") from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname not in BACKEND_EGRESS_HOSTS
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError(f"{name} must be an approved HTTPS endpoint on port 443")


_PRODUCTION_POSTGRES_SSLMODES = frozenset({"require", "verify-ca", "verify-full"})
_WEAK_JWT_PLACEHOLDERS = (
    "changeme",
    "secret",
    "password",
    "example",
    "default",
    "devtoken",
)


def validate_production_postgres_dsn(database_url: str | None) -> None:
    """Require an explicit encrypted PostgreSQL transport in production."""
    if not database_url:
        raise ValueError("NABDBOT_DATABASE_URL is required")
    parsed = urlparse(database_url)
    if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
        raise ValueError("NABDBOT_DATABASE_URL must be a PostgreSQL DSN")
    sslmodes = [
        value.strip().lower()
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        if key.casefold() == "sslmode"
    ]
    if len(sslmodes) != 1 or sslmodes[0] not in _PRODUCTION_POSTGRES_SSLMODES:
        raise ValueError(
            "NABDBOT_DATABASE_URL must set sslmode to require, verify-ca, or verify-full in production"
        )


def _is_strong_production_jwt_secret(secret: str) -> bool:
    if len(secret) < 32:
        return False
    normalized = "".join(char for char in secret.casefold() if char.isalnum())
    if any(placeholder in normalized for placeholder in _WEAK_JWT_PLACEHOLDERS):
        return False

    counts: dict[str, int] = {}
    for char in secret:
        counts[char] = counts.get(char, 0) + 1
    if len(counts) < 12:
        return False
    entropy = -sum(
        (count / len(secret)) * math.log2(count / len(secret))
        for count in counts.values()
    )
    if entropy < 3.5:
        return False

    for alphabet in ("0123456789", "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"):
        if any(
            sequence in secret or sequence[::-1] in secret
            for start in range(len(alphabet) - 7)
            for sequence in (alphabet[start : start + 8],)
        ):
            return False
    return True


@dataclass(frozen=True, slots=True)
class Settings:
    """Runtime settings; production is the secure default."""

    nomask_api_key: str | None = None
    nomask_model: str = DEFAULT_NOMASK_MODEL
    nomask_base_url: str = DEFAULT_NOMASK_BASE_URL
    active_model_provider: str | None = None
    cloudflare_account_id: str | None = None
    cloudflare_api_token: str | None = field(default=None, repr=False)
    cloudflare_model_id: str | None = None
    dev_bearer_token: str | None = None
    allow_localhost_dev_no_auth: bool = False
    dev_user_id: str = DEFAULT_DEV_USER_ID
    app_env: str = "production"
    database_url: str | None = None
    security_floor_admin_database_url: str | None = None
    oidc_issuer: str = DEFAULT_GOOGLE_ISSUER
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    oidc_jwks_uri: str = DEFAULT_GOOGLE_JWKS_URI
    oidc_authorization_uri: str = DEFAULT_GOOGLE_AUTHORIZATION_URI
    oidc_token_uri: str = DEFAULT_GOOGLE_TOKEN_URI
    oidc_redirect_uris: tuple[str, ...] = ()
    egress_proxy_url: str | None = None
    jwt_secret: str | None = None
    jwt_issuer: str = "nabdbot-api"
    jwt_audience: str = "nabdbot-client"
    security_floor_private_key: str | None = None
    security_floor_key_id: str | None = None
    security_floor_min_version_code: int | None = None
    security_floor_manifest_ttl_seconds: int | None = None
    trusted_proxy_cidrs: tuple[str, ...] = ()
    timings_path: Path = _repo_root() / "config" / "timings.json"

    def __post_init__(self) -> None:
        normalized = self.app_env.strip().lower()
        if normalized not in _ALLOWED_ENVS:
            raise ValueError("NABDBOT_ENV must be production, development, or test")
        object.__setattr__(self, "app_env", normalized)
        selected_provider = _clean_optional(self.active_model_provider)
        if selected_provider is not None:
            selected_provider = selected_provider.lower()
            if selected_provider not in {"nomask", "cloudflare", "dev-echo"}:
                raise ValueError(
                    "NABDBOT_MODEL_PROVIDER must be nomask, cloudflare, or dev-echo"
                )
            object.__setattr__(self, "active_model_provider", selected_provider)
        object.__setattr__(
            self, "cloudflare_account_id", _clean_optional(self.cloudflare_account_id)
        )
        object.__setattr__(
            self, "cloudflare_api_token", _clean_optional(self.cloudflare_api_token)
        )
        object.__setattr__(self, "cloudflare_model_id", _clean_optional(self.cloudflare_model_id))
        if selected_provider == "cloudflare":
            missing_cloudflare = [
                name
                for name, value in (
                    ("CLOUDFLARE_ACCOUNT_ID", self.cloudflare_account_id),
                    ("CLOUDFLARE_API_TOKEN", self.cloudflare_api_token),
                    ("CLOUDFLARE_MODEL_ID", self.cloudflare_model_id),
                )
                if not value
            ]
            if missing_cloudflare:
                raise ValueError(
                    "Cloudflare Workers AI selected but required configuration is missing: "
                    + ", ".join(missing_cloudflare)
                )
            if not _CLOUDFLARE_ACCOUNT_ID_RE.fullmatch(self.cloudflare_account_id or ""):
                raise ValueError("CLOUDFLARE_ACCOUNT_ID must be a 32-character hexadecimal ID")
            if not _CLOUDFLARE_MODEL_ID_RE.fullmatch(self.cloudflare_model_id or ""):
                raise ValueError("CLOUDFLARE_MODEL_ID must be a Cloudflare @cf model ID")
            if "//" in (self.cloudflare_model_id or "") or "/../" in (
                f"/{self.cloudflare_model_id or ''}/"
            ):
                raise ValueError("CLOUDFLARE_MODEL_ID contains an invalid path segment")
        if self.egress_proxy_url is not None:
            _validate_egress_proxy_url(self.egress_proxy_url)
        ttl = self.security_floor_manifest_ttl_seconds
        if ttl is not None and (
            isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= 86_400
        ):
            raise ValueError("Security floor manifest TTL must be between 1 and 86400 seconds")
        if self.database_url:
            parsed = urlparse(self.database_url)
            if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
                raise ValueError("NABDBOT_DATABASE_URL must be a PostgreSQL DSN")
        object.__setattr__(
            self,
            "trusted_proxy_cidrs",
            _parse_trusted_proxy_cidrs(",".join(self.trusted_proxy_cidrs)),
        )

    @property
    def effective_model_provider(self) -> str:
        """Return the explicitly selected provider or the legacy dev-echo/NoMask mode."""
        if self.active_model_provider is not None:
            return self.active_model_provider
        return "nomask" if self.nomask_api_key else "dev-echo"

    @property
    def model_quota_provider(self) -> str:
        """Use the selected provider for quotas, retaining NoMask's legacy default key."""
        return self.active_model_provider or "nomask"

    @property
    def model_quota_id(self) -> str:
        """Return the provider model identifier used by the quota registry."""
        if self.active_model_provider == "cloudflare":
            # The registry stores the model slug (for example gpt-oss-120b),
            # while the API request requires Cloudflare's full @cf/... ID.
            return (self.cloudflare_model_id or "").rsplit("/", 1)[-1]
        return self.nomask_model

    def validate_production(self) -> None:
        """Fail startup unless production has its required database/auth/provider config."""
        if self.app_env != "production":
            return
        required = {
            "NABDBOT_DATABASE_URL": self.database_url,
            "NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL": self.security_floor_admin_database_url,
            "NABDBOT_OIDC_CLIENT_ID": self.oidc_client_id,
            "NABDBOT_EGRESS_PROXY_URL": self.egress_proxy_url,
            "NABDBOT_JWT_SECRET": self.jwt_secret,
        }
        provider = self.effective_model_provider
        if provider == "nomask":
            required["NOMASK_API_KEY"] = self.nomask_api_key
        elif provider == "cloudflare":
            required.update(
                {
                    "CLOUDFLARE_ACCOUNT_ID": self.cloudflare_account_id,
                    "CLOUDFLARE_API_TOKEN": self.cloudflare_api_token,
                    "CLOUDFLARE_MODEL_ID": self.cloudflare_model_id,
                }
            )
        else:
            required["NABDBOT_MODEL_PROVIDER"] = None
        missing = sorted(name for name, value in required.items() if not value)
        if not self.oidc_redirect_uris:
            missing.append("NABDBOT_OIDC_REDIRECT_URIS")
        if missing:
            raise ValueError("Missing required production configuration: " + ", ".join(missing))
        if self.allow_localhost_dev_no_auth or self.dev_bearer_token:
            raise ValueError("Development authentication settings are forbidden in production")
        if len(self.jwt_secret or "") < 32:
            raise ValueError("NABDBOT_JWT_SECRET must contain at least 32 characters")
        if not _is_strong_production_jwt_secret(self.jwt_secret or ""):
            raise ValueError(
                "NABDBOT_JWT_SECRET must be high-entropy and must not contain a placeholder"
            )
        validate_production_postgres_dsn(self.database_url)
        validate_production_postgres_dsn(self.security_floor_admin_database_url)
        if provider == "nomask":
            _require_approved_https_endpoint("NOMASK_BASE_URL", self.nomask_base_url)
        elif provider == "cloudflare":
            _require_approved_https_endpoint(
                "CLOUDFLARE_API_URL", "https://api.cloudflare.com"
            )
        for name, uri in (
            ("NABDBOT_OIDC_JWKS_URI", self.oidc_jwks_uri),
            ("NABDBOT_OIDC_AUTHORIZATION_URI", self.oidc_authorization_uri),
            ("NABDBOT_OIDC_TOKEN_URI", self.oidc_token_uri),
        ):
            _require_approved_https_endpoint(name, uri)
        if self.oidc_issuer not in {"https://accounts.google.com", "accounts.google.com"}:
            raise ValueError("NABDBOT_OIDC_ISSUER must identify Google Accounts")
        if not self.security_floor_private_key or not self.security_floor_key_id:
            raise ValueError("NABDBOT_SECURITY_FLOOR_PRIVATE_KEY and NABDBOT_SECURITY_FLOOR_KEY_ID are required")
        from app.core.security_floor import load_signer
        load_signer(self.security_floor_private_key, self.security_floor_key_id,
                    self.security_floor_min_version_code, production=True)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        source = os.environ if env is None else env
        raw_timings = _clean_optional(source.get("NABDBOT_TIMINGS_PATH"))
        timings_path = (
            Path(raw_timings)
            if raw_timings is not None
            else _repo_root() / "config" / "timings.json"
        )
        return cls(
            nomask_api_key=_clean_optional(source.get("NOMASK_API_KEY")),
            nomask_model=_clean_optional(source.get("NOMASK_MODEL")) or DEFAULT_NOMASK_MODEL,
            nomask_base_url=(
                _clean_optional(source.get("NOMASK_BASE_URL")) or DEFAULT_NOMASK_BASE_URL
            ).rstrip("/"),
            active_model_provider=_clean_optional(source.get("NABDBOT_MODEL_PROVIDER")),
            cloudflare_account_id=_clean_optional(source.get("CLOUDFLARE_ACCOUNT_ID")),
            cloudflare_api_token=_clean_optional(source.get("CLOUDFLARE_API_TOKEN")),
            cloudflare_model_id=_clean_optional(source.get("CLOUDFLARE_MODEL_ID")),
            dev_bearer_token=_clean_optional(source.get("NABDBOT_DEV_TOKEN")),
            allow_localhost_dev_no_auth=_parse_bool_flag(
                source.get("NABDBOT_ALLOW_LOCALHOST_DEV")
            ),
            dev_user_id=_clean_optional(source.get("NABDBOT_DEV_USER_ID")) or DEFAULT_DEV_USER_ID,
            app_env=_clean_optional(source.get("NABDBOT_ENV")) or "production",
            database_url=_clean_optional(source.get("NABDBOT_DATABASE_URL")),
            security_floor_admin_database_url=_clean_optional(source.get("NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL")),
            oidc_issuer=_clean_optional(source.get("NABDBOT_OIDC_ISSUER")) or DEFAULT_GOOGLE_ISSUER,
            oidc_client_id=_clean_optional(source.get("NABDBOT_OIDC_CLIENT_ID")),
            oidc_client_secret=_clean_optional(source.get("NABDBOT_OIDC_CLIENT_SECRET")),
            oidc_jwks_uri=_clean_optional(source.get("NABDBOT_OIDC_JWKS_URI")) or DEFAULT_GOOGLE_JWKS_URI,
            oidc_authorization_uri=(
                _clean_optional(source.get("NABDBOT_OIDC_AUTHORIZATION_URI"))
                or DEFAULT_GOOGLE_AUTHORIZATION_URI
            ),
            oidc_token_uri=_clean_optional(source.get("NABDBOT_OIDC_TOKEN_URI")) or DEFAULT_GOOGLE_TOKEN_URI,
            oidc_redirect_uris=_parse_redirect_uris(source.get("NABDBOT_OIDC_REDIRECT_URIS")),
            egress_proxy_url=_clean_optional(source.get("NABDBOT_EGRESS_PROXY_URL")),
            jwt_secret=_clean_optional(source.get("NABDBOT_JWT_SECRET")),
            jwt_issuer=_clean_optional(source.get("NABDBOT_JWT_ISSUER")) or "nabdbot-api",
            jwt_audience=_clean_optional(source.get("NABDBOT_JWT_AUDIENCE")) or "nabdbot-client",
            security_floor_private_key=_clean_optional(source.get("NABDBOT_SECURITY_FLOOR_PRIVATE_KEY")),
            security_floor_key_id=_clean_optional(source.get("NABDBOT_SECURITY_FLOOR_KEY_ID")),
            security_floor_min_version_code=(int(source["NABDBOT_SECURITY_FLOOR_MIN_VERSION_CODE"])
                if source.get("NABDBOT_SECURITY_FLOOR_MIN_VERSION_CODE", "").strip().isdigit() else None),
            security_floor_manifest_ttl_seconds=_parse_security_floor_ttl(
                source.get("NABDBOT_SECURITY_FLOOR_TTL_SECONDS")
            ),
            trusted_proxy_cidrs=_parse_trusted_proxy_cidrs(
                source.get("NABDBOT_TRUSTED_PROXY_CIDRS")
            ),
            timings_path=timings_path,
        )
