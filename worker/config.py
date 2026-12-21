"""Validated configuration for the isolated PostgreSQL worker process."""

from __future__ import annotations

from dataclasses import dataclass
import os
import socket
from typing import Mapping
from urllib.parse import parse_qs, urlparse

_ALLOWED_ENVS = frozenset({"production", "development", "test"})
DEFAULT_EGRESS_PROXY_URL = "http://egress-proxy-worker:3129"


def _validate_egress_proxy_url(value: str) -> None:
    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("NABDBOT_WORKER_EGRESS_PROXY_URL is malformed") from exc
    if (
        parsed.scheme != "http"
        or parsed.hostname != "egress-proxy-worker"
        or port != 3129
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "NABDBOT_WORKER_EGRESS_PROXY_URL must be http://egress-proxy-worker:3129 with no credentials or path"
        )


def _float_value(source: Mapping[str, str], name: str, default: float) -> float:
    raw = source.get(name)
    try:
        value = default if raw is None or not raw.strip() else float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be numeric") from exc
    return value


def _int_value(source: Mapping[str, str], name: str, default: int) -> int:
    raw = source.get(name)
    try:
        value = default if raw is None or not raw.strip() else int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    return value


@dataclass(frozen=True, slots=True)
class WorkerSettings:
    """Worker connection and bounded polling parameters."""

    database_url: str
    worker_id: str
    app_env: str = "production"
    egress_proxy_url: str | None = None
    poll_seconds: float = 1.0
    batch_size: int = 25
    lease_seconds: int = 60
    connect_timeout: int = 5

    def __post_init__(self) -> None:
        normalized = self.app_env.strip().lower()
        if normalized not in _ALLOWED_ENVS:
            raise ValueError("NABDBOT_ENV must be production, development, or test")
        object.__setattr__(self, "app_env", normalized)
        if self.egress_proxy_url is not None:
            _validate_egress_proxy_url(self.egress_proxy_url)
        parsed = urlparse(self.database_url)
        if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
            raise ValueError("NABDBOT_WORKER_DATABASE_URL must be a PostgreSQL DSN")
        if (
            not self.worker_id
            or len(self.worker_id) > 128
            or any(not 0x21 <= ord(char) <= 0x7E for char in self.worker_id)
        ):
            raise ValueError("NABDBOT_WORKER_ID must be 1-128 ASCII characters")
        if not 0.1 <= self.poll_seconds <= 60:
            raise ValueError("NABDBOT_WORKER_POLL_SECONDS must be between 0.1 and 60")
        if not 1 <= self.batch_size <= 100:
            raise ValueError("NABDBOT_WORKER_BATCH_SIZE must be between 1 and 100")
        if not 1 <= self.lease_seconds <= 3600:
            raise ValueError("NABDBOT_WORKER_LEASE_SECONDS must be between 1 and 3600")
        if not 1 <= self.connect_timeout <= 30:
            raise ValueError("NABDBOT_WORKER_CONNECT_TIMEOUT must be between 1 and 30")
        if normalized == "production":
            ssl_modes = parse_qs(parsed.query, keep_blank_values=True).get("sslmode", [])
            if len(ssl_modes) != 1 or ssl_modes[0] not in {"require", "verify-ca", "verify-full"}:
                raise ValueError(
                    "Production worker database DSN requires sslmode=require, verify-ca, or verify-full"
                )
            if not self.egress_proxy_url:
                raise ValueError("NABDBOT_WORKER_EGRESS_PROXY_URL is required in production")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "WorkerSettings":
        source = os.environ if env is None else env
        database_url = source.get("NABDBOT_WORKER_DATABASE_URL", "").strip()
        if not database_url:
            raise ValueError("NABDBOT_WORKER_DATABASE_URL is required")
        worker_id = source.get("NABDBOT_WORKER_ID", "").strip()
        if not worker_id:
            worker_id = f"{socket.gethostname()}:{os.getpid()}"
        app_env = source.get("NABDBOT_ENV", "production").strip() or "production"
        return cls(
            database_url=database_url,
            worker_id=worker_id,
            app_env=app_env,
            egress_proxy_url=(
                source.get("NABDBOT_WORKER_EGRESS_PROXY_URL", "").strip() or None
            ),
            poll_seconds=_float_value(source, "NABDBOT_WORKER_POLL_SECONDS", 1.0),
            batch_size=_int_value(source, "NABDBOT_WORKER_BATCH_SIZE", 25),
            lease_seconds=_int_value(source, "NABDBOT_WORKER_LEASE_SECONDS", 60),
            connect_timeout=_int_value(source, "NABDBOT_WORKER_CONNECT_TIMEOUT", 5),
        )
