"""Environment configuration loader for Nabdbot backend (Slice 1 dev)."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Mapping

DEFAULT_NOMASK_MODEL = "solar-mini-4-5"
DEFAULT_NOMASK_BASE_URL = "https://api.nomask.ai/v1"
DEFAULT_DEV_USER_ID = "00000000-0000-4000-8000-000000000001"

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})


def _repo_root() -> Path:
    # backend/app/core/config.py -> parents[3] is repo root
    return Path(__file__).resolve().parents[3]


def _clean_optional(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _parse_bool_flag(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in _TRUE_VALUES


@dataclass(frozen=True, slots=True)
class Settings:
    """Runtime settings loaded from environment variables.

    Auth note:
        ``dev_bearer_token`` / ``allow_localhost_dev_no_auth`` are strictly for
        this Slice 1 development build. Production authentication (Google OIDC
        + PKCE with DB-backed sessions and atomic refresh rotation) is wired next.
    """

    nomask_api_key: str | None = None
    nomask_model: str = DEFAULT_NOMASK_MODEL
    nomask_base_url: str = DEFAULT_NOMASK_BASE_URL
    dev_bearer_token: str | None = None
    allow_localhost_dev_no_auth: bool = False
    dev_user_id: str = DEFAULT_DEV_USER_ID
    app_env: str = "development"
    timings_path: Path = _repo_root() / "config" / "timings.json"

    def __post_init__(self) -> None:
        if (
            self.app_env.strip().lower() == "production"
            and self.allow_localhost_dev_no_auth
            and not self.dev_bearer_token
        ):
            raise ValueError(
                "NABDBOT_ALLOW_LOCALHOST_DEV cannot be enabled in production without auth"
            )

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
            nomask_model=_clean_optional(source.get("NOMASK_MODEL"))
            or DEFAULT_NOMASK_MODEL,
            nomask_base_url=(
                _clean_optional(source.get("NOMASK_BASE_URL"))
                or DEFAULT_NOMASK_BASE_URL
            ).rstrip("/"),
            dev_bearer_token=_clean_optional(source.get("NABDBOT_DEV_TOKEN")),
            allow_localhost_dev_no_auth=_parse_bool_flag(
                source.get("NABDBOT_ALLOW_LOCALHOST_DEV")
            ),
            dev_user_id=_clean_optional(source.get("NABDBOT_DEV_USER_ID"))
            or DEFAULT_DEV_USER_ID,
            app_env=(
                _clean_optional(source.get("NABDBOT_ENV")) or "development"
            ).lower(),
            timings_path=timings_path,
        )
