"""Provider-aware model quota reservation tests."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from app.main import _reserve_quota


def test_quota_reservation_uses_selected_cloudflare_registry_identity() -> None:
    observed: dict[str, Any] = {}
    minute = datetime(2026, 12, 21, tzinfo=timezone.utc)
    day = datetime(2026, 12, 21, tzinfo=timezone.utc)

    class Store:
        def reserve_model_quota(self, **kwargs: Any) -> dict[str, Any]:
            observed.update(kwargs)
            return {
                "allowed": True,
                "minute_window_start": minute,
                "day_window_start": day,
            }

    reservation = asyncio.run(
        _reserve_quota(
            Store(),
            user_id="test-user",
            provider="cloudflare",
            model="gpt-oss-120b",
            messages=[{"role": "user", "content": "hello"}],
        )
    )

    assert observed["provider"] == "cloudflare"
    assert observed["model"] == "gpt-oss-120b"
    assert observed["allow_paid_fallback"] is False
    assert reservation is not None
    assert reservation["provider"] == "cloudflare"
    assert reservation["model"] == "gpt-oss-120b"
