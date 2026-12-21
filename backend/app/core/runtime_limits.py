"""Bounded per-process rate and concurrency limits sourced from timings.json.

The limiter is intentionally process-local: deployments with multiple API
workers should route each user consistently or move these counters to a shared
atomic store before scaling horizontally.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from dataclasses import dataclass
import math
import secrets
import time
from typing import Callable, Literal

from .timings import TimingsConfig

RateClass = Literal["general", "auth_and_ticket"]


@dataclass(frozen=True, slots=True)
class RateDecision:
    allowed: bool
    retry_after: int = 0


class RuntimeLimits:
    """Atomic in-process rate, active-run, and active-SSE accounting."""

    WINDOW_SECONDS = 60
    MAX_RATE_KEYS = 4096

    def __init__(
        self,
        timings: TimingsConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_rate_keys: int = MAX_RATE_KEYS,
    ) -> None:
        if max_rate_keys < 1:
            raise ValueError("max_rate_keys must be positive")
        self._timings = timings
        self._clock = clock
        self._max_rate_keys = max_rate_keys
        self._lock = asyncio.Lock()
        self._rate_counts: OrderedDict[tuple[RateClass, str, int], int] = OrderedDict()
        self._run_slots: dict[str, set[str]] = {}
        self._sse_slots: dict[str, set[str]] = {}

    def update_timings(self, timings: TimingsConfig) -> None:
        """Replace validated limits when application lifespan reloads config."""
        self._timings = timings

    async def check_request_rate(self, rate_class: RateClass, subject: str) -> RateDecision:
        now = self._clock()
        window = int(now // self.WINDOW_SECONDS)
        window_end = (window + 1) * self.WINDOW_SECONDS
        if rate_class == "general":
            limit = self._timings.api_limits.general_rate_limit_per_minute
        else:
            limit = self._timings.api_limits.auth_and_ticket_rate_limit_per_minute
        key = (rate_class, subject, window)
        async with self._lock:
            # Monotonic time means expired windows remain at the LRU head;
            # evict them without scanning the entire key set.
            while self._rate_counts:
                oldest = next(iter(self._rate_counts))
                if oldest[2] >= window:
                    break
                self._rate_counts.popitem(last=False)
            count = self._rate_counts.pop(key, 0)
            if count >= limit:
                self._rate_counts[key] = count
                return RateDecision(False, max(1, math.ceil(window_end - now)))
            self._rate_counts[key] = count + 1
            if len(self._rate_counts) > self._max_rate_keys:
                self._rate_counts.popitem(last=False)
            return RateDecision(True)

    async def acquire_run_slot(self, user_id: str) -> str | None:
        """Reserve one active-run slot; return an opaque lease token or ``None``."""
        async with self._lock:
            slots = self._run_slots.setdefault(user_id, set())
            if len(slots) >= self._timings.agent_run.max_concurrent_runs_per_user:
                return None
            token = secrets.token_urlsafe(18)
            slots.add(token)
            return token

    async def release_run_slot(self, user_id: str, token: str) -> None:
        async with self._lock:
            self._discard_slot(self._run_slots, user_id, token)

    async def acquire_sse_slot(self, user_id: str) -> str | None:
        """Reserve one active SSE slot; return an opaque lease token or ``None``."""
        async with self._lock:
            slots = self._sse_slots.setdefault(user_id, set())
            if len(slots) >= self._timings.sse.max_concurrent_connections_per_user:
                return None
            token = secrets.token_urlsafe(18)
            slots.add(token)
            return token

    async def release_sse_slot(self, user_id: str, token: str) -> None:
        async with self._lock:
            self._discard_slot(self._sse_slots, user_id, token)

    @staticmethod
    def _discard_slot(slots_by_user: dict[str, set[str]], user_id: str, token: str) -> None:
        slots = slots_by_user.get(user_id)
        if slots is None:
            return
        slots.discard(token)
        if not slots:
            slots_by_user.pop(user_id, None)

    async def active_runs(self, user_id: str) -> int:
        async with self._lock:
            return len(self._run_slots.get(user_id, ()))

    async def active_sse_connections(self, user_id: str) -> int:
        async with self._lock:
            return len(self._sse_slots.get(user_id, ()))
