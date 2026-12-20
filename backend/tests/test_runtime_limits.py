from __future__ import annotations

import asyncio
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.runtime_limits import RuntimeLimits
from app.core.timings import load_timings
from app.main import create_app
from app.modules.gateway import GatewayResult
from app.modules.store import InMemoryStore

REPO_ROOT = Path(__file__).resolve().parents[2]
TIMINGS_FILE = REPO_ROOT / "config" / "timings.json"


class _Clock:
    def __init__(self, value: float = 59.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


class _BlockingGateway:
    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    async def generate_chat_reply(
        self,
        *,
        messages: list[dict[str, str]],
        mode: str,
        request_id: str | None = None,
        provider_key: str | None = None,
    ) -> GatewayResult:
        self.calls += 1
        self.started.set()
        await asyncio.to_thread(self.release.wait, 3)
        return GatewayResult(
            content="bounded reply",
            provider="test",
            model="test-model",
            is_dev_fallback=False,
        )


class TestRuntimeLimitPrimitives(unittest.TestCase):
    def test_rate_window_boundary_and_parallel_admission(self) -> None:
        clock = _Clock()
        timings = load_timings(TIMINGS_FILE)
        api_limits = timings.api_limits.model_copy(
            update={"general_rate_limit_per_minute": 10}
        )
        timings = timings.model_copy(update={"api_limits": api_limits})
        limits = RuntimeLimits(timings, clock=clock)

        async def exercise() -> tuple[int, int, int]:
            decisions = await asyncio.gather(
                *(limits.check_request_rate("general", "same-user") for _ in range(32))
            )
            denied = [item for item in decisions if not item.allowed]
            allowed = len(decisions) - len(denied)
            retry_after = denied[0].retry_after
            clock.value = 60.0
            boundary = await limits.check_request_rate("general", "same-user")
            return allowed, retry_after, int(boundary.allowed)

        allowed, retry_after, boundary_allowed = asyncio.run(exercise())
        self.assertEqual(allowed, 10)
        self.assertEqual(retry_after, 1)
        self.assertEqual(boundary_allowed, 1)

    def test_run_and_sse_slot_caps_are_atomic_and_release_is_idempotent(self) -> None:
        timings = load_timings(TIMINGS_FILE)
        run_cfg = timings.agent_run.model_copy(update={"max_concurrent_runs_per_user": 1})
        sse_cfg = timings.sse.model_copy(update={"max_concurrent_connections_per_user": 1})
        timings = timings.model_copy(update={"agent_run": run_cfg, "sse": sse_cfg})
        limits = RuntimeLimits(timings)

        async def exercise() -> None:
            run_slots = await asyncio.gather(
                *(limits.acquire_run_slot("user-a") for _ in range(20))
            )
            accepted_runs = [token for token in run_slots if token is not None]
            self.assertEqual(len(accepted_runs), 1)
            self.assertIsNone(await limits.acquire_run_slot("user-a"))
            await limits.release_run_slot("user-a", accepted_runs[0])
            await limits.release_run_slot("user-a", accepted_runs[0])
            self.assertEqual(await limits.active_runs("user-a"), 0)
            self.assertIsNotNone(await limits.acquire_run_slot("user-a"))

            sse_slots = await asyncio.gather(
                *(limits.acquire_sse_slot("user-a") for _ in range(20))
            )
            accepted_sse = [token for token in sse_slots if token is not None]
            self.assertEqual(len(accepted_sse), 1)
            await limits.release_sse_slot("user-a", accepted_sse[0])
            self.assertEqual(await limits.active_sse_connections("user-a"), 0)

        asyncio.run(exercise())


class TestRuntimeLimitAPI(unittest.TestCase):
    def _settings(self) -> Settings:
        return Settings(
            dev_bearer_token="runtime-limit-test-token",
            app_env="test",
            timings_path=TIMINGS_FILE,
        )

    def _timings_file(self, *, run_limit: int | None = None,
                      auth_rate: int | None = None) -> tempfile.TemporaryDirectory:
        temp = tempfile.TemporaryDirectory()
        data = json.loads(TIMINGS_FILE.read_text(encoding="utf-8"))
        if run_limit is not None:
            data["agent_run"]["max_concurrent_runs_per_user"] = run_limit
        if auth_rate is not None:
            data["api_limits"]["auth_and_ticket_rate_limit_per_minute"] = auth_rate
        Path(temp.name, "timings.json").write_text(json.dumps(data), encoding="utf-8")
        return temp

    def test_auth_request_rate_limit_returns_retry_after(self) -> None:
        temp = self._timings_file(auth_rate=3)
        try:
            app = create_app(settings=self._settings(), timings_path=Path(temp.name, "timings.json"))
            with TestClient(app) as client:
                for _ in range(3):
                    response = client.post("/v1/auth/refresh", json={})
                    self.assertEqual(response.status_code, 422)
                limited = client.post("/v1/auth/refresh", json={})
            self.assertEqual(limited.status_code, 429)
            self.assertEqual(limited.json()["error"]["code"], "REQUEST_RATE_LIMITED")
            retry_after = int(limited.headers["retry-after"])
            self.assertGreaterEqual(retry_after, 1)
            self.assertLessEqual(retry_after, 60)
            self.assertTrue(limited.headers.get("x-request-id"))
        finally:
            temp.cleanup()

    def test_run_concurrency_rejects_before_side_effects_and_releases_on_completion(self) -> None:
        temp = self._timings_file(run_limit=1)
        gateway = _BlockingGateway()
        store = InMemoryStore()
        app = create_app(
            settings=self._settings(),
            timings_path=Path(temp.name, "timings.json"),
            store=store,
            gateway=gateway,
        )
        headers = {"Authorization": "Bearer runtime-limit-test-token"}
        user_id = self._settings().dev_user_id
        try:
            with TestClient(app) as client:
                conv_id = client.post(
                    "/v1/conversations", json={"title": "limit"}, headers=headers
                ).json()["id"]
                first = client.post(
                    f"/v1/conversations/{conv_id}/messages",
                    json={"content": "first", "stream": True},
                    headers=headers,
                )
                self.assertEqual(first.status_code, 201)
                self.assertTrue(gateway.started.wait(timeout=2))

                second = client.post(
                    f"/v1/conversations/{conv_id}/messages",
                    json={"content": "second", "stream": True},
                    headers=headers,
                )
                self.assertEqual(second.status_code, 429)
                self.assertEqual(second.json()["error"]["code"], "RUN_CONCURRENCY_LIMITED")
                self.assertEqual(second.headers["retry-after"], "1")
                self.assertEqual(gateway.calls, 1)
                self.assertEqual(len(store.list_messages(user_id=user_id, conversation_id=conv_id)), 1)

                gateway.release.set()
                deadline = time.monotonic() + 2
                while app.state.runtime_limits._run_slots.get(user_id) and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertNotIn(user_id, app.state.runtime_limits._run_slots)

                third = client.post(
                    f"/v1/conversations/{conv_id}/messages",
                    json={"content": "third", "stream": True},
                    headers=headers,
                )
                self.assertEqual(third.status_code, 201)
                self.assertEqual(gateway.calls, 2)
                deadline = time.monotonic() + 2
                while app.state.runtime_limits._run_slots.get(user_id) and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertNotIn(user_id, app.state.runtime_limits._run_slots)
        finally:
            gateway.release.set()
            temp.cleanup()

    def test_sse_slot_limit_returns_retry_after_and_terminal_stream_releases_slot(self) -> None:
        store = InMemoryStore()
        app = create_app(settings=self._settings(), store=store)
        headers = {"Authorization": "Bearer runtime-limit-test-token"}
        user_id = self._settings().dev_user_id
        with TestClient(app) as client:
            conv_id = client.post(
                "/v1/conversations", json={"title": "sse limit"}, headers=headers
            ).json()["id"]
            message = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "complete"},
                headers=headers,
            ).json()
            run_id = message["run"]["id"]
            initial_ticket = client.post(
                f"/v1/runs/{run_id}/stream-ticket", headers=headers
            ).json()["ticket"]
            app.state.runtime_limits._sse_slots[user_id] = {"held-1", "held-2", "held-3"}
            limited = client.get(
                f"/v1/runs/{run_id}/events", headers={"X-SSE-Ticket": initial_ticket}
            )
            self.assertEqual(limited.status_code, 429)
            self.assertEqual(limited.json()["error"]["code"], "SSE_CONCURRENCY_LIMITED")
            self.assertEqual(limited.headers["retry-after"], "1")

            app.state.runtime_limits._sse_slots.pop(user_id)
            fresh_ticket = client.post(
                f"/v1/runs/{run_id}/stream-ticket", headers=headers
            ).json()["ticket"]
            streamed = client.get(
                f"/v1/runs/{run_id}/events", headers={"X-SSE-Ticket": fresh_ticket}
            )
            self.assertEqual(streamed.status_code, 200)
            self.assertIn("event: run.completed", streamed.text)
            self.assertNotIn(user_id, app.state.runtime_limits._sse_slots)
