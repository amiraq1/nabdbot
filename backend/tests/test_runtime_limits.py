from __future__ import annotations

import asyncio
import json
from pathlib import Path
import tempfile
import threading
import tracemalloc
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


class _CrashingGateway:
    async def generate_chat_reply(
        self,
        *,
        messages: list[dict[str, str]],
        mode: str,
        request_id: str | None = None,
        provider_key: str | None = None,
    ) -> GatewayResult:
        raise RuntimeError("synthetic gateway runtime failure")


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

    def test_rate_limiter_stays_bounded_and_fast_at_50000_distinct_keys(self) -> None:
        timings = load_timings(TIMINGS_FILE)
        clock = _Clock(59.0)
        limits = RuntimeLimits(timings, clock=clock, max_rate_keys=4096)

        async def exercise() -> tuple[int, int, float, int]:
            tracemalloc.start()
            baseline, _ = tracemalloc.get_traced_memory()
            for index in range(50_000):
                await limits.check_request_rate("general", f"client-{index}")
            retained, peak = tracemalloc.get_traced_memory()
            started = time.perf_counter()
            for index in range(5_000):
                await limits.check_request_rate("general", f"benchmark-{index}")
            average_seconds = (time.perf_counter() - started) / 5_000
            tracemalloc.stop()
            self.assertEqual(len(limits._rate_counts), 4096)
            clock.value = 119.0
            await limits.check_request_rate("general", "after-expiry")
            return retained - baseline, peak - baseline, average_seconds, len(limits._rate_counts)

        retained_bytes, peak_bytes, average_seconds, expired_size = asyncio.run(exercise())
        self.assertLess(retained_bytes, 2_000_000)
        self.assertLess(peak_bytes, 8_000_000)
        self.assertLess(average_seconds, 0.005)
        self.assertEqual(expired_size, 1)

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
    def _settings(self, *, trusted_proxy_cidrs: tuple[str, ...] = ()) -> Settings:
        return Settings(
            dev_bearer_token="runtime-limit-test-token",
            app_env="test",
            trusted_proxy_cidrs=trusted_proxy_cidrs,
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

    def test_untrusted_forwarded_for_is_ignored_for_rate_limit_buckets(self) -> None:
        temp = self._timings_file(auth_rate=3)
        settings = self._settings(trusted_proxy_cidrs=("10.0.0.0/24",))
        app = create_app(settings=settings, timings_path=Path(temp.name, "timings.json"))
        try:
            with TestClient(app, client=("192.0.2.20", 5000)) as client:
                first_three = [
                    client.post(
                        "/v1/auth/refresh",
                        json={},
                        headers={"X-Forwarded-For": f"198.51.100.{10 + index}"},
                    )
                    for index in range(3)
                ]
                spoofed = client.post(
                    "/v1/auth/refresh",
                    json={},
                    headers={"X-Forwarded-For": "198.51.100.99"},
                )
            self.assertTrue(all(response.status_code == 422 for response in first_three))
            self.assertEqual(spoofed.status_code, 429)
        finally:
            temp.cleanup()

    def test_trusted_proxy_forwarded_clients_receive_distinct_rate_buckets(self) -> None:
        temp = self._timings_file(auth_rate=3)
        settings = self._settings(trusted_proxy_cidrs=("10.0.0.0/24",))
        app = create_app(settings=settings, timings_path=Path(temp.name, "timings.json"))
        try:
            with TestClient(app, client=("10.0.0.8", 5000)) as client:
                first_client = [
                    client.post(
                        "/v1/auth/refresh",
                        json={},
                        headers={"X-Forwarded-For": "198.51.100.10"},
                    )
                    for _ in range(3)
                ]
                second_client = [
                    client.post(
                        "/v1/auth/refresh",
                        json={},
                        headers={"X-Forwarded-For": "198.51.100.11"},
                    )
                    for _ in range(3)
                ]
                repeated_client = client.post(
                    "/v1/auth/refresh",
                    json={},
                    headers={"X-Forwarded-For": "198.51.100.10"},
                )
            self.assertTrue(all(response.status_code == 422 for response in first_client))
            self.assertTrue(all(response.status_code == 422 for response in second_client))
            self.assertEqual(repeated_client.status_code, 429)
        finally:
            temp.cleanup()

    def test_forwarded_proxy_chain_uses_rightmost_untrusted_address(self) -> None:
        temp = self._timings_file(auth_rate=3)
        settings = self._settings(trusted_proxy_cidrs=("10.0.0.0/24",))
        app = create_app(settings=settings, timings_path=Path(temp.name, "timings.json"))
        try:
            with TestClient(app, client=("10.0.0.8", 5000)) as client:
                first_three = [
                    client.post(
                        "/v1/auth/refresh",
                        json={},
                        headers={
                            "X-Forwarded-For": (
                                f"198.51.100.{10 + index}, 10.0.0.5, 203.0.113.7"
                            )
                        },
                    )
                    for index in range(3)
                ]
                same_client = client.post(
                    "/v1/auth/refresh",
                    json={},
                    headers={
                        "X-Forwarded-For": "198.51.100.99, 10.0.0.5, 203.0.113.7"
                    },
                )
            self.assertTrue(all(response.status_code == 422 for response in first_three))
            self.assertEqual(same_client.status_code, 429)
        finally:
            temp.cleanup()

    def test_malformed_forwarded_addresses_fall_back_to_peer_bucket(self) -> None:
        temp = self._timings_file(auth_rate=3)
        settings = self._settings(trusted_proxy_cidrs=("10.0.0.0/24",))
        app = create_app(settings=settings, timings_path=Path(temp.name, "timings.json"))
        try:
            with TestClient(app, client=("10.0.0.8", 5000)) as client:
                invalid_headers = [
                    client.post(
                        "/v1/auth/refresh",
                        json={},
                        headers={"X-Forwarded-For": value},
                    )
                    for value in ("not-an-ip", "198.51.100.1, invalid", "unknown")
                ]
                fourth_request = client.post(
                    "/v1/auth/refresh",
                    json={},
                    headers={"X-Forwarded-For": "still-not-an-ip"},
                )
            self.assertTrue(all(response.status_code == 422 for response in invalid_headers))
            self.assertEqual(fourth_request.status_code, 429)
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

    def test_stream_run_timeout_terminalizes_run_and_releases_slot(self) -> None:
        gateway = _BlockingGateway()
        store = InMemoryStore()
        app = create_app(settings=self._settings(), store=store, gateway=gateway)
        headers = {"Authorization": "Bearer runtime-limit-test-token"}
        user_id = self._settings().dev_user_id
        try:
            with TestClient(app) as client:
                app.state.timings = app.state.timings.model_copy(
                    update={
                        "agent_run": app.state.timings.agent_run.model_copy(
                            update={"execution_timeout_seconds": 0.05}
                        )
                    }
                )
                conversation_id = client.post(
                    "/v1/conversations", json={"title": "timeout"}, headers=headers
                ).json()["id"]
                response = client.post(
                    f"/v1/conversations/{conversation_id}/messages",
                    json={"content": "wait forever", "stream": True},
                    headers=headers,
                )
                self.assertEqual(response.status_code, 201)
                run_id = response.json()["run"]["id"]
                self.assertTrue(gateway.started.wait(timeout=2))
                deadline = time.monotonic() + 2
                run = store.get_run(user_id=user_id, run_id=run_id)
                while run is not None and run.status == "running" and time.monotonic() < deadline:
                    time.sleep(0.01)
                    run = store.get_run(user_id=user_id, run_id=run_id)
                self.assertIsNotNone(run)
                self.assertEqual(run.status, "timed_out")
                self.assertEqual(run.error_code, "RUN_EXECUTION_TIMEOUT")
                deadline = time.monotonic() + 1
                while user_id in app.state.runtime_limits._run_slots and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertNotIn(user_id, app.state.runtime_limits._run_slots)
        finally:
            gateway.release.set()

    def test_non_stream_run_timeout_returns_504_and_releases_slot(self) -> None:
        gateway = _BlockingGateway()
        store = InMemoryStore()
        app = create_app(settings=self._settings(), store=store, gateway=gateway)
        headers = {"Authorization": "Bearer runtime-limit-test-token"}
        user_id = self._settings().dev_user_id
        try:
            with TestClient(app) as client:
                app.state.timings = app.state.timings.model_copy(
                    update={
                        "agent_run": app.state.timings.agent_run.model_copy(
                            update={"execution_timeout_seconds": 0.05}
                        )
                    }
                )
                conversation_id = client.post(
                    "/v1/conversations", json={"title": "timeout"}, headers=headers
                ).json()["id"]
                response = client.post(
                    f"/v1/conversations/{conversation_id}/messages",
                    json={"content": "wait forever", "stream": False},
                    headers=headers,
                )
                gateway.release.set()
                self.assertEqual(response.status_code, 504)
                self.assertEqual(response.json()["error"]["code"], "RUN_EXECUTION_TIMEOUT")
                run_id = next(reversed(store._runs))
                run = store.get_run(user_id=user_id, run_id=run_id)
                self.assertIsNotNone(run)
                self.assertEqual(run.status, "timed_out")
                self.assertEqual(run.error_code, "RUN_EXECUTION_TIMEOUT")
                self.assertNotIn(user_id, app.state.runtime_limits._run_slots)
        finally:
            gateway.release.set()

    def test_stream_runtime_exception_finalizes_run_and_releases_slot(self) -> None:
        store = InMemoryStore()
        app = create_app(settings=self._settings(), store=store, gateway=_CrashingGateway())
        headers = {"Authorization": "Bearer runtime-limit-test-token"}
        user_id = self._settings().dev_user_id
        with TestClient(app) as client:
            conversation_id = client.post(
                "/v1/conversations", json={"title": "runtime error"}, headers=headers
            ).json()["id"]
            response = client.post(
                f"/v1/conversations/{conversation_id}/messages",
                json={"content": "trigger failure", "stream": True},
                headers=headers,
            )
            self.assertEqual(response.status_code, 201)
            run_id = response.json()["run"]["id"]
            deadline = time.monotonic() + 2
            run = store.get_run(user_id=user_id, run_id=run_id)
            while run is not None and run.status == "running" and time.monotonic() < deadline:
                time.sleep(0.01)
                run = store.get_run(user_id=user_id, run_id=run_id)
            self.assertIsNotNone(run)
            self.assertEqual(run.status, "failed")
            self.assertEqual(run.error_code, "RUN_EXECUTION_ERROR")
            deadline = time.monotonic() + 1
            while user_id in app.state.runtime_limits._run_slots and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertNotIn(user_id, app.state.runtime_limits._run_slots)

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
