"""Unit and integration tests for Nabdbot Backend FastAPI Slice 1."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import io
import json
import logging
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import httpx
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import Settings  # noqa: E402
from app.core.timings import TimingsValidationError, load_timings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.modules.gateway import (  # noqa: E402
    DEV_ECHO_PROVIDER,
    NOMASK_PROVIDER,
    GatewayError,
    GatewayResult,
    ModelGateway,
)
from app.modules.store import InMemoryStore  # noqa: E402

TIMINGS_FILE = REPO_ROOT / "config" / "timings.json"


class _FakeGateway:
    """Deterministic fake Model Gateway for FastAPI integration tests."""

    def __init__(self, reply_prefix: str = "fake-reply") -> None:
        self.calls: list[dict] = []
        self.reply_prefix = reply_prefix

    async def generate_chat_reply(
        self,
        *,
        messages: list[dict[str, str]],
        mode: str,
        request_id: str | None = None,
        provider_key: str | None = None,
    ) -> GatewayResult:
        self.calls.append(
            {
                "messages": list(messages),
                "mode": mode,
                "request_id": request_id,
                "provider_key": provider_key,
            }
        )
        last_content = messages[-1]["content"] if messages else ""
        return GatewayResult(
            content=f"{self.reply_prefix}: {last_content}",
            provider="fake-gateway",
            model="fake-model-1",
            is_dev_fallback=False,
        )


class _MutableClock:
    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class TestBackendSlice1API(unittest.TestCase):
    def _make_settings(
        self,
        *,
        dev_bearer_token: str | None = "dev-secret-token",
        allow_localhost_dev_no_auth: bool = False,
        nomask_api_key: str | None = None,
    ) -> Settings:
        return Settings(
            nomask_api_key=nomask_api_key,
            dev_bearer_token=dev_bearer_token,
            allow_localhost_dev_no_auth=allow_localhost_dev_no_auth,
            app_env="test",
            timings_path=TIMINGS_FILE,
        )

    def test_healthz_returns_ok_without_auth_or_secrets(self) -> None:
        app = create_app(
            settings=self._make_settings(
                dev_bearer_token="super-secret-dev-token",
                nomask_api_key=None,
            )
        )
        with TestClient(app) as client:
            resp = client.get("/healthz")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["provider_mode"], "dev-echo")
        self.assertEqual(body["auth_mode"], "dev-bearer")
        self.assertNotIn("super-secret-dev-token", resp.text)

    def test_auth_reject_missing_and_wrong_bearer_token(self) -> None:
        app = create_app(settings=self._make_settings(dev_bearer_token="expected-token"))
        with TestClient(app) as client:
            # Missing Authorization header
            r_missing = client.get("/v1/conversations")
            self.assertEqual(r_missing.status_code, 401)
            self.assertEqual(r_missing.json()["error"]["code"], "AUTH_MISSING_TOKEN")

            # Wrong scheme
            r_scheme = client.get(
                "/v1/conversations", headers={"Authorization": "Basic abc"}
            )
            self.assertEqual(r_scheme.status_code, 401)

            # Wrong token
            r_wrong = client.get(
                "/v1/conversations", headers={"Authorization": "Bearer wrong-token"}
            )
            self.assertEqual(r_wrong.status_code, 401)
            self.assertEqual(r_wrong.json()["error"]["code"], "AUTH_INVALID_TOKEN")

            # Valid token
            r_ok = client.get(
                "/v1/conversations", headers={"Authorization": "Bearer expected-token"}
            )
            self.assertEqual(r_ok.status_code, 200)

    def test_422_validation_errors_never_reflect_auth_credentials(self) -> None:
        app = create_app(settings=self._make_settings())
        refresh_token = "sentinel-refresh-token"
        oidc_code = "synthetic-oidc-code-must-not-echo"
        oidc_state = "synthetic-oidc-state-must-not-echo-0001"
        code_verifier = "synthetic-verifier-must-not-echo"

        with TestClient(app) as client:
            refresh_response = client.post(
                "/v1/auth/refresh", json={"refresh_token": refresh_token}
            )
            self.assertEqual(refresh_response.status_code, 422)
            self.assertIn("REQUEST_VALIDATION_ERROR", refresh_response.text)
            self.assertNotIn(refresh_token, refresh_response.text)
            self.assertNotIn('"input"', refresh_response.text)

            oidc_response = client.post(
                "/v1/auth/oidc/exchange",
                json={
                    "code": oidc_code,
                    "state": oidc_state,
                    "code_verifier": code_verifier,
                    "redirect_uri": "com.nabdbot.app:/oauth2redirect",
                },
            )
            self.assertEqual(oidc_response.status_code, 422)
            self.assertIn("REQUEST_VALIDATION_ERROR", oidc_response.text)
            for submitted_value in (oidc_code, oidc_state, code_verifier):
                self.assertNotIn(submitted_value, oidc_response.text)
            self.assertNotIn('"input"', oidc_response.text)

    def test_auth_unset_token_requires_explicit_localhost_dev_flag(self) -> None:
        # Fail-closed when token is unset and localhost dev flag is False
        app_closed = create_app(
            settings=self._make_settings(
                dev_bearer_token=None, allow_localhost_dev_no_auth=False
            )
        )
        with TestClient(app_closed, client=("127.0.0.1", 50000)) as client:
            resp = client.get("/v1/conversations")
            self.assertEqual(resp.status_code, 401)
            self.assertEqual(resp.json()["error"]["code"], "AUTH_NOT_CONFIGURED")

        # When localhost dev flag is explicitly True, only localhost clients are allowed
        app_local = create_app(
            settings=self._make_settings(
                dev_bearer_token=None, allow_localhost_dev_no_auth=True
            )
        )
        with TestClient(app_local, client=("10.0.0.25", 50000)) as remote_client:
            r_remote = remote_client.get("/v1/conversations")
            self.assertEqual(r_remote.status_code, 401)
            self.assertEqual(r_remote.json()["error"]["code"], "AUTH_LOCALHOST_ONLY")

        with TestClient(app_local, client=("127.0.0.1", 50000)) as local_client:
            r_local = local_client.get("/v1/conversations")
            self.assertEqual(r_local.status_code, 200)

    def test_conversation_flow_dev_echo_reply_and_crud(self) -> None:
        app = create_app(
            settings=self._make_settings(
                dev_bearer_token="tok-1", nomask_api_key=None
            )
        )
        headers = {"Authorization": "Bearer tok-1"}
        with TestClient(app) as client:
            # Create conversation
            c_resp = client.post(
                "/v1/conversations",
                json={"title": "Echo Test", "default_mode": "discussion"},
                headers=headers,
            )
            self.assertEqual(c_resp.status_code, 201)
            conv_id = c_resp.json()["id"]

            # List conversations
            l_resp = client.get("/v1/conversations", headers=headers)
            self.assertEqual(l_resp.status_code, 200)
            self.assertEqual(len(l_resp.json()["items"]), 1)

            # Send message -> dev-echo reply
            m_resp = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "hello nabdbot"},
                headers=headers,
            )
            self.assertEqual(m_resp.status_code, 201)
            payload = m_resp.json()
            self.assertEqual(payload["run"]["status"], "completed")
            self.assertEqual(payload["run"]["provider"], DEV_ECHO_PROVIDER)
            self.assertEqual(payload["assistant_message"]["provider"], DEV_ECHO_PROVIDER)
            self.assertEqual(payload["assistant_message"]["model"], "dev-echo")
            self.assertIn("hello nabdbot", payload["assistant_message"]["content"])

            # Fetch messages
            msgs_resp = client.get(
                f"/v1/conversations/{conv_id}/messages", headers=headers
            )
            self.assertEqual(msgs_resp.status_code, 200)
            items = msgs_resp.json()["items"]
            self.assertEqual([m["role"] for m in items], ["user", "assistant"])

            # Fetch run status
            run_id = payload["run"]["id"]
            run_resp = client.get(f"/v1/runs/{run_id}", headers=headers)
            self.assertEqual(run_resp.status_code, 200)
            self.assertEqual(run_resp.json()["status"], "completed")

            # Pending approvals empty in MVP
            app_resp = client.get("/v1/approvals?status=pending", headers=headers)
            self.assertEqual(app_resp.status_code, 200)
            self.assertEqual(app_resp.json(), {"items": []})

            # Delete conversation
            d_resp = client.delete(f"/v1/conversations/{conv_id}", headers=headers)
            self.assertEqual(d_resp.status_code, 204)
            after_del = client.get(
                f"/v1/conversations/{conv_id}/messages", headers=headers
            )
            self.assertEqual(after_del.status_code, 404)

    def test_conversation_flow_with_fake_gateway(self) -> None:
        fake_gw = _FakeGateway(reply_prefix="stubbed")
        app = create_app(
            settings=self._make_settings(dev_bearer_token="tok-fake"),
            gateway=fake_gw,
        )
        headers = {"Authorization": "Bearer tok-fake"}
        with TestClient(app) as client:
            conv_id = client.post(
                "/v1/conversations",
                json={"title": "Fake GW", "default_mode": "execute"},
                headers=headers,
            ).json()["id"]
            res = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "ping", "tools": ["model", "web_read"]},
                headers=headers,
            )
            self.assertEqual(res.status_code, 201)
            body = res.json()
            self.assertEqual(body["assistant_message"]["content"], "stubbed: ping")
            self.assertEqual(body["assistant_message"]["provider"], "fake-gateway")
            self.assertEqual(len(fake_gw.calls), 1)
            self.assertEqual(fake_gw.calls[0]["mode"], "execute")

    def test_policy_deny_modes_and_tools(self) -> None:
        fake_gw = _FakeGateway()
        app = create_app(
            settings=self._make_settings(dev_bearer_token="tok-policy"),
            gateway=fake_gw,
        )
        headers = {"Authorization": "Bearer tok-policy"}
        with TestClient(app) as client:
            # Unknown mode on conversation create is denied
            bad_conv = client.post(
                "/v1/conversations",
                json={"title": "Bad", "default_mode": "admin"},
                headers=headers,
            )
            self.assertEqual(bad_conv.status_code, 403)
            self.assertEqual(bad_conv.json()["error"]["code"], "POLICY_INVALID_MODE")

            conv_id = client.post(
                "/v1/conversations",
                json={"title": "Policy", "default_mode": "discussion"},
                headers=headers,
            ).json()["id"]

            # Discussion allows model + web_read
            ok_disc = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "search", "mode": "discussion", "tools": ["model", "web_read"]},
                headers=headers,
            )
            self.assertEqual(ok_disc.status_code, 201)

            # Discussion denies execute-only tool (plan_generate)
            deny_disc = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "plan", "mode": "discussion", "tools": ["plan_generate"]},
                headers=headers,
            )
            self.assertEqual(deny_disc.status_code, 403)
            self.assertEqual(deny_disc.json()["error"]["code"], "POLICY_MODE_VIOLATION")

            # Execute allows registered internal tools (plan_generate)
            ok_exec = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "plan", "mode": "execute", "tools": ["plan_generate"]},
                headers=headers,
            )
            self.assertEqual(ok_exec.status_code, 201)

            # Execute denies external-effect tools in MVP (gmail_send)
            deny_ext = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "send mail", "mode": "execute", "tools": ["gmail_send"]},
                headers=headers,
            )
            self.assertEqual(deny_ext.status_code, 403)
            self.assertEqual(
                deny_ext.json()["error"]["code"], "POLICY_EXTERNAL_EFFECT_DISABLED"
            )

            # Unknown tool denied in both modes
            deny_unknown = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "exec", "mode": "execute", "tools": ["shell_exec"]},
                headers=headers,
            )
            self.assertEqual(deny_unknown.status_code, 403)
            self.assertEqual(deny_unknown.json()["error"]["code"], "POLICY_UNKNOWN_TOOL")

            # Unknown mode on message denied
            deny_mode = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "hi", "mode": "sudo"},
                headers=headers,
            )
            self.assertEqual(deny_mode.status_code, 403)
            self.assertEqual(deny_mode.json()["error"]["code"], "POLICY_INVALID_MODE")

    def test_sse_ticket_single_use_ttl_and_header_only(self) -> None:
        clock = _MutableClock()
        store = InMemoryStore(clock=clock)
        app = create_app(
            settings=self._make_settings(dev_bearer_token="tok-sse"),
            store=store,
        )
        headers = {"Authorization": "Bearer tok-sse"}
        with TestClient(app) as client:
            conv_id = client.post(
                "/v1/conversations",
                json={"title": "SSE Test"},
                headers=headers,
            ).json()["id"]
            msg_resp = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "stream me"},
                headers=headers,
            ).json()
            run_id = msg_resp["run"]["id"]

            # Issue ticket 1
            t1_resp = client.post(
                f"/v1/runs/{run_id}/stream-ticket", headers=headers
            )
            self.assertEqual(t1_resp.status_code, 201)
            t1_body = t1_resp.json()
            self.assertEqual(t1_body["expires_in"], 30)
            self.assertTrue(t1_body["single_use"])
            ticket1 = t1_body["ticket"]

            # Missing header rejected
            r_no_hdr = client.get(f"/v1/runs/{run_id}/events")
            self.assertEqual(r_no_hdr.status_code, 401)
            self.assertEqual(r_no_hdr.json()["error"]["code"], "SSE_TICKET_MISSING")

            # Query param ticket rejected (even if header is also sent)
            r_query = client.get(
                f"/v1/runs/{run_id}/events?ticket={ticket1}",
                headers={"X-SSE-Ticket": ticket1},
            )
            self.assertEqual(r_query.status_code, 400)
            self.assertEqual(
                r_query.json()["error"]["code"], "SSE_TICKET_QUERY_FORBIDDEN"
            )

            # First valid header-only SSE request succeeds and consumes ticket1
            r_stream1 = client.get(
                f"/v1/runs/{run_id}/events",
                headers={"X-SSE-Ticket": ticket1},
            )
            self.assertEqual(r_stream1.status_code, 200)
            self.assertIn("text/event-stream", r_stream1.headers["content-type"])
            self.assertIn("event: run.started", r_stream1.text)
            self.assertIn("event: run.completed", r_stream1.text)
            self.assertIn("event: heartbeat", r_stream1.text)

            # Reusing ticket1 fails (single-use)
            r_reuse = client.get(
                f"/v1/runs/{run_id}/events",
                headers={"X-SSE-Ticket": ticket1},
            )
            self.assertEqual(r_reuse.status_code, 401)
            self.assertEqual(
                r_reuse.json()["error"]["code"], "TICKET_INVALID_OR_REUSED"
            )

            # Issue ticket 2, let it expire past 30s TTL
            ticket2 = client.post(
                f"/v1/runs/{run_id}/stream-ticket", headers=headers
            ).json()["ticket"]
            clock.advance(31)
            r_expired = client.get(
                f"/v1/runs/{run_id}/events",
                headers={"X-SSE-Ticket": ticket2},
            )
            self.assertEqual(r_expired.status_code, 401)
            self.assertEqual(r_expired.json()["error"]["code"], "TICKET_EXPIRED")

            # Exact boundary: now == expires_at is expired
            boundary_ticket = client.post(
                f"/v1/runs/{run_id}/stream-ticket", headers=headers
            ).json()["ticket"]
            clock.advance(30)
            r_boundary = client.get(
                f"/v1/runs/{run_id}/events",
                headers={"X-SSE-Ticket": boundary_ticket},
            )
            self.assertEqual(r_boundary.status_code, 401)
            self.assertEqual(r_boundary.json()["error"]["code"], "TICKET_EXPIRED")

            # Reconnect requires issuing a fresh ticket 3
            ticket3 = client.post(
                f"/v1/runs/{run_id}/stream-ticket", headers=headers
            ).json()["ticket"]
            r_stream3 = client.get(
                f"/v1/runs/{run_id}/events",
                headers={"X-SSE-Ticket": ticket3},
            )
            self.assertEqual(r_stream3.status_code, 200)

    def test_timings_invariant_failures_fail_closed(self) -> None:
        base_data = json.loads(TIMINGS_FILE.read_text(encoding="utf-8"))

        # 1. retry_delays_seconds length != max_retries
        bad_retries = json.loads(json.dumps(base_data))
        bad_retries["model_gateway"]["max_retries"] = 2
        bad_retries["model_gateway"]["retry_delays_seconds"] = [1]
        with tempfile.TemporaryDirectory() as tmpdir:
            p1 = Path(tmpdir) / "timings_bad_retries.json"
            p1.write_text(json.dumps(bad_retries), encoding="utf-8")
            with self.assertRaises(TimingsValidationError):
                create_app(timings_path=p1)

        # 2. sse.max_stream_duration_seconds < agent_run.execution_timeout_seconds
        bad_sse = json.loads(json.dumps(base_data))
        bad_sse["agent_run"]["execution_timeout_seconds"] = 600
        bad_sse["sse"]["max_stream_duration_seconds"] = 300
        with tempfile.TemporaryDirectory() as tmpdir:
            p2 = Path(tmpdir) / "timings_bad_sse.json"
            p2.write_text(json.dumps(bad_sse), encoding="utf-8")
            with self.assertRaises(TimingsValidationError):
                create_app(timings_path=p2)

        # 3. allow_paid_fallback must be false
        bad_paid = json.loads(json.dumps(base_data))
        bad_paid["model_gateway"]["allow_paid_fallback"] = True
        with tempfile.TemporaryDirectory() as tmpdir:
            p3 = Path(tmpdir) / "timings_bad_paid.json"
            p3.write_text(json.dumps(bad_paid), encoding="utf-8")
            with self.assertRaises(TimingsValidationError):
                create_app(timings_path=p3)

    def test_provider_key_header_used_for_nomask_call_without_echo_or_storage(self) -> None:
        timings = load_timings(TIMINGS_FILE)
        provider_key = "test-provider-key"
        env_key = "pk-env-should-not-be-used"
        captured_requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            captured_requests.append(request)
            return httpx.Response(
                200,
                json={
                    "model": "solar-mini-4-5",
                    "choices": [{"message": {"content": "header key reply"}}],
                    "usage": {"total_tokens": 7},
                },
            )

        settings = self._make_settings(
            dev_bearer_token="tok-byok", nomask_api_key=env_key
        )
        store = InMemoryStore()
        gateway = ModelGateway(
            settings,
            timings,
            transport=httpx.MockTransport(handler),
        )
        app = create_app(settings=settings, store=store, gateway=gateway)
        headers = {"Authorization": "Bearer tok-byok"}

        log_stream = io.StringIO()
        log_handler = logging.StreamHandler(log_stream)
        root_logger = logging.getLogger()
        previous_level = root_logger.level
        root_logger.addHandler(log_handler)
        root_logger.setLevel(logging.DEBUG)
        try:
            with TestClient(app) as client:
                conv_id = client.post(
                    "/v1/conversations",
                    json={"title": "BYOK", "default_mode": "discussion"},
                    headers=headers,
                ).json()["id"]
                resp = client.post(
                    f"/v1/conversations/{conv_id}/messages",
                    json={"content": "hello"},
                    headers={**headers, "X-Provider-Key": provider_key},
                )
                self.assertEqual(resp.status_code, 201)
                body = resp.json()

                messages_resp = client.get(
                    f"/v1/conversations/{conv_id}/messages", headers=headers
                )
                self.assertEqual(messages_resp.status_code, 200)
        finally:
            root_logger.removeHandler(log_handler)
            root_logger.setLevel(previous_level)

        self.assertEqual(len(captured_requests), 1)
        self.assertEqual(
            captured_requests[0].headers.get("authorization"),
            f"Bearer {provider_key}",
        )
        self.assertNotEqual(
            captured_requests[0].headers.get("authorization"),
            f"Bearer {env_key}",
        )
        self.assertEqual(body["run"]["status"], "completed")
        self.assertEqual(body["assistant_message"]["provider"], NOMASK_PROVIDER)
        self.assertEqual(body["assistant_message"]["content"], "header key reply")

        # The per-request key must never be echoed or persisted in logs/store.
        self.assertNotIn(provider_key, resp.text)
        self.assertNotIn(provider_key, str(resp.headers))
        self.assertNotIn(provider_key, messages_resp.text)
        self.assertNotIn(provider_key, log_stream.getvalue())
        events = store.list_run_events(
            user_id=settings.dev_user_id, run_id=body["run"]["id"]
        )
        assert events is not None
        self.assertNotIn(
            provider_key,
            json.dumps(
                [{"type": e.event_type, "payload": e.payload} for e in events],
                default=str,
            ),
        )

    def test_message_without_provider_key_or_env_key_uses_labelled_dev_echo(self) -> None:
        timings = load_timings(TIMINGS_FILE)
        called = {"count": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            called["count"] += 1
            return httpx.Response(500, json={"error": "should not be called"})

        settings = self._make_settings(
            dev_bearer_token="tok-echo", nomask_api_key=None
        )
        gateway = ModelGateway(
            settings,
            timings,
            transport=httpx.MockTransport(handler),
        )
        app = create_app(settings=settings, gateway=gateway)
        headers = {"Authorization": "Bearer tok-echo"}
        with TestClient(app) as client:
            conv_id = client.post(
                "/v1/conversations",
                json={"title": "Echo", "default_mode": "discussion"},
                headers=headers,
            ).json()["id"]
            resp = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "echo me"},
                headers=headers,
            )
        self.assertEqual(resp.status_code, 201)
        body = resp.json()
        self.assertEqual(called["count"], 0)
        self.assertEqual(body["run"]["provider"], DEV_ECHO_PROVIDER)
        self.assertEqual(body["assistant_message"]["provider"], DEV_ECHO_PROVIDER)
        self.assertEqual(body["assistant_message"]["model"], "dev-echo")
        self.assertIn("provider=dev-echo", body["assistant_message"]["content"])

    def test_provider_key_header_validation_rejects_invalid_values(self) -> None:
        fake_gw = _FakeGateway()
        app = create_app(
            settings=self._make_settings(dev_bearer_token="tok-invalid"),
            gateway=fake_gw,
        )
        headers = {"Authorization": "Bearer tok-invalid"}
        with TestClient(app) as client:
            conv_id = client.post(
                "/v1/conversations",
                json={"title": "Validate", "default_mode": "discussion"},
                headers=headers,
            ).json()["id"]

            bad_values = [
                "secret value with space",
                "x" * 513,
            ]
            for bad_value in bad_values:
                resp = client.post(
                    f"/v1/conversations/{conv_id}/messages",
                    json={"content": "hi"},
                    headers={**headers, "X-Provider-Key": bad_value},
                )
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(resp.json()["error"]["code"], "PROVIDER_KEY_INVALID")
                self.assertNotIn(bad_value, resp.text)

            # Control characters in the header are rejected too.
            resp_control = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "hi"},
                headers={**headers, "X-Provider-Key": "bad\x01key"},
            )
            self.assertEqual(resp_control.status_code, 400)
            self.assertEqual(
                resp_control.json()["error"]["code"], "PROVIDER_KEY_INVALID"
            )
            self.assertNotIn("bad\x01key", resp_control.text)

        self.assertEqual(fake_gw.calls, [])

    def test_model_gateway_nomask_retries_5xx_only_not_4xx(self) -> None:
        timings = load_timings(TIMINGS_FILE)
        settings = self._make_settings(nomask_api_key="test-nomask-key")
        sleeps: list[float] = []

        async def fake_sleep(delay: float) -> None:
            sleeps.append(delay)

        # Two 503s followed by 200 OK -> succeeds with 2 retries (max 2)
        attempts = {"count": 0}

        def handler_5xx_then_ok(request: httpx.Request) -> httpx.Response:
            attempts["count"] += 1
            if attempts["count"] <= 2:
                return httpx.Response(503, json={"error": "busy"})
            return httpx.Response(
                200,
                json={
                    "model": "solar-mini-4-5",
                    "choices": [{"message": {"content": "nomask ok"}}],
                    "usage": {"total_tokens": 12},
                },
            )

        gw = ModelGateway(
            settings,
            timings,
            transport=httpx.MockTransport(handler_5xx_then_ok),
            sleep_fn=fake_sleep,
        )
        res = asyncio.run(
            gw.generate_chat_reply(
                messages=[{"role": "user", "content": "hi"}], mode="discussion"
            )
        )
        self.assertEqual(attempts["count"], 3)
        self.assertEqual(sleeps, [1.0, 3.0])
        self.assertEqual(res.provider, NOMASK_PROVIDER)
        self.assertEqual(res.content, "nomask ok")

        # 400 Bad Request -> no retry, no paid fallback
        attempts_4xx = {"count": 0}

        def handler_400(request: httpx.Request) -> httpx.Response:
            attempts_4xx["count"] += 1
            return httpx.Response(400, json={"error": "bad request"})

        gw_4xx = ModelGateway(
            settings,
            timings,
            transport=httpx.MockTransport(handler_400),
            sleep_fn=fake_sleep,
        )
        with self.assertRaises(GatewayError):
            asyncio.run(
                gw_4xx.generate_chat_reply(
                    messages=[{"role": "user", "content": "hi"}], mode="discussion"
                )
            )
        self.assertEqual(attempts_4xx["count"], 1)

    def test_stream_flow_mock_transport_chunks_events_order_and_history(self) -> None:
        timings = load_timings(TIMINGS_FILE)
        provider_key = "stream-provider-secret"
        captured_requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            captured_requests.append(request)
            sse_body = (
                'data: {"model":"solar-mini-4-5","choices":[{"delta":{"content":"Hel"}}]}\n\n'
                'data: {"model":"solar-mini-4-5","choices":[{"delta":{"content":"lo"}}]}\n\n'
                'data: {"model":"solar-mini-4-5","choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
                "data: [DONE]\n\n"
            )
            return httpx.Response(
                200,
                content=sse_body.encode("utf-8"),
                headers={"content-type": "text/event-stream"},
            )

        settings = self._make_settings(
            dev_bearer_token="tok-stream", nomask_api_key=None
        )
        store = InMemoryStore()
        gateway = ModelGateway(
            settings,
            timings,
            transport=httpx.MockTransport(handler),
        )
        app = create_app(settings=settings, store=store, gateway=gateway)
        headers = {"Authorization": "Bearer tok-stream"}

        with TestClient(app) as client:
            conv_id = client.post(
                "/v1/conversations",
                json={"title": "Streamed", "default_mode": "discussion"},
                headers=headers,
            ).json()["id"]

            start_resp = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "hello stream", "stream": True},
                headers={**headers, "X-Provider-Key": provider_key},
            )
            self.assertEqual(start_resp.status_code, 201)
            body = start_resp.json()
            self.assertEqual(body["run"]["status"], "running")
            self.assertEqual(body["user_message"]["role"], "user")
            self.assertIsNone(body["assistant_message"])
            run_id = body["run"]["id"]

            ticket_resp = client.post(
                f"/v1/runs/{run_id}/stream-ticket", headers=headers
            )
            self.assertEqual(ticket_resp.status_code, 201)
            ticket = ticket_resp.json()["ticket"]

            sse_resp = client.get(
                f"/v1/runs/{run_id}/events",
                headers={"X-SSE-Ticket": ticket},
            )
            self.assertEqual(sse_resp.status_code, 200)
            sse_text = sse_resp.text
            self.assertIn("event: run.started", sse_text)
            self.assertIn("event: message.delta", sse_text)
            self.assertIn('"text":"Hel"', sse_text)
            self.assertIn('"text":"lo"', sse_text)
            self.assertIn("event: run.completed", sse_text)
            self.assertIn('"provider":"nomask"', sse_text)
            self.assertIn("event: heartbeat", sse_text)
            self.assertNotIn(provider_key, sse_text)

            run_resp = client.get(f"/v1/runs/{run_id}", headers=headers)
            self.assertEqual(run_resp.status_code, 200)
            run_body = run_resp.json()
            self.assertEqual(run_body["status"], "completed")
            self.assertEqual(run_body["provider"], NOMASK_PROVIDER)
            self.assertEqual(run_body["model"], "solar-mini-4-5")

            msgs_resp = client.get(
                f"/v1/conversations/{conv_id}/messages", headers=headers
            )
            self.assertEqual(msgs_resp.status_code, 200)
            items = msgs_resp.json()["items"]
            self.assertEqual([m["role"] for m in items], ["user", "assistant"])
            self.assertEqual(items[1]["content"], "Hello")
            self.assertEqual(items[1]["provider"], NOMASK_PROVIDER)
            self.assertEqual(items[1]["model"], "solar-mini-4-5")
            self.assertNotIn(provider_key, msgs_resp.text)

            convs_resp = client.get("/v1/conversations", headers=headers)
            self.assertEqual(convs_resp.status_code, 200)
            conv_items = convs_resp.json()["items"]
            self.assertEqual(conv_items[0]["id"], conv_id)
            self.assertEqual(conv_items[0]["title"], "Streamed")
            self.assertNotIn(provider_key, convs_resp.text)

        self.assertEqual(len(captured_requests), 1)
        self.assertEqual(
            captured_requests[0].headers.get("authorization"),
            f"Bearer {provider_key}",
        )
        payload = json.loads(captured_requests[0].content)
        self.assertIs(payload["stream"], True)
        self.assertEqual(payload["model"], "solar-mini-4-5")

        events = store.list_run_events(
            user_id=settings.dev_user_id, run_id=run_id
        )
        assert events is not None
        self.assertEqual(
            [e.event_type for e in events],
            [
                "run.started",
                "message.created",
                "message.delta",
                "message.delta",
                "run.completed",
            ],
        )
        self.assertEqual(events[2].payload["text"], "Hel")
        self.assertEqual(events[3].payload["text"], "lo")
        self.assertEqual(events[4].payload["provider"], NOMASK_PROVIDER)
        self.assertEqual(events[4].payload["model"], "solar-mini-4-5")
        self.assertNotIn(provider_key, json.dumps([e.payload for e in events]))

    def test_stream_flow_dev_echo_emits_word_chunks_with_delay(self) -> None:
        timings = load_timings(TIMINGS_FILE)
        sleeps: list[float] = []

        async def fake_sleep(delay: float) -> None:
            sleeps.append(delay)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, json={"error": "should not be called"})

        settings = self._make_settings(
            dev_bearer_token="tok-echo-stream", nomask_api_key=None
        )
        store = InMemoryStore()
        gateway = ModelGateway(
            settings,
            timings,
            transport=httpx.MockTransport(handler),
            sleep_fn=fake_sleep,
        )
        app = create_app(settings=settings, store=store, gateway=gateway)
        headers = {"Authorization": "Bearer tok-echo-stream"}

        with TestClient(app) as client:
            conv_id = client.post(
                "/v1/conversations",
                json={"title": "Echo Stream", "default_mode": "discussion"},
                headers=headers,
            ).json()["id"]
            start_resp = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "echo stream", "stream": True},
                headers=headers,
            )
            self.assertEqual(start_resp.status_code, 201)
            start_body = start_resp.json()
            self.assertIsNone(start_body["assistant_message"])
            run_id = start_body["run"]["id"]

            ticket = client.post(
                f"/v1/runs/{run_id}/stream-ticket", headers=headers
            ).json()["ticket"]
            sse_resp = client.get(
                f"/v1/runs/{run_id}/events",
                headers={"X-SSE-Ticket": ticket},
            )
            self.assertEqual(sse_resp.status_code, 200)
            self.assertIn("event: message.delta", sse_resp.text)
            self.assertIn("event: run.completed", sse_resp.text)
            self.assertIn('"provider":"dev-echo"', sse_resp.text)

            msgs = client.get(
                f"/v1/conversations/{conv_id}/messages", headers=headers
            ).json()["items"]
            assistant = msgs[1]
            self.assertEqual(assistant["provider"], DEV_ECHO_PROVIDER)
            self.assertEqual(assistant["model"], "dev-echo")
            self.assertIn("echo stream", assistant["content"])

        events = store.list_run_events(
            user_id=settings.dev_user_id, run_id=run_id
        )
        assert events is not None
        deltas = [
            e.payload["text"]
            for e in events
            if e.event_type == "message.delta"
        ]
        self.assertGreaterEqual(len(deltas), 2)
        self.assertEqual("".join(deltas), assistant["content"])
        self.assertEqual(events[-1].event_type, "run.completed")
        self.assertTrue(sleeps)
        self.assertTrue(all(delay > 0 for delay in sleeps))

    def test_stream_flow_error_marks_run_failed_without_key_leakage(self) -> None:
        timings = load_timings(TIMINGS_FILE)
        provider_key = "stream-error-secret"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(400, json={"error": "bad request"})

        settings = self._make_settings(
            dev_bearer_token="tok-stream-err", nomask_api_key=None
        )
        store = InMemoryStore()
        gateway = ModelGateway(
            settings,
            timings,
            transport=httpx.MockTransport(handler),
        )
        app = create_app(settings=settings, store=store, gateway=gateway)
        headers = {"Authorization": "Bearer tok-stream-err"}

        with TestClient(app) as client:
            conv_id = client.post(
                "/v1/conversations",
                json={"title": "Stream Error", "default_mode": "discussion"},
                headers=headers,
            ).json()["id"]
            start_resp = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "fail stream", "stream": True},
                headers={**headers, "X-Provider-Key": provider_key},
            )
            self.assertEqual(start_resp.status_code, 201)
            run_id = start_resp.json()["run"]["id"]

            ticket = client.post(
                f"/v1/runs/{run_id}/stream-ticket", headers=headers
            ).json()["ticket"]
            sse_resp = client.get(
                f"/v1/runs/{run_id}/events",
                headers={"X-SSE-Ticket": ticket},
            )
            self.assertEqual(sse_resp.status_code, 200)
            self.assertIn("event: run.failed", sse_resp.text)
            self.assertNotIn(provider_key, sse_resp.text)

            run_body = client.get(f"/v1/runs/{run_id}", headers=headers).json()
            self.assertEqual(run_body["status"], "failed")
            self.assertEqual(run_body["error_code"], "GATEWAY_UPSTREAM_REJECTED")

            msgs = client.get(
                f"/v1/conversations/{conv_id}/messages", headers=headers
            ).json()["items"]
            self.assertEqual([m["role"] for m in msgs], ["user"])

        events = store.list_run_events(
            user_id=settings.dev_user_id, run_id=run_id
        )
        assert events is not None
        self.assertEqual(events[-1].event_type, "run.failed")
        self.assertEqual(events[-1].payload["code"], "GATEWAY_UPSTREAM_REJECTED")
        self.assertIn("message", events[-1].payload)
        self.assertNotIn(provider_key, json.dumps([e.payload for e in events]))

    def test_stream_drains_events_appended_when_run_becomes_terminal(self) -> None:
        class _CompletionRaceStore(InMemoryStore):
            def __init__(self) -> None:
                super().__init__()
                self._injected = False

            def list_run_events(
                self, *, user_id, run_id, after_event_id=None
            ):
                snapshot = super().list_run_events(
                    user_id=user_id,
                    run_id=run_id,
                    after_event_id=after_event_id,
                )
                if not self._injected:
                    self._injected = True
                    self.append_run_event(
                        user_id=user_id,
                        run_id=run_id,
                        event_type="message.delta",
                        payload={"text": "final delta"},
                    )
                    self.update_run(
                        user_id=user_id,
                        run_id=run_id,
                        status="completed",
                        provider="fake-gateway",
                        model="fake-model-1",
                        finished=True,
                    )
                    self.append_run_event(
                        user_id=user_id,
                        run_id=run_id,
                        event_type="run.completed",
                        payload={
                            "run_id": run_id,
                            "status": "completed",
                            "provider": "fake-gateway",
                            "model": "fake-model-1",
                        },
                    )
                return snapshot

        class _StalledStreamGateway:
            async def stream_chat_reply(
                self,
                *,
                messages,
                mode,
                request_id=None,
                provider_key=None,
            ):
                await asyncio.Event().wait()
                yield None

        settings = self._make_settings(
            dev_bearer_token="tok-race", nomask_api_key=None
        )
        store = _CompletionRaceStore()
        app = create_app(
            settings=settings,
            store=store,
            gateway=_StalledStreamGateway(),
        )
        headers = {"Authorization": "Bearer tok-race"}

        with TestClient(app) as client:
            conv_id = client.post(
                "/v1/conversations",
                json={"title": "Race", "default_mode": "discussion"},
                headers=headers,
            ).json()["id"]
            start_resp = client.post(
                f"/v1/conversations/{conv_id}/messages",
                json={"content": "race stream", "stream": True},
                headers=headers,
            )
            self.assertEqual(start_resp.status_code, 201)
            run_id = start_resp.json()["run"]["id"]

            ticket = client.post(
                f"/v1/runs/{run_id}/stream-ticket", headers=headers
            ).json()["ticket"]
            sse_resp = client.get(
                f"/v1/runs/{run_id}/events",
                headers={"X-SSE-Ticket": ticket},
            )
            sse_text = sse_resp.text

        self.assertEqual(sse_resp.status_code, 200)
        self.assertIn('"text":"final delta"', sse_text)
        self.assertIn("event: run.completed", sse_text)
        self.assertLess(
            sse_text.index('"text":"final delta"'),
            sse_text.index("event: run.completed"),
        )
        self.assertIn("event: heartbeat", sse_text)

    def test_stream_nomask_eof_without_done_raises_invalid_response(self) -> None:
        timings = load_timings(TIMINGS_FILE)
        settings = self._make_settings(nomask_api_key="test-nomask-key")

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                content=(
                    'data: {"model":"solar-mini-4-5",'
                    '"choices":[{"delta":{"content":"Hel"}}]}\n\n'
                ).encode(),
                headers={"Content-Type": "text/event-stream"},
            )

        gw = ModelGateway(
            settings,
            timings,
            transport=httpx.MockTransport(handler),
        )

        async def collect():
            items: list[object] = []
            with self.assertRaises(GatewayError) as ctx:
                async for item in gw.stream_chat_reply(
                    messages=[{"role": "user", "content": "hi"}],
                    mode="discussion",
                ):
                    items.append(item)
            return items, ctx.exception

        items, error = asyncio.run(collect())
        self.assertEqual(len(items), 1)
        self.assertEqual(getattr(items[0], "text", None), "Hel")
        self.assertFalse(any(isinstance(i, GatewayResult) for i in items))
        self.assertEqual(error.code, "GATEWAY_INVALID_RESPONSE")

    def test_model_gateway_async_client_ignores_proxy_env(self) -> None:
        timings = load_timings(TIMINGS_FILE)
        settings = self._make_settings(nomask_api_key="test-nomask-key")

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "model": "solar-mini-4-5",
                    "choices": [{"message": {"content": "nomask ok"}}],
                },
            )

        gw = ModelGateway(
            settings,
            timings,
            transport=httpx.MockTransport(handler),
        )
        with mock.patch.object(
            httpx, "AsyncClient", wraps=httpx.AsyncClient
        ) as async_client_cls:
            res = asyncio.run(
                gw.generate_chat_reply(
                    messages=[{"role": "user", "content": "hi"}],
                    mode="discussion",
                )
            )
        self.assertEqual(res.content, "nomask ok")
        self.assertEqual(async_client_cls.call_count, 1)
        self.assertIs(async_client_cls.call_args.kwargs.get("trust_env"), False)


if __name__ == "__main__":
    unittest.main()
