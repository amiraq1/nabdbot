"""Production API integration tests against PostgreSQL 16 and the non-privileged app role."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import threading
from typing import Any
import uuid

import pytest
from fastapi.testclient import TestClient

try:
    import psycopg
except ImportError as exc:  # pragma: no cover - enforced by strict CI setup
    if os.environ.get("NABDBOT_STRICT_DB_TESTS", "").strip() == "1":
        pytest.fail(f"psycopg is required for strict Postgres API tests: {exc}", pytrace=False)
    psycopg = pytest.importorskip("psycopg", reason="PostgreSQL driver required")

from app.core.config import Settings
from app.core.oidc import pkce_s256
from app.core.tokens import issue_access_token, verify_access_token
from app.main import create_app
from app.modules.gateway.client import GatewayResult, GatewayStreamDelta
from app.modules.store.postgres_store import PostgresStore


REDIRECT_URI = "com.nabdbot.app:/oauth2redirect"


def _strict_db() -> bool:
    return os.environ.get("NABDBOT_STRICT_DB_TESTS", "").strip() == "1"


def _dsn(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        if _strict_db():
            pytest.fail(f"{name} is required when NABDBOT_STRICT_DB_TESTS=1")
        pytest.skip(f"{name} is not set; skipping PostgreSQL production API tests")
    return value


class FakeOIDCProvider:
    def __init__(self) -> None:
        self.claims: dict[str, Any] = {
            "sub": "unused-google-subject",
            "email": "unused@example.invalid",
            "email_verified": True,
            "name": "API Test User",
        }

    def authorization_url(
        self, *, state: str, nonce: str, redirect_uri: str, code_challenge: str
    ) -> str:
        return (
            "https://accounts.google.com/o/oauth2/v2/auth?"
            f"state={state}&nonce={nonce}&redirect_uri={redirect_uri}&code_challenge={code_challenge}"
        )

    async def exchange_code(
        self, *, code: str, redirect_uri: str, code_verifier: str, nonce_hash: str
    ) -> dict[str, Any]:
        assert code
        assert redirect_uri == REDIRECT_URI
        assert code_verifier
        assert len(nonce_hash) == 64
        return dict(self.claims)


class FakeGateway:
    def __init__(self) -> None:
        self.stream_started = asyncio.Event()

    async def generate_chat_reply(
        self,
        *,
        messages: list[dict[str, str]],
        mode: str,
        request_id: str | None = None,
        provider_key: str | None = None,
    ) -> GatewayResult:
        return GatewayResult(
            content="production-api-test-answer",
            provider="nomask",
            model="solar-mini-4-5",
            usage={"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 1},
        )

    async def stream_chat_reply(
        self,
        *,
        messages: list[dict[str, str]],
        mode: str,
        request_id: str | None = None,
        provider_key: str | None = None,
    ):
        yield GatewayStreamDelta(text="partial")
        self.stream_started.set()
        await asyncio.Event().wait()


@dataclass
class ApiContext:
    client: TestClient
    store: PostgresStore
    settings: Settings
    oidc: FakeOIDCProvider
    gateway: FakeGateway
    owner_dsn: str
    user_ids: list[str] = field(default_factory=list)
    challenge_hashes: list[str] = field(default_factory=list)

    def create_user(self, label: str) -> dict[str, str]:
        suffix = uuid.uuid4().hex
        session = self.store.create_oidc_session(
            provider_subject=f"postgres-api-{label}-{suffix}",
            email=f"{label}-{suffix}@example.invalid",
            display_name=f"API {label}",
            device_id=f"test-device-{label}",
            max_sessions=5,
            refresh_token_ttl_days=30,
        )
        self.user_ids.append(session["user_id"])
        access = issue_access_token(
            self.settings,
            user_id=session["user_id"],
            session_id=session["session_id"],
            ttl_seconds=900,
        )
        return {
            **{key: str(value) for key, value in session.items()},
            "access_token": access,
        }

    def headers(self, user: dict[str, str]) -> dict[str, str]:
        return {"Authorization": f"Bearer {user['access_token']}"}

    def cleanup(self) -> None:
        with psycopg.connect(self.owner_dsn) as conn:
            with conn.transaction():
                conn.execute("SET LOCAL ROLE nabdbot_owner")
                for user_id in self.user_ids:
                    conn.execute(
                        "SELECT set_config('app.current_user_id', %s, true)", (user_id,)
                    )
                    conn.execute("DELETE FROM public.users WHERE id = %s", (user_id,))
                for state_hash in self.challenge_hashes:
                    conn.execute(
                        "SELECT set_config('app.oidc_state_hash', %s, true)", (state_hash,)
                    )
                    conn.execute(
                        "DELETE FROM public.oidc_auth_challenges WHERE state_hash = %s",
                        (state_hash,),
                    )


@pytest.fixture()
def pg_api() -> Any:
    app_dsn = _dsn("NABDBOT_TEST_APP_DSN")
    owner_dsn = _dsn("NABDBOT_TEST_OWNER_DSN")
    settings = Settings(
        # Exercise PostgreSQL/RLS API behavior locally without requiring TLS on the test server.
        # Production startup and its strict TLS contract are covered by focused config tests.
        app_env="test",
        database_url=app_dsn,
        oidc_client_id="postgres-api-test-client",
        oidc_redirect_uris=(REDIRECT_URI,),
        jwt_secret="test-only-jwt-signing-secret-with-at-least-32-bytes",
        nomask_api_key="test-only-provider-key",
    )
    store = PostgresStore.from_settings(settings)
    oidc = FakeOIDCProvider()
    gateway = FakeGateway()
    application = create_app(
        settings=settings,
        store=store,
        gateway=gateway,
        oidc_provider=oidc,
    )
    with TestClient(application) as client:
        context = ApiContext(client, store, settings, oidc, gateway, owner_dsn)
        try:
            yield context
        finally:
            context.cleanup()


def _create_conversation(ctx: ApiContext, user: dict[str, str]) -> dict[str, Any]:
    response = ctx.client.post(
        "/v1/conversations",
        headers=ctx.headers(user),
        json={"title": "Tenant private", "default_mode": "discussion"},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_postgres_http_tenant_isolation_sse_retry_and_cancellation(pg_api: ApiContext) -> None:
    ctx = pg_api
    user_a = ctx.create_user("tenant-a")
    user_b = ctx.create_user("tenant-b")
    conversation = _create_conversation(ctx, user_a)
    conversation_id = conversation["id"]

    assert ctx.client.get(
        f"/v1/conversations/{conversation_id}/messages", headers=ctx.headers(user_b)
    ).status_code == 404
    assert ctx.client.delete(
        f"/v1/conversations/{conversation_id}", headers=ctx.headers(user_b)
    ).status_code == 404
    run = ctx.store.create_run(
        user_id=user_a["user_id"], conversation_id=conversation_id, mode="discussion"
    )
    assert run is not None
    ctx.store.update_run(user_id=user_a["user_id"], run_id=run.id, status="completed", finished=True)
    assert ctx.client.get(
        f"/v1/runs/{run.id}", headers=ctx.headers(user_b)
    ).status_code == 404
    ctx.store.append_run_event(
        user_id=user_a["user_id"], run_id=run.id, event_type="run.completed",
        payload={"run_id": run.id, "status": "completed"},
    )
    ticket_response = ctx.client.post(
        f"/v1/runs/{run.id}/sse-ticket", headers=ctx.headers(user_a)
    )
    assert ticket_response.status_code == 201, ticket_response.text
    ticket = ticket_response.json()["ticket"]

    malformed = ctx.client.get(
        f"/v1/runs/{run.id}/events",
        headers={"X-SSE-Ticket": ticket, "Last-Event-ID": "not-an-integer"},
    )
    assert malformed.status_code == 400
    assert malformed.json()["error"]["code"] == "INVALID_LAST_EVENT_ID"

    retry = ctx.client.get(
        f"/v1/runs/{run.id}/events", headers={"X-SSE-Ticket": ticket}
    )
    assert retry.status_code == 200
    assert "run.completed" in retry.text

    second_ticket = ctx.client.post(
        f"/v1/runs/{run.id}/sse-ticket", headers=ctx.headers(user_a)
    )
    assert second_ticket.status_code == 201
    cross_tenant_stream = ctx.client.get(
        f"/v1/runs/{run.id}/events",
        headers={
            "X-SSE-Ticket": second_ticket.json()["ticket"],
            "Authorization": f"Bearer {user_b['access_token']}",
        },
    )
    assert cross_tenant_stream.status_code == 403
    assert cross_tenant_stream.json()["error"]["code"] == "SSE_TICKET_OWNER_MISMATCH"

    message_response = ctx.client.post(
        f"/v1/conversations/{conversation_id}/messages",
        headers=ctx.headers(user_a),
        json={"content": "cancel this stream", "stream": True},
    )
    assert message_response.status_code == 201, message_response.text
    streaming_run_id = message_response.json()["run"]["id"]
    stream_ticket = ctx.client.post(
        f"/v1/runs/{streaming_run_id}/sse-ticket", headers=ctx.headers(user_a)
    )
    assert stream_ticket.status_code == 201, stream_ticket.text
    cancelled = ctx.client.post(
        f"/v1/runs/{streaming_run_id}/cancel",
        headers=ctx.headers(user_a),
        json={"reason": "user_requested"},
    )
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json() == {"run_id": streaming_run_id, "status": "cancelled"}
    after_cancel = ctx.client.get(
        f"/v1/runs/{streaming_run_id}/events",
        headers={"X-SSE-Ticket": stream_ticket.json()["ticket"]},
    )
    assert after_cancel.status_code == 401


def test_oidc_exchange_refresh_replay_and_logout_revoke_sessions(pg_api: ApiContext) -> None:
    ctx = pg_api
    verifier = "a" * 43
    state_start = ctx.client.post(
        "/v1/auth/oidc/start",
        json={"redirect_uri": REDIRECT_URI, "code_challenge": pkce_s256(verifier)},
    )
    assert state_start.status_code == 201, state_start.text
    state = state_start.json()["state"]
    ctx.challenge_hashes.append(hashlib.sha256(state.encode("utf-8")).hexdigest())

    wrong_pkce = ctx.client.post(
        "/v1/auth/oidc/exchange",
        json={
            "code": "auth-code",
            "state": state,
            "code_verifier": "b" * 43,
            "redirect_uri": REDIRECT_URI,
            "device_id": "pixel-test",
        },
    )
    assert wrong_pkce.status_code == 401
    assert wrong_pkce.json()["error"]["code"] == "OIDC_PKCE_MISMATCH"

    verifier = "c" * 43
    ctx.oidc.claims = {
        "sub": f"valid-google-{uuid.uuid4().hex}",
        "email": f"oidc-{uuid.uuid4().hex}@example.invalid",
        "email_verified": True,
        "name": "OIDC API Test",
    }
    start = ctx.client.post(
        "/v1/auth/oidc/start",
        json={"redirect_uri": REDIRECT_URI, "code_challenge": pkce_s256(verifier)},
    )
    assert start.status_code == 201, start.text
    state = start.json()["state"]
    ctx.challenge_hashes.append(hashlib.sha256(state.encode("utf-8")).hexdigest())
    exchanged = ctx.client.post(
        "/v1/auth/oidc/exchange",
        json={
            "code": "valid-auth-code",
            "state": state,
            "code_verifier": verifier,
            "redirect_uri": REDIRECT_URI,
            "device_id": "pixel-test",
        },
    )
    assert exchanged.status_code == 200, exchanged.text
    body = exchanged.json()
    claims = verify_access_token(ctx.settings, body["access_token"])
    ctx.user_ids.append(claims["sub"])
    session_id = claims["sid"]
    assert ctx.client.post(
        "/v1/conversations", headers={"Authorization": f"Bearer {body['access_token']}"},
        json={"title": "OIDC signed in"},
    ).status_code == 201

    rotated = ctx.client.post("/v1/auth/refresh", json={"refresh_token": body["refresh_token"]})
    assert rotated.status_code == 200, rotated.text
    replay = ctx.client.post("/v1/auth/refresh", json={"refresh_token": body["refresh_token"]})
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "REFRESH_TOKEN_REUSE"
    assert not ctx.store.is_session_active(user_id=claims["sub"], session_id=session_id)
    assert ctx.client.post(
        "/v1/conversations", headers={"Authorization": f"Bearer {rotated.json()['access_token']}"},
        json={"title": "revoked session"},
    ).status_code == 401

    logged_out_user = ctx.create_user("logout")
    logout = ctx.client.post(
        "/v1/auth/logout",
        json={"refresh_token": logged_out_user["refresh_token"], "all_sessions": False},
    )
    assert logout.status_code == 204
    assert not ctx.store.is_session_active(
        user_id=logged_out_user["user_id"], session_id=logged_out_user["session_id"]
    )
    assert ctx.client.post(
        "/v1/auth/refresh", json={"refresh_token": logged_out_user["refresh_token"]}
    ).status_code == 401

    subject = f"logout-all-{uuid.uuid4().hex}"
    first_session = ctx.store.create_oidc_session(
        provider_subject=subject,
        email=f"logout-all-{uuid.uuid4().hex}@example.invalid",
        display_name="All-sessions API Test",
        device_id="device-one",
        max_sessions=5,
        refresh_token_ttl_days=30,
    )
    second_session = ctx.store.create_oidc_session(
        provider_subject=subject,
        email=f"logout-all-{uuid.uuid4().hex}@example.invalid",
        display_name="All-sessions API Test",
        device_id="device-two",
        max_sessions=5,
        refresh_token_ttl_days=30,
    )
    assert first_session["user_id"] == second_session["user_id"]
    ctx.user_ids.append(first_session["user_id"])
    for session in (first_session, second_session):
        session["access_token"] = issue_access_token(
            ctx.settings,
            user_id=session["user_id"],
            session_id=session["session_id"],
            ttl_seconds=900,
        )
    all_sessions_conversation = _create_conversation(ctx, first_session)
    all_sessions_run = ctx.store.create_run(
        user_id=first_session["user_id"],
        conversation_id=all_sessions_conversation["id"],
        mode="discussion",
    )
    assert all_sessions_run is not None
    ctx.store.update_run(
        user_id=first_session["user_id"],
        run_id=all_sessions_run.id,
        status="completed",
        finished=True,
    )
    pending_ticket = ctx.client.post(
        f"/v1/runs/{all_sessions_run.id}/sse-ticket",
        headers=ctx.headers(first_session),
    )
    assert pending_ticket.status_code == 201, pending_ticket.text
    logout_all = ctx.client.post(
        "/v1/auth/logout",
        json={"refresh_token": first_session["refresh_token"], "all_sessions": True},
    )
    assert logout_all.status_code == 204, logout_all.text
    assert not ctx.store.is_session_active(
        user_id=first_session["user_id"], session_id=first_session["session_id"]
    )
    assert not ctx.store.is_session_active(
        user_id=second_session["user_id"], session_id=second_session["session_id"]
    )
    assert ctx.client.get(
        f"/v1/runs/{all_sessions_run.id}/events",
        headers={"X-SSE-Ticket": pending_ticket.json()["ticket"]},
    ).status_code == 401
    assert ctx.client.post(
        "/v1/auth/refresh", json={"refresh_token": second_session["refresh_token"]}
    ).status_code == 401


def test_postgres_api_quota_reservation_settlement_and_limit_boundary(pg_api: ApiContext) -> None:
    ctx = pg_api
    user = ctx.create_user("quota-settle")
    conversation = _create_conversation(ctx, user)
    response = ctx.client.post(
        f"/v1/conversations/{conversation['id']}/messages",
        headers=ctx.headers(user),
        json={"content": "quota success", "stream": False},
    )
    assert response.status_code == 201, response.text
    assert response.json()["run"]["status"] == "completed"
    with psycopg.connect(os.environ["NABDBOT_TEST_APP_DSN"]) as conn:
        with conn.transaction():
            conn.execute("SET LOCAL ROLE nabdbot_app")
            conn.execute(
                "SELECT set_config('app.current_user_id', %s, true)", (user["user_id"],)
            )
            rows = conn.execute(
                """
                SELECT window_kind, requests_used, tokens_used
                FROM public.usage_quotas
                WHERE user_id = %s AND provider = 'nomask' AND model = 'solar-mini-4-5'
                """,
                (user["user_id"],),
            ).fetchall()
    assert {row[0] for row in rows} == {"minute", "day"}
    assert all(row[1] == 1 and row[2] == 1 for row in rows)

    capped_user = ctx.create_user("quota-capped")
    capped_conversation = _create_conversation(ctx, capped_user)
    with psycopg.connect(ctx.owner_dsn) as conn:
        with conn.transaction():
            conn.execute("SET LOCAL ROLE nabdbot_owner")
            conn.execute(
                "SELECT set_config('app.current_user_id', %s, true)",
                (capped_user["user_id"],),
            )
            minute_start, day_start = conn.execute(
                """
                SELECT date_trunc('minute', timezone('UTC', now())) AT TIME ZONE 'UTC',
                       date_trunc('day', timezone('UTC', now())) AT TIME ZONE 'UTC'
                """
            ).fetchone()
            conn.execute(
                """
                INSERT INTO public.usage_quotas (
                    user_id, provider, model, window_kind, window_start,
                    requests_used, requests_limit, tokens_used, tokens_limit
                ) VALUES
                    (%s, 'nomask', 'solar-mini-4-5', 'minute', %s, 0, 50, 2000000, 2000000),
                    (%s, 'nomask', 'solar-mini-4-5', 'day', %s, 0, 1000, 20000000, 20000000)
                """,
                (capped_user["user_id"], minute_start, capped_user["user_id"], day_start),
            )
    denied = ctx.client.post(
        f"/v1/conversations/{capped_conversation['id']}/messages",
        headers=ctx.headers(capped_user),
        json={"content": "quota boundary", "stream": False},
    )
    assert denied.status_code == 429
    assert denied.json()["error"]["code"] == "MODEL_QUOTA_EXCEEDED"
    assert ctx.store.list_messages(
        user_id=capped_user["user_id"], conversation_id=capped_conversation["id"]
    ) == []

    racing_user = ctx.create_user("quota-race")
    racing_conversation = _create_conversation(ctx, racing_user)
    with psycopg.connect(ctx.owner_dsn) as conn:
        with conn.transaction():
            conn.execute("SET LOCAL ROLE nabdbot_owner")
            conn.execute(
                "SELECT set_config('app.current_user_id', %s, true)",
                (racing_user["user_id"],),
            )
            minute_start, day_start = conn.execute(
                """
                SELECT date_trunc('minute', timezone('UTC', now())) AT TIME ZONE 'UTC',
                       date_trunc('day', timezone('UTC', now())) AT TIME ZONE 'UTC'
                """
            ).fetchone()
            conn.execute(
                """
                INSERT INTO public.usage_quotas (
                    user_id, provider, model, window_kind, window_start,
                    requests_used, requests_limit, tokens_used, tokens_limit
                ) VALUES
                    (%s, 'nomask', 'solar-mini-4-5', 'minute', %s, 49, 50, 0, 2000000),
                    (%s, 'nomask', 'solar-mini-4-5', 'day', %s, 49, 1000, 0, 20000000)
                """,
                (racing_user["user_id"], minute_start, racing_user["user_id"], day_start),
            )

    workers = 8
    barrier = threading.Barrier(workers)

    def submit_at_quota_boundary(index: int) -> int:
        app = create_app(
            settings=ctx.settings,
            store=ctx.store,
            gateway=ctx.gateway,
            oidc_provider=ctx.oidc,
        )
        with TestClient(app) as client:
            barrier.wait(timeout=10)
            result = client.post(
                f"/v1/conversations/{racing_conversation['id']}/messages",
                headers=ctx.headers(racing_user),
                json={"content": f"concurrent request {index}", "stream": False},
            )
            return result.status_code

    with ThreadPoolExecutor(max_workers=workers) as executor:
        outcomes = list(executor.map(submit_at_quota_boundary, range(workers)))
    assert outcomes.count(201) == 1, outcomes
    assert outcomes.count(429) == workers - 1, outcomes
    with psycopg.connect(os.environ["NABDBOT_TEST_APP_DSN"]) as conn:
        with conn.transaction():
            conn.execute("SET LOCAL ROLE nabdbot_app")
            conn.execute(
                "SELECT set_config('app.current_user_id', %s, true)",
                (racing_user["user_id"],),
            )
            rows = conn.execute(
                """
                SELECT window_kind, requests_used, tokens_used
                FROM public.usage_quotas
                WHERE user_id = %s AND provider = 'nomask' AND model = 'solar-mini-4-5'
                """,
                (racing_user["user_id"],),
            ).fetchall()
    assert {row[0]: row[1:] for row in rows} == {
        "minute": (50, 1),
        "day": (50, 1),
    }


def test_postgres_api_shutdown_finalizes_unstarted_stream_task(pg_api: ApiContext) -> None:
    ctx = pg_api
    user = ctx.create_user("shutdown-finalize")
    conversation = _create_conversation(ctx, user)
    run = ctx.store.create_run(
        user_id=user["user_id"],
        conversation_id=conversation["id"],
        mode="discussion",
    )
    assert run is not None
    assert ctx.store.update_run(
        user_id=user["user_id"], run_id=run.id, status="running"
    ) is not None
    reservation_result = ctx.store.reserve_model_quota(
        user_id=user["user_id"],
        provider="nomask",
        model="solar-mini-4-5",
        estimated_tokens=17,
        allow_paid_fallback=False,
    )
    assert reservation_result["allowed"]
    reservation = {
        "provider": "nomask",
        "model": "solar-mini-4-5",
        "estimated_tokens": 17,
        "minute_window_start": reservation_result["minute_window_start"],
        "day_window_start": reservation_result["day_window_start"],
    }

    application = create_app(
        settings=ctx.settings,
        store=ctx.store,
        gateway=ctx.gateway,
        oidc_provider=ctx.oidc,
    )

    async def shutdown_with_unstarted_task() -> None:
        async with application.router.lifespan_context(application):
            async def dormant_stream() -> None:
                await asyncio.sleep(60)

            task = asyncio.create_task(dormant_stream())
            application.state.stream_tasks.add(task)
            application.state.run_tasks[run.id] = task
            application.state.run_task_users[run.id] = user["user_id"]
            application.state.run_quota_reservations[run.id] = reservation

    asyncio.run(shutdown_with_unstarted_task())
    finalized = ctx.store.get_run(user_id=user["user_id"], run_id=run.id)
    assert finalized is not None
    assert finalized.status == "cancelled"
    with psycopg.connect(os.environ["NABDBOT_TEST_APP_DSN"]) as conn:
        with conn.transaction():
            conn.execute("SET LOCAL ROLE nabdbot_app")
            conn.execute(
                "SELECT set_config('app.current_user_id', %s, true)",
                (user["user_id"],),
            )
            rows = conn.execute(
                """
                SELECT window_kind, requests_used, tokens_used
                FROM public.usage_quotas
                WHERE user_id = %s AND provider = 'nomask' AND model = 'solar-mini-4-5'
                """,
                (user["user_id"],),
            ).fetchall()
    assert {row[0]: row[1:] for row in rows} == {
        "minute": (1, 0),
        "day": (1, 0),
    }
