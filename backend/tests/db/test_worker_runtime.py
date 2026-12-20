"""Live PostgreSQL security tests for worker tenant dispatch and audit access."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import os
from typing import Iterator
import uuid

import pytest


def _strict() -> bool:
    return os.environ.get("NABDBOT_STRICT_DB_TESTS", "").strip() == "1"


try:
    import psycopg
except ImportError as exc:
    if _strict():
        pytest.fail(f"psycopg required for strict DB tests: {exc}", pytrace=False)
    psycopg = pytest.importorskip("psycopg", reason="requires PostgreSQL")
from psycopg import errors as pg_errors  # noqa: E402


def _dsn(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        if _strict():
            pytest.fail(f"{name} required when NABDBOT_STRICT_DB_TESTS=1")
        pytest.skip(f"{name} is not set; skipping live PostgreSQL worker tests")
    return value


@contextmanager
def _connect(name: str) -> Iterator[psycopg.Connection]:
    with psycopg.connect(_dsn(name), autocommit=False) as conn:
        yield conn


def _ctx(cur: psycopg.Cursor, uid: uuid.UUID | str) -> None:
    cur.execute("SELECT set_config('app.current_user_id', %s, true)", (str(uid),))


@pytest.fixture
def outbox_tenants() -> Iterator[dict[str, uuid.UUID]]:
    owner_dsn = _dsn("NABDBOT_TEST_OWNER_DSN")
    tenants = {key: uuid.uuid4() for key in ("eligible", "leased", "future")}
    with psycopg.connect(owner_dsn) as conn, conn.transaction(), conn.cursor() as cur:
        for key, uid in tenants.items():
            _ctx(cur, uid)
            cur.execute(
                "INSERT INTO public.users (id, primary_email, display_name, preferred_locale, status) "
                "VALUES (%s, %s, %s, 'en', 'active')",
                (uid, f"runtime-{uid}@example.invalid", key),
            )
            cur.execute(
                "INSERT INTO public.outbox "
                "(user_id, topic, payload, available_at, lease_owner, lease_token, lease_expires_at) "
                "VALUES (%s, 'test', %s::jsonb, %s, %s, %s, %s)",
                (
                    uid,
                    '{"secret":"must_not_be_returned"}',
                    datetime.now(timezone.utc) - timedelta(minutes=1),
                    f"fixture-{key}",
                    uuid.uuid4(),
                    datetime.now(timezone.utc) - timedelta(minutes=1)
                    if key == "eligible" else datetime.now(timezone.utc) + timedelta(minutes=5),
                ),
            )
        _ctx(cur, tenants["future"])
        cur.execute(
            "INSERT INTO public.outbox (user_id, topic, payload, available_at) VALUES (%s, 'later', '{}'::jsonb, %s)",
            (tenants["future"], datetime.now(timezone.utc) + timedelta(minutes=5)),
        )
    try:
        yield tenants
    finally:
        with psycopg.connect(owner_dsn) as conn, conn.transaction(), conn.cursor() as cur:
            for uid in tenants.values():
                _ctx(cur, uid)
                cur.execute("DELETE FROM public.users WHERE id = %s", (uid,))


def test_worker_discovers_only_eligible_tenant_ids_without_context(outbox_tenants: dict[str, uuid.UUID]) -> None:
    with _connect("NABDBOT_TEST_WORKER_DSN") as conn:
        with conn.transaction(), conn.cursor() as cur:
            cur.execute("SELECT user_id FROM public.discover_outbox_tenants(10)")
            rows = {row[0] for row in cur.fetchall()}
            assert rows == {outbox_tenants["eligible"]}
            assert "must_not_be_returned" not in repr(rows)
            cur.execute("SELECT payload FROM public.outbox")
            assert cur.fetchall() == []


def test_worker_discovery_bounds_and_role_gating(outbox_tenants: dict[str, uuid.UUID]) -> None:
    with _connect("NABDBOT_TEST_WORKER_DSN") as conn:
        with pytest.raises(pg_errors.InvalidParameterValue):
            with conn.transaction(), conn.cursor() as cur:
                cur.execute("SELECT * FROM public.discover_outbox_tenants(101)")
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction(), conn.cursor() as cur:
                cur.execute("SELECT * FROM public.discover_outbox_tenants(10)")


def test_worker_claim_requires_valid_tenant_context_and_isolated(outbox_tenants: dict[str, uuid.UUID]) -> None:
    eligible = outbox_tenants["eligible"]
    with _connect("NABDBOT_TEST_WORKER_DSN") as conn:
        with conn.transaction(), conn.cursor() as cur:
            cur.execute("SELECT * FROM public.claim_outbox(10, 60, 'runtime-test')")
            assert cur.fetchall() == []
        with pytest.raises(pg_errors.DataError):
            with conn.transaction(), conn.cursor() as cur:
                _ctx(cur, "not-a-uuid")
                cur.execute("SELECT * FROM public.claim_outbox(10, 60, 'runtime-test')")
        with conn.transaction(), conn.cursor() as cur:
            _ctx(cur, uuid.uuid4())
            cur.execute("SELECT * FROM public.claim_outbox(10, 60, 'runtime-test')")
            assert cur.fetchall() == []
        with conn.transaction(), conn.cursor() as cur:
            _ctx(cur, eligible)
            cur.execute("SELECT user_id, payload FROM public.claim_outbox(10, 60, 'runtime-test')")
            rows = cur.fetchall()
            assert len(rows) == 1
            assert rows[0][0] == eligible
            assert rows[0][1] == {"secret": "must_not_be_returned"}


def test_worker_run_finalizer_is_tenant_bound_and_does_not_grant_direct_updates(
    outbox_tenants: dict[str, uuid.UUID],
) -> None:
    uid = outbox_tenants["eligible"]
    conversation_id = uuid.uuid4()
    run_id = uuid.uuid4()
    with _connect("NABDBOT_TEST_OWNER_DSN") as conn:
        with conn.transaction(), conn.cursor() as cur:
            _ctx(cur, uid)
            cur.execute(
                "INSERT INTO public.conversations (id, user_id, title, default_mode) "
                "VALUES (%s, %s, 'worker finalizer test', 'execute')",
                (conversation_id, uid),
            )
            cur.execute(
                "INSERT INTO public.agent_runs (id, conversation_id, user_id, mode, status) "
                "VALUES (%s, %s, %s, 'execute', 'awaiting_approval')",
                (run_id, conversation_id, uid),
            )

    with _connect("NABDBOT_TEST_WORKER_DSN") as conn:
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    "SELECT public.finalize_worker_run(%s, 'completed', NULL, "
                    "'approval.executed', '{\"approval_id\":\"test\"}'::jsonb)",
                    (run_id,),
                )
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction(), conn.cursor() as cur:
                _ctx(cur, uid)
                cur.execute("UPDATE public.agent_runs SET status = 'completed' WHERE id = %s", (run_id,))
        with conn.transaction(), conn.cursor() as cur:
            _ctx(cur, uid)
            cur.execute(
                "SELECT public.finalize_worker_run(%s, 'completed', NULL, "
                "'approval.executed', '{\"approval_id\":\"test\"}'::jsonb)",
                (run_id,),
            )
            assert cur.fetchone()[0] is True
        with conn.transaction(), conn.cursor() as cur:
            _ctx(cur, uid)
            cur.execute(
                "SELECT public.finalize_worker_run(%s, 'completed', NULL, "
                "'approval.executed', '{\"approval_id\":\"test\"}'::jsonb)",
                (run_id,),
            )
            assert cur.fetchone()[0] is False

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction(), conn.cursor() as cur:
                _ctx(cur, uid)
                cur.execute(
                    "SELECT public.finalize_worker_run(%s, 'completed', NULL, "
                    "'approval.executed', '{\"approval_id\":\"test\"}'::jsonb)",
                    (run_id,),
                )

    with _connect("NABDBOT_TEST_OWNER_DSN") as conn:
        with conn.transaction(), conn.cursor() as cur:
            _ctx(cur, uid)
            cur.execute("SELECT status FROM public.agent_runs WHERE id = %s", (run_id,))
            assert cur.fetchone()[0] == "completed"
            cur.execute(
                "SELECT count(*) FROM public.run_events WHERE run_id = %s AND event_type = 'approval.executed'",
                (run_id,),
            )
            assert cur.fetchone()[0] == 1


def test_worker_and_app_audit_chain_access_is_context_bound(outbox_tenants: dict[str, uuid.UUID]) -> None:
    uid = outbox_tenants["eligible"]
    worker_corr = uuid.uuid4()
    app_corr = uuid.uuid4()
    with _connect("NABDBOT_TEST_WORKER_DSN") as conn:
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction(), conn.cursor() as cur:
                cur.execute("SELECT * FROM public.record_audit_intent(%s, 'worker', 'runtime_test', 'job')", (worker_corr,))
        with conn.transaction(), conn.cursor() as cur:
            _ctx(cur, uid)
            cur.execute(
                "SELECT audit_id, sequence, entry_hash FROM public.record_audit_intent(%s, 'worker', 'runtime_test', 'job')",
                (worker_corr,),
            )
            intent_id, seq, entry_hash = cur.fetchone()
            assert intent_id > 0 and seq > 0 and len(entry_hash.strip()) == 64
            cur.execute("SELECT audit_id, sequence, prev_hash FROM public.record_audit_outcome(%s, 'success')", (worker_corr,))
            outcome_id, outcome_seq, prev_hash = cur.fetchone()
            assert outcome_id > intent_id
            assert outcome_seq == seq + 1
            assert prev_hash == entry_hash
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction(), conn.cursor() as cur:
                _ctx(cur, uid)
                cur.execute(
                    "INSERT INTO public.audit_log (user_id, actor_type, phase, action, resource_type, outcome) "
                    "VALUES (%s, 'worker', 'intent', 'blocked', 'job', 'pending')", (uid,),
                )
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction(), conn.cursor() as cur:
                cur.execute("SELECT * FROM public.record_audit_intent(%s, 'user', 'runtime_test', 'job')", (app_corr,))
        with conn.transaction(), conn.cursor() as cur:
            _ctx(cur, uid)
            cur.execute(
                "SELECT audit_id, sequence, entry_hash FROM public.record_audit_intent(%s, 'user', 'runtime_test', 'job')",
                (app_corr,),
            )
            intent_id, seq, entry_hash = cur.fetchone()
            assert intent_id > 0 and seq > 0 and len(entry_hash.strip()) == 64
            cur.execute("SELECT audit_id, sequence, prev_hash FROM public.record_audit_outcome(%s, 'success')", (app_corr,))
            outcome_id, outcome_seq, prev_hash = cur.fetchone()
            assert outcome_id > intent_id
            assert outcome_seq == seq + 1
            assert prev_hash == entry_hash
