"""PostgreSQL atomic approvals (SEC-02) and Model Gateway quotas (SEC-09) tests (PR-3).

Covers:
- ENABLE + FORCE ROW LEVEL SECURITY on usage_quotas and SECURITY INVOKER + pinned
  search_path verification on all PR-3 SQL functions and trigger helpers.
- Least-privilege grants: PR-3 functions executable only by nabdbot_app; model_providers
  and model_gateway_config writable only by nabdbot_admin (read-only for app/worker).
- Atomic approval lifecycle: decide once (approve/reject), reject path blocks consume,
  expiry at consume (300s TTL enforced at consumption), expire_approvals(), hash mismatch
  refusal, snapshot/hash immutability, concurrent consume race (exactly one winner),
  and concurrent decide race (exactly one winner).
- Model Gateway registry seeding (ADR-008: nomask/solar-mini-4-5 primary enabled,
  cloudflare/gpt-oss-120b disabled pending auth recheck, nvidia/kimi-k3.1-pro second fallback).
- Atomic quota reservation (reserve_model_quota) up to limit then denied, token settlement
  (settle_model_quota), concurrent quota race never exceeding limits (TC-SEC-44),
  cross-user fail-closed isolation, composite FK enforcement, and hard refusal of
  paid fallback (TC-SEC-32 / allow_paid_fallback=false).
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import threading
from typing import Any, Iterator
import uuid

import pytest


def _is_strict_db_tests() -> bool:
    return os.environ.get("NABDBOT_STRICT_DB_TESTS", "").strip() == "1"


try:
    import psycopg
except ImportError as exc:
    if _is_strict_db_tests():
        pytest.fail(
            f"psycopg is required when NABDBOT_STRICT_DB_TESTS=1: {exc}",
            pytrace=False,
        )
    psycopg = pytest.importorskip(
        "psycopg",
        reason="psycopg is required to run PostgreSQL approvals/gateway tests",
    )
from psycopg import errors as pg_errors  # noqa: E402


PR3_FUNCTIONS = (
    "approvals_enforce_immutable_fields",
    "decide_approval",
    "consume_approval",
    "expire_approvals",
    "reserve_model_quota",
    "settle_model_quota",
)

APP_ONLY_FUNCTIONS = (
    "decide_approval",
    "consume_approval",
    "expire_approvals",
    "reserve_model_quota",
    "settle_model_quota",
)


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _get_dsn(env_var: str) -> str:
    value = os.environ.get(env_var, "").strip()
    if not value:
        if _is_strict_db_tests():
            pytest.fail(f"{env_var} is required when NABDBOT_STRICT_DB_TESTS=1")
        pytest.skip(f"{env_var} is not set; skipping live PostgreSQL approvals/gateway tests")
    return value


@contextmanager
def _connect(env_var: str) -> Iterator[psycopg.Connection]:
    dsn = _get_dsn(env_var)
    conn = psycopg.connect(dsn, autocommit=False)
    try:
        yield conn
    finally:
        conn.close()


def _set_local_user(cur: psycopg.Cursor, user_id: uuid.UUID | str) -> None:
    cur.execute("SELECT set_config('app.current_user_id', %s, true)", (str(user_id),))


@pytest.fixture()
def seeded_gateway_tenants() -> Iterator[dict[str, dict[str, Any]]]:
    """Create two isolated users, conversations, runs, and pending approvals."""
    owner_dsn = _get_dsn("NABDBOT_TEST_OWNER_DSN")
    admin_dsn = _get_dsn("NABDBOT_TEST_ADMIN_DSN")
    tenants: dict[str, dict[str, Any]] = {}

    created_web_fetch = False
    with psycopg.connect(admin_dsn, autocommit=False) as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.tools (
                        name, min_scope, allowed_modes, requires_approval, is_enabled, schema_version
                    )
                    VALUES ('web_fetch', 'P0', ARRAY['execute']::TEXT[], true, true, 1)
                    ON CONFLICT (name) DO NOTHING
                    RETURNING name
                    """
                )
                created_web_fetch = cur.fetchone() is not None

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=300)

    for label in ("a", "b"):
        uid = uuid.uuid4()
        conv_id = uuid.uuid4()
        run_id = uuid.uuid4()
        approval_id = uuid.uuid4()
        action_hash = _sha256_hex(f"approval-action-{uid}")
        idem_key = f"pr3-idem-{uid}"
        snapshot = {"url": f"https://example.invalid/{label}", "method": "GET"}

        tenants[label] = {
            "user_id": uid,
            "conversation_id": conv_id,
            "run_id": run_id,
            "approval_id": approval_id,
            "action_hash": action_hash,
            "idempotency_key": idem_key,
            "snapshot": snapshot,
        }

        with psycopg.connect(owner_dsn, autocommit=False) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, uid)
                    cur.execute(
                        """
                        INSERT INTO public.users (id, primary_email, display_name, preferred_locale, status)
                        VALUES (%s, %s, %s, 'ar', 'active')
                        """,
                        (uid, f"pr3-{uid}@example.invalid", f"PR3 User {label.upper()}"),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.conversations (id, user_id, title, default_mode)
                        VALUES (%s, %s, %s, 'execute')
                        """,
                        (conv_id, uid, f"PR3 Conv {label.upper()}"),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.agent_runs (id, conversation_id, user_id, mode, status)
                        VALUES (%s, %s, %s, 'execute', 'awaiting_approval')
                        """,
                        (run_id, conv_id, uid),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.approvals (
                            id, run_id, user_id, tool_name, tool_schema_version,
                            connector_account_id, destination, action_hash,
                            idempotency_key, approved_payload_snapshot,
                            status, expires_at, created_at
                        )
                        VALUES (%s, %s, %s, 'web_fetch', 1, %s, %s, %s, %s, %s::jsonb, 'pending', %s, %s)
                        """,
                        (
                            approval_id,
                            run_id,
                            uid,
                            f"acct-{label}",
                            f"https://example.invalid/{label}",
                            action_hash,
                            idem_key,
                            json.dumps(snapshot),
                            expires_at,
                            now,
                        ),
                    )

    try:
        yield tenants
    finally:
        for data in tenants.values():
            uid = data["user_id"]
            with psycopg.connect(owner_dsn, autocommit=False) as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, uid)
                        cur.execute("DELETE FROM public.users WHERE id = %s", (uid,))
        if created_web_fetch:
            with psycopg.connect(admin_dsn, autocommit=False) as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.execute("DELETE FROM public.tools WHERE name = 'web_fetch'")


def _insert_approval(
    cur: psycopg.Cursor,
    tenant: dict[str, Any],
    *,
    status: str = "pending",
    created_at: datetime | None = None,
    expires_at: datetime | None = None,
    decided_at: datetime | None = None,
    label: str = "extra",
) -> tuple[uuid.UUID, str, str]:
    now = created_at or datetime.now(timezone.utc)
    exp = expires_at or (now + timedelta(seconds=300))
    aid = uuid.uuid4()
    action_hash = _sha256_hex(f"{label}-{aid}")
    idem_key = f"idem-{label}-{aid}"
    snapshot = {"label": label, "aid": str(aid)}

    cur.execute(
        """
        INSERT INTO public.approvals (
            id, run_id, user_id, tool_name, tool_schema_version,
            connector_account_id, destination, action_hash,
            idempotency_key, approved_payload_snapshot,
            status, decided_at, expires_at, created_at
        )
        VALUES (%s, %s, %s, 'web_fetch', 1, 'acct-test', 'https://example.invalid/item',
                %s, %s, %s::jsonb, %s, %s, %s, %s)
        """,
        (
            aid,
            tenant["run_id"],
            tenant["user_id"],
            action_hash,
            idem_key,
            json.dumps(snapshot),
            status,
            decided_at,
            exp,
            now,
        ),
    )
    return aid, action_hash, idem_key


def test_pr3_rls_metadata_and_function_hardening(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """Verify FORCE RLS on usage_quotas, SECURITY INVOKER + pinned search_path, and app-only EXECUTE."""
    user_a = seeded_gateway_tenants["a"]

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT c.relrowsecurity, c.relforcerowsecurity
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public' AND c.relname = 'usage_quotas'
                    """
                )
                assert cur.fetchone() == (True, True)

                cur.execute(
                    """
                    SELECT p.proname, p.prosecdef, p.proconfig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'public'
                      AND p.proname = ANY(%s)
                    """,
                    (list(PR3_FUNCTIONS),),
                )
                funcs = {row[0]: (row[1], row[2] or []) for row in cur.fetchall()}
                for fn_name in PR3_FUNCTIONS:
                    assert fn_name in funcs, f"Missing expected SQL function: {fn_name}"
                    is_secdef, cfg = funcs[fn_name]
                    assert is_secdef is False, f"{fn_name} must be SECURITY INVOKER"
                    assert any(item.startswith("search_path=") for item in cfg), (
                        f"{fn_name} must pin search_path: {cfg}"
                    )

    # Worker, audit, and admin roles must be denied EXECUTE on PR-3 app-only functions
    for env_var in (
        "NABDBOT_TEST_WORKER_DSN",
        "NABDBOT_TEST_AUDIT_DSN",
        "NABDBOT_TEST_ADMIN_DSN",
    ):
        with _connect(env_var) as conn:
            calls = (
                ("SELECT * FROM public.decide_approval(%s, 'approve')", (user_a["approval_id"],)),
                (
                    "SELECT * FROM public.consume_approval(%s, %s)",
                    (user_a["approval_id"], user_a["action_hash"]),
                ),
                ("SELECT public.expire_approvals()", ()),
                (
                    "SELECT * FROM public.reserve_model_quota('nomask', 'solar-mini-4-5', 100)",
                    (),
                ),
                (
                    "SELECT * FROM public.settle_model_quota('nomask', 'solar-mini-4-5', 100, 80)",
                    (),
                ),
            )
            for sql, params in calls:
                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        with conn.cursor() as cur:
                            cur.execute(sql, params)


def test_approval_decide_once_and_consume_once(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """decide_approval succeeds only once from pending; consume_approval marks consumed once."""
    user_a = seeded_gateway_tenants["a"]

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        # Invalid decision rejected
        with pytest.raises(pg_errors.CheckViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        "SELECT * FROM public.decide_approval(%s, 'maybe')",
                        (user_a["approval_id"],),
                    )

        # First decision ('approve') succeeds
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT approval_id, status, decided_at, outcome
                    FROM public.decide_approval(%s, 'approve')
                    """,
                    (user_a["approval_id"],),
                )
                aid, status, decided_at, outcome = cur.fetchone()
                assert aid == user_a["approval_id"]
                assert status == "approved"
                assert decided_at is not None
                assert outcome == "decided"

        # Second decision (even 'reject') is refused with already_decided; status stays approved
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT approval_id, status, decided_at, outcome
                    FROM public.decide_approval(%s, 'reject')
                    """,
                    (user_a["approval_id"],),
                )
                aid, status, decided_at_2, outcome = cur.fetchone()
                assert aid == user_a["approval_id"]
                assert status == "approved"
                assert decided_at_2 == decided_at
                assert outcome == "already_decided"

        # Snapshot and action_hash are immutable after creation
        with pytest.raises(pg_errors.DataException):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        UPDATE public.approvals
                        SET approved_payload_snapshot = '{"tampered": true}'::jsonb
                        WHERE id = %s
                        """,
                        (user_a["approval_id"],),
                    )

        # Consume once succeeds and returns snapshot + idempotency_key
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT approval_id, status, consumed_at, idempotency_key,
                           approved_payload_snapshot, tool_name, tool_schema_version,
                           connector_account_id, destination, outcome
                    FROM public.consume_approval(%s, %s)
                    """,
                    (user_a["approval_id"], user_a["action_hash"]),
                )
                row = cur.fetchone()
                assert row[0] == user_a["approval_id"]
                assert row[1] == "consumed"
                assert row[2] is not None
                assert row[3] == user_a["idempotency_key"]
                assert row[4] == user_a["snapshot"]
                assert row[5] == "web_fetch"
                assert row[6] == 1
                assert row[7] == "acct-a"
                assert row[8] == "https://example.invalid/a"
                assert row[9] == "consumed"

        # Replay consume fails with already_consumed
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT status, outcome FROM public.consume_approval(%s, %s)",
                    (user_a["approval_id"], user_a["action_hash"]),
                )
                assert cur.fetchone() == ("consumed", "already_consumed")

        # Cannot decide an already consumed approval
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT status, outcome FROM public.decide_approval(%s, 'reject')",
                    (user_a["approval_id"],),
                )
                assert cur.fetchone() == ("consumed", "already_consumed")


def test_approval_reject_path(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """Rejecting an approval prevents later approval or consumption."""
    user_a = seeded_gateway_tenants["a"]

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT status, decided_at, outcome FROM public.decide_approval(%s, 'reject')",
                    (user_a["approval_id"],),
                )
                status, decided_at, outcome = cur.fetchone()
                assert status == "rejected"
                assert decided_at is not None
                assert outcome == "decided"

                cur.execute(
                    "SELECT status, outcome FROM public.decide_approval(%s, 'approve')",
                    (user_a["approval_id"],),
                )
                assert cur.fetchone() == ("rejected", "already_decided")

                cur.execute(
                    "SELECT status, consumed_at, outcome FROM public.consume_approval(%s, %s)",
                    (user_a["approval_id"], user_a["action_hash"]),
                )
                assert cur.fetchone() == ("rejected", None, "rejected")


def test_approval_expiry_at_consume_and_expire_approvals(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """TC-SEC-37: 300s TTL enforced at consumption even if approved earlier; expire_approvals() sweeps pending."""
    user_a = seeded_gateway_tenants["a"]
    past_created = datetime.now(timezone.utc) - timedelta(seconds=305)
    past_expires = past_created + timedelta(seconds=300)  # expired 5s ago (clicked at 299s, consumed at 305s)
    past_decided = past_created + timedelta(seconds=299)

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                expired_approved_id, expired_approved_hash, _ = _insert_approval(
                    cur,
                    user_a,
                    status="approved",
                    created_at=past_created,
                    expires_at=past_expires,
                    decided_at=past_decided,
                    label="exp-at-consume",
                )
                expired_pending_id, _, _ = _insert_approval(
                    cur,
                    user_a,
                    status="pending",
                    created_at=past_created,
                    expires_at=past_expires,
                    label="exp-pending",
                )

                # Consume of approved-but-expired approval must be refused at consumption time
                cur.execute(
                    "SELECT status, consumed_at, outcome FROM public.consume_approval(%s, %s)",
                    (expired_approved_id, expired_approved_hash),
                )
                assert cur.fetchone() == ("expired", None, "expired")

                # decide_approval on expired pending row must also refuse and mark expired
                cur.execute(
                    "SELECT status, decided_at, outcome FROM public.decide_approval(%s, 'approve')",
                    (expired_pending_id,),
                )
                assert cur.fetchone() == ("expired", None, "expired")

                # expire_approvals() sweeps only pending expired rows and spares valid pending ones
                sweep_target_id, _, _ = _insert_approval(
                    cur,
                    user_a,
                    status="pending",
                    created_at=past_created,
                    expires_at=past_expires,
                    label="sweep-target",
                )
                cur.execute("SELECT public.expire_approvals()")
                assert cur.fetchone()[0] == 1

                cur.execute(
                    "SELECT id, status FROM public.approvals WHERE id IN (%s, %s)",
                    (sweep_target_id, user_a["approval_id"]),
                )
                statuses = dict(cur.fetchall())
                assert statuses[sweep_target_id] == "expired"
                assert statuses[user_a["approval_id"]] == "pending"


def test_approval_hash_mismatch_refused(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """consume_approval refuses wrong or malformed action_hash without consuming the approval."""
    user_a = seeded_gateway_tenants["a"]
    wrong_hash = _sha256_hex("tampered-payload")

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT outcome FROM public.decide_approval(%s, 'approve')",
                    (user_a["approval_id"],),
                )
                assert cur.fetchone()[0] == "decided"

                for bad_hash in (wrong_hash, "A" * 64, "not-hex"):
                    cur.execute(
                        "SELECT status, consumed_at, outcome FROM public.consume_approval(%s, %s)",
                        (user_a["approval_id"], bad_hash),
                    )
                    assert cur.fetchone() == ("approved", None, "action_hash_mismatch")

                # Valid hash still succeeds because mismatch did not consume or corrupt the approval
                cur.execute(
                    "SELECT status, outcome FROM public.consume_approval(%s, %s)",
                    (user_a["approval_id"], user_a["action_hash"]),
                )
                assert cur.fetchone() == ("consumed", "consumed")


def test_concurrent_consume_race_exactly_one_wins(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """TC-SEC-37: Concurrent consume_approval calls on one approved card yield exactly one winner."""
    user_a = seeded_gateway_tenants["a"]
    app_dsn = _get_dsn("NABDBOT_TEST_APP_DSN")

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT outcome FROM public.decide_approval(%s, 'approve')",
                    (user_a["approval_id"],),
                )
                assert cur.fetchone()[0] == "decided"

    workers = 4
    barrier = threading.Barrier(workers)
    outcomes: list[tuple[str, str]] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def _consume_worker() -> None:
        try:
            with psycopg.connect(app_dsn, autocommit=False) as t_conn:
                with t_conn.transaction():
                    with t_conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        barrier.wait(timeout=5)
                        cur.execute(
                            "SELECT status, outcome FROM public.consume_approval(%s, %s)",
                            (user_a["approval_id"], user_a["action_hash"]),
                        )
                        row = cur.fetchone()
                        with lock:
                            outcomes.append((row[0], row[1]))
        except BaseException as exc:  # pragma: no cover - surfaced by assertion
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_consume_worker) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert not errors, f"Concurrent consume workers raised errors: {errors}"
    assert len(outcomes) == workers
    assert outcomes.count(("consumed", "consumed")) == 1
    assert outcomes.count(("consumed", "already_consumed")) == workers - 1


def test_concurrent_decide_race_exactly_one_wins(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """Concurrent decide_approval calls (approve vs reject) allow exactly one winner."""
    user_a = seeded_gateway_tenants["a"]
    app_dsn = _get_dsn("NABDBOT_TEST_APP_DSN")
    decisions = ("approve", "reject", "approve", "reject")
    barrier = threading.Barrier(len(decisions))
    results: list[tuple[str, str]] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def _decide_worker(decision: str) -> None:
        try:
            with psycopg.connect(app_dsn, autocommit=False) as t_conn:
                with t_conn.transaction():
                    with t_conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        barrier.wait(timeout=5)
                        cur.execute(
                            "SELECT status, outcome FROM public.decide_approval(%s, %s)",
                            (user_a["approval_id"], decision),
                        )
                        row = cur.fetchone()
                        with lock:
                            results.append((row[0], row[1]))
        except BaseException as exc:  # pragma: no cover - surfaced by assertion
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_decide_worker, args=(d,)) for d in decisions]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert not errors, f"Concurrent decide workers raised errors: {errors}"
    assert len(results) == len(decisions)
    winners = [r for r in results if r[1] == "decided"]
    losers = [r for r in results if r[1] == "already_decided"]
    assert len(winners) == 1
    assert len(losers) == len(decisions) - 1
    winning_status = winners[0][0]
    assert winning_status in ("approved", "rejected")
    assert all(r[0] == winning_status for r in losers)


def test_provider_registry_seeded_and_admin_only(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """model_providers is seeded per ADR-008 and writable exclusively by nabdbot_admin."""
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT provider, model, priority, is_enabled, is_paid, rpm_limit, tpm_limit
                    FROM public.model_providers
                    ORDER BY priority ASC
                    """
                )
                rows = cur.fetchall()
                by_key = {(r[0], r[1]): r[2:] for r in rows}
                assert by_key[("nomask", "solar-mini-4-5")] == (1, True, False, 50, 2000000)
                assert by_key[("cloudflare", "gpt-oss-120b")][:3] == (2, False, False)
                assert by_key[("nvidia", "kimi-k3.1-pro")][:3] == (3, True, False)

    # app and worker can read, never write
    for env_var in ("NABDBOT_TEST_APP_DSN", "NABDBOT_TEST_WORKER_DSN"):
        with _connect(env_var) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT COUNT(*) FROM public.model_providers")
                    assert cur.fetchone()[0] >= 3

            for stmt in (
                """
                INSERT INTO public.model_providers (
                    provider, model, priority, is_enabled, is_paid,
                    rpm_limit, tpm_limit, daily_requests_limit, daily_tokens_limit
                )
                VALUES ('evil', 'paid-x', 99, true, false, 10, 1000, 100, 10000)
                """,
                "UPDATE public.model_providers SET is_enabled = true WHERE provider = 'cloudflare'",
                "DELETE FROM public.model_providers WHERE provider = 'nomask'",
            ):
                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        with conn.cursor() as cur:
                            cur.execute(stmt)

    # audit role gets zero access to model_providers, model_gateway_config, and usage_quotas
    with _connect("NABDBOT_TEST_AUDIT_DSN") as conn:
        for table in ("model_providers", "model_gateway_config", "usage_quotas"):
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.execute(f"SELECT COUNT(*) FROM public.{table}")

    # nabdbot_admin can insert, update, and delete providers (and cannot read usage_quotas)
    test_provider = f"prov-{uuid.uuid4().hex[:8]}"
    with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with admin_conn.transaction():
                with admin_conn.cursor() as cur:
                    cur.execute("SELECT COUNT(*) FROM public.usage_quotas")

        try:
            with admin_conn.transaction():
                with admin_conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.model_providers (
                            provider, model, priority, is_enabled, is_paid,
                            rpm_limit, tpm_limit, daily_requests_limit, daily_tokens_limit
                        )
                        VALUES (%s, 'test-model', 901, true, false, 10, 10000, 100, 100000)
                        """,
                        (test_provider,),
                    )
                    cur.execute(
                        "UPDATE public.model_providers SET rpm_limit = 15 WHERE provider = %s",
                        (test_provider,),
                    )
        finally:
            with admin_conn.transaction():
                with admin_conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM public.model_providers WHERE provider = %s",
                        (test_provider,),
                    )


def test_quota_reserve_up_to_limit_then_denied_and_settle(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """reserve_model_quota enforces ADR-008 50 RPM limit then denies; settle adjusts actual tokens."""
    user_a = seeded_gateway_tenants["a"]

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        # Exhaust 50 RPM for NoMask solar-mini-4-5
        last_min_start = None
        last_day_start = None
        for i in range(50):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        SELECT allowed, status, reason,
                               minute_window_start, day_window_start,
                               minute_requests_used, minute_requests_limit,
                               minute_tokens_used, day_requests_used, day_tokens_used
                        FROM public.reserve_model_quota('nomask', 'solar-mini-4-5', 100)
                        """
                    )
                    row = cur.fetchone()
                    assert row[0] is True, f"Request {i + 1}/50 unexpectedly denied: {row}"
                    assert row[1] == "allowed"
                    assert row[2] == "reserved"
                    last_min_start, last_day_start = row[3], row[4]
                    assert row[5] == i + 1
                    assert row[6] == 50
                    assert row[7] == (i + 1) * 100
                    assert row[8] == i + 1
                    assert row[9] == (i + 1) * 100

        # 51st request in same minute must be denied without modifying counters
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT allowed, status, reason
                    FROM public.reserve_model_quota('nomask', 'solar-mini-4-5', 100)
                    """
                )
                assert cur.fetchone() == (False, "denied", "minute_quota_exceeded")

                cur.execute(
                    """
                    SELECT window_kind, requests_used, tokens_used
                    FROM public.usage_quotas
                    WHERE provider = 'nomask' AND model = 'solar-mini-4-5'
                    """
                )
                by_kind = {r[0]: (r[1], r[2]) for r in cur.fetchall()}
                assert by_kind == {"minute": (50, 5000), "day": (50, 5000)}

        # Settle actual tokens (e.g. estimated 100, actual 40 -> delta -60)
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT settled, minute_tokens_used, day_tokens_used
                    FROM public.settle_model_quota(
                        'nomask', 'solar-mini-4-5', 100, 40, %s, %s
                    )
                    """,
                    (last_min_start, last_day_start),
                )
                assert cur.fetchone() == (True, 4940, 4940)


def test_concurrent_quota_race_never_exceeds_limit(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """TC-SEC-44: Concurrent reservations against remaining quota never exceed requests_limit or tokens_limit."""
    user_a = seeded_gateway_tenants["a"]
    app_dsn = _get_dsn("NABDBOT_TEST_APP_DSN")

    # Seed minute window at 49/50 used (only 1 slot remaining, like TC-SEC-44) and day window at 49/1000.
    now = datetime.now(timezone.utc)
    min_start = now.replace(second=0, microsecond=0)
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.usage_quotas (
                        user_id, provider, model, window_kind, window_start,
                        requests_used, tokens_used, requests_limit, tokens_limit
                    )
                    VALUES
                        (%s, 'nomask', 'solar-mini-4-5', 'minute', %s, 49, 4900, 50, 2000000),
                        (%s, 'nomask', 'solar-mini-4-5', 'day', %s, 49, 4900, 1000, 20000000)
                    """,
                    (user_a["user_id"], min_start, user_a["user_id"], day_start),
                )

    n_threads = 10
    barrier = threading.Barrier(n_threads)
    outcomes: list[tuple[bool, str]] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def _reserve_worker() -> None:
        try:
            with psycopg.connect(app_dsn, autocommit=False) as t_conn:
                with t_conn.transaction():
                    with t_conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        barrier.wait(timeout=5)
                        cur.execute(
                            """
                            SELECT allowed, status
                            FROM public.reserve_model_quota('nomask', 'solar-mini-4-5', 250)
                            """
                        )
                        row = cur.fetchone()
                        with lock:
                            outcomes.append((row[0], row[1]))
        except BaseException as exc:  # pragma: no cover - surfaced by assertion
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_reserve_worker) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert not errors, f"Concurrent quota workers raised errors: {errors}"
    assert len(outcomes) == n_threads
    assert outcomes.count((True, "allowed")) == 1
    assert outcomes.count((False, "denied")) == n_threads - 1

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT window_kind, requests_used, requests_limit, tokens_used, tokens_limit
                    FROM public.usage_quotas
                    WHERE provider = 'nomask' AND model = 'solar-mini-4-5'
                    """
                )
                rows = {r[0]: r[1:] for r in cur.fetchall()}
                assert rows["minute"] == (50, 50, 5150, 2000000)
                assert rows["day"] == (50, 1000, 5150, 20000000)


def test_cross_user_isolation_approvals_and_quotas(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """User B cannot see/decide/consume User A approvals or read/mutate User A quotas; missing context fails closed."""
    user_a = seeded_gateway_tenants["a"]
    user_b = seeded_gateway_tenants["b"]

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        # 1) Missing context fails closed
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM public.usage_quotas")
                assert cur.fetchone()[0] == 0

                cur.execute(
                    "SELECT outcome FROM public.decide_approval(%s, 'approve')",
                    (user_a["approval_id"],),
                )
                assert cur.fetchone()[0] == "not_found"

                cur.execute(
                    "SELECT outcome FROM public.consume_approval(%s, %s)",
                    (user_a["approval_id"], user_a["action_hash"]),
                )
                assert cur.fetchone()[0] == "not_found"

                cur.execute("SELECT public.expire_approvals()")
                assert cur.fetchone()[0] == 0

                cur.execute(
                    "SELECT allowed, status, reason FROM public.reserve_model_quota('nomask', 'solar-mini-4-5', 100)"
                )
                assert cur.fetchone() == (False, "denied", "missing_user_context")

        # Direct INSERT into usage_quotas without identity fails RLS WITH CHECK
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.usage_quotas (
                            user_id, provider, model, window_kind, window_start,
                            requests_used, tokens_used, requests_limit, tokens_limit
                        )
                        VALUES (%s, 'nomask', 'solar-mini-4-5', 'minute', now(), 0, 0, 50, 2000000)
                        """,
                        (user_a["user_id"],),
                    )

        # 2) User A reserves quota; User B sees 0 rows of User A and cannot touch User A's approval
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT allowed FROM public.reserve_model_quota('nomask', 'solar-mini-4-5', 200)"
                )
                assert cur.fetchone()[0] is True

        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_b["user_id"])
                cur.execute("SELECT COUNT(*) FROM public.usage_quotas")
                assert cur.fetchone()[0] == 0

                cur.execute(
                    "SELECT outcome FROM public.decide_approval(%s, 'approve')",
                    (user_a["approval_id"],),
                )
                assert cur.fetchone()[0] == "not_found"

                cur.execute(
                    "SELECT outcome FROM public.consume_approval(%s, %s)",
                    (user_a["approval_id"], user_a["action_hash"]),
                )
                assert cur.fetchone()[0] == "not_found"

                # User B's own quota is completely independent of User A's
                cur.execute(
                    """
                    SELECT allowed, minute_requests_used
                    FROM public.reserve_model_quota('nomask', 'solar-mini-4-5', 50)
                    """
                )
                assert cur.fetchone() == (True, 1)

        # 3) Composite FK rejects unregistered (provider, model) in usage_quotas
        with pytest.raises(pg_errors.ForeignKeyViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_b["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.usage_quotas (
                            user_id, provider, model, window_kind, window_start,
                            requests_used, tokens_used, requests_limit, tokens_limit
                        )
                        VALUES (%s, 'nomask', 'gpt-oss-120b', 'minute', date_trunc('minute', now()), 0, 0, 10, 1000)
                        """,
                        (user_b["user_id"],),
                    )


def test_paid_fallback_and_disabled_provider_refused(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """TC-SEC-32 / ADR-008: allow_paid_fallback=false is unbreakable; paid/disabled providers are refused."""
    user_a = seeded_gateway_tenants["a"]

    # 1) model_gateway_config enforces allow_paid_fallback = false via CHECK constraint
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT allow_paid_fallback FROM public.model_gateway_config WHERE singleton_key = 'default'"
                )
                assert cur.fetchone() == (False,)

        # Passing p_allow_paid_fallback=true to reserve_model_quota is refused
        with pytest.raises(pg_errors.CheckViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        "SELECT * FROM public.reserve_model_quota('nomask', 'solar-mini-4-5', 100, true)"
                    )

        # Disabled Cloudflare fallback (pending auth recheck) is refused
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT allowed, status, reason
                    FROM public.reserve_model_quota('cloudflare', 'gpt-oss-120b', 100)
                    """
                )
                assert cur.fetchone() == (False, "denied", "provider_disabled")

    # Even nabdbot_admin cannot flip allow_paid_fallback to true
    with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
        with pytest.raises(pg_errors.CheckViolation):
            with admin_conn.transaction():
                with admin_conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE public.model_gateway_config
                        SET allow_paid_fallback = true
                        WHERE singleton_key = 'default'
                        """
                    )

    # 2) Even if a paid provider row exists in model_providers, reserve_model_quota refuses it
    paid_provider = f"paid-{uuid.uuid4().hex[:8]}"
    with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
        with admin_conn.transaction():
            with admin_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.model_providers (
                        provider, model, priority, is_enabled, is_paid,
                        rpm_limit, tpm_limit, daily_requests_limit, daily_tokens_limit
                    )
                    VALUES (%s, 'paid-pro', 902, true, true, 100, 1000000, 1000, 10000000)
                    """,
                    (paid_provider,),
                )

    try:
        with _connect("NABDBOT_TEST_APP_DSN") as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        SELECT allowed, status, reason
                        FROM public.reserve_model_quota(%s, 'paid-pro', 100)
                        """,
                        (paid_provider,),
                    )
                    assert cur.fetchone() == (False, "denied", "paid_fallback_refused")

                    cur.execute(
                        "SELECT COUNT(*) FROM public.usage_quotas WHERE provider = %s",
                        (paid_provider,),
                    )
                    assert cur.fetchone()[0] == 0
    finally:
        with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
            with admin_conn.transaction():
                with admin_conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM public.model_providers WHERE provider = %s",
                        (paid_provider,),
                    )
