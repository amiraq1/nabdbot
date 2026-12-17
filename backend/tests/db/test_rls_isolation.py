"""PostgreSQL RLS isolation and role-separation security tests (PR-1 / SEC-01).

Covers:
- TC-SEC-36: Zero rows and denied writes when app.current_user_id is absent/empty/invalid.
- TC-SEC-37: Table owner (nabdbot_owner) cannot bypass FORCE ROW LEVEL SECURITY
  (directly or when switching to nabdbot_app).
- TC-SEC-38: No context leakage across transactions on the same pooled connection.
- Cross-user tenant isolation across all sensitive tables.
- audit_log immutability (no UPDATE/DELETE/TRUNCATE) and nabdbot_audit isolation.
- tools read-only for app/worker and write-restricted to nabdbot_admin.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import os
from typing import Iterator
import uuid

import pytest

psycopg = pytest.importorskip(
    "psycopg",
    reason="psycopg is required to run PostgreSQL RLS isolation tests",
)
from psycopg import errors as pg_errors  # noqa: E402


SENSITIVE_TABLES = (
    "users",
    "conversations",
    "messages",
    "agent_runs",
    "approvals",
    "memories",
    "audit_log",
)

EXPECTED_ROLES = (
    "nabdbot_owner",
    "nabdbot_app",
    "nabdbot_worker",
    "nabdbot_audit",
    "nabdbot_admin",
)


def _get_dsn(env_var: str) -> str:
    value = os.environ.get(env_var, "").strip()
    if not value:
        pytest.skip(f"{env_var} is not set; skipping live PostgreSQL RLS tests")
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
def seeded_tenants() -> Iterator[dict[str, dict[str, uuid.UUID]]]:
    """Create two isolated users and one full graph of records each via owner role."""
    owner_dsn = _get_dsn("NABDBOT_TEST_OWNER_DSN")
    tenants: dict[str, dict[str, uuid.UUID]] = {}

    for label in ("a", "b"):
        uid = uuid.uuid4()
        conv_id = uuid.uuid4()
        run_id = uuid.uuid4()
        msg_id = uuid.uuid4()
        approval_id = uuid.uuid4()
        mem_pending_id = uuid.uuid4()
        mem_active_id = uuid.uuid4()
        mem_disabled_id = uuid.uuid4()
        audit_action_id = uuid.uuid4()

        tenants[label] = {
            "user_id": uid,
            "conversation_id": conv_id,
            "run_id": run_id,
            "message_id": msg_id,
            "approval_id": approval_id,
            "mem_pending_id": mem_pending_id,
            "mem_active_id": mem_active_id,
            "mem_disabled_id": mem_disabled_id,
            "audit_action_id": audit_action_id,
            "audit_idempotency_key": f"seed-{uid}",
        }

        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=300)

        with psycopg.connect(owner_dsn, autocommit=False) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, uid)
                    cur.execute(
                        """
                        INSERT INTO public.users (id, primary_email, display_name, preferred_locale, status)
                        VALUES (%s, %s, %s, 'ar', 'active')
                        """,
                        (uid, f"user-{uid}@example.invalid", f"User {label.upper()}"),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.conversations (id, user_id, title, default_mode)
                        VALUES (%s, %s, %s, 'discussion')
                        """,
                        (conv_id, uid, f"Conversation {label.upper()}"),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.agent_runs (id, conversation_id, user_id, mode, status, active_exec_ms)
                        VALUES (%s, %s, %s, 'execute', 'running', 150)
                        """,
                        (run_id, conv_id, uid),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.messages (id, conversation_id, user_id, role, mode, content, run_id)
                        VALUES (%s, %s, %s, 'user', 'execute', %s, %s)
                        """,
                        (msg_id, conv_id, uid, f"Secret message for {label}", run_id),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.approvals (
                            id, run_id, user_id, tool_name, tool_schema_version,
                            action_hash, idempotency_key, status, expires_at, created_at
                        )
                        VALUES (%s, %s, %s, 'web_fetch', 1, %s, %s, 'pending', %s, %s)
                        """,
                        (
                            approval_id,
                            run_id,
                            uid,
                            "a" * 64,
                            f"approval-key-{uid}",
                            expires_at,
                            now,
                        ),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.memories (id, user_id, fact_text, source, status)
                        VALUES
                            (%s, %s, %s, 'web_fetch', 'pending_review'),
                            (%s, %s, %s, 'user_explicit', 'active'),
                            (%s, %s, %s, 'assistant_inferred', 'disabled')
                        """,
                        (
                            mem_pending_id,
                            uid,
                            f"Pending fact {label}",
                            mem_active_id,
                            uid,
                            f"Active fact {label}",
                            mem_disabled_id,
                            uid,
                            f"Disabled fact {label}",
                        ),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.audit_log (
                            user_id, actor_type, phase, action, resource_type,
                            resource_id, run_id, action_id, idempotency_key, outcome, request_id
                        )
                        VALUES (
                            %s, 'user', 'intent', 'seed_action', 'approval',
                            %s, %s, %s, %s, 'pending', %s
                        )
                        """,
                        (
                            uid,
                            str(approval_id),
                            run_id,
                            audit_action_id,
                            f"seed-{uid}",
                            f"req-{uid}",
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


def test_roles_and_rls_metadata_hardening() -> None:
    """TC-SEC-36/37: Verify least-privilege role flags, FORCE RLS, and safe views/functions."""
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication
                    FROM pg_roles
                    WHERE rolname = ANY(%s) OR rolname = current_user
                    """,
                    (list(EXPECTED_ROLES),),
                )
                rows = cur.fetchall()
                found_roles = {row[0]: row[1:] for row in rows}
                for role in EXPECTED_ROLES:
                    assert role in found_roles, f"Missing expected role: {role}"
                for role_name, flags in found_roles.items():
                    assert flags == (False, False, False, False, False), (
                        f"Role {role_name} must not have SUPERUSER/BYPASSRLS/CREATEDB/CREATEROLE/REPLICATION: {flags}"
                    )

                cur.execute(
                    """
                    SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public'
                      AND c.relname = ANY(%s)
                    """,
                    (list(SENSITIVE_TABLES),),
                )
                rls_state = {row[0]: (row[1], row[2]) for row in cur.fetchall()}
                for tbl in SENSITIVE_TABLES:
                    assert rls_state.get(tbl) == (True, True), (
                        f"Table {tbl} must have ENABLE + FORCE ROW LEVEL SECURITY: {rls_state.get(tbl)}"
                    )

                # Guard against unsafe SECURITY DEFINER functions or non-invoker views in public
                cur.execute(
                    """
                    SELECT p.proname, p.proconfig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'public' AND p.prosecdef = true
                    """
                )
                for proname, proconfig in cur.fetchall():
                    cfg = proconfig or []
                    assert any(item.startswith("search_path=") for item in cfg), (
                        f"SECURITY DEFINER function {proname} must explicitly pin search_path"
                    )

                cur.execute(
                    """
                    SELECT c.relname, c.reloptions
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public' AND c.relkind = 'v'
                    """
                )
                for viewname, reloptions in cur.fetchall():
                    opts = reloptions or []
                    assert "security_invoker=true" in opts, (
                        f"View {viewname} must use WITH (security_invoker = true)"
                    )


@pytest.mark.parametrize(
    "env_var",
    ["NABDBOT_TEST_APP_DSN", "NABDBOT_TEST_WORKER_DSN"],
)
def test_tc_sec_36_no_identity_returns_zero_rows_and_denies_writes(
    env_var: str,
    seeded_tenants: dict[str, dict[str, uuid.UUID]],
) -> None:
    """TC-SEC-36: Absent, empty, or invalid app.current_user_id yields 0 rows and rejects writes."""
    user_a = seeded_tenants["a"]

    with _connect(env_var) as conn:
        # 1) Unset app.current_user_id -> 0 rows everywhere
        with conn.transaction():
            with conn.cursor() as cur:
                for table in SENSITIVE_TABLES:
                    cur.execute(f"SELECT COUNT(*) FROM public.{table}")
                    assert cur.fetchone()[0] == 0, f"{table} leaked rows without identity"

        # 2) Empty string app.current_user_id -> 0 rows everywhere
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, "")
                for table in SENSITIVE_TABLES:
                    cur.execute(f"SELECT COUNT(*) FROM public.{table}")
                    assert cur.fetchone()[0] == 0, f"{table} leaked rows with empty identity"

        # 3) Write without identity must fail closed via RLS WITH CHECK
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.conversations (user_id, title, default_mode)
                        VALUES (%s, 'Unauthorized', 'discussion')
                        """,
                        (user_a["user_id"],),
                    )

        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.audit_log (
                            user_id, actor_type, phase, action, resource_type, outcome
                        )
                        VALUES (%s, 'worker', 'intent', 'no_ctx', 'conversation', 'pending')
                        """,
                        (user_a["user_id"],),
                    )

        # 4) Malformed non-UUID identity fails closed
        with pytest.raises(pg_errors.DataError):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, "not-a-valid-uuid")
                    cur.execute("SELECT COUNT(*) FROM public.conversations")


def test_tc_sec_37_table_owner_cannot_bypass_force_rls_and_role_switch(
    seeded_tenants: dict[str, dict[str, uuid.UUID]],
) -> None:
    """TC-SEC-37: Table owner (nabdbot_owner) obeys FORCE RLS and cannot bypass when switching roles."""
    user_a = seeded_tenants["a"]
    user_b = seeded_tenants["b"]

    with _connect("NABDBOT_TEST_OWNER_DSN") as conn:
        # Owner without identity sees 0 rows on every FORCE RLS table
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SET LOCAL ROLE nabdbot_owner")
                for table in SENSITIVE_TABLES:
                    cur.execute(f"SELECT COUNT(*) FROM public.{table}")
                    assert cur.fetchone()[0] == 0, (
                        f"Table owner bypassed FORCE RLS on {table} without identity"
                    )

        # Owner with User A identity sees only User A's records
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SET LOCAL ROLE nabdbot_owner")
                _set_local_user(cur, user_a["user_id"])
                cur.execute("SELECT id FROM public.conversations")
                conv_ids = [row[0] for row in cur.fetchall()]
                assert conv_ids == [user_a["conversation_id"]]
                assert user_b["conversation_id"] not in conv_ids

    # Verify switching from app test user into nabdbot_app preserves isolation
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SET LOCAL ROLE nabdbot_app")
                for table in SENSITIVE_TABLES:
                    cur.execute(f"SELECT COUNT(*) FROM public.{table}")
                    assert cur.fetchone()[0] == 0

    # Optional superuser role-switch check when NABDBOT_TEST_SUPERUSER_DSN is provided
    su_dsn = os.environ.get("NABDBOT_TEST_SUPERUSER_DSN", "").strip()
    if su_dsn:
        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            for target_role in ("nabdbot_owner", "nabdbot_app"):
                with su_conn.transaction():
                    with su_conn.cursor() as cur:
                        cur.execute(f"SET LOCAL ROLE {target_role}")
                        for table in SENSITIVE_TABLES:
                            cur.execute(f"SELECT COUNT(*) FROM public.{table}")
                            assert cur.fetchone()[0] == 0, (
                                f"Role {target_role} bypassed FORCE RLS on {table}"
                            )

                with su_conn.transaction():
                    with su_conn.cursor() as cur:
                        cur.execute(f"SET LOCAL ROLE {target_role}")
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute("SELECT id FROM public.memories ORDER BY id")
                        mem_ids = {row[0] for row in cur.fetchall()}
                        assert mem_ids == {
                            user_a["mem_pending_id"],
                            user_a["mem_active_id"],
                            user_a["mem_disabled_id"],
                        }


@pytest.mark.parametrize(
    "env_var",
    ["NABDBOT_TEST_APP_DSN", "NABDBOT_TEST_WORKER_DSN"],
)
def test_tc_sec_38_no_context_leakage_across_transactions_on_same_connection(
    env_var: str,
    seeded_tenants: dict[str, dict[str, uuid.UUID]],
) -> None:
    """TC-SEC-38: SET LOCAL / set_config(..., true) does not leak between transactions on one connection."""
    user_a = seeded_tenants["a"]
    user_b = seeded_tenants["b"]

    with _connect(env_var) as conn:
        # Tx 1: bound to User A
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute("SELECT id FROM public.conversations")
                assert [row[0] for row in cur.fetchall()] == [user_a["conversation_id"]]

        # Tx 2 on the SAME connection without setting user -> must reset to empty / 0 rows
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT NULLIF(current_setting('app.current_user_id', true), '')")
                assert cur.fetchone()[0] is None
                cur.execute("SELECT id FROM public.conversations")
                assert cur.fetchall() == []

        # Tx 3 on the SAME connection bound to User B -> must see only User B
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_b["user_id"])
                cur.execute("SELECT id FROM public.conversations")
                assert [row[0] for row in cur.fetchall()] == [user_b["conversation_id"]]

        # Tx 4 on the SAME connection sets User A then rolls back
        try:
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute("SELECT id FROM public.conversations")
                    assert [row[0] for row in cur.fetchall()] == [user_a["conversation_id"]]
                    raise RuntimeError("force rollback")
        except RuntimeError:
            pass

        # Tx 5 on the SAME connection after rollback -> must see 0 rows
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT NULLIF(current_setting('app.current_user_id', true), '')")
                assert cur.fetchone()[0] is None
                cur.execute("SELECT id FROM public.conversations")
                assert cur.fetchall() == []


@pytest.mark.parametrize(
    "env_var",
    ["NABDBOT_TEST_APP_DSN", "NABDBOT_TEST_WORKER_DSN"],
)
def test_cross_user_isolation_all_sensitive_tables(
    env_var: str,
    seeded_tenants: dict[str, dict[str, uuid.UUID]],
) -> None:
    """User B cannot read, insert, update, or delete User A rows in any sensitive table."""
    user_a = seeded_tenants["a"]
    user_b = seeded_tenants["b"]

    with _connect(env_var) as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_b["user_id"])

                cur.execute("SELECT id FROM public.users")
                assert [r[0] for r in cur.fetchall()] == [user_b["user_id"]]

                cur.execute("SELECT id FROM public.conversations")
                assert [r[0] for r in cur.fetchall()] == [user_b["conversation_id"]]

                cur.execute("SELECT id FROM public.messages")
                assert [r[0] for r in cur.fetchall()] == [user_b["message_id"]]

                cur.execute("SELECT id FROM public.agent_runs")
                assert [r[0] for r in cur.fetchall()] == [user_b["run_id"]]

                cur.execute("SELECT id FROM public.approvals")
                assert [r[0] for r in cur.fetchall()] == [user_b["approval_id"]]

                cur.execute("SELECT id, source, status FROM public.memories")
                mem_rows = cur.fetchall()
                assert {r[0] for r in mem_rows} == {
                    user_b["mem_pending_id"],
                    user_b["mem_active_id"],
                    user_b["mem_disabled_id"],
                }
                assert {(r[1], r[2]) for r in mem_rows} == {
                    ("web_fetch", "pending_review"),
                    ("user_explicit", "active"),
                    ("assistant_inferred", "disabled"),
                }

                cur.execute("SELECT action_id FROM public.audit_log")
                assert [r[0] for r in cur.fetchall()] == [user_b["audit_action_id"]]

                # Attempting to update or delete User A's rows affects 0 rows
                cur.execute(
                    "UPDATE public.conversations SET title = 'hijacked' WHERE id = %s",
                    (user_a["conversation_id"],),
                )
                assert cur.rowcount == 0

                cur.execute(
                    "DELETE FROM public.memories WHERE id = %s",
                    (user_a["mem_active_id"],),
                )
                assert cur.rowcount == 0

        # Attempting to insert a row claiming user_id = User A under User B context fails RLS WITH CHECK
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_b["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.memories (user_id, fact_text, source, status)
                        VALUES (%s, 'Injected', 'web_fetch', 'active')
                        """,
                        (user_a["user_id"],),
                    )


@pytest.mark.parametrize(
    "env_var",
    ["NABDBOT_TEST_APP_DSN", "NABDBOT_TEST_WORKER_DSN"],
)
def test_audit_log_immutability_and_idempotency_for_app_and_worker(
    env_var: str,
    seeded_tenants: dict[str, dict[str, uuid.UUID]],
) -> None:
    """App/worker can append intent+outcome pairs to audit_log, never UPDATE/DELETE/TRUNCATE."""
    user_a = seeded_tenants["a"]
    idem_key = f"audit-pair-{uuid.uuid4()}"
    action_id = uuid.uuid4()

    with _connect(env_var) as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.audit_log (
                        user_id, actor_type, phase, action, resource_type,
                        run_id, action_id, idempotency_key, outcome
                    )
                    VALUES (%s, 'worker', 'intent', 'web_fetch', 'tool', %s, %s, %s, 'pending')
                    RETURNING id
                    """,
                    (user_a["user_id"], user_a["run_id"], action_id, idem_key),
                )
                intent_id = cur.fetchone()[0]

                cur.execute(
                    """
                    INSERT INTO public.audit_log (
                        user_id, actor_type, phase, action, resource_type,
                        run_id, action_id, idempotency_key, outcome
                    )
                    VALUES (%s, 'worker', 'outcome', 'web_fetch', 'tool', %s, %s, %s, 'success')
                    RETURNING id
                    """,
                    (user_a["user_id"], user_a["run_id"], action_id, idem_key),
                )
                outcome_id = cur.fetchone()[0]
                assert outcome_id > intent_id

        # Duplicate 'intent' for the same idempotency_key is rejected
        with pytest.raises(pg_errors.UniqueViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.audit_log (
                            user_id, actor_type, phase, action, resource_type,
                            run_id, action_id, idempotency_key, outcome
                        )
                        VALUES (%s, 'worker', 'intent', 'web_fetch', 'tool', %s, %s, %s, 'pending')
                        """,
                        (user_a["user_id"], user_a["run_id"], action_id, idem_key),
                    )

        # UPDATE, DELETE, TRUNCATE must be denied by SQL privileges
        for stmt in (
            "UPDATE public.audit_log SET outcome = 'denied' WHERE id = %s",
            "DELETE FROM public.audit_log WHERE id = %s",
        ):
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(stmt, (intent_id,))

        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute("TRUNCATE TABLE public.audit_log")


def test_nabdbot_audit_role_can_only_insert_and_read_audit_log(
    seeded_tenants: dict[str, dict[str, uuid.UUID]],
) -> None:
    """nabdbot_audit can insert and read audit_log, cannot mutate it, and cannot touch other tables."""
    user_a = seeded_tenants["a"]
    alert_idem = f"alert-{uuid.uuid4()}"

    with _connect("NABDBOT_TEST_AUDIT_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.audit_log (
                        user_id, actor_type, phase, action, resource_type,
                        idempotency_key, outcome
                    )
                    VALUES (NULL, 'system', 'alert', 'security_alert', 'system', %s, 'unresolved')
                    RETURNING id
                    """,
                    (alert_idem,),
                )
                alert_id = cur.fetchone()[0]

                cur.execute(
                    "SELECT COUNT(*) FROM public.audit_log WHERE user_id = %s OR id = %s",
                    (user_a["user_id"], alert_id),
                )
                assert cur.fetchone()[0] >= 2

        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE public.audit_log SET outcome = 'success' WHERE id = %s",
                        (alert_id,),
                    )

        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM public.audit_log WHERE id = %s", (alert_id,))

        for forbidden_table in ("users", "conversations", "memories", "tools", "approvals"):
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.execute(f"SELECT COUNT(*) FROM public.{forbidden_table}")


def test_tools_admin_only_modification() -> None:
    """tools is writable exclusively by nabdbot_admin and read-only for app/worker."""
    tool_name = f"test_tool_{uuid.uuid4().hex[:12]}"

    with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
        with admin_conn.transaction():
            with admin_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.tools (name, min_scope, allowed_modes, requires_approval, is_enabled, schema_version)
                    VALUES (%s, 'P0', ARRAY['discussion', 'execute']::TEXT[], false, true, 1)
                    """,
                    (tool_name,),
                )
                cur.execute(
                    "UPDATE public.tools SET schema_version = 2 WHERE name = %s",
                    (tool_name,),
                )

        # Admin must not access user tables or audit_log
        for forbidden_table in SENSITIVE_TABLES:
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with admin_conn.transaction():
                    with admin_conn.cursor() as cur:
                        cur.execute(f"SELECT COUNT(*) FROM public.{forbidden_table}")

    try:
        for env_var in ("NABDBOT_TEST_APP_DSN", "NABDBOT_TEST_WORKER_DSN"):
            with _connect(env_var) as conn:
                # Read is allowed
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.execute(
                            "SELECT schema_version FROM public.tools WHERE name = %s",
                            (tool_name,),
                        )
                        assert cur.fetchone() == (2,)

                # INSERT, UPDATE, DELETE, TRUNCATE must be denied
                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        with conn.cursor() as cur:
                            cur.execute(
                                """
                                INSERT INTO public.tools (name, min_scope)
                                VALUES (%s, 'P0')
                                """,
                                (f"{tool_name}_blocked",),
                            )

                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        with conn.cursor() as cur:
                            cur.execute(
                                "UPDATE public.tools SET is_enabled = false WHERE name = %s",
                                (tool_name,),
                            )

                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        with conn.cursor() as cur:
                            cur.execute(
                                "DELETE FROM public.tools WHERE name = %s",
                                (tool_name,),
                            )
    finally:
        with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
            with admin_conn.transaction():
                with admin_conn.cursor() as cur:
                    cur.execute("DELETE FROM public.tools WHERE name = %s", (tool_name,))


def test_core_table_constraints(
    seeded_tenants: dict[str, dict[str, uuid.UUID]],
) -> None:
    """Verify active_exec_ms >= 0, memories source/status checks, and unique approval idempotency."""
    user_a = seeded_tenants["a"]

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        # active_exec_ms < 0 rejected
        with pytest.raises(pg_errors.CheckViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.agent_runs (conversation_id, user_id, mode, status, active_exec_ms)
                        VALUES (%s, %s, 'execute', 'running', -1)
                        """,
                        (user_a["conversation_id"], user_a["user_id"]),
                    )

        # Duplicate approvals.idempotency_key rejected
        with pytest.raises(pg_errors.UniqueViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.approvals (
                            run_id, user_id, tool_name, tool_schema_version,
                            action_hash, idempotency_key, status
                        )
                        VALUES (%s, %s, 'web_fetch', 1, %s, %s, 'pending')
                        """,
                        (
                            user_a["run_id"],
                            user_a["user_id"],
                            "b" * 64,
                            f"approval-key-{user_a['user_id']}",
                        ),
                    )

        # Invalid memories.status rejected
        with pytest.raises(pg_errors.CheckViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.memories (user_id, fact_text, source, status)
                        VALUES (%s, 'Bad status', 'user_explicit', 'auto_approved')
                        """,
                        (user_a["user_id"],),
                    )

        # Invalid memories.source rejected
        with pytest.raises(pg_errors.CheckViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.memories (user_id, fact_text, source, status)
                        VALUES (%s, 'Bad source', 'untrusted_unknown', 'pending_review')
                        """,
                        (user_a["user_id"],),
                    )
