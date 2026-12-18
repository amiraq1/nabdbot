"""PostgreSQL audit hash chain, intent/outcome pairing, outbox, retention, and
account deletion security tests (PR-5 / SEC-05 + SEC-13).

Covers:
- ENABLE + FORCE ROW LEVEL SECURITY on audit_log, run_events, outbox, and
  deleted_accounts_tombstone, plus security_invoker=true views and pinned
  search_path on all PR-5 SQL functions.
- Least-privilege EXECUTE grants: record_audit_intent / record_audit_outcome /
  delete_user_account (nabdbot_app only), claim_outbox / complete_outbox
  (nabdbot_worker only), purge_run_events / purge_audit_log (nabdbot_admin only).
- Audit hash chain continuity (sequence, prev_hash, entry_hash SHA-256 hex check)
  and tamper-detection query (entry_hash mismatch + sequence gap detection).
- Fail-closed intent/outcome pairing and unresolved listing for intents without
  outcomes (both missing outcome and explicit unresolved phase).
- Outbox composite FK, cross-user FORCE RLS isolation, and concurrent worker
  claim race (FOR UPDATE SKIP LOCKED) guaranteeing exactly-once claiming.
- Admin-only retention purge functions respecting 7d (run_events) and 180d
  (audit_log) minimum floors and explicit confirmation guards.
- Single-transaction idempotent account deletion cascading across all user
  tables while preserving anonymized audit_log and recording a zero-PII
  deleted_accounts_tombstone entry.
- App role cannot UPDATE, DELETE, or TRUNCATE audit_log.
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
        reason="psycopg is required to run PostgreSQL audit/recovery tests",
    )
from psycopg import errors as pg_errors  # noqa: E402
from psycopg.types.json import Jsonb  # noqa: E402


PR5_TABLES = (
    "audit_log",
    "audit_checkpoints",
    "run_events",
    "outbox",
    "deleted_accounts_tombstone",
)

PR5_INVOKER_FUNCTIONS = (
    "compute_audit_entry_hash",
    "scrub_audit_metadata",
    "outbox_enforce_state_machine",
)

PR5_DEFINER_FUNCTIONS = (
    "record_audit_intent",
    "record_audit_outcome",
    "claim_outbox",
    "complete_outbox",
    "purge_run_events",
    "purge_audit_log",
    "delete_user_account",
)

PR5_VIEWS = (
    "audit_unresolved_intents",
    "audit_log_chain_verification",
)


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _get_dsn(env_var: str) -> str:
    value = os.environ.get(env_var, "").strip()
    if not value:
        if _is_strict_db_tests():
            pytest.fail(f"{env_var} is required when NABDBOT_STRICT_DB_TESTS=1")
        pytest.skip(f"{env_var} is not set; skipping live PostgreSQL audit/recovery tests")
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
def seeded_audit_tenants() -> Iterator[dict[str, dict[str, Any]]]:
    """Create two isolated tenants with users, conversations, and agent runs."""
    owner_dsn = _get_dsn("NABDBOT_TEST_OWNER_DSN")
    tenants: dict[str, dict[str, Any]] = {}

    for label in ("a", "b"):
        uid = uuid.uuid4()
        conv_id = uuid.uuid4()
        run_id = uuid.uuid4()
        tenants[label] = {
            "user_id": uid,
            "conversation_id": conv_id,
            "run_id": run_id,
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
                        (uid, f"pr5-{uid}@example.invalid", f"PR5 User {label.upper()}"),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.conversations (id, user_id, title, default_mode)
                        VALUES (%s, %s, %s, 'execute')
                        """,
                        (conv_id, uid, f"PR5 Conv {label.upper()}"),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.agent_runs (id, conversation_id, user_id, mode, status)
                        VALUES (%s, %s, %s, 'execute', 'running')
                        """,
                        (run_id, conv_id, uid),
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


def test_pr5_rls_metadata_views_and_function_grants() -> None:
    """Verify FORCE RLS, security_invoker views, pinned search_path, and role-restricted EXECUTE."""
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public'
                      AND c.relname = ANY(%s)
                    """,
                    (list(PR5_TABLES),),
                )
                rls_map = {row[0]: (row[1], row[2]) for row in cur.fetchall()}
                for tbl in PR5_TABLES:
                    assert rls_map.get(tbl) == (True, True), (
                        f"{tbl} must have ENABLE + FORCE ROW LEVEL SECURITY: {rls_map.get(tbl)}"
                    )

                cur.execute(
                    """
                    SELECT p.proname, p.prosecdef, p.proconfig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'public'
                      AND p.proname = ANY(%s)
                    """,
                    (list(PR5_INVOKER_FUNCTIONS + PR5_DEFINER_FUNCTIONS),),
                )
                funcs = {row[0]: (row[1], row[2] or []) for row in cur.fetchall()}
                for fn_name in PR5_INVOKER_FUNCTIONS:
                    assert fn_name in funcs, f"Missing expected function: {fn_name}"
                    is_secdef, cfg = funcs[fn_name]
                    assert is_secdef is False, f"{fn_name} must be SECURITY INVOKER"
                    assert any(item.startswith("search_path=") for item in cfg), (
                        f"{fn_name} must pin search_path: {cfg}"
                    )

                for fn_name in PR5_DEFINER_FUNCTIONS:
                    assert fn_name in funcs, f"Missing expected function: {fn_name}"
                    is_secdef, cfg = funcs[fn_name]
                    assert is_secdef is True, f"{fn_name} must be SECURITY DEFINER"
                    assert any(item.startswith("search_path=") for item in cfg), (
                        f"{fn_name} must pin search_path: {cfg}"
                    )

                cur.execute(
                    """
                    SELECT c.relname, c.reloptions
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public'
                      AND c.relkind = 'v'
                      AND c.relname = ANY(%s)
                    """,
                    (list(PR5_VIEWS),),
                )
                views = {row[0]: row[1] or [] for row in cur.fetchall()}
                for view_name in PR5_VIEWS:
                    assert view_name in views, f"Missing expected view: {view_name}"
                    assert "security_invoker=true" in views[view_name], (
                        f"{view_name} must declare WITH (security_invoker = true)"
                    )

                # Verify deleted_accounts_tombstone schema contains zero PII columns
                cur.execute(
                    """
                    SELECT a.attname
                    FROM pg_attribute a
                    JOIN pg_class c ON c.oid = a.attrelid
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public'
                      AND c.relname = 'deleted_accounts_tombstone'
                      AND a.attnum > 0
                      AND NOT a.attisdropped
                    """
                )
                tombstone_cols = {row[0] for row in cur.fetchall()}
                assert tombstone_cols == {"user_id_hash", "deleted_at", "purge_after"}

    # App-only functions must be denied to worker, audit, and admin
    for env_var in ("NABDBOT_TEST_WORKER_DSN", "NABDBOT_TEST_AUDIT_DSN", "NABDBOT_TEST_ADMIN_DSN"):
        with _connect(env_var) as conn:
            for sql, params in (
                (
                    "SELECT * FROM public.record_audit_intent(%s, 'worker', 'web_fetch', 'tool')",
                    (uuid.uuid4(),),
                ),
                (
                    "SELECT * FROM public.record_audit_outcome(%s, 'success')",
                    (uuid.uuid4(),),
                ),
                ("SELECT * FROM public.delete_user_account()", ()),
            ):
                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        with conn.cursor() as cur:
                            cur.execute(sql, params)

    # Worker-only functions must be denied to owner (session_user check), app, audit, and admin
    for env_var in (
        "NABDBOT_TEST_OWNER_DSN",
        "NABDBOT_TEST_APP_DSN",
        "NABDBOT_TEST_AUDIT_DSN",
        "NABDBOT_TEST_ADMIN_DSN",
    ):
        with _connect(env_var) as conn:
            for sql, params in (
                ("SELECT * FROM public.claim_outbox(5, 60)", ()),
                ("SELECT public.complete_outbox(%s, 'delivered', 30)", (1,)),
            ):
                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        with conn.cursor() as cur:
                            cur.execute(sql, params)

    # Admin-only retention purge functions must be denied to app, worker, and audit
    for env_var in ("NABDBOT_TEST_APP_DSN", "NABDBOT_TEST_WORKER_DSN", "NABDBOT_TEST_AUDIT_DSN"):
        with _connect(env_var) as conn:
            for sql in (
                "SELECT public.purge_run_events(7, true)",
                "SELECT public.purge_audit_log(180, true)",
            ):
                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        with conn.cursor() as cur:
                            cur.execute(sql)

    # Tombstone direct access denied for app, worker, and audit; admin is SELECT-only
    for env_var in ("NABDBOT_TEST_APP_DSN", "NABDBOT_TEST_WORKER_DSN", "NABDBOT_TEST_AUDIT_DSN"):
        with _connect(env_var) as conn:
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.execute("SELECT COUNT(*) FROM public.deleted_accounts_tombstone")


def test_audit_fail_closed_and_hash_chain_continuity(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """record_audit_intent/outcome fail closed without context/intent and build an unbroken SHA-256 chain."""
    user_a = seeded_audit_tenants["a"]
    corr_1 = uuid.uuid4()
    corr_2 = uuid.uuid4()

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        # 1) Missing app.current_user_id fails closed
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT * FROM public.record_audit_intent(%s, 'worker', 'web_fetch', 'tool')",
                        (corr_1,),
                    )

        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT * FROM public.record_audit_outcome(%s, 'success')",
                        (corr_1,),
                    )

        # 2) Malformed UUID identity fails closed
        with pytest.raises(pg_errors.DataError):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, "not-a-uuid")
                    cur.execute(
                        "SELECT * FROM public.record_audit_intent(%s, 'worker', 'web_fetch', 'tool')",
                        (corr_1,),
                    )

        # 3) Outcome without matching intent fails closed
        with pytest.raises(pg_errors.ForeignKeyViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        "SELECT * FROM public.record_audit_outcome(%s, 'success')",
                        (corr_1,),
                    )

        # 4) Invalid SHA-256 hex hashes rejected by CHECK constraint (tested via owner role
        # because direct INSERT into audit_log is revoked from nabdbot_app)
        with _connect("NABDBOT_TEST_OWNER_DSN") as owner_conn:
            for bad_hash in ("A" * 64, "z" * 64, "deadbeef"):
                with pytest.raises(pg_errors.CheckViolation):
                    with owner_conn.transaction():
                        with owner_conn.cursor() as cur:
                            _set_local_user(cur, user_a["user_id"])
                            cur.execute(
                                """
                                INSERT INTO public.audit_log (
                                    user_id, actor_type, phase, action, resource_type,
                                    outcome, sequence, prev_hash, entry_hash
                                )
                                VALUES (%s, 'worker', 'intent', 'bad_hash', 'tool', 'pending', 999, %s, %s)
                                """,
                                (user_a["user_id"], "0" * 64, bad_hash),
                            )

        # 5) Build a 4-entry continuous chain: intent_1 -> outcome_1 -> intent_2 -> outcome_2
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT audit_id, sequence, prev_hash, entry_hash
                    FROM public.record_audit_intent(
                        %s, 'worker', 'web_fetch', 'tool', 'https://example.invalid',
                        %s, %s, %s, '{"step": 1}'::jsonb, 'req-1'
                    )
                    """,
                    (corr_1, user_a["run_id"], uuid.uuid4(), f"idem-{corr_1}"),
                )
                id1, seq1, prev1, hash1 = cur.fetchone()

                cur.execute(
                    """
                    SELECT audit_id, phase, outcome, sequence, prev_hash, entry_hash
                    FROM public.record_audit_outcome(
                        %s, 'success', 'outcome', 'worker', NULL, NULL, NULL, NULL, NULL, NULL,
                        '{"http": 200}'::jsonb, 'req-1'
                    )
                    """,
                    (corr_1,),
                )
                id2, phase2, out2, seq2, prev2, hash2 = cur.fetchone()

                cur.execute(
                    """
                    SELECT audit_id, sequence, prev_hash, entry_hash
                    FROM public.record_audit_intent(
                        %s, 'user', 'approve_action', 'approval', 'apr-1',
                        %s, %s, %s, '{"step": 2}'::jsonb, 'req-2'
                    )
                    """,
                    (corr_2, user_a["run_id"], uuid.uuid4(), f"idem-{corr_2}"),
                )
                id3, seq3, prev3, hash3 = cur.fetchone()

                cur.execute(
                    """
                    SELECT audit_id, phase, outcome, sequence, prev_hash, entry_hash
                    FROM public.record_audit_outcome(%s, 'denied', 'outcome', 'user')
                    """,
                    (corr_2,),
                )
                id4, phase4, out4, seq4, prev4, hash4 = cur.fetchone()

                assert [seq1, seq2, seq3, seq4] == [1, 2, 3, 4]
                assert prev1 == "0" * 64
                assert prev2 == hash1
                assert prev3 == hash2
                assert prev4 == hash3
                assert len({hash1, hash2, hash3, hash4}) == 4
                assert (phase2, out2) == ("outcome", "success")
                assert (phase4, out4) == ("outcome", "denied")

                # Verification view reports all 4 entries valid
                cur.execute(
                    """
                    SELECT id, sequence, is_valid, verification_status
                    FROM public.audit_log_chain_verification
                    WHERE id = ANY(%s)
                    ORDER BY sequence ASC
                    """,
                    ([id1, id2, id3, id4],),
                )
                verified = cur.fetchall()
                assert verified == [
                    (id1, 1, True, "ok"),
                    (id2, 2, True, "ok"),
                    (id3, 3, True, "ok"),
                    (id4, 4, True, "ok"),
                ]

        # 6) Duplicate intent / duplicate outcome for same correlation_id rejected
        with pytest.raises(pg_errors.UniqueViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        "SELECT * FROM public.record_audit_intent(%s, 'worker', 'web_fetch', 'tool')",
                        (corr_1,),
                    )

        with pytest.raises(pg_errors.UniqueViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        "SELECT * FROM public.record_audit_outcome(%s, 'error')",
                        (corr_1,),
                    )


def test_audit_tamper_detection_query(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """Tamper-detection SQL query catches payload mutation and middle-row deletion."""
    su_dsn = _get_dsn("NABDBOT_TEST_SUPERUSER_DSN")
    user_a = seeded_audit_tenants["a"]
    corr_1 = uuid.uuid4()
    corr_2 = uuid.uuid4()
    inserted_ids: list[int] = []

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                for corr in (corr_1, corr_2):
                    cur.execute(
                        """
                        SELECT audit_id
                        FROM public.record_audit_intent(%s, 'worker', 'web_fetch', 'tool')
                        """,
                        (corr,),
                    )
                    inserted_ids.append(cur.fetchone()[0])
                    cur.execute(
                        """
                        SELECT audit_id
                        FROM public.record_audit_outcome(%s, 'success')
                        """,
                        (corr,),
                    )
                    inserted_ids.append(cur.fetchone()[0])

    tamper_sql = """
        WITH chained AS (
            SELECT
                a.id,
                a.sequence,
                a.prev_hash,
                a.entry_hash,
                public.compute_audit_entry_hash(
                    a.prev_hash::TEXT,
                    a.sequence,
                    a.user_id,
                    a.correlation_id,
                    a.actor_type,
                    a.phase,
                    a.action,
                    a.resource_type,
                    a.resource_id,
                    a.run_id,
                    a.action_id,
                    a.idempotency_key,
                    a.outcome,
                    a.metadata,
                    a.request_id,
                    a.created_at
                ) AS expected_entry_hash,
                LAG(a.sequence) OVER (PARTITION BY a.user_id ORDER BY a.sequence ASC) AS prev_seq,
                LAG(a.entry_hash) OVER (PARTITION BY a.user_id ORDER BY a.sequence ASC) AS prev_entry_hash
            FROM public.audit_log AS a
            WHERE a.user_id = %s
              AND a.sequence IS NOT NULL
        )
        SELECT id, sequence
        FROM chained
        WHERE entry_hash IS DISTINCT FROM expected_entry_hash
           OR (prev_seq IS NULL AND sequence = 1 AND prev_hash IS DISTINCT FROM repeat('0', 64))
           OR (prev_seq IS NOT NULL AND (sequence <> prev_seq + 1 OR prev_hash IS DISTINCT FROM prev_entry_hash))
        ORDER BY sequence ASC
    """

    try:
        # Before tampering: nabdbot_audit detects 0 tampered rows
        with _connect("NABDBOT_TEST_AUDIT_DSN") as audit_conn:
            with audit_conn.transaction():
                with audit_conn.cursor() as cur:
                    cur.execute(tamper_sql, (user_a["user_id"],))
                    assert cur.fetchall() == []

        # Simulate privileged host tamper modifying row 2's outcome directly
        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            with su_conn.transaction():
                with su_conn.cursor() as cur:
                    cur.execute(
                        "UPDATE public.audit_log SET outcome = 'denied' WHERE id = %s",
                        (inserted_ids[1],),
                    )

        with _connect("NABDBOT_TEST_AUDIT_DSN") as audit_conn:
            with audit_conn.transaction():
                with audit_conn.cursor() as cur:
                    cur.execute(tamper_sql, (user_a["user_id"],))
                    broken = cur.fetchall()
                    assert broken == [(inserted_ids[1], 2)]

                    cur.execute(
                        """
                        SELECT verification_status
                        FROM public.audit_log_chain_verification
                        WHERE id = %s
                        """,
                        (inserted_ids[1],),
                    )
                    assert cur.fetchone() == ("entry_hash_mismatch",)

        # Simulate privileged host deleting row 2 -> row 3 detects sequence_gap / prev_hash_mismatch
        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            with su_conn.transaction():
                with su_conn.cursor() as cur:
                    cur.execute("DELETE FROM public.audit_log WHERE id = %s", (inserted_ids[1],))

        with _connect("NABDBOT_TEST_AUDIT_DSN") as audit_conn:
            with audit_conn.transaction():
                with audit_conn.cursor() as cur:
                    cur.execute(tamper_sql, (user_a["user_id"],))
                    broken = cur.fetchall()
                    assert broken == [(inserted_ids[2], 3)]
    finally:
        # Clean up synthetic tampered chain rows so global audit table stays clean
        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            with su_conn.transaction():
                with su_conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM public.audit_log WHERE user_id = %s",
                        (user_a["user_id"],),
                    )


def test_audit_intent_without_outcome_unresolved_listing(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """Intents lacking a paired outcome (or explicitly marked unresolved) appear in unresolved listing."""
    user_a = seeded_audit_tenants["a"]
    user_b = seeded_audit_tenants["b"]

    corr_resolved = uuid.uuid4()
    corr_missing_outcome = uuid.uuid4()
    corr_explicit_unresolved = uuid.uuid4()
    corr_b_unresolved = uuid.uuid4()

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])

                # 1) Resolved pair
                cur.execute(
                    "SELECT audit_id FROM public.record_audit_intent(%s, 'worker', 'web_fetch', 'tool')",
                    (corr_resolved,),
                )
                cur.execute(
                    "SELECT audit_id FROM public.record_audit_outcome(%s, 'success')",
                    (corr_resolved,),
                )

                # 2) Intent left hanging (external action succeeded, outcome write never happened)
                cur.execute(
                    "SELECT audit_id FROM public.record_audit_intent(%s, 'worker', 'gmail_send', 'connector')",
                    (corr_missing_outcome,),
                )

                # 3) Intent explicitly flagged with phase='unresolved'
                cur.execute(
                    "SELECT audit_id FROM public.record_audit_intent(%s, 'worker', 'calendar_commit', 'connector')",
                    (corr_explicit_unresolved,),
                )
                cur.execute(
                    """
                    SELECT audit_id, phase, outcome
                    FROM public.record_audit_outcome(%s, 'unresolved', 'unresolved', 'worker')
                    """,
                    (corr_explicit_unresolved,),
                )
                unres_id, unres_phase, unres_outcome = cur.fetchone()
                assert (unres_phase, unres_outcome) == ("unresolved", "unresolved")

        # phase='unresolved' with non-'unresolved' outcome must fail closed
        with pytest.raises(pg_errors.CheckViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        "SELECT * FROM public.record_audit_outcome(%s, 'success', 'unresolved')",
                        (corr_missing_outcome,),
                    )

        # User B creates an unresolved intent too
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_b["user_id"])
                cur.execute(
                    "SELECT audit_id FROM public.record_audit_intent(%s, 'worker', 'web_fetch', 'tool')",
                    (corr_b_unresolved,),
                )

        # User A sees ONLY User A's unresolved intents
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT correlation_id, unresolved_audit_id
                    FROM public.audit_unresolved_intents
                    WHERE user_id = %s
                    ORDER BY intent_created_at ASC
                    """,
                    (user_a["user_id"],),
                )
                rows_a = cur.fetchall()
                assert rows_a == [
                    (corr_missing_outcome, None),
                    (corr_explicit_unresolved, unres_id),
                ]

                cur.execute(
                    "SELECT COUNT(*) FROM public.audit_unresolved_intents WHERE correlation_id = %s",
                    (corr_b_unresolved,),
                )
                assert cur.fetchone()[0] == 0

    # Audit reader role can list unresolved intents across tenants
    with _connect("NABDBOT_TEST_AUDIT_DSN") as audit_conn:
        with audit_conn.transaction():
            with audit_conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT correlation_id
                    FROM public.audit_unresolved_intents
                    WHERE correlation_id = ANY(%s)
                    """,
                    ([corr_resolved, corr_missing_outcome, corr_explicit_unresolved, corr_b_unresolved],),
                )
                listed = {row[0] for row in cur.fetchall()}
                assert listed == {corr_missing_outcome, corr_explicit_unresolved, corr_b_unresolved}


def test_outbox_isolation_composite_fk_and_claim_race_exactly_once(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """Outbox enforces FORCE RLS, composite FK, and SKIP LOCKED exactly-once concurrent worker claims."""
    user_a = seeded_audit_tenants["a"]
    user_b = seeded_audit_tenants["b"]

    with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
        # Cross-user run_id blocked by composite FK fk_outbox_run_user
        with pytest.raises(pg_errors.ForeignKeyViolation):
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, user_b["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.outbox (user_id, run_id, topic, payload)
                        VALUES (%s, %s, 'audit.export', '{}'::jsonb)
                        """,
                        (user_b["user_id"], user_a["run_id"]),
                    )

        # Invalid status rejected
        with pytest.raises(pg_errors.CheckViolation):
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.outbox (user_id, topic, status)
                        VALUES (%s, 'audit.export', 'processing')
                        """,
                        (user_a["user_id"],),
                    )

        # Enqueue 1 immediate event + 1 future-scheduled event for User A, and 1 for User B
        with app_conn.transaction():
            with app_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.outbox (user_id, run_id, topic, payload, available_at)
                    VALUES (%s, %s, 'run.dispatch', %s::jsonb, now() - INTERVAL '1 second')
                    RETURNING id
                    """,
                    (user_a["user_id"], user_a["run_id"], json.dumps({"seq": 1})),
                )
                immediate_a_id = cur.fetchone()[0]

                cur.execute(
                    """
                    INSERT INTO public.outbox (user_id, topic, payload, available_at)
                    VALUES (%s, 'run.delayed', '{}'::jsonb, now() + INTERVAL '5 minutes')
                    RETURNING id
                    """,
                    (user_a["user_id"],),
                )
                delayed_a_id = cur.fetchone()[0]

        with app_conn.transaction():
            with app_conn.cursor() as cur:
                _set_local_user(cur, user_b["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.outbox (user_id, run_id, topic, payload, available_at)
                    VALUES (%s, %s, 'run.dispatch', '{}'::jsonb, now() - INTERVAL '1 second')
                    RETURNING id
                    """,
                    (user_b["user_id"], user_b["run_id"]),
                )
                immediate_b_id = cur.fetchone()[0]

    # Worker without identity gets 0 rows (fail-closed)
    with _connect("NABDBOT_TEST_WORKER_DSN") as worker_conn:
        with worker_conn.transaction():
            with worker_conn.cursor() as cur:
                cur.execute("SELECT * FROM public.claim_outbox(10, 60)")
                assert cur.fetchall() == []

        # Worker scoped to User B cannot see or claim User A's items
        with worker_conn.transaction():
            with worker_conn.cursor() as cur:
                _set_local_user(cur, user_b["user_id"])
                cur.execute("SELECT id FROM public.outbox")
                assert [r[0] for r in cur.fetchall()] == [immediate_b_id]

    # Concurrent worker claim race on User A's single immediate item: exactly one winner
    worker_dsn = _get_dsn("NABDBOT_TEST_WORKER_DSN")
    claim_barrier = threading.Barrier(2)
    commit_barrier = threading.Barrier(2)
    results: list[list[tuple[Any, ...]]] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def _race_worker() -> None:
        try:
            with psycopg.connect(worker_dsn, autocommit=False) as w_conn:
                with w_conn.transaction():
                    with w_conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        claim_barrier.wait(timeout=10)
                        cur.execute(
                            """
                            SELECT id, attempts, status
                            FROM public.claim_outbox(5, 60)
                            """
                        )
                        claimed = cur.fetchall()
                        # Hold FOR UPDATE row lock across both workers so SKIP LOCKED is exercised
                        commit_barrier.wait(timeout=10)
                        if claimed:
                            cur.execute(
                                "SELECT public.complete_outbox(%s, 'delivered', 0)",
                                (claimed[0][0],),
                            )
                            assert cur.fetchone() == (True,)
                with lock:
                    results.append(claimed)
        except BaseException as exc:  # pragma: no cover
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_race_worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    assert not errors, f"Worker race raised unexpected errors: {errors}"
    assert len(results) == 2
    winners = [r for r in results if r]
    losers = [r for r in results if not r]
    assert len(winners) == 1
    assert len(losers) == 1
    assert winners[0] == [(immediate_a_id, 1, "pending")]

    # Delayed item was untouched; delivered item cannot be claimed again
    with _connect("NABDBOT_TEST_WORKER_DSN") as worker_conn:
        with worker_conn.transaction():
            with worker_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute("SELECT * FROM public.claim_outbox(10, 60)")
                assert cur.fetchall() == []
                cur.execute(
                    "SELECT id, status, attempts FROM public.outbox ORDER BY id ASC"
                )
                assert cur.fetchall() == [
                    (immediate_a_id, "delivered", 1),
                    (delayed_a_id, "pending", 0),
                ]


def test_retention_purge_guards_and_age_thresholds(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """Admin-only retention purges enforce explicit confirm + minimum 7d / 180d floors."""
    user_a = seeded_audit_tenants["a"]
    now = datetime.now(timezone.utc)
    old_event_ts = now - timedelta(days=8)
    fresh_event_ts = now - timedelta(days=6)
    old_audit_ts = now - timedelta(days=181)
    fresh_audit_ts = now - timedelta(days=179)

    with _connect("NABDBOT_TEST_OWNER_DSN") as owner_conn:
        with owner_conn.transaction():
            with owner_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.run_events (run_id, user_id, event_type, payload, created_at)
                    VALUES
                        (%s, %s, 'step.old', '{}'::jsonb, %s),
                        (%s, %s, 'step.fresh', '{}'::jsonb, %s)
                    RETURNING id
                    """,
                    (
                        user_a["run_id"],
                        user_a["user_id"],
                        old_event_ts,
                        user_a["run_id"],
                        user_a["user_id"],
                        fresh_event_ts,
                    ),
                )
                event_ids = [r[0] for r in cur.fetchall()]

                cur.execute(
                    """
                    INSERT INTO public.audit_log (
                        user_id, actor_type, phase, action, resource_type,
                        idempotency_key, outcome, created_at
                    )
                    VALUES
                        (%s, 'system', 'alert', 'old_alert', 'system', %s, 'unresolved', %s),
                        (%s, 'system', 'alert', 'fresh_alert', 'system', %s, 'unresolved', %s)
                    RETURNING id
                    """,
                    (
                        user_a["user_id"],
                        f"old-{uuid.uuid4()}",
                        old_audit_ts,
                        user_a["user_id"],
                        f"fresh-{uuid.uuid4()}",
                        fresh_audit_ts,
                    ),
                )
                old_audit_id, fresh_audit_id = [r[0] for r in cur.fetchall()]

        # Even nabdbot_owner cannot delete audit_log rows without app.retention_purge='true'
        with owner_conn.transaction():
            with owner_conn.cursor() as cur:
                cur.execute("DELETE FROM public.audit_log WHERE id = %s", (old_audit_id,))
                assert cur.rowcount == 0

    with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
        # Explicit confirmation guard rejects p_confirm=false
        for sql in (
            "SELECT public.purge_run_events(7, false)",
            "SELECT public.purge_audit_log(180, false)",
        ):
            with pytest.raises(pg_errors.InvalidParameterValue):
                with admin_conn.transaction():
                    with admin_conn.cursor() as cur:
                        cur.execute(sql)

        # Minimum retention floor guard rejects < 7d and < 180d
        for sql in (
            "SELECT public.purge_run_events(6, true)",
            "SELECT public.purge_audit_log(179, true)",
        ):
            with pytest.raises(pg_errors.InvalidParameterValue):
                with admin_conn.transaction():
                    with admin_conn.cursor() as cur:
                        cur.execute(sql)

        # Valid retention purge deletes only rows older than 7d / 180d
        with admin_conn.transaction():
            with admin_conn.cursor() as cur:
                cur.execute("SELECT public.purge_run_events(7, true)")
                purged_events = cur.fetchone()[0]
                assert purged_events >= 1

                cur.execute("SELECT public.purge_audit_log(180, true)")
                purged_audit = cur.fetchone()[0]
                assert purged_audit >= 1

    # Confirm fresh rows survived and expired rows were removed
    with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
        with app_conn.transaction():
            with app_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute("SELECT id FROM public.run_events ORDER BY id ASC")
                assert cur.fetchall() == [(event_ids[1],)]

                cur.execute(
                    "SELECT id FROM public.audit_log WHERE id = ANY(%s) ORDER BY id ASC",
                    ([old_audit_id, fresh_audit_id],),
                )
                assert cur.fetchall() == [(fresh_audit_id,)]


def test_account_deletion_cascade_idempotent_and_zero_pii_tombstone(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """delete_user_account removes all user data atomically, keeps anonymized audit_log, and is idempotent."""
    user_a = seeded_audit_tenants["a"]
    user_b = seeded_audit_tenants["b"]
    expected_hash_a = _sha256_hex(str(user_a["user_id"]))
    session_a = uuid.uuid4()
    token_a = uuid.uuid4()
    approval_a = uuid.uuid4()

    tool_name = f"del_test_tool_{uuid.uuid4().hex[:12]}"
    created_tool = False
    with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
        with admin_conn.transaction():
            with admin_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.tools (
                        name, min_scope, allowed_modes, requires_approval, is_enabled, schema_version
                    )
                    VALUES (%s, 'P0', ARRAY['execute']::TEXT[], true, true, 1)
                    RETURNING name
                    """,
                    (tool_name,),
                )
                created_tool = cur.fetchone() is not None

    try:
        with _connect("NABDBOT_TEST_OWNER_DSN") as owner_conn:
            for uid, conv_id, run_id, label in (
                (user_a["user_id"], user_a["conversation_id"], user_a["run_id"], "a"),
                (user_b["user_id"], user_b["conversation_id"], user_b["run_id"], "b"),
            ):
                with owner_conn.transaction():
                    with owner_conn.cursor() as cur:
                        _set_local_user(cur, uid)
                        cur.execute(
                            """
                            INSERT INTO public.identities (user_id, provider, provider_subject, email_verified)
                            VALUES (%s, 'google', %s, true)
                            """,
                            (uid, f"sub-{uid}"),
                        )
                        sid = session_a if label == "a" else uuid.uuid4()
                        tid = token_a if label == "a" else uuid.uuid4()
                        aid = approval_a if label == "a" else uuid.uuid4()
                        cur.execute(
                            """
                            INSERT INTO public.sessions (id, user_id, device_id)
                            VALUES (%s, %s, %s)
                            """,
                            (sid, uid, f"dev-{label}"),
                        )
                        cur.execute(
                            """
                            INSERT INTO public.refresh_tokens (id, session_id, user_id, token_hash)
                            VALUES (%s, %s, %s, %s)
                            """,
                            (tid, sid, uid, _sha256_hex(f"rt-{uid}")),
                        )
                        cur.execute(
                            """
                            INSERT INTO public.messages (conversation_id, user_id, role, mode, content, run_id)
                            VALUES (%s, %s, 'user', 'execute', %s, %s)
                            """,
                            (conv_id, uid, f"Private content {label}", run_id),
                        )
                        cur.execute(
                            """
                            INSERT INTO public.run_events (run_id, user_id, event_type, payload)
                            VALUES (%s, %s, 'run.started', '{}'::jsonb)
                            """,
                            (run_id, uid),
                        )
                        cur.execute(
                            """
                            INSERT INTO public.approvals (
                                id, run_id, user_id, tool_name, tool_schema_version,
                                action_hash, idempotency_key, status
                            )
                            VALUES (%s, %s, %s, %s, 1, %s, %s, 'pending')
                            """,
                            (aid, run_id, uid, tool_name, _sha256_hex(f"act-{uid}"), f"del-apr-{uid}"),
                        )
                        cur.execute(
                            """
                            INSERT INTO public.memories (user_id, fact_text, source, status)
                            VALUES (%s, %s, 'user_explicit', 'active')
                            """,
                            (uid, f"Fact {label}"),
                        )
                        cur.execute(
                            """
                            INSERT INTO public.usage_quotas (
                                user_id, provider, model, window_kind, window_start,
                                requests_used, requests_limit, tokens_used, tokens_limit
                            )
                            VALUES (%s, 'nomask', 'solar-mini-4-5', 'day', date_trunc('day', now()), 1, 100, 10, 1000)
                            """,
                            (uid,),
                        )
                        cur.execute(
                            """
                            INSERT INTO public.outbox (user_id, run_id, topic, payload)
                            VALUES (%s, %s, 'run.dispatch', '{}'::jsonb)
                            """,
                            (uid, run_id),
                        )

        corr_a = uuid.uuid4()
        with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        "SELECT audit_id FROM public.record_audit_intent(%s, 'user', 'account_activity', 'user')",
                        (corr_a,),
                    )
                    cur.execute(
                        "SELECT audit_id FROM public.record_audit_outcome(%s, 'success')",
                        (corr_a,),
                    )

            # Fail-closed checks: missing context or mismatched p_user_id must fail
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with app_conn.transaction():
                    with app_conn.cursor() as cur:
                        cur.execute("SELECT * FROM public.delete_user_account()")

            with pytest.raises(pg_errors.InsufficientPrivilege):
                with app_conn.transaction():
                    with app_conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(
                            "SELECT * FROM public.delete_user_account(%s)",
                            (user_b["user_id"],),
                        )

            # Execute deletion for User A
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute("SELECT * FROM public.delete_user_account()")
                    status_1, hash_1, del_at_1, purge_at_1, already_1 = cur.fetchone()
                    assert status_1 == "deleted"
                    assert hash_1 == expected_hash_a
                    assert already_1 is False
                    assert purge_at_1 >= del_at_1 + timedelta(days=30)

            # Second call for User A is idempotent and preserves original tombstone timestamps
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute("SELECT * FROM public.delete_user_account(%s)", (user_a["user_id"],))
                    status_2, hash_2, del_at_2, purge_at_2, already_2 = cur.fetchone()
                    assert status_2 == "already_deleted"
                    assert hash_2 == expected_hash_a
                    assert already_2 is True
                    assert del_at_2 == del_at_1
                    assert purge_at_2 == purge_at_1

            # Unknown user returns not_found without creating a tombstone
            unknown_uid = uuid.uuid4()
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, unknown_uid)
                    cur.execute("SELECT * FROM public.delete_user_account()")
                    status_u, hash_u, del_at_u, purge_at_u, already_u = cur.fetchone()
                    assert status_u == "not_found"
                    assert hash_u == _sha256_hex(str(unknown_uid))
                    assert del_at_u is None
                    assert purge_at_u is None
                    assert already_u is False

            # Verify all user-owned tables for User A have 0 rows
            user_owned_tables = (
                ("users", "id"),
                ("identities", "user_id"),
                ("sessions", "user_id"),
                ("refresh_tokens", "user_id"),
                ("conversations", "user_id"),
                ("messages", "user_id"),
                ("agent_runs", "user_id"),
                ("run_events", "user_id"),
                ("approvals", "user_id"),
                ("memories", "user_id"),
                ("usage_quotas", "user_id"),
                ("outbox", "user_id"),
            )
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    for tbl, col in user_owned_tables:
                        cur.execute(f"SELECT COUNT(*) FROM public.{tbl} WHERE {col} = %s", (user_a["user_id"],))
                        assert cur.fetchone()[0] == 0, f"{tbl} still retained rows for deleted user_a"

            # User B's data remains completely intact
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, user_b["user_id"])
                    for tbl, col in user_owned_tables:
                        cur.execute(f"SELECT COUNT(*) FROM public.{tbl} WHERE {col} = %s", (user_b["user_id"],))
                        assert cur.fetchone()[0] == 1, f"{tbl} lost User B control row"

        # Anonymized audit_log entries outlive user deletion (180d retention, ADR-004)
        with _connect("NABDBOT_TEST_AUDIT_DSN") as audit_conn:
            with audit_conn.transaction():
                with audit_conn.cursor() as cur:
                    cur.execute(
                        "SELECT COUNT(*) FROM public.audit_log WHERE correlation_id = %s",
                        (corr_a,),
                    )
                    assert cur.fetchone()[0] == 2

        # Tombstone exists for User A with hashed ID only (no PII) and none for unknown user
        with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
            with admin_conn.transaction():
                with admin_conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT user_id_hash, deleted_at, purge_after
                        FROM public.deleted_accounts_tombstone
                        WHERE user_id_hash = %s
                        """,
                        (expected_hash_a,),
                    )
                    row = cur.fetchone()
                    assert row == (expected_hash_a, del_at_1, purge_at_1)

                    cur.execute(
                        """
                        SELECT COUNT(*)
                        FROM public.deleted_accounts_tombstone
                        WHERE user_id_hash = %s
                        """,
                        (_sha256_hex(str(unknown_uid)),),
                    )
                    assert cur.fetchone()[0] == 0
    finally:
        if created_tool:
            # Remove approvals referencing the test tool for both users before deleting the tool row
            with _connect("NABDBOT_TEST_OWNER_DSN") as owner_conn:
                for uid in (user_a["user_id"], user_b["user_id"]):
                    with owner_conn.transaction():
                        with owner_conn.cursor() as cur:
                            _set_local_user(cur, uid)
                            cur.execute(
                                "DELETE FROM public.approvals WHERE user_id = %s AND tool_name = %s",
                                (uid, tool_name),
                            )
            with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
                with admin_conn.transaction():
                    with admin_conn.cursor() as cur:
                        cur.execute("DELETE FROM public.tools WHERE name = %s", (tool_name,))


def test_app_role_cannot_update_or_delete_audit_log(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """nabdbot_app cannot UPDATE, DELETE, or TRUNCATE audit_log rows created via record_audit_intent."""
    user_a = seeded_audit_tenants["a"]
    corr = uuid.uuid4()

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT audit_id FROM public.record_audit_intent(%s, 'user', 'login', 'session')",
                    (corr,),
                )
                audit_id = cur.fetchone()[0]

        for stmt in (
            "UPDATE public.audit_log SET outcome = 'success' WHERE id = %s",
            "UPDATE public.audit_log SET entry_hash = repeat('a', 64) WHERE id = %s",
            "DELETE FROM public.audit_log WHERE id = %s",
        ):
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(stmt, (audit_id,))

        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute("TRUNCATE TABLE public.audit_log")


# ---------------------------------------------------------------------------
# PR-5 Adversarial Audit Hardening Abuse Tests (H1, H2, M1, M2, M3)
# ---------------------------------------------------------------------------


def test_abuse_audit_direct_insert_fails(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """H1: Direct INSERT into audit_log and sequence advancement fail for app, worker, audit, and admin."""
    user_a = seeded_audit_tenants["a"]

    for env_var in (
        "NABDBOT_TEST_APP_DSN",
        "NABDBOT_TEST_WORKER_DSN",
        "NABDBOT_TEST_AUDIT_DSN",
        "NABDBOT_TEST_ADMIN_DSN",
    ):
        with _connect(env_var) as conn:
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(
                            """
                            INSERT INTO public.audit_log (
                                user_id, actor_type, phase, action, resource_type,
                                outcome, sequence, prev_hash, entry_hash
                            )
                            VALUES (%s, 'user', 'intent', 'direct_bypass', 'tool', 'pending', 1, %s, %s)
                            """,
                            (user_a["user_id"], "0" * 64, "a" * 64),
                        )

            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.execute("SELECT nextval('public.audit_log_id_seq')")

    # Verify record_audit_intent/outcome are SECURITY DEFINER owned by nabdbot_owner
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT p.proname, p.prosecdef, r.rolname, p.proconfig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    JOIN pg_roles r ON r.oid = p.proowner
                    WHERE n.nspname = 'public'
                      AND p.proname IN ('record_audit_intent', 'record_audit_outcome')
                    """
                )
                rows = {row[0]: row[1:] for row in cur.fetchall()}
                assert set(rows) == {"record_audit_intent", "record_audit_outcome"}
                for fn_name, (secdef, owner, cfg) in rows.items():
                    assert secdef is True, f"{fn_name} must be SECURITY DEFINER"
                    assert owner == "nabdbot_owner", f"{fn_name} must be owned by nabdbot_owner"
                    assert any(c.startswith("search_path=") for c in (cfg or [])), (
                        f"{fn_name} must pin search_path"
                    )

    # Even nabdbot_owner cannot invoke app-only record_audit_intent directly
    with _connect("NABDBOT_TEST_OWNER_DSN") as owner_conn:
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with owner_conn.transaction():
                with owner_conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        "SELECT * FROM public.record_audit_intent(%s, 'user', 'owner_call', 'tool')",
                        (uuid.uuid4(),),
                    )


def test_abuse_audit_forged_row_impossible(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """H1: Runtime roles cannot forge audit hashes/sequences, spoof another user's outcome, or forge checkpoints."""
    user_a = seeded_audit_tenants["a"]
    user_b = seeded_audit_tenants["b"]
    corr_a = uuid.uuid4()

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        # User A records a legitimate intent
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT sequence, prev_hash, entry_hash
                    FROM public.record_audit_intent(%s, 'user', 'gmail_send', 'connector')
                    """,
                    (corr_a,),
                )
                seq, prev_h, entry_h = cur.fetchone()
                assert seq == 1
                assert prev_h == "0" * 64
                assert len(entry_h) == 64

        # User B cannot forge an outcome pairing with User A's correlation_id
        with pytest.raises(pg_errors.ForeignKeyViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_b["user_id"])
                    cur.execute(
                        "SELECT * FROM public.record_audit_outcome(%s, 'success')",
                        (corr_a,),
                    )

        # App cannot insert a forged checkpoint row into audit_checkpoints
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.audit_checkpoints (user_id, chain_id, up_to_sequence, entry_hash)
                        VALUES (%s, %s, 5, %s)
                        """,
                        (user_a["user_id"], user_a["user_id"], "b" * 64),
                    )


def test_abuse_truncated_audit_chain_invalid(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """H2: Deleting the prefix of an audit chain without a checkpoint anchor is flagged 'truncated_chain'."""
    su_dsn = _get_dsn("NABDBOT_TEST_SUPERUSER_DSN")
    user_a = seeded_audit_tenants["a"]
    corr_1 = uuid.uuid4()
    corr_2 = uuid.uuid4()
    row_ids: list[int] = []

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                for corr in (corr_1, corr_2):
                    cur.execute(
                        "SELECT audit_id FROM public.record_audit_intent(%s, 'worker', 'web_fetch', 'tool')",
                        (corr,),
                    )
                    row_ids.append(cur.fetchone()[0])
                    cur.execute(
                        "SELECT audit_id FROM public.record_audit_outcome(%s, 'success')",
                        (corr,),
                    )
                    row_ids.append(cur.fetchone()[0])

    try:
        # Truncate rows 1 and 2 directly without a checkpoint anchor
        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            with su_conn.transaction():
                with su_conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM public.audit_log WHERE id = ANY(%s)",
                        (row_ids[:2],),
                    )

        with _connect("NABDBOT_TEST_AUDIT_DSN") as audit_conn:
            with audit_conn.transaction():
                with audit_conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT sequence, is_valid, verification_status
                        FROM public.audit_log_chain_verification
                        WHERE id = ANY(%s)
                        ORDER BY sequence ASC
                        """,
                        (row_ids[2:],),
                    )
                    assert cur.fetchall() == [
                        (3, False, "truncated_chain"),
                        (4, True, "ok"),
                    ]

        # Even if a checkpoint exists at seq 1 (mismatching first visible seq 3), it flags truncated_chain
        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            with su_conn.transaction():
                with su_conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.audit_checkpoints (user_id, chain_id, up_to_sequence, entry_hash)
                        VALUES (%s, %s, 1, %s)
                        """,
                        (user_a["user_id"], user_a["user_id"], "c" * 64),
                    )

        with _connect("NABDBOT_TEST_AUDIT_DSN") as audit_conn:
            with audit_conn.transaction():
                with audit_conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT sequence, is_valid, verification_status
                        FROM public.audit_log_chain_verification
                        WHERE id = %s
                        """,
                        (row_ids[2],),
                    )
                    assert cur.fetchone() == (3, False, "truncated_chain")
    finally:
        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            with su_conn.transaction():
                with su_conn.cursor() as cur:
                    cur.execute("DELETE FROM public.audit_checkpoints WHERE chain_id = %s", (user_a["user_id"],))
                    cur.execute("DELETE FROM public.audit_log WHERE user_id = %s", (user_a["user_id"],))


def _rechain_audit_rows(
    cur: psycopg.Cursor,
    row_ids: list[int],
    initial_prev_hash: str,
) -> dict[int, str]:
    """Recompute and persist consistent hash-chain links for the given audit_log IDs."""
    cur.execute(
        """
        SELECT id, sequence, user_id, correlation_id, actor_type, phase,
               action, resource_type, resource_id, run_id, action_id,
               idempotency_key, outcome, metadata, request_id, created_at
        FROM public.audit_log
        WHERE id = ANY(%s)
        ORDER BY sequence ASC
        """,
        (row_ids,),
    )
    prev_h = initial_prev_hash
    hashes_by_seq: dict[int, str] = {}
    for r in cur.fetchall():
        params = list(r[1:])
        params[12] = Jsonb(params[12]) if params[12] is not None else None
        cur.execute(
            """
            SELECT public.compute_audit_entry_hash(
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
            )
            """,
            (prev_h, *params),
        )
        new_h = cur.fetchone()[0]
        cur.execute(
            "UPDATE public.audit_log SET prev_hash = %s, entry_hash = %s WHERE id = %s",
            (prev_h, new_h, r[0]),
        )
        hashes_by_seq[r[1]] = new_h
        prev_h = new_h
    return hashes_by_seq


def test_abuse_audit_purge_checkpoint_valid(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """H2: purge_audit_log writes a checkpoint anchor before deleting so remaining and future chains verify ok."""
    su_dsn = _get_dsn("NABDBOT_TEST_SUPERUSER_DSN")
    user_a = seeded_audit_tenants["a"]
    corr_old = uuid.uuid4()
    corr_new = uuid.uuid4()
    corr_after = uuid.uuid4()
    row_ids: list[int] = []

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                for corr in (corr_old, corr_new):
                    cur.execute(
                        "SELECT audit_id FROM public.record_audit_intent(%s, 'worker', 'web_fetch', 'tool')",
                        (corr,),
                    )
                    row_ids.append(cur.fetchone()[0])
                    cur.execute(
                        "SELECT audit_id FROM public.record_audit_outcome(%s, 'success')",
                        (corr,),
                    )
                    row_ids.append(cur.fetchone()[0])

    try:
        # Backdate rows 1 & 2 (> 180d) and re-chain hashes consistently via superuser
        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            with su_conn.transaction():
                with su_conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE public.audit_log
                        SET created_at = now() - INTERVAL '185 days'
                        WHERE id = ANY(%s)
                        """,
                        (row_ids[:2],),
                    )
                    hashes_first = _rechain_audit_rows(cur, row_ids, "0" * 64)
                    hash_seq_2 = hashes_first[2]

        # Purge rows > 180d as nabdbot_admin
        with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
            with admin_conn.transaction():
                with admin_conn.cursor() as cur:
                    cur.execute("SELECT public.purge_audit_log(180, true)")
                    assert cur.fetchone()[0] == 2

        # Checkpoint was written and surviving rows 3 & 4 verify as 'ok'
        with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        SELECT up_to_sequence, entry_hash
                        FROM public.audit_checkpoints
                        WHERE user_id = %s
                        """,
                        (user_a["user_id"],),
                    )
                    assert cur.fetchall() == [(2, hash_seq_2)]

                    cur.execute(
                        """
                        SELECT sequence, is_valid, verification_status
                        FROM public.audit_log_chain_verification
                        ORDER BY sequence ASC
                        """
                    )
                    assert cur.fetchall() == [
                        (3, True, "ok"),
                        (4, True, "ok"),
                    ]

        # Even if ALL visible rows are later purged, new entries continue from the checkpoint
        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            with su_conn.transaction():
                with su_conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE public.audit_log
                        SET created_at = now() - INTERVAL '185 days'
                        WHERE id = ANY(%s)
                        """,
                        (row_ids[2:],),
                    )
                    hashes_second = _rechain_audit_rows(cur, row_ids[2:], hash_seq_2)
                    hash_seq_4 = hashes_second[4]

        with _connect("NABDBOT_TEST_ADMIN_DSN") as admin_conn:
            with admin_conn.transaction():
                with admin_conn.cursor() as cur:
                    cur.execute("SELECT public.purge_audit_log(180, true)")
                    assert cur.fetchone()[0] == 2

        with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        "SELECT sequence, prev_hash FROM public.record_audit_intent(%s, 'user', 'post_purge', 'tool')",
                        (corr_after,),
                    )
                    seq_5, prev_5 = cur.fetchone()
                    assert seq_5 == 5
                    assert prev_5 == hash_seq_4

                    cur.execute(
                        """
                        SELECT sequence, is_valid, verification_status
                        FROM public.audit_log_chain_verification
                        ORDER BY sequence ASC
                        """
                    )
                    assert cur.fetchall() == [(5, True, "ok")]
    finally:
        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            with su_conn.transaction():
                with su_conn.cursor() as cur:
                    cur.execute("DELETE FROM public.audit_checkpoints WHERE chain_id = %s", (user_a["user_id"],))
                    cur.execute("DELETE FROM public.audit_log WHERE user_id = %s", (user_a["user_id"],))


def test_abuse_direct_user_delete_fails(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """M1: Direct DELETE on public.users fails for app, worker, audit, and admin; only delete_user_account succeeds."""
    user_a = seeded_audit_tenants["a"]

    for env_var in (
        "NABDBOT_TEST_APP_DSN",
        "NABDBOT_TEST_WORKER_DSN",
        "NABDBOT_TEST_AUDIT_DSN",
        "NABDBOT_TEST_ADMIN_DSN",
    ):
        with _connect(env_var) as conn:
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute("DELETE FROM public.users WHERE id = %s", (user_a["user_id"],))

    with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
        with app_conn.transaction():
            with app_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute("SELECT status FROM public.delete_user_account()")
                assert cur.fetchone() == ("deleted",)


def test_abuse_anonymized_audit_no_pii(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """M2: Account deletion scrubs user_id and PII metadata from retained audit rows while preserving chain verification."""
    su_dsn = _get_dsn("NABDBOT_TEST_SUPERUSER_DSN")
    user_a = seeded_audit_tenants["a"]
    user_b = seeded_audit_tenants["b"]
    email_a = f"pr5-{user_a['user_id']}@example.invalid"
    email_b = f"pr5-{user_b['user_id']}@example.invalid"
    corr_a = uuid.uuid4()
    corr_b = uuid.uuid4()

    pii_meta_a = {
        "email": email_a,
        "primary_email": email_a,
        "display_name": "PR5 User A",
        "ip": "198.51.100.42",
        "user_agent": "NabdbotTest/1.0",
        "nested": {
            "phone": "+966500000001",
            "provider_subject": "google-sub-secret-a",
            "keep_flag": True,
        },
        "custom_note": f"Initiated by {email_a} ({user_a['user_id']})",
        "step": 1,
    }
    pii_meta_b = {
        "email": email_b,
        "display_name": "PR5 User B",
        "ip_address": "198.51.100.99",
        "step": 2,
    }

    with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
        with app_conn.transaction():
            with app_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT audit_id
                    FROM public.record_audit_intent(
                        %s, 'user', 'send_email', 'user', %s, %s, NULL, NULL, %s::jsonb, 'req-pii-a'
                    )
                    """,
                    (corr_a, str(user_a["user_id"]), user_a["run_id"], json.dumps(pii_meta_a)),
                )
                cur.execute(
                    """
                    SELECT audit_id
                    FROM public.record_audit_outcome(
                        %s, 'success', 'outcome', 'worker', NULL, NULL, NULL, NULL, NULL, NULL, %s::jsonb, 'req-pii-a'
                    )
                    """,
                    (corr_a, json.dumps({"recipient": "target@example.invalid", "http": 200})),
                )

                _set_local_user(cur, user_b["user_id"])
                cur.execute(
                    """
                    SELECT audit_id
                    FROM public.record_audit_intent(
                        %s, 'user', 'login', 'session', NULL, %s, NULL, NULL, %s::jsonb, 'req-pii-b'
                    )
                    """,
                    (corr_b, user_b["run_id"], json.dumps(pii_meta_b)),
                )
                cur.execute(
                    "SELECT audit_id FROM public.record_audit_outcome(%s, 'success')",
                    (corr_b,),
                )

        # Delete both accounts sequentially — neither user_id collisions nor PII may occur
        for uid in (user_a["user_id"], user_b["user_id"]):
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, uid)
                    cur.execute("SELECT status FROM public.delete_user_account()")
                    assert cur.fetchone() == ("deleted",)

        # Deleted user's app context sees 0 rows
        with app_conn.transaction():
            with app_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute("SELECT COUNT(*) FROM public.audit_log")
                assert cur.fetchone()[0] == 0

    try:
        with _connect("NABDBOT_TEST_AUDIT_DSN") as audit_conn:
            with audit_conn.transaction():
                with audit_conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT correlation_id, user_id, chain_id, anonymized, anonymized_at,
                               resource_id, metadata
                        FROM public.audit_log
                        WHERE correlation_id = ANY(%s)
                        ORDER BY sequence ASC, id ASC
                        """,
                        ([corr_a, corr_b],),
                    )
                    rows = cur.fetchall()
                    assert len(rows) == 4

                    chains_by_corr: dict[uuid.UUID, set[uuid.UUID]] = {corr_a: set(), corr_b: set()}
                    for corr, uid, chain_id, anon, anon_at, res_id, meta in rows:
                        assert uid is None
                        assert anon is True
                        assert anon_at is not None
                        assert chain_id is not None
                        assert chain_id not in (user_a["user_id"], user_b["user_id"])
                        chains_by_corr[corr].add(chain_id)
                        assert res_id != str(user_a["user_id"])

                        serialized = json.dumps(meta)
                        for forbidden in (
                            email_a,
                            email_b,
                            "PR5 User A",
                            "PR5 User B",
                            "198.51.100.42",
                            "198.51.100.99",
                            "+966500000001",
                            "google-sub-secret-a",
                            "target@example.invalid",
                            str(user_a["user_id"]),
                            str(user_b["user_id"]),
                        ):
                            assert forbidden not in serialized, f"PII leaked in metadata: {forbidden}"

                        for pii_key in ("email", "primary_email", "display_name", "ip", "ip_address", "user_agent", "recipient"):
                            assert pii_key not in meta

                    # Distinct isolated chain_ids per deleted account
                    assert len(chains_by_corr[corr_a]) == 1
                    assert len(chains_by_corr[corr_b]) == 1
                    assert chains_by_corr[corr_a] != chains_by_corr[corr_b]

                    # Both anonymized chains remain cryptographically verifiable
                    cur.execute(
                        """
                        SELECT correlation_id, sequence, is_valid, verification_status
                        FROM public.audit_log_chain_verification
                        WHERE correlation_id = ANY(%s)
                        ORDER BY correlation_id, sequence ASC
                        """,
                        ([corr_a, corr_b],),
                    )
                    verified = cur.fetchall()
                    assert len(verified) == 4
                    assert all(is_valid is True and status == "ok" for _, _, is_valid, status in verified)
    finally:
        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            with su_conn.transaction():
                with su_conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM public.audit_log WHERE correlation_id = ANY(%s)",
                        ([corr_a, corr_b],),
                    )


def test_abuse_outbox_resurrection_fails(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """M3: Outbox state-machine trigger blocks delivered/failed items from returning to pending."""
    user_a = seeded_audit_tenants["a"]

    with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
        with app_conn.transaction():
            with app_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.outbox (user_id, run_id, topic, available_at)
                    VALUES
                        (%s, %s, 'job.deliver', now() - INTERVAL '1 second'),
                        (%s, %s, 'job.fail', now() - INTERVAL '1 second')
                    RETURNING id
                    """,
                    (user_a["user_id"], user_a["run_id"], user_a["user_id"], user_a["run_id"]),
                )
                id_deliv, id_fail = [r[0] for r in cur.fetchall()]

    with _connect("NABDBOT_TEST_WORKER_DSN") as worker_conn:
        with worker_conn.transaction():
            with worker_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT id, lease_owner, lease_token FROM public.claim_outbox(10, 60, 'worker-res')"
                )
                claimed = {r[0]: (r[1], r[2]) for r in cur.fetchall()}
                assert set(claimed) == {id_deliv, id_fail}

                assert cur.execute(
                    "SELECT public.complete_outbox(%s, 'delivered', 0, %s, %s)",
                    (id_deliv, *claimed[id_deliv]),
                ).fetchone() == (True,)
                assert cur.execute(
                    "SELECT public.complete_outbox(%s, 'failed', 0, %s, %s)",
                    (id_fail, *claimed[id_fail]),
                ).fetchone() == (True,)

        # Resurrection via direct UPDATE is blocked at privilege layer (InsufficientPrivilege),
        # while complete_outbox and owner-level UPDATE are blocked by state-machine CheckViolation
        for target_id, target_status in (
            (id_deliv, "pending"),
            (id_deliv, "failed"),
            (id_fail, "pending"),
            (id_fail, "delivered"),
        ):
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with worker_conn.transaction():
                    with worker_conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(
                            "UPDATE public.outbox SET status = %s WHERE id = %s",
                            (target_status, target_id),
                        )

            with pytest.raises(pg_errors.CheckViolation):
                with worker_conn.transaction():
                    with worker_conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(
                            "SELECT public.complete_outbox(%s, %s, 0, 'worker-res', %s)",
                            (target_id, target_status, claimed[target_id][1]),
                        )

        # App role direct UPDATE resurrection is also blocked by privilege revocation
        with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with app_conn.transaction():
                    with app_conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(
                            "UPDATE public.outbox SET status = 'pending' WHERE id = %s",
                            (id_deliv,),
                        )

        # Table owner direct UPDATE resurrection remains blocked by trigger as defense-in-depth
        with _connect("NABDBOT_TEST_OWNER_DSN") as owner_conn:
            with pytest.raises(pg_errors.CheckViolation):
                with owner_conn.transaction():
                    with owner_conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(
                            "UPDATE public.outbox SET status = 'pending' WHERE id = %s",
                            (id_deliv,),
                        )


def test_abuse_outbox_complete_without_claim_fails(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """M3: complete_outbox rejects unclaimed items, wrong lease owner/token, and expired leases."""
    su_dsn = _get_dsn("NABDBOT_TEST_SUPERUSER_DSN")
    user_a = seeded_audit_tenants["a"]

    with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
        with app_conn.transaction():
            with app_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.outbox (user_id, run_id, topic, available_at)
                    VALUES (%s, %s, 'job.lease', now() - INTERVAL '1 second')
                    RETURNING id
                    """,
                    (user_a["user_id"], user_a["run_id"]),
                )
                item_id = cur.fetchone()[0]

    with _connect("NABDBOT_TEST_WORKER_DSN") as worker_conn:
        # 1) Unclaimed item cannot be completed (with or without synthetic owner/token)
        with worker_conn.transaction():
            with worker_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute("SELECT public.complete_outbox(%s, 'delivered', 0)", (item_id,))
                assert cur.fetchone() == (False,)

                cur.execute(
                    "SELECT public.complete_outbox(%s, 'delivered', 0, 'worker-fake', %s)",
                    (item_id, uuid.uuid4()),
                )
                assert cur.fetchone() == (False,)

        # 2) Claim item in Tx 1 as 'worker-alpha'
        with worker_conn.transaction():
            with worker_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT id, lease_owner, lease_token FROM public.claim_outbox(5, 60, 'worker-alpha')"
                )
                claimed_id, owner_alpha, token_alpha = cur.fetchone()
                assert claimed_id == item_id
                assert owner_alpha == "worker-alpha"
                assert token_alpha is not None

        # 3) In Tx 2, missing/wrong owner/wrong token all fail; exact match succeeds
        with worker_conn.transaction():
            with worker_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute("SELECT public.complete_outbox(%s, 'delivered', 0)", (item_id,))
                assert cur.fetchone() == (False,)

                cur.execute(
                    "SELECT public.complete_outbox(%s, 'delivered', 0, 'worker-beta', %s)",
                    (item_id, token_alpha),
                )
                assert cur.fetchone() == (False,)

                cur.execute(
                    "SELECT public.complete_outbox(%s, 'delivered', 0, 'worker-alpha', %s)",
                    (item_id, uuid.uuid4()),
                )
                assert cur.fetchone() == (False,)

                cur.execute(
                    "SELECT public.complete_outbox(%s, 'delivered', 0, 'worker-alpha', %s)",
                    (item_id, token_alpha),
                )
                assert cur.fetchone() == (True,)

                cur.execute(
                    "SELECT status, lease_owner, lease_token, lease_expires_at FROM public.outbox WHERE id = %s",
                    (item_id,),
                )
                assert cur.fetchone() == ("delivered", None, None, None)

        # 4) Expired lease cannot be completed with old token and can be reclaimed by new worker
        with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
            with app_conn.transaction():
                with app_conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.outbox (user_id, run_id, topic, available_at)
                        VALUES (%s, %s, 'job.expired_lease', now() - INTERVAL '1 second')
                        RETURNING id
                        """,
                        (user_a["user_id"], user_a["run_id"]),
                    )
                    item2_id = cur.fetchone()[0]

        with worker_conn.transaction():
            with worker_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT id, lease_token FROM public.claim_outbox(5, 60, 'worker-alpha')"
                )
                claimed2_id, old_token = cur.fetchone()
                assert claimed2_id == item2_id

        with psycopg.connect(su_dsn, autocommit=False) as su_conn:
            with su_conn.transaction():
                with su_conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE public.outbox
                        SET available_at = now() - INTERVAL '5 seconds',
                            lease_expires_at = now() - INTERVAL '5 seconds'
                        WHERE id = %s
                        """,
                        (item2_id,),
                    )

        with worker_conn.transaction():
            with worker_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT public.complete_outbox(%s, 'delivered', 0, 'worker-alpha', %s)",
                    (item2_id, old_token),
                )
                assert cur.fetchone() == (False,)

                cur.execute(
                    "SELECT id, lease_owner, lease_token FROM public.claim_outbox(5, 60, 'worker-beta')"
                )
                reclaimed_id, owner_beta, new_token = cur.fetchone()
                assert reclaimed_id == item2_id
                assert owner_beta == "worker-beta"
                assert new_token != old_token

                cur.execute(
                    "SELECT public.complete_outbox(%s, 'delivered', 0, 'worker-beta', %s)",
                    (item2_id, new_token),
                )
                assert cur.fetchone() == (True,)


def test_abuse_outbox_direct_update_and_delete_denied(
    seeded_audit_tenants: dict[str, dict[str, Any]],
) -> None:
    """Outbox direct UPDATE/DELETE bypasses are denied; claim_outbox/complete_outbox SECURITY DEFINER remain functional."""
    user_a = seeded_audit_tenants["a"]
    original_payload = {"action": "notify", "amount": 10}

    # Verify claim_outbox and complete_outbox are SECURITY DEFINER owned by nabdbot_owner with pinned search_path
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT p.proname, p.prosecdef, r.rolname, p.proconfig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    JOIN pg_roles r ON r.oid = p.proowner
                    WHERE n.nspname = 'public'
                      AND p.proname IN ('claim_outbox', 'complete_outbox')
                    """
                )
                fn_meta = {row[0]: row[1:] for row in cur.fetchall()}
                assert set(fn_meta) == {"claim_outbox", "complete_outbox"}
                for fn_name, (secdef, owner, cfg) in fn_meta.items():
                    assert secdef is True, f"{fn_name} must be SECURITY DEFINER"
                    assert owner == "nabdbot_owner", f"{fn_name} must be owned by nabdbot_owner"
                    assert any(c.startswith("search_path=") for c in (cfg or [])), (
                        f"{fn_name} must pin search_path"
                    )

    # INSERT and SELECT as app still work under FORCE RLS
    with _connect("NABDBOT_TEST_APP_DSN") as app_conn:
        with app_conn.transaction():
            with app_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.outbox (user_id, run_id, topic, payload, available_at)
                    VALUES (%s, %s, 'job.hardened', %s::jsonb, now() - INTERVAL '1 second')
                    RETURNING id
                    """,
                    (user_a["user_id"], user_a["run_id"], json.dumps(original_payload)),
                )
                item_id = cur.fetchone()[0]

                cur.execute(
                    "SELECT status, payload FROM public.outbox WHERE id = %s",
                    (item_id,),
                )
                assert cur.fetchone() == ("pending", original_payload)

    # Direct UPDATE on pending payload/status/lease and direct DELETE/TRUNCATE fail for runtime/audit/admin roles
    for env_var in (
        "NABDBOT_TEST_APP_DSN",
        "NABDBOT_TEST_WORKER_DSN",
        "NABDBOT_TEST_AUDIT_DSN",
        "NABDBOT_TEST_ADMIN_DSN",
    ):
        with _connect(env_var) as conn:
            for sql, params in (
                (
                    "UPDATE public.outbox SET payload = '{\"tampered\": true}'::jsonb WHERE id = %s",
                    (item_id,),
                ),
                (
                    "UPDATE public.outbox SET status = 'delivered' WHERE id = %s",
                    (item_id,),
                ),
                (
                    "UPDATE public.outbox SET lease_owner = 'rogue', lease_token = %s, lease_expires_at = now() + INTERVAL '5 minutes' WHERE id = %s",
                    (uuid.uuid4(), item_id),
                ),
                (
                    "DELETE FROM public.outbox WHERE id = %s",
                    (item_id,),
                ),
                (
                    "TRUNCATE TABLE public.outbox",
                    (),
                ),
            ):
                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        with conn.cursor() as cur:
                            _set_local_user(cur, user_a["user_id"])
                            cur.execute(sql, params)

    # Non-worker roles (including nabdbot_owner) cannot execute claim_outbox or complete_outbox
    for env_var in (
        "NABDBOT_TEST_OWNER_DSN",
        "NABDBOT_TEST_APP_DSN",
        "NABDBOT_TEST_AUDIT_DSN",
        "NABDBOT_TEST_ADMIN_DSN",
    ):
        with _connect(env_var) as conn:
            for sql, params in (
                ("SELECT * FROM public.claim_outbox(5, 60, 'rogue')", ()),
                ("SELECT public.complete_outbox(%s, 'delivered', 0, 'rogue', %s)", (item_id, uuid.uuid4())),
            ):
                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        with conn.cursor() as cur:
                            _set_local_user(cur, user_a["user_id"])
                            cur.execute(sql, params)

    # Worker can still claim and complete via SECURITY DEFINER functions; payload remains intact
    with _connect("NABDBOT_TEST_WORKER_DSN") as worker_conn:
        with worker_conn.transaction():
            with worker_conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT id, payload, status, lease_owner, lease_token FROM public.claim_outbox(5, 60, 'worker-secdef')"
                )
                claimed_rows = cur.fetchall()
                assert len(claimed_rows) == 1
                claimed_id, claimed_payload, claimed_status, owner_val, token_val = claimed_rows[0]
                assert claimed_id == item_id
                assert claimed_payload == original_payload
                assert claimed_status == "pending"
                assert owner_val == "worker-secdef"
                assert token_val is not None

                cur.execute(
                    "SELECT public.complete_outbox(%s, 'delivered', 0, %s, %s)",
                    (item_id, owner_val, token_val),
                )
                assert cur.fetchone() == (True,)

                cur.execute(
                    "SELECT status, payload, lease_owner, lease_token, completed_at IS NOT NULL FROM public.outbox WHERE id = %s",
                    (item_id,),
                )
                assert cur.fetchone() == ("delivered", original_payload, None, None, True)

