"""Approval state machine and privilege hardening (Phase 1, SEC-02, FINDING-02).

Every test connects with REAL login roles (nabdbot_test_app / worker / audit / admin /
owner) against a disposable PostgreSQL, never with a superuser, so effective
privileges (not just role definitions) are what is verified.

Mandatory Phase 1 scenarios covered here:
  1  direct SQL self-approval rejected (app and worker)
  2  application cannot consume
  3  worker cannot approve or reject
  4  consumed approvals cannot be replayed or resurrected
  5  approval rows cannot be deleted by runtime roles
  6  pending / rejected / expired approvals cannot be consumed
  7  action_hash tampering rejected
  8  payload and binding tampering rejected
  9  concurrent consumption yields at most one authorization
 10  unauthorized roles cannot invoke protected functions
 11  PostgreSQL restart does not weaken the invariants (needs a restartable local server)
 12  transaction rollback leaves a consistent state
Plus FORCE RLS effectiveness, missing user context, request_approval guards,
and the trigger-level state machine for every role (including the owner).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import shutil
import subprocess
import threading
import time
from typing import Any
import uuid

import pytest
from psycopg import errors as pg_errors

from test_approvals_gateway import (
    CONSUME_SQL,
    _connect,
    _consume,
    _consume_params,
    _decide,
    _get_dsn,
    _insert_approval,
    _set_local_user,
    _sha256_hex,
    _tenant_approval,
    psycopg,
)

RUNTIME_DSNS = ("NABDBOT_TEST_APP_DSN", "NABDBOT_TEST_WORKER_DSN")
ALL_NON_OWNER_DSNS = (
    "NABDBOT_TEST_APP_DSN",
    "NABDBOT_TEST_WORKER_DSN",
    "NABDBOT_TEST_AUDIT_DSN",
    "NABDBOT_TEST_ADMIN_DSN",
)


def _approve(tenant: dict[str, Any], ap: dict[str, Any] | None = None) -> dict[str, Any]:
    """Approve through the legitimate path (app role -> decide_approval)."""
    ap = ap or _tenant_approval(tenant)
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            row = _decide(conn, tenant, ap["id"], "approve", ap["action_hash"])
    assert row[3] == "decided", row
    return ap


def _status(tenant: dict[str, Any], approval_id: Any) -> tuple[str, Any, Any] | None:
    with _connect("NABDBOT_TEST_OWNER_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, tenant["user_id"])
                cur.execute(
                    "SELECT status, decided_at, consumed_at FROM public.approvals WHERE id = %s",
                    (approval_id,),
                )
                return cur.fetchone()


# ---------------------------------------------------------------------------
# 1, 3, 5: direct DML is impossible for runtime roles
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("dsn_var", RUNTIME_DSNS)
def test_runtime_roles_have_no_direct_approval_dml(
    seeded_gateway_tenants: dict[str, dict[str, Any]], dsn_var: str
) -> None:
    """TC-SEC-16/17/37: self-approval, status rewrite, replay and deletion are all denied by privilege."""
    user_a = seeded_gateway_tenants["a"]
    ap = _tenant_approval(user_a)
    new_id = uuid.uuid4()

    statements = {
        "self-approve via INSERT": (
            """
            INSERT INTO public.approvals (id, run_id, user_id, tool_name, action_hash,
                                          idempotency_key, status, decided_at)
            VALUES (%s, %s, %s, 'web_fetch', %s, %s, 'approved', now())
            """,
            (new_id, ap["run_id"], user_a["user_id"], _sha256_hex("x"), f"selfapprove-{new_id}"),
        ),
        "create pending via INSERT": (
            """
            INSERT INTO public.approvals (id, run_id, user_id, tool_name, action_hash, idempotency_key)
            VALUES (%s, %s, %s, 'web_fetch', %s, %s)
            """,
            (new_id, ap["run_id"], user_a["user_id"], _sha256_hex("y"), f"pending-{new_id}"),
        ),
        "approve via UPDATE": (
            "UPDATE public.approvals SET status = 'approved', decided_at = now() WHERE id = %s",
            (ap["id"],),
        ),
        "consume via UPDATE": (
            "UPDATE public.approvals SET status = 'consumed', consumed_at = now() WHERE id = %s",
            (ap["id"],),
        ),
        "resurrect via UPDATE": (
            "UPDATE public.approvals SET status = 'pending', consumed_at = NULL WHERE id = %s",
            (ap["id"],),
        ),
        "extend TTL via UPDATE": (
            "UPDATE public.approvals SET expires_at = now() + interval '1 day' WHERE id = %s",
            (ap["id"],),
        ),
        "tamper payload via UPDATE": (
            "UPDATE public.approvals SET approved_payload_snapshot = '{}'::jsonb WHERE id = %s",
            (ap["id"],),
        ),
        "DELETE row": ("DELETE FROM public.approvals WHERE id = %s", (ap["id"],)),
        "DELETE all": ("DELETE FROM public.approvals", ()),
        "TRUNCATE": ("TRUNCATE public.approvals", ()),
    }

    with _connect(dsn_var) as conn:
        for label, (sql, params) in statements.items():
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(sql, params)
            assert label  # keeps the label visible in pytest tracebacks

    # State unchanged
    assert _status(user_a, ap["id"])[0] == "pending"


def test_privilege_matrix_on_approvals_for_real_login_roles() -> None:
    """Effective table privileges per login role (not role definitions)."""
    expected = {
        "NABDBOT_TEST_APP_DSN": {"SELECT"},
        "NABDBOT_TEST_WORKER_DSN": {"SELECT"},
        "NABDBOT_TEST_AUDIT_DSN": set(),
        "NABDBOT_TEST_ADMIN_DSN": set(),
    }
    for dsn_var, allowed in expected.items():
        with _connect(dsn_var) as conn:
            with conn.cursor() as cur:
                actual = set()
                for priv in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                    cur.execute(
                        "SELECT has_table_privilege(current_user, 'public.approvals', %s)", (priv,)
                    )
                    if cur.fetchone()[0]:
                        actual.add(priv)
                assert actual == allowed, f"{dsn_var}: {actual}"
                cur.execute(
                    """
                    SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user
                    """
                )
                assert cur.fetchone() == (False, False)


def test_worker_has_no_additional_administrative_privileges() -> None:
    """The worker login role has no admin attributes, owns nothing, and cannot write registry tables."""
    with _connect("NABDBOT_TEST_WORKER_DSN") as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolreplication
                FROM pg_roles WHERE rolname = current_user
                """
            )
            assert cur.fetchone() == (False, False, False, False, False)

            # Owns no relation or function in the public schema.
            cur.execute(
                """
                SELECT count(*) FROM pg_class
                WHERE relnamespace = 'public'::regnamespace AND pg_get_userbyid(relowner) = current_user
                """
            )
            assert cur.fetchone()[0] == 0
            cur.execute(
                """
                SELECT count(*) FROM pg_proc
                WHERE pronamespace = 'public'::regnamespace AND pg_get_userbyid(proowner) = current_user
                """
            )
            assert cur.fetchone()[0] == 0

            # No write access to the tool and provider registries.
            for table in ("tools", "model_providers", "model_gateway_config"):
                for priv in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
                    cur.execute(
                        "SELECT has_table_privilege(current_user, %s, %s)", (f"public.{table}", priv)
                    )
                    assert cur.fetchone()[0] is False, f"worker has {priv} on {table}"

    with _connect("NABDBOT_TEST_WORKER_DSN") as conn:
        for sql in (
            "UPDATE public.tools SET allowed_modes = ARRAY['execute']::TEXT[]",
            "INSERT INTO public.tools (name, min_scope) VALUES ('worker_made_tool', 'P0')",
            "DELETE FROM public.tools",
        ):
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    conn.execute(sql)


# ---------------------------------------------------------------------------
# 2, 3, 10: function privileges
# ---------------------------------------------------------------------------
def test_app_cannot_consume_or_request_and_worker_cannot_decide(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    user_a = seeded_gateway_tenants["a"]
    ap = _tenant_approval(user_a)

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        for sql, params in (
            (CONSUME_SQL, _consume_params(ap)),
            ("SELECT public.expire_approvals()", ()),
            (
                "SELECT * FROM public.request_approval(%s, NULL, 'web_fetch', 1, NULL, NULL, %s, %s, '{}'::jsonb, '{}'::jsonb)",
                (ap["run_id"], _sha256_hex("r"), "app-request"),
            ),
        ):
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(sql, params)

    with _connect("NABDBOT_TEST_WORKER_DSN") as conn:
        for decision in ("approve", "reject"):
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(
                            "SELECT * FROM public.decide_approval(%s, %s, %s)",
                            (ap["id"], decision, ap["action_hash"]),
                        )

    assert _status(user_a, ap["id"])[0] == "pending"


def test_no_public_execute_and_definer_hardening() -> None:
    """No function in the approval lifecycle is executable by PUBLIC; DEFINER functions pin search_path."""
    names = (
        "request_approval",
        "decide_approval",
        "consume_approval",
        "expire_approvals",
        "approvals_enforce_state_machine",
        "approvals_enforce_pending_insert",
    )
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT p.proname, p.prosecdef, p.proconfig,
                       has_function_privilege('public', p.oid, 'EXECUTE'),
                       pg_get_userbyid(p.proowner), r.rolsuper, r.rolbypassrls
                FROM pg_proc p
                JOIN pg_roles r ON r.oid = p.proowner
                WHERE p.pronamespace = 'public'::regnamespace AND p.proname = ANY(%s)
                """,
                (list(names),),
            )
            rows = cur.fetchall()
            assert {r[0] for r in rows} == set(names)
            for name, secdef, cfg, public_exec, owner, is_super, bypass in rows:
                assert public_exec is False, f"{name} executable by PUBLIC"
                assert owner == "nabdbot_owner" and not is_super and not bypass
                assert "search_path=pg_catalog, public, pg_temp" in (cfg or []) or not secdef

            # Exactly the designated grantees hold EXECUTE (checked per real login role).
            expectations = {
                "decide_approval": {"nabdbot_test_app"},
                "request_approval": {"nabdbot_test_worker"},
                "consume_approval": {"nabdbot_test_worker"},
                "expire_approvals": {"nabdbot_test_worker"},
            }
            for fn, holders in expectations.items():
                cur.execute(
                    """
                    SELECT p.oid FROM pg_proc p
                    WHERE p.pronamespace = 'public'::regnamespace AND p.proname = %s
                    """,
                    (fn,),
                )
                oid = cur.fetchone()[0]
                for login in (
                    "nabdbot_test_app",
                    "nabdbot_test_worker",
                    "nabdbot_test_audit",
                    "nabdbot_test_admin",
                ):
                    cur.execute("SELECT has_function_privilege(%s, %s, 'EXECUTE')", (login, oid))
                    assert cur.fetchone()[0] is (login in holders), f"{fn} / {login}"


# ---------------------------------------------------------------------------
# 4, 6, 7, 8: lifecycle correctness
# ---------------------------------------------------------------------------
def test_pending_and_rejected_cannot_be_consumed_and_consumed_cannot_replay(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    user_a = seeded_gateway_tenants["a"]
    ap = _tenant_approval(user_a)
    rejected = _insert_approval(user_a, label="to-reject")

    with _connect("NABDBOT_TEST_WORKER_DSN") as worker, _connect("NABDBOT_TEST_APP_DSN") as app:
        # pending cannot be consumed
        with worker.transaction():
            assert _consume(worker, user_a, ap) == ("pending", None, "not_approved")

        # rejected cannot be consumed
        with app.transaction():
            assert _decide(app, user_a, rejected["id"], "reject", rejected["action_hash"])[3] == "decided"
        with worker.transaction():
            assert _consume(worker, user_a, rejected) == ("rejected", None, "rejected")

        # approve -> consume once -> replay refused, status never leaves consumed
        _approve(user_a, ap)
        with worker.transaction():
            status, consumed_at, outcome = _consume(worker, user_a, ap)
        assert (status, outcome) == ("consumed", "consumed")
        for _ in range(3):
            with worker.transaction():
                s2, c2, o2 = _consume(worker, user_a, ap)
            assert (s2, o2) == ("consumed", "already_consumed")
            assert c2 == consumed_at
        # decide cannot revive a consumed or rejected card
        with app.transaction():
            assert _decide(app, user_a, ap["id"], "approve", ap["action_hash"])[1:4:2] == ("consumed", "already_consumed")
        with app.transaction():
            assert _decide(app, user_a, rejected["id"], "approve", rejected["action_hash"])[1:4:2] == (
                "rejected",
                "already_decided",
            )


def test_expiry_boundary_is_enforced_at_consumption(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """TC-SEC-18/37: a card still inside its 300 s TTL is consumable; one just past it is not,
    even though both were approved earlier."""
    user_a = seeded_gateway_tenants["a"]
    now = datetime.now(timezone.utc)

    # Created 295 s ago -> expires in about 5 s -> still valid now (margin for slow runners).
    valid = _insert_approval(
        user_a,
        status="approved",
        created_at=now - timedelta(seconds=295),
        decided_at=now - timedelta(seconds=294),
        label="ttl-valid",
    )
    # Created 300.5 s ago -> expired 0.5 s ago.
    late = _insert_approval(
        user_a,
        status="approved",
        created_at=now - timedelta(seconds=300, milliseconds=500),
        decided_at=now - timedelta(seconds=299),
        label="ttl-late",
    )

    with _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        with worker.transaction():
            assert _consume(worker, user_a, late) == ("expired", None, "expired")
        with worker.transaction():
            assert _consume(worker, user_a, valid)[2] == "consumed"
    assert _status(user_a, late["id"])[0] == "expired"


def test_action_hash_tampering_is_rejected_for_decision_and_consumption(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """TC-SEC-16: ACTION_HASH_MISMATCH for both the human decision and execution."""
    user_a = seeded_gateway_tenants["a"]
    ap = _tenant_approval(user_a)
    wrong = _sha256_hex("not-the-action")

    with _connect("NABDBOT_TEST_APP_DSN") as app, _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        for bad in (wrong, "A" * 64, "short", ""):
            with app.transaction():
                row = _decide(app, user_a, ap["id"], "approve", bad)
            assert row[1] == "pending" and row[3] == "action_hash_mismatch", row
        assert _status(user_a, ap["id"])[0] == "pending"

        _approve(user_a, ap)
        for bad in (wrong, "A" * 64, "short", ""):
            with worker.transaction():
                assert _consume(worker, user_a, ap, action_hash=bad) == ("approved", None, "action_hash_mismatch")
        assert _status(user_a, ap["id"])[0] == "approved"


@pytest.mark.parametrize(
    "field,value",
    [
        ("payload", {"url": "https://evil.invalid/steal", "method": "GET"}),
        ("payload", {}),
        ("destination", "https://evil.invalid/"),
        ("connector_account_id", "acct-attacker"),
        ("connector_account_id", None),
        ("tool_name", "web_read"),
        ("tool_schema_version", 2),
        ("idempotency_key", "another-key"),
        ("run_id", uuid.uuid4()),
        ("step_id", uuid.uuid4()),
    ],
)
def test_payload_and_binding_tampering_is_rejected(
    seeded_gateway_tenants: dict[str, dict[str, Any]], field: str, value: Any
) -> None:
    """TC-SEC-16/37: any deviation from the approved bindings is rejected and does not burn the card."""
    user_a = seeded_gateway_tenants["a"]
    ap = _approve(user_a)

    with _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        with worker.transaction():
            row = _consume(worker, user_a, ap, **{field: value})
        assert row[0] == "approved" and row[1] is None and row[2] == "binding_mismatch", row
        assert _status(user_a, ap["id"])[0] == "approved"
        # The untampered request still succeeds.
        with worker.transaction():
            assert _consume(worker, user_a, ap)[2] == "consumed"


def test_tool_disabled_or_schema_changed_after_approval_blocks_consumption(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    user_a = seeded_gateway_tenants["a"]
    ap = _approve(user_a)

    with _connect("NABDBOT_TEST_ADMIN_DSN") as admin, _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        try:
            with admin.transaction():
                admin.execute("UPDATE public.tools SET is_enabled = false WHERE name = 'web_fetch'")
            with worker.transaction():
                assert _consume(worker, user_a, ap)[2] == "tool_not_permitted"

            with admin.transaction():
                admin.execute(
                    "UPDATE public.tools SET is_enabled = true, schema_version = 2 WHERE name = 'web_fetch'"
                )
            with worker.transaction():
                assert _consume(worker, user_a, ap)[2] == "tool_not_permitted"
        finally:
            with admin.transaction():
                admin.execute(
                    "UPDATE public.tools SET is_enabled = true, schema_version = 1 WHERE name = 'web_fetch'"
                )

        assert _status(user_a, ap["id"])[0] == "approved"
        with worker.transaction():
            assert _consume(worker, user_a, ap)[2] == "consumed"


def test_tool_mode_policy_is_revalidated_at_consumption(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """A tool that stops being authorized for execute mode cannot be consumed, even though its
    schema_version is unchanged; restoring the policy makes the same card consumable again."""
    user_a = seeded_gateway_tenants["a"]
    ap = _tenant_approval(user_a)

    with _connect("NABDBOT_TEST_ADMIN_DSN") as admin, _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        # Autocommit: every registry change must be committed and visible to the worker
        # connection immediately (an implicit open transaction would turn the explicit
        # transaction blocks below into savepoints and hide the change).
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(
                "SELECT allowed_modes, schema_version, is_enabled FROM public.tools WHERE name = 'web_fetch'"
            )
            original_modes, original_version, original_enabled = cur.fetchone()
        assert "execute" in original_modes

        # 1-2. valid approval, approved through decide_approval by the app role
        _approve(user_a, ap)
        assert _status(user_a, ap["id"])[0] == "approved"

        try:
            # 3. the tool registry no longer allows execute mode; schema_version is unchanged
            with admin.transaction():
                admin.execute(
                    "UPDATE public.tools SET allowed_modes = ARRAY['discussion']::TEXT[] WHERE name = 'web_fetch'"
                )
            with admin.cursor() as cur:
                cur.execute("SELECT schema_version, is_enabled FROM public.tools WHERE name = 'web_fetch'")
                assert cur.fetchone() == (original_version, original_enabled)

            # 4-6. the real worker login role is refused
            with worker.transaction():
                assert _consume(worker, user_a, ap) == ("approved", None, "tool_not_permitted")

            # 7. the approval is untouched
            status, _, consumed_at = _status(user_a, ap["id"])
            assert (status, consumed_at) == ("approved", None)
        finally:
            # 8. restore the original tool configuration
            with admin.transaction():
                admin.execute(
                    "UPDATE public.tools SET allowed_modes = %s::TEXT[] WHERE name = 'web_fetch'",
                    (original_modes,),
                )

        with admin.cursor() as cur:
            cur.execute("SELECT allowed_modes FROM public.tools WHERE name = 'web_fetch'")
            assert cur.fetchone()[0] == original_modes

        # 9. still inside its TTL, the same approval is consumable once the policy is restored
        with worker.transaction():
            status, consumed_at, outcome = _consume(worker, user_a, ap)
        assert (status, outcome) == ("consumed", "consumed")
        assert consumed_at is not None
        with worker.transaction():
            assert _consume(worker, user_a, ap)[2] == "already_consumed"


def test_requires_approval_policy_is_revalidated_at_consumption(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """A tool that stops requiring approval cannot be consumed on an old approval, even though it is
    still enabled, still allowed in execute mode and at the same schema_version; restoring the policy
    makes the same card consumable exactly once."""
    user_a = seeded_gateway_tenants["a"]
    ap = _tenant_approval(user_a)

    with _connect("NABDBOT_TEST_ADMIN_DSN") as admin, _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        # Autocommit: each registry change is committed and visible to the separate worker
        # connection immediately; no implicit open transaction can hide it.
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(
                """
                SELECT requires_approval, is_enabled, allowed_modes, schema_version
                FROM public.tools WHERE name = 'web_fetch'
                """
            )
            original = cur.fetchone()
        original_requires, original_enabled, original_modes, original_version = original
        assert original_requires is True and "execute" in original_modes

        # 1-2. valid pending approval, approved through the legitimate application role
        assert _status(user_a, ap["id"])[0] == "pending"
        _approve(user_a, ap)
        assert _status(user_a, ap["id"])[0] == "approved"

        try:
            # 3-4. only requires_approval changes
            admin.execute("UPDATE public.tools SET requires_approval = false WHERE name = 'web_fetch'")
            with admin.cursor() as cur:
                cur.execute(
                    """
                    SELECT requires_approval, is_enabled, allowed_modes, schema_version
                    FROM public.tools WHERE name = 'web_fetch'
                    """
                )
                changed = cur.fetchone()
            assert changed == (False, original_enabled, original_modes, original_version)

            # 5-6. the real worker login role is refused
            with worker.transaction():
                assert _consume(worker, user_a, ap) == ("approved", None, "tool_not_permitted")

            # 7. the approval is untouched
            status, _, consumed_at = _status(user_a, ap["id"])
            assert (status, consumed_at) == ("approved", None)
        finally:
            # 8. restore requires_approval
            admin.execute(
                "UPDATE public.tools SET requires_approval = %s WHERE name = 'web_fetch'",
                (original_requires,),
            )

        with admin.cursor() as cur:
            cur.execute(
                """
                SELECT requires_approval, is_enabled, allowed_modes, schema_version
                FROM public.tools WHERE name = 'web_fetch'
                """
            )
            assert cur.fetchone() == original

        # 9. the same approval is consumable exactly once after the policy is restored
        with worker.transaction():
            status, consumed_at, outcome = _consume(worker, user_a, ap)
        assert (status, outcome) == ("consumed", "consumed")
        assert consumed_at is not None

        # 10. replay is rejected
        with worker.transaction():
            status, replay_consumed_at, outcome = _consume(worker, user_a, ap)
        assert (status, outcome) == ("consumed", "already_consumed")
        assert replay_consumed_at == consumed_at


def test_cancelled_run_blocks_consumption(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    user_a = seeded_gateway_tenants["a"]
    ap = _approve(user_a)
    with _connect("NABDBOT_TEST_OWNER_DSN") as owner:
        with owner.transaction():
            with owner.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute("UPDATE public.agent_runs SET status = 'cancelled' WHERE id = %s", (ap["run_id"],))
    with _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        with worker.transaction():
            assert _consume(worker, user_a, ap)[2] == "run_not_eligible"
    assert _status(user_a, ap["id"])[0] == "approved"


# ---------------------------------------------------------------------------
# 9: concurrency
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("workers", [2, 20])
def test_concurrent_consumption_has_exactly_one_winner(
    seeded_gateway_tenants: dict[str, dict[str, Any]], workers: int
) -> None:
    user_a = seeded_gateway_tenants["a"]
    ap = _approve(user_a)
    worker_dsn = _get_dsn("NABDBOT_TEST_WORKER_DSN")
    barrier = threading.Barrier(workers)
    outcomes: list[str] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def run() -> None:
        try:
            with psycopg.connect(worker_dsn, autocommit=False) as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        barrier.wait(timeout=10)
                        cur.execute(CONSUME_SQL, _consume_params(ap))
                        row = cur.fetchone()
                with lock:
                    outcomes.append(row[2])
        except BaseException as exc:  # pragma: no cover
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    assert not errors, errors
    assert sorted(outcomes) == sorted(["consumed"] + ["already_consumed"] * (workers - 1))
    assert _status(user_a, ap["id"])[0] == "consumed"


def test_concurrent_consume_vs_expire_sweep_never_double_authorizes(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """A consume racing the TTL sweeper can end in exactly one terminal state."""
    user_a = seeded_gateway_tenants["a"]
    ap = _approve(user_a)
    worker_dsn = _get_dsn("NABDBOT_TEST_WORKER_DSN")
    barrier = threading.Barrier(6)
    results: list[Any] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def consume() -> None:
        try:
            with psycopg.connect(worker_dsn, autocommit=False) as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        barrier.wait(timeout=10)
                        cur.execute(CONSUME_SQL, _consume_params(ap))
                        row = cur.fetchone()
                with lock:
                    results.append(row[2])
        except BaseException as exc:  # pragma: no cover
            with lock:
                errors.append(exc)

    def sweep() -> None:
        try:
            with psycopg.connect(worker_dsn, autocommit=False) as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        barrier.wait(timeout=10)
                        cur.execute("SELECT public.expire_approvals()")
                        cur.fetchone()
        except BaseException as exc:  # pragma: no cover
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=consume) for _ in range(3)] + [
        threading.Thread(target=sweep) for _ in range(3)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert not errors, errors
    assert results.count("consumed") == 1
    assert _status(user_a, ap["id"])[0] == "consumed"  # a valid card is never swept


# ---------------------------------------------------------------------------
# 12: rollback consistency
# ---------------------------------------------------------------------------
class _Boom(Exception):
    pass


def test_rollback_after_consume_leaves_card_approved_and_reusable(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """If the worker's transaction aborts after consume, no authorization has been spent."""
    user_a = seeded_gateway_tenants["a"]
    ap = _approve(user_a)

    with _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        with pytest.raises(_Boom):
            with worker.transaction():
                assert _consume(worker, user_a, ap)[2] == "consumed"
                raise _Boom()
        assert _status(user_a, ap["id"])[0] == "approved"
        assert _status(user_a, ap["id"])[2] is None

        # An aborted statement inside the transaction is also rolled back as a unit.
        with pytest.raises(pg_errors.DivisionByZero):
            with worker.transaction():
                assert _consume(worker, user_a, ap)[2] == "consumed"
                worker.execute("SELECT 1/0")
        assert _status(user_a, ap["id"])[0] == "approved"

        with worker.transaction():
            assert _consume(worker, user_a, ap)[2] == "consumed"
    assert _status(user_a, ap["id"])[0] == "consumed"


# ---------------------------------------------------------------------------
# FORCE RLS, missing context, cross-user
# ---------------------------------------------------------------------------
def test_force_rls_missing_context_and_cross_user_isolation(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    """TC-SEC-02/03/36: no context, wrong user, and cross-user attempts reveal and change nothing."""
    user_a = seeded_gateway_tenants["a"]
    user_b = seeded_gateway_tenants["b"]
    ap_a = _approve(user_a)

    with _connect("NABDBOT_TEST_OWNER_DSN") as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT relrowsecurity, relforcerowsecurity
                FROM pg_class WHERE oid = 'public.approvals'::regclass
                """
            )
            assert cur.fetchone() == (True, True)

    for dsn_var in RUNTIME_DSNS:
        with _connect(dsn_var) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT COUNT(*) FROM public.approvals")
                    assert cur.fetchone()[0] == 0  # no context -> zero rows
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_b["user_id"])
                    cur.execute("SELECT COUNT(*) FROM public.approvals WHERE user_id = %s", (user_a["user_id"],))
                    assert cur.fetchone()[0] == 0  # other tenant -> zero rows

    # Missing user context fails closed with an explicit privilege error for every function.
    for dsn_var, sql, params in (
        ("NABDBOT_TEST_APP_DSN", "SELECT * FROM public.decide_approval(%s, 'approve', %s)", (ap_a["id"], ap_a["action_hash"])),
        ("NABDBOT_TEST_WORKER_DSN", CONSUME_SQL, _consume_params(ap_a)),
        ("NABDBOT_TEST_WORKER_DSN", "SELECT public.expire_approvals()", ()),
        (
            "NABDBOT_TEST_WORKER_DSN",
            "SELECT * FROM public.request_approval(%s, NULL, 'web_fetch', 1, NULL, NULL, %s, %s, '{}'::jsonb, '{}'::jsonb)",
            (ap_a["run_id"], _sha256_hex("ctx"), "no-ctx"),
        ),
    ):
        with _connect(dsn_var) as conn:
            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    conn.execute(sql, params)

    # User B cannot decide or consume user A's approval, even with A's hash and bindings.
    with _connect("NABDBOT_TEST_APP_DSN") as app, _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        with app.transaction():
            assert _decide(app, user_b, ap_a["id"], "reject", ap_a["action_hash"])[3] == "not_found"
        with worker.transaction():
            assert _consume(worker, user_b, ap_a) == (None, None, "not_found")
    assert _status(user_a, ap_a["id"])[0] == "approved"


# ---------------------------------------------------------------------------
# request_approval guards
# ---------------------------------------------------------------------------
def test_request_approval_creates_only_pending_with_300s_ttl_and_validates_inputs(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    user_a = seeded_gateway_tenants["a"]
    user_b = seeded_gateway_tenants["b"]
    run_id = user_a["run_id"]
    h = _sha256_hex("req")
    sql = (
        "SELECT approval_id, status, expires_at, outcome FROM public.request_approval("
        "%s, NULL, %s, %s, 'acct-x', 'https://example.invalid/x', %s, %s, %s::jsonb, '{}'::jsonb)"
    )

    with _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        with worker.transaction():
            with worker.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(sql, (run_id, "web_fetch", 1, h, "req-1", json.dumps({"u": 1})))
                aid, status, expires_at, outcome = cur.fetchone()
                assert (status, outcome) == ("pending", "created")
                cur.execute("SELECT extract(epoch FROM expires_at - created_at) FROM public.approvals WHERE id = %s", (aid,))
                assert int(cur.fetchone()[0]) == 300

                # same idempotency key + same hash/run -> duplicate, same row
                cur.execute(sql, (run_id, "web_fetch", 1, h, "req-1", json.dumps({"u": 1})))
                assert cur.fetchone() == (aid, "pending", expires_at, "duplicate")
                # same key, different hash -> conflict
                cur.execute(sql, (run_id, "web_fetch", 1, _sha256_hex("other"), "req-1", json.dumps({"u": 1})))
                assert cur.fetchone()[3] == "idempotency_conflict"
                # unknown / mismatched tool
                cur.execute(sql, (run_id, "shell_exec", 1, h, "req-2", "{}"))
                assert cur.fetchone()[3] == "tool_not_permitted"
                cur.execute(sql, (run_id, "web_fetch", 99, h, "req-3", "{}"))
                assert cur.fetchone()[3] == "tool_not_permitted"
                # run belonging to another user is invisible (RLS) -> not eligible
                cur.execute(sql, (user_b["run_id"], "web_fetch", 1, h, "req-4", "{}"))
                assert cur.fetchone()[3] == "run_not_eligible"
        # bad arguments raise a check violation (hash format, non-object payload)
        for bad_hash, bad_payload in (("X" * 64, "{}"), (h, "[]")):
            with pytest.raises(pg_errors.CheckViolation):
                with worker.transaction():
                    with worker.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(sql, (run_id, "web_fetch", 1, bad_hash, "req-5", bad_payload))


def test_request_approval_refuses_discussion_runs(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    user_a = seeded_gateway_tenants["a"]
    disc_run = uuid.uuid4()
    with _connect("NABDBOT_TEST_OWNER_DSN") as owner:
        with owner.transaction():
            with owner.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "INSERT INTO public.agent_runs (id, conversation_id, user_id, mode, status) "
                    "VALUES (%s, %s, %s, 'discussion', 'running')",
                    (disc_run, user_a["conversation_id"], user_a["user_id"]),
                )
    with _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        with worker.transaction():
            with worker.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT outcome FROM public.request_approval(%s, NULL, 'web_fetch', 1, NULL, NULL, %s, %s, '{}'::jsonb, '{}'::jsonb)",
                    (disc_run, _sha256_hex("disc"), "disc-1"),
                )
                assert cur.fetchone()[0] == "run_not_eligible"


# ---------------------------------------------------------------------------
# Trigger-level state machine (applies to every role, including the owner)
# ---------------------------------------------------------------------------
LEGAL_TRANSITIONS = [
    ("pending", "approved"),
    ("pending", "rejected"),
    ("pending", "expired"),
    ("approved", "consumed"),
    ("approved", "expired"),
]
ILLEGAL_TRANSITIONS = [
    ("pending", "consumed"),
    ("approved", "pending"),
    ("approved", "rejected"),
    ("rejected", "approved"),
    ("rejected", "pending"),
    ("rejected", "consumed"),
    ("rejected", "expired"),
    ("expired", "approved"),
    ("expired", "pending"),
    ("expired", "consumed"),
    ("consumed", "approved"),
    ("consumed", "pending"),
    ("consumed", "rejected"),
    ("consumed", "expired"),
]


def _move(conn, tenant, approval_id, target: str) -> None:
    ts = {
        "approved": "decided_at = now()",
        "rejected": "decided_at = now()",
        "consumed": "consumed_at = now()",
        "expired": "decided_at = decided_at",
        "pending": "decided_at = decided_at",
    }[target]
    with conn.cursor() as cur:
        _set_local_user(cur, tenant["user_id"])
        cur.execute(f"UPDATE public.approvals SET status = %s, {ts} WHERE id = %s", (target, approval_id))


def _walk_to(tenant, state: str, label: str) -> dict[str, Any]:
    ap = _insert_approval(tenant, label=label)
    path = {
        "pending": [],
        "approved": ["approved"],
        "rejected": ["rejected"],
        "expired": ["expired"],
        "consumed": ["approved", "consumed"],
    }[state]
    with _connect("NABDBOT_TEST_OWNER_DSN") as owner:
        for step in path:
            with owner.transaction():
                _move(owner, tenant, ap["id"], step)
    return ap


@pytest.mark.parametrize("src,dst", LEGAL_TRANSITIONS)
def test_state_machine_allows_only_legal_transitions(
    seeded_gateway_tenants: dict[str, dict[str, Any]], src: str, dst: str
) -> None:
    user_a = seeded_gateway_tenants["a"]
    ap = _walk_to(user_a, src, f"legal-{src}-{dst}")
    with _connect("NABDBOT_TEST_OWNER_DSN") as owner:
        with owner.transaction():
            _move(owner, user_a, ap["id"], dst)
    assert _status(user_a, ap["id"])[0] == dst


@pytest.mark.parametrize("src,dst", ILLEGAL_TRANSITIONS)
def test_state_machine_rejects_illegal_transitions_even_for_the_owner(
    seeded_gateway_tenants: dict[str, dict[str, Any]], src: str, dst: str
) -> None:
    user_a = seeded_gateway_tenants["a"]
    ap = _walk_to(user_a, src, f"illegal-{src}-{dst}")
    with _connect("NABDBOT_TEST_OWNER_DSN") as owner:
        with pytest.raises((pg_errors.DataException, pg_errors.CheckViolation)):
            with owner.transaction():
                _move(owner, user_a, ap["id"], dst)
    assert _status(user_a, ap["id"])[0] == src


def test_timestamps_and_creation_state_are_enforced_for_the_owner(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    user_a = seeded_gateway_tenants["a"]
    ap = _walk_to(user_a, "consumed", "ts")
    with _connect("NABDBOT_TEST_OWNER_DSN") as owner:
        for sql in (
            "UPDATE public.approvals SET consumed_at = consumed_at + interval '1 hour' WHERE id = %s",
            "UPDATE public.approvals SET decided_at = decided_at - interval '1 hour' WHERE id = %s",
            "UPDATE public.approvals SET expires_at = expires_at + interval '1 hour' WHERE id = %s",
        ):
            with pytest.raises((pg_errors.DataException, pg_errors.CheckViolation)):
                with owner.transaction():
                    with owner.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(sql, (ap["id"],))

        # Rows can only be created pending, whoever creates them.
        for status in ("approved", "consumed", "rejected", "expired"):
            new_id = uuid.uuid4()
            with pytest.raises((pg_errors.DataException, pg_errors.CheckViolation)):
                with owner.transaction():
                    with owner.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(
                            """
                            INSERT INTO public.approvals (id, run_id, user_id, tool_name, action_hash,
                                                          idempotency_key, status, decided_at, consumed_at)
                            VALUES (%s, %s, %s, 'web_fetch', %s, %s, %s, now(), CASE WHEN %s = 'consumed' THEN now() END)
                            """,
                            (new_id, user_a["run_id"], user_a["user_id"], _sha256_hex(status), f"mk-{new_id}", status, status),
                        )
    assert _status(user_a, ap["id"])[0] == "consumed"


# ---------------------------------------------------------------------------
# 11: restart does not weaken invariants (needs a restartable local server)
# ---------------------------------------------------------------------------
def _pg_ctl() -> str | None:
    return os.environ.get("NABDBOT_TEST_PG_CTL") or shutil.which("pg_ctl")


def test_postgres_restart_preserves_privileges_triggers_and_state(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    data_dir = os.environ.get("NABDBOT_TEST_PG_DATA_DIR", "").strip()
    pg_ctl = _pg_ctl()
    restart_command = os.environ.get("NABDBOT_TEST_PG_RESTART_COMMAND", "").strip()
    if not restart_command and (not data_dir or not pg_ctl):
        message = "restart test requires NABDBOT_TEST_PG_RESTART_COMMAND or a local disposable server with NABDBOT_TEST_PG_DATA_DIR and pg_ctl"
        if os.environ.get("NABDBOT_STRICT_DB_TESTS", "").strip() == "1":
            pytest.fail(message, pytrace=False)
        pytest.skip(message)

    user_a = seeded_gateway_tenants["a"]
    ap = _approve(user_a)
    with _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        with worker.transaction():
            assert _consume(worker, user_a, ap)[2] == "consumed"

    if restart_command:
        result = subprocess.run(
            [restart_command],
            stdin=subprocess.DEVNULL,
            timeout=120,
        )
        assert result.returncode == 0, "configured PostgreSQL restart command failed"
    else:
        # The restarted postmaster inherits stdio, so never capture it through pipes.
        log_path = os.path.join(data_dir, "restart-test.log")
        result = subprocess.run(
            [pg_ctl, "restart", "-D", data_dir, "-m", "fast", "-w", "-t", "60", "-l", log_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
        )
        assert result.returncode == 0, f"pg_ctl restart failed; see {log_path}"

    deadline = time.time() + 30
    while True:
        try:
            with _connect("NABDBOT_TEST_OWNER_DSN"):
                break
        except Exception:
            assert time.time() < deadline, "server did not come back"
            time.sleep(0.5)

    # Consumed state survived and replay is still impossible.
    assert _status(user_a, ap["id"])[0] == "consumed"
    with _connect("NABDBOT_TEST_WORKER_DSN") as worker:
        with worker.transaction():
            assert _consume(worker, user_a, ap)[2] == "already_consumed"

    # Grants, RLS flags and triggers are intact after restart.
    for dsn_var in RUNTIME_DSNS:
        with _connect(dsn_var) as conn:
            with conn.cursor() as cur:
                for priv in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
                    cur.execute("SELECT has_table_privilege(current_user, 'public.approvals', %s)", (priv,))
                    assert cur.fetchone()[0] is False
            for sql in (
                "UPDATE public.approvals SET status = 'approved'",
                "DELETE FROM public.approvals",
            ):
                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        conn.execute(sql)
    with _connect("NABDBOT_TEST_OWNER_DSN") as owner:
        with owner.cursor() as cur:
            cur.execute(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'public.approvals'::regclass"
            )
            assert cur.fetchone() == (True, True)
            cur.execute(
                """
                SELECT tgname FROM pg_trigger
                WHERE tgrelid = 'public.approvals'::regclass AND NOT tgisinternal
                ORDER BY tgname
                """
            )
            assert [r[0] for r in cur.fetchall()] == ["trg_approvals_pending_insert", "trg_approvals_state_machine"]
        with pytest.raises((pg_errors.DataException, pg_errors.CheckViolation)):
            with owner.transaction():
                _move(owner, user_a, ap["id"], "approved")


