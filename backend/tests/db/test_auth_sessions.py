"""PostgreSQL auth and sessions security tests (PR-2 / SEC-04 + SEC-07).

Covers:
- ENABLE + FORCE ROW LEVEL SECURITY and least-privilege grants on identities,
  oidc_auth_challenges, sessions, and refresh_tokens (app-only writes, worker/audit/admin none).
- SECURITY INVOKER + pinned search_path verification on auth SQL functions.
- Fail-closed behavior when app.current_user_id / app.oidc_state_hash are absent/empty/invalid.
- Cross-user isolation and composite FK enforcement (refresh_tokens -> sessions, parent_id).
- OIDC challenge single-use, expiry, TTL bounds, and concurrent consumption safety (TC-SEC-39).
- SHA-256 hex format checks on token_hash and OIDC challenge hashes.
- Atomic refresh token rotation chain, reuse detection revoking whole family & session (TC-SEC-33).
- Concurrent refresh rotation race across two connections/threads: exactly one succeeds (TC-SEC-42).
- Session revocation and token/session expiry blocking refresh rotation.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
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
        reason="psycopg is required to run PostgreSQL auth/sessions tests",
    )
from psycopg import errors as pg_errors  # noqa: E402


AUTH_TABLES = (
    "identities",
    "oidc_auth_challenges",
    "sessions",
    "refresh_tokens",
)

AUTH_FUNCTIONS = (
    "consume_oidc_challenge",
    "rotate_refresh_token",
    "revoke_session",
)


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _get_dsn(env_var: str) -> str:
    value = os.environ.get(env_var, "").strip()
    if not value:
        if _is_strict_db_tests():
            pytest.fail(f"{env_var} is required when NABDBOT_STRICT_DB_TESTS=1")
        pytest.skip(f"{env_var} is not set; skipping live PostgreSQL auth/sessions tests")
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


def _set_local_oidc_state(cur: psycopg.Cursor, state_hash: str) -> None:
    cur.execute("SELECT set_config('app.oidc_state_hash', %s, true)", (state_hash,))


@pytest.fixture()
def seeded_auth_tenants() -> Iterator[dict[str, dict[str, Any]]]:
    """Create two isolated users with identities, sessions, refresh tokens, and OIDC challenges."""
    owner_dsn = _get_dsn("NABDBOT_TEST_OWNER_DSN")
    tenants: dict[str, dict[str, Any]] = {}
    challenge_hashes: list[str] = []

    now = datetime.now(timezone.utc)
    abs_exp = now + timedelta(days=30)
    challenge_exp = now + timedelta(seconds=300)

    for label in ("a", "b"):
        uid = uuid.uuid4()
        identity_id = uuid.uuid4()
        session_id = uuid.uuid4()
        token_id = uuid.uuid4()
        family_id = uuid.uuid4()
        challenge_id = uuid.uuid4()

        provider_subject = f"google-sub-{uid}"
        token_hash = _sha256_hex(f"refresh-seed-{uid}")
        state_hash = _sha256_hex(f"oidc-state-{uid}")
        nonce_hash = _sha256_hex(f"oidc-nonce-{uid}")
        verifier_hash = _sha256_hex(f"oidc-verifier-{uid}")
        challenge_hashes.append(state_hash)

        tenants[label] = {
            "user_id": uid,
            "identity_id": identity_id,
            "provider_subject": provider_subject,
            "session_id": session_id,
            "token_id": token_id,
            "family_id": family_id,
            "token_hash": token_hash,
            "challenge_id": challenge_id,
            "state_hash": state_hash,
            "nonce_hash": nonce_hash,
            "verifier_hash": verifier_hash,
            "redirect_uri": "com.nabdbot.app:/oauth2redirect",
        }

        with psycopg.connect(owner_dsn, autocommit=False) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, uid)
                    _set_local_oidc_state(cur, state_hash)

                    cur.execute(
                        """
                        INSERT INTO public.users (id, primary_email, display_name, preferred_locale, status)
                        VALUES (%s, %s, %s, 'ar', 'active')
                        """,
                        (uid, f"auth-{uid}@example.invalid", f"Auth User {label.upper()}"),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.identities (id, user_id, provider, provider_subject, email_verified)
                        VALUES (%s, %s, 'google', %s, true)
                        """,
                        (identity_id, uid, provider_subject),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.sessions (
                            id, user_id, device_id, created_at, last_seen_at, absolute_expires_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        (session_id, uid, f"pixel-{label}", now, now, abs_exp),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.refresh_tokens (
                            id, session_id, user_id, token_hash, family_id, issued_at, expires_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        """,
                        (token_id, session_id, uid, token_hash, family_id, now, abs_exp),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.oidc_auth_challenges (
                            id, state_hash, nonce_hash, code_verifier_hash,
                            redirect_uri, expires_at, created_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            challenge_id,
                            state_hash,
                            nonce_hash,
                            verifier_hash,
                            "com.nabdbot.app:/oauth2redirect",
                            challenge_exp,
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
        for state_hash in challenge_hashes:
            with psycopg.connect(owner_dsn, autocommit=False) as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_oidc_state(cur, state_hash)
                        cur.execute(
                            "DELETE FROM public.oidc_auth_challenges WHERE state_hash = %s",
                            (state_hash,),
                        )


def test_auth_tables_rls_metadata_and_function_hardening() -> None:
    """Verify ENABLE + FORCE RLS on auth tables and SECURITY INVOKER + pinned search_path functions."""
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
                    (list(AUTH_TABLES),),
                )
                rls_state = {row[0]: (row[1], row[2]) for row in cur.fetchall()}
                for tbl in AUTH_TABLES:
                    assert rls_state.get(tbl) == (True, True), (
                        f"Table {tbl} must have ENABLE + FORCE ROW LEVEL SECURITY: {rls_state.get(tbl)}"
                    )

                cur.execute(
                    """
                    SELECT p.proname, p.prosecdef, p.proconfig
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'public'
                      AND p.proname = ANY(%s)
                    """,
                    (list(AUTH_FUNCTIONS),),
                )
                funcs = {row[0]: (row[1], row[2] or []) for row in cur.fetchall()}
                for fn_name in AUTH_FUNCTIONS:
                    assert fn_name in funcs, f"Missing expected auth SQL function: {fn_name}"
                    is_secdef, cfg = funcs[fn_name]
                    assert is_secdef is False, f"{fn_name} should be SECURITY INVOKER"
                    assert any(item.startswith("search_path=") for item in cfg), (
                        f"{fn_name} must pin search_path explicitly: {cfg}"
                    )


def test_auth_tables_fail_closed_and_role_grants(
    seeded_auth_tenants: dict[str, dict[str, Any]],
) -> None:
    """Auth tables fail closed without GUC context; worker/audit/admin get zero access."""
    user_a = seeded_auth_tenants["a"]

    # 1) nabdbot_app and nabdbot_owner (FORCE RLS) see 0 rows and cannot write without context
    for env_var, switch_owner in (
        ("NABDBOT_TEST_APP_DSN", False),
        ("NABDBOT_TEST_OWNER_DSN", True),
    ):
        with _connect(env_var) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    if switch_owner:
                        cur.execute("SET LOCAL ROLE nabdbot_owner")
                    for table in AUTH_TABLES:
                        cur.execute(f"SELECT COUNT(*) FROM public.{table}")
                        assert cur.fetchone()[0] == 0, f"{table} leaked rows without context"

            with conn.transaction():
                with conn.cursor() as cur:
                    if switch_owner:
                        cur.execute("SET LOCAL ROLE nabdbot_owner")
                    _set_local_user(cur, "")
                    _set_local_oidc_state(cur, "")
                    for table in AUTH_TABLES:
                        cur.execute(f"SELECT COUNT(*) FROM public.{table}")
                        assert cur.fetchone()[0] == 0, f"{table} leaked rows with empty context"

            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        if switch_owner:
                            cur.execute("SET LOCAL ROLE nabdbot_owner")
                        cur.execute(
                            """
                            INSERT INTO public.sessions (user_id, device_id)
                            VALUES (%s, 'no-ctx-device')
                            """,
                            (user_a["user_id"],),
                        )

            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        if switch_owner:
                            cur.execute("SET LOCAL ROLE nabdbot_owner")
                        cur.execute(
                            """
                            INSERT INTO public.oidc_auth_challenges (
                                state_hash, nonce_hash, redirect_uri
                            )
                            VALUES (%s, %s, 'com.nabdbot.app:/oauth2redirect')
                            """,
                            (_sha256_hex("no-ctx-state"), _sha256_hex("no-ctx-nonce")),
                        )

    # 2) App role cannot hard-delete oidc_auth_challenges or refresh_tokens
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_oidc_state(cur, user_a["state_hash"])
                    cur.execute(
                        "DELETE FROM public.oidc_auth_challenges WHERE id = %s",
                        (user_a["challenge_id"],),
                    )

        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        "DELETE FROM public.refresh_tokens WHERE id = %s",
                        (user_a["token_id"],),
                    )

    # 3) Worker, audit, and admin roles have zero privileges on auth tables and functions
    for env_var in (
        "NABDBOT_TEST_WORKER_DSN",
        "NABDBOT_TEST_AUDIT_DSN",
        "NABDBOT_TEST_ADMIN_DSN",
    ):
        with _connect(env_var) as conn:
            for table in AUTH_TABLES:
                with pytest.raises(pg_errors.InsufficientPrivilege):
                    with conn.transaction():
                        with conn.cursor() as cur:
                            cur.execute(f"SELECT COUNT(*) FROM public.{table}")

            with pytest.raises(pg_errors.InsufficientPrivilege):
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.execute(
                            "SELECT * FROM public.rotate_refresh_token(%s, %s)",
                            (user_a["token_hash"], _sha256_hex("blocked-rotate")),
                        )


def test_auth_cross_user_isolation_and_composite_fks(
    seeded_auth_tenants: dict[str, dict[str, Any]],
) -> None:
    """User B cannot read/write User A auth records; composite FKs enforce same-user ownership."""
    user_a = seeded_auth_tenants["a"]
    user_b = seeded_auth_tenants["b"]

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_b["user_id"])

                cur.execute("SELECT id FROM public.identities")
                assert [r[0] for r in cur.fetchall()] == [user_b["identity_id"]]

                cur.execute("SELECT id FROM public.sessions")
                assert [r[0] for r in cur.fetchall()] == [user_b["session_id"]]

                cur.execute("SELECT id FROM public.refresh_tokens")
                assert [r[0] for r in cur.fetchall()] == [user_b["token_id"]]

                # Attempting to update/delete User A's session affects 0 rows
                cur.execute(
                    "UPDATE public.sessions SET revoked_at = now() WHERE id = %s",
                    (user_a["session_id"],),
                )
                assert cur.rowcount == 0

                cur.execute(
                    "DELETE FROM public.identities WHERE id = %s",
                    (user_a["identity_id"],),
                )
                assert cur.rowcount == 0

        # Pooled connection resets SET LOCAL across transactions (TC-SEC-36b)
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM public.sessions")
                assert cur.fetchone()[0] == 0

        # User B cannot insert a session claiming User A's user_id (RLS WITH CHECK)
        with pytest.raises(pg_errors.InsufficientPrivilege):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_b["user_id"])
                    cur.execute(
                        "INSERT INTO public.sessions (user_id, device_id) VALUES (%s, 'hijack')",
                        (user_a["user_id"],),
                    )

        # Composite FK blocks User B from attaching a refresh_token to User A's session_id
        with pytest.raises(pg_errors.ForeignKeyViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_b["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.refresh_tokens (session_id, user_id, token_hash)
                        VALUES (%s, %s, %s)
                        """,
                        (user_a["session_id"], user_b["user_id"], _sha256_hex("cross-session")),
                    )

        # Composite FK blocks linking parent_id across users/sessions
        # Use a distinct family_id so uq_refresh_tokens_one_active_per_family does not trigger first.
        with pytest.raises(pg_errors.ForeignKeyViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_b["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.refresh_tokens (
                            session_id, user_id, token_hash, family_id, parent_id
                        )
                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        (
                            user_b["session_id"],
                            user_b["user_id"],
                            _sha256_hex("cross-parent"),
                            uuid.uuid4(),
                            user_a["token_id"],
                        ),
                    )

        # Unique (provider, provider_subject) and email_verified = true enforced
        with pytest.raises(pg_errors.UniqueViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_b["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.identities (user_id, provider, provider_subject, email_verified)
                        VALUES (%s, 'google', %s, true)
                        """,
                        (user_b["user_id"], user_a["provider_subject"]),
                    )

        with pytest.raises(pg_errors.CheckViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_b["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.identities (user_id, provider, provider_subject, email_verified)
                        VALUES (%s, 'google', %s, false)
                        """,
                        (user_b["user_id"], f"unverified-{uuid.uuid4()}"),
                    )

        # Narrow pre-auth OIDC subject lookup sees only matching identity
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.oidc_provider', 'google', true)")
                cur.execute(
                    "SELECT set_config('app.oidc_provider_subject', %s, true)",
                    (user_a["provider_subject"],),
                )
                cur.execute("SELECT user_id FROM public.identities")
                assert [r[0] for r in cur.fetchall()] == [user_a["user_id"]]

        # Challenge B context cannot read or consume Challenge A
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_oidc_state(cur, user_b["state_hash"])
                cur.execute("SELECT id FROM public.oidc_auth_challenges")
                assert [r[0] for r in cur.fetchall()] == [user_b["challenge_id"]]
                cur.execute(
                    "SELECT status FROM public.consume_oidc_challenge(%s)",
                    (user_a["state_hash"],),
                )
                assert cur.fetchone()[0] == "not_found"


def test_oidc_challenge_single_use_and_expiry(
    seeded_auth_tenants: dict[str, dict[str, Any]],
) -> None:
    """TC-SEC-39: OIDC challenges are single-use, reject expired rows, and enforce 300s TTL."""
    user_a = seeded_auth_tenants["a"]
    owner_dsn = _get_dsn("NABDBOT_TEST_OWNER_DSN")

    # 1) First consumption succeeds; second consumption (replay) is rejected
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_oidc_state(cur, user_a["state_hash"])
                cur.execute(
                    """
                    SELECT challenge_id, nonce_hash, code_verifier_hash, redirect_uri, status
                    FROM public.consume_oidc_challenge(%s)
                    """,
                    (user_a["state_hash"],),
                )
                row = cur.fetchone()
                assert row == (
                    user_a["challenge_id"],
                    user_a["nonce_hash"],
                    user_a["verifier_hash"],
                    user_a["redirect_uri"],
                    "consumed",
                )

        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_oidc_state(cur, user_a["state_hash"])
                cur.execute(
                    "SELECT status FROM public.consume_oidc_challenge(%s)",
                    (user_a["state_hash"],),
                )
                assert cur.fetchone()[0] == "already_consumed"

                # Direct UPDATE is also blocked by RLS UPDATE policy (consumed_at IS NULL)
                cur.execute(
                    "UPDATE public.oidc_auth_challenges SET consumed_at = now() WHERE state_hash = %s",
                    (user_a["state_hash"],),
                )
                assert cur.rowcount == 0

    # 2) Expired challenge cannot be consumed
    expired_state = _sha256_hex(f"expired-state-{uuid.uuid4()}")
    expired_nonce = _sha256_hex(f"expired-nonce-{uuid.uuid4()}")
    past_created = datetime.now(timezone.utc) - timedelta(seconds=360)
    past_expires = past_created + timedelta(seconds=300)

    try:
        with _connect("NABDBOT_TEST_APP_DSN") as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_oidc_state(cur, expired_state)
                    cur.execute(
                        """
                        INSERT INTO public.oidc_auth_challenges (
                            state_hash, nonce_hash, redirect_uri, expires_at, created_at
                        )
                        VALUES (%s, %s, 'com.nabdbot.app:/oauth2redirect', %s, %s)
                        """,
                        (expired_state, expired_nonce, past_expires, past_created),
                    )

            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_oidc_state(cur, expired_state)
                    cur.execute(
                        "SELECT status FROM public.consume_oidc_challenge(%s)",
                        (expired_state,),
                    )
                    assert cur.fetchone()[0] == "expired"

                    cur.execute(
                        "UPDATE public.oidc_auth_challenges SET consumed_at = now() WHERE state_hash = %s",
                        (expired_state,),
                    )
                    assert cur.rowcount == 0

            # TTL > 300s is rejected by CHECK constraint
            bad_ttl_state = _sha256_hex(f"bad-ttl-{uuid.uuid4()}")
            now = datetime.now(timezone.utc)
            with pytest.raises(pg_errors.CheckViolation):
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_oidc_state(cur, bad_ttl_state)
                        cur.execute(
                            """
                            INSERT INTO public.oidc_auth_challenges (
                                state_hash, nonce_hash, redirect_uri, expires_at, created_at
                            )
                            VALUES (%s, %s, 'com.nabdbot.app:/oauth2redirect', %s, %s)
                            """,
                            (bad_ttl_state, expired_nonce, now + timedelta(seconds=301), now),
                        )
    finally:
        with psycopg.connect(owner_dsn, autocommit=False) as conn:
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_oidc_state(cur, expired_state)
                    cur.execute(
                        "DELETE FROM public.oidc_auth_challenges WHERE state_hash = %s",
                        (expired_state,),
                    )

    # 3) Concurrent challenge consumption race: exactly one succeeds
    user_b = seeded_auth_tenants["b"]
    app_dsn = _get_dsn("NABDBOT_TEST_APP_DSN")
    barrier = threading.Barrier(2)
    statuses: list[str] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def _consume_worker() -> None:
        try:
            with psycopg.connect(app_dsn, autocommit=False) as t_conn:
                with t_conn.transaction():
                    with t_conn.cursor() as cur:
                        _set_local_oidc_state(cur, user_b["state_hash"])
                        barrier.wait(timeout=5)
                        cur.execute(
                            "SELECT status FROM public.consume_oidc_challenge(%s)",
                            (user_b["state_hash"],),
                        )
                        status = cur.fetchone()[0]
                        with lock:
                            statuses.append(status)
        except BaseException as exc:  # pragma: no cover - surfaced by assertion
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_consume_worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert not errors, f"Concurrent challenge workers raised errors: {errors}"
    assert sorted(statuses) == ["already_consumed", "consumed"]


def test_token_hash_and_challenge_hash_format_constraints(
    seeded_auth_tenants: dict[str, dict[str, Any]],
) -> None:
    """Verify lowercase 64-char sha256 hex CHECK constraints and token_hash uniqueness."""
    user_a = seeded_auth_tenants["a"]

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        invalid_hashes = (
            ("A" * 64, pg_errors.CheckViolation),
            ("z" * 64, pg_errors.CheckViolation),
            ("deadbeef", pg_errors.CheckViolation),
            ("0" * 63, pg_errors.CheckViolation),
            ("0" * 65, pg_errors.StringDataRightTruncation),
        )
        for bad_hash, expected_insert_exc in invalid_hashes:
            with pytest.raises(expected_insert_exc):
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(
                            """
                            INSERT INTO public.refresh_tokens (session_id, user_id, token_hash)
                            VALUES (%s, %s, %s)
                            """,
                            (user_a["session_id"], user_a["user_id"], bad_hash),
                        )

            with pytest.raises(pg_errors.CheckViolation):
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        cur.execute(
                            "SELECT * FROM public.rotate_refresh_token(%s, %s)",
                            (user_a["token_hash"], bad_hash),
                        )

        # Duplicate token_hash rejected
        with pytest.raises(pg_errors.UniqueViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_user(cur, user_a["user_id"])
                    cur.execute(
                        """
                        INSERT INTO public.refresh_tokens (session_id, user_id, token_hash)
                        VALUES (%s, %s, %s)
                        """,
                        (user_a["session_id"], user_a["user_id"], user_a["token_hash"]),
                    )

        # Challenge hash format checks
        bad_state = "F" * 64
        with pytest.raises(pg_errors.CheckViolation):
            with conn.transaction():
                with conn.cursor() as cur:
                    _set_local_oidc_state(cur, bad_state)
                    cur.execute(
                        """
                        INSERT INTO public.oidc_auth_challenges (
                            state_hash, nonce_hash, redirect_uri
                        )
                        VALUES (%s, %s, 'com.nabdbot.app:/oauth2redirect')
                        """,
                        (bad_state, _sha256_hex("valid-nonce")),
                    )


def test_refresh_rotation_success_and_chain(
    seeded_auth_tenants: dict[str, dict[str, Any]],
) -> None:
    """Valid refresh rotation marks old token used, links parent_id, updates last_seen_at, caps expiry."""
    user_a = seeded_auth_tenants["a"]
    t2_hash = _sha256_hex(f"t2-{uuid.uuid4()}")
    t3_hash = _sha256_hex(f"t3-{uuid.uuid4()}")

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT created_at, absolute_expires_at FROM public.sessions WHERE id = %s",
                    (user_a["session_id"],),
                )
                _, abs_exp = cur.fetchone()

                # Requesting an expiry beyond session.absolute_expires_at is capped to abs_exp
                cur.execute(
                    """
                    SELECT status, new_token_id, session_id, family_id, user_id, expires_at
                    FROM public.rotate_refresh_token(%s, %s, %s)
                    """,
                    (user_a["token_hash"], t2_hash, abs_exp + timedelta(days=10)),
                )
                status, t2_id, sid, fid, uid, t2_exp = cur.fetchone()
                assert status == "rotated"
                assert t2_id is not None
                assert sid == user_a["session_id"]
                assert fid == user_a["family_id"]
                assert uid == user_a["user_id"]
                assert t2_exp == abs_exp

        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT status, new_token_id, session_id, family_id, user_id
                    FROM public.rotate_refresh_token(%s, %s)
                    """,
                    (t2_hash, t3_hash),
                )
                status, t3_id, sid, fid, uid = cur.fetchone()
                assert status == "rotated"
                assert t3_id is not None
                assert sid == user_a["session_id"]
                assert fid == user_a["family_id"]
                assert uid == user_a["user_id"]

                cur.execute(
                    """
                    SELECT id, parent_id, used_at IS NOT NULL, revoked_at IS NULL
                    FROM public.refresh_tokens
                    WHERE family_id = %s
                    ORDER BY issued_at ASC, id ASC
                    """,
                    (user_a["family_id"],),
                )
                rows = cur.fetchall()
                by_id = {row[0]: row[1:] for row in rows}
                assert by_id[user_a["token_id"]] == (None, True, True)
                assert by_id[t2_id] == (user_a["token_id"], True, True)
                assert by_id[t3_id] == (t2_id, False, True)


def test_reuse_of_old_refresh_token_revokes_entire_family_and_session(
    seeded_auth_tenants: dict[str, dict[str, Any]],
) -> None:
    """TC-SEC-33: Reusing a previously rotated token revokes the whole family and session."""
    user_a = seeded_auth_tenants["a"]
    t2_hash = _sha256_hex(f"reuse-t2-{uuid.uuid4()}")
    t3_hash = _sha256_hex(f"reuse-t3-{uuid.uuid4()}")
    other_session_id = uuid.uuid4()
    other_token_hash = _sha256_hex(f"other-session-tok-{uuid.uuid4()}")
    other_rotated_hash = _sha256_hex(f"other-session-rot-{uuid.uuid4()}")

    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        # Seed a second independent session/family for User A to prove isolation per family
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.sessions (id, user_id, device_id)
                    VALUES (%s, %s, 'tablet-a')
                    """,
                    (other_session_id, user_a["user_id"]),
                )
                cur.execute(
                    """
                    INSERT INTO public.refresh_tokens (session_id, user_id, token_hash)
                    VALUES (%s, %s, %s)
                    """,
                    (other_session_id, user_a["user_id"], other_token_hash),
                )

                # Normal rotation T1 -> T2
                cur.execute(
                    "SELECT status, new_token_id FROM public.rotate_refresh_token(%s, %s)",
                    (user_a["token_hash"], t2_hash),
                )
                status, t2_id = cur.fetchone()
                assert status == "rotated"
                assert t2_id is not None

        # Replay old T1 -> triggers family + session revocation
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT status, new_token_id FROM public.rotate_refresh_token(%s, %s)",
                    (user_a["token_hash"], t3_hash),
                )
                status, new_id = cur.fetchone()
                assert status == "token_reuse_detected"
                assert new_id is None

        # Verify T1, T2, and session are all revoked, T2 cannot rotate, and other session still works
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    "SELECT COUNT(*) FROM public.refresh_tokens WHERE family_id = %s AND revoked_at IS NULL",
                    (user_a["family_id"],),
                )
                assert cur.fetchone()[0] == 0

                cur.execute(
                    "SELECT revoked_at IS NOT NULL FROM public.sessions WHERE id = %s",
                    (user_a["session_id"],),
                )
                assert cur.fetchone()[0] is True

                cur.execute(
                    "SELECT status FROM public.rotate_refresh_token(%s, %s)",
                    (t2_hash, _sha256_hex(f"after-revoke-{uuid.uuid4()}")),
                )
                assert cur.fetchone()[0] == "session_revoked"

                cur.execute(
                    "SELECT status FROM public.rotate_refresh_token(%s, %s)",
                    (other_token_hash, other_rotated_hash),
                )
                assert cur.fetchone()[0] == "rotated"


def test_concurrent_refresh_rotation_race(
    seeded_auth_tenants: dict[str, dict[str, Any]],
) -> None:
    """TC-SEC-42: Two concurrent rotations with the same refresh token allow at most one winner."""
    user_a = seeded_auth_tenants["a"]
    app_dsn = _get_dsn("NABDBOT_TEST_APP_DSN")
    barrier = threading.Barrier(2)
    results: list[tuple[str, uuid.UUID | None]] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def _rotate_worker(idx: int) -> None:
        new_hash = _sha256_hex(f"concurrent-{idx}-{uuid.uuid4()}")
        try:
            with psycopg.connect(app_dsn, autocommit=False) as conn:
                with conn.transaction():
                    with conn.cursor() as cur:
                        _set_local_user(cur, user_a["user_id"])
                        barrier.wait(timeout=5)
                        cur.execute(
                            "SELECT status, new_token_id FROM public.rotate_refresh_token(%s, %s)",
                            (user_a["token_hash"], new_hash),
                        )
                        row = cur.fetchone()
                        with lock:
                            results.append((row[0], row[1]))
        except BaseException as exc:  # pragma: no cover - surfaced by assertion
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_rotate_worker, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert not errors, f"Concurrent rotation threads raised errors: {errors}"
    assert len(results) == 2

    winners = [r for r in results if r[0] == "rotated"]
    reuse_losers = [r for r in results if r[0] == "token_reuse_detected"]
    assert len(winners) == 1, f"Expected exactly 1 rotation winner, got: {results}"
    assert len(reuse_losers) == 1, f"Expected second concurrent request to detect reuse, got: {results}"
    assert winners[0][1] is not None
    assert reuse_losers[0][1] is None

    # Only 2 tokens exist in family (original T1 + 1 child T2), and both + session are revoked
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute(
                    """
                    SELECT COUNT(*), COUNT(*) FILTER (WHERE revoked_at IS NULL)
                    FROM public.refresh_tokens
                    WHERE family_id = %s
                    """,
                    (user_a["family_id"],),
                )
                total_tokens, active_tokens = cur.fetchone()
                assert total_tokens == 2
                assert active_tokens == 0

                cur.execute(
                    "SELECT revoked_at IS NOT NULL FROM public.sessions WHERE id = %s",
                    (user_a["session_id"],),
                )
                assert cur.fetchone()[0] is True


def test_session_revocation_and_expiry_block_refresh(
    seeded_auth_tenants: dict[str, dict[str, Any]],
) -> None:
    """Revoked sessions, expired sessions, and expired refresh tokens block rotation."""
    user_a = seeded_auth_tenants["a"]
    user_b = seeded_auth_tenants["b"]

    # 1) Revoke session A -> blocks unused token A
    with _connect("NABDBOT_TEST_APP_DSN") as conn:
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_a["user_id"])
                cur.execute("SELECT public.revoke_session(%s)", (user_a["session_id"],))
                assert cur.fetchone()[0] is True

                cur.execute(
                    "SELECT status, new_token_id FROM public.rotate_refresh_token(%s, %s)",
                    (user_a["token_hash"], _sha256_hex("after-session-revoke")),
                )
                assert cur.fetchone() == ("session_revoked", None)

        # 2) Expired refresh token blocks rotation
        expired_tok_session = uuid.uuid4()
        expired_tok_hash = _sha256_hex(f"expired-tok-{uuid.uuid4()}")
        now = datetime.now(timezone.utc)
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_b["user_id"])
                cur.execute(
                    "INSERT INTO public.sessions (id, user_id, device_id) VALUES (%s, %s, 'exp-tok-dev')",
                    (expired_tok_session, user_b["user_id"]),
                )
                cur.execute(
                    """
                    INSERT INTO public.refresh_tokens (
                        session_id, user_id, token_hash, issued_at, expires_at
                    )
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        expired_tok_session,
                        user_b["user_id"],
                        expired_tok_hash,
                        now - timedelta(days=31),
                        now - timedelta(seconds=1),
                    ),
                )
                cur.execute(
                    "SELECT status, new_token_id FROM public.rotate_refresh_token(%s, %s)",
                    (expired_tok_hash, _sha256_hex("blocked-exp-tok")),
                )
                assert cur.fetchone() == ("token_expired", None)

        # 3) Expired session blocks rotation even if token itself had not expired
        expired_sess_id = uuid.uuid4()
        expired_sess_tok_hash = _sha256_hex(f"expired-sess-tok-{uuid.uuid4()}")
        with conn.transaction():
            with conn.cursor() as cur:
                _set_local_user(cur, user_b["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.sessions (
                        id, user_id, device_id, created_at, last_seen_at, absolute_expires_at
                    )
                    VALUES (%s, %s, 'exp-sess-dev', %s, %s, %s)
                    """,
                    (
                        expired_sess_id,
                        user_b["user_id"],
                        now - timedelta(days=31),
                        now - timedelta(days=1),
                        now - timedelta(seconds=1),
                    ),
                )
                cur.execute(
                    """
                    INSERT INTO public.refresh_tokens (
                        session_id, user_id, token_hash, issued_at, expires_at
                    )
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        expired_sess_id,
                        user_b["user_id"],
                        expired_sess_tok_hash,
                        now - timedelta(hours=1),
                        now + timedelta(days=29),
                    ),
                )
                cur.execute(
                    "SELECT status, new_token_id FROM public.rotate_refresh_token(%s, %s)",
                    (expired_sess_tok_hash, _sha256_hex("blocked-exp-sess")),
                )
                assert cur.fetchone() == ("session_expired", None)
