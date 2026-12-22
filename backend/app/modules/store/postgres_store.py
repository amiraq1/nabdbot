"""PostgreSQL repository using nabdbot_app and transaction-local FORCE RLS context."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import secrets
import threading
from typing import Any, Iterator
import uuid

from app.core.config import Settings, validate_production_postgres_dsn
from app.core.security_floor import canonical_payload, canonical_valid_until, create_envelope
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .memory_store import (
    ConversationRecord,
    MemoryRecord,
    MessageRecord,
    RunEventRecord,
    RunRecord,
    SSETicketError,
    SSETicketRecord,
)


class PostgresConfigurationError(RuntimeError):
    """The configured connection does not meet the runtime database security contract."""


class OIDCChallengeError(ValueError):
    """An OIDC challenge could not be created or consumed."""


class DeletedOIDCIdentityError(ValueError):
    """An OIDC provider identity belongs to an account that was deleted."""


class SessionLimitError(ValueError):
    """The user has reached the configured concurrent session cap."""


class PostgresStore:
    """Bounded pooled connections; each repository operation uses its own transaction."""

    def __init__(
        self,
        database_url: str | None,
        *,
        connect_timeout: int = 5,
        require_tls: bool = False,
        pool_min_size: int = 1,
        pool_max_size: int = 10,
    ) -> None:
        if pool_min_size < 0 or pool_max_size < 1 or pool_min_size > pool_max_size:
            raise ValueError("Invalid PostgreSQL pool size bounds")
        self.database_url = database_url
        self.connect_timeout = connect_timeout
        self._require_tls = require_tls
        self._pool_min_size = pool_min_size
        self._pool_max_size = pool_max_size
        self._pool_lock = threading.RLock()
        self._pool: Any | None = None

    @classmethod
    def from_settings(cls, settings: Settings) -> "PostgresStore":
        return cls(settings.database_url, require_tls=settings.app_env == "production")

    @classmethod
    def admin_from_settings(cls, settings: Settings) -> "PostgresStore":
        return cls(settings.security_floor_admin_database_url, require_tls=True)

    def enforce_production_tls(self) -> None:
        """Validate the actual store DSN and keep future connections TLS-only."""
        try:
            validate_production_postgres_dsn(self.database_url)
        except ValueError as exc:
            raise PostgresConfigurationError(str(exc)) from exc
        self._require_tls = True

    def open(self) -> None:
        """Open the pool at application startup; safe to call repeatedly."""
        if self._require_tls:
            self.enforce_production_tls()
        if not self.database_url:
            raise PostgresConfigurationError("NABDBOT_DATABASE_URL is required")
        try:
            from psycopg_pool import ConnectionPool
        except ImportError as exc:  # pragma: no cover - requirements install gate
            raise PostgresConfigurationError(
                "psycopg_pool is required for PostgreSQL mode"
            ) from exc
        with self._pool_lock:
            if self._pool is not None and not self._pool.closed:
                return
            if self._pool is None or self._pool.closed:
                self._pool = ConnectionPool(
                    conninfo=self.database_url,
                    min_size=self._pool_min_size,
                    max_size=self._pool_max_size,
                    timeout=self.connect_timeout,
                    kwargs={"connect_timeout": self.connect_timeout},
                    open=False,
                )
            self._pool.open(wait=True)

    def close(self) -> None:
        """Close all pooled connections during application shutdown."""
        with self._pool_lock:
            if self._pool is not None and not self._pool.closed:
                self._pool.close()

    def _connection(self):
        if self._pool is None or self._pool.closed:
            self.open()
        assert self._pool is not None
        return self._pool.connection(timeout=self.connect_timeout)

    @contextmanager
    def _transaction(self, *, user_id: str | None = None) -> Iterator[Any]:
        with self._connection() as conn:
            with conn.transaction():
                conn.execute("SET LOCAL ROLE nabdbot_app")
                if user_id is not None:
                    conn.execute(
                        "SELECT set_config('app.current_user_id', %s, true)",
                        (str(user_id),),
                    )
                yield conn

    def record_tool_policy_denial(
        self,
        *,
        user_id: str,
        mode: str,
        tool_name: str,
        policy_code: str,
    ) -> None:
        """Record a policy-denied tool request as one tenant-scoped audit transaction."""
        from psycopg.types.json import Jsonb

        correlation_id = uuid.uuid4()
        safe_mode = mode if mode in {"discussion", "execute"} else "unknown"
        safe_policy_code = policy_code if policy_code in {
            "POLICY_INVALID_MODE",
            "POLICY_UNKNOWN_TOOL",
            "POLICY_MODE_VIOLATION",
            "POLICY_EXTERNAL_EFFECT_DISABLED",
        } else "POLICY_DENIED"
        safe_tool_name = tool_name if isinstance(tool_name, str) else "unknown"
        if not safe_tool_name:
            safe_tool_name = "unknown"
        idempotency_key = f"tool-policy-denial:{correlation_id}"
        metadata = Jsonb({"mode": safe_mode, "policy_code": safe_policy_code})

        with self._transaction(user_id=user_id) as conn:
            conn.execute(
                """
                SELECT * FROM public.record_audit_intent(
                    %s, 'user', 'tool.policy.denied', 'tool', %s,
                    NULL, NULL, %s, %s, NULL
                )
                """,
                (correlation_id, safe_tool_name, idempotency_key, metadata),
            )
            conn.execute(
                """
                SELECT * FROM public.record_audit_outcome(
                    %s, 'denied', 'outcome', 'user', 'tool.policy.denied',
                    'tool', %s, NULL, NULL, %s, %s, NULL
                )
                """,
                (correlation_id, safe_tool_name, idempotency_key, metadata),
            )

    def verify_runtime_role(self) -> None:
        """Fail startup unless the login is non-privileged and can assume nabdbot_app."""
        try:
            with self._connection() as conn:
                with conn.transaction():
                    cur = conn.execute(
                        """
                        SELECT login.rolname, login.rolsuper, login.rolbypassrls,
                               login.rolcreatedb, login.rolcreaterole,
                               app.rolcanlogin, app.rolsuper, app.rolbypassrls,
                               pg_has_role(session_user, 'nabdbot_app', 'member'),
                               pg_has_role(session_user, 'nabdbot_owner', 'member'),
                               pg_has_role(session_user, 'nabdbot_admin', 'member')
                        FROM pg_catalog.pg_roles AS login
                        CROSS JOIN pg_catalog.pg_roles AS app
                        WHERE login.rolname = session_user AND app.rolname = 'nabdbot_app'
                        """
                    )
                    row = cur.fetchone()
                    if row is None:
                        raise PostgresConfigurationError("Database runtime roles are missing")
                    if (
                        row[1] or row[2] or row[3] or row[4]
                        or row[5] or row[6] or row[7]
                        or not row[8] or row[9] or row[10]
                    ):
                        raise PostgresConfigurationError(
                            "Database login must be a non-privileged member of nabdbot_app, "
                            "not nabdbot_owner, superuser, or BYPASSRLS"
                        )
                    conn.execute("SET LOCAL ROLE nabdbot_app")
                    active_role = conn.execute("SELECT current_user").fetchone()[0]
                    if active_role != "nabdbot_app":
                        raise PostgresConfigurationError("Could not assume nabdbot_app role")
        except PostgresConfigurationError:
            raise
        except Exception as exc:
            raise PostgresConfigurationError("PostgreSQL role validation failed") from exc

    def get_security_floor_state(self) -> dict[str, Any]:
        """Read the singleton floor using the least-privileged API database role."""
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT seq, min_version_code, valid_until, key_id, payload, signature FROM public.security_floor_state WHERE singleton = TRUE"
            ).fetchone()
        if row is None:
            raise PostgresConfigurationError("Security floor state is unavailable")
        seq = int(row[0])
        min_version_code = int(row[1])
        valid_until_column = row[2]
        key_id = row[3]
        payload = row[4]
        signature = row[5]
        try:
            payload_fields = json.loads(payload)
            if not isinstance(payload_fields, dict):
                raise ValueError("payload must be an object")
            valid_until_text = payload_fields.get("valid_until")
            if not isinstance(valid_until_text, str):
                raise ValueError("payload valid_until must be a string")
            if payload != canonical_payload(
                key_id=key_id,
                min_version_code=min_version_code,
                seq=seq,
                valid_until=valid_until_text,
            ):
                raise ValueError("payload does not mirror persisted fields")
            if not isinstance(valid_until_column, datetime) or valid_until_column.utcoffset() is None:
                raise ValueError("persisted valid_until must be timezone-aware")
            payload_expiry = datetime.fromisoformat(valid_until_text.replace("Z", "+00:00"))
            if payload_expiry.tzinfo is None or payload_expiry.astimezone(timezone.utc) != valid_until_column.astimezone(timezone.utc):
                raise ValueError("payload and timestamp valid_until values differ")
        except (TypeError, ValueError) as exc:
            raise PostgresConfigurationError(
                "Security floor state does not match its signed payload"
            ) from exc
        return {"seq": seq, "min_version_code": min_version_code,
                "valid_until": valid_until_text, "key_id": key_id,
                "payload": payload, "signature": signature}

    def publish_security_floor(self, *, signer: Ed25519PrivateKey, key_id: str,
                               min_version_code: int, valid_until: datetime) -> dict[str, Any]:
        """Sign and atomically publish the next singleton sequence as nabdbot_admin."""
        with self._connection() as conn:
            with conn.transaction():
                row = conn.execute("""
                    SELECT login.rolname, login.rolsuper, login.rolbypassrls,
                           login.rolcreatedb, login.rolcreaterole,
                           pg_has_role(session_user, 'nabdbot_admin', 'member'),
                           pg_has_role(session_user, 'nabdbot_owner', 'member')
                    FROM pg_catalog.pg_roles AS login WHERE login.rolname = session_user
                """).fetchone()
                if row is None or row[1] or row[2] or row[3] or row[4] or not row[5] or row[6]:
                    raise PostgresConfigurationError(
                        "Floor publisher login must be a non-privileged member of nabdbot_admin"
                    )
                conn.execute("SET LOCAL ROLE nabdbot_admin")
                if conn.execute("SELECT current_user").fetchone()[0] != "nabdbot_admin":
                    raise PostgresConfigurationError("Could not assume nabdbot_admin role")
                conn.execute("SELECT pg_advisory_xact_lock(hashtext('nabdbot_security_floor'))")
                existing = conn.execute(
                    "SELECT seq, min_version_code FROM public.security_floor_state WHERE singleton = TRUE FOR UPDATE"
                ).fetchone()
                if existing and min_version_code < int(existing[1]):
                    raise PostgresConfigurationError(
                        "Security floor minimum version cannot decrease"
                    )
                seq = int(existing[0]) + 1 if existing else 1
                valid_until_text = canonical_valid_until(valid_until)
                valid_until_timestamp = datetime.fromisoformat(valid_until_text.replace("Z", "+00:00"))
                envelope = create_envelope(
                    signer=signer, key_id=key_id, min_version_code=min_version_code,
                    seq=seq, valid_until=valid_until_text,
                )
                values = (seq, min_version_code, valid_until_timestamp, key_id,
                          envelope["payload"], envelope["signature"])
                if existing:
                    conn.execute("""
                        UPDATE public.security_floor_state SET seq = %s,
                            min_version_code = %s, valid_until = %s, key_id = %s,
                            payload = %s, signature = %s, updated_at = now()
                        WHERE singleton = TRUE
                    """, values)
                else:
                    conn.execute("""
                        INSERT INTO public.security_floor_state
                            (singleton, seq, min_version_code, valid_until, key_id, payload, signature, updated_at)
                        VALUES (TRUE, %s, %s, %s, %s, %s, %s, now())
                    """, values)
        return envelope

    def is_session_active(self, *, user_id: str, session_id: str) -> bool:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                SELECT 1
                FROM public.sessions AS s
                JOIN public.users AS u ON u.id = s.user_id
                WHERE s.id = %s AND s.user_id = %s AND s.revoked_at IS NULL
                  AND s.absolute_expires_at > now() AND u.status = 'active'
                """,
                (session_id, user_id),
            ).fetchone()
            return row is not None

    # ------------------------------------------------------------------
    # Conversations, messages, and runs
    # ------------------------------------------------------------------

    def create_conversation(
        self, *, user_id: str, title: str, default_mode: str
    ) -> ConversationRecord:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                INSERT INTO public.conversations (user_id, title, default_mode)
                VALUES (%s, %s, %s)
                RETURNING id, user_id, title, default_mode, created_at, updated_at
                """,
                (user_id, title, default_mode),
            ).fetchone()
        return ConversationRecord(str(row[0]), str(row[1]), row[2] or "", row[3], row[4], row[5])

    def list_conversations(self, *, user_id: str, limit: int = 20) -> list[ConversationRecord]:
        with self._transaction(user_id=user_id) as conn:
            rows = conn.execute(
                """
                SELECT id, user_id, title, default_mode, created_at, updated_at
                FROM public.conversations
                WHERE user_id = %s AND deleted_at IS NULL
                ORDER BY updated_at DESC LIMIT %s
                """,
                (user_id, limit),
            ).fetchall()
        return [ConversationRecord(str(r[0]), str(r[1]), r[2] or "", r[3], r[4], r[5]) for r in rows]

    def get_conversation(self, *, user_id: str, conversation_id: str) -> ConversationRecord | None:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                SELECT id, user_id, title, default_mode, created_at, updated_at
                FROM public.conversations
                WHERE id = %s AND user_id = %s AND deleted_at IS NULL
                """,
                (conversation_id, user_id),
            ).fetchone()
        if row is None:
            return None
        return ConversationRecord(str(row[0]), str(row[1]), row[2] or "", row[3], row[4], row[5])

    def delete_conversation(self, *, user_id: str, conversation_id: str) -> bool:
        with self._transaction(user_id=user_id) as conn:
            cur = conn.execute(
                """
                UPDATE public.conversations SET deleted_at = now(), updated_at = now()
                WHERE id = %s AND user_id = %s AND deleted_at IS NULL
                """,
                (conversation_id, user_id),
            )
            return cur.rowcount == 1

    def add_message(
        self,
        *,
        user_id: str,
        conversation_id: str,
        role: str,
        mode: str,
        content: str,
        run_id: str | None = None,
        provider: str | None = None,
        model: str | None = None,
    ) -> MessageRecord | None:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                INSERT INTO public.messages (
                    conversation_id, user_id, role, mode, content, run_id, provider, model
                )
                SELECT c.id, c.user_id, %s, %s, %s, %s, %s, %s
                FROM public.conversations AS c
                WHERE c.id = %s AND c.user_id = %s AND c.deleted_at IS NULL
                RETURNING id, conversation_id, user_id, role, mode, content, run_id,
                          provider, model, created_at
                """,
                (role, mode, content, run_id, provider, model, conversation_id, user_id),
            ).fetchone()
            if row is not None:
                conn.execute(
                    "UPDATE public.conversations SET updated_at = now() WHERE id = %s AND user_id = %s",
                    (conversation_id, user_id),
                )
        if row is None:
            return None
        return MessageRecord(
            str(row[0]), str(row[1]), str(row[2]), row[3], row[4], row[5],
            str(row[6]) if row[6] else None, row[7], row[8], row[9]
        )

    def list_messages(
        self, *, user_id: str, conversation_id: str, limit: int = 50
    ) -> list[MessageRecord] | None:
        with self._transaction(user_id=user_id) as conn:
            exists = conn.execute(
                "SELECT 1 FROM public.conversations WHERE id = %s AND user_id = %s AND deleted_at IS NULL",
                (conversation_id, user_id),
            ).fetchone()
            if exists is None:
                return None
            rows = conn.execute(
                """
                SELECT id, conversation_id, user_id, role, mode, content, run_id,
                       provider, model, created_at
                FROM public.messages WHERE conversation_id = %s AND user_id = %s
                ORDER BY created_at DESC, id DESC LIMIT %s
                """,
                (conversation_id, user_id, limit),
            ).fetchall()
        rows.reverse()
        return [
            MessageRecord(
                str(r[0]), str(r[1]), str(r[2]), r[3], r[4], r[5],
                str(r[6]) if r[6] else None, r[7], r[8], r[9]
            )
            for r in rows
        ]

    def create_run(self, *, user_id: str, conversation_id: str, mode: str) -> RunRecord | None:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                INSERT INTO public.agent_runs (conversation_id, user_id, mode, status)
                SELECT id, user_id, %s, 'queued' FROM public.conversations
                WHERE id = %s AND user_id = %s AND deleted_at IS NULL
                RETURNING id, conversation_id, user_id, mode, status, provider, model,
                          error_code, created_at, finished_at
                """,
                (mode, conversation_id, user_id),
            ).fetchone()
        return self._run_record(row) if row else None

    def get_run(self, *, user_id: str, run_id: str) -> RunRecord | None:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                SELECT id, conversation_id, user_id, mode, status, provider, model,
                       error_code, created_at, finished_at
                FROM public.agent_runs WHERE id = %s AND user_id = %s
                """,
                (run_id, user_id),
            ).fetchone()
        return self._run_record(row) if row else None

    def update_run(
        self,
        *,
        user_id: str,
        run_id: str,
        status: str,
        provider: str | None = None,
        model: str | None = None,
        error_code: str | None = None,
        finished: bool = False,
    ) -> RunRecord | None:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                UPDATE public.agent_runs
                SET status = %s,
                    provider = COALESCE(%s, provider),
                    model = COALESCE(%s, model),
                    error_code = COALESCE(%s, error_code),
                    finished_at = CASE WHEN %s THEN now() ELSE finished_at END
                WHERE id = %s AND user_id = %s
                RETURNING id, conversation_id, user_id, mode, status, provider, model,
                          error_code, created_at, finished_at
                """,
                (status, provider, model, error_code, finished, run_id, user_id),
            ).fetchone()
        return self._run_record(row) if row else None

    def finish_run(
        self,
        *,
        user_id: str,
        run_id: str,
        status: str,
        event_type: str,
        payload: dict[str, Any],
        provider: str | None = None,
        model: str | None = None,
        error_code: str | None = None,
    ) -> RunRecord | None:
        """Atomically persist a terminal run transition and its event."""
        from psycopg.types.json import Jsonb

        terminal_statuses = {"completed", "failed", "cancelled", "timed_out"}
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                SELECT id, conversation_id, user_id, mode, status, provider, model,
                       error_code, created_at, finished_at
                FROM public.agent_runs
                WHERE id = %s AND user_id = %s
                FOR UPDATE
                """,
                (run_id, user_id),
            ).fetchone()
            if row is None:
                return None
            if row[4] in terminal_statuses:
                return self._run_record(row)
            row = conn.execute(
                """
                UPDATE public.agent_runs
                SET status = %s,
                    provider = COALESCE(%s, provider),
                    model = COALESCE(%s, model),
                    error_code = COALESCE(%s, error_code),
                    finished_at = now()
                WHERE id = %s AND user_id = %s
                RETURNING id, conversation_id, user_id, mode, status, provider, model,
                          error_code, created_at, finished_at
                """,
                (status, provider, model, error_code, run_id, user_id),
            ).fetchone()
            if row is not None:
                conn.execute(
                    """
                    INSERT INTO public.run_events (run_id, user_id, event_type, payload)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (run_id, user_id, event_type, Jsonb(payload)),
                )
        return self._run_record(row) if row else None

    def cancel_run(self, *, user_id: str, run_id: str) -> RunRecord | None:
        from psycopg.types.json import Jsonb

        terminal_statuses = {"completed", "failed", "cancelled", "timed_out"}
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                SELECT id, conversation_id, user_id, mode, status, provider, model,
                       error_code, created_at, finished_at
                FROM public.agent_runs
                WHERE id = %s AND user_id = %s
                FOR UPDATE
                """,
                (run_id, user_id),
            ).fetchone()
            if row is None:
                return None
            if row[4] not in terminal_statuses:
                row = conn.execute(
                    """
                    UPDATE public.agent_runs
                    SET status = 'cancelled', error_code = 'RUN_CANCELLED', finished_at = now()
                    WHERE id = %s AND user_id = %s
                    RETURNING id, conversation_id, user_id, mode, status, provider, model,
                              error_code, created_at, finished_at
                    """,
                    (run_id, user_id),
                ).fetchone()
                conn.execute(
                    """
                    INSERT INTO public.run_events (run_id, user_id, event_type, payload)
                    VALUES (%s, %s, 'run.cancelled', %s)
                    """,
                    (run_id, user_id, Jsonb({
                        "run_id": run_id, "status": "cancelled", "code": "RUN_CANCELLED"
                    })),
                )
            if row[4] == "cancelled":
                conn.execute(
                    """
                    UPDATE public.sse_tickets SET consumed_at = now()
                    WHERE run_id = %s AND user_id = %s AND consumed_at IS NULL
                    """,
                    (run_id, user_id),
                )
        return self._run_record(row)

    @staticmethod
    def _run_record(row: tuple[Any, ...]) -> RunRecord:
        return RunRecord(
            str(row[0]), str(row[1]), str(row[2]), row[3], row[4], row[5], row[6],
            row[7], row[8], row[9]
        )

    def append_run_event(
        self, *, user_id: str, run_id: str, event_type: str, payload: dict[str, Any]
    ) -> RunEventRecord | None:
        from psycopg.types.json import Jsonb

        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                INSERT INTO public.run_events (run_id, user_id, event_type, payload)
                SELECT id, user_id, %s, %s FROM public.agent_runs
                WHERE id = %s AND user_id = %s
                RETURNING id, run_id, user_id, event_type, payload, created_at
                """,
                (event_type, Jsonb(payload), run_id, user_id),
            ).fetchone()
        if row is None:
            return None
        return RunEventRecord(int(row[0]), str(row[1]), str(row[2]), row[3], row[4], row[5])

    def list_run_events(
        self, *, user_id: str, run_id: str, after_event_id: int | None = None
    ) -> list[RunEventRecord] | None:
        with self._transaction(user_id=user_id) as conn:
            exists = conn.execute(
                "SELECT 1 FROM public.agent_runs WHERE id = %s AND user_id = %s",
                (run_id, user_id),
            ).fetchone()
            if exists is None:
                return None
            if after_event_id is None:
                rows = conn.execute(
                    """
                    SELECT id, run_id, user_id, event_type, payload, created_at
                    FROM public.run_events WHERE run_id = %s AND user_id = %s ORDER BY id
                    """,
                    (run_id, user_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, run_id, user_id, event_type, payload, created_at
                    FROM public.run_events
                    WHERE run_id = %s AND user_id = %s AND id > %s ORDER BY id
                    """,
                    (run_id, user_id, after_event_id),
                ).fetchall()
        return [RunEventRecord(int(r[0]), str(r[1]), str(r[2]), r[3], r[4], r[5]) for r in rows]

    # ------------------------------------------------------------------
    # Persistent single-use SSE tickets
    # ------------------------------------------------------------------

    def issue_sse_ticket(
        self, *, user_id: str, run_id: str, ttl_seconds: int = 30,
        session_id: str | None = None,
    ) -> tuple[str, datetime] | None:
        if session_id is None:
            raise PostgresConfigurationError("A live authenticated session is required for SSE tickets")
        raw_ticket = secrets.token_urlsafe(32)
        ticket_hash = hashlib.sha256(raw_ticket.encode("utf-8")).hexdigest()
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                INSERT INTO public.sse_tickets (ticket_hash, run_id, user_id, session_id, expires_at)
                SELECT %s, r.id, r.user_id, s.id, now() + (%s * interval '1 second')
                FROM public.agent_runs AS r
                JOIN public.sessions AS s ON s.id = %s AND s.user_id = r.user_id
                WHERE r.id = %s AND r.user_id = %s
                  AND r.status <> 'cancelled'
                  AND s.revoked_at IS NULL AND s.absolute_expires_at > now()
                RETURNING expires_at
                """,
                (ticket_hash, ttl_seconds, session_id, run_id, user_id),
            ).fetchone()
        if row is None:
            return None
        return raw_ticket, row[0]

    def consume_sse_ticket(self, *, raw_ticket: str, run_id: str) -> SSETicketRecord:
        ticket_hash = hashlib.sha256(raw_ticket.encode("utf-8")).hexdigest()
        with self._transaction() as conn:
            conn.execute("SELECT set_config('app.sse_ticket_hash', %s, true)", (ticket_hash,))
            row = conn.execute(
                """
                SELECT ticket_hash, run_id, user_id, expires_at, consumed_at, session_id
                FROM public.sse_tickets WHERE ticket_hash = %s
                """,
                (ticket_hash,),
            ).fetchone()
            if row is None:
                raise SSETicketError("TICKET_INVALID_OR_REUSED", "SSE ticket is invalid or unknown.")
            ticket_user_id = str(row[2])
            if str(row[1]) != str(run_id):
                raise SSETicketError("TICKET_RUN_MISMATCH", "SSE ticket is not valid for this run.")
            if row[4] is not None:
                raise SSETicketError("TICKET_INVALID_OR_REUSED", "SSE ticket has already been consumed.")
            if row[3] <= datetime.now(timezone.utc):
                raise SSETicketError("TICKET_EXPIRED", "SSE ticket has expired.")
            conn.execute("SELECT set_config('app.sse_ticket_hash', '', true)")
            conn.execute("SELECT set_config('app.current_user_id', %s, true)", (ticket_user_id,))
            run_status = conn.execute(
                "SELECT status FROM public.agent_runs WHERE id = %s AND user_id = %s",
                (run_id, ticket_user_id),
            ).fetchone()
            if run_status is None or run_status[0] == "cancelled":
                raise SSETicketError("TICKET_RUN_CANCELLED", "The run is no longer available for streaming.")
            active_session = conn.execute(
                """
                SELECT 1 FROM public.sessions
                WHERE id = %s AND user_id = %s AND revoked_at IS NULL
                  AND absolute_expires_at > now()
                """,
                (str(row[5]), ticket_user_id),
            ).fetchone()
            if active_session is None:
                raise SSETicketError("TICKET_SESSION_REVOKED", "SSE ticket session is no longer active.")
            consumed = conn.execute(
                """
                UPDATE public.sse_tickets SET consumed_at = now()
                WHERE ticket_hash = %s AND run_id = %s AND user_id = %s
                  AND consumed_at IS NULL AND expires_at > now()
                RETURNING consumed_at
                """,
                (ticket_hash, run_id, ticket_user_id),
            ).fetchone()
            if consumed is None:
                raise SSETicketError("TICKET_INVALID_OR_REUSED", "SSE ticket has already been consumed or expired.")
        return SSETicketRecord(ticket_hash, str(row[1]), ticket_user_id, row[3], True, str(row[5]))

    # ------------------------------------------------------------------
    # OIDC challenges, identity/session creation, refresh, and logout
    # ------------------------------------------------------------------

    def create_oidc_challenge(
        self, *, state_hash: str, nonce_hash: str, code_challenge: str | None,
        redirect_uri: str | None, ttl_seconds: int
    ) -> datetime:
        with self._transaction() as conn:
            conn.execute("SELECT set_config('app.oidc_state_hash', %s, true)", (state_hash,))
            row = conn.execute(
                """
                INSERT INTO public.oidc_auth_challenges (
                    state_hash, nonce_hash, code_challenge, redirect_uri, expires_at
                ) VALUES (%s, %s, %s, %s, now() + (%s * interval '1 second'))
                RETURNING expires_at
                """,
                (state_hash, nonce_hash, code_challenge, redirect_uri, ttl_seconds),
            ).fetchone()
        return row[0]

    def consume_oidc_challenge(self, *, state_hash: str) -> dict[str, Any]:
        with self._transaction() as conn:
            conn.execute("SELECT set_config('app.oidc_state_hash', %s, true)", (state_hash,))
            existing = conn.execute(
                "SELECT code_challenge FROM public.oidc_auth_challenges WHERE state_hash = %s",
                (state_hash,),
            ).fetchone()
            cur = conn.execute(
                """
                SELECT challenge_id, nonce_hash, code_verifier_hash, redirect_uri, status
                FROM public.consume_oidc_challenge(%s)
                """,
                (state_hash,),
            )
            row = cur.fetchone()
        if row is None or row[4] != "consumed" or existing is None:
            raise OIDCChallengeError("OIDC state is invalid, expired, or already consumed")
        return {
            "challenge_id": str(row[0]),
            "nonce_hash": str(row[1]).strip(),
            "redirect_uri": row[3],
            "code_challenge": str(existing[0]).strip() if existing[0] else None,
        }

    def create_oidc_session(
        self,
        *,
        provider_subject: str,
        email: str,
        display_name: str | None,
        device_id: str | None,
        max_sessions: int,
        refresh_token_ttl_days: int,
    ) -> dict[str, Any]:
        user_id = str(uuid.uuid4())
        session_id = str(uuid.uuid4())
        raw_refresh = secrets.token_urlsafe(48)
        refresh_hash = hashlib.sha256(raw_refresh.encode("utf-8")).hexdigest()
        with self._transaction() as conn:
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                ("google:" + provider_subject,),
            )
            tombstoned = conn.execute(
                "SELECT public.is_deleted_oidc_identity('google', %s)",
                (provider_subject,),
            ).fetchone()
            if tombstoned and tombstoned[0]:
                raise DeletedOIDCIdentityError("OIDC identity belongs to a deleted account")
            conn.execute("SELECT set_config('app.oidc_provider', 'google', true)")
            conn.execute(
                "SELECT set_config('app.oidc_provider_subject', %s, true)",
                (provider_subject,),
            )
            found = conn.execute(
                "SELECT user_id FROM public.identities WHERE provider = 'google' AND provider_subject = %s",
                (provider_subject,),
            ).fetchone()
            conn.execute("SELECT set_config('app.oidc_provider', '', true)")
            conn.execute("SELECT set_config('app.oidc_provider_subject', '', true)")
            if found:
                user_id = str(found[0])
            conn.execute("SELECT set_config('app.current_user_id', %s, true)", (user_id,))
            if not found:
                conn.execute(
                    """
                    INSERT INTO public.users (id, primary_email, display_name, preferred_locale, status)
                    VALUES (%s, %s, %s, 'en', 'active')
                    """,
                    (user_id, email, display_name),
                )
                conn.execute(
                    """
                    INSERT INTO public.identities (user_id, provider, provider_subject, email_verified)
                    VALUES (%s, 'google', %s, true)
                    """,
                    (user_id, provider_subject),
                )
            active = conn.execute(
                """
                SELECT count(*) FROM public.sessions
                WHERE user_id = %s AND revoked_at IS NULL AND absolute_expires_at > now()
                """,
                (user_id,),
            ).fetchone()[0]
            if active >= max_sessions:
                raise SessionLimitError("Maximum active session count reached")
            session = conn.execute(
                """
                INSERT INTO public.sessions (id, user_id, device_id, absolute_expires_at)
                VALUES (%s, %s, %s, now() + interval '30 days')
                RETURNING absolute_expires_at
                """,
                (session_id, user_id, device_id),
            ).fetchone()
            refresh_expiry = conn.execute(
                "SELECT LEAST(now() + (%s * interval '1 day'), %s)",
                (refresh_token_ttl_days, session[0]),
            ).fetchone()[0]
            conn.execute(
                """
                INSERT INTO public.refresh_tokens (session_id, user_id, token_hash, expires_at)
                VALUES (%s, %s, %s, %s)
                """,
                (session_id, user_id, refresh_hash, refresh_expiry),
            )
        return {
            "user_id": user_id,
            "session_id": session_id,
            "refresh_token": raw_refresh,
            "refresh_expires_at": refresh_expiry,
        }

    def rotate_refresh_token(self, *, raw_refresh_token: str, ttl_days: int) -> dict[str, Any]:
        old_hash = hashlib.sha256(raw_refresh_token.encode("utf-8")).hexdigest()
        new_refresh = secrets.token_urlsafe(48)
        new_hash = hashlib.sha256(new_refresh.encode("utf-8")).hexdigest()
        with self._transaction() as conn:
            conn.execute("SELECT set_config('app.refresh_token_hash', %s, true)", (old_hash,))
            resolved = conn.execute(
                "SELECT user_id FROM public.refresh_tokens WHERE token_hash = %s",
                (old_hash,),
            ).fetchone()
            if resolved is None:
                return {"status": "token_not_found"}
            user_id = str(resolved[0])
            conn.execute("SELECT set_config('app.refresh_token_hash', '', true)")
            conn.execute("SELECT set_config('app.current_user_id', %s, true)", (user_id,))
            row = conn.execute(
                """
                SELECT status, new_token_id, session_id, family_id, user_id, expires_at
                FROM public.rotate_refresh_token(%s, %s, now() + (%s * interval '1 day'))
                """,
                (old_hash, new_hash, ttl_days),
            ).fetchone()
            result = {
                "status": row[0],
                "session_id": str(row[2]) if row[2] else None,
                "user_id": str(row[4]) if row[4] else user_id,
                "refresh_expires_at": row[5],
            }
            if row[0] == "rotated":
                result["refresh_token"] = new_refresh
        return result

    def revoke_session(self, *, user_id: str, session_id: str) -> bool:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute("SELECT public.revoke_session(%s)", (session_id,)).fetchone()
            if row[0]:
                conn.execute(
                    "UPDATE public.sse_tickets SET consumed_at = now() "
                    "WHERE session_id = %s AND user_id = %s AND consumed_at IS NULL",
                    (session_id, user_id),
                )
            return bool(row[0])

    def revoke_refresh_token_session(
        self, *, raw_refresh_token: str, all_sessions: bool = False
    ) -> bool:
        """Revoke the session presented by a live refresh token, or every user session."""
        token_hash = hashlib.sha256(raw_refresh_token.encode("utf-8")).hexdigest()
        with self._transaction() as conn:
            conn.execute("SELECT set_config('app.refresh_token_hash', %s, true)", (token_hash,))
            token = conn.execute(
                """
                SELECT user_id, session_id FROM public.refresh_tokens
                WHERE token_hash = %s AND used_at IS NULL AND revoked_at IS NULL
                  AND expires_at > now()
                """,
                (token_hash,),
            ).fetchone()
            if token is None:
                return False

            user_id, presented_session_id = str(token[0]), token[1]
            conn.execute("SELECT set_config('app.refresh_token_hash', '', true)")
            conn.execute("SELECT set_config('app.current_user_id', %s, true)", (user_id,))
            active = conn.execute(
                """
                SELECT 1 FROM public.sessions
                WHERE id = %s AND user_id = %s AND revoked_at IS NULL
                  AND absolute_expires_at > now()
                """,
                (presented_session_id, user_id),
            ).fetchone()
            if active is None:
                return False

            if all_sessions:
                sessions = conn.execute(
                    """
                    SELECT id FROM public.sessions
                    WHERE user_id = %s AND revoked_at IS NULL
                    ORDER BY id FOR UPDATE
                    """,
                    (user_id,),
                ).fetchall()
                session_ids = [row[0] for row in sessions]
            else:
                session_ids = [presented_session_id]

            revoked = False
            for session_id in session_ids:
                result = conn.execute(
                    "SELECT public.revoke_session(%s)", (session_id,)
                ).fetchone()
                revoked = bool(result[0]) or revoked

            if all_sessions:
                conn.execute(
                    "UPDATE public.sse_tickets SET consumed_at = now() "
                    "WHERE user_id = %s AND consumed_at IS NULL",
                    (user_id,),
                )
            elif revoked:
                conn.execute(
                    "UPDATE public.sse_tickets SET consumed_at = now() "
                    "WHERE session_id = %s AND user_id = %s AND consumed_at IS NULL",
                    (presented_session_id, user_id),
                )
            return revoked

    # ------------------------------------------------------------------
    # Atomic provider quota reservations and settlement
    # ------------------------------------------------------------------

    def reserve_model_quota(
        self, *, user_id: str, provider: str, model: str, estimated_tokens: int,
        allow_paid_fallback: bool = False
    ) -> dict[str, Any]:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                SELECT allowed, status, reason, minute_window_start, day_window_start,
                       minute_requests_used, minute_requests_limit,
                       minute_tokens_used, minute_tokens_limit,
                       day_requests_used, day_requests_limit, day_tokens_used, day_tokens_limit
                FROM public.reserve_model_quota(%s, %s, %s, %s)
                """,
                (provider, model, estimated_tokens, allow_paid_fallback),
            ).fetchone()
        keys = (
            "allowed", "status", "reason", "minute_window_start", "day_window_start",
            "minute_requests_used", "minute_requests_limit", "minute_tokens_used",
            "minute_tokens_limit", "day_requests_used", "day_requests_limit",
            "day_tokens_used", "day_tokens_limit"
        )
        return dict(zip(keys, row, strict=True))

    def settle_model_quota(
        self, *, user_id: str, provider: str, model: str, estimated_tokens: int,
        actual_tokens: int, minute_window_start: datetime, day_window_start: datetime
    ) -> dict[str, Any]:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                SELECT settled, minute_tokens_used, day_tokens_used
                FROM public.settle_model_quota(%s, %s, %s, %s, %s, %s)
                """,
                (provider, model, estimated_tokens, actual_tokens, minute_window_start, day_window_start),
            ).fetchone()
        return {"settled": row[0], "minute_tokens_used": row[1], "day_tokens_used": row[2]}

    def list_approvals(
        self, *, user_id: str, status: str = "pending", limit: int = 50
    ) -> list[dict[str, Any]]:
        if status not in {"pending", "recent"}:
            raise ValueError("Unsupported approval listing status")
        with self._transaction(user_id=user_id) as conn:
            rows = conn.execute(
                """
                SELECT id, run_id, status, tool_name, destination, summary_json,
                       action_hash, expires_at, created_at, decided_at
                FROM public.approvals
                WHERE user_id = %s
                  AND ((%s = 'pending' AND status = 'pending' AND expires_at > now())
                    OR (%s = 'recent' AND status <> 'pending'
                        AND created_at >= now() - interval '30 days'))
                ORDER BY created_at DESC, id DESC LIMIT %s
                """,
                (user_id, status, status, max(1, min(limit, 100))),
            ).fetchall()
        return [
            {
                "id": str(r[0]), "run_id": str(r[1]), "status": r[2],
                "tool_name": r[3], "destination": r[4], "summary": r[5],
                "action_hash": str(r[6]).strip(),
                "expires_at": r[7].isoformat(), "created_at": r[8].isoformat(),
                "decided_at": r[9].isoformat() if r[9] else None,
            }
            for r in rows
        ]

    def list_memories(
        self, *, user_id: str, status: str | None = None, limit: int = 100
    ) -> list[MemoryRecord]:
        with self._transaction(user_id=user_id) as conn:
            rows = conn.execute(
                """
                SELECT id, user_id, fact_text, category, source, source_ref, status,
                       reviewed_at, created_at, updated_at
                FROM public.memories
                WHERE user_id = %s
                  AND ((%s::text IS NULL AND status <> 'disabled') OR status = %s::text)
                ORDER BY updated_at DESC, id DESC
                LIMIT %s
                """,
                (user_id, status, status, max(1, min(limit, 100))),
            ).fetchall()
        return [
            MemoryRecord(
                id=str(row[0]), user_id=str(row[1]), fact_text=row[2], category=row[3],
                source=row[4], source_ref=row[5], status=row[6], reviewed_at=row[7],
                created_at=row[8], updated_at=row[9],
            )
            for row in rows
        ]

    def delete_memory(self, *, user_id: str, memory_id: str) -> bool:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                UPDATE public.memories
                SET status = 'disabled', reviewed_at = COALESCE(reviewed_at, now()),
                    updated_at = now()
                WHERE id = %s AND user_id = %s
                RETURNING id
                """,
                (memory_id, user_id),
            ).fetchone()
        return row is not None

    def delete_user_account(self, *, user_id: str) -> dict[str, Any]:
        """Delete user-owned rows and anonymize audit evidence in one DB transaction."""
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                SELECT status, user_id_hash, deleted_at, purge_after, already_deleted
                FROM public.delete_user_account_with_identity(%s)
                """,
                (user_id,),
            ).fetchone()
        if row is None:
            raise RuntimeError("Account deletion returned no result")
        return {
            "status": row[0], "user_id_hash": str(row[1]).strip() if row[1] else None,
            "deleted_at": row[2], "purge_after": row[3], "already_deleted": bool(row[4]),
        }

    def decide_approval_and_enqueue(
        self,
        *,
        user_id: str,
        approval_id: str,
        decision: str,
        action_hash: str,
    ) -> dict[str, Any]:
        """Commit the decision and its execution event atomically under the user's RLS context."""
        from psycopg.types.json import Jsonb

        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                SELECT approval_id, status, decided_at, outcome
                FROM public.decide_approval(%s, %s, %s)
                """,
                (approval_id, decision, action_hash),
            ).fetchone()
            if row is None:
                raise RuntimeError("decide_approval returned no result")

            result = {
                "approval_id": str(row[0]) if row[0] is not None else None,
                "status": row[1],
                "decided_at": row[2],
                "outcome": row[3],
                "outbox_id": None,
            }
            if row[3] == "decided" and row[1] == "approved":
                approval = conn.execute(
                    """
                    SELECT run_id
                    FROM public.approvals
                    WHERE id = %s AND user_id = %s AND status = 'approved'
                    """,
                    (approval_id, user_id),
                ).fetchone()
                if approval is None:
                    raise RuntimeError("approved row disappeared in decision transaction")
                queued = conn.execute(
                    """
                    INSERT INTO public.outbox (user_id, run_id, topic, payload)
                    VALUES (%s, %s, 'approval.execution.requested', %s)
                    RETURNING id
                    """,
                    (
                        user_id,
                        approval[0],
                        Jsonb({"approval_id": str(approval_id), "event_version": 1}),
                    ),
                ).fetchone()
                result["outbox_id"] = int(queued[0])
        return result
