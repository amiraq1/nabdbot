"""PostgreSQL worker repository using only the nabdbot_worker role."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterator

from psycopg.rows import dict_row

from .config import WorkerSettings


class WorkerStoreError(RuntimeError):
    """The worker database contract failed closed."""


@dataclass(frozen=True, slots=True)
class OutboxItem:
    id: int
    user_id: str
    run_id: str | None
    topic: str
    payload: dict[str, Any]
    attempts: int
    lease_owner: str
    lease_token: str
    lease_expires_at: datetime


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    id: str
    run_id: str
    step_id: str | None
    user_id: str
    tool_name: str
    tool_schema_version: int
    connector_account_id: str | None
    destination: str | None
    action_hash: str
    idempotency_key: str
    approved_payload_snapshot: dict[str, Any]
    status: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class ApprovalConsumption:
    outcome: str
    approval: ApprovalRecord | None
    correlation_id: str


class PostgresWorkerStore:
    """Short transactions under nabdbot_worker; every tenant query sets local RLS context."""

    def __init__(self, settings: WorkerSettings) -> None:
        self.settings = settings

    def _connect(self):
        import psycopg

        return psycopg.connect(
            self.settings.database_url,
            connect_timeout=self.settings.connect_timeout,
            row_factory=dict_row,
        )

    @contextmanager
    def _transaction(self, *, user_id: str | None = None) -> Iterator[Any]:
        with self._connect() as conn:
            with conn.transaction():
                conn.execute("SET LOCAL ROLE nabdbot_worker")
                if user_id is not None:
                    conn.execute(
                        "SELECT set_config('app.current_user_id', %s, true)",
                        (str(user_id),),
                    )
                yield conn

    def verify_runtime_role(self) -> None:
        """Fail startup unless the login is non-privileged and can assume worker role."""
        try:
            with self._connect() as conn, conn.transaction():
                row = conn.execute(
                    """
                    SELECT login.rolname AS login_name,
                           login.rolsuper AS login_is_super,
                           login.rolbypassrls AS login_bypasses_rls,
                           login.rolcreatedb AS login_can_create_db,
                           login.rolcreaterole AS login_can_create_roles,
                           worker.rolcanlogin AS worker_can_login,
                           worker.rolsuper AS worker_is_super,
                           worker.rolbypassrls AS worker_bypasses_rls,
                           pg_has_role(session_user, 'nabdbot_worker', 'member') AS member_worker,
                           pg_has_role(session_user, 'nabdbot_app', 'member') AS member_app,
                           pg_has_role(session_user, 'nabdbot_owner', 'member') AS member_owner
                    FROM pg_catalog.pg_roles AS login
                    CROSS JOIN pg_catalog.pg_roles AS worker
                    WHERE login.rolname = session_user AND worker.rolname = 'nabdbot_worker'
                    """
                ).fetchone()
                if row is None or any(
                    row[key]
                    for key in (
                        "login_is_super",
                        "login_bypasses_rls",
                        "login_can_create_db",
                        "login_can_create_roles",
                    )
                ):
                    raise WorkerStoreError("Worker database login must be non-privileged")
                if (
                    row["worker_can_login"]
                    or row["worker_is_super"]
                    or row["worker_bypasses_rls"]
                    or not row["member_worker"]
                    or row["member_app"]
                    or row["member_owner"]
                ):
                    raise WorkerStoreError(
                        "Worker login must be a member of nabdbot_worker only, not app or owner"
                    )
                conn.execute("SET LOCAL ROLE nabdbot_worker")
                if conn.execute("SELECT current_user").fetchone()["current_user"] != "nabdbot_worker":
                    raise WorkerStoreError("Could not assume nabdbot_worker role")
        except WorkerStoreError:
            raise
        except Exception as exc:
            raise WorkerStoreError("PostgreSQL worker role validation failed") from exc

    def discover_outbox_tenants(self, *, limit: int) -> list[str]:
        with self._transaction() as conn:
            rows = conn.execute(
                "SELECT user_id FROM public.discover_outbox_tenants(%s)", (limit,)
            ).fetchall()
        return [str(row["user_id"]) for row in rows]

    def claim_outbox(self, *, user_id: str, limit: int) -> list[OutboxItem]:
        with self._transaction(user_id=user_id) as conn:
            rows = conn.execute(
                """
                SELECT id, user_id, run_id, topic, payload, attempts, lease_owner,
                       lease_token, lease_expires_at
                FROM public.claim_outbox(%s, %s, %s)
                """,
                (limit, self.settings.lease_seconds, self.settings.worker_id),
            ).fetchall()
        return [
            OutboxItem(
                id=int(row["id"]),
                user_id=str(row["user_id"]),
                run_id=str(row["run_id"]) if row["run_id"] else None,
                topic=row["topic"],
                payload=row["payload"],
                attempts=int(row["attempts"]),
                lease_owner=row["lease_owner"],
                lease_token=str(row["lease_token"]),
                lease_expires_at=row["lease_expires_at"],
            )
            for row in rows
        ]

    def complete_outbox(
        self, item: OutboxItem, *, status: str, retry_delay_seconds: int = 30
    ) -> bool:
        if status not in {"delivered", "failed", "pending"}:
            raise ValueError("invalid outbox completion status")
        with self._transaction(user_id=item.user_id) as conn:
            row = conn.execute(
                "SELECT public.complete_outbox(%s, %s, %s, %s, %s) AS completed",
                (
                    item.id,
                    status,
                    retry_delay_seconds,
                    item.lease_owner,
                    item.lease_token,
                ),
            ).fetchone()
        return bool(row["completed"])

    def get_approval(self, *, user_id: str, approval_id: str) -> ApprovalRecord | None:
        with self._transaction(user_id=user_id) as conn:
            row = conn.execute(
                """
                SELECT id, run_id, step_id, user_id, tool_name, tool_schema_version,
                       connector_account_id, destination, action_hash, idempotency_key,
                       approved_payload_snapshot, status, expires_at
                FROM public.approvals
                WHERE id = %s AND user_id = %s
                """,
                (approval_id, user_id),
            ).fetchone()
        return self._approval_record(row) if row else None

    @staticmethod
    def _approval_record(row: dict[str, Any]) -> ApprovalRecord:
        payload = row["approved_payload_snapshot"]
        if not isinstance(payload, dict):
            raise WorkerStoreError("Approval payload snapshot must be a JSON object")
        return ApprovalRecord(
            id=str(row["id"]),
            run_id=str(row["run_id"]),
            step_id=str(row["step_id"]) if row["step_id"] else None,
            user_id=str(row["user_id"]),
            tool_name=row["tool_name"],
            tool_schema_version=int(row["tool_schema_version"]),
            connector_account_id=(
                str(row["connector_account_id"]) if row["connector_account_id"] else None
            ),
            destination=row["destination"],
            action_hash=str(row["action_hash"]).strip(),
            idempotency_key=row["idempotency_key"],
            approved_payload_snapshot=payload,
            status=row["status"],
            expires_at=row["expires_at"],
        )

    def consume_approval_and_record_intent(
        self,
        *,
        approval: ApprovalRecord,
        action_hash: str,
        correlation_id: str,
        request_id: str | None = None,
    ) -> ApprovalConsumption:
        """Consume once and persist the audit intent in the same transaction."""
        from psycopg.types.json import Jsonb

        with self._transaction(user_id=approval.user_id) as conn:
            row = conn.execute(
                """
                SELECT approval_id, status, consumed_at, idempotency_key,
                       approved_payload_snapshot, tool_name, tool_schema_version,
                       connector_account_id, destination, outcome
                FROM public.consume_approval(
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    approval.id,
                    action_hash,
                    approval.run_id,
                    approval.step_id,
                    approval.tool_name,
                    approval.tool_schema_version,
                    approval.connector_account_id,
                    approval.destination,
                    Jsonb(approval.approved_payload_snapshot),
                    approval.idempotency_key,
                ),
            ).fetchone()
            outcome = row["outcome"]
            consumed_record: ApprovalRecord | None = None
            if outcome == "consumed":
                consumed_record = ApprovalRecord(
                    id=str(row["approval_id"]),
                    run_id=approval.run_id,
                    step_id=approval.step_id,
                    user_id=approval.user_id,
                    tool_name=row["tool_name"],
                    tool_schema_version=int(row["tool_schema_version"]),
                    connector_account_id=row["connector_account_id"],
                    destination=row["destination"],
                    action_hash=action_hash,
                    idempotency_key=row["idempotency_key"],
                    approved_payload_snapshot=row["approved_payload_snapshot"],
                    status=row["status"],
                    expires_at=approval.expires_at,
                )
                conn.execute(
                    """
                    SELECT * FROM public.record_audit_intent(
                        %s, 'worker', 'approval.execute', 'tool_call', %s,
                        %s, %s, %s, %s::jsonb, %s
                    )
                    """,
                    (
                        correlation_id,
                        approval.id,
                        approval.run_id,
                        approval.id,
                        approval.idempotency_key,
                        Jsonb({
                            "action_hash": action_hash,
                            "tool_schema_version": approval.tool_schema_version,
                        }),
                        request_id,
                    ),
                )
        return ApprovalConsumption(outcome, consumed_record, correlation_id)

    def audit_state(self, *, user_id: str, correlation_id: str) -> list[tuple[str, str]]:
        with self._transaction(user_id=user_id) as conn:
            rows = conn.execute(
                """
                SELECT phase, outcome FROM public.audit_log
                WHERE user_id = %s AND correlation_id = %s
                ORDER BY sequence, id
                """,
                (user_id, correlation_id),
            ).fetchall()
        return [(row["phase"], row["outcome"]) for row in rows]

    def complete_approval_success(
        self,
        *,
        approval: ApprovalRecord,
        correlation_id: str,
        request_id: str | None = None,
        audit_metadata: dict[str, Any] | None = None,
    ) -> None:
        from psycopg.types.json import Jsonb

        metadata = {**(audit_metadata or {}), "tool_name": approval.tool_name}
        with self._transaction(user_id=approval.user_id) as conn:
            conn.execute(
                """
                SELECT * FROM public.record_audit_outcome(
                    %s, 'success', 'outcome', 'worker', 'approval.execute',
                    'tool_call', %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    correlation_id,
                    approval.id,
                    approval.run_id,
                    approval.id,
                    approval.idempotency_key,
                    Jsonb(metadata),
                    request_id,
                ),
            )
            finalized = conn.execute(
                "SELECT public.finalize_worker_run(%s, 'completed', NULL, 'approval.executed', %s) AS finalized",
                (
                    approval.run_id,
                    Jsonb({
                        "approval_id": approval.id,
                        "tool_name": approval.tool_name,
                        "status": "completed",
                    }),
                ),
            ).fetchone()
            if finalized is None or not finalized["finalized"]:
                # Roll back the success audit too: the effect may have happened, but
                # PostgreSQL did not accept the run transition. The runtime will lock
                # the approval as unresolved and will not execute it a second time.
                raise WorkerStoreError("Worker run finalization was not applied")

    def complete_approval_failure(
        self,
        *,
        approval: ApprovalRecord,
        correlation_id: str,
        outcome: str,
        error_code: str,
        audit_metadata: dict[str, Any] | None = None,
        request_id: str | None = None,
    ) -> None:
        """Record a bounded denied/error outcome and fail the run in one transaction."""
        from psycopg.types.json import Jsonb

        if outcome not in {"denied", "error"}:
            raise ValueError("approval failure outcome must be denied or error")
        if (
            not isinstance(error_code, str)
            or not 1 <= len(error_code) <= 64
            or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for char in error_code)
        ):
            raise ValueError("approval failure error_code must be a short uppercase code")
        metadata = {
            **(audit_metadata or {}),
            "error_code": error_code,
            "tool_name": approval.tool_name,
        }
        event_payload = {
            "approval_id": approval.id,
            "error_code": error_code,
            "outcome": outcome,
        }

        with self._transaction(user_id=approval.user_id) as conn:
            conn.execute(
                """
                SELECT * FROM public.record_audit_outcome(
                    %s, %s, 'outcome', 'worker', 'approval.execute',
                    'tool_call', %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    correlation_id,
                    outcome,
                    approval.id,
                    approval.run_id,
                    approval.id,
                    approval.idempotency_key,
                    Jsonb(metadata),
                    request_id,
                ),
            )
            finalized = conn.execute(
                """
                SELECT public.finalize_worker_run(
                    %s, 'failed', %s, 'approval.execution_failed', %s
                ) AS finalized
                """,
                (approval.run_id, error_code, Jsonb(event_payload)),
            ).fetchone()
            if finalized is None or not finalized["finalized"]:
                raise WorkerStoreError("Worker failure finalization was not applied")

    def mark_run_failed(
        self,
        *,
        approval: ApprovalRecord,
        error_code: str,
        event_type: str = "approval.execution_failed",
    ) -> None:
        from psycopg.types.json import Jsonb

        with self._transaction(user_id=approval.user_id) as conn:
            conn.execute(
                "SELECT public.finalize_worker_run(%s, 'failed', %s, %s, %s)",
                (
                    approval.run_id,
                    error_code,
                    event_type,
                    Jsonb({"approval_id": approval.id, "error_code": error_code}),
                ),
            )

    def mark_run_unresolved(
        self,
        *,
        approval: ApprovalRecord,
        correlation_id: str,
        request_id: str | None = None,
    ) -> None:
        from psycopg.types.json import Jsonb

        with self._transaction(user_id=approval.user_id) as conn:
            try:
                with conn.transaction():
                    conn.execute(
                        """
                        SELECT * FROM public.record_audit_outcome(
                            %s, 'unresolved', 'unresolved', 'worker', 'approval.execute',
                            'tool_call', %s, %s, %s, %s, %s, %s
                        )
                        """,
                        (
                            correlation_id,
                            approval.id,
                            approval.run_id,
                            approval.id,
                            approval.idempotency_key,
                            Jsonb({"reason": "outcome_recording_or_execution_uncertain"}),
                            request_id,
                        ),
                    )
            except Exception:
                # The external effect may have succeeded. Still record the local lock below;
                # a later reconciliation can inspect the unresolved audit view and consumed approval.
                pass
            conn.execute(
                "SELECT public.finalize_worker_run(%s, 'unresolved_audit_state', "
                "'UNRESOLVED_AUDIT_STATE', 'run.unresolved_audit_state', %s)",
                (
                    approval.run_id,
                    Jsonb({"approval_id": approval.id, "status": "unresolved_audit_state"}),
                ),
            )

    def mark_approval_skipped(self, *, approval: ApprovalRecord, reason: str) -> None:
        from psycopg.types.json import Jsonb

        with self._transaction(user_id=approval.user_id) as conn:
            conn.execute(
                """
                INSERT INTO public.run_events (run_id, user_id, event_type, payload)
                VALUES (%s, %s, 'approval.execution_skipped', %s)
                """,
                (
                    approval.run_id,
                    approval.user_id,
                    Jsonb({"approval_id": approval.id, "reason": reason}),
                ),
            )
