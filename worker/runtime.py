"""Durable outbox polling and approval-gated tool execution."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import inspect
import json
import logging
from typing import Any, Protocol
import uuid

from .action_hash import compute_action_hash
from .store import OutboxItem, PostgresWorkerStore

logger = logging.getLogger(__name__)
MAX_TOOL_AUDIT_METADATA_BYTES = 16 * 1024


def _validate_audit_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    if metadata is None:
        return {}
    if type(metadata) is not dict:
        raise TypeError("tool audit metadata must be an object")
    try:
        encoded = json.dumps(
            metadata, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValueError("tool audit metadata must be valid UTF-8 JSON") from exc
    if len(encoded) > MAX_TOOL_AUDIT_METADATA_BYTES:
        raise ValueError("tool audit metadata exceeds its storage bound")
    return metadata


@dataclass(frozen=True, slots=True)
class ToolExecutionResult:
    """Execution acknowledgement with a strictly bounded, sanitized audit result."""

    completed: bool = True
    audit_metadata: dict[str, Any] | None = None


class ToolExecutionFailure(RuntimeError):
    """A sanitized, classified tool failure safe to record as a final audit outcome."""

    def __init__(
        self,
        *,
        outcome: str,
        error_code: str,
        audit_metadata: dict[str, Any] | None = None,
    ) -> None:
        if outcome not in {"denied", "error"}:
            raise ValueError("tool failure outcome must be denied or error")
        if (
            not isinstance(error_code, str)
            or not 1 <= len(error_code) <= 64
            or any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" for char in error_code)
        ):
            raise ValueError("tool failure error_code must be a short uppercase code")
        self.outcome = outcome
        self.error_code = error_code
        self.audit_metadata = _validate_audit_metadata(audit_metadata)
        super().__init__(error_code)


class ToolHandler(Protocol):
    async def execute(
        self,
        *,
        arguments: dict[str, Any],
        idempotency_key: str,
        destination: str | None,
        connector_account_id: str | None,
    ) -> ToolExecutionResult | None: ...


@dataclass(frozen=True, slots=True)
class ToolRegistration:
    tool_name: str
    schema_version: int
    handler: ToolHandler


class ToolRegistry:
    """Explicit allowlist of production-capable tool handlers."""

    def __init__(self) -> None:
        self._handlers: dict[tuple[str, int], ToolRegistration] = {}

    def register(self, tool_name: str, schema_version: int, handler: ToolHandler) -> None:
        if not tool_name or schema_version < 1:
            raise ValueError("tool registration requires a name and positive schema version")
        key = (tool_name, schema_version)
        if key in self._handlers:
            raise ValueError("tool name and schema version are already registered")
        self._handlers[key] = ToolRegistration(tool_name, schema_version, handler)

    def resolve(self, tool_name: str, schema_version: int) -> ToolRegistration | None:
        return self._handlers.get((tool_name, schema_version))

    @property
    def registered_count(self) -> int:
        return len(self._handlers)


@dataclass(frozen=True, slots=True)
class ExecutionDisposition:
    """How the outbox event should be completed after one processing attempt."""

    status: str
    retry_delay_seconds: int = 0


class ApprovalExecutor:
    """Execute only a stored, unexpired approval whose immutable hash still matches."""

    def __init__(self, store: PostgresWorkerStore, tools: ToolRegistry) -> None:
        self.store = store
        self.tools = tools

    async def handle(self, item: OutboxItem) -> ExecutionDisposition:
        if item.topic != "approval.execution.requested":
            return ExecutionDisposition("failed")
        approval_id = item.payload.get("approval_id")
        if not isinstance(approval_id, str):
            return ExecutionDisposition("failed")

        # The tenant and the approval's actual action are always loaded from PostgreSQL,
        # not trusted from the outbox payload.
        approval = self.store.get_approval(user_id=item.user_id, approval_id=approval_id)
        if approval is None or (item.run_id and item.run_id != approval.run_id):
            return ExecutionDisposition("failed")

        registration = self.tools.resolve(approval.tool_name, approval.tool_schema_version)
        if registration is None:
            # No handler means no side effect. Keep the event retryable rather than consume.
            return ExecutionDisposition("pending", retry_delay_seconds=300)

        try:
            expected_hash = compute_action_hash(
                user_id=approval.user_id,
                run_id=approval.run_id,
                step_id=approval.step_id,
                tool_name=approval.tool_name,
                tool_schema_version=approval.tool_schema_version,
                connector_account_id=approval.connector_account_id,
                destination=approval.destination,
                normalized_arguments=approval.approved_payload_snapshot,
                idempotency_key=approval.idempotency_key,
            )
        except (TypeError, ValueError):
            self.store.mark_run_failed(approval=approval, error_code="APPROVAL_ACTION_INVALID")
            return ExecutionDisposition("failed")
        if expected_hash != approval.action_hash:
            self.store.mark_run_failed(approval=approval, error_code="APPROVAL_ACTION_HASH_MISMATCH")
            return ExecutionDisposition("failed")

        correlation_id = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"nabdbot:approval:{approval.user_id}:{approval.id}:{expected_hash}",
            )
        )
        request_id = f"worker-outbox-{item.id}"
        prior_audit = self.store.audit_state(
            user_id=approval.user_id, correlation_id=correlation_id
        )

        if prior_audit:
            outcome_rows = [outcome for phase, outcome in prior_audit if phase == "outcome"]
            if outcome_rows and outcome_rows[-1] == "success":
                return ExecutionDisposition("delivered")
            if any(phase == "intent" for phase, _ in prior_audit) and not outcome_rows:
                self.store.mark_run_unresolved(
                    approval=approval, correlation_id=correlation_id, request_id=request_id
                )
                return ExecutionDisposition("failed")
            if outcome_rows:
                self.store.mark_run_failed(
                    approval=approval, error_code="APPROVAL_AUDIT_OUTCOME_NOT_SUCCESS"
                )
                return ExecutionDisposition("failed")
            self.store.mark_run_unresolved(
                approval=approval, correlation_id=correlation_id, request_id=request_id
            )
            return ExecutionDisposition("failed")

        consumed = self.store.consume_approval_and_record_intent(
            approval=approval,
            action_hash=expected_hash,
            correlation_id=correlation_id,
            request_id=request_id,
        )
        if consumed.outcome != "consumed" or consumed.approval is None:
            if consumed.outcome == "already_consumed":
                current_audit = self.store.audit_state(
                    user_id=approval.user_id, correlation_id=correlation_id
                )
                if any(phase == "outcome" and result == "success" for phase, result in current_audit):
                    return ExecutionDisposition("delivered")
                self.store.mark_run_unresolved(
                    approval=approval, correlation_id=correlation_id, request_id=request_id
                )
                return ExecutionDisposition("failed")
            error_code = {
                "expired": "APPROVAL_EXPIRED",
                "not_approved": "APPROVAL_NOT_APPROVED",
                "binding_mismatch": "APPROVAL_BINDING_MISMATCH",
                "tool_not_permitted": "APPROVAL_TOOL_NOT_PERMITTED",
                "run_not_eligible": "APPROVAL_RUN_NOT_ELIGIBLE",
                "action_hash_mismatch": "APPROVAL_ACTION_HASH_MISMATCH",
                "not_found": "APPROVAL_NOT_FOUND",
            }.get(consumed.outcome, "APPROVAL_CONSUMPTION_FAILED")
            self.store.mark_run_failed(approval=approval, error_code=error_code)
            return ExecutionDisposition("delivered")

        active_approval = consumed.approval
        arguments = active_approval.approved_payload_snapshot
        if not isinstance(arguments, dict):
            self.store.mark_run_unresolved(
                approval=active_approval,
                correlation_id=correlation_id,
                request_id=request_id,
            )
            return ExecutionDisposition("failed")

        try:
            result = registration.handler.execute(
                arguments=arguments,
                idempotency_key=active_approval.idempotency_key,
                destination=active_approval.destination,
                connector_account_id=active_approval.connector_account_id,
            )
            if inspect.isawaitable(result):
                result = await result
            if result is not None and not isinstance(result, ToolExecutionResult):
                raise TypeError("tool handler must return ToolExecutionResult or None")
            if result is not None and not result.completed:
                raise RuntimeError("tool handler did not confirm completion")
            result_metadata = _validate_audit_metadata(
                result.audit_metadata if result is not None else None
            )
        except ToolExecutionFailure as exc:
            logger.warning(
                "Tool execution ended with a classified outcome for outbox item %s (%s)",
                item.id,
                exc.error_code,
            )
            try:
                self.store.complete_approval_failure(
                    approval=active_approval,
                    correlation_id=correlation_id,
                    request_id=request_id,
                    outcome=exc.outcome,
                    error_code=exc.error_code,
                    audit_metadata=exc.audit_metadata,
                )
            except Exception as state_exc:
                logger.error(
                    "Could not persist classified tool failure for outbox item %s (%s)",
                    item.id,
                    type(state_exc).__name__,
                )
                try:
                    self.store.mark_run_unresolved(
                        approval=active_approval,
                        correlation_id=correlation_id,
                        request_id=request_id,
                    )
                except Exception as unresolved_exc:
                    logger.error(
                        "Could not persist unresolved approval state for outbox item %s (%s)",
                        item.id,
                        type(unresolved_exc).__name__,
                    )
                return ExecutionDisposition("failed")
            return ExecutionDisposition("delivered")
        except Exception as exc:
            # Once consumed, an external effect may have happened. Never execute the same
            # approval again unless audit reconciliation proves a successful outcome.
            logger.warning(
                "Approval execution outcome is uncertain for outbox item %s (%s)",
                item.id,
                type(exc).__name__,
            )
            try:
                self.store.mark_run_unresolved(
                    approval=active_approval,
                    correlation_id=correlation_id,
                    request_id=request_id,
                )
            except Exception as state_exc:
                logger.error(
                    "Could not persist unresolved approval state for outbox item %s (%s)",
                    item.id,
                    type(state_exc).__name__,
                )
            return ExecutionDisposition("failed")

        try:
            self.store.complete_approval_success(
                approval=active_approval,
                correlation_id=correlation_id,
                request_id=request_id,
                audit_metadata=result_metadata,
            )
        except Exception as exc:
            logger.warning(
                "Could not durably finalize approval for outbox item %s (%s)",
                item.id,
                type(exc).__name__,
            )
            try:
                self.store.mark_run_unresolved(
                    approval=active_approval,
                    correlation_id=correlation_id,
                    request_id=request_id,
                )
            except Exception as state_exc:
                logger.error(
                    "Could not persist unresolved approval state for outbox item %s (%s)",
                    item.id,
                    type(state_exc).__name__,
                )
            return ExecutionDisposition("failed")
        return ExecutionDisposition("delivered")


class WorkerRuntime:
    """Discover tenant IDs, claim short leases, and retry transient failures safely."""

    def __init__(
        self,
        store: PostgresWorkerStore,
        executor: ApprovalExecutor,
        *,
        batch_size: int,
    ) -> None:
        self.store = store
        self.executor = executor
        self.batch_size = batch_size

    async def run_once(self) -> int:
        tenants = self.store.discover_outbox_tenants(limit=self.batch_size)
        processed = 0
        for user_id in tenants:
            items = self.store.claim_outbox(user_id=user_id, limit=self.batch_size)
            for item in items:
                processed += 1
                try:
                    disposition = await self.executor.handle(item)
                except Exception as exc:
                    logger.warning(
                        "Outbox item %s deferred before safe completion (%s)",
                        item.id,
                        type(exc).__name__,
                    )
                    disposition = ExecutionDisposition(
                        "pending", retry_delay_seconds=retry_delay_seconds(item.attempts)
                    )
                if disposition.status == "pending":
                    delay = disposition.retry_delay_seconds or retry_delay_seconds(item.attempts)
                    try:
                        completed = self.store.complete_outbox(
                            item, status="pending", retry_delay_seconds=delay
                        )
                        if not completed:
                            logger.warning("Outbox lease expired before retry for item %s", item.id)
                    except Exception as exc:
                        logger.warning(
                            "Could not reschedule outbox item %s (%s)",
                            item.id,
                            type(exc).__name__,
                        )
                else:
                    try:
                        completed = self.store.complete_outbox(item, status=disposition.status)
                        if not completed:
                            logger.warning("Outbox lease expired before completion for item %s", item.id)
                    except Exception as exc:
                        logger.warning(
                            "Could not complete outbox item %s (%s)",
                            item.id,
                            type(exc).__name__,
                        )
        return processed

    async def run_forever(self, *, poll_seconds: float) -> None:
        while True:
            processed = await self.run_once()
            if processed == 0:
                await asyncio.sleep(poll_seconds)


def retry_delay_seconds(attempts: int) -> int:
    """Bounded exponential backoff: 15s, 30s, ... up to one hour."""
    if attempts < 1:
        attempts = 1
    return min(15 * (2 ** min(attempts - 1, 8)), 3600)
