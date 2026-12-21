from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any

import pytest

from worker.action_hash import compute_action_hash
from worker.config import WorkerSettings
from worker.runtime import (
    ApprovalExecutor,
    ExecutionDisposition,
    ToolExecutionFailure,
    ToolExecutionResult,
    ToolRegistry,
    WorkerRuntime,
    retry_delay_seconds,
)
from worker.store import ApprovalConsumption, ApprovalRecord, OutboxItem


def test_worker_settings_require_tls_only_in_production() -> None:
    base = "postgresql://worker:password@db.example.invalid/nabdbot"
    with pytest.raises(ValueError, match="sslmode"):
        WorkerSettings(database_url=base, worker_id="worker", app_env="production")
    with pytest.raises(ValueError, match="sslmode"):
        WorkerSettings(database_url=base + "?sslmode=prefer", worker_id="worker")
    for mode in ("require", "verify-ca", "verify-full"):
        settings = WorkerSettings(
            database_url=base + f"?sslmode={mode}",
            worker_id="worker",
            app_env="production",
            egress_proxy_url="http://egress-proxy-worker:3129",
        )
        assert settings.app_env == "production"
    local = WorkerSettings(database_url=base, worker_id="worker", app_env="test")
    assert local.database_url == base


def test_worker_proxy_is_dedicated_and_mandatory_in_production() -> None:
    base = "postgresql://worker:password@db.example.invalid/nabdbot?sslmode=require"
    for invalid_url in (
        "http://egress-proxy-backend:3128",
        "http://egress-proxy-worker:3128",
        "https://egress-proxy-worker:3129",
    ):
        with pytest.raises(ValueError, match="NABDBOT_WORKER_EGRESS_PROXY_URL"):
            WorkerSettings(
                database_url=base,
                worker_id="worker",
                app_env="test",
                egress_proxy_url=invalid_url,
            )

    with pytest.raises(ValueError, match="NABDBOT_WORKER_EGRESS_PROXY_URL"):
        WorkerSettings(database_url=base, worker_id="worker", app_env="production")


def test_worker_settings_validate_bounds_and_identifier() -> None:
    base = "postgresql://worker:password@localhost/nabdbot"
    with pytest.raises(ValueError, match="BATCH_SIZE"):
        WorkerSettings(database_url=base, worker_id="worker", app_env="test", batch_size=101)
    with pytest.raises(ValueError, match="WORKER_ID"):
        WorkerSettings(database_url=base, worker_id="bad\nname", app_env="test")
    with pytest.raises(ValueError, match="NABDBOT_ENV"):
        WorkerSettings(database_url=base, worker_id="worker", app_env="staging")


def test_retry_backoff_is_exponential_and_capped() -> None:
    assert [retry_delay_seconds(i) for i in (1, 2, 3, 9, 20)] == [15, 30, 60, 3600, 3600]


def _approval(*, action_hash: str | None = None, status: str = "approved") -> ApprovalRecord:
    user_id = "11111111-1111-4111-8111-111111111111"
    run_id = "22222222-2222-4222-8222-222222222222"
    approval_id = "33333333-3333-4333-8333-333333333333"
    payload = {"note": "not persisted from tool output"}
    idem_fixture = "idem-test"
    computed = compute_action_hash(
        user_id=user_id,
        run_id=run_id,
        step_id=None,
        tool_name="test_tool",
        tool_schema_version=1,
        connector_account_id=None,
        destination=None,
        normalized_arguments=payload,
        idempotency_key=idem_fixture,
    )
    return ApprovalRecord(
        id=approval_id,
        run_id=run_id,
        step_id=None,
        user_id=user_id,
        tool_name="test_tool",
        tool_schema_version=1,
        connector_account_id=None,
        destination=None,
        action_hash=action_hash or computed,
        idempotency_key=idem_fixture,
        approved_payload_snapshot=payload,
        status=status,
        expires_at=datetime.now(timezone.utc),
    )


class _FakeHandler:
    def __init__(self, result: ToolExecutionResult | None = None, error: Exception | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self.result = result
        self.error = error

    async def execute(self, **kwargs: Any) -> ToolExecutionResult | None:
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return self.result


class _FakeStore:
    def __init__(self, approval: ApprovalRecord, audit: list[tuple[str, str]] | None = None) -> None:
        self.approval = approval
        self.audit = list(audit or [])
        self.failed: list[str] = []
        self.unresolved: list[str] = []
        self.classified_failures: list[dict[str, Any]] = []
        self.consumes = 0
        self.completed = 0

    def get_approval(self, *, user_id: str, approval_id: str) -> ApprovalRecord | None:
        assert user_id == self.approval.user_id
        return self.approval if approval_id == self.approval.id else None

    def audit_state(self, *, user_id: str, correlation_id: str) -> list[tuple[str, str]]:
        return list(self.audit)

    def consume_approval_and_record_intent(self, **kwargs: Any) -> ApprovalConsumption:
        self.consumes += 1
        self.audit.append(("intent", "pending"))
        consumed = replace(self.approval, status="consumed")
        return ApprovalConsumption("consumed", consumed, kwargs["correlation_id"])

    def complete_approval_success(self, **kwargs: Any) -> None:
        self.completed += 1
        self.audit.append(("outcome", "success"))

    def complete_approval_failure(self, **kwargs: Any) -> None:
        self.classified_failures.append(kwargs)
        self.audit.append(("outcome", kwargs["outcome"]))

    def mark_run_failed(self, *, approval: ApprovalRecord, error_code: str, **kwargs: Any) -> None:
        self.failed.append(error_code)

    def mark_run_unresolved(self, *, approval: ApprovalRecord, **kwargs: Any) -> None:
        self.unresolved.append(approval.id)


def _executor(store: _FakeStore, handler: _FakeHandler | None) -> ApprovalExecutor:
    registry = ToolRegistry()
    if handler is not None:
        registry.register("test_tool", 1, handler)
    return ApprovalExecutor(store, registry)  # type: ignore[arg-type]


def _item(approval: ApprovalRecord) -> OutboxItem:
    return OutboxItem(
        id=10,
        user_id=approval.user_id,
        run_id=approval.run_id,
        topic="approval.execution.requested",
        payload={"approval_id": approval.id},
        attempts=1,
        lease_owner="worker",
        lease_token="44444444-4444-4444-8444-444444444444",
        lease_expires_at=datetime.now(timezone.utc),
    )


def test_approval_executor_rechecks_hash_consumes_and_records_success() -> None:
    async def scenario() -> None:
        approval = _approval()
        store = _FakeStore(approval)
        handler = _FakeHandler(ToolExecutionResult())
        result = await _executor(store, handler).handle(_item(approval))
        assert result == ExecutionDisposition("delivered")
        assert len(handler.calls) == 1
        assert store.consumes == 1
        assert store.completed == 1
        assert store.audit[-1] == ("outcome", "success")

    asyncio.run(scenario())


def test_unregistered_tool_is_deferred_without_consuming_approval() -> None:
    async def scenario() -> None:
        approval = _approval()
        store = _FakeStore(approval)
        result = await _executor(store, None).handle(_item(approval))
        assert result == ExecutionDisposition("pending", retry_delay_seconds=300)
        assert store.consumes == 0

    asyncio.run(scenario())


def test_existing_success_audit_deduplicates_outbox_delivery() -> None:
    async def scenario() -> None:
        approval = _approval()
        store = _FakeStore(approval, audit=[("intent", "pending"), ("outcome", "success")])
        handler = _FakeHandler()
        result = await _executor(store, handler).handle(_item(approval))
        assert result.status == "delivered"
        assert handler.calls == []
        assert store.consumes == 0

    asyncio.run(scenario())


def test_existing_intent_without_outcome_locks_run_as_unresolved() -> None:
    async def scenario() -> None:
        approval = _approval()
        store = _FakeStore(approval, audit=[("intent", "pending")])
        handler = _FakeHandler()
        result = await _executor(store, handler).handle(_item(approval))
        assert result.status == "failed"
        assert handler.calls == []
        assert store.unresolved == [approval.id]

    asyncio.run(scenario())


def test_hash_mismatch_fails_without_consuming_or_calling_tool() -> None:
    async def scenario() -> None:
        approval = _approval(action_hash="0" * 64)
        store = _FakeStore(approval)
        handler = _FakeHandler()
        result = await _executor(store, handler).handle(_item(approval))
        assert result.status == "failed"
        assert store.failed == ["APPROVAL_ACTION_HASH_MISMATCH"]
        assert store.consumes == 0
        assert handler.calls == []

    asyncio.run(scenario())


def test_tool_error_after_consumption_is_unresolved_and_not_retried() -> None:
    async def scenario() -> None:
        approval = _approval()
        store = _FakeStore(approval)
        handler = _FakeHandler(error=TimeoutError())
        result = await _executor(store, handler).handle(_item(approval))
        assert result.status == "failed"
        assert len(handler.calls) == 1
        assert store.unresolved == [approval.id]
        assert store.completed == 0

    asyncio.run(scenario())


def test_classified_tool_failure_records_outcome_and_does_not_retry() -> None:
    async def scenario() -> None:
        approval = _approval()
        store = _FakeStore(approval)
        handler = _FakeHandler(
            error=ToolExecutionFailure(
                outcome="denied",
                error_code="SSRF_BLOCKED_IP",
                audit_metadata={"classification": "permanent_policy_denial"},
            )
        )

        result = await _executor(store, handler).handle(_item(approval))

        assert result == ExecutionDisposition("delivered")
        assert len(handler.calls) == 1
        assert store.classified_failures[0]["outcome"] == "denied"
        assert store.classified_failures[0]["error_code"] == "SSRF_BLOCKED_IP"
        assert store.audit[-1] == ("outcome", "denied")
        assert store.unresolved == []

    asyncio.run(scenario())


def test_worker_runtime_reschedules_transient_store_errors() -> None:
    async def scenario() -> None:
        approval = _approval()
        item = _item(approval)

        class RetryStore:
            def __init__(self) -> None:
                self.completions: list[tuple[str, int]] = []

            def discover_outbox_tenants(self, *, limit: int) -> list[str]:
                return [approval.user_id]

            def claim_outbox(self, *, user_id: str, limit: int) -> list[OutboxItem]:
                return [item]

            def complete_outbox(
                self, item: OutboxItem, *, status: str, retry_delay_seconds: int = 30
            ) -> bool:
                self.completions.append((status, retry_delay_seconds))
                return True

        class BrokenExecutor:
            async def handle(self, item: OutboxItem) -> ExecutionDisposition:
                raise ConnectionError("transient")

        store = RetryStore()
        runtime = WorkerRuntime(store, BrokenExecutor(), batch_size=10)  # type: ignore[arg-type]
        assert await runtime.run_once() == 1
        assert store.completions == [("pending", 15)]

    asyncio.run(scenario())
