"""Run one real worker polling cycle as a fail-closed Compose smoke probe."""

from __future__ import annotations

import asyncio

from worker.__main__ import build_tool_registry
from worker.config import WorkerSettings
from worker.runtime import ApprovalExecutor, WorkerRuntime
from worker.store import PostgresWorkerStore


def main() -> None:
    settings = WorkerSettings.from_env()
    store = PostgresWorkerStore(settings)
    store.verify_runtime_role()
    runtime = WorkerRuntime(
        store,
        ApprovalExecutor(store, build_tool_registry(settings)),
        batch_size=settings.batch_size,
    )
    processed = asyncio.run(runtime.run_once())
    print(f"OBSERVED worker_outbox_cycle=success processed={processed}")


if __name__ == "__main__":
    main()
