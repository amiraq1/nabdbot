"""Run the durable worker with ``python -m worker`` from the repository root."""

from __future__ import annotations

import asyncio
import logging

from .config import WorkerSettings
from .runtime import ApprovalExecutor, ToolRegistry, WorkerRuntime
from .store import PostgresWorkerStore


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = WorkerSettings.from_env()
    store = PostgresWorkerStore(settings)
    store.verify_runtime_role()
    tools = ToolRegistry()
    runtime = WorkerRuntime(store, ApprovalExecutor(store, tools), batch_size=settings.batch_size)
    logging.getLogger(__name__).info(
        "Worker runtime started (id=%s); tool handlers registered=%d",
        settings.worker_id,
        tools.registered_count,
    )
    asyncio.run(runtime.run_forever(poll_seconds=settings.poll_seconds))


if __name__ == "__main__":
    main()
