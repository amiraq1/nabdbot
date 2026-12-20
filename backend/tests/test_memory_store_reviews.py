from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import threading

from app.modules.store.memory_store import InMemoryStore


def test_memory_listing_is_user_scoped_and_delete_is_idempotent() -> None:
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    store = InMemoryStore(clock=lambda: now)
    own = store.create_memory(user_id="owner", fact_text="keep private", status="active")
    other = store.create_memory(user_id="other", fact_text="other tenant", status="active")

    assert [item.id for item in store.list_memories(user_id="owner")] == [own.id]
    assert store.delete_memory(user_id="owner", memory_id=other.id) is False
    assert store.delete_memory(user_id="owner", memory_id=own.id) is True
    assert store.delete_memory(user_id="owner", memory_id=own.id) is True
    assert store.list_memories(user_id="owner") == []
    assert [item.id for item in store.list_memories(user_id="other")] == [other.id]


def test_approval_decision_is_atomic_and_wrong_tenant_looks_missing() -> None:
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    store = InMemoryStore(clock=lambda: now)
    approval = store.create_approval(
        user_id="owner",
        run_id="run",
        tool_name="send",
        action_hash="a" * 64,
    )
    hidden = store.decide_approval_and_enqueue(
        user_id="other",
        approval_id=approval.id,
        decision="approve",
        action_hash="a" * 64,
    )
    assert hidden["outcome"] == "not_found"

    barrier = threading.Barrier(2)

    def decide(decision: str) -> str:
        barrier.wait()
        return store.decide_approval_and_enqueue(
            user_id="owner",
            approval_id=approval.id,
            decision=decision,
            action_hash="a" * 64,
        )["outcome"]

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(decide, ("approve", "reject")))
    assert outcomes.count("decided") == 1
    assert outcomes.count("already_decided") == 1
    assert store.list_approvals(user_id="owner", status="pending") == []
    assert len(store.list_approvals(user_id="owner", status="recent")) == 1


def test_expired_approval_is_not_listed_and_returns_expired_outcome() -> None:
    current = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
    store = InMemoryStore(clock=lambda: current[0])
    approval = store.create_approval(
        user_id="owner",
        run_id="run",
        tool_name="send",
        action_hash="b" * 64,
        expires_at=current[0] + timedelta(seconds=1),
    )
    current[0] += timedelta(seconds=2)

    assert store.list_approvals(user_id="owner", status="pending") == []
    result = store.decide_approval_and_enqueue(
        user_id="owner",
        approval_id=approval.id,
        decision="approve",
        action_hash="b" * 64,
    )
    assert result["outcome"] == "expired"
    assert result["status"] == "expired"
