"""Thread-safe in-memory store for Slice 1 development (DB wiring next).

This module deliberately mimics user-scoped RLS ownership checks (`user_id`),
atomic single-use SSE tickets (`X-SSE-Ticket`), and run lifecycle tracking so
higher layers remain ready for PostgreSQL + `SET LOCAL app.current_user_id`
wiring in the next slice.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import secrets
import threading
from typing import Any, Callable
import uuid


class SSETicketError(PermissionError):
    """Raised when an SSE ticket is missing, invalid, expired, or reused."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _hash_ticket(raw_ticket: str) -> str:
    return hashlib.sha256(raw_ticket.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class ConversationRecord:
    id: str
    user_id: str
    title: str
    default_mode: str
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class MessageRecord:
    id: str
    conversation_id: str
    user_id: str
    role: str
    mode: str
    content: str
    run_id: str | None
    provider: str | None
    model: str | None
    created_at: datetime


@dataclass(frozen=True, slots=True)
class RunEventRecord:
    id: int
    run_id: str
    user_id: str
    event_type: str
    payload: dict[str, Any]
    created_at: datetime


@dataclass(slots=True)
class RunRecord:
    id: str
    conversation_id: str
    user_id: str
    mode: str
    status: str
    provider: str | None
    model: str | None
    error_code: str | None
    created_at: datetime
    finished_at: datetime | None


@dataclass(slots=True)
class SSETicketRecord:
    ticket_hash: str
    run_id: str
    user_id: str
    expires_at: datetime
    consumed: bool = False
    session_id: str | None = None


class InMemoryStore:
    """Explicit dev-only in-memory store (replaced by PostgreSQL + RLS next)."""

    def __init__(self, *, clock: Callable[[], datetime] = _utc_now) -> None:
        self._clock = clock
        self._lock = threading.RLock()
        self._conversations: dict[str, ConversationRecord] = {}
        self._messages: dict[str, list[MessageRecord]] = {}
        self._runs: dict[str, RunRecord] = {}
        self._run_events: dict[str, list[RunEventRecord]] = {}
        self._next_event_id: int = 1
        self._sse_tickets: dict[str, SSETicketRecord] = {}

    # ------------------------------------------------------------------
    # Conversations CRUD
    # ------------------------------------------------------------------

    def create_conversation(
        self, *, user_id: str, title: str, default_mode: str
    ) -> ConversationRecord:
        now = self._clock()
        conv = ConversationRecord(
            id=str(uuid.uuid4()),
            user_id=user_id,
            title=title,
            default_mode=default_mode,
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            self._conversations[conv.id] = conv
            self._messages[conv.id] = []
        return conv

    def list_conversations(
        self, *, user_id: str, limit: int = 20
    ) -> list[ConversationRecord]:
        with self._lock:
            items = [
                conv for conv in self._conversations.values() if conv.user_id == user_id
            ]
        items.sort(key=lambda c: c.updated_at, reverse=True)
        return items[:limit]

    def get_conversation(
        self, *, user_id: str, conversation_id: str
    ) -> ConversationRecord | None:
        with self._lock:
            conv = self._conversations.get(conversation_id)
            if conv is None or conv.user_id != user_id:
                return None
            return conv

    def delete_conversation(self, *, user_id: str, conversation_id: str) -> bool:
        with self._lock:
            conv = self._conversations.get(conversation_id)
            if conv is None or conv.user_id != user_id:
                return False
            del self._conversations[conversation_id]
            self._messages.pop(conversation_id, None)
            run_ids = [
                run_id
                for run_id, run in self._runs.items()
                if run.conversation_id == conversation_id and run.user_id == user_id
            ]
            for run_id in run_ids:
                self._runs.pop(run_id, None)
                self._run_events.pop(run_id, None)
                for ticket_hash, ticket in list(self._sse_tickets.items()):
                    if ticket.run_id == run_id:
                        del self._sse_tickets[ticket_hash]
            return True

    # ------------------------------------------------------------------
    # Messages
    # ------------------------------------------------------------------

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
        now = self._clock()
        with self._lock:
            conv = self._conversations.get(conversation_id)
            if conv is None or conv.user_id != user_id:
                return None
            msg = MessageRecord(
                id=str(uuid.uuid4()),
                conversation_id=conversation_id,
                user_id=user_id,
                role=role,
                mode=mode,
                content=content,
                run_id=run_id,
                provider=provider,
                model=model,
                created_at=now,
            )
            self._messages.setdefault(conversation_id, []).append(msg)
            self._conversations[conversation_id] = ConversationRecord(
                id=conv.id,
                user_id=conv.user_id,
                title=conv.title,
                default_mode=conv.default_mode,
                created_at=conv.created_at,
                updated_at=now,
            )
            return msg

    def list_messages(
        self, *, user_id: str, conversation_id: str, limit: int = 50
    ) -> list[MessageRecord] | None:
        with self._lock:
            conv = self._conversations.get(conversation_id)
            if conv is None or conv.user_id != user_id:
                return None
            msgs = list(self._messages.get(conversation_id, []))
        return msgs[-limit:] if limit > 0 else []

    # ------------------------------------------------------------------
    # Runs & Run Events
    # ------------------------------------------------------------------

    def create_run(
        self, *, user_id: str, conversation_id: str, mode: str
    ) -> RunRecord | None:
        now = self._clock()
        with self._lock:
            conv = self._conversations.get(conversation_id)
            if conv is None or conv.user_id != user_id:
                return None
            run = RunRecord(
                id=str(uuid.uuid4()),
                conversation_id=conversation_id,
                user_id=user_id,
                mode=mode,
                status="queued",
                provider=None,
                model=None,
                error_code=None,
                created_at=now,
                finished_at=None,
            )
            self._runs[run.id] = run
            self._run_events[run.id] = []
            return RunRecord(
                id=run.id,
                conversation_id=run.conversation_id,
                user_id=run.user_id,
                mode=run.mode,
                status=run.status,
                provider=run.provider,
                model=run.model,
                error_code=run.error_code,
                created_at=run.created_at,
                finished_at=run.finished_at,
            )

    def get_run(self, *, user_id: str, run_id: str) -> RunRecord | None:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None or run.user_id != user_id:
                return None
            return RunRecord(
                id=run.id,
                conversation_id=run.conversation_id,
                user_id=run.user_id,
                mode=run.mode,
                status=run.status,
                provider=run.provider,
                model=run.model,
                error_code=run.error_code,
                created_at=run.created_at,
                finished_at=run.finished_at,
            )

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
        now = self._clock()
        with self._lock:
            run = self._runs.get(run_id)
            if run is None or run.user_id != user_id:
                return None
            run.status = status
            if provider is not None:
                run.provider = provider
            if model is not None:
                run.model = model
            if error_code is not None:
                run.error_code = error_code
            if finished:
                run.finished_at = now
            return RunRecord(
                id=run.id,
                conversation_id=run.conversation_id,
                user_id=run.user_id,
                mode=run.mode,
                status=run.status,
                provider=run.provider,
                model=run.model,
                error_code=run.error_code,
                created_at=run.created_at,
                finished_at=run.finished_at,
            )

    def cancel_run(self, *, user_id: str, run_id: str) -> RunRecord | None:
        now = self._clock()
        with self._lock:
            run = self._runs.get(run_id)
            if run is None or run.user_id != user_id:
                return None
            if run.status not in {"completed", "failed", "cancelled", "timed_out"}:
                run.status = "cancelled"
                run.error_code = "RUN_CANCELLED"
                run.finished_at = now
                event = RunEventRecord(
                    id=self._next_event_id,
                    run_id=run_id,
                    user_id=user_id,
                    event_type="run.cancelled",
                    payload={"run_id": run_id, "status": "cancelled", "code": "RUN_CANCELLED"},
                    created_at=now,
                )
                self._next_event_id += 1
                self._run_events.setdefault(run_id, []).append(event)
            if run.status == "cancelled":
                for ticket_hash, ticket in list(self._sse_tickets.items()):
                    if ticket.run_id == run_id and ticket.user_id == user_id:
                        del self._sse_tickets[ticket_hash]
            return RunRecord(
                id=run.id, conversation_id=run.conversation_id, user_id=run.user_id,
                mode=run.mode, status=run.status, provider=run.provider, model=run.model,
                error_code=run.error_code, created_at=run.created_at, finished_at=run.finished_at,
            )

    def append_run_event(
        self,
        *,
        user_id: str,
        run_id: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> RunEventRecord | None:
        now = self._clock()
        with self._lock:
            run = self._runs.get(run_id)
            if run is None or run.user_id != user_id:
                return None
            event = RunEventRecord(
                id=self._next_event_id,
                run_id=run_id,
                user_id=user_id,
                event_type=event_type,
                payload=dict(payload),
                created_at=now,
            )
            self._next_event_id += 1
            self._run_events.setdefault(run_id, []).append(event)
            return event

    def list_run_events(
        self, *, user_id: str, run_id: str, after_event_id: int | None = None
    ) -> list[RunEventRecord] | None:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None or run.user_id != user_id:
                return None
            events = list(self._run_events.get(run_id, []))
        if after_event_id is not None:
            return [evt for evt in events if evt.id > after_event_id]
        return events

    # ------------------------------------------------------------------
    # SSE One-Time Tickets (30s TTL, header-only, single-use)
    # ------------------------------------------------------------------

    def issue_sse_ticket(
        self, *, user_id: str, run_id: str, ttl_seconds: int = 30,
        session_id: str | None = None,
    ) -> tuple[str, datetime] | None:
        now = self._clock()
        with self._lock:
            run = self._runs.get(run_id)
            if run is None or run.user_id != user_id:
                return None
            self._purge_expired_tickets_locked(now)
            raw_ticket = secrets.token_urlsafe(32)
            ticket_hash = _hash_ticket(raw_ticket)
            expires_at = now + timedelta(seconds=ttl_seconds)
            self._sse_tickets[ticket_hash] = SSETicketRecord(
                ticket_hash=ticket_hash,
                run_id=run_id,
                user_id=user_id,
                expires_at=expires_at,
                consumed=False,
                session_id=session_id,
            )
            return raw_ticket, expires_at

    def consume_sse_ticket(
        self, *, raw_ticket: str, run_id: str
    ) -> SSETicketRecord:
        now = self._clock()
        ticket_hash = _hash_ticket(raw_ticket)
        with self._lock:
            ticket = self._sse_tickets.get(ticket_hash)
            if ticket is None:
                raise SSETicketError(
                    "TICKET_INVALID_OR_REUSED",
                    "SSE ticket is invalid or unknown.",
                )
            if ticket.consumed:
                raise SSETicketError(
                    "TICKET_INVALID_OR_REUSED",
                    "SSE ticket has already been consumed.",
                )
            if now >= ticket.expires_at:
                del self._sse_tickets[ticket_hash]
                raise SSETicketError(
                    "TICKET_EXPIRED",
                    "SSE ticket has expired.",
                )
            if ticket.run_id != run_id:
                raise SSETicketError(
                    "TICKET_RUN_MISMATCH",
                    "SSE ticket is not valid for this run.",
                )
            ticket.consumed = True
            return SSETicketRecord(
                ticket_hash=ticket.ticket_hash,
                run_id=ticket.run_id,
                user_id=ticket.user_id,
                expires_at=ticket.expires_at,
                consumed=ticket.consumed,
                session_id=ticket.session_id,
            )

    def _purge_expired_tickets_locked(self, now: datetime) -> None:
        expired = [
            key
            for key, record in self._sse_tickets.items()
            if now >= record.expires_at or record.consumed
        ]
        for key in expired:
            del self._sse_tickets[key]

    # ------------------------------------------------------------------
    # Approvals (Empty list in MVP Slice 1)
    # ------------------------------------------------------------------

    def list_approvals(
        self, *, user_id: str, status: str = "pending"
    ) -> list[dict[str, Any]]:
        _ = (user_id, status)
        return []
